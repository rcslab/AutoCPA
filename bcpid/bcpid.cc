#include <sys/event.h>
#include <sys/pmc.h>
#include <sys/pmclog.h>
#include <sys/resource.h>
#include <sys/stat.h>

#include <cassert>
#include <cerrno>
#include <cstddef>
#include <cstdlib>
#include <cstring>
#include <err.h>
#include <fcntl.h>
#include <functional>
#include <memory>
#include <mutex>
#include <pmc.h>
#include <pmclog.h>
#include <semaphore>
#include <signal.h>
#include <string>
#include <string_view>
#include <sysexits.h>
#include <unistd.h>
#include <unordered_map>
#include <variant>
#include <vector>

#include "BS_thread_pool.hpp"
#include "bcpid_p.hh"
#include "debug.hh"
#include "ibs.hh"
#include "pmc.hh"
#include "thread.hh"
#include "util.hh"

static constexpr std::string_view BCPID_THREAD_DEBUG_COUNTER_NAME[] = {
    "BCPID_DEBUG_THREAD_GETVMMAP_FAIL",
    "BCPID_DEBUG_THREAD_GETPROCS_FAIL",
    "BCPID_DEBUG_THREAD_CALLCHAIN_EVENTS",
    "BCPID_DEBUG_THREAD_CALLCHAIN_SELF_FIRE",
    "BCPID_DEBUG_THREAD_CALLCHAIN_FAIL_PROC_INIT",
    "BCPID_DEBUG_THREAD_CALLCHAIN_FAIL_COUNTER_GONE",
    "BCPID_DEBUG_THREAD_CALLCHAIN_FAIL_LEAF_PC_SKIP",
    "BCPID_DEBUG_THREAD_CALLCHAIN_FAIL_PC_SKIP",
    "BCPID_DEBUG_THREAD_CALLCHAIN_FAIL_CALLBACK",
    "BCPID_DEBUG_EMPTY_MAPPING_PC",
    "BCPID_DEBUG_PC_BEFORE_MAPPING",
    "BCPID_DEBUG_PC_AFTER_MAPPING",
};
static_assert(std::size(BCPID_THREAD_DEBUG_COUNTER_NAME) ==
    BCPID_DEBUG_THREAD_COUNTER_MAX);

static inline uint64_t
tv_to_usec(const struct timeval *r)
{
    uint64_t t = 0;

    t += r->tv_usec;
    t += r->tv_sec * 1000000;

    return t;
}

static inline void
bcpid_assert_sync_context(UNUSED const bcpid &b)
{
    (void)b;
    assert(b.thread_pool->get_tasks_total() == 0);
}

/*
 * Initialize object after receives MAP_IN event from PMCLOG
 */
static int
bcpid_event_handler_mapin(bcpid &b, const struct pmclog_ev &ev)
{
    bcpid_assert_sync_context(b);

    const struct pmclog_ev_map_in &mi = ev.pl_u.pl_mi;
    if (mi.pl_pid != BCPID_KERN_PID) {
        return 0;
    }

    bcpid_kernel_object ko;
    ko.path = mi.pl_pathname;
    ko.start = mi.pl_start;

    b.kernel_objects.push_back(ko);

    return 0;
}

static int
bcpid_event_handler_mapout(bcpid &b, UNUSED const struct pmclog_ev &ev)
{
    bcpid_assert_sync_context(b);
    return 0;
}

static void
bcpid_replay_kernel_objects(bcpid &b)
{
    bcpid_assert_sync_context(b);
    for (const auto &td : b.thread_contexts) {
        bcpid_thread_replay_kernel_objects(*td.get());
    }
}

// Calculate number of active counters
static int
bcpid_num_active_counter(bcpid &b)
{
    bcpid_assert_sync_context(b);
    auto num_counter = 0;
    for (std::size_t i = 0; i < b.phys_ctrs.size(); ++i) {
        if (!b.phys_ctrs[i]) {
            continue;
        }

        ++num_counter;
    }
    return num_counter;
}

/*
 * Save sample data on disk. All in-memory data
 * are obliterated
 *
 * Only called from sync context
 */
static int
bcpid_save(bcpid &b)
{
    bcpid_assert_sync_context(b);

    // static works here because bcpid_save is only called from the main thread
    static std::vector<std::future<int>> futures;
    futures.reserve(b.thread_contexts.size());
    futures.clear();

    for (auto &td_ptr : b.thread_contexts) {
        futures.push_back(b.thread_pool->submit_task(
            std::bind_front(bcpid_thread_save, std::ref(*td_ptr))));
    }

    int status = 0;
    for (auto &fut : futures) {
        int rc = fut.get();
        if (rc != 0 && status == 0) {
            status = rc;
        }
    }

    return status;
}

/*
 * Handle process exec event from PMCLOG. Main objective is to
 * initialize process data structure for tracking.
 */
static int
bcpid_event_handler_proc_exec(bcpid &b, const struct pmclog_ev &ev)
{
    bcpid_assert_sync_context(b);

    const struct pmclog_ev_procexec *pe = &ev.pl_u.pl_x;
    const char *main_object_path = pe->pl_pathname;

    // we need to do this for every thread.
    // just do it quickly without creating new jobs (unlike bcpid_save)
    // since it is fast

    struct stat s;
    int status = stat(main_object_path, &s);
    if (status == -1) {
        PERROR("stat");
        return -1;
    }

    bool needs_flush = false;
    for (const auto &td : b.thread_contexts) {
        const auto prog = td->proc_map.find(pe->pl_pid);
        if (prog != td->proc_map.end()) {
            td->proc_map.erase(prog);
        }

        auto obj = td->obj_map.find(std::string(main_object_path));
        if (obj != td->obj_map.end()) {
            struct timespec *ts = &s.st_mtim;
            if (!memcmp(ts, &obj->second->last_modified, sizeof(*ts))) {
                // no need to update
                continue;
            }

            needs_flush = true;
        }
    }

    if (needs_flush) {
        INFO("Detected updated executable \"%s\". Saving...", main_object_path);
        return bcpid_save(b);
    }

    return 0;
}

static int
bcpid_event_handler_proc_fork(bcpid &b, UNUSED const struct pmclog_ev &ev)
{
    bcpid_assert_sync_context(b);
    return 0;
}

static int
bcpid_event_handler_proc_create(bcpid &b, UNUSED const struct pmclog_ev &ev)
{
    bcpid_assert_sync_context(b);
    return 0;
}

/*
 * Handle process exit.
 */
static int
bcpid_event_handler_sysexit(bcpid &b, const struct pmclog_ev &ev)
{
    bcpid_assert_sync_context(b);

    const struct pmclog_ev_sysexit &ex = ev.pl_u.pl_se;

    for (const auto &td : b.thread_contexts) {
        auto pit = td->proc_map.find(ex.pl_pid);
        if (pit == td->proc_map.end()) {
            continue;
        }

        td->proc_map.erase(pit);
    }

    return 0;
}

static void
bcpid_register_handlers(bcpid &b)
{
    b.pmclog_events[PMCLOG_TYPE_MAP_IN].handler = bcpid_event_handler_mapin;
    b.pmclog_events[PMCLOG_TYPE_MAP_OUT].handler = bcpid_event_handler_mapout;
    b.pmclog_events[PMCLOG_TYPE_CALLCHAIN].handler =
        bcpid_thread_event_handler_callchain;
    b.pmclog_events[PMCLOG_TYPE_PROC_CREATE].handler =
        bcpid_event_handler_proc_create;
    b.pmclog_events[PMCLOG_TYPE_SYSEXIT].handler = bcpid_event_handler_sysexit;
    b.pmclog_events[PMCLOG_TYPE_PROCFORK].handler =
        bcpid_event_handler_proc_fork;
    b.pmclog_events[PMCLOG_TYPE_PROCEXEC].handler =
        bcpid_event_handler_proc_exec;
}

/*
 * A wrapper to batch kqueue event updates and to reduce number of calls to
 * kqueue
 */
static void
bcpid_kevent_set(bcpid &b, uintptr_t ident, short filter, u_short flags,
    u_int fflags, int64_t data, void *udata)
{
    int cur_size = b.kevent_in_size;
    assert(cur_size < BCPID_KEVENT_MAX_BATCH_SIZE);
    EV_SET(&b.kevent_in_batch[cur_size], ident, filter, flags, fflags, data,
        udata);
    b.kevent_in_size++;
}

static bool
bcpid_parse_conf_entry(const std::string &entry,
    bcpid_phys_counter::args &bcpid_args,
    std::unordered_map<std::string, std::string> &pctr_spec_args)
{
    for (auto &raw : util::string_split(entry, "|")) {
        const std::string tok = util::string_strip(raw);
        if (tok.empty()) {
            continue;
        }

        const size_t eq = tok.find("=");
        if (eq == std::string::npos || eq == 0) {
            // strictly tok=value, bare tokens are rejected
            return false;
        }

        const std::string key = util::string_strip(tok.substr(0, eq));
        const std::string value = util::string_strip(tok.substr(eq + 1));
        if (key.empty() || value.empty()) {
            return false;
        }

        // grab sample_rate and sample_ratio
        if (key == "sample_rate") {
            if (!util::string_to_int(value, bcpid_args.sample_rate)) {
                return false;
            }
        } else if (key == "sample_ratio") {
            if (!util::string_to_int(value, bcpid_args.sample_ratio)) {
                return false;
            }
        } else if (key == "usercallchain") {
            bcpid_args.usercallchain = (value == "1");
        } else if (key == "callchain") {
            bcpid_args.callchain = (value == "1");
        } else {
            pctr_spec_args.insert_or_assign(key, value);
        }
    }
    return true;
}

static int
bcpid_find_free_phys_counter_idx(const bcpid &b)
{
    int ret = 0;
    for (auto &c : b.phys_ctrs) {
        if (c == nullptr) {
            return ret;
        }
        ret++;
    }
    return -1;
}

static std::unique_ptr<bcpid_phys_counter_spec>
bcpid_construct_phys_counter_spec(
    const std::unordered_map<std::string, std::string> &pctr_args)
{
    static const auto spec_factories =
        std::to_array<std::unique_ptr<const bcpid_phys_counter_spec_factory>>(
            { std::make_unique<pmc::phys_counter_spec_factory>(),
                std::make_unique<ibs::phys_counter_spec_factory>() });

    std::unique_ptr<bcpid_phys_counter_spec> spec = nullptr;
    for (const auto &factory : spec_factories) {
        spec = factory->parse(pctr_args);
        // keep trying until a factory claims this entry
        if (spec != nullptr) {
            break;
        }
    }
    return spec;
}

/*
 * Release an allocated PMC counter on all CPUs.
 */
static void
bcpid_release_pmc(bcpid &b, bcpid_phys_counter &pctr)
{
    INFO("releasing \"%s\" ...", pctr.spec->get_name().c_str());

    // stop all allocated pmc for that counter first
    for (int i = 0; i < b.num_cpu; ++i) {
        bcpid_pmc_cpu *cpu = &b.pmc_cpus[i];
        pmc_id_t &pmc_id = cpu->pmcs[pctr.idx];

        if (pmc_id == PMC_ID_INVALID) {
            continue;
        }

        int status = pmc_stop(pmc_id);
        if (status < 0) {
            PERROR("pmc_stop");
        }

        status = pmc_release(pmc_id);
        if (status < 0) {
            PERROR("pmc_release");
        }

        b.pmcid_to_phys_counter.erase(pmc_id);
        pmc_id = PMC_ID_INVALID;
    }

    // erase bcpid's vctrs next
    for (const auto &vctr : pctr.children) {
        assert(vctr->idx < b.virt_ctrs.size());
        b.virt_ctrs[vctr->idx] = nullptr;
    }

    // destroy the pctr as well as its children (same lifecycle)
    // bound check to double check
    b.phys_ctrs.at(pctr.idx) = nullptr;
}

static void
bcpid_release_all(bcpid &b)
{
    bcpid_assert_sync_context(b);
    for (std::size_t i = 0; i < b.phys_ctrs.size(); ++i) {
        bcpid_phys_counter *c = b.phys_ctrs[i].get();
        if (c)
            bcpid_release_pmc(b, *c);
    }
}

static bool
bcpid_alloc_virt_counter_entries(size_t n, const bcpid &b,
    std::vector<size_t> &out)
{
    out.clear();

    // return the indices of the first n free (nullptr) slots
    for (std::size_t i = 0; i < b.virt_ctrs.size() && out.size() < n; ++i) {
        if (b.virt_ctrs[i] == nullptr) {
            out.push_back(i);
        }
    }

    return out.size() == n;
}

/*
 * Allocate a PMC counter on all CPUs.
 */
static int
bcpid_alloc_pmc(bcpid &b, const std::string &name)
{
    // parse stripped key value pairs
    std::unordered_map<std::string, std::string> pctr_args;
    bcpid_phys_counter::args bcpid_args {};
    if (!bcpid_parse_conf_entry(name, bcpid_args, pctr_args)) {
        WARNING("Invalid configuration \"%s\".", name.c_str());
        errno = EINVAL;
        return -1;
    }

    std::unique_ptr<bcpid_phys_counter_spec> pctr_spec =
        bcpid_construct_phys_counter_spec(pctr_args);

    if (!pctr_spec) {
        WARNING("Invalid configuration \"%s\".", name.c_str());
        errno = EINVAL;
        return -1;
    }

    // ban duplicate counters
    for (const auto &c : b.phys_ctrs) {
        if (c && c->spec->get_name() == pctr_spec->get_name()) {
            WARNING("counter \"%s\" is already allocated.",
                pctr_spec->get_name().c_str());
            errno = EEXIST;
            return -1;
        }
    }

    const auto pctr_idx = bcpid_find_free_phys_counter_idx(b);
    if (pctr_idx == -1) {
        errno = ENOMEM;
        return -1;
    }

    // get virtual counter specs
    const auto &vctr_specs = pctr_spec->get_children();

    std::vector<std::unique_ptr<bcpid_virt_counter>> vctrs;
    std::vector<size_t> vctr_indices;

    if (!bcpid_alloc_virt_counter_entries(vctr_specs.size(), b, vctr_indices)) {
        WARNING("Out of free entries for virtual counters of \"%s\".",
            name.c_str());
        errno = ENOMEM;
        return -1;
    }

    // add both pctr and vctrs to bcpid first so clean up won't freak out
    // from this point onward all clean ups must call bcpid_release_pmc
    assert(vctr_indices.size() == vctr_specs.size());
    for (std::size_t i = 0; i < vctr_specs.size(); ++i) {
        const auto &vspec = vctr_specs[i];
        const auto vidx = vctr_indices[i];

        // create virt counter
        auto vctr = std::make_unique<bcpid_virt_counter>(vidx, vspec.get());

        // bind the context (owned by the vctr) to the spec
        vctr->ctx = std::make_unique<struct bcpid_virt_counter_spec_context>(
            *vctr);
        vspec->set_context(vctr->ctx.get());

        // add to bcpid's vctr array (non owner)
        assert(b.virt_ctrs[vidx] == nullptr);
        b.virt_ctrs[vidx] = vctr.get();

        // transfer ownership to vctrs array
        vctrs.push_back(std::move(vctr));
    }

    b.phys_ctrs[pctr_idx] = std::make_unique<bcpid_phys_counter>(pctr_idx,
        bcpid_args, std::move(pctr_spec), std::move(vctrs));
    bcpid_phys_counter *pctr = b.phys_ctrs[pctr_idx].get();

    // validity check sample rate
    if (pctr->spec->is_fixed_rate() || pctr->bcpid_args.sample_rate > 0) {
        pctr->bcpid_args.sample_ratio = 0;
    }

    if (pctr->bcpid_args.sample_rate == 0) {
        // sample_rate should never be zero even for adaptive only
        // counters otherwise adaptive only counters fall back to
        // kernel's pmc_mincount
        pctr->bcpid_args.sample_rate = BCPID_DEFAULT_COUNT;

        if (pctr->bcpid_args.sample_ratio == 0) {
            // warn if both unset. unsupported config should reject
            // but fallback for now
            WARNING(
                "Physical counter \"%s\" does not specify sampling rate or ratio. Falling back to default %d ...",
                pctr->spec->get_name().c_str(), BCPID_DEFAULT_COUNT);
        }
    }

    // now try to allocate and start
    int status = 0;
    for (int i = 0; i < b.num_cpu; ++i) {
        bcpid_pmc_cpu *cpu = &b.pmc_cpus[i];
        pmc_id_t pmc_id;
        uint32_t flags = 0;

        if (pctr->bcpid_args.callchain || pctr->spec->needs_callchain())
            flags |= PMC_F_CALLCHAIN;

        if (pctr->bcpid_args.usercallchain)
            flags |= PMC_F_USERCALLCHAIN | PMC_F_CALLCHAIN;

        status = pmc_allocate(pctr->spec->get_name().c_str(), PMC_MODE_SS,
            flags, i, &pmc_id, pctr->bcpid_args.sample_rate);
        if (status < 0) {
            PERROR("pmc_allocate");
            goto fail;
        }

        cpu->pmcs[pctr->idx] = pmc_id;
        b.pmcid_to_phys_counter.emplace(pmc_id, pctr);

        status = pmc_start(pmc_id);
        if (status < 0) {
            PERROR("pmc_start");
            goto fail;
        }
    }
    return status;

fail:
    bcpid_release_pmc(b, *pctr);
    return status;
}

static void
bcpid_update_adaptive(bcpid &b)
{
    for (std::size_t i = 0; i < b.phys_ctrs.size(); ++i) {
        const bcpid_phys_counter *ctr = b.phys_ctrs[i].get();

        // Ignore invalid or fixed sample rate counters
        if (!ctr || ctr->bcpid_args.sample_ratio == 0) {
            continue;
        }

        for (int j = 0; j < b.num_cpu; ++j) {
            int status;
            bcpid_pmc_cpu *cpu = &b.pmc_cpus[j];
            pmc_id_t pmc_id = cpu->pmcs[i];

            if (pmc_id == PMC_ID_INVALID) {
                continue;
            }

            status = pmc_stop(pmc_id);
            if (status < 0) {
                PERROR("pmc_stop");
            }

            status = pmc_set(pmc_id, ctr->bcpid_args.sample_rate);
            if (status < 0) {
                PERROR("pmc_set");
            }

            status = pmc_start(pmc_id);
            if (status < 0) {
                PERROR("pmc_start");
            }
        }
    }
}

static int
bcpid_parse_config(bcpid &b)
{
    const char *conf_name;
    char default_conf_name[128];

    if (!b.config_file.empty()) {
        conf_name = b.config_file.c_str();
    } else {
        int status;
        const struct pmc_cpuinfo *cpuinfo;

        status = pmc_cpuinfo(&cpuinfo);
        if (status < 0) {
            PERROR("pmc_cpuinfo");
            return status;
        }

        snprintf(default_conf_name, sizeof(default_conf_name), "%s.conf",
            pmc_name_of_cputype(cpuinfo->pm_cputype));
        conf_name = default_conf_name;
    }

    INFO("Reading config %s...", conf_name);
    FILE *file = fopen(conf_name, "r");
    if (!file) {
        ERROR("Could not open configuration file '%s'.", conf_name);
        return -1;
    }

    for (;;) {
        char ctr[512];
        char *s = fgets(ctr, sizeof(ctr), file);
        if (!s) {
            break;
        }
        ctr[strcspn(ctr, "\r\n")] = 0;

        if (ctr[0] == '#' || ctr[0] == '\0')
            continue;

        if (bcpid_alloc_pmc(b, ctr) != 0) {
            PERROR("bcpid_alloc_pmc");
            fclose(file);
            return -1;
        }
    }

    if (bcpid_num_active_counter(b) == 0) {
        ERROR("No active counters.");
        errno = ENOENT;
        fclose(file);
        return -1;
    }

    return 0;
}

static void
bcpid_setup_pmc(bcpid &b)
{
    int status;

    b.kevent_in_size = 0;
    b.kevent_out_size = BCPID_KEVENT_MAX_BATCH_SIZE;

    b.num_cpu = pmc_ncpu();
    if (b.num_cpu < 1 || b.num_cpu > BCPID_MAX_CPU) {
        PERROR("pmc_ncpu");
        exit(EX_OSERR);
    }

    status = pipe2(b.pmclog_pipe, O_CLOEXEC);
    if (status < 0) {
        PERROR("pipe2");
        exit(EX_OSERR);
    }

    status = pmc_configure_logfile(b.pmclog_pipe[1]);
    if (status < 0) {
        PERROR("pmc_configure_logfile");
        exit(EX_OSERR);
    }

    status = fcntl(b.pmclog_pipe[0], F_GETFL, 0);
    if (status < 0 ||
        fcntl(b.pmclog_pipe[0], F_SETFL, status | O_NONBLOCK) < 0) {
        PERROR("fcntl");
        exit(EX_OSERR);
    }

    b.pmclog_handle = pmclog_open(b.pmclog_pipe[0]);
    if (!b.pmclog_handle) {
        PERROR("pmclog_open");
        exit(EX_OSERR);
    }

    bcpid_register_handlers(b);

    b.kqueue_fd = kqueue();
    if (b.kqueue_fd < 0) {
        PERROR("kqueue");
        exit(EX_OSERR);
    }

    bcpid_kevent_set(b, b.pmclog_pipe[0], EVFILT_READ, EV_ADD, 0, 0, 0);
    bcpid_kevent_set(b, BCPID_TIMER_MAGIC, EVFILT_TIMER, EV_ADD, 0,
        BCPID_INTERVAL, 0);
    bcpid_kevent_set(b, SIGTERM, EVFILT_SIGNAL, EV_ADD, 0, 0, 0);
    bcpid_kevent_set(b, SIGINT, EVFILT_SIGNAL, EV_ADD, 0, 0, 0);
    bcpid_kevent_set(b, SIGHUP, EVFILT_SIGNAL, EV_ADD, 0, 0, 0);
    bcpid_kevent_set(b, SIGINFO, EVFILT_SIGNAL, EV_ADD, 0, 0, 0);

    status = bcpid_parse_config(b);
    if (status != 0) {
        PERROR("bcpid_parse_config");
        exit(EX_OSERR);
    }
}

static bcpid_job_context &
bcpid_acquire_job(bcpid &b)
{
    // grab a job quota
    if (!b.free_job_items_sem->try_acquire()) {
        WARNING(
            "Job slots exhausted. Try increasing the number of worker threads.");
        b.free_job_items_sem->acquire();
    }

    // grab a job entry
    b.free_job_items_lock->lock();
    assert(b.free_job_items.size() > 0);
    auto *item = b.free_job_items.back();
    assert(item != nullptr);
    b.free_job_items.pop_back();
    b.free_job_items_lock->unlock();

    // always initialize fields
    item->count = 0;

    return *item;
}

static void
bcpid_release_job(bcpid_job_context &ctx)
{
    ctx.b.free_job_items_lock->lock();
    ctx.b.free_job_items.push_back(&ctx);
    ctx.b.free_job_items_lock->unlock();
    ctx.b.free_job_items_sem->release();
}

static int
bcpid_handle_sync_event(bcpid &b, const struct pmclog_ev &ev)
{
    bcpid_assert_sync_context(b);

    const auto &bpenv = b.pmclog_events[ev.pl_type];
    assert(std::holds_alternative<bcpid_sync_event_handler>(bpenv.handler));
    const auto handler = std::get<bcpid_sync_event_handler>(bpenv.handler);
    return (*handler)(b, ev);
}

static int
bcpid_handle_async_event(bcpid_thread_context &td, const struct pmclog_ev &ev)
{
    // must be async context
    const auto &bpenv = td.b.pmclog_events[ev.pl_type];
    assert(std::holds_alternative<bcpid_async_event_handler>(bpenv.handler));
    const auto handler = std::get<bcpid_async_event_handler>(bpenv.handler);
    return (*handler)(td, ev);
}

static void
bcpid_handle_job(bcpid_job_context &ctx)
{
    /*
     * bs thread pool shadows exceptions
     * so the job slot must be released on all paths or the main
     * thread eventually blocks forever in bcpid_acquire_job().
     */
    struct job_guard {
        bcpid_job_context &ctx;
        ~job_guard() { bcpid_release_job(ctx); }
    } releaser { ctx };

    // must be async context
    const auto op_tid = BS::this_thread::get_index();
    assert(op_tid.has_value());

    const auto tid = op_tid.value();
    assert(tid < ctx.b.thread_contexts.size());
    auto &td = *ctx.b.thread_contexts[tid];

    DEBUG("td %zu: processing job %p with %zu event(s)...", tid, &ctx,
        ctx.count);
    assert(ctx.count <= ctx.evs.size());
    for (size_t i = 0; i < ctx.count; i++) {
        const struct pmclog_ev &ev = ctx.evs[i];

        if (bcpid_handle_async_event(td, ev) != 0) {
            // worker thread context, can't propagate to the main loop
            // should be fine because only callchain events
            DEBUG(
                "td %zu: failed to handle async event type = %d, event likely dropped.",
                tid, ev.pl_type);
        }
    }
}

static void
bcpid_dispatch_or_release_job(bcpid_job_context &ctx)
{
    if (ctx.count > 0) {
        DEBUG("Dispatching job %p with %zu events...", &ctx, ctx.count);
        ctx.b.thread_pool->detach_task(
            std::bind_front(bcpid_handle_job, std::ref(ctx)));
    } else {
        bcpid_release_job(ctx);
    }
}

static void
bcpid_wait_for_all_jobs(const bcpid &b)
{
    DEBUG("Waiting for all jobs...");
    b.thread_pool->wait();
}

/**
 * process the pmclog from kernel
 */
static int
bcpid_handle_pmclog(bcpid &b)
{
    assert(b.pmclog_handle != nullptr);

    bcpid_job_context *ctx = nullptr;
    bool stop = false;
    int ret = 0;
    while (!stop) {
        if (ctx == nullptr) {
            ctx = &bcpid_acquire_job(b);
        }

        struct pmclog_ev &ev = ctx->evs[ctx->count];
        ret = pmclog_read(b.pmclog_handle, &ev);
        const pmclog_state state = ev.pl_state;
        if (ret != 0) {
            assert(state != PMCLOG_OK);
            stop = true;
            if (state == PMCLOG_REQUIRE_DATA) {
                // all events have been drained
                ret = 0;
            }
        } else {
            // bump the event count here to avoid atomic contention between
            // worker threads
            assert(state == PMCLOG_OK);
            assert(
                static_cast<unsigned int>(ev.pl_type) < b.pmclog_events.size());

            auto &bpev = b.pmclog_events[ev.pl_type];
            bpev.num_fire++;

            if (std::holds_alternative<bcpid_sync_event_handler>(
                    bpev.handler)) {
                // serialize here, don't increment item count
                // take one infrequent memcpy hit here
                struct pmclog_ev sev = ev;

                // dispatch and wait for in flight jobs to commit
                bcpid_dispatch_or_release_job(*ctx);
                ctx = nullptr;
                bcpid_wait_for_all_jobs(b);

                DEBUG("Handling sync event type = %d...", ev.pl_type);
                bcpid_assert_sync_context(b);
                ret = bcpid_handle_sync_event(b, sev);
                if (ret != 0) {
                    ERROR("Failed to handle sync event type = %d.", ev.pl_type);
                    stop = true;
                }
            } else if (std::holds_alternative<bcpid_async_event_handler>(
                           bpev.handler)) {
                if (!b.initial_sync_events_done) {
                    b.initial_sync_events_done = true;
                    DEBUG(
                        "Initial sync events done. Replaying kernel objects...");
                    bcpid_replay_kernel_objects(b);
                }
                ctx->count++;
            } else {
                // unrecognized event type
                DEBUG("No handler for event type %d. Ignoring...", ev.pl_type);
            }
        }

        if (ctx != nullptr && (stop || ctx->count == ctx->evs.size())) {
            bcpid_dispatch_or_release_job(*ctx);
            ctx = nullptr;
        }
    }

    return ret;
}

static void
bcpid_collect_struct_stat(bcpid &b, bcpid_statistics &s)
{
    s.num_edge = 0;
    s.num_node = 0;
    s.num_object = 0;
    s.num_program = 0;

    for (const auto &td : b.thread_contexts) {
        s.num_edge += td->num_edge;
        s.num_node += td->num_node;
        s.num_object += td->obj_map.size();
        s.num_program += td->proc_map.size();
    }
}

/*
 * Periodically run piece of code. See BCPID_INTERVAL for period.
 * Currently it collects performance metrics of daemon, and
 * save sample data to disk if they become too big.
 *
 * SYNC context
 */
static int
bcpid_handle_kevent_timer(bcpid &b)
{
    bcpid_assert_sync_context(b);

    static uint64_t timer_counter = 0;
    static rusage r_old;
    struct rusage r;
    int status;
    uint64_t new_time, old_time, time_diff;
    bcpid_statistics stats;

#define PID_Ku      1
#define PID_Tu      2
#define PID_Kp      (5000 * PID_Ku)
#define PID_Ki      (5400 * PID_Ku / PID_Tu)
#define PID_Kd      (300 * PID_Ku * PID_Tu / 40)
#define PID_Ks      (2)
#define PID_DIVIDER (100)
#define PID_GAIN    (25)
#define PID_BOUND   (100000)

    static int64_t pid_int = 0;
    static int64_t pid_deriv = 0;
    static int64_t pid_old = 0;
    static rusage r_prev = {};
    int64_t pid_err, pid_out;

    status = getrusage(RUSAGE_SELF, &r);
    if (status != 0) {
        PERROR("getrusage");
        return status;
    }

    new_time = tv_to_usec(&r.ru_utime) + tv_to_usec(&r.ru_stime);
    old_time = tv_to_usec(&r_prev.ru_utime) + tv_to_usec(&r_prev.ru_stime);
    time_diff = new_time - old_time;

    pid_err = time_diff - (1000LL * BCPID_INTERVAL * b.target_cpu) / 100;

    /*
     * Negative errors tend to be smaller than positive errors.  We
     * can compensate for this skew by multiplying negative values
     * and dividing positive values by a small integer constant.
     */
    pid_err = (pid_err < 0) ? (pid_err * PID_Ks) : (pid_err / PID_Ks);

    pid_out = pid_err * PID_Kp + pid_int * PID_Ki +
        (pid_deriv - pid_err) * PID_Kd;
    pid_out /= (PID_DIVIDER * PID_GAIN);

    INFO("pid_int %ld pid_deriv %ld time_diff %ld pid_err %ld pid_out %ld.",
        pid_int, pid_deriv - pid_err, time_diff, pid_err, pid_out);

    pid_int += pid_err;
    pid_deriv = pid_err;
    r_prev = r;

    /*
     * Bound final sample rate by 1k and 100M.
     */
    if (pid_out > 100000000)
        pid_out = 100000000;
    if (pid_out < 1000)
        pid_out = 1000;

    uint64_t sample_total = 0;
    for (std::size_t i = 0; i < b.phys_ctrs.size(); ++i) {
        const bcpid_phys_counter *ctr = b.phys_ctrs[i].get();

        // Ignore invalid or fixed sample rate counters
        if (!ctr || ctr->bcpid_args.sample_ratio == 0) {
            continue;
        }

        sample_total += ctr->bcpid_args.sample_ratio;
    }

    for (std::size_t i = 0; i < b.phys_ctrs.size(); ++i) {
        bcpid_phys_counter *ctr = b.phys_ctrs[i].get();

        if (!ctr || ctr->bcpid_args.sample_ratio == 0) {
            continue;
        }

        ctr->bcpid_args.sample_rate = pid_out * ctr->bcpid_args.sample_ratio /
            sample_total;
    }

    /*
     * Reduce the number of changes to the sample rate
     */
    if ((pid_old < pid_out) ? (pid_old < pid_out + PID_BOUND) :
                              (pid_old > pid_out + PID_BOUND)) {
        DEBUG("Update sample rate.");
        bcpid_update_adaptive(b);
    }

    pid_old = pid_out;

    if (b.verbose && ((timer_counter++ % 60) == 0)) {
        status = getrusage(RUSAGE_SELF, &r);
        if (status != 0) {
            PERROR("getrusage");
            return status;
        }

        new_time = tv_to_usec(&r.ru_utime) + tv_to_usec(&r.ru_stime);
        old_time = tv_to_usec(&r_old.ru_utime) + tv_to_usec(&r_old.ru_stime);
        time_diff = new_time - old_time;

        r_old = r;

        INFO("Memory Max RSS %lu MiB, CPU %lu ms.", r.ru_maxrss / 1024,
            time_diff / 1000);
    }

    bcpid_collect_struct_stat(b, stats);
    // use the average because edges and nodes are duplicated per worker thread
    if (stats.num_edge / b.thread_contexts.size() > b.edge_collect_threshold ||
        stats.num_node / b.thread_contexts.size() > b.node_collect_threshold) {
        INFO("Saving...");
        status = bcpid_save(b);
    }

    return status;
}

static void
bcpid_shutdown(bcpid &b)
{
    // wait for all jobs
    bcpid_wait_for_all_jobs(b);

    if (b.pmclog_handle) {
        pmclog_close(b.pmclog_handle);
        b.pmclog_handle = nullptr;

        /* Kernel returns EINVAL when no logfile was configured. */
        int status = pmc_configure_logfile(-1);
        if (status < 0 && errno != EINVAL) {
            PERROR("pmc_configure_logfile");
        }
    }

    bcpid_release_all(b);
}

static void
bcpid_print_pmcs()
{
    int status;
    const struct pmc_cpuinfo *cpuinfo;

    status = pmc_cpuinfo(&cpuinfo);
    if (status < 0) {
        PERROR("pmc_cpuinfo");
        exit(1);
    }

    fprintf(stderr, "CPU Type: %s, CPUs: %d, PMCs: %d, Classes: %d\n",
        pmc_name_of_cputype(cpuinfo->pm_cputype), cpuinfo->pm_ncpu,
        cpuinfo->pm_npmc, cpuinfo->pm_nclass);
    for (unsigned int i = 0; i < cpuinfo->pm_nclass; i++) {
        const struct pmc_classinfo *c = &cpuinfo->pm_classes[i];
        fprintf(stderr, "Class %d %s: Width: %d, PMCS: %d, Caps: ", i,
            pmc_name_of_class(c->pm_class), c->pm_width, c->pm_num);
        for (int j = 0; j < 31; ++j) {
            if (c->pm_caps & (1 << j)) {
                fprintf(stderr, "%s ",
                    pmc_name_of_capability(static_cast<enum pmc_caps>(1 << j)));
            }
        }
        fprintf(stderr, "\nEvent Names: \n");
        int evts;
        const char **evtlst;
        enum pmc_class pc = c->pm_class;
        if (pc == PMC_CLASS_IAP) {
            pmc_pmu_print_counters(NULL);
            continue;
        }

        status = pmc_event_names_of_class(pc, &evtlst, &evts);
        if (status < 0) {
            PERROR("pmc_event_names_of_class");
            exit(1);
        }

        for (int j = 0; j < evts; j++) {
            fprintf(stderr, "\t%s\n", evtlst[j]);
        }
        free(evtlst);
    }
}

static int
bcpid_handle_kevent_read(bcpid &b, int fd)
{
    int ret = 0;
    if (fd == b.pmclog_pipe[0]) {
        if (bcpid_handle_pmclog(b) != 0) {
            ERROR("Error handling pmclog.");
            ret = -1;
        }
    } else {
        ERROR("Spurious file descriptor %d read event.", fd);
        ret = -1;
    }

    return ret;
}

static void
bcpid_print_stats(bcpid &b)
{
    fprintf(stderr, "=== Statistics ===\n");

    fprintf(stderr, "Worker Threads:\n");
    size_t width = 0;
    for (const auto &name : BCPID_THREAD_DEBUG_COUNTER_NAME) {
        if (name.size() > width) {
            width = name.size();
        }
    }
    for (const auto &td : b.thread_contexts) {
        fprintf(stderr,
            "  td %u: %zu objects, %zu programs, %zu nodes, %zu edges.\n",
            td->tid, td->obj_map.size(), td->proc_map.size(), td->num_node,
            td->num_edge);
        for (int i = 0; i < BCPID_DEBUG_THREAD_COUNTER_MAX; ++i) {
            const std::string_view &name = BCPID_THREAD_DEBUG_COUNTER_NAME[i];
            fprintf(stderr, "    %s:%*s%lu.\n", name.data(),
                static_cast<int>(width - name.size() + 1), "",
                td->debug_counters[i]);
        }
    }

    fprintf(stderr, "\nPMCLog Events:\n");
    for (unsigned int i = 0; i < b.pmclog_events.size(); ++i) {
        const bcpid_pmclog_event &spec = b.pmclog_events[i];
        const std::string_view status = std::holds_alternative<std::monostate>(
                                            spec.handler) ?
            "Unregistered" :
            "Registered";

        fprintf(stderr, "  [%2u] %s:%*s%lu.\n", i, status.data(),
            static_cast<int>(12 - status.size() + 1), "", spec.num_fire);
    }
    fprintf(stderr, "  (see the kernel header for event names)\n");

    fprintf(stderr, "\nPhysical Counters:\n");
    width = 0;
    for (const auto &ctr : b.phys_ctrs) {
        if (ctr && ctr->spec->get_name().size() > width) {
            width = ctr->spec->get_name().size();
        }
    }
    for (const auto &ctr : b.phys_ctrs) {
        const bcpid_phys_counter *c = ctr.get();
        if (!c) {
            continue;
        }

        const std::string &name = c->spec->get_name();
        fprintf(stderr, "  %s:%*ssample_rate=%u sample_ratio=%u.\n",
            name.c_str(), static_cast<int>(width - name.size() + 1), "",
            c->bcpid_args.sample_rate, c->bcpid_args.sample_ratio);
    }
}

static int
bcpid_handle_kevent_signal(bcpid &b, int sig, bool &stop)
{
    bcpid_assert_sync_context(b);

    int ret = 0;
    switch (sig) {
    case SIGTERM:
    case SIGHUP:
    case SIGINT: {
        INFO("Received signal %d (%s), gracefully stopping...", sig,
            strsignal(sig));
        stop = true;
        break;
    }
    case SIGINFO: {
        bcpid_print_stats(b);
        break;
    }
    default: {
        // received something we didn't register for.
        ERROR("Spurious signal %d received, aborting...", sig);
        errno = EINVAL;
        ret = -1;
    }
    }

    return ret;
}

/*
 * main loop, issues ALL job scheduling: bcpid_save and bcpid_read_pmclog
 */
static void
bcpid_main_loop(bcpid &b)
{
    bool stop = false;
    while (!stop) {
        int r = kevent(b.kqueue_fd, b.kevent_in_batch.data(), b.kevent_in_size,
            b.kevent_out_batch.data(), b.kevent_out_size, 0);
        b.kevent_in_size = 0;
        if (r < 0) {
            PERROR("kqueue");
            break;
        }

        for (int i = 0; i < r; ++i) {
            struct kevent *ke = &b.kevent_out_batch[i];
            switch (ke->filter) {
            case EVFILT_READ: {
                if (bcpid_handle_kevent_read(b, ke->ident) != 0) {
                    stop = true;
                }
                break;
            }
            case EVFILT_TIMER: {
                bcpid_wait_for_all_jobs(b);
                if (ke->ident != BCPID_TIMER_MAGIC ||
                    bcpid_handle_kevent_timer(b) != 0) {
                    stop = true;
                }
                break;
            }
            case EVFILT_SIGNAL: {
                bcpid_wait_for_all_jobs(b);
                if (bcpid_handle_kevent_signal(b, ke->ident, stop) != 0) {
                    stop = true;
                }
                break;
            }
            default: {
                ERROR("Unknown kqueue filter type %d.", ke->filter);
                stop = true;
            }
            }
        }
    }
    INFO("Exiting main event loop...");
    bcpid_wait_for_all_jobs(b);

    INFO("Saving...");
    bcpid_save(b);
}

static void
usage()
{
    fprintf(stderr,
        "Usage: bcpid [-Lfhv] [-a %%cpu] [-c config] [-l logfile] "
        "[-o dir] [-w workers]\n"
        "\t-L            List PMCs\n"
        "\t-a %%cpu      Target CPU usage (default: 10%%)\n"
        "\t-c config     Configuration file\n"
        "\t-f            Foreground\n"
        "\t-h            Help\n"
        "\t-o dir        Output directory\n"
        "\t-l logfile    Log bcpi daemon\n"
        "\t-v            Verbose\n"
        "\t-w workers    Worker thread pool size (default: %u)\n",
        BCPI_DEFAULT_THREAD_POOL_COUNT);
}

// late init after parsing all args
NO_LOCK_ANALYSIS
static int
bcpid_late_init(bcpid &b)
{
    INFO("Initializing bcpid from args...");
    b.selfpid = getpid();

    /* initialize worker thread structures */
    b.job_items.reserve(BCPID_PMCLOG_EVENT_MAX_JOBS);
    b.free_job_items.reserve(BCPID_PMCLOG_EVENT_MAX_JOBS);
    for (size_t i = 0; i < BCPID_PMCLOG_EVENT_MAX_JOBS; i++) {
        b.job_items.push_back(std::make_unique<bcpid_job_context>(b));
        b.free_job_items.push_back(b.job_items.back().get());
    }
    b.free_job_items_lock = std::make_unique<std::mutex>();
    b.free_job_items_sem =
        std::make_unique<std::counting_semaphore<BCPID_PMCLOG_EVENT_MAX_JOBS>>(
            BCPID_PMCLOG_EVENT_MAX_JOBS);

    b.thread_pool = std::make_unique<BS::thread_pool<>>(b.thread_pool_size);
    b.thread_pool_size = b.thread_pool->get_thread_count();
    INFO("Created worker thread pool with size = %u.", b.thread_pool_size);

    for (auto i = 0U; i < b.thread_pool->get_thread_count(); i++) {
        // push thread context
        auto p = bcpid_thread_context::create(i, b);
        if (p == nullptr) {
            PERROR("bcpid_thread_context::create");
            return -1;
        }
        b.thread_contexts.push_back(std::move(p));
    }

    INFO("Default sampling rate is %d.", BCPID_DEFAULT_COUNT);

    if (!b.verbose) {
        /*
         * XXX: Hack since we get lots of errors in libpmcstat, but
         * this also hides some important errors!
         */
        err_set_file(fopen("/dev/null", "w"));
    }

    struct stat s;
    if (stat(b.default_output_dir.c_str(), &s) == -1) {
        PERROR("stat");
        WARNING("Please create directory %s.", b.default_output_dir.c_str());
        return -1;
    }

    if (!S_ISDIR(s.st_mode)) {
        ERROR("%s is not a directory.", b.default_output_dir.c_str());
        return -1;
    }
    return 0;
}

/*
 * only parsing args and making non dynamic initialization
 * safe for fork
 */
static int
bcpid_early_init(bcpid &b, int argc, char *argv[])
{
    int opt;

    b.thread_pool_size = BCPI_DEFAULT_THREAD_POOL_COUNT;

    for (auto &cpu : b.pmc_cpus) {
        for (auto &pmc_id : cpu.pmcs) {
            pmc_id = PMC_ID_INVALID;
        }
    }

    b.config_file = "";
    b.default_output_dir = BCPID_OUTPUT_DIRECTORY;
    b.target_cpu = 10;
    b.edge_collect_threshold = BCPID_EDGE_GC_THRESHOLD;
    b.node_collect_threshold = BCPID_NODE_GC_THRESHOLD;

    while ((opt = getopt(argc, argv, "Lc:fho:l:a:vw:")) != -1) {
        switch (opt) {
        case 'L': {
            bcpid_print_pmcs();
            exit(EX_OK);
        }
        case 'a': {
            b.target_cpu = atoi(optarg);
            break;
        }
        case 'c': {
            b.config_file = optarg;
            break;
        }
        case 'f': {
            b.foreground = true;
            break;
        }
        case 'h': {
            usage();
            exit(EX_OK);
        }
        case 'o': {
            b.default_output_dir = optarg;
            break;
        }
        case 'w': {
            if (!util::string_to_int(optarg, b.thread_pool_size)) {
                ERROR("Failed to parse \"%s\" as thread pool size.", optarg);
                exit(EX_DATAERR);
            }
            break;
        }
        case 'l': {
            if (Debug_OpenLog(optarg) != 0) {
                PERROR("Debug_OpenLog");
                exit(EX_OSERR);
            }
            break;
        }
        case 'v': {
            if (b.verbose + BCPID_DEFAULT_LOG_LEVEL < LEVEL_DEBUG)
                b.verbose++;
            Debug_SetLevel(
                static_cast<LOG_LEVEL>(BCPID_DEFAULT_LOG_LEVEL + b.verbose));
            break;
        }
        default:
            usage();
            exit(EX_USAGE);
        }
    }

    return 0;
}

int
main(int argc, char *argv[])
{
    struct sigaction sa;

    /*
     * Ignore SIGTERM, SIGINT and SIGHUP that will be handled in the kevent
     * loop.  SIGTERM and SIGINT will gracefully exit saving all state.
     */
    memset(&sa, 0, sizeof(sa));

    int ret = 0;

    ret = sigemptyset(&sa.sa_mask);
    if (ret != 0) {
        PERROR("sigemptyset");
        exit(EX_OSERR);
    }

    sa.sa_handler = SIG_IGN;

    ret = sigaction(SIGTERM, &sa, nullptr);
    if (ret != 0) {
        PERROR("sigaction - SIGTERM");
        exit(EX_OSERR);
    }

    ret = sigaction(SIGINT, &sa, nullptr);
    if (ret != 0) {
        PERROR("sigaction - SIGINT");
        exit(EX_OSERR);
    }

    ret = sigaction(SIGHUP, &sa, nullptr);
    if (ret != 0) {
        PERROR("sigaction - SIGHUP");
        exit(EX_OSERR);
    }

    ret = pmc_init();
    if (ret != 0) {
        PERROR("pmc_init");
        exit(EX_OSERR);
    }

    Debug_SetLevel(BCPID_DEFAULT_LOG_LEVEL);

    bcpid b {};
    ret = bcpid_early_init(b, argc, argv);
    if (ret != 0) {
        exit(EX_OSERR);
    }

    if (!b.foreground) {
        pid_t p = fork();
        if (p < 0) {
            PERROR("fork");
            exit(EX_OSERR);
        }
        if (p != 0)
            exit(EX_OK);
        Debug_Detach();
    }

    ret = bcpid_late_init(b);
    if (ret != 0) {
        exit(EX_OSERR);
    }

    bcpid_setup_pmc(b);
    bcpid_main_loop(b);
    bcpid_print_stats(b);
    bcpid_shutdown(b);

    return EX_OK;
}
