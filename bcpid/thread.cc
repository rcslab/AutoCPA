#include <sys/types.h>
#include <sys/param.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/user.h>
#include <sys/utsname.h>

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <libprocstat.h>
#include <memory>

#include "bcpid_p.hh"
#include "debug.hh"
#include "thread.hh"

static int
bcpid_thread_object_init(bcpid_object &obj, const std::string &path)
{
    obj.path = path;
    memset(&obj.last_modified, 0, sizeof(obj.last_modified));

    struct stat s;
    int status = stat(path.c_str(), &s);
    if (status == -1) {
        if (errno != ENOENT) {
            PERROR("stat");
        }
        return status;
    }

    obj.last_modified = s.st_mtim;
    return 0;
}

/*
 * Initialize and return pointer to the process structure.
 * Main objective is to read address space mappings and to create
 * index for them using procstat API.
 */
static std::unique_ptr<bcpid_program>
bcpid_thread_proc_init(bcpid_thread_context &td, pid_t pid)
{
    uint32_t count;
    struct kinfo_proc *kproc = procstat_getprocs(td.procstat, KERN_PROC_PID,
        pid, &count);
    if (!count || !kproc) {
        td.debug_counters[BCPID_DEBUG_THREAD_GETPROCS_FAIL]++;
        if (kproc) {
            procstat_freeprocs(td.procstat, kproc);
        }
        return nullptr;
    }

    auto exec = std::make_unique<bcpid_program>();
    exec->pid = pid;

    if (kproc->ki_flag & P_SYSTEM) {
        /*
         * Make a fake process for Kernel processes so we don't waste
         * time calling procstat.
         */
        procstat_freeprocs(td.procstat, kproc);
        return exec;
    }

    struct kinfo_vmentry *vm = procstat_getvmmap(td.procstat, kproc, &count);
    if (!count || !vm) {
        /*
         * XXX: We could use the image name, track mmap/munmap, and our
         * cache to solve the racey samples where programs exited.
         */
        td.debug_counters[BCPID_DEBUG_THREAD_GETVMMAP_FAIL]++;
        procstat_freeprocs(td.procstat, kproc);
        if (vm) {
            procstat_freevmmap(td.procstat, vm);
        }
        return nullptr;
    }

    struct kinfo_vmentry *cur_vm = vm;
    for (unsigned int i = 0; i < count; ++i, ++cur_vm) {
        if (cur_vm->kve_start > BCPID_KERN_BASE) {
            break;
        }

        std::string path(cur_vm->kve_path);
        auto oit = td.obj_map.find(path);
        bcpid_object *obj;
        if (oit == td.obj_map.end()) {
            auto o = std::make_unique<bcpid_object>();
            o->tmp_archive_object_index = -1;

            obj = o.get();

            if (bcpid_thread_object_init(*obj, cur_vm->kve_path) != 0) {
            }
            td.obj_map.emplace(path, std::move(o));
        } else {
            obj = oit->second.get();
        }

        bcpid_program_mapping m;
        m.start = cur_vm->kve_start;
        m.end = cur_vm->kve_end;
        m.file_offset = cur_vm->kve_offset;
        m.protection = cur_vm->kve_protection;
        m.obj = obj;

        exec->mappings.emplace_back(m);
    }

    // Sorting mappings allows binary search
    sort(exec->mappings.begin(), exec->mappings.end(),
        bcpid_program_mapping_sort);

    procstat_freevmmap(td.procstat, vm);
    procstat_freeprocs(td.procstat, kproc);

    return exec;
}

static bcpid_program *
bcpid_thread_get_proc_from_pid(bcpid_thread_context &td, pid_t pid)
{
    bcpid_program *proc;

    auto it = td.proc_map.find(pid);
    if (it == td.proc_map.end()) {
        auto p = bcpid_thread_proc_init(td, pid);
        proc = p.get();

        if (!proc) {
            return nullptr;
        }
        td.proc_map.emplace(pid, std::move(p));
    } else {
        proc = it->second.get();
    }

    return proc;
}

/*
 * Obtain pointer to the node, given a program counter and a process.
 * This routine first finds the object that is mapped at that address,
 * it then retreives the node, and creates one if necessary.
 */
static bcpid_pc_node *
bcpid_thread_get_node_from_pc(bcpid_thread_context &td, bcpid_program &proc,
    uint64_t pc)
{
    bcpid_program_mapping m = { pc, 0, 0, 0, 0 };
    // Upper bound performs binary search. It is assumed that
    // there is no overlap in address spaces.
    auto it = upper_bound(proc.mappings.begin(), proc.mappings.end(), m,
        bcpid_program_mapping_sort);
    if (it == proc.mappings.end()) {
        if (!proc.mappings.size()) {
            td.debug_counters[BCPID_DEBUG_EMPTY_MAPPING_PC]++;
            return nullptr;
        }
    }
    if (it != proc.mappings.begin()) {
        --it;
    }

    bcpid_program_mapping *mapping = &*it;
    if (pc < mapping->start) {
        td.debug_counters[BCPID_DEBUG_PC_BEFORE_MAPPING]++;
        return nullptr;
    }

    if (pc > mapping->end && proc.pid != BCPID_KERN_PID) {
        td.debug_counters[BCPID_DEBUG_PC_AFTER_MAPPING]++;
        return nullptr;
    }

    bcpid_object *obj = mapping->obj;
    bcpid_pc_node *node;
    // Turn raw program counter into an address that can be located
    // in an ELF file.
    uint64_t real_addr = pc - mapping->start + mapping->file_offset;
    auto nit = obj->node_map.find(real_addr);
    if (nit == obj->node_map.end()) {
        auto n = std::make_unique<bcpid_pc_node>();
        node = n.get();

        td.num_node++;
        memset(node->end_ctr, 0, sizeof(node->end_ctr));
        node->value = real_addr;
        node->obj = obj;

        obj->node_map.emplace(real_addr, std::move(n));
    } else {
        node = nit->second.get();
    }

    return node;
}

/*
 * Handle a call chain event received from PMCLOG.
 */
int
bcpid_thread_event_handler_callchain(bcpid_thread_context &td,
    const struct pmclog_ev &ev)
{
    td.debug_counters[BCPID_DEBUG_THREAD_CALLCHAIN_EVENTS]++;
    assert(ev.pl_type == PMCLOG_TYPE_CALLCHAIN);

    const auto &cc = ev.pl_u.pl_cc;

    // skip processing ourselves
    if (static_cast<pid_t>(cc.pl_pid) == td.b.selfpid) {
        td.debug_counters[BCPID_DEBUG_THREAD_CALLCHAIN_SELF_FIRE]++;
        return 0;
    }

    // read only access to pmcid_to_phys_counter
    auto sit = td.b.pmcid_to_phys_counter.find(cc.pl_pmcid);
    if (sit == td.b.pmcid_to_phys_counter.end()) {
        td.debug_counters[BCPID_DEBUG_THREAD_CALLCHAIN_FAIL_COUNTER_GONE]++;
        ERROR("td %d: cannot find physical counter for pmcid %u.", td.tid,
            cc.pl_pmcid);
        errno = ENOENT;
        return -1;
    }

    const auto &pctr = *sit->second;

    bcpid_callchain_context ctx(td, static_cast<pid_t>(cc.pl_pid),
        *sit->second);
    if (pctr.spec->process_callchain(cc, ctx) != 0) {
        td.debug_counters[BCPID_DEBUG_THREAD_CALLCHAIN_FAIL_CALLBACK]++;
        DEBUG(
            "td %d: failed to process callchain event for physical counter \"%s\" - %d.",
            td.tid, pctr.spec->get_name().c_str(), errno);
        return -1;
    }

    return 0;
}

static bool
bcpid_thread_is_kaddr(uintfptr_t addr)
{
    return addr > BCPID_KERN_BASE;
}

void
bcpid_thread_add_callchain_event(const bcpid_virt_counter_spec &vspec,
    uintfptr_t leaf_pc, const uintfptr_t *callchain, size_t callchain_len,
    struct bcpid_callchain_context &ctx)
{
    auto &td = ctx.td;

    const auto *vctr_ctx = vspec.get_context();
    assert(vctr_ctx != nullptr);
    const unsigned int vctr_idx = vctr_ctx->vctr.idx;

    // grab the program for pc
    bool is_kernel = bcpid_thread_is_kaddr(leaf_pc);
    bcpid_program *from_proc = bcpid_thread_get_proc_from_pid(td,
        is_kernel ? BCPID_KERN_PID : ctx.pid);

    if (from_proc == nullptr) {
        // if proc somehow fails, stop adding leaf nodes to confuse the system
        // especially on IBS, just warn and skip this record
        // because the accuracy of the leaf node is much more important than
        // adding skid callchain info due to NMI delay
        DEBUG(
            "td %d: failed to init proc for pid %d leaf pc 0x%jx. Dropping record...",
            td.tid, ctx.pid, leaf_pc);
        td.debug_counters[BCPID_DEBUG_THREAD_CALLCHAIN_FAIL_PROC_INIT]++;
        return;
    }

    // book keep PC first
    bcpid_pc_node *from_node = bcpid_thread_get_node_from_pc(td, *from_proc,
        leaf_pc);
    if (from_node) {
        ++from_node->end_ctr[vctr_idx];
    } else {
        // drop this chain, same reasoning as above
        DEBUG(
            "td %d: failed to init proc for pid %d leaf pc 0x%jx. Dropping record...",
            td.tid, ctx.pid, leaf_pc);
        td.debug_counters[BCPID_DEBUG_THREAD_CALLCHAIN_FAIL_LEAF_PC_SKIP]++;
        return;
    }

    // skip callchain's lp_pc[0]
    for (size_t i = 1; i < callchain_len; i++) {
        bcpid_pc_node *to_node = from_node;

        // check if we need to update pid
        const uintfptr_t from_pc = callchain[i];
        const bool cur_kern = bcpid_thread_is_kaddr(from_pc);
        if (cur_kern != is_kernel || from_proc == nullptr) {
            is_kernel = cur_kern;
            from_proc = bcpid_thread_get_proc_from_pid(td,
                is_kernel ? BCPID_KERN_PID : ctx.pid);
        }

        if (!from_proc) {
            td.debug_counters[BCPID_DEBUG_THREAD_CALLCHAIN_FAIL_PC_SKIP]++;
            from_node = nullptr;
            continue;
        }

        from_node = bcpid_thread_get_node_from_pc(td, *from_proc, from_pc);

        if (!to_node || !from_node) {
            td.debug_counters[BCPID_DEBUG_THREAD_CALLCHAIN_FAIL_PC_SKIP]++;
            continue;
        }

        auto &map = to_node->incoming_edge_map;
        auto [eit, fresh] = map.try_emplace(from_node);
        auto &edge = eit->second;
        if (fresh) {
            memset(edge.hits, 0, sizeof(edge.hits));
            edge.from = from_node;
            edge.to = to_node;
            ++ctx.td.num_edge;
        }
        ++edge.hits[vctr_idx];
    }
}

/*
 * Since a save to disk obliterates all in memory sample data and kernel
 * objects are reported only once by PMCLOG, we need to re-establish
 * them from caches.
 *
 * only called from sync context
 */
void
bcpid_thread_replay_kernel_objects(bcpid_thread_context &td)
{
    const pid_t pid = BCPID_KERN_PID;
    bcpid_program *proc;

    auto pit = td.proc_map.find(pid);
    if (pit == td.proc_map.end()) {
        auto p = std::make_unique<bcpid_program>();
        p->pid = pid;

        proc = p.get();
        td.proc_map.emplace(pid, std::move(p));
    } else {
        proc = pit->second.get();
    }

    // read only access to b.kernel objects
    for (const bcpid_kernel_object &ko : td.b.kernel_objects) {
        auto oit = td.obj_map.find(ko.path);
        bcpid_object *obj;
        if (oit == td.obj_map.end()) {
            auto o = std::make_unique<bcpid_object>();
            o->tmp_archive_object_index = -1;

            obj = o.get();

            if (bcpid_thread_object_init(*obj, ko.path) != 0) {
            }
            td.obj_map.emplace(ko.path, std::move(o));
        } else {
            obj = oit->second.get();
        }

        bcpid_program_mapping m;
        m.start = ko.start;
        m.end = UINT64_MAX;
        m.file_offset = 0;
        m.protection = 0;
        m.obj = obj;

        proc->mappings.emplace_back(m);
    }

    sort(proc->mappings.begin(), proc->mappings.end(),
        bcpid_program_mapping_sort);
}

void
bcpid_thread_garbage_collect(bcpid_thread_context &td)
{
    td.obj_map.clear();
    td.proc_map.clear();
    td.num_edge = 0;
    td.num_node = 0;

    bcpid_thread_replay_kernel_objects(td);
}

int
bcpid_thread_save(bcpid_thread_context &td)
{
    const auto &b = td.b;
    bcpi_record record;

    record.major_version = BCPI_MAJOR_VERSION;
    record.minor_version = BCPI_MINOR_VERSION;
    record.flags = BCPI_DEFAULT_FLAGS;

    struct timespec now;
    if (clock_gettime(CLOCK_REALTIME, &now) == -1) {
        PERROR("td: %d, clock_gettime", td.tid);
        return -1;
    }

    record.epoch_end = static_cast<uint64_t>(now.tv_sec) * 1000 +
        now.tv_nsec / 1000000;

    // Embed system description in the file
    struct utsname uts;
    int status = uname(&uts);
    char system_name[255];
    if (status < 0) {
        PERROR("uname");
        std::strncpy(system_name, "unknown", sizeof(system_name));
    } else {
        std::snprintf(system_name, sizeof(system_name), "%s %s %s %s %s",
            uts.sysname, uts.nodename, uts.release, uts.version, uts.machine);
    }

    record.system_name = system_name;

    int name_index = 0;
    int index_mapping[BCPI_MAX_NUM_COUNTER];
    for (std::size_t i = 0; i < b.virt_ctrs.size(); ++i) {
        const bcpid_virt_counter *ctr = b.virt_ctrs[i];
        if (!ctr) {
            continue;
        }
        record.counters.emplace_back(ctr->spec->get_label());
        index_mapping[name_index] = i;
        ++name_index;
    }

    int object_index = 0;
    record.objects.resize(td.obj_map.size());
    for (auto &object_it : td.obj_map) {
        bcpid_object *object = object_it.second.get();
        bcpi_object &ro = record.objects[object_index];

        if (!object->node_map.size()) {
            continue;
        }

        object->tmp_archive_object_index = object_index;

        ro.path = object->path;
        ro.object_index = object_index;
        ro.hash = 0; // for backward compatibility

        int node_index = 0;
        ro.nodes.resize(object->node_map.size());
        for (auto &node_it : object->node_map) {
            bcpid_pc_node *node = node_it.second.get();
            bcpi_node &rn = ro.nodes[node_index];

            node->tmp_archive_node_index = node_index;

            rn.object = &ro;
            rn.node_address = node->value;
            rn.node_index = node_index;

            for (int i = 0; i < name_index; ++i) {
                rn.terminal_counters[i] = node->end_ctr[index_mapping[i]];
            }

            int edge_index = 0;
            rn.edges.resize(node->incoming_edge_map.size());
            for (auto &edge_it : node->incoming_edge_map) {
                bcpid_pc_edge *edge = &edge_it.second;
                bcpi_edge &re = rn.edges[edge_index];

                re.to = &rn;
                /*
                 * Temporarily use this field to hold pointer to
                 * the originating node that is part of daemon
                 * data structure (as opposed to record data
                 * structure), since the latter may not have
                 * been allocated yet. Will be corrected during
                 * second pass.
                 */
                re.from = (bcpi_node *)edge->from;
                for (int i = 0; i < name_index; ++i) {
                    re.counters[i] = edge->hits[index_mapping[i]];
                }
                ++edge_index;
            }
            ++node_index;
        }
        ++object_index;
    }
    record.objects.resize(object_index);

    for (auto &ro : record.objects) {
        for (auto &rn : ro.nodes) {
            for (auto &re : rn.edges) {
                /*
                 * Here we correct this field to point to record
                 * data structure using indexes that were set up
                 * during first pass
                 */
                bcpid_pc_node *node_from = (bcpid_pc_node *)re.from;

                int from_index_object =
                    node_from->obj->tmp_archive_object_index;
                int from_index_node = node_from->tmp_archive_node_index;

                /*
                 * An edge's source node always belongs to a
                 * non empty object, so both archive indexes must have
                 * been assigned during the first pass.
                 */
                assert(from_index_object >= 0);
                assert(from_index_object < (int)record.objects.size());
                assert(from_index_node >= 0);
                assert(from_index_node <
                    (int)record.objects[from_index_object].nodes.size());

                bcpi_object &from_object = record.objects[from_index_object];
                bcpi_node &from_node = from_object.nodes[from_index_node];
                re.from = &from_node;
            }
        }
    }

    struct tm tm_buf;
    if (localtime_r(&now.tv_sec, &tm_buf) == nullptr) {
        PERROR("localtime_r");
        return -1;
    }

    char time_buffer[128];
    strftime(time_buffer, sizeof(time_buffer), "%F_%T", &tm_buf);

    char file_name[256];
    snprintf(file_name, sizeof(file_name), "%s/bcpi_%s:%03ld_%u.bin",
        b.default_output_dir.c_str(), time_buffer, now.tv_nsec / 1000000,
        td.tid);
    status = bcpi_save_file(record, file_name);
    if (status != 0) {
        PERROR("td %u: bcpi_save_file", td.tid);
    } else {
        INFO("td %u: saved at %s.", td.tid, file_name);
        bcpid_thread_garbage_collect(td);
    }

#ifdef BCPID_DEBUG
    if (status == 0) {
        bcpi_record reverse_record;

        status = bcpi_load_file(file_name, &reverse_record);
        if (status) {
            ERROR("td %u: file save corrupt.", td.tid);
            return status;
        }
        bcpi_is_equal(record, reverse_record);
    }
#endif
    return status;
}
