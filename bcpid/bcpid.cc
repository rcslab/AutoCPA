#include <sys/param.h>
#include <sys/event.h>
#include <sys/mman.h>
#include <sys/pmc.h>
#include <sys/queue.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/user.h>
#include <sys/utsname.h>

#include <algorithm>
#include <assert.h>
#include <cerrno>
#include <err.h>
#include <fcntl.h>
#include <kenv.h>
#include <libprocstat.h>
#include <map>
#include <memory>
#include <pmc.h>
#include <pmclog.h>
#include <pthread.h>
#include <set>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <string>
#include <strings.h>
#include <sysexits.h>
#include <unistd.h>
#include <unordered_map>
#include <unordered_set>
#include <vector>
#include <zlib.h>

#include "../libbcpi/libbcpi.hh"
#include "bcpid.hh"
#include "debug.hh"
#include "ibs.hh"
#include "pmc.hh"
#include "util.hh"

static constexpr LOG_LEVEL BCPID_DEFAULT_LOG_LEVEL = LEVEL_WARN;
static_assert(BCPID_DEFAULT_LOG_LEVEL >= LEVEL_ERROR &&
    BCPID_DEFAULT_LOG_LEVEL < LEVEL_MAX);

// Special kqueue identifier for periodic timer
#define BCPID_TIMER_MAGIC 0xbcd1d

// Interval for running periodic tasks (garbage collect samples, for example)
#define BCPID_INTERVAL 1000

// Macro for doing 8 byte alignment. Unused currently
#define BCPID_ROUND_UP_8(x) (((x) + (7)) & (~7))

// Upper bound for number of event types that PMCLOG interface delivers
// Shouldn't require modification
#define BCPID_MAX_NUM_PMCLOG_EVENTS 32

// Max number of CPUs supported
#define BCPID_MAX_CPU 128

// A hack to know the beginning of kernel inside address space
// of a process, since this information is not present in
// procstat API.
#define BCPID_KERN_BASE 0x7fff00000000UL

// A writable directory to place compressed sample data
#define BCPID_OUTPUT_DIRECTORY "/var/tmp"

// Force sample data to be saved on disk and
// purged from main memory when number of call graph
// edges exceeds this number
#define BCPID_EDGE_GC_THRESHOLD 100000

// Force sample data to be saved on disk and
// purged from main memory when number of call graph
// nodes exceeds this number
#define BCPID_NODE_GC_THRESHOLD 100000

// For performance reasons, hashes of object files are cached
// To prevent cache from growing unbounded, it is cleared
// when hashes of this many object files are cached
#define BCPID_OBJECT_HASH_GC_THRESHOLD 2000

// Default sampling interval
#define BCPID_DEFAULT_COUNT 65536

struct bcpid;
typedef void (*bcpid_event_handler)(bcpid *b, const struct pmclog_ev *);

// Keep track of event received from PMCLOG interface
struct bcpid_pmclog_event {
    bool is_valid;
    const char *name;
    uint64_t num_fire;
    bcpid_event_handler handler;
};

// Store ID of PMC counters allocated per CPU.
struct bcpid_pmc_cpu {
    pmc_id_t pmcs[BCPI_MAX_NUM_COUNTER];
};

class bcpid_virt_counter;

struct bcpid_virt_counter_spec_context {
    bcpid_virt_counter &vctr;
};

class bcpid_virt_counter {
    DISABLE_COPY_MOVE(bcpid_virt_counter);

public:
    unsigned int idx;
    unsigned long hits;
    // counter interface
    // owned by the parent spec
    bcpid_virt_counter_spec *spec;

    std::unique_ptr<bcpid_virt_counter_spec_context> ctx;

    bcpid_virt_counter() = delete;
    explicit bcpid_virt_counter(unsigned int _idx,
        bcpid_virt_counter_spec *_spec)
        : idx(_idx)
        , hits(0)
        , spec(_spec)
    {
    }
};

// Keep track of counters allocated
class bcpid_phys_counter {
    DISABLE_COPY_MOVE(bcpid_phys_counter);

public:
    struct args {
        unsigned int sample_rate;
        unsigned int sample_ratio;
        bool usercallchain;
        bool callchain;
    };
    // internal statistics to keep
    unsigned int idx;
    unsigned long hits;
    args bcpid_args;

    // phys counter interface
    std::unique_ptr<bcpid_phys_counter_spec> spec;

    // virt counters
    std::vector<std::unique_ptr<bcpid_virt_counter>> children;

    explicit bcpid_phys_counter(unsigned int _idx, const args &_args,
        std::unique_ptr<bcpid_phys_counter_spec> _spec,
        std::vector<std::unique_ptr<bcpid_virt_counter>> _children)
        : idx(_idx)
        , hits(0)
        , bcpid_args(_args)
        , spec(std::move(_spec))
        , children(std::move(_children))
    {
    }

    ~bcpid_phys_counter()
    {
        children.clear();
        spec = nullptr;
    }
};

// Represent a distinct object file (executable or dynamic library)
struct bcpid_object {
    std::string path;
    struct timespec last_modified;
    bcpi_hash hash;

    std::unordered_map<uint64_t, struct bcpid_pc_node *> node_map;

    // Used during compression
    int tmp_archive_object_index;
};

// Represent a mapping inside a process
struct bcpid_program_mapping {
    uint64_t start;
    uint64_t end;
    // offset of this section in the corresponding ELF file
    uint64_t file_offset;
    uint32_t protection;
    bcpid_object *obj;
};

// A routine to sort mappings according to their beginning address
// to facilitate binary search
// undefined behavior when mapping overlaps
bool
bcpid_program_mapping_sort(const struct bcpid_program_mapping &me,
    const struct bcpid_program_mapping &other)
{
    return me.start < other.start;
}

// Represent a distinct process
struct bcpid_program {
    int pid;
    std::vector<bcpid_program_mapping> mappings;
};

struct bcpid_pc_node;

// An edge in a call chain graph
struct bcpid_pc_edge {
    uint64_t hits[BCPI_MAX_NUM_COUNTER];
    bcpid_pc_node *from;
    bcpid_pc_node *to;
};

// A vertex in a call chain graph
struct bcpid_pc_node {
    uint64_t value;
    uint64_t flag;
    bcpid_object *obj;
    uint64_t end_ctr[BCPI_MAX_NUM_COUNTER];

    // Map downstream node to the edge between nodes, where
    // counter numbers are actually stored
    std::unordered_map<bcpid_pc_node *, bcpid_pc_edge> incoming_edge_map;

    // Used during compression
    int tmp_archive_node_index;
};

// contexts for callchain event and virt counters
struct bcpid_callchain_context {
    bcpid &b;
    bcpid_phys_counter &pctr;
    bcpid_program &proc;
};

// various debug counters
enum bcpid_debug_counter {
    bcpid_debug_empty_mapin_name,
    bcpid_debug_empty_mapping_pc,
    bcpid_debug_pc_before_mapping,
    bcpid_debug_pc_after_mapping,
    bcpid_debug_getprocs_fail,
    bcpid_debug_getvmmap_fail,
    bcpid_debug_callchain_self_fire,
    bcpid_debug_callchain_proc_init_fail,
    bcpid_debug_callchain_counter_gone,
    bcpid_debug_callchain_pc_skip,
    bcpid_debug_callchain_proc_callback_fail,
    bcpid_debug_callchain_events,
    bcpid_debug_counter_max,
};

/*
 * Kernel objects are announced only once
 * by PMCLOG during program start up,
 * therefore they need to be cached to
 * facilitate garbage collection
 */
struct bcpid_kernel_object {
    std::string path;
    uint64_t start;
};

// Number of kqueue events batched in a
// single kqueue call
#define BCPID_KEVENT_MAX_BATCH_SIZE 16

// A cache entry for an object file
struct bcpid_hash_cache {
    struct timespec last_modified;
    bcpi_hash hash;
};

struct bcpid_statistics {
    int num_object;
    int num_program;
    int num_node;
    int num_edge;
    int num_object_hash;
};

struct bcpid {
    int num_pmclog_event;
    int num_cpu;

    int selfpid;
    struct procstat *procstat;
    void *pmclog_handle;

    int pipefd[2];
    int non_block_pipefd[2];
    int kqueue_fd;
    int g_quit;

    pthread_t pmclog_forward_thr;

    /* Whether this is the first time
     * that we received call chain event from PMCLOG or not.
     * Used for kernel object handling. (See replay_kernel_objects)
     */
    bool first_callchain;

    std::array<uint64_t, bcpid_debug_counter_max> debug_counter;

    // physical counters, each pctr maps to an actual hardware counter
    std::array<std::unique_ptr<bcpid_phys_counter>, BCPI_MAX_NUM_COUNTER>
        phys_ctrs;

    // virtual counters, each pctr can create multiple vctrs for bcpi record
    // virt_ctrs are owned by their parent phys_ctrs and share the same
    // lifecycle currently sharing the same MAX count because ich bin lazy.
    // trivial to increase.
    std::array<bcpid_virt_counter *, BCPI_MAX_NUM_COUNTER> virt_ctrs;

    std::array<bcpid_pmc_cpu, BCPID_MAX_CPU> pmc_cpus;
    std::array<bcpid_pmclog_event, BCPID_MAX_NUM_PMCLOG_EVENTS> pmclog_events;

    int kevent_in_size;
    int kevent_out_size;
    std::array<struct kevent, BCPID_KEVENT_MAX_BATCH_SIZE> kevent_in_batch;
    std::array<struct kevent, BCPID_KEVENT_MAX_BATCH_SIZE> kevent_out_batch;

    std::unordered_map<pmc_id_t, bcpid_phys_counter *> pmcid_to_phys_counter;
    std::unordered_map<int, bcpid_program *> pid_to_program;
    std::unordered_map<std::string, bcpid_object *> path_to_object;

    std::string config_file;
    std::string default_output_dir;
    int64_t target_cpu;

    std::vector<bcpid_kernel_object> kernel_objects;

    int num_node;
    int num_edge;

    std::unordered_map<std::string, bcpid_hash_cache> object_hash_cache;

    int node_collect_threshold;
    int edge_collect_threshold;
    int object_hash_collect_threshold;
};

static bool foreground = false;
static int verbose = 0;

static const char *g_bcpid_pmclog_name[] = { "PMCLOG_TYPE_PADDING",
    "PMCLOG_TYPE_CLOSEMSG", "PMCLOG_TYPE_DROPNOTIFY", "PMCLOG_TYPE_INITIALIZE",
    "PMCLOG_TYPE_PADDING", "PMCLOG_TYPE_PMCALLOCATE", "PMCLOG_TYPE_PMCATTACH",
    "PMCLOG_TYPE_PMCDETACH", "PMCLOG_TYPE_PROCCSW", "PMCLOG_TYPE_PROCEXEC",
    "PMCLOG_TYPE_PROCEXIT", "PMCLOG_TYPE_PROCFORK", "PMCLOG_TYPE_SYSEXIT",
    "PMCLOG_TYPE_USERDATA", "PMCLOG_TYPE_MAP_IN", "PMCLOG_TYPE_MAP_OUT",
    "PMCLOG_TYPE_CALLCHAIN", "PMCLOG_TYPE_PMCALLOCATEDYN",
    "PMCLOG_TYPE_THR_CREATE", "PMCLOG_TYPE_THR_EXIT", "PMCLOG_TYPE_PROC_CREATE",
    nullptr };

static const char *g_bcpid_pmclog_state_name[] = { "PMCLOG_OK", "PMCLOG_EOF",
    "PMCLOG_REQUIRE_DATA", "PMCLOG_ERROR", nullptr };

static const char *g_bcpid_debug_counter_name[] = {
    "bcpid_debug_empty_mapin_name", "bcpid_debug_empty_mapping_pc",
    "bcpid_debug_pc_before_mapping", "bcpid_debug_pc_after_mapping",
    "bcpid_debug_getprocs_fail", "bcpid_debug_getvmmap_fail",
    "bcpid_debug_callchain_self_fire", "bcpid_debug_callchain_proc_init_fail",
    "bcpid_debug_callchain_counter_gone", "bcpid_debug_callchain_pc_skip",
    "bcpid_debug_callchain_proc_callback_fail", "bcpid_debug_callchain_events"
};
static_assert(std::size(g_bcpid_debug_counter_name) == bcpid_debug_counter_max);

static void
bcpid_debug_counter_increment(bcpid *b, enum bcpid_debug_counter ctr)
{
    ++b->debug_counter[ctr];
}

/*
 * Initialize an object.
 * Main objective is to calculate its hash
 */
static void
bcpid_object_init(bcpid *b, bcpid_object *obj, const std::string &path)
{
    obj->path = path;
    obj->hash = 0;
    memset(&obj->last_modified, 0, sizeof(obj->last_modified));

    struct stat s;
    int status = stat(path.c_str(), &s);
    if (status == -1) {
        if (errno != ENOENT) {
            PERROR("stat");
        }
        return;
    }

    obj->last_modified = s.st_mtim;

    auto oit = b->object_hash_cache.find(std::string(path));
    if (oit != b->object_hash_cache.end()) {
        bcpid_hash_cache *cache = &oit->second;
        if (!memcmp(&cache->last_modified, &obj->last_modified,
                sizeof(obj->last_modified))) {
            obj->hash = cache->hash;
            return;
        }
    }

#ifdef BCPID_HASH_OBJECTS
    int file_fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (file_fd == -1) {
        if (errno != ENOENT && errno != EPERM && errno != EACCES) {
            PERROR("open");
        }
        return;
    }

    off_t file_size = s.st_size;
    void *file_content = mmap(0, file_size, PROT_READ, MAP_NOCORE | MAP_SHARED,
        file_fd, 0);
    if (file_content == MAP_FAILED) {
        PERROR("mmap");
        close(file_fd);
        return;
    }

    uint32_t hash = crc32(0, (const unsigned char *)file_content, file_size);

    status = munmap(file_content, file_size);
    if (status == -1) {
        PERROR("munmap");
    }

    status = close(file_fd);
    if (status == -1) {
        PERROR("close");
    }

    obj->hash = hash;
#endif

    if (oit == b->object_hash_cache.end()) {
        bcpid_hash_cache cache;
        cache.last_modified = s.st_mtim;
        cache.hash = obj->hash;

        b->object_hash_cache.emplace(std::string(path), cache);
    } else {
        oit->second.hash = obj->hash;
        oit->second.last_modified = s.st_mtim;
    }
}

/*
 * Due to a possible HWPMC bug, event notification
 * does not work when the pipe for PMCLOG is marked
 * non-blocking. Non-blocking pipe is required for
 * main thread in order to handle tasks in addition
 * to receiving from PMCLOG.
 * As a work around, a separate thread with blocking
 * pipe is spawned, and it forwards data to non-blocking
 * end as is.
 */
void *
bcpid_pmclog_thread_main(void *arg)
{
    bcpid *b = (bcpid *)arg;

    int pmclog_fd = b->pipefd[0];
    int non_block_pmclog_fd = b->non_block_pipefd[1];
    const int single_read_size = 4096;
    for (;;) {
        char buffer[single_read_size];
        int n = read(pmclog_fd, buffer, single_read_size);
        if (n < 0) {
            PERROR("read");
            break;
        }

        for (int cursor = 0; cursor < n;) {
            int nw = write(non_block_pmclog_fd, &buffer[cursor], n - cursor);
            if (nw < 0) {
                if (errno != EAGAIN && errno != EWOULDBLOCK) {
                    PERROR("write");
                    return 0;
                }
            } else {
                cursor += nw;
            }
        }
    }
    return 0;
}

/*
 * Print diagnostic information at program
 * termination
 */
static void
bcpid_report_pmc_ctr(bcpid *b)
{
    for (std::size_t i = 0; i < b->phys_ctrs.size(); ++i) {
        const auto *ctr = b->phys_ctrs[i].get();
        if (!ctr) {
            continue;
        }

        INFO("%s: %lu", ctr->spec->get_name().c_str(), ctr->hits);
    }
}

/*
 * Get the kernel module search path.
 */
static std::vector<std::string>
bcpid_module_path()
{
    char value[KENV_MVALLEN + 1];
    if (kenv(KENV_GET, "module_path", value, sizeof(value)) < 0) {
        perror("kenv");
        return { "/boot/kernel", "/boot/modules" };
    }

    std::vector<std::string> ret;
    std::string paths = value;
    size_t i = 0;
    do {
        size_t j = paths.find(';', i);
        ret.push_back(paths.substr(i, j - i));
        i = j + 1;
    } while (i > 0);

    return ret;
}

/*
 * Initialize object after receives MAP_IN event from PMCLOG
 */
static void
bcpid_event_handler_mapin(bcpid *b, const struct pmclog_ev *ev)
{
    const struct pmclog_ev_map_in *mi = &ev->pl_u.pl_mi;
    if (mi->pl_pid != -1) {
        return;
    }

    std::string path = mi->pl_pathname;
    if (path.find('/') == std::string::npos) {
        // Before FreeBSD commit 53d0b9e438bc ("pmc: Provide full path
        // to modules from kernel linker"), the path contains only the
        // basename, so look up the full path in the module search path
        static auto dirs = bcpid_module_path();
        for (const auto &dir : dirs) {
            auto full_path = dir + "/" + path;
            if (access(full_path.c_str(), F_OK) == 0) {
                path = full_path;
                break;
            }
        }
    }

    bcpid_kernel_object ko;
    ko.path = path;
    ko.start = mi->pl_start;

    b->kernel_objects.push_back(ko);
}

static void
bcpid_event_handler_mapout(bcpid *b __unused, const struct pmclog_ev *ev)
{
    const struct pmclog_ev_map_out *mo = &ev->pl_u.pl_mo;
    pid_t pid __unused = mo->pl_pid;
    uintfptr_t start __unused = mo->pl_start;
    uintfptr_t end __unused = mo->pl_end;
}

/*
 * Since a save to disk obliterates all in memory sample data and kernel
 * objects are reported only once by PMCLOG, we need to re-establish
 * them from caches.
 */
static void
bcpid_replay_kernel_objects(bcpid *b)
{
    int pid = -1;
    bcpid_program *proc;
    auto pit = b->pid_to_program.find(pid);
    if (pit == b->pid_to_program.end()) {
        proc = new bcpid_program;
        proc->pid = pid;
        b->pid_to_program.emplace(pid, proc);
    } else {
        proc = pit->second;
    }

    for (const bcpid_kernel_object &ko : b->kernel_objects) {
        auto oit = b->path_to_object.find(ko.path);
        bcpid_object *obj;
        if (oit == b->path_to_object.end()) {
            obj = new bcpid_object;
            bcpid_object_init(b, obj, ko.path);
            b->path_to_object.emplace(ko.path, obj);
        } else {
            obj = oit->second;
        }

        bcpid_program_mapping m;
        m.start = ko.start;
        m.file_offset = 0;
        m.protection = 0;
        m.obj = obj;

        proc->mappings.emplace_back(m);
    }

    sort(proc->mappings.begin(), proc->mappings.end(),
        bcpid_program_mapping_sort);
}

/*
 * Remove all in-memory sample data and tracking data
 */
static void
bcpid_garbage_collect(bcpid *b)
{
    for (auto p : b->path_to_object) {
        bcpid_object *o = p.second;
        for (auto np : o->node_map) {
            bcpid_pc_node *n = np.second;
            delete n;
        }
        delete o;
    }

    b->path_to_object.clear();

    for (auto p : b->pid_to_program) {
        bcpid_program *prog = p.second;
        delete prog;
    }

    b->pid_to_program.clear();
    b->num_edge = 0;
    b->num_node = 0;

    bcpid_replay_kernel_objects(b);
}

// Calculate number of active counters
static int
bcpid_num_active_counter(bcpid *b)
{
    auto num_counter = 0;
    for (std::size_t i = 0; i < b->phys_ctrs.size(); ++i) {
        if (!b->phys_ctrs[i]) {
            continue;
        }

        ++num_counter;
    }
    return num_counter;
}

/*
 * Save sample data on disk. All in-memory data
 * are obliterated
 */

static int
bcpid_save(bcpid *b, bool always_flush = false)
{
    bcpi_record record;

    record.major_version = BCPI_MAJOR_VERSION;
    record.minor_version = BCPI_MINOR_VERSION;
    record.flags = BCPI_DEFAULT_FLAGS;

    struct timespec now;
    if (clock_gettime(CLOCK_REALTIME, &now) == -1) {
        PERROR("clock_gettime");
        return -1;
    }

    record.epoch_end = (uint64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;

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
    for (std::size_t i = 0; i < b->virt_ctrs.size(); ++i) {
        const bcpid_virt_counter *ctr = b->virt_ctrs[i];
        if (!ctr) {
            continue;
        }
        record.counters.emplace_back(ctr->spec->get_label());
        index_mapping[name_index] = i;
        ++name_index;
    }

    int object_index = 0;
    record.objects.resize(b->path_to_object.size());
    for (auto &object_it : b->path_to_object) {
        bcpid_object *object = object_it.second;
        bcpi_object &ro = record.objects[object_index];

        if (!object->node_map.size()) {
            continue;
        }

        object->tmp_archive_object_index = object_index;

        ro.path = object->path;
        ro.object_index = object_index;

        int node_index = 0;
        ro.nodes.resize(object->node_map.size());
        for (auto &node_it : object->node_map) {
            bcpid_pc_node *node = node_it.second;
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

                bcpi_object &from_object = record.objects[from_index_object];
                bcpi_node &from_node = from_object.nodes[from_index_node];
                re.from = &from_node;
            }
        }
    }

    struct tm *t = localtime(&now.tv_sec);
    char time_buffer[128];

    strftime(time_buffer, sizeof(time_buffer), "%F_%T", t);

    char file_name[256];
    snprintf(file_name, sizeof(file_name), "%s/bcpi_%s:%03ld.bin",
        b->default_output_dir.c_str(), time_buffer, now.tv_nsec / 1000000);
    status = bcpi_save_file(record, file_name);
    if (status != 0) {
        PERROR("bcpi_save_file");
    } else {
        INFO("saved at %s", file_name);
    }

#ifdef BCPID_DEBUG
    if (status == 0) {
        bcpi_record reverse_record;

        status = bcpi_load_file(file_name, &reverse_record);
        if (status) {
            ERROR("File save corrupt!");
            return status;
        }
        bcpi_is_equal(record, reverse_record);
    }
#endif

    if (status == 0 || always_flush) {
        bcpid_garbage_collect(b);
        if (status != 0) {
            WARNING("flushing recorded data regardless...");
        }
    }

    return status;
}

/*
 * Obtain pointer to the node, given a program counter and a process.
 * This routine first finds the object that is mapped at that address,
 * it then retreives the node, and creates one if necessary.
 */
static bcpid_pc_node *
bcpid_get_node_from_pc(bcpid *b, bcpid_program *proc, uint64_t pc)
{
    // Until there is a better way to distinguish kernel address,
    // this is currently used. Note that '-1' is PMCLOG's way of
    // saying 'kernel processes', and is perpetuated here.
    if (pc > BCPID_KERN_BASE) {
        proc = b->pid_to_program[-1];
    }

    bcpid_program_mapping m = { pc, 0, 0, 0, 0 };
    // Upper bound performs binary search. It is assumed that
    // there is no overlap in address spaces.
    auto it = upper_bound(proc->mappings.begin(), proc->mappings.end(), m,
        bcpid_program_mapping_sort);
    if (it == proc->mappings.end()) {
        if (!proc->mappings.size()) {
            bcpid_debug_counter_increment(b, bcpid_debug_empty_mapping_pc);
            return nullptr;
        }
    }
    if (it != proc->mappings.begin()) {
        --it;
    }

    bcpid_program_mapping *mapping = &*it;
    if (pc < mapping->start) {
        bcpid_debug_counter_increment(b, bcpid_debug_pc_before_mapping);
        return nullptr;
    }

    if (pc > mapping->end && proc->pid != -1) {
        bcpid_debug_counter_increment(b, bcpid_debug_pc_after_mapping);
        return nullptr;
    }

    bcpid_object *obj = mapping->obj;
    bcpid_pc_node *node;
    // Turn raw program counter into an address that can be located
    // in an ELF file.
    uint64_t real_addr = pc - mapping->start + mapping->file_offset;
    auto nit = obj->node_map.find(real_addr);
    if (nit == obj->node_map.end()) {
        b->num_node++;
        node = new bcpid_pc_node();
        memset(node->end_ctr, 0, sizeof(node->end_ctr));
        node->value = real_addr;
        node->obj = obj;

        obj->node_map.emplace(real_addr, node);
    } else {
        node = nit->second;
    }

    return node;
}

/*
 * Initialize and return pointer to the process structure.
 * Main objective is to read address space mappings and to create
 * index for them using procstat API.
 */
static bcpid_program *
bcpid_init_proc(bcpid *b, int pid)
{
    uint32_t count;
    bcpid_program *exec;
    struct kinfo_proc *kproc = procstat_getprocs(b->procstat, KERN_PROC_PID,
        pid, &count);
    if (!count || !kproc) {
        bcpid_debug_counter_increment(b, bcpid_debug_getprocs_fail);
        return nullptr;
    }

    if (kproc->ki_flag & P_SYSTEM) {
        /*
         * Make a fake process for Kernel processes so we don't waste
         * time calling procstat.
         */

        exec = new bcpid_program();
        exec->pid = pid;

        procstat_freeprocs(b->procstat, kproc);
        return exec;
    }

    struct kinfo_vmentry *vm = procstat_getvmmap(b->procstat, kproc, &count);
    if (!count || !vm) {
        /*
         * XXX: We could use the image name, track mmap/munmap, and our
         * cache to solve the racey samples where programs exited.
         */
        bcpid_debug_counter_increment(b, bcpid_debug_getvmmap_fail);
        procstat_freeprocs(b->procstat, kproc);
        return nullptr;
    }

    exec = new bcpid_program();
    exec->pid = pid;

    struct kinfo_vmentry *cur_vm = vm;
    for (unsigned int i = 0; i < count; ++i, ++cur_vm) {
        if (cur_vm->kve_start > BCPID_KERN_BASE) {
            break;
        }

        std::string path(cur_vm->kve_path);
        auto oit = b->path_to_object.find(path);
        bcpid_object *obj;
        if (oit == b->path_to_object.end()) {
            obj = new bcpid_object();
            bcpid_object_init(b, obj, cur_vm->kve_path);
            b->path_to_object.emplace(path, obj);
        } else {
            obj = oit->second;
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

    procstat_freevmmap(b->procstat, vm);
    procstat_freeprocs(b->procstat, kproc);

    return exec;
}

/*
 * Handle a call chain event received from PMCLOG.
 */
static void
bcpid_event_handler_callchain(bcpid *b, const struct pmclog_ev *ev)
{
    bcpid_debug_counter_increment(b, bcpid_debug_callchain_events);

    if (!b->first_callchain) {
        bcpid_replay_kernel_objects(b);
        b->first_callchain = true;
    }

    const struct pmclog_ev_callchain *cc = &ev->pl_u.pl_cc;

    int pid = cc->pl_pid;
    if (pid == b->selfpid) {
        bcpid_debug_counter_increment(b, bcpid_debug_callchain_self_fire);
        return;
    }

    bcpid_program *proc;
    auto it = b->pid_to_program.find(pid);
    if (it == b->pid_to_program.end()) {
        proc = bcpid_init_proc(b, pid);
        if (!proc) {
            bcpid_debug_counter_increment(b,
                bcpid_debug_callchain_proc_init_fail);
            return;
        }
        b->pid_to_program.emplace(pid, proc);
    } else {
        proc = it->second;
    }

    bcpid_phys_counter *pctr;
    auto sit = b->pmcid_to_phys_counter.find(cc->pl_pmcid);
    if (sit == b->pmcid_to_phys_counter.end()) {
        bcpid_debug_counter_increment(b, bcpid_debug_callchain_counter_gone);
        return;
    }

    pctr = sit->second;
    pctr->hits++;

    bcpid_callchain_context ctx { *b, *pctr, *proc };
    if (pctr->spec->process_callchain(*cc, ctx) != 0) {
        bcpid_debug_counter_increment(b,
            bcpid_debug_callchain_proc_callback_fail);
    }
}

/*
 * Handle process exec event from PMCLOG. Main objective is to
 * initialize process data structure for tracking.
 */
static void
bcpid_event_handler_proc_exec(bcpid *b, const struct pmclog_ev *ev)
{
    const struct pmclog_ev_procexec *pe = &ev->pl_u.pl_x;
    const char *main_object_path = pe->pl_pathname;

    auto prog = b->pid_to_program.find(pe->pl_pid);
    if (prog != b->pid_to_program.end()) {
        delete prog->second;
        b->pid_to_program.erase(prog);
    }

    auto obj = b->path_to_object.find(std::string(main_object_path));
    if (obj != b->path_to_object.end()) {
        struct stat s;
        int status = stat(main_object_path, &s);
        if (status == -1) {
            return;
        }

        struct timespec *ts = &s.st_mtim;
        if (!memcmp(ts, &obj->second->last_modified, sizeof(*ts))) {
            return;
        }

        INFO("Saving because of updated executable: %s", main_object_path);

        // if we can't dump old data to disk and
        // the new process is also a mismatched binary
        // we can't keep rolling due to incorrect records otherwise
        // so we just always flush the old data
        bcpid_save(b, true);
    }
}

static void
bcpid_event_handler_proc_fork(bcpid *b __unused,
    const struct pmclog_ev *ev __unused)
{
}

static void
bcpid_event_handler_proc_create(bcpid *b __unused,
    const struct pmclog_ev *ev __unused)
{
}

/*
 * Handle process exit.
 */
static void
bcpid_event_handler_sysexit(bcpid *b, const struct pmclog_ev *ev)
{
    const struct pmclog_ev_sysexit *ex = &ev->pl_u.pl_se;

    auto pit = b->pid_to_program.find(ex->pl_pid);
    if (pit == b->pid_to_program.end()) {
        return;
    }

    bcpid_program *prog = pit->second;

    b->pid_to_program.erase(pit);
    delete prog;
}

static void
bcpid_register_handlers(bcpid *b)
{
    int n = 0;
    for (const char **name = g_bcpid_pmclog_name; *name; ++name, ++n) {
        bcpid_pmclog_event *ev = &b->pmclog_events[n];
        ev->is_valid = true;
        ev->name = *name;
    }

    b->num_pmclog_event = n;

    bcpid_pmclog_event *ev;
    ev = &b->pmclog_events[PMCLOG_TYPE_MAP_IN];
    ev->handler = bcpid_event_handler_mapin;

    ev = &b->pmclog_events[PMCLOG_TYPE_MAP_OUT];
    ev->handler = bcpid_event_handler_mapout;

    ev = &b->pmclog_events[PMCLOG_TYPE_CALLCHAIN];
    ev->handler = bcpid_event_handler_callchain;

    ev = &b->pmclog_events[PMCLOG_TYPE_PROC_CREATE];
    ev->handler = bcpid_event_handler_proc_create;

    ev = &b->pmclog_events[PMCLOG_TYPE_SYSEXIT];
    ev->handler = bcpid_event_handler_sysexit;

    ev = &b->pmclog_events[PMCLOG_TYPE_PROCFORK];
    ev->handler = bcpid_event_handler_proc_fork;

    ev = &b->pmclog_events[PMCLOG_TYPE_PROCEXEC];
    ev->handler = bcpid_event_handler_proc_exec;
}

/*
 * A wrapper to batch kqueue event updates and to reduce number of calls to
 * kqueue
 */
static void
bcpid_kevent_set(bcpid *b, uintptr_t ident, short filter, u_short flags,
    u_int fflags, int64_t data, void *udata)
{
    int cur_size = b->kevent_in_size;
    assert(cur_size < BCPID_KEVENT_MAX_BATCH_SIZE);
    EV_SET(&b->kevent_in_batch[cur_size], ident, filter, flags, fflags, data,
        udata);
    b->kevent_in_size++;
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
bcpid_release_pmc(bcpid *b, bcpid_phys_counter *pctr)
{
    INFO("releasing \"%s\" ...", pctr->spec->get_name().c_str());

    // stop all allocated pmc for that counter first
    for (int i = 0; i < b->num_cpu; ++i) {
        bcpid_pmc_cpu *cpu = &b->pmc_cpus[i];
        pmc_id_t &pmc_id = cpu->pmcs[pctr->idx];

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

        b->pmcid_to_phys_counter.erase(pmc_id);
        pmc_id = PMC_ID_INVALID;
    }

    // erase bcpid's vctrs next
    for (const auto &vctr : pctr->children) {
        assert(vctr->idx < b->virt_ctrs.size());
        b->virt_ctrs[vctr->idx] = nullptr;
    }

    // destroy the pctr as well as its children (same lifecycle)
    // bound check to double check
    b->phys_ctrs.at(pctr->idx) = nullptr;
}

void
bcpid_release_all(bcpid *b)
{
    for (std::size_t i = 0; i < b->phys_ctrs.size(); ++i) {
        bcpid_phys_counter *c = b->phys_ctrs[i].get();
        if (c)
            bcpid_release_pmc(b, c);
    }
}

void
bcpid_add_callchain_event(const bcpid_virt_counter_spec &vspec,
    uintfptr_t leaf_pc, const uintfptr_t *callchain, size_t callchain_len,
    struct bcpid_callchain_context &ctx)
{
    const auto *vctr_ctx = vspec.get_context();
    assert(vctr_ctx != nullptr);
    const unsigned int vctr_idx = vctr_ctx->vctr.idx;
    vctr_ctx->vctr.hits++;

    // book keep PC first
    bcpid_pc_node *from_node = bcpid_get_node_from_pc(&ctx.b, &ctx.proc,
        leaf_pc);
    if (from_node) {
        ++from_node->end_ctr[vctr_idx];
    } else {
        bcpid_debug_counter_increment(&ctx.b, bcpid_debug_callchain_pc_skip);
    }

    // skip callchain's lp_pc[0]
    for (size_t i = 1; i < callchain_len; i++) {
        bcpid_pc_node *to_node = from_node;
        from_node = bcpid_get_node_from_pc(&ctx.b, &ctx.proc, callchain[i]);

        if (!to_node || !from_node) {
            bcpid_debug_counter_increment(&ctx.b,
                bcpid_debug_callchain_pc_skip);
            continue;
        }

        auto map = &to_node->incoming_edge_map;
        auto [eit, fresh] = map->try_emplace(from_node);
        auto edge = &eit->second;
        if (fresh) {
            memset(edge->hits, 0, sizeof(edge->hits));
            edge->from = from_node;
            edge->to = to_node;
            ++ctx.b.num_edge;
        }
        ++edge->hits[vctr_idx];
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
bcpid_alloc_pmc(bcpid *b, const std::string &name)
{
    // parse stripped key value pairs
    std::unordered_map<std::string, std::string> pctr_args;
    bcpid_phys_counter::args bcpid_args {};
    if (!bcpid_parse_conf_entry(name, bcpid_args, pctr_args)) {
        WARNING("Invalid configuration \"%s\"", name.c_str());
        errno = EINVAL;
        return -1;
    }

    std::unique_ptr<bcpid_phys_counter_spec> pctr_spec =
        bcpid_construct_phys_counter_spec(pctr_args);

    if (!pctr_spec) {
        WARNING("Invalid configuration \"%s\"", name.c_str());
        errno = EINVAL;
        return -1;
    }

    // ban duplicate counters
    for (const auto &c : b->phys_ctrs) {
        if (c && c->spec->get_name() == pctr_spec->get_name()) {
            WARNING("counter \"%s\" is already allocated",
                pctr_spec->get_name().c_str());
            errno = EEXIST;
            return -1;
        }
    }

    const auto pctr_idx = bcpid_find_free_phys_counter_idx(*b);
    if (pctr_idx == -1) {
        errno = ENOMEM;
        return -1;
    }

    // get virtual counter specs
    const auto &vctr_specs = pctr_spec->get_children();

    std::vector<std::unique_ptr<bcpid_virt_counter>> vctrs;
    std::vector<size_t> vctr_indices;

    if (!bcpid_alloc_virt_counter_entries(vctr_specs.size(), *b,
            vctr_indices)) {
        WARNING("Out of free entries for virtual counters of \"%s\"",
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
        assert(b->virt_ctrs[vidx] == nullptr);
        b->virt_ctrs[vidx] = vctr.get();

        // transfer ownership to vctrs array
        vctrs.push_back(std::move(vctr));
    }

    b->phys_ctrs[pctr_idx] = std::make_unique<bcpid_phys_counter>(pctr_idx,
        bcpid_args, std::move(pctr_spec), std::move(vctrs));
    bcpid_phys_counter *pctr = b->phys_ctrs[pctr_idx].get();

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
    for (int i = 0; i < b->num_cpu; ++i) {
        bcpid_pmc_cpu *cpu = &b->pmc_cpus[i];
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
        b->pmcid_to_phys_counter.emplace(pmc_id, pctr);

        status = pmc_start(pmc_id);
        if (status < 0) {
            PERROR("pmc_start");
            goto fail;
        }
    }
    return status;

fail:
    bcpid_release_pmc(b, pctr);
    return status;
}

void
bcpid_update_adaptive(bcpid *b)
{
    for (std::size_t i = 0; i < b->phys_ctrs.size(); ++i) {
        const bcpid_phys_counter *ctr = b->phys_ctrs[i].get();

        // Ignore invalid or fixed sample rate counters
        if (!ctr || ctr->bcpid_args.sample_ratio == 0) {
            continue;
        }

        for (int j = 0; j < b->num_cpu; ++j) {
            int status;
            bcpid_pmc_cpu *cpu = &b->pmc_cpus[j];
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
bcpid_parse_config(bcpid *b)
{
    const char *conf_name;
    char default_conf_name[128];

    if (!b->config_file.empty()) {
        conf_name = b->config_file.c_str();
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
        ERROR("Could not open configuration file '%s'", conf_name);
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
        ERROR("No active counters!");
        errno = ENOENT;
        fclose(file);
        return -1;
    }

    return 0;
}

static void
bcpid_setup_pmc(bcpid *b)
{
    int status;

    b->kevent_in_size = 0;
    b->kevent_out_size = BCPID_KEVENT_MAX_BATCH_SIZE;

    b->num_cpu = pmc_ncpu();
    if (b->num_cpu < 1 || b->num_cpu > BCPID_MAX_CPU) {
        PERROR("pmc_ncpu");
        exit(EX_OSERR);
    }

    b->selfpid = getpid();
    b->procstat = procstat_open_sysctl();
    if (!b->procstat) {
        PERROR("procstat_open_sysctl");
        exit(EX_OSERR);
    }

    status = pipe(b->pipefd);
    if (status < 0) {
        PERROR("pipe");
        exit(EX_OSERR);
    }

    status = pipe2(b->non_block_pipefd, O_NONBLOCK);
    if (status < 0) {
        PERROR("pipe2");
        exit(EX_OSERR);
    }

    status = pmc_configure_logfile(b->pipefd[1]);
    if (status < 0) {
        PERROR("pmc_configure_logfile");
        exit(EX_OSERR);
    }

    b->pmclog_handle = pmclog_open(b->non_block_pipefd[0]);
    if (!b->pmclog_handle) {
        PERROR("pmclog_open");
        exit(EX_OSERR);
    }

    bcpid_register_handlers(b);

    b->kqueue_fd = kqueue();
    if (b->kqueue_fd < 0) {
        PERROR("kqueue");
        exit(EX_OSERR);
    }

    bcpid_kevent_set(b, b->non_block_pipefd[0], EVFILT_READ, EV_ADD, 0, 0, 0);

    bcpid_kevent_set(b, BCPID_TIMER_MAGIC, EVFILT_TIMER, EV_ADD, 0,
        BCPID_INTERVAL, 0);
    bcpid_kevent_set(b, SIGTERM, EVFILT_SIGNAL, EV_ADD, 0, 0, 0);
    bcpid_kevent_set(b, SIGINT, EVFILT_SIGNAL, EV_ADD, 0, 0, 0);
    bcpid_kevent_set(b, SIGHUP, EVFILT_SIGNAL, EV_ADD, 0, 0, 0);
    bcpid_kevent_set(b, SIGINFO, EVFILT_SIGNAL, EV_ADD, 0, 0, 0);

    status = pthread_create(&b->pmclog_forward_thr, 0, bcpid_pmclog_thread_main,
        b);
    if (status != 0) {
        ERROR("pthread_create: %s", strerror(status));
        exit(EX_OSERR);
    }

    status = bcpid_parse_config(b);
    if (status != 0) {
        PERROR("bcpid_parse_config");
        exit(EX_OSERR);
    }

    b->first_callchain = false;
}

/*
 * PMCLOG event dispatcher
 */
static int
bcpid_handle_pmclog(bcpid *b)
{
    struct pmclog_ev ev;
    int status = 0;
    for (;;) {
        pmclog_read(b->pmclog_handle, &ev);
        if (ev.pl_state != PMCLOG_OK) {
            if (ev.pl_state != PMCLOG_REQUIRE_DATA) {
                const char *state_name = g_bcpid_pmclog_state_name[ev.pl_state];
                ERROR("pmclog broken: %s", state_name);
                status = -1;
                errno = EINVAL;
            }
            break;
        }

        bcpid_pmclog_event *bpev = &b->pmclog_events[ev.pl_type];
        ++bpev->num_fire;

        bcpid_event_handler handler = bpev->handler;

        if (handler) {
            handler(b, &ev);
        }
    }
    return status;
}

static void
bcpid_print_stats(bcpid *b)
{
    INFO("Statistics:");
    INFO("\t%ld processes", b->pid_to_program.size());

    INFO("\t%ld objects", b->path_to_object.size());
    INFO("\t%d nodes", b->num_node);
    INFO("\t%d edges", b->num_edge);
    for (int i = 0; i < bcpid_debug_counter_max; ++i) {
        INFO("\t%s: %ld", g_bcpid_debug_counter_name[i], b->debug_counter[i]);
    }

    INFO("Active physical counters:");
    for (std::size_t i = 0; i < b->phys_ctrs.size(); ++i) {
        const bcpid_phys_counter *c = b->phys_ctrs[i].get();
        if (!c) {
            continue;
        }

        INFO("\t%s sample_rate=%u sample_ratio=%u %lu",
            c->spec->get_name().c_str(), c->bcpid_args.sample_rate,
            c->bcpid_args.sample_ratio, c->hits);
    }
}

void
bcpid_collect_struct_stat(bcpid *b, bcpid_statistics *s)
{
    s->num_edge = b->num_edge;
    s->num_node = b->num_node;
    s->num_object = b->path_to_object.size();
    s->num_program = b->pid_to_program.size();
    s->num_object_hash = b->object_hash_cache.size();
}

static uint64_t
tv_to_usec(const struct timeval *r)
{
    uint64_t t = 0;

    t += r->tv_usec;
    t += r->tv_sec * 1000000;

    return t;
}

/*
 * Periodically run piece of code. See BCPID_INTERVAL for period.
 * Currently it collects performance metrics of daemon, and
 * save sample data to disk if they become too big.
 */
static void
bcpid_handle_timer(bcpid *b)
{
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

    getrusage(RUSAGE_SELF, &r);

    new_time = tv_to_usec(&r.ru_utime) + tv_to_usec(&r.ru_stime);
    old_time = tv_to_usec(&r_prev.ru_utime) + tv_to_usec(&r_prev.ru_stime);
    time_diff = new_time - old_time;

    pid_err = time_diff - (1000LL * BCPID_INTERVAL * b->target_cpu) / 100;

    /*
     * Negative errors tend to be smaller than positive errors.  We
     * can compensate for this skew by multiplying negative values
     * and dividing positive values by a small integer constant.
     */
    pid_err = (pid_err < 0) ? (pid_err * PID_Ks) : (pid_err / PID_Ks);

    pid_out = pid_err * PID_Kp + pid_int * PID_Ki +
        (pid_deriv - pid_err) * PID_Kd;
    pid_out /= (PID_DIVIDER * PID_GAIN);

    INFO("pid_int %ld pid_deriv %ld time_diff %ld pid_err %ld pid_out %ld",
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
    for (std::size_t i = 0; i < b->phys_ctrs.size(); ++i) {
        const bcpid_phys_counter *ctr = b->phys_ctrs[i].get();

        // Ignore invalid or fixed sample rate counters
        if (!ctr || ctr->bcpid_args.sample_ratio == 0) {
            continue;
        }

        sample_total += ctr->bcpid_args.sample_ratio;
    }

    for (std::size_t i = 0; i < b->phys_ctrs.size(); ++i) {
        bcpid_phys_counter *ctr = b->phys_ctrs[i].get();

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
        DEBUG("Update sample rate");
        bcpid_update_adaptive(b);
    }

    pid_old = pid_out;

    if (verbose && ((timer_counter++ % 60) == 0)) {
        status = getrusage(RUSAGE_SELF, &r);
        if (status != 0) {
            PERROR("getrusage");
            abort();
        }

        new_time = tv_to_usec(&r.ru_utime) + tv_to_usec(&r.ru_stime);
        old_time = tv_to_usec(&r_old.ru_utime) + tv_to_usec(&r_old.ru_stime);
        time_diff = new_time - old_time;

        r_old = r;

        INFO("Memory Max RSS %lu MiB, CPU %lu ms", r.ru_maxrss / 1024,
            time_diff / 1000);
    }

    bcpid_collect_struct_stat(b, &stats);
    if (stats.num_edge > b->edge_collect_threshold ||
        stats.num_node > b->node_collect_threshold) {
        INFO("saving...");
        // always flush = false
        // we are over the limit but can keep going
        // mostly more mem consumption anyway
        bcpid_save(b);
    }

    if (stats.num_object_hash > b->object_hash_collect_threshold) {
        b->object_hash_cache.clear();
    }
}

static void
bcpid_shutdown(bcpid *b)
{
    if (b->pmclog_handle) {
        pmclog_close(b->pmclog_handle);
        b->pmclog_handle = nullptr;

        /* Kernel returns EINVAL when no logfile was configured. */
        int status = pmc_configure_logfile(-1);
        if (status < 0 && errno != EINVAL) {
            PERROR("pmc_configure_logfile");
        }
    }

    bcpid_release_all(b);
}

static void
bcpid_report(bcpid *b)
{
    for (int i = 0; i < b->num_pmclog_event; ++i) {
        bcpid_pmclog_event *spec = &b->pmclog_events[i];
        if (!spec->name) {
            continue;
        }
        INFO("%s fired %lu times", spec->name, spec->num_fire);
    }

    bcpid_report_pmc_ctr(b);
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
                    pmc_name_of_capability((enum pmc_caps)(1 << j)));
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

static void
bcpid_main_loop(bcpid *b)
{
    while (!b->g_quit) {
        int r = kevent(b->kqueue_fd, b->kevent_in_batch.data(),
            b->kevent_in_size, b->kevent_out_batch.data(), b->kevent_out_size,
            0);
        b->kevent_in_size = 0;
        if (r < 0) {
            PERROR("kqueue");
            break;
        }

        for (int i = 0; i < r; ++i) {
            struct kevent *ke = &b->kevent_out_batch[i];
            if (ke->filter == EVFILT_READ) {
                if (ke->ident == (unsigned long)b->non_block_pipefd[0]) {
                    if (bcpid_handle_pmclog(b) != 0) {
                        bcpid_save(b);
                        b->g_quit = 1;
                    }
                }
            }

            if (ke->filter == EVFILT_TIMER) {
                if (ke->ident == BCPID_TIMER_MAGIC) {
                    bcpid_handle_timer(b);
                }
            }

            if (ke->filter == EVFILT_SIGNAL) {
                if (ke->ident == SIGTERM || ke->ident == SIGINT) {
                    INFO("Received SIGTERM");
                    bcpid_save(b);
                    b->g_quit = 1;
                }
                if (ke->ident == SIGHUP) {
                    INFO("Received SIGHUP");
                    if (bcpid_save(b) == 0) {
                        // if we can't save the file
                        // abort the reload and run with
                        // old counters to not lose any
                        // data
                        bcpid_release_all(b);
                        if (bcpid_parse_config(b) != 0) {
                            b->g_quit = 1;
                        }
                    }
                }
                if (ke->ident == SIGINFO) {
                    bcpid_print_stats(b);
                }
            }
        }
    }
}

static void
usage()
{
    fprintf(stderr,
        "Usage: bcpid [-c config] [-o dir]\n"
        "\t-L            List PMCs\n"
        "\t-a %%cpu      Target CPU usage (default: 5%%)\n"
        "\t-c config     Configuration file\n"
        "\t-f            Foreground\n"
        "\t-h            Help\n"
        "\t-o dir        Output directory\n"
        "\t-l logfile    Log bcpi daemon\n"
        "\t-v            Verbose\n");
}

static int
bcpid_parse_options(bcpid *b, int argc, const char *argv[])
{
    int opt;
    struct stat s;

    b->config_file = "";
    b->default_output_dir = BCPID_OUTPUT_DIRECTORY;
    b->target_cpu = 5;
    b->edge_collect_threshold = BCPID_EDGE_GC_THRESHOLD;
    b->node_collect_threshold = BCPID_NODE_GC_THRESHOLD;
    b->object_hash_collect_threshold = BCPID_OBJECT_HASH_GC_THRESHOLD;

    while ((opt = getopt(argc, (char **)argv, "Lc:fho:l:a:v")) != -1) {
        switch (opt) {
        case 'L': {
            bcpid_print_pmcs();
            exit(EX_OK);
        }
        case 'a': {
            b->target_cpu = atoi(optarg);
            break;
        }
        case 'c': {
            b->config_file = optarg;
            break;
        }
        case 'f': {
            foreground = true;
            break;
        }
        case 'h': {
            usage();
            exit(EX_OK);
        }
        case 'o': {
            b->default_output_dir = optarg;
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
            if (verbose + BCPID_DEFAULT_LOG_LEVEL < LEVEL_DEBUG)
                verbose++;
            Debug_SetLevel(
                static_cast<LOG_LEVEL>(BCPID_DEFAULT_LOG_LEVEL + verbose));
            break;
        }
        default:
            usage();
            exit(EX_USAGE);
        }
    }

    if (!verbose) {
        /*
         * XXX: Hack since we get lots of errors in libpmcstat, but
         * this also hides some important errors!
         */
        err_set_file(fopen("/dev/null", "w"));
    }

    if (stat(b->default_output_dir.c_str(), &s) == -1) {
        PERROR("stat");
        WARNING("Please create directory %s", b->default_output_dir.c_str());
        return -1;
    }
    if (!S_ISDIR(s.st_mode)) {
        ERROR("%s is not a directory", b->default_output_dir.c_str());
        return -1;
    }

    INFO("Default sampling rate is %d", BCPID_DEFAULT_COUNT);

    return 0;
}

int
main(int argc, const char *argv[])
{
    bcpid b = bcpid();

    /*
     * pmc ids init to 0, which collides with the first allocated
     * pmc_id.
     */
    for (auto &cpu : b.pmc_cpus) {
        for (auto &pmc_id : cpu.pmcs) {
            pmc_id = PMC_ID_INVALID;
        }
    }

    struct sigaction sa;

    /*
     * Ignore SIGTERM, SIGINT and SIGHUP that will be handled in the kevent
     * loop.  SIGTERM and SIGINT will gracefully exit saving all state,
     * while SIGHUP allows the user to reload the configuration file.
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

    ret = bcpid_parse_options(&b, argc, argv);
    if (ret != 0) {
        exit(EX_OSERR);
    }

    if (!foreground) {
        pid_t p = fork();
        if (p < 0) {
            PERROR("fork");
            exit(EX_OSERR);
        }
        if (p != 0)
            exit(EX_OK);
        Debug_Detach();
    }

    bcpid_setup_pmc(&b);
    bcpid_main_loop(&b);
    bcpid_shutdown(&b);
    bcpid_report(&b);

    return EX_OK;
}
