#pragma once
#include <sys/param.h>
#include <sys/queue.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <sys/user.h>

#include <libprocstat.h>
#include <memory_resource>
#include <mutex>
#include <semaphore>
#include <string>
#include <sysexits.h>
#include <unordered_map>

#include "../libbcpi/libbcpi.hh"
#include "BS_thread_pool.hpp"
#include "bcpid.hh"
#include "debug.hh"
#include "util.hh"

static constexpr LOG_LEVEL BCPID_DEFAULT_LOG_LEVEL = LEVEL_WARN;
static_assert(BCPID_DEFAULT_LOG_LEVEL >= LEVEL_ERROR &&
    BCPID_DEFAULT_LOG_LEVEL < LEVEL_MAX);

// main + 4 workers in total by default
// this worker pool exclusively handles callchain events
static constexpr unsigned int BCPI_DEFAULT_THREAD_POOL_COUNT = 4;

// how many callchain events does a job contain
// we want larger MAX_JOBS for buffering bursts
// but only medium-large BCPID_PMCLOG_MAX_EVENTS_PER_JOB
// to avoid accidentally serializing event processing
static constexpr size_t BCPID_PMCLOG_MAX_EVENTS_PER_JOB = 64;
static constexpr size_t BCPID_PMCLOG_EVENT_MAX_JOBS = 256;

// Special kqueue identifier for periodic timer
static constexpr unsigned int BCPID_TIMER_MAGIC = 0xbcd1d;

// Interval for running periodic tasks (garbage collect samples, for example)
#define BCPID_INTERVAL 1000

// Upper bound for number of event types that PMCLOG interface delivers
// Shouldn't require modification
#define BCPID_MAX_NUM_PMCLOG_EVENTS 32

// Max number of CPUs supported
#define BCPID_MAX_CPU 1024

// A hack to know the beginning of kernel inside address space
// of a process, since this information is not present in
// procstat API.
#define BCPID_KERN_BASE 0x7fff00000000UL

constexpr static pid_t BCPID_KERN_PID = -1;

// A writable directory to place compressed sample data
#define BCPID_OUTPUT_DIRECTORY "/var/tmp"

// Force sample data to be saved on disk and
// purged from main memory when number of call graph
// edges exceeds this number
static constexpr size_t BCPID_EDGE_GC_THRESHOLD = 200000;

// Force sample data to be saved on disk and
// purged from main memory when number of call graph
// nodes exceeds this number
static constexpr size_t BCPID_NODE_GC_THRESHOLD = 200000;

// Default sampling interval
#define BCPID_DEFAULT_COUNT 100000

// Number of kqueue events batched in a
// single kqueue call
#define BCPID_KEVENT_MAX_BATCH_SIZE 16

class bcpid_pc_node;
class bcpid_object;
struct bcpid;

// An edge in a call chain graph
struct bcpid_pc_edge {
    uint64_t hits[BCPI_MAX_NUM_COUNTER];
    bcpid_pc_node *from;
    bcpid_pc_node *to;
};

// A vertex in a call chain graph
class bcpid_pc_node {
    DISABLE_COPY_MOVE(bcpid_pc_node);
public:
    uint64_t value;
    uint64_t flag;
    bcpid_object *obj;
    uint64_t end_ctr[BCPI_MAX_NUM_COUNTER];

    // Map downstream node to the edge between nodes, where
    // counter numbers are actually stored
    std::pmr::unordered_map<bcpid_pc_node *, bcpid_pc_edge> incoming_edge_map;

    // Used during compression
    // -1 until assigned during save's first pass; the second pass
    // asserts that every index it dereferences was assigned
    int tmp_archive_node_index = -1;

    bcpid_pc_node() = delete;
    explicit bcpid_pc_node(std::pmr::memory_resource &mr)
        : value(0)
        , flag(0)
        , obj(nullptr)
        , end_ctr {}
        , incoming_edge_map(&mr)
    {
        incoming_edge_map.max_load_factor(0.75F);
        incoming_edge_map.reserve(16);
    }
};

// Represent a distinct object file (executable or dynamic library)
class bcpid_object {
    DISABLE_COPY_MOVE(bcpid_object);
public:
    std::string path;
    struct timespec last_modified;

    std::pmr::unordered_map<uint64_t, std::unique_ptr<bcpid_pc_node>>
        node_map;

    // Used during compression
    // -1 until assigned during save's first pass; the second pass
    // asserts that every index it dereferences was assigned
    int tmp_archive_object_index;

    bcpid_object() = delete;
    explicit bcpid_object(std::pmr::memory_resource &mr)
        : node_map(&mr)
        , tmp_archive_object_index(-1)
    {
        node_map.max_load_factor(0.75F);
        node_map.reserve(8192);
    }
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

// Represent a distinct process
struct bcpid_program {
    int pid;
    std::vector<bcpid_program_mapping> mappings;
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
    // counter interface
    // owned by the parent spec
    bcpid_virt_counter_spec *spec;

    std::unique_ptr<bcpid_virt_counter_spec_context> ctx;

    bcpid_virt_counter() = delete;
    explicit bcpid_virt_counter(unsigned int _idx,
        bcpid_virt_counter_spec *_spec)
        : idx(_idx)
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
    args bcpid_args;

    // phys counter interface
    std::unique_ptr<bcpid_phys_counter_spec> spec;

    // virt counters
    std::vector<std::unique_ptr<bcpid_virt_counter>> children;

    explicit bcpid_phys_counter(unsigned int _idx, const args &_args,
        std::unique_ptr<bcpid_phys_counter_spec> _spec,
        std::vector<std::unique_ptr<bcpid_virt_counter>> _children)
        : idx(_idx)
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

struct bcpid_statistics {
    int num_object;
    int num_program;
    int num_node;
    int num_edge;
};

// various debug counters
enum bcpid_thread_debug_counter {
    BCPID_DEBUG_THREAD_GETVMMAP_FAIL,
    BCPID_DEBUG_THREAD_GETPROCS_FAIL,
    BCPID_DEBUG_THREAD_CALLCHAIN_EVENTS,
    BCPID_DEBUG_THREAD_CALLCHAIN_SELF_FIRE,
    BCPID_DEBUG_THREAD_CALLCHAIN_FAIL_PROC_INIT,
    BCPID_DEBUG_THREAD_CALLCHAIN_FAIL_COUNTER_GONE,
    BCPID_DEBUG_THREAD_CALLCHAIN_FAIL_LEAF_PC_SKIP,
    BCPID_DEBUG_THREAD_CALLCHAIN_FAIL_PC_SKIP,
    BCPID_DEBUG_THREAD_CALLCHAIN_FAIL_CALLBACK,
    BCPID_DEBUG_EMPTY_MAPPING_PC,
    BCPID_DEBUG_PC_BEFORE_MAPPING,
    BCPID_DEBUG_PC_AFTER_MAPPING,
    BCPID_DEBUG_THREAD_COUNTER_MAX
};

class alignas(CACHE_LINE_SIZE) bcpid_thread_context final {
    DISABLE_COPY_MOVE(bcpid_thread_context);

public:
    const unsigned int tid;
    const bcpid &b;
    struct procstat *const procstat;
    std::pmr::unsynchronized_pool_resource pool;
    std::pmr::unordered_map<int, std::unique_ptr<bcpid_program>> proc_map;
    std::pmr::unordered_map<std::string, std::unique_ptr<bcpid_object>> obj_map;
    size_t num_node;
    size_t num_edge;
    std::array<unsigned long, BCPID_DEBUG_THREAD_COUNTER_MAX> debug_counters;

    static std::unique_ptr<bcpid_thread_context> create(unsigned int tid,
        const bcpid &b)
    {
        struct procstat *ps = procstat_open_sysctl();
        if (ps == nullptr) {
            return nullptr;
        }
        return std::make_unique<bcpid_thread_context>(tid, b, ps);
    }

    bcpid_thread_context() = delete;
    explicit bcpid_thread_context(unsigned int tid, const bcpid &b,
        struct procstat *ps)
        : tid(tid)
        , b(b)
        , procstat(ps)
        , proc_map(&pool)
        , obj_map(&pool)
        , num_node(0)
        , num_edge(0)
        , debug_counters {}
    {
        proc_map.max_load_factor(0.75F);
        obj_map.max_load_factor(0.75F);
        obj_map.reserve(8192);
        proc_map.reserve(8192);
    }

    ~bcpid_thread_context() { procstat_close(procstat); }
};

class alignas(CACHE_LINE_SIZE) bcpid_job_context final {
    DISABLE_COPY_MOVE(bcpid_job_context);

public:
    bcpid &b;
    size_t count;
    std::array<struct pmclog_ev, BCPID_PMCLOG_MAX_EVENTS_PER_JOB> evs;

    bcpid_job_context() = delete;
    explicit bcpid_job_context(bcpid &b)
        : b(b)
        , count(0)
        , evs {}
    {
    }
    ~bcpid_job_context() = default;
};

// contexts for callchain event and virt counters
struct bcpid_callchain_context {
    DISABLE_COPY_MOVE(bcpid_callchain_context);

public:
    bcpid_thread_context &td;
    pid_t pid;
    const bcpid_phys_counter &pctr;

    bcpid_callchain_context() = delete;
    explicit bcpid_callchain_context(bcpid_thread_context &_td, pid_t _pid,
        const bcpid_phys_counter &_pctr)
        : td(_td)
        , pid(_pid)
        , pctr(_pctr)
    {
    }
    ~bcpid_callchain_context() = default;
};

typedef int (*bcpid_sync_event_handler)(bcpid &, const struct pmclog_ev &);
typedef int (*bcpid_async_event_handler)(bcpid_thread_context &,
    const struct pmclog_ev &);

// Keep track of event received from PMCLOG interface
struct bcpid_pmclog_event {
    std::variant<std::monostate, bcpid_sync_event_handler,
        bcpid_async_event_handler>
        handler;
    uint64_t num_fire;
};

struct bcpid {
    bool foreground;
    int verbose;

    // pid of the daemon itself, to track self-sampling
    pid_t selfpid;

    int num_cpu;

    // have we received the first async event?
    // if so the kernel has completed its initial MAP_IN
    // so we can replay kernel objects
    bool initial_sync_events_done;

    void *pmclog_handle;

    int pmclog_pipe[2];
    int kqueue_fd;

    std::vector<std::unique_ptr<bcpid_thread_context>> thread_contexts;
    std::vector<std::unique_ptr<bcpid_job_context>> job_items;
    std::vector<bcpid_job_context *> free_job_items GUARDED_BY(
        *free_job_items_lock);
    std::unique_ptr<std::counting_semaphore<BCPID_PMCLOG_EVENT_MAX_JOBS>>
        free_job_items_sem;
    std::unique_ptr<std::mutex> free_job_items_lock;
    std::unique_ptr<BS::thread_pool<>> thread_pool;
    unsigned int thread_pool_size;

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

    size_t kevent_in_size;
    size_t kevent_out_size;
    std::array<struct kevent, BCPID_KEVENT_MAX_BATCH_SIZE> kevent_in_batch;
    std::array<struct kevent, BCPID_KEVENT_MAX_BATCH_SIZE> kevent_out_batch;

    std::unordered_map<pmc_id_t, bcpid_phys_counter *> pmcid_to_phys_counter;

    std::string config_file;
    std::string default_output_dir;
    unsigned int target_cpu;

    std::vector<bcpid_kernel_object> kernel_objects;

    size_t node_collect_threshold;
    size_t edge_collect_threshold;
};

// A routine to sort mappings according to their beginning address
// to facilitate binary search
// undefined behavior when mapping overlaps
static inline bool
bcpid_program_mapping_sort(const struct bcpid_program_mapping &me,
    const struct bcpid_program_mapping &other)
{
    return me.start < other.start;
}