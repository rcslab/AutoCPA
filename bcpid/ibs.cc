#include <sys/types.h>
#include <sys/pmc.h>

#include <dev/hwpmc/hwpmc_ibs.h>

#include <cassert>
#include <cstddef>

#include "bcpid.hh"
#include "ibs.hh"
#include "util.hh"

namespace ibs {

struct op_frame {
    uintfptr_t op_ctl;     // PMC_MPIDX_OP_CTL         (0) -> IBS_OP_CTL
    uintfptr_t op_rip;     // PMC_MPIDX_OP_RIP         (1) -> IBS_OP_RIP
    uintfptr_t op_data1;   // PMC_MPIDX_OP_DATA        (2) -> IBS_OP_DATA
    uintfptr_t op_data2;   // PMC_MPIDX_OP_DATA2       (3) -> IBS_OP_DATA2
    uintfptr_t op_data3;   // PMC_MPIDX_OP_DATA3       (4) -> IBS_OP_DATA3
    uintfptr_t dc_lin_ad;  // PMC_MPIDX_OP_DC_LINADDR  (5) -> IBS_OP_DC_LINADDR
    uintfptr_t dc_phys_ad; // PMC_MPIDX_OP_DC_PHYSADDR (6) -> IBS_OP_DC_PHYSADDR
    uintfptr_t br_target;  // PMC_MPIDX_OP_TGT_RIP     (7) -> IBS_TGT_RIP
    uintfptr_t
        op_data4;       // PMC_MPIDX_OP_DATA4       (8) -> IBS_OP_DATA4 (Zen 4+)
    uintfptr_t op_ctl2; // PMC_MPIDX_OP_CTL2        (9) -> IBS_OP_CTL2 (Zen 6+)
};

struct fetch_frame {
    uintfptr_t fetch_ctl;    // PMC_MPIDX_FETCH_CTL      (0) -> IBS_FETCH_CTL
    uintfptr_t fetch_extctl; // PMC_MPIDX_FETCH_EXTCTL   (1) -> IBS_FETCH_EXTCTL
    uintfptr_t
        fetch_lin_ad; // PMC_MPIDX_FETCH_LINADDR  (2) -> IBS_FETCH_LINADDR
    uintfptr_t
        fetch_phys_ad;     // PMC_MPIDX_FETCH_PHYSADDR (3) -> IBS_FETCH_PHYSADDR
    uintfptr_t fetch_ctl2; // PMC_MPIDX_FETCH_CTL2     (4) -> IBS_FETCH_CTL2
                           // (Zen 6+)
};

typedef bool (*handler)(const uintfptr_t *frame, size_t len, const void *ctx);

struct bitfield_handler_context {
    size_t offset;
    uintfptr_t mask;
    uintfptr_t val;
};

static bool
bitfield_handler(const uintfptr_t *frame, size_t len, const void *_ctx)
{
    assert(frame != nullptr && _ctx != nullptr);
    const auto *ctx = static_cast<const struct bitfield_handler_context *>(
        _ctx);
    if (ctx->offset >= len) {
        return false;
    }

    return (frame[ctx->offset] & ctx->mask) == ctx->val;
}

#define QWORD_OFFSET(type, member) (offsetof(type, member) / sizeof(uintfptr_t))

/*
 * ensure that frames mirror the kernel's ibs multipart layout
 */
static_assert(sizeof(op_frame) / sizeof(uintfptr_t) == PMC_MPIDX_OP_MAX);
static_assert(QWORD_OFFSET(op_frame, op_ctl) == PMC_MPIDX_OP_CTL);
static_assert(QWORD_OFFSET(op_frame, op_rip) == PMC_MPIDX_OP_RIP);
static_assert(QWORD_OFFSET(op_frame, op_data1) == PMC_MPIDX_OP_DATA);
static_assert(QWORD_OFFSET(op_frame, op_data2) == PMC_MPIDX_OP_DATA2);
static_assert(QWORD_OFFSET(op_frame, op_data3) == PMC_MPIDX_OP_DATA3);
static_assert(QWORD_OFFSET(op_frame, dc_lin_ad) == PMC_MPIDX_OP_DC_LINADDR);
static_assert(QWORD_OFFSET(op_frame, dc_phys_ad) == PMC_MPIDX_OP_DC_PHYSADDR);
static_assert(QWORD_OFFSET(op_frame, br_target) == PMC_MPIDX_OP_TGT_RIP);
static_assert(QWORD_OFFSET(op_frame, op_data4) == PMC_MPIDX_OP_DATA4);
static_assert(QWORD_OFFSET(op_frame, op_ctl2) == PMC_MPIDX_OP_CTL2);

static_assert(sizeof(fetch_frame) / sizeof(uintfptr_t) == PMC_MPIDX_FETCH_MAX);
static_assert(QWORD_OFFSET(fetch_frame, fetch_ctl) == PMC_MPIDX_FETCH_CTL);
static_assert(
    QWORD_OFFSET(fetch_frame, fetch_extctl) == PMC_MPIDX_FETCH_EXTCTL);
static_assert(
    QWORD_OFFSET(fetch_frame, fetch_lin_ad) == PMC_MPIDX_FETCH_LINADDR);
static_assert(
    QWORD_OFFSET(fetch_frame, fetch_phys_ad) == PMC_MPIDX_FETCH_PHYSADDR);
static_assert(QWORD_OFFSET(fetch_frame, fetch_ctl2) == PMC_MPIDX_FETCH_CTL2);

// IBS_OP constants
static constexpr bitfield_handler_context CTX_OP_INSTS = {
    QWORD_OFFSET(op_frame, op_ctl), 0x0, 0x0
};
static constexpr bitfield_handler_context CTX_OP_DC_MISS = {
    QWORD_OFFSET(op_frame, op_data3), 1ULL << 7, 1ULL << 7
};
static constexpr bitfield_handler_context CTX_OP_L2_MISS = {
    QWORD_OFFSET(op_frame, op_data3), 1ULL << 20, 1ULL << 20
};

static const std::unordered_map<std::string_view,
    std::tuple<handler, const void *>>
    OP_HANDLER_MAP = {
        { "insts", { bitfield_handler, &CTX_OP_INSTS } },
        { "dc_miss", { bitfield_handler, &CTX_OP_DC_MISS } },
        { "l2_miss", { bitfield_handler, &CTX_OP_L2_MISS } },
    };

class op_virt_counter_spec final : public bcpid_virt_counter_spec {
    DISABLE_COPY_MOVE(op_virt_counter_spec);

private:
    std::string name;
    std::string label;
    bcpid_virt_counter_spec_context *context;
    handler h;
    const void *h_ctx;

public:
    const std::string &get_name() const override { return name; }

    const std::string &get_label() const override { return label; }

    bool process(const uint64_t *frame, size_t len) const
    {
        return this->h(frame, len, this->h_ctx);
    }

    bcpid_virt_counter_spec_context *get_context() const override
    {
        return context;
    }

    void set_context(bcpid_virt_counter_spec_context *val) override
    {
        context = val;
    }

    op_virt_counter_spec() = delete;

    explicit op_virt_counter_spec(const std::string &_name,
        const std::string &_label, handler _h, const void *_h_ctx)
        : name(_name)
        , label(_label)
        , context(nullptr)
        , h(_h)
        , h_ctx(_h_ctx)
    {
    }

    ~op_virt_counter_spec() = default;
};

class op_phys_counter_spec final : public bcpid_phys_counter_spec {
    DISABLE_COPY_MOVE(op_phys_counter_spec);

private:
    std::string name;
    std::vector<std::unique_ptr<bcpid_virt_counter_spec>> children;

public:
    int process_callchain(const struct pmclog_ev_callchain &cc,
        struct bcpid_callchain_context &ctx) override
    {
        struct util::pmc_callchain_hdr_info hdr_info;
        int status = util::process_callchain_hdr(cc, hdr_info);
        if (status != 0) {
            return status;
        }

        if (hdr_info.ibs_off < 0 ||
            hdr_info.ibs_type != PMC_CC_MULTIPART_IBS_OP) {
            // not IBS or not OP ??
            errno = EINVAL;
            return -1;
        }

        const uintfptr_t *frame = &cc.pl_pc[hdr_info.ibs_off];
        const size_t frame_len = hdr_info.ibs_len;

        if ((frame[QWORD_OFFSET(op_frame, op_data1)] &
                IBS_OP_DATA_RIPINVALID) != 0) {
            errno = ENOENT;
            return -1;
        }

        const uintfptr_t leaf_pc = frame[QWORD_OFFSET(op_frame, op_rip)];
        const uintfptr_t *callchain = &cc.pl_pc[hdr_info.callchain_off];

        for (const auto &child : children) {
            const op_virt_counter_spec *vspec =
                static_cast<op_virt_counter_spec *>(child.get());
            if (vspec->process(frame, frame_len)) {
                bcpid_thread_add_callchain_event(*vspec, leaf_pc, callchain,
                    hdr_info.callchain_len, ctx);
            }
        }

        return 0;
    }

    const std::vector<std::unique_ptr<bcpid_virt_counter_spec>> &
    get_children() const override
    {
        return children;
    }

    const std::string &get_name() const override { return name; }

    bool is_fixed_rate() const override { return true; }

    bool needs_callchain() const override { return true; }

    op_phys_counter_spec() = delete;

    explicit op_phys_counter_spec(const std::string &_name,
        std::vector<std::unique_ptr<bcpid_virt_counter_spec>> _children)
        : name(_name)
        , children(std::move(_children))
    {
    }

    ~op_phys_counter_spec() { children.clear(); }
};

std::unique_ptr<bcpid_phys_counter_spec>
phys_counter_spec_factory::parse(
    const std::unordered_map<std::string, std::string> &args) const noexcept
{
    const auto ctr = args.find("counter");
    if (ctr == args.end() || ctr->second.empty()) {
        return nullptr;
    }

    const std::string &name = ctr->second;
    if (!name.starts_with("ibs-")) {
        // not an ibs counter
        return nullptr;
    }

    const std::string base = name.substr(0, name.find(','));
    if (base != "ibs-op") {
        // only support ibs-op for now but the machinery for ibs-fetch
        // is already implemented and just need to define events
        return nullptr;
    }

    const auto ev = args.find("ibs_events");
    if (ev == args.end() || ev->second.empty()) {
        return nullptr;
    }
    const std::string events = ev->second;

    const auto lb = args.find("ibs_labels");
    const std::vector<std::string> labels = lb != args.end() ?
        util::string_split(lb->second, ",") :
        std::vector<std::string> {};

    std::vector<std::unique_ptr<bcpid_virt_counter_spec>> children;
    std::size_t i = 0;
    for (const auto &raw_event : util::string_split(events, ",")) {
        const auto event = util::string_strip(raw_event);
        const auto it = OP_HANDLER_MAP.find(event);
        if (event.empty() || it == OP_HANDLER_MAP.end()) {
            // empty, misconfigured or unsupported event
            return nullptr;
        }

        // label defaults to the event name when missing or empty
        auto label = event;
        if (i < labels.size()) {
            const auto stripped = util::string_strip(labels[i]);
            if (!stripped.empty()) {
                label = stripped;
            }
        }
        i++;

        const auto &[h, h_ctx] = it->second;
        children.push_back(
            std::make_unique<op_virt_counter_spec>(base + "." + event, label, h,
                h_ctx));
    }

    return std::make_unique<op_phys_counter_spec>(name, std::move(children));
}

}