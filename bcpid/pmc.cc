#include <sys/pmc.h>

#include <cassert>
#include <memory>

#include "bcpid.hh"
#include "pmc.hh"
#include "util.hh"

namespace pmc {

class virt_counter_spec final : public bcpid_virt_counter_spec {
    DISABLE_COPY_MOVE(virt_counter_spec);

private:
    std::string name;
    std::string label;
    bcpid_virt_counter_spec_context *context;

public:
    const std::string &get_name() const override { return name; }

    const std::string &get_label() const override { return label; }

    bcpid_virt_counter_spec_context *get_context() const override
    {
        return context;
    }

    void set_context(bcpid_virt_counter_spec_context *val) override
    {
        context = val;
    }

    virt_counter_spec() = delete;

    explicit virt_counter_spec(const std::string &_name,
        const std::string &_label)
        : name(_name)
        , label(_label)
        , context(nullptr)
    {
    }

    ~virt_counter_spec() = default;
};

class phys_counter_spec final : public bcpid_phys_counter_spec {
    DISABLE_COPY_MOVE(phys_counter_spec);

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

        if (hdr_info.ibs_off >= 0 || hdr_info.callchain_off < 0 ||
            hdr_info.callchain_len == 0) {
            // ibs data present for pmc counter??
            // or no callchain??
            errno = EINVAL;
            return -1;
        }

        // for pmc counters, skid pc is always the first element of
        // the callchain
        const uintfptr_t pc = cc.pl_pc[hdr_info.callchain_off];

        assert(this->children.size() == 1);
        bcpid_thread_add_callchain_event(*this->children[0], pc,
            &cc.pl_pc[hdr_info.callchain_off], hdr_info.callchain_len, ctx);

        return 0;
    }

    const std::vector<std::unique_ptr<bcpid_virt_counter_spec>> &
    get_children() const override
    {
        return children;
    }

    const std::string &get_name() const override { return name; }

    bool is_fixed_rate() const override { return false; }

    bool needs_callchain() const override { return false; }

    phys_counter_spec() = delete;

    explicit phys_counter_spec(const std::string &_name,
        std::vector<std::unique_ptr<bcpid_virt_counter_spec>> _children)
        : name(_name)
        , children(std::move(_children))
    {
    }

    ~phys_counter_spec() { children.clear(); }
};

/*
 * phys_counter_spec_factory
 */

std::unique_ptr<bcpid_phys_counter_spec>
phys_counter_spec_factory::parse(
    const std::unordered_map<std::string, std::string> &args) const noexcept
{
    const auto counter = args.find("counter");
    if (counter == args.end() || counter->second.empty()) {
        return nullptr;
    }
    const std::string &name = counter->second;

    if (name.starts_with("ibs-")) {
        // ibs stuff, don't belong here
        return nullptr;
    }

    // label defaults to counter name when missing or empty
    std::string lbl = name;
    const auto label = args.find("label");
    if (label != args.end() && !label->second.empty()) {
        lbl = label->second;
    }

    std::vector<std::unique_ptr<bcpid_virt_counter_spec>> children;
    children.push_back(std::make_unique<virt_counter_spec>(name, lbl));

    return std::make_unique<phys_counter_spec>(name, std::move(children));
}

}
