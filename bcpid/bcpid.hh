#pragma once

#include <sys/pmc.h>

#include <memory>
#include <unordered_map>
#include <vector>

#define UNUSED [[maybe_unused]]

#define DISABLE_COPY_MOVE(name)             \
public:                                     \
    name(const name &) = delete;            \
    name &operator=(const name &) = delete; \
    name(name &&) = delete;                 \
    name &operator=(name &&) = delete;      \
                                            \
private:

#define INTERFACE(name)        \
    DISABLE_COPY_MOVE(name);   \
                               \
public:                        \
    virtual ~name() = default; \
                               \
protected:                     \
    name() = default;          \
                               \
private:

struct bcpid_virt_counter_spec_context;

class bcpid_virt_counter_spec {
    INTERFACE(bcpid_virt_counter_spec);

public:
    virtual const std::string &get_name() const = 0;

    virtual const std::string &get_label() const = 0;

    virtual bcpid_virt_counter_spec_context *get_context() const = 0;
    virtual void set_context(bcpid_virt_counter_spec_context *) = 0;
};

struct bcpid_callchain_context;

class bcpid_phys_counter_spec {
    INTERFACE(bcpid_phys_counter_spec);

public:
    virtual int process_callchain(const struct pmclog_ev_callchain &,
        struct bcpid_callchain_context &) = 0;
    virtual const std::vector<std::unique_ptr<bcpid_virt_counter_spec>> &
    get_children() const = 0;

    virtual const std::string &get_name() const = 0;
    virtual bool is_fixed_rate() const = 0;
    virtual bool needs_callchain() const = 0;
};

class bcpid_phys_counter_spec_factory {
    INTERFACE(bcpid_phys_counter_spec_factory);

public:
    virtual std::unique_ptr<bcpid_phys_counter_spec> parse(
        const std::unordered_map<std::string, std::string> &)
        const noexcept = 0;
};

void bcpid_add_callchain_event(const bcpid_virt_counter_spec &vspec,
    uintfptr_t leaf_pc, const uintfptr_t *callchain, size_t callchain_len,
    struct bcpid_callchain_context &ctx);