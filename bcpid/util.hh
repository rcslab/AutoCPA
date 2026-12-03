#pragma once

#include <cassert>
#include <charconv>
#include <pmclog.h>
#include <pthread.h>
#include <pthread_np.h>
#include <string>
#include <type_traits>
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

#if defined(__clang__)
#define CAPABILITY(x) __attribute__((capability(x)))
#define GUARDED_BY(x) __attribute__((guarded_by(x)))
#define REQUIRES(...) __attribute__((requires_capability(__VA_ARGS__)))
#define REQUIRES_SHARED(...) \
    __attribute__((requires_shared_capability(__VA_ARGS__)))
#define ACQUIRE(...) __attribute__((acquire_capability(__VA_ARGS__)))
#define ACQUIRE_SHARED(...) \
    __attribute__((acquire_shared_capability(__VA_ARGS__)))
#define RELEASE(...) __attribute__((release_capability(__VA_ARGS__)))
#define RELEASE_SHARED(...) \
    __attribute__((release_shared_capability(__VA_ARGS__)))
#define NO_LOCK_ANALYSIS __attribute__((no_thread_safety_analysis))
#else
#define CAPABILITY(x)
#define GUARDED_BY(x)
#define REQUIRES(...)
#define REQUIRES_SHARED(...)
#define ACQUIRE(...)
#define ACQUIRE_SHARED(...)
#define RELEASE(...)
#define RELEASE_SHARED(...)
#endif

namespace util {

struct pmc_callchain_hdr_info {
    // ibs info
    int ibs_off;
    size_t ibs_len;
    int ibs_type;

    // regular callchain (excluding PC)
    int callchain_off;
    size_t callchain_len;
};
static_assert(std::is_trivially_copyable_v<pmc_callchain_hdr_info>);
static_assert(std::is_standard_layout_v<pmc_callchain_hdr_info>);

int process_callchain_hdr(const struct pmclog_ev_callchain &cc,
    struct pmc_callchain_hdr_info &info);

static inline std::string
string_strip(const std::string &str, const std::string &chars = " \t\n\r\f\v")
{
    const size_t first = str.find_first_not_of(chars);
    if (first == std::string::npos) {
        return "";
    }
    const size_t last = str.find_last_not_of(chars);
    return str.substr(first, last - first + 1);
}

static inline std::vector<std::string>
string_split(const std::string &str, const std::string &delim)
{
    size_t last = 0;
    size_t next;
    std::vector<std::string> retval;

    while ((next = str.find(delim, last)) != std::string::npos) {
        retval.push_back(str.substr(last, next - last));
        last = next + delim.length();
    }

    retval.push_back(str.substr(last, -1));

    return retval;
}

static inline std::string
string_join(const std::vector<std::string> &vstr, const std::string &delim)
{
    std::string str = "";

    for (auto &c : vstr) {
        if (str.length() != 0)
            str += delim;
        str += c;
    }

    return str;
}

template <std::integral T>
    requires(!std::same_as<T, bool>)
static inline bool
string_to_int(std::string_view s, T &out, int base = 0)
{
    if ((base == 0 || base == 16) &&
        (s.starts_with("0x") || s.starts_with("0X"))) {
        s.remove_prefix(2);
        base = 16;
    } else if ((base == 0 || base == 2) &&
        (s.starts_with("0b") || s.starts_with("0B"))) {
        s.remove_prefix(2);
        base = 2;
    } else if ((base == 0 || base == 8) &&
        (s.starts_with("0o") || s.starts_with("0O"))) {
        s.remove_prefix(2);
        base = 8;
    } else if (base == 0) {
        base = 10;
    }

    auto [ptr, ec] = std::from_chars(s.data(), s.data() + s.size(), out, base);

    return ec == std::errc {} && ptr == s.data() + s.size();
}

}