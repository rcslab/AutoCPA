#include <sys/types.h>

#include <dev/hwpmc/hwpmc_ibs.h>

#include <cassert>
#include <cerrno>
#include <pmc.h>
#include <pmclog.h>

#include "debug.hh"
#include "util.hh"

namespace util {

int
process_callchain_hdr(const struct pmclog_ev_callchain &cc,
    struct pmc_callchain_hdr_info &info)
{
    const int chain_len = cc.pl_npc;

    if (chain_len <= 0) {
        errno = EINVAL;
        return -1;
    }

    /* clear all values */
    memset(&info, 0, sizeof(info));
    info.ibs_off = -1L;
    info.callchain_off = -1L;

    if (!(cc.pl_cpuflags & PMC_CC_F_MULTIPART)) {
        // legacy header, pure callchain
        info.callchain_off = 0;
        info.callchain_len = cc.pl_npc;
        return 0;
    }

    // multipart header
    const uint8_t *hdr = reinterpret_cast<const uint8_t *>(&cc.pl_pc[0]);

    // make sure they divide nicely
    static_assert(
        PMC_MULTIPART_HEADER_LENGTH % sizeof(pmclog_ev_callchain::pl_pc[0]) ==
        0);
    int cur_offset = PMC_MULTIPART_HEADER_LENGTH /
        sizeof(pmclog_ev_callchain::pl_pc[0]);

    for (int i = 0; i < PMC_MULTIPART_HEADER_ENTRIES; i++) {
        const uint8_t type = hdr[2 * i];
        const uint8_t len = hdr[2 * i + 1];

        if (cur_offset + len > chain_len) {
            errno = EINVAL;
            return -1;
        }

        int *o_off = nullptr;
        size_t *o_len = nullptr;

        switch (type) {
        case PMC_CC_MULTIPART_IBS_OP: {
            /*
             * The kernel always emits a full frame
             * (PMC_MPIDX_OP_MAX qwords) and consumers
             * decode at kernel-defined offsets, so a
             * shorter section is malformed and unsafe
             * to decode.
             */
            if (len < PMC_MPIDX_OP_MAX) {
                WARNING("IBS OP section too short (%u qwords).", len);
                errno = EINVAL;
                return -1;
            }
            info.ibs_type = PMC_CC_MULTIPART_IBS_OP;
            o_off = &info.ibs_off;
            o_len = &info.ibs_len;
            break;
        }

        case PMC_CC_MULTIPART_IBS_FETCH: {
            if (len < PMC_MPIDX_FETCH_MAX) {
                WARNING("IBS fetch section too short (%u qwords).", len);
                errno = EINVAL;
                return -1;
            }
            info.ibs_type = PMC_CC_MULTIPART_IBS_FETCH;
            o_off = &info.ibs_off;
            o_len = &info.ibs_len;
            break;
        }

        case PMC_CC_MULTIPART_NONE: {
            if (len != 0) {
                WARNING("Non zero length end tag.");
                errno = EINVAL;
                return -1;
            }
            break;
        }

        default: {
            /*
             * Unknown type might change how the rest of
             * the buffer shall be interpreted, so refuse
             * the event rather than guess.
             *
             * This also includes
             * PMC_CC_MULTIPART_CALLCHAIN, which is defined
             * in the ABI but never emitted and has no
             * specified semantics yet.
             */
            WARNING("Unknown type in multipart header - %d.", type);
            errno = EINVAL;
            return -1;
        }
        }

        if (o_off != nullptr) {
            // populate if we have something to read
            if (*o_off >= 0) {
                WARNING("Duplicate entry for type %d.", type);
                errno = EINVAL;
                return -1;
            }

            if (len == 0) {
                WARNING("Unsupported zero length entry for type %d.", type);
                errno = EINVAL;
                return -1;
            }

            assert(o_len != nullptr);
            *o_off = cur_offset;
            *o_len = len;
        }

        cur_offset += len;

        if (type == PMC_CC_MULTIPART_NONE) {
            break;
        }
    }

    /* Sanity check that all fields are present in
     * the header. In this case, when header parsing
     * is complete with out error, we should have an offset to the
     * ibs structure (until
     * PMC_CC_MULTIPART_CALLCHAIN is fixed upstream)
     */
    if (info.ibs_off >= 0) {
        /*
         * Currently the callchain is always
         * placed after the ibs section instead
         * of using PMC_CC_MULTIPART_CALLCHAIN
         * so construct it
         */
        if (info.callchain_off > 0) {
            errno = EINVAL;
            return -1;
        }
        info.callchain_off = cur_offset;
        info.callchain_len = cc.pl_npc - cur_offset;
    }
    return 0;
}

}