// SPDX-License-Identifier: ISC
#pragma once
#include "MtkCoreApi.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

namespace mtkWclPhy {
// For an authorized BSS, WCL infers the current PHY from capability IEs.
// Preserve every other element, including RSN, country and neighbor reports.
inline unsigned family(const uint8_t *ie) {
    if (ie[0] == 45 || ie[0] == 61) return MTK_PHY_HT + 1;
    if (ie[0] == 191 || ie[0] == 192) return MTK_PHY_VHT + 1;
    if (ie[0] != 255 || !ie[1]) return 0;
    if (ie[2] == 35 || ie[2] == 36) return MTK_PHY_HE + 1;
    if (ie[2] == 106 || ie[2] == 108) return MTK_PHY_EHT + 1;
    return 0;
}

inline size_t copy(uint8_t *dst, const uint8_t *ies, size_t len, uint64_t association) {
    unsigned mode = uint8_t(association >> 48);
    if (mode >= MTK_ASSOC_PHY_A && mode <= MTK_ASSOC_PHY_G) mode = MTK_PHY_LEGACY + 1;
    if (!mode || mode >= MTK_PHY_EHT + 1) {
        if (dst) memcpy(dst, ies, len);
        return len;
    }
    size_t in = 0, out = 0;
    while (len - in >= 2) {
        const size_t total = 2u + ies[in + 1];
        if (total > len - in) break;
        if (family(ies + in) <= mode) {
            if (dst) memcpy(dst + out, ies + in, total);
            out += total;
        }
        in += total;
    }
    return out;
}
}
