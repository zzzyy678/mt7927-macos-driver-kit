// SPDX-License-Identifier: ISC
#pragma once

#include "MtkPartialScan.h"
#include <string.h>

// Keep legal active and passive channels separate. Each high-band segment is
// bounded to three primaries so the live association can return home between them.
struct MtkNamedScanPlan {
    uint8_t primary[59]{};
    uint8_t ssid[32]{};
    uint8_t band = 0, length = 0, count = 0, activeCount = 0, offset = 0;

    bool prepare(const mtk_named_scan_request &request, const uint8_t *channels,
                 const uint32_t *flags, unsigned total, unsigned twoCount, bool dbdc,
                 uint64_t allowedSix) {
        *this = {};
        if (request.length > sizeof(ssid) || total > 48 || twoCount > total)
            return false;
        bool hasName = false;
        for (unsigned i = 0; i < request.length; ++i) hasName |= request.ssid[i] != 0;
        if (request.length && !hasName) return false;
        if (request.six) {
            const mtk_scan_channel_set empty{};
            if (!dbdc || (request.six >> 59) || (request.six & ~allowedSix) ||
                memcmp(&request.legacy, &empty, sizeof(empty)) || memcmp(&request.active, &empty, sizeof(empty)))
                return false;
            band = 3;
            for (unsigned i = 0; i < 59; ++i)
                if (request.six & (uint64_t(1) << i)) primary[count++] = uint8_t(1 + 4*i);
        } else {
            for (unsigned b = 0; b < 2; ++b)
                for (unsigned i = 0; i < 32; ++i)
                    if (request.active.bits[b][i] & ~request.legacy.bits[b][i]) return false;
            uint8_t passive[48]{};
            unsigned passiveCount = 0;
            mtk_scan_channel_set included{};
            for (unsigned i = 0; i < total; ++i) {
                const unsigned currentBand = i < twoCount ? 1 : 2;
                const uint8_t ch = channels[i];
                if (!mtk_scan_has(&request.legacy, currentBand, ch)) continue;
                if ((band && band != currentBand) || (currentBand == 2 && !dbdc) ||
                    mtk_scan_has(&included, currentBand, ch)) return false;
                band = uint8_t(currentBand);
                mtk_scan_add(&included, band, ch);
                if (!flags[i] && mtk_scan_has(&request.active, band, ch)) primary[activeCount++] = ch;
                else passive[passiveCount++] = ch;
            }
            if (!mtk_scan_contains(&included, &request.legacy)) return false;
            count = uint8_t(activeCount + passiveCount);
            memcpy(primary + activeCount, passive, passiveCount);
        }
        length = request.length;
        memcpy(ssid, request.ssid, length);
        return count && (length || band != 1);
    }

    bool passive() const { return offset >= activeCount; }
    bool matches(const char *name, uint8_t size) const {
        return length && size == length && !memcmp(name, ssid, length);
    }
    unsigned next(uint8_t *channels) const {
        const unsigned end = passive() ? count : activeCount;
        const unsigned remaining = end - offset;
        const unsigned size = band == 1 || remaining < 3 ? remaining : 3;
        memcpy(channels, primary + offset, size);
        return size;
    }
};

// UNI_SCAN_SSID TLV body starts at byte 4. The v1 layout matches the
// mt7925_mcu_hw_scan firmware interface's length-prefixed SSID records.
inline void mtkSetScanSsid(uint8_t *tlv, const MtkNamedScanPlan &plan, bool directed) {
    tlv[4] = directed ? 4 : 1;
    if (!directed) return;
    tlv[5] = 1;
    tlv[8] = plan.length; // remaining bytes of LE32 length are already zero
    memcpy(tlv + 12, plan.ssid, plan.length);
}
