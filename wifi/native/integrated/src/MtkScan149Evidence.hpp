// SPDX-License-Identifier: ISC
#pragma once

#include <stdint.h>
#include <string.h>

// Scoped to the single lab peer. Only counts, classifications and return codes
// are published. Raw identifiers and information elements stay in the scan buffer.
struct MtkScan149Evidence {
    static bool target(const mtk_bss_info &b) {
        const uint8_t peer[] = {0x00, 0x58, 0x28, 0xd7, 0x63, 0x62};
        return b.rf_band == 2 && b.channel == 149 && !memcmp(b.bssid, peer, sizeof(peer));
    }

    static bool expected(const uint8_t *bytes, unsigned length) {
        static const char ssid[] = "XR1710G-5G";
        return length == sizeof(ssid)-1 && !memcmp(bytes, ssid, sizeof(ssid)-1);
    }

    unsigned headerLen = 0, headerMatch = 0, ieBytes = 0, ieCount = 0, ieNameLen = 0;
    unsigned ieMatch = 0, whole = 1, flags = 0;

    void inspect(const uint8_t *event, unsigned available) {
        // Called before postMessage can consume or mutate the event. The
        // producing buildBeacon writes at most MTK_BSS_IE_MAX bytes at +0x44.
        memcpy(&ieBytes, event, sizeof(uint32_t));
        memcpy(&flags, event + 0x40, sizeof(uint32_t));
        headerLen = event[0x26];
        headerMatch = expected(event + 6, headerLen);
        if (ieBytes > available) { whole = 0; return; }
        const uint8_t *ies = event + 0x44;
        unsigned pos = 0;
        while (pos < ieBytes) {
            if (ieBytes - pos < 2 || ies[pos+1] > ieBytes-pos-2) { whole = 0; break; }
            const unsigned size = ies[pos+1];
            if (ies[pos] == 0) {
                if (++ieCount == 1) {
                    ieNameLen = size;
                    ieMatch = expected(ies + pos+2, size);
                }
            }
            pos += 2 + size;
        }
    }
};
