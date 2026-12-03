// SPDX-License-Identifier: ISC
#pragma once
#include <stdint.h>
#include <string.h>

// FCS-error observations across associated, open-port traffic. Header bytes may be corrupt.
// Linux mt76_connac3_mac.h defines WLAN_IDX[11:0], ADDR_TYPE[17:16] and U2M=1.
struct MtkRxFcsTrace {
    enum Header { Peer, Other, Unreadable, Translated };
    uint32_t addressType[4] = {}, wcid[3] = {}, header[4] = {}, agree = 0;

    // The registry publisher may read these counters off the RX work loop.
    static uint32_t read(const uint32_t &value) { return __atomic_load_n(&value, __ATOMIC_RELAXED); }
    static void count(uint32_t &value) { __atomic_fetch_add(&value, 1u, __ATOMIC_RELAXED); }

    bool observe(const uint8_t *buffer, uint32_t length, uint32_t offset, uint32_t rxd1, uint32_t rxd2,
                 uint32_t rxd3, unsigned apWcid, const uint8_t *mac, const uint8_t *bssid) {
        const unsigned address = (rxd3 >> 16) & 3u;
        const unsigned index = rxd1 & 0xfffu;
        const bool peerWcid = index == apWcid;
        count(addressType[address]);
        count(wcid[peerWcid ? 0 : (index == 0xfffu ? 1 : 2)]);
        Header kind = Unreadable;
        if (rxd2 & (1u << 7)) {
            kind = Translated;
        } else if (offset <= length && length - offset >= 2) {
            const uint8_t *f = buffer + offset;
            if ((f[0] & 3u) == 0) {
                if ((f[0] & 0x0cu) != 8u || (f[1] & 3u) != 2u) {
                    kind = Other;
                } else {
                    const bool qos = (f[0] & 0x80u) != 0;
                    const uint32_t headerLength = 24u + (qos ? 2u : 0u) + (qos && (f[1] & 0x80u) ? 4u : 0u);
                    if (length - offset >= headerLength) {
                        const bool peer = !(f[4] & 1u) && !memcmp(f + 4, mac, 6) && !memcmp(f + 10, bssid, 6);
                        kind = peer ? Peer : Other;
                    }
                }
            }
        }
        count(header[kind]);
        const bool matched = kind == Peer && address == 1 && peerWcid;
        if (matched) count(agree);
        return matched;
    }
};
