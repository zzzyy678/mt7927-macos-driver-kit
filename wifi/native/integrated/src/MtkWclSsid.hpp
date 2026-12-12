// <wtl> project: mtkwlannative | file: src/MtkWclSsid.hpp | author: watchthelight </wtl>
// SPDX-License-Identifier: ISC
#pragma once

#include <stdint.h>
#include <string.h>

namespace mtkWclSsid {

// An SSID is usable only when it fits the 802.11 field and carries at least
// one non-zero byte. WCL treats an empty or all-zero name as a hidden network.
inline bool usable(const uint8_t *ssid, uint8_t length) {
    if (!ssid || length == 0 || length > 32) return false;
    for (uint8_t i = 0; i < length; ++i)
        if (ssid[i]) return true;
    return false;
}

inline bool hidden(const uint8_t *ssid, uint8_t length) {
    return !usable(ssid, length);
}

inline bool matchesBeaconName(const uint8_t *ssid, uint8_t length, const uint8_t *ie, unsigned size) {
    if (!usable(ssid, length)) return false;
    bool found = false;
    while (size) {
        if (size < 2 || unsigned(ie[1]) > size - 2) return false;
        if (!ie[0]) {
            if (found || ie[1] != length || memcmp(ie + 2, ssid, length)) return false;
            found = true;
        }
        const unsigned total = 2u + ie[1];
        ie += total;
        size -= total;
    }
    return found;
}

// Reconcile a cached hidden/empty SSID only when a broadcast beacon from the
// same BSS actually carries the joined name. A directed probe response can
// reveal a configured hidden network and must not clear its hidden status.
inline bool verifiedBroadcastName(const uint8_t *joined, uint8_t length,
                                  const uint8_t *ie, unsigned size, bool probeResponse) {
    return !probeResponse && ie && size && usable(joined, length) &&
           matchesBeaconName(joined, length, ie, size);
}

} // namespace mtkWclSsid
