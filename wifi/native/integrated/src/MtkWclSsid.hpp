// <wtl> project: mtkwlannative | file: src/MtkWclSsid.hpp | author: watchthelight </wtl>
// SPDX-License-Identifier: ISC
#pragma once

#include <stdint.h>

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

} // namespace mtkWclSsid
