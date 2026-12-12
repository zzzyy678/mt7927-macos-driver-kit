// SPDX-License-Identifier: ISC
#include "MtkWclCurrentPhy.hpp"
#include "MtkNativeScanShape.hpp"

#include <cassert>
#include <cstdint>

namespace {
uint64_t association(unsigned phy) {
    return uint64_t(phy) << 48;
}
} // namespace

int main() {
    uint8_t scan[0x1550] = {};
    scan[0] = scan[4] = scan[0x40] = 1;
    const MtkNativeScanShape wildcard(scan);
    assert(MtkNativeScanShape(scan).repeats(wildcard));
    scan[0x54] = 3; // Explicit channels with an empty primary SSID.
    assert(!MtkNativeScanShape(scan).repeats(wildcard));
    scan[0x54] = 0;
    scan[0x1318] = 1; // An alternate SSID list.
    assert(!MtkNativeScanShape(scan).repeats(wildcard));
    scan[0x1318] = 0;
    scan[0x14] = 2; // A specific BSSID.
    assert(!MtkNativeScanShape(scan).repeats(wildcard));
    scan[0x14] = 0;
    scan[0x44] = 8; // Same zero-length SSID with changed scan options.
    assert(!MtkNativeScanShape(scan).repeats(wildcard));

    const uint8_t ies[] = {
        48, 2, 0, 0,                         // RSN marker
        255, 4, 35, 1, 2, 3,                // HE Capabilities
        255, 4, 106, 1, 2, 3,               // EHT Capabilities
    };

    uint8_t eht[sizeof(ies)] = {};
    const size_t ehtLen = mtkWclPhy::copy(eht, ies, sizeof(ies),
                                          association(MTK_PHY_EHT + 1));
    assert(ehtLen == sizeof(ies));

    uint8_t he[sizeof(ies)] = {};
    const size_t heLen = mtkWclPhy::copy(he, ies, sizeof(ies),
                                         association(MTK_PHY_HE + 1));
    assert(heLen == 10);
    assert(he[0] == 48);
    assert(he[4] == 255 && he[6] == 35);

    uint8_t restored[sizeof(ies)] = {};
    const size_t restoredLen = mtkWclPhy::copy(
        restored, ies, sizeof(ies), association(MTK_PHY_EHT + 1));
    assert(restoredLen == ehtLen);
    for (size_t i = 0; i < ehtLen; ++i) assert(restored[i] == eht[i]);
}
