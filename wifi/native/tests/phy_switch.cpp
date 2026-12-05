// SPDX-License-Identifier: ISC
#include "MtkWclCurrentPhy.hpp"
#include "MtkWclSsid.hpp"

#include <cassert>
#include <cstdint>

namespace {
uint64_t association(unsigned phy) {
    return uint64_t(phy) << 48;
}
} // namespace

int main() {
    const uint8_t emptySsid[32] = {};
    const uint8_t namedSsid[1] = {1};
    assert(mtkWclSsid::hidden(emptySsid, sizeof(emptySsid)));
    assert(mtkWclSsid::hidden(nullptr, 0));
    assert(mtkWclSsid::usable(namedSsid, sizeof(namedSsid)));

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
