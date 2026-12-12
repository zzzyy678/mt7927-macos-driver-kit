// SPDX-License-Identifier: ISC
// Host-side checks for the SSID repair used by current-BSS and scan messages.
#include "../integrated/src/MtkWclSsid.hpp"
#include <cassert>
#include <cstdint>

int main() {
    const uint8_t named[] = {'X', 'R', '1', '7', '1', '0', 'G', '-', '6', 'G'};
    const uint8_t empty[1] = {};
    const uint8_t zero[] = {0, 0, 0, 0};
    uint8_t longName[33] = {1};
    const uint8_t broadcast[] = {0, sizeof(named), 'X', 'R', '1', '7', '1', '0', 'G', '-', '6', 'G'};
    const uint8_t hiddenBeacon[] = {0, 0};

    assert(mtkWclSsid::usable(named, sizeof(named)));
    assert(mtkWclSsid::hidden(empty, 0));
    assert(mtkWclSsid::hidden(zero, sizeof(zero)));
    assert(mtkWclSsid::hidden(nullptr, sizeof(named)));
    assert(mtkWclSsid::hidden(longName, sizeof(longName)));
    assert(mtkWclSsid::verifiedBroadcastName(named, sizeof(named), broadcast, sizeof(broadcast), false));
    assert(!mtkWclSsid::verifiedBroadcastName(named, sizeof(named), hiddenBeacon, sizeof(hiddenBeacon), false));
    assert(!mtkWclSsid::verifiedBroadcastName(named, sizeof(named), broadcast, sizeof(broadcast), true));
    assert(!mtkWclSsid::verifiedBroadcastName(named, sizeof(named), broadcast, sizeof(broadcast)-1, false));
    assert(!mtkWclSsid::verifiedBroadcastName(named, sizeof(named), nullptr, sizeof(broadcast), false));
    return 0;
}
