// SPDX-License-Identifier: ISC
#include "MtkNativeSixDirected.hpp"
#include <cassert>

namespace {
constexpr uint8_t name[] = {'s', 'i', 'x'};

void setWord(uint8_t *request, unsigned address, unsigned value) {
    for (unsigned i = 0; i < 4; ++i) request[address + i] = uint8_t(value >> (8 * i));
}

MtkNativeSixDirected parse(const uint8_t *request) {
    return {request, MtkNativeScanShape(request)};
}
}

int main() {
    uint8_t request[0x1550]{};
    request[4] = 1;
    setWord(request, 0, 1);
    setWord(request, 0x10, 3);
    setWord(request, 0x40, 1);
    setWord(request, 0x44, 0x128);
    setWord(request, 0x54, 1);
    setWord(request, 0x58, 1);
    setWord(request, 0x5c, 97);
    setWord(request, 0x60, 0x2002);
    assert(!MtkNativeScanShape(request).legacySweep);
    setWord(request, 0x5c, 1);
    setWord(request, 0x60, 0x8a);
    assert(MtkNativeScanShape(request).legacySweep);
    setWord(request, 0x1c, sizeof(name));
    memcpy(request + 0x20, name, sizeof(name));
    const auto legacy = MtkNativeScanShape(request);
    assert(legacy.legacyDirected && !legacy.legacySweep);
    assert(mtk_scan_has(&legacy.channelSet, 1, 1) && !mtk_scan_has(&legacy.channelSet, 2, 1));
    setWord(request, 0x54, 2);
    setWord(request, 0x58 + 12, 1);
    setWord(request, 0x5c + 12, 149);
    setWord(request, 0x60 + 12, 0x92);
    assert(!MtkNativeScanShape(request).legacyDirected);
    setWord(request, 0x5c, 153);
    setWord(request, 0x60, 0x92);
    assert(MtkNativeScanShape(request).legacyDirected);
    setWord(request, 0x54, 1);
    setWord(request, 0x1318, 1);
    assert(!MtkNativeScanShape(request).legacyDirected);
    setWord(request, 0x1318, 0);
    setWord(request, 0x44, 0x148);
    assert(!MtkNativeScanShape(request).legacySweep);
    assert(!MtkNativeScanShape(request).legacyDirected);
    setWord(request, 0x1c, 0);
    setWord(request, 0x44, 0x128);
    setWord(request, 0x5c, 97);
    setWord(request, 0x60, 0x2002);
    setWord(request, 0x1318, 1);
    setWord(request, 0x1320, sizeof(name));
    memcpy(request + 0x1324, name, sizeof(name));

    const auto directed = parse(request);
    assert(directed.contains(97) && !directed.contains(101) && directed.length == sizeof(name));
    const uint8_t broadcast[] = {0, 3, 's', 'i', 'x', 1, 1, 8};
    const uint8_t hidden[] = {0, 0, 1, 1, 8};
    const uint8_t duplicate[] = {0, 3, 's', 'i', 'x', 0, 3, 's', 'i', 'x'};
    assert(directed.nameIsBroadcast(broadcast, sizeof(broadcast)));
    assert(!directed.nameIsBroadcast(broadcast, sizeof(broadcast) - 1));
    assert(!directed.nameIsBroadcast(hidden, sizeof(hidden)));
    assert(!directed.nameIsBroadcast(duplicate, sizeof(duplicate)));

    request[0x14] = 2;
    assert(!parse(request).channels);
    request[0x14] = 0;
    setWord(request, 0x60, 2);
    assert(!parse(request).channels);
    setWord(request, 0x60, 0x2002);
    setWord(request, 0x54, 2);
    assert(!parse(request).channels);
    setWord(request, 0x54, 1);
    setWord(request, 0x1320, 33);
    assert(!parse(request).channels);
    setWord(request, 0x1318, 0);
    assert(!parse(request).channels);
    setWord(request, 0x1c, sizeof(name));
    memcpy(request + 0x20, name, sizeof(name));
    assert(parse(request).contains(97));

    setWord(request, 0x54, 57);
    for (unsigned i = 0; i < 57; ++i) {
        setWord(request, 0x58 + 12*i, 1);
        setWord(request, 0x5c + 12*i, 1 + 4*i);
        setWord(request, 0x60 + 12*i, 0x2002);
    }
    assert(parse(request).contains(97) && parse(request).contains(225) && !parse(request).contains(229));
    setWord(request, 0x60 + 12, 0x8a);
    assert(!parse(request).channels);
    setWord(request, 0x60 + 12, 0x2002);
    setWord(request, 0x5c + 12, 1);
    assert(!parse(request).channels);
    setWord(request, 0x5c + 12, 5);
    setWord(request, 0x44, 0x148);
    assert(!parse(request).channels);

    setWord(request, 0x44, 0x2a8);
    setWord(request, 0x54, 1);
    setWord(request, 0x5c, 97);
    const uint8_t peer[6] = {0x02, 0x12, 0x34, 0x56, 0x78, 0x90};
    memcpy(request + 0x14, peer, sizeof(peer));
    const auto bssidDirected = parse(request);
    assert(bssidDirected.contains(97) && bssidDirected.matchesPeer(peer));
    const uint8_t other[6] = {0x02, 0x12, 0x34, 0x56, 0x78, 0x91};
    assert(!bssidDirected.matchesPeer(other));
    request[0x14] = 0x03;
    assert(!parse(request).channels);
}
