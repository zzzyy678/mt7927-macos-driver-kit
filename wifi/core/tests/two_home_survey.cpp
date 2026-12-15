// SPDX-License-Identifier: ISC
#include <cassert>
#include <cstdint>
#include "MtkSixScan.hpp"

int main() {
    MtkSixScan::TwoHome visit{};
    assert(!visit.takeCancel(false));
    assert(visit.takeCancel(true));
    assert(!visit.takeCancel(true));
    assert(!visit.takeCancel(false));
    visit = {};
    assert(visit.takeCancel(true));
    assert(MtkSixScan::completedTwoHome(true, 0, 4, 4));
    assert(!MtkSixScan::completedTwoHome(false, 0, 4, 4));
    assert(!MtkSixScan::completedTwoHome(true, -16, 4, 4));
    assert(!MtkSixScan::completedTwoHome(true, 0, 4, 3));
    assert(!MtkSixScan::completedTwoHome(true, 0, 0, 0));

    const uint64_t us = MtkSixScan::allowed("US");
    assert(us);
    uint8_t groupChannels[3]{};
    const uint64_t three = (1ULL << 0) | (1ULL << 2) | (1ULL << 3);
    assert(MtkSixScan::groupChannels(three, us, groupChannels) == 3);
    assert(groupChannels[0] == 1 && groupChannels[1] == 9 && groupChannels[2] == 13);
    assert(!MtkSixScan::groupChannels(three | (1ULL << 5), us));
    assert(!MtkSixScan::groupChannels(three, us & ~(1ULL << 2)));
    assert(!MtkSixScan::groupChannels(1ULL << 59, ~0ULL));
    assert(!MtkSixScan::groupChannels(0, us));

    MtkSixScan scan;
    const uint64_t oldHint = uint64_t(1) << (37 / 4);
    const uint64_t freshHint = uint64_t(1) << (97 / 4);
    scan.noteRnr(oldHint, 1000);
    scan.noteRnr(freshHint, 2000);
    assert(scan.freshestHint(us, 2001) == 97);
    assert(scan.freshestHint(us, 62001) == 0);

    uint8_t cursor = 0;
    uint64_t selected = MtkSixScan::surveyMask(us, 97, cursor);
    assert((selected & freshHint) != 0);
    assert(!(selected & ~us));
    assert(__builtin_popcountll(selected) == 4);
    assert(scan.plan(us, 0, 2001, selected) == 4);
    for (unsigned i = 0; i < scan.count; ++i) {
        assert(MtkSixScan::permits(us, scan.channels[i]));
        assert((scan.channels[i] & 15u) == 5u || scan.channels[i] == 97);
    }

    // Every allowed PSC is covered within five four-channel surveys.
    cursor = 0;
    uint64_t coverage = 0;
    for (unsigned round = 0; round < 5; ++round) {
        const uint64_t mask = MtkSixScan::surveyMask(us, 97, cursor);
        assert(__builtin_popcountll(mask) <= 4);
        assert(!(mask & ~us));
        coverage |= mask;
    }
    for (unsigned channel = 5; channel <= 233; channel += 16)
        if (MtkSixScan::permits(us, channel))
            assert(coverage & (uint64_t(1) << (channel / 4)));

    // The survey cursor and target may not authorize a channel outside the domain.
    const uint64_t gb = MtkSixScan::allowed("GB");
    cursor = 0;
    selected = MtkSixScan::surveyMask(gb, 229, cursor);
    assert(selected && !(selected & ~gb));
    assert(scan.plan(gb, 0, 0, selected) <= 4);
}
