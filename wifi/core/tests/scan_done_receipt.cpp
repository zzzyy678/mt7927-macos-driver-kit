// SPDX-License-Identifier: ISC
#include "MtkScanCache.hpp"

#include <cassert>
#include <cstdint>
#include <vector>

namespace {
constexpr uint8_t SCAN_DONE = 7;

void put16(std::vector<uint8_t> &p, unsigned off, uint16_t value) {
    p[off] = uint8_t(value);
    p[off + 1] = uint8_t(value >> 8);
}

std::vector<uint8_t> report(uint8_t sequence, uint8_t count, uint8_t state,
                            bool unsolicited = true, bool includeExtraTag = false) {
    const unsigned tagStart = 48;
    const unsigned extraSize = includeExtraTag ? 8 : 0;
    const unsigned end = tagStart + extraSize + 12;
    std::vector<uint8_t> p(end);
    put16(p, 32, uint16_t(end - 32));
    p[36] = 0x0e;
    p[38] = unsolicited ? 4 : 0;
    p[44] = uint8_t(sequence | 0x80);
    if (includeExtraTag) {
        put16(p, tagStart, 0x7fff);
        put16(p, tagStart + 2, extraSize);
    }
    const unsigned basic = tagStart + extraSize;
    put16(p, basic, 0);
    put16(p, basic + 2, 12);
    p[basic + 4] = count;
    p[basic + 5] = state;
    return p;
}

MtkScanScope scope() {
    return {11, 3, 97, 3, true};
}

void observeValid(const std::vector<uint8_t> &p, uint8_t expectedCount) {
    MtkScanCache cache;
    cache.start(scope(), 9, 36);
    cache.observe(p.data(), uint32_t(p.size()), uint32_t(p.size()));
    cache.finish(1000, scope(), true);
    assert(cache.lastChannels == 36);
    assert(cache.lastVisited == expectedCount);
    assert(cache.lastState == SCAN_DONE);
    assert(cache.lastVerified);
    assert(cache.completeAt == 1000);
    assert(cache.fresh(1001, scope()));
}

void reject(const std::vector<uint8_t> &p) {
    MtkScanCache cache;
    cache.start(scope(), 9, 36);
    cache.observe(p.data(), uint32_t(p.size()), uint32_t(p.size()));
    cache.finish(1000, scope(), true);
    assert(!cache.lastVerified);
    assert(cache.completeAt == 0);
    assert(!cache.fresh(1001, scope()));
}
} // namespace

int main() {
    // The field event reports 11 completed channels after a 36-channel split
    // request. This is a valid completion when the state and sequence match.
    observeValid(report(9, 11, SCAN_DONE), 11);
    observeValid(report(9, 11, SCAN_DONE, true, true), 11);

    // A different diagnostic count does not change the event contract.
    observeValid(report(9, 36, SCAN_DONE), 36);

    std::vector<uint8_t> truncated = report(9, 11, SCAN_DONE);
    truncated.pop_back();
    reject(truncated);
    reject(report(9, 11, SCAN_DONE, false));
    reject(report(8, 11, SCAN_DONE));
    reject(report(9, 11, 6));

    std::vector<uint8_t> badLength = report(9, 11, SCAN_DONE);
    put16(badLength, 50, 8);
    reject(badLength);

    std::vector<uint8_t> badPacketLength = report(9, 11, SCAN_DONE);
    put16(badPacketLength, 32, uint16_t(badPacketLength.size() + 4));
    reject(badPacketLength);
}
