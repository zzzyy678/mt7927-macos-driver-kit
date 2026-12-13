// SPDX-License-Identifier: ISC
#include "MtkScanCache.hpp"
#ifdef MTK_CORE_SCAN_RECEIPT
#include "MtkRoc.hpp"
#include "MtkSixScan.hpp"
#endif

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
#ifdef MTK_CORE_SCAN_RECEIPT
    cache.physicalDoneMs = 900;
    assert(cache.justCovered(1001, scope()) == (expectedCount == 36));
    assert(cache.recentlyFinished(1001, scope()));
    assert(!cache.recentlyFinished(4900, scope()));
    assert(!cache.justCovered(7000, scope()));
    auto moved = scope();
    ++moved.domain;
    assert(!cache.justCovered(1001, moved));
    assert(!cache.recentlyFinished(1001, moved));
#endif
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

#ifdef MTK_CORE_SCAN_RECEIPT
void returnFiveHome() {
    const MtkHomeGrantGeometry narrow{6, 6, 149, 0, 0, 149};
    const MtkHomeGrantGeometry eighty{6, 6, 149, 0, 1, 155};
    const MtkHomeGrantGeometry offset{6, 6, 149, 1, 1, 155};
    const MtkHomeGrantGeometry wider{6, 6, 149, 0, 2, 155};
    assert(narrow.matchesFiveHome(6, 6, 149, 155));
    assert(eighty.matchesFiveHome(6, 6, 149, 155));
    assert(!eighty.matchesFiveHome(5, 6, 149, 155));
    assert(!eighty.matchesFiveHome(6, 5, 149, 155));
    assert(!eighty.matchesFiveHome(6, 6, 153, 155));
    assert(!eighty.matchesFiveHome(6, 6, 149, 42));
    assert(!eighty.matchesFiveHome(6, 6, 149, 0));
    assert(!offset.matchesFiveHome(6, 6, 149, 155));
    assert(!wider.matchesFiveHome(6, 6, 149, 155));
}

// serviceSixScan() runs on every tick; the twoHome cancel is a blocking firmware
// command, so a stale owner must not re-issue it on the next tick.
void twoHomeCancelLatch() {
    MtkSixScan::TwoHome survey;
    assert(!survey.takeCancel(false));
    assert(survey.takeCancel(true));
    assert(!survey.takeCancel(true));
    survey = {};
    assert(survey.takeCancel(true));
    assert(!survey.takeCancel(true));
}
#endif
} // namespace

int main() {
#ifdef MTK_CORE_SCAN_RECEIPT
    MtkSixPassiveCoverage visits{};
    const uint64_t firstGroup = 0x7;
    const uint64_t secondGroup = uint64_t(1) << 58;
    const uint64_t requested = firstGroup | secondGroup;
    visits.remember(scope(), firstGroup, 1000, 0xfffffffeu);
    assert(visits.freshChannels(scope(), requested, 1100) == firstGroup);
    visits.remember(scope(), secondGroup, 2000, 31);
    assert(visits.freshChannels(scope(), requested, 2100) == requested);
    assert(visits.freshChannels(scope(), requested, 31000) == secondGroup);
    assert(!visits.freshChannels(scope(), requested | (uint64_t(1) << 59), 2100));
    assert(visits.witnessed(1, 0xfffffffeu, 2100) && visits.witnessed(1, 1, 2100));
    assert(!visits.witnessed(1, 0xfffffffdu, 2100) && !visits.witnessed(2, 1, 2100));
    assert(!visits.witnessed(233, 30, 2100) && visits.witnessed(233, 31, 2100));
    auto other = scope();
    ++other.link;
    assert(!visits.freshChannels(other, requested, 2100));
    visits.remember(other, secondGroup, 2200, 32);
    assert(visits.freshChannels(other, requested, 2300) == secondGroup);
    assert(!visits.freshChannels(scope(), secondGroup, 2300));

    MtkScanCache passive;
    passive.partial.scope = scope();
    passive.partial.sixGroup = requested;
    passive.sixPassive.remember(scope(), firstGroup, 1000, 21);
    assert(passive.missingNamedSixChannels(30000, true) == secondGroup);
    assert(passive.missingNamedSixChannels(30000, false) == requested);
    passive.partial.namedSixVisited = secondGroup;
    passive.sixPassive.remember(scope(), secondGroup, 30500, 25);
    assert(!passive.missingNamedSixChannels(30500, true));
    assert(passive.missingNamedSixChannels(30500, false) == firstGroup);
    // Coverage that expires during the request is visited again. The verified
    // segment from this same request need not be repeated.
    assert(passive.missingNamedSixChannels(31000, true) == firstGroup);
    const uint64_t next = MtkSixScan::firstGroup(requested);
    assert(next == firstGroup && MtkSixScan::firstGroup(requested & ~next) == secondGroup);
    assert(MtkSixScan::firstGroup(0) == 0);

    MtkScanCache::Partial bounded;
    assert(bounded.completed(true, 0, 3));
    bounded.requireCoverage = true;
    assert(!bounded.completed(false, 11, 11));
    assert(!bounded.completed(true, 10, 11));
    assert(!bounded.completed(true, 0, 0));
    assert(bounded.completed(true, 11, 11));
    bounded.queuedBehindScanAt = 2000;
    assert(bounded.queuedHomeResult(true, false, 3500) == 0);
    assert(bounded.queuedHomeResult(true, true, 3501) == 1);
    assert(bounded.queuedHomeResult(false, true, 3501) == -1);
    assert(bounded.queuedHomeResult(true, true, 1999) == -1);
    assert(bounded.queuedHomeResult(true, true, 22000) == -1);

    bounded.waitingForFiveKeyTx = true;
    assert(bounded.queuedHomeResult(true, false, 3199) == 0);
    assert(bounded.queuedHomeResult(true, true, 3199) == 1);
    assert(bounded.queuedHomeResult(true, true, 3200) == -1);
    assert(bounded.queuedHomeResult(false, true, 3100) == -1);

    MtkSixScan survey;
    const uint64_t us = MtkSixScan::allowed("US");
    uint8_t cursor = 0;
    uint64_t covered = 0;
    for (unsigned round = 0; round < 5; ++round) {
        const uint64_t selected = MtkSixScan::surveyMask(us, 97, cursor);
        assert(survey.plan(us, 97, 0, selected) == 4);
        assert(MtkSixScan::permits(selected, 97));
        covered |= selected;
    }
    for (unsigned ch = 5; ch <= 233; ch += 16) assert(MtkSixScan::permits(covered, ch));
    const uint64_t smaller = MtkSixScan::allowed("GB");
    assert(survey.plan(smaller, 0, 0, covered) == 0);
    const uint64_t selected = MtkSixScan::surveyMask(smaller, 229, cursor);
    assert(survey.plan(smaller, 0, 0, selected) == 4 && !(selected & ~smaller));

    returnFiveHome();
    twoHomeCancelLatch();
#endif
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
