// Real EchoWatch::observe() counterexamples for lastHeavyBurstAt:
//  - retain 1234259 -> tail delivery 1234474 (and 781d 1616557 -> 1616776);
//  - clear on lost witness, scan/radio state, beacon timing, sustained
//    recovery beacons, long gap, and a new valid receipt after the tail;
//  - never carry the latch across idle/different events or retry late.
#include <cassert>
#include <cstdio>
#include <cstring>
#include <initializer_list>
#include "MtkRxWatch.h"
#include "MtkRxRescan.hpp"
#include "MtkHomeRenew.hpp"

using Owner = MtkRxRescan::Owner;
using EW = MtkRxRescan::EchoWatch;
using S = MtkRxRescan::EchoWatch::Sample;

static S sample(uint64_t ms, uint64_t peer, uint64_t wide, uint64_t mcu, uint32_t delivered,
                uint32_t acked, uint64_t beacon, uint64_t scanStart = 1206373,
                uint16_t tu = 103, uint32_t survey = 2) {
    S s{};
    s.ms = ms; s.peer = peer; s.wide = wide; s.mcu = mcu; s.delivered = delivered;
    s.requests = 12; s.acked = acked; s.scanStart = scanStart; s.beaconMs = beacon;
    s.beaconTu = tu; s.survey = survey;
    return s;
}

static Owner makeOwner() { return Owner{MtkScanScope{3, 1, 97, 1, true}, 98, 0, 2, 98, 6}; }

// Real grant-98 activity through 1248058: heavy 1234259, tail delivery
// 1234474, witness 7 s expiry at 1241600, last sample 1248058.
static EW baseFlow(const Owner &o) {
    EW f{};
    (void)f.observe(o, sample(1234000, 1000, 100, 29403, 1000, 10, 1233982), false, false, true, false, false);
    (void)f.observe(o, sample(1234259, 1600, 200, 29538, 1600, 20, 1234200), false, false, true, false, false);
    assert(f.heavyBurstAt == 1234259 && f.lastHeavyBurstAt == 1234259);
    (void)f.observe(o, sample(1234474, 1750, 300, 29560, 1800, 30, 1234291), false, false, true, false, false);
    assert(f.lastDeliveryAt == 1234474 && f.heavyBurstAt == 1234259 && f.lastHeavyBurstAt == 1234259);
    for (uint64_t t : {1235500ULL, 1236500ULL, 1237500ULL, 1238500ULL, 1239500ULL, 1240600ULL,
                       1241600ULL, 1243000ULL, 1244500ULL, 1246000ULL, 1247500ULL, 1248058ULL})
        (void)f.observe(o, sample(t, 1750, 300, 29560 + (t - 1234474) / 1000, 1800, 30, 1234291),
                        false, false, true, false, false);
    assert(f.sampled && f.previousWitness && f.owner == o);
    assert(f.heavyBurstAt == 0 && f.lastHeavyBurstAt == 1234259);
    assert(f.previous.ms == 1248058 && f.lastDeliveryAt == 1234474 && f.beaconCadenceAt == 1234291);
    return f;
}

struct Ctx {
    Owner cur{makeOwner()};
    MtkHomeRenew h{};
    MtkRxRescan visit{};
    mtk_rxwatch w{};
    uint64_t T2 = 1249187;
    Ctx() {
        Owner s{cur.scope, 95, 0, 2, 95, 6};
        visit.begin(s, nullptr, 1206371, 1000000, 100, true, true);
        visit.seq = 124;
        Owner r{cur.scope, 96, 0, 2, 96, 6};
        assert(visit.returnedTo(r));
        visit.complete(124, 1206660, true, 1001000, 200, true);
        visit.observe(1206700, true, 1002000, 300, 1206690, 103);
        visit.observe(1206800, true, 1003000, 400, 1206790, 103);
        visit.deferred = false;
        h.trigger = MtkHomeRenew::RepeatedBeaconLoss;
        h.phase = MtkHomeRenew::Restored;
        h.issuedAt = 1232423; h.restoredAt = 1233148;
        h.received = {98, 98, 97, 1, 2, 111}; h.epoch = 98;
        h.sixOwner = cur; h.releaseEpoch = 97;
        for (uint64_t t : {1201833ULL, 1215408ULL, 1232423ULL}) h.noteLiveRelease(cur, t);
        mtk_rxwatch_init(&w, 1, 3, 60000, true);
        assert(mtk_rxwatch_step(&w, 1247185, 2389013, 29700, 128284, true) == MTK_RXW_IDLE);
        assert(mtk_rxwatch_step(&w, 1248187, 2389013, 29701, 128285, true) == MTK_RXW_IDLE);
        assert(mtk_rxwatch_step(&w, T2, 2389013, 29702, 128286, true) == MTK_RXW_RELOAD);
    }
    bool allow(const EW &f, const char **why = nullptr) const {
        return h.allowMainHome(cur, T2, visit, f, 1234291, w, why);
    }
};

static void expectInvalid(const char *label, EW &f, const char *reason) {
    // f is sampled at 1248600 after one invalidation event; keep it fresh for T2.
    f.previous.ms = 1248600;
    Ctx c;
    const char *why = nullptr;
    const bool ok = c.allow(f, &why);
    if (ok || !why || std::strcmp(why, reason)) {
        fprintf(stderr, "INVALID FAIL %s: ok=%d why=%s want=%s\n", label, int(ok),
                why ? why : "(null)", reason);
        assert(0);
    }
    assert(f.lastHeavyBurstAt == 0 || !std::strcmp(reason, "flow-witness") || !std::strcmp(reason, "flow-sampled"));
}

int main() {
    Owner o = makeOwner();
    EW base = baseFlow(o);
    {
        Ctx c;
        assert(c.allow(base));
        printf("tail preserved: heavy=0 latch=1234259 delivery=1234474 sample=1248058 allow=1\n");
    }
    // Lost witness (witnessHome=false): whole burst evidence including latch clears.
    {
        EW f = base;
        (void)f.observe(o, sample(1248600, 1750, 300, 29580, 1800, 30, 1234291), false, false, false, false, false);
        assert(f.lastHeavyBurstAt == 0 && f.heavyBurstAt == 0 && !f.previousWitness);
        expectInvalid("witness-loss", f, "flow-witness");
    }
    // Scan state change (home visit started) -> sameRadio false, latch invalid.
    {
        EW f = base;
        (void)f.observe(o, sample(1248600, 1750, 300, 29580, 1800, 30, 1234291, 1248000), false, false, true, false, false);
        assert(f.lastHeavyBurstAt == 0);
        expectInvalid("scan-change", f, "flow-burst");
    }
    // Radio/survey state change -> latch invalid.
    {
        EW f = base;
        (void)f.observe(o, sample(1248600, 1750, 300, 29580, 1800, 30, 1234291, 1206373, 103, 3), false, false, true, false, false);
        assert(f.lastHeavyBurstAt == 0);
        expectInvalid("radio-change", f, "flow-burst");
    }
    // Beacon timing changes: interval/TU, regression, future timestamp.
    {
        EW f = base;
        (void)f.observe(o, sample(1248600, 1750, 300, 29580, 1800, 30, 1234291, 1206373, 107, 2), false, false, true, false, false);
        assert(f.lastHeavyBurstAt == 0);
        expectInvalid("beacon-tu", f, "flow-burst");
    }
    {
        EW f = base;
        (void)f.observe(o, sample(1248600, 1750, 300, 29580, 1800, 30, 1234200), false, false, true, false, false);
        assert(f.lastHeavyBurstAt == 0);
        expectInvalid("beacon-regress", f, "flow-burst");
    }
    {
        EW f = base;
        (void)f.observe(o, sample(1248600, 1750, 300, 29580, 1800, 30, 1248700), false, false, true, false, false);
        assert(f.lastHeavyBurstAt == 0);
        expectInvalid("beacon-future", f, "flow-burst");
    }
    // Sustained recovery beacons on an otherwise idle link disarm the detector/latch.
    {
        EW f = base;
        (void)f.observe(o, sample(1248600, 1750, 300, 29580, 1800, 30, 1234700), false, false, true, false, false);
        assert(f.lastHeavyBurstAt == 0 && f.heavyBurstAt == 0);
        expectInvalid("recovery-beacons", f, "flow-burst");
    }
    // New valid receipt after the heavy tail (even before the 7 s witness expiry)
    // starts a new activity episode and invalidates the latch.
    {
        EW f{};
        (void)f.observe(o, sample(1234000, 1000, 100, 29403, 1000, 10, 1233982), false, false, true, false, false);
        (void)f.observe(o, sample(1234259, 1600, 200, 29538, 1600, 20, 1234200), false, false, true, false, false);
        (void)f.observe(o, sample(1234474, 1750, 300, 29560, 1800, 30, 1234291), false, false, true, false, false);
        assert(f.heavyBurstAt == 1234259 && f.lastHeavyBurstAt == 1234259);
        // 2.0 s later (still inside sampleGapMs) a new valid receipt arrives
        // (peer +100 only, not heavy); its 2026 ms gap from the burst is past
        // heavyBurstAgeMs, so it starts a new episode and invalidates the latch.
        (void)f.observe(o, sample(1236500, 1850, 350, 29580, 1900, 40, 1234291), false, false, true, false, false);
        assert(f.heavyBurstAt == 0 && f.lastHeavyBurstAt == 0 && f.lastDeliveryAt == 1236500);
        // Later silence cannot revive it.
        for (uint64_t t : {1238000ULL, 1239500ULL, 1241000ULL, 1243000ULL, 1245000ULL, 1247500ULL, 1248000ULL})
            (void)f.observe(o, sample(t, 1850, 350, 29580 + (t - 1236500) / 1000, 1900, 40, 1234291),
                            false, false, true, false, false);
        assert(f.lastHeavyBurstAt == 0 && f.heavyBurstAt == 0 && f.previous.ms == 1248000);
        Ctx c;
        const char *why = nullptr;
        assert(!c.allow(f, &why));
        assert(why && !std::strcmp(why, "flow-burst"));
    }
    // New valid receipt after the 7 s witness cleared: latch already cleared by
    // the receipt (not only by flow-fresh), and late recovery must not retry.
    {
        EW f = base;
        (void)f.observe(o, sample(1248600, 1850, 350, 29580, 1900, 40, 1234291), false, false, true, false, false);
        assert(f.heavyBurstAt == 0 && f.lastHeavyBurstAt == 0 && f.lastDeliveryAt == 1248600);
        expectInvalid("late-receipt", f, "flow-burst");
    }
    // Long sampling gap (> sampleGapMs) resets the whole watch and latch.
    {
        EW f = base;
        (void)f.observe(o, sample(1248058 + 2501, 1750, 300, 29580, 1800, 30, 1234291), false, false, true, false, false);
        assert(f.lastHeavyBurstAt == 0 && f.lastDeliveryAt == 0 && f.previous.ms == 1248058 + 2501);
        assert(!f.sampled || f.lastHeavyBurstAt == 0);
        Ctx c;
        const char *why = nullptr;
        assert(!c.allow(f, &why));
        assert(why && !std::strcmp(why, "flow-burst"));
    }
    // Old 781d tail: heavy 1616557 -> tail delivery 1616776, then 7 s expiry;
    // latch survives for the 1618989 (simulated) MAIN reload and allowMainHome.
    {
        EW f{};
        Owner o88{MtkScanScope{3, 1, 97, 1, true}, 88, 0, 2, 88, 6};
        (void)f.observe(o88, sample(1616200, 1000, 100, 66000, 1000, 10, 1616190, 1438000), false, false, true, false, false);
        (void)f.observe(o88, sample(1616557, 1600, 200, 66407, 1600, 20, 1616535, 1438000), false, false, true, false, false);
        (void)f.observe(o88, sample(1616776, 1750, 300, 66408, 1800, 30, 1616535, 1438000), false, false, true, false, false);
        assert(f.heavyBurstAt == 1616557 && f.lastHeavyBurstAt == 1616557 && f.lastDeliveryAt == 1616776);
        for (uint64_t t : {1617000ULL, 1618000ULL, 1618739ULL, 1620000ULL, 1622000ULL, 1624000ULL})
            (void)f.observe(o88, sample(t, 1750, 300, 66408 + (t - 1616776) / 1000, 1800, 30, 1616535, 1438000),
                            false, false, true, false, false);
        assert(f.heavyBurstAt == 0 && f.lastHeavyBurstAt == 1616557);
        printf("781d tail preserved: heavy=0 latch=1616557 delivery=1616776 sample=1618739\n");
    }
    printf("observe latch invalidations: 11 cases passed (witness/scan/radio/beacon/recovery/receipt/gap)\n");
    return 0;
}
