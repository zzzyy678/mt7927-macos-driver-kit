// Independent supplement/audit draft for the late3 field replay (read-only
// against work/late3/source; -DLATE2_BASELINE against work/late2/source).
//
// It fills three gaps found while auditing late3_loss_field.cpp /
// late3_recovery_gate.cpp:
//  A. The full rx-live row 305..360 MAIN +17 / MCU +13 / TX +13 series is
//     replayed (the shipped test starts at row 322/907047).
//  B. Flags fed to EchoWatch::observe() are DERIVED from the real production
//     predicates (visit.restoredOn/available/recentHome, homeRenew.canRepeat,
//     canRepeatAfterHeavyBeaconLoss, liveReleaseAvailable, waiting) at every
//     recorded sample, mirroring servicePeerRxWatch. This shows that under the
//     fixed 3 s + post-restore-delivery rule the first eligible loss sample is
//     903747 (HeavyBeaconLoss), not the old-build 908920 ordinary BeaconLoss.
//  C. Boundary / deny-order single points and a 3-event single-action check
//     (898684 after-scan, 903747 heavy, 908920 ordinary), plus a watchdog
//     reset-and-recover check.
//
// All timestamps are recorded field values except:
//   restoredAt=898900 INFERRED (bounded <=898920 by old 10 s earlyEligible=1 at
//   908920; grant 76 observed 898701; Restored observed by 899531);
//   returnMs=893272 is the recorded scan doneMs standing in for complete()
//   (production complete happens after returnGrantUntil; only needs < issuedAt);
//   T2=916816 is the observed reload snapshot (reloads 1/3); the actual tick
//   that produced it is inferred (~9167xx).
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

static Owner own(uint64_t grant, uint64_t token, uint32_t fw = 0, uint32_t att = 2) {
    return Owner{MtkScanScope{3, 1, 97, 1, true}, grant, fw, att, uint8_t(token), 6};
}
static S smp(uint64_t ms, uint64_t peer, uint64_t wide, uint64_t mcu, uint32_t del,
             uint32_t ack, uint64_t beacon) {
    S s{};
    s.ms = ms; s.peer = peer; s.wide = wide; s.mcu = mcu; s.delivered = del;
    s.requests = 10; s.acked = ack; s.scanStart = 893078; s.beaconMs = beacon;
    s.beaconTu = 103; s.survey = 2;
    return s;
}

// ---- A. full recorded MAIN/TX/MCU rows 305..360 (+ T2 row 361) -------------
// Rows are the rx-live at_ms snapshots: 902787..915813 (rows 305..360), then
// 916816 (row 361, reloads 1/3). Row 305 starts at MAIN 11302248 / MCU 62574 /
// TX 541195; row 360 ends at 11302265 / 62587 / 541208: +17 / +13 / +13.
static void fullWatchSeries() {
    const struct { uint64_t ms, main, mcu, tx; } rows[] = {
        {902787, 11302248, 62574, 541195}, {903789, 11302248, 62575, 541196},
        {905043, 11302249, 62576, 541197}, {906045, 11302249, 62577, 541198},
        {907047, 11302253, 62578, 541199}, {908300, 11302255, 62579, 541200},
        {909302, 11302255, 62581, 541202}, {910303, 11302259, 62582, 541203},
        {911305, 11302261, 62583, 541204}, {912558, 11302261, 62584, 541205},
        {913560, 11302263, 62585, 541206}, {914561, 11302265, 62586, 541207},
        {915813, 11302265, 62587, 541208}, {916816, 11302265, 62588, 541209},
    };
    const size_t n = sizeof(rows) / sizeof(rows[0]);
    assert(rows[12].main - rows[0].main == 17);
    assert(rows[12].mcu - rows[0].mcu == 13);
    assert(rows[12].tx - rows[0].tx == 13);
    mtk_rxwatch w{};
    mtk_rxwatch_init(&w, 1, 3, 60000, true);
    for (size_t i = 0; i + 1 < n; ++i) {
        const uint32_t st = mtk_rxwatch_step(&w, rows[i].ms, rows[i].main, rows[i].mcu, rows[i].tx, true);
        assert(st == MTK_RXW_IDLE);
        assert(w.reloads == 0);
    }
    assert(w.watching && w.since_ms == 915813);
    const uint32_t st = mtk_rxwatch_step(&w, rows[n - 1].ms, rows[n - 1].main, rows[n - 1].mcu, rows[n - 1].tx, true);
    assert(st == MTK_RXW_RELOAD && w.reloads == 1 && w.last_action_ms == 916816 && w.since_ms == 915813);
    printf("A: rows 305..360 MAIN +17 / MCU +13 / TX +13; reloads 0/3 at 915813; T2=916816 RELOAD (observed snapshot)\n");
}

// ---- shared field fixture ---------------------------------------------------
static MtkRxRescan fieldVisit() {
    MtkRxRescan v{};
    v.begin(own(74, 74), nullptr, 893076, 1000, 100, true, true);
    v.seq = 96;
    assert(v.returnedTo(own(75, 75)));
    v.complete(96, 893272, true, 1200, 150, true);
    v.observe(894150, true, 1300, 160, 894128, 103);
    v.observe(895252, true, 1400, 170, 895252, 103);
    v.deferred = false;
    assert(v.phase == MtkRxRescan::Restored && v.proofWindows >= 2 && v.returnMs == 893272);
    assert(v.fromBeaconLoss && v.homeOnly && v.homeTerminal && !v.fromMainWatchdog && !v.command);
    assert(v.owner == own(75, 75));
    return v;
}
static MtkHomeRenew fieldHome(bool budget, MtkHomeRenew::Demand trig = MtkHomeRenew::AfterScan) {
    const Owner o76 = own(76, 76);
    MtkHomeRenew h{};
    h.trigger = trig;
    h.phase = MtkHomeRenew::Restored;
    h.issuedAt = 898684;
    h.restoredAt = 898900; // INFERRED bound <=898920
    h.received = {76, 76, 97, 1, 2, 111};
    h.epoch = 76;
    h.sixOwner = o76;
    h.releaseEpoch = 75;
    h.releaseRc = 0;
    h.attempts = 4; h.grants = 4; h.restores = 4;
    for (uint64_t t : (budget ? std::initializer_list<uint64_t>{197870, 249930, 898684}
                              : std::initializer_list<uint64_t>{848000, 898684, 900000}))
        h.noteLiveRelease(o76, t);
    assert(h.liveReleaseAvailable(o76, 908920) == budget);
    assert(h.liveReleaseAvailable(o76, 916816) == budget);
    return h;
}

// ---- B. derived-flag replay (mirrors servicePeerRxWatch order) -------------
// Production computes mayScan/mayRenew/mayRenewHeavyLoss/availableForEarlier
// BEFORE EchoWatch::observe(), using the previous sample's lastDeliveryAt.
struct Replay {
    MtkHomeRenew h;
    EW flow{};
    bool mayStartAt[10]{}, earlierAt[10]{}, mayRenewHeavyAt[10]{};
    EW::Trigger triggers[10]{};
};
static Replay derivedReplay(const MtkRxRescan &visit, const Owner &o76) {
    const struct { uint64_t ms, peer, wide, mcu; uint32_t del, ack; uint64_t beacon; } ev[] = {
        {899447, 1000, 100, 61714, 1000, 10, 899351},
        {900523, 1600, 200, 62008, 1600, 20, 900476},
        {902000, 1600, 200, 62400, 1600, 20, 901900},
        {902455, 2200, 300, 62455, 2200, 30, 902419},
        {902670, 2350, 400, 62470, 2400, 40, 902419},
        {903747, 2350, 400, 62575, 2400, 40, 902419},
        {905041, 2350, 400, 62576, 2400, 40, 902419},
        {906982, 2350, 400, 62578, 2400, 40, 902419},
        {908275, 2350, 400, 62579, 2400, 40, 902419},
        {908920, 2350, 400, 62579, 2400, 40, 902419},
    };
    Replay r;
    r.h = fieldHome(true);
    for (size_t i = 0; i < sizeof(ev) / sizeof(ev[0]); ++i) {
        const uint64_t now = ev[i].ms;
        const bool restoredByScan = visit.restoredOn(o76);
        const bool restoredByRenewal = r.h.canRepeat(o76, now);
        const bool mayScan = visit.available(o76);
        const bool mayRenew = (restoredByScan || restoredByRenewal) && r.h.releaseEpoch != o76.grant;
#ifdef LATE2_BASELINE
        const bool mayRenewHeavy = r.h.releaseEpoch != o76.grant &&
            r.h.canRepeatAfterHeavyBeaconLoss(o76, now, &visit);
#else
        const bool mayRenewHeavy = r.h.releaseEpoch != o76.grant &&
            r.h.canRepeatAfterHeavyBeaconLoss(o76, now, &visit, r.flow.lastDeliveryAt,
                                               r.flow.lastHeavyBurstAt);
#endif
        const bool atHome = true;
        const bool mayRecover = mayScan || mayRenew || mayRenewHeavy;
        const bool witnessHome = atHome; // link up/on-channel/waitingForData=false
        const bool liveRenewalReady = mayRenewHeavy || (mayRenew && r.h.liveReleaseAvailable(o76, now));
        const bool availableForEarlier = atHome && (mayScan || liveRenewalReady) && !r.h.waiting() &&
            r.h.releaseEpoch != o76.grant && !visit.deferred;
        const bool returned = mayRenew && visit.recentHome(o76, now);
        r.mayRenewHeavyAt[i] = mayRenewHeavy;
        r.mayStartAt[i] = mayRecover && atHome;
        r.earlierAt[i] = availableForEarlier;
        r.triggers[i] = r.flow.observe(o76, smp(now, ev[i].peer, ev[i].wide, ev[i].mcu,
                                                ev[i].del, ev[i].ack, ev[i].beacon),
                                       mayRecover && atHome, false, witnessHome,
                                       availableForEarlier, returned);
    }
    return r;
}

static void derivedTrajectory() {
    const Owner o76 = own(76, 76);
    const MtkRxRescan visit = fieldVisit();
    const Replay r = derivedReplay(visit, o76);
    // Fixed: the 3 s + delivery rule makes the first post-delivery sample
    // 903747 eligible; the heavy witness (902455 within 2000 ms) and early
    // threshold (quiet 300, 3 beacons) then produce HeavyBeaconLoss there.
#ifdef LATE2_BASELINE
    assert(!r.mayRenewHeavyAt[5] && !r.mayStartAt[5] && !r.earlierAt[5]);
    assert(r.triggers[5] == EW::None);
    assert(r.mayRenewHeavyAt[9] && r.mayStartAt[9] && r.earlierAt[9]);
    assert(r.triggers[9] == EW::BeaconLoss && !r.flow.usedEarlyThreshold);
    printf("B(baseline): 903747 not eligible (4847<10000) -> None; 908920 eligible -> ordinary BeaconLoss, latch=0\n");
#else
    // 3-10 s window needs a post-restore heavy burst + tail delivery:
    // 902000/902455 have no heavy yet; 902670 (heavy 902455, tail 902670) is
    // only visible to the next sample 903747, which becomes eligible and fires.
    assert(!r.mayRenewHeavyAt[2] && !r.mayRenewHeavyAt[3] && !r.mayRenewHeavyAt[4]);
    assert(r.mayRenewHeavyAt[5] && r.mayStartAt[5] && r.earlierAt[5]);
    assert(r.triggers[5] == EW::HeavyBeaconLoss);
    assert(r.flow.usedEarlyThreshold);
    assert(r.flow.lastHeavyBurstAt == 902455 && r.flow.heavyBurstAt == 0 && r.flow.witnessedBurstAt == 0);
    // No later trigger in the same trajectory: the 908920 ordinary BeaconLoss
    // is only reachable when eligibility is forced off until 10 s (old build).
    for (size_t i = 6; i < 10; ++i) assert(r.triggers[i] == EW::None);
    printf("B(fixed): 903747 first eligible sample -> HeavyBeaconLoss (earlyUsed=1); 908920 ordinary event not reached\n");
#endif
}

// ---- C. boundaries, deny order, single action, reset-and-recover -----------
static mtk_rxwatch reloadDecision() {
    mtk_rxwatch w{};
    mtk_rxwatch_init(&w, 1, 3, 60000, true);
    assert(mtk_rxwatch_step(&w, 914561, 11302265, 62586, 541207, true) == MTK_RXW_IDLE);
    assert(mtk_rxwatch_step(&w, 915813, 11302265, 62587, 541208, true) == MTK_RXW_IDLE);
    assert(mtk_rxwatch_step(&w, 916816, 11302265, 62588, 541209, true) == MTK_RXW_RELOAD);
    return w;
}

// Post-loss flow advanced to the last pre-reload peer sample (915608). 908920
// is driven as the old-build ordinary BeaconLoss (mayStart/earlier forced true
// so the recorded event exists; the fixed 3 s rule triggers earlier at 903747).
static EW postLossFlow(const Owner &o76) {
    EW f{};
    (void)f.observe(o76, smp(899447, 1000, 100, 61714, 1000, 10, 899351), false, false, true, false, false);
    (void)f.observe(o76, smp(900523, 1600, 200, 62008, 1600, 20, 900476), false, false, true, false, false);
    (void)f.observe(o76, smp(902000, 1600, 200, 62400, 1600, 20, 901900), false, false, true, false, false);
    (void)f.observe(o76, smp(902455, 2200, 300, 62455, 2200, 30, 902419), false, false, true, false, false);
    (void)f.observe(o76, smp(902670, 2350, 400, 62470, 2400, 40, 902419), false, false, true, false, false);
    for (uint64_t at : {903747ULL, 905041ULL, 906982ULL, 908275ULL})
        (void)f.observe(o76, smp(at, 2350, 400, 62575 + (at - 903747) / 1000, 2400, 40, 902419),
                        false, false, true, false, false);
    assert(f.heavyBurstAt == 902455 && f.lastHeavyBurstAt == 902455 && f.previous.ms == 908275);
    const EW::Trigger t = f.observe(o76, smp(908920, 2350, 400, 62579, 2400, 40, 902419), true, false, true, true, false);
    assert(t == EW::BeaconLoss && !f.usedEarlyThreshold && f.lastDeliveryAt == 902670);
    for (uint64_t at : {909136ULL, 910215ULL, 911300ULL, 912400ULL, 913451ULL, 914528ULL, 915608ULL})
        (void)f.observe(o76, smp(at, 2350, 400, 62579 + (at - 908920) / 1000, 2400, 40, 902419),
                        false, false, true, false, false);
    assert(f.lastDeliveryAt == 902670 && f.beaconCadenceAt == 902419 && f.previous.ms == 915608);
    assert(f.previousWitness && f.owner == o76);
    return f;
}

static void boundariesAndOrder() {
    const Owner o76 = own(76, 76);
    const MtkRxRescan visit = fieldVisit();
    const mtk_rxwatch w = reloadDecision();
#ifndef LATE2_BASELINE
    // exact 3 s boundary + real post-restore heavy/tail evidence (no future
    // delivery used to validate a past gate; heavy passed like production).
    {
        MtkHomeRenew h = fieldHome(true); // restoredAt=898900
        const uint64_t t3 = h.restoredAt + 3000; // 901900
        const uint64_t heavy = h.restoredAt + 1700; // 900600 (> restoredAt)
        const uint64_t tail = h.restoredAt + 1800;  // 900700 (> heavy, <= t3)
        const char *why = nullptr;
        assert(!h.canRepeatAfterHeavyBeaconLoss(o76, h.restoredAt + 2999, &visit, tail, heavy, &why));
        assert(why && !std::strcmp(why, "cooldown"));
        assert(h.canRepeatAfterHeavyBeaconLoss(o76, t3, &visit, tail, heavy));
        why = nullptr;
        assert(!h.canRepeatAfterHeavyBeaconLoss(o76, t3, &visit, tail, 0, &why)); // no heavy (64-511 pkts)
        assert(why && !std::strcmp(why, "after-no-heavy"));
        assert(!h.canRepeatAfterHeavyBeaconLoss(o76, t3, &visit, tail, tail, &why)); // heavy==delivery no tail
        assert(why && !std::strcmp(why, "after-no-tail"));
        assert(!h.canRepeatAfterHeavyBeaconLoss(o76, t3, &visit, t3 + 100, heavy, &why)); // future delivery
        assert(why && !std::strcmp(why, "after-no-traffic"));
        assert(!h.canRepeatAfterHeavyBeaconLoss(o76, t3, &visit, 0, heavy, &why)); // zero delivery
        assert(why && !std::strcmp(why, "after-no-traffic"));
        assert(!h.canRepeatAfterHeavyBeaconLoss(o76, t3, &visit, h.restoredAt - 1, heavy, &why));
        assert(why && !std::strcmp(why, "after-no-traffic"));
        assert(!h.canRepeatAfterHeavyBeaconLoss(o76, t3, &visit, tail, h.restoredAt, &why)); // heavy at restore
        assert(why && !std::strcmp(why, "after-no-heavy"));
        // New field sequence 902455 -> 902670 is eligible after the tail sample.
        assert(h.canRepeatAfterHeavyBeaconLoss(o76, 902700, &visit, 902670, 902455));
        // Old 10 s+ heavy-no-tail positive remains (781d shape).
        assert(h.canRepeatAfterHeavyBeaconLoss(o76, h.restoredAt + 10000, &visit,
                                               h.restoredAt + 8000, h.restoredAt + 8000));
    }
    // deny-order single points (fresh fixture each): decision > phase > trigger
    // > budget > ...; each mutation isolated.
    {
        const uint64_t T2 = 916816, beacon = 902419;
        const EW adv = postLossFlow(o76);
        assert(adv.lastHeavyBurstAt == 902455 && adv.heavyBurstAt == 0);
        {
            MtkHomeRenew h = fieldHome(false);
            h.phase = MtkHomeRenew::WaitData;
            h.trigger = MtkHomeRenew::Peer;
            const char *why = nullptr;
            assert(!h.allowMainHome(o76, T2, visit, adv, beacon, w, &why));
            assert(why && !std::strcmp(why, "phase")); // phase before trigger
        }
        {
            MtkHomeRenew h = fieldHome(true); // budget available
            h.trigger = MtkHomeRenew::Peer;
            const char *why = nullptr;
            assert(!h.allowMainHome(o76, T2, visit, adv, beacon, w, &why));
            assert(why && !std::strcmp(why, "trigger")); // trigger before budget
        }
        {
            // Field demand is AfterScan; mainHome stays RepeatedBeaconLoss only.
            MtkHomeRenew h = fieldHome(true);
            const char *why = nullptr;
            assert(!h.allowMainHome(o76, T2, visit, adv, beacon, w, &why));
            assert(why && !std::strcmp(why, "trigger"));
            // Budget rule still holds for the allowed RepeatedBeaconLoss demand.
            MtkHomeRenew hr = fieldHome(true);
            hr.trigger = MtkHomeRenew::RepeatedBeaconLoss;
            why = nullptr;
            assert(!hr.allowMainHome(o76, T2, visit, adv, beacon, w, &why));
            assert(why && !std::strcmp(why, "release-budget"));
        }
        // Fixed field budget-available state must never use main-home; the only
        // recovery candidate is the 908920 early repeat (or 903747 heavy renew).
        {
            MtkHomeRenew h = fieldHome(true);
            const auto p = h.planLoss(o76, 908920, visit, adv, true, false, true);
            assert(p.earlyRepeat && !p.heavyRenew && !p.beaconRenew && !p.mayRenew && !p.mayScan);
            assert(int(p.earlyRepeat) + int(p.heavyRenew) + int(p.beaconRenew) + int(p.mayRenew) == 1);
        }
        printf("C: 3 s/after-no-traffic boundaries; phase>trigger>release-budget deny order; one candidate\n");
    }
    // 898684 after-scan loss is the single AfterScan candidate (real visit
    // restored on grant 75; lease-expiry trigger with sixOwner still 74).
    {
        const Owner o75 = own(75, 75);
        MtkHomeRenew h{};
        h.trigger = MtkHomeRenew::LeaseExpiry;
        h.phase = MtkHomeRenew::Restored;
        h.issuedAt = 848214; h.restoredAt = 849000;
        h.sixOwner = own(74, 74);
        h.epoch = 75;
        h.releaseEpoch = 73;
        h.received = {75, 75, 97, 1, 2, 111};
        h.noteLiveRelease(own(71, 71), 197870);
        h.noteLiveRelease(own(72, 72), 249930);
        assert(visit.restoredOn(o75));
        EW empty{};
        const auto p = h.planLoss(o75, 898684, visit, empty, true, true, true);
        assert(p.mayRenew && !p.mayScan && !p.mayRenewHeavy && !p.heavyRenew && !p.earlyRepeat && !p.beaconRenew);
        assert(!std::strcmp(p.reason, "ok"));
        assert(int(p.earlyRepeat) + int(p.heavyRenew) + int(p.beaconRenew) + int(p.mayRenew) == 1);
        printf("C: 898684 after-scan loss -> single mayRenew (AfterScan) candidate\n");
    }
#endif
    // Budget-available deny (both builds), and reset-and-recover after a
    // successful renewal: the pending 916816 RELOAD window is cleared and a
    // recovered MAIN sample starts a fresh watch instead of reloading.
    {
        const EW adv = postLossFlow(o76);
        MtkHomeRenew h = fieldHome(true);
        const char *why = nullptr;
        assert(!h.allowMainHome(o76, 916816, visit, adv, 902419, w, &why));
#ifdef LATE2_BASELINE
        assert(why && !std::strcmp(why, "state"));
#else
        assert(why && !std::strcmp(why, "trigger")); // AfterScan not a mainHome demand
#endif
        MtkHomeRenew hr = fieldHome(true);
        hr.trigger = MtkHomeRenew::RepeatedBeaconLoss;
        why = nullptr;
        assert(!hr.allowMainHome(o76, 916816, visit, adv, 902419, w, &why));
        assert(why && !std::strcmp(why, "release-budget"));
        // Watcher state just before T2 (through 915813; reloads 0/3).
        mtk_rxwatch pre{};
        mtk_rxwatch_init(&pre, 1, 3, 60000, true);
        const struct { uint64_t ms, main, mcu, tx; } rows[] = {
            {907047, 11302253, 62578, 541199}, {908300, 11302255, 62579, 541200},
            {909302, 11302255, 62581, 541202}, {910303, 11302259, 62582, 541203},
            {911305, 11302261, 62583, 541204}, {912558, 11302261, 62584, 541205},
            {913560, 11302263, 62585, 541206}, {914561, 11302265, 62586, 541207},
            {915813, 11302265, 62587, 541208},
        };
        for (const auto &r : rows) {
            const uint32_t s = mtk_rxwatch_step(&pre, r.ms, r.main, r.mcu, r.tx, true);
            if (r.ms == 915813) assert(s == MTK_RXW_IDLE && pre.watching && pre.reloads == 0 && pre.since_ms == 915813);
        }
        // Reset exactly as the renewed branch of servicePeerRxWatch does:
        // have_sample=false, watching=false. A recovered MAIN tick (new grant
        // traffic) must not reload.
        mtk_rxwatch rec = pre;
        rec.have_sample = rec.watching = false;
        assert(mtk_rxwatch_step(&rec, 916816, 11302300, 62590, 541215, true) == MTK_RXW_IDLE);
        assert(rec.reloads == 0);
        // Without recovery, the same reset only defers the reload to a fresh
        // 2-sample window; the unchanged watchdog still reloads (fallback).
        mtk_rxwatch still = pre;
        still.have_sample = still.watching = false;
        assert(mtk_rxwatch_step(&still, 916816, 11302265, 62588, 541209, true) == MTK_RXW_IDLE);
        assert(still.reloads == 0 && !still.watching && still.have_sample);
        assert(mtk_rxwatch_step(&still, 917900, 11302265, 62589, 541210, true) == MTK_RXW_IDLE);
        assert(still.reloads == 0 && still.watching && still.since_ms == 917900);
        assert(mtk_rxwatch_step(&still, 918900, 11302265, 62590, 541211, true) == MTK_RXW_RELOAD);
        assert(still.reloads == 1);
        printf("C: budget-available deny=%s; reset clears pending reload; recovered MAIN -> IDLE; fallback reload preserved\n",
               why);
    }
}

int main() {
    fullWatchSeries();
    derivedTrajectory();
    boundariesAndOrder();
    printf("late3 field supplement: passed\n");
    return 0;
}
