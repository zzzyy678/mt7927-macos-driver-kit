// Field replay for boot 2A4F283B (late3): same association 2 / ch97 / 6GHz
// EHT160 2SS / SAE / PMF. All timestamps below are the recorded field values.
// The recorded late2 event is the 908920 ordinary BeaconLoss (10 s eligibility
// timeline). Under the fixed 3 s rule the first eligible post-delivery sample
// is 903747 (or ~9031xx under 100 ms fast poll), which returns HeavyBeaconLoss
// and recovers BEFORE 908920; late3_field_supplement.cpp derives the flags
// from the real predicates for both builds. The 908920 ordinary branch here is
// the old-timeline/counterfactual ordinary-loss replay (a valid branch when the
// heavy witness has aged out), not the fixed field trajectory.
// The 908920 loss is driven through real EchoWatch::observe(); the MAIN/TX/MCU
// rows are the recorded 907047..916816 snapshots driven through real
// mtk_rxwatch_step(); home visit/renewal state uses real MtkRxRescan and
// MtkHomeRenew methods. restoredAt=898900 is INFERRED: the recorded
// MtkRxBeaconLossTiming earlyEligible=1 at 908920 under the old 10 s after-scan
// rule bounds it to <=898920; 898900 is a representative value (visit return
// 893272, after-scan issued 898684, Restored observed by 899531).
// Build with -DLATE2_BASELINE against work/late2/source for the old-vs-new run.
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

static Owner ownerOf(uint64_t grant, uint64_t token) {
    return Owner{MtkScanScope{3, 1, 97, 1, true}, grant, 0, 2, uint8_t(token), 6};
}
static S sample(uint64_t ms, uint64_t peer, uint64_t wide, uint64_t mcu, uint32_t delivered,
                uint32_t acked, uint64_t beacon) {
    S s{};
    s.ms = ms; s.peer = peer; s.wide = wide; s.mcu = mcu; s.delivered = delivered;
    s.requests = 10; s.acked = acked; s.scanStart = 893078; s.beaconMs = beacon;
    s.beaconTu = 103; s.survey = 2;
    return s;
}

// seq96: ordinary beacon-loss at 893076, home revisit grant74->75, complete
// 893272, two proof windows by 895252; used by afterVerifiedHome / allowMainHome.
static MtkRxRescan fieldVisit() {
    const Owner o74 = ownerOf(74, 74);
    const Owner o75 = ownerOf(75, 75);
    MtkRxRescan v{};
    v.begin(o74, nullptr, 893076, 1000, 100, true, true);
    v.seq = 96;
    assert(v.returnedTo(o75));
    v.complete(96, 893272, true, 1200, 150, true);
    v.observe(894150, true, 1300, 160, 894128, 103);
    v.observe(895252, true, 1400, 170, 895252, 103);
    v.deferred = false;
    assert(v.phase == MtkRxRescan::Restored && v.proofWindows >= 2 && v.returnMs == 893272);
    assert(v.fromBeaconLoss && v.homeOnly && v.homeTerminal && !v.fromMainWatchdog && !v.command);
    assert(v.owner == o75);
    return v;
}

// After-scan renewal issued 898684, grant 76; restoredAt=898900 INFERRED.
// live release ring: field associationAttempts=3, releases 197870/249930/898684
// (oldest 197870 is >120 s old at 908920 -> budget available).
static MtkHomeRenew fieldHome(bool budgetAvailable) {
    const Owner o76 = ownerOf(76, 76);
    MtkHomeRenew h{};
    h.trigger = MtkHomeRenew::AfterScan;
    h.phase = MtkHomeRenew::Restored;
    h.issuedAt = 898684;
    h.restoredAt = 898900; // inferred bound <=898920; see header comment
    h.received = {76, 76, 97, 1, 2, 111};
    h.epoch = 76;
    h.sixOwner = o76;
    h.releaseEpoch = 75;
    h.releaseRc = 0;
    h.acquireRc = 0;
    h.attempts = 4;
    h.grants = 4;
    h.restores = 4;
    const uint64_t releases[] = {197870, 249930, 898684};
    const uint64_t full[] = {848000, 898684, 900000};
    for (uint64_t t : (budgetAvailable ? std::initializer_list<uint64_t>{releases[0], releases[1], releases[2]}
                                      : std::initializer_list<uint64_t>{full[0], full[1], full[2]}))
        h.noteLiveRelease(o76, t);
    assert(h.liveReleaseAvailable(o76, 908920) == budgetAvailable);
    assert(h.liveReleaseAvailable(o76, 916816) == budgetAvailable);
    return h;
}

// Recorded after-scan traffic: last beacon 902419, heavy 902455, delivery
// 902670. Sample peer/wide/delivered counts are relative (not published);
// all timestamps and loss timing (quiet 6250, beaconAge 6501, mcuInGap 0,
// earlyEligible 1, earlyUsed 0) are field values.
static EW fieldFlow(const Owner &o76, bool stopAtTail = false) {
    EW f{};
    (void)f.observe(o76, sample(899447, 1000, 100, 61714, 1000, 10, 899351), false, false, true, false, false);
    (void)f.observe(o76, sample(900523, 1600, 200, 62008, 1600, 20, 900476), false, false, true, false, false);
    (void)f.observe(o76, sample(902000, 1600, 200, 62400, 1600, 20, 901900), false, false, true, false, false);
    (void)f.observe(o76, sample(902455, 2200, 300, 62455, 2200, 30, 902419), false, false, true, false, false);
    assert(f.heavyBurstAt == 902455 && f.lastHeavyBurstAt == 902455);
    (void)f.observe(o76, sample(902670, 2350, 400, 62470, 2400, 40, 902419), false, false, true, false, false);
    assert(f.lastDeliveryAt == 902670 && f.heavyBurstAt == 902455 && f.lastHeavyBurstAt == 902455);
    assert(f.witnessedBurstAt == 902670);
    if (stopAtTail) return f;
    for (uint64_t t : {903747ULL, 905041ULL, 906982ULL, 908275ULL})
        (void)f.observe(o76, sample(t, 2350, 400, 62575 + (t - 903747) / 1000, 2400, 40, 902419),
                        false, false, true, false, false);
    assert(f.heavyBurstAt == 902455 && f.lastDeliveryAt == 902670 && f.previous.ms == 908275);
    return f;
}

// The recorded late2 event at 908920: ordinary BeaconLoss, quiet 6250,
// beaconAge 6501, mcuInGap 0, earlyEligible 1, earlyUsed 0. Eligibility is
// held off before 908920 here (old 10 s timeline); fixed 3 s triggers at
// 903747 HeavyBeaconLoss instead (see late3_field_supplement).
static EW fieldLoss(const Owner &o76) {
    EW f = fieldFlow(o76);
    assert(f.heavyBurstAt == 902455 && f.witnessedBurstAt == 902670);
    const EW::Trigger trig = f.observe(o76, sample(908920, 2350, 400, 62579, 2400, 40, 902419),
                                       true, false, true, true, false);
    assert(trig == EW::BeaconLoss); // ordinary, not HeavyBeaconLoss
    assert(!f.usedEarlyThreshold);
    assert(f.previous.ms == 908920 && f.lastDeliveryAt == 902670 && f.beaconCadenceAt == 902419);
    assert(f.previousWitness && f.owner == o76);
    assert(f.heavyBurstAt == 0 && f.witnessedBurstAt == 0);
    return f;
}

// Advance the consumed loss to the last pre-reload peer sample (915608) with
// no traffic/beacon recovery; latch must survive.
static void toReloadSample(EW &f, const Owner &o76) {
    for (uint64_t t : {909136ULL, 910215ULL, 911300ULL, 912400ULL, 913451ULL, 914528ULL, 915608ULL})
        (void)f.observe(o76, sample(t, 2350, 400, 62579 + (t - 908920) / 1000, 2400, 40, 902419),
                        false, false, true, false, false);
    assert(f.previous.ms == 915608 && f.lastDeliveryAt == 902670);
    assert(f.beaconCadenceAt == 902419 && f.previousWitness && f.owner == o76);
}

// Recorded MAIN/TX/MCU snapshots 907047..916816; T2=916816 is the observed
// reload snapshot (MtkRxWatch reloads 1/3). T1=915813 starts watching.
static mtk_rxwatch fieldWatch() {
    const struct { uint64_t ms, main, mcu, tx; } rows[] = {
        {907047, 11302253, 62578, 541199}, {908300, 11302255, 62579, 541200},
        {909302, 11302255, 62581, 541202}, {910303, 11302259, 62582, 541203},
        {911305, 11302261, 62583, 541204}, {912558, 11302261, 62584, 541205},
        {913560, 11302263, 62585, 541206}, {914561, 11302265, 62586, 541207},
        {915813, 11302265, 62587, 541208}, {916816, 11302265, 62588, 541209},
    };
    mtk_rxwatch w{};
    mtk_rxwatch_init(&w, 1, 3, 60000, true);
    const size_t n = sizeof(rows) / sizeof(rows[0]);
    for (size_t i = 0; i < n; ++i) {
        const uint32_t st = mtk_rxwatch_step(&w, rows[i].ms, rows[i].main, rows[i].mcu, rows[i].tx, true);
        if (i + 2 < n) assert(st == MTK_RXW_IDLE); // through 914561 (T0)
        else if (i + 1 < n) assert(st == MTK_RXW_IDLE && w.reloads == 0 && w.watching && w.since_ms == 915813);
        else assert(st == MTK_RXW_RELOAD && w.reloads == 1 && w.since_ms == 915813 &&
                    w.last_action_ms == 916816 && w.repeated_tx && w.mcu_moved &&
                    w.have_action && w.allow_reload);
    }
    return w;
}

int main() {
    const Owner o76 = ownerOf(76, 76);
    const MtkRxRescan visit = fieldVisit();
    const EW flow = fieldLoss(o76);

    // 1) 10 s vs real ~3 s recurrence: at 902670 (3.77 s after restoredAt),
    // old late2 10 s after-scan cooldown denies; new 3 s + post-restore delivery
    // evidence allows. At 908920 the old 10 s has just elapsed (earlyEligible=1).
    {
        const Owner o = o76;
        MtkHomeRenew h = fieldHome(true);
#ifdef LATE2_BASELINE
        assert(!h.canRepeatAfterHeavyBeaconLoss(o, 902670, &visit)); // 10 s -> false
        assert(!h.canRepeatAfterHeavyBeaconLoss(o, 903200, &visit)); // 10 s -> false
        assert(!h.canRepeatAfterHeavyBeaconLoss(o, 903747, &visit)); // 10 s -> false
        assert(h.canRepeatAfterHeavyBeaconLoss(o, 908920, &visit));  // 10020 >= 10000
#else
        const char *why = nullptr;
        assert(!h.canRepeatAfterHeavyBeaconLoss(o, 901500, &visit, 900523, 0, &why)); // 2600 < 3000
        assert(why && !std::strcmp(why, "cooldown"));
        // 3-10 s window evidence: post-restore heavy 902455 + tail delivery 902670.
        assert(h.canRepeatAfterHeavyBeaconLoss(o, 902670, &visit, 902670, 902455));
        assert(h.canRepeatAfterHeavyBeaconLoss(o, 903200, &visit, 902670, 902455));
        assert(h.canRepeatAfterHeavyBeaconLoss(o, 903747, &visit, 902670, 902455));
        assert(!h.canRepeatAfterHeavyBeaconLoss(o, 903200, &visit, 901600, 901600, &why)); // no tail
        assert(why && !std::strcmp(why, "after-no-tail"));
        assert(!h.canRepeatAfterHeavyBeaconLoss(o, 903200, &visit, 901000, 0, &why)); // only 64-511 pkts, no heavy
        assert(why && !std::strcmp(why, "after-no-heavy"));
        assert(!h.canRepeatAfterHeavyBeaconLoss(o, 903200, &visit, 900000, 898000, &why)); // heavy before restore
        assert(why && !std::strcmp(why, "after-no-heavy"));
        assert(!h.canRepeatAfterHeavyBeaconLoss(o, 903200, &visit, 903300, 902455, &why)); // future delivery
        assert(why && !std::strcmp(why, "after-no-traffic"));
        assert(!h.canRepeatAfterHeavyBeaconLoss(o, 903200, &visit, 0, 902455, &why)); // zero delivery
        assert(why && !std::strcmp(why, "after-no-traffic"));
        assert(!h.canRepeatAfterHeavyBeaconLoss(o, 903200, &visit, 898899, 902455, &why)); // older than restore
        assert(why && !std::strcmp(why, "after-no-traffic"));
        // Old 10 s+ rule: heavy==delivery, no tail still allowed at 908920 (old late2 timeline).
        assert(h.canRepeatAfterHeavyBeaconLoss(o, 908920, &visit, 902455, 902455));
        assert(h.canRepeatAfterHeavyBeaconLoss(o, 908920, &visit, 902670, 902455));
#endif
    }

    // 1b) Fixed 3 s early trajectory: with 100 ms fast polling the first real
    // Heavy loss is at 903200 (quiet 530, beaconAge 781; mcu unchanged), before
    // the 1 s sample at 903747. Beacons advancing or quiet <450 ms must not fire.
    {
        EW fast = fieldFlow(o76, true); // tail ends at 902670 (heavy 902455, delivery 902670)
        assert(fast.heavyBurstAt == 902455 && fast.witnessedBurstAt == 902670);
        assert(fast.observe(o76, sample(903000, 2350, 400, 62470, 2400, 40, 902419),
                            true, false, true, true, false) == EW::None); // quiet 330 < 450
        assert(fast.observe(o76, sample(903100, 2350, 400, 62470, 2400, 40, 902419),
                            true, false, true, true, false) == EW::None); // quiet 430 < 450
        const auto tr = fast.observe(o76, sample(903200, 2350, 400, 62470, 2400, 40, 902419),
                                     true, false, true, true, false);
        assert(tr == EW::HeavyBeaconLoss && !fast.usedEarlyThreshold); // mcuInGap 0, 450 ms/4 beacons
        // Beacons advancing at 903200: no false Heavy; sustained beacon recovery
        // invalidates the latch (must not carry into a future loss).
        EW adv = fieldFlow(o76, true);
        assert(adv.observe(o76, sample(903200, 2350, 400, 62470, 2400, 40, 903150),
                           true, false, true, true, false) == EW::None);
        assert(adv.lastHeavyBurstAt == 0 && adv.heavyBurstAt == 0);
    }

    // 2) Observed 908920 ordinary BeaconLoss consumes witness, keeps heavy
    // latch new (old late2 zeroes it). Field peer sample at 909136: burst 0,
    // heavy 0, lastHeavy 902455 (new) vs 0 (late2), delivery 902670, witness 1.
    {
        assert(flow.lastDeliveryAt == 902670 && flow.previous.ms == 908920);
#ifdef LATE2_BASELINE
        assert(flow.lastHeavyBurstAt == 0);
#else
        assert(flow.lastHeavyBurstAt == 902455);
#endif
        EW advanced = flow;
        toReloadSample(advanced, o76);
#ifdef LATE2_BASELINE
        assert(advanced.lastHeavyBurstAt == 0);
        assert(advanced.previousWitness && advanced.sampled);
#else
        assert(advanced.lastHeavyBurstAt == 902455 && advanced.heavyBurstAt == 0);
        assert(advanced.previousWitness && advanced.sampled && advanced.previous.ms == 915608);
#endif
    }

    // 3) Plan/action: at 908920 heavyLoss=0, mayScan=0, mayRenew=0, mayRenewHeavy=1,
    // ordinary BeaconLoss. late2 has no action; new earlyRepeat renews repeated.
#ifdef LATE2_BASELINE
    {
        // late2: mayRenewHeavyLoss is true at 908920 (10 s just elapsed), but
        // heavyLoss=0 and mayScan=0, and the ordinary branch only tries
        // serviceHeldHome(BeaconLoss) when mayScan is set; mayRenew is false
        // (30 s general cooldown). Therefore no action is taken. The old code
        // has no planLoss(); the predicate is shown here for the old run.
        MtkHomeRenew h = fieldHome(true);
        const bool mayRenewHeavy = h.canRepeatAfterHeavyBeaconLoss(o76, 908920, &visit);
        const bool oldAction = false; // (heavyLoss||...) false; (beaconLoss && mayScan) false; mayRenew false
        assert(mayRenewHeavy && !oldAction);
    }
#else
    {
        MtkHomeRenew h = fieldHome(true);
        const auto p = h.planLoss(o76, 908920, visit, flow, true, false, true);
        assert(p.mayRenewHeavy && p.earlyRepeat && !p.heavyRenew && !p.mayScan && !p.mayRenew && !p.beaconRenew);
        assert(!std::strcmp(p.reason, "ok"));
        // eligible=0 (as observed at 908300, before the 908920 event): no action.
        const auto p0 = h.planLoss(o76, 908920, visit, flow, false, false, true);
        assert(!p0.mayRenewHeavy && !p0.earlyRepeat && !p0.mayScan && !p0.mayRenew && !p0.heavyRenew && !p0.beaconRenew);
        // Only one action candidate at the field event (no double action):
        // !!mayRenew = 0, heavyRenew = 0, earlyRepeat = 1, beaconRenew = 0.
        assert(int(p.heavyRenew) + int(p.earlyRepeat) + int(p.beaconRenew) + int(p.mayRenew) == 1);
        // Budget exhausted: no early renewal; reason is the release ring.
        MtkHomeRenew he = fieldHome(false);
        const char *why = nullptr;
        assert(!he.canRepeatAfterHeavyBeaconLoss(o76, 908920, &visit, 902670, 902455, &why));
        assert(why && !std::strcmp(why, "release-budget"));
        const auto pe = he.planLoss(o76, 908920, visit, flow, true, false, true);
        assert(!pe.mayRenewHeavy && !pe.earlyRepeat && !pe.heavyRenew && !pe.beaconRenew && !pe.mayRenew);
        assert(!std::strcmp(pe.reason, "release-budget"));
    }
#endif

    // 4) MAIN watchdog: real 907047..916816 rows. Record cutoff 915813 has
    // reloads 0/3; T2=916816 returns RELOAD (reported reload window); no
    // MAIN counting/reload condition changed.
    mtk_rxwatch w = fieldWatch();
    assert(w.reloads == 1 && w.since_ms == 915813 && w.last_action_ms == 916816);

    // 5) Reload-time main-home guard:
    //  - budget available: real late2 and late3 deny (new reason release-budget);
    //    early action above is the intended recovery, not main-home.
    //  - budget exhausted: late2 denies (trigger state + latch cleared);
    //    late3 admits AfterScan with the retained latch/evidence (one-shot).
    {
        EW advanced = flow;
        toReloadSample(advanced, o76);
        MtkHomeRenew ha = fieldHome(true);
        MtkHomeRenew he = fieldHome(false);
        he.trigger = MtkHomeRenew::RepeatedBeaconLoss; // preserved mainHome demand
#ifdef LATE2_BASELINE
        assert(!ha.allowMainHome(o76, 916816, visit, advanced, 902419, w));
        assert(!he.allowMainHome(o76, 916816, visit, advanced, 902419, w));
#else
        const char *why = nullptr;
        // AfterScan is no longer a mainHome demand (late5 restores late2):
        assert(!ha.allowMainHome(o76, 916816, visit, advanced, 902419, w, &why));
        assert(why && !std::strcmp(why, "trigger"));
        // RepeatedBeaconLoss demand + budget available -> release-budget deny:
        ha.trigger = MtkHomeRenew::RepeatedBeaconLoss;
        why = nullptr;
        assert(!ha.allowMainHome(o76, 916816, visit, advanced, 902419, w, &why));
        assert(why && !std::strcmp(why, "release-budget"));
        // RepeatedBeaconLoss + budget exhausted -> admit (latch retained).
        why = nullptr;
        assert(he.allowMainHome(o76, 916816, visit, advanced, 902419, w, &why));
        assert(why == nullptr);
#endif
    }

    // 6) Late recovery before reload: a new valid receipt clears the latch;
    // main-home then denies flow-burst; no retry/second chance.
    {
        EW rec = flow;
        (void)rec.observe(o76, sample(909500, 2450, 500, 62600, 2500, 50, 902419), false, false, true, false, false);
        assert(rec.lastHeavyBurstAt == 0 && rec.heavyBurstAt == 0 && rec.lastDeliveryAt == 909500);
        for (uint64_t t : {910500ULL, 912000ULL, 913500ULL, 915000ULL, 915608ULL})
            (void)rec.observe(o76, sample(t, 2450, 500, 62600 + (t - 909500) / 1000, 2500, 50, 902419),
                              false, false, true, false, false);
        assert(rec.previous.ms == 915608 && rec.lastHeavyBurstAt == 0);
        MtkHomeRenew hr = fieldHome(false);
        hr.trigger = MtkHomeRenew::RepeatedBeaconLoss;
#ifdef LATE2_BASELINE
        assert(!hr.allowMainHome(o76, 916816, visit, rec, 902419, w));
#else
        const char *why = nullptr;
        assert(!hr.allowMainHome(o76, 916816, visit, rec, 902419, w, &why));
        assert(why && !std::strcmp(why, "flow-burst"));
#endif
    }

    // 7) Witness expiry without a loss trigger: 7 s after 902670 the heavy
    // witness expires; latch stays until activity/recovery invalidates it.
    {
        EW e = fieldFlow(o76);
        for (uint64_t t : {909000ULL, 909800ULL, 910600ULL, 911400ULL, 912200ULL})
            (void)e.observe(o76, sample(t, 2350, 400, 62579 + (t - 908275) / 1000, 2400, 40, 902419),
                            false, false, true, false, false);
        assert(e.heavyBurstAt == 0 && e.witnessedBurstAt == 0);
        assert(e.lastHeavyBurstAt == 902455 && e.lastDeliveryAt == 902670);
    }

    // 7b) A successful early renewal resets the watchdog as servicePeerRxWatch
    // does (have_sample/watching=false); the next recorded tick must not reload.
    {
        mtk_rxwatch wr{};
        mtk_rxwatch_init(&wr, 1, 3, 60000, true);
        const uint64_t rows[][4] = {
            {907047, 11302253, 62578, 541199}, {908300, 11302255, 62579, 541200},
            {909302, 11302255, 62581, 541202}, {910303, 11302259, 62582, 541203},
            {911305, 11302261, 62583, 541204}, {912558, 11302261, 62584, 541205},
            {913560, 11302263, 62585, 541206}, {914561, 11302265, 62586, 541207},
            {915813, 11302265, 62587, 541208},
        };
        for (const auto &r : rows)
            (void)mtk_rxwatch_step(&wr, r[0], r[1], r[2], (uint32_t)r[3], true);
        assert(wr.watching && wr.reloads == 0 && wr.since_ms == 915813);
        wr.have_sample = wr.watching = false; // servicePeerRxWatch renewed path
        assert(mtk_rxwatch_step(&wr, 916816, 11302265, 62588, 541209, true) == MTK_RXW_IDLE);
        assert(wr.reloads == 0);
    }

    // 8) Normal watchdog and failure fallback: if nothing recovers, the real
    // watchdog still reloads; allowMainHome stays one-shot (a consumed visit
    // or a second main-home is denied), and a failed renewal (phase Failed)
    // cannot use main-home.
    {
        EW adv = flow;
        toReloadSample(adv, o76);
        MtkRxRescan consumed{};
        consumed.attempts = 1;
        consumed.beginMainHome(o76, w, 916816, 11302265, 500);
        assert(consumed.homeOnly && consumed.fromMainWatchdog && consumed.attempts == 2);
        assert(!consumed.available(o76));
#ifndef LATE2_BASELINE
        const char *why = nullptr;
        MtkHomeRenew hc = fieldHome(false);
        hc.trigger = MtkHomeRenew::RepeatedBeaconLoss;
        assert(!hc.allowMainHome(o76, 916816, consumed, adv, 902419, w, &why));
        assert(why && !std::strcmp(why, "visit-state"));
        why = nullptr;
        MtkHomeRenew failed = fieldHome(false);
        failed.phase = MtkHomeRenew::Failed;
        assert(!failed.allowMainHome(o76, 916816, visit, adv, 902419, w, &why));
        assert(why && !std::strcmp(why, "phase"));
#endif
        assert(w.reloads == 1 && w.cap == 3);
    }

#ifdef LATE2_BASELINE
    printf("late2 BASELINE: 902670 10s-cooldown deny; 908920 ordinary BeaconLoss consumed latch=0; "
           "reload allowMainHome denied (trigger state/flow-burst); early renew-repeated absent; fallback reload=1\n");
#else
    printf("late3 FIXED: 3s+delivery evidence allows 902670/903200/903747/908920; field fast Heavy at 903200 (supplement derives 903747 Heavy); "
           "ordinary 908920 counterfactual keeps latch=902455; plan earlyRepeat=1 -> renew-repeated (budget available); "
           "budget exhausted -> reload allowMainHome admit RepeatedBeaconLoss; late recovery clears latch/no retry; witness expiry keeps latch; fallback reload=1\n");
#endif
    return 0;
}
