// late6 production-wired replay for RepeatedBeaconLoss same-grant recurrence.
// Field 914557: grant 96->97 recovered at 909262 (RepeatedBeaconLoss), last
// beacon 911303, heavy == delivery 911318 (no tail, heavy 2 s elapsed), loss
// 914557 (quiet 3239, beaconAge 3254, mcuInGap 0, mayScan/mayRenew 0,
// liveAvail 1, 5 s cooldown over, 7 s burst evidence not expired).
// Uses real planLoss/canRepeatAfterHeavyBeaconLoss/repeatedBeaconRecurrenceEvidence/
// repeatedRecurrenceOnly/mayStartForGate/earlyAfterScanOnly/EarlyRenewGate/
// canSubmitEarlyRenewal and real EchoWatch::observe. Old late5 baseline (with
// -DLATE5_BASELINE) must take no action at 914557; late6 must act exactly once.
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

static Owner own(uint64_t grant, uint64_t token) {
    return Owner{MtkScanScope{3, 1, 97, 1, true}, grant, 0, 2, uint8_t(token), 6};
}
static S smp(uint64_t ms, uint64_t peer, uint64_t wide, uint64_t mcu, uint32_t del,
             uint32_t ack, uint64_t beacon) {
    S s{};
    s.ms = ms; s.peer = peer; s.wide = wide; s.mcu = mcu; s.delivered = del;
    s.requests = 10; s.acked = ack; s.scanStart = 893078; s.beaconMs = beacon;
    s.beaconTu = 103; s.survey = 2;
    return s;
}
static MtkRxRescan visit() {
    MtkRxRescan v{};
    v.begin(own(74, 74), nullptr, 893076, 1000, 100, true, true);
    v.seq = 96;
    assert(v.returnedTo(own(75, 75)));
    v.complete(96, 893272, true, 1200, 150, true);
    v.observe(894150, true, 1300, 160, 894128, 103);
    v.observe(895252, true, 1400, 170, 895252, 103);
    v.deferred = false;
    assert(v.phase == MtkRxRescan::Restored);
    return v;
}
// Field bound: grant97 observedMs 909280; WaitGrant->WaitData restore needs a
// post-proof data+beacon, and 913476 is still in 5 s cooldown while 914557 is
// eligible -> restoredAt in (909280, 909557]; pick 909500 (5 s ends 914500).
static constexpr uint64_t kRestored = 909500;
static constexpr uint64_t kFieldNow = 914557;
#ifndef LATE5_BASELINE
static constexpr uint64_t kDeadline = 1509264; // grant97 deadlineMs field
#endif
static MtkHomeRenew home97() {
    MtkHomeRenew h{};
    h.trigger = MtkHomeRenew::RepeatedBeaconLoss;
    h.phase = MtkHomeRenew::Restored;
    h.issuedAt = 909262;
    h.restoredAt = kRestored;
    h.received = {97, 97, 97, 1, 2, 111};
    h.epoch = 97;
    h.sixOwner = own(97, 97);
    h.releaseEpoch = 96;
    h.releaseRc = 0;
    h.attempts = 5; h.grants = 5; h.restores = 5; h.failures = 0;
    // Field release ring model: notes at 229333, 254780, 270810, 909262;
    // lease-expiry 882444 is beforeExpiry (not noted). Ring=[909262,254780,270810],
    // next=1 -> oldest 254780 (field 936233 "deny release-budget" = budget
    // still available, 936233-254780 > 120 s); liveAvail 1 at 914557.
    // A 914557 release overwrites 254780, next=2 oldest 270810: budget remains
    // available for one more bounded fresh recurrence; that release fills
    // [909262,914557,~920000] and blocks further recurrence until ~1029262.
    for (uint64_t t : {229333ULL, 254780ULL, 270810ULL, 909262ULL}) h.noteLiveRelease(h.sixOwner, t);
    return h;
}
// Exact field watch state before 914557: previous sample 913476, cadence
// 911303, heavy/witnessed 911318, delivery 911318, previousWitness 1.
static EW fieldFlow(const Owner &o) {
    EW f{};
    (void)f.observe(o, smp(910240, 1000, 100, 10, 1000, 10, 910173), false, false, true, false, false);
    (void)f.observe(o, smp(911303, 1000, 100, 11, 1000, 10, 911303), false, false, true, false, false);
    (void)f.observe(o, smp(911318, 1600, 200, 20, 1600, 20, 911303), false, false, true, false, false);
    (void)f.observe(o, smp(913476, 1600, 200, 21, 1600, 20, 911303), false, false, true, false, false);
    assert(f.owner == o && f.sampled);
    assert(f.beaconCadenceAt == 911303 && f.witnessedBurstAt == 911318 &&
           f.heavyBurstAt == 911318 && f.lastHeavyBurstAt == 911318 &&
           f.lastDeliveryAt == 911318 && f.previousWitness && !f.usedEarlyThreshold);
    return f;
}
static S fieldLossSample() { return smp(kFieldNow, 1600, 200, 22, 1600, 20, 911303); }
#ifdef LATE5_BASELINE
static void baselineReplay() {
    const Owner o = own(97, 97);
    const MtkRxRescan v = visit();
    const MtkHomeRenew h = home97();
    EW f = fieldFlow(o);
    assert(!v.available(o) && !h.canRepeat(o, kFieldNow));
    const bool mrh = h.canRepeatAfterHeavyBeaconLoss(o, kFieldNow, &v,
                                                     f.lastDeliveryAt, f.lastHeavyBurstAt);
    assert(mrh);
    // late5 gate: trigger is RepeatedBeaconLoss, so earlyAfterScanOnly is false;
    // mayStart remains late2 mayRecover && atHome.
    assert(!MtkHomeRenew::earlyAfterScanOnly(false, false, false, mrh, h.trigger,
                                            h.afterVerifiedHome(o, v)));
    const bool mayStart = MtkHomeRenew::mayStartForGate(mrh, true, false, false);
    assert(mayStart);
    const auto tr = f.observe(o, fieldLossSample(), mayStart, false, true, false, false);
    assert(tr == EW::BeaconLoss);
    // Old plan has no branch for ordinary RepeatedBeaconLoss; late5 production
    // would record no action (and its old diagnostics misleadingly left plan
    // ready because noteAction(PLAN, READY) set finalAct).
    const auto p = h.planLoss(o, kFieldNow, v, f, true, false, true);
    assert(p.mayRenewHeavy && !p.heavyRenew && !p.earlyRepeat && !p.beaconRenew && !p.mayRenew);
    int actions = 0;
    if (p.heavyRenew || p.earlyRepeat || p.beaconRenew || p.mayRenew) ++actions;
    assert(actions == 0);
    printf("late5 baseline 914557: ordinary BeaconLoss, plan no branch, actions=0 (old plan-ready was misleading)\n");
}
#else
static MtkHomeRenew::EarlyRenewGate baseGate(const Owner &o, const MtkHomeRenew &h, uint64_t now) {
    MtkHomeRenew::EarlyRenewGate g{};
    g.grantAlive = now < kDeadline;
    g.waitingRenewal = h.waiting();
    g.releaseEpochDiff = h.releaseEpoch != o.grant;
    g.liveReleaseAvailable = h.liveReleaseAvailable(o, now);
    g.renewalPreconditions = true; // field grant/geometry/command valid at 914557
    return g;
}
static void newReplay() {
    const Owner o = own(97, 97);
    const MtkRxRescan v = visit();
    const MtkHomeRenew h = home97();
    EW f = fieldFlow(o);
    const bool grantAlive = kFieldNow < kDeadline;
    assert(grantAlive);
    assert(!v.available(o) && !h.canRepeat(o, kFieldNow)); // mayScan=mayRenew=0
    const bool mrh = h.canRepeatAfterHeavyBeaconLoss(o, kFieldNow, &v,
                                                     f.lastDeliveryAt, f.lastHeavyBurstAt);
    assert(mrh && h.liveReleaseAvailable(o, kFieldNow)); // mayRenewHeavy=1, liveAvail=1
    // 5 s cooldown boundary: 913476 is 3976 ms (in cooldown); 914557 is 5057 ms.
    assert(!h.canRepeatAfterHeavyBeaconLoss(o, 913476, &v, f.lastDeliveryAt, f.lastHeavyBurstAt));
    assert(h.canRepeatAfterHeavyBeaconLoss(o, kFieldNow, &v, f.lastDeliveryAt, f.lastHeavyBurstAt));
    // Strong evidence uses heavy == delivery (911318), no tail, no mcuInGap.
    const bool evidence = h.repeatedBeaconRecurrenceEvidence(o, kFieldNow, f, nullptr);
    assert(evidence);
    assert(MtkHomeRenew::repeatedRecurrenceOnly(false, false, false, mrh, h.trigger,
                                                grantAlive, evidence));
    MtkHomeRenew::EarlyRenewGate g = baseGate(o, h, kFieldNow);
    assert(MtkHomeRenew::canSubmitEarlyRenewal(g));
    const bool mayStart = MtkHomeRenew::mayStartForGate(mrh, true, true,
                                                        !MtkHomeRenew::canSubmitEarlyRenewal(g));
    assert(mayStart);
    const auto tr = f.observe(o, fieldLossSample(), mayStart, false, true, false, false);
    assert(tr == EW::BeaconLoss);
    // Post-trigger state matches field: witness/heavy cleared, lastHeavy/lastDelivery
    // 911318 retained, previousWitness=1, cadence 911303, no tail.
    assert(f.witnessedBurstAt == 0 && f.heavyBurstAt == 0);
    assert(f.lastHeavyBurstAt == 911318 && f.lastDeliveryAt == 911318 &&
           f.beaconCadenceAt == 911303 && f.previousWitness && f.previous.ms == kFieldNow);
    const auto p = h.planLoss(o, kFieldNow, v, f, true, false, true, grantAlive);
    assert(p.mayRenewHeavy && p.repeatedRenew && !p.earlyRepeat && !p.heavyRenew &&
           !p.beaconRenew && !p.mayRenew && p.hasAction());
    assert(!std::strcmp(p.reason, "ok"));
    // Exactly one action at 914557; simulate the production release note and
    // committed attempt (oldGrant 97, attempts 6) then ensure no second retry.
    int actions = 0;
    MtkHomeRenew after = h;
    if (p.heavyRenew || p.earlyRepeat || p.repeatedRenew) {
        ++actions;
        after.noteLiveRelease(o, kFieldNow); // release 97 -> 98 on the new grant
        ++after.attempts;
        after.trigger = MtkHomeRenew::RepeatedBeaconLoss;
        after.releaseEpoch = 97;
        after.phase = MtkHomeRenew::WaitGrant; // committed/pending, not recovered
    }
    assert(actions == 1 && after.attempts == 6);
    // After the 914557 release the ring is [909262,914557,270810] (oldest
    // 270810), so the original 3/120 budget remains available for one more
    // bounded fresh recurrence; the same stalled event cannot repeat because
    // the witness is cleared and the attempt is committed (pending).
    assert(after.liveReleaseAvailable(o, kFieldNow + 1000));
    assert(after.liveReleaseAvailable(o, 920000));
    {
        EW f2 = f; // same watch, no new burst
        const auto pa = after.planLoss(o, kFieldNow + 1000, v, f2, true, false, true, kFieldNow + 1000 < kDeadline);
        assert(!pa.repeatedRenew && !pa.heavyRenew && !pa.earlyRepeat && !pa.beaconRenew && !pa.mayRenew);
        // No synthetic plan action; no branch => no action.
        assert(!pa.hasAction());
    }
    printf("late6 fixed 914557: ordinary BeaconLoss -> repeatedRenew=1, action renew-repeated committed exactly once; next tick no repeat (witness cleared/committed)\n");
}

static void blockerReplay() {
    const Owner o = own(97, 97);
    const MtkRxRescan v = visit();
    const MtkHomeRenew h = home97();
    struct B { const char *name; void (*set)(MtkHomeRenew::EarlyRenewGate &); };
    const B blockers[] = {
        {"scanWaiting", [](MtkHomeRenew::EarlyRenewGate &g){ g.scanWaiting = true; }},
        {"scanAttached", [](MtkHomeRenew::EarlyRenewGate &g){ g.scanAttached = true; }},
        {"scanCached", [](MtkHomeRenew::EarlyRenewGate &g){ g.scanCached = true; }},
        {"forcedMismatch", [](MtkHomeRenew::EarlyRenewGate &g){ g.forcedMismatch = true; }},
        {"partialBlocked", [](MtkHomeRenew::EarlyRenewGate &g){ g.partialBlocked = true; }},
        {"partialActive", [](MtkHomeRenew::EarlyRenewGate &g){ g.partialActive = true; }},
        {"menuGrant", [](MtkHomeRenew::EarlyRenewGate &g){ g.menuGrant = true; }},
        {"deferred", [](MtkHomeRenew::EarlyRenewGate &g){ g.deferred = true; }},
        {"tokenBlocked", [](MtkHomeRenew::EarlyRenewGate &g){ g.tokenBlocked = true; }},
        {"commandBlocked", [](MtkHomeRenew::EarlyRenewGate &g){ g.commandBlocked = true; }},
        {"stallFreeze", [](MtkHomeRenew::EarlyRenewGate &g){ g.stallFreeze = true; }},
        {"scanWanted", [](MtkHomeRenew::EarlyRenewGate &g){ g.scanWanted = true; }},
        {"userScanPending", [](MtkHomeRenew::EarlyRenewGate &g){ g.userScanPending = true; }},
    };
    for (const auto &b : blockers) {
        EW f = fieldFlow(o);
        const uint64_t wB = f.witnessedBurstAt, hB = f.heavyBurstAt;
        const uint64_t lB = f.lastHeavyBurstAt, dB = f.lastDeliveryAt;
        // These blockers keep atHome/eligible/witnessHome true (production
        // formula); scanRunning/looking/pending/active/owner/link blockers reset
        // the watch by existing late2 semantics and are checked separately.
        const bool expiredSixHome = false;
        const bool eligible = true;
        const bool waitingForData = false;
        const bool atHome = true;
        const bool witnessHome = !expiredSixHome && atHome && (eligible || waitingForData);
        assert(witnessHome);
        const bool mrh = h.canRepeatAfterHeavyBeaconLoss(o, kFieldNow, &v, f.lastDeliveryAt, f.lastHeavyBurstAt);
        const bool ev = h.repeatedBeaconRecurrenceEvidence(o, kFieldNow, f, nullptr);
        const bool target = MtkHomeRenew::repeatedRecurrenceOnly(false, false, false, mrh,
                                                                 h.trigger, kFieldNow < kDeadline, ev);
        assert(mrh && ev && target);
        MtkHomeRenew::EarlyRenewGate g = baseGate(o, h, kFieldNow);
        b.set(g);
        const bool can = MtkHomeRenew::canSubmitEarlyRenewal(g);
        assert(!can);
        const bool msBlocked = MtkHomeRenew::mayStartForGate(mrh, atHome, target, !can);
        assert(!msBlocked);
        // Blocked tick 914557: no trigger, witness/latch preserved.
        assert(f.observe(o, fieldLossSample(), msBlocked, false, witnessHome, false, false) == EW::None);
        assert(f.witnessedBurstAt == wB && f.heavyBurstAt == hB &&
               f.lastHeavyBurstAt == lB && f.lastDeliveryAt == dB);
        // Second blocked tick 914657: still no trigger/consumption.
        const bool mrh2 = h.canRepeatAfterHeavyBeaconLoss(o, kFieldNow + 100, &v, f.lastDeliveryAt, f.lastHeavyBurstAt);
        const bool ev2 = h.repeatedBeaconRecurrenceEvidence(o, kFieldNow + 100, f, nullptr);
        assert(mrh2 && ev2);
        g = baseGate(o, h, kFieldNow + 100);
        b.set(g);
        const bool can2 = MtkHomeRenew::canSubmitEarlyRenewal(g);
        assert(!can2);
        assert(f.observe(o, smp(kFieldNow + 100, 1600, 200, 22, 1600, 20, 911303),
                         MtkHomeRenew::mayStartForGate(mrh2, atHome, target, !can2),
                         false, witnessHome, false, false) == EW::None);
        assert(f.witnessedBurstAt == wB && f.heavyBurstAt == hB);
        // Unblocked tick 914657+200: same witness fires exactly once.
        const uint64_t t2 = kFieldNow + 200;
        g = baseGate(o, h, t2);
        const bool can3 = MtkHomeRenew::canSubmitEarlyRenewal(g);
        assert(can3);
        const bool mrh3 = h.canRepeatAfterHeavyBeaconLoss(o, t2, &v, f.lastDeliveryAt, f.lastHeavyBurstAt);
        const bool ev3 = h.repeatedBeaconRecurrenceEvidence(o, t2, f, nullptr);
        assert(mrh3 && ev3);
        const bool ms = MtkHomeRenew::mayStartForGate(mrh3, atHome, target, !can3);
        assert(ms);
        int triggers = 0;
        if (f.observe(o, smp(t2, 1600, 200, 22, 1600, 20, 911303), ms, false, witnessHome, false, false) == EW::BeaconLoss) ++triggers;
        assert(triggers == 1 && f.witnessedBurstAt == 0 && f.heavyBurstAt == 0);
        const auto p = h.planLoss(o, t2, v, f, true, false, true, t2 < kDeadline);
        assert(p.repeatedRenew && p.hasAction());
        // Next tick after action: witness cleared / committed (pending) =>
        // no repeat; the old ring slot 270810 still leaves budget available,
        // so this no-repeat is not from budget exhaustion.
        MtkHomeRenew after = h; after.noteLiveRelease(o, t2);
        after.attempts = 6; after.phase = MtkHomeRenew::WaitGrant;
        after.trigger = MtkHomeRenew::RepeatedBeaconLoss; after.releaseEpoch = 97;
        assert(after.liveReleaseAvailable(o, t2 + 100));
        const auto pa = after.planLoss(o, t2 + 100, v, f, true, false, true, true);
        assert(!pa.repeatedRenew && !pa.hasAction());
        if (f.observe(o, smp(t2 + 100, 1600, 200, 22, 1600, 20, 911303), true, false, witnessHome, false, false) == EW::BeaconLoss) ++triggers;
        assert(triggers == 1);
    }
    // Production formula boundary: atHome=false (scanRunning/looking/pending/
    // active), eligible=false, or outer rxRescanOwnerBlock/link reset makes
    // witnessHome=false; EchoWatch clears cadence/witness/heavy/lastHeavy by
    // existing late2 semantics (not consumed by the new gate). Do not expand
    // mayWitness across scans/identity changes.
    {
        EW f = fieldFlow(o);
        assert(f.observe(o, fieldLossSample(), false, false, false, false, false) == EW::None);
        assert(f.lastHeavyBurstAt == 0 && f.witnessedBurstAt == 0 && f.heavyBurstAt == 0);
        assert(!h.repeatedBeaconRecurrenceEvidence(o, kFieldNow, f, nullptr));
        const auto p = h.planLoss(o, kFieldNow, v, f, true, false, true, kFieldNow < kDeadline);
        assert(!p.repeatedRenew && !p.hasAction());
    }
    printf("late6 blockers: %zu atHome/witnessHome-preserving blockers kept witness, released once, no repeat; atHome=false clears by late2 semantics\n",
           sizeof(blockers) / sizeof(blockers[0]));
}

static void boundaries() {
    const Owner o = own(97, 97);
    const MtkRxRescan v = visit();
    const MtkHomeRenew h = home97();
    EW f = fieldFlow(o);
    const char *why = nullptr;
    // 5 s cooldown boundary at 914557: restoredAt 909557 (5000 ms) allowed;
    // 909558 (4999 ms) denied by cooldown.
    {
        MtkHomeRenew he = h; he.restoredAt = 909557;
        assert(he.canRepeatAfterHeavyBeaconLoss(o, kFieldNow, &v, f.lastDeliveryAt, f.lastHeavyBurstAt));
        assert(he.repeatedBeaconRecurrenceEvidence(o, kFieldNow, f, nullptr));
        const auto p = he.planLoss(o, kFieldNow, v, f, true, false, true, true);
        assert(p.mayRenewHeavy && p.repeatedRenew && p.hasAction());
        MtkHomeRenew hl = h; hl.restoredAt = 909558;
        assert(!hl.canRepeatAfterHeavyBeaconLoss(o, kFieldNow, &v, f.lastDeliveryAt, f.lastHeavyBurstAt));
        const auto pl = hl.planLoss(o, kFieldNow, v, f, true, false, true, true);
        assert(!pl.mayRenewHeavy && !pl.repeatedRenew && !pl.hasAction());
        assert(!std::strcmp(pl.reason, "cooldown"));
    }
    // 7 s original witness boundary: 918318 (7000 ms) allowed; 918319 rejected.
    {
        EW f7 = f; f7.previous.ms = 918200; // fresh watch sample
        assert(h.repeatedBeaconRecurrenceEvidence(o, 918318, f7, nullptr));
        assert(h.canRepeatAfterHeavyBeaconLoss(o, 918318, &v, f7.lastDeliveryAt, f7.lastHeavyBurstAt));
        const auto p = h.planLoss(o, 918318, v, f7, true, false, true, true);
        assert(p.repeatedRenew && p.hasAction());
        why = nullptr;
        assert(!h.repeatedBeaconRecurrenceEvidence(o, 918319, f7, &why));
        assert(why && !std::strcmp(why, "after-no-heavy"));
        const auto pl = h.planLoss(o, 918319, v, f7, true, false, true, true);
        assert(!pl.repeatedRenew && !pl.hasAction());
        assert(!std::strcmp(pl.reason, "after-no-heavy"));
    }
    // Exact boundary rejects.
    {
        const auto check = [&](const EW &x, const char *expect, bool freshPrev = true) {
            EW y = x;
            if (freshPrev) y.previous.ms = kFieldNow - 100; // fresh previous sample
            why = nullptr;
            const bool ok = h.repeatedBeaconRecurrenceEvidence(o, kFieldNow, y, &why);
            assert(!ok);
            assert(why && !std::strcmp(why, expect));
            const auto p = h.planLoss(o, kFieldNow, v, y, true, false, true, true);
            assert(!p.repeatedRenew && !p.hasAction());
        };
        EW bad; bad = f; bad.lastDeliveryAt = f.lastHeavyBurstAt - 1; check(bad, "after-no-heavy");
        bad = f; bad.lastHeavyBurstAt = kRestored; check(bad, "after-no-heavy"); // heavy == restoredAt
        bad = f; bad.beaconCadenceAt = kRestored; check(bad, "after-no-cadence");
        bad = f; bad.lastDeliveryAt = kFieldNow + 1; check(bad, "after-no-traffic");
        bad = f; bad.lastHeavyBurstAt = kFieldNow + 1; check(bad, "after-no-heavy");
        bad = f; bad.previous.ms = kFieldNow - 2501; check(bad, "state", false);
    }
    printf("late6 boundaries: 5s 909557/909558, 7s 918318/918319, heavy==restored, delivery<heavy, cadence==restored, future/stale rejected\n");
}

static void negatives() {
    const Owner o = own(97, 97);
    const MtkRxRescan v = visit();
    const MtkHomeRenew h = home97();
    const bool grantAlive = kFieldNow < kDeadline;
    // 1) 64-frame-only burst: witnessed but no heavy (peer/delivered < 512).
    {
        EW f{};
        (void)f.observe(o, smp(910240, 1000, 100, 10, 1000, 10, 910173), false,false,true,false,false);
        (void)f.observe(o, smp(911303, 1000, 100, 11, 1000, 10, 911303), false,false,true,false,false);
        (void)f.observe(o, smp(911318, 1064, 164, 20, 1064, 20, 911303), false,false,true,false,false);
        (void)f.observe(o, smp(913476, 1064, 164, 21, 1064, 20, 911303), false,false,true,false,false);
        assert(f.witnessedBurstAt == 911318 && f.heavyBurstAt == 0 && f.lastHeavyBurstAt == 0);
        assert(!h.repeatedBeaconRecurrenceEvidence(o, kFieldNow, f, nullptr));
        // No receipt at 914557: same 64-frame values, quiet 3239, beacon age 3254.
        assert(f.observe(o, smp(kFieldNow, 1064, 164, 22, 1064, 20, 911303), true, false, true, false, false) == EW::BeaconLoss);
        const auto p = h.planLoss(o, kFieldNow, v, f, true, false, true, grantAlive);
        assert(p.mayRenewHeavy && !p.repeatedRenew && !p.hasAction());
        assert(!std::strcmp(p.reason, "after-no-heavy"));
    }
    // 2) Old-grant heavy residue (heavy <= restoredAt) with post-restore traffic.
    {
        EW f = fieldFlow(o);
        f.lastHeavyBurstAt = kRestored - 10;
        assert(!h.repeatedBeaconRecurrenceEvidence(o, kFieldNow, f, nullptr));
        const auto p = h.planLoss(o, kFieldNow, v, f, true, false, true, grantAlive);
        assert(!p.repeatedRenew && !p.hasAction());
        assert(!std::strcmp(p.reason, "after-no-heavy"));
    }
    // 3) Expired grant: production gate selector false; plan reason expired.
    {
        const auto p = h.planLoss(o, kFieldNow, v, fieldFlow(o), true, false, true, false);
        assert(!p.repeatedRenew && !p.hasAction() && !std::strcmp(p.reason, "expired"));
        assert(!MtkHomeRenew::repeatedRecurrenceOnly(true, false, false, true,
                                                     MtkHomeRenew::RepeatedBeaconLoss, false, true));
        assert(!MtkHomeRenew::repeatedRecurrenceOnly(false, false, false, true,
                                                     MtkHomeRenew::RepeatedBeaconLoss, false, true));
    }
    // 4) Scan change resets watch/latch; no trigger / no recurrence.
    {
        EW f = fieldFlow(o);
        S chg = smp(913600, 1600, 200, 22, 1600, 20, 911303);
        chg.scanStart = 900000;
        assert(f.observe(o, chg, false, false, true, false, false) == EW::None);
        assert(f.lastHeavyBurstAt == 0 && f.witnessedBurstAt == 0);
        assert(f.observe(o, fieldLossSample(), true, false, true, false, false) == EW::None);
        assert(!h.repeatedBeaconRecurrenceEvidence(o, kFieldNow, f, nullptr));
        const auto p = h.planLoss(o, kFieldNow, v, f, true, false, true, grantAlive);
        assert(!p.repeatedRenew && !p.hasAction());
    }
    // 5) Identity change resets watch/latch; old owner cannot reuse.
    {
        EW f = fieldFlow(o);
        const Owner o98 = own(98, 98);
        assert(f.observe(o98, fieldLossSample(), true, false, true, false, false) == EW::None);
        assert(f.lastHeavyBurstAt == 0 && f.witnessedBurstAt == 0 && f.owner == o98);
        assert(!h.repeatedBeaconRecurrenceEvidence(o, kFieldNow, f, nullptr));
        // Flow owner mismatch vs home owner is rejected too.
        EW f2 = fieldFlow(o); f2.owner = o98;
        assert(!h.repeatedBeaconRecurrenceEvidence(o, kFieldNow, f2, nullptr));
    }
    // 6) Recovery traffic: receipt in the trigger sample => no BeaconLoss; a
    // receipt after heavy+2 s clears the latch.
    {
        EW f = fieldFlow(o);
        S rec = smp(kFieldNow, 1700, 250, 23, 1700, 25, 911303); // peer/delivered change
        assert(f.observe(o, rec, true, false, true, false, false) == EW::None);
        assert(f.lastHeavyBurstAt == 0); // receipt > 2 s after heavy clears latch
        const auto p = h.planLoss(o, kFieldNow, v, f, true, false, true, grantAlive);
        assert(!p.repeatedRenew && !p.hasAction());
        // Later quiet sample cannot use the cleared heavy.
        assert(!h.repeatedBeaconRecurrenceEvidence(o, kFieldNow + 1000, f, nullptr));
    }
    // 7) Healthy idle: advancing beacons + deliveries, no witness -> no loss.
    {
        EW f{};
        for (uint64_t t = 910000; t <= kFieldNow; t += 1000) {
            const S s = smp(t, 1000 + (t - 910000), 100, 10 + (t - 910000) / 1000,
                            1000 + (t - 910000), 10 + (t - 910000) / 100, t - 50);
            assert(f.observe(o, s, true, false, true, false, false) == EW::None);
        }
        assert(f.lastHeavyBurstAt == 0 && f.witnessedBurstAt == 0);
        assert(!h.repeatedBeaconRecurrenceEvidence(o, kFieldNow, f, nullptr));
        const auto p = h.planLoss(o, kFieldNow, v, f, true, false, true, grantAlive);
        assert(!p.repeatedRenew && !p.hasAction());
    }
    // 8) 5 s cooldown: at 914000 (4500 ms) no trigger/action; witness preserved;
    // at 914557 the same witness triggers once.
    {
        EW f = fieldFlow(o);
        assert(!h.canRepeatAfterHeavyBeaconLoss(o, 914000, &v, f.lastDeliveryAt, f.lastHeavyBurstAt));
        assert(f.observe(o, smp(914000, 1600, 200, 22, 1600, 20, 911303), false, false, true, false, false) == EW::None);
        assert(f.lastHeavyBurstAt == 911318 && f.witnessedBurstAt == 911318);
        const bool mrh = h.canRepeatAfterHeavyBeaconLoss(o, kFieldNow, &v, f.lastDeliveryAt, f.lastHeavyBurstAt);
        const bool ev = h.repeatedBeaconRecurrenceEvidence(o, kFieldNow, f, nullptr);
        const bool target = MtkHomeRenew::repeatedRecurrenceOnly(false, false, false, mrh, h.trigger, grantAlive, ev);
        assert(target && f.observe(o, fieldLossSample(), MtkHomeRenew::mayStartForGate(mrh, true, target, false),
                                   false, true, false, false) == EW::BeaconLoss);
    }
    // 9) Post-action failure / new grant old-burst / exhausted 3-120 budget:
    // bounded, no infinite repeat.
    {
        MtkHomeRenew bad = h;
        bad.attempts = 6; bad.failures = 1; bad.phase = MtkHomeRenew::Failed;
        bad.releaseRc = -11; bad.releaseEpoch = 97; bad.trigger = MtkHomeRenew::RepeatedBeaconLoss;
        bad.noteLiveRelease(o, kFieldNow);
        EW f = fieldFlow(o);
        // Failed attempt: no retry plan even with fresh evidence shape.
        const auto pb = bad.planLoss(o, kFieldNow + 500, v, f, true, false, true, true);
        assert(!pb.mayRenewHeavy && !pb.repeatedRenew && !pb.hasAction());
        assert(!bad.canRepeat(o, kFieldNow + 500));
        // New grant restored at 914800, old burst 911318 is residue: rejected.
        MtkHomeRenew ng = h;
        ng.attempts = 6; ng.grants = 6; ng.restores = 6; ng.epoch = 98;
        ng.sixOwner = own(98, 98); ng.releaseEpoch = 97; ng.restoredAt = 914800;
        ng.received = {98, 98, 97, 1, 2, 111}; ng.trigger = MtkHomeRenew::RepeatedBeaconLoss;
        ng.noteLiveRelease(o, kFieldNow);
        EW oldBurst = fieldFlow(o); oldBurst.owner = own(98, 98);
        assert(!ng.repeatedBeaconRecurrenceEvidence(own(98, 98), 920000, oldBurst, nullptr));
        // Fresh burst on new grant (918500): the 3/120 ring still has old
        // 270810, so ONE more bounded recurrence is allowed at 920000 (5 s
        // cooldown from restoredAt 914800); its release fills the ring with
        // recent [909262,914557,920000] and blocks further recurrence.
        EW f2{};
        (void)f2.observe(own(98, 98), smp(918300, 1000, 100, 10, 1000, 10, 918200), false,false,true,false,false);
        (void)f2.observe(own(98, 98), smp(918450, 1000, 100, 11, 1000, 10, 918350), false,false,true,false,false);
        (void)f2.observe(own(98, 98), smp(918500, 1600, 200, 20, 1600, 20, 918350), false,false,true,false,false);
        (void)f2.observe(own(98, 98), smp(919800, 1600, 200, 21, 1600, 20, 918350), false,false,true,false,false);
        assert(f2.lastHeavyBurstAt == 918500 && f2.lastDeliveryAt == 918500);
        assert(ng.liveReleaseAvailable(own(98, 98), 920000));
        assert(ng.repeatedBeaconRecurrenceEvidence(own(98, 98), 920000, f2, nullptr));
        const auto p2 = ng.planLoss(own(98, 98), 920000, v, f2, true, false, true, true);
        assert(p2.mayRenewHeavy && p2.repeatedRenew && p2.hasAction());
        // Second release at 920000: ring becomes [909262,914557,920000],
        // next=0 oldest=909262 -> budget unavailable until 1029262.
        MtkHomeRenew ng2 = ng; ng2.attempts = 7; ng2.releaseEpoch = 98;
        ng2.trigger = MtkHomeRenew::RepeatedBeaconLoss;
        ng2.noteLiveRelease(own(98, 98), 920000);
        assert(!ng2.liveReleaseAvailable(own(98, 98), 920100));
        // Third fresh burst on new grant 99 (restoredAt 920500) at 926000:
        // cooldown/evidence ok but original 3/120 budget blocks (reason release-budget).
        MtkHomeRenew ng3 = ng2; ng3.attempts = 8; ng3.epoch = 99; ng3.sixOwner = own(99, 99);
        ng3.releaseEpoch = 98; ng3.restoredAt = 920500;
        ng3.received = {99, 99, 97, 1, 2, 111};
        EW f3{};
        (void)f3.observe(own(99, 99), smp(920700, 1000, 100, 10, 1000, 10, 920600), false,false,true,false,false);
        (void)f3.observe(own(99, 99), smp(920850, 1000, 100, 11, 1000, 10, 920800), false,false,true,false,false);
        (void)f3.observe(own(99, 99), smp(921000, 1600, 200, 20, 1600, 20, 920800), false,false,true,false,false);
        // Continue sampling within 2500 ms / 7 s witness expiry (no reset/clear).
        for (uint64_t t : {922500ULL, 924000ULL, 925500ULL, 926000ULL})
            (void)f3.observe(own(99, 99), smp(t, 1600, 200, 21, 1600, 20, 920800), false,false,true,false,false);
        assert(f3.lastHeavyBurstAt == 921000 && f3.lastDeliveryAt == 921000 &&
               f3.witnessedBurstAt == 921000 && f3.previous.ms == 926000);
        assert(!ng3.liveReleaseAvailable(own(99, 99), 926000));
        const auto p3 = ng3.planLoss(own(99, 99), 926000, v, f3, true, false, true, true);
        assert(!p3.mayRenewHeavy && !p3.repeatedRenew && !p3.hasAction());
        assert(!std::strcmp(p3.reason, "release-budget"));
        // 120 s after 909262 (1,029,262) the rolling window reopens, but the
        // 921000 burst is >7 s stale, so the old event still cannot rearm.
        assert(ng3.liveReleaseAvailable(own(99, 99), 1029300));
        assert(!ng3.repeatedBeaconRecurrenceEvidence(own(99, 99), 1029300, f3, nullptr)); // stale >7s
        assert(!ng3.planLoss(own(99, 99), 1029300, v, f3, true, false, true, true).repeatedRenew);
    }
    printf("late6 negatives: 64-frame-only, old-grant residue, expired, scan/identity change, recovery traffic, healthy idle, 5s cooldown, failed/new-grant/budget bounded\n");
}
#endif

int main() {
#ifdef LATE5_BASELINE
    baselineReplay();
    printf("late6 repeated-recurrence replay (late5 baseline): passed\n");
#else
    newReplay();
    blockerReplay();
    boundaries();
    negatives();
    printf("late6 repeated-recurrence replay: passed\n");
#endif
    return 0;
}
