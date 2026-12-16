// late5 production-wired dynamic replay:
// - earlyAfterScanOnly/canSubmitEarlyRenewal (the only new gate), planLoss,
//   canRepeatAfterHeavyBeaconLoss, canRestoreOnBeaconLoss, classifyHeldHome,
//   lastFailureApplies; real EchoWatch::observe and mtk_rxwatch_step.
// - Expired grant (no grantAlive) still reaches ExpiredBulk and Echo->Peer.
// - Near-deadline first live BeaconLoss still renews directly (no visit gate).
// - 3-10 s AfterScan target recurrence, transient blockers release once;
//   recovery/scan/identity/expiry/committed-cancel negatives.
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
             uint32_t ack, uint64_t beacon, uint32_t requests = 10) {
    S s{};
    s.ms = ms; s.peer = peer; s.wide = wide; s.mcu = mcu; s.delivered = del;
    s.requests = requests; s.acked = ack; s.scanStart = 893078; s.beaconMs = beacon;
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
static MtkHomeRenew home() {
    MtkHomeRenew h{};
    h.trigger = MtkHomeRenew::AfterScan;
    h.phase = MtkHomeRenew::Restored;
    h.issuedAt = 898684;
    h.restoredAt = 898900; // inferred field bound
    h.received = {76, 76, 97, 1, 2, 111};
    h.epoch = 76;
    h.sixOwner = own(76, 76);
    h.releaseEpoch = 75;
    h.releaseRc = 0;
    h.attempts = 4; h.grants = 4; h.restores = 4;
    for (uint64_t t : {197870ULL, 249930ULL, 898684ULL}) h.noteLiveRelease(own(76, 76), t);
    return h;
}
static EW tailFlow(const Owner &o) {
    EW f{};
    (void)f.observe(o, smp(899447, 1000, 100, 61714, 1000, 10, 899351), false, false, true, false, false);
    (void)f.observe(o, smp(900523, 1600, 200, 62008, 1600, 20, 900476), false, false, true, false, false);
    (void)f.observe(o, smp(902000, 1600, 200, 62400, 1600, 20, 901900), false, false, true, false, false);
    (void)f.observe(o, smp(902455, 2200, 300, 62455, 2200, 30, 902419), false,false,true,false,false);
    (void)f.observe(o, smp(902670, 2350, 400, 62470, 2400, 40, 902419), false,false,true,false,false);
    assert(f.heavyBurstAt == 902455 && f.lastHeavyBurstAt == 902455 && f.lastDeliveryAt == 902670);
    return f;
}
// Field production submit state for the targeted AfterScan early renewal.
static MtkHomeRenew::EarlyRenewGate fieldGate(const Owner &o, const MtkHomeRenew &h, uint64_t now) {
    MtkHomeRenew::EarlyRenewGate g{};
    g.grantAlive = now < 1498686; // observed grant76 deadline
    g.waitingRenewal = h.waiting();
    g.releaseEpochDiff = h.releaseEpoch != o.grant;
    g.liveReleaseAvailable = h.liveReleaseAvailable(o, now);
    g.renewalPreconditions = true; // observed field grant/geometry/command at 903200
    return g;
}
static EW::Trigger sampleAt(EW &f, const Owner &o, uint64_t ms, bool mayStart, bool earlier, bool recovery = false) {
    if (recovery)
        return f.observe(o, smp(ms, 2450, 500, 62580, 2500, 50, 903150), mayStart, false, true, earlier, false);
    return f.observe(o, smp(ms, 2350, 400, 62470, 2400, 40, 902419), mayStart, false, true, earlier, false);
}

int main() {
    const Owner o76 = own(76, 76);
    const MtkRxRescan v = visit();
    const MtkHomeRenew h = home();
    const uint64_t T = 903200; // field fast Heavy point (quiet 530, beaconAge 781)

    // 1) Production gate selector: only non-expired, no mayScan/mayRenew, verified
    // AfterScan early renewal is intercepted; no hard-filled reachability.
    {
        EW f = tailFlow(o76);
        const bool mrh = h.canRepeatAfterHeavyBeaconLoss(o76, T, &v, f.lastDeliveryAt, f.lastHeavyBurstAt);
        const bool afterVerify = h.afterVerifiedHome(o76, v);
        assert(mrh && afterVerify);
        assert(MtkHomeRenew::earlyAfterScanOnly(false, false, false, mrh, MtkHomeRenew::AfterScan, afterVerify));
        assert(!MtkHomeRenew::earlyAfterScanOnly(true, false, false, mrh, MtkHomeRenew::AfterScan, afterVerify));
        assert(!MtkHomeRenew::earlyAfterScanOnly(false, true, false, mrh, MtkHomeRenew::AfterScan, afterVerify));
        assert(!MtkHomeRenew::earlyAfterScanOnly(false, false, true, mrh, MtkHomeRenew::AfterScan, afterVerify));
        MtkHomeRenew::EarlyRenewGate g = fieldGate(o76, h, T);
        const bool can = MtkHomeRenew::canSubmitEarlyRenewal(g);
        assert(can);
        const bool ms = MtkHomeRenew::mayStartForGate(mrh, true, true, !can);
        assert(ms);
        assert(sampleAt(f, o76, T, ms, true) == EW::HeavyBeaconLoss);
        const auto p = h.planLoss(o76, T, v, f, true, true, true);
        assert(p.mayRenewHeavy && p.heavyRenew && !p.earlyRepeat && !p.beaconRenew);
    }

    // 2) Transient blockers: witness preserved while blocked; release triggers
    // exactly once; next tick does not retrigger.
    struct B { const char *name; void (*set)(MtkHomeRenew::EarlyRenewGate &); };
    const B blockers[] = {
        {"scanWaiting", [](MtkHomeRenew::EarlyRenewGate &g){ g.scanWaiting = true; }},
        {"scanAttached", [](MtkHomeRenew::EarlyRenewGate &g){ g.scanAttached = true; }},
        {"scanCached", [](MtkHomeRenew::EarlyRenewGate &g){ g.scanCached = true; }},
        {"forcedMismatch", [](MtkHomeRenew::EarlyRenewGate &g){ g.forcedMismatch = true; }},
        {"partialBlocked", [](MtkHomeRenew::EarlyRenewGate &g){ g.partialBlocked = true; }},
        {"menuGrant", [](MtkHomeRenew::EarlyRenewGate &g){ g.menuGrant = true; }},
        {"tokenBlocked", [](MtkHomeRenew::EarlyRenewGate &g){ g.tokenBlocked = true; }},
        {"commandBlocked", [](MtkHomeRenew::EarlyRenewGate &g){ g.commandBlocked = true; }},
        {"radioBlocked", [](MtkHomeRenew::EarlyRenewGate &g){ g.radioBlocked = true; }},
        {"ownerBlocked", [](MtkHomeRenew::EarlyRenewGate &g){ g.ownerBlocked = true; }},
        {"stallFreeze", [](MtkHomeRenew::EarlyRenewGate &g){ g.stallFreeze = true; }},
        {"grantNotAlive", [](MtkHomeRenew::EarlyRenewGate &g){ g.grantAlive = false; }},
        {"releaseEpochSame", [](MtkHomeRenew::EarlyRenewGate &g){ g.releaseEpochDiff = false; }},
        {"noReleaseBudget", [](MtkHomeRenew::EarlyRenewGate &g){ g.liveReleaseAvailable = false; }},
    };
    for (const auto &b : blockers) {
        EW f = tailFlow(o76);
        const uint64_t wB = f.witnessedBurstAt, hB = f.heavyBurstAt, lB = f.lastHeavyBurstAt, dB = f.lastDeliveryAt;
        const bool mrh = h.canRepeatAfterHeavyBeaconLoss(o76, T, &v, f.lastDeliveryAt, f.lastHeavyBurstAt);
        const bool need = MtkHomeRenew::earlyAfterScanOnly(false, false, false, mrh, h.trigger, h.afterVerifiedHome(o76, v));
        assert(need && mrh);
        MtkHomeRenew::EarlyRenewGate g = fieldGate(o76, h, T);
        b.set(g);
        const bool can = MtkHomeRenew::canSubmitEarlyRenewal(g);
        assert(!can);
        const bool msBlocked = MtkHomeRenew::mayStartForGate(mrh, true, need, !can);
        assert(!msBlocked);
        assert(sampleAt(f, o76, T, msBlocked, true) == EW::None);
        assert(f.witnessedBurstAt == wB && f.heavyBurstAt == hB && f.lastHeavyBurstAt == lB && f.lastDeliveryAt == dB);
        assert(sampleAt(f, o76, T + 100, msBlocked, true) == EW::None);
        assert(f.heavyBurstAt == hB && f.witnessedBurstAt == wB);
        g = fieldGate(o76, h, T + 200);
        const bool can2 = MtkHomeRenew::canSubmitEarlyRenewal(g);
        assert(can2);
        const bool msUnblocked = MtkHomeRenew::mayStartForGate(mrh, true, need, !can2);
        assert(msUnblocked);
        int triggers = 0;
        if (sampleAt(f, o76, T + 200, msUnblocked, true) == EW::HeavyBeaconLoss) ++triggers;
        assert(triggers == 1 && f.heavyBurstAt == 0 && f.witnessedBurstAt == 0);
        const bool mrh2 = h.canRepeatAfterHeavyBeaconLoss(o76, T + 300, &v, f.lastDeliveryAt, f.lastHeavyBurstAt);
        const bool need2 = MtkHomeRenew::earlyAfterScanOnly(false, false, false, mrh2, h.trigger, h.afterVerifiedHome(o76, v));
        if (sampleAt(f, o76, T + 300, MtkHomeRenew::mayStartForGate(mrh2, true, need2, false), true) == EW::HeavyBeaconLoss) ++triggers;
        assert(triggers == 1);
    }
    printf("targeted gate + blockers: %zu cases preserved witness, triggered exactly once\n",
           sizeof(blockers) / sizeof(blockers[0]));

    // 3) Expired grant: now >= deadline, grantAlive false. The minimal gate is
    // NOT applied (earlyAfterScanOnly false), so late2 mayStart allows the
    // expired EchoWatch path to reach ExpiredBulk and Echo->Peer.
    {
        const MtkRxRescan vEmpty{}; // attempts 0 -> rxRescan.available(owner) true
        const uint64_t expiredNow = 1498686; // now >= grant.deadline
        assert(expiredNow >= 1498686);
        const bool mayScanE = vEmpty.available(o76);
        const bool mayRenewE = h.canRepeat(o76, expiredNow);
        const bool mrhE = h.canRepeatAfterHeavyBeaconLoss(o76, expiredNow, &vEmpty, 0, 0);
        const bool afterVerifyE = h.afterVerifiedHome(o76, vEmpty);
        const bool gateNeeded = MtkHomeRenew::earlyAfterScanOnly(true, mayScanE, mayRenewE, mrhE,
                                                                 h.trigger, afterVerifyE);
        assert(!gateNeeded);
        // late2 expired branch: mayRecover = !scanRunning/looking/active/pending &&
        // !waiting && releaseEpoch != grant.epoch; atHome true. No grantAlive gate.
        const bool mayRecoverE = !h.waiting() && h.releaseEpoch != o76.grant;
        const bool mayStartE = MtkHomeRenew::mayStartForGate(mayRecoverE, true, gateNeeded, true);
        assert(mayStartE);
        // 3a) ExpiredBulk on an expired grant (no live lease release).
        EW f{};
        // No beacon advance on the expired grant: no witnessed burst, so only
        // the expired path can trigger (ExpiredBulk), not ordinary BeaconLoss.
        assert(f.observe(o76, smp(903000, 1000, 100, 10, 1000, 10, 903150), mayStartE, true, true, false, false) == EW::None);
        assert(f.observe(o76, smp(903200, 1700, 700, 20, 1700, 20, 903150), mayStartE, true, true, false, false) == EW::None);
        assert(f.observe(o76, smp(904500, 1700, 700, 21, 1700, 20, 903150), mayStartE, true, true, false, false) == EW::None);
        const auto tr = f.observe(o76, smp(905800, 1700, 700, 22, 1700, 20, 903150), mayStartE, true, true, false, false);
        assert(tr == EW::ExpiredBulk);
        const auto demand = (tr == EW::ExpiredBulk) ? MtkHomeRenew::ExpiredBulk : MtkHomeRenew::Peer;
        assert(demand == MtkHomeRenew::ExpiredBulk);
        // 3b) Echo trigger on an expired grant maps to Peer demand (production mapping).
        EW e{};
        assert(e.observe(o76, smp(903000, 1000, 100, 10, 1000, 10, 903150), mayStartE, true, true, false, false) == EW::None);
        assert(e.observe(o76, smp(903200, 1700, 700, 20, 1700, 10, 903150), mayStartE, true, true, false, false) == EW::None);
        assert(e.observe(o76, smp(904000, 1700, 700, 21, 1700, 10, 903150, 10), mayStartE, true, true, false, false) == EW::None);
        uint64_t t = 905000;
        for (int i = 0; i < 6; ++i, t += 1000) {
            const auto tr2 = e.observe(o76, smp(t, 1700, 700, 22 + i, 1700, 10, 903150, 13 + i),
                                       mayStartE, true, true, false, false);
            if (i < 5) assert(tr2 == EW::None);
            else {
                assert(tr2 == EW::Echo);
                const auto d2 = (tr2 == EW::ExpiredBulk) ? MtkHomeRenew::ExpiredBulk : MtkHomeRenew::Peer;
                assert(d2 == MtkHomeRenew::Peer);
            }
        }
        printf("expired path: no grantAlive gate -> ExpiredBulk and Echo->Peer reachable\n");
    }

    // 4) Near-deadline first live BeaconLoss: mayScan/canRestoreOnBeaconLoss can
    // renew directly even when remaining lifetime < visit time. No new gate.
    {
        MtkRxRescan vEmpty{}; // attempts 0 -> rxRescan.available(owner) true
        const uint64_t near = 1498000, deadline = 1498686;
        assert(deadline - near < MtkRxRescan::scanMs + MtkRxRescan::proofMs + 1000);
        assert(vEmpty.available(o76));
        assert(h.canRestoreOnBeaconLoss(o76)); // first live BeaconLoss
        EW live{};
        const bool mayStartEarly = MtkHomeRenew::mayStartForGate(vEmpty.available(o76), true, false, true);
        assert(live.observe(o76, smp(1495000, 1000, 100, 100, 1000, 10, 1494900), mayStartEarly, false, true, false, false) == EW::None);
        assert(live.observe(o76, smp(1495500, 1600, 200, 110, 1600, 20, 1495200), mayStartEarly, false, true, false, false) == EW::None);
        const auto tr = live.observe(o76, smp(near, 1600, 200, 120, 1600, 20, 1495200), mayStartEarly, false, true, false, false);
        assert(tr == EW::BeaconLoss);
        const bool mayScan = vEmpty.available(o76);
        const bool mayRenew = h.canRepeat(o76, near);
        const bool mayRenewHeavy = h.canRepeatAfterHeavyBeaconLoss(o76, near, &vEmpty, live.lastDeliveryAt, live.lastHeavyBurstAt);
        const bool afterVerify = h.afterVerifiedHome(o76, vEmpty);
        const bool need = MtkHomeRenew::earlyAfterScanOnly(false, mayScan, mayRenew, mayRenewHeavy, h.trigger, afterVerify);
        assert(!need);
        const bool mayRecover = mayScan || mayRenew || mayRenewHeavy;
        const bool mayStart = MtkHomeRenew::mayStartForGate(mayRecover, true, need, true);
        assert(mayStart && mayScan && live.lastDeliveryAt == 1495500);
        const auto p = h.planLoss(o76, near, vEmpty, live, true, false, true);
        assert(p.mayScan && p.beaconRenew);
        // production action order: no heavy/earlyRepeat; beaconRenew calls
        // serviceHeldHome(BeaconLoss) directly (canRestoreOnBeaconLoss true).
        assert(!p.heavyRenew && !p.earlyRepeat);
        printf("near-deadline first live BeaconLoss: plan beaconRenew direct (no visit gate)\n");
    }

    // 5) Negatives while blocked: recovery, scan change, witness expiry,
    // identity change invalidate old witness; release must not trigger.
    {
        EW f = tailFlow(o76);
        (void)sampleAt(f, o76, 905100, false, true, true);
        assert(f.heavyBurstAt == 0 && f.lastHeavyBurstAt == 0);
        assert(!h.canRepeatAfterHeavyBeaconLoss(o76, 905200, &v, f.lastDeliveryAt, f.lastHeavyBurstAt));
        assert(sampleAt(f, o76, 905200, false, true) == EW::None);
    }
    {
        EW f = tailFlow(o76);
        S s = smp(903200, 2350, 400, 62470, 2400, 40, 902419);
        s.scanStart = 900000;
        assert(f.observe(o76, s, false, false, true, true, false) == EW::None);
        assert(f.lastHeavyBurstAt == 0 && f.heavyBurstAt == 0 && f.witnessedBurstAt == 0);
    }
    {
        EW f = tailFlow(o76);
        for (uint64_t t : {903747ULL, 905041ULL, 906982ULL, 908275ULL, 909800ULL})
            (void)sampleAt(f, o76, t, false, true);
        assert(f.heavyBurstAt == 0 && f.witnessedBurstAt == 0);
        const bool mrh = h.canRepeatAfterHeavyBeaconLoss(o76, 909800, &v, f.lastDeliveryAt, f.lastHeavyBurstAt);
        assert(sampleAt(f, o76, 909800, mrh, true) == EW::None);
    }
    {
        EW f = tailFlow(o76);
        assert(sampleAt(f, own(77, 77), 903200, false, true) == EW::None);
        assert(f.lastHeavyBurstAt == 0 && f.heavyBurstAt == 0 && f.witnessedBurstAt == 0);
    }
    printf("negatives: recovery/scan-change/expiry/identity-change leave no trigger\n");

    // 6) Committed / cancelled / failure attribution:
    // - true + abort failure -> HeldFailed (not recovered/ok);
    // - committed pending != recovery;
    // - later other-attempt LeaseExpiry failure must not update old home-visit;
    // - same-attempt failure applies; bits replaced, not ORed (tested via helper).
    {
        const uint32_t attB = h.attempts, failB = h.failures;
        MtkHomeRenew c = h;
        ++c.attempts;
        c.trigger = MtkHomeRenew::RepeatedBeaconLoss;
        c.phase = MtkHomeRenew::WaitGrant;
        assert(MtkHomeRenew::classifyHeldHome(true, attB, c.attempts, failB, c.failures,
                                              c.phase, c.releaseRc, c.acquireRc) == MtkHomeRenew::HeldCommitted);
        MtkHomeRenew bad = c;
        bad.releaseRc = -11;
        bad.phase = MtkHomeRenew::Failed;
        ++bad.failures;
        assert(MtkHomeRenew::classifyHeldHome(true, attB, bad.attempts, failB, bad.failures,
                                              bad.phase, bad.releaseRc, bad.acquireRc) == MtkHomeRenew::HeldFailed);
        assert(MtkHomeRenew::classifyHeldHome(false, attB, attB, failB, failB,
                                              MtkHomeRenew::Restored, 0, 0) == MtkHomeRenew::HeldRejected);
        // Same-attempt failure applies; later LeaseExpiry attempt (attempts+1)
        // and old home-visit (lastWasRenew=false) do not.
        assert(MtkHomeRenew::lastFailureApplies(true, 7, 7, 3, 4));
        assert(!MtkHomeRenew::lastFailureApplies(true, 7, 8, 3, 4));
        assert(!MtkHomeRenew::lastFailureApplies(false, 7, 7, 3, 4));
        assert(!MtkHomeRenew::lastFailureApplies(true, 7, 7, 3, 3));
        const auto pb = bad.planLoss(o76, T + 300, v, tailFlow(o76), true, true, true);
        assert(!pb.mayRenewHeavy && !pb.heavyRenew && !pb.earlyRepeat && !pb.beaconRenew && !pb.mayRenew);
    }
    printf("committed/cancelled: committed != recovery; abort-failed=true -> HeldFailed; lastFailureApplies same-attempt only\n");
    printf("late5 submit replay: passed\n");
    return 0;
}
