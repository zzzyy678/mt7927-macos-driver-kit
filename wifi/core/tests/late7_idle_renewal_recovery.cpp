// SPDX-License-Identifier: ISC
// late7 idle-renewal recovery replay for the ack-window failure.
// Uses production observer, policy, and gate helpers. Service composition,
// counter deltas, unsampled timestamps, and command results are synthetic.
// It does not exercise I/O, issue commands, or establish firmware recovery.
//
// Field evidence (repeat112-a31d/deploy/ack-window, Core 581CDFBE = late6):
//   Grant 82 came from an idle-lease-expiry renewal: previous deadline
//   2588217, issued 2588421, requested 2588422, observed 2588438, token 82.
//   finishIdleRenewal() leaves phase Idle, attempts/grants 10, restores 8,
//   failures 0. The old home visit seq95 belongs to grant 75 and is exhausted.
//   On grant 82 a real load starts: n14 (3010094) is a witnessed burst with no
//   heavy; n18 (3011168) is the first recorded strong delivery (heavy 3011168);
//   later beacons/cadence end at 3029209, heavy 3029256, last delivery 3029472.
//   Traffic then stops. At the recorded snapshot n94 (3030551)
//   the watch still holds burst/witness 3029472 and heavy 3029256; quiet is
//   1079 ms, beacon age 1342 ms (>= 4*103 ms), heavy age 1295 ms (<= 2 s).
//   At n120 (3037026) the 7 s witness expiry has cleared burst/heavy while
//   keeping lastHeavy 3029256 / delivery 3029472 / cadence 3029209 / witness 1;
//   MtkLossRecovery there was action none result state, liveAvail 1.
//   At 3038325 MtkMainHomeGate was "deny phase", MtkAttReloads became 1.
//
// Compile from wifi/core, with LATE6_SRC pointing at the old headers:
//   new:      clang++ -std=c++17 -Wall -Wextra -Werror -pedantic \
//               -Isrc \
//               tests/late7_idle_renewal_recovery.cpp
//   baseline: clang++ -std=c++17 -Wall -Wextra -Werror -pedantic -DLATE6_BASELINE \
//               -I"$LATE6_SRC" \
//               tests/late7_idle_renewal_recovery.cpp
//
// The same source runs both builds. With -DLATE6_BASELINE it proves the old
// late6 code cannot act at the ack-window loss (mayRecover/mayStart all 0, no
// trigger, no plan action, no commit/restore, allowMainHome deny "phase" so the
// old path falls through to the MAIN reload). Without the define it drives the
// late7 production methods and asserts the bounded idle-data recovery.
#include <cassert>
#include <cstdio>
#include <cstring>
#include <initializer_list>
#include <vector>
#include "MtkRxWatch.h"
#include "MtkRxRescan.hpp"
#include "MtkHomeRenew.hpp"

using Owner = MtkRxRescan::Owner;
using EW = MtkRxRescan::EchoWatch;
using S = MtkRxRescan::EchoWatch::Sample;

// ---------------------------------------------------------------------------
// Field constants (ack-window)
// ---------------------------------------------------------------------------
static constexpr uint64_t kPrevDeadline   = 2588217; // MtkHomeRenewTiming previousDeadlineMs
static constexpr uint64_t kIdleIssued     = 2588421; // MtkHomeRenewTiming issuedMs
#ifndef LATE6_BASELINE
static constexpr uint64_t kGrant82Observed= 2588438; // MtkHomeGrantExpiry observedMs
static constexpr uint64_t kIdleFinish     = 2589430; // synthetic finish before the 1 s timeout
#endif
static constexpr uint64_t kGrant82Deadline= 3188422; // MtkHomeGrantTiming deadlineMs
static constexpr uint64_t kPrevRestored   = 1389000; // inferred prior restore; idle finish must not move it
static constexpr uint64_t kFirstBurst     = 3010094; // n14: witnessed burst, no heavy -> must not set idleData
static constexpr uint64_t kFirstHeavy     = 3011168; // n18: first replayed strong delivery -> idleDataRestoredAt
static constexpr uint64_t kLastBeacon     = 3029209; // MtkRxPeerWatch cadenceMs at loss
static constexpr uint64_t kLastHeavy      = 3029256; // MtkRxPeerWatch lastHeavyBurstMs
static constexpr uint64_t kLastDelivery   = 3029472; // MtkRxPeerWatch deliveryMs
static constexpr uint64_t kTriggerHeavy   = 3030551; // n94: first loss tick in this replay (HeavyBeaconLoss)
static constexpr uint64_t kTriggerOrdinary= 3031630; // heavy > 2 s: ordinary BeaconLoss fallback
static constexpr uint64_t kLateDiag       = 3037026; // n120: > 7 s; old diagnostic point (witness/heavy expired)
static constexpr uint64_t kReloadAt       = 3038325; // MtkIoDiagAtMs of reload 1 / MtkMainHomeGate deny phase

// ---------------------------------------------------------------------------
// Small constructors
// ---------------------------------------------------------------------------
static Owner own(uint64_t grant, uint64_t token, uint32_t keyInstalls = 6,
                 uint32_t attempt = 2, uint32_t fw = 0) {
    return Owner{MtkScanScope{3, 1, 97, 1, true}, grant, fw, attempt, uint8_t(token), keyInstalls};
}

static S smp(uint64_t ms, uint32_t del, uint32_t ack, uint64_t beacon, uint64_t peer,
             uint64_t wide, uint64_t mcu, uint32_t requests = 10,
             uint64_t scanStart = 893078, uint32_t survey = 2, uint16_t beaconTu = 103) {
    S s{};
    s.ms = ms; s.peer = peer; s.wide = wide; s.mcu = mcu; s.delivered = del; s.requests = requests;
    s.acked = ack; s.scanStart = scanStart; s.beaconMs = beacon; s.beaconTu = beaconTu; s.survey = survey;
    return s;
}

// Old ack-window home visit: seq 95, start 884458, done 884652, grant 74->75.
// It is Restored for grant 75 and belongs to the SAME firmware/attempt, so
// rxRescan.available(owner82) is false (exhausted) and restoredOn(owner82) is
// false. The idle path must not use it as evidence.
static MtkRxRescan visitFor(uint64_t oldGrant, uint64_t oldToken, uint64_t newGrant,
                            uint64_t newToken, uint64_t startMs, uint64_t returnMs,
                            uint8_t seq = 95) {
    MtkRxRescan v{};
    v.begin(own(oldGrant, oldToken), nullptr, startMs, 1000, 100, true, true);
    v.seq = seq;
    assert(v.returnedTo(own(newGrant, newToken)));
    v.complete(seq, returnMs, true, 1200, 150, true);
    v.observe(returnMs + 98, true, 1300, 160, returnMs + 48, 103);
    v.observe(returnMs + 948, true, 1400, 170, returnMs + 948, 103);
    v.deferred = false;
    assert(v.phase == MtkRxRescan::Restored);
    return v;
}
static MtkRxRescan visit75() {
    return visitFor(74, 74, 75, 75, 884456, 884652, 95);
}

// Home state after finishIdleRenewal() for grant 82 (field: attempts/grants 10,
// restores 8, phase Idle, trigger idle-lease-expiry, releaseEpoch 81).
// Seven releases reproduce associationAttempts 7. Earlier timestamps are
// synthetic. The last action (1388082, oldGrant 79) and liveAvail match the
// field, without assuming the exact history of all ring slots.
static MtkHomeRenew home82() {
    MtkHomeRenew h{};
    h.trigger = MtkHomeRenew::IdleLeaseExpiry;
    h.phase = MtkHomeRenew::Idle;
    h.epoch = 82;
    h.previousDeadline = kPrevDeadline;
    h.issuedAt = kIdleIssued;
    h.releaseEpoch = 81;
    h.releaseRc = 0;
    h.acquireRc = 0;
    h.attempts = 10;
    h.grants = 10;
    h.restores = 8;
    h.failures = 0;
    h.restoredAt = kPrevRestored;
    h.idleHomeConfirmations = 1;
    h.beaconLossOwner = own(79, 79); // previous repeated beacon loss under the same association
    h.sixOwner = own(82, 82);
    h.previous = {81, 81, 97, 1, 2, 111};
    h.requested = {82, 82, 97, 1, 2, 111};
    h.received = {82, 82, 97, 1, 2, 111};
#ifndef LATE6_BASELINE
    h.idleConfirmedLatch = h.idleConfirmedAt = kIdleFinish;
    h.idleDataRestoredAt = 0;
#endif
    for (uint64_t t : {229333ULL, 254780ULL, 270810ULL, 301000ULL,
                       909262ULL, 1150000ULL, 1388082ULL})
        h.noteLiveRelease(own(79, 79), t);
    return h;
}

// ---------------------------------------------------------------------------
// Production-composition replay helpers.
// These mirror servicePeerRxWatch(): note idle data on the pre-observe watch,
// compute mayScan/mayRenew/mayRenewHeavyLoss (+ late7 idleTarget), the targeted
// EarlyRenewGate, mayStartForGate, real EchoWatch::observe, then planLoss.
// ---------------------------------------------------------------------------
struct Flags {
    // scan/sixScan state (atHome = none of these)
    bool scanRunning = false, scanLooking = false, scanPending = false, scanActive = false;
    // atHome-preserving transient submit blockers
    bool scanWaiting = false, scanAttached = false, scanCached = false;
    bool scanWanted = false, userScanPending = false;
    bool parkedOrdinary = false, subsetHoldsWanted = false;
    bool partialBlocked = false, partialActive = false, forcedMismatch = false;
    bool menuGrant = false, deferred = false;
    bool ownerBlocked = false, stallFreeze = false, commandBlocked = false;
    bool radioBlocked = false, tokenBlocked = false;
    bool renewalPreconditions = true; // field grant/geometry/command validity
};

struct Decision {
    bool expiredSixHome = false;
    bool atHome = true, waitingForData = false, witnessHome = false;
    bool mayScan = false, mayRenew = false, mayRenewHeavyLoss = false;
    bool idleData = false, idleEvidence = false, idleTarget = false;
    bool earlyAfterScan = false, repeatedTarget = false;
    bool gateNeeded = false, earlyBlocked = false;
    bool mayRecover = false, mayStart = false;
    bool earlierLiveLoss = false, returned = false;
    const char *idleWhy = nullptr;
};

struct StepResult {
    S sample{};
    Decision d{};
    EW::Trigger trigger = EW::None;
    bool heavyLoss = false, beaconLoss = false;
    bool planValid = false;
    MtkHomeRenew::LossPlan plan{};
    EW flow{};
    MtkHomeRenew home{};
};

static bool atHomeOf(const Flags &fl) {
    return !fl.scanRunning && !fl.scanLooking && !fl.scanPending && !fl.scanActive;
}

// Production EarlyRenewGate + canSubmitEarlyRenewal for the field tick.
static bool submitAllowed(const MtkHomeRenew &h, const Owner &o, uint64_t now, bool grantAlive,
                          const Flags &fl) {
    MtkHomeRenew::EarlyRenewGate g{};
    g.scanRunning = fl.scanRunning;
    g.scanLooking = fl.scanLooking;
    g.scanAttached = fl.scanAttached;
    g.scanCached = fl.scanCached;
    g.scanWaiting = fl.scanWaiting;
    g.scanWanted = fl.scanWanted;
    g.userScanPending = fl.userScanPending;
    g.parkedOrdinary = fl.parkedOrdinary;
    g.subsetHoldsWanted = fl.subsetHoldsWanted;
    g.partialBlocked = fl.partialBlocked;
    g.partialActive = fl.partialActive;
    g.forcedMismatch = fl.forcedMismatch;
    g.menuGrant = fl.menuGrant;
    g.deferred = fl.deferred;
    g.ownerBlocked = fl.ownerBlocked;
    g.stallFreeze = fl.stallFreeze;
    g.commandBlocked = fl.commandBlocked;
    g.radioBlocked = fl.radioBlocked;
    g.tokenBlocked = fl.tokenBlocked;
    g.grantAlive = grantAlive;
    g.waitingRenewal = h.waiting();
    g.releaseEpochDiff = h.releaseEpoch != o.grant;
    g.liveReleaseAvailable = h.liveReleaseAvailable(o, now);
    g.renewalPreconditions = fl.renewalPreconditions;
    return MtkHomeRenew::canSubmitEarlyRenewal(g);
}

static Decision decide(const MtkHomeRenew &h, const Owner &o, uint64_t now,
                       const MtkRxRescan &visit, const EW &flow, bool eligible,
                       bool grantAlive, const Flags &fl = Flags{},
                       bool expiredSixHome = false) {
    Decision d;
    d.expiredSixHome = expiredSixHome;
    d.atHome = atHomeOf(fl);
    const bool restoredByScan = visit.restoredOn(o);
    const bool restoredByRenewal = h.canRepeat(o, now);
    d.mayScan = eligible && visit.available(o);
    d.mayRenew = eligible && (restoredByScan || restoredByRenewal) && h.releaseEpoch != o.grant;
    d.mayRenewHeavyLoss = eligible && h.releaseEpoch != o.grant &&
        h.canRepeatAfterHeavyBeaconLoss(o, now, &visit, flow.lastDeliveryAt, flow.lastHeavyBurstAt);
    d.waitingForData = !fl.scanRunning && h.phase == MtkHomeRenew::WaitData && h.earlyRxWindow(o, now);
    d.witnessHome = !expiredSixHome && d.atHome && (eligible || d.waitingForData);
    EW gateFlow = flow;
    gateFlow.previousWitness = gateFlow.previousWitness || d.witnessHome;
#ifndef LATE6_BASELINE
    d.idleData = h.idleDataRestoredOn(o);
    d.idleEvidence = h.idleBeaconRecoveryEvidence(o, now, gateFlow, grantAlive, &d.idleWhy);
    d.idleTarget = MtkHomeRenew::idleRecoveryOnly(eligible, expiredSixHome, d.mayScan, d.mayRenew,
                                                  grantAlive, h.trigger, d.idleData, d.idleEvidence);
#endif
    d.mayRecover = expiredSixHome ? (!fl.scanRunning && !fl.scanLooking && !fl.scanPending &&
                                     !fl.scanActive && !h.waiting() && h.releaseEpoch != o.grant)
                                  : (d.mayScan || d.mayRenew || d.mayRenewHeavyLoss || d.idleTarget);
    d.earlyAfterScan = MtkHomeRenew::earlyAfterScanOnly(expiredSixHome, d.mayScan, d.mayRenew,
        d.mayRenewHeavyLoss, h.trigger, h.afterVerifiedHome(o, visit));
    const bool heavyActive = flow.heavyBurstAt && now >= flow.heavyBurstAt &&
        now - flow.heavyBurstAt <= EW::heavyBurstAgeMs &&
        flow.previous.beaconTu && flow.previous.beaconTu <= 150;
    d.repeatedTarget = !heavyActive && MtkHomeRenew::repeatedRecurrenceOnly(expiredSixHome, d.mayScan, d.mayRenew,
        d.mayRenewHeavyLoss, h.trigger, grantAlive,
        h.repeatedBeaconRecurrenceEvidence(o, now, gateFlow, nullptr));
    d.gateNeeded = d.earlyAfterScan || d.repeatedTarget || d.idleTarget;
    if (d.gateNeeded) d.earlyBlocked = !submitAllowed(h, o, now, grantAlive, fl);
    d.mayStart = MtkHomeRenew::mayStartForGate(d.mayRecover, d.atHome, d.gateNeeded, d.earlyBlocked);
    // Production availableForEarlierRecovery / returned inputs for observe().
    const bool liveRenewalReady = d.mayRenewHeavyLoss || (d.mayRenew && h.liveReleaseAvailable(o, now));
    const bool scanWantedOk = (!fl.scanWanted && !fl.scanWaiting && !fl.userScanPending) ||
        (fl.scanWanted && (fl.parkedOrdinary ||
                           (fl.subsetHoldsWanted && !fl.scanWaiting && !fl.userScanPending)));
    d.earlierLiveLoss = d.atHome && (d.mayScan || liveRenewalReady) && !h.waiting() &&
        h.releaseEpoch != o.grant && !fl.scanAttached && !fl.scanCached && !fl.partialBlocked &&
        !fl.partialActive && !fl.forcedMismatch && !fl.menuGrant && !fl.deferred && scanWantedOk;
    d.returned = d.mayRenew && visit.recentHome(o, now);
    return d;
}

// Monotone synthetic counters for the field peer watch. Counters are only
// required to be monotonic; the deltas reproduce the MtkRxPeerWatch rows.
struct Feed {
    EW f{};
    Owner o{};
    uint64_t peer = 100000, wide = 50000, mcu = 1000;
    uint32_t delivered = 2000000, acked = 10000;

    S make(uint64_t ms, uint32_t dDel, uint32_t dAck, uint64_t beacon,
           uint32_t dPeer, uint32_t dWide, uint64_t dMcu) {
        delivered += dDel;
        acked += dAck;
        peer += dPeer;
        wide += dWide;
        mcu += dMcu;
        return smp(ms, delivered, acked, beacon, peer, wide, mcu);
    }
};

struct FieldStep {
    uint64_t ms;
    uint32_t dDel, dAck;
    uint64_t beacon;
    uint32_t dPeer, dWide;
    uint64_t dMcu;
};

// Reconstructed ack-window peer samples on grant 82:
//  - 3000000..3009000 healthy idle (advancing beacons, no heavy);
//  - 3010094 n14: witnessed bidirectional burst below the 512-frame heavy bar;
//  - 3011168 n18: first replayed strong delivery (heavy) -> idleDataRestoredAt;
//  - heavy bursts at the field 1 s sampledMs values up to 3029256;
//  - 3029472: trailing delivery; witness 3029472, heavy/lastHeavy 3029256;
//  - after 3029472 the loss ticks 3030551..3037026 are appended by the caller.
// Synthetic interleaved samples satisfy the <=500 ms heavy window. The
// exact intermediate driver ticks are unknown between recorded snapshots.
static std::vector<FieldStep> fieldSteps() {
    std::vector<FieldStep> s;
    s.push_back({3000000, 0, 0, 2999950, 0, 0, 0});
    for (uint64_t t = 3001000; t <= 3009000; t += 1000)
        s.push_back({t, 8, 4, t - 40, 8, 0, 1});
    s.push_back({3010094, 128, 8, 3010060, 128, 64, 1});
    s.push_back({3010800, 8, 4, 3010700, 8, 0, 1});
    s.push_back({3011168, 600, 8, 3011084, 600, 64, 1});
    s.push_back({3011268, 0, 0, 3011084, 0, 0, 1});
    struct Heavy { uint64_t ms, cadence; };
    const Heavy heavy[] = {
        {3012242, 3012211}, {3013315, 3013234}, {3014388, 3014361}, {3015467, 3015385},
        {3016764, 3016716}, {3017631, 3017535}, {3018705, 3018662}, {3019782, 3019686},
        {3020861, 3020812}, {3021939, 3021939}, {3023018, 3022962}, {3024095, 3024089},
        {3025169, 3025113}, {3026248, 3026239}, {3027539, 3027468}, {3028396, 3028390},
        {3029256, 3029209},
    };
    for (const auto &h : heavy) {
        s.push_back({h.ms - 100, 8, 4, h.cadence - 103, 8, 0, 1});
        s.push_back({h.ms, 600, 8, h.cadence, 600, 64, 1});
    }
    s.push_back({3029472, 128, 8, 3029209, 128, 64, 1});
    return s;
}

#ifdef LATE6_BASELINE
static std::vector<FieldStep> fieldLossSteps() {
    std::vector<FieldStep> s;
    for (uint64_t t : {kTriggerHeavy, kTriggerOrdinary, 3032709ULL, 3033788ULL,
                       3034867ULL, 3035946ULL, kLateDiag})
        s.push_back({t, 0, 0, kLastBeacon, 0, 0, 1});
    return s;
}

#endif

// One production-style servicePeerRxWatch tick.
static StepResult step(MtkHomeRenew &h, const Owner &o, const MtkRxRescan &visit, Feed &w,
                       uint64_t now, uint32_t dDel, uint32_t dAck, uint64_t beacon,
                       uint32_t dPeer, uint32_t dWide, uint64_t dMcu,
                       const Flags &fl, bool grantAlive = true, bool expiredSixHome = false,
                       bool eligible = true) {
    StepResult r;
#ifndef LATE6_BASELINE
    // Production records real strong delivery on every sample before it
    // computes mayRecover; the first proof time never advances.
    if (atHomeOf(fl) && eligible) h.noteIdleDataRestored(o, now, w.f, grantAlive, nullptr);
#else
    (void)grantAlive;
    (void)expiredSixHome;
#endif
    r.d = decide(h, o, now, visit, w.f, eligible, grantAlive, fl, expiredSixHome);
    r.sample = w.make(now, dDel, dAck, beacon, dPeer, dWide, dMcu);
    r.trigger = w.f.observe(o, r.sample, r.d.mayStart, r.d.expiredSixHome, r.d.witnessHome,
                            r.d.earlierLiveLoss, r.d.returned);
    r.heavyLoss = r.trigger == EW::HeavyBeaconLoss;
    r.beaconLoss = r.heavyLoss || r.trigger == EW::BeaconLoss;
    if (r.trigger != EW::None && r.d.mayRecover) {
        r.plan = h.planLoss(o, now, visit, w.f, eligible, r.heavyLoss, r.beaconLoss, grantAlive);
        r.planValid = true;
    }
    r.flow = w.f;
    r.home = h;
    return r;
}

static std::vector<StepResult> runSteps(MtkHomeRenew &h, const Owner &o, const MtkRxRescan &visit,
                                        Feed &w, const std::vector<FieldStep> &steps,
                                        const Flags &fl, bool grantAlive = true,
                                        uint64_t until = UINT64_MAX) {
    std::vector<StepResult> out;
    for (const auto &s : steps) {
        if (s.ms > until) break;
        out.push_back(step(h, o, visit, w, s.ms, s.dDel, s.dAck, s.beacon,
                           s.dPeer, s.dWide, s.dMcu, fl, grantAlive));
    }
    return out;
}

static const StepResult &at(const std::vector<StepResult> &v, uint64_t ms) {
    for (const auto &r : v)
        if (r.sample.ms == ms) return r;
    assert(!"sample not found");
    return v.front();
}

static int planActions(const MtkHomeRenew::LossPlan &p) {
    int n = 0;
    if (p.heavyRenew) ++n;
    if (p.earlyRepeat) ++n;
    if (p.repeatedRenew) ++n;
    if (p.beaconRenew) ++n;
    if (p.mayRenew) ++n;
#ifndef LATE6_BASELINE
    if (p.idleRenew) ++n;
#endif
    return n;
}

// Simulate the committed state of serviceHeldHome() for a BeaconLoss renewal
// started at `now` from the idle-renewed grant 82 (or another owner). It mirrors
// the production field transitions (no command execution):
//   noteLiveRelease(owner), releaseEpoch=oldEpoch, trigger=BeaconLoss,
//   beaconLossOwner=owner, attempts+1, new epoch via select(), WaitGrant,
//   sixOwner=new grant/token, requested={new grant geometry}.
static MtkHomeRenew committedRenewal(const MtkHomeRenew &before, const Owner &o, uint64_t now,
                                     uint64_t previousDeadline) {
    MtkHomeRenew h = before;
    const uint64_t oldEpoch = o.grant;
    const auto old = h.received;
    h.noteLiveRelease(o, now);
    h.previous = old;
    h.previousDeadline = previousDeadline;
    h.received = {};
    h.issuedAt = now;
    h.trigger = MtkHomeRenew::BeaconLoss;
    h.beaconLossOwner = o;
    h.releaseEpoch = oldEpoch;
    h.releaseRc = 0;
    h.acquireRc = 0;
#ifndef LATE6_BASELINE
    h.idleConfirmedAt = 0;
    h.idleDataRestoredAt = 0;
#endif
    h.select(oldEpoch + 1); // new epoch 83, WaitGrant follows
    h.attempts += 1;
    h.phase = MtkHomeRenew::WaitGrant;
    h.waitUntil = now + 10000;
    h.sixOwner = o;
    h.sixOwner.grant = oldEpoch + 1;
    h.sixOwner.token = uint8_t(oldEpoch + 1);
    h.requested = MtkHomeGrantGeometry{oldEpoch + 1, uint8_t(oldEpoch + 1), 97, 1, 2, 111};
    return h;
}

#ifndef LATE6_BASELINE
// Grant observed on the new token: WaitGrant -> WaitData (grants+1, received
// geometry, beaconProofAfter=now, grant data/peer baselines, idle proofs clear).
static void grantObserved(MtkHomeRenew &h, const Owner &o, uint64_t now, uint64_t main,
                          uint32_t packets, uint64_t peer) {
    assert(h.phase == MtkHomeRenew::WaitGrant);
    ++h.grants;
    h.received = MtkHomeGrantGeometry{o.grant, uint8_t(o.token), 97, 1, 2, 111};
    h.phase = MtkHomeRenew::WaitData;
#ifndef LATE6_BASELINE
    h.idleConfirmedAt = 0;
    h.idleDataRestoredAt = 0;
#endif
    h.mainAtGrant = main;
    h.packetsAtGrant = packets;
    h.peerAtGrant = peer;
    h.beaconProofAfter = now;
    h.waitUntil = now + 10000;
}

// Production WaitData restore condition for the EHT160 home renewal: real post-
// grant data + protected peer progress + a new post-proof beacon.
static bool restoreCondition(const MtkHomeRenew &h, uint64_t now, uint64_t released,
                             uint32_t packets, uint64_t peer, uint64_t beacon) {
    return released > h.mainAtGrant && packets != h.packetsAtGrant &&
           peer > h.peerAtGrant && h.beaconRecoveryProof(now, beacon);
}

static void applyRestore(MtkHomeRenew &h, uint64_t now) {
    h.phase = MtkHomeRenew::Restored;
    h.restoredAt = now;
#ifndef LATE6_BASELINE
    h.idleConfirmedAt = 0;
    h.idleDataRestoredAt = 0;
#endif
    ++h.restores;
}

// Dynamic helper: home82 state with the field's first strong delivery already
// recorded by production noteIdleDataRestored() -> idleDataRestoredAt 3011168.
static MtkHomeRenew homeWithIdleData() {
    MtkHomeRenew h = home82();
    Feed w;
    std::vector<FieldStep> pre;
    for (const auto &s : fieldSteps())
        if (s.ms <= 3011268) pre.push_back(s);
    const auto rs = runSteps(h, own(82, 82), visit75(), w, pre, Flags{}, true);
    assert(at(rs, 3011268).home.idleDataRestoredAt == kFirstHeavy);
    return h;
}
#endif

// ---------------------------------------------------------------------------
// 1) Idle proof: finishIdleRenewal() semantics, first strong delivery time,
//    non-advance, and negative finish/note cases (late7 only).
// ---------------------------------------------------------------------------
#ifndef LATE6_BASELINE
static void idleProofReplay() {
    const Owner o = own(82, 82);

    // finishIdleRenewal: a beacon-confirmed idle renewal keeps phase Idle,
    // sets idleConfirmedAt, clears idle data, preserves beaconLossOwner and
    // never moves restores/restoredAt/budget.
    {
        MtkHomeRenew hi{};
        hi.trigger = MtkHomeRenew::IdleLeaseExpiry;
        hi.phase = MtkHomeRenew::WaitData;
        hi.epoch = 82;
        hi.previousDeadline = kPrevDeadline;
        hi.issuedAt = kIdleIssued;
        hi.releaseEpoch = 81;
        hi.attempts = 10; hi.grants = 10; hi.restores = 8; hi.failures = 0;
        hi.restoredAt = kPrevRestored;
        hi.received = {82, 82, 97, 1, 2, 111};
        hi.sixOwner = own(82, 82);
        hi.beaconProofAfter = kGrant82Observed; // WaitGrant->WaitData at grant observation
        hi.beaconLossOwner = own(80, 80);        // stale owner from an older grant
        hi.idleConfirmedAt = 0;
        hi.idleDataRestoredAt = 0;
        for (uint64_t t : {229333ULL, 254780ULL, 270810ULL, 901000ULL, 909262ULL,
                           1150000ULL, 1388082ULL})
            hi.noteLiveRelease(own(82, 82), t);
        const unsigned relBefore = hi.liveReleases;
        const unsigned nextBefore = hi.nextLiveRelease;
        const uint64_t slotBefore = hi.liveReleaseTimes[hi.nextLiveRelease];

        // Negative: beacon at/behind beaconProofAfter, in the future, wrong
        // trigger or wrong phase must not finish the idle renewal.
        {
            MtkHomeRenew bad = hi;
            assert(!bad.finishIdleRenewal(kIdleFinish, kGrant82Observed)); // == beaconProofAfter
            assert(bad.phase == MtkHomeRenew::WaitData && bad.idleHomeConfirmations == 0 &&
                   bad.idleConfirmedAt == 0 && !bad.idleDataRestoredAt);
            bad = hi;
            assert(!bad.finishIdleRenewal(kIdleFinish, kIdleFinish + 1)); // future beacon
            assert(bad.phase == MtkHomeRenew::WaitData && bad.idleHomeConfirmations == 0);
            bad = hi;
            assert(!bad.finishIdleRenewal(kIdleFinish, 0)); // no beacon
            bad = hi;
            bad.trigger = MtkHomeRenew::LeaseExpiry;
            assert(!bad.finishIdleRenewal(kIdleFinish, kIdleFinish - 30));
            assert(bad.phase == MtkHomeRenew::WaitData);
            bad = hi;
            bad.phase = MtkHomeRenew::WaitGrant;
            assert(!bad.finishIdleRenewal(kIdleFinish, kIdleFinish - 30));
            bad = hi;
            bad.phase = MtkHomeRenew::Idle;
            assert(!bad.finishIdleRenewal(kIdleFinish, kIdleFinish - 30));
            assert(bad.idleHomeConfirmations == 0);
        }

        // Positive: beacon 2589400 > beaconProofAfter 2588438, now 2589430.
        MtkHomeRenew done = hi;
        assert(done.finishIdleRenewal(kIdleFinish, 2589400));
        assert(done.phase == MtkHomeRenew::Idle);
        assert(done.idleHomeConfirmations == 1);
        assert(done.idleConfirmedAt == kIdleFinish);
        assert(done.idleDataRestoredAt == 0);      // beacon confirmation is not data restoration
        assert(done.beaconLossOwner == hi.beaconLossOwner);
        assert(!done.canRestoreOnBeaconLoss(o));  // no blanket exemption
        assert(done.idleConfirmedLatch == kIdleFinish && !done.idleDataRestoredLatch);
        assert(done.restores == 8);                // no fake restore
        assert(done.restoredAt == kPrevRestored);  // prior restore untouched
        assert(done.liveReleases == relBefore && done.nextLiveRelease == nextBefore &&
               done.liveReleaseTimes[done.nextLiveRelease] == slotBefore);
        assert(!done.idleDataRestoredOn(o));       // no strong delivery yet
        // A second finish call is not possible (phase Idle) and changes nothing.
        MtkHomeRenew again = done;
        assert(!again.finishIdleRenewal(kIdleFinish + 100, kIdleFinish + 90));
        assert(again.idleHomeConfirmations == 1 && again.idleConfirmedAt == kIdleFinish);
    }

    // First strong delivery (n18=3011168) establishes idleDataRestoredAt; the
    // n14 burst (3010094) without heavy must not, beacons alone must not, and
    // later heavy bursts never advance the first proof time.
    {
        MtkHomeRenew h = home82();
        Feed w;
        const auto rs = runSteps(h, o, visit75(), w, fieldSteps(), Flags{}, true, kLastDelivery);
        const auto &n14 = at(rs, kFirstBurst);
        const auto &n18 = at(rs, kFirstHeavy);
        const auto &next = at(rs, 3011268);
        const auto &late = at(rs, kLastHeavy);
        const auto &tail = at(rs, kLastDelivery);
        assert(n14.trigger == EW::None && n18.trigger == EW::None && next.trigger == EW::None);
        assert(n14.flow.witnessedBurstAt == kFirstBurst);
        assert(n14.flow.heavyBurstAt == 0 && n14.flow.lastHeavyBurstAt == 0);
        assert(n14.home.idleDataRestoredAt == 0); // n14 burst not strong enough
        {
            const char *why = nullptr;
            assert(!n14.home.idleDataStrongEvidence(o, kFirstBurst, n14.flow, true, &why));
            assert(why && !std::strcmp(why, "after-no-heavy"));
        }
        // n18: first heavy; production called note() before observe at 3011168,
        // so the proof still waits for the next sample.
        assert(n18.flow.heavyBurstAt == kFirstHeavy);
        assert(n18.flow.lastHeavyBurstAt == kFirstHeavy);
        assert(n18.flow.lastDeliveryAt == kFirstHeavy);
        assert(n18.flow.beaconCadenceAt == 3011084);
        assert(n18.flow.witnessedBurstAt == kFirstHeavy);
        assert(n18.home.idleDataRestoredAt == 0);
        {
            const char *why = nullptr;
            assert(n18.home.idleDataStrongEvidence(o, kFirstHeavy, n18.flow, true, &why));
            assert(why == nullptr);
        }
        // Next sample: note establishes idleDataRestoredAt = first proof's
        // lastDeliveryAt = 3011168, anchored to real strong delivery.
        assert(next.home.idleDataRestoredAt == kFirstHeavy);
        assert(next.home.idleConfirmedAt == kIdleFinish);
        assert(next.home.idleDataRestoredOn(o));
        // Later bursts (all >= 3012242) never advance the first proof time.
        assert(late.flow.heavyBurstAt == kLastHeavy);
        assert(late.home.idleDataRestoredAt == kFirstHeavy);
        assert(tail.flow.lastDeliveryAt == kLastDelivery);
        assert(tail.flow.witnessedBurstAt == kLastDelivery);
        assert(tail.flow.heavyBurstAt == kLastHeavy);
        assert(tail.home.idleDataRestoredAt == kFirstHeavy);
        assert(tail.home.restores == 8 && tail.home.phase == MtkHomeRenew::Idle);
    }

    // Beacons-only and 64..511-frame bursts never set idleData.
    {
        MtkHomeRenew h = home82();
        Feed w;
        // Beacons only (advance every 100 ms, no peer delivery): after the
        // first sample (previous delivery is 0) the witness is 1 but delivery
        // and heavy are missing.
        StepResult r = step(h, o, visit75(), w, 2589500, 0, 0, 2589480, 0, 0, 0, Flags{});
        assert(r.trigger == EW::None && !r.home.idleDataRestoredOn(o));
        for (uint64_t t = 2589600; t <= 2591600; t += 100) {
            r = step(h, o, visit75(), w, t, 0, 0, t - 20, 0, 0, 1, Flags{});
            assert(r.trigger == EW::None);
            assert(r.home.idleDataRestoredAt == 0);
        }
        const char *why = nullptr;
        assert(!h.idleDataStrongEvidence(o, 2591600, w.f, true, &why));
        assert(why && !std::strcmp(why, "after-no-traffic")); // never delivered
        assert(!h.noteIdleDataRestored(o, 2591600, w.f, true, &why));
        assert(why && !std::strcmp(why, "after-no-traffic"));
        assert(h.idleDataRestoredAt == 0 && !h.idleDataRestoredOn(o));

        // 64..511 frames: witnessed burst below the heavy bar (512) does not
        // establish idleData; the n14 field burst is exactly this case.
        MtkHomeRenew h2 = home82();
        Feed w2;
        h2.noteIdleDataRestored(o, 2589500, w2.f, true, nullptr);
        (void)step(h2, o, visit75(), w2, 2589500, 0, 0, 2589480, 0, 0, 0, Flags{});
        (void)step(h2, o, visit75(), w2, 2589900, 8, 4, 2589860, 8, 0, 1, Flags{});
        // 511 frames in 100 ms: witnessed, not heavy.
        StepResult b = step(h2, o, visit75(), w2, 2590000, 511, 8, 2589960, 511, 64, 1, Flags{});
        assert(b.flow.witnessedBurstAt == 2590000);
        assert(b.flow.heavyBurstAt == 0 && b.flow.lastHeavyBurstAt == 0);
        assert(b.trigger == EW::None);
        why = nullptr;
        assert(!h2.idleDataStrongEvidence(o, 2590000, b.flow, true, &why));
        assert(why && !std::strcmp(why, "after-no-heavy"));
        assert(!h2.noteIdleDataRestored(o, 2590000, b.flow, true, &why));
        assert(h2.idleDataRestoredAt == 0);

        // 512 frames in 100 ms reaches the heavy bar and establishes the proof.
        MtkHomeRenew h3 = home82();
        Feed w3;
        (void)step(h3, o, visit75(), w3, 2589500, 0, 0, 2589480, 0, 0, 0, Flags{});
        (void)step(h3, o, visit75(), w3, 2589900, 8, 4, 2589860, 8, 0, 1, Flags{});
        StepResult b3 = step(h3, o, visit75(), w3, 2590000, 512, 8, 2589960, 512, 64, 1, Flags{});
        assert(b3.flow.heavyBurstAt == 2590000 && b3.flow.lastHeavyBurstAt == 2590000);
        assert(b3.flow.lastDeliveryAt == 2590000);
        assert(b3.home.idleDataRestoredAt == 0); // pre-observe note; next sample sets it
        const char *why3 = nullptr;
        assert(b3.home.noteIdleDataRestored(o, 2590100, b3.flow, true, &why3));
        assert(why3 == nullptr);
        assert(b3.home.idleDataRestoredAt == 2590000);
        assert(b3.home.idleDataRestoredOn(o));
    }
    printf("late7 idle proof: finishIdleRenewal keeps Idle and previous owner; idleDataRestoredAt=%llu (first strong delivery, not beacon), never advances; 64..511 rejected, 512 accepted\n",
           (unsigned long long)kFirstHeavy);
}
#endif // !LATE6_BASELINE

// ---------------------------------------------------------------------------
// 2) ack-window field replay: old late6 fails, late7 bounded recovery.
// ---------------------------------------------------------------------------
static void fieldReplay() {
    const Owner o = own(82, 82);
    const MtkRxRescan visit = visit75();
    assert(!visit.available(o));
    assert(!visit.restoredOn(o));
    assert(visit.owner.grant == 75 && visit.owner.token == 75 && visit.seq == 95);

    MtkHomeRenew h = home82();
    Feed w;
    const Flags field{};
    // Old visit exhausted; old late6 has no mayScan/mayRenew path here.
    const auto prefix = runSteps(h, o, visit, w, fieldSteps(), field, true, kLastDelivery);
    for (const auto &r : prefix) {
        assert(r.trigger == EW::None);
        if (r.sample.ms <= kFirstBurst) assert(!r.d.mayStart || r.sample.ms == kFirstBurst);
    }
    const auto &n14 = at(prefix, kFirstBurst);
    const auto &n18 = at(prefix, kFirstHeavy);
    const auto &late = at(prefix, kLastHeavy);
    const auto &tail = at(prefix, kLastDelivery);
    // Check the peer-state snapshots against track.jsonl n14, n18 and n90.
    assert(n14.flow.witnessedBurstAt == kFirstBurst && n14.flow.heavyBurstAt == 0);
    assert(n14.flow.beaconCadenceAt == 3010060);
    assert(n18.flow.heavyBurstAt == kFirstHeavy && n18.flow.lastHeavyBurstAt == kFirstHeavy);
    assert(n18.flow.beaconCadenceAt == 3011084);
    assert(late.flow.heavyBurstAt == kLastHeavy && late.flow.lastHeavyBurstAt == kLastHeavy);
    assert(late.flow.lastDeliveryAt == kLastHeavy);
    assert(late.flow.beaconCadenceAt == kLastBeacon);
    // 3029472: trailing delivery, witness 3029472, heavy/lastHeavy 3029256.
    assert(tail.flow.witnessedBurstAt == kLastDelivery);
    assert(tail.flow.heavyBurstAt == kLastHeavy);
    assert(tail.flow.lastHeavyBurstAt == kLastHeavy);
    assert(tail.flow.lastDeliveryAt == kLastDelivery);
    assert(tail.flow.beaconCadenceAt == kLastBeacon);
    assert(tail.flow.previous.ms == kLastDelivery && tail.flow.previousWitness);
    assert(tail.trigger == EW::None); // receipt in the sample: no trigger yet

#ifdef LATE6_BASELINE
    // ---- old late6: same 1 s loss-window ticks, no idle eligibility ----
    // Pass the post-3029472 states through the real observer with old
    // mayRecover = mayScan || mayRenew || mayRenewHeavyLoss = 0 -> mayStart 0.
    Feed wb = w;
    const auto after = runSteps(h, o, visit, wb, fieldLossSteps(), field, true);
    for (const auto &r : after) assert(r.trigger == EW::None);
    const auto &t94 = at(after, kTriggerHeavy);
    const auto &tord = at(after, kTriggerOrdinary);
    const auto &t120 = at(after, kLateDiag);

    // 3030551 / 3031630: old mayRecover/mayStart all zero; witness/heavy kept.
    for (const StepResult *rp : {&t94, &tord}) {
        const StepResult &r = *rp;
        assert(!r.d.mayScan && !r.d.mayRenew && !r.d.mayRenewHeavyLoss);
        assert(!r.d.mayRecover && !r.d.mayStart);
        assert(!r.d.gateNeeded && !r.d.earlyBlocked);
        assert(r.trigger == EW::None);
        assert(r.flow.witnessedBurstAt == kLastDelivery);
        assert(r.flow.heavyBurstAt == kLastHeavy);
        assert(r.flow.lastHeavyBurstAt == kLastHeavy);
        assert(r.flow.lastDeliveryAt == kLastDelivery);
        assert(r.flow.beaconCadenceAt == kLastBeacon);
        assert(r.flow.previousWitness);
        assert(!r.flow.previousEligible); // field MtkRxPeerWatch eligible 0
        // Old canRepeatAfterHeavyBeaconLoss / planLoss: reason state, no action.
        const char *why = nullptr;
        assert(!h.canRepeatAfterHeavyBeaconLoss(o, r.sample.ms, &visit,
                                               r.flow.lastDeliveryAt, r.flow.lastHeavyBurstAt, &why));
        assert(why && !std::strcmp(why, "state"));
        const bool heavyLoss = r.sample.ms == kTriggerHeavy;
        const auto p = h.planLoss(o, r.sample.ms, visit, r.flow, true, heavyLoss, true, true);
        assert(!p.mayScan && !p.mayRenew && !p.mayRenewHeavy);
        assert(!p.heavyRenew && !p.earlyRepeat && !p.repeatedRenew && !p.beaconRenew);
        assert(!p.hasAction() && planActions(p) == 0);
        assert(!std::strcmp(p.reason, "state")); // old LossRecovery result state
    }
    // 3035946 is still inside the 7 s witness window (6474 ms); 3037026 is
    // outside (7554 ms): EchoWatch clears burst/heavy but keeps lastHeavy,
    // lastDelivery, cadence and previousWitness exactly as the field row.
    const auto &t5946 = at(after, 3035946);
    assert(t5946.flow.witnessedBurstAt == kLastDelivery);
    assert(t5946.flow.heavyBurstAt == kLastHeavy);
    assert(t120.flow.witnessedBurstAt == 0);
    assert(t120.flow.heavyBurstAt == 0);
    assert(t120.flow.lastHeavyBurstAt == kLastHeavy);
    assert(t120.flow.lastDeliveryAt == kLastDelivery);
    assert(t120.flow.beaconCadenceAt == kLastBeacon);
    assert(t120.flow.previous.ms == kLateDiag);
    assert(t120.flow.previousWitness);
    assert(!t120.flow.previousEligible);
    assert(t120.trigger == EW::None);
    assert(!t120.d.mayScan && !t120.d.mayRenew && !t120.d.mayRenewHeavyLoss);
    assert(!t120.d.mayRecover && !t120.d.mayStart);
    {
        const char *why = nullptr;
        assert(!h.canRepeatAfterHeavyBeaconLoss(o, kLateDiag, &visit, kLastDelivery, kLastHeavy, &why));
        assert(why && !std::strcmp(why, "state"));
        // As-if loss: old ordinary BeaconLoss plan has no branch; reason state.
        const auto p = h.planLoss(o, kLateDiag, visit, t120.flow, true, false, true, true);
        assert(!p.mayScan && !p.mayRenew && !p.mayRenewHeavy);
        assert(!p.heavyRenew && !p.earlyRepeat && !p.repeatedRenew && !p.beaconRenew);
        assert(!p.hasAction() && planActions(p) == 0);
        assert(!std::strcmp(p.reason, "state"));
    }

    // No trigger, no branch, no commit, no restore: old state unchanged.
    assert(h.attempts == 10 && h.grants == 10 && h.restores == 8 && h.failures == 0);
    assert(h.phase == MtkHomeRenew::Idle && h.epoch == 82);
    assert(h.restoredAt == kPrevRestored);
    assert(!h.canRepeat(o, kLateDiag));
    assert(!h.canRepeat(o, kTriggerHeavy));
    assert(!h.afterVerifiedHome(o, visit));
    assert(!h.canRestoreOnBeaconLoss(o)); // same-association beaconLossOwner persists

    // Construct an otherwise eligible MAIN decision at the first reload snapshot.
    // The exact watchdog tick was not recorded. startRxRescan() would take the mainHome branch
    // because the old visit is exhausted, but allowMainHome() denies "phase"
    // (homeRenew.phase is Idle) -> rxRescanBlock "already-tried" -> reload().
    // Field: MtkMainHomeGate "deny phase", MtkAttReloads 1 at 3038325.
    mtk_rxwatch rw{};
    rw.allow_reload = true; rw.have_action = true; rw.last_action_ms = kReloadAt;
    rw.reloads = 1; rw.cap = 3; rw.repeated_tx = true; rw.mcu_moved = true;
    rw.since_ms = kLateDiag; rw.have_sample = true; rw.freeze_ms = 2500;
    rw.max_gap_ms = 5000; rw.cooldown_ms = 60000;
    {
        const char *why = nullptr;
        assert(!h.allowMainHome(o, kReloadAt, visit, t120.flow, kLastBeacon, rw, &why));
        assert(why && !std::strcmp(why, "phase")); // field MtkMainHomeGate deny phase
    }
    assert(!MtkHomeRenew::mainHomeTrigger(MtkHomeRenew::IdleLeaseExpiry));
    assert(!MtkHomeRenew::mainHomeTrigger(MtkHomeRenew::BeaconLoss));
    assert(MtkHomeRenew::mainHomeTrigger(MtkHomeRenew::RepeatedBeaconLoss));

    printf("late6 baseline ack-window: mayRecover/mayStart=0 at 3030551/3031630/3037026, no trigger, plan no branch (reason state), actions=0, restores=8; allowMainHome deny \"phase\" -> MAIN reload path (not run)\n");
#else
    // ---- late7: idle data proof + 5 s cooldown + grant alive + budget ----
    assert(n18.home.idleDataRestoredAt == 0);
    assert(at(prefix, 3011268).home.idleDataRestoredAt == kFirstHeavy);
    assert(h.idleDataRestoredAt == kFirstHeavy);
    assert(h.idleConfirmedAt == kIdleFinish);
    assert(h.idleDataRestoredOn(o));
    assert(h.restores == 8 && h.phase == MtkHomeRenew::Idle);
    // At 3029472 the idle candidate is already eligible (5 s cooldown passed,
    // fresh strong evidence), but the sample carries a receipt -> no trigger.
    assert(tail.d.idleData && tail.d.idleEvidence && tail.d.idleTarget);
    assert(tail.d.gateNeeded && !tail.d.earlyBlocked && tail.d.mayStart);
    assert(!tail.d.mayScan && !tail.d.mayRenew && !tail.d.mayRenewHeavyLoss);

    // Applied after the outer owner check, the submit gate rejects transient
    // holds without consuming the witness. Unblocking after the heavy window
    // still allows an ordinary loss. No firmware command is run in this test.
    for (auto block : {&Flags::commandBlocked, &Flags::tokenBlocked, &Flags::radioBlocked,
                       &Flags::scanWaiting, &Flags::scanAttached, &Flags::scanCached,
                       &Flags::scanWanted, &Flags::userScanPending, &Flags::partialBlocked,
                       &Flags::partialActive, &Flags::forcedMismatch, &Flags::menuGrant,
                       &Flags::deferred, &Flags::stallFreeze, &Flags::ownerBlocked}) {
        MtkHomeRenew pending = h;
        Feed blocked = w;
        Flags fl;
        fl.*block = true;
        auto hold = step(pending, o, visit, blocked, kTriggerHeavy, 0, 0, kLastBeacon, 0, 0, 1, fl);
        assert(hold.d.earlyBlocked && !hold.d.mayStart && hold.trigger == EW::None);
        assert(hold.flow.witnessedBurstAt == kLastDelivery);
        auto retry = step(pending, o, visit, blocked, kTriggerOrdinary, 0, 0, kLastBeacon, 0, 0, 1, field);
        assert(retry.trigger == EW::BeaconLoss && retry.planValid && retry.plan.idleRenew);
        assert(planActions(retry.plan) == 1);
    }

    // n94 (3030551): first replayed loss trigger = HeavyBeaconLoss (busyLoss: heavy
    // 3029256 is 1295 ms old <= 2 s, quiet 1079 ms >= 450, beaconAge 1342 ms
    // >= 4*103 ms, beacon unchanged, witness/burst 3029472).
    StepResult t94 = step(h, o, visit, w, kTriggerHeavy, 0, 0, kLastBeacon, 0, 0, 1, field, true);
    assert(t94.d.idleData && t94.d.idleEvidence && t94.d.idleTarget);
    assert(t94.d.gateNeeded && !t94.d.earlyBlocked && t94.d.mayStart);
    assert(!t94.d.mayScan && !t94.d.mayRenew && !t94.d.mayRenewHeavyLoss);
    assert(t94.trigger == EW::HeavyBeaconLoss);
    assert(t94.heavyLoss && t94.beaconLoss);
    assert(t94.planValid);
    assert(t94.plan.idleRenew);
    assert(!t94.plan.heavyRenew && !t94.plan.earlyRepeat && !t94.plan.repeatedRenew &&
           !t94.plan.beaconRenew && !t94.plan.mayScan && !t94.plan.mayRenew &&
           !t94.plan.mayRenewHeavy);
    assert(t94.plan.hasAction() && planActions(t94.plan) == 1);
    assert(!std::strcmp(t94.plan.reason, "ok"));
    // Witness cleared exactly once; lastHeavy/cadence/delivery retained.
    assert(t94.flow.witnessedBurstAt == 0 && t94.flow.heavyBurstAt == 0);
    assert(t94.flow.lastHeavyBurstAt == kLastHeavy);
    assert(t94.flow.lastDeliveryAt == kLastDelivery);
    assert(t94.flow.beaconCadenceAt == kLastBeacon);
    assert(t94.flow.previous.ms == kTriggerHeavy);
    assert(t94.flow.previousWitness && t94.flow.previousEligible);
    assert(t94.home.idleDataRestoredOn(o));
    assert(t94.home.idleConfirmedAt == kIdleFinish);
    assert(t94.home.idleDataRestoredAt == kFirstHeavy);
    assert(t94.home.restores == 8);
    assert(!h.canRestoreOnBeaconLoss(o));  // previous loss owner still blocks ordinary fallback
    assert(h.allowBeaconSubmit(o, kTriggerHeavy, visit, w.f, true, t94.plan.idleRenew));
    assert(!h.allowBeaconSubmit(o, kTriggerHeavy, visit, w.f, true, false));

    // Simulate runRenew(LR_ACT_RENEW_BEACON, BeaconLoss) committed:
    // oldGrant/Releases 82, epoch 83, WaitGrant, attempts 10->11, failures 0.
    MtkHomeRenew after = committedRenewal(t94.home, o, kTriggerHeavy, kGrant82Deadline);
    assert(after.attempts == 11 && after.failures == 0);
    assert(after.releaseEpoch == 82 && after.beaconLossOwner == o);
    assert(after.trigger == MtkHomeRenew::BeaconLoss);
    assert(after.sixOwner == own(83, 83));
    assert(after.epoch == 83 && after.phase == MtkHomeRenew::WaitGrant);
    assert(after.releaseRc == 0 && after.acquireRc == 0);
    assert(after.grants == 10); // grant increments only when WaitGrant -> WaitData
    // Commit != recovery: restores still 8, phase not Restored, restoredAt old.
    assert(after.restores == 8);
    assert(after.restoredAt == kPrevRestored);
    assert(after.phase != MtkHomeRenew::Restored);
    assert(after.idleConfirmedAt == 0 && after.idleDataRestoredAt == 0);
    assert(!after.idleDataRestoredOn(o));
    assert(after.idleConfirmedLatch == kIdleFinish && after.idleDataRestoredLatch == kFirstHeavy);
    assert(after.liveReleases == t94.home.liveReleases + 1);
    assert(!after.allowBeaconSubmit(o, kTriggerHeavy, visit, w.f, true, true));
    // A real asynchronous failure consumes that attempt and cannot become a restore.
    MtkHomeRenew failed = after;
    failed.fail(42, 21);
    assert(failed.phase == MtkHomeRenew::Failed && failed.failures == 1 && failed.restores == 8);
    assert(MtkHomeRenew::classifyHeldHome(true, 10, 11, 0, 1, failed.phase, -1, 0) ==
           MtkHomeRenew::HeldFailed);
    assert(MtkHomeRenew::classifyHeldHome(true, 10, 11, 0, 0, after.phase, 0, 1) ==
           MtkHomeRenew::HeldFailed);
    assert(MtkHomeRenew::classifyHeldHome(false, 10, 10, 0, 0, h.phase, 0, 0) ==
           MtkHomeRenew::HeldRejected);
    assert(MtkHomeRenew::classifyHeldHome(true, 10, 11, 0, 0, after.phase, 0, 0) ==
           MtkHomeRenew::HeldCommitted);
    assert(planActions(t94.plan) == 1);

    // Next tick: witness cleared + committed/pending => no second action.
    const Owner o83 = own(83, 83);
    StepResult next94 = step(after, o83, visit, w, 3030651, 0, 0, kLastBeacon, 0, 0, 1, field, true);
    assert(next94.trigger == EW::None);
    assert(!next94.d.mayRecover && !next94.d.mayStart);
    assert(!next94.d.idleData && !next94.d.idleTarget);
    assert(next94.flow.owner == o83);
    assert(next94.flow.witnessedBurstAt == 0 && next94.flow.heavyBurstAt == 0);
    assert(next94.home.attempts == 11 && next94.home.restores == 8);
    {
        const auto p = after.planLoss(o83, 3030651, visit, next94.flow, true, false, true, true);
        assert(!p.idleRenew && !p.repeatedRenew && !p.heavyRenew && !p.beaconRenew && !p.mayRenew);
        assert(!p.hasAction() && planActions(p) == 0);
    }

    // Grant 83 observed: WaitGrant -> WaitData, grants 10->11, data/peer at grant.
    const uint64_t G = kTriggerHeavy + 300; // 3030851, grant observation
    MtkHomeRenew wd = after;
    grantObserved(wd, o83, G, 5000, 30000000, 400000);
    assert(wd.phase == MtkHomeRenew::WaitData);
    assert(wd.grants == 11);
    assert(wd.received.epoch == 83 && wd.received.token == 83);
    assert(wd.beaconProofAfter == G);
    assert(wd.restores == 8);
    assert(wd.idleConfirmedAt == 0 && wd.idleDataRestoredAt == 0);
    // beaconRecoveryProof: a new post-grant beacon is required (BeaconLoss).
    assert(!wd.beaconRecoveryProof(G + 200, kLastBeacon));
    assert(!wd.beaconRecoveryProof(G + 200, G));      // == beaconProofAfter
    assert(!wd.beaconRecoveryProof(G + 200, G + 300)); // future
    assert(wd.beaconRecoveryProof(G + 200, G + 100));
    // Restore requires post-grant data + peer + new beacon.
    const uint64_t newBeacon = G + 100;
    const uint64_t nowR = G + 200;
    assert(!restoreCondition(wd, nowR, 6000, 30001000, 400500, kLastBeacon)); // old beacon
    assert(!restoreCondition(wd, nowR, 6000, 30001000, 400500, G));         // == proofAfter
    assert(!restoreCondition(wd, nowR, 5000, 30001000, 400500, newBeacon)); // no data release
    assert(!restoreCondition(wd, nowR, 6000, 30000000, 400500, newBeacon)); // no delivered progress
    assert(!restoreCondition(wd, nowR, 6000, 30001000, 400000, newBeacon)); // no peer progress
    assert(restoreCondition(wd, nowR, 6000, 30001000, 400500, newBeacon));
    // Still not restored before applying the production WaitData branch.
    assert(wd.phase == MtkHomeRenew::WaitData && wd.restores == 8);
    applyRestore(wd, nowR);
    assert(wd.phase == MtkHomeRenew::Restored);
    assert(wd.restoredAt == nowR);
    assert(wd.restores == 9);
    assert(wd.idleConfirmedAt == 0 && wd.idleDataRestoredAt == 0);
    assert(!wd.idleDataRestoredOn(o83));
    // Same event cannot repeat after the restore: no witness, cooldown active,
    // and the idle proof was consumed by the new attempt.
    StepResult post = step(wd, o83, visit, w, nowR + 100, 0, 0, kLastBeacon, 0, 0, 1, field, true);
    assert(post.trigger == EW::None);
    assert(!post.d.mayRecover && !post.d.mayStart && !post.d.idleTarget);
    assert(!post.d.idleData);
    assert(post.home.restores == 9 && post.home.attempts == 11);
    {
        const auto p = wd.planLoss(o83, nowR + 100, visit, post.flow, true, false, true, true);
        assert(!p.idleRenew && !p.repeatedRenew && !p.heavyRenew && !p.beaconRenew && !p.mayRenew);
        assert(!p.hasAction() && planActions(p) == 0);
    }
    // Old visit is never used as idle evidence or as a scan authority.
    assert(!visit.available(o) && !visit.restoredOn(o));
    assert(!t94.plan.mayScan && !t94.plan.mayRenew);

    printf("late7 ack-window: idleDataRestoredAt=%llu, 5s passed, trigger HeavyBeaconLoss@3030551, plan.idleRenew=1 (late5/6 branches off), simulated commit renew-beacon attempts 10->11/oldGrant82/WaitGrant, restores still 8; restore only after grant83 data+peer+new beacon -> restores 9/Restored; no repeat\n",
           (unsigned long long)kFirstHeavy);
#endif
}

#ifndef LATE6_BASELINE
// 3) Independent guard checks, using evidence generated by the production observer.
static void idleGuards() {
    const Owner o = own(82, 82);
    const MtkRxRescan visit = visit75();
    MtkHomeRenew h = home82();
    Feed w;
    const auto pre = runSteps(h, o, visit, w, fieldSteps(), Flags{});
    const auto &flow = w.f;
    constexpr uint64_t now = kTriggerHeavy;
    assert(h.allowBeaconSubmit(o, now, visit, flow, true, true));
    // A same-epoch temporary refusal is distinct from a real failed renewal.
    const unsigned releases = h.liveReleases;
    h.fail();
    h.select(o.grant);
    assert(!h.failures && h.phase == MtkHomeRenew::Idle && h.liveReleases == releases);
    assert(h.idleConfirmedAt == kIdleFinish && h.idleDataRestoredAt == kFirstHeavy);
    assert(h.allowBeaconSubmit(o, now, visit, flow, true, true));
    for (auto phase : {MtkHomeRenew::WaitGrant, MtkHomeRenew::WaitData}) {
        auto failed = h;
        failed.phase = phase;
        failed.fail();
        assert(failed.phase == MtkHomeRenew::Failed && failed.failures == 1);
        assert(!failed.idleDataRestoredAt && !failed.idleConfirmedAt);
        assert(!failed.allowBeaconSubmit(o, now, visit, flow, true, true));
    }
    auto changed = h;
    changed.select(83);
    assert(!changed.idleConfirmedAt && !changed.idleDataRestoredAt);
    assert(!changed.allowBeaconSubmit(o, now, visit, flow, true, true));
    auto deferred = visit;
    deferred.deferred = true;
    assert(!h.allowBeaconSubmit(o, now, deferred, flow, true, true));
    const auto restored = visitFor(81, 81, 82, 82, 2000000, 2000500);
    for (const auto &other : {MtkRxRescan{}, restored}) {
        assert(!h.allowBeaconSubmit(o, now, other, flow, true, true));
        assert(!h.planLoss(o, now, other, flow, true, true, true, true).idleRenew);
    }
    assert(!h.allowBeaconSubmit(o, now, visit, flow, false, true));
    assert(!h.planLoss(o, now, visit, flow, false, true, true, true).idleRenew);
    assert(!h.planLoss(o, now, visit, flow, true, false, false, true).idleRenew);
    // Strong downlink without the corresponding ACK or MCU progress is insufficient.
    for (unsigned missing = 0; missing < 3; ++missing) {
        MtkHomeRenew oneWay = home82();
        Feed traffic;
        (void)step(oneWay, o, visit, traffic, now - 200, 0, 0, now - 250, 0, 0, 0, Flags{});
        auto partial = step(oneWay, o, visit, traffic, now, 512, missing == 0 ? 3 : 8, now - 50,
                            missing == 1 ? 511 : 512, 64, missing == 2 ? 0 : 1, Flags{});
        assert(!partial.flow.lastHeavyBurstAt);
        assert(!oneWay.noteIdleDataRestored(o, now, traffic.f, true));
    }
    // The existing owner rule applies only to ordinary (non-idle) plans.
    auto first = h;
    first.beaconLossOwner = {};
    assert(first.allowBeaconSubmit(o, now, visit, flow, true, false));
    assert(!first.allowBeaconSubmit(o, now, visit, flow, false, true));
    for (const Owner &other : {own(83, 82), own(82, 83), own(82, 82, 7),
                               own(82, 82, 6, 3), own(82, 82, 6, 2, 1)}) {
        assert(!h.idleDataRestoredOn(other));
        assert(!h.allowBeaconSubmit(other, now, visit, flow, true, true));
        auto stale = flow;
        stale.owner = other;
        assert(!h.allowBeaconSubmit(o, now, visit, stale, true, true));
    }
    for (auto field : {&EW::beaconCadenceAt, &EW::lastHeavyBurstAt, &EW::lastDeliveryAt}) {
        for (uint64_t stamp : std::initializer_list<uint64_t>{0, kIdleFinish, now + 1}) {
            auto stale = flow;
            stale.*field = stamp;
            assert(!h.allowBeaconSubmit(o, now, visit, stale, true, true));
        }
    }
    auto stale = flow;
    stale.previous.ms = now - EW::sampleGapMs - 1;
    assert(!h.allowBeaconSubmit(o, now, visit, stale, true, true));
    stale = flow;
    stale.previousWitness = false;
    assert(!h.allowBeaconSubmit(o, now, visit, stale, true, true));
    // Hold other guards fixed so each boundary tests a single condition.
    const auto &early = at(pre, 3015467).flow;
    const char *why = nullptr;
    assert(!h.idleBeaconRecoveryEvidence(o, kFirstHeavy + 4999, early, true, &why));
    assert(why && !std::strcmp(why, "cooldown"));
    assert(h.idleBeaconRecoveryEvidence(o, kFirstHeavy + 5000, early, true));
    auto full = h;
    for (uint64_t dt : {119999ULL, 50000ULL, 30000ULL}) full.noteLiveRelease(o, now - dt);
    assert(!full.idleBeaconRecoveryEvidence(o, now, flow, true, &why));
    assert(why && !std::strcmp(why, "release-budget"));
    assert(!full.allowBeaconSubmit(o, now, visit, flow, true, true));
    assert(full.allowBeaconSubmit(o, now + 1, visit, flow, true, true));
    // A real scan or an ineligible link loses the flow evidence. The original
    // confirmed grant alone is insufficient when the radio returns.
    for (bool scan : {false, true}) {
        auto interrupted = w;
        Flags flags;
        flags.scanRunning = scan;
        auto stop = step(h, o, visit, interrupted, now, 0, 0, kLastBeacon, 0, 0, 1,
                         flags, true, false, scan);
        assert(!stop.d.mayStart && !stop.flow.previousWitness && stop.trigger == EW::None);
        auto resume = step(h, o, visit, interrupted, kTriggerOrdinary, 0, 0, kLastBeacon, 0, 0, 1, Flags{});
        assert(!resume.d.idleTarget && !resume.d.mayStart && resume.trigger == EW::None);
    }
    printf("idle guards: owner, evidence, scan, submit, fail, cooldown and release ring passed\n");
}
#endif

// ---------------------------------------------------------------------------
// 4) Watchdog / MAIN not expanded; repeated branch unchanged.
// ---------------------------------------------------------------------------
static void watchdogMain() {
    // mainHomeTrigger stays RepeatedBeaconLoss-only for IdleLeaseExpiry etc.
    const MtkHomeRenew::Demand all[] = {
        MtkHomeRenew::Main, MtkHomeRenew::Peer, MtkHomeRenew::AfterScan,
        MtkHomeRenew::AfterRenewal, MtkHomeRenew::ExpiredBulk, MtkHomeRenew::LostOnReturn,
        MtkHomeRenew::BeaconLoss, MtkHomeRenew::LeaseExpiry,
        MtkHomeRenew::RepeatedBeaconLoss, MtkHomeRenew::IdleLeaseExpiry,
    };
    for (auto d : all) {
        const bool expect = d == MtkHomeRenew::RepeatedBeaconLoss;
        assert(MtkHomeRenew::mainHomeTrigger(d) == expect);
    }

    // Synthetic MAIN decision matching the guard inputs at the reload snapshot.
    mtk_rxwatch rw{};
    rw.allow_reload = true; rw.have_action = true; rw.last_action_ms = kReloadAt;
    rw.reloads = 1; rw.cap = 3; rw.repeated_tx = true; rw.mcu_moved = true;
    rw.since_ms = kLateDiag; rw.have_sample = true; rw.freeze_ms = 2500;
    rw.max_gap_ms = 5000; rw.cooldown_ms = 60000;

    const Owner o = own(82, 82);
    const MtkRxRescan visit = visit75();
    MtkHomeRenew h = home82();
    EW flow{};
    flow.owner = o;
    flow.sampled = true;
    flow.previousWitness = true;
    flow.previous.ms = kLateDiag;
    flow.beaconCadenceAt = kLastBeacon;
    flow.lastHeavyBurstAt = kLastHeavy;
    flow.lastDeliveryAt = kLastDelivery;
    // Idle-renewed home (phase Idle): allowMainHome still denies "phase".
    {
        const char *why = nullptr;
        assert(!h.allowMainHome(o, kReloadAt, visit, flow, kLastBeacon, rw, &why));
        assert(why && !std::strcmp(why, "phase"));
    }
    // An idle data proof does not change the MAIN gate either.
#ifndef LATE6_BASELINE
    {
        MtkHomeRenew hd = homeWithIdleData();
        const char *why = nullptr;
        assert(!hd.allowMainHome(o, kReloadAt, visit, flow, kLastBeacon, rw, &why));
        assert(why && !std::strcmp(why, "phase"));
        assert(hd.idleDataRestoredOn(o)); // data proof alone cannot authorize MAIN
    }
#endif
    // Committed/failed attempts also keep deny "phase".
    {
        MtkHomeRenew hw = committedRenewal(h, o, kTriggerHeavy, kGrant82Deadline);
        const char *why = nullptr;
        assert(!hw.allowMainHome(o, kReloadAt, visit, flow, kLastBeacon, rw, &why));
        assert(why && !std::strcmp(why, "phase"));
        MtkHomeRenew hf = hw;
        hf.fail(5000, 30000000);
        why = nullptr;
        assert(!hf.allowMainHome(o, kReloadAt, visit, flow, kLastBeacon, rw, &why));
        assert(why && !std::strcmp(why, "phase"));
    }
    // A recovered BeaconLoss grant (trigger is not RepeatedBeaconLoss) is also
    // denied: MAIN demand was not expanded to idle or ordinary BeaconLoss.
    {
        MtkHomeRenew hr = home82();
        hr.phase = MtkHomeRenew::Restored;
        hr.trigger = MtkHomeRenew::BeaconLoss;
        hr.restoredAt = kTriggerHeavy + 500;
        const char *why = nullptr;
        assert(!hr.allowMainHome(o, kReloadAt, visit, flow, kLastBeacon, rw, &why));
        assert(why && !std::strcmp(why, "trigger"));
        hr.trigger = MtkHomeRenew::IdleLeaseExpiry;
        why = nullptr;
        assert(!hr.allowMainHome(o, kReloadAt, visit, flow, kLastBeacon, rw, &why));
        assert(why && !std::strcmp(why, "trigger"));
    }

    // Existing MAIN home visit for RepeatedBeaconLoss is unchanged (positive
    // control from the late3/6 model): one final home visit when the budget is
    // exhausted and all visit/flow/last-action conditions hold.
    {
        const Owner o97 = own(97, 97);
        MtkRxRescan v96 = visitFor(95, 95, 96, 96, 908000, 908500, 91);
        MtkHomeRenew h97{};
        h97.trigger = MtkHomeRenew::RepeatedBeaconLoss;
        h97.phase = MtkHomeRenew::Restored;
        h97.issuedAt = 909262;
        h97.restoredAt = 909500;
        h97.received = {97, 97, 97, 1, 2, 111};
        h97.epoch = 97;
        h97.sixOwner = own(97, 97);
        h97.releaseEpoch = 96;
        h97.releaseRc = 0;
        h97.attempts = 5; h97.grants = 5; h97.restores = 5;
        for (uint64_t t : {909262ULL, 910000ULL, 911000ULL, 912000ULL})
            h97.noteLiveRelease(o97, t);
        assert(!h97.liveReleaseAvailable(o97, 916816)); // budget exhausted
        EW f97{};
        (void)f97.observe(o97, smp(910240, 1000, 10, 910173, 1000, 100, 10), false, false, true, false, false);
        (void)f97.observe(o97, smp(911303, 1000, 10, 911303, 1000, 100, 11), false, false, true, false, false);
        (void)f97.observe(o97, smp(911318, 1600, 20, 911303, 1600, 200, 20), false, false, true, false, false);
        // Keep the synthetic watcher continuous across the 2.5 s sample limit.
        (void)f97.observe(o97, smp(913500, 1600, 20, 911303, 1600, 200, 20), false, false, true, false, false);
        (void)f97.observe(o97, smp(915608, 1600, 20, 911303, 1600, 200, 21), false, false, true, false, false);
        assert(f97.previous.ms == 915608 && f97.lastHeavyBurstAt == 911318 &&
               f97.lastDeliveryAt == 911318 && f97.previousWitness);
        mtk_rxwatch w97{};
        w97.allow_reload = true; w97.have_action = true; w97.last_action_ms = 916816;
        w97.reloads = 1; w97.cap = 3; w97.repeated_tx = true; w97.mcu_moved = true;
        w97.since_ms = 914000; w97.have_sample = true;
        const char *why = nullptr;
        assert(h97.allowMainHome(o97, 916816, v96, f97, 911303, w97, &why));
        assert(why == nullptr);
        // IdleLeaseExpiry with identical otherwise-valid state is not admitted.
        MtkHomeRenew hle = h97;
        hle.trigger = MtkHomeRenew::IdleLeaseExpiry;
        why = nullptr;
        assert(!hle.allowMainHome(o97, 916816, v96, f97, 911303, w97, &why));
        assert(why && !std::strcmp(why, "trigger"));
    }
    printf("watchdog/MAIN: mainHomeTrigger only RepeatedBeaconLoss; allowMainHome denies \"phase\" for Idle/committed/failed and \"trigger\" for BeaconLoss/IdleLeaseExpiry; existing RepeatedBeaconLoss home visit unchanged\n");
}

// ---------------------------------------------------------------------------
// 5) Expired grant: idle candidate stops; old expiredSixHome path unchanged.
// ---------------------------------------------------------------------------
static void expiredOldPath() {
    const Owner o = own(82, 82);
    const MtkRxRescan visit = visit75();
    const uint64_t expiredNow = kGrant82Deadline; // now == deadline -> grantAlive false
    MtkHomeRenew h = home82();
#ifndef LATE6_BASELINE
    h.idleDataRestoredAt = kFirstHeavy;
    assert(h.idleDataRestoredOn(o));
    {
        const char *why = nullptr;
        EW f{};
        f.owner = o; f.sampled = true; f.previousWitness = true; f.previous.ms = expiredNow;
        f.beaconCadenceAt = kLastBeacon; f.lastHeavyBurstAt = kLastHeavy; f.lastDeliveryAt = kLastDelivery;
        assert(!h.idleBeaconRecoveryEvidence(o, expiredNow, f, false, &why));
        assert(why && !std::strcmp(why, "expired"));
        assert(!MtkHomeRenew::idleRecoveryOnly(true, false, false, false, false, h.trigger, true, true));
        const auto p = h.planLoss(o, expiredNow, visit, f, true, true, true, false);
        assert(!p.idleRenew && !p.heavyRenew && !p.beaconRenew && !p.mayRenew);
        assert(!p.hasAction());
        assert(!std::strcmp(p.reason, "expired"));
        // idleRecoveryOnly is false for expiredSixHome even with idle data.
        assert(!MtkHomeRenew::idleRecoveryOnly(true, true, false, false, true,
                                              MtkHomeRenew::IdleLeaseExpiry, true, true));
    }
#else
    (void)expiredNow;
#endif
    // Old expiredSixHome branch: expired grant + bidirectional bulk + pause
    // still returns ExpiredBulk; the idle path is not involved.
    Feed w;
    // Sample after the grant deadline; keep every sample gap below 2500 ms.
    StepResult a = step(h, o, visit, w, 3188500, 0, 0, 3187900, 0, 0, 0, Flags{}, false, true);
    assert(a.trigger == EW::None);
    StepResult b = step(h, o, visit, w, 3188600, 512, 8, 3187900, 512, 64, 1, Flags{}, false, true);
    assert(b.trigger == EW::None);
    // Beacons stopped, delivery age 2600 ms >= expiredQuietMs 2500, within 7 s.
    StepResult mid = step(h, o, visit, w, 3188600 + 1300, 0, 0, 3187900, 0, 0, 1, Flags{}, false, true);
    assert(mid.trigger == EW::None);
    StepResult c = step(h, o, visit, w, 3188600 + 2600, 0, 0, 3187900, 0, 0, 1, Flags{}, false, true);
    assert(c.trigger == EW::ExpiredBulk);
    assert(c.d.mayStart); // old expired path still has late2 mayRecover && atHome
#ifndef LATE6_BASELINE
    assert(!c.d.idleTarget);
    assert(!c.d.idleEvidence);
#endif
    printf("expired: existing expiredSixHome ExpiredBulk path unchanged\n");
}

int main() {
#ifdef LATE6_BASELINE
    fieldReplay();
    watchdogMain();
    expiredOldPath();
    printf("late7 idle-renewal replay (late6 baseline): passed\n");
#else
    idleProofReplay();
    idleGuards();
    fieldReplay();
    watchdogMain();
    expiredOldPath();
    printf("late7 idle-renewal replay (late7 new): passed\n");
#endif
    return 0;
}
