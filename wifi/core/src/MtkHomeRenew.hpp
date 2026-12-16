// SPDX-License-Identifier: ISC
#pragma once
#include "MtkRxWatch.h"
#include "MtkRoc.hpp"
#include "MtkRxRescan.hpp"

// Track recovery of a held infrastructure lease independently of firmware reloads.
struct MtkHomeRenew {
    enum Phase : uint8_t { Idle, WaitGrant, WaitData, Failed, Restored };
    enum Demand : uint8_t {
        Main, Peer, AfterScan, AfterRenewal, ExpiredBulk, LostOnReturn, BeaconLoss, LeaseExpiry,
        RepeatedBeaconLoss, IdleLeaseExpiry,
    };
    static constexpr unsigned expiryCapacity = 16;
    static constexpr uint64_t expiryLeadMs = 1800;
    static constexpr uint64_t beaconRepeatMs = 20000;
    static constexpr uint64_t beaconRepeatAfterRegrantMs = 5000;
    // One late MAIN-freeze opportunity only, after an existing MAIN reload
    // decision: the 5 s repeat cooldown, 3/120 s release ring and reload cap
    // stay unchanged. Covers the field late freeze (~13-17 s after renewal).
    static constexpr uint64_t mainHomeWindowMs = 30000;
    // A verified after-scan home visit is followed by real traffic within
    // ~3 s. The former 10 s pause missed that recurrence and let the heavy
    // witness expire before an ordinary BeaconLoss; require post-restore
    // delivery evidence instead of waiting 10 s, while keeping the 3/120 s
    // release ring, one-shot proof and normal watchdog/fallback unchanged.
    static constexpr uint64_t afterVerifiedRepeatMs = 3000;
    static constexpr unsigned liveReleaseLimit = 3;
    static constexpr uint64_t liveReleaseWindowMs = 120000;
    struct ExpirySample {
        uint64_t ms = 0, peer = 0, beaconMs = 0;
        uint32_t rx = 0, tx = 0;
    };
    Phase phase = Idle;
    uint64_t epoch = 0, sampleAt = 0, waitUntil = 0, mainAtGrant = 0;
    uint64_t previousDeadline = 0, issuedAt = 0, peerAtGrant = 0;
    uint64_t releaseEpoch = 0;
    uint64_t restoredAt = 0, beaconProofAfter = 0;
    uint64_t expiryAttemptEpoch = 0;
    int releaseRc = 0, acquireRc = 0;
    unsigned liveReleases = 0;
    Demand trigger = Main;
    uint32_t packetsAtGrant = 0, attempts = 0, grants = 0, restores = 0, failures = 0;
    uint32_t idleHomeConfirmations = 0;
    // Idle-lease-expiry confirmation is beacon-only and must not claim
    // Restored/restores. Real data restoration is proven separately by strong
    // delivery on the same grant; both times are invalidated on new attempts.
    uint64_t idleConfirmedAt = 0, idleDataRestoredAt = 0;
    // Only the immediate successor of the bounded idle-loss renewal.
    // No eligibility until that grant has independently restored peer data.
    uint64_t idleRegrantEpoch = 0;
    // Read-only evidence latch for diagnostics only: last idle confirmation
    // and first real strong-delivery proof time. Never used for eligibility and
    // not cleared by commit/fail/select, so post-commit MtkHomeRenewIdle can
    // still verify when the evidence was established. The next idle
    // confirmation starts a fresh cycle (confirmed replaced, data cleared).
    uint64_t idleConfirmedLatch = 0, idleDataRestoredLatch = 0;
    mtk_rxwatch demand{};
    MtkHomeGrantGeometry previous{}, requested{}, received{};
    MtkRxRescan::Owner sixOwner{}, beaconLossOwner{};
    MtkRxRescan::Owner liveReleaseOwner{};
    uint64_t liveReleaseTimes[liveReleaseLimit]{};
    unsigned nextLiveRelease = 0;
    MtkRxRescan::Owner expiryOwner{};
    ExpirySample expirySamples[expiryCapacity]{};
    unsigned expiryCount = 0, expiryNext = 0;
    bool expiryWithParkedScan = false;

    bool canRestoreOnBeaconLoss(const MtkRxRescan::Owner &owner) const {
        return owner.grant && (!beaconLossOwner.grant || beaconLossOwner.firmware != owner.firmware ||
                              beaconLossOwner.attempt != owner.attempt);
    }
    static bool isBeaconLoss(Demand reason) {
        return reason == BeaconLoss || reason == RepeatedBeaconLoss;
    }
    bool beaconRecoveryProof(uint64_t now, uint64_t beacon) const {
        const bool verifyBeacon = isBeaconLoss(trigger) || trigger == LeaseExpiry || trigger == IdleLeaseExpiry;
        return !verifyBeacon || (beaconProofAfter && beacon > beaconProofAfter && beacon <= now);
    }
    bool finishIdleRenewal(uint64_t now, uint64_t beacon) {
        if (phase != WaitData || trigger != IdleLeaseExpiry || !beaconRecoveryProof(now, beacon)) return false;
        phase = Idle;
        ++idleHomeConfirmations;
        // Beacon confirmation only: phase stays Idle and restoredAt/restores and
        // the 3/120 s release budget are untouched. Data restoration is proven
        // separately by real strong delivery on this new grant.
        idleConfirmedAt = now;
        idleDataRestoredAt = 0;
        // Diagnostic latch only; never consulted for eligibility. The next idle
        // confirmation starts a fresh proof cycle. beaconLossOwner is left as
        // before (late3/6 canRestoreOnBeaconLoss/needsBeaconFallback contract):
        // serviceHeldHome exempts only the bounded idle BeaconLoss path.
        idleConfirmedLatch = now;
        idleDataRestoredLatch = 0;
        return true;
    }
    bool needsBeaconFallback(const MtkRxRescan::Owner &owner, uint32_t delivered) const {
        const auto &expected = sixOwner.grant ? sixOwner : beaconLossOwner;
        return phase == Failed && isBeaconLoss(trigger) && owner.grant &&
               owner == expected && delivered == packetsAtGrant;
    }

    bool waiting() const { return phase == WaitGrant || phase == WaitData; }
    // Same-grant identity for the bounded pre-reload visit. Unlike earlyRxWindow
    // this remains open past 12 s so a late MAIN freeze can still be covered;
    // it is consulted only from allowMainHome (an existing MAIN RELOAD).
    bool mainHomeWindow(const MtkRxRescan::Owner &owner, uint64_t now) const {
        return (phase == WaitData || phase == Restored) && issuedAt && now >= issuedAt &&
               now - issuedAt < mainHomeWindowMs && received.epoch && received.epoch == owner.grant &&
               received.token == owner.token && sixOwner == owner;
    }
    // Collect peer evidence while traffic first resumes on our confirmed RF3 grant.
    bool earlyRxWindow(const MtkRxRescan::Owner &owner, uint64_t now) const {
        return (phase == WaitData || phase == Restored) && issuedAt && now >= issuedAt &&
               now - issuedAt < 12000 && received.epoch && received.epoch == owner.grant &&
               received.token == owner.token && sixOwner == owner;
    }
    bool liveReleaseAvailable(const MtkRxRescan::Owner &owner, uint64_t now) const {
        // A series of reactive releases is bounded per association, while a
        // long-lived association regains the opportunity after that window.
        const uint64_t oldest = liveReleaseTimes[nextLiveRelease];
        return !liveReleaseOwner.sameAssociation(owner) || !oldest ||
               (now >= oldest && now - oldest >= liveReleaseWindowMs);
    }
    void selectLiveReleaseAssociation(const MtkRxRescan::Owner &owner) {
        if (liveReleaseOwner.sameAssociation(owner)) return;
        liveReleaseOwner = owner;
        for (auto &issued : liveReleaseTimes) issued = 0;
        liveReleases = nextLiveRelease = 0;
    }
    void noteLiveRelease(const MtkRxRescan::Owner &owner, uint64_t now) {
        selectLiveReleaseAssociation(owner);
        liveReleaseTimes[nextLiveRelease] = now;
        nextLiveRelease = (nextLiveRelease + 1) % liveReleaseLimit;
        ++liveReleases;
    }
    bool canRepeat(const MtkRxRescan::Owner &owner, uint64_t now, uint64_t cooldown = 30000) const {
        return phase == Restored && sixOwner == owner && liveReleaseAvailable(owner, now) &&
               restoredAt && now >= restoredAt && now - restoredAt >= cooldown;
    }
    // Idle-lease-expiry renewal keeps phase Idle; real data restoration must
    // be proven on the same owner/grant/epoch and only after a post-regrant
    // release epoch. Beacon confirmation alone never satisfies this.
    bool idleDataRestoredOn(const MtkRxRescan::Owner &owner) const {
        return owner.grant && phase == Idle && trigger == IdleLeaseExpiry &&
               sixOwner == owner && received.epoch == owner.grant &&
               received.token == owner.token && releaseEpoch &&
               releaseEpoch != owner.grant && idleConfirmedAt && idleDataRestoredAt;
    }
    // Real strong-delivery proof for an idle-renewed grant: a same-grant
    // beacon cadence and a witnessed bidirectional heavy burst (>=512 peer and
    // delivered in <=500 ms) after the beacon confirmation, with the trailing
    // delivery inside the original 7 s witness window. Beacon confirmation,
    // low/64-frame traffic, old-grant residue and stale/future samples never
    // satisfy it. Release budget and the 5 s cooldown are checked by callers.
    bool idleDataStrongEvidence(const MtkRxRescan::Owner &owner, uint64_t now,
                                const MtkRxRescan::EchoWatch &flow, bool grantAlive,
                                const char **why = nullptr) const {
        auto deny = [&](const char *r) { if (why) *why = r; return false; };
        if (why) *why = nullptr;
        if (!owner.grant || phase != Idle || trigger != IdleLeaseExpiry || !(sixOwner == owner) ||
            received.epoch != owner.grant || received.token != owner.token || !releaseEpoch ||
            releaseEpoch == owner.grant || !idleConfirmedAt || idleConfirmedAt > now)
            return deny("state");
        if (!grantAlive) return deny("expired");
        if (!(flow.owner == owner) || !flow.sampled) return deny("state");
        // Sample history must still be fresh (no long gap / reset).
        if (!flow.previous.ms || flow.previous.ms > now ||
            now - flow.previous.ms > MtkRxRescan::EchoWatch::sampleGapMs) return deny("state");
        if (!flow.beaconCadenceAt || flow.beaconCadenceAt > now ||
            flow.beaconCadenceAt <= idleConfirmedAt) return deny("after-no-cadence");
        if (!flow.previousWitness) return deny("after-no-witness");
        if (!flow.lastDeliveryAt || flow.lastDeliveryAt > now ||
            flow.lastDeliveryAt <= idleConfirmedAt) return deny("after-no-traffic");
        if (!flow.lastHeavyBurstAt || flow.lastHeavyBurstAt > now ||
            flow.lastHeavyBurstAt <= idleConfirmedAt) return deny("after-no-heavy");
        if (flow.lastDeliveryAt < flow.lastHeavyBurstAt) return deny("after-no-heavy");
        if (now - flow.lastDeliveryAt > MtkRxRescan::EchoWatch::expiredBulkAgeMs)
            return deny("after-no-traffic");
        if (now - flow.lastHeavyBurstAt > MtkRxRescan::EchoWatch::expiredBulkAgeMs)
            return deny("after-no-heavy");
        return true;
    }
    // Record the first real strong-delivery proof time (the first proof's
    // lastDeliveryAt). It never advances on later bursts, keeping the 5 s
    // recovery cooldown anchored to the first proof. Returns whether the proof
    // is established for this owner.
    bool noteIdleDataRestored(const MtkRxRescan::Owner &owner, uint64_t now,
                              const MtkRxRescan::EchoWatch &flow, bool grantAlive,
                              const char **why = nullptr) {
        if (why) *why = nullptr;
        if (idleDataRestoredOn(owner)) {
            if (!idleDataRestoredLatch) idleDataRestoredLatch = idleDataRestoredAt;
            return true;
        }
        if (idleDataRestoredAt) {
            if (why) *why = "state";
            return false;
        }
        const char *w = nullptr;
        if (!idleDataStrongEvidence(owner, now, flow, grantAlive, &w)) {
            if (why) *why = w ? w : "state";
            return false;
        }
        idleDataRestoredAt = flow.lastDeliveryAt;
        // Diagnostic latch of the first proof; eligibility always reads
        // idleDataRestoredAt, never this latch.
        idleDataRestoredLatch = flow.lastDeliveryAt;
        return true;
    }
    // Bounded idle-renewal recovery eligibility: real data restoration on the
    // same grant, the original 5 s after-regrant cooldown, the 3/120 s release
    // ring, a live grant and current fresh strong field evidence. The loss
    // trigger must be BeaconLoss/HeavyBeaconLoss (planLoss) and trigger must be
    // IdleLeaseExpiry; callers also require no scan/renew path via
    // idleRecoveryOnly. Failure reasons reuse existing loss-result codes.
    bool idleBeaconRecoveryEvidence(const MtkRxRescan::Owner &owner, uint64_t now,
                                    const MtkRxRescan::EchoWatch &flow, bool grantAlive,
                                    const char **why = nullptr) const {
        auto deny = [&](const char *r) { if (why) *why = r; return false; };
        if (why) *why = nullptr;
        if (trigger != IdleLeaseExpiry) return deny("trigger");
        if (!idleDataRestoredOn(owner)) return deny("state");
        if (!grantAlive) return deny("expired");
        if (!liveReleaseAvailable(owner, now)) return deny("release-budget");
        if (now < idleDataRestoredAt || now - idleDataRestoredAt < beaconRepeatAfterRegrantMs)
            return deny("cooldown");
        return idleDataStrongEvidence(owner, now, flow, grantAlive, why);
    }
    // Only an idle-expiry renewal that actually restored data, with live grant
    // and no scan/renew path available, may take the bounded idle recovery.
    static bool idleRecoveryOnly(bool eligible, bool expiredSixHome, bool mayScan,
                                 bool mayRenew, bool grantAlive, Demand trigger,
                                 bool idleData, bool evidence) {
        return eligible && !expiredSixHome && !mayScan && !mayRenew && grantAlive &&
               trigger == IdleLeaseExpiry && idleData && evidence;
    }
    // The idle exception cannot authorize an ordinary scan-first request.
    // Recheck the visit slot, current evidence and budget at submission.
    bool allowBeaconSubmit(const MtkRxRescan::Owner &owner, uint64_t now,
                           const MtkRxRescan &visit, const MtkRxRescan::EchoWatch &flow,
                           bool grantAlive, bool idlePlan) const {
        if (!idlePlan) return canRestoreOnBeaconLoss(owner);
        return !visit.deferred && !visit.available(owner) && !visit.restoredOn(owner) &&
               idleBeaconRecoveryEvidence(owner, now, flow, grantAlive);
    }
    // A completed home visit can be followed by a same-channel regrant.
    // The next bulk loss may arrive 11 s later. Its heavy witness lasts
    // just 2 s, so waiting 20 s misses that loss and leaves only a reload.
    // Allow a single earlier retry for the immediate successor of that
    // proven visit. All other releases retain their existing cooldowns.
    bool afterVerifiedHome(const MtkRxRescan::Owner &owner, const MtkRxRescan &visit) const {
        return trigger == AfterScan && visit.phase == MtkRxRescan::Restored &&
               !visit.deferred && !visit.fromMainWatchdog && visit.fromBeaconLoss &&
               visit.homeOnly && visit.homeTerminal && visit.proofWindows >= 2 &&
               visit.returnMs && restoredAt > visit.returnMs && !visit.command &&
               visit.owner.sameAssociation(owner) && visit.owner.grant &&
               releaseEpoch == visit.owner.grant && owner.grant == releaseEpoch + 1 &&
               owner.token != visit.owner.token;
    }
    const char *repeatDenyReason(const MtkRxRescan::Owner &owner, uint64_t now, uint64_t cooldown) const {
        if (phase != Restored || !(sixOwner == owner)) return "state";
        if (!liveReleaseAvailable(owner, now)) return "release-budget";
        if (!restoredAt || now < restoredAt) return "state";
        if (now - restoredAt < cooldown) return "cooldown";
        return "state";
    }
    bool canRepeatAfterHeavyBeaconLoss(const MtkRxRescan::Owner &owner, uint64_t now,
                                       const MtkRxRescan *visit = nullptr,
                                       uint64_t lastDeliveryAt = 0,
                                       uint64_t lastHeavyBurstAt = 0,
                                       const char **why = nullptr) const {
        if (why) *why = nullptr;
        if (visit && afterVerifiedHome(owner, *visit)) {
            if (!restoredAt || now < restoredAt) {
                if (why) *why = "state";
                return false;
            }
            const uint64_t age = now - restoredAt;
            if (age < 10000) {
                // New 3-10 s early window ONLY: require real post-restore traffic,
                // a heavy burst on this grant after restoredAt, and a tail delivery
                // after that heavy burst. Zero/future delivery, 64-511-packet
                // traffic without heavy, or heavy==delivery (no tail) must not
                // advance to the 3 s repeat. The existing 10 s+ heavy-no-tail
                // positive (781d: restoredAt=1272050, heavy=delivery=1282849,
                // t=1283809) is handled below unchanged.
                if (age < afterVerifiedRepeatMs) {
                    if (why) *why = repeatDenyReason(owner, now, afterVerifiedRepeatMs);
                    return false;
                }
                if (!lastDeliveryAt || lastDeliveryAt > now) {
                    if (why) *why = "after-no-traffic";
                    return false;
                }
                if (lastDeliveryAt < restoredAt) {
                    if (why) *why = "after-no-traffic";
                    return false;
                }
                if (!lastHeavyBurstAt || lastHeavyBurstAt > now || lastHeavyBurstAt <= restoredAt) {
                    if (why) *why = "after-no-heavy";
                    return false;
                }
                if (!(lastDeliveryAt > lastHeavyBurstAt)) {
                    if (why) *why = "after-no-tail";
                    return false;
                }
                if (!canRepeat(owner, now, afterVerifiedRepeatMs)) {
                    if (why) *why = repeatDenyReason(owner, now, afterVerifiedRepeatMs);
                    return false;
                }
                return true;
            }
            // Original 10 s after-scan repeat: preserve the old heavy-no-tail
            // positive (781d restoredAt=1272050, heavy=delivery=1282849, t=1283809).
            if (!canRepeat(owner, now, 10000)) {
                if (why) *why = repeatDenyReason(owner, now, 10000);
                return false;
            }
            return true;
        }
        // A scheduled expiry renewal has already returned to a verified home
        // channel. Keep one immediate recovery available on that new grant.
        const uint64_t cooldown = trigger == LeaseExpiry ? 0 :
            (trigger == RepeatedBeaconLoss ? beaconRepeatAfterRegrantMs : beaconRepeatMs);
        if (!canRepeat(owner, now, cooldown)) {
            if (why) *why = repeatDenyReason(owner, now, cooldown);
            return false;
        }
        return true;
    }
    // Only demands that actually restored a verified grant may authorize the
    // single passive pre-reload visit. Ordinary BeaconLoss (after-scan/lease/
    // repeated flows) must not be rejected only because the last recovery was
    // not RepeatedBeaconLoss.
    static bool mainHomeTrigger(Demand demand) {
        // Preserve the original late2 one-shot final visit demand only; do not
        // expand mainHome to other demands (the field release budget is still
        // available; recovery is the targeted early renewal, not MAIN).
        return demand == RepeatedBeaconLoss;
    }
    struct LossPlan {
        bool mayScan = false, mayRenew = false, mayRenewHeavy = false;
        bool heavyRenew = false, earlyRepeat = false, beaconRenew = false;
        bool repeatedRenew = false; // late6: RepeatedBeaconLoss same-grant ordinary recurrence
        bool idleRenew = false; // late7: idle-expiry real-data restoration recovery
        bool idleFollow = false;
        const char *reason = "none";
        bool hasAction() const {
            return heavyRenew || earlyRepeat || repeatedRenew || beaconRenew || mayRenew || idleRenew || idleFollow;
        }
    };
    // Decision shared with servicePeerRxWatch. Ordinary BeaconLoss can use the
    // same bounded RepeatedBeaconLoss early retry as HeavyBeaconLoss when the
    // after-scan/after-regrant proof and real traffic on the new grant allow it;
    // otherwise the existing BeaconLoss/AfterScan/AfterRenewal path is retained.
    LossPlan planLoss(const MtkRxRescan::Owner &owner, uint64_t now,
                      const MtkRxRescan &visit, const MtkRxRescan::EchoWatch &flow,
                      bool eligible, bool heavyLoss, bool beaconLoss,
                      bool grantAlive = true) const {
        LossPlan p;
        const bool restoredByScan = visit.restoredOn(owner);
        const bool restoredByRenewal = canRepeat(owner, now);
        p.mayScan = eligible && visit.available(owner);
        p.mayRenew = eligible && (restoredByScan || restoredByRenewal) && releaseEpoch != owner.grant;
        const char *why = nullptr;
        p.mayRenewHeavy = beaconLoss && eligible && releaseEpoch != owner.grant &&
            canRepeatAfterHeavyBeaconLoss(owner, now, &visit, flow.lastDeliveryAt,
                                          flow.lastHeavyBurstAt, &why);
        p.heavyRenew = p.mayRenewHeavy && heavyLoss;
        // Ordinary BeaconLoss early retry on the AfterScan field path (3-10 s
        // tail evidence) is unchanged. late6 adds only the RepeatedBeaconLoss
        // same-grant recurrence with strong evidence and no scan/30s path;
        // LeaseExpiry/AfterRenewal/other ordinary paths are not expanded.
        const bool postRestoreTraffic = flow.lastDeliveryAt && flow.lastDeliveryAt >= restoredAt;
        const bool afterVerify = afterVerifiedHome(owner, visit);
        p.earlyRepeat = p.mayRenewHeavy && !heavyLoss && beaconLoss && postRestoreTraffic &&
                        trigger == AfterScan && afterVerify;
        const char *repeatWhy = nullptr;
        const bool repeatedEvidence = beaconLoss && !heavyLoss && grantAlive &&
            repeatedBeaconRecurrenceEvidence(owner, now, flow, &repeatWhy);
        p.repeatedRenew = p.mayRenewHeavy && repeatedEvidence && trigger == RepeatedBeaconLoss &&
                          !heavyLoss && beaconLoss && grantAlive && !p.mayScan && !p.mayRenew;
        p.beaconRenew = beaconLoss && p.mayScan;
        // late7: an idle-lease-expiry renewal stays Idle; a beaconLoss (ordinary
        // or heavy) with proven same-grant real strong delivery may reuse the
        // existing BeaconLoss release path, but only when no scan/renew path is
        // available and the original 5 s cooldown + 3/120 s ring allow it.
        const bool idleData = idleDataRestoredOn(owner);
        const char *idleWhy = nullptr;
        const bool idleEvidence = beaconLoss &&
            idleBeaconRecoveryEvidence(owner, now, flow, grantAlive, &idleWhy);
        p.idleRenew = beaconLoss && idleRecoveryOnly(eligible, false, p.mayScan, p.mayRenew,
                                                    grantAlive, trigger, idleData, idleEvidence);
        p.idleFollow = eligible && beaconLoss && !p.mayScan && !p.mayRenew &&
                       idleFollowEvidence(owner, now, visit, flow, grantAlive);
        if (p.hasAction()) p.reason = "ok";
        else if (!beaconLoss) p.reason = "no-loss";
        else if (trigger == IdleLeaseExpiry && idleData) p.reason = idleWhy ? idleWhy : "trigger";
        else if (p.mayRenewHeavy && !p.earlyRepeat) {
            if (trigger == RepeatedBeaconLoss && !heavyLoss && !p.mayScan && !p.mayRenew) {
                if (!grantAlive) p.reason = "expired";
                else if (repeatedEvidence) p.reason = "trigger";
                else p.reason = repeatWhy ? repeatWhy : "trigger";
            } else if (!postRestoreTraffic && trigger == AfterScan && afterVerify) {
                p.reason = "after-no-traffic";
            } else p.reason = "trigger";
        } else if (!p.mayRenewHeavy) p.reason = why ? why : "no-repeat";
        else p.reason = "no-scan-attempt";
        return p;
    }
    // serviceHeldHome returns true for both a committed request and an
    // abort/acquire failure. Classify for diagnostics; one true is not recovery.
    enum HeldHomeOutcome : uint8_t { HeldRejected, HeldRequested, HeldCommitted, HeldFailed };
    static HeldHomeOutcome classifyHeldHome(bool ret, uint32_t attemptsBefore, uint32_t attemptsAfter,
                                            uint32_t failuresBefore, uint32_t failuresAfter, Phase phase,
                                            int releaseRc, int acquireRc) {
        if (attemptsAfter <= attemptsBefore && failuresAfter <= failuresBefore) return HeldRejected;
        const bool failed = !ret || failuresAfter > failuresBefore || phase == Failed ||
                            releaseRc != 0 || acquireRc > 0;
        if (failed) return HeldFailed;
        if (attemptsAfter > attemptsBefore) return HeldCommitted;
        return HeldRequested;
    }
    // The late4 global actionability gate was too broad: expired grants,
    // first live BeaconLoss near the lease deadline, and existing paths must
    // keep late2's mayRecover && atHome. Only intercept the non-expired case
    // with no mayScan/mayRenew left: the verified-AfterScan early renewal whose
    // production submit guards are temporarily blocked. Shared with replay.
    static bool earlyAfterScanOnly(bool expiredSixHome, bool mayScan, bool mayRenew,
                                   bool mayRenewHeavy, Demand trigger, bool afterVerifiedHome) {
        return !expiredSixHome && !mayScan && !mayRenew && mayRenewHeavy &&
               trigger == AfterScan && afterVerifiedHome;
    }
    // late6: RepeatedBeaconLoss recurrence on the same renewed grant. Field
    // 914557 has no tail and mcuInGap=0: allow ordinary BeaconLoss when the
    // current recovery demand is RepeatedBeaconLoss, no scan/30s path exists,
    // the grant is alive, original 5 s cooldown + 3/120 budget allow, and a
    // real same-grant heavy burst (>=512 peer+delivered, including heavy ==
    // delivery with no tail) + post-restore delivery + armed beacon cadence
    // prove loss. Old-grant residue, 64-frame-only traffic, expired grants,
    // scan/owner changes and recovery receipts are rejected.
    bool repeatedBeaconRecurrenceEvidence(const MtkRxRescan::Owner &owner, uint64_t now,
                                          const MtkRxRescan::EchoWatch &flow,
                                          const char **why = nullptr) const {
        auto deny = [&](const char *r) { if (why) *why = r; return false; };
        if (why) *why = nullptr;
        if (phase != Restored || !(sixOwner == owner)) return deny("state");
        if (!restoredAt || now < restoredAt) return deny("state");
        if (!releaseEpoch || releaseEpoch == owner.grant) return deny("state");
        if (!canRepeat(owner, now, beaconRepeatAfterRegrantMs)) {
            if (why) *why = repeatDenyReason(owner, now, beaconRepeatAfterRegrantMs);
            return false;
        }
        if (!(flow.owner == owner) || !flow.sampled) return deny("state");
        // The sample history must still be fresh (no long gap / reset).
        if (!flow.previous.ms || flow.previous.ms > now ||
            now - flow.previous.ms > MtkRxRescan::EchoWatch::sampleGapMs) return deny("state");
        if (!flow.beaconCadenceAt || flow.beaconCadenceAt > now ||
            flow.beaconCadenceAt <= restoredAt) return deny("after-no-cadence");
        if (!flow.previousWitness) return deny("after-no-witness");
        if (!flow.lastDeliveryAt || flow.lastDeliveryAt > now ||
            flow.lastDeliveryAt < restoredAt) return deny("after-no-traffic");
        if (!flow.lastHeavyBurstAt || flow.lastHeavyBurstAt > now ||
            flow.lastHeavyBurstAt <= restoredAt) return deny("after-no-heavy");
        // Original 7 s burst/witness evidence must not be stale (field: heavy
        // 911318, loss 914557 = 3239 ms; heavy 2 s already elapsed, 7 s valid).
        if (now - flow.lastHeavyBurstAt > MtkRxRescan::EchoWatch::expiredBulkAgeMs)
            return deny("after-no-heavy");
        if (now - flow.lastDeliveryAt > MtkRxRescan::EchoWatch::expiredBulkAgeMs)
            return deny("after-no-traffic");
        // heavy == delivery (no tail) is the field 911318 case; a later tail
        // delivery is also valid. Never require tail or mcuInGap here.
        if (flow.lastDeliveryAt < flow.lastHeavyBurstAt) return deny("after-no-heavy");
        return true;
    }
    // Grant 89 -> 90 recovered four TCP streams. They stopped again 9 s
    // later, inside the normal BeaconLoss holdoff. Use the existing bounded
    // repeat proof only on this successor and only within that gap. A fresh
    // cadence, heavy peer traffic and delivery must all be on the new grant.
    bool idleFollowEvidence(const MtkRxRescan::Owner &owner, uint64_t now,
                            const MtkRxRescan &visit, const MtkRxRescan::EchoWatch &flow,
                            bool grantAlive) const {
        return grantAlive && trigger == BeaconLoss && phase == Restored &&
               owner.grant && idleRegrantEpoch == owner.grant && epoch == owner.grant &&
               received.epoch == owner.grant && received.token == owner.token &&
               restoredAt && now >= restoredAt && now - restoredAt < beaconRepeatMs &&
               !visit.deferred && !visit.available(owner) && !visit.restoredOn(owner) &&
               repeatedBeaconRecurrenceEvidence(owner, now, flow);
    }
    // Pre-observe selector: only the RepeatedBeaconLoss same-grant recurrence
    // with no scan/30s alternative is held back while submit guards block.
    static bool repeatedRecurrenceOnly(bool expiredSixHome, bool mayScan, bool mayRenew,
                                       bool mayRenewHeavy, Demand trigger, bool grantAlive,
                                       bool evidence) {
        return !expiredSixHome && !mayScan && !mayRenew && mayRenewHeavy &&
               trigger == RepeatedBeaconLoss && grantAlive && evidence;
    }
    // late2 mayStart, with only targeted early/repeated gates subtracted.
    static bool mayStartForGate(bool mayRecover, bool atHome, bool earlyAfterScan, bool earlyBlocked) {
        return mayRecover && atHome && !(earlyAfterScan && earlyBlocked);
    }
    struct EarlyRenewGate {
        bool scanRunning = false, scanLooking = false, scanAttached = false, scanCached = false;
        bool scanWaiting = false, scanWanted = false, userScanPending = false;
        bool parkedOrdinary = false, subsetHoldsWanted = false, namedHoldsWanted = false;
        bool partialBlocked = false, partialActive = false, forcedMismatch = false;
        bool menuGrant = false, deferred = false;
        bool ownerBlocked = false, stallFreeze = false, commandBlocked = false, radioBlocked = false;
        bool tokenBlocked = false, grantAlive = false, waitingRenewal = false;
        bool releaseEpochDiff = false, liveReleaseAvailable = false, renewalPreconditions = false;
    };
    static bool canSubmitEarlyRenewal(const EarlyRenewGate &g) {
        const bool scanWantedOk = (!g.scanWanted && !g.scanWaiting && !g.userScanPending) ||
            (g.scanWanted && (g.parkedOrdinary ||
                              (g.subsetHoldsWanted && !g.scanWaiting && !g.userScanPending) ||
                              (g.namedHoldsWanted && !g.scanWaiting && !g.userScanPending)));
        return g.renewalPreconditions && !g.ownerBlocked && !g.stallFreeze && !g.commandBlocked &&
               !g.radioBlocked && !g.tokenBlocked && g.grantAlive && !g.scanRunning && !g.scanLooking &&
               !g.scanAttached && !g.scanCached && !g.partialBlocked && !g.partialActive &&
               !g.forcedMismatch && !g.menuGrant && !g.deferred && !g.waitingRenewal &&
               g.releaseEpochDiff && g.liveReleaseAvailable && scanWantedOk;
    }
    // A later failure may only update the last actual action when it belongs to
    // the same homeRenew attempt; a later LeaseExpiry failure must never be
    // attributed to an older home-visit or earlier attempt.
    static bool lastFailureApplies(bool lastWasRenew, uint32_t lastAttempts, uint32_t currentAttempts,
                                   uint32_t lastFailures, uint32_t currentFailures) {
        return lastWasRenew && currentFailures > lastFailures && currentAttempts == lastAttempts;
    }
    // A fully earned MAIN reload can replace an earlier successful beacon
    // visit with one final passive visit. The old receipt is consumed by
    // beginMainHome(), never used as evidence for the current grant.
    // A single fresh late-MAIN witness may replace only the two expired 30 s
    // windows after the same grant has restored and then carried a completely
    // new heavy burst. It is still reached only from the existing MAIN RELOAD
    // -> startRxRescan() mainHome path; scan/domain/budget/one-shot guards and
    // the early path below are unchanged.
    bool allowMainHome(const MtkRxRescan::Owner &owner, uint64_t now,
                       const MtkRxRescan &visit, const MtkRxRescan::EchoWatch &flow,
                       uint64_t beaconMs, const mtk_rxwatch &decision,
                       const char **why = nullptr) const {
        auto deny = [&](const char *r) { if (why) *why = r; return false; };
        if (why) *why = nullptr;
        if (!decision.allow_reload || !decision.have_action || decision.last_action_ms != now ||
            !decision.reloads || decision.reloads > decision.cap || !decision.repeated_tx ||
            !decision.mcu_moved || !decision.since_ms || decision.since_ms >= now) return deny("decision");
        if (phase != Restored) return deny("phase");
        if (!mainHomeTrigger(trigger)) return deny("trigger");
        // Keep the early admission rules. A later decision needs a separate
        // burst after both windows, validated below against this same grant.
        const bool lateMain = issuedAt && restoredAt >= issuedAt && now > restoredAt &&
                              now - restoredAt > mainHomeWindowMs;
        if (!lateMain && (!issuedAt || now < issuedAt || now - issuedAt >= mainHomeWindowMs))
            return deny("window-issued");
        if (!received.epoch || received.epoch != owner.grant || received.token != owner.token ||
            !(sixOwner == owner)) return deny("grant-identity");
        if (!lateMain && (!restoredAt || restoredAt < issuedAt || restoredAt > now ||
                          now - restoredAt >= mainHomeWindowMs)) return deny("window-restored");
        if (liveReleaseAvailable(owner, now)) return deny("release-budget");
        if (releaseRc) return deny("release-rc");
        if (!releaseEpoch || releaseEpoch + 1 != owner.grant) return deny("release-epoch");
        if (received.primary != owner.scope.channel || received.width != 2) return deny("geometry");
        if (visit.deferred || visit.phase != MtkRxRescan::Restored) return deny("visit-state");
        if (visit.fromMainWatchdog || !visit.fromBeaconLoss || !visit.homeOnly || !visit.homeTerminal ||
            visit.command || visit.proofWindows < 2 || !visit.returnMs || visit.returnMs >= issuedAt)
            return deny("visit-evidence");
        if (!visit.owner.sameAssociation(owner) || !visit.owner.grant ||
            visit.owner.grant >= owner.grant) return deny("visit-owner");
        if (!flow.sampled) return deny("flow-sampled");
        if (!flow.previousWitness) return deny("flow-witness");
        if (!(flow.owner == owner)) return deny("flow-owner");
        const uint64_t burst = flow.heavyBurstAt ? flow.heavyBurstAt : flow.lastHeavyBurstAt;
        if (!burst || burst <= issuedAt || burst > flow.lastDeliveryAt || flow.lastDeliveryAt <= issuedAt)
            return deny("flow-burst");
        if (flow.lastDeliveryAt > decision.since_ms) return deny("flow-delivery");
        if (beaconMs <= issuedAt || beaconMs > decision.since_ms) return deny("flow-beacon");
        if (beaconMs != flow.previous.beaconMs) return deny("flow-beacon");
        if (flow.previous.ms > now || now - flow.previous.ms > MtkRxRescan::EchoWatch::sampleGapMs)
            return deny("flow-fresh");
        if (lateMain) {
            // Late recovery must identify the final delivery itself as a new
            // heavy burst. A retained latch or subsequent trickle is insufficient.
            if (!flow.heavyBurstAt || burst != flow.lastHeavyBurstAt ||
                burst != flow.lastDeliveryAt || burst != flow.witnessedBurstAt ||
                burst <= restoredAt || burst - restoredAt <= mainHomeWindowMs)
                return deny("late-burst");
            const uint64_t skew = beaconMs > burst ? beaconMs - burst : burst - beaconMs;
            if (flow.beaconCadenceAt != beaconMs || skew > MtkRxRescan::EchoWatch::mcuWitnessAgeMs)
                return deny("late-beacon");
            // The common gates above order burst <= lastDeliveryAt <= since < now.
            if (decision.since_ms - burst > MtkRxRescan::EchoWatch::heavyBurstAgeMs ||
                now - decision.since_ms > MtkRxRescan::EchoWatch::heavyBurstAgeMs)
                return deny("late-since");
            if (flow.previous.ms < burst) return deny("late-fresh");
        }
        return true;
    }

    void resetExpiryFlow() {
        expiryOwner = {};
        expiryCount = expiryNext = 0;
    }
    void markExpiryAttempt(uint64_t grant) { expiryAttemptEpoch = grant; }

    static bool inExpiryRenewalWindow(uint64_t now, uint64_t expiry) {
        return expiry && (now >= expiry || expiry - now <= expiryLeadMs);
    }

    // A verified, busy association may renew shortly before the firmware
    // deadline. The caller supplies link/key/scan ownership validity. An
    // invalid interval clears the traffic evidence.
    bool expiryFlowDue(const MtkRxRescan::Owner &owner, uint64_t now, uint64_t notBefore,
                       uint32_t rx, uint32_t tx, uint64_t peer, uint64_t beaconMs,
                       uint16_t beaconTu, bool eligible) {
        if (!eligible || !owner.grant || !beaconTu || !beaconMs || beaconMs > now ||
            expiryAttemptEpoch == owner.grant) {
            if (!eligible || !beaconTu || !beaconMs || beaconMs > now) resetExpiryFlow();
            return false;
        }
        if (!(expiryOwner == owner)) {
            resetExpiryFlow();
            expiryOwner = owner;
        }
        if (expiryCount) {
            const unsigned lastIndex = (expiryNext + expiryCapacity - 1) % expiryCapacity;
            const auto &last = expirySamples[lastIndex];
            if (now <= last.ms || now - last.ms > 500) {
                resetExpiryFlow();
                expiryOwner = owner;
            }
        }
        expirySamples[expiryNext] = {now, peer, beaconMs, rx, tx};
        expiryNext = (expiryNext + 1) % expiryCapacity;
        if (expiryCount < expiryCapacity) ++expiryCount;

        if (!inExpiryRenewalWindow(now, notBefore)) return false;
        const uint64_t beaconAgeLimit = (uint64_t(beaconTu) * 4096 + 999) / 1000;
        if (now - beaconMs > beaconAgeLimit) return false;

        // Require at least two seconds of progress in both interface packet
        // counters and in protected IP received from the peer. TCP ACKs count
        // toward this check. Only this flow evidence can renew before expiry.
        for (unsigned i = 0; i < expiryCount; ++i) {
            const unsigned index = (expiryNext + expiryCapacity - expiryCount + i) % expiryCapacity;
            const auto &old = expirySamples[index];
            const uint64_t age = now - old.ms;
            if (age > 2500) continue;
            if (age < 2000) break;
            if (uint32_t(tx - old.tx) >= 64 && uint32_t(rx - old.rx) >= 64 && peer >= old.peer + 64 &&
                beaconMs > old.beaconMs) return true;
            return false;
        }
        return false;
    }
    bool idleExpiryDue(const MtkRxRescan::Owner &owner, uint64_t now, uint64_t expiry, uint16_t beaconTu) const {
        if (!expiry || now < expiry || !beaconTu || !owner.grant || !(expiryOwner == owner) ||
            expiryAttemptEpoch == owner.grant || expiryCount < 2) return false;
        const auto &latest = expirySamples[(expiryNext + expiryCapacity - 1) % expiryCapacity];
        const uint64_t beaconAgeLimit = (uint64_t(beaconTu) * 4096 + 999) / 1000;
        if (latest.ms != now || !latest.beaconMs || latest.beaconMs > now ||
            now - latest.beaconMs > beaconAgeLimit) return false;
        for (unsigned i = 0; i < expiryCount; ++i) {
            const auto &old = expirySamples[(expiryNext + expiryCapacity - expiryCount + i) % expiryCapacity];
            const uint64_t age = now - old.ms;
            if (age > 2500) continue;
            if (age < 2000) break;
            return latest.beaconMs > old.beaconMs && uint32_t(latest.rx - old.rx) < 64 &&
                   uint32_t(latest.tx - old.tx) < 64 && latest.peer >= old.peer && latest.peer - old.peer < 64;
        }
        return false;
    }
    void fail(uint64_t main = 0, uint32_t packets = 0) {
        if (waiting()) {
            ++failures;
            phase = Failed;
            mainAtGrant = main;
            packetsAtGrant = packets;
            idleRegrantEpoch = idleConfirmedAt = idleDataRestoredAt = 0;
        }
        // The periodic guard also calls fail() during temporary scan or
        // command blocks. A finished idle renewal is not a failed attempt.
        demand.have_sample = false;
    }
    void select(uint64_t nextEpoch) {
        if (epoch == nextEpoch) return;
        fail();
        idleRegrantEpoch = idleConfirmedAt = idleDataRestoredAt = 0;
        epoch = nextEpoch;
        phase = Idle;
        mtk_rxwatch_init(&demand, 2500, 1, 0, false);
        demand.max_gap_ms = 5000;
    }

    bool stalled(uint64_t now, uint64_t released, uint64_t mcu, uint32_t tx) {
        // Sample sparse application traffic over 2.5 s. More than 5 s between
        // samples, MCU inactivity, TX inactivity, or MAIN progress breaks continuity.
        if (demand.have_sample) {
            const uint64_t elapsed = now - sampleAt;
            if (elapsed < 2500) return false;
            if (elapsed > 5000 || mcu <= demand.last_mcu || tx == demand.last_tx)
                demand.have_sample = false;
        }
        sampleAt = now;
        return mtk_rxwatch_step(&demand, now, released, mcu, tx, true) == MTK_RXW_WOULD;
    }
};
