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
        return true;
    }
    bool needsBeaconFallback(const MtkRxRescan::Owner &owner, uint32_t delivered) const {
        const auto &expected = sixOwner.grant ? sixOwner : beaconLossOwner;
        return phase == Failed && isBeaconLoss(trigger) && owner.grant &&
               owner == expected && delivered == packetsAtGrant;
    }

    bool waiting() const { return phase == WaitGrant || phase == WaitData; }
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
    bool canRepeatAfterHeavyBeaconLoss(const MtkRxRescan::Owner &owner, uint64_t now,
                                       const MtkRxRescan *visit = nullptr) const {
        if (visit && afterVerifiedHome(owner, *visit)) return canRepeat(owner, now, 10000);
        // A scheduled expiry renewal has already returned to a verified home
        // channel. Keep one immediate recovery available on that new grant.
        if (trigger == LeaseExpiry) return canRepeat(owner, now, 0);
        // A proven same-channel regrant can carry fresh high-volume traffic
        // for several seconds before stalling again. Apply a shorter pause
        // here while the rolling release limit still bounds repeated recovery.
        const uint64_t cooldown = trigger == RepeatedBeaconLoss ? beaconRepeatAfterRegrantMs : beaconRepeatMs;
        return canRepeat(owner, now, cooldown);
    }
    // A fully earned MAIN reload can replace an earlier successful beacon
    // visit with one final passive visit. The old receipt is consumed by
    // beginMainHome(), never used as evidence for the current grant.
    bool allowMainHome(const MtkRxRescan::Owner &owner, uint64_t now,
                       const MtkRxRescan &visit, const MtkRxRescan::EchoWatch &flow,
                       uint64_t beaconMs, const mtk_rxwatch &decision) const {
        if (!decision.allow_reload || !decision.have_action || decision.last_action_ms != now ||
            !decision.reloads || decision.reloads > decision.cap || !decision.repeated_tx ||
            !decision.mcu_moved || !decision.since_ms || decision.since_ms >= now) return false;
        if (phase != Restored || trigger != RepeatedBeaconLoss || !earlyRxWindow(owner, now) ||
            !restoredAt || restoredAt < issuedAt || restoredAt > now ||
            now - restoredAt >= beaconRepeatAfterRegrantMs || liveReleaseAvailable(owner, now) ||
            releaseRc || !releaseEpoch || releaseEpoch + 1 != owner.grant ||
            received.primary != owner.scope.channel || received.width != 2) return false;
        if (visit.deferred || visit.phase != MtkRxRescan::Restored || visit.fromMainWatchdog ||
            !visit.fromBeaconLoss || !visit.homeOnly || !visit.homeTerminal || visit.command ||
            visit.proofWindows < 2 || !visit.returnMs || visit.returnMs >= issuedAt ||
            !visit.owner.sameAssociation(owner) || !visit.owner.grant ||
            visit.owner.grant >= owner.grant) return false;
        // The ordinary 2 s burst witness may age out before the second MAIN
        // sample. Require a burst on this grant, followed by actual silence.
        return flow.sampled && flow.previousWitness && flow.owner == owner &&
               flow.heavyBurstAt > issuedAt && flow.heavyBurstAt <= flow.lastDeliveryAt &&
               flow.lastDeliveryAt <= decision.since_ms && beaconMs > issuedAt &&
               beaconMs <= decision.since_ms && beaconMs == flow.previous.beaconMs &&
               flow.previous.ms <= now && now - flow.previous.ms <= 1000;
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
        }
        demand.have_sample = false;
    }
    void select(uint64_t nextEpoch) {
        if (epoch == nextEpoch) return;
        fail();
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
