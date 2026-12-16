// SPDX-License-Identifier: ISC
#pragma once
#include "MtkRxWatch.h"
#include "MtkScanCache.hpp"

// One ordinary recovery transaction per RF3 association. Only MAIN can
// authorize a reload or substitute one final home-only visit for it.
struct MtkRxRescan {
    struct Owner {
        MtkScanScope scope{};
        uint64_t grant = 0;
        uint32_t firmware = 0, attempt = 0;
        uint8_t token = 0;
        uint32_t keyInstalls = 0;

        bool sameAssociation(const Owner &other) const {
            return scope == other.scope && firmware == other.firmware &&
                   attempt == other.attempt && keyInstalls == other.keyInstalls;
        }

        bool operator==(const Owner &other) const {
            return sameAssociation(other) && grant == other.grant && token == other.token;
        }
    };

    enum Phase : uint8_t { Idle, Scanning, Proving, Restored, NoReceipt, NoRx, OwnerChanged, Rejected };
    static constexpr uint64_t scanMs = 20000, proofMs = 3000;
    static constexpr uint32_t keyTxGuardTicks = 100;

    struct EchoWatch {
        struct Sample {
            uint64_t ms, peer, wide, mcu;
            uint32_t delivered, requests;
            uint32_t acked = 0;
            uint64_t scanStart = 0;
            uint64_t beaconMs = 0;
            uint16_t beaconTu = 0;
            uint32_t survey = 0;
        };
        enum Trigger { None, Echo, ExpiredBulk, BeaconLoss, HeavyBeaconLoss };
        static constexpr uint64_t freezeMs = 6000, sampleGapMs = 2500, bulkAgeMs = 20000;
        static constexpr uint64_t expiredQuietMs = 2500, expiredBulkAgeMs = 7000;
        static constexpr uint64_t heavyBurstAgeMs = 2000, earlyQuietMs = 300, mcuWitnessAgeMs = 400;
        static constexpr unsigned earlyMissedBeacons = 3;
        Owner owner{};
        Sample previous{}, quietFrom{};
        uint64_t bulkAt = 0, lastRequestAt = 0;
        uint64_t expiredBurstAt = 0, lastDeliveryAt = 0;
        uint64_t beaconCadenceAt = 0, witnessedBurstAt = 0, heavyBurstAt = 0, lastHeavyBurstAt = 0;
        uint64_t lastMcuAt = 0;
        bool sampled = false, quiet = false;
        bool expiredEligible = false, previousEligible = false, previousWitness = false;
        bool usedEarlyThreshold = false;

        // Once a bidirectional bulk and an advancing home-beacon cadence have
        // armed the loss detector, the caller may sample it more frequently.
        // Do not arm this path from an idle link, a different association, or
        // an RF3/renewal transition.
        bool fastPollEligible(const Owner &current, bool monitoring, bool activeHome,
                              bool renewalStable) const {
            return monitoring && activeHome && renewalStable && sampled &&
                   current == owner && witnessedBurstAt != 0;
        }

        // After a proven home-channel return, a second outage can arrive
        // while TCP is still carrying a large burst. Require a fresh burst,
        // at least four missed beacon intervals and two silent 100 ms slots.
        // observe() still requires independent MCU progress and a live grant.
        bool postVisitGap(uint64_t now, bool returned) const {
            const uint64_t tu = previous.beaconTu;
            return returned && tu && tu <= 150 && previous.beaconMs && now >= previous.beaconMs &&
                   heavyBurstAt && now >= heavyBurstAt && now-heavyBurstAt <= 1000 &&
                   lastDeliveryAt && now >= lastDeliveryAt && now-lastDeliveryAt >= 200 &&
                   now-previous.beaconMs >= (4*tu*1024+999)/1000;
        }

        bool liveLossSampleDue(uint64_t now, bool returned = false) const {
            const uint64_t beaconUs = uint64_t(previous.beaconTu) * 1024;
            if (now > previous.ms && postVisitGap(now,returned)) return true;
            return now > previous.ms && heavyBurstAt && now - heavyBurstAt <= heavyBurstAgeMs &&
                   beaconUs && previous.beaconTu <= 150 && previous.beaconMs &&
                   now - lastDeliveryAt >= earlyQuietMs &&
                   (now - previous.beaconMs) * 1000 >= earlyMissedBeacons * beaconUs;
        }

        bool mcuProgressDuringGap(uint64_t now) const {
            return lastMcuAt > lastDeliveryAt && now - lastMcuAt <= mcuWitnessAgeMs;
        }

        Trigger observe(const Owner &current, const Sample &sample, bool mayStart, bool expiredHome = false,
                        bool witnessHome = false, bool earlierLiveLoss = false, bool returned = false) {
            // Renewal cooldown gates recovery, while the verified home radio
            // can still establish a fresh beacon and peer-data history.
            const bool mayWitness = mayStart || witnessHome;
            if (!sampled || !(current == owner) || sample.ms <= previous.ms ||
                sample.ms - previous.ms > sampleGapMs) {
                *this = {};
                owner = current;
                previous = sample;
                sampled = true;
                expiredEligible = expiredHome && mayStart;
                previousEligible = mayStart;
                previousWitness = mayWitness;
                return None;
            }
            const Sample old = previous;
            previous = sample;
            const bool bulk = sample.wide >= old.wide && sample.wide - old.wide >= 64 &&
                              uint32_t(sample.delivered - old.delivered) >= 64;
            if (bulk) bulkAt = sample.ms;
            const bool received = sample.peer != old.peer || sample.delivered != old.delivered;
            if (received) {
                lastDeliveryAt = sample.ms;
                // Retain the latch only for the short tail of the just-confirmed
                // heavy burst (field: 1234259 -> 1234474; 781d: 1616557 -> 1616776).
                // A receipt after the heavy window, or after the heavy witness was
                // cleared, is a new activity episode and invalidates the latch.
                if (heavyBurstAt == 0 || sample.ms > lastHeavyBurstAt + heavyBurstAgeMs) {
                    lastHeavyBurstAt = 0;
                    heavyBurstAt = 0;
                }
            }
            if (sample.mcu > old.mcu) lastMcuAt = sample.ms;
            const bool bidirectional = bulk && sample.peer >= old.peer && sample.peer - old.peer >= 64 &&
                                       sample.acked - old.acked >= 4u && sample.mcu > old.mcu;
            const bool sameRadio = sample.scanStart == old.scanStart && sample.survey == old.survey;
            const uint64_t beaconUs = uint64_t(sample.beaconTu) * 1024;
            if (!mayWitness || !previousWitness || !sameRadio || !beaconUs || sample.beaconTu != old.beaconTu ||
                !old.beaconMs || sample.beaconMs < old.beaconMs || sample.beaconMs > sample.ms) {
                beaconCadenceAt = witnessedBurstAt = heavyBurstAt = lastHeavyBurstAt = 0;
            } else {
                // Require actual advancing home beacons before arming. A long
                // gap in a cache entry alone cannot diagnose loss of the radio.
                if (sample.beaconMs > old.beaconMs) {
                    if (old.ms >= old.beaconMs && (old.ms - old.beaconMs) * 1000 <= 4 * beaconUs)
                        beaconCadenceAt = sample.beaconMs;
                    // One trailing beacon can arrive just after the last data in a burst.
                    // Beacons which keep arriving on an idle link disarm the detector.
                    if (!received && sample.beaconMs > lastDeliveryAt &&
                        (sample.beaconMs - lastDeliveryAt) * 1000 > 2 * beaconUs)
                        witnessedBurstAt = heavyBurstAt = lastHeavyBurstAt = 0;
                }
                if (bidirectional && beaconCadenceAt && sample.ms - beaconCadenceAt <= sampleGapMs) {
                    witnessedBurstAt = sample.ms;
                    if (sample.ms - old.ms <= 500 && sample.peer - old.peer >= 512 &&
                        uint32_t(sample.delivered - old.delivered) >= 512) {
                        heavyBurstAt = sample.ms;
                        // Latch the last confirmed heavy burst for one late MAIN freeze.
                        lastHeavyBurstAt = sample.ms;
                    }
                }
            }
            previousEligible = mayStart;
            previousWitness = mayWitness;
            if (witnessedBurstAt && sample.ms - witnessedBurstAt > expiredBulkAgeMs)
                witnessedBurstAt = heavyBurstAt = 0;
            // On a confirmed high-volume link, act sooner when both protected
            // peer data and the established home-beacon cadence disappear.
            const bool busyLoss = !expiredHome && sample.beaconTu <= 150 && heavyBurstAt &&
                                  sample.ms - heavyBurstAt <= heavyBurstAgeMs;
            // The MCU must advance during the peer-data gap. It can go a
            // short interval without another completion after doing so.
            const bool earlyLoss = busyLoss && earlierLiveLoss && mcuProgressDuringGap(sample.ms);
            const bool secondLoss = earlyLoss && postVisitGap(sample.ms, returned);
            const uint64_t quietMs = secondLoss ? 200 : earlyLoss ? earlyQuietMs : busyLoss ? 450 : 1000;
            const unsigned missedBeacons = earlyLoss ? earlyMissedBeacons : busyLoss ? 4 : 12;
            if (mayStart && witnessedBurstAt && !received && sample.beaconMs == old.beaconMs &&
                sample.ms - lastDeliveryAt >= quietMs &&
                (sample.ms - sample.beaconMs) * 1000 >= missedBeacons * beaconUs) {
                usedEarlyThreshold = earlyLoss;
                // Keep lastHeavyBurstAt: the caller may find no safe action this
                // tick (ordinary BeaconLoss with no scan attempt); the earned
                // latch must survive for a later bounded recovery / MAIN reload.
                witnessedBurstAt = heavyBurstAt = expiredBurstAt = 0;
                return busyLoss ? HeavyBeaconLoss : BeaconLoss;
            }

            // A TCP receiver may send nothing once its downlink stops. After
            // a proven bidirectional burst on an expired grant, use the first
            // sustained pause to renew it. Even a completed transfer can cause
            // one renewal of that expired grant. Never release a live lease here.
            const bool eligible = mayStart && expiredHome;
            if (!eligible || !expiredEligible || !sameRadio) {
                expiredBurstAt = 0;
            } else if (bidirectional) {
                expiredBurstAt = sample.ms;
            }
            expiredEligible = eligible;
            if (expiredBurstAt && sample.ms - expiredBurstAt > expiredBulkAgeMs) expiredBurstAt = 0;
            if (expiredBurstAt && !received && sample.ms - lastDeliveryAt >= expiredQuietMs) {
                expiredBurstAt = 0;
                return ExpiredBulk;
            }

            if (!mayStart || !bulkAt || sample.ms - bulkAt > bulkAgeMs || received) {
                quiet = false;
                return None;
            }
            if (!quiet) {
                quietFrom = sample;
                lastRequestAt = sample.ms;
                quiet = true;
            }
            if (sample.requests != old.requests) lastRequestAt = sample.ms;
            if (sample.ms - lastRequestAt > sampleGapMs) {
                quiet = false;
                return None;
            }
            if (sample.ms - quietFrom.ms >= freezeMs && sample.mcu > quietFrom.mcu &&
                uint32_t(sample.requests - quietFrom.requests) >= 3) return Echo;
            return None;
        }
    };

    Owner owner{};
    mtk_rxwatch reloadDecision{};
    uint64_t started = 0, deadline = 0, peerBefore = 0, lastPeer = 0;
    uint64_t returnMs = 0, peerAtReturn = 0;
    uint32_t rxAtReturn = 0;

    // Observe the short-lived burst between one-second watchdog ticks.
    // This clock can only request a fallback. It never credits recovery.
    struct ReturnBurst {
        uint64_t sampled = 0, changed = 0, peer = 0;
        uint32_t rx = 0;
        unsigned advances = 0;
    } burst{};
    uint32_t rxBefore = 0, lastRx = 0, attempts = 0;
    uint8_t seq = 0, proofWindows = 0;
    Phase phase = Idle;
    int command = 0;
    bool deferred = false, fromMainWatchdog = false, fromBeaconLoss = false;
    bool homeOnly = false, homeTerminal = false, cancelTried = false;

    bool pending() const { return phase == Scanning || phase == Proving; }
    static bool ipv4EchoRequest(const uint8_t *ip, uint32_t size) {
        if (size < 28 || (ip[0] >> 4) != 4 || ip[9] != 1 || (ip[6] & 0x3f) || ip[7] ||
            !ip[16] || ip[16] == 127 || ip[16] >= 224) return false;
        const uint32_t header = (ip[0] & 15u) * 4;
        const uint32_t total = (uint32_t(ip[2]) << 8) | ip[3];
        return header >= 20 && total >= header + 8 && total <= size &&
               ip[header] == 8 && ip[header + 1] == 0;
    }
    static bool recentKeyTx(int32_t slot, uint32_t queuedAt, uint32_t now) {
        // SAE uses its own M4 receipt. The legacy slot index can stay set
        // after authorization, so it only tells us when EAPOL was queued.
        return slot >= 0 && now - queuedAt < keyTxGuardTicks;
    }
    bool available(const Owner &candidate) const {
        return !deferred && (!attempts || owner.firmware != candidate.firmware || owner.attempt != candidate.attempt);
    }

    bool restoredOn(const Owner &candidate) const {
        return !deferred && phase == Restored && owner == candidate;
    }

    bool recentHome(const Owner &current, uint64_t now) const {
        return restoredOn(current) && !fromMainWatchdog && fromBeaconLoss && homeOnly &&
               homeTerminal && proofWindows >= 2 && returnMs && now >= returnMs &&
               now-returnMs <= 10000;
    }

    void begin(const Owner &candidate, const mtk_rxwatch *decision, uint64_t now,
               uint32_t rx, uint64_t peer, bool missedBeacons = false, bool tryHome = false) {
        owner = candidate;
        fromMainWatchdog = decision != nullptr;
        fromBeaconLoss = missedBeacons;
        homeOnly = tryHome && missedBeacons && !decision;
        homeTerminal = cancelTried = false;
        reloadDecision = decision ? *decision : mtk_rxwatch{};
        phase = Scanning;
        started = now;
        deadline = now + scanMs;
        lastRx = rxBefore = rx;
        lastPeer = peerBefore = peer;
        returnMs = 0;
        seq = proofWindows = 0;
        command = 0;
        deferred = true;
        ++attempts;
    }

    // Preserve the pending reload and require a new token, matching
    // receipt, two data advances and a fresh beacon before claiming success.
    void beginMainHome(const Owner &candidate, const mtk_rxwatch &decision, uint64_t now,
                       uint32_t rx, uint64_t peer) {
        begin(candidate, &decision, now, rx, peer, true);
        homeOnly = true;
        deadline = now + MtkScanCache::Partial::timeoutMs;
    }

    void complete(uint8_t completedSeq, uint64_t now, bool matched, uint32_t rx, uint64_t peer,
                  bool terminal = false) {
        if (phase != Scanning || seq != completedSeq) return;
        if (homeOnly) homeTerminal = matched || terminal;
        if (!matched) { phase = NoReceipt; return; }
        // A sweep can deliver data on a dwell and lose it at SCAN_DONE.
        // Start both delivery windows at the matching scan completion.
        returnMs = now;
        burst = {};
        lastRx = rxAtReturn = rx;
        lastPeer = peerAtReturn = peer;
        proofWindows = 0;
        deadline = now + proofMs;
        phase = Proving;
    }

    bool watchReturn(uint64_t now, uint32_t rx, uint64_t peer, uint64_t beaconMs, uint32_t intervalMs) {
        if (!deferred || !homeOnly || !homeTerminal || phase != Proving || !fromBeaconLoss ||
            fromMainWatchdog || !returnMs || now <= returnMs || now >= deadline) return false;
        auto &b = burst;
        if (!b.sampled || now <= b.sampled || now - b.sampled > 350 || peer < b.peer) {
            b = {now, now, peer, rx, 0};
            return false;
        }
        b.sampled = now;
        if (rx != b.rx || peer != b.peer) {
            if (rx != b.rx && peer > b.peer && b.advances < 2) ++b.advances;
            b.rx = rx;
            b.peer = peer;
            b.changed = now;
        }
        return burstRelapsed(now, rx, peer, beaconMs, intervalMs);
    }

    bool burstRelapsed(uint64_t now, uint32_t rx, uint64_t peer,
                       uint64_t beaconMs, uint32_t intervalMs) const {
        return deferred && homeOnly && homeTerminal && fromBeaconLoss && !fromMainWatchdog &&
               phase == Proving && returnMs && now > returnMs && now < deadline &&
               burst.sampled == now && burst.advances >= 2 && now >= burst.changed &&
               now - burst.changed >= 400 && rx == burst.rx && peer == burst.peer &&
               uint32_t(rx - rxAtReturn) >= 512 && peer >= peerAtReturn && peer - peerAtReturn >= 512 &&
               intervalMs && intervalMs <= 154 && beaconMs > returnMs && beaconMs < now &&
               now - beaconMs >= uint64_t(intervalMs) * 5;
    }

    // A verified home visit can deliver a burst and then go silent again.
    // Evaluate before observe() updates the previous one-second sample.
    // Only expedite the existing fallback after two post-return advances,
    // a full quiet sample and a second loss of the returned beacon cadence.
    bool homeRelapsed(uint64_t now, uint32_t rx, uint64_t peer,
                      uint64_t beaconMs, uint32_t intervalMs) const {
        return deferred && fromBeaconLoss && !fromMainWatchdog && homeOnly && homeTerminal &&
               phase == Proving && proofWindows >= 2 && returnMs && now > returnMs &&
               now - returnMs >= 1500 && now < deadline &&
               rx == lastRx && peer == lastPeer && uint32_t(rx - rxAtReturn) >= 512 &&
               peer >= peerAtReturn && peer - peerAtReturn >= 512 &&
               intervalMs && intervalMs <= 154 && beaconMs > returnMs && beaconMs < now &&
               now - beaconMs >= uint64_t(intervalMs) * 6 && now - beaconMs >= 750;
    }

    bool retryFull(const Owner &current, uint64_t now, uint32_t rx, uint64_t peer,
                   uint64_t beaconMs, uint32_t beaconIntervalMs) {
        if (fromMainWatchdog || !deferred || !homeOnly || !homeTerminal || !(owner == current) ||
            (phase != NoRx && phase != NoReceipt &&
             !homeRelapsed(now, rx, peer, beaconMs, beaconIntervalMs) &&
             !burstRelapsed(now, rx, peer, beaconMs, beaconIntervalMs))) return false;
        const uint64_t proofStart = returnMs ? returnMs : started;
        const bool gotData = returnMs ? rx != rxAtReturn && peer > peerAtReturn : delivered(rx, peer);
        if (gotData && beaconMs > proofStart && beaconMs <= now &&
            now - beaconMs <= uint64_t(beaconIntervalMs) * 4) return false;
        homeOnly = false;
        phase = Scanning;
        started = now;
        deadline = now + scanMs;
        returnMs = 0;
        lastRx = rx;
        lastPeer = peer;
        seq = proofWindows = 0;
        return true;
    }

    bool returnedTo(const Owner &current) {
        if (!deferred || !homeOnly || phase != Scanning || !owner.sameAssociation(current) ||
            current.grant != owner.grant + 1 || current.token == owner.token) return false;
        owner = current;
        return true;
    }

    void observe(uint64_t now, bool sameOwner, uint32_t rx, uint64_t peer, uint64_t beaconMs = 0,
                 uint32_t beaconIntervalMs = 0) {
        if (!sameOwner) { phase = OwnerChanged; return; }
        if (!pending()) return;
        if (phase == Proving) {
            progress(rx, peer);
            const bool returnedBeacon = beaconMs > returnMs && beaconMs <= now &&
                (!homeOnly || (beaconIntervalMs && now - beaconMs <= uint64_t(beaconIntervalMs) * 4));
            if (proofWindows >= 2 && (!fromBeaconLoss || returnedBeacon)) {
                phase = Restored;
                return;
            }
        }
        if (now >= deadline) phase = phase == Scanning ? NoReceipt : NoRx;
    }

    bool delivered(uint32_t rx, uint64_t peer) const { return rx != rxBefore && peer > peerBefore; }

    bool lostOnReturn(const Owner &current, uint32_t rx, uint64_t peer, uint64_t beaconMs) const {
        return !deferred && !fromMainWatchdog && phase == NoRx && fromBeaconLoss && owner == current && returnMs &&
               delivered(rxAtReturn, peerAtReturn) && rx == rxAtReturn && peer == peerAtReturn &&
               beaconMs < returnMs;
    }

    // Even a short burst of real delivery disproves the old frozen-ring
    // decision. A later stall must earn a fresh watchdog decision.
    bool shouldReload(bool sameOwner, bool scanRunning, uint32_t rx, uint64_t peer) const {
        return fromMainWatchdog && (phase == NoReceipt || phase == NoRx) &&
               sameOwner && !scanRunning && !delivered(rx, peer);
    }

private:
    void progress(uint32_t rx, uint64_t peer) {
        if (rx == lastRx || peer <= lastPeer) return;
        lastRx = rx;
        lastPeer = peer;
        if (proofWindows < 2) ++proofWindows;
    }
};
