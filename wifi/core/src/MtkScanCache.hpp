// SPDX-License-Identifier: ISC
#pragma once
#include <stdint.h>
#include "MtkPartialScan.h"
#include "MtkLegacyScanPlan.hpp"
#include "MtkNamedScanPlan.hpp"
#include "MtkPartialSubset.hpp"

struct MtkScanScope {
    uint64_t link;
    uint32_t domain;
    uint8_t channel, band;
    bool dbdc;

    bool operator==(const MtkScanScope &other) const {
        return link == other.link && domain == other.domain && channel == other.channel &&
               band == other.band && dbdc == other.dbdc;
    }
};

struct MtkSixPassiveCoverage {
    static constexpr uint64_t freshMs = 30000;
    struct Visit {
        uint64_t atMs;
        uint32_t generation;
    };
    MtkScanScope scope{};
    Visit visits[59]{};

    void remember(const MtkScanScope &current, uint64_t mask, uint64_t atMs, uint32_t generation) {
        if (!(scope == current)) {
            *this = {};
            scope = current;
        }
        for (unsigned i = 0; i < 59; ++i)
            if (mask & (uint64_t(1) << i)) visits[i] = {atMs, generation};
    }

    uint64_t freshChannels(const MtkScanScope &current, uint64_t mask, uint64_t now) const {
        if (!(scope == current) || (mask >> 59)) return 0;
        uint64_t covered = 0;
        for (unsigned i = 0; mask; ++i, mask >>= 1)
            if ((mask & 1u) && fresh(visits[i], now)) covered |= uint64_t(1) << i;
        return covered;
    }

    bool witnessed(unsigned primary, uint32_t generation, uint64_t now) const {
        if (!primary || primary > 233 || (primary & 3u) != 1u) return false;
        const auto &visit = visits[primary / 4];
        // The generation wraps. A later real BSS refresh still satisfies the
        // channel's minimum generation.
        return fresh(visit, now) && generation - visit.generation < (uint32_t(1) << 31);
    }

private:
    static bool fresh(const Visit &visit, uint64_t now) {
        return visit.atMs && now >= visit.atMs && now - visit.atMs < freshMs;
    }
};

struct MtkScanCache {
    static constexpr uint64_t freshMs = 30000, sixPowerFreshMs = 120000, busyMs = 2500;
    static constexpr uint8_t scanDoneState = 7;
    uint32_t domain = 0, previousPackets = 0;
    uint64_t sampledAt = 0, busyAt = 0, completeAt = 0;
    uint32_t loadDeferrals = 0;
    uint64_t loadDeferredAt = 0;
    bool loadDeferred = false;
    MtkScanScope running{}, complete{};
    mtk_scan_channel_set submitted{};
    uint8_t seq = 0, channels = 0, visited = 0;
    uint8_t lastChannels = 0, lastVisited = 0, lastState = 0xff;
    bool looking = false, verified = false, lastVerified = false, sawBasic = false, rxRecovery = false;
    unsigned waiting = 0, attached = 0, cached = 0;
    uint64_t cacheDue = 0;
    uint32_t reused = 0, joined = 0, forced = 0, native = 0, completions = 0;
    MtkSixPassiveCoverage sixPassive{};

    // Sample a directly addressed, protected peer IP frame on the 2.4 GHz home
    // channel at most once per traffic sampling interval, after a complete sweep.
    bool sampleTwoHome = true, homeReceiptOpen = false;
    uint64_t twoHomeAt = 0;

    struct Partial {
        static constexpr uint64_t cancelMs = 1200, timeoutMs = 2500, settleMs = 80;
        mtk_scan_channel_set set{};
        MtkScanScope scope{};
        uint64_t ticket = 0;
        uint64_t retainedGrant = 0, returnAt = 0;
        uint64_t sixGroup = 0, sixSegment = 0, namedSixVisited = 0;
        uint64_t queuedBehindScanAt = 0;
        uint64_t returnGrantUntil = 0;
        MtkNamedScanPlan named{};
        uint64_t namedUntil = 0;
        uint32_t generation = 0;
        bool queued = false, active = false, requireCoverage = false;
        bool yieldedHome = false, scanCovered = false, cancelTried = false, recoveryProbe = false;
        bool sixCacheHit = false, waitingForFiveKeyTx = false, idlePassive = false;
        // True only when this named queue was admitted as the sole scan
        // owner (no prior scanWanted/user/waiting/attached/cached/forced/loadDeferred).
        bool namedOwnsWanted = false;
        // A 2.4 GHz-only passive subset queued while the 6 GHz home is busy.
        // Reuses queued/queuedBehindScanAt/ticket/scope; the bound and its
        // terminal are MtkPartialSubset::wait(). subsetPublishedAt throttles
        // the waiting observable to one update per second.
        bool queuedSubset = false;
        uint64_t subsetSince = 0, subsetPublishedAt = 0;
        MtkLegacyScanMode mode = MtkLegacyScanMode::Active;
        bool passive() const { return mode != MtkLegacyScanMode::Active; }
        int result = -1;
        int queuedHomeResult(bool current, bool ready, uint64_t now) const {
            const uint64_t limit = waitingForFiveKeyTx ? 1200 : 20000;
            if (!current || !queuedBehindScanAt || now < queuedBehindScanAt ||
                now - queuedBehindScanAt >= limit) return -1;
            return ready ? 1 : 0;
        }
        bool completed(bool verified, unsigned visited, unsigned planned) const {
            return verified && (!requireCoverage || (planned && visited == planned));
        }
        int homeResult(bool current, uint64_t now, uint64_t beacon) const {
            if (!current || !returnAt || now < returnAt || now - returnAt >= 1000) return -1;
            if (beacon <= returnAt || beacon > now) return 0;
            return yieldedHome && !scanCovered ? -1 : 1;
        }
    } partial;

    // A 2.4 GHz-only passive subset that cannot use the shared partial slot
    // (another partial transaction is live) or whose safe prerequisites are
    // hard-blocked still receives a real ticket: Native only skips its
    // full-domain fallback when submit() returns a ticket. This independent
    // slot stores just that ticket and answers -1 on the first poll, so a live
    // partial transaction is never clobbered. Zero means no pending reject.
    uint64_t subsetRejectTicket = 0;
    // Floor for ticket allocation after a queued named ticket was cancelled for
    // recovery; the old id must answer -1 and never collide with a new ticket.
    uint64_t cancelledNamedTicket = 0;
    // Successful RF5 poll and copying its results occur on a single Core
    // gate turn. Only a later turn can reuse the completed slot.
    uint64_t fiveReadTicket = 0;
    // Internal home visits have no Native poller. Only a completed success
    // releases this ticket to a later watchdog action on the same link.
    uint64_t fivePrivateTicket = 0;

    uint64_t missingNamedSixChannels(uint64_t now, bool reuseAllowed) const {
        const uint64_t cached = reuseAllowed ? sixPassive.freshChannels(partial.scope, partial.sixGroup, now) : 0;
        return partial.sixGroup & ~(partial.namedSixVisited | cached);
    }

    uint32_t forceAssigned = 0, activeForce = 0;
    uint64_t physicalDoneMs = 0;
    // A forced full sweep may receive home data while the firmware results settle.
    // Keep the first qualified RX private until finish() validates the sweep.
    struct {
        uint8_t peer[6]{};
        uint64_t rx = 0;
        uint16_t protocol = 0;
        uint8_t channel = 0;
    } earlyHome;

    bool awaitingEarlyHome() const {
        return activeForce && !partial.active && looking && sawBasic && verified && physicalDoneMs && !earlyHome.rx;
    }

    void sample(uint64_t now, uint32_t packets) {
        if (sampledAt && now - sampledAt < 1000) return;
        if (sampledAt && now - sampledAt <= busyMs && packets - previousPackets >= 64)
            busyAt = now;
        sampleTwoHome = true;
        previousPackets = packets;
        sampledAt = now;
    }
    // First-second busy detector for an already-associated 6G EHT160 2SS
    // link. The original 1 s sample() and busyMs=2500 stay untouched; this
    // lightweight sampler runs on the existing 32-tick service cadence and at
    // request admission. It only advances the same busyAt/hot() signal so the
    // normal namedWait/partial queue defers a real off-channel scan. It does not
    // reject, drop, stop or expand any scan, domain or recovery path.
    static constexpr uint64_t fastMaxGapMs = 1000;
    // Require a full burst even if admission occurs one tick after sampling.
    static constexpr uint32_t fastMinPackets = 64, fastMinPerSec = 2000;
    uint64_t fastAt = 0, fastOwner = 0;
    uint32_t fastPackets = 0;
    void resetFastSample() { fastAt = 0; fastPackets = 0; fastOwner = 0; }
    void sampleFast(uint64_t now, uint32_t packets, uint64_t owner, bool active) {
        if (!active) { resetFastSample(); return; }
        if (!fastAt || owner != fastOwner || packets < fastPackets || now < fastAt) {
            fastAt = now; fastPackets = packets; fastOwner = owner; return;
        }
        if (now == fastAt) return;
        const uint64_t dt = now - fastAt;
        const uint32_t delta = packets - fastPackets;
        if (dt > fastMaxGapMs) { fastAt = now; fastPackets = packets; return; }
        fastAt = now; fastPackets = packets;
        if (delta >= fastMinPackets && uint64_t(delta) * 1000u >= uint64_t(fastMinPerSec) * dt)
            busyAt = now;
    }
    bool hot(uint64_t now) const { return busyAt && now - busyAt < busyMs; }
    // A full off-channel sweep interrupts a live data path even when the firmware
    // reports that the home channel is retained. Keep the request queued while
    // an associated link is carrying real traffic; the normal scan scheduler
    // resumes it once the link has been quiet for busyMs.
    bool deferConnectedSweep(uint64_t now, bool associated) const { return associated && hot(now); }
    // Let recovery run while the ordinary scan is deferred by real traffic.
    bool ordinaryQueueParked(uint64_t now) const {
        return loadDeferred && hot(now) && !looking && !attached && !cached &&
               !partial.queued && !partial.active && forced == forceAssigned;
    }
    // Recovery/RX-rescan and home-renew gates treat a queued partial ticket as
    // the radio owner. A not-yet-started 2.4 GHz subset is different: it only
    // waits for a quiet window and must never delay a recovery or renewal, so
    // those gates ignore it (and the recovery path ends it with its normal
    // failure before reusing the partial slot or changing the grant epoch).
    bool partialQueueBlocksRecovery() const { return partial.queued && !partial.queuedSubset; }
    bool subsetQueueHoldsWanted() const {
        return partial.queuedSubset && partial.queued && !partial.active;
    }
    bool fresh(uint64_t now, const MtkScanScope &scope) const {
        return completeAt && now - completeAt < freshMs && complete == scope;
    }
    bool justCovered(uint64_t now, const MtkScanScope &scope) const {
        return lastVerified && lastChannels && lastVisited == lastChannels &&
               fresh(now, scope) && now - completeAt < 6000;
    }
    bool recentlyFinished(uint64_t now, const MtkScanScope &scope) const {
        return !looking && lastVerified && physicalDoneMs && complete == scope &&
               now >= physicalDoneMs && now - physicalDoneMs < 4000;
    }
    bool sixHomeInterval(uint64_t now, const MtkScanScope &scope) const {
        return waiting && forced == forceAssigned && !partial.queued && !partial.active &&
               !looking && sawBasic && physicalDoneMs && complete == scope &&
               now >= physicalDoneMs && now - physicalDoneMs < 4000;
    }
    void start(const MtkScanScope &scope, uint8_t scanSeq, uint8_t count) {
        earlyHome = {};
        homeReceiptOpen = false;
        submitted = {};
        running = scope;
        seq = scanSeq;
        channels = count;
        visited = 0;
        verified = sawBasic = false;
        looking = true;
        completeAt = twoHomeAt = 0;
        sampleTwoHome = true;
        attached = waiting;
        waiting = 0;
    }
    void failedStart() {
        looking = false;
        waiting += attached;
        attached = 0;
    }
    // Unified scan-done header and BASIC TLV from MT6639 nic_uni_cmd_event.h.
    // ucCompleteChanCount is a firmware diagnostic, not a proof that the
    // requested channel list was only partially serviced. Vendor and Linux
    // stacks complete the scan from a sequence-matched BASIC event whose
    // ucCurrentState is FW_SCAN_STATE_SCAN_DONE.
    void observe(const uint8_t *p, uint32_t len, uint32_t cap) {
        if (!looking || !p || len < 60 || len > cap || p[36] != 0x0e ||
            !(p[38] & 4) || (p[44] & 0x7f) != seq) return;
        const uint32_t end = 32u + uint32_t(p[32]) + (uint32_t(p[33]) << 8);
        if (end > len || end < 60) return;
        bool basic = false;
        uint8_t count = 0, state = 0xff;
        for (uint32_t off = 48; off < end;) {
            if (end - off < 4) return;
            const unsigned tag = unsigned(p[off]) + (unsigned(p[off + 1]) << 8);
            const unsigned size = unsigned(p[off + 2]) + (unsigned(p[off + 3]) << 8);
            if (size < 4 || (size & 3) || size > end - off) return;
            if (!tag) {
                if (size != 12 || basic) return;
                basic = true;
                count = p[off + 4];
                state = p[off + 5];
            }
            off += size;
        }
        if (basic && state == scanDoneState) {
            sawBasic = true;
            visited = count;
            verified = true;
        }
    }
    void finish(uint64_t now, const MtkScanScope &scope, bool success) {
        lastVisited = visited;
        lastChannels = channels;
        lastState = sawBasic ? scanDoneState : 0xff;
        lastVerified = success && looking && verified && running == scope;
        completeAt = lastVerified ? now : 0;
        complete = running;
        looking = false;
    }
};
