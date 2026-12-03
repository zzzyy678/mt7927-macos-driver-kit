// SPDX-License-Identifier: ISC
#pragma once
#include "MtkEarlyPark.hpp"
#include "MtkRoc.hpp"

struct MtkLeaseRefresh {
    enum Phase : uint8_t { Idle, Releasing, Released, Requested, Granted, Restored, Failed };
    Phase phase = Idle;
    MtkEarlyPark detector;
    MtkHomeGrantGeometry previous{};
    uint64_t original = 0, next = 0, keyGeneration = 0, domain = 0, deadline = 0;
    uint64_t mainAtGrant = 0, peerAtGrant = 0;
    uint32_t attempt = 0, firmware = 0, deliveredAtGrant = 0, issued = 0, acks = 0, grants = 0, restores = 0;
    uint8_t token = 0;
    int releaseRc = 0, acquireRc = 0, failure = 0;

    // A burst on one lease can authorize observation after precisely one proven
    // ordinary scan handoff of the same association, never after an RF3 scan.
    uint64_t hotLease = 0, hotAt = 0, hotKey = 0, hotOriginal = 0, hotDomain = 0;
    uint32_t hotFw = 0, hotAttempt = 0;
    uint64_t ordinaryYielded = 0, ordinaryReturned = 0, borrowed = 0, seeded = 0;
    uint64_t returnedPeer = 0, quietMs = 0, bulkAgeMs = 0;
    uint32_t demandTx = 0, demandWindows = 0, mcuWindows = 0;
    bool ordinaryTrigger = false, fastBulk = false, fifoTrigger = false;
    uint32_t fifoSerial = 0;
    uint64_t fastAt = 0, fifoDelta = 0, startedMs = 0, wideAtGrant = 0;
    uint8_t hotPeer[6]{}, hotChannel = 0;

    // Only a completed FIFO recovery can earn a second attempt. New traffic
    // must establish sustained service on the working grant actually at risk.
    uint64_t stableLease = 0, stableSince = 0, stableLatest = 0;
    uint32_t stableWindows = 0, actionsOnAssociation = 0, repeatedThisBoot = 0;
    uint32_t actionStableWindows = 0;
    bool hotUplink = false, actionUplink = false;

    void clearStable() {
        stableLease = stableSince = stableLatest = 0;
        stableWindows = 0;
    }
    void observeStable(uint64_t lease, uint64_t ms, bool load) {
        if (lease != stableLease || ms < stableLatest || ms-stableLatest > 3250)
            clearStable();
        if (!load) return;
        if (!stableWindows) { stableLease = lease; stableSince = ms; }
        stableLatest = ms;
        if (stableWindows < 0xffff) ++stableWindows;
    }
    bool repeatAllowed(uint64_t now) const {
        return phase == Restored && fifoTrigger && actionsOnAssociation < 3 && repeatedThisBoot < 3 &&
               now >= startedMs && now-startedMs >= 60000;
    }
    bool waiting() const { return phase == Requested || phase == Granted; }
    void fail(int reason) { failure = reason; phase = Failed; }

    bool confirmed(const MtkJoinParkGrant &g, uint64_t now, uint8_t ch, const uint8_t *peer) const {
        const auto &r = g.lastRequest, &c = g.lastConfirmed;
        return g.epoch == next && g.active(now, token, ch, peer) && g.bss == 0 &&
               r.epoch == next && r.token == token && r.primary == ch && !r.sco && !r.width && r.center == ch &&
               c.epoch == next && c.token == token && c.primary == ch &&
               c.sco == previous.sco && c.width == previous.width && c.center == previous.center;
    }
};
