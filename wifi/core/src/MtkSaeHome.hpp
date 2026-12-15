// SPDX-License-Identifier: ISC
#pragma once
#include "MtkRoc.hpp"
#include "MtkRxWatch.h"
#include "MtkLmacMib.hpp"
#include "MtkScanCache.hpp"

// On RF5 a primary-only JOIN can remain in force after a protected 80 MHz
// association. A passive visit to the primary lets the existing scan return
// path reacquire that same BSS. The response, not our request, says whether
// the firmware granted 80. No new token, wire encoding or synthetic result.
struct MtkSaeHome {
    enum class Decision { Skip, Wait, Visit };
    static bool slotFree(const MtkScanCache &c, const MtkScanScope &scope) {
        const auto &p = c.partial;
        // activeForce is also a historical serial. Ownership ends after
        // finish() hands off all attached callbacks, not on the next sweep.
        return !c.looking && !c.cached && !c.attached && !c.waiting && !c.rxRecovery &&
            c.forced == c.forceAssigned && (!c.activeForce || c.activeForce == c.forceAssigned) &&
            !p.active && !p.queued && !p.returnGrantUntil && !p.returnAt && !p.recoveryProbe &&
            (!p.ticket || !(p.scope == scope) || p.ticket == c.fiveReadTicket ||
             (p.ticket == c.fivePrivateTicket && p.result == 1));
    }
    static Decision plan(const MtkJoinParkGrant &g, const MtkScanCache &c,
                         const MtkScanScope &scope, uint64_t owner, uint8_t token,
                         uint8_t next, const uint8_t *peer, uint64_t now,
                         uint64_t beacon, bool idle, bool retained) {
        const auto &r = g.lastRequest;
        const auto &a = g.lastConfirmed;
        if (!owner || owner != g.epoch || g.rfBand != 2 || !scope.dbdc ||
            scope.channel <= 14 || !g.active(now, token, scope.channel, peer) ||
            !r.matchesFiveHome(owner, token, scope.channel, 0) ||
            !a.matchesFiveHome(owner, token, scope.channel, 0) ||
            !g.grantObservedAt || now < g.grantObservedAt ||
            now - g.grantObservedAt >= 30000 || g.deadline - now < 10000)
            return Decision::Skip;
        if (!idle || !retained || g.tokenDeadline[next] > now ||
            !beacon || beacon <= g.grantObservedAt || beacon > now || now - beacon >= 1000 ||
            c.hot(now) || !slotFree(c,scope))
            return Decision::Wait;
        return Decision::Visit;
    }
    // A TCP sender can back off before there are two consecutive TX
    // samples. Permit only a passive visit when the first silent interval
    // has multiple submissions, independent MCU progress and a fresh FIFO
    // rise. confirmedFreeze still verifies the exact grant and peer.
    static bool earlyVisit(const mtk_rxwatch &w, const MtkLmacMib &m,
                           uint64_t now, uint64_t main, uint64_t mcu, uint32_t tx) {
        const auto &r = m.fifoReading;
        return w.freeze_ms && w.allow_reload && w.have_sample && w.reloads < w.cap &&
               (!w.have_action || (now >= w.last_action_ms && now-w.last_action_ms >= w.cooldown_ms)) &&
               main == w.last_released && mcu > w.last_mcu && uint32_t(tx-w.last_tx) >= 2 &&
               uint32_t(tx-w.last_tx) < 0x80000000u && m.fifoRise && !m.stopped &&
               r.ms && r.ms <= now && now-r.ms <= 1250 && m.hostRing == main;
    }

    // The first MIB interval may include the last healthy frames. Keep
    // the watchdog's qualifying silent interval only until the very next
    // reply. recordFifo rejects discontinuities, owner changes and RX growth.
    struct Pending {
        uint64_t since = 0;
        uint32_t serial = 0;
        void arm(const mtk_rxwatch &before, const mtk_rxwatch &after, const MtkLmacMib &m,
                 uint64_t now) {
            *this = {};
            const auto &r = m.fifoReading;
            const uint32_t submitted = after.last_tx - before.last_tx;
            if (before.freeze_ms && before.allow_reload && before.have_sample && before.reloads < before.cap &&
                (!before.have_action || (now >= before.last_action_ms &&
                 now-before.last_action_ms >= before.cooldown_ms)) &&
                after.watching && after.since_ms == now && after.last_released == before.last_released &&
                after.last_mcu > before.last_mcu && submitted >= 2 && submitted < 0x80000000u &&
                !m.stopped && !m.fifoRise && r.ms && r.ms <= now && now-r.ms <= 1250 &&
                m.hostRing == after.last_released) {
                since = now;
                serial = r.serial;
            }
        }
        bool consume(const mtk_rxwatch &w, const MtkLmacMib &m, uint64_t now, uint64_t main) {
            const auto &r = m.fifoReading;
            const auto saved = since;
            since = 0;
            return saved && now >= saved && now-saved < 1000 && w.have_sample && w.watching &&
                w.since_ms == saved && w.freeze_ms && w.allow_reload && w.reloads < w.cap &&
                (!w.have_action || (now >= w.last_action_ms && now-w.last_action_ms >= w.cooldown_ms)) &&
                !m.stopped && m.fifoRise && r.serial-serial == 1 && r.ms > saved && r.ms <= now &&
                now-r.ms <= 125 && m.hostRing == main && main == w.last_released;
        }
    };

    // Shared guard for an early visit and the ordinary watchdog decision.
    // Require independent receive-side evidence from this exact grant.
    // A beacon cannot be required to be fresh during a confirmed RX freeze.
    static bool confirmedFreeze(const MtkJoinParkGrant &g, const MtkScanCache &c,
                                const MtkScanScope &scope, const MtkLmacMib &m,
                                uint32_t fw, uint32_t attempt, uint32_t priorAttempt,
                                uint8_t token, uint8_t next, uint8_t center, const uint8_t *peer,
                                uint64_t now) {
        const auto &r = m.fifoReading;
        return attempt && attempt != priorAttempt && g.rfBand == 2 && scope.dbdc && scope.channel > 14 &&
            g.epoch && g.active(now,token,scope.channel,peer) && g.deadline-now >= 10000 &&
            g.tokenDeadline[next] <= now && g.lastConfirmed.matchesFiveHome(g.epoch,token,scope.channel,center) &&
            g.lastRequest.matchesFiveHome(g.epoch,token,scope.channel,center) &&
            m.fifoRise && !m.stopped && r.ms && r.ms >= g.grantObservedAt && r.ms <= now && now-r.ms <= 2250 &&
            r.lease == g.epoch && r.key == scope.link && r.domain == scope.domain &&
            r.firmware == fw && r.attempt == attempt && r.token == token &&
            r.channel == scope.channel && !memcmp(peer,r.bssid,6) && slotFree(c,scope);
    }
    // Called on the work loop immediately before scanStart. The cache's
    // normal partial path rechecks channel legality, scope, keys and grant.
    static void prepare(MtkScanCache &c, const MtkScanScope &scope,
                        uint64_t owner, uint64_t now) {
        auto &p = c.partial;
        const uint64_t previous = p.ticket > c.subsetRejectTicket ? p.ticket : c.subsetRejectTicket;
        p = {};
        p.scope = scope;
        p.ticket = now > previous ? now : previous + 1;
        c.fivePrivateTicket = p.ticket;
        p.retainedGrant = owner;
        p.mode = MtkLegacyScanMode::Passive;
        mtk_scan_add(&p.set, 2, scope.channel);
        p.requireCoverage = true;
        p.result = 0;
        p.queued = true;
    }
};
