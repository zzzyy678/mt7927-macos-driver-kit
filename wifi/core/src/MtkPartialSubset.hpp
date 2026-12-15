// SPDX-License-Identifier: ISC
#pragma once
#include <stdint.h>
#include "MtkLegacyScanPlan.hpp"
#include "MtkScanChannelSet.h"

// A Native selection can ask for the short 2.4 GHz passive group (the
// ordinary 1/6/11 class) while the station is associated on 6 GHz. The
// baseline refuses that set because the 2.4 GHz radio is not the home radio,
// so Native falls back to an ordinary full-domain sweep: that fallback is the
// 36-channel amplification this policy removes. Every such request now gets a
// real ticket: either it is queued and run inside the same quiet-link/
// fresh-beacon window the immediate 6 GHz-home partial scans already use, or
// it answers a normal failure. It is never refused in a way that makes Native
// fall back to the full sweep.
//
// The wait is layered by the blocker: hard ownership/safety causes fail at
// once (they must not hold up a renewal, an RX rescan or a switch for 15 s);
// soft traffic/beacon causes keep waiting for the safe window up to waitMs.
// The bound fits inside the Native 25 s poll, with room for the short scan and
// its home return.
struct MtkPartialSubset {
    // 15 s leaves 10 s of the Native poll for the scan and its home return.
    static constexpr uint64_t waitMs = 15000;
    static constexpr unsigned maxChannels = 3;
    static_assert(waitMs >= 12000 && waitMs < 25000, "bounded inside the Native 25 s poll");

    // queued -> waiting/ready, or a normal failure terminal. None means this
    // ticket is not a queued subset.
    enum class Wait : uint8_t { None, Waiting, Ready, Timeout, Cancelled };
    // Hard blockers end the ticket at once (ownership/association/recovery);
    // soft blockers are the traffic and beacon conditions the wait exists for.
    enum class Blocker : uint8_t { None, Soft, Hard };

    // Exactly the ordinary 2.4 GHz primaries: band 1 only, channel 1..14, one
    // to three of them. Channel 15 is not a 2.4 GHz primary and is rejected
    // here (it is not silently dropped from a larger set either: any non-2.4G
    // bit makes the whole request a different class).
    static bool setOnlyTwo(const mtk_scan_channel_set *set, unsigned *count = nullptr) {
        if (!set) return false;
        unsigned n = 0;
        for (unsigned i = 0; i < 32; ++i) {
            if (set->bits[1][i]) return false;
            const uint8_t bits = set->bits[0][i];
            if (!bits) continue;
            if (i >= 2) return false;                  // primary >= 16: not 2.4 GHz
            for (unsigned b = 0; b < 8; ++b) {
                if (!(bits & (1u << b))) continue;
                const unsigned channel = i * 8 + b;
                if (channel < 1 || channel > 14) return false;
                ++n;
            }
        }
        if (count) *count = n;
        return n >= 1 && n <= maxChannels;
    }

    // Reuse the plan's own domain/flag admission rules for the exact set.
    // Keep all other requests on their original path. Passive channel
    // eligibility is still checked against the current domain separately.
    static bool fieldGroup(const mtk_scan_channel_set *set, unsigned *count) {
        return count && setOnlyTwo(set, count) && *count == 3 &&
               mtk_scan_has(set, 1, 1) && mtk_scan_has(set, 1, 6) && mtk_scan_has(set, 1, 11);
    }

    static bool planOnlyTwo(MtkLegacyScanPlan &plan, const mtk_scan_channel_set &set,
                            const uint8_t *channels, const uint32_t *flags, unsigned total,
                            unsigned twoCount, bool dbdc, MtkLegacyScanMode mode) {
        return plan.select(set, channels, flags, total, twoCount, dbdc, mode, false) &&
               plan.onlyTwo() && plan.atMostThreeChannels();
    }

    // One admission predicate: exactly a passive short 2.4 GHz set that the
    // current domain can represent.
    static bool admits(const mtk_scan_channel_set *set, MtkLegacyScanMode mode,
                       const uint8_t *channels, const uint32_t *flags, unsigned total,
                       unsigned twoCount, bool dbdc) {
        if (!set || mode != MtkLegacyScanMode::Passive || !setOnlyTwo(set)) return false;
        MtkLegacyScanPlan plan;
        return planOnlyTwo(plan, *set, channels, flags, total, twoCount, dbdc, mode);
    }

    // Immediately after the SAE port opens, the system's passive RF2
    // follow-up can arrive inside the existing last-key TX guard. Only
    // expand the set of requests allowed to *wait*. No permission to scan
    // is granted until the existing gate sees a fresh home beacon.
    static bool earlyFiveMode(const mtk_scan_channel_set *set, MtkLegacyScanMode mode,
                              bool sae, bool owe) {
        return mode == MtkLegacyScanMode::Active ||
            (mode == MtkLegacyScanMode::Passive && sae && !owe && setOnlyTwo(set));
    }

    // A busy RF3 home must not turn an exact, legal short legacy group
    // into a full-domain sweep. Keep the caller's radio mode: a group with
    // any NO_IR/DFS primary can enter only after Native retries as Restricted.
    static bool hotLegacy(const mtk_scan_channel_set &set, MtkLegacyScanMode mode,
                          const uint8_t *channels, const uint32_t *flags, unsigned total,
                          unsigned twoCount, bool dbdc, unsigned &two) {
        MtkLegacyScanPlan plan;
        if ((mode != MtkLegacyScanMode::Active && mode != MtkLegacyScanMode::Restricted) ||
            !plan.select(set,channels,flags,total,twoCount,dbdc,mode,true) ||
            !plan.atMostThreeChannels()) return false;
        two = plan.two;
        return true;
    }

    // Observable wait reasons, in evaluation order. MtkWlan fills the bundle
    // from the live state; "none" means the safe window is open.
    struct Reasons {
        bool scopeCurrent = true, countryPending = false, reload = false, switching = false,
             associated = true, grantCurrent = true, rxRescanBlocked = false, homeRenew = false,
             radioReady = true, awdl = false, recoveryOwner = false, busyOwner = false,
             hot = false, beaconFresh = true, grantRoom = true;
    };
    static const char *reason(const Reasons &r) {
        if (!r.scopeCurrent || !r.grantCurrent) return "gen";
        if (r.countryPending) return "country";
        if (r.reload) return "reload";
        if (r.switching) return "switch";
        if (!r.associated) return "association";
        if (r.rxRescanBlocked) return "rxRescan";
        if (r.homeRenew) return "homeRenew";
        if (!r.radioReady) return "radio";
        if (r.awdl) return "awdl";
        if (r.recoveryOwner) return "owner";
        if (r.busyOwner) return "no-idle";
        if (r.hot) return "hot";
        if (!r.beaconFresh) return "beacon";
        if (!r.grantRoom) return "grant";
        return "none";
    }
    // Hard: fail now, never hold a renewal/RX rescan/switch/recovery behind the
    // queue. Soft: wait for the traffic/beacon window up to waitMs.
    static Blocker classify(const Reasons &r) {
        if (!r.scopeCurrent || !r.grantCurrent || r.countryPending || r.reload || r.switching ||
            !r.associated || r.rxRescanBlocked || r.homeRenew || !r.radioReady || r.awdl ||
            r.recoveryOwner || !r.grantRoom) return Blocker::Hard;
        if (r.busyOwner || r.hot || !r.beaconFresh) return Blocker::Soft;
        return Blocker::None;
    }

    // Bounded wait decision shared by scanService and the ticket poll, so the
    // Core state machine and the Native-visible terminal cannot drift apart.
    // A ticket only starts from Ready; a hard blocker or a missing start
    // timestamp is an immediate normal failure; otherwise it waits at most
    // waitMs and then ends in the timeout terminal.
    static Wait wait(bool queued, Blocker blocker, bool ready, uint64_t since, uint64_t now) {
        if (!queued) return Wait::None;
        if (!since || now < since) return Wait::Cancelled;
        if (blocker == Blocker::Hard) return Wait::Cancelled;
        if (now - since >= waitMs) return Wait::Timeout;
        return blocker == Blocker::None && ready ? Wait::Ready : Wait::Waiting;
    }

    // A terminal subset keeps the ordinary sweep wanted only when another
    // owner still needs the radio (waiting Native requests, a Core forced
    // scan, a user scan). With no other owner the queue is dropped, so a
    // failed subset can never start the ordinary full-domain sweep.
    static bool sweepStillWanted(bool otherWaiting, bool otherForced, bool userPending) {
        return otherWaiting || otherForced || userPending;
    }
};
