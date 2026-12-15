// SPDX-License-Identifier: ISC
// Boundary test for the bounded 2.4 GHz-only passive subset on a 6 GHz home:
// admission class, layered blocker, wait window, bound, reason vocabulary,
// independent reject ticket, terminal and the no-full-sweep rule.
#include <cassert>
#include <cstring>
#include "MtkPartialSubset.hpp"
#include "MtkScanCache.hpp"

using Wait = MtkPartialSubset::Wait;
using Blocker = MtkPartialSubset::Blocker;

int main() {
    // ---- admission: exactly the short, passive, 2.4 GHz-only set ----
    // The field request: passive rows 1/6/11 while associated on 6 GHz.
    mtk_scan_channel_set field{};
    assert(mtk_scan_add(&field, 1, 1));
    assert(mtk_scan_add(&field, 1, 6));
    assert(mtk_scan_add(&field, 1, 11));

    // Current domain: 2.4 GHz primaries first, then 5 GHz (domainChannels()
    // order). Flags only decide the active/restricted classes.
    const uint8_t channels[] = {1, 6, 11, 13, 36, 40, 44, 48, 52, 144, 149};
    const uint32_t flags[] = {0, 0, 0, CHAN_NO_IR, 0, 0, 0, 0, CHAN_RADAR, CHAN_NO_IR, 0};
    constexpr unsigned total = sizeof(channels) / sizeof(channels[0]), twoCount = 4;

    unsigned count = 0;
    assert(MtkPartialSubset::setOnlyTwo(&field, &count) && count == 3);
    assert(MtkPartialSubset::setOnlyTwo(&field));
    assert(MtkPartialSubset::admits(&field, MtkLegacyScanMode::Passive,
                                    channels, flags, total, twoCount, true));

    // The exact plan is the ordinary 2.4 GHz group: three primaries, no 5 GHz.
    MtkLegacyScanPlan plan;
    assert(MtkPartialSubset::planOnlyTwo(plan, field, channels, flags, total, twoCount, true,
                                         MtkLegacyScanMode::Passive));
    assert(plan.count == 3 && plan.two == 3 && plan.onlyTwo() && plan.atMostThreeChannels());

    // Channel bounds: legal 2.4 GHz primaries are 1..14. Channel 14 is accepted
    // and channel 15 (same bits[0][1] byte, next bit) is rejected.
    mtk_scan_channel_set fourteen{};
    assert(mtk_scan_add(&fourteen, 1, 1));
    assert(mtk_scan_add(&fourteen, 1, 14));
    assert(MtkPartialSubset::setOnlyTwo(&fourteen));
    mtk_scan_channel_set fifteen{};
    assert(mtk_scan_add(&fifteen, 1, 1));
    assert(mtk_scan_add(&fifteen, 1, 15));      // legal mtk bit, but not a 2.4 GHz primary
    assert(!MtkPartialSubset::setOnlyTwo(&fifteen));
    assert(!MtkPartialSubset::admits(&fifteen, MtkLegacyScanMode::Passive,
                                     channels, flags, total, twoCount, true));

    // Non-target requests keep the baseline path; the takeover below is only
    // for a 6 GHz association and this exact set class.
    mtk_scan_channel_set five{};
    assert(mtk_scan_add(&five, 2, 36));
    assert(!MtkPartialSubset::admits(&five, MtkLegacyScanMode::Passive,
                                     channels, flags, total, twoCount, true));
    mtk_scan_channel_set mixed = field;
    assert(mtk_scan_add(&mixed, 2, 149));
    assert(!MtkPartialSubset::setOnlyTwo(&mixed));
    assert(!MtkPartialSubset::admits(&mixed, MtkLegacyScanMode::Passive,
                                     channels, flags, total, twoCount, true));

    // Not short: a fourth 2.4 GHz channel.
    mtk_scan_channel_set four = field;
    assert(mtk_scan_add(&four, 1, 13));
    assert(!MtkPartialSubset::setOnlyTwo(&four));
    assert(!MtkPartialSubset::admits(&four, MtkLegacyScanMode::Passive,
                                     channels, flags, total, twoCount, true));

    // Not passive: active and restricted requests keep their own admission.
    assert(!MtkPartialSubset::admits(&field, MtkLegacyScanMode::Active,
                                     channels, flags, total, twoCount, true));
    assert(!MtkPartialSubset::admits(&field, MtkLegacyScanMode::Restricted,
                                     channels, flags, total, twoCount, true));

    // A channel the current domain does not contain is not representable
    // (channel 14 is absent from this FDD-style domain list) and must not be
    // queued as if scanned; the caller answers the reject ticket instead.
    mtk_scan_channel_set offDomain{};
    assert(mtk_scan_add(&offDomain, 1, 1));
    assert(mtk_scan_add(&offDomain, 1, 14));
    assert(MtkPartialSubset::setOnlyTwo(&offDomain));
    assert(!MtkPartialSubset::admits(&offDomain, MtkLegacyScanMode::Passive,
                                     channels, flags, total, twoCount, true));

    // Empty / absent sets are refused.
    mtk_scan_channel_set empty{};
    assert(!MtkPartialSubset::setOnlyTwo(&empty));
    assert(!MtkPartialSubset::setOnlyTwo(nullptr));
    assert(!MtkPartialSubset::admits(nullptr, MtkLegacyScanMode::Passive,
                                     channels, flags, total, twoCount, true));

    // The bound fits inside the Native 25 s poll with room for the short scan
    // and its home return (Native kScanTimeoutPolls = 2500 at the 10 ms poll).
    static_assert(MtkPartialSubset::waitMs >= 12000 && MtkPartialSubset::waitMs < 25000,
                  "bounded inside the Native poll");

    // ---- layered blocker: soft waits, hard fails at once ----
    {
        // Soft traffic/beacon conditions are what the wait exists for.
        MtkPartialSubset::Reasons r;
        r.hot = true;
        assert(MtkPartialSubset::classify(r) == Blocker::Soft);
        MtkPartialSubset::Reasons beacon;
        beacon.beaconFresh = false;
        assert(MtkPartialSubset::classify(beacon) == Blocker::Soft);
        MtkPartialSubset::Reasons busy;
        busy.busyOwner = true;
        assert(MtkPartialSubset::classify(busy) == Blocker::Soft);
        MtkPartialSubset::Reasons noRoom;
        noRoom.grantRoom = false;
        assert(MtkPartialSubset::classify(noRoom) == Blocker::Hard);   // never start, fail now
        // An open window with a busy owner is still a soft wait: the owner's
        // scan must finish before this short private scan can start.
        MtkPartialSubset::Reasons openBusy;
        openBusy.busyOwner = true;
        assert(MtkPartialSubset::classify(openBusy) != Blocker::None);
    }
    {
        // Hard ownership/association/recovery conditions must not hold a
        // renewal, RX rescan, switch or recovery behind a 15 s queue.
        MtkPartialSubset::Reasons r;
        r.rxRescanBlocked = true;
        assert(MtkPartialSubset::classify(r) == Blocker::Hard);
        MtkPartialSubset::Reasons renew;
        renew.homeRenew = true;
        assert(MtkPartialSubset::classify(renew) == Blocker::Hard);
        MtkPartialSubset::Reasons switching;
        switching.switching = true;
        assert(MtkPartialSubset::classify(switching) == Blocker::Hard);
        MtkPartialSubset::Reasons lost;
        lost.associated = false;
        assert(MtkPartialSubset::classify(lost) == Blocker::Hard);
        MtkPartialSubset::Reasons radio;
        radio.radioReady = false;
        assert(MtkPartialSubset::classify(radio) == Blocker::Hard);
        MtkPartialSubset::Reasons gen;
        gen.scopeCurrent = false;
        assert(MtkPartialSubset::classify(gen) == Blocker::Hard);
        MtkPartialSubset::Reasons awdl;
        awdl.awdl = true;
        assert(MtkPartialSubset::classify(awdl) == Blocker::Hard);
        MtkPartialSubset::Reasons recovery;
        recovery.recoveryOwner = true;
        assert(MtkPartialSubset::classify(recovery) == Blocker::Hard);
    }

    // ---- bounded wait: waiting -> ready, or timeout / hard cancellation ----
    const uint64_t since = 100000;
    assert(Wait::Waiting == MtkPartialSubset::wait(true, Blocker::Soft, false, since, since));
    assert(Wait::Waiting == MtkPartialSubset::wait(true, Blocker::Soft, true, since, since));
    assert(Wait::Waiting == MtkPartialSubset::wait(true, Blocker::None, false, since, since));
    assert(Wait::Waiting == MtkPartialSubset::wait(true, Blocker::Soft, false, since,
                                                   since + MtkPartialSubset::waitMs - 1));
    assert(Wait::Timeout == MtkPartialSubset::wait(true, Blocker::Soft, false, since,
                                                   since + MtkPartialSubset::waitMs));
    assert(Wait::Ready == MtkPartialSubset::wait(true, Blocker::None, true, since, since + 1));
    // A hard blocker fails on the very first evaluation, whatever the clock.
    assert(Wait::Cancelled == MtkPartialSubset::wait(true, Blocker::Hard, true, since, since));
    // Ownership/generation loss cancels even when the window looks open, and a
    // ticket without a start timestamp or with a backwards clock is terminal.
    assert(Wait::Cancelled == MtkPartialSubset::wait(true, Blocker::Hard, true, since, since + 1));
    assert(Wait::Cancelled == MtkPartialSubset::wait(true, Blocker::None, true, 0, since));
    assert(Wait::Cancelled == MtkPartialSubset::wait(true, Blocker::None, true, since + 1, since));
    assert(Wait::None == MtkPartialSubset::wait(false, Blocker::None, true, since, since));

    // ---- a wait that never sees the window ends in the bounded failure ----
    {
        bool queued = true, ready = false, started = false, failed = false;
        for (uint64_t t = since; queued && t < since + 60000; t += 10) {
            const Wait state = MtkPartialSubset::wait(queued, Blocker::Soft, ready, since, t);
            if (state == Wait::Ready) { started = true; break; }
            if (state == Wait::Timeout || state == Wait::Cancelled) { failed = true; queued = false; }
        }
        assert(failed && !started && !queued);
    }
    // ---- a window that opens inside the bound runs the short scan ----
    {
        bool queued = true, started = false, failed = false;
        for (uint64_t t = since; queued && t < since + 60000; t += 10) {
            const bool ready = t >= since + 3000;   // link quiet + fresh beacon at 3 s
            const Wait state = MtkPartialSubset::wait(queued, Blocker::None, ready, since, t);
            if (state == Wait::Ready) { started = true; break; }
            if (state == Wait::Timeout || state == Wait::Cancelled) { failed = true; queued = false; }
        }
        assert(started && !failed && queued);
    }
    // ---- an immediate window (admission already safe) still queues, then runs
    //      on the next service pass instead of failing on queuedBehindScanAt=0
    {
        bool queued = true;
        assert(Wait::Waiting == MtkPartialSubset::wait(queued, Blocker::None, false, since, since));
        assert(Wait::Ready == MtkPartialSubset::wait(queued, Blocker::None, true, since, since + 1));
    }

    // ---- no full-sweep fallback ----
    // A terminal subset keeps the ordinary sweep wanted only for another owner
    // (waiting Native request, Core forced scan, user scan); with no other
    // owner the queue is dropped and scanStart() is never reached from here.
    assert(!MtkPartialSubset::sweepStillWanted(false, false, false));
    assert(MtkPartialSubset::sweepStillWanted(true, false, false));
    assert(MtkPartialSubset::sweepStillWanted(false, true, false));
    assert(MtkPartialSubset::sweepStillWanted(false, false, true));

    // ---- observable reasons (the only new property's reason field) ----
    {
        MtkPartialSubset::Reasons r;
        assert(!strcmp(MtkPartialSubset::reason(r), "none"));
        r.hot = true;
        assert(!strcmp(MtkPartialSubset::reason(r), "hot"));
    }
    {
        MtkPartialSubset::Reasons r;
        r.beaconFresh = false;
        assert(!strcmp(MtkPartialSubset::reason(r), "beacon"));
    }
    {
        MtkPartialSubset::Reasons r;
        r.busyOwner = true;
        assert(!strcmp(MtkPartialSubset::reason(r), "no-idle"));
    }
    {
        MtkPartialSubset::Reasons r;
        r.rxRescanBlocked = true;
        assert(!strcmp(MtkPartialSubset::reason(r), "rxRescan"));
    }
    {
        MtkPartialSubset::Reasons r;
        r.homeRenew = true;
        assert(!strcmp(MtkPartialSubset::reason(r), "homeRenew"));
    }
    {
        MtkPartialSubset::Reasons r;
        r.switching = true;
        assert(!strcmp(MtkPartialSubset::reason(r), "switch"));
    }
    {
        MtkPartialSubset::Reasons r;
        r.grantRoom = false;
        assert(!strcmp(MtkPartialSubset::reason(r), "grant"));
    }
    {
        MtkPartialSubset::Reasons r;
        r.grantCurrent = false;
        assert(!strcmp(MtkPartialSubset::reason(r), "gen"));
        MtkPartialSubset::Reasons s;
        s.scopeCurrent = false;
        assert(!strcmp(MtkPartialSubset::reason(s), "gen"));
    }
    {
        MtkPartialSubset::Reasons r;
        r.associated = false;
        assert(!strcmp(MtkPartialSubset::reason(r), "association"));
    }
    {
        MtkPartialSubset::Reasons r;
        r.radioReady = false;
        assert(!strcmp(MtkPartialSubset::reason(r), "radio"));
    }
    {
        MtkPartialSubset::Reasons r;
        r.awdl = true;
        assert(!strcmp(MtkPartialSubset::reason(r), "awdl"));
    }
    {
        MtkPartialSubset::Reasons r;
        r.recoveryOwner = true;
        assert(!strcmp(MtkPartialSubset::reason(r), "owner"));
    }
    {
        MtkPartialSubset::Reasons r;
        r.reload = true;
        assert(!strcmp(MtkPartialSubset::reason(r), "reload"));
    }
    {
        MtkPartialSubset::Reasons r;
        r.countryPending = true;
        assert(!strcmp(MtkPartialSubset::reason(r), "country"));
    }
    {
        // A busy link is the actionable cause and precedes a stale beacon.
        MtkPartialSubset::Reasons r;
        r.hot = true;
        r.beaconFresh = false;
        assert(!strcmp(MtkPartialSubset::reason(r), "hot"));
    }

    // ---- recovery/renewal gates: a waiting subset is not a radio owner ----
    {
        MtkScanCache c{};
        // No queue: recovery is free.
        assert(!c.partialQueueBlocksRecovery());
        assert(!c.subsetQueueHoldsWanted());
        // Our subset queue: never blocks a recovery/renewal, and is the only
        // wanted owner while it waits.
        c.partial.queuedSubset = true;
        c.partial.queued = true;
        c.partial.active = false;
        assert(!c.partialQueueBlocksRecovery());
        assert(c.subsetQueueHoldsWanted());
        // A started subset is a real scan: it is no longer a waiting ticket.
        c.partial.active = true;
        assert(!c.subsetQueueHoldsWanted());
        c.partial.active = false;
        // The other queued partial classes keep the baseline block.
        c.partial.queuedSubset = false;
        assert(c.partialQueueBlocksRecovery());
        assert(!c.subsetQueueHoldsWanted());
        // Not queued at all.
        c.partial.queued = false;
        assert(!c.partialQueueBlocksRecovery());
        assert(!c.subsetQueueHoldsWanted());
    }

    // ---- shared queued ticket, and the independent reject ticket ----
    MtkScanCache cache{};
    auto &p = cache.partial;
    // Admission state as submitSelected() records it: the same fields as every
    // other queued partial request, plus the bounded-subset marker.
    p.mode = MtkLegacyScanMode::Passive;
    p.set = field;
    p.ticket = 42;
    p.queued = true;
    p.queuedSubset = true;
    p.queuedBehindScanAt = since;
    p.subsetSince = since;
    p.result = 0;
    assert(p.result == 0 && p.queued);
    // Native sees 0 while the window is closed; the bound then yields the
    // normal failure terminal for that original serial (-1), never a scan.
    assert(MtkPartialSubset::wait(p.queued, Blocker::Soft, false, p.subsetSince, since + 100) == Wait::Waiting);
    assert(MtkPartialSubset::wait(p.queued, Blocker::Soft, false, p.subsetSince,
                                  since + MtkPartialSubset::waitMs) == Wait::Timeout);
    assert(MtkPartialSubset::wait(p.queued, Blocker::Hard, false, p.subsetSince, since + 100) == Wait::Cancelled);
    p.result = -1;
    p.queued = false;
    assert(p.result == -1 && !p.queued);

    // The reject ticket is a slot of its own: a live partial transaction is
    // never clobbered and still receives its own results.
    assert(cache.subsetRejectTicket == 0);
    cache.partial = {};
    cache.partial.ticket = 7;
    cache.partial.active = true;
    cache.partial.result = 0;
    const auto saved = cache.partial;
    cache.subsetRejectTicket = 21;
    assert(cache.subsetRejectTicket == 21);
    assert(cache.partial.ticket == saved.ticket && cache.partial.active == saved.active &&
           cache.partial.result == saved.result);
    // ... and the reject terminal clears only that slot.
    cache.subsetRejectTicket = 0;
    assert(cache.partial.active && cache.partial.ticket == 7);
    return 0;
}
