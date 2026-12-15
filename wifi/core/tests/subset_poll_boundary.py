"""Boundary replay of the Native poll for a queued 2.4 GHz-on-6 GHz subset ticket.

The extracted production function is MtkWlan::opPartialResult(); the mock core
models only the state that path reads. It pins four properties:

  * the first poll (~50 ms after admission) is still pending, never -1
    (a Ready window must not be treated as a terminal by the poll);
  * a soft blocker (hot / stale beacon / busy owner) keeps the ticket pending
    until the 15 s bound and then ends it with the normal failure;
  * a hard blocker ends it on the first poll;
  * the independent reject ticket answers -1 once, clears only its own slot,
    and never touches a live partial transaction.
"""

from pathlib import Path
import subprocess
import tempfile

src = Path(__file__).resolve().parents[1] / "src"
source = (src / "MtkScan.cpp").read_text()
start = source.index("int MtkWlan::opPartialResult(")
end = source.index("\nint MtkWlan::opPartialBss(", start)
fixture = r'''
#include <cassert>
#include "MtkScanCache.hpp"

constexpr unsigned MTK_BSS_CACHE = 32, MTK_RF_5G = 2, MTK_RF_6G = 3;

struct MtkWlan {
    static int opPartialResult(void *core, uint64_t ticket);
    MtkScanCache scanCache{};
    MtkScanScope scope{1, 2, 97, MTK_RF_6G, true};
    struct { uint64_t epoch = 5; } joinParkGrant;
    bool countryPending = false, linkUp = true, portOpen = true, scanRunning = false;
    bool isMt7927 = true, dbdcOn = true;
    unsigned nBss = 0, bssGen = 3, tgtRfBand = MTK_RF_6G;
    uint64_t clock = 1000;
    int blocker = 1;                       // 0 none, 1 soft, 2 hard

    MtkScanScope scanScope() const { return scope; }
    uint64_t ioNowMs() const { return clock; }
    bool idleForPassiveScan() const { return false; }
    bool fiveHomeForPartialScan(bool = false) const { return false; }
    bool retainFiveForPartialScan(uint64_t) const { return false; }
    bool twoHomeForSixGroup() const { return false; }
    bool rxRescanOwnerBlock(uint64_t) const { return false; }
    MtkPartialSubset::Blocker subsetWaitBlocker(bool, uint64_t) const {
        if (blocker == 2) return MtkPartialSubset::Blocker::Hard;
        if (blocker == 1) return MtkPartialSubset::Blocker::Soft;
        return MtkPartialSubset::Blocker::None;
    }
    void failQueuedSubset(const char *) {
        auto &p = scanCache.partial;
        if (!p.queuedSubset) return;
        p.result = -1;
        p.queued = false;
        p.queuedBehindScanAt = 0;
        p.queuedSubset = false;
    }
};

#include "production.inc"

static void admit(MtkWlan &core, uint64_t ticket) {
    auto &p = core.scanCache.partial;
    p = {};
    p.ticket = ticket;
    p.scope = core.scope;
    p.retainedGrant = core.joinParkGrant.epoch;
    p.mode = MtkLegacyScanMode::Passive;
    p.queued = p.queuedSubset = true;
    p.queuedBehindScanAt = core.clock;
    p.subsetSince = core.clock;
    p.result = 0;
}

int main() {
    // 1) First poll after admission: pending, even when the window is already
    //    open (Ready is scanService's business, not the poll's terminal).
    {
        MtkWlan core;
        admit(core, 42);
        core.clock += 50;
        core.blocker = 1;                              // soft (hot)
        assert(MtkWlan::opPartialResult(&core, 42) == 0);
        core.blocker = 0;                              // window open
        assert(MtkWlan::opPartialResult(&core, 42) == 0);
        core.blocker = 1;
        core.clock = 1000 + MtkPartialSubset::waitMs - 1;
        assert(MtkWlan::opPartialResult(&core, 42) == 0);
    }
    // 2) Soft blocker: the bound is the normal failure terminal.
    {
        MtkWlan core;
        admit(core, 43);
        core.blocker = 1;
        core.clock = 1000 + MtkPartialSubset::waitMs;
        assert(MtkWlan::opPartialResult(&core, 43) == -1);
        assert(core.scanCache.partial.result == -1);
        assert(!core.scanCache.partial.queued);
        assert(!core.scanCache.partial.queuedSubset);
        assert(MtkWlan::opPartialResult(&core, 43) == -1);   // one terminal, idempotent
    }
    // 3) Hard blocker: immediate normal failure, no 15 s hold.
    {
        MtkWlan core;
        admit(core, 44);
        core.clock += 1;
        core.blocker = 2;                              // hard (e.g. homeRenew)
        assert(MtkWlan::opPartialResult(&core, 44) == -1);
        assert(core.scanCache.partial.result == -1);
        assert(!core.scanCache.partial.queuedSubset);
    }
    // 4) Independent reject ticket: one -1, own slot cleared, live partial
    //    transaction untouched.
    {
        MtkWlan core;
        auto &live = core.scanCache.partial;
        live.ticket = 7;
        live.scope = core.scope;
        live.active = true;
        live.result = 0;
        core.scanCache.subsetRejectTicket = 21;
        assert(MtkWlan::opPartialResult(&core, 21) == -1);
        assert(core.scanCache.subsetRejectTicket == 0);
        assert(live.ticket == 7 && live.active && live.result == 0);
        assert(MtkWlan::opPartialResult(&core, 21) == -1);   // stale poll stays failure
    }
    // 5) A stale/foreign ticket is a failure and never mutates the live queue.
    {
        MtkWlan core;
        admit(core, 45);
        assert(MtkWlan::opPartialResult(&core, 99) == -1);
        assert(core.scanCache.partial.ticket == 45);
        assert(core.scanCache.partial.queued && core.scanCache.partial.queuedSubset);
        assert(core.scanCache.partial.result == 0);
    }
    // 6) The success terminal (after the short scan and its home return) is 1.
    {
        MtkWlan core;
        auto &p = core.scanCache.partial;
        p = {};
        p.ticket = 46;
        p.scope = core.scope;
        p.retainedGrant = core.joinParkGrant.epoch;
        p.result = 1;
        assert(MtkWlan::opPartialResult(&core, 46) == 1);
    }
    return 0;
}
'''

with tempfile.TemporaryDirectory() as work:
    work = Path(work)
    (work / "production.inc").write_text(source[start:end])
    (work / "fixture.cpp").write_text(fixture)
    exe = work / "fixture"
    subprocess.run(["clang++", "-std=c++17", "-Wall", "-Wextra", "-Werror",
                    "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
                    "-I", str(src), str(work / "fixture.cpp"), "-o", str(exe)], check=True)
    subprocess.run([str(exe)], check=True)
print("PASS subset poll: pending until the bound, hard blockers fail at once, "
      "reject ticket never clobbers a live partial")
