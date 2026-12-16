"""FIX-5 boundary: cached replies are not requeued behind a waiting subset.

Extracts the production `MtkWlan::scanCacheService()` and mocks the radio
bookkeeping. Pins the required behavior:

  * when a not-yet-started 2.4 GHz subset is the only owner of `scanWanted`,
    a due cache-hit batch is delivered via the normal reused/scanNotify path
    and the subset keeps `scanWanted` (it is still queued);
  * every other owner (another waiting request, a started/running scan, a
    plain wanted sweep, attached replies, or an unusable cache) keeps the
    baseline requeue behavior;
  * the subset ticket itself is unchanged by the cache delivery.

Negative control: on the previous candidate identity (`C3801118`) the second
block does not exist, so this test would see the cached batch requeued.
"""

from pathlib import Path
import subprocess
import tempfile

src = Path(__file__).resolve().parents[1] / "src"
source = (src / "MtkScan.cpp").read_text()
start = source.index("void MtkWlan::sampleScanBusy(")
end = source.index("\nbool MtkWlan::connectedSixScan()", start)
fixture = r'''
#include <cassert>
#include "MtkScanCache.hpp"

struct MtkWlan {
    static constexpr uint8_t MTK_RF_6G = 3;
    uint8_t tgtRfBand = MTK_RF_6G, tgtCh = 97, chBw = 3, apNss = 2;
    bool isMt7927 = true, linkUp = true, portOpen = true, ifEnabled = true;
    bool ehtActive = true, he160Active = true;
    int joinState = 5;
    struct {
        uint32_t epoch() const { return 0; }
        uint32_t attemptsStarted() const { return 2; }
    } att;
    struct { uint64_t epoch = 62; } joinParkGrant;
    void sampleScanBusy(uint64_t);
    void scanCacheService();
    MtkScanCache scanCache{};
    MtkScanScope scope{1, 2, 97, 3, true};
    bool scanWanted = false, scanRunning = false, countryPending = false;
    bool userScanPending = false, reuse = true;
    uint64_t userScanDoneAt = 0, ticks = 0, clock = 1000;
    uint32_t rxPackets = 0, txPackets = 0, nBss = 0;
    unsigned notified = 0;
    int lastStatus = 99;
    struct { bool homeOnly = false; } rxRescan;

    MtkScanScope scanScope() const { return scope; }
    uint64_t ioNowMs() const { return clock; }
    bool canReuseScan(uint64_t, bool) const { return reuse; }
    void scanNotify(unsigned count, int status, uint32_t) { notified = count; lastStatus = status; }

    void queueSubset(bool queued, bool active) {
        auto &p = scanCache.partial;
        p = {};
        p.ticket = 42;
        p.mode = MtkLegacyScanMode::Passive;
        p.queuedSubset = true;
        p.queued = queued;
        p.active = active;
        p.result = 0;
        scanWanted = true;
    }
};

#include "production.inc"

int main() {
    // Warm the production one-second sampler, then replay the measured
    // 6 GHz onset. A 3-packet interval alone must not hold a scan.
    {
        MtkWlan core;
        core.clock = 160384; core.txPackets = 304; core.rxPackets = 972;
        core.scanCacheService();
        core.clock += 1; core.txPackets += 3; core.sampleScanBusy(core.clock);
        assert(!core.scanCache.hot(core.clock));
        core.clock = 160489; core.ticks = 96; core.txPackets = 3336; core.rxPackets = 1432;
        core.scanCacheService();
        assert(core.scanCache.sampledAt == 160384);
        assert(core.scanCache.hot(160789) && !core.scanCache.hot(162989));
        core.joinParkGrant.epoch = 63; core.txPackets += 2000;
        core.sampleScanBusy(160789);
        assert(core.scanCache.busyAt == 160489);
    }
    // 1) Only the not-yet-started subset holds scanWanted: deliver the cache
    //    hit and keep the subset queued.
    {
        MtkWlan core;
        core.queueSubset(true, false);
        core.scanCache.cached = 3;
        core.scanCache.cacheDue = 0;
        core.ticks = 5;
        core.scanCacheService();
        assert(core.scanCache.cached == 0);
        assert(core.scanCache.reused == 3);
        assert(core.notified == 3 && core.lastStatus == 0);
        assert(core.userScanDoneAt == 5 && !core.userScanPending);
        assert(core.scanWanted);                          // subset still waits
        assert(core.scanCache.waiting == 0);
        assert(core.scanCache.partial.queuedSubset && core.scanCache.partial.queued);
    }
    // 2) Another owner is waiting: baseline requeue, no delivery.
    {
        MtkWlan core;
        core.queueSubset(true, false);
        core.scanCache.cached = 3;
        core.scanCache.waiting = 1;
        core.scanCacheService();
        assert(core.scanCache.waiting == 4 && core.notified == 0);
        assert(core.scanWanted);
    }
    // 3) A started subset is a real scan owner: baseline requeue.
    {
        MtkWlan core;
        core.queueSubset(false, true);
        core.scanCache.cached = 2;
        core.scanCacheService();
        assert(core.scanCache.waiting == 2 && core.notified == 0);
    }
    // 4) A plain wanted sweep (no subset) keeps the baseline requeue.
    {
        MtkWlan core;
        core.scanWanted = true;
        core.scanCache.cached = 2;
        core.scanCacheService();
        assert(core.scanCache.waiting == 2 && core.notified == 0);
    }
    // 5) Attached replies for another scope keep the baseline requeue.
    {
        MtkWlan core;
        core.queueSubset(true, false);
        core.scanCache.cached = 2;
        core.scanCache.attached = 1;
        core.scanCacheService();
        assert(core.scanCache.waiting == 2 && core.notified == 0);
    }
    // 6) The cache cannot satisfy this request: baseline requeue even when the
    //    subset is the only wanted owner.
    {
        MtkWlan core;
        core.queueSubset(true, false);
        core.scanCache.cached = 2;
        core.reuse = false;
        core.scanCacheService();
        assert(core.scanCache.waiting == 2 && core.notified == 0);
        assert(core.scanWanted);
    }
    // 7) A running ordinary scan attaches the replies (baseline), subset
    //    queue is not involved.
    {
        MtkWlan core;
        core.scanCache.cached = 2;
        core.scanRunning = true;
        core.scanCache.looking = true;
        core.scanCache.running = core.scope;
        core.scanCacheService();
        assert(core.scanCache.attached == 2 && core.notified == 0);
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
print("PASS cache service: cached replies are delivered (not requeued) when only a "
      "waiting subset holds scanWanted; the subset keeps its queue")
