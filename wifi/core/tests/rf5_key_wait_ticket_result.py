"""Replay Native ticket polling during RF5 key TX and a disconnected passive scan."""

from pathlib import Path
import subprocess
import tempfile

src = Path(__file__).resolve().parents[1] / "src"
source = (src / "MtkScan.cpp").read_text()
start = source.index("int MtkWlan::opPartialResult(")
end = source.index("\nint MtkWlan::opPartialBss(", start)
idle_start = source.index("bool MtkWlan::idleForPassiveScan() const")
idle_end = source.index("\nbool MtkWlan::fiveHomeForPartialScan(", idle_start)
fixture = r'''
#include <cassert>
#include "MtkScanCache.hpp"

constexpr unsigned MTK_BSS_CACHE = 32, MTK_RF_5G = 2, MTK_RF_6G = 3;

struct MtkWlan {
    static int opPartialResult(void *core, uint64_t ticket);
    bool idleForPassiveScan() const;
    MtkScanCache scanCache{};
    MtkScanScope scope{1, 2, 149, MTK_RF_5G, true};
    struct { uint64_t epoch = 5; } joinParkGrant;
    bool countryPending = false, linkUp = true, portOpen = true, scanRunning = false;
    bool linkStable = true, keySettled = false, homeRetained = true;
    bool isMt7927 = true, dbdcOn = true, ifEnabled = true, fwDead = false, reloadInProgress = false;
    bool wantActive = false, rocHeld = false, joinRocPending = false;
    bool disconnectPending = false, switchPending = false, deauthPending = false, countryApplied = true;
    bool awdlRocHeld = false, awdlRocGranted = false, awdlPmAsleep = false;
    struct {
        bool active = false, pending = false;
        struct { unsigned grant = 0; } menu;
    } sixScan;
    struct { bool deferred = false; } rxRescan;
    struct { bool active = false; } cmdTrace;
    struct { unsigned depth = 0; } dispatchTrace;
    unsigned joinState = 5, ticks = 1, awdlRadioUntil = 0, bssGen = 3;
    unsigned nBss = 0, tgtRfBand = MTK_RF_5G;
    uint64_t clock = 100;

    MtkScanScope scanScope() const { return scope; }
    uint64_t ioNowMs() const { return clock; }
    bool appliedCountry() const { return countryApplied; }
    bool fiveHomeForPartialScan(bool allowRecentKeyTx = false) const {
        return linkStable && (allowRecentKeyTx || keySettled);
    }
    bool retainFiveForPartialScan(uint64_t) const { return homeRetained; }
    bool twoHomeForSixGroup() const { return false; }
    bool rxRescanOwnerBlock(uint64_t) const { return false; }
    // The 2.4 GHz-on-6 GHz subset helpers the production poll path refers to.
    // This fixture keeps its ticket in the shared partial slot, so its blocker
    // is never hard and no subset queue is fabricated here.
    MtkPartialSubset::Blocker subsetWaitBlocker(bool, uint64_t) const {
        return MtkPartialSubset::Blocker::None;
    }
    void failQueuedSubset(const char *) {
        auto &pending = scanCache.partial;
        if (!pending.queuedSubset) return;
        pending.result = -1;
        pending.queued = false;
        pending.queuedBehindScanAt = 0;
        pending.queuedSubset = false;
    }
};

#include "production.inc"

int main() {
    MtkWlan core;
    auto &pending = core.scanCache.partial;
    pending.ticket = 7;
    pending.scope = core.scope;
    pending.retainedGrant = core.joinParkGrant.epoch;
    pending.result = 0;
    pending.queued = pending.waitingForFiveKeyTx = true;
    pending.queuedBehindScanAt = core.clock;
    core.clock += 45;

    const auto poll = [&] { return MtkWlan::opPartialResult(&core, pending.ticket); };
    assert(poll() == 0);
    assert(MtkWlan::opPartialResult(&core, 8) == -1);
    ++core.joinParkGrant.epoch;
    assert(poll() == -1);
    --core.joinParkGrant.epoch;
    core.linkStable = false;
    assert(poll() == -1);
    core.linkStable = true;
    core.clock = 1299;
    assert(poll() == 0);
    ++core.clock;
    assert(poll() == -1);

    pending.queued = pending.waitingForFiveKeyTx = false;
    core.keySettled = true;
    assert(poll() == 0);
    pending.result = 1;
    assert(!core.scanCache.fiveReadTicket);
    assert(poll() == 1);
    assert(core.scanCache.fiveReadTicket == pending.ticket);
    core.homeRetained = false;
    assert(poll() == -1);

    pending = {};
    pending.ticket = 9;
    pending.scope = core.scope;
    pending.idlePassive = true;
    pending.result = 0;
    assert(poll() == -1);
    core.joinState = 0;
    core.linkUp = core.portOpen = false;
    assert(poll() == 0);
    core.wantActive = true;
    assert(poll() == -1);
    core.wantActive = false;
    core.countryApplied = false;
    assert(poll() == -1);
    core.countryApplied = true;
    core.awdlRocGranted = true;
    assert(poll() == -1);
    core.awdlRocGranted = false;
    core.rocHeld = true;
    assert(poll() == -1);
    core.rocHeld = false;
    core.scanRunning = true;
    assert(poll() == 0);
    pending.result = 1;
    pending.generation = core.bssGen;
    assert(poll() == -1);
    core.scanRunning = false;
    assert(poll() == 1);
    ++core.bssGen;
    assert(poll() == -1);
    --core.bssGen;
    ++core.scope.link;
    assert(poll() == -1);
}
'''

with tempfile.TemporaryDirectory() as work:
    work = Path(work)
    (work / "production.inc").write_text(source[idle_start:idle_end] + "\n" + source[start:end])
    (work / "fixture.cpp").write_text(fixture)
    exe = work / "fixture"
    subprocess.run(["clang++", "-std=c++17", "-Wall", "-Wextra", "-Werror", "-fsanitize=address,undefined",
                    "-fno-sanitize-recover=all", "-I", src, work / "fixture.cpp", "-o", exe], check=True)
    subprocess.run([exe], check=True)
print("PASS connected and disconnected partial tickets preserve radio ownership and reject stale results")
