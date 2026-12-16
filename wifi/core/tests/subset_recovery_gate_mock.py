"""FIX-4 boundary: a waiting 2.4 GHz subset never blocks an RX recovery.

Extracts the production `MtkWlan::endQueuedSubsetForRecovery()` and mocks only
the parts it calls. Pins the required behavior:

  * a queued-but-not-started subset is ended with its normal failure terminal
    (-1) exactly once, so `scanStart(true)` can reuse the partial slot;
  * an already started subset (a real scan) is left alone;
  * another queued partial class is not ours to end;
  * a second recovery attempt finds nothing to end (no double terminal).

Negative control: this extraction cannot compile on the previous candidate
identity (`C3801118`), where the helper and the gate split did not exist.
"""

from pathlib import Path
import subprocess
import tempfile

src = Path(__file__).resolve().parents[1] / "src"
source = (src / "MtkScan.cpp").read_text()
start = source.index("bool MtkWlan::endQueuedSubsetForRecovery()")
end = source.index("\nbool MtkWlan::namedQueueRecoverable(uint64_t now) const", start)
fixture = r'''
#include <cassert>
#include "MtkScanCache.hpp"

struct MtkWlan {
    bool endQueuedSubsetForRecovery();
    MtkScanCache scanCache{};
    unsigned fails = 0;
    const char *last = nullptr;
    void failQueuedSubset(const char *state) {
        ++fails;
        last = state;
        auto &p = scanCache.partial;
        if (!p.queuedSubset) return;
        p.result = -1;
        p.queued = false;
        p.queuedBehindScanAt = 0;
        p.queuedSubset = false;
    }
};

#include "production.inc"

int main() {
    MtkWlan core;
    auto &p = core.scanCache.partial;

    // A waiting subset: recovery preempts it exactly once, with the normal
    // failure terminal and no scan state started.
    p.queuedSubset = true;
    p.queued = true;
    p.result = 0;
    assert(core.endQueuedSubsetForRecovery());
    assert(core.fails == 1 && core.last && !strcmp(core.last, "cancelled"));
    assert(p.result == -1 && !p.queued && !p.queuedSubset);

    // Idempotent: another recovery attempt has nothing left to end.
    assert(!core.endQueuedSubsetForRecovery());
    assert(core.fails == 1);
    assert(p.result == -1);

    // A started subset is a real scan; recovery does not cancel it here.
    p = {};
    p.queuedSubset = true;
    p.queued = false;
    p.active = true;
    p.result = 0;
    assert(!core.endQueuedSubsetForRecovery());
    assert(core.fails == 1 && p.active && p.result == 0);

    // Another queued partial class is not ours to end.
    p = {};
    p.queued = true;
    p.queuedSubset = false;
    p.result = 0;
    assert(!core.endQueuedSubsetForRecovery());
    assert(core.fails == 1 && p.queued && p.result == 0);

    // The shared gate predicate: only the non-subset queue blocks recovery.
    assert(core.scanCache.partialQueueBlocksRecovery());
    p.queuedSubset = true;
    p.queued = true;
    assert(!core.scanCache.partialQueueBlocksRecovery());
    assert(!core.scanCache.partialQueueBlocksRecovery());
    assert(core.scanCache.subsetQueueHoldsWanted());
    p.active = true;
    assert(!core.scanCache.subsetQueueHoldsWanted());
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
print("PASS recovery preemption: the waiting subset ends with a single normal failure "
      "and never blocks an RX recovery")
