# SPDX-License-Identifier: ISC
"""Replay the live deferred-scan gate with the real RX state machine."""
from pathlib import Path
import subprocess
import tempfile

src = Path(__file__).resolve().parents[1] / "src"
code = (src / "MtkNet.cpp").read_text()
start = code.index("if (rxRescan.deferred) {", code.index("const bool eligible = !fwDead"))
end = code.index("rxWatch.have_sample = false;", start)
branch = code[start:end] + "}\n"
fixture = r"""
#include <cassert>
#include "MtkRxRescan.hpp"

struct Fixture {
    MtkRxRescan::Owner owner{{3, 1, 97, 1, true}, 73, 0, 2, 73, 3};
    MtkRxRescan rxRescan{};
    MtkScanCache scanCache{};
    struct { bool active=false, pending=false; struct { bool grant=false; } menu; } sixScan;
    struct { bool active=false; } cmdTrace;
    struct { unsigned depth=0; } dispatchTrace;
    struct { uint64_t deadline=100000; } joinParkGrant;
    uint64_t rxHomeBeaconMs=1916, peerCount=1100, marker=0;
    unsigned tgtBcnInt=100, uniCmdTimeouts=0, rxPackets=19560, launches=0, preemptions=0;
    unsigned ticks=1000;
    bool fastRelapse=false;
    bool eligible=true, ready=true, blocked=false, failStart=false;
    bool rxRescanOwnerBlock(uint64_t) const {return blocked;}
    MtkRxRescan::Owner rxRescanOwner() const {return owner;}
    uint64_t leasePeerPackets() const {return peerCount;}
    bool sixRadioReady() const {return ready;}
    void endQueuedSubsetForRecovery() {++preemptions;}
    int scanStart(bool recovery) {assert(recovery); ++launches; return failStart?-1:0;}
    void setNum(const char *key, uint64_t n, unsigned bits) {
        assert(!strcmp(key,"MtkRxRescanRelapseMs") && bits==64); marker=n;
    }
    Fixture() {
        rxRescan.begin(owner,nullptr,1000,90,10,true,true);
        rxRescan.seq=93;
        rxRescan.complete(93,1288,true,100,20,true);
        rxRescan.observe(1391,true,500,220,1298,103);
        rxRescan.observe(2643,true,rxPackets,peerCount,rxHomeBeaconMs,103);
    }
    void service(uint64_t now) {
        #include "gate.inc"
    }
};

int main() {
    for (int i=0;i<14;++i) {
        Fixture f;
        switch (i) {
          case 0: f.eligible=false; break;
          case 1: f.scanCache.looking=true; break;
          case 2: f.scanCache.partial.active=true; break;
          case 3: f.scanCache.partial.queued=true; break;
          case 4: ++f.scanCache.forced; break;
          case 5: f.sixScan.active=true; break;
          case 6: f.sixScan.pending=true; break;
          case 7: f.sixScan.menu.grant=true; break;
          case 8: f.ready=false; break;
          case 9: f.cmdTrace.active=true; break;
          case 10: f.dispatchTrace.depth=1; break;
          case 11: f.uniCmdTimeouts=1; break;
          case 12: f.joinParkGrant.deadline=3646+23999; break;
          case 13: ++f.peerCount; ++f.rxPackets; break;
        }
        f.service(3646);
        assert(!f.launches && !f.marker && !f.preemptions && f.rxRescan.deferred);
        assert(f.rxRescan.phase==MtkRxRescan::Proving && f.rxRescan.deadline==4288);
    }
    Fixture f;
    f.service(3646);
    assert(f.launches==1 && f.preemptions==1 && f.marker==3646);
    assert(f.rxRescan.deferred && !f.rxRescan.homeOnly && f.rxRescan.attempts==1);
    f.service(4646);
    assert(f.launches==1 && f.rxRescan.phase==MtkRxRescan::Scanning);
    // A short post-return burst fell between consecutive one-second
    // watchdog samples. A fast observation may only expedite fallback.
    Fixture quick;
    quick.rxRescan.proofWindows=1;
    quick.ticks=1500;
    for (unsigned i=0; i<=7; ++i) {
        const auto ms=1600+100*i;
        quick.fastRelapse=quick.rxRescan.watchReturn(ms, 1000+1000*i, 1000+500*i, ms-10, 103);
        assert(!quick.fastRelapse);
    }
    quick.rxHomeBeaconMs=2290;
    quick.rxPackets=8000;
    quick.peerCount=4500;
    for (unsigned t=2400;t<=2800;t+=100) {
        quick.fastRelapse=quick.rxRescan.watchReturn(t,8000,4500,2290,103);
        assert(!quick.fastRelapse);
    }
    auto stale=quick;
    assert(!stale.rxRescan.watchReturn(3300,8000,4500,2290,103));
    assert(!stale.rxRescan.watchReturn(3400,8000,4500,2290,103));
    auto fresh=quick;
    assert(!fresh.rxRescan.watchReturn(2900,8000,4500,2860,103));
    auto growth=quick;
    assert(!growth.rxRescan.watchReturn(2900,8001,4500,2290,103));
    assert(!growth.rxRescan.watchReturn(3000,8001,4501,2290,103));
    quick.fastRelapse=quick.rxRescan.watchReturn(2900,8000,4500,2290,103);
    assert(quick.fastRelapse && !quick.rxRescan.burstRelapsed(2901,8000,4500,2290,103));
    auto busy=quick;
    busy.cmdTrace.active=true;
    busy.service(2900);
    assert(!busy.launches && busy.rxRescan.proofWindows==1 && busy.rxRescan.pending());
    quick.service(2900);
    assert(quick.launches==1 && quick.marker==2900 && quick.rxRescan.phase==MtkRxRescan::Scanning);
    assert(quick.rxRescan.proofWindows==0 && quick.rxRescan.attempts==1);
    Fixture changed;
    ++changed.owner.keyInstalls;
    changed.service(3646);
    assert(!changed.launches && changed.rxRescan.phase==MtkRxRescan::OwnerChanged);
    Fixture failed;
    failed.failStart=true;
    failed.service(3646);
    assert(!failed.marker && !failed.rxRescan.deferred && failed.rxRescan.phase==MtkRxRescan::Rejected);
    Fixture normal;
    normal.service(4290);
    assert(normal.launches==1 && !normal.marker);
}
"""
with tempfile.TemporaryDirectory() as tmp:
    out = Path(tmp)
    (out / "gate.inc").write_text(branch)
    (out / "fixture.cpp").write_text(fixture)
    subprocess.run(["clang++", "-std=c++17", "-Wall", "-Wextra", "-Werror", "-I", src,
                    "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
                    out / "fixture.cpp", "-o", out / "test"], check=True)
    subprocess.run([out / "test"], check=True)
print("PASS RX fallback gates, deadline, owner and command failure")
