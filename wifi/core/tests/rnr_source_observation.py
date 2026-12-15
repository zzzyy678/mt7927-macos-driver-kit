"""Exercise the BSS RNR update with complete and incomplete discovery frames."""

from pathlib import Path
import subprocess
import tempfile

src = Path(__file__).resolve().parents[1] / "src"
source = (src / "MtkScan.cpp").read_text()
start = source.index("        bool hasRnr = false; uint16_t prefix = 0;")
end = source.index("\n    }", start)
fixture = r'''
#include <cassert>
#include "MtkSixScan.hpp"

struct Bss {
    uint8_t ie[512]{};
    unsigned seen = 0, seenGen = 0;
    uint16_t rnrReturnBytes = 0;
    bool hasScanRnr = false, rnrIntact = false, rnrSourceLost = false;
};

static void observe(Bss &b, unsigned bssGen, const uint8_t *frame, unsigned n, bool sourceFrame) {
#include "production.inc"
    memcpy(b.ie, frame + 36, n);
    b.seenGen = bssGen;
    ++b.seen;
}

int main() {
    uint8_t packet[43]{};
    const uint8_t report[] = {201, 5, 0, 1, 131, 5, 0};
    memcpy(packet + 36, report, sizeof(report));
    Bss b;
    observe(b, 1, packet, 6, true);
    assert(!b.rnrIntact && !b.rnrSourceLost);
    observe(b, 1, packet, 7, true);
    assert(b.rnrIntact && b.hasScanRnr && !b.rnrSourceLost);
    observe(b, 1, packet, 7, true);
    assert(!b.rnrSourceLost);
    packet[41] = 21;
    observe(b, 1, packet, 7, true);
    assert(b.rnrIntact && b.hasScanRnr && b.rnrSourceLost);
    observe(b, 2, packet, 7, true);
    assert(b.rnrIntact && b.hasScanRnr && !b.rnrSourceLost);
    observe(b, 2, packet, 7, false);
    assert(!b.rnrIntact && b.rnrSourceLost);
}
'''

with tempfile.TemporaryDirectory() as work:
    work = Path(work)
    (work / "production.inc").write_text(source[start:end] + "\n")
    (work / "fixture.cpp").write_text(fixture)
    exe = work / "fixture"
    subprocess.run(["clang++", "-std=c++17", "-Wall", "-Wextra", "-Werror", "-fsanitize=address,undefined",
                    "-fno-sanitize-recover=all", "-I", src, work / "fixture.cpp", "-o", exe], check=True)
    subprocess.run([exe], check=True)
print("PASS initial incomplete frame, first complete RNR, repeated RNR, changed RNR, new scan, and lost source")
