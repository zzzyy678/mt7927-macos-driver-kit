"""Drive the real RX matcher and comeback branches with an absolute monotonic clock."""
from pathlib import Path
import os
from cpp_blocks import block_span, mask
import subprocess
import tempfile

here = Path(__file__).resolve().parent
src = here.parent / "src"
source = (src / "MtkJoin.cpp").read_text()

def block(text, signature):
    start, end = block_span(text, mask(text), signature)
    return text[start:end]

service = block(block(source, "void MtkWlan::joinService("), "case 3: {")
reply = service[service.index("        if (mgmtLen) {"):service.index("            if (st) {")]
waiting = block(service, "if (assocComeback.waiting) {")
response_start = service.index("if (assocComeback.responseUntil && ehtRequested && fiveSaeAssocComeback()")
response_end = service.index("if ((int32_t)(ticks - joinPhaseEnd)")
assert service.index(waiting) < response_start < response_end
assert "assocComeback = {};" in block(source, "void MtkWlan::resetSae(")
assert "resetSae();" in block(source, "void MtkWlan::joinTeardown(")
assert "resetSae();" in block(source, "bool MtkWlan::joinStart(")
production = block(source, "inline uint16_t le16(") + "\n" + block(source, "void MtkWlan::noteMgmt(")
production += "\n" + block(source, "bool MtkWlan::fiveSaeAssocComeback(")
production += "\nvoid MtkWlan::poll() {\n" + reply + """
        (void)a;
        if (st) ++otherRejects; else ++accepted;
        return;
    }
""" + waiting + "\n" + service[response_start:response_end] + "\n++ordinaryTimer;\n}\n"

with tempfile.TemporaryDirectory() as tmp:
    tmp = Path(tmp)
    (tmp / "real.inc").write_text(production)
    oracle = os.environ.get("HOSTAP_ROOT")
    extra = []
    if oracle:
        # Compile the two exact AP functions, including its TU rounding and bounded timer.
        tree = Path(oracle)
        src_ap = (tree / "src/ap/ieee802_11_shared.c").read_text()
        program = """
#include "utils/includes.h"
#include "utils/common.h"
#include "common/ieee802_11_defs.h"
#include "ap/hostapd.h"
#include "ap/sta_info.h"
#include "ap/ap_config.h"
static struct os_reltime fake_now;
int os_get_reltime(struct os_reltime *t) { *t = fake_now; return 0; }
""" + block(src_ap, "static u8 * hostapd_eid_timeout_interval(") + "\n" + block(src_ap, "u8 * hostapd_eid_assoc_comeback_time(") + """
void hostap_comeback(unsigned max_tu, unsigned passed_us, u8 *ie) {
    struct hostapd_bss_config conf = {0};
    struct hostapd_data ap = {0};
    struct sta_info sta = {0};
    ap.conf = &conf; conf.assoc_sa_query_max_timeout = max_tu;
    sta.sa_query_start.sec = 5;
    fake_now.sec = 5 + passed_us/1000000; fake_now.usec = passed_us%1000000;
    if (hostapd_eid_assoc_comeback_time(&ap,&sta,ie) != ie+7) abort();
}
"""
        (tmp/"actual_ap.c").write_text(program)
        subprocess.run(["clang", "-std=gnu11", "-O1", "-fsanitize=address,undefined", "-I", str(tree/"src"), "-I",
                        str(tree/"src/utils"), "-c", tmp/"actual_ap.c", "-o", tmp/"actual_ap.o"], check=True)
        extra = ["-DHOSTAP_ORACLE", str(tmp/"actual_ap.o")]
    exe = tmp/"test"
    subprocess.run(["clang++", "-std=c++17", "-O1", "-Wall", "-Wextra", "-Werror", "-fsanitize=address,undefined",
                    "-fno-sanitize-recover=all", "-I", src, "-I", tmp, here/"assoc_comeback.cpp", *extra,
                    "-o", exe], check=True)
    subprocess.run([exe], check=True)
