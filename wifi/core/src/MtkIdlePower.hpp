// SPDX-License-Identifier: ISC
// Narrow, read-only idle-power diagnostic. No generic register selector or write operation.
// Vendor gen4m (53fa27c5): priv_driver_get_noise, nicUniCmdSwDbgCtrl,
// UNI_EVENT_CHIP_CONFIG. This codec does not establish firmware support or dBm calibration.
#pragma once
#include <stdint.h>
namespace mtkidle {
constexpr uint8_t kQueryBody[16] = {0,0,0,0, 0,0,12,0, 1,0,0x26,0xb1, 0,0,0,0};
struct Paths { int32_t wf0, wf1; };
inline int32_t signedLe16(const uint8_t *p) {
    const int32_t u = p[0] | (int32_t(p[1]) << 8);
    return (u & 0x8000) ? u - 65536 : u;
}
// Single-selector query: reject multi-element and extended replies until independently verified.
// p is a complete MCU event after RX-kind classification, not an arbitrary RX descriptor.
inline bool decode(const uint8_t *p, uint32_t n, uint8_t expectedSeq, Paths &out) {
    if (!p || n != 60 || p[36] != 7 || p[37] != expectedSeq || (p[38] & 4)) return false;
    if (p[44] != 1 || p[45] != 0 || p[48] || p[49] || p[50] != 12 || p[51]) return false;
    if (p[52] != 1 || p[53] || p[54] != 0x26 || p[55] != 0xb1) return false;
    out = {signedLe16(p+56), signedLe16(p+58)};
    return true; // raw values, including zero/sentinels, NOT a valid menu noise reading
}
}
