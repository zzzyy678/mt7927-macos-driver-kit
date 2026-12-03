// SPDX-License-Identifier: ISC
#pragma once
#include <stdint.h>

struct MtkNicCapabilities {
    bool sixGHz = false;
    bool beamformee = false;

    // UNI_CHIP_CONFIG NIC_CAPABILITY carries a counted list of 16-bit tag/length pairs.
    static MtkNicCapabilities parse(const uint8_t *event, unsigned len) {
        MtkNicCapabilities result;
        if (!event || len < 48 || event[36] != 0x43) return {};
        const unsigned end = 32u + event[32] + (unsigned(event[33]) << 8);
        if (end < 48 || end > len) return {};
        const unsigned count = event[44] | (unsigned(event[45]) << 8);
        unsigned off = 48;
        bool seenSix = false, seenBeam = false;
        for (unsigned i = 0; i < count; ++i) {
            if (end - off < 4) return {};
            const uint8_t *tlv = event + off;
            const unsigned tag = tlv[0] | (unsigned(tlv[1]) << 8);
            const unsigned size = tlv[2] | (unsigned(tlv[3]) << 8);
            if (size < 4 || size > end - off) return {};
            if (tag == 0x18) {
                result.sixGHz = !seenSix && size >= 8 && tlv[4] == 1;
                seenSix = true;
            } else if (tag == 0x0b) {
                // MT6639 CAP_BEAMFORM_CAP is 12 bytes. ucBFee is at body byte 2.
                result.beamformee = !seenBeam && size == 16 && tlv[6] == 1;
                seenBeam = true;
            }
            off += size;
        }
        if (off != end) result.beamformee = false;
        return result;
    }
};
