// The AP's information elements, reduced to the handful of fields this driver acts on.
//
// This used to be two inline loops inside MtkWlan::parseAp() and could not be tested without hardware. It is a
// header for the same reason MtkBw.hpp is: the kext and tests/mtk_ie_test.cpp then compile identical code.
//
// Only what the driver consumes is extracted. Anything not listed here is deliberately ignored rather than
// "parsed for completeness" -- an unread field is a field nobody validates.
#pragma once

#include <stdint.h>
#include <string.h>

#include "MtkHe.hpp"

struct MtkIeFields {
    // Rates: bit k set means the k-th entry of the 5 GHz / 2.4 GHz basic rate table is supported.
    uint8_t supp = 0;
    uint8_t basic = 0;

    bool ht = false;             // element 45 present and long enough
    uint16_t htCap = 0;
    uint8_t ampdu = 0;           // HT Capabilities byte 2
    uint8_t rxMcs[10] = {};      // HT Capabilities bytes 3..12

    bool htOpSeen = false, vhtOpSeen = false;
    uint8_t htPrimary = 0;       // primary advertised by a complete HT Operation
    uint8_t htOp = 0;            // HT Operation byte 1: bit2 = 40 MHz permitted, bits1:0 = secondary offset

    bool vht = false;            // element 191 present and long enough
    uint32_t vhtCap = 0;
    uint16_t vhtRx = 0;
    uint16_t vhtTx = 0;

    // VHT Operation (element 192) is 5 bytes: width, segment 0, segment 1, basic MCS (2).
    // Segment 1 is needed to tell the revised 160 spelling (segment 0 = primary 80 centre,
    // segment 1 = 160 centre) from an 80 MHz BSS. Dropping it made the two indistinguishable.
    uint8_t vhtWidth = 0;        // element 192 byte 0
    uint8_t vhtSeg0 = 0;         // element 192 byte 1
    uint8_t vhtSeg1 = 0;         // element 192 byte 2 (802.11ac: 0 unless width 1)

    MtkHeIes he;                 // elements 255/35 and 255/36, copied verbatim
    uint16_t heMcs80 = 0;        // HE Capabilities bytes 18..19: Rx HE-MCS-And-NSS for <= 80 MHz
};

// Smallest HE Capabilities body that still carries the complete <= 80 MHz MCS/NSS set:
// 1 extension id + 6 MAC capabilities + 11 PHY capabilities + 4 MCS/NSS bytes = 22.
//
// Requiring 30 was wrong. Only an AP that also declares a 160 MHz or 80+80 map sends 30+ bytes, so the old
// gate silently refused HE for every 2.4 GHz AP (22..26 bytes) and every 80-MHz-only 5 GHz AP (29 bytes) --
// that is, for almost all of them. The link still worked, it just quietly came up as VHT.
static constexpr uint8_t MTK_HE_CAP_MIN_USABLE = 22;

static inline bool mtkHeUsable(bool capSeen, uint8_t capLen) {
    return capSeen && capLen >= MTK_HE_CAP_MIN_USABLE;
}

// HE PPE follows the maps when indicated. Its header contains NSS-1 and a four-bit RU mask.
static inline bool mtkAssocHeCapComplete(const MtkHeIes &he) {
    if (!he.capSeen || he.capLen < 22) return false;
    const unsigned mapEnd = 18 + mtkHeMcsNssLen(he.capBody[7]);
    if (he.capLen < mapEnd) return false;
    if (!(he.capBody[13] & 0x80)) return true;
    if (he.capLen == mapEnd) return false;
    const uint8_t header = he.capBody[mapEnd];
    const unsigned ruCount = __builtin_popcount((header >> 3) & 15);
    const unsigned ppeBytes = (7 + 6 * (1 + (header & 7)) * ruCount + 7) / 8;
    return he.capLen >= mapEnd + ppeBytes;
}

// The two-stream station enables feedback for a beamformer with additional
// sounding dimensions at the negotiated bandwidth (GEN4M heRlmFillHeCap).
static inline bool mtkHePeerForSuBfee(const MtkHeIes &he, bool at160) {
    if (!mtkAssocHeCapComplete(he) || (at160 && !mtkHe160Usable(he))) return false;
    const uint8_t *phy = he.capBody + 1 + MTK_HE_MAC_LEN;
    const unsigned soundingDimensions = 1 + ((phy[5] >> (at160 ? 3 : 0)) & 7);
    return (phy[0] & MTK_HE_CAP_PHY0_40_80_IN_5G) &&
           (phy[3] & MTK_HE_CAP_PHY3_SU_BEAMFORMER) && soundingDimensions > 2;
}

static inline bool mtkAssocHeOpComplete(const MtkHeIes &he) {
    if (!he.opSeen || he.opLen < 7) return false;
    unsigned bytes = 7;
    if (he.opBody[2] & 0x40) bytes += 3; // VHT Operation Information
    if (he.opBody[2] & 0x80) ++bytes;    // Max Co-Hosted BSSID Indicator
    if (he.opBody[3] & 0x02) bytes += 5; // 6 GHz Operation Information
    return he.opLen >= bytes;
}

static inline uint16_t mtkIeLe16(const uint8_t *p) {
    return (uint16_t)(p[0] | ((uint16_t)p[1] << 8));
}

// Walks one information-element sequence. A element whose length field runs past the end terminates the walk,
// which is what the previous inline loops did; malformed tails are ignored rather than trusted.
// Why the HE path is or is not active. `heActive = heOn && usable && htOn && apHt` ANDs four independent
// conditions, so a single `MtkHeActive = 0` on a hardware boot says nothing about which one failed and the only
// way forward would be another reboot per hypothesis. Publishing the reason turns one boot into one answer.
enum {
    MTK_HE_ON = 0,
    MTK_HE_OFF_SWITCH = 1,      // mtkhe=0, or the boot argument is absent
    MTK_HE_OFF_NO_CAP = 2,      // the AP never advertised HE Capabilities
    MTK_HE_OFF_CAP_SHORT = 3,   // element present but shorter than the smallest set we can echo back
    MTK_HE_OFF_NO_HT = 4,       // htOn is false (joinHtPass off)
    MTK_HE_OFF_AP_NO_HT = 5,    // the AP itself did not advertise HT
    MTK_HE_OFF_FALLBACK = 6,    // this attempt is the HE-off half of the alternating A/B
    MTK_HE_OFF_ASSOC_CAP = 7,   // successful reply did not confirm usable HT/HE maps
    MTK_HE_UNKNOWN = 0xff,      // no join has run yet, so there is nothing to report
};

static inline uint8_t mtkHeReason(bool heOn, bool capSeen, uint8_t capLen, bool htOn, bool apHt) {
    if (!heOn) return MTK_HE_OFF_SWITCH;
    if (!capSeen) return MTK_HE_OFF_NO_CAP;
    if (!mtkHeUsable(capSeen, capLen)) return MTK_HE_OFF_CAP_SHORT;
    if (!htOn) return MTK_HE_OFF_NO_HT;
    if (!apHt) return MTK_HE_OFF_AP_NO_HT;
    return MTK_HE_ON;
}

static inline void mtkParseIes(const uint8_t *ies, uint32_t len, MtkIeFields &out) {
    static const uint8_t r5g[8] = {12, 18, 24, 36, 48, 72, 96, 108};   // 500 kb/s units, mac80211 5 GHz indices

    out = MtkIeFields();
    if (!ies) return;

    const uint8_t *end = ies + len;
    for (const uint8_t *ie = ies; ie + 2 <= end && ie + 2 + ie[1] <= end; ie += 2 + ie[1]) {
        const uint8_t *b = ie + 2;
        if (ie[0] == 1 || ie[0] == 50) {                  // Supported Rates / Extended Supported Rates
            for (int i = 0; i < ie[1]; i++) {
                for (int k = 0; k < 8; k++) {
                    if ((b[i] & 0x7f) == r5g[k]) {
                        out.supp |= (uint8_t)(1u << k);
                        if (b[i] & 0x80) out.basic |= (uint8_t)(1u << k);
                    }
                }
            }
        } else if (ie[0] == 45 && ie[1] >= 26) {          // HT Capabilities
            out.ht = true;
            out.htCap = mtkIeLe16(b);
            out.ampdu = b[2];
            memcpy(out.rxMcs, b + 3, 10);
        } else if (ie[0] == 61 && ie[1] >= 2) {           // HT Operation
            out.htOpSeen = ie[1] >= 22;
            out.htPrimary = out.htOpSeen ? b[0] : 0;
            out.htOp = b[1];
        } else if (ie[0] == 191 && ie[1] >= 12) {         // VHT Capabilities
            out.vht = true;
            out.vhtCap = (uint32_t)b[0] | ((uint32_t)b[1] << 8) | ((uint32_t)b[2] << 16) | ((uint32_t)b[3] << 24);
            out.vhtRx = mtkIeLe16(b + 4);
            out.vhtTx = mtkIeLe16(b + 8);
        } else if (ie[0] == 192 && ie[1] >= 3) {          // VHT Operation
            out.vhtOpSeen = ie[1] >= 5;
            out.vhtWidth = b[0];
            out.vhtSeg0 = b[1];
            out.vhtSeg1 = b[2];
        }
    }

    mtkHeCapture(ies, len, out.he);
    // Body layout (802.11ax): [0] extension id, [1..6] MAC capabilities, [7..17] PHY capabilities, then
    // the HE-MCS-And-NSS maps in 802.11 order: [18..19] rx_80, [20..21] tx_80, [22..23] rx_160,
    // [24..25] tx_160, [26..27] rx_80p80, [28..29] tx_80p80. Only the <= 80 MHz receive map is decoded
    // into heMcs80 here; mtkHe160Usable()/mtkHeBuildStaHeV2() read the 160 pair with a length guard.
    out.heMcs80 = (out.he.capSeen && out.he.capLen >= 20)
                  ? mtkIeLe16(out.he.capBody + 18) : 0;
}
