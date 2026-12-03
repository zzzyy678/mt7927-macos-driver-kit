// <wtl> project: mtkwlan | file: src/MtkHe.hpp | author: watchthelight </wtl>
// 802.11ax element capture and HE Capabilities construction.
//
// This is deliberately pure code with no state and no I/O so that the host test
// (tests/mtk_he_test.cpp) can call exactly the code the kext runs, instead of a copy of it.
//
// What it does:
//   * walks the AP's information elements and copies, verbatim, the body of
//       Element 255 / ExtID 35  HE Capabilities
//       Element 255 / ExtID 36  HE Operation
//     Only the elements the driver consumes are decoded; the rest is left in the capture buffer.
//   * builds the HE Capabilities element our own Association Request carries (MtkJoin.cpp).
//     Every optional bit is left at 0 unless the driver already promises the same thing in HT/VHT
//     or the vendor firmware reference does it for this chip. The rule is one-way: a bit set here
//     permits the AP to use the feature, so a feature we have not implemented must stay 0.
//
// HE Operation is captured but never built: a non-AP STA does not put HE Operation in an
// Association Request. The element is transmitted by an HE AP in Beacon/Probe Response (and by
// IBSS/mesh STAs); Linux mac80211's association request contains HE Capabilities and the optional
// HE 6 GHz Band Capabilities only, and the OpenBSD net80211 association builder appends
// ieee80211_add_hecaps() with no HE Operation equivalent (ieee80211_output.c:1642). Do not "fix"
// this by adding one.
//
// Gap ledger: mt7927-wifi/ax-p0-gap-20261115/GAP.md (G1).
#pragma once
#include <stdint.h>
#include <string.h>

constexpr uint8_t MTK_HE_MAC_LEN = 6;
constexpr uint8_t MTK_HE_PHY_LEN = 11;
constexpr uint8_t MTK_HE_MCS_MAX = 12;   // 160 MHz and 80+80 MHz maps both present
constexpr uint8_t MTK_HE_PPE_MAX = 25;   // 8 SS x 4 RU x 6 bits + 7-bit header, rounded up
// Fixed body (ExtID + MAC + PHY) plus the longest MCS/NSS and PPE fields the standard allows.
// 55 bytes is the real maximum HE Capabilities body; the old 33 only covered our own element and
// silently truncated an AP that advertised 80+80 or a large PPE field.
constexpr uint8_t MTK_HE_FIXED = 1 + MTK_HE_MAC_LEN + MTK_HE_PHY_LEN;
constexpr uint8_t MTK_HE_CAP_MAX = MTK_HE_FIXED + MTK_HE_MCS_MAX + MTK_HE_PPE_MAX;
// HE Operation is 1 + 3 (params) + 1 (BSS colour) + 2 (basic MCS/NSS) = 7, plus optional VHT
// Operation (3), Co-Hosted BSS (1) and 6 GHz Operation (5). The buffer holds the long form so the
// published bytes are never silently shortened.
constexpr uint8_t MTK_HE_OP_MAX = 17;

struct MtkHeIes {
    bool capSeen = false;               // a HE Capabilities element was present
    uint8_t capLen = 0;                 // body bytes copied, ExtID first
    uint8_t capBody[MTK_HE_CAP_MAX] = {};
    bool sixBandCapSeen = false;
    uint16_t sixBandCap = 0;             // extension 59, little-endian
    bool opSeen = false;                // a HE Operation element was present
    uint8_t opLen = 0;                  // body bytes copied, ExtID first
    uint8_t opBody[MTK_HE_OP_MAX] = {};
};

// Resets `out`, then walks `ies`. Malformed elements (a length that runs past the end of the
// buffer, or a 1-byte extension body) are skipped, never read. Trailing bytes are cleared even
// when the new element is shorter than the previous one, so a later consumer cannot read bytes
// left over from an earlier BSS.
static inline void mtkHeCapture(const uint8_t *ies, uint32_t len, MtkHeIes &out) {
    out.sixBandCapSeen = false;
    out.sixBandCap = 0;
    out.capSeen = false;
    out.capLen = 0;
    out.opSeen = false;
    out.opLen = 0;
    memset(out.capBody, 0, sizeof(out.capBody));
    memset(out.opBody, 0, sizeof(out.opBody));
    if (!ies) return;
    for (const uint8_t *ie = ies, *end = ies + len; end - ie >= 2 && end - ie >= 2 + ie[1]; ie += 2 + ie[1]) {
        if (ie[0] != 255 || ie[1] < 2) continue;      // element 255 = Element ID Extension
        const uint8_t *b = ie + 2;
        uint8_t n = ie[1];
        if (b[0] == 35) {                             // HE Capabilities
            out.capSeen = true;
            if (n > MTK_HE_CAP_MAX) n = MTK_HE_CAP_MAX;
            memcpy(out.capBody, b, n);
            if (n < sizeof(out.capBody)) memset(out.capBody + n, 0, sizeof(out.capBody) - n);
            out.capLen = n;
        } else if (b[0] == 36) {                      // HE Operation
            out.opSeen = true;
            if (n > MTK_HE_OP_MAX) n = MTK_HE_OP_MAX;
            memcpy(out.opBody, b, n);
            if (n < sizeof(out.opBody)) memset(out.opBody + n, 0, sizeof(out.opBody) - n);
            out.opLen = n;
        } else if (b[0] == 59 && n == 3) {
            out.sixBandCapSeen = true;
            out.sixBandCap = uint16_t(b[1]) | (uint16_t(b[2]) << 8);
        }
    }
}

// ---------------------------------------------------------------------------
// The two MCU records that make the firmware treat the link as 802.11ax.
//
// Both are plain little-endian structs whose tag and length are written by the caller, so these
// helpers start writing at byte 4. They live here, next to the element capture, for the same
// reason: the host test can then assert the exact byte offsets instead of trusting a comment.
//
// Sizes come from the kernel structs and are asserted by tests/mtk_he_test.cpp.
constexpr uint16_t MTK_HE_BSS_TLV_LEN = 16;   // struct bss_info_uni_he
constexpr uint16_t MTK_HE_STA_TLV_LEN = 28;   // struct sta_rec_he_v2

static inline uint16_t mtkIeLe16u(const uint8_t *p) { return (uint16_t)(p[0] | ((uint16_t)p[1] << 8)); }

static inline void mtkHePut16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xff);
    p[1] = (uint8_t)(v >> 8);
}

// UNI_BSS_INFO_HE_BASIC (tag 5). Linux uses these two defaults whenever the AP does not supply its
// own values (mt7925/mcu.c:2988-3015); the MCS maps describe our own transmit ability.
// "Not supported on any stream" is every 2-bit HE-MCS subfield set to 3 (IEEE80211_HE_MCS_NOT_SUPPORTED),
// i.e. 0xffff. Writing a *supported* map here while the association request tells the AP we do not do 160
// leaves the firmware and the AP with contradictory pictures of the same link.
constexpr uint16_t MTK_HE_MCS_NONE = 0xffff;
constexpr uint16_t MTK_HE_MCS_2SS_0_11 = 0xfffa;
constexpr uint8_t MTK_HE_CAP_PHY0_160_IN_5G = 0x08;
constexpr uint8_t MTK_HE_CAP_PHY0_80P80_IN_5G = 0x10;

static inline bool mtkHeAdvertise160(bool link160, bool advertise160, bool band5g, bool safe20) {
    return band5g && !safe20 && (link160 || advertise160);
}

static inline uint16_t mtkHeIntersectMcs(uint16_t peer, uint16_t local) {
    uint16_t map = 0;
    for (unsigned shift = 0; shift < 16; shift += 2) {
        const unsigned a = (peer >> shift) & 3;
        const unsigned b = (local >> shift) & 3;
        const unsigned common = (a == 3 || b == 3) ? 3 : (a < b ? a : b);
        map |= (uint16_t)(common << shift);
    }
    return map;
}


// UNI_BSS_INFO_BSS_COLOR (tag 4, struct bss_info_uni_bss_color, mt76_connac_mcu.h:1700-1706):
// tag/len + enable + bss_color + rsv[2] == 8 bytes. Linux sends it for every HE BSS
// (mt7925_mcu_bss_color_tlv(), mt7925/mcu.c:3018-3031).
constexpr uint8_t MTK_HE_BSS_COLOR_TLV_LEN = 8;

// The AP's BSS Color Information byte (HE Operation opBody[4]) is bits 0..5 = colour, bit 7 = "colour disabled".
// An AP that hit a colour collision turns the feature OFF but *keeps* the colour value, so deriving "enabled"
// from "colour != 0" programmed a colour the AP had already abandoned. Mirrors mac80211's he_bss_color.enabled,
// which comes from IEEE80211_HE_OPERATION_BSS_COLOR_DISABLED (bit 7 of the same byte).
static constexpr uint8_t MTK_HE_BSS_COLOR_DISABLED = 0x80;

// Returns whether colour should be advertised as enabled; writes the 6-bit colour into *color.
static inline bool mtkHeBssColor(uint8_t colorByte, uint8_t *color)
{
    *color = (uint8_t)(colorByte & 0x3f);
    return (*color != 0) && ((colorByte & MTK_HE_BSS_COLOR_DISABLED) == 0);
}

// STA_REC_PHY.phy_type. The base differs by band and getting it wrong is not cosmetic: 2.4 GHz is
// HR_DSSS|ERP (bits 0,1) while 5 GHz is OFDM (bit 3), per Linux mt76_connac_mcu.c:873 (2 GHz) / :884 (5 GHz)
// with the indices at mt76_connac_mcu.h:985-994. Sending OFDM on 2.4 GHz tells firmware the peer has no CCK.
static inline uint8_t mtkHeStaPhyType(uint8_t tgtCh, bool ht, bool vht, bool he)
{
    uint8_t mode = tgtCh > 14 ? (uint8_t)(1u << 3) : (uint8_t)((1u << 0) | (1u << 1));
    if (ht) mode |= 1u << 4;
    if (vht) mode |= 1u << 5;
    if (he) mode |= 1u << 6;
    return mode;
}

static inline void mtkHeBuildBssColor(uint8_t *t, bool enable, uint8_t color) {
    t[4] = enable ? 1 : 0;
    t[5] = enable ? color : 0;
    t[6] = 0;
    t[7] = 0;
}

static inline void mtkHeBuildBssHe(uint8_t *t, uint16_t txMcs80, uint16_t txMcs160) {
    mtkHePut16(t + 4, 1023);        // DEFAULT_HE_DURATION_RTS_THRES
    t[6] = 4;                       // DEFAULT_HE_PE_DURATION
    t[7] = 0;                       // su_disable
    mtkHePut16(t + 8, txMcs80);
    mtkHePut16(t + 10, txMcs160);
    mtkHePut16(t + 12, 0);          // 80+80 is not used
    mtkHePut16(t + 14, 0);          // rsv[2]
}

// One HE-MCS-And-NSS map from the peer's HE Capabilities body, or "not supported" when the body is
// too short to carry it. The body layout is fixed by 802.11: ExtID 0, MAC 1..6, PHY 7..17, then the
// maps (rx_80 18..19, tx_80 20..21, rx_160 22..23, tx_160 24..25, rx_80p80 26..27, tx_80p80 28..29).
// A truncated body must read as absent, not as the capture buffer's zero fill: zero means "MCS 0-7 on
// stream 1", i.e. a real capability the AP never advertised.
static inline uint16_t mtkHePeerMap(const uint8_t *capBody, uint8_t capLen, uint8_t off) {
    if (capLen < (uint8_t)(off + 2)) return MTK_HE_MCS_NONE;
    return mtkIeLe16u(capBody + off);
}

// STA_REC_HE_V2 (tag 0x19). The peer's own capability bytes: our peer is the AP, so capBody/capLen are
// the body captured from its HE Capabilities element (ExtID first).
//
// mac80211 intersects the peer RX map with local TX before mt76 writes the STA record.
// Below 160 MHz the two unused firmware slots stay zero. At 160 MHz PHY byte 0 must
// identify contiguous 160 before offsets 22..23 can be interpreted as its RX map.
static inline void mtkHeBuildStaHeV2(uint8_t *t, const uint8_t *capBody, uint8_t capLen, bool link160, bool local160) {
    if (!t) return;
    const bool hasFixed = capBody && capLen >= MTK_HE_FIXED;
    if (hasFixed) {
        memcpy(t + 4, capBody + 1, 6);
        memcpy(t + 10, capBody + 7, 11);
        t[10] &= (uint8_t)~MTK_HE_CAP_PHY0_80P80_IN_5G;
        if (!local160) t[10] &= (uint8_t)~MTK_HE_CAP_PHY0_160_IN_5G;
    } else {
        memset(t + 4, 0, 17);
    }
    t[21] = 2;                          // NOMINAL_PKT_PADDING_16US
    const uint16_t rx80 = hasFixed ? mtkHePeerMap(capBody, capLen, 18) : MTK_HE_MCS_NONE;
    const bool has160 = local160 && hasFixed && (capBody[7] & MTK_HE_CAP_PHY0_160_IN_5G);
    const uint16_t rx160 = has160 ? mtkHePeerMap(capBody, capLen, 22) : MTK_HE_MCS_NONE;
    mtkHePut16(t + 22, mtkHeIntersectMcs(rx80, MTK_HE_MCS_2SS_0_11));
    mtkHePut16(t + 24, link160 ? mtkHeIntersectMcs(rx160, MTK_HE_MCS_2SS_0_11) : 0);
    mtkHePut16(t + 26, 0);             // The device does not use 80+80.
}

// ---------------------------------------------------------------------------
// The over-the-air HE Capabilities element we put in our own Association Request.
//
// Body layout: ExtID (1) + MAC (6) + PHY (11) + HE-MCS-And-NSS (4 or 8) + PPE (0 or more).
// The MCS field is 4 bytes, +4 when PHY byte 0 bit 3 (160 MHz in 5 GHz) is set, +4 more for
// 80+80. The old code always wrote 12 MCS bytes and claimed length 30 even when the 160 bit was
// clear; an AP parses length 30 as 4 MCS bytes plus 8 bytes of PPE/garbage. Length is now derived
// from the bits actually set.
//
// Every optional bit is 0 except the ones listed below. "0" does not mean the hardware cannot do
// it; it means this driver has not implemented the protocol behaviour that the bit promises.
//
// Default HE MAC Capabilities = 01 00 00 10 00 00
//   [0] bit0 HTC HE: set. HE support requires the HE variant of the HT Control field; the
//       firmware consumes A-Control for every HE frame. Linux sets it unconditionally
//       (mt7925/main.c:36) and the standard expects it from any HE STA.
//   [3] bits 4:3 carry the previously advertised maximum A-MPDU length exponent extension 2.
//       The firmware OMI experiment can enable bit 1 independently. The default leaves it clear.
//   [4] The advertised A-MSDU-in-A-MPDU capability and RX BA policy remain separate
//       from our HT/VHT maximum receive length. QTP and flexible TWT are clear.
//
// HE PHY Capabilities = (band/width dependent) 60 0c 00 00 00 80 00 00 00 00
//   [0] channel width: 40 MHz in 2.4 GHz, or 40/80 MHz (+160 MHz only when we actually joined at
//       160) in 5 GHz. mtkSelectBw() is what decides the width, so these bits follow the link.
//   [1] bit6 HE LTF / 0.8 us GI and bit5 LDPC coding in payload: set. The HT Capabilities element this driver already sends
//       advertises LDPC (MtkJoin.cpp:580), and HE LDPC is the same channel-coding engine; leaving
//       it clear while claiming HT LDPC would understate the link for no reason. Linux sets it for
//       this chip (mt7925/main.c:49-50).
//   [2] bits2/3 STBC TX/RX under 80 MHz: set. HT Capabilities already advertises both TX and RX
//       STBC (MtkJoin.cpp:580: 0x0040 TX STBC, 0x0020 RX STBC), and the vendor table sets both
//       (mt7925/main.c:51-56). STBC above 80 MHz stays 0, so a 160 MHz link cannot use it.
//   [6] bit7 PPE Thresholds present: set, with the vendor receiver table appended (see below).
//   Everything else: preamble puncturing, device class A, NDP 4x LTF, UL MU, DCM, SU/MU
//       beamforming and sounding feedback, 1024-QAM on small RUs, ER SU, midambles, ... are 0.
//       Each of those requires MAC behaviour (sounding, trigger responses, OMI/TWT, ...) that this
//       driver does not implement, so the AP must not assume it.
//
// PPE Thresholds. The field is our receiver declaration, not an echo of the AP's. For 2 spatial
// streams the vendor driver's mt76_connac_gen_ppe_thresh() produces:
//   5 GHz : header 0x79 (NSS-1 = 1, RU mask 0xf) + 1c c7 71 1c c7 71  -> 7 bytes
//   2.4 GHz: header 0x19 (NSS-1 = 1, RU mask 0x3) + 1c c7 71           -> 4 bytes
// The 0x1c/0xc7/0x71 table is mt76's, used for the same MT792x firmware; a real mt7925 client on
// the test AP sends the 5 GHz bytes verbatim. If the field is present but too short the AP drops
// our HE capability entirely, so size and header are derived from one function and asserted.
// If the PPE bit is ever cleared, PHY byte 9 must instead carry nominal packet padding 16 us.

// Highest MCS the peer supports for `nss` streams, or 0 when that stream count is unsupported.
static inline uint8_t mtkHeMaxMcs(uint16_t map, uint8_t nss) {
    if (nss < 1 || nss > 8) return 0;
    switch ((map >> ((nss - 1) * 2)) & 3) {
        case 0: return 7;
        case 1: return 9;
        case 2: return 11;
        default: return 0;
    }
}

// Pick the widest NSS the AP's HE map actually supports, capped at `want`. Returns 0 when even one stream is
// marked unsupported. Needed because the HE map and the HT/VHT maps can disagree: an AP can advertise 2 SS in
// HT/VHT while marking its HE 2-stream subfield 3 (= not supported) and supporting only 1 SS with HE. Taking the
// HT/VHT NSS at face value made the HE ceiling come back as 0, which then fell through to the VHT branch and
// reported 2 SS MCS9 instead of the HE 1 SS MCS11 the link was actually running.
static inline uint8_t mtkHeBestNss(uint16_t map, uint8_t want)
{
    uint8_t n = want < 1 ? 1 : (want > 2 ? 2 : want);
    if (mtkHeMaxMcs(map, n)) return n;
    if (n > 1 && mtkHeMaxMcs(map, 1)) return 1;
    return 0;
}

// Whether this association attempt should run with HE. With mtkhe=1 the attempts alternate HE-on / HE-off, so a
// single boot cannot leave the machine without Wi-Fi: if the HE attempt does not complete, the retry goes out
// HE-off and the link comes up on the path that already worked. This is a FALLBACK MECHANISM, not a controlled
// experiment: the two attempts differ in more than HE (heAttempts, the supplicant state, retry timing and the
// target's own state all move), so the alternation must not be read as a single-variable A/B on the same AP, and
// no causal claim about HE may be based on it.
static inline bool mtkHeAttemptOn(uint32_t attempt)
{
    return (attempt & 1u) != 0;
}

constexpr uint8_t MTK_HE_ELEM_ID = 255;
constexpr uint8_t MTK_HE_EXT_CAP = 35;
// Linux IEEE80211_HE_PHY_CAP0_CHANNEL_WIDTH_SET_* (bit zero is reserved).
constexpr uint8_t MTK_HE_CAP_PHY0_40_IN_2G = 0x02;
constexpr uint8_t MTK_HE_CAP_PHY0_40_80_IN_5G = 0x04;
constexpr uint8_t MTK_HE_CAP_PHY1_LDPC = 0x20;
// HE PHY Capabilities byte 1 bit 6: "HE LTF and GI for HE PPDUs, 0.8 us". Verified against the Linux
// definition (include/linux/ieee80211.h v6.6: IEEE80211_HE_PHY_CAP1_HE_LTF_AND_GI_FOR_HE_PPDUS_0_8US = 0x40)
// rather than inferred: advertising a GI we cannot use would let an AP schedule a PPDU the link cannot decode.
constexpr uint8_t MTK_HE_CAP_PHY1_GI_080 = 0x40;
constexpr uint8_t MTK_HE_CAP_PHY2_NDP_4LTF_32GI = 0x02;
constexpr uint8_t MTK_HE_CAP_PHY2_STBC_TX_80 = 0x04;
constexpr uint8_t MTK_HE_CAP_PHY2_STBC_RX_80 = 0x08;
constexpr uint8_t MTK_HE_CAP_PHY3_SU_BEAMFORMER = 0x80;
constexpr uint8_t MTK_HE_CAP_PHY4_SU_BEAMFORMEE = 0x01;
constexpr uint8_t MTK_HE_CAP_PHY4_BFEE_STS_4_UNDER_80 = 0x0c;
constexpr uint8_t MTK_HE_CAP_PHY4_BFEE_STS_4_ABOVE_80 = 0x60;
constexpr uint8_t MTK_HE_CAP_PHY6_CODEBOOK_42_SU = 0x01;
constexpr uint8_t MTK_HE_CAP_PHY6_PPE_PRESENT = 0x80;

// HE PHY Capabilities byte 1, bit 6: the AP supports a 0.8 us guard interval for HE PPDUs. Layout used here is
// body[0] = ExtID (35), body[1..6] = MAC capabilities, body[7] = PHY[0], body[8] = PHY[1]. Returns false unless a
// long enough HE Capabilities element was captured, so a short/garbage element never claims GI support.
static inline bool mtkHePeerGi080(const MtkHeIes &he) {
    return he.capSeen && he.capLen >= 9 && (he.capBody[8] & MTK_HE_CAP_PHY1_GI_080) != 0;
}
constexpr uint8_t MTK_HE_CAP_MAC0_HTC = 0x01;
constexpr uint8_t MTK_HE_CAP_MAC3_OMI_CONTROL = 0x02;
constexpr uint8_t MTK_HE_CAP_MAC4_AMSDU_IN_AMPDU = 0x40;
constexpr uint8_t MTK_HE_CAP_MAC3_MAX_AMPDU_EXP_EXT_2 = 0x10;
constexpr bool MTK_HE_NO_OMI_DEFAULT = true;
// Largest element this builder can emit: id + len + 18 fixed + 8 MCS + 7 PPE = 35 bytes.
constexpr uint32_t MTK_HE_CAP_IE_MAX = 2 + MTK_HE_FIXED + 8 + 7;

// Whether the captured HE Capabilities describe a usable 160 MHz link on this chip: the body must really
// contain both 160 MHz maps (26 bytes; a 22-byte body ends at tx_mcs_80), PHY byte 0 must advertise 160 MHz
// in 5 GHz, and each direction must support at least one stream (mtkHeBestNss is bounded at our two).
// A VHT-only 160 decision must not become HE160: firmware would program a 160 MHz BSS with a peer map the AP
// never sent. Failing here keeps the VHT80 fallback, because mtkSelectBw() also requires this answer.
static inline bool mtkHe160Usable(const MtkHeIes &he) {
    if (!he.capSeen || he.capLen < 26) return false;
    if ((he.capBody[7] & MTK_HE_CAP_PHY0_160_IN_5G) == 0) return false;
    return mtkHeBestNss(mtkHePeerMap(he.capBody, he.capLen, 22), 2) != 0 &&
           mtkHeBestNss(mtkHePeerMap(he.capBody, he.capLen, 24), 2) != 0;
}

// The AP's retained rx_160 map (body [22..23]), or MTK_HE_MCS_NONE when the AP did not describe a
// usable 160 MHz peer RX side. Reuses mtkHe160Usable(): body >= 26 bytes, the PHY0 160-in-5G bit, and
// a usable stream in both rx_160 and tx_160. 0x0000 is a real map (all eight streams, MCS 0-7); only
// 0xffff (every subfield 3) means "not supported", so it must never be used as the missing sentinel.
static inline uint16_t mtkHeRxMcs160(const MtkHeIes &he) {
    if (!mtkHe160Usable(he)) return MTK_HE_MCS_NONE;
    return mtkHePeerMap(he.capBody, he.capLen, 22);
}

// Receive MCS/NSS map for <= 80 MHz, with the same length guard the parser uses. Kept here so the
// guard is testable without hardware; MtkIe.hpp uses the identical expression.
static inline uint16_t mtkHeRxMcs80(const MtkHeIes &he) {
    return (he.capSeen && he.capLen >= 20) ? (uint16_t)(he.capBody[18] | ((uint16_t)he.capBody[19] << 8)) : 0;
}

// Number of HE-MCS-And-NSS bytes implied by PHY byte 0.
static inline uint8_t mtkHeMcsNssLen(uint8_t phy0) {
    uint8_t n = 4;
    if (phy0 & MTK_HE_CAP_PHY0_160_IN_5G) n += 4;
    if (phy0 & MTK_HE_CAP_PHY0_80P80_IN_5G) n += 4;
    return n;
}

// PPE Thresholds size in bytes for `nss` streams: 7 header bits + 6 bits per (RU, NSS) pair.
// Matches IEEE80211's ieee80211_he_ppe_size() and the ppet_size that mt76 computes.
static inline uint8_t mtkHePpeSize(uint8_t nss, bool band5g) {
    if (nss < 1 || nss > 8) return 0;
    uint16_t pairs = (uint16_t)(band5g ? 4 : 2) * nss;
    return (uint8_t)((7 + pairs * 6 + 7) / 8);
}

// Writes the PPE field (header included) and returns its size, or 0 for an invalid NSS.
// The 0x1c/0xc7/0x71 sequence is mt76_connac_gen_ppe_thresh()'s table; the final byte is masked
// exactly as mt76 does it so the two implementations stay byte-identical.
static inline uint8_t mtkHeBuildPpe(uint8_t *p, uint8_t nss, bool band5g) {
    static const uint8_t table[3] = {0x1c, 0xc7, 0x71};
    const uint8_t size = mtkHePpeSize(nss, band5g);
    if (!size) return 0;
    const uint8_t ru = band5g ? 0x0f : 0x03;
    p[0] = (uint8_t)(((nss - 1) & 0x07) | (uint8_t)(ru << 3));
    const uint16_t payloadBits = (uint16_t)((band5g ? 4 : 2) * nss * 6);
    for (uint8_t i = 0; i + 1 < size; i++) p[i + 1] = table[i % 3];
    const uint8_t used = (uint8_t)((payloadBits - 1) % 8);
    p[size - 1] = (uint8_t)(table[(size - 2) % 3] & (0xffu >> (8 - used)));
    return size;
}

// Writes the whole element and returns its length, so the caller can just advance its pointer.
// The mandatory <=80 map also describes 20 MHz. This builder uses a zero mcs160 argument to omit the optional field.
static inline uint32_t mtkHeBuildCapIe(uint8_t *p, bool band5g, uint16_t mcs80, uint16_t mcs160, bool w20 = false,
                                        bool adv160 = false, bool ruMap = false, bool noOmi = MTK_HE_NO_OMI_DEFAULT,
                                        bool disableRxStbc80 = false, bool suBfee = false) {
    if (!band5g || w20) mcs160 = 0;
    uint8_t phy0 = w20 ? 0 : (band5g ? (uint8_t)(MTK_HE_CAP_PHY0_40_80_IN_5G |
                                            (mcs160 ? MTK_HE_CAP_PHY0_160_IN_5G : 0))
                                : MTK_HE_CAP_PHY0_40_IN_2G);
    if (band5g && !w20 && (adv160 || ruMap)) phy0 |= 0x40;   // d315/d318: RU mapping in 5 GHz
    const uint8_t mcsLen = mtkHeMcsNssLen(phy0);
    // The 5 GHz MT7927 HE80 profile uses both receive streams with RX STBC disabled.
    const bool noRxStbc = disableRxStbc80 && band5g && !w20 && !mcs160;
    const uint8_t rxNss = 2;
    const uint8_t ppeLen = mtkHePpeSize(rxNss, band5g);
    const uint8_t bodyLen = (uint8_t)(MTK_HE_FIXED + mcsLen + ppeLen);

    memset(p, 0, 2 + bodyLen);
    p[0] = MTK_HE_ELEM_ID;
    p[1] = bodyLen;
    p[2] = MTK_HE_EXT_CAP;
    p[3] = MTK_HE_CAP_MAC0_HTC;     // MAC [0]
    p[6] = MTK_HE_CAP_MAC3_MAX_AMPDU_EXP_EXT_2;
    if (!noOmi) p[6] |= MTK_HE_CAP_MAC3_OMI_CONTROL;
    // PHY capabilities start at p[9]. p[3..8] are the six MAC bytes, so writing PHY [0] at p[10]
    // (as this builder used to) shifts every PHY byte by one and leaves a false zero at p[9].
    p[9] = phy0;
    p[10] = MTK_HE_CAP_PHY1_LDPC | MTK_HE_CAP_PHY1_GI_080;
    p[11] = MTK_HE_CAP_PHY2_STBC_TX_80 | (noRxStbc ? 0 : MTK_HE_CAP_PHY2_STBC_RX_80);
    p[15] = MTK_HE_CAP_PHY6_PPE_PRESENT;
    if (suBfee && band5g && !w20) {
        p[11] |= MTK_HE_CAP_PHY2_NDP_4LTF_32GI;
        p[13] |= MTK_HE_CAP_PHY4_SU_BEAMFORMEE | MTK_HE_CAP_PHY4_BFEE_STS_4_UNDER_80;
        if (mcs160) p[13] |= MTK_HE_CAP_PHY4_BFEE_STS_4_ABOVE_80;
        p[15] |= MTK_HE_CAP_PHY6_CODEBOOK_42_SU;
    }

    uint8_t *m = p + 20;             // first byte after the 18-byte fixed body (p[2..19])
    mtkHePut16(m + 0, mcs80);        // Rx HE-MCS/NSS, <= 80 MHz
    mtkHePut16(m + 2, mcs80);        // Tx HE-MCS/NSS, <= 80 MHz
    if (mcsLen == 8) {
        mtkHePut16(m + 4, mcs160);   // Rx HE-MCS/NSS, 160 MHz
        mtkHePut16(m + 6, mcs160);   // Tx HE-MCS/NSS, 160 MHz
    }
    mtkHeBuildPpe(p + 20 + mcsLen, rxNss, band5g);
    return (uint32_t)(2 + bodyLen);
}
