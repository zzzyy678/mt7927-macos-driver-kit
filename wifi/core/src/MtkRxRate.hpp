// P-RXV receive-rate decoding, extracted so the host tests can exercise the real thing.
//
// Why this exists: until now the driver read one field out of the P-RXV group -- the RCPI that becomes RSSI --
// and ignored the rest. That made "is HE actually arriving over the air?" unanswerable: the beacon says the AP
// supports HE, the association request says we do, and nothing in between proves a single HE frame was ever
// received. The P-RXV is where the hardware reports what it actually demodulated, so this decoder is the
// measurement instrument, not a feature.
//
// Field layout (mt76_connac3_mac.h:106-123, consumed by mt7925_mac_fill_rx_rate(), mt7925/mac.c:263-330):
//   rxv[0] bits  6:0  TX_RATE   -- 7 bits. The HE branch masks this with 0xf, so HE MCS is 0..15, not 0..11.
//   rxv[0] bits 10:7  NSTS      -- streams minus one
//   rxv[2] bits  2:0  FRAME_MODE-- bandwidth (0 = 20, 1 = 40, 2 = 80, 3 = 160 MHz)
//   rxv[2] bits  4:3  SHORT_GI
//   rxv[2] bits 10:9  STBC
//   rxv[2] bits 14:11 TX_MODE   -- PHY type, values per enum mt76_phy_type (mt76.h:335-347)
//   rxv[2] bit      5 DCM
//
// Note this is NOT the TXS layout: TXS packs the PHY type into a different place and uses a 4-bit MCS field,
// which is why HE decoding cannot be shared between the two directions.
#pragma once

#include <stdint.h>

// Optional MT7925/MT7927 RX groups precede P-RXV in the order 4, 1, 2.
static inline const uint8_t *mtkRxPrxvGroup(const uint8_t *p, uint32_t len, uint32_t rxd1) {
    if (!p || !(rxd1 & (1u << 18))) return nullptr;
    uint32_t off = 32;
    if (rxd1 & (1u << 19)) off += 16;
    if (rxd1 & (1u << 16)) off += 16;
    if (rxd1 & (1u << 17)) off += 16;
    return off + 16 <= len ? p + off : nullptr;
}

// enum mt76_phy_type (mt76.h:335-347). Only the values we can act on are named.
// Names are prefixed MTK_RXPHY_, not MTK_PHY_: MtkCoreApi.h already owns MTK_PHY_HT/VHT/HE for the *reported*
// link rate, and two different enumerators sharing a name cannot coexist in one translation unit.
enum MtkRxPhyType {
    MTK_RXPHY_CCK = 0,
    MTK_RXPHY_OFDM = 1,
    MTK_RXPHY_HT = 2,
    MTK_RXPHY_HT_GF = 3,
    MTK_RXPHY_VHT = 4,
    MTK_RXPHY_HE_SU = 8,
    MTK_RXPHY_HE_EXT_SU = 9,
    MTK_RXPHY_HE_TB = 10,
    MTK_RXPHY_HE_MU = 11,
    MTK_RXPHY_EHT_SU = 13, // MT6639 gen4m calls mode 13 EHT_ER
    MTK_RXPHY_EHT_TB = 14,
    MTK_RXPHY_EHT_MU = 15,
};

struct MtkRxRate {
    uint8_t mode = 0;   // MtkPhyType
    uint8_t mcs = 0;    // 0..15 for HE, 0..11 VHT, 0..31 HT
    uint8_t nss = 0;    // streams, already +1
    uint8_t gi = 0;     // short-GI index as reported
    uint8_t bw = 0;     // 0 = 20, 1 = 40, 2 = 80, 3 = 160 MHz
    bool dcm = false;
    bool valid = false; // false when the field combination is impossible for the mode
};

static inline uint32_t mtkRxBits(uint32_t v, unsigned hi, unsigned lo) {
    return (v >> lo) & ((1u << (hi - lo + 1)) - 1u);
}

static inline MtkRxRate mtkRxRateDecode(uint32_t rxv0, uint32_t rxv2) {
    MtkRxRate r;
    r.mode = (uint8_t)mtkRxBits(rxv2, 14, 11);
    r.nss = (uint8_t)(mtkRxBits(rxv0, 10, 7) + 1u);
    r.gi = (uint8_t)mtkRxBits(rxv2, 4, 3);
    r.bw = (uint8_t)mtkRxBits(rxv2, 2, 0);
    r.dcm = (rxv2 >> 5) & 1u;
    const uint32_t idx = mtkRxBits(rxv0, 6, 0);
    switch (r.mode) {
    case MTK_RXPHY_HT:
    case MTK_RXPHY_HT_GF:
        r.mcs = (uint8_t)idx;
        r.valid = idx <= 31;            // mt7925/mac.c:295-296 rejects anything above
        break;
    case MTK_RXPHY_VHT:
        r.mcs = (uint8_t)idx;
        r.valid = idx <= 11;            // :305-306
        break;
    case MTK_RXPHY_HE_SU:
    case MTK_RXPHY_HE_EXT_SU:
    case MTK_RXPHY_HE_TB:
    case MTK_RXPHY_HE_MU:
        // The HE branch masks to four bits and does *not* reject 12..15 (:309-319). Reporting a value above 11
        // as valid would be wrong -- HE MCS tops out at 11 -- so the frame is decoded but marked invalid, which
        // lets the caller count it separately instead of silently treating it as a clean HE frame.
        r.mcs = (uint8_t)(idx & 0xfu);
        r.valid = r.mcs <= 11;
        break;
    case MTK_RXPHY_EHT_SU:
    case MTK_RXPHY_EHT_TB:
    case MTK_RXPHY_EHT_MU:
        r.mcs = static_cast<uint8_t>(idx & 15);
        r.dcm = false;
        r.valid = r.mcs <= 13 && r.nss <= 2 && r.bw <= 4 && r.gi <= 2;
        break;
    default:
        r.mcs = (uint8_t)idx;
        r.valid = false;                // CCK/OFDM indices are table entries, not MCS numbers
        break;
    }
    return r;
}

static inline bool mtkRxRateIsHe(uint8_t mode) {
    return mode == MTK_RXPHY_HE_SU || mode == MTK_RXPHY_HE_EXT_SU || mode == MTK_RXPHY_HE_TB || mode == MTK_RXPHY_HE_MU;
}
