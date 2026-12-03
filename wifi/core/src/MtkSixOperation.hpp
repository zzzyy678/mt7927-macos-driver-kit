// SPDX-License-Identifier: ISC
#pragma once
#include "MtkHe.hpp"

// IEEE RF band in UNI channel lists. DBDC/BAND_IDX is a separate hardware index.
enum : uint8_t { MTK_RF_2G = 1, MTK_RF_5G = 2, MTK_RF_6G = 3 };

// Default-client envelopes. Keep EIRP by nominal transmit bandwidth and the
// tightest PSD over the advertised segments. All values are signed half dB.
struct MtkSixTpe {
    bool boundedRegulatory = false;
    int8_t psd = 127;
    int8_t eirp[4] = {127,127,127,127};
};

struct MtkSixOperation {
    uint8_t primary = 0, width = 0, center = 0, primary80 = 0;
    uint8_t regulatoryInfo = 0, minimumRate = 0, secondary80 = 0;
    int16_t clientPower = -128;
    MtkSixTpe tpe{};
    const char *powerError = nullptr; // public beacon TPE parse outcome
    uint32_t powerDomain = 0;
    uint64_t powerUntil = 0;
};

// mt792x_get_status_freq_info: the RX descriptor uses consecutive codes for
// 5955..7115 MHz. Check before narrowing the multiplication to a byte.
static inline uint8_t mtkSixRxPrimary(uint8_t encoded) {
    return encoded >= 181 && encoded <= 239 ? uint8_t(1 + 4 * (encoded - 181)) : 0;
}

// Channel 2 (5935 MHz) has no representation in this descriptor convention.
static inline uint8_t mtkSixCenter(uint8_t primary, uint8_t width) {
    if (!primary || primary > 233 || ((primary - 1) % 4) || width > 3) return 0;
    const unsigned count = 1u << width;
    const unsigned start = 1 + ((primary - 1) / (4 * count)) * (4 * count);
    if (start + 4 * (count - 1) > 233) return 0;
    return uint8_t(start + 2 * (count - 1));
}

static inline bool mtkSixOperation(const MtkHeIes &he, MtkSixOperation &out) {
    out = {};
    if (!he.opSeen || he.opLen < 7 || he.opBody[0] != 36 || !(he.opBody[3] & 2)) return false;
    const unsigned off = 7u + ((he.opBody[2] & 0x40) ? 3u : 0u) + ((he.opBody[2] & 0x80) ? 1u : 0u);
    if (he.opLen < off + 5) return false;
    const uint8_t *op = he.opBody + off;
    MtkSixOperation parsed{};
    parsed.primary = op[0];
    parsed.width = op[1] & 3;
    parsed.regulatoryInfo = (op[1] >> 3) & 15;
    parsed.minimumRate = op[4];
    const uint8_t ccfs0 = op[2], ccfs1 = op[3];
    parsed.primary80 = mtkSixCenter(parsed.primary, 2);
    if (parsed.width == 3) {
        if (!parsed.primary80 || ccfs0 != parsed.primary80) return false;
        const int delta = int(ccfs1) - ccfs0;
        if (delta == 8 || delta == -8) {
            parsed.center = mtkSixCenter(parsed.primary, 3);
            if (!parsed.center || ccfs1 != parsed.center) return false;
        } else {
            // mac80211 treats width=3 with CCFS1 absent as primary 80 only.
            // A noncontiguous secondary segment cannot enlarge our primary 80.
            if (ccfs1 && (ccfs1 < 7 || ccfs1 > 215 || (ccfs1 - 7) % 16 ||
                          (delta >= -16 && delta <= 16))) return false;
            parsed.width = 2;
            parsed.center = ccfs0;
            parsed.secondary80 = ccfs1;
        }
    } else {
        parsed.center = mtkSixCenter(parsed.primary, parsed.width);
        if (!parsed.center || ccfs0 != parsed.center || ccfs1) return false;
    }
    out = parsed;
    return true;
}

// Resolve the RF3-only ceiling; the safe-20 policy still applies to every band.
static inline uint8_t mtkSixWidthLimit(bool safe20, uint8_t legacyMax, bool legacy160, bool six160) {
    if (safe20) return 0;
    if (six160) return 3;
    return legacyMax == 3 && !legacy160 ? 2 : legacyMax;
}

// Apply the negotiated PHY/MCS limit to a previously validated 6 GHz operation.
static inline uint8_t mtkSixWidth(const MtkSixOperation &op, const MtkHeIes &he, uint8_t limit, bool allow160) {
    uint8_t width = op.width < limit ? op.width : limit;
    if (he.capLen < 22 || !(he.capBody[7] & MTK_HE_CAP_PHY0_40_80_IN_5G)) return 0;
    if (width == 3 && (!allow160 || !mtkHe160Usable(he))) width = 2;
    return width;
}

// 802.11's regulatory information distinguishes indoor SP (8, formerly 4)
// from LPI (0 or 3). The station capability below describes only LPI.
static inline bool mtkSixLpiOperation(const MtkSixOperation &op) {
    return op.regulatoryInfo == 0 || op.regulatoryInfo == 3;
}

// Country rules apply to every occupied 20 MHz subchannel, including those
// across the primary-80 boundary. Bit k represents channel 1+4*k.
// The caller supplies the current regulatory view for this AP power class.
static inline bool mtkSixChannelBlockAllowed(uint8_t primary, uint8_t width, uint64_t allowed) {
    const uint8_t center = mtkSixCenter(primary, width);
    if (!center) return false;
    const unsigned count = 1u << width;
    const unsigned first = (unsigned(center) - 2u * (count - 1) - 1) / 4;
    const uint64_t occupied = ((uint64_t(1) << count) - 1) << first;
    return (allowed & occupied) == occupied;
}
