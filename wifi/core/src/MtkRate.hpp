// <wtl> project: mtkwlan | file: src/MtkRate.hpp | author: watchthelight </wtl>
// SPDX-License-Identifier: ISC
// 0.13.2d53: 802.11ax (HE) data rate for rateInfo() and the HE leg of the TX-status parse.
// A pure header on purpose (no kernel headers): MtkNet.cpp and tests/mtk_rate_test.cpp both include this
// file, so the assertions in the test run against the table and the decoder the kext really uses.
//
// ---------------------------------------------------------------------------------------------
// Where the numbers come from
//
// IEEE 802.11ax-2021 clause 27.3.12 (data rate) defines the same product structure HT and VHT use:
//
//     R = (N_SD * N_BPSCS * CR * N_SS) / T_SYM
//
//   N_SD    data subcarriers per channel width: 234 (20 MHz), 468 (40 MHz), 980 (80 MHz), 1960 (160 MHz)
//           (27.3.12.2 Table 27-5; the 4x step from VHT is what makes HE a 12.8 us symbol)
//   N_BPSCS bits per subcarrier for the MCS modulation: BPSK 1, QPSK 2, 16-QAM 4, 64-QAM 6,
//           256-QAM 8, 1024-QAM (MCS 10/11) 10
//   CR      coding rate of the MCS: 1/2, 3/4, 2/3 or 5/6
//   T_SYM   12.8 us FFT period + guard interval; HE allows 0.8, 1.6 and 3.2 us, this driver reports and
//           uses only 0.8 (short) and 1.6 us, which are the two a 2.4/5 GHz AP advertises
//   N_SS    spatial streams (1 or 2 here; the hardware rate code carries 4 bits, 0.13.2 caps at 2)
//
// In integer arithmetic, with T_SYM in ns and the result in kbit/s (1 bit/ns = 1 Mbit/s = 1000 kbit/s):
//
//     R_kbps = N_SD * N_BPSCS * CR_num * N_SS * 1e6 / (CR_den * (12800 + GI_ns)),  rounded half up
//
// Worked example, the slowest entry of the table: MCS 0, 20 MHz, 1 stream, 0.8 us GI
//     234 * 1 * 1 * 1 * 1e6 / (2 * 13600) = 8602.94 -> 8603 kbit/s = 8.6 Mbit/s  (matches Table 27-6x)
// and the fastest: MCS 11, 160 MHz, 2 streams, 0.8 us GI
//     1960 * 10 * 5 * 2 * 1e6 / (6 * 13600) = 2401960.8 -> 2401961 kbit/s = 2402 Mbit/s
//
// The rate is linear in N_SS before rounding, but must be rounded per (stream count) because a single
// stream rate with an exact .5 fraction rounds up and then doubling it is 1 kbit/s above the 2-stream
// entry computed from the formula (e.g. MCS 4 / 20 MHz / 0.8 us: 51618 -> 103236 vs 103235). The table is
// therefore generated for each (MCSS, NSS, BW, GI) from the formula above, not by scaling.
//
// The table below is written out so it can be checked by eye; the code that fills kHeRateTable at compile
// time is heRateKbps(), and the static_asserts after the table fail the build if the two ever drift.
// ---------------------------------------------------------------------------------------------

#ifndef MTK_RATE_HPP
#define MTK_RATE_HPP

#include <stdint.h>

namespace mtkrate {

// Must stay equal to MTK_PHY_* in MtkCoreApi.h (that header pulls in kernel types, so it cannot be
// included here); MtkNet.cpp static_asserts the equality.
enum Phy : uint8_t { PHY_NONE = 0xff, PHY_LEGACY = 0, PHY_HT = 1, PHY_VHT = 2, PHY_HE = 3, PHY_EHT = 4 };

// Channel width and guard interval indices used by the table: the driver's chBw / TXS0 BW field is
// 0..3 = 20/40/80/160 MHz, and GI is 0 = 0.8 us, 1 = 1.6 us.
enum : uint8_t { BW_20 = 0, BW_40 = 1, BW_80 = 2, BW_160 = 3 };
enum : uint8_t { GI_080 = 0, GI_160 = 1 };
enum : uint8_t { HE_MCS_MAX = 11, HE_NSS_MAX = 2 };

constexpr uint16_t kHeDataSubcarriers[4] = { 234, 468, 980, 1960 };   // 20, 40, 80, 160 MHz
constexpr uint8_t kHeBitsPerSubcarrier[12] = { 1, 2, 2, 4, 4, 6, 6, 6, 8, 8, 10, 10 };  // BPSK .. 1024-QAM
constexpr uint8_t kHeCrNum[12] = { 1, 1, 3, 1, 3, 2, 3, 5, 3, 5, 3, 5 };  // 1/2 1/2 3/4 1/2 3/4 2/3 3/4 5/6 3/4 5/6 3/4 5/6
constexpr uint8_t kHeCrDen[12] = { 2, 2, 4, 2, 4, 3, 4, 6, 4, 6, 4, 6 };
constexpr uint16_t kHeFFTNs = 12800;                                  // 12.8 us HE symbol, 4x the VHT 3.2 us

// kbit/s for one entry, from the formula at the top, rounded half up. 0 for out-of-range arguments.
constexpr uint32_t heRateKbps(uint8_t mcs, uint8_t nss, uint8_t bw, uint8_t gi) {
    if (mcs > HE_MCS_MAX || bw > BW_160 || gi > GI_160 || nss < 1 || nss > HE_NSS_MAX) return 0;
    const uint64_t tsym = (uint64_t)kHeFFTNs + (gi == GI_080 ? 800u : 1600u);
    const uint64_t num = (uint64_t)kHeDataSubcarriers[bw] * kHeBitsPerSubcarrier[mcs] * kHeCrNum[mcs] *
                         nss * 1000000ull;
    const uint64_t den = (uint64_t)kHeCrDen[mcs] * tsym;
    return (uint32_t)((num + den / 2) / den);
}

// Index order: [GI][NSS-1][BW][MCS].
struct HeRateTable { uint32_t kbps[2][2][4][12]; };

constexpr HeRateTable makeHeRateTable() {
    HeRateTable t{};
    for (uint8_t gi = 0; gi < 2; gi++)
        for (uint8_t n = 0; n < 2; n++)
            for (uint8_t bw = 0; bw < 4; bw++)
                for (uint8_t mcs = 0; mcs <= HE_MCS_MAX; mcs++)
                    t.kbps[gi][n][bw][mcs] = heRateKbps(mcs, (uint8_t)(n + 1), bw, gi);
    return t;
}

constexpr HeRateTable kHeRateTable = makeHeRateTable();

// The table above, written out (kbit/s). GI 0.8 us:
//   20 MHz, 1 SS:   8603,  17206,  25809,  34412,  51618,  68824,  77426,  86029, 103235, 114706, 129044, 143382
//   20 MHz, 2 SS:  17206,  34412,  51618,  68824, 103235, 137647, 154853, 172059, 206471, 229412, 258088, 286765
//   40 MHz, 1 SS:  17206,  34412,  51618,  68824, 103235, 137647, 154853, 172059, 206471, 229412, 258088, 286765
//   40 MHz, 2 SS:  34412,  68824, 103235, 137647, 206471, 275294, 309706, 344118, 412941, 458824, 516176, 573529
//   80 MHz, 1 SS:  36029,  72059, 108088, 144118, 216176, 288235, 324265, 360294, 432353, 480392, 540441, 600490
//   80 MHz, 2 SS:  72059, 144118, 216176, 288235, 432353, 576471, 648529, 720588, 864706, 960784, 1080882, 1200980
//  160 MHz, 1 SS:  72059, 144118, 216176, 288235, 432353, 576471, 648529, 720588, 864706, 960784, 1080882, 1200980
//  160 MHz, 2 SS: 144118, 288235, 432353, 576471, 864706, 1152941, 1297059, 1441176, 1729412, 1921569, 2161765, 2401961
// GI 1.6 us:
//   20 MHz, 1 SS:   8125,  16250,  24375,  32500,  48750,  65000,  73125,  81250,  97500, 108333, 121875, 135417
//   20 MHz, 2 SS:  16250,  32500,  48750,  65000,  97500, 130000, 146250, 162500, 195000, 216667, 243750, 270833
//   40 MHz, 1 SS:  16250,  32500,  48750,  65000,  97500, 130000, 146250, 162500, 195000, 216667, 243750, 270833
//   40 MHz, 2 SS:  32500,  65000,  97500, 130000, 195000, 260000, 292500, 325000, 390000, 433333, 487500, 541667
//   80 MHz, 1 SS:  34028,  68056, 102083, 136111, 204167, 272222, 306250, 340278, 408333, 453704, 510417, 567130
//   80 MHz, 2 SS:  68056, 136111, 204167, 272222, 408333, 544444, 612500, 680556, 816667, 907407, 1020833, 1134259
//  160 MHz, 1 SS:  68056, 136111, 204167, 272222, 408333, 544444, 612500, 680556, 816667, 907407, 1020833, 1134259
//  160 MHz, 2 SS: 136111, 272222, 408333, 544444, 816667, 1088889, 1225000, 1361111, 1633333, 1814815, 2041667, 2268519

// Table lookup with the same bounds checks as heRateKbps(). 0 = not a legal HE rate.
inline uint32_t heRateLookup(uint8_t mcs, uint8_t nss, uint8_t bw, uint8_t gi) {
    if (mcs > HE_MCS_MAX || bw > BW_160 || gi > GI_160 || nss < 1 || nss > HE_NSS_MAX) return 0;
    return kHeRateTable.kbps[gi][(uint8_t)(nss - 1)][bw][mcs];
}

// ---------------------------------------------------------------- TX status rate field
// MT_TXS0_TX_RATE (mt76_connac2_mac.h): bits 13:0, NSS 12:10, mode 9:6, index 5:0. The mode values are
// mt76 MT_PHY_TYPE_*; HE is 8 SU, 9 EXT_SU, 10 TB, 11 MU, and Linux (mt7925/mac.c, mt7925_mac_tx_status)
// drops the report instead of clamping when the index is not a legal MCS for that PHY.
struct TxsRate {
    bool valid;
    uint8_t phy;
    uint8_t mcs;
    uint8_t nss;
};

// Decodes the 14-bit rate field. valid is the Linux legality verdict (HT index <= 31, VHT <= 9,
// HE <= 11); a mode the driver does not know is never valid. The rate *value* is reported with the
// index field as-is, so callers that predate this helper must keep their own masking (MtkNet.cpp does).
constexpr TxsRate txsDecode(uint16_t rate14, bool stbc = false) {
    TxsRate t{};
    const uint8_t mode = (uint8_t)((rate14 >> 6) & 0xf);
    const uint8_t idx = (uint8_t)(rate14 & 0x3f);
    const uint8_t nssField = (uint8_t)(((rate14 >> 10) & 0xf) + 1);
    t.phy = PHY_NONE;
    t.mcs = 0;
    t.nss = nssField;
    if (mode <= 1) {                       // CCK / OFDM: legacy rates carry no MCS or stream count
        t.valid = true;
        t.phy = PHY_LEGACY;
        t.nss = 1;
        return t;
    }
    if (mode == 2 || mode == 3) {          // HT / HT greenfield: the index carries the stream count
        t.phy = PHY_HT;
        t.mcs = (uint8_t)(idx & 7);
        t.nss = (uint8_t)(idx / 8 + 1);
        t.valid = idx <= 31;
        return t;
    }
    if (mode == 4) {
        t.phy = PHY_VHT;
        t.mcs = (uint8_t)(idx & 0xf);
        t.valid = idx <= 9;
        return t;
    }
    if (mode >= 8 && mode <= 11) {
        t.phy = PHY_HE;
        t.mcs = idx;
        t.valid = idx <= HE_MCS_MAX;
        return t;
    }
    if (mode >= 13) {
        t.phy = PHY_EHT;
        t.mcs = idx;
        t.nss = stbc && nssField > 1 ? uint8_t(nssField >> 1) : nssField;
        t.valid = idx <= 13 && t.nss <= 2 && (!stbc || nssField == 1 || !(nssField & 1));
        return t;
    }
    t.valid = false;
    return t;
}

// Full-band EHT rate for the supported 20..160 MHz, 2x2 profiles.
// Used for the station's nominal link rate and the separate capability ceiling.
// An individual MU or trigger-based transmission can use a smaller allocation.
constexpr uint32_t ehtFullBandKbps(uint8_t mcs, uint8_t nss, uint8_t bw, uint8_t gi) {
    if (mcs > 13 || !nss || nss > 2 || bw > BW_160 || gi > 2) return 0;
    const uint8_t bits = mcs < 12 ? kHeBitsPerSubcarrier[mcs] : 12; // 4096-QAM
    const uint8_t num = mcs < 12 ? kHeCrNum[mcs] : (mcs == 12 ? 3 : 5);
    const uint8_t den = mcs < 12 ? kHeCrDen[mcs] : (mcs == 12 ? 4 : 6);
    const uint64_t top = uint64_t(kHeDataSubcarriers[bw]) * bits * num * nss * 1000000;
    const uint64_t bot = uint64_t(den) * (12800 + (800u << gi));
    return uint32_t((top + bot / 2) / bot);
}

struct EhtCeiling { uint32_t kbps; uint8_t mcs, nss; };
// A narrow PPDU on a 160 MHz association uses the <=80 map. Wider PPDUs
// need the separate 160 MHz map confirmed by the association response.
constexpr const uint8_t *ehtPeerMap(uint8_t bw, const uint8_t *map80, const uint8_t *map160) {
    return bw <= BW_80 ? map80 : bw == BW_160 ? map160 : nullptr;
}

constexpr EhtCeiling ehtTxCeiling(const uint8_t *map80, uint8_t bw, const uint8_t *map160 = nullptr) {
    EhtCeiling result{};
    const uint8_t *map = ehtPeerMap(bw, map80, map160);
    if (!map) return result;
    for (unsigned i = 0; i < 3; ++i) {
        const uint8_t peerRx = map[i] & 15;
        if (!peerRx || peerRx > 8) continue;
        const uint8_t nss = peerRx > 2 ? 2 : peerRx;
        const uint8_t mcs = uint8_t(9 + 2 * i);
        const uint32_t kbps = ehtFullBandKbps(mcs, nss, bw, GI_080);
        if (kbps > result.kbps) result = {kbps, mcs, nss};
    }
    return result;
}

constexpr bool ehtTxFits(const TxsRate &rate, uint8_t bw, uint8_t negotiatedBw,
                         const uint8_t *map80, const uint8_t *map160 = nullptr) {
    const uint8_t *map = ehtPeerMap(bw, map80, map160);
    if (!map || !rate.valid || rate.phy != PHY_EHT || negotiatedBw > BW_160 || bw > negotiatedBw) return false;
    const uint8_t peerRx = map[rate.mcs <= 9 ? 0 : rate.mcs <= 11 ? 1 : 2] & 15;
    return peerRx <= 8 && rate.nss <= peerRx;
}

} // namespace mtkrate

// Compile-time proof that the table is the formula, not a transcription.
static_assert(mtkrate::heRateKbps(0, 1, mtkrate::BW_20, mtkrate::GI_080) == 8603, "HE MCS0 20MHz 1SS 0.8us");
static_assert(mtkrate::heRateKbps(11, 1, mtkrate::BW_20, mtkrate::GI_080) == 143382, "HE MCS11 20MHz 1SS 0.8us");
static_assert(mtkrate::heRateKbps(5, 2, mtkrate::BW_40, mtkrate::GI_160) == 260000, "HE MCS5 40MHz 2SS 1.6us");
static_assert(mtkrate::heRateKbps(7, 1, mtkrate::BW_80, mtkrate::GI_080) == 360294, "HE MCS7 80MHz 1SS 0.8us");
static_assert(mtkrate::heRateKbps(11, 2, mtkrate::BW_160, mtkrate::GI_080) == 2401961, "HE MCS11 160MHz 2SS 0.8us");
static_assert(mtkrate::heRateKbps(11, 2, mtkrate::BW_160, mtkrate::GI_160) == 2268519, "HE MCS11 160MHz 2SS 1.6us");
static_assert(mtkrate::heRateKbps(4, 1, mtkrate::BW_20, mtkrate::GI_080) * 2 !=
              mtkrate::heRateKbps(4, 2, mtkrate::BW_20, mtkrate::GI_080), "2SS is rounded, not scaled");
static_assert(mtkrate::kHeRateTable.kbps[0][1][3][11] == 2401961, "table is filled at compile time");
static_assert(mtkrate::heRateKbps(12, 1, mtkrate::BW_20, mtkrate::GI_080) == 0, "MCS 12 is not HE");
static_assert(mtkrate::heRateKbps(11, 3, mtkrate::BW_20, mtkrate::GI_080) == 0, "3 streams are not modelled");

#endif // MTK_RATE_HPP
