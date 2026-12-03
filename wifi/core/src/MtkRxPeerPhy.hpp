// SPDX-License-Identifier: ISC
#pragma once
#include "MtkRxRate.hpp"

// Sample one in 64 eligible RX records per population. Never request additional firmware data.
// P-RXV word 0 contains TXBF and NSTS, word 2 mode/bandwidth/STBC and word 3 four RCPI bytes.
struct MtkRxPeerPhy {
    using Count = unsigned long long;
    Count seen = 0, sampled = 0, noVector = 0, lastEpoch = 0;
    Count chainCount[4] = {}, rcpiSum[4] = {};
    Count both01 = 0, weaker0 = 0, weaker1 = 0;
    Count phy[4] = {}, invalidRate = 0, he80Nsts[3] = {}, mcs[12] = {};
    Count he80TwoBf = 0, he80TwoStbc = 0, he80TwoLdpc = 0, lastValid = 0;

    static Count read(const Count &v) { return __atomic_load_n(&v, __ATOMIC_RELAXED); }
    static void add(Count &v, Count n = 1) { __atomic_fetch_add(&v, n, __ATOMIC_RELAXED); }
    static bool validRcpi(unsigned value) { return value > 0 && value <= 220; }

    void observe(const uint8_t *p, uint32_t len, uint32_t rxd1, Count epoch) {
        const Count index = __atomic_fetch_add(&seen, 1ULL, __ATOMIC_RELAXED);
        if (index % 64u) return;
        add(sampled);
        __atomic_store_n(&lastEpoch, epoch, __ATOMIC_RELAXED);
        const uint8_t *v = mtkRxPrxvGroup(p, len, rxd1);
        if (!v) { add(noVector); return; }

        for (unsigned i = 0; i < 4; ++i) {
            const unsigned rcpi = v[12 + i];
            if (!validRcpi(rcpi)) continue;
            add(chainCount[i]);
            add(rcpiSum[i], rcpi);
        }
        if (validRcpi(v[12]) && validRcpi(v[13])) {
            add(both01);
            if (v[12] + 20 <= v[13]) add(weaker0);
            if (v[13] + 20 <= v[12]) add(weaker1);
        }
        const uint32_t w0 = uint32_t(v[0]) | (uint32_t(v[1]) << 8);
        const uint32_t w2 = uint32_t(v[8]) | (uint32_t(v[9]) << 8);
        const MtkRxRate r = mtkRxRateDecode(w0, w2);
        const bool ht = r.mode == MTK_RXPHY_HT || r.mode == MTK_RXPHY_HT_GF;
        const bool he = mtkRxRateIsHe(r.mode);
        add(phy[ht ? 0 : r.mode == MTK_RXPHY_VHT ? 1 : he ? 2 : 3]);
        if (!he && !ht && r.mode != MTK_RXPHY_VHT) return;
        if (!r.valid || r.bw > 3) { add(invalidRate); return; }
        const Count last = (1ULL << 32) | (Count(r.mode) << 24) | (Count(r.mcs) << 16) |
                           (Count(r.bw) << 8) | r.nss;
        __atomic_store_n(&lastValid, last, __ATOMIC_RELAXED);
        if (!he || r.bw != 2) return;
        add(he80Nsts[r.nss == 1 ? 0 : r.nss == 2 ? 1 : 2]);
        if (r.nss != 2) return;
        add(mcs[r.mcs]);
        if (w0 & (1u << 11)) add(he80TwoBf);
        if (w0 & (1u << 12)) add(he80TwoLdpc);
        if ((w2 >> 9) & 3u) add(he80TwoStbc);
    }
};
