// SPDX-License-Identifier: ISC
#pragma once
#include "MtkRxRate.hpp"
#include "MtkRate.hpp"

// Passive 5 and 6 GHz measurements. Call peerRx only for verified peer unicast IP on
// the home channel; count RX records, not unique PPDUs (A-MPDU can share RXV).
// mt76 mt7925/mac.c, mt76_connac3_mac.h and MediaTek gen4m nic/nic_rate.h.
struct MtkEhtObserve {
    using Count = unsigned long long;
    Count rx80 = 0, tx80 = 0, tx80Ack = 0;
    Count rx160 = 0, tx160 = 0, tx160Ack = 0;
    Count rx160TwoSampled = 0, rx160TwoBf = 0, rx160TwoMcs13 = 0;
    unsigned lastRx = 0; // mode, MCS, NSS, GI and PPDU width from the same peer data vector

    static Count read(const Count &value) {
        return __atomic_load_n(&value, __ATOMIC_RELAXED);
    }
    static bool eht(unsigned mode) {
        return mode >= 13 && mode <= 15; // Gen4m calls 13 EHT_ER; mt76 calls it EHT_SU.
    }

    void peerRx(const uint8_t *p, uint32_t len, uint32_t rxd1) {
        const uint8_t *v = mtkRxPrxvGroup(p, len, rxd1);
        if (!v) return;
        const unsigned word0 = v[0] | (unsigned(v[1]) << 8);
        const unsigned word2 = v[8] | (unsigned(v[9]) << 8);
        const MtkRxRate r = mtkRxRateDecode(word0, word2);
        // Only ordinary EHT MCS in the 2x2 target profile. EHT MCS 14/15
        // have special meanings and do not contribute to this proof.
        if (eht(r.mode) && r.valid)
            __atomic_store_n(&lastRx, unsigned(r.mode) << 16 | unsigned(r.mcs) << 12 |
                unsigned(r.nss) << 8 | unsigned(r.gi) << 4 | r.bw, __ATOMIC_RELAXED);
        if (eht(r.mode) && r.valid && (r.bw == mtkrate::BW_80 || r.bw == mtkrate::BW_160)) {
            const auto index = __atomic_fetch_add(r.bw == mtkrate::BW_80 ? &rx80 : &rx160, 1ULL, __ATOMIC_RELAXED);
            // P-RXV word 0 bit 11 is the transmitter beamformed flag. Count
            // one in 64 received 160 MHz records, including the unflagged ones.
            if (r.bw == mtkrate::BW_160 && !(index & 63) && r.nss == 2) {
                __atomic_fetch_add(&rx160TwoSampled, 1ULL, __ATOMIC_RELAXED);
                if (word0 & (1u << 11)) __atomic_fetch_add(&rx160TwoBf, 1ULL, __ATOMIC_RELAXED);
                if (r.mcs == 13) __atomic_fetch_add(&rx160TwoMcs13, 1ULL, __ATOMIC_RELAXED);
            }
        }
    }

    void peerTx(uint32_t word0, uint32_t word2, uint32_t word3, unsigned peerWcid) {
        // Format 0 is MPDU TXS and PID >= 3 is a tracked host report in mt76.
        // Aggregate/other formats and special packet IDs cannot attest to an acknowledged MPDU.
        const unsigned mode = (word0 >> 6) & 15;
        const unsigned rawBw = (word0 >> 29) & 7;
        const auto rate = mtkrate::txsDecode(uint16_t(word0 & 0x3fff), (word3 & (1u << 7)) != 0);
        if (((word0 >> 23) & 3) != 0 || ((word2 >> 16) & 0xfff) != peerWcid ||
            (word3 >> 24) < 3 || !eht(mode) || !rate.valid ||
            (rawBw != mtkrate::BW_80 && rawBw != mtkrate::BW_160))
            return;
        __atomic_fetch_add(rawBw == mtkrate::BW_80 ? &tx80 : &tx160, 1ULL, __ATOMIC_RELAXED);
        if (!(word0 & (7u << 16)))
            __atomic_fetch_add(rawBw == mtkrate::BW_80 ? &tx80Ack : &tx160Ack, 1ULL, __ATOMIC_RELAXED);
    }
};
