// SPDX-License-Identifier: ISC
#pragma once
#include <stdint.h>
#include <string.h>
#include "MtkSixSkuData.hpp"
#include "MtkSixOperation.hpp"

// Lenovo 5275 AFCArrayInit and AFCSetAllPwrBuffer (VAs 1401c4248,
// 1401c486c). Reuse the waveform bandwidths; authorization comes from
// this beacon and the indoor default-client country rules.
struct MtkSixRateLimits {
    static constexpr int groups = 20;
    static constexpr uint8_t minWidth[groups] = {0,1,2,3, 0,0,0,0,1,2,3,4, 0,0,2,3,3,4,4,4};
    int8_t group[groups]{};
    int fallback = -128;
    bool perRate = false;

    static MtkSixRateLimits forTarget(const MtkSixOperation &op, const char *country, int countryCap) {
        // PSD to EIRP in half dB. OFDM uses the advertised channel bandwidth.
        // For RU/MRU use the smaller of 5275 and floor(20 log10(tones * 0.078125 MHz)).
        static constexpr uint8_t psdToHalfDb[groups] = {26,32,38,44, 6,12,18,25,31,37,43,49, 15,20,35,41,42,45,47,48};
        MtkSixRateLimits out;
        out.fallback = countryCap < op.clientPower ? countryCap : op.clientPower;
        out.perRate = out.fallback != -128 && country[0] == 'U' && country[1] == 'S' &&
                      op.tpe.boundedRegulatory && mtkSixLpiOperation(op);
        if (out.perRate && out.fallback > -2) out.fallback=-2;
        // US ordinary client under an indoor AP: -1 dBm/MHz also applies
        // when the AP announces only EIRP or a more permissive PSD.
        const int psd = op.tpe.psd < -2 ? op.tpe.psd : -2;
        for (int i = 0; i < groups; ++i) {
            int limit = out.fallback;
            if (out.perRate && minWidth[i] <= op.width && minWidth[i] <= 3) {
                limit = psd + psdToHalfDb[i];
                // A narrow RU can sit inside a wider PPDU with a lower EIRP cap.
                for (unsigned bw=minWidth[i]; bw<=op.width; ++bw)
                    if (op.tpe.eirp[bw] < limit) limit=op.tpe.eirp[bw];
                if (countryCap < limit) limit = countryCap;
            }
            out.group[i] = int8_t(limit);
        }
        return out;
    }

    bool covers(const MtkSixRateLimits &installed) const {
        if (fallback < installed.fallback || (installed.perRate && !perRate)) return false;
        for (unsigned i=0; i<groups; ++i)
            if (group[i] < installed.group[i]) return false;
        return true;
    }

    int skuByte(unsigned k) const {
        if (!perRate) return fallback;
        if (k>=4 && k<36) return group[(k-4)/8];             // OFDM 20..160
        if (k>=109 && k<193) return group[4+(k-109)/12];      // HE
        if (k>=193 && k<449) return group[4+(k-193)/16];      // EHT
        return fallback;                                     // includes unproven OFDM320
    }
};

struct MtkSixSku {
    bool active = false, inheritedVerified = false;
    unsigned table = 0, offset = 0, submitted = 0, pseReads = 0;
    // Windows 5275 nicUniCmdAccessReg, basic tag, reads the same PSE base
    // through the firmware queue as the mt76 large-command workaround.
    static constexpr uint8_t pseReadRequest[16] = {
        0,0,0,0, 0,0,12,0, 0,0x80,0x0c,0x82, 0,0,0,0
    };
    static bool pseReadReply(const uint8_t *p, unsigned len, uint8_t seq) {
        return p && len == 60 && p[0] == 60 && !p[1] && p[32] == 28 && !p[33] &&
               p[36] == 6 && seq && p[37] == seq && p[38] == 2 &&
               !memcmp(p+48,pseReadRequest+4,8);
    }
    uint64_t grant = 0, started = 0;
    int reject = 0, baseline[2] = {}, witness[2] = {};
    uint32_t status = 0;
    uint8_t errorSeq = 0;
    uint8_t peer[6] = {}, primary = 0, center = 0, width = 0;
    uint32_t domain = 0;
    MtkSixRateLimits limits{};
    // Indexed by TMAC report row. The radio readback has no NSS selector.
    int8_t reportLimits[417]{};
    void setReportLimits(uint8_t grantWidth) {
        const uint8_t mid = mtkSixCenter(primary,grantWidth);
        const unsigned span = 2*((1u<<grantWidth)-1);
        for (unsigned row=0; row<417; ++row) {
            int limit = limits.fallback;
            if (limits.perRate && ((row>=4 && row<12) || row>=77)) {
                // Report omits the four duplicate OFDM bandwidths present in the SKU.
                const unsigned k = row<12 ? row : row+32;
                const unsigned group = row<12 ? 0 : row<161 ? 4+(row-77)/12 : 4+(row-161)/16;
                if (MtkSixRateLimits::minWidth[group] <= grantWidth) limit=limits.group[group];
                for (unsigned i=0; i<channels; ++i) {
                    const unsigned ch=sixSkuChannels[i];
                    if ((ch & 3)!=1 || ch<mid-span || ch>mid+span) continue;
                    for (unsigned t=0; t<2; ++t) {
                        int value=sixSkuRows[sixSkuPlans[profile->plan[t]][i]][k];
                        if (value==-128 || value==127) value=limits.fallback;
                        if (value<limit) limit=value;
                    }
                }
            }
            reportLimits[row] = int8_t(limit);
        }
    }
    const MtkSixSkuCountry *profile = nullptr;

    static const MtkSixSkuCountry *lookup(const char *country) {
        for (const auto &entry : sixSkuCountries)
            if (entry.country[0] == country[0] && entry.country[1] == country[1]) return &entry;
        return nullptr;
    }
    static constexpr unsigned channels = sizeof(sixSkuChannels);
    static_assert(channels == 109);
    static constexpr unsigned maxBytes = 52 + 3 * 450;
    // Indices within each eight-entry OFDM group. Keep the 6 Mb/s auth
    // rate at its own verified board/TPE limit on per-rate profiles.
    unsigned witnessOffset() const { return limits.perRate ? 6 : 0; }
    bool chooseWitness(int old0, int old1) {
        if (old0 == -128 || old0 == 127 || old1 == -128 || old1 == 127) return false;
        // Both stream settings and every OFDM width in this block must be
        // allowed to use both values. Only tighten the vendor and AP limits.
        int ceiling = limits.fallback < -2 ? limits.fallback : -2;
        const unsigned span = 2*((1u << width)-1);
        for (unsigned i=0; i<channels; ++i) {
            if (sixSkuChannels[i] < center-span || sixSkuChannels[i] > center+span) continue;
            for (unsigned plan : profile->plan) {
                const int8_t *row = sixSkuRows[sixSkuPlans[plan][i]];
                for (unsigned k=4+witnessOffset(); k<44; k+=8)
                    for (unsigned m=0; m<2; ++m)
                        if (row[k+m] != -128 && row[k+m] < ceiling) ceiling = row[k+m];
            }
        }
        for (unsigned k=4+witnessOffset(); k<44; k+=8)
            if (limits.skuByte(k)<ceiling) ceiling=limits.skuByte(k);
        if (ceiling % 2) --ceiling;
        if (ceiling < -122) return false;
        baseline[0] = old0; baseline[1] = old1;
        int high = ceiling-2, low = ceiling-4;
        bool swap = old0 == high && old1 == low;
        witness[0] = swap ? low : high;
        witness[1] = swap ? high : low;
        return true;
    }
    // Ordinary commands use seq 1..15. 5275 uses 1..99, permitting unique
    // IDs for all 74 fragments. A truncated/foreign 0x2c rejection during
    // this transaction also fails closed, even if it cannot name a fragment.
    bool observe(const uint8_t *p, unsigned n) {
        if (!active || !submitted || reject || n < 38 || p[36] != 1) return false;
        if (n < 45) {
            if (p[37] < 16 || p[37] >= 16 + submitted) return false;
        } else if (p[44] != 0x2c) return false;
        if (n >= 52)
            status = uint32_t(p[48]) | uint32_t(p[49])<<8 | uint32_t(p[50])<<16 | uint32_t(p[51])<<24;
        else status = 0xffffffff;
        if (!status) return false;
        reject = n < 52 ? -17 : -15;
        errorSeq = p[37];
        return true;
    }
    static void header(uint8_t *p, unsigned bytes, uint8_t seq) {
        const unsigned total = 48 + bytes;
        memset(p, 0, 48);
        p[0]=(uint8_t)total; p[1]=(uint8_t)(total>>8); p[3]=0x41; p[5]=0x40;
        p[32]=(uint8_t)(total-32); p[33]=(uint8_t)((total-32)>>8);
        p[34]=0x2c; p[37]=0xa0; p[39]=seq; p[43]=6;
    }
    unsigned build(uint8_t (&msg)[maxBytes]) const {
        const unsigned count = channels-offset < 3 ? channels-offset : 3;
        const unsigned bytes = 52 + 450 * count;
        memset(msg, 0, 52);
        msg[4] = 1;
        msg[6] = (uint8_t)(bytes-4);
        msg[7] = (uint8_t)((bytes-4) >> 8);
        msg[12] = (uint8_t)count;
        msg[13] = 3;                       // RF6, independent of DBDC radio index
        msg[14] = offset+count == channels;
        msg[15] = table ? 2 : 0;           // One-stream and two-stream selectors
        msg[16] = profile->country[0]; msg[17] = profile->country[1];
        const unsigned span = 2*((1u << width)-1);
        for (unsigned j=0; j<count; ++j) {
            const unsigned idx=offset+j;
            const unsigned ch=sixSkuChannels[idx];
            uint8_t *entry=msg+52+450*j;
            *entry++=(uint8_t)ch;
            const int8_t *row=sixSkuRows[sixSkuPlans[profile->plan[table]][idx]];
            memcpy(entry,row,449);
            if (ch < center-span || ch > center+span) continue;
            // Cap all OFDM widths and HE/EHT groups in the occupied block.
            // Even a factory-default row needs an explicit AP ceiling here.
            // A fresh hardware radio readback is required before first TX.
            for (unsigned k=4; k<449; ++k) {
                if (k>=44 && k<109) continue;  // HT/VHT are absent on RF6
                int rateCap = limits.skuByte(k);
                // Unknown board cells may receive at most the original shared cap.
                if ((row[k]==-128 || row[k]==127) && limits.fallback<rateCap) rateCap=limits.fallback;
                if (limits.perRate && (k<12 || k>=109)) {
                    // Program both NSS layouts below the indistinguishable TMAC row's limit.
                    const int shared=reportLimits[k<12 ? k : k-32];
                    if (shared<rateCap) rateCap=shared;
                }
                if (k<44) {
                    const unsigned rate=(k-4)%8;
                    if (rate>=witnessOffset() && rate<witnessOffset()+2)
                        rateCap=witness[rate-witnessOffset()];
                }
                if (row[k]==-128 || row[k]>rateCap) entry[k]=(uint8_t)rateCap;
            }
        }
        return bytes;
    }
};
