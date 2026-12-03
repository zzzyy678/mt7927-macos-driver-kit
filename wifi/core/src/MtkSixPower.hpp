// SPDX-License-Identifier: ISC
#pragma once
#include "MtkSixSku.hpp"

// mt7925_txpwr (also gen4m TXPOWER_RATE_*): a signed byte per hardware
// radio for each rate. The EHT section starts at row 161 of the 417 pairs.
struct MtkSixEhtPowerReadback {
    uint8_t width;
    const int8_t *caps = nullptr;
    int peak = -128, peakRow = -1, missingRow = -1, excessRow = -1;
    int missingHe = -1, excessValue = -128;
    int ofdm[8] = {-128,-128,-128,-128,-128,-128,-128,-128};

    void inspect(const uint8_t *pairs) {
        for (unsigned i=0; i<8; ++i) ofdm[i]=static_cast<int8_t>(pairs[2*(4+i)+1]);
        for (int row=4; row<417; ++row) {
            if (row>=12 && row<77) continue; // HT and VHT do not transmit on RF3.
            const bool eht = row>=161;
            if (eht && ((width!=2 && width!=3) ||
                MtkSixRateLimits::minWidth[4+(row-161)/16]>width)) continue;
            const int value=static_cast<int8_t>(pairs[2*row+1]);
            if (value==-128 || value==127) {
                int &missing=eht ? missingRow : missingHe;
                if (missing<0) missing=row;
                continue;
            }
            if (caps && value>caps[row] && excessRow<0) {
                excessRow=row;
                excessValue=value;
            }
            if (eht && value>peak) { peak=value; peakRow=row; }
        }
    }
};

// Client EIRP (half dBm), from wireless-regdb 412d41068c46. Cover the
// whole occupied passband with one published rule. A DFS rule requires
// DFS support; this station profile is limited to HE LPI client operation.
static inline int mtkSixCountryLimit(const char *cc, uint8_t primary, uint8_t width) {
    struct Rule { const char *countries; uint16_t firstMHz, lastMHz, maxMHz; int16_t halfDbm; };
    static constexpr Rule rules[] = {
        {"CLHNKYMXPY", 5925, 6425, 320, 24},
        {"KR", 5925, 6425, 320, 36},
        {"MN", 5925, 6425, 320, 40},
        {"BHGTIDJOJPKEKWKZMANAOMQARSRUTNVNZA", 5925, 6425, 320, 46},
        {"AEEGGBMOMYPHTH", 5925, 6425, 320, 47},
        {"INNZ", 5925, 6425, 320, 48},
        {"AU", 5925, 6585, 320, 47},
        {"ARBRCACOPESVUS", 5925, 7125, 320, 24},
        {"DO", 5925, 7125, 320, 30},
        {"SA", 5925, 7125, 320, 47},
        {"CR", 5925, 7125, 320, 60},
        {"IQ", 5945, 6425, 80, 46},
        {"ADALATAZBABEBGCHCYCZDEDKEEESFIFOFRGEGIGRHRHUIEILIMISITLILTLULVMCMDMEMKMTMUNLNOPFPKPLPTROSESISKSMTRTWTZUAVAWF", 5945, 6425, 320, 46},
        {"SG", 5945, 6425, 320, 47},
        {"HK", 5945, 6425, 320, 48},
        {"GT", 6425, 6525, 80, 46},
        {"KR", 6425, 7125, 320, 30},
        {"GT", 6525, 6875, 320, 43},
        {"GT", 6875, 7125, 160, 43},
    };
    const int center = mtkSixCenter(primary, width);
    if (!center || !cc) return -128;
    const int mhz = 20 << width;
    const int first = 5950 + center * 5 - mhz / 2, last = first + mhz;
    for (const auto &rule : rules) {
        if (mhz > rule.maxMHz || first < rule.firstMHz || last > rule.lastMHz) continue;
        for (const char *p = rule.countries; *p; p += 2)
            if (p[0] == cc[0] && p[1] == cc[1]) return rule.halfDbm;
    }
    return -128;
}

// Preserve the former all-waveform fallback as the return value. Only expose
// a richer profile once all mandatory envelopes have been validated.
static inline int mtkSixClientLimit(const uint8_t *ies, unsigned len, uint8_t width,
                                    const char **reason = nullptr, MtkSixTpe *parsed = nullptr) {
    if (parsed) *parsed = {};
    MtkSixTpe limits{};
    const auto reject = [reason](const char *why) {
        if (reason) *reason = why;
        return -128;
    };
    if (reason) *reason = nullptr;
    if (width > 3) return reject("width");
    bool regulatory = false, sawEnvelope = false;
    int cap = 127;
    for (unsigned off = 0; off < len;) {
        if (len - off < 2 || ies[off+1] > len - off - 2) return reject("ie-length");
        const uint8_t id = ies[off], n = ies[off+1];
        const uint8_t *v = ies + off + 2;
        off += 2 + n;
        if (id != 195) continue;
        sawEnvelope = true;
        if (!n) return reject("empty-tpe");
        const unsigned kind = (v[0] >> 3) & 7, count = v[0] & 7;
        if ((v[0] >> 6) || kind > 3) continue; // default client only
        unsigned values;
        if (kind & 1) {
            if (count > 5) return reject("psd-count");
            values = count ? 1u << (count-1) : 1;
            if (n != 1 + values) return reject("psd-length");
            if (count && values < (1u << width)) return reject("psd-coverage");
        } else {
            if (count > 3 || count < width) return reject("eirp-coverage");
            if (n != count + 2 && !(count == 3 && n == 6)) return reject("eirp-length");
            values = width + 1; // narrow transmissions must obey their EIRP, too
        }
        for (unsigned i = 0; i < values; ++i) {
            const int power = (int8_t)v[i+1];
            if (kind >= 2 && power != 127) limits.boundedRegulatory = true;
            if (power < cap) cap = power;
            auto &field = kind & 1 ? limits.psd : limits.eirp[i];
            if (power < field) field = int8_t(power);
        }
        regulatory |= kind >= 2;
    }
    if (!sawEnvelope) return reject("no-tpe");
    if (!regulatory) return reject("no-default-regulatory-tpe");
    if (cap == 127) return reject("unbounded");
    if (cap == -128) return reject("unusable-limit");
    if (parsed) *parsed = limits;
    return cap;
}
