// SPDX-License-Identifier: ISC
#pragma once
#include <stdint.h>
#include <string.h>
#ifdef KERNEL
#include <libkern/libkern.h>
#else
#include <stdio.h>
#endif

// Only statistics and explicitly labelled numeric PHY fields can leave this
// observer. A marker inside an arbitrary byte stream is a candidate. Record
// boundaries in the 5275 ring have to be established separately.
namespace MtkFwRingRecords {
enum Topic : unsigned { Noise, Dbm, Dbv, Agc, Ipi, Rssi, Snr, Idle, Count };
inline constexpr const char *topicNames[] = {"noise", "dbm", "dbv", "agc", "ipi", "rssi", "snr", "idle"};
struct Summary {
    unsigned size = 0, zeros = 0, printable = 0, markers = 0;
    unsigned indexed = 0, text = 0, adjacent = 0, truncated = 0, agc = 0;
    unsigned histogramLow = 0, histogramHigh = 0, receiverStats = 0;
    unsigned textRows[Count]{}, dbmWithNoise = 0;
    unsigned chain = 0;
    int ib = 0, ad = 0, wb = 0;

    void describe(char *out, unsigned room, bool includePower = true) const {
        if (!out || !room) return;
        const int used = snprintf(out, room,
            "bytes=%u zero=%u printable=%u a8=%u idx_candidates=%u text_candidates=%u "
            "adjacent_pairs=%u partial_candidates=%u agc_labels=%u ipi_low=%u ipi_high=%u rx_power_rows=%u "
            "text_noise=%u text_dbm=%u text_dbv=%u text_agc=%u text_ipi=%u text_rssi=%u text_snr=%u "
            "text_idle=%u text_noise_and_dbm=%u",
            size, zeros, printable, markers, indexed, text, adjacent, truncated, agc,
            histogramLow, histogramHigh, receiverStats, textRows[Noise], textRows[Dbm],
            textRows[Dbv], textRows[Agc], textRows[Ipi], textRows[Rssi], textRows[Snr], textRows[Idle], dbmWithNoise);
        if (includePower && agc && used >= 0 && unsigned(used) < room)
            snprintf(out + used, room - unsigned(used),
                     " last_chain=%u labelled_agc_dbm=%d,%d,%d", chain, ib, ad, wb);
    }
};

// Count records rather than occurrences. Search only the declared unpadded
// text bytes of complete type-2 candidates. Nothing from the text is exported.
inline void textTopics(const uint8_t *p, unsigned n, Summary &s) {
    unsigned mask = 0;
    for (unsigned tag = 0; tag < Count; ++tag) {
        const char *word = topicNames[tag];
        const unsigned length = unsigned(strlen(word));
        for (unsigned i = 0; i + length <= n; ++i) {
            unsigned k = 0;
            while (k < length) {
                uint8_t c = p[i+k];
                if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
                if (c != uint8_t(word[k])) break;
                ++k;
            }
            if (k == length) {
                ++s.textRows[tag];
                mask |= 1u << tag;
                break;
            }
        }
    }
    constexpr unsigned pair = (1u << Noise) | (1u << Dbm);
    s.dbmWithNoise += (mask & pair) == pair;
}

struct Cursor {
    const uint8_t *p, *end;
    bool take(const char *literal) {
        const auto n = strlen(literal);
        if (n > size_t(end - p) || memcmp(p, literal, n)) return false;
        p += n;
        return true;
    }
    bool integer(int &value) {
        const bool negative = take("-");
        if (p == end || *p < '0' || *p > '9') return false;
        int n = 0;
        do {
            n = n * 10 + (*p++ - '0');
            if (n > 128) return false;
        } while (p != end && *p >= '0' && *p <= '9');
        value = negative ? -n : n;
        return value <= 127;
    }
    bool triple(int (&fields)[3]) {
        return integer(fields[0]) && take(":") && integer(fields[1]) &&
               take(":") && integer(fields[2]);
    }
    bool counter() {
        uint32_t n = 0;
        if (p == end || *p < '0' || *p > '9') return false;
        do {
            const unsigned digit = *p++ - '0';
            if (n > (UINT32_MAX - digit) / 10) return false;
            n = n * 10 + digit;
        } while (p != end && *p >= '0' && *p <= '9');
        return take("]");
    }
};

// The MT6639 PHY format explicitly separates dBV and dBm triplets. Preserve
// only numbers from that exact labelled grammar. They describe receiver AGC;
// this observer cannot tell if the channel was idle at that instant.
inline void powerLabels(const uint8_t *p, unsigned n, Summary &s) {
    for (unsigned i = 0; i < n; ++i) {
        if (p[i] != 'P') continue;
        Cursor c{p+i, p+n};
        int wf, voltage[3], dbm[3];
        if (c.take("PHY_WF(")) {
            if (!c.integer(wf) || wf < 0 || wf > 3 || !c.take(")IPI_HIST")) continue;
            const char *const bins[] = {"0[","1[","2[","3[","4[","5[","6[","7[","8[","9[","10["};
            const unsigned first = c.p != c.end && *c.p == '6' ? 6 : 0;
            const unsigned end = first == 6 ? 11 : 6;
            unsigned b = first;
            for (; b < end && c.take(bins[b]) && c.counter(); ++b) {}
            if (b == end) {
                if (first == 0) ++s.histogramLow;
                else ++s.histogramHigh;
            }
            continue;
        }
        if (c.take("P[")) {
            int raw;
            if (c.integer(wf) && wf >= 0 && wf <= 3 &&
                c.take("], FRsI[") && c.integer(raw) && c.take("], FRsW[") && c.integer(raw) &&
                c.take("], IRsI[") && c.integer(raw) && c.take("], IRsW[") && c.integer(raw) && c.take("]"))
                ++s.receiverStats;
            continue;
        }
        if (c.take("PHY WF(") && c.integer(wf) && wf >= 0 && wf <= 3 &&
            c.take(") AGC[ib:ad:wb][") && c.triple(voltage) && c.take("](dbv)[") &&
            c.triple(dbm) && c.take("](dbm) [st:lna:lpf][")) {
            ++s.agc;
            s.chain = unsigned(wf);
            s.ib = dbm[0]; s.ad = dbm[1]; s.wb = dbm[2];
        }
    }
}

inline Summary inspect(const uint8_t *p, unsigned n) {
    Summary s;
    if (!p || n > 4096) return s;
    s.size = n;
    for (unsigned i = 0; i < n; ++i) {
        s.zeros += p[i] == 0;
        s.printable += p[i] >= 32 && p[i] < 127;
        s.markers += p[i] == 0xa8;
    }
    powerLabels(p, n, s);
    unsigned previousEnd = 0;
    for (unsigned i = 0; i < n; ++i) {
        if (p[i] != 0xa8) continue;
        const unsigned left = n - i;
        if (left < 2) { ++s.truncated; continue; }
        const unsigned type = p[i+1] & 7;
        if (type != 0 && type != 2) continue;
        const unsigned header = type == 0 ? 12 : 8;
        if (left < header) { ++s.truncated; continue; }
        unsigned length;
        if (type == 0) {
            length = header + 4u * (p[i+1] >> 3);
        } else {
            const unsigned body = p[i+2], padded = p[i+3];
            if (p[i+1] != 2 || !body || padded < body) continue;
            length = header + padded;
        }
        if (length > left) { ++s.truncated; continue; }
        if (type == 0) ++s.indexed;
        else {
            ++s.text;
            textTopics(p+i+header, p[i+2], s);
        }
        if (i && i == previousEnd) ++s.adjacent;
        previousEnd = i + length;
        i = previousEnd - 1;
    }
    return s;
}
}
