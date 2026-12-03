// SPDX-License-Identifier: ISC
#ifndef MTK_CNM_TABLE_HPP
#define MTK_CNM_TABLE_HPP
#include <stdint.h>
#include <string.h>

// MT6639 UNI_CNM GET_INFO is distinct from both JOIN and ABORT on CID/EID 0x27.
// Keep the response bytes even when a firmware revision uses a different row size.
struct MtkCnmTable {
    enum { MAX_PACKETS = 4, MAX_PACKET = 512 };
    struct Channel {
        uint8_t primary, width, sco, s1, s2, count;
        uint16_t bitmap;
    };
    struct Band {
        bool seen = false;
        uint8_t members = 0, count = 0, dbdc = 0;
        Channel first{};
    };
    bool issued = false, waiting = false, invalid = false, bssSeen = false, haveBss = false;
    uint8_t seq = 0, packets = 0, bss[12] = {};
    Band bands[3]{};
    uint8_t raw[MAX_PACKETS][MAX_PACKET]{};
    uint16_t sizes[MAX_PACKETS]{};
    static uint16_t u16(const uint8_t *p) { return uint16_t(p[0] | (unsigned(p[1]) << 8)); }
    static bool isGrant(const uint8_t *p, unsigned n) {
        return n >= 52 && p[36] == 0x27 && u16(p + 48) == 0;
    }
    static bool isQuery(uint8_t cid, bool query, const void *bytes, unsigned n) {
        static const uint8_t expected[8] = {0,0,0,0,2,0,4,0};
        return cid == 0x27 && query && n == sizeof(expected) && bytes && !memcmp(bytes, expected, n);
    }
    bool complete() const {
        return !invalid && haveBss && bss[5] < 3 && bands[bss[5]].seen;
    }
    void observe(const uint8_t *p, unsigned n, unsigned capacity) {
        if (!waiting || !p || n < 52 || n > capacity || p[36] != 0x27 || p[37] != seq ||
            (p[38] & 6) != 2 || (u16(p + 48) != 1 && u16(p + 48) != 2)) return;
        const unsigned end = 32u + u16(p + 32); // discard padding after the UNI event
        if (packets == MAX_PACKETS) { invalid = true; return; }
        const unsigned available = end < 52 || end > n ? n : end;
        const unsigned save = available < MAX_PACKET ? available : MAX_PACKET;
        memcpy(raw[packets], p, save);
        sizes[packets++] = uint16_t(save);
        if (end < 52 || end > n || end > MAX_PACKET) { invalid = true; return; }
        for (unsigned pos = 48; pos < end; ) {
            if (end - pos < 4) { invalid = true; return; }
            const uint8_t *t = p + pos;
            const unsigned tag = u16(t), len = u16(t + 2);
            if (len < 8 || len > end - pos) { invalid = true; return; }
            if (tag == 1) {
                const unsigned count = t[6], hwBand = t[4];
                if (len != 8 + 8 * count || hwBand >= 3 || bands[hwBand].seen) { invalid = true; return; }
                Band &band = bands[hwBand];
                band.seen = true; band.count = uint8_t(count); band.dbdc = t[7];
                for (unsigned i = 0; i < count; ++i) {
                    const uint8_t *r = t + 8 + 8 * i;
                    const uint16_t bitmap = u16(r + 6);
                    if (!(bitmap & 1)) continue; // primary infrastructure VIF uses BSS 0
                    if (!band.members) band.first = {r[0],r[1],r[2],r[3],r[4],r[5],bitmap};
                    ++band.members;
                }
            } else if (tag == 2) {
                if (len != 8 + 12u * t[4] || bssSeen) { invalid = true; return; }
                bssSeen = true;
                if (t[4]) { memcpy(bss, t + 8, sizeof(bss)); haveBss = true; }
            } else { invalid = true; return; } // grant/change notifications are separate messages
            pos += len;
        }
    }
};
#endif
