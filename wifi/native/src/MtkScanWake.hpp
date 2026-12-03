// SPDX-License-Identifier: ISC
#pragma once
#include <stdint.h>

// One unique PID for each diagnostic Null MPDU; none reused in this driver
// lifetime. Raw TXS is firmware evidence, not a capture of the on-air FC.
struct MtkScanWake {
    enum : uint8_t { frameClass = 4, firstPid = 64, lastPid = 127 };
    uint8_t next = firstPid, pid = 0, scan = 0;
    uint32_t epoch = 0, attempt = 0, first = 0, word1 = 0, word4 = 0, word5 = 0, reports = 0;
    uint64_t queuedMs = 0;
    int sent = -1;
    bool pending = false;
    bool begin(uint8_t seq, uint32_t fw, uint32_t joinAttempt, uint64_t now) {
        if (next > lastPid) return false;
        pid = next++; scan = seq; epoch = fw; attempt = joinAttempt; queuedMs = now;
        first = word1 = word4 = word5 = reports = 0; sent = -1; pending = true;
        return true;
    }
    static bool explicitFrame(uint8_t klass, uint8_t type, uint8_t subtype, unsigned hdr, unsigned len,
                              uint8_t fc0, uint8_t fc1, uint8_t pid) {
        return klass == frameClass && type == 2 && subtype == 4 && hdr == 24 && len == 24 &&
               fc0 == 0x48 && fc1 == 0x01 && pid >= firstPid && pid <= lastPid;
    }
    void observe(const uint8_t *p, unsigned len, unsigned cap, unsigned ap, uint32_t fw, uint32_t joinAttempt) {
        if (!pending || epoch != fw || attempt != joinAttempt || !p || len < 64 || len > cap) return;
        for (unsigned off = 16; off + 48 <= len; off += 48) {
            const uint8_t *r = p + off;
            const uint32_t w0 = le(r);
            if (((w0 >> 23) & 3) || !(w0 & (1u << 15)) || ((le(r + 8) >> 16) & 0xfff) != ap ||
                uint8_t(le(r + 12) >> 24) != pid) continue;
            first = w0; word1 = le(r + 4); word4 = le(r + 16); word5 = le(r + 20);
            ++reports; pending = false; return;
        }
    }
private:
    static uint32_t le(const uint8_t *p) {
        return uint32_t(p[0]) | uint32_t(p[1]) << 8 | uint32_t(p[2]) << 16 | uint32_t(p[3]) << 24;
    }
};
