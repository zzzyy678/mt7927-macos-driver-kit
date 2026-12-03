// SPDX-License-Identifier: ISC
#pragma once
#include <stdint.h>

// UNI_EVENT_BSS_IS_ABSENCE, MT6639 gen4m. Only the RX-ring owner writes.
// Counts refer to the firmware epoch and join attempt of the most recent event.
struct MtkBssAbsence {
    struct Sample {
        uint64_t absentMs = 0, presentMs = 0, sinceMs = 0;
        uint32_t absent = 0, present = 0, epoch = 0, attempt = 0;
        uint8_t state = 2, quota = 0, join = 0; // 2: no accepted report
    };

    static int decode(const uint8_t *p, uint32_t len, uint32_t cap) {
        if (!p || len < 56 || len > cap || p[36] != 0x29 || (p[38] & 6) != 6 || p[44] != 0) return -1;
        const uint32_t end = 32u + p[32] + (uint32_t(p[33]) << 8);
        if (end < 56 || end > len) return -1;
        int result = -1;
        for (uint32_t off = 48; off < end;) {
            if (end - off < 4) return -1;
            const uint32_t tag = p[off] | (uint32_t(p[off + 1]) << 8);
            const uint32_t size = p[off + 2] | (uint32_t(p[off + 3]) << 8);
            if (size < 4 || (size & 3) || size > end - off) return -1;
            if (tag == 0) {
                if (result >= 0 || size != 8 || p[off + 4] > 1) return -1;
                result = (int(p[off + 4]) << 8) | p[off + 5];
            }
            off += size;
        }
        return result;
    }

    void record(int info, uint64_t nowMs, uint32_t epoch, uint32_t attempt, uint8_t join) {
        if (info < 0) return;
        if (latest.epoch != epoch || latest.attempt != attempt) latest = Sample{};
        const uint8_t state = uint8_t(info >> 8);
        if (latest.state != state) latest.sinceMs = nowMs;
        latest.epoch = epoch;
        latest.attempt = attempt;
        latest.state = state;
        latest.quota = uint8_t(info);
        latest.join = join;
        if (state) { ++latest.absent; latest.absentMs = nowMs; }
        else { ++latest.present; latest.presentMs = nowMs; }

        // Fixed-width atomics keep the off-gate publisher from mixing two events.
        __atomic_fetch_add(&revision, 1u, __ATOMIC_ACQ_REL);
        __atomic_store_n(&words[0], latest.absentMs, __ATOMIC_RELAXED);
        __atomic_store_n(&words[1], latest.presentMs, __ATOMIC_RELAXED);
        __atomic_store_n(&words[2], latest.sinceMs, __ATOMIC_RELAXED);
        __atomic_store_n(&words[3], (uint64_t(latest.absent) << 32) | latest.present, __ATOMIC_RELAXED);
        __atomic_store_n(&words[4], (uint64_t(epoch) << 32) | attempt, __ATOMIC_RELAXED);
        __atomic_store_n(&words[5], uint64_t((uint32_t(join) << 16) | uint32_t(info)), __ATOMIC_RELAXED);
        __atomic_fetch_add(&revision, 1u, __ATOMIC_RELEASE);
    }

    bool snapshot(Sample &s) const {
        const uint32_t before = __atomic_load_n(&revision, __ATOMIC_ACQUIRE);
        if (before & 1) return false;
        uint64_t data[6];
        for (unsigned i = 0; i < 6; ++i) data[i] = __atomic_load_n(&words[i], __ATOMIC_RELAXED);
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        if (before != __atomic_load_n(&revision, __ATOMIC_RELAXED)) return false;
        s.absentMs = data[0]; s.presentMs = data[1]; s.sinceMs = data[2];
        s.absent = uint32_t(data[3] >> 32); s.present = uint32_t(data[3]);
        s.epoch = uint32_t(data[4] >> 32); s.attempt = uint32_t(data[4]);
        s.state = uint8_t(data[5] >> 8); s.quota = uint8_t(data[5]); s.join = uint8_t(data[5] >> 16);
        return true;
    }
private:
    Sample latest;
    uint32_t revision = 0;
    uint64_t words[6] = {0,0,0,0,0,0x200};
};
