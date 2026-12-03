// SPDX-License-Identifier: ISC
#ifndef MTK_BEACON_PM_HPP
#define MTK_BEACON_PM_HPP
#include <stdint.h>

// A matching, post-association beacon supplies wanted. Successful BSS RESULTs
// supply written. The timer owns the command and the RX path only records input.
struct MtkBeaconPm {
    uint64_t epoch = 0, nextTryMs = 0;
    uint32_t wanted = 0, written = 0;
    unsigned attempts = 0;
    int lastRc = 0;
    uint64_t diagnostic = 0;

    static uint32_t timing(uint16_t interval, uint8_t dtim) {
        return ((uint32_t)interval << 8) | dtim;
    }
    void publish() {
        const uint64_t value = ((uint64_t)wanted << 40) | ((uint64_t)written << 16) |
                               ((uint64_t)attempts << 8) | (uint8_t)lastRc;
        __atomic_store_n(&diagnostic, value, __ATOMIC_RELEASE);
    }
    void reset() {
        ++epoch;
        wanted = written = attempts = 0;
        nextTryMs = 0;
        lastRc = 0;
        publish();
    }
    void witness(uint16_t interval, uint8_t dtim) {
        const uint32_t sample = timing(interval, dtim);
        if (!interval || !dtim || wanted == sample) return;
        wanted = sample;
        attempts = 0;
        lastRc = 0;
        publish();
    }
    void result(uint32_t sent, int rc) {
        written = rc ? 0 : sent;
        lastRc = rc;
        publish();
    }
};
#endif
