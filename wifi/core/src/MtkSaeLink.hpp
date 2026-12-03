// SPDX-License-Identifier: ISC
#pragma once
#include <stdint.h>
#include <string.h>

// MT7925_TOKEN_SIZE is 8192. Normal ring IDs are 0..1023. Reserve 64 distinct
// tokens for M4, keeping timed-out tokens reserved until their actual TX_FREE.
struct MtkSaeM4Tx {
    static constexpr unsigned base = 1024, count = 64;
    uint64_t outstanding = 0;
    unsigned next = 0;
    int token = -1, slot = -1, result = 0;
    uint8_t mic[16]{};
    bool arm(int ringSlot, const uint8_t *wireMic) {
        if (token >= 0) return false;
        for (unsigned i = 0; i < count; ++i) {
            unsigned key = next++ % count;
            if (outstanding & (uint64_t(1) << key)) continue;
            outstanding |= uint64_t(1) << key;
            token = int(base + key); slot = ringSlot; result = 0;
            memcpy(mic, wireMic, sizeof(mic));
            return true;
        }
        return false;
    }
    unsigned wire(unsigned s) const { return int(s) == slot ? unsigned(token) : s; }
    void forget() { token = slot = -1; result = 0; memset(mic, 0, sizeof(mic)); }
    void retire(unsigned s) { if (int(s) == slot) { slot = -1; result = -1; } }
    // Return the live ring slot to retire, or -1 for an expired or unrelated receipt.
    int receipt(unsigned wireToken, bool success) {
        if (wireToken < base || wireToken >= base + count) return -1;
        outstanding &= ~(uint64_t(1) << (wireToken - base));
        if (int(wireToken) != token || slot < 0) return -1;
        int s = slot; slot = -1; result = success ? 1 : -1;
        return s;
    }
};

// 802.11 dot11AssociationSAQueryRetryTimeout=201 TU, maximum=1000 TU.
// Query work is serialized by the driver's gate. RX queues the response and
// the tick transmits it so receive-ring dispatch never waits on TX or the MCU.
struct MtkSaeQuery {
    static constexpr uint64_t retryMs = 206, maximumMs = 1024;
    bool running = false, respond = false;
    uint16_t response = 0, sent[5]{};
    unsigned count = 0;
    uint64_t start = 0, next = 0;
    void begin(uint64_t now) {
        if (running) return;
        running = true; count = 0; start = next = now;
    }
    bool expire(uint64_t now) const { return running && now - start >= maximumMs; }
    bool due(uint64_t now) const { return running && now >= next && count < 5; }
    void sentRequest(uint16_t id, uint64_t now) {
        if (count < 5) sent[count++] = id;
        next = now + retryMs;
    }
    void received(uint8_t action, uint16_t id) {
        if (!action) { response = id; respond = true; return; }
        if (action != 1 || !running) return;
        for (unsigned i = 0; i < count; ++i)
            if (sent[i] == id) { running = false; count = 0; return; }
    }
};
