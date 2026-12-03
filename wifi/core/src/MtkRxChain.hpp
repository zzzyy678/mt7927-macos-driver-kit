// SPDX-License-Identifier: ISC
// Reassemble segments of ONE RX ring (mt76_dma_rx_process / mt76_add_fragment).
// Continuation bytes are never RX descriptors in their own right. No allocation on the data path.
#pragma once
#include <stdint.h>
#include <string.h>
struct MtkRxChain {
    // A raw 7991-byte MPDU omits its 4-byte FCS. The maximum RXD prefix
    // from rxFrameOffset() is 206 bytes, including its two-byte pad units.
    static constexpr uint32_t capacity = 7991 - 4 + 206;
    uint8_t storage[capacity] = {};
    uint32_t used = 0;
    bool discard = false;
    uint64_t started = 0, completed = 0, rejected = 0;
    void reset() { used = 0; discard = false; }
    const uint8_t *feed(const uint8_t *p, uint32_t n, uint32_t slotCapacity, bool last, uint32_t &outLen) {
        outLen = 0;
        if (discard) { if (last) reset(); return nullptr; }
        if (!p || !n || n > slotCapacity || n > capacity - used) {
            ++rejected; used = 0; discard = !last; return nullptr;
        }
        if (used == 0 && last) { outLen = n; return p; }
        if (!used) ++started;
        memcpy(storage + used, p, n); used += n;
        if (!last) return nullptr;
        outLen = used; used = 0; ++completed; return storage;
    }
};
