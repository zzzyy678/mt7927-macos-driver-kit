// SPDX-License-Identifier: ISC
#pragma once
#include <stdint.h>

// Only arm after a recent burst of real HE80 unicast IP delivered on this association.
// Count MCU and host demand over separate samples; tolerate a few stray MAIN descriptors.
struct MtkEarlyPark {
    struct Sample {
        uint64_t ms, peer, wide, main, mcu;
        uint32_t delivered, tx;
    };
    Sample previous{}, lastPeer{};
    uint64_t epoch = 0, usedEpoch = 0, bulkAt = 0;
    uint64_t validatingEpoch = 0, mainAtGrant = 0, peerAtGrant = 0;
    uint32_t deliveredAtGrant = 0;
    uint32_t attempts = 0, txIntervals = 0, mcuIntervals = 0;
    bool sampling = false, armed = false, sawGrant = false;

    void pause() { sampling = armed = false; }

    bool observe(uint64_t owner, const Sample &s, bool requireFlatMain = true, uint64_t maxBulkAge = 4500, bool allowHostTrigger = true) {
        if (!owner || usedEpoch == owner) return false;
        if (!sampling || owner != epoch || s.ms < previous.ms || s.ms - previous.ms > 750) {
            pause();
            sampling = true; epoch = owner; previous = s;
            return false;
        }
        if (s.ms - previous.ms < 250) return false;
        const Sample old = previous;
        previous = s;
        if (s.peer != old.peer) {
            if (s.wide - old.wide >= 16 && uint32_t(s.delivered - old.delivered) >= 16) {
                armed = true; bulkAt = s.ms;
            }
            lastPeer = s; txIntervals = mcuIntervals = 0;
            return false;
        }
        if (!armed) return false;
        if (s.ms - bulkAt > maxBulkAge || (requireFlatMain && s.main - lastPeer.main > 4)) {
            armed = false; return false;
        }
        if (s.tx != old.tx) ++txIntervals;
        if (s.mcu != old.mcu) ++mcuIntervals;
        if (!allowHostTrigger || s.ms - lastPeer.ms < 2000 || uint32_t(s.tx - lastPeer.tx) < 4 ||
            txIntervals < 2 || mcuIntervals < 2) return false;
        usedEpoch = owner; ++attempts; armed = false;
        return true;
    }
};
