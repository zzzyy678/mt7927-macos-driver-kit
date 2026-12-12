// SPDX-License-Identifier: ISC
#pragma once

#include "MtkBeaconInfo.h"
#include <stdint.h>
#include <string.h>

class MtkAssociatedBeacon {
    static constexpr unsigned fixedLength = 36;
    static constexpr uint64_t maxAgeMs = 5000;
    uint8_t frame[MTK_BEACON_MPDU_CAPACITY] = {};
    uint32_t length = 0;
    uint8_t primary = 0, band = 0;
    uint64_t receivedAt = 0, keyGeneration = 0;

    bool matches(uint8_t channel, uint8_t rfBand, uint64_t now, uint64_t generation,
                 const uint8_t peer[6]) const {
        return length && keyGeneration == generation && now >= receivedAt &&
               now - receivedAt < maxAgeMs && channel == primary && rfBand == band &&
               !memcmp(frame + 16, peer, 6);
    }

public:
    bool note(const uint8_t *data, uint32_t size, uint8_t channel, uint8_t rfBand,
              uint64_t now, uint64_t generation, const uint8_t peer[6]) {
        if (size < fixedLength + 2 || size > sizeof(frame) || data[0] != 0x80 ||
            (data[1] & 3) || (peer[0] & 1) || memcmp(data + 10, peer, 6) ||
            memcmp(data + 16, peer, 6)) return false;
        const uint8_t broadcast[6] = {255, 255, 255, 255, 255, 255};
        if (memcmp(data + 4, broadcast, sizeof(broadcast))) return false;

        bool seenSsid = false;
        for (unsigned pos = fixedLength; pos < size;) {
            if (size - pos < 2 || data[pos + 1] > size - pos - 2) return false;
            if (!data[pos]) {
                if (seenSsid || data[pos + 1] > 32) return false;
                seenSsid = true;
            }
            pos += 2 + data[pos + 1];
        }
        memcpy(frame, data, size);
        length = size;
        primary = channel;
        band = rfBand;
        receivedAt = now;
        keyGeneration = generation;
        return true;
    }

    uint64_t lastOn(uint8_t channel, uint8_t rfBand, uint64_t now, uint64_t generation,
                    const uint8_t peer[6]) const {
        return matches(channel, rfBand, now, generation, peer) ? receivedAt : 0;
    }

    bool copy(void *out, uint8_t channel, uint8_t rfBand, uint64_t now, uint64_t generation,
              const uint8_t peer[6]) const {
        if (!out || !matches(channel, rfBand, now, generation, peer)) return false;
        auto *reply = static_cast<uint8_t *>(out);
        memset(reply, 0, MTK_BEACON_INFO_SIZE);
        memcpy(reply, &length, sizeof(length));
        memcpy(reply + MTK_BEACON_MPDU_OFFSET, frame, length);
        return true;
    }
};
