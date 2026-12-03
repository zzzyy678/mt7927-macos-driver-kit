// SPDX-License-Identifier: ISC
#pragma once
#include <stdint.h>
#include <string.h>

// These limits describe our receiver. HT advertises an A-MSDU body length;
// VHT and 5 GHz HE advertise the full MPDU including the FCS.
static inline bool mtkLargeRxAmsdu(bool mt7927, unsigned channel) {
    return mt7927 && channel > 14 && channel <= 177;
}
static inline uint32_t mtkRxAmsduLimit(bool large, bool vht, bool htPpdu, bool aggregate,
                                      unsigned hdr, bool ccmp) {
    if (!large) return 3839;
    if (hdr != 26 && hdr != 30) return 0;
    const unsigned outer = hdr + (ccmp ? 16u : 0u) + 4u;
    if (htPpdu || !vht) return aggregate ? 4095u - outer : 7935u;
    return 7991u - outer;
}

// Extension 59 describes the receiver's maximum *whole* MPDU. The raw and
// hardware-split paths use the same ceiling after removing the on-air overhead.
constexpr uint8_t mtkSixRxMpduField(bool large) { return large ? (1u << 6) : 0; }
constexpr uint32_t mtkSixRxAmsduLimit(bool large, uint32_t headerBytes) {
    return (large ? 7991u : 3895u) - headerBytes - 16u - 4u; // QoS, CCMP and FCS
}

// MT7927 non-translated deaggregation emits one 802.11 header and one
// unpadded MSDU per RXD. The first/middle/last payload format is 3/2/1.
struct MtkRxAmsduPartial {
    static constexpr uint32_t legacyBytes = 3839;
    static constexpr uint32_t capacity = 7991 - 26 - 4; // largest possible body with a three-address QoS header
    uint8_t bytes[capacity];
    uint32_t limit = legacyBytes, subframes = 0;
    uint32_t used = 0, serial = 0, started = 0;
    uint16_t sequence = 0;
    uint8_t tid = 0, headerBytes = 0;
    uint64_t pn = 0;
    bool secure = false;

    void reset() { used = 0; }

    // Store unpadded records back-to-back. The on-air accounting includes the
    // inter-subframe alignment bytes even though hardware omits them from DMA.
    uint32_t airBytes = 0;
    bool unpackRaw(const uint8_t *body, uint32_t length, uint32_t bodyLimit, const uint8_t *local);
    bool append(uint8_t format, uint32_t stamp, uint32_t now, uint16_t sn, uint8_t trafficId,
                bool protectedFrame, uint64_t packetNumber, const uint8_t *sub, uint32_t length,
                uint32_t newLimit = legacyBytes, uint8_t header = 26) {
        if (format == 3) {
            reset(); airBytes = 0; subframes = 0; started = now; sequence = sn; tid = trafficId;
            limit = newLimit < capacity ? newLimit : capacity;
            secure = protectedFrame; pn = packetNumber; headerBytes = header;
        } else if ((format != 2 && format != 1) || !used || stamp != serial + 1 || now - started >= 100 ||
                   sequence != sn || trafficId != tid || secure != protectedFrame || pn != packetNumber || headerBytes != header) {
            reset(); return false;
        }
        const uint32_t start = (airBytes + 3u) & ~3u;
        if (start > limit || length > limit - start || length > capacity - used) { reset(); return false; }
        memcpy(bytes + used, sub, length);
        used += length; airBytes = start + length; serial = stamp; ++subframes;
        return true;
    }
};

static inline bool mtkRxAmsduSubframe(const uint8_t *s, uint32_t bytes, const uint8_t *local, bool first) {
    static const uint8_t snap[6] = {0xaa,0xaa,3,0,0,0};
    static const uint8_t bridge[6] = {0xaa,0xaa,3,0,0,0xf8};
    static const uint8_t zero[6] = {};
    if (bytes < 22 || bytes > 1522 || ((uint32_t(s[12]) << 8) | s[13]) != bytes-14) return false;
    if ((first || !(s[0] & 1)) && memcmp(s, local, 6)) return false;
    if (!memcmp(s, snap, 6) || !memcmp(s, bridge, 6) || (s[6] & 1) ||
        !memcmp(s+6, zero, 6) || !memcmp(s+6, local, 6)) return false;
    if (memcmp(s+14,snap,6) && memcmp(s+14,bridge,6)) return false;
    uint32_t offset = 20;
    uint16_t protocol = uint16_t(s[offset]) << 8 | s[offset + 1];
    while (protocol == 0x8100 || protocol == 0x88a8 || protocol == 0x9100) {
        offset += 4;
        if (bytes < offset + 2) return false;
        protocol = uint16_t(s[offset]) << 8 | s[offset + 1];
    }
    return protocol >= 0x0600 && protocol != 0x888e;
}

// Format zero has one on-air A-MSDU after the actual 802.11 header. Only
// hardware-split records carry the extra two bytes after their repeated header.
inline bool MtkRxAmsduPartial::unpackRaw(const uint8_t *body, uint32_t length,
                                         uint32_t bodyLimit, const uint8_t *local) {
    reset();
    airBytes = subframes = 0;
    if (length < 22 || length > bodyLimit || length > capacity) return false;
    for (uint32_t pos = 0; pos < length;) {
        const uint32_t left = length - pos;
        if (left < 22) break;
        const uint8_t *s = body + pos;
        const uint32_t subLength = 14u + (uint32_t(s[12]) << 8) + s[13];
        if (subLength > left || !mtkRxAmsduSubframe(s, subLength, local, !pos)) break;
        memcpy(bytes + used, s, subLength);
        used += subLength;
        ++subframes;
        if (subLength == left) { airBytes = length; return true; }
        const uint32_t stride = (subLength + 3u) & ~3u;
        if (stride >= left) break;
        pos += stride;
    }
    reset();
    return false;
}
