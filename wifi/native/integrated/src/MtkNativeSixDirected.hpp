// SPDX-License-Identifier: ISC
#pragma once

#include "MtkNativeScanShape.hpp"
#include "MtkWclSsid.hpp"

// A single-name 6 GHz query can use a fresh, matching broadcast beacon.
struct MtkNativeSixDirected {
    uint64_t channels = 0;
    uint8_t length = 0;
    uint8_t ssid[32] = {};
    uint8_t bssid[6] = {};
    bool target = false, passiveSelection = false;

    MtkNativeSixDirected(const uint8_t *p, const MtkNativeScanShape &shape) {
        if (!shape.id || p[4] != 1 || shape.type != 1 || shape.tail || !shape.channels ||
            shape.channels > 59 ||
            shape.list > 1 || shape.ssid > sizeof(ssid) || (shape.apMode != 2 && shape.apMode != 3)) return;
        if (shape.target) {
            // The system's final selection probe names one peer on one primary.
            if (shape.options != 0x2a8 || shape.channels != 1 || !shape.ssid ||
                shape.list || (p[0x14] & 1u)) return;
        } else if (shape.options && shape.options != 0x120 && shape.options != 0x128) return;
        // The CoreWLAN all-6 GHz pass carries the sole name in the primary SSID field.
        if (shape.channels > 1 && (shape.list || !shape.ssid || shape.options != 0x128)) return;

        uint64_t primaries = 0;
        bool passive = !shape.target && !shape.list && shape.options == 0x128;
        for (unsigned i = 0; i < shape.channels; ++i) {
            const uint8_t *row = p + 0x58 + 12 * i;
            const uint32_t primary = MtkNativeScanShape::word(row + 4);
            const uint32_t flags = MtkNativeScanShape::word(row + 8);
            if (MtkNativeScanShape::word(row) != 1 || !primary || primary > 233 ||
                (primary - 1) % 4 || (flags & 0x2018u) != 0x2000u ||
                !(flags & 2u) || (flags & ~0x21fau)) return;
            const uint64_t bit = uint64_t(1) << (primary / 4);
            if (primaries & bit) return;
            primaries |= bit;
            passive &= flags == 0x2002u;
        }

        const uint8_t *name = p + 0x20;
        unsigned size = shape.ssid;
        if (shape.list) {
            const unsigned alternate = MtkNativeScanShape::word(p + 0x1320);
            if (!alternate || alternate > sizeof(ssid) ||
                (size && (size != alternate || memcmp(name, p + 0x1324, size)))) return;
            name = p + 0x1324;
            size = alternate;
        }
        if (!mtkWclSsid::usable(name, uint8_t(size))) return;
        channels = primaries;
        length = uint8_t(size);
        memcpy(ssid, name, size);
        target = shape.target;
        passiveSelection = passive;
        if (target) memcpy(bssid, p + 0x14, sizeof(bssid));
    }

    bool contains(unsigned primary) const {
        return primary && primary <= 233 && (primary & 3u) == 1 &&
               (channels & (uint64_t(1) << (primary / 4)));
    }

    bool matchesPeer(const uint8_t *peer) const {
        return !target || !memcmp(bssid, peer, sizeof(bssid));
    }

    bool nameIsBroadcast(const uint8_t *ie, unsigned size) const {
        return mtkWclSsid::matchesBeaconName(ssid, length, ie, size);
    }
};
