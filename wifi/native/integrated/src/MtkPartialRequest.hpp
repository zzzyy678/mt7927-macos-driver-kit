// SPDX-License-Identifier: ISC
#pragma once
#include "MtkScanChannelSet.h"
#include "MtkNativeScanShape.hpp"

// 25G241 WCL -> BCM startEventScan: up to ten 56-byte alternate records.
// Consume only the length. Names are never retained, emitted or logged here.
struct MtkPartialRequest {
    mtk_scan_channel_set channels{};
    uint64_t sixGroup = 0;
    unsigned empty = 0, named = 0, invalid = 0, noActive = 0;
    bool eligible = false, passive = false;
    bool shortPassiveFollowup(const MtkNativeScanShape &shape) const {
        return eligible && passive && shape.passiveFollowup && shape.channels <= 3;
    }
    explicit MtkPartialRequest(const uint8_t *p, const MtkNativeScanShape &s) {
        for (unsigned i = 0; i < s.channels && i < 400; ++i)
            if (!(MtkNativeScanShape::word(p + 0x60 + 12 * i) & 0x80u)) ++noActive;
        if (s.list > 10) { invalid = 1; return; }
        for (unsigned i = 0; i < s.list; ++i) {
            const unsigned len = MtkNativeScanShape::word(p + 0x1320 + 56 * i);
            if (len > 32) ++invalid;
            else if (len) ++named;
            else ++empty;
        }
        // A 25G241 selection pass can carry three explicitly passive 6 GHz
        // rows. Keep their band separate from the overlapping legacy primaries.
        if (s.selectionSweep && !s.decoded && s.channels && s.channels <= 3 &&
            s.list == 2 && empty == 1 && named == 1 && !invalid) {
            uint64_t primaries = 0;
            for (unsigned i = 0; i < s.channels; ++i) {
                const uint8_t *row = p + 0x58 + 12 * i;
                const unsigned ch = MtkNativeScanShape::word(row + 4);
                if (MtkNativeScanShape::word(row) != 1 || MtkNativeScanShape::word(row + 8) != 0x2002u ||
                    !ch || ch > 233 || (ch & 3u) != 1u) return;
                const uint64_t bit = uint64_t(1) << (ch / 4);
                if (primaries & bit) return;
                primaries |= bit;
            }
            sixGroup = primaries;
            return;
        }
        // The observed 25G241 option-0x128 selection passes contain an
        // explicit wildcard beside one alternate name and up to three 2.4
        // or 5 GHz rows, including transitions between those two bands.
        // Keep the wildcard and RNR semantics and scan those channels.
        const bool legacyGroup = s.legacySweep && s.list == 2 && empty == 1 && named == 1 &&
                                 s.channels <= 3 && !noActive;
        const bool twoSweep = s.legacySweep && !s.list && !noActive && (s.channelFlags & 0x18u) == 8u;
        const bool passiveFollowup = s.passiveFollowup && (!s.list || (empty == 1 && named == 1));
        if (invalid || !(s.ordinary || legacyGroup || twoSweep || passiveFollowup) || !s.decoded ||
            (s.list && !empty) || s.channels > 13) return;
        if (!passiveFollowup && noActive && noActive != s.channels) return;
        passive = passiveFollowup || noActive == s.channels;
        for (unsigned i = 0; i < s.channels; ++i) {
            const uint8_t *row = p + 0x58 + i * 12;
            const unsigned channel = MtkNativeScanShape::word(row + 4);
            const unsigned flags = MtkNativeScanShape::word(row + 8);
            const unsigned band = flags & 8 ? 1 : 2; // s.decoded checked exactly one known band
            if (!passive && (flags & 0x100u)) return;
            if (mtk_scan_has(&channels, band, channel)) return;
            mtk_scan_add(&channels, band, channel);
        }
        eligible = true;
    }
};
