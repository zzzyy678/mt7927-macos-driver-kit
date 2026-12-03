// SPDX-License-Identifier: ISC
#pragma once
#include "MtkScanChannelSet.h"
#include "MtkNativeScanShape.hpp"

// 25G241 WCL -> BCM startEventScan: up to ten 56-byte alternate records.
// Consume only the length. Names are never retained, emitted or logged here.
struct MtkPartialRequest {
    mtk_scan_channel_set channels{};
    unsigned empty = 0, named = 0, invalid = 0, noActive = 0;
    bool eligible = false, passive = false;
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
        if (invalid || !s.ordinary || !s.decoded || (s.list && !empty) || s.channels > 13) return;
        if (noActive && noActive != s.channels) return;
        passive = noActive == s.channels;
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
