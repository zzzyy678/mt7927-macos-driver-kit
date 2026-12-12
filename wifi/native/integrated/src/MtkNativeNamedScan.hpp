// SPDX-License-Identifier: ISC
#pragma once

#include "MtkNativeSixDirected.hpp"
#include "MtkPartialScan.h"

// Accept single-name lists and the selection pass's wildcard high-band
// lists. Keep 6 GHz separate from overlapping legacy primary numbers.
inline unsigned mtkNativeNamedScan(const uint8_t *p, const MtkNativeScanShape &shape,
                                   mtk_named_scan_request &request) {
    const bool wildcardFive = shape.legacySweep && !shape.list && shape.channels >= 4 &&
                              shape.channels <= 36 && (shape.channelFlags & 0x18u) == 0x10u;
    if (shape.legacyDirected || wildcardFive) {
        const unsigned band = (shape.channelFlags & 8u) ? 1 : 2;
        const uint8_t length = uint8_t(shape.ssid);
        if (length && !mtkWclSsid::usable(p + 0x20, length)) return 0;
        for (unsigned i = 0; i < shape.channels; ++i) {
            const uint8_t *row = p + 0x58 + 12*i;
            const unsigned channel = MtkNativeScanShape::word(row + 4);
            const unsigned flags = MtkNativeScanShape::word(row + 8);
            if (mtk_scan_has(&request.legacy, band, channel) || !mtk_scan_add(&request.legacy, band, channel))
                return 0;
            if ((flags & 0x180u) == 0x80u) mtk_scan_add(&request.active, band, channel);
        }
        request.length = length;
        memcpy(request.ssid, p + 0x20, length);
        return band;
    }

    const bool fullSixSurvey = shape.channels == 59;
    if (shape.selectionSweep && !shape.list && (fullSixSurvey || (shape.channels >= 4 && shape.channels <= 15))) {
        uint64_t mask = 0;
        for (unsigned i = 0; i < shape.channels; ++i) {
            const uint8_t *row = p + 0x58 + 12 * i;
            const unsigned channel = MtkNativeScanShape::word(row + 4);
            // WCL supplies either the full set of ordinary primaries or a PSC list.
            if (MtkNativeScanShape::word(row) != 1 || MtkNativeScanShape::word(row + 8) != 0x2002u ||
                channel > 233 || (channel & 3u) != 1u) return 0;
            if (!fullSixSurvey && (channel & 15u) != 5u) return 0;
            const uint64_t bit = uint64_t(1) << (channel / 4);
            if (mask & bit) return 0;
            mask |= bit;
        }
        request.six = mask;
        return 3;
    }

    const MtkNativeSixDirected six(p, shape);
    if (!six.passiveSelection) return 0;
    request.six = six.channels;
    request.length = six.length;
    memcpy(request.ssid, six.ssid, six.length);
    return 3;
}
