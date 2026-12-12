// SPDX-License-Identifier: ISC
#pragma once
#include <stdint.h>
#include "MtkScanChannelSet.h"
#include <string.h>

// 25G241 IO80211ScanRequest::getScanRequestForDriver writes the full 0x1550
// byte request. Its driver-side type may differ from the originating scan type.
struct MtkNativeScanShape {
    uint32_t id = 0, type = 0, channels = 0, ssid = 0, list = 0, pass = 0;
    bool target = false, wildcard = false, decoded = false, subset = false;
    mtk_scan_channel_set channelSet{};
    uint32_t channelFingerprint = 0, channelFlags = 0, apMode = 0;
    uint8_t header[0x58] = {};
    uint32_t tail = 0, options = 0;
    bool rnrResults = false;
    bool ordinary = false, selectionSweep = false, legacySweep = false, legacyDirected = false;
    bool passiveFollowup = false;

    static uint32_t word(const uint8_t *p) {
        return uint32_t(p[0]) | uint32_t(p[1]) << 8 | uint32_t(p[2]) << 16 | uint32_t(p[3]) << 24;
    }
    explicit MtkNativeScanShape(const uint8_t *p) {
        id = word(p); pass = word(p + 8); type = word(p + 0x40);
        channels = word(p + 0x54); ssid = word(p + 0x1c);
        list = word(p + 0x1318); tail = word(p + 0x154c);
        const uint8_t null[6] = {}, broadcast[6] = {255,255,255,255,255,255};
        target = memcmp(p + 0x14, null, 6) && memcmp(p + 0x14, broadcast, 6);
        // A named alternate SSID, channel list, passive or special driver
        // request retains the original scan behavior.
        wildcard = type == 1 && !target && !ssid && !channels && !list;
        if (wildcard) memcpy(header, p, sizeof(header));
        apMode = word(p + 0x10); options = word(p + 0x44);
        // 25G241 WCL -> Broadcom escan: 0x08 permits specified prohibited
        // channels (the core still enforces its own domain); 0x100 includes
        // the originating BSS when its RNR matches.
        const bool stationRequest = id && p[4] == 1 && (apMode == 2 || apMode == 3) && !target && !tail;
        rnrResults = options == 0x108;
        ordinary = stationRequest && type == 1 && !ssid && (!options || rnrResults);
        const bool selectionRequest = stationRequest && type == 1 && options == 0x128;
        selectionSweep = selectionRequest && !ssid && list <= 10;
        if (!channels || channels > 400) return;
        // 25G241 normalizes each driver's row to 20 MHz. Flags outside the
        // understood band, width and channel attributes require a real scan.
        decoded = true;
        channelFingerprint = 2166136261u;
        for (unsigned i = 0; i < channels; ++i) {
            const uint8_t *row = p + 0x58 + 12 * i;
            const uint32_t version = word(row), primary = word(row + 4), flags = word(row + 8);
            for (unsigned j = 0; j < 12; ++j)
                channelFingerprint = (channelFingerprint ^ row[j]) * 16777619u;
            channelFlags |= flags;
            const unsigned bandFlags = flags & (0x2000u | 0x18u);
            const unsigned band = bandFlags == 0x8 ? 1u : bandFlags == 0x10 ? 2u : 0u;
            if (version != 1 || !band || (flags & ~0x1fau) || !(flags & 2u) ||
                (band == 1 ? primary > 14 : primary <= 14) ||
                !mtk_scan_add(&channelSet, band, primary)) decoded = false;
        }
        subset = decoded && ordinary && !list;
        legacySweep = decoded && selectionSweep;
        const uint32_t bands = channelFlags & 0x18u;
        // The short FILS/RNR follow-up can request only legacy channels.
        // Keep its exact passive scope and the existing RNR source check.
        const bool legacyFils = options == 0x148 && channels <= 3 && !(channelFlags & ~0x1au);
        const bool rf2Rnr = options == 0x10b && channels <= 13 && bands == 0x8u;
        const bool listedFils = type == 1 && list == 2 && legacyFils;
        passiveFollowup = stationRequest && !ssid && decoded &&
                          ((type == 2 && !list && (legacyFils || rf2Rnr)) || listedFils);
        rnrResults |= passiveFollowup;
        legacyDirected = decoded && selectionRequest && ssid && ssid <= 32 && !list &&
                         channels <= 36 && (bands == 0x8u || bands == 0x10u);
    }
    MtkNativeScanShape() = default;
    bool repeats(const MtkNativeScanShape &old) const {
        return id && wildcard && old.wildcard && tail == old.tail &&
               !memcmp(header, old.header, sizeof(header));
    }
};
