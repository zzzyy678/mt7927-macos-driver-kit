// SPDX-License-Identifier: ISC
#pragma once
#include "MtkScanChannelSet.h"

enum class MtkLegacyScanMode : uint8_t { Active, Passive, Restricted };
// cfg80211 ieee80211_channel_flags shared with domainChannels().
constexpr uint32_t CHAN_NO_IR = 1u << 1, CHAN_RADAR = 1u << 3;

// Preserve the exact requested set, with the firmware's RF2 rows before RF5.
// Selection and the radio mode are checked both on admission and immediately
// before writing the command, against the domain of the current association.
struct MtkLegacyScanPlan {
    uint8_t primary[48] = {};
    unsigned count = 0, two = 0;

    bool select(const mtk_scan_channel_set &request, const uint8_t *channels,
                const uint32_t *flags, unsigned total, unsigned twoCount,
                bool dbdc, MtkLegacyScanMode mode) {
        count = two = 0;
        if (total > sizeof(primary) || twoCount > total) return false;
        mtk_scan_channel_set included{};
        for (unsigned i = 0; i < total; ++i) {
            const unsigned band = i < twoCount ? 1 : 2;
            if (!mtk_scan_has(&request, band, channels[i])) continue;
            const uint32_t restrictions = CHAN_NO_IR | CHAN_RADAR;
            if ((band == 2 && !dbdc) || (mode == MtkLegacyScanMode::Active && flags[i]) ||
                (mode == MtkLegacyScanMode::Restricted && (!flags[i] || (flags[i] & ~restrictions))) ||
                mtk_scan_has(&included, band, channels[i])) return false;
            mtk_scan_add(&included, band, channels[i]);
            primary[count++] = channels[i];
            if (band == 1) ++two;
        }
        return mtk_scan_contains(&included, &request);
    }
};
