// SPDX-License-Identifier: ISC
#pragma once
#include "MtkCoreApi.h"
#include "MtkChanspec.h"
#include <stdint.h>
#include <stddef.h>
#include <string.h>

namespace MtkNativeChannels {
// 25G241 IO80211InfraInterface::loadChannelInfo, ChanSpecIsPassiveChan and
// IO80211AWDLPeerManager::isValidChannel. Each parallel array has 400 entries.
struct NativeInfo {
    uint32_t version, reserved;
    uint8_t country[4];
    uint16_t count, spec[400];
    uint8_t channel[400], indoor[400], dfs[400], passive[400], width40[400], width80[400];
    uint32_t firmwareSpec[400], bitmap[400];
    uint8_t width160[400], six[400], tail[0x2720 - 0x1c30];
};
static_assert(sizeof(NativeInfo) == 0x2720 && offsetof(NativeInfo, count) == 0xc);
static_assert(offsetof(NativeInfo, channel) == 0x32e && offsetof(NativeInfo, indoor) == 0x4be);
static_assert(offsetof(NativeInfo, dfs) == 0x64e && offsetof(NativeInfo, passive) == 0x7de);
static_assert(offsetof(NativeInfo, width40) == 0x96e && offsetof(NativeInfo, width80) == 0xafe);
static_assert(offsetof(NativeInfo, firmwareSpec) == 0xc90 && offsetof(NativeInfo, bitmap) == 0x12d0);
static_assert(offsetof(NativeInfo, width160) == 0x1910 && offsetof(NativeInfo, six) == 0x1aa0);
struct WclEntry {
    uint16_t spec;
    uint8_t reserved[4], channel, flags;
};
struct WclInfo {
    WclEntry rows[400];
    uint16_t count;
    uint8_t country[3], supportsSix;
};
static_assert(sizeof(WclInfo) == 0xc86 && offsetof(WclInfo, count) == 0xc80);
struct SupportedRow { uint32_t version, primary, flags; };
struct SupportedInfo {
    uint32_t version, count;
    SupportedRow rows[400];
};
static_assert(offsetof(SupportedInfo,rows) == 8 && sizeof(SupportedRow) == 12);
struct Snapshot {
    uint8_t legacy[64];
    uint32_t legacyCount;
    mtk_rf3_channels six;
};
static_assert(64 + 59 * 4 < 400 && sizeof(mtk_rf3_channels) == 252);

inline bool named(const uint8_t cc[2]) {
    return cc[0] >= 'A' && cc[0] <= 'Z' && cc[1] >= 'A' && cc[1] <= 'Z' &&
           cc[0] != 'X' && !(cc[0] == 'Z' && cc[1] == 'Z');
}
inline bool currentCountry(const mtk_rf3_channels &six) {
    return six.size == sizeof(six) && (six.flags & MTK_RF3_DOMAIN_CURRENT) &&
           (six.flags & (MTK_RF3_OS_CONFIRMED | MTK_RF3_BOOT_COUNTRY)) && named(six.country);
}
inline bool validRows(const mtk_rf3_channels &six) {
    if (!currentCountry(six) || !(six.flags & MTK_RF3_HW_READY) || !six.count ||
        six.count > 59 || (six.country[0] == 'C' && six.country[1] == 'N')) return false;
    uint64_t allowed[4] = {};
    unsigned previous = 0;
    for (unsigned i = 0; i < six.count; ++i) {
        const auto &row = six.channels[i];
        if (row.primary <= previous || row.primary > 233 || (row.primary & 3) != 1 ||
            !(row.widths & 1) || row.widths > 15 || (row.widths & (row.widths + 1))) return false;
        previous = row.primary;
        for (unsigned w = 0; w < 4; ++w)
            if (row.widths & (1u << w)) allowed[w] |= uint64_t(1) << (row.primary / 4);
    }
    // A wide channel needs every constituent 20 MHz channel to exist with the
    // same permission. Reject the snapshot atomically on a malformed group.
    for (unsigned w = 1; w < 4; ++w) {
        const unsigned span = 1u << w;
        const uint64_t block = (uint64_t(1) << span) - 1;
        for (unsigned i = 0; i < 59; i += span) {
            uint64_t bits = (allowed[w] >> i) & block;
            if (bits && bits != block) return false;
        }
    }
    return true;
}
inline void country(uint8_t *to, const mtk_rf3_channels &six) {
    to[0] = currentCountry(six) ? six.country[0] : 'X';
    to[1] = currentCountry(six) ? six.country[1] : 'Z';
}
// Identify the channel table consumed by an Apple cache. A pending or withdrawn
// region has no RF3 permissions, independent of its previous domain generation.
constexpr uint64_t unknownTable = uint64_t(0x585a) << 8;
inline uint64_t tableKey(const mtk_rf3_channels &six) {
    if (!currentCountry(six)) return unknownTable;
    return (uint64_t(six.domain_generation) << 32) | (uint64_t(six.country[0]) << 16) |
           (uint64_t(six.country[1]) << 8) | six.count;
}
inline uint16_t sixSpec(uint8_t primary, unsigned width) {
    const unsigned span = 1u << width;
    const unsigned low = 1 + ((primary - 1) / (4 * span)) * 4 * span;
    return mtkSixChanspec(primary, static_cast<uint8_t>(width), static_cast<uint8_t>(low + 2 * (span - 1)));
}
inline uint16_t legacySpec(uint8_t primary) {
    return uint16_t((primary > 14 ? 0xd000u : 0x1000u) | primary);
}
inline void supported(SupportedInfo &out, const Snapshot &snapshot) {
    out.version = 1;
    out.count = 0;
    for (unsigned i = 0; i < snapshot.legacyCount; ++i) {
        const uint8_t ch = snapshot.legacy[i];
        out.rows[out.count++] = {1, ch, (ch > 14 ? 0x10u : 8u) | 0x82u};
    }
    for (unsigned i = 0; i < snapshot.six.count; ++i) {
        const auto &row = snapshot.six.channels[i];
        const uint32_t flags[4] = {2, ((row.primary / 4) & 1) ? 4u : 0x204u, 0x400, 0x800};
        for (unsigned w = 0; w < 4; ++w)
            if (row.widths & (1u << w))
                out.rows[out.count++] = {1, row.primary, 0x2000u | flags[w]};
    }
}
inline void wcl(WclInfo &out, const Snapshot &snapshot) {
    memset(&out, 0, sizeof(out));
    country(out.country, snapshot.six);
    for (unsigned i = 0; i < snapshot.legacyCount; ++i) {
        const uint8_t ch = snapshot.legacy[i];
        auto &r = out.rows[out.count++];
        r.channel = ch;
        r.spec = legacySpec(ch);
        r.flags = (ch >= 52 && ch <= 144) ? 6 : 0;
    }
    for (unsigned i = 0; i < snapshot.six.count; ++i) {
        const auto &row = snapshot.six.channels[i];
        auto &r = out.rows[out.count++];
        r.channel = row.primary;
        // WCLDeviceConfiguration::isChannelValid compares the low byte
        // directly against the primary. Wide specs encode a center there.
        r.spec = sixSpec(row.primary, 0);
        r.flags = 4; // passive
    }
    out.supportsSix = snapshot.six.count != 0;
}
inline void native(NativeInfo &out, const Snapshot &snapshot) {
    memset(&out, 0, sizeof(out));
    out.version = 1;
    country(out.country,snapshot.six);
    for (unsigned i = 0; i < snapshot.legacyCount; ++i) {
        const uint8_t ch = snapshot.legacy[i];
        const bool dfs = ch >= 52 && ch <= 144;
        out.spec[i] = out.firmwareSpec[i] = legacySpec(ch);
        out.channel[i] = ch;
        out.dfs[i] = out.passive[i] = dfs;
        out.bitmap[i] = 3u | (ch > 14 ? 4u : 0u) | (dfs ? 40u : 0u);
    }
    out.count = static_cast<uint16_t>(snapshot.legacyCount);
    for (unsigned i = 0; i < snapshot.six.count; ++i) {
        const auto &row = snapshot.six.channels[i];
        const unsigned j = out.count++;
        out.spec[j] = out.firmwareSpec[j] = sixSpec(row.primary, 0);
        out.channel[j] = row.primary;
        out.indoor[j] = out.passive[j] = out.six[j] = 1;
        out.width40[j] = (row.widths & 2) != 0;
        out.width80[j] = (row.widths & 4) != 0;
        out.width160[j] = (row.widths & 8) != 0;
        out.bitmap[j] = 3u | 0x200u | 32u; // RF3 and passive; indoor is a separate field
    }
}
} // namespace MtkNativeChannels
