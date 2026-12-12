// SPDX-License-Identifier: ISC
#include "MtkPartialRequest.hpp"
#include "MtkNativeNamedScan.hpp"
#include <cassert>

namespace {
void word(uint8_t *request, unsigned offset, uint32_t value) {
    for (unsigned i = 0; i < 4; ++i) request[offset + i] = uint8_t(value >> (8 * i));
}
void channel(uint8_t *request, unsigned index, unsigned primary, uint32_t flags) {
    word(request, 0x58 + 12 * index, 1);
    word(request, 0x5c + 12 * index, primary);
    word(request, 0x60 + 12 * index, flags);
}
MtkPartialRequest parse(const uint8_t *request) {
    return MtkPartialRequest(request, MtkNativeScanShape(request));
}
}

int main() {
    uint8_t request[0x1550] = {};
    request[4] = 1;
    word(request, 0, 1);
    word(request, 0x10, 3);
    word(request, 0x40, 1);
    word(request, 0x44, 0x128);
    word(request, 0x54, 3);
    channel(request, 0, 1, 0x8a);
    channel(request, 1, 6, 0x8a);
    channel(request, 2, 11, 0x8a);
    word(request, 0x1318, 2);
    word(request, 0x1320 + 56, 7);
    memcpy(request + 0x1324 + 56, "labwifi", 7);

    auto group = parse(request);
    assert(group.eligible && !group.passive && group.empty == 1 && group.named == 1);
    assert(mtk_scan_has(&group.channels, 1, 1) && mtk_scan_has(&group.channels, 1, 6));
    assert(!mtk_scan_has(&group.channels, 1, 2));

    // 25G241 ordinary selection pass observed on the live 6 GHz link.
    channel(request, 0, 157, 0x92);
    channel(request, 1, 161, 0x92);
    channel(request, 2, 165, 0x92);
    auto five = parse(request);
    assert(five.eligible && !five.passive && five.empty == 1 && five.named == 1);
    assert(mtk_scan_has(&five.channels, 2, 157) && mtk_scan_has(&five.channels, 2, 165));
    assert(!mtk_scan_has(&five.channels, 2, 149));
    channel(request, 2, 165, 0x192);
    assert(!parse(request).eligible);
    channel(request, 2, 165, 0x201a);
    assert(!parse(request).eligible);

    channel(request, 0, 1, 0x2002);
    channel(request, 1, 9, 0x2002);
    channel(request, 2, 13, 0x2002);
    const uint64_t sixMask = (1ULL << 0) | (1ULL << 2) | (1ULL << 3);
    auto six = parse(request);
    assert(!six.eligible && six.sixGroup == sixMask && six.noActive == 3);
    channel(request, 2, 9, 0x2002);
    assert(!parse(request).sixGroup);
    channel(request, 2, 13, 0x2082);
    assert(!parse(request).sixGroup);
    channel(request, 2, 13, 0x8a);
    assert(!parse(request).sixGroup);

    channel(request, 0, 9, 0x8a);
    channel(request, 1, 10, 0x8a);
    channel(request, 2, 36, 0x92);
    auto mixed = parse(request);
    assert(mixed.eligible && !mixed.passive && mixed.empty == 1 && mixed.named == 1);
    assert(mtk_scan_has(&mixed.channels, 1, 9) && mtk_scan_has(&mixed.channels, 1, 10));
    assert(mtk_scan_has(&mixed.channels, 2, 36) && !mtk_scan_has(&mixed.channels, 1, 36));
    channel(request, 2, 11, 0xa);
    assert(!parse(request).eligible);
    channel(request, 2, 10, 0x8a);
    assert(!parse(request).eligible);
    channel(request, 2, 11, 0x8a);
    word(request, 0x1320, 7);
    assert(!parse(request).eligible);
    word(request, 0x1320, 0);
    word(request, 0x54, 4);
    channel(request, 3, 8, 0x8a);
    assert(!parse(request).eligible);

    // The full 2.4 GHz selection pass carries no alternate SSID records.
    word(request, 0x1318, 0);
    word(request, 0x54, 11);
    for (unsigned i = 0; i < 11; ++i) channel(request, i, i + 1, 0x8a);
    auto sweep = parse(request);
    assert(sweep.eligible && !sweep.passive && sweep.empty == 0 && sweep.named == 0);
    assert(mtk_scan_has(&sweep.channels, 1, 1) && mtk_scan_has(&sweep.channels, 1, 11));
    channel(request, 10, 10, 0x8a);
    assert(!parse(request).eligible);
    channel(request, 10, 36, 0x92);
    assert(!parse(request).eligible);
    channel(request, 10, 11, 0xa);
    assert(!parse(request).eligible);

    word(request, 0x1c, 7);
    memcpy(request + 0x20, "labwifi", 7);
    mtk_named_scan_request named{};
    assert(mtkNativeNamedScan(request, MtkNativeScanShape(request), named) == 1);
    assert(named.length == 7 && mtk_scan_has(&named.legacy, 1, 11));
    assert(mtk_scan_has(&named.active, 1, 1) && !mtk_scan_has(&named.active, 1, 11));
    assert(!parse(request).eligible);
    channel(request, 10, 10, 0x8a);
    named = {};
    assert(!mtkNativeNamedScan(request, MtkNativeScanShape(request), named));

    word(request, 0x54, 59);
    for (unsigned i = 0; i < 59; ++i) channel(request, i, 1 + 4*i, 0x2002);
    named = {};
    assert(mtkNativeNamedScan(request, MtkNativeScanShape(request), named) == 3);
    assert(named.length == 7 && named.six == (uint64_t(1) << 59) - 1);
    channel(request, 0, 1, 0x2082);
    named = {};
    assert(!mtkNativeNamedScan(request, MtkNativeScanShape(request), named));

    // The full wildcard 5 GHz pass has no alternate SSID and retains the
    // requested rows, including DFS rows which the core must scan passively.
    word(request, 0x1c, 0);
    word(request, 0x54, 4);
    channel(request, 0, 36, 0x92);
    channel(request, 1, 40, 0x92);
    channel(request, 2, 44, 0x92);
    channel(request, 3, 52, 0x192);
    named = {};
    assert(mtkNativeNamedScan(request, MtkNativeScanShape(request), named) == 2);
    assert(!named.length && !named.six && mtk_scan_has(&named.legacy, 2, 52));
    assert(mtk_scan_has(&named.active, 2, 36) && !mtk_scan_has(&named.active, 2, 52));
    channel(request, 3, 11, 0x8a);
    named = {};
    assert(!mtkNativeNamedScan(request, MtkNativeScanShape(request), named));

    word(request, 0x54, 15);
    uint64_t psc = 0;
    for (unsigned i = 0; i < 15; ++i) {
        const unsigned primary = 5 + 16 * i;
        channel(request, i, primary, 0x2002);
        psc |= uint64_t(1) << (primary / 4);
    }
    assert(mtkNativeNamedScan(request, MtkNativeScanShape(request), named) == 3);
    assert(!named.length && named.six == psc);
    channel(request, 14, 213, 0x2002);
    assert(!mtkNativeNamedScan(request, MtkNativeScanShape(request), named));
    channel(request, 14, 225, 0x2002);
    assert(!mtkNativeNamedScan(request, MtkNativeScanShape(request), named));
    channel(request, 14, 229, 0x2082);
    assert(!mtkNativeNamedScan(request, MtkNativeScanShape(request), named));

    word(request, 0x54, 59);
    for (unsigned i = 0; i < 59; ++i) channel(request, i, 1 + 4 * i, 0x2002);
    named = {};
    assert(mtkNativeNamedScan(request, MtkNativeScanShape(request), named) == 3);
    assert(!named.length && named.six == (uint64_t(1) << 59) - 1);
    channel(request, 58, 229, 0x2002);
    assert(!mtkNativeNamedScan(request, MtkNativeScanShape(request), named));
    channel(request, 58, 237, 0x2002);
    assert(!mtkNativeNamedScan(request, MtkNativeScanShape(request), named));
    channel(request, 58, 233, 0x2082);
    assert(!mtkNativeNamedScan(request, MtkNativeScanShape(request), named));
    channel(request, 58, 233, 0x2002);
    word(request, 0x54, 58);
    assert(!mtkNativeNamedScan(request, MtkNativeScanShape(request), named));

    word(request, 0x40, 2);
    word(request, 0x44, 0x10b);
    word(request, 0x54, 3);
    channel(request, 0, 1, 0x8a);
    channel(request, 1, 6, 0xa);
    channel(request, 2, 11, 0x8a);
    const MtkNativeScanShape followup(request);
    assert(followup.passiveFollowup && followup.rnrResults && !followup.subset);
    auto listen = parse(request);
    assert(listen.eligible && listen.passive && mtk_scan_has(&listen.channels, 1, 6));
    assert(listen.shortPassiveFollowup(followup));
    word(request, 0x54, 4);
    channel(request, 3, 3, 0x8a);
    const MtkNativeScanShape widerFollowup(request);
    assert(widerFollowup.passiveFollowup && parse(request).eligible);
    assert(!parse(request).shortPassiveFollowup(widerFollowup));
    word(request, 0x54, 3);
    channel(request, 2, 6, 0x8a);
    assert(!parse(request).eligible);
    assert(!parse(request).shortPassiveFollowup(MtkNativeScanShape(request)));
    channel(request, 2, 36, 0x92);
    assert(!parse(request).eligible);
    channel(request, 2, 11, 0x8a);
    word(request, 0x44, 0x10a);
    assert(!parse(request).eligible);
    word(request, 0x44, 0x10b);
    word(request, 0x1c, 7);
    assert(!parse(request).eligible);

    word(request, 0x1c, 0);
    word(request, 0x44, 0x148);
    word(request, 0x54, 2);
    channel(request, 0, 1, 0xa);
    channel(request, 1, 149, 0x12);
    const MtkNativeScanShape filsFollowup(request);
    const auto legacyFils = parse(request);
    assert(filsFollowup.rnrResults && legacyFils.shortPassiveFollowup(filsFollowup));
    assert(mtk_scan_has(&legacyFils.channels, 1, 1) && mtk_scan_has(&legacyFils.channels, 2, 149));
    channel(request, 1, 149, 0x92);
    assert(!parse(request).eligible);
    channel(request, 1, 97, 0x2002);
    assert(!parse(request).eligible);
    channel(request, 1, 1, 0xa);
    assert(!parse(request).eligible);
    channel(request, 1, 149, 0x12);
    word(request, 0x1318, 2);
    assert(!parse(request).eligible);
    // The same FILS request can arrive as driver type 1, with a wildcard
    // and one named alternate. A list without that pair is not equivalent.
    word(request, 0x40, 1);
    word(request, 0x1320 + 56, 10);
    const auto listed = parse(request);
    assert(listed.shortPassiveFollowup(MtkNativeScanShape(request)));
    assert(mtk_scan_has(&listed.channels, 1, 1) && mtk_scan_has(&listed.channels, 2, 149));
    word(request, 0x1320, 3);
    assert(!parse(request).eligible);
    word(request, 0x1320 + 56, 0);
    assert(parse(request).eligible);
    channel(request, 1, 149, 0x92);
    assert(!parse(request).eligible);
    channel(request, 1, 149, 0x12);
    word(request, 0x1320 + 56, 33);
    assert(!parse(request).eligible);
    word(request, 0x1320, 0);
    word(request, 0x1320 + 56, 0);
    assert(!parse(request).eligible);
    word(request, 0x40, 2);
    word(request, 0x1318, 0);
    request[0x14] = 2;
    assert(!parse(request).eligible);
}
