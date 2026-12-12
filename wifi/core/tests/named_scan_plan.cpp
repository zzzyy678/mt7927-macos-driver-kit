// SPDX-License-Identifier: ISC
#include "MtkNamedScanPlan.hpp"
#include "MtkLegacyScanPlan.hpp"
#include <cassert>

int main() {
    const uint8_t channels[] = {1, 6, 11, 13, 36, 40, 44, 48, 52, 144, 149};
    const uint32_t flags[] = {0, 0, 0, CHAN_NO_IR, 0, 0, 0, 0, CHAN_RADAR, CHAN_NO_IR, 0};
    constexpr unsigned count = sizeof(channels);
    mtk_named_scan_request request{};
    memcpy(request.ssid, "labwifi", 7);
    request.length = 7;
    for (unsigned i = 0; i < 4; ++i) {
        assert(mtk_scan_add(&request.legacy, 1, channels[i]));
        assert(mtk_scan_add(&request.active, 1, channels[i]));
    }

    uint8_t next[48]{};
    MtkNamedScanPlan plan{};
    assert(plan.prepare(request, channels, flags, count, 4, true, 0));
    assert(plan.band == 1 && plan.count == 4 && plan.activeCount == 3 && !plan.passive());
    assert(plan.next(next) == 3 && next[0] == 1 && next[2] == 11);
    assert(plan.matches("labwifi", 7) && !plan.matches("labwifi", 6));
    uint8_t tlv[368]{};
    mtkSetScanSsid(tlv, plan, true);
    assert(tlv[4] == 4 && tlv[5] == 1 && tlv[8] == 7 && !memcmp(tlv + 12, "labwifi", 7));
    plan.offset = 3;
    assert(plan.passive() && plan.next(next) == 1 && next[0] == 13);
    memset(tlv, 0, sizeof(tlv));
    mtkSetScanSsid(tlv, plan, false);
    assert(tlv[4] == 1 && !tlv[5] && !tlv[8]);
    assert(mtk_scan_add(&request.legacy, 2, 36));
    assert(!plan.prepare(request, channels, flags, count, 4, true, 0));

    request.legacy = request.active = {};
    for (unsigned i = 4; i < count; ++i) {
        assert(mtk_scan_add(&request.legacy, 2, channels[i]));
        assert(mtk_scan_add(&request.active, 2, channels[i]));
    }
    assert(mtk_scan_add(&request.legacy, 2, 140));
    assert(!plan.prepare(request, channels, flags, count, 4, true, 0));
    request.legacy = request.active;
    assert(!plan.prepare(request, channels, flags, count, 4, false, 0));
    assert(plan.prepare(request, channels, flags, count, 4, true, 0));
    assert(plan.band == 2 && plan.count == 7 && plan.activeCount == 5);
    assert(plan.next(next) == 3 && next[0] == 36 && next[2] == 44);
    plan.offset += 3;
    assert(plan.next(next) == 2 && next[0] == 48 && next[1] == 149);
    plan.offset += 2;
    assert(plan.passive() && plan.next(next) == 2 && next[0] == 52 && next[1] == 144);

    const uint64_t allSix = (uint64_t(1) << 59) - 1;
    request.six = allSix;
    assert(!plan.prepare(request, channels, flags, count, 4, true, allSix));
    request.legacy = request.active = {};
    assert(!plan.prepare(request, channels, flags, count, 4, true, allSix >> 1));
    assert(plan.prepare(request, channels, flags, count, 4, true, allSix));
    assert(plan.band == 3 && plan.count == 59 && plan.passive());
    assert(plan.next(next) == 3 && next[0] == 1 && next[2] == 9);
    plan.offset = 57;
    assert(plan.next(next) == 2 && next[0] == 229 && next[1] == 233);
    plan.offset = 59;
    assert(plan.next(next) == 0);
    memset(request.ssid, 0, sizeof(request.ssid));
    assert(!plan.prepare(request, channels, flags, count, 4, true, allSix));

    request.length = 0;
    request.six = (uint64_t(1) << 1) | (uint64_t(1) << 5) |
                  (uint64_t(1) << 9) | (uint64_t(1) << 13);
    assert(!plan.prepare(request, channels, flags, count, 4, true, (uint64_t(1) << 13) - 1));
    assert(plan.prepare(request, channels, flags, count, 4, true, allSix));
    assert(plan.band == 3 && !plan.length && plan.count == 4 && plan.passive());
    assert(plan.next(next) == 3 && next[0] == 5 && next[2] == 37);
    plan.offset = 3;
    assert(plan.next(next) == 1 && next[0] == 53);

    request.six = 0;
    assert(mtk_scan_add(&request.legacy, 2, 36));
    assert(mtk_scan_add(&request.active, 2, 36));
    assert(mtk_scan_add(&request.legacy, 2, 52));
    assert(mtk_scan_add(&request.active, 2, 52));
    assert(plan.prepare(request, channels, flags, count, 4, true, allSix));
    assert(plan.band == 2 && !plan.length && plan.count == 2 && plan.activeCount == 1);
    plan.offset = 1;
    assert(plan.passive() && plan.next(next) == 1 && next[0] == 52);
}
