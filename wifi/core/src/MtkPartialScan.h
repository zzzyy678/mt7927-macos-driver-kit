// SPDX-License-Identifier: ISC
#ifndef MTK_PARTIAL_SCAN_H
#define MTK_PARTIAL_SCAN_H
#include "MtkScanChannelSet.h"

// No SSID crosses this ABI. The passive entry is for an authorized RF2
// association and uses the current 2.4/5 GHz domain and shared ticket layout.
#define MTK_CORE_PASSIVE_SCAN_V1 "mtk-core-passive-scan-v1"
// Perform a passive fallback for the selected channels when the current
// regulatory domain requires it. The callback layout is shared.
#define MTK_CORE_RESTRICTED_SCAN_V1 "mtk-core-restricted-scan-v1"
// The active entry can also scan a bounded legacy group under a held RF3 grant.
#define MTK_CORE_PARTIAL_SCAN_V1 "mtk-core-partial-scan-v1"
#define MTK_CORE_QUEUED_ACTIVE_SCAN_V1 "mtk-core-queued-active-scan-v1"
typedef int (*mtk_queued_active_scan_fn)(void *core, const struct mtk_scan_channel_set *set, uint64_t *ticket);
// A passive 6 GHz group while the 2.4 or 6 GHz home association is authorized.
#define MTK_CORE_SIX_HOME_SCAN_V1 "mtk-core-six-home-scan-v1"
typedef int (*mtk_six_home_scan_fn)(void *core, uint64_t primaryMask, uint64_t *ticket);
// A single-name pass. Legacy channels and the 6 GHz mask are exclusive.
// Only the subset marked active may transmit a probe, subject to the core's domain.
// Length zero requests a wildcard on the supplied 5 or 6 GHz channels.
#define MTK_CORE_NAMED_SCAN_V1 "mtk-core-named-scan-v1"
struct mtk_named_scan_request {
    struct mtk_scan_channel_set legacy, active;
    uint64_t six;
    uint8_t ssid[32], length;
};
struct mtk_named_scan_ops {
    int (*submit)(void *core, const struct mtk_named_scan_request *request, uint64_t *ticket);
    void (*abandon)(void *core, uint64_t ticket);
};
struct mtk_bss_info;
struct mtk_partial_scan_ops {
    int (*submit)(void *core, const struct mtk_scan_channel_set *set, uint64_t *ticket);
    // 0 pending, 1 completed; negative on stale scope, failure or timeout.
    int (*result)(void *core, uint64_t ticket);
    int (*get_bss)(void *core, uint64_t ticket, uint32_t index, struct mtk_bss_info *out);
};
#endif
