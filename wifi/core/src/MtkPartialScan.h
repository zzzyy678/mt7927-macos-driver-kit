// SPDX-License-Identifier: ISC
#ifndef MTK_PARTIAL_SCAN_H
#define MTK_PARTIAL_SCAN_H
#include "MtkScanChannelSet.h"

// Only accepted for one authorized RF2 association. No SSID crosses this ABI.
// This entry uses a passive firmware request across the current 2.4/5 GHz
// domain. Its callbacks and ticket ownership have the same layout as V1.
#define MTK_CORE_PASSIVE_SCAN_V1 "mtk-core-passive-scan-v1"
// Accept an active request as passive only when every selected channel is
// restricted by the current regulatory domain. The callback layout is shared.
#define MTK_CORE_RESTRICTED_SCAN_V1 "mtk-core-restricted-scan-v1"
#define MTK_CORE_PARTIAL_SCAN_V1 "mtk-core-partial-scan-v1"
struct mtk_bss_info;
struct mtk_partial_scan_ops {
    int (*submit)(void *core, const struct mtk_scan_channel_set *set, uint64_t *ticket);
    // 0 pending, 1 completed; negative on stale scope, failure or timeout.
    int (*result)(void *core, uint64_t ticket);
    int (*get_bss)(void *core, uint64_t ticket, uint32_t index, struct mtk_bss_info *out);
};
#endif
