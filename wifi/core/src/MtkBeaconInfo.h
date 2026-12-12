// SPDX-License-Identifier: ISC
#pragma once

// Gate-held platform request. param1 receives the 25G241 Apple80211
// BEACON_INFO reply: an MPDU length at 0 and the received MPDU at 4.
#define MTK_CORE_HOME_BEACON_INFO_V1 "MtkWlanHomeBeaconInfoV1"
enum {
    MTK_BEACON_INFO_SIZE = 0x808,
    MTK_BEACON_MPDU_OFFSET = 4,
    MTK_BEACON_MPDU_CAPACITY = 0x800,
};
