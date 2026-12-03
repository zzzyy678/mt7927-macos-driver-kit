// SPDX-License-Identifier: ISC
#pragma once
#include <stddef.h>
#include <stdint.h>
#include <string.h>

constexpr uint16_t MTK_EHT80_BSS_TAG = 0x1e;
constexpr uint16_t MTK_EHT80_BSS_LEN = 16;
constexpr uint16_t MTK_EHT80_STA_TAG = 0x22;
constexpr uint16_t MTK_EHT80_STA_LEN = 40;
constexpr uint8_t MTK_EHT80_BSS_PHY_EXT = 0x04; // BSS_INFO_BASIC, byte 30 (5 GHz BE)
constexpr uint8_t MTK_EHT6_BSS_PHY_EXT = 0x08;  // PHY_MODE_BE_6G, in addition to AX_6G
constexpr uint8_t MTK_EHT80_STA_PHY = 0x80;     // STA_REC_PHY, byte 6 (EHT PHY type)

// opBody starts at the extension ID of the received EHT Operation IE. Windows
// 5275 nicUniCmdBssInfoTagEht copies parameter bits 0/1 into bytes 4/5.
// The RLM supplies channel geometry even when optional EHT Operation Info is absent.
static inline bool mtkEhtWriteBss80(uint8_t *tlv, const uint8_t *opBody,
                                    size_t opLen, uint8_t centerChannel) {
    if (!tlv || !opBody || opLen < 6 || opBody[0] != 106)
        return false;
    const bool opInfo = (opBody[1] & 1) != 0;
    const bool bitmap = (opBody[1] & 2) != 0;
    if (opInfo && (opLen < 9 || (opBody[6] & 7) != 2 || !centerChannel ||
                   opBody[7] != centerChannel || opBody[8] != 0))
        return false;
    if (bitmap && (!opInfo || opLen < 11 || opBody[9] != 0 || opBody[10] != 0))
        return false;
    memset(tlv, 0, MTK_EHT80_BSS_LEN);
    tlv[0] = MTK_EHT80_BSS_TAG;
    tlv[2] = MTK_EHT80_BSS_LEN;
    tlv[4] = opInfo;
    tlv[5] = bitmap;
    if (opInfo)
        memcpy(tlv + 6, opBody + 6, 3); // control, CCFS0 and CCFS1
    return true;
}

// Windows 5275 nicUniCmdStaRecTagEhtInfo and mt7925_mcu_sta_eht_tlv place
// the peer's two MAC and nine PHY octets in little-endian word fields. The
// ninth PHY byte occupies the low byte of a second 64-bit field. map80 is the
// negotiated RX/TX NSS map for MCS 0-9, 10-11 and 12-13 respectively.
static inline void mtkEhtWriteSta80(uint8_t *tlv, const uint8_t *mac2,
                                    const uint8_t *phy9, const uint8_t *map80,
                                    const uint8_t *map160 = nullptr) {
    memset(tlv, 0, MTK_EHT80_STA_LEN);
    tlv[0] = MTK_EHT80_STA_TAG;
    tlv[2] = MTK_EHT80_STA_LEN;
    tlv[4] = 0xff;
    memcpy(tlv + 6, mac2, 2);
    memcpy(tlv + 8, phy9, 9);
    memcpy(tlv + 28, map80, 3);
    if (map160) memcpy(tlv + 31, map160, 3); // gen4m UNI_CMD_STAREC_EHT_INFO
}

// In the RF3 path the HE/EHT Operation fields and any puncturing in this
// station's channel were checked before association. Describe the local channel
// to firmware, including the primary 80 for 160 MHz. No active 320 MHz or
// punctured-subchannel map is programmed on this 160 MHz-limited station.
static inline void mtkSixEhtWriteBss(uint8_t *tlv, bool opInfo, uint8_t width,
                                     uint8_t primary80, uint8_t center) {
    memset(tlv, 0, MTK_EHT80_BSS_LEN);
    tlv[0] = MTK_EHT80_BSS_TAG;
    tlv[2] = MTK_EHT80_BSS_LEN;
    if (opInfo) {
        tlv[4] = 1;
        tlv[6] = width;
        tlv[7] = primary80;
        if (width == 3) tlv[8] = center;
    }
}
