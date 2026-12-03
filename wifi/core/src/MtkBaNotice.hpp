// SPDX-License-Identifier: ISC
// Turn a firmware BA_OFFLOAD notice (vendor gen4m UNI_EVENT_BA_OFFLOAD) into the
// 802.11 management frame the existing host state machine already handles.
// The firmware consumes the real Action frames, so this rebuild is the only way the
// host side sees the peer's agreement. Layouts: gen4m nic_uni_cmd_event.h (tag0 16B,
// tag1 8B). The notice carries no frame body beyond these fields.
#pragma once
#include <stdint.h>
#include <string.h>
struct MtkBaNotice {
    // Offsets are relative to the TLV start (tag+len included), as in the firmware event.
    static void put16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
    static uint16_t get16(const uint8_t *p) { return (uint16_t)(p[0] | (p[1] << 8)); }
    // ADDBA request, 33 bytes: dialogs are echoed so the peer matches its own transaction.
    static bool addbaRequest(const uint8_t *tlv, uint32_t tlvLen, const uint8_t *sta, const uint8_t *ap,
                             uint8_t out[33]) {
        if (!tlv || !sta || !ap || tlvLen < 16 || get16(tlv) != 0) return false;
        const uint16_t win = get16(tlv + 6) & 0x3ff, tid = (uint8_t)(tlv[13] & 0xf);
        const uint16_t ssn = get16(tlv + 10) >> 4;
        for (int i = 0; i < 33; i++) out[i] = 0;
        out[0] = 0xd0;
        memcpy(out + 4, sta, 6);
        memcpy(out + 10, ap, 6);
        memcpy(out + 16, ap, 6);
        out[24] = 3;
        out[25] = 0;
        out[26] = tlv[12];
        put16(out + 27, (uint16_t)(0x2 | (tid << 2) | ((win ? win : 1) << 6)));
        put16(out + 29, get16(tlv + 8));
        put16(out + 31, (uint16_t)(ssn << 4));
        return true;
    }
    // DELBA, 30 bytes. Bit 11 marks the peer as the originator (we are the recipient).
    static bool delba(const uint8_t *tlv, uint32_t tlvLen, const uint8_t *sta, const uint8_t *ap, uint8_t out[30]) {
        if (!tlv || !sta || !ap || tlvLen < 8 || get16(tlv) != 1) return false;
        for (int i = 0; i < 30; i++) out[i] = 0;
        out[0] = 0xd0;
        memcpy(out + 4, sta, 6);
        memcpy(out + 10, ap, 6);
        memcpy(out + 16, ap, 6);
        out[24] = 3;
        out[25] = 2;
        put16(out + 26, (uint16_t)((1u << 11) | ((tlv[6] & 0xf) << 12)));
        return true;
    }
};
