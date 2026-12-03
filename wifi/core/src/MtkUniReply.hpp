// SPDX-License-Identifier: ISC
// UNI reply classification, not a sequence-generation or complete transaction-ownership engine.
// mt7925_mcu_rxd is 44 bytes; mt7925_mcu_uni_event is {u8 cid, pad[3], le32 status}.
#ifndef MTK_UNI_REPLY_HPP
#define MTK_UNI_REPLY_HPP
#include <stdint.h>
struct MtkUniReplyTrace {
    enum Kind : uint8_t { IGNORE = 0, RESULT = 1, COMPAT_PAYLOAD = 2 };
    enum { FIRMWARE_REJECTED = -15 };
    uint64_t results = 0, ok = 0, rejected = 0, shortResult = 0, wrongCid = 0, wrongEid = 0, compat = 0;
    uint32_t lastStatus = 0, lastErrorStatus = 0;
    uint8_t lastCid = 0, lastSeq = 0, lastErrorCid = 0;
    // Only these commands have a result-only contract verified against mt7925_mcu_parse_response.
    // Other command-specific payloads keep the old acceptance policy, explicitly counted as unverified.
    static bool resultRequired(uint8_t cid) { return cid == 0x01 || cid == 0x02 || cid == 0x03 || cid == 0x28; }
    Kind classify(const uint8_t *p, uint32_t len, uint8_t seq, uint8_t cid, uint32_t &status) {
        status = 0;
        if (!p || len < 44 || p[37] != seq || (p[38] & 0x04) || p[36] == 0x27) return IGNORE;
        // An asynchronous MIB payload belongs to its dedicated receiver, even
        // when the four-bit sequence has wrapped during another UNI command.
        if (p[36] == 0x32 || (p[36] == 0x22 && (p[38] & 2))) return IGNORE;
        if (p[36] != 0x01) {
            if (resultRequired(cid)) { ++wrongEid; return IGNORE; }
            ++compat;
            return COMPAT_PAYLOAD; // NIC_CAP/EFUSE and other payloads: not a decoded FW-success claim
        }
        if (len < 52) { ++shortResult; return IGNORE; }
        if (p[44] != cid) { ++wrongCid; return IGNORE; }
        status = (uint32_t)p[48] | (uint32_t)p[49] << 8 | (uint32_t)p[50] << 16 | (uint32_t)p[51] << 24;
        ++results;
        lastCid = cid; lastSeq = seq; lastStatus = status;
        if (!status) ++ok;
        else { ++rejected; lastErrorCid = cid; lastErrorStatus = status; }
        return RESULT;
    }
};
#endif
