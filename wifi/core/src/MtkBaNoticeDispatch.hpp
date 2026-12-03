// SPDX-License-Identifier: ISC
// Select the BA_OFFLOAD notice the host must act on. Pure decision code so the exact
// production wiring can be executed on the host; the caller builds the 802.11 frame from
// the returned TLV offset/length and queues it through the existing baAction state machine.
//
// Vendor gen4m UNI_EVENT_BA_OFFLOAD: 4 reserved bytes, then TLVs whose tag 0 is
// RX_ADDBA (16 bytes) and tag 1 is RX_DELBA (8 bytes). Only unsolicited notifications
// that name our peer are actionable; everything else is counted and ignored.
#pragma once
#include <stdint.h>
struct MtkBaNoticeAction {
    enum Kind : uint8_t { NONE = 0, ADD = 1, DEL = 2 };
    uint8_t kind = NONE;
    uint8_t tid = 0xff, token = 0;
    uint16_t win = 0, timeout = 0, seqCtl = 0;
    uint16_t tlvOff = 0, tlvLen = 0;   // exact TLV the caller must hand to the builder
};
struct MtkBaNoticeParse {
    // Returns the action selected from the first actionable TLV of one event and records
    // where that TLV is, so the rebuild can never read a different (e.g. another peer's)
    // TLV. ignored counts TLVs of an unknown tag or of another peer; truncated counts
    // malformed or over-long TLVs; both stay visible instead of turning into "no notice".
    static MtkBaNoticeAction parse(const uint8_t *p, uint32_t len, uint32_t cap, uint16_t peer,
                                   uint32_t &ignored, uint32_t &truncated) {
        MtkBaNoticeAction a;
        ignored = 0;
        truncated = 0;
        if (!p || len < 44 || cap < 44 || len > cap || p[36] != 0x2c) return a;
        // Unsolicited option bits (vendor unified event header) are required for both
        // RX_ADDBA and RX_DELBA delivery; a solicited reply has a different meaning.
        if ((p[38] & 6) != 6) { ++ignored; return a; }
        uint32_t off = 48;
        for (unsigned n = 0; n < 4 && off + 4 <= len; ++n) {
            const uint16_t tag = (uint16_t)(p[off] | (p[off + 1] << 8));
            const uint16_t tlen = (uint16_t)(p[off + 2] | (p[off + 3] << 8));
            // Validate the whole TLV before any field read: the peer WCID lives at +4/+5,
            // so a TLV shorter than 6 bytes must never be dereferenced.
            if (tlen < 6 || off + tlen > len) { ++truncated; return a; }
            const uint8_t *t = p + off;
            const uint16_t wcid = (uint16_t)(t[4] | (t[5] << 8));
            if (tag == 0) {
                if (tlen < 16) { ++truncated; return a; }
                if (wcid != peer) { ++ignored; off += tlen; continue; }
                a.kind = MtkBaNoticeAction::ADD;
                a.win = (uint16_t)(((t[6] | (t[7] << 8)) & 0x3ff));
                a.timeout = (uint16_t)(t[8] | (t[9] << 8));
                a.seqCtl = (uint16_t)(t[10] | (t[11] << 8));
                a.token = t[12];
                a.tid = (uint8_t)(t[13] & 0xf);
                a.tlvOff = (uint16_t)off;
                a.tlvLen = tlen;
                return a;
            }
            if (tag == 1) {
                if (tlen < 8) { ++truncated; return a; }
                if (wcid != peer) { ++ignored; off += tlen; continue; }
                a.kind = MtkBaNoticeAction::DEL;
                a.tid = (uint8_t)(t[6] & 0xf);
                a.tlvOff = (uint16_t)off;
                a.tlvLen = tlen;
                return a;
            }
            ++ignored;
            off += tlen;
        }
        return a;
    }
};
