// SPDX-License-Identifier: ISC
#pragma once
#include "MtkCnmTable.hpp"

// One dedicated GET_INFO sequence per driver lifetime. The response has no
// epoch on the wire. Keep that sequence reserved even after a timeout/reload.
struct MtkSixCnm {
    MtkCnmTable table;
    uint64_t grant = 0, sent = 0, deadline = 0;
    uint32_t fw = 0, attempt = 0;
    uint8_t token = 0, channel = 0, width = 0, center = 0, sco = 0, peer[6] = {};

    bool reserved(uint8_t sequence) const { return table.issued && table.seq == sequence; }
    bool owner(uint64_t g, uint32_t epoch, uint32_t a, uint8_t tok, const uint8_t *bssid) const {
        return g == grant && epoch == fw && a == attempt && tok == token && !memcmp(peer, bssid, sizeof(peer));
    }
    void arm(uint8_t seq, uint64_t now, uint64_t lease, uint32_t epoch, uint32_t a, uint8_t tok,
             uint8_t ch, uint8_t bw, uint8_t cc, uint8_t secondary, const uint8_t *bssid) {
        grant=lease; fw=epoch; attempt=a; sent=now; deadline=now+25;
        token=tok; channel=ch; width=bw; center=cc; sco=secondary; memcpy(peer,bssid,sizeof(peer));
        table.seq = seq; table.waiting = table.issued = true;
    }
    static void request(uint8_t (&out)[56], uint8_t seq) {
        memset(out,0,sizeof(out));
        out[0]=56; out[2]=0; out[3]=0x41; // 2 << 23 (command), 0x20 << 25 (MCU)
        out[5]=0x40; out[32]=24; out[34]=0x27; out[37]=0xa0;
        out[39]=seq; out[43]=3; // ACK | UNI, query
        out[52]=2; out[54]=4;
    }
    // MT6639 WF_LWTBL peer-info DW0/DW1. Read the selector on both
    // sides of the pair; this read-only probe never switches its window.
    const char *peerResult(uint32_t groupBefore, uint32_t d0, uint32_t d1, uint32_t groupAfter) const {
        if (groupBefore == 0xffffffff || groupBefore != groupAfter || (groupBefore & 31))
            return "unverified-window";
        if (!d0 || d0 == 0xffffffff || d1 == 0xffffffff) return "empty-or-unreadable";
        const uint8_t mac[] = {uint8_t(d1),uint8_t(d1>>8),uint8_t(d1>>16),uint8_t(d1>>24),uint8_t(d0),uint8_t(d0>>8)};
        if (memcmp(mac,peer,6)) return "peer-differs";
        return ((d0>>26)&3)==1 && ((d0>>16)&63)==0 ? "peer-matched" : "radio-or-muar-differs";
    }
    const char *result() const {
        if (table.invalid) return "unknown-layout";
        if (!table.complete()) return table.packets ? "partial" : "unreported";
        const auto &b=table.bss;
        if (!b[1] || !b[2]) return "bss-inactive";
        if (b[5]!=1 || b[6]!=0 || b[7]!=1) return "bss-radio-or-omac-mismatch";
        if (b[4]!=channel) return "bss-channel-mismatch";
        const auto &band=table.bands[1];
        const auto &r=band.first;
        if (band.members!=1 || r.primary!=channel || r.s1!=center || r.s2 || r.width!=width)
            return "channel-table-mismatch";
        if (r.sco!=sco) return "secondary-offset-differs";
        return "table-matched";
    }
};
