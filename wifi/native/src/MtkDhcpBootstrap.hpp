// SPDX-License-Identifier: ISC
#pragma once
#include <stdint.h>

// Inspect the complete ToDS frame built by txFrame, after copying either an mbuf or a flat Ethernet frame.
// In a ToDS data frame, address 3 carries the Ethernet destination.
static inline uint8_t mtkDhcpBootstrap(const uint8_t *frame, uint32_t len, uint32_t hdr, uint32_t &xid) {
    if ((hdr != 24 && hdr != 26) || len < hdr + 8 + 20 || (frame[1] & 3) != 1) return 0;
    for (unsigned i = 16; i < 22; ++i) if (frame[i] != 0xff) return 0;
    const uint8_t *snap = frame + hdr;
    if (snap[0] != 0xaa || snap[1] != 0xaa || snap[2] != 3 || snap[3] || snap[4] || snap[5] ||
        snap[6] != 8 || snap[7] != 0) return 0;
    const auto be16 = [](const uint8_t *p) { return (uint32_t(p[0]) << 8) | p[1]; };
    const uint8_t *ip = snap + 8;
    const uint32_t ihl = (ip[0] & 15u) * 4, total = be16(ip + 2);
    if ((ip[0] >> 4) != 4 || ihl < 20 || total < ihl + 8 + 240 || total > len - hdr - 8 ||
        ip[9] != 17 || (be16(ip + 6) & 0xbfff) || // only DF may be set
        ip[16] != 255 || ip[17] != 255 || ip[18] != 255 || ip[19] != 255) return 0;
    const uint8_t *udp = ip + ihl;
    if (be16(udp) != 68 || be16(udp + 2) != 67 || be16(udp + 4) != total - ihl) return 0;
    const uint8_t *bootp = udp + 8;
    if (bootp[0] != 1 || bootp[1] != 1 || bootp[2] != 6 || // BOOTREQUEST, Ethernet
        bootp[12] || bootp[13] || bootp[14] || bootp[15] || // ciaddr is zero during discovery / initial request
        bootp[236] != 99 || bootp[237] != 130 || bootp[238] != 83 || bootp[239] != 99) return 0;
    uint8_t type = 0;
    const uint8_t *end = ip + total;
    for (const uint8_t *p = bootp + 240; p < end;) {
        const uint8_t tag = *p++;
        if (tag == 0) continue;
        if (tag == 255) {
            if (type == 1 || type == 3) {
                xid = (be16(bootp + 4) << 16) | be16(bootp + 6);
                return type;
            }
            return 0;
        }
        if (p == end) return 0;
        const uint8_t size = *p++;
        if (size > end - p) return 0;
        if (tag == 53) {
            if (type || size != 1 || (*p != 1 && *p != 3)) return 0;
            type = *p;
        }
        p += size;
    }
    return 0;
}
