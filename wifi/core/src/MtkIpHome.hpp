// SPDX-License-Identifier: ISC
#pragma once
#include <stdint.h>
#include <stddef.h>

enum class MtkIpHomeStage : uint8_t {
    Idle, Armed, Source, Payload, WaitScan, WaitRadio, Ready, StaleGrant, IneligibleLink, Released, SaeVisit
};

static inline const char *mtkIpHomeStageName(MtkIpHomeStage stage) {
    switch (stage) {
    case MtkIpHomeStage::Idle: return "idle";
    case MtkIpHomeStage::Armed: return "armed";
    case MtkIpHomeStage::Source: return "tx-source";
    case MtkIpHomeStage::Payload: return "ipv4-delivered";
    case MtkIpHomeStage::WaitScan: return "wait-scan";
    case MtkIpHomeStage::WaitRadio: return "wait-radio";
    case MtkIpHomeStage::Ready: return "attempt";
    case MtkIpHomeStage::StaleGrant: return "stale-grant";
    case MtkIpHomeStage::IneligibleLink: return "ineligible-link";
    case MtkIpHomeStage::Released: return "released";
    case MtkIpHomeStage::SaeVisit: return "sae-primary-visit";
    }
    return "unknown";
}

// A unicast IPv4 data packet delivered to the Wi-Fi front end after the DHCP
// exchange. The mbuf may be chained; only the Ethernet/IP/transport headers
// need to be contiguous in the prefix supplied by inputQueue().
static inline uint32_t mtkIpHomeAddress(const uint8_t *p) {
    return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) | (uint32_t(p[2]) << 8) | p[3];
}

static inline bool mtkIpHomePayload(const uint8_t *p, size_t prefix, size_t frame, const uint8_t *mac, bool tx) {
    if (prefix < 34 || frame < prefix || (p[0] & 1) || p[12] != 8 || p[13] || (p[14] >> 4) != 4)
        return false;
    for (unsigned i = 0; i < 6; ++i) if (p[(tx ? 6 : 0) + i] != mac[i]) return false;
    const unsigned ihl = (p[14] & 15) * 4;
    const unsigned total = ((unsigned)p[16] << 8) | p[17];
    if (ihl < 20 || prefix < 14 + ihl + 8 || total < ihl + 8 || total > frame - 14 ||
        (p[20] & 0x3f) || p[21] || !p[26] || !p[30] || p[26] >= 224 || p[30] >= 224 ||
        p[26] == 127 || p[30] == 127 || (p[26] == 169 && p[27] == 254) || (p[30] == 169 && p[31] == 254)) return false;
    if (p[23] == 6) return total >= ihl + 20;
    if (p[23] == 1) return true;
    if (p[23] != 17) return false;
    const unsigned char *udp = p + 14 + ihl;
    const unsigned src = ((unsigned)udp[0] << 8) | udp[1], dst = ((unsigned)udp[2] << 8) | udp[3];
    const unsigned udpLen = ((unsigned)udp[4] << 8) | udp[5];
    return udpLen >= 8 && udpLen <= total - ihl && src != 67 && src != 68 && dst != 67 && dst != 68;
}
