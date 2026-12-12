// SPDX-License-Identifier: ISC
#pragma once

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "MtkSixOperation.hpp"

// Single-link station. Preserve the peer's maps for supported channel widths.
// Lengths below include the extension ID, as they do in an over-the-air IE.
struct MtkEhtPeer {
    bool capValid, has160;
    uint8_t mac[2], phy[9], mcs80[3], mcs160[3];
    uint8_t opBody[11], opLen;
};

static inline bool mtkEhtValidMap(uint8_t v) {
    return (v & 15) <= 8 && (v >> 4) <= 8;
}

static inline MtkEhtPeer mtkEhtParsePeer(const uint8_t *p, size_t n, bool six = false) {
    MtkEhtPeer peer{};
    if (!p) return {};
    const uint8_t *he = nullptr, *cap = nullptr, *op = nullptr;
    unsigned heLen = 0, capLen = 0, opLen = 0;
    while (n) {
        if (n < 2 || p[1] > n - 2) return {};
        const unsigned len = p[1];
        if (p[0] == 255 && len) {
            switch (p[2]) {
            case 35:
                if (he) return {};
                he = p + 2;
                heLen = len;
                break;
            case 108:
                if (cap) return {};
                cap = p + 2;
                capLen = len;
                break;
            case 106:
                if (op) return {};
                op = p + 2;
                opLen = len;
                break;
            }
        }
        p += 2 + len;
        n -= 2 + len;
    }
    // The peer's HE width bitmap determines the length of its EHT MCS/NSS map.
    // IEEE 802.11be 9.4.2, also ieee80211_eht_mcs_nss_size() in Linux.
    if (!he || heLen < 22 || !(he[7] & 0x04) || !cap || capLen < 15 ||
        (!six && (cap[3] & 0x02))) return {};
    const bool has160 = he[7] & 0x08, has320 = cap[3] & 0x02;
    const unsigned mapBytes = 3 + (has160 ? 3 : 0) + (has320 ? 3 : 0);
    unsigned need = 12 + mapBytes;
    if (capLen < need) return {};
    if (cap[8] & 0x08) {
        if (capLen < need + 2) return {};
        const unsigned hdr = cap[need] | (unsigned(cap[need + 1]) << 8);
        const unsigned ru = static_cast<unsigned>(__builtin_popcount((hdr >> 4) & 31));
        need += (9 + 6 * ((hdr & 15) + 1) * ru + 7) / 8;
    }
    if (capLen != need) return {};
    for (unsigned i = 0; i < mapBytes; ++i) if (!mtkEhtValidMap(cap[12 + i])) return {};
    if (!(cap[12] & 15) || !(cap[12] >> 4)) return {};
    if (op) {
        if (opLen < 6 || ((op[1] & 2) && !(op[1] & 1))) return {};
        const unsigned expected = 6 + ((op[1] & 1) ? 3 : 0) + ((op[1] & 2) ? 2 : 0);
        if (opLen != expected) return {};
        memcpy(peer.opBody, op, opLen);
        peer.opLen = static_cast<uint8_t>(opLen);
    }
    memcpy(peer.mac, cap + 1, 2);
    memcpy(peer.phy, cap + 3, 9);
    memcpy(peer.mcs80, cap + 12, 3);
    if (has160) {
        memcpy(peer.mcs160, cap + 15, 3);
        peer.has160 = (peer.mcs160[0] & 15) && (peer.mcs160[0] >> 4);
    }
    peer.capValid = true;
    return peer;
}

// EHT PHY octets per IEEE 802.11be. STA support is checked by the caller
// against the live NIC and HE160 beamformee capabilities. Four feedback STS
// follow mt7925_init_eht_caps() for a two-chain station.
static inline bool mtkEhtSuBeamformer160(const MtkEhtPeer &peer) {
    const unsigned dimensions = 1 + ((peer.phy[2] >> 3) & 7);
    return peer.capValid && peer.has160 && (peer.phy[0] & 0x20) && dimensions > 2;
}

// When the AP omits optional EHT geometry, the caller already validated the
// primary and center using its HT, VHT and HE elements. Puncturing is unsupported.
static inline bool mtkEhtOperation80(const MtkEhtPeer &peer, uint8_t center) {
    if (!peer.capValid || !peer.opLen || !center) return false;
    const uint8_t *op = peer.opBody;
    // This station supports 2SS RX/TX through MCS 13. Each of the AP's four
    // basic sets specifies the minimum necessary RX/TX streams for its range.
    for (unsigned i = 2; i < 6; ++i)
        if ((op[i] & 15) > 2 || (op[i] >> 4) > 2) return false;
    if (!(op[1] & 1)) return true;
    return (op[6] & 7) == 2 && op[7] == center && op[8] == 0 &&
           (!(op[1] & 2) || (!op[9] && !op[10]));
}

static inline bool mtkEhtConfirm80(bool requested, bool he80, uint8_t center,
                                    const MtkEhtPeer &beacon, MtkEhtPeer &reply) {
    if (!requested || !he80 || !reply.capValid || !mtkEhtOperation80(beacon, center)) return false;
    if (!reply.opLen) {
        reply.opLen = beacon.opLen;
        memcpy(reply.opBody, beacon.opBody, beacon.opLen);
    }
    return mtkEhtOperation80(reply, center);
}

static inline size_t mtkEhtWriteStaCap80(uint8_t *dst, size_t available) {
    // Fixed STA fields, followed by one <=80 MHz MCS/NSS map. mt7925_init_eht_caps
    // specifies 16 us nominal packet padding and two-way 2SS maps for this hardware.
    // Leave optional beamforming, MLO, PPE, and wider bandwidths unadvertised.
    static const uint8_t ie[] = {255, 15, 108, 0, 0,
                                 0x08, 0, 0, 0, 0, 0x60, 0x04, 0, 0,
                                 0x22, 0x22, 0x22};
    if (!dst || available < sizeof(ie)) return 0;
    memcpy(dst, ie, sizeof(ie));
    return sizeof(ie);
}

// HE 6 GHz Operation supplies independent primary and primary-segment geometry.
// hostapd's 160/320 EHT Operation CCFS0 identifies the primary 80/160,
// and CCFS1 the AP's complete channel. 320 MHz allocations can overlap.
static inline bool mtkSixEhtOperation(const MtkEhtPeer &peer, const MtkSixOperation &he, uint8_t width) {
    if (!peer.capValid || !peer.opLen || (width != 2 && width != 3) || width > he.width ||
        !mtkSixLpiOperation(he) || he.secondary80 || !he.primary ||
        he.center != mtkSixCenter(he.primary, he.width) || (width == 3 && !peer.has160)) return false;
    const uint8_t *op = peer.opBody;
    for (unsigned i = 2; i < 6; ++i)
        if ((op[i] & 15) > 2 || (op[i] >> 4) > 2) return false;
    if (!(op[1] & 1)) return true;
    const uint8_t apWidth = op[6] & 7;
    if (apWidth < width || apWidth > 4) return false;
    if (apWidth == 4) {
        if (!(peer.phy[0] & 2) || op[8] < 31 || op[8] > 191 ||
            (op[8] - 31) % 32 || op[7] != mtkSixCenter(he.primary, 3) ||
            (int(op[7]) - op[8] != 16 && int(op[8]) - op[7] != 16)) return false;
    } else if (op[7] != mtkSixCenter(he.primary, 2) ||
               op[8] != (apWidth == 3 ? mtkSixCenter(he.primary, 3) : 0)) return false;
    if (op[1] & 2) {
        const unsigned bitmap = unsigned(op[9]) | (unsigned(op[10]) << 8);
        const int apCenter = apWidth == 2 ? op[7] : op[8];
        const int first = apCenter - 2 * ((1 << apWidth) - 1);
        const int localFirst = mtkSixCenter(he.primary, width) - 2 * ((1 << width) - 1);
        const int offset = (localFirst - first) / 4;
        if (offset < 0 || offset + (1 << width) > (1 << apWidth) ||
            (bitmap >> (1u << apWidth)) ||
            (bitmap & (((1u << (1u << width)) - 1) << offset))) return false;
    }
    return true;
}

static inline bool mtkSixEhtConfirm(bool requested, const MtkSixOperation &beaconOp, const MtkSixOperation &assocOp,
                                    uint8_t width, const MtkEhtPeer &beacon, MtkEhtPeer &reply) {
    if (!requested || !reply.capValid || !mtkSixEhtOperation(beacon, beaconOp, width)) return false;
    if (!reply.opLen) {
        reply.opLen = beacon.opLen;
        memcpy(reply.opBody, beacon.opBody, beacon.opLen);
    }
    return mtkSixEhtOperation(reply, assocOp, width);
}
