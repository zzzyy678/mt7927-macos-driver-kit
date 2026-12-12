// SPDX-License-Identifier: ISC
#pragma once
#include "MtkSixOperation.hpp"
#include "MtkRxAmsdu.hpp"
#include "MtkEhtAssociation.hpp"
#include "MtkSaeStation.hpp"

// Association Comeback Time is a 32-bit count of 1024-microsecond TUs (IEEE 802.11).
// Parse the full received IE sequence before the general management trace is clipped.
struct MtkAssocComeback {
    static constexpr uint16_t temporaryRejection = 30;
    static constexpr uint64_t maxFiveWaitMs = 4000;
    static constexpr uint64_t fiveResponseMs = 450;
    bool waiting = false;
    uint64_t retryAt = 0, grantEpoch = 0, responseUntil = 0;
    void holdFiveResponse(uint64_t now, uint64_t epoch, uint64_t deadline) {
        grantEpoch = epoch;
        responseUntil = deadline > now && deadline - now > fiveResponseMs ? now + fiveResponseMs : deadline;
    }
    bool awaitingFiveResponse(uint64_t now, uint64_t epoch) const {
        return responseUntil && now < responseUntil && grantEpoch == epoch;
    }
    static bool read(const uint8_t *ies, unsigned len, uint64_t now, uint64_t &at) {
        bool found = false;
        uint32_t tu = 0;
        for (unsigned off = 0; off < len;) {
            if (len - off < 2 || ies[off + 1] > len - off - 2) return false;
            unsigned size = ies[off + 1];
            if (ies[off] == 56) {
                if (size != 5) return false;
                const uint8_t *v = ies + off + 2;
                if (v[0] == 3) {
                    if (found) return false;
                    found = true;
                    tu = uint32_t(v[1]) | (uint32_t(v[2]) << 8) |
                         (uint32_t(v[3]) << 16) | (uint32_t(v[4]) << 24);
                }
            }
            off += size + 2;
        }
        if (!found) return false;
        const uint64_t delay = (uint64_t(tu) * 1024u + 999u) / 1000u;
        if (now > UINT64_MAX - delay) return false;
        at = now + delay;
        return true;
    }
};

// The security state machine supplies this station's selected RSNE + RSNXE
// after SAE-H2E authentication. Never echo an AP's capabilities as our RSNE.
static inline size_t mtkSixAssocBody(uint8_t *out, size_t capacity, const uint8_t *ssid, uint8_t ssidLen,
                                     const uint8_t *security, size_t securityLen, bool he160,
                                     bool safe20, bool ruMap, bool noOmi, bool suBfee160 = false,
                                     bool offerEht = false, const uint8_t *oweDh = nullptr,
                                     const MtkEhtPeer *peer = nullptr) {
    if (!out || !ssid || !ssidLen || ssidLen > 32 || !security || securityLen < 5 || security[0] != 48) return 0;
    const size_t rsne = 2u + security[1];
    if (oweDh) {
        if (rsne!=securityLen || !mtkOweRsne(security,unsigned(securityLen)) ||
            oweDh[0]!=255 || oweDh[1]!=35 || oweDh[2]!=32 || oweDh[3]!=19 || oweDh[4]) return 0;
    } else {
    if (rsne + 3 != securityLen || security[rsne] != 244 || security[rsne + 1] != 1 ||
        !(security[rsne + 2] & 0x20)) return 0;
    // The current security provider selects exactly SAE / CCMP-128 with
    // mandatory management protection, optional single PMKID and BIP-CMAC-128.
    if (rsne != 28 && rsne != 44) return 0;
    const uint8_t suites[] = {1, 0, 0, 15, 172, 4, 1, 0, 0, 15, 172, 4, 1, 0, 0, 15, 172, 8};
    if (memcmp(security + 2, suites, sizeof(suites)) || (security[20] & 0xc0) != 0xc0) return 0;
    const uint8_t bip[] = {0, 15, 172, 6};
    if (memcmp(security + rsne - sizeof(bip), bip, sizeof(bip)) ||
        security[22] != (rsne == 44 ? 1 : 0) || security[23]) return 0;

    }
    uint8_t he[2 + MTK_HE_CAP_MAX];
    const size_t heLen = mtkHeBuildCapIe(he, true, MTK_HE_MCS_2SS_0_11, he160 ? MTK_HE_MCS_2SS_0_11 : 0,
                                        safe20, false, ruMap, noOmi, false, he160 && suBfee160);
    const uint8_t rates[] = {1, 8, 0x8c, 0x12, 0x98, 0x24, 0xb0, 0x48, 0x60, 0x6c};
    // MT7927 EHT160 can receive 7991-byte MPDUs. Keep the other profiles at 3895.
    // The regulatory connectivity octet is for an LPI client without AFC.
    const uint8_t caps[] = {255, 3, 59, uint8_t(0x18 | mtkSixRxMpduField(offerEht && he160)), 0x06, 255, 2, 137, 0x07};
    const uint8_t wmm[] = {221, 7, 0, 0x50, 0xf2, 2, 0, 1, 0};
    uint8_t eht[20];
    size_t ehtLen = 0;
    if (offerEht) {
        if (safe20) return 0;
        ehtLen = mtkEhtWriteStaCap80(eht, sizeof(eht));
        if (he160) {
            if (suBfee160 && peer && mtkEhtSuBeamformer160(*peer)) {
                uint8_t *phy = eht + 5; // element header, extension ID, two MAC octets
                phy[0] |= 0x40 | 0x80; // SU beamformee and low bit of 80 MHz SS
                phy[1] |= 0x01 | 0x0c; // 4 feedback STS at <=80 and 160 MHz
                // MT6639 EHT PHY bit 29 enables trigger-based SU feedback.
                // Its HE MAC caps request 16 us trigger padding for the response.
                constexpr uint8_t triggeredSu = 1u << 5;
                constexpr uint8_t pad16Us = 2u << 2;
                phy[3] |= 0x02 | 0x08 | triggeredSu;
                he[3 + 1] |= pad16Us; // HE MAC capabilities octet 1
                // Max Nc is encoded as columns minus one. The two-chain
                // EHT160 station can return two columns, as in mt7925.
                phy[4] |= 0x10;
            }
            memcpy(eht + ehtLen, eht + 14, 3);
            eht[1] += 3;
            ehtLen += 3;
        }
    }
    const size_t total = 6u + ssidLen + sizeof(rates) + securityLen + heLen + sizeof(caps) + sizeof(wmm) + ehtLen + (oweDh ? 37 : 0);
    if (capacity < total) return 0;
    uint8_t *p = out;
    *p++ = 0x11; *p++ = 0; // ESS + Privacy; short slot/preamble apply to 2.4 GHz
    *p++ = 10; *p++ = 0;
    *p++ = 0; *p++ = ssidLen;
    memcpy(p, ssid, ssidLen); p += ssidLen;
    memcpy(p, rates, sizeof(rates)); p += sizeof(rates);
    memcpy(p, security, rsne); p += rsne;
    memcpy(p, he, heLen); p += heLen;
    memcpy(p, caps, sizeof(caps)); p += sizeof(caps);
    memcpy(p, security + rsne, securityLen - rsne); p += securityLen - rsne;
    if (ehtLen) { memcpy(p, eht, ehtLen); p += ehtLen; }
    if (oweDh) { memcpy(p,oweDh,37); p+=37; }
    memcpy(p, wmm, sizeof(wmm));
    return total;
}
