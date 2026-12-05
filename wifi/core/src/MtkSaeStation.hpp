// SPDX-License-Identifier: ISC
#pragma once
#include "MtkSaeAuth.h"
#include "MtkCrypto.h"
#include "MtkUserApi.h"
#include <string.h>

// Private credentials live in the driver, indexed by the complete SSID. They
// survive a rejoin, never appear in scan results, and contain no WPA2 PMK.
struct MtkSaeCredentials {
    struct Entry { uint8_t len, ssid[32], pt[64]; } entries[32]{};
    const Entry *find(const uint8_t *ssid, unsigned len) const {
        if (!ssid || !len || len > 32) return nullptr;
        for (const Entry &e : entries)
            if (e.len == len && !memcmp(e.ssid, ssid, len)) return &e;
        return nullptr;
    }
    // The request-specific token is volatile and cannot change a registered profile.
    struct { Entry entry{}; uint8_t bssid[6]{}; bool confirmed=false; } menu;
    bool menuMatches(const uint8_t *ssid, unsigned len, const uint8_t peer[6]) const {
        return len && menu.entry.len == len && !memcmp(menu.entry.ssid,ssid,len) && !memcmp(menu.bssid,peer,6);
    }
    const Entry *findFor(const uint8_t *ssid, unsigned len, const uint8_t peer[6]) const {
        return menuMatches(ssid,len,peer) ? &menu.entry : find(ssid,len);
    }
    void clearMenu() { mtk_zero(&menu,sizeof(menu)); }
    bool update(const mtk_sae_credential &p) {
        if (p.version != MTK_SAE_CREDENTIAL_VERSION || !p.ssid_len || p.ssid_len > 32 || p.remove > 1) return false;
        Entry *slot = nullptr;
        for (Entry &e : entries) {
            if (e.len == p.ssid_len && !memcmp(e.ssid, p.ssid, e.len)) { slot = &e; break; }
            if (!slot && !e.len) slot = &e;
        }
        if (!slot && !p.remove) return false;
        if (menu.entry.len == p.ssid_len && !memcmp(menu.entry.ssid,p.ssid,p.ssid_len)) clearMenu();
        if (!slot) return true;
        mtk_zero(slot, sizeof(*slot));
        if (!p.remove) {
            slot->len = p.ssid_len;
            memcpy(slot->ssid, p.ssid, p.ssid_len);
            memcpy(slot->pt, p.pt, sizeof(slot->pt));
        }
        return true;
    }
};

// A commit and confirm can arrive in one DMA drain before the join tick.
// Initial group 19 ordinary SAE has at most 385 bytes with a token container.
struct MtkSaeRx {
    struct Frame { uint8_t bytes[385]; unsigned length; } frames[4]{};
    unsigned head = 0, count = 0;
    void add(const uint8_t *f, unsigned n) {
        if (count == 4 || n > sizeof(frames[0].bytes) || n < 30) return;
        Frame &slot = frames[(head + count) % 4];
        memcpy(slot.bytes, f, n); slot.length = n; ++count;
    }
    mtk_sae_step next(mtk_sae_auth &state, bool confirmQueued) {
        Frame &slot = frames[head];
        const bool early = slot.bytes[26] == 2 && !confirmQueued;
        const mtk_sae_step result = early ? MTK_SAE_IGNORE : mtk_sae_receive(&state, slot.bytes, slot.length);
        mtk_zero(&slot, sizeof(slot)); head = (head + 1) % 4; --count;
        return result;
    }
};

// Verify the exact non-FT SAE selector. The public scan bitmap intentionally
// combines SAE and FT-SAE, which require different authentication exchanges.
inline const char *mtkSaeProfileError(const uint8_t *ies, unsigned len) {
    bool rsn = false, rsnxe = false;
    const uint8_t ccmp[] = {0,15,172,4}, sae[] = {0,15,172,8}, bip[] = {0,15,172,6};
    while (len >= 2) {
        const unsigned id = ies[0], n = ies[1];
        len -= 2; ies += 2;
        if (n > len) return "ie-length";
        if (id == 244) {
            if (rsnxe || !n || unsigned((ies[0] & 15) + 1) != n) return "rsnxe-format";
            if (!(ies[0] & 0x20)) return "no-h2e";
            rsnxe = true;
        }
        if (id == 48) {
            if (rsn || n < 20 || ies[0] != 1 || ies[1]) return "rsne-format";
            if (memcmp(ies + 2,ccmp,4)) return "group-cipher";
            unsigned pos = 6;
            const uint8_t *lists[] = {ccmp, sae};
            for (const auto *wanted : lists) {
                if (pos + 2 > n) return "rsne-length";
                const unsigned count = ies[pos] | unsigned(ies[pos + 1]) << 8;
                pos += 2;
                if (!count || count > (n - pos) / 4) return "suite-length";
                bool found = false;
                for (unsigned i=0; i<count; ++i, pos+=4)
                    found |= !memcmp(ies + pos,wanted,4);
                if (!found) return wanted == ccmp ? "pairwise-ccmp" : "ordinary-sae";
            }
            if (pos + 2 > n || (ies[pos] & 0xc0) != 0xc0) return "mandatory-pmf";
            pos += 2;
            if (pos != n) {
                if (pos + 2 > n) return "rsne-length";
                const unsigned ids = ies[pos] | unsigned(ies[pos + 1]) << 8;
                pos += 2;
                if (ids > (n - pos) / 16) return "pmkid-length";
                pos += 16 * ids;
                if (pos != n && (pos + 4 != n || memcmp(ies + pos,bip,4))) return "management-cipher";
            }
            rsn = true;
        }
        len -= n; ies += n;
    }
    return len ? "ie-tail" : !rsn ? "no-rsne" : !rsnxe ? "no-rsnxe" : nullptr;
}

inline bool mtkSaeInitialProfile(const uint8_t *ies, unsigned len) {
    return !mtkSaeProfileError(ies,len);
}

// WPA3 on 2.4/5 GHz can be SAE-only or a WPA2/WPA3 transition BSS. The
// transition profile advertises MFPC without MFPR because WPA2 clients remain
// eligible, while this driver's SAE association still negotiates protected
// management frames. Keep the same CCMP and H2E requirements as the 6 GHz path.
inline const char *mtkSaeSub6ProfileError(const uint8_t *ies, unsigned len) {
    bool rsn = false, rsnxe = false;
    const uint8_t ccmp[] = {0, 15, 172, 4}, sae[] = {0, 15, 172, 8};
    while (len >= 2) {
        const unsigned id = ies[0], n = ies[1];
        len -= 2;
        ies += 2;
        if (n > len) return "ie-length";
        if (id == 244) {
            if (rsnxe || !n || unsigned((ies[0] & 15) + 1) != n) return "rsnxe-format";
            if (!(ies[0] & 0x20)) return "no-h2e";
            rsnxe = true;
        } else if (id == 48) {
            if (rsn || n < 20 || ies[0] != 1 || ies[1]) return "rsne-format";
            if (memcmp(ies + 2, ccmp, 4)) return "group-cipher";
            unsigned pos = 6;
            for (unsigned wanted = 0; wanted < 2; ++wanted) {
                if (pos + 2 > n) return "rsne-length";
                const unsigned count = ies[pos] | unsigned(ies[pos + 1]) << 8;
                pos += 2;
                if (!count || count > (n - pos) / 4) return "suite-length";
                bool found = false;
                const uint8_t *suite = wanted ? sae : ccmp;
                for (unsigned i = 0; i < count; ++i, pos += 4)
                    found |= !memcmp(ies + pos, suite, 4);
                if (!found) return wanted ? "ordinary-sae" : "pairwise-ccmp";
            }
            if (pos + 2 > n) return "rsne-length";
            if (!(ies[pos] & 0x80)) return "no-mfpc";
            rsn = true;
        }
        len -= n;
        ies += n;
    }
    return len ? "ie-tail" : !rsn ? "no-rsne" : !rsnxe ? "no-rsnxe" : nullptr;
}

// OWE under the current RF3 profile uses a single AKM, CCMP-128 and PMF.
inline bool mtkOweRsne(const uint8_t *ie, unsigned bytes, const uint8_t **pmkid=nullptr) {
    const uint8_t fields[]={1,0,0,15,172,4,1,0,0,15,172,4,1,0,0,15,172,18};
    if (pmkid) *pmkid=nullptr;
    if (bytes<22 || ie[0]!=48 || unsigned(ie[1])+2!=bytes ||
        memcmp(ie+2,fields,sizeof(fields)) || (ie[20]&0xc0)!=0xc0) return false;
    if (bytes==22) return true; // BIP-CMAC-128 is the default group management cipher.
    if (bytes<24 || ie[23] || ie[22]>1) return false;
    const unsigned tail=24+16*unsigned(ie[22]);
    const uint8_t bip[]={0,15,172,6};
    if (tail!=bytes && (tail+4!=bytes || memcmp(ie+tail,bip,4))) return false;
    if (pmkid && ie[22]) *pmkid=ie+24;
    return true;
}

struct MtkOwePeerIes {
    const uint8_t *rsne=nullptr, *rsnxe=nullptr, *dh=nullptr, *pmkid=nullptr;
    unsigned rsneLen=0, rsnxeLen=0;
    bool parse(const uint8_t *p,unsigned len,bool association) {
        *this={};
        while (len) {
            if (len<2 || unsigned(p[1])+2>len) return false;
            const unsigned bytes=2u+p[1];
            if (p[0]==48) {
                if (rsne || !mtkOweRsne(p,bytes,&pmkid)) return false;
                rsne=p; rsneLen=bytes;
            } else if (p[0]==244) {
                if (rsnxe || bytes<3 || unsigned(p[2]&15)+3!=bytes) return false;
                rsnxe=p; rsnxeLen=bytes;
            } else if (p[0]==221 && p[1]>=4 && !memcmp(p+2,"\x00\x50\xf2\x01",4)) return false;
            else if (p[0]==255 && p[1] && p[2]==32) {
                if (!association || dh || bytes!=37 || p[3]!=19 || p[4]) return false;
                dh=p;
            }
            p+=bytes; len-=bytes;
        }
        return rsne && (!association || dh);
    }
};

// Public beacon information only. Keep the TPE bytes, including the interpretation
// and power class, regardless of whether the transmit policy accepts them.
struct MtkSixIeEvidence {
    struct Envelope { uint8_t length=0, data[18]{}; } tpe[4]{};
    uint16_t rsne=0,rsnxe=0,envelopes=0,tail=0;
    uint8_t rsnxeFirst=0;
    void capture(const uint8_t *ie, unsigned len) {
        *this = {};
        while (len>=2 && 2u+ie[1]<=len) {
            const unsigned n=ie[1];
            if (ie[0]==48) rsne=uint16_t(n+2);
            if (ie[0]==244) { rsnxe=uint16_t(n+2); rsnxeFirst=n?ie[2]:0; }
            if (ie[0]==195) {
                if (envelopes<4) { auto &v=tpe[envelopes];v.length=uint8_t(n);
                    memcpy(v.data,ie+2,n<sizeof(v.data)?n:sizeof(v.data)); }
                ++envelopes;
            }
            ie+=n+2;len-=n+2;
        }
        tail=uint16_t(len);
    }
};

// Keep only the selected security IEs from the full untruncated beacon. The AP
// RSNE can legally contain several suites and exceed the legacy diagnostic copy.
struct MtkSaeBeacon {
    uint8_t rsne[257]{}, rsnxe[18]{};
    const char *profileError = nullptr;
    bool owe=false;
    uint16_t rsneLen = 0;
    uint8_t rsnxeLen = 0;
    void capture(const uint8_t *ies, unsigned len, bool sixProfile = true) {
        rsneLen = rsnxeLen = 0;
        MtkOwePeerIes parsed;
        owe=parsed.parse(ies,len,false);
        profileError=owe ? nullptr : sixProfile ? mtkSaeProfileError(ies,len) : mtkSaeSub6ProfileError(ies,len);
        if (profileError) return;
        while (len >= 2) {
            const unsigned size = 2u + ies[1];
            if (size > len) break;
            if (ies[0] == 48) {
                memcpy(rsne,ies,size); rsneLen = uint16_t(size);
            } else if (ies[0] == 244) {
                memcpy(rsnxe,ies,size); rsnxeLen = uint8_t(size);
            }
            ies += size; len -= size;
        }
    }
};


// A long 6 GHz beacon must remain interpretable in the fixed-size Native scan
// ABI. Copy complete original SSID, rates, RSN and HE elements in wire order.
inline unsigned mtkSixMenuIes(uint8_t *out, unsigned cap, const uint8_t *p, unsigned remaining) {
    unsigned used = 0;
    while (remaining >= 2) {
        const unsigned n = 2u + p[1];
        if (n > remaining) return 0;
        const bool he = p[0] == 255 && n >= 3 && (p[2] == 35 || p[2] == 36 || p[2] == 59);
        if (p[0] == 0 || p[0] == 1 || p[0] == 50 || p[0] == 48 || p[0] == 244 || p[0] == 127 || he) {
            if (n > cap - used) return 0;
            memcpy(out + used, p, n);
            used += n;
        }
        remaining -= n;
        p += n;
    }
    return remaining ? 0 : used;
}
