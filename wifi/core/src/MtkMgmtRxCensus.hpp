// SPDX-License-Identifier: ISC
// Passive, bounded observation of complete management header candidates inside one ready DMA slot.
// Never submits, delivers or negotiates a frame. Counts are candidates, not proof of RF reception.
#pragma once
#include <stdint.h>
#include <string.h>
struct MtkMgmtRxCensus {
    struct Count { uint32_t slots=0, skipped=0, auth=0, assoc=0, action=0, response=0, atExpected=0; } ring[4];
    // Last Open System transaction 2 sharing any address with this association.
    // Retain only the match mask and descriptor metadata.
    uint32_t authCandidates=0, authGroupBits=0;
    uint16_t authOffset=0xffff, authDeclaredOffset=0xffff;
    uint8_t authSource=0xff, authAddressMask=0;
    uint8_t lastToken=0; uint16_t lastStatus=0xffff, lastOffset=0xffff;
    void note(unsigned ri, const uint8_t *p, uint32_t n, uint32_t cap, uint32_t expected,
              const uint8_t *sta, const uint8_t *ap) {
        if (ri>=4) return;
        Count &c=ring[ri]; ++c.slots;
        if (!p || !sta || !ap || n>cap || n<24) {++c.skipped; return;}
        // All offsets in the known RX descriptor layouts are even and below 256 bytes.
        for (uint32_t off=0; off<=256 && off+24<=n; off+=2) {
            const uint8_t *f=p+off; const uint8_t fc=f[0];
            if (fc!=0xb0 && fc!=0x10 && fc!=0x30 && fc!=0xd0) continue;
            if (f[1]&3) continue;
            const uint8_t matches = (memcmp(f+4,sta,6)==0 ? 1 : 0) |
                                    (memcmp(f+10,ap,6)==0 ? 2 : 0) |
                                    (memcmp(f+16,ap,6)==0 ? 4 : 0);
            if (fc==0xb0 && matches && off+30<=n && f[24]==0 && f[25]==0 && f[26]==2 && f[27]==0) {
                ++authCandidates;
                authSource=uint8_t(ri); authOffset=uint16_t(off); authDeclaredOffset=uint16_t(expected);
                authAddressMask=matches; authGroupBits=p[6]&0x1f;
            }
            if (matches!=7) continue;
            if(fc==0xb0) ++c.auth; else if(fc!=0xd0) ++c.assoc; else {
                ++c.action;
                // Non-PMF, non-HT-control response. Other layouts remain action candidates only.
                if(!(f[1]&0xc0) && off+33<=n && f[24]==3 && f[25]==1) {
                    ++c.response; lastToken=f[26]; lastStatus=uint16_t(f[27])|(uint16_t(f[28])<<8); lastOffset=uint16_t(off);
                    if(off==expected) ++c.atExpected;
                }
            }
            return;
        }
    }
};
