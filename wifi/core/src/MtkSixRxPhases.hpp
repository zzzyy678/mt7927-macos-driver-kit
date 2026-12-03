// SPDX-License-Identifier: ISC
#pragma once
#include <stdint.h>
#include <string.h>

struct MtkSixBeaconOrigin {
    uint64_t when;
    uint32_t scan;
    uint16_t wire;
    uint8_t ring;
};
struct MtkSixRxPhases {
    enum Phase : unsigned { Setup, WaitingGrant, OnGrant, PowerReady, SentAuth, End };
    struct Sample {
        uint64_t at=0, released[4]{};
        // Ring order is hardware 4,5,6,7. Ring 7 is drained-only on this baseline.
        uint32_t frames[4]{}, primary=0, ch149=0, beacon[4]{};
    } samples[End+1]{};
    bool active=false;
    Phase phase=End;
    uint32_t epoch=0, attempt=0;
    uint64_t grant=0;
    uint8_t channel=0, peer[6]{};
    MtkSixBeaconOrigin origin{};
    void begin(uint32_t fw,uint32_t a,uint8_t ch,const uint8_t *ap,const MtkSixBeaconOrigin &seen) {
        *this={}; active=true; phase=Setup; epoch=fw; attempt=a; channel=ch;
        memcpy(peer,ap,6); origin=seen;
    }
    bool owns(uint32_t fw,uint32_t a,uint8_t ch,const uint8_t *ap) const {
        return active && epoch==fw && attempt==a && channel==ch && !memcmp(peer,ap,6);
    }
    void mark(Phase next,uint64_t now,uint64_t r4,uint64_t r5,uint64_t r6,uint64_t r7) {
        if (!active || next<phase || (next==phase && samples[phase].at)) return;
        phase=next;
        auto &s=samples[phase]; s.at=now;
        s.released[0]=r4; s.released[1]=r5; s.released[2]=r6; s.released[3]=r7;
    }
    void frame(unsigned ring,uint8_t encoded) {
        if (!active || phase>=End || ring<4 || ring>7) return;
        auto &s=samples[phase]; ++s.frames[ring-4];
        if (encoded>180 && encoded<=239 && 1u+4u*(encoded-181u)==channel) ++s.primary;
        if (encoded==149) ++s.ch149;
    }
    void targetBeacon(unsigned ring,uint8_t ch,const uint8_t *bssid) {
        if (active && phase<End && ring>=4 && ring<=7 && channel==ch && !memcmp(bssid,peer,6))
            ++samples[phase].beacon[ring-4];
    }
};
