// SPDX-License-Identifier: ISC
#pragma once
#include "MtkIdlePower.hpp"
#include <string.h>

// One fixed, read-only CHIP_CONFIG selector. A reply carries no radio or BSS
// identity. The recorded owner describes the receiver at query time only.
struct MtkBandIdleQuery {
    static constexpr uint64_t timeoutMs = 50, repeatMs = 1250, beaconMaxMs = 500;
    struct Owner {
        uint32_t fw, attempt, domain, absences;
        uint64_t lease, scan, key, awdl;
        uint8_t ch, band, token, held, peer[6];
        bool same(const Owner &o) const {
            return fw==o.fw && attempt==o.attempt && domain==o.domain && absences==o.absences && lease==o.lease &&
                   scan==o.scan && key==o.key && awdl==o.awdl && ch==o.ch && band==o.band &&
                   token==o.token && held==o.held && !memcmp(peer,o.peer,sizeof(peer));
        }
    };
    Owner home{}, issued{};
    uint64_t beaconMs=0, beaconTsf=0, submitted=0, sentBeaconMs=0, sentBeaconTsf=0, lastSubmit[2]{};
    uint8_t reads[2]{}, witnesses=0, sequence=0;
    uint16_t used=0, reserved=0;
    bool pending=false;

    void beacon(const Owner &o,uint64_t now,uint64_t tsf) {
        if (!now || !tsf) return;
        if (!home.same(o) || !beaconMs || now<beaconMs || now-beaconMs>beaconMaxMs || tsf<beaconTsf)
            witnesses=0;
        if (witnesses && tsf==beaconTsf) return;
        if (witnesses<2) ++witnesses;
        home=o; beaconMs=now; beaconTsf=tsf;
    }
    bool fresh(const Owner &o,uint64_t now) const {
        return witnesses==2 && home.same(o) && now>=beaconMs && now-beaconMs<=beaconMaxMs;
    }
    bool wantsBeacon(unsigned band, bool ipiAvailable) const {
        return band < 2 && (reads[band] < 2 || (band == 1 && ipiAvailable));
    }
    bool canSend(const Owner &o,uint64_t now) const {
        return !pending && o.band<2 && reads[o.band]<2 && fresh(o,now) &&
               (!reads[o.band] || (now>=lastSubmit[o.band] && now-lastSubmit[o.band]>=repeatMs));
    }
    bool sequenceUsed(uint8_t seq) const { return seq<16 && (__atomic_load_n(&used,__ATOMIC_RELAXED) & (1u<<seq)); }
    bool reservedSequence(uint8_t seq) const {
        return seq<16 && (__atomic_load_n(&reserved,__ATOMIC_RELAXED) & (1u<<seq));
    }
    void arm(const Owner &o,uint64_t now,uint8_t seq) {
        issued=o; submitted=lastSubmit[o.band]=now; ++reads[o.band];
        sentBeaconMs=beaconMs; sentBeaconTsf=beaconTsf; sequence=seq; pending=true;
        __atomic_fetch_or(&used,uint16_t(1u<<seq),__ATOMIC_RELAXED);
        __atomic_fetch_or(&reserved,uint16_t(1u<<seq),__ATOMIC_RELAXED);
    }
    void releaseSequence(uint8_t seq) {
        __atomic_fetch_and(&reserved,uint16_t(~(1u<<seq)),__ATOMIC_RELAXED);
    }
    static void request(uint8_t (&p)[64],uint8_t seq) {
        memset(p,0,sizeof(p)); p[0]=64; p[3]=0x41; p[5]=0x40; p[32]=32;
        p[34]=0x0e; p[37]=0xa0; p[39]=seq; p[43]=2; // query; CHIP_CONFIG has ACK bit clear
        memcpy(p+48,mtkidle::kQueryBody,sizeof(mtkidle::kQueryBody));
    }
    static bool header(const uint8_t *p,uint32_t n,uint32_t cap) {
        return p && n<=cap && n>=44 && (p[3]>>3)==7 && (p[2]&15)!=1 &&
               !(p[38]&4) && p[37]>0 && p[37]<16;
    }
    static bool exact(const uint8_t *p,uint32_t n,uint32_t cap) {
        return header(p,n,cap) && n==60 && p[36]==7 && p[32]==28 && p[33]==0 &&
               !memcmp(p+48,mtkidle::kQueryBody+4,8);
    }
    static bool result(const uint8_t *p,uint32_t n,uint32_t cap) {
        return header(p,n,cap) && n==52 && p[36]==1 && p[32]==20 && p[33]==0 &&
               p[44]==0x0e && !p[45] && !p[46] && !p[47];
    }
    bool owns(const uint8_t *p,uint32_t n,uint32_t cap) const {
        if (!header(p,n,cap)) return false;
        // Each submitted GET keeps its slot for the lifetime of the driver.
        // Firmware may deliver a generic RESULT or duplicate after the data.
        // Other CHIP_CONFIG events keep their normal dispatch.
        return reservedSequence(p[37]) && (exact(p,n,cap) || result(p,n,cap));
    }
};
