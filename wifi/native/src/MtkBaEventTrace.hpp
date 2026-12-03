// SPDX-License-Identifier: ISC
// Observe the first TLV of vendor BA_OFFLOAD events without altering peer state.
#pragma once
#include <stdint.h>
struct MtkBaEventTrace {
    uint32_t events=0, shortEvents=0, malformed=0, tags[5]={}, other=0, txShape=0, peerTid0=0;
    uint16_t lastTag=0xffff,lastLength=0,lastOther=0xffff,lastTxLength=0,wcid=0xffff,win=0,ssn=0;
    uint8_t tid=0xff,amsdu=0,lastOption=0xff,lastTxOption=0xff;
    uint8_t lastTx36[36] = {};
    uint32_t tx36Count = 0;
    // Metadata only, never used to accept a session or change reorder state.
    struct RxFields { uint32_t shape=0, peerCount=0, peerTid0=0; uint16_t wlan=0xffff, tidMask=0; uint8_t tid=0xff; } add, del;
    uint16_t rxWin=0, rxSeqCtl=0, rxTimeout=0; uint8_t rxToken=0;
    uint32_t trailing=0, nonUnsolicited=0;
    static uint16_t word(const uint8_t *p){return uint16_t(p[0]) | (uint16_t(p[1])<<8);}
    void observe(const uint8_t *p,uint32_t len,uint32_t cap,uint16_t peer){
        if(!p || len<44 || cap<44 || p[36]!=0x2c) return;
        ++events; lastOption=p[38];
        if(len<52 || cap<52){++shortEvents;return;}
        const uint8_t *t=p+48;
        lastTag=word(t);lastLength=word(t+2);
        if(len>cap || lastLength<4 || lastLength>len-48){++malformed;return;}
        if(lastTag<5) ++tags[lastTag]; else {++other;lastOther=lastTag;}
        if(lastLength != len-48) ++trailing;
        if((lastOption & 6)!=6) ++nonUnsolicited;
        else if((lastTag==0 && lastLength==16) || (lastTag==1 && lastLength==8)) {
            const bool a=lastTag==0; auto &r=a ? add : del;
            ++r.shape; r.wlan=word(t+4); r.tid=t[a?13:6];
            if(r.wlan==peer) {
                ++r.peerCount;
                if(r.tid==0) ++r.peerTid0;
                if(r.tid<16) r.tidMask|=uint16_t(1u<<r.tid);
            }
            if(a) {rxWin=word(t+6);rxTimeout=word(t+8);rxSeqCtl=word(t+10);rxToken=t[12];}
        }
        if(lastTag!=2) return;
        lastTxLength=lastLength;lastTxOption=p[38];
        // Firmware 5275 also sends a 36-byte form. Preserve its exact bytes
        // without interpreting them as the published 30-byte gen4m structure.
        if (lastLength == sizeof(lastTx36) && (lastTxOption & 6) == 6) {
            for (unsigned i = 0; i < sizeof(lastTx36); ++i) lastTx36[i] = t[i];
            ++tx36Count;
        }
        // gen4m packed TX_ADDBA is 30 bytes. Record the stable leading fields
        // only for that size or an aligned 32-byte candidate; no acceptance decision.
        if(lastLength!=30 && lastLength!=32) return;
        ++txShape;wcid=word(t+4);win=word(t+6);ssn=word(t+8);tid=t[10];amsdu=t[11];
        if(wcid==peer && tid==0) ++peerTid0;
    }
};
