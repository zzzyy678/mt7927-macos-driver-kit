// SPDX-License-Identifier: ISC
#pragma once
#include "MtkLmacMib.hpp"

// Connac3 UNI_MIB: IDs from ENUM_UNI_CMD_MIB_RMAC_COUNTER_TAG. These
// band-wide counters describe the interval; none timestamps the RX_STAT sample.
struct MtkNoiseWindow {
    enum { count=6, bytes=52+8*count, replyBytes=48+16*count, allBusyBits=0x3e };
    static constexpr uint8_t ids[count]={7,17,18,19,28,29};
    static constexpr uint64_t maxMs=30;
    struct Counters { uint64_t value[count]{}; };
    struct Host { uint32_t frames,queued,freed,inflight; };
    struct History {
        Counters previous{};
        Host previousHost{};
        bool havePrevious=false;
        unsigned responsive=0;
    };
    static void request(uint8_t (&p)[bytes], uint8_t seq, uint8_t band) {
        memset(p,0,sizeof(p));
        p[0]=bytes; p[3]=0x41; p[5]=0x40; p[32]=bytes-32; p[34]=MtkLmacMib::cid;
        p[37]=0xa0; p[39]=seq; p[43]=3; p[48]=band;
        for (unsigned i=0;i<count;++i) { p[52+8*i+2]=8; p[52+8*i+4]=ids[i]; }
    }
    static bool decode(const uint8_t *p, unsigned len, unsigned cap, uint8_t band, Counters &out) {
        if (!MtkLmacMib::payloadOrAck(p,len,cap) || len!=replyBytes || p[36]!=MtkLmacMib::cid ||
            MtkLmacMib::le16(p+32)!=replyBytes-32 || p[44]!=band) return false;
        Counters data{};
        unsigned seen=0;
        for (unsigned j=0;j<count;++j) {
            const uint8_t *t=p+48+16*j;
            const uint32_t id=MtkLmacMib::le32(t+4);
            unsigned i=0;
            while (i<count && id!=ids[i]) ++i;
            if (MtkLmacMib::le16(t)!=0 || MtkLmacMib::le16(t+2)!=16 || i==count || (seen&(1u<<i))) return false;
            seen|=1u<<i;
            data.value[i]=MtkLmacMib::le32(t+8) | uint64_t(MtkLmacMib::le32(t+12))<<32;
        }
        out=data;
        return true;
    }
    // In-flight is a gauge; only the three cumulative host counters are monotonic.
    static bool hostDecreased(const Host &before,const Host &after) {
        return after.frames<before.frames || after.queued<before.queued || after.freed<before.freed;
    }
    static const char *classify(const Counters &a,const Counters &b,const Host &x,const Host &y,
                                uint64_t start,uint64_t end,History &h) {
        if (end<=start || end-start>=maxMs) { h={}; return "duration"; }
        // UNI_EVENT_MIB_DATA is a 64-bit firmware total. Compare it directly;
        // subtracting or unwrapping narrow CSR fields can turn a reset into an increment.
        unsigned grew=0;
        for (unsigned i=0;i<count;++i) {
            if (a.value[i]==UINT64_MAX || b.value[i]==UINT64_MAX) { h={}; return "counter-sentinel"; }
            if (a.value[i]>b.value[i] || (h.havePrevious && h.previous.value[i]>a.value[i])) {
                h={}; return "counter-decreased";
            }
            if (a.value[i]<b.value[i]) grew|=1u<<i;
        }
        if (hostDecreased(x,y) || (h.havePrevious && hostDecreased(h.previousHost,x))) {
            h={}; return "host-decreased";
        }
        h.previous=b;
        h.previousHost=y;
        h.havePrevious=true;
        bool rx=y.frames>x.frames;
        bool tx=y.queued>x.queued || y.freed>x.freed;
        if (rx || tx) h.responsive|=grew&0x0e;
        if (tx) h.responsive|=grew&0x10;
        if (rx) h.responsive|=grew&0x20;
        if (rx || tx || x.inflight || y.inflight) return "host-busy";
        if (grew&allBusyBits) return "medium-busy";
        if (!(grew&1)) return "idle-stalled";
        if (h.responsive!=allBusyBits) return "counters-unqualified";
        return "idle-candidate";
    }
};
