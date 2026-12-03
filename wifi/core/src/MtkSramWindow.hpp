// SPDX-License-Identifier: ISC
#pragma once
#include "MtkFwLogConfig.hpp"

struct MtkSramWindow {
    enum Phase { Never, Forward, Reverse, Before, Enable, ConfirmOn, Hold, Restore, ConfirmOff, Done };
    enum QueryResult { Queued, Waiting, Returned, Rejected, Timeout, SubmitFailed, Busy };
    struct Read {
        uint8_t seq = 0, key = 0, value = 0;
        QueryResult result = Queued;
        uint32_t status = 0;
        uint64_t sent = 0, releaseAt = 0;
    } reads[7]; // reverse 2/1/0, confirmed-on, up to three independent confirmed-off reads
    static constexpr unsigned replyMs = 250, holdMs = 600, prepareMs = 2300, restoreWaitMs = 800;
    Phase phase = Never;
    const char *error = "none";
    unsigned reverse = 0, tries = 0, writesOn = 0, writesOff = 0;
    int current = -1;
    uint32_t epoch = 0, attempt = 0;
    uint8_t peer[6]{}, ch = 0, band = 0, role = 0, radio = 0, setSeq = 0;
    uint16_t isolated = 0;
    uint64_t start = 0, enabledAt = 0, deadline = 0;
    bool dirty = false, confirmedOn = false, restored = false, after = false, before = false;
    bool active() const { return phase != Never && phase != Done; }
    bool reserved(uint8_t seq) const {
        return seq>0 && seq<16 && (__atomic_load_n(&isolated,__ATOMIC_RELAXED)&(1u<<seq));
    }
    bool hasSlots() const { return __atomic_load_n(&isolated,__ATOMIC_RELAXED)!=0; }
    bool room() const { return __builtin_popcount(unsigned(__atomic_load_n(&isolated,__ATOMIC_RELAXED)))<3; }
    void reap(uint64_t now,bool generationEnded) {
        uint16_t release=0;
        for (auto &r:reads) {
            if (generationEnded || (r.releaseAt && now>=r.releaseAt)) {
                release|=static_cast<uint16_t>(1u<<r.seq);
                r.releaseAt=0;
            }
        }
        __atomic_fetch_and(&isolated,static_cast<uint16_t>(~release),__ATOMIC_RELAXED);
    }
    static const char *phaseName(Phase v) {
        static const char *const names[]={"unused","forward","reverse","before","enable","confirm-on","observe","restore","confirm-off","finished"};
        return names[v];
    }
    static const char *resultName(QueryResult v) {
        static const char *const names[]={"queued","waiting","returned","firmware-rejected","timeout","submit-failed","queue-busy"};
        return names[v];
    }
    bool plan(uint16_t avoid) {
        unsigned n=0;
        for (unsigned i=1;i<16 && n<7;++i) if (!(avoid & (1u<<i))) {
            reads[n].seq=static_cast<uint8_t>(i);
            reads[n].key=static_cast<uint8_t>(n<3 ? 2-n : 2);
            ++n;
        }
        return n==7;
    }
    void arm(unsigned slot,uint64_t now) {
        Read &r=reads[slot];
        current=static_cast<int>(slot); r.sent=now; r.result=Waiting;
        __atomic_fetch_or(&isolated,uint16_t(1u<<r.seq),__ATOMIC_RELAXED);
    }
    void finishRead(QueryResult outcome,uint64_t now) {
        reads[current].result=outcome;
        reads[current].releaseAt=now+replyMs;
        current=-1;
    }
    // A slot is exclusive while in flight and for one reply deadline afterward. The
    // work-loop also reaps it after this transaction finishes. Released slots have no special RX routing.
    bool owns(const uint8_t *p,unsigned n,unsigned cap) const {
        if (!p || n<48 || n>cap || (p[3]>>3)!=7 || (p[2]&15)==1 || (p[38]&6)!=2 ||
            !p[37] || p[37]>=16 || !reserved(p[37])) return false;
        return (p[36]==7 && n>=52 && MtkFwLogConfig::le16(p+48)==1) ||
               (p[36]==1 && n>=52 && p[44]==0x0e && MtkFwLogConfig::zeros(p+45,3));
    }
    // Exact observed 5275 format, including its zero reported element count despite one TLV.
    bool observe(const uint8_t *p,unsigned n,unsigned cap,uint8_t source,uint64_t now) {
        if (current<0 || (source!=1 && source!=2) || !owns(p,n,cap)) return false;
        Read &r=reads[current];
        if (p[37]!=r.seq || now<r.sent || now-r.sent>=replyMs) return false;
        const unsigned end=32+MtkFwLogConfig::le16(p+32);
        if (end>n || end<52 || n-end>3 || !MtkFwLogConfig::zeros(p+end,n-end)) return false;
        if (p[36]==1) {
            if (end!=52) return false;
            r.status=MtkFwLogConfig::le16(p+48) | uint32_t(MtkFwLogConfig::le16(p+50))<<16;
            if (!r.status) return false;
            finishRead(Rejected,now);
        } else {
            if (end<59 || end>328 || MtkFwLogConfig::le16(p+44)>1 ||
                MtkFwLogConfig::le16(p+50)!=end-48 || MtkFwLogConfig::le16(p+52)!=3 ||
                p[54]!=1 || memcmp(p+56,"0x",2) || !MtkFwLogConfig::boolean(p[58])) return false;
            r.value=p[58]-'0';
            finishRead(Returned,now);
        }
        return true;
    }
    static void setEvt(uint8_t (&packet)[MtkFwLogConfig::requestSize],uint8_t seq,bool on) {
        MtkFwLogConfig::request(packet,2,seq);
        packet[43]=6; // UNI + SET, no requested ACK, same CHIP_CONFIG wire flags as core uniCmd
        packet[60]=3; packet[62]=1; packet[96]=on?'1':'0';
    }
    void fail(const char *why,uint64_t now) {
        if (current>=0) finishRead(Timeout,now);
        if (!strcmp(error,"none")) error=why;
        if (dirty) { phase=Restore; deadline=now+restoreWaitMs; }
        else phase=Done;
    }
};
