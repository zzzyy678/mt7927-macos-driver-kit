// SPDX-License-Identifier: ISC
#pragma once
#include <stdint.h>
#include <string.h>

// MT6639 gen4m nic_uni_cmd_event.h: ENUM_UNI_CMD_MIB_RMAC_COUNTER_TAG,
// UNI_{CMD,EVENT}_MIB_{INFO,DATA}. Return the firmware's raw 64-bit values.
struct MtkLmacMib {
    static constexpr uint8_t cid = 0x22, band = 1;
    static constexpr uint8_t counters[] = {0, 1, 2, 8, 15, 141, 177, 193};
    static constexpr unsigned count = sizeof(counters), packetBytes = 48 + 4 + 8*count;
    static constexpr uint64_t periodMs = 1000, timeoutMs = 250;
    enum State { IDLE, WAIT, SAMPLE, REJECTED, MALFORMED, TIMEOUT, STALE, SUBMIT };
    State state = IDLE;
    uint64_t sent = 0, received = 0, next = 0, lease = 0, values[count]{}, hostRing = 0, hostIp80 = 0;
    uint32_t epoch = 0, attempt = 0, serial = 0, fwStatus = 0;
    uint8_t seq = 0, token = 0, channel = 0, peer[6]{};
    uint64_t pathNext = 0;
    uint64_t mcuDiagnosticReplies = 0;
    uint8_t eventRing = 0;
    bool stopped = false, visible = false, pathVisible = false;
    struct FifoReading {
        uint64_t ms=0, lease=0, key=0, domain=0, fifo=0, mpdu=0, bssData=0, peerWide=0;
        uint32_t serial=0, firmware=0, attempt=0;
        uint8_t token=0, channel=0, bssid[6]{};
    } fifoReading;
    uint64_t fifoRise = 0;

    // Compare two complete replies about the same working channel. These counters
    // are band-wide; the lease service independently checks recent local traffic.
    void recordFifo(uint64_t key, uint64_t domain) {
        auto &last = fifoReading;
        const bool consecutive = last.ms && received > last.ms && received-last.ms >= 750 &&
            received-last.ms <= 2250 && serial-last.serial >= 1 && serial-last.serial <= 2 && lease == last.lease &&
            epoch == last.firmware && attempt == last.attempt && token == last.token &&
            channel == last.channel && !memcmp(peer,last.bssid,6) && key == last.key && domain == last.domain;
        fifoRise = consecutive && values[1] > last.fifo && values[2] == last.mpdu &&
                   values[5] == last.bssData && hostIp80 == last.peerWide ? values[1]-last.fifo : 0;
        last = {received, lease, key, domain, values[1], values[2], values[5], hostIp80,
                serial, epoch, attempt, token, channel, {}};
        memcpy(last.bssid, peer, 6);
    }
    static uint16_t le16(const uint8_t *p) { return uint16_t(p[0] | uint16_t(p[1])<<8); }
    static uint32_t le32(const uint8_t *p) { return uint32_t(le16(p)) | uint32_t(le16(p+2))<<16; }
    static void wire16(uint8_t *p, unsigned v) { p[0]=uint8_t(v); p[1]=uint8_t(v>>8); }
    void arm(uint64_t now, uint8_t s, uint64_t grant, uint32_t e, uint32_t a,
             uint8_t tok, uint8_t ch, const uint8_t *bssid, uint8_t *out) {
        state=WAIT; sent=now; received=0; next=now+periodMs; seq=s; lease=grant; epoch=e; attempt=a;
        token=tok; channel=ch; memcpy(peer,bssid,6); ++serial; fwStatus=0; visible=true;
        memset(out,0,packetBytes);
        // Same UNI query TXD as uniCmd(cid, ..., true): MCU port, CMD format,
        // packet id 0xa0, H2N, ACK|UNI. SET is clear. No reset or clear TLV.
        wire16(out,packetBytes); out[2]=0; out[3]=0x41; out[5]=0x40;
        wire16(out+32,packetBytes-32); wire16(out+34,cid);
        out[37]=0xa0; out[39]=seq; out[43]=3; out[48]=band;
        for(unsigned i=0; i<count; ++i) {
            uint8_t *tlv = out+52+8*i;
            wire16(tlv+2,8); tlv[4]=counters[i];
        }
    }
    bool same(uint64_t grant, uint32_t e, uint32_t a, uint8_t tok, uint8_t ch, const uint8_t *bssid) const {
        return lease==grant && epoch==e && attempt==a && token==tok && channel==ch && !memcmp(peer,bssid,6);
    }
    // ROM/legacy waits also share this RX ring and otherwise match just the low sequence.
    static bool payloadOrAck(const uint8_t *p, unsigned n, unsigned capacity) {
        return p && n >= 44 && n <= capacity && (p[3] >> 3) == 7 && (p[2] & 15) != 1 &&
               (p[38] & 6) == 2 &&
               (p[36] == cid || (p[36] == 1 && n >= 52 && p[44] == cid));
    }
    void observe(const uint8_t *p, unsigned n, unsigned capacity, uint64_t now, bool owned,
                 uint64_t mainReleased, uint64_t peerHe80, uint8_t source) {
        if(state!=WAIT || !p || n<44 || n>capacity || p[37]!=seq || (p[38]&6)!=2) return;
        const unsigned end=32u+le16(p+32);
        if(p[36]==1) {
            if(end>=52 && end<=n && p[44]==cid && le32(p+48)) {
                received=now;
                if(now-sent>=timeoutMs) { state=TIMEOUT; return; }
                if(!owned) { state=STALE; return; }
                fwStatus=le32(p+48); state=REJECTED;
            }
            return; // ACK alone has no sampled data.
        }
        if(p[36]!=cid) return;
        received=now;
        if(now-sent>=timeoutMs) { state=TIMEOUT; return; }
        if(!owned) { state=STALE; return; }
        if(end!=48+16*count || end>n || p[44]!=band) { state=MALFORMED; return; }
        uint64_t decoded[count]{};
        unsigned seen=0;
        for(unsigned pos=48; pos<end; pos+=16) {
            const uint8_t *t=p+pos;
            const unsigned id=le32(t+4);
            unsigned i=0;
            while(i<count && counters[i]!=id) ++i;
            if(le16(t)!=0 || le16(t+2)!=16 || i==count || (seen&(1u<<i))) { state=MALFORMED; return; }
            seen|=1u<<i;
            decoded[i]=uint64_t(le32(t+8)) | uint64_t(le32(t+12))<<32;
        }
        memcpy(values,decoded,sizeof(values));
        hostRing=mainReleased; hostIp80=peerHe80; eventRing=source; state=SAMPLE;
    }
    const char *reason() const {
        switch(state) {
            case REJECTED: return "firmware-reject";
            case MALFORMED: return "unexpected-response";
            case TIMEOUT: return "no-matching-response";
            case STALE: return "owner-changed";
            case SUBMIT: return "submission-failed";
            default: return "no-active-band1-grant";
        }
    }
};
