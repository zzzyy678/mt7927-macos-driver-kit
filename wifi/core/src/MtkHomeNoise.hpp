// SPDX-License-Identifier: ISC
#pragma once
#include "MtkNoiseWindow.hpp"

// Connac3 UNI_CMD_TESTMODE_RX_STAT query. This single GET opcode has no
// test-mode entry, RF setup, statistics clear or channel change.
struct MtkHomeNoise {
    static constexpr uint8_t cid = 0x32, requestTag = 9, reportTag = 7;
    static constexpr unsigned packetBytes = 60, tlvBytes = 460;
    static constexpr uint64_t intervalMs = 900;
    enum Step : uint8_t { idle, waitPre, sendFirst, waitFirst, sendSecond, waitSecond, sendPost, waitPost };
    Step step=idle;
    uint32_t firmware=0, attempt=0, issued=0;
    uint64_t cnmEpoch=0, residenceEpoch=0, lease=0, scan=0, awdl=0, key=0, domain=0, next=0, ready=0;
    uint8_t peer[6]{}, token=0, drainCid=0, drainSeq=0;
    bool waiting() const { return step==waitPre || step==waitFirst || step==waitSecond || step==waitPost; }
    unsigned slot() const { return step==waitPost ? 3 : step==waitSecond ? 2 : step==waitFirst ? 1 : 0; }
    MtkNoiseWindow::History history{};
    void confirmCnm(uint64_t epoch, uint32_t attemptNumber, uint32_t firmwareEpoch, const uint8_t *bssid) {
        if (epoch==cnmEpoch && attemptNumber==attempt && firmwareEpoch==firmware && !memcmp(peer,bssid,sizeof(peer)))
            return;
        // Invalidate the prior owner even when a reset or reassociation reused a numeric lease/token.
        residenceEpoch=0;
        ready=0;
        history={};
        cnmEpoch=epoch;
        attempt=attemptNumber;
        firmware=firmwareEpoch;
        memcpy(peer,bssid,sizeof(peer));
    }
    struct Path {
        uint16_t rcpi;
        int16_t rssi, snr, adc;
        int8_t fagcIb, fagcWb, instIb, instWb;
    };
    struct Reading {
        uint16_t fcsOk;
        uint32_t mdrdy, unicast, drvRx, sinr;
        uint8_t band;
        Path paths[2];
    };
    struct Window {
        uint8_t seq[4]{};
        uint64_t sent[4]{},seen[4]{};
        bool paired=false;
        MtkNoiseWindow::Counters pre{},post{};
        MtkNoiseWindow::Host first{},last{};
        Reading power[2]{};
    } window;
    static bool event(const uint8_t *p, unsigned n, unsigned cap) {
        return p && n <= cap && n >= 44 && (p[3] >> 3) == 7 && (p[2] & 15) != 1 &&
               (p[36] == cid || (p[36] == 1 && n >= 46 && MtkLmacMib::le16(p+44) == cid));
    }
    static void request(uint8_t (&buf)[packetBytes], uint8_t sequence, uint8_t hwBand) {
        memset(buf,0,sizeof(buf));
        buf[0]=packetBytes; buf[3]=0x41; buf[5]=0x40; buf[32]=packetBytes-32; buf[34]=cid;
        buf[37]=0xa0; buf[39]=sequence; buf[43]=3;
        buf[52]=requestTag; buf[54]=8; buf[56]=hwBand;
    }
    static bool decode(const uint8_t *p, unsigned n, unsigned cap, Reading &out) {
        if (!event(p,n,cap) || p[36]!=cid || (p[38]&6)!=2 ||
            n!=48+tlvBytes || MtkLmacMib::le16(p+32)!=16+tlvBytes) return false;
        const uint8_t *t=p+48;
        if (MtkLmacMib::le16(t)!=reportTag || MtkLmacMib::le16(t+2)!=tlvBytes) return false;
        out.band=t[40]; out.fcsOk=MtkLmacMib::le16(t+8); out.mdrdy=MtkLmacMib::le32(t+12);
        out.unicast=MtkLmacMib::le32(t+36); out.drvRx=MtkLmacMib::le32(t+56); out.sinr=MtkLmacMib::le32(t+60);
        for (unsigned i=0;i<2;++i) {
            const uint8_t *v=t+76+8*i, *f=t+140+4*i, *s=t+172+4*i;
            out.paths[i]={MtkLmacMib::le16(v),int16_t(MtkLmacMib::le16(v+2)),int16_t(MtkLmacMib::le16(v+4)),
                          int16_t(MtkLmacMib::le16(v+6)),int8_t(f[0]),int8_t(f[1]),int8_t(s[0]),int8_t(s[1])};
        }
        return true;
    }
};
