#include "MtkIe.hpp"
#include "MtkRoc.hpp"
#include "MtkSaeAuth.h"
#include "MtkSixAssoc.hpp"
#include "MtkTxObserve.hpp"
#include "MtkUserApi.h"
#include <cassert>
#include <cstdio>
#include <vector>
#ifdef HOSTAP_ORACLE
extern "C" void hostap_comeback(unsigned, unsigned, uint8_t *);
#endif
using Bytes = std::vector<uint8_t>;
struct MtkWlan {
    uint64_t now = 2000, sixPowerUntil = 12000;
    uint8_t tgtRfBand=MTK_RF_6G, tgtCh=37, mac[6]={2,1,2,3,4,5}, tgtBssid[6]={2,6,7,8,9,10}, wantFc=0x10;
    uint8_t mgmt[512]{}, assocRespHex[320]{};
    unsigned mgmtLen=0, assocRespLen=0, joinTries=1, assocTx=0, accepted=0, otherRejects=0, ordinaryTimer=0, fail=0;
    unsigned saeEpoch=1, saeAttempt=1, joinRocTok=3;
    bool joinHtPass=false, wantSae=true, sixPowerVerified=true, powerReady=true;
    bool disconnectPending=false, switchPending=false, deauthPending=false;
    bool isMt7927=true, rocHeld=true, joinRocPending=false;
    bool wantOwe=false, oweStarted=false, oweReplyValid=false, oweReplyHasId=false;
    uint8_t oweReplyDh[37]{}, oweReplyId[16]{};
    bool ehtRequested=true;
    MtkSaeBeacon saeBeacon{};
    MtkEhtPeer replyEht{};
    MtkIeFields assocPeer{}; MtkAssocComeback assocComeback{};
    mtk_sae_auth saeAuth{};
    MtkJoinParkGrant joinParkGrant;
    struct Owner { unsigned epoch() const {return 1;} unsigned attemptsStarted() const {return 1;} } att;
    static constexpr unsigned JOIN_TRIES=4;
    MtkWlan() {
        saeAuth.phase=MTK_SAE_ACCEPTED;
        joinParkGrant.request(now,0,joinRocTok,tgtCh,tgtBssid,8000,MTK_RF_6G);
        joinParkGrant.granted=true;
    }
    bool noteSaeMgmt(const uint8_t *, uint32_t) {return false;}
    void noteMgmt(const uint8_t *,uint32_t);
    bool fiveSaeAssocComeback() const;
    uint32_t rxFrameOffset(uint32_t,uint32_t){return 32;}
    uint64_t ioNowMs(){return now;}
    bool sixRadioReady(){return powerReady;}
    uint64_t reportedDue=0, reportedRetry=0;
    void setNum(const char *key, uint64_t value, unsigned = 32) {
        if (!strcmp(key, "MtkFiveAssocComebackAtMs")) reportedDue = value;
        if (!strcmp(key, "MtkFiveAssocComebackRetryMs")) reportedRetry = value;
    }
    void joinFail(unsigned code){fail=code;assocComeback={};wantFc=0;}
    void sendAssoc(){assert(saeAuth.phase==MTK_SAE_ACCEPTED);++joinTries;++assocTx;wantFc=0x10;}
    void poll();
    void useFive() {
        tgtRfBand = MTK_RF_5G;
        tgtCh = 149;
        saeBeacon.rsneLen = 28;
        joinParkGrant.request(now, 0, joinRocTok, tgtCh, tgtBssid, 8000, MTK_RF_5G);
        joinParkGrant.granted = true;
    }
    void receive(const Bytes &ies,unsigned status=30,unsigned encoded=190,bool validAddress=true) {
        Bytes p(32+30);p[13]=encoded;
        auto *f=p.data()+32; f[0]=0x10;memcpy(f+4,mac,6);memcpy(f+10,tgtBssid,6);memcpy(f+16,tgtBssid,6);
        if(!validAddress)f[4]^=2;
        f[26]=status;p.insert(p.end(),ies.begin(),ies.end());noteMgmt(p.data(),p.size());
    }
};
#include "real.inc"

int main() {
    const Bytes timeout={56,5,3,0xe8,3,0,0}; // 1000 TU = 1024 ms
    MtkWlan d;Bytes big={221,255};big.resize(257);big.insert(big.end(),{221,255});big.resize(514);
    big.insert(big.end(),timeout.begin(),timeout.end());
    d.receive(big,30,191);d.receive(big,30,190,false);assert(!d.assocComeback.waiting&&!d.mgmtLen);
    d.receive(big);assert(d.assocComeback.waiting&&d.mgmtLen==512);d.poll();assert(!d.wantFc&&!d.fail);
    d.now=3023;d.poll();assert(!d.assocTx&&!d.ordinaryTimer);
    d.receive(timeout);assert(!d.mgmtLen);
    d.now=3024;d.poll();assert(d.assocTx==1&&d.wantFc==0x10&&!d.assocComeback.waiting);
    d.receive({},0);d.poll();assert(d.accepted==1&&!d.fail);

    for(Bytes miss:{Bytes{},Bytes{56,5,2,1,0,0,0},Bytes{56,4,3,1,0,0},Bytes{56,5,3,1},
                   Bytes{56,5,3,1,0,0,0,56,5,3,1,0,0,0},Bytes{56,5,3,1,0,0,0,221}}) {
        MtkWlan v;v.receive(miss);v.poll();assert(v.fail==MTK_JOIN_ASSOC_REJECT&&!v.assocTx);
    }
    MtkWlan retry;for(unsigned i=0;i<3;++i) {
        retry.receive({56,5,3,1,0,0,0});retry.poll();retry.now++;retry.poll();assert(retry.assocTx==i);
        retry.now++;retry.poll();assert(retry.assocTx==i+1);
    }
    retry.receive(timeout);retry.poll();assert(retry.fail==MTK_JOIN_ASSOC_REJECT&&retry.assocTx==3);

    for(unsigned k=0;k<10;++k) {
        MtkWlan v;v.receive(timeout);v.poll();
        switch(k) {
        case 0:v.saeEpoch++;break;case 1:v.saeAttempt++;break;case 2:v.saeAuth.phase=MTK_SAE_IDLE;break;
        case 3:v.wantSae=false;break;case 4:v.sixPowerVerified=false;break;case 5:v.powerReady=false;break;
        case 6:v.joinRocTok++;break;case 7:v.joinParkGrant.rfBand=MTK_RF_5G;break;
        case 8:v.sixPowerUntil=v.assocComeback.retryAt;break;default:v.joinParkGrant.deadline=v.assocComeback.retryAt;
        }
        v.poll();assert(v.fail==MTK_JOIN_ROC&&!v.assocTx);
    }
    for(unsigned k=0;k<3;++k) {
        MtkWlan v;v.receive(timeout);v.poll();v.now+=1024;
        if(!k)v.disconnectPending=true;else if(k==1)v.switchPending=true;else v.deauthPending=true;
        v.poll();assert(!v.assocTx&&!v.ordinaryTimer);
    }
    MtkWlan max;max.receive({56,5,3,255,255,255,255});max.poll();max.poll();assert(max.fail==MTK_JOIN_ROC);
    MtkWlan five;
    five.useFive();
    five.receive(timeout, 30, 153);
    five.receive(timeout, 30, 149, false);
    assert(!five.assocComeback.waiting && !five.mgmtLen);
    five.receive(timeout, 30, 149);
    five.poll();
    assert(five.reportedDue == 3024 && !five.otherRejects && !five.assocTx && five.ehtRequested);
    five.now = 3023;
    five.poll();
    assert(!five.assocTx && !five.ordinaryTimer);
    five.now++;
    five.poll();
    assert(five.assocTx == 1 && five.reportedRetry == 3024 && five.ehtRequested);
    auto answer = five;
    answer.now += 150;
    answer.poll();
    assert(!answer.ordinaryTimer);
    answer.now += 100;
    answer.receive({}, 0, 149);
    answer.poll();
    assert(answer.accepted == 1 && !answer.fail && answer.ehtRequested);
    auto nextOwner = five;
    nextOwner.now += 150;
    ++nextOwner.joinParkGrant.epoch;
    nextOwner.poll();
    assert(nextOwner.ordinaryTimer == 1);
    five.now += MtkAssocComeback::fiveResponseMs;
    five.poll();
    assert(five.ordinaryTimer == 1);

    MtkWlan nearExpiry;
    nearExpiry.useFive();
    nearExpiry.receive(timeout, 30, 149);
    nearExpiry.poll();
    nearExpiry.joinParkGrant.deadline = 3100;
    nearExpiry.now = 3024;
    nearExpiry.poll();
    assert(nearExpiry.assocTx == 1 && nearExpiry.assocComeback.responseUntil == 3100);
    nearExpiry.now = 3100;
    nearExpiry.poll();
    assert(nearExpiry.ordinaryTimer == 1);

    for (unsigned changed = 0; changed < 6; ++changed) {
        MtkWlan v;
        v.useFive();
        v.receive(timeout, 30, 149);
        v.poll();
        switch (changed) {
        case 0: ++v.joinParkGrant.epoch; break;
        case 1: v.rocHeld = false; break;
        case 2: v.joinRocPending = true; break;
        case 3: v.joinParkGrant.deadline = v.assocComeback.retryAt; break;
        case 4: ++v.saeAttempt; break;
        case 5: v.tgtBssid[5] ^= 1; break;
        }
        v.poll();
        assert(v.fail == MTK_JOIN_ROC && !v.assocTx);
    }
    MtkWlan longWait;
    longWait.useFive();
    longWait.receive({56,5,3,255,255,255,255}, 30, 149);
    longWait.poll();
    assert(longWait.fail == MTK_JOIN_ASSOC_REJECT && !longWait.assocTx);

    MtkWlan psk;
    psk.useFive();
    psk.wantSae = false;
    psk.receive(timeout, 30, 149);
    psk.poll();
    assert(!psk.assocComeback.waiting && psk.otherRejects == 1);
    MtkWlan other;other.receive(timeout,17);other.poll();assert(other.otherRejects==1&&!other.assocComeback.waiting);
    uint64_t at=0;
    const uint8_t one[]={56,5,3,1,0,0,0};
    assert(!MtkAssocComeback::read(one,sizeof(one),UINT64_MAX-1,at));
#ifdef HOSTAP_ORACLE
    for(auto test: {0u, 1024u, 500224u, 1024000u}) {
        uint8_t wire[7]{};hostap_comeback(1000,test,wire);
        unsigned tu=1000-test/1024; if(test)++tu;
        MtkWlan v;v.receive(Bytes(wire,wire+7));v.poll();
        assert(v.assocComeback.waiting&&v.assocComeback.retryAt==v.now+(uint64_t(tu)*1024+999)/1000);
        v.now=v.assocComeback.retryAt;v.poll();assert(v.assocTx==1);
    }
    puts("PASS four hostapd 2.11 generated comeback IEs through the production RX and retry branches");
#endif
    puts("PASS 5 GHz SAE and 6 GHz association comeback, deadlines, frame matching, retry budget and ownership");
}
