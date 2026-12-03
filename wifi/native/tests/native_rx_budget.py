#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
"""Compile and exercise the actual two Native receive passes and the data-path timer."""
from pathlib import Path
import re
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
code = (root/'integrated/src/MtkWlanNativeIf.cpp').read_text()
header = (root/'integrated/src/MtkWlanNativeIf.hpp').read_text()
drain = code[code.index('uint32_t MtkWlanNativeIf::drainRx()'):code.index('bool MtkWlanNativeIf::linkUp()')]
tick = code[code.index('void MtkWlanNativeIf::tick('):].split('\n}\n',1)[0]+'\n}\n'
fixture = r"""
#include <algorithm>
#include <cassert>
#include <cstdint>
#include <cstring>
#include <cstdio>
#include <string>
#include <vector>
#include <initializer_list>
using OSObject = void;
using IOReturn = int;
constexpr int kIOReturnSuccess=0, kIOReturnNoSpace=1, kIOReturnBadArgument=2;
bool locked=false;
void IOLockLock(int*){assert(!locked);locked=true;}
void IOLockUnlock(int*){assert(locked);locked=false;}
unsigned rd16(const uint8_t *p){return p[0]*256u+p[1];}
void nativeTrace(void *,const char*,...){}
void absolutetime_to_nanoseconds(uint64_t v,uint64_t *out){*out=v;}
struct IOTimerEventSource{unsigned ms=0;void setTimeoutMS(unsigned v){ms=v;}};
struct IOSkywalkNetworkPacket{
    uint8_t data[1600]{};
    int prepareWithQueue(void*,int,int){return 0;}
    unsigned getPacketBufferCount(){return 1;}
    void *getDataVirtualAddress(){return data;}
    unsigned getBufferSize(){return sizeof(data);}
    int setDataOffsetAndLength(unsigned,unsigned){return 0;}
    int setHeadroom(unsigned){return 0;}
    int setLinkHeaderLength(unsigned){return 0;}
    int setIsLinkBroadcast(bool){return 0;}
    int setIsLinkMulticast(bool){return 0;}
    int setRxChecksumInfo(int,int){return 0;}
};
using IOSkywalkPacket=IOSkywalkNetworkPacket;
struct Pool{
    IOSkywalkPacket packet; unsigned calls=0, errors=0; bool reject=false;
    int allocatePacket(int,IOSkywalkPacket **out,int) {
        assert(!locked); ++calls;
        if(reject && calls%5==0) {++errors; return -1;}
        *out=&packet; return 0;
    }
    void deallocatePacket(IOSkywalkPacket*){assert(false);}
};
struct Queue{
    std::vector<unsigned> delivered;
    int enqueuePackets(IOSkywalkPacket **p,unsigned n,int){
        assert(!locked && n==1); unsigned id; std::memcpy(&id,(*p)->data+14,4);
        delivered.push_back(id);return 0;
    }
};
struct Control{void publishRf3Evidence(){}};
struct MtkWlanNativeIf{
    CONSTANTS
    struct RxFrame{uint32_t length;uint8_t bytes[1600];};
    RxFrame rxRing[kRxRing]{}; int *lock=nullptr;
    uint32_t rxHead=510,rxTail=510,rxReceived=0,rxDelivered=0,rxDropped=0,rxRingFull=0,rxPeak=0;
    uint32_t rxOversize=0,rxFailTraced=0,txSent=0,txDropped=0,txStalled=0,txCompleted=0,pendingCount=0;
    unsigned txGateDeferrals=0,txReadyCount=0,txWakeSignals=0,txWakeRestarts=0,txTickRestarts=0,txRefillCount=0;
    uint64_t txRefillTotal=0,txRefillMax=0;
    uint32_t ticks=0,rxFullPasses=0,rxExtraFrames=0,rxFullExtraPasses=0;
    bool bound=true,dpEnabled=true,disableAtControl=false;
    unsigned injected=0,restartAfter=0,joinAfter=0,controlPolls=0;
    std::string budget;
    Pool storage,*pool=&storage; Queue queue,*rxComp=&queue; Control *ctl=nullptr;
    IOTimerEventSource timer,*dpTimer=&timer;
    uint32_t drainRx(); static void tick(OSObject*,IOTimerEventSource*);
    void add(unsigned n){ for(unsigned j=0;j<n;j++) {
        unsigned next=(rxHead+1)%kRxRing; assert(next!=rxTail);
        auto &f=rxRing[rxHead];f.length=18;f.bytes[12]=8;std::memcpy(f.bytes+14,&rxReceived,4);
        ++rxReceived; rxHead=next;
    }}
    void completeTx(){}
    void restartTx(){restartAfter=pool->calls;}
    void armCountryRefresh(){}
    void followAddress(){}
    void serviceScan(){}
    void serviceJoin(){joinAfter=pool->calls;if(disableAtControl) dpEnabled=false; if(injected)add(injected);}
    void pollControl(){++controlPolls;}
    void setProperty(const char *name,const char *msg){if(!strcmp(name,"MtkNativeRxBudget"))budget=msg;}
    void setProperty(const char*,unsigned,unsigned){}
};
"""
fixture = fixture.replace('CONSTANTS',re.search(r'static const uint32_t kRxRing = [^;]+;',header)[0])
main = r"""
int main(){
    for(unsigned pending:{0,1,127,128,129,255,256,257,511}) {
        MtkWlanNativeIf d;d.ticks=499;d.add(pending);d.tick(&d,nullptr);
        assert(d.pool->calls==std::min(pending,256u));
        assert(d.rxDelivered==d.pool->calls && d.controlPolls==1);
        assert(d.restartAfter==std::min(pending,128u) && d.joinAfter==d.restartAfter);
        assert(d.rxFullPasses==(pending>=128) && d.rxFullExtraPasses==(pending>=256));
        assert(d.rxExtraFrames==d.rxDelivered-d.restartAfter);
        assert(d.timer.ms==2 && !d.budget.empty());
        for(unsigned j=0;j<d.queue.delivered.size();j++) assert(d.queue.delivered[j]==j);
        d.tick(&d,nullptr); assert(d.rxDelivered==pending);
    }
    MtkWlanNativeIf disabled;disabled.ticks=4;disabled.dpEnabled=false;disabled.add(300);disabled.tick(&disabled,nullptr);
    assert(!disabled.pool->calls && disabled.timer.ms==10);
    disabled.bound=false;disabled.timer.ms=0;disabled.tick(&disabled,nullptr);assert(!disabled.timer.ms && !disabled.pool->calls);
    MtkWlanNativeIf transition;transition.ticks=4;transition.disableAtControl=true;transition.add(300);transition.tick(&transition,nullptr);
    assert(transition.rxDelivered==128 && transition.timer.ms==10 && !transition.rxFullPasses);
    MtkWlanNativeIf replenish;replenish.ticks=4;replenish.add(128);replenish.injected=300;replenish.tick(&replenish,nullptr);
    assert(replenish.rxDelivered==256 && replenish.rxFullExtraPasses==1 && replenish.rxReceived==428);
    MtkWlanNativeIf failed;failed.storage.reject=true;failed.add(511);failed.tick(&failed,nullptr);
    assert(failed.pool->calls==256 && failed.rxDropped==51 && failed.rxDelivered==205);
    assert(failed.rxFullExtraPasses==1 && !locked);
    std::puts("PASS 9 queue depths through wrap, FIFO, cap 256, TX/control after <=128, idle, teardown, disable between passes, refill between passes and allocation failures");
}
"""
with tempfile.TemporaryDirectory() as td:
    files = Path(td); source = files/'test.cpp'; exe = files/'test'
    source.write_text(fixture+drain+tick+main)
    subprocess.run(['clang++','-std=c++17','-O1','-Wall','-Wextra','-Werror','-fsanitize=address,undefined',str(source),'-o',str(exe)],check=True)
    subprocess.run([str(exe)],check=True)
