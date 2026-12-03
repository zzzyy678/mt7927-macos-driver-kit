#include "src/MtkBtRx.hpp"
#include <assert.h>
#include <stdio.h>
#include <algorithm>
#include <string>
#include <vector>

#ifdef NDEBUG
#error Build this regression with assertions enabled
#endif
using Bytes = std::vector<uint8_t>;

Bytes single(unsigned flags, int rssi, const Bytes& ad) {
    Bytes v(24, 0);
    v[0] = flags;
    v[13] = uint8_t(rssi);
    v[23] = uint8_t(ad.size());
    v.insert(v.end(), ad.begin(), ad.end());
    return v;
}
Bytes meta(const std::vector<Bytes>& reports) {
    Bytes v{0x3e,0,0x0d,uint8_t(reports.size())};
    for (const Bytes& report : reports) v.insert(v.end(),report.begin(),report.end());
    assert(v.size() <= 257);
    v[1] = uint8_t(v.size() - 2);
    return v;
}
void parser() {
    const Bytes uuid = {0xa2,0xf7,0x3e,0x4e,0xa1,0xc7,0x98,0x8d,
                        0x59,0x45,0xa9,0x0d,0xaf,0x65,0xb3,0x23};
    Bytes ad{2,1,6,33,7}; ad.insert(ad.end(),16,0x55); ad.insert(ad.end(),uuid.begin(),uuid.end());
    auto multi = meta({single(0,-52,ad),single(0,-60,{}),single(0,127,ad)});
    auto full = meta({single(0,-45,ad)});
    MtkBtRx::Counts c;
    MtkBtRx::observeReport(c,multi.data(),multi.size());
    assert(c.events==1 && c.reports==3 && c.matched==2 && c.other==1 && c.rssiN==1 && c.rssiMin==-52);
    MtkBtRx::observeReport(c,full.data(),full.size());
    assert(c.rssiMax==-45 && c.rssiN==2);
    Bytes types = meta({single(0x20,-40,ad),single(0x40,-42,ad),single(0x60,-55,{})});
    MtkBtRx::observeReport(c,types.data(),types.size());
    assert(c.matched==3 && c.incomplete==1 && c.truncated==1 && c.reserved==1);
    Bytes partial = ad; partial[4]=6;
    Bytes malformed = ad; malformed.push_back(3);
    Bytes invalid = meta({single(0,-40,partial),single(0,-40,malformed),single(0,-40,{2,7,0})});
    MtkBtRx::observeReport(c,invalid.data(),invalid.size());
    assert(c.matched==3 && c.badAD==2 && c.other==2);
    Bytes shortEvent = multi;
    shortEvent.pop_back(); --shortEvent[1];
    MtkBtRx::observeReport(c,shortEvent.data(),shortEvent.size());
    assert(c.badEvent==1 && c.reports==10);
    Bytes rx{0x0e,4,1,0x42,0x20,0};
    rx.insert(rx.end(),full.begin(),full.end());
    for (unsigned split=1;split<rx.size();++split) {
        MtkBtRx::Framer f;
        unsigned current=0, hits=0;
        auto window = [&]() { return uint8_t(current); };
        auto deliver = [&](const uint8_t* e,unsigned n,uint8_t w) {
            if (e[0]==0x0e) { assert(!w); current=2; }
            else { assert(w==2 && n==full.size()); ++hits; }
        };
        f.feed(rx.data(),split,window,deliver);
        f.feed(rx.data()+split,rx.size()-split,window,deliver);
        assert(!f.used && hits==1);
    }
    MtkBtRx::Framer f;
    unsigned w=1, hit=0;
    auto win = [&](){return uint8_t(w);};
    auto del = [&](const uint8_t*,unsigned,uint8_t first){hit=first;};
    f.feed(full.data(),1,win,del);
    w=0;
    f.feed(full.data()+1,full.size()-1,win,del);
    assert(hit==1);
}

struct Fake {
    uint8_t cc[6] = {}; size_t ccLength=0;
    std::vector<std::string> tags;
    std::string fault, corrupt;
    bool timeout = false, poisoned=false;
    unsigned resets=0, scans=0, maskWrites=0;
    int command(const char* tag,const mt6639::Command& q,uint8_t w) {
        ccLength=0;
        if (poisoned) return -4;
        tags.emplace_back(tag);
        if (fault==tag && timeout) { poisoned=true; return -1; }
        const uint8_t status=fault==tag ? 0x0c : 0;
        const uint8_t event[]={0x0e,4,5,uint8_t(q.opcode),uint8_t(q.opcode>>8),status};
        memcpy(cc,event,6); ccLength=6;
        if (corrupt==tag) cc[3]^=0xff;
        switch (q.opcode) {
            case 0x0c03: assert(!w && !q.length); if (!status) ++resets; break;
            case 0x0c01: {
                const uint8_t m[]={0,0x60,0,0,0,0,0,0x20};
                assert(!memcmp(m,q.parameters,8)); break;
            }
            case 0x2001: {
                assert(q.length==8 && !w);
                const uint8_t m[]={0,uint8_t(maskWrites==0 ? 0 : 16),1,0,0,0,0,0};
                assert(!memcmp(m,q.parameters,8)); ++maskWrites; break;
            }
            case 0x2041: {
                const uint8_t params[]={0,0,1,0,0x30,0,0x30,0};
                assert(!memcmp(params,q.parameters,8)); break;
            }
            case 0x2042:
                assert(q.length==6);
                if (w) {
                    assert(w==scans+1 && q.parameters[0]==1 && q.parameters[1]==0 &&
                           q.parameters[2]==200 && !q.parameters[3] && !q.parameters[4] && !q.parameters[5]);
                    ++scans; assert(maskWrites==scans);
                } else assert(!q.parameters[0]);
                break;
            default: assert(false);
        }
        return status;
    }
    bool waitWindow(uint8_t w){ return w==scans; }
    bool drainGap(){ return true; }
};
void sequence() {
    const std::vector<std::string> expected={"resetA","classicMask","maskA","params","onA","offA","maskB","onB","offB","resetEnd"};
    Fake io; mt6639::HciOrder order(0x0489,0xe13a,0x6639); MtkBtRx::Outcome outcome;
    MtkBtRx::run(io,order,outcome);
    assert(io.tags==expected && io.resets==2 && outcome.windowA && outcome.windowB && outcome.restored);
    for (const auto& t : expected) {
        Fake fail; fail.fault=t; mt6639::HciOrder o(0x0489,0xe13a,0x6639); MtkBtRx::Outcome s;
        MtkBtRx::run(fail,o,s);
        if (t=="resetA") assert(fail.tags.size()==1);
        else assert(fail.tags.back()=="resetEnd");
        assert(!s.windowB || t=="resetEnd");
        Fake lost; lost.fault=t; lost.timeout=true;
        mt6639::HciOrder o2(0x0489,0xe13a,0x6639); MtkBtRx::Outcome s2;
        MtkBtRx::run(lost,o2,s2);
        assert(lost.tags.back()==t && !s2.restored);
    }
    Fake bad; bad.corrupt="maskB"; mt6639::HciOrder o(0x0489,0xe13a,0x6639); MtkBtRx::Outcome s;
    MtkBtRx::run(bad,o,s);
    assert(bad.scans==1 && !s.windowB && s.restored);
}
int main(){ parser(); sequence(); puts("MT6639 RX sequence and report parser passed"); }
