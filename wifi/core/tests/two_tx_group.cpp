#include "MtkLinkTx.hpp"
#include <cassert>
int main(){
    MtkLinkTx<4> link;
    MtkLinkTxGroup group;
    link.authorize();
    auto event=[&](unsigned slot,unsigned status,unsigned tries,bool valid){
        link.eligible[slot]=valid;group.header(status!=0);group.observe((1u<<30)|(status<<28)|(tries<<24));
        link.observeTwo(slot,group);link.released(slot,group);
    };
    group.pair(false);event(0,1,1,true);assert(!link.frames);
    group.pair(true);event(1,2,8,false);assert(!link.statuses[2]);
    event(1,0,1,true);event(2,1,15,true);event(3,3,0,true);
    assert(link.frames==3 && link.failures==2 && link.sentTries==16);
    assert(link.statuses[0]==1 && link.statuses[1]==1 && !link.statuses[2] && link.statuses[3]==1);
    assert(link.failedCount[0]==1 && link.failedCount[15]==1);
    // Separate status and count bins cannot establish the same group.
    auto mixed=link;
    mixed.authorize();
    mixed.eligible[1]=true;
    group.header(true);group.observe((1u<<30)|(1u<<28)|(1u<<24));
    mixed.observeTwo(1,group);
    mixed.eligible[0]=true;
    group.header(true);group.observe((1u<<30)|(2u<<28)|(15u<<24));
    mixed.observeTwo(0,group);
    assert(!mixed.isolatedStatus(350,200,0,1,false));
    auto before=link;
    assert(link.isolatedStatus(350,200,0,1,false));
    assert(!link.isolatedStatus(349,200,0,1,false));
    assert(!link.isolatedStatus(350,200,1,1,false));
    assert(!link.isolatedStatus(350,200,0,0,false));
    assert(!link.isolatedStatus(350,200,0,2,false));
    assert(!link.isolatedStatus(350,200,0,3,false));
    assert(!link.isolatedStatus(350,200,0,1,true));
    assert(!link.isolatedStatus(350,0,0,1,false));
    assert(!link.isolatedStatus(100,200,0,1,false));
    assert(link.isolatedStatus(50,0xffffff9cu,0,1,false));
    event(0,1,15,true);
    assert(link.isolatedStatus(350,200,0,1,true));
    assert(!link.isolatedStatus(350,200,0,2,true));
    assert(!link.isolatedStatus(350,200,1,1,true));
    assert(!link.isolatedStatus(349,200,0,1,true));
    ++link.isolated;
    ++link.isolatedOffload;
    link.authorize();
    assert(!link.isolatedOffload && !link.isolatedFailures && !link.isolated);
    link=before;
    link.eligible[0]=true;link.observeTwo(0,group);link.released(0,group);assert(link.statuses[3]==1);
    link.observeTwo(4,group);
    link.authorize();
    assert(!link.isolated && !link.isolatedStatus(350,200,0,1,false));
    for(auto f:link.failedCount)assert(!f);
    for(auto f:link.statuses)assert(!f);
    for(int i=0;i<256;++i) {
        assert(!mtkTwoObservedWidth(true,0,uint8_t(i)));
        assert(mtkTwoObservedWidth(true,1,uint8_t(i))==unsigned(i!=0));
        assert(!mtkTwoObservedWidth(false,1,uint8_t(i)));
    }
}
