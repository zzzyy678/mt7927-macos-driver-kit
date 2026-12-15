// SPDX-License-Identifier: ISC
#include <cassert>
#include <cstring>
#include "MtkPartialSubset.hpp"
int main() {
    using M=MtkLegacyScanMode;
    unsigned two=9;
    mtk_scan_channel_set set{};
    uint8_t ch[]={1,6,11,36,40,44,48,64,100,104,144,149,153};
    uint32_t fl[]={0,0,0,0,0,0,0,10,10,10,10,0,0};
    auto check=[&](M mode,bool dbdc=true){return MtkPartialSubset::hotLegacy(set,mode,ch,fl,13,3,dbdc,two);};
    assert(!check(M::Active));
    for (unsigned i=7;i<=9;i++)mtk_scan_add(&set,2,ch[i]);
    assert(!check(M::Active) && check(M::Restricted) && two==0);
    assert(!check(M::Passive) && !check(M::Restricted,false));
    mtk_scan_add(&set,2,149);assert(!check(M::Restricted));
    set={};for(unsigned i=10;i<13;i++)mtk_scan_add(&set,2,ch[i]);
    assert(!check(M::Active) && check(M::Restricted));
    fl[10]|=0x1000;assert(!check(M::Restricted));
    set={};mtk_scan_add(&set,2,40);mtk_scan_add(&set,2,44);mtk_scan_add(&set,2,48);
    assert(check(M::Active) && !check(M::Restricted));
    set={};mtk_scan_add(&set,1,11);mtk_scan_add(&set,2,36);
    assert(check(M::Active) && two==1);
    mtk_scan_add(&set,2,233);assert(!check(M::Active));
    set={};mtk_scan_add(&set,1,1);mtk_scan_add(&set,1,6);mtk_scan_add(&set,1,11);
    assert(check(M::Active) && two==3);
    assert(MtkPartialSubset::fieldGroup(&set,&two));
}
