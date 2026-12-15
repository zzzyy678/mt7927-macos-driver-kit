// SPDX-License-Identifier: ISC
#pragma once
#include "MtkScanCache.hpp"

// Re-observe up to three missing RF2 sources. This extends an already
// verified RF2 visit in its own generation. It cannot certify any BSS, clear
// a lost-RNR indication or replace Native's final completeness check.
struct MtkRnrRevisit {
    mtk_scan_channel_set missing{};
    uint64_t ticket=0, issued=0, grant=0;
    uint32_t generation=0;
    uint8_t channels=0;
    static constexpr uint64_t startWindow=300;
    bool owns(const MtkScanCache::Partial &p) const {
        return ticket && ticket==p.ticket;
    }
    template<class Row>
    bool plan(const MtkScanCache &c, const Row *rows, unsigned count, unsigned capacity,
              uint32_t gen, uint64_t now) {
        const auto &p=c.partial;
        if (!rows || !count || count>=capacity || !now || !p.ticket || owns(p) ||
            !p.active || p.queued || !p.requireCoverage || !p.retainedGrant ||
            p.scope.channel<=14 || !p.scope.dbdc || !p.returnAt || now<p.returnAt ||
            now-p.returnAt>=1000 || p.result!=0 || p.generation!=gen || p.idlePassive ||
            p.named.count || p.sixGroup || p.yieldedHome || p.queuedSubset || p.recoveryProbe ||
            p.cancelTried || c.looking || c.cached || c.waiting || c.attached || c.rxRecovery ||
            c.forced!=c.forceAssigned || c.hot(now) || c.lastChannels!=c.lastVisited ||
            !c.lastChannels || (c.lastChannels>3 && c.lastChannels!=11)) return false;
        mtk_scan_channel_set exact{};
        unsigned requested=0;
        for (unsigned ch=1;ch<=14;++ch)
            if (mtk_scan_has(&p.set,1,ch)) {
                if (c.lastChannels==11 && ch>11) return false;
                mtk_scan_add(&exact,1,ch);++requested;
            }
        if (requested!=c.lastChannels || memcmp(&exact,&p.set,sizeof(exact))) return false;
        mtk_scan_channel_set subset{};
        uint8_t size=0;
        for (unsigned i=0;i<count;++i) {
            const auto &b=rows[i];
            if (b.seenGen!=gen || b.rfBand!=1 || !mtk_scan_has(&exact,1,b.ch)) continue;
            if (b.rnrSourceLost) return false;
            if (b.rnrIntact) continue;
            if (b.hasScanRnr) return false;
            if (!mtk_scan_has(&subset,1,b.ch)) {
                if (size>=3 || !mtk_scan_add(&subset,1,b.ch)) return false;
                ++size;
            }
        }
        if (!size) return false;
        missing=subset; ticket=p.ticket; issued=now; generation=gen;
        grant=p.retainedGrant; channels=size;
        return true;
    }
    bool ready(const MtkScanCache &c, uint32_t gen, uint64_t now) const {
        const auto &p=c.partial;
        return owns(p) && grant && grant==p.retainedGrant && p.passive() &&
            p.mode==MtkLegacyScanMode::Passive && p.requireCoverage &&
            p.generation==gen && generation==gen && issued && now>=issued && now-issued<startWindow &&
            !c.looking && !c.waiting && !c.attached && !c.cached && !c.rxRecovery &&
            c.forced==c.forceAssigned && !c.hot(now) && channels && channels<=3 &&
            mtk_scan_contains(&p.set,&missing);
    }
};
