// <wtl> project: mtkwlan | file: src/MtkPower.cpp | author: watchthelight </wtl>
// SPDX-License-Identifier: ISC
// TX power: the firmware's country limit tables (CLC) and the per-rate power limits (SKU), which the
// driver sent nothing of before 0.7.0. Ported from Linux mt76 v6.18 (Copyright (C) 2023 MediaTek Inc., ISC):
//   mt7925/mcu.c mt7925_load_clc (CLC region of the RAM firmware, filtered by EEPROM HW_TYPE encap),
//   __mt7925_mcu_set_clc / mt7925_mcu_set_clc (UNI SET_POWER_LIMIT tag 3 per matching country rule),
//   with the TLV length fixes from Linux master after v6.18 (9ddb7487 and the CLC equivalent):
//   len = whole message minus the 4-byte prefix,
//   mt7925_mcu_read_eeprom (UNI EFUSE_CTRL query), mt7925_mcu_rate_txpower_band / mt7925_mcu_build_sku
//   (UNI SET_POWER_LIMIT tag 1, 3 channels per message, 449-byte SKU per channel).
// Country "US", environment indoor. Per-rate limits are 23 dBm on 5 GHz and 20 dBm on 2.4 GHz (half-dB
// units in the SKU); the firmware still applies the CLC table and its own calibration on top.
// Info.plist MtkPower = false skips all of it.

#include "MtkWlan.hpp"
#include "mtk_pwr_tables.h"

extern "C" {
extern const unsigned char mtk_fw_ram[];
extern const unsigned int mtk_fw_ram_len;
}

namespace {
constexpr uint8_t UNI_EFUSE_CTRL = 0x2d, UNI_SET_POWER_LIMIT = 0x2c;
constexpr uint32_t MT_EE_HW_TYPE = 0xa71, EEPROM_BLOCK = 16;
constexpr uint32_t SKU_LEN = 449;                 // MT_CONNAC3_SKU_POWER_LIMIT
constexpr uint8_t ENVIRON_INDOOR = 1;
constexpr uint8_t FW_FEATURE_NON_DL = 1u << 6, FW_TYPE_CLC = 2;

inline uint32_t le32(const uint8_t *p) { return (uint32_t)p[3] << 24 | (uint32_t)p[2] << 16 | (uint32_t)p[1] << 8 | p[0]; }
inline void put16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
inline void put32(uint8_t *p, uint32_t v) { for (int i = 0; i < 4; i++) p[i] = (uint8_t)(v >> (8 * i)); }
} // namespace

// mt7925_mcu_read_eeprom: one byte of the efuse/EEPROM buffer through an EFUSE_CTRL query
int MtkWlan::readEeprom(uint32_t offset, uint8_t *val) {
    uint8_t req[4 + 4 + 4 + 4 + EEPROM_BLOCK] = {};
    put16(req + 4, 1);                            // tag
    put16(req + 6, sizeof(req) - 4);
    put32(req + 8, offset & ~(EEPROM_BLOCK - 1));  // addr
    static uint8_t ev[256];
    uint32_t evl = 0;
    // d324: the first efuse read is the canary for a half-initialised MCU (-12 timeouts on the broken boots).
    // Retry a few times before declaring the channel dead.
    int rc = -1;
    for (int t = 0; t < 3; t++) {
        evl = 0;
        rc = uniCmd(UNI_EFUSE_CTRL, req, sizeof(req), true, ev, sizeof(ev), &evl);
        if (!rc) break;
        IODelay(20000);
    }
    if (rc) return rc;
    // event payload at 44: rsv[4] tag len ver addr valid size magic type rsv1[16] data[32]
    uint32_t at = 44 + 48 + (offset % EEPROM_BLOCK);
    if (evl <= at) return -20;
    *val = ev[at];
    return 0;
}

// The CLC tables (idx 0 power, 1 power ext) inside the RAM firmware's non-downloaded CLC region
int MtkWlan::clcStage(const char *region) {
    uint8_t hw = 0;
    int rc = readEeprom(MT_EE_HW_TYPE, &hw);
    setNum("MtkW9EepromHwType", rc ? 0xffff0000u | (uint16_t)rc : hw);
    if (rc) return -1;
    uint8_t encap = hw & 3;

    const uint8_t *fw = mtk_fw_ram, *trailer = fw + mtk_fw_ram_len - 36;
    uint32_t nRegion = trailer[2], offset = 0, clcLen = 0;
    const uint8_t *clcBase = nullptr;
    for (uint32_t i = 0; i < nRegion; i++) {
        const uint8_t *reg = trailer - (nRegion - i) * 40;
        uint32_t len = le32(reg + 20);
        if (offset + len > mtk_fw_ram_len) return -2;
        if ((reg[24] & FW_FEATURE_NON_DL) && reg[25] == FW_TYPE_CLC) { clcBase = fw + offset; clcLen = len; break; }
        offset += len;
    }
    if (!clcBase) return -3;

    const uint8_t *tables[2] = {};
    for (uint32_t o = 0; o + 16 <= clcLen;) {
        const uint8_t *c = clcBase + o;
        uint32_t len = le32(c);
        uint8_t idx = c[4];
        if (!len || o + len > clcLen) break;
        if (idx >= 3) break;                         // ARRAY_SIZE(phy->clc)
        if (idx < 2 && !tables[idx] && (c[7] & 3) == encap) tables[idx] = c;   // t0.type encap matches
        o += len;
    }

    int sent = 0, failed = 0;
    for (int idx = 0; idx < 2; idx++) {
        const uint8_t *c = tables[idx];
        if (!c) continue;
        const uint8_t *data = c + 16;
        uint8_t nSeg = c[8];
        const uint8_t *pos = data + 16 * nSeg, *last = data + le32(data + 4);
        const char *const countries[2] = {region, "00"};
        for (const char *cc : countries) {
            int matched = 0;
            for (const uint8_t *r = pos; r + 8 <= last; r += 8) {
                if (r[0] != (uint8_t)cc[0] || r[1] != (uint8_t)cc[1]) continue;
                uint8_t segIdx = r[4];
                if (!segIdx || segIdx > nSeg) continue;
                const uint8_t *seg = data + 16 * (segIdx - 1);
                uint32_t sOff = le32(seg + 4), sLen = le32(seg + 8);
                static uint8_t msg[84 + 1400];
                if (sLen > sizeof(msg) - 84 || 16 + sOff + sLen > le32(c)) { failed++; continue; }
                bzero(msg, 84);
                put16(msg + 4, 3);                    // tag
                put16(msg + 6, (uint16_t)(80 + sLen));   // sizeof(req) + seg len - 4 (upstream after v6.18)
                msg[8] = c[5];                        // ver
                put16(msg + 10, (uint16_t)sLen);      // size
                msg[12] = (uint8_t)idx;
                msg[13] = ENVIRON_INDOOR;
                msg[16] = r[0]; msg[17] = r[1];       // alpha2
                msg[18] = r[2]; msg[19] = r[3];       // type
                memcpy(msg + 84, data + sOff, sLen);
                if (uniCmd(UNI_SET_POWER_LIMIT, msg, 84 + sLen, false, nullptr, 0, nullptr)) failed++;
                else sent++;
                matched++;
            }
            if (matched) break;                       // "00" only when the country has no rule
        }
    }
    setNum("MtkW9ClcSent", (uint32_t)sent);
    setNum("MtkW9ClcFailed", (uint32_t)failed);
    return failed ? -4 : (sent ? 0 : -5);
}

// mt7925_mcu_rate_txpower_band: per-channel SKU limits, 3 channels per message
int MtkWlan::ratePowerBand(bool is5g, int8_t halfDbm, const char *region) {
    static const uint8_t ch2[] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14};
    static const uint8_t ch5[] = {36, 38, 40, 42, 44, 46, 48, 50, 52, 54, 56, 58, 60, 62, 64, 100, 102, 104, 106, 108, 110,
                                  112, 114, 116, 118, 120, 122, 124, 126, 128, 132, 134, 136, 138, 140, 142, 144, 149, 151,
                                  153, 155, 157, 159, 161, 165, 167};
    const uint8_t *list = is5g ? ch5 : ch2;
    int n = is5g ? (int)sizeof(ch5) : (int)sizeof(ch2);
    static uint8_t msg[52 + 3 * (1 + SKU_LEN)];
    int failed = 0;
    for (int i = 0; i < n; i += 3) {
        int num = n - i < 3 ? n - i : 3;
        bzero(msg, 52);
        put16(msg + 4, 1);                            // tag
        msg[12] = (uint8_t)num;                       // n_chan
        msg[13] = is5g ? 2 : 1;                       // band
        msg[14] = (i + num >= n) ? 1 : 0;             // last_msg
        msg[16] = (uint8_t)region[0]; msg[17] = (uint8_t)region[1];   // alpha2
        uint8_t *p = msg + 52;
        for (int j = 0; j < num; j++, p += 1 + SKU_LEN) {
            p[0] = list[i + j];
            uint8_t *sku = p + 1;
            memset(sku, 127, SKU_LEN);                // mt7925_mcu_build_sku: 127 where nothing is filled
            if (!is5g) memset(sku, (uint8_t)halfDbm, 4);              // cck
            memset(sku + 4, (uint8_t)halfDbm, 8);                     // ofdm (offset then advances by 8 * 5)
            memset(sku + 44, (uint8_t)halfDbm, 17);                   // ht: 2 x 8 + mcs32
            for (int k = 0; k < 4; k++) memset(sku + 61 + 12 * k, (uint8_t)halfDbm, 10);   // vht: 4 x 10 of 12
            memset(sku + 109, (uint8_t)halfDbm, 84);                  // he: 7 RU sizes x 12
            memset(sku + 193, (uint8_t)halfDbm, 256);                 // eht: 16 x 16
        }
        // whole message minus the 4-byte prefix (Linux 9ddb7487 'fix msg len mismatch between driver and
        // firmware', after v6.18, which sent sizeof(tlv))
        put16(msg + 6, (uint16_t)(p - msg - 4));
        if (uniCmd(UNI_SET_POWER_LIMIT, msg, (uint32_t)(p - msg), false, nullptr, 0, nullptr)) failed++;
    }
    return failed;
}

// Receive-only evidence for the target on the current programmed domain. The caller
// already matched the RX descriptor's RF/channel and the complete HE Operation.
void MtkWlan::noteSixPower(MtkSixOperation &op, const uint8_t *frame, unsigned len, bool beacon) {
    if (!beacon || len < 36) return;
    op.clientPower = mtkSixClientLimit(frame + 36, len - 36, op.width, &op.powerError, &op.tpe);
    op.powerDomain = scanCache.domain;
    // The macOS network-switch flow can spend more than 30 seconds between
    // scanning and issuing the join. Keep the same BSSID/channel/power receipt
    // valid across that flow without relaxing any regulatory or rate checks.
    op.powerUntil = ioNowMs() + MtkScanCache::sixPowerFreshMs;
    if (sixPowerLimit == -128 || memcmp(frame + 16, sixPowerPeer, 6)) return;
    if (op.primary == sixPowerCh && op.width == sixPowerWidth && op.center == sixPowerCenter &&
        sixTargetPower(op) >= sixPowerLimit &&
        MtkSixRateLimits::forTarget(op,country,mtkSixCountryLimit(country,op.primary,op.width)).covers(sixSku.limits)) {
        sixPowerUntil = op.powerUntil;
    } else {
        sixPowerLimit = -128;
        if (joinState && tgtRfBand == MTK_RF_6G) disconnectPending = true;
    }
}

int MtkWlan::sixTargetPower(const MtkSixOperation &op) const {
    const uint64_t mask = MtkSixScan::allowed(country);
    if (!isMt7927 || !dbdcOn || !sixScan.capable || !selectedCountry() || !appliedCountry() ||
        memcmp(countryWanted, country, 2) || !mask || sixScan.domain != mask ||
        op.powerDomain != scanCache.domain || ioNowMs() >= op.powerUntil ||
        !mtkSixLpiOperation(op) || op.secondary80 || op.center != mtkSixCenter(op.primary, op.width) ||
        !mtkSixChannelBlockAllowed(op.primary, op.width, mask)) return -128;
    const int countryCap = mtkSixCountryLimit(country, op.primary, op.width);
    return countryCap < op.clientPower ? countryCap : op.clientPower;
}

bool MtkWlan::sixRadioReady() const {
    return sixPowerLimit != -128 && sixPowerRadio1 && isMt7927 && dbdcOn && devBand == 1 &&
           selectedCountry() && appliedCountry() && !memcmp(country, countryWanted, 2) && sixPowerDomain == scanCache.domain && ioNowMs() < sixPowerUntil &&
           tgtCh == sixPowerCh && !memcmp(tgtBssid, sixPowerPeer, 6);
}

int MtkWlan::prepareSixPower(int idx) {
    sixPowerVerified = sixPowerEhtVerified = false;
    const MtkBss &b = bss[idx];
    const auto op = b.sixOperation;
    const int cap = sixTargetPower(op);
    const auto *profile = MtkSixSku::lookup(country);
    if (cap == -128 || !powerOn || !profile || op.width > 3) {
        sixSku.active = false;
        setProperty("MtkSixEhtPower", "no eligible RF3 LPI board profile or fresh power ceiling");
        return -16;
    }
    sixSku = {};
    sixSku.active = true;
    setNum("MtkSixPseReadCount",0);
    sixSku.profile = profile;
    sixSku.domain = op.powerDomain;
    sixSku.primary = op.primary; sixSku.width = op.width; sixSku.center = op.center;
    sixSku.limits=MtkSixRateLimits::forTarget(op,country,mtkSixCountryLimit(country,op.primary,op.width));
    memcpy(sixSku.peer,b.bssid,6);
    memcpy(sixPowerPeer,b.bssid,6);
    sixPowerDomain = op.powerDomain; sixPowerUntil = op.powerUntil;
    sixPowerCh = op.primary; sixPowerWidth = op.width; sixPowerCenter = op.center;
    sixPowerLimit = (int16_t)sixSku.limits.fallback;
    setNum("MtkSixPowerHalfDbm",(uint32_t)(int32_t)sixPowerLimit);
    setProperty("MtkSixEhtPower","awaiting target grant for baseline");
    setProperty("MtkSixSku2SS","pending");
    setProperty("MtkSixSku1SS","pending");
    removeProperty("MtkSixSkuReject");
    removeProperty("MtkSixSkuResult");
    removeProperty("MtkSixSkuWitness");
    removeProperty("MtkSixAuthRatePower");
    removeProperty("MtkSixInheritedPower");
    return 0;
}

bool MtkWlan::ownsSixSkuGrant() const {
    const auto &g = joinParkGrant;
    return sixSku.active && !sixSku.reject && sixRadioReady() && chBw <= sixSku.width &&
           !disconnectPending && !deauthPending && !switchPending && !fwDead && !reloadInProgress &&
           sixSku.profile && !memcmp(country,sixSku.profile->country,2) &&
           tgtRfBand == MTK_RF_6G && g.rfBand == MTK_RF_6G && sixSku.domain == scanCache.domain &&
           g.epoch == sixSku.grant && g.lastConfirmed.epoch == g.epoch &&
           g.lastConfirmed.width == mtkSixRocWidth(chBw) && g.lastConfirmed.sco == mtkSixRocSco(tgtCh, chBw) &&
           g.lastConfirmed.center == (chBw ? chCenter : tgtCh) &&
           g.active(ioNowMs(),joinRocTok,tgtCh,tgtBssid);
}

int MtkWlan::sixSkuOutcome(const char *why, int rc) {
    markSerStage(rc ? MtkSerFirst::PowerFailed : MtkSerFirst::PowerPassed);
    char detail[240];
    snprintf(detail,sizeof(detail),"attempt %llu grant %llu currentGrant %llu reason %s rc %d submitted %u table %u offset %u elapsedMs %llu seq %u status 0x%08x rocStatus %u",
             (unsigned long long)sixPowerAttempts,(unsigned long long)sixSku.grant,(unsigned long long)joinParkGrant.epoch,
             why,rc,sixSku.submitted,sixSku.table,sixSku.offset,
             (unsigned long long)(sixSku.started ? ioNowMs()-sixSku.started : 0),unsigned(sixSku.errorSeq),
             sixSku.status,unsigned(rocStatus));
    setProperty("MtkSixSkuResult",detail);
    setNum("MtkSixPowerReadRc",(uint32_t)rc);
    return rc;
}

// Allow the tick to drain explicit error events between bounded bursts. The next
// descriptor and its successor stay free for ordinary synchronous MCU requests.
int MtkWlan::submitSixSku() {
    if (!mmio || !txMcu.bufs.va || !txMcu.desc.va || txMcu.n < 4) return sixSkuOutcome("no TX ring",-11);
    struct { uint8_t header[48], payload[MtkSixSku::maxBytes]; } packet;
    for (unsigned i=0; i<8 && sixSku.table<2; ++i) {
        if (!ownsSixSkuGrant()) return sixSkuOutcome("grant/target changed submitting",-16);
        if (ioNowMs()-sixSku.started >= 1500) return sixSkuOutcome("submission deadline",-12);
        const unsigned dma = rawRead(txMcu.regs + 12);
        if (dma >= txMcu.n) return sixSkuOutcome("invalid TX ring index",-11);
        const unsigned free = (dma + txMcu.n - txMcu.head - 1) % txMcu.n;
        if (free <= 2) break;
        const unsigned bytes = sixSku.build(packet.payload);
        const uint8_t seq = uint8_t(16 + sixSku.submitted);
        MtkSixSku::header(packet.header,bytes,seq);
        markSerStage(MtkSerFirst::SkuTx);
        if (txSend(txMcu,&packet,48+bytes,false)) return sixSkuOutcome("TX submission",-11);
        ++sixSku.submitted;
        markSerStage(MtkSerFirst::SkuSubmitted);
        // mt76 14a7ba034f reads the PSE base after *each* no-response SKU
        // fragment, before the next large command can consume more PSE pages.
        const uint64_t now = ioNowMs();
        const uint64_t limit = sixSku.started + 1500 < joinParkGrant.deadline ?
                               sixSku.started + 1500 : joinParkGrant.deadline;
        if (now >= limit) return sixSkuOutcome("PSE read deadline",-12);
        const int timeout = limit-now < 50 ? int(limit-now) : 50;
        uint8_t reply[60]{};
        uint32_t size = 0;
        const int rc = uniCmd(0x0d,MtkSixSku::pseReadRequest,sizeof(MtkSixSku::pseReadRequest),
                              true,reply,sizeof(reply),&size,timeout,true);
        // uniCmd validated the sequence it allocated before copying this response.
        if (rc || !MtkSixSku::pseReadReply(reply,size,reply[37]))
            return sixSkuOutcome("PSE read failed",rc ? rc : -17);
        ++sixSku.pseReads;
        setNum("MtkSixPseReadCount",sixSku.pseReads);
        if (sixSku.reject) return sixSkuOutcome("firmware rejected SKU",sixSku.reject);
        if (!ownsSixSkuGrant()) return sixSkuOutcome("grant/target changed during PSE read",-16);
        if (ioNowMs() >= limit) return sixSkuOutcome("PSE read deadline",-12);
        sixSku.offset += packet.payload[12];
        if (sixSku.offset == MtkSixSku::channels) {
            char detail[96];
            snprintf(detail,sizeof(detail),"submitted 37 lastCh %u seq %u elapsedMs %llu",
                     unsigned(packet.payload[52]),unsigned(seq),(unsigned long long)(ioNowMs()-sixSku.started));
            setProperty(sixSku.table ? "MtkSixSku1SS" : "MtkSixSku2SS",detail);
            sixSku.offset = 0;
            ++sixSku.table;
        }
    }
    return 1; // Allow the ordinary RX drain to run before the final ordered query.
}

int MtkWlan::verifySixPower() {
    sixPowerVerified = sixPowerEhtVerified = false;
    if (sixSku.reject) return sixSkuOutcome("firmware rejected SKU",sixSku.reject);
    const unsigned wi = sixSku.witnessOffset();
    if (!sixSku.grant || sixSku.inheritedVerified) {
        if (!sixSku.grant) sixSku.grant = joinParkGrant.epoch;
        sixSku.inheritedVerified=false;
        if (!ownsSixSkuGrant()) return sixSkuOutcome("invalid baseline grant",-16);
        sixSku.started = ioNowMs();
        int beforePeak = -128;
        sixSku.setReportLimits(chBw);
        MtkSixEhtPowerReadback before{chBw,sixSku.reportLimits};
        markSerStage(MtkSerFirst::Baseline);
        const int rc = readHighBandPower(beforePeak,&before,true);
        if (rc) return sixSkuOutcome("baseline report",rc);
        if (!ownsSixSkuGrant()) return sixSkuOutcome("grant/target changed during baseline",-16);
        if (sixSku.limits.perRate) {
            char evidence[168];
            snprintf(evidence,sizeof(evidence),"inherited/readback grant %llu bw %u row %d value %d limit %d missingHE %d missingEHT %d",
                     (unsigned long long)sixSku.grant,unsigned(chBw),before.excessRow,before.excessValue,
                     before.excessRow>=0 ? int(sixSku.reportLimits[before.excessRow]) : -128,before.missingHe,before.missingRow);
            setProperty("MtkSixInheritedPower",evidence);
            if (before.excessRow<0 && before.missingHe<0) {
                char auth[128];
                snprintf(auth,sizeof(auth),"inherited grant %llu OFDM6 halfDbm %d ceiling %d",
                         (unsigned long long)sixSku.grant,before.ofdm[0],int(sixSku.reportLimits[4]));
                setProperty("MtkSixAuthRatePower",auth);
                sixSku.inheritedVerified=true;
                sixPowerVerified=true;
                sixPowerEhtVerified=before.peakRow>=0 && before.missingRow<0;
                setProperty("MtkSixEhtPower",evidence);
                return sixSkuOutcome(sixPowerEhtVerified ? "inherited/readback HE and EHT verified" :
                                    "inherited/readback HE verified",0);
            }
        }
        if (!sixSku.chooseWitness(before.ofdm[wi],before.ofdm[wi+1]))
            return sixSkuOutcome("baseline OFDM missing or no bounded witness",-17);
        char detail[120];
        snprintf(detail,sizeof(detail),"grant %llu before %d/%d expected %d/%d",
                 (unsigned long long)sixSku.grant,before.ofdm[wi],before.ofdm[wi+1],sixSku.witness[0],sixSku.witness[1]);
        setProperty("MtkSixSkuWitness",detail);
        setProperty("MtkSixEhtPower","submitting RF3 tables");
    }
    if (!ownsSixSkuGrant()) return sixSkuOutcome("grant/target changed before completion",-16);
    if (ioNowMs()-sixSku.started >= 1500) return sixSkuOutcome(sixSku.table < 2 ? "submission deadline" : "DMA fetch deadline",-12);
    if (sixSku.table < 2) return submitSixSku();
    // A completed DMA fetch marks the boundary at which the table-read request
    // may enter the same command queue. Only the all-rate response proves effect.
    if (rawRead(txMcu.regs + 12) != txMcu.head) return 1;
    int peak = -128;
    MtkSixEhtPowerReadback after{chBw,sixSku.reportLimits};
    markSerStage(MtkSerFirst::Readback);
    const int rc = readHighBandPower(peak,&after);
    const bool witness = after.ofdm[wi] == sixSku.witness[0] && after.ofdm[wi+1] == sixSku.witness[1];
    const bool wideEht = chBw == 2 || chBw == 3;
    const bool measuredEht = wideEht && after.peakRow >= 0 && after.missingRow < 0;
    const char *why = "HE and EHT verified";
    int result = 0;
    if (sixSku.reject) { why = "firmware rejected SKU"; result = sixSku.reject; }
    else if (rc) { why = "final power report"; result = rc; }
    else if (!ownsSixSkuGrant()) { why = "grant/target changed during final report"; result = -16; }
    else if (!witness) { why = "OFDM witness mismatch"; result = -18; }
    else if (after.missingHe>=0) { why="missing OFDM/HE"; result=-18; }
    else if (after.excessRow>=0) { why="per-rate power above limit"; result=-18; }
    else if (!measuredEht) { why = wideEht ? "HE verified; missing EHT rates" : "HE verified at narrow width"; }
    char detail[216];
    snprintf(detail,sizeof(detail),"written/readback rc %d grant %llu submitted %u before %d/%d expected %d/%d after %d/%d fallback %d he %d eht %d missing %d row %d value %d limit %d",
             result,(unsigned long long)sixSku.grant,sixSku.submitted,sixSku.baseline[0],sixSku.baseline[1],
             sixSku.witness[0],sixSku.witness[1],after.ofdm[wi],after.ofdm[wi+1],sixPowerLimit,peak,after.peak,after.missingHe>=0 ? after.missingHe : after.missingRow,
             after.excessRow,after.excessValue,after.excessRow>=0 ? int(sixSku.reportLimits[after.excessRow]) : -128);
    setProperty("MtkSixEhtPower",detail);
    if (result) return sixSkuOutcome(why,result);
    char auth[128];
    snprintf(auth,sizeof(auth),"written grant %llu OFDM6 halfDbm %d ceiling %d witnessRows %u/%u",
             (unsigned long long)sixSku.grant,after.ofdm[0],int(sixSku.reportLimits[4]),4+wi,5+wi);
    setProperty("MtkSixAuthRatePower",auth);
    sixPowerVerified = true;
    sixPowerEhtVerified = measuredEht;
    return sixSkuOutcome(why,0);
}

// The firmware report describes radio 1, shared by 5 and 6 GHz. This read
// can also be issued on an established 5 GHz link to identify the ABI used
// by the installed firmware. Its result alone never authorizes transmission.
int MtkWlan::readHighBandPower(int &peak, MtkSixEhtPowerReadback *eht, bool baselineOnly) {
    const uint8_t request[12] = {0,0,0,0, 7,0,8,0, 0,2,1,0};
    uint8_t ev[900] = {}; uint32_t n = 0;
    const int rc = uniCmd(0x2b, request, sizeof(request), false, ev, sizeof(ev), &n, 500, true);
    setNum("MtkHighBandPowerCmdRc", (uint32_t)rc);
    if (n) setProperty("MtkHighBandPowerEvent", ev, n);
    else removeProperty("MtkHighBandPowerEvent");
    if (rc) return rc;
    // mt7925_txpwr_event: four reserved bytes, TLV, category, band_idx,
    // ch_band, format, 417 signed rate pairs, and a three-byte footer.
    constexpr unsigned minimum = 44 + 12 + 417 * 2 + 3;
    if (n < minimum || ev[36] != 0x2a || ev[48] != 5 || ev[49] || ev[52] != 5 || ev[53] != 1) return -17;
    const unsigned tlv = ev[50] | (unsigned(ev[51]) << 8);
    // 5275 reports 841 value bytes, excluding its four-byte TLV header.
    // Accept this encoding only for a complete, matching UNI RX event. The
    // other supported encoding includes that header in the declared length.
    const unsigned rxBytes = ev[0] | (unsigned(ev[1]) << 8);
    const unsigned eventBytes = ev[32] | (unsigned(ev[33]) << 8);
    const bool payloadLength = n == minimum && tlv == minimum - 52 &&
                               rxBytes == n && eventBytes == n - 32 && ev[38] == 2;
    // RF3 admission uses the complete 5275 all-rate format. Both observed
    // value-only and header-inclusive TLV encodings cover the same 417 pairs.
    if (eht && (n != minimum || rxBytes != n || eventBytes != n - 32 || ev[38] != 2 ||
                ev[55] != 1 || (tlv != minimum - 48 && tlv != minimum - 52))) return -17;
    if (!payloadLength && (tlv < minimum - 48 || tlv > n - 48)) return -17;
    // gen4m displays zero as 2.4 GHz and all other values as the high band.
    // The report does not document a distinct 6 GHz value. Use the RF3 ROC
    // above to distinguish 5 and 6 GHz, and reject an explicitly low-band row.
    if (tgtRfBand == MTK_RF_6G) setNum("MtkSixPowerReportBand", ev[54]);
    if (!ev[54]) return -17;
    peak = -128;
    const uint8_t *rows = ev + 56;
    if (eht) eht->inspect(rows);
    if (baselineOnly) return 0; // inspect() already classified every applicable row.
    for (unsigned i = 4; i < 161; ++i) {
        if (i >= 12 && i < 77) continue; // HT and VHT are absent on a 6 GHz HE-only link.
        const int value = (int8_t)rows[i*2 + 1];
        if (value == -128) return -18;
        if (value > peak) peak = value;
    }
    return 0;
}

// Linux order (mt7925_regd_update): CLC, then the channel domain, then the per-rate limits
int MtkWlan::powerStage(bool afterDomain, const char *region) {
    if (!powerOn) { setProperty("MtkW9Power", "off (MtkPower false)"); return 0; }
    if (!afterDomain) { clcResult = clcStage(region); return clcResult; }
    // d290 (win-power-base-re A/B-1): the Windows driver never sends the Linux-style tag1 SKU on the
    // MT6639/MT7927 (its PwrSkuEnhance is gated off for these chips) -- it relies on the CAPI cmd=1
    // full per-channel table plus the firmware's own efuse calibration. Our port sends the tag1 SKU
    // anyway; on a firmware without the CLC table that can poison the per-rate power lookup used by
    // data frames (management frames use the basic rates and keep working). Gate it with MtkSku.
    int f2 = 0, f5 = 0;
    if (skuOn) { f2 = ratePowerBand(false, 40, region); f5 = ratePowerBand(true, 46, region); }
    int fc = capiPwrOn ? capiPwrStage(region) : 0;          // d248: Windows CAPI power tables (additive)
    if (pseOn) pseBarrier();                          // d293: Linux 14a7ba034f, the PSE underflow barrier
    winParityApply();                                 // d298: Windows-parity values, applied late + readback
    char s[96];
    snprintf(s, sizeof(s), "clc %d, sku 2g failed %d, sku 5g failed %d, capi %d", clcResult, f2, f5, fc);
    setProperty("MtkW9Power", s);
    return f2 || f5 ? -1 : 0;
}


// d248 (issue112/bandwidth): the Windows driver pushes the per-SKU country power table through this same
// 0x2c command as a CAPI envelope (capi_pwr_recipe.md): [CAPI hdr 8B {u32 0, u16 cmd=1, u16 len}]
// [body 0x2c {u32 0, u8 count, u8 band, u8 last, u8 2ss, u32 countryLE, 0x20 zero}] then 3 channel entries
// of 0x1c2 = [u8 ch][437 B per-group limits][12 x 0x80]. Band 1 = 2.4 GHz, 2 = 5 GHz. Country "CN" selects
// the CN-D table; anything else falls back to the shared default (US/TW/IN rows). Values are int8 x 0.5 dBm,
// 0x80 = efuse default.
int MtkWlan::capiPwrStage(const char *region) {
    if (region[0] == 0) return -1;
    const uint8_t *rows2g, *rows5g;
    if (!memcmp(region, "CN", 2)) { rows2g = mtk_pwr_CN_D_2g; rows5g = mtk_pwr_CN_D_5g; }
    else { rows2g = mtk_pwr_US_D_2g; rows5g = mtk_pwr_US_D_5g; }
    const uint32_t countryLE = (uint32_t)(uint8_t)region[0] | ((uint32_t)(uint8_t)region[1] << 8);
    static uint8_t msg[8 + 0x2c + 3 * 0x1c2];
    int failed = 0, frames = 0;
    auto band = [&](const uint8_t *ch, uint32_t n, const uint8_t *rows, uint8_t b) {
        for (uint32_t base = 0; base < n; base += 3) {
            uint32_t cnt = n - base < 3 ? n - base : 3;
            bzero(msg, sizeof(msg));
            // CAPI header: cmd = 1 (normal country power limit), len = payload + 4
            put16(msg + 4, 1);
            uint32_t payload = 0x2c + cnt * 0x1c2;
            put16(msg + 6, (uint16_t)(payload + 4));
            uint8_t *b2 = msg + 8;
            b2[4] = (uint8_t)cnt;
            b2[5] = b;
            b2[6] = (uint8_t)(base + 3 >= n ? 1 : 0);
            b2[7] = 0;                                  // 2SS2T
            put32(b2 + 8, countryLE);
            uint8_t *e = b2 + 0x2c;
            for (uint32_t i = 0; i < cnt; i++) {
                uint32_t c = base + i;
                *e++ = ch[c];
                memcpy(e, rows + (size_t)c * 0x1c2 + 1, 437);   // the stored row starts with its channel byte
                e += 437;
                memset(e, 0x80, 12);
                e += 12;
            }
            uint32_t len = (uint32_t)(e - msg);
            capiPwrLastCh = ch[base]; capiPwrLastLen = len;
            int fr = uniCmd(UNI_SET_POWER_LIMIT, msg, len, false, nullptr, 0, nullptr);
            if (fr) failed++;
            if (frames < 23) rcByFrame[frames] = (int8_t)fr;      // d249: per-frame rc for the failed-frame hunt
            frames++;
        }
    };
    band(mtk_pwr_ch2g, 14, rows2g, 1);
    band(mtk_pwr_ch5g, 52, rows5g, 2);
    setNum("MtkCapiPwrFrames", (uint32_t)frames);
    setNum("MtkCapiPwrFailed", (uint32_t)failed);
    { char rc[96]; int k = 0;
      for (int i = 0; i < frames && i < 23; i++) k += snprintf(rc + k, sizeof(rc) - k, "%d", rcByFrame[i]);
      setProperty("MtkCapiPwrRcs", rc);
      setProperty("MtkCapiPwrLastCh", capiPwrLastCh);
      setProperty("MtkCapiPwrLastLen", (uint64_t)capiPwrLastLen); }
    return failed ? -2 : 0;
}

// d293 (Linux commit 14a7ba034f "add PSE handling barrier for the large MCU cmd"): reading any CR in
// the PSE block after a large MCU command forces the firmware's PSE bookkeeping to settle. Without it
// the PSE buffer can underflow and the TX path stalls -- which is the shape of the #112 wedge (data
// frames never reach the air while the rings look consumed). MT_PSE_BASE = 0x820c8000.
void MtkWlan::pseBarrier() {
    uint32_t rq[2] = {0x820c8000u, 0};
    int rc = mcuQuery(0xc0, rq, sizeof(rq));
    pseRc = (uint32_t)rc;
    setNum("MtkPseBarrier", pseRc);
}
