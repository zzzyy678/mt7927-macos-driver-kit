// <wtl> project: mtkwlan | file: src/MtkJoin.cpp | author: watchthelight </wtl>
// SPDX-License-Identifier: ISC AND BSD-3-Clause-Clear
// W5: join a network (open-system authentication + association), open or WPA2-PSK.
// The command sequence and the BSS_INFO / STA_REC / ROC / EDCA layouts follow itlmt7925
// (github.com/thanhnndev/ga403wm-hackintosh, kexts/itlmt7925/itlmt7925_m3.cpp: m3Run1, m3Bss, m3Edca, m3Sta,
// m3Roc, m3Tx, m3Auth, m3Assoc, m3ParseAp, m3HwPrep, m3Key; Copyright (c) 2026 thanhnndev and contributors,
// BSD-3-Clause-Clear). Tag values were checked against Linux mt76 v6.18 (mt76_connac_mcu.h: UNI_BSS_INFO_*,
// STA_REC_*, MCU_UNI_CMD_EDCA_UPDATE; mt7925/mcu.h sta_rec_sec_uni, mt7925/mcu.c mt7925_mcu_sta_key_tlv and
// mt7925_mcu_bss_sec_tlv; Copyright (C) MediaTek Inc., ISC).
// W8 (HT/VHT) follows Linux only: mt7925/mcu.c sta_ht_tlv, sta_vht_tlv, sta_phy_tlv, sta_state_v2_tlv,
// sta_rate_ctrl_tlv, bss_rlm_tlv, and mt76_connac_get_phy_mode(_v2); the caps mirror mt7925/init.c.
// 0.9.0 (W1): the one-shot joinStage / authAssoc became a join machine driven from the tick (joinStart,
// joinService: ROC, auth, assoc, 4-way handshake, up) and a connection manager (cmService) that picks the
// wanted network (ops table v2 / user client) or an allow-listed open one from the BSS cache. The RX path
// never issues firmware commands; everything here runs on the tick or the bring-up thread.

#include "MtkWlan.hpp"
#include "MtkSaeHome.hpp"
#include "MtkSixAssoc.hpp"
#include "MtkCrypto.h"
#include "MtkJoinPolicy.hpp"
#include "MtkEhtFirmware.hpp"
#include "MtkRoc.hpp"

namespace {
constexpr uint8_t UNI_BSS_INFO_UPDATE = 0x02, UNI_STA_REC_UPDATE = 0x03, UNI_EDCA_UPDATE = 0x04, UNI_ROC = 0x27,
                   UNI_CMD_RA = 0x2f;   // d231: MCU_UNI_CMD_RA, the Windows driver's SetFixRate command
constexpr uint16_t BSS_IDX = 0, AP_WCID = 1, BMC_WCID = 19;   // BMC = MT792x_WTBL_RESERVED - bss idx
constexpr uint8_t RATE_IDX_OFDM6 = 18;                        // fixed-rate table: 14 + 4 (OFDM 6 Mb/s)
constexpr uint32_t WTBL_UPDATE = 0x820d4380, WTBL_ITCR = 0x820d43b0, WTBL_ITDR0 = 0x820d43b8, WTBL_ITDR1 = 0x820d43bc;
constexpr uint16_t STA_REC_KEY_V3 = 0x27;                     // struct sta_rec_sec_uni
constexpr uint8_t CIPHER_NONE = 0, CIPHER_TKIP = 2, CIPHER_CCMP = 4;   // CONNAC3_CIPHER_*
constexpr uint8_t SEC_MODE_OPEN = 0, SEC_MODE_WPA2_PSK = 7;            // mt7925.h MODE_*
constexpr uint32_t JOIN_PHASE_TICKS = 150, JOIN_ROC_TICKS = 1000, JOIN_HANDSHAKE_TICKS = 10000;
constexpr int JOIN_TRIES = 4;
constexpr uint32_t CM_PERIOD_TICKS = 100, CM_IDLE_RESCAN_TICKS = 15000, CM_WANT_RESCAN_TICKS = 5000,
                   CM_WANT_RESCAN_SLOW_TICKS = 15000, CM_WANT_FALLBACK_TICKS = 30000, CM_USER_SCAN_GRACE_TICKS = 10000,
                   CM_BOOT_GRACE_TICKS = 20000, CM_ONFALLBACK_RESCAN_TICKS = 30000, CM_BACKOFF_MAX_TICKS = 60000;
constexpr uint16_t REASON_LEAVING = 3;

// printable copy of an SSID for properties and log lines
void safeSsid(const char *in, uint8_t len, char out[33]) {
    int n = len > 32 ? 32 : len;
    for (int i = 0; i < n; i++) {
        char c = in[i];
        out[i] = (c >= 0x20 && c <= 0x7e && c != ';' && c != '/') ? c : '?';
    }
    out[n] = 0;
}

inline uint16_t le16(const uint8_t *p) { return (uint16_t)(p[1] << 8 | p[0]); }
inline void put16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
inline void put32(uint8_t *p, uint32_t v) { for (int i = 0; i < 4; i++) p[i] = (uint8_t)(v >> (8 * i)); }

// mt76 messages count TLVs at +2. The MT6639 vendor BSS header reserves bytes 1..3.
struct Msg {
    uint8_t b[512];
    uint16_t n;
    void init(uint16_t hdr) { bzero(b, sizeof(b)); n = hdr; }
    void finishBssHeader(bool mt7927, uint8_t channel, bool mt6639, bool linuxExact) {
        if (mt7927 && channel > 14 && mt6639 && !linuxExact)
            put16(b + 2, 0); // nicUniCmdSetBssInfo and nicUniCmdSetBssRlm write only the BSS index.
    }
    uint8_t *tlv(uint16_t tag, uint16_t len) {
        uint8_t *p = b + n;
        put16(p, tag);
        put16(p + 2, len);
        n += len;
        put16(b + 2, (uint16_t)(le16(b + 2) + 1));
        return p;
    }
};

// Same 16-byte BSS RLM in a full BSS update and in the standalone channel-context update.
// The vendor translates the VHT Operation width enum (20/40 share one
// value) plus SCO to the firmware channel width. chBw already encodes the
// physical width as 20=0, 40=1, 80=2, 160=3.
static uint8_t rlmBwCode6639(uint8_t chBw) {
    return chBw <= 3 ? chBw : 0;
}

// d229: the Windows driver's RLM message is not RLM alone: nicUniCmdSetBssRlmImpl emits
// UNI_BSS_INFO_RLM (2/16) followed by UNI_BSS_INFO_PROTECT_INFO (3/8) and UNI_BSS_INFO_IFS_TIME (23/20)
// in one update. We only ever sent the RLM TLV on the standalone channel-context path, so mirror the
// full message there (slot_valid=1, slot_time=9 as the full BSS update already uses).
static void appendRlmCompanions(Msg &m) {
    uint8_t *pr = m.tlv(3, 8);              // UNI_BSS_INFO_PROTECT_INFO
    pr[4] = pr[5] = pr[6] = pr[7] = 0;      // no ERP/HT protection asserted
    uint8_t *f = m.tlv(23, 20);             // UNI_BSS_INFO_IFS_TIME
    f[4] = 1;                               // slot_valid
    put16(f + 8, 9);                        // slot_time = 9 us (short slot)
}

static void appendRlm(Msg &m, uint8_t tgtCh, uint8_t chCenter, uint8_t chBw, bool htActive,
                      bool mt6639, bool linuxExact, uint8_t apHtOp, bool six = false) {
    uint8_t *rl = m.tlv(2, 16);             // UNI_BSS_INFO_RLM (mt7925_mcu_bss_rlm_tlv)
    uint8_t bw = htActive ? (mt6639 ? rlmBwCode6639(chBw) : chBw) : 0, center = bw ? chCenter : tgtCh;
    rl[4] = tgtCh;
    rl[5] = center;
    rl[7] = bw;
    rl[8] = rl[9] = htActive ? 2 : 1;      // tx / rx streams (antenna mask 0x3)
    rl[10] = bw ? 4 : 0;                    // ht_op_info: 40 MHz allowed
    rl[11] = linuxExact ? 0 : (tgtCh < center ? 1 : tgtCh > center ? 3 : 0);   // Preserve the existing fallback when the AP provides no usable secondary.
    // MT6639 carries the primary 40 MHz pair in both HT Operation and SCO. The
    // 80/160 MHz center alone cannot distinguish the lower and upper 20 MHz of that pair.
    const uint8_t htOperation = apHtOp & 7;
    if (mt6639 && !linuxExact && bw && (htOperation == 5 || htOperation == 7)) {
        rl[10] = htOperation;
        rl[11] = htOperation & 3;
    }
    rl[12] = six ? 3 : (tgtCh > 14 ? 2 : 1);
}

const char *resultName(uint32_t r) {
    static const char *names[] = {"ok", "pending", "network not found", "security mismatch", "no ROC grant",
                                  "auth timeout", "auth rejected", "assoc timeout", "assoc rejected",
                                  "handshake timeout", "wrong key", "key install failed", "AP left", "cancelled",
                                  "RSN element mismatch", "firmware configuration failed"};
    return r < sizeof(names) / sizeof(names[0]) ? names[r] : "?";
}
} // namespace

// 0.13.2d28: the AP was told PM=1 and not yet PM=0. Set by awdlRoc (here), cleared by opAwdlRocAbort (MtkNet.cpp), so
// it is one class-level flag rather than a file-local static: the two functions live in different translation units.
bool MtkWlan::awdlPmAsleep = false;

bool MtkWlan::fiveSaeAssocComeback() const {
    return isMt7927 && tgtRfBand == MTK_RF_5G && wantSae && saeBeacon.rsneLen &&
           !saeBeacon.profileError && saeAuth.phase == MTK_SAE_ACCEPTED &&
           saeEpoch == att.epoch() && saeAttempt == att.attemptsStarted();
}

// While waiting for an auth / assoc response: a management frame from the AP to us with fc byte 0 == wantFc
void MtkWlan::noteMgmt(const uint8_t *p, uint32_t len) {
    if (noteSaeMgmt(p, len)) return;
    if (!wantFc || mgmtLen || len < 32 + 30) return;
    if (tgtRfBand == MTK_RF_6G && (!tgtCh || mtkSixRxPrimary(p[13]) != tgtCh)) return;
    // dispatchRx passes only RX_FRAME. mt7925_queue_rx_skb sends NORMAL, SW FRAME and
    // NORMAL_MCU to the same mt7925_mac_fill_rx descriptor and group-offset parser.
    const uint32_t d1 = MtkTxObserve::u32(p + 4), d2 = MtkTxObserve::u32(p + 8);
    if ((d1 & (3u << 25)) || (d2 & ((3u << 23) | (1u << 7))) || (p[15] & 1)) return;
    const uint32_t off = rxFrameOffset(d1, d2);
    if (off + 30 > len) return;
    const uint8_t *f = p + off;
    if (f[0] != wantFc || (f[1] & 0xc7) || (f[22] & 0x0f) || memcmp(f + 4, mac, 6) ||
        memcmp(f + 10, tgtBssid, 6) || memcmp(f + 16, tgtBssid, 6)) return;
    // mt7925_mac_fill_rx interprets HDR_TRANS_ERROR only on translated frames.
    // Bit 7 was already checked above. Accept a raw association reply with this
    // indication only while this 6 GHz station still owns its confirmed SAE attempt.
    if (d2 & (1u << 25)) {
        const bool openAuthReply = wantFc == 0xb0 && le16(f + 24) == 0 && le16(f + 26) == 2;
        const bool saeAssocReply = wantFc == 0x10 &&
                                   ((wantSae && saeAuth.phase == MTK_SAE_ACCEPTED) || (wantOwe && oweStarted)) && !switchPending && !disconnectPending &&
                                   !deauthPending && saeEpoch == att.epoch() && saeAttempt == att.attemptsStarted() &&
                                   !(d2 & (1u << 27));
        if (!openAuthReply && !saeAssocReply) return;
    }
    uint32_t n = len - off;
    if (wantFc == 0x10 && le16(f + 26) == MtkAssocComeback::temporaryRejection) {
        const bool five = fiveSaeAssocComeback();
        if (five && p[13] != tgtCh) return;
        if (five || tgtRfBand == MTK_RF_6G) {
            const uint64_t now = ioNowMs();
            const bool valid = MtkAssocComeback::read(f + 30, n - 30, now, assocComeback.retryAt);
            assocComeback.grantEpoch = joinParkGrant.epoch;
            assocComeback.waiting = valid && (!five || assocComeback.retryAt - now <= MtkAssocComeback::maxFiveWaitMs);
        }
    }
    if (wantFc == 0x10 && le16(f + 26) == 0) {
        if (tgtRfBand==MTK_RF_6G && wantOwe) {
            MtkOwePeerIes response;
            oweReplyValid=oweStarted && (le16(f+24)&0x13)==0x11 && response.parse(f+30,n-30,true);
            oweReplyHasId=oweReplyValid && response.pmkid;
            if (oweReplyValid) memcpy(oweReplyDh,response.dh,sizeof(oweReplyDh));
            if (oweReplyHasId) memcpy(oweReplyId,response.pmkid,sizeof(oweReplyId));
        }
        mtkParseIes(f + 30, n - 30, assocPeer);
        replyEht = ehtRequested ? mtkEhtParsePeer(f + 30, n - 30, tgtRfBand == MTK_RF_6G) : MtkEhtPeer{};
    }
    if (n > sizeof(mgmt)) n = sizeof(mgmt);
    memcpy(mgmt, f, n);
    mgmtLen = n;
}

// Only a successful response to this station can replace the scan capabilities.
void MtkWlan::applyAssocPeer() {
    htActive = tgtRfBand != MTK_RF_6G && joinHtPass && assocPeer.ht;
    vhtActive = htActive && apVht && assocPeer.vht;
    apHtCap = assocPeer.htCap;
    apAmpdu = assocPeer.ampdu;
    memcpy(apRxMcs, assocPeer.rxMcs, sizeof(apRxMcs));
    if (assocPeer.htOpSeen) {
        apHtOp = assocPeer.htOp;
        apHtPrimary = assocPeer.htPrimary;
    }
    if (assocPeer.vhtOpSeen) {
        apVhtWidth = assocPeer.vhtWidth;
        apVhtSeg0 = assocPeer.vhtSeg0;
        apVhtSeg1 = assocPeer.vhtSeg1;
    }
    if (vhtActive) {
        apVhtRx = assocPeer.vhtRx;
        apVhtTx = assocPeer.vhtTx;
        apVhtCap = assocPeer.vhtCap;
    }
    apNss = (htActive && apRxMcs[1]) || (vhtActive && ((apVhtRx >> 2) & 3) != 3) ? 2 : 1;
    const MtkHeIes &reply = assocPeer.he;
    MtkSixOperation beaconOp;
    const bool sixBeaconValid = tgtRfBand == MTK_RF_6G && mtkSixOperation(apHe, beaconOp) &&
                                mtkSixLpiOperation(beaconOp) && !beaconOp.secondary80;
    // The AP can omit its Operation element here. Keep its beacon operation in that case.
    if (reply.opSeen) {
        apHe.opSeen = reply.opSeen;
        apHe.opLen = reply.opLen;
        memcpy(apHe.opBody, reply.opBody, sizeof(apHe.opBody));
    }
    if (!mtkAssocHeOpComplete(apHe)) {
        apHe.opSeen = false;
        apHe.opLen = 0;
        memset(apHe.opBody, 0, sizeof(apHe.opBody));
    }
    apHe.sixBandCapSeen = reply.sixBandCapSeen;
    apHe.sixBandCap = reply.sixBandCap;
    apHe.capSeen = reply.capSeen;
    apHe.capLen = reply.capLen;
    memcpy(apHe.capBody, reply.capBody, sizeof(apHe.capBody));
    apHeMcs80 = mtkHePeerMap(reply.capBody, reply.capLen, 18);
    const bool complete = mtkAssocHeCapComplete(reply);
    if (heActive && ((tgtRfBand == MTK_RF_6G ? !reply.sixBandCapSeen : !htActive) || !complete || !mtkHeMaxMcs(apHeMcs80, 1) ||
                     !mtkHeMaxMcs(mtkHePeerMap(reply.capBody, reply.capLen, 20), 1))) {
        heActive = false;
        heReason = MTK_HE_OFF_ASSOC_CAP;
        setNum("MtkHeReason", heReason);
    }
    he160Active = he160Active && heActive && !assoc20Only && mtkHe160Usable(reply);
    if (tgtRfBand == MTK_RF_6G) {
        MtkSixOperation op;
        if (!sixBeaconValid || !mtkSixOperation(apHe, op) || !mtkSixLpiOperation(op) || op.secondary80 ||
            op.primary != tgtCh || op.primary != beaconOp.primary || op.width > beaconOp.width) {
            heActive = false;
            heReason = MTK_HE_OFF_ASSOC_CAP;
            setNum("MtkHeReason", heReason);
        }
        chBw = heActive ? mtkSixWidth(op, reply, chBw, he160Active) : 0;
        chCenter = mtkSixCenter(tgtCh, chBw);
        he160Active = heActive && chBw == 3;
        const uint8_t off = he160Active ? 22 : 18;
        apNss = mtkHeMaxMcs(mtkHePeerMap(reply.capBody, reply.capLen, off), 2) &&
                mtkHeMaxMcs(mtkHePeerMap(reply.capBody, reply.capLen, off + 2), 2) ? 2 : 1;
        ehtActive = heActive && mtkSixEhtConfirm(ehtRequested, beaconOp, op, chBw, beaconEht, replyEht);
        setNum("MtkEhtActive", ehtActive);
        setNum("MtkHeActive", heActive);
        setNum("MtkHe160Active", he160Active);
        return;
    }
    // Re-evaluate only downward. In particular use the primary 80 MHz centre after a 160 rejection.
    MtkBwInput bw{};
    bw.tgtCh = tgtCh;
    bw.apHt = htActive;
    bw.apHtOp = apHtOp;
    bw.apVht = vhtActive;
    bw.vhtWidth = apVhtWidth;
    bw.vhtSeg0 = apVhtSeg0;
    bw.vhtSeg1 = apVhtSeg1;
    bw.vhtCap = apVhtCap;
    bw.heOn = heActive;
    bw.he160On = bw.he160Ok = he160Active;
    const uint8_t wideBit = tgtCh > 14 ? MTK_HE_CAP_PHY0_40_80_IN_5G : MTK_HE_CAP_PHY0_40_IN_2G;
    bw.maxBw = assoc20Only || (heActive && !(reply.capBody[7] & wideBit)) ? 0 : chBw;
    const MtkBwResult selected = mtkSelectBw(bw);
    const bool vht160 = !heActive && !assoc20Only && vhtActive && chBw == 3 &&
                        mtkBwVht160(apVhtWidth, apVhtSeg0, apVhtSeg1, apVhtCap,
                                    mtkBwCentre80(tgtCh), mtkBwCentre160(tgtCh));
    if (!vht160) {
        chBw = selected.chBw;
        chCenter = selected.chCenter;
    }
    he160Active = he160Active && chBw == 3;
    const bool he80 = tgtRfBand == MTK_RF_5G && heActive && vhtActive && chBw == 2 &&
                      apHtPrimary == tgtCh && apVhtWidth == 1 && apVhtSeg0 == chCenter && !apVhtSeg1;
    ehtActive = mtkEhtConfirm80(ehtRequested, he80, chCenter, beaconEht, replyEht);
    setNum("MtkEhtActive", ehtActive);
    setNum("MtkHeActive", heActive ? 1 : 0);
    setNum("MtkHe160Active", he160Active ? 1 : 0);
}

void MtkWlan::parseAp() {
    MtkIeFields f;
    mtkParseIes(tgtIe, tgtIeLen, f);
    apSupp = f.supp;
    apBasic = f.basic;
    apHt = f.ht;
    apHtCap = f.htCap;
    apAmpdu = f.ampdu;
    memcpy(apRxMcs, f.rxMcs, sizeof(apRxMcs));
    apHtOp = f.htOp;
    apHtPrimary = f.htPrimary;
    apVht = f.vht;
    apVhtCap = f.vhtCap;
    apVhtRx = f.vhtRx;
    apVhtWidth = f.vhtWidth;                        // d99: keep the raw VHT Operation bytes for publication
    apVhtSeg0 = f.vhtSeg0;
    apVhtSeg1 = f.vhtSeg1;
    apVhtTx = f.vhtTx;
    apHe = f.he;
    apHeMcs80 = f.heMcs80;
    if (tgtCh <= 14) apVht = false;
    apNss = (apRxMcs[1] || (apVht && ((apVhtRx >> 2) & 3) != 3)) ? 2 : 1;
    {
        MtkBwInput bi;
        bi.tgtCh = tgtCh;
        bi.apHt = apHt;
        bi.apHtOp = apHtOp;
        bi.apVht = apVht;
        bi.vhtWidth = f.vhtWidth;
        bi.vhtSeg0 = f.vhtSeg0;
        bi.vhtSeg1 = f.vhtSeg1;
        bi.vhtCap = apVhtCap;
        bi.heOn = heOn;
        bi.he160On = he160On;
        // 160 MHz also needs the AP's HE side to describe it; the width decision falls back to 80 when false.
        bi.he160Ok = mtkHe160Usable(apHe);
        bi.maxBw = assoc20Only ? 0 : maxBw;
        MtkBwResult br = mtkSelectBw(bi);
        chBw = br.chBw;
        chCenter = br.chCenter;
    }
}

bool MtkWlan::ipHomeEligible() const {
    return tgtRfBand != MTK_RF_6G && !wantSae && ipHomeEnabled && isMt7927 && rlm6639 && !rlmLinux && tgtRsn &&
           tgtCh > 14 && heActive && chBw == 2 && !assoc20Only && !preRlmWide && !parkJoinWide &&
           !rocParkWide && !parklessOn && !chanSwitchOn && !parkRelDelayMs && !homeRenewWide &&
           mtkJoinRocSco(tgtCh, chCenter, chBw, apHtPrimary, apHtOp);
}

uint8_t MtkWlan::operatingBw() const {
    return !ipHomeWide && ipHomeEligible() ? 0 : chBw;
}

int MtkWlan::bssInfo(bool enable) {
    Msg m;
    m.init(4);
    m.b[0] = BSS_IDX;
    uint8_t *b = m.tlv(0, 32);                  // d173: BSS_BASIC Linux total length 32                  // UNI_BSS_INFO_BASIC (d148: exact struct size)
    b[4] = 1;                                   // active
    b[7] = bandAuto();                          // band_idx: 0xff "auto" unless MT7927 DBDC moved the vif to band 1
    put32(b + 8, 0x10001);                      // CONNECTION_INFRA_STA
    b[12] = enable ? 0 : 1;                     // conn_state
    memcpy(b + 14, tgtBssid, 6);
    put16(b + 20, BMC_WCID);
    const uint16_t interval = tgtBcnInt ? tgtBcnInt : 100;
    put16(b + 22, interval);
    const bool vendorDtim = enable && isMt7927 && tgtCh > 14 && rlm6639 && !rlmLinux;
    const uint8_t dtim = vendorDtim && tgtDtimPeriod ? tgtDtimPeriod : 1;
    b[24] = dtim;
    const uint64_t owner = beaconPm.epoch;
    // phymode (mt76_connac_mcu.h:1524, filled by mt76_connac_get_phy_mode at mt7925/mcu.c:2794-2795):
    // A | AN | AC on 5 GHz, B | G | GN on 2.4 GHz, plus AX5 (bit 7) / AX2 (bit 6) when this association is HE.
    bool heNow = mtkHeBssOn(enable, heActive);
    const bool six = tgtRfBand == MTK_RF_6G;
    b[25] = six ? 0xb1 : mtkBssPhyMode(tgtCh, enable, htActive, vhtActive, heActive);
    if (six) b[30] = 1; // mt76_connac_get_phy_mode + phymode_ext.AX_6G
    if (enable && ehtActive) b[30] |= six ? MTK_EHT6_BSS_PHY_EXT : MTK_EHT80_BSS_PHY_EXT;
    put16(b + 26, AP_WCID);
    put16(b + 28, (six || tgtCh > 14) ? 3 : 1);          // nonht_basic_phy: OFDM / ERP
    uint8_t *s = m.tlv(16, 8);                  // UNI_BSS_INFO_SEC (mt7925_mcu_bss_sec_tlv): mode, status, cipher
    if (secCipher == CIPHER_CCMP) { s[4] = SEC_MODE_WPA2_PSK; s[5] = 6; s[6] = CIPHER_CCMP; }
    else { s[4] = SEC_MODE_OPEN; s[5] = 1; s[6] = CIPHER_NONE; }
    uint8_t *r = m.tlv(11, 16);                 // UNI_BSS_INFO_RATE
    put16(r + 6, (1 << 6) | (1 << 8) | (1 << 10));   // OFDM basic rates 6/12/24
    r[13] = RATE_IDX_OFDM6;                     // bc_fixed_rate
    r[14] = RATE_IDX_OFDM6;                     // mc_fixed_rate
    uint8_t *q = m.tlv(15, 8);                  // UNI_BSS_INFO_QBSS
    q[4] = 1;
    uint8_t *ml = m.tlv(26, 20);                // UNI_BSS_INFO_MLD
    ml[4] = 0xff;
    ml[5] = BSS_IDX + 32;
    memcpy(ml + 6, mac, 6);
    ml[12] = 0xff;
    ml[13] = 0xff;
    uint8_t *f = m.tlv(23, 20);                 // UNI_BSS_INFO_IFS_TIME
    f[4] = 1;
    put16(f + 8, 9);
    if (enable) {
        appendRlm(m, tgtCh, chCenter, operatingBw(), htActive || (six && heActive), rlm6639, six || rlmLinux,
                  htActive && !assoc20Only ? apHtOp : 0, six);
        { uint8_t *pr = m.tlv(3, 8); pr[4] = pr[5] = pr[6] = pr[7] = 0; }   // UNI_BSS_INFO_PROTECT_INFO, as Windows
        {                                           // d244 (issue112): Windows's SET_WMM_PS_TEST_PARMS = BSS_INFO_UPDATE with
            uint8_t *u = m.tlv(0x13, 8);             // UAPSD (tag 0x13) + WMM_PS_TEST (tag 0x14), all-zero for UAPSD-off:
            u[4] = 0;                                // no delivery ACs, no trigger ACs, no PS-at-once, UC trigger kept.
            u[5] = 0;
            uint8_t *w = m.tlv(0x14, 8);
            w[4] = 0;                                // ucIsEnterPsAtOnce = 0
            w[5] = 0;                                // ucIsDisableUcTrigger = 0
        }
        m.tlv(0x1b, 4);                              // STA_PM_DISABLE
        { uint8_t *ps = m.tlv(0x15, 8); ps[4] = 0; } // Continuous active mode.
        { uint8_t *pm = m.tlv(0x16, 8);              // .5275 PM-connected notification.
            put16(pm + 4, interval);
            pm[6] = dtim;
        }
        if (heNow) {
            if (ehtActive) {
                uint8_t record[MTK_EHT80_BSS_LEN];
                if (six)
                    mtkSixEhtWriteBss(record, replyEht.opBody[1] & 1, chBw, mtkSixCenter(tgtCh, 2), chCenter);
                else if (!mtkEhtWriteBss80(record, replyEht.opBody, replyEht.opLen, chCenter))
                    return -1;
                memcpy(m.tlv(MTK_EHT80_BSS_TAG, sizeof(record)), record, sizeof(record));
            }
            // UNI_BSS_INFO_HE_BASIC (mt76_connac_mcu.h:1707-1715, filled at mt7925/mcu.c:2988-3015).
            // Linux falls back to the same two defaults when the AP does not carry its own, and the MCS maps
            // describe our own TX ability: two streams at MCS 0-11, 80 MHz and 160 MHz, no 80+80.
            uint8_t *h = m.tlv(5, MTK_HE_BSS_TLV_LEN);
            // d146: the 160 MHz map describes *our* TX ability (agent-5 byte audit: Linux always writes the
            // device capability 0xfffa, mt7925_init_he_caps). Writing MTK_HE_MCS_NONE (0xffff = "no HE MCS
            // supported") when the link is 80 MHz closed the firmware's BSS-level HE rate door entirely -- its
            // rate manager never left the legacy ladder and A-MPDU had no HE/HT queue to pack. Always advertise
            // the true capability.
            mtkHeBuildBssHe(h, MTK_HE_MCS_2SS_0_11, MTK_HE_MCS_2SS_0_11);
            // UNI_BSS_INFO_BSS_COLOR. The AP's colour lives in the HE Operation element's BSS Color Information
            // byte, which is opBody[4]: opBody[0] is the Element ID Extension (36), opBody[1..3] are the three
            // HE Operation Parameters bytes, and the colour byte comes after them. (0.13.2d59: this used to read
            // opBody[3], i.e. the last parameters byte, so the colour programmed into firmware was never the AP's.)
            if (apHe.opSeen && apHe.opLen >= 5) {
                uint8_t *c = m.tlv(4, MTK_HE_BSS_COLOR_TLV_LEN);
                uint8_t color = 0;
                bool colorOn = mtkHeBssColor(apHe.opBody[4], &color);
                mtkHeBuildBssColor(c, colorOn, color);
                apBssColor = color;
                apBssColorSent = true;
            }
        }
    }
    m.finishBssHeader(isMt7927, tgtCh, rlm6639, rlmLinux || six);
    int rc = uniCmd(UNI_BSS_INFO_UPDATE, m.b, m.n, false, nullptr, 0, nullptr);
    // CID 0x02 only accepts a matching RESULT (MtkUniReplyTrace). RX during the
    // wait may already have recorded a newer beacon. Confirm only what we sent.
    if (vendorDtim && owner == beaconPm.epoch) beaconPm.result(MtkBeaconPm::timing(interval, dtim), rc);
    if (!enable && !joinState && tgtRfBand == MTK_RF_6G) markSerStage(MtkSerFirst::Edca);
    edca();
    return rc;
}

bool MtkWlan::beaconPmReady() const {
    return workLoop && workLoop->inGate() && !cmdTrace.active && !dispatchTrace.depth &&
           isMt7927 && tgtCh > 14 && rlm6639 && !rlmLinux && joinState == 5 && ifEnabled && linkUp && portOpen &&
           (!tgtRsn || (ptkInstalled && supp.state == MTK_SUPP_DONE)) &&
           !pendingTkSet && !pendingGtkSet && eapolSlot < 0 && eapolQHead == eapolQTail &&
           !deauthPending && !disconnectPending && !switchPending && !fwDead && !reloadInProgress &&
           !scanRunning && !awdlRocHeld && !awdlPmAsleep && ticks >= awdlRadioUntil;
}

void MtkWlan::serviceBeaconPm() {
    const uint32_t wanted = beaconPm.wanted;
    if (!wanted || wanted == beaconPm.written || beaconPm.attempts >= 2 || !beaconPmReady()) return;
    const uint64_t now = ioNowMs();
    if (now < beaconPm.nextTryMs) return;
    const uint64_t owner = beaconPm.epoch, key = rxAmsduGeneration;
    const uint32_t installs = secInstalls;
    // Lenovo 5.7.0.5275, 0x1401443b0: four-byte BSS header, tag 0x16,
    // length 8, little-endian interval, DTIM period, reserved zero.
    uint8_t body[12] = {BSS_IDX,0,0,0, 0x16,0,8,0};
    put16(body + 8, (uint16_t)(wanted >> 8));
    body[10] = (uint8_t)wanted;
    ++beaconPm.attempts;
    beaconPm.nextTryMs = now + 1000;
    const int rc = uniCmd(UNI_BSS_INFO_UPDATE, body, sizeof(body), false, nullptr, 0, nullptr, 120, true);
    if (owner != beaconPm.epoch) return;
    const bool current = key == rxAmsduGeneration && installs == secInstalls && beaconPmReady();
    beaconPm.result(wanted, current ? rc : -16);
}

// mt7925_mcu_set_chctx sends a BSS header and *only* the RLM TLV.
// An accepted update describes the operating channel, not an observed PPDU width.
int MtkWlan::setChannelContext(bool preJoin, bool sixPreAuth) {
    Msg m;
    m.init(4);
    m.b[0] = BSS_IDX;
    if (sixPreAuth && isMt7927 && tgtRfBand == MTK_RF_6G) {
        const uint8_t width = heActive && !assoc20Only ? operatingBw() : 0;
        if (width > 3) return -1;
        const uint8_t center = width ? chCenter : tgtCh;
        appendRlm(m, tgtCh, center, width, heActive, true, true, 0, true);
        uint8_t *rlm = m.b + 4;
        // .5275 FillBssRlmParam takes HT Operation from the peer, not from bandwidth.
        // An RF3 BSS has no HT Operation IE. Only the shared 20/40 input needs the
        // secondary offset for width conversion; wider HE operations carry both centers.
        rlm[10] = 0;
        rlm[11] = width == 1 ? mtkSixRocSco(tgtCh, width) : 0;
        appendRlmCompanions(m);
        put16(m.b + 2, 0); // UNI_CMD_BSSINFO reserves all three bytes after ucBssInfoIdx.
        const int rc = uniCmd(UNI_BSS_INFO_UPDATE, m.b, m.n, false, nullptr, 0, nullptr);
        char row[168];
        snprintf(row, sizeof(row), "epoch %u attempt %u ch %u center %u bw %u sco %u htOp %u rf %u nss %u/%u len %u tags 2/3/23 rc %d",
                 att.epoch(), att.attemptsStarted(), tgtCh, rlm[5], rlm[7], rlm[11], rlm[10],
                 rlm[12], rlm[8], rlm[9], m.n, rc);
        setProperty("MtkSixPreAuthRlm", row);
        return rc;
    }
    // d334: before the association the assoc response has not told us htActive yet; the AP's beacon already
    // proves it is HT/VHT/HE capable (parseAp() ran) and chBw/chCenter are the negotiated width, so use apHt.
    bool preWide = preJoin && apHt && chBw > 0;
    uint8_t htOperation = htActive && !assoc20Only ? apHtOp : 0;
    if (!htActive && preWide && parkJoinWide && rlm6639 && !rlmLinux) {
        // The first RLM and JOIN describe the same AP and local primary 40 MHz pair.
        preWide = !assoc20Only && mtkJoinRocSco(tgtCh, chCenter, chBw, apHtPrimary, apHtOp);
        if (preWide) htOperation = apHtOp;
    }
    const bool six = tgtRfBand == MTK_RF_6G;
    appendRlm(m, tgtCh, chCenter, operatingBw(), htActive || preWide || (six && heActive),
              rlm6639, six || rlmLinux, htOperation, six);
    if (!six && !rlmLinux) appendRlmCompanions(m);
    m.finishBssHeader(isMt7927, tgtCh, rlm6639, rlmLinux || six);
    return uniCmd(UNI_BSS_INFO_UPDATE, m.b, m.n, false, nullptr, 0, nullptr);
}

// d316: set the RF operating channel/width. mt76 does this with MCU_EXT_CMD(CHANNEL_SWITCH) = cid 0xed,
// ext_cid 0x08, payload mt7921_mcu_set_chan_info(): control_ch, center_ch, bw (CMD_CBW: 0/1/2/3),
// tx_streams_num, rx_streams, switch_reason, band_idx, center_ch2, cac_case(u16), channel_band,
// rsv, outband_freq(u32), txpower_drop, ap_bw, ap_center_ch, rsv[57] -- 76 bytes total, no TLV.
int MtkWlan::chanSwitch() {
    uint8_t r[76] = {};
    const uint8_t center = chCenter ? chCenter : tgtCh;
    r[0] = tgtCh;                                  // control_ch
    r[1] = center;                                 // center_ch
    r[2] = htActive || (tgtRfBand == MTK_RF_6G && heActive) ? chBw : 0;                    // bw (CMD_CBW_20/40/80/160MHZ = 0/1/2/3)
    r[3] = 2;                                      // tx_streams_num (2 chains)
    r[4] = 2;                                      // rx_streams (count for CHANNEL_SWITCH)
    r[5] = 0;                                      // switch_reason = CH_SWITCH_NORMAL
    r[6] = tgtRfBand == MTK_RF_6G || tgtCh > 14 ? 1 : 0;                     // band_idx (5 GHz is band 1 on this device)
    r[7] = 0;                                      // center_ch2 (80+80 only)
    r[10] = tgtRfBand == MTK_RF_6G ? 2 : (tgtCh > 14 ? 1 : 0);                    // channel_band (NL80211: 0=2.4, 1=5, 2=6 GHz)
    r[17] = r[2];                   // ap_bw
    r[18] = center;                                // ap_center_ch
    return mcuExtCmd(0xed, 0x08, r, sizeof(r));
}

// d231: the Windows driver's nicUniCmdSetFixRate is MCU_UNI_CMD_RA (0x2f) with TLV tag 15, payload
// [u16 0][16-byte rate descriptor]. The descriptor starts with the sta_phy layout used by the reference
// driver (type, flag, stbc, sgi, bw, ldpc, mcs, nss, he_ltf) and is padded to 16 bytes. The bandwidth code
// here is the band-width enum used by sta_phy (20=0, 40=1, 80=2, 160=3), not the RLM code.
int MtkWlan::setFixRate(uint8_t type, uint8_t bw, uint8_t mcs, uint8_t nss) {
    // d232: exact UNI_RA_FIXED_RATE layout, taken from the reference mt7996 driver
    // (mt7996_mcu_set_fixed_rate_ctrl -> ra_fixed_rate -> ra_rate):
    //   TLV tag 0x0f / len 22, [version u16][wlan_idx u16][mode u8][stbc u8][gi u16]
    //   [bw u8][ldpc u8][mcs u8][nss u8][ltf u16][spe u8][preamble u8][rsv u16]
    // The wlan index must be a real peer index, which is why the d231 attempt (index 0) was rejected.
    Msg m;
    m.init(4);
    uint8_t *t = m.tlv(15, 22);
    put16(t + 4, 0);                                     // version, as the Windows builder writes
    uint8_t *r = t + 6;
    put16(r + 0, AP_WCID);                               // wlan_idx
    r[2] = type;                                         // mode (MT_PHY_TYPE_HE_SU = 8)
    r[3] = 0;                                            // stbc
    put16(r + 4, 0);                                     // gi: 0 = 0.8 us
    r[6] = bw;                                           // bandwidth: 0=20, 1=40, 2=80, 3=160
    r[7] = 0;                                            // ldpc
    r[8] = mcs;
    r[9] = nss;
    put16(r + 10, 0);                                    // he_ltf
    r[12] = 0;                                           // spe
    r[13] = 0;                                           // preamble
    r[14] = r[15] = 0;                                   // rsv
    int rc = uniCmd(UNI_CMD_RA, m.b, m.n, false, nullptr, 0, nullptr);
    setNum("MtkFixRateRc", (uint32_t)rc);
    setNum("MtkFixRateWord", (uint32_t)bw << 24 | (uint32_t)mcs << 16 | (uint32_t)nss << 8 | type);
    return rc;
}

// EDCA_UPDATE (mt7925_mcu_set_tx): station defaults, overridden by the AP's WMM parameter element
int MtkWlan::edca() {
    uint8_t aifs[4] = {2, 2, 3, 7}, ecwMin[4] = {2, 3, 4, 4}, ecwMax[4] = {3, 4, 10, 10};
    uint16_t txop[4] = {47, 94, 0, 0};
    static const uint8_t aciToAc[4] = {2, 3, 1, 0};
    for (const uint8_t *e = tgtIe, *end = tgtIe + tgtIeLen; e + 2 <= end && e + 2 + e[1] <= end; e += 2 + e[1]) {
        if (e[0] != 0xdd || e[1] < 24 || e[2] != 0x00 || e[3] != 0x50 || e[4] != 0xf2 || e[5] != 2 || e[6] != 1) continue;
        const uint8_t *r = e + 10;
        for (int i = 0; i < 4; i++, r += 4) {
            uint8_t ac = aciToAc[(r[0] >> 5) & 3];
            aifs[ac] = (r[0] & 0xf) < 2 ? 2 : (r[0] & 0xf);
            ecwMin[ac] = (r[1] & 0xf) ? (r[1] & 0xf) : 5;
            ecwMax[ac] = (r[1] >> 4) ? (r[1] >> 4) : 10;
            txop[ac] = le16(r + 2);
        }
        break;
    }
    uint8_t req[4 + 4 * 12] = {};
    req[0] = BSS_IDX;
    for (int ac = 0; ac < 4; ac++) {
        uint8_t *t = req + 4 + ac * 12;
        put16(t, 0);
        put16(t + 2, 12);
        t[4] = (uint8_t)ac;
        t[5] = 0xf;
        t[6] = ecwMin[ac];
        t[7] = ecwMax[ac];
        put16(t + 8, txop[ac]);
        t[10] = aifs[ac];
    }
    return uniCmd(UNI_EDCA_UPDATE, req, sizeof(req), false, nullptr, 0, nullptr);
}

// STA_REC_UPDATE for the AP; state 0 none, 2 associated. conn_state is PORT_SECURE from the first record on,
// as Linux (mt76_connac_mcu_sta_cmd, enable) and itlmt7925 send it: the data port is gated on the host.
int MtkWlan::staRec(uint8_t state, bool newly, uint16_t aidArg) {
    Msg m;
    m.init(8);
    m.b[0] = BSS_IDX;
    m.b[1] = AP_WCID & 0xff;
    m.b[4] = 1;                                 // is_tlv_append
    m.b[6] = AP_WCID >> 8;
    uint8_t *b = m.tlv(0, 20);                  // STA_REC_BASIC (d173: Linux total length 20; d148 lost extra_info)
    put32(b + 4, 0x10002);                      // CONNECTION_INFRA_AP
    b[8] = 2;                                   // CONN_STATE_PORT_SECURE
    b[9] = 1;                                   // qos
    put16(b + 10, aidArg);
    memcpy(b + 12, tgtBssid, 6);
    put16(b + 18, newly ? 3 : 1);               // EXTRA_INFO_VER | NEW
    const bool six = tgtRfBand == MTK_RF_6G;
    bool ht = state && htActive && !six, vht = state && vhtActive && !six;
    uint8_t *p = m.tlv(0x15, 12);               // STA_REC_PHY (d173: Linux total length 12; d148 lost rcpi/af)
    put16(p + 4, apBasic);
    bool he = six ? (state && heActive) : mtkHeStaOn(state, htActive, heActive);
    const bool sixPeer = six && he && state == 2 && apHe.sixBandCapSeen;
    p[6] = six ? (uint8_t)(0x08 | (he ? 0x40 : 0)) : mtkHeStaPhyType(tgtCh, ht, vht, he);     // band-dependent base | HT | VHT | HE
    if (state == 2 && ehtActive) p[6] |= MTK_EHT80_STA_PHY;
    // d124: firmware rate-control seed. RCPI = 2*dBm + 220; the proven-working reference driver
    // (Dino-VN/MtkWireless) programs a fixed 0xdc (220) "stolen from the Linux dump". We left this byte 0,
    // which the firmware reads as the worst possible signal and answers by never leaving the legacy
    // OFDM rates -- the 48 Mb/s / 20 MHz ceiling every uplink measurement showed. A fixed sane seed
    // matches the reference; firmware then adapts from its own TX status.
    // d177 (S1): the firmware picks the RATE-LADDER FAMILY once, at association, from this byte -- 0 reads as
    // the worst possible signal and pins the legacy OFDM ladder forever (agent-20's verdict; the proven
    // reference driver programs 0xdc). Keep the seed.
    p[9] = 0xdc;
    setNum("MtkW5StaRcpi", 0xdc);
    if (six && he && apHe.sixBandCapSeen) {
        const uint8_t exponent = (apHe.sixBandCap >> 3) & 7;
        p[7] = (exponent & 3) | ((apHe.sixBandCap & 7) << 2);
        p[10] = exponent;
    } else if (ht) {
        uint8_t af = apAmpdu & 3, mm = (apAmpdu >> 2) & 7;
        if (vht && ((apVhtCap >> 23) & 7) > af) af = (apVhtCap >> 23) & 7;
        p[7] = (uint8_t)(af | (mm << 2));       // ampdu: factor | density
        p[10] = af;                             // max_ampdu_len
    }
    // Linux mt7925_mcu_sta_cmd order: BASIC, PHY, HT, VHT, ..., RA, STATE, MLD, HDR_TRANS
    if (ht) {
        uint8_t *h = m.tlv(9, 8);                // STA_REC_HT (d173: Linux total length 8)
        put16(h + 4, (uint16_t)(apHtCap & (0x0001 | (chBw ? 0x0002 : 0) | 0x000c | 0x0020 | (chBw ? 0x0040 : 0) |
                                           0x0080 | 0x0300)));
    }
    if (vht) {
        uint8_t *v = m.tlv(10, 16);             // STA_REC_VHT (d173: Linux total length 16)
        put32(v + 4, apVhtCap & (0x3 | 0x10 | 0x20 | 0x80 | 0x700 | (7u << 23)));
        // VHT: 0b11 means unsupported; preserve the first two stream descriptors.
        put16(v + 8, (uint16_t)(apVhtRx | 0xfff0u));
        put16(v + 10, (uint16_t)(apVhtTx | 0xfff0u));
    }
    if (he) {
        // mac80211 negotiates optional widths and RX maps before mt76 sends STA_REC_HE_V2.
        uint8_t *v2 = m.tlv(0x19, MTK_HE_STA_TLV_LEN);
        const bool local160 = six ? he160Active : !ehtActive && mtkHeAdvertise160(he160Active, heAdv160, tgtCh > 14, assoc20Only);
        mtkHeBuildStaHeV2(v2, apHe.capBody, apHe.capLen, he160Active, local160);
        if (sixPeer && apHe.sixBandCap) {
            uint8_t *bandCap = m.tlv(0x17, 8);  // STA_REC_HE_6G, Extension 59 from the peer.
            put16(bandCap + 4, apHe.sixBandCap);
        }
    }
    if (state == 2 && ehtActive) {
        const auto cappedMap = [](const uint8_t *src, uint8_t *map) {
            for (unsigned i = 0; i < 3; ++i) {
                const uint8_t rx = src[i] & 15, tx = src[i] >> 4;
                map[i] = (rx > 2 ? 2 : rx) | ((tx > 2 ? 2 : tx) << 4);
            }
        };
        uint8_t map[3], wide[3];
        cappedMap(replyEht.mcs80, map);
        cappedMap(replyEht.mcs160, wide);
        mtkEhtWriteSta80(m.tlv(MTK_EHT80_STA_TAG, MTK_EHT80_STA_LEN), replyEht.mac, replyEht.phy, map,
                         six && chBw == 3 && replyEht.has160 ? wide : nullptr);
    }
    uint8_t *ra = m.tlv(1, 16);                 // STA_REC_RA (d173: Linux total length 16; the full 10-byte mask)
    put16(ra + 4, (uint16_t)(apSupp << 6));     // RA_LEGACY_OFDM
    // d142: Linux copies the peer's full 10-byte rx_mask (ht_cap.mcs.rx_mask = HT caps bytes 3..12, which the
    // scan parser stored in apRxMcs). The old 2-byte fill left bytes 8..15 zero, so the firmware's rate table
    // never got the extended/VHT-side mask bits and its rate adaptation stayed on the legacy ladder.
    if (ht) memcpy(ra + 6, apRxMcs, 10);
    // d173: restore the Linux STA_REC_STATE layout (mt7925/mcu.c:1954-1981): state@4, rsv@5..7,
    // flags@8..11, vht_opmode@12, action@13, rsv@14..15, total length 16. The d148 "fixed" layout
    // (state@8/vht_opmode@9, len 8) wrote both fields OUTSIDE the TLV -- the firmware never received
    // "ASSOC / 80 MHz / 2 SS", the master switch of its rate control (agent-18's finding).
    uint8_t *st = m.tlv(7, 16);
    st[4] = state;
    put32(st + 8, 0);                            // flags
    // vht_opmode = bandwidth | (rx_nss << 4) with the 1-based nss the way Linux fills it (0x22 for 2 SS/80 MHz;
    // the connac1/2 path's (nss-1)<<4 proves the mac80211 value is 1-based).
    if (vht || he) st[12] = (uint8_t)(chBw | ((apNss > 1 ? apNss : 1) << 4));   // d177 (S3): HT+HE links too
    st[13] = 0;                                  // action
    st[14] = st[15] = 0;                         // rsv
    if (state) {
        uint8_t *ml = m.tlv(0x20, 28);          // STA_REC_MLD (d173: Linux total length 28)
        memcpy(ml + 4, tgtBssid, 6);
        put16(ml + 10, AP_WCID);                 // primary_id
        // Msg::init() leaves secondary_id zero because this STA has only the primary link.
        put16(ml + 14, AP_WCID);                 // wlan_id
        ml[16] = 1;                              // link_num
        put16(ml + 20, AP_WCID);                 // link[0].wlan_id
        ml[22] = BSS_IDX;                        // link[0].bss_idx
    }
    uint8_t *h = m.tlv(0x2b, 8);                // STA_REC_HDR_TRANS (d173: Linux total length 8; all 3 payload bytes in)
    h[5] = 1;
    h[6] = 1;
    {                                           // d177 (S2): STA_REC_HW_AMSDU (mt7925_mcu_sta_amsdu_tlv): Linux always sends it
        uint8_t *a = m.tlv(0x0f, 8);             // in the HE association chain (8 MSDUs per MPDU, max_mpdu_size 1,
        a[4] = 8;                                // amsdu_en). The old amsduOn gate left the chain's only missing TLV.
        // mt7925 programs the peer's maximum receive MPDU, including for HE-only peers.
        // Values 0/1/2 mean 3895/7991/11454 bytes. Reserved falls back to 3895.
        const uint8_t maxMpdu = sixPeer ? ((apHe.sixBandCap >> 6) & 3) : 1;
        a[5] = maxMpdu == 3 ? 0 : maxMpdu;
        a[6] = 1;
        a[7] = 0;
    }
    // A new record, disabled offload or rejected update cannot authorize a wider host request.
    if (six) sixTxBaCeiling = 16;
    uint16_t txBaSize = 16;
    if (!staBaOffloadOn) return uniCmd(UNI_STA_REC_UPDATE, m.b, m.n, false, nullptr, 0, nullptr);   // d283 A/B: minimal STA_REC
    {                                           // d244 (issue112): STA_REC_BA_OFFLOAD (MT6639 tag 0x16). The 2025 Windows firmware
        uint8_t *b = m.tlv(0x16, 16);            // runs the BA-offload engine (ADDBA handled inside, host gets
        // d284 A/B: the aggregation fields (ucAmpduTx/Rx) are plist-gated; mtkbaampdu=0 rules out the
        // aggregate engine as the first-data-flow wedge trigger.
        b[4] = baAmpduOn ? 1 : 0;                // unicast AMPDU TX aggregation
        b[5] = baAmpduOn ? 1 : 0;                // unicast AMPDU RX aggregation
        // gen4m negotiates TX A-MSDU in A-MPDU independently of the per-TID TXD grant.
        // apHe holds the matched association response before the associated record is sent.
        const bool peerAllowsHeAmsdu = isMt7927 && he && mtkAssocHeCapComplete(apHe) &&
                                      (apHe.capBody[1 + 4] & MTK_HE_CAP_MAC4_AMSDU_IN_AMPDU);
        b[6] = baAmpduOn && (amsduOn || peerAllowsHeAmsdu);
        b[7] = 1;                                // RX A-MSDU-in-A-MPDU policy
        put32(b + 8, 8192);                      // TxMaxAmsduInAmpduLen (gen4m default)
        // MT6639 selects originator and recipient BA sizes separately for the associated HE peer.
        const bool he80TxBa = state == 2 && isMt7927 && tgtRfBand == MTK_RF_5G && tgtCh > 14 &&
                              baAmpduOn && he && chBw == 2 && !assoc20Only && mtkAssocHeCapComplete(apHe);
        const bool sixWideBa = sixPeer && isMt7927 && baAmpduOn && !assoc20Only &&
                               (chBw == 2 || chBw == 3) && mtkAssocHeCapComplete(apHe);
        txBaSize = (he80TxBa || (sixWideBa && txBaOn)) ? MTK_BA_WIN : 16;
        put16(b + 12, txBaSize);                  // u2TxBaSize
        const bool sixRxBa = sixWideBa && chBw == 3 && he160Active && rxBaOn;
        put16(b + 14, sixRxBa ? MTK_BA_WIN : 16); // u2RxBaSize
    }
    {                                           // d244: STA_REC_UAPSD (MT6639 tag 0x24): UAPSD unsupported, as the Windows
        uint8_t *u = m.tlv(0x24, 8);             // advanced property configures it (isSupported=0, ACs=0, SP=0).
        u[4] = 0;
        u[5] = 0;
        u[6] = 0;
    }
    const int rc = uniCmd(UNI_STA_REC_UPDATE, m.b, m.n, false, nullptr, 0, nullptr);
    if (six && !rc) sixTxBaCeiling = txBaSize;
    return rc;
}

// The disable form of the station record (mt76_connac_mcu_sta_basic_tlv with enable = false): conn_state
// DISCONNECT, extra info VER only. Sent when we leave or lose the AP, before the next joinStart adds a new record.
int MtkWlan::staRemove() {
    Msg m;
    m.init(8);
    m.b[0] = BSS_IDX;
    m.b[1] = AP_WCID & 0xff;
    m.b[4] = 1;
    m.b[6] = AP_WCID >> 8;
    uint8_t *b = m.tlv(0, 20);                  // STA_REC_BASIC ends with peer_addr[6] and extra_info.
    put32(b + 4, 0x10002);
    b[8] = 0;                                   // CONN_STATE_DISCONNECT
    b[9] = 1;
    put16(b + 10, 0);
    memcpy(b + 12, tgtBssid, 6);
    put16(b + 18, 1);                           // EXTRA_INFO_VER
    return uniCmd(UNI_STA_REC_UPDATE, m.b, m.n, false, nullptr, 0, nullptr);
}

// STA_REC_BA (mt7925_mcu_sta_ba): tid, ba_type (1 originator, 2 recipient), amsdu, ba_en = enable << tid,
// ssn, winsize
int MtkWlan::staBa(uint8_t tid, uint16_t ssn, uint16_t win, bool tx, bool enable) {
    Msg m;
    m.init(8);
    m.b[0] = BSS_IDX;
    m.b[1] = AP_WCID & 0xff;
    m.b[4] = 1;
    m.b[6] = AP_WCID >> 8;
    uint8_t *t = m.tlv(6, 16);   // d173: sta_rec_ba_uni Linux total length 16
    t[4] = tid;
    t[5] = tx ? 1 : 2;
    t[6] = 0;
    t[7] = enable ? (uint8_t)(1u << tid) : 0;
    put16(t + 8, ssn);
    put16(t + 10, win);
    return uniCmd(UNI_STA_REC_UPDATE, m.b, m.n, false, nullptr, 0, nullptr);
}

// STA_REC_KEY_V3 (struct sta_rec_sec_uni, mt7925_mcu_sta_key_tlv): the pairwise key on the AP's record
// (WCID 1, muar_idx 0), the group key on the broadcast record (WCID 19, muar_idx 0xe, as Linux installs it on
// the interface's own WCID). 16 bytes = CCMP, 32 bytes = TKIP with the two MIC halves swapped for a station.
int MtkWlan::staKey(bool pairwise, uint8_t keyId, const uint8_t *key, uint8_t keyLen, bool add) {
    if (keyLen != 16 && keyLen != 32) return -1;
    return writeStaKey(pairwise, keyId, keyLen == 32 ? CIPHER_TKIP : CIPHER_CCMP, key, keyLen, add);
}

int MtkWlan::writeStaKey(bool pairwise, uint8_t keyId, uint8_t cipher, const uint8_t *key, uint8_t keyLen, bool add, const uint8_t *peer) {
    uint16_t wcid = pairwise ? AP_WCID : BMC_WCID;
    Msg m;
    m.init(8);
    m.b[0] = BSS_IDX;
    m.b[1] = wcid & 0xff;
    m.b[4] = 1;                                 // is_tlv_append
    m.b[5] = pairwise ? 0 : 0x0e;               // muar_idx: omac 0 for a station, 0xe for the broadcast record
    m.b[6] = wcid >> 8;
    uint8_t *k = m.tlv(STA_REC_KEY_V3, 68);
    k[4] = add ? 1 : 0;                         // add
    k[5] = pairwise ? 1 : 0;                    // tx_key
    k[6] = pairwise ? 1 : 0;                    // key_type
    k[7] = 0;                                   // is_authenticator
    memcpy(k + 8, peer ? peer : tgtBssid, 6);                 // peer_addr
    k[14] = BSS_IDX;
    k[15] = cipher;
    k[16] = keyId;
    k[17] = keyLen;
    k[18] = (uint8_t)wcid;
    k[19] = 1;                                  // mgmt_prot
    if (add) {
        memcpy(k + 20, key, keyLen);
        if (cipher == CIPHER_TKIP) {             // Rx/Tx MIC keys are swapped (mt7925_mcu_sta_key_tlv)
            memcpy(k + 20 + 16, key + 24, 8);
            memcpy(k + 20 + 24, key + 16, 8);
        }
    }                                           // key_rsc stays zero, as in Linux
    int rc = uniCmd(UNI_STA_REC_UPDATE, m.b, m.n, false, nullptr, 0, nullptr);
    mtk_zero(m.b, sizeof(m.b));
    return rc;
}

int MtkWlan::roc(bool acquire, bool renewHome, bool exactAck) {
    if (tgtRfBand == MTK_RF_6G && band1FcsDrop) programRxFilters(false);
    // A subsequent acquire or abort supersedes the park that owned this timer.
    parkRelAtMs = 0;
    if (!acquire && !rocHeld) { scanBusy = false; }   // d165: ROC fully released; the sweep may run again
    uint8_t req[4 + 24] = {};
    uint8_t *t = req + 4;
    if (acquire) {
        scanBusy = true;                        // d165: an off-channel window is open; suppress the token sweep
        rocGrant = false;
        rocStatus = 0xff;
        rocTok++;
        put16(t, 0);                            // UNI_ROC_ACQUIRE
        put16(t + 2, 24);
        t[4] = BSS_IDX;
        t[5] = rocTok;
        t[6] = tgtCh;                           // control_channel
        const bool six = tgtRfBand == MTK_RF_6G;
        t[8] = six ? 3 : (tgtCh > 14 ? 2 : 1);              // band: 1 = 2.4 GHz, 2 = 5 GHz (ch_band[] of mt7925_mcu_set_roc)
        // Wide parks are explicit pre/post-association controls. Only submit a
        // wider geometry if the AP describes a matching primary 40 MHz pair.
        const bool wide = renewHome ? homeRenewWide : (htActive ? rocParkWide : parkJoinWide);
        uint8_t sco = wide && !assoc20Only && apHt ?
            mtkJoinRocSco(tgtCh, chCenter, chBw, apHtPrimary, apHtOp) : 0;
        uint8_t parkBw = sco ? chBw : 0;
        uint8_t parkCenter = sco ? chCenter : tgtCh;
        // Renew the firmware's actual grant, which can be narrower than the association.
        // An explicitly enabled wide park still uses the normal negotiated geometry above.
        if (renewHome && !homeRenewWide) {
            sco = joinParkGrant.lastConfirmed.sco;
            parkBw = joinParkGrant.lastConfirmed.width;
            parkCenter = joinParkGrant.lastConfirmed.center;
        }
        if (six) {
            const uint8_t linkWidth = heActive && !assoc20Only ? chBw : 0;
            parkBw = mtkSixRocWidth(linkWidth);
            if (parkBw == 0xff) { scanBusy = false; return -1; }
            sco = mtkSixRocSco(tgtCh, linkWidth);
            parkCenter = linkWidth ? chCenter : tgtCh;
        }
        t[7] = sco;
        t[9] = parkBw;                          // bw
        t[12] = parkBw;                         // bw_from_ap
        t[10] = parkCenter;                     // center_chan
        t[13] = parkCenter;                     // center_chan_from_ap
        t[15] = 0;                              // reqtype JOIN (MT7925_ROC_REQ_JOIN)
        // MT7927 5 GHz: a 5 s dwell is shorter than the DHCP exchange, and once it expires the firmware has no
        // operating channel for the vif (band 1 RX stops, proved by capture). Ask for a dwell that covers the join.
        // 0.13.2d31 (BUG1): the value is now rocJoinMs (default 600000) so one boot can A/B it with mtkrocjoinms=<ms>
        // instead of a rebuild. Deliberately NOT lowered in the default path: this dwell is also the park that keeps
        // band 1 receiving (joinUp re-asserts the BSS RLM, but the comment above records that the firmware drops it),
        // so shortening it would trade the d31 experiment for a 5 GHz regression. See the report.
        const uint32_t dwell = rocWideCfgWord ? rocWideCfgWord : ((isMt7927 && (six || tgtCh > 14)) ? rocJoinMs : 5000u);
        put32(t + 16, dwell);   // d344: Windows copies this u32 verbatim
        rocWideCfgWord = 0;   // one-shot: the next ordinary acquire goes back to the dwell
        // dbdcband: 0xff is BAND_AUTO, the single-band value. A 5 GHz target needs the band spelled out, because the vif
        // was just moved to band 1 and "auto" would let the firmware dwell on the band the DEV_INFO record had before the
        // move; a 2.4 GHz join keeps the 0xff it always sent (Linux sends 0xff on this single-link path too, mt7925_mcu_ow.c
        // 1556 - the 0xfe BAND_ALL of line 1518 belongs to the two-link STR request), so that path stays untouched.
        // 0.13.2d31 (BUG3): mtkrocautodd=1 sends 0xff for the 5 GHz join too, which is what Linux's single-ROC path
        // sends (mt7925_mcu_set_roc, mt7925/mcu.c:1581) - a control run for "is the spelled-out band helping or hurting".
        joinRocDd = six ? 0xff : ((isMt7927 && dbdcOn && tgtCh > 14) ? bandOfCh(tgtCh) : 0xff);
        t[20] = (parkJoinWide && !htActive) ? 0xff : (rocAutoDd ? 0xff : joinRocDd);   // d240: Windows sends BAND_AUTO
        joinParkGrant.request(ioNowMs(), t[4], t[5], t[6], tgtBssid, dwell, t[8]);
        joinParkGrant.lastRequest = {joinParkGrant.epoch, rocTok, tgtCh, sco, parkBw, parkCenter};
        joinRocTok = rocTok;
        joinRocPending = true;
        rocBand = t[20];
        rocAcqCount++;
        if (exactAck) {
            uint8_t ack[52] = {}; uint32_t len = 0;
            int rc = uniCmd(UNI_ROC, req, sizeof(req), false, ack, sizeof(ack), &len, 500, true);
            if (!rc && !mtkRocResultOk(ack, len)) rc = -17;
            joinRocRc = (uint32_t)rc;
        } else {
            joinRocRc = (uint32_t)uniCmd(UNI_ROC, req, sizeof(req), false, nullptr, 0, nullptr, 3000, true);
        }
        if ((int)joinRocRc != 0 && (int)joinRocRc != -11 && (int)joinRocRc != -12 &&
            !(exactAck && (int)joinRocRc == -17)) {
            joinParkGrant.clear();
            joinRocPending = rocGrant = false;
            rocStatus = 0xff;
        }
        parkLastAt = ticks;                                        // d242: the 300 s refresh clock starts at the join park
        return (int)joinRocRc;
    }
    uint8_t ab[16];
    joinParkGrant.clear();
    joinRocPending = rocGrant = false;
    rocStatus = 0xff;
    mtkRocBuildAbort(ab, BSS_IDX, joinRocTok);
    rocAbortCount++;
    // A missing acknowledgement is ambiguous: it does not prove an abort succeeded or that the firmware died.
    // Keep the existing soft-timeout policy; this change only shares the verified wire encoding.
    return uniCmd(UNI_ROC, ab, sizeof(ab), false, nullptr, 0, nullptr, 3000, true);
}

// The 5275 firmware can keep the data channel working under a JOIN grant but then
// reports only partial coverage on an ordinary scan. Yield our post-DHCP grant
// before issuing the next physical scan. Never release the initial association grant.
int MtkWlan::yieldHomeForScan() {
    programRxFilters(false);
    if (tgtRfBand != MTK_RF_5G) return 0;
    auto &g = joinParkGrant;
    if (!rocHeld || !ipHomeDone || !ipHomeWide || !ipHomeEpoch || g.epoch <= ipHomeEpoch ||
        !g.sameTarget(joinRocTok, tgtCh, tgtBssid)) return 0;
    const bool recovered = g.epoch == ipHomeEpoch + 1 && parkRestoreAttempts &&
                           parkRestoreToken == joinRocTok && g.lastConfirmed.epoch == g.epoch;
    if (scanHomeLeaseEpoch != g.epoch && !recovered) return 0;
    if (!beaconPmReady() || countryPending) return -16;
    return releaseFiveScanGrant(3000);
}

int MtkWlan::abortJoinGrant(uint8_t token, int timeoutMs) {
    uint8_t abort[16], reply[52] = {};
    uint32_t len = 0;
    mtkRocBuildAbort(abort, BSS_IDX, token);
    ++rocAbortCount;
    const int rc = uniCmd(UNI_ROC, abort, sizeof(abort), false, reply, sizeof(reply), &len, timeoutMs, true,
                          timeoutMs != 3000);
    return !rc && !mtkRocResultOk(reply, len) ? -17 : rc;
}

int MtkWlan::releaseFiveScanGrant(int timeoutMs) {
    auto &g = joinParkGrant;
    const uint64_t owner = g.epoch;
    const uint8_t token = joinRocTok;
    const uint32_t attempt = att.attemptsStarted();
    int rc = abortJoinGrant(token, timeoutMs);
    if (owner != g.epoch || attempt != att.attemptsStarted() || token != joinRocTok ||
        !g.sameTarget(token, tgtCh, tgtBssid) || !linkUp || !portOpen) rc = -17;
    setNum("MtkScanHomeYieldRc", (uint32_t)rc);
    if (rc) return rc;
    rocHeld = scanBusy = joinRocPending = rocGrant = parkAwaitRx = parkWatching = false;
    g.clear();
    scanHomeLeaseEpoch = 0;
    ++parkReleases;
    setNum("MtkScanHomeYieldEpoch", owner, 64);
    return 0;
}

void MtkWlan::holdWorkChannel() {
    if (tgtRfBand != MTK_RF_5G) return;
    if (!ipHomeDone || !ipHomeWide || !ipHomeEpoch || !heActive || chBw != 2 ||
        !beaconPmReady() ||
        rocHeld || joinRocPending || parkAwaitRx || parkRelAtMs || countryPending || rocParkWide) return;
    auto &g = joinParkGrant;
    if (!g.sameTarget(joinRocTok, tgtCh, tgtBssid)) return;
    const uint64_t expected = g.epoch + 1;
    const uint32_t attempt = att.attemptsStarted();
    // Use the same primary-channel request as the existing proven recovery.
    // The BSS retains its negotiated HE80 context independently of this grant.
    const int rc = roc(true);
    setNum("MtkScanHomeHoldRc", (uint32_t)rc);
    if (g.epoch != expected || attempt != att.attemptsStarted() ||
        !g.sameTarget(joinRocTok, tgtCh, tgtBssid) || !linkUp || !portOpen) return;
    if ((rc && rc != -11 && rc != -12) || (!g.pending && !g.granted)) {
        scanBusy = false;
        return;
    }
    scanHomeLeaseEpoch = g.epoch;
    rocHeld = true;
    parkRestoreToken = joinRocTok;
    parkAwaitRx = true;
    parkGrantSeen = false;
    earlyPark.validatingEpoch = 0;
    setNum("MtkScanHomeHoldEpoch", g.epoch, 64);
}

uint64_t MtkWlan::leasePeerPackets() const {
    uint64_t peer = 0;
    for (const auto &bin : peerIpWidth) peer += __atomic_load_n(&bin, __ATOMIC_RELAXED);
    return peer;
}

bool MtkWlan::leaseRefreshCurrent() const {
    const auto &r = leaseRefresh;
    return tgtRfBand == MTK_RF_5G && joinParkGrant.rfBand == MTK_RF_5G &&
           !sixScan.pending && !sixScan.active && !sixScanHomeEpoch &&
           r.original && r.original == ipHomeEpoch && r.attempt == att.attemptsStarted() &&
           r.firmware == att.epoch() && r.keyGeneration == rxAmsduGeneration &&
           r.domain == scanCache.domain && beaconPmReady() && !countryPending &&
           !scanWanted && !userScanPending && !scanCache.looking &&
           ipHomeDone && ipHomeWide && ipHomeEligible() && htActive && !parkRelAtMs;
}

void MtkWlan::serviceLeaseRefresh() {
    auto &r = leaseRefresh;
    auto &g = joinParkGrant;
    // Sample at the same bounded cadence as the released-channel detector.
    if (!r.waiting() && ticks % 50) return;
    const uint64_t now = ioNowMs();
    const bool narrowRequest = g.lastRequest.epoch == g.epoch && g.lastRequest.token == joinRocTok &&
                               g.lastRequest.primary == tgtCh && !g.lastRequest.sco && !g.lastRequest.width &&
                               g.lastRequest.center == tgtCh;
    const bool guarded = tgtRfBand == MTK_RF_5G && g.rfBand == MTK_RF_5G &&
        !sixScan.pending && !sixScan.active && !sixScanHomeEpoch && !awdlRocGranted &&
        beaconPmReady() && ipHomeEligible() && htActive &&
        ipHomeDone && ipHomeWide && ipHomeEpoch && !parkRelAtMs && !countryPending &&
        !scanWanted && !userScanPending && !scanCache.looking &&
        __atomic_load_n(&ipHomeProgress,__ATOMIC_ACQUIRE) ==
            ((ipHomeEpoch << 8) | (uint8_t)MtkIpHomeStage::Released);
    if (r.waiting()) {
        if (!guarded || !leaseRefreshCurrent() || !rocHeld || scanHomeLeaseEpoch != r.next ||
            g.epoch != r.next || !g.sameTarget(r.token,tgtCh,tgtBssid) || joinRocTok != r.token) {
            r.fail(-18); return;
        }
        if (now >= r.deadline || (!g.pending && !g.granted)) { r.fail(-19); return; }
        if (!g.granted) return;
        if (!r.confirmed(g,now,tgtCh,tgtBssid)) { r.fail(-20); return; }
        const uint64_t peer = leasePeerPackets();
        if (r.phase == MtkLeaseRefresh::Requested) {
            ++r.grants; r.phase = MtkLeaseRefresh::Granted;
            r.mainAtGrant=rxData.released; r.deliveredAtGrant=rxPackets; r.peerAtGrant=peer;
            r.wideAtGrant=__atomic_load_n(&peerIpWidth[2],__ATOMIC_RELAXED);
            r.deadline=now+4000; return;
        }
        const bool bulkBack = !r.fifoTrigger || (__atomic_load_n(&peerIpWidth[2],__ATOMIC_RELAXED)-r.wideAtGrant >= 16 &&
                                                 uint32_t(rxPackets-r.deliveredAtGrant) >= 16);
        if (bulkBack && peer != r.peerAtGrant && rxData.released > r.mainAtGrant && rxPackets != r.deliveredAtGrant) {
            ++r.restores; r.phase=MtkLeaseRefresh::Restored;
        }
        return;
    }
    const auto &c = g.lastConfirmed;
    const bool awaitingOtherGrant = parkAwaitRx && (!parkGrantSeen || !rocGrant || rocStatus ||
                                                     parkRestoreToken != joinRocTok);
    const bool repeat = ipHomeEpoch && r.original == ipHomeEpoch;
    if (!guarded || (repeat && (!r.repeatAllowed(now) || !leaseRefreshCurrent())) || !rocHeld || joinRocPending || awaitingOtherGrant ||
        !ipHomeEpoch || g.epoch <= ipHomeEpoch || scanHomeLeaseEpoch != g.epoch ||
        !g.active(now,joinRocTok,tgtCh,tgtBssid) || !narrowRequest ||
        !c.matchesFiveHome(g.epoch, joinRocTok, tgtCh, chCenter) ||
        g.tokenDeadline[uint8_t(joinRocTok+1)] > now || rocTok != joinRocTok || rocWideCfgWord) {
        r.detector.pause(); r.clearStable(); return;
    }
    if (r.detector.sampling && r.detector.epoch == g.epoch &&
        now >= r.detector.previous.ms && now-r.detector.previous.ms < 250) return;
    const uint64_t peer = leasePeerPackets();
    MtkEarlyPark::Sample sample={now,peer,__atomic_load_n(&peerIpWidth[2],__ATOMIC_RELAXED),
                                 rxData.released,rxMcu.released-lmacMib.mcuDiagnosticReplies,rxPackets,txPackets};
    auto &d = r.detector;
    const bool sameBulkLink = r.hotOriginal == ipHomeEpoch && r.hotKey == rxAmsduGeneration &&
        r.hotDomain == scanCache.domain && r.hotFw == att.epoch() && r.hotAttempt == att.attemptsStarted() &&
        r.hotChannel == tgtCh && !memcmp(r.hotPeer, tgtBssid, 6);
    if (d.armed && !sameBulkLink) {
        d.pause();
        r.borrowed = 0;
    }
    // Receiving a peer packet on the returned lease consumes the prior lease's
    // evidence. A new burst here can arm independently.
    if (r.borrowed == g.epoch && d.sampling && sample.peer != d.previous.peer) {
        d.armed = false;
        r.borrowed = 0;
    }
    const auto before = d.previous;
    const bool freshWindow = d.sampling && d.epoch == g.epoch && now >= before.ms &&
                             now-before.ms >= 250 && now-before.ms <= 750;
    // TCP ACKs during an upload are small. Qualify that case with real delivered
    // HE80 IP and substantial new local TX in the same short sampling window.
    const bool ackLoad = repeat && freshWindow && sample.wide >= before.wide && sample.wide-before.wide >= 4 &&
                         uint32_t(sample.delivered-before.delivered) >= 4 && uint32_t(sample.tx-before.tx) >= 64;
    const bool downLoad = freshWindow && sample.wide >= before.wide && sample.wide-before.wide >= 64 &&
                          uint32_t(sample.delivered-before.delivered) >= 64 && sample.tx != before.tx;
    if (repeat) r.observeStable(g.epoch,now,downLoad || ackLoad);
    const bool due = d.observe(g.epoch, sample, false, r.borrowed == g.epoch ? 4500 : 10000, !repeat);
    if (ackLoad && r.borrowed != g.epoch) { d.armed = true; d.bulkAt = now; }
    if (sample.peer != before.peer) r.fastBulk = false;
    if (!due && d.armed && d.bulkAt == now && r.borrowed != g.epoch) {
        r.hotLease = g.epoch; r.hotOriginal = ipHomeEpoch; r.hotAt = now;
        if (downLoad || ackLoad) {
            r.fastBulk = true; r.fastAt = now; r.hotUplink = ackLoad && !downLoad;
        }
        r.hotKey = rxAmsduGeneration; r.hotDomain = scanCache.domain;
        r.hotFw = att.epoch(); r.hotAttempt = att.attemptsStarted();
        r.hotChannel = tgtCh; memcpy(r.hotPeer, tgtBssid, 6);
    }
    if (!due && !d.armed && r.seeded != g.epoch && r.hotLease &&
        r.ordinaryReturned == g.epoch && r.returnedPeer == peer && r.ordinaryYielded == r.hotLease && g.epoch == r.hotLease + 1 &&
        sameBulkLink && scanPhysicalStartMs >= r.hotAt &&
        scanPhysicalStartMs - r.hotAt <= 2500 && scanCache.completeAt >= scanPhysicalStartMs &&
        now >= scanCache.completeAt && now - scanCache.completeAt <= 750) {
        r.seeded = r.borrowed = g.epoch;
        d.armed = true; d.bulkAt = now; d.lastPeer = sample;
        d.txIntervals = d.mcuIntervals = 0;
    }
    // A stalled receiver can run out of outgoing TCP ACKs. A recent bidirectional
    // burst on this exact grant plus two real band-1 readings can establish loss
    // without waiting for retransmits or counting diagnostic MCU replies as demand.
    const auto &f = lmacMib.fifoReading;
    const bool fifoDue = !due && d.armed && r.fastBulk && r.borrowed != g.epoch && sameBulkLink && r.hotLease == g.epoch &&
        now >= r.fastAt && now-r.fastAt <= 4500 && now-d.lastPeer.ms >= 750 &&
        sample.peer == d.lastPeer.peer && d.lastPeer.ms <= f.ms &&
        sample.delivered == d.lastPeer.delivered && !lmacMib.stopped &&
        f.ms && now >= f.ms && now-f.ms <= 500 && lmacMib.fifoRise >= 64 && f.peerWide == sample.wide &&
        f.lease == g.epoch && f.token == joinRocTok && f.firmware == att.epoch() && f.attempt == att.attemptsStarted() &&
        f.key == rxAmsduGeneration && f.domain == scanCache.domain && f.channel == tgtCh && !memcmp(f.bssid,tgtBssid,6);
    if (repeat && (!fifoDue || r.stableLease != g.epoch || r.stableWindows < 8 ||
                   r.stableLatest < r.stableSince || r.stableLatest-r.stableSince < 5000)) return;
    if (!due && !fifoDue) return;
    if (!repeat) r.actionsOnAssociation = 0;
    else ++r.repeatedThisBoot;
    ++r.actionsOnAssociation;
    r.actionStableWindows = repeat ? r.stableWindows : 0;
    r.actionUplink = repeat && r.hotUplink;
    r.clearStable();
    r.fifoTrigger = fifoDue; r.startedMs = now;
    r.fifoSerial = fifoDue ? f.serial : 0; r.fifoDelta = fifoDue ? lmacMib.fifoRise : 0;
    r.ordinaryTrigger = r.borrowed == g.epoch;
    r.quietMs = now - d.lastPeer.ms; r.bulkAgeMs = now - r.hotAt;
    r.demandTx = sample.tx - d.lastPeer.tx; r.demandWindows = d.txIntervals; r.mcuWindows = d.mcuIntervals;
    r.original=ipHomeEpoch; r.previous=c; r.attempt=att.attemptsStarted(); r.firmware=att.epoch();
    r.domain=scanCache.domain; r.keyGeneration=rxAmsduGeneration; r.phase=MtkLeaseRefresh::Releasing;
    r.failure=0; r.acquireRc=-99; r.next=0; ++r.issued;
    // The existing physical-scan path checks the terminal UNI_ROC result, token,
    // association attempt and target before releasing ownership. It starts no scan.
    r.releaseRc=yieldHomeForScan();
    if (r.releaseRc || rocHeld || scanHomeLeaseEpoch || g.epoch != r.previous.epoch ||
        !g.sameTarget(r.previous.token,tgtCh,tgtBssid) || !leaseRefreshCurrent()) { r.fail(-21); return; }
    r.phase=MtkLeaseRefresh::Released;
    r.next=g.epoch+1; r.token=uint8_t(joinRocTok+1);
    r.acquireRc=roc(true,false,true);
    if (g.epoch != r.next || !g.sameTarget(r.token,tgtCh,tgtBssid) || joinRocTok != r.token ||
        r.original != ipHomeEpoch || r.attempt != att.attemptsStarted() || r.firmware != att.epoch() ||
        tgtRfBand != MTK_RF_5G || g.rfBand != MTK_RF_5G || !linkUp || !portOpen) { r.fail(-22); return; }
    if (r.acquireRc && r.acquireRc != -11 && r.acquireRc != -12 && r.acquireRc != -17) {
        scanBusy=false; r.fail(-23); return;
    }
    // An ambiguous ACK may follow a sent command. Preserve its teardown owner.
    rocHeld=true; scanHomeLeaseEpoch=r.next; parkRestoreToken=r.token;
    parkAwaitRx=true; parkGrantSeen=false;
    // A scan or country update queued while the command drained RX does not
    // cancel ownership of the request that has already reached the radio.
    if (!leaseRefreshCurrent()) { r.fail(-22); return; }
    if (r.acquireRc || (!g.pending && !g.granted)) { r.fail(-24); return; }
    ++r.acks; r.phase=MtkLeaseRefresh::Requested; r.deadline=ioNowMs()+3000;
    setNum("MtkScanHomeHoldEpoch",r.next,64);
}

void MtkWlan::traceIpHome(MtkIpHomeStage stage) {
    const uint64_t progress = (ipHomeEpoch << 8) | (uint8_t)stage;
    if (__atomic_load_n(&ipHomeProgress, __ATOMIC_RELAXED) != progress)
        __atomic_store_n(&ipHomeProgress, progress, __ATOMIC_RELEASE);
}

MtkIpHomeStage MtkWlan::ipHomeGate() const {
    const auto &g = joinParkGrant;
    const auto &grant = g.lastConfirmed;
    const auto &request = g.lastRequest;
    const uint64_t now = ioNowMs();
    if (!ipHomeEpoch || ipHomeEpoch != g.epoch || request.epoch != g.epoch || grant.epoch != g.epoch ||
        request.width || grant.width || request.sco || grant.sco || request.center != tgtCh ||
        grant.center != tgtCh || !g.active(now, joinRocTok, tgtCh, tgtBssid) || !rocHeld)
        return MtkIpHomeStage::StaleGrant;
    if (!ipHomeEligible() || joinState != 5 || !linkUp || !portOpen || !ptkInstalled ||
        secCipher != CIPHER_CCMP || !htActive || fwDead || reloadInProgress || deauthPending ||
        disconnectPending || switchPending) return MtkIpHomeStage::IneligibleLink;
    if (scanRunning) return MtkIpHomeStage::WaitScan;
    if (awdlRocHeld || awdlPmAsleep || now < awdlRadioUntil) return MtkIpHomeStage::WaitRadio;
    return MtkIpHomeStage::Ready;
}

bool MtkWlan::ownsIpHome() const {
    return ipHomeGate() == MtkIpHomeStage::Ready;
}

bool MtkWlan::startFiveRxSurvey(uint64_t now) {
    if (!rxRescanOn || !wantSae || wantOwe || tgtRfBand != MTK_RF_5G ||
        !isMt7927 || !rlm6639 || rlmLinux || !heActive || !htActive || !tgtRsn ||
        chBw != 2 || assoc20Only || !mtkJoinRocSco(tgtCh, chCenter, chBw, apHtPrimary, apHtOp) ||
        secCipher != CIPHER_CCMP || !(saeKeys.slot_mask & 0x0fu) || !(saeKeys.slot_mask & 0x30u) ||
        scanWanted || scanRunning || userScanPending || rxRescan.deferred || homeRenew.waiting() ||
        sixScan.active || sixScan.pending || sixScan.menu.grant || saeQuery.running || saeQuery.respond ||
        !retainFiveForPartialScan(now)) return false;
    const auto scope = scanScope();
    const auto attempt = att.attemptsStarted();
    if (!MtkSaeHome::confirmedFreeze(joinParkGrant,scanCache,scope,lmacMib,att.epoch(),
        attempt,fiveRxAttempt,joinRocTok,uint8_t(rocTok + 1),chCenter,tgtBssid,now)) return false;
    fiveRxAttempt = attempt;
    MtkSaeHome::prepare(scanCache,scope,joinParkGrant.epoch,now);
    const uint64_t ticket = scanCache.partial.ticket;
    const int rc = scanStart();
    if (rc || scanCache.partial.ticket != ticket || !scanCache.partial.active) return false;
    __atomic_store_n(&fiveRxTicket,ticket,__ATOMIC_RELEASE);
    return true;
}

void MtkWlan::serviceIpHome() {
    if (!ipHomePending || ipHomeDone) return;
    const MtkIpHomeStage gate = ipHomeGate();
    // Keep PSK's channel-context rewrite and CNM query out of SAE. The two
    // security paths share only the ordered bidirectional IP trigger.
    if (gate == MtkIpHomeStage::IneligibleLink && wantSae && !wantOwe &&
        tgtRfBand == MTK_RF_5G && isMt7927 && ipHomeEnabled && rlm6639 && !rlmLinux &&
        tgtRsn && heActive && htActive && chBw == 2 && !assoc20Only && !preRlmWide &&
        !parkJoinWide && !rocParkWide && !parklessOn && !chanSwitchOn && !parkRelDelayMs &&
        !homeRenewWide && mtkJoinRocSco(tgtCh, chCenter, chBw, apHtPrimary, apHtOp) &&
        joinState == 5 && linkUp && ifEnabled && portOpen && ptkInstalled &&
        secCipher == CIPHER_CCMP && !fwDead && !reloadInProgress && !deauthPending &&
        !disconnectPending && !switchPending && !countryPending && !onFallback &&
        saeEpoch == att.epoch() && saeAttempt == att.attemptsStarted() &&
        (saeKeys.slot_mask & 0x0fu) && (saeKeys.slot_mask & 0x30u)) {
        const auto scope = scanScope();
        const uint64_t now = ioNowMs();
        const uint64_t beacon = associatedBeacon.lastOn(tgtCh, MTK_RF_5G, now, rxAmsduGeneration, tgtBssid);
        const bool idle = !scanWanted && !scanRunning && !userScanPending && !rxRescan.deferred &&
            !homeRenew.waiting() && !sixScan.active && !sixScan.pending && !sixScan.menu.grant &&
            !saeQuery.running && !saeQuery.respond && (int32_t)(ticks - scanRetryAt) >= 0;
        const auto action = MtkSaeHome::plan(joinParkGrant, scanCache, scope, ipHomeEpoch,
            joinRocTok, uint8_t(rocTok + 1), tgtBssid, now, beacon, idle,
            idle && retainFiveForPartialScan(now));
        if (action == MtkSaeHome::Decision::Wait) {
            traceIpHome(MtkIpHomeStage::WaitScan);
            return;
        }
        if (action == MtkSaeHome::Decision::Visit) {
            ipHomePending = false;
            ipHomeDone = true;
            MtkSaeHome::prepare(scanCache, scope, ipHomeEpoch, now);
            traceIpHome(MtkIpHomeStage::SaeVisit);
            scanStart();
            return;
        }
    }
    traceIpHome(gate);
    // Retain the ordered IP delivery across a temporary radio user. Every tick
    // revalidates the original owner, including its deadline, before using it.
    if (gate == MtkIpHomeStage::WaitScan || gate == MtkIpHomeStage::WaitRadio) return;
    ipHomePending = false;
    ipHomeDone = true;
    if (gate != MtkIpHomeStage::Ready) return;
    const uint64_t owner = ipHomeEpoch;
    setNum("MtkIpHomeAttempt", owner);
    // Program the persistent HE80 context before returning the temporary JOIN channel.
    ipHomeWide = true;
    const int rlm = setChannelContext();
    setNum("MtkIpHomeRlm", (uint32_t)rlm);
    if (ipHomeEpoch != owner) return;
    if (!ownsIpHome()) { ipHomeWide = false; return; }
    if (rlm) {
        ipHomeWide = false;
        if (!fwDead) setNum("MtkIpHomeRestoreRlm", (uint32_t)setChannelContext());
        return;
    }
    const uint32_t previousGrants = rocGrantsSeen;
    uint8_t abort[16], reply[52] = {};
    uint32_t len = 0;
    mtkRocBuildAbort(abort, BSS_IDX, joinRocTok);
    ++rocAbortCount;
    int rc = uniCmd(UNI_ROC, abort, sizeof(abort), false, reply, sizeof(reply), &len, 3000, true);
    if (!rc && (len != sizeof(reply) || reply[36] != 1 || le16(reply + 44) != UNI_ROC ||
                le16(reply + 48) || le16(reply + 50))) rc = -17;
    setNum("MtkIpHomeAbort", (uint32_t)rc);
    if (ipHomeEpoch != owner) return;
    if (previousGrants != rocGrantsSeen || !ownsIpHome()) { ipHomeWide = false; return; }
    if (rc) {
        ipHomeWide = false;
        // Re-establish the narrow working context while this BSS still owns the channel.
        // A timeout or compatibility response leaves the abort outcome unknown. Disarm its
        // old token so the ordinary RX-silence recovery can request a fresh narrow JOIN.
        if (rc != MtkUniReplyTrace::FIRMWARE_REJECTED) {
            rocHeld = scanBusy = joinRocPending = rocGrant = false;
            joinParkGrant.clear();
        }
        setNum("MtkIpHomeRestoreRlm", (uint32_t)setChannelContext());
        return;
    }
    rocHeld = scanBusy = joinRocPending = rocGrant = false;
    joinParkGrant.clear();
    ++parkReleases;
    traceIpHome(MtkIpHomeStage::Released);
    setNum("MtkIpHomeReleased", owner);
    queryReleasedCnm(owner);
    if (ipHomeEpoch == owner && joinParkGrant.epoch == owner) holdWorkChannel();
}

// Read the firmware's BSS/working-channel table after the RF3 power receipt
// and before the first Open System authentication. This query never changes
// channel, touches the power tables, spins on DMA, or aborts the existing ROC.
bool MtkWlan::waitForSixCnm() {
    auto &q = sixCnm;
    const auto &g = joinParkGrant;
    const uint64_t now = ioNowMs();
    if (!q.table.issued) {
        // Keep the 25-ms diagnostic window entirely inside the current grant.
        if (!ownsSixSkuGrant() || g.deadline <= now + 30 || !mmio || !txMcu.bufs.va ||
            !txMcu.desc.va || txMcu.n < 3 || rawRead(txMcu.regs + 12) != txMcu.head) {
            setProperty("MtkSixPreAuthCnm","skipped short grant or MCU ring busy");
            return false;
        }
        uint8_t seq = nextSeq();
        if (seq == cnmTable.seq) seq = nextSeq(); // exclude a delayed legacy GET_INFO table
        q.arm(seq, now, g.epoch, att.epoch(), att.attemptsStarted(), joinRocTok,
              tgtCh, chBw, chCenter, g.lastConfirmed.sco, tgtBssid);
        uint8_t wire[56]; MtkSixCnm::request(wire, seq);
        if (!txSend(txMcu,wire,sizeof(wire),false)) return true;
        q.table.waiting = false;
        setProperty("MtkSixPreAuthCnm","query submission refused");
        return false;
    }
    if (!q.table.waiting) return false;
    const bool live = ownsSixSkuGrant() && q.owner(g.epoch,att.epoch(),att.attemptsStarted(),joinRocTok,tgtBssid);
    if (live && now < q.deadline && !q.table.complete() && !q.table.invalid) return true;
    q.table.waiting = false;
    const auto &b = q.table.bss;
    const auto &band = q.table.bands[1];
    const auto &r = band.first;
    for (unsigned i=0; i<q.table.packets; ++i) {
        char key[32];
        snprintf(key,sizeof(key),"MtkSixPreAuthCnmPacket%u",i);
        setProperty(key,q.table.raw[i],q.table.sizes[i]);
    }
    // Check that the station-table entry selects the same peer as the live grant.
    if (mmio && live) {
        const uint32_t selector = 0x820d4370, entry = 0x820d8000u | (uint32_t(AP_WCID)<<8);
        const uint32_t before = rr(selector), d0 = rr(entry), d1 = rr(entry+4), after = rr(selector);
        char wt[235];
        snprintf(wt,sizeof(wt),"%s grant %llu epoch %u attempt %u wcid %u sel %08x/%08x dw0 %08x dw1 %08x "
                 "hwPeer %02x:%02x:%02x:%02x:%02x:%02x band %u muar %u",
                 q.peerResult(before,d0,d1,after),q.grant,q.fw,q.attempt,AP_WCID,before,after,d0,d1,
                 uint8_t(d1),uint8_t(d1>>8),uint8_t(d1>>16),uint8_t(d1>>24),uint8_t(d0),uint8_t(d0>>8),
                 (d0>>26)&3,(d0>>16)&63);
        setProperty("MtkSixPreAuthWtbl",wt);
    }
    char summary[420];
    snprintf(summary,sizeof(summary),
             "%s grant %llu token %u epoch %u attempt %u peer %02x:%02x:%02x:%02x:%02x:%02x seq %u elapsedMs %llu packets %u "
             "expectedCh %u width %u center %u sco %u bssType %u inUse %u active %u connected %u bssCh %u band %u "
             "omac %u omacBand %u radio1Rows %u members %u primary %u rawBw %u sco %u s1 %u s2 %u bitmap %04x",
             live?q.result():"owner-changed",q.grant,q.token,q.fw,q.attempt,
             q.peer[0],q.peer[1],q.peer[2],q.peer[3],q.peer[4],q.peer[5],q.table.seq,now-q.sent,q.table.packets,
             q.channel,q.width,q.center,q.sco,b[0],b[1],b[2],b[3],b[4],b[5],b[6],b[7],
             band.count,band.members,r.primary,r.width,r.sco,r.s1,r.s2,r.bitmap);
    setProperty("MtkSixPreAuthCnm",summary);
    return false;
}

// Once per driver instance, after the successful RLM and the acknowledged original JOIN abort.
void MtkWlan::queryReleasedCnm(uint64_t owner) {
    if (cnmTable.issued) return;
    const uint8_t channel = tgtCh, token = joinRocTok;
    uint8_t bssid[6]; memcpy(bssid, tgtBssid, sizeof(bssid));
    const auto sameLink = [&]() {
        return owner && owner == ipHomeEpoch && owner == joinParkGrant.epoch && token == joinRocTok &&
               !memcmp(bssid, tgtBssid, sizeof(bssid)) && tgtCh == channel && joinState == 5 &&
               linkUp && portOpen && ptkInstalled && ipHomeWide && !rocHeld &&
               !fwDead && !reloadInProgress && !deauthPending && !disconnectPending && !switchPending;
    };
    if (!sameLink()) return;
    cnmTable.issued = true;
    const uint8_t request[] = {0,0,0,0,2,0,4,0};
    const int rc = uniCmd(UNI_ROC, request, sizeof(request), true, nullptr, 0, nullptr, 120, true);
    const bool current = sameLink();
    setNum("MtkCnmEpoch", owner);
    for (unsigned i = 0; i < cnmTable.packets; ++i) {
        char key[24];
        snprintf(key, sizeof(key), "MtkCnmPacket%u", i);
        setProperty(key, cnmTable.raw[i], cnmTable.sizes[i]);
    }
    const uint8_t *b = cnmTable.bss;
    const MtkCnmTable::Band empty{};
    const auto &band = cnmTable.haveBss && b[5] < 3 ? cnmTable.bands[b[5]] : empty;
    const auto &r = band.first;
    const char *state = !current ? "stale-link" : cnmTable.invalid ? "unknown-layout" :
        !cnmTable.complete() ? (cnmTable.packets ? "partial" : "no-table") :
        !b[1] || !b[2] || b[4] != channel || band.members != 1 || r.primary != channel ? "unmatched" : "matched";
    char summary[300];
    snprintf(summary, sizeof(summary), "%s epoch %llu token %u peer %02x:%02x:%02x:%02x:%02x:%02x seq %u rc %d packets %u bss 0 inuse %u active %u conn %u bssCh %u band %u omac %u omacBand %u txss %u rxss %u rows %u members %u pri %u rawBw %u sco %u s1 %u s2 %u bitmap %04x",
             state, (unsigned long long)owner, token, bssid[0], bssid[1], bssid[2], bssid[3], bssid[4], bssid[5],
             cnmTable.seq, rc, cnmTable.packets, b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9],
             band.count, band.members, r.primary, r.width, r.sco, r.s1, r.s2, r.bitmap);
    setProperty("MtkCnmWork", summary);
    if (rc==0 && current && cnmTable.complete() && channel==149 && tgtRfBand==MTK_RF_5G &&
        b[0]==0 && b[1] && b[2] && b[4]==channel && b[5]==1 && b[6]==0 && b[7]==1 &&
        band.members==1 && r.primary==channel && r.width==2 && r.s1==155 && r.bitmap==1) {
        homeNoise.confirmCnm(owner,att.attemptsStarted(),att.epoch(),bssid);
    }
}

// v6: the AWDL window request. Byte-for-byte the same 28-byte UNI_ROC acquire as roc(true) above, except that the
// channel, the hold and the request type come from the caller, and the grant event is not waited for: an AWDL window
// scheduler runs this from a timer and cannot afford the join path's wait. The command ack itself is still waited for
// by uniCmd, so a return code is meaningful. Everything the join path needs
// (joinRocDd / joinRocTok / joinRocBand / joinRocRc) is join state and is deliberately not written here.
int MtkWlan::awdlRoc(uint8_t channel, uint32_t durationMs, uint8_t reqType) {
    if (!channel) return -1;
    programRxFilters(false);
    uint8_t req[4 + 24] = {};
    uint8_t *t = req + 4;
    // 0.13.2d31 (BUG1): Linux allows exactly one ROC at a time: mt7925_set_roc refuses a second request while
    // MT76_STATE_ROC is set (mt7925/main.c:641-642), mt7925_abort_roc sends UNI_ROC_ABORT with the outstanding token
    // before a new one is armed (main.c:617-631), and the join ROC never outlives the join. Our joinUp leaves the 5 GHz
    // join ROC held ("keep it", MtkJoin.cpp:689) and nothing ever aborts it, so the window's acquire reached the
    // firmware while another ROC was still granted - the most likely reason every acquire after a 5 GHz association
    // returned -12 without an ack. Abort first, then acquire; mtkrocforceabort=1 aborts even when rocHeld says nothing
    // is held, which is the run that proves or disproves "a stale ROC is the cause".
    // d38: an off-channel ROC cannot be in flight while our own scan is off-channel. Every window request so
    // far has raced the scan machine: the two grants we ever got were both on the channel we were already
    // sitting on (ch157), where no channel change is needed, while every request that had to LEAVE that
    // channel failed -- 5 GHz ch149/44/36 and 2.4 GHz ch6/ch1 alike, so the split is not band, it is
    // "does the radio have to move". The core refuses to send the command mid-scan and reports busy, which
    // the window scheduler treats as retry-later rather than as a failed variant.
    // d40: claim the radio before checking it. The reservation outlives the current scan, so once that scan
    // finishes the scan machine stays out of the way and the next retry has a free radio instead of racing a
    // fresh 12.8 s sweep. A continuous hold is capped so the BSS cache cannot starve forever.
    {
        if (awdlRadioSince == 0) awdlRadioSince = ticks;
        if (ticks - awdlRadioSince > 30000) {
            awdlRadioSince = 0;
            awdlRadioUntil = 0;
            awdlScanForced++;
        } else {
            awdlRadioUntil = ticks + 5000;
        }
    }
    if (scanRunning) { awdlRocBusy++; awdlRocRc = -3; return -3; }
    const bool wasHeld = rocHeld;
    if (rocHeld || rocForceAbort) {
        awdlAbortRc = roc(false);               // uniCmd waits for its ack, so "aborted" is not assumed
        if (wasHeld) { rocAcqBusy++; rocHeld = false; }
    } else {
        awdlAbortRc = 0;
    }
    // after an abort the 5 GHz park is gone; if this window never gets a channel, put it back so a failed experimental
    // window cannot cost the main link its band-1 reception (the park is what keeps that alive, see roc())
    auto restorePark = [&]() {
        if (wasHeld && isMt7927 && linkUp && tgtCh > 14) {
            roc(true);                          // re-arm the join ROC (counts itself in rocAcqCount)
            rocHeld = true;
        }
    };
    rocChannel = 0;
    rocReqType = 0xff;
    rocDurationMs = 0;
    // d37: a request charged to vif 1 needs vif 1 to exist. The high nibble of the caller's byte is the bss
    // index; anything non-zero brings the AWDL vif up first (DEV_INFO then BSS_INFO, band 0) and a failure
    // there is reported as the window's failure instead of a firmware timeout.
    const uint8_t wantBss = (uint8_t)((reqType >> 4) & 0x0f);
    if (wantBss && !awdlVifOn) {
        int vrc = awdlVif(true);
        if (vrc) { restorePark(); awdlRocRc = vrc; return vrc; }
    }
    // d42: release the previous window before asking for the next one. d41 opened ch6 twice and then timed out
    // 45 times in a row with the radio free and no scan in the way, which is what a still-live ROC looks like
    // from the outside: the firmware already has a window charged to this vif and answers "no" to a second one.
    // The join path always aborts its park before re-acquiring (rocHeld above); the AWDL path never did, because
    // windows were expected to expire on their own. 500 ms is enough for an ack and short enough that a firmware
    // with nothing to abort does not eat the scheduler's period.
    // d44: only release a window that actually existed. d43 aborted before EVERY acquire and the grant rate
    // fell to zero (0 of 48), where d41 without any abort had 2 of 55. A request that never produced a grant
    // left nothing behind, so aborting it before the next one just costs the firmware a state transition for
    // no reason -- and the one thing the firmware must not be doing when an off-channel request arrives is
    // tearing down the previous one. A window is only real once its grant event carried our token back.
    if (awdlRocHeld && awdlRocGranted) {
        uint8_t ab[16];
        // d77: the old AWDL path wrote the TLV at byte 0, overwriting the reserved command header.
        // Abort the PREVIOUS request's BSS/token, not the BSS encoded in this next request's reqType.
        mtkRocBuildAbort(ab, awdlRocBss, awdlRocTok);
        awdlRocAbortRc = uniCmd(UNI_ROC, ab, sizeof ab, false, nullptr, 0, nullptr, 500, true);
        awdlRocAborts++;
        awdlRocHeld = false;
        awdlRocGranted = false;
    }
    rocTok++;                                   // rocTok is shared with the join path; the grant TLV echoes it back
    put16(t, 0);                                // UNI_ROC_ACQUIRE
    put16(t + 2, 24);
    t[5] = rocTok;
    t[6] = channel;                             // control_channel
    t[8] = channel > 14 ? 2 : 1;                // band: 1 = 2.4 GHz, 2 = 5 GHz
    t[10] = channel;                            // center_chan (20 MHz dwell)
    t[13] = channel;                            // center_chan_from_ap
    // d26 discovery encoding: low nibble = ROC request type, high nibble = firmware BSS index.
    // The v6 ABI carries one byte, so the sweep tries both combinations without another ABI bump.
    t[4] = (uint8_t)((reqType >> 4) & 0x0f);    // bss index to charge the ROC to
    t[15] = (uint8_t)(reqType & 0x0f);          // 1 = AWDL window (the grant TLV echoes it back at +13)
    put32(t + 16, durationMs);
    t[20] = 0xff;                               // dbdcband BAND_AUTO: the AWDL vif rides the band it was opened on
    // 0.13.2d28: the radio is about to leave the AP channel. Tell the AP we are dozing (Null data, PM=1) so it buffers
    // what it would otherwise send into the window, and only then ask for the ROC; the donor waits 2 ms between the two
    // (Dino-VN/MtkWireless MtkMwx.cpp:9217 mwx_awdl_infra_pm). Already asleep from an earlier window: send nothing.
    awdlRocTries++;
    if (linkUp && awdlPmOn && !awdlPmAsleep) {
        int rc = txNullData(true);
        awdlPmRc = rc;
        if (rc) { awdlPmFails++; restorePark(); awdlRocRc = rc; return rc; }   // no PM notice, no window: off-channel behind a wrong PM state is the bug
        IOSleep(2);
        awdlPmAsleep = true;
    }
    awdlRocBss = wantBss;                       // d77: preserve the owner alongside this request's token
    awdlRocTok = rocTok;                        // d42: this window's own token, so the next call can abort it
    awdlRocHeld = true;
    awdlRocGranted = false;                     // d44: armed, not granted -- only a matching grant event sets this
    rocAcqCount++;
    // d35: soft. An AWDL window is a probe, not a heartbeat: the firmware answering "no" to an
    // off-channel request must not be read as "the firmware is gone". With the non-soft call the
    // d34 boot hit UNICMD_DEAD_AFTER=3 inside one sweep (four variants, three tries each) and the
    // core stopped every machine, which is what actually took the Wi-Fi down mid-handshake.
    // d41: 1.5 s is enough -- the grants we do get come back on the first poll (d36 roc=0 on try 1), so a
    // firmware that is going to answer answers fast. The old 3 s made every miss cost three seconds of the
    // window scheduler's period, which at d40's 25 timeouts per boot was most of the loop.
    int rc = uniCmd(UNI_ROC, req, sizeof(req), false, nullptr, 0, nullptr, 1500, true);
    awdlRocRc = rc;
    if (rc) restorePark();                      // the window did not start: give the main link its park back
    return rc;
}


// Fixed-rate table (idx 14..25: CCK 1/2/5.5/11, OFDM 6..54) and WTBL admission counters (m3HwPrep)
void MtkWlan::hwPrep() {
    static const uint16_t rates[12] = {0, 1, 2, 3, (1 << 6) | 11, (1 << 6) | 15, (1 << 6) | 10, (1 << 6) | 14,
                                       (1 << 6) | 9, (1 << 6) | 13, (1 << 6) | 8, (1 << 6) | 12};
    for (int i = 0; i < 12; i++) {
        wr(WTBL_ITDR0, rates[i]);
        wr(WTBL_ITDR1, 1u << 6);
        wr(WTBL_ITCR, (1u << 16) | (1u << 31) | (uint32_t)(14 + i));
    }
    static const uint16_t wcids[2] = {BMC_WCID, AP_WCID};
    for (int i = 0; i < 2; i++) {
        rmw(WTBL_UPDATE, 0xfff | (1u << 14), wcids[i] | (1u << 14));
        pollMsec(WTBL_UPDATE, 1u << 31, 0, 50, 1);
    }
}

// Association request body: capability (ESS | short slot, Privacy for WPA2), listen interval 10, SSID, rates,
// the RSN element for a WPA2-PSK target (after the rates, before HT Capabilities: 802.11 element order), and with
// ht the HT and VHT capabilities of the local receiver, plus the WMM information element.
uint8_t *MtkWlan::assocIes(uint8_t *p, bool ht, bool &ehtOffered) {
    uint8_t *const end = p + (320 - 24);
    ehtOffered = false;
    if (tgtRfBand == MTK_RF_6G) {
        MtkSixOperation op;
        if (!mtkSixOperation(apHe, op) || op.primary != tgtCh || !mtkSixLpiOperation(op)) return nullptr;
        const bool suBfee = isMt7927 && heSuBfeeCapable && he160Active && !assoc20Only &&
                            op.width == 3 && chBw == 3 && mtkHePeerForSuBfee(apHe, true);
        const bool offer = isMt7927 && heActive && sixPowerEhtVerified && !assoc20Only && !op.secondary80 &&
                           !(ehtBlocked && !memcmp(ehtFailedPeer, tgtBssid, 6)) &&
                           mtkSixEhtOperation(beaconEht, op, chBw);
        uint8_t oweDh[37];
        if (wantOwe && (!oweStarted || !saeBeacon.owe ||
            mtk_owe_write_dh(&oweExchange,oweDh,sizeof(oweDh))!=sizeof(oweDh))) return nullptr;
        const size_t n = heActive ? mtkSixAssocBody(p, 320 - 24, (const uint8_t *)tgtSsid, tgtSsidLen,
                                                   sixStationRsn, sixStationRsnLen, he160Active,
                                                   assoc20Only, heRuMap, heNoOmi, suBfee, offer, wantOwe ? oweDh : nullptr,
                                                   &beaconEht) : 0;
        ehtOffered = n && offer;
        return n ? p + n : nullptr;
    }
    uint16_t cap = tgtCh > 14 ? 0x0401 : 0x0421;
    if (tgtRsn) cap |= 0x0010;                  // Privacy
    put16(p, cap); p += 2;
    put16(p, 10); p += 2;
    uint8_t sl = tgtSsidLen;
    *p++ = 0; *p++ = sl; memcpy(p, tgtSsid, sl); p += sl;
    static const uint8_t rates5[8] = {0x8c, 0x12, 0x98, 0x24, 0xb0, 0x48, 0x60, 0x6c};
    static const uint8_t rates2[8] = {0x82, 0x84, 0x8b, 0x96, 0x0c, 0x12, 0x18, 0x24};
    static const uint8_t ext2[4] = {0x30, 0x48, 0x60, 0x6c};
    *p++ = 1; *p++ = 8; memcpy(p, tgtCh > 14 ? rates5 : rates2, 8); p += 8;
    if (tgtCh <= 14) { *p++ = 50; *p++ = 4; memcpy(p, ext2, 4); p += 4; }
    if (tgtRsn) {
        if (wantSae) {
            if (!sixStationRsnLen || p + sixStationRsnLen > end) return nullptr;
            memcpy(p, sixStationRsn, sixStationRsnLen);
            p += sixStationRsnLen;
        } else {
            const size_t n = mtk_rsn_ie_psk(p, tgtGroup);
            if (!n || p + n > end) return nullptr;
            p += n;
        }
    }
    if (!ht) return p;
    *p++ = 45; *p++ = 26;                       // HT Capabilities
    uint8_t *h = p;
    bzero(h, 26);
    const bool largeRx = mtkLargeRxAmsdu(isMt7927, tgtCh);
    put16(h, (largeRx ? 0x0800u : 0u) | 0x0001 | (assoc20Only ? 0 : 0x0002) | 0x000c | 0x0020 | 0x0040 | 0x0100);  // LDPC, 20/40 (d269: drop 40 when MtkAssoc20Only), SM PS off, SGI20/40, RX STBC 1
    h[2] = 0x03;                                // A-MPDU: 64 KB, no density restriction
    h[3] = 0xff; h[4] = 0xff;                   // RX MCS 0-15
    h[15] = 0x01;                               // TX MCS set defined
    p += 26;
    const bool offerEht = nextAssocPhy.selected == MtkNextAssocPhy::Auto &&
                          isMt7927 && tgtRfBand == MTK_RF_5G && heActive && apVht && !assoc20Only &&
                          mtkAssocHeCapComplete(apHe) &&
                          !(ehtBlocked && !memcmp(ehtFailedPeer, tgtBssid, 6)) &&
                          chBw == 2 && apHtPrimary == tgtCh && apVhtWidth == 1 &&
                          apVhtSeg0 == chCenter && !apVhtSeg1 && mtkEhtOperation80(beaconEht, chCenter);
    if (apVht) {
        *p++ = 191; *p++ = 12;                  // VHT Capabilities
        // VHT Supported Channel Width Set 0 covers up to 80 MHz. This driver
        // supports contiguous 160 MHz (set 1) only with the HE160 path enabled.
        const bool supports160 = !offerEht && !assoc20Only && heActive && he160On && maxBw >= 3;
        put32(p, (largeRx ? 1u : 0u) | (supports160 ? 0x04u : 0u) | 0x10 | 0x20 | 0x80 | 0x100 | (7u << 23));
        put16(p + 4, 0xfffa);                   // RX MCS 0-9, 2 streams
        put16(p + 6, 0);
        put16(p + 8, 0xfffa);                   // TX MCS 0-9, 2 streams
        put16(p + 10, 0);
        p += 12;
    }
    // 802.11ax last, because it is the newest information and the ordering in 802.11 puts the higher-PHY
    // elements after the older ones. Without it the AP answers as a VHT client and the firmware then runs a
    // VHT link no matter how many HE records we sent it beforehand. mac80211 appends only this element for a
    // STA association request (HE Operation is an AP/IBSS element), so we mirror that.
    if (heActive) {
        const bool band5 = tgtCh > 14;
        const bool advertise160 = !offerEht && mtkHeAdvertise160(he160Active, heAdv160, band5, assoc20Only);
        const bool mt7927He80 = isMt7927 && chBw == 2;
        const bool suBfee = mt7927He80 && heSuBfeeCapable && tgtRfBand == MTK_RF_5G &&
                            !assoc20Only && !advertise160 && mtkHePeerForSuBfee(apHe, false);
        p += mtkHeBuildCapIe(p, band5, MTK_HE_MCS_2SS_0_11, advertise160 ? MTK_HE_MCS_2SS_0_11 : 0,
                             assoc20Only, heAdv160, heRuMap, heNoOmi, mt7927He80, suBfee);
    }
    if (offerEht) {
        const size_t available = size_t(end - p);
        const size_t written = available >= 9 ? mtkEhtWriteStaCap80(p, available - 9) : 0;
        if (!written) return nullptr;
        p += written;
        ehtOffered = true;
    }
    static const uint8_t wmm[9] = {0xdd, 0x07, 0x00, 0x50, 0xf2, 0x02, 0x00, 0x01, 0x00};   // WMM information
    memcpy(p, wmm, 9);
    return p + 9;
}

// ---------------------------------------------------------------- join machine (tick)

void MtkWlan::mgmtHeader(uint8_t *f, uint8_t fc0) {
    bzero(f, 24);
    f[0] = fc0;
    memcpy(f + 4, tgtBssid, 6);
    memcpy(f + 10, mac, 6);
    memcpy(f + 16, tgtBssid, 6);
}

void MtkWlan::resetSae() {
    mtk_sae_clear(&saeAuth);
    mtk_zero(&oweExchange,sizeof(oweExchange));
    mtk_zero(owePmk,sizeof(owePmk)); mtk_zero(owePmkid,sizeof(owePmkid));
    oweStarted=oweKeysReady=oweReplyValid=oweReplyHasId=false;
    mtk_zero(&saeRx, sizeof(saeRx));
    saeEpoch = saeAttempt = saeUntil = saeLastTx = 0;
    assocComeback = {};
    saeConfirmQueued = false;
    sixStationRsnLen = 0;
}

// Copy the complete MPDU while the DMA slot is owned. ECC work and TX are on the join tick.
bool MtkWlan::noteSaeMgmt(const uint8_t *p, uint32_t len) {
    if (!wantSae || !p || len < 62) return false;
    const uint32_t d1 = MtkTxObserve::u32(p + 4), d2 = MtkTxObserve::u32(p + 8);
    const uint32_t off = rxFrameOffset(d1, d2);
    if (off > len - 30 || p[off] != 0xb0) return false;
    const uint8_t *f = p + off;
    const uint8_t responseChannel = tgtRfBand == MTK_RF_6G ? mtkSixRxPrimary(p[13]) : p[13];
    if ((d1 & (3u << 25)) || (d2 & ((3u << 23) | (1u << 7))) || (p[15] & 1) ||
        (int32_t)(ticks - saeUntil) >= 0 || !wantSae || switchPending || disconnectPending || saeAuth.phase == MTK_SAE_IDLE ||
        saeEpoch != att.epoch() || saeAttempt != att.attemptsStarted() ||
        responseChannel != tgtCh || !tgtCh || (f[1] & 0xc7) || (f[22] & 15) ||
        memcmp(f + 4, mac, 6) || memcmp(f + 10, tgtBssid, 6) || memcmp(f + 16, tgtBssid, 6) ||
        le16(f + 24) != 3 || (le16(f + 26) != 1 && le16(f + 26) != 2)) return true;
    // A normal raw RXD may set bit25 while HDR_TRANS bit7 remains clear.
    saeRx.add(f, len - off);
    return true;
}

void MtkWlan::sendSae(mtk_sae_step action) {
    uint8_t frame[385];
    mgmtHeader(frame, 0xb0);
    size_t n = 0;
    if (action == MTK_SAE_SEND_COMMIT || action == MTK_SAE_RESEND_BOTH) {
        n = mtk_sae_write_commit(&saeAuth, frame + 24, sizeof(frame) - 24);
        if (n && txMgmt(frame, uint32_t(n + 24), 11)) ++authTx;
    }
    if (action == MTK_SAE_SEND_CONFIRM || action == MTK_SAE_RESEND_BOTH) {
        n = mtk_sae_write_confirm(&saeAuth, frame + 24, sizeof(frame) - 24);
        if (n && txMgmt(frame, uint32_t(n + 24), 11)) { ++authTx; saeConfirmQueued = true; }
    }
    mtk_zero(frame,sizeof(frame));
    saeLastTx = ticks;
    ++joinTries;
    joinPhaseEnd = ticks + 400;
}

void MtkWlan::serviceSae() {
    if (switchPending || disconnectPending || !wantSae || saeEpoch != att.epoch() ||
        saeAttempt != att.attemptsStarted()) return;
    const bool accepted = saeAuth.phase == MTK_SAE_ACCEPTED;
    if (!accepted && (int32_t)(ticks - saeUntil) >= 0) { joinFail(MTK_JOIN_AUTH_TIMEOUT); return; }
    while (saeRx.count) {
        const auto before = saeAuth.phase;
        const auto result = saeRx.next(saeAuth, saeConfirmQueued);
        if (result == MTK_SAE_IGNORE) continue;
        if (result == MTK_SAE_REJECT) { joinFail(MTK_JOIN_AUTH_REJECT); return; }
        if (result == MTK_SAE_ACCEPT) {
            if (saeCredentials.menuMatches((const uint8_t *)tgtSsid,tgtSsidLen,tgtBssid)) saeCredentials.menu.confirmed = true;
            sixStationRsnLen = uint8_t(mtk_rsn_ie_sae_h2e(sixStationRsn, sizeof(sixStationRsn), nullptr));
            if (!sixStationRsnLen) { joinFail(MTK_JOIN_SECURITY); return; }
            joinState = 3; joinTries = 0; sendAssoc(); return;
        }
        if (accepted) {
            // Late valid confirm retries may request another Confirm, never a new association.
            if (result == MTK_SAE_SEND_CONFIRM && (int32_t)(ticks - saeUntil) < 0 &&
                ticks - saeLastTx >= 100) {
                const auto savedTries = joinTries;
                const auto savedDeadline = joinPhaseEnd;
                sendSae(result);
                joinTries = savedTries; joinPhaseEnd = savedDeadline;
            }
            continue;
        }
        if (before != saeAuth.phase) joinTries = 0; // a genuine Commit starts the Confirm budget
        if (joinTries < JOIN_TRIES) sendSae(result);
    }
    if (!accepted && (int32_t)(ticks - joinPhaseEnd) >= 0) {
        if (joinTries >= JOIN_TRIES) { joinFail(MTK_JOIN_AUTH_TIMEOUT); return; }
        sendSae(saeAuth.phase == MTK_SAE_COMMITTED ? MTK_SAE_SEND_COMMIT : MTK_SAE_SEND_CONFIRM);
    }
}

// Open-system authentication: algorithm 0, transaction 1. The response is caught by noteMgmt (wantFc 0xb0).
void MtkWlan::sendAuth() {
    if (tgtRfBand == MTK_RF_6G && wantOwe) {
        if (!saeBeacon.owe || !sixPowerVerified || !sixRadioReady()) { joinFail(MTK_JOIN_SECURITY); return; }
        saeEpoch=att.epoch(); saeAttempt=att.attemptsStarted();
        setProperty("MtkSixOwe","open-system auth");
    } else if (wantSae) {
        const auto *entry = wantSae ? saeCredentials.findFor(wantSsid, wantSsidLen, tgtBssid) : nullptr;
        if (!entry || !saeBeacon.rsneLen || !saeBeacon.rsnxeLen || entry->len != tgtSsidLen || memcmp(entry->ssid, tgtSsid, entry->len) ||
            mtk_sae_begin(&saeAuth, entry->pt, mac, tgtBssid, secRandom, this)) {
            joinFail(MTK_JOIN_SECURITY); return;
        }
        saeEpoch = att.epoch(); saeAttempt = att.attemptsStarted();
        saeUntil = ticks + 4000;
        sendSae(MTK_SAE_SEND_COMMIT);
        return;
    }
    uint8_t f[30];
    mgmtHeader(f, 0xb0);
    put16(f + 24, 0); put16(f + 26, 1); put16(f + 28, 0);
    mgmtLen = 0;
    wantFc = 0xb0;
    markSerStage(MtkSerFirst::AuthSubmitting);
    if (txMgmt(f, 30, 11)) {
        markSerStage(MtkSerFirst::AuthQueued);
        ++authTx;
        if (tgtRfBand==MTK_RF_6G && wantOwe) markSixRxPhase(MtkSixRxPhases::SentAuth);
    }
    joinTries++;
    joinPhaseEnd = ticks + JOIN_PHASE_TICKS;
}

// Association request (HT/VHT + WMM on the first pass when the AP offers HT, legacy on the second)
void MtkWlan::sendAssoc() {
    uint8_t f[320];
    mgmtHeader(f, 0x00);
    oweReplyValid=oweReplyHasId=false;
    bool offered = false;
    uint8_t *p = assocIes(f + 24, joinHtPass, offered);
    if (!p) { joinFail(MTK_JOIN_SECURITY); return; }
    assocLen = (uint16_t)(p - f);                   // d100: exact bytes that go on the air
    if (assocLen > sizeof(assocHex)) assocLen = sizeof(assocHex);
    memcpy(assocHex, f, assocLen);
    mgmtLen = 0;
    wantFc = 0x10;
    const bool queued = txMgmt(f, (uint32_t)(p - f), 0);
    ehtRequested = queued && offered;
    sixLargeRxMpdu = tgtRfBand == MTK_RF_6G && ehtRequested && he160Active;
    setNum("MtkEhtRequested", ehtRequested);
    if (queued) {
        if (nextAssocPhy.pending) {
            nextAssocPhy.submitted();
            setNum("MtkNextAssocPhyLimit", 0);
        }
        assocTx++;
        // INTEGRATED d67: schema-2 request mode. Queueing only (txMgmt succeeded), never AP acceptance; the last
        // request of the attempt wins, so a legacy retry after a failed HE request is what the record shows.
        att.assocRequestQueued(ticks, joinHtPass, heActive, he160Active);
    }
    joinTries++;
    joinPhaseEnd = ticks + JOIN_PHASE_TICKS;
}

// Start joining the cached BSS idx: copy it into tgt*, prepare the firmware records, ask for the channel
bool MtkWlan::joinStart(int idx) {
    if (idx < 0 || idx >= nBss || fwDead || joinState != 0) return false;
    txAmsduGrant.association(false);
    const MtkBss &b = bss[idx];
    sixPowerLimit = -128;
    sixSku.active = false;
    if (b.rfBand == MTK_RF_6G) {
        if (!wantActive || wantSsidLen != b.ssidLen || memcmp(wantSsid,b.ssid,wantSsidLen) ||
            !bssJoinable(b,true)) return false;
        if (b.saeBeacon.owe) {
            if (!wantOwe || wantSae || wantHasPmk || memcmp(wantBssid,b.bssid,6)) return false;
        } else if (!wantSae || !saeCredentials.findFor(wantSsid,wantSsidLen,b.bssid)) return false;
        uint8_t peer[6];
        memcpy(peer, b.bssid, sizeof(peer));
        const uint8_t primary = b.ch;
        const auto generation = sixScan.scans;
        const int rc = prepareSixPower(idx);
        setNum("MtkSixPowerRc", (uint32_t)rc);
        char note[152];
        snprintf(note, sizeof(note), "attempt %llu scan %u bssid %02x:%02x:%02x:%02x:%02x:%02x primary %u rc %d",
                 (unsigned long long)++sixPowerAttempts, unsigned(generation), peer[0], peer[1], peer[2], peer[3],
                 peer[4], peer[5], unsigned(primary), rc);
        setProperty("MtkSixPowerAttempt", note);
        if (rc) {
            // No ROC or station record exists yet. The previous AP still owns tgtBssid.
            // Notify the actual requester and apply the normal per-join retry backoff.
            cmResult(MTK_JOIN_FW_CONFIG, peer);
            return false;
        }
    } else if (wantSae) {
        if (!wantActive || (b.akm & MTK_AKM_SAE) == 0 || b.saeBeacon.profileError ||
            !b.saeBeacon.rsneLen || !b.saeBeacon.rsnxeLen || !saeCredentials.findFor(wantSsid,wantSsidLen,b.bssid) ||
            memcmp(wantBssid,b.bssid,6)) return false;
    } else if (wantHasPmk) {
        if (!wantActive || (b.akm & MTK_AKM_PSK) == 0 || (b.flags & MTK_BSS_MFPR)) return false;
    }
    beaconPm.reset();
    resetSae();
    memcpy(tgtBssid, b.bssid, 6);
    tgtCh = b.ch;
    tgtRfBand = b.rfBand;
    nextAssocPhy.begin(tgtRfBand == MTK_RF_5G ? ehtPeerKey(tgtBssid) : 0);
    setNum("MtkJoinPhyLimit", nextAssocPhy.selected);
    beaconEht = b.eht;
    replyEht = {};
    ehtActive = ehtRequested = false;
    sixLargeRxMpdu = false;
    setNum("MtkEhtBeaconCap", beaconEht.capValid);
    setNum("MtkEhtBeaconOp", beaconEht.opLen);
    setNum("MtkEhtActive", 0);
    setNum("MtkEhtRequested", 0);
    saeBeacon = b.saeBeacon;
    sixStationRsnLen = 0;
    tgtCap = b.cap;
    tgtBcnInt = b.bcnInt;
    tgtDtimPeriod = b.dtimPeriod;
    tgtRssi = b.rssi;
    tgtSsidLen = b.ssidLen;
    memcpy(tgtSsid, b.ssid, sizeof(tgtSsid));
    tgtIeLen = b.ieLen > sizeof(tgtIe) ? (uint32_t)sizeof(tgtIe) : b.ieLen;
    memcpy(tgtIe, b.ie, tgtIeLen);
    tgtRsn = b.sec == MTK_SEC_RSN;
    tgtGroup = b.group;
    tgtRsnIeLen = 0;
    for (const uint8_t *ie = tgtIe, *end = tgtIe + tgtIeLen; ie + 2 <= end && ie + 2 + ie[1] <= end; ie += 2 + ie[1])
        if (ie[0] == 48 && (uint32_t)ie[1] + 2 <= sizeof(tgtRsnIe)) { tgtRsnIeLen = (uint16_t)(ie[1] + 2); memcpy(tgtRsnIe, ie, tgtRsnIeLen); break; }
    secCipher = CIPHER_NONE;                     // the association runs with the open values; the keys change it
    // MT7927: the station vif is bound to a hardware band by DEV_INFO / BSS_INFO, so a 5 GHz target has to move it to
    // band 1 before this join's BSS and STA records are written. Without the move the firmware keeps the vif on band 0
    // and the whole sequence up to the association runs on the 2.4 GHz band (Linux mt7927_reconfig_band and the band_idx
    // handling of mt7925_mcu_ow.c 1441-1520 / mt7925_main.c 2214). Band 0 is a no-op unless an earlier join left the vif
    // on band 1, and with DBDC off or on a non-MT7927 chip the call returns immediately: the 2.4 GHz path is unchanged.
    mgmtCensus = MtkMgmtRxCensus{};
    irqRx5AtJoin = __atomic_load_n(&irqRx5Count, __ATOMIC_RELAXED);
    mgmtCensusUntil = isMt7927 ? ioNowMs() + 30000 : 0;
    joinBand = tgtRfBand == MTK_RF_6G ? 1 : bandOfCh(tgtCh);
    if (isMt7927) mt7927Band(joinBand);
    if (tgtRfBand == MTK_RF_6G && !sixRadioReady()) return false;
    // #1103: the retry budget belongs to one incident. A join that starts well after the last retry (a later channel
    // move, a user re-join) gets a fresh one, so an old timeout can never use up the budget of a new attempt.
    if (ticks - secRetryAt > 3000) secRetries = 0;
    tgtFound = true;
    memcpy(cmLastBssid, tgtBssid, 6);
    htActive = vhtActive = false;
    // A prior association may have reused this WCID with a different peer.
    baSsnLiveValid = false;
    baSsnLive = 0;
    txBaRequests = 0;
    if (tgtRfBand == MTK_RF_6G) {
        txBaWin = 0;
        sixTxBaCeiling = sixTxBaOffered = 16;
    }
    txBaNextTick = ticks;
    baTxStatus = 0xffff;
    if (heLadderOn || heLadderPending) setHeLadder(false);
    dataRateSamples = 0;
    dataRateWord = 0;
    dataRateBw = 0;
    aid = 0;
    wantFc = 0;
    mgmtLen = 0;
    ipHomeEpoch = 0;
    ipHomeLocal = 0;
    ipHomeDone = ipHomePending = ipHomeWide = false;
    parseAp();
    // 802.11ax: only when the switch is on, the AP really advertises HE Capabilities, and the association is a
    // protected (HT) one. Everything below that looks at heActive is therefore inert on a default boot.
    if (tgtRfBand == MTK_RF_6G) {
        apHt = apVht = false;
        apHe = b.sixHe;
        apHeMcs80 = mtkHePeerMap(apHe.capBody, apHe.capLen, 18);
        apNss = mtkHeMaxMcs(apHeMcs80, 2) && mtkHeMaxMcs(mtkHePeerMap(apHe.capBody, apHe.capLen, 20), 2) ? 2 : 1;
        const uint8_t limit = mtkSixWidthLimit(assoc20Only, maxBw, he160On, sixHe160On);
        chBw = mtkSixWidth(b.sixOperation, apHe, limit, limit == 3);
        chCenter = mtkSixCenter(tgtCh, chBw);
        heReason = !heOn ? MTK_HE_OFF_SWITCH :
                   (!apHe.sixBandCapSeen || !mtkAssocHeCapComplete(apHe)) ? MTK_HE_OFF_NO_CAP : MTK_HE_ON;
    } else {
        heReason = mtkHeReason(heOn, apHe.capSeen, apHe.capLen, htOn, apHt);
    }
    // LANE A: what the inputs allowed, before the alternation below rewrites heReason. The selected reason is
    // passed separately, so "eligible but not selected" stays readable after the fact.
    const uint8_t heElig = heReason;
    if (nextAssocPhy.selected == MtkNextAssocPhy::Ac && heReason == MTK_HE_ON)
        heReason = MTK_HE_OFF_SWITCH;
    // Alternate: odd attempts run HE, even ones do not. A failed HE attempt therefore costs one retry, not the
    // session, and the retry doubles as the control arm of an A/B that needs no extra reboot.
    ++heAttempts;
    // LANE A: the previous attempt is described by att (src/MtkAttempt.hpp) and published by publishAttempt(),
    // not snapshotted here: at this point secReset() has already cleared supp, so d66 read a structurally zero M1
    // and a sticky lastHsReason. hePrevHe = 1 was a literal, not an observation.
    // d73: only when the A/B experiment is explicitly enabled (mtkheab=1). Default keeps HE on every eligible
    // association, which is what a user expects from a Wi-Fi 6 driver.
    if (tgtRfBand != MTK_RF_6G && heAbOn && heReason == MTK_HE_ON && !mtkHeAttemptOn(heAttempts)) heReason = MTK_HE_OFF_FALLBACK;
    heActive = heReason == MTK_HE_ON;
    setNum("MtkHeAttempts", heAttempts);
    setNum("MtkHeFallback", heReason == MTK_HE_OFF_FALLBACK ? 1 : 0);
    setNum("MtkHeActive", heActive ? 1 : 0);

    he160Active = heActive && chBw == 3 && (tgtRfBand == MTK_RF_6G || he160On);
    setNum("MtkHe160Active", he160Active ? 1 : 0);
    // LANE A: the attempt starts here, after eligibility, parity, heActive and he160Active are all decided.
    att.start(ticks, joinBand, tgtCh, chBw, tgtRsn, heElig, heReason, he160Active);
    markSerStage(MtkSerFirst::Setup);
    // Published here, not at the end of a successful join: when HE is the reason an association fails, the boot that
    // needs the reason most is exactly the one that never reaches the success path.
    setNum("MtkHeReason", heReason);
    char shown[33];
    safeSsid(tgtSsid, tgtSsidLen, shown);
    setProperty("MtkTargetSsid", shown);
    const char *security = wantOwe ? "owe" : wantSae ? "wpa3-sae" : tgtRsn ? "wpa2" : "open";
    // one-shot target record: band, channel, BSSID and SSID of the attempt, so a later failure can be read off alone
    char tg[128];
    snprintf(tg, sizeof(tg), "band %u ch %u bssid %02x:%02x:%02x:%02x:%02x:%02x ssid \"%s\" %s rssi %d", joinBand, tgtCh,
             tgtBssid[0], tgtBssid[1], tgtBssid[2], tgtBssid[3], tgtBssid[4], tgtBssid[5], shown, security,
             tgtRssi);
    setProperty("MtkW5Target", tg);
    const bool six = tgtRfBand == MTK_RF_6G;
    if (six && wantOwe) {
        sixRxPhases.begin(att.epoch(),att.attemptsStarted(),tgtCh,tgtBssid,b.lastSixScanBeacon);
        markSixRxPhase(MtkSixRxPhases::Setup);
    }
    if (six) {
        // A missing RESULT can follow a write that reached the firmware. Give
        // normal teardown ownership of this BSS/WCID before the first write.
        joinState = 1;
        joinTries = 0;
        ++joins;
    }
    hwPrep();
    setNum("MtkW5ApRates", (uint32_t)apSupp << 8 | apBasic);
    const int bssAdd = bssInfo(false);
    setNum("MtkW5BssAdd", (uint32_t)bssAdd);
    if (six && bssAdd) { joinFail(MTK_JOIN_FW_CONFIG, "MtkW5BssAdd", bssAdd); return false; }
    if (six && (deauthPending || switchPending || disconnectPending)) return false;
    // The channel-context update addresses this BSS. Submit the active, disconnected
    // BSS record first, as mt7927_reconfig_band() does before using the new context.
    if (isMt7927 && (six || tgtCh > 14)) {
        const int preRlm = setChannelContext(preRlmWide, six);
        setNum("MtkW5PreRlm", (uint32_t)preRlm);
        if (six && preRlm) { joinFail(MTK_JOIN_FW_CONFIG, "MtkW5PreRlm", preRlm); return false; }
        if (six && (deauthPending || switchPending || disconnectPending)) return false;
    }
    const int staAdd = staRec(0, true, 0);
    setNum("MtkW5StaNone", (uint32_t)staAdd);
    if (six && staAdd) { joinFail(MTK_JOIN_FW_CONFIG, "MtkW5StaNone", staAdd); return false; }
    if (six && (deauthPending || switchPending || disconnectPending)) return false;
    // d217: the join park stays the plain 20 MHz dwell it was in d212. The wide-park experiments
    // (d211 re-arm, d213/d215 pre-association 80 MHz) each broke association, so nothing here asks
    // for a width; the park keeps only its channel and band.
    rocParkBw = 0;
    rocParkCenter = 0;
    setNum("MtkW5ParkBw", 0);
    if (six) markSerStage(MtkSerFirst::WaitingGrant);
    if (six && wantOwe) markSixRxPhase(MtkSixRxPhases::WaitingGrant);
    setNum("MtkW5Roc", (uint32_t)roc(true));
    if (ipHomeEnabled && isMt7927 && tgtRsn && tgtCh > 14) {
        // Capture the actual JOIN request. HE and the primary pair can still be
        // refined by the association response; validate them at the handoff.
        ipHomeEpoch = joinParkGrant.epoch;
        const auto &req = joinParkGrant.lastRequest;
        ipHomeDone = !ipHomeEpoch || req.epoch != ipHomeEpoch || req.token != joinRocTok ||
                     req.primary != tgtCh || req.width || req.sco || req.center != tgtCh;
        traceIpHome(ipHomeDone ? MtkIpHomeStage::StaleGrant : MtkIpHomeStage::Armed);
    }
    rocHeld = true;
    joinHtPass = htOn && apHt;
    joinTries = 0;
    joinState = 1;
    joinDeadline = ticks + JOIN_ROC_TICKS;
    if (!six) ++joins;
    char t[112];
    snprintf(t, sizeof(t), "W5 joining %s (ch %u, band %u, %s, rssi %d)", shown, tgtCh, joinBand, security,
             tgtRssi);
    step(t);
    return true;
}

// One step of the join per tick. Every state has a deadline; auth and assoc resend up to JOIN_TRIES times.
void MtkWlan::joinService() {
    if (saeAuth.phase == MTK_SAE_ACCEPTED && saeRx.count) serviceSae();
    switch (joinState) {
    case 1:                                     // waiting for the channel (ROC grant event 0x27)
        if (rocGrant) {
            if (rocStatus != 0) {
                if (tgtRfBand == MTK_RF_6G) sixSkuOutcome("JOIN grant denied",-16);
                joinFail(MTK_JOIN_ROC); return;
            }
            if (tgtRfBand == MTK_RF_6G) {
                if (!wantOwe || !sixCnm.table.waiting || !sixPowerVerified ||
                    sixCnm.grant != joinParkGrant.epoch) {
                    const int rc = verifySixPower();
                    if (rc == 1) return;  // Continue submission/readback on this same JOIN grant.
                    if (rc) { joinFail(MTK_JOIN_ROC); return; }
                }
                if (wantOwe && sixPowerVerified) markSixRxPhase(MtkSixRxPhases::PowerReady);
                if (wantOwe && waitForSixCnm()) return;
                if (!ownsSixSkuGrant()) { joinFail(MTK_JOIN_ROC); return; }
            }
            joinState = 2;
            joinTries = 0;
            sendAuth();
            return;
        }
        if ((int32_t)(ticks - joinDeadline) >= 0) {
            if (tgtRfBand == MTK_RF_6G) sixSkuOutcome("JOIN grant timeout",-12);
            joinFail(MTK_JOIN_ROC);
        }
        return;
    case 2: {                                   // authentication
        if (wantSae) { serviceSae(); return; }
        if (mgmtLen || (joinTries >= JOIN_TRIES && (int32_t)(ticks - joinPhaseEnd) >= 0))
        {
            if (sixRxPhases.active) publishSixRxPhases(mgmtLen ? "auth-reply" : "auth-timeout");
            sampleAuthQueues(mgmtLen != 0);
        }
        if (mgmtLen) {
            uint16_t alg = le16(mgmt + 24), seq = le16(mgmt + 26), st = le16(mgmt + 28);
            mgmtLen = 0;
            wantFc = 0;
            setNum("MtkW5AuthResp", (uint32_t)alg << 16 | (uint32_t)seq << 8 | st);
            if (alg == 0 && seq == 2 && st == 0) {
                if (tgtRfBand==MTK_RF_6G) {
                    if (!wantOwe || saeEpoch!=att.epoch() || saeAttempt!=att.attemptsStarted() ||
                        !sixPowerVerified || !sixRadioReady() || mtk_owe_begin(&oweExchange,secRandom,this)) {
                        joinFail(MTK_JOIN_SECURITY); return;
                    }
                    sixStationRsnLen=uint8_t(mtk_owe_rsne(sixStationRsn,sizeof(sixStationRsn)));
                    if (!sixStationRsnLen) { joinFail(MTK_JOIN_SECURITY); return; }
                    oweStarted=true;
                    setProperty("MtkSixOwe","association group 19");
                }
                joinState = 3; joinTries = 0; sendAssoc();
            }
            else joinFail(MTK_JOIN_AUTH_REJECT);
            return;
        }
        if ((int32_t)(ticks - joinPhaseEnd) >= 0) {
            if (joinTries < JOIN_TRIES) sendAuth();
            else joinFail(MTK_JOIN_AUTH_TIMEOUT);
        }
        return;
    }
    case 3: {                                   // association
        const auto retryHeAfterEht = [this](uint32_t reason) {
            ehtBlocked = true;
            memcpy(ehtFailedPeer, tgtBssid, 6);
            setNum("MtkEhtBlocked", 1);
            setNum("MtkEhtLastAssocFailure", reason);
            joinTries = 0;
            sendAssoc();
        };
        if (mgmtLen) {
            uint16_t st = le16(mgmt + 26), a = (uint16_t)(le16(mgmt + 28) & 0x3fff);
            assocRespLen = mgmtLen > sizeof(assocRespHex) ? (uint16_t)sizeof(assocRespHex) : mgmtLen;
            memcpy(assocRespHex, mgmt, assocRespLen);        // d102: exact bytes of the AP's association response
            mgmtLen = 0;
            wantFc = 0;
            if (joinHtPass) setNum("MtkW8AssocHtStatus", st);
            setNum("MtkW5AssocStatus", st);
            if (st == MtkAssocComeback::temporaryRejection &&
                (tgtRfBand == MTK_RF_6G || fiveSaeAssocComeback())) {
                if (!assocComeback.waiting || joinTries >= JOIN_TRIES) joinFail(MTK_JOIN_ASSOC_REJECT);
                else if (tgtRfBand == MTK_RF_5G) setNum("MtkFiveAssocComebackAtMs", assocComeback.retryAt, 64);
                return;
            }
            if (st) {
                if (ehtRequested) {
                    retryHeAfterEht(st);
                    return;
                }
                if (mtkAssocNext(true, st, joinHtPass, joinTries, (uint32_t)JOIN_TRIES) == MTK_ASSOC_LEGACY) {
                    // The retry is a legacy association. Clear the HE state before anything can program the BSS,
                    // display the mode or publish MtkHeActive/MtkHe160Active, so all four agree with the frame.
                    mtkLegacyRetry(&joinHtPass, &heActive, &he160Active);
                    setNum("MtkHeActive", 0);
                    setNum("MtkHe160Active", 0);
                    joinTries = 0;
                    sendAssoc();                              // legacy retry: no HT/VHT/HE element
                    return;
                }
                joinFail(MTK_JOIN_ASSOC_REJECT);
                return;
            }
            if (wantOwe && tgtRfBand==MTK_RF_6G && !oweReplyValid) {
                setProperty("MtkSixOwe","invalid association RSNE or DH");
                joinFail(MTK_JOIN_SECURITY); return;
            }
            aid = a;
            applyAssocPeer();
            if (ehtRequested && !ehtActive) {
                // Reconfirm the HE-only association before programming the station record.
                // The AP may have accepted our EHT request with incompatible parameters.
                retryHeAfterEht(0x10000);
                return;
            }
            if (tgtRfBand == MTK_RF_6G && !heActive) { joinFail(MTK_JOIN_ASSOC_REJECT); return; }
            if (tgtRfBand==MTK_RF_6G && wantOwe) {
                if (!oweStarted || mtk_owe_finish(&oweExchange,oweReplyDh,sizeof(oweReplyDh),owePmk,owePmkid) ||
                    (oweReplyHasId && !mtk_ct_equal(oweReplyId,owePmkid,sizeof(oweReplyId)))) {
                    setProperty("MtkSixOwe","DH or PMKID rejected");
                    joinFail(MTK_JOIN_SECURITY); return;
                }
                oweStarted=false; oweKeysReady=true;
                setProperty("MtkSixOwe","association keys derived");
            }
            setNum("MtkW8NegoVht", vhtActive ? 1 : 0);
            setNum("MtkW5Aid", aid);
            setNum("MtkW5AuthTx", authTx);
            setNum("MtkW5AssocTx", assocTx);
            {   // d102: publish the AP's own association response bytes
                char hx[sizeof(assocRespHex) * 2 + 1];
                for (unsigned i = 0; i < assocRespLen; ++i) snprintf(hx + i * 2, 3, "%02x", assocRespHex[i]);
                hx[assocRespLen * 2] = 0;
                setProperty("MtkW5AssocRespHex", hx);
                setNum("MtkW5AssocRespLen", assocRespLen);
            }
            {
                static const char *bwName[4] = {"20", "40", "80", "160"};
                char mode[64];
                // 20 << chBw rather than a chain of comparisons: the old form silently reported 80 for a 160 MHz
                // link, which is exactly the case we now need to be able to read back.
                const bool negotiated = htActive || (heActive && tgtRfBand == MTK_RF_6G);
                snprintf(mode, sizeof(mode), "%s, %u MHz, %u stream%s",
                         ehtActive ? "EHT" : mtkJoinModeName(heActive, vhtActive, htActive),
                         negotiated ? (unsigned)(20u << chBw) : 20u, negotiated ? apNss : 1,
                         negotiated && apNss > 1 ? "s" : "");
                setProperty("MtkW8Mode", mode);
                char ap[96];
                snprintf(ap, sizeof(ap), "ht %d cap %04x ampdu %02x mcs %02x%02x op %02x vht %d cap %08x rx %04x tx %04x bw %s ctr %u",
                         apHt, apHtCap, apAmpdu, apRxMcs[0], apRxMcs[1], apHtOp, apVht, apVhtCap, apVhtRx, apVhtTx, bwName[chBw], chCenter);
                setProperty("MtkW8Ap", ap);
                {   // d100: our own association request bytes, for the capability-intersection review
                    char hx[sizeof(assocHex) * 2 + 1];
                    for (unsigned i = 0; i < assocLen; ++i) snprintf(hx + i * 2, 3, "%02x", assocHex[i]);
                    hx[assocLen * 2] = 0;
                    setProperty("MtkW5AssocHex", hx);
                    setNum("MtkW5AssocLen", assocLen);
                }
                {   // d99: the AP's own VHT Operation element, plus the width it encodes
                    // 802.11ac VHT Operation width: 0 = 20/40 (see HT Operation), 1 = 80, 2 = 160, 3 = 80+80
                    const char *w = apVhtWidth == 1 ? "80" : apVhtWidth == 2 ? "160" :
                                    apVhtWidth == 3 ? "80+80" : "20/40";
                    char raw[64];
                    snprintf(raw, sizeof(raw), "width %u seg0 %u seg1 %u (%s)", apVhtWidth, apVhtSeg0, apVhtSeg1, w);
                    setProperty("MtkW8VhtOpRaw", raw);
                    setNum("MtkW8VhtWidth", apVhtWidth);
                    setNum("MtkW8HtOpRaw", apHtOp);
                }
                {
                    char he[128];
                    snprintf(he, sizeof(he), "on %d active %d bw160 %d ap_map %04x ap_mcs %u ours %04x",
                             heOn ? 1 : 0, heActive ? 1 : 0, he160Active ? 1 : 0, apHeMcs80,
                             heActive ? mtkHeMaxMcs(apHeMcs80, apNss) : 0, (unsigned)MTK_HE_MCS_2SS_0_11);
                    setProperty("MtkW8HeLink", he);
                }
                // 802.11ax: the AP's own bytes, so the next boot can say whether this AP is even an HE AP before any
                // code starts acting on a decoded field. Empty string = the AP sent neither element.
                {
                    char he[3 * MTK_HE_CAP_MAX + 1];
                    uint32_t k = 0;
                    for (uint32_t i = 0; i < apHe.capLen; i++) k += snprintf(he + k, sizeof(he) - k, "%02x", apHe.capBody[i]);
                    he[k] = 0;
                    setProperty("MtkW8He", he);
                    setNum("MtkW8HeOn", apHe.capSeen ? 1 : 0);
                    // 0xffffffff = the AP sent no HE Capabilities at all, so "no 0.8 us GI" would be a claim about
                    // an element we never saw. 1/0 otherwise.
                    setNum("MtkW8HeGi", apHe.capSeen ? (mtkHePeerGi080(apHe) ? 1u : 0u) : 0xffffffffu);
                    setNum("MtkW8HeCapLen", apHe.capLen);
                    char ho[3 * MTK_HE_OP_MAX + 1];
                    k = 0;
                    for (uint32_t i = 0; i < apHe.opLen; i++) k += snprintf(ho + k, sizeof(ho) - k, "%02x", apHe.opBody[i]);
                    ho[k] = 0;
                    setProperty("MtkW8HeOp", ho);
                    setNum("MtkW8HeOpLen", apHe.opLen);
                }
            }
            const int bssRc = bssInfo(true);
            setNum("MtkW5BssUp", (uint32_t)bssRc);
            if (tgtRfBand == MTK_RF_6G) {
                if (bssRc) { joinFail(MTK_JOIN_FW_CONFIG, "MtkW5BssUp", bssRc); return; }
                if (deauthPending || switchPending || disconnectPending) return;
            }
            if (ehtActive && bssRc) { joinFail(MTK_JOIN_EHT_FIRMWARE); return; }
            programRxFilters(false, true);       // BSS setup precedes authorization
            setNum("MtkBssColor", apBssColorSent ? apBssColor : 0xffffffffu);
            // d173 (S5): clear the WTBL admission counters right before the ASSOC record, like Linux
            // mt7925 main.c:1231-1232 does at association; stale ADM state would throttle the firmware TX.
            rmw(WTBL_UPDATE, 0xfff | (1u << 14), AP_WCID | (1u << 14));
            pollMsec(WTBL_UPDATE, 1u << 31, 0, 50, 1);
            {   // d176: publish the exact RA inputs the FW sees, so the "legacy-only ladder" can be traced
                char rd[160]; int k = 0;
                k += snprintf(rd + k, sizeof(rd) - k, "mcs ");
                for (int i = 0; i < 10; i++) k += snprintf(rd + k, sizeof(rd) - k, "%02x", apRxMcs[i]);
                k += snprintf(rd + k, sizeof(rd) - k, " vhtRx %04x vhtTx %04x htCap %04x vhtCap %08x nss %u he %d",
                             apVhtRx, apVhtTx, apHtCap, apVhtCap, apNss, apHe.capLen);
                setProperty("MtkRaInputs", rd);
            }
            txAmsduGrant.association(isMt7927 && txBaOn && staBaOffloadOn && baAmpduOn && heActive &&
                                    mtkAssocHeCapComplete(apHe) && (apHe.capBody[5] & MTK_HE_CAP_MAC4_AMSDU_IN_AMPDU));
            const int staRc = staRec(2, staNewOn, aid);
            setNum("MtkW5StaAssoc", (uint32_t)staRc);
            if (tgtRfBand == MTK_RF_6G) {
                if (staRc) { joinFail(MTK_JOIN_FW_CONFIG, "MtkW5StaAssoc", staRc); return; }
                if (deauthPending || switchPending || disconnectPending) return;
            }
            if (ehtActive && staRc) { joinFail(MTK_JOIN_EHT_FIRMWARE); return; }
            // #1103 (openwrt/mt76#1103): right after a channel move the firmware silently drops the first frame it is
            // asked to transmit. Burn that frame on a null-data keepalive with TX status, so the victim is not the EAPOL
            // message 2 of the 4-way handshake, which would time out and end in a deauth with reason 15.
            if (isMt7927 && tgtRsn) keepalive(true);
            if (!tgtRsn) { roc(false); rocHeld = false; }   // WPA2: joinUp releases it (mt76 fddc43d)
            linkUp = true;
            joinedOnce = true;
            lastTxTick = ticks;
            if (staReapplyOn) staReapplyAt = ticks + 2000;   // d85: one-shot re-apply, ~2 s after association
            if (tgtRsn) {
                if (wantSae || (tgtRfBand == MTK_RF_6G && wantOwe)) {
                    if (!secStartSae()) { joinFail(MTK_JOIN_SECURITY); return; }
                } else secStart();
                att.secStart(ticks);
                joinState = 4;
                joinDeadline = ticks + JOIN_HANDSHAKE_TICKS;
                step("W5 associated, 4-way handshake");
            } else {
                joinUp();
            }
            return;
        }
        if (assocComeback.waiting) {
            const uint64_t now = ioNowMs();
            if (disconnectPending || switchPending || deauthPending) return;
            const bool six = tgtRfBand == MTK_RF_6G;
            const bool compatible = six ?
                ((wantSae && saeAuth.phase == MTK_SAE_ACCEPTED) || (wantOwe && oweStarted)) &&
                saeEpoch == att.epoch() && saeAttempt == att.attemptsStarted() &&
                sixPowerVerified && sixRadioReady() && assocComeback.retryAt < sixPowerUntil :
                fiveSaeAssocComeback() && rocHeld && !joinRocPending &&
                assocComeback.grantEpoch == joinParkGrant.epoch;
            if (!compatible || joinParkGrant.rfBand != tgtRfBand ||
                !joinParkGrant.active(now, joinRocTok, tgtCh, tgtBssid) ||
                assocComeback.retryAt >= joinParkGrant.deadline) {
                joinFail(MTK_JOIN_ROC);
                return;
            }
            if (now >= assocComeback.retryAt) {
                assocComeback = {};
                const uint32_t previousTx = assocTx;
                sendAssoc();
                if (!six && assocTx != previousTx) {
                    if (ehtRequested)
                        assocComeback.holdFiveResponse(ioNowMs(), joinParkGrant.epoch, joinParkGrant.deadline);
                    setNum("MtkFiveAssocComebackRetryMs", now, 64);
                }
            }
            return;
        }
        // A 5 GHz AP can accept the comeback retry after the ordinary EHT
        // timer has expired. Keep listening for that reply before replacing
        // the request with HE and starting a second exchange on the AP.
        if (assocComeback.responseUntil && ehtRequested && fiveSaeAssocComeback() && rocHeld && !joinRocPending) {
            const uint64_t now = ioNowMs();
            if (assocComeback.awaitingFiveResponse(now, joinParkGrant.epoch) &&
                joinParkGrant.active(now, joinRocTok, tgtCh, tgtBssid)) return;
        }
        if ((int32_t)(ticks - joinPhaseEnd) >= 0) {
            if (ehtRequested) {
                retryHeAfterEht(0x10001);
                return;
            }
            switch (mtkAssocNext(false, 0, joinHtPass, joinTries, (uint32_t)JOIN_TRIES)) {
            case MTK_ASSOC_RESEND:
                sendAssoc();
                break;
            case MTK_ASSOC_LEGACY:
                // No answer to the HT request: the last retry is legacy, exactly like the reject branch above.
                mtkLegacyRetry(&joinHtPass, &heActive, &he160Active);
                setNum("MtkHeActive", 0);
                setNum("MtkHe160Active", 0);
                joinTries = 0;
                sendAssoc();
                break;
            default:
                joinFail(MTK_JOIN_ASSOC_TIMEOUT);
                break;
            }
        }
        return;
    }
    case 4:                                     // 4-way handshake: secService drives it, this is the deadline
        if ((int32_t)(ticks - joinDeadline) >= 0) joinFail(supp.m2 ? MTK_JOIN_WRONG_KEY : MTK_JOIN_HANDSHAKE_TIMEOUT);
        return;
    default:
        return;
    }
}

// The port is open: tell the front end and the manager
void MtkWlan::joinUp() {
    const bool six = tgtRfBand == MTK_RF_6G;
    if (six) {
        // These two context writes can dispatch RX. Keep the port closed until
        // both matching MCU results arrive and this association still owns it.
        const int bssRc = bssInfo(true);
        setNum("MtkW5ChctxRc", (uint32_t)bssRc);
        if (bssRc) { joinFail(MTK_JOIN_FW_CONFIG, "MtkW5ChctxRc", bssRc); return; }
        if (deauthPending || switchPending || disconnectPending) return;
        const int rlmRc = setChannelContext();
        setNum("MtkW5ChctxRlm", (uint32_t)rlmRc);
        if (rlmRc) { joinFail(MTK_JOIN_FW_CONFIG, "MtkW5ChctxRlm", rlmRc); return; }
        if (deauthPending || switchPending || disconnectPending) return;
    }
    // Freeze the successful attempt only after the required firmware writes.
    att.endUp(ticks, joinState, MTK_JOIN_OK, attCounts());
    // All associations reuse AP_WCID. Reports already received, including
    // those from the handshake, cannot describe traffic on this authorized port.
    txsRateAvailable = false;
    dataRateSamples = 0;
    // held across the 4-way handshake: releasing it right after association made the chip miss message 3
    if (rocHeld && !(isMt7927 && tgtCh > 14)) { roc(false); rocHeld = false; }
    if (isMt7927 && tgtCh > 14) lastRocArm = ticks;
    // d251 (issue112/width): release the 5 GHz join ROC park right after the port opens and let the BSS RLM hold the
    // channel. The old "the park is what keeps band-1 RX alive" observation predates the RLM encoding fixes (d228/d234,
    // Linux CMD_CBW codes), and the 20 MHz park is exactly what caps every wide PPDU decode at FCS_ERR (d250 dump:
    // the AP's 160 MHz probes all arrive as bad frames). d184 stays armed as the safety net: if band-1 RX really does
    // go silent, the park is restored within 10 s and MtkParkRestores records it.
    if (parklessOn && rocHeld && isMt7927 && tgtCh > 14) { roc(false); rocHeld = false; }
    portOpen = true;
    // Measure the optional 5 GHz release delay from this authorization, even when the work loop was busy.
    uint64_t releaseAt = parkRelDelayMs && rocHeld && isMt7927 && tgtCh > 14
                       ? ioNowMs() + parkRelDelayMs : 0;
    if (!six) {
        if (isMt7927 && tgtCh > 14) setNum("MtkW5ChctxRc", (uint32_t)bssInfo(true));
        setNum("MtkW5ChctxRlm", (uint32_t)setChannelContext());
    }
        // d316: and actually move the RF to the negotiated width (the RLM alone only describes the BSS).
        if (chanSwitchOn) setNum("MtkW5ChanSwitchRc", (uint32_t)chanSwitch());
        // d225: re-describe the operating park once the link is up and the negotiated width is known.
        // No abort: an abort tears down the context that carries traffic (d211). One acquire, measured.
        if (rocParkWide && htActive && chBw > 0 && chBw < 4) {
            const int rc = roc(true);
            setNum("MtkW5Park80Rc", (uint32_t)rc);
            setNum("MtkW5Park80Bw", chBw);
            if (rc) releaseAt = 0;
        }
    // The optional post-association acquire above is part of this authorization.
    // A later command cancels the timer before changing the outstanding ROC.
    parkRelToken = joinRocTok;
    parkRelAtMs = releaseAt;
    if (heLadderAuto || heLadderManual) setHeLadder(true);
    setNum("MtkHeLadderDefault", heLadderOn || heLadderPending ? 1 : 0);
    joinState = 5;
    markSerStage(MtkSerFirst::Connected);
    if (six && wantOwe) setProperty("MtkSixOwe","authorized");
    const uint8_t phy = ehtActive ? MTK_PHY_EHT + 1 : heActive ? MTK_PHY_HE + 1 :
                        vhtActive ? MTK_PHY_VHT + 1 : htActive ? MTK_PHY_HT + 1 :
                        tgtRfBand == MTK_RF_5G ? MTK_ASSOC_PHY_A :
                        assocPeer.supp ? MTK_ASSOC_PHY_G : MTK_ASSOC_PHY_B;
    const uint64_t association = ehtPeerKey(tgtBssid) | (uint64_t(phy) << 48) |
                                 (uint64_t(++authorizationSerial) << 56);
    linkTx.authorize();
    __atomic_store_n(&authorizedPhy, association, __ATOMIC_RELEASE);
    secRetries = 0;                             // a completed join earns the full #1103 retry budget again
    linkUpAt = ticks;
    lastResult = MTK_JOIN_OK;
    rejoinPending = false;
    cmResult(MTK_JOIN_OK);
    reportLink();
    char shown[33], s[96];
    safeSsid(tgtSsid, tgtSsidLen, shown);
    const char *security = !tgtRsn ? "open" : wantOwe ? "owe, keys installed" :
                           wantSae ? "wpa3-sae, keys installed" : "wpa2, keys installed";
    snprintf(s, sizeof(s), "W5 pass: associated to %s (ch %u, aid %u, %s)", shown, tgtCh, aid, security);
    step(s);
}

void MtkWlan::joinFail(uint32_t result, const char *field, int rc) {
    setProperty("MtkSixJoinFailedStep", field);
    setNum("MtkSixJoinFailureRc", (uint32_t)rc);
    setNum("MtkSixJoinFailureEpoch", att.epoch());
    setNum("MtkSixJoinFailureAttempt", att.attemptsStarted());
    joinFail(result);
}

void MtkWlan::joinFail(uint32_t result) {
    if (sixRxPhases.active) publishSixRxPhases("join-failure");
    if (ehtRequested || ehtActive) {
        ehtBlocked = true;
        memcpy(ehtFailedPeer, tgtBssid, sizeof(ehtFailedPeer));
        setNum("MtkEhtBlocked", 1);
        setNum("MtkEhtFailure", result);
    }
    if (!saeCredentials.menu.confirmed && tgtRfBand == MTK_RF_6G &&
        (result == MTK_JOIN_SECURITY || result == MTK_JOIN_AUTH_REJECT || result == MTK_JOIN_AUTH_TIMEOUT) &&
        saeCredentials.menuMatches((const uint8_t *)tgtSsid,tgtSsidLen,tgtBssid)) saeCredentials.clearMenu();
    // LANE A: capture the failure while joinState, target and the supplicant counters are still the attempt's own.
    // joinTeardown() below calls secReset(), which is exactly the state d66 read afterwards.
    att.endLocal(ticks, joinState, result, 0xffff, attCounts());
    // record before the teardown resets joinState: MtkW5Fail* then says which step the MTK_JOIN_* code came from
    joinFailCode = result;
    joinFailState = joinState;
    joinFailCh = tgtCh;
    joinFailBand = joinBand;
    joinFailTries = joinTries;
    joinTeardown(linkUp ? REASON_LEAVING : 0);
    lastResult = result;
    joinFailures++;
    // d331: self-heal a deaf-TX boot. A firmware whose TX never reaches the AP fails every join with a
    // timeout while all MCU commands still answer, so nothing else in the driver would ever reload it.
    if (joinReloadAfter && (result == MTK_JOIN_AUTH_TIMEOUT || result == MTK_JOIN_ASSOC_TIMEOUT)) {
        if (++joinTimeoutStreak >= joinReloadAfter && !reloadInProgress) {
            joinTimeoutStreak = 0;
            ++joinReloads;
            setNum("MtkJoinReloads", joinReloads);
            IOLog("MtkWlan: %u consecutive join timeouts, reloading the firmware\n", joinReloadAfter);
            reload("join: consecutive timeouts");
        }
    } else {
        joinTimeoutStreak = 0;
    }
    setNum("MtkJoinStreak", joinTimeoutStreak);
    cmResult(result);
    char s[80];
    snprintf(s, sizeof(s), "W5 fail: %s (%u)", resultName(result), result);
    step(s);
}

// Leave the AP: deauthenticate when asked (reason != 0 and still associated), forget keys and sessions, remove
// the firmware records (best effort), back to idle. Never called from the RX path (the tick does it).
void MtkWlan::joinTeardown(uint16_t reason) {
    markSerStage(MtkSerFirst::Teardown);
    // An EHT->HE fallback is scoped to one association attempt. Once the
    // link is gone, the next explicit switch/reconnect must re-offer EHT;
    // otherwise a transient association rejection leaves the peer pinned to
    // 802.11ax until reboot.
    if (ehtBlocked) {
        ehtBlocked = false;
        bzero(ehtFailedPeer, sizeof(ehtFailedPeer));
        setNum("MtkEhtBlocked", 0);
        setProperty("MtkEhtBlockReset", "link teardown");
    }
    if (sixCnm.table.waiting) {
        sixCnm.table.waiting = false;
        setProperty("MtkSixPreAuthCnm","owner ended during query");
    }
    __atomic_store_n(&authorizedPhy, 0, __ATOMIC_RELEASE);
    ehtRequested = ehtActive = false;
    sixLargeRxMpdu = false;
    replyEht = {};
    setNum("MtkEhtActive", 0);
    setNum("MtkEhtRequested", 0);
    programRxFilters(false);
    beaconPm.reset();
    txAmsduGrant.association(false);
    parkWatching = parkAwaitRx = false;
    joinParkGrant.clear();
    joinRocPending = rocGrant = false;
    rxWatch.have_sample = false;
    if (heLadderOn || heLadderPending) setHeLadder(false);
    uint8_t prev = joinState;
    // LANE A: a generic local teardown. If joinFail()/the deauth block/RSN mismatch already froze this attempt the
    // call is a no-op for the record; only an attempt that reaches here un-frozen gets attributed to the teardown.
    att.endTeardown(ticks, prev, reason, 0xffffffffu, attCounts());
    if (reason && linkUp) {
        uint8_t f[26];
        mgmtHeader(f, 0xc0);
        put16(f + 24, reason);
        txMgmt(f, 26, 12);
    }
    // state first: the firmware commands below poll the RX ring, and a second deauth seen there must not re-arm
    linkUp = false;
    portOpen = false;
    parkRelAtMs = 0;
    // 0.13.2d28: the association that was told PM=1 is gone, so its PM state is void with it. Dropping the flag here
    // keeps a failed PM=0 from silencing the PM=1 of the first window after the next join.
    awdlPmAsleep = false;
    if (sixRxPhases.active) publishSixRxPhases("leave");
    joinState = 0;
    resetSae();
    secSaeClearHardware();
    secReset();
    for (uint8_t t = 0; t < 8; t++) rxBaStop(t);
    txBaState = 0;
    baQHead = baQTail = 0;
    if (rocHeld) {
        markSerStage(MtkSerFirst::RocAbort);
        roc(false);
        rocHeld = false;
    }
    wantFc = 0;
    mgmtLen = 0;
    if (prev) {
        markSerStage(MtkSerFirst::StaRemove);
        staRemove();                            // joinStart added the record, whatever state the join reached
        markSerStage(MtkSerFirst::BssDisconnect);
        bssInfo(false);
    }
    // MT7927: back to band 0, the band every record used before a 5 GHz join and the one the 2.4 GHz scans and the idle
    // path were validated on, so a failed or finished 5 GHz attempt cannot leave the card on band 1 (Linux restores the
    // vif band the same way when the link goes down, mt7925_mcu_ow.c 1518 dbdcband). No-op when DBDC is off or the band
    // is already 0, so nothing changes for 2.4 GHz.
    if (isMt7927 && dbdcOn && devBand == 1 && !fwDead) mt7927Band(0);
    secCipher = CIPHER_NONE;
    deauthPending = false;
    markSerStage(MtkSerFirst::Idle);
    reportLink();
}

// ---------------------------------------------------------------- connection manager (tick, every 100 ms)

// Best cached BSS for the wanted network that we can join with what we have; -1 when none. Sets lastResult to
// NOT_FOUND (SSID not seen) or SECURITY (seen, but not joinable with / without the key given).
int MtkWlan::cmPick() {
    bool bssidSet = false;
    for (int i = 0; i < 6; i++) if (wantBssid[i]) bssidSet = true;
    int best = -1, bestScore = 0;
    bool seen = false;
    for (int i = 0; i < nBss; i++) {
        const MtkBss &b = bss[i];
        if (b.ssidLen != wantSsidLen || memcmp(b.ssid, wantSsid, wantSsidLen)) continue;
        if (bssidSet && memcmp(b.bssid, wantBssid, 6)) continue;
        seen = true;
        if (wantOwe && b.rfBand != MTK_RF_6G) continue;
        if (wantSae && (!(b.akm & MTK_AKM_SAE) || b.saeBeacon.profileError ||
                        !b.saeBeacon.rsneLen || !b.saeBeacon.rsnxeLen)) continue;
        if (!wantSae && !wantOwe && b.rfBand == MTK_RF_6G) continue;
        if (wantHasPmk && (!(b.akm & MTK_AKM_PSK) || (b.flags & MTK_BSS_MFPR))) continue;
        if ((b.rfBand==MTK_RF_6G && wantOwe!=b.saeBeacon.owe) ||
            !bssJoinable(b,wantOwe || wantSae || wantHasPmk)) continue;
        int s = bssScore(b);
        if (best < 0 || s > bestScore) { best = i; bestScore = s; }
    }
    if (best < 0) lastResult = seen ? MTK_JOIN_SECURITY : MTK_JOIN_NOT_FOUND;
    return best;
}

// Best open BSS whose SSID is exactly one of MtkAutoOpenSsids; after a failure, not the same BSS again when
// another candidate exists
int MtkWlan::cmPickOpen() {
    int best = -1, bestScore = 0, alt = -1, altScore = 0;
    for (int i = 0; i < nBss; i++) {
        const MtkBss &b = bss[i];
        if (!bssJoinable(b, false)) continue;
        bool listed = false;
        for (int k = 0; k < nAutoOpenSsids && !listed; k++) {
            size_t pl = strlen(autoOpenSsids[k]);
            if (pl && pl == b.ssidLen && !memcmp(b.ssid, autoOpenSsids[k], pl)) listed = true;
        }
        if (!listed) continue;
        int s = bssScore(b);
        if (best < 0 || s > bestScore) { best = i; bestScore = s; }
        if (memcmp(b.bssid, cmLastBssid, 6) && (alt < 0 || s > altScore)) { alt = i; altScore = s; }
    }
    if (cmFails && alt >= 0) return alt;
    return best;
}

// Best BSS of a saved MtkAutoNetworks entry that we can join with its PMK; *net = which entry
int MtkWlan::cmPickSaved(int *net) {
    int best = -1, bestScore = 0;
    for (int i = 0; i < nBss; i++) {
        const MtkBss &b = bss[i];
        if (b.rfBand == MTK_RF_6G || !bssJoinable(b, true)) continue;
        for (int k = 0; k < nAutoNets; k++) {
            if (b.ssidLen != autoNets[k].ssidLen || memcmp(b.ssid, autoNets[k].ssid, b.ssidLen)) continue;
            int s = bssScore(b);
            if (best < 0 || s > bestScore) { best = i; bestScore = s; *net = k; }
        }
    }
    return best;
}

// Outcome of a join: reset or grow the backoff (5, 10, 20, 40, 60 s), tell a v2 front end
void MtkWlan::cmResult(uint32_t result, const uint8_t *peer) {
    if (!peer) peer = tgtBssid;
    lastResult = result;
    if (result == MTK_JOIN_OK) {
        cmFails = 0;
        if (feJoinResult && fe.ctx) feJoinResult(fe.ctx, (int)result, peer);
        return;
    }
    cmFails++;
    uint32_t shift = cmFails > 4 ? 4 : cmFails - 1;
    uint32_t delay = 5000u << shift;
    if (delay > CM_BACKOFF_MAX_TICKS) delay = CM_BACKOFF_MAX_TICKS;
    rejoinAt = ticks + delay;
    if (feJoinResult && fe.ctx) feJoinResult(fe.ctx, (int)result, peer);
}

bool MtkWlan::fiveGhzHomeUp() const {
    return joinState == 5 && tgtRfBand == MTK_RF_5G && linkUp && portOpen;
}

bool MtkWlan::sixMenuBusy() const {
    return disconnectPending || switchPending || deauthPending || scanRunning || sixScan.pending ||
           awdlRocHeld || awdlPmAsleep || ticks < awdlRadioUntil;
}

void MtkWlan::cmService() {
    // d295: deferred release of the 5 GHz join ROC park (N ms after the port open, i.e. after the 4-way done).
    if (parkRelAtMs && ioNowMs() >= parkRelAtMs) {
        parkRelAtMs = 0;
        if (joinState == 5 && linkUp && portOpen && rocHeld && isMt7927 && tgtCh > 14 &&
            parkRelToken == joinRocTok && roc(false) == 0) {
            rocHeld = false;
            ++parkReleases;
        }
    }
    // requests from the user client / ops table: the teardown runs here, never on the caller's thread
    if (disconnectPending) {
        disconnectPending = false;
        if (joinState) joinTeardown(REASON_LEAVING);
        lastResult = MTK_JOIN_CANCELLED;
        rejoinPending = false;
        onFallback = false;
        step("W5 disconnected (user request), idle");
    }
    if (pendingSixMenu.ssid_len) {
        const auto request = pendingSixMenu;
        pendingSixMenu.ssid_len = 0;
        const bool homeOwned = fiveGhzHomeUp() || (sixMenuMacHandoff && joinState == 0);
        sixMenuMacHandoff = false;
        const bool sameAttempt = att.epoch() == sixMenuEpoch && att.attemptsStarted() == sixMenuAttempt;
        if (!homeOwned || !sameAttempt || coreJoin(&request, true)) {
            if (saeCredentials.menuMatches(request.ssid,request.ssid_len,request.bssid)) saeCredentials.clearMenu();
            if (feJoinResult && fe.ctx) feJoinResult(fe.ctx, MTK_JOIN_CANCELLED, request.bssid);
        }
    }
    if (switchPending) {
        switchPending = false;
        if (joinState) joinTeardown(REASON_LEAVING);
        rejoinPending = false;
        onFallback = false;
    }
    if (fwDead) return;
    if (!cmKick && (int32_t)(ticks - cmNextAt) < 0) return;
    cmKick = false;
    cmNextAt = ticks + CM_PERIOD_TICKS;
    cmRuns++;
    if (scanRunning) return;
    if (joinState == 5) {
        // on the open fallback while a network is wanted: look for it after every scan, rescan every 30 s
        if (wantActive && onFallback) {
            if ((int32_t)(scanFinishedAt - cmLastPickAt) > 0) {
                cmLastPickAt = ticks;
                int idx = cmPick();
                if (idx >= 0) {
                    joinTeardown(REASON_LEAVING);
                    onFallback = false;
                    joinStart(idx);
                    return;
                }
            }
            if (ticks - cmLastScanAt >= CM_ONFALLBACK_RESCAN_TICKS) scanWanted = true;
        }
        return;
    }
    if (joinState != 0) return;
    if (!scanEverDone) { scanWanted = true; return; }
    if ((int32_t)(ticks - rejoinAt) < 0) return;                 // backoff after a failure or a loss
    bool userScanRecent = userScanDoneAt && ticks - userScanDoneAt < CM_USER_SCAN_GRACE_TICKS;
    bool bootGrace = !firstScanDoneAt || ticks - firstScanDoneAt < CM_BOOT_GRACE_TICKS;   // the daemon goes first
    if (wantActive) {
        int idx = cmPick();
        if (idx >= 0) {
            wantMissingSince = 0;
            if (rejoinPending) { rejoins++; rejoinPending = false; }
            onFallback = false;
            joinStart(idx);
            return;
        }
        if (!wantMissingSince) wantMissingSince = ticks;
        uint32_t rescan = ticks - wantMissingSince < CM_WANT_FALLBACK_TICKS ? CM_WANT_RESCAN_TICKS : CM_WANT_RESCAN_SLOW_TICKS;
        if (ticks - cmLastScanAt >= rescan) { scanWanted = true; return; }
        if (!autoOpen || ticks - wantMissingSince < CM_WANT_FALLBACK_TICKS) return;
    }
    if (!wantOwe && autoOpen && !userScanPending && !userScanRecent && !bootGrace) {
        // a saved WPA2 network becomes the wanted one, as if it had been joined through the user client
        int net = -1;
        if (!wantActive && cmPickSaved(&net) >= 0) {
            mtk_join_params p = {};
            p.version = MTK_USER_API_VERSION;
            p.ssid_len = autoNets[net].ssidLen;
            memcpy(p.ssid, autoNets[net].ssid, p.ssid_len);
            p.key_type = MTK_KEY_PMK;
            memcpy(p.pmk, autoNets[net].pmk, 32);
            coreJoin(&p);
            mtk_zero(&p, sizeof(p));
            step("W5 saved network in range (MtkAutoNetworks), joining");
            return;
        }
        int idx = cmPickOpen();
        if (idx >= 0) {
            if (rejoinPending) { rejoins++; rejoinPending = false; }
            onFallback = true;
            joinStart(idx);
            return;
        }
    }
    if (ticks - cmLastScanAt >= CM_IDLE_RESCAN_TICKS) scanWanted = true;
}

// ---------------------------------------------------------------- core entry points (gate held)

// These only set flags and copy data; the tick does the firmware work, so the caller never sleeps in uniCmd.
int MtkWlan::coreScan(bool native, bool repeatedWildcard) {
    if (reloadInProgress || fwDead || !timer) return -2;
    const uint64_t now = ioNowMs();
    if (native) {
        if (scanCache.waiting + scanCache.attached + scanCache.cached >= 128) return -2;
        ++scanCache.native;
        if (scanRunning && !scanCache.partial.active && !(scanCache.rxRecovery && rxRescan.homeOnly) &&
            scanCache.looking && scanCache.running == scanScope() && !countryPending) {
            ++scanCache.attached; ++scanCache.joined;
            userScanPending = true;
            return 0;
        }
        if (!scanRunning && !scanWanted && canReuseScan(now, repeatedWildcard)) {
            if (!scanCache.cached) scanCache.cacheDue = now + 20;
            ++scanCache.cached;
            userScanPending = true;
            return 0;
        }
        ++scanCache.waiting;
    } else {
        if (scanCache.forced - scanCache.forceAssigned >= 128 || scanCache.forced == UINT32_MAX) return -2;
        ++scanCache.forced;
        setNum("MtkForcedScanAcceptedId", scanCache.forced);
    }
    scanWanted = true;
    userScanPending = true;
    return 0;
}

int MtkWlan::opJoinMenuSae(void *core, const mtk_join_params *p, const uint8_t pt[64]) {
    auto *self = static_cast<MtkWlan *>(core);
    if (!self || !p || !pt || p->version != MTK_USER_API_VERSION ||
        p->key_type != MTK_KEY_SAE_SAVED || !p->ssid_len || p->ssid_len > 32 ||
        (p->bssid[0] & 1) || !(p->bssid[0] | p->bssid[1] | p->bssid[2] | p->bssid[3] | p->bssid[4] | p->bssid[5]))
        return -1;
    bool found = false;
    uint32_t reject = 0;
    for (int i = 0; i < self->nBss; ++i) {
        const auto &b = self->bss[i];
        if (b.ssidLen != p->ssid_len || memcmp(b.ssid,p->ssid,b.ssidLen) || memcmp(b.bssid,p->bssid,6)) continue;
        const uint16_t rx80 = mtkHePeerMap(b.sixHe.capBody, b.sixHe.capLen, 18);
        const uint16_t tx80 = mtkHePeerMap(b.sixHe.capBody, b.sixHe.capLen, 20);
        char candidate[288];
        snprintf(candidate, sizeof(candidate),
                 "band %u ch %u opPrimary %u akm %u cap %04x mfpc %u mfpr %u rsn %u rsnxe %u profile %s "
                 "heOn %u power %u bandCap %u complete %u rx80 %04x tx80 %04x targetPower %d joinable %u",
                 b.rfBand, b.ch, b.sixOperation.primary, b.akm, b.cap,
                 !!(b.flags & MTK_BSS_MFPC), !!(b.flags & MTK_BSS_MFPR),
                 b.saeBeacon.rsneLen, b.saeBeacon.rsnxeLen,
                 b.saeBeacon.profileError ? b.saeBeacon.profileError : "ok",
                 self->heOn, self->powerOn, b.sixHe.sixBandCapSeen, mtkAssocHeCapComplete(b.sixHe),
                 rx80, tx80, self->sixTargetPower(b.sixOperation), self->bssJoinable(b,true));
        self->setProperty("MtkSaeMenuCandidate", candidate);
        if (b.saeBeacon.owe) reject |= 1;
        if (b.saeBeacon.profileError) reject |= 2;
        if (!b.saeBeacon.rsneLen) reject |= 4;
        if (!b.saeBeacon.rsnxeLen) reject |= 8;
        if (!self->bssJoinable(b,true)) reject |= 16;
        if (reject) {
            self->setNum("MtkSaeMenuReject", reject);
            return -4;
        }
        found = true;
    }
    if (!found) {
        self->setNum("MtkSaeMenuReject", 32);
        return -3;
    }
    // A duplicate request for a working station must preserve its proven token.
    if (self->wantSae && self->linkUp && self->portOpen && self->joinState == 5 &&
        self->tgtSsidLen == p->ssid_len &&
        !memcmp(self->tgtSsid,p->ssid,p->ssid_len) && !memcmp(self->tgtBssid,p->bssid,6))
        return self->coreJoin(p);
    auto &credentials = self->saeCredentials;
    auto previous = credentials.menu;
    credentials.clearMenu();
    credentials.menu.entry.len = p->ssid_len;
    memcpy(credentials.menu.entry.ssid,p->ssid,p->ssid_len);
    memcpy(credentials.menu.entry.pt,pt,64);
    memcpy(credentials.menu.bssid,p->bssid,6);
    const int result = self->coreJoin(p);
    self->setNum("MtkSaeMenuJoinRc", (uint32_t)result);
    if (result) { credentials.clearMenu(); credentials.menu = previous; }
    mtk_zero(&previous,sizeof(previous));
    return result;
}

int MtkWlan::coreJoin(const mtk_join_params *p, bool commitSixMenu) {
    if (!p || p->version != MTK_USER_API_VERSION || p->ssid_len < 1 || p->ssid_len > 32) return -1;
    if (p->key_type != MTK_KEY_NONE && p->key_type != MTK_KEY_PMK && p->key_type != MTK_KEY_SAE_SAVED && p->key_type != MTK_KEY_OWE) return -1;
    const bool sae = p->key_type == MTK_KEY_SAE_SAVED;
    const bool owe = p->key_type == MTK_KEY_OWE;
    if (reloadInProgress || fwDead || !timer) return -2;
    bool hasPmk = p->key_type == MTK_KEY_PMK;
    bool bssidGiven = false;
    for (int i = 0; i < 6; i++) if (p->bssid[i]) bssidGiven = true;
    // Native requests a registered SAE credential only for an explicit AP.
    // An old core rejects the new key type without changing its wanted network.
    if (owe && (!bssidGiven || (p->bssid[0]&1))) return -4;
    if (!sae && !owe && bssidGiven) {
        bool six = false, lower = false;
        for (int i = 0; i < nBss; ++i) {
            const auto &b = bss[i];
            if (b.ssidLen != p->ssid_len || memcmp(b.ssid,p->ssid,b.ssidLen) || memcmp(b.bssid,p->bssid,6)) continue;
            if (b.rfBand == MTK_RF_6G) six = true;
            else lower = true;
        }
        if (six && !lower) return -4;
    }
    if ((sae || owe) && bssidGiven) {
        // A private-address teardown leaves the station idle. Its queued request still needs every admission check.
        bool found = false, lower = false, sixCandidate = false;
        for (int i = 0; i < nBss; ++i) {
            const auto &b = bss[i];
            if (b.ssidLen == p->ssid_len && !memcmp(b.ssid,p->ssid,b.ssidLen) && !memcmp(b.bssid,p->bssid,6)) {
                sixCandidate |= b.rfBand == MTK_RF_6G;
                lower |= b.rfBand != MTK_RF_6G;
                if (!b.saeBeacon.rsneLen || b.saeBeacon.profileError || owe!=b.saeBeacon.owe || !bssJoinable(b,true)) return -4;
                found = true;
            }
        }
        if (!found) return -3;
        if (lower && sixCandidate) return -4; // identical SSID/BSSID on different RF bands
        const bool protectHome = sixCandidate && (commitSixMenu || fiveGhzHomeUp());
        if (protectHome) {
            if (sixMenuBusy()) return -2;
            if (sae && !saeCredentials.findFor(p->ssid, p->ssid_len, p->bssid)) return -4;
            if (!commitSixMenu) {
                // Keep the working network's desired credentials and grant until the gated tick
                // has rechecked the exact candidate, current power evidence and current owner.
                pendingSixMenu = {};
                pendingSixMenu.version = p->version;
                pendingSixMenu.key_type = p->key_type;
                pendingSixMenu.ssid_len = p->ssid_len;
                memcpy(pendingSixMenu.ssid, p->ssid, p->ssid_len);
                memcpy(pendingSixMenu.bssid, p->bssid, 6);
                sixMenuMacHandoff = false;
                sixMenuEpoch = att.epoch();
                sixMenuAttempt = att.attemptsStarted();
                return 0;
            }
        }
    }
    if (sae && !saeCredentials.findFor(p->ssid, p->ssid_len, p->bssid)) return -4;
    // already associated to exactly that network (not the fallback), with the same key and BSSID if one was given
    bool same = wantActive && !onFallback && joinState == 5 && tgtSsidLen == p->ssid_len &&
                !memcmp(tgtSsid, p->ssid, p->ssid_len) && wantHasPmk == hasPmk && wantSae == sae && wantOwe == owe &&
                (!hasPmk || mtk_ct_equal(wantPmk, p->pmk, 32)) && (!bssidGiven || !memcmp(tgtBssid, p->bssid, 6));
    sixMenuMacHandoff = false;
    pendingSixMenu.ssid_len = 0; // A newer accepted join supersedes an earlier menu choice.
    if (!sae || !saeCredentials.menuMatches(p->ssid,p->ssid_len,p->bssid)) saeCredentials.clearMenu();
    if (same) return 0;
    sixSku.active = false;
    // a join turns the open fallback back on after a disconnect, unless the native front end owns the joins
    autoOpen = autoAllowed() && !(feMode == MTK_FE_NATIVE && !(feModeFlags & MTK_FE_KEEP_AUTOOPEN));
    wantActive = true;
    wantSae = sae; wantOwe=owe;
    wantHasPmk = hasPmk;
    wantSsidLen = p->ssid_len;
    bzero(wantSsid, sizeof(wantSsid));
    memcpy(wantSsid, p->ssid, p->ssid_len);
    memcpy(wantBssid, p->bssid, 6);
    if (hasPmk) memcpy(wantPmk, p->pmk, 32);
    else mtk_zero(wantPmk, sizeof(wantPmk));
    wantMissingSince = 0;
    cmFails = 0;
    rejoinAt = ticks;
    secRetries = 0;                             // a user-initiated join gets the full #1103 retry budget back
    rejoinPending = false;
    lastResult = MTK_JOIN_PENDING;
    if (joinState) switchPending = true;
    cmKick = true;
    return 0;
}

int MtkWlan::coreDisconnect() {
    sixSku.active = false;
    saeCredentials.clearMenu();
    sixMenuMacHandoff = false;
    pendingSixMenu.ssid_len = 0;
    disconnectPending = true;
    wantActive = false;
    wantSae = false; wantOwe=false;
    wantHasPmk = false;
    mtk_zero(wantPmk, sizeof(wantPmk));
    autoOpen = false;
    cmKick = true;
    return 0;
}

void MtkWlan::coreStatus(mtk_status *out) {
    bzero(out, sizeof(*out));
    out->version = MTK_USER_API_VERSION;
    if (joinState == 5) out->state = MTK_ST_CONNECTED;
    else if (joinState == 4) out->state = MTK_ST_HANDSHAKE;
    else if (joinState) out->state = MTK_ST_JOINING;
    else if (scanRunning) out->state = MTK_ST_SCANNING;
    else if (wantActive || autoOpen) out->state = MTK_ST_WAITING;
    else out->state = MTK_ST_IDLE;
    out->link_up = linkUp;
    out->port_open = portOpen;
    out->security = tgtRsn ? MTK_SEC_RSN : MTK_SEC_OPEN;
    out->scanning = scanRunning;
    out->auto_open = autoOpen;
    out->want_active = wantActive;
    out->front_end = (uint8_t)feMode;
    if (joinState || joinedOnce) {
        out->channel = tgtCh;
        memcpy(out->bssid, tgtBssid, 6);
        out->rssi = tgtRssi;
        out->ssid_len = tgtSsidLen;
        memcpy(out->ssid, tgtSsid, sizeof(out->ssid));
    } else {
        out->rssi = -127;
    }
    out->last_result = lastResult;
    out->bss_count = (uint32_t)nBss;
    out->scans = scans;
    out->joins = joins;
    out->join_failures = joinFailures;
    out->rejoins = rejoins;
    out->m1 = supp.m1; out->m2 = supp.m2; out->m3 = supp.m3; out->m4 = supp.m4;
    out->g1 = supp.g1; out->g2 = supp.g2;
    out->bad_mic = supp.bad_mic;
    out->eapol_replays = supp.replays;
    out->rx_pn_replays = rxPnReplays;
    out->rx_no_pn = rxNoPn;
    // A ladder target or negotiated ceiling isn't a measured TX rate. Use the
    // same acknowledged data status (mode, MCS, NSS, BW) as get_rate_info.
    // speed stays zero/unknown until there is a usable data sample. For HE
    // the decoder assumes GI 0.8 us; the status word doesn't measure GI.
    if (linkUp && portOpen && dataRateSamples) {
        mtk_rate_info measured{};
        rateInfo(&measured);
        if (measured.from_txs) out->speed = (uint64_t)measured.tx_kbps * 1000u;
    }
}

// Copy up to max cache entries, best first
uint32_t MtkWlan::coreResults(mtk_scan_result *out, uint32_t max) {
    bool used[MTK_BSS_CACHE] = {};
    uint32_t n = 0;
    while (n < max && (int)n < nBss) {
        int best = -1, bestScore = 0;
        for (int i = 0; i < nBss; i++) {
            if (used[i]) continue;
            int s = bssScore(bss[i]);
            if (best < 0 || s > bestScore) { best = i; bestScore = s; }
        }
        if (best < 0) break;
        used[best] = true;
        const MtkBss &b = bss[best];
        mtk_scan_result &r = out[n++];
        bzero(&r, sizeof(r));
        memcpy(r.bssid, b.bssid, 6);
        r.ssid_len = b.ssidLen;
        r.channel = b.ch;
        r.rf_band = b.rfBand;
        memcpy(r.ssid, b.ssid, sizeof(r.ssid));
        r.rssi = b.rssi;
        r.security = b.sec;
        r.akm = b.akm;
        r.pairwise = b.pairwise;
        r.group = b.group;
        r.flags = b.flags;
        if (joinState && b.rfBand == tgtRfBand && !memcmp(b.bssid, tgtBssid, 6)) r.flags |= MTK_BSS_CURRENT;
        r.age_ms = ticks - b.lastSeen;
    }
    return n;
}

// The cached BSS at index in best-first order (as coreResults), with its elements
int MtkWlan::coreGetBss(uint32_t index, mtk_bss_info *out, const MtkScanCache::Partial *partial) {
    if (!out || (int)index >= nBss) return -1;
    bool used[MTK_BSS_CACHE] = {};
    const bool witnessedSix = partial && partial->sixGroup && (partial->named.count || partial->sixCacheHit);
    const uint64_t now = witnessedSix ? ioNowMs() : 0;
    int best = -1;
    for (uint32_t n = 0; n <= index; n++) {
        best = -1;
        int bestScore = 0;
        for (int i = 0; i < nBss; i++) {
            if (used[i]) continue;
            if (partial) {
                const auto &entry = bss[i];
                if (partial->named.length && !partial->named.matches(entry.ssid, entry.ssidLen)) continue;
                const bool selected = partial->sixGroup
                    ? entry.rfBand == MTK_RF_6G && MtkSixScan::permits(partial->sixGroup, entry.ch)
                    : mtk_scan_has(&partial->set, entry.rfBand, entry.ch);
                if (!selected) continue;
                if (witnessedSix) {
                    if (!scanCache.sixPassive.witnessed(entry.ch, entry.seenGen, now)) continue;
                } else if (entry.seenGen != partial->generation) continue;
            }
            int s = bssScore(bss[i]);
            if (best < 0 || s > bestScore) { best = i; bestScore = s; }
        }
        if (best < 0) return -1;
        used[best] = true;
    }
    const MtkBss &b = bss[best];
    bzero(out, sizeof(*out));
    memcpy(out->bssid, b.bssid, 6);
    out->channel = b.ch;
    out->rssi = b.rssi;
    out->ssid_len = b.ssidLen;
    memcpy(out->ssid, b.ssid, 32);
    out->security = b.sec;
    out->akm = b.akm;
    out->pairwise = b.pairwise;
    out->group = b.group;
    out->flags = b.flags;
    if (joinState && b.rfBand == tgtRfBand && !memcmp(b.bssid, tgtBssid, 6)) out->flags |= MTK_BSS_CURRENT;
    out->rf_band = b.rfBand;
    if (b.rfBand == MTK_RF_6G) {
        out->six_width = b.sixOperation.width;
        out->six_center = b.sixOperation.center;
    }
    out->probe_resp = b.probe;
    out->capability = b.cap;
    out->beacon_interval = b.bcnInt;
    out->ie_len = b.ieLen > MTK_BSS_IE_MAX ? MTK_BSS_IE_MAX : b.ieLen;
    if (partial && !partial->named.length && b.rfBand != MTK_RF_6G && b.rnrIntact && b.rnrReturnBytes < out->ie_len)
        out->ie_len = b.rnrReturnBytes;
    memcpy(out->ie, b.ie, out->ie_len);
    out->age_ms = ticks - b.lastSeen;
    return 0;
}

// The user client's calls land here through workLoop->runAction (MtkUserClient.cpp)
IOReturn MtkWlan::gatedUserCall(OSObject *owner, void *sel, void *in, void *out, void *outSize) {
    MtkWlan *self = OSDynamicCast(MtkWlan, owner);
    if (!self) return kIOReturnBadArgument;
    uint32_t selector = (uint32_t)(uintptr_t)sel;
    if (self->reloadInProgress && (selector == kMtkUcTune || selector == kMtkUcProbe)) return kIOReturnNotReady;
    uint32_t *osz = static_cast<uint32_t *>(outSize);
    switch (selector) {
    case kMtkUcScan:
        return self->coreScan() == 0 ? kIOReturnSuccess : kIOReturnNotReady;
    case kMtkUcSaeCredential: {
        const auto *p = static_cast<const mtk_sae_credential *>(in);
        if (!p) return kIOReturnBadArgument;
        const auto *old = self->saeCredentials.find(p->ssid, p->ssid_len);
        const bool menuChanged = self->saeCredentials.menu.entry.len == p->ssid_len && p->ssid_len &&
                                 p->ssid_len <= 32 && !memcmp(self->saeCredentials.menu.entry.ssid,p->ssid,p->ssid_len) &&
                                 (p->remove || !mtk_ct_equal(self->saeCredentials.menu.entry.pt,p->pt,64));
        const bool changed = menuChanged || (old && (p->remove || !mtk_ct_equal(old->pt, p->pt, 64)));
        if (!self->saeCredentials.update(*p)) return kIOReturnBadArgument;
        if (changed && self->wantSae && self->wantSsidLen == p->ssid_len &&
            !memcmp(self->wantSsid, p->ssid, p->ssid_len)) {
            if (p->remove) self->coreDisconnect();
            else { self->switchPending = true; self->cmKick = true; }
        }
        return kIOReturnSuccess;
    }
    case kMtkUcResults: {
        if (!out || !osz) return kIOReturnBadArgument;
        uint32_t max = *osz / (uint32_t)sizeof(mtk_scan_result);
        uint32_t n = self->coreResults(static_cast<mtk_scan_result *>(out), max);
        *osz = n * (uint32_t)sizeof(mtk_scan_result);
        return kIOReturnSuccess;
    }
    case kMtkUcJoin: {
        // the native front end owns the joins (macOS manages networks): the tool only reports
        if (self->feMode == MTK_FE_NATIVE && !(self->feModeFlags & MTK_FE_KEEP_AUTOOPEN)) return kIOReturnBusy;
        int r = self->coreJoin(static_cast<const mtk_join_params *>(in));
        return r == 0 ? kIOReturnSuccess : r == -1 ? kIOReturnBadArgument : kIOReturnNotReady;
    }
    case kMtkUcDisconnect:
        if (self->feMode == MTK_FE_NATIVE && !(self->feModeFlags & MTK_FE_KEEP_AUTOOPEN)) return kIOReturnBusy;
        return self->coreDisconnect() == 0 ? kIOReturnSuccess : kIOReturnNotReady;
    case kMtkUcStatus:
        if (!out || !osz || *osz < sizeof(mtk_status)) return kIOReturnBadArgument;
        self->coreStatus(static_cast<mtk_status *>(out));
        *osz = sizeof(mtk_status);
        return kIOReturnSuccess;
    case kMtkUcProbe: {   // d127: non-privileged experiment probes (rate work); no state beyond the probe word
        const uint32_t *kv = static_cast<const uint32_t *>(in);
        if (!kv) return kIOReturnBadArgument;
        // The RF3 originator requires the current peer's protected ADDBA response.
        // Both legacy probes install a TX agreement directly.
        if (self->tgtRfBand == MTK_RF_6G &&
            (kv[0] == MTK_TUNE_WIDE_BA || (kv[0] == MTK_TUNE_BA_TX_FORCE && kv[1])))
            return kIOReturnUnsupported;
        // d335: 80 MHz attack. These run on the gate, so each one is one MCU message and nothing needs a reboot.
        if (kv[0] == MTK_TUNE_RLM_RESEND || kv[0] == MTK_TUNE_PRE_RLM) {
            int rc = self->setChannelContext(kv[0] == MTK_TUNE_PRE_RLM ? true : kv[1] != 0);
            self->setNum("MtkProbeRlmRc", (uint32_t)rc);
            self->setProperty("MtkProbeLast", kv[0] == MTK_TUNE_PRE_RLM ? "pre-rlm-wide" : (kv[1] ? "rlm-wide" : "rlm"));
            return kIOReturnSuccess;
        }
        if (kv[0] == MTK_TUNE_TXD_ETO || kv[0] == MTK_TUNE_TXD2_PAD || kv[0] == MTK_TUNE_TXD3_RTC) {
            // d346: switch one Windows-specific TXD field live, so a wide-park TX test needs no reboot.
            if (kv[0] == MTK_TUNE_TXD_ETO) self->txdEtoMode = kv[1] != 0;
            else if (kv[0] == MTK_TUNE_TXD2_PAD) self->txd2Pad = kv[1] != 0;
            else self->txd3Rtc = kv[1] != 0;
            self->setNum("MtkTxdEtoMode", self->txdEtoMode);
            self->setNum("MtkTxd2Pad", self->txd2Pad);
            self->setNum("MtkTxd3Rtc", self->txd3Rtc);
            self->setProperty("MtkProbeLast", "txd-fields");
            return kIOReturnSuccess;
        }
        if (kv[0] == MTK_TUNE_WSYS) {
            // d344: the one Windows message neither Linux nor this port ever sends: MCU_UNI_CMD_WSYS_CONFIG (0x0b)
            // with TLV tag 3 len 12, a "FW basic config" whose three fields come from the Windows config struct.
            // The audit decoded the TLV shape but not the field meanings, so this probe sends them from kv[1]:
            // low 16 bits -> u16 at TLV+4, high 16 bits -> u16 at TLV+6, byte 0 of payload -> u8 at TLV+1.
            // d345: a UNI command is [4-byte reserved header][TLV...] (mt7925_mcu_fw_log_2_host,
            // mt7925/mcu.c:965-987). d344 wrote the TLV at offset 0, so the firmware read tag/len as the
            // command header and answered with a timeout (-12). This one uses the real layout.
            uint8_t w[4 + 12] = {};
            put16(w + 4, 3);                  // TLV tag 3
            put16(w + 6, 12);                 // TLV len (Windows: 12, i.e. the whole TLV)
            w[4 + 4 + 1] = (uint8_t)((kv[1] >> 8) & 0xff);          // payload[1]
            put16(w + 4 + 4 + 4, (uint16_t)(kv[1] & 0xffff));       // payload[4..5]
            put16(w + 4 + 4 + 6, (uint16_t)((kv[1] >> 16) & 0xffff)); // payload[6..7]
            int rc = self->uniCmd(0x0b, w, sizeof(w), false, nullptr, 0, nullptr);
            self->setNum("MtkProbeWsysRc", (uint32_t)rc);
            self->setNum("MtkProbeWsysVal", kv[1]);
            self->setProperty("MtkProbeLast", "wsys-config");
            return kIOReturnSuccess;
        }
        if (kv[0] == MTK_TUNE_ROC_WIDE_CFG) {
            // d344: the Windows ROC item copies a u32 at +0x10 verbatim while this port writes the dwell there.
            // Sweep that word (and dbdcband) on a wide re-arm to test whether the parked context's usability
            // depends on it rather than on the width.
            int abortRc = -1, acqRc = -1;
            if (self->rocHeld) { abortRc = self->roc(false); if (abortRc == 0) self->rocHeld = false; }
            self->parkRelAtMs = 0;
            self->rocWideCfgWord = kv[1];
            if (self->linkUp && self->htActive && self->chBw > 0 && self->chBw < 4) {
                self->rocParkWide = true;
                acqRc = self->roc(true);
                if (acqRc == 0) self->rocHeld = true;
            }
            self->setNum("MtkProbeAbortRc", (uint32_t)abortRc);
            self->setNum("MtkProbeAcqRc", (uint32_t)acqRc);
            self->setNum("MtkProbeWsysVal", kv[1]);
            self->setProperty("MtkProbeLast", "roc-wide-cfg");
            return kIOReturnSuccess;
        }
        if (kv[0] == MTK_TUNE_JOIN_WIDE) {
            // d338: the post-association abort+wide re-arm wins the 80 MHz grant but the firmware stops transmitting
            // data afterwards, and the AP' RX counter never moves - the park is established before the BSS/STA
            // records, so replacing it later leaves no TX context. This switch parks wide from JOIN time instead
            // (roc() picks chBw when parkJoinWide && !htActive) and forces the connection manager to rejoin.
            self->parkJoinWide = kv[1] != 0;
            self->setNum("MtkParkJoinWideOn", self->parkJoinWide ? 1 : 0);
            if (self->joinState) self->joinTeardown(0);
            self->rejoinPending = true;
            self->cmKick = true;
            self->setProperty("MtkProbeLast", kv[1] ? "join-wide" : "join-narrow");
            return kIOReturnSuccess;
        }
        if (kv[0] == MTK_TUNE_PARK_NARROW) {
            if (self->linkUp && self->heLadderAuto && self->heLadderOn && self->heTxRefs.referencing) return kIOReturnBusy;
            // d337: the experiment that produced a real wide grant leaves TX dead; this puts the shipped 20 MHz
            // park back and refreshes the BSS/RLM so the link can be restored without another reboot.
            self->rocParkWide = false;
            int acqRc = -1, bssRc = -1, rlmRc = -1, speRc = -1;
            if (self->linkUp) { acqRc = self->roc(true); if (acqRc == 0) self->rocHeld = true; }
            if (self->linkUp) { bssRc = (int)self->bssInfo(true); rlmRc = self->setChannelContext(false); }
            if (self->linkUp && self->heLadderAuto && self->heLadderOn) {
                const int rc = self->heSpeRate();
                speRc = rc ? rc : (int)self->heRate.mcs;
            }
            self->setNum("MtkProbeAcqRc", (uint32_t)acqRc);
            self->setNum("MtkProbeBssRc", (uint32_t)bssRc);
            self->setNum("MtkProbeRlmRc", (uint32_t)rlmRc);
            self->setNum("MtkProbeSpeMcs", (uint32_t)speRc);
            self->setProperty("MtkProbeLast", "park-narrow");
            return speRc == -1 || speRc >= 0 ? kIOReturnSuccess : speRc;
        }
        if (kv[0] == MTK_TUNE_WIDE_BA) {
            // d337: is the dead data path after a wide park a flushed TX BA session rather than the RF? Walk the
            // wide park and then rebuild the STA record + the TX aggregation session the data path needs.
            self->rocParkWide = true;
            int acqRc = -1, staRc = -1, baRc = -1;
            if (self->rocHeld) { int a = self->roc(false); if (a == 0) self->rocHeld = false; }
            self->parkRelAtMs = 0;
            if (self->linkUp && self->htActive && self->chBw > 0 && self->chBw < 4) { acqRc = self->roc(true); if (acqRc == 0) self->rocHeld = true; }
            if (self->linkUp) { staRc = self->staRec(2, false, self->aid); baRc = self->staBa(0, 0, 64, true, true); }
            self->setNum("MtkProbeAcqRc", (uint32_t)acqRc);
            self->setNum("MtkProbeStaRc", (uint32_t)staRc);
            self->setNum("MtkProbeBaRc", (uint32_t)baRc);
            self->setProperty("MtkProbeLast", "wide-ba");
            return kIOReturnSuccess;
        }
        if (kv[0] == MTK_TUNE_WIDE_UPGRADE) {
            if (self->linkUp && self->heLadderAuto && self->heLadderOn && self->heTxRefs.referencing) return kIOReturnBusy;
            // d336: the probe that produced a real 80 MHz grant (width 2, centre 155) left the data path dead, so
            // every other consumer of the width still described a 20 MHz link. This one walks the whole upgrade
            // in the only order the evidence supports: release the 20 MHz park, park at the negotiated width,
            // re-create the operating BSS, re-add the assoc STA record, re-send the RLM, then re-seed the SPE rate.
            int abortRc = -1, acqRc = -1;
            if (self->rocHeld) { abortRc = self->roc(false); if (abortRc == 0) self->rocHeld = false; }
            self->parkRelAtMs = 0;
            if (self->linkUp && self->htActive && self->chBw > 0 && self->chBw < 4) {
                self->rocParkWide = true;
                acqRc = self->roc(true);
                if (acqRc == 0) self->rocHeld = true;
            }
            int bssRc = self->linkUp ? (int)self->bssInfo(true) : -1;
            int staRc = self->linkUp ? self->staRec(2, false, self->aid) : -1;
            int rlmRc = self->linkUp ? self->setChannelContext(true) : -1;
            int speRc = -1;
            if (self->linkUp && self->heLadderAuto && self->heLadderOn) {
                const int rc = self->heSpeRate();
                speRc = rc ? rc : (int)self->heRate.mcs;
            }
            self->setNum("MtkProbeAbortRc", (uint32_t)abortRc);
            self->setNum("MtkProbeAcqRc", (uint32_t)acqRc);
            self->setNum("MtkProbeBssRc", (uint32_t)bssRc);
            self->setNum("MtkProbeStaRc", (uint32_t)staRc);
            self->setNum("MtkProbeRlmRc", (uint32_t)rlmRc);
            self->setNum("MtkProbeSpeMcs", (uint32_t)speRc);
            self->setProperty("MtkProbeLast", "wide-upgrade");
            return speRc == -1 || speRc >= 0 ? kIOReturnSuccess : speRc;
        }
        if (kv[0] == MTK_TUNE_ROC_ABORT || kv[0] == MTK_TUNE_ROC_WIDE_REARM) {
            int abortRc = -1, acqRc = -1;
            if (self->rocHeld) { abortRc = self->roc(false); if (abortRc == 0) self->rocHeld = false; }
            self->parkRelAtMs = 0;
            if (kv[0] == MTK_TUNE_ROC_WIDE_REARM && self->linkUp && self->htActive && self->chBw > 0 && self->chBw < 4) {
                self->rocParkWide = true;                 // one-shot: describe the park at the negotiated width
                acqRc = self->roc(true);
                if (acqRc == 0) self->rocHeld = true;
            }
            self->setNum("MtkProbeAbortRc", (uint32_t)abortRc);
            self->setNum("MtkProbeAcqRc", (uint32_t)acqRc);
            self->setNum("MtkProbeChbw", (uint32_t)self->chBw);
            self->setNum("MtkProbeCenter", (uint32_t)self->chCenter);
            self->setProperty("MtkProbeLast", kv[0] == MTK_TUNE_ROC_ABORT ? "roc-abort" : "roc-wide-rearm");
            return kIOReturnSuccess;
        }
        if (kv[0] == MTK_TUNE_TXD6) {
            if (self->heLadderOn || self->heLadderPending) self->setHeLadder(false);  // the explicit experiment takes ownership
            self->txd6Override = (kv[1] > 0x3fff) ? 0xffffffff : kv[1];
            self->setNum("MtkTxD6Override", self->txd6Override);
            return kIOReturnSuccess;
        }
        if (kv[0] == MTK_TUNE_TX_INFLIGHT || kv[0] == MTK_TUNE_TX_INFLIGHT_BA) {
            // window sweep, non-privileged for the rate work
            self->setTxInflightCap(kv[0] == MTK_TUNE_TX_INFLIGHT_BA, kv[1]);
            char s[64]; snprintf(s, sizeof(s), "ba %u noba %u", self->txCapBa, self->txCapNoBa); self->setProperty("MtkW6TxInflightCaps", s);
            return kIOReturnSuccess;
        }
        if (kv[0] == MTK_TUNE_BA_RX_FAKE) {
            // d144: the firmware never forwards the AP's ADDBA request (Action frames are consumed inside the
            // firmware), so the normal accept path never runs. The AP's pending session is visible in its
            // debugfs agg_status TX DTKN. kv[1] = that dialog token: program the FW as a BA recipient for TID 0
            // and send the token-matched ADDBA response the AP is waiting for (agent D phase-2 bypass).
            uint8_t token = (uint8_t)kv[1];
            self->rxBaStart(0, 0, 64);
            int rc = self->staBa(0, 0, 64, false, true);
            uint8_t r[24 + 9];
            self->baActionHeader(r, 1);
            r[26] = token;
            put16(r + 27, 0);                       // status 0: accept
            put16(r + 29, (uint16_t)(0x2 | (0 << 2) | (64 << 6)));   // immediate, TID 0, window 64
            put16(r + 31, 0);
            bool queued = self->txMgmt(r, sizeof(r), 13, 3, 0);
            if (!rc && queued) { self->baRxSessions++; }
            self->setNum("MtkBaRxFakeRc", (uint32_t)rc | (queued ? 0 : 0x10000));
            self->setNum("MtkW9Ba", (uint32_t)rc);
            return kIOReturnSuccess;
        }
        if (kv[0] == MTK_TUNE_BA_TX_FORCE) {
            if (!kv[1]) { self->forceTxBa = false; self->setNum("MtkBaForceTxRc", 0xffffffffu); return kIOReturnSuccess; }
            // The AP accepted our ADDBA request (its agg_status shows TID0 RX=1 with our dialog token), but the
            // firmware never forwards the response frame to the host, so the normal state machine stays at 1.
            // Program the operational TX BA session directly (mt7925_mcu_uni_tx_ba(true) equivalent) and let
            // the firmware aggregate. Reversible: key value 0 disables.
            // kv[1]==1: start the window at the sequence number the hardware is about to assign,
            // taken from the newest TX status record, so the peer's window covers our next frames.
            // kv[1]==2 keeps the old fixed-SSN path for comparison. A wrong SSN far outside the
            // 64-frame window is what made the d202 fixed-SSN attempt useless.
            uint16_t ssn;
            if (kv[1] == 1) {
                if (!self->txsRecords) { self->setNum("MtkBaForceTxRc", 0xfffffffeu); return kIOReturnSuccess; }
                ssn = self->txSeqOwn ? self->txDataSeq : (uint16_t)(((self->txsLastSeq + 1) & 0xfff));
            } else {
                ssn = (uint16_t)(self->baSsnLiveValid ? self->baSsnLive : (self->txBaSsn ? self->txBaSsn : 0));
            }
            int rc = self->staBa(0, ssn, 64, true, true);
            if (!rc) self->baLastNoticeWin = ssn;   // record the SSN actually programmed
            if (!rc) { self->txBaState = 2; self->txBaWin = 64; self->baTxSessions++; self->forceTxBa = true; }
            self->setNum("MtkBaForceTxRc", (uint32_t)rc);
            self->setNum("MtkForceTxBa", self->forceTxBa ? 1 : 0);
            return kIOReturnSuccess;
        }
        if (kv[0] == MTK_TUNE_TXSEQ) {             // d216: host-assigned data sequence numbers
            self->txSeqOwn = kv[1] != 0;
            self->txDataSeq = 0;
            self->setNum("MtkTxSeqOwn", self->txSeqOwn ? 1 : 0);
            return kIOReturnSuccess;
        }
        if (kv[0] == MTK_TUNE_FIXRATE) {           // d233: MCU_UNI_CMD_RA(0x2f) tag15 fixed rate
            // value >= 0x100 packs (bw<<8)|(mcs<<4)|nss so the bandwidth code can be swept live;
            // anything else keeps the HE / 80 MHz / MCS11 / 2SS default that was accepted in d232.
            uint8_t bw = 2, mcs = 11, nss = 2;
            if (kv[1] >= 0x100) {
                bw = (uint8_t)((kv[1] >> 8) & 0xff);
                mcs = (uint8_t)((kv[1] >> 4) & 0xf);
                nss = (uint8_t)(kv[1] & 0xf);
                if (nss < 1 || nss > 2) nss = 2;
                if (mcs > 11) mcs = 11;
            }
            self->setFixRate(8, bw, mcs, nss);
            self->setNum("MtkFixRateArg", (uint32_t)kv[1]);
            return kIOReturnSuccess;
        }
        if (kv[0] == MTK_TUNE_HE_LADDER) {
            if (kv[1] && self->heTxRefs.referencing) return kIOReturnBusy;
            self->heLadderManual = kv[1] != 0;
            return self->setHeLadder(self->heLadderManual);
        }
        if (kv[0] == MTK_TUNE_ADM_CLEAR) {
            // d164: the WTBL admission counters (airtime admission) may fill up over use and deny new data
            // frames (the "works for ~15 minutes then the data plane dies" signature). Clear them live for both
            // records exactly like hwPrep does at boot (mt7925_mac_init does all 128 entries once).
            static const uint16_t wcids[2] = {BMC_WCID, AP_WCID};
            for (int i = 0; i < 2; i++) {
                self->rmw(WTBL_UPDATE, 0xfff | (1u << 14), wcids[i] | (1u << 14));
                self->pollMsec(WTBL_UPDATE, 1u << 31, 0, 50, 1);
            }
            self->setNum("MtkAdmClears", ++self->admClears);
            return kIOReturnSuccess;
        }
        if (kv[0] == MTK_TUNE_ARP_IP) {
            // d161: keep the value in network byte order so the memcmp against the frame's TPA bytes works
            self->arpProxyIp = __builtin_bswap32(kv[1]);
            self->setNum("MtkArpProxyIp", self->arpProxyIp);
            return kIOReturnSuccess;
        }
        if (kv[0] == MTK_TUNE_STA_NEW) {
            self->staNewOn = kv[1] != 0;
            self->setNum("MtkStaNewOn", self->staNewOn ? 1 : 0);
            return kIOReturnSuccess;
        }
        if (kv[0] == MTK_TUNE_SPE_HINT || kv[0] == MTK_TUNE_SPE_RATE) {
            const bool enable = kv[1] <= 0x3fff;
            if (enable && self->heTxRefs.referencing) return kIOReturnBusy;
            if (self->heLadderOn || self->heLadderPending) self->setHeLadder(false);
            if (enable) {
                const int rc = self->writeSpeSlot26((uint16_t)kv[1]);
                if (rc != kIOReturnSuccess) return rc;
                self->setNum("MtkSpeRate", kv[1]);
            }
            self->speHintOnly = enable && kv[0] == MTK_TUNE_SPE_HINT;
            self->txd6Override = enable ? (26u << 16) | 0x1c : 0xffffffff;
            self->setNum("MtkTxD6Override", self->txd6Override);
            return kIOReturnSuccess;
        }
        return kIOReturnBadArgument;
    }
    case kMtkUcTune: {
        const uint32_t *kv = static_cast<const uint32_t *>(in);
        if (kv && kv[0] == MTK_TUNE_TX_AMSDU_GRANT_SUPPRESS) {
            if (!kv[1]) {
                self->txAmsduGrant.cancelHwAmsduSuppression();
                self->setNum("MtkTxAmsduGrantSuppressActive", 0);
                self->setNum("MtkTxAmsduGrantSuppressRequestedSec", 0);
                return kIOReturnSuccess;
            }
            if (kv[1] > MtkTxAmsduGrant::maxSuppressSeconds) return kIOReturnBadArgument;
            if (!self->txAmsduGrantSuppressEligible() ||
                !self->txAmsduGrant.armHwAmsduSuppression(uint32_t(self->ioNowMs()), kv[1])) {
                self->txAmsduGrant.cancelHwAmsduSuppression();
                self->setNum("MtkTxAmsduGrantSuppressActive", 0);
                self->setNum("MtkTxAmsduGrantSuppressRequestedSec", kv[1]);
                return kIOReturnNotReady;
            }
            self->setNum("MtkTxAmsduGrantSuppressActive", 1);
            self->setNum("MtkTxAmsduGrantSuppressRequestedSec", kv[1]);
            return kIOReturnSuccess;
        }
        if (kv && kv[0] == MTK_TUNE_CSI_CAPTURE)
            return kv[1] ? kIOReturnBadArgument : self->startCsiCapture();
        if (kv && kv[0] == MTK_TUNE_IPI_PROBE)
            return kv[1] ? kIOReturnBadArgument : self->startIpiProbe();
        if (kv && kv[0] == MTK_TUNE_SRAM_WINDOW)
            return kv[1] ? kIOReturnBadArgument : self->startSramWindow();
        if (kv && kv[0] == MTK_TUNE_FW_LOG_CONFIG)
            return kv[1] ? kIOReturnBadArgument : self->queryFwLogConfig();
        if (kv && kv[0] == MTK_TUNE_FW_LOG_DATA)
            return kv[1] ? kIOReturnBadArgument : self->sampleFwRingData();
        if (kv && kv[0] == MTK_TUNE_FW_LOG_HEADER)
            return kv[1] ? kIOReturnBadArgument : self->sampleFwLogHeader();
        if (kv && kv[0] == MTK_TUNE_FW_LOG_BASE)
            return kv[1] ? kIOReturnBadArgument : self->queryFwLogBase();
        if (kv && kv[0] == MTK_TUNE_NEXT_ASSOC_PHY) {
            if (kv[1] > MtkNextAssocPhy::Ac) return kIOReturnBadArgument;
            if (kv[1] && (!self->isMt7927 || self->tgtRfBand != MTK_RF_5G ||
                self->joinState != 5 || !self->linkUp || !self->portOpen || self->fwDead ||
                self->disconnectPending || self->switchPending))
                return kIOReturnNotReady;
            // Capture the current peer under the gate. No link state or firmware
            // command changes until an actual new join prepares its over-air IEs.
            self->nextAssocPhy.arm(kv[1] ? ehtPeerKey(self->tgtBssid) : 0, (uint8_t)kv[1]);
            self->setNum("MtkNextAssocPhyLimit", kv[1]);
            return kIOReturnSuccess;
        }
        if (kv && kv[0] == MTK_TUNE_HIGH_BAND_POWER_REPORT) {
            if (kv[1] != 0) return kIOReturnBadArgument;
            if (!self->isMt7927 || self->devBand != 1 || self->tgtRfBand != MTK_RF_5G ||
                self->joinState != 5 || !self->linkUp || !self->portOpen || self->fwDead ||
                self->scanRunning || self->awdlRocHeld || self->disconnectPending || self->switchPending)
                return kIOReturnNotReady;
            int peak = -128;
            const int rc = self->readHighBandPower(peak);
            self->setNum("MtkHighBandPowerReportRc", (uint32_t)rc);
            return rc ? kIOReturnError : kIOReturnSuccess;
        }
        if (kv && kv[0]==MTK_TUNE_SIX_SCAN) {
            const int rc=self->requestSixScan(kv[1]);
            return !rc ? kIOReturnSuccess : (rc == -2 ? kIOReturnNotReady : kIOReturnBadArgument);
        }
        if (!kv || kv[1] > 1000) return kIOReturnBadArgument;
        if (kv[0] == MTK_TUNE_TX_INFLIGHT_BA || kv[0] == MTK_TUNE_TX_INFLIGHT)
            self->setTxInflightCap(kv[0] == MTK_TUNE_TX_INFLIGHT_BA, kv[1]);
        else if (kv[0] == MTK_TUNE_STALL_SEC) { self->super.stall_ms = kv[1] * 1000; self->setNum("MtkStallSec", kv[1]); return kIOReturnSuccess; }
        else if (kv[0] == MTK_TUNE_STALL_TEST) { self->stallFreezeRx = kv[1] != 0; return kIOReturnSuccess; }
        else return kIOReturnBadArgument;
        char s[64];
        snprintf(s, sizeof(s), "ba %u noba %u", self->txCapBa, self->txCapNoBa);
        self->setProperty("MtkW6TxInflightCaps", s);
        return kIOReturnSuccess;
    }
    default:
        return kIOReturnUnsupported;
    }
}
