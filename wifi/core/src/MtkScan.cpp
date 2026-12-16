// <wtl> project: mtkwlan | file: src/MtkScan.cpp | author: watchthelight </wtl>
// SPDX-License-Identifier: ISC AND BSD-3-Clause-Clear
// W4: firmware commands after the firmware runs (hwInit), then firmware scans, listed as Mtk* properties.
// Command layouts are ported from Linux mt76 v6.18 (Copyright (C) 2023 MediaTek Inc., ISC):
//   mt7925/mcu.c fill_message (UNI txd), get_nic_capability, set_eeprom, set_channel_domain, hw_scan;
//   mt76_connac_mcu.c uni_add_dev; mt7925/init.c mac_init (MDP RX length, de-AMSDU); mt7925/mac.c fill_rx
//   (RXD group layout, P-RXV RCPI).
// The minimal post-firmware sequence (NIC capability, DEV_INFO, BSS_INFO, domain, scan, skipping the
// rest of init_hardware) and the beacon locator fallback in mtkParseFrame follow itlmt7925
// (github.com/thanhnndev/ga403wm-hackintosh, kexts/itlmt7925/itlmt7925_m2.cpp and _m3.cpp,
// Copyright (c) 2026 thanhnndev and contributors, BSD-3-Clause-Clear). Its values were checked against
// Linux. Where they differ we follow Linux: EFUSE format WHOLE (1), MAX_RX_LEN shifted into bits 15:3.
// The scan includes the DFS channels 52-144, marked passive (NO_IR | RADAR).
// 0.9.0 (W1): the one-shot scanStage became hwInit (hardware ready) plus a scan machine driven from the tick
// (scanStart / scanService) that fills a BSS cache (bssNote) with each network's security from its RSN or WPA
// element (mtk_rsn_parse in MtkSupp.c). The connection manager in MtkJoin.cpp picks from that cache.

#include "MtkWlan.hpp"
#include "MtkLegacyScanPlan.hpp"
#include "MtkNicCapabilities.hpp"

namespace {
constexpr uint32_t MCU_UNI_TXD_LEN = 48;   // struct mt76_connac2_mcu_uni_txd
constexpr uint8_t UNI_DEV_INFO_UPDATE = 0x01, UNI_BSS_INFO_UPDATE = 0x02, UNI_CHIP_CONFIG = 0x0e,
                  UNI_SET_DOMAIN_INFO = 0x15, UNI_SCAN_REQ = 0x16, UNI_EFUSE_CTRL = 0x2d,
                  UNI_SET_DBDC_PARMS = 0x28;   // MCU_UNI_CMD(SET_DBDC_PARMS) = 0x28 + SET_DBDC_PARMS (0)
constexpr uint8_t MCU_CMD_ACK = 1u << 0, MCU_CMD_UNI = 1u << 1, MCU_CMD_SET = 1u << 2;
constexpr uint8_t EVENT_SCAN_DONE = 0x0e;      // MCU_UNI_EVENT_SCAN_DONE
constexpr uint16_t AP_WCID = 1;              // observer filter, same AP slot as MtkNet.cpp/MtkJoin.cpp
constexpr uint32_t MDP_DCR0 = 0x820cc800, MDP_DCR1 = 0x820cc804;
constexpr uint8_t UNI_BAND_CONFIG = 0x08;
// mt792x_regs.h, per band
inline uint32_t tmacCtcr0(int b) { return (b ? 0x820f4000 : 0x820e4000) + 0x0f4; }
inline uint32_t rmacBase(int b) { return b ? 0x820f5000 : 0x820e5000; }
inline uint32_t mibScr1(int b) { return (b ? 0x820fd000 : 0x820ed000) + 0x004; }
inline uint32_t dmaDcr0(int b) { return b ? 0x820f7000 : 0x820e7000; }
inline uint32_t wtbloffRscr(int b) { return (b ? 0x820f9000 : 0x820e9000) + 0x008; }
constexpr uint32_t SCAN_SETTLE_TICKS = 500, SCAN_TIMEOUT_TICKS = 20000, BSS_AGE_TICKS = 300000;
constexpr int UNICMD_DEAD_AFTER = 3;           // consecutive command timeouts before the firmware counts as dead

inline uint32_t le32(const uint8_t *p) { return (uint32_t)p[3] << 24 | (uint32_t)p[2] << 16 | (uint32_t)p[1] << 8 | p[0]; }
inline uint16_t le16(const uint8_t *p) { return (uint16_t)(p[1] << 8 | p[0]); }
inline void put16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
inline void put32(uint8_t *p, uint32_t v) { for (int i = 0; i < 4; i++) p[i] = (uint8_t)(v >> (8 * i)); }

const uint8_t kCh2[] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11 };
const uint8_t kCh5[] = { 36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 144,
                         149, 153, 157, 161, 165 };
inline bool isDfs(uint8_t ch) { return ch >= 52 && ch <= 144; }
// MT7927 DBDC band index: 0 = 2.4 GHz, 1 = 5 GHz (mt7927_band_idx). MT7925 and the pre-DBDC records use 0xff (auto).
// MtkWlan::bandOfCh (MtkWlan.hpp) is the shared copy: the join path, the ROC request and the TX descriptor band all
// have to agree on it, so it lives on the class rather than in this file's anonymous namespace.
// FCC countries keep the US set. Elsewhere the core adds 12-13 and makes 149-165 passive: listening is legal
// everywhere, and an AP heard there lets the firmware transmit (mt76 beacon hint), so no table can make it louder.
const uint8_t kCh2Extra[] = { 12, 13 };
bool fccCountry(const char *cc) {
    static const char *const fcc[] = { "US", "CA", "PR", "GU", "VI", "AS", "MP", "UM" };
    for (const char *f : fcc) if (cc[0] == f[0] && cc[1] == f[1]) return true;
    return false;
}

// mt7925_queue_rx_skb (mt7925/mac.c): RXD0 PKT_TYPE bits 31:27, PKT_FLAG bits 19:16, SW_PKT_TYPE bits 31:16.
// A frame is PKT_TYPE_NORMAL (2), or SW_PKT_TYPE FRAME (0x3801 under mask 0x380F), or RX_EVENT (7) with
// PKT_FLAG 1 (PKT_TYPE_NORMAL_MCU). a test boot showed scan results arrive on the MCU ring as the latter.
enum RxKind { RX_FRAME, RX_EVENT, RX_TXFREE, RX_TXS, RX_OTHER };
inline RxKind rxKind(const uint8_t *p, uint32_t len) {
    if (len < 4) return RX_OTHER;
    uint32_t w = le32(p), type = w >> 27, flag = (w >> 16) & 0xf, sw = (w >> 16) & 0xffff;
    if (type != 2 && (sw & 0x380f) == 0x3801) type = 2;
    if (type == 7 && flag == 1) type = 8;
    if (type == 2 || type == 8) return RX_FRAME;
    if (type == 6) return RX_TXFREE;               // PKT_TYPE_TXRX_NOTIFY
    if (type == 0) return RX_TXS;                  // PKT_TYPE_TXS
    return type == 7 ? RX_EVENT : RX_OTHER;
}

// A beacon (FC 0x80, broadcast DA) or probe response (0x50) with TA == BSSID (unicast) at offset o of the RX buffer
inline bool isBeaconAt(const uint8_t *p, uint32_t len, uint32_t o) {
    if (o + 38 > len) return false;
    uint8_t fc = p[o];
    if ((fc != 0x80 && fc != 0x50) || p[o + 1] != 0) return false;
    if (memcmp(p + o + 10, p + o + 16, 6) != 0 || (p[o + 10] & 1)) return false;
    if (fc == 0x80 && (p[o + 4] & p[o + 5] & p[o + 6] & p[o + 7] & p[o + 8] & p[o + 9]) != 0xff) return false;
    return true;
}

// A Probe Response is discovery data. Preserve the complete, time-limited
// beacon only when the advertised identity, HE and power/security data agree.
bool matchesSixBeacon(const MtkBss &b, const uint8_t *frame, unsigned len, const char *ssid,
                      unsigned ssidLen, const MtkHeIes &he) {
    if (b.ssidLen != ssidLen || memcmp(b.ssid, ssid, ssidLen) ||
        b.bcnInt != le16(frame + 32) || b.cap != le16(frame + 34) ||
        b.sixHe.capLen != he.capLen || memcmp(b.sixHe.capBody, he.capBody, he.capLen) ||
        b.sixHe.opLen != he.opLen || memcmp(b.sixHe.opBody, he.opBody, he.opLen) ||
        !he.sixBandCapSeen || b.sixHe.sixBandCap != he.sixBandCap) return false;
    const MtkEhtPeer eht = mtkEhtParsePeer(frame + 36, len - 36, true);
    if (memcmp(&b.eht, &eht, sizeof(eht))) return false;

    MtkSaeBeacon security{};
    security.capture(frame + 36, len - 36);
    if (!security.rsneLen || security.rsneLen != b.saeBeacon.rsneLen ||
        security.rsnxeLen != b.saeBeacon.rsnxeLen ||
        memcmp(security.rsne, b.saeBeacon.rsne, security.rsneLen) ||
        memcmp(security.rsnxe, b.saeBeacon.rsnxe, security.rsnxeLen)) return false;

    MtkSixIeEvidence evidence{};
    evidence.capture(frame + 36, len - 36);
    if (evidence.tail || !evidence.envelopes || evidence.envelopes != b.sixIe.envelopes ||
        evidence.envelopes > sizeof(evidence.tpe) / sizeof(evidence.tpe[0])) return false;
    for (unsigned i = 0; i < evidence.envelopes; ++i) {
        const auto &newTpe = evidence.tpe[i], &oldTpe = b.sixIe.tpe[i];
        if (newTpe.length != oldTpe.length || newTpe.length > sizeof(newTpe.data) ||
            memcmp(newTpe.data, oldTpe.data, newTpe.length)) return false;
    }
    return true;
}
} // namespace

// UNI command (mt7925_mcu_fill_message, __MCU_CMD_FIELD_UNI branch) on TX ring 15; waits for the reply
// with the same sequence number on RX ring 0 and copies it to ev (up to evMax bytes). It drains both RX rings
// while waiting, so it must never run from inside dispatchRx (the slot being dispatched would be dispatched
// again): that case returns -13 and is counted. After UNICMD_DEAD_AFTER timeouts in a row the firmware counts
// as dead and every later command returns -14 at once, so the tick does not sleep 3 s per command forever.
// soft commands (the optional MT7927 DBDC / band-1 ones) never feed that counter: their failure is a diagnostic
// value, not a reason to stop the firmware machines the 2.4 GHz path depends on.
int MtkWlan::uniCmd(uint8_t cid, const void *payload, uint32_t plen, bool query, uint8_t *ev, uint32_t evMax, uint32_t *evLen,
                    int timeoutMs, bool soft, bool wallDeadline) {
    static uint8_t msg[2048];
    static uint8_t mcuUnEid[4], mcuUnSeq[4];
    static uint32_t mcuUnLen[4], mcuUnHexLen = 0;
    static char mcuUnHex[3 * 48 + 1];
    static uint32_t mcuShortReply = 0;
    uint32_t unCount = 0;
    bool cnmRead = false;
    const uint64_t diagStart = ioNowMs();
    const bool diagGate = workLoop && workLoop->inGate();
    // Live-reload initialization is off-gate. A gated caller cannot share its static command buffer,
    // diagnostic state, or reply ring while the replacement MCU is answering W4 commands.
    if (diagGate && reloadInProgress) {
        if (evLen) *evLen = 0;
        return -14;
    }
    // Do not inspect payloads of calls the existing guard/size checks would reject before reading them.
    uint16_t diagTag = 0xffff;
    cmdTrace.begin(diagGate);
    const auto finish = [&](int rc) {
        if (cnmRead) cnmTable.waiting = false;
        return cmdTrace.finish(ioNowMs(), diagStart, cid, diagTag, soft, rc, dispatchTrace, diagGate);
    };
    if (evLen) *evLen = 0;
    if (dispatchTrace.depth != 0) {
        uniCmdInDispatch++;
        const int rc = finish(-13);
        // Capture rejection context even if the timer cannot complete its normal publication. Bounded frequency:
        // first rejection and powers of two, not every rejected command. Never clear the dispatch guard.
        if ((uniCmdInDispatch & (uniCmdInDispatch - 1)) == 0) publishIoDiag();
        return rc;
    }
    if (fwDead) { uniCmdFails++; return finish(-14); }
    if (MCU_UNI_TXD_LEN + plen > sizeof(msg)) return finish(-10);
    const bool sixPowerRead = cid == 0x2b && !query && plen == 12 && payload &&
                              static_cast<const uint8_t *>(payload)[4] == 7 &&
                              static_cast<const uint8_t *>(payload)[9] == 2;
    const bool sixPseRead = cid == 0x0d && query && plen == sizeof(MtkSixSku::pseReadRequest) &&
                            payload && !memcmp(payload,MtkSixSku::pseReadRequest,plen);
    // Interpret only these known 4-byte-header commands after the preexisting refusal paths.
    if (payload && plen >= 8 && (cid == 0x27 || cid == UNI_SCAN_REQ))
        diagTag = le16(static_cast<const uint8_t *>(payload) + 4);
    bzero(msg, MCU_UNI_TXD_LEN);
    uint8_t seq = nextSeq();
    cnmRead = MtkCnmTable::isQuery(cid, query, payload, plen);
    if (cnmRead) { cnmTable.seq = seq; cnmTable.waiting = true; }
    uint32_t total = MCU_UNI_TXD_LEN + plen;
    put32(msg + 0, (total & 0xffff) | (2u << 23) | (0x20u << 25));   // TX_BYTES, PKT_FMT CMD, Q_IDX MCU_PORT_RX_Q0
    put32(msg + 4, 1u << 14);                                         // HDR_FORMAT CMD
    put16(msg + 32, (uint16_t)(total - 32));                          // uni_txd->len
    put16(msg + 34, cid);                                             // uni_txd->cid
    msg[37] = 0xa0;                                                   // MCU_PKT_ID
    msg[39] = seq;
    uint8_t opt = query ? (MCU_CMD_ACK | MCU_CMD_UNI) : (MCU_CMD_ACK | MCU_CMD_UNI | MCU_CMD_SET);
    if (cid == UNI_CHIP_CONFIG) opt &= ~MCU_CMD_ACK;                  // HIF_CTRL / CHIP_CONFIG
    msg[42] = 0;                                                      // s2d_index H2N
    msg[43] = opt;
    memcpy(msg + MCU_UNI_TXD_LEN, payload, plen);
    int sent = txSend(txMcu, msg, total);
    bzero(msg + MCU_UNI_TXD_LEN, plen);                               // key material does not stay in the static buffer
    if (sent < 0) { uniCmdFails++; return finish(-11); }

    for (int t = 0; t < timeoutMs; t++) {
        if ((cnmRead || wallDeadline) && ioNowMs() - diagStart >= (unsigned)timeoutMs) break;
        pollRx();
        if (cnmRead && (cnmTable.complete() || cnmTable.invalid)) return finish(0);
        uint32_t len = 0;
        const uint8_t *p = rxPoll(rxMcu, &len);
        if (!p) { IOSleep(1); continue; }
        if (rxKind(p, len) != RX_EVENT) { dispatchRx(p, len, MtkDispatchTrace::MCU); rxRelease(rxMcu); continue; }
        if (handleCsiEvent(p, len, rxMcu.bufSize, MtkDispatchTrace::MCU) ||
            handleIpiEvent(p, len, rxMcu.bufSize, MtkDispatchTrace::MCU)) {
            rxRelease(rxMcu);
            continue;
        }
        const bool idleReply = bandIdle.owns(p,len,rxMcu.bufSize);
        noteEvent(p, len, MtkDispatchTrace::MCU);
        if (idleReply || sramWindow.owns(p, len, rxMcu.bufSize)) { rxRelease(rxMcu); continue; }
        // A RESULT needs its complete 44-byte RX header + 8-byte cid/status body.
        // Preserve specific payload replies, but never consume unsolicited/ROC or wrong-command results.
        uint32_t firmwareStatus = 0;
        const auto replyKind = uniReplyTrace.classify(p, len, seq, cid, firmwareStatus);
        bool match = replyKind != MtkUniReplyTrace::IGNORE;
        // A generic success ACK, grant or another payload cannot satisfy a table read.
        if (cnmRead) match = cnmTable.complete() || cnmTable.invalid ||
                             (replyKind == MtkUniReplyTrace::RESULT && firmwareStatus != 0);
        if (sixPowerRead && !firmwareStatus)
            match = replyKind == MtkUniReplyTrace::COMPAT_PAYLOAD && p[36] == 0x2a;
        if (sixPseRead && !firmwareStatus)
            match = replyKind == MtkUniReplyTrace::COMPAT_PAYLOAD && MtkSixSku::pseReadReply(p,len,seq);
        if (match && ev && evMax) {
            uint32_t c = len < evMax ? len : evMax;
            memcpy(ev, p, c);
            if (evLen) *evLen = c;
        }
        if (match) {
            rxRelease(rxMcu);
            if (!cnmRead) uniCmdTimeouts = 0;    // diagnostic reads leave link health alone
            if (replyKind == MtkUniReplyTrace::RESULT && firmwareStatus != 0) {
                ++uniCmdFails;
                return finish(MtkUniReplyTrace::FIRMWARE_REJECTED); // raw uint32 status stays in uniReplyTrace
            }
            return finish(0);
        }
        // 0.13.2d32 (ROC diagnosis): keep what the firmware actually sent back while we were waiting.
        // Header, sequence, event-kind and RESULT cid/length mismatches fall here. Recording the
        // eid/seq/len of the last four unmatched frames (plus the head bytes of the newest one) tells us
        // whether the firmware replied at all, replied on a different seq, or replied too short to match.
        if (len >= 38) {
            mcuUnEid[unCount & 3] = p[36];
            mcuUnSeq[unCount & 3] = p[37];
            mcuUnLen[unCount & 3] = len;
            if (unCount & 3) { }
            {
                uint32_t n = len < 48 ? len : 48, k = 0;
                for (uint32_t i = 0; i < n; i++) k += snprintf(mcuUnHex, sizeof(mcuUnHex) - k, "%02x", p[i]);
                mcuUnHex[k] = 0;
                mcuUnHexLen = len;
            }
            if (p[37] == seq && len < 44) mcuShortReply++;
            unCount++;
        }
        // d77: finish every read of the DMA buffer before returning its slot to the RX ring.
        // The old order released before the unmatched-event diagnostic copied p[36..37]/hex.
        rxRelease(rxMcu);
        rxUnmatched++;
    }
    if (unCount) {
        char s[128]; int off = 0;
        uint32_t shown = unCount < 4 ? unCount : 4;
        for (uint32_t k = 0; k < shown && off < 100; k++) {
            uint32_t i = (unCount - 1 - k) & 3;
            off += snprintf(s + off, sizeof(s) - off, "e%02x/s%02x/l%u ", mcuUnEid[i], mcuUnSeq[i], (unsigned)mcuUnLen[i]);
        }
        s[off] = 0;
        setProperty("MtkMcuUnmatched", s);
        setProperty("MtkMcuUnmatchedHex", mcuUnHex);
        setNum("MtkMcuUnmatchedLen", mcuUnHexLen);
    }
    setNum("MtkMcuUnmatchedCount", unCount);
    setNum("MtkMcuShortReply", mcuShortReply);
    setNum("MtkMcuSeqLast", seq);
    uniCmdFails++;
    if (soft) { uniCmdSoftFails++; return finish(-12); }
    if (++uniCmdTimeouts >= UNICMD_DEAD_AFTER && !fwDead) {
        fwDead = true;
        step("fail: firmware unresponsive (3 command timeouts), machines stopped");
    }
    return finish(-12);
}

// A command wait can dispatch its grant before roc(true) returns. Match the
// request armed before submission. Keep the last received event for diagnosis.
void MtkWlan::noteRocGrant(const uint8_t *p, uint32_t len) {
    if (!p || len <= 36 || p[36] != 0x27) return;
    joinParkGrant.observe(ioNowMs(), len >= 48 ? p + 48 : nullptr, len >= 48 ? len - 48 : 0);
    ++rocGrantsSeen;
    char hex[2 * 80 + 1] = {};
    uint32_t count = len < 80 ? len : 80;
    for (uint32_t i = 0; i < count; ++i) snprintf(hex + 2 * i, 3, "%02x", p[i]);
    setProperty("MtkRocGrantRaw", hex);
    setNum("MtkRocGrantLen", len);
    if (len < 68 || le16(p + 48) != 0 || le16(p + 50) != 20) {
        rocMalformed = true;
        return;
    }
    const uint8_t *g = p + 48;
    const uint8_t token = g[5], status = g[6], channel = g[7], band = g[9], type = g[13];
    // A failed request may carry zero channel information. Success must name
    // the requested primary and RF band. Band steering can select the DBDC index.
    if (joinRocPending && g[4] == joinParkGrant.bss && token == joinRocTok && type == 0 &&
        (status || (channel == joinParkGrant.channel && channel == tgtCh && band == (tgtRfBand == MTK_RF_6G ? 3 : (channel > 14 ? 2 : 1)) &&
                    (tgtRfBand != MTK_RF_6G || joinParkGrant.granted)))) {
        if (!status && band==MTK_RF_6G && sixRxPhases.owns(att.epoch(),att.attemptsStarted(),tgtCh,tgtBssid)) {
            sixRxPhases.grant=joinParkGrant.epoch;
            markSerStage(MtkSerFirst::Grant);
            markSixRxPhase(MtkSixRxPhases::OnGrant);
        }
        rocStatus = status;
        rocGrant = true;
        joinRocPending = false;
    }
    if (awdlRocHeld && g[4] == awdlRocBss && token == awdlRocTok && !status)
        awdlRocGranted = true;
    rocChannel = channel;
    rocReqType = type;
    rocDurationMs = le32(g + 16);
    rocGrantDd = g[14];
    const uint8_t slot = token & 3;
    rocGrantHist[slot] = {token, status, g[10], g[11], band};
    char key[24], value[64];
    snprintf(key, sizeof(key), "MtkRocGrantTok%d", slot);
    snprintf(value, sizeof(value), "tok %u status %u width %u center %u band %u", token, status, g[10], g[11], band);
    setProperty(key, value);
    setNum("MtkRocGrantTok", token);
    setNum("MtkRocGrantStatus", status);
    setNum("MtkRocGrantDd", rocGrantDd);
}

// Count an MCU event by id and keep hex of the first few (diagnostics)
void MtkWlan::noteEvent(const uint8_t *p, uint32_t len, uint8_t source) {
    const unsigned capacity = rxObservationCapacity(source);
    if (!p || len > capacity) return;
    if (handleCsiEvent(p, len, capacity, source) || handleIpiEvent(p, len, capacity, source)) return;
    if (workLoop && workLoop->inGate() && !reloadInProgress && sixSku.observe(p,len)) {
        char receipt[100];
        snprintf(receipt,sizeof(receipt),"submitted %u seq %u rc %d status 0x%08x",
                 sixSku.submitted,unsigned(sixSku.errorSeq),sixSku.reject,sixSku.status);
        setProperty("MtkSixSkuReject",receipt);
        sixSkuOutcome("firmware rejected SKU",sixSku.reject);
        if (tgtRfBand == MTK_RF_6G) {
            sixPowerVerified = sixPowerEhtVerified = false;
            if (joinState > 1) disconnectPending = true;
        }
    }
    // The reload worker also drains events off-gate; only the gated consumer
    // may touch this one-shot transaction.
    if (len >= 44 && (p[36] == MtkFwLogBase::eid || p[36] == 1) && fwLogBase.reserved(p[37]) &&
        workLoop && workLoop->inGate() && !reloadInProgress && fwLogBase.state == MtkFwLogBase::Pending &&
        (fwLogBase.expire(ioNowMs(), att.epoch(), fwDead) || fwLogBase.observe(p, len, capacity, source)))
        publishFwLogBase();
    if (workLoop && workLoop->inGate() && !reloadInProgress && fwLogConfig.active() &&
        len >= 44 && (p[36] == 7 || p[36] == 1) && fwLogConfig.reserved(p[37]) &&
        (fwLogConfig.expire(ioNowMs(), fwLogConfigOwner()) || fwLogConfig.observe(p, len, capacity, source)))
        publishFwLogConfig();
    if (sramWindow.owns(p, len, capacity)) noteSramWindow(p, len, capacity, source);
    else if (bandIdle.owns(p,len,rxObservationCapacity(source))) noteBandIdle(p,len,source);
    const unsigned long long msgBefore = txObserve.msgDecode.samples;
    txObserve.event(p, len, rxObservationCapacity(source), source, AP_WCID); // prefix diagnostics only; no legacy txStatus side effects
    // d83: only when explicitly enabled, only for a record that just passed the field-domain checks.
    if (msgAckEnabled && txObserve.msgDecode.samples > msgBefore) txStatusMsg(txObserve.lastMsg);
    baEventTrace.observe(p,len,rxObservationCapacity(source),AP_WCID);
    if (!deauthPending)
        txAmsduGrant.observe(p, len, rxObservationCapacity(source), AP_WCID);
    rxEvents++;
    if (len < 44) { evShort++; return; }
    evCount[p[36]]++;
    if (MtkHomeNoise::event(p,len,rxObservationCapacity(source))) noteNoise(p,len,source);
    if (p[36] == MtkLmacMib::cid || p[36] == 1) noteLmacReply(p, len, source);
    if (p[36] == 0x29) {
        const int info = MtkBssAbsence::decode(p, len, rxObservationCapacity(source));
        if (info >= 0) bssAbsence.record(info, ioNowMs(), att.epoch(), att.attemptsStarted(), joinState);
    }
    if (p[36] == EVENT_SCAN_DONE) {
        if (sixScan.active) sixScan.scanDone(p,len,rxObservationCapacity(source));
        else if (!sixScan.seq || len<48 || (p[44]&0x7f)!=sixScan.seq || scanCache.seq==sixScan.seq) {
            scanCache.observe(p, len, rxObservationCapacity(source));
            if (!(scanCache.partial.active || scanCache.activeForce || scanCache.rxRecovery) || scanCache.sawBasic)
                scanDone = true;
        }
    }
    // Firmware consumed the peer's ADDBA/DELBA Action frame and reports it as a BA_OFFLOAD
    // notice. Rebuild the management frame the host state machine already understands, so the
    // recipient reorder window and the STA_REC_BA(recipient) record are programmed and the
    // matched ADDBA response is sent. The rebuild always uses the TLV that was selected, never
    // a fixed offset: a different peer's TLV may precede ours in the same event.
    if (p[36] == 0x2c && rxBaOn && linkUp && portOpen) {
        uint32_t ignored = 0, truncated = 0;
        const MtkBaNoticeAction act = MtkBaNoticeParse::parse(p, len, rxObservationCapacity(source),
                                                              AP_WCID, ignored, truncated);
        baFwNoticeRejects += ignored + truncated;
        uint8_t out[40];
        if (act.kind == MtkBaNoticeAction::ADD) {
            // A repeated notice for the agreement we already hold must still get its response:
            // the AP retries with the same token when our first response was lost. Only the
            // reorder reset is redundant, and re-arming an identical window is harmless.
            if (MtkBaNotice::addbaRequest(p + act.tlvOff, act.tlvLen, mac, tgtBssid, out)) {
                baQueue(out, 33);
                baLastNoticeTid = act.tid; baLastNoticeToken = act.token;
                baLastNoticeSeqCtl = act.seqCtl; baLastNoticeWin = act.win;
                ++baFwAddNotices;
            } else {
                ++baFwNoticeRejects;
            }
        } else if (act.kind == MtkBaNoticeAction::DEL) {
            if (MtkBaNotice::delba(p + act.tlvOff, act.tlvLen, mac, tgtBssid, out)) {
                baQueue(out, 30);
                baLastNoticeTid = 0xff; baLastNoticeSeqCtl = 0xffff; baLastNoticeWin = 0;
                ++baFwDelNotices;
            } else {
                ++baFwNoticeRejects;
            }
        }
    }
    if (p[36] == 0x27 && len <= rxObservationCapacity(source)) {
        if (MtkCnmTable::isGrant(p, len)) noteRocGrant(p, len);
        else {
            cnmTable.observe(p, len, rxObservationCapacity(source));
            if (sixCnm.table.waiting && !reloadInProgress && workLoop && workLoop->inGate() && ioNowMs() <= sixCnm.deadline)
                sixCnm.table.observe(p, len, rxObservationCapacity(source));
        }
    }
    // d86: keep the first NIC_CAPAB (0x43) event in full, bounded, so the firmware's own capability
    // list can be enumerated offline. Passive: no parsing, no control decision, one-shot.
    if (!evCapDumped && p[36] == 0x43 && len >= 48) {
        evCapDumped = true;
        const uint32_t n = len < 448 ? len : 448;
        const uint32_t per = 112;                       // 112 bytes per property, four properties
        for (uint32_t c = 0; c < 4; ++c) {
            char key[24], hex[2 * 112 + 1];
            uint32_t k = 0;
            const uint32_t base = c * per;
            for (uint32_t i = 0; i < per && base + i < n; ++i)
                k += snprintf(hex + k, sizeof(hex) - k, "%02x", p[base + i]);
            hex[k] = 0;
            snprintf(key, sizeof(key), "MtkEvCap%u", c);
            setProperty(key, hex);
            if (base >= n) break;
        }
        setNum("MtkEvCapLen", n);
        setNum("MtkEvCapTotal", len);
    }
    // d289: parse the TX_DONE TLV (tag 0 = MSG, 32-byte mt7928_uni_txdone_event) and publish the per-class
    // aggregates: the management frames (the association) are known to succeed, the data frames (the first
    // flow) wedge. Comparing tx_count / tx_pwr / status between the classes says whether the failure is in
    // the WTBL power/rate binding or in the air.
    if (len >= 80 && p[36] == 0x2d && p[48] == 0 && p[49] == 0 && p[50] == 0x20 && p[51] == 0) {
        const uint8_t *e = p + 52;
        const uint8_t pid = e[0], status = e[1], wcid = e[4], txCount = e[5], tid = e[9], bw = e[12], pwr = e[13];
        if (workLoop && workLoop->inGate()) {
            if (const auto *auth=authAir.get(pid); auth && wcid==AP_WCID && len>=84) {
                char line[128];
                snprintf(line,sizeof(line),"epoch %u attempt %u ch %u pid %u status %u count %u tid %u bw %u powerRaw %02x",
                         auth->epoch,auth->attempt,auth->channel,pid,status,txCount,tid,bw,pwr);
                setProperty(auth->band==MTK_RF_6G ? "MtkSixAuthDone" : "MtkFiveAuthDone",line);
            }
        }
        if (tid == 0) {                      // data class (the mgmt frames go out on the mgmt path with tid 0xff)
            if (!d289DataDumped && txDoneDataN < 900) {
                txDoneDataN++;
                if (txDoneDataN == 1) d289DataFirst = (uint32_t)status | (uint32_t)txCount << 8 | (uint32_t)pwr << 16;
            }
        } else if (txDoneMgmtN < 900) txDoneMgmtN++;
        if (!d289DataDumped && txDoneDataN >= 16 && txDoneMgmtN >= 4) d289DataDumped = true;
        // Atomic transport only; parsing, caps and the lifetime-sticky First remain unchanged.
        hotDiag.txDone(txDoneDataN, txDoneMgmtN, d289DataFirst,
                       (uint32_t)status | (uint32_t)txCount << 8 | (uint32_t)wcid << 16 | (uint32_t)bw << 24);
    }
    // d288: dump the first four TX_DONE events (0x2d) in full so their TLV layout can be decoded offline.
    // The firmware reports 100+ of these while the air stays empty, so the payload is the best evidence of
    // what the WF core thinks happened to each data frame.
    if (txDoneDumps < 4 && p[36] == 0x2d) {
        char key[24], hex[2 * 224 + 1];
        uint32_t n = len < 224 ? len : 224, k = 0;
        for (uint32_t i = 0; i < n; i++) k += snprintf(hex + k, sizeof(hex) - k, "%02x", p[i]);
        hex[k] = 0;
        snprintf(key, sizeof(key), "MtkTxDoneDump%u", txDoneDumps++);
        setProperty(key, hex);
        setNum("MtkTxDoneLen", len);
    }
    if (p[36] == 0x04) {
        uint64_t receivedMs = 0;
        fwLog.capture(p, len, capacity, [&](unsigned index, MtkFwLog::Text text) {
            char key[24], line[200];
            text.render(line, sizeof(line));
            snprintf(key, sizeof(key), "MtkFwLog%u", index);
            setProperty(key, line);
            setNum("MtkFwLogN", index + 1);
        }, [&](const char *key, MtkFwLog::Text text) {
            if (!receivedMs) receivedMs = ioNowMs();
            const int prefix = snprintf(fwLogPhyRecord, 96, "host_ms %llu event %u ring %u tlv_off %u line_off %u ",
                                        receivedMs, evCount[0x04], unsigned(source), text.tlvOffset, unsigned(text.data - p));
            if (prefix >= 0 && prefix < 96) {
                text.render(fwLogPhyRecord + prefix, sizeof(fwLogPhyRecord) - unsigned(prefix));
                setProperty(key, fwLogPhyRecord);
            }
        });
    }
    if (evDumps < 4 && p[36] != 0x01) {       // 0x01 = command results, already counted
        char key[24], hex[3 * 64 + 1];
        uint32_t n = len < 64 ? len : 64, k = 0;
        for (uint32_t i = 0; i < n; i++) k += snprintf(hex + k, sizeof(hex) - k, "%02x", p[i]);
        snprintf(key, sizeof(key), "MtkEvDump%u", evDumps++);
        setProperty(key, hex);
    }
}

// mt792x_mac_init_band (mt792x_mac.c), called for band 0 and 1
void MtkWlan::macInitBand(int b) {
    rmw(tmacCtcr0(b), 0x3f, 0x3f);                                 // INS_DDLMT_REFTIME
    rmw(tmacCtcr0(b), (1u << 18) | (1u << 17), (1u << 18) | (1u << 17));
    rmw(rmacBase(b) + 0x3c4, 1u << 30, 1u << 30);                  // RMAC_MIB_TIME0 RXTIME_EN
    rmw(rmacBase(b) + 0x380, 1u << 30, 1u << 30);                  // RMAC_MIB_AIRTIME0 RXTIME_EN
    rmw(mibScr1(b), (1u << 8) | (1u << 9), (1u << 8) | (1u << 9)); // TXDUR / RXDUR
    rmw(dmaDcr0(b), 0xfff8, 1536u << 3);                           // MAX_RX_LEN
    rmw(dmaDcr0(b), 1u << 23, 0);                                  // RXD_G5 off
    rmw(wtbloffRscr(b), (3u << 30) | (3u << 24), 3u << 24);        // RCPI mode 0, param 3
}

// One RX packet from either ring (mt7925_queue_rx_skb classification). Frames go to the data path from the
// association on (joinState 3 = association request sent), so a message 1 or a deauthentication arriving while
// the post-association commands run is not lost; before that only the beacon locator sees them.
void MtkWlan::dispatchRx(const uint8_t *p, uint32_t len, uint8_t source) {
    if (len >= 4) rxTypes[le32(p) >> 27]++;
    const uint8_t kind = rxKind(p, len);
    const auto parent = dispatchTrace.enter(ioNowMs(), source, kind, workLoop && workLoop->inGate());
    switch (kind) {
    case RX_FRAME:
        if (len>=32 && (source!=MtkDispatchTrace::MCU || len<=rxObservationCapacity(source))) {
            dispatchTrace.current.frameWire=le32(p)>>16;
            if (sixRxPhases.active && workLoop && workLoop->inGate() && !reloadInProgress &&
                sixRxPhases.owns(att.epoch(),att.attemptsStarted(),tgtCh,tgtBssid)) {
                const unsigned ring=source==MtkDispatchTrace::DATA ? 4 : source==MtkDispatchTrace::DATA1 ? 5 :
                                    source==MtkDispatchTrace::MCU ? 6 : 0;
                sixRxPhases.frame(ring,p[13]);
            }
        }
        // DATA frames were already bounded by dataRxChain; MCU frames occupy one DMA slot.
        if (source == MtkDispatchTrace::MCU && len > rxObservationCapacity(source)) break;
        if (len>=62 && workLoop && workLoop->inGate() && joinState==2 && wantFc==0xb0 &&
            (tgtRfBand==MTK_RF_5G || (tgtRfBand==MTK_RF_6G && wantOwe))) {
            const uint32_t d1=le32(p+4),d2=le32(p+8);
            const unsigned off=rxFrameOffset(d1,d2);
            if (off<=len-30) {
                const uint8_t *f=p+off;
                if (f[0]==0xb0 && !memcmp(f+4,mac,6) && !memcmp(f+10,tgtBssid,6) && !memcmp(f+16,tgtBssid,6)) {
                    char line[176];
                    snprintf(line,sizeof(line),"epoch %u attempt %u source %u rxdCh %u d1 %08x d2 %08x last %u off %u len %u fc1 %02x alg %u transaction %u status %u",
                             att.epoch(),att.attemptsStarted(),source,p[13],d1,d2,(rxCtrl>>30)&1,
                             off,len,f[1],le16(f+24),le16(f+26),le16(f+28));
                    setProperty(tgtRfBand==MTK_RF_6G ? "MtkSixAuthRawRx" : "MtkFiveAuthRawRx",line);
                }
            }
        }
        // The MCU RX ring can split a frame across slots. A partial 6 GHz
        // management record cannot establish a BSS or carry a complete response.
        if (len > 13 && p[13] > 180 && source == MtkDispatchTrace::MCU && !(rxCtrl & (1u << 30))) break;
        rxFrames++;
        if (len <= rxObservationCapacity(source)) (void)observeSixDiscovery(p,len); // Band-aware receive/cache owns 6 GHz.
        dispatchTrace.current.stage = MtkDispatchTrace::RATE;
        if (len >= 12) rxNoteRate(p, len, le32(p + 4));
        dispatchTrace.current.stage = MtkDispatchTrace::MGMT;
        // A partial MCU DMA slot cannot attest to the complete association IE sequence.
        if (source != MtkDispatchTrace::MCU || (rxCtrl & (1u << 30))) noteMgmt(p, len);
        if (linkUp || joinState >= 3) {
            dispatchTrace.current.stage = MtkDispatchTrace::FRAME;
            rxFrame(p, len);
        } else {
            dispatchTrace.current.stage = MtkDispatchTrace::PARSE;
            mtkParseFrame(p, len);
        }
        break;
    case RX_TXS:
        dispatchTrace.current.stage = MtkDispatchTrace::TXS;
        txObserve.txsPacket(p, len, rxObservationCapacity(source), source, AP_WCID);
        if (scanWake.pending) {
            scanWake.observe(p, len, rxObservationCapacity(source), AP_WCID, att.epoch(), att.attemptsStarted());
        }
        txStatus(p, len);
        break;
    case RX_TXFREE:
        dispatchTrace.current.stage = MtkDispatchTrace::TXFREE;
        txFree(p, len);
        break;
    case RX_EVENT:
        dispatchTrace.current.stage = MtkDispatchTrace::EVENT;
        noteEvent(p, len, source);
        break;
    default:
        rxOther++;
        break;
    }
    // All branches return here. Preserve the parent's context for legitimate stack nesting; no forced reset.
    dispatchTrace.leave(ioNowMs(), parent);
}

// The two hardware data queues can interleave independent descriptor chains.
void MtkWlan::pollRx() {
    if (stallFreezeRx) return;                  // supervisor test: the data ring goes unread until the reload
    auto drainData = [&](MtkRing &ring, MtkRxChain &chain, uint8_t source) {
        for (int guard = 0; guard < 256; guard++) {
            uint32_t len = 0;
            const uint8_t *p = rxPoll(ring, &len);
            if (!p) break;
            uint32_t frameLen = 0;
            // RXD type and group words exist only in the first segment of a packet.
            // Release every ready slot, but dispatch only a complete bounded packet.
            const uint8_t *frame = chain.feed(p, len, ring.bufSize, (rxCtrl & (1u << 30)) != 0, frameLen);
            if (frame) dispatchRx(frame, frameLen, source);
            rxRelease(ring);
        }
    };
    drainData(rxData, dataRxChain, MtkDispatchTrace::DATA);
    if (isMt7927 && rxData1On && rxData1.bufs.va)
        drainData(rxData1, data1RxChain, MtkDispatchTrace::DATA1);
    // 0.13.2d31 (BUG2): ring 7 (MT7927 RXQ_DATA2 = Linux MT_RXQ_MCU_WA, "for tx done"). Linux runs it through the same
    // NAPI as any other RX queue; we only recycle the buffers. The payload is a tx-done / tx-free style event with its
    // own header, not an 802.11 frame, so feeding it to dispatchRx (which parses 802.11 / RX_TXS / RX_TXFREE layouts of
    // the data ring) would be a guess. Dropping them costs nothing today: no code in this kext consumes tx-free
    // accounting (txSend waits on the descriptor's DMA_DONE / dma_idx, MtkFw.cpp:158-172), and the ring's only job is
    // to have legal, recycled buffers so the WFDMA is never handed a queue that does not exist.
    if (rxTxDone.desc.va) {
        for (int guard = 0; guard < 64; guard++) {
            uint32_t len = 0;
            const uint8_t *p = rxPoll(rxTxDone, &len);
            if (!p) break;
            rxTxDoneEvents++;
            rxRelease(rxTxDone);
        }
    }
}

// Where the 802.11 frame starts in an RX buffer (mt7925_mac_fill_rx): RXD 32 bytes, then groups 4, 1, 2, 3
// (16 bytes each), group 5 (96 bytes), then two-byte header pad units from RXD2.
uint32_t MtkWlan::rxFrameOffset(uint32_t rxd1, uint32_t rxd2) const {
    uint32_t off = 32;
    if (rxd1 & (1u << 19)) off += 16;                                 // group 4
    if (rxd1 & (1u << 16)) off += 16;                                 // group 1
    if (rxd1 & (1u << 17)) off += 16;                                 // group 2
    const bool hasGroup3 = (rxd1 & (1u << 18)) != 0;
    if (hasGroup3) off += 16;
    // MT6639 nic_rxd_v3 advances past C-RXV independently of P-RXV.
    if ((isMt7927 || hasGroup3) && (rxd1 & (1u << 20))) off += 96;
    return off + 2 * ((rxd2 >> 13) & 7);
}

// RSSI in dBm from the P-RXV group (word 3 bits 7:0 = RCPI of chain 0, to_rssi: (rcpi - 220) / 2), or -127
int8_t MtkWlan::rxRssi(const uint8_t *p, uint32_t len, uint32_t rxd1) {
    if (!(rxd1 & (1u << 18))) return -127;
    uint32_t off = 32;
    if (rxd1 & (1u << 19)) off += 16;
    if (rxd1 & (1u << 16)) off += 16;
    if (rxd1 & (1u << 17)) off += 16;
    if (off + 16 > len) return -127;
    uint32_t rcpi = le32(p + off + 12) & 0xff;
    if (rcpi == 0 || rcpi == 0xff) return -127;
    int v = ((int)rcpi - 220) / 2;
    if (v < -127) v = -127;
    if (v > 0) v = 0;
    return (int8_t)v;
}

// P-RXV words 0 and 2 for a received frame: the hardware's report of what it actually demodulated. Returns false
// when the frame carries no P-RXV group (bit 18 of RXD1) or the buffer is too short.
bool MtkWlan::rxPrxv(const uint8_t *p, uint32_t len, uint32_t rxd1, uint32_t *w0, uint32_t *w2) {
    const uint8_t *v = mtkRxPrxvGroup(p, len, rxd1);
    if (!v) return false;
    *w0 = le32(v);
    *w2 = le32(v + 8);
    return true;
}

// Count what the PHY actually decoded. Until now the driver read only RCPI out of the P-RXV, so "is HE really
// arriving?" had no answer: the beacon claims HE, our association request claims HE, and nothing in between
// proved a single HE frame was received. These counters are that proof, and they are also the instrument the
// next round reads after the first mtkhe=1 boot.
void MtkWlan::rxNoteRate(const uint8_t *p, uint32_t len, uint32_t rxd1) {
    uint32_t w0 = 0, w2 = 0;
    if (!rxPrxv(p, len, rxd1, &w0, &w2)) return;
    const MtkRxRate r = mtkRxRateDecode(w0, w2);
    rxRateSeen++;
    ++rxModeHist[r.mode & 15u];                     // d98: full RX PHY-mode distribution
    ++rxBwHist[r.bw > 3 ? 3 : r.bw];                // d103: bandwidth distribution over all frames
    rxRateMode = r.mode;
    rxRateMcs = r.mcs;
    rxRateNss = r.nss;
    rxRateBw = r.bw;
    rxRateGi = r.gi;
    if (mtkRxRateIsHe(r.mode)) {
        rxHeFrames++;
        {   // d96 E2: rolling window of the most recent HE frames, so the dump reflects data frames too
            const uint32_t slot = prvxDumpSeq++ & 7u;
            prvxDump[slot][0] = w0;
            prvxDump[slot][1] = w2;
            if (prvxDumpCount < 8) prvxDumpCount++;
        }
        if (!r.valid) rxHeBadMcs++;                 // 12..15: HW mask allows it, HE MCS does not
        else {
            ++rxHeBwHist[r.bw > 3 ? 3 : r.bw];      // d103: HE-only bandwidth distribution
            rxHeMcsMax = r.mcs > rxHeMcsMax ? r.mcs : rxHeMcsMax;
            rxHeNssMax = r.nss > rxHeNssMax ? r.nss : rxHeNssMax;
            rxHeBwMax = r.bw > rxHeBwMax ? r.bw : rxHeBwMax;
        }
    }
}

// Pure receive path. Ordinary data exits on frame type before parsing any IEs.
bool MtkWlan::observeSixDiscovery(const uint8_t *p, uint32_t len) {
    if (!sixScan.capable || !p || len < 32) return false;
    const uint8_t encoded=p[13];
    const bool six=encoded>180;
    const uint32_t rxd1=le32(p+4), rxd2=le32(p+8), rxd3=le32(p+12);
    const unsigned off=rxFrameOffset(rxd1,rxd2);
    if (off>len || len-off<38 || (rxd1 & ((1u<<25)|(1u<<26))) ||
        (rxd2 & ((1u<<7)|(1u<<23)|(1u<<24))) || (rxd3 & (1u<<24)) || !isBeaconAt(p,len,off))
        return six; // The unmodified 00A6 cache cannot represent 6 GHz.
    const uint8_t *f=p+off;
    if (six) {
        if (encoded<=239) sixScan.notePeer(f,len-off,uint8_t(1+4*(encoded-181)));
    } else if (encoded && encoded<=180) {
        const uint8_t hwBand = (rxd1 >> 27) & 3;
        if (f[0]==0x80 && encoded==tgtCh && bandIdle.wantsBeacon(hwBand,ipi.canArm()) &&
            (rxCtrl & (1u<<30)) && !memcmp(f+10,tgtBssid,6) && !memcmp(f+16,tgtBssid,6)) {
            MtkBandIdleQuery::Owner owner{};
            if (bandIdleOwner(owner) && owner.band==hwBand) {
                const uint64_t tsf=le32(f+24) | (uint64_t(le32(f+28))<<32);
                bandIdle.beacon(owner,ioNowMs(),tsf);
            }
        }
        const bool targetBeacon = isMt7927 && linkUp && joinState == 5 && tgtRfBand == MTK_RF_5G &&
                                  encoded > 14 && encoded == tgtCh && f[0] == 0x80 &&
                                  (rxCtrl & (1u << 30)) && !memcmp(f+16,tgtBssid,6) &&
                                  !reloadInProgress && !fwDead && workLoop && workLoop->inGate();
        MtkSixScan::RnrReport report{};
        const uint64_t hints=MtkSixScan::rnr(f+36,len-off-36,targetBeacon ? &report : nullptr);
        if (targetBeacon) {
            sixScan.menuHintValid = report.parsed && hints;
            sixScan.rnrFw = att.epoch();
            sixScan.rnrAttempt = att.attemptsStarted();
            ++sixScan.inspectedBeacons;
            sixScan.parsedBeacons += report.parsed;
            sixScan.withRf3Neighbors += report.parsed && hints;
            memcpy(sixScan.inspectedBssid, f + 16, 6);
            memcpy(sixScan.inspectedCountry, report.country, 2);
            sixScan.inspectedMs = ioNowMs();
        }
        if (hints) {
            const uint64_t now = ioNowMs();
            sixScan.noteRnr(hints,now);
            if (targetBeacon && !report.incomplete) {
                sixScan.lastRnr = report;
                memcpy(sixScan.rnrSource,f+16,6);
                sixScan.rnrSourceChannel = encoded;
                sixScan.rnrSeenMs = now;
                sixScan.rnrPending = true;
            }
        }
    }
    return six;
}

// Find the beacon / probe response in an RX buffer: at the offset the RXD groups give, else (the itlmt7925
// rxParseFrame approach, kept as a fallback) by scanning for FC 0x80/0x50 with TA == BSSID
void MtkWlan::mtkParseFrame(const uint8_t *p, uint32_t len) {
    if (len < 32 + 36 + 2) return;
    uint32_t rxd1 = le32(p + 4), rxd2 = le32(p + 8);
    const uint8_t encodedChannel = p[13];
    if ((rxd1 & (3u << 25)) || (rxd2 & ((3u << 23) | (1u << 7))) || (p[15] & 1)) return;
    uint32_t off = rxFrameOffset(rxd1, rxd2);
    const bool rxdBoundary = isBeaconAt(p, len, off);
    if (!rxdBoundary) {
        if (encodedChannel > 180) return; // require the RXD-declared frame boundary for 6 GHz
        bool found = false;
        for (off = 32; off + 38 <= len && off < 224; off++)
            if (isBeaconAt(p, len, off)) { found = true; break; }
        if (!found) { rxOther++; return; }
    }
    bssNoteFrame(p + off, len - off, rxRssi(p, len, rxd1), encodedChannel, rxdBoundary);
}

// An 802.11 beacon / probe response (f = frame control): SSID and channel from its elements, then the cache
void MtkWlan::bssNoteFrame(const uint8_t *f, uint32_t flen, int8_t rssi, uint8_t encodedChannel, bool rxdBoundary) {
    if (flen < 36) return;
    const uint8_t *ie = f + 36, *end = f + flen;
    char ssid[33] = {};
    const uint8_t ssidLen = mtkScanSsid(ie, flen-36, reinterpret_cast<uint8_t *>(ssid));
    uint8_t ch = 0, dtimPeriod = 0;
    bool seenTim = false, badTiming = false;
    const uint16_t interval = le16(f + 32);
    const bool fromBeacon = f[0] == 0x80 && !(f[1] & 3) && !(f[10] & 1) && !memcmp(f + 10, f + 16, 6) &&
                            (f[4] & f[5] & f[6] & f[7] & f[8] & f[9]) == 0xff;
    bool advertisesSix = false;
    // Size-based bounds, not pointer arithmetic: "ie + 2 + ie[1]" can point past one-past-the-end, which is
    // undefined behaviour that no sanitizer will report and that a malformed element length triggers directly.
    while ((size_t)(end - ie) >= 2 && (size_t)(end - ie) >= 2 + (size_t)ie[1]) {
        if ((ie[0] == 3 || ie[0] == 61) && ie[1] >= 1) {
            if (ch && ch != ie[2]) badTiming = true;
            if (ie[0] == 3 || !ch) ch = ie[2];
        } else if (fromBeacon && ie[0] == 5) {
            if (seenTim || ie[1] < 4 || ie[2] >= ie[3]) badTiming = true;
            else dtimPeriod = ie[3];
            seenTim = true;
        } else if (ie[0] == 255 && ie[1] >= 4 && ie[2] == 36 && (ie[5] & 2)) advertisesSix = true;
        ie += 2 + ie[1];
    }
    // The DS Parameter element is one byte of payload and carries no range check anywhere in 802.11, so a
    // malformed beacon can hand us any 0..255. Everything downstream (bandwidth decision, RLM, BSS record)
    // treats tgtCh as a real channel, so an impossible one has to be refused here rather than flowing through:
    // previously channel 20 produced an 80 MHz centre of 26 and channel 0 reached the firmware unchanged.
    uint8_t rfBand;
    MtkHeIes sixHe{};
    MtkSixOperation sixOperation{};
    if (encodedChannel > 180) {
        const uint8_t primary = mtkSixRxPrimary(encodedChannel);
        mtkHeCapture(f + 36, flen - 36, sixHe);
        if (!primary || !mtkSixOperation(sixHe, sixOperation) || sixOperation.primary != primary) {
            rxBadChannel++;
            return;
        }
        rfBand = MTK_RF_6G;
        ch = primary;
        noteSixPower(sixOperation, f, flen, fromBeacon && interval);
    } else if (!advertisesSix && mtkBwChAny(ch)) {
        rfBand = ch > 14 ? MTK_RF_5G : MTK_RF_2G;
    } else {
        rxBadChannel++;
        return;
    }
    rxBeacons++;
    const uint8_t rxPrimary = rfBand == MTK_RF_6G ? mtkSixRxPrimary(encodedChannel) : encodedChannel;
    if (badTiming || !interval || rxPrimary != ch || (end - ie >= 1 && ie[0] == 5)) dtimPeriod = 0;
    const bool origin = completeDiscoveryRx() && rxPrimary == ch && !badTiming &&
                        !(f[1] & 3) && !(f[10] & 1) && !memcmp(f+10, f+16, 6);
    if (rxdBoundary && origin && fromBeacon && interval && rfBand == tgtRfBand && ch == tgtCh &&
        !memcmp(f + 16, tgtBssid, 6) && canReadHomeBeacon())
        associatedBeacon.note(f, flen, ch, rfBand, ioNowMs(), rxAmsduGeneration, tgtBssid);
    if (origin && fromBeacon && rfBand == MTK_RF_6G && tgtRfBand == rfBand && ch == tgtCh &&
        joinState == 5 && portOpen && linkUp && !scanRunning && !sixScan.active && !awdlRocHeld &&
        !awdlRocGranted && !awdlPmAsleep && interval == tgtBcnInt && !memcmp(f + 16, tgtBssid, 6) &&
        sixPowerLimit != -128 && sixOperation.powerUntil && sixOperation.powerUntil == sixPowerUntil &&
        sixOperation.width == chBw && sixOperation.center == chCenter) {
        __atomic_store_n(&rxHomeBeaconMs, sixPowerUntil - MtkScanCache::sixPowerFreshMs, __ATOMIC_RELAXED);
    }
    bssNote(f, flen, ssid, ssidLen, ch, rssi, dtimPeriod, rfBand, sixHe, sixOperation, origin);
    if (dtimPeriod && joinState >= 4 && linkUp && rfBand == MTK_RF_5G && tgtRfBand == rfBand &&
        ch == tgtCh && isMt7927 && rlm6639 && !rlmLinux && !memcmp(f + 16, tgtBssid, 6)) {
        tgtBcnInt = interval;
        beaconPm.witness(interval, dtimPeriod);
    }
}

// The primary 20 MHz channels of the domain the firmware scans (kCh2 + kCh5): what the native front end reports as
// supported channels. Any thread: the arrays are constants.
uint32_t MtkWlan::coreChannels(uint8_t *list, uint32_t max) {
    uint8_t ch[sizeof(kCh2) + sizeof(kCh2Extra) + sizeof(kCh5)];
    uint32_t n2, n = domainChannels(ch, nullptr, &n2);
    if (n > max) n = max;
    memcpy(list, ch, n);
    return n;
}

// The channels of the current country: 2.4 GHz first (*n2 of them), flags (CHAN_*) per channel when asked
uint32_t MtkWlan::domainChannels(uint8_t *ch, uint32_t *flags, uint32_t *n2, const char *region) {
    bool fcc = fccCountry(region ? region : country);
    uint32_t n = 0;
    for (uint32_t i = 0; i < sizeof(kCh2); i++, n++) { ch[n] = kCh2[i]; if (flags) flags[n] = 0; }
    if (!fcc)
        for (uint32_t i = 0; i < sizeof(kCh2Extra); i++, n++) { ch[n] = kCh2Extra[i]; if (flags) flags[n] = CHAN_NO_IR; }
    *n2 = n;
    for (uint32_t i = 0; i < sizeof(kCh5); i++, n++) {
        ch[n] = kCh5[i];
        if (flags) flags[n] = isDfs(kCh5[i]) ? CHAN_NO_IR | CHAN_RADAR : (!fcc && kCh5[i] >= 149) ? CHAN_NO_IR : 0;
    }
    return n;
}

// Upsert one BSS by BSSID: the newest beacon's fixed fields and elements, its security, when it was last seen.
// The oldest entry goes when the cache is full (never the one being joined).
void MtkWlan::bssNote(const uint8_t *frame, uint32_t len, const char *ssid, uint8_t ssidLen, uint8_t ch, int8_t rssi,
                      uint8_t dtimPeriod, uint8_t rfBand, const MtkHeIes &sixHe, const MtkSixOperation &sixOperation, bool sourceFrame) {
    if (len < 36) return;
    const uint8_t *bssid = frame + 16;
    int idx = -1;
    for (int i = 0; i < nBss; i++)
        if (bss[i].rfBand == rfBand && !memcmp(bss[i].bssid, bssid, 6)) { idx = i; break; }
    if (idx < 0) {
        if (nBss < MTK_BSS_CACHE) {
            idx = nBss++;
        } else {
            // full: drop the oldest entry this scan has not heard; 2.4 GHz finds would otherwise lose to the 5 GHz
            // channels scanned after them
            uint32_t oldest = 0;
            bool stale = false;
            for (int i = 0; i < nBss; i++) {
                if (joinState && bss[i].rfBand == tgtRfBand && !memcmp(bss[i].bssid, tgtBssid, 6)) continue;
                bool s = bss[i].seenGen != bssGen;
                if (idx < 0 || (s != stale ? s : ticks - bss[i].lastSeen > oldest)) {
                    idx = i; oldest = ticks - bss[i].lastSeen; stale = s;
                }
            }
            if (idx < 0) return;
        }
        bzero(&bss[idx], sizeof(bss[idx]));
        memcpy(bss[idx].bssid, bssid, 6);
        bss[idx].rssi = -127;
    }
    MtkBss &b = bss[idx];
    if (rfBand==MTK_RF_6G && sourceFrame && frame[0]==0x80 && workLoop && workLoop->inGate() && !reloadInProgress) {
        const unsigned source=dispatchTrace.current.source;
        const uint8_t ring=source==MtkDispatchTrace::DATA ? 4 : source==MtkDispatchTrace::DATA1 ? 5 :
                           source==MtkDispatchTrace::MCU ? 6 : 0;
        if (ring) {
            if (sixScan.active)
                b.lastSixScanBeacon={ioNowMs(),sixScan.scans,dispatchTrace.current.frameWire,ring};
            if (sixRxPhases.owns(att.epoch(),att.attemptsStarted(),tgtCh,tgtBssid))
                sixRxPhases.targetBeacon(ring,ch,bssid);
        }
    }
    if (rfBand == MTK_RF_6G && frame[0] == 0x50 && !b.probe && b.ch == ch &&
        (!sixScan.active || b.sixIeScan == sixScan.scans) && bssJoinable(b, true) &&
        matchesSixBeacon(b, frame, len, ssid, ssidLen, sixHe)) {
        ++b.seen;
        return; // The beacon owns its timestamp, generation, security IEs and TPE lifetime.
    }
    const auto &partial = scanCache.partial;
    const bool named = partial.named.band == rfBand && partial.named.length && rfBand != MTK_RF_6G &&
        partial.generation == bssGen &&
        partial.scope == scanScope() && ioNowMs() < partial.namedUntil;
    // Keep a real directed probe response available to the matching scan and
    // association. A subsequent empty beacon must neither erase that result
    // nor be published with an invented SSID.
    if (named && sourceFrame && frame[0] == 0x80 && !ssidLen && b.namedProbe &&
        b.ch == ch && b.seenGen == partial.generation && partial.named.matches(b.ssid, b.ssidLen))
        return;
    memcpy(b.ssid, ssid, 33);
    b.ssidLen = ssidLen;
    if (ch && ch != b.ch) { b.ch = ch; b.dtimPeriod = 0; }
    if (dtimPeriod) {
        b.dtimPeriod = dtimPeriod;
        if (joinState && rfBand == tgtRfBand && ch == tgtCh && !memcmp(bssid, tgtBssid, 6)) tgtDtimPeriod = dtimPeriod;
    }
    // Read the complete discovery frame before the generic scan IE cache clips its tail.
    b.eht = (rfBand == MTK_RF_5G || rfBand == MTK_RF_6G) && sourceFrame
        ? mtkEhtParsePeer(frame + 36, len - 36, rfBand == MTK_RF_6G) : MtkEhtPeer{};
    b.rfBand = rfBand;
    b.probe = (frame[0] & 0xf0) == 0x50;
    b.namedProbe = named && partial.active && scanRunning && !partial.passive() &&
        sourceFrame && b.probe && !memcmp(frame + 4, mac, 6) && partial.named.matches(ssid, ssidLen);
    b.sixHe = sixHe;
    b.sixOperation = sixOperation;
    b.saeBeacon.capture(frame + 36, len - 36, rfBand == MTK_RF_6G);
    if (rfBand == MTK_RF_6G) {
        if (sourceFrame && frame[0]==0x80 && joinState && wantOwe && tgtRfBand==MTK_RF_6G &&
            !memcmp(bssid,tgtBssid,6) && (!b.saeBeacon.owe || (le16(frame+34)&0x13)!=0x11))
            disconnectPending=true;
        b.sixIe.capture(frame + 36, len - 36);
        b.sixIeScan = sixScan.active ? sixScan.scans : 0;
    }
    if (rssi != -127) b.rssi = rssi;
    b.bcnInt = le16(frame + 32);
    b.cap = le16(frame + 34);
    uint32_t n = len - 36;
    if (rfBand != MTK_RF_6G) {
        bool hasRnr = false; uint16_t prefix = 0;
        const bool intact = sourceFrame && MtkSixScan::sourceIes(frame + 36, n, sizeof(b.ie), prefix, hasRnr);
        if (!b.seen || b.seenGen != bssGen) b.rnrSourceLost = false;
        // A complete first report can replace an incomplete observation.
        // Record a loss only when an already verified RNR is lost or changed.
        else if (b.rnrIntact && b.hasScanRnr && (!intact || !MtkSixScan::sameSourceElements(
            b.ie, b.rnrReturnBytes, frame + 36, prefix))) b.rnrSourceLost = true;
        b.hasScanRnr = hasRnr; b.rnrReturnBytes = prefix; b.rnrIntact = intact;
    }
    if (rfBand == MTK_RF_6G && n > sizeof(b.ie)) {
        n = mtkSixMenuIes(b.ie, sizeof(b.ie), frame + 36, n);
    } else {
        if (n > sizeof(b.ie)) n = sizeof(b.ie);
        memcpy(b.ie, frame + 36, n);
    }
    b.ieLen = (uint16_t)n;
    b.lastSeen = ticks;
    b.seenGen = bssGen;
    b.seen++;
    bssParseSec(b);
    b.flags &= (uint8_t)~(MTK_BSS_JOINABLE | MTK_BSS_CURRENT);
    if (bssJoinable(b, false) || bssJoinable(b, true)) b.flags |= MTK_BSS_JOINABLE;
    if (joinState && b.rfBand == tgtRfBand && !memcmp(b.bssid, tgtBssid, 6)) b.flags |= MTK_BSS_CURRENT;
}

// Security of a cached BSS from its RSN element (48), WPA vendor element (dd 00 50 f2 01) or Privacy bit
void MtkWlan::bssParseSec(MtkBss &b) {
    b.sec = (b.cap & 0x10) ? MTK_SEC_WEP : MTK_SEC_OPEN;
    b.akm = b.pairwise = b.group = 0;
    b.rsnCaps = 0;
    b.flags &= (uint8_t)~(MTK_BSS_MFPC | MTK_BSS_MFPR);
    const uint8_t *wpa = nullptr;
    size_t wpaLen = 0;
    const bool fullSae = b.saeBeacon.rsneLen && !b.saeBeacon.profileError;
    const uint8_t *ies = fullSae ? b.saeBeacon.rsne : b.ie;
    const uint8_t *end = ies + (fullSae ? b.saeBeacon.rsneLen : b.ieLen);
    for (const uint8_t *ie = ies; ie + 2 <= end && ie + 2 + ie[1] <= end; ie += 2 + ie[1]) {
        mtk_rsn_info r;
        if (ie[0] == 48) {
            if (mtk_rsn_parse(ie, (size_t)(end - ie), &r) == 0) {
                b.sec = MTK_SEC_RSN;
                b.akm = r.akm;
                b.pairwise = r.pairwise;
                b.group = r.group;
                b.rsnCaps = r.caps;
                if (r.caps & MTK_RSN_CAP_MFPC) b.flags |= MTK_BSS_MFPC;
                if (r.caps & MTK_RSN_CAP_MFPR) b.flags |= MTK_BSS_MFPR;
                return;                                              // RSN wins over a WPA1 element
            }
            if (fullSae) {
                // The general scan summary caps suite lists at eight. The
                // station parser validated the whole on-air element already.
                b.sec = MTK_SEC_RSN;
                b.group = 4;
                b.akm = b.saeBeacon.owe ? MTK_AKM_OWE : MTK_AKM_SAE;
                b.pairwise = MTK_CIPHER_CCMP;
                b.rsnCaps = MTK_RSN_CAP_MFPC | MTK_RSN_CAP_MFPR;
                b.flags |= MTK_BSS_MFPC | MTK_BSS_MFPR;
                return;
            }
        } else if (ie[0] == 0xdd && ie[1] >= 4 && ie[2] == 0x00 && ie[3] == 0x50 && ie[4] == 0xf2 && ie[5] == 0x01) {
            wpa = ie;
            wpaLen = (size_t)(end - ie);
        }
    }
    if (wpa) {
        mtk_rsn_info r;
        if (mtk_rsn_parse(wpa, wpaLen, &r) == 0) {
            b.sec = MTK_SEC_WPA1;
            b.akm = r.akm;
            b.pairwise = r.pairwise;
            b.group = r.group;
        }
    }
}

// What we can join: an open network without a key; with a key an RSN network offering PSK or SAE, CCMP and a supported group
// cipher. The join owner applies the stricter PSK-versus-SAE and PMF checks once it knows which key type was requested.
bool MtkWlan::bssJoinable(const MtkBss &b, bool withKey) const {
    if (!b.ssidLen) return false;
    if (b.rfBand == MTK_RF_6G) {
        // The retained RSNE/RSNXE are populated only for ordinary SAE H2E,
        // CCMP-128 and mandatory PMF. A passive discovery alone grants no TX.
        return withKey && heOn && powerOn && (b.cap & 0x13) == 0x11 &&
               b.saeBeacon.rsneLen && (b.saeBeacon.owe || b.saeBeacon.rsnxeLen) && b.sixHe.sixBandCapSeen &&
               mtkAssocHeCapComplete(b.sixHe) && mtkHeMaxMcs(mtkHePeerMap(b.sixHe.capBody,b.sixHe.capLen,18),1) &&
               mtkHeMaxMcs(mtkHePeerMap(b.sixHe.capBody,b.sixHe.capLen,20),1) &&
               b.ch == b.sixOperation.primary && sixTargetPower(b.sixOperation) != -128;
    }
    if (!withKey) return b.sec == MTK_SEC_OPEN;
    if (b.sec != MTK_SEC_RSN) return false;
    if (!(b.akm & (MTK_AKM_PSK | MTK_AKM_SAE)) || !(b.pairwise & MTK_CIPHER_CCMP)) return false;
    if (b.group != 4 && b.group != 2) return false;
    if ((b.flags & MTK_BSS_MFPR) && !((b.akm & MTK_AKM_SAE) && b.saeBeacon.rsneLen)) return false;
    return true;
}

// Higher is better: signal, 5 GHz preferred, something we can join preferred
int MtkWlan::bssScore(const MtkBss &b) const {
    int s = b.rssi;
    if (b.rfBand != MTK_RF_2G) s += 10;
    if (!(b.flags & MTK_BSS_JOINABLE)) s -= 100;
    return s;
}

// Called by the gated timer, outside RX dispatch. One property is one whole beacon.
void MtkWlan::publishSixRnr() {
    if (sixScan.inspectedBeacons != sixScan.publishedBeacons) {
        char summary[160];
        const uint8_t *b = sixScan.inspectedBssid;
        snprintf(summary, sizeof(summary),
                 "beacons %u parsed %u withRF3 %u seen_ms %llu source %02x:%02x:%02x:%02x:%02x:%02x countryIE %c%c",
                 sixScan.inspectedBeacons, sixScan.parsedBeacons, sixScan.withRf3Neighbors, sixScan.inspectedMs,
                 b[0], b[1], b[2], b[3], b[4], b[5], sixScan.inspectedCountry[0] ? sixScan.inspectedCountry[0] : '-',
                 sixScan.inspectedCountry[1] ? sixScan.inspectedCountry[1] : '-');
        setProperty("MtkSixBeaconReceipt", summary);
        sixScan.publishedBeacons = sixScan.inspectedBeacons;
    }
    if (!sixScan.rnrPending) return;
    const auto &report = sixScan.lastRnr;
    const uint8_t *s = sixScan.rnrSource;
    const unsigned shown = report.total < report.capacity ? report.total : report.capacity;
    char text[128 + 80 * MtkSixScan::RnrReport::capacity];
    int used = snprintf(text,sizeof(text),
        "seen_ms %llu source %02x:%02x:%02x:%02x:%02x:%02x source_ch %u total %u shown %u",
        sixScan.rnrSeenMs,s[0],s[1],s[2],s[3],s[4],s[5],sixScan.rnrSourceChannel,report.total,shown);
    for (unsigned i=0; i<shown; ++i) {
        if (used < 0 || size_t(used) >= sizeof(text)) return;
        const auto &n = report.neighbors[i];
        const uint8_t *b = n.bssid;
        char addr[18] = "unavailable";
        if (b[0] | b[1] | b[2] | b[3] | b[4] | b[5])
            snprintf(addr,sizeof(addr),"%02x:%02x:%02x:%02x:%02x:%02x",b[0],b[1],b[2],b[3],b[4],b[5]);
        const int extra = snprintf(text+used,sizeof(text)-size_t(used),
                                   " | op %u primary %u tbtt_len %u neighbor %s",n.op,n.primary,n.length,addr);
        if (extra < 0) return;
        used += extra;
    }
    if (used < 0 || size_t(used) >= sizeof(text)) return;
    setProperty("MtkSixRnrBeacon",text);
    sixScan.rnrPending = false;
}

// Keep menu results for five minutes (never forget the one being joined).
// The mesh firmware cannot refresh RF5 while an RF3 station owns that radio;
// retaining the boot sweep keeps both bands visible without disrupting RF3.
void MtkWlan::bssAge() {
    publishSixRnr();
    for (int i = 0; i < nBss;) {
        if (ticks - bss[i].lastSeen > BSS_AGE_TICKS && !(joinState && bss[i].rfBand == tgtRfBand && !memcmp(bss[i].bssid, tgtBssid, 6))) {
            if (i != nBss - 1) bss[i] = bss[nBss - 1];
            nBss--;
            continue;
        }
        i++;
    }
}

// MtkScan property: ssid/channel/rssi/security per network (no BSSIDs, so ioreg dumps need no redaction)
void MtkWlan::publishScan() {
    static const char *secName[] = {"open", "wep", "wpa", "wpa2"};
    static char list[1536];
    size_t n = 0;
    list[0] = 0;
    for (int i = 0; i < nBss && n + 64 < sizeof(list); i++) {
        const MtkBss &b = bss[i];
        char ssid[33];
        memcpy(ssid, b.ssid, 33);
        for (int k = 0; ssid[k]; k++)
            if (ssid[k] < 0x20 || ssid[k] > 0x7e || ssid[k] == ';' || ssid[k] == '/') ssid[k] = '?';
        n += snprintf(list + n, sizeof(list) - n, "%s%s/%u/%d/%s%s", i ? "; " : "", b.ssidLen ? ssid : "(hidden)", b.ch,
                      b.rssi, secName[b.sec & 3], (b.flags & MTK_BSS_JOINABLE) ? "" : "!");
    }
    setProperty("MtkScan", list[0] ? list : "(no networks)");
    setNum("MtkW1Bss", (uint32_t)nBss);
    // per-band result counts: the quickest check that the 5 GHz half of the scan produced anything
    uint32_t n24 = 0, n5 = 0, n6 = 0;
    const MtkBss *latest = nullptr;
    for (int i = 0; i < nBss; i++) {
        if (bss[i].rfBand == MTK_RF_6G) {
            ++n6;
            if (!latest || ticks - bss[i].lastSeen < ticks - latest->lastSeen) latest = &bss[i];
        } else if (bss[i].rfBand == MTK_RF_5G) n5++;
        else n24++;
    }
    setNum("MtkScanBss24", n24);
    setNum("MtkScanBss5", n5);
    setNum("MtkScanBss6", n6);
    char observed[160] = "none";
    if (latest) {
        const auto &op = latest->sixOperation;
        snprintf(observed, sizeof(observed),
                 "ch %u center %u width %u MHz secondary80 %u reg %u minRate %u bandCap %s/%04x HE %u probe %u seen %u",
                 op.primary, op.center, 20u << op.width, op.secondary80, op.regulatoryInfo, op.minimumRate,
                 latest->sixHe.sixBandCapSeen ? "present" : "absent", latest->sixHe.sixBandCap,
                 mtkAssocHeCapComplete(latest->sixHe), latest->probe, latest->seen);
    }
    setProperty("MtkSixLastBeacon", observed);
}

// DEV_INFO_UPDATE for the station interface (mt76_connac_mcu_uni_add_dev): {omac_idx, band_idx, pad[2]} +
// UNI_DEV_INFO_ACTIVE {active, link_idx, omac_addr}. band is 0xff ("auto" = band 0, the mt7925 value) unless the
// MT7927 DBDC band switch below re-registers the vif on band 0 (2.4 GHz) or band 1 (5 GHz).
int MtkWlan::devInfoSend(bool enable, uint8_t band, uint8_t idx) {
    uint8_t dev[16] = {};
    dev[0] = idx;               // omac_idx: the host vif slot (0 = the station vif, 1 = the AWDL vif)
    dev[1] = band;              // band_idx
    put16(dev + 4, 0);          // DEV_INFO_ACTIVE
    put16(dev + 6, 12);
    dev[8] = enable ? 1 : 0;    // active
    dev[9] = 0;                 // link_idx: hweight16(valid_links) is 0 without MLO
    // omac_addr: Linux hands the vif its own address (bss_conf->addr). The AWDL vif cannot reuse the station
    // address, so it takes the same bytes with the locally-administered bit flipped, which is what a second
    // independently addressed interface on one chip has to look like.
    uint8_t a[6];
    memcpy(a, mac, 6);
    if (idx) a[0] ^= 0x02;
    memcpy(dev + 10, a, 6);
    return uniCmd(UNI_DEV_INFO_UPDATE, dev, sizeof(dev), false, nullptr, 0, nullptr);
}

// BSS_INFO_UPDATE basic record of the station vif with an explicit band_idx (32-byte mt76_connac_bss_basic_tlv)
int MtkWlan::bssBasicSend(bool enable, uint8_t band, uint8_t idx, BssBasicReply *reply) {
    uint8_t bssb[36] = {};
    uint8_t *b = bssb + 4;
    bssb[0] = idx;              // hdr bss_idx: the same host vif slot (mt76_connac_mcu.c:1237)
    put16(b + 0, 0);            // UNI_BSS_INFO_BASIC
    put16(b + 2, 32);
    b[4] = enable ? 1 : 0;      // active
    b[5] = idx;                 // omac_idx
    b[6] = idx;                 // hw_bss_idx: omac_idx <= EXT_BSSID_START, so it is omac_idx
    b[7] = band;                // band_idx
    put32(b + 8, 0x10001);      // CONNECTION_INFRA_STA
    b[12] = 1;                  // conn_state
    b[13] = (uint8_t)(idx % 4); // wmm_idx
    put16(b + 20, (uint16_t)(19 - idx));   // bmc_tx_wlan_idx = MT792x_WTBL_RESERVED - idx
    put16(b + 26, (uint16_t)(19 - idx));   // sta_idx
    // uniCmd copies only this command's matching RESULT, including firmware rejections.
    return uniCmd(UNI_BSS_INFO_UPDATE, bssb, sizeof(bssb), false, reply ? reply->packet : nullptr,
                  reply ? sizeof(reply->packet) : 0, reply ? &reply->length : nullptr);
}

// d37: the AWDL vif. Every off-channel request we ever made went out with bss_idx 0, the station vif that is
// bound to this link's band. d36 proved the consequence: a ROC on the AP's own channel (157) is granted on the
// first try, while the same request for ch6 -- a 2.4 GHz channel -- timed out 13 times out of 13. The firmware
// will not hand a band-0 dwell to a band-1 vif, so the 2.4 GHz social channel needs a vif of its own. Creation
// order is the one mt76 uses (DEV_INFO first, BSS_INFO second) and teardown is the exact reverse.
int MtkWlan::awdlVif(bool enable) {
    if (!isMt7927) return -1;
    awdlVifRc = 0;
    if (enable) {
        int rc = devInfoSend(true, 0, 1);       // band 0 = 2.4 GHz, idx 1
        awdlVifRc = rc;
        if (rc) return rc;
        rc = bssBasicSend(true, 0, 1);
        awdlVifRc = rc;
        if (rc) { devInfoSend(false, 0, 1); return rc; }   // do not leave half a vif behind
        awdlVifOn = true;
        return 0;
    }
    if (!awdlVifOn) return 0;
    int rc = bssBasicSend(false, 0, 1);
    awdlVifRc = rc;
    int rc2 = devInfoSend(false, 0, 1);
    if (!rc) awdlVifRc = rc2;
    awdlVifOn = false;
    return rc ? rc : rc2;
}

// The station interface (mt76_connac_mcu_uni_add_dev, NL80211_IFTYPE_STATION): DEV_INFO with our own MAC, then the
// idle BSS_INFO basic record. The firmware accepts unicast only for this address, so a station address change
// (coreSetMac) removes the interface and adds it again with the new one, the way Linux re-adds the vif.
int MtkWlan::devInfo(bool enable, int *devOut, int *bssOut) {
    const uint8_t band = bandAuto();
    const int dev = devInfoSend(enable, band);
    const int bss = bssBasicSend(enable, band);
    if (devOut) *devOut = dev;
    if (bssOut) *bssOut = bss;
    setNum("MtkW4BssInfo", (uint32_t)bss);
    return dev ? dev : bss;
}

// A late EFUSE reply shows that the same MCU can answer again. Replay a timed-out enable
// only when the station records were accepted or their original replies also timed out.
int MtkWlan::finishW4Control(int firstDev, int firstBss, int firstDbdc, bool healthy) {
    const bool requested = isMt7927 && !noDbdc;
    const uint32_t firstStatus = requested ? dbdcStatus : 0xffffffffu;
    int dev = firstDev, bss = firstBss, dbdc = firstDbdc;
    bool retryDev = false, retryBss = false, retryDbdc = false;
    int domain = -1; // reapply the existing country only after a confirmed band change
    if (requested && healthy && firstDbdc == -12 &&
        (dev == 0 || dev == -12) && (bss == 0 || bss == -12)) {
        const uint8_t band = bandAuto();
        if (dev == -12) {
            retryDev = true;
            dev = devInfoSend(true, band);
        }
        if (dev == 0 && (retryDev || bss == -12)) {
            // Reassert the BSS after recreating its parent DEV record.
            retryBss = true;
            bss = bssBasicSend(true, band);
        }
        if (!dev && !bss) {
            retryDbdc = true;
            dbdc = dbdcStage(true);
            if (!dbdc) domain = domainStage();
        }
    }
    setNum("MtkW4DevInfo", (uint32_t)dev);
    setNum("MtkW4BssInfo", (uint32_t)bss);
    char diag[220];
    snprintf(diag, sizeof(diag),
             "requested %d healthy %d first dev %d bss %d dbdc %d status %08x retry dev %d bss %d dbdc %d final dev %d bss %d dbdc %d status %08x domain %d",
             requested, healthy, firstDev, firstBss, firstDbdc, firstStatus, retryDev, retryBss, retryDbdc,
             dev, bss, dbdc, requested ? dbdcStatus : 0xffffffffu, domain);
    setProperty("MtkW4Control", diag);
    return dev ? dev : bss;
}

// mt7925_mcu_set_dbdc(): MCU_UNI_CMD(SET_DBDC_PARMS) = 0x28 with a single UNI_MBMC_SETTING TLV {mbmc_en, band} (the
// 4-byte rsv header is the TLV header the other commands also carry). MT7927 (MT6639 firmware) keeps a single-band
// configuration without it: scan requests are accepted but their 5 GHz channel lists are dropped, so the Wi-Fi menu
// only ever lists 2.4 GHz networks. Linux sends the same message from mt7925_init_hardware() for the MT7927 support
// series; upstream mt7925 has no DBDC and never calls it, hence the isMt7927 gate. band is "unused" in Linux (0).
int MtkWlan::dbdcStage(bool enable) {
    static uint8_t ev[512];
    uint32_t evl = 0;
    uint8_t dbdc[12] = {};
    put16(dbdc + 4, 0);         // UNI_MBMC_SETTING
    put16(dbdc + 6, 8);         // len = sizeof(req) - 4
    dbdc[8] = enable ? 1 : 0;   // mbmc_en
    dbdc[9] = 0;                // band (unused)
    int rc = uniCmd(UNI_SET_DBDC_PARMS, dbdc, sizeof(dbdc), false, ev, sizeof(ev), &evl, 1000, true);
    const bool statusKnown = evl >= 52 && ev[36] == 0x01 && ev[44] == UNI_SET_DBDC_PARMS;
    uint32_t st = statusKnown ? le32(ev + 48) : 0xffffffffu;
    dbdcRc = (uint32_t)rc;
    dbdcStatus = st;            // retain a valid firmware rejection even when uniCmd returns -15
    setNum("MtkW4Dbdc", (uint32_t)rc);
    setNum("MtkDbdcStatus", st);
    setNum("MtkDbdcStatusKnown", statusKnown ? 1u : 0u);
    if (rc == 0 && !enable) {
        dbdcOn = false;
        devBand = 0xff;         // back to the auto value the 2.4 GHz path always used
    } else if (rc == 0) {
        dbdcOn = true;
        devBand = 0xff;         // records stay on auto (= band 0) until a 5 GHz target needs band 1
        dbdcFailScans = 0;
    }
    char t[112];
    snprintf(t, sizeof(t), "%s (rc %d, status %u; 0x28 UNI_MBMC_SETTING mbmc_en=%u)", dbdcOn ? "on" : "off", rc, st,
             enable ? 1u : 0u);
    setProperty("MtkDbdc", t);
    return rc;
}

// mt7925_mcu_set_radio_en() / mt7925_mcu_set_rxfilter(): BAND_CONFIG commands are per band. Band 0 already has its
// RX filter from hwInit; band 1 (5 GHz) needs both before the firmware can receive there outside a ROC dwell, and
// without the explicit radio enable the radio only lives for the join ROC and goes silent afterwards.

// mt7927_reconfig_band(): the MT7927 firmware binds the vif to a hardware band in DEV_INFO / BSS_INFO, so a band change
// is the remove/add pair of mt76_connac_mcu_uni_add_dev: the old band's BSS record is closed first, then its DEV record,
// then open the target DEV and its interface BSS with the same band and reserved interface WCID.
// The later join-time peer BSS update has a different station index and is a separate operation.
// Nothing is sent when the band already matches (and the auto value 0xff already means band 0), so a 2.4 GHz join stays
// exactly the sequence it was before.
bool MtkWlan::mt7927Band(uint8_t band) {
    const bool retrySix = tgtRfBand == MTK_RF_6G && band == 1 && !sixPowerRadio1;
    if (!isMt7927 || !dbdcOn || (band == devBand && !retrySix)) return false;
    // 2.4 GHz is band 0, and 0xff ("auto") already means band 0 to the firmware. Coming back from band 1 the move below
    // still runs (devBand is 1 then); from the auto state nothing is sent at all, so a 2.4 GHz join keeps exactly the
    // records it had before DBDC existed.
    if (band == 0 && devBand == 0xff) return false;
    const uint8_t oldBand = devBand;
    BssBasicReply reply{};
    int rb = bssBasicSend(false, oldBand, 0, &reply);
    IOSleep(20);
    const int oldDevRc = devInfoSend(false, oldBand);
    IOSleep(20);                                                       // let the firmware settle between the pair
    int rc = devInfoSend(true, band);
    BssBasicReply onReply{};
    const int onBssRc = rc ? rc : bssBasicSend(true, band, 0, &onReply);
    // Keep the exact band in the DEV_INFO request. Explicit band 0 and BAND_AUTO
    // both serve 2.4 GHz, but the next remove must address the same firmware record.
    devBand = band;
    sixPowerRadio1 = band == 1 && !rc && !onBssRc;
    bandSwitches++;
    setNum("MtkBand", devBand);
    setNum("MtkW5BandSwitch", (uint32_t)rc);
    setNum("MtkW5BandBss", (uint32_t)rb);
    char status[12] = "unknown";
    if (reply.length == sizeof(reply.packet))
        snprintf(status, sizeof(status), "0x%08x", le32(reply.packet + 48));
    // Retain four transitions so a quick rejoin cannot immediately overwrite the first move.
    char onCode[12] = "skipped", onStatus[12] = "skipped";
    if (!rc) {
        snprintf(onCode, sizeof(onCode), "%d", onBssRc);
        snprintf(onStatus, sizeof(onStatus), "unknown");
    }
    if (onReply.length == sizeof(onReply.packet))
        snprintf(onStatus, sizeof(onStatus), "0x%08x", le32(onReply.packet + 48));
    char key[32], record[196];
    snprintf(key, sizeof(key), "MtkW5BandTransition%u", (bandSwitches - 1) % 4);
    snprintf(record, sizeof(record),
             "switch %u old %u requested %u bssOffRc %d bssOffStatus %s devOffRc %d devOnRc %d bssOnRc %s bssOnStatus %s",
             bandSwitches, oldBand, band, rb, status, oldDevRc, rc, onCode, onStatus);
    setProperty(key, record);
    setNum("MtkBandSwitches", bandSwitches);
    return true;
}

// Everything after the firmware runs and before the first scan: NIC capability (MAC), EFUSE mode, MDP and band
// init, the station interface, the US domain and power tables, RTS threshold and RX filter
int MtkWlan::hwInit(bool keepMac) {
    static uint8_t ev[2048];
    uint32_t evl = 0;
    sixRxPhases.active=false;
    sixScan = MtkSixScan{};
    sixScanRetainedHome = {};
    heSuBfeeCapable = false;
    setProperty("MtkSixRnrBeacon","none");
    setProperty("MtkSixBeaconReceipt","none");
    for (int i = 0; i < nBss; ++i) bss[i].sixIeScan = 0;
    publishSixCountry();
    sixPowerLimit = -128;
    sixPowerRadio1 = sixPowerVerified = false;
    sixSku.active = false;
    // hwInit only runs after a fresh firmware start. Its band state belongs to this MCU.
    dbdcOn = false;
    devBand = 0xff;
    dbdcFailScans = 0;
    dbdcRollbackWanted = dbdcRolledBack = false;

    // drain anything the firmware sent after FW_START
    for (int i = 0; i < 200; i++) {
        pollRx();
        uint32_t len;
        const uint8_t *q = rxPoll(rxMcu, &len);
        if (q) { dispatchRx(q, len, MtkDispatchTrace::MCU); rxRelease(rxMcu); continue; }
        IOSleep(1);
    }

    // 1. NIC capability -> MAC address (mt7925_mcu_get_nic_capability)
    uint8_t cap[8] = {0, 0, 0, 0, 3, 0, 4, 0};   // rsv[4], tag UNI_CHIP_CONFIG_NIC_CAPA, len sizeof - 4
    int rc = uniCmd(UNI_CHIP_CONFIG, cap, sizeof(cap), false, ev, sizeof(ev), &evl);
    setNum("MtkW4NicCap", (uint32_t)rc);
    const auto nic = MtkNicCapabilities::parse(rc ? nullptr : ev, evl);
    sixScan.capable = nic.sixGHz;
    heSuBfeeCapable = nic.beamformee;
    setNum("MtkHeSuBfeeCap", heSuBfeeCapable);
    setNum("MtkSixCap",sixScan.capable);
    bool gotMac = false;
    if (!rc && evl > 48) {
        const uint8_t *q = ev + 44, *end = ev + evl;
        uint16_t n = le16(q);
        q += 4;
        for (uint16_t i = 0; i < n && q + 4 <= end; i++) {
            uint16_t tag = le16(q), tl = le16(q + 2);
            if (tl < 4 || q + tl > end) break;
            if (tag == 7 && tl >= 10 && !keepMac) { memcpy(mac, q + 4, 6); gotMac = true; }   // MT_NIC_CAP_MAC_ADDR
            q += tl;
        }
        setNum("MtkW4NicCapElements", n);
    }
    if (keepMac) {
        // a reload keeps the address macOS may have set (I-058): the firmware gets it again in DEV_INFO below
    } else if (gotMac) {
        char s[18];
        snprintf(s, sizeof(s), "%02x:%02x:%02x:%02x:%02x:%02x", mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
        setProperty("MtkMacAddr", s);
    } else {
        static const uint8_t fallback[6] = {0x02, 0x00, 0x79, 0x25, 0x00, 0x01};   // locally administered
        memcpy(mac, fallback, 6);
        setProperty("MtkMacAddr", "none (using 02:00:79:25:00:01)");
    }

    // 2. EFUSE buffer mode = efuse, whole (mt7925_mcu_set_eeprom)
    uint8_t ee[12] = {0, 0, 0, 0, 2, 0, 8, 0, 0, 1, 0, 0};
    setNum("MtkW4Eeprom", (uint32_t)uniCmd(UNI_EFUSE_CTRL, ee, sizeof(ee), false, nullptr, 0, nullptr));

    // mt7925_mcu_fw_log_2_host ctrl=1 enables 0x04 firmware log events. mtkfwlogoff disables it.
    {
        int noLog = 0;
        if (PE_parse_boot_argn("mtkfwlogoff", &noLog, sizeof(noLog)) && noLog) {
            setNum("MtkFwLogCtl", 0xffffffffu);
        } else {
            uint8_t fl[12] = {0, 0, 0, 0, 0, 0, 8, 0, 1, 0, 0, 0};   // tag 0 FW_LOG_CTRL, len 8, ctrl 1, interval 0
            setNum("MtkFwLogCtl", (uint32_t)uniCmd(0x0b, fl, sizeof(fl), false, nullptr, 0, nullptr));
            // d304: the Windows channel for the same thing: cid 0xC5 / ext 0xED, 4-byte payload {2,0,0,0}
            // (MtCmdSetFWLog; Windows waits for the ack). If the firmware logs on this path we finally get
            // text from inside the WF core during the wedge.
            uint32_t ce[1] = {2};
            setNum("MtkFwLogCE", (uint32_t)mcuExtCmd(0xc5, 0xed, ce, sizeof(ce)));
            // (d304: this CE form timed out; left in place only when mtkfwlogprobe=1 to avoid a 3 s boot cost)
            (void)0;
        }
    }

    // 3. d302: the Windows PostFwDownloadInit contract (AsicConnac3xPostFwDownloadInit @0x1401c9510):
    // first the DMASHDL queue->group map, then MDP_DCR0 over the MCU. Both were missing or ineffective here.
    //  0x7C026060 = MT_DMASHDL_Q_MAP(0), Windows does `old | 0x10101` before anything else (0x1401cbce8..d0e)
    setNum("MtkW4Qmap0Before", rr(0x7c026060));
    {
        int noFull = 0;
        if (PE_parse_boot_argn("mtkqmapfull", &noFull, sizeof(noFull)) && noFull) {
            rmw(0x7c026060, 0x10101u, 0x10101u);
        } else {
            rmw(0x7c026060, 0xffffffffu, 0x11110101u);   // d305: the full Windows value
        }
    }
    setNum("MtkW4Qmap0After", rr(0x7c026060));
    setNum("MtkW4Qmap1", rr(0x7c026064));
    // 3. MDP: max RX length 1536 (bits 15:3), hardware de-AMSDU (mt7925_mac_init)
    rmw(MDP_DCR1, 0xfff8, 1536u << 3);
    // d281 (win-linux-tx-diff S2): the Windows driver writes the whole MDP_DCR0 word as 0x3C200
    // (BIT9|14|15|16|17) right after the firmware download; Linux only ORs BIT(15) (DAMSDU_EN) and
    // leaves the rest at reset defaults. Some of those unnamed bits look like MT6639 data-path enables
    // that the Windows data plane needs before the first TX. A/B the absolute Windows value.
    rawWrite(MDP_DCR0, 0x3c200);
    // d302: same two words again through the MCU register-write path, which is how Windows programs them.
    setNum("MtkW4MdpMcu", (uint32_t)mcuRegWrite(0x820cc800u, 0x3c200u));
    setNum("MtkW4Mdp1Mcu", (uint32_t)mcuRegWrite(0x820cc804u, 0x13400u));
    // d306: the Windows PostFwDownloadInit sends SET_DBDC_PARMS (cid 0x28 / ext 0xED, 0x24 bytes,
    // first three {1,2,0}, i.e. mbmc_en=1) right after the firmware download and before mac_init,
    // while Linux and this driver send the UNI form only after the vif exists (block 4b below).
    // Send the Windows form early too; mtkdbdcwin=0 disables it again.
    {
        int noWin = 0;
        if (!(isMt7927 && noDbdc) && !(PE_parse_boot_argn("mtkdbdcwin", &noWin, sizeof(noWin)) && noWin)) {
            uint8_t dup[0x24] = {};
            dup[0] = 1; dup[1] = 2; dup[2] = 0;
            setNum("MtkW4DbdcWinRc", (uint32_t)mcuExtCmd(0x28, 0xed, dup, sizeof(dup)));
        }
    }
    setNum("MtkW4DmaDcr0Before", rr(dmaDcr0(0)));
    macInitBand(0);
    macInitBand(1);
    setNum("MtkW4DmaDcr0", rr(dmaDcr0(0)));
    setNum("MtkW4Rfcr", rr(rmacBase(0)));

    // 4. station interface (mt76_connac_mcu_uni_add_dev, NL80211_IFTYPE_STATION)
    int firstDev, firstBss;
    devInfo(true, &firstDev, &firstBss);
    setNum("MtkW4DevInfo", (uint32_t)firstDev);

    // 4b. MT7927: mt7925_init_hardware() calls mt7925_mcu_set_dbdc(&mphy, true) right after mac_init, i.e. after the
    // vif exists and before the channel domain. Without it the firmware keeps a single-band configuration and drops
    // the 5 GHz channel lists from scan requests, so the Wi-Fi menu only ever lists 2.4 GHz networks. The command is
    // soft, so a firmware that rejects it only leaves MtkW4Dbdc != 0 and the 2.4 GHz path exactly as before.
    // MtkDbdc / MtkW4Dbdc / MtkDbdcStatus / MtkBand make the outcome visible in ioreg.
    int firstDbdc = -1; // not requested; MtkW4Control also carries the requested flag
    if (isMt7927 && !noDbdc) {
        firstDbdc = dbdcStage(true);
    } else if (isMt7927) {
        setProperty("MtkDbdc", "off (MtkDbdcEnable=0 or boot-arg mtknodbdc=1)");
    }
    setNum("MtkBand", devBand);

    // 5. channel domain of the country (US until macOS sets one), DFS channels passive
    domainStage();

    // __mt7925_start: RTS threshold 0x92b (mt7925_mcu_set_rts_thresh)
    uint8_t rts[16] = {0, 0, 0, 0, 0x08, 0, 12, 0, 0x2b, 0x09, 0, 0, 2, 0, 0, 0};
    setNum("MtkW4Rts", (uint32_t)uniCmd(UNI_BAND_CONFIG, rts, sizeof(rts), false, nullptr, 0, nullptr));
    // configure_filter: FILTER_ENABLE | FILTER_OTHER_BSS (mt7925_mcu_set_rxfilter, mode 0 = use fif)
    uint8_t flt[72] = {};
    put16(flt + 4, 0x0c);                       // UNI_BAND_CONFIG_SET_MAC80211_RX_FILTER
    put16(flt + 6, 68);
    // d150: exact Linux associated-STA semantics (mt7925_configure_filter -> mt7925_mcu_set_rxfilter):
    // mode = fif ? 0 : 1, fif = MT7925_FILTER_ENABLE only (every drop bit CLEAR), bit_map/bit_op zero.
    // The d141 mode=1/fif=0 form is the "no fif state" encoding: with bit_op 0 the firmware never updated
    // RFCR, so the register stayed at its default 0x0CEF5A with DROP_MCAST (bit5) and DROP_BCAST (bit6)
    // SET -- every group-addressed frame (ARP, DHCP, mDNS) was discarded in the MAC. This was the silent
    // broadcast-RX break.
    flt[0] = bandAuto();                        // d151: band_idx must follow the vif's band (auto/0xff here),
    flt[8] = 0;                                 // not the old constant 0 -- with the vif on band 1 the filter never
    put32(flt + 12, 1u << 31);                  // reached the RFCR that drops group frames
    put32(flt + 16, 0);                         // bit_map
    flt[20] = 0;                                // bit_op
    setNum("MtkW4RxFilter", (uint32_t)uniCmd(UNI_BAND_CONFIG, flt, sizeof(flt), false, nullptr, 0, nullptr));
    // d152: the MCU RX-filter TLV does not move RFCR on this firmware (both bands stayed at the default
    // 0x0CEF5A with DROP_BCAST|DROP_MCAST set, so group frames never reached the RX ring). The proven
    // reference driver (Dino-VN MtkMwx.cpp:1390-1398) writes the register directly: 0x00040000 = every drop
    // bit clear except DROP_OTHER_UC. Do the same for both bands.
    programRxFilters(false, true);
    setNum("MtkW4RfcrAfterFilter", rr(rmacBase(0)));
    setNum("MtkW4RfcrBand1", rr(rmacBase(1)));
    // d324: do not hand a half-dead MCU to the join path. Re-read the efuse HW type (the same canary the
    // broken boots fail on) with retries; a persistent failure marks the firmware dead so the existing
    // stall/reload machinery retries the whole init instead of joining into a deaf radio.
    {
        uint8_t hwv = 0;
        int hrc = -1;
        for (int t = 0; t < 5; t++) {
            if ((hrc = readEeprom(0xa71 /* MT_EE_HW_TYPE, MtkPower.cpp */, &hwv)) == 0) break;
            IODelay(20000);
        }
        setNum("MtkW4Health", (uint32_t)hrc);
        if (hrc) fwDead = true;
    }
    const int stationRc = finishW4Control(firstDev, firstBss, firstDbdc, !fwDead);
    if (fwDead) { step("W4 fail: firmware stopped answering during hardware init"); return -1; }
    if (stationRc) step("W4: station interface unconfirmed, continuing scan fallback (see MtkW4Control)");
    else if (isMt7927 && !dbdcOn) step("W4: station ready, scanning in single-band mode");
    else step("W4 pass: station ready (MAC, domain, power), scanning from the tick");
    return 0;
}

// The default alpha2, AP country IEs and a user scan argument are not OS input.
uint64_t MtkWlan::sixDiscoveryMask(uint32_t *flags) const {
    uint32_t result = 0;
    if (isMt7927 && sixScan.capable && dbdcOn && heOn && !fwDead && !reloadInProgress)
        result |= MTK_RF3_HW_READY;
    if (bootCountry[0]) result |= MTK_RF3_BOOT_COUNTRY;
    else if (countryConfirmed && countryInputSeen && !memcmp(countryInput,countryWanted,2))
        result |= MTK_RF3_OS_CONFIRMED;
    if (appliedCountry())
        result |= MTK_RF3_DOMAIN_CURRENT;
    if (flags) *flags = result;
    const uint32_t ready = MTK_RF3_HW_READY | MTK_RF3_DOMAIN_CURRENT;
    if ((result & ready) != ready || !(result & (MTK_RF3_OS_CONFIRMED | MTK_RF3_BOOT_COUNTRY))) return 0;
    uint64_t mask = MtkSixScan::allowed(country);
    // The passive regdb and client-rule tables are independent. For example,
    // TG is in the passive table but has no station rule in this driver.
    for (unsigned i=0;mask && i<59;++i) {
        const uint64_t bit = uint64_t(1)<<i;
        if ((mask&bit) && mtkSixCountryLimit(country,uint8_t(1+4*i),0)==-128) mask &= ~bit;
    }
    return mask;
}

bool MtkWlan::currentSixRequest() const {
    return sixScan.requestedDomain == scanCache.domain &&
           !memcmp(sixScan.requestedCountry,country,2) && sixDiscoveryMask();
}

int MtkWlan::opGetRf3Channels(void *core, mtk_rf3_channels *out) {
    auto *self = static_cast<MtkWlan *>(core);
    if (!self || !out || out->size < sizeof(*out)) return -1;
    bzero(out,sizeof(*out));
    out->size = sizeof(*out);
    if (!self->workLoop || !self->workLoop->inGate()) return -2;
    out->domain_generation = self->scanCache.domain;
    memcpy(out->country,self->country,2);
    const uint64_t mask = self->sixDiscoveryMask(&out->flags);
    if (!mask) return 0;
    const unsigned limit = mtkSixWidthLimit(self->assoc20Only, self->maxBw, self->he160On, self->sixHe160On);
    for (unsigned i=0;i<59;++i) {
        const uint8_t ch = uint8_t(1+4*i);
        if (!MtkSixScan::permits(mask,ch)) continue;
        uint8_t widths = 0;
        for (uint8_t w=0;w<=3 && w<=limit;++w) {
            if (mtkSixChannelBlockAllowed(ch,w,mask) && mtkSixCountryLimit(self->country,ch,w)!=-128)
                widths |= uint8_t(1u << w);
        }
        if (widths & 1) {
            auto &entry = out->channels[out->count++];
            entry.primary = ch;
            entry.widths = widths;
        }
    }
    return 0;
}

// mt7925_regd_update order: CLC country tables, the channel domain (mt7925_mcu_set_channel_domain), the per-rate limits
int MtkWlan::writeDomain(uint64_t mask6, bool strict, const char *region, bool *acknowledged) {
    if (acknowledged) *acknowledged = false;
    if (!region) region = country;
    if (mask6 && (!strict || mask6 != sixDiscoveryMask())) return -16;
    static uint8_t dom[16 + 8 * (48 + 59)];
    bzero(dom, sizeof(dom));
    uint8_t ch[48];
    uint32_t fl[48], n2, n = domainChannels(ch, fl, &n2, region);
    dom[0] = (uint8_t)region[0]; dom[1] = (uint8_t)region[1];
    dom[4] = 0; dom[5] = (uint8_t)dom5gBw; dom[6] = (uint8_t)dom6gBw;   // d239: Windows values (5G 20/40, 6G 20/40/80); enum BW_20_40M=0,BW_20M=1,BW_20_40_80M=2,BW_20_40_80_160M=3
    if (mask6) dom[6] = 3; // MT7925 BW_20_40_80_160M
    put16(dom + 8, 2);
    put16(dom + 10, (uint16_t)(8 + n * 8));
    dom[12] = (uint8_t)n2; dom[13] = (uint8_t)(n - n2); dom[14] = 0;
    uint8_t *w = dom + 16;
    for (uint32_t i = 0; i < n; i++, w += 8) { put16(w, ch[i]); put32(w + 4, fl[i]); }
    if (mask6) {
        const unsigned n6 = MtkSixScan::domainTail(w,mask6);
        dom[14] = (uint8_t)n6;
        w += 8*n6;
        put16(dom+10, (uint16_t)(8+8*(n+n6)));
    }
    uint8_t ev[56] = {};
    uint32_t size = 0;
    const int rc = uniCmd(UNI_SET_DOMAIN_INFO, dom, (uint32_t)(w-dom), false, ev, sizeof(ev), &size,
                          strict ? 500 : 3000, strict);
    const bool accepted = !rc && size >= 52 && ev[36] == 1 && ev[44] == UNI_SET_DOMAIN_INFO && !le32(ev + 48);
    if (acknowledged) *acknowledged = accepted;
    if (strict) return rc ? rc : (accepted ? 0 : -17);
    setNum("MtkW4Domain", (uint32_t)rc);

    char t[48];
    snprintf(t, sizeof(t), "%c%c, %u channels (%u at 2.4 GHz), rc %d", region[0], region[1], n, n2, rc);
    setProperty("MtkCountry", t);
    return rc;
}

int MtkWlan::domainStage(const char *requested) {
    // Live reload runs W4 outside the work loop. Serialize its state with OS
    // callbacks, but leave the three firmware programming stages on the caller.
    const auto onGate = [&](auto action) {
        if (!workLoop || workLoop->inGate()) return action();
        return workLoop->runAction([](OSObject *, void *context, void *, void *, void *) -> IOReturn {
            return (*static_cast<decltype(&action)>(context))();
        }, this, &action);
    };
    char target[3];
    uint32_t generation;
    const IOReturn start = onGate([&]() -> IOReturn {
        if (countryApplying) return kIOReturnBusy;
        memcpy(target, bootCountry[0] ? bootCountry : requested ? requested : country, sizeof(target));
        generation = countryGeneration;
        countryApplying = countryNeedsWrite = true;
        if (bootCountry[0] || countryInputSeen) countryPending = true;
        ++scanCache.domain;
        sixScan.domain = 0;
        publishSixCountry();
        return kIOReturnSuccess;
    });
    if (start != kIOReturnSuccess) return -16;

    powerStage(false, target);
    bool accepted = false;
    const int rc = writeDomain(0, false, target, &accepted);
    powerStage(true, target);

    onGate([&]() -> IOReturn {
        if (accepted) {
            memcpy(country, target, sizeof(country));
            countryEverApplied = true;
        }
        // A withdrawal and regrant may leave the same letters in countryWanted.
        countryNeedsWrite = !accepted || generation != countryGeneration;
        countryRetryAt = accepted ? 0 : ioNowMs() + 5000;
        countryPending = (bootCountry[0] || countryInputSeen) && (countryNeedsWrite || memcmp(country, countryWanted, 2));
        countryApplying = false;
        publishSixCountry();
        return kIOReturnSuccess;
    });
    // W4 and DBDC keep their legacy return contract. RF3 authorization needs a RESULT.
    return requested && !accepted && !rc ? -17 : rc;
}

int MtkWlan::requestSixScan(uint32_t args) {
    const char cc[2] = {char(args >> 16), char(args >> 8)};
    const uint8_t ch = uint8_t(args);
    const uint64_t mask = sixDiscoveryMask();
    if (!mask || memcmp(country,cc,2) || (ch && !MtkSixScan::permits(mask,ch))) return -1;
    if (reloadInProgress || fwDead || !timer || sixScan.pending || sixScan.active) return -2;
    sixScan.count=sixScan.visited=sixScan.peerCount=0; sixScan.hits=0;
    memcpy(sixScan.requestedCountry,cc,2);
    sixScan.requestedDomain=scanCache.domain;
    sixScan.requestedChannel=ch; sixScan.pending=true; sixScan.deadline=ioNowMs()+30000;
    setProperty("MtkSixScan","queued");
    return 0;
}

// Only a current, complete beacon from this associated 5 GHz BSS can nominate a
// 6 GHz primary. General RNR channel hints also include other transmitters.
uint8_t MtkWlan::menuRnrChannel(uint64_t now, uint64_t allowed, uint8_t peer[6]) const {
    if (!sixScan.menuHintValid || !sixScan.rnrSeenMs || now < sixScan.rnrSeenMs ||
        now - sixScan.rnrSeenMs >= MtkScanCache::freshMs || sixScan.rnrSourceChannel != tgtCh ||
        memcmp(sixScan.rnrSource,tgtBssid,6) || sixScan.rnrFw != att.epoch() ||
        sixScan.rnrAttempt != att.attemptsStarted()) return 0;
    const auto &report = sixScan.lastRnr;
    for (unsigned i=0; i<report.total && i<MtkSixScan::RnrReport::capacity; ++i) {
        const auto &n = report.neighbors[i];
        static const uint8_t zero[6] = {};
        if (MtkSixScan::permits(allowed,n.primary) && memcmp(n.bssid,zero,6) &&
            memcmp(n.bssid,tgtBssid,6) && !(n.bssid[0]&1)) {
            memcpy(peer,n.bssid,6);
            return n.primary;
        }
    }
    return 0;
}

bool MtkWlan::menuScanCurrent() const {
    const auto &m = sixScan.menu;
    uint8_t peer[6];
    const auto scope = scanScope();
    return m.grant && !scanCache.hot(ioNowMs()) && beaconPm.wanted && beaconPm.written == beaconPm.wanted &&
           joinState == 5 && tgtRfBand == MTK_RF_5G && linkUp && portOpen &&
           joinParkGrant.epoch == m.grant && joinRocTok == m.token &&
           joinParkGrant.sameTarget(m.token,tgtCh,tgtBssid) && scope.link == m.key &&
           scope.domain == m.domain && att.epoch() == m.fw && att.attemptsStarted() == m.attempt &&
           menuRnrChannel(ioNowMs(),sixDiscoveryMask(),peer) == m.channel && !memcmp(peer,m.neighbor,6);
}

// V7 only. Keep the ordinary Native request and its single completion on the
// existing path. An idle station may collect passive PSC/RNR results before
// that scan, so the normal combined BSS snapshot includes the RF3 peers.
int MtkWlan::opFreshScanV7(void *core) {
    auto *self = static_cast<MtkWlan *>(core);
    if (!self) return -1;
    // An existing ordinary physical scan may already own this scope. Otherwise
    // mark physical work pending before the V7 request considers any cache.
    const bool previous = self->scanWanted;
    if (!self->scanRunning) self->scanWanted = true;
    const int rc = opScanV7(core);
    if (rc) self->scanWanted = previous;
    return rc;
}

uint64_t MtkWlan::opSubsetScanV7(void *core, const mtk_scan_channel_set *set, uint64_t receipt) {
    auto *self = static_cast<MtkWlan *>(core);
    if (!self || !set || !self->isMt7927 || !self->timer ||
        (self->tgtRfBand != MTK_RF_2G && self->tgtRfBand != MTK_RF_5G) ||
        self->scanRunning || self->scanWanted || self->sixScan.pending || self->sixScan.active ||
        self->sixScan.nativeFirst || self->ticks < self->awdlRadioUntil) return 0;
    auto &cache = self->scanCache;
    if (cache.waiting || cache.attached || cache.cached || cache.partial.active || cache.partial.queued || !cache.lastVerified ||
        !mtk_scan_contains(&cache.submitted, set)) return 0;
    const uint64_t now = self->ioNowMs();
    // A consecutive WCL channel group can consume the preceding physical
    // sweep when the firmware actually reported coverage of the whole list.
    const bool covered = self->ifEnabled && self->joinState == 5 && self->linkUp && self->portOpen &&
        !self->onFallback && !self->disconnectPending && !self->switchPending && !self->deauthPending &&
        !self->countryPending && !self->reloadInProgress && !self->fwDead && cache.justCovered(now, self->scanScope());
    if (!covered && (self->tgtRfBand != MTK_RF_2G || !self->canReuseScan(now, true))) return 0;
    if (receipt) {
        if (cache.completeAt != receipt) return 0;
        ++cache.native;
        ++cache.reused;
        ++cache.completions;
    }
    return cache.completeAt;
}

int MtkWlan::opRnrSource(void *core, const mtk_scan_channel_set *set, uint64_t ticket) {
    auto *s = static_cast<MtkWlan *>(core);
    if (!s || !set || s->scanRunning || s->countryPending || s->nBss >= (int)MTK_BSS_CACHE) return 0;
    const auto &c = s->scanCache;
    if (ticket ? opPartialResult(core, ticket) != 1 : !c.fresh(s->ioNowMs(), s->scanScope())) return 0;
    const unsigned generation = ticket ? c.partial.generation : s->bssGen;
    for (int i = 0; i < s->nBss; ++i) {
        const auto &b = s->bss[i];
        if (b.seenGen == generation && mtk_scan_has(set, b.rfBand, b.ch) && (!b.rnrIntact || b.rnrSourceLost)) {
            char detail[144];
            snprintf(detail, sizeof(detail), "ticket %llu band %u ch %u intact %u lost %u rnr %u",
                     ticket, b.rfBand, b.ch, unsigned(b.rnrIntact), unsigned(b.rnrSourceLost), unsigned(b.hasScanRnr));
            s->setProperty("MtkRnrSourceMiss", detail);
            return 0;
        }
    }
    return 1;
}

int MtkWlan::opSubsetBss(void *core, const mtk_scan_channel_set *set, uint32_t index, mtk_bss_info *out) {
    auto *self = static_cast<MtkWlan *>(core);
    if (!self || !set || !self->scanCache.completeAt || self->scanRunning) return -1;
    // On the same gate as the successful commit, only export records refreshed
    // since this exact firmware sweep began. A newer scan clears completeAt.
    MtkScanCache::Partial selection{};
    selection.generation = self->bssGen;
    selection.set = *set;
    return self->coreGetBss(index, out, &selection);
}

int MtkWlan::opPartialSubmit(void *core, const mtk_scan_channel_set *set, uint64_t *ticket) {
    return submitSelected(core, set, ticket, MtkLegacyScanMode::Active);
}

int MtkWlan::opQueuedActiveSubmit(void *core, const mtk_scan_channel_set *set, uint64_t *ticket) {
    if (!submitSelected(core, set, ticket, MtkLegacyScanMode::Active, true)) return 0;
    return submitSelected(core, set, ticket, MtkLegacyScanMode::Restricted, true);
}

int MtkWlan::opSixHomeScanSubmit(void *core, uint64_t sixGroup, uint64_t *ticket) {
    if (!sixGroup) return -1;
    const mtk_scan_channel_set legacy{};
    return submitSelected(core, &legacy, ticket, MtkLegacyScanMode::Passive, false, sixGroup);
}

int MtkWlan::opPassiveSubmit(void *core, const mtk_scan_channel_set *set, uint64_t *ticket) {
    return submitSelected(core, set, ticket, MtkLegacyScanMode::Passive);
}

int MtkWlan::opRestrictedSubmit(void *core, const mtk_scan_channel_set *set, uint64_t *ticket) {
    return submitSelected(core, set, ticket, MtkLegacyScanMode::Restricted);
}

int MtkWlan::opNamedScanSubmit(void *core, const mtk_named_scan_request *request, uint64_t *ticket) {
    if (!request) return -1;
    const auto mode = request->six ? MtkLegacyScanMode::Passive : MtkLegacyScanMode::Active;
    return submitSelected(core, &request->legacy, ticket, mode, false, request->six, request);
}

void MtkWlan::opNamedScanAbandon(void *core, uint64_t ticket) {
    auto *s = static_cast<MtkWlan *>(core);
    if (!s || !s->workLoop || !s->workLoop->inGate() || !ticket) return;
    // The independent reject ticket has no shared state to clean up.
    if (s->scanCache.subsetRejectTicket == ticket) {
        s->scanCache.subsetRejectTicket = 0;
        return;
    }
    auto &partial = s->scanCache.partial;
    if (partial.ticket != ticket || partial.result) return;
    if (partial.queuedSubset) {
        if (partial.queued) {
            s->failQueuedSubset("cancelled");
        } else {
            // An already started short scan must finish its existing bounded
            // home return, but its Native-visible terminal is the
            // abandonment; finishPartialScan() keeps this -1 (never success).
            partial.result = -1;
            partial.queuedBehindScanAt = 0;
        }
        return;
    }
    if (partial.queued && partial.waitingForFiveKeyTx) {
        partial.queued = partial.waitingForFiveKeyTx = false;
        partial.queuedBehindScanAt = 0;
        partial.result = -1;
        auto &cache = s->scanCache;
        if (!cache.waiting && cache.forced == cache.forceAssigned && !s->userScanPending)
            s->scanWanted = false;
    } else if (partial.named.count) {
        partial.namedUntil = 0; // let an in-flight segment complete its return home
    }
}

bool MtkWlan::smallScanOnSix(uint64_t now) const {
    const uint64_t beacon = __atomic_load_n(&rxHomeBeaconMs, __ATOMIC_RELAXED);
    return !rxRescanOwnerBlock(now) && sixRadioReady() && !homeRenew.waiting() && !rxRescan.deferred &&
           joinParkGrant.deadline - now >= 25000 && beacon && beacon <= now && now - beacon < 1000 &&
           !scanCache.hot(now) && !scanCache.looking && !sixScan.nativeFirst && !sixScan.menu.grant;
}

// Fill the live traffic/ownership terms shared by the wait reason and the
// blocker classification. scopeCurrent/grantCurrent are per-ticket and stay
// with the caller.
void MtkWlan::subsetFillReasons(MtkPartialSubset::Reasons &r, uint64_t now) const {
    r.countryPending = countryPending;
    r.reload = reloadInProgress || fwDead;
    r.switching = switchPending || deauthPending || disconnectPending;
    r.associated = connectedSixScan();
    r.rxRescanBlocked = rxRescanOwnerBlock(now) != nullptr || rxRescan.deferred;
    r.homeRenew = homeRenew.waiting();
    r.radioReady = sixRadioReady();
    r.awdl = !(ticks >= awdlRadioUntil) || awdlRocHeld || awdlRocGranted || awdlPmAsleep;
    r.recoveryOwner = scanCache.rxRecovery || scanCache.activeForce ||
                      scanCache.forced != scanCache.forceAssigned;
    r.busyOwner = scanRunning || scanCache.looking || sixScan.active || sixScan.pending ||
                  sixScan.nativeFirst || sixScan.menu.grant;
    r.hot = scanCache.hot(now);
    const uint64_t beacon = __atomic_load_n(&rxHomeBeaconMs, __ATOMIC_RELAXED);
    r.beaconFresh = beacon && beacon <= now && now - beacon < 1000;
    r.grantRoom = joinParkGrant.deadline > now && joinParkGrant.deadline - now >= 25000;
}

// Reason of an already queued ticket (scope/grant ownership included).
const char *MtkWlan::subsetWaitReason(uint64_t now) const {
    const auto &partial = scanCache.partial;
    MtkPartialSubset::Reasons r;
    r.scopeCurrent = partial.scope == scanScope();
    r.grantCurrent = partial.retainedGrant == joinParkGrant.epoch;
    subsetFillReasons(r, now);
    return MtkPartialSubset::reason(r);
}

// Reason for a request that would own the current scope/grant.
const char *MtkWlan::subsetAdmissionReason(uint64_t now) const {
    MtkPartialSubset::Reasons r;
    subsetFillReasons(r, now);
    return MtkPartialSubset::reason(r);
}

// Blocker class of a queued ticket (owned=true) or of a new admission
// (owned=false, which would own the current scope/grant).
MtkPartialSubset::Blocker MtkWlan::subsetWaitBlocker(bool owned, uint64_t now) const {
    MtkPartialSubset::Reasons r;
    if (owned) {
        r.scopeCurrent = scanCache.partial.scope == scanScope();
        r.grantCurrent = scanCache.partial.retainedGrant == joinParkGrant.epoch;
    }
    subsetFillReasons(r, now);
    return MtkPartialSubset::classify(r);
}

// The only new observable: line formatter so a rejected ticket (which owns no
// shared partial slot) can publish without reading another owner's state.
void MtkWlan::publishPartialSubsetLine(uint64_t ticket, const char *state, const char *reason,
                                       unsigned two, uint64_t since) {
    const uint64_t now = ioNowMs();
    const uint64_t beacon = __atomic_load_n(&rxHomeBeaconMs, __ATOMIC_RELAXED);
    const uint64_t beaconAge = beacon && beacon <= now ? now - beacon : 0xffffffffull;
    char detail[192];
    snprintf(detail, sizeof(detail),
             "ticket %llu state %s reason %s wait_ms %llu limit_ms %llu hot %u beacon_age_ms %llu grant_ms %llu two %u",
             ticket, state ? state : "queued", reason ? reason : "none",
             (unsigned long long)(since && now >= since ? now - since : 0),
             (unsigned long long)MtkPartialSubset::waitMs, unsigned(scanCache.hot(now)),
             (unsigned long long)beaconAge,
             (unsigned long long)(joinParkGrant.deadline > now ? joinParkGrant.deadline - now : 0), two);
    setProperty("MtkPartialScanWait", detail);
}

// Publish the queued/ready/running/terminal state of the shared-slot subset;
// the waiting state is sampled at most once per second so a 15 s wait cannot
// flood the registry.
void MtkWlan::publishPartialSubset(const char *state, const char *reason) {
    auto &partial = scanCache.partial;
    const uint64_t now = ioNowMs();
    const bool periodic = state && (!strcmp(state, "queued") || !strcmp(state, "ready"));
    if (periodic && partial.subsetPublishedAt && now >= partial.subsetPublishedAt &&
        now - partial.subsetPublishedAt < 1000) return;
    partial.subsetPublishedAt = now;
    if (!reason) reason = subsetWaitReason(now);
    unsigned two = 0;
    MtkPartialSubset::setOnlyTwo(&partial.set, &two);
    publishPartialSubsetLine(partial.ticket, state, reason, two, partial.subsetSince);
}

// Normal failure terminal for a queued subset: the ticket answers -1 (a
// failure for that original request), no scan is started and no coverage is
// faked. The ordinary scan stays wanted only for a different owner, so a
// failed subset can never fall through to the full-domain sweep.
void MtkWlan::failQueuedSubset(const char *state) {
    auto &partial = scanCache.partial;
    if (!partial.queuedSubset) return;
    publishPartialSubset(state, nullptr);
    partial.result = -1;
    partial.queued = false;
    partial.queuedBehindScanAt = 0;
    partial.waitingForFiveKeyTx = false;
    partial.queuedSubset = false;
    if (!MtkPartialSubset::sweepStillWanted(scanCache.waiting != 0,
            scanCache.forced != scanCache.forceAssigned, userScanPending))
        scanWanted = false;
}

// A waiting short legacy subset never owns the radio against RX recovery or a home
// renewal. End its ticket with the normal failure before the recovery reuses
// the shared partial slot (scanStart(true) wipes it) or the grant epoch
// changes; the subset then answers -1 for its serial and starts no scan.
bool MtkWlan::endQueuedSubsetForRecovery() {
    auto &partial = scanCache.partial;
    if (!partial.queuedSubset || !partial.queued || partial.active) return false;
    failQueuedSubset("cancelled");
    return true;
}

// A never-started same-grant/scope named ticket on an associated 6 GHz
// EHT160 2SS link holds scanWanted while waiting only for a quiet window. It must
// not block #112 recovery. Strict: sole owner admitted without other waits,
// same live grant/scope/owner (rxRescanOwnerBlock also covers park transitions,
// lastConfirmed.epoch, joinRocPending/parkAwaitRx/parkRelAtMs and grant geometry),
// never started and no partial/follow-up segment. Subsets, ordinary queued/user/
// forced/cache/attached waiters, 2.4/5 GHz, started/yielded/recovery-probe tickets
// and every other wait keep the old block.
bool MtkWlan::namedQueueRecoverable(uint64_t now) const {
    const auto &p = scanCache.partial;
    if (!connectedSixScan() || !sixRadioReady() || !ehtActive || !he160Active || chBw != 3 || apNss != 2 ||
        fwDead || reloadInProgress || scanRunning || scanCache.looking ||
        sixScan.active || sixScan.pending || sixScan.menu.grant ||
        rxRescan.deferred || homeRenew.waiting())
        return false;
    if (!scanWanted || userScanPending || scanCache.waiting || scanCache.cached ||
        scanCache.attached || scanCache.loadDeferred ||
        scanCache.forced != scanCache.forceAssigned)
        return false;
    if (!p.namedOwnsWanted)
        return false;
    if (rxRescanOwnerBlock(now) != nullptr)
        return false;
    if (joinParkGrant.lastConfirmed.token != joinRocTok)
        return false;
    if (!(joinParkGrant.active(now, joinRocTok, tgtCh, tgtBssid) &&
          p.retainedGrant && p.retainedGrant == joinParkGrant.epoch && p.scope == scanScope()))
        return false;
    if (!(p.ticket && p.queued && p.named.count && p.queuedBehindScanAt &&
          p.queuedBehindScanAt <= now && p.namedUntil && now < p.namedUntil &&
          !p.queuedSubset && !p.result))
        return false;
    if (p.active || p.recoveryProbe || p.yieldedHome || p.cancelTried || p.scanCovered ||
        p.sixCacheHit || p.idlePassive || p.waitingForFiveKeyTx ||
        p.named.offset || p.namedSixVisited || p.sixSegment || p.returnAt || p.returnGrantUntil)
        return false;
    return true;
}

bool MtkWlan::recoveryQueueBlocked(uint64_t now) const {
    return scanCache.partialQueueBlocksRecovery() && !namedQueueRecoverable(now);
}

// Called only at a recovery commit point, with that point's same time sample.
// Rechecks with the passed sample; on any failure it does nothing and returns
// false so the caller must abort before scanStart(true)/grant-epoch reuse. On
// success the old ticket answers -1 immediately (id cleared, floor retained) and
// can never be inherited by the recovery scan; publishes the cancellation and
// clears scanWanted only for the sole named owner, so no extra full sweep starts.
bool MtkWlan::endQueuedNamedForRecovery(uint64_t now) {
    if (!namedQueueRecoverable(now)) return false;
    auto &p = scanCache.partial;
    const uint64_t ticket = p.ticket;
    const uint64_t since = p.queuedBehindScanAt;
    p.result = -1;
    p.queued = false;
    p.queuedBehindScanAt = 0;
    p.ticket = 0;
    p.named = MtkNamedScanPlan{};
    p.namedUntil = 0;
    p.namedOwnsWanted = false;
    if (ticket > scanCache.cancelledNamedTicket) scanCache.cancelledNamedTicket = ticket;
    char detail[160];
    snprintf(detail, sizeof(detail), "ticket %llu state cancelled reason recovery wait_ms %llu",
             (unsigned long long)ticket, (unsigned long long)(now >= since ? now - since : 0));
    setProperty("MtkPartialScanQueue", detail);
    if (!scanCache.waiting && !scanCache.cached && !scanCache.attached && !userScanPending &&
        scanCache.forced == scanCache.forceAssigned && !scanCache.loadDeferred)
        scanWanted = false;
    return true;
}

bool MtkWlan::twoHomeForSixGroup() const {
    return tgtRfBand == MTK_RF_2G && isMt7927 && dbdcOn && canReadHomeBeacon() && ptkInstalled &&
           !rocHeld && !joinRocPending && !onFallback && !countryPending &&
           !awdlRocHeld && !awdlRocGranted && !awdlPmAsleep && ticks >= awdlRadioUntil &&
           !saeProgramming && !pendingTkSet && !pendingGtkSet && eapolQHead == eapolQTail &&
           (!wantSae || (saeKeys.phase == MTK_SAE_KEYS_READY && !saeKeys.rekey && !saeKeys.ack_pending));
}

bool MtkWlan::idleForPassiveScan() const {
    return isMt7927 && dbdcOn && ifEnabled && !fwDead && !reloadInProgress &&
           !joinState && !linkUp && !portOpen && !wantActive && !rocHeld && !joinRocPending &&
           !disconnectPending && !switchPending && !deauthPending && !countryPending && appliedCountry() &&
           !awdlRocHeld && !awdlRocGranted && !awdlPmAsleep && ticks >= awdlRadioUntil &&
           !sixScan.active && !sixScan.pending && !sixScan.menu.grant && !rxRescan.deferred &&
           !scanCache.rxRecovery && scanCache.forced == scanCache.forceAssigned && !cmdTrace.active &&
           !dispatchTrace.depth;
}

bool MtkWlan::fiveHomeForPartialScan(bool allowRecentKeyTx) const {
    return tgtRfBand == MTK_RF_5G && isMt7927 && dbdcOn && canReadHomeBeacon() &&
           ptkInstalled && !countryPending && !onFallback && !awdlRocHeld && !awdlRocGranted && !awdlPmAsleep &&
           ticks >= awdlRadioUntil && !saeProgramming && !pendingTkSet && !pendingGtkSet &&
           eapolQHead == eapolQTail &&
           (allowRecentKeyTx || !MtkRxRescan::recentKeyTx(eapolSlot, eapolSentAt, ticks)) &&
           (!wantSae || (saeEpoch == att.epoch() && saeAttempt == att.attemptsStarted() &&
                         saeKeys.phase == MTK_SAE_KEYS_READY && !saeKeys.rekey && !saeKeys.ack_pending));
}

bool MtkWlan::retainFiveForPartialScan(uint64_t now) const {
    if (!fiveHomeForPartialScan() || !retainedFiveScanAllowed(now, false)) return false;
    // SAE has an independent key state machine; the PSK supplicant stays idle.
    // The association must already have written the current beacon timing.
    return wantSae ? !scanRunning && !cmdTrace.active && !dispatchTrace.depth &&
                     rlm6639 && !rlmLinux && beaconPm.wanted && beaconPm.written == beaconPm.wanted :
                     beaconPmReady();
}

int MtkWlan::submitSelected(void *core, const mtk_scan_channel_set *set, uint64_t *ticket,
                            MtkLegacyScanMode mode, bool queuedOnly, uint64_t sixGroup,
                            const mtk_named_scan_request *named) {
    auto *s = static_cast<MtkWlan *>(core);
    if (!s || !set || !ticket || !s->workLoop || !s->workLoop->inGate()) return -1;
    auto &c = s->scanCache;
    const uint64_t now = s->ioNowMs();
    // Admission-time short sample closes the race before the next 32-tick
    // service: it only updates busyAt/hot so the existing namedWait/normal
    // partial queue can defer the request; no ticket is rejected or dropped.
    s->sampleScanBusy(now);
    const bool idle = !named && !queuedOnly && mode == MtkLegacyScanMode::Passive &&
                      s->idleForPassiveScan() && !c.looking && !s->userScanPending;
    const bool ownRf2 = s->tgtRfBand == MTK_RF_2G && !s->rocHeld;
    // The system can send the next selection request as soon as the full
    // sweep posts its completion, before a fresh 6 GHz home beacon arrives.
    const auto scope = s->scanScope();
    const bool runningSweep = s->scanRunning && c.looking && c.running == scope;
    const bool recentSweep = !s->scanRunning && c.recentlyFinished(now, scope);
    const bool trySix = s->tgtRfBand == MTK_RF_6G;
    const bool tryFive = s->tgtRfBand == MTK_RF_5G;
    const bool twoReady = (sixGroup || named) && ownRf2 && s->twoHomeForSixGroup();
    const bool scanSixFromTwo = sixGroup && twoReady && !c.hot(now);
    const char *sixBlock = trySix ? s->rxRescanOwnerBlock(now) : "band-or-mode";
    const auto &grant = s->joinParkGrant;
    const bool mayWaitOnSix = trySix && !sixBlock && s->sixRadioReady() &&
        !s->homeRenew.waiting() && grant.deadline - now >= 45000;
    // A just-completed full scan may already have requested the replacement
    // RF5 grant, but has yet to confirm it and receive a new work beacon.
    const bool fiveLink = tryFive && s->fiveHomeForPartialScan();
    const bool fiveGrant = tryFive && s->rocHeld &&
        grant.rfBand == MTK_RF_5G && grant.sameTarget(s->joinRocTok, s->tgtCh, s->tgtBssid) &&
        (grant.pending || grant.granted) && grant.deadline >= now + 10000;
    const bool fiveHeld = fiveLink && fiveGrant;
    // A just-authorized 5 GHz link can have one recent EAPOL TX. A short
    // passive RF2 follow-up has the same 1200 ms bound as the active one.
    // Key readiness, the actual beacon, domain and RF2 plan are revalidated
    // before issuing any command. Native still verifies the RNR source.
    const bool fiveKeyWindow = fiveGrant && !fiveLink && s->fiveHomeForPartialScan(true);
    const bool waitFiveKeyTx = fiveKeyWindow && !named && !sixGroup &&
        MtkPartialSubset::earlyFiveMode(set,mode,s->wantSae,s->wantOwe) &&
        !s->scanRunning && !c.looking && !c.waiting && !c.attached && !c.hot(now);
    const bool mayWaitOnFive = recentSweep && fiveHeld;
    const bool ordinaryWait = (mayWaitOnSix || scanSixFromTwo || mayWaitOnFive) &&
        (runningSweep || recentSweep) && !c.hot(now);
    const bool namedWait = named && (mayWaitOnSix || fiveHeld || twoReady) &&
        (runningSweep || recentSweep || c.hot(now));
    const bool waitForHome = (ordinaryWait || namedWait || waitFiveKeyTx) &&
        !c.rxRecovery && !c.activeForce && c.forced == c.forceAssigned &&
        !s->rxRescan.deferred;
    if (trySix || tryFive || scanSixFromTwo) {
        char detail[144];
        snprintf(detail, sizeof(detail), "at %llu running %u recent %u queuedOnly %u wait %u cached %u block %s",
                 now, unsigned(runningSweep), unsigned(recentSweep), unsigned(queuedOnly), unsigned(waitForHome),
                 c.cached, tryFive ? "rf5" : sixBlock ? sixBlock : "none");
        s->setProperty("MtkPartialScanAdmission", detail);
    }
    if (queuedOnly && !waitForHome) return -1;
    // A Native passive selection can ask for the short 2.4 GHz group while the
    // station is associated on 6 GHz. The baseline refuses that set (the
    // 2.4 GHz radio is not the home radio), so Native falls back to an
    // ordinary full-domain sweep: the 36-channel amplification this candidate
    // removes. EVERY such request now receives a real ticket, so Native never
    // takes that fallback:
    //   - hard blocker (ownership/association/recovery/grant room) -> an
    //     independent reject ticket whose only terminal is the normal failure;
    //   - soft blocker (hot / stale beacon / busy owner) or an open window ->
    //     the shared partial queue, bounded-waiting for the existing
    //     quiet-link/fresh-beacon window and then running the short scan.
    // A live partial transaction is never clobbered: that case also gets the
    // independent reject ticket.
    // Only take ownership while the station is associated and keyed.
    // In particular, a stale target band after disconnect is not a home.
    unsigned shortTwoCount = 0;
    bool boundedGroup = false;
    bool representable = false;
    if (trySix && !named && !sixGroup && !queuedOnly && s->timer && s->connectedSixScan()) {
        const bool field = mode == MtkLegacyScanMode::Passive &&
                           MtkPartialSubset::fieldGroup(set, &shortTwoCount);
        if (field || (c.hot(now) && mode != MtkLegacyScanMode::Passive)) {
            uint8_t ch[48];
            uint32_t fl[48], n2;
            const uint32_t total = s->domainChannels(ch, fl, &n2);
            representable = field ? MtkPartialSubset::admits(set,mode,ch,fl,total,n2,s->dbdcOn)
                                  : MtkPartialSubset::hotLegacy(*set,mode,ch,fl,total,n2,
                                                                 s->dbdcOn,shortTwoCount);
            boundedGroup = field || representable;
        }
    }
    if (boundedGroup) {
        uint64_t base = c.partial.ticket > c.subsetRejectTicket ?
                              c.partial.ticket : c.subsetRejectTicket;
        if (c.cancelledNamedTicket > base) base = c.cancelledNamedTicket;
        const uint64_t subsetTicket = now > base ? now : base + 1;
        const bool livePartial = c.partial.active || c.partial.queued || c.partial.recoveryProbe;
        MtkPartialSubset::Blocker blocker = MtkPartialSubset::Blocker::Hard;
        const char *why = "owner";
        if (!livePartial) {
            if (representable) {
                why = s->subsetAdmissionReason(now);
                blocker = s->subsetWaitBlocker(false, now);
            } else {
                why = "domain";
            }
        }
        if (livePartial || !representable || blocker == MtkPartialSubset::Blocker::Hard) {
            // Independent rejection ticket: no shared partial slot is touched,
            // no scan is started, and Native still sees a normal failure for
            // this serial instead of falling back to the full-domain sweep.
            c.subsetRejectTicket = subsetTicket;
            *ticket = subsetTicket;
            s->publishPartialSubsetLine(subsetTicket, "cancelled", why, shortTwoCount, 0);
            return 0;
        }
        // Same ticket state machine as every other queued partial request:
        // partial.queued/queuedBehindScanAt/set/mode/scope/ticket plus the
        // existing home-return path. Only the layered wait bound and its
        // terminal are new (MtkPartialSubset::wait).
        c.partial.mode = mode;
        c.partial.set = *set;
        c.partial.scope = scope;
        c.partial.sixGroup = c.partial.sixSegment = c.partial.namedSixVisited = 0;
        c.partial.named = MtkNamedScanPlan{};
        c.partial.namedUntil = 0;
        c.partial.retainedGrant = grant.epoch;
        c.partial.requireCoverage = true;
        c.partial.returnAt = 0;
        c.partial.returnGrantUntil = 0;
        c.partial.yieldedHome = c.partial.scanCovered = c.partial.cancelTried = false;
        c.partial.sixCacheHit = false;
        c.partial.idlePassive = false;
        c.partial.recoveryProbe = false;
        c.partial.namedOwnsWanted = false;
        c.partial.queuedSubset = true;
        c.partial.subsetSince = now;
        c.partial.subsetPublishedAt = 0;
        c.partial.queuedBehindScanAt = now;
        c.partial.waitingForFiveKeyTx = false;
        c.partial.ticket = subsetTicket;
        c.partial.result = 0;
        c.partial.queued = true;
        ++c.native;
        *ticket = c.partial.ticket;
        s->scanWanted = true;
        // The new observable is authoritative for this class: state queued,
        // reason (hot/beacon/grant/...), wait_ms/limit_ms and the two-channel
        // count. Existing properties keep their baseline formats.
        s->publishPartialSubset("queued", nullptr);
        return 0;
    }
    const bool retainedRf3 = trySix && (waitForHome || s->smallScanOnSix(now));
    const uint64_t fiveBeacon = s->associatedBeacon.lastOn(s->tgtCh, MTK_RF_5G, now, s->rxAmsduGeneration, s->tgtBssid);
    const bool fiveReady = fiveHeld && s->retainFiveForPartialScan(now);
    const bool retainedFive = tryFive && (waitForHome ||
        (fiveReady && fiveBeacon && now - fiveBeacon < 1000 && !c.hot(now)));
    if (tryFive) {
        char detail[192];
        snprintf(detail, sizeof(detail), "link %u held %u ready %u beaconMs %llu now %llu hot %u awaitRx %u grant %llu deferred %u owner %u keyWait %u",
                 unsigned(fiveLink), unsigned(fiveHeld), unsigned(fiveReady), fiveBeacon, now, unsigned(c.hot(now)),
                 unsigned(s->parkAwaitRx), grant.epoch, unsigned(s->rxRescan.deferred),
                 unsigned(fiveGrant), unsigned(waitFiveKeyTx && waitForHome));
        s->setProperty("MtkPartialScanFiveAdmission", detail);
        if (!fiveLink && fiveGrant) {
            char early[160];
            snprintf(early,sizeof(early),"at %llu grant %llu mode %u keyTxOnly %u queued %u looking %u force %u port %u ptk %u",
                     now,grant.epoch,unsigned(mode),unsigned(fiveKeyWindow),unsigned(waitFiveKeyTx && waitForHome),
                     unsigned(c.looking),unsigned(c.activeForce != 0),unsigned(s->portOpen),unsigned(s->ptkInstalled));
            s->setProperty("MtkPartialScanFiveEarly",early);
        }
    }
    const bool linked = (ownRf2 || retainedRf3 || retainedFive) && s->joinState == 5 && s->linkUp && s->portOpen;
    if (!s->isMt7927 || !s->timer || s->reloadInProgress || s->fwDead || (!linked && !idle) || !s->ifEnabled ||
        s->disconnectPending || s->switchPending || s->deauthPending || s->countryPending ||
        s->sixScan.active || s->sixScan.pending || c.cached || c.partial.active || c.partial.queued ||
        (!waitForHome && (s->scanRunning || s->scanWanted || c.waiting || c.attached))) return -1;
    unsigned planned;
    bool requireCoverage = retainedFive || mode == MtkLegacyScanMode::Passive;
    MtkNamedScanPlan namedPlan{};
    if (named) {
        if (ownRf2 && !twoReady) return -1;
        const uint64_t allowed = sixGroup ? s->sixDiscoveryMask() : 0;
        if (sixGroup && (s->sixScan.domain != allowed || (!retainedRf3 && !retainedFive && !twoReady)))
            return -1;
        uint8_t ch[48];
        uint32_t flags[48], n2;
        const uint32_t total = s->domainChannels(ch, flags, &n2);
        if (!namedPlan.prepare(*named, ch, flags, total, n2, s->dbdcOn, allowed)) return -1;
        planned = namedPlan.count;
        requireCoverage = true;
    } else if (sixGroup) {
        const uint64_t allowed = s->sixDiscoveryMask();
        if ((!idle && !retainedRf3 && !retainedFive && !scanSixFromTwo) || s->sixScan.domain != allowed) return -1;
        planned = MtkSixScan::groupChannels(sixGroup, allowed);
        if (!planned) return -1;
        requireCoverage = true;
    } else {
        uint8_t ch[48];
        uint32_t flags[48], n2;
        const uint32_t total = s->domainChannels(ch, flags, &n2);
        MtkLegacyScanPlan plan;
        const bool heldWideRadio = retainedRf3 || retainedFive;
        if (!plan.select(*set, ch, flags, total, n2, s->dbdcOn, mode, heldWideRadio) ||
            (idle && !plan.atMostThreeChannels()) ||
            (retainedRf3 && mode == MtkLegacyScanMode::Passive && !plan.onlyTwo()) ||
            (waitFiveKeyTx && !plan.onlyTwo()) ||
            (heldWideRadio && !plan.onlyTwo() && !plan.atMostThreeChannels())) return -1;
        planned = plan.count;
        requireCoverage = requireCoverage || (retainedRf3 && (!plan.onlyTwo() || !plan.atMostThreeChannels()));
    }
    c.partial.mode = mode;
    c.partial.queuedSubset = false;
    c.partial.subsetSince = c.partial.subsetPublishedAt = 0;
    c.partial.set = *set; c.partial.scope = scope;
    c.partial.sixGroup = sixGroup;
    c.partial.sixSegment = c.partial.namedSixVisited = 0;
    c.partial.named = namedPlan;
    c.partial.namedUntil = named ? now + 22000 : 0;
    c.partial.retainedGrant = retainedRf3 || retainedFive ? s->joinParkGrant.epoch : 0;
    c.partial.requireCoverage = requireCoverage;
    c.partial.returnAt = 0;
    c.partial.returnGrantUntil = 0;
    c.partial.yieldedHome = c.partial.scanCovered = c.partial.cancelTried = false;
    c.partial.sixCacheHit = false;
    c.partial.idlePassive = idle;
    c.partial.namedOwnsWanted = false;
    // Preserve all pre-existing waits, including a deferred ordinary scan.
    const bool otherOwnerAtAdmit = s->scanWanted || s->scanRunning || c.looking || c.waiting ||
                                   c.attached || c.cached || s->userScanPending ||
                                   c.forced != c.forceAssigned;
    c.partial.queuedBehindScanAt = waitForHome ? now : 0;
    c.partial.waitingForFiveKeyTx = waitFiveKeyTx && waitForHome;
    c.partial.namedOwnsWanted = waitForHome && !!named && !otherOwnerAtAdmit && !c.loadDeferred;
    uint64_t previousTicket = c.partial.ticket > c.subsetRejectTicket ?
                              c.partial.ticket : c.subsetRejectTicket;
    if (c.cancelledNamedTicket > previousTicket) previousTicket = c.cancelledNamedTicket;
    c.partial.ticket = now > previousTicket ? now : previousTicket + 1;
    ++c.native;
    *ticket = c.partial.ticket;
    // The selection state machine can issue the same small passive group
    // again within seconds. A completed visit with a verified home return
    // and current link/country scope can supply the same requested results.
    if (sixGroup && !named && !idle && !s->scanRunning && !s->scanWanted && !c.waiting && !c.attached &&
        s->nBss < MTK_BSS_CACHE && c.sixPassive.freshChannels(scope, sixGroup, now) == sixGroup) {
        c.partial.sixCacheHit = true;
        c.partial.queuedBehindScanAt = 0;
        c.partial.result = 1;
        ++c.reused;
        char detail[112];
        snprintf(detail, sizeof(detail), "ticket %llu atMs %llu channels %llx", *ticket, now, sixGroup);
        s->setProperty("MtkSixGroupCacheHit", detail);
        return 0;
    }
    if (named && sixGroup) {
        const uint64_t missing = c.missingNamedSixChannels(now, s->nBss < MTK_BSS_CACHE);
        char detail[144];
        snprintf(detail, sizeof(detail), "ticket %llu startMs %llu requested %llx cached %llx",
                 c.partial.ticket, now, sixGroup, sixGroup & ~missing);
        s->setProperty("MtkNamedPassiveCoverage", detail);
        if (!missing && !s->scanRunning) {
            c.partial.queuedBehindScanAt = 0;
            c.partial.result = 1;
            ++c.reused;
            return 0;
        }
    }
    c.partial.result = 0; c.partial.queued = true;
    s->scanWanted = true;
    if (waitForHome) {
        char detail[144];
        snprintf(detail, sizeof(detail), "ticket %llu precedingSeq %u atMs %llu grant %llu planned %u",
                 c.partial.ticket, unsigned(c.seq), now, c.partial.retainedGrant, planned);
        s->setProperty("MtkPartialScanQueue", detail);
    }
    return 0;
}

int MtkWlan::opPartialResult(void *core, uint64_t ticket) {
    auto *s = static_cast<MtkWlan *>(core);
    if (!s) return -1;
    // An independent reject ticket (a live partial owns the shared slot, or a
    // hard blocker) has exactly one terminal: the normal failure. It never
    // touches the live partial transaction.
    if (ticket && s->scanCache.subsetRejectTicket == ticket) {
        s->scanCache.subsetRejectTicket = 0;
        return -1;
    }
    auto &partial = s->scanCache.partial;
    const bool owned = ticket && ticket == partial.ticket;
    // A queued short legacy subset answers -1 (a normal failure for this serial)
    // and drops its queue instead of staying armed for a scan nobody polls.
    const auto failSubset = [&](const char *state) {
        if (owned && partial.queuedSubset && partial.queued) s->failQueuedSubset(state);
        return -1;
    };
    if (!owned || s->countryPending || !(partial.scope == s->scanScope()))
        return failSubset("cancelled");
    const auto &p = partial;
    if (p.queuedSubset && p.queued) {
        // Poll path. Only the bound or a hard blocker ends the ticket here; an
        // open window is NOT a terminal (scanService starts the scan), so the
        // first poll after admission still answers "pending" (ready=false).
        const uint64_t now = s->ioNowMs();
        const MtkPartialSubset::Blocker blocker = s->subsetWaitBlocker(true, now);
        const MtkPartialSubset::Wait state = MtkPartialSubset::wait(true, blocker, false, p.subsetSince, now);
        if (state == MtkPartialSubset::Wait::Timeout) return failSubset("failure-timeout");
        if (state != MtkPartialSubset::Wait::Waiting) return failSubset("cancelled");
        return 0;
    }
    if (p.idlePassive) {
        if (!s->idleForPassiveScan() || (p.result == 1 && (s->scanRunning || p.generation != s->bssGen)))
            return -1;
        return p.result;
    }
    if (!s->linkUp || !s->portOpen) return failSubset("cancelled");
    if (p.recoveryProbe) return -1;
    if (p.sixCacheHit && (s->scanRunning || s->nBss >= MTK_BSS_CACHE ||
        s->scanCache.sixPassive.freshChannels(p.scope, p.sixGroup, s->ioNowMs()) != p.sixGroup)) return -1;
    if (p.sixGroup && p.named.count && p.result == 1) {
        if (s->scanRunning || s->scanCache.missingNamedSixChannels(s->ioNowMs(), s->nBss < MTK_BSS_CACHE)) return -1;
        if (!p.namedSixVisited) return 1;
    }
    if (p.retainedGrant && p.retainedGrant != s->joinParkGrant.epoch) return -1;
    if (p.retainedGrant && s->tgtRfBand == MTK_RF_5G) {
        const uint64_t now = s->ioNowMs();
        // The driver still owns a queued request while the recent key TX settles.
        // Only scan service can start it after confirming a new home beacon.
        if (p.queued && p.waitingForFiveKeyTx)
            return p.queuedHomeResult(s->fiveHomeForPartialScan(true), false, now);
        if (!s->fiveHomeForPartialScan() || (p.result == 1 && !s->retainFiveForPartialScan(now))) return -1;
        if (p.result == 1) s->scanCache.fiveReadTicket = ticket;
    }
    if ((p.sixGroup || p.named.count) && !p.retainedGrant && !s->twoHomeForSixGroup()) return -1;
    if (p.named.count && !p.result && s->ioNowMs() >= p.namedUntil) return -1;
    if (p.yieldedHome && p.result == 1 && s->tgtRfBand == MTK_RF_6G && s->rxRescanOwnerBlock(s->ioNowMs())) return -1;
    return p.result;
}

int MtkWlan::opPartialBss(void *core, uint64_t ticket, uint32_t index, mtk_bss_info *out) {
    auto *s = static_cast<MtkWlan *>(core);
    return opPartialResult(s,ticket) == 1 ? s->coreGetBss(index,out,&s->scanCache.partial) : -1;
}

void MtkWlan::finishPartialScan(int result) {
    auto &partial = scanCache.partial;
    partial.returnAt = 0;
    partial.active = false;
    const uint64_t now = ioNowMs();
    if (result == 1 && partial.sixGroup) {
        const uint64_t scanned = partial.named.count ? partial.sixSegment : partial.sixGroup;
        scanCache.sixPassive.remember(partial.scope, scanned, now, partial.generation);
        if (partial.named.count) partial.namedSixVisited |= scanned;
    }
    if (result == 1 && partial.named.count) {
        if (now >= partial.namedUntil) result = -1;
        else {
            partial.named.offset += scanCache.lastChannels;
            const bool more = partial.sixGroup
                ? scanCache.missingNamedSixChannels(now, nBss < MTK_BSS_CACHE) != 0
                : partial.named.offset < partial.named.count;
            if (more) {
                partial.result = 0;
                partial.queued = true;
                scanWanted = true;
                return;
            }
            if (partial.sixGroup) {
                char detail[144];
                snprintf(detail, sizeof(detail), "ticket %llu doneMs %llu scanned %llx reused %llx",
                         partial.ticket, now, partial.namedSixVisited, partial.sixGroup & ~partial.namedSixVisited);
                setProperty("MtkNamedPassiveCoverage", detail);
            }
        }
    }
    // A terminal already recorded for this ticket (Native abandonment or a
    // bounded failure) is never overwritten by a later success.
    if (partial.queuedSubset && partial.result < 0) {
        publishPartialSubset("cancelled", "abandon");
        partial.queuedSubset = false;
        return;
    }
    partial.result = result;
    // The bounded legacy subset reaches its ticket terminal here: a verified
    // short scan plus home return is the success, anything else is a normal
    // failure (-1) for the original request.
    if (partial.queuedSubset) {
        publishPartialSubset(result == 1 ? "success" : "cancelled",
                             result == 1 ? "none" : "home-return");
        partial.queuedSubset = false;
    }
}

void MtkWlan::publishPhysicalReceipt() {
    auto &c = scanCache;
    if (!c.partial.active && !c.activeForce) return;
    char text[160];
    snprintf(text,sizeof(text),"id %llu seq %u startMs %llu doneMs %llu coverage %u/%u verified %u",
             c.partial.active ? c.partial.ticket : (uint64_t)c.activeForce, unsigned(c.seq),
             scanPhysicalStartMs,c.physicalDoneMs,c.lastVisited,c.lastChannels,unsigned(c.lastVerified));
    if (c.partial.active) {
        const size_t used = strlen(text);
        snprintf(text + used, sizeof(text) - used, " idle %u passive %u probes %u rf2 %u rf5 %u rf6 %u",
                 unsigned(c.partial.idlePassive),unsigned(c.partial.passive()),c.partial.passive() ? 0u : 2u,scanCh24,scanCh5,
                 c.partial.sixGroup ? unsigned(c.lastChannels) : 0u);
        char slot[32];
        snprintf(slot, sizeof(slot), "MtkPartialScanReceipt%u", unsigned(c.seq & 7));
        setProperty(slot, text);
    }
    setProperty(c.partial.active ? "MtkPartialScanReceipt" : "MtkForcedScanReceipt",text);
}

int MtkWlan::opRepeatScanV7(void *core) {
    auto *self = static_cast<MtkWlan *>(core);
    if (self && self->tgtRfBand == MTK_RF_2G) return self->coreScan(true, true);
    return opScanV7(core);
}

int MtkWlan::opScanV7(void *core) {
    auto *self = static_cast<MtkWlan *>(core);
    if (!self) return -1;
    const unsigned waiting = self->scanCache.waiting;
    const int rc = self->coreScan(true);
    if (!rc && self->joinState == 5 && !self->scanRunning && self->scanCache.waiting > waiting &&
        !self->sixScan.active && !self->sixScan.pending && !self->sixScan.menu.grant &&
        self->tgtRfBand == MTK_RF_5G && self->rocHeld && self->ipHomeDone && self->ipHomeWide &&
        self->heActive && self->chBw == 2 && !self->rocParkWide && self->ipHomeEpoch &&
        !self->parkAwaitRx && !self->parkRelAtMs && !self->joinRocPending && self->beaconPmReady()) {
        const uint64_t now = self->ioNowMs();
        const auto &g = self->joinParkGrant;
        const auto scope = self->scanScope();
        uint8_t peer[6];
        const uint8_t ch = self->menuRnrChannel(now,self->sixDiscoveryMask(),peer);
        if (ch && !self->scanCache.hot(now) && self->beaconPm.wanted &&
            self->beaconPm.written == self->beaconPm.wanted && (self->sixScan.nativeDomain != scope.domain || now >= self->sixScan.nativeNext) &&
            g.rfBand == MTK_RF_5G && g.epoch > self->ipHomeEpoch && self->scanHomeLeaseEpoch == g.epoch &&
            g.lastConfirmed.epoch == g.epoch && g.lastConfirmed.primary == self->tgtCh &&
            g.active(now,self->joinRocTok,self->tgtCh,self->tgtBssid)) {
            auto &m = self->sixScan.menu;
            m.grant=g.epoch; m.token=self->joinRocTok; m.key=scope.link; m.domain=scope.domain;
            m.fw=self->att.epoch(); m.attempt=self->att.attemptsStarted();
            m.channel=ch; memcpy(m.neighbor,peer,6);
        }
    }
    if (rc || self->scanRunning || self->joinState || self->linkUp || self->rocHeld ||
        self->awdlRocHeld || self->awdlPmAsleep || self->ticks < self->awdlRadioUntil ||
        self->deauthPending || self->disconnectPending || self->switchPending) return rc;
    const uint64_t now = self->ioNowMs();
    if (self->sixScan.nativeDomain == self->scanCache.domain && now < self->sixScan.nativeNext) return rc;
    const uint32_t region = uint32_t(uint8_t(self->country[0])) << 16 | uint32_t(uint8_t(self->country[1])) << 8;
    if (!self->requestSixScan(region)) {
        self->sixScan.nativeFirst = true;
        self->sixScan.nativeDomain = self->scanCache.domain;
        self->sixScan.nativeNext = now + MtkScanCache::freshMs;
    }
    return rc;
}

// The ordinary 2.4/5 GHz scan has finished with firmware-confirmed full coverage.
bool MtkWlan::menuScanTail() {
    auto &m = sixScan.menu;
    if (!m.grant) return false;
    if (m.replies || !scanCache.attached || !scanCache.lastVerified || !menuScanCurrent() ||
        leaseRefresh.ordinaryYielded != m.grant || rocHeld || scanHomeLeaseEpoch ||
        joinRocPending || parkRelAtMs || parkAwaitRx || rocParkWide || !beaconPmReady()) {
        m = {};
        return false;
    }
    const uint32_t args = uint32_t(uint8_t(country[0]))<<16 | uint32_t(uint8_t(country[1]))<<8 | m.channel;
    if (requestSixScan(args)) { m = {}; return false; }
    sixScan.nativeDomain = m.domain; sixScan.nativeNext = ioNowMs()+MtkScanCache::freshMs;
    // scanStart already yielded this exact post-DHCP grant. Never issue a second abort.
    sixScanHomeEpoch=m.grant; sixScanHomeToken=m.token; sixScanHomeFw=m.fw;
    sixScanHomeAttempt=m.attempt; sixScanHomeScope=scanScope();
    m.replies=scanCache.attached; // Keep waiters in their original cache until completion or frontend detach.
    return true;
}

bool MtkWlan::retainedFiveScanAllowed(uint64_t now, bool needsNextToken) const {
    const auto &g = joinParkGrant;
    return rocHeld && !joinRocPending && !parkAwaitRx && !parkRelAtMs && !homeRenewWide && !rocWideCfgWord &&
           g.rfBand == MTK_RF_5G && g.active(now, joinRocTok, tgtCh, tgtBssid) &&
           g.lastConfirmed.matchesFiveHome(g.epoch, joinRocTok, tgtCh, chBw == 2 ? chCenter : 0) &&
           (!needsNextToken || now >= g.tokenDeadline[uint8_t(rocTok + 1)]);
}

bool MtkWlan::sameRetainedFiveLink() const {
    const auto &owner = sixScanRetainedHome;
    return isMt7927 && ifEnabled && !fwDead && !reloadInProgress && !countryPending &&
           joinState == 5 && tgtRfBand == MTK_RF_5G && linkUp && portOpen && ptkInstalled && wantSae &&
           saeEpoch == att.epoch() && saeAttempt == att.attemptsStarted() &&
           saeKeys.phase == MTK_SAE_KEYS_READY && !saeProgramming && !saeKeys.rekey && !saeKeys.ack_pending &&
           !pendingTkSet && !pendingGtkSet && eapolQHead == eapolQTail &&
           !MtkRxRescan::recentKeyTx(eapolSlot, eapolSentAt, ticks) &&
           !disconnectPending && !switchPending && !deauthPending &&
           !awdlRocHeld && !awdlRocGranted && !awdlPmAsleep && ticks >= awdlRadioUntil &&
           owner.firmware == att.epoch() && owner.attempt == att.attemptsStarted() &&
           owner.keyInstalls == secInstalls && owner.scope == scanScope();
}

bool MtkWlan::retainedFiveScanCurrent(uint64_t now) const {
    const auto &owner = sixScanRetainedHome;
    if (!owner.grant || owner.grant != joinParkGrant.epoch ||
        owner.token != joinRocTok || !sameRetainedFiveLink()) return false;
    return owner.released ? !rocHeld && !joinRocPending : retainedFiveScanAllowed(now);
}

bool MtkWlan::retainedFiveScanTail() {
    const uint64_t now = ioNowMs();
    const auto scope = scanScope();
    if (!scanCache.attached || !scanCache.lastVerified || scanCache.activeForce ||
        sixScan.active || sixScan.pending || sixScanRetainedHome.grant ||
        (sixScan.nativeDomain == scope.domain && now < sixScan.nativeNext) ||
        scanCache.hot(now) || !retainedFiveScanAllowed(now) ||
        joinParkGrant.deadline - now < 4000) return false;

    // Give a stale RNR target priority and listen on a rotating set of
    // preferred scan channels to discover APs absent from the associated BSS's RNR.
    const uint64_t mask = sixDiscoveryMask();
    if (!mask || mask != sixScan.domain) return false;
    uint8_t peer[6];
    uint8_t ch = menuRnrChannel(now, mask, peer);
    for (int i = 0; ch && i < nBss; ++i) {
        const auto &entry = bss[i];
        if (entry.rfBand == MTK_RF_6G && entry.ch == ch && !memcmp(entry.bssid, peer, 6) &&
            ticks - entry.lastSeen < MtkScanCache::freshMs) { ch = 0; break; }
    }
    auto &owner = sixScanRetainedHome;
    owner.nextPsc = sixScan.nativePsc;
    owner.survey = MtkSixScan::surveyMask(mask, ch, owner.nextPsc);
    if (!owner.survey) { owner = {}; return false; }
    owner.scope = scope;
    owner.grant = joinParkGrant.epoch;
    owner.token = joinRocTok;
    owner.firmware = att.epoch();
    owner.attempt = att.attemptsStarted();
    owner.keyInstalls = secInstalls;
    if (!sameRetainedFiveLink()) { owner = {}; return false; }
    const uint32_t args = uint32_t(uint8_t(country[0])) << 16 | uint32_t(uint8_t(country[1])) << 8 | ch;
    if (requestSixScan(args)) { owner = {}; return false; }

    sixScan.nativeDomain = scope.domain;
    sixScan.nativeNext = now + MtkScanCache::freshMs;
    return true;
}

bool MtkWlan::sameTwoHomeSurvey() const {
    const auto &owner = sixScan.twoHome;
    return owner.active && isMt7927 && ifEnabled && !fwDead && !reloadInProgress && !countryPending &&
           joinState == 5 && tgtRfBand == MTK_RF_2G && owner.channel == tgtCh && !onFallback &&
           linkUp && portOpen && owner.link == scanScope().link &&
           owner.firmware == att.epoch() && owner.attempt == att.attemptsStarted() &&
           owner.keyInstalls == secInstalls && !memcmp(owner.bssid, tgtBssid, sizeof(owner.bssid)) &&
           !memcmp(country, sixScan.requestedCountry, sizeof(sixScan.requestedCountry)) &&
           !rocHeld && !joinRocPending && !awdlRocHeld && !awdlRocGranted && !awdlPmAsleep &&
           ticks >= awdlRadioUntil && !disconnectPending && !switchPending && !deauthPending &&
           !saeProgramming && !pendingTkSet && !pendingGtkSet && eapolQHead == eapolQTail &&
           (!wantSae || (saeKeys.phase == MTK_SAE_KEYS_READY && !saeKeys.rekey && !saeKeys.ack_pending));
}

// Extend a successful 2.4 GHz Native sweep with a short passive 6 GHz survey.
// It is tied to the accepted scan request and only starts after the link is quiet.
bool MtkWlan::twoHomeSurveyTail() {
    const uint64_t now = ioNowMs();
    const auto scope = scanScope();
    if (!isMt7927 || !scanCache.attached || scanCache.waiting || scanCache.activeForce ||
        !scanCache.lastVerified || !(scanCache.complete == scope) || sixScan.active || sixScan.pending ||
        sixScanRetainedHome.grant ||
        sixScan.twoHome.active || (sixScan.nativeDomain == scope.domain && now < sixScan.nativeNext) ||
        scanCache.hot(now) || joinState != 5 || tgtRfBand != MTK_RF_2G || tgtCh < 1 || tgtCh > 14 ||
        !ifEnabled || !linkUp || !portOpen || onFallback || tgtRssi < -67 ||
        rocHeld || joinRocPending || awdlRocHeld || awdlRocGranted || awdlPmAsleep ||
        ticks < awdlRadioUntil || disconnectPending || switchPending || deauthPending ||
        countryPending || reloadInProgress || fwDead || !workLoop || !workLoop->inGate() ||
        saeProgramming || pendingTkSet || pendingGtkSet || eapolQHead != eapolQTail ||
        (wantSae && (saeKeys.phase != MTK_SAE_KEYS_READY || saeKeys.rekey || saeKeys.ack_pending))) return false;

    const uint64_t mask = sixDiscoveryMask();
    if (!mask) return false;
    const uint8_t target = sixScan.freshestHint(mask, now);
    auto &owner = sixScan.twoHome;
    owner = {};
    owner.nextPsc = sixScan.nativePsc;
    owner.survey = MtkSixScan::surveyMask(mask, target, owner.nextPsc);
    if (!owner.survey) { owner = {}; return false; }
    owner.active = true;
    owner.link = scope.link;
    owner.firmware = att.epoch();
    owner.attempt = att.attemptsStarted();
    owner.keyInstalls = secInstalls;
    owner.channel = tgtCh;
    memcpy(owner.bssid, tgtBssid, sizeof(owner.bssid));
    if (!sameTwoHomeSurvey()) { owner = {}; return false; }

    const uint32_t args = uint32_t(uint8_t(country[0])) << 16 |
                          uint32_t(uint8_t(country[1])) << 8;
    if (requestSixScan(args)) { owner = {}; return false; }
    sixScan.nativeDomain = scope.domain;
    sixScan.nativeNext = now + MtkScanCache::freshMs;
    char detail[176];
    snprintf(detail, sizeof(detail), "queued link %llu ch %u target %u survey %llx replies %u",
             (unsigned long long)owner.link, owner.channel, target,
             (unsigned long long)owner.survey, scanCache.attached);
    setProperty("MtkSixHomeSurvey", detail);
    return true;
}

void MtkWlan::completeSupplementalScan(bool sameHome) {
    const unsigned replies=scanCache.attached;
    scanCache.attached=0;
    sixScan.menu={};
    if (scanCache.waiting) userScanPending=true;
    cmKick=true;
    scanNotify(replies,sameHome ? 0 : -1,(uint32_t)nBss);
}

void MtkWlan::completeRetainedFiveScan(bool sameHome) {
    auto &owner = sixScanRetainedHome;
    char detail[304];
    snprintf(detail, sizeof(detail),
             "scan %u seq %u ch %u rc %d coverage %u/%u peers %u grant %llu token %u sameHome %u released %u returnGrant %llu returnToken %u returnRc %d survey %llx",
             sixScan.scans, sixScan.seq, sixScan.requestedChannel, owner.scanResult, sixScan.visited,
             sixScan.count, sixScan.peerCount, owner.grant, owner.token, unsigned(sameHome),
             unsigned(owner.released), owner.returnGrant, owner.returnToken, owner.returnResult,
             (unsigned long long)owner.survey);
    setProperty("MtkSixRetainedScan", detail);
    if (!sameHome && owner.released && sameRetainedFiveLink()) {
        // A failed return cannot keep the previous station advertised as
        // live. Let the usual rejoin path restore this same saved network.
        deauthPendingReason = 0;
        deauthPendingObserved = false;
        deauthPending = true;
    }
    if (sameHome && !owner.scanResult && sixScan.count && sixScan.visited == sixScan.count)
        sixScan.nativePsc = owner.nextPsc;
    owner = {};
    completeSupplementalScan(sameHome);
}

bool MtkWlan::serviceRetainedFiveReturn() {
    const auto &owner = sixScanRetainedHome;
    if (!owner.returnGrant) return false;
    const auto &g = joinParkGrant;
    const uint64_t now = ioNowMs();
    if (!sameRetainedFiveLink() || g.epoch != owner.returnGrant || joinRocTok != owner.returnToken ||
        !g.sameTarget(owner.returnToken, tgtCh, tgtBssid) || now >= owner.returnUntil ||
        (!g.pending && !g.granted)) {
        completeRetainedFiveScan(false);
        return true;
    }
    if (g.granted)
        completeRetainedFiveScan(g.rfBand == MTK_RF_5G && g.active(now, owner.returnToken, tgtCh, tgtBssid) &&
                                 g.lastConfirmed.matchesFiveHome(owner.returnGrant, owner.returnToken, tgtCh,
                                                                 chBw == 2 ? chCenter : 0));
    return true;
}

bool MtkWlan::sameSixScanHome() const {
    return sixScanHomeEpoch && sixScanHomeEpoch == joinParkGrant.epoch &&
           sixScanHomeToken == joinRocTok && sixScanHomeFw == att.epoch() &&
           sixScanHomeAttempt == att.attemptsStarted() && sixScanHomeScope == scanScope() &&
           tgtRfBand == MTK_RF_5G && joinParkGrant.sameTarget(joinRocTok, tgtCh, tgtBssid) &&
           !rocHeld && !awdlRocHeld && !countryPending && !memcmp(country, sixScan.requestedCountry, 2);
}

// Publish on explicit scan completion, outside the beacon RX hot path. The
// peer index, scan generation and BSSID bind all evidence to the requested AP.
void MtkWlan::publishSixAdmission(unsigned peer) {
    const auto &p = sixScan.peers[peer];
    char key[32], text[480];
    snprintf(key,sizeof(key),"MtkSixAdmission%u",peer);
    const MtkBss *match=nullptr;
    for (int i=0;i<nBss;++i) {
        const auto &b=bss[i];
        if (b.sixIeScan && b.sixIeScan==sixScan.scans && b.rfBand==MTK_RF_6G && b.ch==p.channel && !memcmp(b.bssid,p.bssid,6)) {match=&b;break;}
    }
    if (!match) {
        snprintf(text,sizeof(text),"scan %u ch %u no-cached-peer",sixScan.scans,p.channel);
        setProperty(key,text);
        snprintf(key,sizeof(key),"MtkSixAdmissionPower%u",peer);
        setProperty(key,text);
        snprintf(key,sizeof(key),"MtkSixAdmissionTpe%u",peer);
        setProperty(key,text);
        return;
    }
    const auto &b=*match;
    const auto &op=b.sixOperation;
    const auto now=ioNowMs(), mask=MtkSixScan::allowed(country);
    const auto rx=mtkHePeerMap(b.sixHe.capBody,b.sixHe.capLen,18);
    const auto tx=mtkHePeerMap(b.sixHe.capBody,b.sixHe.capLen,20);
    const int cap=mtkSixCountryLimit(country,op.primary,op.width);
    snprintf(text,sizeof(text),
             "scan %u bssid %02x:%02x:%02x:%02x:%02x:%02x ch %u ssidLen %u cached %u live %u beacon %u bcnInt %u cap %04x heOn %u powerOn %u HE %u bandCap %u rxMap %04x txMap %04x rsne %u rsnxe %u xe0 %02x security %s tail %u",
             sixScan.scans,b.bssid[0],b.bssid[1],b.bssid[2],b.bssid[3],b.bssid[4],b.bssid[5],b.ch,b.ssidLen,
             !!(b.flags&MTK_BSS_JOINABLE),bssJoinable(b,true),!b.probe,b.bcnInt,b.cap,heOn,powerOn,
             mtkAssocHeCapComplete(b.sixHe),b.sixHe.sixBandCapSeen,rx,tx,b.sixIe.rsne,b.sixIe.rsnxe,
             b.sixIe.rsnxeFirst,b.saeBeacon.profileError?b.saeBeacon.profileError:(b.saeBeacon.owe?"owe":"ok"),b.sixIe.tail);
    setProperty(key,text);
    snprintf(key,sizeof(key),"MtkSixAdmissionPower%u",peer);
    snprintf(text,sizeof(text),
             "scan %u country %.2s wanted %.2s osConfirmed %u pending %u chip7927 %u capable %u dbdc %u domainMatch %u beaconDomain %u currentDomain %u powerCaptured %u freshMs %llu class %u primary %u width %u center %u secondary80 %u block %u countryCap %d clientCap %d targetCap %d tpeStatus %s",
             sixScan.scans,country,countryWanted,countryConfirmed,countryPending,isMt7927,sixScan.capable,dbdcOn,
             mask && mask==sixScan.domain,op.powerDomain,scanCache.domain,!!op.powerUntil,
             (unsigned long long)(op.powerUntil>now?op.powerUntil-now:0),op.regulatoryInfo,op.primary,
             op.width,op.center,op.secondary80,mtkSixChannelBlockAllowed(op.primary,op.width,mask),cap,
             int(op.clientPower),sixTargetPower(op),op.powerUntil ? (op.powerError ? op.powerError : "ok") : "no-power-beacon");
    if (bootCountry[0]) {
        const size_t used = strlen(text);
        snprintf(text + used, sizeof(text) - used, " bootArg %.2s fwConfirmed %u", bootCountry, appliedCountry());
    }
    setProperty(key,text);
    snprintf(key,sizeof(key),"MtkSixAdmissionTpe%u",peer);
    int used=snprintf(text,sizeof(text),"scan %u count %u",sixScan.scans,b.sixIe.envelopes);
    for (unsigned i=0;i<b.sixIe.envelopes && i<4;++i) {
        const auto &t=b.sixIe.tpe[i];
        used+=snprintf(text+used,sizeof(text)-used," len%u=",t.length);
        for (unsigned j=0;j<t.length && j<sizeof(t.data);++j)
            used+=snprintf(text+used,sizeof(text)-used,"%02x",t.data[j]);
    }
    setProperty(key,text);
}

void MtkWlan::finishSixScan(int rc) {
    if (sixScan.active) scanRunning=false;
    sixScan.active=sixScan.pending=sixScan.nativeFirst=false;
    const bool menu = sixScan.menu.replies != 0;
    const bool twoHome = sixScan.twoHome.active;
    const auto twoHomeOwner = sixScan.twoHome;
    const bool twoHomeCurrent = twoHome && sameTwoHomeSurvey();
    const bool sameHome = sixScanHomeEpoch && sameSixScanHome() && beaconPmReady();
    if (sixScanHomeEpoch) {
        // A failed submit or timeout still owes the prior association its work channel.
        if (sameHome) holdWorkChannel();
        sixScanHomeEpoch=0;
    }
    for (unsigned i=0;i<sixScan.peerCount;++i) {
        publishSixAdmission(i);
        const auto &p=sixScan.peers[i];
        char key[20], text[170], ssid[65] = {};
        for (unsigned j=0;j<p.ssidLen;++j) snprintf(ssid+2*j,sizeof(ssid)-2*j,"%02x",p.ssid[j]);
        snprintf(key,sizeof(key),"MtkSixPeer%u",i);
        snprintf(text,sizeof(text),"scan %u ch %u MHz %u bssid %02x:%02x:%02x:%02x:%02x:%02x ssidHex %s",
                 sixScan.scans,p.channel,5950+5*p.channel,p.bssid[0],p.bssid[1],p.bssid[2],p.bssid[3],p.bssid[4],p.bssid[5],ssid);
        setProperty(key,text);
    }
    char state[144];
    snprintf(state,sizeof(state),"scan %u seq %u rc %d coverage %u/%u frames %u peers %u",
             sixScan.scans,sixScan.seq,rc,sixScan.visited,sixScan.count,sixScan.hits,sixScan.peerCount);
    setProperty("MtkSixScan",state);
    if (menu) {
        const bool returned = sameHome && rocHeld && scanHomeLeaseEpoch == sixScan.menu.grant+1;
        char report[192];
        snprintf(report,sizeof(report),"scan %u ch %u rc %d before %llu token %u after %llu token %u returnRequested %u grantConfirmed %u",
                 sixScan.scans,sixScan.menu.channel,rc,sixScan.menu.grant,sixScan.menu.token,
                 scanHomeLeaseEpoch,joinRocTok,returned,returned && joinParkGrant.active(ioNowMs(),joinRocTok,tgtCh,tgtBssid));
        setProperty("MtkSixMenuScan",report);
        completeSupplementalScan(returned);
    }
    if (sixScanRetainedHome.grant) {
        auto &owner = sixScanRetainedHome;
        owner.scanResult = rc;
        if (owner.released && retainedFiveScanCurrent(ioNowMs())) {
            auto &g = joinParkGrant;
            const uint64_t expected = g.epoch + 1;
            owner.returnResult = roc(true, true, true);
            if (g.epoch == expected && sameRetainedFiveLink() &&
                g.sameTarget(joinRocTok, tgtCh, tgtBssid) && (g.pending || g.granted)) {
                rocHeld = true;
                owner.returnGrant = expected;
                owner.returnToken = joinRocTok;
                owner.returnUntil = ioNowMs() + 1500;
                return;
            }
            scanBusy = false;
        }
        completeRetainedFiveScan(!owner.released && retainedFiveScanCurrent(ioNowMs()));
    }
    if (twoHome) {
        char detail[208];
        snprintf(detail, sizeof(detail),
                 "scan %u rc %d coverage %u/%u peers %u target %u survey %llx sameHome %u",
                 sixScan.scans, rc, sixScan.visited, sixScan.count, sixScan.peerCount,
                 sixScan.freshestHint(sixDiscoveryMask(), ioNowMs()),
                 (unsigned long long)twoHomeOwner.survey, unsigned(twoHomeCurrent));
        setProperty("MtkSixHomeSurvey", detail);
        if (MtkSixScan::completedTwoHome(twoHomeCurrent, rc, sixScan.count, sixScan.visited))
            sixScan.nativePsc = twoHomeOwner.nextPsc;
        sixScan.twoHome.active = false;
        completeSupplementalScan(twoHomeCurrent);
    }
}

// The passive transaction owns its firmware sequence. The ordinary Native scan
// still owns its completion, coverage, cache bookkeeping and retry counts.
bool MtkWlan::serviceSixScan() {
    if (!sixScan.active && (scanCache.partial.returnAt || scanCache.partial.returnGrantUntil)) return false;
    if (serviceRetainedFiveReturn()) return true;
    if (!sixScan.pending && !sixScan.active) return false;
    programRxFilters(false);
    const uint64_t now=ioNowMs();
    const bool nativeFirst = sixScan.nativeFirst;
    const bool menu = sixScan.menu.replies != 0;
    const bool retained = sixScanRetainedHome.grant != 0;
    const bool twoHome = sixScan.twoHome.active;
    const bool retainedCurrent = !retained || retainedFiveScanCurrent(now);
    if (sixScan.active) {
        auto &cancelAt = retained ? sixScanRetainedHome.cancelAt : sixScan.menu.cancelAt;
        const bool cancelMenuOrRetained = (menu || retained) && !sixScan.done && cancelAt &&
            (now >= cancelAt || !currentSixRequest() || !retainedCurrent ||
             (menu && (!sameSixScanHome() || disconnectPending || switchPending || deauthPending)));
        const bool cancel = !sixScan.done && (twoHome
            ? sixScan.twoHome.takeCancel(cancelMenuOrRetained || !sameTwoHomeSurvey() ||
                                        scanCache.hot(now) || !currentSixRequest())
            : cancelMenuOrRetained);
        if (cancel) {
            // mt7925_mcu_cancel_hw_scan uses the low seven-bit sequence and UNI_SCAN_CANCEL tag 2.
            // After a failed/missing RESULT retain the scan until its own completion or baseline watchdog.
            if (cancelMenuOrRetained) cancelAt = 0;
            if (!cancelFirmwareScan(sixScan.seq) && !sixScan.done) {
                finishSixScan(-12); return true;
            }
        }
        if (!sixScan.done && now < sixScan.deadline) return true;
        int status = sixScan.done ? 0 : -12;
        if (sixScan.done && sixScan.visited != sixScan.count) status = -18;
        if (!currentSixRequest()) status = -16;
        finishSixScan(status);
        return !nativeFirst; // let the pending ordinary Native scan run this tick
    }
    // A supplementary scan must never borrow a connected link's grant, wait
    // behind another radio owner, or steal a subsequent scan's completion.
    if (nativeFirst && (scanRunning || joinState || linkUp || rocHeld || awdlRocHeld || awdlPmAsleep ||
                        ticks < awdlRadioUntil || disconnectPending || switchPending || deauthPending ||
                        cmdTrace.active || dispatchTrace.depth || !workLoop || !workLoop->inGate())) {
        finishSixScan(-16); return false;
    }
    if (menu && (!sameSixScanHome() || !menuScanCurrent() || !beaconPmReady())) {
        finishSixScan(-16); return true;
    }
    if (twoHome && (!sameTwoHomeSurvey() || scanCache.hot(now))) {
        finishSixScan(-16); return true;
    }
    if (retained && (!retainedCurrent || scanCache.hot(now) || sixScan.domain != sixDiscoveryMask())) {
        finishSixScan(-16); return true;
    }
    if (now >= sixScan.deadline || !currentSixRequest()) { finishSixScan(-16); return false; }
    if (scanRunning || (joinState && (joinState!=5 || !portOpen || !linkUp)) ||
        awdlRocHeld || awdlPmAsleep || ticks < awdlRadioUntil || disconnectPending || switchPending ||
        deauthPending || cmdTrace.active || dispatchTrace.depth || !workLoop || !workLoop->inGate()) return false;
    if (retained && !sixScanRetainedHome.released) {
        const int rc = releaseFiveScanGrant(500);
        if (rc) { finishSixScan(rc); return true; }
        sixScanRetainedHome.released = true;
        if (!retainedFiveScanCurrent(ioNowMs()) || !currentSixRequest()) {
            finishSixScan(-16); return true;
        }
    }
    if (rocHeld && !retained && !twoHome) {
        // Only borrow the confirmed post-DHCP 5 GHz working grant. The original
        // JOIN, six GHz security and AWDL owners keep their existing waits.
        const auto &g = joinParkGrant;
        if (tgtRfBand != MTK_RF_5G || !ipHomeEpoch || g.epoch <= ipHomeEpoch ||
            !ipHomeDone || !ipHomeWide || scanHomeLeaseEpoch != g.epoch || joinRocPending ||
            !g.active(now,joinRocTok,tgtCh,tgtBssid) || !beaconPmReady()) return false;
        sixScanHomeEpoch=g.epoch; sixScanHomeToken=joinRocTok;
        sixScanHomeScope=scanScope(); sixScanHomeFw=att.epoch(); sixScanHomeAttempt=att.attemptsStarted();
        const int rc=yieldHomeForScan();
        if (rc || !sameSixScanHome() || !beaconPmReady()) {
            finishSixScan(rc ? rc : -16); return true;
        }
    }
    const uint64_t mask=sixDiscoveryMask();
    sixScan.plan(mask,sixScan.requestedChannel,now,
                 retained ? sixScanRetainedHome.survey : twoHome ? sixScan.twoHome.survey : 0);
    sixScan.visited=0; sixScan.hits=0; sixScan.peerCount=0; ++sixScan.scans;
    if (!sixScan.count) { finishSixScan(-16); return !nativeFirst; }
    if (sixScan.domain!=mask) {
        const int rc=writeDomain(mask,true);
        setNum("MtkSixDomainRc",(uint32_t)rc);
        if (rc || !currentSixRequest() || deauthPending || disconnectPending || switchPending ||
            (sixScanHomeEpoch && (!sameSixScanHome() || !beaconPmReady()))) {
            finishSixScan(rc ? rc : -16); return !nativeFirst;
        }
        sixScan.domain=mask;
    }
    if (!currentSixRequest() || (menu && (!sameSixScanHome() || !menuScanCurrent() || !beaconPmReady()))) {
        finishSixScan(-16); return !nativeFirst;
    }
    scanSeq=uint8_t((scanSeq%0x7f)+1); sixScan.seq=scanSeq;
    scanCache.homeReceiptOpen = false;
    sixScan.active=scanRunning=true; sixScan.pending=sixScan.done=false;
    scanCache.earlyHome = {};
    sixScan.deadline=ioNowMs()+20000;
    // One 120-ms dwell plus firmware scheduling and response time.
    if (menu) sixScan.menu.cancelAt=ioNowMs()+1000;
    if (retained) sixScanRetainedHome.cancelAt=ioNowMs()+1000+160*(sixScan.count-1);
    uint8_t wire[MtkSixScan::WIRE];
    sixScan.request(wire);
    setProperty("MtkSixScan","passive-running");
    const int rc=uniCmd(UNI_SCAN_REQ,wire,sizeof(wire),false,nullptr,0,nullptr,500,true);
    setNum("MtkSixScanSubmitRc",(uint32_t)rc);
    // A timed-out submit can already be running in firmware; retain ownership
    // until its own completion or the normal scan timeout, including queued native work.
    if (rc && rc != -12) { finishSixScan(rc); return !nativeFirst; }
    return true;
}

// The hardware request is a wildcard over the current regulatory domain.
void MtkWlan::publishScanReceipt() {
    const unsigned serial = ++physicalReceipt;
    scanCache.homeReceiptOpen = scanCache.lastVerified && tgtRfBand == MTK_RF_2G;
    char key[40], value[320];
    snprintf(key, sizeof(key), "MtkScanReceipt%u", serial % 8);
    snprintf(value, sizeof(value),
             "serial %u seq %u start %llu done %llu publish %llu coverage %u/%u verified %u link %llu domain %u band %u home %u dbdc %u",
             serial, scanCache.seq, scanPhysicalStartMs, scanDoneAt ? scanCache.physicalDoneMs : 0,
             ioNowMs(), scanCache.lastVisited, scanCache.lastChannels, unsigned(scanCache.lastVerified),
             scanCache.complete.link, scanCache.complete.domain, scanCache.complete.band,
             scanCache.complete.channel, unsigned(scanCache.complete.dbdc));
    setProperty(key, value);
    const auto &early=scanCache.earlyHome;
    if (scanCache.homeReceiptOpen && scanCache.activeForce && !scanCache.partial.active && scanDoneAt &&
        linkUp && portOpen && ptkInstalled && joinState==5 && !disconnectPending && !deauthPending &&
        !switchPending && !countryPending && !reloadInProgress && !fwDead &&
        scanCache.physicalDoneMs && early.rx && early.rx>=scanCache.physicalDoneMs &&
        early.channel==scanCache.complete.channel && scanScope()==scanCache.complete &&
        !memcmp(early.peer,tgtBssid,6)) {
        snprintf(key,sizeof(key),"MtkScanEarlyRx%u",serial % 8);
        snprintf(value,sizeof(value),
                 "serial %u seq %u id %u start %llu done %llu rx %llu link %llu domain %u band %u home %u rxChannel %u "
                 "bssid %02x%02x%02x%02x%02x%02x protocol %x source raw-ccmp-ip",
                 serial,scanCache.seq,scanCache.activeForce,scanPhysicalStartMs,scanCache.physicalDoneMs,early.rx,
                 scanCache.complete.link,scanCache.complete.domain,scanCache.complete.band,scanCache.complete.channel,
                 early.channel,early.peer[0],early.peer[1],early.peer[2],early.peer[3],early.peer[4],early.peer[5],early.protocol);
        setProperty(key,value);
    }
}

void MtkWlan::publishFirstHomeRx(uint8_t rxChannel, uint16_t etherType) {
    if (scanCache.awaitingEarlyHome() && scanRunning) {
        if (linkUp && joinState==5 && !disconnectPending && !deauthPending && !switchPending &&
            !countryPending && !reloadInProgress && !fwDead &&
            scanScope()==scanCache.running && !memcmp(scanCache.earlyHome.peer,tgtBssid,6)) {
            scanCache.earlyHome.rx=ioNowMs();
            scanCache.earlyHome.protocol=etherType;
            scanCache.earlyHome.channel=rxChannel;
        }
        return;
    }
    if (!scanCache.homeReceiptOpen || scanRunning || !(scanScope() == scanCache.complete)) return;
    scanCache.homeReceiptOpen = false;
    char key[40], value[272];
    const unsigned serial = physicalReceipt;
    snprintf(key, sizeof(key), "MtkScanHomeRx%u", serial % 8);
    snprintf(value, sizeof(value),
             "serial %u seq %u start %llu done %llu rx %llu link %llu domain %u band %u home %u rxChannel %u "
             "bssid %02x%02x%02x%02x%02x%02x protocol %x source raw-ccmp-ip",
             serial, scanCache.seq, scanPhysicalStartMs, scanCache.physicalDoneMs, scanCache.twoHomeAt,
             scanCache.complete.link, scanCache.complete.domain, scanCache.complete.band,
             scanCache.complete.channel, rxChannel, tgtBssid[0], tgtBssid[1], tgtBssid[2],
             tgtBssid[3], tgtBssid[4], tgtBssid[5], etherType);
    setProperty(key, value);
}

MtkScanScope MtkWlan::scanScope() const {
    return {rxAmsduGeneration, scanCache.domain, tgtCh, devBand, dbdcOn};
}

bool MtkWlan::canReuseScan(uint64_t now, bool repeatedWildcard) const {
    // A repeated Native request immediately after a full sweep can take the
    // channel away again before the first payload. Give a returning 5 GHz
    // HE80 association four seconds at home; a cache hit never extends this.
    const bool justReturned = tgtRfBand == MTK_RF_5G && ipHomeDone && ipHomeWide && ipHomeEpoch &&
                              scanHomeLeaseEpoch > ipHomeEpoch && scanHomeLeaseEpoch == joinParkGrant.epoch &&
                              now - scanCache.completeAt < 4000;
    const bool two = repeatedWildcard && tgtRfBand == MTK_RF_2G && tgtCh >= 1 && tgtCh <= 14 &&
                     scanCache.twoHomeAt >= scanCache.completeAt && scanCache.twoHomeAt &&
                     now - scanCache.twoHomeAt < MtkScanCache::busyMs;
    return isMt7927 && joinState == 5 && tgtRsn && ptkInstalled && portOpen && linkUp && ifEnabled &&
           (tgtCh > 14 || two) && tgtRssi >= -67 && !onFallback && !disconnectPending && !switchPending && !deauthPending &&
           !countryPending && !fwDead && !reloadInProgress && nBss && (justReturned || scanCache.hot(now)) && scanCache.fresh(now, scanScope());
}

void MtkWlan::scanNotify(unsigned count, int status, uint32_t bssCount) {
    auto callback = feScanDone;
    void *context = fe.ctx;
    for (unsigned i = 0; i < count && callback && callback == feScanDone && context && context == fe.ctx; ++i) {
        ++scanCache.completions;
        callback(context, status, bssCount);
    }
}

void MtkWlan::sampleScanBusy(uint64_t now) {
    // Only an already-associated 6G EHT160 2SS link gets the 32-tick
    // short-window busy sample. 2.4/5 GHz and every other mode keep the original
    // 1 s sample(); the owner key invalidates the short baseline on association,
    // band/channel/grant/scope/join-state changes.
    const bool active = isMt7927 && tgtRfBand == MTK_RF_6G && joinState == 5 && linkUp && portOpen &&
                        ifEnabled && ehtActive && he160Active && chBw == 3 && apNss == 2;
    if (!active) { scanCache.resetFastSample(); return; }
    uint64_t owner = 1469598103934665603ull;
    auto mix = [&owner](uint64_t v) { owner ^= v; owner *= 1099511628211ull; };
    const MtkScanScope sc = scanScope();
    mix(att.epoch()); mix(att.attemptsStarted()); mix(tgtRfBand); mix(tgtCh);
    mix(joinParkGrant.epoch); mix(unsigned(joinState));
    mix(sc.link); mix(sc.domain); mix(sc.channel); mix(sc.band); mix(sc.dbdc);
    scanCache.sampleFast(now, rxPackets + txPackets, owner, true);
}

void MtkWlan::scanCacheService() {
    // Real packet delivery/submission over wall time excludes beacons, keepalives and timer drift.
    if ((ticks & 31u) == 0) {
        const uint64_t at = ioNowMs();
        scanCache.sample(at, rxPackets + txPackets);
        sampleScanBusy(at);
    }
    if (!scanCache.cached) return;
    const uint64_t now = ioNowMs();
    if (now < scanCache.cacheDue) return;
    const unsigned replies = scanCache.cached;
    scanCache.cached = 0;
    // A not-yet-started 2.4 GHz subset is the only owner of scanWanted while
    // it waits for its quiet window. It is not an ordinary physical scan, so a
    // pending cache-hit reply must still be delivered from the cache instead
    // of being requeued behind the subset (which can push that request to the
    // Native 25 s timeout and expose a cached-BSS "success"). Keep the
    // subset's scanWanted; only the other owners requeue.
    const bool subsetOnly = scanCache.subsetQueueHoldsWanted() && !scanRunning &&
                            !scanCache.waiting && !scanCache.attached &&
                            scanCache.forced == scanCache.forceAssigned;
    if (scanRunning || (scanWanted && !subsetOnly) || !canReuseScan(now, true)) {
        if (scanRunning && !scanCache.partial.active && !(scanCache.rxRecovery && rxRescan.homeOnly) &&
            scanCache.looking && scanCache.running == scanScope() && !countryPending)
            scanCache.attached += replies;
        else { scanCache.waiting += replies; scanWanted = true; }
        return;
    }
    scanCache.reused += replies;
    userScanPending = false;
    userScanDoneAt = ticks;
    scanNotify(replies, 0, (uint32_t)nBss);
}

bool MtkWlan::connectedSixScan() const {
    return isMt7927 && tgtRfBand == MTK_RF_6G && ifEnabled && joinState == 5 && linkUp && portOpen &&
           ptkInstalled && !deauthPending && !disconnectPending && !switchPending && !countryPending;
}

int MtkWlan::cancelFirmwareScan(uint8_t seq) {
    uint8_t cancel[12] = {seq, 0, 0, 0, 2, 0, 8, 0}, reply[52] = {};
    uint32_t size = 0;
    const int rc = uniCmd(UNI_SCAN_REQ, cancel, sizeof(cancel), false, reply, sizeof(reply), &size, 500, true);
    if (rc) return rc;
    return size == sizeof(reply) && reply[36] == 1 && le16(reply + 44) == UNI_SCAN_REQ &&
           !le16(reply + 48) && !le16(reply + 50) ? 0 : -17;
}

int MtkWlan::yieldHomeForPartialScan() {
    auto &partial = scanCache.partial;
    auto &grant = joinParkGrant;
    const uint64_t now = ioNowMs();
    if (!(partial.scope == scanScope()) || partial.retainedGrant != grant.epoch ||
        now < grant.tokenDeadline[uint8_t(rocTok + 1)]) return -16;
    if (tgtRfBand == MTK_RF_5G) {
        if (!retainFiveForPartialScan(now)) return -16;
        const int rc = releaseFiveScanGrant(500);
        if (!rc) {
            scanBusy = true;
            partial.yieldedHome = true;
        }
        return rc;
    }
    if (partial.recoveryProbe) {
        if (!rxRescan.deferred || !(rxRescan.owner == rxRescanOwner()) ||
            rxRescanOwnerBlock(now) || !sixRadioReady() || homeRenew.waiting()) return -16;
    } else if (!smallScanOnSix(now)) return -16;
    const auto owner = rxRescanOwner();
    const int rc = abortJoinGrant(owner.token, 500);
    if (rc) return rc;
    if (!(partial.scope == scanScope()) || !(owner == rxRescanOwner()) ||
        !grant.sameTarget(owner.token, tgtCh, tgtBssid)) return -17;
    grant.clear();
    joinRocPending = rocGrant = rocHeld = false;
    scanBusy = true;
    rocStatus = 0xff;
    partial.yieldedHome = true;
    return 0;
}

void MtkWlan::returnHomeAfterPartialScan(bool covered) {
    auto &partial = scanCache.partial;
    auto &grant = joinParkGrant;
    partial.scanCovered = covered;
    const bool five = tgtRfBand == MTK_RF_5G;
    const bool eligible = five ? fiveHomeForPartialScan() : connectedSixScan() && sixRadioReady();
    const bool same = partial.scope == scanScope() && partial.retainedGrant == grant.epoch &&
                      grant.sameTarget(joinRocTok, tgtCh, tgtBssid);
    const bool owned = !partial.recoveryProbe || (rxRescan.owner == rxRescanOwner() && !rxRescanLinkBlock());
    if (same && eligible && owned &&
        !rocHeld && !awdlRocHeld && !awdlRocGranted && !awdlPmAsleep && ticks >= awdlRadioUntil &&
        !joinRocPending) {
        const uint64_t next = grant.epoch + 1;
        const int rc = roc(true, true, true);
        if (partial.scope == scanScope() && grant.epoch == next && grant.rfBand == tgtRfBand &&
            grant.sameTarget(joinRocTok, tgtCh, tgtBssid) && (grant.pending || grant.granted)) {
            partial.retainedGrant = next;
            partial.returnGrantUntil = ioNowMs() + 1500;
            rocHeld = true;
            char detail[144];
            if (partial.recoveryProbe) {
                snprintf(detail, sizeof(detail), "seq %u returnGrant %llu token %u coverage %u rc %d",
                         scanCache.seq, next, unsigned(joinRocTok), unsigned(covered), rc);
                setProperty("MtkRxRescanHomeReturn", detail);
            } else {
                snprintf(detail, sizeof(detail), "ticket %llu returnGrant %llu token %u coverage %u rc %d",
                         partial.ticket, next, unsigned(joinRocTok), unsigned(covered), rc);
                setProperty(five ? "MtkPartialScanFiveReturn" : "MtkPartialScanSixReturn", detail);
            }
            return;
        }
        if (five && partial.scope == scanScope() && grant.epoch == next &&
            grant.sameTarget(joinRocTok, tgtCh, tgtBssid) && fiveHomeForPartialScan()) {
            deauthPendingReason = 0;
            deauthPendingObserved = false;
            deauthPending = true;
        }
    }
    if (!rocHeld && !joinRocPending) scanBusy = false;
    if (partial.recoveryProbe) failRecoveryScanReturn();
    partial.result = -1;
    partial.active = false;
}

void MtkWlan::failRecoveryScanReturn() {
    scanCache.partial.recoveryProbe = false;
    const bool same = rxRescan.owner.sameAssociation(rxRescanOwner()) && !rxRescanLinkBlock();
    rxRescan.phase = same ? MtkRxRescan::Rejected : MtkRxRescan::OwnerChanged;
    if (same && !joinParkGrant.active(ioNowMs(), joinRocTok, tgtCh, tgtBssid)) {
        // Firmware retired the old grant. A failed return owes the station
        // ordinary link recovery on the saved network.
        deauthPendingReason = 0;
        deauthPendingObserved = false;
        deauthPending = true;
    }
}

// One firmware scan of every channel in the domain (mt7925_mcu_hw_scan): wildcard SSID, active where allowed.
// Results arrive as beacons / probe responses on the data ring (bssNote), the end as event SCAN_DONE.
int MtkWlan::scanStart(bool recovery) {
    uint8_t ch[48];
    uint32_t flags[48], n2, n = domainChannels(ch, flags, &n2);
    const bool homeRecovery = recovery && rxRescan.homeOnly;
    auto &partial = scanCache.partial;
    if (homeRecovery) {
        const uint64_t ticket = partial.ticket;
        partial = {};
        partial.ticket = ticket;
        partial.scope = rxRescan.owner.scope;
        partial.retainedGrant = rxRescan.owner.grant;
        partial.sixGroup = uint64_t(1) << (tgtCh / 4);
        partial.mode = MtkLegacyScanMode::Passive;
        partial.active = partial.recoveryProbe = true;
        ch[0] = tgtCh;
        n = 1;
        n2 = 0;
    } else if (recovery && !n) return -16;
    const bool revisiting = !recovery && partial.queued && rnrRevisit.owns(partial);
    if (partial.queued) {
        partial.queued = false;
        bool coveredFromCache = false;
        const uint64_t now = ioNowMs();
        const bool sameGrant = partial.retainedGrant && partial.retainedGrant == joinParkGrant.epoch;
        const bool retained = sameGrant && smallScanOnSix(now);
        const bool retainedFive = sameGrant && retainFiveForPartialScan(now);
        const bool ownRf2 = !partial.retainedGrant && !rocHeld && tgtRfBand == MTK_RF_2G;
        const bool idle = partial.idlePassive && idleForPassiveScan();
        const bool linked = !partial.idlePassive && (ownRf2 || retained || retainedFive) && linkUp && portOpen;
        if (partial.scope == scanScope() && !countryPending && ifEnabled &&
            !deauthPending && !disconnectPending && !switchPending && (linked || idle)) {
            if (partial.named.count) {
                // A country update also changes the scan scope. The 6 GHz
                // command additionally requires the firmware's applied domain.
                const uint64_t allowed = partial.sixGroup ? sixDiscoveryMask() : 0;
                const bool validSix = !partial.sixGroup || (sixScan.domain == allowed && !(partial.sixGroup & ~allowed));
                if (now < partial.namedUntil && validSix && (!ownRf2 || twoHomeForSixGroup())) {
                    unsigned next;
                    if (partial.sixGroup) {
                        // Plan only the primaries that still lack an actual visit.
                        // Recheck freshness after each return home, since scanning
                        // the missing channels can take several seconds.
                        const uint64_t missing = scanCache.missingNamedSixChannels(now, nBss < MTK_BSS_CACHE);
                        coveredFromCache = !missing;
                        partial.sixSegment = MtkSixScan::firstGroup(missing);
                        next = MtkSixScan::groupChannels(partial.sixSegment, allowed, ch);
                    } else {
                        next = partial.named.next(ch);
                    }
                    if (next) {
                        n = next;
                        n2 = partial.named.band == MTK_RF_2G ? next : 0;
                        partial.mode = partial.named.passive() ? MtkLegacyScanMode::Passive : MtkLegacyScanMode::Active;
                        partial.yieldedHome = partial.scanCovered = partial.cancelTried = false;
                        partial.active = true;
                    }
                }
            } else if (partial.sixGroup) {
                const uint64_t allowed = sixDiscoveryMask();
                const bool sameHome = retained || retainedFive || (ownRf2 && twoHomeForSixGroup() && !scanCache.hot(now));
                const unsigned planned = (sameHome || idle) && sixScan.domain == allowed
                    ? MtkSixScan::groupChannels(partial.sixGroup, allowed, ch) : 0;
                if (planned) {
                    n = planned;
                    n2 = 0;
                    partial.active = true;
                }
            } else {
                MtkLegacyScanPlan plan;
                const bool heldWideRadio = retained || retainedFive;
                const auto &wanted = revisiting ? rnrRevisit.missing : partial.set;
                if ((!revisiting || (retainedFive && wantSae && !wantOwe && !userScanPending &&
                     !rxRescan.deferred && !homeRenew.waiting() && !saeQuery.running && !saeQuery.respond &&
                     !sixScan.active && !sixScan.pending && !sixScan.menu.grant &&
                     joinParkGrant.deadline > now + 25000 && rnrRevisit.ready(scanCache,bssGen,now))) &&
                    plan.select(wanted, ch, flags, n, n2, dbdcOn, partial.mode, heldWideRadio) &&
                    (!revisiting || (plan.onlyTwo() && plan.count == rnrRevisit.channels)) &&
                    (!heldWideRadio || plan.onlyTwo() || plan.atMostThreeChannels())) {
                    memcpy(ch, plan.primary, plan.count);
                    n = plan.count;
                    n2 = plan.two;
                    partial.active = true;
                }
            }
        }
        if (partial.active && partial.queuedSubset) partial.queuedBehindScanAt = 0;
        if (!partial.active) {
            partial.result = coveredFromCache ? 1 : -1;
            if (partial.queuedSubset) {
                // The safe window or its ownership changed between the queue
                // decision and this start: answer the original request with
                // the normal failure terminal, never with a full sweep.
                const char *why = coveredFromCache ? "none" : subsetWaitReason(now);
                if (!coveredFromCache && !strcmp(why, "none")) why = "gen";
                publishPartialSubset(coveredFromCache ? "success" : "cancelled", why);
                partial.queuedSubset = false;
            }
            if (!scanCache.waiting && scanCache.forceAssigned == scanCache.forced) return 0;
        }
    }
    scanCache.activeForce=0;
    if (!partial.active && scanCache.forceAssigned != scanCache.forced)
        scanCache.activeForce = scanCache.forceAssigned + 1;
    programRxFilters(false);
    const uint64_t previousLease = scanHomeLeaseEpoch;
    if (sixScan.menu.grant && (!scanCache.waiting || !menuScanCurrent() || !beaconPmReady() ||
        !rocHeld || previousLease != sixScan.menu.grant || parkAwaitRx || parkRelAtMs ||
        joinRocPending || rocParkWide || !joinParkGrant.active(ioNowMs(),joinRocTok,tgtCh,tgtBssid)))
        sixScan.menu={};
    // The RF2-only request leaves the confirmed RF5 grant on the other radio.
    const bool scopedSix = homeRecovery || (partial.active && partial.sixGroup);
    const bool fivePartial = partial.active && partial.retainedGrant && tgtRfBand == MTK_RF_5G;
    const bool offHome = partial.active && partial.retainedGrant &&
        (tgtRfBand == MTK_RF_5G || tgtRfBand == MTK_RF_6G) && n2 < n;
    const int releaseRc = offHome ? yieldHomeForPartialScan() : fivePartial ? 0 : yieldHomeForScan();
    leaseRefresh.ordinaryReturned = 0;
    leaseRefresh.ordinaryYielded = !releaseRc && !rocHeld && !scanHomeLeaseEpoch ? previousLease : 0;
    static uint8_t sc[4 + 20 + 368 + 16 + 136 + 12];
    bzero(sc, sizeof(sc));
    uint8_t *w = sc;
    scanSeq = (uint8_t)((scanSeq % 0x7f) + 1);
    // Keep received BSSes from all segments in one ticket's generation.
    if (!partial.active || (!revisiting && (!partial.named.count || !partial.named.offset))) bssGen++;
    w[0] = (uint8_t)(0x80 | scanSeq);             // seq_num | band_idx << 7 (0xff truncates to 1)
    w += 4;
    put16(w, 1); put16(w + 2, 20);                // UNI_SCAN_REQ
    const bool passive = homeRecovery || (partial.active && partial.passive());
    w[4] = passive ? 0 : 1;
    w[5] = passive ? 0 : 2;                       // Linux mt7925_mcu_hw_scan uses zero probes for passive scans
    w[6] = 1u << 5;                               // SCAN_FUNC_SPLIT_SCAN
    // mt7925_mcu_hw_scan leaves both dwell times at zero for firmware selection.
    const bool offchannel = partial.active && partial.yieldedHome;
    const bool idlePassive = partial.active && partial.idlePassive;
    const bool bounded = offchannel || scopedSix || idlePassive || (fivePartial && n <= 3);
    // A verified channel visit on the concurrent RF2 radio can still
    // miss a 100 TU beacon with the firmware's default short dwell.
    const bool rf2BeaconDwell = partial.active && n2 == n &&
        (passive || (connectedSixScan() && partial.named.length));
    const bool firmwareDwell = connectedSixScan() && !offchannel && !homeRecovery && !rf2BeaconDwell;
    const uint16_t minimumDwell = (scopedSix || idlePassive || rf2BeaconDwell) ? 120 : 60;
    put16(w + 8, firmwareDwell ? 0 : minimumDwell);
    put16(w + 10, firmwareDwell ? 0 : 120);
    setNum("MtkSixLegacyFwDwell", firmwareDwell);
    w += 20;
    put16(w, 10); put16(w + 2, 368);              // UNI_SCAN_SSID
    mtkSetScanSsid(w, partial.named, partial.active && partial.named.length && !passive);
    w += 368;
    put16(w, 11); put16(w + 2, 16);               // UNI_SCAN_BSSID
    memset(w + 4, 0xff, 6);
    w += 16;
    put16(w, 12); put16(w + 2, 136);              // UNI_SCAN_CHANNEL
    w[4] = 4;                                     // specified channels
    w[5] = (uint8_t)n;
    for (uint32_t k = 0; k < n; k++) {
        w[8 + 2 * k] = scopedSix ? MTK_RF_6G : k < n2 ? MTK_RF_2G : MTK_RF_5G;
        w[9 + 2 * k] = ch[k];
    }
    const uint8_t *submittedList = w + 8;
    w += 136;
    put16(w, 14); put16(w + 2, 12);               // UNI_SCAN_MISC
    scanDone = false;
    scanDoneAt = 0;
    scanStartedAt = ticks;
    cmLastScanAt = ticks;
    const bool privateScan = partial.active || homeRecovery;
    const unsigned waitForFull = privateScan ? scanCache.waiting : 0;
    if (privateScan) scanCache.waiting = 0;
    scanCache.start(scanScope(), scanSeq, (uint8_t)n);
    scanCache.rxRecovery = recovery;
    if (recovery) rxRescan.seq = scanSeq;
    if (scanCache.activeForce) memcpy(scanCache.earlyHome.peer,tgtBssid,6);
    scanCache.waiting += waitForFull;
    scanCache.physicalDoneMs=0;
    if (partial.active) partial.generation=bssGen;
    if (!privateScan) {
        for (unsigned i = 0; i < n; ++i)
            mtk_scan_add(&scanCache.submitted, submittedList[2 * i], submittedList[2 * i + 1]);
    }
    scanPhysicalStartMs = ioNowMs();
    setNum("MtkPhysicalScanStartMs", scanPhysicalStartMs, 64);
    int rc = releaseRc ? releaseRc : uniCmd(UNI_SCAN_REQ, sc, sizeof(sc), false, nullptr, 0, nullptr,
                                           recovery || bounded ? 250 : 3000, recovery || bounded, recovery);
    // A failed fetch or missed ACK may already have started this scan. Keep
    // this sequence in flight, without handing it to the ordinary retry path.
    if (recovery) {
        rxRescan.command = rc;
        if (rc == -11 || rc == -12) rc = 0;
        if (rc) scanCache.rxRecovery = false;
    }
    if (bounded && (rc == -11 || rc == -12)) rc = 0;
    const bool partialFailed = rc && partial.active;
    if (rc) {
        scanCache.failedStart();
        if (partialFailed) {
            if (offchannel) returnHomeAfterPartialScan(false);
            else {
                partial.result = -1;
                partial.active = partial.recoveryProbe = false;
                if (partial.queuedSubset) {
                    publishPartialSubset("failed", "start");
                    partial.queuedSubset = false;
                }
            }
        }
    } else if (scanCache.activeForce) scanCache.forceAssigned=scanCache.activeForce;
    setNum("MtkW4ScanReq", (uint32_t)rc);
    // what the request asked for: the firmware only scans 5 GHz when DBDC let it keep that band (MtkW4Dbdc == 0)
    scanCh24 = n2;
    scanCh5 = scopedSix ? 0 : n - n2;
    setNum("MtkW4ScanCh24", scanCh24);
    setNum("MtkW4ScanCh5", scanCh5);
    if (rc) {
        scanFails++;
        if (userScanPending) { userScanPending = false; userScanDoneAt = ticks; }   // the fallback must not wait forever
        if (partialFailed) {
            scanWanted = scanCache.waiting || scanCache.forced != scanCache.forceAssigned;
            if (homeRecovery && !offchannel) return rc;
            return 0; // The operation has an independent return/result path.
        }
        if (!scanRetryOn && scanCache.activeForce) {
            scanCache.forceAssigned=scanCache.activeForce;
            scanCache.lastVerified=false;
            scanCache.lastVisited=0;
            scanCache.lastChannels=(uint8_t)n;
            publishPhysicalReceipt();
            scanWanted=scanCache.forced != scanCache.forceAssigned;
        }
        return rc;
    }
    scanRunning = true;
    scans++;
    if (partial.active && partial.queuedSubset) publishPartialSubset("running", "none");
    return 0;
}

// Restore the already-negotiated HE80 operating context after a full off-channel sweep.
void MtkWlan::restoreScanHome() {
    if (!scanCache.lastVerified || !scanPhysicalStartMs || !beaconPmReady() ||
        !ipHomeDone || !ipHomeWide || !heActive || chBw != 2 ||
        !ipHomeEpoch || joinParkGrant.epoch != ipHomeEpoch || !joinParkGrant.sameTarget(joinRocTok, tgtCh, tgtBssid) ||
        rocHeld || parkAwaitRx || joinRocPending || parkRelAtMs || countryPending) return;

    MtkBssAbsence::Sample notice;
    if (!bssAbsence.snapshot(notice) || notice.epoch != att.epoch() || notice.attempt != att.attemptsStarted() ||
        notice.join != 5 || notice.state != 0 || !notice.absent || notice.absentMs < scanPhysicalStartMs ||
        notice.presentMs < notice.absentMs) return;

    const uint64_t owner = ipHomeEpoch;
    const uint8_t completed = scanSeq;
    const uint64_t key = rxAmsduGeneration;
    const uint32_t fw = att.epoch(), attempt = att.attemptsStarted();
    const int rc = setChannelContext();
    char detail[128];
    snprintf(detail, sizeof(detail), "epoch %llu seq %u returned %llu command %llu rc %d",
             owner, completed, notice.presentMs, ioNowMs(), rc);
    setProperty("MtkScanHomeRlm", detail);
    // The command waits and may drain fresh RX events. Recheck ownership and the latest present.
    if (rc || owner != ipHomeEpoch || joinParkGrant.epoch != owner || scanSeq != completed ||
        rxAmsduGeneration != key || att.epoch() != fw || att.attemptsStarted() != attempt ||
        !beaconPmReady() || !joinParkGrant.sameTarget(joinRocTok, tgtCh, tgtBssid) ||
        !bssAbsence.snapshot(notice) || notice.epoch != fw || notice.attempt != attempt ||
        notice.join != 5 || notice.state || notice.presentMs < notice.absentMs ||
        notice.absentMs < scanPhysicalStartMs || !scanWake.begin(completed, fw, attempt, ioNowMs())) return;
    scanWake.sent = txNullData(false, MtkScanWake::frameClass);
    if (scanWake.sent) scanWake.pending = false;
    publishScanWake();
}

void MtkWlan::publishScanWake() {
    char detail[192];
    snprintf(detail, sizeof(detail), "epoch %u attempt %u scan %u pid %u time %llu queueRc %d rawReports %u w0 %08x w1 %08x w4 %08x w5 %08x",
             scanWake.epoch, scanWake.attempt, scanWake.scan, scanWake.pid, scanWake.queuedMs, scanWake.sent,
             scanWake.reports, scanWake.first, scanWake.word1, scanWake.word4, scanWake.word5);
    setProperty("MtkScanWakeNull", detail);
}

// Tick: finish a running scan half a second after SCAN_DONE (or at the 20 s limit), start a wanted one when
// the radio is free (idle, or associated: the firmware scans around the association)
void MtkWlan::scanService() {
    if (scanWake.reports && scanWakePublished != scanWake.pid) {
        scanWakePublished = scanWake.pid;
        publishScanWake();
    }
    auto &partial = scanCache.partial;
    if (partial.returnGrantUntil) {
        const uint64_t now = ioNowMs();
        const auto &grant = joinParkGrant;
        const bool five = tgtRfBand == MTK_RF_5G;
        const bool stableLink = five ? fiveHomeForPartialScan() : !rxRescanLinkBlock();
        const bool current = partial.scope == scanScope() && stableLink &&
                             !countryPending && partial.retainedGrant == grant.epoch &&
                             grant.sameTarget(joinRocTok, tgtCh, tgtBssid);
        if (current && grant.pending && now < partial.returnGrantUntil) return;
        const bool confirmed = current && (five ? retainFiveForPartialScan(now) : !rxRescanOwnerBlock(now));
        partial.returnGrantUntil = 0;
        if (confirmed) {
            if (partial.recoveryProbe) {
                if (rxRescan.returnedTo(rxRescanOwner())) {
                    rxRescan.complete(scanCache.seq, now, partial.scanCovered, rxPackets,
                                      leasePeerPackets(), rxRescan.homeTerminal);
                    partial.recoveryProbe = false;
                } else failRecoveryScanReturn();
                partial.active = false;
            } else {
                partial.returnAt = now;
                if (five && ipHomeDone && ipHomeWide && ipHomeEpoch && grant.epoch > ipHomeEpoch)
                    scanHomeLeaseEpoch = grant.epoch;
            }
        } else {
            // Release only this transaction's failed request. A newer
            // association owns its own grant and is never touched here.
            if (current && !grant.granted) {
                const int rc = grant.pending ? abortJoinGrant(joinRocTok, 500) : 0;
                if (!rc && partial.scope == scanScope() && partial.retainedGrant == grant.epoch &&
                    grant.sameTarget(joinRocTok, tgtCh, tgtBssid)) {
                    joinParkGrant.clear();
                    joinRocPending = rocGrant = rocHeld = scanBusy = false;
                    rocStatus = 0xff;
                }
            }
            if (five && partial.scope == scanScope() && partial.retainedGrant == grant.epoch &&
                fiveHomeForPartialScan()) {
                deauthPendingReason = 0;
                deauthPendingObserved = false;
                deauthPending = true;
            }
            if (partial.recoveryProbe) failRecoveryScanReturn();
            partial.result = -1;
            partial.active = false;
        }
    }
    if (partial.returnAt) {
        const uint64_t now = ioNowMs();
        const bool five = tgtRfBand == MTK_RF_5G;
        const bool two = partial.sixGroup && !partial.retainedGrant && tgtRfBand == MTK_RF_2G;
        const uint64_t beacon = five || two
            ? associatedBeacon.lastOn(tgtCh, tgtRfBand, now, rxAmsduGeneration, tgtBssid)
            : __atomic_load_n(&rxHomeBeaconMs, __ATOMIC_RELAXED);
        const bool current = partial.scope == scanScope() && (two ? twoHomeForSixGroup() :
            partial.retainedGrant == joinParkGrant.epoch &&
            (five ? retainFiveForPartialScan(now) : !rxRescanOwnerBlock(now) && sixRadioReady()));
        const int result = partial.homeResult(current, now, beacon);
        if (!result) return;
        char info[112];
        snprintf(info, sizeof(info), "ticket %llu grant %llu afterMs %llu beaconMs %llu result %d",
                 partial.ticket, partial.retainedGrant, partial.returnAt, beacon, result);
        setProperty("MtkPartialScanHome", info);
        // The first pass has an exact RF2 receipt and a fresh RF5 home
        // beacon. Keep its request and generation. With no competing owner
        // allow a single passive follow-up for missing source frames only.
        if (five && wantSae && !wantOwe && result == 1 && current && !scanRunning &&
            !scanWanted && !userScanPending && !rxRescan.deferred && !homeRenew.waiting() &&
            !saeQuery.running && !saeQuery.respond && !sixScan.active && !sixScan.pending &&
            !sixScan.menu.grant && !countryPending && !onFallback &&
            joinParkGrant.deadline > now + 25000 && (int32_t)(ticks-scanRetryAt)>=0 &&
            rnrRevisit.plan(scanCache, bss, unsigned(nBss), MTK_BSS_CACHE, bssGen, now)) {
            partial.returnAt=0;
            partial.active=false;
            partial.queued=true;
            partial.mode=MtkLegacyScanMode::Passive;
            scanWanted=true;
            cmKick=true;
            char observed[144];
            snprintf(observed,sizeof(observed),"ticket %llu at %llu grant %llu count %u mask %02x%02x gen %u",
                     partial.ticket,now,partial.retainedGrant,unsigned(rnrRevisit.channels),
                     unsigned(rnrRevisit.missing.bits[0][1]),unsigned(rnrRevisit.missing.bits[0][0]),
                     unsigned(bssGen));
            setProperty("MtkPartialScanRnrRevisit",observed);
            return;
        }
        finishPartialScan(result);
        cmKick = true;
        if (partial.queued) return;
    }
    // Safety net for the MT7927 DBDC change: if the firmware does not take the DBDC configuration, complete scans stop
    // arriving altogether (the 2.4 GHz results used to come from those same scans). After two scans in a row without
    // SCAN_DONE, DBDC is switched off again and the domain is re-sent, so the pre-change behaviour comes back in the
    // same boot instead of needing a rebuild or a reboot. Only the first scans of a boot are eligible.
    // A scan timeout is not proof of a broken band when that band owns a
    // live or joining 5 GHz station. Do not dismantle its channel context.
    const bool preserveBand = isMt7927 && tgtCh > 14 && (joinState != 0 || linkUp || rocHeld);
    if (preserveBand && dbdcRollbackWanted) {
        dbdcRollbackWanted = false;
        dbdcFailScans = 0;
        setNum("MtkDbdcLiveGuard", 1);
    }
    if (dbdcRollbackWanted) {
        dbdcRollbackWanted = false;
        dbdcRolledBack = true;
        dbdcStage(false);                       // soft: mbmc_en = 0
        domainStage();                          // the channel domain follows the band configuration
        setNum("MtkBand", devBand);
        setProperty("MtkDbdcRollback", "two scans without SCAN_DONE after enabling DBDC: DBDC off again, 2.4 GHz kept");
        step("W4: DBDC rolled back (scans did not complete), firmware back to single band");
        scanWanted = true;
        return;
    }
    if (scanRunning) {
        const bool recovery = scanCache.rxRecovery;
        const bool homeRecovery = recovery && rxRescan.homeOnly;
        const bool five = partial.retainedGrant && tgtRfBand == MTK_RF_5G && scanCache.channels <= 3;
        const bool idlePassive = partial.active && partial.idlePassive;
        // The bounded 2.4 GHz subset is a private short scan: it uses the
        // partial 1200 ms cancel / 2500 ms timeout budget, so (<=15 s queue
        // wait + scan + home return) stays inside the Native 25 s poll.
        const bool bounded = homeRecovery || idlePassive ||
            (partial.active && (partial.queuedSubset || partial.yieldedHome || partial.sixGroup || five));
        const uint64_t now = ioNowMs();
        const uint64_t elapsed = now - scanPhysicalStartMs;
        bool cancelled = false;
        bool &cancelTried = homeRecovery ? rxRescan.cancelTried : partial.cancelTried;
        if (bounded && !scanDone && !cancelTried && elapsed >= MtkScanCache::Partial::cancelMs) {
            cancelTried = true;
            const int rc = cancelFirmwareScan(scanCache.seq);
            cancelled = !rc && !scanDone;
            setNum(homeRecovery ? "MtkRxRescanHomeCancelRc" :
                   five ? "MtkPartialScanFiveCancelRc" : "MtkPartialScanSixCancelRc", (uint32_t)rc);
        }
        if (scanDone && !scanDoneAt) {
            scanDoneAt = ticks;
            scanCache.physicalDoneMs=ioNowMs();
            setNum("MtkPhysicalScanDoneMs", scanCache.physicalDoneMs, 64);
        }
        const bool timedOut = recovery ? now >= rxRescan.deadline :
            bounded ? elapsed >= MtkScanCache::Partial::timeoutMs : ticks - scanStartedAt >= SCAN_TIMEOUT_TICKS;
        const bool settled = scanDoneAt && (bounded
            ? now >= scanCache.physicalDoneMs && now - scanCache.physicalDoneMs >= MtkScanCache::Partial::settleMs
            : ticks - scanDoneAt >= SCAN_SETTLE_TICKS);
        const bool finish = settled || timedOut || cancelled;
        if (!finish) return;
        scanRunning = false;
        scanFinishedAt = ticks;
        scanEverDone = true;
        if (!firstScanDoneAt) firstScanDoneAt = ticks;
        if (!scanDoneAt) scanFails++;
        if (dbdcOn && !idlePassive) {             // consecutive ordinary scans without SCAN_DONE
            if (preserveBand && !scanDoneAt) setNum("MtkDbdcLiveGuard", 1);
            if (scanDoneAt || preserveBand) dbdcFailScans = 0;
            else if (dbdcFailScans < 0xff && ++dbdcFailScans >= 2 && !dbdcRolledBack) dbdcRollbackWanted = true;
        }
        setNum("MtkW4ScanDone", scanDoneAt ? scanDoneAt - scanStartedAt : 0xffffffff);
        setNum("MtkW4DbdcFailScans", dbdcFailScans);
        publishScan();
        if (userScanPending) { userScanPending = false; userScanDoneAt = ticks; }
        scanCache.finish(ioNowMs(), scanScope(), scanDoneAt && (nBss || scanCache.partial.active));
        if (recovery) scanCache.rxRecovery = false;
        if (scanCache.forced != scanCache.forceAssigned || scanCache.waiting) scanWanted=true;
        if (homeRecovery) {
            const bool covered = scanCache.lastVerified && scanCache.lastVisited == 1 &&
                                 scanCache.physicalDoneMs <= rxRescan.deadline;
            rxRescan.homeTerminal = cancelled || (scanCache.sawBasic && scanDoneAt);
            char detail[192];
            snprintf(detail, sizeof(detail), "seq %u ch %u grant %llu startMs %llu doneMs %llu coverage %u/1 verified %u terminal %u cancelled %u",
                     scanCache.seq, rxRescan.owner.scope.channel, rxRescan.owner.grant, scanPhysicalStartMs,
                     scanDoneAt ? scanCache.physicalDoneMs : 0, scanCache.lastVisited,
                     unsigned(covered), unsigned(rxRescan.homeTerminal), unsigned(cancelled));
            setProperty("MtkRxRescanHome", detail);
            returnHomeAfterPartialScan(covered);
            scanCache.lastVerified = false;
            scanCache.completeAt = scanCache.twoHomeAt = 0;
            if (scanCache.waiting) userScanPending = true;
            return; // It cannot satisfy a Native or full-domain scan request.
        }
        if (recovery) {
            const bool matched = scanCache.lastVerified && scanCache.physicalDoneMs <= rxRescan.deadline;
            rxRescan.complete(scanCache.seq, ioNowMs(), matched, rxPackets, leasePeerPackets());
        }
        publishPhysicalReceipt();
        if (scanCache.partial.active) {
            const bool completed = partial.completed(scanCache.lastVerified, scanCache.lastVisited, scanCache.lastChannels);
            if (partial.yieldedHome) {
                returnHomeAfterPartialScan(completed);
            } else {
                const bool awaitHome = completed && !idlePassive && (partial.retainedGrant || partial.sixGroup);
                if (awaitHome) partial.returnAt = ioNowMs();
                else finishPartialScan(completed ? 1 : -1);
            }
            scanCache.lastVerified=false; // Only its dedicated receipt certifies these channels.
            scanCache.completeAt=scanCache.twoHomeAt=0; // Never reuse a partial sweep as a whole-domain scan.
            if (scanCache.waiting) userScanPending=true;
            cmKick=true;
            return;
        }
        publishScanReceipt();
        if (!recovery && (menuScanTail() || retainedFiveScanTail() || twoHomeSurveyTail())) return;
        if (!recovery && scanCache.lastVerified) {
            holdWorkChannel();
            if (leaseRefresh.ordinaryYielded && scanHomeLeaseEpoch == leaseRefresh.ordinaryYielded + 1) {
                leaseRefresh.ordinaryReturned = scanHomeLeaseEpoch;
                leaseRefresh.returnedPeer = leasePeerPackets();
            }
        }
        if (!recovery) restoreScanHome();
        const unsigned replies = scanCache.attached;
        scanCache.attached = 0;
        // Preserve unsolicited hardware completions only when no native request is waiting
        // for a different physical scan. Native v2 has no transaction identifier.
        if (replies || (!recovery && !scanCache.waiting && !scanCache.cached))
            scanNotify(replies ? replies : 1, scanDoneAt ? 0 : -1, (uint32_t)nBss);
        if (scanCache.waiting) userScanPending = true;
        if (!recovery || replies) cmKick = true;
        return;
    }
    if (scanWanted && !fwDead && (joinState == 0 || joinState == 5)) {
        // A queued short legacy subset has its own bounded terminal.
        // Check it before the RX/home-renew early returns below so its ticket
        // can never outlive the bound, and drop scanWanted for this request
        // when no other owner needs the radio (so it cannot fall through to
        // an ordinary full-domain sweep).
        if (partial.queuedSubset && partial.queued) {
            const uint64_t now = ioNowMs();
            const auto blocker = subsetWaitBlocker(true, now);
            const auto state = MtkPartialSubset::wait(true, blocker, true,
                                                      partial.subsetSince, now);
            if (state == MtkPartialSubset::Wait::Timeout ||
                state == MtkPartialSubset::Wait::Cancelled) {
                failQueuedSubset(state == MtkPartialSubset::Wait::Timeout ? "failure-timeout" : "cancelled");
                if (!scanWanted) return;
            }
        }
        if (partial.queued && partial.named.count &&
            (ioNowMs() >= partial.namedUntil || !(partial.scope == scanScope()))) {
            partial.queued = false;
            partial.result = -1;
            if (!scanCache.waiting && scanCache.forced == scanCache.forceAssigned && !userScanPending) {
                scanWanted = false;
                return;
            }
        }
        // Retain waiting tickets, but let an already-matured RX decision
        // settle before starting a new ordinary sweep on the same radio.
        if (rxRescan.deferred || (tgtRfBand == MTK_RF_6G && homeRenew.waiting())) return;
        // d40: a pending AWDL window outranks our own background scan. scanWanted is left set so the scan
        // happens as soon as the reservation lapses, not never.
        if (ticks < awdlRadioUntil) { awdlScanYields++; return; }
        // A full-domain sweep can hold the MT7927 away from its 6 GHz EHT160
        // home channel for many seconds. Do not start one in the middle of real
        // traffic: this has correlated with AP TX falling to 6 Mbps and the
        // peer RX ring stopping. Keep scanWanted set so discovery resumes after
        // the existing short traffic-quiet window.
        const uint64_t scanNow = ioNowMs();
        const bool associated = joinState == 5 && linkUp && portOpen;
        if (partial.queued && partial.queuedBehindScanAt) {
            const bool two = (partial.sixGroup || partial.named.count) &&
                !partial.retainedGrant && tgtRfBand == MTK_RF_2G;
            const bool five = partial.retainedGrant && tgtRfBand == MTK_RF_5G;
            const bool current = partial.scope == scanScope() && (two ? twoHomeForSixGroup() :
                partial.retainedGrant == joinParkGrant.epoch && !countryPending &&
                (five ? fiveHomeForPartialScan(partial.waitingForFiveKeyTx) : !rxRescanOwnerBlock(scanNow)));
            const uint64_t beacon = two || five
                ? associatedBeacon.lastOn(tgtCh, tgtRfBand, scanNow, rxAmsduGeneration, tgtBssid)
                : __atomic_load_n(&rxHomeBeaconMs, __ATOMIC_RELAXED);
            const bool ready = two || five ? !scanCache.hot(scanNow) && (!five || retainFiveForPartialScan(scanNow)) :
                                              smallScanOnSix(scanNow);
            const bool window = beacon > partial.queuedBehindScanAt && ready;
            if (partial.queuedSubset) {
                // An admitted short legacy channel group queued on a
                // 6 GHz home. It starts only through the existing quiet-link/
                // fresh-beacon window, or ends with the bounded normal failure
                // for its own ticket; it never becomes a full-domain sweep.
                // Hard blockers fail at once so the queue never holds up a
                // renewal, an RX rescan or a switch.
                const auto blocker = subsetWaitBlocker(true, scanNow);
                const auto state = MtkPartialSubset::wait(true, blocker, window,
                                                          partial.subsetSince, scanNow);
                if (state == MtkPartialSubset::Wait::Waiting) {
                    publishPartialSubset("queued", nullptr);
                    return;
                }
                if (state != MtkPartialSubset::Wait::Ready) {
                    failQueuedSubset(state == MtkPartialSubset::Wait::Timeout ? "failure-timeout" : "cancelled");
                    if (!scanWanted) return;
                } else {
                    // Keep queuedBehindScanAt: scanStart() consumes the queue
                    // and clears it, so a start deferred by the scan retry
                    // backoff re-evaluates the window instead of failing.
                    publishPartialSubset("ready", "none");
                }
            } else {
                const int readiness = partial.queuedHomeResult(current, window, scanNow);
                if (!readiness) return;
                if (partial.waitingForFiveKeyTx) {
                    char detail[144];
                    snprintf(detail, sizeof(detail), "ticket %llu atMs %llu beaconMs %llu result %d",
                             partial.ticket, scanNow, beacon, readiness);
                    setProperty("MtkPartialScanFiveKeyWait", detail);
                }
                partial.queuedBehindScanAt = 0;
                partial.waitingForFiveKeyTx = false;
                if (readiness < 0) {
                    partial.result = -1;
                    partial.queued = false;
                    if (!scanCache.waiting && scanCache.forced == scanCache.forceAssigned && !userScanPending) {
                        scanWanted = false;
                        return;
                    }
                }
            }
        }
        if (scanCache.deferConnectedSweep(scanNow, associated)) {
            if (!scanCache.loadDeferred) {
                scanCache.loadDeferred = true;
                scanCache.loadDeferredAt = scanNow;
                ++scanCache.loadDeferrals;
                char detail[128];
                snprintf(detail, sizeof(detail), "deferred count %u at_ms %llu", scanCache.loadDeferrals,
                         (unsigned long long)scanNow);
                setProperty("MtkScanLoadGate", detail);
            }
            return;
        }
        if (scanCache.loadDeferred) {
            char detail[160];
            snprintf(detail, sizeof(detail), "resumed count %u at_ms %llu quiet_ms %llu", scanCache.loadDeferrals,
                     (unsigned long long)scanNow,
                     (unsigned long long)(scanNow - scanCache.loadDeferredAt));
            setProperty("MtkScanLoadGate", detail);
            scanCache.loadDeferred = false;
            scanCache.loadDeferredAt = 0;
        }
        // d69 (issue112): back off after a failed start instead of dropping the request, and never drop it at all:
        // scanStart() clears its own state, so a -12/-13 here used to leave wanted false and no scan was ever retried.
        if ((int32_t)(ticks - scanRetryAt) < 0) return;
        // Identical Native sweeps in the field restarted about 0.52 s after
        // the previous SCAN_DONE. Keep this new request queued through a short
        // home interval, even when the prior sweep covered only 11/36 channels.
        if (connectedSixScan() && !onFallback && tgtRssi >= -67 &&
            scanCache.sixHomeInterval(ioNowMs(), scanScope())) return;
        scanWanted = false;
        if (scanStart()) {
            if (!scanRetryOn) {
                const unsigned replies = scanCache.waiting;
                scanCache.waiting = 0;
                scanNotify(replies, -1, 0);
                scanRetryDeferred++; setNum("MtkW4ScanRetry", scanRetryDeferred); return;
            }
            scanWanted = true;
            scanRetryAt = ticks + scanRetryMs;
            if (scanRetryMs < 5000) scanRetryMs *= 2;
            scanRetryDeferred++;
            setNum("MtkW4ScanRetry", scanRetryDeferred);
        } else {
            scanRetryMs = 100;
        }
    }
}
