// <wtl> project: mtkwlan | file: src/MtkBa.cpp | author: watchthelight </wtl>
// SPDX-License-Identifier: ISC
// W9: block ack (A-MPDU) in both directions.
// RX: the AP's ADDBA request is accepted, the firmware gets a recipient STA_REC_BA and the driver
//   reorders by sequence number, a port of mt76 agg-rx.c (mt76_rx_aggr_reorder, _release_head,
//   _check_release with the HZ/10 timeout, BlockAckReq handling; Copyright (C) 2018 Felix Fietkau, ISC).
// TX: once data flows, the driver sends an ADDBA request for TID 0; on success the firmware gets an
//   originator STA_REC_BA and builds A-MPDUs itself (mt7925_ampdu_action, mt7925_mcu_sta_ba in
//   Linux mt76 v6.18; Copyright (C) 2023 MediaTek Inc., ISC). Frame layouts per IEEE 802.11-2020 9.6.5.
// Info.plist MtkRxBa / MtkTxBa switch either side off (then ADDBA requests are declined as in 0.6.x).
// 0.8.0: buffered frames are mbufs from the front end's rx_alloc; dropped ones go back with mbuf_freem.
// 0.9.0: each buffered frame carries its CCMP PN and replay-counter slot; the check runs when the frame leaves the
// buffer in order (inputChecked), as mt76 runs mt76_check_ccmp_pn after the reorder.

#include "MtkWlan.hpp"

namespace {
constexpr uint16_t SN_MASK = 0xfff;
inline bool snLess(uint16_t a, uint16_t b) { return ((a - b) & SN_MASK) > 0x800; }   // ieee80211_sn_less
inline uint16_t snInc(uint16_t a) { return (a + 1) & SN_MASK; }
inline uint16_t snSub(uint16_t a, uint16_t b) { return (a - b) & SN_MASK; }
inline uint16_t le16(const uint8_t *p) { return (uint16_t)(p[1] << 8 | p[0]); }
inline void put16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
constexpr uint32_t REORDER_TIMEOUT_TICKS = 100;   // HZ / 10 for TIDs 0-3 (agg-rx.c)
} // namespace

// The six GHz originator follows the limit acknowledged for this station by the MCU.
static uint16_t txBaRequestWindow(uint8_t rfBand, uint16_t sixCeiling) {
    return rfBand == MTK_RF_6G ? sixCeiling : MTK_BA_WIN;
}

bool MtkWlan::sixTxBaReady() const {
    return heActive && baAmpduOn && ifEnabled && joinState == 5 && linkUp && portOpen &&
           tgtRsn && (wantSae || (wantOwe && saeBeacon.owe)) && ptkInstalled && saeKeys.phase == MTK_SAE_KEYS_READY && !saeProgramming &&
           !switchPending && !disconnectPending && !deauthPending &&
           saeEpoch == att.epoch() && saeAttempt == att.attemptsStarted() && sixPowerVerified && sixRadioReady();
}

// ---------------------------------------------------------------- frames

// RX path: copy the action frame and leave the firmware work to tick() (uniCmd drains the MCU ring
// that the RX path is reading, so it must not run from there)
void MtkWlan::baQueue(const uint8_t *f, uint32_t flen) {
    txAmsduGrant.action(f, flen, tgtBssid, mac, txBaState == 1, txBaDialog);
    uint8_t next = (uint8_t)((baQHead + 1) % 8);
    if (next == baQTail) { baQDropped++; return; }
    BaEvt &e = baQ[baQHead];
    e.len = flen < sizeof(e.f) ? flen : (uint32_t)sizeof(e.f);
    memcpy(e.f, f, e.len);
    baQHead = next;
}

void MtkWlan::baService() {
    while (baQTail != baQHead) {
        BaEvt &e = baQ[baQTail];
        baQTail = (uint8_t)((baQTail + 1) % 8);
        baAction(e.f, e.len);
    }
}

void MtkWlan::baActionHeader(uint8_t *r, uint8_t action) {
    bzero(r, 24);
    put16(r + 22, (uint16_t)(++baMgmtSeq << 4));   // d141: mac80211 assigns an incrementing management seq; a
                                                   // constant 0 can trip duplicate detection (agent A finding #3)
    r[0] = 0xd0;                                // action
    memcpy(r + 4, tgtBssid, 6);
    memcpy(r + 10, mac, 6);
    memcpy(r + 16, tgtBssid, 6);
    r[24] = 3;                                  // category: block ack
    r[25] = action;
}

// Block-ack action frame from the AP (f = 802.11 header, body at 24)
void MtkWlan::baAction(const uint8_t *f, uint32_t flen) {
    uint8_t action = f[25];
    if (action == 0 && flen >= 33) {                         // ADDBA request: the AP wants to aggregate to us
        uint8_t dialog = f[26];
        uint16_t param = le16(f + 27), timeout = le16(f + 29), ssn = le16(f + 31) >> 4;
        uint8_t tid = (param >> 2) & 0xf;
        uint16_t win = param >> 6;
        if (!win || win > MTK_BA_WIN) win = MTK_BA_WIN;
        while (win & (win - 1)) win &= (uint16_t)(win - 1);   // power of two: seqno % size stays continuous at 4095 -> 0
        // ADDBA parameter bit 1: 1 = immediate, 0 = delayed. Only immediate BA is implemented;
        // do not acknowledge a delayed-policy agreement that neither this state machine nor the FW TLV selects.
        if (!rxBaOn || tid >= 8 || !(param & 0x2)) { addbaDecline(f, flen); return; }
        MtkRxTid &session = rxTid[tid];
        const bool retry = session.active && session.hasDialog && session.dialog == dialog;
        if (retry && (session.timeout != timeout || session.size != win)) {
            // Firmware cannot update a running window. The old agreement remains active.
            addbaDecline(f, flen);
            return;
        }
        int rc = 0;
        if (!retry) {
            rxBaStart(tid, ssn, win);
            rc = staBa(tid, ssn, win, false, true);
            baLastRc = (uint32_t)rc;
            if (rc) rxBaStop(tid);
            else {
                session.hasDialog = true;
                // The response describes our receiver. Firmware RX_ADD notices omit
                // the sender's original A-MSDU bit. Keep the accepted policy on retries.
                const bool localRx = tgtRfBand == MTK_RF_6G ? heActive && sixLargeRxMpdu :
                                     htActive && mtkLargeRxAmsdu(isMt7927, tgtCh);
                session.acceptsAmsdu = localRx && (!tgtRsn || (ptkInstalled && secCipher == 4)); // CCMP
                session.dialog = dialog;
                session.timeout = timeout;
                baRxSessions++;
            }
        }
        uint8_t r[24 + 9];
        baActionHeader(r, 1);                                // ADDBA response
        r[26] = dialog;
        put16(r + 27, rc ? 37 : 0);                          // success, or declined if the firmware refused
        const uint16_t amsdu = !rc && session.acceptsAmsdu ? 1u : 0u;
        put16(r + 29, (uint16_t)(amsdu | (param & 0x2) | (tid << 2) | (win << 6)));
        put16(r + 31, timeout);
        txMgmt(r, sizeof(r), 13, 3, 0);       // d141: AC03 queue; d143: ADDBA *response* uses TID 0 (NORMAL),
                                                // MT_TX_ADDBA(2) is only for the request (agent D finding)
        if (rc) addbaDeclined++;
    } else if (action == 1 && flen >= 33) {                  // ADDBA response to our request
        uint16_t status = le16(f + 27), param = le16(f + 29);
        // We only originate for TID 0. A response for another TID or dialog
        // must not program the current peer's TID-0 window or status.
        if (txBaState != 1 || f[26] != txBaDialog || ((param >> 2) & 0xf) != 0) return;
        if (tgtRfBand == MTK_RF_6G && !sixTxBaReady()) return;
        baTxStatus = status;
        // A successful status does not make a delayed-policy response usable. Never program it as operational.
        if (status || !(param & 0x2)) { txBaState = 3; return; }   // refused/unsupported: do not ask again
        uint16_t win = param >> 6;
        // A successful HE ADDBA response must grant at least one buffer (mac80211 agg-tx.c).
        if (tgtRfBand == MTK_RF_6G && !win) { txBaState = 3; return; }
        const uint16_t sixLimit = sixTxBaOffered < sixTxBaCeiling ? sixTxBaOffered : sixTxBaCeiling;
        const uint16_t limit = txBaRequestWindow(tgtRfBand, sixLimit);
        if (!win || win > limit) win = limit;
        int rc = staBa(0, txBaSsn, win, true, true);
        baLastRc = (uint32_t)rc;
        txBaState = rc ? 3 : 2;
        if (!rc) { txBaWin = win; baTxSessions++; }
    } else if (action == 2 && flen >= 28) {                  // DELBA
        uint16_t param = le16(f + 26);
        uint8_t tid = (param >> 12) & 0xf;
        bool apWasOriginator = param & (1u << 11);
        delbaRx++;
        if (apWasOriginator && tid < 8) {
            rxBaStop(tid);
            staBa(tid, 0, 0, false, false);
        } else if (!apWasOriginator && tid == 0) {
            staBa(0, 0, 0, true, false);
            txBaState = 0;
            if (tgtRfBand == MTK_RF_6G) txBaWin = 0;
            txBaNextTick = ticks + 10000;
        }
    }
}

// Ask the AP for a TX block-ack session on TID 0 (called from tick once data flows)
void MtkWlan::txBaRequest() {
    uint8_t r[24 + 9];
    baActionHeader(r, 0);
    txBaDialog = (uint8_t)(txBaDialog + 1);
    if (!txBaDialog) txBaDialog = 1;
    r[26] = txBaDialog;
    // Bit 0 A-MSDU supported = 0; bit 1 policy = 1 (immediate), from the first request onward.
    // Linux mac80211 ieee80211_send_addba_request sets IEEE80211_ADDBA_PARAM_POLICY_MASK (0x0002).
    // Delayed BA is not implemented; retries must never switch to that different agreement.
    const uint16_t win = txBaRequestWindow(tgtRfBand, sixTxBaCeiling);
    if (tgtRfBand == MTK_RF_6G) sixTxBaOffered = win;
    uint16_t baParam = (uint16_t)(0x2 | (0 << 2) | (win << 6));
    put16(r + 27, baParam);
    put16(r + 29, 0);                                                  // no timeout
    // The TXS ring can contain management traffic, which has a different
    // sequence space. Use the next sequence from an ACKed TID-0 data sample.
    // Hardware owns sequence assignment: this is a sampled SSN, not a reservation.
    const bool six = tgtRfBand == MTK_RF_6G;
    const bool hostSsn = txSeqOwn && (!six || txSeqSnValid);
    txBaSsn = hostSsn ? txDataSeq : (baSsnLiveValid ? (baSsnLive & SN_MASK) : 0);
    const bool direct = !six && txSeqOwn && txBaDirect;
    // d223: with an exact host sequence and MtkBaDirect, program the originator record BEFORE the request
    // goes out. The firmware consumes the AP's response (it never reaches the host), so the only ordering a
    // host-managed session can rely on is "record first, then ask".
    if (direct && txBaState != 2) {
        const int pre = staBa(0, txBaSsn, MTK_BA_WIN, true, true);
        if (!pre) { txBaState = 2; txBaWin = MTK_BA_WIN; baTxSessions++; }
        setNum("MtkBaPreRc", (uint32_t)pre);
    }
    put16(r + 31, (uint16_t)(txBaSsn << 4));
    bool queued = txMgmt(r, sizeof(r), 13, 3, 2);   // d141: LMAC AC03 queue, TXD TID = MT_TX_ADDBA (mt7925_mac_write_txwi_80211)
    if (queued) baReqQueued++; else baReqFail++;
    txBaState = (queued || !six) ? 1 : 0;
    txBaRequests++;
    // d218: with a host-owned sequence space the start sequence is exact, so the originator record can be
    // programmed as soon as the request is on the air. The AP accepted every earlier request (its agg_status
    // shows RX=1 with our dialog token); its response is consumed by the firmware and never reaches us.
    if (queued && direct) setNum("MtkBaDirectRc", (uint32_t)0);
    // d119 fix: ask at most txBaMaxReq times; after that push the next attempt far out.
    txBaNextTick = (txBaRequests >= txBaMaxReq) ? ticks + 3600000 : ticks + 2000;
}

// ---------------------------------------------------------------- RX reorder (mt76 agg-rx.c)

void MtkWlan::rxBaStart(uint8_t tid, uint16_t ssn, uint16_t size) {
    rxBaStop(tid);
    MtkRxTid &t = rxTid[tid];
    t.head = ssn;
    t.size = size;
    t.started = false;
    t.nframes = 0;
    t.active = true;
}

void MtkWlan::rxBaStop(uint8_t tid) {
    ++rxBaGeneration[tid];
    for (auto &part : amsduRx) if (part.used && part.tid == tid) part.reset();
    MtkRxTid &t = rxTid[tid];
    for (int i = 0; i < MTK_BA_WIN; i++)
        if (t.buf[i]) { mbuf_freem_list(t.buf[i]); t.buf[i] = nullptr; }
    t.nframes = 0;
    t.active = false;
    t.hasDialog = false;
    t.acceptsAmsdu = false;
}

void MtkWlan::rxBaReleaseSlot(MtkRxTid &t, int idx) {
    t.head = snInc(t.head);
    mbuf_t m = t.buf[idx];
    if (!m) return;
    t.buf[idx] = nullptr;
    t.nframes--;
    inputChecked(m, t.pnSlot[idx], t.pn[idx]);
}

void MtkWlan::rxBaReleaseFrames(MtkRxTid &t, uint16_t head) {
    const unsigned tid = (unsigned)(&t - rxTid);
    const uint32_t generation = rxBaGeneration[tid];
    while (generation == rxBaGeneration[tid] && snLess(t.head, head)) rxBaReleaseSlot(t, t.head % t.size);
}

void MtkWlan::rxBaReleaseHead(MtkRxTid &t) {
    const unsigned tid = (unsigned)(&t - rxTid);
    const uint32_t generation = rxBaGeneration[tid];
    int idx = t.head % t.size;
    while (t.buf[idx]) {
        rxBaReleaseSlot(t, idx);
        if (generation != rxBaGeneration[tid]) return;
        idx = t.head % t.size;
    }
}

// mt76_rx_aggr_reorder: in order -> stack now, early -> buffered, old/duplicate -> dropped
void MtkWlan::rxBaReorder(uint8_t tid, uint16_t seqno, mbuf_t m, int pnSlot, uint64_t pn) {
    MtkRxTid &t = rxTid[tid];
    uint16_t head = t.head, size = t.size;
    bool snl = snLess(seqno, head);
    if (!t.started) {
        if (snl) { inputChecked(m, pnSlot, pn); return; }
        t.started = true;
    }
    if (snl) { mbuf_freem_list(m); baDup++; return; }
    if (seqno == head) {
        t.head = snInc(head);
        inputChecked(m, pnSlot, pn);
        if (t.nframes) rxBaReleaseHead(t);
        return;
    }
    if (!snLess(seqno, (uint16_t)((head + size) & SN_MASK))) {        // beyond the window: slide it
        head = snInc(snSub(seqno, size));
        const uint64_t keyGeneration = rxAmsduGeneration;
        const uint32_t baGeneration = rxBaGeneration[tid];
        rxBaReleaseFrames(t, head);
        const bool retiredPairwise = pnSlot >= 0 && pnSlot < 8 && keyGeneration != rxAmsduGeneration;
        if (retiredPairwise || (mbuf_nextpkt(m) && (!portOpen || !linkUp || !ifEnabled || deauthPending ||
            keyGeneration != rxAmsduGeneration || baGeneration != rxBaGeneration[tid]))) {
            mbuf_freem_list(m); return;
        }
    }
    int idx = seqno % size;
    if (t.buf[idx]) { mbuf_freem_list(m); baDup++; return; }
    t.buf[idx] = m;
    t.at[idx] = ticks;
    t.seq[idx] = seqno;
    t.pn[idx] = pn;
    t.pnSlot[idx] = (int8_t)pnSlot;
    t.nframes++;
    baBuffered++;
    rxBaReleaseHead(t);
}

// mt76_rx_aggr_check_release: frames waiting longer than the timeout push the head past the hole
void MtkWlan::rxBaTimeouts() {
    for (int tid = 0; tid < 8; tid++) {
        MtkRxTid &t = rxTid[tid];
        if (!t.active || !t.nframes) continue;
        const uint32_t generation = rxBaGeneration[tid];
        rxBaReleaseHead(t);
        if (generation != rxBaGeneration[tid]) continue;
        int start = t.head % t.size;
        int left = t.nframes;
        for (int idx = (t.head + 1) % t.size; idx != start && left; idx = (idx + 1) % t.size) {
            if (!t.buf[idx]) continue;
            left--;
            if (ticks - t.at[idx] < REORDER_TIMEOUT_TICKS) continue;
            baTimeoutRelease++;
            rxBaReleaseFrames(t, t.seq[idx]);
            if (generation != rxBaGeneration[tid]) break;
        }
        if (generation == rxBaGeneration[tid]) rxBaReleaseHead(t);
    }
}

// BlockAckReq from the AP: release everything before its starting sequence number
void MtkWlan::rxBar(const uint8_t *f, uint32_t flen) {
    if (flen < 20) return;
    barRx++;
    uint16_t ctl = le16(f + 16);
    // Basic and Compressed are the single-TID BAR variants used on our non-DMG link.
    uint16_t variant = (ctl >> 1) & 0x0f;
    if (variant != 0 && variant != 2) return;
    uint16_t ssn = le16(f + 18) >> 4;
    uint8_t tid = ctl >> 12;
    if (tid >= 8 || !rxTid[tid].active) return;
    rxBaReleaseFrames(rxTid[tid], ssn);
    rxBaReleaseHead(rxTid[tid]);
}
