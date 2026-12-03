// <wtl> project: mtkwlan | file: src/MtkSec.cpp | author: watchthelight </wtl>
// SPDX-License-Identifier: ISC
// W2: WPA2-PSK glue between the data path and the supplicant in MtkSupp.c.
// EAPOL frames from the AP are queued by rxFrame (MtkNet.cpp) and fed to mtk_supp_rx from the tick
// (secService). The supplicant's callbacks never poll the rings or issue firmware commands: txEapol only queues
// a frame, and the key callbacks only stash the keys. secInstallService then installs them from the tick in the
// order Linux mt7925 and itlmt7925 use: message 4 on air (its TX-free seen, 100 ms bound), BSS_INFO with the
// WPA2 security values (mt7925_mcu_bss_sec_tlv, what Linux sends at its first set_key), the pairwise key, the
// group key, then the port opens and en1 reports link up.

#include "MtkWlan.hpp"
#include "MtkCrypto.h"
#include <sys/random.h>

namespace {
constexpr uint8_t LMAC_AC_BE = 1;
constexpr uint8_t RATE_IDX_OFDM6 = 18;
constexpr uint8_t CIPHER_CCMP = 4;
constexpr uint32_t M4_FREE_WAIT_TICKS = 100;
const uint8_t kSnap[6] = {0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00};
} // namespace

void MtkWlan::secReset() {
    resetRxAmsduKey();
    mtk_supp_clear(&supp);
    mtk_sae_keys_clear(&saeKeys);
    saeM4.forget();
    saeQuery = {};
    saeProgramming = false;
    saeM4QueuedMs = saeMgmtPn = saeRekeyStartedMs = 0;
    mtk_zero(eapolQ, sizeof(eapolQ));
    suppActive = false;
    ptkInstalled = false;
    pendingTkSet = pendingGtkSet = false;
    mtk_zero(pendingTk, sizeof(pendingTk));
    mtk_zero(pendingGtk, sizeof(pendingGtk));
    pendingGtkLen = pendingGtkId = 0;
    eapolSlot = -1;
    eapolQHead = eapolQTail = 0;
    // LANE A: d66 left secM2Wait set across a teardown, so a rekey message 2 queued at state 5 leaked into the next
    // join's first TX status record and was counted as that attempt's M2 ACK. Clearing it here (the only runtime
    // sec-state zero point) keeps the legacy counter honest as "first TXS while state 4" and nothing more.
    secM2Wait = 0;
    att.secReset(ticks);
}

// Associated to a WPA2-PSK network: arm the supplicant with the PMK, our RSN element (the one in the association
// request) and the AP's (its beacon's, for the message 3 check). The EAPOL queue is left alone: message 1 may
// already be waiting in it.
void MtkWlan::secStart() {
    mtk_supp_ops ops = {this, &MtkWlan::secSendEapol, &MtkWlan::secInstallPtk, &MtkWlan::secInstallGtk, &MtkWlan::secRandom};
    uint8_t own[64];
    size_t ownLen = mtk_rsn_ie_psk(own, tgtGroup);
    mtk_supp_init(&supp, &ops, wantPmk, tgtBssid, mac, own, ownLen, tgtRsnIe, tgtRsnIeLen);
    suppActive = true;
    ptkInstalled = false;
    portOpen = false;
    pendingTkSet = pendingGtkSet = false;
    eapolSlot = -1;
}

// From rxFrame: one EAPOL frame (version byte first) from the AP, protected or not
void MtkWlan::secQueueEapol(const uint8_t *p, uint32_t len, bool protectedL2) {
    if (len < 4 || len > MTK_EAPOL_MAX) { eapolQDropped++; return; }
    uint8_t next = (uint8_t)((eapolQHead + 1) % 4);
    if (next == eapolQTail) { eapolQDropped++; return; }
    EapolEvt &e = eapolQ[eapolQHead];
    e.len = (uint16_t)len;
    e.protectedL2 = protectedL2;
    memcpy(e.f, p, len);
    eapolQHead = next;
}

// Tick: feed the supplicant, then install whatever keys it handed over
void MtkWlan::secService() {
    if (saeKeys.phase != MTK_SAE_KEYS_IDLE) { secSaeService(); return; }
    while (eapolQTail != eapolQHead) {
        if (!suppActive) {
            if (joinState == 3) break;          // message 1 ahead of the association response: keep it for secStart
            EapolEvt &d = eapolQ[eapolQTail];
            eapolQTail = (uint8_t)((eapolQTail + 1) % 4);
            mtk_zero(d.f, d.len);
            eapolQDropped++;
            continue;
        }
        EapolEvt &e = eapolQ[eapolQTail];
        eapolQTail = (uint8_t)((eapolQTail + 1) % 4);
        int r = mtk_supp_rx(&supp, e.f, e.len);
        mtk_zero(e.f, e.len);
        if (r == MTK_SUPP_ERR_IE) {
            // LANE A: freeze the attempt with the code this path actually reports. secService does NOT go through
            // joinFail(): it tears down first and then writes lastResult/joinFailures below, so d66's failure fields
            // ended up saying joinState 0 for this cause. Capturing before joinTeardown(17) keeps state 4 and the code.
            att.endLocal(ticks, joinState, MTK_JOIN_RSN_MISMATCH, 17, attCounts());
            // the RSN element in message 3 is not the beacon's: a downgrade attempt or a misconfigured AP
            joinTeardown(17);                           // reason 17: information element differs
            lastResult = MTK_JOIN_RSN_MISMATCH;
            joinFailures++;
            cmResult(lastResult);
            step("W5 fail: RSN element in message 3 differs from the beacon");
            return;
        }
    }
    if (!suppActive) return;
    if (pendingTkSet || pendingGtkSet) {
        if (!secInstallService()) return;
    }
    if (joinState == 4 && ptkInstalled && supp.state == MTK_SUPP_DONE && !pendingTkSet && !pendingGtkSet) joinUp();
}

// Install the pending keys once the last EAPOL frame we sent (message 4, or a protected message 4 on a PTK
// rekey, or group message 2) has left the card, so the frame cannot go out under the new key. Returns false
// while still waiting or after a failure (joinFail was called).
bool MtkWlan::secInstallService() {
    if (eapolSlot >= 0) {
        if (txBusy[eapolSlot] && ticks - eapolSentAt < M4_FREE_WAIT_TICKS) return false;
        eapolSlot = -1;
    }
    if (pendingTkSet) {
        if (secCipher != CIPHER_CCMP) {
            secCipher = CIPHER_CCMP;
            int rb = bssInfo(true);
            setNum("MtkW2BssSec", (uint32_t)rb);
            if (rb) { secInstallFails++; joinFail(MTK_JOIN_KEY_INSTALL); return false; }
        }
        int rk = staKey(true, 0, pendingTk, 16, true);
        setNum("MtkW2PtkInstall", (uint32_t)rk);
        mtk_zero(pendingTk, sizeof(pendingTk));
        pendingTkSet = false;
        if (rk) { secInstallFails++; joinFail(MTK_JOIN_KEY_INSTALL); return false; }
        resetRxAmsduKey();
        for (int i = 0; i < 8; i++) rxPn[i] = 0;                 // new pairwise key: replay counters restart
        ptkInstalled = true;
        secInstalls++;
    }
    if (pendingGtkSet) {
        int rg = staKey(false, pendingGtkId, pendingGtk, pendingGtkLen, true);
        setNum("MtkW2GtkInstall", (uint32_t)rg);
        gtkId = pendingGtkId;
        mtk_zero(pendingGtk, sizeof(pendingGtk));
        pendingGtkSet = false;
        if (rg) { secInstallFails++; joinFail(MTK_JOIN_KEY_INSTALL); return false; }
        uint64_t rsc = 0;                                         // Key RSC: the group PN the AP has reached
        for (int i = 5; i >= 0; i--) rsc = rsc << 8 | pendingGtkRsc[i];
        for (int i = 8; i < 16; i++) rxPn[i] = rsc;
        secInstalls++;
    }
    return true;
}

// CCMP replay check at delivery (after the block-ack reorder), as mt76_check_ccmp_pn: a PN not above the last one
// accepted on that key and TID is a replay. slot -1 = not a protected CCMP frame, nothing to check.
bool MtkWlan::pnAccept(int slot, uint64_t pn) {
    if (slot < 0) return true;
    if (pn <= rxPn[slot]) { rxPnReplays++; return false; }
    rxPn[slot] = pn;
    return true;
}

// One EAPOL frame to the AP as 802.11 data (QoS TID 0 when WMM was negotiated): LLC/SNAP 0x888E, fixed OFDM 6 Mb/s
// (what mac80211's USE_MINRATE gives EAPOL), TX status on, block ack off. protect = the hardware encrypts it with
// the installed PTK (FC Protected and TXD3 PROTECT_FRAME). Never polls; remembers the slot so a key install can
// wait until the frame has left.
bool MtkWlan::txEapol(const uint8_t *eapol, uint32_t len, bool protect) {
    if (!linkUp || len + 34 > 1900) return false;
    if (!txSlotReady(true)) return false;
    uint8_t *f = txData.bufs.va + txData.head * txData.bufSize + 128;
    bool six = saeKeys.phase != MTK_SAE_KEYS_IDLE;
    bool installingM4 = six && saeKeys.phase == MTK_SAE_KEYS_M3 && len == 99 && eapol[5] == 3 && eapol[6] == 8;
    if (installingM4) {
        if (!saeM4.arm(txData.head, eapol + 81)) return false;
        saeM4QueuedMs = ioNowMs();
    }
    bool qos = htActive || (six && heActive);
    uint32_t h = qos ? 26 : 24;
    f[0] = qos ? 0x88 : 0x08;                   // QoS data / data
    f[1] = (uint8_t)(0x01 | (protect ? 0x40 : 0));   // ToDS, Protected
    f[2] = f[3] = 0;
    memcpy(f + 4, tgtBssid, 6);
    memcpy(f + 10, mac, 6);
    memcpy(f + 16, tgtBssid, 6);
    f[22] = f[23] = 0;
    if (qos) f[24] = f[25] = 0;
    memcpy(f + h, kSnap, 6);
    f[h + 6] = 0x88;
    f[h + 7] = 0x8e;
    memcpy(f + h + 8, eapol, len);
    uint16_t slot = txData.head;
    txQueue(h + 8 + len, LMAC_AC_BE, 2, qos ? 8 : 0, RATE_IDX_OFDM6, false, true, h, 0, protect, 0);
    txEapolCount++;
    // message 2 (and a re-sent message 2) is the unprotected one; #1103 is exactly this frame being dropped by the
    // firmware, so count it and remember that its TX status is owed (txStatus in MtkNet.cpp then records ACK / no ACK)
    if (six ? (len > 99 && (eapol[5] == 1 || eapol[5] == 3) && eapol[6] == 8) : !protect) {
        secTxM2++;
        secM2Wait = 1;
        att.txM2Queued(ticks);              // LANE A: per-attempt queue count; the TXS verdict stays unresolved
    } else if (!six || (len >= 7 && eapol[5] == 3 && eapol[6] == 8)) {
        secTxM4++;                              // message 4, or a group message 2: protected, sent under the new PTK
        att.txM4Queued(ticks);
    }
    eapolSlot = slot;
    eapolSentAt = ticks;
    return true;
}

// ---------------------------------------------------------------- supplicant callbacks (inside mtk_supp_rx)

int MtkWlan::secSendEapol(void *ctx, const uint8_t *f, size_t n, int protect) {
    return static_cast<MtkWlan *>(ctx)->txEapol(f, (uint32_t)n, protect != 0) ? 0 : -1;
}

int MtkWlan::secInstallPtk(void *ctx, const uint8_t tk[16]) {
    MtkWlan *self = static_cast<MtkWlan *>(ctx);
    memcpy(self->pendingTk, tk, 16);
    self->pendingTkSet = true;
    return 0;
}

int MtkWlan::secInstallGtk(void *ctx, int keyid, const uint8_t *gtk, size_t gtklen, const uint8_t rsc[8]) {
    MtkWlan *self = static_cast<MtkWlan *>(ctx);
    if (gtklen != 16 && gtklen != 32) return -1;
    memcpy(self->pendingGtk, gtk, gtklen);
    memcpy(self->pendingGtkRsc, rsc, 8);        // seeds the group replay counters at install time
    self->pendingGtkLen = (uint8_t)gtklen;
    self->pendingGtkId = (uint8_t)keyid;
    self->pendingGtkSet = true;
    return 0;
}

void MtkWlan::secRandom(void *, uint8_t *buf, size_t n) {
    read_random(buf, (u_int)n);
}

bool MtkWlan::secStartSae() {
    portOpen = ptkInstalled = false;
    const bool owe=wantOwe && saeBeacon.owe && oweKeysReady;
    if (!ifEnabled || tgtRfBand != MTK_RF_6G || !(owe || (wantSae && saeAuth.phase==MTK_SAE_ACCEPTED)) ||
        saeEpoch != att.epoch() || saeAttempt != att.attemptsStarted() ||
        !secSaeClearHardware()) return false;
    uint8_t nonce[32];
    secRandom(this, nonce, sizeof(nonce));
    const mtk_sae_key_ops ops = {this, secSendEapol, secSaeInstall, 1};
    // This station advertises mandatory PMF and BIP-CMAC-128. Its Association
    // Request does not advertise the optional beacon-protection capability.
    int rc;
    if (owe) {
        rc=mtk_owe_keys_begin(&saeKeys,tgtBssid,mac,owePmk,owePmkid,nonce,
                              saeBeacon.rsne,saeBeacon.rsneLen,saeBeacon.rsnxe,saeBeacon.rsnxeLen,0,&ops);
        mtk_zero(owePmk,sizeof(owePmk)); mtk_zero(owePmkid,sizeof(owePmkid)); oweKeysReady=false;
        setProperty("MtkSixOwe",rc ? "key session refused" : "waiting for four-way handshake");
    } else {
        rc=mtk_sae_keys_begin(&saeKeys,&saeAuth,nonce,saeBeacon.rsne,saeBeacon.rsneLen,
                              saeBeacon.rsnxe,saeBeacon.rsnxeLen,0,&ops);
    }
    if (!rc) saeKeys.rekey_random = secRandom;
    mtk_zero(nonce, sizeof(nonce));
    return rc == 0;
}

bool MtkWlan::secSaeClearHardware() {
    // Linux mt7925_mcu_sta_key_tlv(DISABLE_KEY) clears the record with add=0
    // and zero cipher, key ID and key length. A timed-out install may have
    // reached the firmware; remember that record until removal is confirmed.
    for (unsigned record = 0; record < 2; ++record) {
        const uint8_t bit = uint8_t(1u << record);
        if ((saeHwTouched & bit) && !writeStaKey(record == 0, 0, 0, nullptr, 0, false, saeHwPeer))
            saeHwTouched &= uint8_t(~bit);
    }
    return saeHwTouched == 0;
}

int MtkWlan::secSaeInstall(void *ctx, mtk_sae_key_kind kind, uint8_t id, const uint8_t *key, const uint8_t *rsc) {
    auto &d = *static_cast<MtkWlan *>(ctx);
    uint8_t peer[6];
    memcpy(peer, d.tgtBssid, sizeof(peer));
    const auto epoch = d.saeEpoch;
    const auto attempt = d.saeAttempt;
    // Firmware commands dispatch RX while waiting. Retain this association
    // through each response before updating key state or packet counters.
    const auto current = [&]() {
        return d.linkUp && (d.joinState == 4 || d.joinState == 5) && !d.deauthPending &&
               !d.disconnectPending && !d.switchPending && d.tgtRfBand == MTK_RF_6G &&
               epoch == d.saeEpoch && epoch == d.att.epoch() && attempt == d.saeAttempt &&
               attempt == d.att.attemptsStarted() && !memcmp(peer, d.tgtBssid, sizeof(peer));
    };
    if (!current()) return -1;
    bool pair = kind == MTK_SAE_TK;
    memcpy(d.saeHwPeer, peer, sizeof(peer));
    d.saeHwTouched |= pair ? 1 : 2;
    if (pair) {
        d.secCipher = CIPHER_CCMP;
        if ((!d.saeKeys.rekey && (d.bssInfo(true) || !current())) ||
            d.staKey(true, 0, key, 16, true) || !current()) return -1;
        d.resetRxAmsduKey(d.saeKeys.rekey);
        for (unsigned i = 0; i < 8; ++i) d.rxPn[i] = 0;
        d.saeMgmtPn = 0;
        d.ptkInstalled = true;
    } else {
        const uint8_t *gtk = nullptr, *igtk = nullptr;
        uint8_t fwId = 0;
        if (kind == MTK_SAE_GTK && id <= 3) {
            if (d.staKey(false, id, key, 16, true) || !current()) return -1;
            uint64_t pn = 0;
            for (int i = 5; i >= 0; --i) pn = pn << 8 | rsc[i];
            for (unsigned i = 8; i < 16; ++i) d.rxPn[i] = pn;
            d.gtkId = id;
            const unsigned mgmtId = d.saeKeys.active_id[MTK_SAE_IGTK];
            if (mgmtId >= 4 && mgmtId <= 5 && (d.saeKeys.slot_mask & (1u << mgmtId))) {
                gtk = key; fwId = id; igtk = d.saeKeys.slot_key[mgmtId];
            }
        } else if (kind == MTK_SAE_IGTK && (id == 4 || id == 5)) {
            fwId = d.saeKeys.active_id[MTK_SAE_GTK];
            if (fwId > 3 || !(d.saeKeys.slot_mask & (1u << fwId))) return -1;
            gtk = d.saeKeys.slot_key[fwId]; igtk = key;
        } else return -1;
        if (igtk) {
            uint8_t material[32];
            memcpy(material, gtk, 16);
            memcpy(material + 16, igtk, 16);
            const int rc = d.writeStaKey(false, fwId, 6 /* CONNAC3_CIPHER_BIP_CMAC_128 */, material, 32, true);
            mtk_zero(material, sizeof(material));
            if (rc || !current()) return -1;
        }
    }
    ++d.secInstalls;
    return 0;
}

void MtkWlan::secSaeService() {
    if (!ifEnabled || tgtRfBand != MTK_RF_6G || saeEpoch != att.epoch() || saeAttempt != att.attemptsStarted() ||
        switchPending || disconnectPending || deauthPending || !linkUp) return;
    const uint64_t now = ioNowMs();
    if (saeKeys.rekey && now - saeRekeyStartedMs >= 5000) {
        ++secInstallFails; joinFail(MTK_JOIN_KEY_INSTALL); return;
    }
    const bool released = saeM4.result == 1 && (!saeKeys.rekey || !heTxRefs.rf3PtkSlots);
    if (saeKeys.phase == MTK_SAE_KEYS_M4_TX && (released || saeM4.result < 0 || now - saeM4QueuedMs >= 500)) {
        saeProgramming = true;
        auto result = mtk_sae_keys_m4_released(&saeKeys, saeM4.mic, released);
        saeProgramming = false;
        saeM4.forget();
        if (result != MTK_SAE_KEY_DONE) { ++secInstallFails; joinFail(MTK_JOIN_KEY_INSTALL); return; }
    }
    while (eapolQTail != eapolQHead) {
        auto &e = eapolQ[eapolQTail];
        // All RX ingress paths verify the current peer/association before enqueue.
        saeProgramming = true;
        const bool wasRekey = saeKeys.rekey;
        // After PTK installation EAPOL input must also be authenticated at L2
        // before an M1 can start a new exchange on this association.
        auto result = (!ptkInstalled || e.protectedL2) ?
            mtk_sae_keys_rx(&saeKeys, tgtBssid, e.f, e.len) : MTK_SAE_KEY_IGNORE;
        if (!wasRekey && saeKeys.rekey) saeRekeyStartedMs = now;
        saeProgramming = false;
        mtk_zero(e.f, e.len);
        eapolQTail = uint8_t((eapolQTail + 1) % 4);
        if (result == MTK_SAE_KEY_INSTALL_FAILED) {
            ++secInstallFails; joinFail(MTK_JOIN_KEY_INSTALL); return;
        }
        // Discard malformed/unverified traffic. Local TX queue pressure is
        // recoverable on the AP's ordinary EAPOL retransmission.
    }
    if (joinState == 4 && saeKeys.phase == MTK_SAE_KEYS_READY && ptkInstalled &&
        (saeKeys.slot_mask & 0x0fu) && (saeKeys.slot_mask & 0x30u) &&
        !deauthPending && !switchPending && !disconnectPending) joinUp();
    if (portOpen && (saeKeys.phase == MTK_SAE_KEYS_READY || saeKeys.rekey)) secSaeQueryService();
}

bool MtkWlan::secSaePeer(uint32_t d1, uint32_t d3, bool group) const {
    const unsigned wcid = d1 & 0xfffu;
    const bool unicast = ((d3 >> 16) & 3u) == 1;
    return ifEnabled && tgtRfBand == MTK_RF_6G && (wantSae || (wantOwe && saeBeacon.owe)) && !switchPending && !disconnectPending && !deauthPending &&
           saeEpoch == att.epoch() && saeAttempt == att.attemptsStarted() && tgtCh != 0 &&
           mtkSixRxPrimary(uint8_t(d3 >> 8)) == tgtCh && unicast != group &&
           (wcid == 1 || (group && wcid == 19));
}

bool MtkWlan::secSaeMgmt(const uint8_t *f, uint32_t n, uint32_t d1, uint32_t d2, uint32_t d3,
                         bool decrypted, bool hasPn, uint64_t pn) {
    const bool leave = f[0] == 0xa0 || f[0] == 0xc0;
    const bool action = (f[0] >> 4) == 13;
    if (!leave && !action && (f[0] >> 4) != 10 && (f[0] >> 4) != 12) return false;
    // All locally handled robust management (leave, BA, SA Query) passes this
    // gate. Other Action categories have no consumer on the station path.
    const bool group = f[4] & 1;
    if (n < 26 || (!leave && f[0] != 0xd0) || (f[1] & 0x87) || (f[22] & 15) || (d2 & (1u << 27)) ||
        (saeKeys.phase != MTK_SAE_KEYS_READY && !saeKeys.rekey) || !ptkInstalled || !portOpen || saeProgramming ||
        !secSaePeer(d1, d3, group) || (!group && memcmp(f + 4, mac, 6)) ||
        memcmp(f + 10, tgtBssid, 6) || memcmp(f + 16, tgtBssid, 6)) return true;
    if (action && f[24] != 3 && f[24] != 8) return true;
    if (group) {
        if ((action && f[24] == 8) || !mtk_sae_group_mgmt_ok(&saeKeys, f, n)) return true;
    } else {
        const bool protect = (f[1] & 0x40) != 0;
        const uint16_t reason = uint16_t(f[24] | (unsigned(f[25]) << 8));
        if (!protect) {
            if (leave && (reason == 6 || reason == 7) && !(d1 & (3u << 23)) &&
                ((d2 >> 16) & 31u) == 0) saeQuery.begin(ioNowMs());
            return true;
        }
        if (!decrypted || ((d2 >> 16) & 31u) != 4 || ((d1 >> 21) & 3u) || !hasPn || pn <= saeMgmtPn) return true;
        saeMgmtPn = pn;
    }
    if (leave) {
        deauthPendingReason = uint16_t(f[24] | (unsigned(f[25]) << 8));
        lastDeauth = (uint32_t(f[0] >> 4) << 16) | deauthPendingReason;
        ++deauths;
        deauthPendingObserved = true;
        linkLost();
    } else if (!group && f[24] == 8 && n >= 28) {
        saeQuery.received(f[25], uint16_t(f[26] | (unsigned(f[27]) << 8)));
    } else if (!group && f[24] == 3 && n >= 28) {
        ++rxActionSeen; ++rxBaQueued;
        baQueue(f, n);
    }
    return true;
}

bool MtkWlan::secSaeSendQuery(uint8_t action, uint16_t id) {
    uint8_t f[28];
    mgmtHeader(f, 0xd0);
    f[1] = 0x40;
    f[24] = 8;
    f[25] = action;
    f[26] = uint8_t(id); f[27] = uint8_t(id >> 8);
    return txMgmt(f, sizeof(f), 13);
}

void MtkWlan::secSaeQueryService() {
    const uint64_t now = ioNowMs();
    if (saeQuery.expire(now)) {
        saeQuery = {};
        joinTeardown(2);   // previous authentication no longer valid
        return;
    }
    if (saeQuery.respond && secSaeSendQuery(1, saeQuery.response)) saeQuery.respond = false;
    if (saeQuery.due(now)) {
        uint8_t random[2];
        secRandom(this, random, sizeof(random));
        uint16_t id = uint16_t(random[0] | (unsigned(random[1]) << 8));
        if (secSaeSendQuery(0, id)) saeQuery.sentRequest(id, now);
        else saeQuery.next = now + MtkSaeQuery::retryMs;
    }
}
