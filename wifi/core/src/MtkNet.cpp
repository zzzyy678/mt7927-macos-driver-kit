// <wtl> project: mtkwlan | file: src/MtkNet.cpp | author: watchthelight </wtl>
// SPDX-License-Identifier: ISC
// W6: data path over the BSS joined in W5 (the Ethernet front end itself is MtkWlanEth.cpp from 0.8.0).
// TX: Ethernet -> 802.11 data (ToDS, non-QoS, LLC/SNAP) on TX ring 0 in CT mode; TXD per
//   mt7925_mac_write_txwi / _80211 and hw txp per mt76_connac_write_hw_txp. The token is the slot
//   index, released by the firmware's TXRX_NOTIFY (mt7925_mac_tx_free).
// RX: RXD groups and header pad per mt7925_mac_fill_rx, then 802.11 (FromDS) -> Ethernet. RX header
//   translation stays off (STA_REC_HDR_TRANS dis_rx_hdr_tran), but a translated frame is accepted too.
// All of the above from Linux mt76 v6.18 (Copyright (C) 2023 MediaTek Inc., ISC).
// A 1 ms work-loop timer polls both RX rings, runs the scan / join / security machines, sends a null-data
// keepalive when idle. Counters are published as MtkW6* properties once a second.
// 0.5.1: at most TX_INFLIGHT_MAX data frames wait in the firmware and the output queue holds 64, so
// a full upload no longer builds a second of queue (measured: 1215 ms loaded latency at 9.6 Mb/s).
// 0.6.0 (W8): QoS data and firmware rate control after an HT/VHT association; ADDBA requests are declined
// (status 37), so there is no aggregation yet and no RX reordering is needed.
// 0.6.1: every 64th unicast data frame asks for a TX status record (rate, power, tries, ACK errors);
// TX-free headers add attempt counts. Published as MtkW9* to find why upload stays near 9 Mb/s.
// 0.8.0 (W0): the IONetworkController half moved to MtkWlanEth. This file keeps the 802.11 side and serves
// the ops table (MtkCoreApi.h): txEthernet is the old outputPacket body, received frames go to the
// front end's rx / rx_flush, link changes to its link callback, a cleared TX stall to tx_space. All of
// them run on the core work loop gate (tick, or the front end's gated output queue / command gate).
// 0.9.0 (W1/W2): the RX path only classifies, queues and delivers (a deauth sets deauthPending, EAPOL goes to
// the supplicant queue, block-ack actions to baQueue); it never issues a firmware command. Data is gated by the
// port: nothing but EAPOL passes before the keys are installed on a WPA2 network. Protected frames must have been
// decrypted by the hardware with the expected cipher (RXD2 SEC_MODE), plaintext data on a WPA2 association is
// dropped. TX sets FC Protected and TXD3 PROTECT_FRAME once the PTK is installed; the firmware adds the CCMP
// header and PN. The ops table v2 adds scan / results / join / disconnect / status for a native front end.

#include "MtkWlan.hpp"
#include "MtkIdlePower.hpp"
#include "MtkHeLadder.hpp"
#include "MtkDhcpBootstrap.hpp"
#include "MtkIpHome.hpp"
#include "MtkSaeHome.hpp"
#include "MtkRate.hpp"
#include "MtkCrypto.h"
#include <kern/clock.h>

// The HE rate table names the PHY types without MtkCoreApi.h (which needs kernel types); keep the two
// enumerations equal or the ops ABI would report the wrong phy.
static_assert((int)mtkrate::PHY_LEGACY == (int)MTK_PHY_LEGACY, "MtkRate.hpp PHY_LEGACY");
static_assert((int)mtkrate::PHY_HT == (int)MTK_PHY_HT, "MtkRate.hpp PHY_HT");
static_assert((int)mtkrate::PHY_VHT == (int)MTK_PHY_VHT, "MtkRate.hpp PHY_VHT");
static_assert((int)mtkrate::PHY_HE == (int)MTK_PHY_HE, "MtkRate.hpp PHY_HE");
static_assert((int)mtkrate::PHY_EHT == (int)MTK_PHY_EHT, "MtkRate.hpp PHY_EHT");

namespace {
constexpr uint16_t AP_WCID = 1;                  // same as MtkJoin.cpp
constexpr uint8_t LMAC_AC_BE = 1;
constexpr uint8_t RATE_IDX_OFDM6 = 18, RATE_IDX_OFDM12 = 20, RATE_IDX_OFDM24 = 22;
constexpr uint32_t DMA_CTL_LAST_SEC0 = 1u << 30;
// d243: restore the 1 ms tick. Every tick-based time constant in this file was written for TICK_US=1000
// (the d68/takeover generations both used 1000 and the comments still say so); with 100 us the link supervisor
// threshold, the front-end fallback/claim windows, BSS aging, the RX reorder timeout, the park-restore watch and
// every join backoff all fire 10x too fast, which churns the firmware's ROC/scan/join state machine.
constexpr uint32_t TICK_US = 1000;
constexpr int MTK_RELOAD_PENDING = 0x7fffffff;
constexpr uint32_t MT_RFCR0 = 0x820e5000, MT_RFCR1 = 0x820f5000;   // d154: RFCR -- the firmware re-asserts its
                                                                    // drop-heavy default during BSS setup, so the
                                                                    // driver re-asserts the reference value below   // d140: the firmware never raises data-plane interrupts (MtkW2IntDataDrain stayed 0),
// so ring draining is pure polling. 1 ms polling locked the completion path into a 1 ms/2 ms beat that halved
// throughput; 100 us makes the drain follow the firmware's own completion cadence (Linux NAPI-equivalent).
constexpr uint32_t TX_LOST_TICKS = 500;
constexpr uint64_t LINK_SPEED = 54000000ULL;    // what en1 reports while associated (0.5.0 on)
constexpr uint32_t REJOIN_DELAY_TICKS = 500;

inline uint32_t le32(const uint8_t *p) { return (uint32_t)p[3] << 24 | (uint32_t)p[2] << 16 | (uint32_t)p[1] << 8 | p[0]; }
inline uint16_t le16(const uint8_t *p) { return (uint16_t)(p[1] << 8 | p[0]); }
inline void put16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
inline void put32(uint8_t *p, uint32_t v) { for (int i = 0; i < 4; i++) p[i] = (uint8_t)(v >> (8 * i)); }

const uint8_t kSnap[6] = {0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00};
const uint8_t kBridgeTunnel[6] = {0xaa, 0xaa, 0x03, 0x00, 0x00, 0xf8};
} // namespace

// ---------------------------------------------------------------- TX ring 0

void MtkWlan::setTxInflightCap(bool ba, uint32_t value) {
    // The existing API maps an explicit zero to 128 (BA) or 32 (non-BA).
    const uint32_t cap = value ? (value < 8 ? 8 : value) : (ba ? 128 : 32);
    if (ba) { txCapBa = cap; txCapBaExplicit = true; }
    else { txCapNoBa = cap; txCapNoBaExplicit = true; }
}

// Firmware may own the TID-0 agreement even when the host BA state is idle.
uint32_t MtkWlan::effectiveTxInflightCap() const {
    const bool hostBa = txBaState == 2;
    const uint32_t configured = hostBa ? txCapBa : txCapNoBa;
    const bool explicitCap = hostBa ? txCapBaExplicit : txCapNoBaExplicit;
    if (explicitCap || !isMt7927 || tgtRfBand != MTK_RF_6G || !ehtActive || !he160Active ||
        chBw != 3 || !txAmsduGrant.tid0 || (txBaState != 0 && !hostBa) ||
        fwDead || reloadInProgress || txData.n <= 256 || !sixTxBaReady()) return configured;
    return 256;
}

bool MtkWlan::txAmsduGrantSuppressEligible() const {
    return isMt7927 && tgtRfBand == MTK_RF_6G && ehtActive && he160Active && chBw == 3 && apNss == 2 &&
           txAmsduGrant.armed && txAmsduGrant.tid0 && txBaOn && staBaOffloadOn && baAmpduOn &&
           joinState == 5 && linkUp && portOpen && ptkInstalled && secCipher == 4 && sixTxBaReady() &&
           !fwDead && !reloadInProgress && !switchPending && !disconnectPending && !deauthPending;
}

// The head slot can be filled when the device has fetched every descriptor but one, fewer than
// TX_INFLIGHT_MAX frames wait for a TX-free, and the firmware has released the slot's token
// (or TX_LOST_TICKS passed without a release). force (management frames) skips the in-flight cap.
bool MtkWlan::txSlotReady(bool force) {
    // Once the protected M4 is queued, drain the old PTK before allowing
    // any new frames onto the hardware ring. The security tick owns the switch.
    if (saeKeys.rekey && saeKeys.phase == MTK_SAE_KEYS_M4_TX) return false;
    if (tgtRfBand == MTK_RF_6G && (!sixPowerVerified || !sixRadioReady())) return false;
    uint16_t next = (uint16_t)((txData.head + 1) % txData.n);
    // Reuse this already-required DMA-index read for TX flight evidence. No
    // additional MMIO/timestamp/lock/allocation and no tick-side read.
    const uint16_t dmaTail = (uint16_t)(rawRead(txData.regs + 12) & 0xffff);
    if (rxFlight.w.active) {
        const bool busy = txData.head < txData.n && txData.n <= MTK_TX_RING_SLOTS && txBusy[txData.head];
        rxFlight.txObserve(ticks, txData.n, txData.head, dmaTail, busy, txInFlight);
    }
    if (next == dmaTail) { txRingFull++; return false; }
    // Below the configured threshold no eligibility calculation is needed.
    const uint32_t configured = txBaState == 2 ? txCapBa : txCapNoBa;
    if (!force && txInFlight >= configured && txInFlight >= effectiveTxInflightCap()) {
        ++txCapped;
        return false;
    }
    uint16_t s = txData.head;
    if (txBusy[s]) {
        if (!force && ticks - txBusyAt[s] < TX_LOST_TICKS) return false;
#if defined(KERNEL) || defined(MTK_GATEWAY_ECHO_HOST)
        if (saeM4.wire(s) == s) gatewayEcho.retire(s, gatewayEcho.pending(s) ? ioNowMs() : 0);
#endif
        txRelease(s);
        txLostFree++;
    }
    return true;
}

void MtkWlan::txRelease(uint16_t slot) {
    if (!txBusy[slot]) return;
    saeM4.retire(slot);
    txBusy[slot] = false;
    if (txInFlight) txInFlight--;
}

// Tokens the firmware never released (lost TX-free) stop counting as in flight
void MtkWlan::txSweep() {
    for (uint16_t i = 0; i < txData.n; i++)
        if (txBusy[i] && ticks - txBusyAt[i] >= TX_LOST_TICKS) {
#if defined(KERNEL) || defined(MTK_GATEWAY_ECHO_HOST)
            if (saeM4.wire(i) == i) gatewayEcho.retire(i, gatewayEcho.pending(i) ? ioNowMs() : 0);
#endif
            txRelease(i);
            txLostFree++;
        }
}

// TXD + hw txp for the frame already at slot + 128, then kick ring 0
// rate 0 = no FIXED_RATE (firmware rate control from STA_REC_RA); protect = TXD3 PROTECT_FRAME (hardware CCMP
// with the installed key, the frame carries FC Protected)
void MtkWlan::txQueue(uint32_t flen, uint8_t qIdx, uint8_t ftype, uint8_t stype, uint8_t rate, bool mcast, bool status,
                      uint32_t hdrLen, uint8_t tid, bool protect, uint8_t txClass, uint16_t seq, bool allowAutoRate) {
    uint16_t slot = txData.head;
    uint8_t *w = txData.bufs.va + slot * txData.bufSize;
    uint32_t pa = txData.bufs.iova + slot * txData.bufSize;
    bzero(w, 128);
    uint32_t dhcpXid = 0;
    const uint8_t dhcpType = isMt7927 && tgtCh > 14 && portOpen && protect && ftype == 2 && (stype == 0 || stype == 8)
        ? mtkDhcpBootstrap(w + 128, flen, hdrLen, dhcpXid) : 0;
    const bool basicDhcp = dhcpType && dhcpBootstrapBasic;
    if (basicDhcp) rate = RATE_IDX_OFDM6;
    // d291 (win-power-base-re A/B-3): the Windows AsicConnac3xXmitWriteTxD writes TXD0[22:16] = 0x17
    // (23 dBm default) or a host-computed value; this driver left the field 0, and the data frames'
    // TX_DONE reports tx_pwr = 0x80 (efuse-default sentinel). The per-frame TXD power field is the last
    // unset piece of the powers chain. A/B with mtktxdpwr (0 = old).
    // d346: Windows' live TXD writer puts the Ethernet-type offset here (23 for non-QoS, 25 for QoS frames,
    // win-tx-header-ext-re.md §3.2) while this driver writes the per-frame power (d291). Both interpretations
    // read 0x17 for a non-QoS frame, so an A/B is the only way to tell which the MT6639 firmware consumes.
    const uint32_t txd0Eto = txdEtoMode ? (ftype == 2 ? 25u : 23u) : (uint32_t)txdPwr;
    put32(w + 0, (flen + 32) | ((txd0Eto & 0x7f) << 16) | ((uint32_t)qIdx << 25));   // TX_BYTES, PWR/ETO, PKT_FMT CT, Q_IDX
    put32(w + 4, AP_WCID | (2u << 14) | ((hdrLen / 2) << 16) | ((uint32_t)(tid & 0xf) << 21) |
                 ((uint32_t)txBand() << 12) |                                  // TGID (bits 13:12): band 1 for a 5 GHz link
                 (rate ? 1u << 31 : 0));                                       // WLAN_IDX, HDR 802.11, HDR_INFO, TID, FIXED_RATE
    // d307: MT_TXD2_OWN_MAC_MAP (BIT 8). Windows live TXD writer sets it for chip {0x6639,0x738,0x7927}
    // (BIT 9 = OWN_MAC_MAP_V2 for 0x7925/0x717); Linux never sets it. Without it the firmware has no
    // own-MAC map for the frame, which is a plausible reason for silently dropping every data frame.
    put32(w + 8, ((uint32_t)ftype << 4) | stype | (txd2OwnMacMap ? (1u << 8) : 0) |
                 ((txd2Pad && ftype == 2) ? (1u << 10) : 0));   // d346: HDR_PAD (Windows sets it on QoS frames)
    hotDiag.txD2Bits(txd2OwnMacMap ? 1u << 8 : 0);
    // PID 4 identifies only locally submitted ADDBA requests; PID 3 remains the ordinary status path.
    const bool baRequest = ftype == 0 && stype == 13 && tid == 2 && flen >= 33 && w[128+24] == 3 && w[128+25] == 0;
    // Preserve d348's all-data HOST requests by default. Current mt76 uses PID 1 = NO_SKB,
    // FIRST = 3, and requests HOST only for tracked PIDs; the old Linux-parity comment was wrong.
    // Opt-in experiment: clear only HOST on unsampled payload data (not Null/PM or management).
    // PID, explicit status requests, BA/AMSDU, rate and sequence policy remain unchanged. This is
    // a descriptor experiment, not proof of firmware compatibility or a fix for #112/80 MHz.
    bool requestHost = status || (ftype == 2 && !(txStatusSampleOnly && (stype == 0 || stype == 8)));
    uint32_t v6 = (1u << 2) | (1u << 4) | (1u << 3) | ((uint32_t)rate << 16);    // DAS, MSDU_CNT 1, DIS_MAT, TX_RATE
    // d131: the probe word's high half is a 14-bit fixed-rate word (reference layout: mode 9:6, idx 5:0,
    // nss 12:10) written into TXD6 bits 16..29 with TXD1 FIXED_RATE and TXD3 BA_DISABLE, exactly like the
    // reference driver's fixed-rate path (its HT ladder 0x487 = HT MCS7 2SS). Low half replaces the low
    // TXD6 control bits. Unencrypted data (EAPOL) is never probed.
    bool fixedRateWord = false;
    if (!basicDhcp && txd6Override != 0xffffffff && ftype == 2 && protect && (!heLadderOn || allowAutoRate)) {
        v6 = txd6Override & 0xffff;
        // d181: TXD6 also carries the transmit bandwidth (MT_TXD6_BW 24:22 + MT_TXD6_FIXED_BW 25, connac3). Without
        // them the fixed-rate frames left the chip as 20 MHz PPDUs (the AP decoded 103.2 Mb/s HE-MCS4 for a link
        // that is 80 MHz wide, and our own TXS reported bw 0), which alone costs 4x. Carry the negotiated width.
        if ((txd6Override & 0x3ff0000u) && !speHintOnly) { v6 |= txd6Override & 0x3ff0000u; fixedRateWord = true; }   // TX_RATE 21:16, BW 24:22, FIXED_BW 25; hint mode leaves FIXED_RATE clear
    }
    put32(w + 4, AP_WCID | (2u << 14) | ((hdrLen / 2) << 16) | ((uint32_t)(tid & 0xf) << 21) |
                 ((uint32_t)txBand() << 12) |                                  // TGID (bits 13:12): band 1 for a 5 GHz link
                 ((rate || fixedRateWord) ? 1u << 31 : 0));                    // WLAN_IDX, HDR 802.11, HDR_INFO, TID, FIXED_RATE
    // mt7925_mac_write_txwi sets BA_DISABLE whenever TXD1.FIXED_RATE is set.
    // An SPE table slot selects a fixed rate through TXD6 just like a basic-rate slot.
    const bool allowAggregation = !status && !rate && !fixedRateWord;
    const uint32_t remainingTxCount = txd3Rtc ? 30u : 15u;
    uint32_t txd3 = (remainingTxCount << 11) | (mcast ? 1u << 4 : 0) | (allowAggregation ? 0 : 1u << 28) |
                    (protect ? 1u << 1 : 0);
    if (allowAggregation && amsduOn && ftype == 2 && !mcast && protect && !(seq != 0xffff && txSeqSnValid))
        txd3 |= 1u << 5;  // HW_AMSDU
    if (allowAggregation && protect && !mcast && ftype == 2 && stype == 8 && tid == 0 && hdrLen == 26 &&
        !(seq != 0xffff && txSeqSnValid) && linkUp && portOpen && ptkInstalled && secCipher == 4 /* CCMP */ &&
        !deauthPending &&
        txAmsduGrant.payload(w + 128, flen, tgtBssid, mac)) {
        if (txAmsduGrant.suppressHwAmsdu) {
            const uint32_t nowMs = uint32_t(ioNowMs());
            const bool eligible = txAmsduGrantSuppressEligible();
            txd3 = txAmsduGrant.grantedTxd3(txd3, eligible, nowMs);
            if (!(txd3 & (1u << 5))) txAmsduGrant.noteSuppressedHwAmsduFrame();
        } else {
            txd3 |= 1u << 5;
        }
        // 5275 selects HW_AMSDU or TX_STATUS_HOST on normal BA data. TX-free
        // tokens still complete all MSDUs; sampled PID3 uses its existing path.
        requestHost = false;
        ++txAmsduGrant.queued;
    }
    // d216: MT_TXD3_SN_VALID (31) + SEQ (27:16) make the card use the host sequence carried in the frame
    // header instead of its own counter, so the originator BA window can start where the driver says.
    if (seq != 0xffff && txSeqSnValid) txd3 |= ((uint32_t)(seq & 0xfff) << 16) | (1u << 31);
    const bool wakeNull = MtkScanWake::explicitFrame(txClass, ftype, stype, hdrLen, flen, w[128], w[129], scanWake.pid);
    if (wakeNull) txd3 |= 1u << 29; // CONNAC3X_TX_DESC_POWER_MANAGEMENT_CONTROL: take FC.PM from the supplied header
    put32(w + 12, txd3);
    unsigned pid=wakeNull ? scanWake.pid : (baRequest ? 4u : (status ? 3u : 1u));
    const bool openAuth=ftype==0 && stype==11 && status && joinState==2 &&
                        (tgtRfBand==MTK_RF_5G || (tgtRfBand==MTK_RF_6G && wantOwe)) &&
                        MtkAuthAir::openRequest(w+128,flen,mac,tgtBssid);
    const unsigned authPid=openAuth ? authAir.reserve(att.epoch(),att.attemptsStarted(),tgtRfBand,tgtCh,tgtBssid) : 0;
    if (authPid) pid=authPid;
    put32(w + 20,(status || ftype==2) ? pid | (requestHost ? (1u<<10) : 0) : 0);
    put32(w + 24, v6);
    if (openAuth) {
        char line[208];
        snprintf(line,sizeof(line),"epoch %u attempt %u band %u ch %u pid %u slot %u peer %02x:%02x:%02x:%02x:%02x:%02x TXD %08x %08x %08x %08x %08x %08x",
                 att.epoch(),att.attemptsStarted(),tgtRfBand,tgtCh,authPid,slot,
                 tgtBssid[0],tgtBssid[1],tgtBssid[2],tgtBssid[3],tgtBssid[4],tgtBssid[5],
                 le32(w),le32(w+4),le32(w+8),le32(w+12),le32(w+20),le32(w+24));
        setProperty(tgtRfBand==MTK_RF_6G ? "MtkSixAuthTx" : "MtkFiveAuthTx",line);
    }
    put16(w + 32, (uint16_t)(saeM4.wire(slot) | 0x8000));                                     // txp.msdu_id[0] = token | VALID
    put32(w + 40, pa + 128);                                                      // txp.ptr[0].buf0
    put16(w + 44, (uint16_t)(flen | 0x8000));                                     // len0 | LAST
    // d308: capture the first frames' TXD/TXP/MAC header for an offline field-by-field comparison with the
    // Windows live-path TXD spec (mt7927-win/analysis/win-tx-header-ext-re.md §3.2).
    if (portOpen && !txDumpMc && txdDumpN < 6 && ftype == 2) {   // d312: unicast only (txFrame sets txDumpMc from the Ethernet DA)
        char key[32], val[160];
        for (int d = 0; d < 8; d++) {
            snprintf(key, sizeof(key), "MtkTxDDump%d_%u", txdDumpN, d);
            snprintf(val, sizeof(val), "%08x", w[d * 4] | (w[d * 4 + 1] << 8) | (w[d * 4 + 2] << 16) | ((uint32_t)w[d * 4 + 3] << 24));
            setProperty(key, val);
        }
        for (int d = 0; d < 8; d++) {
            snprintf(key, sizeof(key), "MtkTxpDump%d_%u", txdDumpN, d);
            snprintf(val, sizeof(val), "%08x", w[32 + d * 4] | (w[32 + d * 4 + 1] << 8) | (w[32 + d * 4 + 2] << 16) | ((uint32_t)w[32 + d * 4 + 3] << 24));
            setProperty(key, val);
        }
        snprintf(key, sizeof(key), "MtkTxDFrame%u", txdDumpN);
        snprintf(val, sizeof(val), "%02x%02x%02x%02x %02x%02x%02x%02x %02x%02x%02x%02x %02x%02x%02x%02x",
                 w[128], w[129], w[130], w[131], w[132], w[133], w[134], w[135],
                 w[136], w[137], w[138], w[139], w[140], w[141], w[142], w[143]);
        setProperty(key, val);
        snprintf(key, sizeof(key), "MtkTxDMeta%u", txdDumpN);
        snprintf(val, sizeof(val), "len %u q %u band %u tid %u hdrLen %u protect %d status %d ftype %u stype %u",
                 flen, qIdx, txBand(), tid, hdrLen, protect ? 1 : 0, status ? 1 : 0, ftype, stype);
        setProperty(key, val);
        txdDumpN++;
        setNum("MtkTxDDumps", txdDumpN);
    }
    txData.bufs.toDevice();
    volatile uint32_t *d = desc(txData, slot);
    d[0] = pa;
    d[2] = 0;
    d[3] = 0;
    d[1] = (64u << 16) | DMA_CTL_LAST_SEC0;                                       // SD_LEN0 = TXD + txp
    // A dedicated M4 token has its own lifetime, independent of the ring slot.
    // A recycled ordinary token can also receive the previous owner's late status.
    linkTx.eligible[slot] = txClass == 0 && ftype == 2 && portOpen && linkUp &&
                            saeM4.wire(slot) == slot && !heTxRefs.tokens[slot].pending;
    if (saeM4.wire(slot) == slot)
        heTxRefs.queued(slot, (rate || fixedRateWord) && ((v6 >> 16) & 0x3f) == 26, tgtRfBand == MTK_RF_6G && protect);
    txBusy[slot] = true;
    txBusyAt[slot] = ticks;
    txInFlight++;
    txQueued++;
    if (txInFlight > txInFlightPeak) txInFlightPeak = txInFlight;
    txData.head = (uint16_t)((slot + 1) % txData.n);
    txSlotClass[slot] = txClass;                 // d165: class for the failing-batch attribution
    txObserve.queue(w); // inspect actual TXD, before the unchanged doorbell; no device/ACK claim
#if defined(KERNEL) || defined(MTK_GATEWAY_ECHO_HOST)
    uint16_t echoId = 0;
    uint8_t echoSeq = 0;
    const bool echo = tgtRfBand == MTK_RF_2G && tgtCh == 11 && joinState == 5 && portOpen && protect &&
                      ftype == 2 && txClass == 0 && saeM4.wire(slot) == slot &&
                      gatewayEcho.matches(w + 128, flen, hdrLen, mac, echoId, echoSeq);
    decltype(gatewayEcho)::Descriptor echoTxd;
    if (echo) echoTxd = {le32(w), le32(w + 4), le32(w + 8), le32(w + 12), le32(w + 20), le32(w + 24)};
#endif
    rawWrite(txData.regs + 8, txData.head);
#if defined(KERNEL) || defined(MTK_GATEWAY_ECHO_HOST)
    if (echo) gatewayEcho.submit(echoId, echoSeq, slot, ioNowMs(), att.epoch(), att.attemptsStarted(), &echoTxd);
#endif
    if (dhcpType) {
        if (!dhcpBootstrapQueued) {
            dhcpFirstType = dhcpType;
            dhcpFirstXid = dhcpXid;
            dhcpFirstTxd1 = le32(w + 4);
            dhcpFirstTxd3 = le32(w + 12);
            dhcpFirstTxd6 = le32(w + 24);
        }
        ++dhcpBootstrapQueued;
        if (basicDhcp) ++dhcpBootstrapForced;
    }
    lastTxTick = ticks;
}

// Management frame (auth / assoc / deauth / block ack) at 6 Mb/s with TX status, waits until the device fetched it
bool MtkWlan::txMgmt(const uint8_t *frame, uint32_t len, uint8_t subtype, uint8_t qIdx, uint8_t tid) {
    if (len > 1900 || len < 24) return false;
    const bool traceAuth=joinState==2 && subtype==11 &&
                         (tgtRfBand==MTK_RF_5G || (tgtRfBand==MTK_RF_6G && wantOwe)) &&
                         MtkAuthAir::openRequest(frame,len,mac,tgtBssid);
    const auto receipt=[&](const char *stage,unsigned pid) {
        if (traceAuth) {
            char line[116];
            snprintf(line,sizeof(line),"epoch %u attempt %u ch %u pid %u %s",
                     att.epoch(),att.attemptsStarted(),tgtCh,pid,stage);
            setProperty(tgtRfBand==MTK_RF_6G ? "MtkSixAuthDma" : "MtkFiveAuthDma",line);
        }
    };
    if (!txSlotReady(true)) { receipt("no slot or RF3 power not ready",0); return false; }                              // ring full: do not overwrite the head slot
    uint8_t *out = txData.bufs.va + txData.head * txData.bufSize + 128;
    memcpy(out, frame, len);
    if (tgtRfBand == MTK_RF_6G && ptkInstalled && linkUp &&
        (subtype == 10 || subtype == 12 || (subtype == 13 && len >= 26 && (out[24] == 3 || out[24] == 8))) &&
        !memcmp(out + 4, tgtBssid, 6) && !memcmp(out + 10, mac, 6) && !memcmp(out + 16, tgtBssid, 6))
        out[1] |= 0x40;
    txQueue(len, qIdx, 0, subtype, RATE_IDX_OFDM6, false, true, 24, tid, (out[1] & 0x40) != 0, 1);
    const unsigned pid=traceAuth ? (le32(out-128+20)&255) : 0;
    for (int t = 0; t < 2000; t++) {
        if ((rawRead(txData.regs + 12) & 0xffff) == txData.head) {
            receipt("DMA fetched",pid); return true;
        }
        IODelay(100);
    }
    receipt("DMA fetch timeout",pid);
    return false;
}

// 0.13.2d28: Null data (type data, subtype no-data, 24 bytes, no payload, unencrypted) to the AP we are associated
// with, carrying the 802.11 power-management bit. A ROC window takes the radio off the AP channel, so the donor driver
// (Dino-VN/MtkWireless MtkMwx.cpp:9217 mwx_awdl_infra_pm) first tells the AP PM=1, waits 2 ms and only then asks for
// the ROC, and sends PM=0 when the window ends. Same ring / TXD / hw txp as keepalive(); this only submits the frame.
// tgtBssid is only valid while associated, so both failures are refused here instead of sending an addressless frame.
int MtkWlan::txNullData(bool pmBit, uint8_t txClass) {
    if (!linkUp) return -1;
    bool haveBssid = false;
    for (int i = 0; i < 6; i++)
        if (tgtBssid[i]) { haveBssid = true; break; }
    if (!haveBssid) return -1;
    if (!txSlotReady(false)) return -2;             // ring full: reported to the caller, never overwritten
    uint8_t *f = txData.bufs.va + txData.head * txData.bufSize + 128;
    bzero(f, 24);                                   // duration and sequence control stay zero
    f[0] = 0x48;                                    // version 0, type data, subtype null (no payload)
    f[1] = (uint8_t)(0x01 | (pmBit ? 0x10 : 0));    // ToDS, power management
    memcpy(f + 4, tgtBssid, 6);                     // addr1 = BSSID
    memcpy(f + 10, mac, 6);                         // addr2 = our MAC
    memcpy(f + 16, tgtBssid, 6);                    // addr3 = BSSID
    txQueue(24, LMAC_AC_BE, 2, 4, RATE_IDX_OFDM12, false, txClass == MtkScanWake::frameClass, 24, 0, false, txClass);
    return 0;
}

// mt7925_mac_tx_free: release the tokens (slot indexes) listed in a TXRX_NOTIFY packet
void MtkWlan::txFree(const uint8_t *p, uint32_t len) {
    txFreeEvents++;
    if (len < 8 || ((le32(p + 4) >> 16) & 0xf) < 4) { txFreeBadVer++; return; }
    uint32_t total = (le32(p) >> 16) & 0x3ff, count = 0;
    bool batchFailed = false, haveStatus = false;
    MtkLinkTxGroup linkGroup;
#if defined(KERNEL) || defined(MTK_GATEWAY_ECHO_HOST)
    bool echoPair = false;
    int echoBatch = -1, echoAttempts = -1;
#endif
    for (uint32_t o = 8; o + 4 <= len && count < total; o += 4) {
        uint32_t info = le32(p + o);
#if defined(KERNEL) || defined(MTK_GATEWAY_ECHO_HOST)
        if (info & (1u << 31)) {
            echoPair = ((info >> 12) & 0xfff) == AP_WCID;
            echoBatch = echoAttempts = -1;
        } else if (info & (1u << 30)) {
            echoBatch = echoPair ? int((info >> 28) & 3) : -1;
            echoAttempts = echoPair ? int((info >> 24) & 15) : -1;
        }
#endif
        if (info & (1u << 31)) {
            linkGroup.pair(((info >> 12) & 0xfff) == AP_WCID);
            haveStatus = false; batchFailed = false; continue;
        }
        if (info & (1u << 30)) {                                  // header: tx count / status
            haveStatus = true;
            batchFailed = ((info >> 28) & 3) != 0;
            linkGroup.header(batchFailed);
            linkGroup.observe(info);
            if (batchFailed) { txFailed++; tfStatErr++; tfFailBatch = 16; }
            tfHeaders++;
            tfAttempts += (info >> 24) & 0xf;
            continue;
        }
        for (int i = 0; i < 2 && count < total; i++) {
            uint32_t id = (info >> (15 * i)) & 0x7fff;
            if (id == 0x7fff) continue;
            count++;
            if (id >= MtkSaeM4Tx::base && id < MtkSaeM4Tx::base + MtkSaeM4Tx::count) {
                int released = saeM4.receipt(id, haveStatus && !batchFailed);
                if (released < 0) continue;
                id = unsigned(released);
                if (id >= txData.n || !txBusy[id]) { saeM4.result = -1; continue; }
            } else {
                if (id >= txData.n) continue;
                if (tgtRfBand==MTK_RF_2G && joinState==5 && linkUp && portOpen && txBusy[id])
                    linkTx.observeTwo(id,linkGroup);
                // A header may cover several tokens. Consume the first eligible
                // AP data slot only, before released() clears the pending bit.
                if (linkGroup.failed && linkGroup.pending && tgtRfBand == MTK_RF_6G &&
                    joinState == 5 && linkUp && portOpen && txBusy[id] && linkTx.eligible[id]) {
                    const uint8_t flags = unsigned(rocHeld) | (unsigned(scanRunning) << 1) |
                        (unsigned(joinRocPending) << 2) | (unsigned(awdlRocHeld) << 3) |
                        (unsigned(homeRenew.waiting()) << 4) | (unsigned(joinParkGrant.granted) << 5);
                    linkTx.observeSix(id, linkGroup, linkTx.sixFirst.status ? 0 : uint32_t(ioNowMs()),
                                      uint32_t(joinParkGrant.epoch), flags);
                }
                linkTx.released(id, linkGroup);
#if defined(KERNEL) || defined(MTK_GATEWAY_ECHO_HOST)
                if (txBusy[id] && int(id) != saeM4.slot && gatewayEcho.pending(id)) {
                    const bool owner = gatewayEcho.epoch == att.epoch() && gatewayEcho.attempt == att.attemptsStarted();
                    const unsigned seq = gatewayEcho.slots[id] - 1;
                    // DATA packets arrive through the bounded reassembler. MCU packets occupy one DMA slot.
                    const auto source = dispatchTrace.current.source;
                    const uint32_t capacity = MtkDispatchTrace::isData(source) ? MtkRxChain::capacity : rxObservationCapacity(source);
                    if (owner && gatewayEcho.rows[seq].state == decltype(gatewayEcho)::Submitted && len <= capacity)
                        gatewayFreeReport.save(seq, gatewayEcho.wireId, gatewayEcho.epoch, gatewayEcho.attempt,
                                               gatewayEcho.round, id, p, len, o, unsigned(i));
                    gatewayEcho.end(id, owner ? decltype(gatewayEcho)::Returned : decltype(gatewayEcho)::Ambiguous,
                                    ioNowMs(), owner ? echoBatch : -1, owner ? echoAttempts : -1);
                }
#endif
                heTxRefs.released(id); // Includes a late ordinary token after software retirement.
                if (int(id) == saeM4.slot) continue; // The current ring occupant owns a different token.
            }
            if (txBusy[id]) {
                // d165: attribute this release to the last failing batch (the header precedes its slots)
                if (tfFailBatch) { tfFailBatch--; tfFailClasses[txSlotClass[id] & 7]++; }
                txRelease((uint16_t)id);
                txFreed++;
            }
        }
    }
}

// ---------------------------------------------------------------- RX

// A received frame from the association on: data to the stack once the port is open, EAPOL to the supplicant
// queue, beacons to the BSS cache, block-ack actions to baQueue, a deauth / disassoc from the AP flags the link
// lost. Nothing in here issues a firmware command or changes join / security state.
// d250: per-cause bad-frame breakdown + a one-shot dump of the first bad frames (issue112: in the wedge the AP's
// data frames arrive at the ring but fail these checks; the dump shows the descriptor words that decide their fate)
void MtkWlan::rxBadNote(int cause, const uint8_t *p, uint32_t len) {
    if (cause >= 0 && cause < 8) rxBadCause[cause]++;
    if (rxBadDumpN < 8 && len >= 16) {
        char *o = rxBadDump + rxBadDumpN * 64;
        int k = snprintf(o, 64, "%d:", cause);
        for (unsigned i = 0; i < 16; i++) k += snprintf(o + k, 64 - k, "%02x", p[i]);
        o[k] = 0;
        rxBadDumpN++;
        setProperty("MtkRxBadDumpN", (uint64_t)rxBadDumpN);
        setProperty("MtkRxBadDump", rxBadDump);
    }
    rxBad++;
}

// Count outer IPv4/IPv6 EtherTypes with a payload. The caller has already identified
// this association's unicast receiver. Keep unavailable observations out of the width bins.
void MtkWlan::notePeerIpWidth(const uint8_t *p, uint32_t len, uint32_t rxd1,
                              const uint8_t *etherType, uint32_t bytes) {
    if (bytes <= 2 || bytes > 1502) return;
    const uint16_t protocol = (uint16_t(etherType[0]) << 8) | etherType[1];
    if (protocol != 0x0800 && protocol != 0x86dd) return;
    // The caller matched the raw FromDS peer and this station's unicast address.
    // Sample only home-channel, hardware-decrypted CCMP after a completed sweep.
    if (tgtRfBand == MTK_RF_2G && ((scanCache.sampleTwoHome && scanCache.completeAt) || scanCache.awaitingEarlyHome()) &&
        len >= 16 && tgtCh && tgtCh <= 14 && (rxd1 & 0xfffu) == AP_WCID &&
        !(rxd1 & (15u << 23)) && !(le32(p + 8) & (1u << 7)) &&
        ((le32(p + 8) >> 16) & 31u) == 4 && uint8_t(le32(p + 12) >> 8) == tgtCh &&
        ((le32(p + 12) >> 16) & 3u) == 1 && portOpen && ptkInstalled && ifEnabled) {
        if (scanCache.awaitingEarlyHome()) {
            publishFirstHomeRx(tgtCh,protocol);
        } else {
            scanCache.twoHomeAt = ioNowMs();
            scanCache.sampleTwoHome = false;
            if (scanCache.homeReceiptOpen) publishFirstHomeRx(tgtCh,protocol);
        }
    }
    // Input has passed frame integrity, peer, cipher and IP checks, before BA/PN delivery.
    // Exclude translated headers: only the raw FromDS path confirms both RA and TA.
    if (len >= 16 && isMt7927 && (tgtCh > 14 || tgtRfBand == MTK_RF_6G) && linkUp && portOpen && ifEnabled &&
        (rxd1 & 0xfffu) == AP_WCID && !(le32(p + 8) & (1u << 7)) && ((le32(p + 12) >> 16) & 3u) == 1)
    {
        if (tgtCh > 14) rxPeerPhy[0].observe(p, len, rxd1, rxAmsduGeneration);
        const uint32_t d3 = le32(p + 12);
        if ((tgtRfBand == MTK_RF_5G && uint8_t(d3 >> 8) == tgtCh) ||
            (ehtActive && secSaePeer(rxd1, d3, false)))
            ehtObs.peerRx(p, len, rxd1);
    }
    uint32_t w0 = 0, w2 = 0;
    unsigned bin = 6;
    if (rxPrxv(p, len, rxd1, &w0, &w2)) {
        const MtkRxRate r = mtkRxRateDecode(w0, w2);
        if (!mtkRxRateIsHe(r.mode)) bin = 4;
        else if (!r.valid || r.bw > 3) bin = 5;
        else bin = r.bw;
    }
    __atomic_fetch_add(&peerIpWidth[bin], 1ULL, __ATOMIC_RELAXED);
}

void MtkWlan::rxFrame(const uint8_t *p, uint32_t len) {
    ++amsduIngress[dispatchTrace.current.source == MtkDispatchTrace::MCU];
    if (!(rxCtrl & DMA_CTL_LAST_SEC0)) { rxPartial++; return; }
    if (len < 32) { rxBadNote(1, p, len); return; }
    // d149: group-frame delivery visibility. rxGroupSeen counts every 802.11 frame whose addr1 is
    // multicast/broadcast once its header offset is known; rxGroupDropped counts the ones some filter below ate.
    if (len >= 16) {
        uint32_t d1 = le32(p + 4), d2 = le32(p + 8);
        uint32_t off = rxFrameOffset(d1, d2);
        if (off + 6 <= len && (p[off] & 1)) { ++rxGroupSeen; groupLast = p[off]; }
    }
    uint32_t rxd0 = le32(p), rxd1 = le32(p + 4), rxd2 = le32(p + 8), rxd3 = le32(p + 12);
    (void)rxd0;   // d141: Linux defines RXD0_LENGTH but never truncates to it; the clamp could silently drop
                  // short management frames (agent A finding #4). Deliver every frame the ring handed us.
    if (rxd2 & ((1u << 23) | (1u << 24))) { rxBadNote(2, p, len); return; }        // AMSDU_ERR, MAX_LEN_ERROR
    if (rxd3 & (1u << 24)) {                                          // FCS_ERR
        if (linkUp && portOpen &&
            rxFcsTrace.observe(p, len, rxFrameOffset(rxd1, rxd2), rxd1, rxd2, rxd3, AP_WCID, mac, tgtBssid) &&
            isMt7927 && tgtCh > 14 && ifEnabled)
            rxPeerPhy[1].observe(p, len, rxd1, rxAmsduGeneration);
        rxBadNote(3, p, len);
        return;
    }
    if (rxd1 & ((1u << 25) | (1u << 26))) { rxIcvErr++; return; }     // ICV / CCMP MIC / TKIP MIC error
    uint32_t chf = (rxd3 >> 8) & 0xff;                                // RXD3 CH_FREQ: band the frame came from
    if (chf > 14 && chf <= 180) rx5g++; else if (chf && chf <= 14) rx24g++;
    uint32_t secMode = (rxd2 >> 16) & 0x1f;                           // RXD2 SEC_MODE: 0 none, 2 TKIP, 4 CCMP
    bool decrypted = secMode != 0 && !(rxd1 & ((1u << 23) | (1u << 24)));   // and no CM / CLM error
    bool hasPn = false;
    uint64_t pn = 0;
    if (rxd1 & (1u << 16)) {                                          // group 1: the PN, little-endian in bytes 0..5
        uint32_t g1 = 32 + ((rxd1 & (1u << 19)) ? 16 : 0);            // after group 4 when present
        if (g1 + 16 <= len) {
            for (int i = 5; i >= 0; i--) pn = pn << 8 | p[g1 + i];
            hasPn = true;
        }
    }
    uint32_t off = rxFrameOffset(rxd1, rxd2);
    if (off + 14 > len) { rxBadNote(4, p, len); return; }
    const uint8_t *f = p + off;
    uint32_t flen = len - off;
    const bool saeLink = (wantSae || (wantOwe && saeBeacon.owe)) && joinState >= 3;

    if (rxd2 & (1u << 7)) {                                           // HDR_TRANS: the firmware's 802.3 decap path
        if (rxd2 & (1u << 25)) { rxBad++; return; }
        rxTrans++;
        // d155: Linux accepts these (SUPPORTS_RX_DECAP_OFFLOAD). The old guard dropped EVERY translated frame
        // on an RSN link, which killed all broadcast/multicast (ARP / DHCP / mDNS): the firmware translates
        // group frames to 802.3 before DMA, so the guard also silenced every ARP answer.
        if (saeLink) {
            const bool group = (f[0] & 1) != 0;
            if (!secSaePeer(rxd1, rxd3, group) || (!group && memcmp(f, mac, 6)) ||
                (rxd1 & (3u << 23)) || (rxd2 & (1u << 27)) || saeProgramming) return;
            const bool eapol = f[12] == 0x88 && f[13] == 0x8e;
            if (eapol && (group || memcmp(f + 6, tgtBssid, 6))) return;
            const unsigned keyId = (rxd1 >> 21) & 3u;
            if (decrypted) {
                if (!ptkInstalled || secMode != 4 || !hasPn || keyId != (group ? gtkId : 0)) return;
                // Group 4 precedes group 1 and preserves the original FC and QoS control
                // for translated frames. Without QoS metadata its TID is unknown:
                // require the PN above every possible window and advance them together.
                unsigned tid = 0;
                if (rxd1 & (1u << 19)) {
                    const uint16_t fc = le16(p + 32);
                    if ((fc & 0x47) != 0 || (fc & 0x030c) != 0x0208 || !(fc & 0x4000) ||
                        ((fc & 0x0080) && (tid = p[42] & 15u) >= 8)) return;
                }
                const int base = group ? 8 : 0;
                if (rxd1 & (1u << 19)) {
                    if (!pnAccept(base + int(tid), pn)) return;
                } else {
                    for (unsigned i = 0; i < 8; ++i)
                        if (pn <= rxPn[base + i]) { ++rxPnReplays; return; }
                    for (unsigned i = 0; i < 8; ++i) rxPn[base + i] = pn;
                }
            } else if (!eapol || secMode) return;
            if (eapol) {
                if (flen >= 21 && (decrypted || (f[20] & 8))) {
                    ++rxEapol; secQueueEapol(f + 14, flen - 14, decrypted);
                }
                return;
            }
        }
        if (!portOpen) { rxTransDrop++; return; }
        if (!memcmp(f + 6, mac, 6)) return;
        int tPn = -1;                                               // d157: PN slot for translated frames TBD
        // (f[0] & 1) ? 8 : 0 with hasPn -- temporarily no check to isolate the ARP drop
        // d160: ARP proxy. The front end does not deliver group frames to macOS, so the machine never answers
        // ARP for its Wi-Fi IPv4 (en1) and stays unreachable from the LAN. Answer the request right here from
        // the driver instead: the frame is an Ethernet ARP request (type 0806, op 1) for the configured IPv4.
        if (arpProxyIp && flen >= 42 && f[12] == 0x08 && f[13] == 0x06 && f[21] == 1 &&
            !memcmp(f + 38, &arpProxyIp, 4)) {
            uint8_t rep[42];
            memcpy(rep, f + 6, 6);              // DA = requester
            memcpy(rep + 6, mac, 6);            // SA = our MAC
            rep[12] = 0x08; rep[13] = 0x06;
            rep[14] = 0; rep[15] = 1;           // htype ethernet
            rep[16] = 0x08; rep[17] = 0;        // ptype IPv4
            rep[18] = 6; rep[19] = 4;
            rep[20] = 0; rep[21] = 2;           // op: reply
            memcpy(rep + 22, mac, 6);           // SHA
            memcpy(rep + 28, f + 38, 4);        // SPA = the requested IP
            memcpy(rep + 32, f + 22, 6);        // THA = requester MAC
            memcpy(rep + 38, f + 28, 4);        // TPA = requester IP
            if (txFrame(rep, sizeof(rep), nullptr, rep) == MTK_TX_OK)
                setNum("MtkArpProxyReplies", ++arpProxyReplies);
        }
        {   // d156: one-shot wire dump of the translated frame (header offset, length, first bytes)
            char td[160];
            int k = 0;
            for (unsigned i = 0; i < 24 && i < flen; i++) k += snprintf(td + k, sizeof(td) - k, "%02x", f[i]);
            snprintf(td + k, sizeof(td) - k, " off %u len %u", off, flen);
            setProperty("MtkTransLast", td);
        }
        // The 802.3 header no longer has a transmitter address. Use the AP station record
        // and the hardware unicast-to-me classification as well as the Ethernet destination.
        if (linkUp && (rxd1 & 0xfffu) == AP_WCID && ((rxd3 >> 16) & 3u) == 1 &&
            !memcmp(f, mac, 6) && (!tgtRsn || (decrypted && secMode == 4)))
            notePeerIpWidth(p, len, rxd1, f + 12, flen - 12);
        deliver(f, f + 6, f + 12, flen - 12, -1, 0, tPn, pn);
        return;
    }

    uint16_t fc = le16(f);
    uint8_t type = (fc >> 2) & 3, sub = (fc >> 4) & 0xf;
    if (type == 1 && sub == 8) {                                      // BlockAckReq has a 16-byte MAC header
        if (flen < 20) { rxBad++; return; }
        if (!memcmp(f + 4, mac, 6) && !memcmp(f + 10, tgtBssid, 6)) rxBar(f, flen);
        return;
    }
    if (flen < 24) { rxBad++; return; }
    if (type == 1) return;
    if (type == 0) {
        if (saeLink && secSaeMgmt(f, flen, rxd1, rxd2, rxd3, decrypted, hasPn, pn)) return;
        if ((sub == 8 || sub == 5) && flen >= 36 && !(f[10] & 1) && !memcmp(f + 10, f + 16, 6)) {
            bssNoteFrame(f, flen, rxRssi(p, len, rxd1), uint8_t(chf));              // beacons keep the cache fresh while associated
            return;
        }
        if (sub == 13) {
            ++rxActionSeen;                                           // d137: every received Action frame
            if (flen >= 28 && f[24] == 3 && !memcmp(f + 4, mac, 6) && !memcmp(f + 16, tgtBssid, 6)) {
                ++rxBaQueued;
                baQueue(f, flen);                                     // action: block ack (ADDBA / DELBA), handled in tick
            }
        }
        if ((sub == 12 || sub == 10) && !memcmp(f + 4, mac, 6) && !memcmp(f + 16, tgtBssid, 6) && flen >= 26) {
            lastDeauth = (uint32_t)sub << 16 | le16(f + 24);         // subtype << 16 | reason
            deauths++;
            deauthPendingReason = le16(f + 24);
            deauthPendingObserved = true;                             // LANE A: a frame, not our own decision
            linkLost();                                               // flags it; the tick tears the link down
        }
        return;
    }
    if (type != 2 || (f[1] & 3) != 2 || memcmp(f + 10, tgtBssid, 6) != 0) return;   // data, FromDS, from our AP
    {   // d168: keep the reported RSSI live (the join-time value went stale; the menu showed an old number)
        int8_t r = rxRssi(p, len, rxd1);
        if (r != -127) tgtRssi = r;
    }
    if (sub & 4) return;                                              // null / no payload
    if (!(f[4] & 1) && memcmp(f + 4, mac, 6)) return;                 // unicast to another station
    bool protFrame = (f[1] & 0x40) != 0;
    if (saeLink && (!secSaePeer(rxd1, rxd3, f[4] & 1) || (rxd1 & (3u << 23)) ||
                (fc & 0x0403) || (f[22] & 15) || (rxd2 & (1u << 27)) || saeProgramming ||
                (protFrame ? (!ptkInstalled || !decrypted || secMode != 4 || !hasPn ||
                              ((rxd1 >> 21) & 3u) != (f[4] & 1 ? gtkId : 0))
                           : secMode != 0))) return;
    uint32_t h = 24;
    if (sub & 8) {
        h += 2;                                                       // QoS control
        if (flen < h) { rxBad++; return; }
        if (f[1] & 0x80) h += 4;                                      // HT control (Order)
        if ((f[24] & 0x80) || (p[16] & 3)) {
            ++rxAmsdu;
            rxAmsduPiece(p, len, f, flen, h, rxd1, rxd2, rxd3, decrypted, hasPn, pn);
            return;
        }
    }
    if (flen < h + 8) { rxBad++; return; }
    const uint8_t *l = f + h;
    if (memcmp(l, kSnap, 6) && memcmp(l, kBridgeTunnel, 6)) { rxNonSnap++; return; }
    bool eapol = l[6] == 0x88 && l[7] == 0x8e;
    bool group = (f[4] & 1) != 0;
    int pnSlot = -1;
    if (protFrame) {
        // decrypted by the hardware (CCMP header and MIC already stripped); the cipher must be the expected one
        uint32_t want = (group && tgtGroup == 2) ? 2u : 4u;
        if (!decrypted || secMode != want) { rxCipherMismatch++; return; }
        if (secMode == 4) {
            if (hasPn) pnSlot = (group ? 8 : 0) + ((sub & 8) ? (f[24] & 0x7) : 0);   // replay counter: key, TID
            else rxNoPn++;                                            // no group 1: the PN is not reported
        }
    } else if (tgtRsn && !eapol) {
        rxUnprotDrop++;                                               // plaintext data on a protected association
        return;
    }
    if (eapol) {
        if (saeLink && (memcmp(f + 16, tgtBssid, 6) || flen < h + 15 ||
                    (!protFrame && !(l[14] & 8)) || (protFrame && !pnAccept(pnSlot, pn)))) return;
        if (!group && !memcmp(f + 10, tgtBssid, 6)) {
            rxEapol++;
            secQueueEapol(l + 8, flen - h - 8, protFrame);
        }
        return;                                                       // never to the front end
    }
    if (!portOpen) { rxPortDrop++; return; }
    if (!memcmp(f + 16, mac, 6)) { rxOwn++; return; }                 // our broadcast, relayed back by the AP
    int tid = -1;
    uint16_t seq = 0;
    if ((sub & 8) && !group && ((f[24] >> 5) & 3) != 1) {             // unicast QoS data, not no-ack
        tid = f[24] & 0xf;
        seq = le16(f + 22) >> 4;
        if (tid >= 8 || !rxTid[tid].active) tid = -1;
    }
    if (linkUp && !group && !(fc & 3u))
        notePeerIpWidth(p, len, rxd1, l + 6, flen - h - 6);
    deliver(f + 4, f + 16, l + 6, flen - h - 6, tid, seq, pnSlot, pn);
}

// rxFrame has verified FromDS, the AP transmitter and hardware integrity. The
// deaggregator leaves an extra two bytes between the wireless and MSDU headers.
void MtkWlan::rxAmsduPiece(const uint8_t *p, uint32_t len, const uint8_t *f, uint32_t flen, uint32_t hdr,
                           uint32_t rxd1, uint32_t rxd2, uint32_t rxd3, bool decrypted, bool hasPn, uint64_t pn) {
    const unsigned q = dispatchTrace.current.source == MtkDispatchTrace::MCU;
    MtkRxAmsduPartial &part = amsduRx[q];
    const uint8_t format = p[16] & 3, tid = f[24] & 15;
    const uint16_t sc = le16(f + 22);
    const bool secure = (f[1] & 0x40) != 0;
    auto reject = [&](unsigned reason) { part.reset(); ++rxAmsduRejects; ++rxAmsduRejectBy[reason]; };
    if (!isMt7927 || !linkUp || !portOpen || !ifEnabled || deauthPending) { reject(1); return; }
    if ((rxd1 & 0xfffu) != AP_WCID || memcmp(f + 4, mac, 6) || f[0] != 0x88 || !(f[24] & 0x80) ||
        tid >= 8 || (sc & 15) || (f[1] & 4) || (rxd2 & ((1u << 25) | (1u << 27)))) { reject(2); return; }
    if (secure != tgtRsn || (secure && (!ptkInstalled || !decrypted || ((rxd2 >> 16) & 31) != 4 || !hasPn)) ||
        (!secure && decrypted)) { reject(3); return; }
    if (hdr > flen) { reject(4); return; }
    uint32_t limit = MtkRxAmsduPartial::legacyBytes;
    if (format == 3 || !format) {
        if (tgtRfBand == MTK_RF_6G) {
            if (!heActive || !secure) { reject(0); return; }
            limit = mtkSixRxAmsduLimit(sixLargeRxMpdu, hdr);
        } else {
            const bool large = htActive && mtkLargeRxAmsdu(isMt7927, tgtCh);
            if (!format && !large) { reject(0); return; }
            uint32_t w0 = 0, w2 = 0;
            const bool hasRate = rxPrxv(p, len, rxd1, &w0, &w2);
            const unsigned mode = (w2 >> 11) & 15u;
            // An RXD without a PHY vector may still carry the whole VHT/HE MPDU.
            // Use the negotiated receiver limit in that case. A known HT PPDU
            // inside an A-MPDU is restricted by its 12-bit delimiter length.
            const bool htPpdu = hasRate && (mode == MTK_RXPHY_HT || mode == MTK_RXPHY_HT_GF);
            limit = mtkRxAmsduLimit(large, vhtActive, htPpdu, !(rxd2 & (1u << 30)), hdr, secure);
        }
    }
    if (!format) {
        if ((le32(p) & 0xffffu) != len || !part.unpackRaw(f + hdr, flen - hdr, limit, mac)) {
            reject(0); return;
        }
    } else {
        if (hdr + 2 > flen) { reject(4); return; }
        const uint8_t *subframe = f + hdr + 2;
        const uint32_t bytes = flen - hdr - 2;
        if (!mtkRxAmsduSubframe(subframe, bytes, mac, format == 3)) { reject(4); return; }
        if (!part.append(format, amsduIngress[q], ticks, sc >> 4, tid, secure, secure ? pn : 0,
                         subframe, bytes, limit, (uint8_t)hdr)) { reject(5); return; }
        if (format != 1) return;
    }

    // Assemble all Ethernet packets before giving any to the BA window or the
    // front end. One nextpkt list represents a single MPDU throughout reorder.
    mbuf_t first = nullptr, last = nullptr;
    const uint8_t *unicastIp = nullptr;
    uint32_t ipBytes = 0;
    for (uint32_t pos = 0; pos < part.used;) {
        const uint8_t *s = part.bytes + pos;
        const uint32_t size = (uint32_t(s[12]) << 8) | s[13];
        mbuf_t m = rxEtherPacket(s, s + 6, s + 20, size - 6);
        if (!m) {
            if (first) mbuf_freem_list(first);
            reject(6); return;
        }
        mbuf_setnextpkt(m, nullptr);
        if (last) mbuf_setnextpkt(last, m);
        else first = m;
        last = m;
        if (!unicastIp && !memcmp(s, mac, 6) && ((s[20] == 8 && !s[21]) || (s[20] == 0x86 && s[21] == 0xdd))) {
            unicastIp = s + 20; ipBytes = size - 6;
        }
        pos += 14 + size;
    }
    if (unicastIp) notePeerIpWidth(p, len, rxd1, unicastIp, ipBytes);
    if (part.airBytes > MtkRxAmsduPartial::legacyBytes) ++rxAmsduLarge;
    if (!format) ++rxAmsduRaw;
    if (part.airBytes > rxAmsduPeakBytes) rxAmsduPeakBytes = part.airBytes;
    if (part.subframes > rxAmsduPeakSubframes) rxAmsduPeakSubframes = part.subframes;
    // inputChecked() counts delivered subframes only for multi-MSDU lists.
    // Keep the comparison counter on the same population for a legal raw singleton.
    if (part.subframes > 1) ++rxAmsduMpdus;
    part.reset();
    const int slot = secure ? tid : -1;
    if (rxTid[tid].active && ((f[24] >> 5) & 3) != 1) rxBaReorder(tid, sc >> 4, first, slot, pn);
    else inputChecked(first, slot, pn);
}

void MtkWlan::resetRxAmsduKey(bool replacingPairwise) {
    ++rxAmsduGeneration;
    for (auto &part : amsduRx) part.reset();
    for (auto &t : rxTid) {
        for (unsigned i = 0; i < MTK_BA_WIN; ++i) {
            const bool oldPair = replacingPairwise && t.pnSlot[i] >= 0 && t.pnSlot[i] < 8;
            if (t.buf[i] && (oldPair || mbuf_nextpkt(t.buf[i]))) {
                mbuf_freem_list(t.buf[i]); t.buf[i] = nullptr; --t.nframes;
            }
        }
    }
}

// Refuse a block-ack agreement (ADDBA response, status 37 = request declined): no A-MPDU until the
// driver does RX reordering
void MtkWlan::addbaDecline(const uint8_t *f, uint32_t flen) {
    uint8_t r[24 + 9] = {};
    r[0] = 0xd0;                                // action
    memcpy(r + 4, tgtBssid, 6);
    memcpy(r + 10, mac, 6);
    memcpy(r + 16, tgtBssid, 6);
    r[24] = 3;                                  // category block ack
    r[25] = 1;                                  // ADDBA response
    r[26] = f[26];                              // dialog token
    put16(r + 27, 37);                          // status: request declined
    r[29] = f[27];                              // BA parameter set as requested
    r[30] = f[28];
    put16(r + 31, 0);                           // timeout
    txMgmt(r, sizeof(r), 13);
    addbaDeclined++;
}

void MtkWlan::markSixRxPhase(MtkSixRxPhases::Phase phase) {
    if (!workLoop || !workLoop->inGate() || reloadInProgress ||
        (phase<=sixRxPhases.phase && sixRxPhases.samples[sixRxPhases.phase].at) ||
        !sixRxPhases.owns(att.epoch(),att.attemptsStarted(),tgtCh,tgtBssid)) return;
    sixRxPhases.mark(phase,ioNowMs(),rxData.released,rxData1.released,rxMcu.released,rxTxDone.released);
}

void MtkWlan::publishSixRxPhases(const char *end) {
    auto &t=sixRxPhases;
    if (!workLoop || !workLoop->inGate() || reloadInProgress ||
        !t.owns(att.epoch(),att.attemptsStarted(),tgtCh,tgtBssid)) { t.active=false; return; }
    markSixRxPhase(MtkSixRxPhases::End);
    t.active=false;
    char summary[240];
    snprintf(summary,sizeof(summary),"epoch %u attempt %u ch %u peer %02x:%02x:%02x:%02x:%02x:%02x "
             "grant %llu end %s scan %u scan_ms %llu scanRing %u scanWire %04x",
             t.epoch,t.attempt,t.channel,t.peer[0],t.peer[1],t.peer[2],t.peer[3],t.peer[4],t.peer[5],
             t.grant,end,t.origin.scan,t.origin.when,t.origin.ring,t.origin.wire);
    setProperty("MtkSixRxTransition",summary);
    for (unsigned i=0;i<MtkSixRxPhases::End;++i) {
        char key[32],line[233];
        snprintf(key,sizeof(key),"MtkSixRxPhase%u",i);
        const auto &s=t.samples[i];
        if (!s.at) { setProperty(key,"not-entered"); continue; }
        unsigned next=i+1;
        while (next<MtkSixRxPhases::End && !t.samples[next].at) ++next;
        const auto &after=t.samples[next];
        snprintf(line,sizeof(line),"epoch %u attempt %u from %llu to %llu slots %llu/%llu/%llu/%llu "
                 "frames %u/%u/%u/%u targetCh %u legacy149 %u beacon %u/%u/%u/%u",
                 t.epoch,t.attempt,s.at,after.at,after.released[0]-s.released[0],after.released[1]-s.released[1],
                 after.released[2]-s.released[2],after.released[3]-s.released[3],s.frames[0],s.frames[1],
                 s.frames[2],s.frames[3],s.primary,s.ch149,s.beacon[0],s.beacon[1],s.beacon[2],s.beacon[3]);
        setProperty(key,line);
    }
}

// Sample once on Auth reply or final timeout, before the WCID is reconfigured.
// These MT6639 registers are passive reads. Never change the WTBL group selector.
void MtkWlan::sampleAuthQueues(bool received) {
    const unsigned pid = authAir.next - 1;
    const auto *auth = authAir.get(pid);
    if (!isMt7927 || !auth || auth->epoch != att.epoch() || auth->attempt != att.attemptsStarted() ||
        auth->band != tgtRfBand || auth->channel != tgtCh || memcmp(auth->peer, tgtBssid, 6)) return;
    const uint32_t ple = 0x820c0000, table = 0x820d8000 | (uint32_t(AP_WCID) << 8);
    const uint32_t group = rr(0x820d4370) & 31;
    const uint32_t dw0 = rr(table), dw1 = rr(table + 4), dw3 = rr(table + 12), dw5 = rr(table + 20);
    const uint32_t groupAfter = rr(0x820d4370) & 31;
    MtkBssAbsence::Sample bss{};
    const bool notice = bssAbsence.snapshot(bss) && (bss.present || bss.absent) &&
                        bss.epoch == auth->epoch && bss.attempt == auth->attempt;
    char line[340];
    snprintf(line,sizeof(line),
             "epoch %u attempt %u ch %u trackedPid %u reply %u qEmpty %08x b1Txd %08x b1Native %08x "
             "pause %08x dis %08x redir %08x group %u/%u w0 %08x w1 %08x w3 %08x w5 %08x "
             "bssNotice %u state %u quota %u absent %u present %u",
             auth->epoch,auth->attempt,tgtCh,pid,unsigned(received),rr(ple+0x360),rr(ple+0x380),
             rr(ple+0x384),rr(ple+0xc0),rr(ple+0x100),rr(ple+0x200),group,groupAfter,dw0,dw1,dw3,dw5,
             unsigned(notice),notice ? bss.state : 2u,notice ? bss.quota : 0u,
             notice ? bss.absent : 0u,notice ? bss.present : 0u);
    setProperty(auth->band == MTK_RF_6G ? "MtkSixAuthQueues" : "MtkFiveAuthQueues",line);
    const auto &r4 = mgmtCensus.ring[0], &r5 = mgmtCensus.ring[3];
    const auto &r6 = mgmtCensus.ring[1], &r7 = mgmtCensus.ring[2];
    const uint32_t irq5 = __atomic_load_n(&irqRx5Count, __ATOMIC_RELAXED) - irqRx5AtJoin;
    // Freeze at this band's auth endpoint before a later join reuses the live census.
    snprintf(line,sizeof(line),
             "epoch %u attempt %u ch %u reply %u slots/auth/assoc r4 %u/%u/%u r5 %u/%u/%u "
             "r6 %u/%u/%u r7 %u/%u/%u r5base %08x count %u cpu %u dma %u irq5 %u chain %llu/%llu/%llu",
             auth->epoch,auth->attempt,tgtCh,unsigned(received),r4.slots,r4.auth,r4.assoc,r5.slots,r5.auth,r5.assoc,
             r6.slots,r6.auth,r6.assoc,r7.slots,r7.auth,r7.assoc,rawRead(0xd4550),rawRead(0xd4554),
             rawRead(0xd4558),rawRead(0xd455c),irq5,(unsigned long long)data1RxChain.started,
             (unsigned long long)data1RxChain.completed,(unsigned long long)data1RxChain.rejected);
    setProperty(auth->band == MTK_RF_6G ? "MtkSixAuthRings" : "MtkFiveAuthRings",line);
    snprintf(line,sizeof(line),
             "epoch %u attempt %u ch %u candidates %u source %u addressMask %u rawOffset %u "
             "declaredOffset %u groupBits %02x",
             auth->epoch,auth->attempt,tgtCh,mgmtCensus.authCandidates,mgmtCensus.authSource,
             mgmtCensus.authAddressMask,mgmtCensus.authOffset,mgmtCensus.authDeclaredOffset,mgmtCensus.authGroupBits);
    setProperty(auth->band == MTK_RF_6G ? "MtkSixAuthLayout" : "MtkFiveAuthLayout",line);
}

// PKT_TYPE_TXS (connac3 mt7925_rx_check): a 4-dword header followed by 12-dword records.
// We inspect the first 8 dwords of each COMPLETE record; the remaining 4 are not a new record.
// TXS0 rate (mode 9:6, nss 13:10, mcs 5:0), BW 31:29, ACK errors 18:16; TXS1 power 7:0; TXS2 WCID 27:16;
// TXS5 (format 0) tx count 29:25
void MtkWlan::txStatus(const uint8_t *p, uint32_t len) {
    // LANE A: a TXS record proves a status report arrived, nothing more. The gate below stays a heuristic and its
    // deltas are never published as attempt-bound ACKs (mtkAttAckAttribution always says 0).
    att.txStatusSeen(ticks);
    for (uint32_t o = 16; o + 48 <= len; o += 48) {
        uint32_t w[8];
        for (int i = 0; i < 8; i++) w[i] = le32(p + o + 4 * i);
        const unsigned authPid=w[3]>>24;
        const auto *auth=authAir.get(authPid);
        const unsigned format=(w[0]>>23)&3, wcid=(w[2]>>16)&0xfff;
        const unsigned host=(w[0]>>15)&1, fixed=(w[3]>>6)&1;
        const bool strict = !format && wcid == AP_WCID && host && fixed;
        if (auth) {
            char line[240];
            snprintf(line,sizeof(line),"epoch %u attempt %u ch %u pid %u format %u wcid %u host %u fixed %u strict %u "
                     "w0-7 %08x %08x %08x %08x %08x %08x %08x %08x",
                     auth->epoch,auth->attempt,auth->channel,authPid,format,wcid,host,fixed,unsigned(strict),
                     w[0],w[1],w[2],w[3],w[4],w[5],w[6],w[7]);
            setProperty(auth->band==MTK_RF_6G ? "MtkSixAuthRawTxs" : "MtkFiveAuthRawTxs",line);
        }
        if (format > 1 || wcid != AP_WCID) continue;
        if (auth && strict) {
            char line[176];
            snprintf(line,sizeof(line),"epoch %u attempt %u ch %u pid %u final %u count %u err %06x rate %04x bw %u seq %u powerRaw %02x",
                     auth->epoch,auth->attempt,auth->channel,authPid,(w[5]>>31)&1,(w[5]>>25)&31,
                     (w[0]>>16)&0x5f,w[0]&0x3fff,w[0]>>29,w[1]>>20,w[1]&255);
            setProperty(auth->band==MTK_RF_6G ? "MtkSixAuthTxs" : "MtkFiveAuthTxs",line);
        }
        if (joinState == 5 && linkUp && portOpen &&
            (tgtRfBand == MTK_RF_5G || (tgtRfBand == MTK_RF_6G && ehtActive)))
            ehtObs.peerTx(w[0], w[2], w[3], AP_WCID);
        if (ehtActive && (w[3] >> 24) == 3 && !(w[0] & ((3u << 23) | (7u << 16))) &&
            (w[5] & (1u << 30)) && MtkEhtObserve::eht((w[0] >> 6) & 15)) {
            const uint16_t word = uint16_t((w[0] & 0x3fff) | ((w[3] & (1u << 7)) << 7));
            noteEhtDataRate(word, uint8_t((w[0] >> 29) & 7));
        }
        txsRecords++;
        if ((w[3] >> 24) == 4u && ((w[0] >> 23) & 3u) == 0) {
            ++baPidReports;
            if (w[0] & (7u << 16)) ++baPidErrors;
            baPidLast0 = w[0]; baPidLast5 = w[5];
        }
        memcpy(txsLast, w, sizeof(txsLast));
        txsRateAvailable = linkUp && portOpen;
        // #1103 evidence: message 2 of a 4-way handshake is the only status-requesting frame that leaves the card
        // while joinState is 4, so the next TX status record belongs to it. ACK errors set (TXS0 18:16) means the AP
        // never acknowledged it - the failure the reason-15 retry in tick() works around.
        if (secM2Wait && joinState == 4) {
            secM2Wait = 0;
            if (w[0] & (7u << 16)) secM2Nack++;
            else secM2Ack++;
        }
        uint32_t rate = w[0] & 0x3fff;
        txsMode[(rate >> 6) & 0xf]++;
        txsMcs[rate & 0xf]++;
        txsNss[((rate >> 10) & 0xf) & 3]++;
        txsBw[((w[0] >> 29) & 7) & 3]++;
        if (w[0] & (7u << 16)) txsAckErr++;
        txsPwrSum += (int8_t)(w[1] & 0xff);
        txsCountSum += (w[5] >> 25) & 0x1f;
        txsDelaySum += w[2] & 0xffff;                              // TXS2 TX_DELAY
        uint32_t seq = w[1] >> 20;                                 // TXS1 SEQNO: does the hardware number frames?
        if (txsRecords > 1) txsSeqSpan = (seq - txsLastSeq) & 0xfff;
        txsLastSeq = seq;
    }
}

// Hand one Ethernet frame (DA, SA, ethertype + payload) to the network stack; the PN and its replay-counter
// slot travel with the frame through the block-ack reorder buffer and are checked when it is delivered in order
void MtkWlan::deliver(const uint8_t *da, const uint8_t *sa, const uint8_t *typeAndPayload, uint32_t n, int tid,
                      uint16_t seq, int pnSlot, uint64_t pn) {
    mbuf_t m = rxEtherPacket(da, sa, typeAndPayload, n);
    if (!m) return;
    if (tid >= 0) rxBaReorder((uint8_t)tid, seq, m, pnSlot, pn);
    else inputChecked(m, pnSlot, pn);
}

mbuf_t MtkWlan::rxEtherPacket(const uint8_t *da, const uint8_t *sa, const uint8_t *typeAndPayload, uint32_t n) {
    if (!fe.rx || !ifEnabled || n < 2 || n > 1502) { rxDropped++; return nullptr; }
    mbuf_t m = fe.rx_alloc(fe.ctx, 12 + n);
    if (!m) { rxDropped++; return nullptr; }
    uint8_t eh[12];
    memcpy(eh, da, 6);
    memcpy(eh + 6, sa, 6);
    if (mbuf_copyback(m, 0, 12, eh, MBUF_DONTWAIT) || mbuf_copyback(m, 12, n, typeAndPayload, MBUF_DONTWAIT)) {
        mbuf_freem(m);
        rxDropped++;
        return nullptr;
    }
    return m;
}

void MtkWlan::inputChecked(mbuf_t m, int pnSlot, uint64_t pn) {
    if (!pnAccept(pnSlot, pn)) { mbuf_freem_list(m); return; }
    if (!mbuf_nextpkt(m)) { inputQueue(m); return; }
    const uint64_t generation = rxAmsduGeneration;
    while (m) {
        if (!portOpen || !linkUp || !ifEnabled || deauthPending || generation != rxAmsduGeneration) {
            mbuf_freem_list(m); return;
        }
        mbuf_t next = mbuf_nextpkt(m);
        mbuf_setnextpkt(m, nullptr);
        inputQueue(m);
        ++rxAmsduDelivered;
        m = next;
    }
}

void MtkWlan::inputQueue(mbuf_t m) {
    if (!fe.rx) { mbuf_freem(m); return; }
    // Inspect the ordered, replay-checked Ethernet frame before the front end takes ownership.
    // Its callback can synchronously change the link. Carry the original epoch across it.
    uint64_t triggerEpoch = 0;
    if (ipHomeEpoch && ipHomeLocal && !ipHomeDone && !ipHomePending && joinState == 5 && portOpen) {
        uint8_t header[14 + 60 + 8];
        const size_t len = mbuf_pkthdr_len(m);
        const size_t bytes = len < sizeof(header) ? len : sizeof(header);
        if (!mbuf_copydata(m, 0, bytes, header) && mtkIpHomePayload(header, bytes, len, mac, false) &&
            mtkIpHomeAddress(header + 30) == ipHomeLocal)
            triggerEpoch = ipHomeEpoch;
    }
    fe.rx(fe.ctx, m);
    if (triggerEpoch && triggerEpoch == ipHomeEpoch && triggerEpoch == joinParkGrant.epoch) {
        ipHomePending = true;
        traceIpHome(MtkIpHomeStage::Payload);
    }
    rxQueued = true;
    rxPackets++;
}

// ---------------------------------------------------------------- link

// From the RX path: the AP deauthenticated or disassociated us. Only a flag; the tick does the teardown and the
// manager rejoins (a firmware command from here would re-dispatch the ring slot being read).
void MtkWlan::linkLost() {
    if (!linkUp && joinState < 3) return;
    deauthPending = true;
}

void MtkWlan::reportLink() {
    if (!fe.link) return;
    bool up = linkUp && portOpen && ifEnabled;
    if (up == linkReported) return;
    linkReported = up;
    fe.link(fe.ctx, up, up ? LINK_SPEED : 0);
}

void MtkWlan::keepalive(bool status) {
    if (!txSlotReady(false)) return;
    uint8_t *f = txData.bufs.va + txData.head * txData.bufSize + 128;
    bzero(f, 24);
    f[0] = 0x48;                                // null data
    f[1] = 0x01;                                // ToDS
    memcpy(f + 4, tgtBssid, 6);
    memcpy(f + 10, mac, 6);
    memcpy(f + 16, tgtBssid, 6);
    txQueue(24, LMAC_AC_BE, 2, 4, RATE_IDX_OFDM12, false, status, 24, 0, false, 3);
    keepalives++;
}

MtkRxRescan::Owner MtkWlan::rxRescanOwner() const {
    return {scanScope(), joinParkGrant.epoch, att.epoch(), att.attemptsStarted(), joinRocTok, secInstalls};
}

const char *MtkWlan::rxRescanLinkBlock() const {
    if (!connectedSixScan()) return "association";
    if (!wantSae || !ehtActive || !he160Active) return "phy-or-security";
    if (!sixPowerVerified) return "unverified-power";
    if (saeKeys.phase != MTK_SAE_KEYS_READY || saeProgramming || saeKeys.rekey) return "sae-key-phase";
    if (saeEpoch != att.epoch() || saeAttempt != att.attemptsStarted()) return "sae-owner";
    if (pendingTkSet || pendingGtkSet || saeKeys.ack_pending || eapolQHead != eapolQTail ||
        MtkRxRescan::recentKeyTx(eapolSlot, eapolSentAt, ticks)) return "key-queue";
    if (fwDead || reloadInProgress) return "firmware";
    if (awdlRocHeld || awdlRocGranted || awdlPmAsleep || ticks < awdlRadioUntil) return "awdl";
    return nullptr;
}

const char *MtkWlan::rxRescanOwnerBlock(uint64_t now) const {
    if (const char *block = rxRescanLinkBlock()) return block;
    const auto &grant = joinParkGrant;
    if (!rocHeld || joinRocPending || parkAwaitRx || parkRelAtMs) return "roc-transition";
    if (grant.rfBand != MTK_RF_6G || grant.bss != 0 || grant.lastConfirmed.epoch != grant.epoch ||
        grant.lastConfirmed.width != mtkSixRocWidth(chBw) || grant.lastConfirmed.center != chCenter)
        return "roc-geometry";
    if (!grant.active(now, joinRocTok, tgtCh, tgtBssid)) return "roc-owner";
    return nullptr;
}

bool MtkWlan::startRxRescan(uint64_t now, const mtk_rxwatch *decision, bool missedBeacons) {
    if (!rxRescanOn) { rxRescanBlock = "disabled"; return false; }
    rxRescanBlock = rxRescanOwnerBlock(now);
    if (rxRescanBlock) return false;
    if (!sixRadioReady()) { rxRescanBlock = "power-context"; return false; }
    if (stallFreezeRx || !workLoop || !workLoop->inGate() || cmdTrace.active || dispatchTrace.depth || uniCmdTimeouts) {
        rxRescanBlock = "command-context";
        return false;
    }
    if (scanRunning || scanCache.looking || scanCache.attached) { rxRescanBlock = "scan-owner"; return false; }
    if (recoveryQueueBlocked(now) || scanCache.partial.active ||
        scanCache.forced != scanCache.forceAssigned) {
        rxRescanBlock = "scan-ticket";
        return false;
    }
    if (sixScan.pending || sixScan.active || sixScan.menu.grant) { rxRescanBlock = "rf3-scan"; return false; }
    if (joinParkGrant.deadline - now < MtkRxRescan::scanMs + MtkRxRescan::proofMs + 1000) {
        rxRescanBlock = "roc-deadline";
        return false;
    }
    if (scanPhysicalStartMs && !scanCache.physicalDoneMs && now - scanPhysicalStartMs < MtkRxRescan::scanMs) {
        rxRescanBlock = "previous-scan-unconfirmed";
        return false;
    }
    const auto owner = rxRescanOwner();
    const bool mainHome = !rxRescan.available(owner);
    if (mainHome) {
        const char *why = "admit";
        bool ok = true;
        if (!decision) { why = "no-decision"; ok = false; }
        else if (chBw != 3) { why = "bw"; ok = false; }
        else if (countryPending || disconnectPending || deauthPending || switchPending) { why = "pending"; ok = false; }
        else if (scanCache.cached) { why = "cache"; ok = false; }
        else if (userScanPending) { why = "user-scan"; ok = false; }
        else if (scanCache.waiting) { why = "waiting"; ok = false; }
        else {
            const char *deny = nullptr;
            if (!homeRenew.allowMainHome(owner, now, rxRescan, rxEchoWatch,
                    __atomic_load_n(&rxHomeBeaconMs, __ATOMIC_RELAXED), *decision, &deny)) {
                why = deny ? deny : "policy";
                ok = false;
            }
        }
        char gate[64];
        snprintf(gate, sizeof(gate), ok ? "admit" : "deny %s", why);
        setProperty("MtkMainHomeGate", gate);
        if (!ok) { rxRescanBlock = "already-tried"; return false; }
    }
    const uint64_t allowed = sixDiscoveryMask();
    const bool tryHome = allowed == sixScan.domain && MtkSixScan::permits(allowed, tgtCh);
    if (mainHome && !tryHome) {
        setProperty("MtkMainHomeGate", "deny domain");
        rxRescanBlock = "home-domain";
        return false;
    }

    // A waiting 2.4 GHz subset never blocks RX recovery: end its ticket with
    // the normal failure before scanStart(true) reuses the partial slot.
    endQueuedSubsetForRecovery();
    // A sole never-started named queue was let through by recoveryQueueBlocked.
    // Cancel it with this same time sample; if the pre-commit recheck fails,
    // abort so the queued ticket is not wiped/reused by scanStart(true).
    const bool namedQueued = scanCache.partial.queued && scanCache.partial.named.count &&
                             !scanCache.partial.queuedSubset;
    if (namedQueued && !endQueuedNamedForRecovery(now)) {
        rxRescanBlock = "scan-ticket";
        return false;
    }

    // Keep an on-channel recovery probe separate from Native scan requests.
    // A waiting Native request may still attach to the ordinary full sweep.
    const bool wanted = scanWanted;
    scanWanted = false;
    if (mainHome) rxRescan.beginMainHome(owner, *decision, now, rxPackets, leasePeerPackets());
    else rxRescan.begin(owner, decision, now, rxPackets, leasePeerPackets(), missedBeacons, tryHome);
    if (!scanStart(true)) {
        if (rxRescan.homeOnly) scanWanted = scanWanted || wanted;
        return true;
    }
    const bool sameOwner = !rxRescanOwnerBlock(ioNowMs()) && owner == rxRescanOwner();
    rxRescan.phase = sameOwner ? MtkRxRescan::Rejected : MtkRxRescan::OwnerChanged;
    rxRescan.deferred = false;
    scanWanted = scanWanted || wanted || scanCache.waiting;
    return !sameOwner || rxRescan.delivered(rxPackets, leasePeerPackets());
}

enum : uint8_t {
    LR_ACT_NONE = 0, LR_ACT_PLAN = 1, LR_ACT_HOME_FIRST = 2, LR_ACT_RENEW_REPEATED = 3,
    LR_ACT_RENEW_BEACON = 4, LR_ACT_HOME_VISIT = 5, LR_ACT_AFTER_SCAN = 6, LR_ACT_AFTER_RENEWAL = 7,
};
enum : uint8_t {
    LR_RES_READY = 0, LR_RES_REQUESTED = 1, LR_RES_COMMITTED = 2, LR_RES_FAILED = 3, LR_RES_REJECTED = 4,
    LR_RES_COOLDOWN = 5, LR_RES_AFTER_NO_TRAFFIC = 6, LR_RES_AFTER_NO_HEAVY = 7, LR_RES_AFTER_NO_TAIL = 8,
    LR_RES_RELEASE_BUDGET = 9, LR_RES_TRIGGER = 10, LR_RES_NO_RECOVER = 11, LR_RES_NO_SCAN = 12,
    LR_RES_STATE = 13, LR_RES_POLICY = 14, LR_RES_NO_LOSS = 15, LR_RES_BLOCKED = 16, LR_RES_OTHER = 17,
    LR_RES_EXPIRED = 18, LR_RES_AFTER_NO_CADENCE = 19, LR_RES_AFTER_NO_WITNESS = 20,
};
static const char *lossActionName(uint8_t a) {
    switch (a) {
    case LR_ACT_PLAN: return "plan";
    case LR_ACT_HOME_FIRST: return "home-first";
    case LR_ACT_RENEW_REPEATED: return "renew-repeated";
    case LR_ACT_RENEW_BEACON: return "renew-beacon";
    case LR_ACT_HOME_VISIT: return "home-visit";
    case LR_ACT_AFTER_SCAN: return "after-scan";
    case LR_ACT_AFTER_RENEWAL: return "after-renewal";
    default: return "none";
    }
}
static const char *lossResultName(uint8_t r) {
    switch (r) {
    case LR_RES_READY: return "ready";
    case LR_RES_REQUESTED: return "requested";
    case LR_RES_COMMITTED: return "committed";
    case LR_RES_FAILED: return "failed";
    case LR_RES_REJECTED: return "rejected";
    case LR_RES_COOLDOWN: return "cooldown";
    case LR_RES_AFTER_NO_TRAFFIC: return "after-no-traffic";
    case LR_RES_AFTER_NO_HEAVY: return "after-no-heavy";
    case LR_RES_AFTER_NO_TAIL: return "after-no-tail";
    case LR_RES_RELEASE_BUDGET: return "release-budget";
    case LR_RES_TRIGGER: return "trigger";
    case LR_RES_NO_RECOVER: return "no-recover";
    case LR_RES_NO_SCAN: return "no-scan";
    case LR_RES_STATE: return "state";
    case LR_RES_POLICY: return "policy";
    case LR_RES_NO_LOSS: return "no-loss";
    case LR_RES_BLOCKED: return "blocked";
    case LR_RES_EXPIRED: return "expired";
    case LR_RES_AFTER_NO_CADENCE: return "after-no-cadence";
    case LR_RES_AFTER_NO_WITNESS: return "after-no-witness";
    default: return "other";
    }
}
static uint8_t lossResultCode(const char *why) {
    if (!why) return LR_RES_OTHER;
    if (!strcmp(why, "ok") || !strcmp(why, "ready")) return LR_RES_READY;
    if (!strcmp(why, "cooldown")) return LR_RES_COOLDOWN;
    if (!strcmp(why, "after-no-traffic")) return LR_RES_AFTER_NO_TRAFFIC;
    if (!strcmp(why, "after-no-heavy")) return LR_RES_AFTER_NO_HEAVY;
    if (!strcmp(why, "after-no-tail")) return LR_RES_AFTER_NO_TAIL;
    if (!strcmp(why, "release-budget")) return LR_RES_RELEASE_BUDGET;
    if (!strcmp(why, "trigger")) return LR_RES_TRIGGER;
    if (!strcmp(why, "no-recover")) return LR_RES_NO_RECOVER;
    if (!strcmp(why, "no-scan-attempt") || !strcmp(why, "no-repeat")) return LR_RES_NO_SCAN;
    if (!strcmp(why, "state") || !strcmp(why, "phase")) return LR_RES_STATE;
    if (!strcmp(why, "policy")) return LR_RES_POLICY;
    if (!strcmp(why, "no-loss")) return LR_RES_NO_LOSS;
    if (!strcmp(why, "blocked")) return LR_RES_BLOCKED;
    if (!strcmp(why, "expired")) return LR_RES_EXPIRED;
    if (!strcmp(why, "after-no-cadence")) return LR_RES_AFTER_NO_CADENCE;
    if (!strcmp(why, "after-no-witness")) return LR_RES_AFTER_NO_WITNESS;
    return LR_RES_OTHER;
}
static const char *homeDemandName(MtkHomeRenew::Demand demand) {
    switch (demand) {
    case MtkHomeRenew::AfterScan: return "after-scan";
    case MtkHomeRenew::AfterRenewal: return "after-renewal";
    case MtkHomeRenew::Peer: return "peer";
    case MtkHomeRenew::ExpiredBulk: return "expired-bulk";
    case MtkHomeRenew::LeaseExpiry: return "lease-expiry";
    case MtkHomeRenew::IdleLeaseExpiry: return "idle-lease-expiry";
    case MtkHomeRenew::LostOnReturn: return "lost-on-return";
    case MtkHomeRenew::RepeatedBeaconLoss: return "repeated-beacon-loss";
    case MtkHomeRenew::BeaconLoss: return "beacon-loss";
    default: return "main";
    }
}

bool MtkWlan::servicePeerRxWatch(uint64_t now, bool eligible) {
    // MAIN can release background descriptors while traffic from the AP
    // is missing. Check for loss of previously observed home beacons as
    // well as application delivery before taking the live recovery path.
    const auto &grant = joinParkGrant;
    const bool sixEht160 = tgtRfBand == MTK_RF_6G && wantSae && ehtActive && he160Active && chBw == 3;
    const bool expiredSixHome = rocHeld && !joinRocPending && !parkAwaitRx && !parkRelAtMs &&
                                grant.rfBand == MTK_RF_6G && !grant.bss && grant.granted && now >= grant.deadline &&
                                grant.lastConfirmed.epoch == grant.epoch && grant.lastConfirmed.token == joinRocTok &&
                                mtkSixRocGeometryMatches(grant.lastConfirmed, tgtCh, chBw, chCenter) &&
                                grant.sameTarget(joinRocTok, tgtCh, tgtBssid) && !rxRescanLinkBlock();
    if (rxRescanOn && (expiredSixHome || !rxRescanOwnerBlock(now))) {
        const auto owner = rxRescanOwner();
        const bool restoredByScan = rxRescan.restoredOn(owner);
        const bool restoredByRenewal = homeRenew.canRepeat(owner, now);
        const MtkRxRescan::EchoWatch::Sample sample{
            now, leasePeerPackets(), MtkEhtObserve::read(ehtObs.rx160),
            rxMcu.released, rxPackets, rxEchoRequests, linkTx.frames - linkTx.failures, scanPhysicalStartMs,
            __atomic_load_n(&rxHomeBeaconMs, __ATOMIC_RELAXED), tgtBcnInt, sixScan.scans
        };
        const bool mayScan = eligible && rxRescan.available(owner);
        const bool mayRenew = eligible && (restoredByScan || restoredByRenewal) &&
                              homeRenew.releaseEpoch != grant.epoch;
        const bool mayRenewHeavyLoss = eligible && homeRenew.releaseEpoch != grant.epoch &&
            homeRenew.canRepeatAfterHeavyBeaconLoss(owner, now, &rxRescan, rxEchoWatch.lastDeliveryAt,
                                                    rxEchoWatch.lastHeavyBurstAt);
        const bool grantAliveNow = now < grant.deadline;
        // An exact grant can receive beacons before the first IP packet closes WaitData.
        // Collect that cadence now. All actions below still require a recovery-eligible link.
        const bool waitingForData = !scanRunning && homeRenew.phase == MtkHomeRenew::WaitData &&
                                    homeRenew.earlyRxWindow(owner, now);
        const bool atHome = !scanRunning && !scanCache.looking && !sixScan.pending && !sixScan.active;
        // Idle-lease-expiry renewals keep phase Idle. Record real strong
        // delivery only on a valid at-home monitor tick: never from beacons
        // alone and never from stale flow on an off-home/unavailable tick.
        // The first proof time stays fixed for the 5 s recovery cooldown.
        if (atHome && eligible)
            homeRenew.noteIdleDataRestored(owner, now, rxEchoWatch, grantAliveNow, nullptr);
        const bool witnessHome = !expiredSixHome && atHome && (eligible || waitingForData);
        // Pre-observe flow with the same previousWitness observe() will report:
        // the transient submit gate must hold an armed witness, not consume it.
        MtkRxRescan::EchoWatch gateFlow = rxEchoWatch;
        gateFlow.previousWitness = gateFlow.previousWitness || witnessHome;
        const bool idleEvidence = homeRenew.idleBeaconRecoveryEvidence(owner, now, gateFlow,
                                                                      grantAliveNow);
        const bool idleTarget = MtkHomeRenew::idleRecoveryOnly(
            eligible, expiredSixHome, mayScan, mayRenew, grantAliveNow, homeRenew.trigger,
            homeRenew.idleDataRestoredOn(owner), idleEvidence);
        const bool followTarget = eligible && !expiredSixHome && !mayScan && !mayRenew &&
            homeRenew.idleFollowEvidence(owner, now, rxRescan, gateFlow, grantAliveNow);
        const bool mayRecover = expiredSixHome ? !scanRunning && !scanCache.looking && !sixScan.active &&
                                !sixScan.pending && !homeRenew.waiting() && homeRenew.releaseEpoch != grant.epoch :
                                mayScan || mayRenew || mayRenewHeavyLoss || idleTarget || followTarget;
        const bool liveRenewalReady = mayRenewHeavyLoss || (mayRenew && homeRenew.liveReleaseAvailable(owner, now));
        const bool availableForEarlierRecovery = atHome && (mayScan || liveRenewalReady) && !homeRenew.waiting() &&
            homeRenew.releaseEpoch != grant.epoch && !scanCache.attached && !scanCache.cached &&
            !scanCache.partialQueueBlocksRecovery() && !scanCache.partial.active &&
            scanCache.forced == scanCache.forceAssigned &&
            !sixScan.menu.grant && !rxRescan.deferred &&
            ((!scanWanted && !scanCache.waiting && !userScanPending) ||
             (scanWanted && (scanCache.ordinaryQueueParked(now) ||
                             (scanCache.subsetQueueHoldsWanted() && !scanCache.waiting && !userScanPending))));
        // Targeted gate (late5 + late6 + late7): keep late2's mayRecover &&
        // atHome for expired grants, first live BeaconLoss, heavy bursts, and
        // every other existing path. Only non-expired single-renewal candidates
        // with no mayScan/mayRenew left are held back while production submit
        // guards are transiently blocked: (a) verified-AfterScan early renewal,
        // (b) late6 RepeatedBeaconLoss strong-evidence recurrence, and
        // (c) late7 IdleLeaseExpiry real-data-restoration recovery.
        bool earlyAfterScan = false;
        if (!expiredSixHome && !mayScan && !mayRenew && mayRenewHeavyLoss &&
            homeRenew.trigger == MtkHomeRenew::AfterScan) {
            earlyAfterScan = MtkHomeRenew::earlyAfterScanOnly(
                false, false, false, mayRenewHeavyLoss, homeRenew.trigger,
                homeRenew.afterVerifiedHome(owner, rxRescan));
        }
        // Do not gate an active heavy burst (original Heavy path); only the
        // ordinary BeaconLoss recurrence (heavy already expired: field 914557)
        // uses the new same-grant strong-evidence gate.
        // An active heavy burst with a busy-loss beacon cadence belongs to the
        // original HeavyBeaconLoss path; do not gate it here. If beacons cannot
        // produce busyLoss (tu > 150), the recurrence gate may still apply.
        const bool heavyActive = rxEchoWatch.heavyBurstAt && now >= rxEchoWatch.heavyBurstAt &&
            now - rxEchoWatch.heavyBurstAt <= MtkRxRescan::EchoWatch::heavyBurstAgeMs &&
            sample.beaconTu && sample.beaconTu <= 150;
        bool repeatedTarget = false;
        if (!expiredSixHome && !mayScan && !mayRenew && mayRenewHeavyLoss && grantAliveNow &&
            homeRenew.trigger == MtkHomeRenew::RepeatedBeaconLoss && !heavyActive) {
            // observe() will set previousWitness=mayWitness before a trigger; use
            // that same value for the pre-observe evidence check so a witness
            // that is armed on this sample is not consumed while blocked.
            repeatedTarget = MtkHomeRenew::repeatedRecurrenceOnly(
                false, false, false, mayRenewHeavyLoss, homeRenew.trigger, grantAliveNow,
                homeRenew.repeatedBeaconRecurrenceEvidence(owner, now, gateFlow, nullptr));
        }
        const bool gateNeeded = earlyAfterScan || repeatedTarget || idleTarget || followTarget;
        bool earlyBlocked = false;
        if (gateNeeded) {
            MtkHomeRenew::EarlyRenewGate eg{};
            eg.scanRunning = scanRunning;
            eg.scanLooking = scanCache.looking;
            eg.scanAttached = scanCache.attached;
            eg.scanCached = scanCache.cached;
            eg.scanWaiting = scanCache.waiting;
            eg.scanWanted = scanWanted;
            eg.userScanPending = userScanPending;
            eg.parkedOrdinary = scanWanted && scanCache.ordinaryQueueParked(now);
            eg.subsetHoldsWanted = scanCache.subsetQueueHoldsWanted();
            eg.namedHoldsWanted = namedQueueRecoverable(now);
            eg.partialBlocked = recoveryQueueBlocked(now);
            eg.partialActive = scanCache.partial.active;
            eg.forcedMismatch = scanCache.forced != scanCache.forceAssigned;
            eg.menuGrant = sixScan.menu.grant;
            eg.deferred = rxRescan.deferred;
            eg.ownerBlocked = rxRescanOwnerBlock(now) != nullptr;
            eg.stallFreeze = stallFreezeRx;
            eg.commandBlocked = !workLoop || !workLoop->inGate() || cmdTrace.active ||
                                dispatchTrace.depth || uniCmdTimeouts;
            eg.radioBlocked = !rocHeld || joinState != 5 || !linkUp || !portOpen || fwDead || reloadInProgress ||
                awdlRocHeld || awdlPmAsleep || ticks < awdlRadioUntil || parkAwaitRx || parkRelAtMs ||
                disconnectPending || switchPending || deauthPending ||
                (sixEht160 && (!sixRadioReady() || grant.rfBand != MTK_RF_6G || rxRescanLinkBlock()));
            eg.tokenBlocked = now < grant.tokenDeadline[uint8_t(rocTok + 1)];
            eg.grantAlive = now < grant.deadline;
            eg.waitingRenewal = homeRenew.waiting();
            eg.releaseEpochDiff = homeRenew.releaseEpoch != grant.epoch;
            eg.liveReleaseAvailable = homeRenew.liveReleaseAvailable(owner, now);
            const auto &oldGrant = grant.lastConfirmed;
            const bool geometryOk = sixEht160 ? mtkSixRocGeometryMatches(oldGrant, tgtCh, chBw, chCenter) :
                (oldGrant.width == 0 ? oldGrant.sco == 0 && oldGrant.center == tgtCh :
                 oldGrant.sco != 0 && oldGrant.sco == mtkJoinRocSco(tgtCh, oldGrant.center, oldGrant.width, tgtCh, 4 | oldGrant.sco));
            const bool canRenewSixNow = !sixEht160 || (!joinRocPending && !rocWideCfgWord && workLoop &&
                workLoop->inGate() && !cmdTrace.active && !dispatchTrace.depth && !uniCmdTimeouts &&
                oldGrant.token == joinRocTok && now >= grant.tokenDeadline[uint8_t(rocTok + 1)]);
            eg.renewalPreconditions = grant.granted && oldGrant.epoch == grant.epoch && geometryOk &&
                canRenewSixNow && grant.sameTarget(joinRocTok, tgtCh, tgtBssid);
            earlyBlocked = !MtkHomeRenew::canSubmitEarlyRenewal(eg);
        }
        const bool mayStart = MtkHomeRenew::mayStartForGate(mayRecover, atHome, gateNeeded, earlyBlocked);
        const auto trigger = rxEchoWatch.observe(owner, sample, mayStart, expiredSixHome,
                                                 witnessHome, availableForEarlierRecovery,
                                                 mayRenew && rxRescan.recentHome(owner,now));

        // Off-gate diagnostic atomics: current gate decision + last actual
        // action (requested/committed/failed). No setProperty on the gate tick.
        auto storeLoss = [&](uint8_t action, uint8_t result, bool heavy, bool lost, bool early,
                             bool canScan, bool canRenew, bool canRenewHeavy, bool liveAvail,
                             bool repeated, bool idleRenew) {
            const uint64_t bits = uint64_t(action & 7) | (uint64_t(result & 31) << 3) |
                (uint64_t(heavy) << 8) | (uint64_t(lost) << 9) | (uint64_t(early) << 10) |
                (uint64_t(canScan) << 11) | (uint64_t(canRenew) << 12) |
                (uint64_t(canRenewHeavy) << 13) | (uint64_t(liveAvail) << 14) |
                (uint64_t(repeated) << 15) | (uint64_t(idleRenew) << 16);
            const uint64_t meta = (uint64_t(uint32_t(now)) & 0xffffffffULL) |
                (uint64_t(grant.epoch & 0xffff) << 32) | (uint64_t(owner.grant & 0xffff) << 48);
            __atomic_store_n(&rxLossRecoveryMeta, meta, __ATOMIC_RELAXED);
            __atomic_store_n(&rxLossRecoveryBits, bits, __ATOMIC_RELAXED);
        };
        const uint64_t lastMetaPrev = __atomic_load_n(&rxLastActionMeta, __ATOMIC_RELAXED);
        const uint64_t lastBitsPrev = __atomic_load_n(&rxLastActionBits, __ATOMIC_RELAXED);
        const uint32_t lastFailPrev = __atomic_load_n(&rxLastActionFailures, __ATOMIC_RELAXED);
        auto restoreLast = [&]() {
            __atomic_store_n(&rxLastActionMeta, lastMetaPrev, __ATOMIC_RELAXED);
            __atomic_store_n(&rxLastActionBits, lastBitsPrev, __ATOMIC_RELAXED);
            __atomic_store_n(&rxLastActionFailures, lastFailPrev, __ATOMIC_RELAXED);
        };
        auto storeLast = [&](uint8_t action, uint8_t result, uint64_t oldGrant, uint64_t atMs,
                             int rel, int acq, uint8_t phase, bool idlePlan, bool idleFollow) {
            const uint64_t meta = (uint64_t(uint32_t(atMs)) & 0xffffffffULL) |
                (uint64_t(grant.epoch & 0xffff) << 32) | (uint64_t(oldGrant & 0xffff) << 48);
            const uint64_t bits = uint64_t(action & 7) | (uint64_t(result & 31) << 3) |
                (uint64_t(uint8_t(int8_t(rel))) << 8) | (uint64_t(uint8_t(int8_t(acq))) << 16) |
                (uint64_t(phase & 15) << 24) | (uint64_t(idlePlan) << 28) | (uint64_t(idleFollow) << 29) |
                (uint64_t(homeRenew.attempts) << 32);
            __atomic_store_n(&rxLastActionMeta, meta, __ATOMIC_RELAXED);
            __atomic_store_n(&rxLastActionBits, bits, __ATOMIC_RELAXED);
            __atomic_store_n(&rxLastActionFailures, homeRenew.failures, __ATOMIC_RELAXED);
        };
        auto markLastFailed = [&]() {
            const uint64_t meta = __atomic_load_n(&rxLastActionMeta, __ATOMIC_RELAXED);
            uint64_t bits = __atomic_load_n(&rxLastActionBits, __ATOMIC_RELAXED);
            if (!(bits & 7)) return;
            // Replace error/result fields (mask first), never OR over stale bits.
            bits &= ~((uint64_t(31) << 3) | (uint64_t(0xff) << 8) |
                      (uint64_t(0xff) << 16) | (uint64_t(0xf) << 24));
            bits |= (uint64_t(LR_RES_FAILED) << 3) |
                (uint64_t(uint8_t(int8_t(homeRenew.releaseRc))) << 8) |
                (uint64_t(uint8_t(int8_t(homeRenew.acquireRc))) << 16) |
                (uint64_t(unsigned(homeRenew.phase) & 15) << 24);
            __atomic_store_n(&rxLastActionMeta, meta, __ATOMIC_RELAXED);
            __atomic_store_n(&rxLastActionBits, bits, __ATOMIC_RELAXED);
            __atomic_store_n(&rxLastActionFailures, homeRenew.failures, __ATOMIC_RELAXED);
        };
        // A previously committed renewal attempt may fail on a later tick; keep
        // its action/time/oldGrant/attempt and mark failed ONLY for the same
        // attempt (never a later LeaseExpiry failure on an older home-visit).
        auto lastWasRenew = [](uint64_t bits) {
            const uint8_t a = bits & 7;
            return a == LR_ACT_RENEW_REPEATED || a == LR_ACT_RENEW_BEACON ||
                   a == LR_ACT_AFTER_SCAN || a == LR_ACT_AFTER_RENEWAL;
        };
        {
            const uint64_t lastFailures = __atomic_load_n(&rxLastActionFailures, __ATOMIC_RELAXED);
            if (homeRenew.failures > lastFailures) {
                const uint64_t lb = __atomic_load_n(&rxLastActionBits, __ATOMIC_RELAXED);
                if ((lb & 7) && MtkHomeRenew::lastFailureApplies(lastWasRenew(lb), uint32_t(lb >> 32),
                        homeRenew.attempts, uint32_t(lastFailures), homeRenew.failures)) {
                    markLastFailed();
                } else {
                    __atomic_store_n(&rxLastActionFailures, homeRenew.failures, __ATOMIC_RELAXED);
                }
            }
        }
        if ((!mayRecover || earlyBlocked) && eligible && atHome && !homeRenew.waiting() &&
            (rxEchoWatch.witnessedBurstAt || rxEchoWatch.heavyBurstAt || rxEchoWatch.lastHeavyBurstAt)) {
            const char *repeatWhy = nullptr;
            const bool heavyDiag = homeRenew.releaseEpoch != grant.epoch &&
                homeRenew.canRepeatAfterHeavyBeaconLoss(owner, now, &rxRescan, rxEchoWatch.lastDeliveryAt,
                                                        rxEchoWatch.lastHeavyBurstAt, &repeatWhy);
            // Gating diagnostics also carry the idle candidate and its own
            // denial reason (expired/cooldown/release-budget/after-*), not
            // only the repeat path's state.
            const char *idleDiagWhy = nullptr;
            const bool idleDiagEvidence = homeRenew.idleBeaconRecoveryEvidence(
                owner, now, rxEchoWatch, grantAliveNow, &idleDiagWhy);
            const bool idleDiag = MtkHomeRenew::idleRecoveryOnly(
                eligible, expiredSixHome, mayScan, mayRenew, grantAliveNow, homeRenew.trigger,
                homeRenew.idleDataRestoredOn(owner), idleDiagEvidence);
            const char *diagWhy = repeatWhy;
            if (homeRenew.trigger == MtkHomeRenew::IdleLeaseExpiry && idleDiagWhy)
                diagWhy = idleDiagWhy;
            storeLoss(LR_ACT_NONE, (mayRecover && earlyBlocked) ? LR_RES_BLOCKED :
                      lossResultCode(diagWhy ? diagWhy : "no-recover"),
                      false, false, false, mayScan, mayRenew, heavyDiag,
                      homeRenew.liveReleaseAvailable(owner, now), false, idleDiag);
        }
        if (mayRecover && trigger != MtkRxRescan::EchoWatch::None) {
            const bool heavyLoss = trigger == MtkRxRescan::EchoWatch::HeavyBeaconLoss;
            const bool beaconLoss = heavyLoss || trigger == MtkRxRescan::EchoWatch::BeaconLoss;
            if (beaconLoss) {
                // Keep both gap durations and the decision inputs together for the off-gate publisher.
                const uint64_t timing = uint16_t(now - rxEchoWatch.lastDeliveryAt) |
                    (uint64_t(uint16_t(now - sample.beaconMs)) << 16) |
                    (uint64_t(rxEchoWatch.mcuProgressDuringGap(now)) << 32) |
                    (uint64_t(availableForEarlierRecovery) << 33) |
                    (uint64_t(rxEchoWatch.usedEarlyThreshold) << 34);
                __atomic_store_n(&rxBeaconLossTiming, timing, __ATOMIC_RELAXED);
                __atomic_store_n(&rxBeaconLossMs, now, __ATOMIC_RELAXED);
            }
            // A few unrelated completions can keep MAIN from appearing
            // frozen while this peer and the IP interface receive nothing.
            if (expiredSixHome) serviceHeldHome(trigger == MtkRxRescan::EchoWatch::ExpiredBulk || beaconLoss ?
                                                MtkHomeRenew::ExpiredBulk : MtkHomeRenew::Peer);
            else {
                const auto plan = homeRenew.planLoss(owner, now, rxRescan, rxEchoWatch, eligible,
                                                     heavyLoss, beaconLoss, grantAliveNow);
                const bool canHomeFirst = heavyLoss && plan.mayRenewHeavy && plan.mayScan &&
                                          homeRenew.trigger == MtkHomeRenew::LeaseExpiry &&
                                          sixScan.domain == sixDiscoveryMask() &&
                                          MtkSixScan::permits(sixScan.domain, tgtCh);
                const bool liveAvail = homeRenew.liveReleaseAvailable(owner, now);
                uint8_t finalAct = LR_ACT_NONE, finalRes = LR_RES_OTHER;
                auto noteAction = [&](uint8_t action, uint8_t result) {
                    finalAct = action;
                    finalRes = result;
                    storeLoss(action, result, heavyLoss, beaconLoss, plan.earlyRepeat, plan.mayScan,
                              plan.mayRenew, plan.mayRenewHeavy, liveAvail, plan.repeatedRenew,
                              plan.idleRenew);
                };
                // serviceHeldHome true is NOT recovery: it can be a committed
                // request or an abort/acquire failure returning true. Classify
                // from attempts/failures/phase/releaseRc; keep last actual action.
                auto runRenew = [&](uint8_t action, MtkHomeRenew::Demand demand) -> bool {
                    const uint32_t attB = homeRenew.attempts;
                    const uint32_t failB = homeRenew.failures;
                    noteAction(action, LR_RES_REQUESTED);
                    storeLast(action, LR_RES_REQUESTED, owner.grant, now, homeRenew.releaseRc,
                              homeRenew.acquireRc, unsigned(homeRenew.phase), plan.idleRenew, plan.idleFollow);
                    const bool ret = serviceHeldHome(demand, plan.idleRenew, plan.idleFollow);
                    const auto outc = MtkHomeRenew::classifyHeldHome(
                        ret, attB, homeRenew.attempts, failB, homeRenew.failures, homeRenew.phase,
                        homeRenew.releaseRc, homeRenew.acquireRc);
                    if (outc == MtkHomeRenew::HeldRejected) {
                        // No new commit: preserve previous actual action/time/oldGrant.
                        // Mark it failed only when the failure is the same attempt.
                        restoreLast();
                        const uint64_t lb = __atomic_load_n(&rxLastActionBits, __ATOMIC_RELAXED);
                        const bool priorFailed = homeRenew.failures > failB &&
                            MtkHomeRenew::lastFailureApplies(lastWasRenew(lb), uint32_t(lb >> 32),
                                homeRenew.attempts, lastFailPrev, homeRenew.failures);
                        if (priorFailed) markLastFailed();
                        else __atomic_store_n(&rxLastActionFailures, homeRenew.failures, __ATOMIC_RELAXED);
                        noteAction(action, priorFailed ? LR_RES_FAILED : LR_RES_REJECTED);
                        return ret;
                    }
                    if (homeRenew.attempts <= attB) {
                        // Prior pending attempt failed without a new commit; keep
                        // its meta/action; mark failed only for the same attempt.
                        restoreLast();
                        const uint64_t lb = __atomic_load_n(&rxLastActionBits, __ATOMIC_RELAXED);
                        if (homeRenew.failures > failB &&
                            MtkHomeRenew::lastFailureApplies(lastWasRenew(lb), uint32_t(lb >> 32),
                                homeRenew.attempts, lastFailPrev, homeRenew.failures))
                            markLastFailed();
                        else __atomic_store_n(&rxLastActionFailures, homeRenew.failures, __ATOMIC_RELAXED);
                        noteAction(action, LR_RES_FAILED);
                        return ret;
                    }
                    const uint8_t result = (outc == MtkHomeRenew::HeldFailed) ? LR_RES_FAILED
                        : (outc == MtkHomeRenew::HeldCommitted) ? LR_RES_COMMITTED : LR_RES_REQUESTED;
                    storeLast(action, result, owner.grant, now, homeRenew.releaseRc,
                              homeRenew.acquireRc, unsigned(homeRenew.phase), plan.idleRenew, plan.idleFollow);
                    noteAction(action, result);
                    return ret;
                };
                auto runVisit = [&](uint8_t action, bool missed) -> bool {
                    const uint32_t attB = rxRescan.attempts;
                    noteAction(action, LR_RES_REQUESTED);
                    storeLast(action, LR_RES_REQUESTED, owner.grant, now, 0, 0, unsigned(rxRescan.phase), false, false);
                    const bool ret = startRxRescan(now, nullptr, missed);
                    if (rxRescan.attempts == attB) {
                        restoreLast();
                        noteAction(action, LR_RES_REJECTED);
                        return ret;
                    }
                    const bool failed = !ret || rxRescan.phase == MtkRxRescan::Rejected ||
                                        rxRescan.phase == MtkRxRescan::OwnerChanged;
                    storeLast(action, failed ? LR_RES_FAILED : LR_RES_COMMITTED, owner.grant, now,
                              0, 0, unsigned(rxRescan.phase), false, false);
                    noteAction(action, failed ? LR_RES_FAILED : LR_RES_COMMITTED);
                    return ret;
                };
                // No synthetic "plan ready": only an actual branch updates the
                // gate/last-action result; a no-branch loss falls through to
                // action none + plan.reason below.
                // After a verified expiry renewal, a fresh loss during bulk
                // traffic can recur even after another same-channel grant.
                // Try one verified home-channel dwell on that first recurrence.
                if (canHomeFirst && runVisit(LR_ACT_HOME_FIRST, true)) {
                    if (rxRescan.homeOnly && rxRescan.phase == MtkRxRescan::Scanning)
                        setNum("MtkRxRescanAfterExpiry", owner.grant, 64);
                    return true;
                }
                bool renewed = false;
                bool triedRenew = false;
                bool triedVisit = false;
                if (plan.heavyRenew || plan.earlyRepeat || plan.repeatedRenew || plan.idleFollow) {
                    triedRenew = true;
                    renewed = runRenew(LR_ACT_RENEW_REPEATED, MtkHomeRenew::RepeatedBeaconLoss);
                }
                if (!renewed && (plan.beaconRenew || plan.idleRenew)) {
                    triedRenew = true;
                    renewed = runRenew(LR_ACT_RENEW_BEACON, MtkHomeRenew::BeaconLoss);
                }
                if (!renewed && plan.mayScan && !canHomeFirst) {
                    triedVisit = true;
                    if (runVisit(LR_ACT_HOME_VISIT, beaconLoss)) {
                        rxWatch.have_sample = false;
                        rxWatch.watching = false;
                        return true;
                    }
                }
                if (renewed) {
                    rxWatch.have_sample = false;
                    rxWatch.watching = false;
                    return true;
                }
                if (plan.mayRenew && runRenew(restoredByScan ? LR_ACT_AFTER_SCAN : LR_ACT_AFTER_RENEWAL,
                                              restoredByScan ? MtkHomeRenew::AfterScan :
                                                               MtkHomeRenew::AfterRenewal)) {
                    rxWatch.have_sample = false;
                    rxWatch.watching = false;
                    return true;
                }
                if (finalAct == LR_ACT_NONE) {
                    const char *failed = triedRenew ? "renew-failed" :
                        triedVisit ? "visit-failed" :
                        plan.mayRenew ? "after-renewal-failed" : plan.reason;
                    noteAction(LR_ACT_NONE, lossResultCode(failed));
                }
            }
        }
    } else {
        rxEchoWatch = {};
    }
    return false;
}

// Link supervisor (I-096), once a second: MtkSuper.c decides from the counters, this does what it says
void MtkWlan::stallService() {
    // Check a late MIB reply on the work loop, after the normal command
    // services. Never advance the watchdog or its reload clock here.
    if (fivePending.since) {
        if (!(ticks % 1000) || !rxWatchOn || !rxRescanOn || reloadInProgress ||
            tgtRfBand != MTK_RF_5G || stallFreezeRx || !workLoop || !workLoop->inGate() ||
            !lmacMib.fifoReading.ms || lmacMib.stopped || rxWatch.last_released != rxData.released) {
            fivePending = {};
        } else if (lmacMib.fifoReading.serial != fivePending.serial) {
            const auto now = ioNowMs();
            if (fivePending.consume(rxWatch, lmacMib, now, rxData.released) &&
                lmacMibOwner(now) && !uniCmdTimeouts && !homeRenew.waiting() &&
                startFiveRxSurvey(now)) {
                setNum("MtkFiveReplyVisitMs", now, 64);
                rxWatch.have_sample = rxWatch.watching = false;
                return;
            }
        }
    }
    // Only resample a verified short return. Keep the MAIN watchdog,
    // reload decisions and positive recovery proofs on the original clock.
    bool fastRelapse = false;
    if (!(ticks % 100) && rxWatchOn && rxRescanOn && !reloadInProgress &&
        rxRescan.deferred && rxRescan.homeOnly && rxRescan.phase == MtkRxRescan::Proving) {
        const auto stamp = ioNowMs();
        if (!rxRescanOwnerBlock(stamp) && rxRescan.owner == rxRescanOwner() &&
            !scanRunning && !scanCache.looking && !scanCache.partial.active && !stallFreezeRx &&
            workLoop && workLoop->inGate()) {
            fastRelapse = rxRescan.watchReturn(stamp, rxPackets, leasePeerPackets(),
                __atomic_load_n(&rxHomeBeaconMs, __ATOMIC_RELAXED), (uint32_t(tgtBcnInt) * 1024 + 999) / 1000);
        } else rxRescan.burst = {};
    }
    if (ticks % 1000 && !fastRelapse) {
        // The failing TCP trace delivered 5,272 frames between two one-second samples
        // on the new grant. Observe that short window without speeding up the MAIN
        // reload watchdog or issuing a command from the RX callback.
        if (!(ticks % 100) && rxWatchOn && rxRescanOn && !reloadInProgress && !rxRescan.deferred) {
            const uint64_t now = ioNowMs();
            const bool regularSample = ticks % 200 == 0;
            // Observe the next qualified loss on a 100-ms boundary. Leave
            // ordinary burst and lease sampling on their existing cadence.
            const auto owner = rxRescanOwner();
            if (!regularSample && !rxEchoWatch.liveLossSampleDue(now, rxRescan.recentHome(owner,now))) return;
            const bool earlyRenew = homeRenew.earlyRxWindow(owner, now);
            const bool fastWatch = rxEchoWatch.fastPollEligible(
                owner, rxWatchOn && rxRescanOn && !reloadInProgress && !rxRescan.deferred,
                rxRescanOwnerBlock(now) == nullptr && sixRadioReady() &&
                !stallFreezeRx && workLoop && workLoop->inGate() && !cmdTrace.active &&
                !dispatchTrace.depth && !uniCmdTimeouts,
                homeRenew.phase == MtkHomeRenew::Idle || homeRenew.phase == MtkHomeRenew::Restored) &&
                !scanRunning && !scanCache.looking && !scanCache.attached &&
                !recoveryQueueBlocked(now) && !scanCache.partial.active &&
                scanCache.forced == scanCache.forceAssigned &&
                !sixScan.pending && !sixScan.active && !sixScan.menu.grant;
            if (regularSample && serviceHomeGrantExpiry(now)) return;
            if ((regularSample && earlyRenew) || fastWatch) {
                if (rxRescanOwnerBlock(now)) rxEchoWatch = {};
                else servicePeerRxWatch(now, fastWatch ||
                     (homeRenew.phase == MtkHomeRenew::Restored && !scanRunning));
            }
        }
        return;
    }
    // Consume the off-gate worker's result even when monitoring is disabled or the last join was on 5 GHz.
    if (reloadInProgress) {
        rxEchoWatch = {};
        if (rxRescan.deferred) {
            rxRescan.phase = MtkRxRescan::OwnerChanged;
            rxRescan.deferred = false;
        }
        rxWatch.have_sample = false;
        int rc = __atomic_load_n(&reloadResult, __ATOMIC_ACQUIRE);
        if (rc == MTK_RELOAD_PENDING) return;
        reloadInProgress = 0;
        reloadResult = MTK_RELOAD_PENDING;
        if (rc) {
            fwDead = true;
            stallReloadFails++;
            step("stall: reload failed, the firmware stays stopped");
        } else {
            fwDead = false;
            scanWanted = true;
            cmKick = true;
            rejoinPending = true;
            lastResult = MTK_JOIN_AP_LEFT;
            cmFails = 0;
            rejoinAt = ticks + REJOIN_DELAY_TICKS;
            uint64_t t1, ns;
            clock_get_uptime(&t1);
            absolutetime_to_nanoseconds(t1 - reloadT0, &ns);
            stallLastReloadMs = (uint32_t)(ns / 1000000);
            step("stall: chip reset and firmware reloaded, rejoining");
        }
        publishStall();
        return;
    }
    // A wedged device can block a DMA-index MMIO read for seconds. Observe host-side releases and submitted
    // Ethernet packets on the work loop. An idle station or a known off-channel interval is allowed to be quiet.
    tickStageRaw = 51;
    if (rxWatchOn) {
        const uint64_t now = fastRelapse ? rxRescan.burst.sampled : ioNowMs();
        const bool renewing = homeRenew.epoch == joinParkGrant.epoch &&
                              (homeRenew.waiting() || homeRenew.phase == MtkHomeRenew::Failed);
        const bool onChannel = !rocHeld || (!renewing && joinState == 5 &&
                               joinParkGrant.active(now, joinRocTok, tgtCh, tgtBssid));
        // Keep the ordinary watchdog counting during our own bounded grant transition,
        // including a missing acquire reply or missing exact grant for that token.
        const bool refreshOwner = leaseRefreshCurrent() && leaseRefresh.next == joinParkGrant.epoch &&
                                  leaseRefresh.token == joinRocTok &&
                                  (leaseRefresh.waiting() || leaseRefresh.phase == MtkLeaseRefresh::Failed);
        const bool failedSixRenewal = rocHeld && homeRenew.epoch == joinParkGrant.epoch &&
                                      homeRenew.phase == MtkHomeRenew::Failed && !rxRescanLinkBlock() &&
                                      joinParkGrant.sameTarget(joinRocTok, tgtCh, tgtBssid);
        const bool eligible = !fwDead && linkUp && portOpen && (onChannel || refreshOwner || failedSixRenewal) &&
                              !awdlRocHeld && !scanRunning && !awdlPmAsleep;
        if (rxRescan.deferred) {
            if (scanCache.partial.active && scanCache.partial.recoveryProbe) return;
            const bool sameOwner = !rxRescanOwnerBlock(now) && rxRescan.owner == rxRescanOwner();
            const auto peer = leasePeerPackets();
            const auto beaconMs = __atomic_load_n(&rxHomeBeaconMs, __ATOMIC_RELAXED);
            const uint32_t beaconIntervalMs = (uint32_t(tgtBcnInt) * 1024 + 999) / 1000;
            const bool relapse = sameOwner && (rxRescan.homeRelapsed(now, rxPackets, peer, beaconMs, beaconIntervalMs) ||
                (fastRelapse && rxRescan.burstRelapsed(now, rxPackets, peer, beaconMs, beaconIntervalMs)));
            if (!(ticks % 1000)) rxRescan.observe(now, sameOwner, rxPackets, peer, beaconMs, beaconIntervalMs);
            if (rxRescan.pending() && !relapse) return;
            if (eligible && sameOwner && !scanCache.looking && !scanCache.partial.active &&
                !scanCache.partialQueueBlocksRecovery() && scanCache.forced == scanCache.forceAssigned &&
                !sixScan.active && !sixScan.pending && !sixScan.menu.grant && sixRadioReady() &&
                !cmdTrace.active && !dispatchTrace.depth && !uniCmdTimeouts &&
                joinParkGrant.deadline - now >= MtkRxRescan::scanMs + MtkRxRescan::proofMs + 1000 &&
                rxRescan.retryFull(rxRescanOwner(), now, rxPackets, peer, beaconMs, beaconIntervalMs)) {
                endQueuedSubsetForRecovery();
                if (!scanStart(true)) {
                    if (relapse) setNum("MtkRxRescanRelapseMs", now, 64);
                    return;
                }
                rxRescan.phase = MtkRxRescan::Rejected;
            }
            // A busy radio must leave the original proof deadline intact.
            if (rxRescan.pending()) return;
            rxRescan.deferred = false;
            if (ticks % 1000) return;
            rxWatch.have_sample = false;
            rxWatch.watching = false;
            if (eligible && sameOwner && rxRescan.lostOnReturn(rxRescanOwner(), rxPackets, peer, beaconMs) &&
                serviceHeldHome(MtkHomeRenew::LostOnReturn)) return;
            if (eligible && rxRescan.shouldReload(sameOwner, scanRunning, rxPackets, peer)) {
                rxWatch = rxRescan.reloadDecision;
                rxWatch.last_action_ms = now;
                reload("MAIN RX did not recover after the RF3 watchdog scan");
                return;
            }
        }
        // A failed same-channel attempt must not consume the existing scan
        // fallback. Its owner and the still-frozen IP delivery must agree.
        if (eligible && failedSixRenewal && homeRenew.needsBeaconFallback(rxRescanOwner(), rxPackets) &&
            startRxRescan(now, nullptr, true)) {
            rxWatch.have_sample = false;
            rxWatch.watching = false;
            return;
        }
        mtk_rxwatch decision = rxWatch;
        const uint32_t st = mtk_rxwatch_step(&decision, now, rxData.released, rxMcu.released, txPackets, eligible);
        const auto recoveryOwner = rxRescanOwner();
        const bool restoredByScan = rxRescan.restoredOn(recoveryOwner);
        const bool restoredByRenewal = homeRenew.canRepeat(recoveryOwner, now);
        const auto retry = restoredByScan ? MtkHomeRenew::AfterScan : MtkHomeRenew::AfterRenewal;
        // Preserve the earned reload if the bounded visit cannot start.
        // A MAIN visit is never eligible to authorize another MAIN visit.
        const bool earlyFive = st == MTK_RXW_IDLE && eligible && tgtRfBand == MTK_RF_5G &&
            decision.watching && !stallFreezeRx && workLoop && workLoop->inGate() &&
            MtkSaeHome::earlyVisit(rxWatch, lmacMib, now, rxData.released, rxMcu.released, txPackets);
        if (!earlyFive && st == MTK_RXW_IDLE && eligible && rxRescanOn && tgtRfBand == MTK_RF_5G &&
            wantSae && !stallFreezeRx && workLoop && workLoop->inGate() && lmacMibOwner(now))
            fivePending.arm(rxWatch, decision, lmacMib, now);
        if ((st == MTK_RXW_RELOAD || earlyFive) && startFiveRxSurvey(now)) {
            if (earlyFive) setNum("MtkFiveEarlyVisitMs", now, 64);
            rxWatch.have_sample = rxWatch.watching = false;
            return;
        }
        if (st == MTK_RXW_RELOAD &&
            (startRxRescan(now, &decision) || ((restoredByScan || restoredByRenewal) && serviceHeldHome(retry)))) {
            rxWatch.have_sample = false;
            rxWatch.watching = false;
            return;
        }
        rxWatch = decision;
        if (st == MTK_RXW_RELOAD) {
            reload("MAIN RX stopped releasing descriptors while TX and MCU RX progressed");
            return;
        }
        if (servicePeerRxWatch(now, eligible)) return;
    }
    if (!super.stall_ms) return;
    if (isMt7927 && tgtCh > 14 && !stall5g && (linkUp || joinState != 0 || rocHeld)) {
        // d69: count the skip. Without this a 5 GHz boot looks identical to "the supervisor never tripped". The
        // target channel remains available for failure diagnostics after joinTeardown(), so the live join/ROC state
        // also has to be present before the off-channel exclusion applies.
        stall5gSkips++;
        setNum("MtkStall5gSkips", stall5gSkips);
        setNum("MtkStallLinkUp", (linkUp && portOpen) ? 1 : 0);
        return;
    }
    tickStageRaw = 52;
    mtk_super_in in = {};
    in.now_ms = ticks;
    in.link = linkUp && portOpen;
    in.fw_dead = fwDead;
    in.rx_frames = rxFrames;
    in.tx_queued = txQueued;
    in.tx_freed = txFreed;
    in.txs_records = txsRecords;
    in.txs_ack_err = txsAckErr;
    switch (mtk_super_step(&super, &in)) {
    case MTK_SUPER_PROBE:
        tickStageRaw = 53;
        keepalive(true);
        tickStageRaw = 54;
        break;
    case MTK_SUPER_REJOIN:
        // the AP stopped acknowledging us without a deauth: the same path as a deauth, the manager rejoins
        step("stall: the AP no longer acknowledges frames, rejoining");
        deauthPendingReason = 0;
        deauthPendingObserved = false;              // the supervisor decided this, no frame carried it
        deauthPending = true;
        break;
    case MTK_SUPER_RELOAD:
        tickStageRaw = 55;
        reload(fwDead ? "firmware unresponsive" : stallFreezeRx ? "test (frozen rx)" : "tx tokens or tx status stopped");
        tickStageRaw = 56;
        break;
    default:
        break;
    }
    publishStall();
}

void MtkWlan::publishStall() {
    if (super.probes || super.reloads || super.capped || stallReloadFails) {
        char s[160];
        snprintf(s, sizeof(s), "probes %u idle-ok %u rejoins %u reloads %u failed %u capped %u last-reload-ms %u", super.probes,
                 super.idle_ok, super.rejoins, super.reloads, stallReloadFails, super.capped, stallLastReloadMs);
        setProperty("MtkStall", s);
    }
}

// Chip reset, firmware reload and rejoin without detaching anything: the front end and its interface stay, the link
// goes down and the connection manager rejoins the wanted network (native: macOS sees a link loss and its join result).
// Runs on the gate from the tick; blocks it for the firmware download (about a second).
int MtkWlan::reload(const char *why) {
    if (reloadInProgress) return 0;             // All requesters run on the work loop. Coalesce until the tick consumes the result.
    // d266 (issue112): nothing below may hold the gate. The postmortem, joinTeardown, chip bring-down/up and
    // hwInit all moved to the reload thread: on the wedged chip each of them can stall for seconds (MMIO polls,
    // registry writes contending with the front end), and a stalled tick takes configd/watchdogd down with it.
    // The gate flips RAM-only state and arms the thread; the tick completes the rejoin state in stallService.
    uint64_t t0;
    clock_get_uptime(&t0);
    reloadT0 = t0;
    markSerStage(MtkSerFirst::Reload);
    strlcpy(reloadWhyBuf, why, sizeof(reloadWhyBuf));
    reloadStageRaw = 1;
    fwDead = true;                              // the teardown below must not wait 3 s per firmware command
    // LANE A: the attempt ends here, before joinTeardown(0) and before the firmware is restarted. endReload()
    // bumps the epoch whether the reload succeeds or fails, so no later attempt is compared across firmware.
    att.endReload(ticks, joinState, 0xff, 0xffffffffu, 0xffffffffu, attCounts());
    reloadStageRaw = 4;
    reloadResult = MTK_RELOAD_PENDING;
    reloadInProgress = 1;
    if (reloadCall) thread_call_enter1(reloadCall, this);
    // d350: with no reload thread (netStage allocation failed) the pending state would never be completed and the
    // radio would stay dead with every counter claiming recovery was in flight. Report the failure through the
    // existing outcome path instead, so the tick counts it and the supervisor can stop retrying.
    else reloadResult = -9;
    return 0;
}

// Off-gate reload (d266): postmortem publish, join teardown, scan/FE notification, chip bring-down/up, hwInit.
// Only the hardware and the result slot are touched here; the tick applies the outcome under the gate.
void MtkWlan::reloadThread(void *owner, void *) {
    MtkWlan *self = static_cast<MtkWlan *>(owner);
    if (!self) return;
    // Let the gate action that requested recovery finish before touching its rings and join state.
    self->workLoop->runAction([](OSObject *o, void *, void *, void *, void *) -> IOReturn {
        auto *w = static_cast<MtkWlan *>(o);
        w->reloadStageRaw = 2;
        w->scanRunning = false;
        const unsigned pending = w->scanCache.waiting + w->scanCache.attached + w->scanCache.cached;
        w->scanCache = MtkScanCache{};
        w->setNum("MtkForcedScanAcceptedId", w->scanCache.forced);
        w->scanNotify(pending ? pending : 1, -1, 0);
        return kIOReturnSuccess;
    }, self);
    char pm[200];
    snprintf(pm, sizeof(pm), "%s | seq %u | irq %08x | inflight %u queued %u", self->reloadWhyBuf,
             self->mcuSeq & 0xf, self->irqStatusOr, (unsigned)self->txInFlight, (unsigned)self->txQueued);
    self->setProperty("MtkStallPostMortem", pm);
    IOLog("MtkWlan: reload: %s\n", pm);
    self->joinTeardown(0);
    self->reloadStageRaw = 3;
    for (uint16_t i = 0; i < self->txData.n; i++) self->txBusy[i] = false;
    self->txInFlight = 0;
    self->stallFreezeRx = false;
    // d273: the post-cold-boot ROM intermittently refuses the download handshake (patch fails after the
    // ownership is fine). Retry the whole bring-down/up sequence up to 3 times: WFSYS reset first, then
    // ownership + hwStart, and only the final attempt falls back to the PCIe function level reset.
    int rc = -4;
    for (int attempt = 0; attempt < 3 && rc; attempt++) {
        self->fwOwn();
        // d274: the download is rejected while the firmware is still running its old image with the DMA live
        // (I-081). Stop the DMA engines and reset WFSYS before every attempt, like the shutdown quiesce does,
        // so the ROM re-enters the download mode instead of answering the semaphore and then refusing the patch.
        self->rawWrite(0xd4208u, self->rawRead(0xd4208u) & ~(1u | 4u));
        self->pollMsec(0xd4208u, 2u | 8u, 0, 100, 1);
        self->rmw(0x7c000140u, 1u << 4, 1u << 4);
        self->pollMsec(0x7c000140u, 1u << 4, 1u << 4, 500, 10);
        IOSleep(1000);                    // d275: cold-boot ROM needs the settle before PATCH_START
        rc = self->drvOwn() > 0 ? self->hwStart() : -4;
        self->reloadStageRaw = 5;
        if (rc && attempt == 2 && rc != -3 && self->pciFlr()) {
            self->fwOwn();
            if (self->drvOwn() > 0) rc = self->hwStart();
        }
        if (rc) IOSleep(50);
    }
    if (rc) {
        self->reloadStageRaw = 8;
        __atomic_store_n(&self->reloadResult, rc, __ATOMIC_RELEASE);
        return;
    }
    self->reloadStageRaw = 7;
    rc = self->hwInit(true) ? -8 : 0;
    self->reloadStageRaw = 9;
    __atomic_store_n(&self->reloadResult, rc, __ATOMIC_RELEASE);
}

// 0.13.2d29: one-shot PM-only self-test (boot-arg mtkawdlpmtest=1). One on-machine run otherwise conflates two
// failures: "the Null data frame never left the TX ring" and "the ROC command killed the firmware channel". This
// sends exactly two data frames, PM=1 then PM=0, and never calls uniCmd(UNI_ROC, ...), roc() or opAwdlRocAbort.
// The outcome is published (MtkAwdlPmTest / MtkAwdlPmTestRc) so ioreg shows it without a debugger. No retry: a
// failing TX ring would otherwise be re-reported once a second for as long as the boot arg is set.
void MtkWlan::awdlPmTestService() {
    if (!awdlPmTestOn || awdlPmTestState >= 2) return;
    if (!awdlPmOn) {
        // mtkawdlpm=0 switches the real handshake off; measuring a path that is disabled would be reading noise
        setProperty("MtkAwdlPmTest", "blocked-mtkawdlpm0");
        awdlPmTestState = 2;
        return;
    }
    if (awdlPmTestState == 0) {
        if (!linkUp) return;                    // the boot-time "armed" property stays readable while we wait
        int rc = txNullData(true);
        if (rc) {
            setProperty("MtkAwdlPmTest", "pm1-failed");
            setNum("MtkAwdlPmTestRc", (uint32_t)rc);
            awdlPmTestState = 2;
            return;
        }
        setProperty("MtkAwdlPmTest", "pm1-ok");
        setNum("MtkAwdlPmTestRc", 0);
        awdlPmAsleep = true;                    // same meaning as the real window path: the AP was told PM=1
        IOSleep(2);                             // the donor waits 2 ms after PM=1 before it asks for the channel
        awdlPmTestAt = ticks;
        awdlPmTestState = 1;
        return;
    }
    // state 1: hold PM=1 for one second, not the literal next tick (TICK_US is 1000, so that would be 1 ms). Both the
    // real window and the donor's 2 ms PM=1 -> ROC gap live on the 100 ms..2 s scale; 1 ms would tell us nothing
    // about whether the AP had time to buffer. This is a pacing choice, not a wait for a condition.
    if (ticks - awdlPmTestAt < 1000) return;
    int rc = txNullData(false);
    if (rc) {
        setProperty("MtkAwdlPmTest", "pm0-failed");
        setNum("MtkAwdlPmTestRc", (uint32_t)rc);
        // keep awdlPmAsleep: the AP may still believe we are asleep, and the real window path must be told so
    } else {
        setProperty("MtkAwdlPmTest", "pm1-pm0-ok");
        setNum("MtkAwdlPmTestRc", 0);
        awdlPmAsleep = false;
    }
    awdlPmTestState = 2;
}

void MtkWlan::timerFired(OSObject *owner, IOTimerEventSource *) {
    MtkWlan *self = OSDynamicCast(MtkWlan, owner);
    if (self) self->tick();
}

// Renew a 6 GHz EHT160 home grant. Busy links may renew before expiry
// with traffic proof. Quiet links require expiry and advancing home beacons.
bool MtkWlan::serviceHomeGrantExpiry(uint64_t now) {
    auto &g = joinParkGrant;
    auto &h = homeRenew;
    if (!isMt7927 || tgtRfBand != MTK_RF_6G || !wantSae || !ehtActive || !he160Active || chBw != 3) {
        if (h.expiryCount) h.resetExpiryFlow();
        return false;
    }
    h.select(g.epoch);
    const auto owner = rxRescanOwner();
    const uint64_t notBefore = g.notBeforeExpiry();
    const uint64_t beaconMs = __atomic_load_n(&rxHomeBeaconMs, __ATOMIC_RELAXED);
    const bool sameGrant = g.granted && g.rfBand == MTK_RF_6G && g.epoch &&
                           g.lastConfirmed.epoch == g.epoch && g.lastConfirmed.token == joinRocTok &&
                           mtkSixRocGeometryMatches(g.lastConfirmed, tgtCh, chBw, chCenter) &&
                           g.sameTarget(joinRocTok, tgtCh, tgtBssid);
    const bool ownerCurrent = owner.grant == g.epoch && owner.firmware == att.epoch() &&
                              owner.attempt == att.attemptsStarted() && owner.token == joinRocTok;
    const bool clearQueue = !scanWanted && !userScanPending && !scanCache.waiting && !scanCache.cached;
    const bool parkedOrdinary = scanWanted && scanCache.ordinaryQueueParked(now);
    // roc(true) sets scanBusy while the home token is held to suppress the
    // TX token sweep. The scan state and queue below describe physical work.
    const bool eligible = notBefore && sameGrant && ownerCurrent && rocHeld &&
        joinState == 5 && linkUp && portOpen && ifEnabled && sixRadioReady() && !h.waiting() &&
        h.phase != MtkHomeRenew::Failed && h.releaseEpoch != g.epoch && h.expiryAttemptEpoch != g.epoch &&
        !fwDead && !reloadInProgress && !stallFreezeRx && !scanRunning &&
        (clearQueue || parkedOrdinary || scanCache.subsetQueueHoldsWanted()) &&
        !scanCache.looking && !scanCache.attached &&
        !scanCache.partialQueueBlocksRecovery() && !scanCache.partial.active &&
        scanCache.forced == scanCache.forceAssigned &&
        !sixScan.active && !sixScan.pending && !sixScan.menu.grant && !rxRescan.deferred &&
        !awdlRocHeld && !awdlRocGranted && !awdlPmAsleep && ticks >= awdlRadioUntil &&
        !joinRocPending && !parkAwaitRx && !parkRelAtMs && !disconnectPending && !switchPending &&
        !deauthPending && !rocWideCfgWord && workLoop && workLoop->inGate() &&
        !cmdTrace.active && !dispatchTrace.depth && !uniCmdTimeouts && !rxRescanLinkBlock();
    if (!eligible) {
        h.resetExpiryFlow();
        return false;
    }

    const bool busyDue = h.expiryFlowDue(owner, now, notBefore, rxPackets, txPackets,
                                        leasePeerPackets(), beaconMs, tgtBcnInt, true);
    const bool idleDue = !busyDue && clearQueue && !scanCache.hot(now) &&
                          h.idleExpiryDue(owner, now, notBefore, tgtBcnInt);
    if (!busyDue && !idleDue) return false;
    const uint64_t expiredEpoch = g.epoch;
    const uint32_t attemptsBefore = h.attempts;
    const bool submitted = serviceHeldHome(idleDue ? MtkHomeRenew::IdleLeaseExpiry : MtkHomeRenew::LeaseExpiry);
    if (h.attempts != attemptsBefore) {
        h.expiryWithParkedScan = parkedOrdinary;
        h.markExpiryAttempt(expiredEpoch);
        h.resetExpiryFlow();
    }
    return submitted;
}

// Renew a home grant near its deadline on proven demand. Earlier RF3
// recovery needs witnessed home-beacon loss or a prior restoration.
bool MtkWlan::serviceHeldHome(MtkHomeRenew::Demand demand, bool idlePlan, bool idleFollow) {
    auto &h = homeRenew;
    auto &g = joinParkGrant;
    const bool sixEht160 = tgtRfBand == MTK_RF_6G && wantSae && ehtActive && he160Active && chBw == 3;
    h.select(g.epoch);
    if (!rocHeld || !isMt7927 || (!sixEht160 && tgtCh <= 14) || joinState != 5 || !linkUp || !portOpen ||
        fwDead || reloadInProgress || scanRunning || awdlRocHeld || awdlPmAsleep || ticks < awdlRadioUntil ||
        parkAwaitRx || parkRelAtMs || disconnectPending || switchPending || deauthPending ||
        (sixEht160 && (g.rfBand != MTK_RF_6G || rxRescanLinkBlock() || !sixRadioReady() ||
                      sixScan.active || sixScan.pending || scanCache.looking || rxRescan.deferred)) ||
        !g.sameTarget(joinRocTok, tgtCh, tgtBssid)) {
        // A same-grant interruption must not carry pre-interruption traffic
        // forward as a fresh loss. The next burst must qualify on its own.
        if ((h.idleConfirmedAt || h.idleRegrantEpoch) && rxEchoWatch.sampled) rxEchoWatch = {};
        h.fail(rxData.released, rxPackets);
        return false;
    }
    if (!h.waiting() && ticks % 100 != 0) return false;
    const uint64_t now = ioNowMs();
    if (h.phase == MtkHomeRenew::Failed) {
        // A late independent recovery allows the ordinary watchdog to monitor
        // this live lease again. Do not credit it to our timed-out attempt.
        if (g.granted && now < g.deadline && rxData.released > h.mainAtGrant && rxPackets != h.packetsAtGrant)
            h.phase = MtkHomeRenew::Idle;
        return false;
    }
    if (h.waiting()) {
        // A missing command reply can still precede the proper asynchronous grant.
        // The normal join waiter's looser status flag cannot attest ownership here.
        if (now >= h.waitUntil || (!g.granted && !g.pending) || now >= g.deadline ||
            (h.sixOwner.grant && (!sixEht160 || !(h.sixOwner == rxRescanOwner())))) {
            h.fail(rxData.released, rxPackets);
        } else if (g.granted && h.phase == MtkHomeRenew::WaitGrant) {
            ++h.grants;
            h.received = g.lastConfirmed;
            h.phase = MtkHomeRenew::WaitData;
            // A new wait starts without any stale idle confirmation/data proof;
            // finishIdleRenewal re-arms only the beacon confirmation for
            // IdleLeaseExpiry.
            h.idleConfirmedAt = 0;
            h.idleDataRestoredAt = 0;
            h.mainAtGrant = rxData.released;
            h.packetsAtGrant = rxPackets;
            if (sixEht160) h.peerAtGrant = leasePeerPackets();
            h.beaconProofAfter = now;
            h.waitUntil = now + (h.trigger == MtkHomeRenew::IdleLeaseExpiry ? 1000 : 10000);
        } else if (g.granted && h.phase == MtkHomeRenew::WaitData) {
            const uint64_t beacon = __atomic_load_n(&rxHomeBeaconMs, __ATOMIC_RELAXED);
            if (h.trigger == MtkHomeRenew::IdleLeaseExpiry) {
                // Do not count a burst measured partly before confirmation.
                if (h.finishIdleRenewal(now, beacon)) rxEchoWatch = {};
            } else if (rxData.released > h.mainAtGrant && rxPackets != h.packetsAtGrant &&
                       (!sixEht160 || (leasePeerPackets() > h.peerAtGrant && h.beaconRecoveryProof(now, beacon)))) {
                h.phase = MtkHomeRenew::Restored;
                h.restoredAt = now;
                // The follow-up path needs a fresh post-restore baseline.
                if (h.idleRegrantEpoch && h.idleRegrantEpoch == g.epoch) rxEchoWatch = {};
                h.idleConfirmedAt = 0;
                h.idleDataRestoredAt = 0;
                ++h.restores;
                ++parkRestores;
            }
        }
        return false;
    }
    const auto old = g.lastConfirmed;
    const bool geometryMatches = sixEht160 ? mtkSixRocGeometryMatches(old, tgtCh, chBw, chCenter) :
        (old.width == 0 ? old.sco == 0 && old.center == tgtCh :
         old.sco != 0 && old.sco == mtkJoinRocSco(tgtCh, old.center, old.width, tgtCh, 4 | old.sco));
    const bool canRenewSix = !sixEht160 || (!joinRocPending && !rocWideCfgWord && workLoop && workLoop->inGate() &&
                                           !cmdTrace.active && !dispatchTrace.depth && !uniCmdTimeouts &&
                                           old.token == joinRocTok && now >= g.tokenDeadline[uint8_t(rocTok + 1)]);
    const auto owner = rxRescanOwner();
    const bool beaconDemand = MtkHomeRenew::isBeaconLoss(demand);
    const bool beforeExpiry = sixEht160 && demand == MtkHomeRenew::LeaseExpiry &&
                              now < g.deadline && MtkHomeRenew::inExpiryRenewalWindow(now, g.notBeforeExpiry());
    const bool liveDemand = beforeExpiry || beaconDemand || demand == MtkHomeRenew::AfterScan ||
                            demand == MtkHomeRenew::AfterRenewal || demand == MtkHomeRenew::LostOnReturn;
    const bool parkedOrdinary = scanWanted && scanCache.ordinaryQueueParked(now);
    const bool beaconOwner = demand == MtkHomeRenew::RepeatedBeaconLoss ?
        (idleFollow ? h.idleFollowEvidence(owner, now, rxRescan, rxEchoWatch, now < g.deadline) :
         h.canRepeatAfterHeavyBeaconLoss(owner, now, &rxRescan, rxEchoWatch.lastDeliveryAt,
                                         rxEchoWatch.lastHeavyBurstAt)) :
        (demand == MtkHomeRenew::BeaconLoss &&
         h.allowBeaconSubmit(owner, now, rxRescan, rxEchoWatch, now < g.deadline, idlePlan));
    const bool recoverBeacon = beaconDemand && beaconOwner &&
        !rxRescanOwnerBlock(now) && !stallFreezeRx && !scanCache.attached && !scanCache.cached &&
        !recoveryQueueBlocked(now) && !scanCache.partial.active &&
        scanCache.forced == scanCache.forceAssigned &&
        !sixScan.menu.grant && ((!scanWanted && !scanCache.waiting && !userScanPending) ||
                                parkedOrdinary ||
                                (scanCache.subsetQueueHoldsWanted() && !scanCache.waiting && !userScanPending) ||
                                namedQueueRecoverable(now));
    const bool releaseAvailable = sixEht160 && h.releaseEpoch != g.epoch;
    const bool liveRecovery = h.liveReleaseAvailable(owner, now) &&
        (recoverBeacon || (demand == MtkHomeRenew::AfterScan && rxRescan.restoredOn(owner)) ||
         (demand == MtkHomeRenew::AfterRenewal && h.canRepeat(owner, now)) ||
         (demand == MtkHomeRenew::LostOnReturn &&
          rxRescan.lostOnReturn(owner, rxPackets, leasePeerPackets(),
                                __atomic_load_n(&rxHomeBeaconMs, __ATOMIC_RELAXED))));
    const bool mayRelease = releaseAvailable && now < g.deadline && (beforeExpiry || liveRecovery);
    if (!g.granted || old.epoch != g.epoch || !geometryMatches || !canRenewSix ||
        (sixEht160 && !releaseAvailable) ||
        (liveDemand ? !mayRelease : now < g.deadline)) {
        h.demand.have_sample = false;
        return false;
    }
    const bool peerDemand = sixEht160 && (demand == MtkHomeRenew::Peer || demand == MtkHomeRenew::ExpiredBulk ||
                                          demand == MtkHomeRenew::LeaseExpiry || demand == MtkHomeRenew::IdleLeaseExpiry);
    if (!mayRelease && !peerDemand && !h.stalled(now, rxData.released, rxMcu.released, txPackets)) return false;
    // Renewal may preempt a waiting 2.4 GHz subset: end its ticket with the
    // normal failure before the home grant epoch changes under it.
    endQueuedSubsetForRecovery();
    // A sole never-started named queue was allowed by the gates above. Cancel it
    // with this same time sample before the grant epoch changes; if the
    // pre-commit recheck fails, abort rather than silently reusing its slot.
    const bool namedQueued = scanCache.partial.queued && scanCache.partial.named.count &&
                             !scanCache.partial.queuedSubset;
    if (namedQueued && !endQueuedNamedForRecovery(now)) {
        h.demand.have_sample = false;
        return false;
    }
    // A new renewal attempt invalidates any prior idle confirmation/data
    // proof; those only describe the already-finished idle renewal.
    h.idleConfirmedAt = 0;
    h.idleDataRestoredAt = 0;
    h.idleRegrantEpoch = 0;
    ++h.attempts;
    ++parkRestoreAttempts;
    h.previous = old;
    h.requested = h.received = {};
    h.previousDeadline = g.deadline;
    h.issuedAt = now;
    h.trigger = demand;
    if (beaconDemand) h.beaconLossOwner = owner;
    h.acquireRc = -99;
    h.sixOwner = {};
    if (sixEht160) {
        // The host's deadline does not prove the firmware retired its token.
        // Require the same terminal abort receipt for live and expired renewals.
        h.releaseEpoch = old.epoch;
        if (mayRelease && !beforeExpiry) h.noteLiveRelease(owner, now);
        else h.selectLiveReleaseAssociation(owner);
        h.releaseRc = abortJoinGrant(old.token, 500);
        const bool sameGrant = old.epoch == g.epoch && owner.firmware == att.epoch() &&
                               owner.attempt == att.attemptsStarted() && old.token == joinRocTok &&
                               g.sameTarget(old.token, tgtCh, tgtBssid);
        if (!h.releaseRc && sameGrant) {
            g.clear();
            rocGrant = false;
            rocStatus = 0xff;
        }
        if (h.releaseRc || !sameGrant || !(owner == rxRescanOwner()) || rxRescanLinkBlock()) {
            h.phase = MtkHomeRenew::WaitGrant;
            h.fail(rxData.released, rxPackets);
            return true;
        }
    }
    // Arm the new generation before sending a command that can drain its grant inline.
    h.acquireRc = parkRestoreRc = roc(true, true, sixEht160);
    h.requested = g.lastRequest;
    h.select(g.epoch);
    h.phase = MtkHomeRenew::WaitGrant;
    h.waitUntil = ioNowMs() + 10000;
    if (sixEht160) {
        h.sixOwner = owner;
        h.sixOwner.grant = old.epoch + 1;
        h.sixOwner.token = h.requested.token;
        if (idlePlan && demand == MtkHomeRenew::BeaconLoss && g.epoch == h.sixOwner.grant)
            h.idleRegrantEpoch = g.epoch;
        if (!(h.sixOwner == rxRescanOwner()) || rxRescanLinkBlock())
            h.fail(rxData.released, rxPackets);
    }
    if (parkRestoreRc != 0 && parkRestoreRc != -11 && parkRestoreRc != -12 &&
        !(sixEht160 && parkRestoreRc == -17)) h.fail(rxData.released, rxPackets);
    return g.epoch != h.previous.epoch;
}

bool MtkWlan::earlyParkDue() {
    const auto &g = joinParkGrant;
    const uint64_t mark = __atomic_load_n(&ipHomeProgress, __ATOMIC_ACQUIRE);
    if (!ipHomeDone || !ipHomeWide || !ipHomeEpoch || ipHomeEpoch != g.epoch ||
        mark != ((ipHomeEpoch << 8) | (uint8_t)MtkIpHomeStage::Released) ||
        !ipHomeEligible() || !g.sameTarget(joinRocTok, tgtCh, tgtBssid) || !htActive ||
        joinState != 5 || !ifEnabled || !linkUp || !portOpen || !ptkInstalled ||
        fwDead || reloadInProgress || scanRunning || scanBusy || scanWanted || userScanPending ||
        awdlRocHeld || awdlPmAsleep || ticks < awdlRadioUntil || disconnectPending || switchPending ||
        deauthPending || rocHeld || parkAwaitRx || parkRelAtMs || joinRocPending ||
        dispatchTrace.depth || cmdTrace.active || !workLoop || !workLoop->inGate()) {
        earlyPark.pause(); return false;
    }
    const uint64_t now = ioNowMs();
    if (earlyPark.usedEpoch == ipHomeEpoch ||
        (earlyPark.sampling && earlyPark.epoch == ipHomeEpoch && now >= earlyPark.previous.ms &&
         now - earlyPark.previous.ms < 250)) return false;
    uint64_t peer = 0;
    for (auto &bin : peerIpWidth) peer += __atomic_load_n(&bin, __ATOMIC_RELAXED);
    const MtkEarlyPark::Sample s = {now, peer, __atomic_load_n(&peerIpWidth[2], __ATOMIC_RELAXED),
                                    rxData.released, rxMcu.released, rxPackets, txPackets};
    if (!earlyPark.observe(ipHomeEpoch, s)) return false;
    char detail[192];
    snprintf(detail, sizeof(detail), "attempt %u epoch %llu quietMs %llu main %llu mcu %llu tx %u txIntervals %u mcuIntervals %u",
             earlyPark.attempts, ipHomeEpoch, now - earlyPark.lastPeer.ms, s.main - earlyPark.lastPeer.main,
             s.mcu - earlyPark.lastPeer.mcu, s.tx - earlyPark.lastPeer.tx, earlyPark.txIntervals, earlyPark.mcuIntervals);
    setProperty("MtkEarlyPark", detail);
    return true;
}

bool MtkWlan::earlyParkStillOurs() const {
    return earlyPark.usedEpoch == ipHomeEpoch && joinParkGrant.epoch == ipHomeEpoch + 1 &&
           joinParkGrant.sameTarget(joinRocTok, tgtCh, tgtBssid) && joinState == 5 && linkUp && portOpen &&
           !disconnectPending && !switchPending && !deauthPending && !fwDead && !reloadInProgress;
}

bool MtkWlan::parkReceiveResumed(bool firstGrant) {
    auto &e = earlyPark;
    const auto &g = joinParkGrant;
    if (!e.validatingEpoch) return !firstGrant && rx5g != parkWatchRx;
    if (e.validatingEpoch != g.epoch || !earlyParkStillOurs() ||
        !g.active(ioNowMs(), joinRocTok, tgtCh, tgtBssid) ||
        g.lastConfirmed.epoch != g.epoch || g.lastConfirmed.token != parkRestoreToken) return false;
    uint64_t peer = 0;
    for (auto &bin : peerIpWidth) peer += __atomic_load_n(&bin, __ATOMIC_RELAXED);
    if (!e.sawGrant || firstGrant) {
        e.sawGrant = true; e.mainAtGrant = rxData.released; e.peerAtGrant = peer;
        e.deliveredAtGrant = rxPackets;
        return false;
    }
    if (rxData.released <= e.mainAtGrant || peer == e.peerAtGrant || rxPackets == e.deliveredAtGrant) return false;
    setNum("MtkEarlyParkPeer", g.epoch);
    e.validatingEpoch = 0;
    return true;
}

// A missing ROC command reply can be followed by a grant. Preserve the outstanding token on an
// ambiguous transport result; retry an explicit rejection only after another full quiet interval.
void MtkWlan::serviceParkRestore() {
    serviceHeldHome();
    const bool early = earlyParkDue();
    if (!linkUp || !portOpen || tgtCh <= 14 || fwDead) {
        parkWatching = parkAwaitRx = false;
        return;
    }
    if (parkAwaitRx) {
        if (!rocHeld || joinRocTok != parkRestoreToken) {
            parkAwaitRx = false;
        } else if (rocGrant && rocStatus == 0) {
            if (!parkGrantSeen) {
                parkGrantSeen = true;
                parkWatchRx = rx5g;
                parkReceiveResumed(true);
            } else if (parkReceiveResumed(false)) {
                ++parkRestores;   // Band-1 RX resumed after observing the matching grant.
                parkAwaitRx = false;
            }
        } else if (rocGrant && rocStatus != 0) {
            rocHeld = scanBusy = parkAwaitRx = false;
        }
    }
    if (rocHeld || scanRunning || awdlRocHeld || awdlPmAsleep) {
        parkWatching = false;
        return;
    }
    const uint64_t now = ioNowMs();
    if (!early && (!parkWatching || rx5g != parkWatchRx)) {
        parkWatching = true;
        parkWatchAt = now;
        parkWatchRx = rx5g;
        return;
    }
    if (!early && now - parkWatchAt < 10000) return;
    const bool wasBusy = scanBusy;
    parkWatching = false;
    ++parkRestoreAttempts;
    if (!early) earlyPark.validatingEpoch = 0;
    parkRestoreRc = roc(true);
    if (early && !earlyParkStillOurs()) return;
    if (parkRestoreRc == 0 || parkRestoreRc == -11 || parkRestoreRc == -12) {
        rocHeld = true;       // Request outstanding; teardown still owns aborting it.
        parkRestoreToken = joinRocTok;
        parkGrantSeen = false;
        parkAwaitRx = true;
        if (early) { earlyPark.validatingEpoch = joinParkGrant.epoch; earlyPark.sawGrant = false; }
    } else {
        scanBusy = wasBusy;   // roc(true) sets this before attempting the command.
        parkWatching = true;
        parkWatchAt = ioNowMs();
        parkWatchRx = rx5g;
    }
}

// RFCR bit 1 discards frames which rxData would reject for FCS_ERR.
// RF3 shares bank 1 with 5 GHz. Never infer its owner from the channel.
bool MtkWlan::stationFcsFilterWanted() const {
    if (tgtRfBand == MTK_RF_6G) {
        // The owner check includes the live peer, key epoch, AWDL and grant.
        // A queued request can retain the same home grant without going
        // off-channel. Submission clears the filter before any actual scan.
        const auto &p = scanCache.partial;
        const bool namedWait = p.named.count && p.queuedBehindScanAt && p.queued &&
                               !p.active && !p.yieldedHome && !p.recoveryProbe;
        const bool deferred = scanWanted && (scanCache.subsetQueueHoldsWanted() || namedWait) &&
                              p.retainedGrant == joinParkGrant.epoch && p.scope == scanScope();
        return fcsFilterEnabled && chBw == 3 && !scanRunning && (!scanWanted || deferred) && !userScanPending &&
               !scanCache.looking && !sixScan.active && !sixScan.pending && !homeRenew.waiting() &&
               !rxRescanOwnerBlock(ioNowMs()) && sixRadioReady() &&
               joinParkGrant.lastConfirmed.token == joinRocTok &&
               mtkSixRocGeometryMatches(joinParkGrant.lastConfirmed, tgtCh, chBw, chCenter);
    }
    return fcsFilterEnabled && tgtRsn && ptkInstalled && !scanWanted && !userScanPending && !scanCache.looking &&
           !sixScanHomeEpoch && !joinRocPending && !parkRelAtMs && beaconPmReady() &&
           ipHomeDone && ipHomeWide && ipHomeEpoch && scanHomeLeaseEpoch > ipHomeEpoch &&
           scanHomeLeaseEpoch == joinParkGrant.epoch && lmacMibOwner(ioNowMs());
}

void MtkWlan::programRxFilters(bool dropFcs, bool force) {
    constexpr uint32_t dropOtherUnicast = 1u << 18, dropFcsFail = 1u << 1;
    if (!force && dropFcs == band1FcsDrop) return;
    if (!force && (!mmio || fwDead || reloadInProgress)) {
        band1FcsDrop = false; // hardware initialization will restore both banks
        return;
    }
    if (force) wr(MT_RFCR0, dropOtherUnicast);
    wr(MT_RFCR1, dropOtherUnicast | (dropFcs ? dropFcsFail : 0));
    band1FcsDrop = dropFcs;
}

void MtkWlan::tick() {
    timer->setTimeoutUS(TICK_US);               // first, so nothing below can stop the clock
    ticks++;
    if (txAmsduGrant.suppressHwAmsdu) {
        txAmsduGrant.serviceHwAmsduSuppression(uint32_t(ioNowMs()), txAmsduGrantSuppressEligible());
    }
    if (csi.active() || csi.releaseAt) serviceCsiCapture();
    if (ipi.active()) tickIpiProbe();
    if (sramWindow.hasSlots()) sramWindow.reap(ioNowMs(),reloadInProgress || sramWindow.epoch!=att.epoch());
    if (sramWindow.active()) serviceSramWindow();
    if (fwLogConfig.active()) serviceFwLogConfig();
    if (fwLogBase.state == MtkFwLogBase::Pending &&
        fwLogBase.expire(ioNowMs(), att.epoch(), reloadInProgress || fwDead))
        publishFwLogBase();
    // The off-gate worker owns the MCU and both RX rings until its result is consumed.
    // Keep the timer alive so stallService can apply that result even when monitoring is off.
    if (reloadInProgress) {
        stallService();
        return;
    }
    tickStageRaw = 1;
    // Same drain and schedule as before. The work loop alone snapshots
    // the MAIN ring. Never access its storage while the reload worker owns it.
    const bool flight = isMt7927 && tgtRfBand == MTK_RF_6G && linkUp && portOpen &&
                        joinState == 5 && ifEnabled && !fwDead && !stallFreezeRx &&
                        rxData.desc.va && rxData.n == 1536 && rxData.desc.len >= 1536u * 16u;
    const uint64_t priorReleased = rxData.released;
    const uint32_t priorRx = rxPackets, priorBad = rxBad;
    if (flight) {
        const uint32_t flags = unsigned(rocHeld) | (unsigned(scanRunning) << 1) |
            (unsigned(joinRocPending) << 2) | (unsigned(awdlRocHeld) << 3) |
            (unsigned(homeRenew.waiting()) << 4) | (unsigned(joinParkGrant.granted) << 5);
        rxFlight.enter(uint32_t(ioNowMs()),att.epoch(),att.attemptsStarted(),joinParkGrant.epoch,
                       joinRocTok,tgtCh,flags);
        rxData.desc.fromDevice();
        rxFlight.probe(desc(rxData,0),rxData.n,rxData.tail,rxData.head,rxData.bufSize);
    } else rxFlight.leave();
    pollRx();
    if (flight && rxFlight.drained(uint32_t(rxData.released-priorReleased),
                                   rxPackets!=priorRx,rxBad!=priorBad)) {
        MtkRxFlight::TxTotals txTotals{};
        txTotals.queued=txQueued; txTotals.freed=txFreed; txTotals.lostFree=txLostFree;
        txTotals.stall=txStall; txTotals.capped=txCapped; txTotals.ringFull=txRingFull;
        txTotals.freeEvents=txFreeEvents; txTotals.inFlight=txInFlight;
        txTotals.headers=tfHeaders; txTotals.failedHeaders=tfStatErr;
        txTotals.attempts=tfAttempts; txTotals.badVersion=txFreeBadVer;
        txTotals.peerGroups=linkTx.frames; txTotals.failedPeerGroups=linkTx.failures;
        rxFlight.commit(ticks,uint32_t(rxData.released),uint32_t(rxData.pollEmpty),
                        uint32_t(rxMcu.released),txPackets,rxPackets,rxBad,
                        uint32_t(__atomic_load_n(&rxHomeBeaconMs,__ATOMIC_RELAXED)),
                        &txTotals);
    }
    tickStageRaw = 2;
    uint32_t len = 0;
    const uint8_t *p;
    for (int guard = 0; guard < 64 && (p = rxPoll(rxMcu, &len)); guard++) {
        dispatchRx(p, len, MtkDispatchTrace::MCU);
        rxRelease(rxMcu);
    }
    if (rxQueued && fe.rx_flush) {
        fe.rx_flush(fe.ctx);
        rxQueued = false;
    }
    if (heLadderPending && linkUp && portOpen && ifEnabled && !heTxRefs.referencing)
        setHeLadder(true);
    if (heLadderOn && linkUp && ifEnabled && (heRate.draining() || (int32_t)(ticks - heLadderTick) >= 50)) {
        heLadderTick = ticks;
        if (heRate.service(ioNowMs(), heTxRefs.referencing)) heSpeRate();
    }
    if (txStalled && !(heLadderOn && heRate.blocked()) && txSlotReady(false)) {
        txStalled = false;
        if (fe.tx_space) fe.tx_space(fe.ctx);
    }
    tickStageRaw = 3;
    // d85 experiment: single, guarded re-apply of STA_REC(ASSOC) after the link is up. It runs once per
    // association, on the work loop, and records the firmware's reply in MtkW5StaReapply for the A/B.
    if (staReapplyOn && staReapplyAt && linkUp && (int32_t)(ticks - staReapplyAt) >= 0) {
        staReapplyAt = 0;
        staReapplyRc = (int32_t)staRec(2, false, (uint16_t)aid);
        ++staReapplyCount;
        setNum("MtkW5StaReapply", (uint32_t)staReapplyRc);
        setNum("MtkW5StaReapplyCount", staReapplyCount);
    }

    if (!sramWindow.active() || bandIdle.pending) bandIdleService();
    if (deauthPending) {
        deauthPending = false;
        uint8_t prev = joinState;
        uint32_t m2 = supp.m2;                  // before the teardown clears the supplicant
        // LANE A: freeze with the reason that actually arrived (or the local one when the supervisor injected the
        // flag). d66 could not tell the two apart and copied the sticky lastHsReason into the next attempt instead.
        mtkAttEndFromDeauth(att, ticks, prev, deauthPendingReason, deauthPendingObserved, 0xffffffffu, attCounts());
        deauthPendingObserved = false;
        bool wasUp = prev == 5;
        bool shortLink = wasUp && ticks - linkUpAt < 10000;
        joinTeardown(0);
        lastHsReason = deauthPendingReason;
        lastHsState = prev;
        // openwrt/mt76#1103: the first 4-way handshake after the firmware comes up times out, because the firmware
        // silently drops the EAPOL message 2 that follows the channel move; the AP then deauthenticates with reason 15
        // (4-way handshake timeout), which in the field showed up as MtkW6LastDeauth = 0x000c000f. The immediate retry
        // succeeds, so this first timeout is not a join failure at all: record it, reset the backoff and join again.
        // secRetries bounds the loop (a genuinely wrong passphrase still ends in MTK_JOIN_WRONG_KEY); it is cleared on
        // a completed join (joinUp) and on a user-initiated join (coreJoin).
        if (!wasUp && prev == 4 && deauthPendingReason == 15 && secRetries < 2) {
            secRetries++;
            secRetryAt = ticks;
            rejoinPending = true;
            rejoinAt = ticks + 1;
            cmFails = 0;
            cmKick = true;
            setNum("MtkW5SecTries", secRetries);
            step("W5 4-way timeout (reason 15): retrying the handshake");
            return;
        }
        if (!wasUp) {
            // thrown out during the join: a deauth after our message 2 is the wrong-passphrase signature
            joinFailures++;
            cmResult(prev == 4 && m2 ? MTK_JOIN_WRONG_KEY : MTK_JOIN_AP_LEFT);
        } else if (shortLink) {
            joinFailures++;                     // connected, then thrown out within 10 s: back off like a failure
            cmResult(MTK_JOIN_AP_LEFT);
        } else {
            lastResult = MTK_JOIN_AP_LEFT;      // a long link ended: rejoin soon, no backoff
            cmFails = 0;
            rejoinAt = ticks + REJOIN_DELAY_TICKS;
        }
        rejoinPending = true;
        cmKick = true;
        char s[96];
        snprintf(s, sizeof(s), "W6 link lost (deauth / disassoc reason %u in state %u), result %u", deauthPendingReason, prev,
                 lastResult);
        step(s);
    }
    secService();
    if (band1FcsDrop && (!ifEnabled || !portOpen || !linkUp || !rocHeld || deauthPending ||
                         disconnectPending || switchPending || countryPending ||
                         (tgtRfBand == MTK_RF_6G ? !stationFcsFilterWanted() : tgtRfBand != MTK_RF_5G)))
        programRxFilters(false);
    lmacMibService();
    noiseService();
    tickStageRaw = 7; joinService();
    tickStageRaw = 6; scanCacheService(); if (!serviceSixScan()) scanService();
    tickStageRaw = 8; cmService();
    tickStageRaw = 4; frontEndService();
    tickStageRaw = 5; serviceLeaseRefresh(); stallService();
    awdlPmTestService();
    if (linkUp && portOpen && ticks - lastTxTick > 10000) keepalive();
    if (ticks % 100 == 0 && !scanBusy && !rocHeld) txSweep();   // d165: no lost-token sweep while off-channel
    baService();
    if (ticks % 10 == 0) rxBaTimeouts();
    if (ticks % 1000 == 0) bssAge();
    if (countryPending && ticks % 100 == 0) countryService();
    // For protected data wait for the first ACKed TID-0 sample, rather than
    // exhausting both early attempts before the current peer's SSN is known.
    // A far-future tick is not a cap: a third request changes the dialog/SSN
    // while the AP can already have a receive agreement for the second.
    if (linkUp && portOpen && txBaOn && txBaRequests < txBaMaxReq && txPackets > 50 && (!tgtRsn || baSsnLiveValid) &&
        !txAmsduGrant.tid0 && txBaState != 3 && txBaState != 2 && (int32_t)(ticks - txBaNextTick) >= 0 &&
        (tgtRfBand == MTK_RF_6G ? sixTxBaReady() : htActive))
        txBaRequest();

    // d159: the d133 edit dropped the closing brace of the txBaRequest block, so the ladder and the RFCR
    // re-assert below only ever ran inside the ADDBA-request window (which is why the ladder never adapted
    // and rfcrAsserts stayed 0). Both now run at top level in every tick.
    // d133: adapt the HE ladder every 50 ticks from the ACK feedback the MSG records carry.
    // d166: the uniCmd watchdog (3 command timeouts -> fwDead) previously left the driver in "machines stopped"
    // forever -- exactly what happens across a sleep: the PCIe link drops, three commands time out, and after
    // wake nothing re-arms the control plane (data keeps flowing through the raw rings until it degrades).
    // Recover through the proven full reset path (chip reset + firmware reload + rejoin); retry every 5 s if
    // a reload fails, and stop retrying once the reload brought the firmware back.
    if (fwDead && (ticks % 50000) == 0) {
        step("fwDead: attempting chip reset and firmware reload");
        reload("firmware unresponsive (uniCmd watchdog recovery)");
    }
    // Keep the existing firmware-override cadence. State changes such as an
    // ordinary/RF3 scan drop the filter synchronously before submitting work.
    if ((ticks % 100) == 0) {
        programRxFilters(stationFcsFilterWanted(), true);
        ++rfcrAsserts;
    }
    // d180: SPAirPortReporter decides the "Card Type" from the IO80211Controller instance whose recursive
    // "BSD Name" search matches this interface, by reading IOVendor from that node and comparing it with
    // "Apple" (verified in the 26.7.1 reporter's branch at +0x4fa7..+0x4fda). The controller is our own
    // child (MtkWlanNative, the front end), which only exists after that kext starts, so re-assert.
    if ((ticks % 50000) == 0) {
        static uint32_t ctrlVendorAsserts = 0;
        OSIterator *kids = getChildIterator(gIOServicePlane);
        if (kids) {
            OSObject *obj;
            while ((obj = kids->getNextObject())) {
                IOService *kid = OSDynamicCast(IOService, obj);
                if (!kid) continue;
                const OSMetaClass *mc = kid->getMetaClass();
                const char *cn = mc ? mc->getClassName() : nullptr;
                if (cn && strcmp(cn, "MtkWlanNative") == 0) {
                    kid->setProperty("IOVendor", "Apple");
                    kid->setProperty("IOModel", "AirPort Extreme");
                    ++ctrlVendorAsserts;
                }
            }
            kids->release();
        }
        setNum("MtkCtrlVendor", (uint64_t)ctrlVendorAsserts);
    }
    serviceIpHome();
    serviceParkRestore();
    serviceBeaconPm();
    if (!w6Pass && ifEnabled && rxPackets && txPackets) {
        w6Pass = true;
        step("W6 pass: en1 passing traffic");
    }
    hotDiag.tfFailClasses((uint64_t)tfFailClasses[0] | (uint64_t)tfFailClasses[1] << 8 | (uint64_t)tfFailClasses[2] << 16 | (uint64_t)tfFailClasses[3] << 24 | (uint64_t)tfFailClasses[4] << 32 | (uint64_t)tfFailClasses[5] << 40 | (uint64_t)tfFailClasses[6] << 48 | (uint64_t)tfFailClasses[7] << 56);
    // d271: the tick must never take the IORegistry lock on the gate. ifconfig's interface query holds the
    // registry while waiting for a gate action (the FE's ops), and a tick-side setNum inverts the order:
    // gate -> registry vs registry -> gate = the classic lock inversion that froze publishW6 and the interface ops.
    // The watchdog thread publishes; the tick only sets the pending flag.
    if (ticks % 1000 == 0) { tickStageRaw = 9; publishPending = true; }
}

uint64_t MtkWlan::ioNowMs() {
    uint64_t absolute = 0, ns = 0;
    clock_get_uptime(&absolute);
    absolutetime_to_nanoseconds(absolute, &ns);
    return ns / 1000000;
}

void MtkWlan::publishIoDiag() {
    const uint64_t now = ioNowMs();
    const uint64_t held = dispatchTrace.heldMs(now);
    if (held > 2000 && !dispatchStuck) dispatchStuck = held; // observation, not a reason to clear/reload
    setNum("MtkIoDiagVer", 1);
    setNum("MtkIoDiagAtMs", now, 64);
    setNum("MtkDispatchDepth", dispatchTrace.depth);
    setNum("MtkDispatchHeldMs", held, 64);
    setNum("MtkDispatchPeakMs", dispatchTrace.peakMs, 64);
    setNum("MtkDispatchStuck", dispatchStuck, 64);
    char s[512];
    snprintf(s, sizeof(s), "entered %llu exited %llu offgate %llu unbalanced %llu maxdepth %u source %u kind %u stage %u",
             (unsigned long long)dispatchTrace.entered, (unsigned long long)dispatchTrace.exited,
             (unsigned long long)dispatchTrace.offGate, (unsigned long long)dispatchTrace.unbalanced,
             dispatchTrace.maxDepth, dispatchTrace.current.source, dispatchTrace.current.kind, dispatchTrace.current.stage);
    setProperty("MtkDispatchTrace", s);
    snprintf(s, sizeof(s), "calls %llu matched %llu txfail %llu softtimeout %llu hardtimeout %llu rejected %llu dead %llu badsize %llu other %llu rocfailed %llu scanfailed %llu offgate %llu active %u maxactive %u",
             (unsigned long long)cmdTrace.calls, (unsigned long long)cmdTrace.matched,
             (unsigned long long)cmdTrace.txFailed, (unsigned long long)cmdTrace.softTimeout,
             (unsigned long long)cmdTrace.hardTimeout, (unsigned long long)cmdTrace.dispatchRejected,
             (unsigned long long)cmdTrace.deadRejected, (unsigned long long)cmdTrace.badSize,
             (unsigned long long)cmdTrace.other, (unsigned long long)cmdTrace.rocFailed,
             (unsigned long long)cmdTrace.scanFailed, (unsigned long long)cmdTrace.offGate,
             cmdTrace.active, cmdTrace.maxActive);
    setProperty("MtkCmdDiag", s);
    snprintf(s, sizeof(s), "results %llu ok %llu fwerror %llu short %llu wrongcid %llu wrongeid %llu compat %llu",
             (unsigned long long)uniReplyTrace.results, (unsigned long long)uniReplyTrace.ok,
             (unsigned long long)uniReplyTrace.rejected, (unsigned long long)uniReplyTrace.shortResult,
             (unsigned long long)uniReplyTrace.wrongCid, (unsigned long long)uniReplyTrace.wrongEid,
             (unsigned long long)uniReplyTrace.compat);
    setProperty("MtkUniResultDiag", s);
    snprintf(s, sizeof(s), "cid %u seq %u status %u errorcid %u errorstatus %u",
             uniReplyTrace.lastCid, uniReplyTrace.lastSeq, uniReplyTrace.lastStatus,
             uniReplyTrace.lastErrorCid, uniReplyTrace.lastErrorStatus);
    setProperty("MtkUniLastResult", s);
    setNum("MtkCmdFailureCount", cmdTrace.failureCount, 64);
    for (unsigned i = 0; i < MtkCmdTrace::HISTORY; ++i) {
        char key[24];
        snprintf(key, sizeof(key), "MtkCmdFail%u", i);
        if (i >= cmdTrace.failureCount) { setProperty(key, "none"); continue; }
        const auto &f = cmdTrace.failures[(cmdTrace.failureCount - 1 - i) % MtkCmdTrace::HISTORY];
        snprintf(s, sizeof(s), "at_ms %llu elapsed_ms %llu cid %u tag %u rc %d soft %u depth %u source %u kind %u stage %u ingate %u",
                 (unsigned long long)f.atMs, (unsigned long long)f.elapsedMs, f.cid, f.tag, f.rc, f.soft,
                 f.dispatchDepth, f.source, f.kind, f.stage, f.inGate);
        setProperty(key, s);
    }
    const MtkRing *rings[] = {&rxData, &rxMcu, &rxTxDone, &rxData1};
    const char *keys[] = {"MtkRxDataProgress", "MtkRxMcuProgress", "MtkRxDoneProgress", "MtkRxData1Progress"};
    for (unsigned i = 0; i < 4; ++i) {
        const auto &r = *rings[i];
        snprintf(s, sizeof(s), "polls %llu empty %llu ready %llu released %llu head %u tail %u size %u",
                 (unsigned long long)r.pollCalls, (unsigned long long)r.pollEmpty,
                 (unsigned long long)r.pollReady, (unsigned long long)r.released, r.head, r.tail, r.n);
        setProperty(keys[i], s);
    }
    // Keep radio ownership clues with the host-progress observation. Requested/held is not confirmed hardware state.
    snprintf(s, sizeof(s), "joinheld %u awdlheld %u awdlgranted %u scanning %u link %u port %u dead %u",
             rocHeld, awdlRocHeld, awdlRocGranted, scanRunning, linkUp, portOpen, fwDead);
    setProperty("MtkIoRadio", s);
    setProperty("MtkAwdlPolicy", "v6-windows-isolated-d78");
    setNum("MtkAwdlApiEnabled", 0);
    setNum("MtkTxBaEnabled", txBaOn ? 1u : 0u);
    setProperty("MtkTxBaPolicy", txBaOn ? "experimental-ssn-unverified" : "off-ssn-unverified-d79");
    // Read-only live CSR snapshots, not an atomic hardware snapshot and not a stall detector.
    // Use known ring registers only. No reset, rearm, ownership transition or new RX consumer.
    if (mmio) {
        setNum("MtkLiveIrqMask", rawRead(0xd4204));
        setNum("MtkLiveDmaGlo", rawRead(0xd4208));
        const char *hwKeys[] = {"MtkRxDataHw", "MtkRxMcuHw", "MtkRxDoneHw", "MtkRxData1Hw"};
        for (unsigned i = 0; i < 4; ++i) {
            const auto &r = *rings[i];
            if (!r.n) { setProperty(hwKeys[i], "unallocated"); continue; }
            snprintf(s, sizeof(s), "base 0x%08x expected 0x%08x count %u expected_count %u cpu %u dma %u",
                     rawRead(r.regs), r.desc.iova, rawRead(r.regs + 4), r.n,
                     rawRead(r.regs + 8), rawRead(r.regs + 12));
            setProperty(hwKeys[i], s);
        }
    }
}

void MtkWlan::publishW6() {
    // This publisher runs off the work loop. Recovery must enqueue its worker before any registry write.
    if (rxWatchOn) {
        char stats[144];
        snprintf(stats, sizeof(stats), "main-released %llu mcu-released %llu tx %u reloads %u/%u would %u",
                 (unsigned long long)rxWatch.last_released, (unsigned long long)rxWatch.last_mcu,
                 rxWatch.last_tx, rxWatch.reloads, rxWatch.cap, rxWatch.would);
        setProperty("MtkRxWatch", stats);
        const uint64_t survey = __atomic_load_n(&fiveRxTicket,__ATOMIC_ACQUIRE);
        if (survey) setNum("MtkFiveRxSurveyTicket",survey,64);
    }
    if (rxRescanOn) {
        setNum("MtkRxEchoRequests", rxEchoRequests);
        char peerWatch[224];
        snprintf(peerWatch, sizeof(peerWatch), "grant %llu sampledMs %llu cadenceMs %llu burstMs %llu deliveryMs %llu eligible %u heavyBurstMs %llu lastHeavyBurstMs %llu witness %u",
                 rxEchoWatch.owner.grant, rxEchoWatch.previous.ms, rxEchoWatch.beaconCadenceAt,
                 rxEchoWatch.witnessedBurstAt, rxEchoWatch.lastDeliveryAt, unsigned(rxEchoWatch.previousEligible),
                 rxEchoWatch.heavyBurstAt, rxEchoWatch.lastHeavyBurstAt, unsigned(rxEchoWatch.previousWitness));
        setProperty("MtkRxPeerWatch", peerWatch);
        setNum("MtkRxHomeBeaconMs", __atomic_load_n(&rxHomeBeaconMs, __ATOMIC_RELAXED), 64);
        const uint64_t lossAt = __atomic_load_n(&rxBeaconLossMs, __ATOMIC_RELAXED);
        setNum("MtkRxBeaconLossMs", lossAt, 64);
        if (lossAt) {
            const uint64_t timing = __atomic_load_n(&rxBeaconLossTiming, __ATOMIC_RELAXED);
            char loss[144];
            snprintf(loss, sizeof(loss), "atMs %llu quietMs %u beaconAgeMs %u mcuInGap %u earlyEligible %u earlyUsed %u",
                     (unsigned long long)lossAt, unsigned(uint16_t(timing)), unsigned(uint16_t(timing >> 16)),
                     unsigned(timing >> 32) & 1, unsigned(timing >> 33) & 1, unsigned(timing >> 34) & 1);
            setProperty("MtkRxBeaconLossTiming", loss);
        }
        const uint64_t lrBits = __atomic_load_n(&rxLossRecoveryBits, __ATOMIC_RELAXED);
        if (lrBits) {
            const uint64_t lrMeta = __atomic_load_n(&rxLossRecoveryMeta, __ATOMIC_RELAXED);
            // Worst case with 20-digit times, 5-digit epoch/grant, longest
            // action ("renew-repeated") + result ("after-no-cadence") names and
            // all 9 flags is 201 characters + NUL (202 bytes); 256 remains
            // sufficient.
            char lr[256];
            snprintf(lr, sizeof(lr),
                     "atMs %llu epoch %llu grant %llu action %s result %s heavy %u lost %u earlyRepeat %u mayScan %u mayRenew %u mayRenewHeavy %u liveAvail %u repeatedRenew %u idleRenew %u",
                     (unsigned long long)(lrMeta & 0xffffffffULL),
                     (unsigned long long)((lrMeta >> 32) & 0xffff),
                     (unsigned long long)((lrMeta >> 48) & 0xffff),
                     lossActionName(lrBits & 7), lossResultName((lrBits >> 3) & 31),
                     unsigned((lrBits >> 8) & 1), unsigned((lrBits >> 9) & 1),
                     unsigned((lrBits >> 10) & 1), unsigned((lrBits >> 11) & 1),
                     unsigned((lrBits >> 12) & 1), unsigned((lrBits >> 13) & 1),
                     unsigned((lrBits >> 14) & 1), unsigned((lrBits >> 15) & 1),
                     unsigned((lrBits >> 16) & 1));
            setProperty("MtkLossRecovery", lr);
        }
        const uint64_t laBits = __atomic_load_n(&rxLastActionBits, __ATOMIC_RELAXED);
        if (laBits & 7) {
            const uint64_t laMeta = __atomic_load_n(&rxLastActionMeta, __ATOMIC_RELAXED);
            char la[224];
            snprintf(la, sizeof(la),
                     "atMs %llu epoch %llu oldGrant %llu action %s result %s releaseRc %d acquireRc %d phase %u attempts %u idleRenew %u idleFollow %u",
                     (unsigned long long)(laMeta & 0xffffffffULL),
                     (unsigned long long)((laMeta >> 32) & 0xffff),
                     (unsigned long long)((laMeta >> 48) & 0xffff),
                     lossActionName(laBits & 7), lossResultName((laBits >> 3) & 31),
                     int(int8_t((laBits >> 8) & 0xff)), int(int8_t((laBits >> 16) & 0xff)),
                     unsigned((laBits >> 24) & 15), unsigned((laBits >> 32) & 0xffffffffULL),
                     unsigned((laBits >> 28) & 1), unsigned((laBits >> 29) & 1));
            setProperty("MtkLossAction", la);
        }
    }
    if (rxRescan.attempts) {
        char status[240];
        snprintf(status, sizeof(status), "attempts %u phase %u firmware %u join %u grant %llu token %u seq %u atMs %llu untilMs %llu rc %d proof %u trigger %s",
                 rxRescan.attempts, unsigned(rxRescan.phase), rxRescan.owner.firmware, rxRescan.owner.attempt,
                 (unsigned long long)rxRescan.owner.grant, rxRescan.owner.token, rxRescan.seq,
                 (unsigned long long)rxRescan.started, (unsigned long long)rxRescan.deadline,
                 rxRescan.command, rxRescan.proofWindows, rxRescan.fromMainWatchdog ? (rxRescan.homeOnly ? "main-home" : "main") :
                     rxRescan.fromBeaconLoss ? "beacon-loss" : "echo");
        setProperty("MtkRxRescan", status);
        char mainHome[224];
        snprintf(mainHome, sizeof(mainHome), "attempts %u homeOnly %u mainWatchdog %u deferred %u reloads %u/%u reloadAtMs %llu sinceMs %llu proof %u",
                 rxRescan.attempts, unsigned(rxRescan.homeOnly), unsigned(rxRescan.fromMainWatchdog),
                 unsigned(rxRescan.deferred), rxRescan.reloadDecision.reloads, rxRescan.reloadDecision.cap,
                 (unsigned long long)rxRescan.reloadDecision.last_action_ms,
                 (unsigned long long)rxRescan.reloadDecision.since_ms, rxRescan.proofWindows);
        setProperty("MtkRxRescanMainHome", mainHome);
    }
    if (rxRescanBlock) setProperty("MtkRxRescanBlock", rxRescanBlock);
    MtkBssAbsence::Sample absence;
    if (bssAbsence.snapshot(absence)) {
        char status[210];
        snprintf(status, sizeof(status), "epoch %u attempt %u join %u state %u quota %u absent %u present %u absentMs %llu presentMs %llu sinceMs %llu",
                 absence.epoch, absence.attempt, absence.join, absence.state, absence.quota, absence.absent,
                 absence.present, (unsigned long long)absence.absentMs, (unsigned long long)absence.presentMs,
                 (unsigned long long)absence.sinceMs);
        setProperty("MtkBssAbsence", status);
    }
    const uint64_t pm = __atomic_load_n(&beaconPm.diagnostic, __ATOMIC_ACQUIRE);
    char pmState[104];
    snprintf(pmState, sizeof(pmState), "beacon %u/%u ack %u/%u tries %u rc %d",
             (unsigned)(pm >> 48), (unsigned)((pm >> 40) & 255), (unsigned)((pm >> 24) & 65535),
             (unsigned)((pm >> 16) & 255), (unsigned)((pm >> 8) & 255), (int)(int8_t)pm);
    setProperty("MtkBeaconPm", pmState);
    const uint64_t progress = __atomic_load_n(&ipHomeProgress, __ATOMIC_ACQUIRE);
    if (progress) {
        char state[72];
        snprintf(state, sizeof(state), "epoch %llu %s", (unsigned long long)(progress >> 8),
                 mtkIpHomeStageName((MtkIpHomeStage)(progress & 255)));
        setProperty("MtkIpHomeGate", state);
    }
    if (joinParkGrant.lastConfirmed.epoch) {
        const auto g = joinParkGrant.lastConfirmed;
        char value[160];
        snprintf(value, sizeof(value), "epoch %llu token %u ch %u sco %u width %u center %u",
                 (unsigned long long)g.epoch, g.token, g.primary, g.sco, g.width, g.center);
        setProperty("MtkHomeGrantLast", value);
        if (joinParkGrant.granted && g.epoch == joinParkGrant.epoch) {
            snprintf(value, sizeof(value), "epoch %llu token %u requestedMs %llu deadlineMs %llu",
                     (unsigned long long)g.epoch, g.token, (unsigned long long)joinParkGrant.requestMs,
                     (unsigned long long)joinParkGrant.deadline);
            setProperty("MtkHomeGrantTiming", value);
            snprintf(value, sizeof(value), "epoch %llu observedMs %llu durationMs %u notBeforeExpiryMs %llu samples %u parked %u scanRunning %u tokenSweepBlocked %u",
                     (unsigned long long)g.epoch, (unsigned long long)joinParkGrant.grantObservedAt,
                     joinParkGrant.grantDurationMs, (unsigned long long)joinParkGrant.notBeforeExpiry(),
                     homeRenew.expiryCount, unsigned(scanWanted && scanCache.ordinaryQueueParked(ioNowMs())),
                     unsigned(scanRunning), unsigned(scanBusy));
            setProperty("MtkHomeGrantExpiry", value);
        }
    }
    if (leaseRefresh.issued) {
        const auto &r = leaseRefresh;
        char value[512];
        snprintf(value,sizeof(value),"phase %u attempts %u ack %u grants %u restores %u reason %d releaseRc %d acquireRc %d original %llu old %llu/%u new %llu/%u trigger %s bulkAgeMs %llu quietMs %llu demandTx %u demandWindows %u mcuWindows %u fifoSample %u fifoRise %llu actionMs %llu associationActions %u bootRepeats %u stableWindows %u ackLoad %u",
                 unsigned(r.phase),r.issued,r.acks,r.grants,r.restores,r.failure,r.releaseRc,r.acquireRc,
                 (unsigned long long)r.original,(unsigned long long)r.previous.epoch,r.previous.token,
                 (unsigned long long)r.next,r.token,r.fifoTrigger ? "fifo-stall" : (r.ordinaryTrigger ? "ordinary-return" : "same-lease"),
                 (unsigned long long)r.bulkAgeMs,(unsigned long long)r.quietMs,r.demandTx,r.demandWindows,r.mcuWindows,
                 r.fifoSerial,(unsigned long long)r.fifoDelta,(unsigned long long)r.startedMs,
                 r.actionsOnAssociation,r.repeatedThisBoot,r.actionStableWindows,unsigned(r.actionUplink));
        setProperty("MtkWorkLeaseRefresh",value);
    }
    if (homeRenew.attempts) {
        const auto old = homeRenew.previous, req = homeRenew.requested, got = homeRenew.received;
        char geometry[192];
        snprintf(geometry, sizeof(geometry), "previous %u/%u/%u/%u request %u/%u/%u/%u received %u %u/%u/%u/%u",
                 old.token, old.sco, old.width, old.center, req.token, req.sco, req.width, req.center,
                 (unsigned)(got.epoch != 0), got.token, got.sco, got.width, got.center);
        setProperty("MtkHomeRenewGeometry", geometry);
        char value[128];
        snprintf(value, sizeof(value), "attempts %u grants %u restores %u failures %u phase %u epoch %llu",
                 homeRenew.attempts, homeRenew.grants, homeRenew.restores, homeRenew.failures,
                 (unsigned)homeRenew.phase, (unsigned long long)homeRenew.epoch);
        setProperty("MtkHomeRenew", value);
        snprintf(value, sizeof(value), "previousDeadlineMs %llu issuedMs %llu rc %d trigger %s",
                 (unsigned long long)homeRenew.previousDeadline, (unsigned long long)homeRenew.issuedAt,
                 homeRenew.acquireRc, homeDemandName(homeRenew.trigger));
        setProperty("MtkHomeRenewTiming", value);
        if (homeRenew.idleHomeConfirmations || homeRenew.idleConfirmedAt ||
            homeRenew.idleDataRestoredAt || homeRenew.idleConfirmedLatch ||
            homeRenew.idleDataRestoredLatch || homeRenew.trigger == MtkHomeRenew::IdleLeaseExpiry) {
            // Worst case with 20-digit times and the longest trigger name is
            // 168 characters + NUL (169 bytes); 192 remains sufficient.
            char idle[192];
            snprintf(idle, sizeof(idle), "phase %u trigger %s confirmedMs %llu dataMs %llu proofConfirmedMs %llu proofDataMs %llu",
                     unsigned(homeRenew.phase), homeDemandName(homeRenew.trigger),
                     (unsigned long long)homeRenew.idleConfirmedAt,
                     (unsigned long long)homeRenew.idleDataRestoredAt,
                     (unsigned long long)homeRenew.idleConfirmedLatch,
                     (unsigned long long)homeRenew.idleDataRestoredLatch);
            setProperty("MtkHomeRenewIdle", idle);
        }
        if (homeRenew.idleHomeConfirmations)
            setNum("MtkHomeRenewIdleConfirmations", homeRenew.idleHomeConfirmations);
        if (homeRenew.trigger == MtkHomeRenew::LeaseExpiry)
            setNum("MtkHomeRenewExpiryParkedScan", unsigned(homeRenew.expiryWithParkedScan));
        if (homeRenew.releaseEpoch) {
            snprintf(value, sizeof(value), "epoch %llu rc %d associationAttempts %u",
                     (unsigned long long)homeRenew.releaseEpoch, homeRenew.releaseRc, homeRenew.liveReleases);
            setProperty("MtkHomeRenewRelease", value);
        }
    }
    if (parkRestoreAttempts) {
        setNum("MtkParkRestoreAttempts", parkRestoreAttempts);
        setNum("MtkParkRestoreRc", (uint32_t)parkRestoreRc);
        setNum("MtkParkRestores", parkRestores);
    }

    publishIoDiag();
    if (heLadderOn) {
        setNum("MtkHeLadderProven", heRate.proven);
        setNum("MtkHeLadderProbes", heRate.probes);
        setNum("MtkHeLadderDrainTimeouts", heRate.drainTimeouts);
        setNum("MtkHeSlot26Tokens", heTxRefs.referencing);
        setNum("MtkHeLadderFallbacks", heRate.fallbacks);
    }
    setNum("MtkW6Ticks", ticks);
    const unsigned lastEhtRx = __atomic_load_n(&ehtObs.lastRx, __ATOMIC_RELAXED);
    if (lastEhtRx) {
        char fields[96];
        snprintf(fields, sizeof(fields), "mode %u mcs %u nss %u GI %u ns PPDU %u MHz", lastEhtRx >> 16,
                 (lastEhtRx >> 12) & 15, (lastEhtRx >> 8) & 15,
                 800u << ((lastEhtRx >> 4) & 3), 20u << (lastEhtRx & 7));
        setProperty("MtkEhtLastPeerRx", fields);
    }
    setNum("MtkEhtRx80", MtkEhtObserve::read(ehtObs.rx80));
    setNum("MtkEhtTx80", MtkEhtObserve::read(ehtObs.tx80));
    setNum("MtkEhtTx80Ack", MtkEhtObserve::read(ehtObs.tx80Ack));
    char ehtFeedback[96];
    snprintf(ehtFeedback, sizeof(ehtFeedback), "2ss samples %llu txbf %llu mcs13 %llu",
             MtkEhtObserve::read(ehtObs.rx160TwoSampled), MtkEhtObserve::read(ehtObs.rx160TwoBf),
             MtkEhtObserve::read(ehtObs.rx160TwoMcs13));
    setProperty("MtkEhtRx160Feedback", ehtFeedback);
    setNum("MtkEhtRx160", MtkEhtObserve::read(ehtObs.rx160));
    setNum("MtkEhtTx160", MtkEhtObserve::read(ehtObs.tx160));
    setNum("MtkEhtTx160Ack", MtkEhtObserve::read(ehtObs.tx160Ack));
    // d46 (issue112): did the chip ever use the MCU_CMD handshake we advertise? MtkMcuCmdSeen counts the interrupts,
    // MtkMcuCmdOr is the OR of the requests (bit 0 = WAKE_RX_PCIE), MtkWakeRxSeen counts that bit specifically.
    setNum("MtkMcuCmdSeen", irqMcuCmdCount);
    setNum("MtkMcuCmdOr", irqMcuCmdOr);
    setNum("MtkWakeRxSeen", irqWakeRxCount);
    // d47: live DMA indices. MtkStallPostMortem only exists after a reload, so a stall that has not tripped the
    // watchdog yet is invisible. These read the same registers reload() prints, once a second, so a frozen device
    // index with a moving CPU index and a live event ring can be seen while it is still happening.
    setNum("MtkRxDataCpu", rawRead(rxData.regs + 8));
    setNum("MtkRxDataDma", rawRead(rxData.regs + 12));
    setNum("MtkRxMcuCpu", rawRead(rxMcu.regs + 8));
    setNum("MtkRxMcuDma", rawRead(rxMcu.regs + 12));
    setNum("MtkTxDataCpu", rawRead(txData.regs + 8));
    setNum("MtkTxDataDma", rawRead(txData.regs + 12));
    // d47 (issue112 candidate 1): ownership handovers since boot, so a stall can be charged to CLR_OWN or cleared of it.
    setNum("MtkFwOwnCount", fwOwnCount);
    setNum("MtkDrvOwnCount", drvOwnCount);
    setNum("MtkW6TxPackets", txPackets);
    setNum("MtkW6TxStall", txStall);
    setNum("MtkW6TxDrop", txDrop);
    setNum("MtkW6TxRingFull", txRingFull);
    setNum("MtkW6TxFreeEvents", txFreeEvents);
    for (unsigned seq = 0; seq < 5; ++seq) {
        decltype(gatewayEcho)::Snapshot sample;
        const uint32_t revision = gatewayEcho.snapshot(seq, sample);
        if (!revision) continue;
        const auto &r = sample.row;
        char key[32], record[208];
        snprintf(key, sizeof(key), "MtkGatewayEchoTx%u", seq);
        snprintf(record, sizeof(record),
                 "id %u seq %u epoch %u attempt %u slot %u state %s submitted_ms %llu ended_ms %llu batch %d attempts %d round %u",
                 unsigned(sample.id), seq, sample.fw, sample.association, unsigned(r.slot),
                 gatewayEcho.name(r.state), r.submittedMs, r.endedMs, int(r.batch), int(r.attempts), sample.round);
        const bool txPublished = setProperty(key, record);
        snprintf(key, sizeof(key), "MtkGatewayEchoTxd%u", seq);
        const auto &txd = r.txd;
        snprintf(record, sizeof(record),
                 "id %u seq %u epoch %u attempt %u round %u slot %u submitted_ms %llu valid %u d0 %08x d1 %08x d2 %08x d3 %08x d5 %08x d6 %08x",
                 unsigned(sample.id), seq, sample.fw, sample.association, sample.round, unsigned(r.slot),
                 r.submittedMs, unsigned(r.hasDescriptor), txd.d0, txd.d1, txd.d2, txd.d3, txd.d5, txd.d6);
        if (setProperty(key, record) && txPublished) gatewayEcho.seen[seq] = revision;
    }
    for (unsigned seq = 0; seq < MtkGatewayFreeReport::seqCount; ++seq) {
        MtkGatewayFreeReport::Row row;
        const uint32_t revision = gatewayFreeReport.snapshot(seq, row);
        if (!revision) continue;
        char key[32], text[512];
        snprintf(key, sizeof(key), "MtkGatewayEchoFree%u", seq);
        int used = snprintf(text, sizeof(text),
                            "v1 id %u seq %u epoch %u attempt %u round %u slot %u word %u half %u bytes %u dw0 %08x dw1 %08x pCount %u p1 %u:%08x p2 %u:%08x h %u:%08x first %u count %u raw",
                            row.id, seq, row.epoch, row.attempt, row.round, row.slot, row.word, row.half, row.received,
                            row.dw0, row.dw1, row.pCount, row.p1Word, row.p1, row.p2Word, row.p2,
                            row.hWord, row.h, row.first, row.count);
        for (unsigned i = 0; i < row.count && used >= 0 && size_t(used) + 10 <= sizeof(text); ++i)
            used += snprintf(text + used, sizeof(text) - size_t(used), " %08x", row.raw[i]);
        if (setProperty(key, text)) gatewayFreeReport.seen[seq] = revision;
    }
    setNum("MtkW5Rx5g", rx5g);
    setNum("MtkW5Rx24g", rx24g);
    setNum("MtkW5RocArms", rocArms);
    // 0.13.2d31: the ROC bookkeeping that makes "a stale ROC" visible on one ioreg read. AcqBusy > 0 means an acquire
    // was issued while another ROC was still held; the abort count is the other side of the same story.
    setNum("MtkRocAcqCount", rocAcqCount);
    setNum("MtkRocAcqBusy", rocAcqBusy);
    setNum("MtkRocAbortCount", rocAbortCount);
    // d35: which sub-step of the AWDL request actually fails
    setNum("MtkAwdlRocTries", awdlRocTries);
    setNum("MtkAwdlPmFails", awdlPmFails);
    {
        char b[96];
        snprintf(b, sizeof(b), "v1 tries=%u busy=%u pmFail=%u pm=%d abort=%d roc=%d",
                 awdlRocTries, awdlRocBusy, awdlPmFails, (int)awdlPmRc, (int)awdlAbortRc, (int)awdlRocRc);
        setProperty("MtkAwdlWinRc", b);
        char v[64];
        snprintf(v, sizeof(v), "v1 on=%d rc=%d", awdlVifOn ? 1 : 0, (int)awdlVifRc);
        setProperty("MtkAwdlVif", v);
    }
    setNum("MtkRocGrantDd", rocGrantDd);
    setNum("MtkAwdlGrantTotal", rocGrantsSeen);
    setNum("MtkAwdlScanYields", awdlScanYields);
    setNum("MtkAwdlScanForced", awdlScanForced);
    setNum("MtkAwdlRocAborts", awdlRocAborts);
    setNum("MtkAwdlRocAbortRc", (uint32_t)awdlRocAbortRc);
    setNum("MtkRocJoinDd", joinRocDd);          // dbdcband the join ROC asked for (0xff = auto)
    setNum("MtkW4RxDone", rxTxDoneEvents);      // ring 7 events recycled (0 = the firmware never used ring 7)
    setNum("MtkW6TxFreed", txFreed);
    setNum("MtkW6TxFreeBadVer", txFreeBadVer);
    setNum("MtkW6TxLostFree", txLostFree);
    setNum("MtkW6TxFailed", txFailed);
    if (tgtRfBand==MTK_RF_2G && joinState==5 && portOpen && linkUp) {
        const auto &s=linkTx.statuses;
        const auto &f=linkTx.failedCount;
        char two[320];
        snprintf(two,sizeof(two),"fw %u attempt %u ch %u frames %u failures %u status %u/%u/%u/%u tries %u failedBins %u/%u/%u/%u/%u/%u/%u/%u/%u/%u/%u/%u/%u/%u/%u/%u",
                 att.epoch(),att.attemptsStarted(),unsigned(tgtCh),linkTx.frames,linkTx.failures,
                 s[0],s[1],s[2],s[3],linkTx.sentTries,f[0],f[1],f[2],f[3],f[4],f[5],f[6],f[7],
                 f[8],f[9],f[10],f[11],f[12],f[13],f[14],f[15]);
        setNum("MtkTwoIsolatedStatus",linkTx.isolated);
        setNum("MtkTwoIsolatedOffload",linkTx.isolatedOffload);
        setProperty("MtkTwoTxFree",two);
    } else if (tgtRfBand == MTK_RF_6G && joinState == 5 && linkUp && portOpen) {
        const auto &s=linkTx.statuses;
        const auto &f=linkTx.failedCount;
        const auto &first=linkTx.sixFirst;
        char six[640];
        snprintf(six,sizeof(six),
                 "fw %u attempt %u ch %u frames %u failures %u headers %u failed %u attempts %u badVer %u "
                 "failStatus %u/%u/%u/%u failTries %u/%u/%u/%u/%u/%u/%u/%u/%u/%u/%u/%u/%u/%u/%u/%u failTriesSum %u "
                 "firstMs %u lease %u flags %u raw %u tries %u beforeGroups %u beforeFailed %u",
                 att.epoch(), att.attemptsStarted(), unsigned(tgtCh), linkTx.frames, linkTx.failures,
                 tfHeaders, tfStatErr, tfAttempts, txFreeBadVer,
                 s[0], s[1], s[2], s[3],
                 f[0], f[1], f[2], f[3], f[4], f[5], f[6], f[7], f[8], f[9], f[10], f[11], f[12], f[13], f[14], f[15],
                 linkTx.sentTries,first.ms,first.grant,unsigned(first.flags),unsigned(first.status),
                 unsigned(first.tries),first.groupsBefore,first.failedBefore);
        setProperty("MtkSixTxFree",six);
    }
    setNum("MtkW6TxCapped", txCapped);
    setNum("MtkW6TxEffectiveCap", effectiveTxInflightCap());
    setNum("MtkW8AddbaDeclined", addbaDeclined);
    char scanReuse[190];
    snprintf(scanReuse, sizeof(scanReuse), "native %u forced %u reused %u joined %u callbacks %u coverage %u/%u verified %u rssi %d",
             scanCache.native, scanCache.forced, scanCache.reused, scanCache.joined, scanCache.completions,
             scanCache.lastVisited, scanCache.lastChannels, scanCache.lastVerified, (int)tgtRssi);
    setProperty("MtkScanReuse", scanReuse);
    setNum("MtkW8RxAmsdu", rxAmsdu);
    setNum("MtkRxAmsduMpdus", rxAmsduMpdus);
    setNum("MtkRxAmsduDelivered", rxAmsduDelivered);
    setNum("MtkRxAmsduRejects", rxAmsduRejects);
    char amsduSize[100];
    snprintf(amsduSize, sizeof(amsduSize), "large %u raw %u peak-bytes %u peak-subframes %u",
             rxAmsduLarge, rxAmsduRaw, rxAmsduPeakBytes, rxAmsduPeakSubframes);
    setProperty("MtkRxAmsduSize", amsduSize);
    char amsduDrop[160];
    snprintf(amsduDrop, sizeof(amsduDrop), "format %u port %u outer %u cipher %u inner %u assemble %u alloc %u",
             rxAmsduRejectBy[0], rxAmsduRejectBy[1], rxAmsduRejectBy[2], rxAmsduRejectBy[3],
             rxAmsduRejectBy[4], rxAmsduRejectBy[5], rxAmsduRejectBy[6]);
    setProperty("MtkRxAmsduDropReasons", amsduDrop);
    if (txsRecords) {
        char t[200];
        snprintf(t, sizeof(t), "n %u ackerr %u avg_tries x10 %u avg_pwr x10 %d mode %u/%u/%u/%u/%u nss %u/%u mcs0-9 %u/%u/%u/%u/%u/%u/%u/%u/%u/%u bw %u/%u/%u",
                 txsRecords, txsAckErr, txsCountSum * 10 / txsRecords, (int)(txsPwrSum * 10 / (int32_t)txsRecords),
                 txsMode[0], txsMode[1], txsMode[2], txsMode[4], txsMode[8], txsNss[0], txsNss[1],
                 txsMcs[0], txsMcs[1], txsMcs[2], txsMcs[3], txsMcs[4], txsMcs[5], txsMcs[6], txsMcs[7], txsMcs[8], txsMcs[9],
                 txsBw[0], txsBw[1], txsBw[2]);
        setProperty("MtkW9Txs", t);
        snprintf(t, sizeof(t), "%08x %08x %08x %08x %08x %08x %08x %08x", txsLast[0], txsLast[1], txsLast[2], txsLast[3],
                 txsLast[4], txsLast[5], txsLast[6], txsLast[7]);
        setProperty("MtkW9TxsLast", t);
        setNum("MtkW9TxsAvgDelay", txsDelaySum / txsRecords);
        setNum("MtkW9TxsSeqSpan", txsSeqSpan);
    }
    // d123: the data-frame status the visible Transmit Rate now follows (word %04x, bw index, sample count).
    if (dataRateSamples) {
        char dr[64];
        snprintf(dr, sizeof(dr), "word %04x bw %u samples %u", dataRateWord, dataRateBw, (unsigned)dataRateSamples);
        setProperty("MtkW9DataRate", dr);
    }

    // d129: the firmware's own view of the AP WCID's rate state (WTBL_LMAC entry, MT_WTBL_LMAC_OFFS(id,dw)).
    // dw6 is the TXRX rate word (TXS layout: mode 9:6, nss 12:10, idx 5:0, GI 13:12, HE-GI 25:24).
    {
        const uint32_t base = 0x820d8000u | ((uint32_t)AP_WCID << 8);
        char wt[1536];
        int k = 0;
        for (unsigned dw = 0; dw < 48; ++dw)
            k += snprintf(wt + k, sizeof(wt) - k, "%02u:%08x%s", dw, rr(base | (dw << 2)), dw == 47 ? "" : " ");
        setProperty("MtkWtblDump", wt);
        uint32_t r6 = rr(base | (6 << 2));
        uint32_t mode = (r6 >> 6) & 0xf, idx = r6 & 0x3f, nss = ((r6 >> 10) & 0xf) + 1;
        snprintf(wt, sizeof(wt), "rate %04x mode %u idx %u nss %u gi %u hegi %u", r6 & 0x3fff, mode, idx, nss,
                 (r6 >> 12) & 3, (r6 >> 24) & 3);
        setProperty("MtkWtblRate", wt);
        char ba2[64];
        snprintf(ba2, sizeof(ba2), "action %u baq %u", rxActionSeen, rxBaQueued);
        setProperty("MtkW9BaRx", ba2);
        setNum("MtkW2IntDataDrain", intDataDrain);
        setNum("MtkRfcr0", rr(0x820e5000u));
        setNum("MtkRfcrAsserts", rfcrAsserts);
        setNum("MtkBand1DropFcs", band1FcsDrop);
        setNum("MtkRfcr1", rr(0x820f5000u));
        {
            char g[64];
            snprintf(g, sizeof(g), "seen %u last %02x", rxGroupSeen, groupLast);
            setProperty("MtkW9Group", g);
        }
    }
    // d80: independent observation lanes. Never feed MCU RAW prefixes into the legacy
    // handshake heuristic, txsLast (used by BA), or opGetRate until ownership is established.
    {
        char o[768];
        auto u = [](uint64_t n) { return (unsigned long long)n; };
        const auto &x = txObserve;
        setProperty("MtkTxObservationPolicy", "v1 passive; raw-prefix/version-unverified; no-ACK/BA/control-feed");
        snprintf(o, sizeof(o), "unicast %llu multicast %llu requested %llu queued_data %llu data_status %llu mgmt_status %llu other_status %llu data_fixed %llu bad_pid %llu",
                 u(x.unicast), u(x.multicast), u(x.sampleRequested), u(x.queuedData), u(x.queuedDataStatus),
                 u(x.queuedMgmtStatus), u(x.queuedOtherStatus), u(x.queuedDataFixed), u(x.queuedBadPid));
        setProperty("MtkTxRequestDiag", o);
        // d81: tag0 payload prefixes, bounded and layout-unverified. Retained for analysis only.
        snprintf(o, sizeof(o), "%08x %08x %08x %08x %08x %08x %08x %08x len %u",
                 x.msgLast[0], x.msgLast[1], x.msgLast[2], x.msgLast[3],
                 x.msgLast[4], x.msgLast[5], x.msgLast[6], x.msgLast[7], x.msgLastLength);
        setProperty("MtkTxsMsgLast", o);
        for (unsigned s = 0; s < 3; ++s) {
            snprintf(o, sizeof(o), "%08x %08x %08x %08x %08x %08x %08x %08x len %u",
                     x.msgFirst[s][0], x.msgFirst[s][1], x.msgFirst[s][2], x.msgFirst[s][3],
                     x.msgFirst[s][4], x.msgFirst[s][5], x.msgFirst[s][6], x.msgFirst[s][7],
                     x.msgFirstLength[s]);
            setProperty(s == 0 ? "MtkTxsMsgFirst0" : s == 1 ? "MtkTxsMsgFirst1" : "MtkTxsMsgFirst2", o);
        }
        snprintf(o, sizeof(o), "samples %llu short_payload %llu", u(x.msgTlvs), u(x.msgShortPayload));
        setProperty("MtkTxsMsgDiag", o);
        setProperty("MtkMsgFeedPolicy", msgAckEnabled ? "on sampled-status (mtkmsgack=1, isolated counters)"
                                                      : "off (mtkmsgack=0)");
        snprintf(o, sizeof(o), "ack %llu fail %llu rejected %llu rate %04x tid %u bw %u attempts1-16 %u/%u/%u/%u/%u/%u/%u/%u/%u/%u/%u/%u/%u/%u/%u/%u",
                 msgFeedAck, msgFeedFail, msgFeedRejected, msgFeedRate, msgFeedTid, msgFeedBw,
                 msgFeedAttempts[1], msgFeedAttempts[2], msgFeedAttempts[3], msgFeedAttempts[4],
                 msgFeedAttempts[5], msgFeedAttempts[6], msgFeedAttempts[7], msgFeedAttempts[8],
                 msgFeedAttempts[9], msgFeedAttempts[10], msgFeedAttempts[11], msgFeedAttempts[12],
                 msgFeedAttempts[13], msgFeedAttempts[14], msgFeedAttempts[15], msgFeedAttempts[16]);
        setProperty("MtkMsgFeedDiag", o);
        // d82: decode distribution under the MT7928 MSG hypothesis. Analysis only.
        const auto &md = x.msgDecode;
        snprintf(o, sizeof(o),
                 "samples %llu payload_bad %llu wcid_bad %llu tid_bad %llu bw_bad %llu pid_small %llu attempts_bad %llu ack %llu other %llu",
                 u(md.samples), u(md.payloadMismatch), u(md.wcidMismatch), u(md.tidOutOfRange), u(md.bwOutOfRange),
                 u(md.pidTooSmall), u(md.attemptsExceeded), u(md.statusAck), u(md.statusOther));
        setProperty("MtkTxsMsgDecoded", o);
        {   // d97: publish the accumulated MSG mode histogram; it was counted but never exposed, so every
            // previous claim about "all MSG are OFDM" rested on the last record only.
            char m[16 * 12 + 1];
            int k = 0;
            for (unsigned i = 0; i < 16; ++i)
                k += snprintf(m + k, sizeof(m) - k, "%u%s", md.modeHist[i], i == 15 ? "" : " ");
            setProperty("MtkTxsMsgModes", m);
        }
        snprintf(o, sizeof(o), "pid %u status %u wcid %u count %u tid %u bw %u rate %04x seq %u delay %u ts %u flags %08x",
                 md.lastPid, md.lastStatus, md.lastWcid, md.lastTxCount, md.lastTid, md.lastBw,
                 md.lastRate, md.lastSeq, md.lastTxDelay, md.lastTimestamp, md.lastAppliedFlags);
        setProperty("MtkTxsMsgLastDecoded", o);
        snprintf(o, sizeof(o), "source unknown/data/mcu %llu/%llu/%llu short %llu tailbytes %llu badsource %llu",
                 u(x.packetSource[0]), u(x.packetSource[1]), u(x.packetSource[2]), u(x.packetShort), u(x.packetTailBytes), u(x.badSource));
        setProperty("MtkTxsPacketEnvelope", o);
        snprintf(o, sizeof(o), "events %llu source %llu/%llu/%llu wrongtype %llu solicited %llu short %llu malformed %llu rawshort %llu raw %llu msg %llu other %llu extra %llu lastlen %u rawlen %u ver %u option %u",
                 u(x.events), u(x.eventSource[0]), u(x.eventSource[1]), u(x.eventSource[2]), u(x.eventWrongType), u(x.eventSolicited),
                 u(x.eventShort), u(x.eventMalformed), u(x.eventRawShort), u(x.rawTlvs), u(x.msgTlvs), u(x.otherTlvs),
                 u(x.rawExtraBytes), x.lastEventLength, x.lastRawLength, x.lastVersion, x.lastOption);
        setProperty("MtkTxsUniEnvelope", o);
        const MtkTxObserve::Lane *lanes[] = {&x.packet, &x.uni};
        const char *diagKeys[] = {"MtkTxsPacketDiag", "MtkTxsUniDiag"};
        const char *lastKeys[] = {"MtkTxsPacketLast", "MtkTxsUniLast"};
        const char *rawKeys[] = {"MtkTxsPacketRaw", "MtkTxsUniRaw"};
        for (unsigned i = 0; i < 2; ++i) {
            const auto &l = *lanes[i];
            snprintf(o, sizeof(o), "prefix %llu eligible %llu fmt_reject %llu wcid_reject %llu pid_reject %llu fixed %llu qos %llu known %llu mode0-15 %llu/%llu/%llu/%llu/%llu/%llu/%llu/%llu/%llu/%llu/%llu/%llu/%llu/%llu/%llu/%llu",
                     u(l.prefixes), u(l.eligible), u(l.formatReject), u(l.wcidReject), u(l.pidReject), u(l.fixed), u(l.qos), u(l.qosKnown),
                     u(l.modes[0]), u(l.modes[1]), u(l.modes[2]), u(l.modes[3]), u(l.modes[4]), u(l.modes[5]), u(l.modes[6]), u(l.modes[7]),
                     u(l.modes[8]), u(l.modes[9]), u(l.modes[10]), u(l.modes[11]), u(l.modes[12]), u(l.modes[13]), u(l.modes[14]), u(l.modes[15]));
            setProperty(diagKeys[i], o);
            const uint32_t *last = l.lastEligible, *raw = l.lastSeen;
            snprintf(o, sizeof(o), "%08x %08x %08x %08x %08x %08x %08x %08x", last[0], last[1], last[2], last[3], last[4], last[5], last[6], last[7]);
            setProperty(lastKeys[i], o);
            snprintf(o, sizeof(o), "%08x %08x %08x %08x %08x %08x %08x %08x", raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7]);
            setProperty(rawKeys[i], o);
        }
        snprintf(o, sizeof(o), "capacity_reject packet/event %llu/%llu malformed_offset %u tag %u len %u rxd_len16 %u mcu_len16 %u",
                 u(x.packetCapacityReject), u(x.eventCapacityReject), x.malformedOffset, x.malformedTag, x.malformedLength,
                 x.lastRxdLength, x.lastMcuLength);
        setProperty("MtkTxsBoundsDiag", o);
        const uint32_t *d = x.lastDataStatusTxd; // includes EAPOL; not uniquely an Ethernet sampling request
        snprintf(o, sizeof(o), "%08x %08x %08x %08x %08x %08x %08x %08x", d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]);
        setProperty("MtkTxDataStatusTxd", o);
    }
    setNum("MtkW9TxFreeHeaders", tfHeaders);
    setNum("MtkW9TxFreeAttempts", tfAttempts);
    setNum("MtkW9TxFreeStatErr", tfStatErr);
    char b[200];
    snprintf(b, sizeof(b), "rx sessions %u buffered %u dup %u timeout %u bar %u delba %u | tx state %u req %u queued %u fail %u status %u win %u ssn %u | rc %d",
             baRxSessions, baBuffered, baDup, baTimeoutRelease, barRx, delbaRx, txBaState, txBaRequests, baReqQueued,
             baReqFail, baTxStatus, txBaWin, txBaSsn, (int)baLastRc);
    setProperty("MtkW9Ba", b);
    {
        const auto &e=baEventTrace;
        snprintf(b,sizeof(b),"events %u short %u bad %u tags %u/%u/%u/%u/%u other %u last %u len %u otherTag %u",
                 e.events,e.shortEvents,e.malformed,e.tags[0],e.tags[1],e.tags[2],e.tags[3],e.tags[4],e.other,e.lastTag,e.lastLength,e.lastOther);
        setProperty("MtkBaEventTypes",b);
        snprintf(b,sizeof(b),"txShape %u peerTid0 %u txLen %u wcid %u tid %u win %u ssn %u amsdu %u opt %u txOpt %u",
                 e.txShape,e.peerTid0,e.lastTxLength,e.wcid,e.tid,e.win,e.ssn,e.amsdu,e.lastOption,e.lastTxOption);
        setProperty("MtkBaEventCandidate",b);
        snprintf(b, sizeof(b), "tid0 %u notices %u txd %llu", unsigned(txAmsduGrant.tid0),
                 txAmsduGrant.notices, (unsigned long long)txAmsduGrant.queued);
        setProperty("MtkTxAmsduGrant", b);
        snprintf(b, sizeof(b), "active %u remaining_ms %u suppressed_frames %llu",
                 txAmsduGrant.suppressHwAmsdu ? 1u : 0u,
                 txAmsduGrant.suppressionRemainingMs(uint32_t(ioNowMs())),
                 (unsigned long long)txAmsduGrant.suppressedHwAmsduFrames);
        setProperty("MtkTxAmsduGrantSuppress", b);
        setNum("MtkTxAmsduGrantSuppressActive", txAmsduGrant.suppressHwAmsdu ? 1u : 0u);
        setNum("MtkTxAmsduGrantSuppressedFrames", txAmsduGrant.suppressedHwAmsduFrames);
        snprintf(b, sizeof(b), "requested %u skipped %u lastMs %llu",
                 txAmsduGrant.statusRequests, txAmsduGrant.statusSkipped,
                 (unsigned long long)txAmsduGrant.lastStatusMs);
        setProperty("MtkSixTxStatusInterval", b);
        if (e.tx36Count) {
            char hex[2 * sizeof(e.lastTx36) + 1];
            for (unsigned i = 0; i < sizeof(e.lastTx36); ++i)
                snprintf(hex + 2 * i, 3, "%02x", e.lastTx36[i]);
            setProperty("MtkBaTxNotice36", hex);
        }
        snprintf(b,sizeof(b),"shape %u peer %u peerTid0 %u tids %04x lastWlan %u tid %u win %u timeout %u seqCtl %04x token %u",
                 e.add.shape,e.add.peerCount,e.add.peerTid0,e.add.tidMask,e.add.wlan,e.add.tid,e.rxWin,e.rxTimeout,e.rxSeqCtl,e.rxToken);
        setProperty("MtkBaRxAddNotice",b);
        snprintf(b,sizeof(b),"shape %u peer %u peerTid0 %u tids %04x lastWlan %u tid %u trailing %u nonUnsolicited %u",
                 e.del.shape,e.del.peerCount,e.del.peerTid0,e.del.tidMask,e.del.wlan,e.del.tid,e.trailing,e.nonUnsolicited);
        setProperty("MtkBaRxDelNotice",b);
        snprintf(b,sizeof(b),"fwAdd %u fwDel %u rejects %u baq %u lastTid %u lastToken %u lastWin %u lastSeq %04x",
                 baFwAddNotices,baFwDelNotices,baFwNoticeRejects,(unsigned)baQDropped,
                 baLastNoticeTid,baLastNoticeToken,baLastNoticeWin,baLastNoticeSeqCtl);
        setProperty("MtkBaFwNotices",b);
    }
    for (unsigned i = 0; i < 4; ++i) {
        const auto &c = mgmtCensus.ring[i];
        snprintf(b, sizeof(b), "slots %u skipped %u auth %u assoc %u action %u response %u expected %u",
                 c.slots,c.skipped,c.auth,c.assoc,c.action,c.response,c.atExpected);
        setProperty(i==0 ? "MtkMgmtRxData" : i==1 ? "MtkMgmtRxMcu" : i==2 ? "MtkMgmtRxDone" : "MtkMgmtRxData1",b);
    }
    snprintf(b,sizeof(b),"active %u token %u status %u offset %u",mgmtCensusUntil?1u:0u,
             (unsigned)mgmtCensus.lastToken,(unsigned)mgmtCensus.lastStatus,(unsigned)mgmtCensus.lastOffset);
    setProperty("MtkMgmtRxWindow",b);
    snprintf(b, sizeof(b), "format0 %u ackerr %u last0 %08x last5 %08x", baPidReports, baPidErrors, baPidLast0, baPidLast5);
    setProperty("MtkBaRequestTxStatus", b);
    setNum("MtkW6TxInFlightPeak", txInFlightPeak);
    setNum("MtkW6RxPackets", rxPackets);
    snprintf(b, sizeof(b), "on %u queued %u forced %u first-type %u xid %08x d1 %08x d3 %08x d6 %08x",
             dhcpBootstrapBasic ? 1u : 0u, dhcpBootstrapQueued, dhcpBootstrapForced, unsigned(dhcpFirstType),
             dhcpFirstXid, dhcpFirstTxd1, dhcpFirstTxd3, dhcpFirstTxd6);
    setProperty("MtkDhcpBootstrapTx", b);
    setNum("MtkW6RxBad", rxBad);
    { char b[48]; int kb = 0; for (int i = 0; i < 8; i++) kb += snprintf(b + kb, sizeof(b) - kb, "%d,", rxBadCause[i]); setProperty("MtkRxBadCause", b); }
    for (unsigned i = 0; i < 2; ++i) {
        const auto &t = rxPeerPhy[i];
        const auto read = MtkRxPeerPhy::read;
        char chain[440], rate[720];
        const auto last = read(t.lastValid);
        snprintf(chain, sizeof(chain),
                 "seen %llu sampled %llu epoch %llu no-vector %llu valid %llu/%llu/%llu/%llu "
                 "rcpi-sum %llu/%llu/%llu/%llu pair01 %llu weaker0 %llu weaker1 %llu",
                 read(t.seen), read(t.sampled), read(t.lastEpoch), read(t.noVector),
                 read(t.chainCount[0]), read(t.chainCount[1]), read(t.chainCount[2]), read(t.chainCount[3]),
                 read(t.rcpiSum[0]), read(t.rcpiSum[1]), read(t.rcpiSum[2]), read(t.rcpiSum[3]),
                 read(t.both01), read(t.weaker0), read(t.weaker1));
        snprintf(rate, sizeof(rate),
                 "ht/vht/he/other %llu/%llu/%llu/%llu invalid %llu he80-nsts-1/2/other %llu/%llu/%llu "
                 "last-valid %llu mode/mcs/bw-index/nsts %llu/%llu/%llu/%llu he80-2-txbf %llu ldpc %llu stbc %llu mcs0-11 %llu/%llu/%llu/%llu/%llu/%llu/%llu/%llu/%llu/%llu/%llu/%llu",
                 read(t.phy[0]), read(t.phy[1]), read(t.phy[2]), read(t.phy[3]), read(t.invalidRate),
                 read(t.he80Nsts[0]), read(t.he80Nsts[1]), read(t.he80Nsts[2]), last >> 32,
                 (last >> 24) & 255u, (last >> 16) & 255u, (last >> 8) & 255u, last & 255u,
                 read(t.he80TwoBf), read(t.he80TwoLdpc),
                 read(t.he80TwoStbc), read(t.mcs[0]), read(t.mcs[1]), read(t.mcs[2]), read(t.mcs[3]),
                 read(t.mcs[4]), read(t.mcs[5]), read(t.mcs[6]), read(t.mcs[7]), read(t.mcs[8]),
                 read(t.mcs[9]), read(t.mcs[10]), read(t.mcs[11]));
        setProperty(i ? "MtkRxChainFcs" : "MtkRxChainGood", chain);
        setProperty(i ? "MtkRxRateFcs" : "MtkRxRateGood", rate);
    }
    {
        const auto &t = rxFcsTrace;
        char fcs[240];
        snprintf(fcs, sizeof(fcs), "addr0/1/2/3 %u/%u/%u/%u wcid-ap/fff/other %u/%u/%u hdr-peer/other/unreadable/translated %u/%u/%u/%u agree %u",
                 t.read(t.addressType[0]), t.read(t.addressType[1]), t.read(t.addressType[2]), t.read(t.addressType[3]),
                 t.read(t.wcid[0]), t.read(t.wcid[1]), t.read(t.wcid[2]), t.read(t.header[t.Peer]), t.read(t.header[t.Other]),
                 t.read(t.header[t.Unreadable]), t.read(t.header[t.Translated]), t.read(t.agree));
        setProperty("MtkRxFcsPeer", fcs);
    }
    setNum("MtkW6RxPartial", rxPartial);
    setNum("MtkDataChainStarted", dataRxChain.started, 64);
    setNum("MtkDataChainCompleted", dataRxChain.completed, 64);
    setNum("MtkDataChainRejected", dataRxChain.rejected, 64);
    setNum("MtkW6RxTrans", rxTrans);
    setNum("MtkW6RxNonSnap", rxNonSnap);
    setNum("MtkW6RxOwn", rxOwn);
    setNum("MtkW6RxDropped", rxDropped);
    setNum("MtkW6RxFrames", rxFrames);
    setNum("MtkW6Deauths", deauths);
    setNum("MtkW6LastDeauth", lastDeauth);
    setNum("MtkW6Rejoins", rejoins);
    setNum("MtkW6Keepalives", keepalives);
    setNum("MtkW6Link", (linkUp ? 1 : 0) | (ifEnabled ? 2 : 0) | (linkReported ? 4 : 0) | (portOpen ? 8 : 0));
    char s[200];
    size_t k = 0;
    s[0] = 0;
    for (int t = 0; t < 32 && k + 12 < sizeof(s); t++)
        if (rxTypes[t]) k += snprintf(s + k, sizeof(s) - k, "%s%d:%u", k ? " " : "", t, rxTypes[t]);
    setProperty("MtkW6RxTypes", s[0] ? s : "none");
    k = 0;
    s[0] = 0;
    for (int e = 0; e < 256 && k + 12 < sizeof(s); e++)
        if (evCount[e]) k += snprintf(s + k, sizeof(s) - k, "%s%02x:%u", k ? " " : "", e, evCount[e]);
    setProperty("MtkW6EventIds", s[0] ? s : "none");
    if (evCount[0x04]) setNum("MtkFwLogEvents", evCount[0x04]);
    // 0.9.0 machines
    snprintf(s, sizeof(s), "scans %u fails %u bss %d running %u wanted %u userpending %u", scans, scanFails, nBss, scanRunning,
             scanWanted, userScanPending);
    setProperty("MtkW1Scan", s);
    snprintf(s, sizeof(s), "state %u joins %u fails %u last %u rejoins %u authtx %u assoctx %u tries %u", joinState, joins,
             joinFailures, lastResult, rejoins, authTx, assocTx, joinTries);
    setProperty("MtkW1Join", s);
    snprintf(s, sizeof(s), "m1 %u m2 %u m3 %u m4 %u g1 %u g2 %u badmic %u replays %u reinst %u pnreplay %u nopn %u icv %u mismatch %u unprot %u portdrop %u trans %u eapol rx %u tx %u qdrop %u installs %u/%u",
             supp.m1, supp.m2, supp.m3, supp.m4, supp.g1, supp.g2, supp.bad_mic, supp.replays, supp.reinstall_skipped, rxPnReplays, rxNoPn,
             rxIcvErr, rxCipherMismatch, rxUnprotDrop, rxPortDrop, rxTransDrop, rxEapol, txEapolCount, eapolQDropped, secInstalls,
             secInstallFails);
    setProperty("MtkW2Sec", s);
    snprintf(s, sizeof(s), "want %u pmk %u autoopen %u (%u ssids) fails %u runs %u switch %u disc %u rejoinpend %u", wantActive, wantHasPmk,
             autoOpen, nAutoOpenSsids, cmFails, cmRuns, switchPending, disconnectPending, rejoinPending);
    setProperty("MtkCm", s);
    snprintf(s, sizeof(s), "indispatch %u timeouts %u fails %u dead %u", uniCmdInDispatch, uniCmdTimeouts, uniCmdFails, fwDead);
    setProperty("MtkW2Cmd", s);
    // 0.12.2: one read localises a failed 5 GHz join - which band/channel the attempt used, what the ROC request did,
    // where it died (MTK_JOIN_* + joinState), and what the 4-way handshake saw (#1103 shows as reason 15 with
    // TxM2 >= 1 and TxM2Ack == 0; the retry then succeeds with TxM2Ack >= 1 and SecTries >= 1).
    setNum("MtkW5Band", joinBand);
    setNum("MtkW5RocRc", joinRocRc);
    setNum("MtkW5RocDd", joinRocDd);
    setNum("MtkW5RocTok", joinRocTok);
    setNum("MtkW5FailCode", joinFailCode);
    setNum("MtkW5FailState", joinFailState);
    setNum("MtkW5FailCh", joinFailCh);
    setNum("MtkW5FailBand", joinFailBand);
    setNum("MtkW5FailTries", joinFailTries);
    setNum("MtkW5SecTries", secRetries);
    setNum("MtkW5SecRxM1", supp.m1);
    setNum("MtkW5SecRxM3", supp.m3);
    setNum("MtkW5SecTxM2", secTxM2);
    setNum("MtkW5SecTxM4", secTxM4);
    setNum("MtkW5RocGrant", rocGrant ? rocStatus : (uint32_t)0xff);   // 0xff: no grant event for that token
    setNum("MtkW5SecTxM2Ack", secM2Ack);
    setNum("MtkW5SecTxM2NoAck", secM2Nack);
    setNum("MtkW5LastReason", lastHsReason);
    setNum("MtkW5LastState", lastHsState);    setNum("MtkRxBadChannel", (uint64_t)rxBadChannel);          // beacons dropped: DS Parameter outside the channel plan
    publishAttempt();                       // LANE A: bounded per-attempt observation (no SSID/BSSID/key data)
    // P-RXV accounting: the only proof that HE frames are actually being demodulated.
    setNum("MtkRxRateSeen", (uint64_t)rxRateSeen);
    setNum("MtkRxHeFrames", (uint64_t)rxHeFrames);
    setNum("MtkRxHeBadMcs", (uint64_t)rxHeBadMcs);
    setNum("MtkRxRateMode", (uint64_t)rxRateMode);
    setNum("MtkRxRateMcs", (uint64_t)rxRateMcs);
    setNum("MtkRxRateNss", (uint64_t)rxRateNss);
    setNum("MtkRxRateBw", (uint64_t)rxRateBw);
    setNum("MtkRxRateGi", (uint64_t)rxRateGi);
    {   // d103: RX bandwidth distributions (20/40/80/160 MHz)
        char b[96];
        snprintf(b, sizeof(b), "all %llu %llu %llu %llu he %llu %llu %llu %llu",
                 (unsigned long long)rxBwHist[0], (unsigned long long)rxBwHist[1],
                 (unsigned long long)rxBwHist[2], (unsigned long long)rxBwHist[3],
                 (unsigned long long)rxHeBwHist[0], (unsigned long long)rxHeBwHist[1],
                 (unsigned long long)rxHeBwHist[2], (unsigned long long)rxHeBwHist[3]);
        setProperty("MtkRxBwHist", b);
    }
    {
        unsigned long long counts[7];
        for (unsigned i = 0; i < 7; ++i)
            counts[i] = __atomic_load_n(&peerIpWidth[i], __ATOMIC_RELAXED);
        char b[192];
        snprintf(b, sizeof(b), "he %llu %llu %llu %llu other %llu invalid %llu no-vector %llu",
                 counts[0], counts[1], counts[2], counts[3], counts[4], counts[5], counts[6]);
        setProperty("MtkRxPeerIpWidth", b);
    }
    {   // d98: RX PHY-mode histogram (index = MtkPhyType: 0/1 legacy, 2/3 HT, 4 VHT, 8..11 HE)
        char m[16 * 12 + 1];
        int k = 0;
        for (unsigned i = 0; i < 16; ++i)
            k += snprintf(m + k, sizeof(m) - k, "%llu%s", (unsigned long long)rxModeHist[i], i == 15 ? "" : " ");
        setProperty("MtkRxPhyModes", m);
    }
    {   // d95 E2: raw P-RXV words of the first HE frames
        char hex[16 * 9 + 1];
        int k = 0;
        for (unsigned i = 0; i < prvxDumpCount && i < 8; ++i)
            k += snprintf(hex + k, sizeof(hex) - k, "%08x %08x ", prvxDump[i][0], prvxDump[i][1]);
        hex[k ? k - 1 : 0] = 0;
        setProperty("MtkPrxvDump", hex);
        setNum("MtkPrxvDumpCount", prvxDumpCount);
    }
    setNum("MtkRxHeMcsMax", (uint64_t)rxHeMcsMax);
    setNum("MtkRxHeNssMax", (uint64_t)rxHeNssMax);
    setNum("MtkRxHeBwMax", (uint64_t)rxHeBwMax);

}

// INTEGRATED d67: the attempt records, published through the existing once-a-second cadence. Bounded and
// privacy-safe: no SSID, BSSID, MAC or key material is stored in a record, and only counters leave the driver.
//
// Schema 2 publishes ALL FOUR finished records as MtkAttRec0..3 (0 = newest), formatted by the production helper
// mtkAttFormatRecord() in MtkAttempt.hpp - the same function the host test compiles, not a mirror. That is what
// keeps a failed first HE attempt readable after a later VHT success; the legacy single-record MtkAtt* scalars
// still describe the newest record, and MtkAttValid=0 says "no finished record" (so a record whose flags are 0xff
// is never confused with "no record"). MtkAttEpoch is the CURRENT epoch; endReload() freezes the interrupted
// attempt first and bumps the epoch afterwards, so after N reloads the current epoch is N above the reload
// record's epoch, and the newest retained record can be from an older epoch than the current value.
void MtkWlan::publishAttempt() {
    setNum("MtkAttVer", MTK_ATT_SCHEMA);    // 2: MtkAttRec0..3 + per-record request mode
    setNum("MtkAttEpoch", att.epoch());
    setNum("MtkAttStarted", att.attemptsStarted());
    setNum("MtkAttFinished", att.finishedCount());
    setNum("MtkAttTotal", att.totalFinished());
    setNum("MtkAttDropped", att.droppedEvents());
    setNum("MtkAttOrphans", att.orphanEvents());
    setNum("MtkAttLateTx", att.lateTx());
    setNum("MtkAttTxStatus", att.txStatusCount());
    setNum("MtkAttReloads", att.reloadCount());
    MtkAttRecord r;
    const bool have = att.lastFinished(&r);
    const uint32_t unk = MTK_ATT_UNKNOWN32;
    // Explicit validity, then only values that record actually observed. Inactive record properties are
    // invalidated with the unknown sentinel, never left holding the previous record's numbers.
    setNum("MtkAttValid", have ? 1u : 0u);
    setNum("MtkAttSeq", have ? r.seq : unk);
    setNum("MtkAttEnd", have ? r.end : unk);
    setNum("MtkAttCause", have ? r.cause : unk);
    setNum("MtkAttReasonKind", have ? r.reasonKind : unk);
    setNum("MtkAttReason", have ? r.reason : MTK_ATT_UNKNOWN16);
    setNum("MtkAttEndState", have ? r.endState : unk);
    setNum("MtkAttResult", have ? r.result : unk);
    setNum("MtkAttBand", have ? r.band : unk);
    setNum("MtkAttCh", have ? r.ch : unk);
    setNum("MtkAttBw", have ? r.bw : unk);
    setNum("MtkAttRsn", have ? r.rsn : unk);
    setNum("MtkAttHeElig", have ? r.heElig : unk);
    setNum("MtkAttHeSel", have ? r.heSel : unk);
    setNum("MtkAttH160", have ? r.h160 : unk);
    // 0xff is a legitimate flags value (all eight bits set) and MUST NOT mean "no record": MtkAttValid says that.
    setNum("MtkAttHsFlags", have ? r.flags : unk);
    setNum("MtkAttM1", have && (r.flags & MTK_ATT_F_M1) ? r.m1 : unk);
    setNum("MtkAttM2", have && (r.flags & MTK_ATT_F_M2) ? r.m2 : unk);
    setNum("MtkAttM3", have && (r.flags & MTK_ATT_F_M3) ? r.m3 : unk);
    setNum("MtkAttM4", have && (r.flags & MTK_ATT_F_M4) ? r.m4 : unk);
    setNum("MtkAttTxM2", have && (r.flags & MTK_ATT_F_TXM2) ? r.txM2 : unk);
    setNum("MtkAttTxM4", have && (r.flags & MTK_ATT_F_TXM4) ? r.txM4 : unk);
    setNum("MtkAttTick", have ? r.tick : unk);
    setNum("MtkAttReqObs", have ? r.reqObs : unk);
    setNum("MtkAttReqHt", have ? r.reqHt : unk);
    setNum("MtkAttReqHe", have ? r.reqHe : unk);
    setNum("MtkAttReq160", have ? r.req160 : unk);
    // Explicitly unresolved: the TXP token is not the TXS PID (txQueue writes a constant PID 3), so this lane
    // never claims an ACK. 0xff, not 0.
    setNum("MtkAttAckAttr", have ? (uint32_t)mtkAttAckAttribution(r) : unk);
    // Full public readback of every retained record, production serializer. A missing slot is "none"; a short
    // buffer fails closed (the helper returns false and the property says "trunc", never a partial record).
    char rec[MTK_ATT_REC_BUF];
    for (uint8_t i = 0; i < MtkAttemptObserver::kDepth; i++) {
        char key[16];
        const char *prefix = "MtkAttRec";      // kernel TU: no stdio formatting for the property name
        uint8_t kp = 0;
        while (prefix[kp] != 0) { key[kp] = prefix[kp]; kp++; }
        key[kp++] = (char)('0' + i);
        key[kp] = 0;
        if (!mtkAttFormatRingEntry(att, i, rec, sizeof(rec))) {
            rec[0] = 't'; rec[1] = 'r'; rec[2] = 'u'; rec[3] = 'n'; rec[4] = 'c'; rec[5] = 0;
        }
        setProperty(key, rec);
    }
    // d66 compatibility names. They now describe the newest finished record and are documented as such:
    //   MtkHePrevHe     = 1 if the INITIAL HE selection was on, 0 if off/fallback, 0xff if none/unknown. It is
    //                     NOT the negotiated or final mode: after a legacy retry the request mode is
    //                     MtkAttReq* / MtkAttRec0, and a failed HE attempt reads 1 here.
    //   MtkHePrevM1/M2  = attributable handshake counters (0xffffffff when not observed).
    //   MtkHePrevAck/Nack = 0xffffffff by construction: no ACK can be attributed (see MtkAttAckAttr).
    //   MtkHePrevDeauth = remote deauth reason, or 0xffff when the record has no observed remote cause.
    setNum("MtkHePrevHe", !have ? MTK_ATT_UNKNOWN8 : r.heSel == MTK_HE_ON ? 1 : r.heSel == MTK_HE_UNKNOWN ? MTK_ATT_UNKNOWN8 : 0);
    setNum("MtkHePrevM1", have && (r.flags & MTK_ATT_F_M1) ? r.m1 : unk);
    setNum("MtkHePrevM2", have && (r.flags & MTK_ATT_F_TXM2) ? r.txM2 : unk);
    setNum("MtkHePrevAck", unk);
    setNum("MtkHePrevNack", unk);
    setNum("MtkHePrevDeauth", have && r.cause == MTK_ATT_CAUSE_REMOTE_FRAME ? r.reason : MTK_ATT_UNKNOWN16);
    // d66-compatible compact ring: newest first, six fields, unchanged meaning (schema 2 adds MtkAttRecN).
    char ring[4 * 48 + 1];
    uint32_t k = 0;
    ring[0] = 0;
    for (uint8_t i = 0; i < att.finishedCount() && k + 48 < sizeof(ring); i++) {
        const MtkAttRecord *p = att.finished(i);
        k += (uint32_t)snprintf(ring + k, sizeof(ring) - k, "%s%u/%u/%u/%u/%u/%u", i ? "," : "", p->seq, p->end,
                                p->cause, p->endState, p->flags, p->result);
    }
    setProperty("MtkAttRing", ring[0] ? ring : "none");   // newest first; no target identity in it
}

// Called at the end of start() once the hardware is ready: the Ethernet front end (medium, interface, link
// down), then the timer, armed whatever the front end did, so the machines and the user client always run
// d254: the tick-freeze watchdog runs on its own kernel thread (thread_call), independent of the work loop.
// If the tick stops advancing, it records the raw stage where it froze so the blocking service can be identified.
void MtkWlan::sampleSerFault(MtkSerFault::Point point,bool valid,uint64_t owner,uint64_t grant) {
    serFault.capture(point,valid,owner,grant,[](){return ioNowMs();},
                     [this](uint32_t offset){return rawRead(offset);});
}

void MtkWlan::markSerStage(MtkSerFirst::Stage stage) {
    if (!isMt7927 || !workLoop || !workLoop->inGate()) return;
    if (!serFirst.ready()) {
        serFirst.mark(att.epoch(),att.attemptsStarted(),joinParkGrant.epoch,stage,tgtRfBand,tgtCh,
                      tgtRfBand == MTK_RF_6G ? sixSku.submitted : 0,joinTries);
    }
    if (tgtRfBand==MTK_RF_6G && mmio && !fwDead && !reloadInProgress) {
        const uint64_t owner=(uint64_t(att.epoch())<<32)|att.attemptsStarted();
        if(stage==MtkSerFirst::Setup) serFault.begin(owner);
        if(serFault.owns(owner)) {
            MtkSerFault::Point point=MtkSerFault::Count;
            switch(stage) {
            case MtkSerFirst::Setup: point=MtkSerFault::Setup;break;
            case MtkSerFirst::PowerPassed: case MtkSerFirst::PowerFailed: point=MtkSerFault::Power;break;
            case MtkSerFirst::AuthSubmitting: if(!joinTries)point=MtkSerFault::BeforeAuth;break;
            case MtkSerFirst::AuthQueued:
                if(joinTries<=1)point=joinTries ? MtkSerFault::Auth2 : MtkSerFault::Auth1;
                break;
            case MtkSerFirst::Teardown: point=MtkSerFault::End;break;
            default:break;
            }
            if(point!=MtkSerFault::Count)sampleSerFault(point,true,owner,joinParkGrant.epoch);
        }
    }
}

void MtkWlan::publishHotDiag() {
    // Decimal, fixed schema v1, modulo 2^32. Old slots retain their own
    // grant and firmware identity through a transition. No gate or MMIO.
    for (unsigned i=0;i<MtkRxFlight::slots;i++) {
        MtkRxFlight::Row row;
        if (!rxFlight.ring[i].read(row) || row.words[0]==rxFlight.published[i]) continue;
        char key[24], data[16+11*MtkRxFlight::Count];
        snprintf(key,sizeof(key),"MtkRxFlight%u",i);
        int used=snprintf(data,sizeof(data),"v1");
        for(unsigned j=0;j<MtkRxFlight::Count;j++)
            used+=snprintf(data+used,sizeof(data)-used," %u",row.words[j]);
        if (setProperty(key,data)) rxFlight.published[i]=row.words[0];
    }
    // Separate v1 property; MtkRxFlight0..7 stays readable unchanged.
    // 16+11*31=357 bytes; worst "v1"+31*(space+10 digits)+NUL=344 <= 357.
    for (unsigned i=0;i<MtkRxFlight::slots;i++) {
        MtkRxFlight::TxRow row;
        if (!rxFlight.txRing[i].read(row) || row.words[0]==rxFlight.publishedTx[i]) continue;
        char key[24], data[16+11*MtkRxFlight::TxCount];
        snprintf(key,sizeof(key),"MtkTxFlight%u",i);
        int used=snprintf(data,sizeof(data),"v1");
        for(unsigned j=0;j<MtkRxFlight::TxCount;j++) {
            if (used<0 || used>=(int)sizeof(data)) break;
            used+=snprintf(data+used,sizeof(data)-used," %u",row.words[j]);
        }
        if (used<=0 || used>=(int)sizeof(data) || !setProperty(key,data)) continue;
        // Consumers pair by serial and time, never by slot alone. Retry on
        // partial publication. The old TX and RX formats stay independent.
        static_assert(MtkRxFlight::StatusCount == 6, "TX status v1");
        const auto *s=row.status;
        snprintf(key,sizeof(key),"MtkTxStatusFlight%u",i);
        used=snprintf(data,sizeof(data),"v1 %u %u %u %u %u %u %u %u",
                      row.words[0],row.words[1],s[0],s[1],s[2],s[3],s[4],s[5]);
        if (used>0 && used<(int)sizeof(data) && setProperty(key,data))
            rxFlight.publishedTx[i]=row.words[0];
    }
    for(unsigned i=0;i<MtkSerFault::Count;++i) {
        const auto &sample=serFault.samples[i];
        if ((serFault.published&(1u<<i)) || !MtkSerFault::ready(sample)) continue;
        uint32_t valid=0;
        for(unsigned k=0;k<5;++k) if(sample.words[k]!=0xffffffffu) valid|=1u<<k;
        char fault[248];
        snprintf(fault,sizeof(fault),"from_ms %llu to_ms %llu owner %u epoch %u attempt %u grant %llu "
                 "valid %02x ple0 %08x ple1 %08x pse0 %08x pse1 %08x wfdma %08x",
                 (unsigned long long)sample.begin,(unsigned long long)sample.end,sample.ownerValid,
                 unsigned(sample.owner>>32),unsigned(sample.owner),(unsigned long long)sample.grant,valid,
                 sample.words[0],sample.words[1],sample.words[2],sample.words[3],sample.words[4]);
        if(setProperty(MtkSerFault::property(i),fault))serFault.published|=1u<<i;
    }
    if (!serFirstArmedPublished && !serFirst.ready())
        serFirstArmedPublished=setProperty("MtkSerFirstStop","armed");
    if (!serFirstPublished && serFirst.ready()) {
        const auto &hit=serFirst.first;
        const uint64_t owner=hit.context.owner, flags=hit.context.detail;
        char note[256];
        snprintf(note,sizeof(note),"at_ms %llu host %08x raw %08x valid %u epoch %u attempt %u grant %llu "
                 "stage %s rf %u ch %u submitted %u joinTries %u",
                 (unsigned long long)hit.atMs,hit.host,hit.status,hit.valid,unsigned(owner>>32),unsigned(owner),
                 (unsigned long long)hit.context.grant,hit.valid ? MtkSerFirst::stageName(uint8_t(flags)) : "unknown",
                 unsigned(uint8_t(flags>>8)),unsigned(uint8_t(flags>>16)),unsigned(uint8_t(flags>>24)),
                 unsigned(uint8_t(flags>>32)));
        if (setProperty("MtkSerFirstStop",note)) serFirstPublished=true;
    }
    MtkHotDiag::Snapshot s;
    if (!hotDiag.take(ioNowMs(), s)) return;
    // Only local values below: never read producer-owned counters here or acquire
    // the work-loop gate. All properties retain their historical 32-bit width.
    if (s.seen & MtkHotDiag::TXD2) setNum("MtkTxD2Bits", s.txD2, 32);
    if (s.seen & MtkHotDiag::TF_FAIL) setNum("MtkTfFailClasses", s.tfFail, 32);
    if (s.seen & MtkHotDiag::TX_DONE) {
        setNum("MtkTxDoneData", s.data, 32);
        setNum("MtkTxDoneMgmt", s.mgmt, 32);
        setNum("MtkTxDoneFirst", s.first, 32);
        setNum("MtkTxDoneLast", s.last, 32);
    }
}

void MtkWlan::tickWatchThread(void *owner, void *) {
    MtkWlan *self = static_cast<MtkWlan *>(owner);
    if (!self) return;
    uint32_t now = self->ticks;
    static uint32_t lastTicks = 0, frozenMs = 0, frozenAtStage = 0;
    if (now != lastTicks) {
        if (frozenMs >= 1000) {
            // d268 (issue112-diagnostics): clear the report when the freeze ends; the old property stayed at the
            // historical worst value and masqueraded as a live freeze for hours.
            char b[128];
            snprintf(b, sizeof(b), "recovered after %u ms frozen at stage %u (ticks now %u)", frozenMs,
                     frozenAtStage, now);
            self->setProperty("MtkTickWatch", b);
        }
        frozenMs = 0;
    } else {
        frozenMs += 250;
        if (frozenMs == 250) frozenAtStage = self->tickStageRaw;
    }
    lastTicks = now;
    self->publishHotDiag(); // independent of ticks/publishPending, including during a gate freeze
    if (self->publishPending) { self->publishPending = false; self->publishW6(); }   // d271: off-gate publish
    if (self->tickWatchCall) {
        uint64_t deadline;
        clock_interval_to_deadline(250, kMillisecondScale, &deadline);
        thread_call_enter1_delayed(self->tickWatchCall, owner, deadline);
    }
}

int MtkWlan::netStage() {
    // Only the initial successful hwInit reaches netStage. No front end or scan
    // is required to read NIC_CAPABILITY or configure the second radio.
    if (__atomic_load_n(&nativePublicationPending, __ATOMIC_ACQUIRE)) {
        uint32_t flags = 0;
        sixDiscoveryMask(&flags);
        __atomic_store_n(&nativeAttachRf3, uint8_t(!!(flags & MTK_RF3_HW_READY)), __ATOMIC_RELEASE);
        publishNativeProvider("station-initialized");
    }
    IOWorkLoop *wl = getWorkLoop();
    if (!wl) { step("W6 fail: no work loop"); return -1; }
    timer = IOTimerEventSource::timerEventSource(this, &MtkWlan::timerFired);
    if (!timer || wl->addEventSource(timer) != kIOReturnSuccess) { step("W6 fail: timer"); return -2; }

    tickWatchCall = thread_call_allocate(&MtkWlan::tickWatchThread, this);
    if (tickWatchCall) {
        uint64_t deadline;
        clock_interval_to_deadline(250, kMillisecondScale, &deadline);
        thread_call_enter1_delayed(tickWatchCall, this, deadline);
    }
    reloadCall = thread_call_allocate(&MtkWlan::reloadThread, this);
    // d350: each of these calls is the only path that runs its work (watchdog publishing, stall recovery, the
    // Ethernet fallback). A failed allocation used to be lost silently; report it instead. Nothing is published
    // on the healthy path, so the normal startup is unchanged.
    char callFail[64] = {0};
    auto noteCallFail = [](char *buf, size_t len, bool ok, const char *what) {
        if (ok) return;
        if (buf[0]) strlcat(buf, ",", len);
        strlcat(buf, what, len);
    };
    noteCallFail(callFail, sizeof(callFail), tickWatchCall != nullptr, "tickwatch");
    noteCallFail(callFail, sizeof(callFail), reloadCall != nullptr, "reload");
    if (feNativeWanted) {
        // MtkWlanNative matches the published provider and registers through the ops table; the Ethernet
        // front end only starts if it declines (MTK_CORE_FE_DECLINED) or has not registered within the fallback time
        feWantedAt = ticks;
        feFallbackCall = thread_call_allocate(&MtkWlan::feFallbackThread, this);
        noteCallFail(callFail, sizeof(callFail), feFallbackCall != nullptr, "frontend-fallback");
        if (callFail[0]) setProperty("MtkCallAllocFail", callFail);
        setProperty("MtkFrontEndWanted", "native");
        timer->setTimeoutUS(TICK_US);
        step("W6 waiting for the native front end (MtkWlanNative)");
        return 0;
    }
    if (callFail[0]) setProperty("MtkCallAllocFail", callFail);
    int fr = startFrontEnd();
    setNum("MtkW0FrontEnd", (uint32_t)fr);
    timer->setTimeoutUS(TICK_US);
    if (fr) { step("W6 fail: Ethernet front end (MtkWlanEth) did not start; machines running without it"); return -4; }
    step("W6 interface attached (link down until a network is joined)");
    return 0;
}

constexpr uint32_t FE_FALLBACK_TICKS = 15000;   // 15 s at the 1 ms tick: nothing has claimed the core
constexpr uint32_t FE_CLAIM_TICKS = 90000;      // 90 s once MtkWlanNative claimed it (its interface start took up to 26 s)

// Tick: while the native front end is wanted and nothing has registered, start the Ethernet one after a decline or
// FE_FALLBACK_TICKS. The start itself runs on its own thread (IONetworkController::start and the interface attach belong
// off the gate, as in the normal path), never from the tick.
void MtkWlan::frontEndService() {
    if (!feNativeWanted || feFallbackDone || fe.rx || !feFallbackCall) return;
    if (!feDeclined && ticks - feWantedAt < (feClaimed ? FE_CLAIM_TICKS : FE_FALLBACK_TICKS)) return;
    feFallbackDone = true;
    setProperty("MtkFrontEndFallback", feDeclined ? "native front end declined, Ethernet front end started"
                                       : feClaimed ? "native front end claimed the core but did not register in 90 s, Ethernet front end started"
                                                   : "native front end did not register in time, Ethernet front end started");
    thread_call_enter(feFallbackCall);
}

void MtkWlan::feFallbackThread(void *owner, void *) {
    MtkWlan *self = static_cast<MtkWlan *>(owner);
    int fr = self->startFrontEnd();
    self->setNum("MtkW0FrontEnd", (uint32_t)fr);
    self->step(fr ? "W6 fail: Ethernet front end (MtkWlanEth) did not start after the native fallback"
                  : "W6 interface attached by the fallback (link down until a network is joined)");
}

// The front end is a child in the service plane, found by class name so the core needs no MtkWlanEth header.
// A front end that fails start() stays attached and referenced: IONetworkController::start may already have
// put its command gate on our work loop, so it is never freed while the core runs.
int MtkWlan::startFrontEnd() {
    OSObject *o = OSMetaClass::allocClassWithName("MtkWlanEth");
    IOService *s = OSDynamicCast(IOService, o);
    if (!s) { OSSafeReleaseNULL(o); return -1; }
    if (!s->init() || !s->attach(this)) { s->release(); return -2; }
    frontEnd = s;
    return s->start(this) ? 0 : -3;
}

// ---------------------------------------------------------------- ops table (MtkCoreApi.h)

IOWorkLoop *MtkWlan::getWorkLoop() const {
    return workLoop;
}

const mtk_core_ops MtkWlan::kOps = {
    MTK_CORE_API_V1, sizeof(mtk_core_ops), &MtkWlan::opSetCallbacks, &MtkWlan::opTx, &MtkWlan::opSetEnabled,
    &MtkWlan::opGetMac, &MtkWlan::opGetLinkInfo,
};

const mtk_core_ops_v2 MtkWlan::kOpsV2 = {
    {MTK_CORE_API_V2, sizeof(mtk_core_ops_v2), &MtkWlan::opSetCallbacks, &MtkWlan::opTx, &MtkWlan::opSetEnabled,
     &MtkWlan::opGetMac, &MtkWlan::opGetLinkInfo},
    &MtkWlan::opScan, &MtkWlan::opResults, &MtkWlan::opJoin, &MtkWlan::opDisconnect, &MtkWlan::opStatus,
};

const mtk_core_ops_v3 MtkWlan::kOpsV3 = {
    {{MTK_CORE_API_V3, sizeof(mtk_core_ops_v3), &MtkWlan::opSetCallbacks, &MtkWlan::opTx, &MtkWlan::opSetEnabled,
      &MtkWlan::opGetMac, &MtkWlan::opGetLinkInfo},
     &MtkWlan::opScan, &MtkWlan::opResults, &MtkWlan::opJoin, &MtkWlan::opDisconnect, &MtkWlan::opStatus},
    &MtkWlan::opSetMode, &MtkWlan::opGetBss, &MtkWlan::opGetChannels, &MtkWlan::opTxBytes,
};

const mtk_core_ops_v4 MtkWlan::kOpsV4 = {
    {{{MTK_CORE_API_V4, sizeof(mtk_core_ops_v4), &MtkWlan::opSetCallbacks, &MtkWlan::opTx, &MtkWlan::opSetEnabled,
       &MtkWlan::opGetMac, &MtkWlan::opGetLinkInfo},
      &MtkWlan::opScan, &MtkWlan::opResults, &MtkWlan::opJoin, &MtkWlan::opDisconnect, &MtkWlan::opStatus},
     &MtkWlan::opSetMode, &MtkWlan::opGetBss, &MtkWlan::opGetChannels, &MtkWlan::opTxBytes},
    &MtkWlan::opSetMac,
};

const mtk_core_ops_v5 MtkWlan::kOpsV5 = {
    {{{{MTK_CORE_API_V5, sizeof(mtk_core_ops_v5), &MtkWlan::opSetCallbacks, &MtkWlan::opTx, &MtkWlan::opSetEnabled,
        &MtkWlan::opGetMac, &MtkWlan::opGetLinkInfo},
       &MtkWlan::opScan, &MtkWlan::opResults, &MtkWlan::opJoin, &MtkWlan::opDisconnect, &MtkWlan::opStatus},
      &MtkWlan::opSetMode, &MtkWlan::opGetBss, &MtkWlan::opGetChannels, &MtkWlan::opTxBytes},
     &MtkWlan::opSetMac},
    &MtkWlan::opGetRateInfo, &MtkWlan::opSetCountry,
};

const mtk_core_ops_v6 MtkWlan::kOpsV6 = {
    {{{{{MTK_CORE_API_V6, sizeof(mtk_core_ops_v6), &MtkWlan::opSetCallbacks, &MtkWlan::opTx, &MtkWlan::opSetEnabled,
         &MtkWlan::opGetMac, &MtkWlan::opGetLinkInfo},
        &MtkWlan::opScan, &MtkWlan::opResults, &MtkWlan::opJoin, &MtkWlan::opDisconnect, &MtkWlan::opStatus},
       &MtkWlan::opSetMode, &MtkWlan::opGetBss, &MtkWlan::opGetChannels, &MtkWlan::opTxBytes},
      &MtkWlan::opSetMac},
     &MtkWlan::opGetRateInfo, &MtkWlan::opSetCountry},
    &MtkWlan::opAwdlRoc, &MtkWlan::opAwdlRocState, &MtkWlan::opAwdlRocAbort,
};

const mtk_core_ops_v7 MtkWlan::kOpsV7 = {
    {{{{{{MTK_CORE_API_V7, sizeof(mtk_core_ops_v7), &MtkWlan::opSetCallbacks, &MtkWlan::opTx, &MtkWlan::opSetEnabled,
          &MtkWlan::opGetMac, &MtkWlan::opGetLinkInfo},
         &MtkWlan::opScanV7, &MtkWlan::opResults, &MtkWlan::opJoin, &MtkWlan::opDisconnect, &MtkWlan::opStatus},
        &MtkWlan::opSetMode, &MtkWlan::opGetBss, &MtkWlan::opGetChannels, &MtkWlan::opTxBytes},
       &MtkWlan::opSetMac},
      &MtkWlan::opGetRateInfo, &MtkWlan::opSetCountry},
     &MtkWlan::opAwdlRoc, &MtkWlan::opAwdlRocState, &MtkWlan::opAwdlRocAbort},
    &MtkWlan::opGetRf3Channels,
};

IOReturn MtkWlan::callPlatformFunction(const OSSymbol *functionName, bool waitForFunction, void *param1, void *param2,
                                       void *param3, void *param4) {
    if (functionName && functionName->isEqualTo(MTK_CORE_LINK_TX_COUNTS_V1)) {
        if (!param1 || !param2) return kIOReturnBadArgument;
        if (!workLoop || !workLoop->inGate() || !linkUp || !portOpen || fwDead || reloadInProgress ||
            !opAssociationPhy(this, static_cast<const uint8_t *>(param1))) return kIOReturnNotReady;
        *static_cast<mtk_link_tx_counts *>(param2) = {linkTx.frames, linkTx.failures};
        return kIOReturnSuccess;
    }
    if (functionName && functionName->isEqualTo(MTK_CORE_OPS_V1)) {
        if (!param1 || !param2) return kIOReturnBadArgument;
        *(const mtk_core_ops **)param1 = &kOps;
        *(void **)param2 = this;
        return kIOReturnSuccess;
    }
    if (functionName && functionName->isEqualTo(MTK_CORE_OPS_V2)) {
        if (!param1 || !param2) return kIOReturnBadArgument;
        *(const mtk_core_ops_v2 **)param1 = &kOpsV2;
        *(void **)param2 = this;
        return kIOReturnSuccess;
    }
    if (functionName && functionName->isEqualTo(MTK_CORE_OPS_V3)) {
        if (!param1 || !param2) return kIOReturnBadArgument;
        *(const mtk_core_ops_v3 **)param1 = &kOpsV3;
        *(void **)param2 = this;
        return kIOReturnSuccess;
    }
    if (functionName && functionName->isEqualTo(MTK_CORE_OPS_V4)) {
        if (!param1 || !param2) return kIOReturnBadArgument;
        *(const mtk_core_ops_v4 **)param1 = &kOpsV4;
        *(void **)param2 = this;
        return kIOReturnSuccess;
    }
    if (functionName && functionName->isEqualTo(MTK_CORE_OPS_V5)) {
        if (!param1 || !param2) return kIOReturnBadArgument;
        *(const mtk_core_ops_v5 **)param1 = &kOpsV5;
        *(void **)param2 = this;
        return kIOReturnSuccess;
    }
    if (functionName && functionName->isEqualTo(MTK_CORE_OPS_V6)) {
        if (!param1 || !param2) return kIOReturnBadArgument;
        *(const mtk_core_ops_v6 **)param1 = &kOpsV6;
        *(void **)param2 = this;
        return kIOReturnSuccess;
    }
    if (functionName && functionName->isEqualTo(MTK_CORE_OPS_V7)) {
        if (!param1 || !param2) return kIOReturnBadArgument;
        *(const mtk_core_ops_v7 **)param1 = &kOpsV7;
        *(void **)param2 = this;
        return kIOReturnSuccess;
    }
    if (functionName && functionName->isEqualTo(MTK_CORE_RNR_SOURCE_V1)) {
        if (!param1) return kIOReturnBadArgument;
        *static_cast<mtk_rnr_source_fn *>(param1) = &MtkWlan::opRnrSource;
        return kIOReturnSuccess;
    }
    if (functionName && functionName->isEqualTo(MTK_CORE_SUBSET_SCAN_V2)) {
        if (!param1) return kIOReturnBadArgument;
        static const mtk_subset_scan_ops subsetOps = {&MtkWlan::opSubsetScanV7, &MtkWlan::opFreshScanV7, &MtkWlan::opSubsetBss};
        *static_cast<const mtk_subset_scan_ops **>(param1) = &subsetOps;
        return kIOReturnSuccess;
    }
    if (functionName && functionName->isEqualTo(MTK_CORE_RESTRICTED_SCAN_V1)) {
        if (!param1) return kIOReturnBadArgument;
        static const mtk_partial_scan_ops restricted = {opRestrictedSubmit, opPartialResult, opPartialBss};
        *static_cast<const mtk_partial_scan_ops **>(param1) = &restricted;
        return kIOReturnSuccess;
    }
    if (functionName && functionName->isEqualTo(MTK_CORE_PASSIVE_SCAN_V1)) {
        if (!param1) return kIOReturnBadArgument;
        static const mtk_partial_scan_ops passive = {opPassiveSubmit, opPartialResult, opPartialBss};
        *static_cast<const mtk_partial_scan_ops **>(param1) = &passive;
        return kIOReturnSuccess;
    }
    if (functionName && functionName->isEqualTo(MTK_CORE_QUEUED_ACTIVE_SCAN_V1)) {
        if (!param1) return kIOReturnBadArgument;
        *static_cast<mtk_queued_active_scan_fn *>(param1) = &MtkWlan::opQueuedActiveSubmit;
        return kIOReturnSuccess;
    }
    if (functionName && functionName->isEqualTo(MTK_CORE_SIX_HOME_SCAN_V1)) {
        if (!param1) return kIOReturnBadArgument;
        *static_cast<mtk_six_home_scan_fn *>(param1) = &MtkWlan::opSixHomeScanSubmit;
        return kIOReturnSuccess;
    }
    if (functionName && functionName->isEqualTo(MTK_CORE_NAMED_SCAN_V1)) {
        if (!param1) return kIOReturnBadArgument;
        static const mtk_named_scan_ops named = {opNamedScanSubmit, opNamedScanAbandon};
        *static_cast<const mtk_named_scan_ops **>(param1) = &named;
        return kIOReturnSuccess;
    }
    if (functionName && functionName->isEqualTo(MTK_CORE_PARTIAL_SCAN_V1)) {
        if (!param1) return kIOReturnBadArgument;
        static const mtk_partial_scan_ops partial = {opPartialSubmit, opPartialResult, opPartialBss};
        *static_cast<const mtk_partial_scan_ops **>(param1) = &partial;
        return kIOReturnSuccess;
    }
    if (functionName && functionName->isEqualTo(MTK_CORE_OWE_JOIN_V1)) {
        if (!isMt7927) return kIOReturnUnsupported;
        if (!param1) return kIOReturnBadArgument;
        *static_cast<uint32_t *>(param1)=1;
        return kIOReturnSuccess;
    }
    if (functionName && functionName->isEqualTo(MTK_CORE_EHT_LINK_V1)) {
        if (!isMt7927) return kIOReturnUnsupported;
        if (!param1) return kIOReturnBadArgument;
        *static_cast<mtk_core_eht_link_fn *>(param1) = &MtkWlan::opEhtLink;
        return kIOReturnSuccess;
    }
    if (functionName && functionName->isEqualTo(MTK_CORE_ASSOCIATION_PHY_V1)) {
        if (!param1) return kIOReturnBadArgument;
        *static_cast<mtk_core_association_phy_fn *>(param1) = &MtkWlan::opAssociationPhy;
        return kIOReturnSuccess;
    }
    if (functionName && functionName->isEqualTo(MTK_CORE_HOME_BEACON_INFO_V1)) {
        if (!param1) return kIOReturnBadArgument;
        if (!canReadHomeBeacon()) return kIOReturnNotReady;
        return associatedBeacon.copy(param1, tgtCh, tgtRfBand, ioNowMs(), rxAmsduGeneration, tgtBssid)
            ? kIOReturnSuccess : kIOReturnNotReady;
    }
    if (functionName && functionName->isEqualTo(MTK_CORE_HOME_NOISE_V1)) {
        if (!param1) return kIOReturnBadArgument;
        *static_cast<mtk_core_home_noise_fn *>(param1) = &MtkWlan::opHomeNoise;
        return kIOReturnSuccess;
    }
    if (functionName && functionName->isEqualTo(MTK_CORE_REPEAT_SCAN_V1)) {
        if (!param1) return kIOReturnBadArgument;
        *static_cast<mtk_repeat_scan_fn *>(param1) = &MtkWlan::opRepeatScanV7;
        return kIOReturnSuccess;
    }
    if (functionName && functionName->isEqualTo(MTK_CORE_SAE_MENU_V1)) {
        if (!param1) return kIOReturnBadArgument;
        static const mtk_sae_menu_ops menu = {mtk_sae_password_token, &MtkWlan::opJoinMenuSae};
        *static_cast<const mtk_sae_menu_ops **>(param1) = &menu;
        return kIOReturnSuccess;
    }
    if (functionName && functionName->isEqualTo(MTK_CORE_ATTACH_RF3)) {
        if (!param1) return kIOReturnBadArgument;
        *static_cast<uint8_t *>(param1) = __atomic_load_n(&nativeAttachRf3, __ATOMIC_ACQUIRE);
        return kIOReturnSuccess;
    }
    if (functionName && functionName->isEqualTo(MTK_CORE_FE_DECLINED)) {
        feDeclined = true;                      // the tick's frontEndService starts the Ethernet front end
        return kIOReturnSuccess;
    }
    if (functionName && functionName->isEqualTo(MTK_CORE_FE_CLAIM)) {
        // Native claims the provider from probe, before its potentially long interface start.
        feClaimed = true;
        if (feFallbackCall) setNum("MtkFrontEndClaimMs", ticks - feWantedAt);
        else setProperty("MtkFrontEndClaimMs", "before the wait began");
        return kIOReturnSuccess;
    }
    return IOService::callPlatformFunction(functionName, waitForFunction, param1, param2, param3, param4);
}

// Register or remove the front end under the gate, so a running tick never sees half a table. A v1 table
// (MtkWlanEth) or a v2 table (scan_done / join_result added) is accepted.
int MtkWlan::opSetCallbacks(void *core, const mtk_fe_callbacks *cb) {
    MtkWlan *self = static_cast<MtkWlan *>(core);
    if (cb) {
        bool v1 = cb->version == MTK_CORE_API_V1 && cb->size >= sizeof(mtk_fe_callbacks);
        bool v2 = (cb->version == MTK_CORE_API_V2 || cb->version == MTK_CORE_API_V3 || cb->version == MTK_CORE_API_V4) &&
                  cb->size >= sizeof(mtk_fe_callbacks_v2);
        if ((!v1 && !v2) || !cb->rx_alloc || !cb->rx || !cb->rx_flush || !cb->link || !cb->tx_space) return -1;
    }
    if (!self->workLoop) return -1;
    return self->workLoop->runAction(&MtkWlan::gatedSetCallbacks, self, (void *)cb) == kIOReturnSuccess ? 0 : -1;
}

IOReturn MtkWlan::gatedSetCallbacks(OSObject *owner, void *arg, void *, void *, void *) {
    MtkWlan *self = static_cast<MtkWlan *>(owner);
    const mtk_fe_callbacks *cb = static_cast<const mtk_fe_callbacks *>(arg);
    if (cb) {
        if (self->fe.rx) return kIOReturnBusy;  // one front end at a time
        if (self->fe.ctx && self->fe.ctx != cb->ctx) {
            self->scanCache.waiting = self->scanCache.attached = self->scanCache.cached = 0;
            self->scanCache.completeAt = 0;
        }
        memcpy(&self->fe, cb, sizeof(self->fe));
        // how long the native front end took from the wait start: the margin the fallback window has to cover
        if (self->feNativeWanted && self->feFallbackCall && cb->version >= MTK_CORE_API_V3)
            self->setNum("MtkFrontEndBoundMs", self->ticks - self->feWantedAt);
        if (cb->version >= MTK_CORE_API_V2) {
            const mtk_fe_callbacks_v2 *v2 = reinterpret_cast<const mtk_fe_callbacks_v2 *>(cb);
            self->feScanDone = v2->scan_done;
            self->feJoinResult = v2->join_result;
        } else {
            self->feScanDone = nullptr;
            self->feJoinResult = nullptr;
        }
        return kIOReturnSuccess;
    }
    self->scanCache.waiting = self->scanCache.attached = self->scanCache.cached = 0;
    self->scanCache.completeAt = 0;
    bzero(&self->fe, sizeof(self->fe));
    self->feScanDone = nullptr;
    self->feJoinResult = nullptr;
    self->feMode = MTK_FE_ETHERNET;             // a front end that leaves hands the joins back to the manager
    self->feModeFlags = 0;
    opSetEnabled(self, 0);
    self->linkReported = false;
    self->rxQueued = false;
    return kIOReturnSuccess;
}

int MtkWlan::opTx(void *core, mbuf_t m) {
    auto *self = static_cast<MtkWlan *>(core);
    if (self->reloadInProgress) return MTK_TX_DROPPED;
    return self->txEthernet(m);
}

// v3 (gate held by the caller)
int MtkWlan::opSetMode(void *core, uint32_t mode, uint32_t flags) {
    MtkWlan *self = static_cast<MtkWlan *>(core);
    if (mode != MTK_FE_ETHERNET && mode != MTK_FE_NATIVE) return -1;
    self->feMode = mode;
    self->feModeFlags = flags;
    if (mode == MTK_FE_NATIVE && !(flags & MTK_FE_KEEP_AUTOOPEN)) self->autoOpen = false;   // macOS drives the joins
    else if (!self->wantActive) self->autoOpen = self->autoAllowed();
    self->setProperty("MtkFrontEndActive", mode == MTK_FE_NATIVE ? (flags & MTK_FE_KEEP_AUTOOPEN ? "native (auto-open kept)" : "native")
                                                            : "ethernet");
    return 0;
}
int MtkWlan::opGetBss(void *core, uint32_t index, mtk_bss_info *out) { return static_cast<MtkWlan *>(core)->coreGetBss(index, out); }
int MtkWlan::opGetChannels(void *core, uint8_t *list, uint32_t max, uint32_t *count) {
    if (!list || !count) return -1;
    *count = static_cast<MtkWlan *>(core)->coreChannels(list, max);
    return 0;
}
int MtkWlan::opTxBytes(void *core, const uint8_t *frame, uint32_t len) {
    auto *self = static_cast<MtkWlan *>(core);
    if (self->reloadInProgress) return MTK_TX_DROPPED;
    return self->txEthernetBytes(frame, len);
}

// v4 (gate held by the caller): the station address the front end was given (macOS's private address per network)
int MtkWlan::opSetMac(void *core, const uint8_t m[6]) { return static_cast<MtkWlan *>(core)->coreSetMac(m); }
int MtkWlan::coreSetMac(const uint8_t m[6]) {
    if (reloadInProgress) return -2;
    if (!m || (m[0] & 1) || !(m[0] | m[1] | m[2] | m[3] | m[4] | m[5])) return -1;
    if (!memcmp(mac, m, 6)) return 0;
    const bool releaseMenuHome = pendingSixMenu.ssid_len && fiveGhzHomeUp() && !sixMenuBusy();
    sixMenuMacHandoff = false;
    if (joinState) joinTeardown(3);                 // reason 3, leaving; the manager rejoins the wanted network with the new address
    uint8_t old[6];
    memcpy(old, mac, 6);
    devInfo(false);
    memcpy(mac, m, 6);
    int rc = devInfo(true);
    if (rc) {
        memcpy(mac, old, 6);
        devInfo(true);
        setNum("MtkMacChangeRefused", (uint32_t)rc);
        return -2;
    }
    char s[18];
    snprintf(s, sizeof(s), "%02x:%02x:%02x:%02x:%02x:%02x", mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    setProperty("MtkMacAddr", s);
    setNum("MtkMacChanges", ++macChanges);
    sixMenuMacHandoff = releaseMenuHome;
    cmKick = true;
    return 0;
}

void MtkWlan::opSetEnabled(void *core, int enabled) {
    MtkWlan *self = static_cast<MtkWlan *>(core);
    self->ifEnabled = enabled != 0;
    if (!enabled && self->linkUp && !self->reloadInProgress && self->heLadderOn && self->heRate.suspend())
        self->heSpeRate();
    self->reportLink();
}

// 802.11 data rates in 100 kbit/s for one stream, 800 ns guard interval: HT/VHT MCS 0-9 at 20, 40, 80 MHz
static const uint16_t kRate20[10] = { 65, 130, 195, 260, 390, 520, 585, 650, 780, 867 };
static const uint16_t kRate40[10] = { 135, 270, 405, 540, 810, 1080, 1215, 1350, 1620, 1800 };
static const uint16_t kRate80[10] = { 293, 585, 878, 1170, 1755, 2340, 2633, 2925, 3510, 3900 };
// legacy rates in 100 kbit/s by hardware rate code: CCK 0-3 (4-7 short preamble), OFDM codes 8-15 (mt76 mt76_rates)
static const uint16_t kCck[4] = { 10, 20, 55, 110 };
static const uint16_t kOfdm[8] = { 480, 240, 120, 60, 540, 360, 180, 90 };

static uint32_t phyKbps(uint8_t mcs, uint8_t nss, uint8_t bw, bool sgi) {
    if (mcs > 9) mcs = 9;
    // 160 MHz carries exactly twice what 80 MHz carries at the same MCS, so doubling avoids a fourth table.
    uint32_t per = bw == 3 ? kRate80[mcs] * 2u : (bw == 2 ? kRate80 : bw == 1 ? kRate40 : kRate20)[mcs];
    uint32_t r = per * 100u * (nss ? nss : 1);
    return sgi ? r * 10 / 9 : r;
}

int MtkWlan::setHeLadder(bool enable) {
    int rc = kIOReturnSuccess;
    const bool wasActive = heLadderOn;
    heRate = MtkHeRateControl{};
    if (enable && linkUp && portOpen && heActive && htActive) {
        const uint16_t peer = he160Active ? mtkHeRxMcs160(apHe) : apHeMcs80;
        const uint16_t map = mtkHeIntersectMcs(peer, MTK_HE_MCS_2SS_0_11);
        heRate.nss = mtkHeBestNss(map, apNss);
        heRate.maxMcs = mtkHeMaxMcs(map, heRate.nss);
    }
    // The first word can change NSS or replace a lower explicit rate. Keep sending via
    // firmware while old slot-26 descriptors drain, even across an ordinary reassociation.
    heLadderPending = heRate.nss != 0 && heTxRefs.referencing != 0;
    heLadderOn = heRate.nss != 0 && !heLadderPending;
    if (heLadderOn) {
        speHintOnly = false;
        rc = heSpeRate();
    } else if (wasActive || heLadderPending) {
        txd6Override = 0xffffffff;
        setNum("MtkHeLadderMcs", 0);
    }
    setNum("MtkHeLadderPending", heLadderPending ? 1 : 0);
    setNum("MtkTxD6Override", txd6Override);
    return rc;
}

// ITDR0/1 are shared staging registers. Never overwrite an executing command.
int MtkWlan::writeSpeSlot26(uint16_t word) {
    const uint32_t ctrl = 0x820d43b0, exec = 1u << 31;
    int rc = kIOReturnBusy;
    if (!(rr(ctrl) & exec)) {
        wr(0x820d43b8, word);
        wr(0x820d43bc, 1u << 6);
        wr(ctrl, exec | (1u << 16) | 26);
        for (unsigned i = 0; i < 2000 && (rr(ctrl) & exec); ++i) IODelay(100);
        rc = (rr(ctrl) & exec) ? kIOReturnTimeout : kIOReturnSuccess;
    }
    if (rc == (int)kIOReturnTimeout) setNum("MtkSpeWriteTimeouts", ++speWriteTimeouts);
    setNum("MtkSpeWriteRc", (uint32_t)rc);
    if (rc != kIOReturnSuccess) {
        // A late completion can change slot 26 after this call. New TX descriptors
        // must use firmware rates until a subsequent explicit write completes.
        txd6Override = 0xffffffff;
        speHintOnly = false;
        setNum("MtkTxD6Override", txd6Override);
        setNum("MtkSpeRate", 0);
    }
    return rc;
}

int MtkWlan::heSpeRate() {
    const uint16_t word = mtkHeSpeWord(heRate.mcs, heRate.nss == 2);
    const int rc = writeSpeSlot26(word);
    if (rc != kIOReturnSuccess) {
        heRate = MtkHeRateControl{};
        heLadderOn = heLadderPending = false;
        setNum("MtkHeLadderMcs", 0);
        setNum("MtkHeLadderPending", 0);
        return rc;
    }
    heRate.word = word;
    // d181: MT_TXD6_FIXED_BW(25) + MT_TXD6_BW(24:22) = the negotiated width, so the SPE rate actually goes out
    // as an 80 MHz PPDU instead of the chip default 20 MHz.
    const uint32_t bwSel = (uint32_t)(htActive ? (chBw & 3) : 0);
    txd6Override = (26u << 16) | 0x1c | (bwSel << 22) | (1u << 25);
    setNum("MtkHeLadderMcs", heRate.mcs);
    setNum("MtkSpeRate", word);
    setNum("MtkSpeBw", bwSel);
    return kIOReturnSuccess;
}

// Rate of the last TX status (TXS0 rate: mode 9:6, nss 13:10, index 5:0; BW 31:29), else the negotiated maximum
// d83: sampled-status feed from the tag0 MSG record. Deliberately isolated: it does not
// call txStatus(), does not write txsLast and does not change BA or rate-control state, so the
// mtkmsgack=0 and mtkmsgack=1 builds stay comparable in every legacy field.
// Both the WTBL poll and the TX status paths run on the driver's workloop.
bool MtkWlan::noteEhtDataRate(uint16_t word, uint8_t bw) {
    const auto rate = mtkrate::txsDecode(word, (word & (1u << 14)) != 0);
    if (!ehtActive || !linkUp || !portOpen ||
        (tgtRfBand != MTK_RF_5G && tgtRfBand != MTK_RF_6G) ||
        !mtkrate::ehtTxFits(rate, bw, chBw, replyEht.mcs80, replyEht.has160 ? replyEht.mcs160 : nullptr)) return false;
    // MT6639 WF_LWTBL_GI_EHT, also used by mt7925_mac_sta_poll for EHT TX.
    // This is the current peer GI selection, sampled at most once per 100 ticks.
    if (!dataRateSamples || ehtGiGeneration != rxAmsduGeneration || ticks - ehtGiTick >= 100) {
        const uint32_t base = 0x820d8000u | (uint32_t(AP_WCID) << 8);
        const uint32_t dw5 = rr(base | (5u << 2));
        const uint8_t gi = uint8_t((dw5 >> 24) & 3);
        ehtGiPlus1 = gi < 3 ? uint8_t(gi + 1) : 0;
        ehtGiGeneration = rxAmsduGeneration;
        ehtGiTick = ticks;
    }
    dataRateWord = word;
    dataRateBw = bw;
    ++dataRateSamples;
    return true;
}

void MtkWlan::txStatusMsg(const MtkTxObserve::MsgRecord &r) {
    if (!r.valid) { ++msgFeedRejected; return; }
    if (r.status == 0) ++msgFeedAck;
    else ++msgFeedFail;
    if (heLadderOn && ifEnabled && r.pid == 3 && r.tid == 0)
        heRate.feedback(r.rate, r.status == 0, r.count);
    unsigned n = r.count;
    if (n == 0) n = 1;
    if (n > 16) n = 16;                     // out-of-range attempt counts are bucketed, not clamped into 1
    ++msgFeedAttempts[n];
    msgFeedRate = r.rate;
    msgFeedTid = r.tid;
    msgFeedBw = r.bw;
    // d123: an acknowledged data frame (MsgRecord is only valid for TID 0-7) is the rate the visible
    // "Transmit Rate" must report; management status in txsLast is a fixed 6 Mb/s and is not the link rate.
    if (r.status == 0) {
        // d319: only HT/VHT/HE reports describe the data link. The fixed-OFDM6 EAPOL/acl frames are the
        // usual acknowledged records on a wedged link and used to show up as "Transmit Rate 6 / MCS 0".
        const uint32_t rateMode = ((r.rate & 0x3fff) >> 6) & 0xf;
        // This RF3 data queue samples PID 3. Its management frames
        // use OFDM6. A preceding HT/VHT association can reuse the same WCID.
        bool sixData = heActive && linkUp && portOpen && r.pid == 3 && rateMode >= 8 && rateMode <= 11;
        if (MtkEhtObserve::eht(rateMode)) {
            sixData = r.pid == 3 && noteEhtDataRate(r.rate, r.bw);
        } else if (rateMode >= 2 && (tgtRfBand != MTK_RF_6G || sixData)) {
            dataRateWord = r.rate;
            dataRateBw = r.bw;
            ++dataRateSamples;
        }
        if (r.tid == 0 && (tgtRfBand != MTK_RF_6G || sixData)) {
            baSsnLive = (uint16_t)(r.seq + 1);
            baSsnLiveValid = true;
        }
    }
}

void MtkWlan::rateInfo(mtk_rate_info *out) const {
    out->rf_band = tgtRfBand;
    // d320: the ceiling must be priced at the width the radio operates, the same value get_link_info now
    // reports; otherwise a 20 MHz link advertises the 80 MHz ceiling (1200 Mb/s next to "Channel: 20MHz").
    const bool sixHe = tgtRfBand == MTK_RF_6G && heActive;
    // Global RX vectors include off-channel beacons. Use the validated HE-only
    // association width for its ceiling; a real TX record supplies its own width below.
    const uint8_t operBw = (rxRateSeen && rxRateBw <= 3) ? rxRateBw : chBw;
    const uint8_t bw = tgtRfBand==MTK_RF_2G ? mtkTwoObservedWidth(htActive,chBw,operBw) :
                       sixHe || ehtActive ? chBw : (htActive ? operBw : 0);
    // VHT: bit5 = SGI for 80 MHz, bit6 = SGI for 160/80+80. HT: bit5 = SGI 20, bit6 = SGI 40. A 160 MHz
    // link used to fall through to the HT 20 MHz bit, which is usually set, so it reported 800 ns on a link
    // that has to use 1600 ns -- 5.9% optimistic. bw == 3 is unreachable without mtkhe160, so the default
    // path is untouched.
    bool sgi = htActive && (bw >= 2 ? ((apVhtCap & (bw == 3 ? 0x40u : 0x20u)) != 0)
                                  : bw == 1 ? ((apHtCap & 0x40) != 0) : ((apHtCap & 0x20) != 0));
    uint8_t maxMcs = 0;
    uint8_t nss = htActive || sixHe ? apNss : 1;
    // 802.11ax: the AP's own HE map decides our ceiling, and its 2-bit encoding differs from VHT's
    // (0 = MCS 0-7, 1 = 0-9, 2 = 0-11, 3 = not supported; VHT 2 means 0-9), so it cannot be folded into
    // the VHT branch below. mtkHeMaxMcs() decodes the pair of bits for the selected stream count.
    // The map must match the width in use: a 160 MHz link needs the AP's rx_160 map (body [22..23]);
    // apHeMcs80 is the retained rx_80 map and describes only <= 80 MHz. mtkHeRxMcs160() returns
    // MTK_HE_MCS_NONE unless the AP described a usable 160 MHz peer RX side (26-byte body, PHY0 5 GHz
    // 160 bit, usable rx_160 and tx_160).
    uint16_t heMap = (bw == 3) ? mtkHeRxMcs160(apHe) : apHeMcs80;
    uint8_t heNss = heActive ? mtkHeBestNss(heMap, nss) : 0;
    uint8_t heMcs = heNss ? mtkHeMaxMcs(heMap, heNss) : 0;
    // Defensive branch-local sentinel: an HE160 link whose peer map is unusable has an unknown ceiling.
    // The width decision normally refuses such a link (mtkHe160Usable() gates chBw == 3), but the
    // getter is racy, so this state is handled rather than assumed impossible. Borrowing the <= 80 map
    // or falling through to the VHT branch would both label an invented figure as the HE160 ceiling.
    // Only the no-record fallback publishes the unknown (0/0) numbers; an accepted TX status still wins.
    const bool heCeilingUnknown = heActive && bw == 3 && heMcs == 0;
    if (heMcs) {
        maxMcs = heMcs;
        nss = heNss;                              // report the stream count the HE ceiling was computed for
    } else if (heCeilingUnknown) {
        maxMcs = 0;                               // unknown: not an ABI "unknown" flag, just no ceiling
        nss = 0;
    } else if (vhtActive) {
        uint8_t m = apVhtRx & 3;                  // the AP's 1-stream RX map: 0 = MCS 0-7, 1 = 0-8, 2 = 0-9
        maxMcs = m == 2 ? 9 : m == 1 ? 8 : 7;
        if (bw == 0 && maxMcs == 9) maxMcs = 8;   // VHT20 MCS 9 is not valid for one or two streams
    } else if (htActive) {
        maxMcs = 7;
    }
    // 802.11ax has no 400 ns guard interval, so the HT/VHT "short GI" bit must not leak into an HE link: the ABI
    // field is documented as "1 = 400 ns" and the front end prints it as such. HE GI capability parsing (HE PHY
    // Capabilities, 0.8/1.6/3.2 us) needs bit offsets we have not verified against a header yet, so an HE link
    // reports 0 here. The ceiling below keeps the established proxy (the AP's HT/VHT SGI bit picks the 0.8 us
    // table), which is what the rate tests encode; only the 400 ns ABI flag is corrected.
    out->ap_short_gi = heActive ? 0 : sgi;
    out->max_mcs = maxMcs;
    // HE has its own table (MtkRate.hpp): phyKbps() knows only the HT/VHT rates, so an HE association
    // reported through it understated MCS 10/11 and every 160 MHz rate. The lookup is only used when the
    // AP's HE map set the ceiling above, so a VHT/HT association keeps the exact numbers it reported
    // before and mtkhe=0 is unchanged. With an unknown ceiling there is no HE160 figure to price.
    uint32_t maxKbps = 0;
    if (!heCeilingUnknown) {
        maxKbps = htActive ? phyKbps(maxMcs, nss, bw, sgi) : 54000;
        if (heActive && heMcs) {
            uint8_t rateNss = nss < 1 ? 1 : (nss > mtkrate::HE_NSS_MAX ? mtkrate::HE_NSS_MAX : nss);
            // d88: HE guard interval is priced at the mandatory 0.8 us, not at the AP's HT/VHT SGI bit.
            // 802.11ax has no 400 ns GI, and the only HE GI capability this driver has verified against a
            // header is MTK_HE_CAP_PHY1_GI_080 (MtkHe.hpp, Linux v6.6 IEEE80211_HE_PHY_CAP1_..._0_8US).
            // Pricing 1.6 us off an unrelated VHT bit would overstate the rate by ~11%.
            uint32_t he = mtkrate::heRateLookup(maxMcs, rateNss, bw, mtkrate::GI_080);
            if (he) maxKbps = he;
        }
    }
    if (ehtActive) {
        const auto ceiling = mtkrate::ehtTxCeiling(replyEht.mcs80, bw, replyEht.has160 ? replyEht.mcs160 : nullptr);
        maxMcs = out->max_mcs = ceiling.mcs;
        nss = ceiling.nss;
        maxKbps = ceiling.kbps;
    }
    out->max_kbps = maxKbps;
    // d123: which status record drives the visible rate. The TXS ring in this build only carries fixed
    // management status (TXS3_FIXED_RATE set, 6 Mb/s), and that used to be reported as the link rate on an
    // 80 MHz HE association. The acknowledged data-frame status (tag0 MSG) is the real rate; with no data
    // frame acknowledged yet, fall back to the negotiated maximum instead of a management frame.
    uint32_t r = 0;
    uint8_t recBw = 0;
    bool recValid = false;
    if (dataRateSamples) {
        r = dataRateWord & 0x3fff;
        recBw = dataRateBw;
        recValid = true;
    } else if (txsRateAvailable && !(txsLast[3] & 0x40)) {   // TXS3_FIXED_RATE: a management frame, not the link rate
        r = txsLast[0] & 0x3fff;
        recBw = (uint8_t)((txsLast[0] >> 29) & 7);
        recValid = true;
    }
    uint32_t mode = (r >> 6) & 0xf, idx = r & 0x3f;
    // mt76 MT_PHY_TYPE_*: 0 CCK, 1 OFDM, 2 HT, 3 HT-GF, 4 VHT, 8 HE-SU, 9 HE-EXT-SU, 10 HE-TB, 11 HE-MU.
    const bool txsHe = mode >= 8 && mode <= 11;
    if (dataRateSamples && ehtActive && MtkEhtObserve::eht(mode)) {
        const auto tx = mtkrate::txsDecode(uint16_t(r), (dataRateWord & (1u << 14)) != 0);
        if (mtkrate::ehtTxFits(tx, recBw, chBw, replyEht.mcs80, replyEht.has160 ? replyEht.mcs160 : nullptr)) {
            out->phy = MTK_PHY_EHT;
            out->mcs = tx.mcs;
            out->nss = tx.nss;
            out->short_gi = 0;
            out->eht_gi_plus1 = ehtGiGeneration == rxAmsduGeneration ? ehtGiPlus1 : 0;
            out->bw_mhz = uint16_t(20u << recBw);
            out->from_txs = 1;
            // The station link rate uses the acknowledged TX mode/MCS/NSS/BW
            // and the current peer's WTBL GI, as in mt7925_mac_add_txs_skb.
            // A particular OFDMA allocation can carry fewer data tones.
            out->tx_kbps = out->eht_gi_plus1 && out->eht_gi_plus1 <= 3
                ? mtkrate::ehtFullBandKbps(tx.mcs, tx.nss, recBw, out->eht_gi_plus1 - 1)
                : 0;
            return;
        }
    }
    // An HE report whose rate index is above MCS 11 is not a rate the hardware can have used, and the
    // firmware's own report is 6 bits wide (MT_TX_RATE_IDX GENMASK(5,0)). Linux drops such a report
    // (mt7925_mac_tx_status: "if (rate.mcs > 11) goto out") instead of clamping it, because a clamped 11
    // advertises 1024-QAM the link never ran. This driver now drops it too, but only while HE is in
    // effect: with mtkhe=0 or a non-HE association the report keeps the old clamp, bit for bit.
    const bool txsReject = txsHe && heActive && !mtkrate::txsDecode((uint16_t)r).valid;
    const bool fitsLink = tgtRfBand != MTK_RF_2G || (recBw <= chBw && recBw <= 1);
    if (recValid && fitsLink && (txsHe || (mode <= 4 && tgtRfBand != MTK_RF_6G)) && !txsReject) {
        uint8_t txBw = recBw;
        if (txBw > 3) txBw = 3;
        out->from_txs = 1;
        out->bw_mhz = (uint16_t)(20u << txBw);
        // TXS carries no GI; the firmware uses short GI when both allow it. HE never has 400 ns, so the ABI flag
        // stays 0 for HE reports even when the AP's HT/VHT SGI bits are set.
        out->short_gi = mode >= 2 && sgi && !txsHe;
        if (mode <= 1) {
            out->phy = MTK_PHY_LEGACY;
            out->nss = 1;
            out->mcs = 0;
            out->tx_kbps = (mode == 0 ? kCck[idx & 3] : kOfdm[idx & 7]) * 100u;
            out->short_gi = 0;
            return;
        }
        if (txsHe) {
            out->phy = MTK_PHY_HE;
            out->mcs = (uint8_t)(idx & 0xf);
            // idx > 11 only gets here with HE not in effect (txsReject above); keep the old clamp there.
            if (!heActive && out->mcs > 11) out->mcs = 11;
            out->nss = (uint8_t)(((r >> 10) & 0xf) + 1);
        } else if (mode == 4) {
            out->phy = MTK_PHY_VHT;
            out->mcs = (uint8_t)(idx & 0xf);
            out->nss = (uint8_t)(((r >> 10) & 0xf) + 1);
        } else {                                  // HT / HT greenfield: the index carries the stream count
            out->phy = MTK_PHY_HT;
            out->mcs = (uint8_t)(idx & 7);
            out->nss = (uint8_t)(idx / 8 + 1);
        }
        if (out->nss > 2) out->nss = 2;
        // The rate of a TX status follows the PHY of the report: HE from its own table, HT/VHT unchanged.
        uint32_t heKbps = 0;
        // The GI for the rate table is the established HT/VHT SGI proxy, not out->short_gi: that ABI field means
        // "400 ns" and is forced to 0 for HE above, so it cannot double as the 0.8/1.6 us selector.
        if (txsHe && heActive)
            heKbps = mtkrate::heRateLookup(out->mcs, out->nss, txBw, mtkrate::GI_080);   // d88: mandatory 0.8 us
        out->tx_kbps = heKbps ? heKbps : phyKbps(out->mcs, out->nss, txBw, out->short_gi);
        return;
    }
    out->from_txs = 0;
    out->phy = ehtActive ? MTK_PHY_EHT : heActive ? MTK_PHY_HE : vhtActive ? MTK_PHY_VHT : htActive ? MTK_PHY_HT : MTK_PHY_LEGACY;
    out->mcs = maxMcs;
    out->nss = nss;
    out->bw_mhz = (uint16_t)(20u << bw);
    // The ABI flag means "400 ns", which 802.11ax does not have: an HE link reports 0 here even when the AP's
    // HT/VHT SGI bit set the 0.8 us table above (that proxy still prices the rate, it just is not a 400 ns GI).
    out->short_gi = heActive ? 0 : sgi;
    out->tx_kbps = out->max_kbps;
}

int MtkWlan::opGetRateInfo(void *core, mtk_rate_info *out) {
    MtkWlan *self = static_cast<MtkWlan *>(core);
    if (!out || out->size < 8) return -1;
    mtk_rate_info r;
    bzero(&r, sizeof(r));
    if (!self->linkUp) return -2;
    self->rateInfo(&r);
    uint32_t n = out->size < sizeof(r) ? out->size : (uint32_t)sizeof(r);
    r.size = n;
    memcpy(out, &r, n);
    return 0;
}

void MtkWlan::publishSixCountry() {
    char state[140];
    const char first = countryInput[0] >= 32 && countryInput[0] <= 126 ? char(countryInput[0]) : '?';
    const char second = countryInput[1] >= 32 && countryInput[1] <= 126 ? char(countryInput[1]) : '?';
    snprintf(state, sizeof(state), "source %s raw %c%c hex %02x%02x active %.2s wanted %.2s osConfirmed %u pending %u",
             bootCountry[0] ? "boot-arg" : countryInputSeen ? "os" : "default", countryInputSeen ? first : '-', countryInputSeen ? second : '-',
             countryInput[0], countryInput[1], countryEverApplied ? country : "--", countryWanted, countryConfirmed, countryPending);
    if (bootCountry[0]) {
        const size_t used = strlen(state);
        snprintf(state + used, sizeof(state) - used, " bootArg %.2s fwConfirmed %u", bootCountry, appliedCountry());
    }
    setProperty("MtkSixCountryInput", state);
}

int MtkWlan::opSetCountry(void *core, const char alpha2[2]) {
    MtkWlan *self = static_cast<MtkWlan *>(core);
    if (!self || !alpha2) return -1;
    char cc[3] = {alpha2[0], alpha2[1], 0};
    const bool world = !memcmp(cc, "XZ", 2) || !memcmp(cc, "00", 2);
    const bool named = !world && cc[0] >= 'A' && cc[0] <= 'Z' && cc[1] >= 'A' && cc[1] <= 'Z';
    if (world) memcpy(cc, "00", 2);
    if (self->bootCountry[0]) {
        // Keep the OS request visible without invalidating the selected domain or an active RF3 link.
        memcpy(self->countryInput, alpha2, sizeof(self->countryInput));
        self->countryInputSeen = true;
        self->countryConfirmed = named && !memcmp(cc, self->bootCountry, 2);
        self->publishSixCountry();
        return world || named ? 0 : -1;
    }
    const bool changed = (world || named) && memcmp(cc, self->countryWanted, 2);
    // Invalidate the old RF3 cap and received power evidence on the core gate,
    // including a withdrawal followed by a same-country update before the tick.
    if (changed || (self->countryConfirmed && !named)) {
        ++self->countryGeneration;
        self->sixPowerLimit = -128;
        self->sixPowerVerified = false;
        self->sixPowerUntil = 0;
        self->sixScan.domain = 0;
        ++self->scanCache.domain;
        if (self->joinState && self->tgtRfBand == MTK_RF_6G) self->disconnectPending = true;
    }
    self->countryConfirmed = named;
    memcpy(self->countryInput, alpha2, sizeof(self->countryInput));
    self->countryInputSeen = true;
    if (changed) memcpy(self->countryWanted, cc, sizeof(cc));
    if ((world || named) && (changed || self->countryNeedsWrite)) self->countryPending = true;
    self->publishSixCountry();
    return world || named ? 0 : -1;
}

// ---- v6: AWDL radio window -----------------------------------------------------------------------------------------------
// d78 containment, NOT an asynchronous ROC implementation. Native d45 calls these from its own
// workqueue; the old entry sent synchronous MCU commands and consumed RX outside the core gate.
// Fail closed before touching ANY core/radio state. A future enabled implementation needs a bounded
// nonblocking transaction engine, cancellation and AWDL-only grant ownership, not a synchronous gate wrapper.
int MtkWlan::opAwdlRoc(void *core, uint8_t channel, uint32_t duration_ms, uint8_t req_type) {
    (void)req_type;
    if (!core || !channel || duration_ms == 0 || duration_ms > 2000) return -1;
    return -3;                                  // Native d45 understands busy: retry, never announce a window
}

int MtkWlan::opAwdlRocState(void *core, mtk_awdl_grant *out) {
    if (!core || !out || out->size < 8) return -1;
    mtk_awdl_grant g;
    bzero(&g, sizeof(g));
    g.req_type = 0xff;
    g.status = 0xff;
    // Never expose or consume the JOIN park's rocGrant. No AWDL request is accepted in this build,
    // so an empty, immutable snapshot is correct on every thread and after reload/teardown as well.
    uint32_t n = out->size < sizeof(g) ? out->size : (uint32_t)sizeof(g);
    g.size = n;
    memcpy(out, &g, n);
    return 0;
}

int MtkWlan::opAwdlRocAbort(void *core) {
    if (!core) return -1;
    return -3;                                  // no window was accepted; do not transmit PM or issue an abort
}

// A new country goes to the firmware between scans and outside a join (domainStage sends three commands)
void MtkWlan::countryService() {
    if (!countryPending || countryApplying || fwDead || reloadInProgress || sixScan.active) return;
    if (joinState && !(linkUp && portOpen)) return;
    if (scanStartedAt && !scanDone) return;
    if (!countryNeedsWrite && !memcmp(country, countryWanted, 2)) {
        countryPending = false; // The OS restored the applied country before we sent a replacement.
        publishSixCountry();
        return;
    }
    if (ioNowMs() < countryRetryAt) return;
    const int rc = domainStage(countryWanted);
    if (rc) {
        char t[64];
        snprintf(t, sizeof(t), "country pending (domain rc %d)", rc);
        step(t);
    }
}

int MtkWlan::opGetMac(void *core, uint8_t out[6]) {
    memcpy(out, static_cast<MtkWlan *>(core)->mac, 6);
    return 0;
}

int MtkWlan::opGetLinkInfo(void *core, mtk_link_info *out) {
    MtkWlan *self = static_cast<MtkWlan *>(core);
    bzero(out, sizeof(*out));
    out->up = self->linkUp;
    out->enabled = self->ifEnabled;
    memcpy(out->bssid, self->tgtBssid, 6);
    out->channel = self->tgtCh;
    out->rf_band = self->tgtRfBand;
    // d319: report the width the radio actually operates (the last received PPDU), not the width the AP
    // advertises: the menu used to claim 80 MHz while every PPDU was decoded at 20 MHz.
    const bool sixHe = self->tgtRfBand == MTK_RF_6G && self->heActive;
    const uint8_t operBw = (self->rxRateSeen && self->rxRateBw <= 3) ? self->rxRateBw : (self->htActive ? self->chBw : 0);
    out->bw = self->tgtRfBand==MTK_RF_2G ? mtkTwoObservedWidth(self->htActive,self->chBw,operBw) :
              sixHe || self->ehtActive ? self->chBw : operBw;
    out->center = out->bw ? self->chCenter : self->tgtCh;
    out->nss = self->htActive || sixHe ? self->apNss : 1;
    out->ht = self->htActive;
    out->vht = self->vhtActive;
    out->aid = self->aid;
    strlcpy(out->ssid, self->tgtSsid, sizeof(out->ssid));
    if (self->linkUp && self->portOpen && self->ifEnabled) {
        if (self->ehtActive) {
            mtk_rate_info r{};
            self->rateInfo(&r);
            if (r.from_txs) out->speed = uint64_t(r.tx_kbps) * 1000;
        } else out->speed = LINK_SPEED;
    }
    return 0;
}

// v2 (gate held by the caller: a front end on the shared work loop, or runAction)
int MtkWlan::opScan(void *core) { return static_cast<MtkWlan *>(core)->coreScan(true); }
int MtkWlan::opResults(void *core, mtk_scan_result *out, uint32_t max, uint32_t *count) {
    if (!out || !count) return -1;
    *count = static_cast<MtkWlan *>(core)->coreResults(out, max);
    return 0;
}
int MtkWlan::opJoin(void *core, const mtk_join_params *p) { return static_cast<MtkWlan *>(core)->coreJoin(p); }
int MtkWlan::opDisconnect(void *core) { return static_cast<MtkWlan *>(core)->coreDisconnect(); }
int MtkWlan::opStatus(void *core, mtk_status *out) {
    if (!out) return -1;
    static_cast<MtkWlan *>(core)->coreStatus(out);
    return 0;
}

// Ethernet -> 802.11 data: ToDS, A1 BSSID, A2 us, A3 DA, LLC/SNAP + ethertype, then the payload.
// The 0.7.0 outputPacket; the front end frees m unless the result is MTK_TX_STALL. Nothing leaves before the
// port is open; once the PTK is installed every frame goes out protected (hardware CCMP).
int MtkWlan::txEthernet(mbuf_t m) {
    uint32_t len = (uint32_t)mbuf_pkthdr_len(m);
    if (len < 14 || len > 1514) { txDrop++; return MTK_TX_DROPPED; }
    uint8_t eh[14];
    mbuf_copydata(m, 0, 14, eh);
    const int result = txFrame(eh, len, m, nullptr);
    if (result == MTK_TX_OK && ipHomeEpoch && !ipHomeDone && !ipHomePending) {
        uint8_t header[14 + 60 + 8];
        const unsigned n = len < sizeof(header) ? len : sizeof(header);
        if (!mbuf_copydata(m, 0, n, header)) noteIpHomeAddress(header, n, len);
    }
    return result;
}

// 0.10.0: the same frame as bytes (the native front end hands the Skywalk packet's buffer straight in)
int MtkWlan::txEthernetBytes(const uint8_t *frame, uint32_t len) {
    if (!frame || len < 14 || len > 1514) { txDrop++; return MTK_TX_DROPPED; }
    const int result = txFrame(frame, len, nullptr, frame);
    if (result == MTK_TX_OK && ipHomeEpoch && !ipHomeDone && !ipHomePending)
        noteIpHomeAddress(frame, len, len);
    return result;
}

void MtkWlan::noteIpHomeAddress(const uint8_t *frame, unsigned prefix, unsigned len) {
    if (joinState == 5 && portOpen && mtkIpHomePayload(frame, prefix, len, mac, true)) {
        const uint32_t source = mtkIpHomeAddress(frame + 26);
        if (source != ipHomeLocal) traceIpHome(MtkIpHomeStage::Source);
        ipHomeLocal = source;
    }
}

// eh = the 14-byte Ethernet header; the payload comes from the mbuf (m) or follows the header in bytes
int MtkWlan::txFrame(const uint8_t *eh, uint32_t len, mbuf_t m, const uint8_t *bytes) {
    if (!linkUp || !portOpen) {
        if (linkUp && !portOpen) txPortDrop++;
        txDrop++;
        return MTK_TX_DROPPED;
    }
    const bool mc = (eh[0] & 1) != 0;
    const bool protect = ptkInstalled && !txNoProtect;
    // Group traffic and ARP (including the local proxy, which cannot retry a
    // stalled frame) can keep using the known basic slot while slot 26 changes.
    const bool arp = eh[12] == 0x08 && eh[13] == 0x06;
    const bool basicDuringProbe = heLadderOn && protect && (mc || arp) &&
                                  (heRate.draining() || heRate.probing());
    const bool ladderPayload = heLadderOn && protect && !mc && !basicDuringProbe;
    if (ladderPayload && heRate.blocked()) {
        txStalled = true;
        return MTK_TX_STALL;
    }
    if (!txSlotReady(false)) {
        txStall++;
        txStalled = true;
        return MTK_TX_STALL;
    }
    uint8_t *f = txData.bufs.va + txData.head * txData.bufSize + 128;
    bool qos = htActive || (tgtRfBand == MTK_RF_6G && heActive);
    uint32_t h = qos ? 26 : 24;
    f[0] = qos ? 0x88 : 0x08;                   // QoS data / data
    f[1] = (uint8_t)(0x01 | (protect ? 0x40 : 0));   // ToDS, Protected once the keys are in the card
    f[2] = f[3] = 0;
    memcpy(f + 4, tgtBssid, 6);
    memcpy(f + 10, mac, 6);
    memcpy(f + 16, eh, 6);
    // d216: host sequence for unicast data when enabled, so the originator BA window is exact.
    uint16_t seqOut = 0xffff;
    if (txSeqOwn && !(eh[0] & 1)) {
        seqOut = txDataSeq;
        txDataSeq = (uint16_t)((txDataSeq + 1) & 0xfff);
        f[22] = (uint8_t)((seqOut << 4) & 0xff);
        f[23] = (uint8_t)((seqOut >> 4) & 0xff);
    } else {
        f[22] = f[23] = 0;
    }
    if (qos) f[24] = f[25] = 0;                 // QoS control: TID 0, normal ack
    memcpy(f + h, kSnap, 6);
    f[h + 6] = eh[12];
    f[h + 7] = eh[13];
    const bool copied = !m || !mbuf_copydata(m, 14, len - 14, f + h + 8);
    if (!m) memcpy(f + h + 8, bytes + 14, len - 14);
    // d279 (txd-audit D1): never pin a rate on Ethernet data frames. Linux derives the rate from the
    // firmware's rate adaptation (STA_REC), and the Windows data plane does the same; the drift here was
    // reading the Ethernet DA (broadcast ARP -> OFDM-6M) where Linux reads addr1 (always the AP for ToDS).
    // The kernel AP-side capture during the wedge saw zero frames on the air, so the firmware is dropping
    // these exact TXDs -- FIXED_RATE + BA_DISABLE + no TX_STATUS_HOST is the only combination only this
    // driver produces.
    uint8_t rate = basicDuringProbe ? RATE_IDX_OFDM6 : (mc ? 0 : dataRate);
    const bool tick64 = (++txsSampleSeq % txsSampleStep) == 0;   // d100: 1-in-N step is configurable
    bool sample = !mc && (allStatusOn || tick64 || (ladderPayload && heRate.probing()));
    uint32_t dhcpXid = 0;
    // The existing status flag disables aggregation for this MPDU only.
    // Never force a PHY rate or change the ADDBA dialog or sequence.
    if (!sample && isMt7927 && tgtRfBand == MTK_RF_2G && tgtCh && tgtCh <= 14 &&
        joinState == 5 && qos && heActive && !chBw && !scanRunning && !fwDead &&
        !reloadInProgress && !switchPending && !deauthPending && !disconnectPending &&
        !heLadderOn && !rate && txd6Override == 0xffffffff && !txd3Rtc &&
        copied && !mc && protect && secCipher == 4 && !pendingTkSet && !pendingGtkSet &&
        !saeKeys.rekey && !txNoProtect && !saeProgramming &&
        ((eh[12] == 8 && eh[13] == 0) || (eh[12] == 0x86 && eh[13] == 0xdd)) &&
        linkTx.isolatedStatus(ticks, lastTxTick, txInFlight, txBaState, txAmsduGrant.tid0)) {
        sample = true;
        ++linkTx.isolated;
        if (txAmsduGrant.tid0) ++linkTx.isolatedOffload;
    }
    // Only pace ordinary status requests on an established RF3 two-stream
    // aggregation session. Explicit probes and fixed rates keep their cadence.
    if ((tick64 || !txAmsduGrant.lastStatusMs) && txAmsduGrant.tid0 &&
        isMt7927 && tgtRfBand == MTK_RF_6G && ehtActive && he160Active && chBw == 3 && apNss == 2 &&
        txsSampleStep == 64 && !allStatusOn && !heLadderOn && !rate && txd6Override == 0xffffffff &&
        copied && protect && !mc && !deauthPending && !switchPending && !disconnectPending &&
        !saeKeys.rekey && secCipher == 4 && txAmsduGrant.payload(f, h + 8 + len - 14, tgtBssid, mac) &&
        !mtkDhcpBootstrap(f, h + 8 + len - 14, h, dhcpXid))
        sample = txAmsduGrant.statusDue(ioNowMs());
    const bool echoRequest = copied && rxWatchOn && rxRescanOn && tgtRfBand == MTK_RF_6G && eh[12] == 8 && !eh[13] &&
                             !mc && protect && MtkRxRescan::ipv4EchoRequest(f + h + 8, len - 14);
    // TXD3 BCM stays clear: addr1 is the AP (mt7925_mac_write_txwi derives it from addr1), only the rate follows the DA
    txDumpMc = mc;                                   // d312: lets txQueue dump only the unicast (ping) frames
    txQueue(h + 8 + len - 14, dataQ, 2, qos ? 8 : 0, rate, false, sample, h, 0, protect, 0, seqOut, !basicDuringProbe);
    txObserve.dataQueued(mc, sample);
    if (ladderPayload && sample) heRate.submitted(ioNowMs());
    if (echoRequest) ++rxEchoRequests;
    txPackets++;
    return MTK_TX_OK;
}

// The confirmed JOIN grant checks BSS 0, primary channel, RF band 5 GHz and
// hardware band 1. Counters 0..15 are band totals, not BSSID-specific data.
bool MtkWlan::lmacMibOwner(uint64_t now) const {
    // RF3 shares hardware band 1 and overlaps 5 GHz channel numbers.
    return isMt7927 && devBand == 1 && tgtRfBand == MTK_RF_5G && joinParkGrant.rfBand == MTK_RF_5G &&
           !sixScan.pending && !sixScan.active && !countryPending &&
           tgtCh > 14 && ifEnabled && joinState == 5 && linkUp && portOpen &&
           !fwDead && !reloadInProgress && !deauthPending && !switchPending && !disconnectPending &&
           !scanRunning && !awdlRocHeld && !awdlRocGranted && !awdlPmAsleep && rocHeld && joinParkGrant.bss == 0 &&
           joinParkGrant.active(now, joinRocTok, tgtCh, tgtBssid);
}

// Private 6 GHz diagnostic owner: settled EHT160 2SS SAE/PMF with station FCS
// filtering, live band-1 grant and no competing MCU/MIB client. Never used by 5G.
// Expensive checks (station FCS, radio ready) stay last; the service calls this
// only on a high-TX window or while a diagnostic tail/query is active.
bool MtkWlan::sixLmacDiagOwner(uint64_t now) const {
    if (!(isMt7927 && devBand == 1 && tgtRfBand == MTK_RF_6G &&
          joinParkGrant.rfBand == MTK_RF_6G && joinParkGrant.bss == 0))
        return false;
    if (!(ehtActive && he160Active && heActive && chBw == 3 && apNss == 2 &&
          tgtRsn && wantSae && !wantOwe && ptkInstalled &&
          (saeKeys.slot_mask & 0x0fu) && (saeKeys.slot_mask & 0x30u) &&
          saeKeys.phase == MTK_SAE_KEYS_READY && !saeProgramming && !saeKeys.rekey &&
          saeEpoch == att.epoch() && saeAttempt == att.attemptsStarted()))
        return false;
    if (!(ifEnabled && joinState == 5 && linkUp && portOpen &&
          !fwDead && !reloadInProgress && !deauthPending && !disconnectPending &&
          !switchPending && !scanRunning && !userScanPending &&
          !scanCache.looking && !rxRescan.deferred && !sixScan.pending && !sixScan.active &&
          !sixScan.menu.grant && !countryPending && !homeRenew.waiting() && !joinRocPending &&
          !awdlRocHeld && !awdlRocGranted && !awdlPmAsleep && ticks >= awdlRadioUntil &&
          rocHeld && joinParkGrant.active(now, joinRocTok, tgtCh, tgtBssid) &&
          sixPowerVerified && !saeQuery.running && !saeQuery.respond &&
          !sramWindow.active() && !csi.active() &&
          homeNoise.step == MtkHomeNoise::idle && !homeNoise.drainCid && !bandIdle.pending &&
          lmacMib.state != MtkLmacMib::WAIT))
        return false;
    // stationFcsFilterWanted checks scanWanted against the exact retained grant and scope.
    return stationFcsFilterWanted() && sixRadioReady();
}

void MtkWlan::noteLmacReply(const uint8_t *p, uint32_t len, uint8_t source) {
    // Startup/reload also consume events off-gate. They never access the observation state.
    if (!workLoop || !workLoop->inGate() || reloadInProgress) return;
    if (source == MtkDispatchTrace::MCU && MtkLmacMib::payloadOrAck(p, len, rxObservationCapacity(source)))
        ++lmacMib.mcuDiagnosticReplies;
    if (MtkLmacMib::payloadOrAck(p,len,rxObservationCapacity(source))) {
        auto &n=homeNoise;
        if ((n.drainCid==MtkLmacMib::cid && p[37]==n.drainSeq) ||
            ((n.step==MtkHomeNoise::waitPre || n.step==MtkHomeNoise::waitPost) && p[37]==n.window.seq[n.slot()])) {
            noteNoise(p,len,source);
            return;
        }
        // The two MIB clients have disjoint layouts. A duplicate or late noise
        // payload must never reject the existing eight-counter observation.
        MtkNoiseWindow::Counters ignored{};
        if (MtkNoiseWindow::decode(p,len,rxObservationCapacity(source),1,ignored)) {
            noteNoise(p,len,source);
            return;
        }
    }
    if (sixLmacDiag.mib.state == MtkLmacMib::WAIT &&
        MtkLmacMib::payloadOrAck(p, len, rxObservationCapacity(source)) &&
        p[37] == sixLmacDiag.mib.seq) {
        const uint64_t now = ioNowMs();
        const bool owned = sixLmacDiagOwner(now) &&
            sixLmacDiag.mib.same(joinParkGrant.epoch, att.epoch(), att.attemptsStarted(), joinRocTok, tgtCh, tgtBssid);
        sixLmacDiag.mib.observe(p, len, rxObservationCapacity(source), now, owned, rxData.released,
                                __atomic_load_n(&peerIpWidth[2], __ATOMIC_RELAXED), source);
        if (sixLmacDiag.mib.state == MtkLmacMib::SAMPLE) sixLmacDiag.resolveSeq();
        return;
    }
    if (lmacMib.state != MtkLmacMib::WAIT) return;
    const uint64_t now = ioNowMs();
    const bool owned = lmacMibOwner(now) &&
        lmacMib.same(joinParkGrant.epoch, att.epoch(), att.attemptsStarted(), joinRocTok, tgtCh, tgtBssid);
    lmacMib.observe(p, len, rxObservationCapacity(source), now, owned, rxData.released,
                     __atomic_load_n(&peerIpWidth[2], __ATOMIC_RELAXED), source);
}

// MT6639 PCI BAR0 fixed windows: PSE 0x820c8000 -> 0xc000 and
// BN1 MIB 0x820fd000 -> 0xa4800. QUEUE_EMPTY is a gauge. SCR0 and
// MMCR are controls, never written here. No read-clear counter is touched.
void MtkWlan::lmacPathSample(uint64_t now, bool owned) {
    auto &m = lmacMib;
    if (!owned) {
        if (m.pathVisible) setProperty("MtkLmacPath", "unavailable no-active-band1-grant");
        m.pathVisible = false;
        return;
    }
    if (now < m.pathNext) return;
    m.pathNext = now + MtkLmacMib::periodMs;
    m.pathVisible = true;
    if (!mmio || mmioLen < 0xa48f4) {
        setProperty("MtkLmacPath", "unavailable csr-window");
        return;
    }
    const uint32_t pse = rawRead(0xc0b0), scr = rawRead(0xa4800), mmcr = rawRead(0xa48f0);
    char s[384];
    if (pse == 0xffffffff || scr == 0xffffffff || mmcr == 0xffffffff || !(pse | scr | mmcr)) {
        snprintf(s, sizeof(s), "unavailable csr-read at_ms %llu pse %08x scr0 %08x mmcr %08x", now, pse, scr, mmcr);
    } else {
        snprintf(s, sizeof(s), "at_ms %llu epoch %u attempt %u lease %llu tok %u ch %u "
                 "peer %02x:%02x:%02x:%02x:%02x:%02x global_pse_empty %08x hif0_7_empty %02x "
                 "mdp_rx_empty %u sec_rx_empty %u bn1_mdp_rxioc_empty %u scr0_bit31 %u mmcr_bit31 %u "
                 "host_main %llu host_peer_he80 %llu",
                 now, att.epoch(), att.attemptsStarted(), joinParkGrant.epoch, joinRocTok, tgtCh,
                 tgtBssid[0], tgtBssid[1], tgtBssid[2], tgtBssid[3], tgtBssid[4], tgtBssid[5],
                 pse, (pse >> 8) & 0xff, (pse >> 18) & 1, (pse >> 20) & 1, (pse >> 27) & 1,
                 scr >> 31, mmcr >> 31, rxData.released, __atomic_load_n(&peerIpWidth[2], __ATOMIC_RELAXED));
    }
    setProperty("MtkLmacPath", s);
}

// 6 GHz-only, asynchronous, read-only LMAC MIB diagnostic. The arithmetic TX
// detector runs every tick, but the expensive owner/auth check only runs on a
// high-TX window or while a diagnostic tail/query is active. No FIFO/recovery/
// noise/path consumer reads sixLmacDiag; MtkLmacMib is reused privately.
void MtkWlan::sixLmacDiagService(uint64_t now) {
    auto &d = sixLmacDiag;
    if (!d.keyMatches(att.epoch(), att.attemptsStarted(), uint8_t(tgtRfBand), tgtCh, tgtBssid)) {
        if (d.stopped) return; // permanent error/unresolved ban survives sessions
        const bool abnormal = d.mib.state != MtkLmacMib::IDLE && d.mib.state != MtkLmacMib::SAMPLE;
        if (d.visible) setProperty("MtkLmacRx6", "six6 unavailable session-reset");
        d.resetSession(now, txPackets, att.epoch(), att.attemptsStarted(), uint8_t(tgtRfBand), tgtCh, tgtBssid);
        setProperty("MtkLmacRx6State", abnormal ? "stopped unresolved-session" : "session-reset");
        if (abnormal || d.stopped) return;
    }
    if (d.stopped) return;
    uint32_t delta = 0;
    const bool high = d.detectHigh(now, txPackets, delta);
    const bool active = d.tailActive(now) || d.mib.state != MtkLmacMib::IDLE;
    if (!high && !active) return; // low load / other band: no expensive owner check
    const bool owner = sixLmacDiagOwner(now);
    if (high && owner) d.commitHigh(now, delta);
    if (d.timedOut(now)) d.mib.state = MtkLmacMib::TIMEOUT;
    const bool sameGrant = d.mib.same(joinParkGrant.epoch, att.epoch(), att.attemptsStarted(), joinRocTok, tgtCh, tgtBssid);
    if (d.mib.state == MtkLmacMib::WAIT && (!owner || !sameGrant)) {
        char s[384];
        const char *why = owner ? "grant-changed" : "owner-lost";
        snprintf(s, sizeof(s),
                 "six6 unavailable %s query %u epoch %u attempt %u lease %llu tok %u ch %u hwband 1 seq %u "
                 "sent_ms %llu now_ms %llu fw_status %u",
                 why, d.mib.serial, d.mib.epoch, d.mib.attempt, d.mib.lease, d.mib.token,
                 d.mib.channel, d.mib.seq, d.mib.sent, now, d.mib.fwStatus);
        setProperty("MtkLmacRx6", s);
        d.ownerLost(); // in-flight: ban/keep unresolved quarantine
        d.visible = false; d.mib.state = MtkLmacMib::IDLE;
        snprintf(s, sizeof(s), "stopped %s sent %u", why, d.sent);
        setProperty("MtkLmacRx6State", s);
        return;
    }
    if (d.mib.state != MtkLmacMib::IDLE && d.mib.state != MtkLmacMib::WAIT) {
        char s[640];
        if (d.mib.state == MtkLmacMib::SAMPLE && owner && sameGrant) {
            snprintf(s, sizeof(s),
                     "six6 sample %u epoch %u attempt %u lease %llu tok %u peer %02x:%02x:%02x:%02x:%02x:%02x "
                     "ch %u hwband 1 bss 0 seq %u sent_ms %llu seen_ms %llu "
                     "raw_fcs_err %llu fifo_overflow %llu mpdu %llu vector_drop %llu pf_drop %llu "
                     "bss0_data %llu mbss0_ok %llu mbss0_byte %llu event_ring %u host_main %llu host_peer_he80 %llu "
                     "arm_tx_pkts %u high_delta %u high_ms %llu",
                     d.mib.serial, d.mib.epoch, d.mib.attempt, d.mib.lease, d.mib.token,
                     d.mib.peer[0], d.mib.peer[1], d.mib.peer[2], d.mib.peer[3], d.mib.peer[4], d.mib.peer[5],
                     d.mib.channel, d.mib.seq, d.mib.sent, d.mib.received,
                     d.mib.values[0], d.mib.values[1], d.mib.values[2], d.mib.values[3], d.mib.values[4],
                     d.mib.values[5], d.mib.values[6], d.mib.values[7], d.mib.eventRing, d.mib.hostRing,
                     d.mib.hostIp80, d.armTxPkts, d.highDelta, d.highMs);
            setProperty("MtkLmacRx6", s);
            d.resolveSeq();
            snprintf(s, sizeof(s), "sampling sent %u until_ms %llu high_ms %llu", d.sent, d.untilMs, d.highMs);
            setProperty("MtkLmacRx6State", s);
            d.visible = true;
            d.mib.state = MtkLmacMib::IDLE;
        } else {
            const char *why = d.mib.state == MtkLmacMib::SAMPLE ? "owner-changed" : d.mib.reason();
            snprintf(s, sizeof(s),
                     "six6 unavailable %s query %u epoch %u attempt %u lease %llu tok %u ch %u hwband 1 seq %u "
                     "sent_ms %llu now_ms %llu fw_status %u",
                     why, d.mib.serial, d.mib.epoch, d.mib.attempt, d.mib.lease, d.mib.token,
                     d.mib.channel, d.mib.seq, d.mib.sent, now, d.mib.fwStatus);
            setProperty("MtkLmacRx6", s);
            d.visible = false;
            d.stop();
            d.mib.state = MtkLmacMib::IDLE;
            snprintf(s, sizeof(s), "stopped %s sent %u", why, d.sent);
            setProperty("MtkLmacRx6State", s);
            return;
        }
    }
    if (!owner) {
        const bool had = d.visible || d.untilMs;
        if (had) {
            char s[384];
            snprintf(s, sizeof(s),
                     "six6 unavailable owner-lost query %u epoch %u attempt %u lease %llu tok %u ch %u hwband 1 "
                     "seq %u sent_ms %llu now_ms %llu fw_status %u",
                     d.mib.serial, d.mib.epoch, d.mib.attempt, d.mib.lease, d.mib.token,
                     d.mib.channel, d.mib.seq, d.mib.sent, now, d.mib.fwStatus);
            setProperty("MtkLmacRx6", s);
            d.ownerLost(); // clean loss here (in-flight was handled above)
            d.visible = false; d.mib.state = MtkLmacMib::IDLE;
            snprintf(s, sizeof(s), "idle owner-lost sent %u", d.sent);
            setProperty("MtkLmacRx6State", s);
        } else {
            d.untilMs = 0;
        }
        return;
    }
    if (d.stopped) return;
    if (d.mib.state == MtkLmacMib::WAIT) return;
    if (!d.tailActive(now)) return;
    if (d.sent >= MtkSixLmacDiag::maxRequests) {
        d.stop(); d.mib.state = MtkLmacMib::IDLE;
        setProperty("MtkLmacRx6State", "stopped budget sent 160");
        return;
    }
    if (!d.canRequest(now)) return;
    // Pre-send revalidation: owner/key/grant, and no 5G/noise/bandIdle/blocking command in flight.
    if (lmacMib.state == MtkLmacMib::WAIT || homeNoise.drainCid ||
        homeNoise.step != MtkHomeNoise::idle || bandIdle.pending ||
        cmdTrace.active || dispatchTrace.depth) {
        d.nextMs = now + MtkSixLmacDiag::periodMs;
        return;
    }
    if (!sixLmacDiagOwner(now) ||
        !d.keyMatches(att.epoch(), att.attemptsStarted(), uint8_t(tgtRfBand), tgtCh, tgtBssid)) {
        char s[384];
        snprintf(s, sizeof(s),
                 "six6 unavailable owner-lost query %u epoch %u attempt %u lease %llu tok %u ch %u hwband 1 "
                 "seq %u sent_ms %llu now_ms %llu fw_status %u",
                 d.mib.serial, d.mib.epoch, d.mib.attempt, d.mib.lease, d.mib.token,
                 d.mib.channel, d.mib.seq, d.mib.sent, now, d.mib.fwStatus);
        setProperty("MtkLmacRx6", s);
        d.ownerLost(); d.visible = false; d.mib.state = MtkLmacMib::IDLE;
        snprintf(s, sizeof(s), "idle owner-lost sent %u", d.sent);
        setProperty("MtkLmacRx6State", s);
        return;
    }
    if (!mmio || !txMcu.n || !txMcu.bufs.va || rawRead(txMcu.regs + 12) != txMcu.head) {
        d.nextMs = now + MtkSixLmacDiag::periodMs;
        setProperty("MtkLmacRx6State", "waiting-tx-ring");
        return;
    }
    // Leave at least one free sequence for existing nextSeq consumers; do not take
    // the last spare for this diagnostic.
    unsigned reserved = 0;
    for (uint8_t s = 1; s < 16; ++s)
        if (sixCnm.reserved(s) || bandIdle.reservedSequence(s) || fwLogBase.reserved(s) ||
            fwLogConfig.reserved(s) || sramWindow.reserved(s) || csi.reserved(s) || ipi.reserved(s))
            ++reserved;
    if (reserved >= 14) {
        d.nextMs = now + MtkSixLmacDiag::periodMs;
        setProperty("MtkLmacRx6State", "waiting-sequence");
        return;
    }
    const uint8_t seq = nextSeq();
    if (!seq) {
        d.stop();
        setProperty("MtkLmacRx6State", "stopped sequence-exhausted");
        return;
    }
    uint8_t request[MtkLmacMib::packetBytes];
    d.arm(now, seq, joinParkGrant.epoch, att.epoch(), att.attemptsStarted(), joinRocTok, tgtCh, tgtBssid, txPackets, request);
    // txSend(false) returns 0 on successful asynchronous submission; non-zero fails.
    if (txSend(txMcu, request, sizeof(request), false)) d.mib.state = MtkLmacMib::SUBMIT;
    setProperty("MtkLmacRx6State", "armed");
}

void MtkWlan::lmacMibService() {
    // Run after all ordinary RX/EAPOL service, under the timer's work-loop gate.
    // No private ring polling, waits, retries or firmware-health changes.
    if (!workLoop || !workLoop->inGate() || reloadInProgress || dispatchTrace.depth || cmdTrace.active) return;
    auto &m = lmacMib;
    const uint64_t now = ioNowMs();
    sixLmacDiagService(now);
    const bool owned = lmacMibOwner(now);
    lmacPathSample(now, owned);
    if (!owned) { m.fifoReading.ms = 0; m.fifoRise = 0; }
    if (m.stopped) return;
    if (m.state == MtkLmacMib::WAIT) {
        if (now - m.sent < MtkLmacMib::timeoutMs) return;
        m.state = MtkLmacMib::TIMEOUT;
    }
    if (m.state != MtkLmacMib::IDLE) {
        char s[576];
        if (m.state == MtkLmacMib::SAMPLE && (!owned ||
            !m.same(joinParkGrant.epoch, att.epoch(), att.attemptsStarted(), joinRocTok, tgtCh, tgtBssid)))
            m.state = MtkLmacMib::STALE;
        if (m.state == MtkLmacMib::SAMPLE) {
            m.recordFifo(rxAmsduGeneration, scanCache.domain);
            snprintf(s, sizeof(s), "sample %u epoch %u attempt %u lease %llu tok %u peer %02x:%02x:%02x:%02x:%02x:%02x "
                     "ch %u hwband 1 bss 0 seq %u sent_ms %llu seen_ms %llu "
                     "raw_fcs_err %llu fifo_overflow %llu mpdu %llu vector_drop %llu pf_drop %llu "
                     "bss0_data %llu mbss0_ok %llu mbss0_byte %llu event_ring %u host_main %llu host_peer_he80 %llu",
                     m.serial, m.epoch, m.attempt, m.lease, m.token, m.peer[0], m.peer[1], m.peer[2],
                     m.peer[3], m.peer[4], m.peer[5], m.channel, m.seq, m.sent, m.received,
                     m.values[0], m.values[1], m.values[2], m.values[3], m.values[4], m.values[5],
                     m.values[6], m.values[7], m.eventRing, m.hostRing, m.hostIp80);
        } else {
            snprintf(s, sizeof(s), "unavailable %s query %u epoch %u attempt %u lease %llu tok %u ch %u "
                     "hwband 1 seq %u sent_ms %llu now_ms %llu fw_status %u",
                     m.reason(), m.serial, m.epoch, m.attempt, m.lease, m.token, m.channel, m.seq, m.sent, now, m.fwStatus);
            // A timed-out reply has no wire generation beyond sequence and band.
            // Do not recycle that request after ambiguous failure.
            m.fifoReading.ms = 0; m.fifoRise = 0;
            m.stopped = m.state != MtkLmacMib::STALE;
        }
        setProperty("MtkLmacRx", s);
        if (m.state == MtkLmacMib::STALE) m.visible = false;
        m.state = MtkLmacMib::IDLE;
        if (m.stopped) return;
    }
    if (!owned) {
        if (m.visible) { setProperty("MtkLmacRx", "unavailable no-active-band1-grant"); m.visible = false; }
        return;
    }
    if (homeNoise.step!=MtkHomeNoise::idle || bandIdle.pending) return;
    if (now < m.next) return;
    m.next = now + MtkLmacMib::periodMs;
    if (!mmio || !txMcu.n || !txMcu.bufs.va || rawRead(txMcu.regs + 12) != txMcu.head) {
        setProperty("MtkLmacRx", "unavailable tx-ring-not-ready");
        m.visible = true;
        return;
    }
    uint8_t request[MtkLmacMib::packetBytes];
    uint8_t seq=nextSeq();
    if (!seq) return; // all sequences reserved: fail closed, never send sequence 0
    if (homeNoise.drainCid==MtkLmacMib::cid && seq==homeNoise.drainSeq) { seq=nextSeq(); if (!seq) return; }
    m.arm(now, seq, joinParkGrant.epoch, att.epoch(), att.attemptsStarted(), joinRocTok, tgtCh, tgtBssid, request);
    if (txSend(txMcu, request, sizeof(request), false)) m.state = MtkLmacMib::SUBMIT;
}

bool MtkWlan::noiseOwner() const {
    const auto &n = homeNoise;
    return n.cnmEpoch && n.cnmEpoch == ipHomeEpoch && n.attempt == att.attemptsStarted() &&
           n.firmware == att.epoch() && !memcmp(n.peer,tgtBssid,6) && tgtCh == 149 &&
           heActive && chBw == 2 && ipHomeWide && joinParkGrant.epoch > ipHomeEpoch &&
           !scanWanted && ticks >= awdlRadioUntil && lmacMibOwner(ioNowMs());
}

bool MtkWlan::sameNoiseHome() const {
    const auto &n = homeNoise;
    return n.residenceEpoch == n.cnmEpoch && n.lease == joinParkGrant.epoch && n.token == joinRocTok && n.scan == scanPhysicalStartMs &&
           n.awdl == awdlRadioUntil && n.key == rxAmsduGeneration && n.domain == scanCache.domain;
}

// Instantaneous RSSI has to be qualified on this firmware before serving it as dBm.
int MtkWlan::opHomeNoise(void *, const uint8_t *, uint32_t, int32_t *) { return -1; }

uint64_t MtkWlan::ehtPeerKey(const uint8_t *peer) {
    uint64_t key = 0;
    for (unsigned i = 0; i < 6; ++i) key |= uint64_t(peer[i]) << (8 * i);
    return key;
}

bool MtkWlan::opEhtLink(void *core, const uint8_t *peer) {
    return peer && uint8_t(opAssociationPhy(core, peer) >> 48) == MTK_PHY_EHT + 1;
}

uint64_t MtkWlan::opAssociationPhy(void *core, const uint8_t *peer) {
    if (!core) return 0;
    const auto *self = static_cast<MtkWlan *>(core);
    const uint64_t snapshot = __atomic_load_n(&self->authorizedPhy, __ATOMIC_ACQUIRE);
    return !peer || (snapshot & 0xffffffffffffULL) == ehtPeerKey(peer) ? snapshot : 0;
}

void MtkWlan::finishNoiseWindow(const char *reason, uint64_t now, bool drain) {
    auto &n=homeNoise;
    auto &w=n.window;
    if (drain && n.waiting()) {
        n.drainCid=(n.step==MtkHomeNoise::waitPre || n.step==MtkHomeNoise::waitPost) ? MtkLmacMib::cid : MtkHomeNoise::cid;
        n.drainSeq=w.seq[n.slot()];
    }
    w.last={rxFrames,txQueued,txFreed,txInFlight};
    unsigned changed=0, fagcSame=0;
    if (!reason) {
        reason=MtkNoiseWindow::classify(w.pre,w.post,w.first,w.last,w.sent[0],now,n.history);
        bool frameLike=false, invalidPower=false;
        for (unsigned chain=0;chain<2;++chain) {
            const auto &a=w.power[0].paths[chain], &b=w.power[w.paired?1:0].paths[chain];
            if (w.paired && a.instIb!=b.instIb) changed|=1u<<chain;
            if (w.paired && a.fagcIb==b.fagcIb) fagcSame|=1u<<chain;
            if (a.instIb==a.fagcIb || b.instIb==b.fagcIb) frameLike=true;
            if (a.instIb>=0 || b.instIb>=0 || a.instIb==-128 || b.instIb==-128 ||
                a.fagcIb>=0 || b.fagcIb>=0 || a.fagcIb==-128 || b.fagcIb==-128) invalidPower=true;
        }
        if (!strcmp(reason,"idle-candidate")) {
            if (invalidPower) reason="power-range";
            else if (frameLike) reason="power-matches-frame";
        }
    } else {
        n.history={};
    }
    // Timestamps and sequence zero identify unissued or unobserved stages. All
    // six counts use fixed order: idle, PCCA, SCCA, CCA/NAV/TX, TXdur, RXdur.
    char row[1024];
    const auto &a=w.pre.value, &b=w.post.value;
    snprintf(row,sizeof(row),"window %u result %s start_ms %llu end_ms %llu "
             "fw %u attempt %u cnm %llu lease %llu token %u ch 149 band 1 "
             "seq %u,%u,%u,%u sent %llu,%llu,%llu,%llu seen %llu,%llu,%llu,%llu "
             "mib_before %llu,%llu,%llu,%llu,%llu,%llu mib_after %llu,%llu,%llu,%llu,%llu,%llu "
             "host_before %u,%u,%u,%u host_after %u,%u,%u,%u "
             "inst %d,%d fagc %d,%d inst2 %d,%d fagc2 %d,%d "
             "ib_changed %u fagc_same %u responsive %u drain %u,%u period_ms %u",
             n.issued,reason,w.sent[0],now,n.firmware,n.attempt,n.residenceEpoch,n.lease,n.token,
             w.seq[0],w.seq[1],w.seq[2],w.seq[3],
             w.sent[0],w.sent[1],w.sent[2],w.sent[3],w.seen[0],w.seen[1],w.seen[2],w.seen[3],
             a[0],a[1],a[2],a[3],a[4],a[5],b[0],b[1],b[2],b[3],b[4],b[5],
             w.first.frames,w.first.queued,w.first.freed,w.first.inflight,
             w.last.frames,w.last.queued,w.last.freed,w.last.inflight,
             w.power[0].paths[0].instIb,w.power[0].paths[1].instIb,w.power[0].paths[0].fagcIb,w.power[0].paths[1].fagcIb,
             w.power[1].paths[0].instIb,w.power[1].paths[1].instIb,w.power[1].paths[0].fagcIb,w.power[1].paths[1].fagcIb,
             changed,fagcSame,n.history.responsive,n.drainCid,n.drainSeq,n.issued>=120?60000u:900u);
    setProperty("MtkNoiseWindow",row);
    n.step=MtkHomeNoise::idle;
}

void MtkWlan::noiseService() {
    if (!workLoop || !workLoop->inGate() || reloadInProgress || dispatchTrace.depth || cmdTrace.active) return;
    using N=MtkHomeNoise;
    auto &n=homeNoise;
    auto &w=n.window;
    const uint64_t now=ioNowMs();
    const bool owned=noiseOwner();
    if (n.step!=N::idle && (!owned || !sameNoiseHome() || now-w.sent[0]>=MtkNoiseWindow::maxMs)) {
        finishNoiseWindow(!owned || !sameNoiseHome()?"residence-changed":"deadline",now,true);
        return;
    }
    if (!owned) { n.ready=0; n.history={}; return; }
    if (!n.ready || !sameNoiseHome()) {
        n.residenceEpoch=n.cnmEpoch; n.lease=joinParkGrant.epoch; n.token=joinRocTok; n.scan=scanPhysicalStartMs;
        n.awdl=awdlRadioUntil; n.key=rxAmsduGeneration; n.domain=scanCache.domain;
        n.ready=now; n.history={};
        return;
    }
    if (n.drainCid || n.waiting() || bandIdle.pending || lmacMib.state==MtkLmacMib::WAIT ||
        (n.step==N::idle && (now<n.next || now-n.ready<100)) ||
        !mmio || !txMcu.n || !txMcu.bufs.va || rawRead(txMcu.regs+12)!=txMcu.head) return;
    if (n.step==N::idle) {
        w={};
        ++n.issued;
        w.paired=(n.issued%4==0);
        w.first={rxFrames,txQueued,txFreed,txInFlight};
        n.next=now+(n.issued>=120 ? 60000 : N::intervalMs);
    }
    const unsigned slot=n.step==N::idle ? 0 : n.step==N::sendFirst ? 1 : n.step==N::sendSecond ? 2 : 3;
    uint8_t sequence = 0;
    for (unsigned n = 0; n < 15; ++n) {
        sequence = nextSeq();
        if (!sequence || (sequence != w.seq[0] && sequence != w.seq[1] && sequence != w.seq[2])) break;
        sequence = 0;
    }
    if (!sequence) return;
    w.seq[slot]=sequence; w.sent[slot]=now;
    int rc;
    if (slot==0 || slot==3) {
        uint8_t msg[MtkNoiseWindow::bytes];
        MtkNoiseWindow::request(msg,sequence,cnmTable.bss[5]);
        rc=txSend(txMcu,msg,sizeof(msg),false);
    } else {
        uint8_t msg[N::packetBytes];
        N::request(msg,sequence,cnmTable.bss[5]);
        rc=txSend(txMcu,msg,sizeof(msg),false);
    }
    if (rc) { finishNoiseWindow("submission-failed",now); return; }
    n.step=slot==0 ? N::waitPre : slot==1 ? N::waitFirst : slot==2 ? N::waitSecond : N::waitPost;
}

void MtkWlan::noteNoise(const uint8_t *p, uint32_t len, uint8_t source) {
    using N=MtkHomeNoise;
    const uint32_t cap=rxObservationCapacity(source);
    if (!workLoop || !workLoop->inGate() || reloadInProgress || !p || len<44 || len>cap || (p[38]&6)!=2) return;
    auto &n=homeNoise;
    auto &w=n.window;
    const bool ack=p[36]==1;
    if (ack && (len<46 || MtkLmacMib::le16(p+44)>0xff)) return;
    const uint8_t cid=ack ? p[44] : p[36];
    const uint8_t seq=p[37];
    if (cid!=N::cid && cid!=MtkLmacMib::cid) return;
    const bool goodAck=ack && len==52 && MtkLmacMib::le16(p+32)==20;
    if (goodAck && !MtkLmacMib::le32(p+48)) return;
    if (n.drainCid==cid && n.drainSeq==seq) {
        // A cancelled slot cannot be reused until its payload/rejection arrives.
        if (ack && !goodAck) return;
        n.drainCid=0; n.drainSeq=0;
        return;
    }
    if (n.step==N::idle) return;
    const uint64_t now=ioNowMs();
    const unsigned slot=n.slot();
    const uint8_t expected=(slot==0 || slot==3) ? MtkLmacMib::cid : N::cid;
    if (!n.waiting() || cid!=expected || seq!=w.seq[slot]) {
        // An already observed data stage repeated during this window.
        for (unsigned i=0;i<4;++i)
            if (!ack && w.seen[i] && seq==w.seq[i] && cid==((i==0 || i==3)?MtkLmacMib::cid:N::cid)) {
                finishNoiseWindow("duplicate",now,true);
                break;
            }
        return;
    }
    if (!noiseOwner() || !sameNoiseHome()) { finishNoiseWindow("residence-changed",now); return; }
    if (now-w.sent[0]>=MtkNoiseWindow::maxMs) { finishNoiseWindow("deadline",now); return; }
    if (ack) { finishNoiseWindow(goodAck?"firmware-rejected":"malformed-ack",now,!goodAck); return; }
    if (cid==MtkLmacMib::cid) {
        auto &counts=slot==0?w.pre:w.post;
        if (!MtkNoiseWindow::decode(p,len,cap,cnmTable.bss[5],counts)) {
            finishNoiseWindow("mib-layout",now);
            return;
        }
    } else {
        auto &r=w.power[slot-1];
        if (!N::decode(p,len,cap,r) || r.band!=cnmTable.bss[5]) {
            finishNoiseWindow("power-layout",now);
            return;
        }
    }
    w.seen[slot]=now;
    if (slot==3) { finishNoiseWindow(nullptr,now); return; }
    n.step=slot==0 ? N::sendFirst : (slot==1 && w.paired) ? N::sendSecond : N::sendPost;
}

bool MtkWlan::bandIdleOwner(MtkBandIdleQuery::Owner &o) const {
    if (!isMt7927 || !workLoop || !workLoop->inGate() || !ifEnabled || joinState!=5 ||
        !linkUp || !portOpen || !ptkInstalled || fwDead || reloadInProgress || deauthPending ||
        disconnectPending || switchPending || countryPending || scanRunning || scanWanted ||
        sixScan.active || sixScan.pending || awdlRocHeld || awdlRocGranted || awdlPmAsleep ||
        ticks<awdlRadioUntil || joinRocPending) return false;
    if (tgtCh==11 && tgtRfBand==MTK_RF_2G && (devBand==0 || devBand==0xff))
        o.band=0; // Require matching hardware band on two actual beacons, including AUTO.
    else if (tgtCh==149 && tgtRfBand==MTK_RF_5G && noiseOwner() && sameNoiseHome())
        o.band=1;
    else return false;
    o.fw=att.epoch(); o.attempt=att.attemptsStarted(); o.domain=scanCache.domain;
    MtkBssAbsence::Sample bss{};
    if (!bssAbsence.snapshot(bss)) return false;
    if (bss.epoch==o.fw && bss.attempt==o.attempt) {
        if (bss.state==1) return false;
        o.absences=bss.absent;
    }
    o.lease=joinParkGrant.epoch; o.scan=scanPhysicalStartMs; o.key=rxAmsduGeneration;
    o.awdl=awdlRadioUntil; o.ch=tgtCh; o.token=joinRocTok; o.held=rocHeld;
    memcpy(o.peer,tgtBssid,6);
    return true;
}

void MtkWlan::bandIdleService() {
    auto &q=bandIdle;
    if (q.reads[0]==2 && q.reads[1]==2 && !q.pending) return;
    MtkBandIdleQuery::Owner owner{};
    const bool atHome=bandIdleOwner(owner);
    const uint64_t now=ioNowMs();
    if (!atHome || !owner.same(q.home)) q.witnesses=0;
    if (q.pending) {
        if (!atHome || !owner.same(q.issued)) finishBandIdle("residence-changed",now);
        else if (now-q.submitted>=q.timeoutMs) finishBandIdle("timeout",now);
        return;
    }
    if (!atHome || !q.canSend(owner,now) || cmdTrace.active || dispatchTrace.depth ||
        lmacMib.state==MtkLmacMib::WAIT || homeNoise.step!=MtkHomeNoise::idle ||
        !mmio || !txMcu.n || !txMcu.bufs.va || rawRead(txMcu.regs+12)!=txMcu.head) return;
    uint8_t seq = 0;
    for (unsigned n = 0; n < 15; ++n) {
        seq = nextSeq();
        if (!seq || !q.sequenceUsed(seq)) break;
        seq = 0;
    }
    if (!seq) return;
    uint8_t request[64];
    MtkBandIdleQuery::request(request,seq);
    q.arm(owner,now,seq);
    if (txSend(txMcu,request,sizeof(request),false)) {
        q.releaseSequence(seq);
        finishBandIdle("submission-failed",ioNowMs());
    }
}

void MtkWlan::noteBandIdle(const uint8_t *p,uint32_t len,uint8_t source) {
    if (!workLoop || !workLoop->inGate() || reloadInProgress) return;
    auto &q=bandIdle;
    const unsigned cap=rxObservationCapacity(source);
    if (!q.owns(p,len,cap)) return;
    const uint8_t seq=p[37];
    const bool payload=MtkBandIdleQuery::exact(p,len,cap);
    const bool rejected=MtkBandIdleQuery::result(p,len,cap) && le32(p+48);
    if (!payload && !rejected) return; // Unknown echo and generic success cannot satisfy this GET.
    if (!q.pending || seq!=q.sequence) return;
    MtkBandIdleQuery::Owner owner{};
    const uint64_t now=ioNowMs();
    if (now<q.submitted || now-q.submitted>=q.timeoutMs) finishBandIdle("late",now,p,len,source);
    else if (!bandIdleOwner(owner) || !owner.same(q.issued) || !q.fresh(owner,now))
        finishBandIdle("residence-changed",now,p,len,source);
    else finishBandIdle(rejected ? "firmware-rejected" : "returned",now,p,len,source);
}

void MtkWlan::finishBandIdle(const char *reason,uint64_t now,const uint8_t *p,uint32_t len,uint8_t source) {
    auto &q=bandIdle;
    const auto &o=q.issued;
    const bool echo=p && MtkBandIdleQuery::exact(p,len,rxObservationCapacity(source));
    const bool current=echo && !strcmp(reason,"returned");
    const unsigned elements=echo ? le16(p+44) : 0;
    const unsigned data=echo ? le32(p+56) : 0;
    const int wf0=echo ? mtkidle::signedLe16(p+56) : 0, wf1=echo ? mtkidle::signedLe16(p+58) : 0;
    const unsigned status=p && MtkBandIdleQuery::result(p,len,rxObservationCapacity(source)) ? le32(p+48) : 0;
    char row[560], key[32];
    snprintf(row,sizeof(row),"result %s request %u fw %u attempt %u peer %02x:%02x:%02x:%02x:%02x:%02x "
             "ch %u hwband %u lease %llu token %u held %u scan %llu key %llu domain %u absences %u awdl %llu "
             "seq %u reply_seq %u sent_ms %llu end_ms %llu beacon_ms %llu beacon_tsf %llu "
             "source %u eid %u len %u fw_status %u exact %u current %u elements %u strict %u data %08x wf0 %d wf1 %d",
             reason,q.reads[o.band],o.fw,o.attempt,o.peer[0],o.peer[1],o.peer[2],o.peer[3],o.peer[4],o.peer[5],
             o.ch,o.band,o.lease,o.token,o.held,o.scan,o.key,o.domain,o.absences,o.awdl,q.sequence,p?p[37]:0,
             q.submitted,now,q.sentBeaconMs,q.sentBeaconTsf,source,p?p[36]:0,len,status,echo,current,elements,
             current && elements==1,data,wf0,wf1);
    snprintf(key,sizeof(key),"MtkIdleBand%uRead%u",o.band,q.reads[o.band]);
    setProperty(key,row);
    // Keep legacy diagnostic properties for consumers of earlier hardware captures.
    if (current) {
        snprintf(row,sizeof(row),"rc 0 len %u eid 7 count %u tag 0 tlvlen 12 raw %u wf0 %d wf1 %d ch %u",
                 len,elements,elements==1,elements==1?wf0:0,elements==1?wf1:0,o.ch);
        setProperty("MtkIdlePowerProbe",row);
        snprintf(row,sizeof(row),"selector b1260001 data %08x wf0 %d wf1 %d count %u strict %u ch %u",
                 data,wf0,wf1,elements,elements==1,o.ch);
    } else {
        snprintf(row,sizeof(row),"unavailable %s seq %u ch %u",reason,q.sequence,o.ch);
        setProperty("MtkIdlePowerProbe",row);
    }
    setProperty("MtkIdlePowerWire",row);
    q.pending=false;
}
