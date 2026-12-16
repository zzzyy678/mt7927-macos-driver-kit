// <wtl> project: mtkwlan | file: src/MtkWlan.hpp | author: watchthelight </wtl>
// MtkWlan: macOS driver for the MediaTek MT7925 Wi-Fi 7 PCIe card (14C3:7925) in the Legion 5 15IAX10.
// W1: PCI attach, BAR0 map, ownership handshake, chip ID. W2: WFDMA rings + MSI. W3: firmware download.
// W4: NIC capability (MAC), station interface, US channel domain, firmware scan.
// W5: open-system auth + association.
// W6: Ethernet front-end (en1): 802.11 data TX/RX, TX-free tokens, keepalive, rejoin (MtkNet.cpp).
// W8: HT/VHT association (WMM, HT/VHT caps, 20/40/80 MHz), firmware rate control.
// W9: block ack both ways: RX reorder (mt76 agg-rx.c port), TX ADDBA + firmware A-MPDU (MtkBa.cpp).
// 0.8.0 (W0): MtkWlan is now the core (IOService on the PCI device). The Ethernet front end is the child
// MtkWlanEth (MtkWlanEth.cpp), which reaches the core only through the C ops table in MtkCoreApi.h.
// 0.9.0 (W1/W2): scan and join are state machines driven from the tick, with a BSS cache (MtkScan.cpp,
// MtkJoin.cpp); a connection manager picks the network (the one asked for through the ops table v2 or the
// IOUserClient MtkWlanUserClient, else an allow-listed open one). WPA2-PSK (CCMP) runs in the core: MtkSupp.c (4-way
// and group handshake), MtkCrypto.c, and MtkSec.cpp (EAPOL in and out, key install from the tick, port control).
// Recovery keeps only 128 KB of kernel log, so every step publishes its result as a registry
// property (Mtk*), which recon.sh / wifi.sh capture with ioreg.

#ifndef MTKWLAN_HPP
#define MTKWLAN_HPP

#include <IOKit/IOService.h>
#include <IOKit/IOWorkLoop.h>
#include <IOKit/IOTimerEventSource.h>
#include <kern/thread_call.h>
#include <sys/kpi_mbuf.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOLocks.h>
#include <IOKit/pci/IOPCIDevice.h>
#include <libkern/OSByteOrder.h>
#include "MtkDma.hpp"
#include "MtkBw.hpp"
#include "MtkRxRate.hpp"
#include "MtkIe.hpp"
#include "MtkSixOperation.hpp"
#include "MtkSixSku.hpp"
#include "MtkSaeStation.hpp"
#include "MtkSixAssoc.hpp"
#include "MtkSaeKeys.h"
#include "MtkOwe.h"
#include "MtkSaeLink.hpp"
#include "MtkSixPower.hpp"
#include "MtkAuthAir.hpp"
#include "MtkSixRxPhases.hpp"
#include "MtkHe.hpp"
#include "MtkHeLadder.hpp"
#include "MtkLinkTx.hpp"
#include "MtkAttempt.hpp"
#include "MtkCoreApi.h"
#include "MtkSupp.h"
#include "MtkSuper.h"
#include "MtkRxWatch.h"
#include "MtkRoc.hpp"
#include "MtkIpHome.hpp"
#include "MtkBeaconPm.hpp"
#include "MtkAssociatedBeacon.hpp"
#include "MtkHomeRenew.hpp"
#include "MtkEarlyPark.hpp"
#include "MtkLeaseRefresh.hpp"
#include "MtkIoDiag.hpp"
#include "MtkSerFirst.hpp"
#include "MtkSerFault.hpp"
#include "MtkTxObserve.hpp"
#include "MtkGatewayEchoTx.hpp"
#include "MtkGatewayFreeReport.hpp"
#include "MtkUniReply.hpp"
#include "MtkLmacMib.hpp"
#include "MtkSixLmacDiag.hpp"
#include "MtkSaeHome.hpp"
#include "MtkHomeNoise.hpp"
#include "MtkFwLog.hpp"
#include "MtkBandIdleQuery.hpp"
#include "MtkFwLogBase.hpp"
#include "MtkFwLogConfig.hpp"
#include "MtkSramWindow.hpp"
#include "MtkCsiCapture.hpp"
#include "MtkIpiProbe.hpp"
#include "MtkFwLogHeader.hpp"
#include "MtkCnmTable.hpp"
#include "MtkSixCnm.hpp"
#include "MtkRxChain.hpp"
#include "MtkRxAmsdu.hpp"
#include "MtkScanCache.hpp"
#include "MtkRnrRevisit.hpp"
#include "MtkRxRescan.hpp"
#include "MtkSixScan.hpp"
#include "MtkMgmtRxCensus.hpp"
#include "MtkBaEventTrace.hpp"
#include "MtkBssAbsence.hpp"
#include "MtkScanWake.hpp"
#include "MtkTxAmsduGrant.hpp"
#include "MtkRxFcsTrace.hpp"
#include "MtkRxPeerPhy.hpp"
#include "MtkEhtAssociation.hpp"
#include "MtkNextAssocPhy.hpp"
#include "MtkEhtObserve.hpp"
#include "MtkBaNotice.hpp"
#include "MtkBaNoticeDispatch.hpp"
#include "MtkHotDiag.h"
#include "MtkRxFlight.hpp"

// One WFDMA ring (mt76_queue): descriptors plus one fixed buffer per slot
struct MtkRing {
    MtkDmaMem desc, bufs;
    uint32_t regs = 0;      // BAR offset of {desc_base, ring_size, cpu_idx, dma_idx}
    uint32_t bufSize = 0;
    uint16_t n = 0, head = 0, tail = 0;
    bool rx = false;
    // Host consumption counters survive ringReset; equal sampled DMA indices alone can hide a full ring lap.
    uint64_t pollCalls = 0, pollEmpty = 0, pollReady = 0, released = 0;
};

// One RX block-ack session (mt76_rx_tid): reorder buffer of Ethernet frames indexed by sequence number
//
// 0.13.2d53 note on the block-ack window (the "mtkba256" question). 64 is a legal 802.11 window: the
// ADDBA parameter set encodes it in 10 bits (1..64 for HT/VHT, power of two, MtkBa.cpp rounds down), and
// every buffer below is sized by this constant, so 64 is what this driver really implements. 256 is the
// 802.11ax upper bound (HE extends the window to 256), and reaching it is not a one-line change: the
// reorder arrays in MtkRxTid are [MTK_BA_WIN], rxTid[] is embedded in MtkWlan, and MtkBa.cpp clamps the
// peer's window and programs MTK_BA_WIN into baParam. Doing it needs (1) the arrays and the frame index
// (seqno % size) to take a runtime size, (2) the ADDBA clamp in MtkBa.cpp to accept 256 only when the
// peer's HE capability allows it, and (3) a boot-arg parse, which lives in MtkWlan.cpp. None of those
// files are touched here, so this constant stays 64 and only the upper bound is named for the follow-up.
constexpr uint16_t MTK_TX_RING_SLOTS = 1024; // Per-token metadata and the DMA ring share this capacity.
static_assert(MtkSaeM4Tx::base >= MTK_TX_RING_SLOTS && MtkSaeM4Tx::base + MtkSaeM4Tx::count <= 8192, "MT7925 TX token range");
constexpr uint16_t MTK_BA_WIN = 64;
constexpr uint16_t MTK_BA_WIN_HE_MAX = 256;
struct MtkRxTid {
    bool active, started, hasDialog, acceptsAmsdu;
    uint8_t dialog;
    uint16_t timeout;
    uint16_t head, size, nframes;
    mbuf_t buf[MTK_BA_WIN];
    uint32_t at[MTK_BA_WIN];
    uint16_t seq[MTK_BA_WIN];
    uint64_t pn[MTK_BA_WIN];                   // CCMP PN of the buffered frame, checked when it leaves the buffer
    int8_t pnSlot[MTK_BA_WIN];                 // replay counter it belongs to, -1 = none
};

// One BSS from beacons / probe responses (W1 cache)
// Bigger than MTK_SCAN_MAX: one scan in a dense area hears more than 48 BSSs (thanhnndev/ga403wm-hackintosh 4257353)
#define MTK_BSS_CACHE 128

struct MtkBss {
    MtkSixBeaconOrigin lastSixScanBeacon;
    uint8_t bssid[6];
    char ssid[33];
    uint8_t ssidLen, ch, rfBand;
    MtkHeIes sixHe; // retained even if a long beacon exceeds the public IE buffer
    MtkEhtPeer eht{};
    MtkSixOperation sixOperation;
    MtkSaeBeacon saeBeacon;
    MtkSixIeEvidence sixIe;
    uint32_t sixIeScan; // explicit scan that received this exact management frame
    int8_t rssi;                               // dBm from the P-RXV RCPI, -127 unknown
    uint8_t sec, akm, pairwise, group, flags;  // MtkUserApi.h MTK_SEC_* / MTK_AKM_* / MTK_CIPHER_* / MTK_BSS_*
    uint8_t dtimPeriod;                        // most recent valid beacon TIM on this channel, zero until seen
    uint8_t probe;                             // the last frame heard was a probe response (else a beacon)
    bool namedProbe;                          // a probe response addressed to this station in a named scan
    uint16_t cap, bcnInt, rsnCaps;
    uint32_t lastSeen;                         // ticks
    bool hasScanRnr;
    uint16_t rnrReturnBytes;
    bool rnrIntact, rnrSourceLost;
    uint32_t seenGen;                          // bssGen of the scan that last heard it
    uint16_t seen, ieLen;
    uint8_t ie[512];                           // information elements after the fixed fields (same cap as tgtIe)
};

class MtkWlan : public IOService {
    OSDeclareDefaultStructors(MtkWlan)

public:
    bool start(IOService *provider) override;
    void stop(IOService *provider) override;
    void free() override;
    // I-081: restart and power-off quiesce the chip so the next OS (or Recovery) finds it clean
    IOReturn setPowerState(unsigned long state, IOService *device) override;
    void systemWillShutdown(IOOptionBits specifier) override;

    // The core's work loop: the tick, RX and every front-end callback run on its gate
    IOWorkLoop *getWorkLoop() const override;
    // MTK_CORE_OPS_V1 hands out the ops table (MtkCoreApi.h); everything else goes to IOService
    using IOService::callPlatformFunction;
    IOReturn callPlatformFunction(const OSSymbol *functionName, bool waitForFunction, void *param1, void *param2,
                                  void *param3, void *param4) override;

    // MtkRegs.cpp: BAR0 access with the mt7925 bus address remapping (port of mt7925/pci.c)
    uint32_t rr(uint32_t reg);
    void wr(uint32_t reg, uint32_t val);
    uint32_t rmw(uint32_t reg, uint32_t mask, uint32_t val);
    bool pollMsec(uint32_t reg, uint32_t mask, uint32_t val, int timeoutMs, int tickMs);

private:
    uint32_t rawRead(uint32_t off);
    void rawWrite(uint32_t off, uint32_t val);
    uint32_t rawRmw(uint32_t off, uint32_t mask, uint32_t val);
    uint32_t regAddr(uint32_t addr);
    uint32_t mapL1(uint32_t addr);
    uint32_t mapL2(uint32_t addr);
    void remapRestore();

    int fwOwn();
    int drvOwn();

    // MtkFw.cpp: W2/W3
    int bringUp();
    int hwStart();
    bool pciFlr();
    void disableAspm();
    static void bringUpThread(void *arg);
    void bringUpThreadBody();
    bool deferNativePublication();
    void publishNativeProvider(const char *reason);
    static void nativePublicationExpired(OSObject *owner, IOTimerEventSource *);
    void quiesce(const char *why);
    int reload(const char *why);
    int ringAlloc(MtkRing &r, bool rx, uint16_t idx, uint16_t n, uint32_t bufSize);
    void ringReset(MtkRing &r);
    void ringFree(MtkRing &r) { r.desc.free(); r.bufs.free(); }
    volatile uint32_t *desc(MtkRing &r, uint16_t i) { return (volatile uint32_t *)(r.desc.va + i * 16); }
    void rxArm(MtkRing &r);
    int txSend(MtkRing &r, const void *data, uint32_t len, bool waitForFetch = true);
    const uint8_t *rxPoll(MtkRing &r, uint32_t *len);
    void rxRelease(MtkRing &r);
    void setupInterrupt();
    static void interruptHandler(OSObject *owner, void *ref, IOService *nub, int source);
    uint8_t nextSeq();
    int mcuCmd(uint8_t cid, const void *payload, uint32_t plen);
    int mcuQuery(uint8_t cid, const void *payload, uint32_t plen);
    int mcuRegWrite(uint32_t addr, uint32_t val);
    int mcuExtCmd(uint8_t cid, uint8_t extCid, const void *payload, uint32_t plen);   // d304   // d302: MCU REG_WRITE (cid 0xC0/ext 0xED)   // d293: MCU_Q_QUERY form
    void pseBarrier();                                             // d293: PSE buffer barrier (Linux 14a7ba034f)
    int mcuWait(uint8_t cid, uint8_t seq);
    int sendScatter(const uint8_t *data, uint32_t len);
    int initDownload(uint32_t addr, uint32_t len, uint32_t mode);
    int patchSem(bool get);
    void fwDownGate();                      // d277/d278: Linux MCU-ready gate before ROM download
    int loadPatch();
    int loadRam();

    // MtkScan.cpp: W4, and the W1 scan machine + BSS cache
    // soft: a timeout is a recorded result, not a dead firmware (used by the optional MT7927 DBDC/band commands, so a
    // chip that rejects one of them keeps the 2.4 GHz path working instead of stopping every later command)
    int uniCmd(uint8_t cid, const void *payload, uint32_t plen, bool query, uint8_t *ev, uint32_t evMax, uint32_t *evLen,
               int timeoutMs = 3000, bool soft = false, bool wallDeadline = false);
    void pollRx();
    void mtkParseFrame(const uint8_t *p, uint32_t len);
    int hwInit(bool keepMac = false);
    int devInfo(bool enable, int *devOut = nullptr, int *bssOut = nullptr);
    int finishW4Control(int firstDev, int firstBss, int firstDbdc, bool healthy);
    int devInfoSend(bool enable, uint8_t band, uint8_t idx = 0);   // DEV_INFO_UPDATE, explicit band + vif slot
    struct BssBasicReply {
        uint8_t packet[52];                      // UNI RESULT header and complete status body
        uint32_t length;
    };
    int bssBasicSend(bool enable, uint8_t band, uint8_t idx = 0, BssBasicReply *reply = nullptr);
    int awdlVif(bool enable);       // d37: the 2.4 GHz AWDL vif (idx 1, band 0)
    int dbdcStage(bool enable);                     // MT7927: MCU_UNI_CMD(SET_DBDC_PARMS) 0x28 / UNI_MBMC_SETTING
    bool mt7927Band(uint8_t band);                  // MT7927: re-register the vif on another hardware band
    uint8_t bandAuto() const { return (isMt7927 && dbdcOn) ? devBand : 0xff; }
    // MT7927 DBDC band index of an 802.11 channel: 0 = 2.4 GHz, 1 = 5 GHz (mt7927_band_idx). The join path, the ROC
    // request and the TX descriptor band all use this one function, so they cannot drift apart.
    static uint8_t bandOfCh(uint8_t ch) { return ch > 14 ? 1 : 0; }
    uint8_t txBand() const { return (isMt7927 && dbdcOn && devBand == 1) ? 1 : 0; }   // TXD1.TGID
    bool connectedSixScan() const;
    bool smallScanOnSix(uint64_t now) const;
    bool twoHomeForSixGroup() const;
    // Bounded 2.4 GHz-only passive subset queued from a 6 GHz associated home
    // (MtkPartialSubset): live reason, layered blocker, observable state and a
    // normal-failure end. Every request of that class gets a real ticket.
    void subsetFillReasons(MtkPartialSubset::Reasons &r, uint64_t now) const;
    const char *subsetWaitReason(uint64_t now) const;
    const char *subsetAdmissionReason(uint64_t now) const;
    MtkPartialSubset::Blocker subsetWaitBlocker(bool owned, uint64_t now) const;
    void publishPartialSubsetLine(uint64_t ticket, const char *state, const char *reason,
                                  unsigned two, uint64_t since);
    void publishPartialSubset(const char *state, const char *reason);
    void failQueuedSubset(const char *state);
    // Recovery/renewal preemption: end a waiting 2.4 GHz subset with its
    // normal failure before the recovery reuses the partial slot or the home
    // grant epoch changes. Returns true when a subset ticket was ended.
    bool endQueuedSubsetForRecovery();
    bool namedQueueRecoverable(uint64_t now) const;
    bool recoveryQueueBlocked(uint64_t now) const;
    bool endQueuedNamedForRecovery(uint64_t now);
    bool idleForPassiveScan() const;
    bool fiveHomeForPartialScan(bool allowRecentKeyTx = false) const;
    bool retainFiveForPartialScan(uint64_t now) const;
    int cancelFirmwareScan(uint8_t seq);
    int yieldHomeForPartialScan();
    void returnHomeAfterPartialScan(bool covered);
    void failRecoveryScanReturn();
    int scanStart(bool recovery = false);
    void scanService();
    void bssAge();
    void bssNote(const uint8_t *frame, uint32_t len, const char *ssid, uint8_t ssidLen, uint8_t ch, int8_t rssi, uint8_t dtimPeriod, uint8_t rfBand,
                 const MtkHeIes &sixHe, const MtkSixOperation &sixOperation, bool sourceFrame);
    bool completeDiscoveryRx() const {
        return MtkDispatchTrace::isData(dispatchTrace.current.source) ||
               (dispatchTrace.current.source == MtkDispatchTrace::MCU && (rxCtrl & (1u << 30)));
    }
    void bssNoteFrame(const uint8_t *f, uint32_t flen, int8_t rssi, uint8_t encodedChannel, bool rxdBoundary = true);
    bool canReadHomeBeacon() const {
        return workLoop && workLoop->inGate() && !quiesced && joinState == 5 && ifEnabled &&
               linkUp && portOpen && !disconnectPending && !switchPending && !deauthPending &&
               !fwDead && !reloadInProgress;
    }
    static void bssParseSec(MtkBss &b);
    static int8_t rxRssi(const uint8_t *p, uint32_t len, uint32_t rxd1);
    static bool rxPrxv(const uint8_t *p, uint32_t len, uint32_t rxd1, uint32_t *w0, uint32_t *w2);
    void notePeerIpWidth(const uint8_t *p, uint32_t len, uint32_t rxd1, const uint8_t *etherType, uint32_t bytes);
    void rxNoteRate(const uint8_t *p, uint32_t len, uint32_t rxd1);
    uint32_t rxFrameOffset(uint32_t rxd1, uint32_t rxd2) const;
    int bssScore(const MtkBss &b) const;
    bool bssJoinable(const MtkBss &b, bool withKey) const;
    void publishScan();
    void noteRocGrant(const uint8_t *p, uint32_t len);
    void noteEvent(const uint8_t *p, uint32_t len, uint8_t source);
    uint32_t rxObservationCapacity(uint8_t source) const {
        if (source == MtkDispatchTrace::DATA) return rxData.bufSize;
        if (source == MtkDispatchTrace::DATA1) return rxData1.bufSize;
        return source == MtkDispatchTrace::MCU ? rxMcu.bufSize : 0;
    }
    void macInitBand(int band);
    void dispatchRx(const uint8_t *p, uint32_t len, uint8_t source = MtkDispatchTrace::UNKNOWN);
    static uint64_t ioNowMs();
    void publishIoDiag();

    // MtkJoin.cpp: W5, and the W1 join machine + connection manager
    bool fiveSaeAssocComeback() const;
    void noteMgmt(const uint8_t *p, uint32_t len);
    bool txMgmt(const uint8_t *frame, uint32_t len, uint8_t subtype, uint8_t qIdx = 0x10, uint8_t tid = 0);
    void sampleAuthQueues(bool received);
    // 0.13.2d28: a 24-byte Null data frame (ToDS, PM bit as asked) to the AP we are associated with. Same ring as the
    // data path, it only submits and returns; the TX-free comes back with the other data frames. 0 = submitted.
    int txNullData(bool pmBit, uint8_t txClass = 2);
    void parseAp();
    int bssInfo(bool enable);
    int setChannelContext(bool preJoin = false, bool sixPreAuth = false);   // d334: preJoin uses apHt in place of htActive
    int edca();
    int staRec(uint8_t state, bool newly, uint16_t aid);
    int staBa(uint8_t tid, uint16_t ssn, uint16_t win, bool tx, bool enable);
    int staKey(bool pairwise, uint8_t keyId, const uint8_t *key, uint8_t keyLen, bool add);
    int staRemove();
    void mgmtHeader(uint8_t *f, uint8_t fc0);
    void sendAuth();
    void resetSae();
    bool noteSaeMgmt(const uint8_t *p, uint32_t len);
    void sendSae(mtk_sae_step action);
    void serviceSae();
    void sendAssoc();
    bool joinStart(int bssIdx);
    void joinService();
    void joinFail(uint32_t result);
    void joinFail(uint32_t result, const char *field, int rc);
    void joinUp();
    void joinTeardown(uint16_t deauthReason);
    void cmService();
    int cmPick();
    int cmPickOpen();
    int cmPickSaved(int *net);
    void cmResult(uint32_t result, const uint8_t *peer = nullptr);
    int coreScan(bool native = false, bool repeatedWildcard = false);
    MtkScanCache scanCache;
    MtkRnrRevisit rnrRevisit;
    uint64_t scanPhysicalStartMs = 0;
    void restoreScanHome();
    MtkSixScan sixScan;
    struct {
        MtkScanScope scope{};
        uint64_t grant = 0, cancelAt = 0, survey = 0;
        uint64_t returnGrant = 0, returnUntil = 0;
        uint32_t firmware = 0, attempt = 0, keyInstalls = 0;
        int scanResult = 0, returnResult = 0;
        uint8_t token = 0, returnToken = 0, nextPsc = 0;
        bool released = false;
    } sixScanRetainedHome;
    uint64_t sixScanHomeEpoch = 0;
    MtkScanScope sixScanHomeScope{};
    uint32_t sixScanHomeFw = 0, sixScanHomeAttempt = 0;
    uint8_t sixScanHomeToken = 0;
    bool sameSixScanHome() const;
    uint8_t menuRnrChannel(uint64_t now, uint64_t allowed, uint8_t peer[6]) const;
    bool menuScanTail();
    bool menuScanCurrent() const;
    bool retainedFiveScanTail();
    bool retainedFiveScanAllowed(uint64_t now, bool needsNextToken = true) const;
    bool retainedFiveScanCurrent(uint64_t now) const;
    bool sameRetainedFiveLink() const;
    bool sameTwoHomeSurvey() const;
    bool twoHomeSurveyTail();
    void completeRetainedFiveScan(bool sameHome);
    bool serviceRetainedFiveReturn();
    void completeSupplementalScan(bool sameHome);
    int writeDomain(uint64_t mask6, bool strict, const char *region = nullptr, bool *acknowledged = nullptr);
    bool serviceSixScan();
    void finishSixScan(int rc);
    void publishSixAdmission(unsigned peer);
    void publishSixRnr();
    bool observeSixDiscovery(const uint8_t *p, uint32_t n);
    uint64_t sixDiscoveryMask(uint32_t *flags = nullptr) const;
    bool currentSixRequest() const;
    int requestSixScan(uint32_t args);
    uint64_t scanHomeLeaseEpoch = 0;
    MtkLeaseRefresh leaseRefresh;
    void serviceLeaseRefresh();
    bool leaseRefreshCurrent() const;
    uint64_t leasePeerPackets() const;
    int yieldHomeForScan();
    int abortJoinGrant(uint8_t token, int timeoutMs);
    int releaseFiveScanGrant(int timeoutMs);
    void holdWorkChannel();
    MtkScanScope scanScope() const;
    void publishScanReceipt();
    void publishFirstHomeRx(uint8_t rxChannel, uint16_t etherType);
    unsigned physicalReceipt = 0;
    bool canReuseScan(uint64_t now, bool repeatedWildcard = false) const;
    void scanCacheService();
    void sampleScanBusy(uint64_t now);
    void scanNotify(unsigned count, int status, uint32_t bssCount);
    int coreJoin(const mtk_join_params *p, bool commitSixMenu = false);
    mtk_join_params pendingSixMenu{}; // Only explicit SAE SSID/BSSID. No password or PMK.
    uint32_t sixMenuEpoch = 0, sixMenuAttempt = 0;
    bool sixMenuMacHandoff = false; // This pending request's home was released solely to program a private MAC.
    bool fiveGhzHomeUp() const;
    bool sixMenuBusy() const;
    int coreDisconnect();
    int coreSetMac(const uint8_t m[6]);
    void coreStatus(mtk_status *out);
    uint32_t coreResults(mtk_scan_result *out, uint32_t max);
    // MtkSec.cpp: W2 WPA2-PSK glue
    void secReset();
    void secStart();
    bool secStartSae();
    void secSaeService();
    bool secSaeClearHardware();
    int writeStaKey(bool pairwise, uint8_t id, uint8_t cipher, const uint8_t *key, uint8_t len, bool add, const uint8_t *peer = nullptr);
    static int secSaeInstall(void *ctx, mtk_sae_key_kind kind, uint8_t id, const uint8_t *key, const uint8_t *rsc);
    bool secSaeMgmt(const uint8_t *f, uint32_t len, uint32_t rxd1, uint32_t rxd2, uint32_t rxd3,
                    bool decrypted, bool hasPn, uint64_t pn);
    bool secSaePeer(uint32_t d1, uint32_t d3, bool group) const;
    void secSaeQueryService();
    bool secSaeSendQuery(uint8_t action, uint16_t id);
    void secQueueEapol(const uint8_t *p, uint32_t len, bool protectedL2 = false);
    void secService();
    bool txEapol(const uint8_t *frame, uint32_t len, bool protect);
    bool secInstallService();
    bool pnAccept(int slot, uint64_t pn);
    static int secSendEapol(void *ctx, const uint8_t *f, size_t n, int protect);
    static int secInstallPtk(void *ctx, const uint8_t tk[16]);
    static int secInstallGtk(void *ctx, int keyid, const uint8_t *gtk, size_t gtklen, const uint8_t rsc[8]);
    static void secRandom(void *ctx, uint8_t *buf, size_t n);

    // MtkPower.cpp: CLC + per-rate TX power limits
    int readEeprom(uint32_t offset, uint8_t *val);
    int clcStage(const char *region);
    int ratePowerBand(bool is5g, int8_t halfDbm, const char *region);
    void noteSixPower(MtkSixOperation &op, const uint8_t *frame, unsigned len, bool beacon);
    int sixTargetPower(const MtkSixOperation &op) const;
    int prepareSixPower(int idx);
    bool sixRadioReady() const;
    bool ownsSixSkuGrant() const;
    int submitSixSku();
    int sixSkuOutcome(const char *why, int rc);
    int readHighBandPower(int &peak, MtkSixEhtPowerReadback *eht = nullptr, bool baselineOnly = false);
    int verifySixPower();
    bool sixPowerRadio1 = false, sixPowerVerified = false;
    uint64_t sixPowerAttempts = 0;
    bool sixPowerEhtVerified = false;
    MtkSixSku sixSku{};
    int16_t sixPowerLimit = -128;
    uint8_t sixPowerPeer[6] = {}, sixPowerCh = 0, sixPowerWidth = 0, sixPowerCenter = 0;
    uint32_t sixPowerDomain = 0;
    uint64_t sixPowerUntil = 0;
    int powerStage(bool afterDomain, const char *region);
    int capiPwrStage(const char *region);            // d248: Windows CAPI power-limit delivery
    int domainStage(const char *requested = nullptr);
    uint32_t domainChannels(uint8_t *ch, uint32_t *flags, uint32_t *n2, const char *region = nullptr);
    char country[3] = "US", countryWanted[3] = "US";   // 0.12.1: set_country, applied by the tick when no join runs
    bool countryPending = false, countryConfirmed = false;
    char bootCountry[3] = {}; // normalized once before the first firmware domain command
    bool selectedCountry() const { return bootCountry[0] || countryConfirmed; }
    bool appliedCountry() const {
        return countryEverApplied && !countryApplying && !countryNeedsWrite && !countryPending &&
               country[0] == countryWanted[0] && country[1] == countryWanted[1];
    }
    bool countryApplying = false, countryNeedsWrite = true, countryEverApplied = false;
    uint32_t countryGeneration = 0;
    uint64_t countryRetryAt = 0;
    uint8_t countryInput[2] = {};
    bool countryInputSeen = false;
    void publishSixCountry();
    void countryService();
    int roc(bool acquire, bool renewHome = false, bool exactAck = false);
    // v6: the AWDL window request. Same 28-byte command as roc(true) but with the channel, the hold and the request type
    // supplied by the caller, and it does not wait for the MCU ack. roc(true)/roc(false) are untouched.
    int awdlRoc(uint8_t channel, uint32_t durationMs, uint8_t reqType);
    void hwPrep();
    uint8_t *assocIes(uint8_t *p, bool ht, bool &ehtOffered);

public:
    // the user client (MtkUserClient.cpp) runs these on the gate through runAction
    static IOReturn gatedUserCall(OSObject *owner, void *selector, void *in, void *out, void *outSize);
    bool userClientAllowed() const { return workLoop != nullptr && timer != nullptr; }
private:

    // MtkNet.cpp: W6 data path and the front-end side of the ops table
    static const mtk_core_ops kOps;
    static const mtk_core_ops_v2 kOpsV2;
    static const mtk_core_ops_v3 kOpsV3;
    static const mtk_core_ops_v4 kOpsV4;
    static const mtk_core_ops_v5 kOpsV5;
    static const mtk_core_ops_v6 kOpsV6;
    static const mtk_core_ops_v7 kOpsV7;
    static int opScanV7(void *core);
    static int opPartialSubmit(void *, const mtk_scan_channel_set *, uint64_t *);
    static int opQueuedActiveSubmit(void *, const mtk_scan_channel_set *, uint64_t *);
    static int opSixHomeScanSubmit(void *, uint64_t, uint64_t *);
    static int opPassiveSubmit(void *, const mtk_scan_channel_set *, uint64_t *);
    static int opRestrictedSubmit(void *, const mtk_scan_channel_set *, uint64_t *);
    static int opNamedScanSubmit(void *, const mtk_named_scan_request *, uint64_t *);
    static void opNamedScanAbandon(void *, uint64_t);
    static int submitSelected(void *, const mtk_scan_channel_set *, uint64_t *, MtkLegacyScanMode,
                              bool queuedOnly = false, uint64_t sixGroup = 0,
                              const mtk_named_scan_request *named = nullptr);
    static int opPartialResult(void *, uint64_t);
    static int opPartialBss(void *, uint64_t, uint32_t, mtk_bss_info *);
    void publishPhysicalReceipt();
    void finishPartialScan(int result);
    static int opRepeatScanV7(void *core);
    static int opRnrSource(void *core, const mtk_scan_channel_set *set, uint64_t ticket);
    static int opFreshScanV7(void *core);
    static int opSubsetBss(void *core, const mtk_scan_channel_set *set, uint32_t index, mtk_bss_info *out);
    static uint64_t opSubsetScanV7(void *core, const mtk_scan_channel_set *set, uint64_t receipt);
    static int opJoinMenuSae(void *core, const mtk_join_params *p, const uint8_t pt[64]);
    static int opGetRf3Channels(void *core, mtk_rf3_channels *out);
    static int opSetMac(void *core, const uint8_t mac[6]);
    static int opGetRateInfo(void *core, mtk_rate_info *out);
    static int opSetCountry(void *core, const char alpha2[2]);
    static int opAwdlRoc(void *core, uint8_t channel, uint32_t duration_ms, uint8_t req_type);
    static int opAwdlRocState(void *core, mtk_awdl_grant *out);
    static int opAwdlRocAbort(void *core);
    void rateInfo(mtk_rate_info *out) const;
    static int opSetMode(void *core, uint32_t mode, uint32_t flags);
    static int opGetBss(void *core, uint32_t index, mtk_bss_info *out);
    static int opGetChannels(void *core, uint8_t *list, uint32_t max, uint32_t *count);
    static int opTxBytes(void *core, const uint8_t *frame, uint32_t len);
    int coreGetBss(uint32_t index, mtk_bss_info *out, const MtkScanCache::Partial *partial = nullptr);
    uint32_t coreChannels(uint8_t *list, uint32_t max);
    int txFrame(const uint8_t *eh, uint32_t len, mbuf_t m, const uint8_t *bytes);
    int txEthernetBytes(const uint8_t *frame, uint32_t len);
    void frontEndService();
    static void feFallbackThread(void *owner, void *);
    static int opScan(void *core);
    static int opResults(void *core, mtk_scan_result *out, uint32_t max, uint32_t *count);
    static int opJoin(void *core, const mtk_join_params *p);
    static int opDisconnect(void *core);
    static int opStatus(void *core, mtk_status *out);
    static int opSetCallbacks(void *core, const mtk_fe_callbacks *cb);
    static IOReturn gatedSetCallbacks(OSObject *owner, void *cb, void *, void *, void *);
    static int opTx(void *core, mbuf_t m);
    static void opSetEnabled(void *core, int enabled);
    static int opGetMac(void *core, uint8_t mac[6]);
    static int opGetLinkInfo(void *core, mtk_link_info *out);
    int txEthernet(mbuf_t m);
    int startFrontEnd();
    bool txSlotReady(bool force);
    uint32_t effectiveTxInflightCap() const;
    void setTxInflightCap(bool ba, uint32_t value);
    bool txAmsduGrantSuppressEligible() const;
    void txRelease(uint16_t slot);
    void txSweep();
    int setFixRate(uint8_t type, uint8_t bw, uint8_t mcs, uint8_t nss);
    int chanSwitch();
    void txQueue(uint32_t flen, uint8_t qIdx, uint8_t ftype, uint8_t stype, uint8_t rate, bool mcast, bool status,
                 uint32_t hdrLen, uint8_t tid, bool protect, uint8_t txClass, uint16_t seq = 0xffff, bool allowAutoRate = false);
    void addbaDecline(const uint8_t *f, uint32_t flen);
    void txStatus(const uint8_t *p, uint32_t len);
    void txFree(const uint8_t *p, uint32_t len);
    void rxFrame(const uint8_t *p, uint32_t len);
    void rxBadNote(int cause, const uint8_t *p, uint32_t len);  // d250
    static void tickWatchThread(void *owner, void *);  // d254
    void publishHotDiag(); // tickWatchThread only; never called while holding the work-loop gate
    static void reloadThread(void *owner, void *);   // d265
    void deliver(const uint8_t *da, const uint8_t *sa, const uint8_t *typeAndPayload, uint32_t n, int tid = -1,
                 uint16_t seq = 0, int pnSlot = -1, uint64_t pn = 0);
    void inputQueue(mbuf_t m);
    void inputChecked(mbuf_t m, int pnSlot, uint64_t pn);
    // MtkBa.cpp: W9
    void baActionHeader(uint8_t *r, uint8_t action);
    void baAction(const uint8_t *f, uint32_t flen);
    void baQueue(const uint8_t *f, uint32_t flen);
    void baService();
    bool sixTxBaReady() const;
    void txBaRequest();
    void rxBaStart(uint8_t tid, uint16_t ssn, uint16_t size);
    void rxBaStop(uint8_t tid);
    void rxBaReleaseSlot(MtkRxTid &t, int idx);
    void rxBaReleaseFrames(MtkRxTid &t, uint16_t head);
    void rxBaReleaseHead(MtkRxTid &t);
    void rxBaReorder(uint8_t tid, uint16_t seqno, mbuf_t m, int pnSlot, uint64_t pn);
    void rxBaTimeouts();
    void rxBar(const uint8_t *f, uint32_t flen);
    void linkLost();
    void reportLink();
    void keepalive(bool status = false);
    void stallService();
    MtkRxRescan::Owner rxRescanOwner() const;
    const char *rxRescanLinkBlock() const;
    const char *rxRescanOwnerBlock(uint64_t now) const;
    bool startRxRescan(uint64_t now, const mtk_rxwatch *decision, bool missedBeacons = false);
    void serviceParkRestore();
    bool earlyParkDue();
    bool earlyParkStillOurs() const;
    bool parkReceiveResumed(bool firstGrant);
    bool servicePeerRxWatch(uint64_t now, bool eligible);
    bool serviceHeldHome(MtkHomeRenew::Demand demand = MtkHomeRenew::Main,
                         bool idlePlan = false, bool idleFollow = false);
    bool serviceHomeGrantExpiry(uint64_t now);
    void publishStall();
    void awdlPmTestService();
    static void timerFired(OSObject *owner, IOTimerEventSource *sender);
    void tick();
    bool lmacMibOwner(uint64_t now) const;
    bool stationFcsFilterWanted() const;
    void programRxFilters(bool dropFcs, bool force = false);
    void lmacMibService();
    void lmacPathSample(uint64_t now, bool owned);
    void noteLmacReply(const uint8_t *p, uint32_t len, uint8_t source);
    bool sixLmacDiagOwner(uint64_t now) const;
    void sixLmacDiagService(uint64_t now);
    MtkLmacMib lmacMib;
    MtkSixLmacDiag sixLmacDiag;
    MtkSaeHome::Pending fivePending;
    // Both triggers share one private primary visit per association.
    uint32_t fiveRxAttempt = 0;
    uint64_t fiveRxTicket = 0;
    bool startFiveRxSurvey(uint64_t now);
    MtkHomeNoise homeNoise;
    bool noiseOwner() const;
    bool sameNoiseHome() const;
    void noiseService();
    void finishNoiseWindow(const char *reason, uint64_t now, bool drain=false);
    void noteNoise(const uint8_t *p, uint32_t len, uint8_t source);
    static int opHomeNoise(void *core, const uint8_t *peer, uint32_t channel, int32_t *dbm);
    static bool opEhtLink(void *core, const uint8_t *peer);
    static uint64_t opAssociationPhy(void *core, const uint8_t *peer);
    static uint64_t ehtPeerKey(const uint8_t *peer);
    void publishW6();
    void publishAttempt();
    int netStage();
    void listInterrupts();
    void step(const char *state);
    void setNum(const char *key, uint64_t val, unsigned bits = 32);

    IOPCIDevice *pci = nullptr;
    IOMemoryMap *map = nullptr;
    volatile uint8_t *mmio = nullptr;
    uint32_t mmioLen = 0;
    uint32_t backupL1 = 0, backupL2 = 0;
    IOSimpleLock *remapLock = nullptr;
    bool fwLogHeaderStopped = false; // under remapLock
    void stopFwLogHeader();
    IOReturn sampleFwLogHeader();
    bool fwLogRingReadyLocked() const;
    IOReturn sampleFwRingData();
    uint32_t badAccess = 0;

    IOMapper *mapper = nullptr;
    MtkRing txData, txMcu, txFwdl, rxMcu, rxData, rxData1, rxTxDone;
    bool isMt7927 = false;   // MT7927/MT6639/0738: own firmware, ring indices and WFSYS reset
    // MT7927 dual-band (DBDC): 2.4 GHz lives on band 0, 5 GHz on band 1. devBand is the band the DEV_INFO/BSS records
    // currently carry; 0xff is the "auto" value every record used before DBDC (the firmware maps it to band 0), so the
    // 2.4 GHz path is unchanged until a 5 GHz target is actually joined.
    bool noDbdc = false;     // MtkDbdcEnable 0 in the plist or boot-arg mtknodbdc=1: keep the single-band firmware
    bool dbdcOn = false, dbdcRolledBack = false, dbdcRollbackWanted = false;
    uint8_t devBand = 0xff, rocBand = 0xff, dbdcFailScans = 0;
    uint32_t dbdcRc = 0, dbdcStatus = 0, bandSwitches = 0, uniCmdSoftFails = 0;
    uint32_t scanCh24 = 0, scanCh5 = 0;   // channels the last scan request carried per band
    int irqIndex = -1;
    volatile uint32_t irqCount = 0, irqLastStatus = 0;
    // d46 (issue112): MT_MCU_CMD handshake. The firmware raises bit 29 in the host status and puts its request in
    // MT_MCU_CMD; Linux answers it inside the same tasklet. irqMcuCmdCount counts those interrupts, irqMcuCmdOr is
    // the OR of everything the chip asked for, irqWakeRxCount counts the WAKE_RX_PCIE case specifically.
    volatile uint32_t irqMcuCmdCount = 0, irqMcuCmdOr = 0, irqWakeRxCount = 0;
    bool fNoWakeRx = false;                    // mtknoawakerx=1: do not advertise WAKE_RX_PCIE (A/B control)
    // d47 (issue112 candidate 1): every ownership handover, so a stall can be blamed on -- or cleared of -- CLR_OWN.
    uint32_t fwOwnCount = 0, drvOwnCount = 0;
    uint32_t rxEvents = 0, rxUnmatched = 0, fwBytes = 0;
    uint8_t mcuSeq = 0;

    uint8_t mac[6] = {};
    uint32_t macChanges = 0;                   // station address changes applied through set_mac (MtkMacChanges)
    bool scanDone = false;
    uint32_t rxFrames = 0, rxBeacons = 0, rxOther = 0, rxBadChannel = 0;
    // P-RXV receive-rate accounting (MtkRxRate.hpp). These are the only evidence that HE frames really arrive.
    uint32_t rxRateSeen = 0, rxHeFrames = 0, rxHeBadMcs = 0;
    uint8_t rxRateMode = 0, rxRateMcs = 0, rxRateNss = 0, rxRateBw = 0, rxRateGi = 0;
    uint8_t rxHeMcsMax = 0, rxHeNssMax = 0, rxHeBwMax = 0;
    // 0.13.2d31 (BUG2): events taken off ring 7 (MT7927 RXQ_DATA2, Linux MT_RXQ_MCU_WA "for tx done"). The ring is now
    // allocated and drained like Linux allocates it; the events are recycled, not interpreted, so the data path is
    // unchanged. MtkW4RxDone shows whether anything actually lands there on this chip.
    uint32_t rxTxDoneEvents = 0;
    // mtkrx7=0 keeps the pre-d31 behaviour (no ring 7 buffers at all) for an A/B on the same machine
    bool rxTxDoneOn = true, rxData1On = true;
    uint32_t irqRx5Count = 0, irqRx5AtJoin = 0;

    // W1 scan machine and BSS cache
    MtkBss bss[MTK_BSS_CACHE];
    int nBss = 0;
    uint32_t bssGen = 0;                       // bumped per scan, see MtkBss::seenGen
    bool scanRunning = false, scanWanted = false, scanEverDone = false;
    uint32_t scanStartedAt = 0, scanDoneAt = 0, scanFinishedAt = 0, scans = 0, scanFails = 0;
    // d69 (issue112): retry state for a scan whose UNI_SCAN_REQ failed. scanRetryAt is a tick deadline, scanRetryMs is
    // the exponential backoff (reset on success), scanRetryDeferred counts the scans that were kept pending instead of
    // being dropped. Without this a single -12/-13 consumed scanWanted and nothing scanned until the next user action.
    uint32_t scanRetryAt = 0, scanRetryMs = 100, scanRetryDeferred = 0;
    bool scanRetryOn = true;     // mtkscanretry=0 restores the pre-d70 'drop the request on failure' behaviour
    uint8_t scanSeq = 0;
    bool userScanPending = false;              // a userspace scan: the auto-open fallback waits for its outcome
    uint32_t userScanDoneAt = 0, firstScanDoneAt = 0;
    // firmware command health: uniCmd never runs inside the RX path, and a dead firmware stops the machines
    // d77: cumulative -13 rejects do NOT prove one continuously held dispatch. Track balanced entries/exits,
    // source/stage at rejection and monotonic elapsed time. This is instrumentation, not a concurrency fix.
    MtkDispatchTrace dispatchTrace;
    MtkCmdTrace cmdTrace;
    MtkCnmTable cnmTable;
    MtkSixCnm sixCnm;
    bool waitForSixCnm();
    MtkUniReplyTrace uniReplyTrace;             // typed RESULT status, separate from compatible payload replies
    uint64_t dispatchStuck = 0;
    bool fwDead = false;
    uint32_t uniCmdInDispatch = 0, uniCmdTimeouts = 0, uniCmdFails = 0;
    volatile uint32_t irqStatusOr = 0;
    uint32_t evCount[256] = {};
    uint32_t evShort = 0, evDumps = 0;

    // W5 target BSS and join state (copied from the BSS cache by joinStart)
    char tgtSsid[33] = {};
    uint8_t tgtSsidLen = 0;
    bool tgtFound = false;
    uint8_t tgtBssid[6] = {}, tgtCh = 0, tgtRfBand = 0;
    MtkSaeCredentials saeCredentials;
    MtkSaeBeacon saeBeacon;
    mtk_sae_auth saeAuth{};
    mtk_sae_key_session saeKeys{};
    MtkSaeM4Tx saeM4;
    MtkSaeQuery saeQuery;
    uint64_t saeM4QueuedMs = 0, saeMgmtPn = 0, saeRekeyStartedMs = 0;
    bool saeProgramming = false;
    uint8_t saeHwPeer[6]{};
    uint8_t saeHwTouched = 0;  // bits for the AP and BMC records, kept until firmware confirms removal
    MtkSaeRx saeRx;
    MtkAssocComeback assocComeback{};
    uint32_t saeEpoch = 0, saeAttempt = 0, saeUntil = 0, saeLastTx = 0;
    bool wantOwe=false, oweStarted=false, oweReplyValid=false, oweReplyHasId=false, oweKeysReady=false;
    mtk_owe oweExchange{};
    uint8_t oweReplyDh[37]{}, oweReplyId[16]{}, owePmk[32]{}, owePmkid[16]{};
    bool wantSae = false, saeConfirmQueued = false;
    uint8_t sixStationRsn[64] = {}, sixStationRsnLen = 0;
    bool tgtRsn = false;                       // WPA2-PSK target (else open)
    uint8_t tgtGroup = 4;                      // its group cipher suite type
    uint8_t tgtRsnIe[258];                     // its RSN element (beacon), for the message 3 check
    uint16_t tgtRsnIeLen = 0;
    int8_t tgtRssi = -127;
    uint16_t tgtBcnInt = 0, tgtCap = 0;
    uint8_t tgtDtimPeriod = 0;
    MtkBeaconPm beaconPm;
    bool beaconPmReady() const;
    void serviceBeaconPm();
    uint8_t tgtIe[512];
    uint32_t tgtIeLen = 0;
    uint8_t apSupp = 0, apBasic = 0;
    uint8_t wantFc = 0;
    uint8_t mgmt[512];
    MtkIeFields assocPeer;                    // parsed before clipping the diagnostic copy
    void applyAssocPeer();
    uint32_t mgmtLen = 0;
    bool joinRocPending = false;         // Armed before uniCmd, which can dispatch the grant itself.
    volatile bool rocGrant = false;      // A completion for the outstanding infrastructure request.
    volatile uint32_t rocGrantsSeen = 0;   // every grant event ever decoded (diagnostics only)
    // v6: what the grant TLV said, decoded in noteEvent(). The join machine only needs rocTok/rocStatus, an AWDL window
    // scheduler cannot work without the granted channel, the request type and the granted hold.
    volatile uint8_t rocChannel = 0;        // grant TLV +7
    volatile uint8_t rocReqType = 0xff;     // grant TLV +13
    volatile uint32_t rocDurationMs = 0;    // grant TLV +16 (milliseconds)
    volatile bool rocMalformed = false;     // event 0x27 arrived but the TLV was not tag 0 / len 20
    uint8_t rocStatus = 0xff, rocTok = 0; // rocTok is the allocation sequence; only requests advance it.
    // 0.13.2d31 (BUG3): the grant TLV carries dbdcband at +14 (mt7925_roc_grant_tlv; Linux writes it back into
    // mvif->band_idx, mt7925_mcu.c:355). Published only: applying it would move the live DEV_INFO band from the RX path.
    volatile uint8_t rocGrantDd = 0xff;     // grant TLV +14: the band the firmware actually granted
    // 0.13.2d31 (BUG1): one ROC at a time. Linux refuses a second set_roc while MT76_STATE_ROC is set
    // (mt7925/main.c:641) and always aborts with the outstanding token; we used to leave the join ROC parked, so an
    // AWDL window's acquire arrived while another ROC was still granted. Counters are the on-machine evidence.
    uint32_t rocAcqCount = 0;               // every UNI_ROC_ACQUIRE we issued
    uint32_t rocAcqBusy = 0;                // acquires issued while rocHeld was still true
    uint32_t rocAbortCount = 0;             // every UNI_ROC_ABORT we issued
    // d35: the AWDL window path is the only caller that must not be read as a heartbeat, so its three
    // sub-steps are counted separately. Without this, "the window never opened" cannot be attributed:
    // a failed PM notice, a failed abort and a rejected acquire all look like the same -12 at the front end.
    bool awdlVifOn = false;
    int32_t awdlVifRc = 0;
    uint32_t awdlRocTries = 0;
    uint32_t awdlRocBusy = 0;      // d38: refused locally because a scan was in flight
    // d40: radio reservation. Our own background scan owns the radio nearly all the time (d39 measured 841 of
    // 852 window requests refused because a scan was in flight), and a scan that starts one tick after the
    // previous one finished will also kill a ROC that did get through. While a window is being asked for, the
    // scan machine must not START a new scan; a running one is waited out rather than aborted, because we have
    // no verified abort primitive and killing a scan mid-flight would lose its results.
    volatile uint64_t awdlRadioUntil = 0;    // ticks until which the scan machine holds off starting
    volatile uint64_t awdlRadioSince = 0;    // when the current continuous hold began (0 = not holding)
    uint32_t awdlScanYields = 0;             // scans not started because a window wanted the radio
    uint32_t awdlScanForced = 0;             // scans let through to keep the BSS cache fresh anyway
    // d42: the AWDL window's own ROC is tracked separately from the join park (rocHeld). Left un-aborted, a live
    // window makes every later request time out even with the radio free.
    bool awdlRocHeld = false;
    bool awdlRocGranted = false;   // d44: the last acquire produced a real window (grant event carried our token)
    uint8_t awdlRocTok = 0, awdlRocBss = 0;  // owner of the last AWDL acquire, retained for abort
    int32_t awdlRocAbortRc = 0;
    uint32_t awdlRocAborts = 0;
    uint32_t awdlPmFails = 0;
    int32_t awdlPmRc = 0;
    int32_t awdlAbortRc = 0;
    int32_t awdlRocRc = 0;
    bool rocForceAbort = false;             // boot-arg mtkrocforceabort=1: abort before every acquire (control run)
    bool rocAutoDd = false;                 // boot-arg mtkrocautodd=1: join ROC sends dbdcband 0xff like Linux (control)
    uint32_t rocJoinMs = 600000;            // boot-arg mtkrocjoinms=<ms>: join ROC dwell (d31 kept the 0.13.2 value)
    // 0.13.2d28: the null-data PM handshake around an AWDL ROC window. awdlPmAsleep is one flag for the whole chip:
    // awdlRoc (MtkJoin.cpp) sets it after PM=1, opAwdlRocAbort (MtkNet.cpp) clears it after PM=0, so it is a static
    // member rather than a file-local static. It is not part of any ops struct: the v5 / v6 ABI is unchanged.
    static bool awdlPmAsleep;                  // the AP was told PM=1 and has not been told PM=0 yet
    bool awdlPmOn = true;                      // boot-arg mtkawdlpm=0: plain ROC, the d26 behaviour (control)
    // 0.13.2d29: one-shot PM-only self-test (boot-arg mtkawdlpmtest=1). It never touches ROC; it exists so an
    // on-machine run can separate "the Null frame never left the ring" from "the ROC command killed the firmware".
    bool awdlPmTestOn = false;
    uint8_t awdlPmTestState = 0;               // 0 = armed, 1 = PM=1 sent, 2 = finished (no further action)
    uint32_t awdlPmTestAt = 0;                 // tick when PM=1 was accepted
    bool linkUp = false;                       // associated (802.11)
    bool portOpen = false;                     // data allowed: open network, or WPA2 keys installed
    bool joinedOnce = false;
    uint16_t aid = 0;

    // W1 join machine: 0 idle, 1 ROC, 2 auth, 3 assoc, 4 4-way handshake, 5 up
    uint8_t joinState = 0;
    uint8_t joinTries = 0;
    bool joinHtPass = false, rocHeld = false;
    uint32_t joinDeadline = 0, joinPhaseEnd = 0;
    bool rocKeep = true;   // mtk5groc=0 disables the 5 GHz ROC keep-alive
    uint32_t lastRocArm = 0, rocArms = 0, rx5g = 0, rx24g = 0;
    uint8_t rocParkBw = 0, rocParkCenter = 0;
    bool firstParkRecorded = false;
    // d216: host-assigned 802.11 sequence numbers for data frames, so the originator BA window can
    // start at a sequence the driver actually knows (the card assigns sequences otherwise, and the
    // 1-in-64 TX status sample cannot recover them within a 64-frame window).
    bool txSeqOwn = false;
    bool txStatusSampleOnly = false;    // opt-in: omit HOST requests on unsampled payload data only
    bool txBaDirect = false;
    bool ipHomeEnabled = false, ipHomePending = false, ipHomeDone = false, ipHomeWide = false;
    uint64_t ipHomeEpoch = 0;
    uint32_t ipHomeLocal = 0;
    void noteIpHomeAddress(const uint8_t *frame, unsigned prefix, unsigned len);
    bool ipHomeEligible() const;
    uint8_t operatingBw() const;
    uint64_t ipHomeProgress = 0;   // [63:8] original JOIN generation, [7:0] stage
    void traceIpHome(MtkIpHomeStage stage);
    MtkIpHomeStage ipHomeGate() const;
    bool ownsIpHome() const;
    void serviceIpHome();
    void queryReleasedCnm(uint64_t owner);
    bool rocParkWide = false;
    bool homeRenewWide = false;  // Allow negotiated geometry only for a proven expired-home recovery.
    // d228: MT6639 BSS_RLM uses its own bandwidth encoding (20=0,40=2,80=3,160=6,320=7), not the
    // CMD_CBW encoding the ROC acquire uses. Linux only drives MT7925, so its RLM value is not authoritative here.
    bool rlm6639 = false;
    // d234: reproduce the Linux MT6639 RLM exactly: CMD_CBW bandwidth codes, sco forced to 0, no companion TLVs.
    bool rlmLinux = true;
    // d239: SET_DOMAIN_INFO per-band max bandwidth (Windows gen4m sends 5G=CONFIG_BW_20_40M(0), 6G=20_40_80M(2);
    // Linux/ours previously sent 3=up-to-160). The firmware caps operating bandwidth by this field.
    uint32_t dom5gBw = 0, dom6gBw = 2;
    bool capiPwrOn = false;
    bool parklessOn = false;
    bool assoc20Only = false;
    uint8_t txdEtoMode = 0;              // d346: 1 = TXD0[22:16] carries the Windows ETH_TYPE_OFFSET (23/25)
    uint8_t txd2Pad = 0;                 // d346: 1 = TXD2 bit10 HDR_PAD on QoS frames
    uint8_t txd3Rtc = 0;                 // d346: 1 = TXD3 REM_TX_COUNT 30 (Windows default), 0 = 15
    uint32_t rocWideCfgWord = 0;         // d344: when set, the wide re-arm writes this u32 at ROC TLV +0x10
    bool preRlmWide = false;            // d335: MtkPreRlmWide, send the negotiated width in the pre-association RLM
    bool dmashelOn = true;
    bool staBaOffloadOn = true;
    bool skuOn = true;
    bool pseOn = true;
    bool dmasBypass = false;
    bool chanSwitchOn = false;           // d316: send MCU_EXT_CMD(CHANNEL_SWITCH) with the negotiated width
    uint32_t joinTimeoutStreak = 0;      // d331: consecutive auth/assoc timeouts
    uint32_t joinReloads = 0;            // d331: firmware reloads triggered by the join watchdog
    uint32_t joinReloadAfter = 0;        // d332: MtkJoinReloadAfter (0 = off; the d331 reload hung one boot)
    bool heSuBfeeCapable = false;        // Capability of the currently running firmware.
    bool heNoOmi = MTK_HE_NO_OMI_DEFAULT;  // Explicit false advertises firmware OMI support for testing.
    bool heRuMap = false;                // d318: HE PHY0 RU-mapping bit only (no 160 MHz claim)
    bool heAdv160 = false;               // d315: advertise 160 MHz + RU mapping in the HE PHY caps
    bool heLadderAuto = false;
    bool txNoProtect = false;            // d313: send data frames unprotected (diagnostic)           // d310: auto-start the SPE fixed-rate ladder on join (was always on)
    bool txDumpMc = true;                // d312: the frame currently offered to txQueue came from a multicast DA
    unsigned txdDumpN = 0;               // d308: how many data-frame TXD dumps were captured
    bool txd2OwnMacMap = true;           // d307: MT_TXD2_OWN_MAC_MAP (BIT 8) for the 0x6639/MT7927 family             // d296: set DMASHDL bypass bit (Linux parity); default = Windows parity
    uint32_t psePleReads = 0;
    uint32_t psePleTick = 0;            // d296: PSE/PLE telemetry sample counter
    void winParitySnap();
    void winParityApply();
    bool winParityFix = false;            // d298: force the Windows-parity register values then read back
    uint32_t winParityApplies = 0;
    uint32_t parkRelDelayMs = 0;          // release delay after port authorization, zero keeps the join ROC
    uint8_t parkRelToken = 0;             // infrastructure request owning the scheduled release
    uint64_t parkRelAtMs = 0;             // monotonic uptime deadline, zero when no release is scheduled
    uint32_t parkReleases = 0;            // number of deferred releases
    uint32_t pseRc = 0;
    uint8_t txdPwr = 0x17;               // d291: TXD0[22:16] per-frame power (Windows default 0x17 = 23 dBm; mtktxdpwr=0 → 0)                  // d290: send Linux-style tag1 per-rate SKU (mtkSku=0 skips; Windows does not send it on MT6639)
    unsigned txDoneDumps = 0;
    MtkFwLog fwLog;
    char fwLogPhyRecord[96 + 2048]; // Receive-ring slot size plus observation metadata, off the kernel stack.
    unsigned txDoneDataN = 0, txDoneMgmtN = 0;   // d289: TX_DONE per class
    unsigned d289DataFirst = 0;
    bool d289DataDumped = false;           // d288: first four TX_DONE (0x2d) events dumped for offline TLV decode
    bool baAmpduOn = true;
    uint8_t dataQ = 1;                  // d287: data-frame Q_IDX (1 = AC_BE; 0 = the ALT/mgmt queue, plist MtkDataQ)               // d284: ucAmpduTx/Rx in the BA-offload TLV (plist MtkBaaAmpdu; no aggregation when false)          // d283: send the BA-offload/UAPSD STA_REC tags (false = minimal STA_REC)               // d282: program+enable DMASHDL (Windows parity); mtkdmashel=0 reverts              // d269: associate 20 MHz-only (the firmware never decodes wide PPDUs anyway)                 // d251: release the 5G join park post-association (RLM holds the channel)                  // d248: Windows CAPI power-limit delivery (additive to the Linux-style SKU limits)
    int8_t rcByFrame[24] = {};
    uint32_t rxBadCause[8] = {};
    MtkRxFcsTrace rxFcsTrace;
    MtkRxPeerPhy rxPeerPhy[2]; // FCS-good unicast IP and FCS-error records attributed to this AP
    MtkEhtObserve ehtObs;
    volatile uint32_t tickStageRaw = 0;
    volatile uint32_t reloadStageRaw = 0;      // d254: raw tick-phase marker (no IORegistry, read by the watchdog thread)
    MtkRxFlight rxFlight{};
    MtkHotDiag hotDiag; // atomic transport; no resets on reload, matching the source diagnostics
    thread_call_t tickWatchCall = nullptr;
    thread_call_t reloadCall = nullptr;     // d265: the chip bring-down/up runs off the gate
    volatile int reloadInProgress = 0;
    volatile int reloadResult = 0;
    volatile bool publishPending = false;   // d271: the tick defers its registry writes to the watchdog thread
    uint64_t reloadT0 = 0;
    char reloadWhyBuf[96] = {};
    char rxBadDump[8 * 64] = {};
    uint32_t rxBadDumpN = 0;
    uint8_t capiPwrLastCh = 0;
    uint32_t capiPwrLastLen = 0;
    // d242: the join ROC park dwell is 600 s (rocJoinMs), but rocHeld is never cleared and nothing re-arms the
    // park before the firmware silently expires it - the firmware then loses the only operating-channel context it
    // honours (the BSS RLM is dropped on MT6639, so the expired park = no channel at all = #112-style wedge).
    // Refresh the park every 300 s while the link is up: abort the old one and re-acquire, as the join path does.
    uint32_t parkLastAt = 0, parkRefreshes = 0;
    uint64_t parkWatchAt = 0;
    uint32_t parkWatchRx = 0, parkRestoreAttempts = 0, parkRestores = 0;
    int parkRestoreRc = 0;
    uint8_t parkRestoreToken = 0;
    bool parkWatching = false, parkAwaitRx = false, parkGrantSeen = false;
    // d240: describe the join ROC with the negotiated width pre-association (Windows does this from the
    // AIS channel request: ucRfBw = cnmGetBssMaxBw -> rlmGetVhtOpBwByBssOpBw, capped by the AP op width, with
    // dbdcband = BAND_AUTO). Our d217 20 MHz park is what leaves the firmware on a 20 MHz channel context.
    bool parkJoinWide = false;   // d225: widen the operating park to the negotiated width after association
    bool txSeqSnValid = false;  // d220: also set TXD3 SN_VALID (proved to break unicast; diagnostic only)   // d219: plist MtkBaDirect, program the originator record right after the request
    uint16_t txDataSeq = 0;   // d215: sticky record of the first join park request   // d211: width/centre for a post-join re-armed park
    uint32_t joins = 0, joinFailures = 0, lastResult = MTK_JOIN_OK, authTx = 0, assocTx = 0;
    // 0.12.2 diagnostics: one ioreg read localises a failed join. joinStart records the target and the band the vif
    // was moved to, roc() the request the firmware got, joinFail the MTK_JOIN_* code and the state it died in, and the
    // 4-way handshake keeps its own counters. Published as MtkW5Target / MtkW5Roc* / MtkW5Fail* / MtkW5Sec* (publishW6).
    uint8_t joinBand = 0xff;                    // hardware band of the last attempt (MT7927: 0 = 2.4 GHz, 1 = 5 GHz)
    uint8_t joinRocTok = 0, joinRocDd = 0xff;   // token of the last UNI_ROC_ACQUIRE and the dbdcband it carried
    MtkJoinParkGrant joinParkGrant;
    MtkHomeRenew homeRenew;
    MtkEarlyPark earlyPark;
    uint32_t joinRocRc = 0xffffffff;            // its return code (-12 no answer, -13 issued from the RX path)
    uint8_t joinFailCh = 0, joinFailBand = 0xff, joinFailTries = 0;
    uint32_t joinFailCode = 0xffffffff, joinFailState = 0xff;   // MTK_JOIN_* and the joinState at the failure
    // #1103: the first 4-way handshake after the firmware starts times out (the firmware drops EAPOL message 2) and
    // the AP deauthenticates with reason 15; the immediate retry succeeds. secRetries counts the retries of one join.
    uint8_t secRetries = 0;
    uint32_t secRetryAt = 0;                    // tick of the last #1103 retry, so the budget can be refreshed
    uint32_t secTxM2 = 0, secTxM4 = 0, secM2Ack = 0, secM2Nack = 0;   // msg 2 / msg 4 sent, and msg 2's TX status
    uint32_t secM2Wait = 0;                     // 1 while the TX status of the last message 2 is still expected
    uint32_t lastHsReason = 0, lastHsState = 0; // deauth reason and join state of the last link loss
    // connection manager: the wanted network (ops v2 / user client) or an allow-listed open one
    bool wantActive = false, wantHasPmk = false, autoOpen = false;
    uint8_t wantSsid[32] = {}, wantSsidLen = 0, wantBssid[6] = {}, wantPmk[32] = {};
    char autoOpenSsids[4][33] = {};            // MtkAutoOpenSsids: exact SSIDs the fallback may join
    uint8_t nAutoOpenSsids = 0;
    struct AutoNet { uint8_t ssid[32]; uint8_t ssidLen; uint8_t pmk[32]; };
    AutoNet autoNets[4] = {};                  // MtkAutoNetworks: WPA2 networks the fallback may join, PMK only
    uint8_t nAutoNets = 0;
    bool autoAllowed() const { return nAutoOpenSsids + nAutoNets > 0; }
    uint32_t cmNextAt = 0, cmFails = 0, cmLastScanAt = 0, wantMissingSince = 0, cmRuns = 0, cmLastPickAt = 0, linkUpAt = 0;
    uint8_t cmLastBssid[6] = {};
    bool cmKick = false, switchPending = false, disconnectPending = false, rejoinPending = false;
    bool onFallback = false;                   // the current join is the open fallback, not the wanted network
    // the RX path only flags a deauth / disassoc; the tick tears the link down
    bool deauthPending = false;
    uint16_t deauthPendingReason = 0;
    bool deauthPendingObserved = false;         // true only when the flag came from a parsed deauth/disassoc frame
    // v2 front-end callbacks (the v1 table lives in fe)
    void (*feScanDone)(void *ctx, int status, uint32_t count) = nullptr;
    void (*feJoinResult)(void *ctx, int result, const uint8_t bssid[6]) = nullptr;

    // W2 WPA2-PSK
    mtk_supp supp = {};
    bool suppActive = false, ptkInstalled = false;
    uint8_t secCipher = 0;                     // BSS_INFO_SEC cipher: 0 open, 4 CCMP
    uint8_t gtkId = 0;
    // keys the supplicant handed over; installed from the tick once the last EAPOL frame has left (secInstallService)
    bool pendingTkSet = false, pendingGtkSet = false;
    uint8_t pendingTk[16] = {}, pendingGtk[32] = {}, pendingGtkLen = 0, pendingGtkId = 0, pendingGtkRsc[8] = {};
    int32_t eapolSlot = -1;                    // TX slot of the last EAPOL frame we sent, -1 = freed
    uint32_t eapolSentAt = 0, secInstalls = 0, secInstallFails = 0;
    // CCMP replay counters (mt76_check_ccmp_pn): 0-7 pairwise by TID, 8-15 group by TID; reset on key install
    uint64_t rxPn[16] = {};
    uint32_t rxPnReplays = 0;
    uint32_t rxNoPn = 0, rxIcvErr = 0, rxCipherMismatch = 0, rxUnprotDrop = 0, rxTransDrop = 0, rxPortDrop = 0,
             rxEapol = 0, txEapolCount = 0, txPortDrop = 0, eapolQDropped = 0;
    struct EapolEvt { uint16_t len; bool protectedL2; uint8_t f[MTK_EAPOL_MAX]; };
    EapolEvt eapolQ[4];
    uint8_t eapolQHead = 0, eapolQTail = 0;

    // W6 data path; the network interface belongs to the front end (fe, set through the ops table)
    IOWorkLoop *workLoop = nullptr;
    IOTimerEventSource *timer = nullptr;
    bool pmJoined = false, quiesced = false;   // power plane membership (systemWillShutdown), quiesce done once
    // attach recovery and the link supervisor (MtkSuper.c)
    uint32_t attachRecover = 0, attachFlr = 0, flrUnsupported = 0;
    mtk_super super = {};
    uint32_t stallReloadFails = 0, stallLastReloadMs = 0;
    // Optional MAIN RX host-consumption watchdog. See src/MtkRxWatch.h for the rules; disabled when
    // mtkrxwatch=0 (or a freeze time of 0) so a boot can always fall back to the old behaviour.
    mtk_rxwatch rxWatch = {};
    bool rxWatchOn = false;
    bool rxRescanOn = false;
    MtkRxRescan rxRescan;
    MtkRxRescan::EchoWatch rxEchoWatch;
    uint32_t rxEchoRequests = 0;
    uint64_t rxHomeBeaconMs = 0, rxBeaconLossMs = 0, rxBeaconLossTiming = 0;
    // Off-gate loss-recovery decision diagnostics (atomics; published by publishW6).
    uint64_t rxLossRecoveryMeta = 0, rxLossRecoveryBits = 0;
    // Last actual recovery action (requested/committed/failed); never overwritten by no-action ticks.
    uint64_t rxLastActionMeta = 0, rxLastActionBits = 0;
    uint32_t rxLastActionFailures = 0;
    MtkAssociatedBeacon associatedBeacon;
    const char *rxRescanBlock = nullptr;
    bool stallFreezeRx = false;                // debug (kMtkUcStallTest): ignore the Rx ring so the supervisor trips
    // d69 (issue112): the 5 GHz exclusion is now an A/B switch. mtkstall5g=1 lets the supervisor run on a 5 GHz link,
    // which is the only way to tell "the front end really does re-join on its own" from "the chip is wedged for the
    // rest of the boot". stall5gSkips counts how often the exclusion fired, so a boot with no MtkStall property still
    // shows whether the supervisor was skipped or simply never tripped.
    bool stall5g = false;
    uint32_t stall5gSkips = 0;
    IOService *frontEnd = nullptr;             // MtkWlanEth child, created by startFrontEnd()
    mtk_fe_callbacks fe = {};                  // all null while no front end is registered
    // 0.10.0: front-end selection (MtkFrontEnd / boot-arg mtkfe). With "native" the core publishes itself and waits for
    // MtkWlanNative to register; if it declines or stays away, the Ethernet front end starts (frontEndService)
    bool feNativeWanted = false, feDeclined = false, feFallbackDone = false, feClaimed = false;   // feClaimed: MTK_CORE_FE_CLAIM seen
    uint32_t feWantedAt = 0, feMode = MTK_FE_ETHERNET, feModeFlags = 0;
    thread_call_t feFallbackCall = nullptr;
    IOTimerEventSource *nativePublicationTimer = nullptr;
    bool nativePublicationPending = false;
    uint8_t nativeAttachRf3 = 0;
    bool ifEnabled = false, linkReported = false, rxQueued = false, txStalled = false;
    uint8_t dataRate = 0;                      // MtkDataRate: 0 = firmware rate control (HT/VHT), 18-25 = fixed legacy rate
    MtkRxChain dataRxChain, data1RxChain;
    MtkRxAmsduPartial amsduRx[2];
    uint32_t amsduIngress[2] = {}, rxAmsduRejects = 0, rxAmsduMpdus = 0, rxAmsduDelivered = 0;
    uint32_t rxAmsduLarge = 0, rxAmsduRaw = 0, rxAmsduPeakBytes = 0, rxAmsduPeakSubframes = 0;
    uint64_t rxAmsduGeneration = 0;
    uint32_t rxAmsduRejectBy[7] = {}, rxBaGeneration[8] = {};
    void resetRxAmsduKey(bool replacingPairwise = false);
    void rxAmsduPiece(const uint8_t *p, uint32_t len, const uint8_t *f, uint32_t flen, uint32_t hdr,
                      uint32_t rxd1, uint32_t rxd2, uint32_t rxd3, bool decrypted, bool hasPn, uint64_t pn);
    mbuf_t rxEtherPacket(const uint8_t *da, const uint8_t *sa, const uint8_t *typeAndPayload, uint32_t n);
    MtkMgmtRxCensus mgmtCensus{};
    MtkBaEventTrace baEventTrace{};
    MtkBssAbsence bssAbsence;
    MtkAuthAir authAir;
    MtkSixRxPhases sixRxPhases;
    MtkSerFirst serFirst;
    MtkSerFault serFault;
    void sampleSerFault(MtkSerFault::Point point,bool valid,uint64_t owner,uint64_t grant);
    bool serFirstArmedPublished=false, serFirstPublished=false; // only the diagnostic thread publishes
    void markSerStage(MtkSerFirst::Stage stage);
    void markSixRxPhase(MtkSixRxPhases::Phase phase);
    void publishSixRxPhases(const char *end);
    MtkScanWake scanWake;
    uint8_t scanWakePublished = 0;
    void publishScanWake();
    MtkTxAmsduGrant txAmsduGrant{};
    uint32_t baFwAddNotices = 0, baFwDelNotices = 0, baFwNoticeRejects = 0;
    uint16_t baLastNoticeSeqCtl = 0xffff, baLastNoticeWin = 0; uint8_t baLastNoticeTid = 0xff, baLastNoticeToken = 0xff;
    uint64_t mgmtCensusUntil = 0;
    uint32_t rxCtrl = 0;                       // DMA ctrl word of the last rxPoll
    uint32_t ticks = 0, lastTxTick = 0, rejoinAt = 0;
    bool txBusy[MTK_TX_RING_SLOTS] = {};                    // 0.11.2: Tx data ring 1024 (was 256)
    MtkGatewayEchoTx<MTK_TX_RING_SLOTS> gatewayEcho;
    MtkGatewayFreeReport gatewayFreeReport;
    uint32_t txBusyAt[MTK_TX_RING_SLOTS] = {};
    uint32_t txPackets = 0, txStall = 0, txDrop = 0, txRingFull = 0, txFreeEvents = 0, txFreed = 0,
             txFreeBadVer = 0, txLostFree = 0, txFailed = 0;
    uint32_t rxPackets = 0, rxBad = 0, rxPartial = 0, rxTrans = 0, rxNonSnap = 0, rxProtected = 0,
             rxOwn = 0, rxDropped = 0;
    uint32_t deauths = 0, lastDeauth = 0, rejoins = 0, keepalives = 0;
    uint32_t rxTypes[32] = {};
    uint32_t txInFlight = 0, txInFlightPeak = 0, txCapped = 0, txQueued = 0;
    bool w6Pass = false;

    // W8 HT/VHT: the AP's capabilities from its beacon, and what the association settled on
    bool htOn = true;                          // MtkHt in Info.plist
    bool heOn = false;                         // boot-arg mtkhe=1: describe the link as 802.11ax
    bool heActive = false;                     // this association negotiated HE (switch on + AP advertises it)
    MtkEhtPeer beaconEht{}, replyEht{};
    bool ehtRequested = false, ehtActive = false, ehtBlocked = false;
    bool sixLargeRxMpdu = false; // The last queued RF6 request advertised 7991, including on a narrower reply.
    MtkNextAssocPhy nextAssocPhy;
    uint8_t ehtFailedPeer[6]{};
    uint64_t authorizedPhy = 0;
    uint8_t authorizationSerial = 0;
    uint32_t heAttempts = 0;                   // association attempts since load
    // d73: mtkheab=1 restores the alternating bring-up experiment. By default every eligible association selects HE.
    // The selected mode/capability ceiling is not proof of on-air width, GI, throughput or complete Wi-Fi 6 support.
    bool heAbOn = false;
    uint8_t heReason = 0xff;                   // MTK_HE_* from MtkIe.hpp; 0xff = no join attempted yet
    uint8_t apBssColor = 0;                    // BSS colour taken from the AP HE Operation element
    bool apBssColorSent = false;               // the BSS_COLOR record actually went to firmware
    // Per-attempt telemetry for the HE A/B. Without it a boot only shows the SUM of both attempts,
    // and "did the HE attempt associate / was M2 acked" cannot be answered after the fact.
    uint8_t hePrevHe = 0xff;
    uint32_t hePrevM1 = 0, hePrevM2 = 0, hePrevAck = 0, hePrevNack = 0;
    uint32_t hePrevDeauth = 0xffff;
    // LANE A (d66 private test lane): attempt-bound observation, src/MtkAttempt.hpp. One fixed-size record per
    // attempt, last four finished kept; the MtkHePrev* values above are now derived from the newest finished
    // record (versioned, with explicit unknown sentinels) instead of being written from globals in joinStart.
    MtkAttemptObserver att;
    MtkAttCounts attCounts() const { return {supp.m1, supp.m2, supp.m3, supp.m4}; }
    bool he160On = false;                      // mtkhe160: allow 160 MHz on top of HE (separate variable on purpose)
    bool sixHe160On = false;                   // Independent RF3 profile option.
    bool he160Active = false;                  // this association actually runs 160 MHz
    uint8_t maxBw = 2;                         // MtkMaxBw: 0 = 20, 1 = 40, 2 = 80, 3 = 160 MHz
    bool apHt = false, apVht = false, htActive = false, vhtActive = false;
    uint16_t apHtCap = 0;
    uint8_t apAmpdu = 0, apRxMcs[10] = {}, apHtOp = 0, apHtPrimary = 0;
    uint32_t apVhtCap = 0;
    uint16_t apVhtRx = 0xffff, apVhtTx = 0xffff;
    uint8_t chBw = 0, chCenter = 0, apNss = 1;  // bw: 0 = 20, 1 = 40, 2 = 80 MHz (CMD_CBW_*)
    uint32_t addbaDeclined = 0, rxAmsdu = 0;

    // W8 802.11ax: what the AP advertises in HE Capabilities (ExtID 35) and HE Operation (ExtID 36).
    // Recorded verbatim. Everything that consumes these bodies sits behind heOn (boot-arg mtkhe), so a default
    // boot still associates, describes the link and reports rates exactly as 0.13.2d45 did.
    MtkHeIes apHe;
    uint16_t apHeMcs80 = 0;                    // AP's Rx HE-MCS-And-NSS map for <= 80 MHz

    // 0.6.1 TX diagnostics: sampled TX status (rate, power, tries) and TX-free attempt counts
    bool evCapDumped = false; // d86: one-shot capture of the first NIC_CAPAB event
    // d89: d77's TX/RX IRQ bit-set separation, switchable for the RX-stall A/B (mtkirqdisjoint=0 restores pre-d77).
    bool irqDisjointOn = true;
    // d92 (experiment E0): request TX status on every unicast data frame instead of every 64th, so the
    // per-frame MSG rate can be observed. Default OFF in shipping builds; the E0 build flips the default.
    bool allStatusOn = false;
    // d95 (E2): bounded dump of the first HE frames' P-RXV words so the bandwidth/GI decode can be checked
    // against both connac2 and connac3 field maps offline. Passive, one-shot, eight frames.
    uint64_t rxModeHist[16] = {};   // d98: PHY-mode histogram over every received frame
    // d103: bandwidth histogram over every received frame (0=20, 1=40, 2=80, 3=160 MHz) and the same split for
    // HE frames only, so "the bandwidth field is always 0" can be tested as a distribution instead of a snapshot.
    // Peer unicast IP frames at the entrance to deliver(), before reordering or frontend delivery.
    uint64_t peerIpWidth[7] = {};  // HE 20/40/80/160, other PHY, invalid HE vector, missing vector
    uint64_t rxBwHist[4] = {};
    uint64_t rxHeBwHist[4] = {};
    // d99: raw AP VHT Operation bytes, so the BSS width can be decoded from the element itself instead of from
    // our own bandwidth decision (MtkW8Ap's "bw ..." is this driver's conclusion, not the AP's field).
    uint8_t apVhtWidth = 0, apVhtSeg0 = 0, apVhtSeg1 = 0;
    // d100: the association request we actually put on the air (bounded), so the capability intersection can be
    // reviewed from our own bytes instead of from the builder's intent.
    uint8_t assocHex[320] = {};
    uint16_t assocLen = 0;
    // d102 (H2): the AP's association response, captured verbatim, so the negotiated capability intersection can be
    // reviewed from the frame the AP actually sent instead of from our request alone.
    uint8_t assocRespHex[320] = {};
    uint16_t assocRespLen = 0;
    uint32_t txsSampleStep = 64;    // d100: 1-in-N TX-status sampling, configurable to break 64-frame aliasing
    uint32_t prvxDump[8][2] = {};
    uint32_t prvxDumpSeq = 0;      // d96: rolling window over the most recent HE frames
    uint8_t prvxDumpCount = 0;
    MtkTxObserve txObserve; // passive lanes, deliberately not consumed by handshake/BA/rate control
    // d83: optional sampled-status path fed from the tag0 MSG record. Default OFF (mtkmsgack=0);
    // it updates its own counters only and never touches txsLast, BA state or the handshake machines.
    bool msgAckEnabled = false;
    unsigned long long msgFeedAck = 0, msgFeedFail = 0, msgFeedRejected = 0;
    uint32_t msgFeedAttempts[17] = {};
    uint16_t msgFeedRate = 0;
    uint8_t msgFeedTid = 0, msgFeedBw = 0;
    // d123: the rate control's own choice for *data* frames, from the acknowledged tag0 MSG status. In this
    // build the TXS ring only carries fixed management status (6 Mb/s), and the visible Transmit Rate used
    // to follow it, so an 80 MHz HE link reported 6 Mb/s. This sample is the real data rate.
    uint16_t dataRateWord = 0;
    uint8_t dataRateBw = 0;
    uint32_t dataRateSamples = 0;
    void txStatusMsg(const MtkTxObserve::MsgRecord &r);
    bool noteEhtDataRate(uint16_t word, uint8_t bw);
    uint8_t ehtGiPlus1 = 0;
    uint32_t ehtGiTick = 0;
    uint64_t ehtGiGeneration = 0;
    // d85 experiment: re-apply STA_REC(ASSOC) once, a couple of seconds after the link comes up, to test whether
    // the firmware's rate/PHY context was lost in the band/BSS path (MtkW5BandBss was -15 on this unit).
    // Default OFF in shipping builds; the d85 experiment build flips the default so no config edit is needed.
    // d87 experiment: mark the post-association STA_REC as EXTRA_INFO_NEW, to test whether the firmware
    // only builds the station's HE/HT rate context on a NEW record. Default OFF in shipping builds.
    bool staNewOn = false;
    bool staReapplyOn = false;
    uint32_t staReapplyAt = 0;
    int32_t staReapplyRc = -1000;
    uint32_t staReapplyCount = 0;
    MtkBandIdleQuery bandIdle;
    MtkIpiProbe ipi;
    MtkBandIdleQuery::Owner ipiHome{};
    uint8_t ipiSequence = 0;
    IOReturn startIpiProbe();
    bool handleIpiEvent(const uint8_t *, unsigned, unsigned, uint8_t);
    void tickIpiProbe();
    void publishIpiProbe();
    MtkFwLogBase fwLogBase;
    IOReturn queryFwLogBase();
    MtkFwLogConfig fwLogConfig;
    IOReturn queryFwLogConfig();
    struct CsiWindow {
        enum Phase { Idle, Start, Capture, Stop, Done } phase = Idle;
        struct Ack { bool seen = false; uint32_t status = 0; } startAck, stopAck;
        struct Range {
            MtkCsiCapture::Sample first{};
            unsigned count = 0;
            int minRssi = 0, maxRssi = 0, minSnr = 0, maxSnr = 0;
        } ranges[2];
        const char *reason = "none";
        uint64_t association = 0, deadline = 0, retryAt = 0, releaseAt = 0;
        uint16_t sequences = 0;
        uint8_t startSeq = 0, stopSeq = 0, ch = 0, center = 0, width = 0, peer[6]{};
        uint32_t epoch = 0, attempt = 0;
        bool startSubmitted = false, preexisting = false;
        unsigned stopSubmitted = 0, frames = 0, other = 0, otherGeometry = 0, invalid = 0, fragments = 0, invalidSignal = 0;
        MtkCsiCapture::Sample last{}, lastInvalid{};
        bool active() const { return phase != Idle && phase != Done; }
        bool reserved(uint8_t seq) const {
            return seq < 16 && (__atomic_load_n(&sequences, __ATOMIC_RELAXED) & (1u << seq));
        }
    } csi;
    static bool csiData(const uint8_t *, unsigned, unsigned);
    bool csiOwner() const;
    bool handleCsiEvent(const uint8_t *, unsigned, unsigned, uint8_t);
    IOReturn startCsiCapture();
    void serviceCsiCapture();
    void stopCsiCapture();
    void publishCsiCapture();
    MtkSramWindow sramWindow;
    MtkFwLogHeader sramWindowBefore;
    bool sampleSramWindow(bool after);
    bool sramWindowOwner() const;
    IOReturn startSramWindow();
    void serviceSramWindow();
    void noteSramWindow(const uint8_t *, unsigned, unsigned, uint8_t);
    void publishSramWindow();
    void stopSramWindow();
    bool fwLogConfigOwner() const;
    void serviceFwLogConfig();
    void publishFwLogConfig();
    void publishFwLogBase();
    bool bandIdleOwner(MtkBandIdleQuery::Owner &owner) const;
    void bandIdleService();
    void noteBandIdle(const uint8_t *p,uint32_t len,uint8_t source);
    void finishBandIdle(const char *reason,uint64_t now,const uint8_t *reply=nullptr,
                        uint32_t replyLen=0,uint8_t source=0);
    uint32_t txsRecords = 0, txsAckErr = 0, txsCountSum = 0, txsSampleSeq = 0;
    uint32_t txsMode[16] = {}, txsMcs[16] = {}, txsNss[4] = {}, txsBw[4] = {};
    int32_t txsPwrSum = 0;
    bool txsRateAvailable = false;                  // txsLast was received on an open port after its most recent authorization
    uint32_t txsLast[8] = {};
    uint32_t tfHeaders = 0, tfAttempts = 0, tfStatErr = 0;

    // W9 block ack
    bool rxBaOn = true, txBaOn = true;         // MtkRxBa / MtkTxBa in Info.plist
    // d119 fix: bound the number of ADDBA requests (unbounded retry wedged RX, 5/5 in d104).
    uint32_t txBaMaxReq = 2;
    bool powerOn = true;                       // MtkPower in Info.plist
    int clcResult = 0;
    MtkRxTid rxTid[8] = {};
    uint8_t txBaState = 0;                     // 0 none, 1 requested, 2 operational, 3 refused
    uint8_t txBaDialog = 0;
    uint16_t txBaSsn = 0, txBaWin = 0;
    uint16_t sixTxBaCeiling = 16, sixTxBaOffered = 16; // Last accepted STA record and current request.
    uint32_t txBaNextTick = 0, txBaRequests = 0, baTxStatus = 0xffff, baLastRc = 0;
    uint32_t baReqQueued = 0, baReqFail = 0;   // ADDBA request frames actually handed to the ring
    uint32_t baRxSessions = 0, baTxSessions = 0, baDup = 0, baBuffered = 0, baTimeoutRelease = 0;
    struct RocGrantHist { uint8_t tok = 0xff, status = 0xff, width = 0xff, center = 0, band = 0; } rocGrantHist[4];
    uint32_t barRx = 0, delbaRx = 0;
    uint32_t baPidReports = 0, baPidErrors = 0, baPidLast0 = 0, baPidLast5 = 0; // tagged ADDBA TX status, not a BA agreement
    // block-ack action frames wait here for tick(): firmware commands never run inside the RX path
    struct BaEvt { uint8_t f[40]; uint32_t len; };
    BaEvt baQ[8];
    uint8_t baQHead = 0, baQTail = 0;
    uint32_t baQDropped = 0;
    bool txCapBaExplicit = false, txCapNoBaExplicit = false;
    uint32_t txCapBa = 128, txCapNoBa = 128;   // d121: no-BA window 32 -> 128 (uplink +~8%); settable live (kMtkUcTune)
    // d125 experiment: mtktxd6=<hex> overrides the data-frame TXD6 value (0xffffffff = production
    // connac3 encoding). The connac2-style firmware hypothesis pins TX bandwidth through
    // FIXED_BW(bit2)+BW(1:0), e.g. 6 = fixed 80 MHz with auto rate, 0 = no bits at all.
    uint32_t txd6Override = 0xffffffff;
    bool dhcpBootstrapBasic = false;
    uint32_t dhcpBootstrapQueued = 0, dhcpBootstrapForced = 0, dhcpFirstXid = 0;
    uint32_t dhcpFirstTxd1 = 0, dhcpFirstTxd3 = 0, dhcpFirstTxd6 = 0;
    uint8_t dhcpFirstType = 0;
    // d133: host-side HE rate ladder (the firmware's own rate control stays legacy). ACK feedback from the
    // tag0 MSG records; the rate word is programmed into WTBL SPE slot 26 and data TXD6 references the slot.
    bool amsduOn = false;                    // d135: MtkAmsdu -- STA_REC_HW_AMSDU + TXD3 HW_AMSDU (Linux mt7925 path)
    bool forceTxBa = false;                  // d138: TX BA programmed directly; data frames drop BA_DISABLE
    bool heLadderOn = false, heLadderManual = false, heLadderPending = false;
    MtkHeRateControl heRate;
    MtkHeTxRefs<MTK_TX_RING_SLOTS> heTxRefs;
    MtkLinkTx<MTK_TX_RING_SLOTS> linkTx;
    uint32_t heLadderTick = 0;
    uint32_t rxActionSeen = 0, rxBaQueued = 0;
    uint32_t rxGroupSeen = 0; uint8_t groupLast = 0;   // d149: group-frame RX visibility    // d137: BA-response RX visibility
    uint32_t intDataDrain = 0;
    uint32_t rfcrAsserts = 0;
    bool fcsFilterEnabled = true, band1FcsDrop = false;
    uint32_t arpProxyIp = 0, arpProxyReplies = 0;
    uint32_t admClears = 0;
    bool scanBusy = false;                    // d165: a scan/ROC window is active                       // d164
    uint8_t txSlotClass[MTK_TX_RING_SLOTS] = {};                 // d165: per-slot frame class (data/mgmt/null/keepalive)
    uint8_t tfFailBatch = 0;                       // d165: pending failing-batch attribution slots
    uint32_t tfFailClasses[8] = {};                // d165: failing batches per class   // d160: driver-level ARP proxy (front-end workaround)                     // d158: RFCR re-assert count                   // d139: data-plane interrupt fast-drain count
    bool speHintOnly = false;                    // d145: TXD6 slot without FIXED_RATE/BA_DISABLE
    uint16_t baSsnLive = 0;                      // d141: next expected data seq from the last ACKed MSG record
    bool baSsnLiveValid = false;
    uint16_t baMgmtSeq = 0;                      // d141: per-BA-action management sequence number
    int setHeLadder(bool enable);
    int heSpeRate();
    uint32_t speWriteTimeouts = 0;
    int writeSpeSlot26(uint16_t word);
    uint32_t txsDelaySum = 0, txsLastSeq = 0, txsSeqSpan = 0;
};

#endif
