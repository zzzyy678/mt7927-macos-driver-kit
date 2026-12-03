// MtkAwdl — AWDL virtual interface (bring-up step 8: Skywalk interface registration).
// This is the call that actually creates the BSD interface (awdl0):
//   IOSkywalkEthernetInterface::registerEthernetInterface(info, queues, count, txPool, rxPool, flags)
// with a RegistrationInfo (0x130 bytes, version 1, MAC at +0x108).
// The reference implementation does exactly this in Resources::registerPrepared().
#pragma once
#include "IO80211AWDLProtocol.h"
// P2-A: the request structs live in MtkAwdlAbi.hpp, the store-and-echo behaviour in
// MtkAwdlState.hpp (both dependency-free so tests/ can compile the same code the kext runs).
#include "MtkAwdlState.hpp"
#include <IOKit/network/IOEthernetController.h>
#include <IOKit/IOTimerEventSource.h>
#include <net/ethernet.h>

class IOSkywalkPacketBufferPool;
class IOSkywalkRxSubmissionQueue;
class IOSkywalkRxCompletionQueue;
class IOSkywalkTxSubmissionQueue;
class IOSkywalkTxCompletionQueue;

class MtkAwdlInterface : public IO80211AWDLProtocol {
	OSDeclareDefaultStructors(MtkAwdlInterface)
public:
	IOReturn init(IO80211Controller *owner, ether_addr *mac, uint32_t role, const char *name) override;
	bool attach(IOService *provider) override;
	bool start(IOService *provider) override;
	void stop(IOService *provider) override;
	void free() override;
	// Skywalk resources
	IOSkywalkRxCompletionQueue *getRxCompQueue() override;
	IOSkywalkTxSubmissionQueue *getTxSubQueue(apple80211_wme_ac ac) override;
	IOSkywalkPacketBufferPool *getTxPacketPool() override;
	IOSkywalkPacketBufferPool *getRxPacketPool() override;
	// Family BSD hook
	IOReturn prepareBSDInterface(__ifnet *a1, uint32_t a2) override;
	const char *getBSDName() const override;
	// 2026-11-13: a real Mac exposes the AWDL vif as awdl0. We were getting en2 because the
	// Tahoe registration helper asks the *Ethernet* base for the name and defaults to "en" +
	// an auto-assigned unit; it never consults the Wi-Fi side. The donor overrides this getter
	// and also writes prefix/unit straight into RegistrationInfo (see registerSkywalk).
	const char *getBSDNamePrefix() override;
	IOReturn enableDatapath() override;
	IOReturn disableDatapath() override;
	// Family-facing probes (2026-11-13). The vif is created, started and registered, awdl0's BSD
	// interface is up with a fe80:: address, yet not one of the 63 AWDL protocol slots has ever been
	// called. These five are the entry points IO80211Family would have to use to drive the object at
	// all, so counting them answers one question: does the Family talk to this object, or is it
	// holding a different one? Every probe forwards to super and changes no behaviour.
	IO80211PeerManager *createPeerManager() override;
	IO80211PeerManager *getP2PSkywalkPeerMgr() override;
	IOReturn postMessage(uint32_t code, void *data, unsigned long length, bool flag) override;
	IOReturn inputPacket(IO80211NetworkPacket *p, packet_info_tag *tag, ether_header *eh, bool *a, bool b) override;
	IOReturn handleIoctl(__ifnet *ifn, unsigned long cmd, void *arg) override;
	// Opt in from the Family's own role-6 request instead of a boot-arg (see the .cpp).
	void enableForFamilyCreation();
	// setLinkState(Up) + postMessage(APPLE80211_M_LINK_CHANGED); the reference always pairs them.
	void announceLinkChanged(const char *why);
	void noteFamilyCall(const char *name);
	IO80211Controller *fOwner = nullptr;
	// OpenCore vtable patch needs every reserved slot to resolve locally.
	// Apple's slot 490 is pure in this build and carries no symbol. genhdr.py now declares it
	// (_reservedPure490) so the 16 _RESERVED slots below land on 491..506 and the 63 AWDL slots on
	// 507..569, matching IO80211AWDLProtocol.vtable.txt. Without it every slot after 490 was early.
	void _reservedPure490() override {}
	void _RESERVEDIO80211VirtualInterface0() override {}
	void _RESERVEDIO80211VirtualInterface1() override {}
	void _RESERVEDIO80211VirtualInterface2() override {}
	void _RESERVEDIO80211VirtualInterface3() override {}
	void _RESERVEDIO80211VirtualInterface4() override {}
	void _RESERVEDIO80211VirtualInterface5() override {}
	void _RESERVEDIO80211VirtualInterface6() override {}
	void _RESERVEDIO80211VirtualInterface7() override {}
	void _RESERVEDIO80211VirtualInterface8() override {}
	void _RESERVEDIO80211VirtualInterface9() override {}
	void _RESERVEDIO80211VirtualInterface10() override {}
	void _RESERVEDIO80211VirtualInterface11() override {}
	void _RESERVEDIO80211VirtualInterface12() override {}
	void _RESERVEDIO80211VirtualInterface13() override {}
	void _RESERVEDIO80211VirtualInterface14() override {}
	void _RESERVEDIO80211VirtualInterface15() override {}
	// AWDL P2-A: every IO80211AWDLProtocol slot must be resolved or the class stays abstract and
	// the Family has nothing to send its AWDL requests to. The ConfigurationState group (18 slots)
	// stores and echoes; the other 45 still answer ENOTSUP (fail closed, never a fabricated success).
#define MTK_AWDL_SLOT(name, type) SInt32 name(type *a1) override;
#include "MtkAwdlSlots.inc"
#undef MTK_AWDL_SLOT
private:
	void noteAwdlSlot(const char *name);
	void publishAwdlResult(const char *name, MtkAwdlResult r);
	void noteRejectName(const char *name);
	uint64_t fAwdlSlotCalls = 0;
	uint64_t fFamilyCalls = 0;   // Family-facing probes: any call at all on this object
	// Distinct slot names the Family asked us to set and we refused. MtkAwdlConfigLastReject only
	// shows the newest one, which is not enough to tell which narrow accept-set is in the way.
	const char *fRejectNames[8] = {};
	uint8_t fRejectCount = 0;
	uint64_t fPeerMgrCalls = 0, fP2PCalls = 0, fPostCalls = 0, fInputCalls = 0, fIoctlCalls = 0;
	const char *fLastFamilyName = nullptr;
	// d17: the ifnet handed to prepareBSDInterface. The Family never raises this link by itself
	// (measured d13..d16: awdl0 stayed flags=8802 and the Family configured nothing), and the
	// interface was auto-up only while it was still called "en2" — once the registration block
	// named it awdl0, macOS stopped auto-bringing it up. So the driver has to do it.
	struct __ifnet *fIfnet = nullptr;
	// d20: distinct ioctl numbers seen on the AWDL interface (cmd, count), first eight kept.
	uint32_t fIoctlDistinct[8][2] = {};
	uint8_t fIoctlDistinctCount = 0;
	// zeroed so a slot that somehow runs before init() cannot echo uninitialised bytes
	MtkAwdlState fAwdlState = {};
	// d21 — the radio window. Neither working reference waits for the Family to ask for
	// synchronisation: Intel runs its own engine off a second MAC context, and the MT7922
	// reference drives bounded ROC grants from a 1-2 ms timer. We have no evidence MT6639 can
	// time-share firmware contexts, so we take the ROC route: one bounded dwell on the master
	// channel per period, announced to the Family as an availability window (0x29 start /
	// 0x2b end). Deliberately low duty (60 ms in 1000 ms) for the first cut so a wrong
	// assumption costs a few missed beacons, not the link.
	static void winTick(OSObject *owner, IOTimerEventSource *);
	void armWindowTimer();
	void serviceWindow();
	void publishWindowStat();
	IOTimerEventSource *fWinTimer = nullptr;
	uint64_t fNextWinUs = 0;	// absolute, monotonic
	uint64_t fWinEndUs = 0;
	bool fWinOpen = false;
	bool fWinNoWin = false;		// mtkawdlnowin=1
	uint32_t fWinMax = 20;
	uint64_t fLinkSince = 0;		// d34: when the current association started (0 = no link)
	int fWinGateShown = -1;		// d33: -1 unknown, 0 gate open (link up), 1 gated (no link)		// mtkawdlwinmax= : retire the loop after N completed windows (0 = unbounded)
	uint64_t fWinTicks = 0, fWinReq = 0, fWinGrant = 0, fWinOpen_ = 0, fWinEnd_ = 0, fWinFail = 0;
	uint32_t fWinConsecFail = 0;	// d24 breaker: 3 in a row stops this boot
	uint64_t fWinAwaitUs = 0;		// when the last ROC request went out (0 = no answer pending)
	uint32_t fWinBusy = 0;		// d38 requests the core deferred because a scan was in flight
	uint32_t fWinVariant = 0;		// d26 sweep: index into (reqtype,bss_index)
	bool fWinVariantWon = false;
	uint32_t fWinErr = 0;
	uint8_t fWinCh = 0;
	uint32_t fWinDurMs = 0;
	uint32_t fRocGrantCh = 0, fRocGrantDur = 0, fRocReqType = 0, fRocStatus = 0;

	bool createResources();
	void destroyResources();
	bool registerSkywalk();
	void deregisterSkywalk();
	IOSkywalkPacketBufferPool *fPool = nullptr;
	IOSkywalkRxSubmissionQueue *fRxSub = nullptr;
	IOSkywalkRxCompletionQueue *fRxComp = nullptr;
	IOSkywalkTxSubmissionQueue *fTxSub[4] = {};
	IOSkywalkTxCompletionQueue *fTxComp = nullptr;
	bool fDataPath = false;
	bool fSkywalkRegistered = false;
	uint8_t fMac[6] = {};
	// allocated inside registerSkywalk; kept for deregister
	uint8_t *fRegInfo = nullptr;
};
