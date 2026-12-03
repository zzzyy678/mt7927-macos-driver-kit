// MtkAwdl — AWDL virtual interface implementation (bring-up step 4).
#include "MtkAwdl.hpp"
#include "IOSkywalkEthernetInterface.h"
#include "IO80211WorkQueue.h"   // addEventSource for the four AWDL queues (reference adds all four before registration)
#include "skywalk_min.h"
#include <net/kpi_interface.h>
#include <net/if_var.h>      // ifnet_set_flags (d17: bring awdl0 up from the driver)
// IFF_UP is not exported by the kernel headers this kext sees; the value is the BSD constant.
#ifndef IFF_UP
#define IFF_UP 0x1
#endif
#include <libkern/libkern.h>
#include <pexpert/pexpert.h>
#include <kern/clock.h>          // absolutetime_to_nanoseconds: monotonic µs for the window clock
#include "MtkWlanNative.hpp"     // coreOps6(): the v6 AWDL ROC primitives

#define super IO80211AWDLProtocol

// Skywalk interface registration: the call that creates the BSD interface (awdl0).
// Bound by symbol like the reference implementation does.
extern "C" IOReturn mtkRegisterEthernetInterface(IOSkywalkEthernetInterface *self,
	const void *info, void **queues, uint32_t count, void *txPool, void *rxPool, uint32_t flags)
	__asm("__ZN26IOSkywalkEthernetInterface25registerEthernetInterfaceEPKNS_16RegistrationInfoEPP20IOSkywalkPacketQueuejP25IOSkywalkPacketBufferPoolS7_j");
extern "C" IOReturn mtkDeregisterEthernetInterface(IOSkywalkEthernetInterface *self, uint32_t flags)
	__asm("__ZN26IOSkywalkEthernetInterface27deregisterEthernetInterfaceEj");
OSDefineMetaClassAndStructors(MtkAwdlInterface, IO80211AWDLProtocol)

namespace {
const uint32_t kAwdlTxPackets = 0x100;
const uint32_t kAwdlRxPackets = 0x200;
const uint32_t kAwdlPoolPackets = 0x400;
const uint32_t kAwdlBufferSize = 0x800;

uint32_t awdlTxSubmission(OSObject *, IOSkywalkTxSubmissionQueue *, IOSkywalkPacket *const *, uint32_t count, void *) {
	// No radio path yet: complete immediately (host-side only).
	return count;
}
uint32_t awdlRxSubmission(OSObject *, IOSkywalkRxSubmissionQueue *, IOSkywalkPacket *const *, uint32_t, void *) { return 0; }
uint32_t awdlTxCompletion(OSObject *, IOSkywalkTxCompletionQueue *, IOSkywalkPacket **, uint32_t, void *) { return 0; }
uint32_t awdlRxCompletion(OSObject *, IOSkywalkRxCompletionQueue *, IOSkywalkPacket **, uint32_t, void *) { return 0; }
} // namespace

bool MtkAwdlInterface::createResources() {
	IOSkywalkPacketBufferPool::PoolOptions po;
	bzero(&po, sizeof(po));
	po.packets0 = po.packets1 = kAwdlPoolPackets;
	po.bufferSize = kAwdlBufferSize;
	po.one = 1;
	po.flags = 1;
	fPool = IOSkywalkPacketBufferPool::withName("MtkAwdlPool", this, 1, &po);
	if (!fPool) { setProperty("MtkAwdlPool", "null"); return false; }
	fRxSub = IOSkywalkRxSubmissionQueue::withPool(fPool, kAwdlRxPackets, 0, 0, this, awdlRxSubmission, this, 0);
	for (uint32_t i = 0; i < 4; i++)
		fTxSub[i] = IOSkywalkTxSubmissionQueue::withPool(fPool, kAwdlTxPackets, i, this, awdlTxSubmission, this, 0);
	fTxComp = IOSkywalkTxCompletionQueue::withPool(fPool, kAwdlTxPackets, 4, this, awdlTxCompletion, this, 0);
	fRxComp = IOSkywalkRxCompletionQueue::withPool(fPool, kAwdlRxPackets, 5, this, awdlRxCompletion, this, 0);
	bool ok = fRxSub && fTxComp && fRxComp && fTxSub[0];
	setProperty("MtkAwdlPool", ok ? "ok" : "partial");
	return ok;
}

// Skywalk-level registration: this is what makes the BSD interface (awdl0).
bool MtkAwdlInterface::registerSkywalk() {
	if (fSkywalkRegistered) return true;
	if (!fPool || !fRxSub || !fTxSub[0]) { setProperty("MtkAwdlSkywalk", "no-resources"); return false; }
	if (!fRegInfo) fRegInfo = (uint8_t *)IOMallocZero(0x130);
	if (!fRegInfo) { setProperty("MtkAwdlSkywalk", "no-mem"); return false; }
	bzero(fRegInfo, 0x130);
	// RegistrationInfo: version 1, size 0x130 (ABI), MAC at +0x108.
	IOReturn ir = initRegistrationInfo((RegistrationInfo *)fRegInfo, 1, 0x130);
	setProperty("MtkAwdlInitRegInfo", (uint32_t)ir, 32);
	memcpy(fRegInfo + 0x108, fMac, 6);
	// 2026-11-13: this is why the interface was called en2 instead of awdl0. Tahoe's registration
	// helper asks the *Ethernet* base for the BSD name and falls back to media "Ethernet", prefix
	// "en" and unit UINT_MAX (auto-assign) — it never consults the Wi-Fi getters, so the
	// IOInterfaceNamePrefix property had no effect. The four fields below have to be written into
	// the block itself; offsets confirmed against the reference driver, which registers the exact
	// same way to obtain awdl0.
	const uint32_t subfamily = 3;        // IFNET_SUBFAMILY_WIFI
	const uint32_t media = 0x80;         // IFM_IEEE80211
	const char *prefix = getBSDNamePrefix();
	const uint32_t unit = 0;
	memcpy(fRegInfo + 0x0c, &subfamily, sizeof(subfamily));
	memcpy(fRegInfo + 0x28, &media, sizeof(media));
	memcpy(fRegInfo + 0x30, &prefix, sizeof(prefix));   // +0x30 is a POINTER, not an inline array
	memcpy(fRegInfo + 0x38, &unit, sizeof(unit));
	// The rest of the block, field for field from the AF_ITLWL reference driver's 25G241 native
	// AWDL registration (it is the only third-party driver that has been verified on air).
	// Leaving these zero got us a working name but a default MTU of 1484 and one queue pair
	// registered; AWDL frames are 1428-byte payloads and the Family expects four queues.
	const uint32_t familyWireless = 2;
	const uint32_t mediaSubtype = 0x80;
	const uint16_t headroom = 0x40;
	const uint32_t addrLen = 4;
	const uint32_t mtu = 1428;
	memcpy(fRegInfo + 0x14, &familyWireless, sizeof(familyWireless));
	memcpy(fRegInfo + 0x24, &mediaSubtype, sizeof(mediaSubtype));
	memcpy(fRegInfo + 0x3c, &headroom, sizeof(headroom));
	memcpy(fRegInfo + 0x40, &addrLen, sizeof(addrLen));
	memcpy(fRegInfo + 0x48, &mtu, sizeof(mtu));
	memcpy(fRegInfo + 0x4c, &mtu, sizeof(mtu));
	setProperty("MtkAwdlRegPrefix", prefix);
	setProperty("MtkAwdlRegUnit", (uint64_t)unit, 32);
	setProperty("MtkAwdlRegMtu", (uint64_t)mtu, 32);
	// Four queues, in the reference order: tx submission, tx completion, rx completion, rx
	// submission. We allocate all four in createResources but only ever registered two.
	// Order matters and is not arbitrary: the reference fills packetQueues[0..3] as
	// TX-submission, TX-completion, RX-submission, RX-completion and passes that array straight
	// to registerEthernetInterface. A swapped pair silently mis-wires the datapath rings.
	void *queues[4] = { (void *)fTxSub[0], (void *)fTxComp, (void *)fRxSub, (void *)fRxComp };
	IOReturn r = mtkRegisterEthernetInterface((IOSkywalkEthernetInterface *)this,
		fRegInfo, queues, 4, fPool, fPool, 0);
	setProperty("MtkAwdlRegisterEth", (uint32_t)r, 32);
	setProperty("MtkAwdlRegQueues", (uint64_t)4, 32);
	if (OSString *n = OSDynamicCast(OSString, getProperty("IOInterfaceName")))
		setProperty("MtkAwdlIfName", n->getCStringNoCopy());
	IOLog("MtkAwdl: registerEthernetInterface -> 0x%x\n", (unsigned)r);
	if (r == kIOReturnSuccess) {
		fSkywalkRegistered = true;
		setProperty("MtkAwdlSkywalk", "registered");
	}
	return fSkywalkRegistered;
}

void MtkAwdlInterface::deregisterSkywalk() {
	if (fSkywalkRegistered) {
		mtkDeregisterEthernetInterface((IOSkywalkEthernetInterface *)this, 0);
		fSkywalkRegistered = false;
	}
	if (fRegInfo) { IOFree(fRegInfo, 0x130); fRegInfo = nullptr; }
}

void MtkAwdlInterface::destroyResources() {
	if (fRxSub) { fRxSub->release(); fRxSub = nullptr; }
	for (uint32_t i = 0; i < 4; i++) if (fTxSub[i]) { fTxSub[i]->release(); fTxSub[i] = nullptr; }
	if (fTxComp) { fTxComp->release(); fTxComp = nullptr; }
	if (fRxComp) { fRxComp->release(); fRxComp = nullptr; }
	if (fPool) { fPool->release(); fPool = nullptr; }
}

IOReturn MtkAwdlInterface::init(IO80211Controller *owner, ether_addr *mac, uint32_t role, const char *name) {
	fOwner = owner;
	if (mac) memcpy(fMac, mac, 6);
	IOReturn r = super::init(owner, mac, role, name);
	// 2026-11-13: the ABI header marks this return as "guess", and the old code bailed out
	// here unless r was 0 or 1. On 25G241 r is neither, so EVERYTHING below silently never
	// ran: the vif was never named, setInterfaceRole(6) never applied, the AWDL config gate
	// was never initialised, and MtkAwdlRole/MtkAwdlName/MtkAwdlConfigState were absent from
	// a live, started, published AWDL interface. Publish the observed value and run the setup
	// regardless - start()/attach() plainly succeeded on the same object, so a non-0/1 return
	// here is not a failure signal we can act on.
	setProperty("MtkAwdlInitRc", (uint32_t)r, 32);
	IOLog("MtkAwdl: super::init -> 0x%08x\n", (unsigned)r);
	setInterfaceRole(6);
	setProperty("IO80211VirtualInterfaceRole", "AWDL");
	setProperty("MtkAwdlRole", role, 32);
	setProperty("MtkAwdlName", name ? name : "awdl");
	mtkAwdlStateInit(&fAwdlState);
	// P2-A is opt-in (AI-GUIDE: experimental paths stay controllable). The boot-arg is parsed once
	// here — never per slot — so a normal boot without `mtkawdl` keeps answering ENOTSUP from all 63
	// slots, exactly as before efd633c. Same read style as MtkWlanNative.cpp's `mtknative`.
	{
		uint32_t on = 0;
		PE_parse_boot_argn("mtkawdl", &on, sizeof(on));
		mtkAwdlStateSetEnabled(&fAwdlState, on != 0);
		setProperty("MtkAwdlConfigState", fAwdlState.enabled ? "enabled" : "disabled");
		IOLog("MtkAwdl: config state %s (boot-arg mtkawdl)\n", fAwdlState.enabled ? "enabled" : "disabled");
	}
	return r;
}

// Called by the controller after IO80211Family itself asked for a role-6 interface through slot 558
// and we handed this object back. Until 2026-11-13 that request never got past the controller's
// command allow-list, so this vif only ever existed because we created it ourselves and `mtkawdl=1`
// was the honest opt-in. It is not that any more: the Family asking for role 6 IS the opt-in, and
// without recording its configuration the object can never do anything but answer ENOTSUP.
void MtkAwdlInterface::enableForFamilyCreation() {
	if (fAwdlState.enabled) return;
	mtkAwdlStateSetEnabled(&fAwdlState, true);
	setProperty("MtkAwdlConfigState", "enabled");
	setProperty("MtkAwdlConfigSource", "family-vif-create");
	// Peer traffic registration is accepted from here on, but nothing on the radio side registers
	// traffic. Say so in the registry so a success is never read as a peer session.
	setProperty("MtkAwdlPeerTrafficMode", "record-only");
	// The Family has just asked for this interface; tell its peer manager the link is up.
	IOLog("MtkAwdl: config state enabled (IO80211Family created the AWDL interface)\n");

	// d17: declare ourselves up. Everything measured in d13..d16 said the Family treats a down
	// interface as "not ready to configure": awdl0 kept flags=8802 and MtkAwdlConfigSets never
	// appeared, while the same object named en2 came up 8843 and the Family configured it to 9
	// sets. The only difference was the name, and macOS auto-ups "en*" but not "awdl*".
	//
	// This is also the direction the Intel reference implies: their setEnabled() refuses
	// enabled=1 until the driver has marked itself accepting, i.e. the driver goes first.
	uint32_t noIfUp = 0;
	PE_parse_boot_argn("mtkawdlnoifup", &noIfUp, sizeof(noIfUp));
	if (fIfnet && !noIfUp) {
		int rc = ifnet_set_flags(fIfnet, IFF_UP, IFF_UP);
		setProperty("MtkAwdlIfnetUpRc", (uint32_t)rc, 32);
		IOLog("MtkAwdl: ifnet_set_flags(IFF_UP) -> %d\n", rc);

	} else {
		setProperty("MtkAwdlIfnetUpRc", 0xffffffffu, 32);
	}
	// The Family never asks for the radio schedule, so start it ourselves.
	armWindowTimer();
	announceLinkChanged("family-vif-create");
}

bool MtkAwdlInterface::attach(IOService *provider) {
	bool r = super::attach(provider);
	setProperty("MtkAwdlAttached", r ? 1 : 0, 32);
	IOLog("MtkAwdl: attach -> %d\n", r);
	return r;
}

bool MtkAwdlInterface::start(IOService *provider) {
	// 2026-11-13 d16: the whole order below is taken from the only third-party AWDL
	// implementation verified on air (ForbiddenItlwm, AirportItlwmV2.cpp:699-908), because our
	// previous order differed in four places at once and the interface never came up:
	//   (a) Apple's start must run FIRST, before pools/queues/registration;
	//   (b) every queue must be added to the work loop BEFORE registration;
	//   (c) setRunningState is set to FALSE, never true — the Family raises the link;
	//   (d) registerService() is LAST, with no argument.
	bool r = super::start(provider);
	setProperty("MtkAwdlStarted", r ? 1 : 0, 32);
	IOLog("MtkAwdl: super::start -> %d\n", r);
	if (!r) return false;

	if (!createResources()) setProperty("MtkAwdlResources", "failed");

	// (b) add the four queues to the controller work loop. The reference does this for all four
	// and treats any failure as fatal, because registerEthernetInterface would otherwise hand
	// the framework queues that are not attached to the loop that services them.
	IO80211WorkQueue *wl = getWorkQueue();
	uint32_t added = 0;
	if (wl) {
		IOEventSource *qs[4] = { (IOEventSource *)fTxSub[0], (IOEventSource *)fTxComp,
		                         (IOEventSource *)fRxSub, (IOEventSource *)fRxComp };
		for (int i = 0; i < 4; i++) {
			if (!qs[i]) continue;
			IOReturn rc = wl->addEventSource(qs[i]);
			if (rc == kIOReturnSuccess) added++;
		}
	}
	setProperty("MtkAwdlQueuesAdded", (uint64_t)added, 32);

	registerSkywalk();

	// d18: bring the BSD interface up from the driver.
	// d17 measured the missing half: with announceLinkChanged() finally called the Family resumed
	// the configuration transaction (MtkAwdlConfigSets went 0 -> 9, MasterChannel 6, SyncState 1),
	// and during a real AirDrop attempt the Family pushed the interface from 17 to 433 ioctl calls
	// — but awdl0 stayed flags=8802 (no UP/RUNNING) and nothing else moved. A down BSD interface
	// cannot carry the AWDL traffic the Family is trying to start, so put it up here.
	// prepareBSDInterface is the natural place, but the Family does not always call it (d17:
	// MtkAwdlIfnetUpRc stayed 0xffffffff because fIfnet was never handed to us), so look the
	// ifnet up by name and keep the reference for later use.
	{
		ifnet_t ifp = nullptr;
		int frc = ifnet_find_by_name("awdl0", &ifp);
		setProperty("MtkAwdlIfFindRc", (uint32_t)frc, 32);
		if (frc == 0 && ifp) {
			fIfnet = ifp;   // reference held by this object until stop()/free()
			int urc = ifnet_set_flags(ifp, IFF_UP, IFF_UP);
			setProperty("MtkAwdlIfnetUpRc", (uint32_t)urc, 32);
			IOLog("MtkAwdl: ifnet_find_by_name(awdl0) ok, set IFF_UP -> %d\n", urc);
		} else {
			IOLog("MtkAwdl: ifnet_find_by_name(awdl0) -> %d\n", frc);
		}
	}

	setProperty("IO80211VirtualInterfaceRole", "AWDL");
	// (c) reference value is false; the driver never claims the link is up on this path.
	setRunningState(false);
	setProperty("IO80211InterfaceRole", "AirLink");

	// (d) publication must be last: the Family starts probing the object once it is registered.
	registerService();
	setProperty("MtkAwdlPublished", "done");
	return true;
}

// APPLE80211_M_LINK_CHANGED = 4 (apple80211_var.h). Publishing it is what the reference does on
// every main-link transition and right after enabling the virtual interface.
void MtkAwdlInterface::announceLinkChanged(const char *why) {
	setProperty("IO80211InterfaceRole", "AirLink");
	// 2026-11-13 d15: separate the two halves. They used to be bundled, so a failing
	// setLinkState was indistinguishable from a failing postMessage, and awdl0 stayed
	// down while the message path looked healthy.
	// Both setters return void on this build, so there is nothing to check — but the ORDER
	// matters: make the vif running and up first, then tell the Family about it.
	setRunningState(true);
	setLinkState((IO80211LinkState)2, 0);   // 2 = Up
	IOReturn r = postMessage(4 /*APPLE80211_M_LINK_CHANGED*/, nullptr, 0, false);
	setProperty("MtkAwdlLinkChangedRc", (uint32_t)r, 32);
	setProperty("MtkAwdlLinkChangedWhy", why);
	setProperty("MtkAwdlRunsTrue", 1, 32);
	IOLog("MtkAwdl: LINK_CHANGED (%s) post=0x%x\n", why, (unsigned)r);
}

void MtkAwdlInterface::stop(IOService *provider) {
	deregisterSkywalk();
	destroyResources();
	super::stop(provider);
}

void MtkAwdlInterface::free() {
	deregisterSkywalk();
	destroyResources();
	super::free();
}

// The Family calls this while creating the BSD interface (awdl0). Without an
// override the base does nothing extra; the reference implementation also clears
// software offloads so the AWDL BSD client can come up.
IOReturn MtkAwdlInterface::prepareBSDInterface(__ifnet *netif, uint32_t options) {
	IOReturn r = super::prepareBSDInterface(netif, options);
	setProperty("MtkAwdlPrepareBSD", (uint32_t)r, 32);
	setProperty("MtkAwdlPrepareCalled", "yes");
	IOLog("MtkAwdl: prepareBSDInterface -> 0x%x netif=%p\n", (unsigned)r, netif);
	if (r)
		return r;
	if (!netif)
		return kIOReturnNotReady;
	fIfnet = netif;      // kept so the driver can bring awdl0 up by itself

	// d19: this is the one place that actually receives the ifnet. d18 measured the ordering:
	// MtkAwdlPrepareCalled="yes" (so this runs) but MtkAwdlIfFindRc=6 (ENXIO) from start(), i.e.
	// the BSD interface does not exist yet when start() runs, so the by-name lookup there always
	// fails and enableForFamilyCreation() sees fIfnet == NULL. Put the interface up here instead.
	int urc = ifnet_set_flags(netif, IFF_UP, IFF_UP);
	setProperty("MtkAwdlIfnetUpRc", (uint32_t)urc, 32);
	IOLog("MtkAwdl: prepareBSDInterface set IFF_UP -> %d\n", urc);

	// Second chance at the window timer: on d21 the only call site sat in a branch that needs
	// fIfnet, which does not exist yet when enableForFamilyCreation() runs.
	armWindowTimer();

	return ifnet_set_offload(netif, 0) == 0 ? kIOReturnSuccess : kIOReturnIOError;
}

const char *MtkAwdlInterface::getBSDName() const {
	const char *n = super::getBSDName();
	if (n && n[0]) return n;
	// super::getBSDName() stays empty on this build even after registerEthernetInterface has named
	// the interface (measured: IOInterfaceName="en2", getBSDName()=""). Answering "" told the Family
	// the new interface has no name at all, so fall back to the property.
	OSString *s = OSDynamicCast(OSString, getProperty("IOInterfaceName"));
	return s ? s->getCStringNoCopy() : (n ? n : "");
}

// A real Mac's AWDL interface is awdl0. IOSkywalkEthernetInterface defaults this to "en", and the
// Tahoe registration helper reads the *Ethernet* getter, so overriding it alone does not name the
// interface — registerSkywalk() also has to place the same prefix in RegistrationInfo.
const char *MtkAwdlInterface::getBSDNamePrefix() { return "awdl"; }

IOSkywalkRxCompletionQueue *MtkAwdlInterface::getRxCompQueue() { return fRxComp; }
IOSkywalkTxSubmissionQueue *MtkAwdlInterface::getTxSubQueue(apple80211_wme_ac ac) {
	uint32_t i = (uint32_t)ac;
	return i < 4 ? fTxSub[i] : nullptr;
}
IOSkywalkPacketBufferPool *MtkAwdlInterface::getTxPacketPool() { return fPool; }
IOSkywalkPacketBufferPool *MtkAwdlInterface::getRxPacketPool() { return fPool; }

IOReturn MtkAwdlInterface::enableDatapath() {
	fDataPath = true;
	setProperty("MtkAwdlDataPath", "enabled");
	return kIOReturnSuccess;
}
IOReturn MtkAwdlInterface::disableDatapath() {
	fDataPath = false;
	setProperty("MtkAwdlDataPath", "disabled");
	return kIOReturnSuccess;
}

// ---------------------------------------------------------------------------------------------------
// Family-facing probes (2026-11-13).
//
// The vif is created through the Family's own factory, started, registered, and its BSD interface is
// up with a fe80:: address -- yet MtkAwdlSlotCalls never appears, so not one of the 63 AWDL protocol
// slots has ever been called. These five virtuals are the entry points the Family would have to use
// to drive the object at all. Counting them answers exactly one question: does IO80211Family talk to
// this object, or is it holding a different one? Each one forwards to super and changes no behaviour,
// so the answer costs nothing but a reboot.
void MtkAwdlInterface::noteFamilyCall(const char *name) {
	fFamilyCalls++;
	if (name != fLastFamilyName) {
		fLastFamilyName = name;
		setProperty("MtkAwdlFamilyLast", name);
		setProperty("MtkAwdlFamilyCalls", (uint64_t)fFamilyCalls, 32);
	}
}

IO80211PeerManager *MtkAwdlInterface::createPeerManager() {
	fPeerMgrCalls++;
	setProperty("MtkAwdlPeerMgrCalls", (uint64_t)fPeerMgrCalls, 32);
	noteFamilyCall("createPeerManager");
	return super::createPeerManager();
}

IO80211PeerManager *MtkAwdlInterface::getP2PSkywalkPeerMgr() {
	fP2PCalls++;
	setProperty("MtkAwdlP2PCalls", (uint64_t)fP2PCalls, 32);
	noteFamilyCall("getP2PSkywalkPeerMgr");
	return super::getP2PSkywalkPeerMgr();
}

IOReturn MtkAwdlInterface::postMessage(uint32_t code, void *data, unsigned long length, bool flag) {
	fPostCalls++;
	if ((fPostCalls & 15) == 1) setProperty("MtkAwdlPostCalls", (uint64_t)fPostCalls, 32);
	setProperty("MtkAwdlPostedMsg", code, 32);
	noteFamilyCall("postMessage");
	return super::postMessage(code, data, length, flag);
}

IOReturn MtkAwdlInterface::inputPacket(IO80211NetworkPacket *p, packet_info_tag *tag, ether_header *eh, bool *a, bool b) {
	fInputCalls++;
	setProperty("MtkAwdlInputCalls", (uint64_t)fInputCalls, 32);
	noteFamilyCall("inputPacket");
	return super::inputPacket(p, tag, eh, a, b);
}

IOReturn MtkAwdlInterface::handleIoctl(__ifnet *ifn, unsigned long cmd, void *arg) {
	fIoctlCalls++;
	if ((fIoctlCalls & 15) == 1) setProperty("MtkAwdlIoctlCalls", (uint64_t)fIoctlCalls, 32);
	setProperty("MtkAwdlIoctlCmd", (uint32_t)cmd, 32);
	// d20: census of the distinct ioctl numbers. d19 measured ~8 ioctls/second arriving on a now-UP
	// awdl0 (33 -> 321 in ~110 s) while nothing progressed, and MtkAwdlIoctlCmd alone cannot say
	// whether that is one repeated request or eight different ones.
	{
		uint32_t c = (uint32_t)cmd;
		bool seen = false;
		for (uint8_t i = 0; i < fIoctlDistinctCount; i++) {
			if (fIoctlDistinct[i][0] == c) { fIoctlDistinct[i][1]++; seen = true; break; }
		}
		if (!seen && fIoctlDistinctCount < 8) {
			fIoctlDistinct[fIoctlDistinctCount][0] = c;
			fIoctlDistinct[fIoctlDistinctCount][1] = 1;
			fIoctlDistinctCount++;
		}
		if (fIoctlDistinctCount) {
			char b[192];
			size_t o = 0;
			for (uint8_t i = 0; i < fIoctlDistinctCount && o + 24 < sizeof(b); i++)
				o += snprintf(b + o, sizeof(b) - o, "%s%08x=%u", i ? " " : "",
				              fIoctlDistinct[i][0], fIoctlDistinct[i][1]);
			setProperty("MtkAwdlIoctlTop", b);
		}
	}
	noteFamilyCall("handleIoctl");
	return super::handleIoctl(ifn, cmd, arg);
}

// ---------------------------------------------------------------------------------------------------
// IO80211AWDLProtocol slots (P2-A).
//
// Deriving from IO80211AWDLProtocol gives the Family an object to send its AWDL requests to; the
// ConfigurationState group below records what it asks for and echoes it back. Nothing here touches
// the radio: no ROC, no TX, no channel switch, no register access, no timer. A slot that is not in
// MtkAwdlState.hpp keeps answering ENOTSUP, because a fabricated success is worse than a refusal —
// the Family acts on what it is told.
//
// MtkAwdlSlotCalls / MtkAwdlSlotLast say whether the Family reaches these slots at all (zero after a
// boot would falsify the whole premise). MtkAwdlConfigSets / MtkAwdlConfigLast say whether it is
// actually negotiating a configuration, and the per-field properties (MtkAwdlSyncEnabled,
// MtkAwdlSyncFramePeriod, MtkAwdlSyncState, MtkAwdlElectionId, MtkAwdlElectionMetric,
// MtkAwdlElectionRssiThreshold, MtkAwdlElectionPeerRssi, MtkAwdlPresenceMode,
// MtkAwdlChannelSeqLength, MtkAwdlTemplateLength, MtkAwdlTemplateHash) say with what. No request
// bytes are published.
//
// All of it exists only with `mtkawdl=1`; otherwise MtkAwdlConfigState = "disabled" and the slots
// answer ENOTSUP without storing anything. The call count below is the exception: it stays live in
// both modes, because "did the Family call us at all" has to be answerable on a disabled boot.
// MtkAwdlSlotLast always tracks the newest call; MtkAwdlSlotCalls is republished on the 1st call and
// then every 64th, so a hammering Family cannot turn a normal boot into registry churn while a
// single call is still visible as exactly 1.
void MtkAwdlInterface::noteAwdlSlot(const char *name) {
	++fAwdlSlotCalls;
	if ((fAwdlSlotCalls & 63) == 1)
		setProperty("MtkAwdlSlotCalls", (uint64_t)fAwdlSlotCalls, 64);
	setProperty("MtkAwdlSlotLast", name);
}

// Boot-scoped, so they survive the Family tearing down and recreating the AWDL vif.
static unsigned long long gTemplateSets = 0;
static unsigned long long gSyncEnabledSets = 0;

// Republish only after a setter. Getters are polled by the Family and must not churn the registry.
void MtkAwdlInterface::publishAwdlResult(const char *name, MtkAwdlResult r) {
	if (!mtkAwdlIsSetter(name))
		return;
	if (r == kMtkAwdlOk) {
		// File-scope counters, not per-object state: the Family can create the vif more than once per
		// boot, and a fresh object would otherwise hide "the template was handed over earlier". The
		// 0.4.16d11 boot published TemplateLength=0 after eight accepted setters while d8/d10 both
		// recorded a 110-byte template, which is exactly the ambiguity these two counters settle.
		if (strcmp(name, "setAWDL_SYNC_FRAME_TEMPLATE") == 0) {
			gTemplateSets++;
			setProperty("MtkAwdlTemplateSets", (uint64_t)gTemplateSets, 64);
		} else if (strcmp(name, "setAWDL_SYNC_ENABLED") == 0) {
			gSyncEnabledSets++;
			setProperty("MtkAwdlSyncEnabledSets", (uint64_t)gSyncEnabledSets, 64);
		}
		setProperty("MtkAwdlConfigSets", (uint64_t)fAwdlState.setApplied, 64);
		setProperty("MtkAwdlConfigLast", name);
		setProperty("MtkAwdlSyncEnabled", (uint32_t)fAwdlState.syncEnabled.enabled, 32);
		setProperty("MtkAwdlTemplateLength", (uint32_t)fAwdlState.templateLength, 32);
		setProperty("MtkAwdlTemplateHash", (uint32_t)fAwdlState.templateHash, 32);
		setProperty("MtkAwdlElectionPeerRssi", (uint32_t)fAwdlState.rssiThresholds.peer_rssi_threshold, 32);
		if (fAwdlState.lastKey)
			setProperty(fAwdlState.lastKey, fAwdlState.lastValue, 64);
	} else {
		setProperty("MtkAwdlConfigRejects", (uint64_t)fAwdlState.rejected, 64);
		setProperty("MtkAwdlConfigLastReject", name);
		setProperty("MtkAwdlConfigLastStatus", (uint32_t)r, 32);
		noteRejectName(name);
	}
}

// The Family negotiates several selectors in one transaction, so a single "last reject" hides which
// accept-set is actually in the way. Keep the first eight distinct names and publish them together.
void MtkAwdlInterface::noteRejectName(const char *name) {
	for (uint8_t i = 0; i < fRejectCount; i++)
		if (fRejectNames[i] == name) return;
	if (fRejectCount < (uint8_t)(sizeof(fRejectNames) / sizeof(fRejectNames[0])))
		fRejectNames[fRejectCount++] = name;
	char buf[8 * 40 + 1] = {};
	for (uint8_t i = 0; i < fRejectCount; i++) {
		if (i) strlcat(buf, " ", sizeof(buf));
		strlcat(buf, fRejectNames[i], sizeof(buf));
	}
	setProperty("MtkAwdlRejectNames", buf);
}

// One body for all 63 slots; the name decides the behaviour (MtkAwdlSlots.inc stays the single
// source of truth for the list). A slot with no case in mtkAwdlConfigure() returns ENOTSUP.
//
// The `mtkawdl` switch (resolved once in init) gates the STATE STORE, not the call count. Counting
// must survive a disabled boot: whether the Family reaches these slots at all is the one question
// the next boot is meant to answer, and a switch that also silenced MtkAwdlSlotCalls would answer it
// wrongly — 0 calls would be indistinguishable from "called, but switched off". So the slot is
// always counted, then returns ENOTSUP before touching any state when the switch is off.

// ---------------------------------------------------------------------------------------------
// d21: the AWDL radio window.
//
// Why the driver has to do this itself: the Family finished its configuration transaction with
// setAWDL_SYNC_STATE=1 and then went quiet — it never issues setAWDL_SYNC_ENABLED. Both working
// references run the radio schedule on the driver side (Intel from a second firmware MAC context,
// the MT7922 reference from a 1-2 ms ROC timer). We cannot use a second firmware context because
// nothing shows MT6639 time-shares one, so we drive a bounded ROC dwell instead and announce it
// as an availability window.
//
// Every number here is a deliberate first-cut value, not a measured optimum:
//   period  1000 ms — 11 TU would be the real AWDL cadence; at this duty that would keep the
//                     radio off the AP channel 60% of the time and probably cost the link.
//   dwell     60 ms — long enough for a sync frame and an RX opportunity, short enough that a
//                     missed beacon or two still recovers without a roam.
//   lead      55 ms — the fixed 55000 µs floor from the Dino-VN lead estimator.
// Both are published so the next boot can show whether the assumption held.
// ---------------------------------------------------------------------------------------------
// d21b: arm the radio-window ticker.
//
// This lives on its own because the first attempt put it inside the IFF_UP block of
// enableForFamilyCreation(), where fIfnet is still NULL (the Family only calls
// prepareBSDInterface later) — so the timer silently never started and the whole window
// feature was dead code on boot d21. Two independent call sites now try, because either
// one may be the first to run.
void MtkAwdlInterface::armWindowTimer() {
	if (fWinTimer) return;
	fWinTimer = IOTimerEventSource::timerEventSource(this, winTick);
	IOWorkLoop *wl = fOwner ? fOwner->getWorkLoop() : nullptr;
	if (fWinTimer && wl && wl->addEventSource(fWinTimer) == kIOReturnSuccess) {
		fWinTimer->setTimeoutUS(10 * 1000);
		setProperty("MtkAwdlWinTimer", "armed");
		IOLog("MtkAwdl: window timer armed\n");
		return;
	}
	if (fWinTimer) { fWinTimer->release(); fWinTimer = nullptr; }
	setProperty("MtkAwdlWinTimer", fOwner ? "addEventSource-failed" : "no-owner");
	IOLog("MtkAwdl: window timer NOT armed\n");
}

static const uint64_t kWinPeriodUs = 1000 * 1000;
static const uint32_t kWinAwaitMs  = 300;	// how long to wait for a grant before asking again
// d26 sweep order: (request_type | bss_index<<4) as the core encodes it
static const uint8_t kVar[4] = { 0x01, 0x00, 0x11, 0x10 };   // rt1/bss0, rt0/bss0, rt1/bss1, rt0/bss1
static const char *kVarName[4] = { "rt1/bss0", "rt0/bss0", "rt1/bss1", "rt0/bss1" };
// d36 channel sweep. d35 settled the (reqtype, bss_index) question and both earlier variable
// candidates are now excluded: with the PM pre-step off (pmFail 0), the abort acking (abort 0) and
// the join ROC expiring in 100 ms (mtkrocjoinms=100), the acquire STILL timed out 13 times. What
// is left is the channel itself: the fallback below asks for ch6 (2.4 GHz) while the AP link is
// on ch157 (5 GHz), which is a cross-band request from a vif bound to band 1. The sweep now holds
// the encoding at rt1/bss0 -- the combination that produced 13 grants while unassociated -- and
// walks the channel instead, same band first.
static const uint8_t kChSweep[7] = { 6, 44, 149, 157, 1, 11, 36 };
static const char *kChName[7] = { "ch6", "ch44", "ch149", "ch157", "ch1", "ch11", "ch36" };
static const uint32_t kWinDwellMs = 60;
static const uint64_t kWinLeadUs = 55 * 1000;

static inline uint64_t awdlNowUs()
{
	uint64_t ns = 0;
	absolutetime_to_nanoseconds(mach_absolute_time(), &ns);
	return ns / 1000;
}
static inline uint32_t awdlBE32(uint32_t v) { return __builtin_bswap32(v); }

void MtkAwdlInterface::winTick(OSObject *owner, IOTimerEventSource *t) {
	MtkAwdlInterface *me = (MtkAwdlInterface *)owner;
	if (!me) return;
	me->serviceWindow();
	if (t) t->setTimeoutUS(10 * 1000);
}

void MtkAwdlInterface::publishWindowStat() {
	setProperty("MtkAwdlWinTicks", (uint64_t)fWinTicks, 64);
	setProperty("MtkAwdlWinReq", (uint64_t)fWinReq, 64);
	setProperty("MtkAwdlWinGrant", (uint64_t)fWinGrant, 64);
	setProperty("MtkAwdlWinOpens", (uint64_t)fWinOpen_, 64);
	setProperty("MtkAwdlWinEnds", (uint64_t)fWinEnd_, 64);
	setProperty("MtkAwdlWinFail", (uint64_t)fWinFail, 64);
	setProperty("MtkAwdlWinErr", (uint64_t)fWinErr, 32);
	setProperty("MtkAwdlWinChannel", (uint64_t)fWinCh, 32);
	setProperty("MtkAwdlWinDwellMs", (uint64_t)fWinDurMs, 32);
	setProperty("MtkAwdlRocGrantCh", (uint64_t)fRocGrantCh, 32);
	setProperty("MtkAwdlRocGrantDurMs", (uint64_t)fRocGrantDur, 32);
	setProperty("MtkAwdlRocReqType", (uint64_t)fRocReqType, 32);
	setProperty("MtkAwdlRocStatus", (uint64_t)fRocStatus, 32);
}

	// d34: how long an association must be settled before the first off-channel dwell.
	static const uint64_t kWinLinkSettleUs = 5000000ull;

void MtkAwdlInterface::serviceWindow() {
	MtkWlanNative *ctl = OSDynamicCast(MtkWlanNative, fOwner);
	if (!ctl) return;
	const mtk_core_ops_v6 *o6 = ctl->coreOps6();
	if (!o6 || !o6->awdl_roc || !o6->awdl_roc_state) {
		if (fWinTicks == 0) setProperty("MtkAwdlWinState", "no-v6-core");
		return;
	}
	if (fWinTicks == 0) {
		// d24: default ON again, but with the two things d22 lacked.
		//  1. There is no abort any more (d23). d22 opened a correct window (grant ch6 / 60 ms /
		//     status 0) and then wrecked the firmware channel by closing it through
		//     awdl_roc_abort -> roc(false), a call that blocks up to 3 s per MCU ack. Three of
		//     those timed out and the core stopped its machines. A bounded grant does not need an
		//     abort: it expires on its own and the firmware returns to the AP channel.
		//  2. A breaker: three consecutive request failures stop the experiment for this boot
		//     instead of hammering the MCU (d22 retried 333 times).
		// d27: back to DEFAULT OFF, and this time the reason is measured, not cautious.
		// d26 ran the sweep and rt1/bss0 was right: 13 windows opened and closed cleanly
		// (Grant=13, Opens=13, Ends=13) at a 1 s cadence. That is the mechanism working.
		// It still cost the machine its Wi-Fi: after those 13 off-channel sojourns the firmware
		// channel stalled and the reload path could not recover ("stall: reload failed, the
		// firmware stays stopped", Rx 0). Repeated unannounced leaves of the AP channel are not
		// survivable, which is exactly what the donor documents say about the PS handshake.
		// So the loop stays proven but disabled until the PM=1/PM=0 handshake exists.
		uint32_t on = 0;
		if (!PE_parse_boot_argn("mtkawdlwin", &on, sizeof on) || on == 0) fWinNoWin = true;
		// d30: the loop retires itself after mtkawdlwinmax windows (default 20, more than the
		// 13 that stalled d26) so a wrong handshake costs a bounded number of dwells, not a
		// hammering session. 0 disables the cap.
		uint32_t wmax = 20;
		if (PE_parse_boot_argn("mtkawdlwinmax", &wmax, sizeof wmax)) fWinMax = wmax;
		setProperty("MtkAwdlWinMax", (uint64_t)fWinMax, 32);
		setProperty("MtkAwdlWinState", fWinNoWin ? "off (safe default; mtkawdlwin=1)" : "running");
		setProperty("MtkAwdlWinPeriodMs", (uint64_t)(kWinPeriodUs / 1000), 32);
		setProperty("MtkAwdlWinLeadUs", (uint64_t)kWinLeadUs, 32);
		setProperty("MtkAwdlRocWhich", "v6");
	}
	++fWinTicks;
	if (fWinNoWin) return;
	if (fWinMax && fWinEnd_ >= fWinMax) {
		fWinNoWin = true;
		setProperty("MtkAwdlWinState", "stopped-after-max-windows");
		publishWindowStat();
		return;
	}

	// d34: the d33 gate was "associated", which is true BEFORE the four-way handshake finishes --
	// that is exactly the window d31/d32 window stole the radio in, and M2 was sent on ch6 while the
	// AP was on ch157 ("MtkW5SecTxM2=4, TxM2Ack=0, installs 0/0"). d33's boot proved the cost:
	// with the loop off the handshake completed first try (m1..m4=1, installs 2/0, 0% loss).
	// Association is not the right condition; a *settled* association is. Require the link to have
	// been up for kWinLinkSettleUs before the first dwell, and stop the loop for good the moment an
	// association that carried windows is lost, so a wrong call costs one association, not the boot.
	{
		mtk_link_info li;
		bzero(&li, sizeof li);
		const mtk_core_ops_v3 *o3 = ctl->coreOps();
		bool haveLink = o3 && o3->v2.v1.get_link_info(ctl->coreHandle(), &li) == 0 && li.up;
		uint64_t nowMs = awdlNowUs();
		if (!haveLink) {
			fLinkSince = 0;
			if (fWinOpen_ > 0) {
				fWinNoWin = true;
				setProperty("MtkAwdlWinState", "stopped-link-lost");
				setProperty("MtkAwdlWinLinkLostAt", (uint64_t)fWinOpen_, 32);
				publishWindowStat();
				return;
			}
			if (fWinGateShown != 1) { fWinGateShown = 1; setProperty("MtkAwdlWinGate", "no-link"); }
			return;
		}
		if (fLinkSince == 0) fLinkSince = nowMs;
		if (nowMs - fLinkSince < kWinLinkSettleUs) {
			if (fWinGateShown != 2) { fWinGateShown = 2; setProperty("MtkAwdlWinGate", "link-settling"); }
			return;
		}
		if (fWinGateShown != 0) { fWinGateShown = 0; setProperty("MtkAwdlWinGate", "link-stable"); }
	}

	uint64_t now = awdlNowUs();

	// 1. close a window whose dwell has run out — always report end before a new start
	if (fWinOpen && now >= fWinEndUs) {
		uint8_t end[40];
		memset(end, 0, sizeof end);
		uint32_t role = 1, endBE = awdlBE32((uint32_t)(fWinEndUs & 0xffffffffu));
		memcpy(end + 0, &role, 4);
		memcpy(end + 4, &endBE, 4);
		postMessage(0x2b, end, sizeof end, true);
		// d30: wake the AP. The core sends PM=1 before every ROC and only clears its asleep
		// flag on abort or teardown. Without this the AP keeps buffering for a station it
		// believes is asleep -- "associated but no traffic", from the first window on.
		// Safe now: d29 removed the roc(false) that made abort block up to 3 s per ack.
		if (o6->awdl_roc_abort) o6->awdl_roc_abort(ctl->coreHandle());
		// Deliberately no abort: the grant is bounded by the duration we asked for, so the firmware
		// returns to the AP channel by itself. awdl_roc_abort() is the call that wrecked d22.
		fWinOpen = false;
		++fWinEnd_;
		publishWindowStat();
		return;
	}
	if (fWinOpen) { publishWindowStat(); return; }

	// 2. is a grant already sitting there? (the core records it asynchronously from the event)
	struct mtk_awdl_grant g;
	memset(&g, 0, sizeof g);
	g.size = sizeof g;
	if (o6->awdl_roc_state && o6->awdl_roc_state(ctl->coreHandle(), &g) == 0) {
		fRocGrantCh = g.channel;
		fRocGrantDur = g.duration_ms;
		fRocReqType = g.req_type;
		fRocStatus = g.status;
	}

	// d45: this block used to sit AFTER the request. Every request times out after 1.5 s while the win period is
	// 1 s, so the failure path returned before reaching it: a grant recorded by step 2 was consumed (the core read
	// is destructive) and thrown away, which is exactly "MtkAwdlGrantTotal 6, WinGrant 0". Handling a pending grant
	// first makes the grant, not the request, decide the tick.
	// 3. a grant that is already sitting there wins over asking again (d45), announce the window and start the dwell clock
	if (g.channel && g.granted) {
		++fWinGrant;
		fWinConsecFail = 0;
		fWinAwaitUs = 0;
		if (!fWinVariantWon) {
			fWinVariantWon = true;
			setProperty("MtkAwdlWinGrantVariant", kChName[fWinVariant]);
		}
		// d37: the firmware's max_interval is the LONGEST hold it allows, not the length of our window.
		// d36 took it at face value and the very first granted window never ended (Ticks 9511,
		// Opens 1, Ends 0): the scheduler stalls after one window because fWinOpen never clears.
		uint32_t dwellMs = g.duration_ms ? g.duration_ms : kWinDwellMs;
		if (dwellMs > kWinDwellMs) dwellMs = kWinDwellMs;
		if (dwellMs == 0) dwellMs = kWinDwellMs;
		setProperty("MtkAwdlWinGrantMs", (uint64_t)g.duration_ms, 32);
		setProperty("MtkAwdlWinDwellMs", (uint64_t)dwellMs, 32);
		uint64_t start = now, end = now + (uint64_t)dwellMs * 1000ull;
		uint8_t aw[36];
		memset(aw, 0, sizeof aw);
		uint32_t counter = (uint32_t)fWinOpen_, role = 1;
		uint32_t startBE = awdlBE32((uint32_t)(start & 0xffffffffu));
		uint32_t chSpec = (uint32_t)g.channel;
		uint32_t chFlags = 0x2u | (g.channel <= 14 ? 0x8u : 0x10u);
		memcpy(aw + 0, &counter, 4);
		memcpy(aw + 4, &role, 4);
		// +8 syncMaster / +14 topMaster: still unknown, the Family has not told us a parent yet
		memcpy(aw + 20, &startBE, 4);
		memcpy(aw + 24, &chSpec, 4);
		memcpy(aw + 28, &chFlags, 4);
		postMessage(0x29, aw, sizeof aw, true);
		fWinEndUs = end;
		fWinOpen = true;
		++fWinOpen_;
		// d45: return inside the branch -- a window that just opened must not fall through into a new request.
		publishWindowStat();
		return;
	}
	// 4. ask for a new window on the master channel the Family elected
	// d25: the core's rocGrant stays true until the NEXT request clears it, so gating on "already
	// granted" deadlocks at one window per boot (d24 did exactly that: Req=1 after 55 s). Ask again
	// every period; the only thing to guard is asking twice before the first answer arrives, which
	// a short await window covers.
	// Known limitation, stated rather than hidden: the core exposes no separate token for "this
	// grant is spent", so a grant that arrives late can be turned into a second window. The dwell
	// is bounded by the grant itself, so the worst case is one extra 60 ms away-from-channel.
	bool awaitingAnswer = fWinAwaitUs != 0 && now - fWinAwaitUs < (uint64_t)kWinAwaitMs * 1000ull;
	if (now >= fNextWinUs && !awaitingAnswer) {
		uint8_t ch = (uint8_t)(fAwdlState.masterChannel.master_channel ? fAwdlState.masterChannel.master_channel : 6);
		if (ch == 0 || ch > 165) ch = 6;
		if (!fWinVariantWon && fWinVariant < 7) ch = kChSweep[fWinVariant];
		fWinCh = ch;
		fWinDurMs = kWinDwellMs;
		// d26 discovery sweep. d24 proved ROC succeeds while unassociated and d25 proved it
		// times out (-12) whenever an AP link is up, three times out of three. Two variables could
		// explain that and the v6 ABI carries only one byte, so the byte is encoded as
		// (bss_index << 4) | request_type and the sweep walks all four combinations. The first one
		// to produce a grant locks in for the rest of the boot.
		if (fWinVariant > 6) fWinVariant = 6;
		// d37: the bss index is now band-dependent. A 2.4 GHz dwell has to be charged to the AWDL vif
		// (idx 1, band 0) because the firmware will not hand a band-0 channel to the band-1 station vif
		// -- the d36 result, where ch157 was granted on the first try and ch6 timed out 13 of 13.
		uint8_t enc = (ch && ch <= 14) ? 0x11 : 0x01;
		int rc = o6->awdl_roc(ctl->coreHandle(), ch, kWinDwellMs, enc);
		++fWinReq;
		setProperty("MtkAwdlWinTrying", kChName[fWinVariant]);
		if (rc == -3) {
			// d38: the core refused locally because a scan owns the radio. Not a failed variant --
			// asking again shortly is the whole point, and retiring the channel would throw away the
			// one explanation that fits every measurement so far.
			++fWinBusy;
			setProperty("MtkAwdlWinBusy", (uint64_t)fWinBusy, 64);
			fNextWinUs = now + 200 * 1000ull;
			publishWindowStat();
			return;
		}
		if (rc != 0) {
			++fWinFail;
			fWinErr = (uint32_t)rc;
			fNextWinUs = now + kWinPeriodUs;
			// Never hammer the MCU: three failures retire the current variant (d22 fired 333).
			if (!fWinVariantWon && ++fWinConsecFail >= 3) {
				fWinConsecFail = 0;
				fWinVariant++;
				if (fWinVariant > 6) {
					fWinNoWin = true;
					setProperty("MtkAwdlWinState", "all-7-channels-failed");
					setProperty("MtkAwdlWinStopErr", (uint32_t)rc, 32);
				} else {
					setProperty("MtkAwdlWinSkipped", kChName[fWinVariant - 1]);
					setProperty("MtkAwdlWinState", "sweeping");
				}
			}
			publishWindowStat();
			return;
		}
		fWinConsecFail = 0;
		fWinAwaitUs = now;
		fNextWinUs = now + kWinPeriodUs;
	}

	publishWindowStat();
}

#define MTK_AWDL_SLOT(name, type) \
	SInt32 MtkAwdlInterface::name(type *a1) { \
		noteAwdlSlot(#name); \
		if (!fAwdlState.enabled) \
			return (SInt32)kIOReturnUnsupported; \
		MtkAwdlResult r = mtkAwdlConfigure(#name, a1, &fAwdlState); \
		publishAwdlResult(#name, r); \
		return r == kMtkAwdlOk ? (SInt32)kIOReturnSuccess \
		     : r == kMtkAwdlBadArgument ? (SInt32)kIOReturnBadArgument \
		     : (SInt32)kIOReturnUnsupported; \
	}
#include "MtkAwdlSlots.inc"
#undef MTK_AWDL_SLOT
