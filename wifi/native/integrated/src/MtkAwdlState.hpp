// MtkAwdlState — the store-and-echo state behind the P2-A IO80211AWDLProtocol slots.
//
// This is the whole behaviour of P2-A, kept out of MtkAwdl.cpp so the host test in tests/ can
// exercise the same code the kext runs (no IOKit, no allocation, no libc). Everything here is a
// bounded copy or a version check:
//
//   * nothing touches the radio: no ROC, no TX, no channel switch, no register access, no timer;
//   * every request pointer comes from the Family, so sizes are validated before any copy;
//   * the frame template is captured into a fixed buffer and only its length and hash leave this
//     file (the bytes never become an IORegistry property).
//
// A slot whose name is not in the table below returns ENOTSUP. That is the fail-closed default the
// previous step established: a fabricated success is worse than a refusal, because the Family acts
// on what it is told.
//
// The whole table sits behind a default-off switch (MtkAwdlState::enabled, resolved from the
// `mtkawdl` boot-arg in MtkAwdl.cpp): with it off, every slot answers ENOTSUP and none of the
// behaviour below can affect a normal boot.
#pragma once
#include "MtkAwdlAbi.hpp"

enum MtkAwdlResult {
	kMtkAwdlOk = 0,
	kMtkAwdlBadArgument = 1,
	kMtkAwdlUnsupported = 2
};

struct MtkAwdlState {
	// The P2-A switch: resolved once at init() from the boot-arg (or default), never re-parsed per
	// call. Zeroed by mtkAwdlStateInit, so a slot that somehow runs before the switch is resolved
	// answers ENOTSUP instead of accepting a request.
	bool enabled;
	apple80211_awdl_sync_enabled syncEnabled;
	// d20: true once the Family has actually called setAWDL_SYNC_ENABLED. Until then the getter
	// answers from the interface-enabled state instead (see the getter branch for why).
	bool syncEnabledSet;
	apple80211_awdl_sync_params syncParams;
	apple80211_awdl_sync_state syncState;
	apple80211_awdl_election_id electionId;
	apple80211_awdl_election_metric electionMetric;
	apple80211_awdl_election_rssi_thresholds rssiThresholds;
	apple80211_awdl_presence_mode presence;
	apple80211_awdl_sync_channel_sequence channelSequence;
	apple80211_awdl_bssid bssid;
	// Peer traffic registration is recorded, never acted on: this driver has no firmware peer
	// session to open, so `MtkAwdlPeerTrafficMode` says "record-only" out loud. Refusing it instead
	// blocks the Family's whole AWDL configuration transaction, which is what 0.4.16d8 measured.
	unsigned char peerAddr[6];
	unsigned int peerActive;
	unsigned int peerNameLen;
	unsigned long long peerRegistrations;
	apple80211_awdl_master_channel masterChannel;
	apple80211_awdl_secondary_master_channel secondaryMasterChannel;
	apple80211_awdl_min_rate minRate;
	apple80211_awdl_extension_state_machine_parameter extStateMachine;
	unsigned char templateBytes[kMtkAwdlTemplateMax];
	unsigned int templateLength;
	unsigned int templateHash;
	unsigned long long setAttempts;
	unsigned long long setApplied;
	unsigned long long rejected;
	// The most recent accepted setter: which property to publish and with what value. Pointers are
	// string literals owned by this file.
	const char *lastKey;
	unsigned long long lastValue;
};

inline void mtkAwdlStoreZero(void *p, unsigned long n)
{
	unsigned char *b = static_cast<unsigned char *>(p);
	for (unsigned long i = 0; i < n; i++)
		b[i] = 0;
}

inline void mtkAwdlStateInit(MtkAwdlState *st)
{
	mtkAwdlStoreZero(st, sizeof(*st));
	// The P2-A store-and-echo layer is opt-in: enabled stays false (zeroed above) until the kext
	// resolves the `mtkawdl` boot-arg, so the default boot behaves exactly as before efd633c.
	// A getter must answer with a well-formed struct even before the Family sets anything: the
	// reference stages every ConfigurationState struct zeroed with version 1.
	st->syncEnabled.version = kMtkAwdlAbiVersion;
	st->syncEnabledSet = false;
	st->syncParams.version = kMtkAwdlAbiVersion;
	st->syncState.version = kMtkAwdlAbiVersion;
	st->electionId.version = kMtkAwdlAbiVersion;
	st->electionMetric.version = kMtkAwdlAbiVersion;
	st->rssiThresholds.version = kMtkAwdlAbiVersion;
	st->presence.version = kMtkAwdlAbiVersion;
	st->channelSequence.hdr.version = kMtkAwdlAbiVersion;
	st->bssid.version = kMtkAwdlAbiVersion;
	st->masterChannel.version = kMtkAwdlAbiVersion;
	st->secondaryMasterChannel.version = kMtkAwdlAbiVersion;
	st->minRate.version = kMtkAwdlAbiVersion;
	st->extStateMachine.version = kMtkAwdlAbiVersion;
}

// Resolve the switch once (after mtkAwdlStateInit, from the boot-arg). Kept as a function so the
// kext and the host test flip exactly the same bit.
inline void mtkAwdlStateSetEnabled(MtkAwdlState *st, bool on)
{
	st->enabled = on;
}

// Byte-wise helpers: the Family's structs are packed and their pointers are not guaranteed to be
// naturally aligned, so never dereference a multi-byte field through the raw pointer.
inline unsigned int mtkAwdlReadU32(const void *p)
{
	const unsigned char *b = static_cast<const unsigned char *>(p);
	return (unsigned int)b[0] | ((unsigned int)b[1] << 8) | ((unsigned int)b[2] << 16) |
	       ((unsigned int)b[3] << 24);
}

// strcmp without libc: the kext links no C++ runtime and the host test must not pull in string.h
// just for this.
inline bool mtkAwdlNameIs(const char *a, const char *b)
{
	while (*a && *a == *b) {
		a++;
		b++;
	}
	return *a == *b;
}

inline bool mtkAwdlNameHasPrefix(const char *name, const char *prefix)
{
	while (*prefix) {
		if (*name != *prefix)
			return false;
		name++;
		prefix++;
	}
	return true;
}

// A slot counts as a setter by its name (all 63 are get*/set*); the caller uses this to decide
// whether a successful call should republish the configuration properties.
inline bool mtkAwdlIsSetter(const char *name)
{
	return mtkAwdlNameHasPrefix(name, "set");
}

inline unsigned int mtkAwdlTemplateHash(const unsigned char *p, unsigned int n)
{
	// FNV-1a 32: enough to tell two templates apart in IORegistry without publishing the bytes.
	unsigned int h = 2166136261u;
	for (unsigned int i = 0; i < n; i++) {
		h ^= p[i];
		h *= 16777619u;
	}
	return h;
}

// The whole P2-A behaviour. `name` is the vtable slot name, `arg` the Family's request pointer.
// Returns kMtkAwdlOk / kMtkAwdlBadArgument / kMtkAwdlUnsupported; MtkAwdl.cpp maps those onto
// kIOReturnSuccess / kIOReturnBadArgument / kIOReturnUnsupported.
inline MtkAwdlResult mtkAwdlConfigure(const char *name, void *arg, MtkAwdlState *st)
{
	bool isSet;
	const char *suffix;

	// Default off: with the boot-arg absent or 0 the P2-A layer is inert. Answer ENOTSUP before
	// looking at the name or the argument, so nothing is stored, counted or published — the same
	// answer every slot gave before efd633c.
	if (!st->enabled)
		return kMtkAwdlUnsupported;

	if (mtkAwdlNameHasPrefix(name, "get")) {
		isSet = false;
		suffix = name + 3;
	} else if (mtkAwdlNameHasPrefix(name, "set")) {
		isSet = true;
		suffix = name + 3;
	} else {
		return kMtkAwdlUnsupported;
	}
	if (!arg)
		return kMtkAwdlBadArgument;
	if (isSet)
		st->setAttempts++;

	MtkAwdlResult r = kMtkAwdlUnsupported;
	const char *key = nullptr;
	unsigned long long value = 0;

	if (mtkAwdlNameIs(suffix, "AWDL_SYNC_ENABLED")) {
		apple80211_awdl_sync_enabled *d = static_cast<apple80211_awdl_sync_enabled *>(arg);
		if (!isSet) {
			// Reference getter: version 1, unk1 0, then the flag.
			d->version = kMtkAwdlAbiVersion;
			d->unk1 = 0;
			// d20: this getter is the LAST thing the Family does before it stops (measured d14..d19:
			// MtkAwdlSlotLast is always getAWDL_SYNC_ENABLED, MtkAwdlSyncEnabled stays 0). Answering
			// "not syncing" is consistent with it abandoning AWDL right there. The driver owns this
			// flag in both reference drivers (Dino-VN: Family sync-enable starts the engine; Intel:
			// their setEnabled() refuses enabled=1 until the driver has marked itself accepting), so
			// once the Family has created this interface we report the sync machinery as running.
			// st->syncEnabled.enabled (what Apple actually set) still wins when it sets one.
			unsigned int reported = st->syncEnabledSet ? (st->syncEnabled.enabled ? 1u : 0u)
			                                          : (st->enabled ? 1u : 0u);
			d->enabled = reported;
			key = "MtkAwdlSyncReported";
			value = reported;
			r = kMtkAwdlOk;
		} else if (mtkAwdlReadU32(&d->version) > kMtkAwdlAbiVersion || mtkAwdlReadU32(&d->enabled) > 1) {
			r = kMtkAwdlBadArgument;
		} else {
			st->syncEnabled = *d;
			st->syncEnabledSet = true;
			key = "MtkAwdlSyncEnabled";
			value = st->syncEnabled.enabled;
			r = kMtkAwdlOk;
		}
	} else if (mtkAwdlNameIs(suffix, "AWDL_SYNC_PARAMS")) {
		apple80211_awdl_sync_params *d = static_cast<apple80211_awdl_sync_params *>(arg);
		if (!isSet) {
			*d = st->syncParams;
			r = kMtkAwdlOk;
		} else if (mtkAwdlReadU32(&d->version) > kMtkAwdlAbiVersion) {
			r = kMtkAwdlBadArgument;
		} else if (mtkAwdlReadU32(&d->availability_window_length) != 16 ||
			   mtkAwdlReadU32(&d->availability_window_period) != 16 ||
			   mtkAwdlReadU32(&d->extension_length) != 16 ||
			   mtkAwdlReadU32(&d->synchronization_frame_period) != 110) {
			// The reference accepts exactly one timing set (16/16/16/110) and answers
			// ENOTSUP otherwise rather than pretending to have applied it.
			r = kMtkAwdlUnsupported;
		} else {
			st->syncParams = *d;
			key = "MtkAwdlSyncFramePeriod";
			value = st->syncParams.synchronization_frame_period;
			r = kMtkAwdlOk;
		}
	} else if (mtkAwdlNameIs(suffix, "AWDL_SYNC_STATE")) {
		apple80211_awdl_sync_state *d = static_cast<apple80211_awdl_sync_state *>(arg);
		if (!isSet) {
			*d = st->syncState;
			r = kMtkAwdlOk;
		} else if (mtkAwdlReadU32(&d->version) > kMtkAwdlAbiVersion) {
			r = kMtkAwdlBadArgument;
		} else {
			// Staged only: the reference starts/stops its engine here, this driver has no
			// AWDL engine, so the mode is recorded and echoed and nothing else happens.
			st->syncState = *d;
			key = "MtkAwdlSyncState";
			value = st->syncState.state;
			r = kMtkAwdlOk;
		}
	} else if (mtkAwdlNameIs(suffix, "AWDL_ELECTION_ID")) {
		apple80211_awdl_election_id *d = static_cast<apple80211_awdl_election_id *>(arg);
		if (!isSet) {
			*d = st->electionId;
			r = kMtkAwdlOk;
		} else if (mtkAwdlReadU32(&d->version) > kMtkAwdlAbiVersion) {
			r = kMtkAwdlBadArgument;
		} else {
			st->electionId = *d;
			key = "MtkAwdlElectionId";
			value = st->electionId.election_id;
			r = kMtkAwdlOk;
		}
	} else if (mtkAwdlNameIs(suffix, "AWDL_ELECTION_METRIC")) {
		apple80211_awdl_election_metric *d = static_cast<apple80211_awdl_election_metric *>(arg);
		if (!isSet) {
			*d = st->electionMetric;
			r = kMtkAwdlOk;
		} else if (mtkAwdlReadU32(&d->version) > kMtkAwdlAbiVersion) {
			r = kMtkAwdlBadArgument;
		} else {
			st->electionMetric = *d;
			key = "MtkAwdlElectionMetric";
			value = st->electionMetric.metric;
			r = kMtkAwdlOk;
		}
	} else if (mtkAwdlNameIs(suffix, "AWDL_BSSID")) {
		// The Family tells the vif which BSSID to answer on (a real Mac uses 00:25:00:ff:94:73).
		// Recording and echoing it is honest: nothing on the radio side consumes it yet, and a getter
		// that returned a different value would make the Family think the vif was reconfigured.
		apple80211_awdl_bssid *d = static_cast<apple80211_awdl_bssid *>(arg);
		if (!isSet) {
			*d = st->bssid;
			r = kMtkAwdlOk;
		} else if (mtkAwdlReadU32(&d->version) > kMtkAwdlAbiVersion) {
			r = kMtkAwdlBadArgument;
		} else {
			st->bssid = *d;
			key = "MtkAwdlBssidHash";
			value = mtkAwdlTemplateHash(st->bssid.bssid, sizeof(st->bssid.bssid));
			r = kMtkAwdlOk;
		}
	} else if (mtkAwdlNameIs(suffix, "AWDL_PEER_TRAFFIC_REGISTRATION")) {
		// Record-only, and it says so: MtkAwdlPeerTrafficMode is published as "record-only" and the
		// counter is explicit, because the driver opens no firmware peer session. Refusing it (the
		// 0.4.16d8 behaviour) aborts the Family's configuration transaction, so nothing further can
		// ever be observed; accepting it while stating that no traffic is registered is the smaller
		// lie. Only the version, the peer address and the active flag are read; the 152-byte service
		// name is not interpreted and not published.
		apple80211_awdl_peer_traffic_registration *d =
			static_cast<apple80211_awdl_peer_traffic_registration *>(arg);
		if (!isSet) {
			r = kMtkAwdlUnsupported;   // no getter: the reference has none either
		} else if (mtkAwdlReadU32(&d->version) > kMtkAwdlAbiVersion) {
			r = kMtkAwdlBadArgument;
		} else {
			for (unsigned int i = 0; i < sizeof(st->peerAddr); i++) st->peerAddr[i] = d->addr[i];
			st->peerActive = mtkAwdlReadU32(&d->active);
			st->peerNameLen = mtkAwdlReadU32(&d->name_len);
			st->peerRegistrations++;
			key = "MtkAwdlPeerRegistrations";
			value = st->peerRegistrations;
			r = kMtkAwdlOk;
		}
	} else if (mtkAwdlNameIs(suffix, "AWDL_MASTER_CHANNEL")) {
		// Record-only, same as the reference: the Family elects the master channel and tells the
		// driver. Nothing on the radio side hops yet, so this is reported state, not control.
		apple80211_awdl_master_channel *d = static_cast<apple80211_awdl_master_channel *>(arg);
		if (!isSet) {
			*d = st->masterChannel;
			r = kMtkAwdlOk;
		} else if (mtkAwdlReadU32(&d->version) > kMtkAwdlAbiVersion) {
			r = kMtkAwdlBadArgument;
		} else {
			st->masterChannel = *d;
			key = "MtkAwdlMasterChannel";
			value = st->masterChannel.master_channel;
			r = kMtkAwdlOk;
		}
	} else if (mtkAwdlNameIs(suffix, "AWDL_SECONDARY_MASTER_CHANNEL")) {
		apple80211_awdl_secondary_master_channel *d =
			static_cast<apple80211_awdl_secondary_master_channel *>(arg);
		if (!isSet) {
			*d = st->secondaryMasterChannel;
			r = kMtkAwdlOk;
		} else if (mtkAwdlReadU32(&d->version) > kMtkAwdlAbiVersion) {
			r = kMtkAwdlBadArgument;
		} else {
			st->secondaryMasterChannel = *d;
			key = "MtkAwdlSecondaryMasterChannel";
			value = st->secondaryMasterChannel.secondary_master_channel;
			r = kMtkAwdlOk;
		}
	} else if (mtkAwdlNameIs(suffix, "AWDL_EXTENSION_STATE_MACHINE_PARAMETERS")) {
		apple80211_awdl_extension_state_machine_parameter *d =
			static_cast<apple80211_awdl_extension_state_machine_parameter *>(arg);
		if (!isSet) {
			*d = st->extStateMachine;
			r = kMtkAwdlOk;
		} else if (mtkAwdlReadU32(&d->version) > kMtkAwdlAbiVersion) {
			r = kMtkAwdlBadArgument;
		} else {
			st->extStateMachine = *d;
			key = "MtkAwdlExtStateMachineUnk1";
			value = st->extStateMachine.unk1;
			r = kMtkAwdlOk;
		}
	} else if (mtkAwdlNameIs(suffix, "AWDL_MIN_RATE")) {
		apple80211_awdl_min_rate *d = static_cast<apple80211_awdl_min_rate *>(arg);
		if (!isSet) {
			*d = st->minRate;
			r = kMtkAwdlOk;
		} else if (mtkAwdlReadU32(&d->version) > kMtkAwdlAbiVersion) {
			r = kMtkAwdlBadArgument;
		} else {
			st->minRate = *d;
			key = "MtkAwdlMinRate";
			value = st->minRate.min_rate;
			r = kMtkAwdlOk;
		}
	} else if (mtkAwdlNameIs(suffix, "AWDL_ELECTION_RSSI_THRESHOLDS")) {
		apple80211_awdl_election_rssi_thresholds *d =
			static_cast<apple80211_awdl_election_rssi_thresholds *>(arg);
		if (!isSet) {
			// 0x14 on Tahoe: all five u32s, including peer_rssi_threshold at +0x10, are echoed.
			*d = st->rssiThresholds;
			r = kMtkAwdlOk;
		} else if (mtkAwdlReadU32(&d->version) > kMtkAwdlAbiVersion) {
			r = kMtkAwdlBadArgument;
		} else {
			st->rssiThresholds = *d;
			key = "MtkAwdlElectionRssiThreshold";
			value = st->rssiThresholds.unk3;
			r = kMtkAwdlOk;
		}
	} else if (mtkAwdlNameIs(suffix, "AWDL_PRESENCE_MODE")) {
		apple80211_awdl_presence_mode *d = static_cast<apple80211_awdl_presence_mode *>(arg);
		if (!isSet) {
			*d = st->presence;
			r = kMtkAwdlOk;
		} else if (mtkAwdlReadU32(&d->version) > kMtkAwdlAbiVersion) {
			r = kMtkAwdlBadArgument;
		} else {
			// The mode is recorded as sent. The reference also validates it because it
			// drives its scheduler; with no scheduler here there is nothing to validate
			// against, so the value is echoed rather than policed.
			st->presence = *d;
			key = "MtkAwdlPresenceMode";
			value = st->presence.mode;
			r = kMtkAwdlOk;
		}
	} else if (mtkAwdlNameIs(suffix, "AWDL_SYNCHRONIZATION_CHANNEL_SEQUENCE")) {
		apple80211_awdl_sync_channel_sequence *d =
			static_cast<apple80211_awdl_sync_channel_sequence *>(arg);
		if (!isSet) {
			*d = st->channelSequence;
			r = kMtkAwdlOk;
		} else if (mtkAwdlReadU32(&d->hdr.version) > kMtkAwdlAbiVersion) {
			r = kMtkAwdlBadArgument;
		} else if (d->hdr.length < 1 || d->hdr.length > 32 || d->hdr.encoding > 1) {
			// The reference's input table gives selector 129 these bounds (count@5 1..32,
			// encoding@6 0..1) and leaves channel-number checks to the backend, which we do not
			// have. The blob is 0x190 bytes on every build, so the copy itself cannot overflow.
			r = kMtkAwdlBadArgument;
		} else {
			st->channelSequence = *d;
			key = "MtkAwdlChannelSeqLength";
			value = st->channelSequence.hdr.length;
			r = kMtkAwdlOk;
		}
	} else if (mtkAwdlNameIs(suffix, "AWDL_SYNC_FRAME_TEMPLATE")) {
		apple80211_awdl_sync_frame_template *d = static_cast<apple80211_awdl_sync_frame_template *>(arg);
		if (isSet) {
			unsigned int len = mtkAwdlReadU32(&d->payload_len);
			if (mtkAwdlReadU32(&d->version) > kMtkAwdlAbiVersion || !d->payload || len == 0) {
				r = kMtkAwdlBadArgument;
			} else if (len > kMtkAwdlTemplateMax) {
				// Fixed buffer: an oversized template is refused, never truncated.
				r = kMtkAwdlBadArgument;
			} else {
				const unsigned char *p = static_cast<const unsigned char *>(d->payload);
				for (unsigned int i = 0; i < len; i++)
					st->templateBytes[i] = p[i];
				st->templateLength = len;
				st->templateHash = mtkAwdlTemplateHash(st->templateBytes, len);
				key = "MtkAwdlTemplateLength";
				value = st->templateLength;
				r = kMtkAwdlOk;
			}
		}
		// There is no reference getter for the template, so a get stays ENOTSUP.
	} else if (mtkAwdlNameIs(suffix, "AWDL_CONFIG")) {
		// The reference stages a config commit (its default is 0x73|3). The payload layout is not
		// known to either local header lineage, so only the versioned prefix is read; the call is
		// acknowledged and counted, no bytes are stored and nothing is applied.
		if (isSet && mtkAwdlReadU32(arg) <= kMtkAwdlAbiVersion) {
			key = "MtkAwdlConfigVersion";
			value = mtkAwdlReadU32(arg);
			r = kMtkAwdlOk;
		} else if (isSet) {
			r = kMtkAwdlBadArgument;
		}
	}

	if (isSet) {
		if (r == kMtkAwdlOk) {
			st->setApplied++;
			st->lastKey = key;
			st->lastValue = value;
		} else {
			st->rejected++;
		}
	}
	return r;
}
