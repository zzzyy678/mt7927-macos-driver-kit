// MtkAwdlAbi — the apple80211_awdl_* request structs the P2-A slots copy in and out.
//
// abi/25G241/IO80211AWDLProtocol.h only forward-declares these types (kcabi reads the vtable, not
// the ioctl payloads) and Kernel.framework does not ship them, so the definitions have to live
// somewhere. This header is deliberately dependency-free: plain C types and __builtin_offsetof, so
// the kext (tabs, no RTTI/exceptions) and the host test can both include it.
//
// Layout evidence, strongest first:
//   1. REV/reference/mt7922-awdl/notes/awdl-interface-inventory-20261104.txt — the reference (same
//      macOS 26 slot layout as ours) says getAWDL_SYNC_STATE is a "24-byte shape" and the channel
//      sequence is the 0x190-byte blob.
//   2. research/clones/Dino-VN~MtkWireless/kext/Wifi/vendor/include/Airport/apple80211_ioctl.h —
//      the only local header written against 25G241; it static_asserts sizeof(sync_state)==0x18,
//      sizeof(sync_params)==0x18, sizeof(election_rssi_thresholds)==0x14 and the 0x190 sequence.
//   3. The older HackSucks/Arxusion/itlwm/OpenIntelWireless headers agree on every struct we use
//      except that they still carry the pre-Tahoe 8-byte sync_state and the 0x14/0x10-byte
//      sync_params/rssi_thresholds. They target Sonoma-era ioctls, so they are not used here.
//
// Where the two lineages disagree the sizes below follow (1)+(2), unless the reference's
// input-constraint table states the byte count the Family passes (see sync_params); in that case the
// field is carried verbatim rather than dropped, because a getter that echoes only a prefix leaves
// the tail of the caller's buffer uninitialised.
#pragma once

// The family's ioctl version is 1 on 25G241 (apple80211_version, APPLE80211_VERSION).
enum { kMtkAwdlAbiVersion = 1 };

// Largest legal 802.11 frame body; a sync frame template can never exceed it.
enum { kMtkAwdlTemplateMax = 0x900 };

// Channel sequence is a fixed 0x190-byte blob on every header lineage. Only the 12-byte header is
// interpreted (all lineages place these bytes identically); the descriptors after it are copied
// verbatim, which keeps the echo correct whether the build uses 3-byte or 0xc-byte descriptors.
enum { kMtkAwdlChannelSequenceSize = 0x190 };

struct apple80211_awdl_sync_enabled {
	unsigned int version;	// +0x00
	unsigned int unk1;	// +0x04
	unsigned int enabled;	// +0x08
} __attribute__((packed));

struct apple80211_awdl_sync_params {
	unsigned int version;				// +0x00
	unsigned int availability_window_length;	// +0x04
	unsigned int availability_window_period;	// +0x08
	unsigned int extension_length;			// +0x0c
	unsigned int synchronization_frame_period;	// +0x10
	unsigned int non_election_master;		// +0x14
	// 0x18, not the pre-Tahoe 0x14: the reference's input-constraint table gives selector 116 an
	// input size of 24 bytes, which is direct evidence about the buffer the Family passes. The last
	// field is copied verbatim, never interpreted (the reference's own rule: keep every field,
	// invent no units).
} __attribute__((packed));

struct apple80211_awdl_sync_state {
	unsigned int version;		// +0x00
	unsigned int state;		// +0x04
	unsigned char master[6];	// +0x08
	unsigned char reserved[2];	// +0x0e
	unsigned int flags;		// +0x10
	unsigned char mode_flags;	// +0x14
	unsigned char reserved2[3];	// +0x15
} __attribute__((packed));

struct apple80211_awdl_election_id {
	unsigned int version;		// +0x00
	unsigned int election_id;	// +0x04
} __attribute__((packed));

struct apple80211_awdl_election_metric {
	unsigned int version;	// +0x00
	unsigned int metric;	// +0x04
} __attribute__((packed));

struct apple80211_awdl_presence_mode {
	unsigned int version;	// +0x00
	unsigned int mode;	// +0x04
} __attribute__((packed));

struct apple80211_awdl_election_rssi_thresholds {
	unsigned int version;		// +0x00
	unsigned int unk1;		// +0x04
	unsigned int unk2;		// +0x08
	unsigned int unk3;		// +0x0c
	int peer_rssi_threshold;	// +0x10
	// 0x14, not the pre-Tahoe 0x10: the Dino-VN header — the only local header written against
	// 25G241/Tahoe — ends this struct with peer_rssi_threshold and static_asserts 0x14 ("Tahoe RSSI
	// ioctl size"). The HackSucks/mtwlm header stops at 0x10 because it targets Sonoma-era ioctls.
	// The whole struct is stored and echoed; the field is kept verbatim (signed RSSI in dBm by the
	// name, but no unit is invented here).
} __attribute__((packed));

struct apple80211_awdl_channel_sequence_header {
	unsigned int version;		// +0x00
	unsigned char pad1;		// +0x04
	unsigned char length;		// +0x05
	unsigned char encoding;		// +0x06
	unsigned char step_count;	// +0x07
	unsigned char duplicate_count;	// +0x08
	unsigned char fill_channel;	// +0x09
	unsigned char pad2[2];		// +0x0a
} __attribute__((packed));

struct apple80211_awdl_sync_channel_sequence {
	apple80211_awdl_channel_sequence_header hdr;			// +0x000
	unsigned char body[kMtkAwdlChannelSequenceSize - 12];		// +0x00c
} __attribute__((packed));

struct apple80211_awdl_sync_frame_template {
	unsigned int version;	// +0x00
	unsigned int payload_len;// +0x04
	void *payload;		// +0x08 (x86_64)
} __attribute__((packed));

static_assert(sizeof(apple80211_awdl_sync_enabled) == 0x0c, "sync_enabled ABI");
static_assert(sizeof(apple80211_awdl_sync_params) == 0x18, "sync_params ABI (24-byte input)");
static_assert(sizeof(apple80211_awdl_sync_state) == 0x18, "sync_state ABI (macOS 26 24-byte shape)");
static_assert(sizeof(apple80211_awdl_election_id) == 0x08, "election_id ABI");
static_assert(sizeof(apple80211_awdl_election_metric) == 0x08, "election_metric ABI");
static_assert(sizeof(apple80211_awdl_presence_mode) == 0x08, "presence_mode ABI");
static_assert(sizeof(apple80211_awdl_election_rssi_thresholds) == 0x14,
	"rssi thresholds ABI (Tahoe 0x14, peer_rssi_threshold at +0x10)");
static_assert(sizeof(apple80211_awdl_channel_sequence_header) == 0x0c, "sequence header ABI");
static_assert(sizeof(apple80211_awdl_sync_channel_sequence) == 0x190, "sequence ABI");
static_assert(sizeof(apple80211_awdl_sync_frame_template) == 0x10, "sync frame template ABI");

static_assert(__builtin_offsetof(apple80211_awdl_sync_enabled, enabled) == 0x08, "enabled offset");
static_assert(__builtin_offsetof(apple80211_awdl_sync_params, synchronization_frame_period) == 0x10,
	"period offset");
static_assert(__builtin_offsetof(apple80211_awdl_sync_params, non_election_master) == 0x14,
	"non_election_master offset");
static_assert(__builtin_offsetof(apple80211_awdl_sync_state, master) == 0x08, "master offset");
static_assert(__builtin_offsetof(apple80211_awdl_sync_state, flags) == 0x10, "flags offset");
static_assert(__builtin_offsetof(apple80211_awdl_sync_state, mode_flags) == 0x14, "mode_flags offset");
static_assert(__builtin_offsetof(apple80211_awdl_sync_frame_template, payload) == 0x08, "payload offset");
static_assert(__builtin_offsetof(apple80211_awdl_election_rssi_thresholds, peer_rssi_threshold) == 0x10,
	"peer_rssi_threshold offset");
static_assert(__builtin_offsetof(apple80211_awdl_channel_sequence_header, length) == 0x05, "length offset");
static_assert(__builtin_offsetof(apple80211_awdl_channel_sequence_header, step_count) == 0x07,
	"step_count offset");

// APPLE80211_IOC_VIRTUAL_IF_CREATE (94) payload, the request that actually asks for awdl0.
// It arrives on IO80211InfraProtocol slot 558 (setVIRTUAL_IF_CREATE), not on the controller's
// createVirtualInterface: the Family passes the address it wants the new interface to use and the
// driver fills in the BSD name it got. 32 bytes packed; every local apple80211_ioctl.h copy
// (Dino-VN, HackSucks, laoxamac, ...) agrees field for field, and the reference measured the same
// 32-byte frame on 25G241 (REV/reference/mt7922-awdl/notes/1.2.79-awdl-system-create-20261104.txt).
struct apple80211_virt_if_create_data {
	unsigned int version;                      // +0
	unsigned char mac[6];                      // +4  address the Family wants this interface to use
	unsigned short unk1;                       // +10
	unsigned int role;                         // +12 6 = AWDL
	unsigned char bsd_name[16];                // +16 IFNAMSIZ, written back by the driver
} __attribute__((packed));

static_assert(sizeof(apple80211_virt_if_create_data) == 0x20, "virt_if_create is 32 bytes");
static_assert(__builtin_offsetof(apple80211_virt_if_create_data, mac) == 0x04, "mac offset");
static_assert(__builtin_offsetof(apple80211_virt_if_create_data, role) == 0x0c, "role offset");
static_assert(__builtin_offsetof(apple80211_virt_if_create_data, bsd_name) == 0x10, "bsd_name offset");

// 2026-11-13 d9: the only two selectors the Family actually got refused on a live boot
// (`MtkAwdlRejectNames = "setAWDL_BSSID setAWDL_PEER_TRAFFIC_REGISTRATION"`). Layouts are the
// Tahoe apple80211_ioctl.h ones (Dino-VN copy, lines 895 and 866); both are packed.
struct apple80211_awdl_bssid {
	unsigned int version;                      // +0
	unsigned char bssid[6];                    // +4  the AWDL BSSID the Family wants
	unsigned char unk_mac[6];                  // +10
} __attribute__((packed));
static_assert(sizeof(apple80211_awdl_bssid) == 0x10, "awdl_bssid is 16 bytes");

struct apple80211_awdl_peer_traffic_registration {
	unsigned int version;                      // +0
	unsigned char addr[6];                     // +4  peer address
	unsigned char pad[2];                      // +10
	unsigned int name_len;                     // +12
	char name[152];                            // +16
	unsigned int active;                       // +168
} __attribute__((packed));
static_assert(sizeof(apple80211_awdl_peer_traffic_registration) == 0xac, "peer traffic reg is 172 bytes");
static_assert(__builtin_offsetof(apple80211_awdl_peer_traffic_registration, name_len) == 0x0c, "name_len offset");
static_assert(__builtin_offsetof(apple80211_awdl_peer_traffic_registration, active) == 0xa8, "active offset");

// 2026-11-13 d10 boot: with BSSID and peer registration answered, the Family moved on and the only
// remaining refusal was setAWDL_MASTER_CHANNEL. These three are the same kind of record-only state
// the reference keeps: the Family elects, and the driver stores what it was told.
struct apple80211_awdl_master_channel {
	unsigned int version;                      // +0
	unsigned int master_channel;               // +4
} __attribute__((packed));
static_assert(sizeof(apple80211_awdl_master_channel) == 0x08, "awdl_master_channel is 8 bytes");

struct apple80211_awdl_secondary_master_channel {
	unsigned int version;                      // +0
	unsigned int secondary_master_channel;     // +4
} __attribute__((packed));
static_assert(sizeof(apple80211_awdl_secondary_master_channel) == 0x08, "awdl_secondary is 8 bytes");

struct apple80211_awdl_min_rate {
	unsigned int version;                      // +0
	unsigned char min_rate;                    // +4
} __attribute__((packed));
static_assert(sizeof(apple80211_awdl_min_rate) == 0x05, "awdl_min_rate is 5 bytes");

// 2026-11-13 d11 boot: master/secondary/min-rate are accepted now and the Family moved on; the only
// remaining refusal was setAWDL_EXTENSION_STATE_MACHINE_PARAMETERS. Five opaque words, pinned by the
// Tahoe header; the reference keeps this record-only too (its getter reads the firmware, ours echoes
// what the Family wrote, which is the same value the Family asked us to hold).
struct apple80211_awdl_extension_state_machine_parameter {
	unsigned int version;                      // +0
	unsigned int unk1;                         // +4
	unsigned int unk2;                         // +8
	unsigned int unk3;                         // +12
	unsigned int unk4;                         // +16
} __attribute__((packed));
static_assert(sizeof(apple80211_awdl_extension_state_machine_parameter) == 0x14,
	      "extension state machine is 20 bytes");
