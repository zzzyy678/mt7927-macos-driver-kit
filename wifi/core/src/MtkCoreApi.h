// <wtl> project: mtkwlan | file: src/MtkCoreApi.h | author: watchthelight </wtl>
// SPDX-License-Identifier: ISC
// The C interface between the MtkWlan core (IOService on the MT7925 PCI device) and a front end
// (MtkWlanEth here; later MtkWlanNative, a separate kext). Plain C on purpose: a front end in another
// kext gets this table through callPlatformFunction and needs no C++ library link to MtkWlan.
//
//   const struct mtk_core_ops *ops; void *core;
//   core_provider->callPlatformFunction(MTK_CORE_OPS_V1, false, &ops, &core, NULL, NULL);
//   then check ops->version == MTK_CORE_API_V1 and ops->size >= the size you were built with.
// Version 2 (0.9.0, W1) is a superset: MTK_CORE_OPS_V2 returns a struct mtk_core_ops_v2 whose first member is
// the v1 table (with version 2 in it), plus scan / results / join / disconnect / status, and accepts
// struct mtk_fe_callbacks_v2 (v1 callbacks + scan_done + join_result). A v1 front end (MtkWlanEth) keeps
// asking for MTK_CORE_OPS_V1 and gets exactly the v1 table it was built for.
//
// Threading (W0): the core runs one IOWorkLoop (its getWorkLoop()). The 1 ms tick, RX, block ack and
// rejoin all run on it, so every callback below is called with that work loop's gate held. A front end
// must make its own TX and enable/disable paths run on the same gate (MtkWlanEth returns the core's
// loop from getWorkLoop(), so IOGatedOutputQueue and the IONetworkController command gate share it).
// Callbacks must not sleep and must not call back into tx or set_enabled.

#ifndef MTK_CORE_API_H
#define MTK_CORE_API_H

#include <stdint.h>
#include <stddef.h>
#include "MtkScanChannelSet.h"
#include <sys/kernel_types.h>   // mbuf_t
#include "MtkUserApi.h"          // mtk_scan_result, mtk_join_params, mtk_status

#ifdef __cplusplus
extern "C" {
#endif

#define MTK_CORE_OPS_V1      "mtk-core-ops-v1"
#define MTK_CORE_OPS_V2      "mtk-core-ops-v2"
#define MTK_CORE_API_V1      1
#define MTK_CORE_API_V2      2
#define MTK_CORE_API_VERSION MTK_CORE_API_V1   // what a v1 front end (MtkWlanEth) is built against

// tx results: on OK and DROPPED the caller frees the mbuf; on STALL it keeps it and retries after tx_space
enum { MTK_TX_OK = 0, MTK_TX_DROPPED = 1, MTK_TX_STALL = 2 };

// What the front end gives the core (copied by set_callbacks). All called on the core work loop gate.
struct mtk_fe_callbacks {
    uint32_t version;                                   // MTK_CORE_API_V1, or V2 for mtk_fe_callbacks_v2
    uint32_t size;                                      // sizeof the struct passed
    void *ctx;                                          // passed back as the first argument
    mbuf_t (*rx_alloc)(void *ctx, uint32_t len);        // a packet of len bytes for one received Ethernet frame
    void (*rx)(void *ctx, mbuf_t m);                    // one Ethernet frame (DA, SA, type, payload); front end owns m
    void (*rx_flush)(void *ctx);                        // end of an RX batch (once per tick at most)
    void (*link)(void *ctx, int up, uint64_t speed);    // reported link changed (associated and enabled)
    void (*tx_space)(void *ctx);                        // a stalled tx can be retried
};

// A snapshot of the association (racy unless read on the gate)
struct mtk_link_info {
    uint32_t up;                // associated
    uint32_t enabled;           // front end enabled (set_enabled)
    uint8_t bssid[6];
    uint8_t channel;            // primary channel
    uint8_t bw;                 // 0 = 20, 1 = 40, 2 = 80 MHz
    uint8_t center;             // center channel
    uint8_t nss;                // spatial streams in use
    uint8_t ht, vht;            // HT / VHT association
    uint16_t aid;
    char ssid[33];
    uint8_t rf_band;            // former alignment byte: 0 legacy, 1/2/3 for 2.4/5/6 GHz
    uint64_t speed;             // what the core reports to the front end, bits/s
};

// What the core offers. `core` is the opaque handle returned next to the table.
struct mtk_core_ops {
    uint32_t version;           // MTK_CORE_API_V1 (from MTK_CORE_OPS_V1) or V2 (first member of mtk_core_ops_v2)
    uint32_t size;              // sizeof(struct mtk_core_ops) or sizeof(struct mtk_core_ops_v2)
    // Register (cb != NULL) or remove (cb == NULL) the front end; takes the gate itself, so call it from a
    // thread that does not hold it (start / stop). Returns 0, or -1 when another front end is registered
    // or the versions do not match.
    int (*set_callbacks)(void *core, const struct mtk_fe_callbacks *cb);
    // One Ethernet frame (14-byte header + payload, up to 1514 bytes). Gate held. Returns MTK_TX_*.
    int (*tx)(void *core, mbuf_t m);
    // The front end's interface was enabled / disabled (frames reach it and the link is reported only when
    // enabled). Gate held.
    void (*set_enabled)(void *core, int enabled);
    // The station MAC from NIC capability (fixed after bring-up, any thread). 0 on success.
    int (*get_mac)(void *core, uint8_t mac[6]);
    // Fill *out (any thread, racy off the gate). 0 on success.
    int (*get_link_info)(void *core, struct mtk_link_info *out);
};

// v2 callbacks (W1). Gate held, must not sleep; they may not call scan / join / disconnect back.
struct mtk_fe_callbacks_v2 {
    struct mtk_fe_callbacks v1;                         // v1.version = MTK_CORE_API_V2, v1.size = sizeof(this)
    void (*scan_done)(void *ctx, int status, uint32_t count);           // status 0, or -1 (timed out)
    void (*join_result)(void *ctx, int result, const uint8_t bssid[6]); // MTK_JOIN_* (OK = port open)
};

// v2 table. All of the new calls run with the core work loop gate held (a front end on the shared loop is
// already there; others use runAction). Return 0 on success, -1 bad argument, -2 busy / not ready.
struct mtk_core_ops_v2 {
    struct mtk_core_ops v1;
    // start a scan of every channel in the domain (results go to the BSS cache, scan_done when finished)
    int (*scan)(void *core);
    // copy up to max cache entries, best first; *count = how many were written
    int (*get_scan_results)(void *core, struct mtk_scan_result *out, uint32_t max, uint32_t *count);
    // join a network: open (MTK_KEY_NONE) or WPA2-PSK with a PMK. Replaces any current association and
    // stays the wanted network (rejoined after a loss) until disconnect. Result through join_result / status.
    int (*join)(void *core, const struct mtk_join_params *p);
    // leave the network and forget the wanted one; the open-network auto-join stays off until the next join
    int (*disconnect)(void *core);
    int (*get_status)(void *core, struct mtk_status *out);
};

// ---- version 3 (0.10.0): what the native IO80211 front end (MtkWlanNative.kext) needs beyond v2 ----------------------
// MTK_CORE_OPS_V3 returns a struct mtk_core_ops_v3 whose first member is the v2 table (version 3 in it) and accepts
// struct mtk_fe_callbacks_v2 with version MTK_CORE_API_V3 (same callbacks: RX stays mbuf based because the block-ack
// reorder buffer holds mbufs). v1 and v2 front ends are unaffected.
#define MTK_CORE_OPS_V3      "mtk-core-ops-v3"
#define MTK_CORE_API_V3      3
// A front end that could not start (the native kext declined its probe) tells the core so the Ethernet front end starts
// at once instead of after the fallback timer: callPlatformFunction(MTK_CORE_FE_DECLINED, false, (void *)reason, ...).
#define MTK_CORE_FE_DECLINED "mtk-core-fe-declined"
// 0.11.1: a front end that passed its probe claims the core at once: callPlatformFunction(MTK_CORE_FE_CLAIM, false, ...).
// The core then waits up to 90 s instead of 15 s before it starts the Ethernet front end, because the native interface
// start can sit in Apple's IO80211SkywalkInterface start for 0 to 26 s on 25G241 (measured 2026-10-18), and a front end
// that comes in after the fallback is refused for the whole boot. A claimed front end that gives up must still send
// MTK_CORE_FE_DECLINED, so the fallback does not wait out the window. An older core ignores the claim.
#define MTK_CORE_FE_CLAIM    "mtk-core-fe-claim"

// MTK_FE_ETHERNET / MTK_FE_NATIVE are in MtkUserApi.h (mtk_status.front_end reports the same value).
// set_mode flags: MTK_FE_KEEP_AUTOOPEN keeps the allow-listed open-network fallback while the native front end has no
// join path of its own (stage B/C boots); without it the native front end drives every join and the user client's join /
// disconnect answer busy.
enum { MTK_FE_KEEP_AUTOOPEN = 1 };
#define MTK_BSS_IE_MAX 512

// One cached BSS with everything the native scan-result event needs (fixed-size, copied out under the gate)
struct mtk_bss_info {
    uint8_t bssid[6];
    uint8_t channel;
    int8_t rssi;              // dBm, -127 unknown
    uint8_t ssid_len;
    uint8_t ssid[32];
    uint8_t security, akm, pairwise, group, flags;   // as mtk_scan_result
    uint8_t probe_resp;       // 1 = the last frame heard was a probe response, 0 = a beacon
    uint8_t rf_band;          // former padding, zero on old cores
    uint16_t capability;      // capability information field
    uint16_t beacon_interval; // TUs
    uint16_t ie_len;
    uint8_t six_width, six_center; // former padding, width 0/1/2/3, actual centre
    uint32_t age_ms;
    uint8_t ie[MTK_BSS_IE_MAX];
};

struct mtk_core_ops_v3 {
    struct mtk_core_ops_v2 v2;
    // which front end owns the data path and the joins; MTK_FE_* and MTK_FE_KEEP_AUTOOPEN. Gate held. 0 on success.
    int (*set_mode)(void *core, uint32_t mode, uint32_t flags);
    // the cached BSS at index (0 = best), with its IEs; -1 past the end. Gate held.
    int (*get_bss)(void *core, uint32_t index, struct mtk_bss_info *out);
    // the primary 20 MHz channels of the regulatory domain the core scans and joins. Any thread. *count written.
    int (*get_channels)(void *core, uint8_t *list, uint32_t max, uint32_t *count);
    // one Ethernet frame as bytes (14-byte header + payload, 60..1514); same results as tx. Gate held.
    int (*tx_bytes)(void *core, const uint8_t *frame, uint32_t len);
};

// ---- version 4 (0.11.0): the station address can change after bring-up ----------------------------------------------
// MTK_CORE_OPS_V4 returns a struct mtk_core_ops_v4 whose first member is the v3 table (version 4 in it) and accepts
// struct mtk_fe_callbacks_v2 with version MTK_CORE_API_V4 (same callbacks). macOS gives a Wi-Fi interface a private
// address per network through the native front end (IO80211MacAddressAgent, slot 470 on 25G241), and the firmware
// accepts unicast only for the own-MAC it was given in DEV_INFO: without this the station associates and DHCP never
// sees a reply (I-058).
#define MTK_CORE_OPS_V4      "mtk-core-ops-v4"
#define MTK_CORE_API_V4      4

struct mtk_core_ops_v4 {
    struct mtk_core_ops_v3 v3;
    // Change the station address: an association ends first (link callback as usual; the manager rejoins the wanted
    // network with the new address), then the firmware station interface is removed and added again with it. Gate
    // held, synchronous (milliseconds; 3 s on a firmware timeout). 0 on success or when unchanged, -1 bad argument
    // (multicast or all-zero), -2 the firmware refused it: the old address stays.
    int (*set_mac)(void *core, const uint8_t mac[6]);
};

// ---- version 5 (0.12.1): link rate details and the country code ----------------------------------------------------
// MTK_CORE_OPS_V5 returns a struct mtk_core_ops_v5 whose first member is the v4 table (version 5 in it). Callbacks are
// unchanged (a front end keeps registering with MTK_CORE_API_V4).
#define MTK_CORE_OPS_V5      "mtk-core-ops-v5"
#define MTK_CORE_API_V5      5

enum { MTK_PHY_LEGACY = 0, MTK_PHY_HT = 1, MTK_PHY_VHT = 2, MTK_PHY_HE = 3, MTK_PHY_EHT = 4 };

// The rate of the last data frame the firmware reported sending to the AP (TX status), or the negotiated maximum
// before the first report
struct mtk_rate_info {
    uint32_t size;              // sizeof(struct mtk_rate_info) the caller was built with; the core fills no more
    uint8_t phy;                // MTK_PHY_*
    uint8_t mcs;                // per-stream MCS (HT 0-7, VHT 0-9); 0 for legacy
    uint8_t nss;                // spatial streams
    uint8_t short_gi;           // 1 = 400 ns guard interval
    uint16_t bw_mhz;            // 20 / 40 / 80
    uint16_t from_txs;          // 1 = from a TX status record, 0 = the negotiated maximum
    uint32_t tx_kbps;           // the rate above in kbit/s
    uint32_t max_kbps;          // the best rate the association allows
    uint8_t max_mcs;            // highest per-stream MCS both sides support
    uint8_t ap_short_gi;        // the AP accepts a 400 ns guard interval at the association width
    uint8_t rf_band;            // former padding, 0 on old cores
    uint8_t eht_gi_plus1;        // 1..3 = 0.8, 1.6, 3.2 us from the peer WTBL; 0 = unavailable
};

struct mtk_core_ops_v5 {
    struct mtk_core_ops_v4 v4;
    // Fill *out up to out->size bytes. Any thread, racy off the gate like get_link_info. 0 on success, -2 not associated.
    int (*get_rate_info)(void *core, struct mtk_rate_info *out);
    // The country macOS wants (ISO 3166 alpha2, upper case, or "00"/"XZ" for the world rules). It is applied when no
    // join is in flight: the firmware's CLC power table for that country and the channel flags the core keeps for it.
    // Channels can only become more passive than the US set, never more active. Gate held. 0 queued or unchanged.
    int (*set_country)(void *core, const char alpha2[2]);
};

#ifdef __cplusplus
}
#endif

// ---- v6: the AWDL radio window -------------------------------------------------------------------------------------------
// Nothing inside IO80211Family ever asks the driver to put the radio on an AWDL channel: the driver has to take the radio
// itself and then tell the Family it is there. These three entries are the only way a front end can do that. The core owns
// the firmware ROC command (UNI_ROC 0x27) and its asynchronous grant; the front end owns the schedule.
struct mtk_awdl_grant {
    uint32_t size;              // caller sets sizeof(struct mtk_awdl_grant); the core copies at most this many bytes
    uint8_t channel;            // granted channel, 0 when no grant has been decoded yet
    uint8_t req_type;           // echoes what awdl_roc() asked for (the grant TLV returns it at +13)
    uint8_t status;             // firmware status byte of the grant, 0 = granted
    uint8_t granted;            // 1 once a grant for the current request has been seen
    uint8_t token;              // token of the ROC request this state describes
    uint8_t malformed;          // event 0x27 arrived but its TLV did not decode as tag 0 / len 20
    uint8_t _pad[2];
    uint32_t duration_ms;       // granted hold in milliseconds (grant TLV +16)
};

#define MTK_CORE_OPS_V6      "mtk-core-ops-v6"
#define MTK_CORE_API_V6      6

struct mtk_core_ops_v6 {
    struct mtk_core_ops_v5 v5;
    // Take the radio on `channel` for `duration_ms`. Returns 0 when the command was submitted; the answer is
    // asynchronous and is read back with awdl_roc_state(). This never waits for the MCU ack, so a window scheduler can
    // call it from its timer without stalling the workloop (the join path's roc() does wait, and must keep doing so).
    // d78 policy: v6 AWDL windows are temporarily unavailable (-3 busy); state is an empty snapshot,
    // abort returns -3 without side effects. This contains the old synchronous/off-gate implementation;
    // it is NOT an enabled asynchronous implementation. Infrastructure Wi-Fi operations are unchanged.
    int (*awdl_roc)(void *core, uint8_t channel, uint32_t duration_ms, uint8_t req_type);
    // Read the last ROC outcome. Fills *out up to out->size bytes. Any thread, racy, never blocks.
    int (*awdl_roc_state)(void *core, struct mtk_awdl_grant *out);
    // Release the radio early (the window ended before the granted hold did). Safe with no grant held.
    int (*awdl_roc_abort)(void *core);
};

// v7. Snapshot of legal RF3 passive-discovery candidates. A channel listed here
// conveys no transmit authority. The receive, power and association checks are independent.
#define MTK_CORE_OPS_V7 "mtk-core-ops-v7"
#define MTK_CORE_API_V7 7
// Optional V7 provider selector. Writes one byte from the successful initial station setup.
// Does not list channels or grant permission to scan, receive or transmit.
#define MTK_CORE_ATTACH_RF3 "mtk-core-attach-rf3"
// Optional provider interface. Versioned separately from the fixed V1..V7 tables.
// Optional gate-held call for a repeated, unrestricted WCL request. V1..V7 table sizes stay fixed.
// A positive value is a receipt for the exact completed sweep. Passing it back
// claims one cache reply only if the same sweep still covers the request.
#define MTK_CORE_RNR_SOURCE_V1 "mtk-core-rnr-source-v1"
typedef int (*mtk_rnr_source_fn)(void *core, const struct mtk_scan_channel_set *set, uint64_t partialTicket);
#define MTK_CORE_SUBSET_SCAN_V2 "mtk-core-subset-scan-v2"
typedef uint64_t (*mtk_subset_scan_fn)(void *core, const struct mtk_scan_channel_set *set, uint64_t receipt);
struct mtk_subset_scan_ops {
    mtk_subset_scan_fn check;
    int (*fresh)(void *core);
    int (*get_bss)(void *core, const struct mtk_scan_channel_set *set, uint32_t index, struct mtk_bss_info *out);
};
#include "MtkPartialScan.h"
#define MTK_CORE_REPEAT_SCAN_V1 "mtk-core-repeat-scan-v1"
typedef int (*mtk_repeat_scan_fn)(void *core);
// Optional on V7. Core gate held. Returns zero for a measured noise floor on this BSS and primary channel.
#define MTK_CORE_HOME_NOISE_V1 "mtk-core-home-noise-v1"
// Optional v1. A successful query writes 1 to the caller's uint32_t.
#define MTK_CORE_OWE_JOIN_V1 "mtk-core-owe-join-v1"
#define MTK_CORE_EHT_LINK_V1 "MtkWlanEhtLinkV1"
// Core gate held. param1 is the associated BSSID (6 bytes); param2 receives
// cumulative completed data MPDUs and failed MPDUs since port authorization.
#define MTK_CORE_LINK_TX_COUNTS_V1 "MtkWlanLinkTxCountsV1"
struct mtk_link_tx_counts { uint32_t frames, failures; };
#ifndef __cplusplus
#include <stdbool.h>
#endif
typedef bool (*mtk_core_eht_link_fn)(void *core, const uint8_t bssid[6]);
// Atomic current-association snapshot. Bits 0..47 are BSSID octets in wire order,
// least significant first; bits 48..55 select the negotiated PHY; bits 56..63
// distinguish successive authorizations. Zero means disconnected or BSSID mismatch.
#define MTK_CORE_ASSOCIATION_PHY_V1 "MtkWlanAssociationPhyV1"
enum { MTK_ASSOC_PHY_A = 6, MTK_ASSOC_PHY_B = 7, MTK_ASSOC_PHY_G = 8 };
typedef uint64_t (*mtk_core_association_phy_fn)(void *core, const uint8_t bssid[6]);
typedef int (*mtk_core_home_noise_fn)(void *core, const uint8_t *bssid, uint32_t channel, int32_t *dbm);
#define MTK_CORE_SAE_MENU_V1 "mtk-core-sae-menu-v1"
struct mtk_sae_menu_ops {
    // Pure H2E calculation; call before taking the core work loop.
    int (*derive)(uint8_t pt[64], const uint8_t *password, size_t length, const uint8_t *ssid, size_t ssidLength);
    // Core gate held. Requires one unambiguous, currently admissible 6 GHz peer.
    int (*join)(void *core, const struct mtk_join_params *request, const uint8_t pt[64]);
};
enum { MTK_RF3_HW_READY = 1, MTK_RF3_OS_CONFIRMED = 2, MTK_RF3_DOMAIN_CURRENT = 4, MTK_RF3_BOOT_COUNTRY = 8 };
struct mtk_rf3_channel {
    uint8_t primary;
    uint8_t widths;             // bit n: an entire 20 << n MHz block satisfies the local rule
    uint8_t reserved[2];
};
struct mtk_rf3_channels {
    uint32_t size, flags;
    uint8_t country[2], count, reserved;
    uint32_t domain_generation;
    struct mtk_rf3_channel channels[59];
};
struct mtk_core_ops_v7 {
    struct mtk_core_ops_v6 v6;
    // Core gate held. Caller supplies at least sizeof(mtk_rf3_channels) bytes in out->size.
    // Returns 0 with count=0 when the OS region, hardware or local rules do not allow discovery.
    int (*get_rf3_channels)(void *core, struct mtk_rf3_channels *out);
};

#endif
