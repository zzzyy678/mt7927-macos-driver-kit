// <wtl> project: mtkwlan | file: src/MtkUserApi.h | author: watchthelight </wtl>
// SPDX-License-Identifier: ISC
// Data shapes shared by the MtkWlan core, its ops table v2 (MtkCoreApi.h), the IOUserClient (MtkUserClient.cpp)
// and the userspace tool tools/mtkwifi. Only fixed-size integer fields, so the layout is the same in the
// kernel and in a 64-bit user process. Bump MTK_USER_API_VERSION on any change.

#ifndef MTK_USER_API_H
#define MTK_USER_API_H

#include <stdint.h>

#define MTK_USER_API_VERSION   1
#define MTK_USER_CLIENT_CLASS  "MtkWlanUserClient"
#define MTK_SCAN_MAX           48     // the most results one get_scan_results call returns (the core caches more)

// IOUserClient selectors (IOConnectCall*Method)
enum {
    kMtkUcScan = 0,          // no arguments; starts a scan (admin)
    kMtkUcResults = 1,       // structure out: mtk_scan_result[n], n = out size / sizeof
    kMtkUcJoin = 2,          // structure in: mtk_join_params (admin)
    kMtkUcDisconnect = 3,    // no arguments (admin); also turns the open-network auto-join off until the next join
    kMtkUcStatus = 4,        // structure out: mtk_status
    kMtkUcTune = 5,          // scalar in: key (MTK_TUNE_*), value; 0 = default (admin; 0.11.3)
    kMtkUcProbe = 6,        // scalar in: key (MTK_TUNE_*), value; non-privileged experiment probes (d127)
    kMtkUcSaeCredential = 7,  // admin, versioned, write-only SSID-bound token
    kMtkUcCount
};

// kMtkUcTune keys: data path limits that can be swept live instead of one value per boot
enum { MTK_TUNE_TX_INFLIGHT_BA = 1, MTK_TUNE_TX_INFLIGHT = 2,
       MTK_TUNE_STALL_SEC = 3,      // 0.12.0: link supervisor threshold in seconds, 0 = off
       MTK_TUNE_STALL_TEST = 4,     // 0.12.0: 1 = ignore received frames so the supervisor trips (test), 0 = normal
       MTK_TUNE_TXD6 = 5,        // d127: data-frame TXD6 experiment word, 0xffffffff = production encoding
       MTK_TUNE_SPE_RATE = 6,  // d132: program WTBL SPE slot 26 with a 14-bit rate word and pin data TX to it
       MTK_TUNE_HE_LADDER = 7,
       MTK_TUNE_BA_TX_FORCE = 8,
       MTK_TUNE_BA_RX_FAKE = 9,
       MTK_TUNE_SPE_HINT = 10,
       MTK_TUNE_STA_NEW = 11,
       MTK_TUNE_ARP_IP = 12,
       MTK_TUNE_ADM_CLEAR = 13,
       MTK_TUNE_TXSEQ = 14,
       MTK_TUNE_FIXRATE = 15,
       // d335: 80 MHz attack hooks. Each one is a live experiment the tick gate runs, so an A/B needs no reboot.
       MTK_TUNE_RLM_RESEND = 16,   // value 0 = RLM as the link uses it, 1 = forced wide (apHt && chBw>0)
       MTK_TUNE_ROC_ABORT = 17,    // release the join ROC park (Linux aborts it right after the assoc TX)
       MTK_TUNE_ROC_WIDE_REARM = 18, // abort, then re-acquire the park at the negotiated width/centre
       MTK_TUNE_PRE_RLM = 19,    // re-send the pre-association channel context (wide) as a standalone update
       MTK_TUNE_WIDE_UPGRADE = 20, // d336: abort -> wide park -> BSS up -> STA assoc -> RLM -> SPE rate, one shot
       MTK_TUNE_PARK_NARROW = 21,   // d337: put the 20 MHz park back and refresh BSS/RLM (recover without a reboot)
       MTK_TUNE_WIDE_BA = 22,       // d337: wide park, then re-add the STA record and re-establish the TX BA session
       MTK_TUNE_JOIN_WIDE = 23,    // d338: park at the negotiated width from JOIN time (no post-assoc abort), then rejoin
       MTK_TUNE_ROC_WIDE_CFG = 24, // d344: wide re-arm with a caller-chosen u32@+0x10 (duration) and dbdcband
       MTK_TUNE_WSYS = 25,         // d344: Windows-only WSYS_CONFIG (UNI 0x0b) TLV tag 3 len 12, payload from value
       MTK_TUNE_TXD_ETO = 26,      // d346: TXD0[22:16] as the Windows Ethernet-type offset (23/25 by QoS) instead of txdPwr
       MTK_TUNE_TXD2_PAD = 27,     // d346: TXD2 bit10 HDR_PAD, which Windows sets on every QoS frame
       MTK_TUNE_HIGH_BAND_POWER_REPORT = 30, // admin read of the current 5 GHz radio power table
       MTK_TUNE_NEXT_ASSOC_PHY = 31, // admin: cap next association to current 5 GHz BSSID; 0 cancel, 1 AX, 2 AC
       MTK_TUNE_CSI_CAPTURE = 37, // admin: one bounded local capture, value zero
       MTK_TUNE_IPI_PROBE = 38, // admin: one firmware-timed histogram on the current channel
       MTK_TUNE_SRAM_WINDOW = 36, // admin: fixed reversible EvtBlock window; value zero
       MTK_TUNE_FW_LOG_CONFIG = 35, // admin: read the three fixed 5275 customer log keys, value zero
       MTK_TUNE_FW_LOG_DATA = 34, // admin: classify a verified Wi-Fi ring span; value zero
       MTK_TUNE_FW_LOG_HEADER = 33, // admin: inspect 5275 Wi-Fi log headers at its validated GET_BASE only
       MTK_TUNE_FW_LOG_BASE = 32, // admin: one runtime FW_LOG_BUFFER_CTRL GET_BASE; value must be zero
       MTK_TUNE_SIX_SCAN = 29,      // admin: cc[0]<<16 | cc[1]<<8 | primary, 0 for PSC plus RNR
       MTK_TUNE_TX_AMSDU_GRANT_SUPPRESS = 39, // admin: suppress only authorized 6 GHz EHT160 2SS TID0 TXD request; 1..60 seconds, 0 clears
       MTK_TUNE_TXD3_RTC = 28 };   // d346: TXD3[15:11] REM_TX_COUNT 30 (Windows default) instead of 15   // d231: UNI_RA fixed-rate command experiment   // d216: host-assigned data sequence numbers (0 = card assigns) // d164: live WTBL admission-counter clear (degradation experiment)  // d160: ARP proxy for this IPv4 (big-endian u32); 0 = off // d147: staRec(2) NEW flag (rebuild the FW rate ladder from the ASSOC RA mask) // d145: SPE slot as a rate *hint* (no FIXED_RATE, no BA_DISABLE) -- can the FW aggregate at the hinted rate? // d144: answer an unseen AP ADDBA request with a token-matched response + program RX BA // d138: program STA_REC_BA(TX) directly (the AP already accepted our ADDBA) // d133: 1 = host-side HE rate ladder over slot 26 (MCS 4..11, 2SS, 80 MHz), 0 = off

// security / akm / cipher bits in mtk_scan_result
enum { MTK_SEC_OPEN = 0, MTK_SEC_WEP = 1, MTK_SEC_WPA1 = 2, MTK_SEC_RSN = 3 };
enum { MTK_AKM_PSK = 1, MTK_AKM_SAE = 2, MTK_AKM_8021X = 4, MTK_AKM_PSK256 = 8, MTK_AKM_OWE = 16, MTK_AKM_OTHER = 128 };
enum { MTK_CIPHER_CCMP = 1, MTK_CIPHER_TKIP = 2, MTK_CIPHER_GCMP = 4, MTK_CIPHER_OTHER = 128 };
// flags
enum { MTK_BSS_MFPR = 1, MTK_BSS_MFPC = 2, MTK_BSS_JOINABLE = 4, MTK_BSS_CURRENT = 8 };

struct mtk_scan_result {
    uint8_t bssid[6];
    uint8_t ssid_len;
    uint8_t channel;
    char ssid[33];            // NUL terminated copy; non-printable bytes are kept (use ssid_len)
    int8_t rssi;              // dBm, -127 = unknown
    uint8_t security;         // MTK_SEC_*
    uint8_t akm;              // MTK_AKM_* bits (RSN)
    uint8_t pairwise;         // MTK_CIPHER_* bits (RSN)
    uint8_t group;            // group cipher suite type (00-0F-AC:n), 0 = none
    uint8_t flags;            // MTK_BSS_*
    uint8_t rf_band;          // formerly reserved; 1/2/3 for 2.4/5/6 GHz, old drivers report zero
    uint32_t age_ms;          // since the last beacon / probe response
};

enum { MTK_KEY_NONE = 0, MTK_KEY_PMK = 1, MTK_KEY_SAE_SAVED = 2, MTK_KEY_OWE = 3 };

#define MTK_SAE_CREDENTIAL_VERSION 1
struct mtk_sae_credential {
    uint32_t version;
    uint8_t ssid_len, remove, ssid[32], pt[64];
};

struct mtk_join_params {
    uint32_t version;         // MTK_USER_API_VERSION
    uint8_t ssid_len;         // 1..32
    uint8_t key_type;         // MTK_KEY_NONE (open network) or MTK_KEY_PMK
    uint8_t bssid[6];         // all zero = best BSS with this SSID
    uint8_t ssid[32];
    uint8_t pmk[32];          // PBKDF2-SHA1(passphrase, SSID, 4096), computed in userspace
};

// join results (mtk_status.last_result and the join_result callback)
enum {
    MTK_JOIN_OK = 0,
    MTK_JOIN_PENDING = 1,
    MTK_JOIN_NOT_FOUND = 2,
    MTK_JOIN_SECURITY = 3,    // the network's security does not match the key given (or is not supported)
    MTK_JOIN_ROC = 4,
    MTK_JOIN_AUTH_TIMEOUT = 5,
    MTK_JOIN_AUTH_REJECT = 6,
    MTK_JOIN_ASSOC_TIMEOUT = 7,
    MTK_JOIN_ASSOC_REJECT = 8,
    MTK_JOIN_HANDSHAKE_TIMEOUT = 9,
    MTK_JOIN_WRONG_KEY = 10,  // message 2 sent, no valid message 3: most likely a wrong passphrase
    MTK_JOIN_KEY_INSTALL = 11,
    MTK_JOIN_AP_LEFT = 12,    // deauthenticated / disassociated during the join
    MTK_JOIN_CANCELLED = 13,
    MTK_JOIN_RSN_MISMATCH = 14,
    MTK_JOIN_FW_CONFIG = 15,
    MTK_JOIN_EHT_FIRMWARE = MTK_JOIN_FW_CONFIG,
};

// which front end owns the data path (mtk_status.front_end, mtk_core_ops_v3 set_mode)
enum { MTK_FE_ETHERNET = 0, MTK_FE_NATIVE = 1 };

// connection manager states (mtk_status.state)
enum { MTK_ST_IDLE = 0, MTK_ST_SCANNING = 1, MTK_ST_JOINING = 2, MTK_ST_HANDSHAKE = 3, MTK_ST_CONNECTED = 4,
       MTK_ST_WAITING = 5 };

struct mtk_status {
    uint32_t version;         // MTK_USER_API_VERSION
    uint8_t state;            // MTK_ST_*
    uint8_t link_up;          // associated
    uint8_t port_open;        // data allowed (open network, or keys installed)
    uint8_t security;         // of the current / last target: MTK_SEC_*
    uint8_t scanning;
    uint8_t auto_open;        // the core joins the best open network by itself
    uint8_t want_active;      // a network was requested through join
    uint8_t channel;
    uint8_t bssid[6];
    int8_t rssi;
    uint8_t ssid_len;
    char ssid[33];
    uint8_t front_end;        // MTK_FE_* (0.10.0; was padding)
    uint8_t _pad[2];
    uint32_t last_result;     // MTK_JOIN_*
    uint32_t bss_count;
    uint32_t scans, joins, join_failures, rejoins;
    uint32_t m1, m2, m3, m4, g1, g2, bad_mic, eapol_replays, rx_pn_replays, rx_no_pn;
    uint64_t speed;
};

#endif
