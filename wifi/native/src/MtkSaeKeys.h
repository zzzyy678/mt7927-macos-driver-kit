// SPDX-License-Identifier: ISC
#pragma once
#include "MtkSaeAuth.h"
#include "MtkSupp.h"

#ifdef __cplusplus
extern "C" {
#endif

enum mtk_sae_key_kind { MTK_SAE_TK, MTK_SAE_GTK, MTK_SAE_IGTK, MTK_SAE_BIGTK };
enum mtk_sae_key_phase { MTK_SAE_KEYS_IDLE, MTK_SAE_KEYS_M1, MTK_SAE_KEYS_M3, MTK_SAE_KEYS_M4_TX, MTK_SAE_KEYS_READY, MTK_SAE_KEYS_FAILED };
enum mtk_sae_key_result {
    MTK_SAE_KEY_IGNORE, MTK_SAE_KEY_SENT_M2, MTK_SAE_KEY_DONE, MTK_SAE_KEY_GROUP, MTK_SAE_KEY_WAIT_TX,
    MTK_SAE_KEY_BAD_FRAME = -1, MTK_SAE_KEY_TX_FAILED = -2, MTK_SAE_KEY_INSTALL_FAILED = -3
};

struct mtk_sae_key_ops {
    void *ctx;
    // Return zero only after accepting the EAPOL reply. protected_l2 means use the current PTK.
    int (*send)(void *ctx, const uint8_t *eapol, size_t len, int protected_l2);
    // Return zero only after successful key installation. PN/IPN is six octets, least significant first.
    // TK=pairwise CCMP-128, GTK=group CCMP-128, IGTK/BIGTK=group BIP-CMAC-128.
    int (*install)(void *ctx, enum mtk_sae_key_kind kind, uint8_t id,
                   const uint8_t key[16], const uint8_t rx_pn[6]);
    // If nonzero, initial M4 waits for mtk_sae_keys_m4_released before installation.
    uint8_t defer_initial_install;
};

struct mtk_sae_key_session {
    enum mtk_sae_key_phase phase;
    struct mtk_sae_key_ops ops;
    uint8_t ap[6], sta[6], pmk[32], pmkid[16], snonce[32], anonce[32], ptk[48];
    // On rekey ptk remains installed, while tptk authenticates the new exchange.
    void (*rekey_random)(void *ctx, uint8_t *out, size_t size);
    uint8_t tptk[48], rekey, group_during_rekey;
    uint8_t replay[8], deferred_mic[16], ack_pending;
    uint8_t pending_m3[MTK_EAPOL_MAX], m4_mic[16]; // authenticated wire record; no unwrapped group keys
    uint16_t pending_len;
    uint8_t owe, beacon_prot, rsnxe[18], rsnxe_len, rsne[257];
    uint16_t rsne_len;
    uint8_t slot_mask, slot_key[8][16], slot_pn[8][6], active_id[4];
};

// Initial single-link association without a PMKSA cache entry. Supply its complete, observed AP
// RSNE and RSNXE, a fresh random SNonce and the station's negotiated beacon-protection setting.
// The caller serializes all operations and binds a zero-initialized session to this association.
// Teardown must remove any installed hardware keys and clear the session before a new association.
int mtk_sae_keys_begin(struct mtk_sae_key_session *s, const struct mtk_sae_auth *accepted,
                       const uint8_t snonce[32], const uint8_t *rsne, size_t rsne_len,
                       const uint8_t *rsnxe, size_t rsnxe_len, int beacon_prot,
                       const struct mtk_sae_key_ops *ops);
int mtk_owe_keys_begin(struct mtk_sae_key_session *s,const uint8_t ap[6],const uint8_t sta[6],
                       const uint8_t pmk[32],const uint8_t pmkid[16],const uint8_t snonce[32],
                       const uint8_t *rsne,size_t rsne_len,const uint8_t *rsnxe,size_t rsnxe_len,
                       int beacon_prot,const struct mtk_sae_key_ops *ops);
enum mtk_sae_key_result mtk_sae_keys_rx(struct mtk_sae_key_session *s, const uint8_t source[6],
                                        const uint8_t *eapol, size_t len);
// After the corresponding TX release on the serialized security work loop. Pass the MIC
// of the queued M4 (bytes 81..96) to bind the notification to this handshake. On confirmed
// TX failure the session fails closed. A stale notification leaves the current session alone.
enum mtk_sae_key_result mtk_sae_keys_m4_released(struct mtk_sae_key_session *s, const uint8_t mic[16], int tx_ok);
// Validate a received complete group robust management MPDU (caller classifies robust Action categories)
// or an own-BSS beacon when beacon protection was negotiated, including its final MMIE and excluding FCS.
// Returns 1 only on acceptance; at that point the per-key receive IPN advances. Serialize with key updates.
int mtk_sae_group_mgmt_ok(struct mtk_sae_key_session *s, const uint8_t *frame, size_t len);
void mtk_sae_keys_clear(struct mtk_sae_key_session *s);

#ifdef __cplusplus
}
#endif
