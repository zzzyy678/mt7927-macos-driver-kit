// SPDX-License-Identifier: ISC
// Station side of the initial SAE/CCMP-128 four-way handshake and group rekey.
#include "MtkSaeKeys.h"
#include "MtkSaeFourWay.h"
#include "MtkCrypto.h"
#include "MtkSupp.h"
#include "sae/MtkSaeMac.h"
#include <string.h>

static uint16_t le16(const uint8_t *p) { return (uint16_t)(p[0] | (uint16_t)p[1] << 8); }
static uint16_t be16(const uint8_t *p) { return (uint16_t)((uint16_t)p[0] << 8 | p[1]); }

static int suite(const uint8_t *p, uint8_t type) {
    return p[0] == 0 && p[1] == 0x0f && p[2] == 0xac && p[3] == type;
}

static int offered(const uint8_t **p, size_t *left, uint8_t type) {
    if (*left < 2) return 0;
    unsigned count = le16(*p);
    if (!count || count > (*left - 2) / 4) return 0;
    *p += 2;
    *left -= 2 + 4 * count;
    int found = 0;
    for (unsigned i = 0; i < count; ++i, *p += 4) found |= suite(*p, type);
    return found;
}

static int supported(int owe,const uint8_t *rsn, size_t len, const uint8_t *ext, size_t xlen) {
    if (!rsn || len < 8 || len > 257 || rsn[0] != 48 || (size_t)rsn[1] + 2 != len ||
        le16(rsn + 2) != 1 || !suite(rsn + 4, 4)) return 0;
    if ((!owe || xlen) && (!ext || xlen < 3 || xlen > 18 || ext[0] != 244 || (size_t)ext[1] + 2 != xlen ||
        (unsigned)(ext[2] & 15) + 1 != ext[1] || (!owe && !(ext[2] & 0x20)))) return 0;
    const uint8_t *p = rsn + 8;
    size_t left = len - 8;
    // SAE-only BSSes advertise MFPC|MFPR. A WPA2/WPA3 transition BSS
    // advertises MFPC while still requiring PMF for its SAE association.
    if (!offered(&p, &left, 4) || (owe && (left < 2 || le16(p) != 1)) || !offered(&p, &left, owe ? 18 : 8) || left < 2 ||
        !(le16(p) & 0x80)) return 0;
    p += 2;
    left -= 2;
    if (!left) return 1; // BIP-CMAC-128 is the default group management cipher.
    if (left < 2) return 0;
    const unsigned ids = le16(p);
    if (ids > (left - 2) / 16) return 0;
    p += 2 + 16 * ids;
    left -= 2 + 16 * ids;
    return !left || (left == 4 && suite(p, 6));
}

void mtk_sae_keys_clear(struct mtk_sae_key_session *s) {
    if (s) mtk_zero(s, sizeof(*s));
}

static int begin_keys(struct mtk_sae_key_session *s, int owe, const uint8_t ap[6], const uint8_t sta[6],
                      const uint8_t pmk[32], const uint8_t pmkid[16], const uint8_t snonce[32],
                      const uint8_t *rsne,size_t rsne_len, const uint8_t *rsnxe,size_t rsnxe_len,
                      int beacon_prot, const struct mtk_sae_key_ops *ops) {
    static const uint8_t zero[32]={0};
    if (!s || s->phase!=MTK_SAE_KEYS_IDLE || !ap || !sta || !pmk || !pmkid ||
        !ops || !ops->send || !ops->install || !snonce || mtk_ct_equal(snonce,zero,32) ||
        !supported(owe,rsne,rsne_len,rsnxe,rsnxe_len)) return -1;
    memcpy(s->ap,ap,6);
    memcpy(s->sta,sta,6);
    memcpy(s->pmk,pmk,32);
    memcpy(s->pmkid,pmkid,16);
    memcpy(s->snonce,snonce,32);
    memcpy(s->rsne,rsne,rsne_len);
    if (rsnxe_len) memcpy(s->rsnxe,rsnxe,rsnxe_len);
    s->rsne_len=(uint16_t)rsne_len;
    s->rsnxe_len=(uint8_t)rsnxe_len;
    s->beacon_prot=!!beacon_prot;
    s->owe=owe;
    s->ops=*ops;
    s->phase=MTK_SAE_KEYS_M1;
    return 0;
}

int mtk_sae_keys_begin(struct mtk_sae_key_session *s, const struct mtk_sae_auth *a,
                       const uint8_t snonce[32], const uint8_t *rsne, size_t rsne_len,
                       const uint8_t *rsnxe, size_t rsnxe_len, int beacon_prot,
                       const struct mtk_sae_key_ops *ops) {
    uint8_t pmk[32],id[16];
    if (!a || mtk_sae_get_keys(a,pmk,id)) return -1;
    int rc=begin_keys(s,0,a->ap,a->sta,pmk,id,snonce,rsne,rsne_len,rsnxe,rsnxe_len,beacon_prot,ops);
    mtk_zero(pmk,sizeof(pmk));
    mtk_zero(id,sizeof(id));
    return rc;
}

int mtk_owe_keys_begin(struct mtk_sae_key_session *s,const uint8_t ap[6],const uint8_t sta[6],
                       const uint8_t pmk[32],const uint8_t pmkid[16],const uint8_t snonce[32],
                       const uint8_t *rsne,size_t rsne_len,const uint8_t *rsnxe,size_t rsnxe_len,
                       int beacon_prot,const struct mtk_sae_key_ops *ops) {
    return begin_keys(s,1,ap,sta,pmk,pmkid,snonce,rsne,rsne_len,rsnxe,rsnxe_len,beacon_prot,ops);
}

static enum mtk_sae_key_result message1(struct mtk_sae_key_session *s, const uint8_t *f, size_t n) {
    static const uint8_t zero[32] = {0};
    const int new_rekey = s->phase == MTK_SAE_KEYS_READY && f[5] == 2;
    const int rekey = new_rekey || s->rekey;
    if ((!new_rekey && s->phase != MTK_SAE_KEYS_M1 && s->phase != MTK_SAE_KEYS_M3) ||
        (f[5] == 2) != rekey || (new_rekey && (!s->rekey_random || !s->ops.defer_initial_install)) ||
        s->ack_pending) return MTK_SAE_KEY_IGNORE;
    const int cmp = memcmp(f + 9, s->replay, 8);
    if ((new_rekey && cmp <= 0) || (s->phase == MTK_SAE_KEYS_M3 &&
        (cmp < 0 || !mtk_ct_equal(s->anonce, f + 17, 32)))) return MTK_SAE_KEY_IGNORE;
    if (mtk_ct_equal(f + 17, zero, 32)) return MTK_SAE_KEY_BAD_FRAME;

    uint8_t nonce[32], response[146], ptk[48];
    memcpy(nonce, s->snonce, sizeof(nonce));
    if (new_rekey) {
        s->rekey_random(s->ops.ctx, nonce, sizeof(nonce));
        if (mtk_ct_equal(nonce, zero, 32) || mtk_ct_equal(nonce, s->snonce, 32)) {
            mtk_zero(nonce, sizeof(nonce));
            mtk_sae_keys_clear(s);
            s->phase = MTK_SAE_KEYS_FAILED;
            return MTK_SAE_KEY_INSTALL_FAILED;
        }
    }
    size_t bytes = 0;
    if (!mtk_ct_equal(f + 17, nonce, 32)) {
        if (s->owe) bytes=mtk_owe_build_m2(rekey,s->pmk,s->pmkid,s->ap,s->sta,nonce,
                                            f,n,response,sizeof(response),ptk);
        else bytes = rekey ? mtk_sae_build_rekey_m2(s->pmk, s->pmkid, s->ap, s->sta, nonce,
                                              f, n, response, sizeof(response), ptk) :
                        mtk_sae_build_m2(s->pmk, s->pmkid, s->ap, s->sta, nonce, 0,
                                         f, n, response, sizeof(response), ptk);
    }
    enum mtk_sae_key_result result = MTK_SAE_KEY_BAD_FRAME;
    if (bytes && !(rekey && mtk_ct_equal(s->ptk + 32, ptk + 32, 16))) {
        result = MTK_SAE_KEY_TX_FAILED;
        const int sent = !s->ops.send(s->ops.ctx, response, bytes, rekey);
        // Retain the same nonce for retries after local queue pressure.
        if (sent || rekey) {
            memcpy(s->snonce, nonce, 32);
            memcpy(s->anonce, f + 17, 32);
            memcpy(s->replay, f + 9, 8);
            memcpy(rekey ? s->tptk : s->ptk, ptk, 48);
            s->rekey = (uint8_t)rekey;
            s->phase = MTK_SAE_KEYS_M3;
        }
        if (sent) result = MTK_SAE_KEY_SENT_M2;
    }
    mtk_zero(nonce, sizeof(nonce));
    mtk_zero(ptk, sizeof(ptk));
    mtk_zero(response, sizeof(response));
    return result;
}

struct group_key { const uint8_t *key, *pn; uint8_t id; };

static int parse_keys(const struct mtk_sae_key_session *s, const uint8_t *p, size_t left,
                      const uint8_t rsc[6], int pairwise, struct group_key keys[4]) {
    int rsn = 0, ext = 0;
    while (left) {
        if (p[0] == 221 && (left == 1 || !p[1])) {
            // 802.11 AES key-wrap padding is 0xdd followed by zeroes.
            if (left > 7) return 0;
            for (size_t i = 1; i < left; ++i) if (p[i]) return 0;
            break;
        }
        if (left < 2 || (size_t)p[1] + 2 > left) return 0;
        const size_t n = (size_t)p[1] + 2;
        if (p[0] == 48) {
            if (!pairwise || rsn || n != s->rsne_len || memcmp(p, s->rsne, n)) return 0;
            rsn = 1;
        } else if (p[0] == 244) {
            if (!pairwise || ext || n != s->rsnxe_len || memcmp(p, s->rsnxe, n)) return 0;
            ext = 1;
        } else if (p[0] == 221 && n >= 6 && p[2] == 0 && p[3] == 0x0f && p[4] == 0xac) {
            if (p[5] == 1) {
                if (keys[MTK_SAE_GTK].key || n != 24 || (p[6] & 0xf8) || p[7]) return 0;
                keys[MTK_SAE_GTK] = (struct group_key){p + 8, rsc, p[6] & 3};
            } else if (p[5] == 9 || p[5] == 14) {
                const enum mtk_sae_key_kind k = p[5] == 9 ? MTK_SAE_IGTK : MTK_SAE_BIGTK;
                if (keys[k].key || n != 30) return 0;
                const uint16_t id = le16(p + 6);
                const unsigned first = k == MTK_SAE_IGTK ? 4u : 6u;
                if (id < first || id > first + 1) return 0;
                keys[k] = (struct group_key){p + 14, p + 8, (uint8_t)id};
            } else if (p[5] == 10) return 0; // extended pairwise key ID was not negotiated
        }
        p += n;
        left -= n;
    }
    // This profile has a multicast data key and requires management frame protection.
    if (!keys[MTK_SAE_GTK].key) return 0;
    if (!pairwise) return 1; // A GTK-only rotation keeps already-installed management keys and their IPNs.
    return rsn && (ext || (s->owe && !s->rsnxe_len)) && keys[MTK_SAE_IGTK].key && (!s->beacon_prot || keys[MTK_SAE_BIGTK].key);
}

static int mic_ok(int owe,const uint8_t kck[16], const uint8_t *f, size_t length) {
    static const uint8_t zero[16] = {0};
    const struct mtk_sae_span spans[] = {
        {f, MTK_EAPOL_MIC}, {zero, sizeof(zero)}, {f + MTK_EAPOL_MIC + 16, length - MTK_EAPOL_MIC - 16}
    };
    uint8_t mic[16];
    mtk_rsn_micv(owe,kck,spans,3,mic);
    int valid = mtk_ct_equal(mic, f + MTK_EAPOL_MIC, 16);
    mtk_zero(mic, sizeof(mic));
    return valid;
}

static int send_ack(struct mtk_sae_key_session *s, const uint8_t *f, int pairwise, const uint8_t *kck, uint8_t *receipt) {
    uint8_t out[MTK_EAPOL_HDR] = {0};
    out[0] = f[0]; out[1] = 3; out[3] = 95; out[4] = 2;
    out[5] = 3; // SECURE | MIC, SAE descriptor version zero
    out[6] = pairwise ? MTK_KI_PAIRWISE : 0;
    memcpy(out + 9, f + 9, 8);
    const struct mtk_sae_span frame = {out,sizeof(out)};
    mtk_rsn_micv(s->owe,kck,&frame,1,out+MTK_EAPOL_MIC);
    if (receipt) memcpy(receipt, out + MTK_EAPOL_MIC, 16);
    const int rc = s->ops.send(s->ops.ctx, out, sizeof(out), !pairwise || s->rekey || s->phase == MTK_SAE_KEYS_READY);
    mtk_zero(out, sizeof(out));
    return rc;
}

static enum mtk_sae_key_result authenticated(struct mtk_sae_key_session *s, const uint8_t *f,
                                            size_t len, int pairwise, int m4_released) {
    const int handshake = pairwise && (s->phase == MTK_SAE_KEYS_M3 || m4_released);
    const int old_group = !pairwise && s->rekey && s->phase == MTK_SAE_KEYS_M3;
    if (!handshake && !old_group && s->phase != MTK_SAE_KEYS_READY) return MTK_SAE_KEY_IGNORE;
    const uint8_t *ptk = pairwise && s->rekey ? s->tptk : s->ptk;
    const int cmp = memcmp(f + 9, s->replay, 8);
    if (cmp < 0 || (!cmp && !(s->ack_pending && mtk_ct_equal(f + MTK_EAPOL_MIC, s->deferred_mic, 16))))
        return MTK_SAE_KEY_IGNORE;
    const size_t wrap = be16(f + 97);
    if (be16(f + 7) != (pairwise ? 16 : 0) || wrap < 24 || wrap % 8 ||
        (pairwise && !mtk_ct_equal(f + 17, s->anonce, 32)) || !mic_ok(s->owe,ptk,f,len))
        return MTK_SAE_KEY_BAD_FRAME;
    uint8_t plain[MTK_EAPOL_MAX];
    struct group_key groups[4] = {{0}};
    enum mtk_sae_key_result result = MTK_SAE_KEY_BAD_FRAME;
    if (mtk_aes128_unwrap(ptk + 16, f + MTK_EAPOL_HDR, wrap, plain) ||
        !parse_keys(s, plain, wrap - 8, f + 65, pairwise, groups)) goto out;
    const enum mtk_sae_key_kind last = s->beacon_prot ? MTK_SAE_BIGTK : MTK_SAE_IGTK;

    for (int k = MTK_SAE_GTK; k <= (int)last; ++k) {
        const struct group_key *g = &groups[k];
        if (!g->key) continue;
        // A retransmitted pairwise message may confirm the existing installation only.
        if (pairwise && (!handshake || s->group_during_rekey) && (s->active_id[k] != g->id ||
                                     !mtk_ct_equal(g->key, s->slot_key[g->id], 16))) goto out;
        // A key already installed under this role must not acquire another slot or a fresh receive counter.
        unsigned first = k == MTK_SAE_GTK ? 0 : (k == MTK_SAE_IGTK ? 4 : 6);
        unsigned end = k == MTK_SAE_GTK ? 4 : first + 2;
        for (unsigned id = first; id < end; ++id)
            if (id != g->id && (s->slot_mask & (1u << id)) && mtk_ct_equal(s->slot_key[id], g->key, 16)) goto out;
    }
    // Reserve this authenticated replay counter. An exact retry of a locally unqueued ACK can be re-answered.
    memcpy(s->replay, f + 9, 8);
    memcpy(s->deferred_mic, f + MTK_EAPOL_MIC, 16);
    s->ack_pending = 1;
    if (pairwise && !m4_released) {
        if (send_ack(s, f, 1, ptk, handshake ? s->m4_mic : NULL)) { result = MTK_SAE_KEY_TX_FAILED; goto out; }
        if (handshake && s->ops.defer_initial_install) {
            memcpy(s->pending_m3, f, len);
            s->pending_len = (uint16_t)len;
            s->phase = MTK_SAE_KEYS_M4_TX;
            result = MTK_SAE_KEY_WAIT_TX;
            goto out;
        }
    }
    static const uint8_t zero_pn[6] = {0};
    if (handshake && s->ops.install(s->ops.ctx, MTK_SAE_TK, 0, ptk + 32, zero_pn)) goto install_error;
    for (int k = MTK_SAE_GTK; k <= (int)last; ++k) {
        const struct group_key *g = &groups[k];
        if (!g->key) continue;
        if (!(s->slot_mask & (1u << g->id)) || !mtk_ct_equal(s->slot_key[g->id], g->key, 16)) {
            if (s->ops.install(s->ops.ctx, (enum mtk_sae_key_kind)k, g->id, g->key, g->pn)) goto install_error;
            memcpy(s->slot_key[g->id], g->key, 16);
            memcpy(s->slot_pn[g->id], g->pn, 6);
            s->slot_mask |= (uint8_t)(1u << g->id);
        }
        s->active_id[k] = g->id;
    }
    if (old_group) s->group_during_rekey = 1;
    if (!pairwise && send_ack(s, f, 0, ptk, NULL)) { result = MTK_SAE_KEY_TX_FAILED; goto out; }
    s->ack_pending = 0;
    if (!old_group) {
        if (s->rekey) {
            memcpy(s->ptk, s->tptk, sizeof(s->ptk));
            mtk_zero(s->tptk, sizeof(s->tptk));
            s->rekey = s->group_during_rekey = 0;
        }
        s->phase = MTK_SAE_KEYS_READY;
        if (!s->rekey_random) {
            mtk_zero(s->pmk, sizeof(s->pmk));
            mtk_zero(s->snonce, sizeof(s->snonce));
        }
    }
    result = pairwise ? MTK_SAE_KEY_DONE : MTK_SAE_KEY_GROUP;
    goto out;
install_error:
    // A failed hardware write can leave an uncertain partial installation. Caller closes the port and tears down.
    mtk_sae_keys_clear(s);
    s->phase = MTK_SAE_KEYS_FAILED;
    result = MTK_SAE_KEY_INSTALL_FAILED;
out:
    mtk_zero(plain, sizeof(plain));
    return result;
}

enum mtk_sae_key_result mtk_sae_keys_rx(struct mtk_sae_key_session *s, const uint8_t source[6],
                                        const uint8_t *f, size_t len) {
    if (!s || !source || !f || s->phase == MTK_SAE_KEYS_IDLE || s->phase == MTK_SAE_KEYS_FAILED ||
        memcmp(s->ap, source, 6)) return MTK_SAE_KEY_IGNORE;
    if (len < MTK_EAPOL_HDR || f[0] < 1 || f[0] > 3 || f[1] != 3 || f[4] != 2) return MTK_SAE_KEY_BAD_FRAME;
    size_t n = 4 + (size_t)be16(f + 2);
    if (n > len || n > MTK_EAPOL_MAX || n != MTK_EAPOL_HDR + (size_t)be16(f + 97)) return MTK_SAE_KEY_BAD_FRAME;
    const uint16_t info = be16(f + 5);
    if (info == (MTK_KI_PAIRWISE | MTK_KI_ACK) || info == (MTK_KI_PAIRWISE | MTK_KI_ACK | MTK_KI_SECURE)) return message1(s, f, n);
    const uint16_t group = MTK_KI_ACK | MTK_KI_MIC | MTK_KI_SECURE | MTK_KI_ENCRYPTED;
    if (info == (group | MTK_KI_PAIRWISE | MTK_KI_INSTALL)) return authenticated(s, f, n, 1, 0);
    if (info == group) return authenticated(s, f, n, 0, 0);
    return MTK_SAE_KEY_IGNORE;
}

enum mtk_sae_key_result mtk_sae_keys_m4_released(struct mtk_sae_key_session *s, const uint8_t mic[16], int tx_ok) {
    if (!s || !mic || s->phase != MTK_SAE_KEYS_M4_TX || !mtk_ct_equal(s->m4_mic, mic, 16)) return MTK_SAE_KEY_IGNORE;
    if (!tx_ok) {
        mtk_sae_keys_clear(s);
        s->phase = MTK_SAE_KEYS_FAILED;
        return MTK_SAE_KEY_TX_FAILED;
    }
    enum mtk_sae_key_result rc = authenticated(s, s->pending_m3, s->pending_len, 1, 1);
    mtk_zero(s->pending_m3, sizeof(s->pending_m3));
    mtk_zero(s->m4_mic, sizeof(s->m4_mic));
    s->pending_len = 0;
    return rc;
}

int mtk_sae_group_mgmt_ok(struct mtk_sae_key_session *s, const uint8_t *f, size_t len) {
    if (!s || (s->phase != MTK_SAE_KEYS_READY && !s->rekey) || !f || len < 24 + 2 + 18 || !(f[4] & 1) ||
        (f[1] & 0x87) || (f[22] & 15) || memcmp(f + 10, s->ap, 6) || memcmp(f + 16, s->ap, 6)) return 0;
    const int beacon = f[0] == 0x80;
    if (beacon) {
        if (!s->beacon_prot || len < 24 + 12 + 18) return 0;
    } else if (f[0] != 0xa0 && f[0] != 0xc0 && f[0] != 0xd0) return 0;
    const uint8_t *mmie = f + len - 18;
    const uint16_t id = le16(mmie + 2);
    const unsigned first = beacon ? 6u : 4u;
    if (mmie[0] != 76 || mmie[1] != 16 || id < first || id > first + 1 ||
        !(s->slot_mask & (1u << id))) return 0;
    // IPN is sent least significant octet first, so compare the most significant first.
    int newer = 0;
    for (int i = 5; i >= 0; --i) {
        newer = (int)mmie[4 + i] - (int)s->slot_pn[id][i];
        if (newer) break;
    }
    if (newer <= 0) return 0;
    uint8_t aad[20] = {f[0], (uint8_t)(f[1] & 0xc7)}, mic[16];
    memcpy(aad + 2, f + 4, 18);
    static const uint8_t zero[8] = {0};
    const size_t tsf = beacon ? 8 : 0;
    const struct mtk_sae_span parts[] = {
        {aad, sizeof(aad)}, {zero, tsf}, {f + 24 + tsf, len - 24 - tsf - 8}, {zero, 8}
    };
    mtk_sae_cmacv(s->slot_key[id], parts, 4, mic);
    const int valid = mtk_ct_equal(mic, mmie + 10, 8);
    mtk_zero(mic, sizeof(mic));
    if (valid) memcpy(s->slot_pn[id], mmie + 4, 6);
    return valid;
}
