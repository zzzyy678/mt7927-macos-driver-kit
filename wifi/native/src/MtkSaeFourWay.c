// SPDX-License-Identifier: ISC AND BSD-3-Clause-Clear AND LicenseRef-Public-Domain
// Group 19 SAE with AKM 00-0F-AC:8 and CCMP-128, initial four-way handshake.
#include "MtkSaeFourWay.h"
#include "MtkCrypto.h"
#include "MtkSupp.h"
#include "MtkOwe.h"
#include <string.h>

#define SHA256_BLOCK_SIZE 64
#include "sae/MtkSaeMac.h"

static uint32_t get_be32(const uint8_t *p) {
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}

static void put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v;
}

static void put_be64(uint8_t *p, uint64_t v) {
    put_be32(p, (uint32_t)(v >> 32));
    put_be32(p + 4, (uint32_t)v);
}

// Tom St Denis' public-domain SHA-256, as included in hostap 2.11
// src/crypto/sha256-internal.c. Portability types and byte-order calls adapted.
/* ===== start - public domain SHA256 implementation ===== */

/* This is based on SHA256 implementation in LibTomCrypt that was released into
 * public domain by Tom St Denis. */

/* the K array */
static const unsigned long K[64] = {
	0x428a2f98UL, 0x71374491UL, 0xb5c0fbcfUL, 0xe9b5dba5UL, 0x3956c25bUL,
	0x59f111f1UL, 0x923f82a4UL, 0xab1c5ed5UL, 0xd807aa98UL, 0x12835b01UL,
	0x243185beUL, 0x550c7dc3UL, 0x72be5d74UL, 0x80deb1feUL, 0x9bdc06a7UL,
	0xc19bf174UL, 0xe49b69c1UL, 0xefbe4786UL, 0x0fc19dc6UL, 0x240ca1ccUL,
	0x2de92c6fUL, 0x4a7484aaUL, 0x5cb0a9dcUL, 0x76f988daUL, 0x983e5152UL,
	0xa831c66dUL, 0xb00327c8UL, 0xbf597fc7UL, 0xc6e00bf3UL, 0xd5a79147UL,
	0x06ca6351UL, 0x14292967UL, 0x27b70a85UL, 0x2e1b2138UL, 0x4d2c6dfcUL,
	0x53380d13UL, 0x650a7354UL, 0x766a0abbUL, 0x81c2c92eUL, 0x92722c85UL,
	0xa2bfe8a1UL, 0xa81a664bUL, 0xc24b8b70UL, 0xc76c51a3UL, 0xd192e819UL,
	0xd6990624UL, 0xf40e3585UL, 0x106aa070UL, 0x19a4c116UL, 0x1e376c08UL,
	0x2748774cUL, 0x34b0bcb5UL, 0x391c0cb3UL, 0x4ed8aa4aUL, 0x5b9cca4fUL,
	0x682e6ff3UL, 0x748f82eeUL, 0x78a5636fUL, 0x84c87814UL, 0x8cc70208UL,
	0x90befffaUL, 0xa4506cebUL, 0xbef9a3f7UL, 0xc67178f2UL
};


/* Various logical functions */
#define RORc(x, y) \
( ((((unsigned long) (x) & 0xFFFFFFFFUL) >> (unsigned long) ((y) & 31)) | \
   ((unsigned long) (x) << (unsigned long) (32 - ((y) & 31)))) & 0xFFFFFFFFUL)
#define Ch(x,y,z)       (z ^ (x & (y ^ z)))
#define Maj(x,y,z)      (((x | y) & z) | (x & y))
#define S(x, n)         RORc((x), (n))
#define R(x, n)         (((x)&0xFFFFFFFFUL)>>(n))
#define Sigma0(x)       (S(x, 2) ^ S(x, 13) ^ S(x, 22))
#define Sigma1(x)       (S(x, 6) ^ S(x, 11) ^ S(x, 25))
#define Gamma0(x)       (S(x, 7) ^ S(x, 18) ^ R(x, 3))
#define Gamma1(x)       (S(x, 17) ^ S(x, 19) ^ R(x, 10))

/* compress 512-bits */
static int sha256_compress(struct sha256_state *md, unsigned char *buf)
{
	uint32_t S[8], W[64], t0, t1;
	uint32_t t;
	int i;

	/* copy state into S */
	for (i = 0; i < 8; i++) {
		S[i] = md->state[i];
	}

	/* copy the state into 512-bits into W[0..15] */
	for (i = 0; i < 16; i++)
		W[i] = get_be32(buf + (4 * i));

	/* fill W[16..63] */
	for (i = 16; i < 64; i++) {
		W[i] = Gamma1(W[i - 2]) + W[i - 7] + Gamma0(W[i - 15]) +
			W[i - 16];
	}

	/* Compress */
#define RND(a,b,c,d,e,f,g,h,i)                          \
	t0 = h + Sigma1(e) + Ch(e, f, g) + K[i] + W[i];	\
	t1 = Sigma0(a) + Maj(a, b, c);			\
	d += t0;					\
	h  = t0 + t1;

	for (i = 0; i < 64; ++i) {
		RND(S[0], S[1], S[2], S[3], S[4], S[5], S[6], S[7], i);
		t = S[7]; S[7] = S[6]; S[6] = S[5]; S[5] = S[4];
		S[4] = S[3]; S[3] = S[2]; S[2] = S[1]; S[1] = S[0]; S[0] = t;
	}

	/* feedback */
	for (i = 0; i < 8; i++) {
		md->state[i] = md->state[i] + S[i];
	}
	return 0;
}


/* Initialize the hash state */
static void sha256_init(struct sha256_state *md)
{
	md->curlen = 0;
	md->length = 0;
	md->state[0] = 0x6A09E667UL;
	md->state[1] = 0xBB67AE85UL;
	md->state[2] = 0x3C6EF372UL;
	md->state[3] = 0xA54FF53AUL;
	md->state[4] = 0x510E527FUL;
	md->state[5] = 0x9B05688CUL;
	md->state[6] = 0x1F83D9ABUL;
	md->state[7] = 0x5BE0CD19UL;
}

/**
   Process a block of memory though the hash
   @param md     The hash state
   @param in     The data to hash
   @param inlen  The length of the data (octets)
   @return CRYPT_OK if successful
*/
static int sha256_process(struct sha256_state *md, const unsigned char *in,
		   unsigned long inlen)
{
	unsigned long n;

	if (md->curlen >= sizeof(md->buf))
		return -1;

	while (inlen > 0) {
		if (md->curlen == 0 && inlen >= SHA256_BLOCK_SIZE) {
			if (sha256_compress(md, (unsigned char *) in) < 0)
				return -1;
			md->length += SHA256_BLOCK_SIZE * 8;
			in += SHA256_BLOCK_SIZE;
			inlen -= SHA256_BLOCK_SIZE;
		} else {
			n = (inlen < SHA256_BLOCK_SIZE - md->curlen ? inlen : SHA256_BLOCK_SIZE - md->curlen);
			memcpy(md->buf + md->curlen, in, n);
			md->curlen += n;
			in += n;
			inlen -= n;
			if (md->curlen == SHA256_BLOCK_SIZE) {
				if (sha256_compress(md, md->buf) < 0)
					return -1;
				md->length += 8 * SHA256_BLOCK_SIZE;
				md->curlen = 0;
			}
		}
	}

	return 0;
}


/**
   Terminate the hash to get the digest
   @param md  The hash state
   @param out [out] The destination of the hash (32 bytes)
   @return CRYPT_OK if successful
*/
static int sha256_done(struct sha256_state *md, unsigned char *out)
{
	int i;

	if (md->curlen >= sizeof(md->buf))
		return -1;

	/* increase the length of the message */
	md->length += md->curlen * 8;

	/* append the '1' bit */
	md->buf[md->curlen++] = (unsigned char) 0x80;

	/* if the length is currently above 56 bytes we append zeros
	 * then compress.  Then we can fall back to padding zeros and length
	 * encoding like normal.
	 */
	if (md->curlen > 56) {
		while (md->curlen < SHA256_BLOCK_SIZE) {
			md->buf[md->curlen++] = (unsigned char) 0;
		}
		sha256_compress(md, md->buf);
		md->curlen = 0;
	}

	/* pad up to 56 bytes of zeroes */
	while (md->curlen < 56) {
		md->buf[md->curlen++] = (unsigned char) 0;
	}

	/* store length */
	put_be64(md->buf + 56, md->length);
	sha256_compress(md, md->buf);

	/* copy output */
	for (i = 0; i < 8; i++)
		put_be32(out + (4 * i), md->state[i]);

	return 0;
}

/* ===== end - public domain SHA256 implementation ===== */

void mtk_sha256(const uint8_t *data, size_t length, uint8_t digest[32]) {
    struct sha256_state state;
    sha256_init(&state);
    sha256_process(&state,data,length);
    sha256_done(&state,digest);
    mtk_zero(&state,sizeof(state));
}

void mtk_sae_hmac_init(struct mtk_sae_hmac *ctx, const uint8_t *key, size_t length) {
    uint8_t reduced[32], ipad[64] = {0};
    if (length > sizeof(ipad)) {
        sha256_init(&ctx->sha);
        sha256_process(&ctx->sha, key, length);
        sha256_done(&ctx->sha, reduced);
        key = reduced;
        length = sizeof(reduced);
    }
    memcpy(ipad, key, length);
    for (size_t i = 0; i < sizeof(ipad); ++i) {
        ctx->outer[i] = ipad[i] ^ 0x5c;
        ipad[i] ^= 0x36;
    }
    sha256_init(&ctx->sha);
    sha256_process(&ctx->sha, ipad, sizeof(ipad));
    mtk_zero(reduced, sizeof(reduced));
    mtk_zero(ipad, sizeof(ipad));
}

void mtk_sae_hmac_update(struct mtk_sae_hmac *ctx, const uint8_t *data, size_t length) {
    sha256_process(&ctx->sha, data, length);
}

void mtk_sae_hmac_final(uint8_t digest[32], struct mtk_sae_hmac *ctx) {
    uint8_t inner[32];
    sha256_done(&ctx->sha, inner);
    sha256_init(&ctx->sha);
    sha256_process(&ctx->sha, ctx->outer, sizeof(ctx->outer));
    sha256_process(&ctx->sha, inner, sizeof(inner));
    sha256_done(&ctx->sha, digest);
    mtk_zero(ctx, sizeof(*ctx));
    mtk_zero(inner, sizeof(inner));
}

void mtk_sae_kdf(const uint8_t *key, size_t key_len, const uint8_t *label, size_t label_len,
                 const uint8_t *context, size_t context_len, uint8_t *out, size_t out_len) {
    struct mtk_sae_hmac ctx;
    const uint16_t bits = (uint16_t)(out_len * 8);
    const uint8_t length[2] = {(uint8_t)bits, (uint8_t)(bits >> 8)};
    uint8_t digest[32];
    for (uint16_t i = 1; out_len; ++i) {
        const uint8_t ctr[2] = {(uint8_t)i, (uint8_t)(i >> 8)};
        mtk_sae_hmac_init(&ctx, key, key_len);
        mtk_sae_hmac_update(&ctx, ctr, sizeof(ctr));
        mtk_sae_hmac_update(&ctx, label, label_len);
        mtk_sae_hmac_update(&ctx, context, context_len);
        mtk_sae_hmac_update(&ctx, length, sizeof(length));
        mtk_sae_hmac_final(digest, &ctx);
        const size_t chunk = out_len < sizeof(digest) ? out_len : sizeof(digest);
        memcpy(out, digest, chunk);
        out += chunk;
        out_len -= chunk;
    }
    mtk_zero(digest, sizeof(digest));
}

static void ordered_pair(uint8_t *out, const uint8_t *a, const uint8_t *b, size_t length) {
    if (memcmp(a, b, length) > 0) {
        const uint8_t *tmp = a;
        a = b;
        b = tmp;
    }
    memcpy(out, a, length);
    memcpy(out + length, b, length);
}

static void derive_ptk(const uint8_t pmk[32], const uint8_t aa[6], const uint8_t spa[6],
                       const uint8_t anonce[32], const uint8_t snonce[32], uint8_t ptk[48]) {
    static const uint8_t label[] = "Pairwise key expansion";
    uint8_t context[76];
    ordered_pair(context, aa, spa, 6);
    ordered_pair(context + 12, anonce, snonce, 32);
    mtk_sae_kdf(pmk, 32, label, sizeof(label)-1, context, sizeof(context), ptk, 48);
    mtk_zero(context, sizeof(context));
}

static void cmac_double(uint8_t block[16]) {
    const uint8_t reduction = (uint8_t)-(block[0] >> 7) & 0x87;
    for (unsigned i = 0; i < 15; ++i) block[i] = (uint8_t)(block[i] << 1 | block[i + 1] >> 7);
    block[15] = (uint8_t)(block[15] << 1) ^ reduction;
}

// NIST SP 800-38B. Retain the final block so the same implementation can authenticate
// an EAPOL packet, or a BIP header and body with masked fields, without copying an MPDU.
void mtk_sae_cmacv(const uint8_t key[16], const struct mtk_sae_span *spans, size_t count, uint8_t mic[16]) {
    mtk_aes128 aes;
    uint8_t cbc[16] = {0}, subkey[16] = {0};
    mtk_aes128_setkey(&aes, key);
    mtk_aes128_encrypt(&aes, subkey, subkey);
    cmac_double(subkey);
    size_t used = 0;
    for (size_t s = 0; s < count; ++s) {
        const uint8_t *data = spans[s].data;
        size_t left = spans[s].len;
        while (left) {
            if (used == 16) {
                mtk_aes128_encrypt(&aes, cbc, cbc);
                used = 0;
            }
            const size_t take = left < 16 - used ? left : 16 - used;
            for (size_t i = 0; i < take; ++i) cbc[used + i] ^= data[i];
            data += take;
            used += take;
            left -= take;
        }
    }
    if (used < 16) {
        cbc[used] ^= 0x80;
        cmac_double(subkey);
    }
    for (unsigned i = 0; i < 16; ++i) cbc[i] ^= subkey[i];
    mtk_aes128_encrypt(&aes, cbc, mic);
    mtk_zero(&aes, sizeof(aes));
    mtk_zero(cbc, sizeof(cbc));
    mtk_zero(subkey, sizeof(subkey));
}

void mtk_sae_cmac(const uint8_t key[16], const uint8_t *data, size_t len, uint8_t mic[16]) {
    const struct mtk_sae_span span = {data, len};
    mtk_sae_cmacv(key, &span, 1, mic);
}

// EAPOL Key Descriptor Version 0 leaves the MIC algorithm to the AKM.
void mtk_rsn_micv(int owe, const uint8_t key[16], const struct mtk_sae_span *spans,
                  size_t count, uint8_t mic[16]) {
    if (!owe) { mtk_sae_cmacv(key,spans,count,mic); return; }
    struct mtk_sae_hmac hmac;
    uint8_t digest[32];
    mtk_sae_hmac_init(&hmac,key,16);
    for (size_t i=0;i<count;++i) mtk_sae_hmac_update(&hmac,spans[i].data,spans[i].len);
    mtk_sae_hmac_final(digest,&hmac);
    memcpy(mic,digest,16);
    mtk_zero(digest,sizeof(digest));
}

static int m1_keydata_ok(const uint8_t *data, size_t length, const uint8_t pmkid[16]) {
    static const uint8_t pmkid_selector[] = {0x00, 0x0f, 0xac, 4};
    int found = 0;
    while (length) {
        if (length < 2 || data[1] > length - 2) return 0;
        size_t n = data[1];
        if (data[0] == 221 && n >= 4 && !memcmp(data + 2, pmkid_selector, 4)) {
            if (found || n != 20 || !mtk_ct_equal(data + 6, pmkid, 16)) return 0;
            found = 1;
        }
        length -= 2 + n;
        data += 2 + n;
    }
    return 1;
}

static size_t build_m2(int owe, int rekey, const uint8_t pmk[32], const uint8_t pmkid[16],
                        const uint8_t aa[6], const uint8_t spa[6],
                        const uint8_t snonce[32], int reuse_pmkid,
                        const uint8_t *m1, size_t length,
                        uint8_t *m2, size_t capacity, uint8_t tptk[48]) {
    uint8_t ies[47];
    if (!pmk || !pmkid || !aa || !spa || !snonce || !m1 || !m2 || !tptk ||
        length < MTK_EAPOL_HDR || m1[0] < 1 || m1[0] > 3 ||
        m1[1] != 3 || m1[4] != 2 || m1[5] != (rekey ? 2 : 0) || m1[6] != (MTK_KI_PAIRWISE | MTK_KI_ACK) ||
        m1[7] != 0 || m1[8] != 16) return 0;
    const size_t payload = (size_t)m1[2] << 8 | m1[3];
    const size_t kde_len = (size_t)m1[97] << 8 | m1[98];
    if (payload + 4 > length || payload + 4 > MTK_EAPOL_MAX || payload != 95 + kde_len ||
        !m1_keydata_ok(m1 + MTK_EAPOL_HDR, kde_len, pmkid)) return 0;
    const size_t ie_len = owe ? mtk_owe_rsne(ies,sizeof(ies)) : mtk_rsn_ie_sae_h2e(ies, sizeof(ies), reuse_pmkid ? pmkid : NULL);
    const size_t m2_len = MTK_EAPOL_HDR + ie_len;
    if (!ie_len || capacity < m2_len) return 0;
    const uint8_t version = m1[0];
    uint8_t replay[8];
    memcpy(replay, m1 + 9, sizeof(replay));
    derive_ptk(pmk, aa, spa, m1 + 17, snonce, tptk);
    memset(m2, 0, MTK_EAPOL_HDR);
    m2[0] = version; m2[1] = 3; m2[3] = (uint8_t)(m2_len - 4); m2[4] = 2;
    m2[5] = rekey ? 3 : 1; m2[6] = MTK_KI_PAIRWISE;             // KDV0, AES-CMAC MIC
    memcpy(m2 + 9, replay, sizeof(replay));
    memcpy(m2 + 17, snonce, 32);
    m2[98] = (uint8_t)ie_len;
    memcpy(m2 + MTK_EAPOL_HDR, ies, ie_len);
    const struct mtk_sae_span frame = {m2,m2_len};
    mtk_rsn_micv(owe,tptk,&frame,1,m2+MTK_EAPOL_MIC);
    return m2_len;
}

size_t mtk_sae_build_m2(const uint8_t pmk[32], const uint8_t pmkid[16],
                        const uint8_t aa[6], const uint8_t spa[6],
                        const uint8_t snonce[32], int reuse_pmkid,
                        const uint8_t *m1, size_t length,
                        uint8_t *m2, size_t capacity, uint8_t tptk[48]) {
    return build_m2(0, 0, pmk, pmkid, aa, spa, snonce, reuse_pmkid, m1, length, m2, capacity, tptk);
}

size_t mtk_sae_build_rekey_m2(const uint8_t pmk[32], const uint8_t pmkid[16],
                        const uint8_t aa[6], const uint8_t spa[6],
                        const uint8_t snonce[32],
                        const uint8_t *m1, size_t length,
                        uint8_t *m2, size_t capacity, uint8_t tptk[48]) {
    return build_m2(0, 1, pmk, pmkid, aa, spa, snonce, 0, m1, length, m2, capacity, tptk);
}

size_t mtk_owe_build_m2(int rekey, const uint8_t pmk[32], const uint8_t pmkid[16],
                        const uint8_t ap[6], const uint8_t sta[6], const uint8_t snonce[32],
                        const uint8_t *m1,size_t len,uint8_t *m2,size_t capacity,uint8_t ptk[48]) {
    return build_m2(1,rekey,pmk,pmkid,ap,sta,snonce,0,m1,len,m2,capacity,ptk);
}
