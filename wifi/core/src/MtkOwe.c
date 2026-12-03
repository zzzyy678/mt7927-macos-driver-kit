// SPDX-License-Identifier: ISC
#include "MtkOwe.h"
#include "MtkCrypto.h"
#include "sae/MtkSaeMac.h"
#include "sae/ec_p256_m31.h"
#include <string.h>

enum { owe_group = 19, owe_extension = 32 };

static int valid_scalar(const uint8_t scalar[32]) {
    static const uint8_t zero[32] = {0};
    size_t n = 0;
    const uint8_t *order = br_ec_p256_m31.order(owe_group, &n);
    return n == 32 && !mtk_ct_equal(scalar, zero, 32) && memcmp(scalar, order, n) < 0;
}

int mtk_owe_begin(struct mtk_owe *s, void (*random)(void *,uint8_t *,size_t), void *ctx) {
    if (!s) return -1;
    mtk_zero(s,sizeof(*s));
    if (!random) return -1;
    for (unsigned i=0; i<16; ++i) {
        random(ctx,s->private_key,32);
        if (!valid_scalar(s->private_key)) continue;
        uint8_t point[65];
        size_t n = br_ec_p256_m31.mulgen(point,s->private_key,32,owe_group);
        if (n == sizeof(point)) memcpy(s->public_x,point+1,32);
        mtk_zero(point,sizeof(point));
        if (n == sizeof(point)) return 0;
        break;
    }
    mtk_zero(s,sizeof(*s));
    return -1;
}

size_t mtk_owe_write_dh(const struct mtk_owe *s, uint8_t *ie, size_t capacity) {
    if (!s || !ie || capacity < 37 || !valid_scalar(s->private_key)) return 0;
    ie[0]=255; ie[1]=35; ie[2]=owe_extension; ie[3]=owe_group; ie[4]=0;
    memcpy(ie+5,s->public_x,32);
    return 37;
}

static const uint8_t *peer_key(const uint8_t *ies, size_t length) {
    const uint8_t *peer = NULL;
    while (length >= 2) {
        const size_t n=ies[1];
        if (n+2>length) return NULL;
        if (ies[0]==255 && n && ies[2]==owe_extension) {
            if (peer || n!=35 || ies[3]!=owe_group || ies[4]!=0) return NULL;
            peer=ies+5;
        }
        length-=n+2;
        ies+=n+2;
    }
    return length ? NULL : peer;
}

int mtk_owe_finish(struct mtk_owe *s, const uint8_t *ies, size_t length,
                   uint8_t pmk[32], uint8_t pmkid[16]) {
    static const uint8_t info[]="OWE Key Generation";
    const uint8_t counter=1;
    uint8_t point[65]={0}, salt[66], digest[32];
    struct mtk_sae_hmac hmac;
    int rc=-1;
    if (pmk) mtk_zero(pmk,32);
    if (pmkid) mtk_zero(pmkid,16);
    if (!s) return -1;
    const uint8_t *peer=ies ? peer_key(ies,length) : NULL;
    if (!pmk || !pmkid || !peer || !valid_scalar(s->private_key) ||
        !br_ec_p256_hnp_point(point,peer,0) ||
        !br_ec_p256_m31.mul(point,sizeof(point),s->private_key,32,owe_group)) goto out;
    // The compact point representation defines the ECDH secret by its x coordinate.
    memcpy(salt,s->public_x,32);
    memcpy(salt+32,peer,32);
    mtk_sha256(salt,64,digest);
    memcpy(pmkid,digest,16);
    salt[64]=owe_group; salt[65]=0;
    mtk_sae_hmac_init(&hmac,salt,sizeof(salt));
    mtk_sae_hmac_update(&hmac,point+1,32);
    mtk_sae_hmac_final(digest,&hmac);
    mtk_sae_hmac_init(&hmac,digest,sizeof(digest));
    mtk_sae_hmac_update(&hmac,info,sizeof(info)-1);
    mtk_sae_hmac_update(&hmac,&counter,1);
    mtk_sae_hmac_final(pmk,&hmac);
    rc=0;
out:
    mtk_zero(point,sizeof(point));
    mtk_zero(digest,sizeof(digest));
    mtk_zero(&hmac,sizeof(hmac));
    mtk_zero(s,sizeof(*s));
    return rc;
}
