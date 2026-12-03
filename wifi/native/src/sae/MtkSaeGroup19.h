// SPDX-License-Identifier: ISC
#pragma once
#include <stdint.h>
#include <stddef.h>

int ieee80211_sae_password_to_pt(uint8_t *pt, const uint8_t *password, size_t password_len,
                                 const uint8_t *ssid, size_t ssid_len);
int ieee80211_sae_derive_password_elem(uint8_t *pwe, const uint8_t *pt,
                                       const uint8_t *own_macaddr, const uint8_t *bssid);
int ieee80211_sae_derive_commit_elem(uint8_t *scalar, uint8_t *element_x, uint8_t *element_y,
                                     uint8_t *sae_rand, const uint8_t *pwe,
                                     void (*random)(void *, uint8_t *, size_t), void *random_ctx);
uint16_t ieee80211_sae_verify_commit_elem(const uint8_t **scalar, const uint8_t **element_x,
                                          const uint8_t **element_y, const uint8_t *frm, size_t remain,
                                          const uint8_t *own_scalar, const uint8_t *own_x,
                                          const uint8_t *own_y);
uint16_t ieee80211_sae_derive_shared_secret(uint8_t *k, const uint8_t *scalar, const uint8_t *x,
                                            const uint8_t *y, const uint8_t *pwe, const uint8_t *rand);
int ieee80211_sae_derive_secret_keys(uint8_t *kck, uint8_t *pmk, uint8_t *pmkid, const uint8_t *k,
                                     const uint8_t *own_scalar, const uint8_t *peer_scalar);
int ieee80211_sae_verify_confirm(const uint8_t *frm, size_t remain, const uint8_t *kck,
                                 const uint8_t *own_scalar, const uint8_t *own_x, const uint8_t *own_y,
                                 const uint8_t *peer_scalar, const uint8_t *peer_x, const uint8_t *peer_y);
