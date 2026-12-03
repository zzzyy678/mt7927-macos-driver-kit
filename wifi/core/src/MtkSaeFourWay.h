// SPDX-License-Identifier: ISC
#ifndef MTK_SAE_FOUR_WAY_H
#define MTK_SAE_FOUR_WAY_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// Initial handshake only, after a confirmed SAE exchange and association.
// aa/spa, freshly generated snonce, the SAE-derived PMK and PMKID are bound
// to this association by the caller. reuse_pmkid describes the RSNE used in the
// association request. No authentication state is advanced or keys installed.
// For a valid message 1, returns the complete message 2 length and the temporary
// KCK|KEK|TK. On failure returns zero without committing outputs.
size_t mtk_sae_build_m2(const uint8_t pmk[32], const uint8_t pmkid[16],
                        const uint8_t aa[6], const uint8_t spa[6],
                        const uint8_t snonce[32], int reuse_pmkid,
                        const uint8_t *m1, size_t length,
                        uint8_t *m2, size_t capacity, uint8_t tptk[48]);
// Established RSN PTK. Both incoming M1 and outgoing M2 carry the Secure bit.
size_t mtk_sae_build_rekey_m2(const uint8_t pmk[32], const uint8_t pmkid[16],
                        const uint8_t aa[6], const uint8_t spa[6],
                        const uint8_t snonce[32],
                        const uint8_t *m1, size_t length,
                        uint8_t *m2, size_t capacity, uint8_t tptk[48]);

size_t mtk_owe_build_m2(int rekey, const uint8_t pmk[32], const uint8_t pmkid[16],
                        const uint8_t ap[6], const uint8_t sta[6], const uint8_t snonce[32],
                        const uint8_t *m1,size_t len,uint8_t *m2,size_t capacity,uint8_t ptk[48]);

#ifdef __cplusplus
}
#endif
#endif
