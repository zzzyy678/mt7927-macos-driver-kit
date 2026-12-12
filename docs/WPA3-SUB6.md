# Sub-6 GHz WPA3 and Transition-Mode Acceptance

## Historical build under test

These security-profile results apply to the pair below. The [December field report](FIELD-BASELINE-2026-12.md) covers a later pair.

| Artifact | UUID | SHA-256 |
|---|---|---|
| `MtkWlan.kext` | `91662D01-FA3D-3841-812F-59D13BF5A4FE` | `f424e96359662ab38b4a2d433907a06ee5d78e4fbf372a57217c3a87cfdbcf92` |
| `MtkWlanNative.kext` | `CD9324EF-CB4E-3587-AB3E-3040EBD97C90` | `b4b6d70a546b86259703f8cd4384daea0c7b30f2f17520674ce40249dc286b79` |

The dated field test used hostapd test BSSes with H2E enabled. Production AP networks remained configured throughout each isolated test. The management interface remained on the 2.4 GHz production BSS while the 5 GHz test BSS was changed.

## Protocol results

| Band and profile | AP authentication | PMF | Negotiated PHY | Down Mbps | Up Mbps |
|---|---|---:|---|---:|---:|
| 5 GHz pure SAE | `auth_alg=sae` | yes | EHT80, 2 streams | 110.558 | 57.545 |
| 5 GHz SAE plus WPA2 | `auth_alg=sae` | yes | EHT80, 2 streams | 60.080 | 100.776 |
| 2.4 GHz pure SAE | `auth_alg=sae` | yes | HE20, 2 streams | 78.171 | 39.311 |
| 2.4 GHz SAE plus WPA2 | `auth_alg=sae` | yes | HE20, 2 streams | 69.828 | 61.705 |

All four AP station records reached `authorized`, retained `authenticated`, and reported `MFP: yes`. The AP completed the four-way handshake for every path.

## Regression checks

The same build automatically returned to the 6 GHz production BSS after a wireless power cycle and after a full target restart. The active link reported:

- channel 97 at 160 MHz;
- EHT with two spatial streams;
- WPA3-SAE with PMF;
- 2882.3 Mbps AP-observed receive rate at association.

A 30-second four-stream TCP run measured 806.973 Mbps downstream and 569.468 Mbps upstream. A longer uplink run reached 585.270 Mbps. During sustained upstream traffic the AP-observed client rate selected EHT MCS 9 or 10 at 1921.5 to 2161.3 Mbps and showed zero AP transmit failures. The current test position therefore did not repeat the historical upstream result above 600 Mbps.

The full restart produced boot `3B58B736-DA44-4069-AD4A-EB44792DE25F`. The driver pair loaded as `91662D01` and `CD9324EF`, automatic 6 GHz association completed, and an en1-bound gateway check passed 4/4. A subsequent 15-second four-stream run measured 562.502 Mbps downstream and 543.129 Mbps upstream. The AP retained the 2882.3 Mbps EHT MCS 13 receive rate at association but selected lower sustained rates during the transfer.

## Uplink rate-control investigation

The AP survey reported approximately -87 dBm noise on the occupied 6435 MHz channel. Most other 6 GHz survey channels reported approximately -92 dBm. Temporary moves to the cleaner channel 37 and channel 5 sub-blocks both reproduced SAE authentication timeouts, so the AP was restored to channel 97 and 160 MHz.

Four rate-control approaches were tested and rejected:

| Approach | Observed result | Decision |
|---|---|---|
| EHT fixed rate, MCS10/160 MHz/2SS | 185.302 Mbps upstream | Failed. The fixed-rate path did not preserve the normal aggregation behavior. |
| EHT fixed rate, MCS13/160 MHz/2SS | No usable data flow | Failed and restored by reboot. |
| SPE MCS11 rate hint | 532.480 Mbps upstream, AP remained at MCS9 | Failed. The firmware ignored the hint for sustained traffic. |
| STA_REC_PHY RCPI reseed with station-table rebuild | 536.861 to 547.418 Mbps upstream | Failed. Signal evidence and rebuild returned higher than 0xdc did not increase sustained throughput. |

The `91662D01` / `CD9324EF` pair was restored after each rejected candidate. Final verification showed automatic WPA3-SAE association on channel 97, EHT160, two spatial streams, and an IPv4 address. The strict 600 Mbps bidirectional result remains unconfirmed at this AP location.

## Related implementation

- Sub-6 scan admission accepts SAE-only and transition RSN profiles with CCMP and H2E.
- SAE authentication, association RSNE/RSNXE transmission, PMF management protection, key installation, and receive validation run on 2.4 and 5 GHz.
- The 6 GHz profile checks remain stricter and require MFPR.
- `wifi/core/tests/sae_sub6_profile.cpp` covers pure SAE, transition mode, missing H2E, and missing MFPC.
