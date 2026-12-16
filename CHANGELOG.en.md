# Changelog

[简体中文](CHANGELOG.md) · **English**

All notable repository-level changes are recorded here. Component versions are listed separately because the Wi-Fi and Bluetooth trees have independent histories.

## Unreleased · main

**2026-12-16 · macOS 6 GHz receive stall fixed and accepted.** Core `2F44186C` can use fresh traffic and beacon evidence to allow a single home-channel visit after the earlier recovery windows expire. Added timing replay and receive progress tests. [Acceptance report](docs/FIELD-2026-12-16.en.md)

- Allow a renewal retry after 10 seconds if heavy traffic and beacon loss recur on the grant following a verified 6 GHz home visit. If RX stalls again after repeated renewal, the renewal budget is exhausted and MAIN calls for a reload, allow one passive visit confined to the current channel. Add timing, timeout and ownership tests. [D58FB252 results and limits](docs/FIELD-2026-12-15.en.md#d58fb252)

- Recheck a second loss on the same 6 GHz grant after a verified return. Account for TID 0 offload and require matching failed TX groups on 2.4 GHz.
- On 6 GHz, allow the existing fallback scan to start earlier when bulk delivery briefly resumes after a verified home-channel visit and then both data and beacons disappear again. The retry budget and reload rules are unchanged.
- Bound the wait for short 2.4 GHz scans while connected on 6 GHz. A failed request returns its own result without expanding into a full scan. Recheck up to three channels for missing Reduced Neighbor Report (RNR) sources.
- A 5 GHz SAE link can use its single passive visit earlier if MAIN RX stops while TX and MCU progress and the same grant has fresh FIFO overflow evidence. The reload watchdog retains its original settings. A delayed hardware counter can confirm the same event once, within one second, on the next consecutive reply.
- On 5 GHz SAE, allow a passive revisit of the primary channel when the firmware retains a narrow grant. Check the returned width and limit recovery to one attempt per confirmed receive freeze on a given association attempt.
- Request individual status for isolated 2.4 GHz HE20 unicast IP frames after transmission failures while a Block Ack request remains pending. Keep the retry count and firmware rate selection unchanged.
- Cap 2.4 GHz width at the current HT operation. Track grouped TX_FREE reports separately from packet acknowledgments. Add host tests for scan ownership, grant changes and TX status. [Field results and gaps](docs/FIELD-2026-12-15.en.md)
- A 2.4 GHz connection now issues at most one cancellation per supplemental 6 GHz survey, even if the firmware reply is delayed.
- RX recovery requires two increments of both delivery counters after the matching scan completion. Packets received during the sweep cannot establish recovery.
- The standard Bluetooth loader shares a four-attempt reset limit across instances while the kext is loaded. Both pre-download resets and retries count.
- Added `make package-kexts` to package the three bundles with their licenses and notices. [Build identities](docs/SOURCE-REPRODUCIBILITY.en.md)

## 0.2.0-rc.1 · Source preview

- Added Chinese-first documentation and parallel English guides for build, compatibility, installation, testing, and release.
- Configured source verification on branch pushes and added an unpacked-archive check to CI. Tag builds validate the source. Prerelease assets contain locally compiled kext bundles.

- Synchronized the December Wi-Fi field baseline, including bounded partial scans and firmware scan receipts, same-channel grant renewal, stricter broadcast-name evidence, and preservation of EHT during a 5 GHz SAE association comeback.
- Added the December field evidence, build provenance, and remaining receive-stall and 6 GHz verification work. Removed lab-specific Wi-Fi diagnostic identifiers from the shared sources.

- Fixed online scan completion parsing so a sequence-matched `SCAN_DONE_BASIC` event is accepted by its firmware state, rather than requiring the diagnostic complete-channel count to equal the submitted channel count.
- Retained scanned BSS entries for five minutes so 5 GHz results found during the boot sweep remain available while an RF3 station owns the shared band-1 radio.
- Matched the Native scan-result delivery window to the five-minute core cache and coalesced repeated wildcard scan requests that would otherwise cancel each other during network switching.
- Allowed the Native front end to announce a link recovered by the core after an initial explicit join failure, removing the empty Wi-Fi-list interval during first connect and network switches.
- Scoped EHT-to-HE fallback to one association attempt and reset it at link teardown, so a later manual reconnect retries EHT instead of remaining pinned to 802.11ax.
- Extended the fresh RF3 power receipt across a network switch from 30 to 120 seconds while retaining the same BSSID, channel, country and power checks.
- Suppressed anonymous hidden-BSS entries in Native scan delivery when their SSID cannot be recovered, keeping "hidden network" rows out of the macOS Wi-Fi menu while preserving the currently authorized hidden network.
- Recorded the authoritative SSID from the core's connected status so Native can name a core-recovered current network even when no new WCL join request carried that SSID.
- Added regression coverage for valid 11-of-36 completion reports, alternate TLV order, malformed lengths, wrong sequence/state, and missing unsolicited-event flags.

## 0.1.0 - 2026-12-04

- Prepared the source archive for public release.
- Added repository licensing, contribution, security, support, and compatibility documentation.
- Added deterministic source verification and packaging.
- Added hosted source-validation CI and a tag-based source release workflow.
- Added an explicit implemented, verified, experimental, and unsupported capability matrix.
- Recorded cold-boot EHT association with macOS reporting the Wi-Fi link as 802.11be.
- Sanitized local paths, private network details, and personal test identifiers.
- Made the included diagnostic scripts configurable and removed an environment-specific collector.
- Preserved the verified Wi-Fi source identities:
  - MT7927 core `0.13.349`
  - Native front end `0.4.16d45`
- Preserved the MtkBt `0.2.5` source trees and the latest Bluetooth receive candidate.
