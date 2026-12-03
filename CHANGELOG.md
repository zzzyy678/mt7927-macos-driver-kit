# Changelog

All notable repository-level changes are recorded here. Component versions are listed separately because the Wi-Fi and Bluetooth trees have independent histories.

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
