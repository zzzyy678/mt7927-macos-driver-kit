# MT7927 / MT6639 macOS Driver Kit

[![Source validation](https://github.com/zzzyy678/mt7927-macos-driver-kit/actions/workflows/ci.yml/badge.svg)](https://github.com/zzzyy678/mt7927-macos-driver-kit/actions/workflows/ci.yml)
[![License: ISC with component exceptions](https://img.shields.io/badge/license-ISC%20with%20exceptions-blue.svg)](NOTICE.md)
[![Wi-Fi 7 EHT verified](https://img.shields.io/badge/Wi--Fi%207-EHT%20verified-brightgreen.svg)](docs/CAPABILITIES.md)

Reproducible macOS kernel driver components for MediaTek MT7927 Wi-Fi 7 and MT6639 Bluetooth devices. The verified Wi-Fi configuration includes cold-boot EHT association with macOS reporting the active link as `802.11be`.

This is an independent community project. It is not affiliated with or supported by Apple or MediaTek. Kernel extensions can prevent a system from booting, so review the source, maintain an offline recovery path, and test on non-critical hardware.

## Components

| Component | Purpose | Current source version |
|---|---|---|
| `wifi/core` | MT7927 PCIe Wi-Fi core driver | `0.13.349` |
| `wifi/native` | `IO80211`/Skywalk native front end | `0.4.16d45` |
| `bluetooth/mtbt-0.2.5-source` | MT7925/MT6639 Bluetooth firmware loader | `0.2.5` |
| `bluetooth/mtbt-rx-candidate-source` | Latest Bluetooth receive-path experiment | `0.2.5` |
| `bluetooth/mt6639-hci-order` | Offline HCI command-order adapter and tests | development |

The Wi-Fi pair has been validated on a macOS Tahoe x86_64 development system, including cold-boot EHT association with macOS reporting the link as 802.11be. The Bluetooth receiver candidate has passed its offline regression suite; its runtime USB transport integration remains experimental.

## Verified wireless capabilities

| Capability | Verified result |
|---|---|
| Wi-Fi generation | EHT/802.11be |
| System reporting | macOS reports the active link as `802.11be` |
| Association | Successful automatic association after a cold boot |
| Channel width | 20, 40, 80, and 160 MHz paths implemented, with 80 MHz and 160 MHz hardware evidence |
| Spatial streams | 2x2 MIMO |
| Security | WPA2-PSK, WPA3-SAE with PMF, and WPA2/WPA3 transition mode |
| Wi-Fi bands | 2.4, 5, and 6 GHz verified. Sub-6 GHz SAE and transition mode are release-qualified on the documented target |
| Data path | Bidirectional TCP data transfer and reconnect handling |
| Bluetooth | MT6639/MT7925 firmware loading and handoff to the macOS Bluetooth stack |

EHT support does not imply every Wi-Fi 7 optional feature. The verified EHT path is limited to the profiles and widths supported by this driver.

## Verified Wi-Fi identities

| Artifact | UUID | SHA-256 |
|---|---|---|
| `MtkWlan.kext` | `91662D01-FA3D-3841-812F-59D13BF5A4FE` | `f424e96359662ab38b4a2d433907a06ee5d78e4fbf372a57217c3a87cfdbcf92` |
| `MtkWlanNative.kext` | `CD9324EF-CB4E-3587-AB3E-3040EBD97C90` | `b4b6d70a546b86259703f8cd4384daea0c7b30f2f17520674ce40249dc286b79` |

Both Wi-Fi executables reproduce byte for byte from the committed sources when built with the documented Apple toolchain. The firmware needed by the source trees is committed as ordered chunks under `vendor-blobs`; `tools/build-all.sh` restores and verifies it automatically.

## Quick start

Requirements:

- macOS with Xcode Command Line Tools
- Apple clang and a compatible macOS SDK
- Python 3
- Git

Clone, validate, and build:

```sh
git clone https://github.com/zzzyy678/mt7927-macos-driver-kit.git
cd mt7927-macos-driver-kit
./tools/verify-source.sh
./tools/build-all.sh
```

Some Bluetooth versions require an older compatible SDK:

```sh
BT_SDK_ROOT=/path/to/MacOSX26.5.sdk ./tools/build-all.sh
```

Generated bundles are written beneath the component `out/` directories. They are not committed.

## Validation and packaging

```sh
make verify
make build
make package
```

`make verify` checks the source manifest, restores the vendor firmware, runs the Bluetooth offline regressions, and performs Python syntax checks. `make package` creates a deterministic source archive and SHA-256 file under `dist/`.

The hosted CI workflow validates the source and offline test suites. Hardware build, load, association, link-width, and throughput results must still be evaluated on a supported Mac and access point.

## Capability status

The project distinguishes hardware-verified functions, incomplete extensions, and unsupported optional features.

- Verified: MT7927 infrastructure networking, scanning, EHT association, reconnect, WPA2-PSK, WPA3-SAE with PMF on all three bands, sub-6 GHz WPA2/WPA3 transition mode, and system `802.11be` reporting.
- Implemented but not fully qualified: OWE.
- Experimental: AWDL/AirDrop interface and discovery plumbing. AWDL radio packet TX/RX is not implemented.
- Not implemented: 320 MHz, EHT puncturing, MLO, AP/IBSS/P2P mode, Wi-Fi sleep/wake recovery, Bluetooth sleep/wake, and optional diagnostics or offload APIs.

See [docs/CAPABILITIES.md](docs/CAPABILITIES.md) for the complete declaration.

## Repository layout

- `wifi/core`: MT7927 core source, ABI headers, build scripts, and firmware checksums
- `wifi/native`: matching native front end and target ABI metadata
- `bluetooth`: firmware loaders, receive-path experiments, HCI-order tests, and upstream notices
- `vendor-blobs`: chunked firmware required to build
- `docs`: capabilities, reproducibility, architecture, testing, and release documentation
- `tools`: restore, verify, build, and package entry points

## Installation

Read [docs/INSTALL.md](docs/INSTALL.md) before loading any bundle. The repository does not contain signed or notarized kexts, and the component `Info.plist` files may require adaptation to a particular PCI/USB path, platform build, and OpenCore configuration.

## Contributing

Bug reports should include the hardware model, chip ID, macOS build, OpenCore version, relevant console logs, and a minimal reproduction. Remove passwords, serial numbers, Wi-Fi credentials, personal hostnames, MAC addresses, and private IP addresses before posting.

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).

## Licensing

Repository-level scripts and documentation are ISC licensed. Driver and firmware components retain their original licenses and attribution:

- `wifi/core/LICENSE`
- `wifi/native/LICENSE`
- `bluetooth/mtbt-0.2.5-source/LICENSE`
- `bluetooth/mtbt-rx-candidate-source/LICENSE`
- `LICENSES/`

See [NOTICE.md](NOTICE.md) for the complete component map and redistribution requirements.
