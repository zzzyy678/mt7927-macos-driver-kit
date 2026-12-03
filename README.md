# MT7927 / MT6639 macOS Driver Kit

[![Source validation](https://github.com/zzzyy678/mt7927-macos-driver-kit/actions/workflows/ci.yml/badge.svg)](https://github.com/zzzyy678/mt7927-macos-driver-kit/actions/workflows/ci.yml)
[![License: ISC with component exceptions](https://img.shields.io/badge/license-ISC%20with%20exceptions-blue.svg)](NOTICE.md)

A source-first collection of reproducible macOS kernel driver components for MediaTek MT7927 Wi-Fi and MT6639 Bluetooth devices. The repository is intended for OpenCore-based development, testing, and hardware bring-up work.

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

## Verified Wi-Fi identities

| Artifact | UUID | SHA-256 |
|---|---|---|
| `MtkWlan.kext` | `5DE6B768-085A-3824-A021-B5877CF1F6E5` | `1f33607c8b65eace224ec310e95e9c5363dcbca21a359f6077895e58ffc99205` |
| `MtkWlanNative.kext` | `9000C2AB-BCE1-363B-8A7A-F8A14363C2A1` | `d43b14fe32ad2710d96ad5918148c29715fb4b788732b546154268fd236a58c3` |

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

The project distinguishes code that is present, features demonstrated on hardware, experiments that require opt-in, and interfaces that deliberately return `kIOReturnUnsupported`.

- Implemented and hardware-tested: MT7927 infrastructure Wi-Fi, scanning, association, reconnect, 20/40/80/160 MHz, WPA2-PSK, WPA3-SAE with PMF, EHT/802.11be association, and the MT6639 firmware loader.
- Implemented but not release-qualified across all targets: 2.4 GHz operation and OWE.
- Experimental and opt-in: AWDL/AirDrop interface discovery and radio-window plumbing. The AWDL data queue remains host-only and has no radio TX/RX path.
- Not implemented: 320 MHz, EHT puncturing, MLO, AP/IBSS/P2P mode, Wi-Fi sleep/wake recovery, Bluetooth sleep/wake, and the optional macOS offload or diagnostics APIs listed in the capability matrix.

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
