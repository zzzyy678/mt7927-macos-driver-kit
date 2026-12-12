# MT7927 / MT6639 macOS Driver Kit

[![Source validation](https://github.com/zzzyy678/mt7927-macos-driver-kit/actions/workflows/ci.yml/badge.svg)](https://github.com/zzzyy678/mt7927-macos-driver-kit/actions/workflows/ci.yml)
[![License: ISC with component exceptions](https://img.shields.io/badge/license-ISC%20with%20exceptions-blue.svg)](NOTICE.md)
[![Wi-Fi 7 EHT verified](https://img.shields.io/badge/Wi--Fi%207-EHT%20verified-brightgreen.svg)](docs/CAPABILITIES.md)

Reproducible macOS kernel driver components for MediaTek MT7927 Wi-Fi 7 and MT6639 Bluetooth devices. macOS has reported an active EHT link as `802.11be` in prior hardware tests. See the [December field report](docs/FIELD-BASELINE-2026-12.md) for the test conditions and validation still pending on this branch.

This is an independent community project. It is not affiliated with or supported by Apple or MediaTek. Kernel extensions can prevent a system from booting, so review the source, maintain an offline recovery path, and test on non-critical hardware.

## Components

| Component | Purpose | Current source version |
|---|---|---|
| `wifi/core` | MT7927 PCIe Wi-Fi core driver | `0.13.350` |
| `wifi/native` | `IO80211`/Skywalk native front end | `0.4.16d45` |
| `bluetooth/mtbt-0.2.5-source` | MT7925/MT6639 Bluetooth firmware loader | `0.2.5` |
| `bluetooth/mtbt-rx-candidate-source` | Latest Bluetooth receive-path experiment | `0.2.5` |
| `bluetooth/mt6639-hci-order` | Offline HCI command-order adapter and tests | development |

Wi-Fi field testing used a macOS Tahoe x86_64 development system. Bluetooth firmware loading and controller enumeration were observed in the field. The receiver candidate passed its offline regression suite, and its runtime USB transport integration remains experimental.

## Wireless capabilities observed in the field

| Capability | Verified result |
|---|---|
| Wi-Fi generation | EHT/802.11be |
| System reporting | macOS reports the active link as `802.11be` |
| Association | Previous cold-boot EHT association and current 5 GHz auto-join after reboot; intermittent retries recorded |
| Channel width | 20, 40, 80, and 160 MHz paths implemented, with 80 MHz and 160 MHz hardware evidence |
| Spatial streams | 2x2 MIMO |
| Security | WPA2-PSK, WPA3-SAE with PMF, and WPA2/WPA3 transition mode |
| Wi-Fi bands | 2.4, 5, and 6 GHz verified. Sub-6 GHz SAE and transition mode are release-qualified on the documented target |
| Data path | A 6 GHz EHT160 warm run reached 605.4 Mbps up and 633.9 Mbps down. An earlier run reached 572.7 and 429.7 Mbps |
| Bluetooth | MT6639/MT7925 firmware loading and handoff to the macOS Bluetooth stack |

EHT support does not imply every Wi-Fi 7 optional feature. The verified EHT path is limited to the profiles and widths supported by this driver.

## December field baseline

This branch carries Core and Native derived from the December field baseline. The shared source removes two site-specific diagnostics and builds different executable hashes. The [build identities](docs/SOURCE-REPRODUCIBILITY.md) distinguish the locally rebuilt source from the original field binaries. The shared build is pending hardware qualification.

The [field report](docs/FIELD-BASELINE-2026-12.md) records 2.4 GHz HE20/WPA2, 5 GHz EHT80 with SAE/PMF on a transition-mode AP, the historical 6 GHz EHT160 run, and the remaining receive-stall work.

## Quick start

Requirements:

- macOS with Xcode Command Line Tools
- Apple clang and a compatible macOS SDK
- Python 3
- Git

Clone, validate, and build:

```sh
git clone --branch field/2026-12-12-baseline https://github.com/zzzyy678/mt7927-macos-driver-kit.git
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

- Hardware evidence from prior builds covers MT7927 infrastructure networking, scanning, WPA2-PSK, WPA3-SAE/PMF, sub-6 GHz transition mode and active `802.11be` reporting. The December field report identifies the builds and profiles tested this round.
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
