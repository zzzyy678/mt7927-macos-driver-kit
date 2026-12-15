# MT7927 / MT6639 macOS Driver Kit

[简体中文](README.md) · **English**

[![Source validation](https://github.com/zzzyy678/mt7927-macos-driver-kit/actions/workflows/ci.yml/badge.svg)](https://github.com/zzzyy678/mt7927-macos-driver-kit/actions/workflows/ci.yml)
[![License and notices](https://img.shields.io/badge/License-ISC%20%2B%20component%20terms-blue.svg)](NOTICE.md)

MediaTek MT7927 Wi-Fi 7 and MT6639 / MT7925 Bluetooth driver source for **x86_64 macOS**. The Wi-Fi driver pairs a hardware-facing Core with a Native component that connects it to the macOS Wi-Fi stack.

> **Mainline source · [Prerelease 0.2.0-rc.1](https://github.com/zzzyy678/mt7927-macos-driver-kit/releases/tag/v0.2.0-rc.1)**
>
> **6 GHz receive recovery is under test.** Under specific conditions, the driver can try one passive visit to the current channel before reloading firmware. This change is in [main](CHANGELOG.en.md#unreleased--main) and is not included in RC1.
>
> Mainline Core `D58FB252` ran the 6 GHz downlink tests with field Native `D0128619`. The public build uses Native `656520E4`. All three public components built and passed offline checks. Hardware validation of the complete set remains open. [Build identities](docs/SOURCE-REPRODUCIBILITY.en.md)

## Capabilities and validation

| Capability | Tested Core or status | Implementation and evidence |
| --- | --- | --- |
| **2.4 GHz** | `C044BE23` | HE20 with two spatial streams and WPA2-PSK. Low-load probes returned 176/192. |
| **5 GHz** | `C044BE23` | EHT80 with two spatial streams and auto-join after reboot. A WPA2/WPA3 transition-mode AP negotiated SAE with PMF. Returning from 2.4 GHz took about 24 s. |
| **6 GHz** | `D58FB252` | macOS and the AP confirmed **Wi-Fi 7 EHT160 with two streams**, WPA3-SAE and PMF. Three 90-second downloads averaged 942.5, 951.6 and 640.3 Mbps. |
| Channel widths and PHY modes | Implemented | Selection and fallback for 20, 40, 80, and 160 MHz, with link status for HT, VHT, HE, and EHT. Dedicated 40 MHz hardware validation is pending. |
| WPA2, WPA3, and transition mode | Historical hardware tests | WPA3-SAE was tested on all three bands. Tests on 2.4 and 5 GHz also confirmed SAE and PMF on transition-mode networks. [2.4 / 5 GHz validation](docs/WPA3-SUB6.md) |
| OWE and regulatory configuration | Implemented | Includes the Enhanced Open association path. `mtkcountry` takes a two-letter country or region code. |
| Native macOS Wi-Fi | Implemented | The system Wi-Fi menu can scan for and select networks, and report association status and the active PHY mode. |
| Bluetooth firmware loading and enumeration | Historical hardware tests | `MtkBt` loads the firmware and hands the USB interface back to macOS. MT6639 controller enumeration was verified. Bluetooth was off before and after the latest Wi-Fi test. |
| AWDL, AirDrop discovery, and Bluetooth RX | Experimental | AWDL interfaces and discovery have been observed on some devices. The Bluetooth RX candidate passes offline tests, with runtime transport still to be verified. |
| 320 MHz, EHT puncturing, MLO, AirDrop file transfer, and Wi-Fi and Bluetooth sleep/wake recovery | Unimplemented | See the full capability matrix. |

### 6 GHz field results · December 15, 2026

**The same association lasted about 15 minutes with zero firmware reloads.** Reception continued across the original channel grant deadline. One Wi-Fi probe was lost in the first run, and monitoring had a gap before the deadline test. The new recovery path has yet to trigger on hardware. The stall remains open.

This round measured downlink only. Earlier 20-second tests with `C044BE23` reached 672.6 Mbps up and 881.6 Mbps down. Loss on 2.4 GHz, slow switching and missing scan results remain open.

[Latest results and limitations](docs/FIELD-2026-12-15.en.md#d58fb252) · [Earlier results](docs/FIELD-BASELINE-2026-12.md) · [Full capability matrix](docs/CAPABILITIES.en.md)

The upstream Linux MT7927 receive stall is tracked separately. [Linux issue #112](https://github.com/jetm/mediatek-mt7927-dkms/issues/112)

## Build

Build with Git, Python 3, and Xcode. The verified combination uses **macOS SDK 27.2 for Wi-Fi and macOS SDK 26.5 for Bluetooth**. Get prebuilt kext bundles from [Releases](https://github.com/zzzyy678/mt7927-macos-driver-kit/releases), or clone the repository below to build from source. Replace the SDK path with the one on your build machine.

```sh
git clone https://github.com/zzzyy678/mt7927-macos-driver-kit.git
cd mt7927-macos-driver-kit
make verify
BT_SDK_ROOT=/path/to/MacOSX26.5.sdk make build
```

| Component | Source | Local bundle |
| --- | --- | --- |
| Wi-Fi Core | [`wifi/core`](wifi/core) | `wifi/core/out/MtkWlan.kext` |
| Wi-Fi Native | [`wifi/native`](wifi/native) | `wifi/native/integrated/out/MtkWlanNative.kext` |
| Bluetooth firmware loader | [`bluetooth/mtbt-0.2.5-source`](bluetooth/mtbt-0.2.5-source) | `bluetooth/mtbt-0.2.5-source/out/MtkBt.kext` |

Builds produce local files. Before loading the bundles, check the target macOS ABI, PCI/USB matching, OpenCore configuration, and offline recovery path. The Bluetooth experiment and standard loader share a bundle ID. Select one per configuration. [Installation and recovery](docs/INSTALL.en.md)

## Upstream projects

- **qqwqtzd’s MT7927 macOS port** was the hardware test baseline for early development. [Integration and porting notes](https://github.com/qqwqtzd/mt7927-hackintosh) · [Wi-Fi Core branch](https://github.com/qqwqtzd/WTLMtkWireless/tree/mt7927-port) · [Wi-Fi Native 0.4.15 source reference](https://github.com/qqwqtzd/WTLWifiMenu/commit/d23f0ddb7800bd43ef98132a5e68df4ed605dbc9) · [Bluetooth loader branch](https://github.com/qqwqtzd/WTLMtkBluetooth/tree/mt7927-port)
- **WatchTheLight Labs** developed the underlying macOS driver components. [WTLWireless](https://github.com/watchthelight-labs/WTLWireless) · [WTLWifiMenu](https://github.com/watchthelight-labs/WTLWifiMenu) · [WTLMtkBluetooth](https://github.com/watchthelight-labs/WTLMtkBluetooth)
- **Linux driver references** include the MediaTek Wi-Fi and Bluetooth drivers. See the project notices for additional sources and component terms. [mt76](https://github.com/torvalds/linux/tree/master/drivers/net/wireless/mediatek/mt76) · [btmtk](https://github.com/torvalds/linux/blob/master/drivers/bluetooth/btmtk.c) · [Licenses and attribution](NOTICE.md)

## Documentation and feedback

| Topic | Guide |
| --- | --- |
| Hardware, OS builds, and ABI | [Compatibility](docs/COMPATIBILITY.en.md) |
| Implementation, experiments, and open checks | [Capabilities](docs/CAPABILITIES.en.md) |
| UUIDs, SHA-256 hashes, and offline tests | [Build identities](docs/SOURCE-REPRODUCIBILITY.en.md) · [Testing](docs/TESTING.en.md) |
| Changes and release process | [Changelog](CHANGELOG.en.md) · [Release guide](docs/RELEASE.en.md) |

For a [compatibility report](https://github.com/zzzyy678/mt7927-macos-driver-kit/issues/new/choose), include the source commit, macOS build, device IDs, and sanitized logs. Use the [private reporting route](SECURITY.en.md) for security issues. Project scripts and documentation use ISC. Components and firmware carry their own terms. [Licenses and attribution](NOTICE.md)
