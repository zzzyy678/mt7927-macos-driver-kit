# MT7927 / MT6639 macOS Driver Kit

[简体中文](README.md) · **English**

[![Source validation](https://github.com/zzzyy678/mt7927-macos-driver-kit/actions/workflows/ci.yml/badge.svg?branch=field%2F2026-12-12-baseline)](https://github.com/zzzyy678/mt7927-macos-driver-kit/actions/workflows/ci.yml)
[![License and notices](https://img.shields.io/badge/License-ISC%20%2B%20component%20terms-blue.svg)](NOTICE.md)

MediaTek MT7927 Wi-Fi 7 and MT6639 / MT7925 Bluetooth driver source for **x86_64 macOS**. The Wi-Fi driver pairs a hardware-facing Core with a Native component that connects it to the macOS Wi-Fi stack.

> **0.2.0-rc.1 · Source preview**
>
> This branch builds locally and runs offline tests. The shared source removes two site-specific diagnostics and produces new executable UUIDs and hashes. Hardware qualification of the shared binaries is pending. The table below records results from the original field binaries. [Build identities](docs/SOURCE-REPRODUCIBILITY.en.md)

## Hardware observations

| Band | Observed link | Security |
| --- | --- | --- |
| **2.4 GHz** | HE20, two spatial streams | WPA2-PSK |
| **5 GHz** | EHT80, two spatial streams, auto-join after reboot | WPA3-SAE with PMF on a transition-mode AP |
| **6 GHz** | EHT160, two spatial streams, confirmed by macOS and the AP | WPA3-SAE with PMF |

The warm 6 GHz LAN TCP retest measured **605.4 Mbps up and 633.9 Mbps down**. An earlier run with the same pair reached 572.7 / 429.7 Mbps, with a receive stall and a later association retry. Repeatable 600 Mbps in both directions, TX PHY under load, and delivery across a real channel-grant deadline remain open. Linux issue #112 is tracked separately. [Field report](docs/FIELD-BASELINE-2026-12.md)

Bluetooth field checks covered firmware loading and controller enumeration. Bluetooth RX, AWDL, and AirDrop discovery remain experimental. AirDrop file transfer, 320 MHz, MLO, and sleep/wake recovery are unavailable. [Full capability matrix](docs/CAPABILITIES.en.md)

## Build

Build with Git, Python 3, and Xcode. The verified combination uses **macOS SDK 27.2 for Wi-Fi and macOS SDK 26.5 for Bluetooth**. Get prebuilt kext bundles from [Releases](https://github.com/zzzyy678/mt7927-macos-driver-kit/releases), or clone the candidate branch below to build from source. Replace the SDK path with the one on your build machine.

```sh
git clone --branch field/2026-12-12-baseline https://github.com/zzzyy678/mt7927-macos-driver-kit.git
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

## Documentation and feedback

| Topic | Guide |
| --- | --- |
| Hardware, OS builds, and ABI | [Compatibility](docs/COMPATIBILITY.en.md) |
| Implementation, experiments, and open checks | [Capabilities](docs/CAPABILITIES.en.md) |
| UUIDs, SHA-256 hashes, and offline tests | [Build identities](docs/SOURCE-REPRODUCIBILITY.en.md) · [Testing](docs/TESTING.en.md) |
| Changes and release process | [Changelog](CHANGELOG.en.md) · [Release guide](docs/RELEASE.en.md) |

For a [compatibility report](https://github.com/zzzyy678/mt7927-macos-driver-kit/issues/new/choose), include the source commit, macOS build, device IDs, and sanitized logs. Use the [private reporting route](SECURITY.en.md) for security issues. Project scripts and documentation use ISC. Components and firmware carry their own terms. [Licenses and attribution](NOTICE.md)
