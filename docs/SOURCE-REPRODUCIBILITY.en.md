# Build Reproducibility

[简体中文](SOURCE-REPRODUCIBILITY.md) · **English** · [Repository home](../README.en.md)

## Wi-Fi and Bluetooth executable identities

Use the UUIDs to distinguish the field reference, the [RC1 ZIP](https://github.com/zzzyy678/mt7927-macos-driver-kit/releases/tag/v0.2.0-rc.1) and the local mainline build. RC1 and main share the same Native binary. Keep Core and Native paired from the same build.

| Component | Field reference UUID | RC1 UUID | main UUID |
| --- | --- | --- | --- |
| `MtkWlan` | `098233C3-1FD3-389F-93D4-0BE5D8333E33` | `E345C692-069F-333A-94F7-4538CECA6268` | `D58FB252-23A7-3D4E-AAD7-ACFF75121091` |
| `MtkWlanNative` | `D0128619-0C6C-3396-BCA7-A28A950C597F` | `656520E4-4C36-3874-8F98-6AC73F1E0CC3` | `656520E4-4C36-3874-8F98-6AC73F1E0CC3` |
| `MtkBt` | `0732E279-B00F-3404-82FC-660DDDEA2D92` | `F759C336-BCDE-3086-8000-B2A76E106EBF` | `71A4B78D-13B6-3C54-8B10-9EE4A6C6FE30` |

<details>
<summary>Full SHA-256 checksums</summary>

| Executable | SHA-256 |
| --- | --- |
| Original Core | `508949160ce260e61fd8149589d3df456a08fc15116a031b2edf12833a5f085a` |
| Original Native | `3c8cf3ab3fb539dada5c545b4d03fb1d2fa700b49ca29591cb194fcd0a86f3cf` |
| RC1 Core | `988244f5cb8e54c0b92e2fa3d2011d3456080a118fdf161b08f05f3a38668249` |
| RC1 / main Native | `0c6ff9eec5c243d8f7394bff55b12657fd7e15b0b47099d906634b4ae0218176` |
| Field MtkBt | `0a0e0e0c2063e9e2d855739805ad9af517353e565974eaf9d42318ce0dc07aa2` |
| RC1 MtkBt | `8509a83739796b3a74cadc07e09003ab72d5ca0c6c9500f8f4abad6770d0a18b` |
| main Core | `7d8e3c76579345480722028bbbd35877be794f287ad8ce3feade8dd6bc055e64` |
| main MtkBt | `ca2a305cfc017df13e2751f91103b44deebf0c3d93f6cb86dfcefd3285e70874` |

</details>

The original field binaries were rebuilt byte for byte before publication. Public source disables a lab gateway diagnostic and removes a Native scan diagnostic tied to the lab AP. Mainline Core `D58FB252` ran the 6 GHz downlink tests with field Native `D0128619`. The public build uses Native `656520E4`. All three public components built and passed offline checks. Hardware validation of the complete set remains open. [December 15 field results](FIELD-2026-12-15.en.md)

## Verified build environment

| Target | Toolchain |
| --- | --- |
| Current Wi-Fi Core and Native | Xcode 27.2 (27B52), macOS SDK 27.2, Apple clang `clang-2100.4.1.1` |
| Current standard Bluetooth loader and RX experiment | Same Xcode and clang, with macOS SDK 26.5 for the Bluetooth components |
| Original field Bluetooth loader `0732E279` | macOS SDK 26.5, Apple clang `clang-2100.1.1.101` |

```sh
make verify
BT_SDK_ROOT=/path/to/MacOSX26.5.sdk make build
```

`make verify` checks the source manifest, reconstructs and verifies firmware, and runs Wi-Fi scan and grant tests plus both Bluetooth offline suites. Component `out/` directories contain the generated bundles. Use `dwarfdump --uuid` and `shasum -a 256` on each Mach-O to check its identity. [Build and installation paths](INSTALL.en.md)

## Firmware integrity

The restore script reconstructs the existing chunks and checks the hashes below. Component firmware terms apply. [Licenses and attribution](../NOTICE.md)

| Firmware | SHA-256 |
| --- | --- |
| `WIFI_RAM_CODE_MT6639_2_1.bin` | `33529e41d155379c9004fc4fe01aa9461184d8677842c961321905e7aa712e80` |
| `WIFI_MT6639_PATCH_MCU_2_1_hdr.bin` | `672cc36c29f836918a4432ffdb40bea8e726f7782993087c0df2438c409b894d` |
| `BT_RAM_CODE_MT6639_2_1_hdr.bin` | `669c5c99a0c59c85c1285d3d1b8b31915c2d31341a2244f4eddcbfd60ffbbc76` |
| `BT_RAM_CODE_MT7925_1_1_hdr.bin` | `be7c18e37221e277baaef853be3a0ba930138ee879f336ff7b185e79ab09a5c9` |
