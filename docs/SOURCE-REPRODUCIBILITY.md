# Source Reproducibility

## December Wi-Fi reference and shared builds

| Component | Build | UUID | SHA-256 |
|---|---|---|---|
| `MtkWlan` | Original field reference | `098233C3-1FD3-389F-93D4-0BE5D8333E33` | `508949160ce260e61fd8149589d3df456a08fc15116a031b2edf12833a5f085a` |
| `MtkWlanNative` | Original field reference | `D0128619-0C6C-3396-BCA7-A28A950C597F` | `3c8cf3ab3fb539dada5c545b4d03fb1d2fa700b49ca29591cb194fcd0a86f3cf` |
| `MtkWlan` | Shared source | `E345C692-069F-333A-94F7-4538CECA6268` | `988244f5cb8e54c0b92e2fa3d2011d3456080a118fdf161b08f05f3a38668249` |
| `MtkWlanNative` | Shared source | `656520E4-4C36-3874-8F98-6AC73F1E0CC3` | `0c6ff9eec5c243d8f7394bff55b12657fd7e15b0b47099d906634b4ae0218176` |

The original field executables were reproduced byte for byte before preparing this branch. This branch disables a lab gateway classifier and removes a lab-specific scan-result diagnostic. The shared executable identities are from Xcode 27.2 (27B52), macOS SDK 27.2 and Apple clang `clang-2100.4.1.1`. Hardware results refer to the original field pair unless an experiment is named.

## Build procedure

```sh
./tools/restore-vendor-blobs.sh
./tools/build-all.sh
```

Expected output locations:

- `wifi/core/out/MtkWlan.kext`
- `wifi/native/integrated/out/MtkWlanNative.kext`
- `bluetooth/mtbt-0.2.5-source/out/MtkBt.kext`
- `bluetooth/mtbt-rx-candidate-source/out/MtkBt.kext`

The Wi-Fi source requires the macOS kernel SDK exposed by the installed Xcode Command Line Tools. MtkBt `0.2.5` can require a compatible older SDK:

```sh
BT_SDK_ROOT=/path/to/MacOSX26.5.sdk ./tools/build-all.sh
```

## Firmware integrity

The large firmware images are stored as ordered chunks under `vendor-blobs`. The verification script rebuilds them and checks:

| Firmware | SHA-256 |
|---|---|
| `WIFI_RAM_CODE_MT6639_2_1.bin` | `33529e41d155379c9004fc4fe01aa9461184d8677842c961321905e7aa712e80` |
| `WIFI_MT6639_PATCH_MCU_2_1_hdr.bin` | `672cc36c29f836918a4432ffdb40bea8e726f7782993087c0df2438c409b894d` |
| `BT_RAM_CODE_MT6639_2_1_hdr.bin` | `669c5c99a0c59c85c1285d3d1b8b31915c2d31341a2244f4eddcbfd60ffbbc76` |
| `BT_RAM_CODE_MT7925_1_1_hdr.bin` | `be7c18e37221e277baaef853be3a0ba930138ee879f336ff7b185e79ab09a5c9` |

## Offline validation

```sh
./tools/verify-source.sh
```

The validation covers the source manifest, Python tooling, Native receive-budget replay, Wi-Fi scan and grant regressions, and the Bluetooth offline regressions.

Hardware load and networking behavior cannot be represented by a source hash. Results depend on the macOS build, firmware, ACPI/USB mapping, PCI topology, access point, and OpenCore configuration.
