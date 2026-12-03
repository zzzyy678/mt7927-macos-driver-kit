# Source Reproducibility

## Verified Wi-Fi source pair

The primary Wi-Fi source pair reproduces the following executable identities:

| Component | UUID | SHA-256 |
|---|---|---|
| `MtkWlan` | `5DE6B768-085A-3824-A021-B5877CF1F6E5` | `1f33607c8b65eace224ec310e95e9c5363dcbca21a359f6077895e58ffc99205` |
| `MtkWlanNative` | `9000C2AB-BCE1-363B-8A7A-F8A14363C2A1` | `d43b14fe32ad2710d96ad5918148c29715fb4b788732b546154268fd236a58c3` |

Both executable files were rebuilt in independent directories and matched the saved development bundles byte for byte.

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

The validation covers the full source manifest, Python tooling, the Native receive-budget replay, and both Bluetooth offline regressions.

Hardware load and networking behavior cannot be represented by a source hash. Results depend on the macOS build, firmware, ACPI/USB mapping, PCI topology, access point, and OpenCore configuration.
