# Wi-Fi Source Trees

The Wi-Fi driver is split into two independently built kernel extensions.

| Directory | Bundle | Role |
|---|---|---|
| `core` | `MtkWlan.kext` | PCIe transport, firmware, 802.11 operations, and Ethernet data path |
| `native` | `MtkWlanNative.kext` | macOS `IO80211` and Skywalk bridge |

Build both from the repository root:

```sh
./tools/restore-vendor-blobs.sh
./tools/build-all.sh
```

The expected executable identities are recorded in `../docs/SOURCE-REPRODUCIBILITY.md`.
