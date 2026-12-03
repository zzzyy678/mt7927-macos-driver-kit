# Bluetooth Source Trees

| Directory | Purpose | Status |
|---|---|---|
| `mtbt-0.2.5-source` | Base firmware loader | build verified |
| `mtbt-rx-candidate-source` | Receive-path experiment and offline regression | offline tests verified |
| `mt6639-hci-order` | HCI command-order adapter | runtime transport integration required |

Each component retains its own README, license, notice, build script, and tests.

From the repository root:

```sh
./tools/restore-vendor-blobs.sh
./tools/build-all.sh
```
