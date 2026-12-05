# Native Front-End Validation Summary

The Native tree pairs with the MT7927 core through the ABI declarations in `abi/`.

The receive queue processes a first batch of up to 128 frames. If the data path remains active when that batch is exhausted, it may take a second batch before scheduling the next callback. The implementation preserves control, scan, and association work between batches.

This source accepts a five-minute scan-result window, coalesces repeated wildcard scans, announces links recovered by the core after an initial explicit-join failure, rebuilds the WCL PHY view after a network switch, records the authoritative connected SSID, and suppresses unrecoverable anonymous hidden-BSS rows.

It reproduces UUID `26581234-7E31-3BB6-ACCE-5BB13D969673` and SHA-256 `950f3599e80ae75035a682e69e3482898af04c66e2e5b47dd822453f97ed31dd` with the documented toolchain.

Run the receive-budget regression from the repository root:

```sh
python3 wifi/native/tests/native_rx_budget.py
```
