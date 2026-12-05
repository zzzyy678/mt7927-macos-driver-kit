# Native Front-End Validation Summary

The Native tree pairs with the MT7927 core through the ABI declarations in `abi/`.

The receive queue processes a first batch of up to 128 frames. If the data path remains active when that batch is exhausted, it may take a second batch before scheduling the next callback. The implementation preserves control, scan, and association work between batches.

This source accepts a five-minute scan-result window, coalesces repeated wildcard scans, announces links recovered by the core after an initial explicit-join failure, and rebuilds the WCL PHY view after a network switch.

It reproduces UUID `F84D47A2-F0D1-302B-8DFD-C9947178122F` and SHA-256 `ae4ae85174a66aef55e6290b302687428673e9b79756f3a2aa3039e1ecf5426b` with the documented toolchain.

Run the receive-budget regression from the repository root:

```sh
python3 wifi/native/tests/native_rx_budget.py
```
