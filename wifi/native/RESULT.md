# Native Front-End Validation Summary

The Native tree pairs with the MT7927 core through the ABI declarations in `abi/`.

The receive queue processes a first batch of up to 128 frames. If the data path remains active when that batch is exhausted, it may take a second batch before scheduling the next callback. The implementation preserves control, scan, and association work between batches.

This source accepts a five-minute scan-result window, coalesces repeated wildcard scans, announces links recovered by the core after an initial explicit-join failure, rebuilds the WCL PHY view after a network switch, and suppresses unrecoverable anonymous hidden-BSS rows.

It reproduces UUID `6C32560E-232F-3AD2-821B-23F9D088AA5F` and SHA-256 `454c4d6a9b6cb1ad162d262f951b180a92185d53e35e78b61eb9db82b47278ef` with the documented toolchain.

Run the receive-budget regression from the repository root:

```sh
python3 wifi/native/tests/native_rx_budget.py
```
