# Native Front-End Validation Summary

The Native tree pairs with the MT7927 core through the ABI declarations in `abi/`.

The receive queue processes a first batch of up to 128 frames. If the data path remains active when that batch is exhausted, it may take a second batch before scheduling the next callback. The implementation preserves control, scan, and association work between batches.

This source reproduces UUID `9000C2AB-BCE1-363B-8A7A-F8A14363C2A1` and SHA-256 `d43b14fe32ad2710d96ad5918148c29715fb4b788732b546154268fd236a58c3` with the documented toolchain.

Run the receive-budget regression from the repository root:

```sh
python3 wifi/native/tests/native_rx_budget.py
```
