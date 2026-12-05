# Native Front-End Validation Summary

The Native tree pairs with the MT7927 core through the ABI declarations in `abi/`.

The receive queue processes a first batch of up to 128 frames. If the data path remains active when that batch is exhausted, it may take a second batch before scheduling the next callback. The implementation preserves control, scan, and association work between batches.

This source reproduces UUID `CD9324EF-CB4E-3587-AB3E-3040EBD97C90` and SHA-256 `b4b6d70a546b86259703f8cd4384daea0c7b30f2f17520674ce40249dc286b79` with the documented toolchain.

Run the receive-budget regression from the repository root:

```sh
python3 wifi/native/tests/native_rx_budget.py
```
