# Contributing

Contributions should improve reproducibility, hardware compatibility, security, documentation, or test coverage.

## Before opening a pull request

1. Remove credentials, serial numbers, personal hostnames, MAC addresses, internal IP addresses, and unredacted packet captures from logs and tests.
2. Keep component license and attribution files intact.
3. Run:

   ```sh
   make verify
   ```

4. If the change affects a kernel extension, build it with the documented toolchain and include the build command, SDK version, target macOS build, UUID, and SHA-256.
5. State which hardware and access-point configuration were used. Offline-only validation must be labeled as such.

## Scope

- Wi-Fi changes belong under `wifi/`.
- Bluetooth changes belong under `bluetooth/`.
- Cross-component tooling and release automation belong under `tools/` or `.github/`.
- Preserve unrelated source formatting and behavior.

## Commit messages

Use an imperative summary and explain the verified behavior. Example:

```text
Restore 160 MHz association after ROC timeout

Validated with:
- macOS 26.7.2 x86_64
- MT7927 / MT6639
- WPA3-SAE and PMF
```

## Licensing

By submitting a contribution, you confirm that you have the right to submit it and that it can be distributed under the license of the component it modifies. Do not copy code from a source with an incompatible license.
