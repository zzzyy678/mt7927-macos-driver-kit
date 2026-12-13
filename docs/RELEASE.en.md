# Release Process

[简体中文](RELEASE.md) · **English** · [Repository home](../README.en.md)

## Current candidate

**0.2.0-rc.1 · Source preview**. Source validation and local builds are available. Hardware qualification of the current binaries remains open. Earlier 6 GHz EHT160 results apply to the [original field binaries](FIELD-BASELINE-2026-12.md). [Bilingual release notes](releases/v0.2.0-rc.1.md)

## Check the source and archive

1. Keep `VERSION`, both changelogs, and the bilingual release notes on the same commit.
2. Refresh the manifest, run offline validation, and complete the build. Set `BT_SDK_ROOT` to your local Bluetooth SDK.

   ```sh
   make manifest
   make verify
   BT_SDK_ROOT=/path/to/MacOSX26.5.sdk make build
   ```

3. Commit the preview changes, then run `make package` from a clean Git checkout. The archive is made from that commit and written to `dist/`.
4. Check the archive checksum and unpack it into a new directory. GitHub CI validates both the checkout and the unpacked source.

   ```sh
   version=$(cat VERSION)
   archive="mt7927-macos-driver-kit-$version.tar.gz"
   (cd dist && shasum -a 256 -c "$archive.sha256")
   review_dir=$(mktemp -d)
   tar -xzf "dist/$archive" -C "$review_dir"
   make -C "$review_dir/mt7927-macos-driver-kit-$version" verify
   ```

## Publish the kext bundles

Tag the reviewed candidate commit after source and unpacked-archive validation passes. The tag workflow checks the version and source. Build on macOS from a clean checkout of the same commit, then run `make package-kexts`. It writes one ZIP with `MtkWlan.kext`, `MtkWlanNative.kext`, and the standard `MtkBt.kext`, plus a local SHA-256 file in `dist/`. Licenses and notices live in each kext's `Contents/Resources`. Include those files before signing; packaging verifies the existing signature.

```sh
make package-kexts
archive="mt7927-macos-driver-kit-$(cat VERSION)-kexts.zip"
(cd dist && shasum -a 256 -c "$archive.sha256")
```

Set `KEXT_DIST_DIR` to a new output directory when repackaging the same version. Upload the kext ZIP as the sole release asset and record its SHA-256 in the notes. See [Build and install](INSTALL.en.md) for output paths and load order.

```sh
tag="v$(cat VERSION)"
git tag -a "$tag" -m "MT7927 / MT6639 Driver Kit $tag"
git push origin "refs/tags/$tag"
```

## Distribution contents

The source archive supports offline validation and builds. The release ZIP contains three compiled kext bundles. EFI files, debug outputs, and raw field logs stay in the development environment. Review the hashes, [firmware provenance, and component terms](../NOTICE.md) before distributing the archive externally. Earlier commits contained lab network identifiers. Review repository history separately before changing visibility.
