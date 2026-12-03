# Vendor firmware chunks

Opaque firmware images are split into ordered 256 KiB chunks so this repository remains transferable through constrained network paths. The original files are restored and verified with:

```sh
./tools/restore-vendor-blobs.sh
```

The restored files are intentionally ignored by Git and are regenerated only from the chunks checked into this directory.
