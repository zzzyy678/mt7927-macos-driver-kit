# Release process

## Prepare

1. Update `VERSION` and `CHANGELOG.md`.
2. Update component versions and verified hashes where applicable.
3. Run `make verify`.
4. Run `make build` on the documented macOS toolchain.
5. Confirm no generated outputs, credentials, personal paths, or private network identifiers are present.
6. Commit the release changes.

## Before changing repository visibility

- Require the `validate` CI check on `main`.
- Enable private vulnerability reporting and secret scanning when the repository plan supports them.
- Review GitHub Actions and dependency permissions.
- Confirm the repository remains source-only and contains no unreviewed binary blobs.

## Tag

```sh
git tag -a "v$(cat VERSION)" -m "MT7927 / MT6639 Driver Kit $(cat VERSION)"
git push origin main --follow-tags
```

The release workflow validates the tag against `VERSION`, reruns the offline checks, creates a deterministic source archive, and publishes the archive with its SHA-256 file.

## Release contents

Repository releases are source-first. Kernel extensions, debug symbols, object files, and local test logs are intentionally excluded. Builders reproduce them from the committed source and firmware.
