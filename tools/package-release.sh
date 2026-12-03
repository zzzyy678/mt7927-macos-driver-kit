#!/bin/bash
# SPDX-License-Identifier: ISC
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"

VERSION=$(cat VERSION)
NAME="mt7927-macos-driver-kit-${VERSION}"
DIST="$ROOT/dist"
ARCHIVE="$DIST/${NAME}.tar.gz"

mkdir -p "$DIST"
git archive --format=tar.gz --prefix="${NAME}/" -o "$ARCHIVE" HEAD

if command -v shasum >/dev/null 2>&1; then
  (cd "$DIST" && shasum -a 256 "${NAME}.tar.gz" > "${NAME}.tar.gz.sha256")
else
  (cd "$DIST" && sha256sum "${NAME}.tar.gz" > "${NAME}.tar.gz.sha256")
fi

printf 'Created %s\n' "$ARCHIVE"
printf 'Checksum %s\n' "$DIST/${NAME}.tar.gz.sha256"
