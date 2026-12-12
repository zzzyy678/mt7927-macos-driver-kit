#!/bin/bash
# SPDX-License-Identifier: ISC
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"

if [ ! -e .git ]; then
  echo "Packaging requires a Git checkout." >&2
  exit 1
fi
status=$(git status --porcelain --untracked-files=normal)
if [ -n "$status" ]; then
  echo "Commit the intended release files before packaging. The archive is made from HEAD." >&2
  exit 1
fi
python3 tools/update-manifest.py --check

version=$(git show HEAD:VERSION)
version_pattern='^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$'
if [[ ! "$version" =~ $version_pattern ]]; then
  echo "VERSION must contain a version such as 0.2.0 or 0.2.0-rc.1." >&2
  exit 1
fi

name="mt7927-macos-driver-kit-$version"
archive="$name.tar.gz"
dist="$ROOT/dist"
mkdir -p "$dist"
staging=$(mktemp -d "$dist/.package.XXXXXXXX")
trap 'rm -rf "$staging"' EXIT

git archive --format=tar.gz --prefix="$name/" -o "$staging/$archive" HEAD
(
  cd "$staging"
  if command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$archive" > "$archive.sha256"
  else
    sha256sum "$archive" > "$archive.sha256"
  fi
)
mv -f "$staging/$archive" "$staging/$archive.sha256" "$dist/"
printf 'Created %s\nChecksum %s\n' "$dist/$archive" "$dist/$archive.sha256"
