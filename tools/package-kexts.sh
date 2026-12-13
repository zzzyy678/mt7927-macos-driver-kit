#!/bin/bash
# SPDX-License-Identifier: ISC
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
dist=${KEXT_DIST_DIR:-"$ROOT/dist"}
version=$(cat "$ROOT/VERSION")
version_pattern='^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$'
if [[ ! "$version" =~ $version_pattern ]]; then
  echo "VERSION must contain a version such as 0.2.0 or 0.2.0-rc.1." >&2
  exit 1
fi

archive="mt7927-macos-driver-kit-$version-kexts.zip"
mkdir -p "$dist"
dist=$(cd "$dist" && pwd -P)
for file in "$archive" "$archive.sha256"; do
  if [[ -e "$dist/$file" || -L "$dist/$file" ]]; then
    echo "Output already exists: $dist/$file. Use KEXT_DIST_DIR to select an empty output directory." >&2
    exit 1
  fi
done

staging=$(mktemp -d "$dist/.package-kexts.XXXXXXXX")
trap 'rm -rf "$staging"' EXIT

stage_bundle() {
  local name=$1 build=$2 component=$3
  local input="$ROOT/$build/out/$name.kext" bundle="$staging/$name.kext"
  local notice="$ROOT/$component/NOTICE.md" signature
  local resources="$bundle/Contents/Resources"
  if [[ ! -f "$input/Contents/Info.plist" || ! -x "$input/Contents/MacOS/$name" ]]; then
    echo "Missing built kext: $input. Run make build first." >&2
    return 1
  fi
  if [[ ! -f "$notice" ]]; then
    notice="$ROOT/NOTICE.md"
  fi

  cp -RpPX "$input" "$bundle"
  if signature=$(LC_ALL=C codesign --display "$input" 2>&1); then
    # Adding resources to an existing signature would invalidate its resource seal.
    codesign --verify --strict "$bundle"
    if ! cmp -s "$ROOT/$component/LICENSE" "$resources/LICENSE" ||
       ! cmp -s "$notice" "$resources/NOTICE.md" ||
       ! diff -qr "$ROOT/$component/LICENSES" "$resources/LICENSES" >/dev/null 2>&1; then
      echo "Signed kext lacks the release notices: $input. Include the notices before signing." >&2
      return 1
    fi
  elif [[ "$signature" == *'code object is not signed at all' && ! -e "$input/Contents/_CodeSignature" ]]; then
    mkdir -p "$resources/LICENSES"
    cp "$ROOT/$component/LICENSE" "$resources/LICENSE"
    cp "$notice" "$resources/NOTICE.md"
    cp -R "$ROOT/$component/LICENSES/." "$resources/LICENSES/"
  else
    printf '%s\n' "$signature" >&2
    return 1
  fi
}

stage_bundle MtkWlan wifi/core wifi/core
stage_bundle MtkWlanNative wifi/native/integrated wifi/native
stage_bundle MtkBt bluetooth/mtbt-0.2.5-source bluetooth/mtbt-0.2.5-source

(
  cd "$staging"
  zip -qryX "$archive" MtkWlan.kext MtkWlanNative.kext MtkBt.kext -x '*/.DS_Store'
  shasum -a 256 "$archive" > "$archive.sha256"
)

# Linking publishes a complete file and refuses a racing writer's existing path.
ln -h "$staging/$archive" "$dist/"
if ! ln -h "$staging/$archive.sha256" "$dist/"; then
  rm -f "$dist/$archive"
  exit 1
fi
printf 'Created %s\nChecksum %s\n' "$dist/$archive" "$dist/$archive.sha256"
