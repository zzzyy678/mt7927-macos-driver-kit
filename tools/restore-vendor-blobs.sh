#!/bin/bash
# SPDX-License-Identifier: ISC
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)

restore_one() {
  local prefix="$1"
  local target="$2"
  local expected="$3"
  local parts=("$prefix".part-*)
  local tmp
  local actual

  if [ ! -e "${parts[0]}" ]; then
    echo "Missing vendor blob chunks: $prefix.part-*" >&2
    exit 1
  fi

  tmp=$(mktemp "${TMPDIR:-/tmp}/mt7927-vendor.XXXXXX")
  cat "${parts[@]}" > "$tmp"
  actual=$(shasum -a 256 "$tmp" | awk '{print $1}')
  if [ "$actual" != "$expected" ]; then
    rm -f "$tmp"
    echo "Vendor blob checksum mismatch: $target" >&2
    exit 1
  fi

  mkdir -p "$(dirname "$target")"
  mv "$tmp" "$target"
  echo "Restored $target"
}

WIFI_RAM_SHA=33529e41d155379c9004fc4fe01aa9461184d8677842c961321905e7aa712e80
WIFI_PATCH_SHA=672cc36c29f836918a4432ffdb40bea8e726f7782993087c0df2438c409b894d
BT6639_SHA=669c5c99a0c59c85c1285d3d1b8b31915c2d31341a2244f4eddcbfd60ffbbc76
BT7925_SHA=be7c18e37221e277baaef853be3a0ba930138ee879f336ff7b185e79ab09a5c9

restore_one   "$ROOT/vendor-blobs/wifi-core/WIFI_RAM_CODE_MT6639_2_1.bin"   "$ROOT/wifi/core/firmware/WIFI_RAM_CODE_MT6639_2_1.bin"   "$WIFI_RAM_SHA"

restore_one   "$ROOT/vendor-blobs/wifi-core/WIFI_MT6639_PATCH_MCU_2_1_hdr.bin"   "$ROOT/wifi/core/firmware/WIFI_MT6639_PATCH_MCU_2_1_hdr.bin"   "$WIFI_PATCH_SHA"

restore_one   "$ROOT/vendor-blobs/bluetooth/BT_RAM_CODE_MT6639_2_1_hdr.bin"   "$ROOT/bluetooth/mtbt-0.2.5-source/firmware/BT_RAM_CODE_MT6639_2_1_hdr.bin"   "$BT6639_SHA"

cp "$ROOT/bluetooth/mtbt-0.2.5-source/firmware/BT_RAM_CODE_MT6639_2_1_hdr.bin"   "$ROOT/bluetooth/mtbt-rx-candidate-source/firmware/BT_RAM_CODE_MT6639_2_1_hdr.bin"

restore_one   "$ROOT/vendor-blobs/bluetooth/BT_RAM_CODE_MT7925_1_1_hdr.bin"   "$ROOT/bluetooth/mtbt-0.2.5-source/firmware/BT_RAM_CODE_MT7925_1_1_hdr.bin"   "$BT7925_SHA"

cp "$ROOT/bluetooth/mtbt-0.2.5-source/firmware/BT_RAM_CODE_MT7925_1_1_hdr.bin"   "$ROOT/bluetooth/mtbt-rx-candidate-source/firmware/BT_RAM_CODE_MT7925_1_1_hdr.bin"

echo "All vendor firmware restored and verified"
