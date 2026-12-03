#!/bin/bash
# SPDX-License-Identifier: ISC
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)

"$ROOT/tools/restore-vendor-blobs.sh"

echo "Building MtkWlan core"
(
  cd "$ROOT/wifi/core"
  ./tools/build-mac.sh
)

echo "Building MtkWlanNative"
(
  cd "$ROOT/wifi/native/integrated"
  bash build-local.sh ../abi
)

echo "Building MtkBt 0.2.5 source"
(
  cd "$ROOT/bluetooth/mtbt-0.2.5-source"
  if [ -n "${BT_SDK_ROOT:-}" ]; then
    export SDK_ROOT="$BT_SDK_ROOT"
  fi
  bash tools/build-mac.sh
)

echo "Building MtkBt receiver candidate"
(
  cd "$ROOT/bluetooth/mtbt-rx-candidate-source"
  if [ -n "${BT_SDK_ROOT:-}" ]; then
    export SDK_ROOT="$BT_SDK_ROOT"
  fi
  bash tools/build-mac.sh
)

echo "Running Bluetooth receiver offline test"
(
  cd "$ROOT/bluetooth/mtbt-rx-candidate-source"
  clang++ -std=c++11 -Wall -Wextra -Werror -pedantic \
    -fsanitize=address,undefined \
    test_rx.cpp -o /private/tmp/mt6639-rx-check
  /private/tmp/mt6639-rx-check
)

echo "All builds completed"
