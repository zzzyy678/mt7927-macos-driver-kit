#!/bin/bash
# SPDX-License-Identifier: ISC
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"

printf 'Checking for machine-specific paths and private networks\n'
HOME_PATH_PATTERN='/Users/[A-Za-z0-9._-]+'
PRIVATE_NET_PATTERN='192\.168\.[0-9]'
if grep -RInE --exclude-dir=.git --exclude-dir=vendor-blobs --exclude-dir=__pycache__ \
    --exclude=.git --exclude=verify-source.sh \
    "$HOME_PATH_PATTERN|$PRIVATE_NET_PATTERN" .; then
  printf 'FAIL: sanitize machine-specific paths or private network addresses\n' >&2
  exit 1
fi

printf 'Restoring and verifying vendor firmware\n'
./tools/restore-vendor-blobs.sh

printf 'Verifying source manifest\n'
if command -v shasum >/dev/null 2>&1; then
  if shasum -a 256 -c MANIFEST.sha256 >/dev/null; then
    printf 'Source manifest verified\n'
  else
    shasum -a 256 -c MANIFEST.sha256
    exit 1
  fi
else
  if sha256sum -c MANIFEST.sha256 >/dev/null; then
    printf 'Source manifest verified\n'
  else
    sha256sum -c MANIFEST.sha256
    exit 1
  fi
fi

printf 'Checking Python syntax\n'
find tools wifi/core/tools -type f -name '*.py' -print0 |
  xargs -0 -n 1 python3 -m py_compile
python3 wifi/core/tools/eht80_air.py --help >/dev/null
python3 wifi/native/tests/native_rx_budget.py

TEST_DIR=$(mktemp -d "${TMPDIR:-/tmp}/mt7927-tests.XXXXXX")
trap 'rm -rf "$TEST_DIR"' EXIT

clang++ -std=c++11 -Wall -Wextra -Werror -pedantic \
  wifi/native/tests/current_ssid.cpp -o "$TEST_DIR/current-ssid"
"$TEST_DIR/current-ssid"
clang++ -std=c++11 -Wall -Wextra -Werror -pedantic \
  -Iwifi/native/integrated/src wifi/native/tests/phy_switch.cpp -o "$TEST_DIR/phy-switch"
"$TEST_DIR/phy-switch"
clang++ -std=c++11 -Wall -Wextra -Werror -pedantic \
  -Iwifi/core/src wifi/core/tests/sae_sub6_profile.cpp -o "$TEST_DIR/sae-sub6-profile"
"$TEST_DIR/sae-sub6-profile"
clang++ -std=c++11 -Wall -Wextra -Werror -pedantic \
  -Iwifi/core/src wifi/core/tests/scan_done_receipt.cpp -o "$TEST_DIR/scan-done-core"
"$TEST_DIR/scan-done-core"
clang++ -std=c++11 -Wall -Wextra -Werror -pedantic \
  -Iwifi/native/src wifi/core/tests/scan_done_receipt.cpp -o "$TEST_DIR/scan-done-native"
"$TEST_DIR/scan-done-native"

printf 'Running Bluetooth offline tests\n'

clang++ -std=c++11 -Wall -Wextra -Werror -pedantic \
  -fsanitize=address,undefined \
  bluetooth/mt6639-hci-order/test_hci_order.cpp \
  -o "$TEST_DIR/mt6639-hci-order"
"$TEST_DIR/mt6639-hci-order"

clang++ -std=c++11 -Wall -Wextra -Werror -pedantic \
  -fsanitize=address,undefined \
  bluetooth/mtbt-rx-candidate-source/test_rx.cpp \
  -o "$TEST_DIR/mt6639-rx"
"$TEST_DIR/mt6639-rx"

printf 'Checking shell syntax\n'
bash -n tools/build-all.sh
bash -n tools/package-release.sh
bash -n tools/restore-vendor-blobs.sh
bash -n tools/verify-source.sh

printf 'Source validation passed\n'
