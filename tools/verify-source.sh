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
if [ -e .git ]; then
  python3 tools/update-manifest.py --check
fi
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
  -Iwifi/native/tests/compat -Iwifi/native/integrated/src wifi/native/tests/phy_switch.cpp -o "$TEST_DIR/phy-switch"
"$TEST_DIR/phy-switch"
clang++ -std=c++11 -Wall -Wextra -Werror -pedantic \
  -Iwifi/core/src wifi/core/tests/sae_sub6_profile.cpp -o "$TEST_DIR/sae-sub6-profile"
"$TEST_DIR/sae-sub6-profile"
clang++ -std=c++17 -Wall -Wextra -Werror -pedantic -DMTK_CORE_SCAN_RECEIPT \
  -Iwifi/core/src wifi/core/tests/scan_done_receipt.cpp -o "$TEST_DIR/scan-done-core"
"$TEST_DIR/scan-done-core"
clang++ -std=c++11 -Wall -Wextra -Werror -pedantic \
  -Iwifi/native/src wifi/core/tests/scan_done_receipt.cpp -o "$TEST_DIR/scan-done-native"
"$TEST_DIR/scan-done-native"

printf 'Running field-baseline Wi-Fi regressions\n'
for name in associated_beacon link_tx_counts named_scan_plan rx_watchdog_rescan \
    six_home_expiry_renew six_home_renew_geometry six_tx_amsdu_suppression \
    five_sae_home sae_freeze short_legacy_load five_passive_key rnr_revisit two_tx_group \
    partial_subset_wait exact_group scan_load_gate six_su_feedback six_tx_status_interval two_home_survey tx_free_regression \
    late_mainhome_field late_main_replay observe_latch late3_loss_field late3_recovery_gate \
    late3_field_supplement late4_submit_replay late6_repeated_recurrence \
    late7_idle_renewal_recovery late8_idle_follow rx_flight; do
  if ! clang++ -std=c++17 -Wall -Wextra -Werror -pedantic \
      -Iwifi/core/src "wifi/core/tests/$name.cpp" -o "$TEST_DIR/$name" 2>"$TEST_DIR/build.log"; then
    cat "$TEST_DIR/build.log" >&2
    if [[ ${GITHUB_ACTIONS:-} == true ]]; then
      diagnostic=$(grep -m1 'error:' "$TEST_DIR/build.log" || head -n1 "$TEST_DIR/build.log")
      printf '::error file=wifi/core/tests/%s.cpp::%s\n' "$name" "${diagnostic//%/%25}"
    fi
    exit 1
  fi
  if ! "$TEST_DIR/$name"; then
    if [[ ${GITHUB_ACTIONS:-} == true ]]; then
      printf '::error file=wifi/core/tests/%s.cpp::Regression failed in %s\n' "$name" "$name"
    fi
    exit 1
  fi
done
for name in assoc_comeback rnr_source_observation rf5_key_wait_ticket_result \
    subset_poll_boundary subset_recovery_gate_mock scan_cache_subset_mock rx_relapse_gate; do
  python3 -B "wifi/core/tests/$name.py"
done
for name in partial_rf2_group six_directed; do
  clang++ -std=c++17 -Wall -Wextra -Werror -pedantic \
    -Iwifi/native/integrated/src -Iwifi/native/src "wifi/native/tests/$name.cpp" -o "$TEST_DIR/$name"
  "$TEST_DIR/$name"
done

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
bash -n tools/package-kexts.sh
bash -n tools/package-release.sh
bash -n tools/restore-vendor-blobs.sh
bash -n tools/verify-source.sh

printf 'Source validation passed\n'
