#!/usr/bin/env bash
#
# Copyright (c) 2026 Status Research & Development GmbH. Licensed under
# either of:
# - Apache License, version 2.0
# - MIT license
# at your option. This file may not be copied, modified, or distributed except
# according to those terms.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
TEST_DIR="$(mktemp -d)"
trap 'rm -rf "$TEST_DIR"' EXIT

nc() {
  (( ++attempts == ready_on_attempt ))
}

sleep() {
  printf '%s ' "$1" >> "$DATA_DIR/delays"
}

mock_curl() {
  if [[ "$*" == *admin_nodeInfo* ]]; then
    touch "$DATA_DIR/node-info"
    printf '%s\n' '{"result":{"enode":"test-enode"}}'
  fi
}

log() { :; }
mock_jq() { cat; }

export -f nc sleep mock_curl mock_jq log

check() {
  if [[ "$2" != "$3" ]]; then
    printf '%s: expected %s, got %s\n' "$1" "$3" "$2" >&2
    return 1
  fi
}

test_startup() {
  local ready_on_attempt=$1 expected_status=$2 expected_attempts=$3 expected_delays=$4
  local status=0
  local -x DATA_DIR="$TEST_DIR/$ready_on_attempt"
  mkdir -p "$DATA_DIR/logs" "$DATA_DIR/pids"
  touch "$DATA_DIR/delays"

  # A fresh Bash keeps errexit active while the test captures its exit status.
  "$BASH" -s "$REPO_ROOT/scripts/start_nimbus_el_nodes.sh" "$ready_on_attempt" \
    > "$DATA_DIR/stdout" 2> "$DATA_DIR/stderr" <<'BASH' || status=$?
set -euo pipefail
unset NIMBUS_ETH1_VARS_SOURCED
NIMBUS_ETH1_NUM_NODES=1
BASE_EL_RPC_PORT=9545
NIMBUS_ETH1_BINARY=true
EXECUTION_GENESIS_JSON=unused
JWT_FILE=unused
CURL_BINARY=mock_curl
JQ_BINARY=mock_jq
CLEANUP_DIRS=()
attempts=0
ready_on_attempt=$2
trap 'printf "%s\n" "$attempts" > "$DATA_DIR/attempts"
      printf "%s\n" "${CLEANUP_DIRS[@]}" > "$DATA_DIR/cleanup-dirs"' EXIT
source "$1"
wait
BASH

  check "Exit status (port ready on attempt $ready_on_attempt)" "$status" "$expected_status"
  check "Probe count" "$(cat "$DATA_DIR/attempts")" "$expected_attempts"
  check "Retry delays" "$(cat "$DATA_DIR/delays")" "$expected_delays"
  check "Registered cleanup directory" "$(cat "$DATA_DIR/cleanup-dirs")" "$(printf '%s' "$DATA_DIR"/nimbus-eth1-data-*)"
  if (( expected_status == 0 )); then
    test -f "$DATA_DIR/node-info"
    test ! -s "$DATA_DIR/stderr"
  else
    test ! -e "$DATA_DIR/node-info"
    grep -qx 'Timed out waiting for Nimbus EL RPC at localhost:9546 after 10 attempts' "$DATA_DIR/stderr"
  fi
}

test_startup 1 0 1 ''
test_startup 3 0 3 '2 4 '
test_startup 10 0 10 '2 4 8 16 32 64 128 256 512 '
test_startup 0 1 10 '2 4 8 16 32 64 128 256 512 '
echo "Nimbus EL startup tests passed"
