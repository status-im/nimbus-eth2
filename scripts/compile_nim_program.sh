#!/usr/bin/env bash

# Copyright (c) 2020-2026 Status Research & Development GmbH. Licensed under
# either of:
# - Apache License, version 2.0
# - MIT license
# at your option. This file may not be copied, modified, or distributed except
# according to those terms.

set -Eeo pipefail

BINARY="$1"
SOURCE="$2"
# the rest are NIM_PARAMS
shift 2

NIMC="${NIMC:-nim}"

# Output directory for the compiled binary (defaults to "build").
OUTPUT_DIR="${OUTPUT_DIR:-build}"

# verbosity level
[[ -z "$V" ]] && V=0

PROJECT_NAME="$(basename "${BINARY%.nim}")"

# The default nimcache dir is "nimcache/release/${PROJECT_NAME}" which doesn't
# allow building different binaries from the same main source file, in
# parallel.
# We can't use '--nimcache:...' here, because the same path is being used by
# LTO on macOS, in "config.nims"
mkdir -p "${OUTPUT_DIR}"
"$NIMC" c --compileOnly -o:"${OUTPUT_DIR}/${BINARY}" "$@" -d:nimCachePathOverride=nimcache/release/"${BINARY}" "${SOURCE}"
build/generate_makefile "nimcache/release/${BINARY}/${PROJECT_NAME}.json" "nimcache/release/${BINARY}/${BINARY}.makefile"
# Don't swallow stderr, in case it's important.
[[ "$V" == "0" ]] && exec >/dev/null
"${MAKE}" -f "nimcache/release/${BINARY}/${BINARY}.makefile" --no-print-directory build

if uname | grep -qi darwin || [[ -n "${FORCE_DSYMUTIL}" ]]; then
  [[ -z "${DSYMUTIL}" ]] && DSYMUTIL="dsymutil"
  # Scary warnings in large volume: https://github.com/status-im/nimbus-eth2/issues/3076
  "${DSYMUTIL}" "${OUTPUT_DIR}/${BINARY}" 2>&1 \
    | grep -v "failed to insert symbol" \
    | grep -v "could not find object file symbol for symbol" \
    || true
fi
