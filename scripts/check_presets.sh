#!/usr/bin/env bash
# beacon_chain
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

# Checks that every spec preset matches its upstream YAML.

set -Eeuo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

tmp="$(mktemp -d "${TMPDIR:-/tmp}/check-presets.XXXXXX")"
trap 'rm -rf "${tmp}"' EXIT

nim_to_yaml() {  # $1: nim preset file
  local first
  first="$(grep -m1 -nE '^# [A-Za-z]+ preset - ' "$1" | cut -d: -f1 || true)"
  tail -n "+${first:-1}" "$1" \
    | sed '/^# https:\/\//d; s/^const$//; s/^  //' \
    | sed -E 's/^([A-Z][A-Z0-9_]*)\*.* = ([0-9]+).*$/\1: \2/'
}

yaml_expected() {  # $1: yaml file, $2: title
  printf '%s\n' "$2"
  tail -n +2 "$1"
}

fork_title() {  # $1: yaml file
  # The fork as the title of the yaml file names it, such as `PQ`
  sed -n -E '1s/^# [A-Za-z]+ preset - (.*)$/\1/p' "$1"
}

status=0
compare() {  # $1: nim file, $2: title, $tmp/yaml must contain downloaded yaml
  nim_to_yaml "$1" >"${tmp}/nim"
  yaml_expected "${tmp}/yaml" "$2" >"${tmp}/expected"
  if ! git diff --no-index "${tmp}/nim" "${tmp}/expected" >"${tmp}/diff"; then
    if (( !status )); then
      echo "The following preset files do not match the specs:" >&2
    fi
    echo >&2
    echo "================================================================================" >&2
    echo "   $1" >&2
    echo "================================================================================" >&2
    tail -n +5 "${tmp}/diff" >&2
    status=1
  fi
}

SPEC_REPO="ethereum/consensus-specs"
SPEC_VERSION="$(sed -n 's/^const SPEC_VERSION\* = "\(.*\)"$/\1/p' \
  beacon_chain/spec/datatypes/base.nim)"
if [[ -z "${SPEC_VERSION}" ]]; then
  echo "Error: could not read SPEC_VERSION from base.nim" >&2
  exit 1
fi

spec_ref() {  # $1: nim preset file
  # A preset that names a consensus-specs commit, such as one of a feature
  # that no release has yet, is checked against that commit
  local ref
  ref="$(grep -m1 -oE "github\.com/${SPEC_REPO}/blob/[0-9a-f]{40}/" "$1" \
    | cut -d/ -f5 || true)"
  printf '%s' "${ref:-v${SPEC_VERSION}}"
}

for preset in mainnet minimal; do
  for nim in beacon_chain/spec/presets/"${preset}"/*_preset.nim; do
    fork="$(basename "${nim}" _preset.nim)"
    # debugHezeComment, undo when beta.6 released
    if [[ "${fork}" == "heze" ]]; then continue; fi
    yaml="presets/${preset}/${fork}.yaml"
    if curl -fsSL --retry 3 "https://raw.githubusercontent.com/${SPEC_REPO}/$(spec_ref "${nim}")/${yaml}" -o "${tmp}/yaml"; then
      compare "${nim}" "# ${preset^} preset - $(fork_title "${tmp}/yaml")"
    else
      echo "Error: cannot fetch ${preset} ${fork}" >&2
      status=1
    fi
  done
done

GNOSIS_REPO="gnosischain/specs"
GNOSIS_VERSION="$(git ls-remote "https://github.com/${GNOSIS_REPO}.git" refs/heads/master | cut -f1 || true)"
if [[ -z "${GNOSIS_VERSION}" ]]; then
  echo "Error: could not resolve ${GNOSIS_REPO} master commit" >&2
  exit 1
fi

for nim in beacon_chain/spec/presets/gnosis/*_preset.nim; do
  fork="$(basename "${nim}" _preset.nim)"
  # debugHezeComment, undo when beta.6 released
  if [[ "${fork}" == "heze" ]]; then continue; fi
  yaml="consensus/preset/gnosis/${fork}.yaml"
  if curl -fsSL --retry 3 "https://raw.githubusercontent.com/${GNOSIS_REPO}/${GNOSIS_VERSION}/${yaml}" -o "${tmp}/yaml" 2>/dev/null; then
    compare "${nim}" "# Gnosis preset - $(fork_title "${tmp}/yaml")"
  else
    yaml="presets/mainnet/${fork}.yaml"
    if curl -fsSL --retry 3 "https://raw.githubusercontent.com/${SPEC_REPO}/$(spec_ref "${nim}")/${yaml}" -o "${tmp}/yaml"; then
      compare "${nim}" \
        "# Mainnet preset - $(fork_title "${tmp}/yaml") (Gnosis version not available yet; EF mainnet for now)"
    else
      echo "Error: cannot fetch gnosis ${fork}" >&2
      status=1
    fi
  fi
done

exit "${status}"
