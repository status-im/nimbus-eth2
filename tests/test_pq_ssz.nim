# beacon_chain
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}
{.used.}

import
  std/os, ssz_serialization,
  unittest2,
  ../beacon_chain/spec/[eth2_ssz_serialization, eth2_merkleization],
  ../beacon_chain/spec/datatypes/izar

suite "PQ SSZ":
  test "Genesis state from ethpandaops/eth-beacon-genesis":
    let path = getEnv("PQ_GENESIS_SSZ")
    if path.len == 0:
      skip()
    else:
      let
        data = readFile(path)
        state = newClone(SSZ.decode(data, izar.BeaconState))
      echo "validators: ", state[].validators.len
      echo "state root: ", hash_tree_root(state[])
      echo "validators root: ", hash_tree_root(state[].validators)
      echo "v0 pubkey: ", state[].validators.item(0).pubkey
      echo "fork: ", state[].fork
      check SSZ.encode(state[]).len == data.len
      if getEnv("PQ_GENESIS_ROOT").len > 0:
        check $hash_tree_root(state[]) == getEnv("PQ_GENESIS_ROOT")

import ../beacon_chain/spec/[beaconstate, forks, state_transition]

suite "PQ state transition":
  test "Genesis slot processing":
    let path = getEnv("PQ_GENESIS_SSZ")
    if path.len == 0:
      skip()
    else:
      let state = newClone(SSZ.decode(readFile(path), izar.BeaconState))
      var cache: StateCache

      let forked = ForkedHashedBeaconState.new(state[])
      var
        cfg = defaultRuntimeConfig
        info: ForkedEpochInfo
      cfg.ALTAIR_FORK_EPOCH = GENESIS_EPOCH
      cfg.BELLATRIX_FORK_EPOCH = GENESIS_EPOCH
      cfg.CAPELLA_FORK_EPOCH = GENESIS_EPOCH
      cfg.DENEB_FORK_EPOCH = GENESIS_EPOCH
      cfg.ELECTRA_FORK_EPOCH = GENESIS_EPOCH
      cfg.FULU_FORK_EPOCH = GENESIS_EPOCH
      cfg.GLOAS_FORK_EPOCH = GENESIS_EPOCH
      cfg.HEZE_FORK_EPOCH = GENESIS_EPOCH
      cfg.IZAR_FORK_EPOCH = GENESIS_EPOCH
      check:
        forked[].kind == ConsensusFork.Izar
        process_slots(
          cfg, forked[], Slot(3 * SLOTS_PER_EPOCH + 1), cache, info,
          {}).isOk()

suite "PQ attestation signatures":
  test "Indexed attestation has one signature for each index":
    let state = (ref izar.BeaconState)()
    check state[].validators.add(PqValidator())
    var attestation = izar.IndexedAttestation(attesting_indices: @[0'u64])

    # [New in Izar:EIP8558] Counted whether or not signatures are verified
    for flags in [{}, {skipBlsValidation}]:
      let res = is_valid_indexed_attestation(state[], attestation, flags)
      check:
        res.isErr()
        $res.error == "indexed attestation: not one signature for each index"

    attestation.signature = @[default(XMSSSignature)]
    let res = is_valid_indexed_attestation(state[], attestation, {})
    check:
      res.isErr()
      $res.error == "attestation: signature verification failure"
      is_valid_indexed_attestation(
        state[], attestation, {skipBlsValidation}).isOk()
