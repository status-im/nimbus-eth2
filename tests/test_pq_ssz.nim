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
  ../beacon_chain/spec/datatypes/pq

suite "PQ SSZ":
  test "Genesis state from ethpandaops/eth-beacon-genesis":
    let path = getEnv("PQ_GENESIS_SSZ")
    if path.len == 0:
      skip()
    else:
      let
        data = readFile(path)
        state = newClone(SSZ.decode(data, pq.BeaconState))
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
  test "Genesis aggregation window and slot processing":
    let path = getEnv("PQ_GENESIS_SSZ")
    if path.len == 0:
      skip()
    else:
      let state = newClone(SSZ.decode(readFile(path), pq.BeaconState))
      var
        cache: StateCache
        recomputed = newClone(state[])
      initialize_aggregation_committee_window(recomputed[], cache)
      check hash_tree_root(recomputed[].aggregation_committee_window) ==
        hash_tree_root(state[].aggregation_committee_window)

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
      cfg.PQ_FORK_EPOCH = GENESIS_EPOCH
      check:
        forked[].kind == ConsensusFork.Pq
        process_slots(
          cfg, forked[], Slot(3 * SLOTS_PER_EPOCH + 1), cache, info,
          {}).isOk()
      withState(forked[]):
        when consensusFork == ConsensusFork.Pq:
          for i in 0'u64 ..< 3 * SLOTS_PER_EPOCH:
            check forkyState.data.aggregation_committee_window.item(i.int).len > 0

suite "PQ attestation leaves":
  # The specification adds the target epoch to `XMSS_RESERVED_LEAVES` as a
  # `uint64`, which fails on overflow
  const lastEpoch = Epoch(high(uint64) - XMSS_RESERVED_LEAVES)

  test "Target epochs from 2^64 - 2^15 have no leaf":
    check:
      compute_xmss_attestation_leaf_index(GENESIS_EPOCH) ==
        Opt.some(XMSS_RESERVED_LEAVES)
      compute_xmss_attestation_leaf_index(lastEpoch) == Opt.some(high(uint64))
      compute_xmss_attestation_leaf_index(lastEpoch + 1).isNone()
      compute_xmss_attestation_leaf_index(FAR_FUTURE_EPOCH).isNone()

  test "Indexed attestation with a target epoch without a leaf is invalid":
    let state = (ref pq.BeaconState)()
    check state[].validators.add(PqValidator())
    var attestation = pq.IndexedAttestation(
      attesting_indices: @[0'u64])

    # The last epoch with a leaf reaches the proof, which is empty
    attestation.data.target.epoch = lastEpoch
    let res = is_valid_indexed_attestation(state[], attestation, {})
    check:
      res.isErr()
      $res.error == "indexed attestation: proof verification failure"

    # The next one is refused before, as the specification refuses it
    attestation.data.target.epoch = lastEpoch + 1
    for flags in [{}, {skipBlsValidation}]:
      let res = is_valid_indexed_attestation(state[], attestation, flags)
      check:
        res.isErr()
        $res.error == "indexed attestation: target epoch has no XMSS leaf"
