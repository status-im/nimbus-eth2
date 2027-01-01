# beacon_chain
# Copyright (c) 2018-2027 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}
{.used.}

import
  # Status libraries
  stew/bitops2,
  stew/byteutils,
  # Beacon chain internals
  ../beacon_chain/spec/[forks, helpers, state_transition],
  ./teststateutil,
  # Test utilities
  unittest2

suite "Spec helpers":
  test "integer_squareroot":
    check:
      integer_squareroot(1'u64) == 1'u64
      integer_squareroot(2'u64) == 1'u64
      integer_squareroot(3'u64) == 1'u64
      integer_squareroot(4'u64) == 2'u64
      integer_squareroot(5'u64) == 2'u64

      # https://github.com/ethereum/consensus-specs/pull/3600
      integer_squareroot(0'u64) == 0'u64
      integer_squareroot(100'u64) == 10'u64
      integer_squareroot(18446744073709551614'u64) == 4294967295'u64
      integer_squareroot(18446744073709551615'u64) == 4294967295'u64

  test "build_proof - BeaconState":
    let forked = initGenesisState(defaultRuntimeConfig)
    var
      cache: StateCache
      info: ForkedEpochInfo
    process_slots(
      defaultRuntimeConfig, forked[], Slot(100), cache, info,
      flags = {}).expect("no failure")

    let
      state = forked[].phase0Data.data
      root = state.hash_tree_root()

    func numLeaves(obj: object): GeneralizedIndex =
      nextPow2(typeof(obj).totalSerializedFields.uint64).GeneralizedIndex

    proc process(anchor: object, index: GeneralizedIndex) =
      var i = index
      anchor.enumInstanceSerializedFields(_, fieldVar):
        let depth = log2trunc(i)
        var proof = newSeq[Eth2Digest](depth)
        state.build_proof(i, proof).get
        check:
          hash_tree_root(fieldVar) == hash_tree_root(state, i).get
          is_valid_merkle_branch(hash_tree_root(fieldVar), proof,
                                 depth, get_subtree_index(i), root)
        when fieldVar is object and not (fieldVar is Eth2Digest):
          let
            numChildLeaves = fieldVar.numLeaves
            childDepth = log2trunc(numChildLeaves)
          process(fieldVar, i shl childDepth)
        i += 1
    process(state, state.numLeaves)

  test "get_default_auth_data":
    const testCases = @[
      ("https://builder.example.com/", "builder.example.com"),
      ("HTTPS://Builder.Example.com:443/bids?x=1", "builder.example.com"),
      ("https://builder.example.com:8080", "builder.example.com"),
      ("https://user:pw@builder.example.com/", "builder.example.com"),
      ("https://10.0.0.5:18550/eth/v1/builder", "10.0.0.5"),
      ("https://[0:0:0:0:0:0:0:1]:8443/", "[::1]"),
      ("https://[::ffff:192.0.2.1]/", "[::ffff:c000:201]"),
      # Extra cases
      ("https://[0:0:0:0:0:0:0:0]/", "[::]"),
      ("https://[1:0:0:0:0:0:0:0]/", "[1::]"),
    ]

    for i in 0 ..< len(testCases):
      let res = get_default_auth_data(testCases[i][0])
      check:
        res.isOk()
        string.fromBytes(res.get().asSeq()) == testCases[i][1]

  test "StateCache.prune":
    const
      pruneEpoch = Epoch(2 * EPOCHS_PER_SYNC_COMMITTEE_PERIOD)
      epochs = [
        pruneEpoch - 2, pruneEpoch - 1, pruneEpoch, pruneEpoch + 1,
        pruneEpoch + 2]
    var cache: StateCache
    for epoch in epochs:
      cache.total_active_balance[epoch] = 1.Gwei
      cache.total_active_stake[epoch] = 1.Gwei
      cache.total_core_balance[epoch] = 1.Gwei
      cache.shuffled_active_validator_indices[epoch] = @[ValidatorIndex(0)]
      cache.shufflings[epoch] = ShufflingRef(epoch: epoch)
      cache.beacon_proposer_indices[epoch.start_slot] =
        Opt.some ValidatorIndex(0)
      cache.sync_committees[epoch.sync_committee_period] =
        default(SyncCommitteeCache)

    cache.prune(pruneEpoch + 2)

    for epoch in epochs:
      let kept = epoch >= pruneEpoch
      check:
        (epoch in cache.total_active_balance) == kept
        (epoch in cache.total_active_stake) == kept
        (epoch in cache.total_core_balance) == kept
        (epoch in cache.shuffled_active_validator_indices) == kept
        (epoch in cache.shufflings) == kept
        (epoch.start_slot in cache.beacon_proposer_indices) == kept
        (epoch.sync_committee_period in cache.sync_committees) == kept
