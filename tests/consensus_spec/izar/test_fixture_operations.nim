# beacon_chain
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}
{.used.}

import
  # Beacon chain internals
  ../../../beacon_chain/spec/state_transition_block,
  ../../../beacon_chain/spec/datatypes/izar,
  # Test utilities
  ../../testutil,
  ../fixtures_utils, ../os_ops,
  ../../helpers/debug_state

const
  OpDir            = SszTestsDir/const_preset/"izar"/"operations"
  OpWithdrawalsDir = OpDir/"withdrawals"

  baseDescription = "EF - Izar - Operations - "

debugIzarComment "only withdrawals are implemented"

suite baseDescription & "Withdrawals " & preset():
  for path in walkTests(OpWithdrawalsDir):
    # See: https://github.com/status-im/nimbus-eth2/pull/7926#discussion_r2776852494
    if path in ["invalid_validator_index_pending_partial",
                "invalid_builder_index_sweep",
                "invalid_validator_index_sweep",
                "invalid_builder_index_pending"]:
      continue

    # The remaining vectors all have a post state
    test "[Valid]   " & baseDescription & "Withdrawals - " & path:
      let
        testDir = OpWithdrawalsDir / "pyspec_tests" / path
        preState =
          parseTest(testDir/"pre.ssz_snappy", SSZ, ref izar.BeaconState)
        postState =
          parseTest(testDir/"post.ssz_snappy", SSZ, ref izar.BeaconState)

      check:
        process_withdrawals(preState[]).isOk()
        hash_tree_root(preState[]) == hash_tree_root(postState[])
      reportDiff(preState, postState)
