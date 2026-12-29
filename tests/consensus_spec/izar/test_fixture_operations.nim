# beacon_chain
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}
{.used.}

import
  # Utilities
  chronicles,
  # Beacon chain internals
  ../../../beacon_chain/spec/state_transition_block,
  ../../../beacon_chain/spec/datatypes/izar,
  # Test utilities
  ../../testutil,
  ../fixtures_utils, ../os_ops,
  ../../helpers/debug_state

from std/sequtils import mapIt, toSeq
from ../../../beacon_chain/spec/beaconstate import
  get_base_reward_per_increment, get_state_exit_queue_info,
  get_total_active_stake, process_attestation
from ../../../beacon_chain/spec/datatypes/gloas import
  BuilderDepositRequest, BuilderExitRequest, BuilderIndex
from ../../../beacon_chain/validator_bucket_sort import sortValidatorBuckets

const
  OpDir                       = SszTestsDir/const_preset/"izar"/"operations"
  OpAttestationsDir           = OpDir/"attestation"
  OpAttSlashingDir            = OpDir/"attester_slashing"
  OpBlockHeaderDir            = OpDir/"block_header"
  OpBuilderDepositRequestDir  = OpDir/"builder_deposit_request"
  OpBuilderExitRequestDir     = OpDir/"builder_exit_request"
  OpConsolidationRequestDir   = OpDir/"consolidation_request"
  OpDepositRequestDir         = OpDir/"deposit_request"
  OpExecutionPayloadBidDir    = OpDir/"execution_payload_bid"
  OpParentExecutionPayloadDir = OpDir/"parent_execution_payload"
  OpProposerSlashingDir       = OpDir/"proposer_slashing"
  OpRandaoDir                 = OpDir/"randao"
  OpWithdrawalRequestDir      = OpDir/"withdrawal_request"
  OpWithdrawalsDir            = OpDir/"withdrawals"

  baseDescription = "EF - Izar - Operations - "

const testDirs = toHashSet([
  OpAttestationsDir, OpAttSlashingDir, OpBlockHeaderDir,
  OpBuilderDepositRequestDir, OpBuilderExitRequestDir,
  OpConsolidationRequestDir, OpDepositRequestDir, OpExecutionPayloadBidDir,
  OpParentExecutionPayloadDir, OpProposerSlashingDir, OpRandaoDir,
  OpWithdrawalRequestDir, OpWithdrawalsDir])

doAssert toHashSet(
  mapIt(toSeq(walkDir(OpDir, relative = false)), it.path)) == testDirs

proc runTest[T, U](
    testSuiteDir, opName, applyFile: string, applyProc: U,
    identifier: string) =
  let
    testDir = testSuiteDir / "pyspec_tests" / identifier
    isValid = fileExists(testDir/"post.ssz_snappy")
    prefix = if isValid: "[Valid]   " else: "[Invalid] "

  test prefix & baseDescription & opName & " - " & identifier:
    let
      preState = parseTest(testDir/"pre.ssz_snappy", SSZ, ref izar.BeaconState)
      done = applyProc(
        preState[], parseTest(testDir/(applyFile & ".ssz_snappy"), SSZ, T))

    if isValid:
      let postState =
        parseTest(testDir/"post.ssz_snappy", SSZ, ref izar.BeaconState)
      check:
        done.isOk()
        hash_tree_root(preState[]) == hash_tree_root(postState[])
      reportDiff(preState, postState)
    else:
      check: done.isErr() # No post state = processing should fail

suite baseDescription & "Attestation " & preset():
  proc applyAttestation(
      preState: var izar.BeaconState, attestation: izar.Attestation):
      Result[void, cstring] =
    var cache: StateCache
    let
      base_reward_per_increment =
        get_base_reward_per_increment(get_total_active_stake(preState, cache))
      parent_slot = preState.latest_execution_payload_bid.slot

    # This returns the proposer reward for including the attestation, which
    # isn't tested here.
    discard ? process_attestation(
      preState, attestation, {strictVerification, skipBlsValidation},
      base_reward_per_increment, parent_slot, cache)
    ok()

  for path in walkTests(OpAttestationsDir):
    debugIzarComment "needs xmss_verify"
    if path in ["invalid_attestation_signature",
                "invalid_signature_of_legacy_key_attester",
                "invalid_signatures_in_committee_order"] or
        (const_preset == "minimal" and path == "invalid_committee_index"):
      continue
    runTest[izar.Attestation, typeof applyAttestation](
      OpAttestationsDir, "Attestation", "attestation", applyAttestation, path)

suite baseDescription & "Attester Slashing " & preset():
  proc applyAttesterSlashing(
      preState: var izar.BeaconState, attesterSlashing: izar.AttesterSlashing):
      Result[void, cstring] =
    var cache: StateCache
    check (? process_attester_slashing(
      defaultRuntimeConfig, preState, attesterSlashing, {skipBlsValidation},
      get_state_exit_queue_info(preState), cache))[0] > 0.Gwei
    ok()

  for path in walkTests(OpAttSlashingDir):
    debugIzarComment "needs xmss_verify"
    if path in ["invalid_att1_bad_replaced_index",
                "invalid_att2_bad_replaced_index",
                "invalid_incorrect_sig_1",
                "invalid_incorrect_sig_1_and_2",
                "invalid_incorrect_sig_2"]:
      continue
    runTest[izar.AttesterSlashing, typeof applyAttesterSlashing](
      OpAttSlashingDir, "Attester Slashing", "attester_slashing",
      applyAttesterSlashing, path)

suite baseDescription & "Block Header " & preset():
  proc applyBlockHeader(
      preState: var izar.BeaconState, blck: izar.BeaconBlock):
      Result[void, cstring] =
    var cache: StateCache
    process_block_header(preState, blck, {}, cache)

  for path in walkTests(OpBlockHeaderDir):
    runTest[izar.BeaconBlock, typeof applyBlockHeader](
      OpBlockHeaderDir, "Block Header", "block", applyBlockHeader, path)

suite baseDescription & "Builder Deposit Request " & preset():
  func applyBuilderDepositRequest(
      preState: var izar.BeaconState,
      builderDepositRequest: BuilderDepositRequest): Result[void, cstring] =
    var next_builder_index: BuilderIndex
    process_builder_deposit_request(
      defaultRuntimeConfig, preState,
      sortValidatorBuckets(preState.builders.asSeq)[], builderDepositRequest,
      next_builder_index)
    ok()

  for path in walkTests(OpBuilderDepositRequestDir):
    runTest[BuilderDepositRequest, typeof applyBuilderDepositRequest](
      OpBuilderDepositRequestDir, "Builder Deposit Request",
      "builder_deposit_request", applyBuilderDepositRequest, path)

suite baseDescription & "Builder Exit Request " & preset():
  func applyBuilderExitRequest(
      preState: var izar.BeaconState, builderExitRequest: BuilderExitRequest):
      Result[void, cstring] =
    process_builder_exit_request(
      defaultRuntimeConfig, preState,
      sortValidatorBuckets(preState.builders.asSeq)[], builderExitRequest)
    ok()

  for path in walkTests(OpBuilderExitRequestDir):
    runTest[BuilderExitRequest, typeof applyBuilderExitRequest](
      OpBuilderExitRequestDir, "Builder Exit Request", "builder_exit_request",
      applyBuilderExitRequest, path)

suite baseDescription & "Consolidation Request " & preset():
  func applyConsolidationRequest(
      preState: var izar.BeaconState,
      consolidationRequest: ConsolidationRequest): Result[void, cstring] =
    var cache: StateCache
    process_consolidation_request(
      defaultRuntimeConfig, preState,
      sortValidatorBuckets(preState.validators.asSeq)[], consolidationRequest,
      cache)
    ok()

  for path in walkTests(OpConsolidationRequestDir):
    runTest[ConsolidationRequest, typeof applyConsolidationRequest](
      OpConsolidationRequestDir, "Consolidation Request",
      "consolidation_request", applyConsolidationRequest, path)

suite baseDescription & "Deposit Request " & preset():
  func applyDepositRequest(
      preState: var izar.BeaconState, depositRequest: DepositRequest):
      Result[void, cstring] =
    process_deposit_request(
      defaultRuntimeConfig, preState, depositRequest, {})

  for path in walkTests(OpDepositRequestDir):
    runTest[DepositRequest, typeof applyDepositRequest](
      OpDepositRequestDir, "Deposit Request", "deposit_request",
      applyDepositRequest, path)

suite baseDescription & "Execution Payload Bid " & preset():
  proc applyExecutionPayloadBid(
      preState: var izar.BeaconState,
      signedBid: izar.SignedExecutionPayloadBid): Result[void, cstring] =
    var cache: StateCache
    let parent_slot = preState.latest_execution_payload_bid.slot
    check (? process_execution_payload_bid(
      defaultRuntimeConfig, preState, signedBid, {skipBlsValidation},
      cache)) == parent_slot
    ok()

  for path in walkTests(OpExecutionPayloadBidDir):
    debugIzarComment "needs xmss_verify"
    if path ==
        "process_execution_payload_bid_invalid_signature_regular_builder":
      continue
    runTest[izar.SignedExecutionPayloadBid, typeof applyExecutionPayloadBid](
      OpExecutionPayloadBidDir, "Execution Payload Bid",
      "execution_payload_bid", applyExecutionPayloadBid, path)

suite baseDescription & "Parent Execution Payload " & preset():
  proc applyParentExecPayload(
      preState: var izar.BeaconState, blck: izar.BeaconBlock):
      Result[void, cstring] =
    var cache: StateCache
    process_parent_execution_payload(
      genesisTestRuntimeConfig(ConsensusFork.Izar), preState, blck, {}, cache)

  for path in walkTests(OpParentExecutionPayloadDir):
    runTest[izar.BeaconBlock, typeof applyParentExecPayload](
      OpParentExecutionPayloadDir, "Parent Execution Payload", "block",
      applyParentExecPayload, path)

suite baseDescription & "Proposer Slashing " & preset():
  proc applyProposerSlashing(
      preState: var izar.BeaconState, proposerSlashing: izar.ProposerSlashing):
      Result[void, cstring] =
    var cache: StateCache
    check (? process_proposer_slashing(
      defaultRuntimeConfig, preState, proposerSlashing, {skipBlsValidation},
      get_state_exit_queue_info(preState), cache))[0] > 0.Gwei
    ok()

  for path in walkTests(OpProposerSlashingDir):
    debugIzarComment "needs xmss_verify"
    if path in ["invalid_incorrect_sig_1",
                "invalid_incorrect_sig_1_and_2",
                "invalid_incorrect_sig_1_and_2_swap",
                "invalid_incorrect_sig_2",
                "invalid_proposer_outside_attesting_set_unsigned_header"]:
      continue
    runTest[izar.ProposerSlashing, typeof applyProposerSlashing](
      OpProposerSlashingDir, "Proposer Slashing", "proposer_slashing",
      applyProposerSlashing, path)

suite baseDescription & "Randao " & preset():
  func applyRandao(
      preState: var izar.BeaconState, body: izar.BeaconBlockBody):
      Result[void, cstring] =
    var cache: StateCache
    process_randao(preState, body, cache)

  for path in walkTests(OpRandaoDir):
    runTest[izar.BeaconBlockBody, typeof applyRandao](
      OpRandaoDir, "Randao", "body", applyRandao, path)

suite baseDescription & "Withdrawal Request " & preset():
  func applyWithdrawalRequest(
      preState: var izar.BeaconState, withdrawalRequest: WithdrawalRequest):
      Result[void, cstring] =
    var cache: StateCache
    process_withdrawal_request(
      defaultRuntimeConfig, preState,
      sortValidatorBuckets(preState.validators.asSeq)[], withdrawalRequest,
      cache)
    ok()

  for path in walkTests(OpWithdrawalRequestDir):
    runTest[WithdrawalRequest, typeof applyWithdrawalRequest](
      OpWithdrawalRequestDir, "Withdrawal Request", "withdrawal_request",
      applyWithdrawalRequest, path)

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
