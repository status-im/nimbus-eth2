# beacon_chain
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}
{.used.}

import
  std/[sets, strutils],
  chronicles,
  unittest2,
  ../../../beacon_chain/spec/[state_transition_block, validator],
  ../../../beacon_chain/spec/datatypes/[gloas, pq],
  ../../testutil,
  ../fixtures_utils, ../os_ops,
  ../../helpers/debug_state,
  ./fixtures_pq

from ../../../beacon_chain/spec/beaconstate import
  get_base_reward_per_increment, get_state_exit_queue_info,
  get_total_active_balance, process_attestation
from ../../../beacon_chain/spec/presets import
  RuntimeConfig, defaultRuntimeConfig, readRuntimeConfig

const
  OpDir = PqTestsDir/"operations"
  baseDescription = "EF - PQ - Operations - "

  # The handlers of the `operations` runner that are run below. One that is
  # not listed fails the suite: a new operation must not go untested.
  knownHandlers = [
    "attestation", "attester_slashing", "block_header",
    "builder_deposit_request", "builder_exit_request",
    "builder_preregistration_request", "consolidation_request",
    "deposit_request", "execution_payload_bid", "parent_execution_payload",
    "proposer_slashing", "randao", "validator_preregistration_request",
    "voluntary_exit_request", "withdrawal_request", "withdrawals"]

proc testConfig*(testDir: string): RuntimeConfig =
  ## The configuration a test case was made with, which is also the one that
  ## gives the committee counts of the process.
  let cfg =
    if fileExists(testDir/"config.yaml"):
      try:
        readRuntimeConfig(testDir/"config.yaml")[0]
      except CatchableError as exc:
        raiseAssert "config of " & testDir & ": " & exc.msg
    else:
      defaultRuntimeConfig
  setXMaxCommitteeCountPerSlot(cfg)
  cfg

proc parentSlot(testDir: string): Slot =
  ## `parent_slot` of the `meta.yaml` of an attestation test case.
  let meta = os_ops.readFile(testDir/"meta.yaml")
  const key = "parent_slot:"
  let pos = meta.find(key)
  doAssert pos >= 0, "no parent_slot in " & testDir
  var digits = ""
  for c in meta[pos + key.len .. ^1].strip():
    if c notin Digits:
      break
    digits.add c
  try:
    Slot(parseBiggestUInt(digits))
  except ValueError as exc:
    raiseAssert "parent_slot of " & testDir & ": " & exc.msg

const
  # Withdrawals of a state that names a validator or builder which is not in
  # its registry, which no block can lead to. They are left out as they are
  # for Gloas, see
  # https://github.com/status-im/nimbus-eth2/pull/7926#discussion_r2776852494
  unreachableCases = [
    "invalid_validator_index_pending_partial", "invalid_builder_index_sweep",
    "invalid_validator_index_sweep", "invalid_builder_index_pending"]
  # The parent payload's preregistrations come before its deposits here, as
  # in https://github.com/ethereum/consensus-specs/pull/5942; the vectors of
  # eda0e51e expect the order before that change
  supersededCases = ["parent_payload_deposit_before_preregistration"]

template runCases(
    handler, opName: string, body: untyped) {.dirty.} =
  ## Runs `body`, which yields a `Result[void, cstring]`, on the state
  ## `state` of every test case of `handler`, with `testDir` and `cfg` at
  ## hand, and compares the outcome with the expected state.
  suite baseDescription & opName & " " & preset():
    for testCase in handlerCases(OpDir/handler):
      if handler == "withdrawals" and caseName(testCase) in unreachableCases:
        continue
      if handler == "parent_execution_payload" and
          caseName(testCase) in supersededCases:
        continue
      let
        testDir = OpDir/handler/testCase
        hasPost = fileExists(testDir/"post.ssz_snappy")
        prefix = if hasPost: "[Valid]   " else: "[Invalid] "
      test prefix & baseDescription & opName & " - " & caseName(testCase):
        let
          cfg {.used.} = testConfig(testDir)
          preState = parseTest(
            testDir/"pre.ssz_snappy", SSZ, ref pq.BeaconState)
        template state: untyped {.used.} = preState[]
        var cache {.used.}: StateCache
        let done: Result[void, cstring] = body

        if hasPost:
          let
            postState = parseTest(
              testDir/"post.ssz_snappy", SSZ, ref pq.BeaconState)
            pass = hash_tree_root(preState[]) == hash_tree_root(postState[])
          if not pass:
            reportDiff(preState, postState)
          check:
            done.isOk()
            pass
        else:
          check done.isErr()

proc runOperationsTests() {.raises: [OSError].} =
  doAssert handlers(OpDir).toHashSet() == knownHandlers.toHashSet(),
    "operation handlers: " & $handlers(OpDir)

  runCases("attestation", "Attestation"):
    let
      attestation = parseTest(
        testDir/"attestation.ssz_snappy", SSZ, pq.Attestation)
      total_active_balance = get_total_active_balance(state, cache)
      res = process_attestation(
        state, attestation, {strictVerification},
        get_base_reward_per_increment(total_active_balance),
        parentSlot(testDir), cache)
    if res.isOk:
      Result[void, cstring].ok()
    else:
      Result[void, cstring].err(res.error)

  runCases("attester_slashing", "Attester Slashing"):
    let
      slashing = parseTest(
        testDir/"attester_slashing.ssz_snappy", SSZ, pq.AttesterSlashing)
      res = process_attester_slashing(
        cfg, state, slashing, {}, get_state_exit_queue_info(state), cache)
    if res.isOk:
      Result[void, cstring].ok()
    else:
      Result[void, cstring].err(res.error)

  runCases("block_header", "Block Header"):
    process_block_header(
      state, parseTest(testDir/"block.ssz_snappy", SSZ, pq.BeaconBlock), {},
      cache)

  runCases("builder_deposit_request", "Builder Deposit Request"):
    process_builder_deposit_request(
      cfg, state, parseTest(
        testDir/"builder_deposit_request.ssz_snappy", SSZ,
        gloas.BuilderDepositRequest))
    Result[void, cstring].ok()

  runCases("builder_exit_request", "Builder Exit Request"):
    process_builder_exit_request(
      cfg, state, parseTest(
        testDir/"builder_exit_request.ssz_snappy", SSZ,
        gloas.BuilderExitRequest))
    Result[void, cstring].ok()

  runCases("builder_preregistration_request",
      "Builder Preregistration Request"):
    process_builder_preregistration_request(
      state, parseTest(
        testDir/"builder_preregistration_request.ssz_snappy", SSZ,
        BuilderPreregistrationRequest))
    Result[void, cstring].ok()

  runCases("consolidation_request", "Consolidation Request"):
    process_consolidation_request(
      cfg, state, parseTest(
        testDir/"consolidation_request.ssz_snappy", SSZ, ConsolidationRequest),
      cache)
    Result[void, cstring].ok()

  runCases("deposit_request", "Deposit Request"):
    process_deposit_request(
      cfg, state, parseTest(
        testDir/"deposit_request.ssz_snappy", SSZ, DepositRequest), {})

  runCases("execution_payload_bid", "Execution Payload Bid"):
    let res = process_execution_payload_bid(
      cfg, state, parseTest(
        testDir/"execution_payload_bid.ssz_snappy", SSZ,
        pq.SignedExecutionPayloadBid), cache)
    if res.isOk:
      Result[void, cstring].ok()
    else:
      Result[void, cstring].err(res.error)

  runCases("parent_execution_payload", "Parent Execution Payload"):
    process_parent_execution_payload(
      cfg, state, parseTest(testDir/"block.ssz_snappy", SSZ, pq.BeaconBlock),
      {}, cache)

  runCases("proposer_slashing", "Proposer Slashing"):
    let
      slashing = parseTest(
        testDir/"proposer_slashing.ssz_snappy", SSZ, PqProposerSlashing)
      res = process_proposer_slashing(
        cfg, state, slashing, {}, get_state_exit_queue_info(state), cache)
    if res.isOk:
      Result[void, cstring].ok()
    else:
      Result[void, cstring].err(res.error)

  runCases("randao", "RANDAO"):
    process_randao(
      state, parseTest(testDir/"body.ssz_snappy", SSZ, pq.BeaconBlockBody),
      {}, cache)

  runCases("validator_preregistration_request",
      "Validator Preregistration Request"):
    process_validator_preregistration_request(
      state, parseTest(
        testDir/"validator_preregistration_request.ssz_snappy", SSZ,
        ValidatorPreregistrationRequest))
    Result[void, cstring].ok()

  runCases("voluntary_exit_request", "Voluntary Exit Request"):
    process_voluntary_exit_request(
      cfg, state, parseTest(
        testDir/"voluntary_exit_request.ssz_snappy", SSZ,
        VoluntaryExitRequest), cache)
    Result[void, cstring].ok()

  runCases("withdrawal_request", "Withdrawal Request"):
    process_withdrawal_request(
      cfg, state, parseTest(
        testDir/"withdrawal_request.ssz_snappy", SSZ, WithdrawalRequest),
      cache)
    Result[void, cstring].ok()

  runCases("withdrawals", "Withdrawals"):
    process_withdrawals(state)

if hasPqTests():
  runOperationsTests()
