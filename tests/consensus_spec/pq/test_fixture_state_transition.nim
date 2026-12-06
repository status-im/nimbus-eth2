# beacon_chain
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}
{.used.}

import
  std/[sequtils, sets, strutils],
  chronicles,
  unittest2,
  ../../../beacon_chain/spec/[forks, state_transition, state_transition_epoch],
  ../../../beacon_chain/spec/datatypes/[altair, pq],
  ../../testutil,
  ../fixtures_utils, ../os_ops,
  ../../helpers/debug_state,
  ./fixtures_pq, ./test_fixture_operations

from ../../../beacon_chain/spec/beaconstate import
  get_base_reward_per_increment

const
  # The handlers of the `epoch_processing` runner that are run below. One
  # that is not listed fails the suite.
  knownEpochHandlers = [
    "aggregation_committee_window", "builder_pending_payments",
    "effective_balance_updates", "eth1_data_reset",
    "historical_summaries_update", "inactivity_updates",
    "justification_and_finalization", "participation_flag_updates",
    "pending_consolidations", "pending_deposits", "pending_deposits_churn",
    "preregistration_expiry", "proposer_lookahead", "ptc_window",
    "randao_mixes_reset", "registry_updates", "rewards_and_penalties",
    "slashings", "slashings_reset"]

func signaturesOff(meta: string): bool =
  ## `bls_setting: 2` in the `meta.yaml` of a test case: it was made without
  ## signatures, which are then not to be verified.
  "bls_setting: 2" in meta

proc readMeta(testDir: string): string =
  if fileExists(testDir/"meta.yaml"):
    os_ops.readFile(testDir/"meta.yaml")
  else:
    ""

proc runBlocksCase(suiteTitle, testDir: string) =
  let
    hasPost = fileExists(testDir/"post.ssz_snappy")
    prefix = if hasPost: "[Valid]   " else: "[Invalid] "

  test prefix & suiteTitle & " - " & caseName(testDir) & preset():
    let
      cfg = testConfig(testDir)
      flags =
        if signaturesOff(readMeta(testDir)):
          {skipBlsValidation}
        else:
          {}
      numBlocks = walkPattern(testDir/"blocks_*.ssz_snappy").countIt(true)
    var
      state = loadForkedState(testDir/"pre.ssz_snappy", ConsensusFork.Pq)
      cache: StateCache
      info: ForkedEpochInfo

    for i in 0 ..< numBlocks:
      let
        blck = loadBlock(
          testDir/"blocks_" & $i & ".ssz_snappy", ConsensusFork.Pq)
        res = state_transition(
          cfg, state[], blck, cache, info, flags, noRollback)
      if hasPost:
        check res.isOk()
        if res.isErr():
          checkpoint "block " & $i & ": " & $res.error
      else:
        # The last block of a case without a post state is the invalid one
        check (i + 1 < numBlocks) or res.isErr()
        if res.isErr():
          break

    if hasPost:
      let postState = parseTest(
        testDir/"post.ssz_snappy", SSZ, ref pq.BeaconState)
      check state[].pqData.root == hash_tree_root(postState[])
      if state[].pqData.root != hash_tree_root(postState[]):
        reportDiff(state[].pqData.data, postState[])

proc runSlotsCase(testDir: string) =
  test "EF - PQ - Slots - " & caseName(testDir) & preset():
    let
      cfg = testConfig(testDir)
      numSlots =
        try:
          os_ops.readFile(testDir/"slots.yaml").splitLines()[0].strip().
            parseBiggestUInt()
        except ValueError as exc:
          raiseAssert "slots of " & testDir & ": " & exc.msg
      postState = parseTest(testDir/"post.ssz_snappy", SSZ, ref pq.BeaconState)
    var
      state = loadForkedState(testDir/"pre.ssz_snappy", ConsensusFork.Pq)
      cache: StateCache
      info: ForkedEpochInfo
    let targetSlot = state[].pqData.data.slot + numSlots
    check:
      process_slots(cfg, state[], targetSlot, cache, info, {}).isOk()
      state[].pqData.root == hash_tree_root(postState[])
    if state[].pqData.root != hash_tree_root(postState[]):
      reportDiff(state[].pqData.data, postState[])

template runEpochCases(
    handler, title: string, body: untyped) {.dirty.} =
  ## Runs `body`, a step of the epoch processing that yields a
  ## `Result[void, cstring]`, on the state `state` of every case of `handler`.
  ## A step that the tests have no cases of is left out.
  if dirExists(EpochDir/handler):
    suite "EF - PQ - Epoch Processing - " & title & preset():
      for testCase in handlerCases(EpochDir/handler):
        let testDir = EpochDir/handler/testCase
        test title & " - " & caseName(testCase) & preset():
          let
            cfg {.used.} = testConfig(testDir)
            preState = parseTest(
              testDir/"pre.ssz_snappy", SSZ, ref pq.BeaconState)
          template state: untyped {.used.} = preState[]
          var
            cache {.used.}: StateCache
            info {.used.} = altair.EpochInfo.init(preState[])
          let done: Result[void, cstring] = body

          if fileExists(testDir/"post.ssz_snappy"):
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

proc runEpochProcessingTests() {.raises: [OSError].} =
  const EpochDir = PqTestsDir/"epoch_processing"

  doAssert handlers(EpochDir).toHashSet() <= knownEpochHandlers.toHashSet(),
    "epoch processing handlers: " & $handlers(EpochDir)

  template unconditional(call: untyped): Result[void, cstring] =
    call
    Result[void, cstring].ok()

  runEpochCases("aggregation_committee_window", "Aggregation committee window"):
    unconditional process_aggregation_committee_window(state, cache)
  runEpochCases("builder_pending_payments", "Builder pending payments"):
    process_builder_pending_payments(cfg, state, cache)
  runEpochCases("effective_balance_updates", "Effective balance updates"):
    unconditional process_effective_balance_updates(state)
  runEpochCases("eth1_data_reset", "Eth1 data reset"):
    unconditional process_eth1_data_reset(state)
  runEpochCases("historical_summaries_update", "Historical summaries update"):
    process_historical_summaries_update(state)
  runEpochCases("inactivity_updates", "Inactivity"):
    unconditional process_inactivity_updates(cfg, state, info)
  runEpochCases(
      "justification_and_finalization", "Justification & Finalization"):
    unconditional process_justification_and_finalization(state, info.balances)
  runEpochCases("participation_flag_updates", "Participation flag updates"):
    unconditional process_participation_flag_updates(state)
  runEpochCases("pending_consolidations", "Pending consolidations"):
    process_pending_consolidations(cfg, state)
  runEpochCases("pending_deposits", "Pending deposits"):
    process_pending_deposits(cfg, state, cache)
  runEpochCases("pending_deposits_churn", "Pending deposits churn"):
    process_pending_deposits(cfg, state, cache)
  runEpochCases("preregistration_expiry", "Preregistration expiry"):
    unconditional process_preregistration_expiry(state)
  runEpochCases("proposer_lookahead", "Proposer lookahead"):
    process_proposer_lookahead(state, cache)
  runEpochCases("ptc_window", "PTC window"):
    unconditional process_ptc_window(state, cache)
  runEpochCases("randao_mixes_reset", "RANDAO mixes reset"):
    unconditional process_randao_mixes_reset(state)
  runEpochCases("registry_updates", "Registry updates"):
    process_registry_updates(cfg, state, cache)
  runEpochCases("rewards_and_penalties", "Rewards and penalties"):
    unconditional process_rewards_and_penalties(cfg, state, info)
  runEpochCases("slashings", "Slashings"):
    unconditional process_slashings(state, info.balances.current_epoch)
  runEpochCases("slashings_reset", "Slashings reset"):
    unconditional process_slashings_reset(state)

func init(T: type Deltas, len: int): T =
  var res: T
  doAssert res.rewards.setLen(len)
  doAssert res.penalties.setLen(len)
  res

proc runRewardsCase(testDir: string) =
  test "EF - PQ - Rewards - " & caseName(testDir) & preset():
    let
      cfg = testConfig(testDir)
      state = parseTest(testDir/"pre.ssz_snappy", SSZ, ref pq.BeaconState)
      flagDeltas = [
        parseTest(testDir/"source_deltas.ssz_snappy", SSZ, Deltas),
        parseTest(testDir/"target_deltas.ssz_snappy", SSZ, Deltas),
        parseTest(testDir/"head_deltas.ssz_snappy", SSZ, Deltas)]
      inactivityPenaltyDeltas = parseTest(
        testDir/"inactivity_penalty_deltas.ssz_snappy", SSZ, Deltas)
    var info: altair.EpochInfo
    info.init(state[])
    let base_reward_per_increment =
      get_base_reward_per_increment(info.balances.current_epoch)
    var
      flagDeltas2 = [
        Deltas.init(state[].validators.len),
        Deltas.init(state[].validators.len),
        Deltas.init(state[].validators.len)]
      inactivityPenaltyDeltas2 = Deltas.init(state[].validators.len)

    for validator_index, reward0, reward1, reward2, penalty0, penalty1,
        penalty2 in get_flag_and_inactivity_deltas(
          cfg, state[], base_reward_per_increment, info,
          get_finality_delay(state[])):
      if not is_eligible_validator(info.validators[validator_index]):
        continue
      flagDeltas2[0].rewards[validator_index] = reward0
      flagDeltas2[1].rewards[validator_index] = reward1
      flagDeltas2[2].rewards[validator_index] = reward2
      flagDeltas2[0].penalties[validator_index] = penalty0
      flagDeltas2[1].penalties[validator_index] = penalty1
      flagDeltas2[2].penalties[validator_index] = 0.Gwei
      inactivityPenaltyDeltas2.penalties[validator_index] = penalty2

    check:
      flagDeltas == flagDeltas2
      inactivityPenaltyDeltas == inactivityPenaltyDeltas2

proc runStateTransitionTests() {.raises: [OSError].} =
  for (runner, title) in [
      ("sanity"/"blocks", "EF - PQ - Sanity - Blocks"),
      ("finality"/"finality", "EF - PQ - Finality"),
      ("random"/"random", "EF - PQ - Random")]:
    if dirExists(PqTestsDir/runner):
      suite title & " " & preset():
        for testCase in handlerCases(PqTestsDir/runner):
          runBlocksCase(title, PqTestsDir/runner/testCase)

  suite "EF - PQ - Sanity - Slots " & preset():
    for testCase in handlerCases(PqTestsDir/"sanity"/"slots"):
      runSlotsCase(PqTestsDir/"sanity"/"slots"/testCase)

  runEpochProcessingTests()

  suite "EF - PQ - Rewards " & preset():
    for testCase in testCases(PqTestsDir/"rewards"):
      runRewardsCase(testCase)

if hasPqTests():
  runStateTransitionTests()
