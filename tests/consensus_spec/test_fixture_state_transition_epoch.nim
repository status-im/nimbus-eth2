# beacon_chain
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}
{.used.}

import
  ../../beacon_chain/spec/state_transition_epoch,
  ../testutil,
  ./fixtures_utils, ./os_ops,
  ./test_fixture_rewards,
  ../helpers/debug_state

from std/sequtils import mapIt, toSeq
from std/strutils import rsplit
from ../../beacon_chain/spec/beaconstate import
  process_effective_balance_updates

template runSuiteImpl(
    consensusFork: static ConsensusFork,
    suiteDir, testName: string, transitionProc: untyped): untyped =
  suite "EF - " & $consensusFork & " - Epoch Processing - " & testName &
      preset():
    for testDir in walkDirRec(
        suiteDir / "pyspec_tests", yieldFilter = {pcDir}, checkDir = true):
      let unitTestName = testDir.rsplit(DirSep, 1)[1]
      test testName & " - " & unitTestName & preset():
        let preState {.inject.} = parseTest(
          testDir/"pre.ssz_snappy", SSZ, ref consensusFork.BeaconState)
        var cache {.inject, used.}: StateCache
        template state: untyped {.inject, used.} = preState[]
        let cfg {.inject, used.} =
          if fileExists(testDir/"config.yaml"):
            readRuntimeConfig(testDir/"config.yaml")[0]
          else:
            defaultRuntimeConfig
        template initEpochInfo: untyped {.inject, used.} =
          when consensusFork == ConsensusFork.Phase0:
            var info: phase0.EpochInfo
            info.init(state)
            info.process_attestations(state, cache)
            info
          else:
            altair.EpochInfo.init(state)

        if transitionProc.isOk:
          let postState = parseTest(
            testDir/"post.ssz_snappy", SSZ, ref consensusFork.BeaconState)
          check: hash_tree_root(preState[]) == hash_tree_root(postState[])
          reportDiff(preState, postState)
        else:
          check: not fileExists(testDir/"post.ssz_snappy")

const izarSkippedSuites = [
  # No test vectors
  "Pending consolidations"]

template runSuite(
    consensusFork: static ConsensusFork,
    suiteDir, testName: string, transitionProc: untyped): untyped =
  when consensusFork < ConsensusFork.Izar or testName notin izarSkippedSuites:
    runSuiteImpl(consensusFork, suiteDir, testName, transitionProc)

template epochProcessingSuite(consensusFork: static ConsensusFork): untyped =
  const
    RootDir = SszTestsDir/const_preset/($consensusFork)/"epoch_processing"

    JustificationFinalizationDir = RootDir/"justification_and_finalization"
    RegistryUpdatesDir           = RootDir/"registry_updates"
    SlashingsDir                 = RootDir/"slashings"
    Eth1DataResetDir             = RootDir/"eth1_data_reset"
    EffectiveBalanceUpdatesDir   = RootDir/"effective_balance_updates"
    SlashingsResetDir            = RootDir/"slashings_reset"
    RandaoMixesResetDir          = RootDir/"randao_mixes_reset"
    RewardsAndPenaltiesDir       = RootDir/"rewards_and_penalties"

  rewardsTestSuite(consensusFork)

  runSuite(consensusFork, JustificationFinalizationDir,
      "Justification & Finalization"):
    when consensusFork >= ConsensusFork.Izar:
      process_justification_and_finalization(state)
    else:
      process_justification_and_finalization(state, initEpochInfo().balances)
    Result[void, cstring].ok()

  runSuite(consensusFork, RegistryUpdatesDir, "Registry updates"):
    process_registry_updates(cfg, state, cache)

  runSuite(consensusFork, RewardsAndPenaltiesDir, "Rewards and penalties"):
    var epochInfo = initEpochInfo()
    when consensusFork == ConsensusFork.Phase0:
      process_rewards_and_penalties(state, epochInfo)
    else:
      process_rewards_and_penalties(cfg, state, epochInfo)
    Result[void, cstring].ok()

  runSuite(consensusFork, SlashingsDir, "Slashings"):
    process_slashings(state, initEpochInfo().balances.current_epoch)
    Result[void, cstring].ok()

  when consensusFork < ConsensusFork.Heze:
    runSuite(consensusFork, Eth1DataResetDir, "Eth1 data reset"):
      process_eth1_data_reset(state)
      Result[void, cstring].ok()
  else:
    doAssert not dirExists(Eth1DataResetDir)

  runSuite(consensusFork, EffectiveBalanceUpdatesDir,
      "Effective balance updates"):
    process_effective_balance_updates(state)
    Result[void, cstring].ok()

  runSuite(consensusFork, SlashingsResetDir, "Slashings reset"):
    process_slashings_reset(state)
    Result[void, cstring].ok()

  runSuite(consensusFork, RandaoMixesResetDir, "RANDAO mixes reset"):
    process_randao_mixes_reset(state)
    Result[void, cstring].ok()

  when consensusFork == ConsensusFork.Phase0:
    const ParticipationRecordsDir = RootDir/"participation_record_updates"

    runSuite(consensusFork, ParticipationRecordsDir,
        "Participation record updates"):
      process_participation_record_updates(state)
      Result[void, cstring].ok()
  else:
    const
      InactivityDir        = RootDir/"inactivity_updates"
      ParticipationFlagDir = RootDir/"participation_flag_updates"
      SyncCommitteeDir     = RootDir/"sync_committee_updates"

    runSuite(consensusFork, InactivityDir, "Inactivity"):
      process_inactivity_updates(cfg, state, initEpochInfo())
      Result[void, cstring].ok()

    runSuite(consensusFork, ParticipationFlagDir,
        "Participation flag updates"):
      process_participation_flag_updates(state)
      Result[void, cstring].ok()

    when const_preset == "minimal" and consensusFork < ConsensusFork.Izar:
      runSuite(consensusFork, SyncCommitteeDir, "Sync committee updates"):
        process_sync_committee_updates(state)
        Result[void, cstring].ok()
    else:
      doAssert not dirExists(SyncCommitteeDir)

  when consensusFork <= ConsensusFork.Bellatrix:
    const HistoricalRootsUpdateDir = RootDir/"historical_roots_update"

    runSuite(consensusFork, HistoricalRootsUpdateDir,
        "Historical roots update"):
      process_historical_roots_update(state)
      Result[void, cstring].ok()
  else:
    const HistoricalSummariesUpdateDir = RootDir/"historical_summaries_update"

    runSuite(consensusFork, HistoricalSummariesUpdateDir,
        "Historical summaries update"):
      process_historical_summaries_update(state)

  when consensusFork >= ConsensusFork.Electra:
    const
      PendingConsolidationsDir = RootDir/"pending_consolidations"
      PendingDepositsDir       = RootDir/"pending_deposits"

    runSuite(consensusFork, PendingDepositsDir, "Pending deposits"):
      process_pending_deposits(cfg, state, cache)

    runSuite(consensusFork, PendingConsolidationsDir, "Pending consolidations"):
      process_pending_consolidations(cfg, state)

  when consensusFork >= ConsensusFork.Fulu:
    const ProposerLookaheadDir = RootDir/"proposer_lookahead"

    runSuite(consensusFork, ProposerLookaheadDir, "Proposer lookahead"):
      process_proposer_lookahead(state, cache)

  when consensusFork >= ConsensusFork.Gloas:
    const
      BuilderPendingPaymentsDir = RootDir/"builder_pending_payments"
      PendingDepositsChurnDir   = RootDir/"pending_deposits_churn"

    runSuite(consensusFork, BuilderPendingPaymentsDir,
        "Builder pending payments"):
      process_builder_pending_payments(cfg, state, cache)

    runSuite(consensusFork, PendingDepositsChurnDir,
        "Pending deposits churn"):
      process_pending_deposits(cfg, state, cache)

  when consensusFork >= ConsensusFork.Gloas:
    const PtcWindowDir = RootDir/"ptc_window"

    runSuite(consensusFork, PtcWindowDir, "PTC window"):
      process_ptc_window(state, cache)
      Result[void, cstring].ok()

  when consensusFork >= ConsensusFork.Izar:
    const AttestingSetUpdateDir = RootDir/"attesting_set_update"

    runSuite(consensusFork, AttestingSetUpdateDir, "Attesting set update"):
      process_attesting_set_update(cfg, state, cache)
      Result[void, cstring].ok()

  const expectedDirs = block:
    var s = @[
      JustificationFinalizationDir, RegistryUpdatesDir, SlashingsDir,
      EffectiveBalanceUpdatesDir, SlashingsResetDir,
      RandaoMixesResetDir, RewardsAndPenaltiesDir]
    when consensusFork < ConsensusFork.Heze:
      s.add(Eth1DataResetDir)
    when consensusFork == ConsensusFork.Phase0:
      s.add(ParticipationRecordsDir)
    else:
      s.add(InactivityDir)
      s.add(ParticipationFlagDir)
    when consensusFork <= ConsensusFork.Bellatrix:
      s.add(HistoricalRootsUpdateDir)
    else:
      s.add(HistoricalSummariesUpdateDir)
    when consensusFork >= ConsensusFork.Electra:
      s.add(PendingDepositsDir)
    when consensusFork in ConsensusFork.Electra ..< ConsensusFork.Izar:
      s.add(PendingConsolidationsDir)
    when consensusFork >= ConsensusFork.Fulu:
      s.add(ProposerLookaheadDir)
    when consensusFork >= ConsensusFork.Gloas:
      s.add(BuilderPendingPaymentsDir)
      s.add(PendingDepositsChurnDir)
    when consensusFork >= ConsensusFork.Gloas:
      s.add(PtcWindowDir)
    when consensusFork >= ConsensusFork.Izar:
      s.add(AttestingSetUpdateDir)
    s

  when consensusFork == ConsensusFork.Phase0:
    doAssert toHashSet(mapIt(
        toSeq(walkDir(RootDir, relative = false)), it.path)) ==
      toHashSet(expectedDirs)
  else:
    doAssert (toHashSet(mapIt(
        toSeq(walkDir(RootDir, relative = false)), it.path)) -
        toHashSet([SyncCommitteeDir])) ==
      toHashSet(expectedDirs)

withAll(ConsensusFork):
  epochProcessingSuite(consensusFork)
