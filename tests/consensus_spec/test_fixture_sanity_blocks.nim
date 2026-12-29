# beacon_chain
# Copyright (c) 2018-2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}
{.used.}

import
  chronicles,
  ../../beacon_chain/spec/[helpers, state_transition, state_transition_epoch],
  ./os_ops,
  ../testutil

from std/sequtils import countIt
from ../../beacon_chain/spec/presets import
  const_preset, defaultRuntimeConfig, readRuntimeConfig
from ./fixtures_utils import
  SSZ, SszTestsDir, hash_tree_root, loadBlock,
  loadForkedState, parseTest, readSszBytes, toSszType

proc runTest(
    consensusFork: static ConsensusFork,
    testName, testDir: static[string], suiteName, unitTestName: string) =
  let testPath = testDir / unitTestName

  let
    hasPostState = fileExists(testPath/"post.ssz_snappy")
    prefix = if hasPostState: "[Valid]   " else: "[Invalid] "

  test prefix & testName & " - " & unitTestName & preset():
    let
      cfg =
        if fileExists(testPath/"config.yaml"):
          readRuntimeConfig(testPath/"config.yaml")[0]
        else:
          defaultRuntimeConfig
    var
      fhPreState = loadForkedState(testPath/"pre.ssz_snappy", consensusFork)
      cache = StateCache()
      info = ForkedEpochInfo()

    const flags: UpdateFlags =
      when consensusFork >= ConsensusFork.Izar:
        debugIzarComment "needs xmss_verify"
        {skipBlsValidation}
      else:
        {}

    # In test cases with more than 10 blocks the first 10 aren't 0-prefixed,
    # so purely lexicographic sorting wouldn't sort properly.
    let numBlocks = walkPattern(testPath/"blocks_*.ssz_snappy").countIt(true)
    for i in 0 ..< numBlocks:
      let blck = loadBlock(
        testPath/"blocks_" & $i & ".ssz_snappy", consensusFork,
        validateBlockHash = hasPostState)

      if hasPostState:
        # The return value is the block rewards, which aren't tested here;
        # the .expect() already handles the validaty check.
        discard state_transition(
          cfg, fhPreState[], blck, cache, info, flags,
          noRollback).expect("should apply block")
      else:
        let res = state_transition(
          cfg, fhPreState[], blck, cache, info, flags,
          noRollback)
        doAssert (i + 1 < numBlocks) or not res.isOk(),
          "We didn't expect these invalid blocks to be processed"

    if hasPostState:
      let postState = parseTest(testPath/"post.ssz_snappy",
        SSZ, ref consensusFork.BeaconState)
      when false:
        reportDiff(hashedPreState.phase0Data.data, postState)
      doAssert fhPreState[].root == postState[].hash_tree_root()

template runForkBlockTests(consensusFork: static ConsensusFork) =
  const
    forkName = $consensusFork
    FinalityDir =
      SszTestsDir/const_preset/forkName/"finality"/"finality"/"pyspec_tests"
    RandomDir =
      SszTestsDir/const_preset/forkName/"random"/"random"/"pyspec_tests"
    SanityBlocksDir =
      SszTestsDir/const_preset/forkName/"sanity"/"blocks"/"pyspec_tests"

  suite "EF - " & forkName & " - Sanity - Blocks " & preset():
    for kind, path in walkDir(SanityBlocksDir, relative = true, checkDir = true):
      when consensusFork >= ConsensusFork.Izar:
        debugIzarComment "needs xmss_verify"
        if path in ["invalid_all_zeroed_sig", "invalid_incorrect_block_sig"]:
          continue
      consensusFork.runTest(
        "EF - " & forkName & " - Sanity - Blocks",
        SanityBlocksDir, suiteName, path)

  suite "EF - " & forkName & " - Finality " & preset():
    for kind, path in walkDir(FinalityDir, relative = true, checkDir = true):
      consensusFork.runTest(
        "EF - " & forkName & " - Finality",
        FinalityDir, suiteName, path)

  suite "EF - " & forkName & " - Random " & preset():
    for kind, path in walkDir(RandomDir, relative = true, checkDir = true):
      consensusFork.runTest(
        "EF - " & forkName & " - Random",
        RandomDir, suiteName, path)

withAll(ConsensusFork):
  runForkBlockTests(consensusFork)
