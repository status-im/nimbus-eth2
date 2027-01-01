# beacon_chain
# Copyright (c) 2018-2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [].}
{.used.}

import
  chronicles,
  yaml,
  ../../beacon_chain/spec/[helpers, state_transition, state_transition_epoch],
  ./os_ops,
  ../testutil

from std/streams import close, openFileStream
from ../../beacon_chain/spec/presets import
  const_preset, defaultRuntimeConfig, readRuntimeConfig
from ./fixtures_utils import
  SSZ, SszTestsDir, hash_tree_root, loadBlock,
  loadForkedState, parseTest, readSszBytes, toSszType

type
  BlocksInfo = object
    blocks_count: int
    bls_setting {.defaultVal: 1.}: int

proc getBlocksInfo(testPath: string): BlocksInfo
    {.raises: [IOError, OSError, YamlConstructionError, YamlParserError].} =
  var blocksInfo: BlocksInfo
  let s = openFileStream(testPath/"meta.yaml")
  defer: close(s)
  yaml.load(s, blocksInfo)
  blocksInfo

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
      blocksInfo = getBlocksInfo(testPath)
      flags: UpdateFlags =
        if blocksInfo.bls_setting == 2: {skipBlsValidation} else: {}
    var
      fhPreState = loadForkedState(testPath/"pre.ssz_snappy", consensusFork)
      cache = StateCache()
      info = ForkedEpochInfo()

    for i in 0 ..< blocksInfo.blocks_count:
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
        doAssert (i + 1 < blocksInfo.blocks_count) or not res.isOk(),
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
  # The tests of Izar are run by `izar/all_izar_fixtures`
  when consensusFork != ConsensusFork.Izar:
    runForkBlockTests(consensusFork)
