# beacon_chain
# Copyright (c) 2021-2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [].}
{.used.}

import
  chronicles,
  yaml,
  ../../beacon_chain/spec/[state_transition, forks],
  ./fixtures_utils, ./os_ops

from std/sequtils import countIt
from std/streams import close, openFileStream
from ../testutil import preset, suite, test

type
  TransitionInfo = object
    post_fork: string
    fork_epoch: int
    blocks_count: int
    fork_block {.defaultVal: -1.}: int
    bls_setting {.defaultVal: 1.}: int

proc getTransitionInfo(testPath: string): TransitionInfo
    {.raises: [IOError, OSError, YamlConstructionError, YamlParserError].} =
  var transitionInfo: TransitionInfo
  let s = openFileStream(testPath/"meta.yaml")
  defer: close(s)
  yaml.load(s, transitionInfo)
  transitionInfo

proc runTest(
    AnteBeaconState, PostBeaconState, AnteBeaconBlock, PostBeaconBlock: type,
    cfg: RuntimeConfig, testName, testDir: static[string],
    suiteName, unitTestName: string, transitionInfo: TransitionInfo) =
  let testPath = testDir / unitTestName

  test testName & " - " & unitTestName & preset():
    var
      fhPreState = loadForkedState(
        testPath/"pre.ssz_snappy", AnteBeaconState.kind)
      cache = StateCache()
      info = ForkedEpochInfo()

    # In test cases with more than 10 blocks the first 10 aren't 0-prefixed,
    # so purely lexicographic sorting wouldn't sort properly.
    let
      numBlocks = walkPattern(testPath/"blocks_*.ssz_snappy").countIt(true)
      hasPostState = fileExists(testPath/"post.ssz_snappy")
    template checkResult(res: untyped, i: int) =
      if hasPostState or i + 1 < numBlocks:
        # The return value is the block rewards, which aren't tested here;
        # the .expect() already handles the validaty check.
        discard res.expect("no failure when applying block " & $i)
      else:
        doAssert res.isErr(),
          "We didn't expect this invalid block to be processed"

    let
      anteFlags: UpdateFlags =
        if transitionInfo.bls_setting == 2: {skipBlsValidation} else: {}
      postFlags: UpdateFlags =
        when PostBeaconState.kind >= ConsensusFork.Izar:
          debugIzarComment "needs xmss_verify"
          {skipBlsValidation}
        else:
          anteFlags

    for i in 0 ..< numBlocks:
      if i <= transitionInfo.fork_block:
        let
          blck = loadBlock(
            testPath/"blocks_" & $i & ".ssz_snappy", AnteBeaconBlock.kind)
          res = state_transition(
            cfg, fhPreState[], blck, cache, info, anteFlags, noRollback)
        checkResult(res, i)
      else:
        let
          blck = loadBlock(
            testPath/"blocks_" & $i & ".ssz_snappy", PostBeaconBlock.kind)
          res = state_transition(
            cfg, fhPreState[], blck, cache, info, postFlags, noRollback)
        checkResult(res, i)

    if hasPostState:
      let postState =
        parseTest(testPath/"post.ssz_snappy", SSZ, ref PostBeaconState)
      when false:
        reportDiff(fhPreState.data, postState)
      doAssert fhPreState[].root == postState[].hash_tree_root()

suite "EF - Altair - Transition " & preset():
  const TransitionDir =
    SszTestsDir/const_preset/"altair"/"transition"/"core"/"pyspec_tests"

  for kind, path in walkDir(TransitionDir, relative = true, checkDir = true):
    let transitionInfo = getTransitionInfo(TransitionDir / path)
    var cfg = defaultRuntimeConfig
    cfg.ALTAIR_FORK_EPOCH = transitionInfo.fork_epoch.Epoch
    runTest(
      phase0.BeaconState, altair.BeaconState, phase0.SignedBeaconBlock,
      altair.SignedBeaconBlock, cfg, "EF - Altair - Transition", TransitionDir,
      suiteName, path, transitionInfo)

suite "EF - Bellatrix - Transition " & preset():
  const TransitionDir =
    SszTestsDir/const_preset/"bellatrix"/"transition"/"core"/"pyspec_tests"

  for kind, path in walkDir(TransitionDir, relative = true, checkDir = true):
    let transitionInfo = getTransitionInfo(TransitionDir / path)
    var cfg = defaultRuntimeConfig
    cfg.BELLATRIX_FORK_EPOCH = transitionInfo.fork_epoch.Epoch
    runTest(
      altair.BeaconState, bellatrix.BeaconState, altair.SignedBeaconBlock,
      bellatrix.SignedBeaconBlock, cfg, "EF - Bellatrix - Transition",
      TransitionDir, suiteName, path, transitionInfo)

suite "EF - Capella - Transition " & preset():
  const TransitionDir =
    SszTestsDir/const_preset/"capella"/"transition"/"core"/"pyspec_tests"

  for kind, path in walkDir(TransitionDir, relative = true, checkDir = true):
    let transitionInfo = getTransitionInfo(TransitionDir / path)
    var cfg = defaultRuntimeConfig
    cfg.CAPELLA_FORK_EPOCH = transitionInfo.fork_epoch.Epoch
    runTest(
      bellatrix.BeaconState, capella.BeaconState, bellatrix.SignedBeaconBlock,
      capella.SignedBeaconBlock, cfg, "EF - Capella - Transition",
      TransitionDir, suiteName, path, transitionInfo)

suite "EF - Deneb - Transition " & preset():
  const TransitionDir =
    SszTestsDir/const_preset/"deneb"/"transition"/"core"/"pyspec_tests"

  for kind, path in walkDir(TransitionDir, relative = true, checkDir = true):
    let transitionInfo = getTransitionInfo(TransitionDir / path)
    var cfg = defaultRuntimeConfig
    cfg.DENEB_FORK_EPOCH = transitionInfo.fork_epoch.Epoch
    runTest(
      capella.BeaconState, deneb.BeaconState, capella.SignedBeaconBlock,
      deneb.SignedBeaconBlock, cfg, "EF - Deneb - Transition",
      TransitionDir, suiteName, path, transitionInfo)

suite "EF - Electra - Transition " & preset():
  const TransitionDir =
    SszTestsDir/const_preset/"electra"/"transition"/"core"/"pyspec_tests"

  for kind, path in walkDir(TransitionDir, relative = true, checkDir = true):
    let transitionInfo = getTransitionInfo(TransitionDir / path)
    var cfg = defaultRuntimeConfig
    cfg.ELECTRA_FORK_EPOCH = transitionInfo.fork_epoch.Epoch
    runTest(
      deneb.BeaconState, electra.BeaconState, deneb.SignedBeaconBlock,
      electra.SignedBeaconBlock, cfg, "EF - Electra - Transition",
      TransitionDir, suiteName, path, transitionInfo)

suite "EF - Fulu - Transition " & preset():
  const TransitionDir =
    SszTestsDir/const_preset/"fulu"/"transition"/"core"/"pyspec_tests"

  for kind, path in walkDir(TransitionDir, relative = true, checkDir = true):
    let transitionInfo = getTransitionInfo(TransitionDir / path)
    var cfg = defaultRuntimeConfig
    cfg.FULU_FORK_EPOCH = transitionInfo.fork_epoch.Epoch
    runTest(
      electra.BeaconState, fulu.BeaconState, electra.SignedBeaconBlock,
      fulu.SignedBeaconBlock, cfg, "EF - Fulu - Transition",
      TransitionDir, suiteName, path, transitionInfo)

suite "EF - Gloas - Transition " & preset():
  const TransitionDir =
    SszTestsDir/const_preset/"gloas"/"transition"/"core"/"pyspec_tests"

  for kind, path in walkDir(TransitionDir, relative = true, checkDir = true):
    let transitionInfo = getTransitionInfo(TransitionDir / path)
    var cfg = defaultRuntimeConfig
    cfg.GLOAS_FORK_EPOCH = transitionInfo.fork_epoch.Epoch
    runTest(
      fulu.BeaconState, gloas.BeaconState, fulu.SignedBeaconBlock,
      gloas.SignedBeaconBlock, cfg, "EF - Gloas - Transition",
      TransitionDir, suiteName, path, transitionInfo)

suite "EF - Heze - Transition " & preset():
  const TransitionDir =
    SszTestsDir/const_preset/"heze"/"transition"/"core"/"pyspec_tests"

  for kind, path in walkDir(TransitionDir, relative = true, checkDir = true):
    let transitionInfo = getTransitionInfo(TransitionDir / path)
    var cfg = genesisTestRuntimeConfig(ConsensusFork.Gloas)
    cfg.HEZE_FORK_EPOCH = transitionInfo.fork_epoch.Epoch
    runTest(
      gloas.BeaconState, heze.BeaconState, gloas.SignedBeaconBlock,
      heze.SignedBeaconBlock, cfg, "EF - Heze - Transition",
      TransitionDir, suiteName, path, transitionInfo)

suite "EF - Izar - Transition " & preset():
  const TransitionDir =
    SszTestsDir/const_preset/"izar"/"transition"/"core"/"pyspec_tests"

  for kind, path in walkDir(TransitionDir, relative = true, checkDir = true):
    let transitionInfo = getTransitionInfo(TransitionDir / path)
    var cfg = genesisTestRuntimeConfig(ConsensusFork.Heze)
    cfg.IZAR_FORK_EPOCH = transitionInfo.fork_epoch.Epoch
    runTest(
      heze.BeaconState, izar.BeaconState, heze.SignedBeaconBlock,
      izar.SignedBeaconBlock, cfg, "EF - Izar - Transition",
      TransitionDir, suiteName, path, transitionInfo)
