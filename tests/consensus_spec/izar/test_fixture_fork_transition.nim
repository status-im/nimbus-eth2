# beacon_chain
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}
{.used.}

# The upgrade from Heze to Izar: the `fork` runner, which upgrades a state, and
# the `transition` runner, which applies blocks across the upgrade.

import
  std/[sequtils, strutils],
  chronicles,
  unittest2,
  ../../../beacon_chain/spec/[forks, state_transition],
  ../../testutil,
  ../fixtures_utils, ../os_ops,
  ../../helpers/debug_state,
  ./fixtures_izar

from ../../../beacon_chain/spec/presets import RuntimeConfig, readRuntimeConfig

proc upgradeConfig(testDir: string, forkEpoch: Epoch): RuntimeConfig =
  ## The configuration of a test case, by default with the forks up to Heze at
  ## genesis, and Izar at `forkEpoch`.
  if fileExists(testDir/"config.yaml"):
    try:
      readRuntimeConfig(testDir/"config.yaml")[0]
    except CatchableError as exc:
      raiseAssert "config of " & testDir & ": " & exc.msg
  else:
    var cfg = genesisTestRuntimeConfig(ConsensusFork.Heze)
    cfg.IZAR_FORK_EPOCH = forkEpoch
    cfg

proc metaInt(testDir, key: string): Opt[uint64] =
  ## An integer of the one-line mapping of `meta.yaml`.
  let
    meta = os_ops.readFile(testDir/"meta.yaml")
    pos = meta.find(key & ":")
  if pos < 0:
    return Opt.none(uint64)
  let digits = meta[pos + key.len + 1 .. ^1].strip().split(
    {',', '}', '\n', ' '})[0]
  try:
    Opt.some(uint64 parseBiggestUInt(digits))
  except ValueError as exc:
    raiseAssert key & " of " & testDir & ": " & exc.msg

proc runForkCase(testDir: string) =
  test "EF - Izar - Fork - " & caseName(testDir) & preset():
    let
      preState = parseTest(testDir/"pre.ssz_snappy", SSZ, ref heze.BeaconState)
      postState = parseTest(testDir/"post.ssz_snappy", SSZ, ref izar.BeaconState)
      cfg = upgradeConfig(testDir, preState[].slot.epoch)
    var cache: StateCache
    let
      upgraded = newClone(upgrade_to_izar(cfg, preState[], cache))
      pass = hash_tree_root(upgraded[]) == hash_tree_root(postState[])
    if not pass:
      reportDiff(upgraded, postState)
    check pass

proc runTransitionCase(testDir: string) =
  let
    hasPost = fileExists(testDir/"post.ssz_snappy")
    prefix = if hasPost: "[Valid]   " else: "[Invalid] "
  test prefix & "EF - Izar - Transition - " & caseName(testDir) & preset():
    let
      cfg = upgradeConfig(
        testDir, Epoch(metaInt(testDir, "fork_epoch").expect("fork_epoch")))
      # The index of the last block before the upgrade, if there is one
      forkBlock = metaInt(testDir, "fork_block")
      # 2: the blocks are not signed
      flags =
        if metaInt(testDir, "bls_setting") == Opt.some(2'u64):
          {skipBlsValidation}
        else:
          {}
      numBlocks = walkPattern(testDir/"blocks_*.ssz_snappy").countIt(true)
    var
      state = loadForkedState(testDir/"pre.ssz_snappy", ConsensusFork.Heze)
      cache: StateCache
      info: ForkedEpochInfo
    for i in 0 ..< numBlocks:
      template applyBlock(consensusFork: static ConsensusFork): untyped =
        let blck = loadBlock(
          testDir/"blocks_" & $i & ".ssz_snappy", consensusFork)
        state_transition(cfg, state[], blck, cache, info, flags, noRollback)
      let res =
        if forkBlock.isSome and i.uint64 <= forkBlock.get:
          applyBlock(ConsensusFork.Heze)
        else:
          applyBlock(ConsensusFork.Izar)
      if hasPost or i + 1 < numBlocks:
        check res.isOk()
        if res.isErr():
          checkpoint "block " & $i & ": " & $res.error
          break
      else:
        check res.isErr()

    if hasPost:
      let postState = parseTest(
        testDir/"post.ssz_snappy", SSZ, ref izar.BeaconState)
      check:
        state[].kind == ConsensusFork.Izar
        state[].root == hash_tree_root(postState[])

proc runForkTransitionTests() {.raises: [OSError].} =
  suite "EF - Izar - Fork " & preset():
    for testCase in testCases(IzarTestsDir/"fork"):
      runForkCase(testCase)
  suite "EF - Izar - Transition " & preset():
    for testCase in testCases(IzarTestsDir/"transition"):
      runTransitionCase(testCase)

if hasIzarTests():
  runForkTransitionTests()
