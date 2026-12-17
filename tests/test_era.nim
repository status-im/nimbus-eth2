# beacon_chain
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}
{.used.}

import
  std/[algorithm, os],
  unittest2,
  ../beacon_chain/era_db,
  ../beacon_chain/spec/[digest, presets],
  ../ncli/era

func testRoot(): Eth2Digest =
  var res: Eth2Digest
  res.data.fill(0xab'u8)
  res

func cfgWithName(configName: string): RuntimeConfig =
  var cfg = defaultRuntimeConfig
  cfg.CONFIG_NAME = configName
  cfg

suite "Era file names":
  test "eraFileName round-trips through fromEraFile":
    # `CONFIG_NAME` may contain `-` (it must match `[a-z0-9\-]`), so the
    # round-trip has to hold for such networks too
    for configName in [
        "mainnet", "sepolia", "hoodi", "my-testnet", "fusaka-devnet-3",
        "a-b-c-d"]:
      let cfg = cfgWithName(configName)
      for era in [
          0'u64, 1, 12, 9999, 99999, 100000, 1234567, high(uint64)]:
        let
          name = eraFileName(cfg, Era(era), testRoot())
          parsed = Era.fromEraFile(cfg, name)
        checkpoint name
        check parsed == Opt.some(Era(era))

  test "Hyphenated network name":
    let cfg = cfgWithName("fusaka-devnet-3")
    check:
      eraFileName(cfg, Era(12), testRoot()) ==
        "fusaka-devnet-3-00012-abababab.era"
      Era.fromEraFile(cfg, "fusaka-devnet-3-00012-abababab.era") ==
        Opt.some(Era(12))

  test "Era file names of other networks are rejected":
    let cfg = cfgWithName("my-testnet")
    for name in [
        "testnet-00012-abababab.era", "my-00012-abababab.era",
        "my-testne-00012-abababab.era", "my-testnetx-00012-abababab.era",
        "mainnet-00012-abababab.era"]:
      checkpoint name
      check Era.fromEraFile(cfg, name).isNone()

    # Network `devnet-12345` must not be mistaken for era 12345 of `devnet`
    check Era.fromEraFile(
      cfgWithName("devnet"), "devnet-12345-00012-abababab.era").isNone()

  test "Malformed era file names are rejected":
    let cfg = cfgWithName("mainnet")
    for name in [
        "mainnet-00012-abababab.bin", "mainnet-0012-abababab.era",
        "mainnet-012345-abababab.era", "mainnet-+0012-abababab.era",
        "mainnet-abcde-abababab.era", "mainnet-00012abababab.era",
        "mainnet-00012-.era", "mainnet-00012-abab-abab.era",
        "mainnet-99999999999999999999-abababab.era",
        "00012-abababab.era", "mainnet-.era", ".era", "mainnet-", ""]:
      checkpoint name
      check Era.fromEraFile(cfg, name).isNone()

  test "EraFile.eras finds era files of a hyphenated network":
    let
      cfg = cfgWithName("fusaka-devnet-3")
      eraDir = getTempDir() / "nimbus_test_era_" & $getCurrentProcessId()
      eraPath = eraDir / eraFileName(cfg, Era(12), testRoot())
    check:
      io2.createPath(eraDir).isOk()
      io2.writeFile(eraPath, "").isOk()

    var found: seq[Era]
    for e in EraFile.eras(cfg, eraDir):
      found.add e.era
    check:
      found == @[Era(12)]
      io2.removeFile(eraPath).isOk()
      io2.removeDir(eraDir).isOk()
