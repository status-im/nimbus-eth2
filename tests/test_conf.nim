# beacon_chain
# Copyright (c) 2022-2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [].}
{.used.}

import
  std/strutils,
  unittest2,
  chronos,
  ../beacon_chain/conf,
  ../beacon_chain/spec/presets

const
  root = "0x3c1e98bf132530c669723f58aa3d395be0d0bfaa653152eecb04605e203bfeb5"
  pubkey =
    "0xb5da853a51d935da6f3bd46934c719fcca1bbf0b493264d3d9e7c35a1023b73c" &
    "703b56d598edf0239663820af36ec615"

type TomlValue[T] = object
  value: T

template reject(val: string) =
  expect CatchableError:
    echo Checkpoint.parseCmdArg(val)

template checkHex(T: type, hex: string, expected: T) =
  ## `hex` is valid with or without its `0x` prefix; inputs that differ from
  ## it in length or digits are rejected, on the command line and in TOML
  let digits = hex[2 .. ^1]
  for input in [hex, digits, "0X" & digits, "0x" & digits.toUpperAscii()]:
    checkpoint input
    check:
      T.parseCmdArg(input) == expected
      Toml.decode("value = \"" & input & "\"", TomlValue[T]).value == expected

  for input in [
      hex[0 .. ^2],
      hex[0 .. ^3],
      digits[0 .. ^3],
      hex & "0",
      hex & "00",
      hex[0 .. ^2] & "g",
      " " & hex,
      hex & " ",
      "0x",
      "5",
      ""]:
    checkpoint input
    expect ValueError:
      discard T.parseCmdArg(input)
    expect SerializationError:
      discard Toml.decode("value = \"" & input & "\"", TomlValue[T])

suite "Configuration parsing":
  suite "weak-subjectivity-checkpoint":
    test "Correct values":
      let
        c1 = Checkpoint.parseCmdArg(root & ":31714")
        c2 = Checkpoint.parseCmdArg(root[2 .. ^1] & ":31714")

      check:
        c1.epoch == 31714
        c1.root == Eth2Digest.fromHex(root)
        c1 == c2
        c1 == Checkpoint.parseCmdArg("0X" & root[2 .. ^1] & ":31714")
        c1 == Checkpoint.parseCmdArg(
          "0x" & root[2 .. ^1].toUpperAscii() & ":31714")

      #[
      let
        c3 = Checkpoint.parseCmdArg(root & ":0")
        c4 = Checkpoint.parseCmdArg(root & ":1")

      check:
        c3.epoch == 0
        c4.epoch == 1
      ]#

    test "missing separator":
      reject ""
      reject root
      reject root & "31714"

    test "missing root":
      reject ":31714"

    test "shorter root":
      reject root[0 .. ^3] & ":31714"
      reject root[0 .. ^2] & ":31714"

    test "longer root":
      reject root & "0:31714"
      reject root & "00:31714"

    test "invalid characters in root":
      reject "1x" & root[2 .. ^1] & ":31714"
      reject "0x3g" & root[4 .. ^1] & ":31714"

    test "missing epoch":
      reject root & ":"

    test "non-number epoch":
      reject root & ":123c"
      reject root & ":а"

    test "negative epoch":
      reject root & ":-1000"

  suite "Hex configuration values":
    test "Eth2Digest":
      checkHex(Eth2Digest, root, Eth2Digest.fromHex(root))

    test "PubKey0x":
      checkHex(
        PubKey0x, pubkey, PubKey0x(ValidatorPubKey.fromHex(pubkey).get().blob))

    test "ValidatorPubKey":
      checkHex(ValidatorPubKey, pubkey, ValidatorPubKey.fromHex(pubkey).get())

suite "Runtime network configuration":
  test "custom networking values":
    let
      base = "PRESET_BASE: " & const_preset & "\n"
      (cfg, unknowns) = readRuntimeConfig(
        base &
        "EPOCHS_PER_SUBNET_SUBSCRIPTION: 64\n" &
        "MAXIMUM_GOSSIP_CLOCK_DISPARITY: 1000\n" &
        "SUBNETS_PER_NODE: 1\n",
        "runtime-config-custom")

    check:
      unknowns.len == 0
      cfg.EPOCHS_PER_SUBNET_SUBSCRIPTION == 64
      cfg.SUBNETS_PER_NODE == 1
      cfg.MAXIMUM_GOSSIP_CLOCK_DISPARITY == 1000
      cfg.gossipClockDisparityDuration == milliseconds(1000)

  test "networking guardrails reject invalid values":
    let base = "PRESET_BASE: " & const_preset & "\n"

    expect PresetFileError:
      discard readRuntimeConfig(
        base & "EPOCHS_PER_SUBNET_SUBSCRIPTION: 0\n",
        "runtime-config-epochs-zero")

    let (zeroSubnetCfg, zeroSubnetUnknowns) = readRuntimeConfig(
      base & "SUBNETS_PER_NODE: 0\n",
      "runtime-config-subnets-zero")

    check:
      zeroSubnetUnknowns.len == 0
      zeroSubnetCfg.SUBNETS_PER_NODE == 0

    expect PresetFileError:
      discard readRuntimeConfig(
        base &
        "SUBNETS_PER_NODE: " &
        $(ATTESTATION_SUBNET_COUNT + 1) & "\n",
        "runtime-config-subnets-too-large")

    expect PresetFileError:
      discard readRuntimeConfig(
        base &
        "MAXIMUM_GOSSIP_CLOCK_DISPARITY: " &
        $(high(uint64)) & "\n",
        "runtime-config-gossip-disparity-too-large")

    expect PresetFileError:
      discard readRuntimeConfig(
        base &
        "MAX_BLOBS_PER_BLOCK_ELECTRA: " &
        $(MAX_BLOB_COMMITMENTS_PER_BLOCK + 1) & "\n",
        "runtime-config-blobs-per-block-electra-too-large")

    expect PresetFileError:
      discard readRuntimeConfig(
        base &
        "BLOB_SCHEDULE:\n  - EPOCH: 123\n    MAX_BLOBS_PER_BLOCK: " &
        $(MAX_BLOB_COMMITMENTS_PER_BLOCK + 1) & "\n",
        "runtime-config-blobs-per-block-schedule-too-large")

  test "committee counts to rotate through":
    let base = "PRESET_BASE: " & const_preset & "\n"

    let (rotatingCfg, rotatingUnknowns) = readRuntimeConfig(
      base & "PQ_FORK_EPOCH: 0\nX_COMMITTEE_COUNTS: [4, 2, 1]\n",
      "runtime-config-committee-counts")
    check:
      rotatingUnknowns.len == 0
      rotatingCfg.X_COMMITTEE_COUNTS == @[4'u64, 2, 1]

    let (staticCfg, staticUnknowns) = readRuntimeConfig(
      base & "X_COMMITTEE_COUNTS: []\n",
      "runtime-config-committee-counts-empty")
    check:
      staticUnknowns.len == 0
      staticCfg.X_COMMITTEE_COUNTS.len == 0

    for invalid in [
        "[3]",         # Not a power of two
        "[0]",
        "[2, 2]",      # Not distinct
        "[" & $(2 * MAX_COMMITTEES_PER_SLOT_PQ) & "]",  # Above the cap
        "4",           # Not a list
        "[4, x]"]:
      expect PresetFileError:
        discard readRuntimeConfig(
          base & "PQ_FORK_EPOCH: 0\nX_COMMITTEE_COUNTS: " & invalid & "\n",
          "runtime-config-committee-counts-invalid")

    # The rotation starts at genesis, which has to be the PQ fork
    expect PresetFileError:
      discard readRuntimeConfig(
        base & "PQ_FORK_EPOCH: 1\nX_COMMITTEE_COUNTS: [2, 1]\n",
        "runtime-config-committee-counts-after-genesis")
