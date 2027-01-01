# beacon_chain
# Copyright (c) 2018-2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

import
  # Standard library
  std/typetraits,
  # Internals
  ./os_ops,
  ../../beacon_chain/spec/datatypes/[phase0, altair, bellatrix],
  ../../beacon_chain/spec/[
    eth2_merkleization, eth2_ssz_serialization, forks, helpers],
  # Status libs,
  snappy,
  stew/byteutils

from std/sequtils import anyIt
from std/strutils import rsplit, toLowerAscii
from ../../beacon_chain/spec/datatypes/deneb import ExecutionPayload
from ../../beacon_chain/spec/datatypes/electra import ExecutionRequests
from ../../beacon_chain/spec/datatypes/gloas import
  ExecutionPayload, ExecutionRequests
from ../../beacon_chain/spec/datatypes/heze import ExecutionRequests
from ../../beacon_chain/spec/datatypes/izar import ExecutionRequests

export
  eth2_merkleization, eth2_ssz_serialization, helpers

type
  # https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.1/specs/deneb/beacon-chain.md#new-versionedhashes
  VersionedHashes* = List[Eth2Digest, Limit MAX_BLOB_COMMITMENTS_PER_BLOCK]

  # https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.1/specs/electra/beacon-chain.md#newpayloadrequest
  ElectraNewPayloadRequest* = object
    execution_payload*: deneb.ExecutionPayload
    versioned_hashes*: VersionedHashes
    parent_beacon_block_root*: Eth2Digest
    # [New in Electra]
    execution_requests*: electra.ExecutionRequests

  # https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.1/specs/gloas/beacon-chain.md#newpayloadrequest
  # [Modified in Gloas:EIP7688]
  GloasNewPayloadRequest* {.sszActiveFields: [1, 1, 1, 1].} = object
    execution_payload*: gloas.ExecutionPayload
    versioned_hashes*: VersionedHashes
    parent_beacon_block_root*: Eth2Digest
    execution_requests*: gloas.ExecutionRequests

  # https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.5/specs/gloas/beacon-chain.md#newpayloadrequest
  HezeNewPayloadRequest* {.sszActiveFields: [1, 1, 1, 1].} = object
    execution_payload*: gloas.ExecutionPayload
    versioned_hashes*: VersionedHashes
    parent_beacon_block_root*: Eth2Digest
    execution_requests*: heze.ExecutionRequests

  # https://github.com/ethereum/consensus-specs/blob/v1.7.5/specs/gloas/beacon-chain.md#newpayloadrequest
  IzarNewPayloadRequest* {.sszActiveFields: [1, 1, 1, 1].} = object
    execution_payload*: gloas.ExecutionPayload
    versioned_hashes*: VersionedHashes
    parent_beacon_block_root*: Eth2Digest
    execution_requests*: izar.ExecutionRequests

# Process current EF test format
# ---------------------------------------------

# #######################
# Path parsing

func forkForPathComponent*(forkPath: string): Opt[ConsensusFork] =
  for fork in ConsensusFork:
    if ($fork).toLowerAscii() == forkPath:
      return ok fork
  err()

# #######################
# Mock RuntimeConfig

func genesisTestRuntimeConfig*(consensusFork: ConsensusFork): RuntimeConfig =
  var res = defaultRuntimeConfig

  if consensusFork >= ConsensusFork.Altair:
    res.ALTAIR_FORK_EPOCH = GENESIS_EPOCH
  if consensusFork >= ConsensusFork.Bellatrix:
    res.BELLATRIX_FORK_EPOCH = GENESIS_EPOCH
  if consensusFork >= ConsensusFork.Capella:
    res.CAPELLA_FORK_EPOCH = GENESIS_EPOCH
  if consensusFork >= ConsensusFork.Deneb:
    res.DENEB_FORK_EPOCH = GENESIS_EPOCH
  if consensusFork >= ConsensusFork.Electra:
    res.ELECTRA_FORK_EPOCH = GENESIS_EPOCH
  if consensusFork >= ConsensusFork.Fulu:
    res.FULU_FORK_EPOCH = GENESIS_EPOCH
  if consensusFork >= ConsensusFork.Gloas:
    res.GLOAS_FORK_EPOCH = GENESIS_EPOCH
  if consensusFork >= ConsensusFork.Heze:
    res.HEZE_FORK_EPOCH = GENESIS_EPOCH
  if consensusFork >= ConsensusFork.Izar:
    res.IZAR_FORK_EPOCH = GENESIS_EPOCH

  res

# #######################
# Test helpers

type
  UnconsumedInput* = object of CatchableError
  TestSizeError* = object of ValueError

  # https://github.com/ethereum/consensus-specs/tree/v1.3.0/tests/formats/rewards#rewards-tests
  Deltas* = object
    rewards*: List[Gwei, Limit VALIDATOR_REGISTRY_LIMIT]
    penalties*: List[Gwei, Limit VALIDATOR_REGISTRY_LIMIT]

  # https://github.com/ethereum/consensus-specs/blob/v1.6.0-alpha.0/specs/phase0/validator.md#eth1block
  Eth1Block* = object
    timestamp*: uint64
    deposit_root*: Eth2Digest
    deposit_count*: uint64
    # All other eth1 block fields

const
  FixturesDir* =
    currentSourcePath.rsplit(DirSep, 1)[0] / ".." / ".." / "vendor" / "nim-eth2-scenarios"
  SszTestsDir* = FixturesDir / "tests-v" & SPEC_VERSION
  MaxObjectSize* = 10_000_000

proc relativeTestPathComponent*(path: string, suitePath = SszTestsDir): string =
  try:
    path.relativePath(suitePath)
  except Exception as exc:
    raiseAssert "relativePath failed unexpectedly: " & $exc.msg

proc isValidEncoding*(dir: string): bool =
  ## `ssz_limit` `over_limit` cases, which MUST fail to decode, are the only
  ## `ssz_static` cases without a `roots.yaml`
  fileExists(dir/"roots.yaml")

proc parseTest*(path: string, Format: typedesc[Json], T: typedesc): T =
  try:
    # debugEcho "          [Debug] Loading file: \"", path, '\"'
    result = Format.decode(readFileBytes(path), T)
  except SerializationError as err:
    writeStackTrace()
    try:
      stderr.write $Format & " load issue for file \"", path, "\"\n"
      stderr.write err.formatMsg(path), "\n"
    except IOError:
      discard
    quit 1

proc sszDecodeEntireInput(
    input: openArray[byte],
    decoded: var auto
) {.raises: [IOError, SerializationError, UnconsumedInput].} =
  let stream = unsafeMemoryInput(input)
  var reader = init(SszReader, stream)
  reader.readValue(decoded)

  if stream.readable:
    raise newException(UnconsumedInput, "Remaining bytes in the input")

# Pass `ref T` for states and other large values to read them on the heap:
# a by-value result that is stored through a `ref`, as by `newClone`,
# takes a temporary of its full size on the stack under ORC
# https://github.com/nim-lang/Nim/issues/26565
proc sszDecodeEntireInput*(
    input: openArray[byte],
    Decoded: type
): Decoded {.raises: [IOError, SerializationError, UnconsumedInput].} =
  when Decoded is ref:
    new result
    sszDecodeEntireInput(input, result[])
  else:
    sszDecodeEntireInput(input, result)

iterator walkTests*(dir: static string): string {.raises: [OSError].} =
   for kind, path in walkDir(
       dir/"pyspec_tests", relative = true, checkDir = true):
     yield path

proc parseTest(path: string, Format: typedesc[SSZ], decoded: var auto) =
  try:
    # debugEcho "          [Debug] Loading file: \"", path, '\"'
    sszDecodeEntireInput(
      snappy.decode(readFileBytes(path), MaxObjectSize), decoded)
  except IOError as err:
    writeStackTrace()
    try:
      stderr.write $Format & " load issue for file \"", path, "\"\n"
      stderr.write "IOError: " & err.msg, "\n"
    except IOError:
      discard
    quit 1
  except SerializationError as err:
    writeStackTrace()
    try:
      stderr.write $Format & " load issue for file \"", path, "\"\n"
      stderr.write err.formatMsg(path), "\n"
    except IOError:
      discard
    quit 1
  except UnconsumedInput as err:
    writeStackTrace()
    try:
      stderr.write $Format & " load issue for file \"", path, "\"\n"
      stderr.write "UnconsumedInput: " & err.msg, "\n"
    except IOError:
      discard
    quit 1

proc parseTest*(path: string, Format: typedesc[SSZ], T: typedesc): T =
  when T is ref:
    result = T()
    parseTest(path, Format, result[])
  else:
    parseTest(path, Format, result)

proc loadForkedState*(
    path: string, consensusFork: ConsensusFork): ref ForkedHashedBeaconState =
  let state = (ref ForkedHashedBeaconState)(kind: consensusFork)
  withState(state[]):
    parseTest(path, SSZ, forkyState.data)
    forkyState.root = hash_tree_root(forkyState.data)
  state

proc loadBlock*(
    path: string,
    consensusFork: static ConsensusFork,
    validateBlockHash = true): auto =
  var blck = parseTest(path, SSZ, consensusFork.SignedBeaconBlock)
  blck.root = hash_tree_root(blck.message)
  when consensusFork >= ConsensusFork.Bellatrix and consensusFork < ConsensusFork.Gloas:
    if blck.message.is_execution_block and
        not blck.message.body.execution_payload.transactions.anyIt(it.len == 0):
      if blck.message.body.execution_payload.block_hash !=
          blck.message.compute_execution_block_hash():
        try:
          stderr.write "Invalid `block_hash`: ", path, "\n"
        except IOError:
          discard
        quit 1
  blck
