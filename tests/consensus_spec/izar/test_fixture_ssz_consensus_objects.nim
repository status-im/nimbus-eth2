# beacon_chain
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [].}
{.used.}

import
  std/[streams, strutils],
  yaml,
  snappy,
  ../../../beacon_chain/spec/datatypes/[altair, electra, fulu, gloas, izar],
  ../../testutil, ../fixtures_utils, ../os_ops,
  ./fixtures_izar

from ../../../beacon_chain/spec/datatypes/bellatrix import PowBlock
from ../../../beacon_chain/spec/datatypes/capella import
  HistoricalSummary, Withdrawal

type
  SSZHashTreeRoot = object
    root: string
    signing_root {.defaultVal: "".}: string

  # https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/gloas/beacon-chain.md#newpayloadrequest
  PqNewPayloadRequest {.sszActiveFields: [1, 1, 1, 1].} = object
    execution_payload: gloas.ExecutionPayload
    versioned_hashes: VersionedHashes
    parent_beacon_block_root: Eth2Digest
    execution_requests: izar.ExecutionRequests

proc loadExpectedHashTreeRoot(
    dir: string): SSZHashTreeRoot {.raises: [
      IOError, OSError, YamlConstructionError, YamlParserError].} =
  let s = openFileStream(dir/"roots.yaml")
  defer: s.close()
  var expected: SSZHashTreeRoot
  yaml.load(s, expected)
  expected

proc checkSSZ(
    T: type izar.SignedBeaconBlock, dir: string, expectedHash: SSZHashTreeRoot
) {.raises: [IOError, SerializationError, UnconsumedInput].} =
  let
    encoded = snappy.decode(
      readFileBytes(dir/"serialized.ssz_snappy"), MaxObjectSize)
    deserialized = sszDecodeEntireInput(encoded, ref T)

  # A signed block is named by the root of its message, so its own root is
  # computed from the two fields
  check:
    expectedHash.root == "0x" & toLowerAscii($hash_tree_root([
      hash_tree_root(deserialized.message),
      hash_tree_root(deserialized.signature)]))
    deserialized.root == hash_tree_root(deserialized.message)
    SSZ.encode(deserialized[]) == encoded
    sszSize(deserialized[]) == encoded.len

proc checkSSZ(
    T: type, dir: string, expectedHash: SSZHashTreeRoot
) {.raises: [IOError, SerializationError, UnconsumedInput].} =
  let
    encoded = snappy.decode(
      readFileBytes(dir/"serialized.ssz_snappy"), MaxObjectSize)
    deserialized = sszDecodeEntireInput(encoded, ref T)

  check:
    expectedHash.root == "0x" & toLowerAscii($hash_tree_root(deserialized[]))
    SSZ.encode(deserialized[]) == encoded
    sszSize(deserialized[]) == encoded.len

const
  # SSZ lists that the spec names, which are types of fields here and not
  # types of their own
  listTypes = [
    "AggregationBits", "Attestations", "AttesterSlashings",
    "AttestingIndices", "AttestingSetIndices", "BlobKZGCommitments",
    "BuilderDepositRequests", "BuilderExitRequests",
    "BuilderPQRegistrationRequests", "CellsBitList", "ConsolidationRequests",
    "DataColumn", "KZGProofs", "LegacyBuilderDepositRequests", "ProposerSlashings", "Transactions",
    "ValidatorDepositRequests", "ValidatorPQRegistrationRequests",
    "WithdrawalRequests", "Withdrawals"]

proc checkType(
    sszType, path: string, hash: SSZHashTreeRoot
) {.raises: [IOError, SerializationError, UnconsumedInput, ValueError].} =
  case sszType
  of "Attestation": checkSSZ(izar.Attestation, path, hash)
  of "AttestingSet": checkSSZ(AttestingSet, path, hash)
  of "AttestationData": checkSSZ(AttestationData, path, hash)
  of "AttesterSlashing": checkSSZ(izar.AttesterSlashing, path, hash)
  of "BeaconBlock": checkSSZ(izar.BeaconBlock, path, hash)
  of "BeaconBlockBody": checkSSZ(izar.BeaconBlockBody, path, hash)
  of "BeaconBlockHeader": checkSSZ(BeaconBlockHeader, path, hash)
  of "BeaconState": checkSSZ(izar.BeaconState, path, hash)
  of "Builder": checkSSZ(PqBuilder, path, hash)
  of "BuilderDepositRequest":
    checkSSZ(PqBuilderDepositRequest, path, hash)
  of "BuilderExitRequest": checkSSZ(gloas.BuilderExitRequest, path, hash)
  of "BuilderPendingPayment": checkSSZ(BuilderPendingPayment, path, hash)
  of "BuilderPQRegistrationRequest":
    checkSSZ(heze.BuilderPQRegistrationRequest, path, hash)
  of "BuilderPendingWithdrawal":
    checkSSZ(BuilderPendingWithdrawal, path, hash)
  of "Checkpoint": checkSSZ(Checkpoint, path, hash)
  of "ConsolidationRequest": checkSSZ(ConsolidationRequest, path, hash)
  of "DataColumnSidecar": checkSSZ(gloas.DataColumnSidecar, path, hash)
  of "DataColumnsByRootIdentifier":
    checkSSZ(DataColumnsByRootIdentifier, path, hash)
  of "Deposit": checkSSZ(Deposit, path, hash)
  of "DepositData": checkSSZ(DepositData, path, hash)
  of "DepositMessage": checkSSZ(DepositMessage, path, hash)
  of "DepositRequest": checkSSZ(DepositRequest, path, hash)
  of "Eth1Block": checkSSZ(Eth1Block, path, hash)
  of "Eth1Data": checkSSZ(Eth1Data, path, hash)
  of "ExecutionPayload": checkSSZ(gloas.ExecutionPayload, path, hash)
  of "ExecutionPayloadBid": checkSSZ(gloas.ExecutionPayloadBid, path, hash)
  of "ExecutionPayloadEnvelope":
    checkSSZ(PqExecutionPayloadEnvelope, path, hash)
  of "ExecutionRequests": checkSSZ(izar.ExecutionRequests, path, hash)
  of "Fork": checkSSZ(Fork, path, hash)
  of "ForkData": checkSSZ(ForkData, path, hash)
  of "HistoricalBatch": checkSSZ(HistoricalBatch, path, hash)
  of "HistoricalSummary": checkSSZ(HistoricalSummary, path, hash)
  of "IndexedAttestation": checkSSZ(izar.IndexedAttestation, path, hash)
  of "LegacyBuilderDepositRequest":
    checkSSZ(LegacyBuilderDepositRequest, path, hash)
  of "MatrixEntry": checkSSZ(MatrixEntry, path, hash)
  of "NewPayloadRequest": checkSSZ(PqNewPayloadRequest, path, hash)
  of "PartialDataColumnGroupID":
    checkSSZ(gloas.PartialDataColumnGroupID, path, hash)
  of "PartialDataColumnPartsMetadata":
    checkSSZ(gloas.PartialDataColumnPartsMetadata, path, hash)
  of "PartialDataColumnSidecar":
    checkSSZ(gloas.PartialDataColumnSidecar, path, hash)
  of "PayloadAttestationData": checkSSZ(PayloadAttestationData, path, hash)
  of "PayloadAttestationMessage":
    checkSSZ(PqPayloadAttestationMessage, path, hash)
  of "PendingConsolidation": checkSSZ(PendingConsolidation, path, hash)
  of "PendingPartialWithdrawal":
    checkSSZ(PendingPartialWithdrawal, path, hash)
  of "PendingValidatorDeposit":
    checkSSZ(PendingValidatorDeposit, path, hash)
  of "PowBlock": checkSSZ(PowBlock, path, hash)
  of "ProposerPreferences": checkSSZ(ProposerPreferences, path, hash)
  of "ProposerSlashing": checkSSZ(PqProposerSlashing, path, hash)
  of "SignedBeaconBlock": checkSSZ(izar.SignedBeaconBlock, path, hash)
  of "SignedBeaconBlockHeader":
    checkSSZ(PqSignedBeaconBlockHeader, path, hash)
  of "SignedExecutionPayloadBid":
    checkSSZ(izar.SignedExecutionPayloadBid, path, hash)
  of "SignedExecutionPayloadEnvelope":
    checkSSZ(PqSignedExecutionPayloadEnvelope, path, hash)
  of "SignedProposerPreferences":
    checkSSZ(PqSignedProposerPreferences, path, hash)
  of "SigningData": checkSSZ(SigningData, path, hash)
  of "SingleAttestation": checkSSZ(PqSingleAttestation, path, hash)
  of "Validator": checkSSZ(PqValidator, path, hash)
  of "ValidatorDepositRequest":
    checkSSZ(ValidatorDepositRequest, path, hash)
  of "ValidatorPQRegistrationRequest":
    checkSSZ(heze.ValidatorPQRegistrationRequest, path, hash)
  of "Withdrawal": checkSSZ(Withdrawal, path, hash)
  of "WithdrawalRequest": checkSSZ(WithdrawalRequest, path, hash)
  else:
    raise newException(ValueError, "Unsupported test: " & sszType)

proc runSszTests() {.raises: [OSError].} =
  const SSZDir = IzarTestsDir/"ssz_static"

  suite "EF - Izar - SSZ consensus objects " & preset():
    for handler in handlers(SSZDir):
      let sszType = handler
      if sszType in listTypes:
        continue
      test "  Testing    " & sszType:
        for testCase in handlerCases(SSZDir/sszType):
          let path = SSZDir/sszType/testCase
          if fileExists(path/"roots.yaml"):
            checkType(sszType, path, loadExpectedHashTreeRoot(path))
          # Else an `ssz_limit` case over the limit (`valid: false` in
          # meta.yaml): the decoding here does not check the limits of
          # lists, which the state transition checks

if hasIzarTests():
  runSszTests()
