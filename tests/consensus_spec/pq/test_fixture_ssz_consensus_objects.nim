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
  ../../../beacon_chain/spec/datatypes/[altair, electra, fulu, gloas, pq],
  ../../testutil, ../fixtures_utils, ../os_ops,
  ./fixtures_pq

from ../../../beacon_chain/spec/datatypes/bellatrix import PowBlock
from ../../../beacon_chain/spec/datatypes/capella import
  HistoricalSummary, Withdrawal

type
  SSZHashTreeRoot = object
    root: string
    signing_root {.defaultVal: "".}: string

  # https://github.com/ethereum/consensus-specs/blob/9954c20cef5b2e7978788f819f6b6e1db1d53a33/specs/gloas/beacon-chain.md#newpayloadrequest
  PqNewPayloadRequest {.sszActiveFields: [1, 1, 1, 1].} = object
    execution_payload: gloas.ExecutionPayload
    versioned_hashes: VersionedHashes
    parent_beacon_block_root: Eth2Digest
    execution_requests: pq.ExecutionRequests

proc loadExpectedHashTreeRoot(
    dir: string): SSZHashTreeRoot {.raises: [
      IOError, OSError, YamlConstructionError, YamlParserError].} =
  let s = openFileStream(dir/"roots.yaml")
  defer: s.close()
  var expected: SSZHashTreeRoot
  yaml.load(s, expected)
  expected

proc checkSSZ(
    T: type pq.SignedBeaconBlock, dir: string, expectedHash: SSZHashTreeRoot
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
    "BuilderPQRegistrationRequests", "BuilderPreregistrationRequests",
    "CellsBitList", "ConsolidationRequests", "DataColumn", "KZGProofs",
    "ProposerSlashings", "SweepThresholdRequests", "Transactions",
    "ValidatorPQRegistrationRequests",
    "ValidatorPreregistrationRequests", "VoluntaryExitRequests",
    "WithdrawalRequests", "Withdrawals"]

proc checkType(
    sszType, path: string, hash: SSZHashTreeRoot
) {.raises: [IOError, SerializationError, UnconsumedInput, ValueError].} =
  case sszType
  of "Attestation": checkSSZ(pq.Attestation, path, hash)
  of "AttestingSet": checkSSZ(AttestingSet, path, hash)
  of "AttestationData": checkSSZ(AttestationData, path, hash)
  of "AttesterSlashing": checkSSZ(pq.AttesterSlashing, path, hash)
  of "BeaconBlock": checkSSZ(pq.BeaconBlock, path, hash)
  of "BeaconBlockBody": checkSSZ(pq.BeaconBlockBody, path, hash)
  of "BeaconBlockHeader": checkSSZ(BeaconBlockHeader, path, hash)
  of "BeaconState": checkSSZ(pq.BeaconState, path, hash)
  of "Builder": checkSSZ(PqBuilder, path, hash)
  of "BuilderDepositRequest":
    checkSSZ(gloas.BuilderDepositRequest, path, hash)
  of "BuilderExitRequest": checkSSZ(gloas.BuilderExitRequest, path, hash)
  of "BuilderPendingPayment": checkSSZ(BuilderPendingPayment, path, hash)
  of "BuilderPQRegistrationRequest":
    checkSSZ(heze.BuilderPQRegistrationRequest, path, hash)
  of "BuilderPendingWithdrawal":
    checkSSZ(BuilderPendingWithdrawal, path, hash)
  of "BuilderPreregistration": checkSSZ(BuilderPreregistration, path, hash)
  of "BuilderPreregistrationRequest":
    checkSSZ(BuilderPreregistrationRequest, path, hash)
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
  of "ExecutionRequests": checkSSZ(pq.ExecutionRequests, path, hash)
  of "Fork": checkSSZ(Fork, path, hash)
  of "ForkData": checkSSZ(ForkData, path, hash)
  of "HistoricalBatch": checkSSZ(HistoricalBatch, path, hash)
  of "HistoricalSummary": checkSSZ(HistoricalSummary, path, hash)
  of "IndexedAttestation": checkSSZ(pq.IndexedAttestation, path, hash)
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
  of "PendingDeposit": checkSSZ(PendingDeposit, path, hash)
  of "PendingPartialWithdrawal":
    checkSSZ(PendingPartialWithdrawal, path, hash)
  of "PowBlock": checkSSZ(PowBlock, path, hash)
  of "ProposerPreferences": checkSSZ(ProposerPreferences, path, hash)
  of "ProposerSlashing": checkSSZ(PqProposerSlashing, path, hash)
  of "SignedBeaconBlock": checkSSZ(pq.SignedBeaconBlock, path, hash)
  of "SignedBeaconBlockHeader":
    checkSSZ(PqSignedBeaconBlockHeader, path, hash)
  of "SignedExecutionPayloadBid":
    checkSSZ(pq.SignedExecutionPayloadBid, path, hash)
  of "SignedExecutionPayloadEnvelope":
    checkSSZ(PqSignedExecutionPayloadEnvelope, path, hash)
  of "SignedProposerPreferences":
    checkSSZ(PqSignedProposerPreferences, path, hash)
  of "SetSweepThresholdRequest":
    checkSSZ(SetSweepThresholdRequest, path, hash)
  of "SigningData": checkSSZ(SigningData, path, hash)
  of "SingleAttestation": checkSSZ(PqSingleAttestation, path, hash)
  of "Validator": checkSSZ(PqValidator, path, hash)
  of "ValidatorPQRegistrationRequest":
    checkSSZ(heze.ValidatorPQRegistrationRequest, path, hash)
  of "ValidatorPreregistration":
    checkSSZ(ValidatorPreregistration, path, hash)
  of "ValidatorPreregistrationRequest":
    checkSSZ(ValidatorPreregistrationRequest, path, hash)
  of "VoluntaryExitRequest": checkSSZ(VoluntaryExitRequest, path, hash)
  of "Withdrawal": checkSSZ(Withdrawal, path, hash)
  of "WithdrawalRequest": checkSSZ(WithdrawalRequest, path, hash)
  else:
    raise newException(ValueError, "Unsupported test: " & sszType)

proc runSszTests() {.raises: [OSError].} =
  const SSZDir = PqTestsDir/"ssz_static"

  suite "EF - PQ - SSZ consensus objects " & preset():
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

if hasPqTests():
  runSszTests()
