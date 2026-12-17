# beacon_chain
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [].}
{.used.}

import
  # Standard library
  std/[
    strutils, streams, strformat,
    sets],
  # Third-party
  yaml,
  # Beacon chain internals
  ../../../beacon_chain/spec/datatypes/[
    altair,
    electra,
    fulu,
    gloas,
    heze],
  # Status libraries
  snappy,
  # Test utilities
  ../../testutil, ../fixtures_utils, ../os_ops

from ../../../beacon_chain/spec/datatypes/bellatrix import PowBlock
from ../../../beacon_chain/spec/datatypes/capella import
  BLSToExecutionChange, SignedBLSToExecutionChange, HistoricalSummary,
  Withdrawal

# SSZ tests of consensus objects (minimal/mainnet preset specific)

# Parsing definitions
# ----------------------------------------------------------------

const
  SSZDir = SszTestsDir/const_preset/"heze"/"ssz_static"

type
  SSZHashTreeRoot = object
    # The test files have the values at the "root"
    # so we **must** use "root" as a field name
    root: string
    # Some have a signing_root field
    signing_root {.defaultVal: "".}: string

# Note this only tracks HashTreeRoot
# Checking the values against the yaml file is TODO (require more flexible Yaml parser)

proc checkSSZ(
    T: type heze.SignedBeaconBlock,
    dir: string,
    expectedHash: SSZHashTreeRoot
) {.raises: [IOError, SerializationError, UnconsumedInput].} =
   # Deserialize into a ref object to not fill Nim stack
   let encoded = snappy.decode(
     readFileBytes(dir/"serialized.ssz_snappy"), MaxObjectSize)
   let deserialized = sszDecodeEntireInput(encoded, ref T)

   # SignedBeaconBlocks usually not hashed because they're identified by
   # htr(BeaconBlock), so do it manually
   check: expectedHash.root == "0x" & toLowerAscii($hash_tree_root(
     [hash_tree_root(deserialized.message),
      hash_tree_root(deserialized.signature)]))

   check deserialized.root == hash_tree_root(deserialized.message)
   check SSZ.encode(deserialized[]) == encoded
   check sszSize(deserialized[]) == encoded.len

   # TODO check the value (requires YAML loader)

proc checkSSZ(
    T: type,
    dir: string,
    expectedHash: SSZHashTreeRoot
) {.raises: [IOError, SerializationError, UnconsumedInput].} =
  # Deserialize into a ref object to not fill Nim stack
  let encoded = snappy.decode(
    readFileBytes(dir/"serialized.ssz_snappy"), MaxObjectSize)
  let deserialized = sszDecodeEntireInput(encoded, ref T)

  check: expectedHash.root == "0x" & toLowerAscii($hash_tree_root(deserialized[]))

  check SSZ.encode(deserialized[]) == encoded
  check sszSize(deserialized[]) == encoded.len

  # TODO check the value (requires YAML loader)

proc loadExpectedHashTreeRoot(dir: string): SSZHashTreeRoot
    {.raises: [IOError, OSError, YamlConstructionError, YamlParserError].} =
  let s = openFileStream(dir/"roots.yaml")
  yaml.load(s, result)
  s.close()

# Test runner
# ----------------------------------------------------------------

suite "EF - Heze - SSZ consensus objects " & preset():
  doAssert dirExists(SSZDir), "You need to run the \"download_test_vectors.sh\" script to retrieve the consensus spec test vectors."
  for pathKind, sszType in walkDir(SSZDir, relative = true, checkDir = true):
    doAssert pathKind == pcDir

    test &"  Testing    {sszType}":
      let path = SSZDir/sszType
      for pathKind, sszTestKind in walkDir(
          path, relative = true, checkDir = true):
        doAssert pathKind == pcDir
        let path = SSZDir/sszType/sszTestKind
        for pathKind, sszTestCase in walkDir(
            path, relative = true, checkDir = true):
          let path = SSZDir/sszType/sszTestKind/sszTestCase
          if not isValidEncoding(path):
            continue
          let hash = loadExpectedHashTreeRoot(path)

          case sszType:
          of "AggregateAndProof": checkSSZ(gloas.AggregateAndProof, path, hash)
          of "AggregationBits": checkSSZ(gloas.AggregationBits, path, hash)
          of "Attestation": checkSSZ(gloas.Attestation, path, hash)
          of "AttestationData": checkSSZ(AttestationData, path, hash)
          of "Attestations": checkSSZ(seq[gloas.Attestation], path, hash)
          of "AttesterSlashing": checkSSZ(gloas.AttesterSlashing, path, hash)
          of "AttesterSlashings":
            checkSSZ(seq[gloas.AttesterSlashing], path, hash)
          of "AttestingIndices": checkSSZ(gloas.AttestingIndices, path, hash)
          of "BeaconBlock": checkSSZ(heze.BeaconBlock, path, hash)
          of "BeaconBlockBody": checkSSZ(heze.BeaconBlockBody, path, hash)
          of "BeaconBlockHeader": checkSSZ(BeaconBlockHeader, path, hash)
          of "BeaconState": checkSSZ(heze.BeaconState, path, hash)
          of "BlobKZGCommitments": checkSSZ(gloas.KzgCommitments, path, hash)
          of "BLSToExecutionChange": checkSSZ(BLSToExecutionChange, path, hash)
          of "BLSToExecutionChanges":
            checkSSZ(gloas.SignedBLSToExecutionChangeList, path, hash)
          of "Builder": checkSSZ(Builder, path, hash)
          of "BuilderDepositRequest":
            checkSSZ(gloas.BuilderDepositRequest, path, hash)
          of "BuilderDepositRequests":
            checkSSZ(gloas.BuilderDepositRequests, path, hash)
          of "BuilderExitRequest":
            checkSSZ(gloas.BuilderExitRequest, path, hash)
          of "BuilderExitRequests":
            checkSSZ(gloas.BuilderExitRequests, path, hash)
          of "BuilderPendingPayment": checkSSZ(BuilderPendingPayment, path, hash)
          of "BuilderPendingWithdrawal":
            checkSSZ(BuilderPendingWithdrawal, path, hash)
          of "BuilderPQRegistration":
            checkSSZ(heze.BuilderPQRegistration, path, hash)
          of "BuilderPQRegistrationRequest":
            checkSSZ(heze.BuilderPQRegistrationRequest, path, hash)
          of "BuilderPQRegistrationRequests":
            checkSSZ(seq[heze.BuilderPQRegistrationRequest], path, hash)
          of "CellsBitList": checkSSZ(gloas.CellsPresentBits, path, hash)
          of "Checkpoint": checkSSZ(Checkpoint, path, hash)
          of "ConsolidationRequest": checkSSZ(ConsolidationRequest, path, hash)
          of "ConsolidationRequests":
            checkSSZ(gloas.ConsolidationRequests, path, hash)
          of "ContributionAndProof": checkSSZ(ContributionAndProof, path, hash)
          of "DataColumn": checkSSZ(seq[KzgCell], path, hash)
          of "DataColumnsByRootIdentifier":
            checkSSZ(DataColumnsByRootIdentifier, path, hash)
          of "DataColumnSidecar": checkSSZ(gloas.DataColumnSidecar, path, hash)
          of "Deposit": checkSSZ(Deposit, path, hash)
          of "DepositData": checkSSZ(DepositData, path, hash)
          of "DepositMessage": checkSSZ(DepositMessage, path, hash)
          of "DepositRequest": checkSSZ(DepositRequest, path, hash)
          of "Deposits": checkSSZ(seq[Deposit], path, hash)
          of "Eth1Block": checkSSZ(Eth1Block, path, hash)
          of "Eth1Data": checkSSZ(Eth1Data, path, hash)
          of "ExecutionPayload":
            checkSSZ(gloas.ExecutionPayload, path, hash)
          of "ExecutionPayloadBid":
            checkSSZ(gloas.ExecutionPayloadBid, path, hash)
          of "ExecutionPayloadEnvelope":
            checkSSZ(heze.ExecutionPayloadEnvelope, path, hash)
          of "ExecutionPayloadHeader":
            checkSSZ(deneb.ExecutionPayloadHeader, path, hash)
          of "ExecutionRequests":
            checkSSZ(heze.ExecutionRequests, path, hash)
          of "Fork": checkSSZ(Fork, path, hash)
          of "ForkData": checkSSZ(ForkData, path, hash)
          of "HistoricalBatch": checkSSZ(HistoricalBatch, path, hash)
          of "HistoricalSummary": checkSSZ(HistoricalSummary, path, hash)
          of "IndexedAttestation":
            checkSSZ(gloas.IndexedAttestation, path, hash)
          of "IndexedPayloadAttestation":
            checkSSZ(IndexedPayloadAttestation, path, hash)
          of "KZGProofs": checkSSZ(gloas.KzgProofs, path, hash)
          of "LightClientBootstrap":
            checkSSZ(gloas.LightClientBootstrap, path, hash)
          of "LightClientFinalityUpdate":
            checkSSZ(gloas.LightClientFinalityUpdate, path, hash)
          of "LightClientHeader":
            checkSSZ(gloas.LightClientHeader, path, hash)
          of "LightClientOptimisticUpdate":
            checkSSZ(gloas.LightClientOptimisticUpdate, path, hash)
          of "LightClientUpdate":
            checkSSZ(gloas.LightClientUpdate, path, hash)
          of "MatrixEntry":
            checkSSZ(MatrixEntry, path, hash)
          of "NewPayloadRequest": checkSSZ(HezeNewPayloadRequest, path, hash)
          of "PartialDataColumnGroupID":
            checkSSZ(gloas.PartialDataColumnGroupID, path, hash)
          of "PartialDataColumnPartsMetadata":
            checkSSZ(gloas.PartialDataColumnPartsMetadata, path, hash)
          of "PartialDataColumnSidecar":
            checkSSZ(gloas.PartialDataColumnSidecar, path, hash)
          of "PayloadAttestation":
            checkSSZ(PayloadAttestation, path, hash)
          of "PayloadAttestationData":
            checkSSZ(PayloadAttestationData, path, hash)
          of "PayloadAttestationMessage":
            checkSSZ(PayloadAttestationMessage, path, hash)
          of "PayloadAttestations":
            checkSSZ(seq[PayloadAttestation], path, hash)
          of "PendingAttestation": checkSSZ(PendingAttestation, path, hash)
          of "PendingConsolidation": checkSSZ(PendingConsolidation, path, hash)
          of "PendingDeposit": checkSSZ(PendingDeposit, path, hash)
          of "PendingPartialWithdrawal":
            checkSSZ(PendingPartialWithdrawal, path, hash)
          of "PowBlock": checkSSZ(PowBlock, path, hash)
          of "ProposerPreferences": checkSSZ(ProposerPreferences, path, hash)
          of "ProposerSlashing": checkSSZ(ProposerSlashing, path, hash)
          of "ProposerSlashings": checkSSZ(seq[ProposerSlashing], path, hash)
          of "SignedAggregateAndProof":
            checkSSZ(gloas.SignedAggregateAndProof, path, hash)
          of "SignedBeaconBlock":
            checkSSZ(heze.SignedBeaconBlock, path, hash)
          of "SignedBeaconBlockHeader":
            checkSSZ(SignedBeaconBlockHeader, path, hash)
          of "SignedBLSToExecutionChange":
            checkSSZ(SignedBLSToExecutionChange, path, hash)
          of "SignedContributionAndProof":
            checkSSZ(SignedContributionAndProof, path, hash)
          of "SignedExecutionPayloadBid":
            checkSSZ(gloas.SignedExecutionPayloadBid, path, hash)
          of "SignedExecutionPayloadEnvelope":
            checkSSZ(heze.SignedExecutionPayloadEnvelope, path, hash)
          of "SignedProposerPreferences":
            checkSSZ(SignedProposerPreferences, path, hash)
          of "SignedVoluntaryExit": checkSSZ(SignedVoluntaryExit, path, hash)
          of "SigningData": checkSSZ(SigningData, path, hash)
          of "SingleAttestation": checkSSZ(SingleAttestation, path, hash)
          of "SyncAggregate": checkSSZ(SyncAggregate, path, hash)
          of "SyncAggregatorSelectionData":
            checkSSZ(SyncAggregatorSelectionData, path, hash)
          of "SyncCommittee": checkSSZ(SyncCommittee, path, hash)
          of "SyncCommitteeContribution":
            checkSSZ(SyncCommitteeContribution, path, hash)
          of "SyncCommitteeMessage": checkSSZ(SyncCommitteeMessage, path, hash)
          of "Transactions": checkSSZ(seq[gloas.Transaction], path, hash)
          of "Validator": checkSSZ(Validator, path, hash)
          of "ValidatorPQRegistration":
            checkSSZ(heze.ValidatorPQRegistration, path, hash)
          of "ValidatorPQRegistrationRequest":
            checkSSZ(heze.ValidatorPQRegistrationRequest, path, hash)
          of "ValidatorPQRegistrationRequests":
            checkSSZ(seq[heze.ValidatorPQRegistrationRequest], path, hash)
          of "VoluntaryExit": checkSSZ(VoluntaryExit, path, hash)
          of "VoluntaryExits": checkSSZ(seq[SignedVoluntaryExit], path, hash)
          of "Withdrawal": checkSSZ(Withdrawal, path, hash)
          of "WithdrawalRequest": checkSSZ(WithdrawalRequest, path, hash)
          of "WithdrawalRequests":
            checkSSZ(gloas.WithdrawalRequests, path, hash)
          of "Withdrawals": checkSSZ(seq[Withdrawal], path, hash)
          else:
            raise newException(ValueError, "Unsupported test: " & sszType)
