# beacon_chain
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [].}
{.used.}

import
  std/[
    strutils, streams, strformat,
    sets],
  yaml,
  ../../../beacon_chain/spec/datatypes/[
    altair, electra, fulu, gloas, heze, izar],
  snappy,
  ../../testutil, ../fixtures_utils, ../os_ops

from ../../../beacon_chain/spec/datatypes/bellatrix import PowBlock
from ../../../beacon_chain/spec/datatypes/capella import
  HistoricalSummary, Withdrawal

const
  SSZDir = SszTestsDir/const_preset/"izar"/"ssz_static"

type
  SSZHashTreeRoot = object
    root: string
    signing_root {.defaultVal: "".}: string

proc checkSSZ(
    T: type,
    dir: string,
    expectedHash: SSZHashTreeRoot
) {.raises: [IOError, SerializationError, UnconsumedInput].} =
  let encoded = snappy.decode(
    readFileBytes(dir/"serialized.ssz_snappy"), MaxObjectSize)
  let deserialized = sszDecodeEntireInput(encoded, ref T)

  check: expectedHash.root == "0x" & toLowerAscii($hash_tree_root(deserialized[]))

  check SSZ.encode(deserialized[]) == encoded
  check sszSize(deserialized[]) == encoded.len

proc loadExpectedHashTreeRoot(dir: string): SSZHashTreeRoot
    {.raises: [IOError, OSError, YamlConstructionError, YamlParserError].} =
  let s = openFileStream(dir/"roots.yaml")
  yaml.load(s, result)
  s.close()

suite "EF - Izar - SSZ consensus objects " & preset():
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
          of "AggregationBits": checkSSZ(gloas.AggregationBits, path, hash)
          of "Attestation": checkSSZ(izar.Attestation, path, hash)
          of "AttestationData": checkSSZ(AttestationData, path, hash)
          of "Attestations": checkSSZ(seq[izar.Attestation], path, hash)
          of "AttesterSlashing": checkSSZ(izar.AttesterSlashing, path, hash)
          of "AttesterSlashings":
            checkSSZ(seq[izar.AttesterSlashing], path, hash)
          of "AttestingIndices": checkSSZ(gloas.AttestingIndices, path, hash)
          of "AttestingSet": checkSSZ(izar.AttestingSet, path, hash)
          of "AttestingSetIndices":
            checkSSZ(izar.AttestingSetIndices, path, hash)
          of "BeaconBlock": checkSSZ(izar.BeaconBlock, path, hash)
          of "BeaconBlockBody": checkSSZ(izar.BeaconBlockBody, path, hash)
          of "BeaconBlockHeader": checkSSZ(BeaconBlockHeader, path, hash)
          of "BeaconState": checkSSZ(izar.BeaconState, path, hash)
          of "BlobKZGCommitments": checkSSZ(gloas.KzgCommitments, path, hash)
          of "Builder": checkSSZ(izar.Builder, path, hash)
          of "BuilderDepositRequest":
            checkSSZ(izar.BuilderDepositRequest, path, hash)
          of "BuilderDepositRequests":
            checkSSZ(izar.BuilderDepositRequests, path, hash)
          of "BuilderExitRequest":
            checkSSZ(gloas.BuilderExitRequest, path, hash)
          of "BuilderExitRequests":
            checkSSZ(gloas.BuilderExitRequests, path, hash)
          of "BuilderPendingPayment":
            checkSSZ(BuilderPendingPayment, path, hash)
          of "BuilderPendingWithdrawal":
            checkSSZ(BuilderPendingWithdrawal, path, hash)
          of "BuilderPQRegistrationRequest":
            checkSSZ(heze.BuilderPQRegistrationRequest, path, hash)
          of "BuilderPQRegistrationRequests":
            checkSSZ(seq[heze.BuilderPQRegistrationRequest], path, hash)
          of "CellsBitList": checkSSZ(gloas.CellsPresentBits, path, hash)
          of "Checkpoint": checkSSZ(Checkpoint, path, hash)
          of "ConsolidationRequest":
            checkSSZ(ConsolidationRequest, path, hash)
          of "ConsolidationRequests":
            checkSSZ(gloas.ConsolidationRequests, path, hash)
          of "DataColumn": checkSSZ(seq[KzgCell], path, hash)
          of "DataColumnsByRootIdentifier":
            checkSSZ(DataColumnsByRootIdentifier, path, hash)
          of "DataColumnSidecar":
            checkSSZ(gloas.DataColumnSidecar, path, hash)
          of "DepositData": checkSSZ(DepositData, path, hash)
          of "DepositMessage": checkSSZ(DepositMessage, path, hash)
          of "DepositRequest": checkSSZ(DepositRequest, path, hash)
          of "ExecutionPayload": checkSSZ(gloas.ExecutionPayload, path, hash)
          of "ExecutionPayloadBid":
            checkSSZ(gloas.ExecutionPayloadBid, path, hash)
          of "ExecutionPayloadEnvelope":
            checkSSZ(izar.ExecutionPayloadEnvelope, path, hash)
          of "ExecutionRequests": checkSSZ(izar.ExecutionRequests, path, hash)
          of "Fork": checkSSZ(Fork, path, hash)
          of "ForkData": checkSSZ(ForkData, path, hash)
          of "HistoricalSummary": checkSSZ(HistoricalSummary, path, hash)
          of "IndexedAttestation":
            checkSSZ(izar.IndexedAttestation, path, hash)
          of "KZGProofs": checkSSZ(gloas.KzgProofs, path, hash)
          of "LegacyBuilderDepositRequest":
            checkSSZ(izar.LegacyBuilderDepositRequest, path, hash)
          of "LegacyBuilderDepositRequests":
            checkSSZ(izar.LegacyBuilderDepositRequests, path, hash)
          of "MatrixEntry": checkSSZ(MatrixEntry, path, hash)
          of "NewPayloadRequest": checkSSZ(IzarNewPayloadRequest, path, hash)
          of "PartialDataColumnGroupID":
            checkSSZ(gloas.PartialDataColumnGroupID, path, hash)
          of "PartialDataColumnPartsMetadata":
            checkSSZ(gloas.PartialDataColumnPartsMetadata, path, hash)
          of "PartialDataColumnSidecar":
            checkSSZ(gloas.PartialDataColumnSidecar, path, hash)
          of "PayloadAttestationData":
            checkSSZ(PayloadAttestationData, path, hash)
          of "PayloadAttestationMessage":
            checkSSZ(izar.PayloadAttestationMessage, path, hash)
          of "PendingConsolidation":
            checkSSZ(PendingConsolidation, path, hash)
          of "PendingPartialWithdrawal":
            checkSSZ(PendingPartialWithdrawal, path, hash)
          of "PendingValidatorDeposit":
            checkSSZ(izar.PendingValidatorDeposit, path, hash)
          of "PowBlock": checkSSZ(PowBlock, path, hash)
          of "ProposerPreferences": checkSSZ(ProposerPreferences, path, hash)
          of "ProposerSlashing": checkSSZ(izar.ProposerSlashing, path, hash)
          of "ProposerSlashings":
            checkSSZ(seq[izar.ProposerSlashing], path, hash)
          of "SignedBeaconBlock":
            checkSSZ(izar.SignedBeaconBlock, path, hash)
          of "SignedBeaconBlockHeader":
            checkSSZ(izar.SignedBeaconBlockHeader, path, hash)
          of "SignedExecutionPayloadBid":
            checkSSZ(izar.SignedExecutionPayloadBid, path, hash)
          of "SignedExecutionPayloadEnvelope":
            checkSSZ(izar.SignedExecutionPayloadEnvelope, path, hash)
          of "SignedProposerPreferences":
            checkSSZ(izar.SignedProposerPreferences, path, hash)
          of "SigningData": checkSSZ(SigningData, path, hash)
          of "SingleAttestation": checkSSZ(izar.SingleAttestation, path, hash)
          of "Transactions": checkSSZ(seq[gloas.Transaction], path, hash)
          of "Validator": checkSSZ(izar.Validator, path, hash)
          of "ValidatorDepositRequest":
            checkSSZ(izar.ValidatorDepositRequest, path, hash)
          of "ValidatorDepositRequests":
            checkSSZ(izar.ValidatorDepositRequests, path, hash)
          of "ValidatorPQRegistrationRequest":
            checkSSZ(heze.ValidatorPQRegistrationRequest, path, hash)
          of "ValidatorPQRegistrationRequests":
            checkSSZ(seq[heze.ValidatorPQRegistrationRequest], path, hash)
          of "Withdrawal": checkSSZ(Withdrawal, path, hash)
          of "WithdrawalRequest": checkSSZ(WithdrawalRequest, path, hash)
          of "WithdrawalRequests":
            checkSSZ(gloas.WithdrawalRequests, path, hash)
          of "Withdrawals": checkSSZ(seq[Withdrawal], path, hash)
          else:
            raise newException(ValueError, "Unsupported test: " & sszType)
