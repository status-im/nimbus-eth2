# beacon_chain
# Copyright (c) 2026-2027 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

# Types specific to Izar (i.e. known to have changed across hard forks) - see
# `base` for types and guidelines common across forks
#
# Izar is initially defined as a copy of Heze.

# TODO Careful, not nil analysis is broken / incomplete and the semantics will
#      likely change in future versions of the language:
#      https://github.com/nim-lang/RFCs/issues/250
{.experimental: "notnil".}

import
  ./[phase0, base, electra, fulu],
  chronicles,
  json_serialization,
  ssz_serialization/types as sszTypes,
  ../digest

from stew/byteutils import toHex
from ./altair import TIMELY_TARGET_WEIGHT
from ./bellatrix import ExecutionAddress
from ./capella import HistoricalSummary, Withdrawal
from ./deneb import Blobs
from ./gloas import
  AttestingIndices, BuilderExitRequests, BuilderPendingPayment,
  BuilderPendingWithdrawal, ConsolidationRequests, DepositRequests,
  EpochParticipationFlags, InactivityScores, PayloadAttestationData,
  ProposerPreferences, WithdrawalRequests
from ./heze import
  BuilderPQRegistrationRequests, ValidatorPQRegistrationRequests

export json_serialization, base

const
  # https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/izar/beacon-chain.md#incentivization-weights
  TIMELY_SOURCE_WEIGHT_IZAR = 15
  TIMELY_HEAD_WEIGHT_IZAR = 15

  # https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/izar/beacon-chain.md#misc
  PARTICIPATION_FLAG_WEIGHTS_IZAR*: array[TimelyFlag, uint64] = [
    uint64 TIMELY_SOURCE_WEIGHT_IZAR, TIMELY_TARGET_WEIGHT,
    TIMELY_HEAD_WEIGHT_IZAR]

type
  # https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/izar/beacon-chain.md#new-vrfroot
  VRFRoot* = object
    data*: array[40, byte]

  # https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/izar/beacon-chain.md#new-vrfproof
  VRFProof* = array[VRF_TREE_DEPTH + 1, VRFRoot]

  # https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/izar/beacon-chain.md#new-xmsspubkey
  XMSSPubkey* = object
    data*: array[40, byte]

  # https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/izar/beacon-chain.md#new-xmsssignature
  XMSSSignature* = object
    data*: array[XMSS_SIGNATURE_SIZE, byte]

  TrustedXMSSSignature* = object
    data*: array[XMSS_SIGNATURE_SIZE, byte]

  SomeXMSSSignature* = XMSSSignature | TrustedXMSSSignature

  # https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/izar/beacon-chain.md#new-xmsssignatures
  XMSSSignatures = seq[XMSSSignature]

  # https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/izar/beacon-chain.md#new-attestingsetindices
  AttestingSetIndices* = seq[uint64]

  # https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/izar/beacon-chain.md#attestation
  Attestation* {.sszActiveFields: [1, 1, 1, 1].} = object
    aggregation_bits*: gloas.AggregationBits
    data*: AttestationData
    # [Modified in Izar:EIP8530:EIP8558]
    signature*: XMSSSignatures
    committee_bits*: AttestationCommitteeBits

  TrustedAttestation* {.sszActiveFields: [1, 1, 1, 1].} = object
    aggregation_bits*: gloas.AggregationBits
    data*: AttestationData
    signature*: seq[TrustedXMSSSignature]
    committee_bits*: AttestationCommitteeBits

  # https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/izar/beacon-chain.md#indexedattestation
  IndexedAttestation* {.sszActiveFields: [1, 1, 1].} = object
    attesting_indices*: AttestingIndices
    data*: AttestationData
    # [Modified in Izar:EIP8530:EIP8558]
    signature*: XMSSSignatures

  TrustedIndexedAttestation* {.sszActiveFields: [1, 1, 1].} = object
    attesting_indices*: AttestingIndices
    data*: AttestationData
    signature*: seq[TrustedXMSSSignature]

  AttesterSlashing* = object
    attestation_1*: IndexedAttestation
    attestation_2*: IndexedAttestation

  TrustedAttesterSlashing* = object
    attestation_1*: TrustedIndexedAttestation
    attestation_2*: TrustedIndexedAttestation

  # https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/izar/beacon-chain.md#singleattestation
  SingleAttestation* = object
    committee_index*: uint64
    attester_index*: uint64
    data*: AttestationData
    # [Modified in Izar:EIP8530]
    signature*: XMSSSignature

  # https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/izar/beacon-chain.md#payloadattestationmessage
  PayloadAttestationMessage* = object
    validator_index*: uint64
    data*: PayloadAttestationData
    # [Modified in Izar:EIP8530]
    signature*: XMSSSignature

  # https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/izar/beacon-chain.md#signedbeaconblockheader
  SignedBeaconBlockHeader* = object
    message*: BeaconBlockHeader
    # [Modified in Izar:EIP8530]
    signature*: XMSSSignature

  TrustedSignedBeaconBlockHeader* = object
    message*: BeaconBlockHeader
    signature*: TrustedXMSSSignature

  ProposerSlashing* = object
    signed_header_1*: SignedBeaconBlockHeader
    signed_header_2*: SignedBeaconBlockHeader

  TrustedProposerSlashing* = object
    signed_header_1*: TrustedSignedBeaconBlockHeader
    signed_header_2*: TrustedSignedBeaconBlockHeader

  # https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/izar/beacon-chain.md#signedexecutionpayloadbid
  SignedExecutionPayloadBid* = object
    message*: gloas.ExecutionPayloadBid
    # [Modified in Izar:EIP8530]
    signature*: XMSSSignature

  # https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/izar/p2p-interface.md#modified-signedproposerpreferences
  SignedProposerPreferences* = object
    message*: ProposerPreferences
    # [Modified in Izar:EIP8530]
    signature*: XMSSSignature

  # https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/izar/beacon-chain.md#builder
  Builder* = object
    # [Modified in Izar:EIP8530]
    pubkey*: XMSSPubkey
    version*: uint8
    execution_address*: ExecutionAddress
    balance*: Gwei
    deposit_epoch*: Epoch
    withdrawable_epoch*: Epoch

  # https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/izar/beacon-chain.md#validator
  # [Modified in Izar]
  Validator* {.sszActiveFields: [1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1].} = object
    # [New in Izar]
    version*: uint8
    # [Modified in Izar:EIP8530]
    pubkey*: XMSSPubkey
    # [New in Izar:EIP8530]
    vrf_root*: VRFRoot
    # [New in Izar]
    execution_address*: ExecutionAddress
    # [New in Izar:EIP8148]
    max_effective_balance*: Gwei
    # [Modified in Izar]
    # Removed `withdrawal_credentials`
    effective_balance*: Gwei
    slashed*: bool
    activation_eligibility_epoch*: Epoch
    activation_epoch*: Epoch
    exit_epoch*: Epoch
    withdrawable_epoch*: Epoch

  # https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/izar/beacon-chain.md#attestingset
  # [New in Izar:EIP8558]
  AttestingSet* = object
    epoch*: Epoch
    core*: AttestingSetIndices
    orbit*: AttestingSetIndices
    orbit_candidate_count*: uint64

  # https://github.com/ethereum/consensus-specs/blob/v1.7.5/specs/izar/beacon-chain.md#builderdepositrequest
  BuilderDepositRequest* = object
    # [Modified in Izar:EIP8394]
    pubkey*: XMSSPubkey
    # [New in Izar:EIP8394]
    execution_address*: ExecutionAddress
    # [Modified in Izar:EIP8394]
    # Removed `withdrawal_credentials`
    amount*: Gwei
    # [Modified in Izar:EIP8394]
    # Removed `signature`

  BuilderDepositRequests* = seq[BuilderDepositRequest]

  # https://github.com/ethereum/consensus-specs/blob/v1.7.5/specs/izar/beacon-chain.md#legacybuilderdepositrequest
  # [New in Izar:EIP8394]
  LegacyBuilderDepositRequest* = gloas.BuilderDepositRequest

  # https://github.com/ethereum/consensus-specs/blob/v1.7.5/specs/izar/beacon-chain.md#new-legacybuilderdepositrequests
  LegacyBuilderDepositRequests* = seq[LegacyBuilderDepositRequest]

  # https://github.com/ethereum/consensus-specs/blob/v1.7.5/specs/izar/beacon-chain.md#pendingvalidatordeposit
  # [New in Izar:EIP8394]
  PendingValidatorDeposit* = object
    pubkey*: XMSSPubkey
    vrf_root*: VRFRoot
    execution_address*: ExecutionAddress
    max_effective_balance*: Gwei
    amount*: Gwei
    slot*: Slot

  # https://github.com/ethereum/consensus-specs/blob/v1.7.5/specs/izar/beacon-chain.md#validatordepositrequest
  # [New in Izar:EIP8394]
  ValidatorDepositRequest* = object
    pubkey*: XMSSPubkey
    vrf_root*: VRFRoot
    execution_address*: ExecutionAddress
    max_effective_balance*: Gwei
    amount*: Gwei

  # https://github.com/ethereum/consensus-specs/blob/v1.7.5/specs/izar/beacon-chain.md#new-validatordepositrequests
  ValidatorDepositRequests* = seq[ValidatorDepositRequest]

  # https://github.com/ethereum/consensus-specs/blob/v1.7.5/specs/izar/beacon-chain.md#executionrequests
  ExecutionRequests* {.sszActiveFields: [1, 1, 1, 1, 1, 1, 1, 1, 1].} = object
    deposits*: DepositRequests
    withdrawals*: WithdrawalRequests
    consolidations*: ConsolidationRequests
    # [Modified in Izar:EIP8394]
    legacy_builder_deposits*: LegacyBuilderDepositRequests
    builder_exits*: BuilderExitRequests
    validator_pq_registrations*: ValidatorPQRegistrationRequests
    builder_pq_registrations*: BuilderPQRegistrationRequests
    # [New in Izar:EIP8394]
    validator_deposits*: ValidatorDepositRequests
    # [New in Izar:EIP8394]
    builder_deposits*: BuilderDepositRequests

  # https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.6/specs/gloas/beacon-chain.md#executionpayloadenvelope
  ExecutionPayloadEnvelope* {.sszActiveFields: [1, 1, 1, 1, 1].} = object
    payload*: gloas.ExecutionPayload
    execution_requests*: ExecutionRequests
    builder_index*: uint64
    beacon_block_root*: Eth2Digest
    parent_beacon_block_root*: Eth2Digest

  TrustedExecutionPayloadEnvelope* {.sszActiveFields: [1, 1, 1, 1, 1].} = object
    payload*: gloas.ExecutionPayload
    execution_requests*: ExecutionRequests
    builder_index*: uint64
    beacon_block_root*: Eth2Digest
    parent_beacon_block_root*: Eth2Digest

  # https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/izar/beacon-chain.md#signedexecutionpayloadenvelope
  SignedExecutionPayloadEnvelope* = object
    message*: ExecutionPayloadEnvelope
    # [Modified in Izar:EIP8530]
    signature*: XMSSSignature

  TrustedSignedExecutionPayloadEnvelope* = object
    message*: TrustedExecutionPayloadEnvelope
    signature*: XMSSSignature

  # https://github.com/ethereum/consensus-specs/blob/v1.7.5/specs/izar/beacon-chain.md#beaconstate
  BeaconState* {.sszActiveFields: [
      1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1,
      1, 1, 0, 0, 1, 1, 1, 1, 0, 1, 1, 1, 1, 1, 0, 1, 1, 1, 1, 1,
      1, 1, 1, 1, 1, 1, 0, 0, 1, 1, 1].} = object
    # Versioning
    genesis_time*: uint64
    genesis_validators_root*: Eth2Digest
    slot*: Slot
    fork*: Fork

    # History
    latest_block_header*: BeaconBlockHeader
      ## `latest_block_header.state_root == ZERO_HASH` temporarily

    block_roots*: HashArray[Limit SLOTS_PER_HISTORICAL_ROOT, Eth2Digest]
      ## Needed to process attestations, older to newer

    state_roots*: HashArray[Limit SLOTS_PER_HISTORICAL_ROOT, Eth2Digest]
    historical_roots*: HashList[Eth2Digest, Limit HISTORICAL_ROOTS_LIMIT]
      ## Frozen in Capella, replaced by historical_summaries

    # Registry
    validators*: HashSeq[Validator]
    balances*: HashSeq[Gwei]

    # Randomness
    randao_mixes*: HashArray[Limit EPOCHS_PER_HISTORICAL_VECTOR, Eth2Digest]

    # Slashings
    slashings*: HashArray[Limit EPOCHS_PER_SLASHINGS_VECTOR, Gwei]
      ## Per-epoch sums of slashed effective balances

    # Participation
    previous_epoch_participation*: gloas.EpochParticipationFlags
    current_epoch_participation*: gloas.EpochParticipationFlags

    # Finality
    justification_bits*: JustificationBits
      ## Bit set for every recent justified epoch

    previous_justified_checkpoint*: Checkpoint
    current_justified_checkpoint*: Checkpoint
    finalized_checkpoint*: Checkpoint

    # Inactivity
    inactivity_scores*: gloas.InactivityScores

    latest_block_hash*: Eth2Digest

    # Withdrawals
    next_withdrawal_index*: WithdrawalIndex
    next_withdrawal_validator_index*: uint64

    # Deep history valid from Capella onwards
    historical_summaries*:
      HashList[HistoricalSummary, Limit HISTORICAL_ROOTS_LIMIT]

    deposit_balance_to_consume*: Gwei
    exit_balance_to_consume*: Gwei
    earliest_exit_epoch*: Epoch
    consolidation_balance_to_consume*: Gwei
    earliest_consolidation_epoch*: Epoch
    # [Modified in Izar:EIP8394]
    # Removed `pending_deposits`
    pending_partial_withdrawals*: HashSeq[PendingPartialWithdrawal]
    pending_consolidations*: HashSeq[PendingConsolidation]

    proposer_lookahead*:
        HashArray[Limit ((MIN_SEED_LOOKAHEAD + 1) * SLOTS_PER_EPOCH), uint64]

    builders*: HashSeq[Builder]
    next_withdrawal_builder_index*: uint64
    execution_payload_availability*: BitArray[int(SLOTS_PER_HISTORICAL_ROOT)]
    builder_pending_payments*:
      HashArray[Limit 2 * SLOTS_PER_EPOCH, BuilderPendingPayment]
    builder_pending_withdrawals*: HashSeq[BuilderPendingWithdrawal]

    # Execution
    latest_execution_payload_bid*: gloas.ExecutionPayloadBid

    payload_expected_withdrawals*: HashSeq[Withdrawal]
    ptc_window*:
      HashArray[Limit ((2 + MIN_SEED_LOOKAHEAD) * SLOTS_PER_EPOCH),
        HashArray[Limit PTC_SIZE_IZAR, uint64]]

    # [New in Izar:EIP8558]
    attesting_sets*: array[ATTESTING_SET_EPOCHS, AttestingSet]
    # [New in Izar:EIP8558]
    core_entry_balance*: Gwei
    # [New in Izar:EIP8394]
    pending_validator_deposits*: HashSeq[PendingValidatorDeposit]

  # TODO Careful, not nil analysis is broken / incomplete and the semantics will
  #      likely change in future versions of the language:
  #      https://github.com/nim-lang/RFCs/issues/250
  BeaconStateRef* = ref BeaconState not nil
  NilableBeaconStateRef* = ref BeaconState

  # TODO: There should be only a single generic HashedBeaconState definition
  HashedBeaconState* = object
    data*: BeaconState
    root*: Eth2Digest # hash_tree_root(data)

  # https://github.com/ethereum/consensus-specs/blob/v1.5.0-beta.4/specs/phase0/beacon-chain.md#beaconblock
  BeaconBlock* = object
    ## For each slot, a proposer is chosen from the validator pool to propose
    ## a new block. Once the block as been proposed, it is transmitted to
    ## validators that will have a chance to vote on it through attestations.
    ## Each block collects attestations, or votes, on past blocks, thus a chain
    ## is formed.

    slot*: Slot
    proposer_index*: uint64 # `ValidatorIndex` after validation

    parent_root*: Eth2Digest
      ## Root hash of the previous block

    state_root*: Eth2Digest
      ## The state root, _after_ this block has been processed

    body*: BeaconBlockBody

  SigVerifiedBeaconBlock* = object
    ## A BeaconBlock that contains verified signatures
    ## but that has not been verified for state transition

    slot*: Slot
    proposer_index*: uint64 # `ValidatorIndex` after validation

    parent_root*: Eth2Digest
      ## Root hash of the previous block

    state_root*: Eth2Digest
      ## The state root, _after_ this block has been processed

    body*: SigVerifiedBeaconBlockBody

  TrustedBeaconBlock* = object
    ## When we receive blocks from outside sources, they are untrusted and go
    ## through several layers of validation. Blocks that have gone through
    ## validations can be trusted to be well-formed, with a correct signature,
    ## having a parent and applying cleanly to the state that their parent
    ## left them with.
    ##
    ## When loading such blocks from the database, to rewind states for example,
    ## it is expensive to redo the validations (in particular, the signature
    ## checks), thus `TrustedBlock` uses a `TrustedXMSSSignature` type to mark
    ## that these checks can be skipped.
    ##
    ## TODO this could probably be solved with some type trickery, but there
    ##      too many bugs in nim around generics handling, and we've used up
    ##      the trickery budget in the serialization library already. Until
    ##      then, the type must be manually kept compatible with its untrusted
    ##      cousin.
    slot*: Slot
    proposer_index*: uint64 # `ValidatorIndex` after validation
    parent_root*: Eth2Digest
    state_root*: Eth2Digest
    body*: TrustedBeaconBlockBody

  # https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/izar/beacon-chain.md#beaconblockbody
  BeaconBlockBody* {.sszActiveFields: [
      1, 0, 1, 1, 1, 1, 0, 0, 0, 0, 1, 0, 1].} = object
    # [Modified in Izar:EIP8530]
    randao_reveal*: VRFProof
    graffiti*: GraffitiBytes
      ## Arbitrary data

    # Operations
    proposer_slashings*: seq[ProposerSlashing]
    attester_slashings*: seq[AttesterSlashing]
    attestations*: seq[Attestation]
    # [Modified in Izar]
    # Removed `voluntary_exits`
    # [Modified in Izar:EIP8390]
    # Removed `sync_aggregate`
    # [Modified in Izar:EIP8530]
    # Removed `bls_to_execution_changes`

    # Execution
    signed_execution_payload_bid*: SignedExecutionPayloadBid
    # [Modified in Izar:EIP8530]
    # Removed `payload_attestations`
    parent_execution_requests*: ExecutionRequests

  SigVerifiedBeaconBlockBody* {.sszActiveFields: [
      1, 0, 1, 1, 1, 1, 0, 0, 0, 0, 1, 0, 1].} = object
    ## A BeaconBlock body with signatures verified
    ## including:
    ## - Randao reveal
    ## - Attestations
    ## - ProposerSlashing (SignedBeaconBlockHeader)
    ## - AttesterSlashing (IndexedAttestation)
    ##
    ## The block state transition has NOT been verified
    randao_reveal*: VRFProof
    graffiti*: GraffitiBytes
      ## Arbitrary data

    # Operations
    proposer_slashings*: seq[TrustedProposerSlashing]
    attester_slashings*: seq[TrustedAttesterSlashing]
    attestations*: seq[TrustedAttestation]

    # Execution
    signed_execution_payload_bid*: SignedExecutionPayloadBid
    parent_execution_requests*: ExecutionRequests

  TrustedBeaconBlockBody* {.sszActiveFields: [
      1, 0, 1, 1, 1, 1, 0, 0, 0, 0, 1, 0, 1].} = object
    ## A full verified block
    randao_reveal*: VRFProof
    graffiti*: GraffitiBytes
      ## Arbitrary data

    # Operations
    proposer_slashings*: seq[TrustedProposerSlashing]
    attester_slashings*: seq[TrustedAttesterSlashing]
    attestations*: seq[TrustedAttestation]

    # Execution
    signed_execution_payload_bid*: SignedExecutionPayloadBid
    parent_execution_requests*: ExecutionRequests

  # https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/izar/beacon-chain.md#signedbeaconblock
  SignedBeaconBlock* = object
    message*: BeaconBlock
    # [Modified in Izar:EIP8530]
    signature*: XMSSSignature

    root* {.dontSerialize.}: Eth2Digest # cached root of signed beacon block

  SigVerifiedSignedBeaconBlock* = object
    ## A SignedBeaconBlock with signatures verified
    ## including:
    ## - Block signature
    ## - BeaconBlockBody
    ##   - Randao reveal
    ##   - Attestations
    ##   - ProposerSlashing (SignedBeaconBlockHeader)
    ##   - AttesterSlashing (IndexedAttestation)
    ##
    ## The block state transition has NOT been verified
    message*: SigVerifiedBeaconBlock
    signature*: TrustedXMSSSignature

    root* {.dontSerialize.}: Eth2Digest # cached root of signed beacon block

  TrustedSignedBeaconBlock* = object
    message*: TrustedBeaconBlock
    signature*: TrustedXMSSSignature

    root* {.dontSerialize.}: Eth2Digest # cached root of signed beacon block

  SomeProposerSlashing* = ProposerSlashing | TrustedProposerSlashing
  SomeIndexedAttestation* = IndexedAttestation | TrustedIndexedAttestation
  SomeAttesterSlashing* = AttesterSlashing | TrustedAttesterSlashing
  SomeSignedBeaconBlock* =
    SignedBeaconBlock |
    SigVerifiedSignedBeaconBlock |
    TrustedSignedBeaconBlock
  SomeBeaconBlock* =
    BeaconBlock |
    SigVerifiedBeaconBlock |
    TrustedBeaconBlock
  SomeBeaconBlockBody* =
    BeaconBlockBody |
    SigVerifiedBeaconBlockBody |
    TrustedBeaconBlockBody

  BlockContents* = object
    `block`*: izar.BeaconBlock
    kzg_proofs*: fulu.KzgProofs
    blobs*: Blobs

template toRaw*(v: XMSSPubkey | SomeXMSSSignature): auto =
  v.data

iterator getValidatorIndices*(
    attester_slashing: AttesterSlashing | TrustedAttesterSlashing): uint64 =
  for validator_index in commonIndices(
      attester_slashing.attestation_1.attesting_indices.asSeq,
      attester_slashing.attestation_2.attesting_indices.asSeq):
    yield validator_index

iterator vindices*(a: HashSeq[Validator]): ValidatorIndex =
  static: doAssert distinctBase(ValidatorIndex) is uint32
  for i in 0..<a.len.uint32:
    yield i.ValidatorIndex

func shortLog*(v: XMSSPubkey): string =
  toHex(v.data.toOpenArray(0, 3))

func shortLog*(v: SomeXMSSSignature): string =
  toHex(v.data.toOpenArray(0, 3))

func shortLog*(v: Attestation | TrustedAttestation): auto =
  (
    aggregation_bits: shortLog(v.aggregation_bits),
    committee_bits: v.committee_bits,
    data: shortLog(v.data),
    signature_len: v.signature.len
  )

func shortLog*(v: SingleAttestation): auto =
  (
    committee_index: v.committee_index,
    attester_index: v.attester_index,
    data: shortLog(v.data),
    signature: shortLog(v.signature)
  )

func shortLog*(
    v: SignedBeaconBlockHeader | TrustedSignedBeaconBlockHeader): auto =
  (
    message: shortLog(v.message),
    signature: shortLog(v.signature)
  )

func shortLog*(v: SomeProposerSlashing): auto =
  (
    signed_header_1: shortLog(v.signed_header_1),
    signed_header_2: shortLog(v.signed_header_2)
  )

func shortLog*(v: SomeIndexedAttestation): auto =
  (
    attesting_indices: v.attesting_indices,
    data: shortLog(v.data),
    signature_len: v.signature.len
  )

func shortLog*(v: SomeAttesterSlashing): auto =
  (
    attestation_1: shortLog(v.attestation_1),
    attestation_2: shortLog(v.attestation_2)
  )

func shortLog*(v: SomeBeaconBlock): auto =
  (
    slot: shortLog(v.slot),
    proposer_index: v.proposer_index,
    parent_root: shortLog(v.parent_root),
    state_root: shortLog(v.state_root),
    eth1data: default(Eth1Data),
    graffiti: $v.body.graffiti,
    proposer_slashings_len: v.body.proposer_slashings.len(),
    attester_slashings_len: v.body.attester_slashings.len(),
    attestations_len: v.body.attestations.len(),
    deposits_len: 0,
    voluntary_exits_len: 0,
    sync_committee_participants: -1,
    block_number: 0'u64,
    # TODO checksum hex? shortlog?
    block_hash: "",
    parent_hash: "",
    fee_recipient: "",
    bls_to_execution_changes_len: 0,
    blob_kzg_commitments_len: v.body.signed_execution_payload_bid.message.blob_kzg_commitments.len(),
  )

func shortLog*(v: SomeSignedBeaconBlock): auto =
  (
    blck: shortLog(v.message),
    signature: shortLog(v.signature)
  )

template asSigned*(
    x: SigVerifiedSignedBeaconBlock |
       TrustedSignedBeaconBlock): SignedBeaconBlock =
  isomorphicCast[SignedBeaconBlock](x)

template asSigned*(
    x: TrustedSignedExecutionPayloadEnvelope): SignedExecutionPayloadEnvelope =
  isomorphicCast[SignedExecutionPayloadEnvelope](x)

template asSigVerified*(
    x: SignedBeaconBlock |
       TrustedSignedBeaconBlock): SigVerifiedSignedBeaconBlock =
  isomorphicCast[SigVerifiedSignedBeaconBlock](x)

template asSigVerified*(
    x: BeaconBlock | TrustedBeaconBlock): SigVerifiedBeaconBlock =
  isomorphicCast[SigVerifiedBeaconBlock](x)

template asTrusted*(
    x: SignedBeaconBlock |
       SigVerifiedSignedBeaconBlock): TrustedSignedBeaconBlock =
  isomorphicCast[TrustedSignedBeaconBlock](x)
# Helpers to frequently used values
template slot*(v: ExecutionPayloadEnvelope): Slot = v.payload.slot_number
template slot*(v: SignedExecutionPayloadEnvelope): Slot = v.message.slot

func shortLog*(v: ExecutionPayloadEnvelope): auto =
  (
    beacon_block_root: shortLog(v.beacon_block_root),
    parent_beacon_block_root: shortLog(v.parent_beacon_block_root),
    builder_index: v.builder_index,
    payload: gloas.shortLog(v.payload),
  )

template builder_index*(v: BeaconBlock | TrustedBeaconBlock): uint64 =
  if v.body.signed_execution_payload_bid.message.builder_index ==
      BUILDER_INDEX_SELF_BUILD:
    v.proposer_index
  else:
    v.body.signed_execution_payload_bid.message.builder_index
template builder_index*(
    v: SignedBeaconBlock | TrustedSignedBeaconBlock): uint64 =
  v.message.builder_index
