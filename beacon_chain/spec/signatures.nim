# beacon_chain
# Copyright (c) 2018-2027 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

## Signature production and verification for spec types - for every type of
## signature, there are 3 functions:
##
## * `compute_*_signing_root` - reduce message to the root that will be signed
## * `get_*_signature` - sign the signing root with a private key
## * `verify_*_signature` - verify a signature produced by `get_*_signature`
##
## The functions parameters broadly follow a pattern of:
##
## * fork/validators_root/epoch: for computing the domain - fork + epoch = version
## * unsigned message: what is being verified / signed
## * keys/sigs
##
## In some cases, the message contains the time information needed to pick fork
## in which case the epoch will not be passed in explicitly.
##
## See also `signatures_batch` for batch verification versions of these
## functions.

import
  ./datatypes/[phase0, altair, bellatrix, izar], ./helpers, ./eth2_merkleization

from stew/assign2 import assign
from ./datatypes/capella import BLSToExecutionChange, SignedBLSToExecutionChange
from ./leanxmss/signing import LeanXmssSecretKey, xmss_sign
from ./leanxmss/verification import LeanXmssMessage

export phase0, altair

template withTrust(
    sig: SomeSig | SomeXMSSSignature | seq[SomeXMSSSignature],
    body: untyped): bool =
  when sig is TrustedSig | TrustedXMSSSignature | seq[TrustedXMSSSignature]:
    true
  else:
    body

func toXmssMessage(signing_root: Eth2Digest): LeanXmssMessage =
  # padded with zero bytes to the 40 bytes that leanXMSS signs
  var message: LeanXmssMessage
  assign(message.toOpenArray(0, 31), signing_root.data)
  message

# https://github.com/ethereum/consensus-specs/blob/v1.7.5/specs/izar/beacon-chain.md#new-xmss_sign
func xmss_sign(
    privkey: LeanXmssSecretKey, leaf_index: uint64,
    signing_root: Eth2Digest): Result[XMSSSignature, cstring] =
  ok XMSSSignature(
    data: ? privkey.xmss_sign(leaf_index, signing_root.toXmssMessage))

# https://github.com/ethereum/consensus-specs/blob/v1.7.5/specs/izar/beacon-chain.md#new-xmss_verify
func xmss_verify(
    pubkey: XMSSPubkey, signing_root: Eth2Digest,
    signature: XMSSSignature): bool =
  {.noSideEffect.}:
    verifyAnyLeaf(pubkey, signing_root.data, signature)

func getDepositMessage(depositData: DepositData): DepositMessage =
  DepositMessage(
    pubkey: depositData.pubkey,
    amount: depositData.amount,
    withdrawal_credentials: depositData.withdrawal_credentials)

func compute_slot_signing_root*(
    fork: Fork, genesis_validators_root: Eth2Digest, slot: Slot
    ): Eth2Digest =
  let
    epoch = epoch(slot)
    domain = get_domain(
      fork, DOMAIN_SELECTION_PROOF, epoch, genesis_validators_root)
  compute_signing_root(slot, domain)

# https://github.com/ethereum/consensus-specs/blob/v1.6.0-alpha.0/specs/phase0/validator.md#aggregation-selection
func get_slot_signature*(
    fork: Fork, genesis_validators_root: Eth2Digest, slot: Slot,
    privkey: ValidatorPrivKey): CookedSig =
  let signing_root = compute_slot_signing_root(
    fork, genesis_validators_root, slot)

  blsSign(privkey, signing_root.data)

func compute_epoch_signing_root*(
    fork: Fork, genesis_validators_root: Eth2Digest, epoch: Epoch
    ): Eth2Digest =
  let domain = get_domain(fork, DOMAIN_RANDAO, epoch, genesis_validators_root)
  compute_signing_root(epoch, domain)

# https://github.com/ethereum/consensus-specs/blob/v1.5.0-beta.2/specs/phase0/validator.md#randao-reveal
func get_epoch_signature*(
    fork: Fork, genesis_validators_root: Eth2Digest, epoch: Epoch,
    privkey: ValidatorPrivKey): CookedSig =
  let signing_root = compute_epoch_signing_root(
    fork, genesis_validators_root, epoch)

  blsSign(privkey, signing_root.data)

proc verify_epoch_signature*(
    fork: Fork, genesis_validators_root: Eth2Digest, epoch: Epoch,
    pubkey: ValidatorPubKey | CookedPubKey, signature: SomeSig): bool =
  withTrust(signature):
    let signing_root = compute_epoch_signing_root(
      fork, genesis_validators_root, epoch)

    blsVerify(pubkey, signing_root.data, signature)

func compute_block_signing_root*(
    fork: Fork, genesis_validators_root: Eth2Digest, slot: Slot,
    blck: Eth2Digest | SomeForkyBeaconBlock | BeaconBlockHeader): Eth2Digest =
  let
    epoch = epoch(slot)
    domain = get_domain(
      fork, DOMAIN_BEACON_PROPOSER, epoch, genesis_validators_root)
  compute_signing_root(blck, domain)

# https://github.com/ethereum/consensus-specs/blob/v1.4.0/specs/phase0/validator.md#signature
func get_block_signature*(
    fork: Fork, genesis_validators_root: Eth2Digest, slot: Slot,
    root: Eth2Digest, privkey: ValidatorPrivKey): CookedSig =
  let signing_root = compute_block_signing_root(
    fork, genesis_validators_root, slot, root)

  blsSign(privkey, signing_root.data)

# https://github.com/ethereum/consensus-specs/blob/v1.7.5/specs/izar/validator.md#signature
func get_block_signature*(
    fork: Fork, genesis_validators_root: Eth2Digest, slot: Slot,
    root: Eth2Digest,
    privkey: LeanXmssSecretKey, leaf_index: uint64):
    Result[XMSSSignature, cstring] =
  let signing_root = compute_block_signing_root(
    fork, genesis_validators_root, slot, root)

  xmss_sign(privkey, leaf_index, signing_root)

proc verify_block_signature*(
    fork: Fork, genesis_validators_root: Eth2Digest, slot: Slot,
    blck: Eth2Digest | SomeForkyBeaconBlock | BeaconBlockHeader,
    pubkey: ValidatorPubKey | CookedPubKey, signature: SomeSig): bool =
  withTrust(signature):
    let
      signing_root = compute_block_signing_root(
        fork, genesis_validators_root, slot, blck)

    blsVerify(pubkey, signing_root.data, signature)

func verify_block_signature*(
    fork: Fork, genesis_validators_root: Eth2Digest, slot: Slot,
    blck: Eth2Digest | izar.SomeBeaconBlock | BeaconBlockHeader,
    pubkey: XMSSPubkey, signature: SomeXMSSSignature): bool =
  withTrust(signature):
    let signing_root = compute_block_signing_root(
      fork, genesis_validators_root, slot, blck)
    xmss_verify(pubkey, signing_root, signature)

func compute_aggregate_and_proof_signing_root*(
    fork: Fork, genesis_validators_root: Eth2Digest,
    aggregate_and_proof:
      phase0.AggregateAndProof | electra.AggregateAndProof |
      gloas.AggregateAndProof):
    Eth2Digest =
  let
    epoch = epoch(aggregate_and_proof.aggregate.data.slot)
    domain = get_domain(
      fork, DOMAIN_AGGREGATE_AND_PROOF, epoch, genesis_validators_root)
  compute_signing_root(aggregate_and_proof, domain)

# https://github.com/ethereum/consensus-specs/blob/v1.4.0/specs/phase0/validator.md#broadcast-aggregate
func get_aggregate_and_proof_signature*(
    fork: Fork, genesis_validators_root: Eth2Digest,
    aggregate_and_proof:
      phase0.AggregateAndProof | electra.AggregateAndProof |
      gloas.AggregateAndProof,
    privkey: ValidatorPrivKey): CookedSig =
  let signing_root = compute_aggregate_and_proof_signing_root(
    fork, genesis_validators_root, aggregate_and_proof)

  blsSign(privkey, signing_root.data)

proc verify_aggregate_and_proof_signature*(
    fork: Fork, genesis_validators_root: Eth2Digest,
    aggregate_and_proof: phase0.AggregateAndProof,
    pubkey: ValidatorPubKey | CookedPubKey, signature: SomeSig): bool =
  withTrust(signature):
    let signing_root = compute_aggregate_and_proof_signing_root(
      fork, genesis_validators_root, aggregate_and_proof)

    blsVerify(pubkey, signing_root.data, signature)

func compute_attestation_signing_root*(
    fork: Fork, genesis_validators_root: Eth2Digest,
    attestation_data: AttestationData): Eth2Digest =
  let
    epoch = attestation_data.target.epoch
    domain = get_domain(
      fork, DOMAIN_BEACON_ATTESTER, epoch, genesis_validators_root)
  compute_signing_root(attestation_data, domain)

# https://github.com/ethereum/consensus-specs/blob/v1.5.0-beta.2/specs/phase0/validator.md#aggregate-signature
func get_attestation_signature*(
    fork: Fork, genesis_validators_root: Eth2Digest,
    attestation_data: AttestationData,
    privkey: ValidatorPrivKey): CookedSig =
  let signing_root = compute_attestation_signing_root(
    fork, genesis_validators_root, attestation_data)

  blsSign(privkey, signing_root.data)

# https://github.com/ethereum/consensus-specs/blob/v1.7.5/specs/izar/validator.md#signature-1
func get_attestation_signature*(
    fork: Fork, genesis_validators_root: Eth2Digest,
    attestation_data: AttestationData,
    privkey: LeanXmssSecretKey, leaf_index: uint64):
    Result[XMSSSignature, cstring] =
  let signing_root = compute_attestation_signing_root(
    fork, genesis_validators_root, attestation_data)

  xmss_sign(privkey, leaf_index, signing_root)

proc verify_attestation_signature*(
    fork: Fork, genesis_validators_root: Eth2Digest,
    attestation_data: AttestationData,
    pubkeys: auto, signature: SomeSig): bool =
  withTrust(signature):
    let signing_root = compute_attestation_signing_root(
      fork, genesis_validators_root, attestation_data)

    blsFastAggregateVerify(pubkeys, signing_root.data, signature)

func verify_attestation_signature*(
    fork: Fork, genesis_validators_root: Eth2Digest,
    attestation_data: AttestationData,
    pubkeys: seq[XMSSPubkey], signature: seq[SomeXMSSSignature]): bool =
  withTrust(signature):
    if len(pubkeys) == 0 or len(signature) != len(pubkeys):
      return false
    let signing_root = compute_attestation_signing_root(
      fork, genesis_validators_root, attestation_data)
    for i in 0 ..< len(pubkeys):
      if not xmss_verify(pubkeys[i], signing_root, signature[i]):
        return false
    true

func verify_attestation_signature*(
    fork: Fork, genesis_validators_root: Eth2Digest,
    attestation_data: AttestationData,
    pubkey: XMSSPubkey, signature: XMSSSignature): bool =
  let signing_root = compute_attestation_signing_root(
    fork, genesis_validators_root, attestation_data)
  xmss_verify(pubkey, signing_root, signature)

# https://github.com/ethereum/consensus-specs/blob/v1.6.0-alpha.0/specs/electra/beacon-chain.md#new-is_valid_deposit_signature
func compute_deposit_signing_root(
    genesis_fork_version: Version,
    deposit_message: DepositMessage): Eth2Digest =
  let
    # Fork-agnostic domain since deposits are valid across forks
    domain = compute_domain(DOMAIN_DEPOSIT, genesis_fork_version)
  compute_signing_root(deposit_message, domain)

# https://github.com/ethereum/consensus-specs/blob/v1.4.0/specs/phase0/beacon-chain.md#deposits
func get_deposit_signature*(genesis_fork_version: Version,
                            message: DepositMessage,
                            privkey: ValidatorPrivKey): CookedSig =
  let signing_root = compute_deposit_signing_root(genesis_fork_version, message)

  blsSign(privkey, signing_root.data)

func get_deposit_signature*(genesis_fork_version: Version,
                            deposit: DepositData,
                            privkey: ValidatorPrivKey): CookedSig =
  get_deposit_signature(genesis_fork_version, deposit.getDepositMessage(), privkey)

proc verify_deposit_signature(genesis_fork_version: Version,
                              deposit: DepositData,
                              pubkey: CookedPubKey): bool =
  let
    message = deposit.getDepositMessage()
    signing_root = compute_deposit_signing_root(genesis_fork_version, message)

  blsVerify(pubkey, signing_root.data, deposit.signature)

proc verify_deposit_signature*(genesis_fork_version: Version,
                               deposit: DepositData): bool =
  # Deposits come with compressed public keys; uncompressing them is expensive.
  # `blsVerify` fills an internal cache when using `ValidatorPubKey`.
  # To avoid filling this cache unnecessarily, uncompress explicitly here.
  let pubkey = deposit.pubkey.load().valueOr:  # Loading the pubkey is slow!
    return false
  verify_deposit_signature(genesis_fork_version, deposit, pubkey)

# https://github.com/ethereum/consensus-specs/blob/v1.7.0-alpha.12/specs/gloas/beacon-chain.md#new-is_valid_builder_deposit_signature
func compute_builder_deposit_signing_root(
    genesis_fork_version: Version,
    deposit_message: DepositMessage): Eth2Digest =
  let domain = compute_domain(DOMAIN_BUILDER_DEPOSIT, genesis_fork_version)
  compute_signing_root(deposit_message, domain)

proc verify_builder_deposit_signature*(
    genesis_fork_version: Version,
    pubkey: ValidatorPubKey, withdrawal_credentials: Eth2Digest,
    amount: Gwei, signature: ValidatorSig): bool =
  let
    cookedKey = pubkey.load().valueOr:  # Loading the pubkey is slow!
      return false
    message = DepositMessage(
      pubkey: pubkey,
      withdrawal_credentials: withdrawal_credentials,
      amount: amount)
    signing_root = compute_builder_deposit_signing_root(
      genesis_fork_version, message)
  blsVerify(cookedKey, signing_root.data, signature)

func compute_voluntary_exit_signing_root*(
    fork: Fork, genesis_validators_root: Eth2Digest,
    voluntary_exit: VoluntaryExit): Eth2Digest =
  let
    epoch = voluntary_exit.epoch
    domain = get_domain(
      fork, DOMAIN_VOLUNTARY_EXIT, epoch, genesis_validators_root)
  compute_signing_root(voluntary_exit, domain)

func voluntary_exit_signature_fork(
    is_post_deneb: static bool,
    state_fork: Fork,
    capella_fork_version: Version): Fork =
  when is_post_deneb:
    # Always use Capella fork version, disregarding `VoluntaryExit` epoch
    # [Modified in Deneb:EIP7044]
    Fork(
      previous_version: capella_fork_version,
      current_version: capella_fork_version,
      epoch: GENESIS_EPOCH)  # irrelevant when current/previous identical
  else:
    state_fork

func voluntary_exit_signature_fork*(
    consensusFork: static ConsensusFork,
    state_fork: Fork,
    capella_fork_version: Version): Fork =
  const is_post_deneb = (consensusFork >= ConsensusFork.Deneb)
  voluntary_exit_signature_fork(is_post_deneb, state_fork, capella_fork_version)

func voluntary_exit_signature_fork*(
    state_fork: Fork,
    capella_fork_version: Version,
    current_epoch: Epoch,
    deneb_fork_epoch: Epoch): Fork =
  if current_epoch >= deneb_fork_epoch:
    const is_post_deneb = true
    voluntary_exit_signature_fork(
      is_post_deneb, state_fork, capella_fork_version)
  else:
    const is_post_deneb = false
    voluntary_exit_signature_fork(
      is_post_deneb, state_fork, capella_fork_version)

func get_voluntary_exit_signature*(
    fork: Fork, genesis_validators_root: Eth2Digest,
    voluntary_exit: VoluntaryExit,
    privkey: ValidatorPrivKey): CookedSig =
  let signing_root = compute_voluntary_exit_signing_root(
    fork, genesis_validators_root, voluntary_exit)

  blsSign(privkey, signing_root.data)

proc verify_voluntary_exit_signature*(
    fork: Fork, genesis_validators_root: Eth2Digest,
    voluntary_exit: VoluntaryExit,
    pubkey: ValidatorPubKey | CookedPubKey, signature: SomeSig): bool =
  withTrust(signature):
    let signing_root = compute_voluntary_exit_signing_root(
      fork, genesis_validators_root, voluntary_exit)

    blsVerify(pubkey, signing_root.data, signature)

# https://github.com/ethereum/consensus-specs/blob/v1.5.0-alpha.10/specs/altair/validator.md#prepare-sync-committee-message
func compute_sync_committee_message_signing_root*(
    fork: Fork, genesis_validators_root: Eth2Digest,
    slot: Slot, beacon_block_root: Eth2Digest): Eth2Digest =
  let domain = get_domain(
    fork, DOMAIN_SYNC_COMMITTEE, slot.epoch, genesis_validators_root)
  compute_signing_root(beacon_block_root, domain)

func get_sync_committee_message_signature*(
    fork: Fork, genesis_validators_root: Eth2Digest,
    slot: Slot, beacon_block_root: Eth2Digest,
    privkey: ValidatorPrivKey): CookedSig =
  let signing_root = compute_sync_committee_message_signing_root(
    fork, genesis_validators_root, slot, beacon_block_root)

  blsSign(privkey, signing_root.data)

proc verify_sync_committee_message_signature*(
    fork: Fork, genesis_validators_root: Eth2Digest,
    slot: Slot, beacon_block_root: Eth2Digest,
    pubkey: ValidatorPubKey | CookedPubKey, signature: SomeSig): bool =
  let signing_root = compute_sync_committee_message_signing_root(
    fork, genesis_validators_root, slot, beacon_block_root)

  blsVerify(pubkey, signing_root.data, signature)

proc verify_sync_committee_signature*(
    fork: Fork, genesis_validators_root: Eth2Digest,
    slot: Slot, beacon_block_root: Eth2Digest,
    pubkeys: auto, signature: SomeSig): bool =
  let signing_root = compute_sync_committee_message_signing_root(
    fork, genesis_validators_root, slot, beacon_block_root)

  blsFastAggregateVerify(pubkeys, signing_root.data, signature)

# https://github.com/ethereum/consensus-specs/blob/v1.5.0-alpha.10/specs/altair/validator.md#aggregation-selection
func compute_sync_committee_selection_proof_signing_root*(
    fork: Fork, genesis_validators_root: Eth2Digest,
    slot: Slot, subcommittee_index: SyncSubcommitteeIndex): Eth2Digest =
  let
    domain = get_domain(fork, DOMAIN_SYNC_COMMITTEE_SELECTION_PROOF,
                        slot.epoch, genesis_validators_root)
    signing_data = SyncAggregatorSelectionData(
      slot: slot,
      subcommittee_index: uint64 subcommittee_index)
  compute_signing_root(signing_data, domain)

func get_sync_committee_selection_proof*(
    fork: Fork, genesis_validators_root: Eth2Digest,
    slot: Slot, subcommittee_index: SyncSubcommitteeIndex,
    privkey: ValidatorPrivKey): CookedSig =
  let signing_root = compute_sync_committee_selection_proof_signing_root(
    fork, genesis_validators_root, slot, subcommittee_index)

  blsSign(privkey, signing_root.data)

proc verify_sync_committee_selection_proof*(
    fork: Fork, genesis_validators_root: Eth2Digest,
    slot: Slot, subcommittee_index: SyncSubcommitteeIndex,
    pubkey: ValidatorPubKey | CookedPubKey, signature: SomeSig): bool =
  withTrust(signature):
    let signing_root = compute_sync_committee_selection_proof_signing_root(
      fork, genesis_validators_root, slot, subcommittee_index)

    blsVerify(pubkey, signing_root.data, signature)

# https://github.com/ethereum/consensus-specs/blob/v1.6.0-alpha.0/specs/altair/validator.md#signature
func compute_contribution_and_proof_signing_root*(
    fork: Fork, genesis_validators_root: Eth2Digest,
    msg: ContributionAndProof): Eth2Digest =
  let domain = get_domain(fork, DOMAIN_CONTRIBUTION_AND_PROOF,
                          msg.contribution.slot.epoch,
                          genesis_validators_root)
  compute_signing_root(msg, domain)

proc get_contribution_and_proof_signature*(
    fork: Fork, genesis_validators_root: Eth2Digest,
    msg: ContributionAndProof,
    privkey: ValidatorPrivKey): CookedSig =
  let signing_root = compute_contribution_and_proof_signing_root(
    fork, genesis_validators_root, msg)

  blsSign(privkey, signing_root.data)

# https://github.com/ethereum/consensus-specs/blob/v1.5.0-beta.2/specs/altair/validator.md#aggregation-selection
func is_sync_committee_aggregator*(signature: ValidatorSig): bool =
  let
    signatureDigest = eth2digest(signature.blob)
    modulo = max(1'u64, (SYNC_COMMITTEE_SIZE div SYNC_COMMITTEE_SUBNET_COUNT) div TARGET_AGGREGATORS_PER_SYNC_SUBCOMMITTEE)
  bytes_to_uint64(signatureDigest.data.toOpenArray(0, 7)) mod modulo == 0

proc verify_contribution_and_proof_signature*(
    fork: Fork, genesis_validators_root: Eth2Digest,
    msg: ContributionAndProof,
    pubkey: ValidatorPubKey | CookedPubKey, signature: SomeSig): bool =
  let signing_root = compute_contribution_and_proof_signing_root(
    fork, genesis_validators_root, msg)

  blsVerify(pubkey, signing_root.data, signature)

# https://github.com/ethereum/builder-specs/blob/v0.4.0/specs/bellatrix/builder.md#signing
func compute_builder_signing_root(
    genesis_fork_version: Version,
      msg: fulu_mev.BuilderBid | ValidatorRegistrationV1): Eth2Digest =
  # Fork = none in spec which means GENESIS_FORK_VERSION:
  # https://github.com/ethereum/consensus-specs/blob/v1.6.0-alpha.4/specs/phase0/beacon-chain.md#compute_domain
  let domain = compute_domain(
    DOMAIN_APPLICATION_BUILDER, genesis_fork_version, ZERO_HASH)
  compute_signing_root(msg, domain)

proc get_builder_signature*(
    genesis_fork_version: Version,
    msg: ValidatorRegistrationV1, privkey: ValidatorPrivKey):
    CookedSig =
  let signing_root = compute_builder_signing_root(genesis_fork_version, msg)
  blsSign(privkey, signing_root.data)

proc verify_builder_signature*(
    genesis_fork_version: Version,
    msg: fulu_mev.BuilderBid | ValidatorRegistrationV1,
    pubkey: ValidatorPubKey | CookedPubKey, signature: SomeSig): bool =
  let signing_root = compute_builder_signing_root(genesis_fork_version, msg)
  blsVerify(pubkey, signing_root.data, signature)

# https://github.com/ethereum/consensus-specs/blob/v1.6.0-alpha.0/specs/capella/beacon-chain.md#new-process_bls_to_execution_change
func compute_bls_to_execution_change_signing_root*(
    genesis_fork_version: Version, genesis_validators_root: Eth2Digest,
    msg: BLSToExecutionChange): Eth2Digest =
  # Fork-agnostic domain since address changes are valid across forks
  let domain = compute_domain(
    DOMAIN_BLS_TO_EXECUTION_CHANGE, genesis_fork_version, genesis_validators_root)
  compute_signing_root(msg, domain)

proc get_bls_to_execution_change_signature*(
    genesis_fork_version: Version, genesis_validators_root: Eth2Digest,
    msg: BLSToExecutionChange, privkey: ValidatorPrivKey):
    CookedSig =
  let signing_root = compute_bls_to_execution_change_signing_root(
    genesis_fork_version, genesis_validators_root, msg)
  blsSign(privkey, signing_root.data)

proc verify_bls_to_execution_change_signature*(
    genesis_fork_version: Version, genesis_validators_root: Eth2Digest,
    msg: SignedBLSToExecutionChange,
    pubkey: ValidatorPubKey | CookedPubKey, signature: SomeSig): bool =
  let signing_root = compute_bls_to_execution_change_signing_root(
    genesis_fork_version, genesis_validators_root, msg.message)
  blsVerify(pubkey, signing_root.data, signature)

# https://github.com/ethereum/consensus-specs/blob/v1.7.0-alpha.12/specs/gloas/beacon-chain.md#new-verify_execution_payload_bid_signature
func compute_execution_payload_bid_signing_root*(
    fork: Fork, genesis_validators_root: Eth2Digest, epoch: Epoch,
    msg: gloas.ExecutionPayloadBid): Eth2Digest =
  let
    domain = get_domain(
      fork, DOMAIN_BEACON_BUILDER, epoch, genesis_validators_root)
  compute_signing_root(msg, domain)

func get_execution_payload_bid_signature*(
    fork: Fork, genesis_validators_root: Eth2Digest,
    epoch: Epoch, msg: gloas.ExecutionPayloadBid,
    privkey: ValidatorPrivKey): CookedSig =
  let signing_root = compute_execution_payload_bid_signing_root(
    fork, genesis_validators_root, epoch, msg)
  blsSign(privkey, signing_root.data)

# https://github.com/ethereum/consensus-specs/blob/v1.7.5/specs/izar/builder.md#constructing-the-signedexecutionpayloadbid
func get_execution_payload_bid_signature*(
    fork: Fork, genesis_validators_root: Eth2Digest,
    epoch: Epoch, msg: gloas.ExecutionPayloadBid,
    privkey: LeanXmssSecretKey, leaf_index: uint64):
    Result[XMSSSignature, cstring] =
  let signing_root = compute_execution_payload_bid_signing_root(
    fork, genesis_validators_root, epoch, msg)
  xmss_sign(privkey, leaf_index, signing_root)

proc verify_execution_payload_bid_signature*(
    fork: Fork, genesis_validators_root: Eth2Digest,
    epoch: Epoch, msg: gloas.ExecutionPayloadBid,
    pubkey: ValidatorPubKey | CookedPubKey,
    signature: SomeSig): bool =
  let signing_root = compute_execution_payload_bid_signing_root(
    fork, genesis_validators_root, epoch, msg)
  blsVerify(pubkey, signing_root.data, signature)

# https://github.com/ethereum/consensus-specs/blob/v1.7.0-alpha.12/specs/gloas/beacon-chain.md#new-verify_execution_payload_envelope_signature
func compute_execution_payload_envelope_signing_root*(
    fork: Fork, genesis_validators_root: Eth2Digest, epoch: Epoch,
    msg: gloas.ExecutionPayloadEnvelope |
         gloas.TrustedExecutionPayloadEnvelope |
         heze.ExecutionPayloadEnvelope | heze.TrustedExecutionPayloadEnvelope |
         PqExecutionPayloadEnvelope | PqTrustedExecutionPayloadEnvelope):
    Eth2Digest =
  let
    domain = get_domain(
      fork, DOMAIN_BEACON_BUILDER, epoch, genesis_validators_root)
  compute_signing_root(msg, domain)

func get_execution_payload_envelope_signature*(
    fork: Fork, genesis_validators_root: Eth2Digest, epoch: Epoch,
    msg: gloas.ExecutionPayloadEnvelope | heze.ExecutionPayloadEnvelope,
    privkey: ValidatorPrivKey): CookedSig =
  let signing_root = compute_execution_payload_envelope_signing_root(
    fork, genesis_validators_root, epoch, msg)
  blsSign(privkey, signing_root.data)

# https://github.com/ethereum/consensus-specs/blob/v1.7.5/specs/izar/builder.md#constructing-the-signedexecutionpayloadenvelope
func get_execution_payload_envelope_signature*(
    fork: Fork, genesis_validators_root: Eth2Digest, epoch: Epoch,
    msg: izar.ExecutionPayloadEnvelope,
    privkey: LeanXmssSecretKey, leaf_index: uint64):
    Result[XMSSSignature, cstring] =
  let signing_root = compute_execution_payload_envelope_signing_root(
    fork, genesis_validators_root, epoch, msg)
  xmss_sign(privkey, leaf_index, signing_root)

proc verify_execution_payload_envelope_signature*(
    fork: Fork, genesis_validators_root: Eth2Digest, epoch: Epoch,
    msg: gloas.ExecutionPayloadEnvelope | gloas.TrustedExecutionPayloadEnvelope |
         heze.ExecutionPayloadEnvelope | heze.TrustedExecutionPayloadEnvelope,
    pubkey: ValidatorPubKey | CookedPubKey, signature: SomeSig): bool =
  withTrust(signature):
    let signing_root = compute_execution_payload_envelope_signing_root(
      fork, genesis_validators_root, epoch, msg)
    blsVerify(pubkey, signing_root.data, signature)

# https://github.com/ethereum/consensus-specs/blob/v1.7.4/specs/izar/beacon-chain.md#modified-verify_execution_payload_envelope_signature
func verify_execution_payload_envelope_signature*(
    fork: Fork, genesis_validators_root: Eth2Digest, epoch: Epoch,
    msg: izar.ExecutionPayloadEnvelope | izar.TrustedExecutionPayloadEnvelope,
    pubkey: XMSSPubkey, signature: XMSSSignature): bool =
  let signing_root = compute_execution_payload_envelope_signing_root(
    fork, genesis_validators_root, epoch, msg)
  xmss_verify(pubkey, signing_root, signature)

# https://github.com/ethereum/consensus-specs/blob/v1.6.1/specs/gloas/validator.md#constructing-a-payload-attestation
func compute_payload_attestation_message_signing_root*(
    fork: Fork, genesis_validators_root: Eth2Digest,
    data: PayloadAttestationData): Eth2Digest =
  let
    epoch = data.slot.epoch
    domain = get_domain(
      fork, DOMAIN_PTC_ATTESTER, epoch, genesis_validators_root)
  compute_signing_root(data, domain)

func get_payload_attestation_message_signature*(
    fork: Fork, genesis_validators_root: Eth2Digest,
    data: PayloadAttestationData,
    privkey: ValidatorPrivKey): CookedSig =
  let signing_root = compute_payload_attestation_message_signing_root(
    fork, genesis_validators_root, data)
  blsSign(privkey, signing_root.data)

# https://github.com/ethereum/consensus-specs/blob/v1.7.5/specs/izar/validator.md#constructing-the-payloadattestationmessage
func get_payload_attestation_message_signature*(
    fork: Fork, genesis_validators_root: Eth2Digest,
    data: PayloadAttestationData,
    privkey: LeanXmssSecretKey, leaf_index: uint64):
    Result[XMSSSignature, cstring] =
  let signing_root = compute_payload_attestation_message_signing_root(
    fork, genesis_validators_root, data)
  xmss_sign(privkey, leaf_index, signing_root)

proc verify_payload_attestation_message_signature*(
    fork: Fork, genesis_validators_root: Eth2Digest,
    data: PayloadAttestationData,
    pubkey: ValidatorPubKey | CookedPubKey, signature: SomeSig): bool =
  let signing_root = compute_payload_attestation_message_signing_root(
    fork, genesis_validators_root, data)
  blsVerify(pubkey, signing_root.data, signature)

func verify_payload_attestation_message_signature*(
    fork: Fork, genesis_validators_root: Eth2Digest,
    data: PayloadAttestationData,
    pubkey: XMSSPubkey, signature: XMSSSignature): bool =
  let signing_root = compute_payload_attestation_message_signing_root(
    fork, genesis_validators_root, data)
  xmss_verify(pubkey, signing_root, signature)

# https://github.com/ethereum/consensus-specs/blob/v1.7.4/specs/gloas/validator.md#broadcasting-signedproposerpreferences
func compute_proposer_preferences_signing_root*(
    fork: Fork, genesis_validators_root: Eth2Digest,
    data: ProposerPreferences): Eth2Digest =
  let
    epoch = data.proposal_slot.epoch
    domain = get_domain(
      fork, DOMAIN_PROPOSER_PREFERENCES, epoch, genesis_validators_root)
  compute_signing_root(data, domain)

func get_proposer_preferences_signature*(
    fork: Fork, genesis_validators_root: Eth2Digest,
    data: ProposerPreferences,
    privkey: ValidatorPrivKey): CookedSig =
  let signing_root = compute_proposer_preferences_signing_root(
    fork, genesis_validators_root, data)
  blsSign(privkey, signing_root.data)

# https://github.com/ethereum/consensus-specs/blob/v1.7.5/specs/izar/validator.md#broadcasting-signedproposerpreferences
func get_proposer_preferences_signature*(
    fork: Fork, genesis_validators_root: Eth2Digest,
    data: ProposerPreferences,
    privkey: LeanXmssSecretKey, leaf_index: uint64):
    Result[XMSSSignature, cstring] =
  let signing_root = compute_proposer_preferences_signing_root(
    fork, genesis_validators_root, data)
  xmss_sign(privkey, leaf_index, signing_root)

proc verify_proposer_preferences_signature*(
    fork: Fork, genesis_validators_root: Eth2Digest,
    data: ProposerPreferences,
    pubkey: ValidatorPubKey | CookedPubKey, signature: SomeSig): bool =
  let signing_root = compute_proposer_preferences_signing_root(
    fork, genesis_validators_root, data)
  blsVerify(pubkey, signing_root.data, signature)

func verify_proposer_preferences_signature*(
    fork: Fork, genesis_validators_root: Eth2Digest,
    data: ProposerPreferences,
    pubkey: XMSSPubkey, signature: XMSSSignature): bool =
  let signing_root = compute_proposer_preferences_signing_root(
    fork, genesis_validators_root, data)
  xmss_verify(pubkey, signing_root, signature)

# https://github.com/ethereum/builder-specs/blob/5aef563dc3532a5009fef02bae97ca563ec28e5b/specs/gloas/builder.md#signing
func compute_builder_request_auth*(
    genesis_fork_version: Version, msg: BuilderRequestAuth): Eth2Digest =
  let domain = compute_domain(DOMAIN_BUILDER_REQUEST_AUTH, genesis_fork_version)
  compute_signing_root(msg, domain)

func get_builder_request_auth_signature*(
    genesis_fork_version: Version,
    msg: BuilderRequestAuth, privkey: ValidatorPrivKey): CookedSig =
  let signing_root = compute_builder_request_auth(
    genesis_fork_version, msg)
  blsSign(privkey, signing_root.data)

proc verify_builder_request_auth_signature*(
    genesis_fork_version: Version, msg: BuilderRequestAuth,
    pubkey: ValidatorPubKey | CookedPubKey, signature: SomeSig): bool =
  let signing_root = compute_builder_request_auth(
    genesis_fork_version, msg)
  blsVerify(pubkey, signing_root.data, signature)

# PQ: leanXMSS signatures
# https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/izar/validator.md#protection-best-practices
#
# [Modified in Izar:EIP8530] A message is signed at any leaf the signer has not
# used yet, see `get_next_xmss_leaf_index`, and verified at the leaf that its
# signature carries (`xmss_verify`).

# https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/izar/validator.md#signature
func get_block_signature*(
    fork: Fork, genesis_validators_root: Eth2Digest, slot: Slot,
    root: Eth2Digest, privkey: XMSSSecretKeyRef,
    leaf_index: uint64): Opt[XMSSSignature] =
  let signing_root = compute_block_signing_root(
    fork, genesis_validators_root, slot, root)
  privkey.sign(leaf_index, signing_root.data)

# https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/izar/validator.md#signature-1
func get_attestation_signature*(
    fork: Fork, genesis_validators_root: Eth2Digest,
    attestation_data: AttestationData,
    privkey: XMSSSecretKeyRef, leaf_index: uint64): Opt[XMSSSignature] =
  let signing_root = compute_attestation_signing_root(
    fork, genesis_validators_root, attestation_data)
  privkey.sign(leaf_index, signing_root.data)

# https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/izar/builder.md#constructing-the-signedexecutionpayloadbid
func get_execution_payload_bid_signature*(
    fork: Fork, genesis_validators_root: Eth2Digest,
    epoch: Epoch, msg: gloas.ExecutionPayloadBid,
    privkey: XMSSSecretKeyRef, leaf_index: uint64): Opt[XMSSSignature] =
  let signing_root = compute_execution_payload_bid_signing_root(
    fork, genesis_validators_root, epoch, msg)
  privkey.sign(leaf_index, signing_root.data)

# https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/izar/beacon-chain.md#modified-verify_execution_payload_bid_signature
func verify_execution_payload_bid_signature*(
    fork: Fork, genesis_validators_root: Eth2Digest,
    epoch: Epoch, msg: gloas.ExecutionPayloadBid,
    pubkey: XMSSPubkey, signature: XMSSSignature): bool =
  let signing_root = compute_execution_payload_bid_signing_root(
    fork, genesis_validators_root, epoch, msg)
  {.noSideEffect.}:
    verifyAnyLeaf(pubkey, signing_root.data, signature)

# https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/izar/builder.md#constructing-the-signedexecutionpayloadenvelope
func get_execution_payload_envelope_signature*(
    fork: Fork, genesis_validators_root: Eth2Digest,
    epoch: Epoch, msg: PqExecutionPayloadEnvelope,
    privkey: XMSSSecretKeyRef, leaf_index: uint64): Opt[XMSSSignature] =
  let signing_root = compute_execution_payload_envelope_signing_root(
    fork, genesis_validators_root, epoch, msg)
  privkey.sign(leaf_index, signing_root.data)

# https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/izar/validator.md#constructing-the-payloadattestationmessage
func get_payload_attestation_message_signature*(
    fork: Fork, genesis_validators_root: Eth2Digest,
    data: PayloadAttestationData,
    privkey: XMSSSecretKeyRef, leaf_index: uint64): Opt[XMSSSignature] =
  let signing_root = compute_payload_attestation_message_signing_root(
    fork, genesis_validators_root, data)
  privkey.sign(leaf_index, signing_root.data)

# https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/izar/validator.md#broadcasting-signedproposerpreferences
func get_proposer_preferences_signature*(
    fork: Fork, genesis_validators_root: Eth2Digest,
    data: ProposerPreferences,
    privkey: XMSSSecretKeyRef, leaf_index: uint64): Opt[XMSSSignature] =
  let signing_root = compute_proposer_preferences_signing_root(
    fork, genesis_validators_root, data)
  privkey.sign(leaf_index, signing_root.data)
