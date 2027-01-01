# beacon_chain
# Copyright (c) 2018-2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

## This module contains signature verification helpers corresponding to those
## in signatures.nim, for use with signature sets / batch signature verification
## The functions follow the same structure and use the same arguments, except
## that the flow is split into separate collection and verification steps.

import
  # Status lib
  blscurve,
  stew/byteutils,
  results,
  bearssl/rand,
  # Internal
  ./[helpers, beaconstate, forks, signatures],
  ./datatypes/[altair, bellatrix, phase0]

export results, rand, altair, phase0, signatures

const hasThreadSupport = compileOption("threads")

when hasThreadSupport:
  import taskpools
  export taskpools

type
  BatchVerifier* = object
    sigVerifCache*: BatchedBLSVerifierCache
      ## A cache for batch BLS signature verification contexts
    rng*: ref HmacDrbgContext
      ## A reference to the Nimbus application-wide RNG
    when hasThreadSupport:
      taskpool*: Taskpool

when hasThreadSupport:
  proc init*(
      T: type BatchVerifier, rng: ref HmacDrbgContext, taskpool: Taskpool
  ): BatchVerifier =
    BatchVerifier(
      sigVerifCache: BatchedBLSVerifierCache.init(taskpool),
      rng: rng,
      taskpool: taskpool,
    )

  proc new*(
      T: type BatchVerifier, rng: ref HmacDrbgContext, taskpool: Taskpool
  ): ref BatchVerifier =
    (ref BatchVerifier)(
      sigVerifCache: BatchedBLSVerifierCache.init(taskpool),
      rng: rng,
      taskpool: taskpool,
    )

else:
  proc init*(T: type BatchVerifier, rng: ref HmacDrbgContext): BatchVerifier =
    BatchVerifier(sigVerifCache: BatchedBLSVerifierCache.init(), rng: rng)

  proc new*(T: type BatchVerifier, rng: ref HmacDrbgContext): ref BatchVerifier =
    (ref BatchVerifier)(sigVerifCache: BatchedBLSVerifierCache.init(), rng: rng)

func `$`*(s: SignatureSet): string =
  "(pubkey: 0x" & s.pubkey.toHex() &
    ", signing_root: 0x" & s.message.toHex() &
    ", signature: 0x" & s.signature.toHex() & ')'

# Important:
#   - Due to lazy loading, when we do crypto verification
#     and only then state-transition verification,
#     there is no guarantee that pubkeys and signatures received are valid
#     unlike when Nimbus did eager loading which ensured they were correct beforehand

func init(T: type SignatureSet,
    pubkey: CookedPubKey, signing_root: Eth2Digest,
    signature: CookedSig): T =
  ## Add a new signature set triplet (pubkey, message, signature)
  ## to a collection of signature sets for batch verification.
  (
    blscurve.PublicKey(pubkey),
    signing_root.data,
    blscurve.Signature(signature)
  )

func load(
    validatorKeys: openArray[ImmutableValidatorData2],
    validators: openArray[Validator],
    index: ValidatorIndex | uint64): Opt[CookedPubKey] =
  if index.uint64 < validatorKeys.lenu64:
    Opt.some(validatorKeys[index.int].pubkey)
  elif index.uint64 < validators.lenu64:
    Opt.some(validators[index.int].pubkey.loadValid())
  else:
    Opt.none(CookedPubKey)

func aggregateAttesters(
      validatorIndices: openArray[uint64|ValidatorIndex],
      validatorKeys: openArray[ImmutableValidatorData2],
      validators: openArray[Validator],
     ): Result[CookedPubKey, cstring] =
  if validatorIndices.len == 0:
    # Aggregation spec requires non-empty collection
    # - https://tools.ietf.org/html/draft-irtf-cfrg-bls-signature-04
    # Consensus specs require at least one attesting index in attestation
    # - https://github.com/ethereum/consensus-specs/blob/v1.5.0-alpha.8/specs/phase0/beacon-chain.md#is_valid_indexed_attestation
    return err("aggregateAttesters: no attesting indices")

  let
    firstKey = validatorKeys.load(validators, validatorIndices[0]).valueOr:
      return err("aggregateAttesters: invalid attesting index")

  var attestersAgg{.noinit.}: AggregatePublicKey

  attestersAgg.init(firstKey)
  for i in 1 ..< validatorIndices.len:
    let key = validatorKeys.load(validators, validatorIndices[i]).valueOr:
      return err("aggregateAttesters: invalid attesting index")
    attestersAgg.aggregate(key)

  ok(finish(attestersAgg))

func aggregateAttesters(
      validatorIndices: openArray[uint64|ValidatorIndex],
      bits: auto,
      validatorKeys: openArray[ImmutableValidatorData2],
      validators: openArray[Validator],
     ): Result[CookedPubKey, cstring] =
  if validatorIndices.len == 0:
    # Aggregation spec requires non-empty collection
    # - https://tools.ietf.org/html/draft-irtf-cfrg-bls-signature-04
    # Consensus specs require at least one attesting index in attestation
    # - https://github.com/ethereum/consensus-specs/blob/v1.5.0-beta.4/specs/phase0/beacon-chain.md#is_valid_indexed_attestation
    return err("aggregateAttesters: no attesting indices")

  var attestersAgg{.noinit.}: AggregatePublicKey

  var inited = false
  for i in 0..<bits.len:
    if bits[i]:
      let key = validatorKeys.load(validators, validatorIndices[i]).valueOr:
        return err("aggregateAttesters: invalid attesting index")
      if inited:
        attestersAgg.aggregate(key)
      else:
        attestersAgg.init(key)
        inited = true

  if not inited:
    return err("aggregateAttesters:no attesting indices")

  ok(finish(attestersAgg))

func committeeAggregate(
    shufflingRef: ShufflingRef, committee: uint64, members: Slice[int],
    validatorKeys: openArray[ImmutableValidatorData2]): Opt[CookedPubKey] =
  template shuffled: untyped = shufflingRef.shuffled_active_validator_indices
  if shufflingRef.committee_aggregates[committee.int].isNone():
    var sum {.noinit.}: AggregatePublicKey
    sum.init(? validatorKeys.load(shuffled[members.a]))
    for i in members.a + 1 .. members.b:
      sum.aggregate(? validatorKeys.load(shuffled[i]))
    shufflingRef.committee_aggregates[committee.int] = Opt.some(finish(sum))

  shufflingRef.committee_aggregates[committee.int]

func subtractNonParticipants*(
    shufflingRef: ShufflingRef,
    slot: Slot,
    committee_bits: AttestationCommitteeBits,
    aggregation_bits: electra.AggregationBits | gloas.AggregationBits,
    validatorKeys: openArray[ImmutableValidatorData2]): Opt[CookedPubKey] =
  ## Return the sum of the attesters' public keys by removing non-participants
  ## from the sums of the selected committees.
  ##
  ## Returns `none` if adding up the attesters is cheaper, or if the attestation
  ## doesn't match the shuffling. Attestations in blocks get here before
  ## `check_attestation`, so it's up to the caller to handle them like any other
  ## attestation that doesn't take this path.
  if shufflingRef == nil or shufflingRef.epoch != slot.epoch:
    return Opt.none(CookedPubKey)

  template shuffled: untyped = shufflingRef.shuffled_active_validator_indices
  template sums: untyped = shufflingRef.committee_aggregates

  let
    active_validators = shuffled.lenu64
    committees_per_slot = get_committee_count_per_slot(active_validators)
    committee_count = committees_per_slot * SLOTS_PER_EPOCH
    first_committee = (slot mod SLOTS_PER_EPOCH) * committees_per_slot

  if sums.len == 0:
    sums.setLen(committee_count.int)
  elif sums.lenu64 != committee_count:
    return Opt.none(CookedPubKey)

  var num_committees, num_members = 0
  for index in get_committee_indices(committee_bits):
    if index.uint64 >= committees_per_slot:
      return Opt.none(CookedPubKey)
    num_committees += 1
    num_members += compute_committee_len(
      active_validators, first_committee + index.uint64, committee_count).int

  if aggregation_bits.len != num_members:
    return Opt.none(CookedPubKey)

  let
    num_attesters = aggregation_bits.countOnes()
    num_missed = num_members - num_attesters
  if num_committees + num_missed >= num_attesters:
    return Opt.none(CookedPubKey)

  var
    committeesAgg {.noinit.}: AggregatePublicKey
    inited = false
    missed = newSeqOfCap[CookedPubKey](num_missed)
    committee_offset = 0
  for index in get_committee_indices(committee_bits):
    let
      committee = first_committee + index.uint64
      slice = compute_committee_slice(
        active_validators, committee, committee_count)
      key = ? shufflingRef.committeeAggregate(committee, slice, validatorKeys)

    if inited:
      committeesAgg.aggregate(key)
    else:
      committeesAgg.init(key)
      inited = true

    for i in slice:
      if not aggregation_bits[committee_offset + i - slice.a]:
        missed.add(? validatorKeys.load(shuffled[i]))
    committee_offset += slice.len

  Opt.some(finish(committeesAgg).subtractAll(missed))

func aggregateAttesters(
    state: ForkyHashedBeaconState,
    attestation: phase0.Attestation | electra.Attestation | gloas.Attestation,
    validatorKeys: openArray[ImmutableValidatorData2],
    cache: var StateCache): Result[CookedPubKey, cstring] =
  when attestation isnot phase0.Attestation:
    let
      epoch = attestation.data.slot.epoch
      shufflingRef = cache.shufflings.getOrDefault(epoch)

    # The shuffling and its sums are shared between states, so make sure that
    # they belong to this one - the rest of `cache` doesn't come into it
    if shufflingRef != nil and shufflingRef.attester_dependent_root ==
        state.dependent_root(epoch.get_previous_epoch):
      shufflingRef.subtractNonParticipants(
          attestation.data.slot, attestation.committee_bits,
          attestation.aggregation_bits, validatorKeys).isErrOr:
        return ok(value)

  aggregateAttesters(
    state.data.get_attesting_indices(attestation, cache), validatorKeys,
    state.data.validators.asSeq)

# https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.4/specs/altair/beacon-chain.md#sync-aggregate-processing
proc aggregateSyncCommittee(
    sync_committee: SyncCommittee,
    validatorIndices: openArray[ValidatorIndex],
    bits: BitArray[SYNC_COMMITTEE_SIZE],
    validatorKeys: openArray[ImmutableValidatorData2],
    validators: openArray[Validator],
): Result[CookedPubKey, cstring] =
  let
    num_attesters = bits.countOnes()
    num_missed = SYNC_COMMITTEE_SIZE - num_attesters

  if 1 + num_missed < num_attesters:
    let full = sync_committee.aggregate_pubkey.loadWithCache()
    if full.isSome():
      var missed = newSeqOfCap[CookedPubKey](num_missed)
      for i in 0 ..< SYNC_COMMITTEE_SIZE:
        if not bits[i]:
          let key = validatorKeys.load(validators, validatorIndices[i]).valueOr:
            return err("aggregateSyncCommittee: invalid attesting index")
          missed.add key
      return ok(full.get().subtractAll(missed))

  aggregateAttesters(validatorIndices, bits, validatorKeys, validators)

# Public API
# ------------------------------------------------------

# See also: verify_slot_signature
func slot_signature_set*(
    fork: Fork, genesis_validators_root: Eth2Digest, slot: Slot,
    pubkey: CookedPubKey, signature: CookedSig): SignatureSet =
  let signing_root = compute_slot_signing_root(
    fork, genesis_validators_root, slot)

  SignatureSet.init(pubkey, signing_root, signature)

# See also: verify_epoch_signature
func epoch_signature_set*(
   fork: Fork, genesis_validators_root: Eth2Digest, epoch: Epoch,
    pubkey: CookedPubKey, signature: CookedSig): SignatureSet =
  let signing_root = compute_epoch_signing_root(
    fork, genesis_validators_root, epoch)

  SignatureSet.init(pubkey, signing_root, signature)

# See also: verify_block_signature
func block_signature_set*(
    fork: Fork, genesis_validators_root: Eth2Digest, slot: Slot,
    blck: Eth2Digest | SomeForkyBeaconBlock | BeaconBlockHeader,
    pubkey: CookedPubKey, signature: CookedSig): SignatureSet =
  let signing_root = compute_block_signing_root(
    fork, genesis_validators_root, slot, blck)

  SignatureSet.init(pubkey, signing_root, signature)

# See also: verify_aggregate_and_proof_signature
func aggregate_and_proof_signature_set*(
    fork: Fork, genesis_validators_root: Eth2Digest,
    aggregate_and_proof:
      phase0.AggregateAndProof | electra.AggregateAndProof |
      gloas.AggregateAndProof,
    pubkey: CookedPubKey, signature: CookedSig): SignatureSet =
  let signing_root = compute_aggregate_and_proof_signing_root(
    fork, genesis_validators_root, aggregate_and_proof)

  SignatureSet.init(pubkey, signing_root, signature)

# See also: verify_attestation_signature
func attestation_signature_set*(
    fork: Fork, genesis_validators_root: Eth2Digest,
    attestation_data: AttestationData,
    pubkey: CookedPubKey, signature: CookedSig): SignatureSet =
  let signing_root = compute_attestation_signing_root(
    fork, genesis_validators_root, attestation_data)

  SignatureSet.init(pubkey, signing_root, signature)

func payload_attestation_signature_set*(
    fork: Fork, genesis_validators_root: Eth2Digest,
    payload_attestation_message: PayloadAttestationMessage,
    pubkey: CookedPubKey, signature: CookedSig): SignatureSet =
  let signing_root = compute_payload_attestation_message_signing_root(
    fork, genesis_validators_root, payload_attestation_message.data)

  SignatureSet.init(pubkey, signing_root, signature)

# See also: verify_voluntary_exit_signature
func voluntary_exit_signature_set*(
    fork: Fork, genesis_validators_root: Eth2Digest,
    voluntary_exit: VoluntaryExit,
    pubkey: CookedPubKey, signature: CookedSig): SignatureSet =
  let signing_root = compute_voluntary_exit_signing_root(
    fork, genesis_validators_root, voluntary_exit)

  SignatureSet.init(pubkey, signing_root, signature)

# See also: verify_sync_committee_message_signature
func sync_committee_message_signature_set*(
    fork: Fork, genesis_validators_root: Eth2Digest,
    slot: Slot, block_root: Eth2Digest,
    pubkey: CookedPubKey, signature: CookedSig): SignatureSet =
  let signing_root = compute_sync_committee_message_signing_root(
    fork, genesis_validators_root, slot, block_root)

  SignatureSet.init(pubkey, signing_root, signature)

# See also: verify_sync_committee_selection_proof
func sync_committee_selection_proof_set*(
    fork: Fork, genesis_validators_root: Eth2Digest,
    slot: Slot, subcommittee_index: SyncSubcommitteeIndex,
    pubkey: CookedPubKey, signature: CookedSig): SignatureSet =
  let signing_root = compute_sync_committee_selection_proof_signing_root(
    fork, genesis_validators_root, slot, subcommittee_index)

  SignatureSet.init(pubkey, signing_root, signature)

func contribution_and_proof_signature_set*(
    fork: Fork, genesis_validators_root: Eth2Digest,
    msg: ContributionAndProof,
    pubkey: CookedPubKey, signature: CookedSig): SignatureSet =
  let signing_root = compute_contribution_and_proof_signing_root(
    fork, genesis_validators_root, msg)

  SignatureSet.init(pubkey, signing_root, signature)

func bls_to_execution_change_signature_set*(
    genesis_fork_version: Version, genesis_validators_root: Eth2Digest,
    msg: BLSToExecutionChange,
    pubkey: CookedPubKey, signature: CookedSig): SignatureSet =
  let signing_root = compute_bls_to_execution_change_signing_root(
    genesis_fork_version, genesis_validators_root, msg)

  SignatureSet.init(pubkey, signing_root, signature)

proc collectProposerSignatureSet*(
  sigs: var seq[SignatureSet],
  blocks: openArray[ForkedSignedBeaconBlock],
  validatorKeys: openArray[ImmutableValidatorData2],
  fork: Fork,
  genesis_validators_root: Eth2Digest
): Result[void, string] =
  mixin load

  for forkedBlock in blocks:
    withBlck(forkedBlock):
      when consensusFork == ConsensusFork.Izar:
        # XMSS signatures cannot join a BLS batch; PQ blocks are verified by
        # `verifyPqBlockCrypto` or the state transition instead
        discard
      else:
        let
          proposerKey =
            validatorKeys.load(forkyBlck.message.proposer_index).valueOr:
              let msg = "collectProposerSignatureSet: " &
                        "invalid proposer index (" &
                        $forkyBlck.message.proposer_index & ")"
              return err(msg)
          signature =
            forkyBlck.signature.load().valueOr:
              let msg = "collectProposerSignatureSet: " &
                        "cannot load signature (" &
                        $ forkyBlck.signature & ")"
              return err(msg)
        sigs.add block_signature_set(
          fork, genesis_validators_root,
          forkyBlck.message.slot, forkyBlck.root,
          proposerKey, signature)
  ok()

proc collectSignatureSets*(
       sigs: var seq[SignatureSet],
       signed_block: izar.SignedBeaconBlock,
       validatorKeys: openArray[ImmutableValidatorData2],
       state: ForkedHashedBeaconState,
       genesis_fork_version: Version,
       capella_fork_version: Version,
       cache: var StateCache): Result[void, cstring] =
  ## PQ blocks carry no BLS signature: see `verifyPqBlockCrypto`.
  ok()

proc collectSignatureSets*(
       sigs: var seq[SignatureSet],
       signed_block: ForkySignedBeaconBlock,
       validatorKeys: openArray[ImmutableValidatorData2],
       state: ForkedHashedBeaconState,
       genesis_fork_version: Version,
       capella_fork_version: Version,
       cache: var StateCache): Result[void, cstring] =
  ## Collect all signature verifications that process_block would normally do
  ## except deposits, in one go.
  ##
  ## This includes
  ## - Block proposer
  ## - Randao Reaveal
  ## - Proposer slashings
  ## - Attester slashings
  ## - Attestations
  ## - VoluntaryExits
  ## - SyncCommittee (Altair+)
  ## - BLS to execution changes (Capella+)
  ##
  ## We do not include deposits as they can be invalid while still leaving the
  ## block valid
  ##
  ## `validatorKeys` doesn't have to cover the validators that `state` doesn't
  ## share with every other branch, and should not: those are looked up in
  ## `state`.

  # Metadata
  # ----------------------------------------------------
  mixin load

  const consensusFork = ForkySignedBeaconBlock.kind
  template forkyState(): untyped =
    state.forky(consensusFork)
  template stateValidators(): untyped =
    forkyState.data.validators.asSeq

  let
    fork = forkyState.data.fork
    genesis_validators_root = forkyState.data.genesis_validators_root
    proposer_index = signed_block.message.proposer_index
    proposer_key = validatorKeys.load(stateValidators, proposer_index).valueOr:
      return err("collectSignatureSets: invalid proposer index")


  # 1. Block proposer
  # ----------------------------------------------------
  block:
    let sig = signed_block.signature.load.valueOr:
      return err("collectSignatureSets: cannot load signature")

    sigs.add block_signature_set(
      fork, genesis_validators_root, signed_block.message.slot, signed_block.root,
      proposer_key, sig,
    )

  # 2. Randao Reveal
  # ----------------------------------------------------
  block:
    let
      epoch = signed_block.message.slot.epoch()
      sig = signed_block.message.body.randao_reveal.load().valueOr:
        return err("collectSignatureSets: cannot load randao")
    sigs.add epoch_signature_set(
      fork, genesis_validators_root, epoch, proposer_key, sig
    )

  # 3. Proposer slashings
  # ----------------------------------------------------
  # Denial-of-service:
  #   SSZ deserialization guarantees that blocks received from random sources
  #   including peer or RPC
  #   have at most MAX_PROPOSER_SLASHINGS proposer slashings.
  for slashing in signed_block.message.body.proposer_slashings:
    # Proposed block 1
    block:
      let
        header = slashing.signed_header_1
        key = validatorKeys.load(
            stateValidators, header.message.proposer_index).valueOr:
          return err("collectSignatureSets: invalid slashing proposer index 1")
        sig = header.signature.load().valueOr:
          return err("collectSignatureSets: cannot load proposer slashing 1 signature")

      sigs.add block_signature_set(
        fork, genesis_validators_root, header.message.slot, header.message, key, sig
      )

    # Conflicting block 2
    block:
      let
        header = slashing.signed_header_2
        key = validatorKeys.load(
            stateValidators, header.message.proposer_index).valueOr:
          return err("collectSignatureSets: invalid slashing proposer index 2")
        sig = header.signature.load().valueOr:
          return err("collectSignatureSets: cannot load proposer slashing 2 signature")

      sigs.add block_signature_set(
        fork, genesis_validators_root, header.message.slot, header.message, key, sig
      )

  # 4. Attester slashings
  # ----------------------------------------------------
  # Denial-of-service:
  #   SSZ deserialization guarantees that blocks received from random sources
  #   including peer or RPC
  #   have at most MAX_ATTESTER_SLASHINGS attester slashings.
  for slashing in signed_block.message.body.attester_slashings:
    if slashing.attestation_1.attesting_indices.lenu64 >
        MAX_VALIDATORS_PER_COMMITTEE * MAX_COMMITTEES_PER_SLOT or
      slashing.attestation_2.attesting_indices.lenu64 >
        MAX_VALIDATORS_PER_COMMITTEE * MAX_COMMITTEES_PER_SLOT:
      return err("collectSignatureSets: too many attesting indices")

    # Attestation 1
    block:
      let
        key =
          ?aggregateAttesters(
            slashing.attestation_1.attesting_indices.asSeq(), validatorKeys,
            stateValidators
          )
        sig = slashing.attestation_1.signature.load().valueOr:
          return err("Invalid attestation slashing signature 1")
      sigs.add attestation_signature_set(
        fork, genesis_validators_root, slashing.attestation_1.data, key, sig
      )

    # Conflicting attestation 2
    block:
      let
        key =
          ?aggregateAttesters(
            slashing.attestation_2.attesting_indices.asSeq(), validatorKeys,
            stateValidators
          )
        sig = slashing.attestation_2.signature.load().valueOr:
          return err("Invalid attestation slashing signature 2")
      sigs.add attestation_signature_set(
        fork, genesis_validators_root, slashing.attestation_2.data, key, sig
      )

  # 5. Attestations
  # ----------------------------------------------------
  # Denial-of-service:
  #   SSZ deserialization guarantees that blocks received from random sources
  #   including peer or RPC
  #   have at most MAX_ATTESTATIONS attestations.
  for attestation in signed_block.message.body.attestations:
    let
      key = ?forkyState.aggregateAttesters(attestation, validatorKeys, cache)
      sig = attestation.signature.load().valueOr:
        return err("Invalid attestation signature")

    sigs.add attestation_signature_set(
      fork, genesis_validators_root, attestation.data, key, sig
    )

  # 6. VoluntaryExits
  # ----------------------------------------------------
  # Denial-of-service:
  #   SSZ deserialization guarantees that blocks received from random sources
  #   including peer or RPC
  #   have at most MAX_VOLUNTARY_EXITS voluntary exits.
  if signed_block.message.body.voluntary_exits.len > 0:
    # https://eips.ethereum.org/EIPS/eip-7044
    # https://github.com/ethereum/consensus-specs/blob/v1.4.0/specs/deneb/beacon-chain.md#modified-process_voluntary_exit
    let voluntary_exit_fork =
      consensusFork.voluntary_exit_signature_fork(fork, capella_fork_version)
    for volex in signed_block.message.body.voluntary_exits:
      let
        idx = volex.message.validator_index
        key = validatorKeys.load(stateValidators, idx).valueOr:
          return err("collectSignatureSets: invalid voluntary exit")
        sig = volex.signature.load.valueOr:
          return err("collectSignatureSets: cannot load voluntary exit signature")

      sigs.add voluntary_exit_signature_set(
        voluntary_exit_fork, genesis_validators_root, volex.message, key, sig
      )

  # 7. SyncAggregate
  # ----------------------------------------------------
  when consensusFork in ConsensusFork.Altair ..< ConsensusFork.Izar:
    if signed_block.message.body.sync_aggregate.sync_committee_bits.isZeros:
      if signed_block.message.body.sync_aggregate.sync_committee_signature !=
          ValidatorSig.infinity():
        return err(
          "collectSignatureSets: empty sync aggregates need signature of point at infinity"
        )
    else:
      let
        current_sync_committee =
          forkyState.data.get_sync_committee_cache(cache).current_sync_committee
        previous_slot = max(forkyState.data.slot, Slot(1)) - 1
        beacon_block_root = get_block_root_at_slot(forkyState.data, previous_slot)
        pubkey =
          ?aggregateSyncCommittee(
            forkyState.data.current_sync_committee, current_sync_committee,
            signed_block.message.body.sync_aggregate.sync_committee_bits, validatorKeys,
            stateValidators,
          )
        sig = signed_block.message.body.sync_aggregate.sync_committee_signature.load().valueOr:
          return err("collectSignatureSets: cannot load signature")

      sigs.add sync_committee_message_signature_set(
        fork, genesis_validators_root, previous_slot, beacon_block_root, pubkey, sig
      )

  # 8. BLS to execution changes
  when consensusFork in ConsensusFork.Capella .. ConsensusFork.Heze:
    for bls_change in signed_block.message.body.bls_to_execution_changes:
      # Otherwise, expensive loadWithCache can be spammed with irrelevant pubkeys
      ?check_bls_to_execution_change(
        genesis_fork_version, forkyState.data, bls_change, {skipBlsValidation}
      )

      let
        sig = bls_change.signature.load.valueOr:
          return
            err("collectSignatureSets: cannot load BLS to execution change signature")
        validator_pubkey = bls_change.message.from_bls_pubkey.loadWithCache.valueOr:
          return err("collectSignatureSets: cannot load BLS to execution change pubkey")

      sigs.add bls_to_execution_change_signature_set(
        genesis_fork_version, genesis_validators_root, bls_change.message,
        validator_pubkey, sig,
      )

  ok()

proc batchVerify*(verifier: var BatchVerifier, sigs: openArray[SignatureSet]): bool =
  let bytes = verifier.rng[].generate(array[32, byte])

  when hasThreadSupport:
    verifier.taskpool.batchVerify(verifier.sigVerifCache, sigs, bytes)
  else:
    verifier.sigVerifCache.batchVerifySerial(sigs, bytes)
