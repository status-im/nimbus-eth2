# beacon_chain
# Copyright (c) 2018-2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

## Utilities and logic for getting an execution payload from either engine or
## builder and then creating a block from the best one.
##
## In general, we ask both engine and builder for a payload then compare how
## much each would pay, selecting the most profitable one to proceed with.
##
## Once we have a payload, a consensus block is constructed that gets applied
## to a state to check that it's correct and to compute the post-state-root
## which is part of the block.
##
## With the state root in hand, we can go on to either sign the block when
## running a beacon validator or pass it to the validator client that will sign
## and then pass it back.
##
## Either way, signing is out of scope for this module.

# Implementation notes
#
# * Even though they are in theory redundant, we sometimes pass both
#   `consensusFork` and fork-specific `Forky*` types - this makes spelling the
#   return type slightly easier
# * Where support for earlier forks is dropped, we still accurately maintain
#   the fork where the feature was introduced - ie although at the time of
#   Deneb will have Deneb in their fork check.

{.push raises: [], gcsafe.}

import
  chronicles,
  results,
  ../consensus_object_pools/
    [attestation_pool, common_tools, consensus_manager, execution_payload_pool,
     payload_attestation_pool],
  ../spec/[forks, state_transition, state_transition_block],
  ../spec/mev/rest_mev_calls,
  ../beacon_chain_db,
  ../beacon_node

from eth/async_utils import awaitWithTimeout
from std/sequtils import mapIt
from std/times import Time, getTime
from stew/byteutils import fromBytes
from ../spec/beaconstate import
  get_block_root_at_slot, get_expected_withdrawals, latest_block_id,
  proposalExecutionHead

export results

type
  BuilderBidResult[BB: ForkyBuilderBid] = Result[BB, string]

  EngineBlock[BB: ForkyBeaconBlock, FB: ForkyBlobsBundle] = object
    blck*: BB
    executionValue*: Wei
    consensusValue*: UInt256
    blobsBundle*: FB

  BuilderBlock[BBB: ForkyBlindedBeaconBlock] = object
    blck*: BBB
    executionValue*: Wei
    consensusValue*: UInt256

  EngineBlockResult[BB: ForkyBeaconBlock, FB: ForkyBlobsBundle] =
    Result[EngineBlock[BB, FB], string]
  BuilderBlockResult[BBB: ForkyBlindedBeaconBlock] = Result[BuilderBlock[BBB], string]

  EngineBid*[consensusFork: static ConsensusFork] = object
    eps*: consensusFork.ExecutionPayloadForSigning
    # [Modified in Gloas:EIP8282]
    execution_requests*: consensusFork.ExecutionRequests

  Bids[consensusFork: static ConsensusFork] = object
    engineBid*: Opt[EngineBid[consensusFork]]
    builderBid*: Opt[consensusFork.BuilderBid]

  BoostFactorKind {.pure.} = enum
    Local
    Builder

  BoostFactor* = object
    case kind: BoostFactorKind
    of BoostFactorKind.Local:
      value8: uint8
    of BoostFactorKind.Builder:
      value64: uint64

  SelectedBid* = object
    bid*: gloas.SignedExecutionPayloadBid
    effectiveValue: Gwei
    url*: Opt[string]

  BidCandidate = object
    bid: gloas.SignedExecutionPayloadBid
    boost: uint64
    value: Gwei
    url: Opt[string]

func init*(t: typedesc[BoostFactor], value: uint8): BoostFactor =
  BoostFactor(kind: BoostFactorKind.Local, value8: value)

func init*(t: typedesc[BoostFactor], value: uint64): BoostFactor =
  BoostFactor(kind: BoostFactorKind.Builder, value64: value)

func toBidCandidate(
    bid: gloas.SignedExecutionPayloadBid,
    max_execution_payment: Gwei,
    min_bid: Gwei,
    builder_boost_factor: uint64,
    url: Opt[string]): Opt[BidCandidate] =
  let
    # Effective value caps the execution payment at the entry's
    # `max_execution_payment`.
    payment = min(bid.message.execution_payment, max_execution_payment)
    value =
      if (bid.message.value > Gwei(high(uint64)) - payment):
        Gwei(high(uint64))
      else:
        bid.message.value + payment
  if value >= min_bid:
    Opt.some(BidCandidate(
      bid: bid, boost: builder_boost_factor, value: value, url: url))
  else:
    Opt.none(BidCandidate)

func toBidCandidate(
    bid: gloas.SignedExecutionPayloadBid,
    max_execution_payment: Gwei,
    min_bid: Gwei,
    builder_boost_factor: uint64,
    url: Opt[BuilderUrlString]): Opt[BidCandidate] =
  toBidCandidate(
    bid, max_execution_payment, min_bid, builder_boost_factor,
    if url.isSome():
      Opt.some($url.get())
    else:
      Opt.none(string)
  )

func toBidCandidate(
    bid: gloas.SignedExecutionPayloadBid,
    min_bid: Gwei,
    builder_boost_factor: uint64): Opt[BidCandidate] =
  ## This is used for bids via gossip, they should have zero execution_payment
  ## as per the gossip validation.
  bid.toBidCandidate(Gwei(0), min_bid, builder_boost_factor, Opt.none(string))

func builderBetterBid*(
    localBlockValueBoost: uint8, builderValue: UInt256, engineValue: Wei
): bool =
  # Scale down to ensure no overflows; if lower few bits would have been
  # otherwise decisive, was close enough not to matter. Calibrate to let
  # uint8-range percentages avoid overflowing.
  const scalingBits = 10
  static:
    doAssert 1 shl scalingBits > high(typeof(localBlockValueBoost)).uint16 + 100
  let
    scaledBuilderValue = (builderValue shr scalingBits) * 100
    scaledEngineValue = engineValue shr scalingBits
  scaledBuilderValue > scaledEngineValue * (localBlockValueBoost.uint16 + 100).u256

func builderBetterBid*(
    builderBoostFactor: uint64, builderValue: UInt256, engineValue: Wei
): bool =
  if builderBoostFactor == 0'u64:
    false
  elif builderBoostFactor == 100'u64:
    builderValue >= engineValue
  elif builderBoostFactor == high(uint64):
    true
  else:
    let
      multiplier = builderBoostFactor.u256
      multipledBuilderValue = builderValue * multiplier
      overflow =
        if builderValue == UInt256.zero:
          false
        else:
          builderValue != multipledBuilderValue div multiplier

    if overflow:
      # In case of overflow we will use `builderValue`.
      true
    else:
      (multipledBuilderValue div 100) >= engineValue

func builderBetterBid*(
    boostFactor: BoostFactor, builderValue: UInt256, engineValue: Wei
): bool =
  case boostFactor.kind
  of BoostFactorKind.Local:
    builderBetterBid(boostFactor.value8, builderValue, engineValue)
  of BoostFactorKind.Builder:
    builderBetterBid(boostFactor.value64, builderValue, engineValue)

template validateRequestType(request_type_and_payload, prev_type): untyped =
  ## Shared EIP-7685 framing checks: minimum length and strictly ascending,
  ## non-duplicated request types.
  if request_type_and_payload.len < 2:
    return err("Execution layer request too short")
  let request_type = request_type_and_payload[0]
  prev_type.isErrOr:
    if request_type < value:
      return err("Execution layer request types not sorted")
    if request_type == value:
      return err("Execution layer request types duplicated")
  prev_type.ok request_type

# https://github.com/ethereum/consensus-specs/blob/02c6914d339734be9aacc6c1cb627970b27c4cd4/specs/heze/validator.md#execution-requests
func decodePayloadRequests(
    consensusFork: static ConsensusFork,
    eps: fulu.ExecutionPayloadForSigning | gloas.ExecutionPayloadForSigning
): Result[consensusFork.ExecutionRequests, string] =
  try:
    var
      execution_requests_buffer: consensusFork.ExecutionRequests
      prev_type: Opt[byte]

    # TODO why aren't these decoded already?
    for request_type_and_payload in eps.executionRequests:
      validateRequestType(request_type_and_payload, prev_type)

      template request_payload(): untyped =
        request_type_and_payload.toOpenArray(1, request_type_and_payload.len - 1)

      case request_type_and_payload[0]
      of DEPOSIT_REQUEST_TYPE:
        execution_requests_buffer.deposits = SSZ.decode(
          request_payload, typeof(execution_requests_buffer.deposits))
      of WITHDRAWAL_REQUEST_TYPE:
        execution_requests_buffer.withdrawals = SSZ.decode(
          request_payload, typeof(execution_requests_buffer.withdrawals))
      of CONSOLIDATION_REQUEST_TYPE:
        execution_requests_buffer.consolidations = SSZ.decode(
          request_payload, typeof(execution_requests_buffer.consolidations))
      # [New in Gloas:EIP8282]
      of BUILDER_DEPOSIT_REQUEST_TYPE:
        when consensusFork >= ConsensusFork.Izar:
          debugIzarComment "needs the Izar execution request types"
          return err("Execution layer invalid request type")
        elif consensusFork >= ConsensusFork.Gloas:
          execution_requests_buffer.builder_deposits = SSZ.decode(
            request_payload, typeof(execution_requests_buffer.builder_deposits))
        else:
          return err("Execution layer invalid request type")
      # [New in Gloas:EIP8282]
      of BUILDER_EXIT_REQUEST_TYPE:
        when consensusFork >= ConsensusFork.Gloas:
          execution_requests_buffer.builder_exits = SSZ.decode(
            request_payload, typeof(execution_requests_buffer.builder_exits))
        else:
          return err("Execution layer invalid request type")
      # [New in Heze:EIP8483]
      of VALIDATOR_PQ_REGISTRATION_REQUEST_TYPE:
        when consensusFork >= ConsensusFork.Heze:
          execution_requests_buffer.validator_pq_registrations = SSZ.decode(
            request_payload,
            typeof(execution_requests_buffer.validator_pq_registrations))
        else:
          return err("Execution layer invalid request type")
      # [New in Heze:EIP8483]
      of BUILDER_PQ_REGISTRATION_REQUEST_TYPE:
        when consensusFork >= ConsensusFork.Heze:
          execution_requests_buffer.builder_pq_registrations = SSZ.decode(
            request_payload,
            typeof(execution_requests_buffer.builder_pq_registrations))
        else:
          return err("Execution layer invalid request type")
      else:
        return err("Execution layer invalid request type")

    ok execution_requests_buffer
  except SerializationError:
    err("Failed to deserialize execution requests")

# https://github.com/ethereum/consensus-specs/blob/v1.7.0-alpha.12/specs/gloas/builder.md#constructing-the-signedexecutionpayloadenvelope
func makeExecutionPayloadEnvelope*(
    consensusFork: static ConsensusFork,
    eps: gloas.ExecutionPayloadForSigning,
    execution_requests: consensusFork.ExecutionRequests,
    beacon_block_root: Eth2Digest,
    parent_block_root: Eth2Digest
): consensusFork.ExecutionPayloadEnvelope =
  consensusFork.ExecutionPayloadEnvelope(
    payload: eps.executionPayload,
    execution_requests: execution_requests,
    builder_index: BUILDER_INDEX_SELF_BUILD,
    beacon_block_root: beacon_block_root,
    parent_beacon_block_root: parent_block_root,
  )

func makeSignedExecutionPayloadBid(
    executionPayload: gloas.ExecutionPayload,
    execution_requests: gloas.ExecutionRequests | heze.ExecutionRequests |
                        izar.ExecutionRequests,
    blob_kzg_commitments: gloas.KzgCommitments,
    parentBlockRoot: Eth2Digest,
    slot: Slot,
): gloas.SignedExecutionPayloadBid =
  let bid = gloas.ExecutionPayloadBid(
    parent_block_hash: executionPayload.parent_hash,
    parent_block_root: parentBlockRoot,
    block_hash: executionPayload.block_hash,
    prev_randao: executionPayload.prev_randao,
    fee_recipient: executionPayload.fee_recipient,
    gas_limit: executionPayload.gas_limit,
    builder_index: BUILDER_INDEX_SELF_BUILD,
    slot: slot,
    value: 0.Gwei,
    execution_payment: 0.Gwei,
    blob_kzg_commitments: blob_kzg_commitments,
    execution_requests_root: hash_tree_root(execution_requests),
  )
  gloas.SignedExecutionPayloadBid(
    message: bid,
    signature: ValidatorSig.infinity()
  )

proc makeEngineBlock*(
    node: BeaconNode,
    consensusFork: static ConsensusFork,
    state: var ForkyHashedBeaconState,
    cache: var StateCache,
    validator_index: ValidatorIndex,
    randao_reveal: ValidatorSig,
    graffiti: GraffitiBytes,
    head: BlockRef,
    slot: Slot,
    eps: ForkyExecutionPayloadForSigning,
    execution_requests: consensusFork.ExecutionRequests,
    parent_execution_requests: consensusFork.ExecutionRequests,
    verification_flags: UpdateFlags,
    builderBid: Opt[gloas.SignedExecutionPayloadBid] = Opt.none(
      gloas.SignedExecutionPayloadBid),
): EngineBlockResult[consensusFork.BeaconBlock, consensusFork.BlobsBundle] =
  let
    attestations = node.attestationPool[].getAttestationsForBlock(state, cache)
    exits = node.validatorChangePool[].getBeaconBlockValidatorChanges(
      node.dag.cfg, state.data
    )
    sync_aggregate = node.syncCommitteeMsgPool[].produceSyncAggregate(head.bid, slot)
    signed_execution_payload_bid =
      when consensusFork >= ConsensusFork.Gloas:
        builderBid.valueOr:
          makeSignedExecutionPayloadBid(
            eps.executionPayload, execution_requests, eps.kzg_commitments,
            state.latest_block_root, slot)
      else:
        default(gloas.SignedExecutionPayloadBid)
    payload_attestations =
      when consensusFork >= ConsensusFork.Gloas:
        node.payloadAttestationPool[].getPayloadAttestationsForBlock(
          slot, state.latest_block_root)
      else:
        default(seq[PayloadAttestation])

  let
    blockAndRewards = makeBeaconBlockWithRewards(
      node.dag.cfg,
      consensusFork,
      state,
      cache,
      validator_index,
      randao_reveal,
      Eth1Data(),
      graffiti,
      attestations,
      @[],
      exits,
      sync_aggregate,
      eps.executionPayload,
      verification_flags,
      eps.kzg_commitments,
      execution_requests,
      signed_execution_payload_bid,
      payload_attestations,
      parent_execution_requests,
    ).valueOr:
      # This is almost certainly a bug, but it's complex enough that there's a
      # small risk it might happen even when most proposals succeed - thus we
      # log instead of asserting
      warn "Cannot create block for proposal",
        slot, head = shortLog(head), error = error
      return err($error)

  ok EngineBlock[consensusFork.BeaconBlock, consensusFork.BlobsBundle](
    blck: blockAndRewards.blck,
    executionValue: eps.blockValue,
    consensusValue: blockAndRewards.rewards.blockConsensusValue(),
    blobsBundle: eps.blobsBundle,
  )

proc getSeenProposerPreferences*(
    node: BeaconNode, parent: BlockId,
    proposalSlot: Slot): Opt[ProposerPreferences] =
  template preferences(seen: untyped): untyped =
    seen.getProposerPreferences(
      node.dag.get_dependent_root(parent, proposalSlot), proposalSlot)
  if node.dag.cfg.consensusForkAtEpoch(proposalSlot.epoch) >=
      ConsensusFork.Izar:
    preferences(node.processor.izarSeenProposerPreferences)
  else:
    preferences(node.processor.seenProposerPreferences)

proc getProposerPreferences(
    node: BeaconNode, preferences: Opt[ProposerPreferences],
    proposalSlot: Slot, proposerPubkey: ValidatorPubKey,
    proposerIndex: Opt[ValidatorIndex]): ProposerPreferences =
  preferences.valueOr:
    debugHezeComment "rm fee and gas fallback"
    ProposerPreferences(
      fee_recipient: node.consensusManager[].getFeeRecipient(
        proposerPubkey, proposerIndex, proposalSlot.epoch),
      target_gas_limit: node.consensusManager[].getGasLimit(proposerPubkey))

proc getExecutionPayload*(
    node: BeaconNode,
    consensusFork: static ConsensusFork,
    head: BlockRef,
    proposalState: ref ForkedHashedBeaconState,
    validator_index: ValidatorIndex,
    validator_pubkey: ValidatorPubKey,
    preferences: Opt[ProposerPreferences],
    should_extend_payload: bool,
): Future[Opt[EngineBid[consensusFork]]] {.async: (raises: [CancelledError]).} =
  # https://github.com/ethereum/consensus-specs/blob/v1.3.0/specs/bellatrix/validator.md#executionpayload

  template forkyState(): untyped =
    proposalState[].forky(consensusFork)

  let slot = forkyState.data.slot
  when consensusFork >= ConsensusFork.Gloas:
    let
      preferences = node.getProposerPreferences(
        preferences, slot, validator_pubkey, Opt.some(validator_index))
      feeRecipient = preferences.fee_recipient
  else:
    debugHezeComment "rm pre-Gloas fee recipient"
    let feeRecipient = node.consensusManager[].getFeeRecipient(
      validator_pubkey, Opt.some(validator_index), slot.epoch
    )
  let
    beaconHead = node.attestationPool[].getBeaconHead(head)
    executionHead =
      when consensusFork >= ConsensusFork.Gloas:
        if should_extend_payload:
          proposalExecutionHead(forkyState.data)
        else:
          forkyState.data.latest_execution_payload_bid.parent_block_hash
      elif consensusFork >= ConsensusFork.Bellatrix:
        forkyState.data.latest_execution_payload_header.block_hash
      else:
        ZERO_HASH
    latestSafe = beaconHead.safeExecutionBlockHash
    latestFinalized = beaconHead.finalizedExecutionBlockHash
    timestamp = node.dag.timeParams.compute_timestamp_at_slot(forkyState.data, slot)
    prevRandao = get_randao_mix(forkyState.data, slot.epoch)
    withdrawals =
      when consensusFork >= ConsensusFork.Gloas:
        # https://github.com/ethereum/consensus-specs/blob/v1.7.0-alpha.12/specs/gloas/validator.md#executionpayload
        # - If `should_extend_payload(store, parent_root)`:
        #     `withdrawals = get_expected_withdrawals(state).withdrawals`.
        # - else `withdrawals = state.payload_expected_withdrawals`.
        if should_extend_payload:
          get_expected_withdrawals(forkyState.data).withdrawals
        else:
          forkyState.data.payload_expected_withdrawals.asSeq()
      elif consensusFork >= ConsensusFork.Capella:
        get_expected_withdrawals(forkyState.data)
      else:
        @[]

  # Block production happens rarely enough that we want to log request/response
  # as they become ready
  info "Requesting engine payload",
    slot,
    beaconHead = shortLog(beaconHead.blck),
    executionHead = shortLog(executionHead),
    latestSafe = shortLog(latestSafe),
    latestFinalized = shortLog(latestFinalized),
    feeRecipient = $feeRecipient

  type PayloadType = consensusFork.ExecutionPayloadForSigning
  let
    state = ForkchoiceStateV1.init(executionHead, latestSafe, latestFinalized)
    attributes =
      when consensusFork >= ConsensusFork.Gloas:
        PayloadAttributesV4.init(
          timestamp, prevRandao, feeRecipient, withdrawals,
          beaconHead.blck.bid.root, slot, preferences.target_gas_limit,
        )
      else:
        PayloadAttributesV3.init(
          timestamp, prevRandao, feeRecipient, withdrawals,
          beaconHead.blck.bid.root
        )
    eps = await(node.elManager.getPayload(PayloadType, state, attributes)).valueOr:
      if not proposalState[].is_merge_transition_complete():
        # Pre-merge, an all-zeroes execution payload is used and there are no
        # requests, so default is fine here
        return Opt.some(static(default(EngineBid[consensusFork])))
      return Opt.none(EngineBid[consensusFork])

    requests = decodePayloadRequests(consensusFork, eps).valueOr:
      warn "Cannot decode payload requests from engine", slot, err = error
      return Opt.none(EngineBid[consensusFork])

  # TODO errors are logged in elmanager but unlike most other things, we want
  #      success log here for getting the payload since they are so rare - it
  #      would be nice to have a more structured approach to the logging here
  info "Received engine payload",
    slot, value = shortLog(eps.blockValue), payload = shortLog(eps.executionPayload)

  ok EngineBid[consensusFork](eps: eps, execution_requests: requests)

# PQ
# https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/heze/validator.md#execution-requests

func decodePqPayloadRequests(
    eps: gloas.ExecutionPayloadForSigning): Result[izar.ExecutionRequests, string] =
  try:
    var
      requests: izar.ExecutionRequests
      prev_type: Opt[byte]

    for request_type_and_payload in eps.executionRequests:
      validateRequestType(request_type_and_payload, prev_type)

      template request_payload(): untyped =
        request_type_and_payload.toOpenArray(1, request_type_and_payload.len - 1)
      template decodeInto(field: untyped) =
        requests.field = SSZ.decode(request_payload, typeof(requests.field))

      case request_type_and_payload[0]
      of DEPOSIT_REQUEST_TYPE: decodeInto(deposits)
      of WITHDRAWAL_REQUEST_TYPE: decodeInto(withdrawals)
      of CONSOLIDATION_REQUEST_TYPE: decodeInto(consolidations)
      # [Modified in Izar:EIP8394]
      of LEGACY_BUILDER_DEPOSIT_REQUEST_TYPE:
        decodeInto(legacy_builder_deposits)
      of BUILDER_EXIT_REQUEST_TYPE: decodeInto(builder_exits)
      of VALIDATOR_PQ_REGISTRATION_REQUEST_TYPE:
        decodeInto(validator_pq_registrations)
      of BUILDER_PQ_REGISTRATION_REQUEST_TYPE:
        decodeInto(builder_pq_registrations)
      # [New in Izar:EIP8394]
      of VALIDATOR_DEPOSIT_REQUEST_TYPE: decodeInto(validator_deposits)
      # [New in Izar:EIP8394]
      of BUILDER_DEPOSIT_REQUEST_TYPE_IZAR: decodeInto(builder_deposits)
      else:
        return err("Execution layer invalid request type")

    ok requests
  except SerializationError:
    err("Failed to deserialize execution requests")

func makePqExecutionPayloadEnvelope*(
    eps: gloas.ExecutionPayloadForSigning,
    execution_requests: izar.ExecutionRequests,
    beacon_block_root: Eth2Digest,
    parent_block_root: Eth2Digest): PqExecutionPayloadEnvelope =
  PqExecutionPayloadEnvelope(
    payload: eps.executionPayload,
    execution_requests: execution_requests,
    builder_index: BUILDER_INDEX_SELF_BUILD,
    beacon_block_root: beacon_block_root,
    parent_beacon_block_root: parent_block_root)

# https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/izar/validator.md#signed-execution-payload-bid
func makePqSelfBuildBid*(
    eps: gloas.ExecutionPayloadForSigning,
    execution_requests: izar.ExecutionRequests,
    parentBlockRoot: Eth2Digest, slot: Slot): izar.SignedExecutionPayloadBid =
  ## For self-builds, the signature MUST be the empty `XMSSSignature()` and
  ## the `bid.value` MUST be zero.
  izar.SignedExecutionPayloadBid(
    message: gloas.ExecutionPayloadBid(
      parent_block_hash: eps.executionPayload.parent_hash,
      parent_block_root: parentBlockRoot,
      block_hash: eps.executionPayload.block_hash,
      prev_randao: eps.executionPayload.prev_randao,
      fee_recipient: eps.executionPayload.fee_recipient,
      gas_limit: eps.executionPayload.gas_limit,
      builder_index: BUILDER_INDEX_SELF_BUILD,
      slot: slot,
      value: 0.Gwei,
      execution_payment: 0.Gwei,
      blob_kzg_commitments: eps.kzg_commitments,
      execution_requests_root: hash_tree_root(execution_requests)),
    signature: default(XMSSSignature))

const PQ_BLOCK_PROPAGATION_TIME = 500.milliseconds
  ## What a block is given to reach the other nodes, and to have its aggregate
  ## proof checked there, before the attestation deadline

proc getPqExecutionPayload*(
    node: BeaconNode, head: BlockRef, state: izar.HashedBeaconState,
    validator_index: ValidatorIndex, validator_pubkey: ValidatorPubKey,
    should_extend_payload: bool
): Future[Opt[(gloas.ExecutionPayloadForSigning, izar.ExecutionRequests)]] {.
    async: (raises: [CancelledError]).} =
  ## `getExecutionPayload` for PQ, whose execution requests have PQ types.
  let
    slot = state.data.slot
    feeRecipient = node.consensusManager[].getFeeRecipient(
      validator_pubkey, Opt.some(validator_index), slot.epoch)
    beaconHead = node.attestationPool[].getBeaconHead(head)
    executionHead =
      if should_extend_payload:
        proposalExecutionHead(state.data)
      else:
        state.data.latest_execution_payload_bid.parent_block_hash
    timestamp = node.dag.timeParams.compute_timestamp_at_slot(state.data, slot)
    withdrawals =
      if should_extend_payload:
        get_expected_withdrawals(state.data).withdrawals
      else:
        state.data.payload_expected_withdrawals.asSeq()

  info "Requesting engine payload",
    slot, beaconHead = shortLog(beaconHead.blck),
    executionHead = shortLog(executionHead), feeRecipient = $feeRecipient

  let
    fcState = ForkchoiceStateV1.init(
      executionHead, beaconHead.safeExecutionBlockHash,
      beaconHead.finalizedExecutionBlockHash)
    attributes = PayloadAttributesV4.init(
      timestamp, get_randao_mix(state.data, slot.epoch), feeRecipient,
      withdrawals, beaconHead.blck.bid.root, slot,
      node.consensusManager[].getGasLimit(validator_pubkey))
    # An execution client under load may take more than the usual deadline to
    # hand over a payload. Without it there is no block, while a block that
    # leaves before the attestation deadline, with time to spread and to have
    # its attestation signatures checked, still gets the votes of the slot
    payloadCutoff = node.beaconClock.fromNow(
      slot.start_beacon_time(node.dag.timeParams) +
      node.dag.timeParams.attestationSlotOffsetGloas -
      PQ_BLOCK_PROPAGATION_TIME).durationOrZero
    eps = (await node.elManager.getPayload(
        gloas.ExecutionPayloadForSigning, fcState, attributes,
        max(GETPAYLOAD_DEADLINE, payloadCutoff))).valueOr:
      return Opt.none((gloas.ExecutionPayloadForSigning, izar.ExecutionRequests))
    requests = decodePqPayloadRequests(eps).valueOr:
      warn "Cannot decode payload requests from engine", slot, err = error
      return Opt.none((gloas.ExecutionPayloadForSigning, izar.ExecutionRequests))

  info "Received engine payload",
    slot, value = shortLog(eps.blockValue),
    payload = shortLog(eps.executionPayload)

  Opt.some((eps, requests))

proc getSignedBuilderBid(
    payloadBuilderClient: RestClientRef,
    SBB: type ForkySignedBuilderBid,
    slot: Slot,
    executionBlockHash: Eth2Digest,
    pubkey: ValidatorPubKey,
): Future[Result[SBB, string]] {.async: (raises: [CancelledError]).} =
  let response =
    try:
      await payloadBuilderClient.getHeader(slot, executionBlockHash, pubkey)
    except RestDecodingError as exc:
      return err("getSignedBuilderBid REST decoding error: " & exc.msg)
    except RestError as exc:
      return err("getSignedBuilderBid REST error: " & exc.msg)

  const httpOk = 200
  if response.status != httpOk:
    return err "getSignedBuilderBid: HTTP error " & $response.status

  let res = decodeBytesJsonOrSsz(
    DataVersionEnclosedObject[SBB],
    response.data,
    response.contentType,
    response.headers.getString("eth-consensus-version"),
  ).valueOr:
    return err(
      "Unable to decode blinded header: " & $error & " with HTTP status " &
        $response.status & ", Content-Type " & $response.contentType & " and content " &
        $response.data
    )
  ok res.data

proc makeSignedRequestAuth(
    proposer: AttachedValidator,
    auth_data: BuilderRequestAuthData, slot: Slot,
    genesis_fork_version: presets.Version):
    Future[Result[SignedBuilderRequestAuth, string]]
    {.async: (raises: [CancelledError]).} =
  let
    msg = BuilderRequestAuth(
      data: auth_data,
      slot: slot)
    sig = (await proposer.getBuilderRequestAuthSignature(
        genesis_fork_version, msg)).valueOr:
      return err(error)
  ok(SignedBuilderRequestAuth(
    message: msg,
    signature: sig))

# https://github.com/ethereum/builder-specs/blob/38f11441c194d150386f567b4d7087ec86d4118c/apis/builder/execution_payload_bid.yaml
proc getExecutionPayloadBidFromBuilder(
    payloadBuilderClient: RestClientRef,
    slot: Slot,
    parent_hash: Eth2Digest,
    parent_root: Eth2Digest,
    proposer_pubkey: ValidatorPubKey,
    consensus_version: ConsensusFork,
    req_started_at: Time,
    timeout_ms: Duration,
    request_auth: SignedBuilderRequestAuth,
): Future[Result[gloas.SignedExecutionPayloadBid, string]] {.
    async: (raises: [CancelledError]).} =
  let response =
    try:
      await payloadBuilderClient.getExecutionPayloadBid(
        slot, parent_hash, parent_root, proposer_pubkey,
        consensus_version, req_started_at, timeout_ms, request_auth)
    except RestDecodingError as exc:
      return err("getExecutionPayloadBid: REST decoding error: " & exc.msg)
    except RestError as exc:
      return err("getExecutionPayloadBid: REST error: " & exc.msg)

  if response.status == 204:
    return err("builder has no execution payload bid available")
  if response.status != 200:
    return err("getExecutionPayloadBid: HTTP error " & $response.status)

  debugHezeComment("")
  let res = decodeBytesJsonOrSsz(
    GetExecutionPayloadBidResponseGloas,
    response.data,
    response.contentType,
    response.headers.getString("eth-consensus-version"),
  ).valueOr:
    return err(
      "Unable to decode bid response from builder: " & $error & " with HTTP status " &
        $response.status & ", Content-Type " & $response.contentType & " and content " &
        $response.data
    )
  ok(res.data)

func checkProposerPreferences*(
    bid: gloas.ExecutionPayloadBid,
    preferences: ProposerPreferences,
    parent_gas_limit: Opt[uint64]): Result[void, cstring] =
  if not (bid.fee_recipient == preferences.fee_recipient):
    return err("bid's fee recipient does not match the proposer's preference")

  if parent_gas_limit.isSome and not is_gas_limit_target_compatible(
      parent_gas_limit.get(), bid.gas_limit, preferences.target_gas_limit):
    return err("bid's gas limit is not compatible with the proposer's target")

  ok()

proc checkProposerPreferences(
    node: BeaconNode, bid: gloas.ExecutionPayloadBid,
    proposerPubkey: ValidatorPubKey,
    proposerIndex: Opt[ValidatorIndex]): Result[void, cstring] =
  let
    parentBlck = node.dag.getBlockRef(bid.parent_block_root).valueOr:
      return err("bid's parent block root is not a known beacon block")
    executionParent =
      node.dag.executionParent(parentBlck, bid.parent_block_hash).valueOr:
        return err("bid's parent block hash is not a known execution payload")

  var parent_gas_limit = Opt.none(uint64)
  withConsensusFork(
      node.dag.cfg.consensusForkAtEpoch(executionParent.slot.epoch())):
    when consensusFork >= ConsensusFork.Gloas:
      let parentPayload = node.dag.db.getExecutionPayloadEnvelope(
          consensusFork, executionParent.root).valueOr:
        return err("bid's parent block hash is not a known execution payload")
      parent_gas_limit = Opt.some(parentPayload.message.payload.gas_limit)

  checkProposerPreferences(
    bid,
    node.getProposerPreferences(
      node.getSeenProposerPreferences(parentBlck.bid, bid.slot), bid.slot,
      proposerPubkey, proposerIndex),
    parent_gas_limit)

proc getBuilderExecutionPayloadBid(
    node: BeaconNode,
    consensusFork: static ConsensusFork,
    proposalState: ref ForkedHashedBeaconState,
    url: string,
    requestAuth: SignedBuilderRequestAuth,
    slot: Slot,
    parent_block_hash: Eth2Digest,
    parent_block_root: Eth2Digest,
    proposerPubkey: ValidatorPubKey,
    proposerIndex: Opt[ValidatorIndex],
): Future[Opt[gloas.SignedExecutionPayloadBid]] {.async: (raises: [CancelledError]).} =
  template scopedDebug(msg: untyped, args: varargs[untyped]) =
    debug msg, url = url, slot = slot, args

  let
    payloadBuilderClient = getBuilderClientForUrl(url).valueOr:
      scopedDebug "Builder getBid API: invalid url"
      return Opt.none(gloas.SignedExecutionPayloadBid)
    reqStartedAt = getTime()
    bidRes = awaitWithTimeout(
        getExecutionPayloadBidFromBuilder(
          payloadBuilderClient, slot, parent_block_hash, parent_block_root,
          proposerPubkey, node.dag.cfg.consensusForkAtEpoch(slot.epoch()),
          reqStartedAt, BUILDER_PROPOSAL_DELAY_TOLERANCE, requestAuth),
        BUILDER_PROPOSAL_DELAY_TOLERANCE):
      scopedDebug "Builder getBid API: request timeout"
      return Opt.none(gloas.SignedExecutionPayloadBid)

    signedBid = bidRes.valueOr:
      scopedDebug "Builder getBid API: failed to get bid", err = error()
      return Opt.none(gloas.SignedExecutionPayloadBid)

  node.dag.cfg.can_process_execution_payload_bid(
      proposalState[].forky(consensusFork).data, signedBid, slot).isOkOr:
    scopedDebug "Builder getBid API: invalid bid", err = error()
    return Opt.none(gloas.SignedExecutionPayloadBid)

  node.checkProposerPreferences(
      signedBid.message, proposerPubkey, proposerIndex).isOkOr:
    scopedDebug "Builder getBid API: bid does not match proposer preferences",
      err = error()
    return Opt.none(gloas.SignedExecutionPayloadBid)

  scopedDebug "Builder getBid API: success", bid = shortLog(signedBid.message)
  Opt.some(signedBid)

proc getBuilderExecutionPayloadBid*(
    node: BeaconNode,
    consensusFork: static ConsensusFork,
    proposalState: ref ForkedHashedBeaconState,
    url: string,
    authData: BuilderRequestAuthData,
    slot: Slot,
    parent_block_hash: Eth2Digest,
    parent_block_root: Eth2Digest,
    proposer: AttachedValidator,
): Future[Opt[gloas.SignedExecutionPayloadBid]] {.async: (raises: [CancelledError]).} =
  let requestAuth = (await makeSignedRequestAuth(
      proposer, authData, slot, node.dag.cfg.GENESIS_FORK_VERSION)).valueOr:
    debug "Builder getBid API: failed to sign RequestAuth", url, slot
    return Opt.none(gloas.SignedExecutionPayloadBid)
  await node.getBuilderExecutionPayloadBid(
    consensusFork, proposalState, url, requestAuth, slot,
    parent_block_hash, parent_block_root, proposer.pubkey(), proposer.index)

proc getBuilderBid(
    node: BeaconNode,
    consensusFork: static ConsensusFork,
    payloadBuilderClient: RestClientRef,
    slot: Slot,
    executionBlockHash: Eth2Digest,
    pubkey: ValidatorPubKey,
    expected_withdrawals_root: Eth2Digest,
): Future[BuilderBidResult[consensusFork.BuilderBid]] {.
    async: (raises: [CancelledError])
.} =
  # Block production happens rarely enough that we want to log the request
  info "Requesting builder bid",
    slot, executionHead = shortLog(executionBlockHash), pubkey = shortLog(pubkey)

  let
    sbbRes = awaitWithTimeout(
      payloadBuilderClient.getSignedBuilderBid(
        consensusFork.SignedBuilderBid, slot, executionBlockHash, pubkey
      ),
      BUILDER_PROPOSAL_DELAY_TOLERANCE,
    ):
      return err "Timeout obtaining blinded header from builder"
    sbb = ?sbbRes

  if not verify_builder_signature(
    node.dag.cfg.GENESIS_FORK_VERSION, sbb.message, sbb.message.pubkey, sbb.signature
  ):
    return err "Builder signature verification failed"

  info "Received builder bid",
    slot, value = sbb.message.value, payload = shortLog(sbb.message.header)

  ok sbb.message

proc getBuilderBid(
    node: BeaconNode,
    consensusFork: static ConsensusFork,
    payloadBuilderClient: RestClientRef,
    head: BlockRef,
    slot: Slot,
    pubkey: ValidatorPubKey,
    expected_withdrawals_root: Eth2Digest,
): Future[BuilderBidResult[consensusFork.BuilderBid]] {.
    async: (raises: [CancelledError])
.} =
  let executionBlockHash = node.dag.loadExecutionBlockHash(head).valueOr:
    # With checkpoint sync, the checkpoint block may be unavailable,
    # and it could already be the parent of the new block before backfill.
    # Fallback to EL, hopefully the block is available on the local path.
    warn "Failed to load parent execution block hash, skipping block builder",
      slot, head = shortLog(head)
    return err("loadExecutionBlockHash failed")

  await node.getBuilderBid(
    consensusFork, payloadBuilderClient, slot, executionBlockHash, pubkey,
    expected_withdrawals_root,
  )

proc makeBuilderBlock*(
    node: BeaconNode,
    consensusFork: static ConsensusFork,
    state: var ForkyHashedBeaconState,
    cache: var StateCache,
    validator_index: ValidatorIndex,
    randao_reveal: ValidatorSig,
    graffiti: GraffitiBytes,
    head: BlockRef,
    slot: Slot,
    builderBid: ForkyBuilderBid,
): BuilderBlockResult[consensusFork.BlindedBeaconBlock] =
  let
    attestations = node.attestationPool[].getAttestationsForBlock(state, cache)
    exits = node.validatorChangePool[].getBeaconBlockValidatorChanges(
      node.dag.cfg, state.data
    )
    sync_aggregate = node.syncCommitteeMsgPool[].produceSyncAggregate(head.bid, slot)

  const
    signed_execution_payload_bid =
      default(gloas.SignedExecutionPayloadBid)
    payload_attestations = newSeq[PayloadAttestation]()

  let
    blockAndRewards = makeBeaconBlockWithRewards(
      node.dag.cfg,
      consensusFork,
      state,
      cache,
      validator_index,
      randao_reveal,
      Eth1Data(),
      graffiti,
      attestations,
      @[],
      exits,
      sync_aggregate,
      builderBid.header,
      verificationFlags = {},
      builderBid.blob_kzg_commitments,
      builderBid.execution_requests,
      signed_execution_payload_bid,
      payload_attestations,
    ).valueOr:
      # This is almost certainly a bug, but it's complex enough that there's a
      # small risk it might happen even when most proposals succeed - thus we
      # log instead of asserting
      warn "Cannot create block for proposal",
        slot, head = shortLog(head), error = error
      return err($error)

  ok BuilderBlock[consensusFork.BlindedBeaconBlock](
    blck: blockAndRewards.blck,
    executionValue: builderBid.value,
    consensusValue: blockAndRewards.rewards.blockConsensusValue(),
  )

proc collectBids*(
    node: BeaconNode,
    consensusFork: static ConsensusFork,
    payloadBuilderClient: RestClientRef,
    validator_pubkey: ValidatorPubKey,
    validator_index: ValidatorIndex,
    head: BlockRef,
    slot: Slot,
    proposalState: ref ForkedHashedBeaconState,
): Future[Bids[consensusFork]] {.async: (raises: [CancelledError]).} =
  type BB = consensusFork.BuilderBid

  let
    usePayloadBuilder =
      if not payloadBuilderClient.isNil:
        withState(node.dag.headState):
          # Head slot, not proposal slot, matters here
          # TODO it might make some sense to allow use of builder API if local
          # EL fails -- i.e. it would change priorities, so any block from the
          # execution layer client would override builder API. But it seems an
          # odd requirement to produce no block at all in those conditions.
          (node.dag.cfg.isExcludedTestnet) or (
            not livenessFailsafeInEffect(
              forkyState.data.block_roots.data, forkyState.data.slot
            )
          )
      else:
        false

    builderBidFut =
      if usePayloadBuilder:
        let
          withdrawals = List[capella.Withdrawal, MAX_WITHDRAWALS_PER_PAYLOAD](
            when consensusFork >= ConsensusFork.Gloas:
              get_expected_withdrawals(
                proposalState[].forky(consensusFork).data).withdrawals
            else:
              get_expected_withdrawals(proposalState[].forky(consensusFork).data)
          )
          expected_withdrawals_root = hash_tree_root(withdrawals)
        node.getBuilderBid(
          consensusFork, payloadBuilderClient, head, slot, validator_pubkey,
          expected_withdrawals_root,
        )
      else:
        nil

    enginePayloadFut = node.getExecutionPayload(
      consensusFork, head, proposalState, validator_index, validator_pubkey,
      Opt.none(ProposerPreferences), false,
    )

  # getBuilderBid times out after BUILDER_PROPOSAL_DELAY_TOLERANCE, with 1 more
  # second for remote validators. getExecutionPayload times out after
  # 1 second.
  let
    builderBid =
      if builderBidFut.isNil:
        if not payloadBuilderClient.isNil:
          notice "Liveness failsafe in effect, ignoring builder"
        Opt.none(BB)
      else:
        let res = await builderBidFut
        if res.isErr:
          notice "Payload builder error",
            slot,
            head = shortLog(head),
            validator = shortLog(validator_pubkey),
            err = res.error
          Opt.none(BB)
        else:
          Opt.some res[]

    enginePayload = await enginePayloadFut

  Bids[consensusFork](engineBid: enginePayload, builderBid: builderBid)

func useBuilderPayload*(bids: Bids, boostFactor: BoostFactor): bool =
  bids.builderBid.isSome() and (
    bids.engineBid.isNone() or
    builderBetterBid(
      boostFactor, bids.builderBid.value().value, bids.engineBid.value().eps.blockValue
    )
  )

proc makeMaybeBlindedBeaconBlockForHeadAndSlot*(
    node: BeaconNode,
    consensusFork: static ConsensusFork,
    validator_index: ValidatorIndex,
    randao_reveal: ValidatorSig,
    graffiti: GraffitiBytes,
    head: BlockRef,
    slot: Slot,
    builderBoostFactor: uint64,
): Future[
    Result[
      tuple[
        blck: consensusFork.MaybeBlindedBeaconBlock,
        executionValue, consensusValue: UInt256,
      ],
      string,
    ]
] {.async: (raises: [CancelledError]).} =
  let
    proposerKey = node.dag.validatorKey(validator_index).get().toPubKey()

    payloadBuilderClient =
      node.getPayloadBuilderClient(validator_index.distinctBase).valueOr(nil)

    cache = new StateCache
    state = node.dag.getProposalState(head, slot, cache[]).valueOr:
      return err("Proposal state is not available")

    bids = await node.collectBids(
      consensusFork, payloadBuilderClient, proposerKey, validator_index, head, slot,
      state,
    )

    useBuilderPayload = bids.useBuilderPayload(BoostFactor.init(builderBoostFactor))

  if payloadBuilderClient != nil:
    info "Payload selected",
      builderBoostFactor,
      useBuilderPayload,
      hasBuilderPayload = bids.builderBid.isSome(),
      hasEnginePayload = bids.engineBid.isSome()

  if useBuilderPayload:
    let builderBlock = node.makeBuilderBlock(
      consensusFork,
      state[].forky(consensusFork),
      cache[],
      validator_index,
      randao_reveal,
      graffiti,
      head,
      slot,
      bids.builderBid.value(),
    ).valueOr:
      return err("Failed to create builder block")

    return ok(
      (
        blck: consensusFork.MaybeBlindedBeaconBlock(
          isBlinded: true, blindedData: builderBlock.blck
        ),
        executionValue: builderBlock.executionValue,
        consensusValue: builderBlock.consensusValue,
      )
    )

  if bids.engineBid.isNone:
    return err("Engine payload is not available")

  let engineBlock = ?node.makeEngineBlock(
    consensusFork,
    state[].forky(consensusFork),
    cache[],
    validator_index,
    randao_reveal,
    graffiti,
    head,
    slot,
    bids.engineBid[].eps,
    bids.engineBid[].execution_requests,
    default(consensusFork.ExecutionRequests),
    {},
  )

  ok(
    (
      blck: consensusFork.MaybeBlindedBeaconBlock(
        isBlinded: false,
        data: consensusFork.BlockContents(
          `block`: engineBlock.blck,
          kzg_proofs: engineBlock.blobsBundle.proofs,
          blobs: engineBlock.blobsBundle.blobs,
        ),
      ),
      executionValue: engineBlock.executionValue,
      consensusValue: engineBlock.consensusValue,
    )
  )

proc selectBestBid*(
    node: BeaconNode,
    engineBlockValue: Wei,
    candidates: openArray[BidCandidate],
): Opt[SelectedBid] =
  ## Pick the highest weighted-value bid each weighted by its own `builder_boost_factor`.
  let failsafeInEffect =
    withState(node.dag.headState):
      when consensusFork >= ConsensusFork.Gloas:
        payloadFailSafeInEffect(
          node.dag.cfg,
          forkyState.data.execution_payload_availability,
          forkyState.data.block_roots.data, forkyState.data.slot)
      else:
        false
  if failsafeInEffect:
    notice "Payload failsafe in effect, ignoring builder bids"
    return Opt.none(SelectedBid)

  var
    best = Opt.none(SelectedBid)
    bestWeighted = UInt256.zero
    bestBoost = 0'u64
    bestValueWei = UInt256.zero
  for c in candidates:
    let
      valueWei = c.value.uint64.u256 * static(GWEI_TO_WEI.u256)
      weighted = c.boost.u256 * valueWei
    if best.isNone or weighted > bestWeighted:
      best = Opt.some(SelectedBid(
        bid: c.bid, effectiveValue: c.value, url: c.url))
      bestWeighted = weighted
      bestBoost = c.boost
      bestValueWei = valueWei

  if best.isSome and builderBetterBid(
      BoostFactor.init(bestBoost), bestValueWei, engineBlockValue):
    best
  else:
    Opt.none(SelectedBid)

proc selectBestBidFromRequests*(
    node: BeaconNode,
    stateBuilders: HashSeq[gloas.Builder] | HashSeq[izar.Builder],
    builderConfig: gloas_mev.BuilderConfig | ResolvedBuilderConfig,
    engineBlockValue: Wei,
    poolBid: Opt[gloas.SignedExecutionPayloadBid],
    bidRequests: seq[Future[Opt[
      gloas.SignedExecutionPayloadBid]].Raising([CancelledError])]):
    Future[Opt[SelectedBid]] {.async: (raises: [CancelledError]).} =
  await allFutures(bidRequests)

  var candidates: seq[BidCandidate]
  if poolBid.isSome():
    poolBid.get().toBidCandidate(
      builderConfig.min_bid,
      builderConfig.builder_boost_factor,
    ).isErrOr:
      candidates.add(value())

  for i, req in bidRequests:
    if not req.completed():
      continue
    let bid = req.value().valueOr:
      continue
    if len(builderConfig.builders[i].builder_pubkeys) > 0:
      if bid.message.builder_index >= stateBuilders.lenu64:
        continue
      when stateBuilders is HashSeq[izar.Builder]:
        debugIzarComment "`builder_pubkeys` allowlist needs XMSS pubkeys"
        continue
      else:
        if stateBuilders.item(bid.message.builder_index).pubkey notin
            builderConfig.builders[i].builder_pubkeys:
          continue

    bid.toBidCandidate(
      builderConfig.builders[i].max_execution_payment,
      builderConfig.builders[i].min_bid,
      builderConfig.builders[i].builder_boost_factor,
      Opt.some(builderConfig.builders[i].url),
    ).isErrOr:
      candidates.add(value())

  node.selectBestBid(engineBlockValue, candidates)

# https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.5/specs/gloas/validator.md#parent-execution-requests
# https://github.com/ethereum/consensus-specs/blob/02c6914d339734be9aacc6c1cb627970b27c4cd4/specs/heze/validator.md#parent-execution-requests
proc getParentExecutionRequests*(
    node: BeaconNode, consensusFork: static ConsensusFork, parentId: BlockId
): Opt[consensusFork.ExecutionRequests] =
  static: doAssert consensusFork >= ConsensusFork.Gloas
  let parentEpoch = parentId.slot.epoch()
  if parentEpoch < node.dag.cfg.GLOAS_FORK_EPOCH:
    # For parent in pre-Gloas, we should extend the payload with empty
    # execution requests.
    return ok(default(consensusFork.ExecutionRequests))

  when consensusFork == ConsensusFork.Izar:
    if parentEpoch >= node.dag.cfg.IZAR_FORK_EPOCH:
      let envelope = ? node.dag.db.getExecutionPayloadEnvelope(
        ConsensusFork.Izar, parentId.root)
      ok(envelope.message.execution_requests)
    elif parentEpoch >= node.dag.cfg.HEZE_FORK_EPOCH:
      let envelope = ? node.dag.db.getExecutionPayloadEnvelope(
        ConsensusFork.Heze, parentId.root)
      ok(envelope.message.execution_requests.toIzarExecutionRequests())
    else:
      let envelope = ? node.dag.db.getExecutionPayloadEnvelope(
        ConsensusFork.Gloas, parentId.root)
      template requests: untyped = envelope.message.execution_requests
      ok(izar.ExecutionRequests(
        deposits: requests.deposits,
        withdrawals: requests.withdrawals,
        consolidations: requests.consolidations,
        legacy_builder_deposits: requests.builder_deposits,
        builder_exits: requests.builder_exits))
  elif consensusFork == ConsensusFork.Heze:
    if parentEpoch >= node.dag.cfg.HEZE_FORK_EPOCH:
      let envelope = ? node.dag.db.getExecutionPayloadEnvelope(
        ConsensusFork.Heze, parentId.root)
      ok(envelope.message.execution_requests)
    else:
      let envelope = ? node.dag.db.getExecutionPayloadEnvelope(
        ConsensusFork.Gloas, parentId.root)
      template requests: untyped = envelope.message.execution_requests
      ok(heze.ExecutionRequests(
        deposits: requests.deposits,
        withdrawals: requests.withdrawals,
        consolidations: requests.consolidations,
        builder_deposits: requests.builder_deposits,
        builder_exits: requests.builder_exits))
  else:
    let envelope = ? node.dag.db.getExecutionPayloadEnvelope(
      consensusFork, parentId.root)
    ok(envelope.message.execution_requests)

proc makeBlockAndMaybeEnvelopeForHeadAndSlot*(
    node: BeaconNode,
    consensusFork: static ConsensusFork,
    validator_index: ValidatorIndex,
    randao_reveal: ValidatorSig,
    graffiti: GraffitiBytes,
    head: BlockRef,
    slot: Slot,
    builderConfig: gloas_mev.BuilderConfig,
): Future[
    Result[
      tuple[
        blck: consensusFork.BeaconBlock,
        payloadAvailable: bool,
        envelope: consensusFork.ExecutionPayloadEnvelope,
        kzg_proofs: fulu.KzgProofs,
        blobs: deneb.Blobs,
        executionValue, consensusValue: UInt256,
        builderUrl: Opt[string],
      ],
      string,
    ]
] {.async: (raises: [CancelledError]).} =
  ## Build a post-Gloas block for the produceBlockV4 endpoint, choosing between
  ## the local engine payload and the best value builder execution payload bid
  ## available. When the engine payload is selected the (unsigned) execution
  ## payload envelope is returned alongside the block; when a builder bid is
  ## selected the block commits to that bid and the builder later reveals the
  ## payload.
  static: doAssert consensusFork >= ConsensusFork.Gloas

  let
    cache = new StateCache
    state = node.dag.getProposalState(head, slot, cache[]).valueOr:
      return err("Proposal state is not available")

  let
    shouldExtendPayload = node.attestationPool[].forkChoice.should_build_on_full(
      node.dag, head, node.dag.headPayloadFull, slot)
    proposerKey = node.dag.validatorKey(validator_index).get().toPubKey()

    # https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.0/specs/gloas/validator.md#parent-execution-requests
    parentExecutionRequests =
      if shouldExtendPayload:
        let
          parentId = state[].latest_block_id
          parentRequests = node.getParentExecutionRequests(
              consensusFork, parentId).valueOr:
            return err("Proposal parent payload is missing")
        apply_parent_execution_payload(
          node.dag.cfg,
          state[].forky(consensusFork).data,
          parentRequests,
          cache[],
        ).isOkOr:
          return err("Proposal failed to apply parent payload")
        parentRequests
      else:
        default(consensusFork.ExecutionRequests)

    executionHead = proposalExecutionHead(state[].forky(consensusFork).data)
    parentBlockHash =
      if shouldExtendPayload:
        executionHead
      else:
        state[].forky(consensusFork).data
          .latest_execution_payload_bid.parent_block_hash
    parentBlockRoot =
      state[].forky(consensusFork).data.get_block_root_at_slot(slot - 1)

  let builderFuts = builderConfig.builders.mapIt:
    node.getBuilderExecutionPayloadBid(
      consensusFork, state, string.fromBytes(it.url.asSeq()), it.auth, slot,
      parentBlockHash, parentBlockRoot, proposerKey, Opt.some(validator_index))

  let engineBidOpt = await node.getExecutionPayload(
    consensusFork, head, state, validator_index, proposerKey,
    node.getSeenProposerPreferences(head.bid, slot), shouldExtendPayload)
  if engineBidOpt.isNone:
    for fut in builderFuts:
      fut.cancelSoon()
    return err("Engine payload is not available")
  let engineBid = engineBidOpt.get()

  let
    payloadAvailability = node.dag.payloadAvailability(head, executionHead)
    poolBid =
      if payloadAvailability.isSome:
        node.executionPayloadBidPool[].getHighestBidForProposalState(
          state[].forky(consensusFork).data, payloadAvailability.unsafeGet)
      else:
        Opt.none gloas.SignedExecutionPayloadBid

    selected = await node.selectBestBidFromRequests(
      state[].forky(consensusFork).data.builders, builderConfig,
      engineBid.eps.blockValue, poolBid, builderFuts)
    selectedBuilderBid =
      if selected.isSome:
        Opt.some(selected.get.bid)
      else:
        Opt.none(gloas.SignedExecutionPayloadBid)

    verificationFlags =
      if shouldExtendPayload: {skipApplyParentExecutionPayload} else: {}
    engineBlock = node.makeEngineBlock(
      consensusFork,
      state[].forky(consensusFork),
      cache[],
      validator_index,
      randao_reveal,
      graffiti,
      head,
      slot,
      engineBid.eps,
      engineBid.execution_requests,
      parentExecutionRequests,
      verificationFlags,
      selectedBuilderBid,
    ).valueOr:
      return err(error)

  selected.isErrOr:
    return ok((
      blck: engineBlock.blck,
      payloadAvailable: false,
      envelope: default(consensusFork.ExecutionPayloadEnvelope),
      kzg_proofs: default(fulu.KzgProofs),
      blobs: default(deneb.Blobs),
      executionValue:
        value.effectiveValue.uint64.u256 * static(GWEI_TO_WEI.u256),
      consensusValue: engineBlock.consensusValue,
      builderUrl: value.url,
    ))

  let envelope = makeExecutionPayloadEnvelope(
    consensusFork,
    engineBid.eps,
    engineBid.execution_requests,
    hash_tree_root(engineBlock.blck),
    engineBlock.blck.parent_root)

  ok((
    blck: engineBlock.blck,
    payloadAvailable: true,
    envelope: envelope,
    kzg_proofs: engineBid.eps.blobsBundle.proofs,
    blobs: engineBid.eps.blobsBundle.blobs,
    executionValue: engineBlock.executionValue,
    consensusValue: engineBlock.consensusValue,
    builderUrl: Opt.none(string),
  ))
