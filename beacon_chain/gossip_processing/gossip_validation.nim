# beacon_chain
# Copyright (c) 2019-2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

import
  # Status
  chronicles, chronos, metrics,
  results,
  kzg4844/[kzg, kzg_abi],
  # Internals
  ../spec/[
    beaconstate, state_transition_block, forks, helpers, pq_stark,
    network, signatures, peerdas_helpers],
  ../telemetry/pq_events,
  ../consensus_object_pools/[
    attestation_pool, blockchain_dag, block_clearance, block_quarantine,
    column_quarantine, envelope_quarantine, execution_payload_pool,
    light_client_pool, payload_attestation_pool, spec_cache,
    sync_committee_msg_pool, validator_change_pool],
  ../beacon_clock,
  ./batch_validation

from std/sequtils import anyIt
from libp2p/protocols/pubsub/errors import ValidationResult
from ../consensus_object_pools/common_tools import
  is_gas_limit_target_compatible

export results, ValidationResult

logScope:
  topics = "gossip_checks"

declareCounter beacon_attestations_dropped_queue_full,
  "Number of attestations dropped because queue is full"

declareCounter beacon_aggregates_dropped_queue_full,
  "Number of aggregates dropped because queue is full"

declareCounter beacon_sync_messages_dropped_queue_full,
  "Number of sync committee messages dropped because queue is full"

declareCounter beacon_contributions_dropped_queue_full,
  "Number of sync committee contributions dropped because queue is full"

declareCounter beacon_data_column_sidecars_dropped_queue_full,
  "Number of data column sidecars dropped because queue is full"

# This result is a little messy in that it returns Result.ok for
# ValidationResult.Accept and an err for the others - this helps transport
# an error message to callers but could arguably be done in an cleaner way.
type
  ValidationError* = (ValidationResult, cstring)

  SeenProposerPreferences* =
    array[MIN_SEED_LOOKAHEAD + 2,
      array[SLOTS_PER_EPOCH, Table[Eth2Digest, SignedProposerPreferences]]]

template errIgnore*(msg: cstring): untyped =
  err((ValidationResult.Ignore, msg))
template errReject*(msg: cstring): untyped =
  err((ValidationResult.Reject, msg))

template addMissingValid(
    quarantine: var Quarantine, root: Eth2Digest, prefix: static string
): untyped =
  # Add the given root that is required to be valid, returning a reject if it
  # turns out it is not
  let missing = quarantine.addMissing(root)
  if missing.isOk:
    errIgnore(cstring(prefix & " not found"))
  else:
    case missing.error
    of UnviableKind.UnviableFork:
      errIgnore(cstring(prefix & " from unviable fork"))
    of UnviableKind.Invalid:
      errReject(cstring(prefix & " invalid"))

template addMissingValid(
    quarantine: var Quarantine, root, descendant: Eth2Digest, prefix: static string
): untyped =
  # Add the given root that is required to be valid, returning a reject if it
  # turns out it is not - descendant inherits the viability of the parent
  let missing = quarantine.addMissing(root)
  if missing.isOk:
    errIgnore(cstring(prefix & " not found"))
  else:
    # The descendant is unviable the same way as the parent!
    discard quarantine.addUnviable(descendant, missing.error)
    case missing.error
    of UnviableKind.UnviableFork:
      errIgnore(cstring(prefix & " from unviable fork"))
    of UnviableKind.Invalid:
      errReject(cstring(prefix & " invalid"))

# Internal checks
# ----------------------------------------------------------------

func check_attestation_block(
    pool: AttestationPool, attestationSlot: Slot, blck: BlockRef):
    Result[void, ValidationError] =
  # The voted-for block must be a descendant of the finalized block, thus it
  # must be at least as new as the finalized block - other blocks that are not
  # rooted in the finalized chain will be pruned by the chain dag, and thus we
  # can no longer get a BlockRef for them
  if not (blck.slot >= pool.dag.finalizedHead.blck.slot):
    return errIgnore("Voting for pre-finalized block")

  # The attestation shouldn't be voting for a block that didn't exist at the
  # time - not in spec, but hard to reason about
  if not (attestationSlot >= blck.slot):
    return errIgnore("Voting for block that didn't exist at the time")

  # We'll also cap it at 4 epochs which is somewhat arbitrary, but puts an
  # upper bound on the processing done to validate the attestation
  # TODO revisit with less arbitrary approach
  if not ((attestationSlot - blck.slot) <= uint64(4 * SLOTS_PER_EPOCH)):
    return errIgnore("Voting for very old block")

  ok()

func check_propagation_slot_range(
    cfg: RuntimeConfig,
    msgSlot: Slot,
    wallTime: BeaconTime): Result[void, ValidationError] =
  if cfg.is_future_slot(msgSlot, wallTime):
    return errIgnore("Attestation slot in the future")

  # https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.0/specs/deneb/p2p-interface.md#new-is_current_or_previous_epoch
  if (msgSlot.epoch + 2).start_slot.start_beacon_time(cfg.timeParams) +
      cfg.gossipClockDisparityDuration < wallTime:
    return errIgnore("Attestation slot in the past")

  ok()

func check_slot_exact(
    cfg: RuntimeConfig,
    msgSlot: Slot,
    wallTime: BeaconTime): Result[Slot, ValidationError] =
  if cfg.is_future_slot(msgSlot, wallTime):
    return errIgnore("Sync committee slot in the future")

  if (msgSlot + 1).start_beacon_time(cfg.timeParams) +
      cfg.gossipClockDisparityDuration < wallTime:
    return errIgnore("Sync committee slot in the past")

  ok(msgSlot)

proc check_beacon_and_target_block(
    pool: var AttestationPool, data: AttestationData):
    Result[tuple[blck: BlockRef, target: BlockSlot], ValidationError] =
  # The block being voted for (data.beacon_block_root) passes validation - by
  # extension, the target block must at that point also pass validation.
  # The voted-for block and the target block are returned.
  # We rely on the chain DAG to have been validated, so check for the existence
  # of the block in the pool.
  let blck = pool.dag.getBlockRef(data.beacon_block_root).valueOr:
    return pool.quarantine[].addMissingValid(
      data.beacon_block_root, "AttestationData: block"
    )

  # Not in spec - check that rewinding to the state is sane
  ? check_attestation_block(pool, data.slot, blck)

  # [REJECT] The attestation's target block is an ancestor of the block named
  # in the LMD vote -- i.e.
  # get_checkpoint_block(store, attestation.data.beacon_block_root,
  # attestation.data.target.epoch) == attestation.data.target.root
  # the sanity of target.epoch has been checked by check_attestation_slot_target
  let target = blck.atCheckpoint(data.target).valueOr:
    return errReject("Attestation target is not ancestor of LMD vote block")

  ok((blck, target))

func check_aggregation_count(
    attestation: electra.Attestation | gloas.Attestation,
    singular: bool): Result[void, ValidationError] =
  block:
    let ones = attestation.committee_bits.countOnes()
    if singular and ones != 1:
      return errReject("Attestation must have a single committee bit set")
    elif not singular and ones < 1:
      return errReject("Attestation must have at least one committee bit set")

  block:
    let ones = attestation.aggregation_bits.countOnes()
    if singular and ones != 1:
      return errReject("Attestation must have a single attestation bit set")
    elif not singular and ones < 1:
      return errReject("Attestation must have at least one attestation bit set")

  ok()

func check_attestation_subnet(
    shufflingRef: ShufflingRef, slot: Slot, committee_index: CommitteeIndex,
    subnet_id: SubnetId): Result[void, ValidationError] =
  let
    expectedSubnet = compute_subnet_for_attestation(
      get_committee_count_per_slot(shufflingRef), slot, committee_index)

  if expectedSubnet != subnet_id:
    return errReject("Attestation not on the correct subnet")

  ok()

func check_data_column_sidecar_inclusion_proof(
    data_column_sidecar: ref fulu.DataColumnSidecar):
    Result[void, ValidationError] =
  let res = data_column_sidecar[].verify_data_column_sidecar_inclusion_proof()
  if res.isErr:
    return errReject(res.error)

  ok()

# Gossip Validation
# ----------------------------------------------------------------

# Generally, the following rules apply for gossip validation:
#
# [REJECT]
# This doesn't depend on the wall clock or the exact state of the DAG; it's
# an internal consistency/correctness check only, and effectively never has
# false positives. These don't, for example, arise from timeouts.
#
# [IGNORE]
# This may be intermittent, depend on timing or the current state of the DAG.

template checkedReject(
    msg: cstring, strictVerification: bool): untyped =
  if strictVerification:
    raiseAssert $msg
  errReject(msg)

template checkedReject(
    error: ValidationError, strictVerification: bool): untyped =
  doAssert error[0] == ValidationResult.Reject
  if strictVerification:
    raiseAssert $error[1]
  err(error)

template checkedResult*(
    error: ValidationError, strictVerification: bool): untyped =
  if error[0] == ValidationResult.Reject and strictVerification:
    raiseAssert $error[1]
  err(error)

# ChainDAGRef
template checkedReject(
    dag: ChainDAGRef, msg: cstring): untyped =
  checkedReject(msg, strictVerification in dag.updateFlags)

template checkedReject(
    dag: ChainDAGRef, error: ValidationError): untyped =
  checkedReject(error, strictVerification in dag.updateFlags)

template checkedResult(
    dag: ChainDAGRef, error: ValidationError): untyped =
  checkedResult(error, strictVerification in dag.updateFlags)

# AttestationPool
template checkedReject(
    pool: ref AttestationPool, msg: cstring): untyped =
  pool[].dag.checkedReject(msg)

template checkedReject(
    pool: ref AttestationPool, error: ValidationError): untyped =
  pool[].dag.checkedReject(error)

template checkedResult(
    pool: ref AttestationPool, error: ValidationError): untyped =
  pool[].dag.checkedResult(error)

# ValidatorChangePool
template checkedReject(
    pool: ValidatorChangePool, msg: cstring): untyped =
  pool.dag.checkedReject(msg)

# https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.0/specs/fulu/p2p-interface.md#new-data_column_sidecar_subnet_id
proc validateDataColumnSidecar*(
    dag: ChainDAGRef,
    batchCrypto: ref BatchCrypto,
    quarantine: ref Quarantine,
    fuluColumnQuarantine: ref FuluColumnQuarantine,
    data_column_sidecar: ref fulu.DataColumnSidecar,
    wallTime: BeaconTime, subnet_id: uint64
): Future[Result[void, ValidationError]] {.async: (raises: [CancelledError]).} =
  # If the header is invalid, so is the block that shares its block_root ->
  # we can mark those blocks invalid without further processing
  template block_header: untyped = data_column_sidecar[].signed_block_header.message
  # [REJECT] The sidecar is valid as verified by verify_data_column_sidecar
  block:
    let v = verify_data_column_sidecar(dag.cfg, data_column_sidecar[])
    if v.isErr:
      return dag.checkedReject(v.error)

  # [REJECT] The sidecar is for the correct subnet
  if not (compute_subnet_for_data_column_sidecar(data_column_sidecar[].index) == subnet_id):
    return dag.checkedReject("DataColumnSidecar: sidecar is for wrong subnet")

  # [IGNORE] The sidecar is not from a future slot
  # (MAY be queued for processing at the appropriate slot)
  if dag.cfg.is_future_slot(block_header.slot, wallTime):
    return errIgnore("DataColumnSidecar: sidecar is from a future slot")

  # [IGNORE] The sidecar is from a slot greater than the latest finalized slot
  if not (block_header.slot > dag.finalizedHead.slot):
    return errIgnore(
      "DataColumnSidecar: sidecar is not from a slot greater than the latest finalized slot")

  # [IGNORE] The sidecar is the first sidecar for the tuple
  # (block_header.slot, block_header.proposer_index, sidecar.index)
  let block_root = hash_tree_root(block_header)
  if fuluColumnQuarantine[].hasSidecar(
      block_root, block_header.slot, block_header.proposer_index,
      data_column_sidecar[].index):
    return errIgnore(
      "DataColumnSidecar: already seen sidecar from this proposer for this slot and index")

  # [REJECT] The sidecar is valid as verified by
  # verify_data_column_sidecar_inclusion_proof
  block:
    let v = check_data_column_sidecar_inclusion_proof(data_column_sidecar)
    if v.isErr:
      return dag.checkedReject(v.error)

  # [IGNORE] The sidecar's block's parent has been seen
  # (MAY be queued for processing once the parent block is retrieved)
  #
  # [REJECT] The sidecar's block's parent passes validation
  let parent = dag.getBlockRef(block_header.parent_root).valueOr:
    return quarantine[].addMissingValid(
      block_header.parent_root, block_root, "DataColumnSidecar: parent"
    )

  # [REJECT] The sidecar is from a higher slot than the sidecar's block's parent
  if not (block_header.slot > parent.bid.slot):
    discard quarantine[].addUnviable(block_root, UnviableKind.Invalid)
    return dag.checkedReject(
      "DataColumnSidecar: sidecar is not from a higher slot than its parent")

  # [REJECT] The current finalized_checkpoint is an ancestor of the sidecar's
  # block
  let
    finalized_checkpoint = dag.headState.finalized_checkpoint
    ancestor = get_ancestor(parent, finalized_checkpoint.epoch.start_slot)

  if ancestor.isNil:
    # This shouldn't happen: we should always be able to trace the parent back
    # to the finalized checkpoint (else it wouldn't be in the DAG)
    return errIgnore("DataColumnSidecar: Can't find ancestor")

  if not (
      finalized_checkpoint.root == ancestor.root or
      finalized_checkpoint.root.isZero):
    discard quarantine[].addUnviable(block_root, UnviableKind.Invalid)
    return dag.checkedReject(
      "DataColumnSidecar: finalized checkpoint is not an ancestor of sidecar's block")

  # [REJECT] The proposer index is a valid validator index
  # [REJECT] The proposer signature of sidecar.signed_block_header is valid
  # [REJECT] The sidecar is proposed by the expected proposer_index
  # (if shuffling is not available, IGNORE instead and MAY be queued for later)

  dag.verifyBlockProposer(
    parent, block_header.slot, block_header.proposer_index, block_root,
    data_column_sidecar[].signed_block_header.signature,
    quarantine.latest_sidecar_signatures
  ).isOkOr:
    if error.invalid:
      discard quarantine[].addUnviable(block_root, UnviableKind.Invalid)
    return dag.checkedReject(error.msg)

  # Cache the verified (block_root, signature) pair for future fast-path checks
  quarantine.latest_sidecar_signatures.put(
    (block_root, data_column_sidecar[].signed_block_header.signature), ())

  # [REJECT] The sidecar is valid as verified by
  # verify_data_column_sidecar_kzg_proofs
  case await batchCrypto.scheduleDataColumnSidecarCheck(data_column_sidecar)
  of BatchResult.Invalid:
    return dag.checkedReject("DataColumnSidecar: invalid sidecar kzg proofs")
  of BatchResult.Timeout:
    beacon_data_column_sidecars_dropped_queue_full.inc()
    return errIgnore("DataColumnSidecar: timeout checking KZG proofs")
  of BatchResult.Valid:
    discard # keep going only in this case

  # The KZG proof check yielded - re-check that no other copy of this sidecar
  # was verified and stored in the meantime
  if fuluColumnQuarantine[].hasVerifiedSidecar(
      block_root, data_column_sidecar[].index):
    return errIgnore("DataColumnSidecar: already have valid data column")

  # Send notification about new data column sidecar via callback
  let onDataColumnSidecarCallback =
    fuluColumnQuarantine[].onDataColumnSidecarCallback()

  if not(isNil(onDataColumnSidecarCallback)):
    onDataColumnSidecarCallback DataColumnSidecarInfoObject(
      block_root: block_root,
      index: data_column_sidecar[].index,
      slot: data_column_sidecar[].signed_block_header.message.slot,
      kzg_commitments: data_column_sidecar[].kzg_commitments.asSeq)

  # Notify with the full sidecar so the EL (out of spec)
  # getBlobs service can derive header/commitments/inclusion proof when the
  # block has not yet been seen via gossip.
  let onFuluColumnAddedCallback =
    fuluColumnQuarantine[].onFuluDataColumnSidecarAddedCallback()
  if not(isNil(onFuluColumnAddedCallback)):
    onFuluColumnAddedCallback newClone(data_column_sidecar)

  ok()

# https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.0/specs/gloas/p2p-interface.md#modified-data_column_sidecar_subnet_id
proc validateDataColumnSidecar*(
    dag: ChainDAGRef,
    batchCrypto: ref BatchCrypto,
    quarantine: ref Quarantine,
    gloasColumnQuarantine: ref GloasColumnQuarantine,
    executionPayloadBidPool: ref ExecutionPayloadBidPool,
    data_column_sidecar: ref gloas.DataColumnSidecar,
    wallTime: BeaconTime, subnet_id: uint64
): Future[Result[void, ValidationError]] {.async: (raises: [CancelledError]).} =
  template blockRoot(): auto = data_column_sidecar[].beacon_block_root

  if data_column_sidecar[].index >= NUMBER_OF_COLUMNS:
    return dag.checkedReject(
      "DataColumnSidecar: index exceeds the NUMBER_OF_COLUMNS")

  # [REJECT] The sidecar is for the correct subnet
  #
  # Keep before block-seen [IGNORE] so the [REJECT] occurs properly
  if not (compute_subnet_for_data_column_sidecar(data_column_sidecar[].index) ==
      subnet_id):
    return dag.checkedReject("DataColumnSidecar: sidecar is for wrong subnet")

  # [IGNORE] The sidecar is not from a future slot
  # (MAY be queued for processing at the appropriate slot)
  if dag.cfg.is_future_slot(data_column_sidecar[].slot, wallTime):
    return errIgnore("DataColumnSidecar: sidecar is from a future slot")

  # [IGNORE] A block for the sidecar has been seen (via gossip or non-gossip
  # sources) (MAY be queued until block is retrieved)
  # (SHOULD queue at least one sidecar per peer per subnet)
  if gloasColumnQuarantine[].hasVerifiedSidecar(
      blockRoot, data_column_sidecar[].index):
    return errIgnore(
      "DataColumnSidecar: already seen sidecar for this block root and index")

  #
  # [REJECT] The block for the sidecar passes validation
  let (blockSlot, blob_kzg_commitments) =
    block:
      let
        blckRef = dag.getBlockRef(blockRoot).valueOr:
          if blockRoot notin quarantine.unviable:
            gloasColumnQuarantine[].put(
              blockRoot, data_column_sidecar, verified = false)
          return quarantine[].addMissingValid(
            blockRoot, "DataColumnSidecar: block")
        forkedBlock = dag.getForkedBlock(blckRef.bid).valueOr:
          info "block is missing, database corrupt?",
            root = shortLog(blockRoot)
          return errIgnore("DataColumnSidecar: block not yet seen")
      withBlck(forkedBlock):
        when consensusFork >= ConsensusFork.Gloas:
          template bid: untyped =
            forkyBlck.message.body.signed_execution_payload_bid.message
          (forkyBlck.message.slot, bid.blob_kzg_commitments)
        else:
          return errIgnore("DataColumnSidecar: block in incorrect fork")

  # [REJECT] The sidecar's slot matches the slot of the block
  if not (blockSlot == data_column_sidecar[].slot):
    return dag.checkedReject(
      "DataColumnSidecar: sidecar's slot does not match block's slot")

  # [REJECT] The sidecar passes structural validation
  block:
    let v = verify_data_column_sidecar(
      dag.cfg, data_column_sidecar[], blob_kzg_commitments)
    if v.isErr:
      return dag.checkedReject(v.error)

  # [REJECT] The sidecar's column data passes KZG verification
  case await batchCrypto.scheduleDataColumnSidecarCheck(
      data_column_sidecar, blob_kzg_commitments.asSeq)
  of BatchResult.Invalid:
    return dag.checkedReject("DataColumnSidecar: invalid sidecar kzg proofs")
  of BatchResult.Timeout:
    beacon_data_column_sidecars_dropped_queue_full.inc()
    return errIgnore("DataColumnSidecar: timeout checking KZG proofs")
  of BatchResult.Valid:
    discard # keep going only in this case

  # [IGNORE] This is the first sidecar seen for this block root and column index
  # An unverified sidecar at the same index (queued before its block was
  # seen) does not count: this one has a valid kzg proof and supersedes it.
  if gloasColumnQuarantine[].hasVerifiedSidecar(
      blockRoot, data_column_sidecar[].index):
    return errIgnore(
      "DataColumnSidecar: already seen sidecar for this block root and index")

  # Send notification about new data column sidecar via callback
  let onDataColumnSidecarCallback =
    gloasColumnQuarantine[].onDataColumnSidecarCallback()

  if not(isNil(onDataColumnSidecarCallback)):
    onDataColumnSidecarCallback DataColumnSidecarInfoObject(
      block_root: blockRoot,
      index: data_column_sidecar[].index,
      slot: data_column_sidecar[].slot,
      kzg_commitments: blob_kzg_commitments)

  ok()

template validateBeaconBlockPerFork(
    dag: ChainDAGRef, _: ref Quarantine, _: ref EnvelopeQuarantine,
    signed_beacon_block: fulu.SignedBeaconBlock, _: BlockRef): untyped =
  # https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.0/specs/bellatrix/p2p-interface.md#modified-beacon_block
  # If the execution is enabled for the block -- i.e.
  # is_execution_enabled(state, block.body) then validate the following:
  #
  # `is_execution_enabled(state, block.body)` is
  # `is_merge_transition_complete(state) or is_execution_block(block)`. Nimbus
  # doesn't support merging networks, so becomes `is_execution_block(block)`.
  if signed_beacon_block.message.is_execution_block:
    # [REJECT] The block's execution payload timestamp is correct with respect
    # to the slot -- i.e. execution_payload.timestamp ==
    # compute_timestamp_at_slot(state, block.slot).
    let timestampAtSlot =
      withState(dag.headState):
        dag.timeParams.compute_timestamp_at_slot(
          forkyState.data, signed_beacon_block.message.slot)
    if not (signed_beacon_block.message.body.execution_payload.timestamp ==
        timestampAtSlot):
      discard quarantine[].addUnviable(signed_beacon_block.root, UnviableKind.Invalid)
      return dag.checkedReject(
        "BeaconBlock: incorrect execution payload timestamp")

  # https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.0/specs/electra/p2p-interface.md#modified-beacon_block
  # https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.0/specs/fulu/p2p-interface.md#modified-beacon_block
  # The condition:
  # [REJECT] The block's parent (defined by `block.parent_root`) passes all
  # validation (excluding execution node verification of the
  # `block.body.execution_payload`).
  # cannot occur here, because Nimbus's optimistic sync waits for either
  # `ACCEPTED` or `SYNCING` from the EL to get this far.
  # [REJECT] The length of KZG commitments is less than or equal to the
  # limitation defined in Consensus Layer -- i.e. validate that
  # len(body.signed_beacon_block.message.blob_kzg_commitments) <= MAX_BLOBS_PER_BLOCK
  let blob_params =
    dag.cfg.get_blob_parameters(signed_beacon_block.message.slot.epoch())
  if not (lenu64(signed_beacon_block.message.body.blob_kzg_commitments) <=
      blob_params.MAX_BLOBS_PER_BLOCK):
    return dag.checkedReject("BeaconBlock: too many blob kzg commitments")

template validateGloasBlockBodyLimits(
    dag: ChainDAGRef, signed_beacon_block: untyped): untyped =
  template body: untyped = signed_beacon_block.message.body
  # [REJECT] The counts of `block.body.parent_execution_requests` are within
  # their respective limits.
  template parent_execution_requests: untyped =
    body.parent_execution_requests
  if parent_execution_requests.withdrawals.lenu64 >
      MAX_WITHDRAWAL_REQUESTS_PER_PAYLOAD:
    return dag.checkedReject("BeaconBlock: too many withdrawal requests")
  if parent_execution_requests.consolidations.lenu64 >
      MAX_CONSOLIDATION_REQUESTS_PER_PAYLOAD:
    return dag.checkedReject("BeaconBlock: too many consolidation requests")
  if parent_execution_requests.builder_deposits.lenu64 >
      MAX_BUILDER_DEPOSIT_REQUESTS_PER_PAYLOAD:
    return dag.checkedReject("BeaconBlock: too many builder deposit requests")
  if parent_execution_requests.builder_exits.lenu64 >
      MAX_BUILDER_EXIT_REQUESTS_PER_PAYLOAD:
    return dag.checkedReject("BeaconBlock: too many builder exit requests")

  # [REJECT] The counts of the block body operations are within their
  # respective limits.
  when typeof(signed_beacon_block).kind < ConsensusFork.Heze:
    if body.deposits.lenu64 != 0:
      return dag.checkedReject("BeaconBlock: block must not contain deposits")
  verify_block_body_operation_limits(body).isOkOr:
    return dag.checkedReject(error)

# https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.4/specs/gloas/p2p-interface.md#modified-beacon_block
# https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.4/specs/heze/p2p-interface.md#modified-verify_block_body_operation_limits
template validateBeaconBlockPerFork(
    dag: ChainDAGRef,
    quarantine: ref Quarantine,
    envelopeQuarantine: ref EnvelopeQuarantine,
    signed_beacon_block: gloas.SignedBeaconBlock | pq.SignedBeaconBlock | heze.SignedBeaconBlock,
    parent: BlockRef): untyped =
  template blck: untyped = signed_beacon_block.message
  template bid: untyped = blck.body.signed_execution_payload_bid.message

  # [REJECT] The bid's parent equals the block's parent
  if not (bid.parent_block_root == blck.parent_root):
    return dag.checkedReject("BeaconBlock: bid's parent does not equal block's parent")

  let executionParent = block:
    let ancestor = dag.executionParent(parent, bid.parent_block_hash)
    # The parent's own payload or the one the parent built on
    if ancestor.isSome and (ancestor.get == parent or
        dag.loadExecutionAndParentBlockHash(parent).parentHash ==
          Opt.some(bid.parent_block_hash)):
      ancestor.get
    elif ancestor.isNone and
        dag.hasExecutionCheckpoint(parent, bid.parent_block_hash):
      BlockRef(nil)
    else:
      # [REJECT] If the parent is not full, the bid builds on the parent's
      # execution head
      return dag.checkedReject(
        "BeaconBlock: bid does not build on the parent's execution head")

  # [IGNORE] If the parent block is full, the parent payload is valid
  # (MAY be queued until the parent payload is verified)
  if not executionParent.isNil and
      executionParent.slot.epoch() >= dag.cfg.GLOAS_FORK_EPOCH:
    # The executionParent exists in DAG, so we should check unviable envelope
    # and the database for the validation rules.
    if executionParent.root in envelopeQuarantine.unviable:
      return dag.checkedReject("BeaconBlock: unviable execution parent")
    elif not dag.db.containsExecutionPayloadEnvelope(executionParent.root):
      if executionParent.slot != GENESIS_SLOT:
        envelopeQuarantine[].addMissing(executionParent.root)
      discard quarantine[].addOrphan(dag.finalizedHead.slot, signed_beacon_block)
      return errIgnore("BeaconBlock: parent payload is not verified")

  # [REJECT] The length of KZG commitments is less than or equal to the
  # limitation defined in the consensus layer -- i.e. validate that
  # `len(bid.blob_kzg_commitments) <= max_blobs_per_block`.
  if not (bid.blob_kzg_commitments.lenu64 <=
      dag.cfg.get_blob_parameters(blck.slot.epoch).MAX_BLOBS_PER_BLOCK):
    return dag.checkedReject("BeaconBlock: too many blob kzg commitments")

  when typeof(signed_beacon_block).kind == ConsensusFork.Pq:
    # https://github.com/ethereum/consensus-specs/blob/66f143ec87da07452e3059b0954584014043125e/specs/_features/pq/p2p-interface.md#modified-beacon_block
    verify_execution_requests_limits(blck.body.parent_execution_requests).isOkOr:
      return dag.checkedReject(error)
    verify_block_body_operation_limits(blck.body).isOkOr:
      return dag.checkedReject(error)
  else:
    dag.validateGloasBlockBodyLimits(signed_beacon_block)

# https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.0/specs/phase0/p2p-interface.md#beacon_block
# https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.0/specs/bellatrix/p2p-interface.md#modified-beacon_block
# https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.0/specs/gloas/p2p-interface.md#modified-beacon_block
proc validateBeaconBlock*(
    dag: ChainDAGRef, quarantine: ref Quarantine,
    envelopeQuarantine: ref EnvelopeQuarantine,
    signed_beacon_block: ForkySignedBeaconBlock,
    wallTime: BeaconTime, flags: UpdateFlags): Result[void, ValidationError] =
  # In general, checks are ordered from cheap to expensive. Especially, crypto
  # verification could be quite a bit more expensive than the rest. This is an
  # externally easy-to-invoke function by tossing network packets at the node.

  # [IGNORE] The block is not from a future slot (with a
  # MAXIMUM_GOSSIP_CLOCK_DISPARITY allowance) -- i.e. validate that
  # signed_beacon_block.message.slot <= current_slot (a client MAY queue future
  # blocks for processing at the appropriate slot).
  if dag.cfg.is_future_slot(signed_beacon_block.message.slot, wallTime):
    return errIgnore("BeaconBlock: block is from a future slot")

  # [IGNORE] The block is from a slot greater than the latest finalized slot --
  # i.e. validate that signed_beacon_block.message.slot >
  # compute_start_slot_at_epoch(state.finalized_checkpoint.epoch)
  if not (signed_beacon_block.message.slot > dag.finalizedHead.slot):
    return errIgnore("BeaconBlock: block is not from a slot greater than the latest finalized slot")

  # [IGNORE] The block is the first block with valid signature received for the
  # proposer for the slot, signed_beacon_block.message.slot.
  #
  # While this condition is similar to the proposer slashing condition at
  # https://github.com/ethereum/consensus-specs/blob/v1.4.0-beta.1/specs/phase0/validator.md#proposer-slashing
  # it's not identical, and this check does not address slashing:
  #
  # (1) The beacon blocks must be conflicting, i.e. different, for the same
  #     slot and proposer. This check also catches identical blocks.
  #
  # (2) By this point in the function, it's not been checked whether they're
  #     signed yet. As in general, expensive checks should be deferred, this
  #     would add complexity not directly relevant this function.
  #
  # (3) As evidenced by point (1), the similarity in the validation condition
  #     and slashing condition, while not coincidental, aren't similar enough
  #     to combine, as one or the other might drift.
  #
  # (4) Furthermore, this function, as much as possible, simply returns a yes
  #     or no answer, without modifying other state for p2p network interface
  #     validation. Complicating this interface, for the sake of sharing only
  #     couple lines of code, wouldn't be worthwhile.
  if dag.containsForkBlock(signed_beacon_block.root):
    # The gossip algorithm itself already does one round of hashing to find
    # already-seen data, but it is fairly aggressive about forgetting about
    # what it has seen already
    # "[IGNORE] The block is the first block ..."
    return errIgnore("BeaconBlock: already seen")
  let proposerSlotKey = (
    signed_beacon_block.message.slot,
    signed_beacon_block.message.proposer_index)
  if proposerSlotKey in quarantine.seenProposerSlots:
    return errIgnore("BeaconBlock: " &
      "block is not the first valid block for this slot and proposer")

  # [IGNORE] The block's parent (defined by block.parent_root) has been seen
  # (via both gossip and non-gossip sources) (a client MAY queue blocks for
  # processing once the parent block is retrieved).
  #
  # [REJECT] The block's parent (defined by block.parent_root)
  # passes validation.
  let parent = dag.getBlockRef(signed_beacon_block.message.parent_root).valueOr:
    # When the parent is missing, we can't validate the block and instead queue
    # it for later processing
    quarantine[].addOrphan(dag.finalizedHead.slot, signed_beacon_block).isOkOr:
      # Queueing failed because the parent was unviable - this means this block
      # is unviable as well, for the same reason
      case error
      of UnviableKind.Invalid:
        when typeof(signed_beacon_block).kind <= ConsensusFork.Fulu:
          # These checks are removed in Gloas.
          if signed_beacon_block.message.is_execution_block:
            # https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.0/specs/bellatrix/p2p-interface.md#modified-beacon_block
            #
            # Blocks with execution enabled will be permitted to propagate
            # regardless of the validity of the execution payload. This prevents
            # network segregation between optimistic and non-optimistic nodes.
            #
            # If execution_payload verification of block's parent by an execution
            # node is not complete:
            #
            # - [REJECT] The block's parent (defined by `block.parent_root`) passes
            #   all validation (excluding execution node verification of the
            #   `block.body.execution_payload`).
            #
            # otherwise:
            #
            # - [IGNORE] The block's parent (defined by `block.parent_root`) passes
            #   all validation (including execution node verification of the
            #   `block.body.execution_payload`).

            # Implementation restrictions:
            #
            # - We know that the parent was marked unviable, but don't know
            #   whether it was marked unviable due to consensus (REJECT) or
            #   execution (IGNORE) verification failure. We err on the IGNORE side.
            #   TODO track this as a separate UnviableKind
            return errIgnore("BeaconBlock: parent invalid")
          else:
            return errReject("BeaconBlock: parent invalid")
        else:
          # [REJECT] The block's parent passes validation
          return errReject("BeaconBlock: block's parent is invalid")
      of UnviableKind.UnviableFork:
        return errIgnore("BeaconBlock: parent from unviable fork")

    debug "Block quarantined",
      blockRoot = shortLog(signed_beacon_block.root),
      blck = shortLog(signed_beacon_block.message),
      signature = shortLog(signed_beacon_block.signature)

    return errIgnore("BeaconBlock: block's parent has not been seen")

  when typeof(signed_beacon_block).kind <= ConsensusFork.Fulu:
    # [IGNORE] The block's parent passed validation but its execution payload
    # is invalid
    if parent.optimisticStatus == OptimisticStatus.invalidated:
      return errIgnore("BeaconBlock: block's parent is valid and its payload is invalid")

  dag.validateBeaconBlockPerFork(
    quarantine, envelopeQuarantine, signed_beacon_block, parent)

  # [REJECT] The block is from a higher slot than its parent.
  if not (signed_beacon_block.message.slot > parent.bid.slot):
    return dag.checkedReject(
      "BeaconBlock: block is not from a higher slot than its parent")

  # [REJECT] The current finalized_checkpoint is an ancestor of block -- i.e.
  # get_ancestor(store, block.parent_root,
  # compute_start_slot_at_epoch(store.finalized_checkpoint.epoch)) ==
  # store.finalized_checkpoint.root
  let
    finalized_checkpoint = dag.headState.finalized_checkpoint
    ancestor = get_ancestor(parent, finalized_checkpoint.epoch.start_slot)

  if ancestor.isNil:
    # This shouldn't happen: we should always be able to trace the parent back
    # to the finalized checkpoint (else it wouldn't be in the DAG)
    return errIgnore("BeaconBlock: Can't find ancestor")

  if not (
      finalized_checkpoint.root == ancestor.root or
      finalized_checkpoint.root.isZero):
    discard quarantine[].addUnviable(signed_beacon_block.root, UnviableKind.Invalid)
    return dag.checkedReject(
      "BeaconBlock: finalized checkpoint is not an ancestor of block")

  # [REJECT] The block is proposed by the expected proposer_index for the
  # block's slot in the context of the current shuffling (defined by
  # parent_root/slot). If the proposer_index cannot immediately be verified
  # against the expected shuffling, the block MAY be queued for later
  # processing while proposers for the block's branch are calculated -- in such
  # a case do not REJECT, instead IGNORE this message.
  # [REJECT] The proposer signature, signed_beacon_block.signature, is valid
  # with respect to the proposer_index pubkey.
  dag.verifyBlockProposer(
    parent, signed_beacon_block.message.slot,
    signed_beacon_block.message.proposer_index, signed_beacon_block.root,
    signed_beacon_block.signature,
    quarantine.latest_sidecar_signatures
  ).isOkOr:
    if error.invalid:
      discard quarantine[].addUnviable(signed_beacon_block.root, UnviableKind.Invalid)
    return dag.checkedReject(error.msg)

  # Cache the verified (block_root, signature) pair for future fast-path checks
  quarantine.seenProposerSlots.put(proposerSlotKey, ())
  quarantine.latest_sidecar_signatures.put(
    (signed_beacon_block.root, signed_beacon_block.signature.sigKey), ())

  ok()

# https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.5/specs/gloas/p2p-interface.md#new-get_max_payload_gas_limit
proc get_max_payload_gas_limit(
    dag: ChainDAGRef, parentRef: BlockRef, parentBlockHash: Eth2Digest,
    bidGasLimit: uint64): uint64 =
  let
    executionParent = dag.executionParent(
        parentRef, parentBlockHash).valueOr:
      return bidGasLimit
    executionParentBlock = dag.getForkedBlock(executionParent.bid).valueOr:
      return bidGasLimit
    parentGasLimit =
      withBlck(executionParentBlock):
        when consensusFork >= ConsensusFork.Gloas:
          forkyBlck.message.body.signed_execution_payload_bid.message.gas_limit
        else:
          return bidGasLimit
    q = parentGasLimit div 1024
  parentGasLimit + (if q > 1: q - 1 else: 0)

# https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.5/specs/gloas/p2p-interface.md#new-execution_payload
proc validateExecutionPayload*(
    dag: ChainDAGRef, quarantine: ref Quarantine,
    envelopeQuarantine: ref EnvelopeQuarantine,
    signed_execution_payload_envelope: AnySignedExecutionPayloadEnvelope,
    wallTime: BeaconTime): Result[void, ValidationError] =
  template envelope: untyped = signed_execution_payload_envelope.message
  template payload: auto = envelope.payload
  const isPq =
    signed_execution_payload_envelope is PqSignedExecutionPayloadEnvelope

  # [IGNORE] The node has not seen another valid envelope for this block root
  # from this builder
  if dag.db.containsExecutionPayloadEnvelope(envelope.beacon_block_root) or
      envelope.beacon_block_root in envelopeQuarantine.unviable or
      # Check if a valid envelope exists by the key
      envelopeQuarantine[].hasTrustedOrphan(
        envelope.beacon_block_root, envelope.builder_index) or
      # Check if it is already queued
      envelopeQuarantine[].hasOrphan(signed_execution_payload_envelope):
    return errIgnore(
      "ExecutionPayload: already seen envelope for this block root from this builder")

  # [IGNORE] The envelope's block root has been seen (via gossip or non-gossip
  # sources) (MAY be queued until block is retrieved)
  # [REJECT] The envelope's block passes validation
  let blckRef = dag.getBlockRef(envelope.beacon_block_root).valueOr:
    if envelope.beacon_block_root in quarantine.unviable or
        quarantine[].checkOrphan(envelope.beacon_block_root):
      return dag.checkedReject(
        "ExecutionPayload: envelope's block failed validation")
    # No matching block can exist: blocks [IGNORE] future slots.
    if not dag.cfg.is_future_slot(envelope.slot, wallTime):
      # TODO: when the envelope arrives before its block, we return IGNORE
      # which prevents it from being forwarded to peers. The envelope is
      # quarantined and processed locally once the block arrives, but never
      # re-gossiped to peers who may also be missing it.
      discard quarantine[].addMissing(envelope.beacon_block_root)
      envelopeQuarantine[].addUntrustedOrphan(
        dag.finalizedHead.slot, signed_execution_payload_envelope)
    return errIgnore("ExecutionPayload: envelope's block has not been seen")

  # [IGNORE] The envelope is from a slot greater than or equal to the latest
  # finalized slot
  if not (envelope.slot >= dag.finalizedHead.slot):
    return errIgnore(
      "ExecutionPayload: envelope is from a slot before the latest finalized slot")

  let (blockSlot, proposerIndex, parentRoot, bid) =
    block:
      let forkedBlock = dag.getForkedBlock(blckRef.bid).valueOr:
        return dag.checkedReject(
          "ExecutionPayload: envelope's block failed validation")
      withBlck(forkedBlock):
        when consensusFork >= ConsensusFork.Gloas:
          template forkyBid: untyped =
            forkyBlck.message.body.signed_execution_payload_bid.message
          (forkyBlck.message.slot, forkyBlck.message.proposer_index,
           forkyBlck.message.parent_root,
           (builder_index: forkyBid.builder_index,
            block_hash: forkyBid.block_hash,
            parent_block_hash: forkyBid.parent_block_hash,
            execution_requests_root: forkyBid.execution_requests_root,
            prev_randao: forkyBid.prev_randao,
            gas_limit: forkyBid.gas_limit))
        else:
          return dag.checkedReject("ExecutionPayload: invalid fork")

  # [REJECT] The block's slot matches the payload's slot number
  if not (blockSlot == payload.slot_number):
    return dag.checkedReject(
      "ExecutionPayload: block's slot does not match payload's slot number")

  # [REJECT] The envelope's parent beacon block root matches the block's parent root
  if envelope.parent_beacon_block_root != parentRoot:
    return dag.checkedReject(
      "ExecutionPayload: envelope parent block root mismatch")

  # [REJECT] The envelope is from the builder committed to by the bid
  if not (envelope.builder_index == bid.builder_index):
    return dag.checkedReject(
      "ExecutionPayload: envelope's builder index does not match the bid's builder index")

  # [REJECT] The payload's previous randao matches the bid's previous randao
  if payload.prev_randao != bid.prev_randao:
    return dag.checkedReject(
      "ExecutionPayload: payload's previous randao does not match the bid's previous randao")

  # [REJECT] The payload's gas limit matches the bid's gas limit
  if payload.gas_limit != bid.gas_limit:
    return dag.checkedReject(
      "ExecutionPayload: payload's gas limit does not match the bid's gas limit")

  # [REJECT] The payload's block hash matches the bid's block hash
  if not (payload.block_hash == bid.block_hash):
    return dag.checkedReject(
      "ExecutionPayload: payload's block hash does not match the bid's block hash")

  # [REJECT] The envelope's execution requests root matches the bid's execution
  # requests root
  if not (hash_tree_root(envelope.execution_requests) ==
      bid.execution_requests_root):
    return dag.checkedReject(
      "ExecutionPayload: envelope's execution requests root does not match the bid's")

  # [REJECT] The execution request counts are within their limits
  template reqs: untyped = envelope.execution_requests
  if reqs.deposits.lenu64 > MAX_DEPOSIT_REQUESTS_PER_PAYLOAD:
    return dag.checkedReject("ExecutionPayload: too many deposit requests")
  when isPq:
    verify_execution_requests_limits(reqs).isOkOr:
      return dag.checkedReject(error)
  if reqs.withdrawals.lenu64 > MAX_WITHDRAWAL_REQUESTS_PER_PAYLOAD:
    return dag.checkedReject("ExecutionPayload: too many withdrawal requests")
  if reqs.consolidations.lenu64 > MAX_CONSOLIDATION_REQUESTS_PER_PAYLOAD:
    return dag.checkedReject(
      "ExecutionPayload: too many consolidation requests")
  if reqs.builder_deposits.lenu64 > MAX_BUILDER_DEPOSIT_REQUESTS_PER_PAYLOAD:
    return dag.checkedReject(
      "ExecutionPayload: too many builder deposit requests")
  if reqs.builder_exits.lenu64 > MAX_BUILDER_EXIT_REQUESTS_PER_PAYLOAD:
    return dag.checkedReject("ExecutionPayload: too many builder exit requests")

  # [REJECT] The number of withdrawals is within the limit
  if payload.withdrawals.lenu64 > MAX_WITHDRAWALS_PER_PAYLOAD:
    return dag.checkedReject("ExecutionPayload: too many withdrawals")

  # [REJECT] The number of transactions is within the limit implied by the
  # parent payload's gas limit
  let
    max_gas_limit = get_max_payload_gas_limit(
      dag, blckRef.parent, bid.parent_block_hash, bid.gas_limit)
    max_payload_transactions = max_gas_limit div dag.cfg.MIN_TRANSACTION_GAS
  if payload.transactions.lenu64() > max_payload_transactions:
    return dag.checkedReject("ExecutionPayload: too many transactions")

  # [REJECT] The payload contains no empty transactions
  if payload.transactions.asSeq().anyIt(it.len() == 0):
    return dag.checkedReject(
      "ExecutionPayload: payload contains an empty transaction")

  # [REJECT] The payload's block hash is computed correctly
  if payload.block_hash != envelope.compute_execution_block_hash():
    return dag.checkedReject(
      "ExecutionPayload: payload's block hash is not computed correctly")

  # [REJECT] The payload builds on the execution head of the block's post-state
  #
  # blckRef has been checked valid so checking with the block instead of state
  if payload.parent_hash != bid.parent_block_hash:
    return dag.checkedReject(
      "ExecutionPayload: payload's parent hash does not match the latest block hash")

  # TODO: headState may not match the envelope's fork during extended
  # non-finality.
  when isPq:
    # [Modified in PQ] XMSS signature at the envelope leaf of the block's slot
    let builderKey =
      if bid.builder_index == BUILDER_INDEX_SELF_BUILD:
        dag.pqValidatorKey(proposerIndex).valueOr:
          return dag.checkedReject("ExecutionPayload: unknown proposer")
      else:
        withState(dag.headState):
          when consensusFork == ConsensusFork.Pq:
            if bid.builder_index >= forkyState.data.builders.lenu64:
              return dag.checkedReject("ExecutionPayload: unknown builder")
            forkyState.data.builders.item(bid.builder_index).pubkey
          else:
            return dag.checkedReject("ExecutionPayload: invalid fork")
    if not verify_execution_payload_envelope_signature(
        dag.forkAtEpoch(envelope.slot.epoch), dag.genesis_validators_root,
        envelope.slot.epoch, signed_execution_payload_envelope.message,
        blockSlot, builderKey, signed_execution_payload_envelope.signature):
      return dag.checkedReject("ExecutionPayload: invalid envelope signature")
  else:
    let builderKey =
      withState(dag.headState):
        when consensusFork >= ConsensusFork.Gloas and
            consensusFork != ConsensusFork.Pq:
          if bid.builder_index == BUILDER_INDEX_SELF_BUILD:
            forkyState.data.validators.item(proposerIndex).pubkey
          else:
            if bid.builder_index >= forkyState.data.builders.lenu64:
              return dag.checkedReject("ExecutionPayload: unknown builder")
            forkyState.data.builders.item(bid.builder_index).pubkey
        else:
          return dag.checkedReject("ExecutionPayload: invalid fork")
    # [REJECT] The envelope signature is valid
    if not verify_execution_payload_envelope_signature(
        dag.forkAtEpoch(envelope.slot.epoch),
        dag.genesis_validators_root,
        envelope.slot.epoch,
        signed_execution_payload_envelope.message,
        builderKey,
        signed_execution_payload_envelope.signature):
      return dag.checkedReject("ExecutionPayload: invalid envelope signature")

  let bsi = BlockSlotId.init(blckRef.bid, payload.slot_number)

  template isAtBlock(state: ForkedHashedBeaconState): bool =
    state.matches_block_slot(bsi.bid.root, bsi.slot)

  let state =
    if dag.clearanceState.isAtBlock:
      addr dag.clearanceState
    elif dag.headState.isAtBlock:
      addr dag.headState
    elif dag.epochRefState.isAtBlock:
      addr dag.epochRefState
    else:
      debugGloasComment("revisit if we can avoid updateState")
      var cache: StateCache
      dag.loadStateCache(cache, bsi.bid, blckRef.slot.epoch())
      if not dag.updateState(dag.clearanceState, bsi, false, cache, {}):
        return errIgnore("ExecutionPayload: cannot get the targeted state")
      addr dag.clearanceState
  withState(state[]):
    when consensusFork >= ConsensusFork.Gloas:
      # [REJECT] The payload's timestamp is correct with respect to the slot
      if payload.timestamp !=
          dag.timeParams.compute_timestamp_at_slot(forkyState.data, blockSlot):
        return dag.checkedReject(
          "ExecutionPayload: incorrect execution payload timestamp")

      # [REJECT] The payload's withdrawals match the withdrawals expected by the
      # block's post-state
      if hash_tree_root(payload.withdrawals) !=
          hash_tree_root(forkyState.data.payload_expected_withdrawals):
        return dag.checkedReject(
          "ExecutionPayload: payload's withdrawals do not match the expected withdrawals")
    else:
      return dag.checkedReject("ExecutionPayload: invalid fork")

  ok()

# https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.0/specs/electra/p2p-interface.md#modified-beacon_attestation_subnet_id
proc validateAttestation*(
    pool: ref AttestationPool,
    batchCrypto: ref BatchCrypto,
    envelopeQuarantine: ref EnvelopeQuarantine,
    attestation: SingleAttestation,
    wallTime: BeaconTime,
    subnet_id: SubnetId,
    checkSignature: bool,
): Future[
    Result[
      tuple[
        attester_index: ValidatorIndex,
        beacon_committee_len, index_in_committee: int,
        sig: CookedSig,
      ],
      ValidationError,
    ]
] {.async: (raises: [CancelledError]).} =
  # Some of the checks below have been reordered compared to the spec, to
  # perform the cheap checks first - in particular, we want to avoid loading
  # an `EpochRef` and checking signatures.

  # [REJECT] The attestation's epoch matches its target -- i.e.
  # attestation.data.target.epoch ==
  # compute_epoch_at_slot(attestation.data.slot)
  let
    slot = check_attestation_slot_target(attestation.data).valueOr:
      return pool.checkedReject(error)
    consensusFork = pool.dag.cfg.consensusForkAtEpoch(slot.epoch)

  # [IGNORE]
  # https://github.com/ethereum/consensus-specs/blob/v1.4.0-beta.2/specs/deneb/p2p-interface.md#beacon_attestation_subnet_id
  # modifies this for Deneb and newer forks.
  ?pool.dag.cfg.check_propagation_slot_range(slot, wallTime)

  # The block being voted for (attestation.data.beacon_block_root) has been seen
  # (via both gossip and non-gossip sources) (a client MAY queue attestations
  # for processing once block is retrieved).
  # [REJECT] The block being voted for (attestation.data.beacon_block_root)
  # passes validation.
  # [IGNORE] if block is unseen so far and enqueue it in missing blocks
  let (blck, target) = check_beacon_and_target_block(
      pool[], attestation.data).valueOr:
    return pool.checkedResult(error)

  # https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.0/specs/gloas/p2p-interface.md#modified-beacon_attestation_subnet_id
  if consensusFork >= ConsensusFork.Gloas:
    # [REJECT] attestation.data.index < 2
    if not (attestation.data.index < 2):
      return pool.checkedReject("SingleAttestation: index must be < 2 in Gloas")

    # https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.0/specs/gloas/p2p-interface.md#new-verify_attestation_payload_status
    # [REJECT] For same-slot attestations, the payload cannot yet be present
    if blck.bid.slot == attestation.data.slot:
      if not (attestation.data.index == 0):
        return pool.checkedReject(
          "SingleAttestation: same-slot attestation must attest with index 0")
    if attestation.data.index == 1:
      template block_root: untyped = attestation.data.beacon_block_root
      # [REJECT] The attested execution payload is processed and invalid
      if block_root in envelopeQuarantine[].unviable or
          blck.optimisticStatus == OptimisticStatus.invalidated:
        return pool.checkedReject(
          "SingleAttestation: attested payload is invalid")
      # [IGNORE] The corresponding execution payload envelope has been seen and verified
      if not pool.dag.db.containsExecutionPayloadEnvelope(block_root) and
          not envelopeQuarantine[].hasOrphan(block_root):
        return errIgnore(
          "SingleAttestation: execution payload envelope has not been seen")
      # [IGNORE] The attested execution payload is optimistic
      if blck.isNotValidated():
        return errIgnore("SingleAttestation: attested payload is optimistic")
  else:
    # [REJECT] attestation.data.index == 0
    if not (attestation.data.index == 0):
      return pool.checkedReject("SingleAttestation: attestation.data.index != 0")

  let validator_index = ValidatorIndex.init(attestation.attester_index).valueOr:
    return errReject("SingleAttestation: attester index too high")

  # There has been no other valid attestation seen on an attestation subnet
  # that has an identical `attestation.data.target.epoch` and participating
  # validator index.
  # Slightly modified to allow only newer attestations than were previously
  # seen (no point in propagating older votes)
  if (pool.nextAttestationEpoch.lenu64 > validator_index.uint64) and
      pool.nextAttestationEpoch[validator_index].subnet >
        attestation.data.target.epoch:
    return errIgnore("SingleAttestation: Validator has already voted in epoch")

  # [REJECT] The signature of `attestation` is valid.
  # In the spec, is_valid_indexed_attestation is used to verify the signature -
  # here, we do a batch verification instead
  var sigchecked = false
  let sig = attestation.signature.load().valueOr:
    return pool.checkedReject("SingleAttestation: unable to load signature")

  template doSigCheck(): untyped =
    let
      fork = pool.dag.forkAtEpoch(attestation.data.slot.epoch)
      pubkey = pool.dag.validatorKey(validator_index).valueOr:
        # can't happen, in theory, because we checked the aggregator index above
        return errIgnore("SingleAttestation: cannot find validator pubkey")

    sigchecked = true
    if checkSignature:
      # Attestation signatures are batch-verified
      let x =
        await batchCrypto.scheduleAttestationCheck(fork, attestation.data, pubkey, sig)
      case x
      of BatchResult.Invalid:
        return pool.checkedReject("SingleAttestation: invalid signature")
      of BatchResult.Timeout:
        beacon_attestations_dropped_queue_full.inc()
        return errIgnore("SingleAttestation: timeout checking signature")
      of BatchResult.Valid:
        discard # keep going only in this case

  # The following rule follows implicitly from that we clear out any
  # unviable blocks from the chain dag:
  #
  # [IGNORE] The current finalized_checkpoint is an ancestor of the block
  # defined by attestation.data.beacon_block_root -- i.e.
  # get_checkpoint_block(store, attestation.data.beacon_block_root,
  # store.finalized_checkpoint.epoch) == store.finalized_checkpoint.root
  let shufflingRef = pool.dag.findShufflingRef(target.blck.bid, target.slot.epoch).valueOr:
    # getShufflingRef might be slow here, so first try to eliminate by
    # signature check
    doSigCheck()
    pool.dag.getShufflingRef(target.blck, target.slot.epoch, false).valueOr:
      # Target is verified - shouldn't happen
      warn "No shuffling for SingleAttestation - report bug",
        attestation = shortLog(attestation), target = shortLog(target)
      return errIgnore("SingleAttestation: no shuffling")

  # [REJECT] The committee index is within the expected range -- i.e.
  # data.index < get_committee_count_per_slot(state, data.target.epoch).
  let committee_index = shufflingRef.get_committee_index(attestation.committee_index).valueOr:
    return
      pool.checkedReject("SingleAttestation: committee index not within expected range")

  # [REJECT] The attester is a member of the committee -- i.e.
  # attestation.attester_index in
  # get_beacon_committee(state, attestation.data.slot, index).
  let
    beacon_committee =
      get_beacon_committee(shufflingRef, attestation.data.slot, committee_index)
    index_in_committee = find(beacon_committee, validator_index)
  if index_in_committee < 0:
    return
      pool.checkedReject("SingleAttestation: attester index not in beacon committee")

  # [REJECT] The attestation is for the correct subnet -- i.e.
  # compute_subnet_for_attestation(committees_per_slot,
  # attestation.data.slot, attestation.data.index) == subnet_id, where
  # committees_per_slot = get_committee_count_per_slot(state,
  # attestation.data.target.epoch), which may be pre-computed along with the
  # committee information for the signature check.
  block:
    let v = check_attestation_subnet(
      shufflingRef, attestation.data.slot, committee_index, subnet_id
    )
    if v.isErr(): # [REJECT]
      return pool.checkedReject(v.error)

  # In the spec, is_valid_indexed_attestation is used to verify the signature -
  # here, we do a batch verification instead
  if not sigchecked:
    # findShufflingRef did find a cached ShufflingRef, which means the early
    # signature check was skipped, so do it now.
    doSigCheck()

  # Only valid attestations go in the list, which keeps validator_index
  # in range
  if not (pool.nextAttestationEpoch.lenu64 > validator_index.uint64):
    pool.nextAttestationEpoch.setLen(validator_index.int + 1)
  pool.nextAttestationEpoch[validator_index].subnet = attestation.data.target.epoch + 1

  ok((validator_index, beacon_committee.len, index_in_committee, sig))

# https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.0/specs/electra/p2p-interface.md#modified-beacon_aggregate_and_proof
# https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.0/specs/gloas/p2p-interface.md#modified-beacon_aggregate_and_proof
proc validateAggregate*(
    pool: ref AttestationPool,
    batchCrypto: ref BatchCrypto,
    envelopeQuarantine: ref EnvelopeQuarantine,
    signedAggregateAndProof:
      electra.SignedAggregateAndProof | gloas.SignedAggregateAndProof,
    wallTime: BeaconTime,
    checkSignature = true,
    checkCover = true,
): Future[
    Result[
      tuple[attesting_indices: seq[ValidatorIndex], sig: CookedSig], ValidationError
    ]
] {.async: (raises: [CancelledError]).} =
  # Some of the checks below have been reordered compared to the spec, to
  # perform the cheap checks first - in particular, we want to avoid loading
  # an `EpochRef` and checking signatures.

  template aggregate_and_proof(): untyped =
    signedAggregateAndProof.message

  template aggregate(): untyped =
    aggregate_and_proof.aggregate

  # [REJECT] The aggregate attestation's epoch matches its target -- i.e.
  # `aggregate.data.target.epoch == compute_epoch_at_slot(aggregate.data.slot)`
  let
    slot = check_attestation_slot_target(aggregate.data).valueOr:
      return pool.checkedReject(error)
    consensusFork = pool.dag.cfg.consensusForkAtEpoch(slot.epoch)

  ?pool.dag.cfg.check_propagation_slot_range(slot, wallTime)

  let aggregator_index = ValidatorIndex.init(aggregate_and_proof.aggregator_index).valueOr:
    return pool.checkedReject("Aggregate: invalid aggregator index")

  # [IGNORE] The aggregate is the first valid aggregate received for the
  # aggregator with index aggregate_and_proof.aggregator_index for the epoch
  # aggregate.data.target.epoch.
  # Slightly modified to allow only newer attestations than were previously
  # seen (no point in propagating older votes)
  if (pool.nextAttestationEpoch.lenu64 > aggregator_index.uint64) and
      pool.nextAttestationEpoch[aggregator_index].aggregate >
      aggregate.data.target.epoch:
    return errIgnore("Aggregate: validator has already aggregated in epoch")

  # [REJECT] The attestation has participants -- that is,
  # len(get_attesting_indices(state, aggregate.data, aggregate.aggregation_bits)) >= 1.
  #
  # get_attesting_indices() is:
  # committee = get_beacon_committee(state, data.slot, data.index)
  # return set(index for i, index in enumerate(committee) if bits[i])
  #
  # the attestation doesn't have participants is iff either:
  # (1) the aggregation bits are all 0; or
  # (2) the non-zero aggregation bits don't overlap with extant committee
  #     members, i.e. they counts don't match.
  # But (2) would reflect an invalid aggregation in other ways, so reject it
  # either way.
  check_aggregation_count(aggregate, singular = false).isOkOr:
    return pool.checkedReject(error) # [REJECT]

  # [REJECT] The block being voted for (aggregate.data.beacon_block_root)
  # passes validation.
  # [IGNORE] if block is unseen so far and enqueue it in missing blocks
  let (blck, target) = check_beacon_and_target_block(
      pool[], aggregate.data).valueOr:
    return pool.checkedResult(error)

  if consensusFork >= ConsensusFork.Gloas:
    # [REJECT] aggregate.data.index < 2
    if not (aggregate.data.index < 2):
      return pool.checkedReject("Aggregate: index must be < 2 in Gloas")

    # https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.0/specs/gloas/p2p-interface.md#new-verify_attestation_payload_status
    # [REJECT] For same-slot attestations, the payload cannot yet be present
    if blck.bid.slot == aggregate.data.slot:
      if not (aggregate.data.index == 0):
        return pool.checkedReject(
          "Aggregate: same-slot attestation must attest with index 0")
    if aggregate.data.index == 1:
      template block_root: untyped = aggregate.data.beacon_block_root
      # [REJECT] The attested execution payload is processed and invalid
      if block_root in envelopeQuarantine[].unviable or
          blck.optimisticStatus == OptimisticStatus.invalidated:
        return pool.checkedReject("Aggregate: attested payload is invalid")
      # [IGNORE] The corresponding execution payload envelope has been seen and verified
      if not pool.dag.db.containsExecutionPayloadEnvelope(block_root) and
          not envelopeQuarantine[].hasOrphan(block_root):
        return errIgnore(
          "Aggregate: execution payload envelope has not been seen")
      # [IGNORE] The attested execution payload is optimistic
      if blck.isNotValidated():
        return errIgnore("Aggregate: attested payload is optimistic")
  else:
    # [REJECT] aggregate.data.index == 0
    if not (aggregate.data.index == 0):
      return pool.checkedReject("Aggregate: Electra aggregate.data.index != 0")

  let shufflingRef = pool.dag.getShufflingRef(target.blck, target.slot.epoch, false).valueOr:
    # Target is verified - shouldn't happen
    warn "No shuffling for attestation - report bug",
      aggregate = shortLog(aggregate), target = shortLog(target)
    return errIgnore("Aggregate: no shuffling")

  # [REJECT] The committee index is within the expected range -- i.e.
  # data.index < get_committee_count_per_slot(state, data.target.epoch).
  let committee_index = block:
    # [REJECT] len(committee_indices) == 1, where committee_indices =
    # get_committee_indices(aggregate)
    let agg_idx = get_committee_index_one(aggregate.committee_bits).valueOr:
      return pool.checkedReject("Aggregate: got multiple committee bits")
    shufflingRef.get_committee_index(agg_idx.uint64).valueOr:
      return pool.checkedReject("Aggregate: committee index not within expected range")

  if not (aggregate.aggregation_bits.lenu64 == get_beacon_committee_len(
      shufflingRef, slot, committee_index)):
    return pool.checkedReject(
      "Aggregate: number of aggregation bits and committee size mismatch"
    )

  # [IGNORE] A valid aggregate attestation defined by
  # `hash_tree_root(aggregate.data)` whose `aggregation_bits` is a non-strict
  # superset has _not_ already been seen.
  # https://github.com/ethereum/consensus-specs/pull/2847
  if checkCover and
      pool[].covers(
        aggregate.data, aggregate.aggregation_bits, committee_index
      ):
    return errIgnore("Aggregate: already covered")

  # [REJECT] aggregate_and_proof.selection_proof selects the validator as an
  # aggregator for the slot -- i.e. is_aggregator(state, aggregate.data.slot,
  # aggregate.data.index, aggregate_and_proof.selection_proof) returns True.
  if not is_aggregator(
    shufflingRef, slot, committee_index, aggregate_and_proof.selection_proof
  ):
    return pool.checkedReject("Aggregate: incorrect aggregator")

  # [REJECT] The aggregator's validator index is within the committee -- i.e.
  # aggregate_and_proof.aggregator_index in get_beacon_committee(state,
  # aggregate.data.slot, aggregate.data.index).

  if aggregator_index notin get_beacon_committee(shufflingRef, slot, committee_index):
    return
      pool.checkedReject("Aggregate: aggregator's validator index not in committee")

  # 1. [REJECT] The aggregate_and_proof.selection_proof is a valid signature
  #    of the aggregate.data.slot by the validator with index
  #    aggregate_and_proof.aggregator_index.
  #    get_slot_signature(state, aggregate.data.slot, privkey)
  # 2. [REJECT] The aggregator signature,
  #    signed_aggregate_and_proof.signature, is valid.
  # 3. [REJECT] The signature of aggregate is valid.

  let
    fork = pool.dag.forkAtEpoch(aggregate.data.slot.epoch)
    attesting_indices = shufflingRef.get_attesting_indices(
      slot, aggregate.committee_bits, aggregate.aggregation_bits
    )
    sig = aggregate.signature.load().valueOr:
      return pool.checkedReject("Aggregate: unable to load signature")

  if checkSignature:
    let (aggregatorFut, slotFut, aggregateFut) = batchCrypto.scheduleAggregateChecks(
      fork, signedAggregateAndProof, sig, pool.dag, attesting_indices
    ).valueOr:
      return pool.checkedReject(error)

    block:
      # [REJECT] The aggregator signature,
      # signed_aggregate_and_proof.signature, is valid.
      let x = await aggregatorFut
      case x
      of BatchResult.Invalid:
        return pool.checkedReject("Aggregate: invalid aggregator signature")
      of BatchResult.Timeout:
        beacon_aggregates_dropped_queue_full.inc()
        return errIgnore("Aggregate: timeout checking aggregator signature")
      of BatchResult.Valid:
        discard

    block:
      # [REJECT] aggregate_and_proof.selection_proof
      let x = await slotFut
      case x
      of BatchResult.Invalid:
        return pool.checkedReject("Aggregate: invalid slot signature")
      of BatchResult.Timeout:
        beacon_aggregates_dropped_queue_full.inc()
        return errIgnore("Aggregate: timeout checking slot signature")
      of BatchResult.Valid:
        discard

    block:
      # [REJECT] The aggregator signature,
      # signed_aggregate_and_proof.signature, is valid.
      let x = await aggregateFut
      case x
      of BatchResult.Invalid:
        return pool.checkedReject("Aggregate: invalid aggregate signature")
      of BatchResult.Timeout:
        beacon_aggregates_dropped_queue_full.inc()
        return errIgnore("Aggregate: timeout checking aggregate signature")
      of BatchResult.Valid:
        discard

  # The following rule follows implicitly from that we clear out any
  # unviable blocks from the chain dag:
  #
  # [IGNORE] The current finalized_checkpoint is an ancestor of the block
  # defined by aggregate.data.beacon_block_root -- i.e.
  # get_checkpoint_block(store, aggregate.data.beacon_block_root,
  # finalized_checkpoint.epoch) == store.finalized_checkpoint.root

  # Only valid aggregates go in the list
  if pool.nextAttestationEpoch.lenu64 <= aggregator_index.uint64:
    pool.nextAttestationEpoch.setLen(aggregator_index.int + 1)
  pool.nextAttestationEpoch[aggregator_index].aggregate =
    aggregate.data.target.epoch + 1

  return ok((attesting_indices, sig))

# https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.2/specs/capella/p2p-interface.md#new-bls_to_execution_change
proc validateBlsToExecutionChange*(
    pool: ValidatorChangePool, batchCrypto: ref BatchCrypto,
    signed_address_change: SignedBLSToExecutionChange,
    wallTime: BeaconTime
): Future[Result[void, ValidationError]] {.async: (raises: [CancelledError]).} =
  # [IGNORE] The current epoch is at or after the Capella fork epoch
  if pool.dag.cfg.is_future_epoch(pool.dag.cfg.CAPELLA_FORK_EPOCH, wallTime):
    return errIgnore("SignedBLSToExecutionChange: current epoch is pre-capella")

  # [IGNORE] This is the first valid bls_to_execution_change received for the validator
  if pool.isSeen(signed_address_change):
    return errIgnore(
      "SignedBLSToExecutionChange: already seen BLS to execution change for this validator")

  # [REJECT] The validator index is valid
  # [REJECT] The validator has BLS withdrawal credentials
  # [REJECT] The bls_to_execution_change is for the validator's withdrawal pubkey
  # [REJECT] The signature is valid
  withState(pool.dag.headState):
    when consensusFork < ConsensusFork.Capella:
      return errIgnore(
        "SignedBLSToExecutionChange: can't validate against pre-Capella state")
    elif consensusFork == ConsensusFork.Pq:
      # [Modified in PQ] `BLSToExecutionChange` is disabled
      return pool.checkedReject("SignedBLSToExecutionChange: not a PQ topic")
    else:
      let res = check_bls_to_execution_change(
        pool.dag.cfg.GENESIS_FORK_VERSION, forkyState.data, signed_address_change,
        {skipBlsValidation})
      if res.isErr:
        return pool.checkedReject(res.error)

      # BLS to execution change signatures are batch-verified
      let deferredCrypto = batchCrypto.scheduleBlsToExecutionChangeCheck(
        pool.dag.cfg.GENESIS_FORK_VERSION, signed_address_change)
      if deferredCrypto.isErr():
        return pool.checkedReject(deferredCrypto.error)

      let (cryptoFut, _) = deferredCrypto.get()
      case await cryptoFut
      of BatchResult.Invalid:
        return pool.checkedReject(
          "SignedBLSToExecutionChange: invalid BLS to execution change signature")
      of BatchResult.Timeout:
        return errIgnore(
          "SignedBLSToExecutionChange: timeout checking signature")
      of BatchResult.Valid:
        discard  # keep going only in this case

  # Send notification about new BLS to execution change via callback
  if not(isNil(pool.onBLSToExecutionChangeReceived)):
    pool.onBLSToExecutionChangeReceived(signed_address_change)

  return ok()

# https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.0/specs/phase0/p2p-interface.md#attester_slashing
proc validateAttesterSlashing*(
    pool: ValidatorChangePool,
    attester_slashing:
      electra.AttesterSlashing | gloas.AttesterSlashing | pq.AttesterSlashing
): Result[void, ValidationError] =
  # [IGNORE] At least one index in the intersection has not yet been seen
  if pool.isSeen(attester_slashing):
    return errIgnore(
      "AttesterSlashing: all attester slashing indices already seen")

  # Not from spec: a slashing of the PQ fork is checked against a state of
  # that fork only, and the other way around
  if (attester_slashing is pq.AttesterSlashing) !=
      (pool.dag.headState.kind == ConsensusFork.Pq):
    return errIgnore("AttesterSlashing: head is of another fork")

  # [REJECT] The attestation data is slashable (double vote or surround vote)
  # [REJECT] All validator indices in the first indexed attestation are valid
  # [REJECT] The first indexed attestation has valid properties
  # [REJECT] All validator indices in the second indexed attestation are valid
  # [REJECT] The second indexed attestation has valid properties
  # [REJECT] At least one validator in the intersection is slashable
  let attester_slashing_validity =
    check_attester_slashing(pool.dag.headState, attester_slashing, {})
  if attester_slashing_validity.isErr:
    return pool.checkedReject(attester_slashing_validity.error)

  # Send notification about new attester slashing via callback
  when typeof(attester_slashing) is pq.AttesterSlashing:
    # The event stream has no PQ attester slashings
    discard
  else:
    if not(isNil(pool.onAttesterSlashingReceived)):
      when typeof(attester_slashing) is gloas.AttesterSlashing:
        pool.onAttesterSlashingReceived(attester_slashing)
      else:
        pool.onAttesterSlashingReceived(
          upgrade_attester_slashing_to_gloas(attester_slashing))

  ok()

# https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.0/specs/phase0/p2p-interface.md#proposer_slashing
# https://github.com/ethereum/consensus-specs/blob/66f143ec87da07452e3059b0954584014043125e/specs/_features/pq/p2p-interface.md#modified-proposer_slashing
proc validateProposerSlashing*(
    pool: ValidatorChangePool,
    proposer_slashing: ProposerSlashing | PqProposerSlashing):
    Result[void, ValidationError] =
  # Not from spec; the rest of NBC wouldn't have correctly processed it either.
  if proposer_slashing.signed_header_1.message.proposer_index > int.high.uint64:
    return errIgnore("ProposerSlashing: proposer-slashed index too high")

  # [IGNORE] The proposer slashing is the first valid proposer slashing received for this proposer
  if pool.isSeen(proposer_slashing):
    return errIgnore(
      "ProposerSlashing: already seen proposer slashing for this proposer")

  # Not from spec: a slashing of the PQ fork is checked against a state of
  # that fork only, and the other way around
  if (proposer_slashing is PqProposerSlashing) !=
      (pool.dag.headState.kind == ConsensusFork.Pq):
    return errIgnore("ProposerSlashing: head is of another fork")

  # [REJECT] The header slots match
  # [REJECT] The header proposer indices match
  # [REJECT] The headers are different
  # [REJECT] The proposer index is a valid validator index
  # [REJECT] The proposer is slashable
  # [REJECT] The signatures are valid
  let proposer_slashing_validity =
    check_proposer_slashing(pool.dag.headState, proposer_slashing, {})
  if proposer_slashing_validity.isErr:
    return pool.checkedReject(proposer_slashing_validity.error)

  # Send notification about new proposer slashing via callback
  when proposer_slashing is PqProposerSlashing:
    # The event stream has no PQ proposer slashings
    discard
  else:
    if not(isNil(pool.onProposerSlashingReceived)):
      pool.onProposerSlashingReceived(proposer_slashing)

  ok()

# https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.5/specs/phase0/p2p-interface.md#voluntary_exit
# https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.5/specs/electra/p2p-interface.md#modified-voluntary_exit
proc validateVoluntaryExit*(
    pool: ValidatorChangePool, signed_voluntary_exit: SignedVoluntaryExit,
    wallTime: BeaconTime): Result[void, ValidationError] =
  template voluntary_exit: untyped = signed_voluntary_exit.message

  # [IGNORE] The voluntary exit is the first valid voluntary exit received for the validator
  if pool.isSeen(signed_voluntary_exit):
    return errIgnore(
      "VoluntaryExit: already seen voluntary exit for this validator")

  # [IGNORE] The voluntary exit epoch is not in the future
  if pool.dag.cfg.is_future_epoch(voluntary_exit.epoch, wallTime):
    return errIgnore("VoluntaryExit: voluntary exit epoch is in the future")

  # [REJECT] The validator index is valid
  if voluntary_exit.validator_index >= pool.dag.headState.validatorsLen:
    return pool.checkedReject("VoluntaryExit: validator index out of range")

  withState(pool.dag.headState):
    when consensusFork == ConsensusFork.Pq:
      # [Modified in PQ] Voluntary exits are execution layer requests
      return pool.checkedReject("VoluntaryExit: not a PQ topic")
    else:
      let
        validator = addr forkyState.data.validators.item(
          voluntary_exit.validator_index)
        current_epoch = get_current_epoch(forkyState.data)

      # [IGNORE] The validator has not already initiated exit
      if validator[].exit_epoch != FAR_FUTURE_EPOCH:
        return errIgnore("VoluntaryExit: validator has already initiated exit")

      # [REJECT] The validator is active
      if not is_active_validator(validator[], current_epoch):
        return pool.checkedReject("VoluntaryExit: validator is not active")

      # [REJECT] The validator has been active long enough
      if current_epoch <
          validator[].activation_epoch + pool.dag.cfg.SHARD_COMMITTEE_PERIOD:
        return pool.checkedReject(
          "VoluntaryExit: validator has not been active long enough")

      when consensusFork >= ConsensusFork.Electra:
        # [New in Electra:EIP7251]
        # [IGNORE] The validator has no pending partial withdrawals
        if get_pending_balance_to_withdraw(
            forkyState.data,
            voluntary_exit.validator_index.ValidatorIndex) != Gwei(0):
          return errIgnore(
            "VoluntaryExit: validator has pending partial withdrawals")

      # [REJECT] The signature is valid
      let voluntary_exit_fork = consensusFork.voluntary_exit_signature_fork(
        forkyState.data.fork, pool.dag.cfg.CAPELLA_FORK_VERSION)
      if not verify_voluntary_exit_signature(
          voluntary_exit_fork, forkyState.data.genesis_validators_root,
          voluntary_exit, validator[].pubkey, signed_voluntary_exit.signature):
        return pool.checkedReject(
          "VoluntaryExit: invalid voluntary exit signature")

  # Send notification about new voluntary exit via callback
  if not(isNil(pool.onVoluntaryExitReceived)):
    pool.onVoluntaryExitReceived(signed_voluntary_exit)

  ok()

# https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.0/specs/altair/p2p-interface.md#new-sync_committee_subnet_id
proc validateSyncCommitteeMessage*(
    dag: ChainDAGRef,
    quarantine: ref Quarantine,
    batchCrypto: ref BatchCrypto,
    syncCommitteeMsgPool: ref SyncCommitteeMsgPool,
    msg: SyncCommitteeMessage,
    subcommitteeIdx: SyncSubcommitteeIndex,
    wallTime: BeaconTime,
    checkSignature: bool):
    Future[Result[
      (BlockId, CookedSig, seq[uint64]), ValidationError]] {.async: (raises: [CancelledError]).} =
  # [IGNORE] The message's slot is for the current slot
  dag.cfg.check_slot_exact(msg.slot, wallTime).isOkOr:
    return err(error)

  # [REJECT] The validator index is valid
  # [REJECT] The subnet_id is valid for the given validator
  # (this implies the validator is part of the broader current sync committee
  # along with the correct subcommittee)
  let positionsInSubcommittee = dag.getSubcommitteePositions(
    msg.slot + 1, subcommitteeIdx, msg.validator_index)

  if positionsInSubcommittee.len == 0:
    return dag.checkedReject(
      "SyncCommitteeMessage: subnet_id is not valid for the validator")

  # [IGNORE] The block being signed (`sync_committee_message.beacon_block_root`)
  # has been seen (via both gossip and non-gossip sources) (a client MAY queue
  # sync committee messages for processing once block is received)
  # [REJECT] The block being signed (`sync_committee_message.beacon_block_root`)
  # passes validation.
  let
    blockRoot = msg.beacon_block_root
    blck = dag.getBlockRef(blockRoot).valueOr:
      return quarantine[].addMissingValid(blockRoot, "SyncCommitteeMessage: target")

  # [IGNORE] There has been no other valid sync committee message for the
  # declared slot for the validator referenced by
  # sync_committee_message.validator_index (this validation is per topic so
  # that for a given slot, multiple messages could be forwarded with the same
  # validator_index as long as the subnet_ids are distinct)
  if syncCommitteeMsgPool[].isSeen(msg, subcommitteeIdx, dag.head.bid):
    return errIgnore(
      "SyncCommitteeMessage: already seen message from this validator for this slot and subnet")

  # [REJECT] The signature is valid
  let
    senderPubKey = dag.validatorKey(msg.validator_index).valueOr:
      return dag.checkedReject(
        "SyncCommitteeMessage: validator index out of range")

  let sig =
    if checkSignature:
      # Attestation signatures are batch-verified
      let deferredCrypto = batchCrypto
                            .scheduleSyncCommitteeMessageCheck(
                              dag.forkAtEpoch(msg.slot.epoch),
                              msg.slot, msg.beacon_block_root,
                              senderPubKey, msg.signature)
      if deferredCrypto.isErr():
        return dag.checkedReject(deferredCrypto.error)

      # Await the crypto check
      let
        (cryptoFut, sig) = deferredCrypto.get()

      let x = (await cryptoFut)
      case x
      of BatchResult.Invalid:
        return dag.checkedReject(
          "SyncCommitteeMessage: invalid sync committee message signature")
      of BatchResult.Timeout:
        beacon_sync_messages_dropped_queue_full.inc()
        return errIgnore("SyncCommitteeMessage: timeout checking signature")
      of BatchResult.Valid:
        sig # keep going only in this case
    else:
      msg.signature.load().valueOr:
        return dag.checkedReject(
          "SyncCommitteeMessage: unable to load signature")

  ok((blck.bid, sig, positionsInSubcommittee))

# https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.0/specs/altair/p2p-interface.md#new-sync_committee_contribution_and_proof
proc validateContribution*(
    dag: ChainDAGRef,
    quarantine: ref Quarantine,
    batchCrypto: ref BatchCrypto,
    syncCommitteeMsgPool: ref SyncCommitteeMsgPool,
    msg: SignedContributionAndProof,
    wallTime: BeaconTime,
    checkSignature: bool
): Future[Result[
    (BlockId, CookedSig, seq[ValidatorIndex]), ValidationError]] {.async: (raises: [CancelledError]).} =
  # [IGNORE] The contribution's slot is for the current slot
  dag.cfg.check_slot_exact(
      msg.message.contribution.slot, wallTime).isOkOr:
    return err(error)

  # [REJECT] The subcommittee index is in the allowed range
  let subcommitteeIdx = SyncSubcommitteeIndex.init(
      msg.message.contribution.subcommittee_index).valueOr:
    return dag.checkedReject("Contribution: subcommittee index out of range")

  # [REJECT] The contribution has participants
  if msg.message.contribution.aggregation_bits.isZeros:
    return dag.checkedReject("Contribution: contribution has no participants")

  # [REJECT] The selection_proof selects the validator as an aggregator for
  # the slot
  if not is_sync_committee_aggregator(msg.message.selection_proof):
    return dag.checkedReject(
      "Contribution: validator is not selected as aggregator")

  # [IGNORE] The sync committee contribution is the first valid contribution
  # received for the slot contribution.slot, aggregator with index
  # contribution_and_proof.aggregator_index, and subcommittee index
  # contribution.subcommittee_index
  if syncCommitteeMsgPool[].isSeen(msg.message):
    return errIgnore(
      "Contribution: already seen contribution from this aggregator")

  # [REJECT] The aggregator index is valid
  # [REJECT] The aggregator's validator index is in the declared subcommittee
  # of the current sync committee
  let
    aggregator_index =
      ValidatorIndex.init(msg.message.aggregator_index).valueOr:
        return dag.checkedReject("Contribution: aggregator index out of range")
    # TODO we take a copy of the participants to avoid the data going stale
    #      between validation and use - nonetheless, a design that avoids it and
    #      stays safe would be nice
    participants = dag.syncCommitteeParticipants(
      msg.message.contribution.slot + 1, subcommitteeIdx)
  if aggregator_index notin participants:
    return dag.checkedReject("Contribution: aggregator not in subcommittee")

  # [IGNORE] The block being signed
  # (`contribution_and_proof.contribution.beacon_block_root`) has been seen
  # (via both gossip and non-gossip sources) (a client MAY queue sync committee
  # contributions for processing once block is received)
  # [REJECT] The block being signed
  # (`contribution_and_proof.contribution.beacon_block_root`) passes validation.
  let
    blockRoot = msg.message.contribution.beacon_block_root
    blck = dag.getBlockRef(blockRoot).valueOr:
      return quarantine[].addMissingValid(blockRoot, "Contribution: target")

  # [IGNORE] A valid sync committee contribution with equal slot,
  # beacon_block_root and subcommittee_index whose aggregation_bits is
  # non-strict superset has not already been seen
  if syncCommitteeMsgPool[].covers(msg.message.contribution, blck.bid):
    return errIgnore("Contribution: already seen contribution for this data")

  let sig = if checkSignature:
    let deferredCrypto = batchCrypto.scheduleContributionChecks(
      dag.forkAtEpoch(msg.message.contribution.slot.epoch),
      msg, subcommitteeIdx, dag)
    if deferredCrypto.isErr():
      return dag.checkedReject(deferredCrypto.error)

    let
      (aggregatorFut, proofFut, contributionFut, sig) = deferredCrypto.get()

    block:
      # [REJECT] The aggregator signature,
      # signed_contribution_and_proof.signature, is valid
      let x = await aggregatorFut
      case x
      of BatchResult.Invalid:
        return dag.checkedReject(
          "Contribution: invalid aggregator signature")
      of BatchResult.Timeout:
        beacon_contributions_dropped_queue_full.inc()
        return errIgnore(
          "Contribution: timeout checking aggregator signature")
      of BatchResult.Valid:
        discard

    block:
      # [REJECT] The contribution_and_proof.selection_proof is a valid
      # signature of the SyncAggregatorSelectionData derived from the
      # contribution by the validator with index
      # contribution_and_proof.aggregator_index
      let x = await proofFut
      case x
      of BatchResult.Invalid:
        return dag.checkedReject(
          "Contribution: invalid selection proof signature")
      of BatchResult.Timeout:
        beacon_contributions_dropped_queue_full.inc()
        return errIgnore("Contribution: timeout checking proof")
      of BatchResult.Valid:
        discard

    block:
      # [REJECT] The aggregate signature is valid for the message
      # beacon_block_root and aggregate pubkey derived from the participation
      # info in aggregation_bits for the subcommittee specified by the
      # contribution.subcommittee_index
      let x = await contributionFut
      case x
      of BatchResult.Invalid:
        return dag.checkedReject("Contribution: invalid aggregate signature")
      of BatchResult.Timeout:
        beacon_contributions_dropped_queue_full.inc()
        return errIgnore(
          "Contribution: timeout checking contribution signature")
      of BatchResult.Valid:
        discard
    sig
  else:
    msg.message.contribution.signature.load().valueOr:
      return dag.checkedReject("Contribution: unable to load signature")

  ok((blck.bid, sig, participants))

# https://github.com/ethereum/consensus-specs/blob/v1.4.0-beta.5/specs/altair/light-client/p2p-interface.md#light_client_finality_update
proc validateLightClientFinalityUpdate*(
    pool: var LightClientPool, dag: ChainDAGRef,
    finality_update: ForkedLightClientFinalityUpdate,
    wallTime: BeaconTime): Result[void, ValidationError] =
  # [IGNORE] The `finalized_header.beacon.slot` is greater than that of all
  # previously forwarded `finality_update`s, or it matches the highest
  # previously forwarded slot and also has a `sync_aggregate` indicating
  # supermajority (> 2/3) sync committee participation while the previously
  # forwarded `finality_update` for that slot did not indicate supermajority
  let finalized_slot = withForkyFinalityUpdate(finality_update):
    when lcDataFork > LightClientDataFork.None:
      forkyFinalityUpdate.finalized_header.beacon.slot
    else:
      GENESIS_SLOT
  if finalized_slot < pool.latestForwardedFinalitySlot:
    return errIgnore("LightClientFinalityUpdate: slot already forwarded")
  let has_supermajority = withForkyFinalityUpdate(finality_update):
    when lcDataFork > LightClientDataFork.None:
      forkyFinalityUpdate.sync_aggregate.hasSupermajoritySyncParticipation
    else:
      false
  if finalized_slot == pool.latestForwardedFinalitySlot:
    if pool.latestForwardedFinalityHasSupermajority:
      return errIgnore("LightClientFinalityUpdate: already have supermajority")
    if not has_supermajority:
      return errIgnore("LightClientFinalityUpdate: no new supermajority")

  let
    signature_slot = withForkyFinalityUpdate(finality_update):
      when lcDataFork > LightClientDataFork.None:
        forkyFinalityUpdate.signature_slot
      else:
        GENESIS_SLOT
    currentTime = wallTime + dag.cfg.gossipClockDisparityDuration
    forwardTime = signature_slot
      .light_client_finality_update_time(
        dag.timeParams, dag.cfg.consensusForkAtEpoch(signature_slot.epoch))
  if currentTime < forwardTime:
    # [IGNORE] The `finality_update` is received after the block at
    # `signature_slot` was given enough time to propagate through the network.
    return errIgnore("LightClientFinalityUpdate: received too early")

  if not finality_update.matches(dag.lcDataStore.cache.latest):
    # [IGNORE] The received `finality_update` matches the locally computed one
    # exactly.
    return errIgnore("LightClientFinalityUpdate: not matching local")

  pool.latestForwardedFinalitySlot = finalized_slot
  pool.latestForwardedFinalityHasSupermajority = has_supermajority
  ok()

# https://github.com/ethereum/consensus-specs/blob/v1.4.0-beta.5/specs/altair/light-client/p2p-interface.md#light_client_optimistic_update
proc validateLightClientOptimisticUpdate*(
    pool: var LightClientPool, dag: ChainDAGRef,
    optimistic_update: ForkedLightClientOptimisticUpdate,
    wallTime: BeaconTime): Result[void, ValidationError] =
  let attested_slot = withForkyOptimisticUpdate(optimistic_update):
    when lcDataFork > LightClientDataFork.None:
      forkyOptimisticUpdate.attested_header.beacon.slot
    else:
      GENESIS_SLOT
  if attested_slot <= pool.latestForwardedOptimisticSlot:
    # [IGNORE] The `attested_header.beacon.slot` is greater than that of all
    # previously forwarded `optimistic_update`s
    return errIgnore("LightClientOptimisticUpdate: slot already forwarded")

  let
    signature_slot = withForkyOptimisticUpdate(optimistic_update):
      when lcDataFork > LightClientDataFork.None:
        forkyOptimisticUpdate.signature_slot
      else:
        GENESIS_SLOT
    currentTime = wallTime + dag.cfg.gossipClockDisparityDuration
    forwardTime = signature_slot
      .light_client_optimistic_update_time(
        dag.timeParams, dag.cfg.consensusForkAtEpoch(signature_slot.epoch))
  if currentTime < forwardTime:
    # [IGNORE] The `optimistic_update` is received after the block at
    # `signature_slot` was given enough time to propagate through the network.
    return errIgnore("LightClientOptimisticUpdate: received too early")

  if not optimistic_update.matches(dag.lcDataStore.cache.latest):
    # [IGNORE] The received `optimistic_update` matches the locally computed one
    # exactly.
    return errIgnore("LightClientOptimisticUpdate: not matching local")

  pool.latestForwardedOptimisticSlot = attested_slot
  ok()

# https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.5/specs/gloas/p2p-interface.md#new-execution_payload_bid
# https://github.com/ethereum/consensus-specs/blob/66f143ec87da07452e3059b0954584014043125e/specs/_features/pq/p2p-interface.md#modified-execution_payload_bid
proc validateExecutionPayloadBid*(
    dag: ChainDAGRef,
    forkChoice: var ForkChoice,
    executionPayloadBidPool: ref ExecutionPayloadBidPool,
    seenProposerPreferences: var SeenProposerPreferences,
    signed_execution_payload_bid:
      gloas.SignedExecutionPayloadBid | pq.SignedExecutionPayloadBid,
    wallTime: BeaconTime): Result[PayloadAvailability, ValidationError] =
  ## A bid of the PQ fork differs in the key of its builder and in its
  ## signature, which are of leanXMSS.
  template bid: untyped = signed_execution_payload_bid.message
  const isPqBid = signed_execution_payload_bid is pq.SignedExecutionPayloadBid

  # [IGNORE] The bid's slot is the current slot or the next slot
  if dag.cfg.check_slot_exact(bid.slot, wallTime).isErr and
      (bid.slot == GENESIS_SLOT or
        dag.cfg.check_slot_exact(bid.slot - 1, wallTime).isErr):
    return errIgnore("ExecutionPayloadBid: " &
      "bid's slot is not the current or next slot")

  # [IGNORE] The bid is received after the payload attestation deadline of the
  # previous slot
  if wallTime < (bid.slot - 1).payload_attestation_deadline(dag.cfg.timeParams):
    return errIgnore(
      "ExecutionPayloadBid: bid is received before the payload attestation deadline")

  # [REJECT] The bid's execution payment is zero
  if bid.execution_payment != 0.Gwei:
    return dag.checkedReject("ExecutionPayloadBid: " &
      "bid's execution payment must be zero")

  # [REJECT] The bid's block hash is not equal to its parent block hash
  if bid.block_hash == bid.parent_block_hash:
    return dag.checkedReject("ExecutionPayloadBid: " &
      "bid's block hash equals its parent block hash")

  # [REJECT] The bid's blob KZG commitment count is within the per-epoch limit
  if not (bid.blob_kzg_commitments.lenu64() <=
      dag.cfg.get_blob_parameters(bid.slot.epoch()).MAX_BLOBS_PER_BLOCK):
    return dag.checkedReject("ExecutionPayloadBid: " &
      "too many blob kzg commitments")

  # [IGNORE] The bid's parent block root is a known beacon block
  # (MAY be queued until parent is retrieved)
  let parentBlck = dag.getBlockRef(bid.parent_block_root).valueOr:
    return errIgnore("ExecutionPayloadBid: " &
      "bid's parent block root is not a known beacon block")

  # [REJECT] The bid is for a higher slot than its parent block
  if not (bid.slot > parentBlck.slot):
    return errReject("ExecutionPayloadBid: " &
      "bid's slot is not higher than its parent's slot")

  # [IGNORE] The bid's slot is within the parent's proposer lookahead
  if bid.slot.epoch() > parentBlck.slot.epoch() + MIN_SEED_LOOKAHEAD:
    return errIgnore("ExecutionPayloadBid: " &
      "bid's slot is past the parent's proposer lookahead")

  # [IGNORE] The bid is compatible with the current head branch
  if not forkChoice.is_bid_compatible_with_head(dag, bid):
    return errIgnore("ExecutionPayloadBid: " &
      "bid is not compatible with the current head branch")

  withState(dag.headState):
    when consensusFork >= ConsensusFork.Gloas and
        (consensusFork == ConsensusFork.Pq) == isPqBid:
      # [REJECT] The builder index is valid
      if bid.builder_index >= forkyState.data.builders.lenu64:
        return dag.checkedReject("ExecutionPayloadBid: builder index out of range")

      # [REJECT] The builder is active
      if not is_active_builder(forkyState.data, bid.builder_index):
        return dag.checkedReject("ExecutionPayloadBid: builder is not active")

      # [REJECT] The builder is a payload builder
      if not (forkyState.data.builders.item(bid.builder_index).version ==
          PAYLOAD_BUILDER_VERSION):
        return dag.checkedReject("ExecutionPayloadBid: builder is not a payload builder")

      let
        payloadAvailability =
          dag.payloadAvailability(parentBlck, bid.parent_block_hash).valueOr:
            return errIgnore("ExecutionPayloadBid: bid's parent block hash is not a known execution payload")
        highestBid = executionPayloadBidPool[].getHighestBidForSlotAndParent(
          bid.slot, bid.parent_block_root, payloadAvailability)

      # [IGNORE] The builder has not reached its bid limit for this slot and parent
      let bid_limit = get_builder_bid_limit(forkyState.data, bid.builder_index)
      if executionPayloadBidPool[].getSeenBidCount(
          bid.slot,
          bid.builder_index,
          bid.parent_block_root,
          payloadAvailability).uint64 >= bid_limit:
        return errIgnore("ExecutionPayloadBid: builder has reached its bid limit for this slot and parent")

      # [IGNORE] This is the highest value bid seen for the slot and parent
      highestBid.isErrOr:
        if value.message.value >= bid.value:
          return errIgnore(
            "ExecutionPayloadBid: bid is not the highest value bid seen for this slot and parent")

      # [IGNORE] The builder can cover the bid
      if not can_builder_cover_bid(
          forkyState.data, bid.builder_index.BuilderIndex, bid.value):
        return errIgnore(
          "ExecutionPayloadBid: builder cannot cover bid value")

      # [IGNORE] The matching proposer preferences have been seen
      let bidDependentRoot = dag.get_dependent_root(parentBlck.bid, bid.slot)
      let
        seenBucket = uint64(bid.slot.epoch()) mod (MIN_SEED_LOOKAHEAD + 2)
        seenKey = uint64(bid.slot) mod SLOTS_PER_EPOCH
      var seenPref: ProposerPreferences
      seenProposerPreferences[seenBucket][seenKey].withValue(
          bidDependentRoot, pref):
        seenPref = pref[].message
      do:
        return errIgnore("ExecutionPayloadBid: matching proposer preferences have not been seen")

      # [IGNORE] The bid's fee recipient matches the proposer's preference
      if not (bid.fee_recipient == seenPref.fee_recipient):
        return errIgnore("ExecutionPayloadBid: bid's fee recipient does not match the proposer's preference")

      # Extra check to prevent unincludable bids from purging legitimate ones
      # from the execution payload pool
      # https://github.com/ethereum/consensus-specs/pull/5360
      # [REJECT] The bid's previous randao is correct
      let expectedPrevRandao = executionPayloadBidPool[]
          .getPrevRandao(bid.slot, parentBlck.bid).valueOr:
        return errIgnore("ExecutionPayloadBid: unknown RANDAO mix")
      if not (bid.prev_randao == expectedPrevRandao):
        return errReject("ExecutionPayloadBid: bid's previous randao is incorrect")

      # [IGNORE] The bid's parent block hash is the hash of a known execution
      # payload
      let
        executionParent =
          dag.executionParent(parentBlck, bid.parent_block_hash).valueOr:
            return errIgnore("ExecutionPayloadBid: bid's parent block hash is not a known execution payload")
        parentPayload =
          when isPqBid:
            dag.db.getPqExecutionPayloadEnvelope(executionParent.root)
          else:
            dag.db.getExecutionPayloadEnvelope(executionParent.root)
      if parentPayload.isNone and
          executionParent.slot.epoch() >= dag.cfg.GLOAS_FORK_EPOCH:
        return errIgnore("ExecutionPayloadBid: bid's parent block hash is not a known execution payload")

      let builder = addr forkyState.data.builders.item(bid.builder_index)

      # [IGNORE] The parent's payload does not try to exit the builder
      if parentPayload.isSome and
          executionParent.root == bid.parent_block_root and
          parentPayload.get().message.execution_requests.builder_exits.anyIt(
            (when isPqBid:
              # [Modified in PQ]
              xmssPubkeyFromRequest(it.pubkey) == builder[].pubkey
            else:
              it.pubkey == builder[].pubkey) and
            it.source_address == builder[].execution_address):
        return errIgnore("ExecutionPayloadBid: builder may exit")

      # [IGNORE] The bid's gas limit is compatible with the proposer's target
      # gas limit
      if parentPayload.isSome and not is_gas_limit_target_compatible(
          parentPayload.get().message.payload.gas_limit, bid.gas_limit,
          seenPref.target_gas_limit):
        return errIgnore("ExecutionPayloadBid: bid's gas limit is not compatible with the proposer's target")

      # [REJECT] The bid signature is valid
      if not verify_execution_payload_bid_signature(
          dag.forkAtEpoch(bid.slot.epoch),
          dag.genesis_validators_root,
          bid.slot.epoch,
          bid,
          builder[].pubkey,
          signed_execution_payload_bid.signature):
        return dag.checkedReject(
          "ExecutionPayloadBid: invalid bid signature")

      ok payloadAvailability
    elif consensusFork >= ConsensusFork.Gloas:
      # Not from spec: the builders of the PQ fork have other keys
      errIgnore("ExecutionPayloadBid: head is of another fork")
    else:
      dag.checkedReject(
        "ExecutionPayloadBid: only valid for Gloas fork or later")

# https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.4/specs/gloas/p2p-interface.md#new-payload_attestation_message
proc validatePayloadAttestationMessage*(
    dag: ChainDAGRef,
    quarantine: ref Quarantine,
    payloadAttestationPool: ref PayloadAttestationPool,
    batchCrypto: ref BatchCrypto,
    payload_attestation_message: PayloadAttestationMessage,
    wallTime: BeaconTime,
    checkSignature: bool = true
): Future[Result[
     void, ValidationError]] {.async: (raises: [CancelledError]).} =
  template data: untyped = payload_attestation_message.data

  # [REJECT] The payload attestation's slot is at or after the Gloas fork
  if data.slot.epoch < dag.cfg.GLOAS_FORK_EPOCH:
    return dag.checkedReject($PayloadAttestationMessage &
      ": payload attestation's slot is pre-gloas")

  # [IGNORE] The payload attestation's slot is for the current slot
  dag.cfg.check_slot_exact(data.slot, wallTime).isOkOr:
    return err(error)

  # [IGNORE] This is the first valid payload attestation from this validator
  # index
  if payloadAttestationPool[].isSeen(payload_attestation_message):
    return errIgnore($PayloadAttestationMessage &
      ": already seen payload attestation from this validator")

  # [IGNORE] The payload attestation's block has been seen (via gossip or
  # non-gossip sources) (MAY be queued until block is retrieved)
  # [REJECT] The payload attestation's block passes validation
  let attestedBlck = dag.getBlockRef(data.beacon_block_root).valueOr:
    return quarantine[].addMissingValid(
      data.beacon_block_root, $PayloadAttestationMessage & ": block")

  # [IGNORE] The payload attestation's block is at the assigned slot
  if attestedBlck.bid.slot != data.slot:
    return errIgnore($PayloadAttestationMessage &
      ": payload attestation's block is not at the assigned slot")

  # [REJECT] The validator index is valid
  let vidx = ValidatorIndex.init(
      payload_attestation_message.validator_index).valueOr:
    return dag.checkedReject($PayloadAttestationMessage &
      ": validator index out of range")

  # [REJECT] The validator is a member of the payload timeliness committee
  let epochRef = dag.findEpochRef(attestedBlck.bid, data.slot.epoch).valueOr:
    return errIgnore($PayloadAttestationMessage &
      ": unknown whether validator is in the payload timeliness committee")
  var present = false
  for idx in epochRef.get_ptc(data.slot):
    if idx == vidx:
      present = true
      break
  if not present:
    return dag.checkedReject($PayloadAttestationMessage &
      ": validator is not in the payload timeliness committee")

  # [REJECT] The signature is valid
  if checkSignature:
    let senderPubKey = dag.validatorKey(vidx).valueOr:
      return dag.checkedReject($PayloadAttestationMessage &
        ": invalid validator index")

    let deferredCrypto = batchCrypto.schedulePayloadAttestationCheck(
      dag.forkAtEpoch(data.slot.epoch), dag.genesis_validators_root,
      payload_attestation_message, senderPubKey,
      payload_attestation_message.signature)
    if deferredCrypto.isErr():
      return dag.checkedReject(deferredCrypto.error)

    let (cryptoFut, _) = deferredCrypto.get()
    case await cryptoFut
    of BatchResult.Invalid:
      return dag.checkedReject($PayloadAttestationMessage &
        ": invalid payload attestation signature")
    of BatchResult.Timeout:
      return errIgnore($PayloadAttestationMessage &
        ": timeout checking payload attestation signature")
    of BatchResult.Valid:
      discard

  ok()

# https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.0/specs/gloas/p2p-interface.md#new-proposer_preferences
proc validateProposerPreferences*(
    dag: ChainDAGRef,
    seen: var SeenProposerPreferences,
    signed_preferences: SignedProposerPreferences,
    wallTime: BeaconTime): Result[void, ValidationError] =
  template preferences: untyped = signed_preferences.message

  let proposalEpoch = preferences.proposal_slot.epoch

  # [IGNORE] The proposal epoch is after the Gloas upgrade
  if proposalEpoch < dag.cfg.GLOAS_FORK_EPOCH:
    return errIgnore("ProposerPreferences: proposal epoch is pre-gloas")

  # [IGNORE] The proposal slot has not started yet
  if preferences.proposal_slot.start_beacon_time(dag.timeParams) +
      dag.cfg.gossipClockDisparityDuration < wallTime:
    return errIgnore("ProposerPreferences: proposal slot has already started")

  # [IGNORE] The proposer for the proposal slot is known
  let lookaheadEpoch =
    if proposalEpoch <= MIN_SEED_LOOKAHEAD: GENESIS_EPOCH
    else: proposalEpoch - MIN_SEED_LOOKAHEAD
  if dag.cfg.is_future_slot(lookaheadEpoch.start_slot, wallTime):
    return errIgnore(
      "ProposerPreferences: proposer for the proposal slot is not yet known")

  # [IGNORE] These are the first valid preferences seen for this dependent root and slot
  let
    bucket = proposalEpoch.uint64 mod (MIN_SEED_LOOKAHEAD + 2)
    slotInEpoch = preferences.proposal_slot.uint64 mod SLOTS_PER_EPOCH
  if preferences.dependent_root in seen[bucket][slotInEpoch]:
    return errIgnore(
      "ProposerPreferences: already seen preferences for this dependent root and proposal slot")

  # [IGNORE] The dependent block has been seen (via gossip or non-gossip sources)
  # (MAY be queued until block is retrieved)
  # [IGNORE] The dependent block passes validation
  let dependentRef = dag.getBlockRef(preferences.dependent_root).valueOr:
    return errIgnore("ProposerPreferences: dependent block has not been seen")

  # [REJECT] The dependent block's slot is not after the shuffling dependent slot
  if dependentRef.slot > proposalEpoch.attester_dependent_slot:
    return dag.checkedReject(
      "ProposerPreferences: dependent block is after the shuffling dependent slot")

  # [IGNORE] The dependent block is a possible dependent block for the lookahead epoch
  if not dag.is_valid_dependent_root(
      preferences.dependent_root, lookaheadEpoch):
    return errIgnore(
      "ProposerPreferences: dependent block is not a possible dependent block")

  # [REJECT] The validator is the proposer for the given slot in the proposer lookahead
  let proposer = dag.getProposer(
      dependentRef, preferences.proposal_slot).valueOr:
    return errIgnore("ProposerPreferences: unable to compute proposer")
  if proposer.uint64 != preferences.validator_index:
    return dag.checkedReject(
      "ProposerPreferences: validator is not the proposer for the given slot")

  # [REJECT] The signature is valid
  let pubkey = dag.validatorKey(preferences.validator_index).valueOr:
    return dag.checkedReject("ProposerPreferences: invalid validator index")
  if not verify_proposer_preferences_signature(
      dag.forkAtEpoch(proposalEpoch), dag.genesis_validators_root, preferences,
      pubkey, signed_preferences.signature):
    return dag.checkedReject(
      "ProposerPreferences: invalid proposer preferences signature")

  seen[bucket][slotInEpoch][preferences.dependent_root] = signed_preferences
  ok()

# PQ
# https://github.com/ethereum/consensus-specs/blob/66f143ec87da07452e3059b0954584014043125e/specs/_features/pq/p2p-interface.md
#
# PQ messages carry XMSS signatures, which are verified directly: they cannot
# join BLS batches.

proc checkPqAttestationPayloadStatus(
    pool: ref AttestationPool, envelopeQuarantine: ref EnvelopeQuarantine,
    data: AttestationData, blck: BlockRef): Result[void, ValidationError] =
  ## `verify_attestation_payload_status`
  if not (data.index < 2):
    return pool.checkedReject("Attestation: index must be < 2")
  if blck.bid.slot == data.slot and data.index != 0:
    return pool.checkedReject(
      "Attestation: same-slot attestation must attest with index 0")
  if data.index == 1:
    if data.beacon_block_root in envelopeQuarantine[].unviable or
        blck.optimisticStatus == OptimisticStatus.invalidated:
      return pool.checkedReject("Attestation: attested payload is invalid")
    if not pool.dag.db.containsExecutionPayloadEnvelope(
          data.beacon_block_root) and
        not envelopeQuarantine[].hasOrphan(data.beacon_block_root):
      return errIgnore(
        "Attestation: execution payload envelope has not been seen")
    if blck.isNotValidated():
      return errIgnore("Attestation: attested payload is optimistic")
  ok()

# https://github.com/ethereum/consensus-specs/blob/66f143ec87da07452e3059b0954584014043125e/specs/_features/pq/p2p-interface.md#modified-beacon_attestation_subnet_id
proc validatePqAttestation*(
    pool: ref AttestationPool, envelopeQuarantine: ref EnvelopeQuarantine,
    attestation: PqSingleAttestation, wallTime: BeaconTime,
    subnet_id: SubnetId, checkSignature: bool
): Result[
    tuple[attester_index: ValidatorIndex, committee: seq[ValidatorIndex]],
    ValidationError] =
  let slot = check_attestation_slot_target(attestation.data).valueOr:
    return pool.checkedReject(error)
  ? pool.dag.cfg.check_propagation_slot_range(slot, wallTime)

  let (blck, target) = check_beacon_and_target_block(
      pool[], attestation.data).valueOr:
    return pool.checkedResult(error)
  ? pool.checkPqAttestationPayloadStatus(
    envelopeQuarantine, attestation.data, blck)

  let validator_index = ValidatorIndex.init(attestation.attester_index).valueOr:
    return errReject("SingleAttestation: attester index too high")

  # [IGNORE] No other valid attestation seen for this target epoch and validator
  if (pool.nextAttestationEpoch.lenu64 > validator_index.uint64) and
      pool.nextAttestationEpoch[validator_index].subnet >
        attestation.data.target.epoch:
    return errIgnore("SingleAttestation: Validator has already voted in epoch")

  let shufflingRef =
    pool.dag.getShufflingRef(target.blck, target.slot.epoch, false).valueOr:
      return errIgnore("SingleAttestation: no shuffling")

  let committee_index = shufflingRef.get_committee_index(
      attestation.committee_index).valueOr:
    return pool.checkedReject(
      "SingleAttestation: committee index not within expected range")

  if compute_subnet_for_attestation_pq(
      get_committee_count_per_slot(shufflingRef), attestation.data.slot,
      committee_index) != subnet_id:
    return pool.checkedReject("SingleAttestation: wrong subnet")

  let committee =
    get_beacon_committee(shufflingRef, attestation.data.slot, committee_index)
  if find(committee, validator_index) < 0:
    return pool.checkedReject(
      "SingleAttestation: attester index not in beacon committee")

  # [REJECT] The attestation signature is valid
  if checkSignature:
    let pubkey = pool.dag.pqValidatorKey(validator_index).valueOr:
      return errIgnore("SingleAttestation: cannot find validator pubkey")
    if not verify_attestation_signature(
        pool.dag.forkAtEpoch(attestation.data.target.epoch),
        pool.dag.genesis_validators_root, attestation.data, pubkey,
        attestation.signature):
      return pool.checkedReject("SingleAttestation: invalid signature")

  if not (pool.nextAttestationEpoch.lenu64 > validator_index.uint64):
    pool.nextAttestationEpoch.setLen(validator_index.int + 1)
  pool.nextAttestationEpoch[validator_index].subnet =
    attestation.data.target.epoch + 1

  ok((validator_index, committee))

proc isAggregatorAtHead(
    dag: ChainDAGRef, slot: Slot, index: CommitteeIndex,
    aggregator_index: ValidatorIndex): Opt[bool] =
  ## Whether the validator is one of the aggregators that the state of the
  ## head gives the committee `index` of `slot`, or none when that state
  ## cannot be had. The state holds the aggregators up to the epoch after its
  ## own: for a later one, which takes a chain without blocks for an epoch, it
  ## is advanced to the start of the epoch of `slot`.
  let atHead = withState(dag.headState):
    when consensusFork == ConsensusFork.Pq:
      if get_current_epoch(forkyState.data) + MIN_SEED_LOOKAHEAD >= slot.epoch:
        Opt.some is_aggregator(
          forkyState.data, slot, index, aggregator_index)
      else:
        Opt.none(bool)
    else:
      Opt.some false
  if atHead.isSome:
    return atHead

  var cache: StateCache
  # Slots without blocks cannot satisfy the checks of finality
  if not updateState(
      dag, dag.epochRefState,
      BlockSlotId.init(dag.head.bid, slot.epoch.start_slot), false, cache,
      dag.updateFlags - {strictVerification}):
    return Opt.none(bool)
  withState(dag.epochRefState):
    when consensusFork == ConsensusFork.Pq:
      Opt.some is_aggregator(forkyState.data, slot, index, aggregator_index)
    else:
      Opt.some false

type
  PqAggregateChecked = object
    ## What the checks of an aggregate that need no signature or proof give
    attesting_indices: seq[ValidatorIndex]
    pubkeys: seq[XMSSPubkey]
    committee_index: CommitteeIndex
    aggregator_index: ValidatorIndex
    fork: Fork

proc checkPqAggregate(
    pool: ref AttestationPool, envelopeQuarantine: ref EnvelopeQuarantine,
    aggregate: pq.Attestation, aggregatorIndex: uint64, wallTime: BeaconTime,
    attempt: var PqAggregateAttempt
): Result[PqAggregateChecked, ValidationError] =
  ## The checks of `beacon_aggregate_and_proof` in the PQ fork up to the
  ## aggregator signature: those that a `SignedAggregateAndProof` and an
  ## EIP-8529 `SignedAggregateHeader` share.
  if aggregate.data.index > 1:
    return pool.checkedReject("AggregateAndProof: data index must be 0 or 1")
  let index = get_committee_index_one(aggregate.committee_bits).valueOr:
    return pool.checkedReject(
      "AggregateAndProof: committee bits must specify exactly one committee")

  let slot = check_attestation_slot_target(aggregate.data).valueOr:
    return pool.checkedReject(error)
  ? pool.dag.cfg.check_propagation_slot_range(slot, wallTime)

  let aggregator_index = ValidatorIndex.init(aggregatorIndex).valueOr:
    return errReject("AggregateAndProof: aggregator index too high")

  # [IGNORE] This is the first valid aggregate for this epoch and aggregator
  if (pool.nextAttestationEpoch.lenu64 > aggregator_index.uint64) and
      pool.nextAttestationEpoch[aggregator_index].aggregate >
        aggregate.data.target.epoch:
    return errIgnore("AggregateAndProof: Validator has already aggregated")

  let (blck, target) = check_beacon_and_target_block(
      pool[], aggregate.data).valueOr:
    return pool.checkedResult(error)
  ? pool.checkPqAttestationPayloadStatus(
    envelopeQuarantine, aggregate.data, blck)

  let shufflingRef =
    pool.dag.getShufflingRef(target.blck, target.slot.epoch, false).valueOr:
      attempt.committee = PqCommitteeNote.MissingState
      return errIgnore("AggregateAndProof: no shuffling")
  if index.uint64 >= get_committee_count_per_slot(shufflingRef):
    return pool.checkedReject("AggregateAndProof: committee index out of range")

  let committee = get_beacon_committee(shufflingRef, slot, index)
  attempt.committee = PqCommitteeNote.Known
  attempt.committeeMembers = committee.len
  if aggregate.aggregation_bits.len != committee.len:
    return pool.checkedReject(
      "AggregateAndProof: aggregation bits length does not match committee")

  var res = PqAggregateChecked(
    committee_index: index, aggregator_index: aggregator_index,
    fork: pool.dag.forkAtEpoch(aggregate.data.target.epoch))
  for i, vidx in committee:
    if aggregate.aggregation_bits[i]:
      let pubkey = pool.dag.pqValidatorKey(vidx).valueOr:
        return errIgnore("AggregateAndProof: cannot find attester pubkey")
      res.attesting_indices.add vidx
      res.pubkeys.add pubkey
  if res.attesting_indices.len < 1:
    return pool.checkedReject("AggregateAndProof: no participants")

  # [REJECT] The validator is one of the committee's aggregators
  let isAggregator = pool.dag.isAggregatorAtHead(
      slot, index, aggregator_index).valueOr:
    attempt.committee = PqCommitteeNote.MissingState
    return errIgnore("AggregateAndProof: no state for the aggregators")
  if not isAggregator:
    return pool.checkedReject(
      "AggregateAndProof: validator is not selected as aggregator")

  ok res

proc checkPqAggregateStark(
    pool: ref AttestationPool, aggregate: pq.Attestation,
    checked: PqAggregateChecked, proof: openArray[byte]
): Result[void, ValidationError] =
  # [REJECT] The aggregate stark is valid
  let leaf_index = compute_xmss_attestation_leaf_index(
      aggregate.data.target.epoch).valueOr:
    return pool.checkedReject(
      "AggregateAndProof: target epoch has no XMSS leaf")
  let statement = XMSSAggregateStatement(
    pubkeys: checked.pubkeys,
    leaf_index: leaf_index,
    message: compute_attestation_signing_root(
      checked.fork, pool.dag.genesis_validators_root, aggregate.data))
  if not verifyAggregates([statement], proof):
    return pool.checkedReject("AggregateAndProof: invalid aggregate stark")
  ok()

func markPqAggregated(
    pool: ref AttestationPool, aggregator_index: ValidatorIndex,
    target_epoch: Epoch) =
  if not (pool.nextAttestationEpoch.lenu64 > aggregator_index.uint64):
    pool.nextAttestationEpoch.setLen(aggregator_index.int + 1)
  pool.nextAttestationEpoch[aggregator_index].aggregate = target_epoch + 1

# https://github.com/ethereum/consensus-specs/blob/66f143ec87da07452e3059b0954584014043125e/specs/_features/pq/p2p-interface.md#modified-beacon_aggregate_and_proof
proc validatePqAggregate*(
    pool: ref AttestationPool, envelopeQuarantine: ref EnvelopeQuarantine,
    signedAggregateAndProof: pq.SignedAggregateAndProof, wallTime: BeaconTime,
    attempt: var PqAggregateAttempt
): Result[
    tuple[attesting_indices: seq[ValidatorIndex],
          committee_index: CommitteeIndex],
    ValidationError] =
  template aggregate_and_proof: untyped = signedAggregateAndProof.message
  template aggregate: untyped = aggregate_and_proof.aggregate

  let checked = ? pool.checkPqAggregate(
    envelopeQuarantine, aggregate, aggregate_and_proof.aggregator_index,
    wallTime, attempt)

  # [REJECT] The aggregator signature is valid
  let aggregatorKey = pool.dag.pqValidatorKey(checked.aggregator_index).valueOr:
    return errIgnore("AggregateAndProof: cannot find aggregator pubkey")
  if not verify_aggregate_and_proof_signature(
      checked.fork, pool.dag.genesis_validators_root, aggregate_and_proof,
      aggregatorKey, signedAggregateAndProof.signature):
    return pool.checkedReject("AggregateAndProof: invalid aggregator signature")

  ? pool.checkPqAggregateStark(
    aggregate, checked, aggregate_and_proof.proof.asSeq)

  pool.markPqAggregated(checked.aggregator_index, aggregate.data.target.epoch)
  ok((checked.attesting_indices, checked.committee_index))

# https://github.com/ethereum/EIPs/pull/12792 (EIP-8529), Validation: the
# checks of a `SignedAggregateHeader` that arrives with the first chunk of an
# aggregate, before any of its proof is held
proc validatePqAggregateHeader*(
    pool: ref AttestationPool, envelopeQuarantine: ref EnvelopeQuarantine,
    signedHeader: pq.SignedAggregateHeader, wallTime: BeaconTime
): Result[void, ValidationError] =
  template header: untyped = signedHeader.message
  var attempt = beginPqAggregateAttempt(false)
  let checked = ? pool.checkPqAggregate(
    envelopeQuarantine, header.aggregate, header.aggregator_index, wallTime,
    attempt)

  # [REJECT] The aggregator signature is valid, with the `AggregateHeader` as
  # the signed message
  let aggregatorKey = pool.dag.pqValidatorKey(checked.aggregator_index).valueOr:
    return errIgnore("AggregateHeader: cannot find aggregator pubkey")
  if not verify_aggregate_header_signature(
      checked.fork, pool.dag.genesis_validators_root, header, aggregatorKey,
      signedHeader.signature):
    return pool.checkedReject("AggregateHeader: invalid aggregator signature")
  ok()

# https://github.com/ethereum/EIPs/pull/12792 (EIP-8529), Aggregate state: the
# checks of an aggregate whose proof was reassembled from its chunks, which
# `proof_chunks_root` already matched. ``checkSignature`` is false for headers
# that `validatePqAggregateHeader` accepted.
proc validatePqWoofAggregate*(
    pool: ref AttestationPool, envelopeQuarantine: ref EnvelopeQuarantine,
    signedHeader: pq.SignedAggregateHeader, proof: openArray[byte],
    wallTime: BeaconTime, attempt: var PqAggregateAttempt,
    checkSignature: bool
): Result[
    tuple[attesting_indices: seq[ValidatorIndex],
          committee_index: CommitteeIndex],
    ValidationError] =
  template header: untyped = signedHeader.message
  template aggregate: untyped = header.aggregate

  if proof.lenu64 > MAX_STARK_PROOF_SIZE:
    return pool.checkedReject("AggregateHeader: proof too large")

  let checked = ? pool.checkPqAggregate(
    envelopeQuarantine, aggregate, header.aggregator_index, wallTime, attempt)

  if checkSignature:
    let aggregatorKey =
      pool.dag.pqValidatorKey(checked.aggregator_index).valueOr:
        return errIgnore("AggregateHeader: cannot find aggregator pubkey")
    if not verify_aggregate_header_signature(
        checked.fork, pool.dag.genesis_validators_root, header, aggregatorKey,
        signedHeader.signature):
      return pool.checkedReject("AggregateHeader: invalid aggregator signature")

  ? pool.checkPqAggregateStark(aggregate, checked, proof)

  pool.markPqAggregated(checked.aggregator_index, aggregate.data.target.epoch)
  ok((checked.attesting_indices, checked.committee_index))

# https://github.com/ethereum/EIPs/pull/12792 (EIP-8529), Validation: whether
# ``aggregatorIndex`` is in the aggregation committee of one of the committees
# of ``slot``, or none when the state that tells it cannot be had
proc isAggregatorOfSlot*(
    dag: ChainDAGRef, slot: Slot, aggregatorIndex: uint64): Opt[bool] =
  template find(state: pq.BeaconState): Opt[bool] =
    var found = Opt.none(bool)
    for index in get_committee_indices(MAX_COMMITTEES_PER_SLOT_PQ):
      let committee = get_aggregation_committee(state, slot, index).valueOr:
        break
      if found.isNone:
        found = Opt.some false
      if aggregatorIndex in committee:
        found = Opt.some true
        break
    found

  let atHead = withState(dag.headState):
    when consensusFork == ConsensusFork.Pq:
      if get_current_epoch(forkyState.data) + MIN_SEED_LOOKAHEAD >= slot.epoch:
        find(forkyState.data)
      else:
        Opt.none(bool)
    else:
      Opt.some false
  if atHead.isSome:
    return atHead

  var cache: StateCache
  if not updateState(
      dag, dag.epochRefState,
      BlockSlotId.init(dag.head.bid, slot.epoch.start_slot), false, cache,
      dag.updateFlags - {strictVerification}):
    return Opt.none(bool)
  withState(dag.epochRefState):
    when consensusFork == ConsensusFork.Pq:
      find(forkyState.data)
    else:
      Opt.some false

# https://github.com/ethereum/consensus-specs/blob/66f143ec87da07452e3059b0954584014043125e/specs/_features/pq/p2p-interface.md#modified-payload_attestation_message
proc validatePqPayloadAttestationMessage*(
    dag: ChainDAGRef, quarantine: ref Quarantine,
    payloadAttestationPool: ref PayloadAttestationPool,
    message: PqPayloadAttestationMessage,
    wallTime: BeaconTime): Result[void, ValidationError] =
  template data: untyped = message.data

  if data.slot.epoch < dag.cfg.GLOAS_FORK_EPOCH:
    return dag.checkedReject("PayloadAttestationMessage: slot is pre-gloas")
  dag.cfg.check_slot_exact(data.slot, wallTime).isOkOr:
    return err(error)

  let vidx = ValidatorIndex.init(message.validator_index).valueOr:
    return dag.checkedReject(
      "PayloadAttestationMessage: validator index out of range")
  if payloadAttestationPool[].isSeen(PayloadAttestationMessage(
      validator_index: message.validator_index, data: data)):
    return errIgnore("PayloadAttestationMessage: already seen")

  let attestedBlck = dag.getBlockRef(data.beacon_block_root).valueOr:
    return quarantine[].addMissingValid(
      data.beacon_block_root, "PayloadAttestationMessage: block")
  if attestedBlck.bid.slot != data.slot:
    return errIgnore(
      "PayloadAttestationMessage: block is not at the assigned slot")

  let epochRef = dag.findEpochRef(attestedBlck.bid, data.slot.epoch).valueOr:
    return errIgnore("PayloadAttestationMessage: unknown PTC")
  var present = false
  for idx in epochRef.get_ptc(data.slot):
    if idx == vidx:
      present = true
      break
  if not present:
    return dag.checkedReject(
      "PayloadAttestationMessage: validator is not in the PTC")

  let pubkey = dag.pqValidatorKey(vidx).valueOr:
    return dag.checkedReject("PayloadAttestationMessage: unknown validator")
  if not verify_payload_attestation_message_signature(
      dag.forkAtEpoch(data.slot.epoch), dag.genesis_validators_root, data,
      pubkey, message.signature):
    return dag.checkedReject("PayloadAttestationMessage: invalid signature")

  ok()

# https://github.com/ethereum/consensus-specs/blob/66f143ec87da07452e3059b0954584014043125e/specs/_features/pq/p2p-interface.md#modified-proposer_preferences
proc validatePqProposerPreferences*(
    dag: ChainDAGRef, seen: var SeenProposerPreferences,
    signed_preferences: PqSignedProposerPreferences,
    wallTime: BeaconTime): Result[void, ValidationError] =
  template preferences: untyped = signed_preferences.message

  let proposalEpoch = preferences.proposal_slot.epoch
  if proposalEpoch < dag.cfg.GLOAS_FORK_EPOCH:
    return errIgnore("ProposerPreferences: proposal epoch is pre-gloas")
  if preferences.proposal_slot.start_beacon_time(dag.timeParams) +
      dag.cfg.gossipClockDisparityDuration < wallTime:
    return errIgnore("ProposerPreferences: proposal slot has already started")

  let lookaheadEpoch =
    if proposalEpoch <= MIN_SEED_LOOKAHEAD: GENESIS_EPOCH
    else: proposalEpoch - MIN_SEED_LOOKAHEAD
  if dag.cfg.is_future_slot(lookaheadEpoch.start_slot, wallTime):
    return errIgnore(
      "ProposerPreferences: proposer for the proposal slot is not yet known")

  let
    bucket = proposalEpoch.uint64 mod (MIN_SEED_LOOKAHEAD + 2)
    slotInEpoch = preferences.proposal_slot.uint64 mod SLOTS_PER_EPOCH
  if preferences.dependent_root in seen[bucket][slotInEpoch]:
    return errIgnore("ProposerPreferences: already seen")

  let dependentRef = dag.getBlockRef(preferences.dependent_root).valueOr:
    return errIgnore("ProposerPreferences: dependent block has not been seen")
  if dependentRef.slot > proposalEpoch.attester_dependent_slot:
    return dag.checkedReject(
      "ProposerPreferences: dependent block is after the dependent slot")
  if not dag.is_valid_dependent_root(
      preferences.dependent_root, lookaheadEpoch):
    return errIgnore(
      "ProposerPreferences: dependent block is not a possible dependent block")

  let proposer = dag.getProposer(
      dependentRef, preferences.proposal_slot).valueOr:
    return errIgnore("ProposerPreferences: unable to compute proposer")
  if proposer.uint64 != preferences.validator_index:
    return dag.checkedReject(
      "ProposerPreferences: validator is not the proposer for the given slot")

  let pubkey = dag.pqValidatorKey(preferences.validator_index).valueOr:
    return dag.checkedReject("ProposerPreferences: invalid validator index")
  if not verify_proposer_preferences_signature(
      dag.forkAtEpoch(proposalEpoch), dag.genesis_validators_root, preferences,
      pubkey, signed_preferences.signature):
    return dag.checkedReject(
      "ProposerPreferences: invalid proposer preferences signature")

  # Bid validation only needs the message; the cache holds Gloas messages
  seen[bucket][slotInEpoch][preferences.dependent_root] =
    SignedProposerPreferences(message: preferences)
  ok()
