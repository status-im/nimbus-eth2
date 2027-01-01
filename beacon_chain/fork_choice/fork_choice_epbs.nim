# beacon_chain
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

import
  std/[enumerate, sets],
  ../consensus_object_pools/[blockchain_dag, spec_cache],
  ./[fork_choice_types, proto_array]

from ../spec/datatypes/gloas import
  DATA_AVAILABILITY_THRESHOLD_DENOMINATOR, ExecutionPayloadBid,
  PAYLOAD_TIMELY_THRESHOLD_DENOMINATOR

func mgetPtcTally*(
    self: var ForkChoiceBackend, root: Eth2Digest, slot: Slot,
    ptc_size: uint64): ptr PtcVoteTally =
  template bucket: untyped = self.ptc_votes[int(slot mod 2'u64)]
  if bucket.slot != slot:
    bucket.slot = slot
    bucket.tallies.clear()
  addr bucket.tallies.mgetOrPut(root, PtcVoteTally(ptc_size: ptc_size))

func getPtcTally*(self: var ForkChoiceBackend, root: Eth2Digest): PtcVoteTally =
  for bucket in self.ptc_votes.mitems:
    bucket.tallies.withValue(root, tally):
      return tally[]
  default(PtcVoteTally)

# https://github.com/ethereum/consensus-specs/blob/v1.7.4/specs/gloas/fork-choice.md#new-payload_timeliness
func payload_timeliness*(
    self: var ForkChoiceBackend, root: Eth2Digest, timely: bool): bool =
  # Return whether the execution payload for the beacon block with root ``root``
  # is considered ``timely`` (or not, when ``timely`` is ``False``), taking into
  # consideration local availability and PTC votes.

  # If the payload is not locally available, the payload
  # is not considered available regardless of the PTC vote
  if root notin self.proto_array.fullBlockIndices:
    return not timely
  let tally = self.getPtcTally(root)
  var count = 0'u64
  for i in 0 ..< tally.voted.len:
    if tally.voted[i] and tally.present[i] == timely:
      inc count
  count > tally.ptc_size div PAYLOAD_TIMELY_THRESHOLD_DENOMINATOR

# https://github.com/ethereum/consensus-specs/blob/v1.7.4/specs/gloas/fork-choice.md#new-payload_data_availability
func payload_data_availability*(
    self: var ForkChoiceBackend, root: Eth2Digest, available: bool): bool =
  # Return whether the blob data for the beacon block with root ``root`` is
  # considered ``available`` (or not, when ``available`` is ``False``), taking into
  # consideration local availability and PTC votes.

  # If the payload is not locally available, the blob data
  # is not considered available regardless of the PTC vote
  if root notin self.proto_array.fullBlockIndices:
    return not available
  let tally = self.getPtcTally(root)
  var count = 0'u64
  for i in 0 ..< tally.voted.len:
    if tally.voted[i] and tally.available[i] == available:
      inc count
  count > tally.ptc_size div DATA_AVAILABILITY_THRESHOLD_DENOMINATOR

# https://github.com/ethereum/consensus-specs/blob/v1.7.4/specs/izar/fork-choice.md#new-has_payload_vote_margin
func has_payload_vote_margin(
    tally: PtcVoteTally, votes: BitArray[int PTC_SIZE]): bool =
  ## Return whether the votes in favor exceed those against by more than
  ## ``PROPOSER_SCORE_BOOST`` percent of ``votes``.
  var score = 0'i64
  for i in 0 ..< tally.ptc_size:
    if not tally.voted[i]:
      continue
    if votes[i]:
      inc score
    else:
      dec score

  score > (tally.ptc_size * PROPOSER_SCORE_BOOST div 100).int64

# https://github.com/ethereum/consensus-specs/blob/v1.7.4/specs/gloas/fork-choice.md#new-should_extend_payload
# https://github.com/ethereum/consensus-specs/blob/v1.7.4/specs/izar/fork-choice.md#modified-should_extend_payload
func should_extend_payload*(
    self: var ForkChoiceBackend, cfg: RuntimeConfig, root: Eth2Digest): bool =
  let slot = self.proto_array.slot(root).valueOr:
    return false
  if root notin self.proto_array.fullBlockIndices:
    return false
  let
    tally = self.getPtcTally(root)
    is_izar = slot.epoch >= cfg.IZAR_FORK_EPOCH
    payload_is_timely =
      self.payload_timeliness(root, timely = true) and
      # [New in Izar:EIP8558]
      (not is_izar or tally.has_payload_vote_margin(tally.present))
    payload_data_is_available =
      self.payload_data_availability(root, available = true) and
      # [New in Izar:EIP8558]
      (not is_izar or tally.has_payload_vote_margin(tally.available))
  payload_is_timely and payload_data_is_available

# https://github.com/ethereum/consensus-specs/blob/v1.7.0-alpha.12/specs/gloas/fork-choice.md#new-should_build_on_full
func should_build_on_full*(
    self: var ForkChoiceBackend, root: Eth2Digest, full: bool,
    current_slot: Slot): bool =
  let slot = self.proto_array.slot(root).valueOr:
    return false
  if slot + 1 != current_slot:
    return full
  if not full:
    return false
  if self.payload_timeliness(root, timely = false):
    return false
  if self.payload_data_availability(root, available = false):
    return false
  true

proc should_build_on_full*(
    self: var ForkChoice, dag: ChainDAGRef, head: BlockRef, full: bool,
    wallSlot: Slot): bool =
  if head.slot.epoch < dag.cfg.GLOAS_FORK_EPOCH:
    return true
  if head.slot == GENESIS_SLOT:
    # A Gloas genesis block has no payload. Its bid has an empty `block_hash`,
    # and the EL genesis block as `parent_block_hash`: build on the latter
    return false
  self.backend.should_build_on_full(head.root, full, wallSlot)

# https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.5/specs/gloas/p2p-interface.md#new-is_bid_compatible_with_head
proc is_bid_compatible_with_head*(
    self: var ForkChoice, dag: ChainDAGRef,
    bid: gloas.ExecutionPayloadBid): bool =
  ## Check if ``bid`` is compatible with the head branch.
  let
    head = dag.head
    (headBlockHash, headParentHash) = dag.loadExecutionAndParentBlockHash(head)
    builds_on_parent_block = (not head.parent.isNil) and
      bid.parent_block_root == head.parent.root
    builds_on_parent_payload = headParentHash.isSome and
      bid.parent_block_hash == headParentHash.unsafeGet

  if builds_on_parent_block and builds_on_parent_payload:
    let
      bid_slot_ok = (head.slot + 1) == bid.slot
      head_late = head.root notin self.backend.timely_attestation
      proposer_equivocation = dag.is_proposer_equivocation(head.root)
    return bid_slot_ok and (head_late or proposer_equivocation)

  if bid.parent_block_root != head.root:
    return false
  if self.should_build_on_full(
      dag, head, dag.headPayloadFull, bid.slot):
    return headBlockHash.isSome and
      bid.parent_block_hash == headBlockHash.unsafeGet
  builds_on_parent_payload

# https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.4/specs/gloas/fork-choice.md#modified-is_head_weak
proc is_head_weak(
    self: var ForkChoice, head_root: Eth2Digest, dag: ChainDAGRef): bool =
  # Calculate weight threshold for weak head
  let reorg_threshold = calculate_committee_fraction(
    self.checkpoints.justified.unslashed_active_balance,
    dag.cfg.REORG_HEAD_WEIGHT_THRESHOLD)

  let proto_node = self.backend.proto_array.node(head_root).valueOr:
    return true

  var head_weight = proto_node.weight.Gwei

  # Compute head weight including equivocations
  dag.getBlockRef(head_root).isErrOr:
    dag.getShufflingRef(value, proto_node.bid.slot.epoch, true).isErrOr:
      template balances: untyped = self.checkpoints.justified.balances
      for committee_index in get_committee_indices(value):
        for _, val in value.get_beacon_committee(
            proto_node.bid.slot, committee_index):
          if val < self.backend.votes.lenu64 and
              self.backend.votes[val].slot == FAR_FUTURE_SLOT and
              val < balances.lenu64:
            head_weight += balances[val].effective_balance

  head_weight < reorg_threshold

# https://github.com/ethereum/consensus-specs/blob/v1.7.4/specs/gloas/fork-choice.md#new-should_apply_proposer_boost
proc should_apply_proposer_boost*(
    self: var ForkChoice, dag: ChainDAGRef): bool =
  template proposer_root: untyped = self.checkpoints.proposer_boost_root
  if proposer_root.isZero:
    return false

  let block_node = self.backend.proto_array.node(proposer_root).valueOr:
    return false
  if block_node.parent.isNone: return true
  let parent_node = self.backend.proto_array.node(block_node.parent.get()).valueOr:
    return true

  let slot = block_node.bid.slot

  # Apply proposer boost if `parent` is not from the previous slot
  if parent_node.bid.slot + 1 < slot:
    return true

  # Apply proposer boost if `parent` is not weak
  if not self.is_head_weak(parent_node.bid.root, dag):
    return true

  # If `parent` is weak and from the previous slot, apply proposer boost if
  # there are no early equivocations
  let parentBlck = dag.getBlockRef(parent_node.bid.root).valueOr:
    return true
  let parentProposer = dag.getProposerIndex(
      parentBlck, parent_node.bid.slot).valueOr:
    return true

  for root in self.backend.timely_proposer_blocks:
    if root == parent_node.bid.root: continue
    let candBlck = dag.getBlockRef(root).valueOr: continue
    if candBlck.slot != parent_node.bid.slot: continue
    let candProposer = dag.getProposerIndex(candBlck, candBlck.slot).valueOr:
      continue
    if candProposer == parentProposer:
      return false

  true

# https://github.com/ethereum/consensus-specs/blob/v1.7.4/specs/gloas/fork-choice.md#new-on_payload_attestation_message
# https://github.com/ethereum/consensus-specs/blob/v1.7.4/specs/izar/fork-choice.md#modified-on_payload_attestation_message
proc on_payload_attestation_message*(
    self: var ForkChoice,
    dag: ChainDAGRef,
    validator_index: uint64,
    data: PayloadAttestationData,
    wallTime: BeaconTime): FcResult[void] =
  ## Run ``on_payload_attestation_message`` upon receiving a new ``ptc_message``
  ## from either within a block or directly on the wire.
  template beacon_block_root: untyped = data.beacon_block_root
  let slot = data.slot
  let valIdx = ValidatorIndex.init(validator_index).valueOr:
    return err ForkChoiceError(kind: fcInvalidPayloadAttestation)

  if slot.epoch < dag.cfg.GLOAS_FORK_EPOCH:
    return ok()

  # PTC attestation must be for a known block. If block is unknown, delay
  # consideration until the block is found
  if beacon_block_root notin self.backend.proto_array.indices:
    return err ForkChoiceError(kind: fcInvalidPayloadAttestation)

  # PTC votes can only change the vote for their assigned beacon block, return
  # early otherwise
  let blockSlot = self.backend.proto_array.slot(beacon_block_root).valueOr:
    return err ForkChoiceError(kind: fcInvalidPayloadAttestation)
  if slot != blockSlot:
    return ok()

  # Check that the attestation is for the current slot. The signature is
  # verified upstream in `validatePayloadAttestationMessage` (gossip).
  if slot != wallTime.slotOrZero(dag.timeParams):
    return err ForkChoiceError(kind: fcInvalidPayloadAttestation)

  let
    blck = dag.getBlockRef(beacon_block_root).valueOr:
      return err ForkChoiceError(kind: fcInvalidPayloadAttestation)
    epochRef = dag.findEpochRef(blck.bid, slot.epoch).valueOr:
      return err ForkChoiceError(kind: fcInvalidPayloadAttestation)

  # Update the votes for the block
  var tally: ptr PtcVoteTally
  for ptc_index, vidx in enumerate(epochRef.get_ptc(slot)):
    if vidx == valIdx:
      if tally.isNil:
        tally = self.backend.mgetPtcTally(
          beacon_block_root, slot, epochRef.ptc_size)
      tally.voted[ptc_index] = true
      tally.present[ptc_index] = data.payload_present
      tally.available[ptc_index] = data.blob_data_available

  # Check that the attester is from the PTC
  if tally.isNil:
    return err ForkChoiceError(kind: fcInvalidPayloadAttestation)

  trace "Recorded PTC vote",
    validator_index,
    payload_present = data.payload_present,
    blob_data_available = data.blob_data_available
  ok()

# https://github.com/ethereum/consensus-specs/blob/v1.7.0-alpha.12/specs/gloas/fork-choice.md#new-on_execution_payload_envelope
func on_execution_payload*(
    self: var ForkChoice, cfg: RuntimeConfig, timeParams: TimeParams,
    signedEnvelope: ForkySignedExecutionPayloadEnvelope): FcResult[void] =
  ## Run ``on_execution_payload_envelope`` upon receiving a new execution
  ## payload envelope.
  template envelope: untyped = signedEnvelope.message
  template beacon_block_root: untyped = envelope.beacon_block_root
  let current_slot = self.checkpoints.time.slotOrZero(timeParams)

  if current_slot.epoch < cfg.GLOAS_FORK_EPOCH:
    return ok()

  # The corresponding beacon block root needs to be known
  if beacon_block_root notin self.backend.proto_array.indices:
    return err ForkChoiceError(kind: fcFinalizedNodeUnknown,
                                blockRoot: beacon_block_root)

  # Add execution payload envelope to the store
  self.backend.proto_array.onPayloadVerified(beacon_block_root)
