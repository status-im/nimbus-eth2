# beacon_chain
# Copyright (c) 2025-2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

import
  std/[sets, tables],
  chronicles,
  ../spec/[digest, forks, helpers],
  ../beacon_clock,
  ./blockchain_dag

logScope: topics = "bidpool"

type
  PayloadAvailability* {.pure.} = enum
    Timely
    Withheld

  BidKey = tuple
    parentBlockRoot: Eth2Digest
    payloadAvailability: PayloadAvailability

  SlotBids* = object
    highestBids*: Table[BidKey, gloas.SignedExecutionPayloadBid]
    seenBuilders*: CountTable[(uint64, BidKey)]

  ExecutionPayloadBidPool* = object
    ## Pool for tracking execution payload bids received from builders.
    ## Only stores the highest-value bid per (slot, parentBlockRoot,
    ## payloadAvailability).
    dag*: ChainDAGRef
    slotBids*: Table[Slot, SlotBids]

func init*(
    T: type ExecutionPayloadBidPool,
    dag: ChainDAGRef): ExecutionPayloadBidPool =
  ExecutionPayloadBidPool(
    dag: dag,
    slotBids: initTable[Slot, SlotBids]())

proc payloadAvailability*(
    dag: ChainDAGRef,
    blck: BlockRef,
    executionBlockHash: Eth2Digest): Opt[PayloadAvailability] =
  let (blockHash, parentHash) = dag.loadExecutionAndParentBlockHash(blck)
  if blockHash.isSome and executionBlockHash == blockHash.unsafeGet:
    Opt.some PayloadAvailability.Timely
  elif parentHash.isSome and executionBlockHash == parentHash.unsafeGet:
    Opt.some PayloadAvailability.Withheld
  else:
    Opt.none PayloadAvailability

func prune*(pool: var ExecutionPayloadBidPool, beforeSlot: Slot) =
  var slotsToRemove: seq[Slot]
  for slot in pool.slotBids.keys:
    if slot < beforeSlot:
      slotsToRemove.add(slot)
  for slot in slotsToRemove:
    pool.slotBids.del(slot)

proc addBid*(
    pool: var ExecutionPayloadBidPool,
    signedBid: gloas.SignedExecutionPayloadBid,
    payloadAvailability: PayloadAvailability,
    wallTime: BeaconTime) =
  template bid: untyped = signedBid.message

  logScope:
    bid_slot = bid.slot
    builder_index = bid.builder_index
    bid_value = bid.value

  # Bids expire after their slot has passed
  pool.prune(beforeSlot =
    (wallTime - pool.dag.cfg.gossipClockDisparityDuration).slotOrZero(pool.dag.timeParams))

  let slotData = addr pool.slotBids.mgetOrPut(bid.slot, default(SlotBids))

  let key = (bid.parent_block_root, payloadAvailability)

  slotData.seenBuilders.inc((bid.builder_index, key))

  slotData.highestBids.withValue(key, currentBid):
    if bid.value <= currentBid.message.value:
      debug "Bid value not higher than current best",
        current_best = currentBid.message.value
      return
    debug "Updated highest bid for slot and parent",
      previous_value = currentBid.message.value,
      previous_builder = currentBid.message.builder_index
  do:
    debug "First bid for this slot and parent"

  slotData.highestBids[key] = signedBid

proc addBid*(
    pool: var ExecutionPayloadBidPool,
    signedBid: pq.SignedExecutionPayloadBid,
    payloadAvailability: PayloadAvailability,
    wallTime: BeaconTime) =
  ## The pool tells which bids have been seen, for which the message is
  ## enough. Proposals of the PQ fork take no bids from it: the leanXMSS
  ## signature of the bid is not kept.
  pool.addBid(
    gloas.SignedExecutionPayloadBid(message: signedBid.message),
    payloadAvailability, wallTime)

func getHighestBidForSlotAndParent*(
    pool: var ExecutionPayloadBidPool, slot: Slot,
    parentBlockRoot: Eth2Digest, payloadAvailability: PayloadAvailability
): Opt[gloas.SignedExecutionPayloadBid] =
  let key = (parentBlockRoot, payloadAvailability)
  pool.slotBids.withValue(slot, slotData):
    slotData.highestBids.withValue(key, bid):
      return Opt.some(bid[])
  Opt.none(gloas.SignedExecutionPayloadBid)

proc getHighestBidForProposalState*(
    pool: var ExecutionPayloadBidPool, state: ForkyBeaconState,
    payloadAvailability: PayloadAvailability
): Opt[gloas.SignedExecutionPayloadBid] =
  if state.slot <= GENESIS_SLOT:
    return static(Opt.none gloas.SignedExecutionPayloadBid)

  let res = pool.getHighestBidForSlotAndParent(
    state.slot, state.get_block_root_at_slot(state.slot - 1),
    payloadAvailability)
  res.isErrOr:
    if pool.dag.cfg.can_process_execution_payload_bid(
        state, value, state.slot, {skipBlsValidation}).isErr:
      debugHezeComment """
- The `bid.inclusion_list_bits` must satisfy
  `is_inclusion_list_bits_inclusive(get_inclusion_list_store(), state, slot - 1, bid.inclusion_list_bits, only_timely=False)`.
"""
      return static(Opt.none gloas.SignedExecutionPayloadBid)
  res

func getSeenBidCount*(
    pool: ExecutionPayloadBidPool, slot: Slot, builderIndex: uint64,
    parentBlockRoot: Eth2Digest,
    payloadAvailability: PayloadAvailability): int =
  pool.slotBids.withValue(slot, slotData):
    return slotData.seenBuilders.getOrDefault(
      (builderIndex, (parentBlockRoot, payloadAvailability)))
  0

func hasSeenBidFromBuilder*(
    pool: ExecutionPayloadBidPool, slot: Slot, builderIndex: uint64,
    parentBlockRoot: Eth2Digest,
    payloadAvailability: PayloadAvailability): bool =
  pool.getSeenBidCount(
    slot, builderIndex, parentBlockRoot, payloadAvailability) > 0

proc getPrevRandao*(
    pool: var ExecutionPayloadBidPool, slot: Slot,
    parentBid: BlockId): Opt[Eth2Digest] =
  for payloadAvailability in PayloadAvailability:
    pool.getHighestBidForSlotAndParent(
        slot, parentBid.root, payloadAvailability).isErrOr:
      return Opt.some value.message.prev_randao

  pool.dag.computeRandaoMix(parentBid)
