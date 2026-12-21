# beacon_chain
# Copyright (c) 2018-2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [].}

import
  # Standard library
  std/[sets, tables],
  # Status
  results,
  chronicles,
  # Internal
  ../spec/datatypes/base,
  ../spec/helpers

from ../consensus_object_pools/block_pools_types import
  BlockRef, EpochRef, ForkChoiceBalance

export results, base

# https://github.com/ethereum/consensus-specs/blob/v1.3.0/specs/phase0/fork-choice.md
# This is a port of https://github.com/sigp/lighthouse/pull/804
# which is a port of "Proto-Array": https://github.com/protolambda/lmd-ghost
# See also:
# - Protolambda port of Lighthouse: https://github.com/protolambda/eth2-py-hacks/blob/ae286567/proto_array.py
# - Prysmatic writeup: https://hackmd.io/bABJiht3Q9SyV3Ga4FT9lQ#High-level-concept
# - Gasper Whitepaper: https://arxiv.org/abs/2003.03052

# ProtoArray low-level types
# ----------------------------------------------------------------------

type
  fcKind* = enum
    ## Fork Choice Error Kinds
    fcFinalizedNodeUnknown
    fcJustifiedNodeUnknown
    fcConfirmedNodeUnknown
    fcPreviousHeadUnknown
    fcCurrentHeadUnknown
    fcInvalidNodeIndex
    fcInvalidJustifiedIndex
    fcInvalidBestDescendant
    fcInvalidParentDelta
    fcInvalidNodeDelta
    fcDeltaUnderflow
    fcDeltaOverflow
    fcInvalidDeltaLen
    fcInvalidBestNode
    fcInconsistentTick
    fcUnknownParent
    fcPruningFromOutdatedFinalizedRoot
    fcUnknownBlockIdAtSlot
    fcUnknownShufflingRef
    fcInvalidAttestation
    fcInvalidPayloadAttestation

  Index* = int
  Delta* = int64
    ## Delta balances

  ForkChoiceError* = object
    case kind*: fcKind
    of fcFinalizedNodeUnknown,
       fcJustifiedNodeUnknown,
       fcConfirmedNodeUnknown,
       fcPreviousHeadUnknown,
       fcCurrentHeadUnknown:
         blockRoot*: Eth2Digest
    of fcInconsistentTick,
       fcInvalidAttestation,
       fcInvalidPayloadAttestation:
      discard
    of fcInvalidNodeIndex,
       fcInvalidJustifiedIndex,
       fcInvalidBestDescendant,
       fcInvalidParentDelta,
       fcInvalidNodeDelta,
       fcDeltaUnderflow,
       fcDeltaOverflow:
         index*: Index
    of fcInvalidDeltaLen:
      deltasLen*: int
      indicesLen*: int
    of fcInvalidBestNode:
      startRoot*: Eth2Digest
      fkChoiceCheckpoints*: FinalityCheckpoints
      headRoot*: Eth2Digest
      headCheckpoints*: FinalityCheckpoints
    of fcUnknownParent:
      childRoot*: Eth2Digest
      parentRoot*: Eth2Digest
    of fcPruningFromOutdatedFinalizedRoot:
      finalizedRoot*: Eth2Digest
    of fcUnknownBlockIdAtSlot,
       fcUnknownShufflingRef:
         shufflingRoot*: Eth2Digest
         shufflingEpoch*: Epoch

  FcResult*[T] = Result[T, ForkChoiceError]

  ProtoNodes* = object
    buf*: seq[ProtoNode]
    offset*: int ##\
    ## Subtracted from logical index to get the physical index

  ProtoArray* = object
    currentSlot*: Slot
    checkpoints*: FinalityCheckpoints
    nodes*: ProtoNodes
    indices*: Table[Eth2Digest, Index]
    fullBlockIndices*: Table[Eth2Digest, Index]
    unrealized*: Table[Index, FinalityCheckpoints]
    previousProposerBoostRoot*: Eth2Digest
    previousProposerBoostScore*: Gwei
    emptyPreferredRoot*: Eth2Digest

  ProtoNode* = object
    bid*: BlockId
    parent*: Opt[Index]
    checkpoints*: FinalityCheckpoints
    sharedFinalizedEpoch*: Epoch
    weight*: int64
    pendingWeight*: int64
    invalid*: bool
    bestChild*: Opt[Index]
    bestDescendant*: Opt[Index]

  BalanceCheckpoint* = object
    checkpoint*: Checkpoint
    block_slot*: Slot
    total_active_balance*: Gwei
    unslashed_active_balance*: Gwei
    balances*: seq[ForkChoiceBalance]

  Checkpoints* = object
    time*: BeaconTime
    justified*: BalanceCheckpoint
    finalized*: Checkpoint
    proposer_boost_root*: Eth2Digest

# Fork choice high-level types
# ----------------------------------------------------------------------

type
  VoteTracker* = object
    current_root*: Eth2Digest
    next_root*: Eth2Digest
    slot*: Slot
    payload_present*: bool
    next_payload_present*: bool
    current_pending*: bool
    next_pending*: bool

  PtcVoteTally* = object
    voted*: BitArray[int PTC_SIZE]
    present*: BitArray[int PTC_SIZE]
    available*: BitArray[int PTC_SIZE]
    ptc_size*: int
      ## The members of the PTC, `PTC_SIZE` or `PTC_SIZE_IZAR`; 0 for none yet
    isPq*: bool
      ## Whether the votes are of a PQ PTC, which needs a margin

  BalanceSource* = object
    # Effective balances / slashings in `info` based on historical checkpoint.
    # The `assigned_slots` (`fast_confirmation.nim`) are based on `dag.head`
    # and overlap the top bits of `info.balances`. `fork_choice.nim` transfers
    # them from the old to the new `BalanceSource` when it changes.
    info*: BalanceCheckpoint
    shuffling_epochs*: array[3, Epoch]
    shuffling_roots*: array[3, Eth2Digest]

  ForkChoiceBackend* = object
    confirmation_byzantine_threshold*: uint64
    proto_array*: ProtoArray
    confirmed*: BlockId
    latest_fcr_event_slot*: Slot
    current_epoch_observed_justified*: BalanceSource
    previous_epoch_greatest_unrealized_checkpoint*: Checkpoint
    previous_slot_head*, current_slot_head*: Eth2Digest
    votes*: seq[VoteTracker]
    balances*: seq[ForkChoiceBalance]
    ptc_votes*: array[2,
      tuple[slot: Slot, tallies: Table[Eth2Digest, PtcVoteTally]]]
    timely_attestation*: HashSet[Eth2Digest]
    timely_proposer_blocks*: HashSet[Eth2Digest]

  QueuedAttestation* = object
    attesting_indices*: seq[ValidatorIndex]
    block_root*: Eth2Digest
    slot*: Slot
    committee_index*: CommitteeIndex

  ForkChoice* = object
    backend*: ForkChoiceBackend
    checkpoints*: Checkpoints
    queuedAttestations*: seq[QueuedAttestation]

func shortLog*(vote: VoteTracker): auto =
  (
    slot: vote.slot,
    current_root: shortLog(vote.current_root),
    next_root: shortLog(vote.next_root),
    payload_present: vote.payload_present,
    next_payload_present: vote.next_payload_present
  )

chronicles.formatIt VoteTracker: it.shortLog
chronicles.formatIt ForkChoiceError: $it

func extend*[T](s: var seq[T], minLen: int) =
  ## Extend a sequence so that it can contains at least `minLen` elements.
  ## If it's already bigger, the sequence is unmodified.
  ## The extension is zero-initialized
  if s.len < minLen:
    s.setLen(minLen)

template to_balance_checkpoint*(
    epochRef: EpochRef, blck: BlockRef): BalanceCheckpoint =
  block:
    let balances = epochRef.fork_choice_balances
    BalanceCheckpoint(
      checkpoint: Checkpoint(root: blck.root, epoch: epochRef.epoch),
      block_slot: blck.slot,
      total_active_balance: epochRef.total_active_balance,
      unslashed_active_balance: balances.get_unslashed_active_balance(),
      balances: balances)

template checkpoint*(balance_source: BalanceSource): Checkpoint =
  balance_source.info.checkpoint

template total_active_balance*(balance_source: BalanceSource): Gwei =
  balance_source.info.total_active_balance

template unslashed_active_balance*(balance_source: BalanceSource): Gwei =
  balance_source.info.unslashed_active_balance

template balances*(balance_source: BalanceSource): seq[ForkChoiceBalance] =
  balance_source.info.balances
