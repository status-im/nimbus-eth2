# beacon_chain
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

import
  std/[sequtils, tables],
  ../spec/[digest, forks],
  ../spec/datatypes/izar

const
  MaxHeldVotes* = 1024
    ## Of each kind. More than the votes of three slots with the full attesting
    ## set, as the votes are not validated yet when they are held

type
  HeldPqAttestation* = object
    attestation*: PqSingleAttestation
    subnet_id*: SubnetId

  PqVoteQuarantine* = object
    ## Votes from gossip for blocks that have not been imported yet. Izar has no
    ## aggregates that would bring a vote again: one that is dropped because it
    ## overtakes its block is missing in fork choice and in block proposals.
    attestations: Table[Eth2Digest, seq[HeldPqAttestation]]
    payloadAttestations: Table[Eth2Digest, seq[PqPayloadAttestationMessage]]

func count[T](held: Table[Eth2Digest, seq[T]]): int =
  for votes in held.values():
    result += votes.len

func lenAttestations*(self: PqVoteQuarantine): int =
  self.attestations.count()

func lenPayloadAttestations*(self: PqVoteQuarantine): int =
  self.payloadAttestations.count()

func prune*(self: var PqVoteQuarantine, wallSlot: Slot) =
  ## Remove the votes that are too old to matter once their block arrives.
  var old: seq[Eth2Digest]
  for root, votes in self.attestations.mpairs():
    votes.keepItIf(it.attestation.data.slot + 1 >= wallSlot)
    if votes.len == 0:
      old.add root
  for root in old:
    self.attestations.del root

  old.reset()
  for root, votes in self.payloadAttestations.mpairs():
    # These are only valid in their own slot
    votes.keepItIf(it.data.slot >= wallSlot)
    if votes.len == 0:
      old.add root
  for root in old:
    self.payloadAttestations.del root

func add*(
    self: var PqVoteQuarantine, attestation: PqSingleAttestation,
    subnet_id: SubnetId, wallSlot: Slot): bool =
  ## Hold `attestation` until its block is imported. Returns whether it is held.
  self.prune(wallSlot)
  if self.lenAttestations >= MaxHeldVotes:
    return false
  self.attestations.withValue(attestation.data.beacon_block_root, votes):
    for held in votes[]:
      if held.attestation == attestation:
        return false
  self.attestations.mgetOrPut(attestation.data.beacon_block_root, @[]).add(
    HeldPqAttestation(attestation: attestation, subnet_id: subnet_id))
  true

func add*(
    self: var PqVoteQuarantine, message: PqPayloadAttestationMessage,
    wallSlot: Slot): bool =
  ## Hold `message` until its block is imported. Returns whether it is held.
  self.prune(wallSlot)
  if self.lenPayloadAttestations >= MaxHeldVotes:
    return false
  self.payloadAttestations.withValue(message.data.beacon_block_root, votes):
    if message in votes[]:
      return false
  self.payloadAttestations.mgetOrPut(
    message.data.beacon_block_root, @[]).add(message)
  true

func popAttestations*(
    self: var PqVoteQuarantine, blockRoot: Eth2Digest): seq[HeldPqAttestation] =
  discard self.attestations.pop(blockRoot, result)

func popPayloadAttestations*(
    self: var PqVoteQuarantine,
    blockRoot: Eth2Digest): seq[PqPayloadAttestationMessage] =
  discard self.payloadAttestations.pop(blockRoot, result)
