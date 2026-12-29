# beacon_chain
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}
{.used.}

import
  unittest2,
  ../beacon_chain/spec/[digest, forks],
  ../beacon_chain/spec/datatypes/izar,
  ../beacon_chain/consensus_object_pools/pq_vote_quarantine

suite "PQ vote quarantine":
  setup:
    var quarantine: PqVoteQuarantine
    let
      root1 = hash_tree_root(1'u64)
      root2 = hash_tree_root(2'u64)

    func attestation(
        index: uint64, slot: Slot, root: Eth2Digest): PqSingleAttestation =
      PqSingleAttestation(
        attester_index: index,
        data: AttestationData(slot: slot, beacon_block_root: root))

    func payloadAttestation(
        index: uint64, slot: Slot,
        root: Eth2Digest): PqPayloadAttestationMessage =
      PqPayloadAttestationMessage(
        validator_index: index,
        data: PayloadAttestationData(slot: slot, beacon_block_root: root))

  test "Votes are held by block and handed out once":
    const slot = Slot(5)
    check:
      quarantine.add(attestation(1, slot, root1), SubnetId(0), slot)
      quarantine.add(attestation(2, slot, root1), SubnetId(1), slot)
      quarantine.add(attestation(3, slot, root2), SubnetId(0), slot)
      # A copy is not held again
      not quarantine.add(attestation(1, slot, root1), SubnetId(0), slot)
      quarantine.add(payloadAttestation(4, slot, root1), slot)
      not quarantine.add(payloadAttestation(4, slot, root1), slot)

    let votes = quarantine.popAttestations(root1)
    check:
      votes.len == 2
      votes[0].attestation == attestation(1, slot, root1)
      votes[1].attestation == attestation(2, slot, root1)
      votes[1].subnet_id == SubnetId(1)
      quarantine.popAttestations(root1).len == 0
      quarantine.lenAttestations == 1
      quarantine.popPayloadAttestations(root2).len == 0
      quarantine.popPayloadAttestations(root1) ==
        @[payloadAttestation(4, slot, root1)]
      quarantine.lenPayloadAttestations == 0

  test "Old votes are removed":
    const slot = Slot(5)
    check:
      quarantine.add(attestation(1, slot, root1), SubnetId(0), slot)
      quarantine.add(payloadAttestation(1, slot, root1), slot)
    # An attestation can still be included a slot later
    quarantine.prune(slot + 1)
    check:
      quarantine.lenAttestations == 1
      quarantine.lenPayloadAttestations == 0
    quarantine.prune(slot + 2)
    check quarantine.lenAttestations == 0

  test "The number of votes is limited":
    const slot = Slot(5)
    for i in 0'u64 ..< MaxHeldVotes:
      doAssert quarantine.add(attestation(i, slot, root1), SubnetId(0), slot)
      doAssert quarantine.add(payloadAttestation(i, slot, root1), slot)
    check:
      not quarantine.add(
        attestation(MaxHeldVotes, slot, root2), SubnetId(0), slot)
      not quarantine.add(payloadAttestation(MaxHeldVotes, slot, root2), slot)
      # Room is made once they are old
      quarantine.add(
        attestation(MaxHeldVotes, slot + 2, root2), SubnetId(0), slot + 2)
      quarantine.lenAttestations == 1
