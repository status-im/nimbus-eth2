# beacon_chain
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

## Attestation pool for the PQ fork.
##
## Attestations are not aggregated on the network: the pool keeps the
## `SingleAttestation`s received, with their XMSS signature, and a proposer
## makes the attestations of its block from them, one per data, with a
## signature for each attester.
##
## https://github.com/ethereum/consensus-specs/blob/9954c20cef5b2e7978788f819f6b6e1db1d53a33/specs/_features/pq/validator.md#attestations

import
  std/[algorithm, sets, tables],
  chronicles,
  ../spec/[beaconstate, forks],
  ./[blockchain_dag, spec_cache]

logScope: topics = "pq_attpool"

const PoolLookbackSlots = 2 * SLOTS_PER_EPOCH

type
  PqPackingStats* = object
    ## What `getAttestationsForBlock` did, for the measurement events
    eligibleCore*, eligibleOrbit*: int
      ## Single attestations that could have gone in the block
    selectedCore*, selectedOrbit*: int
      ## Signatures that went in
    slashingSignatures*: int
    signatureBudget*: int

  PqAttestationGroup = object
    data: AttestationData
    singles: Table[uint64, PqSingleAttestation]
      ## Attester index -> the first single attestation of the attester with
      ## this data

  PqAttestationPool* = object
    dag: ChainDAGRef
    groups: Table[Eth2Digest, PqAttestationGroup]
      ## By `hash_tree_root(data)`

func init*(T: type PqAttestationPool, dag: ChainDAGRef): T =
  T(dag: dag)

proc addSingleAttestation*(
    pool: var PqAttestationPool, attestation: PqSingleAttestation) =
  ## Record a (verified) single attestation. The first one of each attester
  ## for each data is kept: XMSS signatures are not unique, and any one does.
  let data_root = hash_tree_root(attestation.data)
  discard pool.groups.mgetOrPut(data_root, PqAttestationGroup(
    data: attestation.data)).singles.hasKeyOrPut(
      attestation.attester_index, attestation)

func singleAttestationCount*(pool: PqAttestationPool): int =
  var res = 0
  for group in pool.groups.values:
    res += group.singles.len
  res

proc prune*(pool: var PqAttestationPool, wallSlot: Slot) =
  var toDel: seq[Eth2Digest]
  for data_root, group in pool.groups:
    if group.data.slot + PoolLookbackSlots < wallSlot:
      toDel.add data_root
  for data_root in toDel:
    pool.groups.del data_root

# https://github.com/ethereum/consensus-specs/blob/9954c20cef5b2e7978788f819f6b6e1db1d53a33/specs/_features/pq/validator.md#attestations
proc getAttestationsForBlock*(
    pool: PqAttestationPool, state: pq.BeaconState, cache: var StateCache,
    attester_slashings: openArray[pq.AttesterSlashing],
    stats: var PqPackingStats): seq[pq.Attestation] =
  ## `compute_block_attestations`: the attestations of a block on ``state``,
  ## made from the single attestations of the pool, within the signatures that
  ## the block's ``attester_slashings`` leave.
  ##
  ## The single attestations are taken in order of the reward they bring
  ## (validator.md):
  ##
  ## 1. only those that earn their attester a flag it does not have yet for
  ##    the data's target epoch;
  ## 2. those of the previous slot first, then those still timely for the
  ##    source flag, then the rest, those with a target in the previous epoch
  ##    first;
  ## 3. within a slot, data with more attesters first.
  ##
  ## Among those of a class, the oldest slot comes first: it is the closest to
  ## losing its flags. The signatures were verified when the single
  ## attestations were received, against the same public keys: those of
  ## ``state`` are those of the validators then, as public keys do not change.
  type Candidate = object
    data: AttestationData
    data_root: Eth2Digest
    priority: int
    attesters: seq[PqSingleAttestation]
      ## Sorted by attester index

  let
    current_epoch = get_current_epoch(state)
    parent_slot = state.latest_execution_payload_bid.slot

  var candidates: seq[Candidate]
  for data_root, group in pool.groups:
    let
      data = group.data
      target_epoch = check_attestation_data(state, data).valueOr:
        continue
      inclusion_delay = state.slot - data.slot
      flags = get_attestation_participation_flag_indices(
        state, data, inclusion_delay, parent_slot)
    if flags == {}:
      continue

    let committees_per_slot =
      get_committee_count_per_slot(state, target_epoch, cache)
    var candidate = Candidate(data: data, data_root: data_root)
    for attester_index, single in group.singles:
      if single.committee_index >= committees_per_slot:
        continue
      var in_committee = false
      for _, validator_index in get_beacon_committee(
          state, data.slot, CommitteeIndex(single.committee_index), cache):
        if validator_index.uint64 == attester_index:
          in_committee = true
          break
      if not in_committee:
        continue
      let participation =
        if target_epoch == current_epoch:
          state.current_epoch_participation[attester_index]
        else:
          state.previous_epoch_participation[attester_index]
      var earns = false
      for flag in flags:
        if not participation.has_flag(flag):
          earns = true
          break
      if earns:
        candidate.attesters.add single
        if state.has_attesting_set(target_epoch) and
            state.get_attesting_set(target_epoch).orbit.binarySearch(
              attester_index) >= 0:
          inc stats.eligibleOrbit
        else:
          inc stats.eligibleCore
    if candidate.attesters.len == 0:
      continue

    candidate.attesters.sort(proc(a, b: PqSingleAttestation): int =
      cmp(a.attester_index, b.attester_index))
    candidate.priority =
      if data.slot + 1 == state.slot:
        0
      elif TIMELY_SOURCE_FLAG_INDEX in flags:
        1
      elif target_epoch < current_epoch:
        2
      else:
        3
    candidates.add candidate

  candidates.sort(proc(a, b: Candidate): int =
    result = cmp(a.priority, b.priority)
    if result != 0: return
    result = cmp(a.data.slot, b.data.slot)
    if result != 0: return
    result = cmp(b.attesters.len, a.attesters.len)
    if result != 0: return
    # The same attestations each time for the same pool
    for i in 0 ..< a.data_root.data.len:
      result = cmp(a.data_root.data[i], b.data_root.data[i])
      if result != 0: return)

  # `group_single_attestations`
  var slashing_signature_count = 0'u64
  for attester_slashing in attester_slashings:
    slashing_signature_count +=
      attester_slashing.attestation_1.attesting_indices.lenu64 +
      attester_slashing.attestation_2.attesting_indices.lenu64
  let signature_budget =
    if slashing_signature_count >= MAX_ATTESTATION_SIGNATURES_PER_BLOCK:
      0'u64
    else:
      MAX_ATTESTATION_SIGNATURES_PER_BLOCK - slashing_signature_count
  stats.slashingSignatures = slashing_signature_count.int
  stats.signatureBudget = signature_budget.int

  var
    res: seq[pq.Attestation]
    signature_count = 0'u64
    orbit_signature_count = 0'u64
  for candidate in candidates:
    if signature_count == signature_budget or
        res.lenu64 == MAX_ATTESTATIONS_PQ:
      break
    # The attesters of the lowest indices, as the spec takes them in the
    # order received and this pool has no order of arrival, with at most
    # `MAX_ORBIT_ATTESTATION_SIGNATURES_PER_BLOCK` of the orbit
    let epoch = candidate.data.slot.epoch
    var group: seq[PqSingleAttestation]
    for single in candidate.attesters:
      if signature_count == signature_budget:
        break
      let is_orbit =
        state.has_attesting_set(epoch) and
        state.get_attesting_set(epoch).orbit.binarySearch(
          single.attester_index) >= 0
      if is_orbit:
        if orbit_signature_count == MAX_ORBIT_ATTESTATION_SIGNATURES_PER_BLOCK:
          continue
        inc orbit_signature_count
        inc stats.selectedOrbit
      else:
        inc stats.selectedCore
      group.add single
      inc signature_count
    if group.len == 0:
      continue

    # `compute_attestation_from_group`
    var
      committee_indices: seq[uint64]
      attester_indices: HashSet[uint64]
    for single in group:
      attester_indices.incl single.attester_index
      if single.committee_index notin committee_indices:
        committee_indices.add single.committee_index
    committee_indices.sort()

    var
      attestation = pq.Attestation(data: candidate.data)
      bits: seq[bool]
    for committee_index in committee_indices:
      attestation.committee_bits[committee_index.int] = true
      for _, validator_index in get_beacon_committee(
          state, candidate.data.slot, CommitteeIndex(committee_index), cache):
        bits.add validator_index.uint64 in attester_indices
    attestation.aggregation_bits = gloas.AggregationBits.init(bits.len)
    for i, bit in bits:
      if bit:
        attestation.aggregation_bits.setBit(i)
    for single in group:
      attestation.signature.add single.signature
    res.add attestation

  debug "Attestations for block",
    slot = state.slot, attestations = res.len, signatures = signature_count,
    candidates = candidates.len
  res

proc getAttestationsForBlock*(
    pool: PqAttestationPool, state: pq.BeaconState, cache: var StateCache,
    attester_slashings: openArray[pq.AttesterSlashing]): seq[pq.Attestation] =
  var stats: PqPackingStats
  pool.getAttestationsForBlock(state, cache, attester_slashings, stats)
