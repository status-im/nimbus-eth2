# beacon_chain
# Copyright (c) 2025-2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

import
  # Standard library
  std/sets,
  # Status libraries
  metrics,
  chronicles,
  # Internal
  ../spec/[eth2_merkleization, forks, validator],
  ./[spec_cache, blockchain_dag],
  ../beacon_clock

logScope: topics = "payattpool"

declareCounter payload_attestation_pool_block_packing_secs,
  "Total amount of time pent packing payload attestations"

type
  PayloadAttestationEntry = object
    data: PayloadAttestationData
    messages: Table[uint64, PayloadAttestationMessage]
    aggregated: Opt[PayloadAttestation]

  PayloadAttestationSlot = object
    entries: Table[(Eth2Digest, bool, bool), PayloadAttestationEntry]
    seen: HashSet[uint64]

  PayloadAttestationPool* = object
    dag*: ChainDAGRef
    attestations*: Table[Slot, PayloadAttestationSlot]

func init*(T: type PayloadAttestationPool, dag: ChainDAGRef): T =
  T(dag: dag)

func pruneOldEntries(pool: var PayloadAttestationPool, wallTime: BeaconTime) =
  let current_slot = wallTime.slotOrZero(pool.dag.timeParams)

  # keep only recent slots - since payload attestations
  # are only valid for 1 slot
  var slotsToRemove: seq[Slot]
  for slot in pool.attestations.keys:
    if slot + 2 < current_slot:
      slotsToRemove.add(slot)

  for slot in slotsToRemove:
    pool.attestations.del(slot)

func isSeen*(
    pool: PayloadAttestationPool,
    message: PayloadAttestationMessage | izar.PayloadAttestationMessage
): bool =
  pool.attestations.withValue(message.data.slot, slotState):
    return message.validator_index in slotState.seen
  false

func addPayloadAttestation*(
    pool: var PayloadAttestationPool, message: PayloadAttestationMessage,
    wallTime: BeaconTime): bool =
  let
    slot = message.data.slot
    validator_index = message.validator_index

  pool.pruneOldEntries(wallTime)

  let slotState = addr pool.attestations.mgetOrPut(
    slot, static(default(PayloadAttestationSlot)))

  if slotState[].seen.containsOrIncl(validator_index):
    return false

  let
    key = (message.data.beacon_block_root,
           message.data.payload_present,
           message.data.blob_data_available)
    entry = addr slotState[].entries.mgetOrPut(
      key, PayloadAttestationEntry(data: message.data))
  entry[].messages[validator_index] = message
  entry[].aggregated = Opt.none(PayloadAttestation)

  true

func addPayloadAttestation*(
    pool: var PayloadAttestationPool, message: izar.PayloadAttestationMessage,
    wallTime: BeaconTime): bool =
  pool.pruneOldEntries(wallTime)

  not pool.attestations.mgetOrPut(
    message.data.slot, static(default(PayloadAttestationSlot))).
      seen.containsOrIncl(message.validator_index)

func aggregateMessages(
    pool: PayloadAttestationPool, slot: Slot,
    entry: var PayloadAttestationEntry): Opt[PayloadAttestation] =
  if entry.messages.len == 0:
    return Opt.none(PayloadAttestation)

  doAssert slot.epoch >= pool.dag.cfg.GLOAS_FORK_EPOCH
  let
    blck = pool.dag.getBlockRef(entry.data.beacon_block_root).valueOr:
      return Opt.none(PayloadAttestation)
    epochRef = pool.dag.findEpochRef(blck.bid, slot.epoch).valueOr:
      return Opt.none(PayloadAttestation)
  var
    aggregation_bits: BitArray[int(PTC_SIZE)]
    signatures: seq[CookedSig]
    ptc_index = 0

  for ptc_validator_index in epochRef.get_ptc(slot):
    entry.messages.withValue(uint64 ptc_validator_index, message):
      let cookedSig = message[].signature.load().valueOr:
        continue
      aggregation_bits[ptc_index] = true
      signatures.add(cookedSig)
    ptc_index += 1

  if signatures.len == 0:
    return Opt.none(PayloadAttestation)

  var aggregated_signature = AggregateSignature.init(signatures[0])
  for i in 1..<signatures.len:
    aggregated_signature.aggregate(signatures[i])

  Opt.some(PayloadAttestation(
    aggregation_bits: aggregation_bits,
    data: entry.data,
    signature: (? aggregated_signature.finish()).toValidatorSig()))

func getAggregatedPayloadAttestation*(
    pool: var PayloadAttestationPool, slot: Slot,
    key: (Eth2Digest, bool, bool)): Opt[PayloadAttestation] =
  ## Get aggregated payload attestation for a specific attestation data

  pool.attestations.withValue(slot, slotState):
    slotState[].entries.withValue(key, entry):
      if entry[].aggregated.isNone():
        entry[].aggregated = pool.aggregateMessages(slot, entry[])
      return entry[].aggregated

  Opt.none(PayloadAttestation)

proc getPayloadAttestationsForBlock*(
    pool: var PayloadAttestationPool, target_slot: Slot,
    parent_block_root: Eth2Digest
): seq[PayloadAttestation] =
  ## Get payload attestations to include in a block for a target slot
  if target_slot == 0:
    return @[]

  let attestation_slot = target_slot - 1

  if attestation_slot notin pool.attestations:
    return @[]

  let startPackingTick = Moment.now()

  var
    payload_attestations: seq[PayloadAttestation]
    totalCandidates = 0

  pool.attestations.withValue(attestation_slot, slotState):
    for key, entry in slotState[].entries:
      # https://github.com/ethereum/consensus-specs/blob/v1.7.0-alpha.12/specs/gloas/beacon-chain.md#new-process_payload_attestation
      # process_payload_attestation requires
      # `data.beacon_block_root == state.latest_block_header.parent_root`,
      # so attestations referencing any other block at the same slot would
      # invalidate the block.
      if key[0] != parent_block_root:
        continue
      totalCandidates += 1
      let aggregated =
        pool.getAggregatedPayloadAttestation(attestation_slot, key)
      if aggregated.isSome():
        payload_attestations.add(aggregated.get())
        if payload_attestations.len >= MAX_PAYLOAD_ATTESTATIONS.int:
          break

  let packingDur = Moment.now() - startPackingTick

  debug "Packed payload attestations for block",
    target_slot = target_slot, attestation_slot = attestation_slot,
    packingDur = packingDur, totalCandidates = totalCandidates,
    payload_attestations = payload_attestations.len()

  payload_attestation_pool_block_packing_secs.inc(packingDur.toFloatSeconds())

  payload_attestations

iterator getPayloadAttestations*(
    pool: var PayloadAttestationPool, slot: Opt[Slot]
): PayloadAttestation =
  for poolSlot, slotState in pool.attestations.mpairs:
    if slot.isSome() and poolSlot != slot.get():
      continue
    for key, entry in slotState.entries.mpairs:
      if entry.aggregated.isNone():
        entry.aggregated = pool.aggregateMessages(poolSlot, entry)
      if entry.aggregated.isSome():
        yield entry.aggregated.get()
