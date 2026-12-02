# Copyright (c) 2018-2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

# Helpers and functions pertaining to managing the validator set

import
  std/algorithm,
  ./[crypto, helpers]
from std/sequtils import mapIt
from std/math import `^`
from ./presets import RuntimeConfig
export helpers

const
  SEED_SIZE = sizeof(Eth2Digest)
  ROUND_SIZE = 1
  POSITION_WINDOW_SIZE = 4
  PIVOT_VIEW_SIZE = SEED_SIZE + ROUND_SIZE
  TOTAL_SIZE = PIVOT_VIEW_SIZE + POSITION_WINDOW_SIZE

# https://github.com/ethereum/consensus-specs/blob/v1.4.0-beta.6/specs/phase0/beacon-chain.md#compute_shuffled_index
# https://github.com/ethereum/consensus-specs/blob/v1.5.0-alpha.8/specs/phase0/beacon-chain.md#compute_committee
# Port of https://github.com/protolambda/zrnt/blob/v0.14.0/eth2/beacon/shuffle.go
func shuffle_list*(input: var seq[ValidatorIndex], seed: Eth2Digest) =
  let list_size = input.lenu64

  if list_size <= 1: return

  var buf {.noinit.}: array[TOTAL_SIZE, byte]

  # Seed is always the first 32 bytes of the hash input, we never have to change
  # this part of the buffer.
  buf[0..<32] = seed.data

  # The original code includes a direction flag, but only the reverse direction
  # is used in eth2, so we simplify it here
  for r in 0'u8..<SHUFFLE_ROUND_COUNT.uint8:
    # spec: pivot = bytes_to_int(hash(seed + int_to_bytes1(round))[0:8]) % list_size
    # This is the "int_to_bytes1(round)", appended to the seed.
    buf[SEED_SIZE] = (SHUFFLE_ROUND_COUNT.uint8 - r - 1)

    # Seed is already in place, now just hash the correct part of the buffer,
    # and take a uint64 from it, and modulo it to get a pivot within range.
    let
      pivotDigest = eth2digest(buf.toOpenArray(0, PIVOT_VIEW_SIZE - 1))
      pivot = bytes_to_uint64(pivotDigest.data.toOpenArray(0, 7)) mod list_size

    # Split up the for-loop in two:
    #  1. Handle the part from 0 (incl) to pivot (incl). This is mirrored around
    #     (pivot / 2)
    #  2. Handle the part from pivot (excl) to N (excl). This is mirrored around
    #     ((pivot / 2) + (size/2))
    # The pivot defines a split in the array, with each of the splits mirroring
    # their data within the split.
    # Print out some example even/odd sized index lists, with some even/odd pivots,
    # and you can deduce how the mirroring works exactly.
    # Note that the mirror is strict enough to not consider swapping the index
    # @mirror with itself.
    # Since we are iterating through the "positions" in order, we can just
    # repeat the hash every 256th position.
    # No need to pre-compute every possible hash for efficiency like in the
    # example code.
    # We only need it consecutively (we are going through each in reverse order
    # however, but same thing)

    # spec: source = hash(seed + int_to_bytes1(round) + int_to_bytes4(position // 256))
    # - seed is still in 0:32 (excl., 32 bytes)
    # - round number is still in 32
    # - mix in the position for randomness, except the last byte of it,
    #     which will be used later to select a bit from the resulting hash.
    # We start from the pivot position, and work back to the mirror position
    # (of the part left to the pivot).
    # This makes us process each pear exactly once (instead of unnecessarily
    # twice, like in the spec)
    buf[33..<37] = uint_to_bytes(uint32(pivot shr 8))

    var
      mirror = (pivot + 1) shr 1
      source = eth2digest(buf)
      byteV = source.data[(pivot and 0xff) shr 3]
      i = 0'u64
      j = pivot

    template shuffle =
      while i < mirror:
        # The pair is i,j. With j being the bigger of the two, hence the "position" identifier of the pair.
        # Every 256th bit (aligned to j).
        if (j and 0xff) == 0xff:
          # just overwrite the last part of the buffer, reuse the start (seed, round)
          buf[33..<37] = uint_to_bytes(uint32(j shr 8))
          source = eth2digest(buf)

        # Same trick with byte retrieval. Only every 8th.
        if (j and 0x07) == 0x7:
          byteV = source.data[(j and 0xff'u64) shr 3]

        let
          bitV = (byteV shr (j and 0x7)) and 0x1

        if bitV == 1:
          swap(input[i], input[j])

        i.inc
        j.dec

    shuffle

    # Now repeat, but for the part after the pivot.
    mirror = (pivot + list_size + 1) shr 1
    let lend = list_size - 1
    # Again, seed and round input is in place, just update the position.
    # We start at the end, and work back to the mirror point.
    # This makes us process each pear exactly once (instead of unnecessarily twice, like in the spec)
    buf[33..<37] = uint_to_bytes(uint32(lend shr 8))

    source = eth2digest(buf)
    byteV = source.data[(lend and 0xff) shr 3]
    i = pivot + 1'u64
    j = lend

    shuffle

func get_shuffled_active_validator_indices*(
    state: ForkyBeaconState, epoch: Epoch,
    mix: Eth2Digest): seq[ValidatorIndex] =
  # Non-spec function, to cache a data structure from which one can cheaply
  # compute both get_active_validator_indexes() and get_beacon_committee().
  var active_validator_indices = get_active_validator_indices(state, epoch)
  let seed = get_seed(epoch, DOMAIN_BEACON_ATTESTER, mix)
  shuffle_list(active_validator_indices, seed)
  active_validator_indices

func get_shuffled_active_validator_indices*(
    state: ForkyBeaconState, epoch: Epoch): seq[ValidatorIndex] =
  # Non-spec function, to cache a data structure from which one can cheaply
  # compute both get_active_validator_indexes() and get_beacon_committee().
  var active_validator_indices = get_active_validator_indices(state, epoch)
  let seed = get_seed(state, epoch, DOMAIN_BEACON_ATTESTER)
  shuffle_list(active_validator_indices, seed)
  active_validator_indices

func get_shuffled_active_validator_indices*(
    cache: var StateCache, state: ForkyBeaconState, epoch: Epoch):
    var seq[ValidatorIndex] =
  # `cache` comes first because of nim's borrowing rules for the `var` return -
  # the `var` returns avoids copying the validator set.
  cache.shuffled_active_validator_indices.withValue(epoch, validator_indices) do:
    return validator_indices[]
  do:
    let indices = get_shuffled_active_validator_indices(state, epoch)
    return cache.shuffled_active_validator_indices.mgetOrPut(epoch, indices)

func get_shuffled_active_validator_indices*(
    cache: var StateCache, state: ForkedHashedBeaconState, epoch: Epoch):
    seq[ValidatorIndex] =
  withState(state):
    cache.get_shuffled_active_validator_indices(forkyState.data, epoch)

# https://github.com/ethereum/consensus-specs/blob/v1.6.0-alpha.0/specs/phase0/beacon-chain.md#get_active_validator_indices
func count_active_validators*(state: ForkyBeaconState,
                              epoch: Epoch,
                              cache: var StateCache): uint64 =
  cache.get_shuffled_active_validator_indices(state, epoch).lenu64

# https://github.com/ethereum/consensus-specs/blob/v1.6.0-alpha.0/specs/phase0/beacon-chain.md#get_committee_count_per_slot
func get_committee_count_per_slot*(num_active_validators: uint64): uint64 =
  clamp(
    num_active_validators div SLOTS_PER_EPOCH div TARGET_COMMITTEE_SIZE,
    1'u64, MAX_COMMITTEES_PER_SLOT)

const
  X_COMMITTEE_COUNT_STAGE_EPOCHS = 8'u64
    ## Epochs for which an entry of `X_COMMITTEE_COUNTS` is held
  X_MAX_COMMITTEE_COUNT_STAGES = 8
    ## More than the distinct powers of two up to `MAX_COMMITTEES_PER_SLOT_PQ`

var
  xMaxCommitteeCountPerSlot = MAX_COMMITTEES_PER_SLOT_PQ
    ## `X_MAX_COMMITTEE_COUNT_PER_SLOT` of the network of this process. The
    ## config value is temporary and only for testing, and the committee count
    ## is asked for where no config is at hand: it is set once, when the config
    ## of the network is loaded, and read from then on.
  xCommitteeCounts: array[X_MAX_COMMITTEE_COUNT_STAGES, uint64]
  xCommitteeCountsLen = 0
    ## `X_COMMITTEE_COUNTS` of the network of this process, set and read in
    ## the same way.

static: doAssert MAX_COMMITTEES_PER_SLOT_PQ < 1 shl X_MAX_COMMITTEE_COUNT_STAGES

proc setXMaxCommitteeCountPerSlot*(cfg: RuntimeConfig) =
  ## Use the `X_MAX_COMMITTEE_COUNT_PER_SLOT` and the `X_COMMITTEE_COUNTS` of
  ## ``cfg`` from here on.
  {.cast(gcsafe).}:
    xMaxCommitteeCountPerSlot = clamp(
      cfg.X_MAX_COMMITTEE_COUNT_PER_SLOT, 1'u64, MAX_COMMITTEES_PER_SLOT_PQ)
    # Reading the config has checked that the entries are distinct powers of
    # two within the cap, so that they fit
    xCommitteeCountsLen =
      min(cfg.X_COMMITTEE_COUNTS.len, X_MAX_COMMITTEE_COUNT_STAGES)
    for i in 0 ..< xCommitteeCountsLen:
      xCommitteeCounts[i] = cfg.X_COMMITTEE_COUNTS[i]

# https://github.com/ethereum/consensus-specs/blob/66f143ec87da07452e3059b0954584014043125e/specs/_features/pq/beacon-chain.md#experimental-committee-rotation
func check_x_committee_counts*(
    cfg: RuntimeConfig, genesis_active_validators: uint64):
    Result[void, string] =
  ## Check that a genesis with ``genesis_active_validators`` active validators
  ## can run every stage of `X_COMMITTEE_COUNTS`.
  if cfg.X_COMMITTEE_COUNTS.len == 0:
    return ok()
  if cfg.PQ_FORK_EPOCH != GENESIS_EPOCH:
    return err("X_COMMITTEE_COUNTS needs the PQ fork at genesis")
  let
    n = genesis_active_validators
    max_count = max(1'u64, min(
      cfg.X_MAX_COMMITTEE_COUNT_PER_SLOT,
      n div SLOTS_PER_EPOCH div TARGET_COMMITTEE_SIZE))
  for count in cfg.X_COMMITTEE_COUNTS:
    if count == 0 or (count and (count - 1)) != 0:
      return err("X_COMMITTEE_COUNTS entries must be powers of two")
    if count > max_count:
      return err(
        "X_COMMITTEE_COUNTS entry " & $count & " exceeds the " & $max_count &
        " committees that " & $n & " validators allow")
    if n < SLOTS_PER_EPOCH * count:
      return err(
        "X_COMMITTEE_COUNTS entry " & $count & " needs at least " &
        $(SLOTS_PER_EPOCH * count) & " validators")
    let committee_size =
      (n + SLOTS_PER_EPOCH * count - 1) div (SLOTS_PER_EPOCH * count)
    if committee_size > MAX_VALIDATORS_PER_COMMITTEE:
      return err(
        "X_COMMITTEE_COUNTS entry " & $count & " gives committees of " &
        $committee_size & " validators, more than " &
        $MAX_VALIDATORS_PER_COMMITTEE)
  ok()

# https://github.com/ethereum/consensus-specs/blob/66f143ec87da07452e3059b0954584014043125e/specs/_features/pq/beacon-chain.md#modified-get_committee_count_per_slot
func committeeCountPerSlotPq*(
    num_active_validators: uint64, epoch: Epoch): uint64 =
  ## The committee count of ``epoch``: the entry of its rotation stage when
  ## `X_COMMITTEE_COUNTS` is set, and else the one the validator count gives.
  {.cast(noSideEffect), cast(gcsafe).}:
    if xCommitteeCountsLen > 0:
      let stage =
        (epoch.uint64 div X_COMMITTEE_COUNT_STAGE_EPOCHS) mod
          xCommitteeCountsLen.uint64
      return xCommitteeCounts[stage]
    clamp(
      num_active_validators div SLOTS_PER_EPOCH div TARGET_COMMITTEE_SIZE,
      1'u64, xMaxCommitteeCountPerSlot)

func get_committee_count_per_slot*(
    consensusFork: ConsensusFork, num_active_validators: uint64,
    epoch: Epoch): uint64 =
  if consensusFork == ConsensusFork.Pq:
    committeeCountPerSlotPq(num_active_validators, epoch)
  else:
    get_committee_count_per_slot(num_active_validators)

func get_committee_count_per_slot*(state: ForkyBeaconState,
                                   epoch: Epoch,
                                   cache: var StateCache): uint64 =
  ## Return the number of committees at ``slot``.
  let
    active_validator_count = count_active_validators(state, epoch, cache)
  when typeof(state).kind == ConsensusFork.Pq:
    committeeCountPerSlotPq(active_validator_count, epoch)
  else:
    get_committee_count_per_slot(active_validator_count)

func get_committee_count_per_slot*(state: ForkedHashedBeaconState,
                                   epoch: Epoch,
                                   cache: var StateCache): uint64 =
  withState(state):
    get_committee_count_per_slot(forkyState.data, epoch, cache)

iterator get_committee_indices*(committee_count_per_slot: uint64): CommitteeIndex =
  for idx in 0'u64..<min(committee_count_per_slot, MAX_COMMITTEES_PER_SLOT):
    let committee_index = CommitteeIndex.init(idx).expect("value clamped")
    yield committee_index

# https://github.com/ethereum/consensus-specs/blob/v1.6.0-alpha.0/specs/phase0/beacon-chain.md#compute_committee
func compute_committee_slice*(
    active_validators, index, count: uint64): Slice[int] =
  doAssert active_validators <= ValidatorIndex.high.uint64

  if index < count:
    let
      start = (active_validators * index) div count
      endIdx = (active_validators * (index + 1)) div count

    start.int..(endIdx.int - 1)
  else:
    0 .. -1

iterator compute_committee*(shuffled_indices: seq[ValidatorIndex],
    index: uint64, count: uint64): (int, ValidatorIndex) =
  let
    slice = compute_committee_slice(shuffled_indices.lenu64, index, count)
  var idx = 0
  for i in slice:
    yield (idx, shuffled_indices[i])
    idx += 1

func compute_committee*(shuffled_indices: seq[ValidatorIndex],
    index: uint64, count: uint64): seq[ValidatorIndex] =
  ## Return the committee corresponding to ``indices``, ``seed``, ``index``,
  ## and committee ``count``.
  ## In this version, we pass in the shuffled indices meaning we no longer need
  ## the seed.
  let
    slice = compute_committee_slice(shuffled_indices.lenu64, index, count)

  # In spec, this calls get_shuffled_index() every time, but that's wasteful
  # Here, get_beacon_committee() gets the shuffled version.
  shuffled_indices[slice]

func compute_committee_len*(
    active_validators, index, count: uint64): uint64 =
  ## Return the committee corresponding to ``indices``, ``seed``, ``index``,
  ## and committee ``count``.

  let
    slice = compute_committee_slice(active_validators, index, count)

  (slice.b - slice.a + 1).uint64

# https://github.com/ethereum/consensus-specs/blob/v1.5.0-alpha.8/specs/phase0/beacon-chain.md#get_beacon_committee
iterator get_beacon_committee*(
    state: ForkyBeaconState, slot: Slot, index: CommitteeIndex,
    cache: var StateCache): (int, ValidatorIndex) =
  ## Return the beacon committee at ``slot`` for ``index``.
  let
    epoch = epoch(slot)
    committees_per_slot = get_committee_count_per_slot(state, epoch, cache)
  for index_in_committee, idx in compute_committee(
    cache.get_shuffled_active_validator_indices(state, epoch),
    (slot mod SLOTS_PER_EPOCH) * committees_per_slot +
      index.uint64,
    committees_per_slot * SLOTS_PER_EPOCH
  ): yield (index_in_committee, idx)

func get_beacon_committee*(
    state: ForkyBeaconState, slot: Slot, index: CommitteeIndex,
    cache: var StateCache): seq[ValidatorIndex] =
  ## Return the beacon committee at ``slot`` for ``index``.
  let
    epoch = epoch(slot)
    committees_per_slot = get_committee_count_per_slot(state, epoch, cache)
  compute_committee(
    cache.get_shuffled_active_validator_indices(state, epoch),
    (slot mod SLOTS_PER_EPOCH) * committees_per_slot +
      index.uint64,
    committees_per_slot * SLOTS_PER_EPOCH
  )

func get_beacon_committee*(
    state: ForkedHashedBeaconState, slot: Slot, index: CommitteeIndex,
    cache: var StateCache): seq[ValidatorIndex] =
  # This one is used by tests/, ncli/, and a couple of places in RPC
  # TODO use the iterator version alone, to remove the risk of using
  # diverging get_beacon_committee() in tests and beacon_chain/ by a
  # wrapper approach (e.g., toSeq). This is a perf tradeoff for test
  # correctness/consistency.
  withState(state):
    get_beacon_committee(forkyState.data, slot, index, cache)

# https://github.com/ethereum/consensus-specs/blob/v1.4.0-beta.6/specs/phase0/beacon-chain.md#get_beacon_committee
func get_beacon_committee_len*(
    state: ForkyBeaconState, slot: Slot, index: CommitteeIndex,
    cache: var StateCache): uint64 =
  ## Return the number of members in the beacon committee at ``slot``
  ## for ``index``.
  let
    epoch = epoch(slot)
    committees_per_slot = get_committee_count_per_slot(state, epoch, cache)

  compute_committee_len(
    count_active_validators(state, epoch, cache),
    (slot mod SLOTS_PER_EPOCH) * committees_per_slot +
      index.uint64,
    committees_per_slot * SLOTS_PER_EPOCH
  )

func get_beacon_committee_len*(
    state: ForkedHashedBeaconState, slot: Slot, index: CommitteeIndex,
    cache: var StateCache): uint64 =
  # This one is used by tests
  withState(state):
    get_beacon_committee_len(forkyState.data, slot, index, cache)

# https://github.com/ethereum/consensus-specs/blob/v1.6.0-alpha.0/specs/phase0/beacon-chain.md#compute_shuffled_index
template compute_shuffled_index_aux(
    index: uint64, index_count: uint64, seed: Eth2Digest, iter: untyped):
    uint64 =
  ## Return the shuffled index corresponding to ``seed`` (and ``index_count``).
  doAssert index < index_count

  var
    source_buffer {.noinit.}: array[(32+1+4), byte]
    cur_idx_permuted = index

  source_buffer[0..31] = seed.data

  # Swap or not (https://link.springer.com/content/pdf/10.1007%2F978-3-642-32009-5_1.pdf)
  # See the 'generalized domain' algorithm on page 3
  for current_round in iter:
    source_buffer[32] = current_round

    let
      # If using multiple indices, can amortize this
      pivot =
        bytes_to_uint64(eth2digest(source_buffer.toOpenArray(0, 32)).data.toOpenArray(0, 7)) mod
          index_count

      flip = ((index_count + pivot) - cur_idx_permuted) mod index_count
      position = max(cur_idx_permuted, flip)
    source_buffer[33..36] = uint_to_bytes(uint32(position shr 8))
    let
      source = eth2digest(source_buffer).data
      byte_value = source[(position mod 256) shr 3]
      bit = (byte_value shr (position mod 8)) mod 2

    cur_idx_permuted = if bit != 0: flip else: cur_idx_permuted

  cur_idx_permuted

func compute_shuffled_index*(
    index: uint64, index_count: uint64, seed: Eth2Digest): uint64 =
  ## Return the shuffled index corresponding to ``seed`` (and ``index_count``).
  compute_shuffled_index_aux(index, index_count, seed) do:
    0'u8 ..< SHUFFLE_ROUND_COUNT.uint8

func compute_inverted_shuffled_index*(
    index: uint64, index_count: uint64, seed: Eth2Digest): uint64 =
  ## Return the inverse of the shuffled index corresponding to ``seed`` (and
  ## ``index_count``).
  compute_shuffled_index_aux(index, index_count, seed) do:
    countdown(SHUFFLE_ROUND_COUNT.uint8 - 1, 0'u8, 1)

# https://github.com/ethereum/consensus-specs/blob/v1.4.0-beta.6/specs/phase0/beacon-chain.md#compute_proposer_index
template compute_proposer_index(
    state: phase0.BeaconState | altair.BeaconState | bellatrix.BeaconState |
           capella.BeaconState | deneb.BeaconState,
    indices: openArray[ValidatorIndex], seed: Eth2Digest,
    unshuffleTransform: untyped): Opt[ValidatorIndex] =
  ## Return from ``indices`` a random index sampled by effective balance.
  const MAX_RANDOM_BYTE = 255

  if len(indices) == 0:
    Opt.none(ValidatorIndex)
  else:
    let seq_len {.inject.} = indices.lenu64

    var
      i = 0'u64
      buffer: array[32+8, byte]
      res: Opt[ValidatorIndex]
    buffer[0..31] = seed.data
    while true:
      buffer[32..39] = uint_to_bytes(i div 32)
      let
        shuffled_index {.inject.} =
          compute_shuffled_index(i mod seq_len, seq_len, seed)
        candidate_index = indices[unshuffleTransform]
        random_byte = (eth2digest(buffer).data)[i mod 32]
        effective_balance = state.validators[candidate_index].effective_balance
      const max_effective_balance =
        when typeof(state).kind >= ConsensusFork.Electra:
          MAX_EFFECTIVE_BALANCE_ELECTRA.Gwei  # [Modified in Electra:EIP7251]
        else:
          MAX_EFFECTIVE_BALANCE.Gwei
      if effective_balance * MAX_RANDOM_BYTE >=
          max_effective_balance * random_byte:
        res = Opt.some(candidate_index)
        break
      i += 1

    doAssert res.isSome
    res

# https://github.com/ethereum/consensus-specs/blob/v1.5.0-beta.4/specs/electra/beacon-chain.md#modified-compute_proposer_index
template compute_proposer_index(
    state: electra.BeaconState | fulu.BeaconState | gloas.BeaconState |
           pq.BeaconState | heze.BeaconState | izar.BeaconState,
    indices: openArray[ValidatorIndex], seed: Eth2Digest,
    unshuffleTransform: untyped): Opt[ValidatorIndex] =
  ## Return from ``indices`` a random index sampled by effective balance.
  const MAX_RANDOM_VALUE = 65536 - 1  # [Modified in Electra]

  if len(indices) == 0:
    Opt.none(ValidatorIndex)
  else:
    let seq_len {.inject.} = indices.lenu64

    var
      i = 0'u64
      buffer: array[32+8, byte]
      rv_buf: array[8, byte]
      res: Opt[ValidatorIndex]
    buffer[0..31] = seed.data
    while true:
      buffer[32..39] = uint_to_bytes(i div 16)  # [Modified in Electra]
      let
        shuffled_index {.inject.} =
          compute_shuffled_index(i mod seq_len, seq_len, seed)
        candidate_index = indices[unshuffleTransform]
        random_bytes = eth2digest(buffer).data
        offset = (i mod 16) * 2
        effective_balance = state.validators[candidate_index].effective_balance
      rv_buf[0 .. 1] = random_bytes.toOpenArray(offset, offset + 1)
      let  random_value = bytes_to_uint64(rv_buf)
      const max_effective_balance =
        when typeof(state).kind >= ConsensusFork.Electra:
          MAX_EFFECTIVE_BALANCE_ELECTRA.Gwei  # [Modified in Electra:EIP7251]
        else:
          MAX_EFFECTIVE_BALANCE.Gwei
      if effective_balance * MAX_RANDOM_VALUE >=
          max_effective_balance * random_value:
        res = Opt.some(candidate_index)
        break
      i += 1

    doAssert res.isSome
    res

func compute_proposer_index(state: ForkyBeaconState,
    indices: openArray[ValidatorIndex], seed: Eth2Digest):
    Opt[ValidatorIndex] =
  ## Return from ``indices`` a random index sampled by effective balance.
  compute_proposer_index(state, indices, seed, shuffled_index)

# https://github.com/ethereum/consensus-specs/blob/v1.6.0-alpha.2/specs/fulu/beacon-chain.md#new-compute_proposer_indices
func compute_proposer_indices*(
    state: ForkyBeaconState,
    epoch: Epoch, seed: Eth2Digest,
    indices: seq[ValidatorIndex]
): seq[Opt[ValidatorIndex]] =
  var proposerIndices: seq[Opt[ValidatorIndex]]

  for epochSlot in epoch.slots():
    var buffer: array[32 + 8, byte]
    buffer[0..31] = seed.data
    buffer[32..39] = uint_to_bytes(epochSlot.asUInt64)

    let slotSeed = eth2digest(buffer)  # Concatenate manually using buffer
    let proposerIndex = compute_proposer_index(state, indices, slotSeed)
    proposerIndices.add(proposerIndex)

  proposerIndices

# https://github.com/ethereum/consensus-specs/blob/v1.7.0-alpha.12/specs/gloas/beacon-chain.md#new-compute_balance_weighted_selection
iterator compute_balance_weighted_selection*(
    state: gloas.BeaconState | pq.BeaconState | heze.BeaconState | izar.BeaconState,
    indices: seq[ValidatorIndex], seed: Eth2Digest, size: uint64,
    shuffle_indices: bool): ValidatorIndex =
  ## Return ``size`` indices sampled by effective balance, using ``indices``
  ## as candidates. If ``shuffle_indices`` is ``True``, candidate indices
  ## are themselves sampled from ``indices`` by shuffling it, otherwise
  ## ``indices`` is traversed in order.
  const MAX_RANDOM_VALUE = (2^16 - 1).uint64
  let total = indices.lenu64
  doAssert total > 0
  template effective_balances(idx: uint64): uint64 =
    uint64(state.validators[indices[idx]].effective_balance)

  var
    i = 0'u64
    count = 0'u64
    random_bytes: array[32, byte]
    hash_buf {.noinit.}: array[40, byte]
    rv_buf: array[8, byte]
  hash_buf[0..31] = seed.data
  while count < size:
    let offset = (i mod 16) * 2
    if offset == 0:
      hash_buf[32..39] = uint_to_bytes(i div 16)
      random_bytes = eth2digest(hash_buf).data
    var next_index = i mod total
    if shuffle_indices:
      next_index = compute_shuffled_index(next_index, total, seed)

    rv_buf[0..1] = random_bytes.toOpenArray(offset, offset + 1)
    let
      weight = effective_balances(next_index) * MAX_RANDOM_VALUE
      random_value = bytes_to_uint64(rv_buf)
      threshold = MAX_EFFECTIVE_BALANCE_ELECTRA * random_value

    if weight >= threshold:
      yield indices[next_index]
      inc count
    inc i

# https://github.com/ethereum/consensus-specs/blob/v1.6.0-alpha.6/specs/gloas/beacon-chain.md#modified-compute_proposer_indices
func compute_proposer_indices*(
    state: gloas.BeaconState | pq.BeaconState | heze.BeaconState | izar.BeaconState,
    epoch: Epoch, seed: Eth2Digest,
    indices: seq[ValidatorIndex]
): seq[ValidatorIndex] =
  ## Return the proposer indices for the given ``epoch`` using balance-weighted selection.
  var proposer_indices: seq[ValidatorIndex]

  for epochSlot in epoch.slots():
    var buffer: array[32 + 8, byte]
    buffer[0..31] = seed.data
    buffer[32..39] = uint_to_bytes(epochSlot.asUInt64)
    let slotSeed = eth2digest(buffer)

    for proposer in compute_balance_weighted_selection(
        state, indices, slotSeed, size=1, shuffle_indices=true):
      proposer_indices.add(proposer)
      break

  proposer_indices

# https://github.com/ethereum/consensus-specs/blob/v1.6.0-alpha.0/specs/phase0/beacon-chain.md#get_beacon_proposer_index
func get_beacon_proposer_index*(
    state: ForkyBeaconState, cache: var StateCache, slot: Slot):
    Opt[ValidatorIndex] =
  let epoch = get_current_epoch(state)
  if slot.epoch() != epoch:
    # compute_proposer_index depends on `effective_balance`, therefore the
    # beacon proposer index can only be computed for the "current" epoch:
    # https://github.com/ethereum/consensus-specs/pull/772#issuecomment-475574357
    return Opt.none(ValidatorIndex)
  when typeof(state).kind >= ConsensusFork.Fulu:
    let pi = Opt.some(ValidatorIndex item(state.proposer_lookahead, slot mod SLOTS_PER_EPOCH))
    cache.beacon_proposer_indices[slot] = pi
    return pi
  else:
    cache.beacon_proposer_indices.withValue(slot, proposer) do:
      return proposer[]
    do:
      ## Return the beacon proposer index at the current slot.
      var buffer: array[32 + 8, byte]
      buffer[0..31] = get_seed(state, epoch, DOMAIN_BEACON_PROPOSER).data
      # There's exactly one beacon proposer per slot - the same validator may
      # however propose several times in the same epoch (however unlikely)
      let indices = get_active_validator_indices(state, epoch)
      var res: Opt[ValidatorIndex]
      for epoch_slot in epoch.slots():
        buffer[32..39] = uint_to_bytes(epoch_slot.asUInt64)
        let seed = eth2digest(buffer)
        let pi = compute_proposer_index(state, indices, seed)
        if epoch_slot == slot:
          res = pi
        cache.beacon_proposer_indices[epoch_slot] = pi
      return res

# https://github.com/ethereum/consensus-specs/blob/v1.6.0-alpha.2/specs/fulu/beacon-chain.md#new-get_beacon_proposer_indices
# https://github.com/ethereum/consensus-specs/blob/v1.7.0-alpha.12/specs/gloas/beacon-chain.md#modified-get_beacon_proposer_indices
func get_beacon_proposer_indices*(
    state: electra.BeaconState | fulu.BeaconState | gloas.BeaconState |
           pq.BeaconState | heze.BeaconState | izar.BeaconState,
    epoch: Epoch): seq[Opt[ValidatorIndex]] =
  ## Return the proposer indices for the given `epoch`.
  let seed = get_seed(state, epoch, DOMAIN_BEACON_PROPOSER)

  when typeof(state).kind >= ConsensusFork.Gloas:
    # [Modified in Gloas:EIP8045] Build the active-and-unslashed candidate
    # set in a single pass, avoiding a second copy of the active indices.
    var indices = newSeqOfCap[ValidatorIndex](state.validators.len)
    for vidx in get_active_validator_indices(state, epoch):
      if not state.validators[vidx].slashed:
        indices.add vidx
    let proposers = compute_proposer_indices(state, epoch, seed, indices)
    proposers.mapIt(Opt.some(it))
  else:
    let indices = get_active_validator_indices(state, epoch)
    compute_proposer_indices(state, epoch, seed, indices)

# https://github.com/ethereum/consensus-specs/blob/v1.6.0-alpha.0/specs/phase0/beacon-chain.md#get_beacon_proposer_index
func get_beacon_proposer_indices*(
    state: ForkyBeaconState, shuffled_indices: openArray[ValidatorIndex], epoch: Epoch):
    seq[Opt[ValidatorIndex]] =
  ## Return the beacon proposer indices at the current epoch, using shuffled
  ## rather than sorted active validator indices.
  when typeof(state).kind < ConsensusFork.Fulu:
    var
      buffer {.noinit.}: array[32 + 8, byte]
      res: seq[Opt[ValidatorIndex]]

    buffer[0..31] = get_seed(state, epoch, DOMAIN_BEACON_PROPOSER).data
    let epoch_shuffle_seed = get_seed(state, epoch, DOMAIN_BEACON_ATTESTER)

    for epoch_slot in epoch.slots():
      buffer[32..39] = uint_to_bytes(epoch_slot.asUInt64)
      res.add (
        compute_proposer_index(state, shuffled_indices, eth2digest(buffer)) do:
          compute_inverted_shuffled_index(
            shuffled_index, seq_len, epoch_shuffle_seed))

    res
  else:
    # Not using shuffled indices here is not a bug,
    # as the method of computing proposer in the below
    # function does not require shuffled indices post Fulu
    get_beacon_proposer_indices(state, epoch)

# https://github.com/ethereum/consensus-specs/blob/v1.7.0-alpha.12/specs/gloas/validator.md#broadcasting-signedproposerpreferences
# The signature of this function diverges from the spec to avoid
# passing the full beacon state through an inline iterator which
# triggers stack-materialization of the enclosing case object.
# https://github.com/nim-lang/Nim/issues/25287
# https://github.com/nim-lang/Nim/issues/25694
iterator get_upcoming_proposal_slots*(
    proposer_lookahead:
      HashArray[Limit((MIN_SEED_LOOKAHEAD + 1) * SLOTS_PER_EPOCH), uint64],
    current_epoch: Epoch,
    state_slot: Slot,
    validator_index: uint64): Slot =
  ## Get the future slots within the proposer lookahead for which
  ## ``validator_index`` is proposing.
  const total_slots = (MIN_SEED_LOOKAHEAD + 1) * SLOTS_PER_EPOCH
  for offset in 0'u64 ..< total_slots:
    if proposer_lookahead.item(offset) == validator_index:
      let
        epoch_offset = offset div SLOTS_PER_EPOCH
        slot_in_epoch = offset mod SLOTS_PER_EPOCH
        slot = (current_epoch + epoch_offset).start_slot +
          slot_in_epoch
      if slot > state_slot:
        yield slot

func initialize_proposer_lookahead*(state: electra.BeaconState,
                                    cache: var StateCache):
                                    HashArray[Limit ((MIN_SEED_LOOKAHEAD + 1) * SLOTS_PER_EPOCH), uint64] =
  let current_epoch = state.slot.epoch()
  var lookahead: HashArray[Limit ((MIN_SEED_LOOKAHEAD + 1) * SLOTS_PER_EPOCH), uint64]

  for i in 0 ..< (MIN_SEED_LOOKAHEAD + 1):
    let
      epoch_i   = current_epoch + i
      proposers =
        get_beacon_proposer_indices(state, epoch_i)

    for j in 0 ..< SLOTS_PER_EPOCH:
      if proposers[j].isSome():
        mitem(lookahead, i * SLOTS_PER_EPOCH + j) = proposers[j].get.uint64

  lookahead

# https://github.com/ethereum/consensus-specs/blob/v1.4.0-beta.6/specs/phase0/beacon-chain.md#get_beacon_proposer_index
func get_beacon_proposer_index*(state: ForkyBeaconState, cache: var StateCache):
    Opt[ValidatorIndex] =
  ## Return the beacon proposer index at the current slot.
  get_beacon_proposer_index(state, cache, state.slot)

func get_beacon_proposer_index*(state: ForkedHashedBeaconState,
                                cache: var StateCache, slot: Slot):
                                Opt[ValidatorIndex] =
  withState(state):
    get_beacon_proposer_index(forkyState.data, cache, slot)

# https://github.com/ethereum/consensus-specs/blob/v1.4.0/specs/phase0/validator.md#aggregation-selection
func is_aggregator*(committee_len: uint64, slot_signature: ValidatorSig): bool =
  let modulo = max(1'u64, committee_len div TARGET_AGGREGATORS_PER_COMMITTEE)
  bytes_to_uint64(eth2digest(
    slot_signature.toRaw()).data.toOpenArray(0, 7)) mod modulo == 0

# https://github.com/ethereum/builder-specs/blob/v0.4.0/specs/bellatrix/validator.md#liveness-failsafe
func livenessFailsafeInEffect*(
    block_roots: array[Limit SLOTS_PER_HISTORICAL_ROOT, Eth2Digest],
    slot: Slot): bool =
  const
    MAX_MISSING_CONTIGUOUS = 3
    MAX_MISSING_WINDOW = 5

  static: doAssert MAX_MISSING_WINDOW > MAX_MISSING_CONTIGUOUS
  if slot <= MAX_MISSING_CONTIGUOUS:
    # Cannot ever trigger and allows a bit of safe arithmetic. Furthermore
    # there's notionally always a genesis block, which pushes the earliest
    # possible failure out an additional slot.
    return false

  # Using this slightly convoluted construction to handle wraparound better;
  # baseIndex + faultInspectionWindow can overflow array but only exactly by
  # the required amount. Furthermore, go back one more slot to address using
  # that it looks ahead rather than looks back and whether a block's missing
  # requires seeing the previous block_root.
  let
    faultInspectionWindow = min(distinctBase(slot) - 1, SLOTS_PER_EPOCH)
    baseIndex = (slot + SLOTS_PER_HISTORICAL_ROOT - faultInspectionWindow) mod
      SLOTS_PER_HISTORICAL_ROOT
    endIndex = baseIndex + faultInspectionWindow - 1

  doAssert endIndex mod SLOTS_PER_HISTORICAL_ROOT ==
    (slot - 1) mod SLOTS_PER_HISTORICAL_ROOT

  var
    totalMissing = 0
    streakLen = 0
    maxStreakLen = 0

  for i in baseIndex .. endIndex:
    # This look-forward means checking slot i for being missing uses i - 1
    if  block_roots[(i mod SLOTS_PER_HISTORICAL_ROOT).int] ==
        block_roots[((i + 1) mod SLOTS_PER_HISTORICAL_ROOT).int]:
      totalMissing += 1
      if totalMissing > MAX_MISSING_WINDOW:
        return true

      streakLen += 1
      if streakLen > maxStreakLen:
        maxStreakLen = streakLen
        if maxStreakLen > MAX_MISSING_CONTIGUOUS:
          return true
    else:
      streakLen = 0

  false

func isExcludedTestnet*(cfg: RuntimeConfig): bool =
  ## Ensure that builder API testing can still occur in certain circumstances.
  cfg.DEPOSIT_CHAIN_ID == cfg.DEPOSIT_NETWORK_ID and cfg.DEPOSIT_CHAIN_ID == 560048'u64
    # Hoodi

func payloadFailSafeInEffect*(
    cfg: RuntimeConfig,
    execution_payload_availability: BitArray[int(SLOTS_PER_HISTORICAL_ROOT)],
    block_roots: array[Limit SLOTS_PER_HISTORICAL_ROOT, Eth2Digest],
    slot: Slot): bool =
  ## Gloas counterpart to `livenessFailsafeInEffect`. A withheld
  ## payload costs a payload rather than a block
  if cfg.isExcludedTestnet:
    return false

  const
    MAX_MISSING_CONTIGUOUS = 3
    MAX_MISSING_WINDOW = 8

  static: doAssert MAX_MISSING_WINDOW > MAX_MISSING_CONTIGUOUS
  if slot <= MAX_MISSING_CONTIGUOUS:
    return false

  let
    faultInspectionWindow = min(distinctBase(slot) - 1, SLOTS_PER_EPOCH)
    baseIndex = (slot + SLOTS_PER_HISTORICAL_ROOT - faultInspectionWindow) mod
      SLOTS_PER_HISTORICAL_ROOT
    endIndex = baseIndex + faultInspectionWindow - 1

  var
    totalMissing = 0
    streakLen = 0
    previousPayloadMissing = false

  for i in baseIndex .. endIndex:
    let
      prev = (i mod SLOTS_PER_HISTORICAL_ROOT).int
      cur = ((i + 1) mod SLOTS_PER_HISTORICAL_ROOT).int
    if block_roots[cur] == block_roots[prev]:
      continue    # empty slot, no payload was promised

    if previousPayloadMissing:    # a later block exists
      totalMissing += 1
      if totalMissing > MAX_MISSING_WINDOW:
        return true
      streakLen += 1
      if streakLen > MAX_MISSING_CONTIGUOUS:
        return true
    else:
      streakLen = 0
    previousPayloadMissing = not execution_payload_availability[cur]

  false

# https://github.com/ethereum/consensus-specs/blob/v1.5.0-beta.4/specs/phase0/p2p-interface.md#attestation-subnet-subscription
# https://github.com/ethereum/consensus-specs/blob/66f143ec87da07452e3059b0954584014043125e/specs/_features/pq/p2p-interface.md#modified-compute_subscribed_subnet
func compute_subscribed_subnet(
    node_id: UInt256, epoch: Epoch, index: uint64,
    nodeOffset: uint64,
    epochsPerSubnetSubscription: uint64,
    isPq: bool): SubnetId =
  # Ensure neither `truncate` loses information
  static:
    doAssert sizeof(UInt256) * 8 == NODE_ID_BITS
    doAssert ATTESTATION_SUBNET_PREFIX_BITS < sizeof(SubnetId) * 8

  let
    # `compute_attestation_subnet_prefix_bits`
    prefixBits =
      if isPq:
        ATTESTATION_SUBNET_PREFIX_BITS_PQ
      else:
        ATTESTATION_SUBNET_PREFIX_BITS
    subnetCount =
      if isPq:
        ATTESTATION_SUBNET_COUNT_PQ
      else:
        ATTESTATION_SUBNET_COUNT
    node_id_prefix = truncate(
      node_id shr (NODE_ID_BITS - prefixBits.int), uint64)
    permutation_seed = eth2digest(uint_to_bytes(
      uint64((epoch + nodeOffset) div epochsPerSubnetSubscription)))
    permutated_prefix = compute_shuffled_index(
      node_id_prefix,
      1'u64 shl prefixBits,
      permutation_seed,
    )
  SubnetId((permutated_prefix + index) mod subnetCount)

# https://github.com/ethereum/consensus-specs/blob/v1.5.0-alpha.10/specs/phase0/p2p-interface.md#attestation-subnet-subscription
iterator compute_subscribed_subnets*(
    node_id: UInt256, epoch: Epoch,
    nodeOffset: uint64,
    epochsPerSubnetSubscription: uint64,
    subnetsPerNode: uint64,
    isPq = false): SubnetId =
  for index in 0'u64 ..< subnetsPerNode:
    yield compute_subscribed_subnet(
      node_id, epoch, index,
      nodeOffset, epochsPerSubnetSubscription, isPq)

iterator get_committee_indices*(
    bits: AttestationCommitteeBits | pq.CommitteeBits): CommitteeIndex =
  for index, b in bits:
    if b:
      yield CommitteeIndex.init(uint64(index)).valueOr:
        break # Too many bits! Shouldn't happen

func get_committee_index_one*(
    bits: AttestationCommitteeBits | pq.CommitteeBits): Opt[CommitteeIndex] =
  var res = Opt.none(CommitteeIndex)
  for committee_index in get_committee_indices(bits):
    if res.isSome(): return Opt.none(CommitteeIndex)
    res = Opt.some(committee_index)
  res

proc compute_on_chain_aggregate*(
    network_aggregates: openArray[electra.Attestation]): Opt[electra.Attestation] =
  let
    aggregates = network_aggregates.sortedByIt(
      it.committee_bits.get_committee_index_one().expect("just one"))
    data = aggregates[0].data

  var
    agg: AggregateSignature
    committee_bits: AttestationCommitteeBits
    prev_committee_index: Opt[CommitteeIndex]
    totalLen = 0
  for i, a in aggregates:
    let committee_index = ? get_committee_index_one(a.committee_bits)
    prev_committee_index.isErrOr:
      if committee_index.distinctBase <= value.distinctBase:
        continue
    prev_committee_index = Opt.some committee_index

    totalLen += a.aggregation_bits.len

  prev_committee_index.reset()

  var
    aggregation_bits = gloas.AggregationBits.init(totalLen)
    pos = 0
    filledLen = 0
  for i, a in aggregates:
    let
      committee_index = ? get_committee_index_one(a.committee_bits)
      first = pos == 0

    prev_committee_index.isErrOr:
      if committee_index.distinctBase <= value.distinctBase:
        continue
    prev_committee_index = Opt.some committee_index

    for b in a.aggregation_bits:
      aggregation_bits[pos] = b
      pos += 1
    filledLen += a.aggregation_bits.len

    let sig = ? a.signature.load() # Expensive
    if first:
      agg = AggregateSignature.init(sig)
    else:
      agg.aggregate(sig)

    committee_bits[int(committee_index)] = true

  doAssert totalLen == filledLen

  let signature = ? agg.finish()

  ok electra.Attestation(
      aggregation_bits: toElectraAggregationBits(aggregation_bits),
      data: data,
      committee_bits: committee_bits,
      signature: signature.toValidatorSig(),
  )
