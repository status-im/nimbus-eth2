# beacon_chain
# Copyright (c) 2018-2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

# State transition - epoch processing, as described in
# https://github.com/ethereum/consensus-specs/blob/v1.5.0-alpha.8/specs/phase0/beacon-chain.md#epoch-processing
# https://github.com/ethereum/consensus-specs/blob/v1.4.0/specs/altair/beacon-chain.md#epoch-processing
# https://github.com/ethereum/consensus-specs/blob/v1.5.0-beta.4/specs/bellatrix/beacon-chain.md#epoch-processing
# https://github.com/ethereum/consensus-specs/blob/v1.3.0/specs/capella/beacon-chain.md#epoch-processing
#
# The entry point is `process_epoch`, which is at the bottom of this file.
#
# General notes about the code:
# * Weird styling - the sections taken from the spec use python styling while
#   the others use NEP-1 - helps grepping identifiers in spec
# * When updating the code, add TODO sections to mark where there are clear
#   improvements to be made - other than that, keep things similar to spec unless
#   motivated by security or performance considerations

import
  std/sets,
  stew/assign2, chronicles,
  ../extras,
  ./[beaconstate, eth2_merkleization, validator]

from nimcrypto/sha2 import update
from std/algorithm import SortOrder, sort
from std/math import sum, `^`
from stew/bitops2 import setBit
from stew/staticfor import staticFor
from ./datatypes/capella import
  BeaconState, HistoricalSummary, Withdrawal, WithdrawalIndex

export extras, phase0, altair, chronicles

# Logging utilities
# --------------------------------------------------------

logScope: topics = "consens"

# Accessors that implement the max condition in `get_total_balance`:
# https://github.com/ethereum/consensus-specs/blob/v1.5.0-alpha.8/specs/phase0/beacon-chain.md#get_total_balance
template current_epoch*(v: TotalBalances): Gwei =
  max(EFFECTIVE_BALANCE_INCREMENT.Gwei, v.current_epoch_raw)
template current_epoch_target_attesters*(v: TotalBalances): Gwei =
  max(EFFECTIVE_BALANCE_INCREMENT.Gwei, v.current_epoch_target_attesters_raw)
template previous_epoch_attesters*(v: TotalBalances): Gwei =
  max(EFFECTIVE_BALANCE_INCREMENT.Gwei, v.previous_epoch_attesters_raw)
template previous_epoch_target_attesters*(v: TotalBalances): Gwei =
  max(EFFECTIVE_BALANCE_INCREMENT.Gwei, v.previous_epoch_target_attesters_raw)
template previous_epoch_head_attesters*(v: TotalBalances): Gwei =
  max(EFFECTIVE_BALANCE_INCREMENT.Gwei, v.previous_epoch_head_attesters_raw)

func init*(info: var phase0.EpochInfo, state: phase0.BeaconState) =
  info.balances = TotalBalances()
  info.validators.setLen(state.validators.len)

  for i in 0..<state.validators.len:
    let v = addr state.validators[i]
    var flags: set[RewardFlags]

    if v[].slashed:
      flags.incl(RewardFlags.isSlashed)
    if state.get_current_epoch() >= v[].withdrawable_epoch:
      flags.incl RewardFlags.canWithdrawInCurrentEpoch

    if v[].is_active_validator(state.get_current_epoch()):
      info.balances.current_epoch_raw += v[].effective_balance

    if v[].is_active_validator(state.get_previous_epoch()):
      flags.incl RewardFlags.isActiveInPreviousEpoch
      info.balances.previous_epoch_raw += v[].effective_balance

    info.validators[i] = RewardStatus(
      current_epoch_effective_balance: v[].effective_balance,
      flags: flags,
    )

func add(a: var RewardDelta, b: RewardDelta) =
  a.rewards += b.rewards
  a.penalties += b.penalties

func process_attestation(
    info: var phase0.EpochInfo, state: phase0.BeaconState, a: PendingAttestation,
    cache: var StateCache) =
  # Collect information about the attestation
  var
    flags: set[RewardFlags]
    is_previous_epoch_attester: Opt[InclusionInfo]

  if a.data.target.epoch == state.get_current_epoch():
    flags.incl RewardFlags.isCurrentEpochAttester

    if a.data.target.root == get_block_root(state, state.get_current_epoch()):
      flags.incl RewardFlags.isCurrentEpochTargetAttester

  elif a.data.target.epoch == state.get_previous_epoch():
    is_previous_epoch_attester = Opt.some(InclusionInfo(
      delay: a.inclusion_delay,
      proposer_index: a.proposer_index,
    ))

    if a.data.target.root == get_block_root(state, state.get_previous_epoch()):
      flags.incl RewardFlags.isPreviousEpochTargetAttester

      if a.data.beacon_block_root == get_block_root_at_slot(state, a.data.slot):
        flags.incl RewardFlags.isPreviousEpochHeadAttester
  let index = CommitteeIndex.init(a.data.index).expect("valid index in state")

  # Update the cache for all participants
  for vidx in state.get_attesting_indices(a.data.slot, index, a.aggregation_bits, cache):
    template v(): untyped = info.validators[vidx]

    v.flags = v.flags + flags

    is_previous_epoch_attester.isErrOr:
      let curAtt = v.is_previous_epoch_attester.valueOr:
        v.is_previous_epoch_attester = is_previous_epoch_attester
        continue
      if value.delay < curAtt.delay:
        v.is_previous_epoch_attester = is_previous_epoch_attester

func process_attestations*(
    info: var phase0.EpochInfo, state: phase0.BeaconState, cache: var StateCache) =
  # Walk state attestations and update the status information
  for a in state.previous_epoch_attestations:
    process_attestation(info, state, a, cache)
  for a in state.current_epoch_attestations:
    process_attestation(info, state, a, cache)

  for idx, v in info.validators:
    if v.flags.contains RewardFlags.isSlashed:
      continue

    let validator_balance = state.validators[idx].effective_balance

    if v.flags.contains RewardFlags.isCurrentEpochAttester:
      info.balances.current_epoch_attesters_raw += validator_balance

    if v.flags.contains RewardFlags.isCurrentEpochTargetAttester:
      info.balances.current_epoch_target_attesters_raw += validator_balance

    if v.is_previous_epoch_attester.isSome():
      info.balances.previous_epoch_attesters_raw += validator_balance

    if v.flags.contains RewardFlags.isPreviousEpochTargetAttester:
      info.balances.previous_epoch_target_attesters_raw += validator_balance

    if v.flags.contains RewardFlags.isPreviousEpochHeadAttester:
      info.balances.previous_epoch_head_attesters_raw += validator_balance

# https://github.com/ethereum/consensus-specs/blob/v1.5.0-beta.4/specs/phase0/beacon-chain.md#helpers
# get_eligible_validator_indices
func is_eligible_validator*(validator: RewardStatus): bool =
  validator.flags.contains(RewardFlags.isActiveInPreviousEpoch) or
    (validator.flags.contains(RewardFlags.isSlashed) and not
      (validator.flags.contains RewardFlags.canWithdrawInCurrentEpoch))

func is_eligible_validator*(validator: Validator, previous_epoch: Epoch): bool =
  is_active_validator(validator, previous_epoch) or
    (validator.slashed and previous_epoch + 1 < validator.withdrawable_epoch)

func is_eligible_validator*(validator: ParticipationInfo): bool =
  validator.flags.contains(ParticipationFlag.eligible)

# Spec
# --------------------------------------------------------

from ./datatypes/deneb import BeaconState

# https://github.com/ethereum/consensus-specs/blob/v1.5.0-beta.4/specs/altair/beacon-chain.md#get_unslashed_participating_indices
func get_unslashed_participating_balances*(
    state: altair.BeaconState | bellatrix.BeaconState | capella.BeaconState |
           deneb.BeaconState | electra.BeaconState | fulu.BeaconState |
           gloas.BeaconState | heze.BeaconState):
    ParticipatingBalances =
  let
    previous_epoch = get_previous_epoch(state)
    current_epoch = get_current_epoch(state)
  var res: ParticipatingBalances

  for validator_index in 0'u64 ..< state.validators.lenu64:
    let
      is_active_current_epoch = is_active_validator(
        state.validators[validator_index], current_epoch)
      validator_effective_balance =
        state.validators[validator_index].effective_balance

    if is_active_current_epoch:
      # Active balance counted also for slashed validators
      res.current_epoch += validator_effective_balance

    if state.validators[validator_index].slashed:
      continue

    let
      is_active_previous_epoch = is_active_validator(
        state.validators[validator_index], previous_epoch)
      previous_epoch_participation =
        state.previous_epoch_participation[validator_index]

    if is_active_previous_epoch:
      for flag_index in TimelyFlag:
        if has_flag(previous_epoch_participation, flag_index):
          res.previous_epoch[flag_index] += validator_effective_balance

    # Only TIMELY_TARGET_FLAG_INDEX is used with the current epoch in Altair
    # and merge
    if is_active_current_epoch and has_flag(
        state.current_epoch_participation[validator_index],
        TIMELY_TARGET_FLAG_INDEX):
      res.current_epoch_TIMELY_TARGET += validator_effective_balance

  for flag_index in TimelyFlag:
    res.previous_epoch[flag_index] =
      max(EFFECTIVE_BALANCE_INCREMENT.Gwei, res.previous_epoch[flag_index])

  res.current_epoch_TIMELY_TARGET =
    max(EFFECTIVE_BALANCE_INCREMENT.Gwei, res.current_epoch_TIMELY_TARGET)

  res.current_epoch = max(EFFECTIVE_BALANCE_INCREMENT.Gwei, res.current_epoch)

  res

# https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/izar/beacon-chain.md#modified-get_active_validator_indices
func get_unslashed_participating_balances*(
    state: izar.BeaconState): ParticipatingBalances =
  ## Only the attesting sets of the previous and current epochs participate
  var res: ParticipatingBalances

  for vidx in get_attesting_set_indices(state, get_current_epoch(state)):
    let validator_effective_balance = state.validators[vidx].effective_balance

    # Active balance counted also for slashed validators
    res.current_epoch += validator_effective_balance

    if  not state.validators[vidx].slashed and has_flag(
        state.current_epoch_participation[vidx], TIMELY_TARGET_FLAG_INDEX):
      res.current_epoch_TIMELY_TARGET += validator_effective_balance

  for vidx in get_attesting_set_indices(state, get_previous_epoch(state)):
    if state.validators[vidx].slashed:
      continue

    for flag_index in TimelyFlag:
      if has_flag(state.previous_epoch_participation[vidx], flag_index):
        res.previous_epoch[flag_index] +=
          state.validators[vidx].effective_balance

  for flag_index in TimelyFlag:
    res.previous_epoch[flag_index] =
      max(EFFECTIVE_BALANCE_INCREMENT.Gwei, res.previous_epoch[flag_index])

  res.current_epoch_TIMELY_TARGET =
    max(EFFECTIVE_BALANCE_INCREMENT.Gwei, res.current_epoch_TIMELY_TARGET)

  res.current_epoch = max(EFFECTIVE_BALANCE_INCREMENT.Gwei, res.current_epoch)

  res

func is_unslashed_participating_index(
    state: altair.BeaconState | bellatrix.BeaconState | capella.BeaconState |
           deneb.BeaconState | electra.BeaconState | fulu.BeaconState |
           gloas.BeaconState | heze.BeaconState | izar.BeaconState,
    flag_index: TimelyFlag, epoch: Epoch, validator_index: ValidatorIndex): bool =
  doAssert epoch in [get_previous_epoch(state), get_current_epoch(state)]
  # TODO hoist this conditional
  let epoch_participation =
    if epoch == get_current_epoch(state):
      addr state.current_epoch_participation
    else:
      addr state.previous_epoch_participation

  let is_attesting =
    when typeof(state).kind >= ConsensusFork.Izar:
      true
    else:
      is_active_validator(state.validators[validator_index], epoch)

  is_attesting and
    has_flag(epoch_participation[][validator_index], flag_index) and
    not state.validators[validator_index].slashed

# https://github.com/ethereum/consensus-specs/blob/v1.5.0-beta.0/specs/phase0/beacon-chain.md#justification-and-finalization
type FinalityState = object
  slot: Slot
  current_epoch_ancestor_root: Eth2Digest
  previous_epoch_ancestor_root: Eth2Digest
  justification_bits: JustificationBits
  previous_justified_checkpoint: Checkpoint
  current_justified_checkpoint: Checkpoint
  finalized_checkpoint: Checkpoint

func toFinalityState(state: ForkyBeaconState): FinalityState =
  let
    current_epoch = get_current_epoch(state)
    previous_epoch = get_previous_epoch(state)
  FinalityState(
    slot: state.slot,
    current_epoch_ancestor_root:
      if state.slot > current_epoch.start_slot:
        get_block_root(state, current_epoch)
      else:
        ZERO_HASH,
    previous_epoch_ancestor_root:
      if state.slot > previous_epoch.start_slot:
        get_block_root(state, previous_epoch)
      else:
        ZERO_HASH,
    justification_bits:
      state.justification_bits,
    previous_justified_checkpoint:
      state.previous_justified_checkpoint,
    current_justified_checkpoint:
      state.current_justified_checkpoint,
    finalized_checkpoint:
      state.finalized_checkpoint)

func get_current_epoch(state: FinalityState): Epoch =
  state.slot.epoch

func get_previous_epoch(state: FinalityState): Epoch =
  get_previous_epoch(get_current_epoch(state))

func get_block_root(state: FinalityState, epoch: Epoch): Eth2Digest =
  doAssert state.slot > epoch.start_slot
  if epoch == get_current_epoch(state):
    state.current_epoch_ancestor_root
  else:
    doAssert epoch == get_previous_epoch(state)
    state.previous_epoch_ancestor_root

type
  JustificationAndFinalizationInfo = object
    previous_justified_checkpoint: Checkpoint
    current_justified_checkpoint: Checkpoint
    finalized_checkpoint: Checkpoint
    justification_bits: JustificationBits

proc weigh_justification_and_finalization(
    state: ForkyBeaconState | FinalityState,
    total_active_balance: Gwei,
    previous_epoch_target_balance: Gwei,
    current_epoch_target_balance: Gwei,
    flags: UpdateFlags = {}): JustificationAndFinalizationInfo =
  let
    previous_epoch = get_previous_epoch(state)
    current_epoch = get_current_epoch(state)
    old_previous_justified_checkpoint = state.previous_justified_checkpoint
    old_current_justified_checkpoint = state.current_justified_checkpoint

  var res = JustificationAndFinalizationInfo(
    previous_justified_checkpoint: state.previous_justified_checkpoint,
    current_justified_checkpoint: state.current_justified_checkpoint,
    finalized_checkpoint: state.finalized_checkpoint,
    justification_bits: state.justification_bits)

  # Process justifications
  res.previous_justified_checkpoint = res.current_justified_checkpoint

  ## Spec:
  ## state.justification_bits[1:] = state.justification_bits[:-1]
  ## state.justification_bits[0] = 0b0

  res.justification_bits = JustificationBits(
    (uint8(res.justification_bits) shl 1) and
    uint8((2^JUSTIFICATION_BITS_LENGTH) - 1))

  if previous_epoch_target_balance * 3 >= total_active_balance * 2:
    res.current_justified_checkpoint = Checkpoint(
      epoch: previous_epoch, root: get_block_root(state, previous_epoch))
    uint8(res.justification_bits).setBit 1
  elif strictVerification in flags:
    fatal "Low attestation participation in previous epoch",
      total_active_balance,
      previous_epoch_target_balance,
      current_epoch_target_balance,
      epoch = get_current_epoch(state)
    quit 1

  if current_epoch_target_balance * 3 >= total_active_balance * 2:
    res.current_justified_checkpoint = Checkpoint(
      epoch: current_epoch, root: get_block_root(state, current_epoch))
    uint8(res.justification_bits).setBit 0

  # Process finalizations
  let bitfield = uint8(res.justification_bits)

  ## The 2nd/3rd/4th most recent epochs are justified, the 2nd using the 4th
  ## as source
  if (bitfield and 0b1110) == 0b1110 and
     old_previous_justified_checkpoint.epoch + 3 == current_epoch:
    res.finalized_checkpoint = old_previous_justified_checkpoint

  ## The 2nd/3rd most recent epochs are justified, the 2nd using the 3rd as
  ## source
  if (bitfield and 0b110) == 0b110 and
     old_previous_justified_checkpoint.epoch + 2 == current_epoch:
    res.finalized_checkpoint = old_previous_justified_checkpoint

  ## The 1st/2nd/3rd most recent epochs are justified, the 1st using the 3rd as
  ## source
  if (bitfield and 0b111) == 0b111 and
     old_current_justified_checkpoint.epoch + 2 == current_epoch:
    res.finalized_checkpoint = old_current_justified_checkpoint

  ## The 1st/2nd most recent epochs are justified, the 1st using the 2nd as
  ## source
  if (bitfield and 0b11) == 0b11 and
     old_current_justified_checkpoint.epoch + 1 == current_epoch:
    res.finalized_checkpoint = old_current_justified_checkpoint

  res

# https://github.com/ethereum/consensus-specs/blob/v1.6.0-alpha.0/specs/phase0/beacon-chain.md#justification-and-finalization
proc process_justification_and_finalization*(
    state: var phase0.BeaconState,
    balances: TotalBalances, flags: UpdateFlags = {}) =
  # Initial FFG checkpoint values have a `0x00` stub for `root`.
  # Skip FFG updates in the first two epochs to avoid corner cases that might
  # result in modifying this stub.
  if get_current_epoch(state) <= GENESIS_EPOCH + 1:
    return

  let jfRes = weigh_justification_and_finalization(
    state, balances.current_epoch,
    balances.previous_epoch_target_attesters,
    balances.current_epoch_target_attesters, flags)
  assign(
    state.previous_justified_checkpoint, jfRes.previous_justified_checkpoint)
  assign(
    state.current_justified_checkpoint, jfRes.current_justified_checkpoint)
  assign(state.finalized_checkpoint, jfRes.finalized_checkpoint)
  assign(state.justification_bits, jfRes.justification_bits)

proc compute_unrealized_finality*(
    state: phase0.BeaconState, cache: var StateCache): FinalityCheckpoints =
  if get_current_epoch(state) <= GENESIS_EPOCH + 1:
    return FinalityCheckpoints(
      justified: state.current_justified_checkpoint,
      finalized: state.finalized_checkpoint)

  var info: phase0.EpochInfo
  info.init(state)
  info.process_attestations(state, cache)
  template balances(): auto = info.balances

  let jfRes = weigh_justification_and_finalization(
    state.toFinalityState(), balances.current_epoch,
    balances.previous_epoch_target_attesters,
    balances.current_epoch_target_attesters)
  FinalityCheckpoints(
    justified: jfRes.current_justified_checkpoint,
    finalized: jfRes.finalized_checkpoint)

# https://github.com/ethereum/consensus-specs/blob/v1.4.0/specs/altair/beacon-chain.md#justification-and-finalization
proc process_justification_and_finalization*(
    state: var (altair.BeaconState | bellatrix.BeaconState |
                capella.BeaconState | deneb.BeaconState | electra.BeaconState |
                fulu.BeaconState | gloas.BeaconState | heze.BeaconState),
    balances: ParticipatingBalances,
    flags: UpdateFlags = {}) =
  # Initial FFG checkpoint values have a `0x00` stub for `root`.
  # Skip FFG updates in the first two epochs to avoid corner cases that might
  # result in modifying this stub.
  if get_current_epoch(state) <= GENESIS_EPOCH + 1:
    return

  let jfRes = weigh_justification_and_finalization(
    state, balances.current_epoch,
    balances.previous_epoch[TIMELY_TARGET_FLAG_INDEX],
    balances.current_epoch_TIMELY_TARGET, flags)
  assign(
    state.previous_justified_checkpoint, jfRes.previous_justified_checkpoint)
  assign(
    state.current_justified_checkpoint, jfRes.current_justified_checkpoint)
  assign(state.finalized_checkpoint, jfRes.finalized_checkpoint)
  assign(state.justification_bits, jfRes.justification_bits)

# https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/izar/beacon-chain.md#new-get_total_core_balance
func get_total_core_balance(state: izar.BeaconState): Gwei =
  ## Return the combined effective balance of the core of the current epoch.
  var res: Gwei
  for vidx in get_attesting_set(state, get_current_epoch(state)).core:
    res += state.validators[vidx].effective_balance
  max(EFFECTIVE_BALANCE_INCREMENT.Gwei, res)

# https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/izar/beacon-chain.md#new-get_core_target_balance
func get_core_target_balance(state: izar.BeaconState, epoch: Epoch): Gwei =
  ## Return the combined effective balance of the core of ``epoch`` that voted
  ## for the target.
  let epoch_participation =
    if epoch == get_current_epoch(state):
      addr state.current_epoch_participation
    else:
      addr state.previous_epoch_participation
  var res: Gwei
  for vidx in get_attesting_set(state, epoch).core:
    if  not state.validators[vidx].slashed and
        has_flag(epoch_participation[][vidx], TIMELY_TARGET_FLAG_INDEX):
      res += state.validators[vidx].effective_balance
  max(EFFECTIVE_BALANCE_INCREMENT.Gwei, res)

# https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/izar/beacon-chain.md#modified-process_justification_and_finalization
proc process_justification_and_finalization*(
    state: var izar.BeaconState, flags: UpdateFlags = {}) =
  if get_current_epoch(state) <= GENESIS_EPOCH + 1:
    return

  let jfRes = weigh_justification_and_finalization(
    state, get_total_core_balance(state),
    get_core_target_balance(state, get_previous_epoch(state)),
    get_core_target_balance(state, get_current_epoch(state)), flags)
  assign(
    state.previous_justified_checkpoint, jfRes.previous_justified_checkpoint)
  assign(
    state.current_justified_checkpoint, jfRes.current_justified_checkpoint)
  assign(state.finalized_checkpoint, jfRes.finalized_checkpoint)
  assign(state.justification_bits, jfRes.justification_bits)

proc compute_unrealized_finality*(
    state: altair.BeaconState | bellatrix.BeaconState | capella.BeaconState |
           deneb.BeaconState | electra.BeaconState | fulu.BeaconState |
           gloas.BeaconState | heze.BeaconState | izar.BeaconState):
    (FinalityCheckpoints, ParticipatingBalances) =
  let balances = get_unslashed_participating_balances(state)

  if get_current_epoch(state) <= GENESIS_EPOCH + 1:
    return (FinalityCheckpoints(
      justified: state.current_justified_checkpoint,
      finalized: state.finalized_checkpoint), balances)

  let jfRes =
    when typeof(state).kind >= ConsensusFork.Izar:
      weigh_justification_and_finalization(
        state.toFinalityState(), get_total_core_balance(state),
        get_core_target_balance(state, get_previous_epoch(state)),
        get_core_target_balance(state, get_current_epoch(state)))
    else:
      weigh_justification_and_finalization(
        state.toFinalityState(), balances.current_epoch,
        balances.previous_epoch[TIMELY_TARGET_FLAG_INDEX],
        balances.current_epoch_TIMELY_TARGET)
  (FinalityCheckpoints(
    justified: jfRes.current_justified_checkpoint,
    finalized: jfRes.finalized_checkpoint), balances)

# https://github.com/ethereum/consensus-specs/blob/v1.5.0-beta.4/specs/phase0/beacon-chain.md#helpers
func get_base_reward_sqrt*(state: phase0.BeaconState, index: ValidatorIndex,
    total_balance_sqrt: auto): Gwei =
  # Spec function recalculates total_balance every time, which creates an
  # O(n^2) situation.
  let effective_balance = state.validators[index].effective_balance
  effective_balance * BASE_REWARD_FACTOR div
    total_balance_sqrt div BASE_REWARDS_PER_EPOCH

func get_proposer_reward*(base_reward: Gwei): Gwei =
  # Spec version recalculates get_total_active_balance(state) quadratically
  base_reward div PROPOSER_REWARD_QUOTIENT

func is_in_inactivity_leak(finality_delay: uint64): bool =
  finality_delay > MIN_EPOCHS_TO_INACTIVITY_PENALTY

func get_finality_delay*(state: ForkyBeaconState): uint64 =
  get_previous_epoch(state) - state.finalized_checkpoint.epoch

func get_attestation_component_reward*(
    attesting_balance: Gwei,
    total_balance: Gwei,
    base_reward: Gwei,
    finality_delay: uint64): Gwei =
  if is_in_inactivity_leak(finality_delay):
    # Since full base reward will be canceled out by inactivity penalty deltas,
    # optimal participation receives full base reward compensation here.
    base_reward
  else:
    let reward_numerator =
      base_reward * (attesting_balance div EFFECTIVE_BALANCE_INCREMENT.Gwei)
    reward_numerator div (total_balance div EFFECTIVE_BALANCE_INCREMENT.Gwei)

func get_attestation_component_delta(
    is_unslashed_attester: bool,
    attesting_balance: Gwei,
    total_balance: Gwei,
    base_reward: Gwei,
    finality_delay: uint64): RewardDelta =
  # Helper with shared logic for use by get source, target, and head deltas
  # functions
  if is_unslashed_attester:
    RewardDelta(rewards: get_attestation_component_reward(
      attesting_balance,
      total_balance,
      base_reward,
      finality_delay))
  else:
    RewardDelta(penalties: base_reward)

# https://github.com/ethereum/consensus-specs/blob/v1.5.0-alpha.8/specs/phase0/beacon-chain.md#components-of-attestation-deltas
func get_source_delta*(
    validator: RewardStatus,
    base_reward: Gwei,
    balances: TotalBalances,
    finality_delay: uint64): RewardDelta =
  ## Return attester micro-rewards/penalties for source-vote for each validator.
  get_attestation_component_delta(
    validator.is_previous_epoch_attester.isSome() and
      not (validator.flags.contains RewardFlags.isSlashed),
    balances.previous_epoch_attesters,
    balances.current_epoch,
    base_reward,
    finality_delay)

func get_target_delta*(
    validator: RewardStatus,
    base_reward: Gwei,
    balances: TotalBalances,
    finality_delay: uint64): RewardDelta =
  ## Return attester micro-rewards/penalties for target-vote for each validator.
  get_attestation_component_delta(
    validator.flags.contains(RewardFlags.isPreviousEpochTargetAttester) and
      not (validator.flags.contains(RewardFlags.isSlashed)),
    balances.previous_epoch_target_attesters,
    balances.current_epoch,
    base_reward,
    finality_delay)

func get_head_delta*(
    validator: RewardStatus,
    base_reward: Gwei,
    balances: TotalBalances,
    finality_delay: uint64): RewardDelta =
  ## Return attester micro-rewards/penalties for head-vote for each validator.
  get_attestation_component_delta(
    validator.flags.contains(RewardFlags.isPreviousEpochHeadAttester) and
      ((not validator.flags.contains(RewardFlags.isSlashed))),
    balances.previous_epoch_head_attesters,
    balances.current_epoch,
    base_reward,
    finality_delay)

func get_inclusion_delay_delta*(
    validator: RewardStatus,
    base_reward: Gwei): (RewardDelta, Opt[(uint64, RewardDelta)]) =
  ## Return proposer and inclusion delay micro-rewards/penalties for each validator.
  if validator.is_previous_epoch_attester.isSome() and ((not validator.flags.contains(RewardFlags.isSlashed))):
    let
      inclusion_info = validator.is_previous_epoch_attester.get()
      proposer_reward = get_proposer_reward(base_reward)
      proposer_delta = RewardDelta(rewards: proposer_reward)

    let
      max_attester_reward = base_reward - proposer_reward
      delta = RewardDelta(rewards: max_attester_reward div inclusion_info.delay)
      proposer_index = inclusion_info.proposer_index;
    return (delta, Opt.some((proposer_index, proposer_delta)))

func get_inactivity_penalty_delta*(
    validator: RewardStatus,
    base_reward: Gwei,
    finality_delay: uint64): RewardDelta =
  ## Return inactivity reward/penalty deltas for each validator.
  var delta: RewardDelta

  if is_in_inactivity_leak(finality_delay):
    # If validator is performing optimally this cancels all rewards for a neutral balance
    delta.penalties +=
      BASE_REWARDS_PER_EPOCH * base_reward - get_proposer_reward(base_reward)

    # Additionally, all validators whose FFG target didn't match are penalized extra
    # This condition is equivalent to this condition from the spec:
    # `index not in get_unslashed_attesting_indices(state, matching_target_attestations)`
    if (validator.flags.contains(RewardFlags.isSlashed)) or
        ((not validator.flags.contains(RewardFlags.isPreviousEpochTargetAttester))):
      delta.penalties +=
        validator.current_epoch_effective_balance * finality_delay div
          INACTIVITY_PENALTY_QUOTIENT

  delta

# https://github.com/ethereum/consensus-specs/blob/v1.5.0-beta.4/specs/phase0/beacon-chain.md#get_attestation_deltas
func get_attestation_deltas(
    state: phase0.BeaconState, info: var phase0.EpochInfo) =
  ## Update rewards with attestation reward/penalty deltas for each validator.
  let
    finality_delay = get_finality_delay(state)
    total_balance = info.balances.current_epoch
    total_balance_sqrt = integer_squareroot(distinctBase(total_balance))
  # Filter out ineligible validators. All sub-functions of the spec do this
  # except for `get_inclusion_delay_deltas`. It's safe to do so here because
  # any validator that is in the unslashed indices of the matching source
  # attestations is active, and therefore eligible.
  for index, validator in info.validators.mpairs():
    if not is_eligible_validator(validator):
      continue

    let
      base_reward = get_base_reward_sqrt(
        state, index.ValidatorIndex, total_balance_sqrt)

    let
      source_delta = get_source_delta(
        validator, base_reward, info.balances, finality_delay)
      target_delta = get_target_delta(
        validator, base_reward, info.balances, finality_delay)
      head_delta = get_head_delta(
        validator, base_reward, info.balances, finality_delay)
      (inclusion_delay_delta, proposer_delta) =
        get_inclusion_delay_delta(validator, base_reward)
      inactivity_delta = get_inactivity_penalty_delta(
        validator, base_reward, finality_delay)

    validator.delta.add source_delta
    validator.delta.add target_delta
    validator.delta.add head_delta
    validator.delta.add inclusion_delay_delta
    validator.delta.add inactivity_delta

    if proposer_delta.isSome:
      let proposer_index = proposer_delta.get()[0]
      if proposer_index < info.validators.lenu64:
        info.validators[proposer_index].delta.add(
          proposer_delta.get()[1])

# https://github.com/ethereum/consensus-specs/blob/v1.6.0-alpha.0/specs/altair/beacon-chain.md#get_base_reward
func get_base_reward_increment*(
    state: altair.BeaconState | bellatrix.BeaconState | capella.BeaconState |
           deneb.BeaconState | electra.BeaconState | fulu.BeaconState |
           gloas.BeaconState | heze.BeaconState | izar.BeaconState,
    index: ValidatorIndex, base_reward_per_increment: Gwei): Gwei =
  ## Return the base reward for the validator defined by ``index`` with respect
  ## to the current ``state``.
  let increments =
    state.validators[index].effective_balance div
    EFFECTIVE_BALANCE_INCREMENT.Gwei
  increments * base_reward_per_increment

# https://github.com/ethereum/consensus-specs/blob/v1.5.0-beta.4/specs/altair/beacon-chain.md#get_flag_index_deltas
func get_flag_index_reward*(
    state: altair.BeaconState | bellatrix.BeaconState | capella.BeaconState |
           deneb.BeaconState | electra.BeaconState | fulu.BeaconState |
           gloas.BeaconState | heze.BeaconState | izar.BeaconState,
    base_reward: Gwei,
    active_increments: uint64,
    unslashed_participating_increments: uint64,
    weight, finality_delay: uint64): Gwei =
  if not is_in_inactivity_leak(finality_delay):
    let reward_numerator =
      base_reward * weight * unslashed_participating_increments
    reward_numerator div (active_increments * WEIGHT_DENOMINATOR)
  else:
    0.Gwei

# https://github.com/ethereum/consensus-specs/blob/v1.5.0-beta.4/specs/altair/beacon-chain.md#get_flag_index_deltas
func get_unslashed_participating_increment*(
    info: altair.EpochInfo,
    flag_index: TimelyFlag): uint64 =
  info.balances.previous_epoch[flag_index] div EFFECTIVE_BALANCE_INCREMENT.Gwei

# https://github.com/ethereum/consensus-specs/blob/v1.5.0-alpha.9/specs/altair/beacon-chain.md#get_flag_index_deltas
func get_active_increments*(
    info: altair.EpochInfo): uint64 =
  info.balances.current_epoch div EFFECTIVE_BALANCE_INCREMENT.Gwei

# https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/izar/beacon-chain.md#modified-get_flag_index_deltas
func get_previous_attesting_increments(state: izar.BeaconState): uint64 =
  var previous_attesting_balance: Gwei
  for vidx in get_attesting_set_indices(state, get_previous_epoch(state)):
    previous_attesting_balance += state.validators[vidx].effective_balance
  max(EFFECTIVE_BALANCE_INCREMENT.Gwei, previous_attesting_balance) div
    EFFECTIVE_BALANCE_INCREMENT.Gwei

# https://github.com/ethereum/consensus-specs/blob/v1.4.0/specs/altair/beacon-chain.md#get_flag_index_deltas
# https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/izar/beacon-chain.md#modified-get_flag_index_deltas
# https://github.com/ethereum/consensus-specs/blob/v1.5.0-alpha.9/specs/altair/beacon-chain.md#modified-get_inactivity_penalty_deltas
# https://github.com/ethereum/consensus-specs/blob/v1.5.0-alpha.8/specs/bellatrix/beacon-chain.md#modified-get_inactivity_penalty_deltas
# Combines get_flag_index_deltas() and get_inactivity_penalty_deltas()
template get_flag_and_inactivity_delta(
    state: altair.BeaconState | bellatrix.BeaconState | capella.BeaconState |
           deneb.BeaconState | electra.BeaconState | fulu.BeaconState |
           gloas.BeaconState | heze.BeaconState | izar.BeaconState,
    base_reward_per_increment: Gwei, finality_delay: uint64,
    previous_epoch: Epoch, active_increments: uint64,
    penalty_denominator: uint64,
    epoch_participation:
      ptr altair.EpochParticipationFlags | ptr gloas.EpochParticipationFlags,
    participating_increments: array[3, uint64], info: var altair.EpochInfo,
    vidx: ValidatorIndex, inactivity_score: uint64
): (ValidatorIndex, Gwei, Gwei, Gwei, Gwei, Gwei, Gwei) =
  let
    base_reward = get_base_reward_increment(state, vidx, base_reward_per_increment)
    is_attesting =
      when typeof(state).kind >= ConsensusFork.Izar:
        true
      else:
        is_active_validator(state.validators[vidx], previous_epoch)
    pflags =
      if is_attesting and not state.validators[vidx].slashed:
        epoch_participation[][vidx]
      else:
        0

  if has_flag(pflags, TIMELY_SOURCE_FLAG_INDEX):
    info.validators[vidx].flags.incl ParticipationFlag.timelySourceAttester
  if has_flag(pflags, TIMELY_TARGET_FLAG_INDEX):
    info.validators[vidx].flags.incl ParticipationFlag.timelyTargetAttester
  if has_flag(pflags, TIMELY_HEAD_FLAG_INDEX):
    info.validators[vidx].flags.incl ParticipationFlag.timelyHeadAttester

  const weights =
    when typeof(state).kind >= ConsensusFork.Izar:
      PARTICIPATION_FLAG_WEIGHTS_IZAR  # [Modified in Izar:EIP8390]
    else:
      PARTICIPATION_FLAG_WEIGHTS

  template reward(flag: untyped): untyped =
    if has_flag(pflags, flag):
      get_flag_index_reward(
        state, base_reward, active_increments,
        participating_increments[ord(flag)], weights[flag], finality_delay)
    else:
      0.Gwei

  template penalty(flag: untyped): untyped =
    if not has_flag(pflags, flag):
      base_reward * weights[flag] div WEIGHT_DENOMINATOR
    else:
      0.Gwei

  let inactivity_penalty =
    if has_flag(pflags, TIMELY_TARGET_FLAG_INDEX):
      0.Gwei
    else:
      let penalty_numerator =
        state.validators[vidx].effective_balance * inactivity_score
      penalty_numerator div penalty_denominator

  (vidx, reward(TIMELY_SOURCE_FLAG_INDEX),
   reward(TIMELY_TARGET_FLAG_INDEX), reward(TIMELY_HEAD_FLAG_INDEX),
   penalty(TIMELY_SOURCE_FLAG_INDEX), penalty(TIMELY_TARGET_FLAG_INDEX),
   inactivity_penalty)

iterator get_flag_and_inactivity_deltas*(
    cfg: RuntimeConfig,
    state: altair.BeaconState | bellatrix.BeaconState | capella.BeaconState |
           deneb.BeaconState | electra.BeaconState | fulu.BeaconState |
           gloas.BeaconState | heze.BeaconState | izar.BeaconState,
    base_reward_per_increment: Gwei, info: var altair.EpochInfo,
    finality_delay: uint64):
    (ValidatorIndex, Gwei, Gwei, Gwei, Gwei, Gwei, Gwei) =
  ## Return the deltas for a given ``flag_index`` by scanning through the
  ## participation flags.
  #
  # This deviates from spec by processing all flags at once, so does not take a
  # flag_index parameter. Fold get_inactivity_penalty_deltas loop into this one
  # as well.
  const INACTIVITY_PENALTY_QUOTIENT =
    when state is altair.BeaconState:
      INACTIVITY_PENALTY_QUOTIENT_ALTAIR
    else:
      INACTIVITY_PENALTY_QUOTIENT_BELLATRIX

  static: doAssert ord(high(TimelyFlag)) == 2

  let
    previous_epoch = get_previous_epoch(state)
    active_increments =
      when typeof(state).kind >= ConsensusFork.Izar:
        # [Modified in Izar:EIP8558]
        get_previous_attesting_increments(state)
      else:
        get_active_increments(info)
    penalty_denominator =
      cfg.INACTIVITY_SCORE_BIAS * INACTIVITY_PENALTY_QUOTIENT
    epoch_participation =
      if previous_epoch == get_current_epoch(state):
        addr state.current_epoch_participation
      else:
        addr state.previous_epoch_participation
    participating_increments = [
      get_unslashed_participating_increment(info, TIMELY_SOURCE_FLAG_INDEX),
      get_unslashed_participating_increment(info, TIMELY_TARGET_FLAG_INDEX),
      get_unslashed_participating_increment(info, TIMELY_HEAD_FLAG_INDEX)]

  when typeof(state).kind >= ConsensusFork.Izar:
    # [New in Izar:EIP8558]
    let orbit = toHashSet(get_attesting_set(state, previous_epoch).orbit)
    template orbit_candidate_count: untyped =
      get_attesting_set(state, previous_epoch).orbit_candidate_count

  for vidx in state.validators.vindices:
    if not is_eligible_validator(info.validators[vidx]):
      continue

    template delta: untyped =
      get_flag_and_inactivity_delta(
        state, base_reward_per_increment, finality_delay, previous_epoch,
        active_increments, penalty_denominator, epoch_participation,
        participating_increments, info, vidx, state.inactivity_scores[vidx])

    when typeof(state).kind >= ConsensusFork.Izar:
      var orbit_delta = delta
      if vidx.uint64 in orbit and not state.validators[vidx].slashed:
        # Flag rewards and penalties of an unslashed orbit validator are
        # multiplied, its inactivity penalty is not
        staticFor i, 1 .. 5:
          orbit_delta[i] =
            orbit_delta[i] * orbit_candidate_count div orbit.lenu64
      yield orbit_delta
    else:
      # Yielding these as a structure with identifiable names rather than
      # multiple-return-value style creates spurious nimZeroMem calls.
      yield delta

# https://github.com/ethereum/consensus-specs/blob/v1.5.0-alpha.8/specs/phase0/beacon-chain.md#rewards-and-penalties-1
func process_rewards_and_penalties*(
    state: var phase0.BeaconState, info: var phase0.EpochInfo) =
  # No rewards are applied at the end of `GENESIS_EPOCH` because rewards are
  # for work done in the previous epoch
  doAssert info.validators.len == state.validators.len

  if get_current_epoch(state) == GENESIS_EPOCH:
    return

  get_attestation_deltas(state, info)

  # Here almost all balances are updated (assuming most validators are active) -
  # clearing the cache becomes a bottleneck if done item by item because of the
  # recursive nature of cache clearing - instead, we clear the whole cache then
  # update the raw list directly
  state.balances.clearCache()
  for idx, v in info.validators:
    var balance = state.balances.item(idx)
    increase_balance(balance, v.delta.rewards)
    decrease_balance(balance, v.delta.penalties)
    state.balances.asSeq()[idx] = balance

# https://github.com/ethereum/consensus-specs/blob/v1.5.0-alpha.9/specs/altair/beacon-chain.md#rewards-and-penalties
func process_rewards_and_penalties*(
    cfg: RuntimeConfig,
    state: var (altair.BeaconState | bellatrix.BeaconState |
                capella.BeaconState | deneb.BeaconState | electra.BeaconState |
                fulu.BeaconState | gloas.BeaconState | heze.BeaconState |
                izar.BeaconState),
    info: var altair.EpochInfo) =
  if get_current_epoch(state) == GENESIS_EPOCH:
    return

  let
    total_active_balance =
      when typeof(state).kind >= ConsensusFork.Izar:
        # https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/izar/beacon-chain.md#modified-get_base_reward_per_increment
        get_total_active_stake(state)
      else:
        info.balances.current_epoch
    base_reward_per_increment = get_base_reward_per_increment(
      total_active_balance)
    finality_delay = get_finality_delay(state)

  doAssert state.validators.len() == info.validators.len()
  for validator_index, reward0, reward1, reward2, penalty0, penalty1, penalty2 in
      get_flag_and_inactivity_deltas(
        cfg, state, base_reward_per_increment, info, finality_delay):
    # templatize this loop? or replicate a couple lines of code?
    info.validators[validator_index].delta.rewards += reward0 + reward1 + reward2
    info.validators[validator_index].delta.penalties += penalty0 + penalty1 + penalty2

  # Here almost all balances are updated (assuming most validators are active) -
  # clearing the cache becomes a bottleneck if done item by item because of the
  # recursive nature of cache clearing - instead, we clear the whole cache then
  # update the raw list directly
  state.balances.clearCache()
  for vidx in state.validators.vindices:
    var balance = state.balances.item(vidx)
    increase_balance(balance, info.validators[vidx].delta.rewards)
    decrease_balance(balance, info.validators[vidx].delta.penalties)
    state.balances.asSeq()[vidx] = balance

from std/heapqueue import
  HeapQueue, `[]`, len, pop, push, pushpop, replace

# https://github.com/ethereum/consensus-specs/blob/v1.5.0-alpha.8/specs/phase0/beacon-chain.md#registry-updates
func process_registry_updates*(
    cfg: RuntimeConfig,
    state: var (phase0.BeaconState | altair.BeaconState |
                bellatrix.BeaconState | capella.BeaconState |
                deneb.BeaconState),
    cache: var StateCache): Result[void, cstring] =
  ## Process activation eligibility and ejections

  # is_active_validator(...) is activation_epoch <= epoch < exit_epoch,
  # and changes here to either activation_epoch or exit_epoch only take
  # effect with a compute_activation_exit_epoch(...) delay of, based on
  # the current epoch, 1 + MAX_SEED_LOOKAHEAD epochs ahead. Thus caches
  # remain valid for this epoch through though this function along with
  # the rest of the epoch transition.
  #
  # This implementation fuses the two loops over all validators in the
  # spec code.

  ## Queue validators eligible for activation and not dequeued for activation
  var activation_queue: HeapQueue[(uint64, uint32)]
  let churn_limit =
    when typeof(state).kind >= ConsensusFork.Deneb:
      get_validator_activation_churn_limit(cfg, state, cache)
    else:
      get_validator_churn_limit(cfg, state, cache)

  var maybe_exit_queue_info: Opt[ExitQueueInfo]

  for vidx in state.validators.vindices:
    if is_eligible_for_activation_queue(
        typeof(state).kind, state.validators.item(vidx)):
      state.validators.mitem(vidx).activation_eligibility_epoch =
        get_current_epoch(state) + 1

    if is_active_validator(state.validators.item(vidx), get_current_epoch(state)) and
        state.validators.item(vidx).effective_balance <= cfg.EJECTION_BALANCE.Gwei:
      # Typically, there will be no ejected validators, and even more rarely,
      # more than one. Therefore, only calculate the information required for
      # initiate_validator_exit if there actually is at least one.
      let exit_queue_info = maybe_exit_queue_info.valueOr:
        let initial_exit_queue_info = get_state_exit_queue_info(state)
        maybe_exit_queue_info = Opt.some initial_exit_queue_info
        initial_exit_queue_info

      maybe_exit_queue_info = Opt.some (? initiate_validator_exit(
        cfg, state, vidx, exit_queue_info, cache))

    let validator = addr state.validators.item(vidx)
    if is_eligible_for_activation(state, validator[]):
      let val_key =
        (FAR_FUTURE_EPOCH - validator[].activation_eligibility_epoch,
         high(distinctBase(ValidatorIndex)) - distinctBase(vidx))
      if activation_queue.len.uint64 < churn_limit:
        activation_queue.push val_key
      elif val_key > activation_queue[0]:
        discard activation_queue.replace val_key

  ## Dequeued validators for activation up to activation churn limit
  ## (without resetting activation epoch)
  doAssert activation_queue.len.uint64 <= churn_limit
  for i in 0 ..< activation_queue.len:
    let (_, vidx_complement) = activation_queue[i]
    state.validators.mitem(
      high(distinctBase(ValidatorIndex)) - vidx_complement).activation_epoch =
        compute_activation_exit_epoch(get_current_epoch(state))

  ok()

# https://github.com/ethereum/consensus-specs/blob/v1.5.0-alpha.5/specs/electra/beacon-chain.md#modified-process_registry_updates
func process_registry_updates*(
    cfg: RuntimeConfig,
    state: var (electra.BeaconState | fulu.BeaconState | gloas.BeaconState |
                heze.BeaconState | izar.BeaconState),
    cache: var StateCache): Result[void, cstring] =
  # Process activation eligibility and ejections
  for index in 0 ..< state.validators.len:
    let validator = state.validators.item(index)
    if is_eligible_for_activation_queue(typeof(state).kind, validator):
      # Usually not too many at once, so do this individually
      state.validators.mitem(index).activation_eligibility_epoch =
        get_current_epoch(state) + 1

    if  is_active_validator(validator, get_current_epoch(state)) and
        distinctBase(validator.effective_balance) <= cfg.EJECTION_BALANCE:
      discard ? initiate_validator_exit(
        cfg, state, ValidatorIndex(index), static(default(ExitQueueInfo)), cache)

  # Activate all eligible validators
  let activation_epoch =
    compute_activation_exit_epoch(get_current_epoch(state))
  for index in 0 ..< state.validators.len:
    if is_eligible_for_activation(state, state.validators.item(index)):
      state.validators.mitem(index).activation_epoch = activation_epoch

  ok()

# https://github.com/ethereum/consensus-specs/blob/v1.4.0-beta.7/specs/phase0/beacon-chain.md#slashings
# https://github.com/ethereum/consensus-specs/blob/v1.5.0-beta.4/specs/altair/beacon-chain.md#slashings
# https://github.com/ethereum/consensus-specs/blob/v1.5.0-beta.4/specs/bellatrix/beacon-chain.md#slashings
func get_adjusted_total_slashing_balance*(
    state: ForkyBeaconState, total_balance: Gwei): Gwei =
  const multiplier =
    # tradeoff here about interleaving phase0/altair, but for these
    # single-constant changes...
    when state is phase0.BeaconState:
      PROPORTIONAL_SLASHING_MULTIPLIER
    elif state is altair.BeaconState:
      PROPORTIONAL_SLASHING_MULTIPLIER_ALTAIR
    elif state is bellatrix.BeaconState or state is capella.BeaconState or
         state is deneb.BeaconState or state is electra.BeaconState or
         state is fulu.BeaconState or state is gloas.BeaconState or
         state is heze.BeaconState or state is izar.BeaconState:
      PROPORTIONAL_SLASHING_MULTIPLIER_BELLATRIX
    else:
      {.fatal: "process_slashings: incorrect BeaconState type".}
  min(sum(state.slashings.data) * multiplier, total_balance)

# https://github.com/ethereum/consensus-specs/blob/v1.5.0-beta.0/specs/phase0/beacon-chain.md#slashings
# https://github.com/ethereum/consensus-specs/blob/v1.5.0-beta.4/specs/altair/beacon-chain.md#slashings
# https://github.com/ethereum/consensus-specs/blob/v1.5.0-beta.4/specs/bellatrix/beacon-chain.md#slashings
# https://github.com/ethereum/consensus-specs/blob/v1.5.0-alpha.7/specs/electra/beacon-chain.md#modified-process_slashings
func slashing_penalty_applies*(
    validator: Validator | izar.Validator, epoch: Epoch): bool =
  validator.slashed and
  epoch + EPOCHS_PER_SLASHINGS_VECTOR div 2 == validator.withdrawable_epoch

# https://github.com/ethereum/consensus-specs/blob/v1.5.0-beta.0/specs/phase0/beacon-chain.md#slashings
# https://github.com/ethereum/consensus-specs/blob/v1.5.0-beta.4/specs/altair/beacon-chain.md#slashings
# https://github.com/ethereum/consensus-specs/blob/v1.5.0-beta.4/specs/bellatrix/beacon-chain.md#slashings
# https://github.com/ethereum/consensus-specs/blob/v1.5.0-alpha.7/specs/electra/beacon-chain.md#modified-process_slashings
func get_slashing_penalty*(
    consensusFork: static ConsensusFork, validator: Validator | izar.Validator,
    adjusted_total_slashing_balance, total_balance: Gwei): Gwei =
  # Factored out from penalty numerator to avoid uint64 overflow
  const increment = EFFECTIVE_BALANCE_INCREMENT.Gwei

  when consensusFork <= ConsensusFork.Deneb:
    let penalty_numerator = validator.effective_balance div increment *
                            adjusted_total_slashing_balance
    penalty_numerator div total_balance * increment
  elif consensusFork in
      [ConsensusFork.Electra, ConsensusFork.Fulu, ConsensusFork.Gloas,
       ConsensusFork.Heze, ConsensusFork.Izar]:
    let
      effective_balance_increments = validator.effective_balance div increment
      penalty_per_effective_balance_increment =
        adjusted_total_slashing_balance div (total_balance div increment)

    # [Modified in Electra:EIP7251]
    penalty_per_effective_balance_increment * effective_balance_increments
  else:
    static: doAssert false

func process_slashings*(state: var ForkyBeaconState, total_balance: Gwei) =
  let
    epoch = get_current_epoch(state)
    adjusted_total_slashing_balance = get_adjusted_total_slashing_balance(
      state, total_balance)

  for vidx in state.validators.vindices:
    let validator = addr state.validators.item(vidx)
    if slashing_penalty_applies(validator[], epoch):
      let penalty = get_slashing_penalty(
        typeof(state).kind, validator[], adjusted_total_slashing_balance,
        total_balance)
      decrease_balance(state, vidx, penalty)

# https://github.com/ethereum/consensus-specs/blob/v1.5.0-alpha.8/specs/phase0/beacon-chain.md#eth1-data-votes-updates
func process_eth1_data_reset*(state: var ForkyBeaconState) =
  let next_epoch = get_current_epoch(state) + 1

  # Reset eth1 data votes
  if next_epoch mod EPOCHS_PER_ETH1_VOTING_PERIOD == 0:
    state.eth1_data_votes = default(type state.eth1_data_votes)

# https://github.com/ethereum/consensus-specs/blob/v1.4.0/specs/phase0/beacon-chain.md#effective-balances-updates
# https://github.com/ethereum/consensus-specs/blob/v1.5.0-alpha.1/specs/electra/beacon-chain.md#updated-process_effective_balance_updates
func process_effective_balance_updates*(state: var ForkyBeaconState) =
  # Update effective balances with hysteresis
  for vidx in state.validators.vindices:
    let
      balance = state.balances.item(vidx)
      effective_balance = state.validators.item(vidx).effective_balance

    if effective_balance_might_update(balance, effective_balance):
      let new_effective_balance = get_effective_balance_update(
        typeof(state).kind, balance, effective_balance, vidx.distinctBase)
      # Protect against unnecessary cache invalidation
      if new_effective_balance != effective_balance:
        state.validators.mitem(vidx).effective_balance = new_effective_balance

# https://github.com/ethereum/consensus-specs/blob/v1.5.0-beta.0/specs/phase0/beacon-chain.md#slashings-balances-updates
func process_slashings_reset*(state: var ForkyBeaconState) =
  let next_epoch = get_current_epoch(state) + 1

  # Reset slashings
  state.slashings[int(next_epoch mod EPOCHS_PER_SLASHINGS_VECTOR)] = 0.Gwei

# https://github.com/ethereum/consensus-specs/blob/v1.5.0-beta.4/specs/phase0/beacon-chain.md#randao-mixes-updates
func process_randao_mixes_reset*(state: var ForkyBeaconState) =
  let
    current_epoch = get_current_epoch(state)
    next_epoch = current_epoch + 1

  # Set randao mix
  state.randao_mixes[next_epoch mod EPOCHS_PER_HISTORICAL_VECTOR] =
    get_randao_mix(state, current_epoch)

func compute_historical_root*(state: var ForkyBeaconState): Eth2Digest =
  # Equivalent to hash_tree_root(foo: HistoricalBatch), but without using
  # significant additional stack or heap.
  # https://github.com/ethereum/consensus-specs/blob/v1.4.0-beta.6/specs/phase0/beacon-chain.md#historicalbatch
  # In response to https://github.com/status-im/nimbus-eth2/issues/921
  hash_tree_root([
    hash_tree_root(state.block_roots), hash_tree_root(state.state_roots)])

# https://github.com/ethereum/consensus-specs/blob/v1.5.0-beta.0/specs/phase0/beacon-chain.md#historical-roots-updates
func process_historical_roots_update*(state: var ForkyBeaconState) =
  ## Set historical root accumulator
  let next_epoch = get_current_epoch(state) + 1

  if next_epoch mod (SLOTS_PER_HISTORICAL_ROOT div SLOTS_PER_EPOCH) == 0:
    # Equivalent to hash_tree_root(foo: HistoricalBatch), but without using
    # significant additional stack or heap.
    # https://github.com/ethereum/consensus-specs/blob/v1.5.0-beta.0/specs/phase0/beacon-chain.md#historicalbatch
    # In response to https://github.com/status-im/nimbus-eth2/issues/921
    if not state.historical_roots.add state.compute_historical_root():
      raiseAssert "no more room for historical roots, so long and thanks for the fish!"

# https://github.com/ethereum/consensus-specs/blob/v1.5.0-beta.4/specs/phase0/beacon-chain.md#participation-records-rotation
func process_participation_record_updates*(state: var phase0.BeaconState) =
  # Rotate current/previous epoch attestations - using swap avoids copying all
  # elements using a slow genericSeqAssign
  state.previous_epoch_attestations.clear()
  swap(state.previous_epoch_attestations, state.current_epoch_attestations)

# https://github.com/ethereum/consensus-specs/blob/v1.5.0-beta.4/specs/altair/beacon-chain.md#participation-flags-updates
func process_participation_flag_updates*(
    state: var (altair.BeaconState | bellatrix.BeaconState |
                capella.BeaconState | deneb.BeaconState |
                electra.BeaconState | fulu.BeaconState |
                gloas.BeaconState | heze.BeaconState | izar.BeaconState)) =
  state.previous_epoch_participation = state.current_epoch_participation

  const zero = 0.ParticipationFlags
  for i in 0 ..< state.current_epoch_participation.len:
    state.current_epoch_participation[i] = zero

  # Shouldn't be wasted zeroing, because state.current_epoch_participation
  # only grows. New elements are automatically initialized to 0, as required.
  when typeof(state).kind >= ConsensusFork.Gloas:
    state.current_epoch_participation.setLen(state.validators.len)
  else:
    doAssert state.current_epoch_participation.asList.setLen(
      state.validators.len)

# https://github.com/ethereum/consensus-specs/blob/v1.4.0/specs/altair/beacon-chain.md#sync-committee-updates
func process_sync_committee_updates*(
    state: var (altair.BeaconState | bellatrix.BeaconState |
                capella.BeaconState | deneb.BeaconState |
                electra.BeaconState | fulu.BeaconState |
                gloas.BeaconState | heze.BeaconState)) =
  let next_epoch = get_current_epoch(state) + 1
  if next_epoch.is_sync_committee_period():
    state.current_sync_committee = state.next_sync_committee
    state.next_sync_committee = get_next_sync_committee(state)

# https://github.com/ethereum/consensus-specs/blob/v1.4.0/specs/altair/beacon-chain.md#inactivity-scores
template compute_inactivity_update(
    cfg: RuntimeConfig,
    state: altair.BeaconState | bellatrix.BeaconState | capella.BeaconState |
           deneb.BeaconState | electra.BeaconState | fulu.BeaconState |
           gloas.BeaconState | heze.BeaconState | izar.BeaconState,
    info: altair.EpochInfo,
    pre_inactivity_score: uint64): uint64 =
  let previous_epoch = get_previous_epoch(state)  # get_eligible_validator_indices()

  # Increase the inactivity score of inactive validators
  var inactivity_score = pre_inactivity_score
  # TODO activeness already checked; remove redundant checks between
  # is_active_validator and is_unslashed_participating_index
  if is_unslashed_participating_index(
      state, TIMELY_TARGET_FLAG_INDEX, previous_epoch, index):
    inactivity_score -= min(1'u64, inactivity_score)
  else:
    inactivity_score += cfg.INACTIVITY_SCORE_BIAS
  # Decrease the inactivity score of all eligible validators during a
  # leak-free epoch
  if not_in_inactivity_leak:
    inactivity_score -=
      min(cfg.INACTIVITY_SCORE_RECOVERY_RATE, inactivity_score)
  inactivity_score

# https://github.com/ethereum/consensus-specs/blob/v1.5.0-beta.4/specs/altair/beacon-chain.md#inactivity-scores
func process_inactivity_updates*(
    cfg: RuntimeConfig,
    state: var (altair.BeaconState | bellatrix.BeaconState |
                capella.BeaconState | deneb.BeaconState | electra.BeaconState |
                fulu.BeaconState | gloas.BeaconState | heze.BeaconState |
                izar.BeaconState),
    info: altair.EpochInfo) =
  # Score updates based on previous epoch participation, skip genesis epoch
  if get_current_epoch(state) == GENESIS_EPOCH:
    return

  let
    finality_delay = get_finality_delay(state)
    not_in_inactivity_leak = not is_in_inactivity_leak(finality_delay)

  for index in 0'u64 ..< state.validators.lenu64:
    if not is_eligible_validator(info.validators[index]):
      continue

    let
      pre_inactivity_score = state.inactivity_scores.asSeq()[index]
      index = index.ValidatorIndex # intentional shadowing
      inactivity_score =
        compute_inactivity_update(cfg, state, info, pre_inactivity_score)

    # Most inactivity scores remain at 0 - avoid invalidating cache
    if pre_inactivity_score != inactivity_score:
      state.inactivity_scores[index] = inactivity_score

# https://github.com/ethereum/consensus-specs/blob/v1.5.0-alpha.3/specs/capella/beacon-chain.md#historical-summaries-updates
func process_historical_summaries_update*(
    state: var (capella.BeaconState | deneb.BeaconState | electra.BeaconState |
                fulu.BeaconState | gloas.BeaconState | heze.BeaconState |
                izar.BeaconState)):
    Result[void, cstring] =
  # Set historical block root accumulator.
  let next_epoch = get_current_epoch(state) + 1
  if next_epoch mod (SLOTS_PER_HISTORICAL_ROOT div SLOTS_PER_EPOCH) == 0:
    let historical_summary = HistoricalSummary(
      block_summary_root: hash_tree_root(state.block_roots),
      state_summary_root: hash_tree_root(state.state_roots),
    )
    if not state.historical_summaries.add(historical_summary):
      return err("process_historical_summaries_update: state.historical_summaries full")

  ok()

from ./signatures import verify_deposit_signature
from ../validator_bucket_sort import
  BucketSortedValidators, add, findValidatorIndex, sortValidatorBuckets

# https://github.com/ethereum/consensus-specs/blob/v1.5.0-alpha.7/specs/electra/beacon-chain.md#new-apply_pending_deposit
# https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.4/specs/heze/beacon-chain.md#modified-apply_pending_deposit
# https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/izar/beacon-chain.md#modified-apply_pending_deposit
func apply_pending_deposit(
    cfg: RuntimeConfig,
    state: var (electra.BeaconState | fulu.BeaconState | gloas.BeaconState |
                heze.BeaconState | izar.BeaconState),
    deposit: PendingDeposit, validator_index: Opt[ValidatorIndex]):
    Result[void, cstring] =
  ## Applies ``deposit`` to the ``state``.
  if validator_index.isNone:
    when typeof(state).kind >= ConsensusFork.Heze:
      # [New in Heze:EIP8365]
      # Do not create validators with BLS withdrawal credentials
      if deposit.withdrawal_credentials.data[0] == BLS_WITHDRAWAL_PREFIX:
        return ok()
    let deposit_data = DepositData(
      pubkey: deposit.pubkey,
      withdrawal_credentials: deposit.withdrawal_credentials,
      amount: deposit.amount, signature: deposit.signature)
    when typeof(state).kind >= ConsensusFork.Izar:
      # [Modified in Izar:EIP8530]
      ? add_validator_to_registry(state, deposit_data, deposit_data.amount)
      if is_legacy_pubkey(deposit.pubkey):
        let
          epoch = get_current_epoch(state)
          validator = addr state.validators.mitem(state.validators.len - 1)
        validator.exit_epoch = epoch
        validator.withdrawable_epoch =
          epoch + cfg.MIN_VALIDATOR_WITHDRAWABILITY_DELAY
    else:
      # Verify the deposit signature (proof of possession) which is not checked
      # by the deposit contract
      if verify_deposit_signature(cfg.GENESIS_FORK_VERSION, deposit_data):
        ? add_validator_to_registry(state, deposit_data, deposit_data.amount)
  else:
    # Increase balance
    increase_balance(state, validator_index.get, deposit.amount)

  ok()

# https://github.com/ethereum/consensus-specs/blob/v1.7.0-alpha.10/specs/electra/beacon-chain.md#new-process_pending_deposits
# https://github.com/ethereum/consensus-specs/blob/v1.7.0-alpha.10/specs/fulu/beacon-chain.md#modified-process_pending_deposits
# https://github.com/ethereum/consensus-specs/blob/v1.7.0-alpha.12/specs/gloas/beacon-chain.md#modified-process_pending_deposits
# https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/izar/beacon-chain.md#modified-process_pending_deposits
func process_pending_deposits*(
    cfg: RuntimeConfig,
    state: var (electra.BeaconState | fulu.BeaconState | gloas.BeaconState |
                heze.BeaconState | izar.BeaconState),
    cache: var StateCache): Result[void, cstring] =
  let
    next_epoch = get_current_epoch(state) + 1
    available_for_processing = state.deposit_balance_to_consume +
      (when typeof(state).kind >= ConsensusFork.Gloas:
        get_activation_churn_limit(cfg, state, cache)
      else:
        get_activation_exit_churn_limit(cfg, state, cache))
  var
    processed_amount = 0.Gwei
    next_deposit_index = 0
    deposits_to_postpone: seq[PendingDeposit]
    is_churn_limit_reached = false
    bsv: ref BucketSortedValidators   # initialized when required
  let finalized_slot = start_slot(state.finalized_checkpoint.epoch)

  for deposit in state.pending_deposits:
    when state is electra.BeaconState:
      # Do not process deposit requests if Eth1 bridge deposits are not yet applied.
      if  deposit.slot > GENESIS_SLOT and  # Is deposit request
          # There are pending Eth1 bridge deposits
          state.eth1_deposit_index < state.deposit_requests_start_index:
        break

    # Check if deposit has been finalized, otherwise, stop processing.
    if deposit.slot > finalized_slot:
      break

    # Check if number of processed deposits has not reached the limit,
    # otherwise, stop processing.
    if next_deposit_index >= MAX_PENDING_DEPOSITS_PER_EPOCH:
      break

    # Don't initialize this unless it's going to be used
    if bsv.isNil:
      bsv = sortValidatorBuckets(state.validators.asSeq)

    # Read validator state
    var
      is_validator_exited = false
      is_validator_withdrawn = false
    let
      pubkey =
        when typeof(state).kind >= ConsensusFork.Izar:
          # [New in Izar:EIP8530]
          compute_deposit_pubkey(
            deposit.pubkey, deposit.withdrawal_credentials)
        else:
          deposit.pubkey
      index = findValidatorIndex(state.validators.asSeq, bsv[], pubkey)
    if index.isOk:
      let validator = state.validators.item(index.get)
      is_validator_exited = validator.exit_epoch < FAR_FUTURE_EPOCH
      is_validator_withdrawn = validator.withdrawable_epoch < next_epoch

    if is_validator_withdrawn:
      # Deposited balance will never become active. Increase balance but do
      # not consume churn

      # can't fail because it's not adding a validator, so only increase_balance
      discard apply_pending_deposit(cfg, state, deposit, index)
    elif is_validator_exited:
      # Validator is exiting, postpone the deposit until after withdrawable
      # epoch
      deposits_to_postpone.add(deposit)
    else:
      # Check if deposit fits in the churn, otherwise, do no more deposit
      # processing in this epoch.
      is_churn_limit_reached =
        processed_amount + deposit.amount > available_for_processing
      if is_churn_limit_reached:
        break

      # Consume churn and apply deposit.
      processed_amount += deposit.amount

      # Can only fail due to add_validator_to_registry
      if apply_pending_deposit(cfg, state, deposit, index).isOk:
        if index.isNone:   # this will have added a new validator
          let last_validator_index = state.validators.len - 1
          if  last_validator_index >= 0 and
              last_validator_index.int64 <= static(high(ValidatorIndex).int64):
            bsv[].add(last_validator_index.ValidatorIndex)

    # Regardless of how the deposit was handled, we move on in the queue.
    next_deposit_index += 1

  state.pending_deposits =
    typeof(state.pending_deposits).init(
      state.pending_deposits.asSeq[next_deposit_index..^1] &
      deposits_to_postpone)

  # Accumulate churn only if the churn limit has been hit.
  if is_churn_limit_reached:
    state.deposit_balance_to_consume =
      available_for_processing - processed_amount
  else:
    state.deposit_balance_to_consume = Gwei(0)

  ok()

# https://github.com/ethereum/consensus-specs/blob/v1.5.0-alpha.7/specs/electra/beacon-chain.md#new-process_pending_consolidations
func process_pending_consolidations*(
    cfg: RuntimeConfig,
    state: var (electra.BeaconState | fulu.BeaconState | gloas.BeaconState |
                heze.BeaconState | izar.BeaconState)):
    Result[void, cstring] =
  let next_epoch = get_current_epoch(state) + 1
  var next_pending_consolidation = 0
  for pending_consolidation in state.pending_consolidations:
    let source_validator =
      state.validators.item(pending_consolidation.source_index)
    if source_validator.slashed:
      next_pending_consolidation += 1
      continue
    if source_validator.withdrawable_epoch > next_epoch:
      break

    let
      source_validator_index = ValidatorIndex.init(
          pending_consolidation.source_index).valueOr:
        return err("process_pending_consolidations: source index out of range")
      target_validator_index = ValidatorIndex.init(
          pending_consolidation.target_index).valueOr:
        return err("process_pending_consolidations: target index out of range")

    # Calculate the consolidated balance
    let source_effective_balance = min(
      state.balances.item(pending_consolidation.source_index),
      source_validator.effective_balance)

    # Move active balance to target. Excess balance is withdrawable.
    decrease_balance(state, source_validator_index, source_effective_balance)
    increase_balance(state, target_validator_index, source_effective_balance)
    next_pending_consolidation += 1

  state.pending_consolidations =
    typeof(state.pending_consolidations).init(
      state.pending_consolidations.asSeq[next_pending_consolidation..^1])

  ok()

# https://github.com/ethereum/consensus-specs/blob/v1.6.0-alpha.1/specs/fulu/beacon-chain.md#new-process_proposer_lookahead
func process_proposer_lookahead*(
    state: var (fulu.BeaconState | gloas.BeaconState | heze.BeaconState |
                izar.BeaconState),
    cache: var StateCache): Result[void, cstring] =
  let
    total_slots      = state.proposer_lookahead.data.lenu64
    last_epoch_start = total_slots - SLOTS_PER_EPOCH

  for i in 0 ..< last_epoch_start:
    mitem(state.proposer_lookahead, i) =
      mitem(state.proposer_lookahead, i + SLOTS_PER_EPOCH)

  let
    next_epoch    = get_current_epoch(state) + MIN_SEED_LOOKAHEAD + 1
    new_proposers =
      get_beacon_proposer_indices(state, next_epoch)

  for i in 0 ..< SLOTS_PER_EPOCH:
    if new_proposers[i].isSome():
      mitem(state.proposer_lookahead, last_epoch_start + i) = new_proposers[i].get.uint64

  ok()

# https://github.com/ethereum/consensus-specs/blob/v1.6.0-alpha.6/specs/gloas/beacon-chain.md#new-get_builder_payment_quorum_threshold
func get_builder_payment_quorum_threshold(
    state: gloas.BeaconState | heze.BeaconState | izar.BeaconState,
    cache: var StateCache): uint64 =
  ## Calculate the quorum threshold for builder payments.
  let quorum = (
    get_total_active_balance(state, cache) div SLOTS_PER_EPOCH * BUILDER_PAYMENT_THRESHOLD_NUMERATOR)
  uint64(quorum div BUILDER_PAYMENT_THRESHOLD_DENOMINATOR)

# https://github.com/ethereum/consensus-specs/blob/v1.7.0-alpha.12/specs/gloas/beacon-chain.md#new-process_builder_pending_payments
func process_builder_pending_payments*(
    cfg: RuntimeConfig,
    state: var (gloas.BeaconState | heze.BeaconState | izar.BeaconState),
    cache: var StateCache): Result[void, cstring] =
  ## Processes the builder pending payments from the previous epoch.
  let quorum = get_builder_payment_quorum_threshold(state, cache)

  for index in 0 ..< min(
      state.builder_pending_payments.len, SLOTS_PER_EPOCH.int):
    let payment = state.builder_pending_payments.mitem(index)
    if payment.weight.distinctBase >= quorum:
      if not state.builder_pending_withdrawals.add(payment.withdrawal):
        return err("process_builder_pending_payments: couldn't add to builder_pending_withdrawals")

  staticFor i, 0 ..< SLOTS_PER_EPOCH.int:
    assign(
      state.builder_pending_payments.mitem(i),
      state.builder_pending_payments.item(i + SLOTS_PER_EPOCH))
    state.builder_pending_payments.mitem(i + SLOTS_PER_EPOCH).reset()

  ok()

# https://github.com/ethereum/consensus-specs/blob/v1.7.0-alpha.12/specs/gloas/beacon-chain.md#new-process_ptc_window
proc process_ptc_window*(
    state: var (gloas.BeaconState | heze.BeaconState | izar.BeaconState),
    cache: var StateCache) =
  ## Update the cached PTC window.
  let
    current_epoch = state.get_current_epoch()
    new_epoch = current_epoch + MIN_SEED_LOOKAHEAD + 1

  # Shift all epochs forward by one
  for i in 0 ..< (1 + MIN_SEED_LOOKAHEAD) * SLOTS_PER_EPOCH:
    state.ptc_window[i] = state.ptc_window.item(i + SLOTS_PER_EPOCH)

  # Fill in the last epoch
  const base_index = (1 + MIN_SEED_LOOKAHEAD) * SLOTS_PER_EPOCH
  for slot_offset in 0 ..< SLOTS_PER_EPOCH:
    let slot = new_epoch.start_slot() + slot_offset
    clearCaches(state.ptc_window, (base_index + slot_offset).Limit)
    var i = 0
    for idx in compute_ptc(state, slot, cache):
      state.ptc_window.data[base_index + slot_offset][i] = uint64(idx)
      inc i

# https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/izar/beacon-chain.md#new-get_core_entry_churn_limit
func get_core_entry_churn_limit(
    cfg: RuntimeConfig, state: izar.BeaconState, cache: var StateCache): Gwei =
  ## Return the per-epoch churn limit for core entry.
  # `process_effective_balance_updates` has already run, so the total active
  # balance differs from what the rest of the epoch uses: don't read a cached
  # value from before the update, and don't leave the new one behind
  let epoch = get_current_epoch(state)
  cache.total_active_balance.del epoch
  let churn_limit = get_exit_churn_limit(cfg, state, cache)
  cache.total_active_balance.del epoch
  churn_limit

type CoreRank = tuple
  effective_balance: Gwei
  tie_breaker: uint64
  index_complement: uint32

# https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/izar/beacon-chain.md#new-get_core_rank
func get_core_rank(
    state: izar.BeaconState, seed: Eth2Digest, index: ValidatorIndex):
    CoreRank =
  ## Return the rank of validator ``index`` for the core of the epoch with the
  ## ``DOMAIN_ORBIT`` seed ``seed``, highest first. The spec has the same order,
  ## but lowest first.
  let digest = withEth2Hash:
    h.update seed.data
    h.update uint_to_bytes(index.uint64)
  (
    state.validators.item(index).effective_balance,
    high(uint64) - bytes_to_uint64(digest.data.toOpenArray(0, 7)),
    high(distinctBase(ValidatorIndex)) - distinctBase(index))

# https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/izar/beacon-chain.md#new-compute_core_indices_and_update_churn
func compute_core_indices_and_update_churn(
    cfg: RuntimeConfig, state: var izar.BeaconState, epoch: Epoch,
    cache: var StateCache): AttestingSetIndices =
  ## Update ``state.core_entry_balance`` and return the core of ``epoch``.
  template previous_core: untyped = get_attesting_set(state, epoch - 1).core
  # Core validators stay while active, slashed ones until their exit epoch
  var core = newSeqOfCap[uint64](previous_core.len)
  for index in previous_core:
    if is_active_validator(state.validators.item(index), epoch):
      core.add index

  # During an inactivity leak no validator enters a non-empty core
  if is_in_inactivity_leak(get_finality_delay(state)) and core.len > 0:
    return core
  var budget =
    state.core_entry_balance + get_core_entry_churn_limit(cfg, state, cache)

  let seed = get_seed(state, epoch, DOMAIN_ORBIT)
  var
    core_indices = initHashSet[ValidatorIndex](core.len)
    staying = newSeqOfCap[CoreRank](core.len)
  for index in core:
    core_indices.incl index.ValidatorIndex
    staying.add get_core_rank(state, seed, index.ValidatorIndex)
  staying.sort(SortOrder.Descending)

  # Unlike the spec, which sorts all eligible validators to get the target core,
  # only queue the top `CORE_SIZE` ones from outside the core, so that the space
  # needed doesn't grow with the validator set
  let is_core_full = staying.lenu64 >= cfg.CORE_SIZE
  var entrant_queue: HeapQueue[CoreRank]
  for index in get_attesting_candidates(state, epoch):
    template validator: untyped = state.validators.item(index)
    if validator.exit_epoch != FAR_FUTURE_EPOCH or index in core_indices:
      continue

    # Avoid hashing for validators that can't displace anyone
    if  is_core_full and staying.len > 0 and
        validator.effective_balance < staying[^1].effective_balance:
      continue
    let rank = get_core_rank(state, seed, index)
    if entrant_queue.len.uint64 < cfg.CORE_SIZE:
      entrant_queue.push rank
    else:
      discard entrant_queue.pushpop rank
  var entrants = newSeqOfCap[CoreRank](entrant_queue.len)
  while entrant_queue.len > 0:
    entrants.add entrant_queue.pop()

  # Target validators outside the core enter in rank order while the budget
  # lasts
  var
    admitted: seq[CoreRank]
    is_entrant_waiting = false
  for i in countdown(entrants.high, 0):
    # Each entrant takes a free seat or displaces the lowest-ranked core
    # validator, which counts twice
    let displaces = staying.lenu64 + admitted.lenu64 >= cfg.CORE_SIZE
    if displaces and entrants[i] < staying[^1]:
      break  # Not in the target core, and neither are the remaining ones
    var cost = entrants[i].effective_balance
    if displaces:
      cost += 2'u64 * staying[^1].effective_balance
    if cost > budget:
      is_entrant_waiting = true
      break
    if displaces:
      discard staying.pop()
    admitted.add entrants[i]
    budget -= cost

  # The leftover budget is kept only while an entrant waits
  state.core_entry_balance = if is_entrant_waiting: budget else: 0.Gwei

  staying.add admitted
  staying.sort(SortOrder.Descending)
  core.setLen(0)
  for rank in staying:
    core.add uint64(
      high(distinctBase(ValidatorIndex)) - rank.index_complement)
  core

# https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/izar/beacon-chain.md#new-compute_orbit_indices
func compute_orbit_indices(
    cfg: RuntimeConfig, state: izar.BeaconState, epoch: Epoch,
    core_indices: HashSet[ValidatorIndex], total: uint64): AttestingSetIndices =
  ## Return ``ORBIT_SIZE`` validators of the ``total`` candidates outside the
  ## core, drawn uniformly without replacement, in the order of their indices.
  let
    seed = get_seed(state, epoch, DOMAIN_ORBIT)
    orbit_size = min(cfg.ORBIT_SIZE, total)
  var orbit = newSeqOfCap[uint64](orbit_size)
  for i in 0'u64 ..< orbit_size:
    orbit.add compute_shuffled_index(i, total, seed)
  sort(orbit)

  var
    position = 0'u64
    replaced = 0
  for index in get_attesting_candidates(state, epoch):
    if replaced == orbit.len:
      break
    if index notin core_indices:
      if orbit[replaced] == position:
        orbit[replaced] = index.uint64
        inc replaced
      inc position
  orbit

# https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/izar/beacon-chain.md#new-process_attesting_set_update
func process_attesting_set_update*(
    cfg: RuntimeConfig, state: var izar.BeaconState, cache: var StateCache) =
  ## Fix the attesting set of the epoch after next.
  let epoch = get_current_epoch(state) + MIN_SEED_LOOKAHEAD + 1
  var
    core = compute_core_indices_and_update_churn(cfg, state, epoch, cache)
    core_indices = initHashSet[ValidatorIndex](core.len)
    orbit_candidate_count = 0'u64
  for index in core:
    core_indices.incl index.ValidatorIndex
  for index in get_attesting_candidates(state, epoch):
    if index notin core_indices:
      inc orbit_candidate_count
  state.attesting_sets[int(epoch mod ATTESTING_SET_EPOCHS)] = AttestingSet(
    epoch: epoch,
    core: move(core),
    orbit: compute_orbit_indices(
      cfg, state, epoch, core_indices, orbit_candidate_count),
    orbit_candidate_count: orbit_candidate_count)

# https://github.com/ethereum/consensus-specs/blob/v1.4.0/specs/phase0/beacon-chain.md#epoch-processing
proc process_epoch*(
    cfg: RuntimeConfig, state: var phase0.BeaconState, flags: UpdateFlags,
    cache: var StateCache, info: var phase0.EpochInfo): Result[void, cstring] =
  let epoch = get_current_epoch(state)
  info.init(state)
  info.process_attestations(state, cache)

  process_justification_and_finalization(state, info.balances, flags)

  # state.slot hasn't been incremented yet.
  if strictVerification in flags and epoch >= 2:
    doAssert state.current_justified_checkpoint.epoch + 2 >= epoch

  if strictVerification in flags and epoch >= 3:
    # Rule 2/3/4 finalization results in the most pessimal case. The other
    # three finalization rules finalize more quickly as long as the any of
    # the finalization rules triggered.
    doAssert state.finalized_checkpoint.epoch + 3 >= epoch

  process_rewards_and_penalties(state, info)
  ? process_registry_updates(cfg, state, cache)
  process_slashings(state, info.balances.current_epoch)
  process_eth1_data_reset(state)
  process_effective_balance_updates(state)
  process_slashings_reset(state)
  process_randao_mixes_reset(state)
  process_historical_roots_update(state)
  process_participation_record_updates(state)

  ok()

proc init*(
    info: var altair.EpochInfo,
    state: altair.BeaconState | bellatrix.BeaconState | capella.BeaconState |
           deneb.BeaconState | electra.BeaconState | fulu.BeaconState |
           gloas.BeaconState | heze.BeaconState | izar.BeaconState,
    cache = default(StateCache)) =
  # init participation, overwriting the full structure
  info.balances = get_unslashed_participating_balances(state)
  cache.participating.isErrOr:
    if value.slot == state.latest_block_header.slot and
        value.slot.epoch == get_current_epoch(state):
      debugGloasComment "remove + proc -> func once this got enough maturity"
      if value.balances != info.balances:
        warn "Participating balances cache mismatch - report bug",
          slot = state.slot, participating = value,
          expected_balances = info.balances
        incInternalErrors()
  info.validators.setLen(state.validators.len())

  let previous_epoch = get_previous_epoch(state)
  when typeof(state).kind >= ConsensusFork.Izar:
    # https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/izar/beacon-chain.md#modified-get_eligible_validator_indices
    for index in 0..<state.validators.len():
      var flags: set[ParticipationFlag]
      if  state.validators[index].slashed and
          previous_epoch + 1 < state.validators[index].withdrawable_epoch:
        flags.incl ParticipationFlag.eligible

      info.validators[index] = ParticipationInfo(flags: flags)
    for vidx in get_attesting_set_indices(state, previous_epoch):
      info.validators[vidx].flags.incl ParticipationFlag.eligible
  else:
    for index in 0..<state.validators.len():
      var flags: set[ParticipationFlag]
      if is_eligible_validator(state.validators[index], previous_epoch):
        flags.incl ParticipationFlag.eligible

      info.validators[index] = ParticipationInfo(flags: flags)

proc init*(
    T: type altair.EpochInfo,
    state: altair.BeaconState | bellatrix.BeaconState | capella.BeaconState |
           deneb.BeaconState | electra.BeaconState | fulu.BeaconState |
           gloas.BeaconState | heze.BeaconState | izar.BeaconState): T =
  init(result, state)

# https://github.com/ethereum/consensus-specs/blob/v1.5.0-alpha.9/specs/altair/beacon-chain.md#epoch-processing
proc process_epoch*(
    cfg: RuntimeConfig,
    state: var (altair.BeaconState | bellatrix.BeaconState),
    flags: UpdateFlags, cache: var StateCache, info: var altair.EpochInfo):
    Result[void, cstring] =
  let epoch = get_current_epoch(state)
  info.init(state, cache)

  process_justification_and_finalization(state, info.balances, flags)

  # state.slot hasn't been incremented yet.
  if strictVerification in flags and epoch >= 2:
    doAssert state.current_justified_checkpoint.epoch + 2 >= epoch

  if strictVerification in flags and epoch >= 3:
    # Rule 2/3/4 finalization results in the most pessimal case. The other
    # three finalization rules finalize more quickly as long as the any of
    # the finalization rules triggered.
    doAssert state.finalized_checkpoint.epoch + 3 >= epoch

  process_inactivity_updates(cfg, state, info)  # [New in Altair]
  process_rewards_and_penalties(cfg, state, info)  # [Modified in Altair]
  ? process_registry_updates(cfg, state, cache)
  process_slashings(state, info.balances.current_epoch)  # [Modified in Altair]
  process_eth1_data_reset(state)
  process_effective_balance_updates(state)
  process_slashings_reset(state)
  process_randao_mixes_reset(state)
  process_historical_roots_update(state)
  process_participation_flag_updates(state)  # [New in Altair]
  process_sync_committee_updates(state)  # [New in Altair]

  ok()

# https://github.com/ethereum/consensus-specs/blob/v1.5.0-alpha.9/specs/capella/beacon-chain.md#epoch-processing
proc process_epoch*(
    cfg: RuntimeConfig,
    state: var (capella.BeaconState | deneb.BeaconState),
    flags: UpdateFlags, cache: var StateCache, info: var altair.EpochInfo):
    Result[void, cstring] =
  let epoch = get_current_epoch(state)
  info.init(state, cache)

  process_justification_and_finalization(state, info.balances, flags)

  # state.slot hasn't been incremented yet.
  if strictVerification in flags:
    # Rule 2/3/4 finalization results in the most pessimal case. The other
    # three finalization rules finalize more quickly as long as the any of
    # the finalization rules triggered.
    if (epoch >= 2 and state.current_justified_checkpoint.epoch + 2 < epoch) or
       (epoch >= 3 and state.finalized_checkpoint.epoch + 3 < epoch):
      fatal "The network did not finalize",
             epoch, finalizedEpoch = state.finalized_checkpoint.epoch
      quit 1

  process_inactivity_updates(cfg, state, info)
  process_rewards_and_penalties(cfg, state, info)
  ? process_registry_updates(cfg, state, cache)
  process_slashings(state, info.balances.current_epoch)
  process_eth1_data_reset(state)
  process_effective_balance_updates(state)
  process_slashings_reset(state)
  process_randao_mixes_reset(state)
  ? process_historical_summaries_update(state)  # [Modified in Capella]
  process_participation_flag_updates(state)
  process_sync_committee_updates(state)

  ok()

# https://github.com/ethereum/consensus-specs/blob/v1.6.0-alpha.0/specs/electra/beacon-chain.md#epoch-processing
proc process_epoch*(
    cfg: RuntimeConfig, state: var electra.BeaconState,
    flags: UpdateFlags, cache: var StateCache, info: var altair.EpochInfo):
    Result[void, cstring] =
  let epoch = get_current_epoch(state)
  info.init(state, cache)

  process_justification_and_finalization(state, info.balances, flags)

  # state.slot hasn't been incremented yet.
  if strictVerification in flags:
    # Rule 2/3/4 finalization results in the most pessimal case. The other
    # three finalization rules finalize more quickly as long as the any of
    # the finalization rules triggered.
    if (epoch >= 2 and state.current_justified_checkpoint.epoch + 2 < epoch) or
       (epoch >= 3 and state.finalized_checkpoint.epoch + 3 < epoch):
      fatal "The network did not finalize",
             epoch, finalizedEpoch = state.finalized_checkpoint.epoch
      quit 1

  process_inactivity_updates(cfg, state, info)
  process_rewards_and_penalties(cfg, state, info)
  ? process_registry_updates(cfg, state, cache)  # [Modified in Electra:EIP7251]
  process_slashings(state, info.balances.current_epoch)
  process_eth1_data_reset(state)
  ? process_pending_deposits(cfg, state, cache)  # [New in Electra:EIP7251]
  ? process_pending_consolidations(cfg, state)   # [New in Electra:EIP7251]
  process_effective_balance_updates(state)  # [Modified in Electra:EIP7251]
  process_slashings_reset(state)
  process_randao_mixes_reset(state)
  ? process_historical_summaries_update(state)  # [Modified in Capella]
  process_participation_flag_updates(state)
  process_sync_committee_updates(state)

  ok()

# https://github.com/ethereum/consensus-specs/blob/v1.6.0-alpha.1/specs/fulu/beacon-chain.md#modified-process_epoch
proc process_epoch*(
    cfg: RuntimeConfig, state: var fulu.BeaconState,
    flags: UpdateFlags, cache: var StateCache, info: var altair.EpochInfo):
    Result[void, cstring] =
  let epoch = get_current_epoch(state)
  info.init(state, cache)

  process_justification_and_finalization(state, info.balances, flags)

  # state.slot hasn't been incremented yet.
  if strictVerification in flags:
    # Rule 2/3/4 finalization results in the most pessimal case. The other
    # three finalization rules finalize more quickly as long as the any of
    # the finalization rules triggered.
    if (epoch >= 2 and state.current_justified_checkpoint.epoch + 2 < epoch) or
       (epoch >= 3 and state.finalized_checkpoint.epoch + 3 < epoch):
      fatal "The network did not finalize",
             epoch, finalizedEpoch = state.finalized_checkpoint.epoch
      quit 1

  process_inactivity_updates(cfg, state, info)
  process_rewards_and_penalties(cfg, state, info)
  ? process_registry_updates(cfg, state, cache)  # [Modified in Electra:EIP7251]
  process_slashings(state, info.balances.current_epoch)
  process_eth1_data_reset(state)
  ? process_pending_deposits(cfg, state, cache)  # [New in Electra:EIP7251]
  ? process_pending_consolidations(cfg, state)   # [New in Electra:EIP7251]
  process_effective_balance_updates(state)  # [Modified in Electra:EIP7251]
  process_slashings_reset(state)
  process_randao_mixes_reset(state)
  ? process_historical_summaries_update(state)  # [Modified in Capella]
  process_participation_flag_updates(state)
  process_sync_committee_updates(state)
  ? process_proposer_lookahead(state, cache) # [New in Fulu:EIP7917]

  ok()

# https://github.com/ethereum/consensus-specs/blob/v1.7.0-alpha.12/specs/gloas/beacon-chain.md#modified-process_epoch
# https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.4/specs/heze/beacon-chain.md#modified-process_epoch
proc process_epoch*(
    cfg: RuntimeConfig, state: var (gloas.BeaconState | heze.BeaconState),
    flags: UpdateFlags, cache: var StateCache, info: var altair.EpochInfo):
    Result[void, cstring] =
  let epoch = get_current_epoch(state)
  info.init(state, cache)

  process_justification_and_finalization(state, info.balances, flags)

  # state.slot hasn't been incremented yet.
  if strictVerification in flags:
    # Rule 2/3/4 finalization results in the most pessimal case. The other
    # three finalization rules finalize more quickly as long as the any of
    # the finalization rules triggered.
    if (epoch >= 2 and state.current_justified_checkpoint.epoch + 2 < epoch) or
       (epoch >= 3 and state.finalized_checkpoint.epoch + 3 < epoch):
      fatal "The network did not finalize",
             epoch, finalizedEpoch = state.finalized_checkpoint.epoch
      quit 1

  process_inactivity_updates(cfg, state, info)
  process_rewards_and_penalties(cfg, state, info)
  ? process_registry_updates(cfg, state, cache)  # [Modified in Electra:EIP7251]
  process_slashings(state, info.balances.current_epoch)
  when typeof(state).kind < ConsensusFork.Heze:
    process_eth1_data_reset(state)
  ? process_pending_deposits(cfg, state, cache)
  ? process_pending_consolidations(cfg, state)
  ? process_builder_pending_payments(cfg, state, cache)  # [New in Gloas:EIP7732]
  process_effective_balance_updates(state)
  process_slashings_reset(state)
  process_randao_mixes_reset(state)
  ? process_historical_summaries_update(state)
  process_participation_flag_updates(state)
  process_sync_committee_updates(state)
  ? process_proposer_lookahead(state, cache)
  process_ptc_window(state, cache) # [New in Gloas:EIP7732]
  ok()

# https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/izar/beacon-chain.md#modified-process_epoch
proc process_epoch*(
    cfg: RuntimeConfig, state: var izar.BeaconState,
    flags: UpdateFlags, cache: var StateCache, info: var altair.EpochInfo):
    Result[void, cstring] =
  let epoch = get_current_epoch(state)
  info.init(state, cache)

  process_justification_and_finalization(state, flags)

  # state.slot hasn't been incremented yet.
  if strictVerification in flags:
    # Rule 2/3/4 finalization results in the most pessimal case. The other
    # three finalization rules finalize more quickly as long as the any of
    # the finalization rules triggered.
    if (epoch >= 2 and state.current_justified_checkpoint.epoch + 2 < epoch) or
       (epoch >= 3 and state.finalized_checkpoint.epoch + 3 < epoch):
      fatal "The network did not finalize",
             epoch, finalizedEpoch = state.finalized_checkpoint.epoch
      quit 1

  process_inactivity_updates(cfg, state, info)
  process_rewards_and_penalties(cfg, state, info)
  ? process_registry_updates(cfg, state, cache)
  process_slashings(state, info.balances.current_epoch)
  ? process_pending_deposits(cfg, state, cache)
  ? process_pending_consolidations(cfg, state)
  ? process_builder_pending_payments(cfg, state, cache)
  process_effective_balance_updates(state)
  process_slashings_reset(state)
  process_randao_mixes_reset(state)
  ? process_historical_summaries_update(state)
  process_participation_flag_updates(state)
  # [Modified in Izar:EIP8390]
  # Removed `process_sync_committee_updates`
  ? process_proposer_lookahead(state, cache)
  process_attesting_set_update(cfg, state, cache)  # [New in Izar:EIP8558]
  process_ptc_window(state, cache)
  ok()

type
  # https://ethereum.github.io/beacon-APIs/#/Rewards/getAttestationsRewards
  IdealAttestationReward* = object
    effective_balance*: Gwei
    head*: Gwei
    target*: Gwei
    source*: Gwei

  TotalAttestationReward* = object
    validator_index*: ValidatorIndex
    # Rewards and penalties for a flag are reported as a single signed value,
    # penalties being negative
    head*: int64
    target*: int64
    source*: int64
    inactivity*: int64

  AttestationRewards* = object
    ideal_rewards*: seq[IdealAttestationReward]
    total_rewards*: seq[TotalAttestationReward]

proc get_attestation_rewards*(
    cfg: RuntimeConfig,
    state: var (altair.BeaconState | bellatrix.BeaconState |
                capella.BeaconState | deneb.BeaconState | electra.BeaconState |
                fulu.BeaconState | gloas.BeaconState | heze.BeaconState |
                izar.BeaconState),
    cache: var StateCache, flags: UpdateFlags,
    filter: HashSet[ValidatorIndex]): AttestationRewards =
  ## Compute the attestation rewards of the epoch which `state` is about to
  ## leave: `state` must be at the last slot of that epoch with the epoch
  ## transition not yet applied, and gets advanced through the parts of that
  ## transition which the rewards depend on.
  ##
  ## `filter` restricts `total_rewards` to the given validators, an empty set
  ## reports all of the eligible ones. `ideal_rewards` covers the effective
  ## balances present in `total_rewards`.
  var info: altair.EpochInfo
  info.init(state, cache)
  when typeof(state).kind >= ConsensusFork.Izar:
    debugIzarComment "ideal rewards need Izar weights and orbit scaling"
    process_justification_and_finalization(state, flags)
  else:
    process_justification_and_finalization(state, info.balances, flags)
  process_inactivity_updates(cfg, state, info)

  let
    base_reward_per_increment = get_base_reward_per_increment(
      when typeof(state).kind >= ConsensusFork.Izar:
        get_total_active_stake(state)
      else:
        info.balances.current_epoch)
    finality_delay = get_finality_delay(state)
    active_increments = get_active_increments(info)
    participating_increments = [
      get_unslashed_participating_increment(info, TIMELY_SOURCE_FLAG_INDEX),
      get_unslashed_participating_increment(info, TIMELY_TARGET_FLAG_INDEX),
      get_unslashed_participating_increment(info, TIMELY_HEAD_FLAG_INDEX)]

  var
    total_rewards: seq[TotalAttestationReward]
    ideal_rewards: seq[IdealAttestationReward]
    reported: HashSet[ValidatorIndex]
    effective_balances: HashSet[uint64]

  template effective_balance(vidx: ValidatorIndex): uint64 =
    uint64(state.validators.item(vidx).effective_balance)

  for vidx, source_reward, target_reward, head_reward, source_penalty,
      target_penalty, inactivity_penalty in get_flag_and_inactivity_deltas(
        cfg, state, base_reward_per_increment, info, finality_delay):
    if len(filter) > 0 and vidx notin filter:
      continue
    total_rewards.add TotalAttestationReward(
      validator_index: vidx,
      head: int64(head_reward),
      target: int64(target_reward) - int64(target_penalty),
      source: int64(source_reward) - int64(source_penalty),
      inactivity: -int64(inactivity_penalty))
    effective_balances.incl effective_balance(vidx)
    if len(filter) > 0:
      reported.incl vidx

  # Validators which are not eligible for rewards this epoch are not covered by
  # the deltas above, but are still reported when explicitly requested
  if len(filter) > 0:
    for vidx in filter:
      if vidx notin reported:
        total_rewards.add TotalAttestationReward(validator_index: vidx)
        effective_balances.incl effective_balance(vidx)

  for balance in effective_balances:
    let base_reward =
      (balance div EFFECTIVE_BALANCE_INCREMENT) * base_reward_per_increment

    template ideal_reward(flag: untyped): Gwei =
      get_flag_index_reward(
        state, base_reward, active_increments,
        participating_increments[ord(flag)],
        PARTICIPATION_FLAG_WEIGHTS[flag], finality_delay)

    ideal_rewards.add IdealAttestationReward(
      effective_balance: Gwei(balance),
      head: ideal_reward(TIMELY_HEAD_FLAG_INDEX),
      target: ideal_reward(TIMELY_TARGET_FLAG_INDEX),
      source: ideal_reward(TIMELY_SOURCE_FLAG_INDEX))

  AttestationRewards(
    ideal_rewards: ideal_rewards, total_rewards: total_rewards)
