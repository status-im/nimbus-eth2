# beacon_chain
# Copyright (c) 2018-2027 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

# State transition, as described in
# https://github.com/ethereum/consensus-specs/blob/v1.6.0-alpha.0/specs/phase0/beacon-chain.md#beacon-chain-state-transition-function
#
# The entry point is `state_transition` which is at the bottom of the file!
#
# General notes about the code:
# * Weird styling - the sections taken from the spec use python styling while
#   the others use NEP-1 - helps grepping identifiers in spec
# * When updating the code, add TODO sections to mark where there are clear
#   improvements to be made - other than that, keep things similar to spec unless
#   motivated by security or performance considerations
#
# Performance notes:
# * The state transition is used in two contexts: to verify that incoming blocks
#   are correct and to replay existing blocks from database. Incoming blocks
#   are processed one-by-one while replay happens multiple blocks at a time.
# * Although signature verification is the slowest operation in the state
#   state transition, we skip it during replay - this is also when we repeatedly
#   call the state transition, making the non-signature part of the code
#   important from a performance point of view.
# * It's important to start with a prefilled cache - generating the shuffled
#   list of active validators is generally very slow.
# * Throughout, the code is affected by inefficient for loop codegen, meaning
#   that we have to iterate over indices and pick out the value manually:
#   https://github.com/nim-lang/Nim/issues/14421
# * Throughout, we're affected by inefficient `let` borrowing, meaning we
#   often have to take the address of a sequence item due to the above - look
#   for `let ... = addr sequence[idx]`
# * Throughout, we're affected by the overloading rules that prefer a `var`
#   overload to a non-var overload - look for `asSeq()` - when the `var`
#   overload is used, the hash tree cache is cleared, which, aside from being
#   slow itself, causes additional processing to recalculate the Merkle tree.

import
  std/[sets, tables],
  chronicles,
  results,
  stew/objects,
  ../extras,
  ./[
    beaconstate, eth2_merkleization, forks, helpers, signatures,
    state_transition_block, state_transition_epoch, validator,
  ]

from std/sequtils import filterIt

export results, extras, state_transition_block

logScope:
  topics = "state_transition"

# https://github.com/ethereum/consensus-specs/blob/v1.5.0-alpha.8/specs/phase0/beacon-chain.md#beacon-chain-state-transition-function
proc verify_block_signature(
    state: ForkyBeaconState, signed_block: SomeForkySignedBeaconBlock):
    Result[void, cstring] =
  when signed_block is izar.SigVerifiedSignedBeaconBlock or
      signed_block is izar.TrustedSignedBeaconBlock:
    # XMSS signatures carry no `TrustedSig` marker
    ok()
  else:
    let
      proposer_index = signed_block.message.proposer_index
    if proposer_index >= state.validators.lenu64:
      return err("block: invalid proposer index")

    if not verify_block_signature(
        state.fork, state.genesis_validators_root, signed_block.message.slot,
        signed_block.root, state.validators[proposer_index].pubkey,
        signed_block.signature):
      return err("block: signature verification failed")

    ok()

# https://github.com/ethereum/consensus-specs/blob/v1.5.0-beta.4/specs/phase0/beacon-chain.md#beacon-chain-state-transition-function
func verifyStateRoot(
    state: ForkyBeaconState,
    blck: ForkyBeaconBlock | ForkySigVerifiedBeaconBlock):
    Result[void, cstring] =
  # This is inlined in state_transition(...) in spec.
  let state_root = hash_tree_root(state)
  if state_root != blck.state_root:
    err("block: state root verification failed")
  else:
    ok()

func verifyStateRoot(
    state: ForkyBeaconState, blck: ForkyTrustedBeaconBlock):
    Result[void, cstring] =
  # This is inlined in state_transition(...) in spec.
  ok()

type
  RollbackProc* = proc() {.gcsafe, noSideEffect, raises: [].}
  RollbackForkedHashedProc* =
    proc(state: var ForkedHashedBeaconState) {.gcsafe, noSideEffect, raises: [].}

func noRollback*() =
  trace "Skipping rollback of broken state"

# Hashed-state transition functions
# ---------------------------------------------------------------

# https://github.com/ethereum/consensus-specs/blob/v1.4.0-alpha.3/specs/phase0/beacon-chain.md#beacon-chain-state-transition-function
func process_slot*(
    state: var (phase0.BeaconState | altair.BeaconState |
                bellatrix.BeaconState | capella.BeaconState |
                deneb.BeaconState | electra.BeaconState | fulu.BeaconState),
    pre_state_root: Eth2Digest) =
  # `process_slot` is the first stage of per-slot processing - it is run for
  # every slot, including epoch slots - it does not however update the slot
  # number! `pre_state_root` refers to the state root of the incoming
  # state before any slot processing has been done.

  # Cache state root
  state.state_roots[state.slot mod SLOTS_PER_HISTORICAL_ROOT] = pre_state_root

  # Cache latest block header state root
  if state.latest_block_header.state_root == ZERO_HASH:
    state.latest_block_header.state_root = pre_state_root

  # Cache block root
  state.block_roots[state.slot mod SLOTS_PER_HISTORICAL_ROOT] =
    hash_tree_root(state.latest_block_header)

# https://github.com/ethereum/consensus-specs/blob/v1.6.0-alpha.6/specs/gloas/beacon-chain.md#modified-process_slot
func process_slot*(
    state: var (gloas.BeaconState | heze.BeaconState | izar.BeaconState),
    pre_state_root: Eth2Digest) =
  # `process_slot` is the first stage of per-slot processing - it is run for
  # every slot, including epoch slots - it does not however update the slot
  # number! `pre_state_root` refers to the state root of the incoming
  # state before any slot processing has been done.

  # Cache state root
  state.state_roots[state.slot mod SLOTS_PER_HISTORICAL_ROOT] = pre_state_root

  # Cache latest block header state root
  if state.latest_block_header.state_root == ZERO_HASH:
    state.latest_block_header.state_root = pre_state_root

  # Cache block root
  state.block_roots[state.slot mod SLOTS_PER_HISTORICAL_ROOT] =
    hash_tree_root(state.latest_block_header)

  # [New in Gloas:EIP7732]
  # Unset the next payload availability
  clearBit(
    state.execution_payload_availability,
    (state.slot + 1) mod SLOTS_PER_HISTORICAL_ROOT)

func clear_epoch_from_cache(cache: var StateCache, epoch: Epoch) =
  cache.total_active_balance.del epoch
  cache.total_active_stake.del epoch
  cache.total_core_balance.del epoch
  cache.shuffled_active_validator_indices.del epoch

  for slot in epoch.slots():
    cache.beacon_proposer_indices.del slot

# https://github.com/ethereum/consensus-specs/blob/v1.4.0-beta.6/specs/phase0/beacon-chain.md#beacon-chain-state-transition-function
proc advance_slot(
    cfg: RuntimeConfig,
    state: var ForkyBeaconState, previous_slot_state_root: Eth2Digest,
    flags: UpdateFlags, cache: var StateCache, info: var ForkyEpochInfo):
    Result[void, cstring] =
  # Do the per-slot and potentially the per-epoch processing, then bump the
  # slot number - we've now arrived at the slot state on top of which a block
  # optionally can be applied.
  process_slot(state, previous_slot_state_root)

  info.clear()

  # Process epoch on the start slot of the next epoch
  let is_epoch_transition = (state.slot + 1).is_epoch
  if is_epoch_transition:
    # Note: Genesis epoch = 0, no need to test if before Genesis
    ? process_epoch(cfg, state, flags, cache, info)
    clear_epoch_from_cache(cache, (state.slot + 1).epoch)

  state.slot += 1

  ok()

# https://github.com/ethereum/consensus-specs/blob/3da78e0f1886539ed991758d1f278d6370a19f4d/specs/izar/fork.md#new-process_legacy_deposits
func process_legacy_deposits*(
    pre: heze.BeaconState, post: var izar.BeaconState) =
  ## Refund the pending deposits. Heze ignores the withdrawal credentials of a
  ## top-up, so its refund goes to the execution address of the validator, if
  ## it has one.
  if pre.pending_deposits.len == 0:
    return
  var validatorIndices: Table[ValidatorPubKey, int]
  for i, validator in pre.validators:
    validatorIndices[validator.pubkey] = i
  for deposit in pre.pending_deposits:
    var credentials = deposit.withdrawal_credentials
    validatorIndices.withValue(deposit.pubkey, index):
      let validator = pre.validators.item(index[])
      if has_execution_withdrawal_credential(validator):
        credentials = validator.withdrawal_credentials
    queue_legacy_deposit_refund(post, credentials, deposit.amount)

func xmssPubkeyOf(pq_data: heze.Bytes80): XMSSPubkey =
  ## `XMSSPubkey(pq_data[:40])`
  var pubkey: XMSSPubkey
  pubkey.data[0 ..< XMSS_PUBKEY_SIZE] =
    pq_data.data.toOpenArray(0, XMSS_PUBKEY_SIZE - 1)
  pubkey

func vrfRootOf(pq_data: heze.Bytes80): VRFRoot =
  ## `VRFRoot(pq_data[40:])`
  var vrf_root: VRFRoot
  vrf_root.data[0 ..< VRF_VALUE_SIZE] =
    pq_data.data.toOpenArray(XMSS_PUBKEY_SIZE, XMSS_PUBKEY_SIZE + VRF_VALUE_SIZE - 1)
  vrf_root

# https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/izar/fork.md#new-get_upgrade_sweep_threshold
func get_upgrade_sweep_threshold(
    pre: heze.BeaconState, registration: heze.ValidatorPQRegistration): Gwei =
  ## The sweep threshold for the validator of ``registration``: the one it
  ## registered, or its maximum effective balance when that is out of range,
  ## raised to its effective balance when below it.
  let
    validator = pre.validators.item(registration.validator_index)
    requested = Gwei(
      registration.sweep_threshold.uint64 * EFFECTIVE_BALANCE_INCREMENT.uint64)
    sweep_threshold =
      if requested < static(MIN_ACTIVATION_BALANCE.Gwei) or
          requested > static(MAX_EFFECTIVE_BALANCE_IZAR.Gwei):
        get_max_effective_balance(validator)
      else:
        requested
  max(sweep_threshold, validator.effective_balance)

# https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/izar/fork.md#new-upgrade_validators_to_izar
func upgrade_validators_to_izar(
    pre: heze.BeaconState, is_legacy: var seq[bool]): seq[PqValidator] =
  ## The validators with the keys of their finalized registrations. A
  ## validator without one gets an XMSS public key derived from its BLS public
  ## key and a zero VRF root.
  ## ``is_legacy`` is `is_legacy_validator` of each: whether it has the derived
  ## XMSS public key, which a registration may name as well.
  result = newSeqOfCap[PqValidator](pre.validators.len)
  for validator in pre.validators:
    # A validator with BLS withdrawal credentials gets no execution address,
    # and its balance is locked
    var execution_address: ExecutionAddress
    if has_execution_withdrawal_credential(validator):
      execution_address.data[0 .. 19] =
        validator.withdrawal_credentials.data.toOpenArray(12, 31)
    let version =
      if has_compounding_withdrawal_credential(validator):
        COMPOUNDING_VALIDATOR_VERSION
      elif has_eth1_withdrawal_credential(validator):
        ETH1_VALIDATOR_VERSION
      else:
        BLS_VALIDATOR_VERSION
    result.add PqValidator(
      version: version,
      pubkey: compute_legacy_xmss_pubkey(validator.pubkey),
      execution_address: execution_address,
      max_effective_balance:
        get_max_effective_balance(validator),
      effective_balance: validator.effective_balance,
      slashed: validator.slashed,
      activation_eligibility_epoch: validator.activation_eligibility_epoch,
      activation_epoch: validator.activation_epoch,
      exit_epoch: validator.exit_epoch,
      withdrawable_epoch: validator.withdrawable_epoch)

  is_legacy = newSeq[bool](result.len)
  for legacy in is_legacy.mitems:
    legacy = true
  let finalized_slot = pre.finalized_checkpoint.epoch.start_slot()
  for registration in pre.validator_pq_registrations:
    if registration.slot > finalized_slot:
      continue
    if registration.validator_index != registration.target_index:
      continue
    let
      index = registration.validator_index
      pubkey = xmssPubkeyOf(registration.pq_data)
    is_legacy[index] = pubkey ==
      compute_legacy_xmss_pubkey(pre.validators.item(index).pubkey)
    result[index].version = PQ_VALIDATOR_VERSION
    result[index].pubkey = pubkey
    result[index].vrf_root = vrfRootOf(registration.pq_data)
    result[index].max_effective_balance =
      get_upgrade_sweep_threshold(pre, registration)

# https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/izar/fork.md#new-is_valid_consolidation
func is_valid_consolidation(
    post: izar.BeaconState, is_legacy: openArray[bool],
    source_index, target_index: uint64): bool =
  let
    source_validator = post.validators.item(source_index)
    target_validator = post.validators.item(target_index)
  source_validator.activation_epoch <= get_current_epoch(post) and
    not source_validator.slashed and
    target_validator.exit_epoch == FAR_FUTURE_EPOCH and
    not is_legacy[target_index]

# https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/izar/fork.md#new-apply_consolidation
func apply_consolidation(
    pre: heze.BeaconState, post: var izar.BeaconState,
    source_index, target_index: uint64) =
  ## Move the balance of the source, less what its pending withdrawals lock,
  ## into the target, up to the sweep threshold of the target.
  func saturating_sub(a, b: Gwei): Gwei =
    if a > b: a - b else: 0.Gwei
  let
    target_capacity = saturating_sub(
      post.validators.item(target_index).max_effective_balance,
      post.balances.item(target_index))
    unlocked_balance = saturating_sub(
      post.balances.item(source_index),
      get_pending_balance_to_withdraw(pre, ValidatorIndex(source_index)))
    amount = min(target_capacity, unlocked_balance)
  decrease_balance(post, ValidatorIndex(source_index), amount)
  increase_balance(post, ValidatorIndex(target_index), amount)

# https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/izar/fork.md#new-process_consolidations
func process_consolidations(
    pre: heze.BeaconState, post: var izar.BeaconState,
    is_legacy: openArray[bool]) =
  ## Apply the pending consolidations, then those via PQ registration, without
  ## churn.
  template consolidate(source_index, target_index: uint64) =
    if is_valid_consolidation(post, is_legacy, source_index, target_index):
      apply_consolidation(pre, post, source_index, target_index)

  for consolidation in pre.pending_consolidations:
    consolidate(consolidation.source_index, consolidation.target_index)

  let finalized_slot = pre.finalized_checkpoint.epoch.start_slot()
  for registration in pre.validator_pq_registrations:
    if registration.slot > finalized_slot:
      continue
    if registration.validator_index == registration.target_index:
      continue
    if pre.validators.item(registration.validator_index).exit_epoch !=
        FAR_FUTURE_EPOCH:
      continue
    consolidate(registration.validator_index, registration.target_index)

# https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/izar/fork.md#new-initiate_legacy_validator_exits
func initiate_legacy_validator_exits(
    cfg: RuntimeConfig, pre: heze.BeaconState, post: var izar.BeaconState,
    is_legacy: openArray[bool]) =
  let
    current_epoch = get_current_epoch(post)
    withdrawable_epoch =
      current_epoch + cfg.UNREGISTERED_VALIDATOR_WITHDRAWABILITY_DELAY
  for index in 0 ..< pre.validators.len:
    if not is_legacy[index]:
      continue
    let pre_validator = pre.validators.item(index)
    # A slashed validator keeps its withdrawable epoch, so that
    # `process_slashings` still applies its penalty
    if pre_validator.slashed:
      continue
    if pre_validator.withdrawable_epoch < current_epoch:
      continue

    template post_validator: untyped = post.validators.mitem(index)
    if pre_validator.exit_epoch == FAR_FUTURE_EPOCH:
      post_validator.exit_epoch = current_epoch
      post_validator.withdrawable_epoch = withdrawable_epoch
    else:
      if pre_validator.exit_epoch > current_epoch:
        post_validator.exit_epoch = current_epoch
      if pre_validator.withdrawable_epoch < withdrawable_epoch:
        post_validator.withdrawable_epoch = withdrawable_epoch

# https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/izar/fork.md#new-get_eligible_builder_pq_registrations
func get_eligible_builder_pq_registrations(
    pre: heze.BeaconState): Table[ValidatorPubKey, XMSSPubkey] =
  ## The registrations of builders that have not initiated an exit.
  var not_exiting_builder_pubkeys: HashSet[ValidatorPubKey]
  for builder in pre.builders:
    if builder.withdrawable_epoch == FAR_FUTURE_EPOCH:
      not_exiting_builder_pubkeys.incl builder.pubkey
  for registration in pre.builder_pq_registrations:
    if registration.builder_pubkey in not_exiting_builder_pubkeys:
      result[registration.builder_pubkey] =
        XMSSPubkey(data: registration.pq_data.data)

# https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/izar/fork.md#new-upgrade_builders_to_izar
func upgrade_builders_to_izar(
    pre: heze.BeaconState, registered: Table[ValidatorPubKey, XMSSPubkey]):
    seq[PqBuilder] =
  ## The builders with their XMSS public keys. An unregistered builder gets a
  ## key derived from its BLS public key and is exited.
  let epoch = get_current_epoch(pre)
  result = newSeqOfCap[PqBuilder](pre.builders.len)
  for builder in pre.builders:
    var
      pubkey: XMSSPubkey
      withdrawable_epoch = builder.withdrawable_epoch
    if builder.pubkey in registered:
      pubkey = registered.getOrDefault(builder.pubkey)
    else:
      pubkey = compute_legacy_xmss_pubkey(builder.pubkey)
      withdrawable_epoch = min(builder.withdrawable_epoch, epoch)
    result.add PqBuilder(
      pubkey: pubkey,
      version: builder.version,
      execution_address: builder.execution_address,
      balance: builder.balance,
      deposit_epoch: builder.deposit_epoch,
      withdrawable_epoch: withdrawable_epoch)

# https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/izar/fork.md#new-process_builder_payments
func process_builder_payments(
    pre: heze.BeaconState, post: var izar.BeaconState,
    registered: Table[ValidatorPubKey, XMSSPubkey], quorum: uint64) =
  ## The pending payments of unregistered builders that reached ``quorum`` are
  ## paid out, and the others of theirs are cleared.
  post.builder_pending_withdrawals = pre.builder_pending_withdrawals
  post.builder_pending_payments = pre.builder_pending_payments
  for i in 0 ..< pre.builder_pending_payments.len:
    let payment = pre.builder_pending_payments.item(i)
    if payment.withdrawal.amount == 0.Gwei:
      continue
    if pre.builders.item(payment.withdrawal.builder_index).pubkey in
        registered:
      continue
    if distinctBase(payment.weight) >= quorum:
      discard post.builder_pending_withdrawals.add payment.withdrawal
    post.builder_pending_payments[i] = default(BuilderPendingPayment)

# https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/izar/fork.md#upgrading-the-state
func upgrade_to_izar*(
    cfg: RuntimeConfig, pre: heze.BeaconState, cache: var StateCache):
    izar.BeaconState =
  ## A validator takes the keys of its finalized Heze PQ registration, and a
  ## builder those of its registration; one without takes the legacy key
  ## derived from its BLS public key, and is exited. Consolidations into a
  ## registered validator are applied without churn, up to its sweep threshold.
  ## Pending deposits are refunded.
  let epoch = get_current_epoch(pre)
  var is_legacy: seq[bool]
  let
    validators = upgrade_validators_to_izar(pre, is_legacy)
    registered_builders = get_eligible_builder_pq_registrations(pre)
    builders = upgrade_builders_to_izar(pre, registered_builders)
    # Of the state before the upgrade, whose balances the cache may hold
    quorum = get_builder_payment_quorum_threshold(pre, cache)

  # On the heap: the state does not fit the stack limit
  let post = (ref izar.BeaconState)(
    genesis_time: pre.genesis_time,
    genesis_validators_root: pre.genesis_validators_root,
    slot: pre.slot,
    fork: Fork(
      previous_version: pre.fork.current_version,
      current_version: cfg.IZAR_FORK_VERSION,
      epoch: epoch),
    latest_block_header: pre.latest_block_header,
    block_roots: pre.block_roots,
    state_roots: pre.state_roots,
    historical_roots: pre.historical_roots,
    validators: HashSeq[PqValidator].init(validators),
    balances: pre.balances,
    randao_mixes: pre.randao_mixes,
    slashings: pre.slashings,
    previous_epoch_participation: pre.previous_epoch_participation,
    current_epoch_participation: pre.current_epoch_participation,
    justification_bits: pre.justification_bits,
    previous_justified_checkpoint: pre.previous_justified_checkpoint,
    current_justified_checkpoint: pre.current_justified_checkpoint,
    finalized_checkpoint: pre.finalized_checkpoint,
    inactivity_scores: pre.inactivity_scores,
    latest_block_hash: pre.latest_block_hash,
    next_withdrawal_index: pre.next_withdrawal_index,
    next_withdrawal_validator_index: pre.next_withdrawal_validator_index,
    historical_summaries: pre.historical_summaries,
    # [Modified in Izar:EIP8394] The queue of validator deposits starts empty,
    # without accumulated churn
    deposit_balance_to_consume: 0.Gwei,
    exit_balance_to_consume: pre.exit_balance_to_consume,
    earliest_exit_epoch: pre.earliest_exit_epoch,
    consolidation_balance_to_consume: pre.consolidation_balance_to_consume,
    earliest_consolidation_epoch: pre.earliest_consolidation_epoch,
    builders: HashSeq[PqBuilder].init(builders),
    next_withdrawal_builder_index: pre.next_withdrawal_builder_index,
    execution_payload_availability: pre.execution_payload_availability,
    latest_execution_payload_bid: pre.latest_execution_payload_bid,
    payload_expected_withdrawals: pre.payload_expected_withdrawals)

  process_consolidations(pre, post[], is_legacy)
  # https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/izar/fork.md#new-process_legacy_partial_withdrawals
  post.pending_partial_withdrawals =
    HashSeq[PendingPartialWithdrawal].init(
      pre.pending_partial_withdrawals.asSeq.filterIt(
        not is_legacy[it.validator_index]))
  initiate_legacy_validator_exits(cfg, pre, post[], is_legacy)
  process_builder_payments(pre, post[], registered_builders, quorum)
  # Refunds come after the payouts to builders
  process_legacy_deposits(pre, post[])
  process_effective_balance_updates(post[])

  # [Modified in Izar] Each committee of the window keeps its first
  # `PTC_SIZE_IZAR` members
  static: doAssert PTC_SIZE_IZAR <= PTC_SIZE
  for i in 0 ..< pre.ptc_window.len:
    for j in 0'u64 ..< PTC_SIZE_IZAR:
      post.ptc_window.data[i].data[j] = pre.ptc_window.data[i].data[j]
    clearCaches(post.ptc_window, i.Limit)

  # The cached shufflings and balances are of the active validators, not of
  # the attesting sets
  cache.clear()

  # [New in Izar:EIP8558]
  initialize_attesting_sets(cfg, post[], cache)

  # [New in Izar:EIP8558] The proposers are of the attesting candidates
  for i in 0'u64 .. MIN_SEED_LOOKAHEAD:
    let proposers = get_beacon_proposer_indices(post[], epoch + i)
    for j in 0'u64 ..< SLOTS_PER_EPOCH:
      if proposers[j].isSome:
        post.proposer_lookahead.mitem(i * SLOTS_PER_EPOCH + j) =
          proposers[j].get.uint64

  # [New in Izar:EIP8558] Redraw the PTC of the upgrade epoch and the next from
  # the upgraded state
  for offset in SLOTS_PER_EPOCH ..< post.ptc_window.lenu64:
    let slot = epoch.start_slot + offset - SLOTS_PER_EPOCH
    clearCaches(post.ptc_window, offset.Limit)
    var i = 0
    for idx in compute_ptc(post[], slot, cache):
      post.ptc_window.data[offset][i] = uint64(idx)
      inc i

  post[]

func hasIzarAttestingCandidates(pre: heze.BeaconState): bool =
  ## Whether `upgrade_to_izar` leaves validators to propose and attest in each
  ## slot of the epoch of the upgrade and of the next. Those without a finalized
  ## registration are exited, which can be most or all of them on a branch that
  ## has finalized few or none, e.g., when advancing an old head while syncing.
  ## The spec has no state after the upgrade then: `compute_ptc` fails for a
  ## slot without attesters.
  let
    epoch = get_current_epoch(pre)
    finalized_slot = pre.finalized_checkpoint.epoch.start_slot()
  var
    current, next: uint64
    seen = newSeq[bool](pre.validators.len)
  for registration in pre.validator_pq_registrations:
    let index = registration.validator_index
    if registration.slot > finalized_slot or index != registration.target_index:
      continue
    let validator = pre.validators.item(index)
    if validator.slashed or
        xmssPubkeyOf(registration.pq_data) ==
          compute_legacy_xmss_pubkey(validator.pubkey):
      continue
    if seen[index]:
      continue
    seen[index] = true
    if is_active_validator(validator, epoch):
      inc current
    if is_active_validator(validator, epoch + 1):
      inc next
    # Each slot has an attester from this many on
    if current >= SLOTS_PER_EPOCH and next >= SLOTS_PER_EPOCH:
      return true
  false

{.push warning[ProveField]:off.}  # https://github.com/nim-lang/Nim/issues/22060
func maybeUpgradeState*(
    cfg: RuntimeConfig, state: var ForkedHashedBeaconState, cache: var StateCache
): Result[void, cstring] =
  let curFork = cfg.consensusForkAtEpoch(state.slot.epoch)

  if state.kind < curFork:
    # Typically, only one upgrade is done here but when generating a genesis
    # state that starts at a later fork, we'll start at phase0 and move through
    # all the forks
    while state.kind < curFork:
      withState(state):
        when consensusFork == ConsensusFork.Heze:
          if not state.hezeData.data.hasIzarAttestingCandidates():
            return err("upgrade_to_izar: too few registered validators are active")
          let newState =
            (ref ForkedHashedBeaconState)(kind: ConsensusFork.Izar)
          newState[].izarData.data =
            upgrade_to_izar(cfg, state.hezeData.data, cache)
          state = move(newState[])
        elif consensusFork == ConsensusFork.Izar:
          raiseAssert "No fork is scheduled after PQ"
        elif consensusFork < high(ConsensusFork):
          const nextFork = succ(consensusFork)
          let newState = (ref ForkedHashedBeaconState)(kind: nextFork)
          newState[].forky(nextFork).data =
            upgrade_to_next(cfg, state.forky(consensusFork).data, cache)
          state = move(newState[])

    withState(state):
      forkyState.root = hash_tree_root(forkyState.data)

  ok()
{.pop.}

{.push warning[ProveField]:off.}  # https://github.com/nim-lang/Nim/issues/22060
proc process_slots*(
    cfg: RuntimeConfig, state: var ForkedHashedBeaconState, slot: Slot,
    cache: var StateCache, info: var ForkedEpochInfo, flags: UpdateFlags):
    Result[void, cstring] =
  if not (state.slot < slot):
    if slotProcessed notin flags or state.slot != slot:
      return err("process_slots: cannot rewind state to past slot")

  # Update the state so its slot matches that of the block
  while state.slot < slot:
    withState(state):
      withEpochInfo(forkyState.data, info):
        ? advance_slot(
          cfg, forkyState.data, forkyState.root, flags, cache, info)

      if skipLastStateRootCalculation notin flags or
          forkyState.data.slot < slot:
        # Don't update state root for the slot of the block if going to process
        # block after
        forkyState.root = hash_tree_root(forkyState.data)

    ? maybeUpgradeState(cfg, state, cache)

  ok()
{.pop.}

proc state_transition_block_aux(
    cfg: RuntimeConfig,
    state: var ForkyHashedBeaconState,
    signedBlock: SomeForkySignedBeaconBlock | ForkySignedBlindedBeaconBlock,
    cache: var StateCache, flags: UpdateFlags): Result[BlockRewards, cstring] =
  # Block updates - these happen when there's a new block being suggested
  # by the block proposer. Every actor in the network will update its state
  # according to the contents of this block - but first they will validate
  # that the block is sane.
  if skipBlsValidation notin flags:
    ? verify_block_signature(state.data, signedBlock)

  trace "state_transition: processing block, signature passed",
    signature = shortLog(signedBlock.signature),
    blockRoot = shortLog(signedBlock.root)

  let blockRewards =
    ? process_block(cfg, state.data, signedBlock.message, flags, cache)

  if skipStateRootValidation notin flags:
    ? verifyStateRoot(state.data, signedBlock.message)

  # only blocks currently being produced have an empty state root - we use a
  # separate function for those
  doAssert not signedBlock.message.state_root.isZero,
    "see makeBeaconBlock for block production"
  state.root = signedBlock.message.state_root

  ok(blockRewards)

func noRollback*(state: var ForkedHashedBeaconState) =
  trace "Skipping rollback of broken state"

proc state_transition_block*(
    cfg: RuntimeConfig,
    state: var ForkedHashedBeaconState,
    signedBlock: SomeForkySignedBeaconBlock | ForkySignedBlindedBeaconBlock,
    cache: var StateCache, flags: UpdateFlags,
    rollback: RollbackForkedHashedProc): Result[BlockRewards, cstring] =
  ## `rollback` is called if the transition fails and the given state has been
  ## partially changed. If a temporary state was given to `state_transition`,
  ## it is safe to use `noRollback` and leave it broken, else the state
  ## object should be rolled back to a consistent state. If the transition fails
  ## before the state has been updated, `rollback` will not be called.
  doAssert not rollback.isNil, "use noRollback if it's ok to mess up state"

  let res = withState(state):
    when consensusFork == type(signedBlock).kind:
      state_transition_block_aux(cfg, forkyState, signedBlock, cache, flags)
    else:
      err("State/block fork mismatch")

  if res.isErr():
    rollback(state)

  res

proc state_transition*(
    cfg: RuntimeConfig,
    state: var ForkedHashedBeaconState,
    signedBlock: SomeForkySignedBeaconBlock | ForkySignedBlindedBeaconBlock,
    cache: var StateCache, info: var ForkedEpochInfo, flags: UpdateFlags,
    rollback: RollbackForkedHashedProc): Result[BlockRewards, cstring] =
  ## Apply a block to the state, advancing the slot counter as necessary. The
  ## given state must be of a lower slot, or, in case the `slotProcessed` flag
  ## is set, can be the slot state of the same slot as the block (where the
  ## slot state is the state without any block applied). To create a slot state,
  ## advance the state corresponding to the parent block using
  ## `process_slots`.
  ##
  ## To run the state transition function in preparation for block production,
  ## use `makeBeaconBlock` instead.
  ##
  ## `rollback` is called if the transition fails and the given state has been
  ## partially changed. If a temporary state was given to `state_transition`,
  ## it is safe to use `noRollback` and leave it broken, else the state
  ## object should be rolled back to a consistent state. If the transition fails
  ## before the state has been updated, `rollback` will not be called.
  ? process_slots(
      cfg, state, signedBlock.message.slot, cache, info,
      flags + {skipLastStateRootCalculation})

  state_transition_block(cfg, state, signedBlock, cache, flags, rollback)

template toList[A](attestations: seq[A]): auto =
  when A is phase0.Attestation:
    List[phase0.Attestation, Limit MAX_ATTESTATIONS](attestations)
  elif A is electra.Attestation:
    List[electra.Attestation, Limit MAX_ATTESTATIONS_ELECTRA](attestations)
  else:
    {.error: "Unknown attestation type".}

template toAttesterSlashings(
    changes: BeaconBlockValidatorChanges, consensusFork): auto =
  when consensusFork >= ConsensusFork.Gloas:
    changes.attester_slashings
  elif consensusFork >= ConsensusFork.Electra:
    List[electra.AttesterSlashing, Limit MAX_ATTESTER_SLASHINGS_ELECTRA](
      changes.attester_slashings.mapIt(
        downgrade_attester_slashing_to_electra(it)))
  else:
    default(List[phase0.AttesterSlashing, Limit MAX_ATTESTER_SLASHINGS])

template BeaconBlock(fork: ConsensusFork, EPOH: type): type =
  when EPOH is ForkyExecutionPayloadHeader:
    fork.BlindedBeaconBlock
  else:
    fork.BeaconBlock

proc makeBeaconBlockWithRewards*(
    cfg: RuntimeConfig,
    consensusFork: static ConsensusFork,
    state: var ForkyHashedBeaconState,
    cache: var StateCache,
    proposer_index: ValidatorIndex,
    randao_reveal: consensusFork.RandaoReveal,
    eth1_data: Eth1Data,
    graffiti: GraffitiBytes,
    attestations:
      seq[phase0.Attestation] | seq[electra.Attestation] |
      seq[gloas.Attestation] | seq[izar.Attestation],
    deposits: seq[Deposit],
    validator_changes: BeaconBlockValidatorChanges,
    sync_aggregate: SyncAggregate,
    execution_payload: ForkyExecutionPayloadOrHeader,
    verificationFlags: UpdateFlags,
    kzg_commitments: consensusFork.KzgCommitments,
    execution_requests: consensusFork.ExecutionRequests,
    signed_execution_payload_bid: consensusFork.SignedExecutionPayloadBid,
    payload_attestations: seq[PayloadAttestation],
    parent_execution_requests: consensusFork.ExecutionRequests =
      default(consensusFork.ExecutionRequests)
): Result[
    tuple[
      blck: consensusFork.BeaconBlock(typeof(execution_payload)),
      rewards: BlockRewards],
    cstring,
] =
  ## Create a block for the given state. The latest block applied to it will
  ## be used for the parent_root value, and the slot will be take from
  ## state.slot meaning process_slots must be called up to the slot for which
  ## the block is to be created.
  type
    MaybeBlindedBeaconBlock = consensusFork.BeaconBlock(type(execution_payload))
    MaybeBlindedBlockBody = typeof(declval(MaybeBlindedBeaconBlock).body)

  # https://github.com/ethereum/consensus-specs/blob/v1.7.5/specs/phase0/validator.md#preparing-for-a-beaconblock
  var blck = MaybeBlindedBeaconBlock(
    slot: state.data.slot,
    proposer_index: proposer_index.uint64,
    parent_root: state.latest_block_root,
    body: MaybeBlindedBlockBody(
      randao_reveal: randao_reveal,
      graffiti: graffiti,
      attestations:
        when consensusFork >= ConsensusFork.Izar:
          attestations
        elif consensusFork >= ConsensusFork.Gloas:
          toGloasAttestations(attestations)
        else:
          attestations.toList(),
    ),
  )

  when consensusFork >= ConsensusFork.Izar:
    debugIzarComment "needs `izar.ProposerSlashing`"
  else:
    blck.body.proposer_slashings =
      when consensusFork >= ConsensusFork.Gloas:
        validator_changes.proposer_slashings
      else:
        List[ProposerSlashing, Limit MAX_PROPOSER_SLASHINGS](
          validator_changes.proposer_slashings)
    blck.body.attester_slashings =
      validator_changes.toAttesterSlashings(consensusFork)
    blck.body.voluntary_exits =
      when consensusFork >= ConsensusFork.Gloas:
        validator_changes.voluntary_exits
      else:
        List[SignedVoluntaryExit, Limit MAX_VOLUNTARY_EXITS](
          validator_changes.voluntary_exits)

  when consensusFork < ConsensusFork.Heze:
    blck.body.eth1_data = eth1_data
    blck.body.deposits =
      when consensusFork == ConsensusFork.Gloas:
        deposits
      else:
        List[Deposit, Limit MAX_DEPOSITS](deposits)

  # https://github.com/ethereum/consensus-specs/blob/v1.7.5/specs/altair/validator.md#preparing-a-beaconblock
  when consensusFork in ConsensusFork.Altair ..< ConsensusFork.Izar:
    blck.body.sync_aggregate = sync_aggregate

  # https://github.com/ethereum/consensus-specs/blob/v1.6.0-alpha.0/specs/bellatrix/validator.md#block-proposal
  when consensusFork >= ConsensusFork.Bellatrix and
      consensusFork < ConsensusFork.Gloas:
    when execution_payload is ForkyExecutionPayloadHeader:
      blck.body.execution_payload_header = execution_payload
    else:
      blck.body.execution_payload = execution_payload

  # https://github.com/ethereum/consensus-specs/blob/v1.7.5/specs/capella/validator.md#block-proposal
  when consensusFork in ConsensusFork.Gloas ..< ConsensusFork.Izar:
    blck.body.bls_to_execution_changes = validator_changes.bls_to_execution_changes
  elif consensusFork in ConsensusFork.Capella ..< ConsensusFork.Gloas:
    blck.body.bls_to_execution_changes =
      capella.SignedBLSToExecutionChangeList(
        validator_changes.bls_to_execution_changes)

  # https://github.com/ethereum/consensus-specs/blob/v1.3.0/specs/deneb/validator.md#constructing-the-beaconblockbody
  when consensusFork >= ConsensusFork.Deneb and
      consensusFork < ConsensusFork.Gloas:
    blck.body.blob_kzg_commitments = kzg_commitments

  when consensusFork >= ConsensusFork.Electra and
      consensusFork < ConsensusFork.Gloas:
    blck.body.execution_requests = execution_requests

  when consensusFork >= ConsensusFork.Gloas:
    blck.body.signed_execution_payload_bid =
      signed_execution_payload_bid

  when consensusFork in ConsensusFork.Gloas ..< ConsensusFork.Izar:
    blck.body.payload_attestations = payload_attestations

  # https://github.com/ethereum/consensus-specs/blob/v1.7.0-alpha.12/specs/gloas/validator.md#parent-execution-requests
  when consensusFork >= ConsensusFork.Gloas:
    blck.body.parent_execution_requests = parent_execution_requests

  let rewards =
    ?process_block(cfg, state.data, blck.asSigVerified(), verificationFlags, cache)

  state.root = hash_tree_root(state.data)
  blck.state_root = state.root

  ok((blck: blck, rewards: rewards))

proc makeBeaconBlock*[EP: ForkyExecutionPayload | ForkyExecutionPayloadHeader](
    cfg: RuntimeConfig,
    consensusFork: static ConsensusFork,
    state: var ForkyHashedBeaconState,
    cache: var StateCache,
    proposer_index: ValidatorIndex,
    randao_reveal: consensusFork.RandaoReveal,
    eth1_data: Eth1Data,
    graffiti: GraffitiBytes,
    attestations:
      seq[phase0.Attestation] | seq[electra.Attestation] |
      seq[gloas.Attestation] | seq[izar.Attestation],
    deposits: seq[Deposit],
    validator_changes: BeaconBlockValidatorChanges,
    sync_aggregate: SyncAggregate,
    execution_payload: EP,
    verificationFlags: UpdateFlags,
    kzg_commitments: consensusFork.KzgCommitments,
    execution_requests: consensusFork.ExecutionRequests,
    signed_execution_payload_bid: consensusFork.SignedExecutionPayloadBid,
    payload_attestations: seq[PayloadAttestation],
    parent_execution_requests: consensusFork.ExecutionRequests =
      default(consensusFork.ExecutionRequests)
): Result[consensusFork.BeaconBlock, cstring] =
  ok (
    ?makeBeaconBlockWithRewards(
      cfg, consensusFork, state, cache, proposer_index, randao_reveal, eth1_data,
      graffiti, attestations, deposits, validator_changes, sync_aggregate,
      execution_payload, verificationFlags, kzg_commitments,
      execution_requests, signed_execution_payload_bid, payload_attestations,
      parent_execution_requests
    )
  ).blck

proc makeBeaconBlock*(
    cfg: RuntimeConfig,
    consensusFork: static ConsensusFork,
    state: var ForkyHashedBeaconState,
    cache: var StateCache,
    proposer_index: ValidatorIndex,
    randao_reveal: consensusFork.RandaoReveal,
    eth1_data: Eth1Data,
    graffiti: GraffitiBytes,
    attestations:
      seq[phase0.Attestation] | seq[electra.Attestation] |
      seq[gloas.Attestation] | seq[izar.Attestation],
    deposits: seq[Deposit],
    validator_changes: BeaconBlockValidatorChanges,
    sync_aggregate: SyncAggregate,
    eps: ForkyExecutionPayloadForSigning,
    verificationFlags: UpdateFlags,
    execution_requests: consensusFork.ExecutionRequests =
      default(consensusFork.ExecutionRequests),
    signed_execution_payload_bid: consensusFork.SignedExecutionPayloadBid,
    payload_attestations: seq[PayloadAttestation],
    parent_execution_requests: consensusFork.ExecutionRequests =
      default(consensusFork.ExecutionRequests)
): Result[consensusFork.BeaconBlock, cstring] =
  makeBeaconBlock(
    cfg, consensusFork, state, cache, proposer_index, randao_reveal, eth1_data,
    graffiti, attestations, deposits, validator_changes, sync_aggregate,
    eps.executionPayload, verificationFlags, eps.kzg_commitments,
    execution_requests, signed_execution_payload_bid, payload_attestations,
    parent_execution_requests
  )

# https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/izar/validator.md#constructing-the-beaconblockbody
proc makeBeaconBlockWithRewards*(
    cfg: RuntimeConfig,
    state: var izar.HashedBeaconState,
    cache: var StateCache,
    proposer_index: ValidatorIndex,
    randao_reveal: VRFProof,
    graffiti: GraffitiBytes,
    attestations: seq[izar.Attestation],
    validator_changes: PqBeaconBlockValidatorChanges,
    signed_execution_payload_bid: izar.SignedExecutionPayloadBid,
    parent_execution_requests: izar.ExecutionRequests,
    verificationFlags: UpdateFlags
): Result[tuple[blck: izar.BeaconBlock, rewards: BlockRewards], cstring] =
  ## Create a PQ block for the given state, which must have been advanced to
  ## the slot of the block.
  var blck = izar.BeaconBlock(
    slot: state.data.slot,
    proposer_index: proposer_index.uint64,
    parent_root: state.latest_block_root,
    body: izar.BeaconBlockBody(
      randao_reveal: randao_reveal,
      graffiti: graffiti,
      proposer_slashings: validator_changes.proposer_slashings,
      attester_slashings: validator_changes.attester_slashings,
      attestations: attestations,
      signed_execution_payload_bid: signed_execution_payload_bid,
      parent_execution_requests: parent_execution_requests))

  let rewards = ? process_block(
    cfg, state.data, blck.asSigVerified(), verificationFlags, cache)

  state.root = hash_tree_root(state.data)
  blck.state_root = state.root

  ok((blck: blck, rewards: rewards))
