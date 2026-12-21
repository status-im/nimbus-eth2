# beacon_chain
# Copyright (c) 2018-2026 Status Research & Development GmbH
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

from std/algorithm import sort
from std/sequtils import filterIt

export results, extras, state_transition_block

logScope:
  topics = "state_transition"

# https://github.com/ethereum/consensus-specs/blob/v1.5.0-alpha.8/specs/phase0/beacon-chain.md#beacon-chain-state-transition-function
proc verify_block_signature(
    state: ForkyBeaconState, signed_block: SomeForkySignedBeaconBlock):
    Result[void, cstring] =
  when signed_block is pq.SigVerifiedSignedBeaconBlock or
      signed_block is pq.TrustedSignedBeaconBlock:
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
    state: var (gloas.BeaconState | pq.BeaconState | heze.BeaconState | izar.BeaconState),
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

# https://github.com/ethereum/consensus-specs/blob/9954c20cef5b2e7978788f819f6b6e1db1d53a33/specs/izar/fork.md#new-compute_pending_deposits
func compute_pending_deposits*(
    pre: heze.BeaconState, validators: openArray[PqValidator]):
    seq[PendingDeposit] =
  ## The pending deposits after the fork.
  ## A deposit for an existing validator names that validator's XMSS key.
  ## A deposit whose key starts with 8 zero bytes names no BLS key.
  ## Such a deposit is dropped.
  var validatorIndices: Table[ValidatorPubKey, int]
  for i, validator in pre.validators:
    validatorIndices[validator.pubkey] = i
  for deposit in pre.pending_deposits:
    # A compressed BLS key never starts with 8 zero bytes, so an existing
    # validator never has such a key. A deposit that names an XMSS key is
    # not valid before the fork and is removed: it could otherwise create
    # the validator that a deposit behind it is refunded through.
    if not is_legacy_pubkey(deposit.pubkey):
      continue
    var renamed = deposit
    validatorIndices.withValue(deposit.pubkey, index):
      renamed.pubkey = toDepositPubkey(validators[index[]].pubkey)
    result.add renamed

# https://github.com/ethereum/consensus-specs/blob/9954c20cef5b2e7978788f819f6b6e1db1d53a33/specs/izar/fork.md#new-remove_unfinalized_pq_registrations
func remove_unfinalized_pq_registrations(pre: var heze.BeaconState) =
  ## Remove every validator and builder registration last written after the
  ## finalized slot of ``pre``.
  let finalized_slot = pre.finalized_checkpoint.epoch.start_slot()
  pre.validator_pq_registrations = HashSeq[heze.ValidatorPQRegistration].init(
    pre.validator_pq_registrations.asSeq.filterIt(it.slot <= finalized_slot))
  pre.builder_pq_registrations = HashSeq[heze.BuilderPQRegistration].init(
    pre.builder_pq_registrations.asSeq.filterIt(it.slot <= finalized_slot))

func xmssPubkeyOf(pq_data: heze.Bytes80): XMSSPubkey =
  ## `XMSSPubkey(pq_data[:40])`
  var pubkey: XMSSPubkey
  pubkey.blob[0 ..< XMSS_PUBKEY_SIZE] =
    pq_data.data.toOpenArray(0, XMSS_PUBKEY_SIZE - 1)
  pubkey

func vrfRootOf(pq_data: heze.Bytes80): VRFRoot =
  ## `VRFRoot(pq_data[40:])`
  var vrf_root: VRFRoot
  vrf_root.blob[0 ..< VRF_VALUE_SIZE] =
    pq_data.data.toOpenArray(XMSS_PUBKEY_SIZE, XMSS_PUBKEY_SIZE + VRF_VALUE_SIZE - 1)
  vrf_root

# https://github.com/ethereum/consensus-specs/blob/9954c20cef5b2e7978788f819f6b6e1db1d53a33/specs/izar/fork.md#new-get_validator_pq_registrations
func get_validator_pq_registrations(
    pre: heze.BeaconState): seq[heze.ValidatorPQRegistration] =
  ## The registrations of validators for themselves, except those whose XMSS
  ## public key is derived from the BLS public key of a validator: anyone can
  ## compute such a key, so two validators could share it.
  var legacy_pubkeys: HashSet[XMSSPubkey]
  for validator in pre.validators:
    legacy_pubkeys.incl compute_legacy_xmss_pubkey(validator.pubkey)
  for registration in pre.validator_pq_registrations:
    if registration.target_index == registration.validator_index and
        xmssPubkeyOf(registration.pq_data) notin legacy_pubkeys:
      result.add registration

# https://github.com/ethereum/consensus-specs/blob/9954c20cef5b2e7978788f819f6b6e1db1d53a33/specs/izar/fork.md#new-get_builder_pq_registrations
func get_builder_pq_registrations(
    pre: heze.BeaconState): Table[ValidatorPubKey, XMSSPubkey] =
  ## The builder registrations, except those whose XMSS public key is derived
  ## from the BLS public key of a builder.
  var legacy_pubkeys: HashSet[XMSSPubkey]
  for builder in pre.builders:
    legacy_pubkeys.incl compute_legacy_xmss_pubkey(builder.pubkey)
  for registration in pre.builder_pq_registrations:
    let pubkey = XMSSPubkey(blob: registration.pq_data.data)
    if pubkey notin legacy_pubkeys:
      result[registration.builder_pubkey] = pubkey

# https://github.com/ethereum/consensus-specs/blob/9954c20cef5b2e7978788f819f6b6e1db1d53a33/specs/izar/fork.md#new-get_upgrade_sweep_threshold
func get_upgrade_sweep_threshold(
    pre: heze.BeaconState, registration: heze.ValidatorPQRegistration): Gwei =
  ## The sweep threshold for the validator of ``registration``: the one it
  ## registered, or its maximum effective balance when that is out of range,
  ## raised to its effective balance when below it, so that a registration
  ## cannot withdraw counted stake without consuming churn.
  let
    validator = pre.validators.item(registration.validator_index)
    requested = Gwei(
      registration.sweep_threshold.uint64 * EFFECTIVE_BALANCE_INCREMENT.uint64)
    sweep_threshold =
      if requested < static(MIN_ACTIVATION_BALANCE.Gwei) or
          requested > static(MAX_EFFECTIVE_BALANCE_IZAR.Gwei):
        get_max_effective_balance(ConsensusFork.Heze, validator)
      else:
        requested
  max(sweep_threshold, validator.effective_balance)

# https://github.com/ethereum/consensus-specs/blob/9954c20cef5b2e7978788f819f6b6e1db1d53a33/specs/izar/fork.md#new-get_consolidation_targets
func get_consolidation_targets(
    pre: heze.BeaconState, registered: HashSet[uint64]):
    seq[tuple[source, target: uint64]] =
  ## The source and target of each consolidation into a validator that holds
  ## a registration for itself. Consolidations via PQ registration whose
  ## source has activated come first, ordered by the slot of their latest
  ## write and then by source index. Pending consolidations whose source is
  ## not slashed follow, in queue order.
  let epoch = get_current_epoch(pre)
  var registrations = pre.validator_pq_registrations.asSeq
  registrations.sort do (a, b: heze.ValidatorPQRegistration) -> int:
    cmp((a.slot.uint64, a.validator_index), (b.slot.uint64, b.validator_index))
  for registration in registrations:
    if registration.target_index == registration.validator_index:
      continue
    if registration.target_index notin registered:
      continue
    if pre.validators.item(registration.validator_index).activation_epoch >
        epoch:
      continue
    result.add (registration.validator_index, registration.target_index)
  for pending_consolidation in pre.pending_consolidations:
    if pre.validators.item(pending_consolidation.source_index).slashed:
      continue
    if pending_consolidation.target_index notin registered:
      continue
    result.add (
      pending_consolidation.source_index, pending_consolidation.target_index)

# https://github.com/ethereum/consensus-specs/blob/9954c20cef5b2e7978788f819f6b6e1db1d53a33/specs/izar/fork.md#new-apply_upgrade_consolidation
func apply_upgrade_consolidation(
    pre: var heze.BeaconState, source, target: uint64, amount: Gwei) =
  ## Move ``amount`` of ``source``'s balance into ``target``.
  increase_balance(pre, ValidatorIndex(target), amount)
  decrease_balance(pre, ValidatorIndex(source), amount)
  let
    balance = pre.balances.item(source)
    floored_balance =
      balance - balance mod static(Gwei(EFFECTIVE_BALANCE_INCREMENT))
  pre.validators.mitem(source).effective_balance =
    min(pre.validators.item(source).effective_balance, floored_balance)

# https://github.com/ethereum/consensus-specs/blob/9954c20cef5b2e7978788f819f6b6e1db1d53a33/specs/izar/fork.md#new-process_validator_pq_registrations
func process_validator_pq_registrations(
    pre: var heze.BeaconState,
    registrations: openArray[heze.ValidatorPQRegistration]):
    Table[uint64, Gwei] =
  ## Fix the sweep threshold of each validator that holds a registration for
  ## itself, then apply consolidations via PQ registration and pending
  ## consolidations into those validators, each up to the threshold of its
  ## target and without churn. Return the thresholds.
  var registered: HashSet[uint64]
  for registration in registrations:
    result[registration.validator_index] =
      get_upgrade_sweep_threshold(pre, registration)
    registered.incl registration.validator_index
  var sources, targets: HashSet[uint64]
  for (source, target) in get_consolidation_targets(pre, registered):
    sources.incl source
    let threshold = result.getOrDefault(target)
    if pre.balances.item(target) >= threshold:
      continue
    let amount = min(
      pre.balances.item(source), threshold - pre.balances.item(target))
    apply_upgrade_consolidation(pre, source, target, amount)
    targets.incl target
  # A pending consolidation considered above leaves the queue
  pre.pending_consolidations = HashSeq[PendingConsolidation].init(
    pre.pending_consolidations.asSeq.filterIt(it.source_index notin sources))
  # A target counts its consolidated balance at once
  for target in targets:
    let balance = pre.balances.item(target)
    pre.validators.mitem(target).effective_balance =
      balance - balance mod static(Gwei(EFFECTIVE_BALANCE_INCREMENT))

# https://github.com/ethereum/consensus-specs/blob/9954c20cef5b2e7978788f819f6b6e1db1d53a33/specs/izar/fork.md#upgrading-the-state
# https://github.com/ethereum/consensus-specs/blob/9954c20cef5b2e7978788f819f6b6e1db1d53a33/specs/_features/pq/fork.md#upgrading-the-state
func upgrade_to_pq*(
    cfg: RuntimeConfig, pre: var heze.BeaconState, cache: var StateCache):
    pq.BeaconState =
  ## Izar and PQ are upgraded to at the same epoch: the Izar upgrade, then the
  ## PQ one. ``pre`` is modified by the Izar upgrade.
  ## A validator or builder takes the keys of its finalized Heze PQ
  ## registration; one without takes the legacy key derived from its BLS
  ## public key, and is exited. Consolidations via PQ registration and
  ## pending consolidations into a registered validator are applied without
  ## churn, up to the sweep threshold of the target.
  doAssert cfg.IZAR_FORK_EPOCH == cfg.PQ_FORK_EPOCH
  let epoch = get_current_epoch(pre)

  # [New in Izar:EIP8530]
  remove_unfinalized_pq_registrations(pre)
  let validator_registrations = get_validator_pq_registrations(pre)
  # [New in Izar:EIP8148:EIP8530:EIP8561]
  let sweep_thresholds =
    process_validator_pq_registrations(pre, validator_registrations)
  # Effective balances changed: the total active balance is drawn again
  cache.clear()

  let builder_registrations = get_builder_pq_registrations(pre)

  # https://github.com/ethereum/consensus-specs/blob/9954c20cef5b2e7978788f819f6b6e1db1d53a33/specs/izar/fork.md#new-compute_validators
  var registered: Table[uint64, heze.Bytes80]
  for registration in validator_registrations:
    registered[registration.validator_index] = registration.pq_data
  var validators = newSeqOfCap[PqValidator](pre.validators.len)
  for index, validator in pre.validators:
    var
      pubkey: XMSSPubkey
      vrf_root: VRFRoot
      sweep_threshold: Gwei
      exit_epoch = validator.exit_epoch
      withdrawable_epoch = validator.withdrawable_epoch
    registered.withValue(index.uint64, pq_data):
      pubkey = xmssPubkeyOf(pq_data[])
      vrf_root = vrfRootOf(pq_data[])
      sweep_threshold = sweep_thresholds.getOrDefault(index.uint64)
    do:
      pubkey = compute_legacy_xmss_pubkey(validator.pubkey)
      vrf_root = compute_legacy_vrf_root(validator.pubkey)
      sweep_threshold =
        get_max_effective_balance(ConsensusFork.Heze, validator)
      exit_epoch = min(validator.exit_epoch, epoch)
      # A slashed validator keeps its withdrawable epoch, so that
      # `process_slashings` still applies its penalty
      if not validator.slashed:
        withdrawable_epoch = min(
          validator.withdrawable_epoch,
          epoch + cfg.UNREGISTERED_VALIDATOR_WITHDRAWABILITY_DELAY)
    # A validator with BLS withdrawal credentials gets no execution address,
    # and its balance is locked
    var execution_address: ExecutionAddress
    if has_execution_withdrawal_credential(ConsensusFork.Heze, validator):
      execution_address.data[0 .. 19] =
        validator.withdrawal_credentials.data.toOpenArray(12, 31)
    validators.add PqValidator(
      version: 0,
      pubkey: pubkey,
      vrf_root: vrf_root,
      execution_address: execution_address,
      max_effective_balance: sweep_threshold,
      effective_balance: validator.effective_balance,
      slashed: validator.slashed,
      activation_eligibility_epoch: validator.activation_eligibility_epoch,
      activation_epoch: validator.activation_epoch,
      exit_epoch: exit_epoch,
      withdrawable_epoch: withdrawable_epoch)

  # https://github.com/ethereum/consensus-specs/blob/9954c20cef5b2e7978788f819f6b6e1db1d53a33/specs/izar/fork.md#new-compute_builders
  var builders = newSeqOfCap[PqBuilder](pre.builders.len)
  for builder in pre.builders:
    var
      pubkey: XMSSPubkey
      withdrawable_epoch = builder.withdrawable_epoch
    if builder.pubkey in builder_registrations:
      pubkey = builder_registrations.getOrDefault(builder.pubkey)
    else:
      pubkey = compute_legacy_xmss_pubkey(builder.pubkey)
      withdrawable_epoch = min(builder.withdrawable_epoch, epoch)
    builders.add PqBuilder(
      pubkey: pubkey,
      version: builder.version,
      execution_address: builder.execution_address,
      balance: builder.balance,
      deposit_epoch: builder.deposit_epoch,
      withdrawable_epoch: withdrawable_epoch)

  let pending_deposits = compute_pending_deposits(pre, validators)

  # https://github.com/ethereum/consensus-specs/blob/9954c20cef5b2e7978788f819f6b6e1db1d53a33/specs/izar/fork.md#new-compute_builder_pending_withdrawals
  # https://github.com/ethereum/consensus-specs/blob/9954c20cef5b2e7978788f819f6b6e1db1d53a33/specs/izar/fork.md#new-compute_builder_pending_payments
  # The unsettled payments of unregistered builders that reached the quorum
  # are paid out, the others are cleared
  let quorum = get_builder_payment_quorum_threshold(pre, cache)
  var builder_pending_withdrawals = pre.builder_pending_withdrawals.asSeq
  var builder_pending_payments = pre.builder_pending_payments
  for i in 0 ..< builder_pending_payments.len:
    let payment = pre.builder_pending_payments.item(i)
    if payment.withdrawal.amount == 0.Gwei:
      continue
    let builder_pubkey =
      pre.builders.item(payment.withdrawal.builder_index).pubkey
    if builder_pubkey notin builder_registrations:
      if distinctBase(payment.weight) >= quorum:
        builder_pending_withdrawals.add payment.withdrawal
      builder_pending_payments[i] = default(BuilderPendingPayment)

  # On the heap: the state does not fit the stack limit
  let post = (ref pq.BeaconState)(
    genesis_time: pre.genesis_time,
    genesis_validators_root: pre.genesis_validators_root,
    slot: pre.slot,
    # The Izar upgrade, then the PQ one
    fork: Fork(
      previous_version: cfg.IZAR_FORK_VERSION,
      current_version: cfg.PQ_FORK_VERSION,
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
    deposit_balance_to_consume: pre.deposit_balance_to_consume,
    exit_balance_to_consume: pre.exit_balance_to_consume,
    earliest_exit_epoch: pre.earliest_exit_epoch,
    consolidation_balance_to_consume: pre.consolidation_balance_to_consume,
    earliest_consolidation_epoch: pre.earliest_consolidation_epoch,
    pending_deposits: HashSeq[PendingDeposit].init(pending_deposits),
    pending_partial_withdrawals: pre.pending_partial_withdrawals,
    pending_consolidations: pre.pending_consolidations,
    proposer_lookahead: pre.proposer_lookahead,
    builders: HashSeq[PqBuilder].init(builders),
    next_withdrawal_builder_index: pre.next_withdrawal_builder_index,
    execution_payload_availability: pre.execution_payload_availability,
    builder_pending_payments: builder_pending_payments,
    builder_pending_withdrawals:
      HashSeq[BuilderPendingWithdrawal].init(builder_pending_withdrawals),
    latest_execution_payload_bid: pre.latest_execution_payload_bid,
    payload_expected_withdrawals: pre.payload_expected_withdrawals)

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

  # [New in PQ:EIP8558]
  initialize_attesting_sets(cfg, post[], cache)

  # [New in PQ:EIP8558] The proposers are of the attesting candidates
  for i in 0'u64 .. MIN_SEED_LOOKAHEAD:
    let proposers = get_beacon_proposer_indices(post[], epoch + i)
    for j in 0'u64 ..< SLOTS_PER_EPOCH:
      if proposers[j].isSome:
        post.proposer_lookahead.mitem(i * SLOTS_PER_EPOCH + j) =
          proposers[j].get.uint64

  # [New in PQ:EIP8558] Redraw the PTC of the upgrade epoch and the next from
  # the upgraded state
  for offset in SLOTS_PER_EPOCH ..< post.ptc_window.lenu64:
    let slot = epoch.start_slot + offset - SLOTS_PER_EPOCH
    clearCaches(post.ptc_window, offset.Limit)
    var i = 0
    for idx in compute_ptc(post[], slot, cache):
      post.ptc_window.data[offset][i] = uint64(idx)
      inc i

  post[]

{.push warning[ProveField]:off.}  # https://github.com/nim-lang/Nim/issues/22060
func maybeUpgradeState*(
    cfg: RuntimeConfig, state: var ForkedHashedBeaconState, cache: var StateCache
) =
  let curFork = cfg.consensusForkAtEpoch(state.slot.epoch)

  if state.kind < curFork:
    # Typically, only one upgrade is done here but when generating a genesis
    # state that starts at a later fork, we'll start at phase0 and move through
    # all the forks
    while state.kind < curFork:
      withState(state):
        when consensusFork == ConsensusFork.Heze:
          # PQ follows Heze, and a network that schedules PQ does not
          # schedule Izar
          if curFork == ConsensusFork.Izar:
            let newState =
              (ref ForkedHashedBeaconState)(kind: ConsensusFork.Izar)
            newState[].izarData.data =
              upgrade_to_next(cfg, state.hezeData.data, cache)
            state = move(newState[])
          else:
            let newState =
              (ref ForkedHashedBeaconState)(kind: ConsensusFork.Pq)
            newState[].pqData.data =
              upgrade_to_pq(cfg, state.hezeData.data, cache)
            state = move(newState[])
        elif consensusFork == ConsensusFork.Izar:
          raiseAssert "PQ does not follow Izar"
        elif consensusFork == ConsensusFork.Pq:
          raiseAssert "No fork is scheduled after PQ"
        elif consensusFork < high(ConsensusFork):
          const nextFork = succ(consensusFork)
          let newState = (ref ForkedHashedBeaconState)(kind: nextFork)
          newState[].forky(nextFork).data =
            upgrade_to_next(cfg, state.forky(consensusFork).data, cache)
          state = move(newState[])

    withState(state):
      forkyState.root = hash_tree_root(forkyState.data)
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

    maybeUpgradeState(cfg, state, cache)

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
    randao_reveal: ValidatorSig,
    eth1_data: Eth1Data,
    graffiti: GraffitiBytes,
    attestations:
      seq[phase0.Attestation] | seq[electra.Attestation] |
      seq[gloas.Attestation],
    deposits: seq[Deposit],
    validator_changes: BeaconBlockValidatorChanges,
    sync_aggregate: SyncAggregate,
    execution_payload: ForkyExecutionPayloadOrHeader,
    verificationFlags: UpdateFlags,
    kzg_commitments: consensusFork.KzgCommitments,
    execution_requests: consensusFork.ExecutionRequests,
    signed_execution_payload_bid: gloas.SignedExecutionPayloadBid,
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

  # https://github.com/ethereum/consensus-specs/blob/v1.5.0-beta.2/specs/phase0/validator.md#preparing-for-a-beaconblock
  var blck = MaybeBlindedBeaconBlock(
    slot: state.data.slot,
    proposer_index: proposer_index.uint64,
    parent_root: state.latest_block_root,
    body: MaybeBlindedBlockBody(
      randao_reveal: randao_reveal,
      graffiti: graffiti,
      proposer_slashings:
        when consensusFork >= ConsensusFork.Gloas:
          validator_changes.proposer_slashings
        else:
          List[ProposerSlashing, Limit MAX_PROPOSER_SLASHINGS](
            validator_changes.proposer_slashings),
      attester_slashings:
        validator_changes.toAttesterSlashings(consensusFork),
      attestations:
        when consensusFork >= ConsensusFork.Gloas:
          toGloasAttestations(attestations)
        else:
          attestations.toList(),
      voluntary_exits:
        when consensusFork >= ConsensusFork.Gloas:
          validator_changes.voluntary_exits
        else:
          List[SignedVoluntaryExit, Limit MAX_VOLUNTARY_EXITS](
            validator_changes.voluntary_exits),
    ),
  )

  when consensusFork < ConsensusFork.Heze:
    blck.body.eth1_data = eth1_data
    blck.body.deposits =
      when consensusFork == ConsensusFork.Gloas:
        deposits
      else:
        List[Deposit, Limit MAX_DEPOSITS](deposits)

  # https://github.com/ethereum/consensus-specs/blob/v1.6.0-alpha.0/specs/altair/validator.md#preparing-a-beaconblock
  when consensusFork >= ConsensusFork.Altair:
    blck.body.sync_aggregate = sync_aggregate

  # https://github.com/ethereum/consensus-specs/blob/v1.6.0-alpha.0/specs/bellatrix/validator.md#block-proposal
  when consensusFork >= ConsensusFork.Bellatrix and
      consensusFork < ConsensusFork.Gloas:
    when execution_payload is ForkyExecutionPayloadHeader:
      blck.body.execution_payload_header = execution_payload
    else:
      blck.body.execution_payload = execution_payload

  # https://github.com/ethereum/consensus-specs/blob/v1.6.0-alpha.0/specs/capella/validator.md#block-proposal
  when consensusFork >= ConsensusFork.Gloas:
    blck.body.bls_to_execution_changes = validator_changes.bls_to_execution_changes
  elif consensusFork >= ConsensusFork.Capella:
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

  when consensusFork >= ConsensusFork.Gloas:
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
    randao_reveal: ValidatorSig,
    eth1_data: Eth1Data,
    graffiti: GraffitiBytes,
    attestations:
      seq[phase0.Attestation] | seq[electra.Attestation] |
      seq[gloas.Attestation],
    deposits: seq[Deposit],
    validator_changes: BeaconBlockValidatorChanges,
    sync_aggregate: SyncAggregate,
    execution_payload: EP,
    verificationFlags: UpdateFlags,
    kzg_commitments: consensusFork.KzgCommitments,
    execution_requests: consensusFork.ExecutionRequests,
    signed_execution_payload_bid: gloas.SignedExecutionPayloadBid,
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
    randao_reveal: ValidatorSig,
    eth1_data: Eth1Data,
    graffiti: GraffitiBytes,
    attestations:
      seq[phase0.Attestation] | seq[electra.Attestation] |
      seq[gloas.Attestation],
    deposits: seq[Deposit],
    validator_changes: BeaconBlockValidatorChanges,
    sync_aggregate: SyncAggregate,
    eps: ForkyExecutionPayloadForSigning,
    verificationFlags: UpdateFlags,
    execution_requests: consensusFork.ExecutionRequests =
      default(consensusFork.ExecutionRequests),
    signed_execution_payload_bid: gloas.SignedExecutionPayloadBid,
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

# https://github.com/ethereum/consensus-specs/blob/9954c20cef5b2e7978788f819f6b6e1db1d53a33/specs/_features/pq/validator.md#constructing-the-beaconblockbody
proc makeBeaconBlockWithRewards*(
    cfg: RuntimeConfig,
    state: var pq.HashedBeaconState,
    cache: var StateCache,
    proposer_index: ValidatorIndex,
    randao_reveal: VRFProof,
    graffiti: GraffitiBytes,
    attestations: seq[pq.Attestation],
    validator_changes: PqBeaconBlockValidatorChanges,
    signed_execution_payload_bid: pq.SignedExecutionPayloadBid,
    parent_execution_requests: pq.ExecutionRequests,
    verificationFlags: UpdateFlags
): Result[tuple[blck: pq.BeaconBlock, rewards: BlockRewards], cstring] =
  ## Create a PQ block for the given state, which must have been advanced to
  ## the slot of the block.
  var blck = pq.BeaconBlock(
    slot: state.data.slot,
    proposer_index: proposer_index.uint64,
    parent_root: state.latest_block_root,
    body: pq.BeaconBlockBody(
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
