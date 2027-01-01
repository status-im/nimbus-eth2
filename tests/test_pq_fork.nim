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
  ../beacon_chain/spec/[beaconstate, state_transition]

func filledPubkey(fill: byte): XMSSPubkey =
  var res: XMSSPubkey
  for i in 0 ..< res.data.len:
    res.data[i] = fill
  res

func legacyPubkey(fill: byte): ValidatorPubKey =
  # The first 16 bytes are not all zero, so this is a BLS public key
  var res: ValidatorPubKey
  for i in 0 ..< res.blob.len:
    res.blob[i] = fill
  res

suite "Izar fork":
  test "Pending deposits are refunded":
    # The refunds are withdrawals of builder payments to the execution address
    # of the credentials, or for the top-up of a validator, of the validator's
    let
      pre = (ref heze.BeaconState)()
      post = (ref izar.BeaconState)()
    func credentials(prefix, fill: byte): Eth2Digest =
      var res: Eth2Digest
      res.data[0] = prefix
      for i in 12 ..< 32:
        res.data[i] = fill
      res
    func address(fill: byte): ExecutionAddress =
      var res: ExecutionAddress
      for b in res.data.mitems:
        b = fill
      res
    func deposit(
        pubkey: byte, credentials: Eth2Digest, amount: uint64): PendingDeposit =
      PendingDeposit(
        pubkey: legacyPubkey(pubkey), withdrawal_credentials: credentials,
        amount: amount.Gwei, slot: GENESIS_SLOT)
    check:
      pre[].validators.add Validator(
        pubkeyData: HashedValidatorPubKey.init(legacyPubkey(0xa1)),
        withdrawal_credentials:
          credentials(COMPOUNDING_WITHDRAWAL_PREFIX, 0x51))
      pre[].validators.add Validator(
        pubkeyData: HashedValidatorPubKey.init(legacyPubkey(0xa2)),
        withdrawal_credentials: credentials(BLS_WITHDRAWAL_PREFIX, 0x52))
      pre[].pending_deposits.add deposit(
        0xa0, credentials(ETH1_ADDRESS_WITHDRAWAL_PREFIX, 0x41), 1)
      # No execution address to refund
      pre[].pending_deposits.add deposit(
        0xa0, credentials(BLS_WITHDRAWAL_PREFIX, 0x42), 2)
      # A top-up, whose credentials Heze ignores
      pre[].pending_deposits.add deposit(
        0xa1, credentials(ETH1_ADDRESS_WITHDRAWAL_PREFIX, 0x43), 3)
      pre[].pending_deposits.add deposit(
        0xa2, credentials(ETH1_ADDRESS_WITHDRAWAL_PREFIX, 0x44), 4)
    process_legacy_deposits(pre[], post[])
    let refunds = post[].builder_pending_withdrawals
    check:
      refunds.len == 3
      refunds[0] == BuilderPendingWithdrawal(
        fee_recipient: address(0x41), amount: 1.Gwei,
        builder_index: BUILDER_INDEX_DEPOSIT_REFUND)
      refunds[1] == BuilderPendingWithdrawal(
        fee_recipient: address(0x51), amount: 3.Gwei,
        builder_index: BUILDER_INDEX_DEPOSIT_REFUND)
      refunds[2] == BuilderPendingWithdrawal(
        fee_recipient: address(0x44), amount: 4.Gwei,
        builder_index: BUILDER_INDEX_DEPOSIT_REFUND)

  test "Validators take the keys of their finalized Heze registrations":
    # Four validators, of which:
    #   0 registered before the finalized slot: it takes the registered keys
    #   1 registered after it: it takes the legacy keys and is exited
    #   2 registered its own legacy key: it counts as unregistered, so exited
    #   3 did not register: legacy keys, exited; it has BLS credentials, so it
    #     gets no execution address
    # The others register before the finalized slot like 0, so that every
    # slot of the upgrade epoch has an attester to draw a PTC from. Of them,
    # 4 asks for a sweep threshold of 64 ETH, and the last validator
    # consolidates into it.
    const
      epoch = Epoch(4)
      finalizedEpoch = Epoch(2)
      validatorCount = 4 + SLOTS_PER_EPOCH.int
      source = validatorCount
      target = 4
    let pre = (ref heze.BeaconState)(
      slot: epoch.start_slot,
      finalized_checkpoint: Checkpoint(epoch: finalizedEpoch))
    func address(i: int): ExecutionAddress =
      var res: ExecutionAddress
      for j in 0 ..< res.data.len:
        res.data[j] = byte(0x50 + i)
      res
    for i in 0 .. validatorCount:
      var withdrawal_credentials: Eth2Digest
      if i != 3:
        withdrawal_credentials.data[0] = ETH1_ADDRESS_WITHDRAWAL_PREFIX
        withdrawal_credentials.data[12 .. 31] = address(i).data
      check:
        pre[].validators.add Validator(
          pubkeyData:
            HashedValidatorPubKey.init(legacyPubkey(byte(0xa0 + i))),
          withdrawal_credentials: withdrawal_credentials,
          effective_balance: MIN_ACTIVATION_BALANCE.Gwei,
          activation_epoch: GENESIS_EPOCH,
          exit_epoch: FAR_FUTURE_EPOCH,
          withdrawable_epoch: FAR_FUTURE_EPOCH)
        pre[].balances.add MIN_ACTIVATION_BALANCE.Gwei

    func registration(
        index: uint64, pubkey: XMSSPubkey, vrfFill: byte, slot: Slot,
        target_index = index, sweep_threshold = 0'u16):
        heze.ValidatorPQRegistration =
      var res = heze.ValidatorPQRegistration(
        validator_index: index, target_index: target_index,
        sweep_threshold: sweep_threshold, slot: slot)
      for i in 0 ..< XMSS_PUBKEY_SIZE:
        res.pq_data.data[i] = pubkey.data[i]
      for i in XMSS_PUBKEY_SIZE ..< res.pq_data.data.len:
        res.pq_data.data[i] = vrfFill
      res

    let
      finalizedSlot = finalizedEpoch.start_slot
      legacyOf2 = compute_legacy_xmss_pubkey(legacyPubkey(0xa2))
    check:
      pre[].validator_pq_registrations.add registration(
        0, filledPubkey(0x10), 0x20, finalizedSlot)
      pre[].validator_pq_registrations.add registration(
        1, filledPubkey(0x11), 0x21, finalizedSlot + 1)
      pre[].validator_pq_registrations.add registration(
        2, legacyOf2, 0x22, finalizedSlot)
    for i in 4 ..< validatorCount:
      check pre[].validator_pq_registrations.add registration(
        i.uint64, filledPubkey(byte(0x30 + i)), 0x23, finalizedSlot,
        sweep_threshold = if i == target: 64 else: 0)
    # A consolidation names no keys of its own
    check pre[].validator_pq_registrations.add registration(
      source.uint64, default(XMSSPubkey), 0, finalizedSlot,
      target_index = target.uint64)

    var cache: StateCache
    let post = newClone(upgrade_to_izar(defaultRuntimeConfig, pre[], cache))
    var vrfRoot: VRFRoot
    for i in 0 ..< vrfRoot.data.len:
      vrfRoot.data[i] = 0x20
    check:
      post[].fork.current_version == defaultRuntimeConfig.IZAR_FORK_VERSION
      post[].validators.item(0).pubkey == filledPubkey(0x10)
      post[].validators.item(0).vrf_root == vrfRoot
      post[].validators.item(0).exit_epoch == FAR_FUTURE_EPOCH
      post[].validators.item(0).execution_address == address(0)
      # A sweep threshold out of range is the maximum effective balance that
      # the credentials gave
      post[].validators.item(0).max_effective_balance ==
        MIN_ACTIVATION_BALANCE.Gwei
      post[].validators.item(3).execution_address == default(ExecutionAddress)
    for i in 1 ..< 4:
      let validator = post[].validators.item(i)
      check:
        validator.pubkey ==
          compute_legacy_xmss_pubkey(legacyPubkey(byte(0xa0 + i)))
        validator.exit_epoch == epoch
    for i in 4 ..< validatorCount:
      let validator = post[].validators.item(i)
      check:
        validator.pubkey == filledPubkey(byte(0x30 + i))
        validator.exit_epoch == FAR_FUTURE_EPOCH
        validator.execution_address == address(i)

    # The source moved its balance into the target without churn, up to the
    # target's threshold, and is exited
    const doubled = Gwei(2 * MIN_ACTIVATION_BALANCE)
    check:
      post[].validators.item(target).max_effective_balance == doubled
      post[].validators.item(target).effective_balance == doubled
      post[].balances.item(target) == doubled
      post[].balances.item(source) == 0.Gwei
      post[].validators.item(source).effective_balance == 0.Gwei
      post[].validators.item(source).exit_epoch == epoch

import
  ../beacon_chain/spec/forks,
  ./teststateutil

suite "Izar fork transition":
  test "Heze upgrades to Izar at its epoch, then processes epochs":
    # Izar at epoch 2, after a Heze genesis. Every validator registered
    # at genesis, which is finalized, so all keep attesting after the upgrade
    const forkEpoch = Epoch(2)
    var cfg = defaultRuntimeConfig
    cfg.ALTAIR_FORK_EPOCH = GENESIS_EPOCH
    cfg.BELLATRIX_FORK_EPOCH = GENESIS_EPOCH
    cfg.CAPELLA_FORK_EPOCH = GENESIS_EPOCH
    cfg.DENEB_FORK_EPOCH = GENESIS_EPOCH
    cfg.ELECTRA_FORK_EPOCH = GENESIS_EPOCH
    cfg.FULU_FORK_EPOCH = GENESIS_EPOCH
    cfg.GLOAS_FORK_EPOCH = GENESIS_EPOCH
    cfg.HEZE_FORK_EPOCH = GENESIS_EPOCH
    cfg.IZAR_FORK_EPOCH = forkEpoch
    cfg.checkConfigConsistency()

    let state = initGenesisState(cfg)
    var
      cache: StateCache
      info: ForkedEpochInfo
    check:
      cfg.maybeUpgradeState(state[], cache).isOk()
      state[].kind == ConsensusFork.Heze

    # Without registrations, no validator would be left
    let unregistered = assignClone(state[])
    check process_slots(
      cfg, unregistered[], forkEpoch.start_slot, cache, info, {}).isErr()
    cache = StateCache()

    for i in 0 ..< state[].hezeData.data.validators.len:
      var registration = heze.ValidatorPQRegistration(
        validator_index: i.uint64, target_index: i.uint64, slot: GENESIS_SLOT)
      for j in 0 ..< registration.pq_data.data.len:
        registration.pq_data.data[j] = byte(i + 1)
      check state[].hezeData.data.validator_pq_registrations.add registration
    state[].hezeData.root = hash_tree_root(state[].hezeData.data)

    check:
      process_slots(
        cfg, state[], forkEpoch.start_slot, cache, info, {}).isOk()
      state[].kind == ConsensusFork.Izar
      state[].izarData.data.fork == Fork(
        previous_version: cfg.HEZE_FORK_VERSION,
        current_version: cfg.IZAR_FORK_VERSION,
        epoch: forkEpoch)
    for validator in state[].izarData.data.validators:
      check:
        validator.exit_epoch == FAR_FUTURE_EPOCH
        validator.max_effective_balance == MIN_ACTIVATION_BALANCE.Gwei
    check:
      process_slots(
        cfg, state[], (forkEpoch + 2).start_slot + 1, cache, info,
        {}).isOk()
      state[].izarData.root == hash_tree_root(state[].izarData.data)
