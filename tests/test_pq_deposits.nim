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
  ../beacon_chain/spec/[
    beaconstate, presets, state_transition_block, state_transition_epoch]

func legacyPubkey(): ValidatorPubKey =
  # The first 16 bytes are not all zero, so this is a BLS public key
  var res: ValidatorPubKey
  for i in 0 ..< res.blob.len:
    res.blob[i] = 0xaa'u8
  res

func credentials(prefix, fill: byte): Eth2Digest =
  var res: Eth2Digest
  res.data[0] = prefix
  for i in 12 ..< 32:
    res.data[i] = fill
  res

func pendingDeposit(
    pubkey: ValidatorPubKey, withdrawal_credentials: Eth2Digest,
    amount: Gwei): PendingDeposit =
  PendingDeposit(
    pubkey: pubkey, withdrawal_credentials: withdrawal_credentials,
    amount: amount, slot: GENESIS_SLOT)

template cfg(): RuntimeConfig = defaultRuntimeConfig
template bls(): ValidatorPubKey = legacyPubkey()
template derived(): XMSSPubkey = compute_legacy_xmss_pubkey(bls)
template owner(): Eth2Digest =
  credentials(ETH1_ADDRESS_WITHDRAWAL_PREFIX, 0x11)
template attacker(): Eth2Digest =
  credentials(ETH1_ADDRESS_WITHDRAWAL_PREFIX, 0x77)

suite "PQ legacy deposits":

  test "Legacy deposit does not top up a validator with other credentials":
    let state = (ref pq.BeaconState)()
    var cache: StateCache
    # A regular deposit for the derived key, made just before the legacy one
    let
      regular = pendingDeposit(
        toDepositPubkey(derived), attacker, EFFECTIVE_BALANCE_INCREMENT.Gwei)
      legacy = pendingDeposit(bls, owner, MIN_ACTIVATION_BALANCE.Gwei)
    check:
      state[].pending_deposits.add regular
      state[].pending_deposits.add legacy
    state[].deposit_balance_to_consume = regular.amount + legacy.amount

    check:
      process_pending_deposits(cfg, state[], cache).isOk()
      state[].pending_deposits.len == 0
      state[].validators.len == 1
      state[].validators.item(0).pubkey == derived
      state[].validators.item(0).withdrawal_credentials == attacker
      state[].balances.item(0) == regular.amount

  test "Legacy deposit tops up a validator with the same credentials":
    let state = (ref pq.BeaconState)()
    var cache: StateCache
    add_validator_to_registry(
      state[], derived, ZERO_HASH, owner, MIN_ACTIVATION_BALANCE.Gwei)
    let legacy = pendingDeposit(bls, owner, EFFECTIVE_BALANCE_INCREMENT.Gwei)
    check state[].pending_deposits.add legacy

    check:
      process_pending_deposits(cfg, state[], cache).isOk()
      state[].pending_deposits.len == 0
      state[].validators.len == 1
      state[].balances.item(0) ==
        MIN_ACTIVATION_BALANCE.Gwei + legacy.amount

  test "Legacy top-up of an active validator consumes churn":
    let state = (ref pq.BeaconState)()
    var cache: StateCache
    add_validator_to_registry(
      state[], derived, ZERO_HASH, owner, MIN_ACTIVATION_BALANCE.Gwei)
    let
      churn = get_activation_churn_limit(cfg, state[], cache)
      legacy = pendingDeposit(bls, owner, churn + churn)
    check state[].pending_deposits.add legacy

    check:
      process_pending_deposits(cfg, state[], cache).isOk()
      state[].pending_deposits.len == 1
      state[].deposit_balance_to_consume == churn
      state[].balances.item(0) == MIN_ACTIVATION_BALANCE.Gwei

  test "Legacy deposit does not top up a builder with another address":
    let state = (ref pq.BeaconState)()
    # A regular deposit for the derived key, made just before the legacy one
    let
      regular = gloas.BuilderDepositRequest(
        pubkey: toDepositPubkey(derived),
        withdrawal_credentials: credentials(BUILDER_WITHDRAWAL_PREFIX, 0x77),
        amount: EFFECTIVE_BALANCE_INCREMENT.Gwei)
      legacy = gloas.BuilderDepositRequest(
        pubkey: bls,
        withdrawal_credentials: credentials(BUILDER_WITHDRAWAL_PREFIX, 0x11),
        amount: EFFECTIVE_BALANCE_INCREMENT.Gwei)
    process_builder_deposit_request(cfg, state[], regular)
    process_builder_deposit_request(cfg, state[], legacy)

    check:
      state[].builders.len == 1
      state[].builders.item(0).pubkey == derived
      state[].builders.item(0).execution_address ==
        builder_execution_address(regular.withdrawal_credentials)
      state[].builders.item(0).balance == regular.amount

  test "Legacy deposit tops up a builder with the same address":
    let state = (ref pq.BeaconState)()
    let
      regular = gloas.BuilderDepositRequest(
        pubkey: toDepositPubkey(derived),
        withdrawal_credentials: credentials(BUILDER_WITHDRAWAL_PREFIX, 0x11),
        amount: EFFECTIVE_BALANCE_INCREMENT.Gwei)
      legacy = gloas.BuilderDepositRequest(
        pubkey: bls,
        withdrawal_credentials: credentials(BUILDER_WITHDRAWAL_PREFIX, 0x11),
        amount: EFFECTIVE_BALANCE_INCREMENT.Gwei)
    process_builder_deposit_request(cfg, state[], regular)
    process_builder_deposit_request(cfg, state[], legacy)

    check:
      state[].builders.len == 1
      state[].builders.item(0).balance == regular.amount + legacy.amount
