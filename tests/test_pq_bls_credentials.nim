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
  ../beacon_chain/spec/[beaconstate, presets, state_transition_epoch]

func filledPubkey(fill: byte): XMSSPubkey =
  var res: XMSSPubkey
  for i in 0 ..< res.blob.len:
    res.blob[i] = fill
  res

func legacyPubkey(): ValidatorPubKey =
  # The first 16 bytes are not all zero, so this is a BLS public key
  var res: ValidatorPubKey
  for i in 0 ..< res.blob.len:
    res.blob[i] = 0xaa'u8
  res

func blsCredentials(): Eth2Digest =
  var res: Eth2Digest
  res.data[0] = BLS_WITHDRAWAL_PREFIX
  for i in 1 ..< 32:
    res.data[i] = 0x11'u8
  res

func pendingDeposit(pubkey: ValidatorPubKey, amount: Gwei): PendingDeposit =
  PendingDeposit(
    pubkey: pubkey, withdrawal_credentials: blsCredentials(),
    amount: amount, slot: GENESIS_SLOT)

template cfg(): RuntimeConfig = defaultRuntimeConfig

suite "PQ BLS withdrawal credentials":
  test "Deposit with BLS credentials creates no validator":
    let state = (ref pq.BeaconState)()
    var cache: StateCache
    check state[].pending_deposits.add pendingDeposit(
      toDepositPubkey(filledPubkey(0x42)), MIN_ACTIVATION_BALANCE.Gwei)

    check:
      process_pending_deposits(cfg, state[], cache).isOk()
      state[].pending_deposits.len == 0
      state[].validators.len == 0

  test "Legacy deposit with BLS credentials creates no validator":
    let state = (ref pq.BeaconState)()
    var cache: StateCache
    check state[].pending_deposits.add pendingDeposit(
      legacyPubkey(), MIN_ACTIVATION_BALANCE.Gwei)

    check:
      process_pending_deposits(cfg, state[], cache).isOk()
      state[].pending_deposits.len == 0
      state[].validators.len == 0

  test "Top-up with BLS credentials adds the balance":
    let state = (ref pq.BeaconState)()
    var cache: StateCache
    var credentials: Eth2Digest
    credentials.data[0] = ETH1_ADDRESS_WITHDRAWAL_PREFIX
    add_validator_to_registry(
      state[], filledPubkey(0x42), ZERO_HASH, credentials,
      MIN_ACTIVATION_BALANCE.Gwei)
    let deposit = pendingDeposit(
      toDepositPubkey(filledPubkey(0x42)), EFFECTIVE_BALANCE_INCREMENT.Gwei)
    check state[].pending_deposits.add deposit

    check:
      process_pending_deposits(cfg, state[], cache).isOk()
      state[].pending_deposits.len == 0
      state[].validators.len == 1
      state[].balances.item(0) ==
        MIN_ACTIVATION_BALANCE.Gwei + deposit.amount
