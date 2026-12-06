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
  ../beacon_chain/spec/[beaconstate, presets, state_transition_block]

func credentials(prefix, fill: byte): Eth2Digest =
  var res: Eth2Digest
  res.data[0] = prefix
  for i in 12 ..< 32:
    res.data[i] = fill
  res

template cfg(): RuntimeConfig = defaultRuntimeConfig

suite "PQ parent execution requests":

  test "Preregistration is processed before a deposit for the same key":
    let state = (ref pq.BeaconState)()
    var
      cache: StateCache
      pubkey: XMSSPubkey
    for i in 0 ..< pubkey.blob.len:
      pubkey.blob[i] = 0x42'u8
    let
      preregistration = ValidatorPreregistrationRequest(
        pubkey: pubkey,
        withdrawal_credentials:
          credentials(ETH1_ADDRESS_WITHDRAWAL_PREFIX, 0x11))
      # A deposit for the same key with other withdrawal credentials
      deposit = DepositRequest(
        pubkey: toDepositPubkey(pubkey),
        withdrawal_credentials:
          credentials(ETH1_ADDRESS_WITHDRAWAL_PREFIX, 0x77),
        amount: MIN_ACTIVATION_BALANCE.Gwei)
      requests = pq.ExecutionRequests(
        deposits: @[deposit],
        validator_preregistrations: @[preregistration])

    check:
      apply_parent_execution_payload(cfg, state[], requests, cache).isOk()
      state[].pending_deposits.len == 0
      state[].validator_preregistrations.len == 1
      state[].validator_preregistrations.item(0).pubkey == pubkey

  test "Builder preregistration is processed before a deposit for the same key":
    let state = (ref pq.BeaconState)()
    var
      cache: StateCache
      pubkey: XMSSPubkey
    for i in 0 ..< pubkey.blob.len:
      pubkey.blob[i] = 0x43'u8
    let
      preregistration = BuilderPreregistrationRequest(
        pubkey: pubkey,
        withdrawal_credentials: credentials(BUILDER_WITHDRAWAL_PREFIX, 0x11))
      # A deposit for the same key with another execution address
      deposit = gloas.BuilderDepositRequest(
        pubkey: toDepositPubkey(pubkey),
        withdrawal_credentials: credentials(BUILDER_WITHDRAWAL_PREFIX, 0x77),
        amount: EFFECTIVE_BALANCE_INCREMENT.Gwei)
      requests = pq.ExecutionRequests(
        builder_deposits: @[deposit],
        builder_preregistrations: @[preregistration])

    check:
      apply_parent_execution_payload(cfg, state[], requests, cache).isOk()
      state[].builders.len == 0
      state[].builder_preregistrations.len == 1
      state[].builder_preregistrations.item(0).pubkey == pubkey
