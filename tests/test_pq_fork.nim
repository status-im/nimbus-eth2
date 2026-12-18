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
  for i in 0 ..< res.blob.len:
    res.blob[i] = fill
  res

func legacyPubkey(fill: byte): ValidatorPubKey =
  # The first 16 bytes are not all zero, so this is a BLS public key
  var res: ValidatorPubKey
  for i in 0 ..< res.blob.len:
    res.blob[i] = fill
  res

func pendingDeposit(pubkey: ValidatorPubKey): PendingDeposit =
  PendingDeposit(
    pubkey: pubkey, amount: MIN_ACTIVATION_BALANCE.Gwei, slot: GENESIS_SLOT)

suite "PQ fork":
  test "Pending deposit with the XMSS prefix is dropped":
    # A key of 16 zero bytes followed by 32 bytes is no compressed BLS key.
    # The fork keeps only the pending deposits that name a BLS key.
    #
    #     pre : [0^16 ++ K, legacy]
    #     post: [legacy]
    let pre = (ref heze.BeaconState)()
    let legacy = pendingDeposit(legacyPubkey(0xaa'u8))
    check:
      pre[].pending_deposits.add pendingDeposit(
        toDepositPubkey(filledPubkey(0x42)))
      pre[].pending_deposits.add legacy

    # No validator exists, so the legacy deposit keeps its BLS key.
    let deposits = compute_pending_deposits(pre[], [])
    check:
      deposits.len == 1
      deposits[0] == legacy

  test "Validators take the keys of their finalized Heze registrations":
    # Four validators, of which:
    #   0 registered before the finalized slot: it takes the registered keys
    #   1 registered after it: it takes the legacy keys and is exited
    #   2 registered the legacy key of validator 3: ignored, so exited
    #   3 did not register: legacy keys, exited
    # The others register before the finalized slot like 0, so that every
    # slot of the upgrade epoch has an attester to draw a PTC from
    const
      epoch = Epoch(4)
      finalizedEpoch = Epoch(2)
      validatorCount = 4 + SLOTS_PER_EPOCH.int
    let pre = (ref heze.BeaconState)(
      slot: epoch.start_slot,
      finalized_checkpoint: Checkpoint(epoch: finalizedEpoch))
    for i in 0 ..< validatorCount:
      check:
        pre[].validators.add Validator(
          pubkeyData:
            HashedValidatorPubKey.init(legacyPubkey(byte(0xa0 + i))),
          effective_balance: MIN_ACTIVATION_BALANCE.Gwei,
          activation_epoch: GENESIS_EPOCH,
          exit_epoch: FAR_FUTURE_EPOCH,
          withdrawable_epoch: FAR_FUTURE_EPOCH)
        pre[].balances.add MIN_ACTIVATION_BALANCE.Gwei

    func registration(
        index: uint64, pubkey: XMSSPubkey, vrfFill: byte, slot: Slot):
        heze.ValidatorPQRegistration =
      var res = heze.ValidatorPQRegistration(validator_index: index, slot: slot)
      for i in 0 ..< XMSS_PUBKEY_SIZE:
        res.pq_data.data[i] = pubkey.blob[i]
      for i in XMSS_PUBKEY_SIZE ..< res.pq_data.data.len:
        res.pq_data.data[i] = vrfFill
      res

    let
      finalizedSlot = finalizedEpoch.start_slot
      legacyOf3 = compute_legacy_xmss_pubkey(legacyPubkey(0xa3))
    check:
      pre[].validator_pq_registrations.add registration(
        0, filledPubkey(0x10), 0x20, finalizedSlot)
      pre[].validator_pq_registrations.add registration(
        1, filledPubkey(0x11), 0x21, finalizedSlot + 1)
      pre[].validator_pq_registrations.add registration(
        2, legacyOf3, 0x22, finalizedSlot)
    for i in 4 ..< validatorCount:
      check pre[].validator_pq_registrations.add registration(
        i.uint64, filledPubkey(byte(0x30 + i)), 0x23, finalizedSlot)

    var cache: StateCache
    let post = newClone(upgrade_to_pq(defaultRuntimeConfig, pre[], cache))
    var vrfRoot: VRFRoot
    for i in 0 ..< vrfRoot.blob.len:
      vrfRoot.blob[i] = 0x20
    check:
      post[].fork.current_version == defaultRuntimeConfig.PQ_FORK_VERSION
      post[].validators.item(0).pubkey == filledPubkey(0x10)
      post[].validators.item(0).vrf_root == vrfRoot
      post[].validators.item(0).exit_epoch == FAR_FUTURE_EPOCH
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
