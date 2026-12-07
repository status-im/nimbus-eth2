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
    let pre = (ref gloas.BeaconState)()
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
