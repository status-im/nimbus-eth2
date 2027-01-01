# beacon_chain
# Copyright (c) 2021-2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [].}
{.used.}

import
  unittest2,
  ../beacon_chain/validators/action_tracker

from ../beacon_chain/consensus_object_pools/block_pools_types import
  ShufflingRef
from ../beacon_chain/spec/beaconstate import dependent_root

const
  EPOCHS_PER_SUBNET_SUBSCRIPTION = 256
  SUBNETS_PER_NODE = 2

proc updatesAfterGenesis(): tuple[first, second, secondDone: bool] =
  ## Whether epochs 0 and 1 need an update once epoch 0 was calculated, and
  ## epoch 1 once it was too. Both depend on the genesis block.
  var
    tracker = ActionTracker.init(
      default(UInt256), false, EPOCHS_PER_SUBNET_SUBSCRIPTION, SUBNETS_PER_NODE)
    beaconProposers: array[SLOTS_PER_EPOCH, Opt[ValidatorIndex]]
  let
    state = (ref phase0.HashedBeaconState)()
    dependentRoot = state[].dependent_root(Epoch(0))
  tracker.updateActions(
    ShufflingRef(epoch: Epoch(0), attester_dependent_root: dependentRoot),
    beaconProposers)
  let
    first = tracker.needsUpdate(state[], Epoch(0))
    second = tracker.needsUpdate(state[], Epoch(1))
  tracker.updateActions(
    ShufflingRef(epoch: Epoch(1), attester_dependent_root: dependentRoot),
    beaconProposers)
  (first, second, tracker.needsUpdate(state[], Epoch(1)))

suite "subnet tracker":
  test "should register stability subnets on attester duties":
    var tracker = ActionTracker.init(
      default(UInt256), false, EPOCHS_PER_SUBNET_SUBSCRIPTION, SUBNETS_PER_NODE)

    check:
      tracker.stabilitySubnets(ConsensusFork.Heze, Slot(0)).countOnes() == 2
      tracker.aggregateSubnets(Slot(0)).countOnes() == 0

    tracker.registerDuty(Slot(0), SubnetId(0), ValidatorIndex(0), true)

    tracker.updateSlot(Slot(0))

    check:
      tracker.aggregateSubnets(Slot(0)).countOnes() == 1
      tracker.aggregateSubnets(Slot(1)).countOnes() == 0

    tracker.registerDuty(Slot(1), SubnetId(1), ValidatorIndex(0), true)
    check:
      tracker.aggregateSubnets(Slot(0)).countOnes() == 2
      tracker.aggregateSubnets(Slot(1)).countOnes() == 1
      tracker.knownValidators.len() == 1

    tracker.registerDuty(Slot(SUBNET_SUBSCRIPTION_LEAD_TIME_SLOTS), SubnetId(2), ValidatorIndex(0), true)
    check:
      tracker.aggregateSubnets(Slot(0)).countOnes() == 2
      tracker.aggregateSubnets(Slot(1)).countOnes() == 2
      tracker.knownValidators.len() == 1

    tracker.updateSlot(
      Slot(SUBNET_SUBSCRIPTION_LEAD_TIME_SLOTS) + KNOWN_VALIDATOR_DECAY + 1)

    check:
      # Validator should be "forgotten" if they don't register for duty
      tracker.knownValidators.len() == 0

    # Guaranteed to expire
    tracker.updateSlot(
      (Epoch(1025).start_slot() +
      SUBNET_SUBSCRIPTION_LEAD_TIME_SLOTS + KNOWN_VALIDATOR_DECAY + 1))

    check:
      tracker.stabilitySubnets(ConsensusFork.Heze, Slot(0)).countOnes() == 2
      tracker.aggregateSubnets(Slot(0)).countOnes() == 0

  test "should use runtime stability subnet parameters":
    let
      tracker64 = ActionTracker.init(
        default(UInt256), false,
        epochsPerSubnetSubscription = 64,
        subnetsPerNode = 1)
      tracker256 = ActionTracker.init(
        default(UInt256), false,
        epochsPerSubnetSubscription = 256,
        subnetsPerNode = 1)
      trackerZero = ActionTracker.init(
        default(UInt256), false,
        epochsPerSubnetSubscription = 64,
        subnetsPerNode = 0)

    let
      subnets64 =
        tracker64.stabilitySubnets(ConsensusFork.Heze, Epoch(64).start_slot())
      subnets256 =
        tracker256.stabilitySubnets(ConsensusFork.Heze, Epoch(64).start_slot())
      subnetsZero =
        trackerZero.stabilitySubnets(ConsensusFork.Heze, Epoch(64).start_slot())

    check:
      subnets64.countOnes() == 1
      subnets256.countOnes() == 1
      subnetsZero.countOnes() == 0
      subnets64[16]
      not subnets64[49]
      subnets256[49]
      not subnets256[16]

  test "should register sync committee duties":
    var tracker = ActionTracker.init(
      default(UInt256), false, EPOCHS_PER_SUBNET_SUBSCRIPTION, SUBNETS_PER_NODE)
    let
      pk0 = ValidatorPubKey.fromHex("0xb4102a1f6c80e5c596a974ebd930c9f809c3587dc4d1d3634b77ff66db71e376dbc86c3252c6d140ce031f4ec6167798").get()
      pk1 = ValidatorPubKey.fromHex("0xa00d2954717425ce047e0928e5f4ec7c0e3bbe1058db511303fd659770ddace686ee2e22ac180422e516f4c503eb2228").get()

    check:
      not tracker.hasSyncDuty(pk0, Epoch(1024))

    tracker.lastSyncUpdate = Opt.some(SyncCommitteePeriod(42))
    tracker.registerSyncDuty(pk0, Epoch(1024))
    check:
      tracker.lastSyncUpdate.isNone()
      not tracker.hasSyncDuty(pk0, Epoch(1024))
      not tracker.hasSyncDuty(pk1, Epoch(1023))
      tracker.hasSyncDuty(pk0, Epoch(1023))

    tracker.registerSyncDuty(pk0, Epoch(1022))

    check: # Should not overwrite longer duties
      tracker.hasSyncDuty(pk0, Epoch(1023))

    tracker.registerSyncDuty(pk0, Epoch(1025))
    check: # Should update existing duties
      tracker.hasSyncDuty(pk0, Epoch(1024))

    tracker.updateSlot(Epoch(1025).start_slot)

    check: # should prune old duties on updateSlot
      not tracker.hasSyncDuty(pk0, Epoch(1024))

    tracker.registerSyncDuty(pk0, Epoch(1025))

    check: # should not add old duties
      not tracker.hasSyncDuty(pk0, Epoch(1024))

  test "should subscribe to all subnets when flag is enabled":
    let tracker = ActionTracker.init(
      default(UInt256),
      subscribeAllAttnets = true,
      epochsPerSubnetSubscription = EPOCHS_PER_SUBNET_SUBSCRIPTION,
      subnetsPerNode = SUBNETS_PER_NODE)

    check:
      tracker.stabilitySubnets(ConsensusFork.Heze, Slot(0)).countOnes() == 64  # All 64 subnets
      tracker.aggregateSubnets(Slot(0)).countOnes() == 0

  test "should subscribe to the only attestation subnet in Izar":
    for subscribeAllAttnets in [false, true]:
      let
        tracker = ActionTracker.init(
          default(UInt256), subscribeAllAttnets, EPOCHS_PER_SUBNET_SUBSCRIPTION,
          SUBNETS_PER_NODE)
        subnets = tracker.stabilitySubnets(ConsensusFork.Izar, Slot(0))

      check:
        subnets.countOnes() == 1
        subnets[0]

  test "should register and prune PTC duties":
    var tracker = ActionTracker.init(
      default(UInt256), false, EPOCHS_PER_SUBNET_SUBSCRIPTION, SUBNETS_PER_NODE)
    tracker.updateSlot(Slot(100))

    check:
      not tracker.hasPTCDuty(Slot(100))

    # Register past duty
    tracker.registerPTCDuty(Slot(99), ValidatorIndex(0))
    check not tracker.hasPTCDuty(Slot(99))

    # Register duty too far in future
    tracker.registerPTCDuty(Slot(100 + SLOTS_PER_EPOCH * 2), ValidatorIndex(0))
    check not tracker.hasPTCDuty(Slot(100 + SLOTS_PER_EPOCH * 2))

    tracker.registerPTCDuty(Slot(105), ValidatorIndex(100))
    tracker.registerPTCDuty(Slot(105), ValidatorIndex(101))
    tracker.registerPTCDuty(Slot(110), ValidatorIndex(102))

    check:
      tracker.hasPTCDuty(Slot(105))
      tracker.hasPTCDuty(Slot(110))
      not tracker.hasPTCDuty(Slot(107))
      tracker.knownValidators.len() == 3

    # Update slot to prune old duties
    tracker.updateSlot(Slot(107))
    check:
      not tracker.hasPTCDuty(Slot(105))
      tracker.hasPTCDuty(Slot(110))

    # Validator decays after a long time
    tracker.updateSlot(Slot(110 + KNOWN_VALIDATOR_DECAY + 1))
    check tracker.knownValidators.len() == 0

  test "should track PTC duties in slot bitmaps":
    var
      tracker = ActionTracker.init(
        default(UInt256), false, EPOCHS_PER_SUBNET_SUBSCRIPTION, SUBNETS_PER_NODE)
      beaconProposers: array[SLOTS_PER_EPOCH, Opt[ValidatorIndex]]
    let shufflingRef = ShufflingRef(
      epoch: Epoch(1),
      attester_dependent_root: ZERO_HASH,
      shuffled_active_validator_indices: @[])

    tracker.registerPTCDuty(Slot(32), ValidatorIndex(0))  # First slot of epoch
    tracker.registerPTCDuty(Slot(47), ValidatorIndex(1))  # Mid epoch
    tracker.registerPTCDuty(Slot(63), ValidatorIndex(2))  # Last slot of epoch

    # Update actions to populate bitmaps
    tracker.updateActions(shufflingRef, beaconProposers)

    check:
      (tracker.ptcSlots[1] and (1'u32 shl 0)) != 0   # Slot 32
      (tracker.ptcSlots[1] and (1'u32 shl 15)) != 0  # Slot 47
      (tracker.ptcSlots[1] and (1'u32 shl 31)) != 0  # Slot 63

  test "should track proposals of validators without attestation duties":
    const proposalSlot = Epoch(5).start_slot + 7
    var
      tracker = ActionTracker.init(
        default(UInt256), false, EPOCHS_PER_SUBNET_SUBSCRIPTION, SUBNETS_PER_NODE)
      beaconProposers: array[SLOTS_PER_EPOCH, Opt[ValidatorIndex]]
    beaconProposers[7] = Opt.some ValidatorIndex(3)
    # Validator 3 is in none of the committees
    let shufflingRef = ShufflingRef(epoch: Epoch(5))

    # Known at the start of the node only, it is forgotten
    tracker.registerValidator(Slot(0), ValidatorIndex(3))
    tracker.updateSlot(Epoch(4).start_slot)
    tracker.updateActions(shufflingRef, beaconProposers)
    check tracker.getNextProposalSlot(proposalSlot - 1) == FAR_FUTURE_SLOT

    # Registered every slot, as the node does for its validators
    for slot in Slot(0) .. Epoch(4).start_slot:
      tracker.updateSlot(slot)
      tracker.registerValidator(slot, ValidatorIndex(3))
    tracker.updateActions(shufflingRef, beaconProposers)
    check:
      tracker.getNextProposalSlot(proposalSlot - 1) == proposalSlot
      tracker.getNextAttestationSlot(Epoch(4).start_slot) == FAR_FUTURE_SLOT

    # A later duty is not forgotten earlier
    tracker.registerPTCDuty(Epoch(5).start_slot, ValidatorIndex(3))
    tracker.registerValidator(Epoch(4).start_slot, ValidatorIndex(3))
    check tracker.knownValidators.getOrDefault(ValidatorIndex(3)) ==
      Epoch(5).start_slot

  test "should update an epoch that shares its dependent root":
    check updatesAfterGenesis() == (false, true, false)
