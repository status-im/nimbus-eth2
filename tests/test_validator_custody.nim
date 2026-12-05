# beacon_chain
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [].}
{.used.}

import
  unittest2,
  taskpools,
  libp2p/[peerinfo, switch],
  ../beacon_chain/conf,
  ../beacon_chain/el/merkle_minimal,
  ../beacon_chain/spec/[
    beaconstate, column_map, forks, helpers, peerdas_helpers,
    state_transition],
  ../beacon_chain/consensus_object_pools/[
    blockchain_dag, block_quarantine, block_clearance],
  ../beacon_chain/networking/[eth2_discovery, eth2_network],
  ../beacon_chain/sync/validator_custody,
  ./[testblockutil, testdbutil, testutil]

from std/sequtils import mapIt, toSeq
from ./consensus_spec/fixtures_utils import genesisTestRuntimeConfig
from ./testbcutil import addHeadBlock

const numValidators = SLOTS_PER_EPOCH

func indices(validators: Slice[int]): seq[ValidatorIndex] =
  toSeq(validators).mapIt(it.ValidatorIndex)

template groups(custody: ValidatorCustodyRef): uint64 =
  getGroupsCount(custody).uint64

func electraConfig(fuluEpoch: Epoch): RuntimeConfig =
  var res = genesisTestRuntimeConfig(ConsensusFork.Electra)
  res.FULU_FORK_EPOCH = fuluEpoch
  res

template setupChain(chainCfg: RuntimeConfig, numDeposits: uint64) {.dirty.} =
  let
    cfg = chainCfg
    minGroups = cfg.VALIDATOR_CUSTODY_REQUIREMENT
    maxGroups = cfg.NUMBER_OF_CUSTODY_GROUPS.uint64
  var deposits = newSeqOfCap[Deposit](numDeposits)
  for depositIndex in 0 ..< numDeposits:
    deposits.add Deposit(
      data: makeDepositData(
        depositIndex.int, version = cfg.GENESIS_FORK_VERSION))
  let
    eth1Data = Eth1Data(
      deposit_root: deposits.attachMerkleProofs(),
      deposit_count: deposits.lenu64)
    validatorMonitor = newClone(ValidatorMonitor.init(cfg))
    dag = ChainDAGRef.init(
      cfg, cfg.makeTestDB(numValidators, eth1Data = Opt.some(eth1Data)),
      validatorMonitor, {})
    quarantine = newClone(Quarantine.init(dag.cfg))
    rng = HmacDrbgContext.new()
  var
    taskpool = Taskpool.new()
    verifier = BatchVerifier.init(rng, taskpool)

  proc addBlocks(blocks = SLOTS_PER_EPOCH.int) =
    var cache: StateCache
    for forkedBlck in makeTestBlocks(
        dag.headState, cache, blocks, eth1_data = eth1Data,
        attested = true, allDeposits = deposits, cfg = cfg):
      let added = withBlck(forkedBlck):
        const nilCallback = OnBlockAdded[consensusFork](nil)
        dag.addHeadBlock(verifier, forkyBlck, nilCallback)
      check added.isOk()
      dag.updateHead(added[], quarantine[], [])
      if dag.needStateCachesAndForkChoicePruning():
        dag.pruneStateCachesDAG()

  proc finalized(): BlockSlotId =
    dag.finalizedHead.toBlockSlotId().expect("not nil")

  proc headCheckpoint(): BlockSlotId =
    dag.head.atEpochStart(dag.head.slot.epoch).toBlockSlotId().expect("not nil")

  proc headRequirement(validatorIndices: openArray[ValidatorIndex]): uint64 =
    withState(dag.headState):
      cfg.get_validators_custody_requirement(
        forkyState.data, validatorIndices)

  proc newCustody(config = BeaconNodeConf()): ValidatorCustodyRef =
    let
      key = getRandomNetKeys(rng).seckey
      peerInfo =
        try:
          PeerInfo.new(key)
        except LPError as exc:
          raiseAssert exc.msg
    ValidatorCustodyRef.init(
      config,
      Eth2Node(
        cfg: cfg,
        switch: Switch(peerInfo: peerInfo),
        discovery: newProtocol(
          key.asEthKey, Opt.none(IpAddress), Opt.none(Port),
          Opt.none(Port), bindPort = Port(0), rng = rng)),
      dag)

suite "Validator custody":
  const
    depositEpochs = 6'u64
    numDeposits = depositEpochs * SLOTS_PER_EPOCH * MAX_DEPOSITS
    maxSlot = (2 * depositEpochs * SLOTS_PER_EPOCH).Slot
  setupChain(defaultRuntimeConfig, numDeposits)

  proc finalizedValidators(): int =
    # Every block carries `MAX_DEPOSITS` deposits until they run out
    min(
      numValidators.int + MAX_DEPOSITS.int * dag.finalizedHead.slot.int,
      numDeposits.int)

  test "Requirement before finality uses the genesis state":
    addBlocks()
    check:
      dag.finalizedHead.slot == GENESIS_SLOT
      dag.headState.validators.len > numValidators.int
      dag.getValidatorsCustodyRequirement([]) == Opt.some(minGroups)
      dag.getValidatorsCustodyRequirement(indices(0 .. 19)) == Opt.some(20'u64)
      # Deposited after genesis, hence only known to the head state
      headRequirement(indices(numValidators.int .. numValidators.int + 19)) ==
        20
      dag.getValidatorsCustodyRequirement(
        indices(numValidators.int .. numValidators.int + 19)) ==
          Opt.some(minGroups)

  test "Requirement uses the finalized state":
    while dag.finalizedHead.slot == GENESIS_SLOT and dag.head.slot < maxSlot:
      addBlocks()

    let
      headSlot = dag.headState.slot
      finalized = finalizedValidators()
      known = indices(finalized - 9 .. finalized - 1)
      unknown = indices(finalized .. finalized + 19)
    check:
      dag.finalizedHead.slot > GENESIS_SLOT
      dag.headState.validators.len >= finalized + 20
      headRequirement(unknown) == 20
      headRequirement(known & unknown) == 29

      dag.getValidatorsCustodyRequirement(known) == Opt.some(9'u64)
      dag.getValidatorsCustodyRequirement(unknown) == Opt.some(minGroups)
      dag.getValidatorsCustodyRequirement(known & unknown) == Opt.some(9'u64)
      dag.getValidatorsCustodyRequirement(
        indices(0 .. dag.headState.validators.len - 1)) ==
          Opt.some(min(finalized.uint64, maxGroups))

      # The head state is left alone
      dag.headState.slot == headSlot
      dag.headState.latest_block_id == dag.head.bid

  test "Custody follows the finalized state of attached validators":
    let
      custody = newCustody()
      slot = dag.head.slot
      finalized = finalizedValidators()
      known = indices(0 .. 19)
      unknown = indices(finalized .. finalized + 19)
    check:
      custody.getCurrentState() == ValidatorCustodyState.Init
      custody.groups == cfg.CUSTODY_REQUIREMENT
      custody.getMap().len == cfg.CUSTODY_REQUIREMENT.int

    # No validators attached
    custody.updateValidatorCustody(slot, [])
    check:
      custody.getCurrentState() == ValidatorCustodyState.FullCustody
      custody.groups == cfg.CUSTODY_REQUIREMENT

    # Attached validators whose deposits are not finalized yet
    custody.updateValidatorCustody(slot, unknown)
    check:
      custody.groups == minGroups
      custody.getMap().len == minGroups.int
      dag.eaSlot == slot

    # Attached validators are added and removed
    custody.updateValidatorCustody(slot, known & unknown)
    check custody.groups == 20
    custody.updateValidatorCustody(slot, known[0 .. 9] & unknown)
    check custody.groups == 10
    custody.updateValidatorCustody(slot, known & unknown)
    check custody.groups == 20

    # Custody stays as it is when the validators are detached
    custody.updateValidatorCustody(slot, [])
    check custody.groups == 20

  test "Custody follows finality":
    let
      custody = newCustody()
      finalized = finalizedValidators()
      unknown = indices(finalized .. finalized + 19)
    custody.updateValidatorCustody(dag.head.slot, unknown)
    check custody.groups == minGroups

    while finalizedValidators() < finalized + 20 and dag.head.slot < maxSlot:
      addBlocks()
      custody.updateValidatorCustody(dag.head.slot, unknown)
      check Opt.some(custody.groups) ==
        dag.getValidatorsCustodyRequirement(unknown)
    check:
      custody.groups == 20
      dag.eaSlot == dag.head.slot

  test "Custody of a node that is not in sync":
    let
      custody = newCustody()
      slot = dag.head.slot
      known = indices(0 .. 19)
    custody.updateValidatorCustody(slot + 2 * SLOTS_PER_EPOCH, known)
    check:
      custody.getCurrentState() == ValidatorCustodyState.LimitedCustody
      custody.groups == cfg.CUSTODY_REQUIREMENT

    custody.updateValidatorCustody(slot, known)
    check:
      custody.getCurrentState() == ValidatorCustodyState.StabilityPeriod
      custody.groups == cfg.CUSTODY_REQUIREMENT

    custody.updateValidatorCustody(slot + 5, known)
    check:
      custody.getCurrentState() == ValidatorCustodyState.StabilityPeriod
      custody.groups == cfg.CUSTODY_REQUIREMENT

    # In sync for a whole epoch
    addBlocks()
    custody.updateValidatorCustody(dag.head.slot, known)
    check:
      custody.getCurrentState() == ValidatorCustodyState.FullCustody
      custody.groups == 20

    custody.updateValidatorCustody(dag.head.slot + 2 * SLOTS_PER_EPOCH, known)
    check:
      custody.getCurrentState() == ValidatorCustodyState.LimitedCustody
      custody.groups == cfg.CUSTODY_REQUIREMENT

  test "Supernode custody ignores attached validators":
    let
      slot = dag.head.slot
      known = indices(0 .. 19)
      supernode = newCustody(BeaconNodeConf(peerdasSupernode: true))
      lightSupernode = newCustody(BeaconNodeConf(lightSupernode: true))
    check:
      supernode.groups == maxGroups
      supernode.getMap().len == NUMBER_OF_COLUMNS
      lightSupernode.groups == maxGroups div 2
      lightSupernode.getMap().len == NUMBER_OF_COLUMNS div 2

    supernode.updateValidatorCustody(slot, known)
    lightSupernode.updateValidatorCustody(slot, known)
    check:
      supernode.isSupernode()
      supernode.groups == maxGroups
      lightSupernode.isLightSupernode()
      lightSupernode.groups == maxGroups div 2

  taskpool.shutdown()

suite "Validator custody - Electra and Fulu":
  const
    fuluEpoch = 2.Epoch
    # Deposits are only included in blocks before Fulu
    depositSlots = SLOTS_PER_EPOCH + 8
    numDeposits = numValidators + depositSlots * MAX_DEPOSITS
    maxSlot = (16 * SLOTS_PER_EPOCH).Slot
  setupChain(electraConfig(fuluEpoch), numDeposits)

  let
    # Pending deposits are applied at this rate when an epoch is processed
    depositsPerEpoch =
      cfg.MIN_PER_EPOCH_CHURN_LIMIT_ELECTRA div MIN_ACTIVATION_BALANCE.uint64
    genesisCheckpoint = finalized()
    everyone = indices(0 .. numDeposits.int - 1)
    subset =
      indices(0 .. 9) & indices(numValidators.int .. numValidators.int + 39)
    custody = newCustody()
    lateCustody = newCustody()

  proc finalizedEpoch(): uint64 =
    dag.finalizedHead.slot.epoch.uint64

  test "Recorded requirements match the finalized state":
    var
      headAhead = 0
      addedByBlocks = 0
      epochValidators = dag.headState.validators.len
    while finalizedEpoch() < 3 and dag.head.slot < maxSlot:
      addBlocks(1)
      custody.updateValidatorCustody(dag.head.slot, everyone)

      let expected = dag.getValidatorsCustodyRequirement(everyone)
      check:
        expected ==
          Opt.some(numValidators + depositsPerEpoch * finalizedEpoch())
        custody.getValidatorsCustodyRequirement(finalized()) == expected
        custody.getValidatorsCustodyRequirement(headCheckpoint()) ==
          Opt.some(headRequirement(everyone))
        Opt.some(custody.groups) == expected
      if headRequirement(everyone) != expected.get:
        inc headAhead

      # Recorded from the last state of an epoch instead of its first one
      if dag.head.slot.is_epoch:
        epochValidators = dag.headState.validators.len
      elif (dag.head.slot + 1).is_epoch:
        if dag.headState.validators.len > epochValidators:
          inc addedByBlocks
        lateCustody.updateValidatorCustody(dag.head.slot, everyone)
        check:
          lateCustody.getValidatorsCustodyRequirement(finalized()) == expected
          Opt.some(lateCustody.groups) == expected

    check:
      finalizedEpoch() == 3
      dag.finalizedHead.slot.epoch > fuluEpoch
      dag.headState.kind == ConsensusFork.Fulu
      dag.headState.validators.len == numDeposits.int
      headAhead > 0
      addedByBlocks == 2
      # Requirements of epochs before the finalized one are dropped
      custody.getValidatorsCustodyRequirement(genesisCheckpoint).isNone
      lateCustody.getValidatorsCustodyRequirement(genesisCheckpoint).isNone
      # The fork that has no block at the slot of the finalized checkpoint
      finalized().bid.slot == finalized().slot
      custody.getValidatorsCustodyRequirement(BlockSlotId.init(
        dag.getBlockIdAtSlot(finalized().slot - 1).expect("block").bid,
        finalized().slot)).isNone

  test "Requirement is loaded when it was not recorded":
    let
      fresh = newCustody()
      expected = dag.getValidatorsCustodyRequirement(everyone)
    fresh.updateValidatorCustody(dag.head.slot, everyone)
    check:
      headRequirement(everyone) != expected.get
      fresh.getValidatorsCustodyRequirement(finalized()).isNone
      fresh.getValidatorsCustodyRequirement(headCheckpoint()) ==
        Opt.some(headRequirement(everyone))
      Opt.some(fresh.groups) == expected

  test "Recorded requirements follow the attached validators":
    let
      attachedEpoch = dag.head.slot.epoch.uint64
      expected = dag.getValidatorsCustodyRequirement(subset)
    check:
      custody.getValidatorsCustodyRequirement(finalized()) ==
        dag.getValidatorsCustodyRequirement(everyone)
      expected == Opt.some(10 + depositsPerEpoch * finalizedEpoch())
      expected != dag.getValidatorsCustodyRequirement(everyone)
      expected.get != headRequirement(subset)

    custody.updateValidatorCustody(dag.head.slot, subset)
    check:
      custody.getValidatorsCustodyRequirement(finalized()).isNone
      custody.getValidatorsCustodyRequirement(headCheckpoint()) ==
        Opt.some(headRequirement(subset))
      Opt.some(custody.groups) == expected

    while finalizedEpoch() < attachedEpoch and dag.head.slot < maxSlot:
      addBlocks(1)
      custody.updateValidatorCustody(dag.head.slot, subset)
      check Opt.some(custody.groups) ==
        dag.getValidatorsCustodyRequirement(subset)
    check:
      finalizedEpoch() == attachedEpoch
      custody.getValidatorsCustodyRequirement(finalized()) ==
        dag.getValidatorsCustodyRequirement(subset)
      headRequirement(subset) != custody.groups

  test "Requirements are recorded while not in sync":
    let
      limited = newCustody()
      slot = dag.head.slot
    limited.updateValidatorCustody(slot + 2 * SLOTS_PER_EPOCH, everyone)
    check:
      limited.getCurrentState() == ValidatorCustodyState.LimitedCustody
      limited.groups == cfg.CUSTODY_REQUIREMENT
      limited.getValidatorsCustodyRequirement(headCheckpoint()) ==
        Opt.some(headRequirement(everyone))

    limited.updateValidatorCustody(slot, everyone)
    check limited.getCurrentState() == ValidatorCustodyState.StabilityPeriod

    # The epoch that was recorded while not in sync gets finalized
    while dag.finalizedHead.slot.epoch < slot.epoch and dag.head.slot < maxSlot:
      addBlocks(1)
      limited.updateValidatorCustody(dag.head.slot, everyone)
    let expected = dag.getValidatorsCustodyRequirement(everyone)
    check:
      dag.finalizedHead.slot.epoch == slot.epoch
      limited.getCurrentState() == ValidatorCustodyState.FullCustody
      limited.getValidatorsCustodyRequirement(finalized()) == expected
      Opt.some(limited.groups) == expected
      headRequirement(everyone) != expected.get

  test "Supernode does not record requirements":
    let supernode = newCustody(BeaconNodeConf(peerdasSupernode: true))
    supernode.updateValidatorCustody(dag.head.slot, everyone)
    check:
      supernode.groups == maxGroups
      supernode.getValidatorsCustodyRequirement(headCheckpoint()).isNone

  taskpool.shutdown()
