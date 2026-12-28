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
  libp2p/[local_peer_info, switch],
  ../beacon_chain/[beacon_chain_db, conf],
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

func indices(validators: Slice[int]): seq[ValidatorIndex] =
  toSeq(validators).mapIt(it.ValidatorIndex)

template groups(custody: ValidatorCustodyRef): uint64 =
  getGroupsCount(custody).uint64

suite "Validator custody":
  const
    numValidators = SLOTS_PER_EPOCH
    fuluEpoch = 2.Epoch
    # Deposits are only included in blocks before Fulu
    depositSlots = SLOTS_PER_EPOCH + 8
    numDeposits = numValidators + depositSlots * MAX_DEPOSITS
    maxSlot = (16 * SLOTS_PER_EPOCH).Slot

  let cfg = block:
    var res = genesisTestRuntimeConfig(ConsensusFork.Electra)
    res.FULU_FORK_EPOCH = fuluEpoch
    res
  var deposits = newSeqOfCap[Deposit](numDeposits)
  for depositIndex in 0 ..< numDeposits:
    deposits.add Deposit(
      data: makeDepositData(
        depositIndex.int, version = cfg.GENESIS_FORK_VERSION))
  let
    maxGroups = cfg.NUMBER_OF_CUSTODY_GROUPS.uint64
    eth1Data = Eth1Data(
      deposit_root: deposits.attachMerkleProofs(),
      deposit_count: deposits.lenu64)
    rng = HmacDrbgContext.new()
    known = indices(0 .. 19)
    everyone = indices(0 .. numDeposits.int - 1)
  var
    taskpool = Taskpool.new()
    verifier = BatchVerifier.init(rng, taskpool)

  proc addBlocks(
      dag: ChainDAGRef, quarantine: ref Quarantine,
      blocks = SLOTS_PER_EPOCH.int) =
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

  proc headRequirement(
      dag: ChainDAGRef, validatorIndices: openArray[ValidatorIndex]): uint64 =
    withState(dag.headState):
      cfg.get_validators_custody_requirement(
        forkyState.data, validatorIndices)

  proc newCustody(
      dag: ChainDAGRef, config = BeaconNodeConf()): ValidatorCustodyRef =
    let
      key = getRandomNetKeys(rng).seckey
      peerInfo = PeerInfo.newSignedPeerInfo(key).expect("create peer info")
      localPeerInfo = LocalPeerInfo.new(key, peerInfo).expect("create local peer info")
    ValidatorCustodyRef.init(
      config,
      Eth2Node(
        cfg: cfg,
        switch: Switch(localPeerInfo: localPeerInfo),
        discovery: newProtocol(
          key.asEthKey, Opt.none(IpAddress), Opt.none(Port),
          Opt.none(Port), bindPort = Port(0), rng = rng)),
      dag)

  proc stored(dag: ChainDAGRef): Opt[uint64] =
    dag.db.getValidatorsCustodyRequirement()

  setup:
    let
      validatorMonitor = newClone(ValidatorMonitor.init(cfg))
      dag = ChainDAGRef.init(
        cfg, cfg.makeTestDB(numValidators, eth1Data = Opt.some(eth1Data)),
        validatorMonitor, {})
      quarantine = newClone(Quarantine.init(dag.cfg))

  test "Custody of a node that is not in sync":
    let
      custody = dag.newCustody()
      slot = dag.head.slot
    check:
      custody.getCurrentState() == ValidatorCustodyState.Init
      custody.groups == cfg.CUSTODY_REQUIREMENT
      custody.getMap().len == cfg.CUSTODY_REQUIREMENT.int
      custody.getValidatorsRequirement().isNone
      dag.stored().isNone

    custody.updateValidatorCustody(slot + 2 * SLOTS_PER_EPOCH, known)
    check:
      custody.getCurrentState() == ValidatorCustodyState.LimitedCustody
      custody.groups == cfg.CUSTODY_REQUIREMENT
      custody.getValidatorsRequirement().isNone

    custody.updateValidatorCustody(slot, known)
    check:
      custody.getCurrentState() == ValidatorCustodyState.StabilityPeriod
      custody.groups == cfg.CUSTODY_REQUIREMENT
      custody.getValidatorsRequirement().isNone

    custody.updateValidatorCustody(slot + 5, known)
    check:
      custody.getCurrentState() == ValidatorCustodyState.StabilityPeriod
      custody.groups == cfg.CUSTODY_REQUIREMENT
      dag.stored().isNone

    # In sync for a whole epoch
    dag.addBlocks(quarantine)
    custody.updateValidatorCustody(dag.head.slot, known)
    check:
      custody.getCurrentState() == ValidatorCustodyState.FullCustody
      custody.groups == 20
      dag.stored() == Opt.some(20'u64)

    custody.updateValidatorCustody(dag.head.slot + 2 * SLOTS_PER_EPOCH, known)
    check:
      custody.getCurrentState() == ValidatorCustodyState.LimitedCustody
      custody.groups == cfg.CUSTODY_REQUIREMENT
      custody.getValidatorsRequirement() == Opt.some(20'u64)

  test "Custody without validators":
    let
      custody = dag.newCustody()
      slot = dag.head.slot
    custody.updateValidatorCustody(slot, [])
    check:
      custody.getCurrentState() == ValidatorCustodyState.FullCustody
      custody.groups == cfg.CUSTODY_REQUIREMENT
      custody.getValidatorsRequirement().isNone
      dag.stored().isNone

  test "Custody follows the head state of its validators":
    let
      custody = dag.newCustody()
      slot = dag.head.slot
      unknown = indices(numDeposits.int .. numDeposits.int + 19)
      validators = indices(0 .. 24)

    custody.updateValidatorCustody(slot, known)
    check:
      custody.getCurrentState() == ValidatorCustodyState.FullCustody
      dag.headRequirement(known) == 20
      custody.groups == 20
      custody.getValidatorsRequirement() == Opt.some(20'u64)

    # Not known to the head state
    custody.updateValidatorCustody(slot, unknown)
    check custody.groups == 20

    # Known to both the node and a validator client
    custody.updateValidatorCustody(
      slot + 1, validators & unknown & validators[0 .. 9])
    check:
      dag.headRequirement(validators) == 25
      custody.groups == 25
      custody.getMap().len == 25
      dag.eaSlot == slot + 1
      dag.stored() == Opt.some(25'u64)

  test "Custody does not decrease":
    let
      custody = dag.newCustody()
      slot = dag.head.slot
    custody.updateValidatorCustody(slot, indices(0 .. 24))
    check:
      custody.groups == 25
      dag.eaSlot == slot

    custody.updateValidatorCustody(slot, known)
    check:
      dag.headRequirement(known) == 20
      custody.groups == 25

    custody.updateValidatorCustody(slot, known[0 .. 9])
    check custody.groups == 25

    custody.updateValidatorCustody(slot, [])
    check custody.groups == 25

    custody.updateValidatorCustody(slot + 1, indices(0 .. 29))
    check:
      custody.groups == 30
      dag.eaSlot == slot + 1
      dag.stored() == Opt.some(30'u64)

  test "Custody is restored after a restart":
    block:
      let custody = dag.newCustody()
      custody.updateValidatorCustody(dag.head.slot, indices(0 .. 29))
      check dag.stored() == Opt.some(30'u64)

    let restored = dag.newCustody()
    check:
      restored.getCurrentState() == ValidatorCustodyState.Init
      restored.groups == 30
      restored.getMap().len == 30
      restored.getValidatorsRequirement() == Opt.some(30'u64)

    restored.updateValidatorCustody(dag.head.slot, known)
    check:
      restored.groups == 30
      dag.stored() == Opt.some(30'u64)

    let limited = dag.newCustody()
    limited.updateValidatorCustody(dag.head.slot + 2 * SLOTS_PER_EPOCH, known)
    check:
      limited.groups == cfg.CUSTODY_REQUIREMENT
      limited.getValidatorsRequirement() == Opt.some(30'u64)

  test "Restored custody without validators follows the sync state":
    block:
      let custody = dag.newCustody()
      custody.updateValidatorCustody(dag.head.slot, indices(0 .. 29))
      check dag.stored() == Opt.some(30'u64)

    # Validator client does not reappear after a restart
    let
      restored = dag.newCustody()
      slot = dag.head.slot
    check restored.groups == 30

    restored.updateValidatorCustody(slot + 2 * SLOTS_PER_EPOCH, [])
    check:
      restored.getCurrentState() == ValidatorCustodyState.LimitedCustody
      restored.groups == cfg.CUSTODY_REQUIREMENT
      restored.getMap().len == cfg.CUSTODY_REQUIREMENT.int

    restored.updateValidatorCustody(slot, [])
    check:
      restored.getCurrentState() == ValidatorCustodyState.StabilityPeriod
      restored.groups == cfg.CUSTODY_REQUIREMENT

    # In sync for a whole epoch
    dag.addBlocks(quarantine)
    restored.updateValidatorCustody(dag.head.slot, [])
    check:
      restored.getCurrentState() == ValidatorCustodyState.FullCustody
      restored.groups == 30
      restored.getMap().len == 30
      dag.eaSlot == dag.head.slot
      dag.stored() == Opt.some(30'u64)

  test "Custody follows deposits as they are processed":
    let custody = dag.newCustody()
    custody.updateValidatorCustody(dag.head.slot, everyone)
    let initial = custody.groups
    check:
      dag.headRequirement(everyone) > 30
      initial == dag.headRequirement(everyone)

    var increases = 0
    while dag.headState.kind < ConsensusFork.Fulu or
        dag.head.slot.epoch < fuluEpoch + 2:
      if dag.head.slot >= maxSlot:
        break
      let before = custody.groups
      dag.addBlocks(quarantine, 1)
      custody.updateValidatorCustody(dag.head.slot, everyone)
      check custody.groups == min(dag.headRequirement(everyone), maxGroups)
      if custody.groups > before:
        inc increases
        check dag.eaSlot == dag.head.slot
    check:
      dag.headState.kind == ConsensusFork.Fulu
      increases > 0
      custody.groups > initial
      dag.stored() == Opt.some(custody.groups)
      # Validators added by blocks have no effective balance until processed
      dag.headState.validators.len.uint64 > custody.groups

  test "Supernode custody ignores validators":
    let
      slot = dag.head.slot
      supernode = dag.newCustody(BeaconNodeConf(peerdasSupernode: true))
      lightSupernode = dag.newCustody(BeaconNodeConf(lightSupernode: true))
    check:
      supernode.groups == maxGroups
      supernode.getMap().len == NUMBER_OF_COLUMNS
      lightSupernode.groups == maxGroups div 2
      lightSupernode.getMap().len == NUMBER_OF_COLUMNS div 2

    supernode.updateValidatorCustody(slot, everyone)
    lightSupernode.updateValidatorCustody(slot, everyone)
    check:
      supernode.isSupernode()
      supernode.groups == maxGroups
      supernode.getValidatorsRequirement().isNone
      lightSupernode.isLightSupernode()
      lightSupernode.groups == maxGroups div 2

  taskpool.shutdown()
