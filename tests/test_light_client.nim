# beacon_chain
# Copyright (c) 2021-2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [].}
{.used.}

import
  # Status libraries
  stew/bitops2, taskpools,
  # Beacon chain internals
  ../beacon_chain/beacon_chain_db_light_client,
  ../beacon_chain/consensus_object_pools/
    [block_clearance, block_quarantine, blockchain_dag],
  ../beacon_chain/spec/[forks, helpers, light_client_sync, state_transition],
  # Test utilities
  ./testutil, ./testdbutil

from ./testbcutil import addHeadBlock

suite "Light client" & preset():
  const  # Test config, should be long enough to cover interesting transitions
    headPeriod = 4.SyncCommitteePeriod
  let
    cfg = block:  # Fork schedule that covers each `LightClientDataFork`
      static: doAssert ConsensusFork.high == ConsensusFork.Izar
      var res = defaultRuntimeConfig
      res.ALTAIR_FORK_EPOCH = 0.SyncCommitteePeriod.start_epoch + 1
      res.BELLATRIX_FORK_EPOCH = 0.SyncCommitteePeriod.start_epoch + 2
      res.CAPELLA_FORK_EPOCH = 1.SyncCommitteePeriod.start_epoch + 0
      res.DENEB_FORK_EPOCH = 1.SyncCommitteePeriod.start_epoch + 1
      res.ELECTRA_FORK_EPOCH = 2.SyncCommitteePeriod.start_epoch + 0
      res.FULU_FORK_EPOCH = 2.SyncCommitteePeriod.start_epoch + 1
      res.GLOAS_FORK_EPOCH = 3.SyncCommitteePeriod.start_epoch + 0
      res.HEZE_FORK_EPOCH = 3.SyncCommitteePeriod.start_epoch + 1
      res
    altairStartSlot = cfg.ALTAIR_FORK_EPOCH.start_slot

  const defaultSyncCommitteeRatio = 0.82

  proc advanceToSlot(
      dag: ChainDAGRef,
      targetSlot: Slot,
      verifier: var BatchVerifier,
      quarantine: var Quarantine,
      attested = true,
      syncCommitteeRatio = defaultSyncCommitteeRatio) =
    var cache: StateCache
    const maxAttestedSlotsPerPeriod = 3 * SLOTS_PER_EPOCH
    while true:
      var slot = dag.headState.slot
      doAssert targetSlot >= slot
      if targetSlot == slot: break

      # When there is a large jump, skip to the end of the current period,
      # create blocks for a few epochs to finalize it, then proceed
      let
        nextPeriod = slot.sync_committee_period + 1
        periodEpoch = nextPeriod.start_epoch
        periodSlot = periodEpoch.start_slot
        checkpointSlot = periodSlot - maxAttestedSlotsPerPeriod
      if targetSlot > checkpointSlot and checkpointSlot > dag.head.slot:
        var info: ForkedEpochInfo
        doAssert process_slots(
          dag.cfg, dag.headState, checkpointSlot,
          cache, info, flags = {}).isOk()
        slot = checkpointSlot

      # Create blocks for final few epochs
      let blocks = min(targetSlot - slot, maxAttestedSlotsPerPeriod)
      for blck in makeTestBlocks(
          dag.headState, cache, blocks.int, attested = attested,
          syncCommitteeRatio = syncCommitteeRatio, cfg = dag.cfg):
        let added = withBlck(blck):
          const nilCallback = OnBlockAdded[consensusFork](nil)
          dag.addHeadBlock(verifier, forkyBlck, nilCallback)
        check: added.isOk()
        dag.updateHead(added[], quarantine, [])

  setup:
    const numValidators = SLOTS_PER_EPOCH
    let
      validatorMonitor = newClone(ValidatorMonitor.init(cfg))
      dag = ChainDAGRef.init(
        cfg, cfg.makeTestDB(numValidators), validatorMonitor, {},
        lcDataConfig = LightClientDataConfig(
          serve: true,
          importMode: LightClientDataImportMode.OnlyNew,
          importBackfill: true))
      quarantine = newClone(Quarantine.init(cfg))
      rng = HmacDrbgContext.new()
    var
      taskpool = Taskpool.new()
      verifier = BatchVerifier.init(rng, taskpool)

  teardown:
    taskpool.shutdown()

  test "Light client Req/Resp is not served once PQ is scheduled":
    var pqCfg = cfg
    check:
      cfg.shouldServeLightClientSync(serve = true)
      not cfg.shouldServeLightClientSync(serve = false)
    pqCfg.IZAR_FORK_EPOCH = 4.SyncCommitteePeriod.start_epoch
    check:
      not pqCfg.shouldServeLightClientSync(serve = true)

  test "Pre-Altair":
    # Genesis
    block:
      let
        update = dag.getLightClientUpdateForPeriod(0.SyncCommitteePeriod)
        finalityUpdate = dag.getLightClientFinalityUpdate
        optimisticUpdate = dag.getLightClientOptimisticUpdate
      check:
        dag.headState.kind == ConsensusFork.Phase0
        update.kind == LightClientDataFork.None
        finalityUpdate.kind == LightClientDataFork.None
        optimisticUpdate.kind == LightClientDataFork.None

    # Advance to last slot before Altair
    dag.advanceToSlot(altairStartSlot - 1, verifier, quarantine[])
    block:
      let
        update = dag.getLightClientUpdateForPeriod(0.SyncCommitteePeriod)
        finalityUpdate = dag.getLightClientFinalityUpdate
        optimisticUpdate = dag.getLightClientOptimisticUpdate
      check:
        dag.headState.kind == ConsensusFork.Phase0
        update.kind == LightClientDataFork.None
        finalityUpdate.kind == LightClientDataFork.None
        optimisticUpdate.kind == LightClientDataFork.None

    # Advance to Altair
    dag.advanceToSlot(altairStartSlot, verifier, quarantine[])
    block:
      let
        update = dag.getLightClientUpdateForPeriod(0.SyncCommitteePeriod)
        finalityUpdate = dag.getLightClientFinalityUpdate
        optimisticUpdate = dag.getLightClientOptimisticUpdate
      check:
        dag.headState.kind == ConsensusFork.Altair
        update.kind == LightClientDataFork.None
        finalityUpdate.kind == LightClientDataFork.None
        optimisticUpdate.kind == LightClientDataFork.None

  test "Light client sync":
    # Advance to Altair
    dag.advanceToSlot(altairStartSlot, verifier, quarantine[])

    # Track trusted checkpoint for light client
    let
      genesis_validators_root = dag.genesis_validators_root
      trusted_block_root = dag.head.root

    # Advance to target slot
    const
      periodEpoch = headPeriod.start_epoch
      headSlot = (periodEpoch + 2).start_slot + 5
    let
      capellaStartSlot = cfg.CAPELLA_FORK_EPOCH.start_slot
      electraStartSlot = cfg.ELECTRA_FORK_EPOCH.start_slot
      gloasStartSlot = cfg.GLOAS_FORK_EPOCH.start_slot

    # Same-slot competitor, imported after the canonical block
    dag.advanceToSlot(capellaStartSlot - 3, verifier, quarantine[])
    block:
      var
        cache: StateCache
        heads: seq[BlockRef]
      for graffiti in [default(GraffitiBytes), defaultGraffitiBytes()]:
        for blck in makeTestBlocks(
            dag.headState, cache, 1, attested = true,
            syncCommitteeRatio = defaultSyncCommitteeRatio, graffiti = graffiti,
            cfg = dag.cfg):
          let added = withBlck(blck):
            const nilCallback = OnBlockAdded[consensusFork](nil)
            dag.addHeadBlock(verifier, forkyBlck, nilCallback)
          check: added.isOk()
          heads.add added[]
      dag.updateHead(heads[0], quarantine[], [])

    # Empty Deneb start slot after a Capella block in the same window
    dag.advanceToSlot(
      (cfg.DENEB_FORK_EPOCH - 1).start_slot + 1, verifier, quarantine[])

    # Better update with the same finalized checkpoint
    dag.advanceToSlot(electraStartSlot - 4, verifier, quarantine[])
    dag.advanceToSlot(
      electraStartSlot - 3, verifier, quarantine[], syncCommitteeRatio = 1.0)
    dag.advanceToSlot(electraStartSlot, verifier, quarantine[])

    # Block data cache miss for the last block before the Gloas start
    dag.advanceToSlot(gloasStartSlot, verifier, quarantine[])
    dag.lcDataStore.cache.recentBlockData.del(dag.head.parent.bid)

    # Empty period start slot after a block at the start of the last epoch
    block:
      var
        cache: StateCache
        info: ForkedEpochInfo
      check process_slots(
        dag.cfg, dag.headState, (periodEpoch - 4).start_slot,
        cache, info, flags = {}).isOk()
      dag.advanceToSlot((periodEpoch - 3).start_slot, verifier, quarantine[])
      dag.advanceToSlot((periodEpoch - 1).start_slot, verifier, quarantine[])
      check process_slots(
        dag.cfg, dag.headState, periodEpoch.start_slot,
        cache, info, flags = {}).isOk()

    dag.advanceToSlot(headSlot, verifier, quarantine[])
    let currentSlot = dag.headState.slot

    # Verify light client backfill data
    check dag.lcBackfillDataMatchesFinalized()

    # Initialize light client store
    var bootstrap = dag.getLightClientBootstrap(trusted_block_root)
    check bootstrap.kind > LightClientDataFork.None
    var store: ForkedLightClientStore
    withForkyBootstrap(bootstrap):
      when lcDataFork > LightClientDataFork.None:
        let storeRes = newClone(initialize_light_client_store(
          trusted_block_root, forkyBootstrap, cfg))
        check storeRes[].isOk
        store = newClone(ForkedLightClientStore.init(storeRes[].get))[]

    # Sync to latest sync committee period
    var numIterations = 0
    while true:
      let storePeriod = withForkyStore(store):
        when lcDataFork > LightClientDataFork.None:
          forkyStore.finalized_header.beacon.slot.sync_committee_period
        else:
          GENESIS_SLOT.SyncCommitteePeriod
      if storePeriod + 1 >= headPeriod:
        break
      let
        period = withForkyStore(store):
          when lcDataFork > LightClientDataFork.None:
            if forkyStore.is_next_sync_committee_known:
              storePeriod + 1
            else:
              storePeriod
          else:
            storePeriod
        update = dag.getLightClientUpdateForPeriod(period)
      check update.kind > LightClientDataFork.None
      if update.kind > store.kind:
        withForkyUpdate(update):
          when lcDataFork > LightClientDataFork.None:
            store.migrateToDataFork(lcDataFork, cfg)
      withForkyStore(store):
        when lcDataFork > LightClientDataFork.None:
          # Reduce stack size by making this a `proc`
          proc syncToPeriod() =
            bootstrap.migrateToDataFork(lcDataFork, cfg)
            template forkyBootstrap: untyped = bootstrap.forky(lcDataFork)
            let upgradedUpdate = update.migratingToDataFork(lcDataFork, cfg)
            template forkyUpdate: untyped = upgradedUpdate.forky(lcDataFork)
            let res = process_light_client_update(
              forkyStore, forkyUpdate, currentSlot, cfg,
              genesis_validators_root)
            check:
              forkyUpdate.finalized_header.beacon.slot.sync_committee_period ==
                period
              res.isOk
              if forkyUpdate.finalized_header.beacon.slot >
                  forkyBootstrap.header.beacon.slot:
                forkyStore.finalized_header == forkyUpdate.finalized_header
              else:
                forkyStore.finalized_header == forkyBootstrap.header
          syncToPeriod()
      inc numIterations
      if numIterations > 20: doAssert false # Avoid endless loop on test failure

    # Sync to latest update
    let finalityUpdate = dag.getLightClientFinalityUpdate
    check finalityUpdate.kind > LightClientDataFork.None
    if finalityUpdate.kind > store.kind:
      withForkyFinalityUpdate(finalityUpdate):
        when lcDataFork > LightClientDataFork.None:
          store.migrateToDataFork(lcDataFork, cfg)
    withForkyStore(store):
      when lcDataFork > LightClientDataFork.None:
        let upgradedUpdate = finalityUpdate.migratingToDataFork(lcDataFork, cfg)
        template forkyUpdate: untyped = upgradedUpdate.forky(lcDataFork)
        let res = process_light_client_update(
          forkyStore, forkyUpdate, currentSlot, cfg, genesis_validators_root)
        check:
          forkyUpdate.attested_header.beacon.slot == dag.head.parent.slot
          res.isOk
          forkyStore.finalized_header == forkyUpdate.finalized_header
          forkyStore.optimistic_header == forkyUpdate.attested_header

    # Verify that complete periods are sealed
    for period in altairStartSlot.sync_committee_period + 1 ..<
        dag.finalizedHead.slot.sync_committee_period:
      check dag.lcDataStore.db.isPeriodSealed(period)

    # Prune old periods, then widen retention and compute data on demand
    let
      altairPeriod = altairStartSlot.sync_committee_period
      altairUpdate = dag.getLightClientUpdateForPeriod(altairPeriod)
      prunedDag = ChainDAGRef.init(
        cfg, dag.db, validatorMonitor, {},
        lcDataConfig = LightClientDataConfig(
          serve: true, importMode: LightClientDataImportMode.OnDemand,
          maxPeriods: some(1'u64)))
    prunedDag.advanceToSlot(
      prunedDag.head.slot + SLOTS_PER_EPOCH, verifier, quarantine[])
    let
      onDemandDag = ChainDAGRef.init(
        cfg, dag.db, validatorMonitor, {},
        lcDataConfig = LightClientDataConfig(
          serve: true, importMode: LightClientDataImportMode.OnDemand))
      onDemandBootstrap = onDemandDag.getLightClientBootstrap(
        trusted_block_root)
    check onDemandBootstrap.kind > LightClientDataFork.None
    withForkyBootstrap(onDemandBootstrap):
      when lcDataFork > LightClientDataFork.None:
        let storeRes = newClone(initialize_light_client_store(
          trusted_block_root, forkyBootstrap, cfg))
        check storeRes[].isOk
    let onDemandAltairUpdate =
      onDemandDag.getLightClientUpdateForPeriod(altairPeriod)
    check onDemandAltairUpdate.toMeta() == altairUpdate.toMeta()

  test "Empty epochs after genesis":
    # Set up finalized checkpoint as genesis block root @ non-0 epoch
    let checkpointEpoch = cfg.ALTAIR_FORK_EPOCH + 2
    block:
      var
        cache: StateCache
        info: ForkedEpochInfo
      check process_slots(
        cfg, dag.headState, checkpointEpoch.start_slot,
        cache, info, flags = {}).isOk()

      for i in 1'u64 .. 2:
        dag.advanceToSlot(
          (checkpointEpoch + i).start_slot, verifier, quarantine[])
      dag.advanceToSlot(dag.head.slot + 1, verifier, quarantine[])
      check:
        dag.finalizedHead.slot == checkpointEpoch.start_slot
        dag.finalizedHead.blck.slot == GENESIS_SLOT
        dag.lcBackfillDataMatchesFinalized()

    # Restart while the finalized block is from before Altair
    discard ChainDAGRef.init(
      cfg, dag.db, validatorMonitor, {},
      lcDataConfig = LightClientDataConfig(
        serve: true, importMode: LightClientDataImportMode.Full))

    # Keep finalized checkpoint for an epoch, increase participation
    dag.advanceToSlot(
      (checkpointEpoch + 3).start_slot, verifier, quarantine[],
      attested = false, syncCommitteeRatio = 1.0)
    check dag.finalizedHead.blck.slot == GENESIS_SLOT

    # Advance finality within the same period
    for i in 4'u64 .. 5:
      dag.advanceToSlot(
        (checkpointEpoch + i).start_slot, verifier, quarantine[])
    dag.advanceToSlot(dag.head.slot + 1, verifier, quarantine[])
    let period = checkpointEpoch.sync_committee_period
    check:
      dag.finalizedHead.blck.slot > GENESIS_SLOT
      dag.finalizedHead.blck.slot.sync_committee_period == period
      dag.lcBackfillDataMatchesFinalized()

    # Compute historic best update
    let
      lcDag = ChainDAGRef.init(
        cfg, dag.db, validatorMonitor, {},
        lcDataConfig = LightClientDataConfig(
          serve: true, importMode: LightClientDataImportMode.Full))
      update = lcDag.getLightClientUpdateForPeriod(period)
    check update.kind > LightClientDataFork.None
    let
      trusted_block_root = lcDag.getBlockIdAtSlot(
        (checkpointEpoch + 1).start_slot).get.bid.root
      bootstrap = lcDag.getLightClientBootstrap(trusted_block_root)
    check bootstrap.kind > LightClientDataFork.None

    # Validate historic best update
    withForkyBootstrap(bootstrap):
      when lcDataFork > LightClientDataFork.None:
        let storeRes = newClone(initialize_light_client_store(
          trusted_block_root, forkyBootstrap, cfg))
        check storeRes[].isOk
        let
          upgradedUpdate = update.migratingToDataFork(lcDataFork, cfg)
          res = validate_light_client_update(
            storeRes[].get, upgradedUpdate.forky(lcDataFork),
            lcDag.headState.slot, cfg, lcDag.genesis_validators_root)
        check res.isOk

  test "Altair at genesis":
    let
      genesisCfg = block:
        var res = cfg
        res.ALTAIR_FORK_EPOCH = GENESIS_EPOCH
        res
      genesisDag = ChainDAGRef.init(
        genesisCfg, genesisCfg.makeTestDB(numValidators),
        newClone(ValidatorMonitor.init(genesisCfg)), {},
        lcDataConfig = LightClientDataConfig(
          serve: true,
          importMode: LightClientDataImportMode.OnlyNew,
          importBackfill: true))
      genesisQuarantine = newClone(Quarantine.init(genesisCfg))
    check genesisDag.lcBackfillDataMatchesFinalized()
    block:
      var
        cache: StateCache
        info: ForkedEpochInfo
      check process_slots(
        genesisCfg, genesisDag.headState, (GENESIS_EPOCH + 2).start_slot,
        cache, info, flags = {}).isOk()
    genesisDag.advanceToSlot(
      (GENESIS_EPOCH + 4).start_slot + 1, verifier, genesisQuarantine[])
    check:
      genesisDag.finalizedHead.slot.epoch > GENESIS_EPOCH
      genesisDag.lcBackfillDataMatchesFinalized()

  test "Restart with backfill import":
    let checkpointEpoch = cfg.ALTAIR_FORK_EPOCH + 2
    dag.lcDataStore.importBackfill = false
    block:
      var
        cache: StateCache
        info: ForkedEpochInfo
      check process_slots(
        cfg, dag.headState, checkpointEpoch.start_slot,
        cache, info, flags = {}).isOk()
    dag.advanceToSlot((checkpointEpoch + 2).start_slot, verifier, quarantine[])
    check:
      dag.finalizedHead.slot == checkpointEpoch.start_slot
      dag.finalizedHead.blck.slot == GENESIS_SLOT

    let restartedDag = ChainDAGRef.init(
      cfg, dag.db, validatorMonitor, {},
      lcDataConfig = LightClientDataConfig(
        serve: true, importMode: LightClientDataImportMode.Full,
        importBackfill: true))
    check restartedDag.lcBackfillDataMatchesFinalized()

    block:
      var
        cache: StateCache
        info: ForkedEpochInfo
      check process_slots(
        cfg, restartedDag.headState, (checkpointEpoch + 3).start_slot,
        cache, info, flags = {}).isOk()
    restartedDag.advanceToSlot(
      (checkpointEpoch + 5).start_slot, verifier, quarantine[])
    check:
      restartedDag.finalizedHead.slot == (checkpointEpoch + 3).start_slot
      restartedDag.finalizedHead.blck.slot == (checkpointEpoch + 2).start_slot
      restartedDag.lcBackfillDataMatchesFinalized()

    check ChainDAGRef.init(
      cfg, dag.db, validatorMonitor, {},
      lcDataConfig = LightClientDataConfig(
        serve: true, importMode: LightClientDataImportMode.Full,
        importBackfill: true)).lcBackfillDataMatchesFinalized()

    # Better update shortly after a restart
    let onlyNewDag = ChainDAGRef.init(
      cfg, dag.db, validatorMonitor, {},
      lcDataConfig = LightClientDataConfig(
        serve: true, importMode: LightClientDataImportMode.OnlyNew))
    for syncCommitteeRatio in [defaultSyncCommitteeRatio, 1.0]:
      onlyNewDag.advanceToSlot(
        onlyNewDag.head.slot + 1, verifier, quarantine[],
        syncCommitteeRatio = syncCommitteeRatio)
    let update = onlyNewDag.getLightClientUpdateForPeriod(
      onlyNewDag.head.slot.sync_committee_period)
    check update.toMeta().num_active_participants == SYNC_COMMITTEE_SIZE

  test "Restart with low sync committee participation":
    # Advance with highest participation before finality reaches the period
    const
      period = 1.SyncCommitteePeriod
      nextPeriodEpoch = (period + 1).start_epoch
      startEpoch = nextPeriodEpoch - 5
    block:
      var
        cache: StateCache
        info: ForkedEpochInfo
      check process_slots(
        cfg, dag.headState, startEpoch.start_slot - 1,
        cache, info, flags = {}).isOk()
    dag.advanceToSlot(startEpoch.start_slot, verifier, quarantine[])
    dag.advanceToSlot(
      startEpoch.start_slot + 1, verifier, quarantine[],
      syncCommitteeRatio = 0.6)
    for epoch in [nextPeriodEpoch - 3, nextPeriodEpoch]:
      dag.advanceToSlot(
        epoch.start_slot, verifier, quarantine[], syncCommitteeRatio = 0.5)
    check dag.finalizedHead.slot == (nextPeriodEpoch - 2).start_slot
    let update = dag.getLightClientUpdateForPeriod(period)

    # Restart before and after finalizing the period
    for finalizedEpoch in [nextPeriodEpoch, nextPeriodEpoch + 1]:
      let restartedDag = ChainDAGRef.init(
        cfg, dag.db, validatorMonitor, {},
        lcDataConfig = LightClientDataConfig(
          serve: true, importMode: LightClientDataImportMode.Full))
      restartedDag.advanceToSlot(
        (finalizedEpoch + 2).start_slot, verifier, quarantine[],
        syncCommitteeRatio = 0.5)
      check restartedDag.finalizedHead.slot == finalizedEpoch.start_slot

      # Verify that only the best update is sealed
      let restartedUpdate = restartedDag.getLightClientUpdateForPeriod(period)
      check:
        not restartedDag.lcDataStore.db.isPeriodSealed(period) or
          restartedUpdate.toMeta() == update.toMeta()

  test "Reorg into later period":
    # Advance to an epoch near the end of a period, without its start slot
    const
      period = 1.SyncCommitteePeriod
      emptyPeriod = period + 1
      laterPeriod = period + 2
      finalizedEpoch = emptyPeriod.start_epoch - 3
    block:
      var
        cache: StateCache
        info: ForkedEpochInfo
      check process_slots(
        cfg, dag.headState, (finalizedEpoch - 1).start_slot,
        cache, info, flags = {}).isOk()
    dag.advanceToSlot(finalizedEpoch.start_slot - 1, verifier, quarantine[])
    let
      forkBlck = dag.head
      forkState = assignClone dag.headState

    # Finalize that epoch on a branch with higher participation
    dag.advanceToSlot(
      (finalizedEpoch + 2).start_slot + 1, verifier, quarantine[],
      syncCommitteeRatio = 1.0)
    dag.advanceToSlot(
      emptyPeriod.start_slot + 1, verifier, quarantine[],
      attested = false, syncCommitteeRatio = 1.0)
    check:
      dag.finalizedHead.blck == forkBlck
      dag.finalizedHead.slot == finalizedEpoch.start_slot
      dag.getLightClientUpdateForPeriod(emptyPeriod).kind >
        LightClientDataFork.None

    # Reorg to a branch that continues in a later period
    block:
      var
        cache: StateCache
        info: ForkedEpochInfo
      check process_slots(
        cfg, forkState[], laterPeriod.start_slot,
        cache, info, flags = {}).isOk()
      for blck in makeTestBlocks(forkState[], cache, 1, cfg = cfg):
        let added = withBlck(blck):
          const nilCallback = OnBlockAdded[consensusFork](nil)
          dag.addHeadBlock(verifier, forkyBlck, nilCallback)
        check added.isOk()
        dag.updateHead(added[], quarantine[], [])
    dag.advanceToSlot(
      (laterPeriod.start_epoch + 3).start_slot, verifier, quarantine[])
    check:
      dag.finalizedHead.slot >= laterPeriod.start_slot
      dag.lcDataStore.db.isPeriodSealed(period)
      dag.lcDataStore.db.isPeriodSealed(emptyPeriod)

    # Verify that the best updates are canonical
    check dag.getLightClientUpdateForPeriod(emptyPeriod).kind ==
      LightClientDataFork.None
    let update = dag.getLightClientUpdateForPeriod(period)
    withForkyUpdate(update):
      when lcDataFork > LightClientDataFork.None:
        check forkyUpdate.signature_slot <= forkBlck.slot
      else:
        check false

  test "Init from checkpoint":
    let genesisState = assignClone dag.headState

    for epoch in [
        cfg.ALTAIR_FORK_EPOCH, cfg.CAPELLA_FORK_EPOCH,
        cfg.ELECTRA_FORK_EPOCH, cfg.GLOAS_FORK_EPOCH]:
      let consensusFork = cfg.consensusForkAtEpoch(epoch)
      for (importMode, emptyStartSlot) in [
          (importMode: LightClientDataImportMode.OnlyNew, emptyStartSlot: true),
          (importMode: LightClientDataImportMode.Full, emptyStartSlot: false)]:
        let finalizedSlot = (epoch + 2).start_slot
        let cpState =
          if emptyStartSlot:
            dag.advanceToSlot(finalizedSlot - 1, verifier, quarantine[])
            let res = assignClone dag.headState
            var
              cache: StateCache
              info: ForkedEpochInfo
            check process_slots(
              cfg, res[], finalizedSlot, cache, info, flags = {}).isOk()
            res
          else:
            dag.advanceToSlot(finalizedSlot, verifier, quarantine[])
            assignClone dag.headState

        # Start with the checkpoint block already backfilled
        block:
          let
            backfilledDb = BeaconChainDB.new("", cfg, inMemory = true)
            bdata = dag.getForkedBlock(dag.head.bid).get
          ChainDAGRef.preInit(backfilledDb, genesisState[])
          ChainDAGRef.preInit(backfilledDb, cpState[])
          let syncDag = ChainDAGRef.init(
            cfg, backfilledDb, validatorMonitor, {})
          withBlck(bdata):
            check syncDag.addBackfillBlock(forkyBlck.asSigned()).isOk()
          let backfilledDag = ChainDAGRef.init(
            cfg, backfilledDb, validatorMonitor, {strictVerification},
            lcDataConfig = LightClientDataConfig(
              serve: true, importMode: importMode))
          check:
            backfilledDag.lcDataStore.cache.tailSlot == finalizedSlot
            backfilledDag.currentSyncCommitteeForPeriod(
              assignClone(backfilledDag.headState)[],
              finalizedSlot.sync_committee_period).isSome

        let cpDb = BeaconChainDB.new(
          "", cfg, inMemory = true, lightClientDataImportBackfill = true)
        ChainDAGRef.preInit(cpDb, genesisState[])
        ChainDAGRef.preInit(cpDb, cpState[])
        let cpDag = ChainDAGRef.init(
          cfg, cpDb, validatorMonitor, {strictVerification},
          lcDataConfig = LightClientDataConfig(
            serve: true, importMode: importMode, importBackfill: true))

        for i in 1'u64 .. 5:
          let headSlot = (finalizedSlot.epoch + i).start_slot
          cpDag.advanceToSlot(headSlot, verifier, quarantine[])
        check cpDag.lcBackfillDataMatchesFinalized(
          startEpoch = finalizedSlot.epoch + 2)

        let finalityUpdate = cpDag.getLightClientFinalityUpdate
        check finalityUpdate.kind >= lcDataForkAtConsensusFork(consensusFork)
        withForkyFinalityUpdate(finalityUpdate):
          when lcDataFork > LightClientDataFork.None:
            check:
              is_valid_light_client_header(
                forkyFinalityUpdate.attested_header, cfg)
              is_valid_light_client_header(
                forkyFinalityUpdate.finalized_header, cfg)
              forkyFinalityUpdate.finalized_header.beacon.slot > finalizedSlot

        const lcDataFork = LightClientDataFork.high
        let
          upgraded = finalityUpdate.migratingToDataFork(lcDataFork, cfg)
          header = upgraded.forky(lcDataFork).finalized_header
        check is_valid_light_client_header(header, cfg)
        withForkyFinalityUpdate(finalityUpdate):
          when lcDataFork >= LightClientDataFork.Capella:
            check get_lc_execution_root(header, cfg) ==
              get_lc_execution_root(forkyFinalityUpdate.finalized_header, cfg)
          else:
            check get_lc_execution_root(header, cfg) == ZERO_HASH

  test "Init from checkpoint - Incomplete periods":
    const nextPeriodEpoch = 1.SyncCommitteePeriod.start_epoch
    let genesisState = assignClone dag.headState
    block:
      var
        cache: StateCache
        info: ForkedEpochInfo
      check process_slots(
        cfg, dag.headState, (nextPeriodEpoch - 3).start_slot - 1,
        cache, info, flags = {}).isOk()

    for (checkpointEpoch, firstCompletePeriod, finalizedPeriod) in [
        (nextPeriodEpoch - 3, 1.SyncCommitteePeriod, 1.SyncCommitteePeriod),
        (nextPeriodEpoch - 1, 2.SyncCommitteePeriod, 3.SyncCommitteePeriod)]:
      # Set up checkpoint near the end of a period
      let cpDb = BeaconChainDB.new("", cfg, inMemory = true)
      dag.advanceToSlot(checkpointEpoch.start_slot, verifier, quarantine[])
      ChainDAGRef.preInit(cpDb, genesisState[])
      ChainDAGRef.preInit(cpDb, dag.headState)
      let bdata = dag.getForkedBlock(dag.head.bid).get
      withBlck(bdata):
        cpDb.putBlock(forkyBlck)

      # Keep checkpoint finalized until given period, then advance finality
      let cpDag = ChainDAGRef.init(
        cfg, cpDb, validatorMonitor, {},
        lcDataConfig = LightClientDataConfig(
          serve: true, importMode: LightClientDataImportMode.OnlyNew))
      cpDag.advanceToSlot(
        (checkpointEpoch + 2).start_slot + 2, verifier, quarantine[])
      cpDag.advanceToSlot(
        finalizedPeriod.start_slot, verifier, quarantine[], attested = false)
      cpDag.advanceToSlot(
        (finalizedPeriod.start_epoch + 2).start_slot, verifier, quarantine[])
      check cpDag.finalizedHead.slot == finalizedPeriod.start_slot
      for period in 0.SyncCommitteePeriod ..< finalizedPeriod:
        check cpDag.lcDataStore.db.isPeriodSealed(period) ==
          (period >= firstCompletePeriod)

      # Compute historic data
      let restartedDag = ChainDAGRef.init(
        cfg, cpDb, validatorMonitor, {},
        lcDataConfig = LightClientDataConfig(
          serve: true, importMode: LightClientDataImportMode.Full))
      check restartedDag.finalizedHead.slot == finalizedPeriod.start_slot
      for period in 0.SyncCommitteePeriod ..< finalizedPeriod:
        check restartedDag.lcDataStore.db.isPeriodSealed(period) ==
          (period >= firstCompletePeriod)

suite "Light client block data" & preset():
  func createDigest(seed: byte): Eth2Digest =
    var res: Eth2Digest
    for i in 0 ..< res.data.len:
      res.data[i] = seed + i.byte
    res

  proc createBlock(
      consensusFork: static ConsensusFork): consensusFork.SignedBeaconBlock =
    var blck: consensusFork.SignedBeaconBlock
    template body: untyped = blck.message.body
    template sync_aggregate: untyped = body.sync_aggregate
    blck.message.proposer_index = 1337
    blck.message.parent_root = createDigest(1)
    blck.message.state_root = createDigest(2)
    when consensusFork < ConsensusFork.Heze:
      body.eth1_data.deposit_root = createDigest(3)
    for i in countup(0, sync_aggregate.sync_committee_bits.len - 1, step = 3):
      sync_aggregate.sync_committee_bits.setBit(i)
    for i in 0 .. sync_aggregate.sync_committee_signature.blob.high:
      sync_aggregate.sync_committee_signature.blob[i] = 4 + i.byte
    const consensusFork = typeof(blck).kind
    when consensusFork >= ConsensusFork.Gloas:
      body.signed_execution_payload_bid.message.parent_block_hash =
        createDigest(5)
    elif consensusFork >= ConsensusFork.Bellatrix:
      body.execution_payload.block_hash = createDigest(5)
      doAssert body.execution_payload.transactions.add(
        bellatrix.Transaction(@[6.byte]))
      when consensusFork >= ConsensusFork.Capella:
        doAssert body.execution_payload.withdrawals.add(
          Withdrawal(validator_index: 7))
    blck

  withAll(ConsensusFork):
    when consensusFork in ConsensusFork.Altair ..< ConsensusFork.Izar:
      let blck = consensusFork.createBlock()
      template body: untyped = blck.message.body
      let bodyRoot = body.hash_tree_root()
      const blckLcDataFork = lcDataForkAtConsensusFork(consensusFork)
      withAll(LightClientDataFork):
        test $consensusFork & " -> " & $lcDataFork:
          when lcDataFork >= blckLcDataFork:
            let
              blockData = blck.toLightClientBlockData(lcDataFork)
              leaf = hash_tree_root([
                blockData.sync_committee_bits.hash_tree_root(),
                blockData.sync_committee_signature_root])
            check:
              blockData.proposer_index == blck.message.proposer_index
              blockData.state_root == blck.message.state_root
              blockData.sync_committee_bits ==
                body.sync_aggregate.sync_committee_bits
              blockData.sync_committee_signature_root ==
                body.sync_aggregate.sync_committee_signature.hash_tree_root()
              is_valid_normalized_merkle_branch(
                leaf, blockData.sync_aggregate_branch,
                blckLcDataFork.sync_aggregate_gindex, bodyRoot)
              blck.asTrusted().toLightClientBlockData(lcDataFork) == blockData
            for i in 0 ..< blockData.sync_aggregate_branch.len:
              var branch = blockData.sync_aggregate_branch
              branch[i].data[0].inc()
              check not is_valid_normalized_merkle_branch(
                leaf, branch, blckLcDataFork.sync_aggregate_gindex, bodyRoot)
          else:
            when compiles(blck.toLightClientBlockData(lcDataFork)):
              check lcDataFork.LightClientBlockData is
                blckLcDataFork.LightClientBlockData

        when lcDataFork > LightClientDataFork.None:
          test $consensusFork & " -> " & $lcDataFork & " (with header)":
            when lcDataFork == blckLcDataFork:
              var header, header2: lcDataFork.LightClientHeader
              let blockData = blck.toLightClientBlockData(lcDataFork, header)
              check:
                blockData == blck.toLightClientBlockData(lcDataFork)
                header == blck.toLightClientHeader(lcDataFork)
                header.beacon == blck.toBeaconBlockHeader()
                blockData == blck.asTrusted()
                  .toLightClientBlockData(lcDataFork, header2)
                header == header2
              when lcDataFork >= LightClientDataFork.Gloas:
                template bid: auto = body.signed_execution_payload_bid
                check:
                  header.execution_block_hash == bid.message.parent_block_hash
                  is_valid_merkle_branch(
                    header.execution_block_hash,
                    header.execution_branch,
                    log2trunc(EXECUTION_BLOCK_HASH_GINDEX_GLOAS),
                    get_subtree_index(EXECUTION_BLOCK_HASH_GINDEX_GLOAS),
                    bodyRoot)
              elif lcDataFork >= LightClientDataFork.Capella:
                template payload: auto = body.execution_payload
                check:
                  header.execution == payload.toExecutionPayloadHeader
                  is_valid_merkle_branch(
                    hash_tree_root(header.execution),
                    header.execution_branch,
                    log2trunc(EXECUTION_PAYLOAD_GINDEX),
                    get_subtree_index(EXECUTION_PAYLOAD_GINDEX),
                    bodyRoot)
              else:
                discard  # No execution data present

            else:
              var header: lcDataFork.LightClientHeader
              when compiles(blck.toLightClientBlockData(lcDataFork, header)):
                check false
