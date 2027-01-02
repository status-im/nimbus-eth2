# beacon_chain
# Copyright (c) 2022-2027 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

import
  minilru,
  stew/assign2,
  ../spec/forks,
  ../beacon_chain_db_light_client,
  ./[block_pools_types, blockchain_dag]

logScope: topics = "chaindag_lc"

func hasCurrentSyncCommitteeBranch(dag: ChainDAGRef, slot: Slot): bool =
  let epoch = dag.cfg.consensusForkAtEpoch(slot.epoch)
  withLcDataFork(lcDataForkAtConsensusFork(epoch)):
    when lcDataFork > LightClientDataFork.None:
      hasCurrentSyncCommitteeBranch[lcDataFork.CurrentSyncCommitteeBranch](
        dag.lcDataStore.db, slot)
    else:
      true

proc updateExistingState(
    dag: ChainDAGRef, state: var ForkedHashedBeaconState, bsi: BlockSlotId,
    save: bool, cache: var StateCache): bool =
  ## Wrapper around `updateState` for states expected to exist.
  let ok = dag.updateState(state, bsi, save, cache, dag.updateFlags)
  if not ok:
    error "State failed to load unexpectedly",
      bsi, tail = dag.tail.slot, backfill = shortLog(dag.backfill)
    doAssert strictVerification notin dag.updateFlags
  ok

template withUpdatedExistingState(
    dag: ChainDAGRef, stateParam: var ForkedHashedBeaconState,
    bsiParam: BlockSlotId, okBody: untyped, failureBody: untyped): untyped =
  ## Wrapper around `withUpdatedState` for states expected to exist.
  block:
    let bsi = bsiParam
    dag.withUpdatedState(stateParam, bsiParam) do:
      okBody
    do:
      error "State failed to load unexpectedly",
        bsi, tail = dag.tail.slot, backfill = shortLog(dag.backfill)
      doAssert strictVerification notin dag.updateFlags
      failureBody

proc getExistingBlockIdAtSlot(dag: ChainDAGRef, slot: Slot): Opt[BlockSlotId] =
  ## Wrapper around `getBlockIdAtSlot` for blocks expected to exist.
  let bsi = dag.getBlockIdAtSlot(slot)
  if bsi.isNone:
    error "Block failed to load unexpectedly",
      slot, tail = dag.tail.slot, backfill = shortLog(dag.backfill)
    doAssert strictVerification notin dag.updateFlags
  bsi

proc existingParent(dag: ChainDAGRef, bid: BlockId): Opt[BlockId] =
  ## Wrapper around `parent` for parents known to exist.
  let parent = dag.parent(bid)
  if parent.isNone:
    error "Parent failed to load unexpectedly",
      bid, tail = dag.tail.slot, backfill = shortLog(dag.backfill)
    doAssert strictVerification notin dag.updateFlags
  parent

proc getExistingForkedBlock(
    dag: ChainDAGRef, bid: BlockId): Opt[ForkedTrustedSignedBeaconBlock] =
  ## Wrapper around `getForkedBlock` for blocks expected to exist.
  result = dag.getForkedBlock(bid)
  if result.isNone:
    error "Block failed to load unexpectedly",
      bid, tail = dag.tail.slot, backfill = shortLog(dag.backfill)
    doAssert strictVerification notin dag.updateFlags

proc existingCurrentSyncCommitteeForPeriod(
    dag: ChainDAGRef,
    tmpState: var ForkedHashedBeaconState,
    period: SyncCommitteePeriod): Opt[SyncCommittee] =
  ## Wrapper around `currentSyncCommitteeForPeriod` for states known to exist.
  let syncCommittee = dag.currentSyncCommitteeForPeriod(tmpState, period)
  if syncCommittee.isNone:
    error "Current sync committee failed to load unexpectedly",
      period, tail = dag.tail.slot, backfill = shortLog(dag.backfill)
    doAssert strictVerification notin dag.updateFlags
  syncCommittee

proc initLightClientDataStore*(
    config: LightClientDataConfig,
    cfg: RuntimeConfig,
    db: LightClientDataDB): LightClientDataStore =
  ## Initialize light client data store.
  let
    defaultMaxPeriods = cfg.defaultLightClientDataMaxPeriods
    maxPeriods = config.maxPeriods.get(distinctBase(SyncCommitteePeriod.high))
  if maxPeriods < defaultMaxPeriods:
    warn "Retaining fewer periods than recommended",
      lightClientDataMaxPeriods = config.maxPeriods,
      specRecommendation = defaultMaxPeriods

  LightClientDataStore(
    cache: LightClientDataCache(
      recentHeaders:
        minilru.LruCache[BlockId, ForkedLightClientHeader].init(10),
      recentBlockData:
        minilru.LruCache[BlockId, LatestLightClientBlockData]
          .init((5 * SLOTS_PER_EPOCH).int),
      recentSyncAggregates:
        minilru.LruCache[BlockId, SyncAggregate].init(5)),
    db: db,
    serve: config.serve,
    importMode: config.importMode,
    importBackfill: config.importBackfill,
    maxPeriods: maxPeriods,
    onLightClientFinalityUpdate: config.onLightClientFinalityUpdate,
    onLightClientOptimisticUpdate: config.onLightClientOptimisticUpdate)

func targetLightClientTailSlot(dag: ChainDAGRef): Slot =
  ## Earliest slot for which light client data is retained.
  let
    maxPeriods = dag.lcDataStore.maxPeriods
    headPeriod = dag.head.slot.sync_committee_period
    lowSlot = dag.cfg.ALTAIR_FORK_EPOCH.start_slot
    tail = max(headPeriod + 1, maxPeriods.SyncCommitteePeriod) - maxPeriods
  max(tail.start_slot, lowSlot)

func handleUnexpectedLightClientError(dag: ChainDAGRef, buggedSlot: Slot) =
  ## If there is an unexpected error, adjust `tailSlot` to keep track of the
  ## section for which complete light client data is available, and to avoid
  ## failed lookups of cached light client data.
  doAssert strictVerification notin dag.updateFlags
  if buggedSlot >= dag.lcDataStore.cache.tailSlot:
    dag.lcDataStore.cache.tailSlot = buggedSlot + 1

func getLightClientData(
    dag: ChainDAGRef,
    bid: BlockId): lent CachedLightClientData =
  ## Fetch cached light client data about a given block.
  ## Data must be cached (`cacheLightClientData`) before calling this function.
  dag.lcDataStore.cache.data.withValue(bid, cachedData):
    return cachedData[]
  raiseAssert "Unreachable"

func union_indices(
    lcDataFork: static LightClientDataFork): auto {.compileTime.} =
  get_union_indices(
    lcDataFork.finalized_root_gindex,
    lcDataFork.current_sync_committee_gindex,
    lcDataFork.next_sync_committee_gindex)

template finality_branch(
    cachedData: CachedLightClientData): auto =
  const
    union_indices = lcDataFork.union_indices
    index = lcDataFork.finalized_root_gindex
  cachedData.union_roots.extract_branch(union_indices, index).get

template current_sync_committee_branch(
    cachedData: CachedLightClientData): auto =
  const
    union_indices = lcDataFork.union_indices
    index = lcDataFork.current_sync_committee_gindex
  cachedData.union_roots.extract_branch(union_indices, index).get

template next_sync_committee_branch(
    cachedData: CachedLightClientData): auto =
  const
    union_indices = lcDataFork.union_indices
    index = lcDataFork.next_sync_committee_gindex
  cachedData.union_roots.extract_branch(union_indices, index).get

func cacheLightClientData(
    dag: ChainDAGRef,
    state: ForkyHashedBeaconState,
    blck: ForkyTrustedSignedBeaconBlock,
    finalized_checkpoint: ref Checkpoint,
    current_period_best_update: ref ForkedLightClientUpdate,
    latest_signature_slot: Slot) =
  ## Cache data for a given block and its post-state to speed up creating future
  ## `LightClientUpdate` and `LightClientBootstrap` instances that refer to this
  ## block and state.
  const
    lcDataFork = lcDataForkAtConsensusFork(typeof(state).kind)
    union_indices = lcDataFork.union_indices
  doAssert finalized_checkpoint[] == state.data.finalized_checkpoint
  var cachedData = CachedLightClientData(
    finalized_checkpoint: finalized_checkpoint,
    current_period_best_update: current_period_best_update,
    latest_signature_slot: latest_signature_slot,
    union_roots: newSeqUninit[Eth2Digest](union_indices.len))
  state.data.hash_tree_root(union_indices, cachedData.union_roots).expect("OK")
  let bid = blck.toBlockId()
  if dag.lcDataStore.cache.data.hasKeyOrPut(bid, cachedData):
    raiseAssert "Redundant `cacheLightClientData` call"
  var header = ForkedLightClientHeader(kind: lcDataFork)
  let blockData =
    blck.toLightClientBlockData(lcDataFork, header.forky(lcDataFork))
  dag.lcDataStore.cache.recentHeaders.put(bid, header)
  dag.lcDataStore.cache.recentBlockData.put(
    bid, blockData.toLightClientBlockData(LightClientDataFork.high))
  dag.lcDataStore.cache.recentSyncAggregates.put(bid, blck.sync_aggregate())

func shouldImportLcData(dag: ChainDAGRef): bool =
  dag.lcDataStore.importMode != LightClientDataImportMode.None and
  dag.cfg.ALTAIR_FORK_EPOCH != FAR_FUTURE_EPOCH

func deleteLightClientData*(dag: ChainDAGRef, bid: BlockId) =
  ## Delete cached light client data for a given block. This needs to be called
  ## when a block becomes unreachable due to finalization of a different fork.
  if not dag.shouldImportLcData:
    return

  dag.lcDataStore.cache.data.del bid

func lightClientHeader(
    blck: ForkyTrustedSignedBeaconBlock): ForkedLightClientHeader =
  const lcDataFork = max(
    lcDataForkAtConsensusFork(typeof(blck).kind), LightClientDataFork.Altair)
  ForkedLightClientHeader.init(blck.toLightClientHeader(lcDataFork))

proc getExistingLightClientHeader(
    dag: ChainDAGRef, bid: BlockId): ForkedLightClientHeader =
  dag.lcDataStore.cache.recentHeaders.get(bid).isErrOr:
    result.assign(value)
    return

  dag.getExistingForkedBlock(bid).isErrOr:
    let res = withBlck(value): forkyBlck.lightClientHeader()
    dag.lcDataStore.cache.recentHeaders.put(bid, res)
    result.assign(res)
    return

  default(ForkedLightClientHeader)

func sync_aggregate(
    blck: ForkyTrustedSignedBeaconBlock): SyncAggregate =
  blck.asSigned().message.body.sync_aggregate

proc getExistingSyncAggregate(
    dag: ChainDAGRef, bid: BlockId): Opt[SyncAggregate] =
  if bid in dag.lcDataStore.cache.recentSyncAggregates:
    return dag.lcDataStore.cache.recentSyncAggregates.get(bid)

  dag.getExistingForkedBlock(bid).isErrOr:
    let res = withBlck(value):
      when consensusFork in ConsensusFork.Altair ..< ConsensusFork.Izar:
        forkyBlck.sync_aggregate()
      else:
        return Opt.none(SyncAggregate)
    dag.lcDataStore.cache.recentSyncAggregates.put(bid, res)
    return Opt.some res

  Opt.none(SyncAggregate)

proc getExistingLightClientBlockData(
    dag: ChainDAGRef, bid: BlockId, lcDataFork: static LightClientDataFork
): Opt[lcDataFork.LightClientBlockData] =
  dag.lcDataStore.cache.recentBlockData.pop(bid).isErrOr:
    return Opt.some value.toLightClientBlockData(lcDataFork)

  dag.getExistingForkedBlock(bid).isErrOr:
    withBlck(value):
      when consensusFork in ConsensusFork.Altair ..< ConsensusFork.Izar and
          lcDataForkAtConsensusFork(consensusFork) <= lcDataFork:
        return Opt.some forkyBlck.toLightClientBlockData(lcDataFork)
      else: raiseAssert "Unreachable"

  Opt.none(lcDataFork.LightClientBlockData)

proc getExistingBeaconBlockHeader(
    dag: ChainDAGRef, bid: BlockId): Opt[BeaconBlockHeader] =
  withLcDataFork(lcDataForkAtConsensusFork(
      dag.cfg.consensusForkAtEpoch(bid.slot.epoch))):
    when lcDataFork > LightClientDataFork.None:
      getHeader[lcDataFork.LightClientHeader](
          dag.lcDataStore.db, bid.root).isErrOr:
        return Opt.some value.beacon

  dag.getExistingForkedBlock(bid).isErrOr:
    withBlck(value):
      return Opt.some forkyBlck.toBeaconBlockHeader()

  Opt.none(BeaconBlockHeader)

template doAssignLightClientData(
    obj: var SomeForkedLightClientUpdateWithFinality,
    dag: ChainDAGRef,
    attested_bid: BlockId,
    signature_slot: Slot,
    sync_aggregate: SyncAggregate,
    next_sync_committee: SyncCommittee | typeof(nil) = nil): Opt[void] =
  ## Update `obj` based on `attested_bid` / `signature_slot` / `sync_aggregate`
  ## and `next_sync_committee` (for full `LightClientUpdate`).
  ## Return `ok` if there were changes; `err` otherwise.

  # If `sync_aggregate` is unchanged, the rest is also unchanged
  withForkyObject(obj):
    when lcDataFork > LightClientDataFork.None:
      if forkyObject.signature_slot == signature_slot and
          forkyObject.sync_aggregate == sync_aggregate:
        return err()

  # Bump `attested_header`; if it is unchanged, finality info is also unchanged
  let new_attested_header = withForkyObject(obj):
    when lcDataFork > LightClientDataFork.None:
      template beacon_header: untyped = forkyObject.attested_header.beacon
      beacon_header.slot != attested_bid.slot or
      beacon_header.hash_tree_root() != attested_bid.root
    else:
      true
  if new_attested_header:
    let att_header = dag.getExistingLightClientHeader(attested_bid)
    withForkyHeader(att_header):
      when lcDataFork > LightClientDataFork.None:
        obj.migrateToDataFork(lcDataFork, dag.cfg)
        obj.forky(lcDataFork).attested_header.assign(forkyHeader)
      else:
        dag.handleUnexpectedLightClientError(attested_bid.slot)
        return err()
    let attested_data = dag.getLightClientData(attested_bid)
    when obj is SomeForkedLightClientUpdateWithSyncCommittee:
      withForkyObject(obj):
        when lcDataFork > LightClientDataFork.None:
          forkyObject.next_sync_committee = next_sync_committee
          forkyObject.next_sync_committee_branch =
            attested_data.next_sync_committee_branch
    let finalized_slot = attested_data.finalized_checkpoint.epoch.start_slot
    withForkyObject(obj):
      when lcDataFork > LightClientDataFork.None:
        if finalized_slot < max(dag.tail.slot, dag.backfill.slot):
          forkyObject.finalized_header.reset()
          forkyObject.finality_branch.reset()
        elif finalized_slot == GENESIS_SLOT:
          forkyObject.finalized_header.reset()
          forkyObject.finality_branch = attested_data.finality_branch
        elif finalized_slot == forkyObject.finalized_header.beacon.slot:
          forkyObject.finality_branch = attested_data.finality_branch
        else:
          let finalized_bsi = dag.getExistingBlockIdAtSlot(finalized_slot)
          if finalized_bsi.isNone:
            dag.handleUnexpectedLightClientError(finalized_slot)
            forkyObject.finalized_header.reset()
            forkyObject.finality_branch.reset()
          else:
            let finalized_bid = finalized_bsi.get.bid
            if finalized_bid.slot < max(dag.tail.slot, dag.backfill.slot):
              forkyObject.finalized_header.reset()
              forkyObject.finality_branch.reset()
            elif finalized_bid.slot != GENESIS_SLOT and
                finalized_bid.slot == forkyObject.finalized_header.beacon.slot:
              forkyObject.finality_branch = attested_data.finality_branch
            else:
              var fin_header = dag.getExistingLightClientHeader(finalized_bid)
              if fin_header.kind == LightClientDataFork.None:
                dag.handleUnexpectedLightClientError(finalized_bid.slot)
                forkyObject.finalized_header.reset()
                forkyObject.finality_branch.reset()
              else:
                fin_header.migrateToDataFork(lcDataFork, dag.cfg)
                forkyObject.finalized_header
                  .assign(fin_header.forky(lcDataFork))
                forkyObject.finality_branch = attested_data.finality_branch
  withForkyObject(obj):
    when lcDataFork > LightClientDataFork.None:
      forkyObject.sync_aggregate = sync_aggregate
      forkyObject.signature_slot = signature_slot
  ok()

proc assignLightClientData(
    obj: var ForkedLightClientFinalityUpdate,
    dag: ChainDAGRef,
    attested_bid: BlockId,
    signature_slot: Slot,
    sync_aggregate: SyncAggregate): Opt[void] {.discardable.} =
  obj.doAssignLightClientData(
    dag, attested_bid, signature_slot, sync_aggregate)

proc assignLightClientData(
    obj: var SomeForkedLightClientUpdateWithSyncCommittee,
    dag: ChainDAGRef,
    attested_bid: BlockId,
    signature_slot: Slot,
    sync_aggregate: SyncAggregate,
    next_sync_committee: SyncCommittee): Opt[void] {.discardable.} =
  obj.doAssignLightClientData(
    dag, attested_bid, signature_slot, sync_aggregate, next_sync_committee)

proc createLightClientUpdate(
    dag: ChainDAGRef,
    state: ForkyHashedBeaconState,
    blck: ForkyTrustedSignedBeaconBlock,
    parent_bid: BlockId) =
  ## Create `LightClientUpdate` instances for a given block and its post-state,
  ## and keep track of best / latest ones. Data about the parent block's
  ## post-state must be cached (`cacheLightClientData`) before calling this.

  # Verify attested block (parent) is recent enough and that state is available
  template attested_bid(): auto = parent_bid
  let attested_slot = attested_bid.slot
  if attested_slot < dag.lcDataStore.cache.tailSlot:
    dag.cacheLightClientData(state, blck,
      finalized_checkpoint = newClone state.data.finalized_checkpoint,
      current_period_best_update = (ref ForkedLightClientUpdate)(),
      latest_signature_slot = GENESIS_SLOT)
    return

  # If sync committee period changed, reset `best`
  let
    attested_period = attested_slot.sync_committee_period
    signature_slot = blck.message.slot
    signature_period = signature_slot.sync_committee_period
    attested_data = dag.getLightClientData(attested_bid)
    finalized_checkpoint =
      if attested_data.finalized_checkpoint[] ==
          state.data.finalized_checkpoint:
        attested_data.finalized_checkpoint
      else:
        newClone state.data.finalized_checkpoint
  var best =
    if attested_period != signature_period:
      (ref ForkedLightClientUpdate)()
    else:
      attested_data.current_period_best_update

  # If sync committee does not have sufficient participants, do not bump latest
  template sync_aggregate(): auto = blck.asSigned().message.body.sync_aggregate
  let
    num_active_participants = sync_aggregate.num_active_participants.uint64
    latest_signature_slot =
      if num_active_participants < MIN_SYNC_COMMITTEE_PARTICIPANTS:
        attested_data.latest_signature_slot
      else:
        signature_slot

  # To update `best`, sync committee must have sufficient participants, and
  # `signature_slot` must be in `attested_slot`'s sync committee period
  if num_active_participants < MIN_SYNC_COMMITTEE_PARTICIPANTS or
      attested_period != signature_period:
    dag.cacheLightClientData(state, blck,
      finalized_checkpoint = finalized_checkpoint,
      current_period_best_update = best,
      latest_signature_slot = latest_signature_slot)
    return

  # Check if light client data improved
  let
    finalized_slot = attested_data.finalized_checkpoint.epoch.start_slot
    finalized_bsi =
      if finalized_slot >= max(dag.tail.slot, dag.backfill.slot):
        dag.getExistingBlockIdAtSlot(finalized_slot)
      else:
        Opt.none(BlockSlotId)
    has_finality =
      finalized_bsi.isSome and
      finalized_bsi.get.bid.slot >= max(dag.tail.slot, dag.backfill.slot)
    meta = LightClientUpdateMetadata(
      attested_slot: attested_slot,
      finalized_slot: finalized_bsi.valueOr(default(BlockSlotId)).bid.slot,
      signature_slot: signature_slot,
      has_sync_committee: true,
      has_finality: has_finality,
      num_active_participants: num_active_participants)
    is_better = is_better_data(
      meta, attested_data.current_period_best_update[].toMeta())
  if not has_finality and
      signature_slot >= dag.lcDataStore.cache.sealTailSlot:
    dag.lcDataStore.cache.sealTailSlot = signature_slot + 1
  if not is_better:
    dag.cacheLightClientData(state, blck,
      finalized_checkpoint = finalized_checkpoint,
      current_period_best_update = best,
      latest_signature_slot = latest_signature_slot)
    return

  # Update best light client data for current sync committee period
  best = assignClone attested_data.current_period_best_update[]
  let res = best[].assignLightClientData(
    dag, attested_bid, signature_slot, sync_aggregate,
    state.data.next_sync_committee)
  if not res.isOk:
    dag.cacheLightClientData(state, blck,
      finalized_checkpoint = finalized_checkpoint,
      current_period_best_update = attested_data.current_period_best_update,
      latest_signature_slot = latest_signature_slot)
    return
  debug "Best LC update improved", period = attested_period, update = best[]
  dag.cacheLightClientData(state, blck,
    finalized_checkpoint = finalized_checkpoint,
    current_period_best_update = best,
    latest_signature_slot = latest_signature_slot)

func assignLightClientFinality(
    backfillData: var ForkyLightClientBackfillData,
    dag: ChainDAGRef, bid: BlockId) =
  let cachedData {.cursor.} = dag.getLightClientData(bid)
  backfillData.finalized_root = cachedData.finalized_checkpoint.root
  withLcDataFork(lcDataForkAtConsensusFork(
      dag.cfg.consensusForkAtEpoch(bid.slot.epoch))):
    when lcDataFork > LightClientDataFork.None and
        lcDataFork <= typeof(backfillData).kind:
      backfillData.finality_branch = normalize_merkle_branch(
        cachedData.finality_branch,
        typeof(backfillData).kind.finalized_root_gindex)
    else: raiseAssert "Unreachable"

proc createLightClientBackfillData(dag: ChainDAGRef, epochs: Slice[Epoch]) =
  let bsi = dag.getExistingBlockIdAtSlot(epochs.b.start_slot).valueOr:
    dag.handleUnexpectedLightClientError(epochs.b.start_slot)
    return
  var bid = bsi.bid
  for epoch in countdown(epochs.b, epochs.a):
    let
      lastSlot = epoch.start_slot
      firstSlot =
        if epoch > dag.cfg.ALTAIR_FORK_EPOCH:
          (epoch - 1).start_slot + 1
        else:
          lastSlot
    if firstSlot.epoch.start_slot < dag.lcDataStore.cache.tailSlot:
      break
    let contextEpoch =
      if bid.slot >= firstSlot:
        bid.slot.epoch
      else:
        epoch
    withLcDataFork(lcDataForkAtConsensusFork(
        dag.cfg.consensusForkAtEpoch(contextEpoch))):
      when lcDataFork > LightClientDataFork.None:
        var
          backfillData = lcDataFork.LightClientBackfillData(epoch: epoch)
          finalityBid: Opt[BlockId]
        while bid.slot >= firstSlot:
          let index = SLOTS_PER_EPOCH - 1 - (lastSlot - bid.slot)
          backfillData.block_data[index] =
            dag.getExistingLightClientBlockData(bid, lcDataFork).valueOr:
              dag.handleUnexpectedLightClientError(bid.slot)
              return
          if bid.slot < lastSlot:
            finalityBid.ok bid
          if bid.slot == GENESIS_SLOT:
            break
          bid = dag.existingParent(bid).valueOr:
            dag.handleUnexpectedLightClientError(bid.slot)
            return
        if firstSlot > GENESIS_SLOT:
          if bid.slot < dag.backfill.slot:
            return
          backfillData.parent_block_header =
            dag.getExistingBeaconBlockHeader(bid).valueOr:
              dag.handleUnexpectedLightClientError(bid.slot)
              return
          if epoch > dag.cfg.ALTAIR_FORK_EPOCH and bid.slot == firstSlot - 1:
            finalityBid.ok bid
        if finalityBid.isSome:
          backfillData.assignLightClientFinality(dag, finalityBid.get)
        dag.lcDataStore.db.putBackfillData(backfillData)
      else: raiseAssert "Unreachable"

proc createLightClientBootstrap(
    dag: ChainDAGRef, bid: BlockId): Opt[void] =
  let
    bdata = ? dag.getExistingForkedBlock(bid)
    period = bid.slot.sync_committee_period
  if not dag.lcDataStore.db.hasSyncCommittee(period):
    let didPutSyncCommittee = withState(dag.headState):
      when consensusFork in ConsensusFork.Altair ..< ConsensusFork.Izar:
        if period == forkyState.data.slot.sync_committee_period:
          dag.lcDataStore.db.putSyncCommittee(
            period, forkyState.data.current_sync_committee)
          true
        else:
          false
      else:
        false
    if not didPutSyncCommittee:
      let
        tmpState = assignClone(dag.headState)
        syncCommittee = ? dag.existingCurrentSyncCommitteeForPeriod(
          tmpState[], period)
      dag.lcDataStore.db.putSyncCommittee(period, syncCommittee)
  withBlck(bdata):
    when consensusFork in ConsensusFork.Altair ..< ConsensusFork.Izar:
      const lcDataFork = lcDataForkAtConsensusFork(consensusFork)
      var header = ForkedLightClientHeader(kind: lcDataFork)
      let blockData =
        forkyBlck.toLightClientBlockData(lcDataFork, header.forky(lcDataFork))
      dag.lcDataStore.db.putHeader(header.forky(lcDataFork))
      dag.lcDataStore.cache.recentHeaders.put(bid, header)
      dag.lcDataStore.cache.recentBlockData.put(
        bid, blockData.toLightClientBlockData(LightClientDataFork.high))
      dag.lcDataStore.db.putCurrentSyncCommitteeBranch(
        bid.slot, dag.getLightClientData(bid).current_sync_committee_branch)
    else: raiseAssert "Unreachable"
  ok()

proc initLightClientBootstrapForPeriod(
    dag: ChainDAGRef,
    period: SyncCommitteePeriod): Opt[void] =
  ## Compute and cache `LightClientBootstrap` data for all finalized
  ## epoch boundary blocks within a given sync committee period.
  if dag.finalizedHead.slot < period.start_slot:
    return ok()
  if dag.finalizedHead.slot < dag.cfg.ALTAIR_FORK_EPOCH.start_slot:
    return ok()
  if dag.lcDataStore.db.isPeriodSealed(period):
    return ok()

  let startTick = Moment.now()
  debug "Caching historic LC bootstrap data", period
  defer:
    let endTick = Moment.now()
    debug "Historic LC bootstrap data cached", period,
      cacheDur = endTick - startTick

  let
    periodStartSlot = period.start_slot
    periodEndSlot = periodStartSlot + SLOTS_PER_SYNC_COMMITTEE_PERIOD - 1
    tailSlot = max(dag.targetLightClientTailSlot, dag.tail.slot)
    lowSlot = max(periodStartSlot, tailSlot)
    highSlot = min(periodEndSlot, dag.finalizedHead.blck.slot)
    lowBoundarySlot = lowSlot.nextEpochBoundarySlot
    highBoundarySlot = highSlot.nextEpochBoundarySlot
  var
    res = ok()
    tmpState = assignClone(dag.headState)
    tmpCache: StateCache
    nextBoundarySlot = lowBoundarySlot
  while nextBoundarySlot <= highBoundarySlot:
    defer: nextBoundarySlot += SLOTS_PER_EPOCH
    let
      bsi = dag.getExistingBlockIdAtSlot(nextBoundarySlot).valueOr:
        dag.handleUnexpectedLightClientError(nextBoundarySlot)
        res.err()
        continue
      bid = bsi.bid
      boundarySlot = bid.slot.nextEpochBoundarySlot
    if boundarySlot == nextBoundarySlot and bid.slot >= lowSlot and
        not dag.hasCurrentSyncCommitteeBranch(bid.slot):
      let bdata = dag.getExistingForkedBlock(bid).valueOr:
        dag.handleUnexpectedLightClientError(bid.slot)
        res.err()
        continue
      if not dag.updateExistingState(
          tmpState[], bid.atSlot, save = false, tmpCache):
        dag.handleUnexpectedLightClientError(bid.slot)
        res.err()
        continue
      withStateAndBlck(tmpState[], bdata):
        when consensusFork in ConsensusFork.Altair ..< ConsensusFork.Izar:
          const lcDataFork = lcDataForkAtConsensusFork(consensusFork)
          if not dag.lcDataStore.db.hasSyncCommittee(period):
            dag.lcDataStore.db.putSyncCommittee(
              period, forkyState.data.current_sync_committee)
          dag.lcDataStore.db.putHeader(
            forkyBlck.toLightClientHeader(lcDataFork))
          dag.lcDataStore.db.putCurrentSyncCommitteeBranch(
            bid.slot, forkyState.data.build_proof(
              lcDataFork.current_sync_committee_gindex).get)
        else: raiseAssert "Unreachable"
  res

proc initLightClientUpdateForPeriod(
    dag: ChainDAGRef, period: SyncCommitteePeriod): Opt[void] =
  ## Compute and cache the best `LightClientUpdate` within a given
  ## sync committee period up through the finalized head block.
  ## Non-finalized blocks are processed incrementally by other functions.
  ## Should not be called for periods for which incremental computation started.
  if dag.finalizedHead.slot < period.start_slot:
    return ok()
  if dag.finalizedHead.slot < dag.cfg.ALTAIR_FORK_EPOCH.start_slot:
    return ok()
  if dag.lcDataStore.db.isPeriodSealed(period):
    return ok()

  let startTick = Moment.now()
  debug "Computing best historic LC update", period
  proc logBest(endTick = Moment.now()) =
    # Using a helper function reduces code size as the `defer` beneath is
    # replicated on every `return`, and the log statement allocates another
    # copy of the arguments on the stack for each instantiation (~1 MB stack!)
    debug "Best historic LC update computed",
      period, update = dag.lcDataStore.db.getBestUpdate(period),
      computeDur = endTick - startTick
  defer: logBest()

  proc maxParticipantsBlock(
      dag: ChainDAGRef, highBid: BlockId, lowSlot: Slot
  ): tuple[bid: Opt[BlockId], res: Opt[void]] =
    ## Determine the earliest block with most sync committee signatures among
    ## ancestors of `highBid` with at least `lowSlot` as parent block slot.
    ## Return `err` if no block with `MIN_SYNC_COMMITTEE_PARTICIPANTS` exists.
    ## `res` in result indicates whether no unexpected errors occurred.
    var
      maxParticipants = MIN_SYNC_COMMITTEE_PARTICIPANTS
      maxBid: Opt[BlockId]
      res = Opt[void].ok()
      bid = highBid
    while true:
      if bid.slot <= lowSlot:
        break
      let parentBid = dag.existingParent(bid).valueOr:
        dag.handleUnexpectedLightClientError(bid.slot)
        res.err()
        break
      if parentBid.slot < lowSlot:
        break
      let
        bdata = dag.getExistingForkedBlock(bid).valueOr:
          dag.handleUnexpectedLightClientError(bid.slot)
          res.err()
          break
        numParticipants =
          withBlck(bdata):
            when consensusFork in ConsensusFork.Altair ..< ConsensusFork.Izar:
              forkyBlck.message.body.sync_aggregate.num_active_participants
            else: raiseAssert "Unreachable"
      if numParticipants >= maxParticipants:
        maxParticipants = numParticipants
        maxBid.ok bid
      bid = parentBid
    (bid: maxBid, res: res)

  # Determine the block in the period with highest sync committee participation
  let
    periodStartSlot = period.start_slot
    periodEndSlot = periodStartSlot + SLOTS_PER_SYNC_COMMITTEE_PERIOD - 1
    tailSlot = max(dag.targetLightClientTailSlot, dag.tail.slot)
    lowSlot = max(periodStartSlot, tailSlot)
    highSlot = min(periodEndSlot, dag.finalizedHead.blck.slot)
    highBsi = dag.getExistingBlockIdAtSlot(highSlot).valueOr:
      dag.handleUnexpectedLightClientError(highSlot)
      return err()
    highBid = highBsi.bid
    maxParticipantsRes = dag.maxParticipantsBlock(highBid, lowSlot)
    maxParticipantsBid = maxParticipantsRes.bid.valueOr:
      const update = default(ForkedLightClientUpdate)
      dag.lcDataStore.db.putBestUpdate(period, update)
      return maxParticipantsRes.res

  # The block with highest participation may refer to a `finalized_checkpoint`
  # in a different sync committee period. If that is the case, search for a
  # later block with a `finalized_checkpoint` within the given sync committee
  # period, despite it having a lower sync committee participation
  var
    res = ok()
    tmpState = assignClone(dag.headState)
    signatureBid {.noinit.}: BlockId
    finalizedBsi {.noinit.}: BlockSlotId
  signatureBid.slot = FAR_FUTURE_SLOT
  finalizedBsi.bid.slot = FAR_FUTURE_SLOT
  while true:
    if signatureBid.slot == FAR_FUTURE_SLOT:
      signatureBid = maxParticipantsBid
    else:
      let signatureRes = dag.maxParticipantsBlock(highBid, signatureBid.slot)
      if signatureRes.res.isErr:
        res.err()
      signatureBid = signatureRes.bid.valueOr:
        signatureBid = maxParticipantsBid
        break
    let
      attestedBid = dag.existingParent(signatureBid).valueOr:
        dag.handleUnexpectedLightClientError(signatureBid.slot)
        res.err()
        continue
      finalizedEpoch = block:
        dag.withUpdatedExistingState(tmpState[], attestedBid.atSlot) do:
          withState(updatedState):
            when consensusFork >= ConsensusFork.Altair:
              forkyState.data.finalized_checkpoint.epoch
            else: raiseAssert "Unreachable"
        do:
          dag.handleUnexpectedLightClientError(attestedBid.slot)
          res.err()
          continue
      finalizedSlot = finalizedEpoch.start_slot
      pendingFinalizedBsi =
        if finalizedSlot >= max(dag.tail.slot, dag.backfill.slot):
          dag.getExistingBlockIdAtSlot(finalizedSlot).valueOr:
            dag.handleUnexpectedLightClientError(finalizedSlot)
            res.err()
            continue
        else:
          continue
    if pendingFinalizedBsi.bid.slot >= periodStartSlot:
      finalizedBsi = pendingFinalizedBsi
      break
    if signatureBid == maxParticipantsBid:
      finalizedBsi = pendingFinalizedBsi # For fallback `break` at start of loop

  # Save best light client data for given period
  var update: ForkedLightClientUpdate
  let attestedBid = dag.existingParent(signatureBid).valueOr:
    dag.handleUnexpectedLightClientError(signatureBid.slot)
    return err()
  dag.withUpdatedExistingState(tmpState[], attestedBid.atSlot) do:
    let bdata = dag.getExistingForkedBlock(bid).valueOr:
      dag.handleUnexpectedLightClientError(bid.slot)
      return err()
    withStateAndBlck(updatedState, bdata):
      when consensusFork in ConsensusFork.Altair ..< ConsensusFork.Izar:
        const lcDataFork = lcDataForkAtConsensusFork(consensusFork)
        update = ForkedLightClientUpdate.init lcDataFork.LightClientUpdate(
          attested_header: forkyBlck.toLightClientHeader(lcDataFork),
          next_sync_committee: forkyState.data.next_sync_committee)
        if finalizedBsi.bid.slot != FAR_FUTURE_SLOT:
          const union_indices = get_union_indices(
            lcDataFork.finalized_root_gindex,
            lcDataFork.next_sync_committee_gindex)
          let union_roots = forkyState.data.hash_tree_root(union_indices).get
          update.forky(lcDataFork).next_sync_committee_branch =
            union_roots.extract_branch(
              union_indices, lcDataFork.next_sync_committee_gindex).get
          update.forky(lcDataFork).finality_branch =
            union_roots.extract_branch(
              union_indices, lcDataFork.finalized_root_gindex).get
        else:
          update.forky(lcDataFork).next_sync_committee_branch =
            forkyState.data.build_proof(
              lcDataFork.next_sync_committee_gindex).get
      else: raiseAssert "Unreachable"
  do:
    dag.handleUnexpectedLightClientError(attestedBid.slot)
    return err()
  if finalizedBsi.bid.slot != FAR_FUTURE_SLOT and
      finalizedBsi.slot != GENESIS_SLOT:
    let bdata = dag.getExistingForkedBlock(finalizedBsi.bid).valueOr:
      dag.handleUnexpectedLightClientError(finalizedBsi.bid.slot)
      return err()
    withBlck(bdata):
      withForkyUpdate(update):
        when lcDataFork > LightClientDataFork.None:
          when lcDataFork >= lcDataForkAtConsensusFork(consensusFork):
            forkyUpdate.finalized_header =
              forkyBlck.toLightClientHeader(lcDataFork)
          else: raiseAssert "Unreachable"
  let bdata = dag.getExistingForkedBlock(signatureBid).valueOr:
    dag.handleUnexpectedLightClientError(signatureBid.slot)
    return err()
  withBlck(bdata):
    when consensusFork in ConsensusFork.Altair ..< ConsensusFork.Izar:
      withForkyUpdate(update):
        when lcDataFork > LightClientDataFork.None:
          forkyUpdate.sync_aggregate =
            forkyBlck.asSigned().message.body.sync_aggregate
    else: raiseAssert "Unreachable"
  withForkyUpdate(update):
    when lcDataFork > LightClientDataFork.None:
      forkyUpdate.signature_slot = signatureBid.slot

  dag.lcDataStore.db.putBestUpdate(period, update)
  res

proc initLightClientDataForPeriod(
    dag: ChainDAGRef, period: SyncCommitteePeriod): Opt[void] =
  ## Import light client data for a given sync committee period.
  if dag.lcDataStore.db.isPeriodSealed(period):
    return ok()
  let
    res1 = dag.initLightClientBootstrapForPeriod(period)
    res2 = dag.initLightClientUpdateForPeriod(period)
  if res1.isErr or res2.isErr:
    return err()
  let
    lowSlot = max(period.start_slot, dag.cfg.ALTAIR_FORK_EPOCH.start_slot)
    fullPeriodCovered =
      max(dag.tailStateSlot, dag.backfill.slot) <= lowSlot and
      dag.finalizedHead.slot >= (period + 1).start_slot
  if fullPeriodCovered:
    let
      update = dag.lcDataStore.db.getBestUpdate(period)
      meta = update.toMeta()
    if meta.has_finality and
        hasSupermajoritySyncParticipation(meta.num_active_participants):
      dag.lcDataStore.db.sealPeriod(period)
  ok()

proc loadHead(dag: ChainDAGRef, head: BlockRef): Opt[void] =
  ## Initialize light client data for a given head's non-finalized blocks.
  let tailSlot = dag.lcDataStore.cache.tailSlot
  if head.slot < tailSlot:
    return ok()
  result.ok()

  proc isSyncAggregateCanonical(
      dag: ChainDAGRef, state: ForkyHashedBeaconState,
      sync_aggregate: TrustedSyncAggregate, signature_slot: Slot): bool =
    if signature_slot > state.data.slot:
      return false
    let bid = dag.getBlockIdAtSlot(state, signature_slot).valueOr:
      return false
    if bid.slot != signature_slot:
      return false
    let bdata = dag.getForkedBlock(bid).valueOr:
      return false
    withBlck(bdata):
      when consensusFork in ConsensusFork.Altair ..< ConsensusFork.Izar:
        forkyBlck.message.body.sync_aggregate == sync_aggregate
      else:
        false

  # Build list of blocks to process.
  # As it is slow to load states in descending order,
  # build a reverse todo list to then process them in ascending order
  var
    blocks = newSeqOfCap[BlockId](head.slot - tailSlot + 1)
    bid = head.bid
  while bid.slot > tailSlot:
    blocks.add bid
    if bid in dag.lcDataStore.cache.data:
      break
    bid = dag.existingParent(bid).valueOr:
      dag.handleUnexpectedLightClientError(bid.slot)
      result.err()
      break
  if bid.slot == tailSlot:
    blocks.add bid

  # Process blocks (reuses `dag.clearanceState`)
  var cache: StateCache
  let startIndex =
    if blocks[^1] in dag.lcDataStore.cache.data:
      blocks.high - 1
    else:
      blocks.high
  for i in countdown(startIndex, 0):
    bid = blocks[i]
    if not dag.updateExistingState(
        dag.clearanceState, bid.atSlot(), save = false, cache):
      dag.handleUnexpectedLightClientError(bid.slot)
      result.err()
      continue
    let bdata = dag.getExistingForkedBlock(bid).valueOr:
      dag.handleUnexpectedLightClientError(bid.slot)
      result.err()
      continue
    withStateAndBlck(dag.clearanceState, bdata):
      when consensusFork in ConsensusFork.Altair ..< ConsensusFork.Izar:
        if i == blocks.high:
          let
            finalized_checkpoint = newClone forkyState.data.finalized_checkpoint
            period = bid.slot.sync_committee_period
            best = newClone dag.lcDataStore.db.getBestUpdate(period)
          withForkyUpdate(best[]):
            when lcDataFork > LightClientDataFork.None:
              let
                attestedSlot = forkyUpdate.attested_header.beacon.slot
                signatureSlot = forkyUpdate.signature_slot
              if attestedSlot.sync_committee_period != period or
                  signatureSlot.sync_committee_period != period:
                error "Invalid LC data cached", best = best[], period
                best[].reset()
              elif not dag.isSyncAggregateCanonical(
                  forkyState,
                  forkyUpdate.sync_aggregate.asTrusted(),  # From DB, is trusted
                  forkyUpdate.signature_slot):
                best[].reset()  # Cached data is too recent or from other branch
              else:
                discard  # Cached data is ancestor of `bid`
          if best[].kind > LightClientDataFork.None and
              bid.slot >= dag.lcDataStore.cache.sealTailSlot:
            let
              meta = best[].toMeta()
              has_supermajority =
                hasSupermajoritySyncParticipation(meta.num_active_participants)
            if not meta.has_finality or not has_supermajority:
              dag.lcDataStore.cache.sealTailSlot = bid.slot + 1
          dag.cacheLightClientData(forkyState, forkyBlck,
            finalized_checkpoint = finalized_checkpoint,
            current_period_best_update = best,
            latest_signature_slot = GENESIS_SLOT)
        else:
          dag.createLightClientUpdate(
            forkyState, forkyBlck, parentBid = blocks[i + 1])
      else: raiseAssert "Unreachable"

proc initLightClientDataCache*(dag: ChainDAGRef) =
  ## Initialize cached light client data
  if not dag.shouldImportLcData:
    return

  # Initialize tail slot.
  # Both state and blocks must be available to construct light client data,
  # see `cacheLightClientData`. If blocks are unavailable, most parts of the
  # `LightClientHeader` could be reconstructed from the corresponding post-state
  # but `execution_branch` (since Capella) requires full block availability.
  # If the assumed-to-be-available range of states / blocks turns out to be
  # actually unavailable (database inconsistencies), the `tailSlot` will adjust
  # using `handleUnexpectedLightClientError`. This is unexpected and is logged,
  # but recoverable by excluding the unavailable range from LC data collection.
  let targetTailSlot = max(
    # User configured horizon
    dag.targetLightClientTailSlot,
    max(
      # State availability, needed for `cacheLightClientData`
      dag.tailStateSlot,
      # Block availability, needed for `LightClientHeader.execution_branch`
      dag.backfill.slot))

  var maxHeadSlot = dag.head.slot
  for additionalHead in dag.heads:
    if additionalHead.slot > maxHeadSlot:
      maxHeadSlot = additionalHead.slot

  dag.lcDataStore.cache.tailSlot = max(maxHeadSlot, targetTailSlot)
  if maxHeadSlot < dag.lcDataStore.cache.tailSlot:
    return
  if maxHeadSlot.epoch >= dag.cfg.IZAR_FORK_EPOCH:
    debugIzarComment "Izar currently lacks sync committees"
    return

  # Import light client data for finalized period through finalized head
  let
    finalizedSlot = max(dag.finalizedHead.blck.slot, targetTailSlot)
    finalizedPeriod = finalizedSlot.sync_committee_period
  var res =
    if dag.lcDataStore.importMode == LightClientDataImportMode.OnlyNew:
      Opt[void].ok()
    elif finalizedSlot >= dag.lcDataStore.cache.tailSlot:
      Opt[void].ok()
    else:
      dag.lcDataStore.cache.tailSlot = finalizedSlot
      dag.initLightClientDataForPeriod(finalizedPeriod)

  let lightClientStartTick = Moment.now()
  logScope:
    lightClientDataMaxPeriods = dag.lcDataStore.maxPeriods
    importMode = dag.lcDataStore.importMode
  debug "Initializing cached LC data", res, targetTailSlot

  # Import non-finalized light client data (reuses `dag.clearanceState`)
  if dag.loadHead(dag.head).isErr:
    res.err()
  for additionalHead in dag.heads:
    if dag.loadHead(additionalHead).isErr:
      res.err()

  # Import initial `LightClientBootstrap`
  if dag.finalizedHead.blck.slot >= dag.lcDataStore.cache.tailSlot:
    if dag.createLightClientBootstrap(dag.finalizedHead.blck.bid).isErr:
      dag.handleUnexpectedLightClientError(dag.finalizedHead.blck.bid.slot)
      res.err()

  let lightClientEndTick = Moment.now()
  debug "Initialized cached LC data",
    initDur = lightClientEndTick - lightClientStartTick, res
  if res.isErr:
    return

  # Import initial `LightClientBackfillData`
  if dag.lcDataStore.importBackfill:
    dag.createLightClientBackfillData(
      dag.lcDataStore.cache.tailSlot.nextEpochBoundarySlot.epoch ..
      dag.finalizedHead.slot.epoch)

  # Import historic data
  if dag.lcDataStore.importMode == LightClientDataImportMode.Full:
    dag.lcDataStore.cache.tailSlot = targetTailSlot
    let targetTailPeriod = targetTailSlot.sync_committee_period
    if targetTailPeriod < finalizedPeriod:
      # `countdown` through 0 fails on distinct `uint64`
      # https://github.com/nim-lang/Nim/pull/19926
      var period = finalizedPeriod - 1
      while period >= targetTailPeriod:
        if dag.initLightClientDataForPeriod(period).isErr:
          res.err()
        if period <= targetTailPeriod:
          break
        dec period
      debug "Historic LC data imported", res

proc processNewBlockForLightClient*(
    dag: ChainDAGRef,
    state: ForkedHashedBeaconState,
    signedBlock: ForkyTrustedSignedBeaconBlock,
    parentBid: BlockId) =
  ## Update light client data with information from a new block.
  if not dag.shouldImportLcData:
    return
  if signedBlock.message.slot < dag.lcDataStore.cache.tailSlot:
    return

  const consensusFork = typeof(signedBlock).kind
  when consensusFork in ConsensusFork.Altair ..< ConsensusFork.Izar:
    template forkyState: untyped = state.forky(consensusFork)
    dag.createLightClientUpdate(forkyState, signedBlock, parentBid)
  elif consensusFork >= ConsensusFork.Izar:
    debugIzarComment "Izar currently lacks sync committees"
  else:
    raiseAssert "Unreachable"  # `tailSlot` cannot be before Altair

proc processHeadChangeForLightClient*(dag: ChainDAGRef) =
  ## Update light client data to account for a new head block.
  ## Note that `dag.finalizedHead` is not yet updated when this is called.
  if not dag.shouldImportLcData:
    return
  if dag.head.slot.epoch >= dag.cfg.IZAR_FORK_EPOCH:
    debugIzarComment "Izar currently lacks sync committees"
    return
  let tailSlot = dag.lcDataStore.cache.tailSlot
  if dag.head.slot < tailSlot:
    return

  # Commit best light client data for non-finalized periods
  let
    headPeriod = dag.head.slot.sync_committee_period
    lowSlot = max(tailSlot, dag.finalizedHead.slot)
    lowPeriod = lowSlot.sync_committee_period
    lowBlockSlot = max(tailSlot, dag.finalizedHead.blck.slot)
  var blck = dag.head
  for period in countdown(headPeriod, lowPeriod):
    blck = blck.get_ancestor((period + 1).start_slot - 1)
    if blck == nil or blck.slot < lowBlockSlot:
      break
    if blck.slot < period.start_slot:
      const update = default(ForkedLightClientUpdate)
      dag.lcDataStore.db.putBestUpdate(period, update)
    else:
      dag.lcDataStore.db.putBestUpdate(
        period, dag.getLightClientData(blck.bid).current_period_best_update[])

  # Update latest light client data
  template latest(): untyped = dag.lcDataStore.cache.latest
  let
    head_data = dag.getLightClientData(dag.head.bid)
    signature_slot = head_data.latest_signature_slot
  if signature_slot <= lowSlot:
    latest.reset()
    return
  blck = dag.head.get_ancestor(signature_slot)
  if blck == nil or blck.parent == nil or blck.parent.slot < lowSlot:
    # If `attested_bid` is before `finalizedHead`, we don't have cached data.
    latest.reset()
    return
  let
    signature_bid = blck.bid
    attested_bid = blck.parent.bid
    sync_aggregate = dag.getExistingSyncAggregate(signature_bid).valueOr:
      dag.handleUnexpectedLightClientError(signature_bid.slot)
      return
    old_meta = latest.toMeta()
  latest.assignLightClientData(
    dag, attested_bid, signature_slot, sync_aggregate)
  let
    new_meta = latest.toMeta()
    new_optimistic =
      if new_meta.attested_slot != old_meta.attested_slot:
        new_meta.attested_slot > old_meta.attested_slot
      else:
        new_meta.signature_slot > old_meta.signature_slot
    new_finality =
      if not new_meta.has_finality:
        false
      elif not old_meta.has_finality:
        true
      elif new_meta.finalized_slot != old_meta.finalized_slot:
        new_meta.finalized_slot > old_meta.finalized_slot
      else:
        let
          old_has_supermajority =
            hasSupermajoritySyncParticipation(old_meta.num_active_participants)
          new_has_supermajority =
            hasSupermajoritySyncParticipation(new_meta.num_active_participants)
        new_has_supermajority > old_has_supermajority
  if new_finality and dag.lcDataStore.onLightClientFinalityUpdate != nil:
    dag.lcDataStore.onLightClientFinalityUpdate(latest)
  if new_optimistic and dag.lcDataStore.onLightClientOptimisticUpdate != nil:
    dag.lcDataStore.onLightClientOptimisticUpdate(latest.toOptimistic())

proc processFinalizationForLightClient*(
    dag: ChainDAGRef, oldFinalizedHead: BlockSlot) =
  ## Prune cached data that is no longer useful for creating future
  ## `LightClientUpdate` and `LightClientBootstrap` instances.
  ## This needs to be called whenever `finalized_checkpoint` changes.
  if not dag.shouldImportLcData:
    return
  if dag.head.slot.epoch >= dag.cfg.IZAR_FORK_EPOCH:
    debugIzarComment "Izar currently lacks sync committees"
    return
  let finalizedSlot = dag.finalizedHead.slot
  if finalizedSlot < dag.lcDataStore.cache.tailSlot:
    return

  # Cache `LightClientBootstrap` for newly finalized epoch boundary blocks
  let
    firstNewSlot = oldFinalizedHead.slot + 1
    lowSlot = max(firstNewSlot, dag.lcDataStore.cache.tailSlot)
  var boundarySlot = finalizedSlot
  while boundarySlot >= lowSlot:
    let
      bsi = dag.getExistingBlockIdAtSlot(boundarySlot).valueOr:
        dag.handleUnexpectedLightClientError(boundarySlot)
        break
      bid = bsi.bid
    if bid.slot >= lowSlot:
      if dag.createLightClientBootstrap(bid).isErr:
        dag.handleUnexpectedLightClientError(bid.slot)
        break
    boundarySlot = bid.slot.nextEpochBoundarySlot
    if boundarySlot < SLOTS_PER_EPOCH:
      break
    boundarySlot -= SLOTS_PER_EPOCH

  # Seal sync committee periods for which data can no longer improve further
  let
    oldFinalizedPeriod = oldFinalizedHead.slot.sync_committee_period
    newFinalizedPeriod = dag.finalizedHead.slot.sync_committee_period
  if newFinalizedPeriod > oldFinalizedPeriod:
    for period in countdown(newFinalizedPeriod - 1, oldFinalizedPeriod):
      let tailSlot = max(
        dag.lcDataStore.cache.tailSlot, dag.lcDataStore.cache.sealTailSlot)
      if tailSlot > period.start_slot:
        break
      debug "Best LC update sealed",
        period, update = dag.lcDataStore.db.getBestUpdate(period)
      dag.lcDataStore.db.sealPeriod(period)

  # Cache `LightClientBackfillData` for newly finalized epochs
  if dag.lcDataStore.importBackfill:
    dag.createLightClientBackfillData(
      lowSlot.nextEpochBoundarySlot.epoch .. finalizedSlot.epoch)

  # Prune light client data that is no longer referrable by future updates
  var bidsToDelete: seq[BlockId]
  for bid, data in dag.lcDataStore.cache.data:
    if bid.slot >= dag.finalizedHead.blck.slot:
      continue
    bidsToDelete.add bid
  for bid in bidsToDelete:
    dag.lcDataStore.cache.data.del bid

  # Prune seal tracking data that is no longer relevant
  let targetTailPeriod = dag.targetLightClientTailSlot.sync_committee_period
  dag.lcDataStore.db.keepPeriodsFrom(targetTailPeriod)

proc getLightClientBootstrap(
    dag: ChainDAGRef,
    header: ForkyLightClientHeader): ForkedLightClientBootstrap =
  let
    slot = header.beacon.slot
    period = slot.sync_committee_period
    blockRoot = hash_tree_root(header.beacon)
  if slot < dag.targetLightClientTailSlot:
    debug "LC bootstrap unavailable: Block too old", slot
    return default(ForkedLightClientBootstrap)
  if slot > dag.finalizedHead.blck.slot:
    debug "LC bootstrap unavailable: Not finalized", blockRoot
    return default(ForkedLightClientBootstrap)

  # Ensure `current_sync_committee_branch` is known
  if dag.lcDataStore.importMode == LightClientDataImportMode.OnDemand and
      not dag.hasCurrentSyncCommitteeBranch(slot):
    let bsi = dag.getExistingBlockIdAtSlot(slot).valueOr:
      return default(ForkedLightClientBootstrap)
    if bsi.bid.root != blockRoot:
      debug "LC bootstrap unavailable: Not canonical", blockRoot
      return default(ForkedLightClientBootstrap)
    let tmpState = assignClone(dag.headState)
    dag.withUpdatedExistingState(tmpState[], bsi) do:
      withState(updatedState):
        when consensusFork in ConsensusFork.Altair ..< ConsensusFork.Izar:
          const lcDataFork = lcDataForkAtConsensusFork(consensusFork)
          if not dag.lcDataStore.db.hasSyncCommittee(period):
            dag.lcDataStore.db.putSyncCommittee(
              period, forkyState.data.current_sync_committee)
          dag.lcDataStore.db.putHeader(header)
          dag.lcDataStore.db.putCurrentSyncCommitteeBranch(
            slot, forkyState.data.build_proof(
              lcDataFork.current_sync_committee_gindex).get)
        else: raiseAssert "Unreachable"
    do: return default(ForkedLightClientBootstrap)

  # Ensure `current_sync_committee` is known
  if not dag.lcDataStore.db.hasSyncCommittee(period):
    let
      tmpState = assignClone(dag.headState)
      syncCommittee = dag.existingCurrentSyncCommitteeForPeriod(
        tmpState[], period).valueOr:
          return default(ForkedLightClientBootstrap)
    dag.lcDataStore.db.putSyncCommittee(period, syncCommittee)

  # Construct `LightClientBootstrap` from cached data
  const lcDataFork = typeof(header).kind
  ForkedLightClientBootstrap.init(lcDataFork.LightClientBootstrap(
    header: header,
    current_sync_committee: (block:
      var syncCommittee: SyncCommittee
      dag.lcDataStore.db.getSyncCommittee(period, syncCommittee).isOkOr:
        debug "LC bootstrap unavailable: Sync committee not cached", period
        return default(ForkedLightClientBootstrap)
      syncCommittee),
    current_sync_committee_branch: (block:
      getCurrentSyncCommitteeBranch[lcDataFork.CurrentSyncCommitteeBranch](
          dag.lcDataStore.db, slot).valueOr:
        debug "LC bootstrap unavailable: Committee branch not cached", slot
        return default(ForkedLightClientBootstrap))))

proc getLightClientBootstrap*(
    dag: ChainDAGRef,
    blockRoot: Eth2Digest): ForkedLightClientBootstrap =
  # Try to load from cache
  withAll(LightClientDataFork):
    when lcDataFork > LightClientDataFork.None:
      let header = getHeader[lcDataFork.LightClientHeader](
        dag.lcDataStore.db, blockRoot)
      if header.isOk:
        return dag.getLightClientBootstrap(header.get)

  # Fallback to DAG
  let bdata = dag.getForkedBlock(blockRoot).valueOr:
    debug "LC bootstrap unavailable: Block not found", blockRoot
    return default(ForkedLightClientBootstrap)
  if not dag.isFinalized(bdata.toBlockId()):
    debug "LC bootstrap unavailable: Not finalized", blockRoot
    return default(ForkedLightClientBootstrap)
  withBlck(bdata):
    when consensusFork in ConsensusFork.Altair ..< ConsensusFork.Izar:
      const lcDataFork = lcDataForkAtConsensusFork(consensusFork)
      let header = forkyBlck.toLightClientHeader(lcDataFork)
      result = dag.getLightClientBootstrap(header)
      if result.kind > LightClientDataFork.None:
        dag.lcDataStore.db.putHeader(header)
    else:
      debug "LC bootstrap unavailable: No sync committee", blockRoot
      return default(ForkedLightClientBootstrap)

proc getLightClientUpdateForPeriod*(
    dag: ChainDAGRef,
    period: SyncCommitteePeriod): ForkedLightClientUpdate =
  if dag.lcDataStore.importMode == LightClientDataImportMode.OnDemand and
      period < dag.finalizedHead.blck.slot.sync_committee_period and
      (period + 1).start_epoch <= dag.cfg.IZAR_FORK_EPOCH:
    if dag.initLightClientUpdateForPeriod(period).isErr:
      return default(ForkedLightClientUpdate)
  result = dag.lcDataStore.db.getBestUpdate(period)
  let numParticipants = withForkyUpdate(result):
    when lcDataFork > LightClientDataFork.None:
      forkyUpdate.sync_aggregate.num_active_participants
    else:
      0
  if numParticipants < MIN_SYNC_COMMITTEE_PARTICIPANTS:
    return default(ForkedLightClientUpdate)

func getLightClientFinalityUpdate*(
    dag: ChainDAGRef): ForkedLightClientFinalityUpdate =
  let
    finalityUpdate = dag.lcDataStore.cache.latest
    numParticipants = withForkyFinalityUpdate(finalityUpdate):
      when lcDataFork > LightClientDataFork.None:
        forkyFinalityUpdate.sync_aggregate.num_active_participants
      else:
        0
  if numParticipants < MIN_SYNC_COMMITTEE_PARTICIPANTS:
    return default(ForkedLightClientFinalityUpdate)
  finalityUpdate

func getLightClientOptimisticUpdate*(
    dag: ChainDAGRef): ForkedLightClientOptimisticUpdate =
  result = dag.lcDataStore.cache.latest.toOptimistic
  let numParticipants = withForkyOptimisticUpdate(result):
    when lcDataFork > LightClientDataFork.None:
      forkyOptimisticUpdate.sync_aggregate.num_active_participants
    else:
      0
  if numParticipants < MIN_SYNC_COMMITTEE_PARTICIPANTS:
    return default(ForkedLightClientOptimisticUpdate)

func checkpointSlot(data: ForkyLightClientEpochData): Opt[Slot] =
  for i in countdown(data.block_data.high, data.block_data.low):
    if data.block_data[i] != static(default(typeof(data.block_data[i]))):
      return Opt.some(data.epoch.start_slot - (SLOTS_PER_EPOCH - 1 - i.uint64))
  Opt.none(Slot)

func isLastCheckpointOfPeriod(dag: ChainDAGRef, slot: Slot): bool =
  let nextPeriodEpoch = (slot.sync_committee_period + 1).start_epoch
  if dag.finalizedHead.slot.epoch < nextPeriodEpoch:
    return false
  let previous = dag.getBlockIdAtSlot((nextPeriodEpoch - 1).start_slot).valueOr:
    return false
  if previous.bid.slot > slot:
    return false
  let checkpoint = dag.getBlockIdAtSlot(nextPeriodEpoch.start_slot).valueOr:
    return false
  if checkpoint.isProposed:
    previous.bid.slot == slot
  else:
    checkpoint.bid.slot == slot

proc getLightClientEpochData*(
    dag: ChainDAGRef, epoch: Epoch): ForkedLightClientEpochData =
  result.toLightClientBackfillData = dag.lcDataStore.db.getBackfillData(epoch)
  withForkyEpochData(result):
    when lcDataFork > LightClientDataFork.None:
      let slot = forkyEpochData.checkpointSlot.valueOr:
        return
      if dag.isLastCheckpointOfPeriod(slot):
        template committees: untyped =
          forkyEpochData.bootstrap_data.current_sync_committee
        let period = slot.sync_committee_period
        doAssert committees.setLenUninit(1)
        dag.lcDataStore.db.getSyncCommittee(period, committees[0]).isOkOr:
          error "Sync committee failed to load unexpectedly", epoch, period
          doAssert strictVerification notin dag.updateFlags
          return default(ForkedLightClientEpochData)
      forkyEpochData.bootstrap_data.current_sync_committee_branch =
        getCurrentSyncCommitteeBranch[lcDataFork.CurrentSyncCommitteeBranch](
            dag.lcDataStore.db, slot).valueOr:
          error "Committee branch failed to load unexpectedly", epoch, slot
          doAssert strictVerification notin dag.updateFlags
          return default(ForkedLightClientEpochData)
      when lcDataFork >= LightClientDataFork.Capella:
        let header = getHeader[lcDataFork.LightClientHeader](
            dag.lcDataStore.db, slot)
        if header.isNone:
          error "Header failed to load unexpectedly", epoch, slot
          doAssert strictVerification notin dag.updateFlags
          return default(ForkedLightClientEpochData)
        when lcDataFork >= LightClientDataFork.Gloas:
          forkyEpochData.bootstrap_data.execution_block_hash =
            header.get.execution_block_hash
        else:
          forkyEpochData.bootstrap_data.execution.assign(header.get.execution)
        forkyEpochData.bootstrap_data.execution_branch =
          header.get.execution_branch
    else:
      debug "LC epoch data unavailable: Backfill data not cached", epoch
