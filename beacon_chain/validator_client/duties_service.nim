# beacon_chain
# Copyright (c) 2021-2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

import std/[os, sets, sequtils]
import chronicles, metrics
import ../spec/[pq_vrf, xmss]
import ../validators/[pq_key_files, pq_tree_cache, xmss_leaf_record]
import ./[common, api, block_service, selection_proofs]

const
  ServiceName = "duties_service"
  SUBSCRIPTION_LOOKAHEAD_EPOCHS* = 4'u64
  AGGREGATION_PRE_COMPUTE_SLOTS* = 2'u64
    # We do pre-computation for current and next slot only. Pre-computation
    # is good for low number of validators, but with big count of validators
    # number of remote signature requests could overload remote signature
    # service.

logScope: service = ServiceName

type
  DutiesServiceLoop* = enum
    AttesterLoop, ProposerLoop, IndicesLoop, SyncCommitteeLoop,
    SelectionProofsLoop, ProposerPreparationLoop, ValidatorRegisterLoop,
    DynamicValidatorsLoop, SlashPruningLoop, PtcLoop, ProposerPreferencesLoop

chronicles.formatIt(DutiesServiceLoop):
  case it
  of AttesterLoop: "attester_loop"
  of ProposerLoop: "proposer_loop"
  of IndicesLoop: "index_loop"
  of SyncCommitteeLoop: "sync_committee_loop"
  of SelectionProofsLoop: "selection_proofs_loop"
  of ProposerPreparationLoop: "proposer_prepare_loop"
  of ValidatorRegisterLoop: "validator_register_loop"
  of DynamicValidatorsLoop: "dynamic_validators_loop"
  of SlashPruningLoop: "slashing_pruning_loop"
  of PtcLoop: "ptc_loop"
  of ProposerPreferencesLoop: "proposer_preferences_loop"

proc checkDuty(duty: RestAttesterDuty): bool =
  (duty.committee_length <= MAX_VALIDATORS_PER_COMMITTEE) and
  (uint64(duty.committee_index) < MAX_COMMITTEES_PER_SLOT) and
  (uint64(duty.validator_committee_index) < duty.committee_length) and
  (uint64(duty.validator_index) <= VALIDATOR_REGISTRY_LIMIT)

proc checkSyncDuty(duty: RestSyncCommitteeDuty): bool =
  uint64(duty.validator_index) <= VALIDATOR_REGISTRY_LIMIT

func pruneDependentRoots(
    dependentRoots: var Table[Epoch, Eth2Digest], currentEpoch: Epoch) =
  var epochsToPrune: seq[Epoch]
  for epoch in dependentRoots.keys():
    if epoch < currentEpoch:
      epochsToPrune.add(epoch)
  for epoch in epochsToPrune:
    dependentRoots.del(epoch)

proc updateDependentRoot(
    dependentRoots: var Table[Epoch, Eth2Digest],
    epoch: Epoch, dependentRoot: Eth2Digest, changeMessage: static[string]) =
  dependentRoots.withValue(epoch, priorDependentRoot):
    if dependentRoot != priorDependentRoot[]:
      info changeMessage,
           epoch = epoch,
           prior_dependent_root = priorDependentRoot[],
           dependent_root = dependentRoot
      priorDependentRoot[] = dependentRoot
  do:
    dependentRoots[epoch] = dependentRoot

func isPqEpoch(vc: ValidatorClientRef, epoch: Epoch): bool =
  ## Whether ``epoch`` is of the PQ fork, as far as is known.
  vc.isPqScheduled() and len(vc.forks) > 0 and vc.isPastPqFork(epoch)

proc fetchPqXmssCaches(
    vc: ValidatorClientRef, records: Table[ValidatorPubKey, uint64]
): Future[XmssTreeCaches] {.async: (raises: [CancelledError]).} =
  ## The XMSS tree caches of the local validators of ``records``, their
  ## records in the files of `--vrf-state-url` and `--xmss-cache-url`. A cache
  ## loads against the XMSS public key only, which is not known without the
  ## trees: it is that of the validator whose index is the index of the
  ## record, as on a devnet, if that validator has the public parameter of
  ## the local key.
  var res = vc.attachedValidators[].loadPqTreeCache()
  let cacheSource = xmssCacheSource(
      vc.config.xmssCacheUrl, vc.config.vrfStateUrl).valueOr:
    return res
  var
    params: Table[ValidatorPubKey, array[XMSS_PUBLIC_PARAM_SIZE, byte]]
    owners: Table[uint64, XmssCacheOwner]
  for (pubkey, param) in vc.attachedValidators[].pqPublicParams():
    # The trees the validator client wrote when it last ran are those it was
    # signing with: the files are for the validators without them
    if pubkey notin res:
      params[pubkey] = param
  if len(params) == 0:
    return res
  for pubkey, record in records:
    if record > uint64(high(int32)) or pubkey notin params:
      continue
    let item =
      try:
        await vc.getPqValidator(
          ValidatorIdent(kind: ValidatorQueryKind.Index,
                         index: RestValidatorIndex(record)),
          vc.getMode()[FnKind.getValidators])
      except ValidatorApiError as exc:
        debug "Unable to get validator of XMSS tree cache record",
              record = record, reason = exc.getFailureReason()
        continue
    if item.isSome() and params.getOrDefault(pubkey) ==
        item.get().validator.pubkey.publicParam:
      owners[record] = (pubkey, item.get().validator.pubkey)
  for pubkey, cache in await fetchXmssTreeCaches(
      cacheSource, owners, len(params)):
    res[pubkey] = cache
  res

proc loadPqVrfTreeStates(
    vc: ValidatorClientRef, leaves: Table[Eth2Digest, ValidatorPubKey]) =
  ## Complete the VRF trees of the local validators of ``leaves``, named by
  ## leaf 1 of their tree, from the file of `--vrf-state-url`.
  let
    pool = vc.attachedValidators
    records = findVrfTreeStates(vc.pqVrfTreeStates, leaves)
  var states: seq[(AttachedValidator, VrfTreeState)]
  for pubkey in leaves.values:
    let validator = pool[].getValidator(pubkey).valueOr:
      continue
    if not validator.needsVrfTreeState:
      continue
    let state =
      if pubkey in records:
        VrfTreeState.init(vc.pqVrfTreeStates, records.getOrDefault(pubkey))
      else:
        Opt.none(VrfTreeState)
    if state.isNone:
      error "No VRF tree state for PQ validator, it cannot propose; " &
            "see --vrf-state-url", validator = shortLog(validator)
      continue
    states.add (validator, state.get)
  for validator in pool[].loadVrfTreeStates(states):
    error "VRF tree state is not that of the PQ validator",
          validator = shortLog(validator)

proc scheduleVrfTreeStatesRetry(vc: ValidatorClientRef) =
  vc.pqVrfRetryPause =
    if vc.pqVrfRetryPause == ZeroDuration:
      chronos.seconds(15)
    else:
      min(vc.pqVrfRetryPause * 2, chronos.minutes(5))
  vc.pqVrfRetryAt = Moment.now() + vc.pqVrfRetryPause

proc retryVrfTreeStates(
    vc: ValidatorClientRef) {.async: (raises: [CancelledError]).} =
  ## Download the file of `--vrf-state-url` again, with growing pauses, when
  ## the download failed and local validators lack their VRF tree state,
  ## without which they cannot propose.
  if vc.config.vrfStateUrl.isNone or len(vc.pqVrfTreeStates) > 0 or
      Moment.now() < vc.pqVrfRetryAt:
    return
  let missing = vc.attachedValidators[].pqVrfMissingLeaves()
  if len(missing) == 0:
    return
  vc.pqVrfTreeStates = await fetchVrfTreeStates(vc.config.vrfStateUrl.get)
  if len(vc.pqVrfTreeStates) == 0:
    vc.scheduleVrfTreeStatesRetry()
    info "VRF tree states not available, PQ validators cannot propose; " &
         "trying again", url = vc.config.vrfStateUrl.get,
         pause = vc.pqVrfRetryPause
    return
  vc.loadPqVrfTreeStates(missing)
  if len(vc.attachedValidators[].pqVrfMissingLeaves()) == 0:
    info "Loaded VRF tree states of PQ validators, they can propose"

proc derivePqKeys(
    service: DutiesServiceRef
) {.async: (raises: [CancelledError]).} =
  ## Derive the XMSS key and the VRF tree of the local validators that do not
  ## have them yet, as the beacon node does for its validators.
  let
    vc = service.client
    pool = vc.attachedValidators

  for validator in pool[].items():
    if validator.kind != ValidatorKind.Local and
        not vc.pqUnsupportedLogged.containsOrIncl(validator.pubkey):
      # TODO PQ: remote signers of XMSS signatures
      warn "Remote validators cannot do duties in the PQ fork, skipping",
           validator = validatorLog(validator)

  if vc.config.pqSeedMnemonicFile.isSome and pool[].pqSeedSource.isNone:
    # The network of the keys is that of the beacon nodes
    var chainId = Opt.none(uint64)
    for node in vc.beaconNodes:
      let value = Base10.decode(
          uint64, node.config.getOrDefault("DEPOSIT_CHAIN_ID", "")).valueOr:
        continue
      chainId = Opt.some value
      break
    if chainId.isNone:
      # Not known before a beacon node has answered
      return
    let seedSource = loadPqSeedSource(
        string vc.config.pqSeedMnemonicFile.get, chainId.get,
        vc.config.pqSeedAccountMin, vc.config.pqSeedAccountMax).valueOr:
      if not vc.pqSeedSourceLogged:
        vc.pqSeedSourceLogged = true
        error "Cannot use the mnemonic of the PQ keys of validators, " &
              "they cannot do duties", reason = error
      return
    pool[].pqSeedSource = Opt.some seedSource
  pool[].assignPqAccountSeeds()

  await vc.retryVrfTreeStates()

  let secondLeaves = pool[].pqVrfSecondLeaves()
  if len(secondLeaves) == 0:
    return

  if pool[].xmssLeafRecord.isNil:
    # An XMSS key must never sign two messages at one leaf, across restarts
    pool[].xmssLeafRecord =
      XmssLeafRecord.init(vc.config.validatorsDir()).valueOr:
        error "Cannot open XMSS leaf record, PQ validators cannot sign",
              path = vc.config.validatorsDir(), reason = error
        return
  if pool[].pqTaskpool.isNil:
    pool[].pqTaskpool = setupTaskpool(vc.config.numThreads)
  if len(pool[].pqTreeCachePath) == 0:
    pool[].pqTreeCachePath = vc.config.validatorsDir() / PqTreeCacheName

  if not vc.pqArtifactsFetched:
    if vc.config.vrfStateUrl.isSome:
      vc.pqVrfTreeStates = await fetchVrfTreeStates(vc.config.vrfStateUrl.get)
      if len(vc.pqVrfTreeStates) == 0:
        # A network that comes back later is not missed
        vc.scheduleVrfTreeStatesRetry()
    vc.pqArtifactsFetched = true

  let
    records = findVrfTreeStates(vc.pqVrfTreeStates, secondLeaves)
    xmssCaches = await vc.fetchPqXmssCaches(records)
  pool[].initPqKeys(xmssCaches)
  vc.loadPqVrfTreeStates(secondLeaves)

  info "Preparing XMSS bottom trees", validators = len(secondLeaves)
  # The validator client serves duties meanwhile: build them off its loop
  await pool.preparePqLeavesFromAsync(vc.currentSlot())
  pool[].savePqTreeCache()

proc pollForPqValidatorIndices(
    service: DutiesServiceRef
) {.async: (raises: [CancelledError]).} =
  ## `pollForValidatorIndices` for a PQ registry, which holds the XMSS public
  ## keys of the validators: each local validator is looked up by the key
  ## derived from its keystore.
  const ConcurrentRequests = 16
  let
    vc = service.client
    currentSlot = vc.currentSlot()

  await service.derivePqKeys()

  if vc.pqLeavesAheadEpoch != Opt.some(currentSlot.epoch()):
    # The leaves of slots cross into their next tree every 8192 slots, first
    # at slot 4096, for all keys at once
    vc.pqLeavesAheadEpoch = Opt.some(currentSlot.epoch())
    vc.attachedValidators.preparePqLeavesAhead(currentSlot)

  let
    start = Moment.now()
    pending =
      block:
        var res: seq[AttachedValidator]
        for validator in vc.attachedValidators[].items():
          if validator.needsUpdate() and validator.xmssPubkey.isSome:
            res.add(validator)
        res
  var
    updated = 0
    unregistered = 0
    fromBlsKey = 0

  for chunk in pending.chunks(ConcurrentRequests):
    let requests = chunk.mapIt(vc.getPqValidator(
      ValidatorIdent.init(it.xmssPubkey.get()),
      vc.getMode()[FnKind.getValidators]))
    try:
      await allFutures(requests)
    except CancelledError as exc:
      debug "Validator's indices processing was interrupted"
      await noCancel allFutures(requests.mapIt(it.cancelAndWait()))
      raise exc

    for i, request in requests:
      let validator = chunk[i]
      if not request.completed():
        warn "Unable to get head state's validator information",
             validator = shortLog(validator),
             reason = (if request.failed(): request.error.msg
                       else: "interrupted")
        return
      let
        data = request.value.valueOr:
          if not validator.updated:
            notice "Validator deposit not yet processed, monitoring",
                   pubkey = validator.pubkey,
                   xmss_pubkey = shortLog(validator.xmssPubkey.get())
            validator.updated = true
          inc unregistered
          if validator.pqKeysFromBlsKey:
            inc fromBlsKey
          continue
      validator.updated = true
      var changed = false
      if Opt.some(data.validator.pubkey) != validator.xmssPubkey:
        warn "Beacon node returned another validator than the one asked for",
             validator = shortLog(validator), index = data.index,
             xmss_pubkey = shortLog(data.validator.pubkey)
        continue
      if validator.index != Opt.some(data.index):
        vc.attachedValidators[].setValidatorIndex(validator, data.index)
        changed = true
        info "Attached PQ validator", validator = shortLog(validator),
             index = data.index,
             xmss_pubkey = shortLog(data.validator.pubkey)
        if validator.vrfRoot.isSome and
            validator.vrfRoot != Opt.some(data.validator.vrf_root):
          # Its RANDAO reveals would not verify: every proposal is invalid
          error "VRF root of PQ validator does not match its VRF tree",
                validator = shortLog(validator), index = data.index,
                vrf_root = shortLog(data.validator.vrf_root),
                derived = shortLog(validator.vrfRoot.get())
      if validator.activationEpoch != data.validator.activation_epoch:
        validator.activationEpoch = data.validator.activation_epoch
        changed = true
      if changed:
        inc(updated)

  if unregistered > 0 and not vc.pqUnregisteredLogged:
    vc.pqUnregisteredLogged = true
    # Not an error by itself: a deposit may be on its way
    if fromBlsKey > 0 and vc.attachedValidators[].pqSeedSource.isNone:
      warn "PQ keys of local validators are not in the validator registry, " &
           "they have no duties. The keys derive from the BLS keys of the " &
           "validators: a network whose PQ keys derive from a mnemonic " &
           "needs --pq-seed-mnemonic-file",
           validators = unregistered, total = len(pending)
    else:
      warn "PQ keys of local validators are not in the validator registry, " &
           "they have no duties",
           validators = unregistered, total = len(pending)

  if updated > 0:
    info "Validator indices updated",
      pending = len(pending) - updated,
      updated = updated,
      elapsed_time = (Moment.now() - start)
    vc.indicesAvailable.fire()
    vc.attesterDutiesInvalidationEvent.fire()
    vc.proposerDutiesInvalidationEvent.fire()
    vc.ptcDutiesInvalidationEvent.fire()

proc pollForValidatorIndices*(
    service: DutiesServiceRef
) {.async: (raises: [CancelledError]).} =
  let vc = service.client

  if vc.isPqEpoch(vc.currentSlot().epoch()):
    # TODO PQ: derive the keys ahead of a PQ fork that is not at genesis
    await service.pollForPqValidatorIndices()
    return

  let
    validatorIdents =
      block:
        var res: seq[ValidatorIdent]
        for validator in vc.attachedValidators[].items():
          if validator.needsUpdate():
            res.add(ValidatorIdent.init(validator.pubkey))
        res
    start = Moment.now()
    validators =
      if len(validatorIdents) == 0:
        # If the supplied list is empty (i.e. the value is []) [...]
        # then all validators will be returned.
        # https://ethereum.github.io/beacon-APIs/#/Beacon/postStateValidators
        # -> Request body -> Schema -> ids -> Expand all
        @[]
      else:
        try:
          await vc.postValidators(
            validatorIdents, vc.getMode()[FnKind.getValidators])
        except ValidatorApiError as exc:
          warn "Unable to get head state's validator information",
                reason = exc.getFailureReason()
          return
        except CancelledError as exc:
          debug "Validator's indices processing was interrupted"
          raise exc

  var
    missing: seq[string]
    updated: seq[string]
    list: seq[AttachedValidator]

  for item in validators:
    let validator = vc.attachedValidators[].getValidator(item.validator.pubkey)
    if validator.isNone():
      missing.add(validatorLog(item.validator.pubkey, item.index))
    else:
      vc.attachedValidators[].updateValidator(validator.get(),
        Opt.some ValidatorAndIndex(index: item.index,
                                   validator: item.validator))
      updated.add(validatorLog(item.validator.pubkey, item.index))
      list.add(validator.get())

  if len(updated) > 0:
    info "Validator indices updated",
      pending = len(validatorIdents) - len(updated),
      missing = len(missing),
      updated = len(updated),
      elapsed_time = (Moment.now() - start)
    trace "Validator indices update dump", missing_validators = missing,
          updated_validators = updated
    vc.indicesAvailable.fire()
    vc.attesterDutiesInvalidationEvent.fire()
    vc.proposerDutiesInvalidationEvent.fire()
    vc.syncDutiesInvalidationEvent.fire()
    vc.ptcDutiesInvalidationEvent.fire()

proc pollForAttesterDuties*(
    service: DutiesServiceRef,
    epoch: Epoch
): Future[int] {.async: (raises: [CancelledError]).} =
  var currentRoot: Opt[Eth2Digest]
  let
    vc = service.client
    indices = toSeq(vc.attachedValidators[].indices())
    pqEpoch = vc.isPqEpoch(epoch)
  var pqAggregators: HashSet[ValidatorPubKey]
  let
    relevantDuties =
      if len(indices) > 0:
        var duties: seq[RestAttesterDuty]
        block mainLoop:
          while true:
            block innerLoop:
              for chunk in indices.chunks(DutiesMaximumValidatorIds):
                let res =
                  try:
                    if pqEpoch:
                      # [Modified in PQ] Duties name validators by XMSS key
                      # and say which of them aggregate
                      let pqDuties = await vc.getPqAttesterDuties(
                        epoch, chunk,
                        vc.getMode()[FnKind.getAttesterDuties])
                      var local = GetAttesterDutiesResponse(
                        dependent_root: pqDuties.dependent_root,
                        execution_optimistic: pqDuties.execution_optimistic)
                      for duty in pqDuties.data:
                        let localDuty =
                          vc.attachedValidators[].toLocalDuty(duty).valueOr:
                            continue
                        local.data.add(localDuty)
                        if duty.is_aggregator:
                          pqAggregators.incl(localDuty.pubkey)
                      local
                    else:
                      await vc.getAttesterDuties(
                        epoch, chunk,
                        vc.getMode()[FnKind.getAttesterDuties])
                  except ValidatorApiError as exc:
                    warn "Unable to get attester duties", epoch = epoch,
                         reason = exc.getFailureReason()
                    vc.attesterDutiesInvalidationEvent.fire()
                    return 0
                  except CancelledError as exc:
                    debug "Attester duties processing was interrupted"
                    raise exc

                if currentRoot.isNone():
                  # First request
                  currentRoot = Opt.some(res.dependent_root)
                else:
                  if currentRoot.get() != res.dependent_root:
                    # `dependent_root` must be equal for all requests/response,
                    # if it got changed it means that some reorg was happened in
                    # beacon node and we should re-request all queries again.
                    duties.setLen(0)
                    pqAggregators.clear()
                    currentRoot = Opt.none(Eth2Digest)
                    break innerLoop

                for duty in res.data:
                  if checkDuty(duty) and
                     (duty.pubkey in vc.attachedValidators[]):
                    duties.add(duty)
              break mainLoop
        duties
      else:
        default(seq[RestAttesterDuty])

  if currentRoot.isSome():
    vc.attesterDependentRoots.updateDependentRoot(
      epoch, currentRoot.get(), "Attester duties re-organization")

  template checkReorg(a, b: untyped): bool =
    not(a.dependentRoot == b.get())

  let addOrReplaceItems =
    block:
      var res: seq[tuple[epoch: Epoch, duty: RestAttesterDuty]]
      for duty in relevantDuties:
        var dutyFound = false
        vc.attesters.withValue(duty.pubkey, map):
          map[].duties.withValue(epoch, epochDuty):
            dutyFound = true
            if checkReorg(epochDuty[], currentRoot):
              res.add((epoch, duty))
        if not(dutyFound):
          info "Received new attester duty", duty, epoch = epoch,
               dependent_root = currentRoot.get()
          res.add((epoch, duty))
      res

  for item in addOrReplaceItems:
    var dap = DutyAndProof.init(item.epoch, currentRoot.get(), item.duty,
                                Opt.none(ValidatorSig))
    dap.isAggregator = item.duty.pubkey in pqAggregators
    vc.attesters.mgetOrPut(dap.data.pubkey,
                           default(EpochDuties)).duties[dap.epoch] = dap
  return len(addOrReplaceItems)

proc pollForPtcDuties*(
    service: DutiesServiceRef,
    epoch: Epoch
): Future[int] {.async: (raises: [CancelledError]).} =
  let vc = service.client

  if not(vc.isPastGloasFork(epoch)):
    return 0

  let indices = toSeq(vc.attachedValidators[].indices())
  if len(indices) == 0:
    return 0

  let res =
    try:
      if vc.isPqEpoch(epoch):
        # [Modified in PQ] Duties name validators by XMSS key
        let pqDuties = await vc.getPqPtcDuties(
          epoch, indices, vc.getMode()[FnKind.getAttesterDuties])
        GetPtcDutiesResponse(
          dependent_root: pqDuties.dependent_root,
          execution_optimistic: pqDuties.execution_optimistic,
          data: pqDuties.data.mapIt(
            vc.attachedValidators[].toLocalDuty(it)).filterIt(
              it.isSome()).mapIt(it.get()))
      else:
        await vc.getPtcDuties(
          epoch, indices, vc.getMode()[FnKind.getAttesterDuties])
    except ValidatorApiError as exc:
      warn "Unable to get PTC duties", epoch = epoch,
           reason = exc.getFailureReason()
      vc.ptcDutiesInvalidationEvent.fire()
      return 0
    except CancelledError as exc:
      debug "PTC duties processing was interrupted"
      raise exc

  let
    dependentRoot = res.dependent_root
    relevantDuties =
      block:
        var duties: seq[RestPtcDuty]
        for duty in res.data:
          if duty.pubkey in vc.attachedValidators[]:
            duties.add(duty)
        duties

  vc.ptcDuties.withValue(epoch, entry):
    if entry[].dependentRoot == dependentRoot:
      return 0
    info "PTC duties re-organization",
         prior_dependent_root = entry[].dependentRoot,
         dependent_root = dependentRoot, epoch = epoch

  debug "Received PTC duties", duties_count = len(relevantDuties),
        epoch = epoch, dependent_root = dependentRoot
  vc.ptcDuties[epoch] = PtcDuties(dependentRoot: dependentRoot,
                                  duties: relevantDuties)
  return len(relevantDuties)

proc prunePtcDuties(service: DutiesServiceRef, epoch: Epoch) =
  let vc = service.client
  var res: seq[Epoch]
  for epochKey in vc.ptcDuties.keys():
    if epochKey < epoch:
      res.add(epochKey)
  for item in res:
    vc.ptcDuties.del(item)

proc pruneSyncCommitteeDuties*(service: DutiesServiceRef, slot: Slot) =
  let vc = service.client
  if slot.is_sync_committee_period():
    var newSyncCommitteeDuties: SyncCommitteeDutiesMap
    let period = slot.sync_committee_period()
    for key, item in vc.syncCommitteeDuties:
      var currentPeriodDuties = SyncPeriodDuties()
      for periodKey, periodDuty in item.duties:
        if periodKey >= period:
          currentPeriodDuties.duties[periodKey] = periodDuty
      newSyncCommitteeDuties[key] = currentPeriodDuties
    vc.syncCommitteeDuties = newSyncCommitteeDuties

proc pruneSyncCommitteeSelectionProofs*(service: DutiesServiceRef, slot: Slot) =
  let
    vc = service.client
    slotEpoch = slot.epoch()
  var res: seq[Epoch]
  for epoch in vc.syncCommitteeProofs.keys():
    if epoch < slotEpoch: res.add(epoch)
  for epoch in res:
    vc.syncCommitteeProofs.del(epoch)

proc pollForSyncCommitteeDuties*(
    service: DutiesServiceRef,
    period: SyncCommitteePeriod
): Future[int] {.async: (raises: [CancelledError]).} =
  let
    vc = service.client
    indices = toSeq(vc.attachedValidators[].indices())
    epoch = max(period.start_epoch(), vc.getAltairEpoch())
    relevantDuties =
      block:
        var duties: seq[RestSyncCommitteeDuty]
        # We use `DutiesMaximumValidatorIds` here because validator ids are sent
        # in HTTP request body and NOT in HTTP request headers.
        for chunk in indices.chunks(DutiesMaximumValidatorIds):
          let res =
            try:
              await vc.getSyncCommitteeDuties(
                epoch, chunk,
                vc.getMode()[FnKind.getSyncCommitteeDuties])
            except ValidatorApiError as exc:
              warn "Unable to get sync committee duties",
                   period = period, epoch = epoch,
                   reason = exc.getFailureReason()
              vc.syncDutiesInvalidationEvent.fire()
              return 0
            except CancelledError as exc:
              debug "Sync committee duties processing was interrupted",
                    period = period, epoch = epoch
              raise exc

          for duty in res.data:
            if checkSyncDuty(duty) and (duty.pubkey in vc.attachedValidators[]):
              duties.add(duty)

        duties

  template checkReorg(a, b: untyped): bool =
    not(compareUnsorted(a.validator_sync_committee_indices,
                        b.validator_sync_committee_indices))

  let addOrReplaceItems =
    block:
      var
        alreadyWarned = false
        res: seq[tuple[period: SyncCommitteePeriod,
                       duty: RestSyncCommitteeDuty]]
      for duty in relevantDuties:
        var dutyFound = false
        vc.syncCommitteeDuties.withValue(duty.pubkey, map):
          map[].duties.withValue(period, periodDuty):
            dutyFound = true
            if checkReorg(periodDuty[], duty):
              if not(alreadyWarned):
                info "Sync committee duties re-organization"
                alreadyWarned = true
              res.add((period, duty))
        if not(dutyFound):
          res.add((period, duty))
          info "Received new sync committee duty", duty, period
      res

  for item in addOrReplaceItems:
    vc.syncCommitteeDuties.mgetOrPut(
      item.duty.pubkey, default(SyncPeriodDuties)).duties[item.period] =
        item.duty
  len(addOrReplaceItems)

proc pruneAttesterDuties(service: DutiesServiceRef, epoch: Epoch) =
  let vc = service.client
  vc.attesterDependentRoots.pruneDependentRoots(epoch)

  var attesters: AttesterMap
  for key, item in vc.attesters:
    var v = EpochDuties()
    for epochKey, epochDuty in item.duties:
      if (epochKey + HISTORICAL_DUTIES_EPOCHS) >= epoch:
        v.duties[epochKey] = epochDuty
      else:
        debug "Attester duties for the epoch has been pruned",
              pubkey = shortLog(key), epoch = epochKey, loop = AttesterLoop
    attesters[key] = v
  vc.attesters = attesters

proc pollForAttesterDuties*(
    service: DutiesServiceRef
) {.async: (raises: [CancelledError]).} =
  ## Query the beacon node for attestation duties for all known validators.
  ##
  ## This function will perform (in the following order):
  ##
  ## 1. Poll for current-epoch duties and update the local `attesters` map.
  ## 2. Poll for next-epoch duties and update the local `attesters` map.
  let vc = service.client
  let
    currentSlot = vc.getCurrentSlot().get(Slot(0))
    currentEpoch = currentSlot.epoch()
    nextEpoch = currentEpoch + 1'u64

  if vc.attachedValidators[].count() != 0:
    var counts: array[2, tuple[epoch: Epoch, count: int]]
    counts[0] = (currentEpoch,
                 await service.pollForAttesterDuties(currentEpoch))
    counts[1] = (nextEpoch,
                 await service.pollForAttesterDuties(nextEpoch))

    if (counts[0].count == 0) and (counts[1].count == 0):
      debug "No new attester's duties received", slot = currentSlot

  service.pruneAttesterDuties(currentEpoch)

proc pollForPtcDuties*(
    service: DutiesServiceRef
) {.async: (raises: [CancelledError]).} =
  ## Query the beacon node for PTC duties for the current and next epoch
  let
    vc = service.client
    currentSlot = vc.getCurrentSlot().get(Slot(0))
    currentEpoch = currentSlot.epoch()
    nextEpoch = currentEpoch + 1'u64

  if not vc.isPastGloasFork(currentEpoch):
    return

  if vc.attachedValidators[].count() != 0:
    let counts = [
      await service.pollForPtcDuties(currentEpoch),
      await service.pollForPtcDuties(nextEpoch)]

    if (counts[0] == 0) and (counts[1] == 0):
      debug "No new PTC duties received", slot = currentSlot

  service.prunePtcDuties(currentEpoch)

proc pollForSyncCommitteeDuties*(
    service: DutiesServiceRef
) {.async: (raises: [CancelledError]).} =
  let
    vc = service.client
    currentSlot = vc.getCurrentSlot().get(Slot(0))
    currentEpoch = currentSlot.epoch()

  if vc.isPqEpoch(currentEpoch):
    # [Modified in PQ] Sync committees are removed
    return

  if not vc.isPastAltairFork(currentEpoch):
    notice "Sync committee duties will not be queried before ALTAIR fork",
           epoch = currentEpoch
    # We are not going to poll for sync committee duties until `ALTAIR` epoch.
    return

  let
    currentPeriod = currentEpoch.sync_committee_period()
    nextPeriod = currentPeriod + 1

  if vc.attachedValidators[].count() != 0:
    var counts: array[2, tuple[period: SyncCommitteePeriod, count: int]]
    counts[0] = (currentPeriod,
                 await service.pollForSyncCommitteeDuties(currentPeriod))

    const
      numDelayEpochs = 4  # Chosen empirically
      numLookaheadEpochs =
        max(EPOCHS_PER_SYNC_COMMITTEE_PERIOD, numDelayEpochs) -
        numDelayEpochs + 1
    if (currentEpoch + numLookaheadEpochs) >= nextPeriod.start_epoch:
      counts[1] = (nextPeriod,
                   await service.pollForSyncCommitteeDuties(nextPeriod))
    else:
      # Skip fetching `nextPeriod` until sync committees are likely known,
      # as determined by `numDelayEpochs` from sync committee period start.
      counts[1] = (nextPeriod, 0)

    if (counts[0].count == 0) and (counts[1].count == 0):
      debug "No new sync committee duties received", slot = currentSlot

  service.pruneSyncCommitteeDuties(currentSlot)
  service.pruneSyncCommitteeSelectionProofs(currentSlot)

proc fillAttestationSelections(
    service: DutiesServiceRef,
    currentSlot: Slot
) {.async: (raises: [CancelledError]).} =
  let
    vc = service.client
    moment = Moment.now()
    sigres =
      await vc.fillAttestationSelectionProofs(currentSlot,
        currentSlot + AGGREGATION_PRE_COMPUTE_SLOTS)
    currentEpoch = currentSlot.epoch()

  if vc.config.distributedEnabled:
    debug "Attestation selection proofs have been received",
          signatures_requested = sigres.signaturesRequested,
          signatures_received = sigres.signaturesReceived,
          selections_requested = sigres.selectionsRequested,
          selections_received = sigres.selectionsReceived,
          selections_processed = sigres.selectionsProcessed,
          total_elapsed_time = (Moment.now() - moment)
  else:
    debug "Attestation selection proofs have been received",
          signatures_requested = sigres.signaturesRequested,
          signatures_received = sigres.signaturesReceived,
          total_elapsed_time = (Moment.now() - moment)

  let subscriptions =
    block:
      var res: seq[RestCommitteeSubscription]
      for duty in vc.attesterDutiesForEpoch(currentEpoch):
        if currentSlot + SUBSCRIPTION_BUFFER_SLOTS < duty.data.slot:
          let isAggregator =
            if duty.slotSig.isSome():
              is_aggregator(duty.data.committee_length,
                            duty.slotSig.get())
            else:
              false
          let sub = RestCommitteeSubscription(
            validator_index: duty.data.validator_index,
            committee_index: duty.data.committee_index,
            committees_at_slot: duty.data.committees_at_slot,
            slot: duty.data.slot,
            is_aggregator: isAggregator
          )
          res.add(sub)
      res

  if len(subscriptions) > 0:
    let res =
      try:
        await vc.prepareBeaconCommitteeSubnet(subscriptions)
      except ValidatorApiError as exc:
        warn "Failed to subscribe validators to beacon committee subnets",
             slot = currentSlot, epoch = currentEpoch,
             subscriptions_count = len(subscriptions),
             reason = exc.msg
        0
    if res == 0:
      warn "Failed to subscribe validators to beacon committee subnets",
           slot = currentSlot, epoch = currentEpoch,
           subscriptions_count = len(subscriptions)

proc fillSyncCommitteeSelections(
    service: DutiesServiceRef,
    currentSlot: Slot
) {.async: (raises: [CancelledError]).} =
  let
    vc = service.client
    moment = Moment.now()
    currentEpoch = currentSlot.epoch()
    currentPeriod = currentEpoch.sync_committee_period()
    sigres =
      await vc.fillSyncCommitteeSelectionProofs(currentSlot,
        currentSlot + AGGREGATION_PRE_COMPUTE_SLOTS)

  if vc.config.distributedEnabled:
    debug "Sync committee selection proofs have been received",
          signatures_requested = sigres.signaturesRequested,
          signatures_received = sigres.signaturesReceived,
          selections_requested = sigres.selectionsRequested,
          selections_received = sigres.selectionsReceived,
          selections_processed = sigres.selectionsProcessed,
          total_elapsed_time = (Moment.now() - moment)
  else:
    debug "Sync committee selection proofs have been received",
          signatures_requested = sigres.signaturesRequested,
          signatures_received = sigres.signaturesReceived,
          total_elapsed_time = (Moment.now() - moment)

  let
    periods =
      block:
        var res: seq[tuple[slot: Slot, period: SyncCommitteePeriod]]
        if service.syncSubscriptionEpoch.get(FAR_FUTURE_EPOCH) !=
           currentEpoch:
          res.add((currentSlot, currentPeriod))
        let
          lookaheadSlot = currentSlot +
                          SUBSCRIPTION_LOOKAHEAD_EPOCHS * SLOTS_PER_EPOCH
          lookaheadPeriod = lookaheadSlot.sync_committee_period()
        if lookaheadPeriod > currentPeriod:
          res.add((lookaheadSlot, lookaheadPeriod))
        res
    subscriptions =
      block:
        var res: seq[RestSyncCommitteeSubscription]
        for item in periods:
          let
            untilEpoch = start_epoch(item.period + 1)
            subscriptionsInfo =
              vc.syncMembersSubscriptionInfoForPeriod(item.period)
          for info in subscriptionsInfo:
            let sub = RestSyncCommitteeSubscription(
              validator_index: info.validator_index,
              sync_committee_indices:
                info.validator_sync_committee_indices,
              until_epoch: untilEpoch
            )
            res.add(sub)
        res

  if len(subscriptions) > 0:
    let (res, reason) =
      try:
        (await vc.prepareSyncCommitteeSubnets(subscriptions), "")
      except ValidatorApiError as exc:
        (0, $exc.msg)

    if res == 0:
      warn "Failed to subscribe validators to sync committee subnets",
           slot = currentSlot, epoch = currentPeriod, period = currentPeriod,
           periods = periods, subscriptions_count = len(subscriptions),
           reason = reason
    else:
      service.syncSubscriptionEpoch = Opt.some(currentEpoch)

proc sendPqCommitteeSubscriptions(
    service: DutiesServiceRef,
    currentSlot: Slot
) {.async: (raises: [CancelledError]).} =
  ## The beacon committee subscriptions of the PQ fork, where the beacon node
  ## selects the aggregators and proves the aggregate of each committee that
  ## a subscription has an aggregator in: there are no selection proofs to
  ## wait for, so the duties of this and the next epoch are announced from
  ## when they are known until their slot.
  let
    vc = service.client
    currentEpoch = currentSlot.epoch()
    subscriptions =
      block:
        var res: seq[RestCommitteeSubscription]
        for epoch in [currentEpoch, currentEpoch + 1]:
          for duty in vc.attesterDutiesForEpoch(epoch):
            if duty.data.slot >= currentSlot:
              res.add(RestCommitteeSubscription(
                validator_index: duty.data.validator_index,
                committee_index: duty.data.committee_index,
                committees_at_slot: duty.data.committees_at_slot,
                slot: duty.data.slot,
                is_aggregator: duty.isAggregator))
        res

  if len(subscriptions) > 0:
    let res =
      try:
        await vc.prepareBeaconCommitteeSubnet(subscriptions)
      except ValidatorApiError as exc:
        warn "Failed to subscribe validators to beacon committee subnets",
             slot = currentSlot, epoch = currentEpoch,
             subscriptions_count = len(subscriptions),
             reason = exc.msg
        return
    if res == 0:
      warn "Failed to subscribe validators to beacon committee subnets",
           slot = currentSlot, epoch = currentEpoch,
           subscriptions_count = len(subscriptions)

proc fillSelectionProofs(
    service: DutiesServiceRef
) {.async: (raises: [CancelledError]).} =
  let
    vc = service.client
    currentSlot = vc.getCurrentSlot().get(Slot(0))

  if vc.isPqEpoch(currentSlot.epoch()):
    await service.sendPqCommitteeSubscriptions(currentSlot)
  elif vc.isPastAltairFork(currentSlot.epoch()):
    let
      attestFut = service.fillAttestationSelections(currentSlot)
      syncFut = service.fillSyncCommitteeSelections(currentSlot)
    try:
      await allFutures(attestFut, syncFut)
    except CancelledError as exc:
      var pending: seq[Future[void]]
      if not(attestFut.finished()):
        pending.add(attestFut.cancelAndWait())
      if not(syncFut.finished()):
        pending.add(syncFut.cancelAndWait())
      await noCancel allFutures(pending)
      raise exc
  else:
    await service.fillAttestationSelections(currentSlot)

proc pruneBeaconProposers(service: DutiesServiceRef, epoch: Epoch) =
  let vc = service.client
  vc.proposerDependentRoots.pruneDependentRoots(epoch)

  var proposers: ProposerMap
  for epochKey, data in vc.proposers:
    if (epochKey + HISTORICAL_DUTIES_EPOCHS) >= epoch:
      proposers[epochKey] = data
    else:
      debug "Proposer duty has been pruned", epoch = epochKey,
            loop = ProposerLoop
  vc.proposers = proposers

proc pollForBeaconProposers*(
    service: DutiesServiceRef
) {.async: (raises: [CancelledError]).} =
  let vc = service.client
  let
    currentSlot = vc.getCurrentSlot().get(Slot(0))
    currentEpoch = currentSlot.epoch()

  if vc.attachedValidators[].count() != 0:
    # Poll current and next epoch duties so the validator client
    # can broadcast proposer preferences one epoch ahead
    for epoch in [currentEpoch, currentEpoch + 1]:
      try:
        let res =
          if vc.isPqEpoch(epoch):
            # [Modified in PQ] Duties name validators by XMSS key
            let pqDuties = await vc.getPqProposerDuties(
              epoch, vc.getMode()[FnKind.getProposerDuties])
            GetProposerDutiesResponse(
              dependent_root: pqDuties.dependent_root,
              execution_optimistic: pqDuties.execution_optimistic,
              data: pqDuties.data.mapIt(
                vc.attachedValidators[].toLocalDuty(it)).filterIt(
                  it.isSome()).mapIt(it.get()))
          else:
            await vc.getProposerDuties(
              epoch, vc.getMode()[FnKind.getProposerDuties])
        let
          dependentRoot = res.dependent_root
          duties = res.data
          relevantDuties = duties.filterIt(it.pubkey in vc.attachedValidators[])

        vc.proposerDependentRoots.updateDependentRoot(
          epoch, dependentRoot, "Proposer duties re-organization")

        if len(relevantDuties) > 0:
          vc.addOrReplaceProposers(epoch, dependentRoot, relevantDuties)
        else:
          debug "No relevant proposer duties received", slot = currentSlot,
                epoch = epoch, duties_count = len(duties)
      except ValidatorApiError as exc:
        notice "Unable to get proposer duties", slot = currentSlot,
               epoch = epoch, reason = exc.getFailureReason()
        vc.proposerDutiesInvalidationEvent.fire()
      except CancelledError as exc:
        debug "Proposer duties processing was interrupted"
        raise exc

  service.pruneBeaconProposers(currentEpoch)
  vc.pruneBlocksSeen(currentEpoch)
  vc.prunePayloadsSeen(currentEpoch)

proc prepareBeaconProposers*(
    service: DutiesServiceRef
) {.async: (raises: [CancelledError]).} =
  let vc = service.client
  let
    currentSlot = vc.getCurrentSlot().get(Slot(0))
    currentEpoch = currentSlot.epoch()
    proposers = vc.prepareProposersList(currentEpoch)

  if len(proposers) > 0:
    let count =
      try:
        await prepareBeaconProposer(vc, proposers)
      except ValidatorApiError as exc:
        warn "Unable to prepare beacon proposers", slot = currentSlot,
              epoch = currentEpoch, err_name = exc.name,
              err_msg = exc.msg, reason = exc.getFailureReason()
        0
      except CancelledError as exc:
        debug "Beacon proposer preparation processing was interrupted"
        raise exc

    debug "Beacon proposers prepared",
          validators_count = vc.attachedValidators[].count(),
          proposers_count = len(proposers),
          prepared_count = count

proc registerValidators*(
    service: DutiesServiceRef
) {.async: (raises: [CancelledError]).} =
  let vc = service.client
  if vc.isPqEpoch(vc.currentSlot().epoch()):
    # [Modified in PQ] Blocks are self-built: there is no builder to register
    # with
    return
  let
    currentSlot = vc.getCurrentSlot().get(Slot(0))
    genesis_fork_version = vc.forks[0].current_version
    registrations =
      try:
        await vc.prepareRegistrationList(getTime(), genesis_fork_version)
      except CancelledError as exc:
        debug "Validator registration preparation was interrupted",
              slot = currentSlot
        raise exc

    count =
      if len(registrations) > 0:
        try:
          await registerValidator(vc, registrations)
        except ValidatorApiError as exc:
          warn "Unable to register validators", slot = currentSlot,
                version = genesis_fork_version, err_name = exc.name,
                err_msg = exc.msg, reason = exc.getFailureReason()
          0
        except CancelledError as exc:
          debug "Validator registration was interrupted", slot = currentSlot,
                version = genesis_fork_version
          raise exc
      else:
        0

  if count > 0:
    debug "Validators registered", slot = currentSlot,
          beacon_nodes_count = count, registrations = len(registrations),
          validators_count = vc.attachedValidators[].count()

proc sendProposerPreferences*(
    service: DutiesServiceRef
) {.async: (raises: [CancelledError]).} =
  let
    vc = service.client
    currentSlot = vc.getCurrentSlot().get(Slot(0))
    currentEpoch = currentSlot.epoch()

  if not vc.isPastGloasFork(currentEpoch + 1):
    return

  if vc.getCurrentSlot().isNone() and vc.isPqEpoch(GENESIS_EPOCH):
    # A beacon node may refuse the preferences of a PQ network before its
    # genesis: those of the first epoch are sent in its first slot
    return

  if currentSlot.is_epoch() and currentEpoch > 0:
    vc.sentProposerPreferences[(currentEpoch - 1).uint64 mod 2].clear()

  let genesis_validators_root = vc.beaconGenesis.genesis_validators_root

  var
    preferences: seq[SignedProposerPreferences]
    pqPreferences: seq[PqSignedProposerPreferences]
  for epoch in [currentEpoch, currentEpoch + 1]:
    let
      proposedData = vc.proposers.getOrDefault(epoch)
      dependentRoot = proposedData.dependentRoot
      fork = vc.forkAtEpoch(epoch)

    if dependentRoot.isZero:
      # Shuffling dependent root not known yet; retry on a later slot.
      continue

    for task in proposedData.duties:
      let duty = task.duty
      if not vc.isPastGloasFork(duty.slot.epoch):
        continue
      if duty.slot < currentSlot:
        continue
      if duty.slot == currentSlot and vc.isPqEpoch(duty.slot.epoch):
        # A beacon node may refuse the preferences of a slot that has started,
        # and with them the request they are part of
        continue
      let key = (uint64(duty.validator_index), duty.slot)
      if key in vc.sentProposerPreferences[epoch.uint64 mod 2]:
        continue

      let validator = vc.getValidatorForDuties(
          duty.pubkey, currentSlot,
          slashingSafe = nonSlashableDutiesSafe(vc.getConsensusFork(fork))
      ).valueOr:
        continue

      let data = ProposerPreferences(
        dependent_root: dependentRoot,
        proposal_slot: duty.slot,
        validator_index: uint64(duty.validator_index),
        fee_recipient: vc.getFeeRecipient(validator, epoch),
        target_gas_limit: vc.getGasLimit(validator))

      if vc.isPqEpoch(duty.slot.epoch):
        # [Modified in PQ] An XMSS signature at the leaf of the proposal slot:
        # signing other preferences for that slot, such as after a change of
        # the dependent root, is refused, and not tried again
        let signature = (await validator.getPqProposerPreferencesSignature(
            fork, genesis_validators_root, data)).valueOr:
          warn "Unable to sign proposer preferences",
               validator = shortLog(validator), slot = duty.slot,
               reason = error
          vc.sentProposerPreferences[epoch.uint64 mod 2].incl(key)
          continue
        pqPreferences.add(PqSignedProposerPreferences(
          message: data, signature: signature))
        continue

      let signature = (await validator.getProposerPreferencesSignature(
          fork, genesis_validators_root, data)).valueOr:
        warn "Unable to sign proposer preferences",
             validator = shortLog(validator), reason = error
        continue
      preferences.add(SignedProposerPreferences(
        message: data, signature: signature))

  if len(pqPreferences) > 0:
    let count =
      try:
        await vc.submitProposerPreferences(pqPreferences)
      except ValidatorApiError as exc:
        warn "Unable to submit proposer preferences", slot = currentSlot,
             err_name = exc.name, err_msg = exc.msg,
             reason = exc.getFailureReason()
        0
      except CancelledError as exc:
        debug "Proposer preferences submission was interrupted"
        raise exc
    if count > 0:
      for p in pqPreferences:
        let slot = p.message.proposal_slot
        vc.sentProposerPreferences[slot.epoch.uint64 mod 2].incl(
          (p.message.validator_index, slot))
    debug "Proposer preferences submitted",
          preferences_count = len(pqPreferences), submitted_count = count

  if len(preferences) == 0:
    return

  let count =
    try:
      await vc.submitProposerPreferences(preferences)
    except ValidatorApiError as exc:
      warn "Unable to submit proposer preferences", slot = currentSlot,
           err_name = exc.name, err_msg = exc.msg,
           reason = exc.getFailureReason()
      0
    except CancelledError as exc:
      debug "Proposer preferences submission was interrupted"
      raise exc

  if count > 0:
    for p in preferences:
      let slot = p.message.proposal_slot
      vc.sentProposerPreferences[slot.epoch.uint64 mod 2].incl(
        (p.message.validator_index, slot))

  debug "Proposer preferences submitted",
        preferences_count = len(preferences), submitted_count = count

proc waitForNewDuties(
    service: DutiesServiceRef,
    event: AsyncEvent,
    lastPolledSlot: Slot
) {.async: (raises: [CancelledError]).} =
  let vc = service.client
  if vc.config.monitoringType == BlockMonitoringType.Event and
      not(event.isSet()) and vc.currentSlot().epoch() == lastPolledSlot.epoch():
    let
      epochFut = service.waitForNextEpoch()
      eventFut = event.wait()
    try:
      discard await race(epochFut, eventFut)
    finally:
      await noCancel cancelAndWait(epochFut, eventFut)

proc attesterDutiesLoop(
    service: DutiesServiceRef
) {.async: (raises: [CancelledError]).} =
  let vc = service.client
  debug "Attester duties loop is waiting for initialization"
  await allFutures(
    vc.preGenesisEvent.wait(),
    vc.indicesAvailable.wait(),
    vc.forksAvailable.wait()
  )
  doAssert(len(vc.forks) > 0, "Fork schedule must not be empty at this point")
  while true:
    let lastPolledSlot = vc.currentSlot()
    # Cleaning up previous attestation duties task.
    if not(isNil(service.pollingAttesterDutiesTask)) and
       not(service.pollingAttesterDutiesTask.finished()):
      await cancelAndWait(service.pollingAttesterDutiesTask)
    # Spawning new attestation duties task.
    vc.attesterDutiesInvalidationEvent.clear()
    service.pollingAttesterDutiesTask = service.pollForAttesterDuties()
    await service.waitForNextSlot()
    await service.waitForNewDuties(
      vc.attesterDutiesInvalidationEvent, lastPolledSlot)

proc ptcDutiesLoop(
    service: DutiesServiceRef
) {.async: (raises: [CancelledError]).} =
  let vc = service.client
  debug "PTC duties loop is waiting for initialization"
  await allFutures(
    vc.preGenesisEvent.wait(),
    vc.indicesAvailable.wait(),
    vc.forksAvailable.wait()
  )
  doAssert(len(vc.forks) > 0, "Fork schedule must not be empty at this point")
  while true:
    let lastPolledSlot = vc.currentSlot()
    # Cleaning up previous PTC duties task.
    if not(isNil(service.pollingPtcDutiesTask)) and
       not(service.pollingPtcDutiesTask.finished()):
      await cancelAndWait(service.pollingPtcDutiesTask)
    # Spawning new PTC duties task.
    vc.ptcDutiesInvalidationEvent.clear()
    service.pollingPtcDutiesTask = service.pollForPtcDuties()
    await service.waitForNextSlot()
    await service.waitForNewDuties(
      vc.ptcDutiesInvalidationEvent, lastPolledSlot)

proc proposerDutiesLoop(
    service: DutiesServiceRef
) {.async: (raises: [CancelledError]).} =
  let vc = service.client
  debug "Proposer duties loop is waiting for initialization"
  await allFutures(
    vc.preGenesisEvent.wait(),
    vc.indicesAvailable.wait(),
    vc.forksAvailable.wait()
  )
  doAssert(len(vc.forks) > 0, "Fork schedule must not be empty at this point")
  while true:
    let lastPolledSlot = vc.currentSlot()
    vc.proposerDutiesInvalidationEvent.clear()
    await service.pollForBeaconProposers()
    await service.waitForNextSlot()
    await service.waitForNewDuties(
      vc.proposerDutiesInvalidationEvent, lastPolledSlot)

proc validatorIndexLoop(
    service: DutiesServiceRef
) {.async: (raises: [CancelledError]).} =
  let vc = service.client
  debug "Validator indices loop is waiting for initialization"
  # The fork schedule says whether the registry holds BLS or XMSS public keys
  await allFutures(
    vc.preGenesisEvent.wait(),
    vc.forksAvailable.wait()
  )
  while true:
    await service.pollForValidatorIndices()
    await service.waitForNextSlot()

proc dynamicValidatorsLoop*(
    service: DutiesServiceRef,
    web3signerUrl: Web3SignerUrl,
    intervalInSeconds: int
) {.async: (raises: [CancelledError]).} =
  let vc = service.client
  doAssert(intervalInSeconds > 0)

  proc addValidatorProc(data: KeystoreData) =
    vc.addValidator(data)

  var
    timeout = seconds(intervalInSeconds)
    exitLoop = false

  while not(exitLoop):
    exitLoop =
      try:
        await sleepAsync(timeout)
        timeout =
          block:
            let res = await queryValidatorsSource(web3signerUrl)
            if res.isOk():
              let keystores = res.get()
              debug "Web3Signer has been polled for validators",
                    keystores_found = len(keystores),
                    web3signer_url = web3signerUrl.url
              vc.attachedValidators.updateDynamicValidators(web3signerUrl,
                                                            keystores,
                                                            addValidatorProc)
              seconds(intervalInSeconds)
            else:
              seconds(5)
        false
      except CancelledError:
        true

proc proposerPreparationsLoop(
    service: DutiesServiceRef
) {.async: (raises: [CancelledError]).} =
  let vc = service.client
  debug "Beacon proposer preparation loop is waiting for initialization"
  await allFutures(
    vc.preGenesisEvent.wait(),
    vc.indicesAvailable.wait()
  )
  while true:
    await service.prepareBeaconProposers()
    await service.waitForNextSlot()

proc validatorRegisterLoop(
    service: DutiesServiceRef
) {.async: (raises: [CancelledError]).} =
  let vc = service.client
  doAssert(vc.config.payloadBuilderEnable)
  debug "Validator registration loop is waiting for initialization"
  await allFutures(
    vc.preGenesisEvent.wait(),
    vc.indicesAvailable.wait(),
    vc.forksAvailable.wait()
  )
  doAssert(len(vc.forks) > 0, "Fork schedule must not be empty at this point")
  while true:
    await service.registerValidators()
    await service.waitForNextSlot()

proc syncCommitteeDutiesLoop(
    service: DutiesServiceRef
) {.async: (raises: [CancelledError]).} =
  let vc = service.client
  debug "Sync committee duties loop is waiting for initialization"
  await allFutures(
    vc.preGenesisEvent.wait(),
    vc.indicesAvailable.wait(),
    vc.forksAvailable.wait()
  )
  doAssert(len(vc.forks) > 0, "Fork schedule must not be empty at this point")
  while true:
    let lastPolledSlot = vc.currentSlot()
    # Cleaning up previous sync committee duties task.
    if not(isNil(service.pollingSyncDutiesTask)) and
       not(service.pollingSyncDutiesTask.finished()):
      await cancelAndWait(service.pollingSyncDutiesTask)
    # Spawning new sync committee duties task.
    vc.syncDutiesInvalidationEvent.clear()
    service.pollingSyncDutiesTask = service.pollForSyncCommitteeDuties()
    await service.waitForNextSlot()
    await service.waitForNewDuties(
      vc.syncDutiesInvalidationEvent, lastPolledSlot)

proc selectionProofsLoop(
    service: DutiesServiceRef
) {.async: (raises: [CancelledError]).} =
  let vc = service.client
  debug "Selection proofs loop is waiting for initialization"
  await allFutures(
    vc.preGenesisEvent.wait(),
    vc.indicesAvailable.wait(),
    vc.forksAvailable.wait()
  )
  doAssert(len(vc.forks) > 0, "Fork schedule must not be empty at this point")
  while true:
    # Cleaning up previous selection proofs task.
    if not(isNil(service.fillingSelectionProofsTask)) and
       not(service.fillingSelectionProofsTask.finished()):
      await cancelAndWait(service.fillingSelectionProofsTask)
    # Spawning new selection proofs task.
    service.fillingSelectionProofsTask = service.fillSelectionProofs()
    await service.waitForNextSlot()

proc proposerPreferencesLoop(
    service: DutiesServiceRef
) {.async: (raises: [CancelledError]).} =
  let vc = service.client
  debug "Proposer preferences loop is waiting"
  await allFutures(
    vc.preGenesisEvent.wait(),
    vc.indicesAvailable.wait(),
    vc.forksAvailable.wait()
  )
  doAssert(len(vc.forks) > 0, "Fork schedule must not be empty at this point")
  while true:
    await service.sendProposerPreferences()
    await service.waitForNextSlot()

proc getNextEpochMiddleSlot(vc: ValidatorClientRef): Slot =
  let
    middleSlot = Slot(SLOTS_PER_EPOCH div 2)
    currentSlot = vc.currentSlot()
    slotInEpoch = currentSlot.since_epoch_start()

  if slotInEpoch >= middleSlot:
    (currentSlot.epoch + 1'u64).start_slot() + uint64(middleSlot)
  else:
    currentSlot + (uint64(middleSlot) - uint64(slotInEpoch))

proc pruneSlashingDatabase(
    service: DutiesServiceRef
) {.async: (raises: [CancelledError]).} =
  let
    vc = service.client
    currentSlot = vc.currentSlot()
    startTime = Moment.now()
    blockHeader =
      try:
        await vc.getFinalizedBlockHeader()
      except CancelledError as exc:
        debug "Finalized block header request was interrupted",
              slot = currentSlot
        raise exc
    checkpointTime = Moment.now()
  if blockHeader.isSome():
    let epoch = blockHeader.get().data.header.message.slot.epoch
    vc.finalizedEpoch = Opt.some(epoch)
    if service.lastSlashingEpoch.get(FAR_FUTURE_EPOCH) != epoch:
      vc.attachedValidators[]
        .slashingProtection
        .pruneAfterFinalization(epoch)
      service.lastSlashingEpoch = Opt.some(epoch)
      let finishTime = Moment.now()
      debug "Slashing database has been pruned", slot = currentSlot,
        epoch = currentSlot.epoch(),
        finalized_epoch = epoch,
        elapsed_time = (finishTime - startTime),
        pruning_time = (finishTime - checkpointTime)

proc slashingDatabasePruningLoop(
    service: DutiesServiceRef
) {.async: (raises: [CancelledError]).} =
  let vc = service.client
  debug "Slashing database pruning loop is waiting for initialization"
  await allFutures(
    vc.preGenesisEvent.wait(),
    vc.indicesAvailable.wait(),
    vc.forksAvailable.wait()
  )
  doAssert(len(vc.forks) > 0, "Fork schedule must not be empty at this point")
  while true:
    let slot = await vc.checkedWaitForSlot(vc.getNextEpochMiddleSlot(),
                                           vc.timeParams.aggregateSlotOffset,
                                           false)
    if slot.isNone():
      continue

    if not(isNil(service.pruneSlashingDatabaseTask)) and
       not(service.pruneSlashingDatabaseTask.finished()):
      await cancelAndWait(service.pruneSlashingDatabaseTask)
    service.pruneSlashingDatabaseTask = service.pruneSlashingDatabase()

template checkAndRestart(serviceLoop: DutiesServiceLoop,
                         future: Future[void], body: untyped): untyped =
  if future.finished():
    if future.failed():
      let error = future.error
      debug "The loop ended unexpectedly with an error",
            error_name = error.name, error_msg = error.msg, loop = serviceLoop
    elif future.cancelled():
      debug "The loop was interrupted", loop = serviceLoop
    else:
      debug "The loop is finished unexpectedly without an error",
            loop = serviceLoop
    future = body

proc mainLoop(service: DutiesServiceRef) {.async: (raises: []).} =
  let vc = service.client

  service.state = ServiceState.Running
  debug "Service started"

  var
    attestFut = service.attesterDutiesLoop()
    ptcFut = service.ptcDutiesLoop()
    proposeFut = service.proposerDutiesLoop()
    indicesFut = service.validatorIndexLoop()
    syncFut = service.syncCommitteeDutiesLoop()
    selectionsFut = service.selectionProofsLoop()
    prepareFut = service.proposerPreparationsLoop()
    preferencesFut = service.proposerPreferencesLoop()
    registerFut =
      if vc.config.payloadBuilderEnable:
        service.validatorRegisterLoop()
      else:
        nil
    dynamicFuts =
      if vc.config.web3signerUpdateInterval > 0:
        mapIt(vc.config.web3SignerUrls,
              service.dynamicValidatorsLoop(it, vc.config.web3signerUpdateInterval))
      else:
        debug "Dynamic validators update loop disabled"
        @[]
    slashPruningFut = service.slashingDatabasePruningLoop()
    web3SignerUrls = vc.config.web3SignerUrls

  while true:
    # This loop could look much more nicer/better, when
    # https://github.com/nim-lang/Nim/issues/19911 will be fixed, so it could
    # become safe to combine loops, breaks and exception handlers.
    let breakLoop =
      try:
        var futures = @[
          FutureBase(attestFut),
          FutureBase(ptcFut),
          FutureBase(proposeFut),
          FutureBase(indicesFut),
          FutureBase(syncFut),
          FutureBase(selectionsFut),
          FutureBase(prepareFut),
          FutureBase(preferencesFut),
          FutureBase(slashPruningFut)
        ]
        for fut in dynamicFuts:
          futures.add fut
        if not(isNil(registerFut)): futures.add(FutureBase(registerFut))
        try:
          discard await race(futures)
        except ValueError:
          raiseAssert "Futures sequence will never be empty"
        checkAndRestart(AttesterLoop, attestFut, service.attesterDutiesLoop())
        checkAndRestart(PtcLoop, ptcFut, service.ptcDutiesLoop())
        checkAndRestart(ProposerLoop, proposeFut, service.proposerDutiesLoop())
        checkAndRestart(IndicesLoop, indicesFut, service.validatorIndexLoop())
        checkAndRestart(SyncCommitteeLoop, syncFut,
                        service.syncCommitteeDutiesLoop())
        checkAndRestart(SelectionProofsLoop, selectionsFut,
                        service.selectionProofsLoop())
        checkAndRestart(ProposerPreparationLoop, prepareFut,
                        service.proposerPreparationsLoop())
        checkAndRestart(ProposerPreferencesLoop, preferencesFut,
                        service.proposerPreferencesLoop())
        if not(isNil(registerFut)):
          checkAndRestart(ValidatorRegisterLoop, registerFut,
                          service.validatorRegisterLoop())
        for i in 0 ..< dynamicFuts.len:
          checkAndRestart(DynamicValidatorsLoop, dynamicFuts[i],
                          service.dynamicValidatorsLoop(
                            web3SignerUrls[i],
                            vc.config.web3signerUpdateInterval))
        checkAndRestart(SlashPruningLoop, slashPruningFut,
                        service.slashingDatabasePruningLoop())
        false
      except CancelledError:
        debug "Service interrupted"
        var pending: seq[Future[void]]
        if not(attestFut.finished()):
          pending.add(attestFut.cancelAndWait())
        if not(ptcFut.finished()):
          pending.add(ptcFut.cancelAndWait())
        if not(proposeFut.finished()):
          pending.add(proposeFut.cancelAndWait())
        if not(indicesFut.finished()):
          pending.add(indicesFut.cancelAndWait())
        if not(syncFut.finished()):
          pending.add(syncFut.cancelAndWait())
        if not(selectionsFut.finished()):
          pending.add(selectionsFut.cancelAndWait())
        if not(preferencesFut.finished()):
          pending.add(preferencesFut.cancelAndWait())
        if not(prepareFut.finished()):
          pending.add(prepareFut.cancelAndWait())
        if not(isNil(registerFut)) and not(registerFut.finished()):
          pending.add(registerFut.cancelAndWait())
        for dynamicFut in dynamicFuts:
          if not dynamicFut.finished():
            pending.add(dynamicFut.cancelAndWait())
        if not(isNil(service.pollingAttesterDutiesTask)) and
           not(service.pollingAttesterDutiesTask.finished()):
          pending.add(service.pollingAttesterDutiesTask.cancelAndWait())
        if not(isNil(service.pollingPtcDutiesTask)) and
           not(service.pollingPtcDutiesTask.finished()):
          pending.add(service.pollingPtcDutiesTask.cancelAndWait())
        if not(isNil(service.pollingSyncDutiesTask)) and
           not(service.pollingSyncDutiesTask.finished()):
          pending.add(service.pollingSyncDutiesTask.cancelAndWait())
        if not(isNil(service.fillingSelectionProofsTask)) and
           not(service.fillingSelectionProofsTask.finished()):
          pending.add(service.fillingSelectionProofsTask.cancelAndWait())
        if not(isNil(service.pruneSlashingDatabaseTask)) and
           not(service.pruneSlashingDatabaseTask.finished()):
          pending.add(service.pruneSlashingDatabaseTask.cancelAndWait())
        await noCancel allFutures(pending)
        true

    if breakLoop:
      break

proc init*(
    t: typedesc[DutiesServiceRef],
    vc: ValidatorClientRef
): Future[DutiesServiceRef] {.async: (raises: []).} =
  logScope: service = ServiceName
  let res = DutiesServiceRef(name: ServiceName,
                             client: vc, state: ServiceState.Initialized)
  debug "Initializing service"
  res

proc start*(service: DutiesServiceRef) =
  service.lifeFut = mainLoop(service)
