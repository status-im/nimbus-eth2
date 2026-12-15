# beacon_chain
# Copyright (c) 2018-2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

## This module is responsible for handling beacon node validators, ie those that
## that are running directly in the beacon node and not in a separate validator
## client process - we name these "beacon validators" while those running
## outside are "client validators".

import
  # Standard library
  std/[algorithm, os, sequtils, tables],

  # Nimble packages
  stew/[assign2, byteutils, io2],
  chronos, chronos/apps/http/httpclient,
  metrics,
  chronicles,
  json_serialization/std/[sets, net],

  # Local modules
  ../spec/[
    eth2_merkleization, forks, helpers, network,
    peerdas_helpers, signatures, state_transition,
    state_transition_block, validator,
  ],
  ../spec/mev/rest_mev_calls,
  ../consensus_object_pools/[
    spec_cache, blockchain_dag, attestation_pool, sync_committee_msg_pool,
    validator_change_pool, consensus_manager, common_tools,
  ],
  ../el/el_manager,
  ../networking/eth2_network,
  ../sszdump,
  ../[conf, beacon_clock, beacon_node],
  ./[
    block_payloads, keystore_management, pq_key_files, slashing_protection,
    validator_duties, validator_pool,
  ]

from eth/async_utils import awaitWithTimeout
from ./message_router_mev import unblindAndRouteBlockMEV
from ../spec/beaconstate import proposalExecutionHead
from ../spec/column_map import supernodeMap
from ../consensus_object_pools/execution_payload_pool import
  getHighestBidForProposalState, payloadAvailability

# Metrics for tracking attestation and beacon block loss
declareCounter beacon_light_client_finality_updates_sent,
  "Number of LC finality updates sent by this peer"

declareCounter beacon_light_client_optimistic_updates_sent,
  "Number of LC optimistic updates sent by this peer"

declareCounter beacon_blocks_proposed,
  "Number of beacon chain blocks sent by this peer"

declareCounter beacon_block_production_errors,
  "Number of times we failed to produce a block"

# Metrics for tracking external block builder usage
declareCounter beacon_block_builder_missed_with_fallback,
  "Number of beacon chain blocks where an attempt to use an external block builder failed with fallback"

declareCounter beacon_block_builder_missed_without_fallback,
  "Number of beacon chain blocks where an attempt to use an external block builder failed without possible fallback"

declareGauge(attached_validator_balance,
  "Validator balance at slot end of the first 64 validators, in Gwei",
  labels = ["pubkey"])

declarePublicGauge(attached_validator_balance_total,
  "Validator balance of all attached validators, in Gwei")

logScope: topics = "beacval"

func getValidator*(validators: auto,
                   pubkey: ValidatorPubKey): Opt[ValidatorAndIndex] =
  let idx = validators.findIt(it.pubkey == pubkey)
  if idx == -1:
    # We allow adding a validator even if its key is not in the state registry:
    # it might be that the deposit for this validator has not yet been processed
    Opt.none ValidatorAndIndex
  else:
    Opt.some ValidatorAndIndex(index: ValidatorIndex(idx),
                               validator: validators[idx])

func blockConsensusValue(r: BlockRewards): UInt256 {.noinit.} =
  # Returns value of `block-consensus-value` in Wei units.
  u256(r.attestations + r.sync_aggregate +
    r.proposer_slashings + r.attester_slashings) * u256(1000000000)

proc getFeeRecipient(node: BeaconNode,
                     pubkey: ValidatorPubKey,
                     validatorIdx: Opt[ValidatorIndex],
                     epoch: Epoch): Eth1Address =
  node.consensusManager[].getFeeRecipient(pubkey, validatorIdx, epoch)

proc getGasLimit(node: BeaconNode,
                 pubkey: ValidatorPubKey): uint64 =
  node.consensusManager[].getGasLimit(pubkey)

proc addValidatorsFromWeb3Signer(
    node: BeaconNode, web3signerUrl: Web3SignerUrl, epoch: Epoch)
    {.async: (raises: [CancelledError]).} =
  let dynamicStores =
    # Error is already reported via log warning.
    (await queryValidatorsSource(web3signerUrl)).valueOr(
      default(seq[KeystoreData]))

  for keystore in dynamicStores:
    let
      data =
        withState(node.dag.headState):
          when consensusFork == ConsensusFork.Pq:
            # Remote signers do not support PQ
            Opt.none(ValidatorAndIndex)
          else:
            getValidator(forkyState.data.validators.asSeq(), keystore.pubkey)
      index =
        if data.isSome():
          Opt.some(data.get().index)
        else:
          Opt.none(ValidatorIndex)
      feeRecipient = node.getFeeRecipient(keystore.pubkey, index, epoch)
      gasLimit = node.getGasLimit(keystore.pubkey)
      v = node.attachedValidators[].addValidator(keystore, feeRecipient,
                                                 gasLimit)
    node.attachedValidators[].updateValidator(v, data)

proc fetchVrfTreeStates(node: BeaconNode): Future[seq[byte]] {.
    async: (raises: [CancelledError], raw: true).} =
  ## The file of `--vrf-state-url`, empty when unset or unavailable.
  if node.dag.cfg.PQ_FORK_EPOCH == FAR_FUTURE_EPOCH or
      node.config.vrfStateUrl.isNone:
    let res = Future[seq[byte]].Raising([CancelledError]).init(
      "fetchVrfTreeStates")
    res.complete(default(seq[byte]))
    return res
  fetchVrfTreeStates(node.config.vrfStateUrl.get)

proc fetchXmssTreeCaches(node: BeaconNode): Future[XmssTreeCaches] {.
    async: (raises: [CancelledError]).} =
  ## The tree caches of local validators: those the node wrote when it last
  ## ran, which hold the trees it was signing with, and for the validators
  ## without one, those in the file of `--xmss-cache-url`, whose record `i` is
  ## that of validator `i`. A validator without a usable cache is left out:
  ## its trees are hashed instead.
  var res: XmssTreeCaches
  if node.dag.cfg.PQ_FORK_EPOCH == FAR_FUTURE_EPOCH:
    return res
  res = node.attachedValidators[].loadPqTreeCache()
  let cacheSource = xmssCacheSource(
      node.config.xmssCacheUrl, node.config.vrfStateUrl).valueOr:
    return res

  # A local key is found in the registry by its public parameter, which is
  # cheap to compute; the cache is then checked against the registry's key
  var byParam: Table[array[XMSS_PUBLIC_PARAM_SIZE, byte], ValidatorPubKey]
  for (pubkey, param) in node.attachedValidators[].pqPublicParams():
    if pubkey notin res:
      byParam[param] = pubkey
  if byParam.len == 0:
    return res
  var found: Table[uint64, XmssCacheOwner]
  withState(node.dag.headState):
    when consensusFork == ConsensusFork.Pq:
      for vidx in forkyState.data.validators.vindices:
        let xmss = forkyState.data.validators.item(vidx).pubkey
        byParam.withValue(xmss.publicParam, pubkey):
          found[distinctBase(vidx)] = (pubkey[], xmss)
  for pubkey, cache in await fetchXmssTreeCaches(
      cacheSource, found, byParam.len):
    res[pubkey] = cache
  res

proc loadVrfTreeStates(
    node: BeaconNode, vrfTreeStates: openArray[byte], logMissing: bool): int =
  ## Complete the VRF trees of the local PQ validators in the registry that
  ## lack their state, from ``vrfTreeStates``, the file of `--vrf-state-url`.
  ## Returns the number of those still without one, which cannot propose.
  var
    states: seq[(AttachedValidator, VrfTreeState)]
    missing = 0
  withState(node.dag.headState):
    when consensusFork == ConsensusFork.Pq:
      for validator in node.attachedValidators[].validators.values:
        if validator.index.isNone or not validator.needsVrfTreeState:
          continue
        let
          vidx = validator.index.get
          state = VrfTreeState.init(vrfTreeStates, distinctBase(vidx)).valueOr:
            inc missing
            if logMissing:
              error "No VRF tree state for PQ validator, it cannot " &
                "propose; see --vrf-state-url",
                validator = shortLog(validator), index = vidx
            continue
        states.add (validator, state)

      for validator in node.attachedValidators[].loadVrfTreeStates(states):
        inc missing
        error "VRF tree state is not that of the PQ validator",
          validator = shortLog(validator), index = validator.index.get

      for (validator, _) in states:
        let vidx = validator.index.get
        if validator.needsVrfTreeState or
            distinctBase(vidx) >= forkyState.data.validators.lenu64:
          continue
        let vrfRoot = forkyState.data.validators.item(vidx).vrf_root
        if validator.vrfRoot != Opt.some(vrfRoot):
          # Its RANDAO reveals would not verify: every proposal is invalid
          error "VRF root of PQ validator does not match its VRF tree",
            validator = shortLog(validator), index = vidx,
            vrf_root = shortLog(vrfRoot),
            derived = shortLog(validator.vrfRoot.get(default(Eth2Digest)))
  missing

proc retryVrfTreeStates(node: BeaconNode) {.async: (raises: []).} =
  ## Download the file of `--vrf-state-url` again, with growing pauses, until
  ## it is had: the download at startup failed, and the local validators
  ## without their VRF tree state cannot propose.
  const
    FirstPause = chronos.seconds(15)
    LongestPause = chronos.minutes(5)
  var pause = FirstPause
  try:
    while true:
      await sleepAsync(pause)
      let vrfTreeStates = await node.fetchVrfTreeStates()
      if vrfTreeStates.len > 0:
        let missing = node.loadVrfTreeStates(vrfTreeStates, logMissing = true)
        if missing == 0:
          info "Loaded VRF tree states of PQ validators, they can propose"
        return
      pause = min(pause * 2, LongestPause)
      info "VRF tree states not available, PQ validators cannot propose; " &
        "trying again", url = node.config.vrfStateUrl.get, pause
  except CancelledError:
    discard

proc attachPqValidators*(
    node: BeaconNode, vrfTreeStates: seq[byte], xmssCaches: XmssTreeCaches) =
  ## Derive the PQ keys of local validators and find their indices in a PQ
  ## head state by XMSS public key. ``vrfTreeStates`` completes their VRF
  ## trees, see `fetchVrfTreeStates`; ``xmssCaches`` spares hashing their XMSS
  ## trees, see `fetchXmssTreeCaches`.
  if node.dag.cfg.PQ_FORK_EPOCH == FAR_FUTURE_EPOCH:
    return
  node.attachedValidators[].initPqKeys(xmssCaches)

  info "Preparing XMSS bottom trees",
    validators = node.attachedValidators[].count
  node.attachedValidators.preparePqLeavesFrom(node.currentSlot())
  node.attachedValidators[].savePqTreeCache()

  withState(node.dag.headState):
    when consensusFork == ConsensusFork.Pq:
      var byXmssKey: Table[XMSSPubkey, AttachedValidator]
      for validator in node.attachedValidators[].validators.values:
        validator.xmssPubkey.isErrOr:
          byXmssKey[value] = validator
      for vidx in forkyState.data.validators.vindices:
        let pqValidator = forkyState.data.validators.item(vidx)
        byXmssKey.withValue(pqValidator.pubkey, attached):
          node.attachedValidators[].setValidatorIndex(attached[], vidx)
          attached[].activationEpoch = pqValidator.activation_epoch
          attached[].updated = true
          info "Attached PQ validator", validator = shortLog(attached[]),
            index = vidx, xmss_pubkey = shortLog(pqValidator.pubkey)

      var
        unregistered = 0
        fromBlsKey = 0
      for validator in node.attachedValidators[].validators.values:
        if validator.kind == ValidatorKind.Local and validator.index.isNone:
          inc unregistered
          if validator.pqKeysFromBlsKey:
            inc fromBlsKey
      if unregistered > 0:
        # Not an error by itself: a deposit may be on its way
        if fromBlsKey > 0 and node.attachedValidators[].pqSeedSource.isNone:
          warn "PQ keys of local validators are not in the validator " &
            "registry, they have no duties. The keys derive from the BLS " &
            "keys of the validators: a network whose PQ keys derive from " &
            "a mnemonic needs --pq-seed-mnemonic-file",
            validators = unregistered,
            total = node.attachedValidators[].count
        else:
          warn "PQ keys of local validators are not in the validator " &
            "registry, they have no duties",
            validators = unregistered,
            total = node.attachedValidators[].count

  let missing = node.loadVrfTreeStates(vrfTreeStates, logMissing = true)
  if missing > 0 and vrfTreeStates.len == 0 and
      node.config.vrfStateUrl.isSome:
    # The download failed: a network that comes back later is not missed
    asyncSpawn node.retryVrfTreeStates()

proc addValidators*(node: BeaconNode) {.async: (raises: [CancelledError]).} =
  info "Loading validators", validatorsDir = node.config.validatorsDir(),
                keystore_cache_available = not(isNil(node.keystoreCache))
  let epoch = node.currentSlot().epoch

  for keystore in listLoadableKeystores(node.config, node.keystoreCache):
    let
      data = withState(node.dag.headState):
        when consensusFork == ConsensusFork.Pq:
          # PQ validators are found by XMSS key, see `attachPqValidators`
          Opt.none(ValidatorAndIndex)
        else:
          getValidator(forkyState.data.validators.asSeq(), keystore.pubkey)
      index =
        if data.isSome():
          Opt.some(data.get().index)
        else:
          Opt.none(ValidatorIndex)
      feeRecipient = node.getFeeRecipient(keystore.pubkey, index, epoch)
      gasLimit = node.getGasLimit(keystore.pubkey)

      v = node.attachedValidators[].addValidator(keystore, feeRecipient,
                                                 gasLimit)
    node.attachedValidators[].updateValidator(v, data)

  if node.dag.cfg.PQ_FORK_EPOCH != FAR_FUTURE_EPOCH:
    node.attachedValidators[].assignPqAccountSeeds()
  let
    vrfTreeStates = await node.fetchVrfTreeStates()
    xmssCaches = await node.fetchXmssTreeCaches()
  node.attachPqValidators(vrfTreeStates, xmssCaches)

  # We use `allFutures` because all failures are already reported as
  # user-visible warnings in `queryValidatorsSource`.
  # We don't consider them fatal because the Web3Signer may be experiencing
  # a temporary hiccup that will be resolved later.
  # TODO mapIt version fails at type deduction - figure out..
  var futs: seq[Future[void].Raising([CancelledError])]
  for it in node.config.web3SignerUrls:
    futs.add node.addValidatorsFromWeb3Signer(it, epoch)
  await allFutures(futs)

proc pollForDynamicValidators*(node: BeaconNode,
                               web3signerUrl: Web3SignerUrl,
                               intervalInSeconds: int)
                               {.async: (raises: [CancelledError]).} =
  if intervalInSeconds == 0:
    return

  proc addValidatorProc(keystore: KeystoreData) =
    let
      epoch = node.currentSlot().epoch
      index = Opt.none(ValidatorIndex)
      feeRecipient = node.getFeeRecipient(keystore.pubkey, index, epoch)
      gasLimit = node.getGasLimit(keystore.pubkey)
    discard node.attachedValidators[].addValidator(keystore, feeRecipient,
                                                   gasLimit)

  var
    timeout = seconds(intervalInSeconds)

  while true:
    await sleepAsync(timeout)
    timeout =
      block:
        let res = await queryValidatorsSource(web3signerUrl)
        if res.isOk():
          let keystores = res.get()
          debug "Validators source has been polled for validators",
                keystores_found = len(keystores),
                web3signer_url = web3signerUrl.url
          node.attachedValidators.updateDynamicValidators(web3signerUrl,
                                                          keystores,
                                                          addValidatorProc)
          seconds(intervalInSeconds)
        else:
          # In case of error we going to repeat our call with much smaller
          # interval.
          seconds(5)

func getValidator*(node: BeaconNode, idx: ValidatorIndex): Opt[AttachedValidator] =
  let key = node.dag.validatorKey(idx).valueOr:
    # PQ validators are not in the BLS key cache
    return node.attachedValidators[].getValidator(idx)
  node.attachedValidators[].getValidator(key.toPubKey())

proc getValidatorForDuties*(
    node: BeaconNode, idx: ValidatorIndex, slot: Slot,
    slashingSafe = false): Opt[AttachedValidator] =
  let key = node.dag.validatorKey(idx).valueOr:
    # PQ validators are not in the BLS key cache
    return node.attachedValidators[].getValidatorForDuties(
      idx, slot, slashingSafe)

  node.attachedValidators[].getValidatorForDuties(
    key.toPubKey(), slot, slashingSafe)

proc getGraffitiBytes*(
    node: BeaconNode, validator: AttachedValidator): GraffitiBytes =
  getGraffiti(node.config.validatorsDir, node.config.defaultGraffitiBytes(),
              validator.pubkey)

proc isSynced*(node: BeaconNode, head: BlockRef): bool =
  ## TODO This function is here as a placeholder for some better heurestics to
  ##      determine if we're in sync and should be producing blocks and
  ##      attestations. Generally, the problem is that slot time keeps advancing
  ##      even when there are no blocks being produced, so there's no way to
  ##      distinguish validators genuinely going missing from the node not being
  ##      well connected (during a network split or an internet outage for
  ##      example). It would generally be correct to simply keep running as if
  ##      we were the only legit node left alive, but then we run into issues:
  ##      with enough many empty slots, the validator pool is emptied leading
  ##      to empty committees and lots of empty slot processing that will be
  ##      thrown away as soon as we're synced again.

  let
    # The slot we should be at, according to the clock
    beaconTime = node.beaconClock.now()
    wallSlot = beaconTime.toSlot(node.dag.timeParams)

  # TODO if everyone follows this logic, the network will not recover from a
  #      halt: nobody will be producing blocks because everone expects someone
  #      else to do it
  not wallSlot.afterGenesis or
    head.slot + node.config.syncHorizon.get >= wallSlot.slot

proc handleLightClientUpdates*(node: BeaconNode, slot: Slot)
    {.async: (raises: [CancelledError]).} =
  template pool: untyped = node.lightClientPool[]

  let
    consensusFork = node.dag.cfg.consensusForkAtEpoch(slot.epoch)
    finalityUpdateTime = slot.light_client_finality_update_time(
      node.dag.timeParams, consensusFork)
  doAssert finalityUpdateTime == slot.light_client_optimistic_update_time(
    node.dag.timeParams, consensusFork)
  let sendTime = node.beaconClock.fromNow(finalityUpdateTime)
  if sendTime.inFuture:
    debug "Waiting to send LC updates", slot, delay = shortLog(sendTime.offset)
    await sleepAsync(sendTime.offset)

  withForkyFinalityUpdate(node.dag.lcDataStore.cache.latest):
    when lcDataFork > LightClientDataFork.None:
      let signature_slot = forkyFinalityUpdate.signature_slot
      if slot != signature_slot:
        return

      let num_active_participants =
        forkyFinalityUpdate.sync_aggregate.num_active_participants
      if num_active_participants < MIN_SYNC_COMMITTEE_PARTICIPANTS:
        return

      let
        attested_slot = forkyFinalityUpdate.attested_header.beacon.slot
        finalized_slot = forkyFinalityUpdate.finalized_header.beacon.slot
        has_supermajority =
          hasSupermajoritySyncParticipation(num_active_participants.uint64)
        newFinality =
          if finalized_slot > pool.latestForwardedFinalitySlot:
            true
          elif finalized_slot < pool.latestForwardedFinalitySlot:
            false
          elif pool.latestForwardedFinalityHasSupermajority:
            false
          else:
            has_supermajority
      var
        sentFinUpdate {.noinit.}: lcDataFork.LightClientFinalityUpdate
        sentOptUpdate {.noinit.}: lcDataFork.LightClientOptimisticUpdate
      let
        sendFinalityUpdateFut =
          if newFinality:
            sentFinUpdate.assign(forkyFinalityUpdate)
            pool.latestForwardedFinalitySlot = finalized_slot
            pool.latestForwardedFinalityHasSupermajority = has_supermajority
            node.network.broadcastLightClientFinalityUpdate(sentFinUpdate)
          else:
            nil
        sendOptimisticUpdateFut =
          if attested_slot > pool.latestForwardedOptimisticSlot:
            sentOptUpdate.assign(forkyFinalityUpdate.toOptimistic)
            pool.latestForwardedOptimisticSlot = attested_slot
            node.network.broadcastLightClientOptimisticUpdate(sentOptUpdate)
          else:
            nil
      try:
        if sendFinalityUpdateFut != nil:
          let sendResult = await sendFinalityUpdateFut
          if sendResult.isOk:
            beacon_light_client_finality_updates_sent.inc()
            notice "LC finality update sent",
              message = shortLog(sentFinUpdate)
          else:
            warn "LC finality update failed to send",
              error = sendResult.error()
        if sendOptimisticUpdateFut != nil:
          let sendResult = await sendOptimisticUpdateFut
          if sendResult.isOk:
            beacon_light_client_optimistic_updates_sent.inc()
            notice "LC optimistic update sent",
              message = shortLog(sentOptUpdate)
          else:
            warn "LC optimistic update failed to send",
              error = sendResult.error()
      except CancelledError as exc:
        var futs = newSeqOfCap[Future[void].Raising([])](2)
        if sendFinalityUpdateFut != nil:
          futs.add sendFinalityUpdateFut.cancelAndWait()
        if sendOptimisticUpdateFut != nil:
          futs.add sendOptimisticUpdateFut.cancelAndWait()
        await noCancel allFutures(futs)
        raise exc

proc createAndSendAttestation(node: BeaconNode,
                              fork: Fork,
                              genesis_validators_root: Eth2Digest,
                              registered: RegisteredAttestation,
                              subnet_id: SubnetId)
                              {.async: (raises: [CancelledError]).} =
  let epoch = registered.data.slot.epoch

  if epoch < node.dag.cfg.ELECTRA_FORK_EPOCH:
    warn "Routing of pre-electra attestations not supported",
      attestationData = shortLog(registered.data)
    return

  let
    signature = block:
      let res = await registered.validator.getAttestationSignature(
        fork, genesis_validators_root, registered.data)
      if res.isErr():
        warn "Unable to sign attestation",
              validator = shortLog(registered.validator),
              attestationData = shortLog(registered.data),
              error_msg = res.error()
        return
      res.get()

  registered.validator.doppelgangerActivity(epoch)

  # Logged in the router
  discard await node.router.routeAttestation(
    registered.toSingleAttestation(signature), subnet_id,
    checkSignature = false, checkValidator = false)

proc createAndSendPqAttestation(
    node: BeaconNode, fork: Fork, genesis_validators_root: Eth2Digest,
    registered: RegisteredAttestation, subnet_id: SubnetId,
    sendAt: Moment) {.async: (raises: [CancelledError]).} =
  ## Sign the attestation and broadcast it, not before ``sendAt``.
  ##
  ## https://github.com/ethereum/consensus-specs/blob/66f143ec87da07452e3059b0954584014043125e/specs/_features/pq/validator.md#construct-attestation
  let signature = (await registered.validator.getPqAttestationSignature(
      fork, genesis_validators_root, registered.data)).valueOr:
    warn "Unable to sign attestation",
      validator = shortLog(registered.validator),
      attestationData = shortLog(registered.data), error_msg = error
    return

  registered.validator.doppelgangerActivity(registered.data.slot.epoch)

  let remaining = sendAt - Moment.now()
  if remaining > ZeroDuration:
    await sleepAsync(remaining)

  # Logged in the router
  discard await node.router.routePqAttestation(
    PqSingleAttestation(
      committee_index: registered.committee_index.asUInt64,
      attester_index: registered.validator_index.uint64,
      data: registered.data,
      signature: signature),
    subnet_id, checkSignature = false, checkValidator = false)

proc registerBlock(
    node: BeaconNode,
    validator: AttachedValidator,
    validator_index: ValidatorIndex,
    blck: ForkyBeaconBlock | ForkyBlindedBeaconBlock,
): Result[Eth2Digest, string] =
  let
    fork = node.dag.forkAtEpoch(blck.slot.epoch)
    genesis_validators_root = node.dag.genesis_validators_root
    blockRoot = hash_tree_root(blck)
    signingRoot =
      compute_block_signing_root(fork, genesis_validators_root, blck.slot, blockRoot)

  node.attachedValidators[].slashingProtection.registerBlock(
    validator_index, validator.pubkey, blck.slot, signingRoot
  ).isOkOr:
    warn "Slashing protection activated for block proposal",
      blockRoot = shortLog(blockRoot),
      blck = shortLog(blck),
      signingRoot = shortLog(signingRoot),
      validator = validator.pubkey,
      slot = blck.slot,
      existingProposal = error
    return err("Proposal would be slashable: " & $error)
  ok blockRoot

proc getBlockSignature(
    node: BeaconNode,
    validator: AttachedValidator,
    blockRoot: Eth2Digest,
    blck: ForkyBeaconBlock | ForkyBlindedBeaconBlock,
): Future[Result[ValidatorSig, string]] {.async: (raises: [CancelledError]).} =
  # Check with slashing protection before submitBlindedBlock
  let
    fork = node.dag.forkAtEpoch(blck.slot.epoch)
    genesis_validators_root = node.dag.genesis_validators_root

    res =
      await validator.getBlockSignature(fork, genesis_validators_root, blockRoot, blck)

  if res.isErr:
    warn "Could not get block proposal signature",
      validator = shortLog(validator),
      blockRoot = shortLog(blockRoot),
      blck = shortLog(blck),
      err = res.error

  res

proc proposeBlockAux(
    node: BeaconNode,
    fork: static ConsensusFork,
    validator: AttachedValidator,
    head: BlockRef,
    shouldExtendPayload: bool,
    slot: Slot,
    randao_reveal: ValidatorSig,
): Future[BlockRef] {.async: (raises: [CancelledError]).} =
  var
    cache = new StateCache
    # TODO move the creation of this proposal state away from the hot path
    state = node.dag.getProposalState(head, slot, cache[]).valueOr:
      beacon_block_production_errors.inc()
      return head

  let
    graffiti = node.getGraffitiBytes(validator)
    validator_index = validator.index.expect("index set for proposer")

    parentExecutionRequests = block:
      when fork >= ConsensusFork.Gloas:
        # https://github.com/ethereum/consensus-specs/blob/v1.7.0-alpha.12/specs/gloas/validator.md#executionpayload
        # https://github.com/ethereum/consensus-specs/blob/v1.7.0-alpha.12/specs/gloas/validator.md#parent-execution-requests
        if shouldExtendPayload:
          let
            parentId = state[].latest_block_id
            parentExecutionRequests =
              if parentId.slot.epoch() >= node.dag.cfg.GLOAS_FORK_EPOCH:
                # When proposal should extend the head payload, the envelope must
                # exist or otherwise we shouldn't proceed.
                let envelope = node.dag.db.getExecutionPayloadEnvelope(
                    parentId.root).valueOr:
                  warn "Proposal parent payload is missing",
                    slot, head = shortLog(head), parentId = shortLog(parentId)
                  return head
                envelope.message.execution_requests
              # For parent in pre-Gloas, we should extend the payload with empty
              # execution requests.
              else:
                default(gloas.ExecutionRequests)

          apply_parent_execution_payload(
            node.dag.cfg,
            state[].forky(fork).data,
            parentExecutionRequests,
            cache[],
          ).isOkOr:
            debug "Proposal failed to apply parent payload",
              slot, head = shortLog(head), parentId = shortLog(parentId)
            return head

          parentExecutionRequests
        else:
          debug "Proposal not extending payload", slot, head = shortLog(head)
          default(fork.ExecutionRequests)
      else:
        default(fork.ExecutionRequests)

  # Start the builder-API execution-payload-bid request now so it
  # runs concurrently with the local execution payload build below.
  when fork >= ConsensusFork.Gloas:
    let
      builderConfig = node.getBuilderConfig(validator.pubkey)
      parentBlockHash =
        if shouldExtendPayload:
          proposalExecutionHead(state[].forky(fork).data)
        else:
          state[].forky(fork).data.latest_execution_payload_bid.parent_block_hash
      parentBlockRoot =
        state[].forky(fork).data.get_block_root_at_slot(slot - 1)
      builderBidRequests = builderConfig.builders.mapIt:
        node.getBuilderExecutionPayloadBid(
          fork, state, it.url, it.auth_data, slot,
          parentBlockHash, parentBlockRoot, validator,
        )

  let
    engineBid =
      when fork == ConsensusFork.Heze:
        debugHezeComment "stub: heze block proposals"
        await node.getExecutionPayload(
          fork, head, state, validator_index, validator.pubkey,
          shouldExtendPayload,
        )
      elif fork == ConsensusFork.Gloas:
        # Fetch only engine payload for now
        await node.getExecutionPayload(
          fork, head, state, validator_index, validator.pubkey,
          shouldExtendPayload,
        )
      elif fork == ConsensusFork.Fulu:
        # Fetch both builder and engine payloads then use the better one to
        # make a block
        let
          payloadBuilderClient =
            node.getPayloadBuilderClient(validator_index.distinctBase).valueOr(nil)

          bids = await node.collectBids(
            fork, payloadBuilderClient, validator.pubkey, validator_index,
            head, slot, state,
          )

          localBlockValueBoost = node.config.localBlockValueBoost
          useBuilderPayload =
            bids.useBuilderPayload(BoostFactor.init(localBlockValueBoost))

        if payloadBuilderClient != nil:
          # Log payload selection only if the user enabled builder support
          info "Payload selected",
            slot,
            validator = shortLog(validator),
            localBlockValueBoost,
            useBuilderPayload,
            hasBuilderPayload = bids.builderBid.isSome(),
            hasEnginePayload = bids.engineBid.isSome()

        if useBuilderPayload:
          doAssert bids.builderBid.isSome(), "Checked in useBuilderPayload"
          let builderBlockRes = node.makeBuilderBlock(
            fork,
            state[].forky(fork),
            cache[],
            validator_index,
            randao_reveal,
            graffiti,
            head,
            slot,
            bids.builderBid.value(),
          )

          if builderBlockRes.isOk:
            # Slashing database serves as the cutoff point for falling back to
            # engine blocks since failures from this point onwards should be
            # independent of the (type of) payload.
            template blck(): untyped =
              builderBlockRes.get().blck

            let
              blockRoot = node.registerBlock(validator, validator_index, blck).valueOr:
                beacon_block_builder_missed_without_fallback.inc()
                beacon_block_production_errors.inc()
                return head

              signature = await(node.getBlockSignature(validator, blockRoot, blck)).valueOr:
                beacon_block_builder_missed_without_fallback.inc()
                beacon_block_production_errors.inc()
                return head

              blindedBlock = fork.SignedBlindedBeaconBlock(
                message: blck, signature: signature
              )

              unblindedBlockRef = await(
                node.unblindAndRouteBlockMEV(payloadBuilderClient, blindedBlock)
              ).valueOr:
                # unblindedBlockRef.isErr or unblindedBlockRef.get.isNone indicates that
                # the block failed to validate or integrate into the DAG, which for the
                # purpose of this return value, is equivalent. It's used to drive Beacon
                # REST API output.
                #
                # https://collective.flashbots.net/t/post-mortem-april-3rd-2023-mev-boost-relay-incident-and-related-timing-issue/1540
                # has caused false positives, because
                # "A potential mitigation to this attack is to introduce a cutoff timing
                # into the proposer's slot whereafter this time (e.g. 3 seconds) the relay
                # will no longer return a block to the proposer. Relays began to roll out
                # this mitigation in the evening of April 3rd UTC time with a 2 second
                # cutoff, and notified other relays to do the same. After receiving
                # credible reports of honest validators missing their slots the suggested
                # timing cutoff was increased to 3 seconds."

                warn "Failed to unblind or route builder payload",
                  validator = shortLog(validator),
                  blck = shortLog(blindedBlock.message),
                  err = error

                # TODO Just because the relay didn't answer doesn't mean it was missed?
                beacon_block_builder_missed_without_fallback.inc()

                return head

            if unblindedBlockRef.isNone:
              # This corresponds to 202 in Fulu MEV.
              return head

            beacon_blocks_proposed.inc()
            return unblindedBlockRef.get

          if bids.engineBid.isNone() and state[].is_merge_transition_complete():
            # Cannot fall back to engine without a payload, post merge
            beacon_block_production_errors.inc()
            return head

          beacon_block_builder_missed_with_fallback.inc()

          notice "Failed to create builder-based block, trying engine payload",
            slot, error = builderBlockRes.error

          # makeBuilderBlock will invalidate the state - get a new one
          cache = new StateCache
          state = node.dag.getProposalState(head, slot, cache[]).valueOr:
            beacon_block_production_errors.inc()
            return head

        bids.engineBid
      else:
        static: raiseAssert "Unsupported fork " & $fork

  if engineBid.isNone():
    when fork >= ConsensusFork.Gloas:
      var pending: seq[Future[void]]
      for fut in builderBidRequests:
        if not fut.finished:
          pending.add(fut.cancelAndWait())
      await noCancel allFutures(pending)
    beacon_block_production_errors.inc()
    return head

  when fork >= ConsensusFork.Gloas:
    let
      executionHead = proposalExecutionHead(state[].forky(fork).data)
      payloadAvailability = node.dag.payloadAvailability(head, executionHead)
      poolBid =
        if payloadAvailability.isSome:
          node.executionPayloadBidPool[].getHighestBidForProposalState(
            state[].forky(fork).data, payloadAvailability.unsafeGet)
        else:
          Opt.none gloas.SignedExecutionPayloadBid

      selected = await node.selectBestBidFromRequests(
        state[].forky(fork).data.builders, builderConfig,
        engineBid[].eps.blockValue, poolBid, builderBidRequests)
      selectedBuilderBid =
        if selected.isSome():
          let bid = selected.get().bid
          info "Using builder bid",
            slot,
            builderIndex = bid.message.builder_index,
            bidValue = bid.message.value,
            executionPayment = bid.message.execution_payment,
            engineValue = engineBid[].eps.blockValue,
            url = selected.get().url.get("[none]")

          Opt.some(bid)
        else:
          Opt.none(gloas.SignedExecutionPayloadBid)

  let
    verificationFlags =
      if shouldExtendPayload: {skipApplyParentExecutionPayload} else: {}
    engineBlock = node.makeEngineBlock(
      fork,
      state[].forky(fork),
      cache[],
      validator_index,
      randao_reveal,
      graffiti,
      head,
      slot,
      engineBid[].eps,
      engineBid[].execution_requests,
      parentExecutionRequests,
      verificationFlags,
      when fork >= ConsensusFork.Gloas:
        selectedBuilderBid
      else:
        Opt.none(gloas.SignedExecutionPayloadBid),
    ).valueOr:
      beacon_block_production_errors.inc()
      return head

    blockRoot = node.registerBlock(validator, validator_index, engineBlock.blck).valueOr:
      beacon_block_production_errors.inc()
      return head

    signature = await(node.getBlockSignature(validator, blockRoot, engineBlock.blck)).valueOr:
      beacon_block_production_errors.inc()
      return head

    signedBlock = fork.SignedBeaconBlock(
      message: engineBlock.blck, signature: signature, root: blockRoot
    )

  when fork == ConsensusFork.Heze:
    debugHezeComment "stub: heze sidecar assembly"
    let sidecarsOpt = Opt.none(gloas.DataColumnSidecars)
  elif fork == ConsensusFork.Gloas:
    let sidecarsOpt = Opt.some(signedBlock.assemble_data_column_sidecars(
      engineBid[].eps.blobsBundle.blobs.mapIt(kzg.KzgBlob(bytes: it)),
      engineBid[].eps.blobsBundle.proofs.mapIt(kzg.KzgProof(it)),
      supernodeMap))
  elif fork == ConsensusFork.Fulu:
    let sidecarsOpt = signedBlock.assemble_data_column_sidecars(
      engineBlock.blobsBundle.blobs.mapIt(kzg.KzgBlob(bytes: it)),
      engineBlock.blobsBundle.proofs.mapIt(kzg.KzgProof(it)),
      supernodeMap)
  else:
    static: raiseAssert "Unsupported fork " & $fork

  let
    newBlockRef = block:
      let res =
        when fork >= ConsensusFork.Gloas:
          await node.router.routeSignedBeaconBlock(
            signedBlock, checkValidator = false)
        else:
          await node.router.routeSignedBeaconBlock(
            signedBlock, sidecarsOpt, checkValidator = false)
      res.valueOr:
        # TODO Is this an error?
        beacon_block_production_errors.inc()
        return head # Errors logged in router

  if newBlockRef.isNone():
    # TODO is this an error?
    beacon_block_production_errors.inc()
    return head # Validation errors logged in router

  notice "Block proposed",
    blockRoot = shortLog(blockRoot),
    blck = shortLog(signedBlock.message),
    signature = shortLog(signature),
    validator = shortLog(validator)

  beacon_blocks_proposed.inc()

  when fork >= ConsensusFork.Gloas:
    selectedBuilderBid.isErrOr:
      notice "Block uses builder bid, skipping envelope broadcast",
        blockRoot = shortLog(blockRoot),
        builderIndex = value.message.builder_index,
        bidValue = value.message.value,
        signature = shortLog(value.signature),
        validator = shortLog(validator)
      return newBlockRef.get()

    # The envelope is published immediately after the block. Peers may receive
    # this envelope before they have validated the block. Per the p2p-interface
    # spec the block_root-not-seen case is `[IGNORE]` and client MAY queue, but
    # is not required to.
    let envelope = makeExecutionPayloadEnvelope(
      engineBid[].eps,
      engineBid[].execution_requests,
      blockRoot,
      signedBlock.message.parent_root)

    let signatureRes = await validator.getExecutionPayloadEnvelopeSignature(
      node.dag.forkAtEpoch(slot.epoch),
      node.dag.genesis_validators_root,
      slot,
      envelope
    )

    if signatureRes.isErr:
      error "Failed to sign sign execution payload envelope",
        slot, validator = shortLog(validator), err = signatureRes.error
    else:
      let signedEnvelope = gloas.SignedExecutionPayloadEnvelope(
        message: envelope,
        signature: signatureRes.get()
      )

      let res = await node.router.routeExecutionPayloadEnvelope(
        signedBlock, signedEnvelope, sidecarsOpt, local = true)
      if res.isErr():
        error "Failed to propose envelope", reason = res.error(), slot = slot
        return newBlockRef.get()

      notice "Payload Envelope proposed",
        blockRoot = shortLog(blockRoot),
        blck = shortLog(signedBlock.message),
        signature = shortLog(signature),
        validator = shortLog(validator)

  newBlockRef.get()

# https://github.com/ethereum/consensus-specs/blob/66f143ec87da07452e3059b0954584014043125e/specs/_features/pq/validator.md#block-and-sidecar-proposal
const PqEnvelopeBroadcastDelay* = chronos.milliseconds(1000)
  ## How long after its block a proposer broadcasts its payload envelope

type
  PqBlockBuild* = object
    ## An unsigned PQ block and what its payload envelope and data column
    ## sidecars are made of
    blck*: pq.BeaconBlock
    rewards*: BlockRewards
    eps*: gloas.ExecutionPayloadForSigning
    executionRequests*: pq.ExecutionRequests
    selection*: PqSelection
      ## The attestations of the block and where their proof came from, for
      ## the measurement events

  PqBlockBuildError* = object
    msg*: string
    countsAsProductionError*: bool
      ## Whether `beacon_block_production_errors` counts the failure

func consensusValue*(build: PqBlockBuild): UInt256 =
  blockConsensusValue(build.rewards)

proc unixNanos(node: BeaconNode, time: BeaconTime): uint64 =
  ## ``time`` on the wall clock, for the measurement events.
  let genesis = int64(node.dag.headState.genesis_time)
  uint64(max(0'i64, genesis * 1_000_000_000 + time.ns_since_genesis))

proc schedulePqProposalDuty*(
    node: BeaconNode, slot: Slot, validator_index: ValidatorIndex): PqDutyRef =
  ## The proposal of ``validator_index`` at ``slot``, made known to the
  ## measurement events the first time it is asked for.
  let duty = pqProposalDuty(slot, validator_index)
  if pqTel():
    recordPqProposalDutyScheduled(
      duty, node.currentSlot(),
      node.unixNanos(slot.start_beacon_time(node.dag.timeParams)))
  duty

proc buildPqBlock*(
    node: BeaconNode, head: BlockRef, shouldExtendPayload: bool, slot: Slot,
    validator_index: ValidatorIndex, validator_pubkey: ValidatorPubKey,
    randao_reveal: VRFProof, graffiti: GraffitiBytes, duty = PqDutyRef()
): Future[Result[PqBlockBuild, PqBlockBuildError]] {.
    async: (raises: [CancelledError]).} =
  ## Build the block of ``validator_index`` for ``slot`` on ``head``, up to
  ## its signature: for a validator of this node or of a validator client.
  ## ``validator_pubkey`` is the keystore key that fee recipient and gas limit
  ## are configured by, if there is one.
  template fail(reason: string, counts: bool): untyped =
    err(PqBlockBuildError(msg: reason, countsAsProductionError: counts))

  let
    cache = new StateCache
    state = node.dag.getProposalState(head, slot, cache[]).valueOr:
      return fail("Proposal state is not available", true)
  template pqState: untyped = state[].pqData

  # A parent whose bid commits to no execution block, such as the genesis
  # block, has no payload to extend: build on it as empty
  let shouldExtendPayload =
    shouldExtendPayload and
    not pqState.data.latest_execution_payload_bid.block_hash.isZero

  let parentExecutionRequests =
    if shouldExtendPayload:
      let
        parentId = state[].latest_block_id
        requests =
          if parentId.slot > GENESIS_SLOT:
            let envelope = node.dag.db.getPqExecutionPayloadEnvelope(
                parentId.root).valueOr:
              warn "Proposal parent payload is missing",
                slot, head = shortLog(head), parentId = shortLog(parentId)
              return fail("Proposal parent payload is missing", false)
            envelope.message.execution_requests
          else:
            default(pq.ExecutionRequests)
      apply_parent_execution_payload(
          node.dag.cfg, pqState.data, requests, cache[]).isOkOr:
        debug "Proposal failed to apply parent payload",
          slot, head = shortLog(head), parentId = shortLog(parentId)
        return fail("Proposal failed to apply parent payload", false)
      requests
    else:
      default(pq.ExecutionRequests)

  let
    (eps, executionRequests) = (await node.getPqExecutionPayload(
        head, pqState, validator_index, validator_pubkey,
        shouldExtendPayload)).valueOr:
      return fail("Engine payload is not available", true)
    bid = makePqSelfBuildBid(
      eps, executionRequests, pqState.latest_block_root, slot)
    attestationsTick = Moment.now()
    # The block is to reach the other nodes before the attestation deadline:
    # a third of the time to it is what merging the proofs of its
    # attestations may take of the slot. They are merged before the slot as a
    # rule, see `preparePqProposal`.
    mergeCutoff = node.beaconClock.fromNow(
      slot.start_beacon_time(node.dag.timeParams) + TimeDiff(nanoseconds:
        node.dag.timeParams.attestationSlotOffsetGloas.nanoseconds div 3))
    selection = new PqSelection
    (attestations, proof) =
      await node.pqAttestationPool.getAttestationsForBlock(
        state, cache,
        (if mergeCutoff.inFuture: mergeCutoff.offset else: ZeroDuration),
        PqProveContext(
          duty: duty, proposalSlot: Opt.some slot, forProposal: true),
        selection)
    attestationsDur = Moment.now() - attestationsTick
    verificationFlags =
      if shouldExtendPayload: {skipApplyParentExecutionPayload} else: {}
    blck = makeBeaconBlockWithRewards(
        node.dag.cfg, pqState, cache[], validator_index, randao_reveal,
        Eth1Data(), graffiti, attestations, proof,
        node.validatorChangePool[].getPqBeaconBlockValidatorChanges(
          node.dag.cfg, pqState.data),
        bid, parentExecutionRequests, verificationFlags).valueOr:
      warn "Cannot create block for proposal",
        slot, head = shortLog(head), error = error
      return fail("Cannot create block for proposal: " & $error, true)

  debug "Block built for proposal",
    slot, head = shortLog(head), attestations = attestations.len,
    attestationsDur

  ok(PqBlockBuild(
    blck: blck.blck, rewards: blck.rewards, eps: eps,
    executionRequests: executionRequests, selection: selection[]))

proc proposePqEnvelope(
    node: BeaconNode, validator: AttachedValidator,
    signedBlock: pq.SignedBeaconBlock, envelope: PqExecutionPayloadEnvelope,
    sidecarsOpt: Opt[gloas.DataColumnSidecars]
) {.async: (raises: [CancelledError]).} =
  ## Sign and broadcast the payload envelope of the block just proposed.
  let
    slot = signedBlock.message.slot
    # A peer may ignore an envelope whose block it has not imported yet,
    # without queueing it, and then build on this block as if it had no
    # payload. The block, with the aggregate proof that a peer verifies before
    # importing it, is given time to get there first; the envelope is due
    # halfway through the slot only.
    broadcastAt = Moment.now() + PqEnvelopeBroadcastDelay
    signature = (await validator.getPqExecutionPayloadEnvelopeSignature(
        node.dag.forkAtEpoch(slot.epoch), node.dag.genesis_validators_root,
        slot, envelope)).valueOr:
      error "Failed to sign execution payload envelope",
        slot, validator = shortLog(validator), err = error
      return
    signedEnvelope = PqSignedExecutionPayloadEnvelope(
      message: envelope, signature: signature)
    remaining = broadcastAt - Moment.now()
  if remaining > ZeroDuration:
    await sleepAsync(remaining)

  (await node.router.routeExecutionPayloadEnvelope(
      signedBlock, signedEnvelope, sidecarsOpt, local = true)).isOkOr:
    error "Failed to propose envelope", reason = error, slot
    return

  notice "Payload Envelope proposed",
    blockRoot = shortLog(signedBlock.root), validator = shortLog(validator)

proc preparePqProposal*(
    node: BeaconNode, slot: Slot, proposer: ValidatorIndex) {.
    async: (raises: [CancelledError]).} =
  ## Merge the proofs of the attestations that a block of ``slot`` on the head
  ## carries, before the slot: merging takes about a second, by which the
  ## block would be late. The proposal picks the aggregates again and merges
  ## them itself if they are others by then.
  let
    head = node.dag.head
    cache = new StateCache
    state = node.dag.getProposalState(head, slot, cache[]).valueOr:
      return
  if state[].kind != ConsensusFork.Pq:
    return
  let (attestations, _) =
    await node.pqAttestationPool.getAttestationsForBlock(
      state, cache, context = PqProveContext(
        duty: node.schedulePqProposalDuty(slot, proposer),
        proposalSlot: Opt.some slot))
  debug "Prepared attestations of proposal",
    slot, head = shortLog(head), attestations = attestations.len

proc proposeBlockPq(
    node: BeaconNode, validator: AttachedValidator,
    head: BlockRef, shouldExtendPayload: bool, slot: Slot
): Future[BlockRef] {.async: (raises: [CancelledError]).} =
  let
    validator_index = validator.index.expect("index set for proposer")
    fork = node.dag.forkAtEpoch(slot.epoch)
    genesis_validators_root = node.dag.genesis_validators_root
    duty = node.schedulePqProposalDuty(slot, validator_index)
  template failed(selection: PqSelection, parent: Opt[Eth2Digest]) =
    recordPqProposalDutyCompleted(
      duty, "failed", "other", selection, parent, TelTime())
  let
    # [Modified in PQ] The RANDAO reveal is the VRF proof of the slot
    randao_reveal = validator.getVrfProof(slot).valueOr:
      warn "Unable to generate VRF proof",
        validator = shortLog(validator), error_msg = error
      beacon_block_production_errors.inc()
      failed(PqSelection(), Opt.none(Eth2Digest))
      return head
    build = (await node.buildPqBlock(
        head, shouldExtendPayload, slot, validator_index, validator.pubkey,
        randao_reveal, node.getGraffitiBytes(validator), duty)).valueOr:
      if error.countsAsProductionError:
        beacon_block_production_errors.inc()
      failed(PqSelection(), Opt.none(Eth2Digest))
      return head
  let parentRoot = Opt.some build.blck.parent_root
  template eps: untyped = build.eps
  template executionRequests: untyped = build.executionRequests

  let
    blockRoot = node.registerBlock(
        validator, validator_index, build.blck).valueOr:
      beacon_block_production_errors.inc()
      failed(build.selection, parentRoot)
      return head
    # [Modified in PQ] XMSS signature at the proposer leaf of the slot
    signature = (await validator.getPqBlockSignature(
        fork, genesis_validators_root, slot, blockRoot)).valueOr:
      warn "Could not get block proposal signature",
        validator = shortLog(validator), err = error
      beacon_block_production_errors.inc()
      failed(build.selection, parentRoot)
      return head
    signedBlock = pq.SignedBeaconBlock(
      message: build.blck, signature: signature, root: blockRoot)
    sidecarsOpt = Opt.some(signedBlock.assemble_data_column_sidecars(
      eps.blobsBundle.blobs.mapIt(kzg.KzgBlob(bytes: it)),
      eps.blobsBundle.proofs.mapIt(kzg.KzgProof(it)),
      supernodeMap))
    newBlockRef = (await node.router.routeSignedBeaconBlock(
        signedBlock, checkValidator = false)).valueOr:
      beacon_block_production_errors.inc()
      failed(build.selection, parentRoot)
      return head # Errors logged in router

  if newBlockRef.isNone():
    beacon_block_production_errors.inc()
    failed(build.selection, parentRoot)
    return head # Validation errors logged in router

  notice "Block proposed",
    blockRoot = shortLog(blockRoot), blck = shortLog(signedBlock.message),
    signature = shortLog(signature), validator = shortLog(validator),
    attestations = signedBlock.message.body.attestations.len
  beacon_blocks_proposed.inc()
  if pqTel():
    let published = pqBlockPublished(blockRoot)
    if build.selection.records == 0:
      recordPqProposalDutyCompleted(
        duty, "empty", "no_inputs", build.selection, parentRoot, TelTime())
    elif published.accepted:
      recordPqProposalDutyCompleted(
        duty, "published", publishedReason(published.recipients),
        build.selection, parentRoot, published.invoked)
    else:
      failed(build.selection, parentRoot)

  # The envelope follows on its own: the validators of this node attest to
  # the block meanwhile
  asyncSpawn node.proposePqEnvelope(
    validator, signedBlock,
    makePqExecutionPayloadEnvelope(
      eps, executionRequests, blockRoot, signedBlock.message.parent_root),
    sidecarsOpt)

  newBlockRef.get()

proc proposeBlock(
    node: BeaconNode, validator: AttachedValidator,
    head: BlockRef, shouldExtendPayload: bool, slot: Slot
): Future[BlockRef] {.async: (raises: [CancelledError]).} =
  if node.dag.cfg.consensusForkAtEpoch(slot.epoch) == ConsensusFork.Pq:
    return await node.proposeBlockPq(validator, head, shouldExtendPayload, slot)

  let
    fork = node.dag.forkAtEpoch(slot.epoch)
    genesis_validators_root = node.dag.genesis_validators_root
    randao_reveal = (
      await validator.getEpochSignature(fork, genesis_validators_root, slot.epoch)
    ).valueOr:
      warn "Unable to generate randao reveal",
        validator = shortLog(validator), error_msg = error
      return head

  withConsensusFork(node.dag.cfg.consensusForkAtEpoch(slot.epoch)):
    when consensusFork == ConsensusFork.Pq:
      raiseAssert "PQ proposals use `proposeBlockPq`"
    elif consensusFork >= ConsensusFork.Fulu:
      await node.proposeBlockAux(
        consensusFork, validator, head, shouldExtendPayload,
        slot, randao_reveal)
    else:
      warn "Block proposals for fork no longer supported", consensusFork
      head

proc sendAttestations(
    node: BeaconNode, head: BlockRef, slot: Slot,
    pqSendAt = default(Moment)) =
  ## Perform all attestations that the validators attached to this node should
  ## perform during the given slot. Those of PQ validators are signed now and
  ## broadcast once signed, not before ``pqSendAt``.
  if slot + SLOTS_PER_EPOCH < head.slot:
    # The latest block we know about is a lot newer than the slot we're being
    # asked to attest to - this makes it unlikely that it will be included
    # at all.
    # TODO the oldest attestations allowed are those that are older than the
    #      finalized epoch.. also, it seems that posting very old attestations
    #      is risky from a slashing perspective. More work is needed here.
    warn "Skipping attestation, head is too recent",
      head = shortLog(head),
      slot = shortLog(slot)
    return

  if slot < node.dag.finalizedHead.slot:
    # During checkpoint sync, we implicitly finalize the given slot even if the
    # state transition does not yet consider it final - this is a sanity check
    # mostly to ensure the `atSlot` below works as expected
    warn "Skipping attestation - slot already finalized",
      head = shortLog(head),
      slot = shortLog(slot),
      finalized = shortLog(node.dag.finalizedHead)
    return

  let attestationHead = head.atSlot(slot)
  if head != attestationHead.blck:
    # In rare cases, such as when we're busy syncing or just slow, we'll be
    # attesting to a past state - we must then recreate the world as it looked
    # like back then
    notice "Attesting to a state in the past, falling behind?",
      attestationHead = shortLog(attestationHead),
      head = shortLog(head)

  trace "Checking attestations",
    attestationHead = shortLog(attestationHead),
    head = shortLog(head)

  # We need to run attestations exactly for the slot that we're attesting to.
  # In case blocks went missing, this means advancing past the latest block
  # using empty slots as fillers.
  # https://github.com/ethereum/consensus-specs/blob/v1.4.0/specs/phase0/validator.md#validator-assignments
  let
    epochRef = node.dag.getEpochRef(
      attestationHead.blck, slot.epoch, false).valueOr:
        warn "Cannot construct EpochRef for attestation head, report bug",
          attestationHead = shortLog(attestationHead), slot, error
        return
    committees_per_slot = get_committee_count_per_slot(epochRef.shufflingRef)
    fork = node.dag.forkAtEpoch(slot.epoch)
    isPq = node.dag.cfg.consensusForkAtEpoch(slot.epoch) == ConsensusFork.Pq
    genesis_validators_root = node.dag.genesis_validators_root
    data = makeAttestationData(
      epochRef, attestationHead,
      node.dag.attestationDataIndex(attestationHead.blck, slot))
    # TODO signing_root is recomputed in produceAndSignAttestation/signAttestation just after
    signingRoot =
      compute_attestation_signing_root(fork, genesis_validators_root, data)
    registeredRes = node.attachedValidators.slashingProtection.withContext:
      var tmp: seq[(RegisteredAttestation, SubnetId)]

      for committee_index in get_committee_indices(committees_per_slot):
        let
          committee = get_beacon_committee(
            epochRef.shufflingRef, slot, committee_index)
          subnet_id =
            if isPq:
              compute_subnet_for_attestation_pq(
                committees_per_slot, slot, committee_index)
            else:
              compute_subnet_for_attestation(
                committees_per_slot, slot, committee_index)

        for index_in_committee, validator_index in committee:
          let
            validator = node.getValidatorForDuties(validator_index, slot).valueOr:
              continue

          registerAttestationInContext(
              validator_index, validator.pubkey, data.source.epoch,
              data.target.epoch, signingRoot).isOkOr:
            warn "Slashing protection activated for attestation",
              attestationData = shortLog(data),
              signingRoot = shortLog(signingRoot),
              validator_index,
              validator = shortLog(validator),
              badVoteDetails = error
            continue

          tmp.add((RegisteredAttestation(
            validator: validator, validator_index: validator_index,
            committee_index: committee_index,
            index_in_committee: uint64 index_in_committee,
            committee_len: committee.len(), data: data), subnet_id
          ))
      tmp

  if registeredRes.isErr():
    warn "Could not update slashing database, skipping attestation duties",
      error = registeredRes.error()
  else:
    for attestation in registeredRes[]:
      if isPq:
        asyncSpawn createAndSendPqAttestation(
          node, fork, genesis_validators_root, attestation[0], attestation[1],
          pqSendAt)
      else:
        asyncSpawn createAndSendAttestation(
          node, fork, genesis_validators_root, attestation[0], attestation[1])

proc createAndSendSyncCommitteeMessage(node: BeaconNode,
                                       validator: AttachedValidator,
                                       slot: Slot,
                                       subcommitteeIdx: SyncSubcommitteeIndex,
                                       head: BlockRef)
                                       {.async: (raises: [CancelledError]).} =
  let
    fork = node.dag.forkAtEpoch(slot.epoch)
    genesis_validators_root = node.dag.genesis_validators_root
    msg =
      block:
        let res = await validator.getSyncCommitteeMessage(
          fork, genesis_validators_root, slot, head.root)
        if res.isErr():
          warn "Unable to sign committee message",
                validator = shortLog(validator), slot = slot,
                block_root = shortLog(head.root)
          return
        res.get()

  # Logged in the router
  let res = await node.router.routeSyncCommitteeMessage(
    msg, subcommitteeIdx, checkSignature = false)

  if not res.isOk():
    return

  if node.config.dumpEnabled:
    dump(node.config.dumpDirOutgoing, msg, validator.pubkey)

proc sendSyncCommitteeMessages(node: BeaconNode, head: BlockRef, slot: Slot) =
  let
    syncCommittee = node.dag.syncCommitteeParticipants(slot + 1)

  for subcommitteeIdx in SyncSubcommitteeIndex:
    for valIdx in syncSubcommittee(syncCommittee, subcommitteeIdx):
      let validator = node.getValidatorForDuties(
          valIdx, slot, slashingSafe = true).valueOr:
        continue
      asyncSpawn createAndSendSyncCommitteeMessage(node, validator, slot,
                                                   subcommitteeIdx, head)

proc signAndSendContribution(node: BeaconNode,
                             validator: AttachedValidator,
                             subcommitteeIdx: SyncSubcommitteeIndex,
                             head: BlockRef,
                             slot: Slot) {.async: (raises: [CancelledError]).} =
  let
    fork = node.dag.forkAtEpoch(slot.epoch)
    genesis_validators_root = node.dag.genesis_validators_root
    selectionProof = block:
      let res = await validator.getSyncCommitteeSelectionProof(
        fork, genesis_validators_root, slot, subcommitteeIdx)
      if res.isErr():
        warn "Unable to generate committee selection proof",
          validator = shortLog(validator), slot,
          subnet_id = subcommitteeIdx, error = res.error()
        return
      res.get()

  if not is_sync_committee_aggregator(selectionProof):
    return

  var
    msg = SignedContributionAndProof(
      message: ContributionAndProof(
        aggregator_index: uint64 validator.index.get,
        selection_proof: selectionProof))

  if not node.syncCommitteeMsgPool[].produceContribution(
      slot,
      head.bid,
      subcommitteeIdx,
      msg.message.contribution):
    return

  msg.signature = block:
    let res = await validator.getContributionAndProofSignature(
      fork, genesis_validators_root, msg.message)

    if res.isErr():
      warn "Unable to sign sync committee contribution",
        validator = shortLog(validator), message = shortLog(msg.message),
        error_msg = res.error()
      return
    res.get()

  # Logged in the router
  discard await node.router.routeSignedContributionAndProof(msg, false)

proc sendSyncCommitteeContributions(
    node: BeaconNode, head: BlockRef, slot: Slot) =
  let syncCommittee = node.dag.syncCommitteeParticipants(slot + 1)

  for subcommitteeIdx in SyncSubcommitteeIndex:
    for valIdx in syncSubcommittee(syncCommittee, subcommitteeIdx):
      let validator = node.getValidatorForDuties(
          valIdx, slot, slashingSafe = true).valueOr:
        continue

      asyncSpawn signAndSendContribution(
        node, validator, subcommitteeIdx, head, slot)

proc checkPayloadPresent*(node: BeaconNode, blck: BlockRef): bool =
  if blck.slot.epoch < node.dag.cfg.GLOAS_FORK_EPOCH:
    return true
  node.dag.db.containsExecutionPayloadEnvelope(blck.root)

proc checkBlobDataAvailable*(node: BeaconNode, blck: BlockRef): bool =
  withConsensusFork(node.dag.cfg.consensusForkAtEpoch(blck.slot.epoch)):
    when consensusFork >= ConsensusFork.Gloas:
      let forkyBlck =
        getBlock(node.dag, blck.bid,
                 consensusFork.TrustedSignedBeaconBlock).valueOr:
          return false
      if forkyBlck.message.body.signed_execution_payload_bid.message
          .blob_kzg_commitments.len() == 0:
        return true
      for columnIdx in node.fuluColumnQuarantine.custodyColumns:
        if not node.dag.db.containsDataColumnSidecar(
            consensusFork, blck.root, columnIdx):
          return false
      true
    else:
      true

proc createAndSendPayloadAttestation(node: BeaconNode,
                                     fork: Fork,
                                     genesis_validators_root: Eth2Digest,
                                     validator: AttachedValidator,
                                     validator_index: ValidatorIndex,
                                     data: PayloadAttestationData)
                                     {.async: (raises: [CancelledError]).} =
  let
    signature = await(
      validator.getPayloadAttestationSignature(fork, genesis_validators_root, data)
    ).valueOr:
      warn "Unable to sign payload attestation",
        validator = shortLog(validator), data = shortLog(data), error_msg = error
      return

    message = PayloadAttestationMessage(
      validator_index: validator_index.uint64, data: data, signature: signature
    )

  discard await node.router.routePayloadAttestationMessage(
    message, checkSignature = false, checkValidator = false)

proc createAndSendPqPayloadAttestation(
    node: BeaconNode, fork: Fork, genesis_validators_root: Eth2Digest,
    validator: AttachedValidator, validator_index: ValidatorIndex,
    data: PayloadAttestationData) {.async: (raises: [CancelledError]).} =
  ## https://github.com/ethereum/consensus-specs/blob/66f143ec87da07452e3059b0954584014043125e/specs/_features/pq/validator.md#constructing-the-payloadattestationmessage
  let signature = (await validator.getPqPayloadAttestationSignature(
      fork, genesis_validators_root, data)).valueOr:
    warn "Unable to sign payload attestation",
      validator = shortLog(validator), data = shortLog(data),
      error_msg = error
    return

  discard await node.router.routePqPayloadAttestationMessage(
    PqPayloadAttestationMessage(
      validator_index: validator_index.uint64, data: data,
      signature: signature))

proc sendPayloadAttestations(
    node: BeaconNode, head: BlockRef, slot: Slot
) {.async: (raises: [CancelledError]).} =
  ## Perform payload attestation duties for PTC members

  if slot.epoch < node.dag.cfg.GLOAS_FORK_EPOCH:
    return

  # https://github.com/ethereum/consensus-specs/blob/v1.7.0-alpha.14/specs/gloas/validator.md#constructing-the-payloadattestationmessage
  # - If the validator has not seen any beacon block for the assigned slot, do
  #   not submit a payload attestation; it will be ignored anyway.
  let blck = head.atSlot(slot).blck
  if blck.slot != slot:
    return
  if head != blck:
    notice "Payload attestation to a state in the past",
      payloadAttestationTarget = shortLog(blck),
      head = shortLog(head)

  var duties: seq[(ValidatorIndex, AttachedValidator)]
  withState(node.dag.headState):
    when consensusFork >= ConsensusFork.Gloas:
      var seen: HashSet[ValidatorIndex]
      for vidx in get_ptc(node.dag.cfg, forkyState.data, slot):
        if seen.containsOrIncl(vidx):
          continue
        let validator = node.getValidatorForDuties(vidx, slot).valueOr:
          continue
        duties.add((vidx, validator))
  if duties.len == 0:
    return

  let
    payloadDue =
      node.beaconClock.fromNow(slot.payload_deadline(node.dag.timeParams))
    (payload_present, blob_data_available) =
      if payloadDue.inFuture and (await node.consensusManager[].expectEnvelope(
        blck.root).withTimeout(payloadDue.offset)):
        (true, true) # envelope and its data columns are persisted together
      else:
        let payloadAttDue = node.beaconClock.fromNow(
          slot.payload_attestation_deadline(node.dag.timeParams))
        if payloadAttDue.inFuture:
          await sleepAsync(payloadAttDue.offset)
        (false, node.checkBlobDataAvailable(blck))

  let
    fork = node.dag.forkAtEpoch(slot.epoch)
    genesis_validators_root = node.dag.genesis_validators_root
    data = PayloadAttestationData(
      beacon_block_root: blck.root,
      slot: slot,
      payload_present: payload_present,
      blob_data_available: blob_data_available)

  let isPq = node.dag.cfg.consensusForkAtEpoch(slot.epoch) == ConsensusFork.Pq
  for (vidx, validator) in duties:
    if isPq:
      asyncSpawn createAndSendPqPayloadAttestation(
        node, fork, genesis_validators_root, validator, vidx, data)
    else:
      asyncSpawn createAndSendPayloadAttestation(
        node, fork, genesis_validators_root, validator, vidx, data)

proc signAndSendProposerPreference(
    node: BeaconNode, validator: AttachedValidator,
    fork: Fork, genesis_validators_root: Eth2Digest,
    data: ProposerPreferences) {.async: (raises: [CancelledError]).} =
  let
    signature = (await validator.getProposerPreferencesSignature(
      fork, genesis_validators_root, data)).valueOr:
      warn "Unable to sign proposer preferences",
        validator = shortLog(validator), error_msg = error
      node.sentProposerPreferences[data.proposal_slot.epoch.uint64 mod 2].excl(
        (data.validator_index, data.proposal_slot))
      return
    signed = SignedProposerPreferences(message: data, signature: signature)

  discard await node.router.routeProposerPreferences(signed)

proc signAndSendPqProposerPreference(
    node: BeaconNode, validator: AttachedValidator,
    fork: Fork, genesis_validators_root: Eth2Digest,
    data: ProposerPreferences) {.async: (raises: [CancelledError]).} =
  ## https://github.com/ethereum/consensus-specs/blob/66f143ec87da07452e3059b0954584014043125e/specs/_features/pq/validator.md#broadcasting-signedproposerpreferences
  let signature = (await validator.getPqProposerPreferencesSignature(
      fork, genesis_validators_root, data)).valueOr:
    warn "Unable to sign proposer preferences",
      validator = shortLog(validator), error_msg = error
    node.sentProposerPreferences[data.proposal_slot.epoch.uint64 mod 2].excl(
      (data.validator_index, data.proposal_slot))
    return

  discard await node.router.routePqProposerPreferences(
    PqSignedProposerPreferences(message: data, signature: signature))

type PqProposerPreference = tuple
  validator: AttachedValidator
  fork: Fork
  data: ProposerPreferences

proc signAndSendPqProposerPreferences(
    node: BeaconNode, preferences: seq[PqProposerPreference],
    genesis_validators_root: Eth2Digest) {.async: (raises: [CancelledError]).} =
  ## Sign and broadcast ``preferences`` one after the other. `xmssSign` makes
  ## each XMSS signature in a thread of the PQ taskpool; without one to spare
  ## (`--num-threads=1`) it signs on the event loop, tens of milliseconds each,
  ## and a node signs those of an epoch's proposals at once: the pause lets
  ## the loop serve the network between them.
  for (validator, fork, data) in preferences:
    await node.signAndSendPqProposerPreference(
      validator, fork, genesis_validators_root, data)
    await sleepAsync(chronos.milliseconds(1))

proc sendProposerPreferences(
    node: BeaconNode, head: BlockRef,
    slot: Slot) {.async: (raises: [CancelledError]).} =

  # Proposers SHOULD broadcast their preferences in the epoch before the fork
  # https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.4/specs/gloas/p2p-interface.md#new-proposer_preferences
  if slot.epoch + 1 < node.dag.cfg.GLOAS_FORK_EPOCH:
    return

  if slot.is_epoch and slot.epoch > 0:
    let justEnded = slot.epoch - Epoch(1)
    node.sentProposerPreferences[justEnded.uint64 mod 2].clear()

  let genesis_validators_root = node.dag.genesis_validators_root
  var pqPreferences: seq[PqProposerPreference]

  withState(node.dag.headState):
    when consensusFork >= ConsensusFork.Fulu:
      for validator in node.attachedValidators[].items:
        let validator_index =
          validator.index.valueOr:
            continue

        for proposal_slot in get_upcoming_proposal_slots(
          forkyState.data.proposer_lookahead,
          forkyState.data.get_current_epoch(),
          forkyState.data.slot,
          validator_index.uint64
        ):
          when consensusFork < ConsensusFork.Gloas:
            if proposal_slot.epoch < node.dag.cfg.GLOAS_FORK_EPOCH:
              continue
          if (validator_index.uint64, proposal_slot) in
              node.sentProposerPreferences[proposal_slot.epoch.uint64 mod 2]:
            continue

          let consensusFork =
            node.dag.cfg.consensusForkAtEpoch(proposal_slot.epoch)
          if node.getValidatorForDuties(
              validator_index, slot,
              slashingSafe = nonSlashableDutiesSafe(consensusFork)).isNone:
            continue

          # https://github.com/ethereum/consensus-specs/blob/v1.7.0-alpha.12/specs/gloas/validator.md#broadcasting-signedproposerpreferences
          let dependent_root =
            forkyState.get_proposer_dependent_root(proposal_slot.epoch)
          let data = ProposerPreferences(
            dependent_root: dependent_root,
            validator_index: validator_index.uint64,
            proposal_slot: proposal_slot,
            fee_recipient: node.getFeeRecipient(
              validator.pubkey, validator.index, proposal_slot.epoch),
            target_gas_limit: node.getGasLimit(validator.pubkey))

          node.sentProposerPreferences[proposal_slot.epoch.uint64 mod 2].incl(
            (validator_index.uint64, proposal_slot))
          if consensusFork == ConsensusFork.Pq:
            pqPreferences.add (
              validator, node.dag.forkAtEpoch(proposal_slot.epoch), data)
          else:
            asyncSpawn node.signAndSendProposerPreference(
              validator, node.dag.forkAtEpoch(proposal_slot.epoch),
              genesis_validators_root, data)

  if pqPreferences.len > 0:
    asyncSpawn node.signAndSendPqProposerPreferences(
      pqPreferences, genesis_validators_root)

proc handleProposal(
    node: BeaconNode, head: BlockRef, shouldExtendPayload: bool, slot: Slot):
    Future[BlockRef] {.async: (raises: [CancelledError]).} =
  ## Perform the proposal for the given slot, iff we have a validator attached
  ## that is supposed to do so, given the shuffling at that slot for the given
  ## head - to compute the proposer, we need to advance a state to the given
  ## slot
  if head.slot >= slot:
    # We should normally not have a head newer than the slot we're proposing for
    # but this can happen if block proposal is delayed
    warn "Skipping proposal, have newer head already",
      headSlot = shortLog(head.slot),
      headBlockRoot = shortLog(head.root),
      slot = shortLog(slot)
    return head

  let
    proposer = node.dag.getProposer(head, slot).valueOr:
      return head
    validator = node.getValidatorForDuties(proposer, slot).valueOr:
      debug "Expecting block proposal", headRoot = shortLog(head.root),
                                        slot = shortLog(slot),
                                        proposer_index = proposer
      return head

  await proposeBlock(node, validator, head, shouldExtendPayload, slot)

proc signAndSendAggregate(
    node: BeaconNode, validator: AttachedValidator, shufflingRef: ShufflingRef,
    slot: Slot, committee_index: CommitteeIndex) {.async: (raises: [CancelledError]).} =
  let
    fork = node.dag.forkAtEpoch(slot.epoch)
    genesis_validators_root = node.dag.genesis_validators_root
    validator_index = validator.index.get()
    selectionProof = block:
      let res = await validator.getSlotSignature(
        fork, genesis_validators_root, slot)
      if res.isErr():
        warn "Unable to create slot signature",
          validator = shortLog(validator),
          slot, error = res.error()
        return
      res.get()

  # https://github.com/ethereum/consensus-specs/blob/v1.4.0/specs/phase0/validator.md#aggregation-selection
  if not is_aggregator(shufflingRef, slot, committee_index, selectionProof):
    return

  template signAndSendAggregatedAttestations() =
    msg.signature = block:
      let res = await validator.getAggregateAndProofSignature(
        fork, genesis_validators_root, msg.message)

      if res.isErr():
        warn "Unable to sign aggregate",
              validator = shortLog(validator), error_msg = res.error()
        return
      res.get()

    validator.doppelgangerActivity(msg.message.aggregate.data.slot.epoch)

    # Logged in the router
    discard await node.router.routeSignedAggregateAndProof(
      msg, checkSignature = false)

  if node.dag.cfg.consensusForkAtEpoch(slot.epoch) >= ConsensusFork.Gloas:
    var msg = gloas.SignedAggregateAndProof(
      message: gloas.AggregateAndProof(
        aggregator_index: distinctBase validator_index,
        selection_proof: selectionProof))

    msg.message.aggregate =
      node.attestationPool[].getGloasAggregatedAttestation(
        slot, committee_index).valueOr:
          return

    signAndSendAggregatedAttestations()

  elif node.dag.cfg.consensusForkAtEpoch(slot.epoch) >= ConsensusFork.Electra:
    # https://github.com/ethereum/consensus-specs/blob/v1.5.0-alpha.8/specs/electra/validator.md#construct-aggregate
    # https://github.com/ethereum/consensus-specs/blob/v1.5.0-alpha.8/specs/electra/validator.md#aggregateandproof
    var msg = electra.SignedAggregateAndProof(
      message: electra.AggregateAndProof(
        aggregator_index: distinctBase validator_index,
        selection_proof: selectionProof))

    msg.message.aggregate =
      node.attestationPool[].getElectraAggregatedAttestation(
        slot, committee_index).valueOr:
          return

    signAndSendAggregatedAttestations()

proc signAndSendPqAggregate(
    node: BeaconNode, validator: AttachedValidator,
    validator_index: ValidatorIndex, slot: Slot,
    committee_index: CommitteeIndex, position: uint64) {.
    async: (raises: [CancelledError]).} =
  ## The duty of the aggregator at ``position`` in the aggregation committee:
  ## the aggregators of a committee take turns in that order, each a little
  ## later than the one before it, so that a later one includes attestations
  ## that came late.
  ##
  ## https://github.com/ethereum/consensus-specs/blob/66f143ec87da07452e3059b0954584014043125e/specs/_features/pq/validator.md#construct-aggregate
  let duty = pqCommitteeDuty(slot, committee_index, validator_index)
  var
    collectionClosed: TelTime
    available = Opt.none(int)
    selected = Opt.none(int)
  template completed(
      outcome, reason: string, publication = "", publishedAt = TelTime()) =
    recordPqCommitteeDutyCompleted(
      duty, outcome, reason, collectionClosed, available, selected,
      publication, publishedAt)

  let cutoff = node.beaconClock.fromNow(
    slot.aggregation_cutoff_pq(node.dag.timeParams, position))
  if cutoff.inFuture:
    await sleepAsync(cutoff.offset)
  if pqTel():
    collectionClosed = telemetry().now()

  let
    data = node.pqAttestationPool[].bestAttestationData(
        slot, committee_index).valueOr:
      completed("no_inputs", "no_inputs")
      return
    signatures = node.pqAttestationPool[].signatureCount(data, committee_index)
  available = Opt.some signatures.signatures
  let
    # Proved once for the aggregators of this node in the committee, and
    # again for a later one when attestations have come in since
    aggregate = (await node.pqAttestationPool.getAggregate(
        data, committee_index, refresh = true,
        context = PqProveContext(duty: duty))).valueOr:
      completed("failed", "backend_error")
      return
  selected = Opt.some aggregate.attestation.aggregation_bits.countOnes()
  if aggregate.proof.lenu64 > MAX_STARK_PROOF_SIZE:
    warn "Aggregate proof too large", size = aggregate.proof.len
    completed("failed", "other")
    return

  let woof = node.network.woofEnabled
  var
    msg: pq.SignedAggregateAndProof
    signedHeader: pq.SignedAggregateHeader
  if woof:
    # https://github.com/ethereum/EIPs/pull/12792 (EIP-8529): the aggregator
    # signs the root of the chunks of its proof in place of the proof, at
    # the same leaf
    let proofChunksRoot = pqProofChunksRoot(aggregate.proof).valueOr:
      warn "Unable to chunk aggregate proof", error_msg = error
      completed("failed", "other")
      return
    signedHeader = pq.SignedAggregateHeader(
      message: pq.AggregateHeader(
        aggregator_index: validator_index.uint64,
        aggregate: aggregate.attestation,
        proof_chunks_root: proofChunksRoot))
    signedHeader.signature = (await validator.getPqAggregateHeaderSignature(
        node.dag.forkAtEpoch(slot.epoch), node.dag.genesis_validators_root,
        signedHeader.message)).valueOr:
      warn "Unable to sign aggregate header",
        validator = shortLog(validator), error_msg = error
      completed("failed", "other")
      return
  else:
    msg = pq.SignedAggregateAndProof(
      message: pq.AggregateAndProof(
        aggregator_index: validator_index.uint64,
        aggregate: aggregate.attestation,
        proof: AttestationProof.init(aggregate.proof)))
    msg.signature = (await validator.getPqAggregateAndProofSignature(
        node.dag.forkAtEpoch(slot.epoch), node.dag.genesis_validators_root,
        msg.message)).valueOr:
      warn "Unable to sign aggregate",
        validator = shortLog(validator), error_msg = error
      completed("failed", "other")
      return

  # https://github.com/ethereum/consensus-specs/blob/66f143ec87da07452e3059b0954584014043125e/specs/_features/pq/validator.md#broadcast-aggregate
  let due = node.beaconClock.fromNow(
    slot.aggregate_deadline_pq(node.dag.timeParams, position))
  if due.inFuture:
    await sleepAsync(due.offset)
  if not node.pqAttestationPool[].should_broadcast_aggregate(
      aggregate.attestation):
    debug "Aggregate not sent, a received one has its attesters",
      slot, committee_index, position, validator = shortLog(validator)
    completed("suppressed", "already_covered")
    return

  validator.doppelgangerActivity(slot.epoch)

  # Logged in the router
  let publication =
    if pqTel():
      PqAggregatePublication(
        duty: duty, operation: aggregate.origin.operation,
        committeeMembers: signatures.committee)
    else:
      nil
  if woof:
    discard await node.router.routePqWoofAggregate(
      signedHeader, aggregate.proof, publication)
  else:
    discard await node.router.routePqSignedAggregateAndProof(msg, publication)
  if not publication.isNil:
    if publication.accepted:
      completed(
        "published", publishedReason(publication.recipients),
        publication.publication, publication.invoked)
    elif publication.publication.len > 0:
      completed("failed", "other", publication = publication.publication)
    else:
      # Turned down by the validation of this node before it was sent
      completed("failed", "invalid")

proc makePqAggregateForRemote(
    node: BeaconNode, slot: Slot, committee_index: CommitteeIndex) {.
    async: (raises: [CancelledError]).} =
  let data = node.pqAttestationPool[].bestAttestationData(
      slot, committee_index).valueOr:
    return
  discard await node.pqAttestationPool.getAggregate(data, committee_index)

proc makePqAggregatesForRemote(node: BeaconNode, slot: Slot) {.
    async: (raises: [CancelledError]).} =
  ## When the first aggregator of a committee of ``slot`` stops collecting
  ## attestations, prove the aggregates of the committees that validator
  ## clients aggregate for: the place of an aggregator of theirs among those
  ## of its committee is not known here. A validator client asks for its
  ## aggregate by attestation data root, signs it and sends it back to be
  ## broadcast.
  let aggregateCutoff = node.beaconClock.fromNow(
    slot.aggregation_cutoff_pq(node.dag.timeParams, 0))
  if aggregateCutoff.inFuture:
    await sleepAsync(aggregateCutoff.offset)
  for committee_index in
      node.pqAttestationPool[].remoteAggregatorCommittees(slot):
    asyncSpawn node.makePqAggregateForRemote(slot, committee_index)

proc registerPqRemoteAggregator*(
    node: BeaconNode, slot: Slot, committee_index: CommitteeIndex) =
  ## An aggregator of a validator client has no key here to sign with, but its
  ## aggregate is proved by this node.
  if node.pqAttestationPool[].registerRemoteAggregator(slot, committee_index):
    asyncSpawn node.makePqAggregatesForRemote(slot)

proc sendPqAggregateOfValidatorClient*(
    node: BeaconNode, msg: pq.SignedAggregateAndProof
): Future[SendResult] {.async: (raises: [CancelledError]).} =
  ## Broadcast the aggregate that a validator client signed, when it is the
  ## turn of its aggregator among those of the committee: a validator client
  ## is not told that turn, and sends the aggregate when the first one is due.
  ## An aggregate whose attesters are all in one that was received is not
  ## broadcast.
  ##
  ## https://github.com/ethereum/consensus-specs/blob/66f143ec87da07452e3059b0954584014043125e/specs/_features/pq/validator.md#broadcast-aggregate
  template aggregate: untyped = msg.message.aggregate
  if node.network.woofEnabled:
    # EIP-8529 replaces the `SignedAggregateAndProof` with a header that the
    # aggregator signs; one signed by a validator client cannot be turned
    # into it
    warn "Aggregate of a validator client not sent: PQ aggregates go over " &
      "Waggle (--pq-woof), which validator clients do not support yet",
      aggregator_index = msg.message.aggregator_index
    return err(cstring"PQ aggregates of validator clients are not supported with WOOF")
  let
    slot = aggregate.data.slot
    position = block:
      var res = Opt.none(uint64)
      let committee_index = get_committee_index_one(aggregate.committee_bits)
      if committee_index.isSome:
        withState(node.dag.headState):
          when consensusFork == ConsensusFork.Pq:
            let aggregators = get_aggregation_committee(
              forkyState.data, slot, committee_index.get)
            if aggregators.isSome:
              for i, aggregator in aggregators.get:
                if aggregator == msg.message.aggregator_index:
                  res = Opt.some i.uint64
                  break
      res
  if position.isSome:
    let due = node.beaconClock.fromNow(
      slot.aggregate_deadline_pq(node.dag.timeParams, position.get))
    if due.inFuture:
      await sleepAsync(due.offset)
    if not node.pqAttestationPool[].should_broadcast_aggregate(aggregate):
      debug "Aggregate not sent, a received one has its attesters",
        slot, position = position.get,
        aggregator_index = msg.message.aggregator_index
      return ok()
  # An aggregate of no aggregator is for the validation to turn down
  await node.router.routePqSignedAggregateAndProof(msg)

proc sendPqAggregatedAttestations(
    node: BeaconNode, shufflingRef: ShufflingRef, slot: Slot) =
  ## https://github.com/ethereum/consensus-specs/blob/66f143ec87da07452e3059b0954584014043125e/specs/_features/pq/validator.md#aggregation-selection
  ## Each local aggregator of a committee takes its turn. Those of one
  ## committee share a proof as long as no attestations come in between their
  ## turns, and the later ones then find their aggregate already broadcast.
  withState(node.dag.headState):
    when consensusFork == ConsensusFork.Pq:
      let committees_per_slot = get_committee_count_per_slot(shufflingRef)
      for committee_index in get_committee_indices(committees_per_slot):
        let aggregators = get_aggregation_committee(
            forkyState.data, slot, committee_index).valueOr:
          continue
        for position, aggregator in aggregators:
          let
            validator_index = ValidatorIndex.init(aggregator).valueOr:
              continue
            validator =
              node.getValidatorForDuties(validator_index, slot).valueOr:
                continue
          if pqTel():
            # For a duty that was not seen when those of the slot were
            # registered
            recordPqCommitteeDutyScheduled(
              pqCommitteeDuty(slot, committee_index, validator_index), slot,
              node.unixNanos(slot.aggregation_cutoff_pq(
                node.dag.timeParams, position.uint64)),
              node.unixNanos(slot.aggregate_deadline_pq(
                node.dag.timeParams, position.uint64)),
              position.uint64, committee_index,
              get_beacon_committee_len(
                shufflingRef, slot, committee_index).int,
              committees_per_slot.int)
          asyncSpawn signAndSendPqAggregate(
            node, validator, validator_index, slot, committee_index,
            position.uint64)

proc sendAggregatedAttestations(
    node: BeaconNode, head: BlockRef, slot: Slot) =
  # Aggregated attestations must be sent by members of the beacon committees for
  # the given slot, for which `is_aggregator` returns `true`.

  let
    shufflingRef = node.dag.getShufflingRef(head, slot.epoch, false).valueOr:
      warn "Cannot construct EpochRef for head, report bug",
        head = shortLog(head), slot
      return
    committees_per_slot = get_committee_count_per_slot(shufflingRef)

  if shufflingRef.isPq:
    node.sendPqAggregatedAttestations(shufflingRef, slot)
    return

  for committee_index in get_committee_indices(committees_per_slot):
    for _, validator_index in
        get_beacon_committee(shufflingRef, slot, committee_index):
      let validator = node.getValidatorForDuties(validator_index, slot).valueOr:
        continue
      asyncSpawn signAndSendAggregate(node, validator, shufflingRef, slot,
                                      committee_index)

proc updateValidatorMetrics*(node: BeaconNode) =
  # Technically, this only needs to be done on epoch transitions and if there's
  # a reorg that spans an epoch transition, but it's easier to implement this
  # way for now.

  # We'll limit labelled metrics to the first 64, so that we don't overload
  # Prometheus.

  var total: Gwei
  var i = 0
  for _, v in node.attachedValidators[].validators:
    let balance =
      if v.index.isNone():
        0.Gwei
      elif v.index.get().uint64 >=
          node.dag.headState.balances.lenu64:
        debug "Cannot get validator balance, index out of bounds",
          pubkey = shortLog(v.pubkey), index = v.index.get(),
          balances = node.dag.headState.balances.len,
          stateRoot = node.dag.headState.root
        0.Gwei
      else:
        node.dag.headState.balances[v.index.get()]

    if i < 64:
      attached_validator_balance.set(
        balance.toGaugeValue, labelValues = [shortLog(v.pubkey)])

    inc i
    total += balance

  node.attachedValidatorBalanceTotal = total
  attached_validator_balance_total.set(total.toGaugeValue)

from std/times import epochTime

proc getValidatorRegistration(
    node: BeaconNode, validator: AttachedValidator, epoch: Epoch):
    Future[Result[SignedValidatorRegistrationV1, string]] {.async: (raises: [CancelledError]).} =
  if validator.index.isNone:
    # The validator index will be missing when the validator was not
    # activated for duties yet. We can safely skip the registration then.
    return err("Validator not yet activated")

  let
    feeRecipient = node.getFeeRecipient(validator.pubkey, validator.index, epoch)
    gasLimit = node.getGasLimit(validator.pubkey)

  var validatorRegistration = SignedValidatorRegistrationV1(
    message: ValidatorRegistrationV1(
      fee_recipient: feeRecipient,
      gas_limit: gasLimit,
      timestamp: epochTime().uint64,
      pubkey: validator.pubkey,
    )
  )

  debug "getValidatorRegistration: registering", validatorRegistration

  validatorRegistration.signature =
    ?await validator.getBuilderSignature(
      node.dag.cfg.GENESIS_FORK_VERSION, validatorRegistration.message
    )

  ok validatorRegistration

proc isConsistent(
    node: BeaconNode,
    validatorRegistration: SignedValidatorRegistrationV1,
    validator: AttachedValidator,
    epoch: Epoch): bool =
  validatorRegistration.message.fee_recipient ==
    node.getFeeRecipient(validator.pubkey, validator.index, epoch) and
  validatorRegistration.message.gas_limit ==
    node.getGasLimit(validator.pubkey)

proc registerValidatorsPerBuilder(
    node: BeaconNode, payloadBuilderAddress: string, epoch: Epoch,
    attachedValidatorPubkeys: seq[ValidatorPubKey]) {.async: (raises: [CancelledError]).} =
  const
    HttpOk = 200
    BUILDER_VALIDATOR_REGISTRATION_DELAY_TOLERANCE = 6.seconds

  let payloadBuilderClient =
    block:
      let
        flags = {RestClientFlag.CommaSeparatedArray,
                 RestClientFlag.ResolveAlways}
        socketFlags = {SocketFlags.TcpNoDelay}
      RestClientRef.new(payloadBuilderAddress, flags = flags,
                        socketFlags = socketFlags).valueOr:
        debug "Unable to initialize payload builder client while registering validators",
          payloadBuilderAddress, epoch, reason = error
        return

  if payloadBuilderClient.isNil:
    debug "registerValidatorsPerBuilder: got nil payload builder REST client reference",
      payloadBuilderAddress, epoch
    return

  const emptyNestedSeq = @[newSeq[SignedValidatorRegistrationV1](0)]
  # https://github.com/ethereum/builder-specs/blob/v0.4.0/specs/bellatrix/validator.md#validator-registration
  # Seed with single empty inner list to avoid special cases
  var validatorRegistrations = emptyNestedSeq

  # Some relay networks disallow large request bodies, so split requests
  template addValidatorRegistration(
      validatorRegistration: SignedValidatorRegistrationV1) =
    const registrationValidatorChunkSize = 500

    if validatorRegistrations[^1].len < registrationValidatorChunkSize:
      validatorRegistrations[^1].add validatorRegistration
    else:
      validatorRegistrations.add @[validatorRegistration]

  # First, check for VC-added keys; cheaper because provided pre-signed
  # See issue #5599: currently VC have no way to provide BN with per-validator
  #   builders per the specs, so we have to resort to use the BN fallback
  #   default (--payload-builder-url value, obtained by calling
  #   getPayloadBuilderAddress)
  var nonExitedVcPubkeys: HashSet[ValidatorPubKey]
  if  node.externalBuilderRegistrations.len > 0 and
      node.config.getPayloadBuilderAddress == Opt.some(payloadBuilderAddress):
    withState(node.dag.headState):
      when consensusFork != ConsensusFork.Pq:  # No external builders in PQ
        let currentEpoch = node.currentSlot().epoch
        for i in 0 ..< forkyState.data.validators.len:
          # https://github.com/ethereum/beacon-APIs/blob/v2.4.0/apis/validator/register_validator.yaml
          # "Note that only registrations for active or pending validators
          # must be sent to the builder network. Registrations for unknown or
          # exited validators must be filtered out and not sent to the builder
          # network."
          if forkyState.data.validators.item(i).exit_epoch > currentEpoch:
            let pubkey = forkyState.data.validators.item(i).pubkey
            node.externalBuilderRegistrations.withValue(
                pubkey, signedValidatorRegistration):
              nonExitedVcPubkeys.incl(
                signedValidatorRegistration[].message.pubkey)
              addValidatorRegistration signedValidatorRegistration[]

  for key in attachedValidatorPubkeys:
    # Already included from VC
    if key in nonExitedVcPubkeys:
      warn "registerValidators: same validator registered by beacon node and validator client",
        pubkey = shortLog(key)
      continue

    # Time passed during awaits; REST keymanager API might have removed it
    if key notin node.attachedValidators[].validators:
      continue

    let validator =
      try:
        node.attachedValidators[].validators[key]
      except KeyError:
        raiseAssert "just checked"

    if validator.index.isNone:
      continue

    # https://github.com/ethereum/builder-specs/blob/v0.4.0/specs/bellatrix/builder.md#is_eligible_for_registration
    # Validators should be active or pending
    withState(node.dag.headState):
      if  distinctBase(validator.index.get) >=
          forkyState.data.validators.lenu64:
        continue

      if node.currentSlot().epoch >=
          forkyState.data.validators.item(validator.index.get).exit_epoch:
        continue

    if validator.externalBuilderRegistration.isSome:
      addValidatorRegistration validator.externalBuilderRegistration.get
    else:
      let validatorRegistration =
          (await node.getValidatorRegistration(validator, epoch)).valueOr:
        error "registerValidators: validatorRegistration failed", reason = error
        continue

      # Time passed during await; REST keymanager API might change / remove it
      node.attachedValidators[].validators.withValue(key, validator):
        if not node.isConsistent(validatorRegistration, validator[], epoch):
          continue
        validator[].externalBuilderRegistration.ok validatorRegistration
        addValidatorRegistration validatorRegistration
      do:
        continue

  if validatorRegistrations == emptyNestedSeq:
    return

  # TODO if there are too many chunks, could trigger DoS protections, so
  # might randomize order to accumulate cumulative coverage
  for chunkIdx in 0 ..< validatorRegistrations.len:
    let registerValidatorResult =
      try:
        awaitWithTimeout(
            payloadBuilderClient.registerValidator(
              validatorRegistrations[chunkIdx]),
            BUILDER_VALIDATOR_REGISTRATION_DELAY_TOLERANCE):
          error "Timeout when registering validator with builder"
          continue  # Try next batch regardless
      except RestError as exc:
        warn "Error when registering validator(s) with builder", err = exc.msg
        continue

    if HttpOk != registerValidatorResult.status:
      warn "registerValidators: Couldn't register validator with MEV builder",
        registerValidatorResult

proc registerValidators*(node: BeaconNode, epoch: Epoch) {.async: (raises: [CancelledError]).} =
  if not node.config.payloadBuilderEnable: return

  var builderKeys: Table[string, seq[ValidatorPubKey]]

  # Ensure VC validators are still registered if we have no attached validators
  let externalPayloadBuilderAddress = node.config.getPayloadBuilderAddress
  if externalPayloadBuilderAddress.isSome:
    builderKeys[externalPayloadBuilderAddress.value] = newSeq[ValidatorPubKey](0)

  for pubkey in node.attachedValidators[].validators.keys:
    let payloadBuilderAddress = node.getPayloadBuilderAddress(pubkey).valueOr:
      continue

    builderKeys.mgetOrPut(
      payloadBuilderAddress, default(seq[ValidatorPubKey])).add pubkey

  for payloadBuilderAddress, keys in builderKeys:
    await node.registerValidatorsPerBuilder(payloadBuilderAddress, epoch, keys)

proc updateValidators(
    node: BeaconNode, validators: openArray[Validator]) =
  # Since validator indicies are stable, we only check the "updated" range -
  # checking all validators would significantly slow down this loop when there
  # are many inactive keys
  for i in node.dutyValidatorCount..validators.high:
    let
      v = node.attachedValidators[].getValidator(validators[i].pubkey).valueOr:
        continue
    node.attachedValidators[].setValidatorIndex(v, ValidatorIndex(i))

  node.dutyValidatorCount = validators.len

  for validator in node.attachedValidators[]:
    # Check if any validators have been activated
    if validator.needsUpdate and validator.index.isSome():
      # Activation epoch can change after index is assigned..
      let index = validator.index.get()
      if index < validators.lenu64:
        node.attachedValidators[].updateValidator(
          validator,
          Opt.some(ValidatorAndIndex(
            index: index, validator: validators[int index]
          ))
        )

proc updatePqValidators(node: BeaconNode, state: pq.BeaconState) =
  ## `updateValidators` for PQ validators, which are found by XMSS key.
  if state.validators.len > node.dutyValidatorCount:
    var byXmssKey: Table[XMSSPubkey, AttachedValidator]
    for validator in node.attachedValidators[].validators.values:
      validator.xmssPubkey.isErrOr:
        byXmssKey[value] = validator
    for i in node.dutyValidatorCount ..< state.validators.len:
      byXmssKey.withValue(state.validators.item(i).pubkey, attached):
        node.attachedValidators[].setValidatorIndex(
          attached[], ValidatorIndex(i))
    node.dutyValidatorCount = state.validators.len

  for validator in node.attachedValidators[]:
    if validator.needsUpdate and validator.index.isSome():
      let index = validator.index.get()
      if index < state.validators.lenu64:
        validator.activationEpoch =
          state.validators.item(index).activation_epoch
        validator.updated = true

proc handleFallbackAttestations(node: BeaconNode, lastSlot, slot: Slot) =
  # Neither block proposal nor sync committee duties can be done in this
  # situation.
  let attestationHead = node.lastValidAttestedBlock.valueOr:
    return

  if attestationHead.slot + SLOTS_PER_EPOCH < slot:
    return

  sendAttestations(node, attestationHead.blck, slot)

proc preparePqLeavesAhead(node: BeaconNode, slot: Slot) =
  ## Once per epoch, see that the XMSS bottom trees of the leaves signed at
  ## `PQ_PREPARE_AHEAD_EPOCHS` from ``slot`` are built or being built, in the
  ## background. The leaves of slots cross into their next tree every 8192
  ## slots, first at slot 4096, for all keys at once.
  if not slot.is_epoch or
      node.dag.cfg.consensusForkAtEpoch(slot.epoch) != ConsensusFork.Pq:
    return
  node.attachedValidators.preparePqLeavesAhead(slot)

proc handleValidatorDuties*(node: BeaconNode, lastSlot, slot: Slot) {.async: (raises: [CancelledError]).} =
  ## Perform validator duties - create blocks, vote and aggregate existing votes
  if node.attachedValidators[].count == 0:
    # Nothing to do because we have no validator attached
    return

  # The dag head might be updated by sync while we're working due to the
  # await calls, thus we use a local variable to keep the logic straight here
  var head = node.dag.head
  if not node.isSynced(head):
    info "Beacon node not in sync; skipping validator duties for now",
      slot, headSlot = head.slot

    # Rewards will be growing though, as we sync..
    updateValidatorMetrics(node)

    return

  elif not head.executionValid:
    info "Execution client not in sync; skipping validator duties for now",
      slot, headSlot = head.slot

    handleFallbackAttestations(node, lastSlot, slot)

    # Rewards will be growing though, as we sync..
    updateValidatorMetrics(node)

    return
  else:
    discard # keep going

  node.lastValidAttestedBlock = Opt.some head.atSlot()

  withState(node.dag.headState):
    when consensusFork == ConsensusFork.Pq:
      node.updatePqValidators(forkyState.data)
    else:
      node.updateValidators(forkyState.data.validators.asSeq())

  let newHead = await handleProposal(
    node, head,
    node.attestationPool[].forkChoice.should_build_on_full(
      node.dag, head, node.dag.headPayloadFull, slot), slot)
  head = newHead

  # The latest point in time when we'll be sending out attestations
  var pqSendAt: Moment
  let
    consensusFork = node.dag.cfg.consensusForkAtEpoch(slot.epoch)
    attestationCutoff = node.beaconClock.fromNow(
      slot.attestation_deadline(node.dag.timeParams, consensusFork))
  if attestationCutoff.inFuture:
    debug "Waiting to send attestations",
      head = shortLog(head),
      attestationCutoff = shortLog(attestationCutoff.offset)

    # Wait either for the block or the attestation cutoff time to arrive
    if await node.consensusManager[].expectBlock(slot)
        .withTimeout(attestationCutoff.offset):
      if consensusFork == ConsensusFork.Pq:
        # An XMSS signature takes a tenth of a second of a thread, and those
        # of the attesters of a slot are queued for the few threads there
        # are: they are made while the block reaches the peers, of the head
        # as it is now, and broadcast after that wait.
        let delay = afterBlockDelay(node.beaconClock, slot, consensusFork)
        debug "Got block, signing attestations to send",
          head = shortLog(node.dag.head), slot,
          afterBlockCutoff = shortLog(delay)
        pqSendAt = Moment.now() + delay
      else:
        await waitAfterBlockCutoff(
          node.beaconClock, slot, consensusFork, Opt.some(head))

    # Time passed - we might need to select a new head in that case
    node.consensusManager[].updateHead(slot)
    head = node.dag.head

  doAssert(
    node.dag.timeParams.attestationSlotOffset ==
    node.dag.timeParams.syncCommitteeMessageSlotOffset)

  sendAttestations(node, head, slot, pqSendAt)
  if consensusFork == ConsensusFork.Pq and head.slot == slot and
      node.consensusManager.checkNextProposer(slot).isSome:
    # A validator of this node proposes in the next slot, on the block that
    # just came in. Its block carries attestations of the slots before this
    # one, which are all in: their proofs are merged from here on, while the
    # prover is not busy with the aggregates of this slot yet.
    asyncSpawn node.preparePqProposal(
      slot + 1, node.consensusManager.checkNextProposer(slot).get[0])
  if consensusFork.hasSyncCommittees:
    sendSyncCommitteeMessages(node, head, slot)
  asyncSpawn node.sendPayloadAttestations(head, slot)

  updateValidatorMetrics(node) # the important stuff is done, update the vanity numbers

  # https://github.com/ethereum/consensus-specs/blob/v1.5.0-beta.2/specs/phase0/validator.md#broadcast-aggregate
  # https://github.com/ethereum/consensus-specs/blob/v1.5.0-alpha.10/specs/altair/validator.md#broadcast-sync-committee-contribution
  # Wait 2 / 3 of the slot time to allow messages to propagate, then collect
  # the result in aggregates
  doAssert(
    node.dag.timeParams.aggregateSlotOffset ==
    node.dag.timeParams.syncContributionSlotOffset, "Timing change?")
  let aggregateCutoff = node.beaconClock.fromNow(
    if consensusFork == ConsensusFork.Pq:
      # Each aggregator of PQ waits from here for its own turn
      slot.aggregation_cutoff_pq(node.dag.timeParams, 0)
    else:
      slot.aggregate_deadline(node.dag.timeParams, consensusFork))
  if aggregateCutoff.inFuture:
    debug "Waiting to send aggregate attestations",
      aggregateCutoff = shortLog(aggregateCutoff.offset)
    await sleepAsync(aggregateCutoff.offset)

  sendAggregatedAttestations(node, head, slot)
  if consensusFork.hasSyncCommittees:
    sendSyncCommitteeContributions(node, head, slot)

  await node.sendProposerPreferences(head, slot)

  node.preparePqLeavesAhead(slot)

proc registerPTCDuties(node: BeaconNode, epoch: Epoch) =
  if epoch < node.dag.cfg.GLOAS_FORK_EPOCH:
    return

  let validatorIndices = block:
    var res: HashSet[ValidatorIndex]
    for idx in node.attachedValidators[].indices():
      res.incl(idx)
    res

  let shufflingRef = node.dag.getShufflingRef(
    node.dag.head, epoch, false).valueOr:
      warn "cannot construct ShufflingRef for PTC duties", epoch
      return

  withState(node.dag.headState):
    when consensusFork >= ConsensusFork.Gloas:
      for slot in epoch.slots():
        for validator_index in get_ptc(
            forkyState.data, shufflingRef, slot):
          if validator_index in validatorIndices:
            node.consensusManager[].actionTracker.registerPTCDuty(
              slot, validator_index)

            debug "PTC duty registered",
              slot = slot,
              epoch = epoch

proc registerPqDuties(
    node: BeaconNode, shufflingRef: ShufflingRef, slot: Slot) =
  ## Aggregators are known from the state's aggregation committee window
  ## instead of a slot signature.
  let committees_per_slot = get_committee_count_per_slot(shufflingRef)
  withState(node.dag.headState):
    when consensusFork == ConsensusFork.Pq:
      for committee_index in get_committee_indices(committees_per_slot):
        let subnet_id = compute_subnet_for_attestation_pq(
          committees_per_slot, slot, committee_index)
        let committee =
          get_beacon_committee(shufflingRef, slot, committee_index)
        for _, validator_index in committee:
          if node.getValidator(validator_index).isNone:
            continue
          node.consensusManager[].actionTracker.registerDuty(
            slot, subnet_id, validator_index,
            is_aggregator(
              forkyState.data, slot, committee_index, validator_index))
        if pqTel():
          let aggregators = get_aggregation_committee(
            forkyState.data, slot, committee_index).valueOr:
              continue
          for position, aggregator in aggregators:
            let validator_index = ValidatorIndex.init(aggregator).valueOr:
              continue
            if node.getValidator(validator_index).isNone:
              continue
            recordPqCommitteeDutyScheduled(
              pqCommitteeDuty(slot, committee_index, validator_index),
              node.currentSlot(),
              node.unixNanos(slot.aggregation_cutoff_pq(
                node.dag.timeParams, position.uint64)),
              node.unixNanos(slot.aggregate_deadline_pq(
                node.dag.timeParams, position.uint64)),
              position.uint64, committee_index, committee.len,
              committees_per_slot.int)

proc registerDuties*(node: BeaconNode, wallSlot: Slot) {.async: (raises: [CancelledError]).} =
  ## Register upcoming duties of attached validators with the duty tracker

  if node.attachedValidators[].count() == 0 or
      not node.isSynced(node.dag.head) or not node.dag.head.executionValid:
    # Nothing to do because we have no validator attached
    return

  let
    genesis_validators_root = node.dag.genesis_validators_root
    head = node.dag.head

  # Getting the slot signature is expensive but cached - in "normal" cases we'll
  # be getting the duties one slot at a time
  for slot in wallSlot ..< wallSlot + SUBNET_SUBSCRIPTION_LEAD_TIME_SLOTS:
    let
      shufflingRef = node.dag.getShufflingRef(head, slot.epoch, false).valueOr:
        warn "Cannot construct EpochRef for duties - report bug",
          head = shortLog(head), slot
        return
    let
      fork = node.dag.forkAtEpoch(slot.epoch)
      committees_per_slot = get_committee_count_per_slot(shufflingRef)

    if shufflingRef.isPq:
      node.registerPqDuties(shufflingRef, slot)
      continue

    for committee_index in get_committee_indices(committees_per_slot):
      let committee = get_beacon_committee(shufflingRef, slot, committee_index)

      for index_in_committee, validator_index in committee:
        let
          validator = node.getValidator(validator_index).valueOr:
            continue

          subnet_id = compute_subnet_for_attestation(
            committees_per_slot, slot, committee_index)
          slotSigRes = await validator.getSlotSignature(
            fork, genesis_validators_root, slot)
        if slotSigRes.isErr():
          error "Unable to create slot signature",
                validator = shortLog(validator),
                error_msg = slotSigRes.error()
          continue
        let isAggregator = is_aggregator(committee.lenu64, slotSigRes.get())

        node.consensusManager[].actionTracker.registerDuty(
          slot, subnet_id, validator_index, isAggregator)

  if wallSlot == wallSlot.epoch.start_slot():
    node.registerPTCDuties(wallSlot.epoch + 1)
