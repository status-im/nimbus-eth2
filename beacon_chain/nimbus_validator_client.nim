# beacon_chain
# Copyright (c) 2020-2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [].}

import
  stew/io2, presto, metrics, metrics/chronos_httpserver,
  ./rpc/rest_key_management_api,
  ./validator_client/[
    common, fallback_service, duties_service, fork_service, block_service,
    doppelganger_service, attestation_service, sync_committee_service,
    payload_attestation_service],
  ./buildinfo

const
  PREGENESIS_EPOCHS_COUNT = 1

declareGauge validator_client_node_counts,
  "Number of connected beacon nodes and their status",
  labels = ["status"]

proc initGenesis(
    vc: ValidatorClientRef
): Future[(seq[BeaconNodeServerRef], RestGenesis)] {.
     async: (raises: [CancelledError]).} =
  info "Initializing genesis", nodes_count = len(vc.beaconNodes)
  var nodes = vc.beaconNodes
  while true:
    var pendingRequests: seq[Future[RestResponse[GetGenesisResponse]]]
    let offlineNodes = vc.offlineNodes()
    if len(offlineNodes) == 0:
      let sleepDuration = 2.seconds
      info "Could not resolve beacon nodes, repeating",
           sleep_time = sleepDuration
      await sleepAsync(sleepDuration)
      for node in vc.nonameNodes():
        let status = checkName(node)
        node.updateStatus(status, ApiNodeFailure())
        if status == RestBeaconNodeStatus.Noname:
          warn "Cannot initialize beacon node", node = node, status = status
      continue

    for node in offlineNodes:
      debug "Requesting genesis information", node = node
      pendingRequests.add(node.client.getGenesis())

    try:
      await allFutures(pendingRequests)
    except CancelledError as exc:
      var pending: seq[Future[void]]
      debug "Genesis information request was interrupted"
      for future in pendingRequests:
        if not(future.finished()):
          pending.add(future.cancelAndWait())
      await noCancel allFutures(pending)
      raise exc

    let (errorNodes, genesisList) =
      block:
        var gres: seq[(BeaconNodeServerRef, RestGenesis)]
        var bres: seq[BeaconNodeServerRef]
        for i, fut in pendingRequests:
          if fut.completed():
            let resp = fut.value
            if resp.status == 200:
              debug "Received genesis information", endpoint = nodes[i],
                    genesis_time = resp.data.data.genesis_time,
                    genesis_fork_version = resp.data.data.genesis_fork_version,
                    genesis_root = resp.data.data.genesis_validators_root
              gres.add((nodes[i], resp.data.data))
            else:
              debug "Received unexpected response code", endpoint = nodes[i],
                    response_code = resp.status
              bres.add(nodes[i])
          elif fut.failed():
            let error = fut.error
            debug "Could not obtain genesis information from beacon node",
                  endpoint = nodes[i], error_name = error.name,
                  reason = error.msg
            bres.add(nodes[i])
          else:
            debug "Interrupted while requesting information from beacon node",
                  endpoint = nodes[i]
            bres.add(nodes[i])
        (bres, gres)

    if len(genesisList) == 0:
      let sleepDuration = 2.seconds
      info "Could not obtain network genesis information from nodes, repeating",
           sleep_time = sleepDuration
      await sleepAsync(sleepDuration)
      nodes = errorNodes
    else:
      # Boyer-Moore majority vote algorithm
      var melem: RestGenesis
      var counter = 0
      for (_, item) in genesisList:
        if counter == 0:
          melem = item
          inc(counter)
        else:
          if melem == item:
            inc(counter)
          else:
            dec(counter)
      var mnodes: seq[BeaconNodeServerRef]
      for (node, item) in genesisList:
        if item == melem:
          mnodes.add node
      return (mnodes, melem)

proc initTimeConfig(
    nodes: seq[BeaconNodeServerRef]
): Future[Opt[TimeParams]] {.async: (raises: [CancelledError]).} =
  var pendingRequests: seq[Future[RestResponse[GetSpecVCResponse]]]
  for node in nodes:
    debug "Requesting time configuration parameters", node = node
    pendingRequests.add(node.client.getSpecVC())

  try:
    await allFutures(pendingRequests)
  except CancelledError as exc:
    var pending: seq[Future[void]]
    debug "time configuration parameters request was interrupted"
    for future in pendingRequests:
      if not(future.finished()):
        pending.add(future.cancelAndWait())
    await noCancel allFutures(pending)
    raise exc

  var
    res: Opt[TimeParams]
    didEncounterDisagreement = false
  for i, fut in pendingRequests:
    if fut.completed():
      let resp = fut.value
      if resp.status == 200:
        if checkConfig(resp.data.data):
          let timeParams = resp.data.data.getTimeParams()
          if timeParams.isSome:
            debug "Received time configuration parameters", endpoint = nodes[i],
                  slot_duration_ms = timeParams.get.SLOT_DURATION.milliseconds
            if res.isNone:
              res = timeParams
            elif timeParams.get == res.get:
              discard  # Duplicate
            else:
              warn "Received incompatible time configuration parameters",
                    endpoint = nodes[i],
                    slot_duration_ms =
                      timeParams.get.SLOT_DURATION.milliseconds,
                    expected_slot_duration_ms =
                      res.get.SLOT_DURATION.milliseconds
              didEncounterDisagreement = true
          else:
            debug "Received invalid time configuration parameters",
                  endpoint = nodes[i], config = resp.data.data
        else:
          debug "Received incompatible time configuration parameters",
                endpoint = nodes[i], config = resp.data.data
      else:
        debug "Received unexpected time configuration parameters response code",
              endpoint = nodes[i], response_code = resp.status
    elif fut.failed():
      let error = fut.error
      debug "Could not obtain time configuration parameters from beacon node",
            endpoint = nodes[i], error_name = error.name,
            reason = error.msg
    else:
      debug "Interrupted while requesting time configuration from beacon node",
            endpoint = nodes[i]

  if didEncounterDisagreement:
    res.reset()
  res

proc addValidatorsFromWeb3Signer(
    vc: ValidatorClientRef,
    web3signerUrl: Web3SignerUrl
) {.async: (raises: [CancelledError]).} =
  let res = await queryValidatorsSource(web3signerUrl)
  if res.isOk():
    let dynamicKeystores = res.get()
    for keystore in dynamicKeystores:
      vc.addValidator(keystore)

proc initValidators(
    vc: ValidatorClientRef
): Future[bool] {.async: (raises: [CancelledError]).} =
  info "Loading validators", validatorsDir = vc.config.validatorsDir()
  for keystore in listLoadableKeystores(vc.config, vc.keystoreCache):
    vc.addValidator(keystore)

  let web3signerValidatorsFuts = mapIt(
    vc.config.web3SignerUrls,
    vc.addValidatorsFromWeb3Signer(it))

  # We use `allFutures` because all failures are already reported as
  # user-visible warnings in `queryValidatorsSource`.
  # We don't consider them fatal because the Web3Signer may be experiencing
  # a temporary hiccup that will be resolved later.
  await allFutures(web3signerValidatorsFuts)

  true

proc initClock(
    vc: ValidatorClientRef
): Future[BeaconClock] {.
   async: (raises: [CancelledError, ValidatorClientError]).} =
  # This procedure performs initialization of BeaconClock using current genesis
  # information. It also performs waiting for genesis.
  let
    res = BeaconClock.init(
        vc.timeParams, vc.beaconGenesis.genesis_time).valueOr:
      raise (ref ValidatorClientError)(
        msg: "Invalid genesis time: " & $vc.beaconGenesis.genesis_time &
             "; slot_duration_ms=" & $vc.timeParams.SLOT_DURATION.milliseconds)
    currentSlot = res.currentSlot()
    currentEpoch = currentSlot.epoch()
    genesisTime = res.fromNow(Slot(0))

  if genesisTime.inFuture:
    info "Initializing beacon clock",
         genesis_time = vc.beaconGenesis.genesis_time,
         current_slot = "<n/a>", current_epoch = "<n/a>",
         time_to_genesis = genesisTime.offset,
         slot_duration_ms = vc.timeParams.SLOT_DURATION.milliseconds
  else:
    info "Initializing beacon clock",
         genesis_time = vc.beaconGenesis.genesis_time,
         current_slot = currentSlot, current_epoch = currentEpoch,
         slot_duration_ms = vc.timeParams.SLOT_DURATION.milliseconds
  res

proc shutdownSlashingProtection(vc: ValidatorClientRef) =
  info "Closing slashing protection", path = vc.config.validatorsDir()
  vc.attachedValidators[].slashingProtection.close()

proc runVCSlotLoop(
    vc: ValidatorClientRef) {.async: (raises: [CancelledError]).} =
  var
    startTime = vc.beaconClock.now()
    curSlot = startTime.slotOrZero(vc.timeParams)
    nextSlot = curSlot + 1 # No earlier than GENESIS_SLOT + 1
    timeToNextSlot = nextSlot.start_beacon_time(vc.timeParams) - startTime

  info "Scheduling first slot action",
       start_time = shortLog(startTime),
       current_slot = shortLog(curSlot),
       next_slot = shortLog(nextSlot),
       time_to_next_slot = shortLog(timeToNextSlot)

  var currentSlot = Opt.some(curSlot)

  while true:
    currentSlot = await vc.checkedWaitForNextSlot(currentSlot, ZeroTimeDiff,
                                                  true)
    if currentSlot.isNone():
      ## Fatal log line should be printed by checkedWaitForNextSlot().
      return

    let
      wallTime = vc.beaconClock.now()
      wallSlot = currentSlot.get()
      delay = wallTime - wallSlot.start_beacon_time(vc.timeParams)

    if checkIfShouldStopAtEpoch(wallSlot, vc.config.stopAtEpoch):
      return

    vc.processingDelay = Opt.some(nanoseconds(delay.nanoseconds))

    let
      counts = vc.getNodeCounts()
      # Good nodes are nodes which can be used for ALL the requests.
      goodNodes = counts.data[int(RestBeaconNodeStatus.Synced)]
      # Viable nodes are nodes which can be used only SOME of the requests.
      viableNodes = counts.data[int(RestBeaconNodeStatus.OptSynced)] +
                    counts.data[int(RestBeaconNodeStatus.NotSynced)] +
                    counts.data[int(RestBeaconNodeStatus.Compatible)]
      # Bad nodes are nodes which can't be used at all.
      badNodes = counts.data[int(RestBeaconNodeStatus.Offline)] +
                 counts.data[int(RestBeaconNodeStatus.Online)] +
                 counts.data[int(RestBeaconNodeStatus.Incompatible)]

    validator_client_node_counts.set(int64(goodNodes), ["good"])
    validator_client_node_counts.set(int64(viableNodes), ["viable"])
    validator_client_node_counts.set(int64(badNodes), ["bad"])

    if len(vc.beaconNodes) > 1:
      info "Slot start",
        slot = shortLog(wallSlot),
        epoch = shortLog(wallSlot.epoch()),
        attestationIn = vc.getDurationToNextAttestation(wallSlot),
        blockIn = vc.getDurationToNextBlock(wallSlot),
        validators = vc.attachedValidators[].count(),
        good_nodes = goodNodes, viable_nodes = viableNodes,
        bad_nodes = badNodes,
        delay = shortLog(delay)
    else:
      info "Slot start",
        slot = shortLog(wallSlot),
        epoch = shortLog(wallSlot.epoch()),
        attestationIn = vc.getDurationToNextAttestation(wallSlot),
        blockIn = vc.getDurationToNextBlock(wallSlot),
        validators = vc.attachedValidators[].count(),
        node_status = $vc.beaconNodes[0].status,
        delay = shortLog(delay)

proc updateBeaconNodesFromUrls(
    vc: ValidatorClientRef,
    urls: seq[Uri]): Future[Opt[void]] {.async: (raises: []).} =
  var
    missingRoles = AllBeaconNodeRoles
    servers = newSeqOfCap[BeaconNodeServerRef](len(urls))
    pendingConfig: Table[
      string, tuple[isNew: bool, roles: set[BeaconNodeRole], index: int]]
  for index, url in urls.pairs():
    let
      (remoteUri, roles) = beaconNodeUriComponents(url).valueOr:
        warn "Unable to process remote beacon node URI",
              url = $url, error = error
        continue
      endpoint = $remoteUri
    pendingConfig.withValue(endpoint, value):
      missingRoles.excl(roles)
      value.roles.incl(roles)
    do:
      var
        isNew = true
        res: BeaconNodeServerRef
      for node in vc.beaconNodes:
        if node.endpoint == endpoint:
          res = node
          isNew = false
          break
      if res == nil:
        res = BeaconNodeServerRef.init(remoteUri, roles, index).valueOr:
          warn "Unable to initialize remote beacon node",
                url = $url, error = error
          nil
      if not(isNil(res)):
        servers.add(res)
        missingRoles.excl(roles)
        pendingConfig[endpoint] = (isNew: isNew, roles: roles, index: index)
  if len(missingRoles) != 0:
    if len(servers) == 0:
      error "Not enough beacon nodes available",
            nodes_count = len(servers)
    else:
      error "Beacon nodes do not cover all required roles",
            missing_roles = $missingRoles, nodes_count = len(servers)
    var pending: seq[Future[void]]
    for node in servers:
      pendingConfig.withValue(node.endpoint, value):
        if value.isNew and not(isNil(node.client)):
          pending.add(node.client.closeWait())
    await noCancel allFutures(pending)
    return err()

  swap(vc.beaconNodes, servers)
  for node in vc.beaconNodes:
    pendingConfig.withValue(node.endpoint, value):
      if value.isNew and node.status != RestBeaconNodeStatus.Noname:
        debug "Beacon node was initialized", node = node
      if value.roles != node.roles:
        debug "Updating beacon node roles", node = node,
              new_roles = shortLog(value.roles)
        node.roles = value.roles
      if value.index != node.index:
        debug "Updating beacon node index", node = node,
              new_index = value.index
        node.index = value.index

  if not(isNil(vc.blockService)):
    var pending: seq[Future[void]]
    for node in servers:
      if node.endpoint notin pendingConfig:
        let fut = vc.blockService.pendingTasks.getOrDefault(node)
        if not(isNil(fut)):
          debug "Cancelling block monitoring", node = node
          pending.add(fut.cancelAndWait())
    await noCancel allFutures(pending)  # Ensure client is unused / no reconnect

  var pending: seq[Future[void]]
  for node in servers:
    if node.endpoint notin pendingConfig:
      debug "Removing beacon node", node = node
      if not(isNil(node.client)):
        pending.add(node.client.closeWait())
  await noCancel allFutures(pending)

  ok()

proc new(
    T: type ValidatorClientRef,
    config: ValidatorClientConf,
    rng: ref HmacDrbgContext
): ValidatorClientRef =
  when declared(waitSignal):
    ValidatorClientRef(
      rng: rng,
      config: config,
      beaconNodesUnusedEvent: newAsyncEvent(),
      preGenesisEvent: newAsyncEvent(),
      genesisEvent: newAsyncEvent(),
      nodesAvailable: newAsyncEvent(),
      forksAvailable: newAsyncEvent(),
      doppelExit: newAsyncEvent(),
      indicesAvailable: newAsyncEvent(),
      attesterDutiesInvalidationEvent: newAsyncEvent(),
      proposerDutiesInvalidationEvent: newAsyncEvent(),
      syncDutiesInvalidationEvent: newAsyncEvent(),
      ptcDutiesInvalidationEvent: newAsyncEvent(),
      dynamicFeeRecipientsStore: newClone(DynamicFeeRecipientsStore.init()),
      sigintHandleFut: waitSignal(SIGINT),
      sigtermHandleFut: waitSignal(SIGTERM),
      keystoreCache: KeystoreCacheRef.init()
    )
  else:
    ValidatorClientRef(
      rng: rng,
      config: config,
      beaconNodesUnusedEvent: newAsyncEvent(),
      preGenesisEvent: newAsyncEvent(),
      genesisEvent: newAsyncEvent(),
      nodesAvailable: newAsyncEvent(),
      forksAvailable: newAsyncEvent(),
      indicesAvailable: newAsyncEvent(),
      doppelExit: newAsyncEvent(),
      attesterDutiesInvalidationEvent: newAsyncEvent(),
      proposerDutiesInvalidationEvent: newAsyncEvent(),
      syncDutiesInvalidationEvent: newAsyncEvent(),
      ptcDutiesInvalidationEvent: newAsyncEvent(),
      dynamicFeeRecipientsStore: newClone(DynamicFeeRecipientsStore.init()),
      sigintHandleFut: newFuture[void]("sigint_placeholder"),
      sigtermHandleFut: newFuture[void]("sigterm_placeholder"),
      keystoreCache: KeystoreCacheRef.init()
    )

proc asyncInit(vc: ValidatorClientRef): Future[ValidatorClientRef] {.
     async: (raises: [CancelledError, ValidatorClientError]).} =
  notice "Launching validator client", version = fullVersionStr,
                                       cmdParams = commandLineParams(),
                                       config = vc.config,
                                       beacon_nodes_count = len(vc.beaconNodes)

  for node in vc.beaconNodes:
    if node.status == RestBeaconNodeStatus.Offline:
      notice "Beacon node initialized", node = node
    else:
      notice "Cannot initialize beacon node", node = node, status = node.status

  let (nodes, genesis) = await vc.initGenesis()
  vc.timeParams = (await nodes.initTimeConfig()).valueOr:
    raise newException(ValidatorClientError,
                       "Could not obtain time configuration parameters")
  vc.beaconGenesis = genesis
  info "Genesis information", genesis_time = vc.beaconGenesis.genesis_time,
       genesis_fork_version = vc.beaconGenesis.genesis_fork_version,
       genesis_root = vc.beaconGenesis.genesis_validators_root

  vc.beaconClock = await vc.initClock()
  vc.nodesAvailable.fire()

  vc.metricsServer = (await vc.config.initMetricsServer()).valueOr:
    raise newException(ValidatorClientError,
                       "Could not initialize metrics server")

  info "Initializing slashing protection", path = vc.config.validatorsDir()

  let
    slashingProtectionDB =
      SlashingProtectionDB.init(
        vc.beaconGenesis.genesis_validators_root,
        vc.config.validatorsDir(), "slashing_protection")
    validatorPool = newClone(ValidatorPool.init(
      slashingProtectionDB, vc.config.doppelgangerDetection))

  vc.attachedValidators = validatorPool

  if not(await initValidators(vc)):
    await vc.metricsServer.stopMetricsServer()
    raise newException(ValidatorClientError,
                       "Could not initialize local validators")

  let
    keymanagerInitResult = initKeymanagerServer(vc.config, nil)

  func getCapellaForkVersion(): Opt[Version] =
    if vc.forkConfig.isNone():
      return Opt.none(Version)

    try:
      Opt.some(vc.forkConfig.get()[ConsensusFork.Capella].version)
    except KeyError:
      Opt.none(Version)

  func getDenebForkEpoch(): Opt[Epoch] =
    if vc.forkConfig.isNone():
      return Opt.none(Epoch)

    try:
      Opt.some(vc.forkConfig.get()[ConsensusFork.Deneb].epoch)
    except KeyError:
      Opt.none(Epoch)

  proc getForkForEpoch(epoch: Epoch): Opt[Fork] =
    if len(vc.forks) > 0:
      Opt.some(vc.forkAtEpoch(epoch))
    else:
      Opt.none(Fork)

  proc getGenesisRoot(): Eth2Digest =
    vc.beaconGenesis.genesis_validators_root

  try:
    vc.fallbackService = await FallbackServiceRef.init(vc)
    vc.forkService = await ForkServiceRef.init(vc)
    vc.dutiesService = await DutiesServiceRef.init(vc)
    vc.doppelgangerService = await DoppelgangerServiceRef.init(vc)
    vc.attestationService = await AttestationServiceRef.init(vc)
    vc.blockService = await BlockServiceRef.init(vc)
    vc.syncCommitteeService = await SyncCommitteeServiceRef.init(vc)
    vc.payloadAttestationService = await PayloadAttestationServiceRef.init(vc)
    vc.keymanagerServer = keymanagerInitResult.server
    if not(isNil(vc.keymanagerServer)):
      vc.keymanagerHost = newClone KeymanagerHost.init(
        validatorPool,
        vc.keystoreCache,
        vc.rng,
        vc.timeParams,
        keymanagerInitResult.token,
        vc.config.validatorsDir,
        vc.config.secretsDir,
        vc.config.defaultFeeRecipient,
        vc.config.suggestedGasLimit,
        vc.config.defaultGraffitiBytes,
        ResolvedBuilderConfig(builder_boost_factor: vc.config.builderBoostFactor),
        vc.config.builderMaxExecutionPayment.Gwei,
        nil,
        vc.beaconClock.getBeaconTimeFn,
        getCapellaForkVersion,
        getDenebForkEpoch,
        getForkForEpoch,
        getGenesisRoot
        )
  except CancelledError:
    debug "Initialization process interrupted"
    await vc.metricsServer.stopMetricsServer()
    vc.shutdownSlashingProtection()
    return

  return vc

proc runPreGenesisWaitingLoop(
    vc: ValidatorClientRef
) {.async: (raises: [CancelledError]).} =
  while true:
    let
      currentTime = vc.beaconClock.now()
      currentSlot = currentTime.toSlot(vc.timeParams)
      currentEpoch = currentSlot.slot.epoch()

    if currentSlot.afterGenesis or currentEpoch < PREGENESIS_EPOCHS_COUNT:
      break

    notice "Waiting for genesis",
           genesis_time = vc.beaconGenesis.genesis_time,
           time_to_genesis =
             GENESIS_SLOT.start_beacon_time(vc.timeParams) - currentTime

    try:
      await vc.waitForNextSlot(currentSlot)
    except CancelledError as exc:
      debug "Pre-genesis waiting loop was interrupted"
      raise exc

  vc.preGenesisEvent.fire()

proc runGenesisWaitingLoop(
    vc: ValidatorClientRef
) {.async: (raises: [CancelledError]).} =
  while true:
    let
      currentTime = vc.beaconClock.now()
      currentSlot = currentTime.toSlot(vc.timeParams)

    if currentSlot.afterGenesis:
      break

    notice "Waiting for genesis",
           genesis_time = vc.beaconGenesis.genesis_time,
           time_to_genesis =
             GENESIS_SLOT.start_beacon_time(vc.timeParams) - currentTime

    try:
      await vc.waitForNextSlot(currentSlot)
    except CancelledError as exc:
      debug "Genesis waiting loop was interrupted"
      raise exc

  vc.genesisEvent.fire()

proc runForkScheduleWaitingLoop(
    vc: ValidatorClientRef
) {.async: (raises: [CancelledError]).} =
  debug "Waiting for fork schedule information"
  try:
    await vc.forksAvailable.wait()
    let
      slot = vc.beaconClock.now().slotOrZero(vc.timeParams)
      config = vc.getConsensusForkConfig(vc.forkAtEpoch(slot.epoch())).get()
    notice "Current fork schedule information",
      fork = config.key.toString(),
      version = toHex(distinctBase config.value.version),
      epoch = config.value.epoch
  except CancelledError as exc:
    debug "Fork schedule waiting loop was interrupted"
    raise exc

proc asyncRun*(
    vc: ValidatorClientRef
) {.async: (raises: [ValidatorClientError]).} =
  vc.fallbackService.start()
  vc.forkService.start()
  vc.dutiesService.start()
  vc.doppelgangerService.start()
  vc.attestationService.start()
  vc.blockService.start()
  vc.syncCommitteeService.start()
  vc.payloadAttestationService.start()

  if not(isNil(vc.keymanagerServer)):
    doAssert not(isNil(vc.keymanagerHost))
    vc.keymanagerServer.router.installKeymanagerHandlers(vc.keymanagerHost[])
    vc.keymanagerServer.start()

  let doppelEventFut = vc.doppelExit.wait()
  try:
    # Waiting for `GENESIS - PREGENESIS_EPOCHS_COUNT` loop.
    await vc.runPreGenesisWaitingLoop()
    # Waiting for `GENESIS` loop.
    await vc.runGenesisWaitingLoop()
    # Waiting for fork schedule information from nodes.
    await vc.runForkScheduleWaitingLoop()
    # Main processing loop.
    vc.runSlotLoopFut = vc.runVCSlotLoop()
    vc.runKeystoreCachePruningLoopFut =
      runKeystoreCachePruningLoop(vc.keystoreCache)
    discard await race(vc.runSlotLoopFut, doppelEventFut)
    if not(vc.runSlotLoopFut.finished()):
      notice "Received shutdown event, exiting"
  except CancelledError:
    debug "Main loop interrupted"

  await vc.metricsServer.stopMetricsServer()
  vc.shutdownSlashingProtection()

  if doppelEventFut.completed():
    # Critically, database has been shut down - the rest doesn't matter, we need
    # to stop as soon as possible
    quitDoppelganger()

  debug "Stopping main processing loop"
  var pending: seq[Future[void]]
  if not(isNil(vc.runSlotLoopFut)) and not(vc.runSlotLoopFut.finished()):
    pending.add(vc.runSlotLoopFut.cancelAndWait())
  if not(isNil(vc.runKeystoreCachePruningLoopFut)) and
     not(vc.runKeystoreCachePruningLoopFut.finished()):
    pending.add(vc.runKeystoreCachePruningLoopFut.cancelAndWait())
  if not(doppelEventFut.finished()):
    pending.add(doppelEventFut.cancelAndWait())
  debug "Stopping running services"
  pending.add(vc.fallbackService.stop())
  pending.add(vc.forkService.stop())
  pending.add(vc.dutiesService.stop())
  pending.add(vc.doppelgangerService.stop())
  pending.add(vc.attestationService.stop())
  pending.add(vc.blockService.stop())
  pending.add(vc.syncCommitteeService.stop())
  pending.add(vc.payloadAttestationService.stop())
  if not isNil(vc.keymanagerServer):
    pending.add(vc.keymanagerServer.stop())
  await noCancel allFutures(pending)

template runWithSignals(vc: ValidatorClientRef, body: untyped): bool =
  let future = body

  try:
    discard await race(future, vc.sigintHandleFut, vc.sigtermHandleFut)
  except CancelledError:
    discard

  if future.finished():
    if future.failed() or future.cancelled():
      let exc = future.error
      error "Validator client initialization failed", err_name = $exc.name,
            err_msg = $exc.msg
      var pending: seq[Future[void]]
      if not(vc.sigintHandleFut.finished()):
        pending.add(cancelAndWait(vc.sigintHandleFut))
      if not(vc.sigtermHandleFut.finished()):
        pending.add(cancelAndWait(vc.sigtermHandleFut))
      await noCancel allFutures(pending)
      false
    else:
      true
  else:
    let signal = if vc.sigintHandleFut.finished(): "SIGINT" else: "SIGTERM"
    info "Got interrupt, trying to shutdown gracefully", signal = signal
    var pending = @[cancelAndWait(future)]
    if not(vc.sigintHandleFut.finished()):
      pending.add(cancelAndWait(vc.sigintHandleFut))
    if not(vc.sigtermHandleFut.finished()):
      pending.add(cancelAndWait(vc.sigtermHandleFut))
    await noCancel allFutures(pending)
    false

proc configReloadTask(
    vc: ValidatorClientRef) {.async: (raises: [CancelledError]).} =
  proc didChangeConfig(
      config: ValidatorClientConf) {.async: (raises: [CancelledError]).} =
    if config == vc.config:
      return

    if not(vc.nodesAvailable.isSet()):
      info "Delaying configuration reload until genesis information available"
      await vc.nodesAvailable.wait()

    if config.beaconNodes != vc.config.beaconNodes:
      while vc.numBeaconNodesUsers > 0:
        info "Beacon nodes in use - deferring beacon node configuration update"
        await vc.waitBeaconNodesUnused()

      info "Updating beacon node configuration"
      (await vc.updateBeaconNodesFromUrls(config.beaconNodes)).isOkOr:
        warn "Failed to apply new beacon node configuration"
        return
      vc.config.beaconNodes = config.beaconNodes
      if not(isNil(vc.fallbackService)):
        vc.fallbackService.changesEvent.fire()

    if config == vc.config:
      notice "Configuration reloaded"
    else:
      warn "Remaining configuration changes require a restart to take effect"

  await typeof(vc.config).monitorConfigChanges(didChangeConfig)

proc runValidatorClient*(
    config: ValidatorClientConf,
    rng: ref HmacDrbgContext
) {.async: (raises: []).} =
  let vc = ValidatorClientRef.new(config, rng)
  (await vc.updateBeaconNodesFromUrls(vc.config.beaconNodes)).isOkOr:
    fatal "Failed to initialize beacon nodes"
    quit 1
  vc.configReloadFut = vc.configReloadTask()
  defer: await noCancel vc.configReloadFut.cancelAndWait()
  if not vc.runWithSignals(asyncInit vc):
    return
  if not vc.runWithSignals(asyncRun vc):
    return

# noinline to keep it in stack traces
proc main() {.noinline, raises: [CatchableError].} =
  const
    banner = "Nimbus validator client " & fullVersionStr
    copyright =
      "Copyright (c) 2020-" & compileYear & " Status Research & Development GmbH"

  let
    config = ValidatorClientConf.loadWithBanners(
      banner, copyright, [specBanner], setupLogger = true
    ).valueOr:
      writePanicLine error # Logging not yet set up
      quit QuitFailure

    # Single RNG instance for the application - will be seeded on construction
    # and avoid using system resources (such as urandom) after that
    rng = HmacDrbgContext.new()

  setupFileLimits()

  waitFor runValidatorClient(config, rng)

when isMainModule:
  main()
