# beacon_chain
# Copyright (c) 2022-2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

import
  chronicles,
  ./beacon_node

logScope: topics = "beacnde"

func shouldSyncViaLightClient*(node: BeaconNode, wallSlot: Slot): bool =
  let optimisticHeader = node.lightClient.optimisticHeader
  withForkyHeader(optimisticHeader):
    when lcDataFork > LightClientDataFork.None:
      shouldSyncViaLightClient(
        lightClientSlot = forkyHeader.beacon.slot,
        dagSlot = node.dag.headState.slot,
        wallSlot = wallSlot)
    else:
      false

proc initLightClient*(
    node: BeaconNode,
    rng: ref HmacDrbgContext,
    cfg: RuntimeConfig,
    forkDigests: ref ForkDigests,
    getBeaconTime: GetBeaconTimeFn,
    genesis_validators_root: Eth2Digest) =
  template config(): auto = node.config

  # Creating a light client is not dependent on `syncLightClient`
  # because the light client module also handles gossip subscriptions
  # for broadcasting light client data as a server.

  let
    lightBlockHandler = proc(
        signedBlock: ForkedSignedBeaconBlock
    ): Future[void] {.async: (raises: [CancelledError]).} =
      withBlck(signedBlock):
        when consensusFork in ConsensusFork.Bellatrix ..< ConsensusFork.Gloas:
          if forkyBlck.message.is_execution_block:
            template payload(): auto = forkyBlck.message.body.execution_payload
            if not payload.block_hash.isZero:
              discard await node.elManager.newExecutionPayload(
                forkyBlck.message)

    gloasEnvelopeHandler = proc(
        signedEnvelope: gloas.SignedExecutionPayloadEnvelope
    ): Future[void] {.async: (raises: [CancelledError]).} =
      if not signedEnvelope.message.payload.block_hash.isZero:
        discard await node.elManager.newExecutionPayload(signedEnvelope.message)

    hezeEnvelopeHandler = proc(
        signedEnvelope: heze.SignedExecutionPayloadEnvelope
    ): Future[void] {.async: (raises: [CancelledError]).} =
      if not signedEnvelope.message.payload.block_hash.isZero:
        discard await node.elManager.newExecutionPayload(signedEnvelope.message)

    lightBlockProcessor = initLightBlockProcessor(
      cfg.timeParams, cfg.gossipClockDisparityDuration, getBeaconTime,
      lightBlockHandler, gloasEnvelopeHandler, hezeEnvelopeHandler)

    shouldInhibitSync = proc(): bool =
      if isNil(node.syncOverseer):
        false
      else:
        not node.syncOverseer.syncInProgress  # No LC sync needed if DAG in sync
    lightClient = createLightClient(
      node.network, rng, config, cfg, forkDigests, getBeaconTime,
      genesis_validators_root, LightClientFinalizationMode.Strict,
      shouldInhibitSync = shouldInhibitSync)

  if config.syncLightClient:
    proc onOptimisticHeader(
        lightClient: LightClient,
        optimisticHeader: ForkedLightClientHeader) =
      withForkyHeader(optimisticHeader):
        when lcDataFork > LightClientDataFork.None:
          let
            wallSlot = node.currentSlot
            bid = forkyHeader.beacon.toBlockId()
          logScope:
            opt = bid
            dag = node.dag.head.bid
            wallSlot
          when lcDataFork >= LightClientDataFork.Capella:
            let blockHash = forkyHeader.execution_block_hash

            # Retain light client head for other `forkchoiceUpdated` callers.
            # May temporarily block `forkchoiceUpdated` calls, e.g., Geth:
            # - Refuses `newPayload`: "Ignoring payload while snap syncing"
            # - Refuses `fcU`: "Forkchoice requested unknown head"
            # Once DAG sync catches up or as new light client heads are fetched
            # the situation recovers
            debug "New LC optimistic header"
            node.consensusManager[].setLightClientHead(bid, blockHash)
            if not node.consensusManager[].shouldSyncViaLightClient(wallSlot):
              return
            if node.lightClientFcuFut != nil:
              return

            # engine_forkchoiceUpdated
            let beaconHead = node.attestationPool[].getBeaconHead(nil)
            node.lightClientFcuFut = node.consensusManager
              .updateLightClientExecutionHead(
                beaconHead, wallSlot, sleepAsync(FORKCHOICEUPDATED_TIMEOUT))
            node.lightClientFcuFut.addCallback do(future: pointer):
              node.lightClientFcuFut = nil
          else:
            # The execution block hash is only available from Capella onward
            info "Ignoring new LC optimistic header until Capella"

    proc onFinalizedHeader(
        lightClient: LightClient,
        finalizedHeader: ForkedLightClientHeader) =
      let wallSlot = node.currentSlot
      if not node.consensusManager[].shouldSyncViaLightClient(wallSlot):
        return

      node.eventBus.optFinHeaderUpdateQueue.emit(finalizedHeader)

    lightClient.onOptimisticHeader = onOptimisticHeader
    lightClient.onFinalizedHeader = onFinalizedHeader
    lightClient.trustedBlockRoot = config.trustedBlockRoot

  elif config.trustedBlockRoot.isSome:
    warn "Ignoring `trustedBlockRoot`, light client not enabled",
      syncLightClient = config.syncLightClient,
      trustedBlockRoot = config.trustedBlockRoot

  node.lightBlockProcessor = lightBlockProcessor
  node.lightClient = lightClient

func shouldSyncLightClient(node: BeaconNode): bool =
  ## PQ removes the light client protocol.
  node.config.syncLightClient and
    node.dag.cfg.IZAR_FORK_EPOCH == FAR_FUTURE_EPOCH

proc startLightClient*(node: BeaconNode) =
  if not node.shouldSyncLightClient:
    return

  node.lightClient.start()

proc installLightClientMessageValidators*(node: BeaconNode) =
  let eth2Processor =
    if node.config.lightClientDataServe:
      # Process gossip using both full node and light client
      node.processor
    elif node.config.syncLightClient:
      # Only process gossip using light client
      nil
    else:
      # Light client topics will never be subscribed to, no validators needed
      return

  node.lightClient.installMessageValidators(eth2Processor)

proc updateLightClientGossipStatus*(
    node: BeaconNode, slot: Slot, dagIsBehind: bool) =
  let isBehind =
    if node.config.lightClientDataServe:
      # Forward DAG's readiness to handle light client gossip
      dagIsBehind
    else:
      # Full node is not interested in gossip
      true

  node.lightClient.updateGossipStatus(slot, some isBehind)

proc updateLightClientFromDag*(node: BeaconNode) =
  if not node.shouldSyncLightClient:
    return
  if node.config.trustedBlockRoot.isSome:
    return

  let
    dagHead = node.dag.finalizedHead
    dagPeriod = dagHead.slot.sync_committee_period
  if dagHead.slot < node.dag.cfg.ALTAIR_FORK_EPOCH.start_slot:
    return

  let lcHeader = node.lightClient.finalizedHeader
  withForkyHeader(lcHeader):
    when lcDataFork > LightClientDataFork.None:
      if dagPeriod <= forkyHeader.beacon.slot.sync_committee_period:
        return

  let bdata = node.dag.getForkedBlock(dagHead.blck.bid).valueOr:
    return
  var header: ForkedLightClientHeader
  withBlck(bdata):
    const lcDataFork = lcDataForkAtConsensusFork(consensusFork)
    when lcDataFork > LightClientDataFork.None:
      header = ForkedLightClientHeader.init(
        forkyBlck.toLightClientHeader(lcDataFork))
    else:
      # PQ blocks have no light client header
      return
  let current_sync_committee = block:
    let tmpState = assignClone(node.dag.headState)
    node.dag.currentSyncCommitteeForPeriod(tmpState[], dagPeriod).valueOr:
      return
  node.lightClient.resetToFinalizedHeader(header, current_sync_committee)
