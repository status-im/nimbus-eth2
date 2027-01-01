# beacon_chain
# Copyright (c) 2018-2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

# Everything needed to run a full Beacon Node

import
  std/[osproc, sets],

  # Nimble packages
  chronos, presto,
  metrics, metrics/chronos_httpserver,

  # Local modules
  ./[beacon_clock, beacon_chain_db, conf, light_client, version],
  ./gossip_processing/[
    eth2_processor, block_processor, block_processor_light_client],
  ./networking/eth2_network,
  ./el/[el_manager, el_getblobs_service],
  ./consensus_object_pools/[
    blockchain_dag, block_quarantine, column_quarantine,
    column_reconstruction_backfiller, consensus_manager,
    attestation_pool, execution_payload_pool, payload_attestation_pool,
    pq_attestation_pool, sync_committee_msg_pool, validator_change_pool],
  ./spec/datatypes/[base, altair],
  ./spec/eth2_apis/dynamic_fee_recipients,
  ./spec/signatures_batch,
  ./sync/[sync_overseer2, sync_types, validator_custody],
  ./validators/[
    action_tracker, message_router, validator_monitor, validator_pool,
    keystore_management],
  ./rpc/state_ttl_cache

export
  osproc, chronos, presto, action_tracker,
  beacon_clock, beacon_chain_db, conf, light_client,
  attestation_pool, pq_attestation_pool, sync_committee_msg_pool,
  validator_change_pool,
  eth2_network, el_manager, eth2_processor,
  block_processor_light_client, blockchain_dag, block_quarantine,
  base, message_router, validator_monitor, validator_pool,
  consensus_manager, dynamic_fee_recipients, sync_types, sync_overseer2

type
  EventBus* = object
    headQueue*: AsyncEventQueue[HeadChangeInfoObject]
    headV2Queue*: AsyncEventQueue[HeadV2ChangeInfoObject]
    blocksQueue*: AsyncEventQueue[EventBeaconBlockObject]
    blockGossipQueue*: AsyncEventQueue[EventBeaconBlockGossipObject]
    blockGossipPeerQueue*: AsyncEventQueue[EventBeaconBlockGossipPeerObject]
    singleAttestQueue*: AsyncEventQueue[SingleAttestation]
    exitQueue*: AsyncEventQueue[SignedVoluntaryExit]
    blsToExecQueue*: AsyncEventQueue[SignedBLSToExecutionChange]
    propSlashQueue*: AsyncEventQueue[ProposerSlashing]
    attSlashQueue*: AsyncEventQueue[gloas.AttesterSlashing]
    columnSidecarQueue*: AsyncEventQueue[DataColumnSidecarInfoObject]
    columnSidecarFullQueue*: AsyncEventQueue[ref fulu.DataColumnSidecar]
    finalQueue*: AsyncEventQueue[FinalizationInfoObject]
    fastConfirmationQueue*: AsyncEventQueue[FastConfirmationInfoObject]
    payloadAttributesQueue*: AsyncEventQueue[EventPayloadAttributesObject]
    proposerPreferencesQueue*: AsyncEventQueue[
      RestVersioned[SignedProposerPreferences]]
    reorgQueue*: AsyncEventQueue[ReorgInfoObject]
    contribQueue*: AsyncEventQueue[SignedContributionAndProof]
    finUpdateQueue*: AsyncEventQueue[
      RestVersioned[ForkedLightClientFinalityUpdate]]
    optUpdateQueue*: AsyncEventQueue[
      RestVersioned[ForkedLightClientOptimisticUpdate]]
    optFinHeaderUpdateQueue*: AsyncEventQueue[ForkedLightClientHeader]
    execPayloadAddedQueue*: AsyncEventQueue[EventExecutionPayloadObject]
    execPayloadGossipAddedQueue*: AsyncEventQueue[EventExecutionPayloadGossipObject]
    execPayloadAvlQueue*: AsyncEventQueue[EventExecutionPayloadAvailableObject]
    execPayloadBidQueue*: AsyncEventQueue[
      RestVersioned[gloas.SignedExecutionPayloadBid]]
    payloadAttMsgQueue*: AsyncEventQueue[
      RestVersioned[PayloadAttestationMessage]]

  BeaconNode* = ref object
    nickname*: string
    network*: Eth2Node
    netKeys*: NetKeyPair
    db*: BeaconChainDB
    config*: BeaconNodeConf
    attachedValidators*: ref ValidatorPool
    lightBlockProcessor*: LightBlockProcessor
    lightClientFcuFut*: Future[void].Raising([CancelledError])
    lightClient*: LightClient
    dag*: ChainDAGRef
    quarantine*: ref Quarantine
    fuluColumnQuarantine*: ref FuluColumnQuarantine
    gloasColumnQuarantine*: ref GloasColumnQuarantine
    getBlobsService*: GetBlobsServiceRef
    columnReconstructionBackfiller*: ColumnReconstructionBackfillerRef
    attestationPool*: ref AttestationPool
    pqAttestationPool*: ref PqAttestationPool
    syncCommitteeMsgPool*: ref SyncCommitteeMsgPool
    lightClientPool*: ref LightClientPool
    validatorChangePool*: ref ValidatorChangePool
    executionPayloadBidPool*:
      ref ExecutionPayloadBidPool[gloas.SignedExecutionPayloadBid]
    payloadAttestationPool*: ref PayloadAttestationPool
    elManager*: ELManager
    restServer*: RestServerRef
    keymanagerHost*: ref KeymanagerHost
    metricsServer*: Opt[MetricsHttpServerRef]
    keymanagerServer*: RestServerRef
    keystoreCache*: KeystoreCacheRef
    eventBus*: EventBus
    validatorCustody*: ValidatorCustodyRef
    syncOverseer*: SyncOverseerRef2
    processor*: ref Eth2Processor
    batchVerifier*: ref BatchVerifier
    blockProcessor*: ref BlockProcessor
    consensusManager*: ref ConsensusManager
    attachedValidatorBalanceTotal*: Gwei
    gossipState*: GossipState
    blocksGossipState*: GossipState
    envelopeGossipState*: GossipState
    beaconClock*: BeaconClock
    restKeysCache*: Table[ValidatorPubKey, ValidatorIndex]
    validatorMonitor*: ref ValidatorMonitor
    stateTtlCache*: StateTtlCache
    router*: ref MessageRouter
    dynamicFeeRecipientsStore*: ref DynamicFeeRecipientsStore
    externalBuilderRegistrations*:
      Table[ValidatorPubKey, SignedValidatorRegistrationV1]
    dutyValidatorCount*: int
      ## Number of validators that we've checked for activation
    processingDelay*: Opt[Duration]
    lastValidAttestedBlock*: Opt[BlockSlot]
    lastColumnCustodyIndices*: seq[CustodyIndex]
    sentProposerPreferences*: array[2, HashSet[(uint64, Slot)]]
    gloasProducedPayloadContents*:
      Opt[gloas.SignedExecutionPayloadEnvelopeContents]
    hezeProducedPayloadContents*:
      Opt[heze.SignedExecutionPayloadEnvelopeContents]
    pqProducedPayload*: Opt[PqSignedExecutionPayloadEnvelopeContents]
      ## The unsigned envelope and the blob data of the PQ block last
      ## produced for a validator client
    pqBlockRoutedAt*: Opt[tuple[root: Eth2Digest, at: Moment]]
      ## When the PQ block last published by a validator client was routed:
      ## its envelope is not broadcast right after it
    shutdownEvent*: AsyncEvent

template producedPayloadContents*(
    node: BeaconNode, consensusFork: static ConsensusFork): untyped =
  when consensusFork == ConsensusFork.Heze:
    node.hezeProducedPayloadContents
  elif consensusFork == ConsensusFork.Gloas:
    node.gloasProducedPayloadContents
  else:
    {.error: "producedPayloadContents unsupported in " & $consensusFork.}

proc currentSlot*(node: BeaconNode): Slot =
  node.beaconClock.currentSlot

func hasRestAllowedOrigin*(node: BeaconNode): bool =
  node.config.restAllowedOrigin.isSome

func getPayloadBuilderAddress*(config: BeaconNodeConf): Opt[string] =
  if config.payloadBuilderEnable and config.payloadBuilderUrl.len > 0:
    Opt.some config.payloadBuilderUrl[0]
  else:
    Opt.none(string)

proc getPayloadBuilderAddress*(
    node: BeaconNode, pubkey: ValidatorPubKey): Opt[string] =
  let defaultPayloadBuilderAddress = node.config.getPayloadBuilderAddress
  if node.keymanagerHost.isNil:
    defaultPayloadBuilderAddress
  else:
    node.keymanagerHost[].getBuilderConfig(pubkey).valueOr:
      defaultPayloadBuilderAddress

proc getDefaultBuilderConfig*(
    config: BeaconNodeConf): ResolvedBuilderConfig =
  var res = ResolvedBuilderConfig(
    min_bid: config.builderMinBid.Gwei,
    builder_boost_factor: config.builderBoostFactor,
  )
  if config.payloadBuilderEnable:
    for url in config.payloadBuilderUrl:
      let authData = get_default_auth_data(url).valueOr:
        warn "Invalid builder URL; skipping builder", url, reason = error
        continue
      if not res.builders.add(ResolvedBuilderEntry(
          url: url,
          auth_data: authData,
          min_bid: res.min_bid,
          builder_boost_factor: res.builder_boost_factor,
          max_execution_payment: config.builderMaxExecutionPayment.Gwei)):
        break
  res

proc getBuilderConfig*(
    node: BeaconNode, pubkey: ValidatorPubKey): ResolvedBuilderConfig =
  if node.keymanagerHost.isNil:
    node.config.getDefaultBuilderConfig()
  else:
    node.keymanagerHost[].getGloasBuilderConfig(pubkey).valueOr:
      node.config.getDefaultBuilderConfig()

proc getPayloadBuilderClient*(
    node: BeaconNode, validator_index: uint64): RestResult[RestClientRef] =
  if not node.config.payloadBuilderEnable:
    return err "Payload builder globally disabled"

  let
    pubkey = withState(node.dag.headState):
      when consensusFork < ConsensusFork.Izar:
        if validator_index >= forkyState.data.validators.lenu64:
          return err "Validator index too high"
        forkyState.data.validators.item(validator_index).pubkey
      else:
        debugIzarComment "payload builder lookup is keyed by BLS pubkey"
        return err "Payload builder not available in Izar"
    payloadBuilderAddress = node.getPayloadBuilderAddress(pubkey)

  if payloadBuilderAddress.isNone:
    return err "Payload builder disabled"

  let
    flags = {RestClientFlag.CommaSeparatedArray,
             RestClientFlag.ResolveAlways}
    socketFlags = {SocketFlags.TcpNoDelay}

  RestClientRef.new(payloadBuilderAddress.get, flags = flags,
                    socketFlags = socketFlags,
                    userAgent = nimbusAgentStr)

proc getBuilderClientForUrl*(url: string): RestResult[RestClientRef] =
  let
    flags = {RestClientFlag.CommaSeparatedArray,
             RestClientFlag.ResolveAlways}
    socketFlags = {SocketFlags.TcpNoDelay}

  RestClientRef.new(url, flags = flags, socketFlags = socketFlags,
                    userAgent = nimbusAgentStr)

func init*(T: type EventBus): T =
  T(
    headQueue:
      newAsyncEventQueue[HeadChangeInfoObject](),
    headV2Queue:
      newAsyncEventQueue[HeadV2ChangeInfoObject](),
    blocksQueue:
      newAsyncEventQueue[EventBeaconBlockObject](),
    blockGossipQueue:
      newAsyncEventQueue[EventBeaconBlockGossipObject](),
    blockGossipPeerQueue:
      newAsyncEventQueue[EventBeaconBlockGossipPeerObject](),
    singleAttestQueue:
      newAsyncEventQueue[SingleAttestation](),
    exitQueue:
      newAsyncEventQueue[SignedVoluntaryExit](),
    blsToExecQueue:
      newAsyncEventQueue[SignedBLSToExecutionChange](),
    propSlashQueue:
      newAsyncEventQueue[ProposerSlashing](),
    attSlashQueue:
      newAsyncEventQueue[gloas.AttesterSlashing](),
    columnSidecarQueue:
      newAsyncEventQueue[DataColumnSidecarInfoObject](),
    columnSidecarFullQueue:
      newAsyncEventQueue[ref fulu.DataColumnSidecar](),
    finalQueue:
      newAsyncEventQueue[FinalizationInfoObject](),
    fastConfirmationQueue:
      newAsyncEventQueue[FastConfirmationInfoObject](),
    payloadAttributesQueue:
      newAsyncEventQueue[EventPayloadAttributesObject](),
    proposerPreferencesQueue:
      newAsyncEventQueue[RestVersioned[SignedProposerPreferences]](),
    reorgQueue:
      newAsyncEventQueue[ReorgInfoObject](),
    contribQueue:
      newAsyncEventQueue[SignedContributionAndProof](),
    finUpdateQueue:
      newAsyncEventQueue[RestVersioned[ForkedLightClientFinalityUpdate]](),
    optUpdateQueue:
      newAsyncEventQueue[RestVersioned[ForkedLightClientOptimisticUpdate]](),
    optFinHeaderUpdateQueue:
      newAsyncEventQueue[ForkedLightClientHeader](),
    execPayloadAddedQueue:
      newAsyncEventQueue[EventExecutionPayloadObject](),
    execPayloadGossipAddedQueue:
      newAsyncEventQueue[EventExecutionPayloadGossipObject](),
    execPayloadAvlQueue:
      newAsyncEventQueue[EventExecutionPayloadAvailableObject](),
    execPayloadBidQueue:
      newAsyncEventQueue[RestVersioned[gloas.SignedExecutionPayloadBid]](),
    payloadAttMsgQueue:
      newAsyncEventQueue[RestVersioned[PayloadAttestationMessage]](),
  )
