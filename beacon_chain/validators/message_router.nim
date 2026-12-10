# beacon_chain
# Copyright (c) 2018-2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

import
  chronicles,
  metrics,
  ../spec/network,
  ../consensus_object_pools/spec_cache,
  ../gossip_processing/eth2_processor,
  ../networking/eth2_network,
  ../telemetry/[pq_events, cl_events],
  ./activity_metrics

from std/sequtils import filterIt, mapIt
from ../spec/column_map import contains

export eth2_processor, eth2_network

logScope:
  topics = "message_router"

declareCounter beacon_voluntary_exits_sent,
  "Number of beacon voluntary sent by this node"

declareCounter beacon_attester_slashings_sent,
  "Number of beacon attester slashings sent by this node"

declareCounter beacon_proposer_slashings_sent,
  "Number of beacon proposer slashings sent by this node"

type
  MessageRouter* = object
    ## The message router is responsible for routing messages produced by
    ## attached validators or received via REST.
    ##
    ## Message routing does 3 things:
    ##
    ## * perform a "quick" sanity check of the message similar to gossip
    ##   processing - regardless where the message comes from, this check is
    ##   done so as to protect the internal state of the beacon node
    ## * broadcast the message to the network - in general, the aim is to start
    ##   the broadcasting as soon as possible without risking that the node
    ##   gets descored
    ## * update the internal state of the beacon node with the data in the
    ##   message - for example add a block to the dag or an attestation to the
    ##   attestation pool and fork choice - as a consequence, the message will
    ##   also be published to event subscribers
    ##
    ## Because the message router produces messages that will be gossiped, we
    ## run the messages through the same validation as incoming gossip messages.
    ##
    ## In most cases, processing of valid messages is identical to that done
    ## for gossip - blocks in particular however skip the queue.

    processor*: ref Eth2Processor
    network*: Eth2Node

    # TODO this belongs somewhere else, ie sync committee pool
    onSyncCommitteeMessage*: proc(slot: Slot) {.gcsafe, raises: [].}

  SomeSidecarsToRoute =
    fulu.DataColumnSidecars

  SomeOptSidecars =
    NoSidecars | Opt[fulu.DataColumnSidecarsForImport]

func isGoodForSending(validationResult: ValidationRes): bool =
  # When routing messages from REST, it's possible that these have already
  # been received via gossip (because they might have been sent to multiple
  # beacon nodes, as is the case with Vouch) - thus, we treat `IGNORE`
  # as success as far as further processing goes. `libp2p` however will not
  # re-broadcast the message as it already exists in its cache.
  validationResult.isOk() or
    validationResult.error[0] == ValidationResult.Ignore

template dag(router: MessageRouter): ChainDAGRef =
  router.processor[].dag
template quarantine(router: MessageRouter): ref Quarantine =
  router.processor[].quarantine
template blockProcessor(router: MessageRouter): ref BlockProcessor =
  router.processor[].blockProcessor
template getCurrentBeaconTime(router: MessageRouter): BeaconTime =
  router.processor[].getCurrentBeaconTime()

type RouteBlockResult = Result[Opt[BlockRef], cstring]

proc validateRouteBlock(
    router: ref MessageRouter,
    blck: ForkySignedBeaconBlock,
    checkValidator: bool
): Result[void, cstring] =
  let wallTime = router[].getCurrentBeaconTime()
  if router[].dag.cfg.is_future_slot(blck.message.slot, wallTime):
    const reason = "Block is from a future slot"
    warn reason, blockRoot = shortLog(blck.root), blck = shortLog(blck.message)
    return err(reason)

  # proposer ownership checks
  let vindex = ValidatorIndex(blck.message.proposer_index)
  if checkValidator and (vindex in router.processor.validatorPool[]):
    warn "A validator client attempts to send a block from validator that is also managed by beacon node",
         validator_index = vindex
    return err("Block was not sent from validator that is also managed by the beacon node")

  # gossip validation
  let res = validateBeaconBlock(
      router[].dag, router[].quarantine,
      router.processor.envelopeQuarantine, blck, wallTime, {})
  if not res.isGoodForSending():
    warn "Block failed validation",
      blockRoot = shortLog(blck.root), blck = shortLog(blck.message),
      signature = shortLog(blck.signature), error = res.error()
    return err(res.error()[1])

  ok()

proc publishRouteBlock(
    router: ref MessageRouter,
    blck: ForkySignedBeaconBlock,
    fromApi: bool
): Future[void] {.async: (raises: [CancelledError]).} =
  let
    sendTime = router[].getCurrentBeaconTime()
    delay = sendTime - blck.message.slot.block_deadline(router[].dag.timeParams)
    info = if clTel() or pqTel(): GossipPublishInfo() else: nil
    res = await router[].network.broadcastBeaconBlock(blck, info)

  if not info.isNil:
    let tel = telemetry()
    notePqBlockPublished(
      blck.root, tel.at(info.invoked), tel.at(info.returned).isSet,
      info.peers)
    recordClPublication(
      ClObjectKind.BeaconBlock,
      clBlockObject(blck.message.slot, blck.root, blck.message.proposer_index),
      info.topic, info.gossipId,
      (if fromApi: ClPublishRole.ApiSubmission else: ClPublishRole.Originator),
      "proposal-" & $blck.message.slot & "-" & $blck.message.proposer_index,
      tel.at(info.handoff), tel.at(info.invoked), tel.at(info.returned),
      info.peers)

  if res.isErr():
    notice "Block not sent",
      blockRoot = shortLog(blck.root),
      blck = shortLog(blck.message),
      signature = shortLog(blck.signature),
      error = res.error()
    return

  beacon_blocks_sent.inc()
  beacon_blocks_sent_delay.observe(delay.toFloatSeconds())

  notice "Block sent",
    blockRoot = shortLog(blck.root),
    blck = shortLog(blck.message),
    signature = shortLog(blck.signature),
    delay

proc publishSidecars(
    router: ref MessageRouter,
    _: gloas.SignedBeaconBlock | pq.SignedBeaconBlock | heze.SignedBeaconBlock,
    sidecarsOpt: Opt[gloas.DataColumnSidecars]
): Future[Opt[gloas.DataColumnSidecars]] {.async: (raises: [CancelledError]).} =
  let cols = sidecarsOpt.get()
  var workers = newSeq[Future[SendResult]](len(cols))

  for i, dc in cols:
    let subnet = compute_subnet_for_data_column_sidecar(dc[].index)
    workers[i] = router[].network.broadcastDataColumnSidecar(subnet, dc)

  let resAll = await allFinished(workers)

  for i in 0..<resAll.len:
    let r = resAll[i]
    doAssert r.finished()
    if r.failed():
      notice "Data column not sent",
        data_column = shortLog(cols[i][]), error = r.error[]
    else:
      notice "Data column sent",
        data_column = shortLog(cols[i][])

  Opt.some(cols.filterIt(
    it[].index in router[].processor.gloasColumnQuarantine[].custodyMap))

proc publishSidecars(
    router: ref MessageRouter,
    _: fulu.SignedBeaconBlock,
    cols: fulu.DataColumnSidecars
): Future[Opt[fulu.DataColumnSidecarsForImport]] {.
    async: (raises: [CancelledError]).} =
  var workers = newSeq[Future[SendResult]](len(cols))

  for i, dc in cols:
    let subnet = compute_subnet_for_data_column_sidecar(dc[].index)
    workers[i] = router[].network.broadcastDataColumnSidecar(subnet, dc)

  let resAll = await allFinished(workers)

  for i in 0..<resAll.len:
    let r = resAll[i]
    doAssert r.finished()
    if r.failed():
      notice "Data column not sent",
        data_column = shortLog(cols[i][]), error = r.error[]
    else:
      notice "Data column sent",
        data_column = shortLog(cols[i][])

  # Assembled locally, so they need no KZG check on the way back in.
  Opt.some(cols.filterIt(
    it[].index in router[].processor.fuluColumnQuarantine[].custodyMap
  ).toTrustedImport())

proc addRoutedBlock(
    router: ref MessageRouter,
    blck: ForkySignedBeaconBlock,
    sidecarsOpt: SomeOptSidecars
): Future[RouteBlockResult] {.async: (raises: [CancelledError]).} =

  # The boolean we return tells the caller whether the block was integrated
  # into the chain
  let added =
    await router[].blockProcessor.addBlock(
      MsgSource.api, blck, sidecarsOpt)

  if added.isErr():
    return
      # If it's duplicate, there's an existing BlockRef to return. The block
      # shouldn't be finalized already because that requires a couple epochs
      # before occurring, so only check non-finalized resolved blockrefs.
      if added.error() != VerifierError.Duplicate:
        warn "Unable to add routed block to block pool",
          blockRoot = shortLog(blck.root), blck = shortLog(blck.message),
          signature = shortLog(blck.signature), err = added.error()
        ok(Opt.none(BlockRef))
      else:
        let blockRef = router[].dag.getBlockRef(blck.root)
        if blockRef.isErr:
          warn "Unable to add routed duplicate block to block pool",
            blockRoot = shortLog(blck.root), blck = shortLog(blck.message),
            signature = shortLog(blck.signature), err = added.error()
        ok(blockRef)

  let blockRef = router[].dag.getBlockRef(blck.root)
  if blockRef.isErr:
    warn "Block finalised while waiting for block processor",
      blockRoot = shortLog(blck.root), blck = shortLog(blck.message),
      signature = shortLog(blck.signature)

  ok(blockRef)

proc routeSignedBeaconBlock*(
    router: ref MessageRouter,
    blck: fulu.SignedBeaconBlock,
    someSidecars: SomeSidecarsToRoute,
    checkValidator: bool
): Future[RouteBlockResult] {.async: (raises: [CancelledError]).} =

  # 1. Validate
  ? router.validateRouteBlock(blck, checkValidator)

  # 2. Publish block
  await router.publishRouteBlock(blck, fromApi = checkValidator)

  # 3. Publish sidecars
  let finalSidecars = await publishSidecars(router, blck, someSidecars)

  # 4. Add block to DAG
  return await router.addRoutedBlock(blck, finalSidecars)

proc routeSignedBeaconBlock*(
    router: ref MessageRouter,
    blck: gloas.SignedBeaconBlock | pq.SignedBeaconBlock | heze.SignedBeaconBlock,
    checkValidator: bool
): Future[RouteBlockResult] {.async: (raises: [CancelledError]).} =
  ## Same as pre-Gloas block but no sidecars publishing.

  # 1. Validate
  ? router.validateRouteBlock(blck, checkValidator)

  # 2. Publish block
  await router.publishRouteBlock(blck, fromApi = checkValidator)

  # 3. Add block to DAG
  return await router.addRoutedBlock(blck, noSidecars)

proc routeAttestation*(
    router: ref MessageRouter,
    attestation: SingleAttestation,
    subnet_id: SubnetId, checkSignature, checkValidator: bool):
    Future[SendResult] {.async: (raises: [CancelledError]).} =
  ## Process and broadcast attestation - processing will register the it with
  ## the attestation pool
  block:
    let res = await router[].processor.processAttestation(
      MsgSource.api, attestation, subnet_id, checkSignature, checkValidator
    )

    if not res.isGoodForSending:
      warn "Attestation failed validation",
        attestation = shortLog(attestation), error = res.error()
      return err(res.error()[1])

  let
    sendTime = router[].processor.getCurrentBeaconTime()
    slot = attestation.data.slot
    consensusFork = router[].dag.cfg.consensusForkAtEpoch(slot.epoch)
    delay = sendTime - slot.attestation_deadline(
      router[].dag.timeParams, consensusFork)
    res = await router[].network.broadcastAttestation(subnet_id, attestation)

  if res.isOk():
    beacon_attestations_sent.inc()
    beacon_attestation_sent_delay.observe(delay.toFloatSeconds())

    info "Attestation sent",
      attestation = shortLog(attestation), delay, subnet_id
  else: # "no broadcast" is not a fatal error
    notice "Attestation not sent",
      attestation = shortLog(attestation), error = res.error()

  ok()

proc routeAttestation*(
    router: ref MessageRouter,
    attestation: SingleAttestation):
    Future[SendResult] {.async: (raises: [CancelledError]).} =
  # Compute subnet, then route attestation
  let wallTime = router[].getCurrentBeaconTime()
  if router[].dag.cfg.is_future_slot(attestation.data.slot, wallTime):
    const reason = "Attestation slot is from a future slot"
    warn reason, attestation = shortLog(attestation)
    return err(reason)
  if router[].dag.cfg.is_future_epoch(attestation.data.target.epoch, wallTime):
    const reason = "Attestation target is from a future epoch"
    warn reason, attestation = shortLog(attestation)
    return err(reason)

  let
    target = router[].dag.getBlockRef(attestation.data.target.root).valueOr:
      notice "Attempt to send attestation for unknown target",
            attestation = shortLog(attestation)
      return err(
        "Attempt to send attestation for unknown target")

    shufflingRef = router[].dag.getShufflingRef(
        target, attestation.data.target.epoch, false).valueOr:
      warn "Cannot construct shuffling for attestation, skipping send - report bug",
        target = shortLog(target),
        attestation = shortLog(attestation)
      return err("Cannot construct shuffling for attestation")
    committee_index =
      shufflingRef.get_committee_index(attestation.committee_index).valueOr:
        notice "Invalid committee index in attestation",
          attestation = shortLog(attestation)
        return err("Invalid committee index in attestation")
    subnet_id = compute_subnet_for_attestation(
      get_committee_count_per_slot(shufflingRef), attestation.data.slot,
      committee_index)

  return await router.routeAttestation(
    attestation, subnet_id, checkSignature = true, checkValidator = true)

proc routeSignedAggregateAndProof*(
    router: ref MessageRouter,
    proof: electra.SignedAggregateAndProof | gloas.SignedAggregateAndProof,
    checkSignature = true):
    Future[SendResult] {.async: (raises: [CancelledError]).} =
  ## Validate and broadcast aggregate
  if router[].dag.cfg.is_future_slot(
      proof.message.aggregate.data.slot, router[].getCurrentBeaconTime()):
    const reason = "Aggregate slot is from a future slot"
    warn reason,
      attestation = shortLog(proof.message.aggregate),
      aggregator_index = proof.message.aggregator_index
    return err(reason)

  block:
    # Because the aggregate was (most likely) produced by this beacon node,
    # we already know all attestations in it - we skip the coverage check so
    # that all processing happens anyway
    let res = await router[].processor.processSignedAggregateAndProof(
        MsgSource.api, proof, checkSignature = checkSignature,
        checkCover = false)
    if not res.isGoodForSending:
      warn "Aggregated attestation failed validation",
        attestation = shortLog(proof.message.aggregate),
        aggregator_index = proof.message.aggregator_index,
        signature = shortLog(proof.signature), error = res.error()
      return err(res.error()[1])

  let
    sendTime = router[].processor.getCurrentBeaconTime()
    slot = proof.message.aggregate.data.slot
    consensusFork = router[].dag.cfg.consensusForkAtEpoch(slot.epoch)
    delay = sendTime - slot.aggregate_deadline(
      router[].dag.timeParams, consensusFork)
    res = await router[].network.broadcastAggregateAndProof(proof)

  if res.isOk():
    beacon_aggregates_sent.inc()

    info "Aggregated attestation sent",
      attestation = shortLog(proof.message.aggregate),
      aggregator_index = proof.message.aggregator_index,
      selection_proof = shortLog(proof.message.selection_proof),
      signature = shortLog(proof.signature), delay
  else: # "no broadcast" is not a fatal error
    notice "Aggregated attestation not sent",
      attestation = shortLog(proof.message.aggregate),
      aggregator_index = proof.message.aggregator_index,
      signature = shortLog(proof.signature), error = res.error()

  ok()

proc routeSyncCommitteeMessage*(
    router: ref MessageRouter, msg: SyncCommitteeMessage,
    subcommitteeIdx: SyncSubcommitteeIndex,
    checkSignature: bool):
    Future[SendResult] {.async: (raises: [CancelledError]).} =
  if router[].dag.cfg.is_future_slot(msg.slot, router[].getCurrentBeaconTime()):
    const reason = "Sync committee message is from a future slot"
    warn reason, message = shortLog(msg)
    return err(reason)

  block:
    let res = await router[].processor.processSyncCommitteeMessage(
      MsgSource.api, msg, subcommitteeIdx, checkSignature)

    if not res.isGoodForSending:
      warn "Sync committee message failed validation",
        message = shortLog(msg), error = res.error()
      return err(res.error()[1])

  let
    sendTime = router[].processor.getCurrentBeaconTime()
    consensusFork = router[].dag.cfg.consensusForkAtEpoch(msg.slot.epoch)
    delay = sendTime -
      msg.slot.sync_committee_message_deadline(
        router[].dag.timeParams, consensusFork)

    res = await router[].network.broadcastSyncCommitteeMessage(
      msg, subcommitteeIdx)

  if res.isOk():
    beacon_sync_committee_messages_sent.inc()
    beacon_sync_committee_message_sent_delay.observe(delay.toFloatSeconds())

    info "Sync committee message sent", message = shortLog(msg), delay
  else: # "no broadcast" is not a fatal error
    notice "Sync committee message not sent",
      message = shortLog(msg), error = res.error()

  if router[].onSyncCommitteeMessage != nil:
    router[].onSyncCommitteeMessage(msg.slot)

  ok()

proc routeSyncCommitteeMessages*(
    router: ref MessageRouter, msgs: seq[SyncCommitteeMessage]):
    Future[seq[SendResult]] {.async: (raises: [CancelledError]).} =
  return withState(router[].dag.headState):
    when consensusFork >= ConsensusFork.Altair:
      var statuses = newSeq[Opt[SendResult]](len(msgs))

      let
        curPeriod = sync_committee_period(forkyState.data.slot)
        nextPeriod = curPeriod + 1

      let (keysCur, keysNxt) =
        block:
          var resCur: Table[uint64, int]
          var resNxt: Table[uint64, int]

          for index, msg in msgs:
            if msg.validator_index < lenu64(forkyState.data.validators):
              let msgPeriod = sync_committee_period(msg.slot + 1)
              if msgPeriod == curPeriod:
                resCur[msg.validator_index] = index
              elif msgPeriod == nextPeriod:
                resNxt[msg.validator_index] = index
              else:
                statuses[index] = Opt.some(
                  SendResult.err("Message's slot out of state's head range"))
            else:
              statuses[index] = Opt.some(
                SendResult.err("Incorrect validator's index"))
          if (len(resCur) == 0) and (len(resNxt) == 0):
            return statuses.mapIt(it.get())
          (resCur, resNxt)

      let (pending, indices) = block:
        var resFutures: seq[Future[SendResult]]
        var resIndices: seq[int]
        template headSyncCommittees(): auto = router[].dag.headSyncCommittees
        for subcommitteeIdx in SyncSubcommitteeIndex:
          for valKey in syncSubcommittee(
              headSyncCommittees.current_sync_committee, subcommitteeIdx):
            let index = keysCur.getOrDefault(uint64(valKey), -1)
            if index >= 0:
              resIndices.add(index)
              resFutures.add(router.routeSyncCommitteeMessage(
                msgs[index], subcommitteeIdx, true))
        for subcommitteeIdx in SyncSubcommitteeIndex:
          for valKey in syncSubcommittee(
              headSyncCommittees.next_sync_committee, subcommitteeIdx):
            let index = keysNxt.getOrDefault(uint64(valKey), -1)
            if index >= 0:
              resIndices.add(index)
              resFutures.add(router.routeSyncCommitteeMessage(
                msgs[index], subcommitteeIdx, true))
        (resFutures, resIndices)

      await allFutures(pending)

      for index, future in pending:
        if future.completed():
          let fres = future.value()
          if fres.isErr():
            statuses[indices[index]] = Opt.some(SendResult.err(fres.error()))
          else:
            statuses[indices[index]] = Opt.some(SendResult.ok())
        elif future.failed() or future.cancelled():
          let exc = future.error()
          debug "Unexpected failure while sending committee message",
            message = msgs[indices[index]], error = $exc.msg
          statuses[indices[index]] = Opt.some(SendResult.err(
            "Unexpected failure while sending committee message"))

      var res: seq[SendResult]
      for item in statuses:
        if item.isSome():
          res.add(item.get())
        else:
          res.add(SendResult.err("Message validator not in sync committee"))
      res
    else:
      var res: seq[SendResult]
      for _ in msgs:
        res.add(SendResult.err("Waiting for altair fork"))
      res

proc routeSignedContributionAndProof*(
    router: ref MessageRouter,
    msg: SignedContributionAndProof,
    checkSignature: bool):
    Future[SendResult] {.async: (raises: [CancelledError]).} =
  if router[].dag.cfg.is_future_slot(
      msg.message.contribution.slot, router[].getCurrentBeaconTime()):
    const reason = "Contribution is from a future slot"
    warn reason,
      contribution = shortLog(msg.message.contribution),
      aggregator_index = msg.message.aggregator_index
    return err(reason)

  block:
    let res = await router[].processor.processSignedContributionAndProof(
      MsgSource.api, msg)
    if not res.isGoodForSending:
      warn "Contribution failed validation",
        contribution = shortLog(msg.message.contribution),
        aggregator_index = msg.message.aggregator_index,
        selection_proof = shortLog(msg.message.selection_proof),
        signature = shortLog(msg.signature), error = res.error()
      return err(res.error()[1])

  let
    sendTime = router[].processor.getCurrentBeaconTime()
    slot = msg.message.contribution.slot
    consensusFork = router[].dag.cfg.consensusForkAtEpoch(slot.epoch)
    delay = sendTime - slot.sync_contribution_deadline(
      router[].dag.timeParams, consensusFork)

  let res = await router[].network.broadcastSignedContributionAndProof(msg)
  if res.isOk():
    beacon_sync_committee_contributions_sent.inc()
    info "Contribution sent",
      contribution = shortLog(msg.message.contribution),
      aggregator_index = msg.message.aggregator_index,
      selection_proof = shortLog(msg.message.selection_proof),
      signature = shortLog(msg.signature), delay
  else: # "no broadcast" is not a fatal error
    notice "Contribution not sent",
      contribution = shortLog(msg.message.contribution),
      aggregator_index = msg.message.aggregator_index,
      selection_proof = shortLog(msg.message.selection_proof),
      signature = shortLog(msg.signature), error = res.error()

  ok()

proc routeSignedVoluntaryExit*(
    router: ref MessageRouter, exit: SignedVoluntaryExit):
    Future[SendResult] {.async: (raises: [CancelledError]).} =
  if router[].dag.cfg.is_future_epoch(
      exit.message.epoch, router[].getCurrentBeaconTime()):
    const reason = "Voluntary exit is from a future epoch"
    warn reason, exit = shortLog(exit)
    return err(reason)

  block:
    let res =
      router[].processor[].processSignedVoluntaryExit(MsgSource.api, exit)
    if not res.isGoodForSending:
      warn "Voluntary exit failed validation",
        exit = shortLog(exit), error = res.error()
      return err(res.error()[1])

  let res = await router[].network.broadcastVoluntaryExit(exit)
  if res.isOk():
    beacon_voluntary_exits_sent.inc()
    notice "Voluntary exit sent", exit = shortLog(exit)
  else: # "no broadcast" is not a fatal error
    notice "Voluntary exit not sent", exit = shortLog(exit), error = res.error()

  ok()

proc routeAttesterSlashing*(
    router: ref MessageRouter,
    slashing:
      electra.AttesterSlashing | gloas.AttesterSlashing | pq.AttesterSlashing):
    Future[SendResult] {.async: (raises: [CancelledError]).} =
  block:
    let res =
      router[].processor[].processAttesterSlashing(MsgSource.api, slashing)
    if not res.isGoodForSending:
      warn "Attester slashing failed validation",
        slashing = shortLog(slashing), error = res.error()
      return err(res.error()[1])

  let res = await router[].network.broadcastAttesterSlashing(slashing)
  if res.isOk():
    beacon_attester_slashings_sent.inc()
    notice "Attester slashing sent", slashing = shortLog(slashing)
  else: # "no broadcast" is not a fatal error
    notice "Attester slashing not sent",
      slashing = shortLog(slashing), error = res.error()

  ok()

proc routeProposerSlashing*(
    router: ref MessageRouter, slashing: ProposerSlashing | PqProposerSlashing):
    Future[SendResult] {.async: (raises: [CancelledError]).} =
  block:
    let res =
      router[].processor[].processProposerSlashing(MsgSource.api, slashing)
    if not res.isGoodForSending:
      warn "Proposer slashing request failed validation",
        slashing = shortLog(slashing), error = res.error()
      return err(res.error()[1])

  let res = await router[].network.broadcastProposerSlashing(slashing)
  if res.isOk():
    beacon_proposer_slashings_sent.inc()
    notice "Proposer slashing sent", slashing = shortLog(slashing)
  else: # "no broadcast" is not a fatal error
    notice "Proposer slashing not sent",
      slashing = shortLog(slashing), error = res.error()

  ok()

proc routeBlsToExecutionChange*(
    router: ref MessageRouter,
    bls_to_execution_change: SignedBLSToExecutionChange):
    Future[SendResult] {.async: (raises: [CancelledError]).} =
  block:
    let res = await router.processor.processBlsToExecutionChange(
      MsgSource.api, bls_to_execution_change)
    if not res.isGoodForSending:
      warn "BLS to execution change request failed validation",
            change = shortLog(bls_to_execution_change),
            error = res.error()
      return err(res.error()[1])

  let wallEpoch =
    router[].getCurrentBeaconTime().slotOrZero(router[].dag.timeParams).epoch
  if wallEpoch < router[].dag.cfg.CAPELLA_FORK_EPOCH:
    # Broadcast hasn't failed, it just hasn't happened; desire seems to be to
    # allow queuing up BLS to execution changes.
    return ok()

  let res = await router[].network.broadcastBlsToExecutionChange(
    bls_to_execution_change)
  if res.isOk():
    notice "BLS to execution change sent",
      bls_to_execution_change = shortLog(bls_to_execution_change)
  else: # "no broadcast" is not a fatal error
    notice "BLS to execution change not sent",
      bls_to_execution_change = shortLog(bls_to_execution_change),
      error = res.error()

  ok()

proc routePayloadAttestationMessage*(
    router: ref MessageRouter,
    message: PayloadAttestationMessage,
    checkSignature = true, checkValidator = true
): Future[SendResult] {.async: (raises: [CancelledError]).} =
  if router[].dag.cfg.is_future_slot(
      message.data.slot, router[].getCurrentBeaconTime()):
    const reason = "Payload attestation is from a future slot"
    warn reason, message = shortLog(message)
    return err(reason)

  block:
    let res = await router.processor.processPayloadAttestationMessage(
      message, checkSignature = checkSignature,
      checkValidator = checkValidator)

    if not res.isGoodForSending:
      warn "Payload attestation failed validation",
        message = shortLog(message), error = res.error()
      return err(res.error()[1])

  let
    sendTime = router[].processor.getCurrentBeaconTime()
    slot = message.data.slot
    delay = sendTime -
      slot.payload_attestation_deadline(router[].dag.timeParams)
    res = await router[].network.broadcastPayloadAttestationMessage(message)

  if res.isOk():
    info "Payload attestation sent",
      message = shortLog(message), delay
  else: # "no broadcast" is not a fatal error
    notice "Payload attestation not sent",
      message = shortLog(message), error = res.error()

  ok()

proc validateAndPublishEnvelope*(
    router: ref MessageRouter,
    signedEnvelope: AnySignedExecutionPayloadEnvelope,
    local = false
): Future[Result[void, cstring]] {.async: (raises: [CancelledError]).} =
  ## ``local`` is for the envelope of a block that a validator of this node
  ## proposed.
  if router[].dag.cfg.is_future_slot(
      signedEnvelope.message.slot, router[].getCurrentBeaconTime()):
    const reason = "Envelope is from a future slot"
    warn reason, envelope = shortLog(signedEnvelope.message)
    return err(reason)

  # Validate with gossip
  let
    wallTime = router[].getCurrentBeaconTime()
    vRes = validateExecutionPayload(
      router[].dag, router[].quarantine,
      router.processor.envelopeQuarantine, signedEnvelope, wallTime)
  if not isGoodForSending(vRes):
    warn "Envelope failed validation",
      envelope = shortLog(signedEnvelope.message),
      payload = shortLog(signedEnvelope.message.payload),
      signature = shortLog(signedEnvelope.signature),
      error = vRes.error()
    return err(vRes.error()[1])

  # Publish envelope
  let
    info = if clTel(): GossipPublishInfo() else: nil
    res = await router[].network.broadcastExecutionPayloadEnvelope(
      signedEnvelope, info)
  if not info.isNil:
    let tel = telemetry()
    recordClPublication(
      ClObjectKind.Envelope,
      clEnvelopeObject(
        signedEnvelope.message.slot, signedEnvelope.message.beacon_block_root,
        signedEnvelope.message.builder_index.uint64,
        signedEnvelope.message.payload.block_hash),
      info.topic, info.gossipId,
      (if local: ClPublishRole.Originator else: ClPublishRole.ApiSubmission),
      "envelope-" & $signedEnvelope.message.slot,
      tel.at(info.handoff), tel.at(info.invoked), tel.at(info.returned),
      info.peers)
  if res.isErr():
    notice "Envelope not sent",
      envelope = shortLog(signedEnvelope.message), error = res.error()
  else:
    notice "Envelope sent",
      envelope = shortLog(signedEnvelope.message)

  ok()

proc routeExecutionPayloadEnvelope*(
    router: ref MessageRouter,
    signedBlock: gloas.SignedBeaconBlock | pq.SignedBeaconBlock | heze.SignedBeaconBlock,
    signedEnvelope: AnySignedExecutionPayloadEnvelope,
    sidecarsOpt: Opt[gloas.DataColumnSidecars],
    local = false
): Future[Result[void, cstring]] {.async: (raises: [CancelledError]).} =
  (await router.validateAndPublishEnvelope(signedEnvelope, local)).isOkOr:
    return err(error())

  # Publish sidecars
  let finalSidecars = await publishSidecars(router, signedBlock, sidecarsOpt)

  # Add envelope and sidecars to DAG
  (await router[].blockProcessor.addPayload(
      signedBlock, signedEnvelope, finalSidecars)).isOkOr:
    return err("Proposed envelope failed to add to the chain")

  ok()

proc routeProposerPreferences*(
    router: ref MessageRouter,
    signed_preferences: SignedProposerPreferences):
    Future[SendResult] {.async: (raises: [CancelledError]).} =
  block:
    let res = router.processor.processProposerPreferences(
      MsgSource.api, signed_preferences)

    if not res.isGoodForSending:
      warn "Proposer preferences failed validation",
        message = shortLog(signed_preferences), error = res.error()
      return err(res.error()[1])

  let res =
    await router[].network.broadcastProposerPreferences(signed_preferences)

  if res.isOk():
    info "Proposer preferences sent",
      proposal_slot = signed_preferences.message.proposal_slot,
      validator_index = signed_preferences.message.validator_index
  else:
    notice "Proposer preferences not sent",
      proposal_slot = signed_preferences.message.proposal_slot,
      error = res.error()

  ok()

proc routeExecutionPayloadBid*(
    router: ref MessageRouter,
    signedBid: gloas.SignedExecutionPayloadBid):
    Future[SendResult] {.async: (raises: [CancelledError]).} =
  block:
    let res =
      router[].processor[].processExecutionPayloadBid(signedBid)
    if not res.isGoodForSending:
      warn "Execution payload bid failed validation",
        bid = shortLog(signedBid.message), error = res.error()
      return err(res.error()[1])

  let res = await router[].network.broadcastExecutionPayloadBid(signedBid)
  if res.isOk():
    notice "Execution payload bid sent",
      bid = shortLog(signedBid.message)
  else:
    notice "Execution payload bid not sent",
      bid = shortLog(signedBid.message), error = res.error()

  ok()

# ----------------------------------------------------------------------------
# PQ

proc routePqAttestation*(
    router: ref MessageRouter, attestation: PqSingleAttestation,
    subnet_id: SubnetId, checkSignature, checkValidator: bool):
    Future[SendResult] {.async: (raises: [CancelledError]).} =
  ## Process and broadcast a PQ attestation - processing registers it with the
  ## PQ attestation pool
  block:
    let res = router[].processor.processPqAttestation(
      MsgSource.api, attestation, subnet_id, checkSignature, checkValidator)
    if not res.isGoodForSending:
      warn "Attestation failed validation",
        attestation = shortLog(attestation), error = res.error()
      return err(res.error()[1])

  let
    sendTime = router[].processor.getCurrentBeaconTime()
    slot = attestation.data.slot
    delay = sendTime - slot.attestation_deadline(
      router[].dag.timeParams, ConsensusFork.Pq)
    res = await router[].network.broadcastAttestation(subnet_id, attestation)

  if res.isOk():
    beacon_attestations_sent.inc()
    beacon_attestation_sent_delay.observe(delay.toFloatSeconds())
    info "Attestation sent",
      attestation = shortLog(attestation), delay, subnet_id
  else: # "no broadcast" is not a fatal error
    notice "Attestation not sent",
      attestation = shortLog(attestation), error = res.error()

  ok()

proc routePqAttestation*(
    router: ref MessageRouter, attestation: PqSingleAttestation):
    Future[SendResult] {.async: (raises: [CancelledError]).} =
  ## Compute the subnet of an attestation that did not originate here, such
  ## as one of a validator client, then check and route it
  let wallTime = router[].getCurrentBeaconTime()
  if router[].dag.cfg.is_future_slot(attestation.data.slot, wallTime):
    const reason = "Attestation slot is from a future slot"
    warn reason, attestation = shortLog(attestation)
    return err(reason)
  if router[].dag.cfg.is_future_epoch(attestation.data.target.epoch, wallTime):
    const reason = "Attestation target is from a future epoch"
    warn reason, attestation = shortLog(attestation)
    return err(reason)

  let
    target = router[].dag.getBlockRef(attestation.data.target.root).valueOr:
      notice "Attempt to send attestation for unknown target",
            attestation = shortLog(attestation)
      return err(
        "Attempt to send attestation for unknown target")

    shufflingRef = router[].dag.getShufflingRef(
        target, attestation.data.target.epoch, false).valueOr:
      warn "Cannot construct shuffling for attestation, skipping send - report bug",
        target = shortLog(target),
        attestation = shortLog(attestation)
      return err("Cannot construct shuffling for attestation")
    committee_index =
      shufflingRef.get_committee_index(attestation.committee_index).valueOr:
        notice "Invalid committee index in attestation",
          attestation = shortLog(attestation)
        return err("Invalid committee index in attestation")
    subnet_id = compute_subnet_for_attestation_pq(
      get_committee_count_per_slot(shufflingRef), attestation.data.slot,
      committee_index)

  return await router.routePqAttestation(
    attestation, subnet_id, checkSignature = true, checkValidator = true)

proc routePqSignedAggregateAndProof*(
    router: ref MessageRouter, proof: pq.SignedAggregateAndProof,
    publication: PqAggregatePublication = nil):
    Future[SendResult] {.async: (raises: [CancelledError]).} =
  ## Validate and broadcast a PQ aggregate; ``publication`` is told of the
  ## broadcast, for the measurement events
  template aggregate: untyped = proof.message.aggregate
  block:
    let res = router[].processor.processPqSignedAggregateAndProof(
      MsgSource.api, proof,
      PqAggregateOrigin(operation:
        if publication.isNil: "" else: publication.operation))
    if not res.isGoodForSending:
      warn "Aggregated attestation failed validation",
        attestation = shortLog(aggregate),
        aggregator_index = proof.message.aggregator_index,
        error = res.error()
      return err(res.error()[1])

  let
    sendTime = router[].processor.getCurrentBeaconTime()
    slot = aggregate.data.slot
    delay = sendTime - slot.aggregate_deadline(
      router[].dag.timeParams, ConsensusFork.Pq)
    info = if pqTel(): GossipPublishInfo() else: nil
    res = await router[].network.broadcastAggregateAndProof(proof, info)

  if not info.isNil:
    let
      tel = telemetry()
      invoked = tel.at(info.invoked)
      returned = tel.at(info.returned)
      id = recordPqAggregatePublication(
        proof, info.topic, info.gossipId, tel.at(info.handoff), invoked,
        returned, info.peers, info.sszBytes, info.compressedBytes,
        (if publication.isNil: 0 else: publication.committeeMembers),
        (if publication.isNil: "" else: publication.operation),
        (if publication.isNil: PqDutyRef() else: publication.duty))
    if not publication.isNil:
      publication.publication = id
      publication.invoked = invoked
      publication.accepted = id.len > 0 and returned.isSet
      publication.recipients = info.peers

  if res.isOk():
    beacon_aggregates_sent.inc()
    info "Aggregated attestation sent",
      attestation = shortLog(aggregate),
      aggregator_index = proof.message.aggregator_index,
      proof_len = proof.message.proof.len, delay
  else: # "no broadcast" is not a fatal error
    notice "Aggregated attestation not sent",
      attestation = shortLog(aggregate),
      aggregator_index = proof.message.aggregator_index,
      error = res.error()

  ok()

proc routePqWoofAggregate*(
    router: ref MessageRouter, signedHeader: pq.SignedAggregateHeader,
    proof: seq[byte], publication: PqAggregatePublication = nil):
    Future[SendResult] {.async: (raises: [CancelledError]).} =
  ## Validate a PQ aggregate of this node and disseminate it in chunks over
  ## Waggle (EIP-8529); ``publication`` is told of the broadcast
  template aggregate: untyped = signedHeader.message.aggregate
  block:
    let res = router[].processor.processPqWoofAggregate(
      MsgSource.api, signedHeader, proof, checkSignature = true,
      PqAggregateOrigin(operation:
        if publication.isNil: "" else: publication.operation))
    if not res.isGoodForSending:
      warn "Aggregated attestation failed validation",
        attestation = shortLog(aggregate),
        aggregator_index = signedHeader.message.aggregator_index,
        error = res.error()
      return err(res.error()[1])

  let
    sendTime = router[].processor.getCurrentBeaconTime()
    slot = aggregate.data.slot
    delay = sendTime - slot.aggregate_deadline(
      router[].dag.timeParams, ConsensusFork.Pq)
    info = if pqTel(): GossipPublishInfo() else: nil
    res = router[].network.broadcastPqWoofAggregate(signedHeader, proof, info)

  if not info.isNil:
    let
      tel = telemetry()
      invoked = tel.at(info.invoked)
      returned = tel.at(info.returned)
      id = recordPqWoofAggregatePublication(
        aggregate, info.topic,
        PqWoofRef(
          slot: slot.uint64,
          aggregatorIndex: signedHeader.message.aggregator_index,
          headerRoot: hash_tree_root(signedHeader.message)),
        proof.len, tel.at(info.handoff), invoked, returned, res,
        (if publication.isNil: 0 else: publication.committeeMembers),
        (if publication.isNil: "" else: publication.operation),
        (if publication.isNil: PqDutyRef() else: publication.duty))
    if not publication.isNil:
      publication.publication = id
      publication.invoked = invoked
      # As with gossip, an aggregate that WOOF took counts as published even
      # when no peer subscribes: `publishedReason` tells them apart
      publication.accepted = id.len > 0 and res.isOk
      publication.recipients =
        if res.isOk and res.get > 0:
          router[].network.woof.subscribers(info.topic).len
        else: 0

  if res.isOk():
    beacon_aggregates_sent.inc()
    info "Aggregated attestation sent over Waggle",
      attestation = shortLog(aggregate),
      aggregator_index = signedHeader.message.aggregator_index,
      proof_len = proof.len, chunk_messages = res.get, delay
  else: # "no broadcast" is not a fatal error
    notice "Aggregated attestation not sent",
      attestation = shortLog(aggregate),
      aggregator_index = signedHeader.message.aggregator_index,
      error = res.error()

  ok()

proc routePqPayloadAttestationMessage*(
    router: ref MessageRouter, message: PqPayloadAttestationMessage
): Future[SendResult] {.async: (raises: [CancelledError]).} =
  block:
    let res = router[].processor.processPqPayloadAttestationMessage(message)
    if not res.isGoodForSending:
      warn "Payload attestation failed validation",
        slot = message.data.slot,
        validator_index = message.validator_index, error = res.error()
      return err(res.error()[1])

  let
    sendTime = router[].processor.getCurrentBeaconTime()
    delay = sendTime -
      message.data.slot.payload_attestation_deadline(router[].dag.timeParams)
    res = await router[].network.broadcastPayloadAttestationMessage(message)

  if res.isOk():
    info "Payload attestation sent",
      slot = message.data.slot,
      beacon_block_root = shortLog(message.data.beacon_block_root),
      payload_present = message.data.payload_present,
      validator_index = message.validator_index, delay
  else: # "no broadcast" is not a fatal error
    notice "Payload attestation not sent",
      slot = message.data.slot, error = res.error()

  ok()

proc routePqProposerPreferences*(
    router: ref MessageRouter,
    signed_preferences: PqSignedProposerPreferences):
    Future[SendResult] {.async: (raises: [CancelledError]).} =
  block:
    let res = router[].processor.processPqProposerPreferences(
      MsgSource.api, signed_preferences)
    if not res.isGoodForSending:
      warn "Proposer preferences failed validation",
        proposal_slot = signed_preferences.message.proposal_slot,
        error = res.error()
      return err(res.error()[1])

  let res =
    await router[].network.broadcastProposerPreferences(signed_preferences)

  if res.isOk():
    info "Proposer preferences sent",
      proposal_slot = signed_preferences.message.proposal_slot,
      validator_index = signed_preferences.message.validator_index
  else:
    notice "Proposer preferences not sent",
      proposal_slot = signed_preferences.message.proposal_slot,
      error = res.error()

  ok()
