# beacon_chain
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

## The `pq` family of measurement events: aggregates as they are received,
## validated and published, the calls of the prover, and the duties of
## aggregators and proposers.
##
## https://github.com/ethDreamer/pq-measurement-spec/blob/main/spec/pq.md
##
## What this node records, and where:
##
## * `pq.aggregate_received`: when gossip hands over an aggregate, before it
##   is decoded (`eth2_network.addValidator`).
## * `pq.aggregate_processed`: when its validation ends
##   (`Eth2Processor.processPqSignedAggregateAndProof`). Validation runs where
##   the aggregate is received: there is no queue to be admitted to, and no
##   batch.
## * `pq.aggregate_publication`: around the call of the gossip library that
##   publishes an aggregate of this node (`eth2_network.broadcast`).
## * `pq.operation_admitted`, `pq.operation_completed`: one pair for each call
##   of the leanVM prover (`pq_stark.leanAggregate`).
## * `pq.duty_scheduled`, `pq.duty_completed`: the duties of the aggregators
##   and proposers among the validators of this node.
## * `pq.aggregate_traffic`: the aggregate copies that gossip delivers, each
##   second (`pq_traffic`).

import
  std/[algorithm, tables],
  ../spec/[forks, pq_stark, validator],
  ./telemetry

export telemetry, pq_stark

const
  PqCodeReceipt = "eth2_network.addValidator: start of the topic validator"
  PqCodeValidation = "Eth2Processor.processPqSignedAggregateAndProof"
  PqCodePool = "PqAttestationPool.addAggregate"
  PqCodePublish = "eth2_network.broadcast: around PubSub.publish"
  PqCodeBackend = "pq_stark.leanAggregateThread: around leanvm_aggregate"
  ProverPool = "nimbus-leanvm-prover"
  MaxTrackedDuties = 4096

type
  PqGossipReceipt* = object
    ## An aggregate that gossip handed over
    topic*: string
    gossipId*: seq[byte]
    attempt*: string
    received*: TelTime
    compressedBytes*: int
    sszBytes*: int

  PqAggregateOrigin* = object
    ## Where an aggregate of the pool came from: a gossip message, or a call
    ## of the prover of this node
    topic*: string
    gossipId*: seq[byte]
    operation*: string

  PqCommitteeNote* {.pure.} = enum
    NotChecked, MissingState, Known

  PqAggregateAttempt* = object
    ## The validation of an aggregate that gossip handed over
    active*: bool
    receipt: PqGossipReceipt
    started, finished: TelTime
    committee*: PqCommitteeNote
    committeeMembers*: int

  PqDutyRef* = object
    ## A duty of a validator of this node; none when `id` is empty
    id*: string
    slot*: Slot

  PqProveContext* = object
    ## What a call of the prover is for
    duty*: PqDutyRef
    proposalSlot*: Opt[Slot]
    forProposal*: bool
      ## The result is put into a block right away

  PqOperation = object
    id: string
    queued: TelTime
    data: TelValue
      ## What `pq.operation_admitted` said, which the completion repeats
    planCall: int

  PqSelection* = object
    ## The attestations picked for a block and where their proof came from
    time*: TelTime
    operations*: seq[string]
    reused*: seq[PqAggregateOrigin]
    records*: int
    claimsBySlot*: seq[(Slot, int)]

var
  pendingReceipt {.threadvar.}: Opt[PqGossipReceipt]
  scheduledDuties {.threadvar.}: Table[string, Slot]
  mergeAttempts {.threadvar.}: Table[Slot, int]

template pqTel*(): bool =
  telemetryEnabled(TelFamily.Pq)

func isSome*(duty: PqDutyRef): bool =
  duty.id.len > 0

# ----------------------------------------------------------------------------
# Context

proc recordPqContext*(
    network: string, genesisValidatorsRoot: Eth2Digest, genesisTime: uint64,
    slotNanos: uint64, clientCommit: string, logInvRate: int,
    proverThreads: int, proverVersion: uint32) =
  ## `pq.context`: what the other records of the process are read against.
  if not pqTel():
    return
  let tel = telemetry()
  var
    data = tmap(
      ("network", tv(network)),
      ("genesis_root", hex(genesisValidatorsRoot.data)),
      ("genesis_unix_ns", ns(genesisTime * 1_000_000_000'u64)),
      ("slot_ns", ns(slotNanos)),
      ("client_commit", tv(clientCommit)),
      ("prover_revision",
        tv("leanVM bindings-v0.19.2 17cb5cc6bb9af2321cfff3a50ccbeaf612e0113b" &
          ", protocol version " & $proverVersion)),
      ("proof_parameters", tmap(("log_inverse_rate", tv(logInvRate)))),
      ("hardware_ref", tv("deployment/" & tel.config.nodeId)),
      ("metrics_node_ref", tv(tel.config.nodeId)),
      ("schedule_ref", tv("pq.duty_scheduled")),
      ("aggregate_transports", tmap(
        ("gossipsub", tmap(
          ("identity_rule", tv(GossipIdRule)),
          ("receipt", tmap(
            ("code_location", tv(PqCodeReceipt)),
            ("decompression", tv("before")),
            ("deduplication", tv("before")))),
          ("incomplete_receive", tmap(
            ("coverage", tv("not_applicable")),
            ("code_location",
              tv("Not applicable: gossip hands over whole messages, " &
                "nothing tracks an aggregate before that.")))),
          ("publish", tmap(
            ("code_location",
              tv(PqCodePublish & ". handoff is taken before the SSZ and " &
                "snappy encoding, invoked before the call and the result " &
                "when it returns the number of peers that it started to " &
                "send the message to. Zero is what it returns when no " &
                "peer takes the topic, and also when it drops the " &
                "message: such a return is recorded as accepted with the " &
                "reason accepted_zero_recipients.")),
            ("acceptance", tv("unknown")),
            ("origin_dispatch",
              tv("Not exposed: the gossip library has no hook where the " &
                "queue of a peer takes a message. It hands the message " &
                "to its peers inside the call, between invoked and the " &
                "result.")))))))),
      ("instrumentation_revision", tv(TelemetryInstrumentationRevision)),
      ("hooks", tmap(
        ("validation_start",
          tv(PqCodeValidation & ": before validatePqAggregate, after the " &
            "check that no aggregate seen has all of the attesters. The " &
            "aggregate is validated where gossip hands it over, on the " &
            "thread of the event loop: no queue admits it, and submitted " &
            "and admission are not applicable.")),
        ("validation_finish",
          tv(PqCodeValidation & ": validatePqAggregate returned")),
        ("usable", tv(PqCodePool & " returned, the aggregate is the one " &
          "that blocks take for its committee and attestation data")),
        ("backend_start", tv(PqCodeBackend)),
        ("backend_finish", tv(PqCodeBackend)),
        ("backend_scope",
          tv("One call of leanvm_aggregate of beacon_chain/pq/leanxmss_ffi " &
            "on a thread of its own: lean_vm::aggregate with the decoding " &
            "of the request and the encoding of the proof around it, " &
            "internal waiting included. Not the wait for the earlier call " &
            "of the node, which is between queued and started.")),
        ("caller_scope",
          tv("Not recorded: the timing of a call is that of the backend.")),
        ("proof_verify_scope",
          tv("backend: one call of leanvm_verify, lean_vm verify with the " &
            "decoding of claims and proof, on the thread of the event loop.")),
        ("validation_batching", tv("individual")),
        ("validation_batch",
          tv("Not applicable: each aggregate is validated on its own, in " &
            PqCodeValidation & ".")))),
      ("unavailable", tv(newSeq[TelValue]())))
  if proverThreads > 0:
    data.add "effective_prover_threads", tv(proverThreads)
  else:
    data.fields[^1].value =
      tv(@[tv("effective_prover_threads")])
  tel.record(TelEvent.PqContext, tel.now(), data, context = true)

# ----------------------------------------------------------------------------
# Aggregates

func pqMessage*(topic: string, gossipId: openArray[byte]): TelValue =
  ## The reference to an aggregate that gossip carries: its topic and the
  ## message identifier of the gossip library.
  tmap(
    ("topic", tv(topic)), ("transport", tv("gossipsub")),
    ("gossip_message_id", hex(gossipId)))

func voteMetadata(
    aggregate: pq.Attestation, committee: PqCommitteeNote,
    committeeMembers: int): TelValue =
  ## What a decoded aggregate claims: not checked here.
  let
    committee_index = get_committee_index_one(aggregate.committee_bits)
    bits = aggregate.aggregation_bits.len
  tmap(
    ("slot", tv(aggregate.data.slot.uint64)),
    ("committee_index",
      if committee_index.isSome: tv(committee_index.get.uint64)
      else: missing("invalid_committee_bits")),
    ("attestation_data_root", hex(hash_tree_root(aggregate.data).data)),
    ("signers", tv(aggregate.aggregation_bits.countOnes())),
    ("aggregation_bits",
      if bits <= 2048:
        tmap(
          ("bit_length", tv(bits)),
          ("ssz", hex(aggregate.aggregation_bits.bytes)))
      else:
        tmap(("bit_length", tv(bits)), ("missing", tv("limit_exceeded")))),
    ("committee",
      case committee
      of PqCommitteeNote.Known:
        tmap(
          ("members", tv(committeeMembers)),
          ("state_root", missing("not_exposed")))
      of PqCommitteeNote.MissingState: missing("missing_state")
      of PqCommitteeNote.NotChecked: missing("not_checked")))

func sizesMetadata(sszBytes, compressedBytes, proofBytes: int): TelValue =
  tmap(
    ("ssz_bytes", tv(sszBytes)),
    ("compressed_payload_bytes", tv(compressedBytes)),
    ("proof_bytes", tv(proofBytes)))

func notAdmitted(): TelValue =
  ## The admission of work that no queue stands before.
  tmap(("outcome", tv("not_applicable")))

proc recordPqAggregateReceived*(
    topic: string, gossipId: seq[byte], received: TelTime,
    compressedBytes: int) =
  ## `pq.aggregate_received`, and remember the receipt for the validation
  ## that follows.
  if not pqTel():
    return
  let
    tel = telemetry()
    receipt = PqGossipReceipt(
      topic: topic, gossipId: gossipId, attempt: tel.newId("aggregate"),
      received: received, compressedBytes: compressedBytes)
  tel.record(TelEvent.PqAggregateReceived, received, tmap(
    ("message", pqMessage(topic, gossipId)),
    ("attempt", tel.reference(receipt.attempt)),
    ("received", tel.point(received))))
  pendingReceipt = Opt.some receipt

proc recordPqAggregateMalformed*() =
  ## The aggregate last received does not decode: its validation ends there.
  if not pqTel() or pendingReceipt.isNone:
    return
  let
    tel = telemetry()
    receipt = pendingReceipt.get
  pendingReceipt.reset()
  let closed = tel.now()
  tel.record(TelEvent.PqAggregateProcessed, closed, tmap(
    ("message", pqMessage(receipt.topic, receipt.gossipId)),
    ("attempt", tel.reference(receipt.attempt)),
    ("receipt_attempt", tel.reference(receipt.attempt)),
    ("submitted", missing("not_applicable")),
    ("admission", notAdmitted()),
    ("started", missing("not_reached")),
    ("finished", missing("not_reached")),
    ("usable", missing("not_reached")),
    ("outcome", tv("rejected")),
    ("decision_stage", tv("decode")),
    ("reason", tv("decode_error")),
    ("pool_outcome", tv("not_applicable")),
    ("metadata_status", tv("malformed")),
    ("closed", tel.closure(closed))))

proc setPqAggregateDecoded*(sszBytes: int) =
  ## The aggregate last received decoded from ``sszBytes`` bytes.
  if pendingReceipt.isSome:
    pendingReceipt.get.sszBytes = sszBytes

proc beginPqAggregateAttempt*(fromGossip: bool): PqAggregateAttempt =
  ## The validation of the aggregate last received begins; an aggregate that
  ## did not come from gossip has no receipt and is not recorded.
  if not pqTel() or not fromGossip or pendingReceipt.isNone:
    pendingReceipt.reset()
    return PqAggregateAttempt()
  let receipt = pendingReceipt.get
  pendingReceipt.reset()
  PqAggregateAttempt(active: true, receipt: receipt)

proc validationStarted*(attempt: var PqAggregateAttempt) =
  if attempt.active:
    resetProofVerifyNanos()
    attempt.started = telemetry().now()

proc validationFinished*(attempt: var PqAggregateAttempt) =
  if attempt.active:
    attempt.finished = telemetry().now()

func origin*(attempt: PqAggregateAttempt): PqAggregateOrigin =
  if attempt.active:
    PqAggregateOrigin(
      topic: attempt.receipt.topic, gossipId: attempt.receipt.gossipId)
  else:
    PqAggregateOrigin()

proc finish*(
    attempt: var PqAggregateAttempt, aggregate: pq.Attestation,
    proofBytes: int, outcome, stage, reason, poolOutcome: string) =
  ## `pq.aggregate_processed`: the aggregate was decided on with ``outcome``
  ## at ``stage``; with the pool outcome `inserted`, the aggregate is usable
  ## from now on.
  if not attempt.active:
    return
  attempt.active = false
  let
    tel = telemetry()
    closed = tel.now()
    receipt = attempt.receipt
    verifyNanos = lastProofVerifyNanos()
  var data = tmap(
    ("message", pqMessage(receipt.topic, receipt.gossipId)),
    ("attempt", tel.reference(receipt.attempt)),
    ("receipt_attempt", tel.reference(receipt.attempt)),
    # Validation follows the receipt at once, where the aggregate was handed
    # over: no queue stands before it
    ("submitted", missing("not_applicable")),
    ("admission", notAdmitted()),
    ("started", tel.pointOr(attempt.started, "not_reached")),
    ("finished", tel.pointOr(attempt.finished, "not_reached")),
    ("usable",
      if poolOutcome == "inserted": tel.point(closed)
      elif poolOutcome == "already_available": missing("not_applicable")
      else: missing("not_reached")),
    ("outcome", tv(outcome)),
    ("decision_stage", tv(stage)),
    ("reason", tv(reason)),
    ("pool_outcome", tv(poolOutcome)),
    ("metadata_status", tv("decoded")),
    ("vote", voteMetadata(
      aggregate, attempt.committee, attempt.committeeMembers)),
    ("sizes", sizesMetadata(
      receipt.sszBytes, receipt.compressedBytes, proofBytes)),
    ("closed", tel.closure(closed)))
  if attempt.started.isSet and verifyNanos > 0:
    data.add "proof_verify_ns", ns(verifyNanos)
    data.add "proof_verify_scope", tv("backend")
  tel.record(TelEvent.PqAggregateProcessed, closed, data)

# ----------------------------------------------------------------------------
# Duties

proc pqCommitteeDuty*(
    slot: Slot, committee_index: CommitteeIndex,
    validator_index: ValidatorIndex): PqDutyRef =
  PqDutyRef(
    id: "committee-" & $slot & "-" & $committee_index.uint64 & "-" &
      $validator_index.uint64,
    slot: slot)

proc pqProposalDuty*(slot: Slot, validator_index: ValidatorIndex): PqDutyRef =
  PqDutyRef(
    id: "proposal-" & $slot & "-" & $validator_index.uint64, slot: slot)

proc pruneDuties(wallSlot: Slot) =
  if scheduledDuties.len > MaxTrackedDuties:
    var old: seq[string]
    for id, slot in scheduledDuties:
      if slot + 2 < wallSlot:
        old.add id
    for id in old:
      scheduledDuties.del id
    if scheduledDuties.len > MaxTrackedDuties:
      # Nothing to drop but duties to come: start over, they are told again
      telemetry().evicted(TelEvent.PqDutyScheduled, scheduledDuties.len)
      scheduledDuties.clear()
  var oldSlots: seq[Slot]
  for slot in mergeAttempts.keys:
    if slot + 2 < wallSlot:
      oldSlots.add slot
  for slot in oldSlots:
    mergeAttempts.del slot

proc isScheduled*(duty: PqDutyRef): bool =
  duty.id in scheduledDuties

proc recordPqCommitteeDutyScheduled*(
    duty: PqDutyRef, wallSlot: Slot, collectionUnixNs, publishUnixNs: uint64,
    position: uint64, committee_index: CommitteeIndex,
    committeeMembers, committeesPerSlot: int) =
  ## `pq.duty_scheduled` of an aggregator, the first time it is known.
  if not pqTel() or duty.isScheduled or committeeMembers < 1:
    return
  pruneDuties(wallSlot)
  scheduledDuties[duty.id] = duty.slot
  let
    tel = telemetry()
    known = tel.now()
  tel.record(TelEvent.PqDutyScheduled, known, tmap(
    ("duty", tel.reference(duty.id)),
    ("revision", tv(0)),
    ("kind", tv("committee")),
    ("slot", tv(duty.slot.uint64)),
    ("known", tel.point(known)),
    ("collection_unix_ns", ns(collectionUnixNs)),
    ("scheduled_publish_unix_ns", ns(publishUnixNs)),
    ("aggregator_position", tv(position)),
    ("committee_index", tv(committee_index.uint64)),
    ("committee_members", tv(committeeMembers)),
    ("committees_per_slot", tv(committeesPerSlot))))

proc recordPqProposalDutyScheduled*(
    duty: PqDutyRef, wallSlot: Slot, publishUnixNs: uint64) =
  ## `pq.duty_scheduled` of a proposer, the first time it is known.
  if not pqTel() or duty.isScheduled:
    return
  pruneDuties(wallSlot)
  scheduledDuties[duty.id] = duty.slot
  let
    tel = telemetry()
    known = tel.now()
  tel.record(TelEvent.PqDutyScheduled, known, tmap(
    ("duty", tel.reference(duty.id)),
    ("revision", tv(0)),
    ("kind", tv("proposal")),
    ("slot", tv(duty.slot.uint64)),
    ("known", tel.point(known)),
    ("scheduled_publish_unix_ns", ns(publishUnixNs))))

proc recordPqCommitteeDutyCompleted*(
    duty: PqDutyRef, outcome, reason: string,
    collectionClosed: TelTime, availableSigners, selectedSigners: Opt[int],
    publication: string, publishedAt: TelTime) =
  ## `pq.duty_completed` of an aggregator.
  if not pqTel() or not duty.isScheduled:
    return
  let
    tel = telemetry()
    terminal = tel.now()
  var data = tmap(
    ("duty", tel.reference(duty.id)),
    ("revision", tv(0)),
    ("kind", tv("committee")),
    ("slot", tv(duty.slot.uint64)),
    ("terminal", tel.point(terminal)),
    ("outcome", tv(outcome)),
    ("reason", tv(reason)),
    ("collection_closed", tel.pointOr(collectionClosed, "not_reached")))
  if availableSigners.isSome:
    data.add "available_signers", tv(availableSigners.get)
  if selectedSigners.isSome:
    data.add "selected_signers", tv(selectedSigners.get)
  if publication.len > 0:
    data.add "publication", tel.reference(publication)
  if publishedAt.isSet:
    data.add "published_at", tel.point(publishedAt)
  tel.record(TelEvent.PqDutyCompleted, terminal, data)

proc recordPqProposalDutyCompleted*(
    duty: PqDutyRef, outcome, reason: string,
    selection: PqSelection, parentRoot: Opt[Eth2Digest],
    publishedAt: TelTime) =
  ## `pq.duty_completed` of a proposer.
  if not pqTel() or not duty.isScheduled:
    return
  let
    tel = telemetry()
    terminal = tel.now()
  var
    operations: seq[TelValue]
    reused: seq[TelValue]
    claims: seq[TelValue]
  for operation in selection.operations:
    operations.add tel.reference(operation)
  for origin in selection.reused:
    if origin.gossipId.len > 0:
      reused.add pqMessage(origin.topic, origin.gossipId)
    elif origin.operation.len > 0:
      operations.add tel.reference(origin.operation)
  for (slot, count) in selection.claimsBySlot:
    claims.add tmap(("slot", tv(slot.uint64)), ("claims", tv(count)))
  var data = tmap(
    ("duty", tel.reference(duty.id)),
    ("revision", tv(0)),
    ("kind", tv("proposal")),
    ("slot", tv(duty.slot.uint64)),
    ("terminal", tel.point(terminal)),
    ("outcome", tv(outcome)),
    ("reason", tv(reason)),
    ("selection_time", tel.pointOr(selection.time, "not_reached")),
    ("selected_operations", tv(operations)),
    ("reused_messages", tv(reused)))
  if parentRoot.isSome:
    data.add "parent_root", hex(parentRoot.get.data)
  if selection.time.isSet:
    data.add "attestation_records", tv(selection.records)
    data.add "claims_by_slot", tv(claims)
  if publishedAt.isSet:
    data.add "published_at", tel.point(publishedAt)
  tel.record(TelEvent.PqDutyCompleted, terminal, data)

# ----------------------------------------------------------------------------
# Publication

proc recordPqAggregatePublication*(
    msg: pq.SignedAggregateAndProof, topic: string, gossipId: seq[byte],
    handoff, invoked, returned: TelTime, peers: int,
    sszBytes, compressedBytes, committeeMembers: int, operation: string,
    duty: PqDutyRef): string =
  ## `pq.aggregate_publication`: the gossip library was asked to publish the
  ## aggregate and answered that it sent it to ``peers`` peers. Returns the
  ## identifier of the publication.
  if not pqTel() or not invoked.isSet:
    return ""
  let
    tel = telemetry()
    publication = tel.newId("publication")
    closed = tel.now()
  var data = tmap(
    ("message", pqMessage(topic, gossipId)),
    ("publication", tel.reference(publication)),
    ("invoked", tel.point(invoked)),
    ("origin_dispatch", missing("not_exposed")),
    ("result", tel.publicationResult(invoked, returned, peers)),
    ("metadata_status", tv("decoded")),
    ("vote", voteMetadata(
      msg.message.aggregate,
      if committeeMembers > 0: PqCommitteeNote.Known
      else: PqCommitteeNote.NotChecked,
      committeeMembers)),
    ("sizes", sizesMetadata(
      sszBytes, compressedBytes, msg.message.proof.len)),
    ("closed", tel.closure(
      closed, if returned.isSet: "resolved" else: "interrupted")))
  if returned.isSet:
    data.add "recipient_count", tv(peers)
  if handoff.isSet:
    data.add "handoff", tel.point(handoff)
  if operation.len > 0:
    data.add "operation", tel.reference(operation)
  if duty.isSome and duty.isScheduled:
    data.add "duty", tel.reference(duty.id)
    data.add "duty_revision", tv(0)
  tel.record(TelEvent.PqAggregatePublication, closed, data)
  publication

# ----------------------------------------------------------------------------
# Calls of the prover

type
  PqProveKind {.pure.} = enum
    Committee, Merge

  PqProveObserver* = ref object
    ## Records the calls of the prover that `observer` is told of, and keeps
    ## the identifiers of those that proved.
    observer*: ProveObserver
    operations*: seq[string]
      ## The calls that ended with a proof, in order

proc purpose(context: PqProveContext): string =
  if context.duty.isSome and context.duty.isScheduled:
    if context.proposalSlot.isSome: "proposal_preparation"
    else: "committee_duty"
  else:
    "reusable_preparation"

func mergeCalls(children: int): int =
  ## The calls of the prover that merging ``children`` proofs takes, as
  ## `mergeProofs` does it.
  var
    level = children
    res = 0
  while level > 1:
    res += level div MaxChildrenPerAggregate
    if level mod MaxChildrenPerAggregate > 1:
      inc res
    level = (level + MaxChildrenPerAggregate - 1) div MaxChildrenPerAggregate
  res

proc newProveObserver(
    kind: PqProveKind, context: PqProveContext,
    workload: TelValue, plan: string, planCalls: int): PqProveObserver =
  ## An observer that records a pair of operation events for each call, with
  ## ``workload`` and what the call adds to it. The plan that the calls are
  ## part of is done with call ``planCalls``.
  let
    tel = telemetry()
    res = PqProveObserver(observer: ProveObserver())
    purpose = context.purpose
  var
    pending: Table[uint64, PqOperation]
    calls = 0
    attempts = 0

  res.observer.queued = proc(call: ProveCall): uint64 =
    inc calls
    let
      operation = PqOperation(
        id: tel.newId("operation"), queued: tel.at(call.queued))
      number = uint64(calls)
    var load = workload
    load.add "purpose", tv(purpose)
    if context.proposalSlot.isSome:
      load.add "proposal_slot", tv(context.proposalSlot.get.uint64)
    if kind == PqProveKind.Merge:
      let slot = context.proposalSlot.get(Slot(0))
      attempts = mergeAttempts.getOrDefault(slot) + 1
      mergeAttempts[slot] = attempts
      load.add "input_proofs", tv(call.inputProofs)
      load.add "raw_signatures", tv(call.rawSignatures)
      load.add "attempt_index", tv(attempts)
      load.add "plan", tel.reference(plan)
      load.add "plan_call_index", tv(calls)
    var data = tmap(
      ("operation", tel.reference(operation.id)),
      ("workload", load),
      ("queued", tel.point(operation.queued)),
      ("submission_concurrency", tmap(
        ("sampled", tel.point(operation.queued)),
        ("pool", tv(ProverPool)),
        ("active_jobs_excluding_self", tv(call.activeCalls)),
        ("queued_jobs_excluding_self", tv(call.waitingCalls)))))
    if purpose != "reusable_preparation":
      data.add "duty", tel.reference(context.duty.id)
      data.add "duty_revision", tv(0)
    tel.record(TelEvent.PqOperationAdmitted, operation.queued, data)
    var kept = operation
    kept.data = data
    kept.planCall = calls
    pending[number] = kept
    number

  res.observer.finished = proc(call: uint64, outcome: ProveResult) =
    var operation: PqOperation
    if not pending.pop(call, operation):
      return
    let
      terminal = tel.now()
      started =
        if outcome.started.isSome: tel.point(tel.at(outcome.started.get))
        else: missing("not_reached")
      finished =
        if outcome.backendFinished.isSome:
          tel.point(tel.at(outcome.backendFinished.get))
        else: missing("not_reached")
    var data = operation.data
    data.add "started", started
    data.add "backend_finished", finished
    data.add "ready",
      if outcome.proved: tel.point(terminal) else: missing("not_reached")
    data.add "terminal", tel.point(terminal)
    data.add "timing_scope", tv("backend")
    data.add "outcome", tv(
      if outcome.proved: "success"
      elif outcome.cancelled: "cancelled"
      else: "failed")
    data.add "reason", tv(
      if outcome.proved: "none"
      elif outcome.cancelled: "other"
      else: "backend_error")
    if outcome.proved:
      data.add "output_proof_bytes", tv(outcome.proofBytes)
      let last = operation.planCall >= planCalls
      data.add "ready_kind", tv(
        if kind == PqProveKind.Committee: "committee"
        elif not last: "intermediate"
        elif context.forProposal: "proposal"
        else: "reusable")
      if kind == PqProveKind.Merge and last:
        data.add "plan_ready", tel.point(terminal)
      res.operations.add operation.id
    tel.record(TelEvent.PqOperationCompleted, terminal, data)
  res

proc pqCommitteeProveObserver*(
    context: PqProveContext, vote_slot: Slot, committee_index: CommitteeIndex,
    committeesPerSlot, committeeMembers, signatures: int): PqProveObserver =
  ## The observer of the proof of the signatures of a committee; `nil` when
  ## the events are off.
  if not pqTel():
    return nil
  var context = context
  # A committee proof for a proposal is not made by this node
  context.proposalSlot = Opt.none(Slot)
  newProveObserver(
    PqProveKind.Committee, context,
    tmap(
      ("kind", tv("committee")),
      ("vote_slot", tv(vote_slot.uint64)),
      ("committee_index", tv(committee_index.uint64)),
      ("committees_per_slot", tv(max(1, committeesPerSlot))),
      ("committee_members", tv(max(1, committeeMembers))),
      ("signatures", tv(signatures))),
    "", 1)

proc pqMergeProveObserver*(
    context: PqProveContext, voteSlots: openArray[Slot],
    inputMessages, children: int): PqProveObserver =
  ## The observer of the merge of the proofs of the attestations of a block;
  ## `nil` when the events are off.
  if not pqTel():
    return nil
  let tel = telemetry()
  var
    slots: seq[uint64]
    values: seq[TelValue]
  for slot in voteSlots:
    if slot.uint64 notin slots:
      slots.add slot.uint64
  slots.sort()
  for slot in slots:
    values.add tv(slot)
  newProveObserver(
    PqProveKind.Merge, context,
    tmap(
      ("kind", tv("merge")),
      ("vote_slots", tv(values)),
      ("input_messages", tv(max(1, inputMessages))),
      ("sequence", tel.reference(
        "proposal-" & $context.proposalSlot.get(Slot(0))))),
    tel.newId("plan"), mergeCalls(children))

type
  PqAggregatePublication* = ref object
    ## What the aggregator duty tells the publication of its aggregate, and
    ## what it gets back
    duty*: PqDutyRef
    operation*: string
    committeeMembers*: int
    publication*: string
    invoked*: TelTime
    accepted*: bool
      ## The gossip library took the aggregate
    recipients*: int

var lastBlockPublished {.threadvar.}: tuple[
  root: Eth2Digest, invoked: TelTime, accepted: bool, recipients: int]

proc notePqBlockPublished*(
    root: Eth2Digest, invoked: TelTime, accepted: bool, recipients: int) =
  ## The block ``root`` was handed to gossip at ``invoked``, which took it
  ## when ``accepted`` and sent it to ``recipients`` peers.
  lastBlockPublished = (root, invoked, accepted, recipients)

proc pqBlockPublished*(root: Eth2Digest):
    tuple[invoked: TelTime, accepted: bool, recipients: int] =
  ## When the block ``root`` was handed to gossip, if it was the last one.
  if lastBlockPublished.root == root:
    (lastBlockPublished.invoked, lastBlockPublished.accepted,
     lastBlockPublished.recipients)
  else:
    (TelTime(), false, 0)

func publishedReason*(recipients: int): string =
  ## The reason of a duty whose message the gossip library took.
  if recipients > 0: "none" else: "accepted_zero_recipients"

func inner*(observer: PqProveObserver): ProveObserver =
  if observer.isNil: nil else: observer.observer

func lastOperation*(observer: PqProveObserver): string =
  ## The call that made the proof; empty when there was none.
  if observer.isNil or observer.operations.len == 0: ""
  else: observer.operations[^1]
