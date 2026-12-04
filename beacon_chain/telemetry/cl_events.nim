# beacon_chain
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

## The `cl` family of measurement events: beacon blocks and execution payload
## envelopes as they are published, received, validated and imported.
##
## https://github.com/ethDreamer/pq-measurement-spec/blob/main/spec/cl.md
## https://github.com/ethDreamer/pq-measurement-spec/blob/main/spec/cl-stages.md
##
## What this node records, and where:
##
## * `eth.cl.object_received`: when gossip hands over a block or an envelope,
##   before it is decoded (`eth2_network.addValidator`). Objects that come
##   over request/response or the REST API have no receipt.
## * `eth.cl.object_processed`: when the gossip validation of the object ends
##   (`Eth2Processor.processSignedBeaconBlock`,
##   `Eth2Processor.processExecutionPayloadEnvelope`). The object is decoded
##   and validated where it is received: there is no queue to be admitted
##   to. The import follows on its own and is not part of this record.
## * `eth.cl.object_publication`: around the call of the gossip library that
##   publishes a block or an envelope (`eth2_network.broadcast`).
## * `eth.cl.object_stage`: the import of a block (`BlockProcessor.storeBlock`)
##   and, for an envelope, the answer of the execution client, the check of
##   its data columns and its import (`BlockProcessor.storePayload`), whatever
##   way the object came.

import
  std/[strutils, tables],
  ../spec/datatypes/base,
  ./telemetry

export telemetry, base

const
  MaxTrackedObjects = 4096
  ClCodeReceipt = "eth2_network.addValidator: start of the topic validator"

type
  ClObjectKind* {.pure.} = enum
    BeaconBlock = "beacon_block"
    Envelope = "execution_payload_envelope"

  ClReceipt* = object
    ## An object that gossip handed over, up to its decoding
    kind*: ClObjectKind
    receipt*: string
    message*: TelValue
    received*: TelTime
    decodeStarted*: TelTime
    decodeFinished*: TelTime

  ClAttempt* = object
    ## The gossip validation of an object
    active*: bool
    receipt: ClReceipt
    attempt: string
    validationStarted: TelTime
    validationFinished: TelTime

  ClRelated = object
    receipt, attempt: string
    message: TelValue

  ClPublishRole* {.pure.} = enum
    Originator = "originator"
    ApiSubmission = "api_submission"

var
  pendingReceipts {.threadvar.}: array[ClObjectKind, Opt[ClReceipt]]
  executionApplies {.threadvar.}: bool
    ## An execution client is there to answer for the payload of an envelope
  accepted {.threadvar.}:
    array[ClObjectKind, OrderedTable[Eth2Digest, ClRelated]]

template clTel*(): bool =
  telemetryEnabled(TelFamily.Cl)

func clBlockObject*(
    slot: Slot, blockRoot: Eth2Digest, proposerIndex: uint64): TelValue =
  tmap(
    ("kind", tv($ClObjectKind.BeaconBlock)),
    ("slot", tv(slot.uint64)),
    ("beacon_block_root", hex(blockRoot.data)),
    ("proposer_index", tv(proposerIndex)))

func clEnvelopeObject*(
    slot: Slot, blockRoot: Eth2Digest, builderIndex: uint64,
    executionBlockHash: Eth2Digest): TelValue =
  ## The root of the signed envelope is not computed for the events: an
  ## envelope is large.
  tmap(
    ("kind", tv($ClObjectKind.Envelope)),
    ("slot", tv(slot.uint64)),
    ("beacon_block_root", hex(blockRoot.data)),
    ("builder_index", tv($builderIndex)),
    ("execution_block_hash", hex(executionBlockHash.data)),
    ("signed_envelope_root", missing("not_exposed")))

func clMessage*(topic: string, gossipId: openArray[byte]): TelValue =
  ## The gossip message of an object; its identifier is not there when the
  ## gossip library did not leave it behind.
  if gossipId.len > 0:
    tmap(("topic", tv(topic)), ("gossip_id", hex(gossipId)))
  else:
    missing("not_exposed")

# ----------------------------------------------------------------------------
# Context

proc recordClContext*(
    genesisValidatorsRoot: Eth2Digest, genesisTime, slotNanos: uint64,
    clientRevision: string, hasExecutionClient: bool) =
  ## `eth.cl.context`: what the other records of the family are read against.
  if not clTel():
    return
  let tel = telemetry()

  func hook(status, description: string): TelValue =
    tmap(("status", tv(status)), ("description", tv(description)))

  func coverage(kind: ClObjectKind): TelValue =
    let envelope = kind == ClObjectKind.Envelope
    tmap(
      ("object_kind", tv($kind)),
      ("hooks", tmap(
        ("handoff", hook("available",
          "eth2_network.broadcast: before the SSZ and snappy encoding")),
        ("network_result", hook("available",
          "eth2_network.broadcast: around PubSub.publish, which returns " &
          "the number of peers that the message was sent to once it has " &
          "queued it for them. Zero is what it returns when no peer takes " &
          "the topic, and also when it drops the message: such a return is " &
          "recorded as accepted with the reason accepted_zero_recipients")),
        ("receipt", hook("available",
          ClCodeReceipt & ", after the gossip library has decompressed the " &
          "message for its identifier and dropped duplicates")),
        ("decode", hook("available",
          "eth2_network.addValidator: snappy and SSZ decoding")),
        ("validation", hook("available",
          (if envelope:
            "Eth2Processor.processExecutionPayloadEnvelope: around " &
            "validateExecutionPayload"
          else:
            "Eth2Processor.processSignedBeaconBlock: around " &
            "validateBeaconBlock") &
          ", all of the gossip rules on the decoded object, with the reads " &
          "of state that they need. It runs where gossip hands the object " &
          "over, on the thread of the event loop, after the decoding: no " &
          "queue admits it")),
        ("import", hook("available",
          if envelope:
            "BlockProcessor.storePayload: addHeadExecutionPayload returned"
          else:
            "BlockProcessor.storeBlock: addHeadBlockWithParent returned")),
        ("payload_available",
          if envelope:
            hook("available",
              "BlockProcessor.storePayload: verifySidecars returned. The " &
              "envelope is taken up once its data columns are there, and " &
              "they are checked after the execution client has answered: " &
              "this is not a time of data availability on its own")
          else:
            hook("not_applicable", "A block carries no payload")),
        ("execution_validation",
          if not envelope:
            hook("not_applicable", "A block carries no payload")
          elif hasExecutionClient:
            hook("available",
              "BlockProcessor.getExecutionValidity: the answer of " &
              "engine_newPayload, before it is mapped to a status of the " &
              "block")
          else:
            hook("not_applicable", "No execution client is configured")))),
      ("receipt_after_decompression", tv("yes")),
      ("receipt_after_deduplication", tv("yes")),
      ("receipt_after_validation_queue", tv("no")),
      ("receive_sources", tv(@[tv("gossip")])),
      ("publication_roles", tv(@[
        tv($ClPublishRole.Originator), tv($ClPublishRole.ApiSubmission)])))

  executionApplies = hasExecutionClient
  tel.record(TelEvent.ClContext, tel.now(), tmap(
    ("chain", tmap(
      ("genesis_validators_root", hex(genesisValidatorsRoot.data)),
      ("genesis_time_unix_seconds", tv(genesisTime)),
      ("slot_duration_ns", ns(slotNanos)))),
    ("client_revision", tv(clientRevision)),
    ("instrumentation_revision", tv(TelemetryInstrumentationRevision)),
    ("protocol", tv("gossipsub")),
    ("protocol_variant", tv("nim-libp2p gossipsub v1.2")),
    ("gossip_id_rule",
      tv("consensus-specs altair: SHA256(MESSAGE_DOMAIN_VALID_SNAPPY + " &
        "uint64_le(len(topic)) + topic + snappy_decompress(data))[:20]")),
    ("deployment_ref", tv("deployment/" & tel.config.nodeId)),
    ("clock", tmap(
      ("source_process_id", tv(tel.processId)),
      ("wall_resolution_ns", ns(1)),
      ("monotonic_resolution_ns", ns(1)),
      ("monotonic_origin", tv("start of the measurement events")))),
    ("coverage", tv(@[
      coverage(ClObjectKind.BeaconBlock), coverage(ClObjectKind.Envelope)])),
    ("limits", tmap(
      ("dedup_slots", tv(64)),
      ("max_tracked_receipts", tv(MaxTrackedObjects)),
      ("summary_timeout_slots", tv(2))))), context = true)

# ----------------------------------------------------------------------------
# Receipt and validation

proc recordClReceived*(
    kind: ClObjectKind, topic: string, gossipId: openArray[byte],
    received: TelTime) =
  ## `eth.cl.object_received`, and remember the receipt for the decoding and
  ## the validation that follow.
  if not clTel():
    return
  let
    tel = telemetry()
    receipt = ClReceipt(
      kind: kind, receipt: tel.newId("receipt"),
      message: clMessage(topic, gossipId), received: received)
  tel.record(TelEvent.ClObjectReceived, received, tmap(
    ("receipt", tel.reference(receipt.receipt)),
    ("object_kind", tv($kind)),
    ("message", receipt.message),
    ("source", tv("gossip")),
    ("received", tel.point(received))))
  pendingReceipts[kind] = Opt.some receipt
  pendingReceipts[kind].get.decodeStarted = tel.now()

proc processed(
    tel: Telemetry, receipt: ClReceipt, attempt: string, objectValue: TelValue,
    validationStarted, validationFinished: TelTime,
    outcome, reason: string) =
  let
    closed = tel.now()
    envelope = receipt.kind == ClObjectKind.Envelope
  tel.record(TelEvent.ClObjectProcessed, closed, tmap(
    ("attempt", tel.reference(attempt)),
    ("receipt", tel.reference(receipt.receipt)),
    ("object_kind", tv($receipt.kind)),
    ("object", objectValue),
    ("message", receipt.message),
    # The object is decoded and validated where it was handed over: no queue
    # stands before that
    ("submitted", missing("not_applicable")),
    ("admission", tmap(("outcome", tv("not_applicable")))),
    ("decode_started", tel.pointOr(receipt.decodeStarted, "not_reached")),
    ("decode_finished", tel.pointOr(receipt.decodeFinished, "not_reached")),
    ("validation_started", tel.pointOr(validationStarted, "not_reached")),
    ("validation_finished", tel.pointOr(validationFinished, "not_reached")),
    ("outcome", tv(outcome)),
    ("reason", tv(reason)),
    ("closed", tel.closure(closed)),
    # The import of the object and what follows it are recorded as stages:
    # they come after the validation has ended
    ("readiness_gaps", tmap(
      ("import", tv("not_reached")),
      ("data_availability", tv(
        if envelope: "not_reached" else: "not_applicable")),
      ("execution", tv(
        if envelope and executionApplies: "not_reached"
        else: "not_applicable"))))))

proc recordClDecodeFailed*(kind: ClObjectKind) =
  ## The object last received does not decode: its processing ends there.
  if not clTel() or pendingReceipts[kind].isNone:
    return
  let tel = telemetry()
  var receipt = pendingReceipts[kind].get
  pendingReceipts[kind].reset()
  receipt.decodeFinished = tel.now()
  tel.processed(
    receipt, tel.newId("attempt"), missing("not_decoded"), TelTime(),
    TelTime(), "decode_error", "decode_error")

proc setClDecoded*(kind: ClObjectKind) =
  ## The object last received decoded.
  if pendingReceipts[kind].isSome:
    pendingReceipts[kind].get.decodeFinished = telemetry().now()

proc beginClAttempt*(kind: ClObjectKind, fromGossip: bool): ClAttempt =
  ## The gossip validation of the object last received begins; an object that
  ## did not come from gossip has no receipt and is not recorded.
  if not clTel() or not fromGossip or pendingReceipts[kind].isNone:
    pendingReceipts[kind].reset()
    return ClAttempt()
  let
    tel = telemetry()
    receipt = pendingReceipts[kind].get
  pendingReceipts[kind].reset()
  ClAttempt(
    active: true, receipt: receipt, attempt: tel.newId("attempt"),
    validationStarted: tel.now())

proc validated*(attempt: var ClAttempt) =
  if attempt.active:
    attempt.validationFinished = telemetry().now()

proc finish*(
    attempt: var ClAttempt, objectValue: TelValue, root: Eth2Digest,
    outcome, reason: string) =
  ## `eth.cl.object_processed`: the validation ended with ``outcome``. The
  ## import of an accepted object is the work of this attempt: its stages
  ## refer to it.
  if not attempt.active:
    return
  attempt.active = false
  let tel = telemetry()
  if not attempt.validationFinished.isSet:
    attempt.validationFinished = tel.now()
  tel.processed(
    attempt.receipt, attempt.attempt, objectValue, attempt.validationStarted,
    attempt.validationFinished, outcome, reason)
  if outcome == "accepted":
    template table: untyped = accepted[attempt.receipt.kind]
    if table.len >= MaxTrackedObjects:
      # The stages of the oldest object go without their references
      var oldest: Eth2Digest
      for key in table.keys:
        oldest = key
        break
      table.del oldest
      tel.evicted(TelEvent.ClObjectStage)
    table[root] = ClRelated(
      receipt: attempt.receipt.receipt, attempt: attempt.attempt,
      message: attempt.receipt.message)

func clOutcome*(ignored: bool, error: cstring): tuple[outcome, reason: string] =
  ## The outcome and reason of a gossip validation that did not accept its
  ## object, from what it answered.
  let text = $error
  if not ignored:
    ("rejected", "invalid")
  elif "parent" in text or "issing" in text or "nknown" in text:
    # Kept until what it needs is there, then taken up without another
    # validation
    ("deferred", "unknown_parent")
  elif "already" in text or "uplicate" in text or "seen" in text:
    ("ignored", "duplicate")
  else:
    ("ignored", "other")

# ----------------------------------------------------------------------------
# Publication

proc recordClPublication*(
    kind: ClObjectKind, objectValue: TelValue, topic: string,
    gossipId: openArray[byte], role: ClPublishRole, originReference: string,
    handoff, invoked, returned: TelTime, peers: int) =
  ## `eth.cl.object_publication`: the gossip library was asked to publish
  ## the object and answered that it sent it to ``peers`` peers.
  if not clTel() or not handoff.isSet:
    return
  let
    tel = telemetry()
    closed = tel.now()
  tel.record(TelEvent.ClObjectPublication, closed, tmap(
    ("publication", tel.reference(tel.newId("publication"))),
    ("object_kind", tv($kind)),
    ("object", objectValue),
    ("message", clMessage(topic, gossipId)),
    ("role", tv($role)),
    ("origin",
      if role == ClPublishRole.Originator:
        tmap(("basis", tv("local_duty")), ("reference", tv(originReference)))
      else:
        tmap(("basis", tv("unknown")))),
    ("handoff", tel.point(handoff)),
    ("invoked", tel.pointOr(invoked, "not_reached")),
    ("result", tel.publicationResult(invoked, returned, peers)),
    ("closed", tel.closure(
      closed,
      if returned.isSet or not invoked.isSet: "resolved"
      else: "interrupted"))))

# ----------------------------------------------------------------------------
# Stages

proc recordClStage*(
    kind: ClObjectKind, objectValue: TelValue, root: Eth2Digest,
    stage, outcome, reason: string, fromGossip, last: bool,
    observed = TelTime()) =
  ## `eth.cl.object_stage`: a result of the import of an object, of the check
  ## of the data of an envelope or of the execution client. An object that
  ## gossip brought refers to its receipt and validation; ``last`` ends the
  ## need for them.
  if not clTel():
    return
  let
    tel = telemetry()
    at = if observed.isSet: observed else: tel.now()
  var
    related: ClRelated
    known = false
  if fromGossip:
    if root in accepted[kind]:
      related = accepted[kind].getOrDefault(root)
      known = true
    if known and last:
      accepted[kind].del root
  tel.record(TelEvent.ClObjectStage, at, tmap(
    ("stage_id", tel.reference(tel.newId("stage"))),
    ("object_kind", tv($kind)),
    ("object", objectValue),
    ("message",
      if known: related.message
      elif fromGossip: missing("not_exposed")
      else: missing("not_applicable")),
    ("related_receipt",
      if known: tel.reference(related.receipt)
      elif fromGossip: missing("not_exposed")
      else: missing("not_applicable")),
    ("related_attempt",
      if known: tel.reference(related.attempt)
      elif fromGossip: missing("not_exposed")
      else: missing("not_applicable")),
    ("stage", tv(stage)),
    ("observed", tel.point(at)),
    ("outcome", tv(outcome)),
    ("reason", tv(reason))))
