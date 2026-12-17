# beacon_chain
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

## Measurement events (`--telemetry-events`), exported as OTLP log records.
##
## The events follow the `eth.telemetry/0.6` contract of
## https://github.com/ethDreamer/pq-measurement-spec: the `cl` family about
## beacon blocks and execution payload envelopes, the `cl-attestation`
## profile about single attestations and the `orbit` family about the
## signatures of attestations that blocks carry. This module is what the
## families share: the identity of the process, clocks, the sequence of the
## records, a bounded queue, the requests of the export and the accounting of
## what was generated, dropped and failed.
##
## A record is encoded when the event is recorded and waits in a queue of
## `MaxQueuedRecords`. A loop takes records off it into requests, which the
## transport (`telemetry_transport`) sends from a thread of its own. Nothing
## here waits for the receiver: a record that finds the queue full is dropped
## and counted.
##
## Events are recorded from the thread of the event loop only.

import
  std/[algorithm, deques, monotimes, strutils, sysrand, tables, times],
  chronos, chronicles, metrics, results,
  stew/byteutils,
  ./telemetry_values

from std/os import getEnv, existsEnv

export telemetry_values, results

logScope: topics = "telemetry"

const
  TelemetrySchemaVersion* = "eth.telemetry/0.6"
  TelemetryScopeName* = "nimbus-eth2.telemetry"
  TelemetryScopeVersion* = "0.12.0"
    ## The registry of the event contract that the records follow
  TelemetryInstrumentationRevision* =
    "nimbus-eth2 telemetry 5, registry " & TelemetryScopeVersion
  GossipIdRule* =
    "ethereum-altair:sha256(domain4||topic_len_le_u64||topic||" &
    "uncompressed_ssz)[0..20]"
    ## How gossip names a message, the `compute_message_id` of the consensus
    ## specs for a payload that decompresses. The records of the node that
    ## publishes a message and of those that receive it are joined by that
    ## identifier and by the name of its rule: nodes that derive it this way
    ## have to give the rule this name, to the letter.

  MaxQueuedRecords* = 16384
    ## Records waiting to be exported; a record that finds as many is dropped
  MaxRecordBytes* = 64 * 1024
    ## A record larger than this is dropped whole, never cut short
  MaxRequestRecords = 512
  MaxRequestBytes = 2 * 1024 * 1024
    ## Below the 4 MiB that gRPC receivers take by default
  TransportQueue* = 8
    ## Requests that wait for the transport
  ExportInterval = chronos.milliseconds(500)
  RetryMillis* = 30_000'u64
    ## How long a request that fails in a way that may pass is sent again
  ShutdownMillis = 3_000'u64
  DefaultTimeoutMillis = 10_000'u64

type
  TelFamily* {.pure.} = enum
    Cl = "cl"
    ClAttestation = "cl-attestation"
    Orbit = "orbit"

  TelEvent* {.pure.} = enum
    ## The events that this build records, the vocabulary of the `event`
    ## label of the health counters
    ClContext = "eth.cl.context"
    ClObjectPublication = "eth.cl.object_publication"
    ClObjectReceived = "eth.cl.object_received"
    ClObjectProcessed = "eth.cl.object_processed"
    ClObjectStage = "eth.cl.object_stage"
    ClAttestationSubscription = "eth.cl.attestation_subscription"
    OrbitContext = "eth.orbit.context"
    OrbitDutyScheduled = "eth.orbit.duty_scheduled"
    OrbitDutyCompleted = "eth.orbit.duty_completed"
    OrbitProposalAttempt = "eth.orbit.proposal_attempt"
    OrbitBlockVerification = "eth.orbit.block_verification"

  TelDropReason* {.pure.} = enum
    QueueFull = "queue_full"
    RecordTooLarge = "record_too_large"
    RetryExhausted = "retry_exhausted"
    ExportRejected = "export_rejected"
    ExportFailed = "export_failed"
    Shutdown = "shutdown"

  TelProtocol* {.pure.} = enum
    Grpc = "grpc"
    HttpProtobuf = "http/protobuf"

  TelemetryConfig* = object
    families*: set[TelFamily]
    attestationSlots*: seq[uint64]
      ## The positions in the epoch of the slots of the votes that
      ## `cl-attestation` records, in increasing order; empty for all
    protocol*: TelProtocol
    host*: string
    port*: uint16
    path*: string
      ## Of the endpoint: a prefix of the path of the method for gRPC
    gzip*: bool
    timeoutMillis*: uint64
    headers*: seq[(string, string)]
    nodeId*: string
      ## `eth.node.id`: the name that the operator gave the node
    serviceName*: string
    resourceAttributes*: seq[(string, string)]
      ## The other resource attributes of the environment

  TelTime* = object
    ## A point in time: the wall clock, and the monotonic clock from the
    ## origin of this process
    unixNs*: uint64
    monoNs*: uint64

  TelOutcomeKind* {.pure.} = enum
    Acknowledged, Partial, Failed, RetriesExhausted, Shutdown

  TelOutcome* = object
    requestId*: uint64
    kind*: TelOutcomeKind
    rejected*: uint64

  TelTransport* = object
    ## Where requests go. `submit` never waits, and answers whether it took
    ## the request.
    submit*: proc(requestId: uint64, records: int, request: seq[byte]): bool {.
      gcsafe, raises: [].}
    poll*: proc(): seq[TelOutcome] {.gcsafe, raises: [].}
    failedCalls*: proc(): uint64 {.gcsafe, raises: [].}
    shutdown*: proc(deadlineMillis: uint64) {.gcsafe, raises: [].}

  QueuedRecord = object
    event: TelEvent
    data: seq[byte]
    context: bool
      ## A context record, which is kept to be announced again

  PendingRequest = object
    events: array[TelEvent, uint32]
    records: uint32
    contexts: seq[QueuedRecord]

  Telemetry* = ref object
    config*: TelemetryConfig
    processId*: string
      ## `service.instance.id`, made when the process starts
    transport: TelTransport
    resource, scope: seq[byte]
    eventSeq: uint64
    localId: uint64
    queue: Deque[QueuedRecord]
    pending: Table[uint64, PendingRequest]
    nextRequestId: uint64
    failedCallsSeen: uint64
    loopFut: Future[void].Raising([])
    stopped: bool
    contextIds*: array[TelFamily, string]
    monoOrigin: int64

declareCounter pq_measurement_generated,
  "Measurement event records made for export", labels = ["event"]
declareCounter pq_measurement_dropped,
  "Measurement event records given up on", labels = ["event", "reason"]
declareCounter pq_measurement_export_errors,
  "Failed calls of the export of measurement events"
declareCounter pq_measurement_export_rejected,
  "Log records that receivers reported as rejected in partial acknowledgements"
declareCounter pq_measurement_summary_evictions,
  "Entries of the state kept for measurement events that were dropped " &
  "before their event was recorded", labels = ["event"]
declareCounter pq_measurement_observation_losses,
  "Observations lost before a record could be made of them",
  labels = ["event", "reason"]
declareGauge pq_measurement_queue_records,
  "Measurement event records waiting to be exported"

var telemetryInstance {.threadvar.}: Telemetry

func family*(event: TelEvent): TelFamily =
  ## The family of ``event``. The events of `cl-attestation` that it shares
  ## with `cl` are recorded with the family given to `record`.
  case event
  of TelEvent.ClAttestationSubscription: TelFamily.ClAttestation
  of TelEvent.OrbitContext .. TelEvent.OrbitBlockVerification: TelFamily.Orbit
  else: TelFamily.Cl

template telemetry*(): Telemetry =
  ## The measurement events of this process; `nil` when there are none.
  telemetryInstance

template telemetryEnabled*(family: TelFamily): bool =
  not telemetryInstance.isNil and family in telemetryInstance.config.families

# ----------------------------------------------------------------------------
# Clocks and identities

proc monoNow(): int64 =
  getMonoTime().ticks

proc now*(tel: Telemetry): TelTime =
  ## The time, on both clocks.
  let wall = getTime()
  TelTime(
    unixNs: uint64(wall.toUnix()) * 1_000_000_000'u64 + uint64(wall.nanosecond),
    monoNs: uint64(max(0'i64, monoNow() - tel.monoOrigin)))

proc telemetryClock*(): tuple[unixNs: uint64, monoTicks: int64] =
  ## The two clocks as any thread reads them; see `at`.
  let wall = getTime()
  (uint64(wall.toUnix()) * 1_000_000_000'u64 + uint64(wall.nanosecond),
   monoNow())

func at*(
    tel: Telemetry, clock: tuple[unixNs: uint64, monoTicks: int64]): TelTime =
  ## The point in time of a reading of `telemetryClock`.
  TelTime(
    unixNs: clock.unixNs,
    monoNs: uint64(max(0'i64, clock.monoTicks - tel.monoOrigin)))

func isSet*(time: TelTime): bool =
  time.unixNs != 0

func point*(tel: Telemetry, time: TelTime): TelValue =
  ## A timing point of the event contract.
  tmap(
    ("process_id", tv(tel.processId)),
    ("unix_ns", ns(time.unixNs)),
    ("mono_ns", ns(time.monoNs)))

func pointOr*(tel: Telemetry, time: TelTime, reason: string): TelValue =
  ## The timing point ``time``, or why there is none.
  if time.isSet: tel.point(time) else: missing(reason)

func reference*(tel: Telemetry, id: string): TelValue =
  ## A reference to something of this process.
  tmap(("process_id", tv(tel.processId)), ("id", tv(id)))

func closure*(tel: Telemetry, time: TelTime, cause = "resolved"): TelValue =
  ## The closure of a summary: when its record was made, and whether what it
  ## tells of was `resolved` by then.
  tmap(("at", tel.point(time)), ("cause", tv(cause)))

func publicationResult*(
    tel: Telemetry, invoked, returned: TelTime, recipients: int): TelValue =
  ## What became of a publication: the answer of the gossip library, which is
  ## the number of peers that it sent the message to. It answers zero when no
  ## peer takes the topic and also when it drops the message, and does not
  ## say which.
  if not invoked.isSet:
    # Given up before the gossip library was called
    tmap(
      ("stage", tv("local")), ("outcome", tv("failed")),
      ("at", missing("not_exposed")), ("reason", tv("other")))
  elif not returned.isSet:
    tmap(("outcome", tv("unknown")))
  else:
    tmap(
      ("stage", tv("network")), ("outcome", tv("accepted")),
      ("at", tel.point(returned)),
      ("reason", tv(
        if recipients > 0: "none" else: "accepted_zero_recipients")))

proc newId*(tel: Telemetry, prefix: string): string =
  ## An identifier that this process does not use twice.
  inc tel.localId
  prefix & "-" & $tel.localId

proc makeProcessId(): string =
  ## A random (version 4) UUID.
  var bytes: array[16, byte]
  if not urandom(bytes):
    # No randomness from the system: the clocks tell processes apart
    let clock = telemetryClock()
    for i in 0 ..< 8:
      bytes[i] = byte((clock.unixNs shr (8 * i)) and 0xff)
      bytes[8 + i] = byte((uint64(clock.monoTicks) shr (8 * i)) and 0xff)
  bytes[6] = (bytes[6] and 0x0f) or 0x40
  bytes[8] = (bytes[8] and 0x3f) or 0x80
  let hex = toHex(bytes)
  hex[0 ..< 8] & "-" & hex[8 ..< 12] & "-" & hex[12 ..< 16] & "-" &
    hex[16 ..< 20] & "-" & hex[20 ..< 32]

# ----------------------------------------------------------------------------
# Configuration

func parseTelemetryFamilies*(value: string): Result[set[TelFamily], string] =
  ## The families that `--telemetry-events` selects: a list of selectors
  ## separated by commas, without spaces.
  var res: set[TelFamily]
  if value.len == 0:
    return err("--telemetry-events needs a list of event families")
  for item in value.split(','):
    case item
    of "pq":
      return err("--telemetry-events: this build does not have the 'pq' " &
        "events, of the aggregation that PQ no longer has")
    of "cl", "cl-attestation", "orbit":
      let family =
        case item
        of "cl": TelFamily.Cl
        of "cl-attestation": TelFamily.ClAttestation
        else: TelFamily.Orbit
      if family in res:
        return err("--telemetry-events: '" & item & "' is given twice")
      res.incl family
    of "bandwidth":
      return err("--telemetry-events: this build does not have the " &
        "'bandwidth' events")
    of "":
      return err("--telemetry-events: empty event family in '" & value & "'")
    else:
      return err("--telemetry-events: unknown event family '" & item & "'")
  ok res

func parseTelemetrySlots*(
    flag, value: string, slotsPerEpoch: uint64): Result[seq[uint64], string] =
  ## The positions in the epoch that a vote slot sampling flag such as
  ## `--telemetry-attestation-slots` lists: decimal numbers separated by
  ## commas, each below ``slotsPerEpoch`` and given once, in increasing order.
  var res: seq[uint64]
  if value.len == 0:
    return err(flag & " needs a list of slot positions")
  for item in value.split(','):
    if item.len == 0:
      return err(flag & ": empty slot position in '" & value & "'")
    var position = 0'u64
    for c in item:
      if c notin {'0' .. '9'}:
        return err(flag & ": '" & item & "' is not a slot position")
      if position >= slotsPerEpoch:
        break
      position = position * 10 + uint64(ord(c) - ord('0'))
    if position >= slotsPerEpoch:
      return err(flag & ": slot position '" & item & "' is not below " &
        $slotsPerEpoch)
    if position in res:
      return err(flag & ": slot position " & $position & " is given twice")
    res.add position
  res.sort()
  ok res

func percentDecode(value: string): Result[string, string] =
  var
    res: string
    i = 0
  while i < value.len:
    if value[i] == '%':
      if i + 2 >= value.len or value[i + 1] notin HexDigits or
          value[i + 2] notin HexDigits:
        return err("bad percent-encoding in '" & value & "'")
      res.add char(
        try: parseHexInt(value[i + 1 .. i + 2])
        except ValueError: 0)
      i += 3
    else:
      res.add value[i]
      inc i
  ok res

func parseKeyValues(
    name, value: string): Result[seq[(string, string)], string] =
  ## `key1=value1,key2=value2`, the values percent-encoded.
  var res: seq[(string, string)]
  for item in value.split(','):
    let item = item.strip()
    if item.len == 0:
      continue
    let eq = item.find('=')
    if eq <= 0:
      return err(name & ": '" & item & "' is not of the form key=value")
    res.add (
      item[0 ..< eq].strip(), ? percentDecode(item[eq + 1 .. ^1].strip()))
  ok res

func parseEndpoint(
    name, value: string, protocol: TelProtocol, signal: bool):
    Result[tuple[host: string, port: uint16, path: string], string] =
  ## An endpoint without TLS: `http://host[:port][/path]`. For HTTP, the path
  ## of an endpoint that is not that of the logs alone gets `/v1/logs`.
  const scheme = "http://"
  if value.startsWith("https://"):
    return err(name & ": TLS is not supported, export to a collector " &
      "that takes plain connections")
  if not value.startsWith(scheme):
    return err(name & ": '" & value & "' is not an http:// URL")
  let
    rest = value[scheme.len .. ^1]
    slash = rest.find('/')
    authority = if slash < 0: rest else: rest[0 ..< slash]
  var path = if slash < 0: "" else: rest[slash .. ^1]
  if authority.len == 0 or '@' in authority or '?' in path or '#' in path:
    return err(name & ": '" & value & "' is not a usable endpoint")
  var
    host = authority
    port = if protocol == TelProtocol.Grpc: 4317'u16 else: 4318'u16
  let colon =
    if authority.startsWith("["): authority.find("]:") + 1
    else: authority.rfind(':')
  if colon > 0:
    host = authority[0 ..< colon]
    let number =
      try: parseInt(authority[colon + 1 .. ^1])
      except ValueError: -1
    if number < 1 or number > 65535:
      return err(name & ": bad port in '" & value & "'")
    port = uint16(number)
  host = host.strip(chars = {'[', ']'})
  if host.len == 0:
    return err(name & ": no host in '" & value & "'")
  if protocol == TelProtocol.HttpProtobuf and not signal:
    path.removeSuffix('/')
    path.add "/v1/logs"
  ok (host, port, path)

proc loadTelemetryConfig*(
    events, defaultServiceName: string,
    env: proc(name: string): Opt[string] {.gcsafe, raises: [].} = nil,
    attestationSlots = Opt.none(string), slotsPerEpoch = 32'u64
): Result[TelemetryConfig, string] =
  ## The configuration of the measurement events of `--telemetry-events`,
  ## with the vote slots of `--telemetry-attestation-slots`, and with the
  ## transport and the resource as the standard `OTEL_*` variables of the
  ## environment set them. A setting that cannot be followed is an error:
  ## nothing is ignored.
  proc lookup(name: string): Opt[string] =
    if not env.isNil:
      return env(name)
    if existsEnv(name):
      let value = getEnv(name)
      if value.len > 0:
        return Opt.some value
    Opt.none(string)

  proc setting(name: string): tuple[name: string, value: Opt[string]] =
    ## The setting of the logs, or else the general one.
    let
      specific = "OTEL_EXPORTER_OTLP_LOGS_" & name
      general = "OTEL_EXPORTER_OTLP_" & name
      value = lookup(specific)
    if value.isSome: (specific, value) else: (general, lookup(general))

  var config = TelemetryConfig(families: ? parseTelemetryFamilies(events))
  if attestationSlots.isSome:
    if TelFamily.ClAttestation notin config.families:
      return err("--telemetry-attestation-slots needs cl-attestation in " &
        "--telemetry-events")
    config.attestationSlots = ? parseTelemetrySlots(
      "--telemetry-attestation-slots", attestationSlots.get, slotsPerEpoch)

  let protocol = setting("PROTOCOL")
  config.protocol =
    case protocol.value.get("grpc")
    of "grpc": TelProtocol.Grpc
    of "http/protobuf": TelProtocol.HttpProtobuf
    else:
      return err(protocol.name & ": '" & protocol.value.get &
        "' is not supported, use grpc or http/protobuf")

  let
    specific = lookup("OTEL_EXPORTER_OTLP_LOGS_ENDPOINT")
    endpoint =
      if specific.isSome:
        ? parseEndpoint(
          "OTEL_EXPORTER_OTLP_LOGS_ENDPOINT", specific.get, config.protocol,
          signal = true)
      else:
        let general = lookup("OTEL_EXPORTER_OTLP_ENDPOINT")
        ? parseEndpoint(
          "OTEL_EXPORTER_OTLP_ENDPOINT",
          general.get(
            if config.protocol == TelProtocol.Grpc: "http://localhost:4317"
            else: "http://localhost:4318"),
          config.protocol, signal = false)
  config.host = endpoint.host
  config.port = endpoint.port
  config.path = endpoint.path

  let compression = setting("COMPRESSION")
  config.gzip =
    case compression.value.get("none")
    of "gzip": true
    of "none": false
    else:
      return err(compression.name & ": '" & compression.value.get &
        "' is not supported, use gzip or none")

  let timeout = setting("TIMEOUT")
  config.timeoutMillis = DefaultTimeoutMillis
  if timeout.value.isSome:
    let millis =
      try: parseBiggestInt(timeout.value.get)
      except ValueError: -1
    if millis < 1:
      return err(timeout.name & ": '" & timeout.value.get &
        "' is not a number of milliseconds")
    config.timeoutMillis = uint64(millis)

  let headers = setting("HEADERS")
  if headers.value.isSome:
    config.headers = ? parseKeyValues(headers.name, headers.value.get)
    for (name, value) in config.headers:
      if name.len == 0 or
          not name.allCharsInSet(Letters + Digits + {'-', '_', '.'}) or
          not value.allCharsInSet({' ' .. '~'}):
        # The values are secrets: they are not shown
        return err(headers.name & ": header '" & name & "' is not usable")

  for name in ["CERTIFICATE", "CLIENT_CERTIFICATE", "CLIENT_KEY"]:
    let certificate = setting(name)
    if certificate.value.isSome:
      return err(certificate.name & ": TLS is not supported, export to a " &
        "collector that takes plain connections")

  let attributes = lookup("OTEL_RESOURCE_ATTRIBUTES")
  if attributes.isSome:
    for (name, value) in ? parseKeyValues(
        "OTEL_RESOURCE_ATTRIBUTES", attributes.get):
      case name
      of "eth.node.id": config.nodeId = value
      of "service.name": config.serviceName = value
      of "service.instance.id":
        # Made by the process, different each time it starts
        discard
      else: config.resourceAttributes.add (name, value)
  if config.nodeId.len == 0:
    return err("OTEL_RESOURCE_ATTRIBUTES must name the node, as in " &
      "eth.node.id=<name>, for --telemetry-events")
  config.serviceName =
    lookup("OTEL_SERVICE_NAME").get(
      if config.serviceName.len > 0: config.serviceName
      else: defaultServiceName)
  ok config

# ----------------------------------------------------------------------------
# Records

func errorType*(event: TelEvent, data: TelValue): Opt[string] =
  ## `error.type` of a record: the reason, or else the outcome, of the first
  ## of its outcomes that is a failure; none when there is no such outcome.
  func text(value: TelValue, key: string): string =
    if value.kind != TelValueKind.Map:
      return ""
    let field = value.get(key)
    if field.kind == TelValueKind.String: field.str else: ""
  func failure(
      value: TelValue, outcomeKey: string, failures: openArray[string],
      reasonKey = "reason"): Opt[string] =
    let
      outcome = value.text(outcomeKey)
      reason = value.text(reasonKey)
    if outcome notin failures:
      Opt.none(string)
    elif reason.len > 0 and reason != "none":
      Opt.some reason
    else:
      Opt.some outcome
  const processingFailures = ["rejected", "error", "dropped", "decode_error"]
  case event
  of TelEvent.ClObjectProcessed:
    data.failure("outcome", processingFailures) or
      data.get("admission").failure("outcome", ["rejected"])
  of TelEvent.ClObjectPublication:
    data.get("result").failure("outcome", ["failed"])
  of TelEvent.ClObjectStage:
    data.failure("outcome", ["invalid", "error"])
  else:
    Opt.none(string)

func payloadPrefix(event: TelEvent): string =
  if event.family == TelFamily.Orbit: "eth.orbit." else: "eth.cl."

proc drop(tel: Telemetry, event: TelEvent, reason: TelDropReason, count = 1) =
  pq_measurement_dropped.inc(count, [$event, $reason])

proc enqueue(tel: Telemetry, record: QueuedRecord) =
  if tel.stopped or tel.queue.len >= MaxQueuedRecords:
    tel.drop(record.event, TelDropReason.QueueFull)
    return
  tel.queue.addLast record
  pq_measurement_queue_records.set(tel.queue.len.int64)

proc record*(
    tel: Telemetry, event: TelEvent, time: TelTime, data: TelValue,
    context = false, family = Opt.none(TelFamily)): uint64 {.discardable.} =
  ## Record the ``event`` of ``time`` with the payload ``data``, a map, and
  ## return its place in the sequence of the records of the process. The
  ## record refers to the context of ``family``, by default that of the
  ## event.
  doAssert data.kind == TelValueKind.Map
  let eventSeq = tel.eventSeq
  inc tel.eventSeq
  pq_measurement_generated.inc(1, [$event])

  var attributes = @[
    ("eth.telemetry.schema_version", tv(TelemetrySchemaVersion)),
    ("eth.telemetry.event_seq", tv(eventSeq)),
    ("eth.telemetry.context_id",
      tv(tel.contextIds[family.get(event.family)])),
    ("eth.telemetry.mode", tv("production"))]
  let prefix = event.payloadPrefix
  for field in data.fields:
    attributes.add (prefix & field.key, field.value)
  let error = errorType(event, data)
  if error.isSome:
    attributes.add ("error.type", tv(error.get))

  let encoded = encodeLogRecord(
    $event, time.unixNs, tel.now().unixNs,
    if error.isSome: TelSeverity.Error else: TelSeverity.Info, attributes)
  if encoded.len > MaxRecordBytes:
    tel.drop(event, TelDropReason.RecordTooLarge)
    return eventSeq
  tel.enqueue QueuedRecord(event: event, data: encoded, context: context)
  eventSeq

# ----------------------------------------------------------------------------
# Export

proc sendRequests(tel: Telemetry) =
  ## Move records from the queue into requests, as long as the transport
  ## takes them.
  while tel.queue.len > 0:
    var
      request: PendingRequest
      records: seq[seq[byte]]
      size = 0
    while records.len < MaxRequestRecords and records.len < tel.queue.len:
      let queued = tel.queue[records.len]
      if records.len > 0 and size + queued.data.len > MaxRequestBytes:
        break
      size += queued.data.len
      records.add queued.data
    let requestId = tel.nextRequestId
    if not tel.transport.submit(
        requestId, records.len,
        encodeExportRequest(tel.resource, tel.scope, records)):
      # The transport has requests waiting: the records stay queued
      break
    inc tel.nextRequestId
    for _ in 0 ..< records.len:
      let queued = tel.queue.popFirst()
      inc request.events[queued.event]
      inc request.records
      if queued.context:
        request.contexts.add queued
    tel.pending[requestId] = request
  pq_measurement_queue_records.set(tel.queue.len.int64)

proc handleOutcomes(tel: Telemetry) =
  for outcome in tel.transport.poll():
    var request: PendingRequest
    if not tel.pending.pop(outcome.requestId, request):
      continue
    let reason =
      case outcome.kind
      of TelOutcomeKind.Acknowledged:
        continue
      of TelOutcomeKind.Partial:
        if outcome.rejected == 0:
          continue
        pq_measurement_export_rejected.inc(outcome.rejected.int64)
        if outcome.rejected < request.records:
          # The receiver does not say which records it rejected: they are
          # those of one event only when the request held no other
          var single = Opt.none(TelEvent)
          for event, count in request.events:
            if count == request.records:
              single = Opt.some event
          if single.isSome:
            tel.drop(
              single.get, TelDropReason.ExportRejected, outcome.rejected.int)
          else:
            pq_measurement_dropped.inc(
              outcome.rejected.int64,
              ["unknown", $TelDropReason.ExportRejected])
          continue
        TelDropReason.ExportRejected
      of TelOutcomeKind.Failed: TelDropReason.ExportFailed
      of TelOutcomeKind.RetriesExhausted: TelDropReason.RetryExhausted
      of TelOutcomeKind.Shutdown: TelDropReason.Shutdown

    # All records of the request are lost
    var events = request.events
    if outcome.kind in {
        TelOutcomeKind.Failed, TelOutcomeKind.RetriesExhausted} and
        not tel.stopped:
      # A context is announced again, as the same record, for the records
      # that refer to it; it is not lost as long as that goes on
      for context in request.contexts:
        dec events[context.event]
        tel.queue.addFirst context
    for event, count in events:
      if count > 0:
        tel.drop(event, reason, count.int)

  let failedCalls = tel.transport.failedCalls()
  if failedCalls > tel.failedCallsSeen:
    pq_measurement_export_errors.inc((failedCalls - tel.failedCallsSeen).int64)
    tel.failedCallsSeen = failedCalls

proc exportLoop(tel: Telemetry) {.async: (raises: []).} =
  while not tel.stopped:
    tel.handleOutcomes()
    tel.sendRequests()
    try:
      await sleepAsync(ExportInterval)
    except CancelledError:
      break

proc pendingRecords*(tel: Telemetry): int =
  ## Records that are queued or in requests without an outcome.
  var res = tel.queue.len
  for request in tel.pending.values:
    res += request.records.int
  res

proc flush*(tel: Telemetry) =
  ## Hand what is queued to the transport and account for what it has done,
  ## as the export loop does in its own time.
  tel.handleOutcomes()
  tel.sendRequests()

proc new*(
    T: type Telemetry, config: TelemetryConfig,
    transport: TelTransport): Telemetry =
  let tel = Telemetry(
    config: config, transport: transport, processId: makeProcessId(),
    monoOrigin: monoNow())
  var resource = @[
    ("eth.node.id", tv(config.nodeId)),
    ("service.name", tv(config.serviceName)),
    ("service.instance.id", tv(tel.processId))]
  for (name, value) in config.resourceAttributes:
    resource.add (name, tv(value))
  tel.resource = encodeResource(resource)
  tel.scope = encodeScope(TelemetryScopeName, TelemetryScopeVersion)
  for family in config.families:
    tel.contextIds[family] = $family & "-context-1"

  # The counters of what this build records are there from the start, at
  # zero, for a zero to be told from a counter that is missing
  for event in TelEvent:
    if event.family in config.families:
      pq_measurement_generated.inc(0, [$event])
      pq_measurement_summary_evictions.inc(0, [$event])
      for reason in TelDropReason:
        pq_measurement_dropped.inc(0, [$event, $reason])
  pq_measurement_dropped.inc(0, ["unknown", $TelDropReason.ExportRejected])
  pq_measurement_export_errors.inc(0)
  pq_measurement_export_rejected.inc(0)
  pq_measurement_queue_records.set(0)
  tel

proc start*(tel: Telemetry) =
  ## Make ``tel`` the measurement events of this process and start their
  ## export.
  telemetryInstance = tel
  tel.loopFut = tel.exportLoop()

proc stop*(tel: Telemetry) =
  ## Stop recording, give the receiver what is queued within a bounded time
  ## and count what it did not take.
  if tel.stopped:
    return
  tel.flush()
  tel.stopped = true
  if not tel.loopFut.isNil and not tel.loopFut.finished:
    tel.loopFut.cancelSoon()
  tel.transport.shutdown(ShutdownMillis)
  tel.handleOutcomes()
  for request in tel.pending.values:
    for event, count in request.events:
      if count > 0:
        tel.drop(event, TelDropReason.Shutdown, count.int)
  tel.pending.clear()
  while tel.queue.len > 0:
    tel.drop(tel.queue.popFirst().event, TelDropReason.Shutdown)
  pq_measurement_queue_records.set(0)
  if telemetryInstance == tel:
    telemetryInstance = nil

proc evicted*(tel: Telemetry, event: TelEvent, count = 1) =
  ## Account for state of ``event`` that was dropped before the event could
  ## be recorded.
  pq_measurement_summary_evictions.inc(count.int64, [$event])

proc observationsLost*(
    tel: Telemetry, event: TelEvent, reason: string, count = 1) =
  ## Account for observations of ``event`` that were lost before a record
  ## could be made of them.
  pq_measurement_observation_losses.inc(count.int64, [$event, reason])
