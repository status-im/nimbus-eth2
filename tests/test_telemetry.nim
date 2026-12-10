# beacon_chain
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}
{.used.}

import
  std/[sequtils, strutils, tables],
  unittest2,
  stew/byteutils,
  ../beacon_chain/telemetry/[pq_events, pq_traffic]

func envOf(
    values: openArray[(string, string)]
): proc(name: string): Opt[string] {.gcsafe, raises: [].} =
  let table = values.toTable()
  proc(name: string): Opt[string] =
    if name in table:
      Opt.some table.getOrDefault(name)
    else:
      Opt.none(string)

const nodeAttributes = ("OTEL_RESOURCE_ATTRIBUTES", "eth.node.id=node-a")

# The suites are in procs: at the level of the module, the variables of
# their tests would be globals, of which the one binary of all tests can
# only have so many.
proc configurationTests() =
  suite "Telemetry configuration":
    test "Event families":
      check:
        parseTelemetryFamilies("pq").get() == {TelFamily.Pq}
        parseTelemetryFamilies("cl").get() == {TelFamily.Cl}
        parseTelemetryFamilies("pq,cl").get() == {TelFamily.Pq, TelFamily.Cl}
        # Naming a family twice is the same as naming it once
        parseTelemetryFamilies("cl,pq,cl").get() == {TelFamily.Pq, TelFamily.Cl}
        parseTelemetryFamilies("").isErr()
        parseTelemetryFamilies("pq,").isErr()
        parseTelemetryFamilies("pq, cl").isErr()
        parseTelemetryFamilies("PQ").isErr()
        parseTelemetryFamilies("*").isErr()
        parseTelemetryFamilies("el").isErr()
        # A family of the event contract that this build does not record
        parseTelemetryFamilies("pq,bandwidth").isErr()

    test "Defaults":
      let config = loadTelemetryConfig(
        "pq", "nimbus-bn", envOf([nodeAttributes])).get()
      check:
        config.families == {TelFamily.Pq}
        config.protocol == TelProtocol.Grpc
        config.host == "localhost"
        config.port == 4317
        config.path == ""
        not config.gzip
        config.timeoutMillis == 10_000
        config.headers.len == 0
        config.nodeId == "node-a"
        config.serviceName == "nimbus-bn"

    test "Endpoints":
      let grpc = loadTelemetryConfig("pq", "nimbus-bn", envOf([
        nodeAttributes,
        ("OTEL_EXPORTER_OTLP_ENDPOINT", "http://general:1111"),
        ("OTEL_EXPORTER_OTLP_LOGS_ENDPOINT", "http://collector:4317")])).get()
      check:
        # The endpoint of the logs comes before the general one
        grpc.host == "collector"
        grpc.port == 4317
        grpc.path == ""

      let http = loadTelemetryConfig("pq", "nimbus-bn", envOf([
        nodeAttributes,
        ("OTEL_EXPORTER_OTLP_PROTOCOL", "grpc"),
        ("OTEL_EXPORTER_OTLP_LOGS_PROTOCOL", "http/protobuf"),
        ("OTEL_EXPORTER_OTLP_LOGS_ENDPOINT", "http://collector:4318/v1/logs")
      ])).get()
      check:
        http.protocol == TelProtocol.HttpProtobuf
        http.host == "collector"
        http.port == 4318
        # Used as it is
        http.path == "/v1/logs"

      let general = loadTelemetryConfig("pq", "nimbus-bn", envOf([
        nodeAttributes,
        ("OTEL_EXPORTER_OTLP_PROTOCOL", "http/protobuf"),
        ("OTEL_EXPORTER_OTLP_ENDPOINT", "http://[::1]:9000/otlp/")])).get()
      check:
        general.host == "::1"
        general.port == 9000
        # The path of the logs is added to a general endpoint
        general.path == "/otlp/v1/logs"

      let defaults = loadTelemetryConfig("pq", "nimbus-bn", envOf([
        nodeAttributes,
        ("OTEL_EXPORTER_OTLP_PROTOCOL", "http/protobuf")])).get()
      check:
        defaults.host == "localhost"
        defaults.port == 4318
        defaults.path == "/v1/logs"

      for endpoint in [
          "https://collector:4317", "collector:4317", "http://",
          "http://collector:0", "http://collector:port",
          "http://user@collector:4317"]:
        check loadTelemetryConfig("pq", "nimbus-bn", envOf([
          nodeAttributes,
          ("OTEL_EXPORTER_OTLP_LOGS_ENDPOINT", endpoint)])).isErr()

    test "Settings that cannot be followed are errors":
      for setting in [
          ("OTEL_EXPORTER_OTLP_LOGS_PROTOCOL", "http/json"),
          ("OTEL_EXPORTER_OTLP_PROTOCOL", "udp"),
          ("OTEL_EXPORTER_OTLP_LOGS_COMPRESSION", "zstd"),
          ("OTEL_EXPORTER_OTLP_LOGS_TIMEOUT", "soon"),
          ("OTEL_EXPORTER_OTLP_TIMEOUT", "0"),
          ("OTEL_EXPORTER_OTLP_LOGS_HEADERS", "no-value"),
          ("OTEL_EXPORTER_OTLP_HEADERS", "bad name=value"),
          ("OTEL_EXPORTER_OTLP_CERTIFICATE", "/ca.pem"),
          ("OTEL_EXPORTER_OTLP_LOGS_CLIENT_KEY", "/key.pem")]:
        check loadTelemetryConfig(
          "pq", "nimbus-bn", envOf([nodeAttributes, setting])).isErr()

      check:
        # The node has to be named
        loadTelemetryConfig("pq", "nimbus-bn", envOf([])).isErr()
        loadTelemetryConfig("pq", "nimbus-bn", envOf([
          ("OTEL_RESOURCE_ATTRIBUTES", "eth.node.id=")])).isErr()
        loadTelemetryConfig("pq", "nimbus-bn", envOf([
          ("OTEL_RESOURCE_ATTRIBUTES", "service.name=x")])).isErr()
        loadTelemetryConfig("el", "nimbus-bn", envOf([nodeAttributes])).isErr()

    test "Transport settings and resource":
      let config = loadTelemetryConfig("pq,cl", "nimbus-bn", envOf([
        ("OTEL_RESOURCE_ATTRIBUTES",
          "eth.node.id=node%201, service.name=from-attributes," &
          "service.instance.id=fixed,deployment.environment=devnet"),
        ("OTEL_EXPORTER_OTLP_COMPRESSION", "gzip"),
        ("OTEL_EXPORTER_OTLP_TIMEOUT", "100"),
        ("OTEL_EXPORTER_OTLP_LOGS_TIMEOUT", "2500"),
        ("OTEL_EXPORTER_OTLP_HEADERS", "x-general=1"),
        ("OTEL_EXPORTER_OTLP_LOGS_HEADERS",
          "authorization=Bearer%20abc, x-scope=logs")])).get()
      check:
        config.families == {TelFamily.Pq, TelFamily.Cl}
        config.gzip
        config.timeoutMillis == 2500
        config.headers ==
          @[("authorization", "Bearer abc"), ("x-scope", "logs")]
        config.nodeId == "node 1"
        config.serviceName == "from-attributes"
        # The instance is named by the process, each time it starts
        config.resourceAttributes == @[("deployment.environment", "devnet")]

      let named = loadTelemetryConfig("pq", "nimbus-bn", envOf([
        ("OTEL_RESOURCE_ATTRIBUTES", "eth.node.id=n,service.name=other"),
        ("OTEL_SERVICE_NAME", "cl-1-nimbus")])).get()
      check named.serviceName == "cl-1-nimbus"

configurationTests()

proc recordTests() =
  suite "Telemetry records":
    test "Values as JSON":
      let value = tmap(
        ("text", tv("a \"quoted\"\n line")),
        ("count", tv(5)),
        ("flag", tv(false)),
        ("time", ns(1800000000000000000'u64)),
        ("root", hex([0xab'u8, 0x01])),
        ("list", tv(@[tv(1), missing("not_exposed")])))
      check:
        value.toJson() ==
          """{"text":"a \"quoted\"\n line","count":5,"flag":false,""" &
          """"time":"1800000000000000000","root":"0xab01",""" &
          """"list":[1,{"missing":"not_exposed"}]}"""
        value.get("count").num == 5
        value.get("none").fields.len == 0

    test "Wire version and the reference to an aggregate":
      check:
        TelemetrySchemaVersion == "eth.telemetry/0.6"
        TelemetryScopeVersion == "0.12.0"
        pqMessage("/eth2/abcdef01/t/ssz_snappy", [0xab'u8, 0x01]).toJson() ==
          """{"topic":"/eth2/abcdef01/t/ssz_snappy",""" &
          """"transport":"gossipsub","gossip_message_id":"0xab01"}"""

    test "OTLP encoding":
      # Checked against the encoding of the `opentelemetry-proto` package
      let record = encodeLogRecord(
        "pq.duty_scheduled", 1800000000000000001'u64, 1800000000000000002'u64,
        TelSeverity.Info, [
          ("a", tv("b")), ("n", tv(5)), ("neg", tv(-1)), ("f", tv(true)),
          ("m", tmap(("k", tv(@[tv(1), tv("x")])), ("e", tv(""))))])
      check record.toHex() ==
        "090100b49376e2fa18100932080a016112030a016232070a016e1202180532120a03" &
        "6e6567120b18ffffffffffffffffff0132070a01661202100132220a016d121d321b" &
        "0a100a016b120b2a090a0218010a030a01780a070a016512020a00590200b49376e2" &
        "fa18621170712e647574795f7363686564756c6564"

      let request = encodeExportRequest(
        encodeResource([
          ("eth.node.id", tv("node-a")), ("service.name", tv("svc"))]),
        encodeScope("nimbus-eth2.telemetry", "0.8.0"), [record, record])
      check request.toHex() ==
        "0acf020a300a170a0b6574682e6e6f64652e696412080a066e6f64652d610a150a0c" &
        "736572766963652e6e616d6512050a03737663129a020a1e0a156e696d6275732d65" &
        "7468322e74656c656d657472791205302e382e30127b" & record.toHex() &
        "127b" & record.toHex()

    test "Failures have an error type":
      func outcome(key, value: string, reason = "none"): TelValue =
        tmap((key, tv(value)), ("reason", tv(reason)))
      func result(value: string, reason = "none"): TelValue =
        tmap(("result", outcome("outcome", value, reason)))
      check:
        errorType(
          TelEvent.PqAggregateProcessed,
          outcome("outcome", "rejected", "invalid")).get() == "invalid"
        errorType(
          TelEvent.PqAggregateProcessed,
          outcome("outcome", "ignored", "already_covered")).isNone()
        errorType(
          TelEvent.PqAggregateProcessed,
          outcome("outcome", "accepted")).isNone()
        # The pool failed after the aggregate was accepted: its reason first
        errorType(TelEvent.PqAggregateProcessed, tmap(
          ("outcome", tv("accepted")), ("reason", tv("none")),
          ("pool_outcome", tv("error")),
          ("pool_reason", tv("pool_error")))).get() == "pool_error"
        errorType(TelEvent.PqAggregateProcessed, tmap(
          ("outcome", tv("accepted")), ("reason", tv("none")),
          ("pool_outcome", tv("error")))).get() == "error"
        # A queue that turned the work down
        errorType(TelEvent.PqAggregateProcessed, tmap(
          ("outcome", tv("not_reached")), ("reason", tv("none")),
          ("admission", outcome("outcome", "rejected", "queue_full")))).get() ==
            "queue_full"
        errorType(TelEvent.ClObjectProcessed, tmap(
          ("outcome", tv("accepted")), ("reason", tv("none")),
          ("admission", tmap(("outcome", tv("not_applicable")))))).isNone()
        errorType(
          TelEvent.PqOperationCompleted,
          outcome("outcome", "failed", "backend_error")).get() ==
            "backend_error"
        errorType(
          TelEvent.PqOperationCompleted, outcome("outcome", "success")).isNone()
        errorType(
          TelEvent.PqOperationCompleted,
          outcome("outcome", "cancelled", "shutdown")).isNone()
        # Without a reason, the outcome
        errorType(
          TelEvent.PqDutyCompleted,
          outcome("outcome", "missed_deadline")).get() == "missed_deadline"
        errorType(
          TelEvent.PqDutyCompleted,
          outcome("outcome", "suppressed", "already_covered")).isNone()
        errorType(
          TelEvent.PqAggregatePublication, result("failed", "other")).get() ==
            "other"
        errorType(
          TelEvent.PqAggregatePublication,
          result("accepted", "accepted_zero_recipients")).isNone()
        errorType(
          TelEvent.ClObjectProcessed,
          outcome("outcome", "decode_error", "decode_error")).get() ==
            "decode_error"
        errorType(
          TelEvent.ClObjectProcessed,
          outcome("outcome", "deferred", "unknown_parent")).isNone()
        errorType(
          TelEvent.ClObjectPublication, result("failed", "no_peers")).get() ==
            "no_peers"
        errorType(
          TelEvent.ClObjectPublication,
          tmap(("result", tmap(("outcome", tv("unknown")))))).isNone()
        errorType(
          TelEvent.ClObjectStage,
          outcome("outcome", "invalid", "invalid_object")).get() ==
            "invalid_object"
        errorType(
          TelEvent.ClObjectStage,
          outcome("outcome", "cancelled", "cancelled")).isNone()
        errorType(
          TelEvent.ClObjectStage, outcome("outcome", "syncing")).isNone()
        errorType(
          TelEvent.PqDutyScheduled, outcome("outcome", "failed")).isNone()

recordTests()

proc woofRecordTests() =
  suite "Telemetry records of WOOF (EIP-8529)":
    let tel = Telemetry.new(
      TelemetryConfig(families: {TelFamily.Pq}, nodeId: "node-a"),
      TelTransport())

    test "The reference to an aggregate of Waggle":
      var root: Eth2Digest
      root.data[0] = 0xab
      root.data[31] = 0x01
      check pqWoofMessage(
          "/eth2/abcdef01/beacon_aggregate_and_proof/ssz_snappy",
          PqWoofRef(slot: 1000, aggregatorIndex: 42, headerRoot: root)
        ).toJson() ==
          """{"topic":"/eth2/abcdef01/beacon_aggregate_and_proof/""" &
          """ssz_snappy","transport":"waggle","slot":1000,""" &
          """"aggregator_index":42,"woof_header_root":"0xab""" &
          "00".repeat(30) & """01"}"""

    test "What Woof.publish answered":
      let
        invoked = tel.now()
        returned = tel.now()
        accepted = tel.woofPublicationResult(
          invoked, returned, Result[int, string].ok(128))
        noPeers = tel.woofPublicationResult(
          invoked, returned, Result[int, string].ok(0))
        tracked = tel.woofPublicationResult(
          invoked, returned,
          Result[int, string].err("Aggregate is already tracked"))
        held = tel.woofPublicationResult(
          invoked, returned, Result[int, string].err(
            "Another aggregate of the aggregator for the slot is held"))
        full = tel.woofPublicationResult(
          invoked, returned,
          Result[int, string].err("WOOF aggregate limit reached"))
        unsubscribed = tel.woofPublicationResult(
          invoked, returned,
          Result[int, string].err("Not subscribed to the WOOF topic"))
        interrupted = tel.woofPublicationResult(
          invoked, TelTime(), Result[int, string].ok(1))
      check:
        accepted.get("outcome").str == "accepted"
        accepted.get("stage").str == "network"
        accepted.get("reason").str == "none"
        accepted.get("at").get("unix_ns").str == $returned.unixNs
        noPeers.get("reason").str == "accepted_zero_recipients"
        tracked.get("outcome").str == "duplicate_suppressed"
        tracked.get("reason").str == "duplicate"
        held.get("outcome").str == "duplicate_suppressed"
        full.get("outcome").str == "failed"
        full.get("reason").str == "queue_full"
        unsubscribed.get("outcome").str == "failed"
        unsubscribed.get("reason").str == "other"
        interrupted.toJson() == """{"outcome":"unknown"}"""
        errorType(
          TelEvent.PqAggregatePublication, tmap(("result", full))).isSome()
        errorType(
          TelEvent.PqAggregatePublication, tmap(("result", tracked))).isNone()

    test "The Waggle transport of the context":
      let waggle = waggleTransport(
        PqWoofPolicy(pushPhaseMs: 0, requestDelayMs: 100))
      check:
        waggle.get("identity_rule").str == "woof-aggregate-id-v1"
        waggle.get("receipt").get("decompression").str == "before"
        waggle.get("publish").get("acceptance").str == "origin_admission"
        waggle.get("incomplete_receive").get("coverage").str == "not_exposed"
        waggle.get("reconstruction").get("coverage").str == "not_exposed"
        waggle.get("piece_progress").get("coverage").str == "not_exposed"
        # No format without observed progress
        "\"format\"" notin waggle.get("piece_progress").toJson()
        waggle.get("dissemination_policy").toJson() ==
          """{"push_phase_ms":0,"request_delay_ms":100}"""

woofRecordTests()

type FakeTransport = ref object
  accept: bool
  requests: seq[tuple[id: uint64, records: int, bytes: int]]
  outcomes: seq[TelOutcome]
  failed: uint64
  stopped: bool

func transport(fake: FakeTransport): TelTransport =
  TelTransport(
    submit: proc(requestId: uint64, records: int, request: seq[byte]): bool =
      if fake.accept:
        fake.requests.add (requestId, records, request.len)
      fake.accept,
    poll: proc(): seq[TelOutcome] =
      result = fake.outcomes
      fake.outcomes.setLen(0),
    failedCalls: proc(): uint64 = fake.failed,
    shutdown: proc(deadlineMillis: uint64) = fake.stopped = true)

proc testTelemetry(fake: FakeTransport): Telemetry =
  Telemetry.new(
    TelemetryConfig(
      families: {TelFamily.Pq, TelFamily.Cl}, nodeId: "node-a",
      serviceName: "nimbus-bn"),
    fake.transport)

proc exportTests() =
  suite "Telemetry export":
    test "The process has an identity of its own":
      let
        a = testTelemetry(FakeTransport())
        b = testTelemetry(FakeTransport())
      check:
        a.processId != b.processId
        a.processId.len == 36
        a.processId[14] == '4'
        a.processId.count('-') == 4
        a.contextIds[TelFamily.Pq] != a.contextIds[TelFamily.Cl]
        a.newId("x") != a.newId("x")

      let
        first = a.now()
        second = a.now()
      check:
        first.isSet
        second.monoNs >= first.monoNs
        a.point(first).get("process_id").str == a.processId
        a.point(first).get("unix_ns").str == $first.unixNs
        a.pointOr(TelTime(), "not_reached").toJson() ==
          missing("not_reached").toJson()

    test "Records are numbered and sent in requests":
      let
        fake = FakeTransport(accept: true)
        tel = testTelemetry(fake)
      check:
        tel.record(TelEvent.PqContext, tel.now(), tmap(), context = true) == 0
        tel.record(TelEvent.PqDutyScheduled, tel.now(), tmap()) == 1
        tel.record(TelEvent.ClObjectStage, tel.now(), tmap()) == 2
        tel.pendingRecords == 3
      tel.flush()
      check:
        fake.requests.len == 1
        fake.requests[0].records == 3
        # Until the receiver has answered
        tel.pendingRecords == 3
      fake.outcomes.add TelOutcome(
        requestId: fake.requests[0].id, kind: TelOutcomeKind.Acknowledged)
      tel.flush()
      check:
        tel.pendingRecords == 0
        fake.requests.len == 1

    test "Records wait for a transport that is busy, up to a number":
      let
        fake = FakeTransport(accept: false)
        tel = testTelemetry(fake)
      for i in 0 ..< MaxQueuedRecords + 10:
        tel.record(TelEvent.PqAggregateReceived, tel.now(), tmap())
      tel.flush()
      check:
        # The records beyond the queue are dropped, the others kept
        tel.pendingRecords == MaxQueuedRecords
        fake.requests.len == 0
      fake.accept = true
      tel.flush()
      var sent = 0
      for request in fake.requests:
        sent += request.records
        check request.bytes < 4 * 1024 * 1024
      check:
        fake.requests.len > 1
        sent == MaxQueuedRecords

    test "A record that is too large is dropped whole":
      let
        fake = FakeTransport(accept: true)
        tel = testTelemetry(fake)
      tel.record(TelEvent.PqDutyScheduled, tel.now(), tmap(
        ("text", tv(repeat('x', MaxRecordBytes)))))
      check tel.pendingRecords == 0
      tel.record(TelEvent.PqDutyScheduled, tel.now(), tmap(("text", tv("x"))))
      check tel.pendingRecords == 1

    test "A context is announced again when its request is lost":
      let
        fake = FakeTransport(accept: true)
        tel = testTelemetry(fake)
      tel.record(TelEvent.PqContext, tel.now(), tmap(), context = true)
      tel.record(TelEvent.PqDutyScheduled, tel.now(), tmap())
      tel.flush()
      fake.outcomes.add TelOutcome(
        requestId: fake.requests[0].id, kind: TelOutcomeKind.RetriesExhausted)
      tel.flush()
      check:
        # The context alone, as the record it was
        fake.requests.len == 2
        fake.requests[1].records == 1
        tel.pendingRecords == 1

      # A request that the receiver answered is not sent again, whatever it
      # rejected of it
      fake.outcomes.add TelOutcome(
        requestId: fake.requests[1].id, kind: TelOutcomeKind.Partial,
        rejected: 1)
      tel.flush()
      check:
        fake.requests.len == 2
        tel.pendingRecords == 0

    test "Stopping gives up what is left":
      let
        fake = FakeTransport(accept: true)
        tel = testTelemetry(fake)
      tel.record(TelEvent.PqDutyScheduled, tel.now(), tmap())
      tel.stop()
      check:
        fake.stopped
        fake.requests.len == 1
        tel.pendingRecords == 0
      # Nothing is taken after that
      tel.record(TelEvent.PqDutyScheduled, tel.now(), tmap())
      check tel.pendingRecords == 0

exportTests()

proc trafficTests() =
  suite "Telemetry aggregate traffic":
    const
      topic = "/eth2/abcdef01/beacon_aggregate_and_proof/ssz_snappy"
      u0 = 1800000000000000000'u64
      m0 = 5_000_000_000'u64
      ms = 1_000_000'u64

    func counts(bytes, copies: int): string =
      """{"rx":{"payload_bytes":""" & $bytes & ""","message_copies":""" &
        $copies & """},"tx":{"missing":"not_exposed"}}"""
    const unobserved =
      """{"rx":{"missing":"not_observed"},"tx":{"missing":"not_exposed"}}"""

    func buckets(window: PqTrafficWindow): seq[string] =
      var res: seq[string]
      for bucket in window.data.get("buckets").items:
        res.add bucket.toJson()
      res

    test "Ten buckets of 100 ms, duplicates counted, closed after a second":
      let tel = testTelemetry(FakeTransport())
      var
        traffic: PqTraffic
        lost = 0
      traffic.start(TelTime(unixNs: u0, monoNs: m0))
      traffic.observe(topic, m0)
      traffic.count(topic, 100, m0 + 250 * ms)
      traffic.count(topic, 100, m0 + 299 * ms)
      traffic.count(topic, 7, m0 + 999 * ms)
      traffic.count("/eth2/abcdef01/beacon_block/ssz_snappy", 9, m0)
      check traffic.advance(tel, m0 + 999 * ms, lost).len == 0
      let windows = traffic.advance(tel, m0 + 1000 * ms, lost)
      check:
        lost == 0
        windows.len == 1
        windows[0].time.unixNs == u0 + 1_000_000_000'u64
        windows[0].time.monoNs == m0 + 1_000_000_000'u64
        windows[0].data.get("topic").str == topic
        windows[0].data.get("bucket_ns").str == "100000000"
        windows[0].data.get("window_start").toJson() ==
          """{"process_id":"""" & tel.processId &
          """","unix_ns":"1800000000000000000","mono_ns":"5000000000"}"""
        windows[0].data.get("rx_scope").get("copy_basis").str ==
          "all_received_copies"
        windows[0].data.get("rx_scope").get("payload_encoding").str ==
          "compressed"
        windows[0].data.get("tx_scope").get("copy_basis").str ==
          "unavailable"
        windows[0].data.get("tx_scope").get("payload_encoding").str ==
          "unavailable"
        windows[0].buckets == @[
          counts(0, 0), counts(0, 0), counts(200, 2), counts(0, 0),
          counts(0, 0), counts(0, 0), counts(0, 0), counts(0, 0),
          counts(0, 0), counts(7, 1)]

      # The next window starts exactly a second later, with nothing in it
      let next = traffic.advance(tel, m0 + 2500 * ms, lost)
      check:
        next.len == 1
        next[0].data.get("window_start").get("unix_ns").str ==
          "1800000001000000000"
        next[0].data.get("window_start").get("mono_ns").str == "6000000000"
        next[0].buckets == newSeqWith(10, counts(0, 0))

    test "Buckets before the topic was joined are not observed":
      let tel = testTelemetry(FakeTransport())
      var
        traffic: PqTraffic
        lost = 0
      traffic.start(TelTime(unixNs: u0, monoNs: m0))
      traffic.observe(topic, m0 + 350 * ms)
      traffic.count(topic, 5, m0 + 420 * ms)
      let windows = traffic.advance(tel, m0 + 1000 * ms, lost)
      check:
        windows.len == 1
        windows[0].buckets == @[
          unobserved, unobserved, unobserved, unobserved, counts(5, 1),
          counts(0, 0), counts(0, 0), counts(0, 0), counts(0, 0),
          counts(0, 0)]

    test "A topic that is left gets its last window":
      let tel = testTelemetry(FakeTransport())
      var
        traffic: PqTraffic
        lost = 0
      traffic.start(TelTime(unixNs: u0, monoNs: m0))
      traffic.observe(topic, m0)
      traffic.retire(topic)
      traffic.count(topic, 3, m0 + 500 * ms)
      check:
        traffic.advance(tel, m0 + 1000 * ms, lost).len == 1
        traffic.advance(tel, m0 + 2000 * ms, lost).len == 0

      # Left and joined again within a window: counted all along
      traffic.observe(topic, m0 + 2100 * ms)
      traffic.retire(topic)
      traffic.observe(topic, m0 + 2200 * ms)
      check:
        traffic.advance(tel, m0 + 3000 * ms, lost).len == 1
        traffic.advance(tel, m0 + 4000 * ms, lost).len == 1

    test "After a long hold-up the windows beyond the limit are lost":
      let tel = testTelemetry(FakeTransport())
      var
        traffic: PqTraffic
        lost = 0
      traffic.start(TelTime(unixNs: u0, monoNs: m0))
      traffic.observe(topic, m0)
      traffic.count(topic, 11, m0 + 10 * ms)
      let windows = traffic.advance(tel, m0 + 100_500 * ms, lost)
      check:
        windows.len == MaxCatchUpWindows
        lost == 100 - MaxCatchUpWindows
        windows[0].buckets[0] == counts(11, 1)
        windows[^1].data.get("window_start").get("mono_ns").str ==
          $(m0 + uint64(MaxCatchUpWindows - 1) * 1_000_000_000'u64)
      # The windows go on from where the clock is
      let next = traffic.advance(tel, m0 + 101_000 * ms, lost)
      check:
        next.len == 1
        next[0].data.get("window_start").get("mono_ns").str ==
          $(m0 + 100_000_000_000'u64)

trafficTests()
