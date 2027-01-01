# beacon_chain
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

## The transport of the measurement events: OTLP/gRPC or OTLP/HTTP with a
## protobuf body, without TLS, from a thread of its own in the Rust library
## that the node links (`beacon_chain/pq/leanxmss_ffi/src/otlp.rs`).

import
  ./telemetry,
  # Links the library
  ../spec/xmss

export telemetry

type OtlpOutcome {.bycopy.} = object
  id: uint64
  status: uint32
  rejected: uint64

proc otlp_start(
  protocol: uint32, host: ptr byte, hostLen: csize_t, port: uint16,
  path: ptr byte, pathLen: csize_t, gzip: uint32, timeoutMs, retryMs: uint64,
  headers: ptr byte, headersLen: csize_t, queue: csize_t): int32 {.
  importc, cdecl.}
proc otlp_submit(
  id, records: uint64, data: ptr byte, len: csize_t): int32 {.importc, cdecl.}
proc otlp_poll(
  outcomes: ptr OtlpOutcome, capacity: csize_t): csize_t {.importc, cdecl.}
proc otlp_failed_calls(): uint64 {.importc, cdecl.}
proc otlp_shutdown(deadlineMs: uint64): int32 {.importc, cdecl.}

func bytesPtr(value: string): ptr byte =
  if value.len == 0: nil else: cast[ptr byte](unsafeAddr value[0])

proc startOtlpTransport*(
    config: TelemetryConfig): Result[TelTransport, string] =
  ## Start the one transport of this process for ``config``.
  var headers: string
  for (name, value) in config.headers:
    headers.add name
    headers.add '\0'
    headers.add value
    headers.add '\0'
  if otlp_start(
      (if config.protocol == TelProtocol.Grpc: 0'u32 else: 1'u32),
      bytesPtr(config.host), csize_t(config.host.len), config.port,
      bytesPtr(config.path), csize_t(config.path.len), uint32(config.gzip),
      config.timeoutMillis, RetryMillis, bytesPtr(headers),
      csize_t(headers.len), csize_t(TransportQueue)) != 1:
    return err("cannot start the export of measurement events")

  ok TelTransport(
    submit: proc(requestId: uint64, records: int, request: seq[byte]): bool =
      request.len > 0 and otlp_submit(
        requestId, uint64(records), unsafeAddr request[0],
        csize_t(request.len)) == 1,
    poll: proc(): seq[TelOutcome] =
      var
        res: seq[TelOutcome]
        outcomes: array[16, OtlpOutcome]
      while true:
        let count = int(otlp_poll(addr outcomes[0], csize_t(outcomes.len)))
        for i in 0 ..< count:
          res.add TelOutcome(
            requestId: outcomes[i].id,
            kind:
              case outcomes[i].status
              of 0: TelOutcomeKind.Acknowledged
              of 1: TelOutcomeKind.Partial
              of 3: TelOutcomeKind.RetriesExhausted
              of 4: TelOutcomeKind.Shutdown
              else: TelOutcomeKind.Failed,
            rejected: outcomes[i].rejected)
        if count < outcomes.len:
          break
      res,
    failedCalls: proc(): uint64 =
      otlp_failed_calls(),
    shutdown: proc(deadlineMillis: uint64) =
      discard otlp_shutdown(deadlineMillis))
