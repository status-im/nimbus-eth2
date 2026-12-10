# beacon_chain
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

## `pq.aggregate_traffic`: the aggregate copies that gossip carries, in
## buckets of 100 ms, one record for each second and topic.
##
## https://github.com/ethDreamer/pq-measurement-spec/blob/main/spec/pq.md#short-aggregate-traffic-buckets
##
## Received copies are counted where the gossip library hands the observers
## of the node a decoded RPC message (`PubSubObserver.onRecv`, called from
## `GossipSub.rpcHandler`): every message of the topic, duplicates included,
## with the length of its payload, which is still snappy-compressed there.
##
## Sent copies are not counted. The gossip library calls its send observers
## before it encodes a message for a peer and decides whether the queue of
## that peer takes it or drops it, and has no hook where that queue takes
## it, so `tx` is `not_exposed`.
##
## The windows follow the monotonic clock. The first one starts when the
## observer starts, the next one exactly one second later, and so on; the
## boundaries are labelled in UTC with the wall clock read at that start plus
## the monotonic time since. A window is recorded once it has closed: when
## the timer of the observer wakes up, or when a copy arrives that belongs to
## a later window, whichever comes first.

import
  chronos,
  ./telemetry

export telemetry

const
  BucketNs* = 100_000_000'u64
  BucketCount* = 10
  WindowNs* = BucketNs * BucketCount
  MaxCatchUpWindows* = 60
    ## Windows that are recorded at once after the event loop was held up;
    ## the windows beyond these are counted as lost
  PqCodeTrafficRx =
    "GossipSub.rpcHandler: PubSubObserver.onRecv, each message of the " &
    "decoded RPC, before deduplication and validation; payload length as " &
    "received, snappy-compressed"
  PqCodeTrafficTx =
    "Not exposed: PubSubPeer.send calls the send observers before the " &
    "message is encoded for the peer and before its queue takes or drops " &
    "it, and the gossip library has no hook where the queue takes it"

type
  TrafficCounts = object
    bytes, copies: uint64

  TrafficTopic = object
    topic: string
    observedFrom: uint64
      ## Monotonic time from which copies of the topic are counted
    retired: bool
      ## The node left the topic: its last window is recorded, then it goes
    rx: array[BucketCount, TrafficCounts]

  PqTraffic* = object
    ## The counters of the open window
    started*: bool
    anchor: TelTime
      ## The two clocks when the observer started
    windowStart: uint64
      ## Monotonic start of the open window
    topics: seq[TrafficTopic]

  PqTrafficWindow* = object
    time*: TelTime
      ## When the window closed
    data*: TelValue

var
  pqTraffic {.threadvar.}: PqTraffic
  pqTrafficLoop {.threadvar.}: Future[void].Raising([])

func toUnixNs(traffic: PqTraffic, monoNs: uint64): uint64 =
  traffic.anchor.unixNs + (monoNs - traffic.anchor.monoNs)

func nominal(traffic: PqTraffic, monoNs: uint64): TelTime =
  ## A boundary of a window on both clocks.
  TelTime(unixNs: traffic.toUnixNs(monoNs), monoNs: monoNs)

proc start*(traffic: var PqTraffic, now: TelTime) =
  ## Start the windows at ``now``.
  traffic = PqTraffic(started: true, anchor: now, windowStart: now.monoNs)

proc find(traffic: PqTraffic, topic: string): int =
  for i, t in traffic.topics:
    if t.topic == topic:
      return i
  -1

func windowData(
    tel: Telemetry, traffic: PqTraffic, topic: TrafficTopic): TelValue =
  var buckets = newSeqOfCap[TelValue](BucketCount)
  for i in 0 ..< BucketCount:
    let
      bucketStart = traffic.windowStart + uint64(i) * BucketNs
      rx =
        if bucketStart < topic.observedFrom:
          # Counting started within or after this bucket
          missing("not_observed")
        else:
          tmap(
            ("payload_bytes", tv(topic.rx[i].bytes)),
            ("message_copies", tv(topic.rx[i].copies)))
    buckets.add tmap(("rx", rx), ("tx", missing("not_exposed")))
  tmap(
    ("topic", tv(topic.topic)),
    ("window_start", tel.point(traffic.nominal(traffic.windowStart))),
    ("bucket_ns", ns(BucketNs)),
    ("rx_scope", tmap(
      ("code_location", tv(PqCodeTrafficRx)),
      ("payload_encoding", tv("compressed")),
      ("copy_basis", tv("all_received_copies")))),
    ("tx_scope", tmap(
      ("code_location", tv(PqCodeTrafficTx)),
      ("payload_encoding", tv("unavailable")),
      ("copy_basis", tv("unavailable")))),
    ("buckets", tv(buckets)))

proc nextWindow(traffic: var PqTraffic, windows: uint64) =
  ## Move on by ``windows`` windows, with the counters at zero.
  traffic.windowStart += windows * WindowNs
  var i = 0
  while i < traffic.topics.len:
    if traffic.topics[i].retired:
      traffic.topics.delete(i)
    else:
      reset(traffic.topics[i].rx)
      inc i

proc advance*(
    traffic: var PqTraffic, tel: Telemetry, now: uint64,
    lost: var int): seq[PqTrafficWindow] =
  ## The windows that have closed by the monotonic time ``now``, of each
  ## topic. After a hold-up of more than `MaxCatchUpWindows` windows, those
  ## beyond are not recorded and ``lost`` counts them, once for each topic.
  var res: seq[PqTrafficWindow]
  if not traffic.started or now < traffic.windowStart + WindowNs:
    return res
  let closed = (now - traffic.windowStart) div WindowNs
  for n in 0'u64 ..< min(closed, MaxCatchUpWindows.uint64):
    let close = traffic.nominal(traffic.windowStart + WindowNs)
    for topic in traffic.topics:
      res.add PqTrafficWindow(
        time: close, data: windowData(tel, traffic, topic))
    traffic.nextWindow(1)
  if closed > MaxCatchUpWindows.uint64:
    lost += int(closed - MaxCatchUpWindows.uint64) * traffic.topics.len
    traffic.nextWindow(closed - MaxCatchUpWindows.uint64)
  res

proc observe*(traffic: var PqTraffic, topic: string, now: uint64) =
  ## Count the copies of ``topic`` from the monotonic time ``now``.
  let i = traffic.find(topic)
  if i >= 0:
    # Left and joined again within the window: it was counted all along
    traffic.topics[i].retired = false
  else:
    traffic.topics.add TrafficTopic(topic: topic, observedFrom: now)

proc retire*(traffic: var PqTraffic, topic: string) =
  ## Record the window that is open for ``topic``, then forget it.
  let i = traffic.find(topic)
  if i >= 0:
    traffic.topics[i].retired = true

proc count*(
    traffic: var PqTraffic, topic: string, bytes: int, now: uint64) =
  ## A copy of ``bytes`` of ``topic`` arrived at the monotonic time ``now``,
  ## which no window that is closed covers.
  let i = traffic.find(topic)
  if i < 0 or now < traffic.windowStart:
    return
  let bucket = min(int((now - traffic.windowStart) div BucketNs),
                   BucketCount - 1)
  traffic.topics[i].rx[bucket].bytes += uint64(max(bytes, 0))
  inc traffic.topics[i].rx[bucket].copies

# ----------------------------------------------------------------------------
# The observer of this process

proc recordClosed(tel: Telemetry, now: uint64) =
  var lost = 0
  for window in pqTraffic.advance(tel, now, lost):
    tel.record(TelEvent.PqAggregateTraffic, window.time, window.data)
  if lost > 0:
    tel.observationsLost(TelEvent.PqAggregateTraffic, "capacity", lost)

proc trafficLoop() {.async: (raises: []).} =
  while pqTraffic.started:
    let tel = telemetry()
    if tel.isNil:
      break
    let now = tel.now().monoNs
    tel.recordClosed(now)
    # A millisecond after the close, for the window to be closed then
    let wait = pqTraffic.windowStart + WindowNs - now + 1_000_000'u64
    try:
      await sleepAsync(chronos.nanoseconds(int64(wait)))
    except CancelledError:
      break

proc startPqTraffic() =
  if pqTraffic.started or not telemetryEnabled(TelFamily.Pq):
    return
  pqTraffic.start(telemetry().now())
  pqTrafficLoop = trafficLoop()

proc observePqAggregateTopic*(topic: string) =
  ## Count the aggregate copies of ``topic``, which the node has joined.
  if not telemetryEnabled(TelFamily.Pq):
    return
  startPqTraffic()
  let tel = telemetry()
  let now = tel.now().monoNs
  tel.recordClosed(now)
  pqTraffic.observe(topic, now)

proc retirePqAggregateTopic*(topic: string) =
  ## The node left the aggregate topic ``topic``.
  if pqTraffic.started:
    pqTraffic.retire(topic)

proc notePqAggregateCopy*(topic: string, bytes: int) =
  ## Gossip delivered a message of ``topic`` whose payload is ``bytes`` long.
  if not pqTraffic.started or pqTraffic.find(topic) < 0 or
      not telemetryEnabled(TelFamily.Pq):
    # Most messages are of other topics: they cost a comparison or two
    return
  let tel = telemetry()
  let now = tel.now().monoNs
  tel.recordClosed(now)
  pqTraffic.count(topic, bytes, now)

proc stopPqTraffic*() =
  ## Record the windows that have closed; the open one stays unknown.
  if not pqTraffic.started:
    return
  let tel = telemetry()
  if not tel.isNil:
    tel.recordClosed(tel.now().monoNs)
  pqTraffic = PqTraffic()
  if not pqTrafficLoop.isNil and not pqTrafficLoop.finished:
    pqTrafficLoop.cancelSoon()
