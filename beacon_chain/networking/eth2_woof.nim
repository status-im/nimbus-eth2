# beacon_chain
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

## WOOF (EIP-8529): PQ aggregates over Waggle in place of the
## `beacon_aggregate_and_proof` gossipsub topic.
##
## nim-libp2p runs the networking side of the EIP: chunking, the Merkle
## commitment, aggregate state, push, announce, request and serve. This module
## mounts Waggle on the switch of the node, hands WOOF a Snappy codec, and
## gives the rest of the beacon node an API in its own types; the consensus
## checks are passed in as callbacks.
##
## `PqWoofMode` selects one of the two parameter sets of
## ethereum/network-specs#2: announce and pull, where only the aggregator
## pushes, and WOOF with pushes.
##
## https://github.com/ethereum/EIPs/pull/12792

import
  std/strutils,
  results, chronos, chronicles,
  libp2p/[switch, peerid, crypto/crypto],
  libp2p/protocols/waggle,
  libp2p/protocols/waggle/woof,
  ../spec/digest

from ../spec/network import PqWoofMode

# Not imported whole: the `codec` module that `snappy` exports would hide the
# `codec=` setter that the generic `Waggle.new` uses
from snappy import nil

export results, peerid, PqWoofMode

logScope:
  topics = "woof"

const
  PqWoofIgnorePrefix* = "IGNORE: "
    ## WOOF turns every failure of the header callback into a REJECT. A
    ## failure that is an IGNORE in the gossip validation of the PQ fork, such
    ## as an unknown block, starts with this, and its sender is not penalized.

  PqWoofMaxMessageSize* = MaxWoofMessageSize
  PqTotalProofChunks* = TotalProofChunks

type
  PqWoofVerdict* {.pure.} = enum
    Accept
    Ignore
    Reject

  PqAggregateId* = object
    ## The `AggregateID` of EIP-8529, in the types of the beacon node
    slot*: uint64
    aggregatorIndex*: uint64
    headerRoot*: Eth2Digest

  PqWoofIdValidator* = proc(
    topic: string, id: PqAggregateId): PqWoofVerdict {.gcsafe, raises: [].}
    ## The checks of an `AggregateID` that need the clock, the fork digest or
    ## the state. Called once for each aggregate that is not tracked yet.

  PqWoofHeaderValidator* = proc(
    topic: string, id: PqAggregateId, signedHeader: seq[byte]
  ): Result[Eth2Digest, string] {.gcsafe, raises: [].}
    ## Decodes and checks a `SignedAggregateHeader`, and returns its
    ## `proof_chunks_root`. Errors not starting with `PqWoofIgnorePrefix`
    ## penalize the sender.

  PqWoofEventKind* {.pure.} = enum
    Completed ## every chunk is held and matches the root; `proof` is set
    Invalid ## the reassembled proof does not match the signed root
    Rejected ## a message failed a check; see `penalize`

  PqWoofEvent* = object
    kind*: PqWoofEventKind
    topic*: string
    id*: PqAggregateId
    peerId*: PeerId
    proof*: seq[byte]
    reason*: string

  PqWoofEventHandler* = proc(event: PqWoofEvent) {.gcsafe, raises: [].}

  PqWoofStats* = WoofStats
    ## Counters of WOOF since it was set up: chunks pushed, served, received
    ## and requested, duplicates, and request timeouts

  PqWoof* = ref object
    waggle: Waggle
    woof: Woof
    config: WoofConfig
    mode: PqWoofMode
    started: bool

func penalize*(event: PqWoofEvent): bool =
  ## Whether the sender of a rejected message should be penalized
  event.kind == PqWoofEventKind.Rejected and
    not event.reason.startsWith(PqWoofIgnorePrefix)

func toBytes(topic: string): seq[byte] =
  @(topic.toOpenArrayByte(0, topic.high))

func toTopic(topicId: TopicId): string =
  var res = newString(topicId.len)
  for i, b in topicId:
    res[i] = char(b)
  res

func toEth2Digest(root: Root): Eth2Digest =
  Eth2Digest(data: root)

func toPqAggregateId(id: AggregateId): PqAggregateId =
  PqAggregateId(
    slot: id.slot, aggregatorIndex: id.aggregatorIndex,
    headerRoot: id.headerRoot.toEth2Digest)

func toAggregateId(id: PqAggregateId): AggregateId =
  AggregateId(
    slot: id.slot, aggregatorIndex: id.aggregatorIndex,
    headerRoot: id.headerRoot.data)

func snappyCodec(): WoofCodec =
  ## Each `AggregatePiece` is compressed on its own with Snappy block
  ## compression. WOOF checks the compressed length against the uncompressed
  ## one in the header; `snappy.decode` allocates nothing beyond `maxLength`.
  WoofCodec(
    compress: proc(data: seq[byte]): seq[byte] {.gcsafe, raises: [].} =
      snappy.encode(data),
    decompress: proc(
        data: seq[byte], maxLength: int
    ): Result[seq[byte], string] {.gcsafe, raises: [].} =
      let decoded = snappy.decode(data, maxLength.uint32)
      if decoded.len == 0 and data.len > 0:
        err("invalid or oversized Snappy block")
      else:
        ok(decoded),
  )

func woofConfig*(mode: PqWoofMode): WoofConfig =
  ## The parameters of EIP-8529, with the `PUSH_PHASE` and `REQUEST_DELAY` of
  ## ``mode``
  case mode
  of PqWoofMode.AnnouncePull: WoofConfig.init(WoofMode.AnnouncePull)
  of PqWoofMode.WithPushes: WoofConfig.init(WoofMode.WithPushes)

proc pqProofChunksRoot*(proof: openArray[byte]): Result[Eth2Digest, string] =
  ## `compute_proof_chunks_root` of EIP-8529
  ok (? proofChunksRoot(proof)).toEth2Digest

func waggleConfig(maxPeers: int): WaggleConfig =
  ## Each peer subscribes to the topic and we to its, under up to two fork
  ## digests around a fork; connections count against the stream limit too.
  let streams = max(128, 4 * maxPeers + 16)
  WaggleConfig(
    maxMessageSize: PqWoofMaxMessageSize,
    maxStreams: streams,
    maxStreamsPerPeer: 16,
  )

proc newPqWoof*(
    switch: Switch, maxPeers: int, rng: Rng = nil): PqWoof {.raises: [LPError].} =
  ## Mount Waggle on ``switch``, which must not have started yet. WOOF itself
  ## is set up by `init`, once the beacon node has what its checks need.
  ##
  ## Not generic, so that the generic `Waggle.new` is instantiated here: the
  ## `codec` module that `snappy` exports, where the callers import it whole,
  ## hides the `codec=` setter it uses.
  let res = PqWoof()
  proc onWaggleEvent(event: WaggleEvent) {.gcsafe, raises: [].} =
    if res.woof != nil:
      res.woof.handleEvent(event)
  res.waggle = Waggle.new(
    config = waggleConfig(maxPeers), onEvent = onWaggleEvent, rng = rng,
    switch = switch)
  switch.mount(res.waggle)
  res

func initialized*(w: PqWoof): bool =
  not w.isNil and not w.woof.isNil

proc init*(
    w: PqWoof, validateId: PqWoofIdValidator,
    validateHeader: PqWoofHeaderValidator, onEvent: PqWoofEventHandler,
    mode = PqWoofMode.AnnouncePull, rng: Rng = nil) =
  doAssert not w.initialized, "WOOF is set up once"
  let config = woofConfig(mode)
  config.validate().expect("the parameter sets of the EIP are valid")
  doAssert validateId != nil and validateHeader != nil and onEvent != nil
  proc idValidator(
      topicId: TopicId, id: AggregateId): WoofVerdict {.gcsafe, raises: [].} =
    case validateId(topicId.toTopic, id.toPqAggregateId)
    of PqWoofVerdict.Accept: WoofVerdict.Accept
    of PqWoofVerdict.Ignore: WoofVerdict.Ignore
    of PqWoofVerdict.Reject: WoofVerdict.Reject

  proc headerValidator(
      topicId: TopicId, id: AggregateId, signedHeader: seq[byte]
  ): Result[Root, string] {.gcsafe, raises: [].} =
    ok (? validateHeader(topicId.toTopic, id.toPqAggregateId, signedHeader)).data

  proc woofEvent(event: WoofEvent) {.gcsafe, raises: [].} =
    let kind =
      case event.kind
      of WoofEventKind.Completed: PqWoofEventKind.Completed
      of WoofEventKind.Invalid: PqWoofEventKind.Invalid
      of WoofEventKind.Rejected: PqWoofEventKind.Rejected
    onEvent(PqWoofEvent(
      kind: kind, topic: event.topicId.toTopic, id: event.id.toPqAggregateId,
      peerId: event.peerId, proof: event.proof, reason: event.reason))

  w.config = config
  w.mode = mode
  w.woof = Woof.new(
    w.waggle, snappyCodec(), idValidator, headerValidator,
    onEvent = woofEvent, config = w.config, rng = rng)
  info "WOOF set up", mode, pushPhase = config.pushPhase,
    requestDelay = config.requestDelay

func pushPhase*(w: PqWoof): Duration =
  ## `PUSH_PHASE` of the WOOF of this node
  w.config.pushPhase

func requestDelay*(w: PqWoof): Duration =
  ## `REQUEST_DELAY` of the WOOF of this node
  w.config.requestDelay

proc start*(w: PqWoof) {.async: (raises: [CancelledError]).} =
  ## Start the timers of WOOF; Waggle starts with the switch.
  if w.initialized and not w.started:
    w.started = true
    await w.woof.start()

proc stop*(w: PqWoof) {.async: (raises: []).} =
  if w.initialized and w.started:
    w.started = false
    await w.woof.stop()

proc subscribe*(w: PqWoof, topic: string): Result[void, string] =
  doAssert w.initialized
  let attempt = ? w.woof.subscribe(topic.toBytes)
  if attempt.blockedConnections.len > 0:
    debug "WOOF topic not opened on every connection", topic,
      blocked = attempt.blockedConnections.len
  ok()

proc unsubscribe*(w: PqWoof, topic: string) {.async: (raises: []).} =
  if w.initialized:
    discard await w.woof.unsubscribe(topic.toBytes)

proc publish*(
    w: PqWoof, topic: string, id: PqAggregateId, signedHeader: seq[byte],
    proof: seq[byte]): Result[int, string] =
  ## Broadcast an aggregate of this node: its chunks are pushed and announced.
  ## Returns the number of chunk messages queued.
  doAssert w.initialized
  w.woof.publish(topic.toBytes, id.toAggregateId, signedHeader, proof)

proc invalidate*(w: PqWoof, topic: string, id: PqAggregateId): bool =
  ## Stop spreading a completed aggregate whose proof failed the checks
  w.initialized and w.woof.invalidate(topic.toBytes, id.toAggregateId)

proc prune*(w: PqWoof, topic: string, minSlot: uint64): int =
  ## Forget the aggregates of slots before ``minSlot``
  if w.initialized: w.woof.prune(topic.toBytes, minSlot) else: 0

proc isTracked*(w: PqWoof, topic: string, id: PqAggregateId): bool =
  w.initialized and w.woof.isTracked(topic.toBytes, id.toAggregateId)

proc heldChunks*(w: PqWoof, topic: string, id: PqAggregateId): int =
  if w.initialized: w.woof.held(topic.toBytes, id.toAggregateId).card else: 0

proc subscribers*(w: PqWoof, topic: string): seq[PeerId] =
  if w.isNil: @[] else: w.waggle.subscribers(topic.toBytes)

func mode*(w: PqWoof): PqWoofMode =
  doAssert w.initialized
  w.mode

func announcesAndPulls*(w: PqWoof): bool =
  ## Whether only the aggregator pushes and requests start at once
  w.initialized and w.woof.config.announcesAndPulls

func stats*(w: PqWoof): PqWoofStats =
  ## Counters since WOOF was set up; `stop` does not reset them
  if w.initialized: w.woof.stats else: default(PqWoofStats)
