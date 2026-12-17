# beacon_chain
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

## The `cl-attestation` profile of measurement events: single attestations as
## they are published and received over gossip, and the attestation subnets
## that the node is subscribed to.
##
## https://github.com/ethDreamer/pq-measurement-spec/blob/main/spec/cl-attestation.md
##
## What this node records, and where:
##
## * `eth.cl.object_received`: when gossip hands over a single attestation,
##   before it is decoded (`eth2_network.addValidator`), recorded once the
##   decoding has given its slot, for the slots that are sampled.
## * `eth.cl.object_publication`: around the call of the gossip library that
##   publishes a single attestation (`eth2_network.broadcastAttestation`).
## * `eth.cl.attestation_subscription`: the subscriptions of the gossip
##   library to attestation topics (`eth2_network.subscribe`, `unsubscribe`),
##   with a snapshot of them in each epoch.

import
  std/[strutils, tables],
  stew/byteutils,
  ../spec/datatypes/base,
  ./telemetry, ./cl_events

export telemetry, base, cl_events

const
  DedupSlots = 4
  MaxTrackedKeys = 16384
  ObjectKind = "single_attestation"

type
  SubscriptionStream = object
    subnets: set[0 .. 63]
    next: uint64
      ## `subscription_seq` of the next record

var
  sampled {.threadvar.}: set[0 .. 63]
  slotsPerEpochTel {.threadvar.}: uint64
  seenKeys {.threadvar.}: Table[string, Slot]
  latestSlot {.threadvar.}: Slot
  streams {.threadvar.}: OrderedTable[string, SubscriptionStream]
  snapshotEpoch {.threadvar.}: Opt[Epoch]

template attTel*(): bool =
  telemetryEnabled(TelFamily.ClAttestation)

func attestationSampled*(slot: Slot): bool =
  ## Whether the votes of ``slot`` are recorded.
  {.cast(noSideEffect).}:
    slotsPerEpochTel != 0 and
      int(slot.uint64 mod slotsPerEpochTel) in sampled

func parseAttestationTopic*(
    topic: string): Opt[tuple[forkDigest: string, subnet: int]] =
  ## The fork digest, as lower case hex without a prefix, and the subnet of
  ## an attestation topic `/eth2/{fork_digest}/beacon_attestation_{subnet}/...`.
  let parts = topic.split('/')
  if parts.len < 4 or parts[1] != "eth2" or parts[2].len != 8:
    return Opt.none(tuple[forkDigest: string, subnet: int])
  const prefix = "beacon_attestation_"
  if not parts[3].startsWith(prefix):
    return Opt.none(tuple[forkDigest: string, subnet: int])
  let subnet =
    try: parseInt(parts[3][prefix.len .. ^1])
    except ValueError: return Opt.none(tuple[forkDigest: string, subnet: int])
  if subnet notin 0 .. 63:
    return Opt.none(tuple[forkDigest: string, subnet: int])
  Opt.some (parts[2].toLowerAscii(), subnet)

func attestationObject*(
    forkDigest: string, slot: Slot, beaconBlockRoot: Eth2Digest,
    committeeIndex, attesterIndex: uint64): TelValue =
  ## The root of the signed attestation is not computed for the events: the
  ## gossip identifier is what joins publication and receipt.
  tmap(
    ("kind", tv(ObjectKind)),
    ("fork_digest",
      if forkDigest.len == 8: tv("0x" & forkDigest)
      else: missing("not_exposed")),
    ("slot", tv(slot.uint64)),
    ("committee_index", tv($committeeIndex)),
    ("attester_index", tv($attesterIndex)),
    ("beacon_block_root", hex(beaconBlockRoot.data)),
    ("signed_vote_root", missing("not_exposed")))

# ----------------------------------------------------------------------------
# Context

proc recordClAttestationContext*(
    genesisValidatorsRoot: Eth2Digest, genesisTime, slotNanos: uint64,
    clientRevision: string, slotsPerEpoch: uint64) =
  ## `eth.cl.context` of the profile, which covers single attestations only.
  if not attTel():
    return
  let tel = telemetry()

  func hook(status, description: string): TelValue =
    tmap(("status", tv(status)), ("description", tv(description)))

  slotsPerEpochTel = slotsPerEpoch
  sampled = {}
  var positions: seq[TelValue]
  if tel.config.attestationSlots.len == 0:
    for position in 0'u64 ..< slotsPerEpoch:
      sampled.incl position.int
      positions.add tv(position)
  else:
    for position in tel.config.attestationSlots:
      sampled.incl position.int
      positions.add tv(position)

  const noOperation = "A single attestation has no such operation"
  tel.record(TelEvent.ClContext, tel.now(), tmap(
    ("chain", tmap(
      ("genesis_validators_root", hex(genesisValidatorsRoot.data)),
      ("genesis_time_unix_seconds", tv(genesisTime)),
      ("slot_duration_ns", ns(slotNanos)))),
    ("client_revision", tv(clientRevision)),
    ("instrumentation_revision", tv(TelemetryInstrumentationRevision)),
    ("protocol", tv("gossipsub")),
    ("protocol_variant", tv("nim-libp2p gossipsub v1.2")),
    ("gossip_id_rule", tv(GossipIdRule & ";lowercase-0x-hex")),
    ("deployment_ref", tv("deployment/" & tel.config.nodeId)),
    ("clock", tmap(
      ("source_process_id", tv(tel.processId)),
      ("wall_resolution_ns", ns(1)),
      ("monotonic_resolution_ns", ns(1)),
      ("monotonic_origin", tv("start of the measurement events")))),
    ("coverage", tv(@[tmap(
      ("object_kind", tv(ObjectKind)),
      ("hooks", tmap(
        ("handoff", hook("available",
          "eth2_network.broadcast: before the SSZ and snappy encoding of " &
          "the single attestation that broadcastAttestation is given")),
        ("network_result", hook("available",
          "eth2_network.broadcast: around PubSub.publish, which returns " &
          "the number of peers that the message was sent to once it has " &
          "queued it for them; zero is recorded as accepted with the " &
          "reason accepted_zero_recipients")),
        ("receipt", hook("available",
          "eth2_network.addValidator: start of the topic validator, after " &
          "the gossip library has decompressed the message for its " &
          "identifier and dropped duplicates, before the decoding and the " &
          "validation. The record is made after the decoding, which gives " &
          "the slot that sampling decides on, with the time of receipt")),
        ("decode", hook("not_exposed",
          "The decoding is not timed for single attestations")),
        ("validation", hook("not_exposed",
          "Eth2Processor.processPqAttestation follows the receipt on the " &
          "thread of the event loop and is not timed")),
        ("import", hook("not_applicable", noOperation)),
        ("payload_available", hook("not_applicable", noOperation)),
        ("execution_validation", hook("not_applicable", noOperation)))),
      ("receipt_after_decompression", tv("yes")),
      ("receipt_after_deduplication", tv("yes")),
      ("receipt_after_validation_queue", tv("no")),
      ("receive_sources", tv(@[tv("gossip")])),
      ("publication_roles", tv(@[
        tv($ClPublishRole.Originator), tv($ClPublishRole.ApiSubmission)])),
      ("receipt_identity", tv("gossip_id")))])),
    ("limits", tmap(
      ("dedup_slots", tv(DedupSlots)),
      ("max_tracked_receipts", tv(MaxTrackedKeys)),
      ("summary_timeout_slots", tv(2)))),
    ("attestation_sampling", tmap(
      ("slots_per_epoch", tv(slotsPerEpoch)),
      ("slot_positions", tv(positions)))),
    ("attestation_subscriptions", hook("available",
      "eth2_network.subscribe and unsubscribe of attestation topics, when " &
      "the gossip library has taken the change, with a snapshot of the " &
      "topics of each fork digest at the first slot of each epoch " &
      "(updateAttestationSubnetHandlers)"))), context = true,
    family = Opt.some TelFamily.ClAttestation)

# ----------------------------------------------------------------------------
# Receipt

proc firstObservation(key: string, slot: Slot): bool =
  ## Whether ``key`` was not observed in the window of `DedupSlots` slots.
  if slot > latestSlot:
    latestSlot = slot
  if key in seenKeys:
    return false
  if seenKeys.len >= MaxTrackedKeys:
    var stale: seq[string]
    for seenKey, seenSlot in seenKeys:
      if seenSlot + DedupSlots < latestSlot:
        stale.add seenKey
    for seenKey in stale:
      seenKeys.del seenKey
    if seenKeys.len >= MaxTrackedKeys:
      # Recorded without the key: a copy of it may be recorded again
      telemetry().observationsLost(
        TelEvent.ClObjectReceived, "dedup_pool_full")
      return true
  seenKeys[key] = slot
  true

proc recordAttestationReceived*(
    topic: string, gossipId: openArray[byte], received: TelTime,
    slot: Slot, beaconBlockRoot: Eth2Digest,
    committeeIndex, attesterIndex: uint64) =
  ## `eth.cl.object_received` of a single attestation of a sampled slot, that
  ## gossip handed over at ``received``.
  if not attTel() or not attestationSampled(slot):
    return
  let route = parseAttestationTopic(topic)
  if gossipId.len == 0:
    telemetry().observationsLost(TelEvent.ClObjectReceived, "no_identity")
    return
  if not firstObservation(
      byteutils.toHex(gossipId) & "/" & topic, slot):
    return
  let tel = telemetry()
  tel.record(TelEvent.ClObjectReceived, received, tmap(
    ("receipt", tel.reference(tel.newId("receipt"))),
    ("object_kind", tv(ObjectKind)),
    ("message", clMessage(topic, gossipId)),
    ("source", tv("gossip")),
    ("received", tel.point(received)),
    ("object", attestationObject(
      if route.isSome: route.get.forkDigest else: "",
      slot, beaconBlockRoot, committeeIndex, attesterIndex)),
    ("attestation_subnet",
      if route.isSome: tv(route.get.subnet) else: missing("not_exposed"))),
    family = Opt.some TelFamily.ClAttestation)

# ----------------------------------------------------------------------------
# Publication

proc recordAttestationPublication*(
    slot: Slot, beaconBlockRoot: Eth2Digest,
    committeeIndex, attesterIndex: uint64, topic: string,
    gossipId: openArray[byte], role: ClPublishRole,
    handoff, invoked, returned: TelTime, peers: int) =
  ## `eth.cl.object_publication` of a single attestation of a sampled slot.
  if not attTel() or not handoff.isSet or not attestationSampled(slot):
    return
  let
    tel = telemetry()
    closed = tel.now()
    route = parseAttestationTopic(topic)
  tel.record(TelEvent.ClObjectPublication, closed, tmap(
    ("publication", tel.reference(tel.newId("publication"))),
    ("object_kind", tv(ObjectKind)),
    ("object", attestationObject(
      if route.isSome: route.get.forkDigest else: "",
      slot, beaconBlockRoot, committeeIndex, attesterIndex)),
    ("message", clMessage(topic, gossipId)),
    ("role", tv($role)),
    ("origin",
      if role == ClPublishRole.Originator:
        tmap(
          ("basis", tv("local_duty")),
          ("reference", tv(
            "attestation-" & $slot & "-" & $attesterIndex)))
      else:
        tmap(("basis", tv("unknown")))),
    ("handoff", tel.point(handoff)),
    ("invoked", tel.pointOr(invoked, "not_reached")),
    ("result", tel.publicationResult(invoked, returned, peers)),
    ("closed", tel.closure(
      closed,
      if returned.isSet or not invoked.isSet: "resolved"
      else: "interrupted")),
    ("attestation_subnet",
      if route.isSome: tv(route.get.subnet) else: missing("not_exposed"))),
    family = Opt.some TelFamily.ClAttestation)

# ----------------------------------------------------------------------------
# Subscriptions

proc subscriptionRecord(
    tel: Telemetry, forkDigest: string, operation: string,
    subnets: openArray[int], observed: TelTime) =
  var values: seq[TelValue]
  for subnet in subnets:
    values.add tv(subnet)
  let subscriptionSeq = streams.getOrDefault(forkDigest).next
  streams.mgetOrPut(forkDigest, SubscriptionStream()).next =
    subscriptionSeq + 1
  tel.record(TelEvent.ClAttestationSubscription, observed, tmap(
    ("fork_digest", tv("0x" & forkDigest)),
    ("subscription_seq", tv(subscriptionSeq)),
    ("operation", tv(operation)),
    ("subnets", tv(values)),
    ("observed", tel.point(observed))))

proc snapshot(tel: Telemetry, forkDigest: string, observed: TelTime) =
  var subnets: seq[int]
  for subnet in streams.getOrDefault(forkDigest).subnets:
    subnets.add subnet
  tel.subscriptionRecord(forkDigest, "snapshot", subnets, observed)

proc attestationTopicSubscribed*(topic: string, subscribed: bool) =
  ## The gossip library took a subscription to ``topic``, or the end of one.
  ## A topic that is not of attestations, and a change that changes nothing,
  ## are not recorded.
  if not attTel():
    return
  let route = parseAttestationTopic(topic).valueOr:
    return
  let
    tel = telemetry()
    observed = tel.now()
  if route.forkDigest notin streams:
    # The stream of a fork digest starts with what it had: nothing, as it
    # was not tracked
    streams[route.forkDigest] = SubscriptionStream()
    tel.snapshot(route.forkDigest, observed)
  let had = route.subnet in streams.getOrDefault(route.forkDigest).subnets
  if had == subscribed:
    return
  if subscribed:
    streams.mgetOrPut(route.forkDigest, SubscriptionStream()).subnets.incl(
      route.subnet)
  else:
    streams.mgetOrPut(route.forkDigest, SubscriptionStream()).subnets.excl(
      route.subnet)
  tel.subscriptionRecord(
    route.forkDigest, if subscribed: "subscribe" else: "unsubscribe",
    [route.subnet], observed)

proc attestationSubscriptionEpoch*(epoch: Epoch) =
  ## A snapshot of the subscriptions of each tracked fork digest, once in
  ## ``epoch``; a fork digest without subscriptions left is no longer
  ## tracked after it.
  if not attTel() or snapshotEpoch == Opt.some(epoch):
    return
  snapshotEpoch = Opt.some epoch
  let
    tel = telemetry()
    observed = tel.now()
  var done: seq[string]
  for forkDigest, stream in streams:
    tel.snapshot(forkDigest, observed)
    if stream.subnets == {}:
      done.add forkDigest
  for forkDigest in done:
    streams.del forkDigest
