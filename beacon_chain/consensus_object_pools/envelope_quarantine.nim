# beacon_chain
# Copyright (c) 2025-2027 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

import
  std/tables,
  minilru, chronos,
  ./quarantine_types,
  ../spec/[digest, forks]

export tables, minilru, forks, quarantine_types

from std/sequtils import countIt, toSeq, mapIt
from std/strutils import join

const
  MaxOrphans = int(SLOTS_PER_EPOCH * 3)
    ## Set to same as max block orphans
  MaxUnviables = 16 * 1024
    ## Set to same as max unviable blocks
  MaxUntrustedEnvelopes = 8
    ## Limit space and cpu usage on signature verification

type
  OrphanCacheKey = (Eth2Digest, uint64, Eth2Digest)
  OrphanSource = object
    case trusted: bool
      ## It is set to true when there is source from gossip validated, by root
      ## and by range requests. When it is true, the queue from not-validated
      ## gossip source will be ignored.
    of false:
      arrivalTime: BeaconTime
    of true:
      discard

  OrphanRecord = object
    source: OrphanSource
    case kind: ConsensusFork
    of ConsensusFork.Izar:
      izarEnvelope: izar.SignedExecutionPayloadEnvelope
    of ConsensusFork.Heze:
      hezeEnvelope: heze.SignedExecutionPayloadEnvelope
    else:
      gloasEnvelope: gloas.SignedExecutionPayloadEnvelope

  OrphanLru = LruCache[OrphanCacheKey, OrphanRecord]
  UnviableLru = LruCache[Eth2Digest, ()]

  SeenEnvelope* = object
    builderIdx*: uint64
    time*: BeaconTime
    blobDataAvailable*: bool

  SeenEnvelopesLru = LruCache[Eth2Digest, SeenEnvelope]

  EnvelopeQuarantine* = object
    orphans: OrphanLru
      ## Envelopes that we have received but did not have a block yet. In the
      ## ideal scenario, block should arrive before envelope but that is not
      ## guaranteed. Indexed by `(beacon_block_root, builder_index)` as the
      ## canonical builder is unknown until the block arrives.

    missing*: MissingTable
      ## List of block roots that we would like to have the envelopes but we
      ## have not got yet. Missing envelopes should usually be found when we
      ## received a block, blob or data column.

    unviable*: UnviableLru
      ## List of block roots whose canonical envelopes are unviable.

    seenEnvelopes: SeenEnvelopesLru
      ## Block roots of envelopes whose builder signature was verified,
      ## regardless of whether they have been added to the DAG yet

    missingEvent*: AsyncEvent
      ## This asynchronous event is triggered when a new orphaned block is added
      ## to the quarantine.

template toOrphanCacheKey(
    envelope: ForkySignedExecutionPayloadEnvelope): OrphanCacheKey =
  (
    envelope.message.beacon_block_root,
    envelope.message.builder_index, eth2digest(envelope.signature.toRaw()),
  )

template withEnvelope(record: OrphanRecord, body: untyped): untyped =
  case record.kind
  of ConsensusFork.Izar:
    template forkyEnvelope: untyped {.inject, used.} = record.izarEnvelope
    body
  of ConsensusFork.Heze:
    template forkyEnvelope: untyped {.inject, used.} = record.hezeEnvelope
    body
  else:
    template forkyEnvelope: untyped {.inject, used.} = record.gloasEnvelope
    body

func init(
    T: typedesc[OrphanRecord], envelope: ForkySignedExecutionPayloadEnvelope,
    source: OrphanSource): T =
  when typeof(envelope).kind >= ConsensusFork.Izar:
    T(source: source, kind: ConsensusFork.Izar, izarEnvelope: envelope)
  elif typeof(envelope).kind >= ConsensusFork.Heze:
    T(source: source, kind: ConsensusFork.Heze, hezeEnvelope: envelope)
  else:
    T(source: source, kind: ConsensusFork.Gloas, gloasEnvelope: envelope)

func get(
    record: OrphanRecord, consensusFork: static ConsensusFork
): Opt[consensusFork.SignedExecutionPayloadEnvelope] =
  ## The envelope when it is of `consensusFork`, i.e. of its block's fork.
  when consensusFork >= ConsensusFork.Izar:
    if record.kind == ConsensusFork.Izar:
      return ok(record.izarEnvelope)
  elif consensusFork >= ConsensusFork.Heze:
    if record.kind == ConsensusFork.Heze:
      return ok(record.hezeEnvelope)
  else:
    if record.kind == ConsensusFork.Gloas:
      return ok(record.gloasEnvelope)
  err()

func slot(record: OrphanRecord): Slot =
  withEnvelope(record): forkyEnvelope.message.slot

proc init*(T: typedesc[EnvelopeQuarantine]): T =
  let missingEvent = newAsyncEvent()
  T(
    orphans: OrphanLru.init(MaxOrphans),
    unviable: UnviableLru.init(MaxUnviables),
    seenEnvelopes: SeenEnvelopesLru.init(MaxSeenProposerSlots),
    missing: MissingTable.init(missingEvent),
    missingEvent: missingEvent
  )

func addSeen*(
    self: var EnvelopeQuarantine, root: Eth2Digest, builderIdx: uint64,
    time: BeaconTime) =
  if root notin self.seenEnvelopes:
    self.seenEnvelopes.put(
      root, SeenEnvelope(builderIdx: builderIdx, time: time))

func setBlobDataAvailable*(self: var EnvelopeQuarantine, root: Eth2Digest) =
  var seen = self.seenEnvelopes.peek(root).valueOr:
    return
  seen.blobDataAvailable = true
  discard self.seenEnvelopes.update(root, seen)

func peekSeen*(self: EnvelopeQuarantine, root: Eth2Digest): Opt[SeenEnvelope] =
  self.seenEnvelopes.peek(root)

func hasSeen*(
    self: EnvelopeQuarantine, root: Eth2Digest, builderIdx: uint64): bool =
  let seen = self.peekSeen(root).valueOr:
    return false
  seen.builderIdx == builderIdx

proc addMissing*(self: var EnvelopeQuarantine, root: Eth2Digest) =
  self.missing.add(root)
  self.missingEvent.fire()

proc checkMissing*(self: var EnvelopeQuarantine, max: int): seq[FetchRecord] =
  self.missing.checkMissing(max)

func cleanupOrphans(self: var EnvelopeQuarantine, finalizedSlot: Slot) =
  var toDel: seq[OrphanCacheKey]

  for k, v in self.orphans:
    if v.slot <= finalizedSlot:
      toDel.add k

  for k in toDel:
    self.orphans.del k

iterator peekOrphans(
    self: EnvelopeQuarantine, root: Eth2Digest,
    builderIdx: uint64): (lent OrphanCacheKey, lent OrphanRecord) =
  for k, v in self.orphans:
    if k[0] == root and k[1] == builderIdx:
      yield (k, v)

func delOrphan(
    self: var EnvelopeQuarantine, root: Eth2Digest, builderIdx: uint64) =
  var toDel: seq[OrphanCacheKey]

  for k, _ in self.peekOrphans(root, builderIdx):
    toDel.add(k)

  for k in toDel:
    self.orphans.del(k)

func hasTrustedOrphan*(
    self: EnvelopeQuarantine, root: Eth2Digest, builderIdx: uint64): bool =
  for _, v in self.peekOrphans(root, builderIdx):
    return v.source.trusted
  false

func hasOrphan*(self: EnvelopeQuarantine, root: Eth2Digest): bool =
  for k, _ in self.orphans:
    if k[0] == root:
      return true
  false

func hasOrphan*(
    self: EnvelopeQuarantine,
    envelope: ForkySignedExecutionPayloadEnvelope): bool =
  envelope.toOrphanCacheKey() in self.orphans

func addOrphan(
    self: var EnvelopeQuarantine,
    envelope: ForkySignedExecutionPayloadEnvelope,
    source: OrphanSource) =
  let cacheKey = envelope.toOrphanCacheKey()

  if self.hasTrustedOrphan(cacheKey[0], cacheKey[1]):
    # Overwrite the trusted orphan with the new one.
    if source.trusted:
      self.delOrphan(cacheKey[0], cacheKey[1])
    # ignore untrusted source when there is trusted source.
    else:
      return
  else:
    # remove untrusted envelopes when a trusted source comes in.
    if source.trusted:
      self.delOrphan(cacheKey[0], cacheKey[1])
    # ignore if we already have one with the same signature.
    else:
      if cacheKey in self.orphans:
        return

    if countIt(self.peekOrphans(cacheKey[0], cacheKey[1]), true) >=
        MaxUntrustedEnvelopes:
      return

  self.orphans.put(cacheKey, OrphanRecord.init(envelope, source))

func addOrphan*(
    self: var EnvelopeQuarantine,
    finalizedSlot: Slot,
    envelope: ForkySignedExecutionPayloadEnvelope) =
  self.cleanupOrphans(finalizedSlot)
  self.addOrphan(envelope, OrphanSource(trusted: true))

func addUntrustedOrphan*(
    self: var EnvelopeQuarantine,
    finalizedSlot: Slot,
    envelope: ForkySignedExecutionPayloadEnvelope,
    arrivalTime: BeaconTime) =
  self.cleanupOrphans(finalizedSlot)
  self.addOrphan(
    envelope, OrphanSource(trusted: false, arrivalTime: arrivalTime))

func popOrphan*(
    self: var EnvelopeQuarantine,
    blck: gloas.SignedBeaconBlock | heze.SignedBeaconBlock |
          izar.SignedBeaconBlock,
): auto =
  ## Pop orphaned envelope from trusted source
  const consensusFork = typeof(blck).kind
  let builderIdx =
    blck.message.body.signed_execution_payload_bid.message.builder_index

  for k, v in self.peekOrphans(blck.root, builderIdx):
    if v.source.trusted:
      self.orphans.pop(k).isErrOr:
        return value().get(consensusFork)
    break
  Opt.none(consensusFork.SignedExecutionPayloadEnvelope)

func popUntrustedOrphans*(
    self: var EnvelopeQuarantine,
    blck: gloas.SignedBeaconBlock | heze.SignedBeaconBlock |
          izar.SignedBeaconBlock,
): auto =
  ## Pop orphaned envelopes from untrusted source, with their arrival time
  const consensusFork = typeof(blck).kind
  let builderIdx =
    blck.message.body.signed_execution_payload_bid.message.builder_index

  var
    res: seq[tuple[
      envelope: consensusFork.SignedExecutionPayloadEnvelope,
      arrivalTime: BeaconTime]]
    toDel: seq[OrphanCacheKey]

  for k, v in self.peekOrphans(blck.root, builderIdx):
    if v.source.trusted:
      return default(typeof(res))
    toDel.add(k)
    v.get(consensusFork).isErrOr:
      res.add((envelope: value, arrivalTime: v.source.arrivalTime))

  for k in toDel:
    self.orphans.del(k)

  res

proc remove*(self: var EnvelopeQuarantine, root: Eth2Digest) =
  var toDel: seq[OrphanCacheKey]
  for k, _ in self.orphans:
    if k[0] == root:
      toDel.add k
  for k in toDel:
    self.orphans.del k
  self.missing.del(root)

proc addUnviable*(self: var EnvelopeQuarantine, root: Eth2Digest) =
  self.remove(root)
  self.unviable.put(root, ())

func jsonLog*(envelope: ForkySignedExecutionPayloadEnvelope): string =
  $envelope.message.payload.slot_number & "@" &
    shortLog(envelope.message.beacon_block_root) & ">" &
    shortLog(envelope.message.parent_beacon_block_root)

func debugMissingJsonDump*(q: EnvelopeQuarantine): string =
  let res =
    q.missing.items.keys().toSeq().mapIt("\"" & shortLog(it) & "\"").join(",")
  "{\"count\":" & $len(q.missing.items) & ",\"items\":[" & res & "]}"

func debugUnviablesJsonDump*(q: EnvelopeQuarantine): string =
  let res =
    q.unviable.keys().toSeq().mapIt("\"" & shortLog(it) & "\"").join(",")
  "{\"count\":" & $len(q.unviable) & ",\"items\":[" & res & "]}"

func debugOrphansJsonDump*(q: EnvelopeQuarantine): string =
  var
    res: seq[string]
    minBlockSlot = FAR_FUTURE_SLOT
    maxBlockSlot = GENESIS_SLOT

  for value in q.orphans.values():
    let slot = value.slot
    if slot < minBlockSlot:
      minBlockSlot = slot
    if slot > maxBlockSlot:
      maxBlockSlot = slot
    withEnvelope(value):
      res.add("\"" & jsonLog(forkyEnvelope) & "\"")

  let
    sminBlockSlot = if len(q.orphans) == 0: "not available" else: $minBlockSlot
    smaxBlockSlot = if len(q.orphans) == 0: "not available" else: $maxBlockSlot

  "{\"count\":" & $len(q.orphans) &
    ",\"max_orphans_items\":" & $MaxOrphans &
    ",\"min_block_slot\":\"" & sminBlockSlot & "\"" &
    ",\"max_block_slot\":\"" & smaxBlockSlot & "\"" &
    ",\"items\":[" & res.join(",") & "]}"

func debugJsonDump*(q: EnvelopeQuarantine): string =
  "{\"orphans\":" & q.debugOrphansJsonDump() &
    ",\"missing\":" & q.debugMissingJsonDump() &
    ",\"unviable\":" & q.debugUnviablesJsonDump() & "}"
