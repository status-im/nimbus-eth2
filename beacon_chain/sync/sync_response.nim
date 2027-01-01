# beacon_chain
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [].}

import std/[sequtils, strutils],
       results,
       ../spec/[helpers, forks, column_map],
       ../spec/datatypes/[fulu, gloas, heze, izar]

type
  ForkedSignedBeaconBlocks =
    ForkedSignedBeaconBlock | ref ForkedSignedBeaconBlock

  GloasSyncResponseRecord*[T: ForkedSignedBeaconBlocks] = object
    signedBlock*: T
    signedEnvelope*: ref gloas.SignedExecutionPayloadEnvelope
    hezeSignedEnvelope*: ref heze.SignedExecutionPayloadEnvelope
    izarSignedEnvelope*: ref izar.SignedExecutionPayloadEnvelope

  SyncResponseItem* = GloasSyncResponseRecord[ref ForkedSignedBeaconBlock]

func slot*[T: ForkedSignedBeaconBlocks](
    r: GloasSyncResponseRecord[T]
): Slot {.inline.} =
  when T is ForkedSignedBeaconBlock:
    r.signedBlock.slot
  else:
    r.signedBlock[].slot

func root*[T: ForkedSignedBeaconBlocks](
    r: GloasSyncResponseRecord[T]
): Eth2Digest {.inline.} =
  when T is ForkedSignedBeaconBlock:
    r.signedBlock.root
  else:
    r.signedBlock[].root

func parent_root*[T: ForkedSignedBeaconBlocks](
    r: GloasSyncResponseRecord[T]
): Eth2Digest {.inline.} =
  when T is ForkedSignedBeaconBlock:
    r.signedBlock.parent_root
  else:
    r.signedBlock[].parent_root

func toBlockId*[T: ForkedSignedBeaconBlocks](
    r: GloasSyncResponseRecord[T]
): BlockId {.inline.} =
  when T is ForkedSignedBeaconBlock:
    r.signedBlock.toBlockId()
  else:
    r.signedBlock[].toBlockId()

template forkyEnvelope*(
    r: GloasSyncResponseRecord,
    E: typedesc[ForkySignedExecutionPayloadEnvelope]): untyped =
  when E.kind >= ConsensusFork.Izar:
    r.izarSignedEnvelope
  elif E.kind >= ConsensusFork.Heze:
    r.hezeSignedEnvelope
  else:
    r.signedEnvelope

template forkyEnvelope*(
    r: GloasSyncResponseRecord, consensusFork: static ConsensusFork): untyped =
  r.forkyEnvelope(consensusFork.SignedExecutionPayloadEnvelope)

func envelopeSlot*(r: GloasSyncResponseRecord): Opt[Slot] =
  if not(isNil(r.izarSignedEnvelope)):
    Opt.some(r.izarSignedEnvelope[].slot())
  elif not(isNil(r.hezeSignedEnvelope)):
    Opt.some(r.hezeSignedEnvelope[].slot())
  elif not(isNil(r.signedEnvelope)):
    Opt.some(r.signedEnvelope[].slot())
  else:
    Opt.none(Slot)

func privLog(r: GloasSyncResponseRecord): string =
  if r.envelopeSlot().isNone(): "(0)" else: "(X)"

func shortLog*[T: ForkedSignedBeaconBlocks](
    a: openArray[GloasSyncResponseRecord[T]]
): string =
  when T is ForkedSignedBeaconBlock:
    "[" & a.mapIt(
      shortLog(it.signedBlock.toBlockId()) & ":" &
        privLog(it)).join(",") &
    "]"
  else:
    "[" & a.mapIt(
      shortLog(it.signedBlock[].toBlockId()) & ":" &
        privLog(it)).join(",") &
    "]"

func init*(
    t: typedesc[GloasSyncResponseRecord],
    blck: ref ForkedSignedBeaconBlock,
    payload: ref gloas.SignedExecutionPayloadEnvelope
): GloasSyncResponseRecord[ref ForkedSignedBeaconBlock] =
  GloasSyncResponseRecord[ref ForkedSignedBeaconBlock](
    signedBlock: blck,
    signedEnvelope: payload
  )

func init*(
    t: typedesc[GloasSyncResponseRecord],
    blck: ForkedSignedBeaconBlock,
    payload: ref gloas.SignedExecutionPayloadEnvelope
): GloasSyncResponseRecord[ForkedSignedBeaconBlock] =
  GloasSyncResponseRecord[ForkedSignedBeaconBlock](
    signedBlock: blck,
    signedEnvelope: payload
  )

func init*(
    t: typedesc[SyncResponseItem],
    blck: ref ForkedSignedBeaconBlock,
    payload: ref gloas.SignedExecutionPayloadEnvelope
): SyncResponseItem =
  GloasSyncResponseRecord.init(blck, payload)

func init*(
    t: typedesc[GloasSyncResponseRecord],
    blck: ref ForkedSignedBeaconBlock,
): SyncResponseItem =
  GloasSyncResponseRecord.init(blck, nil)

func `==`*(a, b: SyncResponseItem): bool =
  (a.signedBlock == b.signedBlock) and
    (a.signedEnvelope == b.signedEnvelope) and
    (a.hezeSignedEnvelope == b.hezeSignedEnvelope) and
    (a.izarSignedEnvelope == b.izarSignedEnvelope)

func toResponse*(
    a: openArray[ref ForkedSignedBeaconBlock]
): seq[SyncResponseItem] =
  a.mapIt(GloasSyncResponseRecord.init(it, nil))

func toResponse*[E: ForkySignedExecutionPayloadEnvelope](
    blocks: openArray[ForkedSignedBeaconBlock],
    envelopes: openArray[ref E]
): seq[GloasSyncResponseRecord[ForkedSignedBeaconBlock]] =
  var res: seq[GloasSyncResponseRecord[ForkedSignedBeaconBlock]]
  let envelopesTable =
    envelopes.mapIt((it[].message.beacon_block_root, it)).toTable()
  for signedBlock in blocks:
    var record = GloasSyncResponseRecord.init(signedBlock, nil)
    record.forkyEnvelope(E) = envelopesTable.getOrDefault(signedBlock.root)
    res.add(record)
  res
