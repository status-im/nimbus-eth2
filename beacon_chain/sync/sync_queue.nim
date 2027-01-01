# beacon_chain
# Copyright (c) 2018-2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [].}

import std/[
  deques, heapqueue, sets, tables, strutils, sequtils, math, typetraits]
import stew/base10, chronos, chronicles, results
import
  ../spec/[helpers, forks, column_map],
  ../networking/[peer_pool, eth2_network],
  ../gossip_processing/block_processor,
  ../consensus_object_pools/block_pools_types,
  ./[sync_range, sync_response]

export base, phase0, altair, merge, chronos, chronicles, results,
       block_pools_types, helpers, sync_response, sync_range

type
  SyncVerifierError* {.pure.} = enum
    Invalid, InvalidSidecars, MissingParent, UnviableFork, Duplicate,
    MissingSidecars, MissingEnvelope
  GetSlotCallback* = proc(): Slot {.gcsafe, raises: [].}
  GetBoolCallback* = proc(): bool {.gcsafe, raises: [].}
  ProcessingCallback* = proc() {.gcsafe, raises: [].}
  PeerMapCallback*[T] = proc(peer: T): ColumnMap {.gcsafe, raises: [].}
  PeerCountCallback* = proc(): int {.gcsafe, raises: [].}
  LocalColumnMapCallback* = proc(): ColumnMap {.gcsafe, raises: [].}
  MissingMapCallback* = proc(bid: BlockId): ColumnMap {.gcsafe, raises: [].}
  BlockVerifier* =
    proc(signedBlock: SyncResponseItem, maybeFinalized: bool):
      Future[Result[void, SyncVerifierError]] {.async: (raises: [CancelledError]).}
  ForkAtEpochCallback* =
    proc(epoch: Epoch): ConsensusFork {.gcsafe, raises: [].}

  UniqueId* = distinct uint64

  SyncPosition* = object
    qindex*: int
    sindex*: int

  SyncRequestFlag* {.pure.} = enum
    Void

  SyncRequestReason* {.pure.} = enum
    NoMoreSpace, PeerSlotKnowledge, TooBigDistance

  BlockCompleteness* = object
    count: int
    done: bool

  ColumnItem = object
    map: ColumnMap
    count: int
    agent: string

  ColumnCompleteness* = object
    count: int
    done: bool
    missingMap: ColumnMap
    keys: Table[string, ColumnItem]

  SyncRequestState {.pure.} = enum
    Download, Queue, Process, Done

  SyncRequest*[T] = object
    kind*: SyncQueueKind
    id*: UniqueId
    data*: SyncRange
    flags*: set[SyncRequestFlag]
    reason*: SyncRequestReason
    state: SyncRequestState
    createMoment*: chronos.Moment
    item*: T

  SyncQueueItem[M, N] = object
    requests: seq[SyncRequest[M]]
    data: SyncRange
    completeness: N
    failuresCount: Natural
    voidsCount: Natural

  SyncWaiterItem[T] = ref object
    future: Future[void].Raising([CancelledError])
    request: SyncRequest[T]
    resetFlag: bool

  SyncProcessError* {.pure.} = enum
    Invalid,
    MissingParent,
    UnviableFork,
    Duplicate,
    Empty,
    MissingSidecars,
    MissingEnvelope,
    InvalidSidecars,
    NoRelevant,
    NoError

  SyncProcessingResult = object
    code: SyncProcessError
    blck: Opt[BlockId]

  SyncPushResponse* = object
    code*: SyncProcessError
    count*: int64
    blck*: Opt[BlockId]

  GapItem[T] = object
    data: SyncRange
    item: T

  RewindPoint = object
    failSlot: Slot
    epochCount: uint64

  SyncQueue*[M, N] = ref object
    kind*: SyncQueueKind
    inpSlot*: Slot
    outSlot*: Slot
    startSlot*: Slot
    finalSlot*: Slot
    rewind: Opt[RewindPoint]
    chunkSize: uint64
    requestsCount: Natural
    failureResetThreshold: Natural
    maxSlotDistance: Natural
    requests*: Deque[SyncQueueItem[M, N]]
    getSafeSlot: GetSlotCallback
    blockVerifier: BlockVerifier
    forkAtEpoch: ForkAtEpochCallback
    cbGetColumnMap: PeerMapCallback[M]
    cbGetMissingMap: MissingMapCallback
    cbGetLocalColumnMap: LocalColumnMapCallback
    cbGetPeerCount: PeerCountCallback
    waiters: seq[SyncWaiterItem[M]]
    gapList: seq[GapItem[M]]
    lock: AsyncLock
    uniqId: uint64
    skipId: uint64
    ident: string

template shortLog*[T](req: SyncRequest[T]): string =
  if (req.data.slot == FAR_FUTURE_SLOT) and (req.data.count == 0):
    "[empty]"
  else:
    $req.data & "@" & Base10.toString(req.data.count)

template shortLog(s: SyncRequestState): string =
  case s
  of SyncRequestState.Download: "downloading"
  of SyncRequestState.Queue: "waiting"
  of SyncRequestState.Process: "processing"
  of SyncRequestState.Done: "finished"

chronicles.formatIt SyncQueueKind: toLowerAscii($it)
chronicles.expandIt SyncRequest:
  `it` = shortLog(it)
  peer = shortLog(it.item)
  direction = toLowerAscii($it.kind)

func shortLog(s: set[SyncRequestFlag]): string =
  var res = "["
  if SyncRequestFlag.Void in s:
    res.add("void")
  res.add("]")
  res

func shortLog(data: BlockCompleteness): string =
  if data.done:
    "complete"
  else:
    $data.count

func shortLog(data: ColumnCompleteness): string =
  if data.done:
    "complete"
  else:
    $len(data.missingMap)

func getId[M, N](sq: SyncQueue[M, N]): UniqueId =
  inc(sq.uniqId)
  UniqueId(sq.uniqId)

proc shortLog*[M, N](sq: SyncQueue[M, N]): string =
  if isNil(sq):
    "[empty]"
  else:
    let start =
      case sq.kind
      of SyncQueueKind.Forward:
        "[F:"
      of SyncQueueKind.Backward:
        "[B:"
    start & $sq.startSlot & ":" & $sq.finalSlot & "@" & $sq.inpSlot & "]"

iterator shortMapValues[T](
    srange: SyncRange,
    data: openArray[T]
): int =
  var index = 0
  for slot in srange:
    if index < len(data):
      let dataSlot =
        when T is (ref gloas.SignedExecutionPayloadEnvelope) or
             T is (ref heze.SignedExecutionPayloadEnvelope) or
             T is (ref izar.SignedExecutionPayloadEnvelope):
          data[index][].slot()
        elif T is (ref ForkedSignedBeaconBlock):
          data[index][].slot()
        elif T is SyncResponseItem:
          data[index].signedBlock[].slot()
        else:
          static: raiseAssert "Unsupported iteration type"
      if slot < dataSlot:
        yield (-1)
      elif slot == dataSlot:
        yield index
        inc(index)
      else:
        yield (-2)
    else:
      yield (-1)

iterator shortMapValues[T](
    srange: SyncRange,
    origMap: ColumnMap,
    data: openArray[T]
): int =
  var index = 0
  for slot in srange:
    if index < len(data):
      var
        counter = 0
        map = origMap
      for k in index ..< len(data):
        let sliderSlot =
          when T is (ref fulu.DataColumnSidecar):
            data[k][].signed_block_header.message.slot
          elif T is (ref gloas.DataColumnSidecar):
            data[k][].slot
          else:
            static: raiseAssert "Unsupported iteration type"
        if slot < sliderSlot:
          break
        elif slot == sliderSlot:
          let dataIndex =
            when T is (ref fulu.DataColumnSidecar):
              data[k][].index
            elif T is (ref gloas.DataColumnSidecar):
              data[k][].index
            else:
              static: raiseAssert "Unsupported iteration type"
          # We should not count duplicate indices.
          if data[k][].index in map:
            map.excl(dataIndex)
            inc(counter)
        else:
          yield (-2)
      if counter == 0:
        yield (-1)
      else:
        yield counter
      index += counter
    else:
      yield (-1)

func getShortMap*[T; E: ForkySignedExecutionPayloadEnvelope](
    req: SyncRequest[T],
    data: openArray[ref E]
): string =
  var res = newStringOfCap(req.data.count)
  for item in req.data.shortMapValues(data):
    if item >= 0:
      res.add('e')
    elif item == -1:
      res.add('.')
    else:
      return "<invalid sequence>"
  res

func getShortMap*[T](
    req: SyncRequest[T],
    data: openArray[ref ForkedSignedBeaconBlock]
): string =
  ## Returns all slot numbers in ``data`` as placement map.
  var res = newStringOfCap(req.data.count)
  for item in req.data.shortMapValues(data):
    if item >= 0:
      res.add('x')
    elif item == -1:
      res.add('.')
    else:
      return "<invalid sequence>"
  res

func getShortMap*[T](
    req: SyncRequest[T],
    data: openArray[SyncResponseItem]
): string =
  ## Returns all slot numbers in ``data`` as placement map.
  ## `x` means block without envelope was received for the slot.
  ## `X` means block with envelope was received for the slot.
  ## `.` means no block and envelope was received for the slot.
  var res = newStringOfCap(req.data.count)
  for item in req.data.shortMapValues(data):
    if item >= 0:
      let ch = if data[item].envelopeSlot().isNone: 'x' else: 'X'
      res.add(ch)
    elif item == -1:
      res.add('.')
    else:
      return "<invalid sequence>"
  res

func getShortMap*[T](
    req: SyncRequest[T],
    map: ColumnMap,
    data: openArray[ref fulu.DataColumnSidecar|ref gloas.DataColumnSidecar]
): string =
  ## Provides short map of columns where
  ## `+` means that all requested columns for the slot was received
  ## `-` some amount of requested columns being received but it was less than
  ## expected.
  ## `.` no sidecars being received for the slot
  let maplen = len(map)

  var res = newStringOfCap(req.data.count)

  for value in req.data.shortMapValues(map, data):
    if value >= 0:
      if value >= maplen:
        res.add('+')
      else:
        res.add('-')
    elif value == -1:
      res.add('.')
    else:
      return "<invalid sequence>"
  res

func init(
    t: typedesc[ColumnItem],
    map: ColumnMap,
    count: int,
    agent: string
): ColumnItem =
  ColumnItem(map: map, count: count, agent: agent)

func isComplete[M, N](
    sq: SyncQueue[M, N],
    srange: SyncRange,
    peer: M,
    criteria: var N
): bool =
  mixin getKey
  if criteria.done:
    return true
  when N is BlockCompleteness:
    criteria.count >= sq.requestsCount
  elif N is ColumnCompleteness:
    # If the peer has columns that we are still missing, we should return
    # `false`, so that peer get requests for that range, but if the peer
    # does not have the columns we need, we should return `true`.
    let res = criteria.missingMap and sq.cbGetColumnMap(peer)
    if res.empty():
      return true

    let
      key = peer.getKey()
      item = criteria.keys.getOrDefault($key)

    # If peer is still useful (may provide some columns we are missing), but we
    # have already performed `sq.requestsCount` requests to it, we can assume
    # that the peer is lying and does not actually have the declared columns.
    # So we return `true` and SyncQueue will select another range for this peer.
    if item.count >= sq.requestsCount:
      return true

    false

proc drainCompleteness[M, N](
    sq: SyncQueue[M, N],
    srange: SyncRange,
    peer: M,
    criteria: var N
) =
  inc(criteria.count)

proc fillCompleteness[M](
    sq: SyncQueue[M, BlockCompleteness],
    srange: SyncRange,
    peer: M,
    done: bool,
    criteria: var BlockCompleteness
) =
  if done:
    criteria.done = true
  dec(criteria.count)

func countIt(item: var ColumnItem, value: int) =
  item.count = item.count + value

proc fillCompleteness[M](
    sq: SyncQueue[M, ColumnCompleteness],
    srange: SyncRange,
    peer: M,
    missingMap: Opt[ColumnMap],
    done: bool,
    storePeer: bool,
    criteria: var ColumnCompleteness
) =
  mixin getKey, getRemoteAgent

  if done:
    criteria.done = true
    return

  if storePeer:
    let
      key = peer.getKey()
      map = sq.cbGetColumnMap(peer)
      agent = $peer.getRemoteAgent()
    criteria.keys.mgetOrPut($key, ColumnItem.init(map, 0, agent)).countIt(1)

  if missingMap.isSome():
    criteria.missingMap = missingMap.get()

func init(t: typedesc[SyncProcessError],
          kind: SyncVerifierError): SyncProcessError =
  case kind
  of SyncVerifierError.Invalid:
    SyncProcessError.Invalid
  of SyncVerifierError.MissingParent:
    SyncProcessError.MissingParent
  of SyncVerifierError.UnviableFork:
    SyncProcessError.UnviableFork
  of SyncVerifierError.Duplicate:
    SyncProcessError.Duplicate
  of SyncVerifierError.MissingSidecars:
    SyncProcessError.MissingSidecars
  of SyncVerifierError.MissingEnvelope:
    SyncProcessError.MissingEnvelope
  of SyncVerifierError.InvalidSidecars:
    SyncProcessError.InvalidSidecars

func init(t: typedesc[SyncProcessError]): SyncProcessError =
  SyncProcessError.NoError

func init(t: typedesc[SyncProcessingResult], se: SyncProcessError,
          slot: Slot, root: Eth2Digest): SyncProcessingResult =
  SyncProcessingResult(blck: Opt.some(BlockId(slot: slot, root: root)),
    code: se)

func init(t: typedesc[SyncProcessingResult],
          se: SyncProcessError): SyncProcessingResult =
  SyncProcessingResult(code: se)

func init(t: typedesc[SyncProcessingResult], se: SyncProcessError,
          sblck: BlockId): SyncProcessingResult =
  SyncProcessingResult(blck: Opt.some(sblck), code: se)

func init(t: typedesc[SyncProcessingResult], ve: SyncVerifierError,
          slot: Slot, root: Eth2Digest): SyncProcessingResult =
  SyncProcessingResult(blck: Opt.some(BlockId(slot: slot, root: root)),
    code: SyncProcessError.init(ve))

func init(t: typedesc[SyncProcessingResult], ve: SyncVerifierError,
          sblck: BlockId): SyncProcessingResult =
  SyncProcessingResult(blck: Opt.some(sblck), code: SyncProcessError.init(ve))

func toSyncVerifierError*(a: VerifierError): SyncVerifierError =
  case a
  of VerifierError.Invalid:
    SyncVerifierError.Invalid
  of VerifierError.MissingParent:
    SyncVerifierError.MissingParent
  of VerifierError.UnviableFork:
    SyncVerifierError.UnviableFork
  of VerifierError.Duplicate:
    SyncVerifierError.Duplicate

func toSyncVerifierError*(a: PayloadVerifierError): SyncVerifierError =
  case a
  of PayloadVerifierError.Invalid:
    SyncVerifierError.Invalid
  of PayloadVerifierError.MissingParent:
    SyncVerifierError.MissingParent
  of PayloadVerifierError.UnviableFork:
    SyncVerifierError.UnviableFork
  of PayloadVerifierError.Duplicate:
    SyncVerifierError.Duplicate
  of PayloadVerifierError.InvalidSidecars:
    SyncVerifierError.InvalidSidecars

proc init*[T](
    t: typedesc[SyncRequest],
    kind: SyncQueueKind,
    item: T,
    reason: SyncRequestReason
): SyncRequest[T] =
  SyncRequest[T](
    kind: kind,
    data: SyncRange.init(FAR_FUTURE_SLOT, 0'u64),
    item: item,
    reason: reason,
    state: SyncRequestState.Done,
    createMoment: Moment.now()
  )

proc init*[M, N](
    t: typedesc[SyncRequest],
    sq: SyncQueue[M, N],
    kind: SyncQueueKind,
    data: SyncRange,
    item: M
): SyncRequest[M] =
  SyncRequest[M](
    kind: kind,
    data: data,
    item: item,
    id: sq.getId(),
    state: SyncRequestState.Download,
    createMoment: Moment.now()
  )

func init[M, BlockCompleteness](
    t1: typedesc[SyncQueueItem],
    t2: typedesc[BlockCompleteness],
    req: SyncRequest[M]
): SyncQueueItem[M, BlockCompleteness] =
  SyncQueueItem[M, BlockCompleteness](
    data: req.data,
    requests: @[req],
    completeness: BlockCompleteness()
  )

func init[M, ColumnCompleteness](
    t1: typedesc[SyncQueueItem],
    t2: typedesc[ColumnCompleteness],
    req: SyncRequest[M],
    localMap: ColumnMap
): SyncQueueItem[M, ColumnCompleteness] =
  SyncQueueItem[M, ColumnCompleteness](
    data: req.data,
    requests: @[req],
    completeness: ColumnCompleteness(missingMap: localMap)
  )

func init[T](
    t: typedesc[GapItem],
    req: SyncRequest[T]
): GapItem[T] =
  GapItem[T](data: req.data, item: req.item)

func last_slot*(epoch: Epoch): Slot =
  ## Return the start slot of ``epoch``.
  const maxEpoch = Epoch(FAR_FUTURE_SLOT div SLOTS_PER_EPOCH)
  if epoch >= maxEpoch: FAR_FUTURE_SLOT
  else: Slot(epoch * SLOTS_PER_EPOCH + (SLOTS_PER_EPOCH - 1'u64))

proc epochFilter[M, N](
    squeue: SyncQueue[M, N], srange: SyncRange
): SyncRange =
  case squeue.kind
  of SyncQueueKind.Forward:
    let
      startEpoch = srange.slot.epoch()
      startFork = squeue.forkAtEpoch(startEpoch)

    var currentEpoch = startEpoch
    while (currentEpoch.start_slot() <= srange.last_slot()) and
          (squeue.forkAtEpoch(currentEpoch) == startFork) and
          (currentEpoch != FAR_FUTURE_EPOCH):
      currentEpoch += 1

    if (currentEpoch.start_slot() <= srange.last_slot()) and
       (squeue.forkAtEpoch(currentEpoch) != startFork):
      SyncRange.init(
        srange.start_slot(), currentEpoch.start_slot() - srange.slot)
    else:
      srange
  of SyncQueueKind.Backward:
    let
      startEpoch = srange.last_slot().epoch()
      startFork = squeue.forkAtEpoch(startEpoch)

    var currentEpoch = startEpoch
    while (currentEpoch.last_slot() >= srange.start_slot()) and
          (squeue.forkAtEpoch(currentEpoch) == startFork) and
          (currentEpoch != GENESIS_EPOCH):
      currentEpoch -= 1

    if (currentEpoch.last_slot() >= srange.start_slot()) and
       (squeue.forkAtEpoch(currentEpoch) != startFork):
      let ncount = srange.last_slot() - (currentEpoch + 1).start_slot() + 1'u64
      SyncRange.init((currentEpoch + 1).start_slot(), ncount)
    else:
      srange

func next*[M, N](
    sq: SyncQueue[M, N],
    currentSlot: Slot
): Opt[SyncRange] {.inline.} =
  if currentSlot == FAR_FUTURE_SLOT:
    # Finish range
    return Opt.none(SyncRange)

  let slot = currentSlot + sq.chunkSize
  if slot < currentSlot:
    # Range that causes uint64 overflow, fixing.
    if currentSlot < sq.finalSlot:
      Opt.some(SyncRange.init(currentSlot, sq.finalSlot - currentSlot + 1))
    else:
      Opt.some(SyncRange.init(currentSlot, FAR_FUTURE_SLOT - currentSlot))
  else:
    if slot > sq.finalSlot:
      Opt.some(SyncRange.init(currentSlot, sq.finalSlot - currentSlot + 1))
    else:
      Opt.some(SyncRange.init(currentSlot, sq.chunkSize))

func prev*[M, N](
    sq: SyncQueue[M, N],
    currentSlot: Slot
): Opt[SyncRange] {.inline.} =
  if currentSlot == GENESIS_SLOT:
    # Start range
    return Opt.none(SyncRange)

  let slot = currentSlot - sq.chunkSize
  if slot > currentSlot:
    # Range that causes uint64 underflow, fixing.
    if currentSlot > sq.finalSlot:
      Opt.some(SyncRange.init(sq.finalSlot, currentSlot - sq.finalSlot))
    else:
      Opt.some(SyncRange.init(GENESIS_SLOT, uint64(currentSlot)))
  else:
    if slot < sq.finalSlot:
      Opt.some(SyncRange.init(sq.finalSlot, currentSlot - sq.finalSlot))
    else:
      Opt.some(SyncRange.init(slot, sq.chunkSize))

func `==`*[T](a, b: SyncRequest[T]): bool {.inline.} =
  (a.kind == b.kind) and (a.item == b.item) and (a.data == b.data)

proc hasEndGap*[T](
    sr: SyncRequest[T],
    data: openArray[SyncResponseItem]
): bool {.inline.} =
  ## Returns ``true`` if response chain of blocks has gap at the end.
  if len(data) == 0:
    return true
  if data[^1].slot != (sr.data.slot + sr.data.count - 1'u64):
    return true
  false

proc updateLastSlot*[M, N](
    sq: SyncQueue[M, N],
    last: Slot
) {.inline.} =
  ## Update last slot stored in queue ``sq`` with value ``last``.
  sq.finalSlot = last

func contains*[M, N](
    sq: SyncQueue[M, N],
    slot: Slot
): bool =
  ## Returns ``true`` if ``slot`` is in queue's range [startSlot, finalSlot].
  (slot >= sq.startSlot) and (slot <= sq.finalSlot)

proc getRewindPoint*[M, N](
    sq: SyncQueue[M, N],
    failSlot: Slot,
    safeSlot: Slot
): Slot =
  case sq.kind
  of SyncQueueKind.Forward:
    # Calculate the latest finalized epoch.
    let finalizedEpoch = epoch(safeSlot)

    # Calculate failure epoch.
    let failEpoch = epoch(failSlot)

    # Calculate exponential rewind point in number of epochs.
    let epochCount =
      if sq.rewind.isSome():
        let rewind = sq.rewind.get()
        if failSlot == rewind.failSlot:
          # `MissingParent` happened at same slot so we increase rewind point by
          # factor of 2.
          if failEpoch > finalizedEpoch:
            let rewindPoint = rewind.epochCount shl 1
            if rewindPoint < rewind.epochCount:
              # If exponential rewind point produces `uint64` overflow we will
              # make rewind to latest finalized epoch.
              failEpoch - finalizedEpoch
            else:
              if (failEpoch < rewindPoint) or
                 (failEpoch - rewindPoint < finalizedEpoch):
                # If exponential rewind point points to position which is far
                # behind latest finalized epoch.
                failEpoch - finalizedEpoch
              else:
                rewindPoint
          else:
            warn "Trying to rewind over the last finalized epoch",
                 finalized_slot = safeSlot,
                 fail_slot = failSlot,
                 finalized_epoch = finalizedEpoch,
                 fail_epoch = failEpoch,
                 rewind_epoch_count = rewind.epochCount,
                 finalized_epoch = finalizedEpoch,
                 sync_ident = sq.ident,
                 direction = sq.kind,
                 topics = "sync"
            0'u64
        else:
          # `MissingParent` happened at different slot so we going to rewind for
          # 1 epoch only.
          if (failEpoch < 1'u64) or (failEpoch - 1'u64 < finalizedEpoch):
            warn "Could not rewind further than the last finalized epoch",
                 finalized_slot = safeSlot,
                 fail_slot = failSlot,
                 finalized_epoch = finalizedEpoch,
                 fail_epoch = failEpoch,
                 rewind_epoch_count = rewind.epochCount,
                 finalized_epoch = finalizedEpoch,
                 sync_ident = sq.ident,
                 direction = sq.kind,
                 topics = "sync"
            0'u64
          else:
            1'u64
      else:
        # `MissingParent` happened first time.
        if (failEpoch < 1'u64) or (failEpoch - 1'u64 < finalizedEpoch):
          warn "Could not rewind further than the last finalized epoch",
               finalized_slot = safeSlot,
               fail_slot = failSlot,
               finalized_epoch = finalizedEpoch,
               fail_epoch = failEpoch,
               finalized_epoch = finalizedEpoch,
               sync_ident = sq.ident,
               direction = sq.kind,
               topics = "sync"
          0'u64
        else:
          1'u64

    if epochCount == 0'u64:
      warn "Unable to continue syncing, please restart the node",
           finalized_slot = safeSlot,
           fail_slot = failSlot,
           finalized_epoch = finalizedEpoch,
           fail_epoch = failEpoch,
           finalized_epoch = finalizedEpoch,
           sync_ident = sq.ident,
           direction = sq.kind,
           topics = "sync"
      # We should never return slot which is behind finalized epoch.
      finalizedEpoch.start_slot()
    else:
      # Calculate the rewind epoch, which should not be less than the latest
      # finalized epoch.
      let rewindEpoch = failEpoch - epochCount
      # Update and save new rewind point in SyncQueue.
      sq.rewind = Opt.some(
        RewindPoint(failSlot: failSlot, epochCount: epochCount))
      rewindEpoch.start_slot()
  of SyncQueueKind.Backward:
    # While we perform backward sync, the only possible slot we could rewind is
    # latest stored block.
    if failSlot == safeSlot:
      warn "Unable to continue syncing, please restart the node",
           safe_slot = safeSlot,
           fail_slot = failSlot,
           sync_ident = sq.ident,
           direction = sq.kind,
           topics = "sync"
    safeSlot

func searchPeer[T](requests: openArray[SyncRequest[T]], source: T): int =
  for index, request in requests.pairs():
    if request.item == source:
      return index
  -1

func find[M, N](sq: SyncQueue[M, N], req: SyncRequest[M]): Opt[SyncPosition] =
  if len(sq.requests) == 0:
    return Opt.none(SyncPosition)

  case sq.kind
  of SyncQueueKind.Forward:
    if (req.data < sq.requests[0].data) or (req.data > sq.requests[^1].data):
      return Opt.none(SyncPosition)
  of SyncQueueKind.Backward:
    if (req.data > sq.requests[0].data) or (req.data < sq.requests[^1].data) :
      return Opt.none(SyncPosition)

  for qindex, qitem in sq.requests.pairs():
    for sindex, request in qitem.requests.pairs():
      if request == req:
        return Opt.some(SyncPosition(qindex: qindex, sindex: sindex))

  Opt.none(SyncPosition)

proc del[M, N](sq: SyncQueue[M, N], position: SyncPosition) =
  doAssert(len(sq.requests) > position.qindex)
  doAssert(len(sq.requests[position.qindex].requests) > position.sindex)
  del(sq.requests[position.qindex].requests, position.sindex)

proc del[M, N](sq: SyncQueue[M, N], request: SyncRequest[M]) =
  let pos = sq.find(request).valueOr:
    return
  sq.del(pos)

proc rewardForGaps[M, N](sq: SyncQueue[M, N], score: int) =
  mixin updateScore, getStats

  for gap in sq.gapList:
    if score < 0:
      # Every empty response increases penalty by 25%, but not more than 200%.
      let
        emptyCount = gap.item.getStats(SyncResponseKind.Empty)
        goodCount = gap.item.getStats(SyncResponseKind.Good)

      if emptyCount <= goodCount:
        gap.item.updateScore(score)
      else:
        let
          weight = int(min(emptyCount - goodCount, 8'u64))
          newScore = score + score * weight div 4
        gap.item.updateScore(newScore)
        debug "Peer received gap penalty",
              peer = gap.item,
              penalty = newScore,
              sync_ident = sq.ident,
              direction = sq.kind,
              topics = "sync"

    else:
      gap.item.updateScore(score)

func getCurrentRange[M, N](sq: SyncQueue[M, N]): Opt[SyncRange] =
  ## Returns current working range.
  case sq.kind
  of SyncQueueKind.Forward:
    if len(sq.requests) > 0:
      return Opt.some(sq.requests[0].data)
    let startSlot = sq.inpSlot
    if startSlot >= sq.finalSlot:
      return Opt.none(SyncRange)
    let res = sq.next(startSlot).valueOr:
      return Opt.none(SyncRange)
    Opt.some(res)
  of SyncQueueKind.Backward:
    if len(sq.requests) > 0:
      return Opt.some(sq.requests[0].data)
    let startSlot = sq.inpSlot + 1
    if startSlot < sq.finalSlot:
      return Opt.none(SyncRange)
    let res = sq.prev(startSlot).valueOr:
      return Opt.none(SyncRange)
    Opt.some(res)

func getNextRange[M, N](sq: SyncQueue[M, N]): Opt[SyncRange] =
  case sq.kind
  of SyncQueueKind.Forward:
    let startSlot =
      if len(sq.requests) > 0:
        let lastRange = sq.requests[^1].data
        if lastRange.slot + lastRange.count < lastRange.slot:
          return Opt.none(SyncRange)
        lastRange.slot + lastRange.count
      else:
        sq.inpSlot
    if startSlot > sq.finalSlot:
      return Opt.none(SyncRange)
    let res = sq.next(startSlot).valueOr:
      return Opt.none(SyncRange)
    Opt.some(res)
  of SyncQueueKind.Backward:
    let startSlot =
      if len(sq.requests) > 0:
        let lastRange = sq.requests[^1].data
        if lastRange.slot <= sq.finalSlot:
          return Opt.none(SyncRange)
        lastRange.slot
      else:
        if (sq.inpSlot < sq.finalSlot) or (sq.inpSlot == GENESIS_SLOT):
          return Opt.none(SyncRange)
        sq.inpSlot + 1
    if startSlot < sq.finalSlot:
      return Opt.none(SyncRange)
    let res = sq.prev(startSlot).valueOr:
      return Opt.none(SyncRange)
    Opt.some(res)

proc getNextRequest[M, N](sq: SyncQueue[M, N], item: M): SyncRequest[M] =
  let newRange = sq.getNextRange().valueOr:
    return SyncRequest.init(
      sq.kind, item, SyncRequestReason.NoMoreSpace)
  SyncRequest.init(sq, sq.kind, sq.epochFilter(newRange), item)

proc getDistance[M, N](sq: SyncQueue[M, N], srange: SyncRange): int =
  let currentRange = sq.getCurrentRange().valueOr:
    return 0
  case sq.kind
  of SyncQueueKind.Forward:
    if srange.slot < currentRange.slot:
      return 0
    int((srange.slot - currentRange.slot))
  of SyncQueueKind.Backward:
    if srange.slot > currentRange.slot:
      return 0
    int((currentRange.slot - srange.slot))

proc pop*[M, N](
    sq: SyncQueue[M, N],
    peerMaxSlot: Slot,
    item: M
): SyncRequest[M] =
  # Searching requests queue for an empty space.
  var peerCount = 0
  for qitem in sq.requests.mitems():
    if not(sq.isComplete(qitem.data, item, qitem.completeness)):
      let sindex = qitem.requests.searchPeer(item)
      if sindex < 0:
        return
          if qitem.data.slot > peerMaxSlot:
            # Peer could not satisfy our request, returning empty one.
            SyncRequest.init(
              sq.kind, item, SyncRequestReason.PeerSlotKnowledge)
          else:
            let request = SyncRequest.init(sq, sq.kind, qitem.data, item)
            qitem.requests.add(request)
            sq.drainCompleteness(qitem.data, item, qitem.completeness)
            request
      else:
        if SyncRequestFlag.Void notin qitem.requests[sindex].flags:
          # We only count non-empty requests.
          inc(peerCount)
    else:
      let sindex = qitem.requests.searchPeer(item)
      if sindex >= 0:
        if SyncRequestFlag.Void notin qitem.requests[sindex].flags:
          # We only count non-empty requests.
          inc(peerCount)

  when N is BlockCompleteness:
    doAssert(peerCount < sq.requestsCount,
             "You should not pop so many requests for single peer")

  let request = sq.getNextRequest(item)
  if request.isEmpty():
    return SyncRequest.init(
      sq.kind, item, SyncRequestReason.NoMoreSpace)
  elif request.data.slot > peerMaxSlot:
    # Peer could not satisfy our request - returning empty request.
    return SyncRequest.init(
      sq.kind, item, SyncRequestReason.PeerSlotKnowledge)
  var qitem =
    when N is BlockCompleteness:
      SyncQueueItem.init(N, request)
    elif N is ColumnCompleteness:
      let distance = sq.getDistance(request.data)
      if distance >= sq.maxSlotDistance:
        return SyncRequest.init(
          sq.kind, item, SyncRequestReason.TooBigDistance)
      SyncQueueItem.init(N, request, sq.cbGetLocalColumnMap())
  sq.drainCompleteness(qitem.data, item, qitem.completeness)
  sq.requests.addLast(qitem)
  request

proc wakeupWaiters[M, N](sq: SyncQueue[M, N], resetFlag = false) =
  ## Wakeup one or all blocked waiters.
  for item in sq.waiters:
    item.resetFlag = resetFlag
    if not(item.future.finished()):
      item.future.complete()

proc waitForChanges[M, N](
    sq: SyncQueue[M, N]
): Future[bool] {.async: (raises: [CancelledError]).} =
  ## Create new waiter and wait for completion from `wakeupWaiters()`.
  let
    future =
      Future[void].Raising([CancelledError]).init("SyncQueue.waitForChanges")
    item = SyncWaiterItem[M](future: future, resetFlag: false)

  sq.waiters.add(item)

  try:
    await future
    item.resetFlag
  finally:
    sq.waiters.delete(sq.waiters.find(item))

proc wakeupAndWaitWaiters[M, N](
    sq: SyncQueue[M, N]
) {.async: (raises: [CancelledError]).} =
  ## This procedure will perform wakeupWaiters(true) and blocks until last
  ## waiter will be awakened.
  let waitChanges = sq.waitForChanges()
  sq.wakeupWaiters(true)
  discard await waitChanges

template advanceImpl(kind, slot: untyped, number: uint64) =
  case kind
  of SyncQueueKind.Forward:
    if slot + number < slot:
      slot = FAR_FUTURE_SLOT
    else:
      slot = slot + number
  of SyncQueueKind.Backward:
    if slot - number > slot:
      slot = GENESIS_SLOT
    else:
      slot = slot - number

proc advanceOutput[M, N](sq: SyncQueue[M, N], number: uint64) =
  advanceImpl(sq.kind, sq.outSlot, number)

proc advanceInput[M, N](sq: SyncQueue[M, N], number: uint64) =
  advanceImpl(sq.kind, sq.inpSlot, number)

proc advanceQueue[M, N](sq: SyncQueue[M, N], count: var int64) =
  if len(sq.requests) > 0:
    let item = sq.requests.popFirst()
    sq.advanceInput(item.data.count)
    sq.advanceOutput(item.data.count)
    # It is usually safe conversion, because value is limited by `sq.chunkSize`.
    count = int64(item.data.count)
  else:
    sq.advanceInput(sq.chunkSize)
    sq.advanceOutput(sq.chunkSize)
    # It is usually safe conversion, because value is limited by `sq.chunkSize`.
    count = int64(sq.chunkSize)
  sq.wakeupWaiters()

proc getRetreatCount(requestSlot, rewindSlot: Slot): int64 =
  let res =
    if requestSlot >= rewindSlot:
      # In some case this value could exceed int64 bounds, but it would be fully
      # unfunctional network.
      -int64(requestSlot - rewindSlot)
    else:
      # In some case this value could exceed int64 bounds, but it would be fully
      # unfunctional network.
      -int64(rewindSlot - requestSlot)
  res

proc resetQueue[M, N](sq: SyncQueue[M, N]) =
  sq.requests.reset()
  # We are making all requests that have been issued up to this moment of time -
  # non-relevant.
  sq.skipId = sq.uniqId

proc isEmpty*[T](sr: SyncRequest[T]): bool =
  # Returns `true` if request `sr` is empty.
  sr.data.count == 0'u64

proc resetWait*[M, N](
    sq: SyncQueue[M, N],
    toSlot: Slot
) {.async: (raises: [CancelledError], raw: true).} =
  sq.inpSlot = toSlot
  sq.outSlot = toSlot
  # We are going to wakeup all the waiters and wait for last one.
  sq.resetQueue()
  sq.wakeupAndWaitWaiters()

iterator items(
    kind: SyncQueueKind,
    items: openArray[SyncResponseItem],
): SyncResponseItem =
  case kind
  of SyncQueueKind.Forward:
    for i in countup(0, len(items) - 1):
      yield items[i]
  of SyncQueueKind.Backward:
    for i in countdown(len(items) - 1, 0):
      yield items[i]

proc getPendingPeersCount[M, N](sq: SyncQueue[M, N]): int =
  mixin getKey
  var peerSet: HashSet[string]
  for qindex, qitem in sq.requests.pairs():
    for sindex, request in qitem.requests.pairs():
      peerSet.incl($request.item.getKey())
  len(peerSet)

proc clearAndWakeup[M, N](sq: SyncQueue[M, N]) =
  # Reset queue and wakeup all the waiters.
  sq.resetQueue()
  sq.wakeupWaiters(true)

proc reset*[M, N](
    sq: SyncQueue[M, N],
    start, final: Slot
) =
  sq.startSlot = start
  sq.finalSlot = final
  sq.inpSlot = start
  sq.outSlot = start
  sq.clearAndWakeup()

proc push*[M, N](sq: SyncQueue[M, N], requests: openArray[SyncRequest[M]]) =
  ## Push multiple failed requests back to queue.
  for request in requests.items():
    let pos = sq.find(request).valueOr:
      debug "Request is not relevant anymore", request = request
      continue
    when N is BlockCompleteness:
      sq.fillCompleteness(
        sq.requests[pos.qindex].data, request.item,
        done = false, sq.requests[pos.qindex].completeness)
    elif N is ColumnCompleteness:
      sq.fillCompleteness(
        sq.requests[pos.qindex].data, request.item, Opt.none(ColumnMap),
        done = false, storePeer = false, sq.requests[pos.qindex].completeness)
    sq.requests[pos.qindex].requests[pos.sindex].state = SyncRequestState.Done
    sq.del(pos)

    if pos.qindex == 0:
      # This is edge-case solution.
      # When failed request at the beginning of the queue returns to the
      # SyncQueue, there is possibility that the SyncQueue will "hang" while
      # waiting for new peers.
      let
        pendingPeers = sq.getPendingPeersCount()
          # Number of peers which are waiting in SyncQueue for processing,
          # Peer with failed request is still in SyncQueue.
        totalPeers = sq.cbGetPeerCount()
          # Total number of peers node has right now.

      if (pendingPeers > 0) and (pendingPeers >= (totalPeers - 1)) and
         (len(sq.requests[pos.qindex].requests) == 0):
        # If there some peers waiting for processing and there is no fresh new
        # peers, after we pushing back failed request - we reset the queue, so
        # all peers which are blocked could come and collect head information.
        sq.clearAndWakeup()

proc push*[M, N](sq: SyncQueue[M, N], sr: SyncRequest[M]) =
  ## Push single failed request back to queue.
  sq.push([sr])

proc process[M, N](
    sq: SyncQueue[M, N],
    sr: SyncRequest[M],
    ritems: seq[SyncResponseItem],
    maybeFinalized: bool
): Future[SyncProcessingResult] {.
  async: (raises: [CancelledError]).} =
  var
    slot: Opt[BlockId]
    unviableBlock: Opt[BlockId]
    dupBlock: Opt[BlockId]

  if len(ritems) == 0:
    return SyncProcessingResult.init(SyncProcessError.Empty)

  for ritem in items(sq.kind, ritems):
    let res = await sq.blockVerifier(ritem, maybeFinalized)
    if res.isOk():
      slot = Opt.some(ritem.toBlockId())
    else:
      case res.error()
      of SyncVerifierError.MissingParent, SyncVerifierError.MissingSidecars,
         SyncVerifierError.MissingEnvelope, SyncVerifierError.InvalidSidecars,
         SyncVerifierError.Invalid:
        return SyncProcessingResult.init(res.error(), ritem.slot, ritem.root)
      of SyncVerifierError.Duplicate:
        # Keep going, happens naturally
        if dupBlock.isNone():
          dupBlock = Opt.some(BlockId(slot: ritem.slot, root: ritem.root))
      of SyncVerifierError.UnviableFork:
        # Keep going so as to register other unviable blocks with the
        # quarantine
        if unviableBlock.isNone():
          # Remember the first unviable block, so we can log it
          unviableBlock = Opt.some(BlockId(slot: ritem.slot, root: ritem.root))

  if unviableBlock.isSome():
    return SyncProcessingResult.init(SyncVerifierError.UnviableFork,
                                     unviableBlock.get())
  if dupBlock.isSome():
    return SyncProcessingResult.init(SyncVerifierError.Duplicate,
                                     dupBlock.get())

  SyncProcessingResult.init(SyncProcessError.NoError, slot.get())

func isError(e: SyncProcessError): bool =
  case e
  of SyncProcessError.Empty, SyncProcessError.NoError,
     SyncProcessError.Duplicate, SyncProcessError.NoRelevant,
     SyncProcessError.MissingSidecars:
    false
  of SyncProcessError.Invalid, SyncProcessError.UnviableFork,
     SyncProcessError.MissingParent, SyncProcessError.MissingEnvelope,
     SyncProcessError.InvalidSidecars:
    true

proc getAccumulatedMissingMap*[M](
    sq: SyncQueue[M, ColumnCompleteness],
    data: openArray[SyncResponseItem],
    startBid: Opt[BlockId]
): ColumnMap =
  var
    res: ColumnMap
    started = startBid.isNone()

  for item in items(sq.kind, data):
    if started or (startBid.isSome() and (item.root == startBid.get().root)):
      started = true
      let map = sq.cbGetMissingMap(item.toBlockId())
      res = res or map
  res

func isRelevant*[M, N](sq: SyncQueue[M, N], sr: SyncRequest[M]): bool =
  uint64(sr.id) > uint64(sq.skipId)

proc push*[M, N](
    sq: SyncQueue[M, N],
    sr: SyncRequest[M],
    data: seq[SyncResponseItem],
    maybeFinalized: bool = false,
    processingCb: ProcessingCallback = nil
): Future[SyncPushResponse] {.async: (raises: [CancelledError]).} =
  ## Push successful result to queue ``sq``.
  mixin updateScore, updateStats, getStats

  template findPosition(sq, sr: untyped): SyncPosition =
    sq.find(sr).valueOr:
      debug "Request is not relevant anymore",
            request = sr, queue = shortLog(sq), sync_ident = sq.ident,
            topics = "sync"
      # Request is not in queue anymore, probably reset happened.
      return SyncPushResponse(
        code: SyncProcessError.NoRelevant, count: 0'i64)

  template checkRelevance(sq, sr: untyped) =
    if not(sq.isRelevant(sr)):
      debug "Request is not relevant anymore",
        request = sr, queue = shortLog(sq), sync_ident = sq.ident,
        topics = "sync"
      return SyncPushResponse(
        code: SyncProcessError.NoRelevant, count: 0'i64)

  template fillCompleteness(ppos, pdone, pblck, pstore: untyped) =
    when N is BlockCompleteness:
      sq.fillCompleteness(
        sq.requests[ppos.qindex].data, sr.item, done = pdone,
        sq.requests[ppos.qindex].completeness)
    elif N is ColumnCompleteness:
      let map =
        if len(data) == 0:
          # A response without blocks says nothing about the columns this
          # range is missing. The range keeps its map, so that it is still
          # requested from the other peers whose empty responses are needed
          # to advance the queue.
          Opt.none(ColumnMap)
        else:
          Opt.some(sq.getAccumulatedMissingMap(data, pblck))
      sq.fillCompleteness(
        sq.requests[ppos.qindex].data, sr.item, map,
        done = pdone, storePeer = pstore,
        sq.requests[ppos.qindex].completeness)

  # This is backpressure handling algorithm, this algorithm is blocking
  # all pending `push` requests if `request` is not in range.
  var
    position =
      block:
        var pos: SyncPosition
        while true:
          sq.checkRelevance(sr)
          pos = sq.findPosition(sr)

          sq.requests[pos.qindex].requests[pos.sindex].state =
            SyncRequestState.Queue

          if pos.qindex == 0:
            # Exiting loop when request is first in queue.
            break

          try:
            let res = await sq.waitForChanges()
            if res:
              # SyncQueue reset happen
              debug "Request is not relevant anymore, reset has happened",
                request = sr, queue = shortLog(sq), sync_ident = sq.ident,
                topics = "sync"
              return SyncPushResponse(
                code: SyncProcessError.NoRelevant, count: 0'i64)
          except CancelledError as exc:
            # Removing request from queue.
            let pos = sq.find(sr).valueOr:
              raise exc
            fillCompleteness(pos, false, Opt.none(BlockId), false)
            sq.del(pos)
            raise exc
        pos

  try:
    await sq.lock.acquire()
  except CancelledError as exc:
    # Removing request from queue
    let pos = sq.find(sr).valueOr:
      raise exc
    fillCompleteness(pos, false, Opt.none(BlockId), false)
    sq.del(pos)
    raise exc

  var res = 0'i64
  try:
    sq.checkRelevance(sr)

    position = sq.findPosition(sr)

    if not(isNil(processingCb)):
      processingCb()

    sq.requests[position.qindex].requests[position.sindex].state =
      SyncRequestState.Process

    let pres = await sq.process(sr, data, maybeFinalized)

    # We need to update position, because while we waiting for `process()` to
    # complete - clearAndWakeup() could be invoked which could clean whole the
    # queue (invalidating all the positions).
    position = sq.findPosition(sr)

    sq.requests[position.qindex].requests[position.sindex].state =
      SyncRequestState.Done

    case pres.code
    of SyncProcessError.Empty:
      # Empty responses does not affect failures count
      debug "Received empty response",
            request = sr,
            queue = shortLog(sq),
            completeness = shortLog(sq.requests[position.qindex].completeness),
            voids_count = sq.requests[position.qindex].voidsCount,
            failures_count = sq.requests[position.qindex].failuresCount,
            blocks_count = len(data),
            blocks_map = getShortMap(sr, data),
            sync_ident = sq.ident,
            topics = "sync"

      sr.item.updateStats(SyncResponseKind.Empty, 1'u64)
      inc(sq.requests[position.qindex].voidsCount)
      # Mark empty request in queue, so this range will not be requested by
      # the same peer.
      sq.requests[position.qindex].requests[position.sindex].flags.incl(
        SyncRequestFlag.Void)
      sq.gapList.add(GapItem.init(sr))
      # With empty response - advance only when `requestsCount` of different
      # peers returns empty response for the same range.
      if sq.requests[position.qindex].voidsCount >= sq.requestsCount:
        fillCompleteness(position, true, Opt.none(BlockId), true)
        sq.advanceQueue(res)
      else:
        fillCompleteness(position, false, Opt.none(BlockId), true)

    of SyncProcessError.Duplicate:
      # Duplicate responses does not affect failures count
      debug "Received duplicate response",
            request = sr,
            queue = shortLog(sq),
            completeness = shortLog(sq.requests[position.qindex].completeness),
            voids_count = sq.requests[position.qindex].voidsCount,
            failures_count = sq.requests[position.qindex].failuresCount,
            blocks_count = len(data),
            blocks_map = getShortMap(sr, data),
            sync_ident = sq.ident,
            topics = "sync"

      sq.gapList.reset()
      fillCompleteness(position, true, Opt.none(BlockId), false)
      sq.advanceQueue(res)

    of SyncProcessError.MissingSidecars:
      debug "Received blocks without sidecars",
            request = sr,
            queue = shortLog(sq),
            completeness = shortLog(sq.requests[position.qindex].completeness),
            voids_count = sq.requests[position.qindex].voidsCount,
            failures_count = sq.requests[position.qindex].failuresCount,
            blocks_count = len(data),
            blocks_map = getShortMap(sr, data),
            sync_ident = sq.ident,
            topics = "sync"

      fillCompleteness(position, false, pres.blck, true)
      sq.del(position)
      res = 0'i64

    of SyncProcessError.InvalidSidecars:
      debug "Received sidecars do not pass verification",
            request = sr,
            queue = shortLog(sq),
            completeness = shortLog(sq.requests[position.qindex].completeness),
            voids_count = sq.requests[position.qindex].voidsCount,
            failures_count = sq.requests[position.qindex].failuresCount,
            blocks_count = len(data),
            blocks_map = getShortMap(sr, data),
            sync_ident = sq.ident,
            topics = "sync"

      fillCompleteness(position, false, pres.blck, true)
      sq.del(position)
      res = 0'i64

    of SyncProcessError.MissingEnvelope:
      debug "Received blocks without envelope",
            request = sr,
            queue = shortLog(sq),
            completeness = shortLog(sq.requests[position.qindex].completeness),
            voids_count = sq.requests[position.qindex].voidsCount,
            failures_count = sq.requests[position.qindex].failuresCount,
            blocks_count = len(data),
            blocks_map = getShortMap(sr, data),
            sync_ident = sq.ident,
            topics = "sync"

      fillCompleteness(position, false, pres.blck, true)
      sq.del(position)
      res = 0'i64

    of SyncProcessError.Invalid:
      debug "Block pool rejected peer's response",
            request = sr,
            queue = shortLog(sq),
            invalid_block = pres.blck,
            completeness = shortLog(sq.requests[position.qindex].completeness),
            voids_count = sq.requests[position.qindex].voidsCount,
            failures_count = sq.requests[position.qindex].failuresCount,
            blocks_count = len(data),
            blocks_map = getShortMap(sr, data),
            sync_ident = sq.ident,
            topics = "sync"

      inc(sq.requests[position.qindex].failuresCount)
      fillCompleteness(position, false, pres.blck, false)
      sq.del(position)
      res = 0'i64

    of SyncProcessError.UnviableFork:
      notice "Received blocks from an unviable fork",
             request = sr,
             queue = shortLog(sq),
             unviable_block = pres.blck,
             completeness = shortLog(sq.requests[position.qindex].completeness),
             voids_count = sq.requests[position.qindex].voidsCount,
             failures_count = sq.requests[position.qindex].failuresCount,
             blocks_count = len(data),
             blocks_map = getShortMap(sr, data),
             sync_ident = sq.ident,
             topics = "sync"

      sr.item.updateScore(PeerScoreUnviableFork)
      inc(sq.requests[position.qindex].failuresCount)
      fillCompleteness(position, false, pres.blck, false)
      sq.del(position)
      res = 0'i64

    of SyncProcessError.MissingParent:
      debug "Unexpected missing parent",
             request = sr,
             queue = shortLog(sq),
             missing_parent_block = pres.blck,
             completeness = shortLog(sq.requests[position.qindex].completeness),
             voids_count = sq.requests[position.qindex].voidsCount,
             failures_count = sq.requests[position.qindex].failuresCount,
             blocks_count = len(data),
             blocks_map = getShortMap(sr, data),
             sync_ident = sq.ident,
             direction = sq.kind,
             topics = "sync"

      sr.item.updateScore(PeerScoreMissingValues)
      sq.rewardForGaps(PeerScoreMissingValues)
      sq.gapList.reset()
      inc(sq.requests[position.qindex].failuresCount)
      fillCompleteness(position, false, pres.blck, false)
      sq.del(position)
      res = 0'i64

    of SyncProcessError.NoError:
      sr.item.updateScore(PeerScoreGoodValues)
      sr.item.updateStats(SyncResponseKind.Good, 1'u64)
      sq.rewardForGaps(PeerScoreGoodValues)
      sq.gapList.reset()

      if sr.hasEndGap(data):
        sq.gapList.add(GapItem.init(sr))

      fillCompleteness(position, true, Opt.none(BlockId), false)
      sq.advanceQueue(res)

    of SyncProcessError.NoRelevant:
      raiseAssert "Processor should not return this error code"

    if pres.code.isError():
      if sq.requests[position.qindex].failuresCount >= sq.failureResetThreshold:
        let point = sq.getRewindPoint(pres.blck.get().slot, sq.getSafeSlot())
        debug "Multiple repeating errors occurred, rewinding",
              voids_count = sq.requests[position.qindex].voidsCount,
              failures_count = sq.requests[position.qindex].failuresCount,
              rewind_slot = point,
              sync_ident = sq.ident,
              topics = "sync"
        await sq.resetWait(point)
        res =
          case sq.kind
          of SyncQueueKind.Forward:
            getRetreatCount(sr.data.start_slot(), point)
          of SyncQueueKind.Backward:
            getRetreatCount(sr.data.last_slot(), point)
    SyncPushResponse(code: pres.code, count: res, blck: pres.blck)
  except CancelledError as exc:
    let pos = sq.find(sr).valueOr:
      raise exc
    fillCompleteness(pos, false, Opt.none(BlockId), false)
    sq.del(pos)
    raise exc
  finally:
    sq.lock.release2()

proc len*[M, N](sq: SyncQueue[M, N]): uint64 {.inline.} =
  ## Returns number of slots left in queue ``sq``.
  case sq.kind
  of SyncQueueKind.Forward:
    if sq.finalSlot >= sq.outSlot:
      sq.finalSlot + 1'u64 - sq.outSlot
    else:
      0'u64
  of SyncQueueKind.Backward:
    if sq.outSlot >= sq.finalSlot:
      sq.outSlot + 1'u64 - sq.finalSlot
    else:
      0'u64

proc total*[M, N](sq: SyncQueue[M, N]): uint64 {.inline.} =
  ## Returns total number of slots in queue ``sq``.
  case sq.kind
  of SyncQueueKind.Forward:
    if sq.finalSlot >= sq.startSlot:
      sq.finalSlot + 1'u64 - sq.startSlot
    else:
      0'u64
  of SyncQueueKind.Backward:
    if sq.startSlot >= sq.finalSlot:
      sq.startSlot + 1'u64 - sq.finalSlot
    else:
      0'u64

func running*[M, N](sq: SyncQueue[M, N]): bool =
  ## Returns `true` when SyncQueue is in process.
  if isNil(sq):
    return false

  case sq.kind
  of SyncQueueKind.Forward:
    (sq.startSlot < sq.inpSlot) and (sq.finalSlot > sq.inpSlot)
  of SyncQueueKind.Backward:
    (sq.startSlot > sq.inpSlot) and (sq.finalSlot < sq.inpSlot)

proc debugJsonDump*[M, N](sq: SyncQueue[M, N]): string =
  ## Provides SyncQueue's debug information in JSON string format.
  mixin getKey
  var res: seq[string]

  if isNil(sq):
    return "\"unavailable\""

  proc getMap[M, N](sq: SyncQueue[M, N], peer: M): string =
    when N is BlockCompleteness:
      "unavailable"
    elif N is ColumnCompleteness:
      $sq.cbGetColumnMap(peer)

  let moment = Moment.now()

  for item in sq.requests:
    let
      srange = "\"" & $item.data & "\""
      requests =
        item.requests.mapIt(
          "{" &
            "\"id\":" & $uint64(it.id) &
            ",\"flags\":\"" & shortLog(it.flags) & "\"" &
            ",\"created\":\"" & $(moment - it.createMoment) & "\"" &
            ",\"peer\":\"" & shortLog(getKey(it.item)) & "\"" &
            ",\"state\":\"" & shortLog(it.state) & "\"" &
            ",\"peer_map\":\"" & $(sq.getMap(it.item)) & "\"" &
          "}"
        ).join(",")
      completeness =
        when N is BlockCompleteness:
          "{" &
            "\"count\":" & $item.completeness.count & "," &
            "\"done\":" & $item.completeness.done &
          "}"
        elif N is ColumnCompleteness:
          func peerLog(pid: string): string =
            var spid = pid
            if len(spid) > 10:
              spid[3] = '*'
            spid.delete(4 .. spid.high - 6)
            spid
          let
            localMap = sq.cbGetLocalColumnMap()
            missingMap = item.completeness.missingMap
            presentMap = localMap and not(localMap and missingMap)
            (keys, summaryMap) =
              block:
                var
                  res: seq[string]
                  map: ColumnMap
                for k, v in item.completeness.keys.pairs():
                  res.add("\"" & peerLog(k) & "\":{" &
                    "\"map\":\"" & $v.map & "\",\"count\":" & $v.count &
                    ",\"agent\":\"" & v.agent & "\"}")
                  map = map or v.map
                (res.join(","), map)
          "{" &
            "\"missing_map\":\"" & $item.completeness.missingMap & "\"" &
            ",\"present_map\":\"" & $presentMap & "\"" &
            ",\"done\": " & $item.completeness.done &
            ",\"summary_map\":\"" & $summaryMap & "\"" &
            ",\"keys\":{" & keys & "}" &
          "}"

    res.add(
      srange & ": {" &
        "\"requests\":[" & requests & "]" &
        ",\"completeness\":" & completeness &
        ",\"failures\":" & $item.failuresCount &
        ",\"voids\":" & $item.voidsCount & "}"
    )

  "{" &
    "\"kind\":\"" & $sq.kind & "\"" &
    ",\"startSlot\":\"" & $sq.startSlot & "\"" &
    ",\"finalSlot\":\"" & $sq.finalSlot & "\"" &
    ",\"inpSlot\":\"" & $sq.inpSlot & "\"" &
    ",\"outSlot\":\"" & $sq.outSlot & "\"" &
    ",\"waiters_count\":" & $len(sq.waiters) &
    ",\"uniq_id\":\"" & $sq.uniqId & "\"" &
    ",\"skip_id\":\"" & $sq.skipId & "\"" &
    ",\"queue\":{" & res.join(",") & "}" &
  "}"

func init*[M](
    t1: typedesc[SyncQueue],
    t2: typedesc[M],
    t3: typedesc[BlockCompleteness],
    queueKind: SyncQueueKind,
    start, final: Slot,
    chunkSize: uint64,
    requestsCount: Natural,
    failureResetThreshold: Natural,
    getSafeSlotCb: GetSlotCallback,
    blockVerifier: BlockVerifier,
    forkAtEpoch: ForkAtEpochCallback,
    peerCountCb: PeerCountCallback,
    ident: string = "main"
): SyncQueue[M, BlockCompleteness] =
  doAssert(chunkSize > 0'u64, "Chunk size should not be zero")
  doAssert(requestsCount > 0, "Number of requests should not be zero")

  SyncQueue[M, BlockCompleteness](
    kind: queueKind,
    startSlot: start,
    finalSlot: final,
    chunkSize: chunkSize,
    requestsCount: requestsCount,
    failureResetThreshold: failureResetThreshold,
    getSafeSlot: getSafeSlotCb,
    inpSlot: start,
    outSlot: start,
    blockVerifier: blockVerifier,
    forkAtEpoch: forkAtEpoch,
    cbGetPeerCount: peerCountCb,
    requests: initDeque[SyncQueueItem[M, BlockCompleteness]](),
    lock: newAsyncLock(),
    uniqId: 0'u64,
    skipId: 0'u64,
    ident: ident
  )

func init*[M](
    t1: typedesc[SyncQueue],
    t2: typedesc[M],
    t3: typedesc[ColumnCompleteness],
    queueKind: SyncQueueKind,
    start, final: Slot,
    chunkSize: uint64,
    requestsCount: Natural,
    failureResetThreshold: Natural,
    maxSlotDistance: Natural,
    getSafeSlotCb: GetSlotCallback,
    blockVerifier: BlockVerifier,
    forkAtEpoch: ForkAtEpochCallback,
    localMapCb: LocalColumnMapCallback,
    peerMapCb: PeerMapCallback[M],
    missingMapCb: MissingMapCallback,
    peerCountCb: PeerCountCallback,
    ident: string = "main"
): SyncQueue[M, ColumnCompleteness] =
  doAssert(chunkSize > 0'u64, "Chunk size should not be zero")
  doAssert(requestsCount > 0, "Number of requests should not be zero")

  SyncQueue[M, ColumnCompleteness](
    kind: queueKind,
    startSlot: start,
    finalSlot: final,
    chunkSize: chunkSize,
    requestsCount: requestsCount,
    failureResetThreshold: failureResetThreshold,
    maxSlotDistance: maxSlotDistance,
    getSafeSlot: getSafeSlotCb,
    inpSlot: start,
    outSlot: start,
    blockVerifier: blockVerifier,
    forkAtEpoch: forkAtEpoch,
    requests: initDeque[SyncQueueItem[M, ColumnCompleteness]](),
    lock: newAsyncLock(),
    cbGetColumnMap: peerMapCb,
    cbGetMissingMap: missingMapCb,
    cbGetLocalColumnMap: localMapCb,
    cbGetPeerCount: peerCountCb,
    uniqId: 0'u64,
    skipId: 0'u64,
    ident: ident
  )
