# beacon_chain
# Copyright (c) 2025-2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.
{.push raises: [].}

import std/[sequtils, strutils, sets]
import chronos, chronicles, results
import
  ../spec/eth2_apis/rest_types,
  ../spec/[helpers, forks, network, column_map],
  ../networking/[peer_pool, eth2_network],
  ../consensus_object_pools/[consensus_manager, block_pools_types,
      blockchain_dag, block_quarantine, column_quarantine, envelope_quarantine],
  ../gossip_processing/block_processor,
  ../[beacon_clock],
  ./[sync_types, sync_dag, sync_queue, sync_protocol, response_utils,
     block_buffer, validator_custody]

from ../consensus_object_pools/spec_cache import get_attesting_indices

export sync_types

logScope:
  topics = "sync"

const
  SyncDeviationSlotsCount = 1
    ## Number of slot allowed for deviation to continue backfilling job
  RootSyncEpochsActivationCount = 5'u64
    ## Number of epochs before latest known finalized epoch, when root sync
    ## starts working.
  ConcurrentRequestsCount = 3
    ## Number of requests performed by single peer in one syncing step
  RepeatingFailuresCount = 2
    ## Number of repeating errors before starting rewind process.
  StatusStalePeriod = 5
    ## Number of slots before peer's status information could be stale.
  GenesisCheckpoint = Checkpoint(root: Eth2Digest(), epoch: GENESIS_EPOCH)

type
  PreFuluForkySignedBlock* =
    phase0.SignedBeaconBlock | altair.SignedBeaconBlock |
    bellatrix.SignedBeaconBlock | capella.SignedBeaconBlock |
    deneb.SignedBeaconBlock | electra.SignedBeaconBlock

  BlocksSource {.pure.} = enum
    OrphansQuarantine,
    SidecarlessQuarantine

  ColumnsDistribution = object
    counts: string
    fillRate: string
    inboundPeers: int
    outboundPeers: int
    supernodePeers: int
    usefulPeers: int
    uselessPeers: int

  PeerColumnData = object
    intersectMap: ColumnMap
    missingCount: string
    missingLog: string

  BlocksAndColumnRequest = object
    columnBlocks: seq[ForkedSignedBeaconBlock]
    idents: seq[DataColumnsByRootIdentifier]
    columnsCount: int

  ForkedBlocksAndColumnRequest = object
    fork1: BlocksAndColumnRequest
    fork2: BlocksAndColumnRequest

  BlocksAndEnvelopeRequest = object
    blocks: seq[ForkedSignedBeaconBlock]
    roots: seq[Eth2Digest]

template columnsCount(
    r: ForkedBlocksAndColumnRequest
): int =
  r.fork1.columnsCount + r.fork2.columnsCount

template idents(
    r: ForkedBlocksAndColumnRequest
): seq[DataColumnsByRootIdentifier] =
  r.fork1.idents & r.fork2.idents

template columnBlocks(
  r: ForkedBlocksAndColumnRequest
): seq[ForkedSignedBeaconBlock] =
  r.fork1.columnBlocks & r.fork2.columnBlocks

template columnBlocksCount(
  r: ForkedBlocksAndColumnRequest
): int =
  len(r.fork1.columnBlocks) + len(r.fork2.columnBlocks)

template slot(sidecar: ref fulu.DataColumnSidecar): Slot =
  sidecar[].signed_block_header.message.slot

template slot(sidecar: ref gloas.DataColumnSidecar): Slot =
  sidecar[].slot

func shortLog(optblkid: Opt[BlockId]): string =
  if optblkid.isNone():
    "<n/a>"
  else:
    shortLog(optblkid.get())

template rsrcUnavailable(err: Eth2NetworkingError): bool =
  (error.kind == ReceivedErrorResponse) and
    (err.responseCode == ResourceUnavailable)

func shortLog(digests: openArray[Eth2Digest]): string =
  "[" & digests.mapIt(shortLog(it)).join(",") & "]"

func shortLog(data: array[2, int]): string =
  $data[0] & "/" & $data[1]

func shortLog(bids: openArray[BlockId]): string =
  "[" & bids.mapIt(shortLog(it)).join(",") & "]"

func shortLog(cols: Opt[seq[ref fulu.DataColumnSidecar]]): string =
  if cols.isNone():
    "<missing columns>"
  else:
    $len(cols.get())

func slimLog(columns: openArray[ref fulu.DataColumnSidecar]): string =
  var slot = FAR_FUTURE_SLOT
  var res = "["
  for col in columns:
    if slot != col[].signed_block_header.message.slot:
      slot = col[].signed_block_header.message.slot
      if res[^1] != '[':
        res.add(",")
      res.add($slot & "/")
    else:
      res.add(',')
    res.add($col[].index)
  res.add(']')
  res

func slimLog(columns: openArray[ref gloas.DataColumnSidecar]): string =
  var slot = FAR_FUTURE_SLOT
  var res = "["
  for col in columns:
    if slot != col[].slot:
      slot = col[].slot
      if res[^1] != '[':
        res.add(",")
      res.add($slot & "/")
    else:
      res.add(',')
    res.add($col[].index)
  res.add(']')
  res

func slimLog(blck: ForkedSignedBeaconBlock): string =
  "(" & $blck.kind & ",slot:" & $blck.slot() &
    ",root:" & shortLog(blck.root()) &
    ",parent_root:" & shortLog(blck.parent_root()) & ")"

func slimLog[E: ForkySignedExecutionPayloadEnvelope](
    envelope: ref E): string =
  $envelope.message.payload.slot_number & "@" &
  shortLog(envelope.message.beacon_block_root) & ">" &
  shortLog(envelope.message.parent_beacon_block_root)

func slimLog(blocks: openArray[ref ForkedSignedBeaconBlock]): string =
  "[" & blocks.mapIt(slimLog(it[])).join(",") & "]"

func slimLog(blocks: openArray[ForkedSignedBeaconBlock]): string =
  "[" & blocks.mapIt(slimLog(it)).join(",") & "]"

func slimLog[E: ForkySignedExecutionPayloadEnvelope](
    es: openArray[ref E]): string =
  "[" & es.mapIt(slimLog(it)).join(",") & "]"

proc getEaSlotLog(peer: Peer): string =
  let res = peer.getEarliestAvailableSlot().valueOr:
    return "<n/a>"
  $res

func eraBorderSlot(overseer: SyncOverseerRef2): Opt[Slot] =
  if overseer.eraBid.isSome():
    let
      eraSlot = overseer.eraBid.get().slot
      borderSlot =
        if eraSlot + 1 < eraSlot:
          FAR_FUTURE_SLOT
        else:
          eraSlot + 1
    return Opt.some(borderSlot)
  Opt.none(Slot)

func isGenesis(checkpoint: Checkpoint): bool =
  (checkpoint.epoch == GenesisCheckpoint.epoch) and
    (checkpoint.root == GenesisCheckpoint.root)

proc getColumnsDistribution(overseer: SyncOverseerRef2): ColumnsDistribution =
  var
    res: seq[string]
    indices: array[NUMBER_OF_COLUMNS, int]
    useful: int
    useless: int
    supernodes: int
    inbound: int
    outbound: int

  let custodyMap = overseer.validatorCustody.getMap()

  for entry in overseer.sdag.peers.values():
    let
      peerMap = entry.peer.getColumnMapOrDefault()
      intersection = (custodyMap and peerMap)

    if entry.peer.direction == PeerType.Outgoing:
      inc(outbound)
    else:
      inc(inbound)

    if len(intersection) == 0:
      inc(useless)
    else:
      inc(useful)

    if len(peerMap) == NUMBER_OF_COLUMNS:
      inc(supernodes)

    for index in intersection.items():
      indices[int(index)] += 1

  var columns = 0
  for index in custodyMap:
    let count = indices[int(index)]
    if count != 0:
      inc(columns)
    res.add($count)
  let fillRate = (float(columns) * 100.0) / float(len(custodyMap))

  ColumnsDistribution(
    counts: "[" & res.join(",") & "]",
    fillRate: fillRate.formatBiggestFloat(ffDecimal, 2) & "%",
    inboundPeers: inbound,
    outboundPeers: outbound,
    supernodePeers: supernodes,
    usefulPeers: useful,
    uselessPeers: useless
  )

func getMissingColumnsLog(
    overseer: SyncOverseerRef2,
    items: openArray[SyncResponseItem]
): (string, string) =
  var
    res: seq[string]
    missingCount = 0.0
    totalCount = 0.0

  if len(items) == 0:
    return ("100.00%", "[ ... ]")

  let blocksColumnsCount = float(len(overseer.validatorCustody.getMap()))

  for item in items:
    withBlck(item.signedBlock[]):
      when consensusFork < ConsensusFork.Fulu:
        discard
      when consensusFork == ConsensusFork.Fulu:
        if len(forkyBlck.message.body.blob_kzg_commitments) > 0:
          let map =
            overseer.fuluColumnQuarantine[].getMissingColumnsMap(forkyBlck.root)
          res.add(shortLog(forkyBlck.root) & ":" & $map)
          missingCount += float(len(map))
          totalCount += blocksColumnsCount
      elif consensusFork >= ConsensusFork.Gloas:
        if len(forkyBlck.message.body.signed_execution_payload_bid.
               message.blob_kzg_commitments) > 0:
          let map =
            overseer.gloasColumnQuarantine[].getMissingColumnsMap(
              forkyBlck.root)
          res.add(shortLog(forkyBlck.root) & ":" & $map)
          missingCount += float(len(map))
          totalCount += blocksColumnsCount
      else:
        raiseAssert "Unsupported fork"

  let missing =
    if totalCount > 0.0:
      ((missingCount * 100.0) / totalCount).formatBiggestFloat(ffDecimal, 2) &
        "%"
    else:
      "0.00%"

  (missing, "[" & res.join(",") & "]")

func getLastSeenHeadLog(
    overseer: SyncOverseerRef2
): string =
  if overseer.lastSeenHead.isNone():
    "[n/a]"
  else:
    shortLog(overseer.lastSeenHead.get())

func getLastSeenFinalizedHeadLog(
  overseer: SyncOverseerRef2
): string =
  if overseer.lastSeenCheckpoint.isNone():
    "[n/a]"
  else:
    shortLog(overseer.lastSeenCheckpoint.get())

func consensusForkAtEpoch(
    overseer: SyncOverseerRef2,
    epoch: Epoch
): ConsensusFork =
  overseer.consensusManager.dag.cfg.consensusForkAtEpoch(epoch)

template contains*(
    buffer: BlocksRangeBuffer,
    request: SyncRequest[Peer]
): bool =
  buffer.contains(request.data.slot, request.data.count)

func getSidecarsHorizon(
    overseer: SyncOverseerRef2,
    fork: ConsensusFork
): uint64 =
  let dag = overseer.consensusManager.dag
  withConsensusFork(fork):
    when consensusFork < ConsensusFork.Fulu:
      raiseAssert "Incorrect fork"
    else:
      dag.cfg.MIN_EPOCHS_FOR_DATA_COLUMN_SIDECARS_REQUESTS * SLOTS_PER_EPOCH

proc getColumnsHorizon(overseer: SyncOverseerRef2): Epoch =
  let
    dag = overseer.consensusManager.dag
    currentEpoch = overseer.beaconClock.currentSlot().epoch()
    horizon = dag.cfg.MIN_EPOCHS_FOR_DATA_COLUMN_SIDECARS_REQUESTS
    tempEpoch =
      if currentEpoch < horizon:
        GENESIS_EPOCH
      else:
        currentEpoch - horizon
    tempFork = overseer.consensusForkAtEpoch(tempEpoch)

  if tempFork < ConsensusFork.Fulu:
    dag.cfg.FULU_FORK_EPOCH
  else:
    tempEpoch

proc shouldGetColumns(overseer: SyncOverseerRef2, slot: Slot): bool =
  if overseer.config.historyMode == HistoryMode.ColumnArchive:
    let dag = overseer.consensusManager.dag
    if slot.epoch() >= dag.cfg.FULU_FORK_EPOCH:
      return true
    return false
  slot.epoch() >= overseer.getColumnsHorizon()

proc checkDataAvailable(
    peer: Peer,
    slot: Slot
): bool =
  let eaSlot = peer.getEarliestAvailableSlot().valueOr:
    return true
  slot >= eaSlot

proc checkDataAvailable(
    peer: Peer,
    direction: SyncQueueKind,
    srange: SyncRange
): bool =
  let eaSlot = peer.getEarliestAvailableSlot().valueOr:
    return true
  case direction
  of SyncQueueKind.Forward:
    srange.start_slot() >= eaSlot
  of SyncQueueKind.Backward:
    srange.last_slot() >= eaSlot

proc startPeer(
  overseer: SyncOverseerRef2, peer: Peer): Future[void] {.async: (raises: []).}

func getFrontfillSlot(overseer: SyncOverseerRef2): Slot =
  let dag = overseer.consensusManager.dag

  if overseer.eraBid.isSome():
    max(max(dag.frontfill.get(BlockId()).slot, dag.horizon),
      overseer.eraBorderSlot().get())
  else:
    max(dag.frontfill.get(BlockId()).slot, dag.horizon)

func getLastAddedBackfillSlot(overseer: SyncOverseerRef2): Slot =
  let dag = overseer.consensusManager.dag
  if dag.backfill.parent_root != dag.tail.root:
    dag.backfill.slot
  else:
    dag.tail.slot

func getMissingIndicesLog(
    overseer: SyncOverseerRef2,
    blck: fulu.SignedBeaconBlock
): string =
  let map =
    if len(blck.message.body.blob_kzg_commitments) == 0:
      default(ColumnMap)
    else:
      overseer.fuluColumnQuarantine[].getMissingColumnsMap(blck.root)
  shortLog(map)

func getMissingIndicesLog(
    overseer: SyncOverseerRef2,
    blck: gloas.SignedBeaconBlock | heze.SignedBeaconBlock |
          izar.SignedBeaconBlock
): string =
  let map =
    if len(blck.message.body.signed_execution_payload_bid.
           message.blob_kzg_commitments) == 0:
      default(ColumnMap)
    else:
      overseer.gloasColumnQuarantine[].getMissingColumnsMap(blck.root)
  shortLog(map)

func getMissingIndicesLog(
    overseer: SyncOverseerRef2,
    blck: ForkedSignedBeaconBlock
): string =
  withBlck(blck):
    when consensusFork < ConsensusFork.Deneb:
      raiseAssert "Invalid fork"
    elif consensusFork in [ConsensusFork.Deneb, ConsensusFork.Electra]:
      shortLog(default(ColumnMap))
    elif consensusFork == ConsensusFork.Fulu:
      overseer.getMissingIndicesLog(forkyBlck)
    elif consensusFork >= ConsensusFork.Gloas:
      overseer.getMissingIndicesLog(forkyBlck)
    else:
      raiseAssert "Unsupported fork"

func getMissingIndicesLog(
    overseer: SyncOverseerRef2,
    blck: ref ForkedSignedBeaconBlock
): string =
  overseer.getMissingIndicesLog(blck[])

proc getForwardSidecarStartSlot(overseer: SyncOverseerRef2): Slot =
  let
    dag = overseer.consensusManager.dag
    currentSlot = overseer.beaconClock.currentSlot()
    consensusFork = consensusForkAtEpoch(dag.cfg, currentSlot.epoch())

  if consensusFork < ConsensusFork.Fulu:
    return max(dag.finalizedHead.slot, dag.cfg.FULU_FORK_EPOCH.start_slot())

  let horizon = overseer.getSidecarsHorizon(consensusFork)
  if currentSlot < horizon:
    dag.finalizedHead.slot
  else:
    max(dag.finalizedHead.slot, currentSlot - horizon)

proc getBackfillSidecarFinalSlot(overseer: SyncOverseerRef2): Slot =
  let
    dag = overseer.consensusManager.dag
    backfillSlot = overseer.getLastAddedBackfillSlot()
    currentSlot = overseer.beaconClock.currentSlot()
    consensusFork = consensusForkAtEpoch(dag.cfg, currentSlot.epoch())

  if consensusFork < ConsensusFork.Fulu:
    return min(backfillSlot, (dag.cfg.FULU_FORK_EPOCH).start_slot)

  let
    horizon = overseer.getSidecarsHorizon(consensusFork)
    slot =
      if dag.finalizedHead.slot < horizon:
        GENESIS_SLOT
      else:
        min(backfillSlot, dag.finalizedHead.slot - horizon)
  # Because we do not have any markers for backfilled sidecars, there is no way
  # to track which sidecars are being stored in database, so if ERA files are
  # present we backfill only up to ERA files head.
  max(slot, overseer.getFrontfillSlot())

template isBackward(direction: SyncQueueKind): bool =
  direction == SyncQueueKind.Backward

template tbsqueue(
    overseer: SyncOverseerRef2,
    direction: SyncQueueKind
): untyped =
  case direction
  of SyncQueueKind.Forward:
    overseer.fqueue
  of SyncQueueKind.Backward:
    overseer.bqueue

template tssqueue(
    overseer: SyncOverseerRef2,
    direction: SyncQueueKind
): untyped =
  case direction
  of SyncQueueKind.Forward:
    overseer.fsqueue
  of SyncQueueKind.Backward:
    overseer.bsqueue

template tsbuffer(
    overseer: SyncOverseerRef2,
    direction: SyncQueueKind
): untyped =
  case direction
  of SyncQueueKind.Forward:
    overseer.fblockBuffer
  of SyncQueueKind.Backward:
    overseer.bblockBuffer

proc createQueues(
    overseer: SyncOverseerRef2
) =
  let
    dag = overseer.consensusManager.dag
    checkpoint = overseer.lastSeenCheckpoint.get()

  func getFirstSlotAtFinalizedEpoch(): Slot =
    dag.finalizedHead.slot

  proc getFirstSidecarsSlot(): Slot =
    overseer.getForwardSidecarStartSlot()

  func getLastAddedBackfillSlot(): Slot =
    overseer.getLastAddedBackfillSlot()

  func forkAtEpoch(epoch: Epoch): ConsensusFork =
    consensusForkAtEpoch(dag.cfg, epoch)

  proc peerMap(peer: Peer): ColumnMap =
    peer.getColumnMapOrDefault()

  func getPeersCount(): int =
    len(overseer.sdag.peers)

  func missingMap(bid: BlockId): ColumnMap =
    withConsensusFork(dag.cfg.consensusForkAtEpoch(bid.slot.epoch())):
      when consensusFork < ConsensusFork.Fulu:
        default(ColumnMap)
      elif consensusFork == ConsensusFork.Fulu:
        overseer.fuluColumnQuarantine[].getMissingColumnsMap(bid.root)
      elif consensusFork >= ConsensusFork.Gloas:
        overseer.gloasColumnQuarantine[].getMissingColumnsMap(bid.root)
      else:
        raiseAssert "Unsupported fork!"

  func localMap(): ColumnMap =
    overseer.validatorCustody.getMap()

  template declareBlockVerifier(
      procName: untyped,
      direction: static SyncQueueKind
  ): untyped =
    proc `procName`(
        item: SyncResponseItem,
        maybeFinalized: bool
    ): Future[Result[void, SyncVerifierError]] {.
      async: (raises: [CancelledError]).} =
      withBlck(item.signedBlock[]):
        when consensusFork < ConsensusFork.Fulu:
          (await overseer.blockProcessor.addBlock(
            MsgSource.sync, forkyBlck, noSidecars,
            maybeFinalized = maybeFinalized)).mapErr(toSyncVerifierError)
        elif consensusFork == ConsensusFork.Fulu:
          if overseer.shouldGetColumns(forkyBlck.message.slot):
            # TODO (cheatfate): templates does not support `var` arguments.
            let res =
              when direction == SyncQueueKind.Forward:
                overseer.fblockBuffer.add(item)
              elif direction == SyncQueueKind.Backward:
                overseer.bblockBuffer.add(item)
            if res.isOk():
              debug "Block buffered",
                fork = consensusFork,
                bid = shortLog(forkyBlck.toBlockId()),
                blck = shortLog(forkyBlck),
                verifier = "block"
            res.mapErr(toSyncVerifierError)
          else:
            let commitmentsLen =
              len(forkyBlck.message.body.blob_kzg_commitments)

            if commitmentsLen > 0:
              (await overseer.blockProcessor.addBlock(
                MsgSource.sync, forkyBlck,
                Opt.none(fulu.DataColumnSidecarsForImport),
                maybeFinalized = maybeFinalized)).mapErr(toSyncVerifierError)
            else:
              (await overseer.blockProcessor.addBlock(
                MsgSource.sync, forkyBlck,
                Opt.some(default(fulu.DataColumnSidecarsForImport)),
                maybeFinalized = maybeFinalized)).mapErr(toSyncVerifierError)
        elif consensusFork >= ConsensusFork.Gloas:
          if overseer.shouldGetColumns(forkyBlck.message.slot):
            # TODO (cheatfate): templates does not support `var` arguments.
            let res =
              when direction == SyncQueueKind.Forward:
                overseer.fblockBuffer.add(item)
              elif direction == SyncQueueKind.Backward:
                overseer.bblockBuffer.add(item)
            if res.isOk():
              let payloadLog =
                if isNil(item.forkyEnvelope(consensusFork)):
                  "not available"
                else:
                  shortLog(item.forkyEnvelope(consensusFork)[].message.
                    beacon_block_root)
              debug "Block and payload buffered",
                fork = consensusFork,
                bid = shortLog(forkyBlck.toBlockId()),
                blck = shortLog(forkyBlck),
                payload = payloadLog,
                verifier = "block"
            res.mapErr(toSyncVerifierError)
          else:
            let
              commitmentsLen =
                len(forkyBlck.message.body.signed_execution_payload_bid.
                  message.blob_kzg_commitments)
              bres =
                if commitmentsLen > 0:
                  (await overseer.blockProcessor.addBlock(MsgSource.sync,
                    forkyBlck, Opt.none(gloas.DataColumnSidecars),
                    maybeFinalized = maybeFinalized))
                else:
                  (await overseer.blockProcessor.addBlock(MsgSource.sync,
                    forkyBlck, Opt.some(default(gloas.DataColumnSidecars)),
                    maybeFinalized = maybeFinalized))

            if bres.isErr() or isNil(item.forkyEnvelope(consensusFork)):
              return bres.mapErr(toSyncVerifierError)

            # In this case `addPayload` must not return
            # `MissingSidecars`, `InvalidSidecars` or `MissingEnvelope`.
            if commitmentsLen > 0:
              (await overseer.blockProcessor.addPayload(
                forkyBlck, item.forkyEnvelope(consensusFork)[],
                Opt.none(gloas.DataColumnSidecars),
                maybeFinalized = maybeFinalized)).
                mapErr(toSyncVerifierError)
            else:
              (await overseer.blockProcessor.addPayload(
                forkyBlck, item.forkyEnvelope(consensusFork)[],
                Opt.some(default(gloas.DataColumnSidecars)),
                maybeFinalized = maybeFinalized)).
                mapErr(toSyncVerifierError)
        else:
          raiseAssert "Unsupported fork"

  declareBlockVerifier(forwardBlockVerifier, SyncQueueKind.Forward)
  declareBlockVerifier(backwardBlockVerifier, SyncQueueKind.Backward)

  proc sidecarsVerifier(
      item: SyncResponseItem,
      maybeFinalized: bool
  ): Future[Result[void, SyncVerifierError]] {.
      async: (raises: [CancelledError]).} =
    let dag = overseer.consensusManager.dag
    withBlck(item.signedBlock[]):
      when consensusFork < ConsensusFork.Fulu:
        (await overseer.blockProcessor.addBlock(MsgSource.sync, forkyBlck,
          noSidecars, maybeFinalized = maybeFinalized)).
          mapErr(toSyncVerifierError)
      elif consensusFork == ConsensusFork.Fulu:
        let
          commitmentsLen = len(forkyBlck.message.body.blob_kzg_commitments)
          cres =
            if commitmentsLen > 0:
              if overseer.shouldGetColumns(forkyBlck.message.slot):
                let res =
                  overseer.fuluColumnQuarantine[].popSidecarsForImport(
                    forkyBlck.root)
                if res.isNone():
                  debug "Block verification failed because sidecars " &
                    "are missing",
                    fork = consensusFork,
                    bid = shortLog(forkyBlck.toBlockId()),
                    blck = shortLog(forkyBlck),
                    missing_sidecars =
                      overseer.getMissingIndicesLog(item.signedBlock),
                    verifier = "sidecar"
                  return err(SyncVerifierError.MissingSidecars)
                res
              else:
                Opt.none(fulu.DataColumnSidecarsForImport)
            else:
              Opt.some(default(fulu.DataColumnSidecarsForImport))

        if cres.isSome() and overseer.eraBid.isSome() and
           dag.needsBackfill() and
           (forkyBlck.message.slot <= dag.backfill.slot) and
           (forkyBlck.message.slot < overseer.eraBid.get().slot):
          # In case if sidecars present, we are in backfill mode and block's
          # slot is already present in ERA files, we going to verify sidecars
          # only and store sidecars in database.
          # TODO (cheatfate)
          (await overseer.blockProcessor.addBlock(
            MsgSource.sync, forkyBlck, cres,
            maybeFinalized = maybeFinalized)).mapErr(toSyncVerifierError)
          #overseer.blockProcessor.addBackfillSidecars(
          #  forkyBlck, cres.get(), Opt.none(SignedExecutionPayloadEnvelope))
        else:
          (await overseer.blockProcessor.addBlock(
            MsgSource.sync, forkyBlck, cres,
            maybeFinalized = maybeFinalized)).mapErr(toSyncVerifierError)
      elif consensusFork >= ConsensusFork.Gloas:
        let
          commitmentsLen =
            len(forkyBlck.message.body.signed_execution_payload_bid.
                message.blob_kzg_commitments)
          cres =
            if commitmentsLen > 0:
              if overseer.shouldGetColumns(forkyBlck.message.slot):
                let res =
                  overseer.gloasColumnQuarantine[].popSidecarsOrCount(
                    forkyBlck.root, false)
                if res.isErr():
                  if isNil(item.forkyEnvelope(consensusFork)) and (res.error == 0):
                    Opt.none(seq[ref gloas.DataColumnSidecar])
                  else:
                    if isNil(item.forkyEnvelope(consensusFork)):
                      # Missing envelope
                      debug "Block verification failed because the envelope " &
                        "is missing",
                        fork = consensusFork,
                        bid = shortLog(forkyBlck.toBlockId()),
                        blck = shortLog(forkyBlck),
                        missing_sidecars =
                          overseer.getMissingIndicesLog(item.signedBlock),
                        sidecars_available = res.error
                      return err(SyncVerifierError.MissingEnvelope)

                    # Missing sidecars
                    debug "Block verification failed because sidecars " &
                      "are missing",
                      fork = consensusFork,
                      bid = shortLog(forkyBlck.toBlockId()),
                      blck = shortLog(forkyBlck),
                      missing_sidecars =
                        overseer.getMissingIndicesLog(item.signedBlock),
                      sidecars_available = res.error,
                      verifier = "sidecar"
                    return err(SyncVerifierError.MissingSidecars)
                else:
                  res.mapConvertErr(void)
              else:
                Opt.none(seq[ref gloas.DataColumnSidecar])
            else:
              Opt.some(default(seq[ref gloas.DataColumnSidecar]))

        if cres.isSome() and overseer.eraBid.isSome() and
           dag.needsBackfill() and
           (forkyBlck.message.slot <= dag.backfill.slot) and
           (forkyBlck.message.slot < overseer.eraBid.get().slot):
          # In case if sidecars present, we are in backfill mode and block's
          # slot is already present in ERA files, we going to verify sidecars
          # and envelope only.
          if isNil(item.forkyEnvelope(consensusFork)) and (commitmentsLen == 0):
            # Block does not have envelope and sidecars.
            return ok()
          return (await overseer.blockProcessor.addPayload(
            forkyBlck, item.forkyEnvelope(consensusFork)[], cres,
            maybeFinalized = maybeFinalized)).mapErr(toSyncVerifierError)

        let res = await overseer.blockProcessor.addBlock(
          MsgSource.sync, forkyBlck, noSidecars,
          maybeFinalized = maybeFinalized)

        if res.isOk():
          debug "Post-gloas block verification response", reason = "ok"
        else:
          debug "Post-gloas block verification response",
            reason = res.error, bid = shortLog(forkyBlck.toBlockId())
          if res.error != VerifierError.Duplicate:
            return res.mapErr(toSyncVerifierError)

        if isNil(item.forkyEnvelope(consensusFork)):
          # Block does not have envelope and sidecars.
          return res.mapErr(toSyncVerifierError)

        let pres =
          await overseer.blockProcessor.addPayload(
            forkyBlck, item.forkyEnvelope(consensusFork)[], cres,
            maybeFinalized = maybeFinalized)

        if pres.isOk():
          debug "Execution payload envelope verification response",
            reason = "ok"
        else:
          debug "Execution payload envelope verification response",
            reason = pres.error, bid = shortLog(forkyBlck.toBlockId())

        pres.mapErr(toSyncVerifierError)
      else:
        raiseAssert "Unsupported fork"

  let
    backfillSlot = overseer.getLastAddedBackfillSlot()

  overseer.fqueue =
    SyncQueue.init(
      Peer, BlockCompleteness, SyncQueueKind.Forward,
      dag.finalizedHead.slot, checkpoint.epoch.start_slot(),
      uint64(overseer.blocksChunkSize),
      ConcurrentRequestsCount,
      RepeatingFailuresCount,
      getFirstSlotAtFinalizedEpoch,
      forwardBlockVerifier, forkAtEpoch, getPeersCount, "fblock")
  overseer.fsqueue =
    SyncQueue.init(
      Peer, ColumnCompleteness, SyncQueueKind.Forward,
      overseer.getForwardSidecarStartSlot(),
      checkpoint.epoch.start_slot(),
      uint64(overseer.sidecarsChunkSize),
      ConcurrentRequestsCount,
      RepeatingFailuresCount,
      maxSidecars(1'u64), # 3 * SLOTS_PER_EPOCH distance
      getFirstSidecarsSlot,
      sidecarsVerifier, forkAtEpoch,
      localMap, peerMap, missingMap, getPeersCount, "fsidecar")
  overseer.bqueue =
    if dag.needsBackfill():
      SyncQueue.init(
        Peer, BlockCompleteness, SyncQueueKind.Backward,
        backfillSlot, overseer.getFrontfillSlot(),
        uint64(overseer.blocksChunkSize),
        ConcurrentRequestsCount,
        RepeatingFailuresCount,
        getLastAddedBackfillSlot,
        backwardBlockVerifier, forkAtEpoch, getPeersCount, "bblock")
    else:
      nil

  overseer.bsqueue =
    if dag.needsBackfill():
      SyncQueue.init(
        Peer, ColumnCompleteness, SyncQueueKind.Backward,
        backfillSlot,
        overseer.getBackfillSidecarFinalSlot(),
        uint64(overseer.sidecarsChunkSize),
        ConcurrentRequestsCount,
        RepeatingFailuresCount,
        maxSidecars(1'u64), # 3 * SLOTS_PER_EPOCH distance
        getLastAddedBackfillSlot,
        sidecarsVerifier, forkAtEpoch,
        localMap, peerMap, missingMap, getPeersCount, "bsidecar")
    else:
      nil

proc updateQueues(
    overseer: SyncOverseerRef2
) =
  let dag = overseer.consensusManager.dag

  block:
    logScope:
      forward_block_buffer = shortLog(overseer.fblockBuffer)

    let
      checkpoint = overseer.lastSeenCheckpoint.get()
      lastSlot = checkpoint.epoch.start_slot()
      old_forward_blocks_queue = shortLog(overseer.fqueue)
      old_forward_sidecars_queue = shortLog(overseer.fsqueue)

    # Finality got past the blocks queue, start again.
    if overseer.fqueue.inpSlot < dag.finalizedHead.slot:
      overseer.fqueue.reset(dag.finalizedHead.slot, lastSlot)
      overseer.fsqueue.reset(overseer.getForwardSidecarStartSlot(), lastSlot)

    # Blocks queue
    if overseer.fqueue.running() or overseer.fsqueue.running():
      overseer.fqueue.updateLastSlot(lastSlot)
      debug "Forward blocks queue has been expanded",
        last_slot = lastSlot,
        old_forward_blocks_queue = old_forward_blocks_queue,
        new_forward_blocks_queue = shortLog(overseer.fqueue)
    else:
      overseer.fqueue.reset(dag.finalizedHead.slot, lastSlot)
      # Reset forward block buffer too.
      overseer.fblockBuffer.reset()
      debug "Forward blocks queue has been reset",
        start_slot = dag.finalizedHead.slot, last_slot = lastSlot,
        old_forward_blocks_queue = old_forward_blocks_queue,
        new_forward_blocks_queue = shortLog(overseer.fqueue)

    # Sidecars queue
    if overseer.fsqueue.running():
      overseer.fsqueue.updateLastSlot(lastSlot)
      debug "Forward sidecars queue has been expanded",
        last_slot = lastSlot,
        old_forward_sidecars_queue = old_forward_sidecars_queue,
        new_forward_sidecars_queue = shortLog(overseer.fsqueue)
    else:
      let startSlot = overseer.getForwardSidecarStartSlot()
      overseer.fsqueue.reset(startSlot, lastSlot)
      debug "Forward sidecars queue has been reset",
        start_slot = startSlot, last_slot = lastSlot,
        old_forward_sidecars_queue = old_forward_sidecars_queue,
        new_forward_sidecars_queue = shortLog(overseer.fsqueue)

  block:
    logScope:
      backward_block_buffer = shortLog(overseer.bblockBuffer)

    if not(isNil(overseer.bqueue)):
      if not(overseer.bqueue.running()):
        let
          startSlot = overseer.getLastAddedBackfillSlot()
          lastSlot = overseer.getFrontfillSlot()
          old_backward_blocks_queue = shortLog(overseer.bqueue)
        overseer.bqueue.reset(startSlot, lastSlot)
        # Reset backward block buffer too.
        overseer.bblockBuffer.reset()
        debug "Backfill block queue has been reset",
          start_slot = startSlot, last_slot = lastSlot,
          old_backward_blocks_queue = old_backward_blocks_queue,
          new_backward_blocks_queue = shortLog(overseer.bqueue)

      if not(overseer.bsqueue.running()):
        let
          startSlot = overseer.getLastAddedBackfillSlot()
          lastSlot = overseer.getBackfillSidecarFinalSlot()
          old_backward_sidecars_queue = shortLog(overseer.bsqueue)
        overseer.bsqueue.reset(startSlot, lastSlot)
        debug "Backfill sidecars queue has been reset",
          start_slot = startSlot, last_slot = lastSlot,
          old_backward_sidecars_queue = old_backward_sidecars_queue,
          new_backward_sidecars_queue = shortLog(overseer.bsqueue)

proc updatePeerStatus(overseer: SyncOverseerRef2, peer: Peer) =
  let
    blockId =
      peer.getHeadBlockId()
    checkpoint =
      peer.getFinalizedCheckpoint()
    hentry = overseer.sdag.mgetOrPut(blockId)
    fentry =
      if checkpoint.isGenesis():
        nil
      else:
        overseer.sdag.mgetOrPut(checkpoint)
    missingHeadRoot =
      if DagEntryFlag.Pending in hentry.flags:
        # Missing parent situation
        Opt.some(hentry.blockId.root)
      else:
        # Parent is present, so we searching for first missing one.
        let root = getPendingParentRoot(hentry)
        if root.isSome() and (root.get() == GenesisCheckpoint.root):
          Opt.none(Eth2Digest)
        else:
          root
    missingFinalizedRoot =
      if not(isNil(fentry)) and (DagEntryFlag.Pending in fentry.flags) and
        not(DagEntryFlag.Finalized in fentry.flags):
        # Missing parent situation
        Opt.some(fentry.blockId.root)
      else:
        Opt.none(Eth2Digest)
    pendingRoots =
      block:
        var res: seq[Eth2Digest]
        if missingHeadRoot.isSome(): res.add(missingHeadRoot.get())
        if missingFinalizedRoot.isSome(): res.add(missingFinalizedRoot.get())
        res

  if overseer.lastSeenCheckpoint.isNone():
    overseer.lastSeenCheckpoint = Opt.some(checkpoint)
    overseer.createQueues()
  else:
    if checkpoint.epoch > overseer.lastSeenCheckpoint.get().epoch:
      overseer.lastSeenCheckpoint = Opt.some(checkpoint)


  if overseer.lastSeenHead.isNone():
    overseer.lastSeenHead = Opt.some(blockId)
  else:
    if blockId.slot > overseer.lastSeenHead.get().slot:
      overseer.lastSeenHead = Opt.some(blockId)
      overseer.updateQueues()

  let entry = overseer.sdag.getPeerEntry(peer.getKey).valueOr:
    return

  entry.pendingRoots.add(pendingRoots)

  if not(isNil(fentry)) and (DagEntryFlag.Pending notin fentry.flags):
    # Finalized root is already present in SyncDag.
    fentry.flags.incl(DagEntryFlag.Finalized)

proc updatePeer(
    overseer: SyncOverseerRef2,
    peerId: PeerId,
    peerMustPresent: bool,
    block_slot: Slot,
    block_root: Eth2Digest,
    block_parent_root: Eth2Digest,
    sidecarsMissed: bool,
    envelopeMissed: bool,
    src: DagBlockSourceType
) =
  let peerEntry = overseer.sdag.getPeerEntry(peerId).valueOr:
    if peerMustPresent:
      return
    nil

  let
    missingParentRoot =
      overseer.sdag.updateRoot(block_root, block_slot, block_parent_root,
        sidecarsMissed, envelopeMissed, src)

  if missingParentRoot.isSome() and
     (missingParentRoot.get() != GenesisCheckpoint.root):
    if not(isNil(peerEntry)):
      peerEntry.pendingRoots.add(missingParentRoot.get())
    else:
      if missingParentRoot.get() == block_parent_root:
        # We only change global `missingRoots` if we got a block without
        # parent.
        let bid = BlockId(slot: block_slot, root: block_root)
        debug "Peer is anonymous, adding root to global missing roots table",
          bid = shortLog(bid), parent_root = shortLog(block_parent_root)
        overseer.missingRoots.incl(missingParentRoot.get())

proc updatePeer(
    overseer: SyncOverseerRef2,
    peerId: PeerId,
    peerMustPresent: bool,
    blck: ref ForkedSignedBeaconBlock,
    missingSidecars: bool,
    missingEnvelope: bool,
    src: DagBlockSourceType
) =
  let (slot, root, parentRoot) =
    withBlck(blck[]):
      (forkyBlck.message.slot, forkyBlck.root, forkyBlck.message.parent_root)
  overseer.updatePeer(
    peerId, peerMustPresent, slot, root, parentRoot, missingSidecars,
    missingEnvelope, src)

proc updatePeer(
    overseer: SyncOverseerRef2,
    peerId: PeerId,
    peerMustPresent: bool,
    blck: ForkedSignedBeaconBlock,
    missingSidecars: bool,
    missingEnvelope: bool,
    src: DagBlockSourceType
) =
  let (slot, root, parentRoot) =
    withBlck(blck):
      (forkyBlck.message.slot, forkyBlck.root, forkyBlck.message.parent_root)
  overseer.updatePeer(
    peerId, peerMustPresent, slot, root,  parentRoot, missingSidecars,
    missingEnvelope, src)

func finalizedDistance(
    overseer: SyncOverseerRef2
): Opt[uint64] =
  let
    dag = overseer.consensusManager.dag
    checkpoint = dag.headState.finalized_checkpoint

  if overseer.lastSeenCheckpoint.isNone():
    return Opt.none(uint64)

  let lastSeenEpoch = overseer.lastSeenCheckpoint.get().epoch
  if lastSeenEpoch > checkpoint.epoch:
    Opt.some(lastSeenEpoch - checkpoint.epoch)
  else:
    Opt.some(0'u64)

func backfillDistance(
    overseer: SyncOverseerRef2
): uint64 =
  let
    dag = overseer.consensusManager.dag

  if overseer.eraBid.isSome():
    if dag.backfill.parent_root == overseer.eraBid.get().root:
      return 0'u64
    let destSlot = overseer.eraBid.get().slot
    if dag.backfill.slot < destSlot:
      0'u64
    else:
      dag.backfill.slot - destSlot
  else:
    if dag.backfill.slot <= dag.horizon:
      0'u64
    else:
      dag.backfill.slot - dag.horizon

func forwardSyncDone(
    overseer: SyncOverseerRef2
): bool =
  ## Whether this node has the blocks up to the latest finalized checkpoint
  ## its peers have reported. Its own finalized checkpoint can still be many
  ## epochs behind then, after a period without finality: the blocks which
  ## advance it are past the range the forward queue covers, so they have to
  ## come from root sync.
  let
    dag = overseer.consensusManager.dag
    checkpoint = overseer.lastSeenCheckpoint.valueOr:
      return false
  dag.getBlockRef(checkpoint.root).isSome()

proc wallSyncDistance(
    overseer: SyncOverseerRef2
): uint64 =
  let
    dag = overseer.consensusManager.dag
    wallSlot = overseer.beaconClock.currentSlot()
    headSlot = dag.head.slot
  wallSlot - headSlot

proc finalizedDistance(
  overseer: SyncOverseerRef2,
  peer: Peer
): uint64 =
  let
    dag = overseer.consensusManager.dag
    checkpoint = dag.headState.finalized_checkpoint
    peerCheckpoint = peer.getFinalizedCheckpoint()

  if peerCheckpoint.epoch > checkpoint.epoch:
    peerCheckpoint.epoch - checkpoint.epoch
  else:
    0'u64

proc syncDistance*(
    overseer: SyncOverseerRef2,
    peer: Peer
): uint64 =
  let
    dag = overseer.consensusManager.dag
    localHead = dag.head.slot
    peerHead = peer.getHeadBlockId().slot

  if peerHead > localHead:
    peerHead - localHead
  else:
    0'u64

proc verifyBlock(
    overseer: SyncOverseerRef2,
    fuluBlock: fulu.SignedBeaconBlock,
    maybeFinalized: bool
): Future[Result[void, SyncVerifierError]] {.async: (raises: [CancelledError]).} =
  if overseer.shouldGetColumns(fuluBlock.message.slot):
    let cres =
      if len(fuluBlock.message.body.blob_kzg_commitments) == 0:
        Opt.some(default(fulu.DataColumnSidecarsForImport))
      else:
        overseer.fuluColumnQuarantine[].popSidecarsForImport(fuluBlock.root)
    if cres.isSome():
      let res =
        await overseer.blockProcessor.addBlock(
          MsgSource.sync, fuluBlock, cres,
          maybeFinalized = maybeFinalized)
      if res.isErr() and (res.error == VerifierError.MissingParent):
        # In this case block will be stored in quarantine, so we need to
        # preserve columns in column quarantine.
        overseer.fuluColumnQuarantine[].putSidecarsForImport(
          fuluBlock.root, cres.get())
      res.mapErr(toSyncVerifierError)
    else:
      overseer.blockQuarantine[].addSidecarless(fuluBlock)
      err(SyncVerifierError.MissingSidecars)
  else:
    (await overseer.blockProcessor.addBlock(
      MsgSource.sync, fuluBlock, Opt.none(fulu.DataColumnSidecarsForImport),
      maybeFinalized = maybeFinalized)).mapErr(toSyncVerifierError)

proc verifyBlock(
    overseer: SyncOverseerRef2,
    gloasBlock: gloas.SignedBeaconBlock | heze.SignedBeaconBlock |
                izar.SignedBeaconBlock,
    maybeFinalized: bool
): Future[Result[void, SyncVerifierError]] {.async: (raises: [CancelledError]).} =
  # Gloas fork processes blocks without sidecars.
  let res = await overseer.blockProcessor.addBlock(
    MsgSource.sync, gloasBlock, noSidecars, maybeFinalized = maybeFinalized)
  if res.isOk() or
     (res.error == VerifierError.Duplicate) or
     (res.error == VerifierError.MissingParent):
    overseer.rblockBuffer.add(ForkedSignedBeaconBlock.init(gloasBlock))
    let reason = if res.isOk(): "ok" else: $res.error
    debug "Block buffered",
      bid = shortLog(gloasBlock.toBlockId()),
      blck = shortLog(gloasBlock),
      reason = reason,
      verifier = "block"
  res.mapErr(toSyncVerifierError)

proc verifyBlock(
    overseer: SyncOverseerRef2,
    signedBlock: PreFuluForkySignedBlock,
    maybeFinalized: bool
): Future[Result[void, SyncVerifierError]] {.async: (raises: [CancelledError]).} =
  (await overseer.blockProcessor.addBlock(
    MsgSource.sync, signedBlock, noSidecars, maybeFinalized = maybeFinalized)).
    mapErr(toSyncVerifierError)

proc verifyBlock(
    overseer: SyncOverseerRef2,
    signedBlock: ref ForkedSignedBeaconBlock,
    maybeFinalized: bool
): Future[Result[void, SyncVerifierError]] {.
  async: (raw: true, raises: [CancelledError]).} =
  withBlck(signedBlock[]):
    verifyBlock(overseer, forkyBlck, maybeFinalized)

proc getStatusPeriod(
    overseer: SyncOverseerRef2,
    peer: Peer
): chronos.Duration =
  let
    dag = overseer.consensusManager.dag
    localHead = dag.head.bid
    peerHead = peer.getHeadBlockId()
    peerFinalizedCheckpoint = peer.getFinalizedCheckpoint()
    secondsPerSlot = int(dag.cfg.timeParams.SLOT_DURATION.seconds)

  if peerFinalizedCheckpoint.epoch < overseer.lastSeenCheckpoint.get.epoch:
    # Peer is not in sync with the network.
    return chronos.seconds(10 * secondsPerSlot)

  if localHead.slot.epoch() < peerFinalizedCheckpoint.epoch:
    # We are behind peer's finalized checkpoint, performing forward syncing.
    # 10 slots (mainnet: 2.minutes)
    return chronos.seconds(10 * secondsPerSlot)

  if (localHead.slot >= peerHead.slot) and
     (localHead.slot < overseer.lastSeenHead.get.slot):
    # Peer's head slot is behind ours, but we still not in sync with network.
    # So we need to refresh status information immediately.
    return chronos.seconds(0)

  if peerHead.slot < overseer.lastSeenHead.get.slot:
    # Peer's head is behind network's peer head.
    return chronos.seconds(secondsPerSlot div 2)

  if localHead.slot == overseer.lastSeenHead.get.slot:
    # Node is optimistically synced
    return chronos.seconds(5 * secondsPerSlot)

  # Node is almost synced, but still behind peer's head.
  chronos.seconds(secondsPerSlot div 2)

proc getMetadataPeriod(
    overseer: SyncOverseerRef2,
    peer: Peer
): chronos.Duration =
  let
    dag = overseer.consensusManager.dag
    currentEpoch = overseer.beaconClock.currentSlot().epoch()

  if currentEpoch < dag.cfg.FULU_FORK_EPOCH:
    1.hours
  else:
    5.minutes

func getBlock(
    items: openArray[SyncResponseItem],
    root: Eth2Digest,
    slot: Slot
): ref ForkedSignedBeaconBlock =
  for item in items:
    if (item.root == root) and (item.slot == slot):
      return item.signedBlock
  nil

proc getForkedBlock(
    overseer: SyncOverseerRef2,
    root: Eth2Digest
): Opt[ForkedSignedBeaconBlock] =
  block:
    # All recently added blocks.
    let res = overseer.rblockBuffer.getBlock(root)
    if res.isSome():
      return res

  block:
    # Blocks which missing sidecars.
    let res = overseer.blockQuarantine[].peekSidecarless(root)
    if res.isSome():
      return res

  block:
    # Blocks from quarantine.
    for blck in overseer.blockQuarantine[].peek(root):
      return Opt.some(blck)

  # Blocks from database.
  let
    dag = overseer.consensusManager.dag
    bid = dag.getBlockId(root).valueOr:
      return Opt.none(ForkedSignedBeaconBlock)
    blck = dag.getForkedBlock(bid).valueOr:
      return Opt.none(ForkedSignedBeaconBlock)

  Opt.some(blck.asSigned())

proc getForkedBlock(
    overseer: SyncOverseerRef2,
    bid: BlockId
): Opt[ForkedSignedBeaconBlock] =
  block:
    # All recently added blocks.
    let res = overseer.rblockBuffer.getBlock(bid.root)
    if res.isSome():
      return res

  block:
    # Blocks which are missing sidecars.
    let res = overseer.blockQuarantine[].peekSidecarless(bid.root)
    if res.isSome():
      return res

  block:
    # Blocks from quarantine.
    for blck in overseer.blockQuarantine[].peek(bid.root):
      if bid.slot == blck.slot():
        return Opt.some(blck)

  # Blocks from database.
  let
    dag = overseer.consensusManager.dag
    blck = dag.getForkedBlock(bid).valueOr:
      return Opt.none(ForkedSignedBeaconBlock)

  Opt.some(blck.asSigned())

proc isKnownRoot(
    overseer: SyncOverseerRef2,
    root: Eth2Digest
): bool =
  let dag = overseer.consensusManager.dag
  (dag.finalizedHead.blck.bid.root == root) or (dag.getBlockRef(root).isSome())

proc getMissingBlocksRequest(
    overseer: SyncOverseerRef2,
    peerEntry: PeerEntryRef
): seq[Eth2Digest] =
  var
    duplicates: HashSet[Eth2Digest]
    res: seq[Eth2Digest]

  let dag = overseer.consensusManager.dag

  while len(res) < peerEntry.maxBlocksPerRequest:
    if len(peerEntry.pendingRoots) == 0:
      break
    let blockRoot = peerEntry.pendingRoots.pop()
    # A block at or before the finalized head that is held already, such as
    # the genesis block of a young network, stays pending in the sync DAG: a
    # response with it is skipped. Asking for it again and again is useless,
    # and a peer that no longer serves it would be dropped for its empty
    # response.
    let known = dag.getBlockId(blockRoot)
    if known.isSome() and (known.get().slot <= dag.finalizedHead.slot):
      continue
    if blockRoot notin duplicates:
      if not(overseer.isKnownRoot(blockRoot)):
        if overseer.sdag.downloadAvailable(blockRoot, DagEntity.Blocks):
          overseer.sdag.useDownload(blockRoot, DagEntity.Blocks)
          duplicates.incl(blockRoot)
          res.add(blockRoot)

  let delim = len(res)

  for item in overseer.missingRoots:
    if len(res) >= peerEntry.maxBlocksPerRequest:
      break
    if item notin duplicates:
      if not(overseer.isKnownRoot(item)):
        if overseer.sdag.downloadAvailable(item, DagEntity.Blocks):
          overseer.sdag.useDownload(item, DagEntity.Blocks)
          duplicates.incl(item)
          res.add(item)

  if len(res) > 0:
    debug "Missing block roots request prepared",
      missing_peer_roots = shortLog(res.toOpenArray(0, delim - 1)),
      missing_peer_roots_len = delim,
      missing_global_roots = shortLog(res.toOpenArray(delim, len(res) - 1)),
      missing_global_roots_len = len(res) - delim

  res

proc clearImportedPayload(
    overseer: SyncOverseerRef2,
    signedBlock: gloas.SignedBeaconBlock | heze.SignedBeaconBlock |
                 izar.SignedBeaconBlock
): bool =
  let blck =
    overseer.consensusManager.dag.getBlockRef(signedBlock.root).valueOr:
      return false
  if blck.optimisticStatus == OptimisticStatus.missing:
    return false

  overseer.blockQuarantine[].remove(signedBlock)
  overseer.missingSidecars.excl(signedBlock.root)
  overseer.missingEnvelopes.excl(signedBlock.root)
  overseer.sdag.getRootEntry(signedBlock.root).isErrOr:
    value.flags.excl(DagEntryFlag.MissingSidecars)
    value.flags.excl(DagEntryFlag.MissingEnvelope)
  true

proc getMissingColumnsBlocksAndRequest(
    overseer: SyncOverseerRef2,
    peer: Peer,
    peerEntry: PeerEntryRef,
    bids: openArray[BlockId]
): ForkedBlocksAndColumnRequest =
  var
    bres: ForkedBlocksAndColumnRequest
    duplicates: HashSet[Eth2Digest]
    columnBlocks: seq[ForkedSignedBeaconBlock]

  let peerMap = peer.getColumnMapOrDefault()

  # Peer's missing sidecars
  for bid in bids:
    let
      signedBlock = overseer.getForkedBlock(bid).valueOr:
        debug "Block without sidecars disappeared",
          bid = shortLog(bid)
        overseer.missingRoots.incl(bid.root)
        continue
      bid = signedBlock.toBlockId()

    if (bid.root notin duplicates) and peer.checkDataAvailable(bid.slot):
      duplicates.incl(bid.root)
      columnBlocks.add(signedBlock)

  let delim = len(columnBlocks)

  # Global missing sidecars
  for root in overseer.missingSidecars:
    let
      signedBlock = overseer.getForkedBlock(root).valueOr:
        debug "Block without sidecars disappeared",
          block_root = shortLog(root)
        overseer.missingRoots.incl(root)
        continue
      bid = signedBlock.toBlockId()

    if (bid.root notin duplicates) and peer.checkDataAvailable(bid.slot):
      duplicates.incl(bid.root)
      columnBlocks.add(signedBlock)

  debug "Missing sidecars roots request prepared",
    missing_peer_roots = slimLog(columnBlocks.toOpenArray(0, delim - 1)),
    missing_peer_roots_len = delim,
    missing_global_roots =
      slimLog(columnBlocks.toOpenArray(delim, len(columnBlocks) - 1)),
    missing_global_roots_len = len(columnBlocks) - delim

  for signedBlock in columnBlocks:
    withBlck(signedBlock):
      when consensusFork == ConsensusFork.Fulu:
        let
          blockRoot = forkyBlck.root
          request =
            if len(forkyBlck.message.body.blob_kzg_commitments) == 0:
              DataColumnsByRootIdentifier()
            else:
              overseer.fuluColumnQuarantine[].fetchMissingSidecars(
                blockRoot, peerMap)
        if len(request.indices) > 0:
          if overseer.sdag.downloadAvailable(blockRoot, DagEntity.Sidecars):
            overseer.sdag.useDownload(blockRoot, DagEntity.Sidecars)
            bres.fork1.columnBlocks.add(signedBlock)
            bres.fork1.idents.add(request)
            bres.fork1.columnsCount.inc(len(request.indices))
            if bres.columnsCount() >= peerEntry.maxSidecarsPerRequest:
              break
            if bres.columnBlocksCount() >= peerEntry.maxBlocksPerRequest:
              break
      elif consensusFork >= ConsensusFork.Gloas:
        if overseer.clearImportedPayload(forkyBlck):
          continue
        let
          blockRoot = forkyBlck.root
          request =
            if len(forkyBlck.message.body.signed_execution_payload_bid.
                  message.blob_kzg_commitments) == 0:
              DataColumnsByRootIdentifier()
            else:
              overseer.gloasColumnQuarantine[].fetchMissingSidecars(
                blockRoot, peerMap)
        if len(request.indices) > 0:
          if overseer.sdag.downloadAvailable(blockRoot, DagEntity.Sidecars):
            overseer.sdag.useDownload(blockRoot, DagEntity.Sidecars)
            bres.fork2.columnBlocks.add(signedBlock)
            bres.fork2.idents.add(request)
            bres.fork2.columnsCount.inc(len(request.indices))
            if bres.columnsCount() >= peerEntry.maxSidecarsPerRequest:
              break
            if bres.columnBlocksCount() >= peerEntry.maxBlocksPerRequest:
              break
      elif consensusFork < ConsensusFork.Fulu:
        raiseAssert "Should not be happen!"
      else:
        raiseAssert "Unsupported fork"
  bres

proc payloadNotIncluded(
    overseer: SyncOverseerRef2,
    bid: BlockId
): bool =
  ## Whether the chain of this node's head has moved past the block `bid`
  ## without its payload, i.e. the next block of that chain builds on the
  ## payload before it. The envelope of such a block may never have been
  ## published, and this node does not need it.
  let
    dag = overseer.consensusManager.dag
    head = dag.head
  if bid.slot >= head.slot or
      head.slot - bid.slot >= SLOTS_PER_HISTORICAL_ROOT:
    return false
  let canonical = dag.getBlockIdAtSlot(bid.slot).valueOr:
    return false
  if canonical.bid != bid:
    return false
  withState(dag.headState):
    when consensusFork >= ConsensusFork.Gloas:
      not forkyState.data.execution_payload_availability[
        bid.slot mod SLOTS_PER_HISTORICAL_ROOT]
    else:
      false

func acceptsFork(
    request: BlocksAndEnvelopeRequest, blck: ForkedSignedBeaconBlock): bool =
  ## An envelopes by root request holds blocks of a single fork, because the
  ## type of the requested envelopes depends on it.
  (blck.kind >= ConsensusFork.Gloas) and
    ((len(request.blocks) == 0) or (request.blocks[0].kind == blck.kind))

proc getMissingEnvelopeBlocksAndRequest(
    overseer: SyncOverseerRef2,
    peer: Peer,
    peerEntry: PeerEntryRef,
    bids: openArray[BlockId]
): BlocksAndEnvelopeRequest =
  var
    bres: BlocksAndEnvelopeRequest
    duplicates: HashSet[Eth2Digest]

  # A block is reported missing its envelope as soon as it is imported, and
  # its envelope usually follows on gossip within the slot: until the slot
  # is over, peers are not asked for it, as an honest peer without it yet
  # would be penalised for its empty response.
  let wallSlot = overseer.beaconClock.currentSlot()
  var settled: seq[Eth2Digest]
  template haveEnvelope(root: Eth2Digest): bool =
    if overseer.consensusManager.dag.db.containsExecutionPayloadEnvelope(root):
      settled.add(root)
      true
    else:
      false
  template notIncluded(blockId: BlockId): bool =
    # Peers are not asked for an envelope which the chain did not include:
    # they would have nothing to answer with.
    if overseer.payloadNotIncluded(blockId):
      settled.add(blockId.root)
      true
    else:
      false

  # Peer's missing envelopes
  for bid in bids:
    if len(bres.blocks) >= peerEntry.maxEnvelopesPerRequest:
      break

    if haveEnvelope(bid.root):
      continue

    let
      signedBlock = overseer.getForkedBlock(bid).valueOr:
        debug "Block without envelopes disappeared",
          bid = shortLog(bid)
        overseer.missingRoots.incl(bid.root)
        continue

    if signedBlock.slot >= wallSlot:
      continue

    if notIncluded(signedBlock.toBlockId()):
      continue

    if (bid.root notin duplicates) and bres.acceptsFork(signedBlock):
      if overseer.sdag.downloadAvailable(bid.root, DagEntity.Envelopes):
        overseer.sdag.useDownload(bid.root, DagEntity.Envelopes)
        duplicates.incl(bid.root)
        bres.blocks.add(signedBlock)
        bres.roots.add(bid.root)

  let delim = len(bres.blocks)

  # Global missing envelopes
  for root in overseer.missingEnvelopes:
    if len(bres.blocks) >= peerEntry.maxEnvelopesPerRequest:
      break

    if haveEnvelope(root):
      continue

    let
      signedBlock = overseer.getForkedBlock(root).valueOr:
        debug "Block without envelopes disappeared",
          block_root = shortLog(root)
        overseer.missingRoots.incl(root)
        continue
      bid = signedBlock.toBlockId()

    if bid.slot >= wallSlot:
      continue

    if notIncluded(bid):
      continue

    if (bid.root notin duplicates) and bres.acceptsFork(signedBlock):
      if overseer.sdag.downloadAvailable(bid.root, DagEntity.Envelopes):
        overseer.sdag.useDownload(bid.root, DagEntity.Envelopes)
        duplicates.incl(bid.root)
        bres.blocks.add(signedBlock)
        bres.roots.add(bid.root)

  for root in settled:
    overseer.missingEnvelopes.excl(root)
    overseer.sdag.getRootEntry(root).isErrOr:
      value.flags.excl(DagEntryFlag.MissingEnvelope)

  debug "Missing envelopes roots request prepared",
    envelopes_settled_meanwhile = len(settled),
    missing_peer_roots = slimLog(bres.blocks.toOpenArray(0, delim - 1)),
    missing_peer_roots_len = delim,
    missing_global_roots =
      slimLog(bres.blocks.toOpenArray(delim, len(bres.blocks) - 1)),
    missing_global_roots_len = len(bres.blocks) - delim

  bres

proc doPeerPause(
    overseer: SyncOverseerRef2,
    peer: Peer,
    peerEntry: PeerEntryRef[Peer],
    loopTime: chronos.Moment
): Future[bool] {.async: (raises: [CancelledError]).} =
  let
    dag = overseer.consensusManager.dag
    timeParams = dag.cfg.timeParams
    peerHead = peer.getHeadBlockId()

  logScope:
    peer = peer
    peer_head = shortLog(peerHead)
    peer_finalized_head = shortLog(peer.getFinalizedCheckpoint())
    peer_ea_slot = getEaSlotLog(peer)
    peer_agent = $peer.getRemoteAgent()
    peer_score = peer.getScore()
    peer_speed = peer.netKbps()

  debug "Peer iteration", is_work_done = peerEntry.isWorking(),
    iteration_time = shortLog(Moment.now() - loopTime)

  if not(peerEntry.isWorking()):
    let
      currentTime = overseer.beaconClock.now()
      currentSlot = overseer.beaconClock.currentSlot()
      timeToSlot =
        if overseer.syncDistance(peer) == 0:
          let
            next = currentSlot + 1
            nanos =
              (next.start_beacon_time(timeParams) - currentTime).nanoseconds
          if nanos <= 0:
            ZeroDuration
          else:
            nanoseconds(nanos)
        else:
          1.seconds

    debug "Peer is entering sleeping state", sleep_time = timeToSlot
    # Without this check peer.getFuture() could return absolutely new Future,
    # which will never be finished, because peer is already disconnected.
    if peer.connectionState != ConnectionState.Connected:
      await sleepAsync(timeToSlot)
      return false
    else:
      let
        peerFut = peer.getFuture().join()
        timeFut = sleepAsync(timeToSlot)
      try:
        discard await race(timeFut, peerFut)
        if peerFut.finished():
          await cancelAndWait(timeFut)
          return false
        await cancelAndWait(peerFut)
      except CancelledError as exc:
        await cancelAndWait(timeFut, peerFut)
        raise exc
  true

proc doPeerUpdateStatus(
    overseer: SyncOverseerRef2,
    peer: Peer,
    peerEntry: PeerEntryRef[Peer]
): Future[bool] {.async: (raises: [CancelledError]).} =
  let
    dag = overseer.consensusManager.dag
    peerHead = peer.getHeadBlockId()
    peerFinalizedCheckpoint = peer.getFinalizedCheckpoint()
    peerStatusAge = Moment.now() - peer.getStatusLastTime()
    statusPeriod = overseer.getStatusPeriod(peer)

  logScope:
    peer = peer
    head = shortLog(dag.head)
    finalized = shortLog(dag.headState.finalized_checkpoint)

  if peerStatusAge < statusPeriod:
    # Peer's status information is still relevant
    return true

  debug "Requesting fresh status information from peer",
    peer_head = shortLog(peerHead),
    peer_finalized_head = shortLog(peerFinalizedCheckpoint),
    status_age = peerStatusAge,
    status_period = statusPeriod

  if not(await peer.updateStatus()):
    debug "Failed to obtain fresh status information from peer"
    peer.updateScore(PeerScoreNoStatus)
    return false

  let
    newPeerHead = peer.getHeadBlockId()
    newPeerFinalizedCheckpoint = peer.getFinalizedCheckpoint()

  if peerHead != newPeerHead or
      peerFinalizedCheckpoint != newPeerFinalizedCheckpoint:
    # Head roots and finalized checkpoints can change without slot advancement.
    overseer.updatePeerStatus(peer)
    debug "Peer status information updated",
      peer_head = shortLog(newPeerHead),
      peer_finalized_head = shortLog(newPeerFinalizedCheckpoint),
      status_age = Moment.now() - peer.getStatusLastTime(),
      status_period = overseer.getStatusPeriod(peer)

  if peerHead.slot >= newPeerHead.slot:
    let stalePeriod =
      (dag.cfg.timeParams.SLOT_DURATION * StatusStalePeriod)
    if peerStatusAge >= stalePeriod:
      peer.updateScore(PeerScoreStaleStatus)
      debug "Peer's status information is stale",
        peer_head = shortLog(newPeerHead),
        peer_finalized_head = shortLog(peer.getFinalizedCheckpoint()),
        status_age = Moment.now() - peer.getStatusLastTime(),
        status_period = overseer.getStatusPeriod(peer)
  else:
    peer.updateScore(PeerScoreGoodStatus)

  true

proc doPeerUpdateMetadata(
    overseer: SyncOverseerRef2,
    peer: Peer,
    peerEntry: PeerEntryRef[Peer]
): Future[bool] {.async: (raises: [CancelledError]).} =
  let
    peerMetadataAge = Moment.now() - peer.getMetadataLastTime()
    metadataPeriod = overseer.getMetadataPeriod(peer)

  if peerMetadataAge < metadataPeriod:
    # Peer's metadata information is still relevant
    return true

  logScope:
    peer = peer

  let
    map = peer.getColumnMapOrDefault()
    cgc = peer.lookupCgcFromPeer().valueOr:
      CUSTODY_REQUIREMENT

  debug "Requesting fresh metadata information from peer",
    metadata_age = peerMetadataAge,
    metadata_period = metadataPeriod,
    cgc = cgc,
    column_map = map

  if not(await peer.updateMetadata()):
    debug "Failed to obtain fresh metadata information from peer"
    peer.updateScore(PeerScoreNoStatus)
    return false

  peer.resetColumnMap()

  let
    newMap = peer.getColumnMapOrDefault()
    newCgc = peer.lookupCgcFromPeer().valueOr:
      CUSTODY_REQUIREMENT

  if newMap != map:
    debug "Peer metadata information updated",
      old_cgc = cgc, old_map = map,
      new_cgc = newCgc, new_map = newMap

  true

proc doRootSyncStep(
    overseer: SyncOverseerRef2,
    peer: Peer,
    peerEntry: PeerEntryRef[Peer]
): Future[bool] {.async: (raises: [CancelledError]).} =
  let
    dag = overseer.consensusManager.dag
    roots = overseer.getMissingBlocksRequest(peerEntry)
    peerKnownRoots = overseer.sdag.getPeerKnownRoots(peer.getHeadBlockId().root)

  template restoreRoots() =
    # We should return all the roots back to the pending queue.
    for index in countdown(len(roots) - 1, 0):
      peerEntry.pendingRoots.add(roots[index])
      overseer.sdag.restoreDownload(roots[index], DagEntity.Blocks)

  template removeRoot(root: Eth2Digest) =
    overseer.missingRoots.excl(root)

  logScope:
    peer = peer
    head = shortLog(dag.head)
    max_blocks_per_request = peerEntry.maxBlocksPerRequest
    peer_agent = $peer.getRemoteAgent()
    peer_score = peer.getScore()
    peer_speed = peer.netKbps()
    data_type = "blocks"

  if len(roots) == 0:
    debug "No pending roots available for peer"
    return true

  debug "Requesting blocks by root from peer",
    block_roots = shortLog(roots),
    block_roots_count = len(roots)

  let
    blocks =
      try:
        (await beaconBlocksByRoot_v2(peer, BlockRootsList roots,
            maxResponseItems = len(roots))).valueOr:
          debug "Blocks by root request failed", reason = error, version = 2
          if roots.countIt(it in peerKnownRoots) > 0:
            peer.updateScore(PeerScoreNoValues)
          restoreRoots()
          return false
      except CancelledError as exc:
        restoreRoots()
        raise exc

  peerEntry.setWorking()

  debug "Received blocks by root on request",
    blocks = slimLog(blocks.asSeq()), blocks_count = len(blocks)

  checkResponse(roots, blocks.asSeq()).isOkOr:
    restoreRoots()
    debug "Incorrect blocks by root response received",
      blocks = slimLog(blocks.asSeq()), blocks_count = len(blocks),
      reason = $error
    peer.updateScore(PeerScoreBadResponse)
    return false

  if len(blocks) == 0:
    debug "Empty response received for blocks by root request"
    if roots.countIt(it in peerKnownRoots) > 0:
      # Apply a penalty to a peer only when the `block_root` is known.
      peer.updateScore(PeerScoreNoValues)
    return true

  debug "Blocks by root passed response validation",
    blocks = slimLog(blocks.asSeq()), blocks_count = len(blocks)

  if len(roots) > len(blocks):
    # Number of requested roots is bigger than number of received blocks.
    peerEntry.decreaseBlocksCount()
  else:
    let consensusFork = blocks[0][].kind
    peerEntry.increaseBlocksCount(consensusFork)

  for signedBlock in blocks.asSeq():
    # maybeFinalized = false because we are working in range `>finalizedEpoch`.
    let bid = signedBlock[].toBlockId()

    if bid.slot <= dag.finalizedHead.slot:
      overseer.blockQuarantine[].missing.del(bid.root)
      debug "Block is not newer than finalized head, skipping",
        bid = shortLog(bid), finalized_head = shortLog(dag.finalizedHead)
      removeRoot(bid.root)
      continue

    let
      res =
        try:
          await overseer.verifyBlock(signedBlock, maybeFinalized = false)
        except CancelledError as exc:
          restoreRoots()
          raise exc

    logScope:
      fork = signedBlock[].kind
      bid = shortLog(bid)

    let
      missingSidecars =
        res.isErr() and (res.error == SyncVerifierError.MissingSidecars)
      missingEnvelope =
        # There is no way to check that block has envelope or not, so in this
        # case we assume that all blocks of Gloas+ fork has envelopes.
        withBlck(signedBlock[]):
          when consensusFork < ConsensusFork.Gloas:
            false
          elif consensusFork >= ConsensusFork.Gloas:
            true
          else:
            raiseAssert "Unsupported fork!"
      entry = overseer.sdag.getRootEntry(signedBlock[].root).valueOr:
        continue
      source =
        if res.isErr():
          overseer.sdag.restoreDownload(bid.root, DagEntity.Blocks)
          case res.error
          of SyncVerifierError.Invalid:
            # Invalid
            peer.updateScore(PeerScoreBadResponse)
            entry.flags.excl(DagEntryFlag.MissingSidecars)
            entry.flags.excl(DagEntryFlag.MissingEnvelope)
            entry.flags.incl(DagEntryFlag.Unviable)
            entry.parent = nil
            withBlck(signedBlock[]):
              overseer.blockQuarantine[].remove(forkyBlck)
              overseer.missingRoots.excl(forkyBlck.root)
              overseer.missingSidecars.excl(forkyBlck.root)
              when consensusFork == ConsensusFork.Fulu:
                overseer.fuluColumnQuarantine[].remove(forkyBlck.root)
              elif consensusFork >= ConsensusFork.Gloas:
                overseer.gloasColumnQuarantine[].remove(forkyBlck.root)
                overseer.gloasEnvelopeQuarantine[].remove(forkyBlck.root)
            debug "Block verification NOT passed", reason = $res.error
            Opt.none(DagBlockSourceType)
          of SyncVerifierError.InvalidSidecars:
            raiseAssert "Should not be returned for block verification"
          of SyncVerifierError.MissingParent:
            peer.updateScore(PeerScoreGoodValues)
            debug "Block verification passed", reason = $res.error
            peerEntry.pendingRoots.add(signedBlock[].parent_root())
            Opt.some(DagBlockSourceType.Orphan)
          of SyncVerifierError.Duplicate:
            peer.updateScore(PeerScoreGoodValues)
            Opt.some(DagBlockSourceType.Dag)
          of SyncVerifierError.UnviableFork:
            peer.updateScore(PeerScoreUnviableFork)
            entry.flags.excl(DagEntryFlag.MissingSidecars)
            entry.flags.excl(DagEntryFlag.MissingEnvelope)
            entry.flags.incl(DagEntryFlag.Unviable)
            entry.parent = nil
            withBlck(signedBlock[]):
              overseer.blockQuarantine[].remove(forkyBlck)
              overseer.missingRoots.excl(forkyBlck.root)
              overseer.missingSidecars.excl(forkyBlck.root)
              when consensusFork == ConsensusFork.Fulu:
                overseer.fuluColumnQuarantine[].remove(forkyBlck.root)
              elif consensusFork >= ConsensusFork.Gloas:
                overseer.gloasColumnQuarantine[].remove(forkyBlck.root)
                overseer.gloasEnvelopeQuarantine[].remove(forkyBlck.root)
            debug "Block is unviable",
              missing_sidecars = overseer.getMissingIndicesLog(signedBlock),
              reason = $res.error
            Opt.some(DagBlockSourceType.Unviable)
          of SyncVerifierError.MissingSidecars:
            peer.updateScore(PeerScoreGoodValues)
            debug "Block missing sidecars",
              missing_sidecars = overseer.getMissingIndicesLog(signedBlock),
              reason = $res.error
            Opt.some(DagBlockSourceType.Sidecarless)
          of SyncVerifierError.MissingEnvelope:
            peer.updateScore(PeerScoreGoodValues)
            debug "Block missing envelope", reason = $res.error
            Opt.some(DagBlockSourceType.Envelopeless)
        else:
          peer.updateScore(PeerScoreGoodValues)
          debug "Block verification passed", reason = "ok"
          Opt.some(DagBlockSourceType.Dag)

    if source.isSome():
      # Update SyncDAG with block
      overseer.updatePeer(
        peer.getKey(), true, signedBlock, missingSidecars,
        missingEnvelope = missingEnvelope, source.get())
      removeRoot(signedBlock[].root)

  true

proc doFuluRootSidecarsRequest(
    overseer: SyncOverseerRef2,
    peer: Peer,
    peerEntry: PeerEntryRef[Peer],
    request: seq[DataColumnsByRootIdentifier],
    columnsCount: int
): Future[Result[void, bool]] {.async: (raises: [CancelledError]).} =
  let
    dag = overseer.consensusManager.dag
    peerMap = peer.getColumnMapOrDefault()
    peerKnownRoots = overseer.sdag.getPeerKnownRoots(peer.getHeadBlockId().root)

  logScope:
    peer = peer
    peer_map = shortLog(peerMap)
    max_blocks_per_request = peerEntry.maxBlocksPerRequest
    max_sidecars_per_request = peerEntry.maxSidecarsPerRequest
    peer_agent = $peer.getRemoteAgent()
    peer_score = peer.getScore()
    peer_speed = peer.netKbps()
    head = shortLog(dag.head)
    roots = shortLog(request)
    roots_count = columnsCount
    data_type = "columns"

  debug "Requesting data column sidecars by root from peer"

  let
    columnSidecars =
      (await dataColumnSidecarsByRoot(peer,
        DataColumnsByRootIdentifierList request,
        maxResponseItems = columnsCount)).valueOr:
          debug "Data columns by root request failed", reason = error
          if request.countIt(it.block_root in peerKnownRoots) > 0:
            # Apply a penalty to a peer only when the `block_root` is known.
            peer.updateScore(PeerScoreNoValues)
          return err(false)

  debug "Received data column sidecars by root on request",
    columns_count = len(columnSidecars),
    columns = slimLog(columnSidecars.asSeq())

  var
    records =
      groupSidecars(
        dag.cfg, request, columnsCount, columnSidecars.asSeq()).valueOr:
        debug "Response to data columns by root is incorrect",
          columns = slimLog(columnSidecars.asSeq()),
          columns_count = len(columnSidecars), reason = error
        peer.updateScore(PeerScoreBadResponse)
        return err(false)

  for record in records:
    overseer.fuluColumnQuarantine[].put(
      record.block_root, record.sidecar, false)

  if len(records) == 0:
    debug "Empty response received for root request"
    if records.countIt(it.block_root in peerKnownRoots) > 0:
      # Apply a penalty to a peer only when the `block_root` is known.
      peer.updateScore(PeerScoreNoValues)
    return err(true)

  if len(records) < columnsCount:
    # Number of received sidecars is less than number of requested.
    peerEntry.decreaseSidecarsCount()
  else:
    peerEntry.increaseSidecarsCount(dag.cfg, ConsensusFork.Fulu)

  # Peer provided at least some sidecars, so we award it with reward.
  peer.updateScore(PeerScoreGoodValues)
  ok()

proc doGloasRootSidecarsRequest(
    overseer: SyncOverseerRef2,
    peer: Peer,
    peerEntry: PeerEntryRef[Peer],
    request: seq[DataColumnsByRootIdentifier],
    columnsCount: int
): Future[Result[void, bool]] {.async: (raises: [CancelledError]).} =
  let
    dag = overseer.consensusManager.dag
    peerMap = peer.getColumnMapOrDefault()
    peerKnownRoots = overseer.sdag.getPeerKnownRoots(peer.getHeadBlockId().root)

  logScope:
    peer = peer
    peer_map = shortLog(peerMap)
    max_blocks_per_request = peerEntry.maxBlocksPerRequest
    max_sidecars_per_request = peerEntry.maxSidecarsPerRequest
    peer_agent = $peer.getRemoteAgent()
    peer_score = peer.getScore()
    peer_speed = peer.netKbps()
    head = shortLog(dag.head)
    roots = shortLog(request)
    roots_count = columnsCount
    data_type = "columns"

  debug "Requesting data column sidecars by root from peer"

  let
    columnSidecars =
      (await dataColumnSidecarsByRootGloas(peer,
        DataColumnsByRootIdentifierList request, columnsCount)).valueOr:
          debug "Data columns by root request failed", reason = error
          if request.countIt(it.block_root in peerKnownRoots) > 0:
            # Apply a penalty to a peer only when the `block_root` is known.
            peer.updateScore(PeerScoreNoValues)
          return err(false)

  debug "Received data column sidecars by root on request",
    columns_count = len(columnSidecars),
    columns = slimLog(columnSidecars.asSeq())

  var
    records =
      groupSidecars(request, columnsCount, columnSidecars.asSeq()).valueOr:
        debug "Response to data columns by root is incorrect",
          columns = slimLog(columnSidecars.asSeq()),
          columns_count = len(columnSidecars), reason = error
        peer.updateScore(PeerScoreBadResponse)
        return err(false)

  for record in records:
    overseer.gloasColumnQuarantine[].put(
      record.block_root, record.sidecar, false)

  if len(records) == 0:
    debug "Empty response received for root request"
    if records.countIt(it.block_root in peerKnownRoots) > 0:
      # Apply a penalty to a peer only when the `block_root` is known.
      peer.updateScore(PeerScoreNoValues)
    return err(true)

  if len(records) < columnsCount:
    # Number of received sidecars is less than number of requested.
    peerEntry.decreaseSidecarsCount()
  else:
    peerEntry.increaseSidecarsCount(dag.cfg, ConsensusFork.Gloas)

  # Peer provided at least some sidecars, so we award it with reward.
  peer.updateScore(PeerScoreGoodValues)
  ok()

proc handleEnvelopeVerificationErrors(
    overseer: SyncOverseerRef2,
    peer: Opt[Peer],
    entry: SyncDagEntryRef,
    reason: SyncVerifierError,
    signedBlock: gloas.SignedBeaconBlock | heze.SignedBeaconBlock |
                 izar.SignedBeaconBlock,
    signedEnvelope: ForkySignedExecutionPayloadEnvelope,
    sidecars: Opt[gloas.DataColumnSidecars]
) =
  let
    dag = overseer.consensusManager.dag
    bid = signedBlock.toBlockId()

  case reason
  of SyncVerifierError.Invalid, SyncVerifierError.MissingEnvelope:
    if peer.isSome():
      if reason == SyncVerifierError.Invalid:
        peer.get().updateScore(PeerScoreBadValues)
      else:
        peer.get().updateScore(PeerScoreNoValues)

    entry.flags.incl(DagEntryFlag.MissingEnvelope)
    overseer.gloasEnvelopeQuarantine[].remove(signedBlock.root)
    overseer.missingEnvelopes.incl(signedBlock.root)

  of SyncVerifierError.InvalidSidecars, SyncVerifierError.MissingSidecars:
    if peer.isSome() and (reason == SyncVerifierError.InvalidSidecars):
        peer.get().updateScore(PeerScoreBadValues)

    # Preserve envelope only.
    overseer.gloasEnvelopeQuarantine[].addOrphan(
      dag.finalizedHead.slot, signedEnvelope)
    entry.flags.incl(DagEntryFlag.MissingSidecars)
    entry.flags.excl(DagEntryFlag.MissingEnvelope)
    overseer.missingEnvelopes.excl(signedBlock.root)
    overseer.missingSidecars.incl(signedBlock.root)

  of SyncVerifierError.MissingParent:
    if peer.isSome():
      peer.get().updateScore(PeerScoreGoodValues)

    # Preserve envelope and sidecars.
    overseer.gloasEnvelopeQuarantine[].addOrphan(
      dag.finalizedHead.slot, signedEnvelope)
    if sidecars.isSome() and (len(sidecars.get()) > 0):
      overseer.gloasColumnQuarantine[].put(bid.root, sidecars.get(), false)
    entry.flags.excl(DagEntryFlag.MissingSidecars)
    entry.flags.excl(DagEntryFlag.MissingEnvelope)
    overseer.missingEnvelopes.excl(signedBlock.root)
    overseer.missingSidecars.excl(signedBlock.root)

  of SyncVerifierError.UnviableFork:
    if peer.isSome():
      peer.get().updateScore(PeerScoreGoodValues)

    entry.flags.excl(DagEntryFlag.MissingSidecars)
    entry.flags.excl(DagEntryFlag.MissingEnvelope)
    entry.flags.incl(DagEntryFlag.Unviable)
    overseer.missingEnvelopes.excl(signedBlock.root)
    overseer.missingSidecars.excl(signedBlock.root)

  of SyncVerifierError.Duplicate:
    raiseAssert("Duplicate error should be handled earlier")

proc doGloasEnvelopeVerification(
    overseer: SyncOverseerRef2,
    peer: Peer,
    entry: SyncDagEntryRef,
    signedBlock: gloas.SignedBeaconBlock | heze.SignedBeaconBlock |
                 izar.SignedBeaconBlock,
    signedEnvelope: ForkySignedExecutionPayloadEnvelope
): Future[void] {.async: (raises: [CancelledError]).} =
  let
    dag = overseer.consensusManager.dag
    bid = signedBlock.toBlockId()
    commitmentsLen =
      len(signedBlock.message.body.signed_execution_payload_bid.
        message.blob_kzg_commitments)
    sidecars =
      if overseer.shouldGetColumns(bid.slot):
        if commitmentsLen == 0:
          Opt.some(default(gloas.DataColumnSidecars))
        else:
          let sres = overseer.gloasColumnQuarantine[].popSidecars(bid.root)
          if sres.isNone():
            if overseer.clearImportedPayload(signedBlock):
              entry.restoreDownload(DagEntity.Sidecars)
              entry.restoreDownload(DagEntity.Envelopes)
              debug "Envelope and sidecars by root processor response",
                reason = "already imported", bid = shortLog(bid)
              return
            debug "Envelope and sidecars by root processor response",
              reason = SyncVerifierError.MissingSidecars, bid = shortLog(bid),
              missing_sidecars = overseer.getMissingIndicesLog(signedBlock)
            overseer.blockQuarantine[].addSidecarless(signedBlock)
            overseer.gloasEnvelopeQuarantine[].addOrphan(
              dag.finalizedHead.slot, signedEnvelope)
            entry.restoreDownload(DagEntity.Sidecars)
            entry.restoreDownload(DagEntity.Envelopes)
            entry.flags.incl(DagEntryFlag.MissingSidecars)
            overseer.missingSidecars.incl(bid.root)
            return
          sres
      else:
        Opt.none(gloas.DataColumnSidecars)
    res =
      (await overseer.blockProcessor.addPayload(
        signedBlock, signedEnvelope, sidecars,
        maybeFinalized = false)).mapErr(toSyncVerifierError)

  entry.restoreDownload(DagEntity.Sidecars)
  entry.restoreDownload(DagEntity.Envelopes)

  if res.isOk() or (res.error == SyncVerifierError.Duplicate):
    peer.updateScore(PeerScoreGoodValues)
    debug "Envelope and sidecars by root processor response",
      reason = "ok", bid = shortLog(bid)
    overseer.blockQuarantine[].remove(signedBlock)
    entry.flags.excl(DagEntryFlag.MissingSidecars)
    entry.flags.excl(DagEntryFlag.MissingEnvelope)
    overseer.missingSidecars.excl(signedBlock.root)
    overseer.missingEnvelopes.excl(signedBlock.root)
  else:
    debug "Envelope and sidecars by root processor response",
      reason = res.error, bid = shortLog(bid)
    overseer.handleEnvelopeVerificationErrors(
      Opt.some(peer), entry, res.error, signedBlock, signedEnvelope, sidecars)

proc doRootSidecarsSyncStep(
    overseer: SyncOverseerRef2,
    peer: Peer,
    peerEntry: PeerEntryRef[Peer]
): Future[bool] {.async: (raises: [CancelledError]).} =
  let
    dag = overseer.consensusManager.dag
    peerHead = peer.getHeadBlockId()
    headEntry = overseer.sdag.getRootEntry(peerHead.root).valueOr:
      debug "Peer head block has not been found",
        peer_head = shortLog(peerHead), head = shortLog(dag.head)
      return false
    bids = headEntry.getMissingSidecarsRoots()
    peerMap = peer.getColumnMapOrDefault()

  logScope:
    peer = peer
    peer_map = shortLog(peerMap)
    max_blocks_per_request = peerEntry.maxBlocksPerRequest
    max_sidecars_per_request = peerEntry.maxSidecarsPerRequest
    peer_agent = $peer.getRemoteAgent()
    peer_score = peer.getScore()
    peer_speed = peer.netKbps()

  if (len(bids) == 0) and (len(overseer.missingSidecars) == 0):
    debug "No pending sidecars available for peer"
    return true

  debug "Preparing sidecars by root for peer",
    block_ids = shortLog(bids), block_ids_count = len(bids)

  let request =
    overseer.getMissingColumnsBlocksAndRequest(peer, peerEntry, bids)

  block:
    if len(request.fork1.idents) == 0:
      debug "No pending data column sidecars available for peer",
        fork = ConsensusFork.Fulu
    else:
      (await overseer.doFuluRootSidecarsRequest(
        peer, peerEntry, request.fork1.idents,
        request.fork1.columnsCount)).isOkOr:
          for ident in request.fork1.idents:
            overseer.sdag.restoreDownload(ident.block_root, DagEntity.Sidecars)
          return error

  block:
    if len(request.fork2.idents) == 0:
      debug "No pending data column sidecars available for peer",
        fork = ConsensusFork.Gloas
    else:
      (await overseer.doGloasRootSidecarsRequest(
        peer, peerEntry, request.fork2.idents,
        request.fork2.columnsCount)).isOkOr:
          for ident in request.fork2.idents:
            overseer.sdag.restoreDownload(ident.block_root, DagEntity.Sidecars)
          return error

  if len(request.idents) == 0:
    return true

  let columnBlocks = request.columnBlocks()

  logScope:
    head = shortLog(dag.head)
    roots = shortLog(request.idents)
    roots_count = request.columnsCount()
    data_type = "columns"

  peerEntry.setWorking()

  debug "Processing blocks and sidecars by root",
    blocks = slimLog(columnBlocks)

  for signedBlock in columnBlocks:
    withBlck(signedBlock):
      when consensusFork == ConsensusFork.Fulu:
        debug "Processing single block and sidecars by root",
          blck = slimLog(signedBlock)
        let entry = overseer.sdag.getRootEntry(forkyBlck.root).valueOr:
          continue
        entry.restoreDownload(DagEntity.Sidecars)
        let res = await overseer.verifyBlock(forkyBlck, false)
        if res.isErr():
          debug "Block and sidecars by root processor response",
            reason = res.error, blck = slimLog(signedBlock),
            missing_sidecars = overseer.getMissingIndicesLog(signedBlock)
          case res.error
          of SyncVerifierError.Invalid:
            entry.flags.excl(DagEntryFlag.MissingSidecars)
            entry.flags.incl(DagEntryFlag.Unviable)
            entry.parent = nil
            overseer.blockQuarantine[].remove(forkyBlck)
            overseer.fuluColumnQuarantine[].remove(forkyBlck.root)
            overseer.missingRoots.excl(forkyBlck.root)
            overseer.missingSidecars.excl(forkyBlck.root)
            return false
          of SyncVerifierError.UnviableFork:
            entry.flags.excl(DagEntryFlag.MissingSidecars)
            entry.flags.incl(DagEntryFlag.Unviable)
            overseer.blockQuarantine[].remove(forkyBlck)
            overseer.fuluColumnQuarantine[].remove(forkyBlck.root)
            overseer.missingRoots.excl(forkyBlck.root)
            overseer.missingSidecars.excl(forkyBlck.root)
            return false
          of SyncVerifierError.MissingParent:
            peer.updateScore(PeerScoreGoodValues)
            entry.flags.excl(DagEntryFlag.MissingSidecars)
            peerEntry.pendingRoots.add(forkyBlck.message.parent_root)
            overseer.missingSidecars.excl(forkyBlck.root)
          of SyncVerifierError.Duplicate:
            # This flags means that we have sidecars.
            peer.updateScore(PeerScoreGoodValues)
            entry.flags.excl(DagEntryFlag.MissingSidecars)
            overseer.missingSidecars.excl(forkyBlck.root)
          of SyncVerifierError.MissingSidecars:
            # We still missing sidecars.
            discard
          of SyncVerifierError.InvalidSidecars,
             SyncVerifierError.MissingEnvelope:
            raiseAssert("This errors must not happen in Fulu fork")
        else:
          peer.updateScore(PeerScoreGoodValues)
          debug "Block and sidecars by root processor response",
            reason = "ok", blck = slimLog(signedBlock)
          overseer.blockQuarantine[].remove(forkyBlck)
          entry.flags.excl(DagEntryFlag.MissingSidecars)
          overseer.missingSidecars.excl(forkyBlck.root)
      elif consensusFork >= ConsensusFork.Gloas:
        let entry = overseer.sdag.getRootEntry(forkyBlck.root).valueOr:
          continue
        if DagEntryFlag.MissingEnvelope notin entry.flags:
          # For Gloas fork we do processing only in case where sidecars was
          # downloaded later than envelope.
          let envelope =
            overseer.gloasEnvelopeQuarantine[].popOrphan(forkyBlck).valueOr:
              continue
          await overseer.doGloasEnvelopeVerification(
            peer, entry, forkyBlck, envelope)
      else:
        raiseAssert "Should not be happen!"
  true

proc doRootEnvelopeSyncStep(
    overseer: SyncOverseerRef2,
    peer: Peer,
    peerEntry: PeerEntryRef[Peer]
): Future[bool] {.async: (raises: [CancelledError]).} =
  let
    dag = overseer.consensusManager.dag
    peerHead = peer.getHeadBlockId()
    headEntry = overseer.sdag.getRootEntry(peerHead.root).valueOr:
      debug "Peer head block has not been found",
        peer_head = shortLog(peerHead), head = shortLog(dag.head)
      return false
    bids = headEntry.getMissingEnvelopeRoots()

  logScope:
    peer = peer
    max_envelopes_per_request = peerEntry.maxEnvelopesPerRequest
    peer_agent = $peer.getRemoteAgent()
    peer_score = peer.getScore()
    peer_speed = peer.netKbps()

  if (len(bids) == 0) and (len(overseer.missingEnvelopes) == 0):
    debug "No pending envelopes available for peer"
    return true

  if peerEntry.envelopesUnavailable():
    debug "Peer cannot serve envelopes, not asking it"
    return true

  let request =
    overseer.getMissingEnvelopeBlocksAndRequest(peer, peerEntry, bids)

  if len(request.roots) == 0:
    debug "No pending envelopes available for peer"
    return true

  debug "Preparing envelopes by root for peer",
    roots = shortLog(request.roots), roots_count = len(request.roots)

  let records =
    withConsensusFork(request.blocks[0].kind):
      when consensusFork >= ConsensusFork.Gloas:
        let
          response =
            when consensusFork >= ConsensusFork.Izar:
              await executionPayloadEnvelopesByRootIzar(peer,
                BlockRootsList request.roots,
                maxResponseItems = len(request.roots))
            elif consensusFork >= ConsensusFork.Heze:
              await executionPayloadEnvelopesByRootHeze(peer,
                BlockRootsList request.roots,
                maxResponseItems = len(request.roots))
            else:
              await executionPayloadEnvelopesByRoot(peer,
                BlockRootsList request.roots,
                maxResponseItems = len(request.roots))
          envelopes = response.valueOr:
            debug "Envelopes by root request failed", reason = error
            for root in request.roots:
              overseer.sdag.restoreDownload(root, DagEntity.Envelopes)
            if rsrcUnavailable(error):
              # Other peers are asked instead
              peerEntry.setEnvelopesUnavailable()
              return true
            peer.updateScore(PeerScoreNoValues)
            return false

        debug "Received envelopes by root on request",
          envelopes = slimLog(envelopes.asSeq()),
          envelopes_count = len(envelopes)

        checkResponse(request.roots, envelopes.asSeq()).isOkOr:
          debug "Incorrect envelopes by root received",
            envelopes = slimLog(envelopes.asSeq()),
            envelopes_count = len(envelopes), reason = $error
          peer.updateScore(PeerScoreBadResponse)
          for root in request.roots:
            overseer.sdag.restoreDownload(root, DagEntity.Envelopes)
          return false

        if len(envelopes) == 0:
          # A payload can be withheld, in which case its envelope does not
          # exist and an honest peer has nothing to return: the peer is not
          # penalised. The download slots of the roots stay taken, so that each
          # root is requested again only after `ConcurrentDownloadTime`, not on
          # the next iteration of every peer.
          debug "Empty response received for envelopes by root request"
          return true

        if len(envelopes) < len(request.roots):
          # Number of received sidecars is less than number of requested.
          peerEntry.decreaseEnvelopesCount()
        else:
          peerEntry.increaseEnvelopesCount(consensusFork)

        toResponse(request.blocks, envelopes.asSeq())
      else:
        raiseAssert "Unsupported fork!"

  debug "Preparing envelope verification",
    records = shortLog(records), records_count = len(records)

  peerEntry.setWorking()

  for record in records:
    withBlck(record.signedBlock):
      when consensusFork < ConsensusFork.Gloas:
        discard
      elif consensusFork >= ConsensusFork.Gloas:
        let bres = await overseer.verifyBlock(forkyBlck, maybeFinalized = false)
        if bres.isOk() or (bres.error == SyncVerifierError.Duplicate):
          debug "Envelope block verification response",
            reason = "ok", bid = shortLog(forkyBlck.toBlockId())
          let entry = overseer.sdag.getRootEntry(forkyBlck.root).valueOr:
            if not(isNil(record.forkyEnvelope(consensusFork))):
              overseer.gloasEnvelopeQuarantine[].addOrphan(
                dag.finalizedHead.slot,
                record.forkyEnvelope(consensusFork)[])
            continue

          if record.forkyEnvelope(consensusFork).isNil():
            entry.flags.excl(DagEntryFlag.MissingEnvelope)
            entry.flags.excl(DagEntryFlag.MissingSidecars)
            entry.restoreDownload(DagEntity.Sidecars)
            entry.restoreDownload(DagEntity.Envelopes)
            overseer.missingSidecars.excl(forkyBlck.root)
            overseer.missingEnvelopes.excl(forkyBlck.root)
            continue

          await overseer.doGloasEnvelopeVerification(
            peer, entry, forkyBlck, record.forkyEnvelope(consensusFork)[])
        else:
          debug "Envelope block verification response",
            reason = bres.error, bid = shortLog(forkyBlck.toBlockId())
          if not(isNil(record.forkyEnvelope(consensusFork))):
            peer.updateScore(PeerScoreGoodValues)
            overseer.gloasEnvelopeQuarantine[].addOrphan(
              dag.finalizedHead.slot, record.forkyEnvelope(consensusFork)[])
          let entry = overseer.sdag.getRootEntry(forkyBlck.root).valueOr:
            continue
          entry.restoreDownload(DagEntity.Sidecars)
          entry.restoreDownload(DagEntity.Envelopes)
      else:
        raiseAssert "Unsupported fork!"
  true

proc doRangeSyncStep(
    overseer: SyncOverseerRef2,
    peer: Peer,
    peerEntry: PeerEntryRef[Peer],
    direction: SyncQueueKind
): Future[bool] {.async: (raises: [CancelledError]).} =
  let
    dag = overseer.consensusManager.dag
    checkpoint = peer.getFinalizedCheckpoint()
    request =
      overseer.tbsqueue(direction).pop(checkpoint.epoch.start_slot(), peer)

  logScope:
    peer = peer
    request = request
    head = shortLog(dag.head)
    block_buffer = shortLog(overseer.tsbuffer(direction))
    blocks_queue = shortLog(overseer.tbsqueue(direction))
    sidecars_queue = shortLog(overseer.tssqueue(direction))
    peer_checkpoint = shortLog(checkpoint)
    peer_head = shortLog(peer.getHeadBlockId())
    peer_ea_slot = getEaSlotLog(peer)
    last_seen_head = overseer.getLastSeenHeadLog()
    last_seen_finalized = overseer.getLastSeenFinalizedHeadLog()
    peer_agent = $peer.getRemoteAgent()
    peer_score = peer.getScore()
    peer_speed = peer.netKbps()
    direction = direction

  if request.isEmpty():
    debug "Empty request received from blocks queue",
      reason = request.reason
    return true

  let consensusFork = dag.cfg.consensusForkAtEpoch(
    request.data.start_slot().epoch)

  if direction.isBackward() and peerEntry.minBackBlockSlot.isSome():
    if request.data.slot <= peerEntry.minBackBlockSlot.get():
      debug "Peer has already reported that this block range is unavailable",
        min_backfill_block_slot = peerEntry.minBackBlockSlot.get()
      overseer.tbsqueue(direction).push(request)
      return true

  if consensusFork >= ConsensusFork.Gloas and peerEntry.envelopesUnavailable():
    debug "Peer cannot serve envelopes, leaving the range to other peers"
    overseer.tbsqueue(direction).push(request)
    return true

  debug "New blocks range request"

  try:
    let
      blocks =
        (await beaconBlocksByRange_v2(
          peer, request.data.slot, request.data.count, 1'u64,
          maxResponseItems = int(request.data.count))).valueOr:
            debug "Failed to get block range from peer", reason = error
            overseer.tbsqueue(direction).push(request)
            if direction.isBackward() and rsrcUnavailable(error):
              # `ResourceUnavailable` is not critical for backfilling.
              if peerEntry.minBackBlockSlot.isNone() or
                request.data.slot < peerEntry.minBackBlockSlot.get():
                peerEntry.minBackBlockSlot = Opt.some(request.data.slot)
              return true
            else:
              peer.updateScore(PeerScoreNoValues)
              return false

    debug "Received blocks range on request",
      blocks_count = len(blocks),
      blocks_map = getShortMap(request, blocks.asSeq())

    checkResponse(request.data, consensusFork, blocks.asSeq()).isOkOr:
      debug "Incorrect range of blocks received",
        blocks_count = len(blocks),
        blocks_map = getShortMap(request, blocks.asSeq()),
        reason = $error
      peer.updateScore(PeerScoreBadResponse)
      overseer.tbsqueue(direction).push(request)
      return false

    peerEntry.setWorking()

    let items =
      withConsensusFork(consensusFork):
        when consensusFork < ConsensusFork.Gloas:
          toResponse(blocks.asSeq())
        elif consensusFork >= ConsensusFork.Gloas:
          let
            response =
              when consensusFork >= ConsensusFork.Izar:
                await executionPayloadEnvelopesByRangeIzar(
                  peer, request.data.slot, request.data.count,
                  maxResponseItems = int(request.data.count))
              elif consensusFork >= ConsensusFork.Heze:
                await executionPayloadEnvelopesByRangeHeze(
                  peer, request.data.slot, request.data.count,
                  maxResponseItems = int(request.data.count))
              else:
                await executionPayloadEnvelopesByRange(
                  peer, request.data.slot, request.data.count,
                  maxResponseItems = int(request.data.count))
            payloads = response.valueOr:
              debug "Failed to get payloads range from peer", reason = error
              overseer.tbsqueue(direction).push(request)
              if rsrcUnavailable(error):
                # The range is left to peers that have its envelopes;
                # `ResourceUnavailable` is not critical for backfilling.
                peerEntry.setEnvelopesUnavailable()
                return true
              else:
                peer.updateScore(PeerScoreNoValues)
                return false

          debug "Received payloads range on request",
            payloads_count = len(payloads),
            payloads_map = getShortMap(request, payloads.asSeq()),
            payloads = slimLog(payloads.asSeq())

          checkResponse(request.data, payloads.asSeq()).isOkOr:
            debug "Incorrect range of payloads received",
              reason = $error,
              blocks_count = len(payloads),
              blocks_map = getShortMap(request, payloads.asSeq()),
              blocks = slimLog(blocks.asSeq()),
              payloads = slimLog(payloads.asSeq())
            peer.updateScore(PeerScoreBadResponse)
            overseer.tbsqueue(direction).push(request)
            return false

          combineResponse(
            request.data, blocks.asSeq(), payloads.asSeq()).valueOr:
            debug "Incorrect range of blocks/envelopes received",
              reason = error,
              blocks_count = len(blocks),
              blocks_map = getShortMap(request, blocks.asSeq()),
              blocks = slimLog(blocks.asSeq()),
              payloads_count = len(payloads),
              payloads_map = getShortMap(request, payloads.asSeq()),
              payloads = slimLog(payloads.asSeq())
            peer.updateScore(PeerScoreBadResponse)
            overseer.tbsqueue(direction).push(request)
            return false
        else:
          raiseAssert("Unsupported fork!")

    debug "Sending blocks range to processor",
      items_count = len(items),
      items_map = getShortMap(request, items)

    let resp =
      await overseer.tbsqueue(direction).push(
        request, items, maybeFinalized = true)

    debug "Blocks queue response",
      code = resp.code, count = resp.count, blck = shortLog(resp.blck),
      blocks_count = len(items),
      blocks_map = getShortMap(request, items),
      block_buffer = shortLog(overseer.tsbuffer(direction)),
      blocks_queue = shortLog(overseer.tbsqueue(direction)),
      sidecars_queue = shortLog(overseer.tssqueue(direction))

    if resp.count > 0:
      peer.updateScore(PeerScoreGoodValues)
      true
    elif resp.count == 0:
      peer.updateScore(PeerScoreGoodValues)
      true
    else:
      let rewindPoint = overseer.tbsqueue(direction).inpSlot

      logScope:
        code = resp.code
        count = resp.count
        rewind_point = rewindPoint
        blck = shortLog(resp.blck)

      let before = shortLog(overseer.tsbuffer(direction))
      # TODO (cheatfate): templates does not support `var` arguments.
      case direction
      of SyncQueueKind.Forward:
        overseer.fblockBuffer.invalidate(rewindPoint)
      of SyncQueueKind.Backward:
        overseer.bblockBuffer.invalidate(rewindPoint)
      debug "Blocks queue rewind detected, invalidating block buffer",
        block_buffer_before = before
      true

  except CancelledError as exc:
    overseer.tbsqueue(direction).push(request)
    raise exc

proc peekBackfillRange(
    overseer: SyncOverseerRef2,
    srange: SyncRange
): seq[SyncResponseItem] =
  var
    res: seq[SyncResponseItem]
    bids = newSeq[BlockId](int(srange.count))

  let
    dag = overseer.consensusManager.dag
    endIndex = int(srange.count) - 1
    startIndex =
      dag.getBlockRange(srange.slot, bids.toOpenArray(0, endIndex))

  for i in startIndex .. endIndex:
    withConsensusFork(dag.cfg.consensusForkAtEpoch(bids[i].slot.epoch())):
      when consensusFork >= ConsensusFork.Fulu:
        let signedBlock = dag.getForkedBlock(bids[i]).valueOr:
          continue
        res.add(SyncResponseItem.init(newClone signedBlock.asSigned(), nil))
      else:
        raiseAssert "Unsupported fork"
  res

proc peekRange(
    overseer: SyncOverseerRef2,
    direction: SyncQueueKind,
    srange: SyncRange
): seq[SyncResponseItem] =
  if direction == SyncQueueKind.Forward:
    return overseer.tsbuffer(direction).peekRange(srange)
  if overseer.eraBid.isNone():
    return overseer.tsbuffer(direction).peekRange(srange)
  let notEraSlot = overseer.eraBorderSlot().get()
  if srange > notEraSlot:
    return overseer.tsbuffer(direction).peekRange(srange)
  if srange < notEraSlot:
    return overseer.peekBackfillRange(srange)
  let
    (eraRange, netRange) = srange.split(notEraSlot)
    eraBlocks = overseer.peekBackfillRange(eraRange)
    netBlocks = overseer.tsbuffer(direction).peekRange(netRange)
  eraBlocks & netBlocks

proc checkPeerColumnSidecars(
    overseer: SyncOverseerRef2,
    peer: Peer,
    items: var seq[SyncResponseItem],
    request: SyncRequest[Peer],
    direction: SyncQueueKind
): Result[PeerColumnData, bool] =
  let
    dag = overseer.consensusManager.dag
    custodyMap = overseer.validatorCustody.getMap()
    peerMap = peer.getColumnMapOrDefault()
    checkpoint = peer.getFinalizedCheckpoint()
    intersectMap = custodyMap and peerMap

  logScope:
    peer = peer
    request = request
    head = shortLog(dag.head)
    block_buffer = shortLog(overseer.tsbuffer(direction))
    blocks_queue = shortLog(overseer.tbsqueue(direction))
    sidecars_queue = shortLog(overseer.tssqueue(direction))
    fulu_column_quarantine = shortLog(overseer.fuluColumnQuarantine[])
    gloas_column_quarantine = shortLog(overseer.gloasColumnQuarantine[])
    peer_checkpoint = shortLog(checkpoint)
    peer_head = shortLog(peer.getHeadBlockId())
    peer_ea_slot = getEaSlotLog(peer)
    peer_agent = $peer.getRemoteAgent()
    peer_score = peer.getScore()
    peer_speed = peer.netKbps()
    direction = direction

  # Here we perform check if remote peer has compatible columns or not.
  if len(intersectMap) == 0:
    debug "Peer does not have compatible columns",
      custody_map = shortLog(custodyMap),
      peer_map = shortLog(peerMap)
    if not(direction.isBackward()):
      # Backfilling is optional, so we not penalize peers which does not
      # have compatible sidecars.
      peer.updateScore(PeerScoreNoValues)
    return err(true)

  let (columnsNeeded, columnsHave) =
    if len(items) > 0:
      # Here we perform check if remote peer can provide columns that we
      # do not have already.
      var
        res1 = false
        res2 = false
      for item in items:
        let
          missingMap =
            withBlck(item.signedBlock[]):
              when consensusFork == ConsensusFork.Fulu:
                if len(forkyBlck.message.body.blob_kzg_commitments) == 0:
                  ColumnMap()
                else:
                  overseer.fuluColumnQuarantine[].getMissingColumnsMap(
                    forkyBlck.root)
              elif consensusFork >= ConsensusFork.Gloas:
                if len(forkyBlck.message.body.signed_execution_payload_bid.
                       message.blob_kzg_commitments) == 0:
                  ColumnMap()
                else:
                  overseer.gloasColumnQuarantine[].getMissingColumnsMap(
                    forkyBlck.root)
              else:
                raiseAssert "Unsupported fork!"

        if not(missingMap.empty()):
          # We have missing columns.
          res1 = true
          let newOnlyMap = missingMap and intersectMap
          if not(newOnlyMap.empty()):
            # Peer has something that we don't have.
            res2 = true
            break
      (res1, res2)
    else:
      # If there are no matching blocks, we will load all columns,
      # so we can be sure that the block range is actually empty.
      (true, true)

  let (missingCount, missingLog) = overseer.getMissingColumnsLog(items)

  debug "Peer columns compatibility",
     custody_map = shortLog(custodyMap),
     peer_map = shortLog(peerMap),
     intersect_map = shortLog(intersectMap),
     missing_count = missingCount,
     missing_log = missingLog

  if (len(items) > 0) and (columnsNeeded and not(columnsHave)):
    debug "Peer has compatible columns that we already have",
      custody_map = shortLog(custodyMap),
      peer_map = shortLog(peerMap),
      intersect_map = shortLog(intersectMap),
      missing_count = missingCount,
      missing_log = missingLog
    return err(true)

  ok(
    PeerColumnData(
      intersectMap: intersectMap,
      missingCount: missingCount,
      missingLog: missingLog))

proc doRewindBlocksQueue(
    overseer: SyncOverseerRef2,
    peer: Peer,
    request: SyncRequest[Peer],
    direction: SyncQueueKind,
): Future[void] {.async: (raises: [CancelledError]).} =
  logScope:
    peer = peer
    request = request
    direction = direction

  let
    rewindPoint =
      case direction
      of SyncQueueKind.Forward:
        request.data.start_slot()
      of SyncQueueKind.Backward:
        request.data.last_slot()
    beforeBuffer = shortLog(overseer.tsbuffer(direction))
    beforeBQueue = shortLog(overseer.tbsqueue(direction))
    beforeSQueue = shortLog(overseer.tssqueue(direction))

  case direction
  of SyncQueueKind.Forward:
    if overseer.tbsqueue(direction).inpSlot > rewindPoint:
      if request.data in overseer.fblockBuffer:
        overseer.fblockBuffer.invalidate(rewindPoint)
      else:
        overseer.fblockBuffer.reset()
      await overseer.tbsqueue(direction).resetWait(rewindPoint)
  of SyncQueueKind.Backward:
    if overseer.tbsqueue(direction).inpSlot < rewindPoint:
      if request.data in overseer.bblockBuffer:
        overseer.bblockBuffer.invalidate(rewindPoint)
      else:
        overseer.bblockBuffer.reset()
      await overseer.tbsqueue(direction).resetWait(rewindPoint)

  debug "Rewinding blocks queue, because some items are missing",
    rewind_point = rewindPoint,
    before_block_buffer = beforeBuffer,
    before_blocks_queue = beforeBQueue,
    before_sidecars_queue = beforeSQueue,
    block_buffer = shortLog(overseer.tsbuffer(direction)),
    blocks_queue = shortLog(overseer.tbsqueue(direction)),
    sidecars_queue = shortLog(overseer.tssqueue(direction))

proc doFuluRangeSidecarsRequest(
    overseer: SyncOverseerRef2,
    peer: Peer,
    peerEntry: PeerEntryRef[Peer],
    request: SyncRequest[Peer],
    pdata: PeerColumnData,
    items: seq[SyncResponseItem],
    direction: SyncQueueKind
): Future[Result[void, bool]] {.async: (raises: [CancelledError]).} =
  let
    dag = overseer.consensusManager.dag
    peerMap = peer.getColumnMapOrDefault()
    checkpoint = peer.getFinalizedCheckpoint()

  logScope:
    peer = peer
    request = request
    head = shortLog(dag.head)
    block_buffer = shortLog(overseer.tsbuffer(direction))
    blocks_queue = shortLog(overseer.tbsqueue(direction))
    sidecars_queue = shortLog(overseer.tssqueue(direction))
    column_quarantine = shortLog(overseer.fuluColumnQuarantine[])
    peer_map = shortLog(peerMap)
    peer_checkpoint = shortLog(checkpoint)
    peer_head = shortLog(peer.getHeadBlockId())
    peer_ea_slot = getEaSlotLog(peer)
    peer_agent = $peer.getRemoteAgent()
    peer_score = peer.getScore()
    peer_speed = peer.netKbps()
    direction = direction

  let
    data =
      (await dataColumnSidecarsByRange(
        peer, request.data.slot, request.data.count,
        List[ColumnIndex, NUMBER_OF_COLUMNS](
          pdata.intersectMap.items().toSeq()),
        maxResponseItems =
          int(request.data.count) * len(pdata.intersectMap))).valueOr:
        debug "Failed to get data column sidecars range from peer",
          reason = $error
        overseer.tssqueue(direction).push(request)
        if direction.isBackward() and rsrcUnavailable(error):
          # `ResourceUnavailable` is not critical for backfilling.
          if peerEntry.minBackCarSlot.isNone() or
            request.data.slot < peerEntry.minBackCarSlot.get():
            peerEntry.minBackCarSlot = Opt.some(request.data.slot)
          return err(true)
        else:
          peer.updateScore(PeerScoreNoValues)
          return err(false)

  debug "Received data columns sidecars range from peer",
    columns_map = getShortMap(request, pdata.intersectMap, data.toSeq()),
    map = shortLog(pdata.intersectMap),
    columns = slimLog(data.asSeq()),
    missing_log = pdata.missingLog

  var
    grouped =
      groupSidecars(
        dag.cfg, request.data, pdata.intersectMap, data.asSeq()).valueOr:
        peer.updateScore(PeerScoreBadResponse)
        debug "Received invalid data column sidecars range",
          reason = $error, columns_count = len(data),
          map = shortLog(pdata.intersectMap),
          columns = slimLog(data.asSeq())
        overseer.tssqueue(direction).push(request)
        return err(false)

  defer:
    # Preemptively cleanup sidecar records list on exit
    for mitem in grouped.mitems():
      mitem.sidecar = nil
    grouped.reset()

  validateBlocks(request.data, items, grouped).isOkOr:
    peer.updateScore(PeerScoreMissingValues)
    debug "Received non-complete data column sidecars range",
      reason = $error, columns_count = len(data),
      map = shortLog(pdata.intersectMap),
      blocks = shortLog(items),
      columns = shortLog(grouped)
    overseer.tssqueue(direction).push(request)

    if error == MissingErrorKind.Sidecars:
      return err(false)

    # We either missed a few blocks, and got a number of sidecars
    # that prove it, so we need to rewind blocks queue back.
    await overseer.doRewindBlocksQueue(peer, request, direction)

    peer.updateScore(PeerScoreGoodValues)
    return err(true)

  for record in grouped:
    overseer.fuluColumnQuarantine[].put(
      record.block_root, record.sidecar, false)

  peer.updateScore(PeerScoreGoodValues)
  ok()

proc doGloasRangeSidecarsRequest(
    overseer: SyncOverseerRef2,
    peer: Peer,
    peerEntry: PeerEntryRef[Peer],
    request: SyncRequest[Peer],
    pdata: PeerColumnData,
    items: seq[SyncResponseItem],
    direction: SyncQueueKind
): Future[Result[void, bool]] {.async: (raises: [CancelledError]).} =
  let
    dag = overseer.consensusManager.dag
    peerMap = peer.getColumnMapOrDefault()
    checkpoint = peer.getFinalizedCheckpoint()

  logScope:
    peer = peer
    request = request
    head = shortLog(dag.head)
    block_buffer = shortLog(overseer.tsbuffer(direction))
    blocks_queue = shortLog(overseer.tbsqueue(direction))
    sidecars_queue = shortLog(overseer.tssqueue(direction))
    column_quarantine = shortLog(overseer.gloasColumnQuarantine[])
    peer_map = shortLog(peerMap)
    peer_checkpoint = shortLog(checkpoint)
    peer_head = shortLog(peer.getHeadBlockId())
    peer_ea_slot = getEaSlotLog(peer)
    peer_agent = $peer.getRemoteAgent()
    peer_score = peer.getScore()
    peer_speed = peer.netKbps()
    direction = direction

  let
    maxResponseItems = int(request.data.count) * len(pdata.intersectMap)
    data =
      (await dataColumnSidecarsByRangeGloas(
        peer, request.data.slot, request.data.count,
        List[ColumnIndex, NUMBER_OF_COLUMNS](
          pdata.intersectMap.items().toSeq()), maxResponseItems)).valueOr:
        debug "Failed to get data column sidecars range from peer",
          reason = $error
        overseer.tssqueue(direction).push(request)
        if direction.isBackward() and rsrcUnavailable(error):
          # `ResourceUnavailable` is not critical for backfilling.
          if peerEntry.minBackCarSlot.isNone() or
            request.data.slot < peerEntry.minBackCarSlot.get():
            peerEntry.minBackCarSlot = Opt.some(request.data.slot)
          return err(true)
        else:
          peer.updateScore(PeerScoreNoValues)
          return err(false)

  debug "Received data columns sidecars range from peer",
    columns_map = getShortMap(request, pdata.intersectMap, data.toSeq()),
    items_map = getShortMap(request, items),
    map = shortLog(pdata.intersectMap),
    columns = slimLog(data.asSeq()),
    missing_log = pdata.missingLog

  var
    grouped =
      groupSidecars(request.data, pdata.intersectMap, data.asSeq()).valueOr:
        peer.updateScore(PeerScoreBadResponse)
        debug "Received invalid data column sidecars range",
          reason = $error, columns_count = len(data),
          map = shortLog(pdata.intersectMap),
          columns = slimLog(data.asSeq())
        overseer.tssqueue(direction).push(request)
        return err(false)

  defer:
    # Preemptively cleanup sidecar records list on exit
    for mitem in grouped.mitems():
      mitem.sidecar = nil
    grouped.reset()

  validateBlocks(request.data, items, grouped).isOkOr:
    peer.updateScore(PeerScoreMissingValues)
    debug "Received non-complete data column sidecars range",
      reason = $error, columns_count = len(data),
      map = shortLog(pdata.intersectMap),
      blocks = shortLog(items),
      columns = shortLog(grouped)
    overseer.tssqueue(direction).push(request)

    if error == MissingErrorKind.Sidecars:
      return err(false)

    for record in grouped:
      overseer.gloasColumnQuarantine[].put(
        record.block_root, record.sidecar, false)

    # We either missed a few blocks or envelopes, and got a number of sidecars
    # that prove it, so we need to rewind blocks queue back.
    await overseer.doRewindBlocksQueue(peer, request, direction)

    peer.updateScore(PeerScoreGoodValues)
    return err(true)

  for record in grouped:
    overseer.gloasColumnQuarantine[].put(
      record.block_root, record.sidecar, false)

  peer.updateScore(PeerScoreGoodValues)
  ok()

proc doCheckBlocksAndSidecarsRace(
    overseer: SyncOverseerRef2,
    direction: SyncQueueKind,
    srange: SyncRange
): bool =
  # This procedure returns `true` if sidecars range `srange` is after last
  # block processed by blocks queue. In this case there no way for sidecars
  # to obtain corresponding blocks for processing.
  case direction
  of SyncQueueKind.Forward:
    if srange.start_slot() >= overseer.tbsqueue(direction).inpSlot:
      return true
  of SyncQueueKind.Backward:
    if srange.last_slot() <= overseer.tbsqueue(direction).inpSlot:
      return true
  false

proc doRangeSidecarsStep(
    overseer: SyncOverseerRef2,
    peer: Peer,
    peerEntry: PeerEntryRef[Peer],
    direction: SyncQueueKind
): Future[bool] {.async: (raises: [CancelledError]).} =
  let
    dag = overseer.consensusManager.dag
    checkpoint = peer.getFinalizedCheckpoint()
    peerMap = peer.getColumnMapOrDefault()

  block:
    let
      blockSlot = overseer.tbsqueue(direction).inpSlot
      blockRange =
        SyncRange.init(blockSlot, uint64(overseer.blocksChunkSize))

    logScope:
      peer = peer
      block_slot = blockSlot
      block_range = $blockRange
      head = shortLog(dag.head)
      block_buffer = shortLog(overseer.tsbuffer(direction))
      blocks_queue = shortLog(overseer.tbsqueue(direction))
      sidecars_queue = shortLog(overseer.tssqueue(direction))
      peer_map = shortLog(peerMap)
      peer_checkpoint = shortLog(checkpoint)
      peer_head = shortLog(peer.getHeadBlockId())
      direction = direction

    let notInRange =
      case direction
      of SyncQueueKind.Forward:
        blockRange.last_slot < overseer.tssqueue(direction).startSlot
      of SyncQueueKind.Backward:
        blockRange.last_slot < overseer.tssqueue(direction).finalSlot
    if notInRange:
      debug "Sidecars queue is not in range, skipping step"
      return true

  let request =
    overseer.tssqueue(direction).pop(checkpoint.epoch.start_slot(), peer)

  logScope:
    request = request
    head = shortLog(dag.head)
    block_buffer = shortLog(overseer.tsbuffer(direction))
    blocks_queue = shortLog(overseer.tbsqueue(direction))
    sidecars_queue = shortLog(overseer.tssqueue(direction))
    fulu_column_quarantine = shortLog(overseer.fuluColumnQuarantine[])
    gloas_column_quarantine = shortLog(overseer.gloasColumnQuarantine[])
    peer_map = shortLog(peerMap)
    peer_checkpoint = shortLog(checkpoint)
    peer_head = shortLog(peer.getHeadBlockId())
    peer_ea_slot = getEaSlotLog(peer)
    peer_agent = $peer.getRemoteAgent()
    peer_score = peer.getScore()
    peer_speed = peer.netKbps()
    direction = direction

  if request.isEmpty():
    debug "Empty request received from sidecars queue",
      reason = request.reason
    return true

  if overseer.doCheckBlocksAndSidecarsRace(direction, request.data):
    debug "Blocks queue is running late"
    overseer.tssqueue(direction).push(request)
    if overseer.tsbuffer(direction).almostFull():
      # If block buffer full of blocks and requested range is not inside -
      # we should reset, so blocks queue could catch up.
      if request.data notin overseer.tsbuffer(direction):
        # TODO (cheatfate): templates does not support `var` arguments.
        case direction
        of SyncQueueKind.Forward:
          overseer.fblockBuffer.reset()
        of SyncQueueKind.Backward:
          overseer.bblockBuffer.reset()
    return true

  if direction.isBackward() and peerEntry.minBackCarSlot.isSome():
    if request.data.slot <= peerEntry.minBackCarSlot.get():
      debug "Peer has already reported that this sidecar range is unavailable",
        min_backfill_sidecar_slot = peerEntry.minBackCarSlot.get()
      overseer.tssqueue(direction).push(request)
      return true

  debug "New sidecars range request"

  if not(peer.checkDataAvailable(direction, request.data)):
    debug "Request cannot be satisfied by the peer",
      peer_ea_slot = peer.getEarliestAvailableSlot().get()
    overseer.tssqueue(direction).push(request)
    if not(direction.isBackward()):
      # Backfilling is optional, so we not penalize peers which does not have
      # enough sidecars.
      peer.updateScore(PeerScoreNoValues)
    return true

  let fork = dag.cfg.consensusForkAtEpoch(
    request.data.start_slot().epoch)

  var items = overseer.peekRange(direction, request.data)

  let response =
    try:
      withConsensusFork(fork):
        when consensusFork < ConsensusFork.Fulu:
          discard
        elif consensusFork == ConsensusFork.Fulu:
          let pdata =
            overseer.checkPeerColumnSidecars(
              peer, items, request, direction).valueOr:
              for mitem in items.mitems():
                mitem = default(SyncResponseItem)
              overseer.tssqueue(direction).push(request)
              return error

          (await overseer.doFuluRangeSidecarsRequest(
            peer, peerEntry, request, pdata, items, direction)).isOkOr:
            return error

          peerEntry.setWorking()

        elif consensusFork >= ConsensusFork.Gloas:
          let pdata =
            overseer.checkPeerColumnSidecars(
              peer, items, request, direction).valueOr:
              for mitem in items.mitems():
                mitem = default(SyncResponseItem)
              overseer.tssqueue(direction).push(request)
              return error

          (await overseer.doGloasRangeSidecarsRequest(
            peer, peerEntry, request, pdata, items, direction)).isOkOr:
            return error

          peerEntry.setWorking()

        else:
          raiseAssert("Unsupported fork!")

      debug "Sending sidecars range to processor",
        peer_map = shortLog(peerMap),
        blocks_count = len(items),
        blocks_map = getShortMap(request, items)

      (await overseer.tssqueue(direction).push(
        request, items, maybeFinalized = true))
    except CancelledError as exc:
      overseer.tssqueue(direction).push(request)
      raise exc

  debug "Sidecars queue response",
    code = response.code, count = response.count,
    bid = shortLog(response.blck),
    blocks_count = len(items),
    blocks_map = getShortMap(request, items)

  if response.code == SyncProcessError.MissingSidecars:
    let
      blck = getBlock(items, response.blck.get().root, response.blck.get().slot)
    doAssert(not(isNil(blck)), "Should not be nil")
    debug "Sidecars range still missing items",
      blck = slimLog(blck[]),
      missing_sidecars = overseer.getMissingIndicesLog(blck)

  # In case we not advance - we should cleanup column quarantines on
  # fatal errors.
  if response.count > 0:
    peer.updateScore(PeerScoreGoodValues)

    # TODO (cheatfate): templates does not support `var` arguments.
    case direction
    of SyncQueueKind.Forward:
      let advanceSlot =
        min(overseer.tbsqueue(direction).inpSlot,
          overseer.tssqueue(direction).inpSlot)
      debug "Pruning sync data structures",
        advance_slot = advanceSlot, prune_epoch = advanceSlot.epoch()
      overseer.fblockBuffer.advance(advanceSlot)
    of SyncQueueKind.Backward:
      let advanceSlot =
        max(overseer.tbsqueue(direction).inpSlot,
          overseer.tssqueue(direction).inpSlot)
      debug "Pruning sync data structures",
        advance_slot = advanceSlot, prune_epoch = advanceSlot.epoch()
      overseer.bblockBuffer.advance(advanceSlot)
    true
  elif response.count == 0:
    peer.updateScore(PeerScoreGoodValues)
    true
  else:
    if response.code in [SyncProcessError.Invalid,
                         SyncProcessError.UnviableFork,
                         SyncProcessError.NoRelevant]:
      for item in items:
        withConsensusFork(fork):
          when consensusFork == ConsensusFork.Fulu:
            overseer.fuluColumnQuarantine[].remove(item.signedBlock[].root)
          elif consensusFork >= ConsensusFork.Gloas:
            overseer.gloasColumnQuarantine[].remove(item.signedBlock[].root)
          else:
            raiseAssert("Unsupported fork!")

    let rewindPoint = overseer.tssqueue(direction).inpSlot

    logScope:
      rewind_point = rewindPoint
      bid = shortLog(response.blck)

    let before = shortLog(overseer.tsbuffer(direction))
    # TODO (cheatfate): templates does not support `var` arguments.
    case direction
    of SyncQueueKind.Forward:
      overseer.fblockBuffer.invalidate(rewindPoint)
    of SyncQueueKind.Backward:
      overseer.bblockBuffer.invalidate(rewindPoint)
    debug "Blocks queue rewind detected, invalidating block buffer",
      block_buffer_before = before

    case direction
    of SyncQueueKind.Forward:
      if rewindPoint < overseer.tbsqueue(direction).startSlot:
        debug "Sidecars queue is not in range yet, no syncing needed"
        return false

      if rewindPoint >= overseer.tbsqueue(direction).inpSlot:
        debug "Blocks queue is far behind, no syncing needed"
        return false

      debug "Sidecars queue got rewind, syncing blocks queue"
      await overseer.tbsqueue(direction).resetWait(rewindPoint)
      debug "Sync queues are in sync"

    of SyncQueueKind.Backward:
      if rewindPoint > overseer.tbsqueue(direction).startSlot:
        debug "Sidecars queue is not in range yet, no syncing needed"
        return false

      if rewindPoint <= overseer.tbsqueue(direction).inpSlot:
        debug "Blocks queue is far behind, no syncing needed"
        return false

      debug "Sidecars queue got rewind, syncing blocks queue"
      await overseer.tbsqueue(direction).resetWait(rewindPoint)
      debug "Sync queues are in sync"

    false

func getLastSeenFinalizedEpoch(
    overseer: SyncOverseerRef2,
): Epoch =
  if overseer.lastSeenCheckpoint.isNone():
    return GENESIS_EPOCH
  overseer.lastSeenCheckpoint.get().epoch

func getLastSeenHeadSlot(
    overseer: SyncOverseerRef2
): Slot =
  if overseer.lastSeenHead.isNone():
    return GENESIS_SLOT
  overseer.lastSeenHead.get().slot

proc startPeer(
    overseer: SyncOverseerRef2,
    peer: Peer
): Future[void] {.async: (raises: []).} =
  let dag = overseer.consensusManager.dag

  logScope:
    peer = peer
    peer_agent = $peer.getRemoteAgent()
    peer_score = peer.getScore()
    peer_speed = peer.netKbps()
    peer_head = shortLog(peer.getHeadBlockId())
    peer_checkpoint = shortLog(peer.getFinalizedCheckpoint())

  try:
    debug "Peer loop established"

    while true:
      let
        peerEntry = overseer.sdag.getPeerEntry(peer.getKey).valueOr:
          break
        loopTime = Moment.now()

      peerEntry.clearWorking()

      if not(await overseer.doPeerUpdateStatus(peer, peerEntry)):
        break
      if not(overseer.pool.checkPeerScore(peer)):
        break

      if not(await overseer.doPeerUpdateMetadata(peer, peerEntry)):
        break
      if not(overseer.pool.checkPeerScore(peer)):
        break

      if overseer.finalizedDistance().get() < RootSyncEpochsActivationCount or
          overseer.forwardSyncDone():
        if not(await overseer.doRootSyncStep(peer, peerEntry)):
          break
        if not(overseer.pool.checkPeerScore(peer)):
          break

        if not(await overseer.doRootSidecarsSyncStep(peer, peerEntry)):
          break
        if not(overseer.pool.checkPeerScore(peer)):
          break

        if not(await overseer.doRootEnvelopeSyncStep(peer, peerEntry)):
          break
        if not(overseer.pool.checkPeerScore(peer)):
          break

      let checkpoint = dag.headState.finalized_checkpoint

      # A peer whose head is not ahead has no block to sync forward to, even
      # when its finalized checkpoint is: the first finalization of a network
      # goes from epoch 0 to 2, and a peer can report it at the start of the
      # epoch, a block before this node gets there.
      if overseer.finalizedDistance().get() > 1'u64 and
          overseer.syncDistance(peer) > 0'u64 and
          not overseer.forwardSyncDone():
        # TODO (cheatfate): we should check for WSP.
        debug "Peer current forward state",
          local_checkpoint = shortLog(checkpoint),
          peer_finalized_distance = overseer.finalizedDistance(peer),
          finalized_distance = overseer.finalizedDistance().get(),
          forward_block_buffer = shortLog(overseer.fblockBuffer)

        if not(overseer.fblockBuffer.almostFull()):
          if not(
            await overseer.doRangeSyncStep(
              peer, peerEntry, SyncQueueKind.Forward)):
            break
          if not(overseer.pool.checkPeerScore(peer)):
            break

        if not(
          await overseer.doRangeSidecarsStep(
            peer, peerEntry, SyncQueueKind.Forward)):
          break
        if not(overseer.pool.checkPeerScore(peer)):
          break

      if dag.needsBackfill():
        debug "Peer current backfill state",
          needs_backfill = dag.needsBackfill(),
          backfill_slot = dag.backfill.slot,
          backfill_distance = overseer.backfillDistance(),
          backward_block_buffer = shortLog(overseer.bblockBuffer)
        if overseer.wallSyncDistance() <= SyncDeviationSlotsCount:
          if not(overseer.bblockBuffer.almostFull()):
            if not(
              await overseer.doRangeSyncStep(
                peer, peerEntry, SyncQueueKind.Backward)):
              break
            if not(overseer.pool.checkPeerScore(peer)):
              break

      if dag.needsBackfill() or overseer.bsqueue.running():
        if overseer.wallSyncDistance() <= SyncDeviationSlotsCount:
          if not(
            await overseer.doRangeSidecarsStep(
              peer, peerEntry, SyncQueueKind.Backward)):
            break
          if not(overseer.pool.checkPeerScore(peer)):
            break

      if not(await overseer.doPeerPause(peer, peerEntry, loopTime)):
        break

  except CancelledError:
    discard

  let reason =
    if not(overseer.pool.checkPeerScore(peer)):
      PeerScoreLow
    else:
      CommunicationTimeout

  var entry: PeerEntryRef[Peer]
  if overseer.sdag.peers.pop(peer.getKey(), entry):
    overseer.pool.release(peer)

  try:
    await peer.disconnect(reason)
  except CancelledError:
    discard

  debug "Peer loop stopped", reason = reason

proc speed(
    startslot, lastslot: Slot,
    starttime, lasttime: chronos.Moment
): float {.inline.} =
  ## Returns number of slots per second.
  if (lastslot <= startslot) or (lasttime <= starttime):
    0.0 # replays for example
  else:
    float(lastslot - startslot) / toFloatSeconds(lasttime - starttime)

type
  SyncPerformance = object
    average: float
    count: int
    done: float
    timeLeft: chronos.Duration

func init(t: typedesc[SyncPerformance]): SyncPerformance =
  SyncPerformance()

func update(
    performance: var SyncPerformance,
    slota, slotb: Slot,
    timea, timeb: chronos.Moment,
    total: uint64,
    remains: uint64
) =
  let
    forwardSlotsPerSec = speed(slota, slotb, timea, timeb)
    remainsFloat = float(remains)
    totalFloat = float(total)
  inc(performance.count)
  performance.average =
    performance.average +
      (forwardSlotsPerSec - performance.average) / float(performance.count)
  performance.done =
    if totalFloat == 0.0:
      0.0
    else:
      (totalFloat - remainsFloat) / totalFloat
  performance.timeLeft =
    if performance.average >= 0.001:
      Duration.fromFloatSeconds(remainsFloat / performance.average)
    else:
      InfiniteDuration

func formatString(performance: SyncPerformance): string =
  performance.timeLeft.toTimeLeftString() & " (" &
    (performance.done * 100.0).formatBiggestFloat(ffDecimal, 2) & "%) " &
    performance.average.formatBiggestFloat(ffDecimal, 4) & "slots/s"

proc timeMonitoringLoop(
    overseer: SyncOverseerRef2
): Future[void] {.async: (raises: []).} =
  let
    dag = overseer.consensusManager.dag
    bootForwardSlot = dag.head.slot
    bootBackwardSlot = dag.backfill.slot

  func forwardRemains(slot: Slot): uint64 =
    let
      checkpoint = overseer.lastSeenCheckpoint.valueOr:
        return 0'u64
      checkpointSlot = checkpoint.epoch.start_slot()
    if slot >= checkpointSlot:
      return 0'u64
    checkpointSlot - slot

  func backwardRemains(slot: Slot): uint64 =
    if overseer.eraBid.isSome():
      if dag.backfill.parent_root == overseer.eraBid.get().root:
        return 0'u64
      let destSlot = overseer.eraBorderSlot.get()
      if slot < destSlot:
        return 0'u64
      slot - destSlot
    else:
      if slot < dag.horizon():
        return 0'u64
      slot - dag.horizon()

  template forwardRemains(): uint64 = forwardRemains(dag.head.slot)
  template forwardTotal(): uint64 = forwardRemains(bootForwardSlot)
  template backwardRemains(): uint64 = backwardRemains(dag.backfill.slot)
  template backwardTotal(): uint64 = backwardRemains(bootBackwardSlot)

  try:
    debug "Time/performance monitoring established"

    var
      forwardPerf = SyncPerformance.init()
      backwardPerf = SyncPerformance.init()

    while true:
      let
        startTime = Moment.now()
        startForwardSlot = dag.head.slot
        startBackwardSlot = dag.backfill.slot

      await sleepAsync(5.seconds)

      let
        lastTime = Moment.now()
        lastForwardSlot = dag.head.slot
        lastBackwardSlot = dag.backfill.slot

      if overseer.fqueue.running() or overseer.fsqueue.running():
        forwardPerf.update(
          startForwardSlot, lastForwardSlot, startTime, lastTime,
          forwardTotal(), forwardRemains())
      if overseer.bqueue.running() or overseer.bsqueue.running():
        # Reverse order of slots here for a reason.
        backwardPerf.update(
          lastBackwardSlot, startBackwardSlot, startTime, lastTime,
          backwardTotal(), backwardRemains())

      let
        finalizedDistance =
          if overseer.finalizedDistance().isNone():
            "[n/a]"
          else:
            $overseer.finalizedDistance().get()
        backfillDistance = $overseer.backfillDistance()
        lastSeenSyncDagPath =
          if overseer.lastSeenHead.isNone():
            "[none]"
          else:
            overseer.sdag.getShortRootMap(overseer.lastSeenHead.get().root)
        dist = overseer.getColumnsDistribution()
        stabilityDistance =
          block:
            let res =
              overseer.validatorCustody.getStabilityDistance(
                overseer.beaconClock.currentSlot())
            if res.isNone():
              "not available"
            else:
              $res.get()
        eraBid =
          if overseer.eraBid.isSome():
            shortLog(overseer.eraBid.get())
          else:
            "not available"

      overseer.statusMessages[0] =
        if overseer.finalizedDistance.isNone():
          "[initializing]"
        else:
          # We use here `1` instead of `0` to avoid noise which happen when
          # other clients finalize earlier or before we do.
          if overseer.finalizedDistance().get() > 1'u64:
            forwardPerf.formatString()
          else:
            "[finished]"
      overseer.statusMessages[1] =
        if not(dag.needsBackfill()):
          "[finished]"
        else:
          if overseer.backfillDistance() > 0'u64:
            if overseer.bqueue.running():
              if overseer.wallSyncDistance() <= SyncDeviationSlotsCount:
                backwardPerf.formatString()
              else:
                "[paused]"
            else:
              "[waiting]"
          else:
            "[finished]"

      debug "Overseer debug statistics",
        wall_slot = overseer.beaconClock.currentSlot(),
        head = shortLog(dag.head),
        tail = shortLog(dag.tail),
        era_bid = eraBid,
        backfill_slot = dag.backfill.slot,
        backfill_parent_root = shortLog(dag.backfill.parent_root),
        finalized = shortLog(dag.headState.finalized_checkpoint),
        last_seen_head = overseer.getLastSeenHeadLog(),
        last_seen_finalized = overseer.getLastSeenFinalizedHeadLog(),
        finalized_distance = finalizedDistance,
        backfill_distance = backfillDistance,
        column_horizon = overseer.getColumnsHorizon().start_slot(),
        sdag_peer_entries_count = len(overseer.sdag.peers),
        sdag_roots_count = len(overseer.sdag.roots),
        sdag_slots_count = len(overseer.sdag.slots),
        forward_sync_status = overseer.statusMessages[0],
        backward_sync_status = overseer.statusMessages[1],
        forward_block_buffer = shortLog(overseer.fblockBuffer),
        backward_block_buffer = shortLog(overseer.bblockBuffer),
        forward_blocks_queue = shortLog(overseer.fqueue),
        forward_sidecars_queue = shortLog(overseer.fsqueue),
        backfill_blocks_queue = shortLog(overseer.bqueue),
        backfill_sidecars_queue = shortLog(overseer.bsqueue),
        sidecarless_quarantine = len(overseer.blockQuarantine.sidecarless),
        blocks_quarantine = len(overseer.blockQuarantine.missing),
        envelopeless_quarantine =
          len(overseer.gloasEnvelopeQuarantine[].missing),
        fulu_column_quarantine = shortLog(overseer.fuluColumnQuarantine[]),
        gloas_column_quarantine = shortLog(overseer.gloasColumnQuarantine[]),
        useful_peers = dist.usefulPeers,
        useless_peers = dist.uselessPeers,
        supernodes_peers = dist.supernodePeers,
        inbound_peers = dist.inboundPeers,
        outbound_peers = dist.outboundPeers,
        columns_count = len(overseer.validatorCustody.getMap()),
        counts = dist.counts,
        columns_fill_rate = dist.fillRate,
        custody_groups_count = overseer.validatorCustody.getGroupsCount(),
        custody_state = shortLog(overseer.validatorCustody.getCurrentState()),
        custody_stability = stabilityDistance,
        last_seen_syncdag_path = lastSeenSyncDagPath

  except CancelledError:
    discard

proc gossipMonitoringLoop(
    overseer: SyncOverseerRef2
): Future[void] {.async: (raises: []).} =
  # TODO (cheatfate): Gloas
  try:
    let eventKey = overseer.blockGossipBus.register()
    debug "Gossip block monitoring established"
    while true:
      let
        events = await overseer.blockGossipBus.waitEvents(eventKey, 1)
        event = events[0]

        consensusFork = event.blck.kind
        (blockId, missingSidecars, missingEnvelope) =
          withBlck(event.blck):
            when consensusFork < ConsensusFork.Fulu:
              (forkyBlck.toBlockId(), false, false)
            elif consensusFork == ConsensusFork.Fulu:
              let res =
                if len(forkyBlck.message.body.blob_kzg_commitments) == 0:
                  false
                else:
                  if forkyBlck.root in overseer.blockQuarantine[].sidecarless:
                    not(overseer.fuluColumnQuarantine[].hasSidecars(
                      forkyBlck.root))
                  else:
                    false
              (forkyBlck.toBlockId(), res, false)
            else:
              let res =
                if len(forkyBlck.message.body.signed_execution_payload_bid.
                  message.blob_kzg_commitments) == 0:
                  false
                else:
                  if forkyBlck.root in overseer.blockQuarantine[].sidecarless:
                    not(overseer.gloasColumnQuarantine[].hasSidecars(
                      forkyBlck.root))
                  else:
                    false
              (forkyBlck.toBlockId(), res, true)

      let src =
        if missingSidecars:
          DagBlockSourceType.Sidecarless
        else:
          DagBlockSourceType.Dag

      debug "Got block from gossip event", bid = shortLog(blockId),
        fork = consensusFork, missing_sidecars = missingSidecars, source = src

      discard overseer.sdag.mgetOrPut(blockId)

      overseer.updatePeer(
        event.src, false, event.blck, missingSidecars,
        missingEnvelope, src)
  except AsyncEventQueueFullError:
    raiseAssert "Unlimited AsyncEventQueue should not raise exception"
  except CancelledError:
    discard

  debug "Gossip block monitoring stopped"

proc blockMonitoringLoop(
    overseer: SyncOverseerRef2
): Future[void] {.async: (raises: []).} =
  try:
    let
      dag = overseer.consensusManager.dag
      eventKey = overseer.blocksQueueBus.register()

    debug "Block monitoring established"
    while true:
      let
        events = await overseer.blocksQueueBus.waitEvents(eventKey, 1)
        event = events[0]
        entry = overseer.sdag.roots.getOrDefault(event.block_root)

      logScope:
        block_root = shortLog(event.block_root)
        block_slot = event.slot
        last_seen_slot = overseer.getLastSeenHeadSlot()
        last_seen_finalized_epoch = overseer.getLastSeenFinalizedEpoch()

      debug "Got block event"

      if event.slot.epoch() >= overseer.getLastSeenFinalizedEpoch():
        # We clearing `MissingSidecars` flag from all the ancestors of the
        # block, because if event received, it means that block is validated and
        # stored in DAG, so the block and all its ancestors has all the sidecars
        # with it.
        if not(isNil(entry)):
          debug "Block processed, cleaning flags"
          cleanMissingSidecarsRoots(entry)

      let blck = dag.getBlockRef(event.block_root).valueOr:
        continue
      if isNil(blck.parent):
        continue
      let
        slot = blck.bid.slot
        blockRoot = blck.bid.root
        parentRoot = blck.parent.bid.root
        blockId = BlockId(slot: slot, root: blockRoot)

      if isNil(entry):
        debug "Got block event, which is not known",
          bid = shortLog(blck.bid), parent_root = shortLog(parentRoot)

        discard overseer.sdag.mgetOrPut(blockId)

      overseer.updatePeer(
        overseer.localPeerId, false, slot, blockRoot, parentRoot, false, false,
        DagBlockSourceType.Dag)

  except AsyncEventQueueFullError:
    raiseAssert "Unlimited AsyncEventQueue should not raise exception"
  except CancelledError:
    discard

  debug "Block monitoring stopped"

proc finalMonitoringLoop(
    overseer: SyncOverseerRef2
): Future[void] {.async: (raises: []).} =
  try:
    let
      dag = overseer.consensusManager.dag
      eventKey = overseer.blockFinalizationBus.register()
    debug "Finalization monitoring established"

    while true:
      let
        events = await overseer.blockFinalizationBus.waitEvents(eventKey, 1)
        event = events[0]
        checkpoint = dag.headState.finalized_checkpoint

      let fblck = dag.finalizedHead.blck
      doAssert(fblck.slot > GENESIS_SLOT)
      let
        slot = fblck.slot
        blockRoot = fblck.root
        parentRoot =
          block:
            let parentBid = dag.getBlockIdAtSlot(slot - 1)
            doAssert(parentBid.isSome(),
              "Parent block of recently finalized block should be available")
            parentBid.get().bid.root

      debug "Got finalized head event",
        block_root = shortLog(event.block_root),
        state_root = shortLog(event.state_root), epoch = event.epoch,
        checkpoint = shortLog(checkpoint), parent_root = shortLog(parentRoot),
        block_slot = slot,
        last_seen_epoch = overseer.getLastSeenFinalizedEpoch()

      if event.epoch > overseer.getLastSeenFinalizedEpoch():
        debug "Got finalized head event, which is not known",
          block_root = shortLog(event.block_root),
          state_root = shortLog(event.state_root), epoch = event.epoch,
          checkpoint = shortLog(checkpoint), parent_root = shortLog(parentRoot),
          block_slot = slot

        let fentry = overseer.sdag.mgetOrPut(checkpoint)

        # In case this entry already exists in DAG we should mark it.
        fentry.flags.incl(DagEntryFlag.Finalized)

        # sidecarsMissing == false in this case because this block was recently
        # selected as finalized head, so it is sure has sidecars already.
        overseer.updatePeer(
          overseer.localPeerId, false, slot, blockRoot, parentRoot,
          false, false, DagBlockSourceType.Dag)

      # Pruning SyncDag.
      overseer.sdag.prune(event.epoch)
      # Pruning BlocksRootBuffer
      overseer.rblockBuffer.prune(event.epoch)

  except AsyncEventQueueFullError:
    raiseAssert "Unlimited AsyncEventQueue should not raise exception"
  except CancelledError:
    discard

  debug "Finalization monitoring stopped"

proc addMissingBlocksRoot(overseer: SyncOverseerRef2, root: Eth2Digest) =
  let bid = BlockId(root: root, slot: GENESIS_SLOT)
  overseer.sdag.mgetOrPut(bid).flags.incl(DagEntryFlag.Pending)
  overseer.missingRoots.incl(bid.root)

proc addMissingSidecarsRoot(overseer: SyncOverseerRef2, bid: BlockId) =
  overseer.sdag.mgetOrPut(bid).flags.incl(DagEntryFlag.MissingSidecars)
  overseer.missingSidecars.incl(bid.root)

proc addMissingEnvelopeRoot(overseer: SyncOverseerRef2, root: Eth2Digest) =
  let bid = BlockId(root: root, slot: GENESIS_SLOT)
  overseer.sdag.mgetOrPut(bid).flags.incl(DagEntryFlag.MissingEnvelope)
  overseer.missingEnvelopes.incl(bid.root)

proc missingBlocksMonitoringLoop(
    overseer: SyncOverseerRef2
): Future[void] {.async: (raises: []).} =

  debug "Block quarantine monitoring established"

  try:
    while true:
      var roots: seq[Eth2Digest]
      await overseer.blockQuarantine[].missingEvent.wait()
      overseer.missingRoots.clear()
      let missingRoots = overseer.blockQuarantine[].checkMissing(high(int))
      for record in missingRoots:
        overseer.addMissingBlocksRoot(record.root)
        roots.add(record.root)
      if len(roots) > 0:
        debug "Missing block roots inserted into queue",
          block_roots = shortLog(roots), block_roots_length = len(roots)
      overseer.blockQuarantine[].missingEvent.clear()
  except CancelledError:
    discard

  debug "Block quarantine monitoring stopped"

proc missingSidecarsMonitoringLoop(
    overseer: SyncOverseerRef2
): Future[void] {.async: (raises: []).} =

  debug "Sidecarless quarantine monitoring established"

  try:
    while true:
      var roots: seq[Eth2Digest]
      await overseer.blockQuarantine[].sidecarlessEvent.wait()
      overseer.missingSidecars.clear()
      for signedBlock in overseer.blockQuarantine[].peekSidecarless():
        let bid = signedBlock.toBlockId()
        overseer.addMissingSidecarsRoot(bid)
        roots.add(bid.root)
      if len(roots) > 0:
        debug "Missing sidecar block roots inserted into queue",
          block_roots = shortLog(roots), block_roots_length = len(roots)
      overseer.blockQuarantine[].sidecarlessEvent.clear()
  except CancelledError:
    discard

  debug "Sidecarless quarantine monitoring stopped"

proc missingEnvelopesMonitoringLoop(
    overseer: SyncOverseerRef2
): Future[void] {.async: (raises: []).} =

  debug "Envelope quarantine monitoring established"

  try:
    while true:
      var roots: seq[Eth2Digest]
      await overseer.gloasEnvelopeQuarantine[].missingEvent.wait()
      overseer.missingEnvelopes.clear()
      let missingRoots =
        overseer.gloasEnvelopeQuarantine[].checkMissing(high(int))
      for record in missingRoots:
        overseer.addMissingEnvelopeRoot(record.root)
        roots.add(record.root)
      if len(roots) > 0:
        debug "Missing envelope block roots inserted into queue",
          block_roots = shortLog(roots), block_roots_length = len(roots)
      overseer.gloasEnvelopeQuarantine[].missingEvent.clear()
  except CancelledError:
    discard

  debug "Envelope quarantine monitoring stopped"

iterator popBlocks(
    overseer: SyncOverseerRef2,
    src: BlocksSource,
    root: Eth2Digest
): ForkedSignedBeaconBlock =
  let
    quarantine = overseer.consensusManager.quarantine

  case src
  of BlocksSource.OrphansQuarantine:
    for blck in quarantine[].pop(root):
      yield blck
  of BlocksSource.SidecarlessQuarantine:
    for blck in quarantine[].popSidecarlessBlocks(root):
      yield blck

proc doLateBlockProcessing(
    overseer: SyncOverseerRef2,
    preFuluBlock: PreFuluForkySignedBlock,
    src: BlocksSource
): Future[bool] {.async: (raises: [CancelledError]).} =
  let
    bid = preFuluBlock.toBlockId()
    pres = await overseer.verifyBlock(preFuluBlock, maybeFinalized = false)

  logScope:
    bid = shortLog(bid)
    fork = kind(typeof(preFuluBlock))

  if pres.isErr():
    debug "Late block processor response", reason = pres.error
  else:
    debug "Late block processor response", reason = "ok"

  let
    dagSrc =
      case src
      of BlocksSource.OrphansQuarantine:
        DagBlockSourceType.Orphan
      of BlocksSource.SidecarlessQuarantine:
        DagBlockSourceType.Sidecarless

  overseer.updatePeer(
    overseer.localPeerId,
    peerMustPresent = false,
    bid.slot, bid.root,
    preFuluBlock.message.parent_root,
    sidecarsMissed = false,
    envelopeMissed = false,
    dagSrc)

  pres.isOk() or ((pres.isErr() and pres.error == SyncVerifierError.Duplicate))

proc doLateBlockProcessing(
    overseer: SyncOverseerRef2,
    fuluBlock: fulu.SignedBeaconBlock,
    src: BlocksSource
): Future[bool] {.async: (raises: [CancelledError]).} =
  let
    bid = fuluBlock.toBlockId()
    commitmentsLen = len(fuluBlock.message.body.blob_kzg_commitments)
    pres =
      await overseer.verifyBlock(fuluBlock, maybeFinalized = false)

  logScope:
    bid = shortLog(bid)
    fork = ConsensusFork.Fulu

  if pres.isErr():
    debug "Late block processor response", reason = pres.error
  else:
    debug "Late block processor response", reason = "ok"

  let
    dagSrc =
      case src
      of BlocksSource.OrphansQuarantine:
        DagBlockSourceType.Orphan
      of BlocksSource.SidecarlessQuarantine:
        DagBlockSourceType.Sidecarless
    missingSidecars =
      if pres.isOk():
        false
      else:
        if commitmentsLen == 0:
          false
        else:
          not(overseer.fuluColumnQuarantine[].hasSidecars(fuluBlock.root))

  overseer.updatePeer(
    overseer.localPeerId,
    peerMustPresent = false,
    bid.slot, bid.root,
    fuluBlock.message.parent_root,
    sidecarsMissed = missingSidecars,
    envelopeMissed = false,
    dagSrc)

  pres.isOk() or (pres.isErr() and (pres.error == SyncVerifierError.Duplicate))

proc doLateBlockProcessing(
    overseer: SyncOverseerRef2,
    gloasBlock: gloas.SignedBeaconBlock | heze.SignedBeaconBlock |
                izar.SignedBeaconBlock,
    src: BlocksSource
): Future[bool] {.async: (raises: [CancelledError]).} =
  let
    dag = overseer.consensusManager.dag
    bid = gloasBlock.toBlockId()
    entry = overseer.sdag.mgetOrPut(bid)
    commitmentsLen =
      len(gloasBlock.message.body.signed_execution_payload_bid.message.
        blob_kzg_commitments)
    pres =
      await overseer.verifyBlock(gloasBlock, maybeFinalized = false)
    sidecars =
      if commitmentsLen == 0:
        Opt.some(default(gloas.DataColumnSidecars))
      else:
        overseer.gloasColumnQuarantine[].popSidecars(gloasBlock.root)
    envelope =
      overseer.gloasEnvelopeQuarantine[].popOrphan(gloasBlock)

  logScope:
    bid = shortLog(bid)
    fork = typeof(gloasBlock).kind

  if pres.isErr():
    debug "Late block processor response", reason = pres.error
  else:
    debug "Late block processor response", reason = "ok"

  let eres =
    if pres.isOk() or
       (pres.isErr() and pres.error == SyncVerifierError.Duplicate):
      if envelope.isSome():
        if sidecars.isSome():
          let eres =
            (await overseer.blockProcessor.addPayload(
              gloasBlock, envelope.get(),
              sidecars, maybeFinalized = false)).mapErr(toSyncVerifierError)
          if eres.isOk() or (eres.error == SyncVerifierError.Duplicate):
            debug "Late envelope and sidecars processor response",
              reason = "ok"
            true
          else:
            debug "Late envelope and sidecars processor response",
              reason = eres.error
            overseer.handleEnvelopeVerificationErrors(
              Opt.none(Peer), entry, eres.error, gloasBlock, envelope.get(),
              sidecars)
            false
        else:
          overseer.missingSidecars.incl(gloasBlock.root)
          entry.flags.incl(DagEntryFlag.MissingSidecars)
          # Preserve envelope
          overseer.gloasEnvelopeQuarantine[].addOrphan(
            dag.finalizedHead.slot, envelope.get())
          false
      else:
        if commitmentsLen > 0:
          # We're missing the envelope.
          overseer.missingEnvelopes.incl(gloasBlock.root)
          entry.flags.incl(DagEntryFlag.MissingEnvelope)
          if sidecars.isSome():
            # Preserve sidecars
            overseer.gloasColumnQuarantine[].put(
              gloasBlock.root, sidecars.get(), false)
          false
        else:
          true
    else:
      if envelope.isSome():
        overseer.gloasEnvelopeQuarantine[].addOrphan(
          dag.finalizedHead.slot, envelope.get())
      if sidecars.isSome():
        overseer.gloasColumnQuarantine[].put(
          gloasBlock.root, sidecars.get(), false)
      false
  let
    dagSrc =
      case src
      of BlocksSource.OrphansQuarantine:
        DagBlockSourceType.Orphan
      of BlocksSource.SidecarlessQuarantine:
        DagBlockSourceType.Sidecarless
    missingSidecars =
      if eres:
        false
      else:
        if commitmentsLen == 0:
          false
        else:
          not(overseer.gloasColumnQuarantine[].hasSidecars(gloasBlock.root))

  overseer.updatePeer(
    overseer.localPeerId,
    peerMustPresent = false,
    bid.slot, bid.root,
    gloasBlock.message.parent_root,
    sidecarsMissed = missingSidecars,
    envelopeMissed = false,
    dagSrc)

  eres

proc checkData(
    overseer: SyncOverseerRef2,
    head: BlockId,
    src: BlocksSource
): Future[bool] {.async: (raises: [CancelledError]).} =
  let
    dag = overseer.consensusManager.dag
    quarantine = overseer.blockQuarantine

  logScope:
    source = $src
    local_head = shortLog(head)

  var
    recovery: seq[ForkedSignedBeaconBlock]
    res = false

  defer:
    case src
    of BlocksSource.OrphansQuarantine:
      for blck in recovery:
        withBlck(blck):
          discard quarantine[].addOrphan(dag.finalizedHead.slot, forkyBlck)
    of BlocksSource.SidecarlessQuarantine:
      for blck in recovery:
        withBlck(blck):
          when consensusFork >= ConsensusFork.Deneb:
            discard quarantine[].addSidecarless(
              dag.finalizedHead.slot, forkyBlck)
          else:
            raiseAssert "Incorrect block's fork"

  let blocks = overseer.popBlocks(src, head.root).toSeq()

  for signedBlock in blocks:
    withBlck(signedBlock):
      let blockId = forkyBlck.toBlockId()
      logScope:
        bid = shortLog(blockId)
        fork = consensusFork

      debug "Processing late block"
      if not(await overseer.doLateBlockProcessing(forkyBlck, src)):
        recovery.add(signedBlock)
      else:
        res = true

  res

proc recoverBlocks(
    overseer: SyncOverseerRef2,
    head: BlockId,
) =

  logScope:
    source = "syncdag"
    local_head = shortLog(head)

  for entry in overseer.sdag.ancestors(head.root):
    if DagEntryFlag.Pending notin entry[].flags:
      debug "Recover late block", bid = shortLog(entry[].blockId)
      # Mark entry as missing block.
      entry[].flags.incl(DagEntryFlag.Pending)

proc lateBlockMonitoringLoop(
    overseer: SyncOverseerRef2
): Future[void] {.async: (raises: []).} =
  let
    dag = overseer.consensusManager.dag

  debug "Late block monitoring established"

  logScope:
    head = shortLog(dag.head.bid)

  try:
    while true:
      let
        wallSlot = overseer.beaconClock.currentSlot()
        head = dag.head.bid

      if wallSlot > dag.head.slot:
        if not(await overseer.checkData(
          head, BlocksSource.OrphansQuarantine)):
          if not(await overseer.checkData(
            head, BlocksSource.SidecarlessQuarantine)):
            # Recover missing blocks from the network.
            overseer.recoverBlocks(head)
        await sleepAsync(500.milliseconds)
      else:
        await sleepAsync(1.seconds)

  except CancelledError:
    discard

  debug "Late block monitoring stopped"

proc peerPoolFilter(peer: Peer): bool {.gcsafe, raises: [].} =
  # We use this callback because `nim-libp2p` does not disconnect immediately.
  if peer.connectionState in [Disconnecting, Disconnected]:
    false
  else:
    true

proc mainLoop*(
    overseer: SyncOverseerRef2
): Future[void] {.async: (raises: []).} =
  let dag = overseer.consensusManager.dag

  logScope:
    wall_slot = overseer.beaconClock.currentSlot()
    head_slot = dag.head.slot
    finalized_checkpoint = shortLog(dag.headState.finalized_checkpoint)
    horizon = dag.horizon()
    fulu_fork_epoch = dag.cfg.FULU_FORK_EPOCH
    backfill_slot = dag.backfill.slot

  overseer.fblockBuffer =
    BlocksRangeBuffer.init(SyncQueueKind.Forward, 320)
  overseer.bblockBuffer =
    BlocksRangeBuffer.init(SyncQueueKind.Backward, 320)

  info "Sync overseer started"

  let
    gossipMonitoringLoopFut = overseer.gossipMonitoringLoop()
    blockMonitoringLoopFut = overseer.blockMonitoringLoop()
    finalMonitoringLoopFut = overseer.finalMonitoringLoop()
    timeMonitoringLoopFut = overseer.timeMonitoringLoop()
    lateBlockMonitoringLoopFut = overseer.lateBlockMonitoringLoop()
    missingBlocksMonitoringLoopFut = overseer.missingBlocksMonitoringLoop()
    missingSidecarsMonitoringLoopFut = overseer.missingSidecarsMonitoringLoop()
    missingEnvelopesMonitoringLoopFut =
      overseer.missingEnvelopesMonitoringLoop()

  while true:
    let peer =
      try:
        await overseer.pool.acquire({Incoming, Outgoing}, peerPoolFilter)
      except CancelledError:
        debug "Sync overseer interrupted"
        var pending: seq[Future[void].Raising([])]
        for entry in overseer.sdag.peers.values():
          pending.add(entry.peerLoopFut)
        await cancelAndWait(pending)
        await cancelAndWait(
          gossipMonitoringLoopFut, blockMonitoringLoopFut,
          finalMonitoringLoopFut, timeMonitoringLoopFut,
          lateBlockMonitoringLoopFut, missingBlocksMonitoringLoopFut,
          missingSidecarsMonitoringLoopFut, missingEnvelopesMonitoringLoopFut)
        return
    var entry = overseer.sdag.mgetOrPut(peer)
    overseer.updatePeerStatus(peer)
    entry.peerLoopFut = overseer.startPeer(peer)

proc initEraInformation(overseer: SyncOverseerRef2) =
  let
    dag = overseer.consensusManager.dag
    eraDir = overseer.config.eraDir()

  logScope:
    era_dir = eraDir

  var
    lastEra: Era
    bid: Opt[BlockId]
    eraFile = EraFile.latest(dag.cfg, eraDir).valueOr:
      debug "ERA files are not available", era_dir = eraDir
      return

  let latestEra = eraFile.era

  while true:
    bid = dag.era.getHeadBlockId(eraFile).valueOr:
      warn "Unable to obtain block information from era file",
        reason = error, era = eraFile.era, era_path = eraFile.path
      return
    if bid.isSome():
      break
    if eraFile.era == Era(0):
      break

    let era = eraFile.era - 1
    eraFile = EraFile.getEraFile(dag.cfg, eraDir, era).valueOr:
      debug "Some ERA files are not available", era = era
      return
    lastEra = era

  if bid.isSome():
    debug "Latest ERA head has been found",
      latest_block_id = shortLog(bid.get())
    overseer.eraBid = Opt.some(bid.get())
  else:
    warn "Unable to find latest ERA head",
      latest_era = latestEra, last_era = lastEra

proc start*(overseer: SyncOverseerRef2) =
  overseer.initEraInformation()
  overseer.loopFuture = overseer.mainLoop()

proc stop*(overseer: SyncOverseerRef2) {.async: (raises: []).} =
  doAssert(not(isNil(overseer.loopFuture)),
           "SyncOverseer was not started yet")
  if not(overseer.loopFuture.finished()):
    await cancelAndWait(overseer.loopFuture)

proc syncDistance*(overseer: SyncOverseerRef2): uint64 =
  let
    wallSlot = overseer.beaconClock.currentSlot()
    dag = overseer.consensusManager.dag
    syncedSlot =
      if overseer.lastSeenHead.isNone():
        wallSlot
      else:
        overseer.lastSeenHead.get.slot

  if syncedSlot < dag.head.slot:
    return 0'u64

  if (syncedSlot - dag.head.slot) < SyncDeviationSlotsCount:
    0'u64
  else:
    syncedSlot - dag.head.slot

proc syncInProgress*(overseer: SyncOverseerRef2): bool =
  overseer.syncDistance() > 0

proc syncStatusMessage*(
    overseer: SyncOverseerRef2,
): string =
  let
    dag = overseer.consensusManager.dag
    wallSlot = overseer.beaconClock.currentSlot()
    optimistic = not(dag.head.executionValid)
    optSuffix = if optimistic: " [opt]" else: ""
    lcSuffix =
      if overseer.consensusManager[].shouldSyncViaLightClient(wallSlot):
        " - lc: " & $shortLog(overseer.consensusManager[].lightClientHead)
      else:
        ""
  if overseer.lastSeenCheckpoint.isNone():
    return "pending"

  let epoch = overseer.getLastSeenFinalizedEpoch()
  if dag.head.slot.epoch() < epoch:
    return overseer.statusMessages[0] & optSuffix & lcSuffix

  if dag.needsBackfill():
    return "backfill: " & overseer.statusMessages[1]

  "synced" & optSuffix & lcSuffix

proc debugRootSyncJsonDump*(overseer: SyncOverseerRef2): string =
  let
    localHead = overseer.consensusManager.dag.head.bid
    head = overseer.lastSeenHead.valueOr:
      return "{\"roots\":{}}"
    entry = overseer.sdag.getRootEntry(head.root).valueOr:
      return "{\"roots\":{}}"

  func currentHead(entry: SyncDagEntryRef): bool =
    (entry.blockId.slot == localHead.slot) and
      (entry.blockId.root == localHead.root)

  func getSource(entry: SyncDagEntryRef): string =
    var res: seq[string]
    if DagBlockSourceType.Dag in entry.source:
      res.add("dag")
    if DagBlockSourceType.Orphan in entry.source:
      res.add("orphan")
    if DagBlockSourceType.Sidecarless in entry.source:
      res.add("sidecarless")
    if DagBlockSourceType.Unviable in entry.source:
      res.add("unviable")
    "[" & res.join(",") & "]"

  func getLocation(entry: SyncDagEntryRef): string =
    var res: seq[string]
    if currentHead(entry):
      return "[\"dag\"]"

    let root = entry.blockId.root

    if overseer.blockQuarantine[].checkOrphan(root):
      res.add("\"orphan\"")
    if root in overseer.blockQuarantine[].sidecarless:
      res.add("\"sidecarless\"")
    "[" & res.join(",") & "]"

  func getMissingMap(entry: SyncDagEntryRef): string =
    if currentHead(entry):
      "[]"
    else:
      withConsensusFork(
        overseer.consensusForkAtEpoch(entry.blockId.slot.epoch())):
        when consensusFork < ConsensusFork.Fulu:
          "[]"
        elif consensusFork == ConsensusFork.Fulu:
          $(overseer.fuluColumnQuarantine[].getMissingColumnsMap(
            entry.blockId.root))
        elif consensusFork >= ConsensusFork.Gloas:
          $(overseer.gloasColumnQuarantine[].getMissingColumnsMap(
            entry.blockId.root))
        else:
          raiseAssert "Unsupported fork!"

  func getFlags(entry: SyncDagEntryRef): string =
    var res: seq[string]
    if DagEntryFlag.Local in entry.flags:
      res.add("\"local\"")
    if DagEntryFlag.Unviable in entry.flags:
      res.add("\"unviable\"")
    if DagEntryFlag.Finalized in entry.flags:
      res.add("\"finalized\"")
    if DagEntryFlag.Pending in entry.flags:
      res.add("\"pending\"")
    if DagEntryFlag.MissingSidecars in entry.flags:
      res.add("\"missing_sidecars\"")
    if currentHead(entry):
      res.add("\"current_head\"")
    "[" & res.join(",") & "]"

  func getBid(entry: SyncDagEntryRef): string =
    shortLog(entry.blockId)

  func getParent(entry: SyncDagEntryRef): string =
    if isNil(entry.parent):
      "unavailable"
    else:
      getBid(entry.parent)

  func getItem(entry: SyncDagEntryRef): string =
    "\"" & getBid(entry) & "\":{" &
      "\"flags\":" & getFlags(entry) & "," &
      "\"source\":" & getSource(entry) & "," &
      "\"missing_map\":" & getMissingMap(entry) & "," &
      "\"locations\":" & getLocation(entry) & "," &
      "\"parent_root\":\"" & getParent(entry) & "\"" &
    "}"

  var items: seq[string]
  items.add(getItem(entry))
  for centry in entry.parents():
    if isNil(centry):
      break
    if centry.blockId.slot < localHead.slot:
      # No need to move further than the current head.
      break
    items.add(getItem(centry))

  "{\"roots\":{" & items.join(",") & "}}"
