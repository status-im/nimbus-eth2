# beacon_chain
# Copyright (c) 2018-2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

import
  chronicles, metrics,
  libp2p/[peerstore, switch],
  ../spec/network,
  ../beacon_clock,
  ../networking/eth2_network,
  ../consensus_object_pools/blockchain_dag,
  ../rpc/rest_constants

from ../spec/datatypes/izar import nil

logScope:
  topics = "peer_proto"

type
  # https://github.com/ethereum/consensus-specs/blob/v1.6.0-alpha.2/specs/fulu/p2p-interface.md#status-v2
  StatusMsgV2* = object
    forkDigest*: ForkDigest
    finalizedRoot*: Eth2Digest
    finalizedEpoch*: Epoch
    headRoot*: Eth2Digest
    headSlot*: Slot
    earliestAvailableSlot*: Slot

  PeerSyncNetworkState* {.final.} = ref object of RootObj
    dag: ChainDAGRef
    cfg: RuntimeConfig
    forkDigests: ref ForkDigests
    genesisBlockRoot: Eth2Digest
    getBeaconTime: GetBeaconTimeFn

  PeerSyncPeerState* {.final.} = ref object of RootObj
    statusLastTime: chronos.Moment
    metadataLastTime: chronos.Moment
    statusMsg: StatusMsgV2

  MetadataVersion* {.pure.} = enum
    V3 = "/eth2/beacon_chain/req/metadata/3/ssz_snappy"
    V4 = "/eth2/beacon_chain/req/metadata/4/ssz_snappy"

declareCounter nbc_disconnects_count,
  "Number disconnected peers", labels = ["agent", "reason"]

func shortLog*(s: StatusMsgV2): auto =
  (
    forkDigest: s.forkDigest,
    finalizedRoot: shortLog(s.finalizedRoot),
    finalizedEpoch: shortLog(s.finalizedEpoch),
    headRoot: shortLog(s.headRoot),
    headSlot: shortLog(s.headSlot),
    earliestAvailableSlot: shortLog(s.earliestAvailableSlot)
  )
chronicles.formatIt(StatusMsgV2): shortLog(it)

func forkDigestAtEpoch(state: PeerSyncNetworkState,
                       epoch: Epoch): ForkDigest =
  state.forkDigests[].atEpoch(epoch, state.cfg)

proc getWallEpoch(state: PeerSyncNetworkState): Epoch =
  state.getBeaconTime().slotOrZero(state.cfg.timeParams).epoch

# https://github.com/ethereum/consensus-specs/blob/v1.6.0-alpha.2/specs/fulu/p2p-interface.md#status-v2
proc getCurrentStatus(state: PeerSyncNetworkState): StatusMsgV2 =
  let
    dag = state.dag
    wallEpoch = state.getWallEpoch

  if dag != nil:
    StatusMsgV2(
      forkDigest: state.forkDigestAtEpoch(wallEpoch),
      finalizedRoot:
        (if dag.finalizedHead.slot.epoch != GENESIS_EPOCH:
           dag.finalizedHead.blck.root
         else:
           # this defaults to `Root(b'\x00' * 32)` for the genesis finalized
           # checkpoint
           ZERO_HASH),
      finalizedEpoch: dag.finalizedHead.slot.epoch,
      headRoot: dag.head.root,
      headSlot: dag.head.slot,
      earliestAvailableSlot: dag.earliestAvailableSlot())
  else:
    StatusMsgV2(
      forkDigest: state.forkDigestAtEpoch(wallEpoch),
      # this defaults to `Root(b'\x00' * 32)` for the genesis finalized
      # checkpoint
      finalizedRoot: ZERO_HASH,
      finalizedEpoch: GENESIS_EPOCH,
      headRoot: state.genesisBlockRoot,
      headSlot: GENESIS_SLOT,
      earliestAvailableSlot: GENESIS_SLOT)

proc checkStatusMsg(state: PeerSyncNetworkState, status: StatusMsgV2):
    Result[void, cstring] =
  let
    dag = state.dag
    wallTime = state.getBeaconTime()
    wallSlot = state.cfg.maxSlotWithClockDisparity(wallTime)
    minWallEpoch =
      (wallTime - state.cfg.gossipClockDisparityDuration)
        .slotOrZero(state.cfg.timeParams).epoch

  if status.finalizedEpoch > wallSlot.epoch:
    return err("finalized epoch more recent than wall clock")

  if status.finalizedEpoch > status.headSlot.epoch and
      status.headRoot != status.finalizedRoot:
    # Equal at genesis; newer after checkpoint start with missed epoch start
    return err("finalized epoch newer than head")

  if status.headSlot > wallSlot:
    return err("head more recent than wall clock")

  if state.forkDigestAtEpoch(wallSlot.epoch) != status.forkDigest and
      state.forkDigestAtEpoch(minWallEpoch) != status.forkDigest:
    return err("fork digests differ")

  # https://github.com/ethereum/consensus-specs/blob/v1.4.0/specs/phase0/p2p-interface.md#status
  if dag != nil:
    if status.finalizedEpoch <= dag.finalizedHead.slot.epoch:
      let blockId = dag.getBlockIdAtSlot(status.finalizedEpoch.start_slot())
      if blockId.isSome and
          (not status.finalizedRoot.isZero) and
          status.finalizedRoot != blockId.get().bid.root:
        return err("peer following different finality")
  else:
    if status.finalizedEpoch == GENESIS_EPOCH:
      # "this defaults to `Root(b'\x00' * 32)` for the genesis finalized checkpoint"
      # keep compatibility with Lighthouse and other Nimbus for a while, which
      # apparently don't use spec ZERO_HASH as of this writing
      if not (status.finalizedRoot in [state.genesisBlockRoot, ZERO_HASH]):
        return err("peer following different finality")
  ok()

proc handleStatusV2(peer: Peer,
                    state: PeerSyncNetworkState,
                    theirStatus: StatusMsgV2): Future[bool] {.async: (raises: [CancelledError]).}

func toIzarMetaData*(metadata: fulu.MetaData): izar.MetaData =
  izar.MetaData(
    seq_number: metadata.seq_number,
    attnets: metadata.attnets,
    custody_group_count: metadata.custody_group_count)

func toFuluMetaData*(metadata: izar.MetaData): fulu.MetaData =
  ## Izar has no sync committees, and thus no `syncnets`
  fulu.MetaData(
    seq_number: metadata.seq_number,
    attnets: metadata.attnets,
    custody_group_count: metadata.custody_group_count)

func metadataVersions*(
    protocols: openArray[string], isIzar: bool): seq[MetadataVersion] =
  ## The versions of `GetMetaData` to request from a peer that announced
  ## `protocols`, in order of preference. A request for a protocol that the peer
  ## does not have costs it score, so only announced ones are tried, unless the
  ## peer announced neither, e.g., because it was not identified yet.
  let preferred =
    if isIzar: [MetadataVersion.V4, MetadataVersion.V3]
    else: [MetadataVersion.V3, MetadataVersion.V4]
  for version in preferred:
    if $version in protocols:
      result.add version
  if result.len == 0:
    result.add preferred

{.pop.} # TODO fix p2p macro for raises

p2pProtocol PeerSync(version = 1,
                       networkState = PeerSyncNetworkState,
                       peerState = PeerSyncPeerState):

  onPeerConnected do (peer: Peer, incoming: bool) {.
    async: (raises: [CancelledError]).}:
    debug "Peer connected", peer, peerId = shortLog(peer.peerId), incoming
    # Per the eth2 protocol, whoever dials must send a status message when
    # connected for the first time, but because of how libp2p works, there may
    # be a race between incoming and outgoing connections and disconnects that
    # makes the incoming flag unreliable / obsolete by the time we get to
    # this point - instead of making assumptions, we'll just send a status
    # message redundantly.
    # TODO(zah)
    #      the spec does not prohibit sending the extra status message on
    #      incoming connections, but it should not be necessary - this would
    #      need a dedicated flow in libp2p that resolves the race conditions -
    #      this needs more thinking around the ordering of events and the
    #      given incoming flag
    let
      ourStatus = peer.networkState.getCurrentStatus()
      theirStatus =
        await peer.statusV2(ourStatus, timeout = RESP_TIMEOUT_DUR)

    if theirStatus.isOk:
      discard await peer.handleStatusV2(peer.networkState, theirStatus.get())
      peer.updateAgent()
    else:
      debug "Status response not received in time",
            peer, errorKind = theirStatus.error.kind
      await peer.disconnect(FaultOrError)

  proc statusV2(peer: Peer,
                theirStatus: StatusMsgV2,
                response: SingleChunkResponse[StatusMsgV2])
      {.async, libp2pProtocol("status", 2).} =
    let ourStatus = peer.networkState.getCurrentStatus()
    trace "Sending status (v2)", peer = peer, status = ourStatus
    await response.send(ourStatus)
    discard await peer.handleStatusV2(peer.networkState, theirStatus)

  proc ping(peer: Peer, value: uint64): uint64
    {.libp2pProtocol("ping", 1).} =
    peer.network.metadata.seq_number

  proc getMetadata_v3(peer: Peer): fulu.MetaData
    {.libp2pProtocol("metadata", 3).} =
    peer.network.metadata

  # https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/izar/p2p-interface.md#getmetadata-v4
  proc getMetadata_v4(peer: Peer): izar.MetaData
    {.libp2pProtocol("metadata", 4).} =
    peer.network.metadata.toIzarMetaData()

  proc goodbye(peer: Peer, reason: uint64) {.
       async, libp2pProtocol("goodbye", 1).} =
    let remoteAgent = peer.getRemoteAgent()
    nbc_disconnects_count.inc(1, [$remoteAgent, disconnectReasonLabel(reason)])
    debug "Received Goodbye message",
          reason = disconnectReasonName(remoteAgent, reason),
          remote_agent = $remoteAgent, peer

proc setStatusV2Msg(peer: Peer, statusMsg: StatusMsgV2) =
  debug "Peer statusV2", peer, statusMsg
  peer.state(PeerSync).statusMsg = statusMsg
  peer.state(PeerSync).statusLastTime = Moment.now()

proc handleStatusV2(peer: Peer,
                    state: PeerSyncNetworkState,
                    theirStatus: StatusMsgV2): Future[bool]
                    {.async: (raises: [CancelledError]).} =
  let
    res = checkStatusMsg(state, theirStatus)

  return if res.isErr():
    debug "Irrelevant peer", peer, theirStatus, err = res.error()
    await peer.disconnect(IrrelevantNetwork)
    false
  else:
    peer.setStatusV2Msg(theirStatus)

    if peer.connectionState == Connecting:
      # As soon as we get here it means that we passed handshake succesfully. So
      # we can add this peer to PeerPool.
      await peer.handlePeer()
    true

proc updateStatus*(peer: Peer): Future[bool] {.async: (raises: [CancelledError]).} =
  ## Request `status` of remote peer ``peer``.
  let
    nstate = peer.networkState(PeerSync)
    ourStatus = getCurrentStatus(nstate)
    theirStatus =
      (await peer.statusV2(ourStatus, timeout = RESP_TIMEOUT_DUR)).valueOr:
        return false

  await peer.handleStatusV2(nstate, theirStatus)

proc requestMetadata*(
    peer: Peer
): Future[NetRes[fulu.MetaData]] {.async: (raises: [CancelledError]).} =
  ## Request the metadata of ``peer`` with the newest version of `GetMetaData`
  ## that it has at the current fork, falling back to the other one.
  let
    nstate = peer.networkState(PeerSync)
    versions = metadataVersions(
      peer.network.switch.peerStore[ProtoBook][peer.peerId],
      isIzar = nstate.getWallEpoch() >= nstate.cfg.IZAR_FORK_EPOCH)

  var res: NetRes[fulu.MetaData]
  for version in versions:
    case version
    of MetadataVersion.V3:
      res = await peer.getMetadata_v3()
    of MetadataVersion.V4:
      let metadata = await peer.getMetadata_v4()
      res =
        if metadata.isOk:
          NetRes[fulu.MetaData].ok(metadata.get.toFuluMetaData())
        else:
          NetRes[fulu.MetaData].err(metadata.error)
    # Only when the peer does not have or does not serve this version: one that
    # is slow or violates the protocol is not asked again
    if res.isOk or res.error.kind notin {BrokenConnection, ReceivedErrorResponse}:
      break
    debug "Metadata request failed", peer, version, error = res.error
  res

proc updateMetadata*(
    peer: Peer
): Future[bool] {.async: (raises: [CancelledError]).} =
  let metadata = (await peer.requestMetadata()).valueOr:
    return false
  peer.state(PeerSync).metadataLastTime = Moment.now()
  peer.metadata = Opt.some(metadata)
  true

proc getHeadRoot*(peer: Peer): Eth2Digest =
  let
    state = peer.networkState(PeerSync)
    pstate = peer.state(PeerSync)
  pstate.statusMsg.headRoot

proc getHeadSlot*(peer: Peer): Slot =
  let
    state = peer.networkState(PeerSync)
    pstate = peer.state(PeerSync)
  pstate.statusMsg.headSlot

proc getFinalizedEpoch*(peer: Peer): Epoch =
  let
    state = peer.networkState(PeerSync)
    pstate = peer.state(PeerSync)
  pstate.statusMsg.finalizedEpoch

proc getFinalizedRoot*(peer: Peer): Eth2Digest =
  ## Returns finalized checkpoint's root for specific peer ``peer``.
  let pstate = peer.state(PeerSync)
  pstate.statusMsg.finalizedRoot

proc getForkDigest*(peer: Peer): ForkDigest =
  ## Returns fork for specific peer ``peer``.
  let pstate = peer.state(PeerSync)
  pstate.statusMsg.forkDigest

proc getFinalizedCheckpoint*(peer: Peer): Checkpoint =
  ## Returns finalized checkpoint's root for specific peer ``peer``.
  let pstate = peer.state(PeerSync)
  Checkpoint(
    root: pstate.statusMsg.finalizedRoot,
    epoch: pstate.statusMsg.finalizedEpoch)

proc getHeadBlockId*(peer: Peer): BlockId =
  ## Returns head BlockId for specific peer ``peer``.
  let pstate = peer.state(PeerSync)
  BlockId(
    root: pstate.statusMsg.headRoot,
    slot: pstate.statusMsg.headSlot)

proc getEarliestAvailableSlot*(peer: Peer): Opt[Slot] =
  ## Returns earliest available slot for specific peer ``peer``.
  Opt.some(peer.state(PeerSync).statusMsg.earliestAvailableSlot)

proc getStatusLastTime*(peer: Peer): chronos.Moment =
  ## Returns last time of ``peer`` status update.
  peer.state(PeerSync).statusLastTime

proc getMetadataLastTime*(peer: Peer): chronos.Moment =
  ## Returns last time of ``peer`` metadata update.
  peer.state(PeerSync).metadataLastTime

proc init*(T: type PeerSync.NetworkState,
    dag: ChainDAGRef, getBeaconTime: GetBeaconTimeFn): T =
  T(
    dag: dag,
    cfg: dag.cfg,
    forkDigests: dag.forkDigests,
    genesisBlockRoot: dag.genesisBlockRoot,
    getBeaconTime: getBeaconTime,
  )

func init*(T: type PeerSync.NetworkState,
                     cfg: RuntimeConfig,
                     forkDigests: ref ForkDigests,
                     genesisBlockRoot: Eth2Digest,
                     getBeaconTime: GetBeaconTimeFn): T =
  T(
    dag: nil,
    cfg: cfg,
    forkDigests: forkDigests,
    genesisBlockRoot: genesisBlockRoot,
    getBeaconTime: getBeaconTime,
  )
