# beacon_chain
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}
{.used.}

import
  std/[sequtils, tables],
  chronicles, chronos, chronos/unittest2/asynctests,
  libp2p/[multistream, peerstore, switch],
  ../beacon_chain/[beacon_clock, conf],
  ../beacon_chain/networking/eth2_network,
  ../beacon_chain/spec/[eth2_ssz_serialization, forks, network],
  ./testutil

from std/os import fileExists, getTempDir, `/`
from ../beacon_chain/spec/datatypes/izar import nil

const
  V3 = MetadataVersion.V3
  V4 = MetadataVersion.V4

func testConfig(isIzar: bool): RuntimeConfig =
  var cfg = defaultRuntimeConfig
  cfg.ALTAIR_FORK_EPOCH = GENESIS_EPOCH
  cfg.BELLATRIX_FORK_EPOCH = GENESIS_EPOCH
  cfg.CAPELLA_FORK_EPOCH = GENESIS_EPOCH
  cfg.DENEB_FORK_EPOCH = GENESIS_EPOCH
  cfg.ELECTRA_FORK_EPOCH = GENESIS_EPOCH
  cfg.FULU_FORK_EPOCH = GENESIS_EPOCH
  if isIzar:
    cfg.GLOAS_FORK_EPOCH = GENESIS_EPOCH
    cfg.HEZE_FORK_EPOCH = GENESIS_EPOCH
    cfg.IZAR_FORK_EPOCH = GENESIS_EPOCH
  cfg

proc startNode(
    isIzar: bool, versions: set[MetadataVersion]
): Future[Eth2Node] {.async.} =
  ## A node on a free port of the loopback interface that serves only
  ## ``versions`` of `GetMetaData`
  let
    cfg = testConfig(isIzar)
    rng = HmacDrbgContext.new()
    config = BeaconNodeConf.load(cmdLine = @[
      "--listen-address=127.0.0.1", "--tcp-port=0", "--udp-port=0",
      "--debug-quic=false", "--discv5=off", "--nat=none",
      "--data-dir=" & getTempDir() / "test_peer_metadata"])
    forkDigests = newClone ForkDigests.init(cfg, default(Eth2Digest))
    getBeaconTime = proc(): BeaconTime {.gcsafe, raises: [].} =
      Slot(1).start_beacon_time(cfg.timeParams)
    node = createEth2Node(
      rng, config, getRandomNetKeys(rng), cfg, forkDigests, getBeaconTime,
      default(Eth2Digest)).expect("working node")
  node.registerProtocol(
    PeerSync, PeerSync.NetworkState.init(
      cfg, forkDigests, default(Eth2Digest), getBeaconTime))
  for version in MetadataVersion:
    if version notin versions:
      for handler in node.switch.ms.handlers:
        handler.protos.keepItIf(it != $version)
      # Those that are announced to peers
      node.switch.peerInfo.protocols.keepItIf(it != $version)
  node.metadata.seq_number = 42
  node.metadata.attnets[0] = true
  node.metadata.custody_group_count = 8
  await node.startListening()
  node

suite "Peer metadata":
  const
    v3 = $V3
    v4 = $V4

  test "Izar metadata has no syncnets":
    var metadata = fulu.MetaData(seq_number: 7, custody_group_count: 128)
    metadata.attnets[0] = true
    metadata.syncnets[1] = true
    let encoded = SSZ.encode(metadata.toIzarMetaData())
    check:
      # seq_number, attnets, custody_group_count
      encoded == @[
        7'u8, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0,
        128, 0, 0, 0, 0, 0, 0, 0]
      SSZ.encode(metadata).len == encoded.len + 1
    metadata.syncnets[1] = false
    check SSZ.decode(encoded, izar.MetaData).toFuluMetaData() == metadata

  test "Metadata versions by fork and announced protocols":
    check:
      metadataVersions([v3, v4], isIzar = true) == @[V4, V3]
      metadataVersions([v3, v4], isIzar = false) == @[V3, V4]
      metadataVersions([v3], isIzar = true) == @[V3]
      metadataVersions([v4], isIzar = true) == @[V4]
      metadataVersions([v4], isIzar = false) == @[V4]
      metadataVersions([], isIzar = true) == @[V4, V3]
      metadataVersions(["/meshsub/1.1.0"], isIzar = false) == @[V3, V4]

  proc checkMetadata(
      isIzar: bool, versions: set[MetadataVersion], announced: bool
  ) {.async.} =
    let
      node = await startNode(isIzar, {V3, V4})
      remote = await startNode(isIzar, versions)
      remoteId = remote.switch.peerInfo.peerId
    # `syncnets` tells which version the response is of
    remote.metadata.syncnets[0] = true
    try:
      await node.switch.connect(remoteId, remote.switch.peerInfo.addrs)
      let peer = node.peers[remoteId]
      for _ in 0 ..< 100:
        if peer.connectionState == Connected:
          break
        await sleepAsync(50.milliseconds)
      check peer.connectionState == Connected

      if announced:
        let protocols = node.switch.peerStore[ProtoBook][remoteId]
        for version in MetadataVersion:
          check ($version in protocols) == (version in versions)
      else:
        node.switch.peerStore[ProtoBook][remoteId] = newSeq[string]()

      let
        score = peer.score
        metadata = await peer.requestMetadata()
        isV4 = V4 in versions and (isIzar or V3 notin versions)
      check metadata.isOk
      if metadata.isOk:
        check:
          metadata.get.seq_number == 42
          metadata.get.attnets == remote.metadata.attnets
          metadata.get.custody_group_count == 8
          metadata.get.syncnets[0] == not isV4
      if announced:
        # No request for a version that the peer does not have
        check peer.score >= score
    finally:
      await node.switch.stop()
      await remote.switch.stop()

  asyncTest "Peer with both versions, Izar":
    await checkMetadata(true, {V3, V4}, announced = true)

  asyncTest "Peer with both versions, before Izar":
    await checkMetadata(false, {V3, V4}, announced = true)

  asyncTest "Peer with v3 only, Izar":
    await checkMetadata(true, {V3}, announced = true)

  asyncTest "Peer with v4 only, Izar":
    await checkMetadata(true, {V4}, announced = true)

  asyncTest "Fallback to v3 without announced protocols, Izar":
    await checkMetadata(true, {V3}, announced = false)
