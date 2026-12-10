# beacon_chain
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}
{.used.}

## WOOF (EIP-8529): PQ aggregates in chunks over Waggle

import
  unittest2, chronos, testutils/unittests,
  libp2p/[switch, builders, multiaddress, crypto/rng],
  ../beacon_chain/networking/eth2_woof,
  ../beacon_chain/spec/[
    digest, eth2_merkleization, eth2_ssz_serialization, network, signatures,
    xmss],
  ../beacon_chain/spec/datatypes/pq,
  ../beacon_chain/gossip_processing/eth2_processor,
  ../beacon_chain/telemetry/pq_events

from libp2p/protocols/pubsub/errors import ValidationResult

const
  testSlot = Slot(1000)
  aggregatorIndex = 7'u64
  testFork = Fork(
    previous_version: Version([byte 0, 0, 0, 1]),
    current_version: Version([byte 0, 0, 0, 2]),
    epoch: Epoch(0))

let genesisRoot = eth2digest(@[byte 9])

func testProof(len: int): seq[byte] =
  var res = newSeq[byte](len)
  for i in 0 ..< len:
    res[i] = byte((i * 31 + i div 251) and 0xff)
  res

func eipProofChunksRoot(proof: openArray[byte]): Eth2Digest =
  ## `compute_proof_chunks_root` as the EIP writes it, from the primitives of
  ## the beacon node
  let chunkSize = (proof.len + PqTotalProofChunks - 1) div PqTotalProofChunks
  var leaves: array[PqTotalProofChunks, Eth2Digest]
  for i in 0 ..< PqTotalProofChunks:
    let
      start = min(i * chunkSize, proof.len)
      stop = min(start + chunkSize, proof.len)
    leaves[i] = eth2digest(proof.toOpenArray(start, stop - 1))
  hash_tree_root(leaves)

func testHeader(proof: openArray[byte], members = 512): pq.AggregateHeader =
  var bits = gloas.AggregationBits.init(members)
  for i in countup(0, members - 1, 3):
    bits.setBit(i)
  var committeeBits: pq.CommitteeBits
  committeeBits.setBit(2)
  pq.AggregateHeader(
    aggregator_index: aggregatorIndex,
    aggregate: pq.Attestation(
      aggregation_bits: bits,
      data: AttestationData(
        slot: testSlot,
        index: 0,
        beacon_block_root: eth2digest(@[byte 1]),
        source: Checkpoint(epoch: testSlot.epoch - 1),
        target: Checkpoint(epoch: testSlot.epoch)),
      committee_bits: committeeBits),
    proof_chunks_root: pqProofChunksRoot(proof).expect("chunked"))

var testKeyCache {.threadvar.}: XMSSSecretKeyRef

proc testKey(): XMSSSecretKeyRef =
  if testKeyCache.isNil:
    testKeyCache = newXMSSSecretKey(
      eth2digest(@[byte 1, 2, 3]).data).expect("key")
    doAssert testKeyCache.prepare(
      compute_xmss_leaf_index(testSlot, LEAF_OFFSET_AGGREGATE_AND_PROOF))
  testKeyCache

proc sign(header: pq.AggregateHeader): pq.SignedAggregateHeader =
  pq.SignedAggregateHeader(
    message: header,
    signature: get_aggregate_header_signature(
      testFork, genesisRoot, header, testKey()).expect("signed"))

suite "PQ WOOF (EIP-8529): containers and commitment":
  test "The proof chunks root is the one of the EIP":
    for len in [1, 63, 64, 65, 1000, 200_000, int(MAX_STARK_PROOF_SIZE)]:
      let proof = testProof(len)
      check pqProofChunksRoot(proof).expect("root") == eipProofChunksRoot(proof)
    check pqProofChunksRoot(testProof(int(MAX_STARK_PROOF_SIZE) + 1)).isErr

  test "A signed header of the largest committee fits its bound":
    # The bound of the EIP holds an aggregation bitlist of the largest
    # committee of a slot
    let
      header = testHeader(testProof(100), members = 2048)
      signed = pq.SignedAggregateHeader(message: header)
      encoded = SSZ.encode(signed)
    check:
      encoded.lenu64 <= MAX_SIGNED_AGGREGATE_HEADER_SIZE
      SSZ.decode(encoded, pq.SignedAggregateHeader) == signed

  test "The header commits to the chunks in place of the proof":
    let
      proof = testProof(5000)
      header = testHeader(proof)
      aggregateAndProof = pq.AggregateAndProof(
        aggregator_index: header.aggregator_index,
        aggregate: header.aggregate,
        proof: AttestationProof.init(proof))
    check:
      hash_tree_root(header) != hash_tree_root(aggregateAndProof)
      hash_tree_root(header) != hash_tree_root(
        testHeader(testProof(5001)))

  test "The header is signed at the leaf of the aggregate of the slot":
    let
      proof = testProof(5000)
      signed = sign(testHeader(proof))
      pubkey = testKey().pubkey
    check:
      signed.signature.getLeafIndex() ==
        compute_xmss_leaf_index(testSlot, LEAF_OFFSET_AGGREGATE_AND_PROOF)
      verify_aggregate_header_signature(
        testFork, genesisRoot, signed.message, pubkey, signed.signature)

    var other = signed.message
    other.proof_chunks_root = pqProofChunksRoot(testProof(4999)).get
    check not verify_aggregate_header_signature(
      testFork, genesisRoot, other, pubkey, signed.signature)

    # A signature of the `AggregateAndProof` of the same aggregate is not one
    # of the header
    let aggregateAndProof = pq.AggregateAndProof(
      aggregator_index: signed.message.aggregator_index,
      aggregate: signed.message.aggregate,
      proof: AttestationProof.init(proof))
    check not verify_aggregate_and_proof_signature(
      testFork, genesisRoot, aggregateAndProof, pubkey, signed.signature)

suite "PQ WOOF (EIP-8529): processor":
  test "Headers that do not match their AggregateID are rejected":
    let
      processor = (ref Eth2Processor)()
      signed = sign(testHeader(testProof(3000)))
      root = hash_tree_root(signed.message)
      encoded = SSZ.encode(signed)

    template rejected(res: untyped): bool =
      res.isErr and res.error[0] == ValidationResult.Reject

    check:
      rejected processor.checkPqWoofHeader(
        testSlot, aggregatorIndex, root,
        newSeq[byte](int(MAX_SIGNED_AGGREGATE_HEADER_SIZE) + 1))
      rejected processor.checkPqWoofHeader(
        testSlot, aggregatorIndex, root, encoded[0 ..< 100])
      rejected processor.checkPqWoofHeader(
        testSlot, aggregatorIndex, eth2digest(encoded), encoded)
      rejected processor.checkPqWoofHeader(
        testSlot + 1, aggregatorIndex, root, encoded)
      rejected processor.checkPqWoofHeader(
        testSlot, aggregatorIndex + 1, root, encoded)
      processor.pqWoofHeaders.len == 0

  test "Completed aggregates without a held header are ignored":
    let res = (ref Eth2Processor)().processPqWoofCompleted(
      getAggregateAndProofsTopic(ForkDigest([byte 1, 2, 3, 4])),
      PqWoofRef(
        slot: testSlot.uint64, aggregatorIndex: 1,
        headerRoot: eth2digest(@[byte 1])),
      testProof(10))
    check:
      res.isErr
      res.error[0] == ValidationResult.Ignore

  test "Held headers are pruned with their slot":
    let
      processor = (ref Eth2Processor)()
      early = sign(testHeader(testProof(3000)))
      later = block:
        var header = testHeader(testProof(3001))
        header.aggregate.data.slot = testSlot + 2
        pq.SignedAggregateHeader(message: header)
    processor.pqWoofHeaders[hash_tree_root(early.message)] = early
    processor.pqWoofHeaders[hash_tree_root(later.message)] = later
    processor.prunePqWoofHeaders(testSlot + 1)
    check:
      processor.pqWoofHeaders.len == 1
      hash_tree_root(later.message) in processor.pqWoofHeaders

type TestNode = ref object
  switch: Switch
  woof: PqWoof
  events: AsyncQueue[PqWoofEvent]

const topic = getAggregateAndProofsTopic(ForkDigest([byte 1, 2, 3, 4]))

proc acceptHeader(
    topic: string, id: PqAggregateId, data: seq[byte]
): Result[Eth2Digest, string] {.gcsafe, raises: [].} =
  ## The checks of a header that need no beacon state: it decodes, is the
  ## one the ID names, and its aggregator signed it
  let signed =
    try:
      SSZ.decode(data, pq.SignedAggregateHeader)
    except SerializationError:
      return err("cannot decode")
  if hash_tree_root(signed.message) != id.headerRoot:
    return err("root does not match the AggregateID")
  if signed.message.aggregate.data.slot.uint64 != id.slot or
      signed.message.aggregator_index != id.aggregatorIndex:
    return err("slot or aggregator does not match the AggregateID")
  {.cast(gcsafe).}:
    let pubkey = testKey().pubkey
  if not verify_aggregate_header_signature(
      testFork, genesisRoot, signed.message, pubkey, signed.signature):
    return err("invalid aggregator signature")
  ok signed.message.proof_chunks_root

proc acceptId(
    topic: string, id: PqAggregateId): PqWoofVerdict {.gcsafe, raises: [].} =
  PqWoofVerdict.Accept

proc newTestNode(
    validateId: PqWoofIdValidator = acceptId,
    validateHeader: PqWoofHeaderValidator = acceptHeader
): TestNode {.raises: [LPError].} =
  let
    rng = newRng()
    switch = SwitchBuilder.new()
      .withRng(rng)
      .withAddress(MultiAddress.init("/ip4/127.0.0.1/tcp/0").tryGet())
      .withTcpTransport()
      .withMplex()
      .withNoise()
      .build()
    node = TestNode(
      switch: switch,
      woof: newPqWoof(switch, maxPeers = 10, rng = rng),
      events: newAsyncQueue[PqWoofEvent]())
  proc onEvent(event: PqWoofEvent) {.gcsafe, raises: [].} =
    try:
      node.events.addLastNoWait(event)
    except AsyncQueueFullError:
      raiseAssert "an unbounded queue is never full"
  node.woof.init(validateId, validateHeader, onEvent, rng)
  node

proc start(nodes: seq[TestNode]) {.async.} =
  for node in nodes:
    await node.switch.start()
    await node.woof.start()
    node.woof.subscribe(topic).expect("subscribed")

proc stop(nodes: seq[TestNode]) {.async.} =
  for node in nodes:
    await node.woof.stop()
    await node.switch.stop()

proc connect(a, b: TestNode) {.async.} =
  await a.switch.connect(b.switch.peerInfo.peerId, b.switch.peerInfo.addrs)

proc waitSubscribers(node: TestNode, count: int) {.async.} =
  ## Waggle opens the topic streams once connections are up
  for _ in 0 ..< 200:
    if node.woof.subscribers(topic).len >= count:
      return
    await sleepAsync(10.milliseconds)
  doAssert false, "peers did not subscribe"

proc nextEvent(node: TestNode): Future[PqWoofEvent] {.async.} =
  let event = node.events.popFirst()
  if not await event.withTimeout(5.seconds):
    doAssert false, "no WOOF event"
  event.read()

proc idOf(signed: pq.SignedAggregateHeader): PqAggregateId =
  PqAggregateId(
    slot: signed.message.aggregate.data.slot.uint64,
    aggregatorIndex: signed.message.aggregator_index,
    headerRoot: hash_tree_root(signed.message))

suite "PQ WOOF (EIP-8529): dissemination over Waggle":
  asyncTest "A proof reaches every node through one that did not make it":
    # aggregator - relay - far: the relay only announces and serves the
    # chunks it gets, and the far node pulls them
    let
      nodes = @[newTestNode(), newTestNode(), newTestNode()]
      proof = testProof(200_000)
      signed = sign(testHeader(proof))
    await nodes.start()
    await connect(nodes[0], nodes[1])
    await connect(nodes[1], nodes[2])
    await nodes[0].waitSubscribers(1)
    await nodes[1].waitSubscribers(2)
    await nodes[2].waitSubscribers(1)

    let sent = nodes[0].woof.publish(
      topic, signed.idOf, SSZ.encode(signed), proof).expect("published")
    check sent > 0

    for node in nodes[1 .. 2]:
      let event = await node.nextEvent()
      check:
        event.kind == PqWoofEventKind.Completed
        event.topic == topic
        event.id == signed.idOf
        event.proof == proof
        node.woof.heldChunks(topic, signed.idOf) == PqTotalProofChunks
    await nodes.stop()

  asyncTest "A header with an invalid signature penalizes its sender":
    let
      nodes = @[newTestNode(), newTestNode()]
      proof = testProof(20_000)
    var signed = sign(testHeader(proof))
    signed.signature.blob[100] = signed.signature.blob[100] xor 1
    await nodes.start()
    await connect(nodes[0], nodes[1])
    await nodes[0].waitSubscribers(1)

    discard nodes[0].woof.publish(
      topic, signed.idOf, SSZ.encode(signed), proof).expect("published")
    let event = await nodes[1].nextEvent()
    check:
      event.kind == PqWoofEventKind.Rejected
      event.penalize
      event.peerId == nodes[0].switch.peerInfo.peerId
      event.reason == "invalid aggregator signature"
      nodes[1].woof.heldChunks(topic, signed.idOf) == 0
    await nodes.stop()

  asyncTest "Headers that cannot be checked yet do not penalize":
    proc unknownBlock(
        topic: string, id: PqAggregateId, data: seq[byte]
    ): Result[Eth2Digest, string] {.gcsafe, raises: [].} =
      err(PqWoofIgnorePrefix & "AttestationData: block")
    let
      nodes = @[newTestNode(), newTestNode(validateHeader = unknownBlock)]
      proof = testProof(20_000)
      signed = sign(testHeader(proof))
    await nodes.start()
    await connect(nodes[0], nodes[1])
    await nodes[0].waitSubscribers(1)

    discard nodes[0].woof.publish(
      topic, signed.idOf, SSZ.encode(signed), proof).expect("published")
    let event = await nodes[1].nextEvent()
    check:
      event.kind == PqWoofEventKind.Rejected
      not event.penalize
      nodes[1].woof.heldChunks(topic, signed.idOf) == 0
    await nodes.stop()

  asyncTest "Aggregates of no aggregator are rejected, stale ones ignored":
    proc notAggregator(
        topic: string, id: PqAggregateId): PqWoofVerdict {.gcsafe, raises: [].} =
      if id.slot == testSlot.uint64: PqWoofVerdict.Reject
      else: PqWoofVerdict.Ignore
    let
      nodes = @[newTestNode(), newTestNode(validateId = notAggregator)]
      proof = testProof(20_000)
      signed = sign(testHeader(proof))
      stale = block:
        var header = testHeader(proof)
        header.aggregate.data.slot = testSlot - 10
        pq.SignedAggregateHeader(message: header)
    await nodes.start()
    await connect(nodes[0], nodes[1])
    await nodes[0].waitSubscribers(1)

    discard nodes[0].woof.publish(
      topic, stale.idOf, SSZ.encode(stale), proof).expect("published")
    discard nodes[0].woof.publish(
      topic, signed.idOf, SSZ.encode(signed), proof).expect("published")
    let event = await nodes[1].nextEvent()
    check:
      event.kind == PqWoofEventKind.Rejected
      event.penalize
      event.id == signed.idOf
      not nodes[1].woof.isTracked(topic, stale.idOf)
      not nodes[1].woof.isTracked(topic, signed.idOf)
    await nodes.stop()

  asyncTest "Aggregates are forgotten with their slot":
    let
      nodes = @[newTestNode(), newTestNode()]
      proof = testProof(10_000)
      signed = sign(testHeader(proof))
    await nodes.start()
    await connect(nodes[0], nodes[1])
    await nodes[0].waitSubscribers(1)
    discard nodes[0].woof.publish(
      topic, signed.idOf, SSZ.encode(signed), proof).expect("published")
    check (await nodes[1].nextEvent()).kind == PqWoofEventKind.Completed
    check:
      nodes[1].woof.isTracked(topic, signed.idOf)
      nodes[1].woof.prune(topic, testSlot.uint64) == 0
      nodes[1].woof.prune(topic, testSlot.uint64 + 1) == 1
      not nodes[1].woof.isTracked(topic, signed.idOf)
    await nodes.stop()
