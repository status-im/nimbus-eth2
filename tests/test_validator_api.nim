# beacon_chain
# Copyright (c) 2026-2027 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}
{.used.}

import
  std/[sequtils, strutils],
  stew/byteutils,
  results, chronos, presto, taskpools, unittest2,
  chronos/apps/http/httpclient,
  chronos/unittest2/asynctests,
  ../beacon_chain/spec/[
    beaconstate, crypto, eth2_ssz_serialization, forks, signatures,
    state_transition],
  ../beacon_chain/spec/mev/gloas_mev,
  ../beacon_chain/consensus_object_pools/[
    attestation_pool, block_clearance, block_quarantine, blockchain_dag,
    consensus_manager, execution_payload_pool, payload_attestation_pool,
    sync_committee_msg_pool, validator_change_pool],
  ../beacon_chain/gossip_processing/eth2_processor,
  ../beacon_chain/rpc/[rest_utils, rest_validator_api],
  ../beacon_chain/validators/[action_tracker, block_payloads],
  ../beacon_chain/[beacon_chain_db, beacon_node],
  ./[testblockutil, testdbutil, teststateutil]

from ../beacon_chain/spec/eth2_apis/dynamic_fee_recipients import
  DynamicFeeRecipientsStore, init
from ../beacon_chain/spec/validator import payloadFailSafeInEffect
from ./consensus_spec/fixtures_utils import genesisTestRuntimeConfig
from ./testbcutil import addHeadBlock

proc testSuite() =
  suite "Builder preferences REST API test suite":
    const
      BuilderBadRequestMessage = "Auth slot has already passed"
      BuilderUnauthorizedMessage = "Invalid auth signature"
      BuilderInternalErrorMessage = "Builder is unavailable"

    type
      MockBehavior {.pure.} = enum
        Accept, BadRequest, Unauthorized, InternalError

      ReceivedSubmission = object
        proposerPubkey: ValidatorPubKey
        consensusVersion: string
        body: BuilderPreferencesRequest

      MockBuilderRef = ref object
        overrides: seq[(ValidatorPubKey, MockBehavior)]
        received: seq[ReceivedSubmission]

      RawResponse = object
        status: int
        data: seq[byte]

    let
      pubkey1 = ValidatorPubKey.fromHex(
        "0x000000000000000000000000000000000000000000000000" &
        "000000000000000000000000000000000000000000000001").expect("pubkey")
      pubkey2 = ValidatorPubKey.fromHex(
        "0x000000000000000000000000000000000000000000000000" &
        "000000000000000000000000000000000000000000000002").expect("pubkey")
      pubkey3 = ValidatorPubKey.fromHex(
        "0x000000000000000000000000000000000000000000000000" &
        "000000000000000000000000000000000000000000000003").expect("pubkey")
      pubkey4 = ValidatorPubKey.fromHex(
        "0x000000000000000000000000000000000000000000000000" &
        "000000000000000000000000000000000000000000000004").expect("pubkey")
      # The builder is mocked and never verifies it, so any 96 bytes will do.
      mockSignature =
        ValidatorSig.fromHex("0x" & "ab".repeat(96)).expect("signature")

    proc makeEntry(
        proposerPubkey: ValidatorPubKey,
        url: string,
        maxExecutionPayment: Gwei,
        authData: openArray[byte]
    ): RestBuilderPreferencesEntry =
      RestBuilderPreferencesEntry(
        proposer_pubkey: proposerPubkey,
        url: BuilderUrlString.init(url),
        auth: SignedBuilderRequestAuth(
          message: BuilderRequestAuth(
            data: BuilderRequestAuthData.init(@authData),
            slot: Slot(1_000_000)),
          signature: mockSignature),
        max_execution_payment: maxExecutionPayment)

    proc encodeEntries(
        entries: openArray[RestBuilderPreferencesEntry], contentType: MediaType
    ): seq[byte] =
      if contentType == ApplicationJsonMediaType:
        try:
          RestJson.encode(@entries).toBytes()
        except SerializationError as exc:
          raiseAssert "Unable to encode JSON body: " & exc.msg
      elif contentType == OctetStreamMediaType:
        SSZ.encode(RestBuilderPreferencesEntryList.init(@entries))
      else:
        raiseAssert "Unsupported content type: " & $contentType

    proc behaviorFor(
        builder: MockBuilderRef, pubkey: ValidatorPubKey): MockBehavior =
      for (key, behavior) in builder.overrides:
        if key == pubkey:
          return behavior
      MockBehavior.Accept

    proc clear(builder: MockBuilderRef) =
      builder.overrides.setLen(0)
      builder.received.setLen(0)

    proc findSubmission(
        builder: MockBuilderRef, pubkey: ValidatorPubKey
    ): Opt[ReceivedSubmission] =
      for item in builder.received:
        if item.proposerPubkey == pubkey:
          return Opt.some(item)
      Opt.none(ReceivedSubmission)

    proc setupMockBuilderAPI(router: var RestRouter, builder: MockBuilderRef) =
      # https://github.com/ethereum/builder-specs/blob/5aef563dc3532a5009fef02bae97ca563ec28e5b/apis/builder/builder_preferences.yaml
      router.api2(MethodPost,
                  "/eth/v1/builder/builder_preferences/{proposer_pubkey}") do (
          proposer_pubkey: ValidatorPubKey,
          contentBody: Option[ContentBody]) -> RestApiResponse:
        let
          pubkey = proposer_pubkey.valueOr:
            return RestApiResponse.jsonError(
              Http400, "Invalid proposer_pubkey", $error)
          consensusVersion = request.headers.getString("eth-consensus-version")
        if contentBody.isNone():
          return RestApiResponse.jsonError(Http400, EmptyRequestBodyError)
        let body = decodeBodyJsonOrSsz(
            BuilderPreferencesRequest, contentBody.get()).valueOr:
          return RestApiResponse.jsonError(error)

        builder.received.add(ReceivedSubmission(
          proposerPubkey: pubkey, consensusVersion: consensusVersion,
          body: body))

        case builder.behaviorFor(pubkey)
        of MockBehavior.Accept:
          RestApiResponse.response(Http202)
        of MockBehavior.BadRequest:
          RestApiResponse.jsonError(Http400, BuilderBadRequestMessage)
        of MockBehavior.Unauthorized:
          RestApiResponse.jsonError(Http401, BuilderUnauthorizedMessage)
        of MockBehavior.InternalError:
          RestApiResponse.jsonError(Http500, BuilderInternalErrorMessage)

    proc startServer(router: RestRouter): (RestServerRef, string) =
      let
        bindAddress =
          try:
            initTAddress("127.0.0.1", Port(0))
          except TransportAddressError as exc:
            raiseAssert "Unexpected error, reason " & $exc.msg
        server = RestServerRef.new(router, bindAddress).valueOr:
          raiseAssert "Unable to establish REST server, reason " & $error
      server.start()
      (server, "http://" & $server.localAddress())

    proc postBuilderPreferences(
        session: HttpSessionRef,
        baseUri: string,
        body: seq[byte],
        contentType: MediaType,
        consensusFork = Opt.some(ConsensusFork.Gloas)
    ): Future[RawResponse] {.async: (raises: [CancelledError, HttpError]).} =
      var headers: seq[HttpHeaderTuple] = @[("Content-Type", $contentType)]
      if consensusFork.isSome():
        headers.add(("Eth-Consensus-Version", consensusFork.get().toString()))
      let
        httpAddress = getHttpAddress(
            baseUri & "/eth/v1/validator/builder_preferences").valueOr:
          raiseAssert "Unable to create HTTP address: " & $error
        request = HttpClientRequestRef.new(
          session, httpAddress, MethodPost, headers = headers, body = body)
      try:
        let response = await request.send()
        try:
          let data = await response.getBodyBytes()
          RawResponse(
            status: response.status,
            data: data)
        finally:
          await response.closeWait()
      finally:
        await request.closeWait()

    proc decodeIndexedError(response: RawResponse): RestIndexedErrorMessage =
      try:
        RestJson.decode(response.data, RestIndexedErrorMessage)
      except SerializationError as exc:
        raiseAssert "Unable to decode indexed error: " & exc.msg &
                    ", body: " & string.fromBytes(response.data)

    proc decodeError(response: RawResponse): RestErrorMessage =
      try:
        RestJson.decode(response.data, RestErrorMessage)
      except SerializationError as exc:
        raiseAssert "Unable to decode error: " & exc.msg &
                    ", body: " & string.fromBytes(response.data)

    let
      builderA = MockBuilderRef()
      builderB = MockBuilderRef()

    var
      builderRouterA = RestRouter.init(proc(p: string, v: string): int = 0)
      builderRouterB = RestRouter.init(proc(p: string, v: string): int = 0)
      nodeRouter = RestRouter.init(proc(p: string, v: string): int = 0)
    builderRouterA.setupMockBuilderAPI(builderA)
    builderRouterB.setupMockBuilderAPI(builderB)
    # The builder preferences handler never touches `node`, so an empty
    # `BeaconNode` is enough here and avoids starting a whole node.
    nodeRouter.installValidatorApiHandlers(BeaconNode())

    let
      (builderServerA, builderUrlA) = startServer(builderRouterA)
      (builderServerB, builderUrlB) = startServer(builderRouterB)
      (nodeServer, nodeUri) = startServer(nodeRouter)

    setup:
      builderA.clear()
      builderB.clear()
      let session = HttpSessionRef.new()

    teardown:
      waitFor session.closeWait()

    template forwardsAllEntriesTest(contentType: MediaType): untyped =
      let
        entries = @[
          makeEntry(pubkey1, builderUrlA, 1_000_000_000.Gwei, [byte 0x01]),
          # Multiple entries may share the same url; each one is submitted.
          makeEntry(
            pubkey2, builderUrlA, 2_000_000_000.Gwei, [byte 0x02, 0x03]),
          makeEntry(pubkey3, builderUrlB, 3_000_000_000.Gwei, [])]
        body = encodeEntries(entries, contentType)
        response = await session.postBuilderPreferences(
          nodeUri, body, contentType)

      check:
        response.status == 200
        builderA.received.len == 2
        builderB.received.len == 1

      for (builder, entry) in [(builderA, entries[0]), (builderA, entries[1]),
                               (builderB, entries[2])]:
        let submission = builder.findSubmission(entry.proposer_pubkey)
        check submission.isSome()
        if submission.isSome():
          let item = submission.get()
          check:
            item.consensusVersion == ConsensusFork.Gloas.toString()
            item.body.preferences.max_execution_payment ==
              entry.max_execution_payment
            # The auth must be forwarded byte-for-byte unchanged.
            SSZ.encode(item.body.auth) == SSZ.encode(entry.auth)

    asyncTest "Entries are forwarded to their builders [json]":
      forwardsAllEntriesTest(ApplicationJsonMediaType)

    asyncTest "Entries are forwarded to their builders [ssz]":
      forwardsAllEntriesTest(OctetStreamMediaType)

    asyncTest "Builder errors are proxied per entry index":
      let entries = @[
        makeEntry(pubkey1, builderUrlA, 1.Gwei, [byte 0x01]),
        makeEntry(pubkey2, builderUrlA, 2.Gwei, [byte 0x02]),
        makeEntry(pubkey3, builderUrlB, 3.Gwei, [byte 0x03]),
        makeEntry(pubkey4, builderUrlB, 4.Gwei, [byte 0x04])]
      builderA.overrides.add((pubkey2, MockBehavior.BadRequest))
      builderB.overrides.add((pubkey3, MockBehavior.Unauthorized))
      builderB.overrides.add((pubkey4, MockBehavior.InternalError))

      let
        contentType = ApplicationJsonMediaType
        body = encodeEntries(entries, contentType)
        response = await session.postBuilderPreferences(
          nodeUri, body, contentType)

      check:
        response.status == 400
        # A failing entry must not stop the other entries being submitted.
        builderA.findSubmission(pubkey1).isSome()
        builderA.findSubmission(pubkey2).isSome()
        builderB.findSubmission(pubkey3).isSome()
        builderB.findSubmission(pubkey4).isSome()

      # Any builder error, whatever its status code, is reported against its
      # entry with the builder's own message.
      let error = decodeIndexedError(response)
      check:
        error.code == 400
        error.message == BuilderPreferencesSubmissionError
        error.failures.len == 3
        error.failures.mapIt(it.index) == @[1, 2, 3]
      if error.failures.len == 3:
        const errMsgPrefix = "submitBuilderPreferences failed with HTTP error code "
        check:
          error.failures[0].message == errMsgPrefix & "400: " & BuilderBadRequestMessage
          error.failures[1].message == errMsgPrefix & "401: " & BuilderUnauthorizedMessage
          error.failures[2].message == errMsgPrefix & "500: " & BuilderInternalErrorMessage

    asyncTest "Invalid builder url is reported per entry index":
      let
        entries = @[
          makeEntry(pubkey1, builderUrlA, 1.Gwei, [byte 0x01]),
          makeEntry(pubkey2, "not a url", 2.Gwei, [byte 0x02])]
        contentType = OctetStreamMediaType
        body = encodeEntries(entries, contentType)
        response = await session.postBuilderPreferences(
          nodeUri, body, contentType)

      check:
        response.status == 400
        builderA.received.len == 1

      let error = decodeIndexedError(response)
      check:
        error.failures.len == 1
        error.failures.mapIt(it.index) == @[1]

    asyncTest "Missing or pre-Gloas Eth-Consensus-Version is rejected":
      let
        entries = @[makeEntry(pubkey1, builderUrlA, 1.Gwei, [])]
        contentType = ApplicationJsonMediaType
        body = encodeEntries(entries, contentType)
        missing = await session.postBuilderPreferences(
          nodeUri, body, contentType, consensusFork = Opt.none(ConsensusFork))
        preGloas = await session.postBuilderPreferences(
          nodeUri, body, contentType,
          consensusFork = Opt.some(ConsensusFork.Fulu))

      check:
        missing.status == 400
        preGloas.status == 400
        decodeError(preGloas).message == UnsupportedForkError
        builderA.received.len == 0

    asyncTest "Empty and malformed request bodies are rejected":
      let
        empty = await session.postBuilderPreferences(
          nodeUri, @[], ApplicationJsonMediaType)
        badJson = await session.postBuilderPreferences(
          nodeUri, "[{\"proposer_pubkey\": 1}]".toBytes(),
          ApplicationJsonMediaType)
        badSsz = await session.postBuilderPreferences(
          nodeUri, @[byte 0x01, 0x02, 0x03], OctetStreamMediaType)

      check:
        empty.status == 400
        badJson.status == 400
        badSsz.status == 400
        builderA.received.len == 0

    asyncTest "Unsupported content type is rejected":
      let
        entries = @[makeEntry(pubkey1, builderUrlA, 1.Gwei, [])]
        body = encodeEntries(entries, ApplicationJsonMediaType)
        response = await session.postBuilderPreferences(
          nodeUri, body, MediaType.init("text/plain"))

      check:
        response.status == 415
        builderA.received.len == 0

    suiteTeardown:
      waitFor nodeServer.stop()
      waitFor builderServerA.stop()
      waitFor builderServerB.stop()
      waitFor nodeServer.closeWait()
      waitFor builderServerA.closeWait()
      waitFor builderServerB.closeWait()

testSuite()

func makeBid(
    state: gloas.HashedBeaconState | heze.HashedBeaconState, value: Gwei,
    parentBlockHash: Eth2Digest,
    privkey: ValidatorPrivKey): gloas.SignedExecutionPayloadBid =
  let
    epoch = state.data.slot.epoch
    message = gloas.ExecutionPayloadBid(
      parent_block_hash: parentBlockHash,
      parent_block_root: state.latest_block_root,
      prev_randao: state.data.get_randao_mix(epoch),
      gas_limit: 30_000_000,
      builder_index: 0,
      slot: state.data.slot,
      value: value,
      execution_requests_root:
        hash_tree_root(default(typeof(state).kind.ExecutionRequests)))
  gloas.SignedExecutionPayloadBid(
    message: message,
    signature: get_execution_payload_bid_signature(
      state.data.fork, state.data.genesis_validators_root,
      epoch, message, privkey).toValidatorSig())

withAll(ConsensusFork):
  when consensusFork in ConsensusFork.Gloas ..< ConsensusFork.Izar:
    suite "Block production without an engine payload - " & $consensusFork:
      setup:
        const builderKey = 100_000
        let
          cfg = genesisTestRuntimeConfig(consensusFork)
          genState = initGenesisState(cfg, SLOTS_PER_EPOCH)
          db = BeaconChainDB.new("", cfg, inMemory = true)
        template genesis: untyped = genState[].forky(consensusFork)
        doAssert genesis.data.builders.add Builder(
          pubkey: MockPrivKeys[builderKey].toPubKey().toPubKey(),
          version: PAYLOAD_BUILDER_VERSION,
          balance: 1_000_000_000_000.Gwei,
          deposit_epoch: GENESIS_EPOCH,
          withdrawable_epoch: FAR_FUTURE_EPOCH)
        genesis.root = hash_tree_root(genesis.data)
        ChainDAGRef.preInit(db, genState[])

        let
          validatorMonitor = newClone(ValidatorMonitor.init(cfg))
          dag = ChainDAGRef.init(cfg, db, validatorMonitor, {})
          quarantine = newClone(Quarantine.init(cfg))
          rng = HmacDrbgContext.new()
        var
          taskpool = Taskpool.new()
          verifier = BatchVerifier.init(rng, taskpool)
          cache: StateCache
          info: ForkedEpochInfo

        proc addBlock(revealPayload: bool) =
          let
            state = assignClone(dag.headState)
            attestations = makeFullElectraAttestations(
              state[], dag.head.root, state[].slot, cache)
          process_slots(
            cfg, state[], state[].slot + 1, cache, info, {}
          ).expect("no failure")
          const nilCallback = OnBlockAdded[consensusFork](nil)
          let
            engineBlock = addTestEngineBlock(
              cfg, consensusFork, state[].forky(consensusFork), cache,
              electraAttestations = attestations,
              should_extend_payload = dag.headPayloadFull)
            added = dag.addHeadBlock(verifier, engineBlock.blck, nilCallback)
          doAssert added.isOk
          if revealPayload:
            doAssert dag.addHeadExecutionPayload(
              engineBlock.blck, engineBlock.envelope,
              OptimisticStatus.valid).isOk
          dag.updateHead(added[], quarantine[], [])
          dag.updateHeadExecutionPayload(revealPayload, headChanged = true)

        # The builder is active once its deposit is finalized
        while dag.finalizedHead.slot.epoch < 2:
          addBlock(revealPayload = true)

        proc produceBlock(
            bids: seq[Gwei], min_bid = 0.Gwei,
            boost = 100'u64
        ): Future[Result[gloas.ExecutionPayloadBid, string]] {.
            async: (raises: [CancelledError]).} =
          let
            slot = dag.head.slot + 1
            proposer = dag.getProposer(dag.head, slot).expect("proposer")
            attestationPool = newClone(AttestationPool.init(dag, quarantine))
            bidPool = newClone(ExecutionPayloadBidPool[
              gloas.SignedExecutionPayloadBid].init(dag))
            elManager = new ELManager  # No engine
            node = BeaconNode(
              dag: dag,
              processor: new Eth2Processor,
              elManager: elManager,
              attestationPool: attestationPool,
              syncCommitteeMsgPool: newClone(
                SyncCommitteeMsgPool.init(rng, cfg)),
              validatorChangePool: newClone(
                ValidatorChangePool.init(dag, attestationPool)),
              executionPayloadBidPool: bidPool,
              payloadAttestationPool: newClone(
                PayloadAttestationPool.init(dag)),
              consensusManager: ConsensusManager.new(
                dag, attestationPool, quarantine, elManager,
                default(ActionTracker),
                newClone(DynamicFeeRecipientsStore.init()), "",
                Opt.some default(Eth1Address), defaultGasLimit))
            state = dag.getProposalState(dag.head, slot, cache).expect("state")
            (blockHash, parentHash) =
              dag.loadExecutionAndParentBlockHash(dag.head)
            parentBlockHash =
              if dag.headPayloadFull: blockHash.get else: parentHash.get
          for value in bids:
            bidPool[].addBid(
              state[].forky(consensusFork).makeBid(
                value, parentBlockHash, MockPrivKeys[builderKey]),
              dag.payloadAvailability(dag.head, parentBlockHash).get,
              slot.start_beacon_time(cfg.timeParams))

          let res = ? await node.makeBlockAndMaybeEnvelopeForHeadAndSlot(
            consensusFork, proposer,
            get_epoch_signature(
              dag.forkAtEpoch(slot.epoch), dag.genesis_validators_root,
              slot.epoch, MockPrivKeys[proposer]).toValidatorSig(),
            default(GraffitiBytes), dag.head, slot,
            gloas_mev.BuilderConfig(
              min_bid: min_bid, builder_boost_factor: boost))
          if res.payloadAvailable or res.blobs.len > 0:
            return err("No payload expected")
          ok(res.blck.body.signed_execution_payload_bid.message)

      teardown:
        taskpool.shutdown()

      asyncTest "The best builder bid is used, for any boost factor":
        for boost in [0'u64, 1, 100, uint64.high]:
          let bid = await produceBlock(
            @[5.Gwei, 7.Gwei, 6.Gwei], boost = boost)
          check:
            bid.isOk
            bid.get.builder_index == 0
            bid.get.value == 7.Gwei

      asyncTest "A builder bid is used after a withheld payload":
        addBlock(revealPayload = false)
        let bid = await produceBlock(@[5.Gwei, 7.Gwei, 6.Gwei])
        check:
          bid.isOk
          bid.get.value == 7.Gwei

      asyncTest "No block without an acceptable builder bid":
        check:
          (await produceBlock(@[])).isErr
          (await produceBlock(@[5.Gwei], min_bid = 6.Gwei)).isErr
          (await produceBlock(@[5.Gwei], min_bid = 5.Gwei)).isOk

      asyncTest "No builder bid is used during the payload failsafe":
        for _ in 0 ..< 5:
          addBlock(revealPayload = false)
        addBlock(revealPayload = true)
        template state: untyped = dag.headState.forky(consensusFork).data
        check:
          payloadFailSafeInEffect(
            cfg, state.execution_payload_availability, state.block_roots.data,
            state.slot)
          (await produceBlock(@[5.Gwei])).isErr
