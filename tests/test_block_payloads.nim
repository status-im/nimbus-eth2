# beacon_chain
# Copyright (c) 2024-2027 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [].}
{.used.}

import
  unittest2,
  ../beacon_chain/[beacon_chain_db, beacon_node],
  ../beacon_chain/consensus_object_pools/block_pools_types,
  ../beacon_chain/spec/state_transition,
  ../beacon_chain/spec/eth2_apis/eth2_rest_serialization,
  ../beacon_chain/validators/block_payloads,
  ./testblockutil

from chronos/unittest2/asynctests import asyncTest
from std/sequtils import concat, mapIt, newSeqWith, toSeq
from std/strutils import toHex
from stew/assign2 import assign
from stew/endians2 import toBytesLE
from ../beacon_chain/el/engine_api_conversions import asEngineExecutionRequests
from ../beacon_chain/spec/beaconstate import
  get_beacon_committee, get_beacon_proposer_index, get_initial_beacon_block
from ../beacon_chain/spec/helpers import GWEI_TO_WEI, computeRequestsHash
from ../beacon_chain/spec/signatures import
  get_attestation_signature, get_block_signature,
  get_execution_payload_envelope_signature
from ./consensus_spec/fixtures_utils import genesisTestRuntimeConfig
from ./teststateutil import initGenesisState

func gweiToWei(gwei: uint64): UInt256 =
  gwei.u256 * GWEI_TO_WEI.u256

suite "Beacon validators test suite":
  test "builderBetterBid(builderBoostFactor) test":
    const TestVectors =
      [
        (
          # zero comparison
          "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
          "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
          0'u64,
          false
        ),
        (
          # less or equal
          "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
          "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
          100'u64,
          true
        ),
        (
          # overflow #1
          "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
          "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
          101'u64,
          true
        ),
        (
          # overflow #2
          "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
          "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
          0xffffffffffffffff'u64,
          true
        ),
        (
          "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe",
          "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
          0'u64,
          false
        ),
        (
          # less
          "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe",
          "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
          100'u64,
          false
        ),
        (
          # overflow #1
          "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe",
          "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
          101'u64,
          true
        ),
        (
          # overflow #2
          "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe",
          "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
          0xffffffffffffffff'u64,
          true
        ),
        (
          # zeros
          "0",
          "0",
          0'u64,
          false
        ),
        (
          # 10 * (50 div 100) < 6
          "a",
          "6",
          50'u64,
          false
        ),
        (
          # 10 * (50 div 100) >= 5
          "a",
          "5",
          50'u64,
          true
        ),
        (
          # 5 * (150 div 100) < 8
          "5",
          "8",
          150'u64,
          false
        ),
        (
          # 5 * (150 div 100) >= 7
          "5",
          "7",
          150'u64,
          true
        ),
      ]

    for index, vector in TestVectors.pairs():
      let
        builderValue = strictParse(vector[0], UInt256, 16).get()
        engineValue = Wei(strictParse(vector[1], UInt256, 16).get())
      check builderBetterBid(vector[2], builderValue, engineValue) == vector[3]

  test "builderBetterBid(localBlockValueBoost) with Gwei-to-Wei conversion":
    # Simulates P2P bid selection: bid value is in Gwei, engine value in Wei
    # builder bid of 1 Gwei vs engine value of 0 Wei, bid wins (default 10% boost)
    check builderBetterBid(
      10'u8, gweiToWei(1), Wei(0.u256)) == true

    # builder bid of 100 Gwei vs engine value of 100 Gwei in Wei, bid loses (110 > 100)
    check builderBetterBid(
      10'u8, gweiToWei(100), gweiToWei(100)) == false

    # builder bid of 111 Gwei vs engine value of 100 Gwei, bid wins (111 > 110)
    check builderBetterBid(
      10'u8, gweiToWei(111), gweiToWei(100)) == true

    # builder bid of 109 Gwei vs engine value of 100 Gwei, bid loses (109 < 110)
    check builderBetterBid(
      10'u8, gweiToWei(109), gweiToWei(100)) == false

    # Zero boost, bid should exceed engine value
    check builderBetterBid(
      0'u8, gweiToWei(100), gweiToWei(100)) == false
    check builderBetterBid(
      0'u8, gweiToWei(101), gweiToWei(100)) == true

    # Max boost (255%), bid needs to be very high
    check builderBetterBid(
      255'u8, gweiToWei(100), gweiToWei(100)) == false
    check builderBetterBid(
      255'u8, gweiToWei(356), gweiToWei(100)) == true

  # https://github.com/ethereum/consensus-specs/blob/v1.7.5/specs/izar/validator.md#parent-execution-requests
  test "getParentExecutionRequests":
    let cfg = block:
      var res = defaultRuntimeConfig
      res.GLOAS_FORK_EPOCH = 1.Epoch
      res.HEZE_FORK_EPOCH = 2.Epoch
      res.IZAR_FORK_EPOCH = 3.Epoch
      res
    let
      db = BeaconChainDB.new("", cfg, inMemory = true)
      dag = ChainDAGRef(cfg: cfg, db: db)

      preGloasParent = BlockId(
        slot: cfg.GLOAS_FORK_EPOCH.start_slot - 1, root: eth2digest([0'u8]))
      gloasParent = BlockId(
        slot: cfg.HEZE_FORK_EPOCH.start_slot - 1, root: eth2digest([1'u8]))
      hezeParent = BlockId(
        slot: cfg.IZAR_FORK_EPOCH.start_slot - 1, root: eth2digest([2'u8]))
      izarParent = BlockId(
        slot: cfg.IZAR_FORK_EPOCH.start_slot, root: eth2digest([3'u8]))

      gloasRequests = gloas.ExecutionRequests(
        deposits: @[DepositRequest(index: 1)],
        withdrawals: @[WithdrawalRequest(amount: 2.Gwei)],
        consolidations: @[default(ConsolidationRequest)],
        builder_deposits: @[gloas.BuilderDepositRequest(amount: 3.Gwei)],
        builder_exits: @[default(BuilderExitRequest)])
      gloasRequestsInHeze = heze.ExecutionRequests(
        deposits: gloasRequests.deposits,
        withdrawals: gloasRequests.withdrawals,
        consolidations: gloasRequests.consolidations,
        builder_deposits: gloasRequests.builder_deposits,
        builder_exits: gloasRequests.builder_exits)
      hezeRequests = block:
        var res = gloasRequestsInHeze
        res.validator_pq_registrations =
          @[default(ValidatorPQRegistrationRequest)]
        res.builder_pq_registrations = @[default(BuilderPQRegistrationRequest)]
        res
      hezeRequestsInIzar = izar.ExecutionRequests(
        deposits: hezeRequests.deposits,
        withdrawals: hezeRequests.withdrawals,
        consolidations: hezeRequests.consolidations,
        legacy_builder_deposits: hezeRequests.builder_deposits,
        builder_exits: hezeRequests.builder_exits,
        validator_pq_registrations: hezeRequests.validator_pq_registrations,
        builder_pq_registrations: hezeRequests.builder_pq_registrations)
      izarRequests = block:
        var res = hezeRequestsInIzar
        res.validator_deposits = @[izar.ValidatorDepositRequest(amount: 4.Gwei)]
        res.builder_deposits = @[izar.BuilderDepositRequest(amount: 5.Gwei)]
        res

    template put(
        consensusFork: static ConsensusFork, parent: BlockId,
        requests: untyped) =
      db.putExecutionPayloadEnvelope(
        consensusFork.SignedExecutionPayloadEnvelope(
          message: consensusFork.ExecutionPayloadEnvelope(
            execution_requests: requests, beacon_block_root: parent.root)))

    check:
      dag.getParentExecutionRequests(
        ConsensusFork.Izar, preGloasParent).get ==
        static(default(izar.ExecutionRequests))
      dag.getParentExecutionRequests(ConsensusFork.Izar, hezeParent).isNone
      dag.getParentExecutionRequests(ConsensusFork.Izar, izarParent).isNone

    put(ConsensusFork.Gloas, gloasParent, gloasRequests)
    put(ConsensusFork.Heze, hezeParent, hezeRequests)
    put(ConsensusFork.Izar, izarParent, izarRequests)

    check:
      dag.getParentExecutionRequests(
        ConsensusFork.Gloas, gloasParent).get == gloasRequests
      dag.getParentExecutionRequests(
        ConsensusFork.Heze, gloasParent).get == gloasRequestsInHeze
      dag.getParentExecutionRequests(
        ConsensusFork.Heze, hezeParent).get == hezeRequests
      dag.getParentExecutionRequests(
        ConsensusFork.Izar, hezeParent).get == hezeRequestsInIzar
      dag.getParentExecutionRequests(
        ConsensusFork.Izar, izarParent).get == izarRequests

  test "checkProposerPreferences":
    const parentGasLimit = 60_000_000'u64
    let
      feeRecipient = ExecutionAddress.fromHex(
        "0x00000000000000000000000000000000000000aa")
      preferences = ProposerPreferences(
        fee_recipient: feeRecipient, target_gas_limit: parentGasLimit)
      bid = gloas.ExecutionPayloadBid(
        fee_recipient: feeRecipient, gas_limit: parentGasLimit)

    check bid.checkProposerPreferences(
      preferences, Opt.some(parentGasLimit)).isOk

    # fee recipient mismatch
    var otherRecipient = bid
    otherRecipient.fee_recipient = ExecutionAddress.fromHex(
      "0x00000000000000000000000000000000000000bb")
    check otherRecipient.checkProposerPreferences(
      preferences, Opt.some(parentGasLimit)).isErr

    # incompatible gas limit
    var otherGasLimit = bid
    otherGasLimit.gas_limit = parentGasLimit + 1
    check otherGasLimit.checkProposerPreferences(
      preferences, Opt.some(parentGasLimit)).isErr

suite "Izar execution requests":
  func decode(
      consensusFork: static ConsensusFork, encoded: seq[seq[byte]]): auto =
    decodePayloadRequests(
      consensusFork,
      gloas.ExecutionPayloadForSigning(executionRequests: encoded))

  func filled(T: type, value: byte): T =
    var res: T
    for b in distinctBase(res.data).mitems:
      b = value
    res

  const amount = 32_000_000_000.Gwei
  let
    validator = izar.ValidatorDepositRequest(
      pubkey: XMSSPubkey.filled(0x11),
      vrf_root: VRFRoot.filled(0x22),
      execution_address: ExecutionAddress.filled(0x33),
      max_effective_balance: 512_000_000_000.Gwei,
      amount: amount)
    builder = izar.BuilderDepositRequest(
      pubkey: XMSSPubkey.filled(0x11),
      execution_address: ExecutionAddress.filled(0x33),
      amount: amount)
    legacy = izar.LegacyBuilderDepositRequest(amount: amount)

  # https://github.com/ethereum/consensus-specs/blob/v1.7.5/tests/core/pyspec/eth_consensus_specs/test/izar/unittests/test_execution_requests.py
  test "Deposit request encoding":
    const
      key = newSeqWith(40, 0x11'u8)
      root = newSeqWith(40, 0x22'u8)
      address = newSeqWith(20, 0x33'u8)
    let
      value = @(amount.uint64.toBytesLE())
      record = key & root & address & @(512_000_000_000'u64.toBytesLE()) & value
      encoded = @[
        @[0x07'u8] & record & record, @[0x08'u8] & key & address & value]
    var requests = izar.ExecutionRequests(
      validator_deposits: @[validator, validator], builder_deposits: @[builder])
    check:
      requests.asEngineExecutionRequests() == encoded
      ConsensusFork.Izar.decode(encoded).get == requests
      ConsensusFork.Izar.decode(@[encoded[1], encoded[0]]).isErr
      ConsensusFork.Izar.decode(@[encoded[0], encoded[0]]).isErr
      ConsensusFork.Heze.decode(@[encoded[0]]).isErr
      ConsensusFork.Heze.decode(@[encoded[1]]).isErr

    requests.legacy_builder_deposits = @[legacy]
    let mixed = @[@[0x03'u8] & SSZ.encode(legacy)] & encoded
    check:
      requests.asEngineExecutionRequests() == mixed
      ConsensusFork.Izar.decode(mixed).get == requests

  test "Deposit request bounds":
    for (prefix, size, limit) in [
        (0x03'u8, 184, MAX_LEGACY_BUILDER_DEPOSIT_REQUESTS_PER_PAYLOAD),
        (0x07'u8, 116, MAX_VALIDATOR_DEPOSIT_REQUESTS_PER_PAYLOAD),
        (0x08'u8, 68, MAX_BUILDER_DEPOSIT_REQUESTS_PER_PAYLOAD)]:
      template encoded(len: int): seq[seq[byte]] =
        @[@[prefix] & newSeq[byte](len)]
      check:
        ConsensusFork.Izar.decode(encoded(size * limit.int)).get
          .asEngineExecutionRequests() == encoded(size * limit.int)
        ConsensusFork.Izar.decode(encoded(size - 1)).isErr
        ConsensusFork.Izar.decode(encoded(size * (limit.int + 1))).isErr

  test "All request types":
    let
      requests = izar.ExecutionRequests(
        deposits: @[DepositRequest(index: 1)],
        withdrawals: @[WithdrawalRequest(amount: 2.Gwei)],
        consolidations: @[default(ConsolidationRequest)],
        legacy_builder_deposits: @[legacy],
        builder_exits: @[default(BuilderExitRequest)],
        validator_pq_registrations: @[default(ValidatorPQRegistrationRequest)],
        builder_pq_registrations: @[default(BuilderPQRegistrationRequest)],
        validator_deposits: @[validator],
        builder_deposits: @[builder])
      encoded = requests.asEngineExecutionRequests()
      requestsHash = eth2digest(concat(encoded.mapIt(@(eth2digest(it).data))))
    check:
      encoded.mapIt(it[0]) == toSeq(0'u8 .. 8'u8)
      ConsensusFork.Izar.decode(encoded).get == requests
      requests.computeRequestsHash().data == requestsHash.data

suite "Izar block production":
  setup:
    const
      numValidators = SLOTS_PER_EPOCH
      izarEpoch = Epoch(1)
    let
      cfg = block:
        var cfg = genesisTestRuntimeConfig(ConsensusFork.Heze)
        cfg.IZAR_FORK_EPOCH = izarEpoch
        cfg
      state = initGenesisState(cfg, numValidators)
    var
      cache: StateCache
      info: ForkedEpochInfo

    block:
      template genesis: untyped = state[].hezeData
      # Tell the payload of genesis, that no block extends, from no payload
      genesis.data.latest_execution_payload_bid.block_hash.data[0] = 1
      genesis.data.latest_execution_payload_bid.parent_block_hash.data[0] = 2
      assign(
        genesis.data.latest_block_hash,
        genesis.data.latest_execution_payload_bid.parent_block_hash)
      assign(
        genesis.data.latest_block_header.body_root,
        hash_tree_root(get_initial_beacon_block(genesis).message.body))
      for i in 0'u64 ..< numValidators:
        var registration = heze.ValidatorPQRegistration(
          validator_index: i, target_index: i, slot: GENESIS_SLOT)
        template pq_data: untyped = registration.pq_data.data
        assign(pq_data.toOpenArray(0, 39), MockXmssPubKeys[i].data)
        assign(pq_data.toOpenArray(40, 79), get_vrf_root(i).data)
        check genesis.data.validator_pq_registrations.add registration
      assign(genesis.root, hash_tree_root(genesis.data))

    proc initNode(
        state: ForkedHashedBeaconState,
        genesisBlock: heze.TrustedSignedBeaconBlock): BeaconNode =
      let db = BeaconChainDB.new("", cfg, inMemory = true)
      db.putBlock(genesisBlock)
      ChainDAGRef.preInit(db, state)
      let
        dag = init(
          ChainDAGRef, cfg, db, newClone(ValidatorMonitor.init(cfg)), {})
        quarantine = newClone(Quarantine.init(cfg))
        attestationPool = newClone(AttestationPool.init(dag, quarantine))
        elManager = new ELManager
        dynamicFeeRecipientsStore = newClone(DynamicFeeRecipientsStore.init())
      BeaconNode(
        dag: dag,
        attestationPool: attestationPool,
        validatorChangePool: newClone(
          ValidatorChangePool.init(dag, attestationPool)),
        elManager: elManager,
        processor: new Eth2Processor,
        dynamicFeeRecipientsStore: dynamicFeeRecipientsStore,
        consensusManager: ConsensusManager.new(
          dag, attestationPool, quarantine, elManager,
          static(default(ActionTracker)),
          dynamicFeeRecipientsStore, "", Opt.none(Eth1Address),
          defaultGasLimit))

    let genesisBlock = get_initial_beacon_block(state[].hezeData)
    template izarState: untyped = state[].izarData

  test "Engine blocks and their envelopes are valid":
    let
      node = initNode(state[], genesisBlock)
      dag = node.dag

    proc propose(
        execution_requests, parent_execution_requests: izar.ExecutionRequests,
        shouldExtendPayload: bool): izar.BeaconBlock =
      let preState = assignClone(state[])
      if shouldExtendPayload:
        check apply_parent_execution_payload(
          cfg, izarState.data, parent_execution_requests, cache).isOk
      let
        slot = state[].slot
        proposer = get_beacon_proposer_index(izarState.data, cache, slot).get
        eps = makeExecutionPayloadForSigning(
          cfg, ConsensusFork.Izar, izarState.data,
          static(default(testblockutil.BlobsBundle)), execution_requests,
          shouldExtendPayload)
        blck = node.makeEngineBlock(
          ConsensusFork.Izar, izarState, cache, proposer,
          get_vrf_proof(proposer, slot), static(default(GraffitiBytes)),
          dag.head, slot, eps, execution_requests, parent_execution_requests,
          if shouldExtendPayload: {skipApplyParentExecutionPayload} else: {}
        ).expect("block").blck
        blockRoot = hash_tree_root(blck)
        privKey = MockXmssPrivKeys[proposer.uint64]
        signedBlock = izar.SignedBeaconBlock(
          message: blck,
          signature: get_block_signature(
            state[].fork, dag.genesis_validators_root, slot, blockRoot, privKey,
            0).expect("unused leaf"),
          root: blockRoot)
      check state_transition_block(
        cfg, preState[], signedBlock, cache, {}, noRollback).isOk

      let
        envelope = makeExecutionPayloadEnvelope(
          ConsensusFork.Izar, eps, execution_requests, blockRoot,
          blck.parent_root)
        signedEnvelope = izar.SignedExecutionPayloadEnvelope(
          message: envelope,
          signature: get_execution_payload_envelope_signature(
            state[].fork, dag.genesis_validators_root, slot.epoch, envelope,
            privKey, 1).expect("unused leaf"))
      check verify_execution_payload_envelope(
        cfg.timeParams, state[].fork, izarState, signedEnvelope,
        dag.genesis_validators_root).isOk
      blck

    check process_slots(
      cfg, state[], izarEpoch.start_slot + 1, cache, info, {}).isOk

    let
      voter = get_beacon_committee(
        state[], state[].slot, 0.CommitteeIndex, cache)[0].uint64
      data = makeAttestationData(
        state[], state[].slot, 0.CommitteeIndex, state[].latest_block_root)
    node.attestationPool[].addAttestation(
      izar.SingleAttestation(
        attester_index: voter,
        data: data,
        signature: get_attestation_signature(
          state[].fork, dag.genesis_validators_root, data,
          MockXmssPrivKeys[voter], 2).expect("unused leaf")),
      MockXmssPubKeys[voter], data.slot.start_beacon_time(cfg.timeParams))

    check process_slots(
      cfg, state[], state[].slot + 1, cache, info, {}).isOk
    let
      requests = izar.ExecutionRequests(
        validator_deposits: @[izar.ValidatorDepositRequest(amount: 1.Gwei)])
      blck = propose(
        requests, static(default(izar.ExecutionRequests)),
        shouldExtendPayload = false)
    check:
      blck.body.attestations.len == 1
      blck.body.signed_execution_payload_bid.message.execution_requests_root ==
        hash_tree_root(requests)

    check process_slots(
      cfg, state[], state[].slot + 1, cache, info, {}).isOk
    let child = propose(
      static(default(izar.ExecutionRequests)), requests,
      shouldExtendPayload = true)
    check:
      child.parent_root == hash_tree_root(blck)
      child.body.parent_execution_requests == requests

  asyncTest "Payload preparation for the next proposer":
    const prepared = Eth1Address.fromHex(
      "0x00000000000000000000000000000000000000aa")
    check process_slots(
      cfg, state[], izarEpoch.start_slot, cache, info, {}).isOk
    for i in 0'u64 ..< numValidators:
      assign(
        izarState.data.validators.mitem(i).execution_address,
        Eth1Address.fromHex("0x" & toHex(i + 1, 40)))
    assign(izarState.root, hash_tree_root(izarState.data))

    let
      node = initNode(state[], genesisBlock)
      dag = node.dag
      slot = state[].slot + 1
      proposer = dag.getProposerIndex(dag.head, slot).expect("proposer")
      validator = izarState.data.validators.item(proposer)
      deadline = sleepAsync(chronos.seconds(10))
    check:
      node.consensusManager[].getFeeRecipient(
        validator.pubkey, Opt.some(proposer), slot.epoch) ==
          validator.execution_address
      node.consensusManager[].getGasLimit(validator.pubkey) == defaultGasLimit

    dag.head.markExecutionValid(true)
    check node.dynamicFeeRecipientsStore[].addMapping(
      proposer, prepared, slot.epoch)
    var attributes: seq[RestPayloadAttributes]
    dag.setPayloadAttributesCb(proc(data: EventPayloadAttributesObject) =
      attributes.add data.data.payload_attributes)
    await node.consensusManager.prepareNextSlot(
      slot, Opt.none(ProposerPreferences), deadline)
    await deadline.cancelAndWait()
    check:
      attributes.len == 1
      attributes[0].suggested_fee_recipient == prepared
      attributes[0].target_gas_limit == defaultGasLimit

    let res = await node.makeBlockAndMaybeEnvelopeForHeadAndSlot(
      ConsensusFork.Izar, proposer, get_vrf_proof(proposer, slot),
      static(default(GraffitiBytes)), dag.head, slot,
      static(default(gloas_mev.BuilderConfig)))
    check res.error == "Engine payload is not available"
