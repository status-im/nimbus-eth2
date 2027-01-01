# beacon_chain
# Copyright (c) 2027 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}
{.used.}

import
  chronos,
  unittest2,
  taskpools,
  ../beacon_chain/conf,
  ../beacon_chain/spec/[beaconstate, forks, helpers, signatures,
    state_transition],
  ../beacon_chain/gossip_processing/[block_processor, eth2_processor],
  ../beacon_chain/consensus_object_pools/[
    attestation_pool, blockchain_dag, block_quarantine, column_quarantine,
    consensus_manager, envelope_quarantine, payload_attestation_pool,
    spec_cache, validator_change_pool],
  ../beacon_chain/el/el_manager,
  ../beacon_chain/fork_choice/[fork_choice, fork_choice_epbs],
  ./[testblockutil, teststateutil, testutil]

from std/sequtils import toSeq
from stew/assign2 import assign
from ../beacon_chain/spec/eth2_apis/dynamic_fee_recipients import
  DynamicFeeRecipientsStore, init
from ../beacon_chain/validators/action_tracker import ActionTracker
from ../beacon_chain/beacon_chain_db import BeaconChainDB, new
from ./consensus_spec/fixtures_utils import genesisTestRuntimeConfig

suite "Eth2 processor: Izar gossip" & preset():
  setup:
    const
      numValidators = SLOTS_PER_EPOCH
      izarEpoch = Epoch(1)
      headSlot = (izarEpoch + 1).start_slot
    let
      rng = HmacDrbgContext.new()
      cfg = block:
        var cfg = genesisTestRuntimeConfig(ConsensusFork.Heze)
        cfg.IZAR_FORK_EPOCH = izarEpoch
        cfg
      state = initGenesisState(cfg, numValidators)
    var
      taskpool = Taskpool.new()
      cache: StateCache
      info: ForkedEpochInfo

    block:
      template genesis: untyped = state[].hezeData
      # Tell the payload of genesis, that no block extends, from no payload
      genesis.data.latest_execution_payload_bid.block_hash.data[0] = 1
      genesis.data.latest_block_header.body_root = hash_tree_root(
        get_initial_beacon_block(genesis).message.body)
      for i in 0'u64 ..< numValidators:
        var registration = heze.ValidatorPQRegistration(
          validator_index: i, target_index: i, slot: GENESIS_SLOT)
        let pubkey = MockXmssPubKeys[i]
        assign(registration.pq_data.data.toOpenArray(0, 39), pubkey.data)
        check genesis.data.validator_pq_registrations.add registration
      genesis.root = hash_tree_root(genesis.data)

    # Start from an Izar checkpoint whose block is in the slot of the state
    process_slots(cfg, state[], headSlot, cache, info, {}).expect("Izar fork")
    block:
      template data: untyped = state[].izarData.data
      data.latest_block_header = BeaconBlockHeader(
        slot: headSlot, state_root: hash_tree_root(1'u64))
      state[].izarData.root = hash_tree_root(data)
    cache.reset()

    let
      db = BeaconChainDB.new("", cfg, inMemory = true)
      validatorMonitor = newClone(ValidatorMonitor.init(cfg))
    ChainDAGRef.preInit(db, state[])
    let
      dag = init(ChainDAGRef, cfg, db, validatorMonitor, {})
      quarantine = newClone(Quarantine.init(cfg))
      fuluColumnQuarantine = newClone(FuluColumnQuarantine())
      gloasColumnQuarantine = newClone(GloasColumnQuarantine())
      envelopeQuarantine = newClone(EnvelopeQuarantine.init())
      attestationPool = newClone(AttestationPool.init(dag, quarantine))
      validatorChangePool = newClone(
        ValidatorChangePool.init(dag, attestationPool))
      payloadAttestationPool = newClone(PayloadAttestationPool.init(dag))
      consensusManager = ConsensusManager.new(
        dag, attestationPool, quarantine, new ELManager,
        default(ActionTracker), newClone(DynamicFeeRecipientsStore.init()),
        "", Opt.some default(Eth1Address), defaultGasLimit)
      wallTime = newClone(headSlot.start_beacon_time(cfg.timeParams))
      getTimeFn = proc(): BeaconTime = wallTime[]
      processor = Eth2Processor.new(
        false,
        BlockProcessor.new(
          false, "", "", BatchVerifier.new(rng, taskpool), consensusManager,
          validatorMonitor, fuluColumnQuarantine, gloasColumnQuarantine,
          envelopeQuarantine, getTimeFn),
        validatorMonitor, dag, attestationPool, validatorChangePool,
        nil, nil, nil, nil, payloadAttestationPool, quarantine,
        fuluColumnQuarantine, gloasColumnQuarantine, envelopeQuarantine,
        rng, getTimeFn, taskpool)
      fork {.used.} = dag.forkAtEpoch(headSlot.epoch)
      genesis_validators_root {.used.} = dag.genesis_validators_root

    template forkChoice: untyped {.used.} = attestationPool[].forkChoice
    template isIgnored(res: ValidationRes): bool {.used.} =
      res.toValidationResult() == ValidationResult.Ignore
    template isRejected(res: ValidationRes): bool {.used.} =
      res.toValidationResult() == ValidationResult.Reject

  teardown:
    taskpool.shutdown()

  test "Attestation counts in fork choice" & preset():
    let attester = get_beacon_committee(
      dag.headState, headSlot, CommitteeIndex(0), cache)[0]
    var attestation = izar.SingleAttestation(
      committee_index: 0,
      attester_index: attester.uint64,
      data: makeAttestationData(
        dag.headState, headSlot, CommitteeIndex(0), dag.head.root))
    template sign(signer: uint64) =
      attestation.signature = get_attestation_signature(
        fork, genesis_validators_root, attestation.data,
        MockXmssPrivKeys[signer], 0).expect("signed")

    # Votes count from the next slot on
    wallTime[] = (headSlot + 1).start_beacon_time(cfg.timeParams)

    sign((attester.uint64 + 1) mod numValidators)
    check processor.processAttestation(
      MsgSource.gossip, attestation, SubnetId(0)).isRejected

    sign(attester.uint64)
    check:
      processor.processAttestation(
        MsgSource.gossip, attestation, SubnetId(1)).isRejected
      forkChoice.backend.votes.len <= attester.int or
        forkChoice.backend.votes[attester].next_root.isZero

      processor.processAttestation(
        MsgSource.gossip, attestation, SubnetId(0)).isOk
      forkChoice.backend.votes[attester].next_root == dag.head.root
      processor.processAttestation(
        MsgSource.gossip, attestation, SubnetId(0)).isIgnored

  test "Payload attestation counts in fork choice" & preset():
    let
      epochRef = dag.getEpochRef(
        dag.head, headSlot.epoch, false).expect("epochRef")
      member = toSeq(epochRef.get_ptc(headSlot))[0]
    var message = izar.PayloadAttestationMessage(
      validator_index: member.uint64,
      data: PayloadAttestationData(
        beacon_block_root: dag.head.root, slot: headSlot,
        payload_present: true, blob_data_available: true))
    template sign(signer: uint64) =
      message.signature = get_payload_attestation_message_signature(
        fork, genesis_validators_root, message.data,
        MockXmssPrivKeys[signer], 0).expect("signed")

    sign((member.uint64 + 1) mod numValidators)
    check:
      processor.processPayloadAttestationMessage(message).isRejected
      forkChoice.backend.getPtcTally(dag.head.root).voted.countOnes == 0

    sign(member.uint64)
    check:
      processor.processPayloadAttestationMessage(message).isOk
      forkChoice.backend.getPtcTally(dag.head.root).voted.countOnes > 0
      processor.processPayloadAttestationMessage(message).isIgnored

  test "Proposer preferences are kept" & preset():
    # The block of the head decides the proposers of the epoch after the next
    let
      proposalSlot = (headSlot.epoch + 2).start_slot
      proposer = dag.getProposerIndex(dag.head, proposalSlot).expect("proposer")
    wallTime[] =
      (headSlot.epoch + 1).start_slot.start_beacon_time(cfg.timeParams)
    var preferences = izar.SignedProposerPreferences(
      message: ProposerPreferences(
        dependent_root: dag.head.root, proposal_slot: proposalSlot,
        validator_index: proposer.uint64, target_gas_limit: 1))
    template sign(signer: uint64) =
      preferences.signature = get_proposer_preferences_signature(
        fork, genesis_validators_root, preferences.message,
        MockXmssPrivKeys[signer], 0).expect("signed")
    template seen: untyped =
      processor[].seenIzarProposerPreferences.getProposerPreferences(
        dag.head.root, proposalSlot)

    sign((proposer.uint64 + 1) mod numValidators)
    check:
      processor.processProposerPreferences(
        MsgSource.gossip, preferences).isRejected
      seen.isNone

    sign(proposer.uint64)
    check:
      processor.processProposerPreferences(MsgSource.gossip, preferences).isOk
      seen == Opt.some(preferences.message)
      processor.processProposerPreferences(
        MsgSource.gossip, preferences).isIgnored

  test "Proposer slashing" & preset():
    const proposer = 3'u64
    template header(body: uint64, signer: uint64): untyped =
      block:
        let message = BeaconBlockHeader(
          slot: headSlot, proposer_index: proposer,
          body_root: hash_tree_root(uint64 body))
        izar.SignedBeaconBlockHeader(
          message: message,
          signature: get_block_signature(
            fork, genesis_validators_root, headSlot, hash_tree_root(message),
            MockXmssPrivKeys[signer], body).expect("signed"))

    let
      forged = izar.ProposerSlashing(
        signed_header_1: header(1, proposer),
        signed_header_2: header(2, proposer + 1))
      slashing = izar.ProposerSlashing(
        signed_header_1: header(1, proposer),
        signed_header_2: header(2, proposer))
    check:
      processor[].processProposerSlashing(
        MsgSource.gossip, forged).isRejected
      processor[].processProposerSlashing(MsgSource.gossip, slashing).isOk
      processor[].processProposerSlashing(
        MsgSource.gossip, slashing).isIgnored

  test "Attester slashing removes the vote from fork choice" & preset():
    const attester = 3'u64
    template vote(root: uint64, signer: uint64): untyped =
      block:
        let data = AttestationData(
          slot: headSlot, beacon_block_root: hash_tree_root(uint64 root),
          target: Checkpoint(epoch: headSlot.epoch))
        izar.IndexedAttestation(
          attesting_indices: typeof(
            izar.IndexedAttestation().attesting_indices)(@[attester]),
          data: data,
          signature: @[get_attestation_signature(
            fork, genesis_validators_root, data,
            MockXmssPrivKeys[signer], root).expect("signed")])

    let
      forged = izar.AttesterSlashing(
        attestation_1: vote(1, attester),
        attestation_2: vote(2, attester + 1))
      slashing = izar.AttesterSlashing(
        attestation_1: vote(1, attester), attestation_2: vote(2, attester))
    check:
      processor[].processAttesterSlashing(
        MsgSource.gossip, forged).isRejected
      processor[].processAttesterSlashing(MsgSource.gossip, slashing).isOk
      forkChoice.backend.votes[attester].slot == FAR_FUTURE_SLOT
      processor[].processAttesterSlashing(
        MsgSource.gossip, slashing).isIgnored
