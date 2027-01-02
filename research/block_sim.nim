# beacon_chain
# Copyright (c) 2019-2027 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

# `block_sim` is a block, attestation, and sync committee simulator, whose task
# is to run the beacon chain without considering the network or the wall clock.
#
# Functionally, it achieves the same as the distributed beacon chain by
# producing blocks and attestations as if they were created by separate
# nodes, just like a set of `beacon_node` instances would.

import
  confutils,
  chronicles,
  eth/db/kvstore_sqlite3,
  chronos,
  chronos/timer,
  taskpools,
  ../beacon_chain/spec/[forks, state_transition],
  ../beacon_chain/beacon_chain_db,
  ../beacon_chain/gossip_processing/[batch_validation, gossip_validation],
  ../beacon_chain/consensus_object_pools/[blockchain_dag, block_clearance],
  ./simutils

from std/random import initRand, rand
from std/stats import RunningStat
from ../beacon_chain/consensus_object_pools/attestation_pool import
  AttestationPool, addAttestation, addForkChoice, getAttestationsForBlock, init, prune
from ../beacon_chain/consensus_object_pools/block_quarantine import Quarantine, init
from ../beacon_chain/consensus_object_pools/payload_attestation_pool import
  PayloadAttestationPool, addPayloadAttestation, getPayloadAttestationsForBlock, init
from ../beacon_chain/consensus_object_pools/sync_committee_msg_pool import
  SyncCommitteeMsgPool, addContribution, addSyncCommitteeMessage, init,
  produceContribution, produceSyncAggregate, pruneData
from ../beacon_chain/fork_choice/fork_choice import on_execution_payload
from ../beacon_chain/spec/leanxmss/signing import LeanXmssSecretKey
from ../beacon_chain/spec/beaconstate import
  get_beacon_committee, get_beacon_proposer_index, get_committee_count_per_slot,
  get_committee_indices, get_ptc, latest_block_root
from ../tests/testbcutil import addHeadBlock, willSelectNewHead
from ../tests/testblockutil import
  BlobsBundle, makeAttestationData, makeExecutionPayloadForSigning,
  MockPrivKeys, MockXmssPrivKeys, MockXmssPubKeys, get_vrf_proof, get_vrf_root,
  `[]`

type Timers = enum
  tBlock = "Process non-epoch slot with block"
  tEpoch = "Process epoch slot with block"
  tHashBlock = "Tree-hash block"
  tSignBlock = "Sign block"
  tAttest = "Have committee attest to block"
  tSyncCommittees = "Produce sync committee actions"
  tReplay = "Replay all produced blocks"
  tPayloadAttestations = "Produce payload attestations"

type AttestationSigningTask = object
  fork: Fork
  genesis_validators_root: Eth2Digest
  privKey: LeanXmssSecretKey
  leaf_index: uint64
  attestation: izar.SingleAttestation

func signAttestation(task: ptr AttestationSigningTask): bool =
  task[].attestation.signature = get_attestation_signature(
      task[].fork, task[].genesis_validators_root, task[].attestation.data,
      task[].privKey, task[].leaf_index).valueOr:
    return false
  true

# TODO confutils is an impenetrable black box. how can a help text be added here?
cli do(
  slots = SLOTS_PER_EPOCH * 7,
  validators = SLOTS_PER_EPOCH * 500,
  attesterRatio {.desc: "ratio of validators that attest in each round".} = 0.82,
  syncCommitteeRatio {.
    desc: "ratio of validators that perform sync committee actions in each round"
  .} = 0.82,
  payloadAttestationRatio {.
    desc: "ratio of PTC validators that produce payload attestations"
  .} = 0.82,
  blockRatio {.desc: "ratio of slots with blocks".} = 1.0,
  replay = true
):
  let genesisState = loadGenesis(validators)
  const cfg = getSimulationConfig()

  echo "Starting simulation..."

  let db = BeaconChainDB.new("block_sim_db", cfg)
  defer:
    db.close()

  proc eager(): bool =
    true

  ChainDAGRef.preInit(db, genesisState[])
  let
    rng = HmacDrbgContext.new()
    validatorMonitor = newClone(ValidatorMonitor.init(cfg))
    dag = ChainDAGRef.init(cfg, db, validatorMonitor, {})
    taskpool =
      try:
        Taskpool.new()
      except Exception as exc:
        raiseAssert "Failed to initialize Taskpool: " & exc.msg
  var verifier = BatchVerifier.init(rng, taskpool)
  let quarantine = newClone(Quarantine.init(cfg))
  var attPool = AttestationPool.init(dag, quarantine)
  let
    batchCrypto = BatchCrypto.new(
      rng, cfg.timeParams, eager,
      genesis_validators_root = dag.genesis_validators_root, taskpool).expect(
        "working batcher")
    syncCommitteePool = newClone SyncCommitteeMsgPool.init(rng, cfg)
  var
    payloadAttestationPool = PayloadAttestationPool.init(dag)
    timers: array[Timers, RunningStat]
    attesters: RunningStat
    r = initRand(1)
    xmssLeafCounters = newSeq[uint64](validators)
  let tmpState = assignClone(dag.headState)

  let replayState = assignClone(dag.headState)

  # https://github.com/ethereum/consensus-specs/blob/v1.7.5/specs/izar/validator.md#new-get_next_xmss_leaf_index
  func get_next_xmss_leaf_index(validator_index: ValidatorIndex): uint64 =
    let leaf_index = xmssLeafCounters[validator_index]
    xmssLeafCounters[validator_index] += 1
    leaf_index

  proc handleAttestations(slot: Slot) =
    let attestationHead = dag.head.atSlot(slot)

    dag.withUpdatedState(tmpState[], attestationHead.toBlockSlotId.expect("not nil")):
      let
        fork = updatedState.fork
        genesis_validators_root = dag.genesis_validators_root
        committees_per_slot =
          get_committee_count_per_slot(updatedState, slot.epoch, cache)
      var signingTasks: seq[AttestationSigningTask]

      for committee_index in get_committee_indices(committees_per_slot):
        let committee = get_beacon_committee(updatedState, slot, committee_index, cache)

        for index_in_committee, validator_index in committee:
          if rand(r, 1.0) <= attesterRatio:
            if tmpState.kind < ConsensusFork.Electra:
              discard # no longer supported
            elif tmpState.kind >= ConsensusFork.Izar:
              signingTasks.add AttestationSigningTask(
                fork: fork,
                genesis_validators_root: genesis_validators_root,
                privKey: MockXmssPrivKeys[validator_index.uint64],
                leaf_index: get_next_xmss_leaf_index(validator_index),
                attestation: izar.SingleAttestation(
                  committee_index: committee_index.uint64,
                  attester_index: validator_index.uint64,
                  data: makeAttestationData(
                    updatedState, slot,
                    dag.attestationDataIndex(attestationHead.blck, slot),
                    bid.root)))
            else:
              let
                data = makeAttestationData(
                  updatedState, slot,
                  dag.attestationDataIndex(attestationHead.blck, slot),
                  bid.root)
                sig = get_attestation_signature(
                  fork, genesis_validators_root, data, MockPrivKeys[validator_index]
                )
                attestation = SingleAttestation(
                  committee_index: committee_index.uint64,
                  attester_index: validator_index.uint64,
                  data: data,
                  signature: sig.toValidatorSig(),
                )

              attPool.addAttestation(
                attestation,
                [validator_index],
                committee.len,
                index_in_committee,
                sig,
                data.slot.start_beacon_time(cfg.timeParams))

      var signed: seq[Flowvar[bool]]
      for task in signingTasks.mitems:
        signed.add taskpool.spawn signAttestation(addr task)
      for i, res in signed.mpairs:
        doAssert sync(move(res))
        template attestation: untyped = signingTasks[i].attestation
        attPool.addAttestation(
          attestation, MockXmssPubKeys[attestation.attester_index],
          slot.start_beacon_time(cfg.timeParams))
    do:
      raiseAssert "withUpdatedState failed"

  proc handleSyncCommitteeActions(slot: Slot) =
    type Aggregator = object
      subcommitteeIdx: SyncSubcommitteeIndex
      validatorIdx: ValidatorIndex
      selectionProof: ValidatorSig

    let
      syncCommittee = @(dag.syncCommitteeParticipants(slot + 1))
      genesis_validators_root = dag.genesis_validators_root
      fork = dag.forkAtEpoch(slot.epoch)
      consensusFork = dag.cfg.consensusForkAtEpoch(slot.epoch)
      messagesTime = slot.attestation_deadline(cfg.timeParams, consensusFork)
      contributionsTime = slot.sync_contribution_deadline(cfg.timeParams, consensusFork)

    var aggregators: seq[Aggregator]

    for subcommitteeIdx in SyncSubcommitteeIndex:
      for validatorIdx in syncSubcommittee(syncCommittee, subcommitteeIdx):
        if rand(r, 1.0) > syncCommitteeRatio:
          continue

        let
          validatorPrivKey = MockPrivKeys[validatorIdx]
          signature = get_sync_committee_message_signature(
            fork, genesis_validators_root, slot, dag.head.root, validatorPrivKey
          )
          msg = SyncCommitteeMessage(
            slot: slot,
            beacon_block_root: dag.head.root,
            validator_index: uint64 validatorIdx,
            signature: signature.toValidatorSig,
          )

        let res = waitFor noCancel dag.validateSyncCommitteeMessage(
          quarantine, batchCrypto, syncCommitteePool, msg, subcommitteeIdx,
          messagesTime, false,
        )

        doAssert res.isOk

        let (bid, cookedSig, positions) = res.get()

        syncCommitteePool[].addSyncCommitteeMessage(
          msg.slot, bid, msg.validator_index, cookedSig, subcommitteeIdx, positions
        )

        let selectionProofSig = get_sync_committee_selection_proof(
          fork, genesis_validators_root, slot, subcommitteeIdx, validatorPrivKey
        ).toValidatorSig

        if is_sync_committee_aggregator(selectionProofSig):
          aggregators.add Aggregator(
            subcommitteeIdx: subcommitteeIdx,
            validatorIdx: validatorIdx,
            selectionProof: selectionProofSig,
          )

    for aggregator in aggregators:
      var contribution: SyncCommitteeContribution
      let contributionWasProduced = syncCommitteePool[].produceContribution(
        slot, dag.head.bid, aggregator.subcommitteeIdx, contribution
      )

      if contributionWasProduced:
        let
          contributionAndProof = ContributionAndProof(
            aggregator_index: uint64 aggregator.validatorIdx,
            contribution: contribution,
            selection_proof: aggregator.selectionProof,
          )

          validatorPrivKey = MockPrivKeys[aggregator.validatorIdx]

          signedContributionAndProof = SignedContributionAndProof(
            message: contributionAndProof,
            signature: get_contribution_and_proof_signature(
              fork, genesis_validators_root, contributionAndProof, validatorPrivKey
            ).toValidatorSig,
          )

          res = waitFor noCancel dag.validateContribution(
            quarantine, batchCrypto, syncCommitteePool, signedContributionAndProof,
            contributionsTime, false,
          )
        if res.isOk():
          let (bid, sig, _) = res.get
          syncCommitteePool[].addContribution(signedContributionAndProof, bid, sig)
        else:
          # We ignore duplicates / already-covered contributions
          doAssert res.error()[0] == ValidationResult.Ignore

  proc handlePayloadAttestations(slot: Slot) =

    dag.withUpdatedState(tmpState[],
        dag.head.atSlot(slot).toBlockSlotId.expect("not nil")):
      withState(updatedState):
        when consensusFork >= ConsensusFork.Gloas:
          let
            fork = updatedState.fork
            genesis_validators_root = dag.genesis_validators_root
            wallTime = slot.start_beacon_time(dag.timeParams)
            # We make the assumption that payload was present and blobs available
            data = gloas.PayloadAttestationData(
              beacon_block_root: dag.head.root,
              slot: slot,
              payload_present: true,
              blob_data_available: true
            )

          for validator_index in get_ptc(cfg, forkyState.data, slot):
            if rand(r, 1.0) <= payloadAttestationRatio:
              let
                sig = get_payload_attestation_message_signature(
                  fork, genesis_validators_root,
                  data, MockPrivKeys[validator_index])
                message = gloas.PayloadAttestationMessage(
                  validator_index: validator_index.uint64,
                  data: data,
                  signature: sig.toValidatorSig())
              discard payloadAttestationPool.addPayloadAttestation(
                message, wallTime)
    do:
      raiseAssert "withUpdatedState failed for payload attestations"

  # These need to be captured in outer scope due to Nim issue with nested generic procs
  # See: https://github.com/nim-lang/Nim/issues/20811
  let blockRatio = blockRatio
  var
    parentPQRegistrations: heze.ValidatorPQRegistrationRequests
    numPQRegistrationRequests = 0'u64

  proc proposeBlock(
      consensusFork: static ConsensusFork,
      state: var ForkyHashedBeaconState,
      cache: var StateCache,
  ) =
    if rand(r, 1.0) > blockRatio:
      return

    let
      slot = state.data.slot
      proposerIdx = get_beacon_proposer_index(state.data, cache, slot).get()
      privKey =
        when consensusFork >= ConsensusFork.Izar:
          MockXmssPrivKeys[proposerIdx.uint64]
        else:
          MockPrivKeys[proposerIdx]
      randao_reveal =
        when consensusFork >= ConsensusFork.Izar:
          get_vrf_proof(proposerIdx, slot)
        else:
          get_epoch_signature(
            state.data.fork, state.data.genesis_validators_root, slot.epoch,
            privKey).toValidatorSig()
      attestations = attPool.getAttestationsForBlock(state, cache)
      sync_aggregate = syncCommitteePool[].produceSyncAggregate(dag.head.bid, slot)

      parent_execution_requests =
        when consensusFork >= ConsensusFork.Heze:
          consensusFork.ExecutionRequests(
            validator_pq_registrations: parentPQRegistrations)
        else:
          (static(default(consensusFork.ExecutionRequests)))
      execution_requests =
        when consensusFork == ConsensusFork.Heze:
          heze.ExecutionRequests(
            validator_pq_registrations: makeValidatorPQRegistrations(
              state.data, numPQRegistrationRequests))
        else:
          (static(default(consensusFork.ExecutionRequests)))
      eps = makeExecutionPayloadForSigning(
        cfg, consensusFork, state.data,
        static(default(testblockutil.BlobsBundle)), execution_requests,
        shouldExtendPayload = true)

      epb =
        when consensusFork >= ConsensusFork.Gloas:
          let bid =
            gloas.ExecutionPayloadBid(
              parent_block_hash: eps.executionPayload.parent_hash,
              parent_block_root: hash_tree_root(state.data.latest_block_header),
              block_hash: eps.executionPayload.block_hash,
              prev_randao: eps.executionPayload.prev_randao,
              fee_recipient: static(default(ExecutionAddress)),
              gas_limit: eps.executionPayload.gas_limit,
              builder_index: BUILDER_INDEX_SELF_BUILD,
              slot: slot,
              value: 0.Gwei,
              execution_payment: 0.Gwei,
              blob_kzg_commitments: default(gloas.KzgCommitments),
              execution_requests_root: hash_tree_root(execution_requests))
          when consensusFork >= ConsensusFork.Izar:
            izar.SignedExecutionPayloadBid(message: bid)
          else:
            gloas.SignedExecutionPayloadBid(
              message: bid, signature: ValidatorSig.infinity())
        else:
          default(gloas.SignedExecutionPayloadBid)

      payload_attestations =
        when consensusFork >= ConsensusFork.Gloas:
          payloadAttestationPool.getPayloadAttestationsForBlock(
            slot, state.latest_block_root)
        else:
          newSeq[PayloadAttestation]()

      message = makeBeaconBlock(
        cfg,
        consensusFork,
        state,
        cache,
        proposerIdx,
        randao_reveal,
        default(Eth1Data),
        default(GraffitiBytes),
        attestations,
        default(seq[Deposit]),
        default(BeaconBlockValidatorChanges),
        sync_aggregate,
        eps,
        {},
        execution_requests,
        epb,
        payload_attestations,
        parent_execution_requests
      ).expect("block")

    var newBlock = consensusFork.SignedBeaconBlock(message: message)
    let blockRoot = withTimerRet(timers[tHashBlock]):
      hash_tree_root(newBlock.message)
    newBlock.root = blockRoot
    # Careful, state no longer valid after here because of the await..
    newBlock.signature = withTimerRet(timers[tSignBlock]):
      when consensusFork >= ConsensusFork.Izar:
        get_block_signature(
          state.data.fork, state.data.genesis_validators_root, newBlock.message.slot,
          blockRoot, privKey, get_next_xmss_leaf_index(proposerIdx)
        ).expect("unused leaf")
      else:
        get_block_signature(
          state.data.fork, state.data.genesis_validators_root, newBlock.message.slot,
          blockRoot, privKey,
        )
        .toValidatorSig()

    # TODO without the OnBlockAdded cast, Nim can't figure out the type (?)
    let onAdded: OnBlockAdded[consensusFork] = proc(
        blckRef: BlockRef,
        signedBlock: consensusFork.TrustedSignedBeaconBlock,
        state: consensusFork.BeaconState,
        epochRef: EpochRef,
        unrealized: FinalityCheckpoints,
    ) =
      # Callback add to fork choice if valid
      attPool.addForkChoice(
        epochRef, blckRef, unrealized, signedBlock.message,
        blckRef.slot.start_beacon_time(cfg.timeParams),
      )

    let added = dag.addHeadBlock(verifier, newBlock, onAdded)
    discard attPool.willSelectNewHead(added[])
    dag.updateHead(added[], quarantine[], [])

    when consensusFork >= ConsensusFork.Gloas:
      let
        envelope = consensusFork.ExecutionPayloadEnvelope(
          payload: eps.executionPayload,
          execution_requests: execution_requests,
          builder_index: BUILDER_INDEX_SELF_BUILD,
          beacon_block_root: blockRoot,
          parent_beacon_block_root: newBlock.message.parent_root)
        signedEnvelope = consensusFork.SignedExecutionPayloadEnvelope(
          message: envelope,
          signature:
            when consensusFork >= ConsensusFork.Izar:
              get_execution_payload_envelope_signature(
                state.data.fork, state.data.genesis_validators_root, slot.epoch,
                envelope, privKey, get_next_xmss_leaf_index(proposerIdx)
              ).expect("unused leaf")
            else:
              get_execution_payload_envelope_signature(
                state.data.fork, state.data.genesis_validators_root, slot.epoch,
                envelope, privKey
              ).toValidatorSig())
      doAssert envelope.compute_execution_block_hash() ==
        eps.executionPayload.block_hash
      doAssert dag.addHeadExecutionPayload(
        newBlock, signedEnvelope, OptimisticStatus.valid).isOk
      dag.updateHeadExecutionPayload(full = true, headChanged = true)
      doAssert attPool.forkChoice.on_execution_payload(
        cfg, cfg.timeParams, signedEnvelope).isOk

    when consensusFork == ConsensusFork.Heze:
      doAssert state.data.validator_pq_registrations.lenu64 ==
        numPQRegistrationRequests
      numPQRegistrationRequests +=
        execution_requests.validator_pq_registrations.lenu64

    when consensusFork >= ConsensusFork.Heze:
      parentPQRegistrations = execution_requests.validator_pq_registrations

    if dag.needStateCachesAndForkChoicePruning():
      dag.pruneStateCachesDAG()
      attPool.prune(dag)

  # Precache generated XMSS pubkeys
  if Slot(slots).epoch >= cfg.HEZE_FORK_EPOCH:
    discard get_vrf_root(0)
    for i in 0'u64 ..< validators:
      discard MockXmssPubKeys[i]

  for i in 0 ..< slots:
    let
      slot = Slot(i + 1)
      consensusFork = cfg.consensusForkAtEpoch(slot.epoch)
      t = if slot.is_epoch: tEpoch else: tBlock

    if blockRatio > 0.0:
      withTimer(timers[t]):
        let bsi = dag.getBlockIdAtSlot(slot).expect("block")
        var cache = StateCache()
        doAssert dag.updateState(tmpState[], bsi, false, cache, dag.updateFlags)
        withState(tmpState[]):
          when consensusFork >= ConsensusFork.Electra:
            proposeBlock(consensusFork, forkyState, cache)
          else:
            raiseAssert "Unsupported fork " & $consensusFork

    if attesterRatio > 0.0:
      withTimer(timers[tAttest]):
        handleAttestations(slot)
    if syncCommitteeRatio > 0.0 and consensusFork < ConsensusFork.Izar:
      withTimer(timers[tSyncCommittees]):
        handleSyncCommitteeActions(slot)
    if payloadAttestationRatio > 0.0 and consensusFork < ConsensusFork.Izar:
      withTimer(timers[tPayloadAttestations]):
        handlePayloadAttestations(slot)

    syncCommitteePool[].pruneData(slot)

    # TODO if attestation pool was smarter, it would include older attestations
    #      too!
    verifyConsensus(dag.headState, attesterRatio * blockRatio)

    if t == tEpoch:
      echo ". slot: ", shortLog(slot), " epoch: ", shortLog(slot.epoch)
    else:
      try:
        write(stdout, ".")
      except IOError:
        discard
      flushFile(stdout)

  if replay:
    withTimer(timers[tReplay]):
      var cache = StateCache()
      doAssert dag.updateState(
        replayState[],
        dag.getBlockIdAtSlot(Slot(slots)).expect("block"),
        false,
        cache,
        dag.updateFlags,
      )

  echo "Done!"

  printTimers(dag.headState, attesters, true, timers)
