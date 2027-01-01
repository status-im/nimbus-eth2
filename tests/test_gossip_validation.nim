# beacon_chain
# Copyright (c) 2018-2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [].}
{.used.}

import
  # Status lib
  unittest2,
  chronos,
  taskpools,
  kzg4844 as kzg,
  kzg4844/kzg_abi,
  # Internal
  ../beacon_chain/beacon_clock,
  ../beacon_chain/gossip_processing/[gossip_validation, batch_validation],
  ../beacon_chain/fork_choice/fork_choice,
  ../beacon_chain/consensus_object_pools/[
    block_quarantine, blockchain_dag, block_clearance, attestation_pool,
    column_quarantine, envelope_quarantine, sync_committee_msg_pool],
  ../beacon_chain/spec/[
    state_transition, helpers, network, peerdas_helpers, validator],
  ../beacon_chain/validators/validator_pool,
  # Test utilities
  ./testutil, ./testdbutil, ./testblockutil, ./consensus_spec/fixtures_utils

from std/sequtils import count, mapIt, toSeq
from std/strutils import rsplit
from ../beacon_chain/spec/column_map import supernodeMap
from ./testbcutil import addHeadBlock
from ../beacon_chain/spec/beaconstate import
  get_proposer_dependent_root, latest_block_root

block:
  template sourceDir: string = currentSourcePath.rsplit(DirSep, 1)[0]
  doAssert kzg.loadTrustedSetup(
    sourceDir &
      "/../vendor/nim-kzg4844/kzg4844/csources/src/trusted_setup.txt", 7).isOk

proc pruneAtFinalization(dag: ChainDAGRef, attPool: AttestationPool) =
  if dag.needStateCachesAndForkChoicePruning():
    dag.pruneStateCachesDAG()
    # pool[].prune(dag) # We test without att_1_0 pool / fork choice pruning

suite "Gossip validation " & preset():
  setup:
    # Genesis state that results in 3 members per committee
    let
      rng = HmacDrbgContext.new()
      cfg = genesisTestRuntimeConfig(ConsensusFork.Electra)
      validatorMonitor = newClone(ValidatorMonitor.init(cfg))
      dag = ChainDAGRef.init(
        cfg, cfg.makeTestDB(SLOTS_PER_EPOCH * 3), validatorMonitor, {})
      quarantine = newClone(Quarantine.init(dag.cfg))
      envQuarantine = newClone(EnvelopeQuarantine.init())
      pool {.used.} = newClone(AttestationPool.init(dag, quarantine))
      state = newClone(dag.headState)
    var
      taskpool = Taskpool.new()
      verifier {.used.} = BatchVerifier.init(rng, taskpool)
      cache: StateCache
      info: ForkedEpochInfo
    let batchCrypto {.used.} = BatchCrypto.new(
      rng, cfg.timeParams, eager = proc(): bool = false,
      genesis_validators_root = dag.genesis_validators_root, taskpool).expect(
        "working batcher")
    # Slot 0 is a finalized slot - won't be making attestations for it..
    check cfg.process_slots(
      state[], state[].slot + 1, cache, info, {}).isOk()

  teardown:
    taskpool.shutdown()

  test "Empty committee when no committee for slot":
    template committee(idx: uint64): untyped =
      get_beacon_committee(
        dag.headState, dag.head.slot, idx.CommitteeIndex, cache)

    template committeeLen(idx: uint64): untyped =
      get_beacon_committee_len(
        dag.headState, dag.head.slot, idx.CommitteeIndex, cache)

    check:
      committee(0).len > 0
      committee(63).len == 0

    check:
      committeeLen(2) > 0
      committeeLen(63) == 0

  test "validateAttestation":
    var cache: StateCache
    for blck in makeTestBlocks(
        dag.headState, cache, int(SLOTS_PER_EPOCH * 5), attested = false):
      let added = dag.addHeadBlock(verifier, blck.electraData) do (
          blckRef: BlockRef, signedBlock: electra.TrustedSignedBeaconBlock,
          state: electra.BeaconState,
          epochRef: EpochRef, unrealized: FinalityCheckpoints):
        # Callback add to fork choice if valid
        pool[].addForkChoice(
          epochRef, blckRef, unrealized, signedBlock.message,
          blckRef.slot.start_beacon_time(cfg.timeParams))

      check: added.isOk()
      dag.updateHead(added[], quarantine[], [])
      pruneAtFinalization(dag, pool[])

    let
      # Create attestations for slot 1
      beacon_committee = get_beacon_committee(
        dag.headState, dag.head.slot, 0.CommitteeIndex, cache)
      att_1_0 = makeSingleAttestation(
        dag.headState, dag.head.root, beacon_committee[0], cache)
      att_1_1 = makeSingleAttestation(
        dag.headState, dag.head.root, beacon_committee[1], cache)

      committees_per_slot =
        get_committee_count_per_slot(
          dag.headState, att_1_0.data.slot.epoch, cache)

      subnet = compute_subnet_for_attestation(
        cfg.consensusForkAtEpoch(att_1_0.data.slot.epoch), committees_per_slot,
        att_1_0.data.slot, 0.CommitteeIndex)

      beaconTime = att_1_0.data.slot.start_beacon_time(cfg.timeParams)

    check:
      validateAttestation(pool, batchCrypto, envQuarantine, att_1_0, beaconTime, subnet, true).waitFor().isOk

      # Same validator again
      validateAttestation(pool, batchCrypto, envQuarantine, att_1_0, beaconTime, subnet, true).waitFor().error()[0] ==
        ValidationResult.Ignore

    pool[].nextAttestationEpoch.setLen(0) # reset for test
    check:
      # Wrong subnet
      validateAttestation(
        pool, batchCrypto, envQuarantine, att_1_0, beaconTime, SubnetId(subnet.uint8 + 1), true).waitFor().isErr

    pool[].nextAttestationEpoch.setLen(0) # reset for test
    check:
      # Too far in the future
      validateAttestation(
        pool, batchCrypto, envQuarantine, att_1_0, beaconTime - 1.seconds, subnet, true).waitFor().isErr

    pool[].nextAttestationEpoch.setLen(0) # reset for test
    check:
      # Too far in the past
      validateAttestation(
        pool, batchCrypto, envQuarantine, att_1_0, beaconTime -
        cfg.timeParams.SLOT_DURATION * SLOTS_PER_EPOCH.int64 - 1.seconds,
        subnet, true).waitFor().isErr

    block:
      var broken = att_1_0
      broken.signature.blob[0] += 1
      pool[].nextAttestationEpoch.setLen(0) # reset for test
      check:
        # Invalid signature
        validateAttestation(
          pool, batchCrypto, envQuarantine, broken, beaconTime, subnet, true).waitFor().
            error()[0] == ValidationResult.Reject

    block:
      var broken = att_1_0
      broken.signature.blob[5] += 1
      pool[].nextAttestationEpoch.setLen(0) # reset for test
      # One invalid, one valid (batched)
      let
        fut_1_0 = validateAttestation(
          pool, batchCrypto, envQuarantine, broken, beaconTime, subnet, true)
        fut_1_1 = validateAttestation(
          pool, batchCrypto, envQuarantine, att_1_1, beaconTime, subnet, true)

      check:
        fut_1_0.waitFor().error()[0] == ValidationResult.Reject
        fut_1_1.waitFor().isOk()

    block:
      var broken = att_1_0
      # This shouldn't deserialize, which is a different way to break it
      broken.signature.blob = default(type broken.signature.blob)
      pool[].nextAttestationEpoch.setLen(0) # reset for test
      # One invalid, one valid (batched)
      let
        fut_1_0 = validateAttestation(
          pool, batchCrypto, envQuarantine, broken, beaconTime, subnet, true)
        fut_1_1 = validateAttestation(
          pool, batchCrypto, envQuarantine, att_1_1, beaconTime, subnet, true)

      check:
        fut_1_0.waitFor().error()[0] == ValidationResult.Reject
        fut_1_1.waitFor().isOk()

    block:
      pool[].nextAttestationEpoch.setLen(0) # reset for test
      check:
        att_1_0.data == att_1_1.data
        beacon_committee[0] != beacon_committee[1]  # Different validator
      var
        broken_1_0 = att_1_0
        broken_1_1 = att_1_1
      broken_1_0.signature = att_1_1.signature
      broken_1_1.signature = att_1_0.signature
      # The signatures were swapped and no longer match their pubkeys;
      # the individual attestations are invalid but their aggregate validates!
      let
        fut_1_0 = validateAttestation(
          pool, batchCrypto, envQuarantine, broken_1_0, beaconTime, subnet, true)
        fut_1_1 = validateAttestation(
          pool, batchCrypto, envQuarantine, broken_1_1, beaconTime, subnet, true)

      check:
        fut_1_0.waitFor().error()[0] == ValidationResult.Reject
        fut_1_1.waitFor().error()[0] == ValidationResult.Reject

suite "Gossip validation - Altair":
  let cfg = block:
    var res = defaultRuntimeConfig
    res.ALTAIR_FORK_EPOCH = (EPOCHS_PER_SYNC_COMMITTEE_PERIOD - 2).Epoch
    res

  proc addBlock(
      dag: ChainDAGRef,
      cache: var StateCache,
      verifier: var BatchVerifier,
      quarantine: var Quarantine) =
    for blck in makeTestBlocks(
        dag.headState, cache, blocks = 1,
        attested = false, cfg = cfg):
      let added = withBlck(blck):
        const nilCallback = OnBlockAdded[consensusFork](nil)
        dag.addHeadBlock(verifier, forkyBlck, nilCallback)
      check: added.isOk()
      dag.updateHead(added[], quarantine, [])

  proc getFirstAggregator(dag: ChainDAGRef, signatureSlot: Slot): tuple[
    subcommitteeIdx: SyncSubcommitteeIndex,
    indexInSubcommittee: int
  ] =
    const indicesPerSubcommittee =
      SYNC_COMMITTEE_SIZE div SYNC_COMMITTEE_SUBNET_COUNT
    for i, index in dag.syncCommitteeParticipants(signatureSlot):
      if (signatureSlot + 1).is_sync_committee_period:
        var isAlsoInNextCommittee = false
        for other in dag.syncCommitteeParticipants(signatureSlot + 1):
          if other == index:
            isAlsoInNextCommittee = true
            break
        if isAlsoInNextCommittee:
          continue
      let
        subcommitteeIndex = SyncSubcommitteeIndex(i div indicesPerSubcommittee)
        pubkey = dag.headState.validators[index].pubkey
        keystoreData = KeystoreData(
          kind: KeystoreKind.Local,
          pubkey: pubkey,
          privateKey: MockPrivKeys[index])
        validator = AttachedValidator(
          kind: ValidatorKind.Local, data: keystoreData, index: Opt.some index)
        proofFut = validator.getSyncCommitteeSelectionProof(
          dag.headState.fork,
          dag.headState.genesis_validators_root,
          dag.headState.slot,
          subcommitteeIndex)
      check proofFut.completed  # Local signatures complete synchronously
      let proof = proofFut.value
      check proof.isOk
      if is_sync_committee_aggregator(proof.get):
        return (
          subcommitteeIdx: subcommitteeIndex,
          indexInSubcommittee: i mod indicesPerSubcommittee)
    raiseAssert "No sync aggregator found who's not also part of next committee"

  proc getSyncCommitteeMessage(
      dag: ChainDAGRef,
      msgSlot: Slot,
      subcommitteeIdx: SyncSubcommitteeIndex,
      indexInSubcommittee: int,
      signatureSlot = Opt.none(Slot)
  ): tuple[
      validator: AttachedValidator,
      numPresent: int,
      msg: SyncCommitteeMessage
  ] =
    let
      signatureSlot = signatureSlot.get(msgSlot + 1)
      syncCommittee = @(dag.syncCommitteeParticipants(signatureSlot))
      subcommittee = toSeq(syncCommittee.syncSubcommittee(subcommitteeIdx))
      index = subcommittee[indexInSubcommittee]
      numPresent = subcommittee.count(index)
      pubkey = dag.headState.validators[index].pubkey
      keystoreData = KeystoreData(
        kind: KeystoreKind.Local,
        pubkey: pubkey,
        privateKey: MockPrivKeys[index])
      validator = AttachedValidator(
        kind: ValidatorKind.Local, data: keystoreData, index: Opt.some index)
      msgFut = validator.getSyncCommitteeMessage(
        dag.headState.fork,
        dag.headState.genesis_validators_root,
        msgSlot, dag.headState.latest_block_root)
    check msgFut.completed  # Local signatures complete synchronously
    let msg = msgFut.value
    check msg.isOk
    (validator: validator, numPresent: numPresent, msg: msg.get)

  setup:
    let
      validatorMonitor = newClone(ValidatorMonitor.init(cfg))
      quarantine = newClone(Quarantine.init(cfg))
      rng = HmacDrbgContext.new()
      syncCommitteePool = newClone(SyncCommitteeMsgPool.init(rng, cfg))
    var
      taskpool = Taskpool.new()
      verifier = BatchVerifier.init(rng, taskpool)

  template prepare(numValidators: Natural): untyped {.dirty.} =
    let
      dag = ChainDAGRef.init(
        cfg, cfg.makeTestDB(numValidators), validatorMonitor, {})
      batchCrypto = BatchCrypto.new(
        rng, cfg.timeParams, eager = proc(): bool = false,
        genesis_validators_root = dag.genesis_validators_root, taskpool).expect(
          "working batcher")
    var
      cache: StateCache
      info: ForkedEpochInfo
    doAssert process_slots(
      cfg, dag.headState,
      (cfg.ALTAIR_FORK_EPOCH - 1).start_slot(),
      cache, info, flags = {}).isOk
    for i in 0 ..< SLOTS_PER_EPOCH:
      dag.addBlock(cache, verifier, quarantine[])

  teardown:
    taskpool.shutdown()

  test "Period boundary":
    prepare(numValidators = SYNC_COMMITTEE_SIZE * 2)

    # Advance to the last slot before period 2.
    # The first two periods share the same sync committee,
    # so are not suitable for the test
    for i in 0 ..< SLOTS_PER_EPOCH:
      dag.addBlock(cache, verifier, quarantine[])
    doAssert process_slots(
      cfg, dag.headState,
      (2.SyncCommitteePeriod.start_epoch() - 1).start_slot(),
      cache, info, flags = {}).isOk
    for i in 0 ..< SLOTS_PER_EPOCH - 1:
      dag.addBlock(cache, verifier, quarantine[])
    let slot = dag.headState.slot

    # The following slots determine what the sync committee signs:
    # 1. `state.latest_block_header.slot` --> ConsensusFork of signed block
    # 2. `state.slot` --> ForkDigest of signature
    # 3. `state.slot + 1` --> Sync committee
    proc checkWithSignatureSlot(
        signatureSlot: Slot, expectValid: bool) =
      warn "checkWithSignatureSlot", signatureSlot, expectValid

      let
        (subcommitteeIdx, indexInSubcommittee) =
          dag.getFirstAggregator(signatureSlot)
        (validator, _, msg) = dag.getSyncCommitteeMessage(
          slot, subcommitteeIdx, indexInSubcommittee,
          signatureSlot = Opt.some(signatureSlot))
        msgVerdict = waitFor noCancel dag.validateSyncCommitteeMessage(
          quarantine, batchCrypto, syncCommitteePool,
          msg, subcommitteeIdx, slot.start_beacon_time(cfg.timeParams),
          checkSignature = true)
      check msgVerdict.isOk == expectValid

      let (bid, cookedSig, positions) =
        if msgVerdict.isOk:
          msgVerdict.get
        else:
          let
            blockRoot = msg.beacon_block_root
            blck = dag.getBlockRef(blockRoot).expect("Block present")
            sig = msg.signature.load().expect("Signature OK")
            positionsInSubcommittee = dag.getSubcommitteePositions(
              signatureSlot, subcommitteeIdx, msg.validator_index)
          (blck.bid, sig, positionsInSubcommittee)

      syncCommitteePool[] = SyncCommitteeMsgPool.init(rng, cfg)
      syncCommitteePool[].addSyncCommitteeMessage(
        msg.slot,
        bid,
        msg.validator_index,
        cookedSig,
        subcommitteeIdx,
        positions)
      let contrib = block:
        let contrib = (ref SignedContributionAndProof)(
          message: ContributionAndProof(
            aggregator_index: distinctBase(validator.index.get),
            selection_proof: validator.getSyncCommitteeSelectionProof(
              dag.headState.fork,
              dag.headState.genesis_validators_root,
              dag.headState.slot,
              subcommitteeIdx).value.get))
        check syncCommitteePool[].produceContribution(
          slot, bid, subcommitteeIdx,
          contrib.message.contribution)
        syncCommitteePool[].addContribution(
          contrib[], bid, contrib.message.contribution.signature.load.get)
        let res = waitFor noCancel validator.getContributionAndProofSignature(
          dag.headState.fork,
          dag.headState.genesis_validators_root,
          contrib[].message)
        doAssert(res.isOk())
        contrib[].signature = res.get()
        contrib
      syncCommitteePool[] = SyncCommitteeMsgPool.init(rng, cfg)
      let contribVerdict = waitFor noCancel dag.validateContribution(
        quarantine, batchCrypto, syncCommitteePool,
        contrib[], slot.start_beacon_time(cfg.timeParams),
        checkSignature = true)
      check contribVerdict.isOk == expectValid

    # We are at the last slot of a sync committee period:
    check slot == (slot.sync_committee_period + 1).start_slot() - 1

    # Therefore, messages from `current_sync_committee` are no longer allowed
    checkWithSignatureSlot(
      signatureSlot = slot,
      expectValid = false)

    # Messages signed from `next_sync_committee` are accepted
    checkWithSignatureSlot(
      signatureSlot = slot + 1,
      expectValid = true)

  test "validateSyncCommitteeMessage - Duplicate pubkey":
    prepare(numValidators = SLOTS_PER_EPOCH)

    for i in 0 ..< SLOTS_PER_EPOCH:
      dag.addBlock(cache, verifier, quarantine[])

    const
      subcommitteeIdx = 0.SyncSubcommitteeIndex
      indexInSubcommittee = 0
    let
      state = assignClone(dag.headState.altairData)
      slot = state[].data.slot
      (validator, expectedCount, msg) = dag.getSyncCommitteeMessage(
        slot, subcommitteeIdx, indexInSubcommittee)

      res = waitFor validateSyncCommitteeMessage(
        dag, quarantine, batchCrypto, syncCommitteePool,
        msg, subcommitteeIdx, slot.start_beacon_time(cfg.timeParams),
        checkSignature = true)
      (bid, cookedSig, positions) = res.get()

    syncCommitteePool[].addSyncCommitteeMessage(
      msg.slot,
      bid,
      msg.validator_index,
      cookedSig,
      subcommitteeIdx,
      positions)

    let
      contrib = block:
        let contrib = (ref SignedContributionAndProof)()
        check:
          syncCommitteePool[].produceContribution(
            slot, bid, subcommitteeIdx,
            contrib.message.contribution)
        syncCommitteePool[].addContribution(
          contrib[], bid,
          contrib.message.contribution.signature.load.get)
        let signRes = waitFor validator.getContributionAndProofSignature(
          state[].data.fork, state[].data.genesis_validators_root,
          contrib[].message)
        doAssert(signRes.isOk())
        contrib[].signature = signRes.get()
        contrib
      aggregate = syncCommitteePool[].produceSyncAggregate(bid, slot + 1)

    check:
      expectedCount > 1 # Cover edge case
      res.isOk
      contrib.message.contribution.aggregation_bits.countOnes == expectedCount
      aggregate.sync_committee_bits.countOnes == expectedCount

      # Same message twice should be ignored
      validateSyncCommitteeMessage(
        dag, quarantine, batchCrypto, syncCommitteePool,
        msg, subcommitteeIdx,
        state[].data.slot.start_beacon_time(cfg.timeParams),
        true).waitFor().isErr()

suite "Gossip validation - Fulu":
  setup:
    let
      rng = HmacDrbgContext.new()
      cfg = genesisTestRuntimeConfig(ConsensusFork.Fulu)
      validatorMonitor = newClone(ValidatorMonitor.init(cfg))
      dag = ChainDAGRef.init(
        cfg, cfg.makeTestDB(SLOTS_PER_EPOCH * 3), validatorMonitor, {})
      quarantine = newClone(Quarantine.init(cfg))
      envQuarantine = newClone(EnvelopeQuarantine.init())
    var
      taskpool = Taskpool.new()
      verifier = BatchVerifier.init(rng, taskpool)
      cache: StateCache
      info: ForkedEpochInfo

  teardown:
    taskpool.shutdown()

  test "validateBeaconBlock - Proposer equivocation":
    # genesis <- b1 <- b2
    #         <- x1 <- x2
    #         <------- c2
    let
      stateB = assignClone(dag.headState)
      stateX = assignClone(dag.headState)
      stateC = assignClone(dag.headState)
      b1 = addTestBlock(
        stateB[], cache, graffiti = "b1".graffiti, cfg = cfg).fuluData
      b2 = addTestBlock(
        stateB[], cache, graffiti = "b2".graffiti, cfg = cfg).fuluData
      x1 = addTestBlock(
        stateX[], cache, graffiti = "x1".graffiti, cfg = cfg).fuluData
      x2 = addTestBlock(
        stateX[], cache, graffiti = "x2".graffiti, cfg = cfg).fuluData
    check cfg.process_slots(
      stateC[], b1.message.slot, cache, info, {}).isOk()
    let
      c2 = addTestBlock(
        stateC[], cache, graffiti = "c2".graffiti, cfg = cfg).fuluData
      wallTime = b2.message.slot.start_beacon_time(cfg.timeParams)
    var c2BadSig = c2
    c2BadSig.signature.blob[0] += 1

    template validate(blck: ForkySignedBeaconBlock): untyped =
      dag.validateBeaconBlock(quarantine, envQuarantine, blck, wallTime, {})

    check:
      validate(x2).error()[0] == ValidationResult.Ignore  # Orphan, no x1
      validate(c2BadSig).error()[0] == ValidationResult.Reject
      validate(c2).isOk()  # Invalid sig didn't mark (slot, proposer_index) seen

      validate(b1).isOk()
      validate(x1).error()[0] == ValidationResult.Ignore  # Already seen at slot

    let added = dag.addHeadBlock(verifier, b1, nil)
    check:
      added.isOk()
      validate(b2).error()[0] == ValidationResult.Ignore  # From quarantine

  test "validateDataColumnSidecar - unverified copy in quarantine":
    let batchCrypto = BatchCrypto.new(
      rng, cfg.timeParams, eager = proc(): bool = false,
      genesis_validators_root = dag.genesis_validators_root, taskpool).expect(
        "working batcher")

    # A block with one blob, and its column sidecars
    var blob: array[kzg_abi.BYTES_PER_BLOB, byte]
    for i in 0 ..< kzg_abi.BYTES_PER_BLOB:
      # Keep each field element below the BLS modulus
      blob[i] =
        if i mod kzg_abi.BYTES_PER_FIELD_ELEMENT == 0: 114'u8 else: byte(i mod 256)
    let
      kzgBlob = kzg.KzgBlob(bytes: blob)
      commitment = kzg.blobToKzgCommitment(kzgBlob).expect("commitment")
      proofs = kzg.computeCellsAndKzgProofs(kzgBlob).expect("cells").proofs.mapIt(
        kzg.KzgProof(it))
      state = assignClone(dag.headState)
    # Blocks after this slot carry an execution payload, with blobs
    check cfg.process_slots(
      state[], cfg.lastPremergeSlotInTestCfg + 1, cache, info, {}).isOk()
    let
      engineBlock = withState(state[]):
        when consensusFork == ConsensusFork.Fulu:
          addTestEngineBlock(
            cfg, ConsensusFork.Fulu, forkyState, cache,
            blobs_bundle = testblockutil.BlobsBundle(
              commitments: @[commitment], proofs: proofs,
              blobs: @[kzgBlob.bytes]))
        else:
          raiseAssert "Fulu genesis expected"
      sidecars = assemble_data_column_sidecars(
        engineBlock.blck, @[kzgBlob], proofs, supernodeMap)
      sidecar = sidecars[0]
      blockRoot = engineBlock.blck.root
      wallTime = engineBlock.blck.message.slot.start_beacon_time(cfg.timeParams)
      subnetId = compute_subnet_for_data_column_sidecar(sidecar[].index)
      colQuarantine = newClone(FuluColumnQuarantine.init(
        dag.cfg, toSeq(ColumnIndex(0) ..< ColumnIndex(NUMBER_OF_COLUMNS)),
        dag.db.getQuarantineDB(), 10, nil))

    # A copy with a wrong KZG proof, received outside gossip and not yet checked
    let badCopy = newClone(sidecar[])
    badCopy[].kzg_proofs[0] = sidecars[1][].kzg_proofs[0]
    colQuarantine[].put(blockRoot, badCopy, verified = false)

    check:
      (waitFor dag.validateDataColumnSidecar(
        batchCrypto, quarantine, colQuarantine, badCopy, wallTime,
        subnetId)).error()[0] == ValidationResult.Reject
      # The unchecked copy does not make the valid sidecar a repeat
      (waitFor dag.validateDataColumnSidecar(
        batchCrypto, quarantine, colQuarantine, sidecar, wallTime,
        subnetId)).isOk()

    colQuarantine[].put(blockRoot, sidecar, verified = true)
    check:
      (waitFor dag.validateDataColumnSidecar(
        batchCrypto, quarantine, colQuarantine, sidecar, wallTime,
        subnetId)).error()[0] == ValidationResult.Ignore

  test "validateDataColumnSidecar - another block of the same proposer and slot":
    let batchCrypto = BatchCrypto.new(
      rng, cfg.timeParams, eager = proc(): bool = false,
      genesis_validators_root = dag.genesis_validators_root, taskpool).expect(
        "working batcher")

    var blob: array[kzg_abi.BYTES_PER_BLOB, byte]
    for i in 0 ..< kzg_abi.BYTES_PER_BLOB:
      # Keep each field element below the BLS modulus
      blob[i] =
        if i mod kzg_abi.BYTES_PER_FIELD_ELEMENT == 0: 114'u8 else: byte(i mod 256)
    let
      kzgBlob = kzg.KzgBlob(bytes: blob)
      commitment = kzg.blobToKzgCommitment(kzgBlob).expect("commitment")
      proofs = kzg.computeCellsAndKzgProofs(kzgBlob).expect("cells").proofs.mapIt(
        kzg.KzgProof(it))
      state = assignClone(dag.headState)
    # Blocks after this slot carry an execution payload, with blobs
    check cfg.process_slots(
      state[], cfg.lastPremergeSlotInTestCfg + 1, cache, info, {}).isOk()

    # Two blocks of one proposer for one slot, with the same blob
    template engineBlock(graffitiText: string): untyped =
      block:
        let blockState = assignClone(state[])
        withState(blockState[]):
          when consensusFork == ConsensusFork.Fulu:
            addTestEngineBlock(
              cfg, ConsensusFork.Fulu, forkyState, cache,
              graffiti = graffitiText.graffiti,
              blobs_bundle = testblockutil.BlobsBundle(
                commitments: @[commitment], proofs: proofs,
                blobs: @[kzgBlob.bytes]))
          else:
            raiseAssert "Fulu genesis expected"
    let
      blockA = engineBlock("a")
      blockB = engineBlock("b")
      sidecarA = assemble_data_column_sidecars(
        blockA.blck, @[kzgBlob], proofs, supernodeMap)[0]
      sidecarB = assemble_data_column_sidecars(
        blockB.blck, @[kzgBlob], proofs, supernodeMap)[0]
      wallTime = blockA.blck.message.slot.start_beacon_time(cfg.timeParams)
      subnetId = compute_subnet_for_data_column_sidecar(sidecarA[].index)
      colQuarantine = newClone(FuluColumnQuarantine.init(
        dag.cfg, toSeq(ColumnIndex(0) ..< ColumnIndex(NUMBER_OF_COLUMNS)),
        dag.db.getQuarantineDB(), 10, nil))
    check:
      blockA.blck.root != blockB.blck.root
      blockA.blck.message.slot == blockB.blck.message.slot
      blockA.blck.message.proposer_index == blockB.blck.message.proposer_index
      (waitFor dag.validateDataColumnSidecar(
        batchCrypto, quarantine, colQuarantine, sidecarA, wallTime,
        subnetId)).isOk()

    colQuarantine[].put(blockA.blck.root, sidecarA, verified = true)
    check:
      # Valid on its own, but not the first for (slot, proposer_index, index)
      (waitFor dag.validateDataColumnSidecar(
        batchCrypto, quarantine, colQuarantine, sidecarB, wallTime,
        subnetId)).error()[0] == ValidationResult.Ignore

doAssert kzg.freeTrustedSetup().isOk
