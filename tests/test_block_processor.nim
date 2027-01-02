# beacon_chain
# Copyright (c) 2018-2027 Status Research & Development GmbH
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
  kzg4844 as kzg,
  kzg4844/kzg_abi,
  ../beacon_chain/conf,
  ../beacon_chain/spec/[beaconstate, forks, helpers,
    peerdas_helpers, state_transition],
  ../beacon_chain/gossip_processing/block_processor,
  ../beacon_chain/consensus_object_pools/[
    blockchain_dag, block_quarantine, block_clearance, column_quarantine,
    consensus_manager, envelope_quarantine
  ],
  ../beacon_chain/el/el_manager,
  ./[testblockutil, testdbutil, testutil]

from std/sequtils import mapIt
from std/strutils import rsplit
from chronos/unittest2/asynctests import asyncTest
from ../beacon_chain/consensus_object_pools/attestation_pool import
  AttestationPool, init
from ../beacon_chain/spec/column_map import supernodeMap
from ../beacon_chain/spec/eth2_apis/dynamic_fee_recipients import
  DynamicFeeRecipientsStore, addMapping, init
from ../beacon_chain/gossip_processing/gossip_validation import
  ValidationResult, validateExecutionPayload
from ../beacon_chain/validators/action_tracker import ActionTracker
from ../beacon_chain/validators/keystore_management import KeymanagerHost

block:
  template sourceDir: string = currentSourcePath.rsplit(DirSep, 1)[0]
  doAssert kzg.loadTrustedSetup(
    sourceDir &
      "/../vendor/nim-kzg4844/kzg4844/csources/src/trusted_setup.txt", 7).isOk

# Helper to create valid KZG blobs
func createValidKzgBlob(): kzg.KzgBlob =
  # Create a blob with valid field elements
  # Each field element must be < BLS modulus (top byte must be <= 114)
  const MAX_TOP_BYTE = 114
  var blob: array[kzg_abi.BYTES_PER_BLOB, byte]
  for i in 0 ..< kzg_abi.BYTES_PER_BLOB:
    if i mod kzg_abi.BYTES_PER_FIELD_ELEMENT == 0:  # First byte of each field element
      blob[i] = MAX_TOP_BYTE  # Safe value
    else:
      blob[i] = byte(i mod 256)
  kzg.KzgBlob(bytes: blob)

proc pruneAtFinalization(dag: ChainDAGRef) =
  if dag.needStateCachesAndForkChoicePruning():
    dag.pruneStateCachesDAG()

suite "Block processor" & preset():
  setup:
    var taskpool = Taskpool.new()
    let
      rng = HmacDrbgContext.new()
      cfg = block:
        var res = defaultRuntimeConfig
        res.ALTAIR_FORK_EPOCH = GENESIS_EPOCH
        res.BELLATRIX_FORK_EPOCH = GENESIS_EPOCH
        res.CAPELLA_FORK_EPOCH = Epoch(1)
        res.DENEB_FORK_EPOCH = Epoch(2)
        res.ELECTRA_FORK_EPOCH = Epoch(3)
        res.FULU_FORK_EPOCH = Epoch(4)
        res.GLOAS_FORK_EPOCH = Epoch(5)
        res
      db = cfg.makeTestDB(SLOTS_PER_EPOCH)
      validatorMonitor = newClone(ValidatorMonitor.init(cfg))
      dag = ChainDAGRef.init(cfg, db, validatorMonitor, {})
      quarantine = newClone(Quarantine.init(cfg))
      dataColumnQuarantine = newClone(FuluColumnQuarantine())
      gloasColumnQuarantine = newClone(GloasColumnQuarantine())
      envelopeQuarantine = newClone(EnvelopeQuarantine.init())
      attestationPool = newClone(AttestationPool.init(dag, quarantine))
      elManager = new ELManager # TODO: initialise this properly
      actionTracker = default(ActionTracker)
      dynamicFeeRecipientsStore = newClone(DynamicFeeRecipientsStore.init())
      consensusManager = ConsensusManager.new(
        dag,
        attestationPool,
        quarantine,
        elManager,
        actionTracker,
        dynamicFeeRecipientsStore,
        "",
        Opt.some default(Eth1Address),
        defaultGasLimit,
      )
      state = newClone(dag.headState)
      getTimeFn = proc(): BeaconTime =
        state[].slot.start_beacon_time(cfg.timeParams)
      batchVerifier = BatchVerifier.new(rng, taskpool)
    var
      cache: StateCache
      info: ForkedEpochInfo

    cfg.process_slots(state[], cfg.lastPremergeSlotInTestCfg, cache, info, {}).expect(
      "OK"
    )

  teardown:
    taskpool.shutdown()

  test "Execution deadline follows an early block's slot" & preset():
    let
      blockSlot = Slot(2)
      slotStart = blockSlot.start_beacon_time(dag.timeParams)
      wallTime = slotStart - chronos.milliseconds(400)
      cutoff =
        (blockSlot + 1).start_beacon_time(dag.timeParams) - chronos.seconds(1)

    check:
      nextSlotDeadline(wallTime, dag, blockSlot) ==
        chronos.nanoseconds((cutoff - wallTime).nanoseconds)
      nextSlotDeadline(slotStart, dag, blockSlot) ==
        chronos.nanoseconds((cutoff - slotStart).nanoseconds)

  test "Execution deadline preserves current and late block budgets" & preset():
    let
      blockSlot = Slot(2)
      slotStart = blockSlot.start_beacon_time(dag.timeParams)
      cutoff =
        (blockSlot + 1).start_beacon_time(dag.timeParams) - chronos.seconds(1)
      wallTime = slotStart + chronos.seconds(1)
      lateWallTime =
        (blockSlot + 1).start_beacon_time(dag.timeParams) +
          chronos.milliseconds(500)
      lateCutoff =
        (blockSlot + 2).start_beacon_time(dag.timeParams) - chronos.seconds(1)

    check:
      nextSlotDeadline(wallTime, dag, blockSlot) ==
        chronos.nanoseconds((cutoff - wallTime).nanoseconds)
      nextSlotDeadline(cutoff, dag, blockSlot) == chronos.seconds(0)
      nextSlotDeadline(cutoff - chronos.nanoseconds(1), dag, blockSlot) ==
        chronos.nanoseconds(1)
      nextSlotDeadline(cutoff + chronos.nanoseconds(1), dag, blockSlot) ==
        chronos.seconds(0)
      nextSlotDeadline(lateWallTime, dag, blockSlot) ==
        chronos.nanoseconds((lateCutoff - lateWallTime).nanoseconds)

  test "Execution deadline bounds a distant future block" & preset():
    let
      wallSlot = Slot(2)
      wallTime =
        wallSlot.start_beacon_time(dag.timeParams) + chronos.seconds(1)

    check:
      nextSlotDeadline(wallTime, dag, Slot(100)) ==
        nextSlotDeadline(wallTime, dag, wallSlot + 1)
      nextSlotDeadline(wallTime, dag, FAR_FUTURE_SLOT) ==
        nextSlotDeadline(wallTime, dag, wallSlot + 1)

  asyncTest "Reverse order block add & get" & preset():
    let
      processor = BlockProcessor.new(
        false, "", "", batchVerifier, consensusManager, validatorMonitor,
        dataColumnQuarantine, gloasColumnQuarantine, envelopeQuarantine,
        getTimeFn)
      b1 = addTestBlock(state[], cache, cfg = cfg).bellatrixData
      b2 = addTestBlock(state[], cache, cfg = cfg).bellatrixData

      missing = await processor.addBlock(MsgSource.gossip, b2, noSidecars)

    check:
      missing.error == VerifierError.MissingParent
      not dag.containsForkBlock(b2.root) # Unresolved, shouldn't show up
      (b2.message.slot, b2.message.proposer_index) notin
        quarantine[].seenProposerSlots

      FetchRecord(root: b1.root) in quarantine[].checkMissing(32)

    let
      status = await processor.addBlock(MsgSource.gossip, b1, noSidecars)
      b1Get = dag.getBlockRef(b1.root)

    check:
      status.isOk
      b1Get.isSome()
      dag.containsForkBlock(b1.root)
      not dag.containsForkBlock(b2.root) # Async pipeline must still run

    while processor[].hasBlocks():
      await sleepAsync(0.milliseconds)

    let b2Get = dag.getBlockRef(b2.root)

    check:
      b2Get.isSome()

      b2Get.get().parent == b1Get.get()
      (b2.message.slot, b2.message.proposer_index) in
        quarantine[].seenProposerSlots

    dag.updateHead(b2Get.get(), quarantine[], [])
    dag.pruneAtFinalization()

    # The heads structure should have been updated to contain only the new
    # b2 head
    check:
      dag.heads.mapIt(it) == @[b2Get.get()]

    # check that init also reloads block graph
    let
      validatorMonitor2 = newClone(ValidatorMonitor.init(cfg))
      dag2 = ChainDAGRef.init(cfg, db, validatorMonitor2, {})

    check:
      # ensure we loaded the correct head state
      dag2.head.root == b2.root
      dag2.headState.root == b2.message.state_root
      dag2.getBlockRef(b1.root).isSome()
      dag2.getBlockRef(b2.root).isSome()
      dag2.heads.len == 1
      dag2.heads[0].root == b2.root
      dag2.forkBlocksMatchHeads()

  asyncTest "Multiple heads" & preset():
    var
      cache2: StateCache
      cache3: StateCache
    let
      processor = BlockProcessor.new(
        false, "", "", batchVerifier, consensusManager, validatorMonitor,
        dataColumnQuarantine, gloasColumnQuarantine, envelopeQuarantine,
        getTimeFn)

      # 0 <- 1a <- 2aa
      #         <- 2ab
      #   <- 1b <- 2ba
      #         <- 2bb
      s2ba = assignClone(state[])
      b1a = addTestBlock(state[], cache, cfg = cfg).bellatrixData
      s2ab = assignClone(state[])
      b2aa = addTestBlock(
        state[], cache, graffiti = "aa".graffiti, cfg = cfg).bellatrixData
      b2ab = addTestBlock(
        s2ab[], cache3, graffiti = "ab".graffiti, cfg = cfg).bellatrixData
      b1b = addTestBlock(
        s2ba[], cache2, graffiti = "b".graffiti, cfg = cfg).bellatrixData
      s2bb = assignClone(s2ba[])
      b2ba = addTestBlock(
        s2ba[], cache2, graffiti = "ba".graffiti, cfg = cfg).bellatrixData
      b2bb = addTestBlock(
        s2bb[], cache3, graffiti = "bb".graffiti, cfg = cfg).bellatrixData
    check:
      (await processor.addBlock(MsgSource.gossip, b1a, noSidecars)).isOk
      (await processor.addBlock(MsgSource.gossip, b2aa, noSidecars)).isOk
      (await processor.addBlock(MsgSource.gossip, b2ab, noSidecars)).isOk
      (await processor.addBlock(MsgSource.gossip, b1b, noSidecars)).isOk
      (await processor.addBlock(MsgSource.gossip, b2ba, noSidecars)).isOk
      (await processor.addBlock(MsgSource.gossip, b2bb, noSidecars)).isOk
      dag.heads.len == 4
    dag.updateHead(dag.getBlockRef(b2ab.root).get(), quarantine[], [])

    let
      validatorMonitor2 = newClone(ValidatorMonitor.init(cfg))
      dag2 = ChainDAGRef.init(cfg, db, validatorMonitor2, {})
    check:
      dag2.head.root == b2ab.root
      dag2.heads.mapIt(it.bid).toHashSet == dag.heads.mapIt(it.bid).toHashSet
      dag2.forkBlocksMatchHeads()

    let
      quarantine2 = newClone(Quarantine.init(cfg))
      pool2 = newClone(AttestationPool.init(dag2, quarantine2))
    check pool2[].forkChoiceMatchesHeads()

    for importMode in LightClientDataImportMode:
      let
        validatorMonitor3 = newClone(ValidatorMonitor.init(cfg))
        dag3 = ChainDAGRef.init(
          cfg, db, validatorMonitor3, {},
          lcDataConfig = LightClientDataConfig(
            serve: true, importMode: importMode))
      check:
        dag3.head.root == b2ab.root
        dag3.heads.len == 4
        dag3.forkBlocksMatchHeads()
        dag3.lcDataMatchesHeads()

  asyncTest "Invalidate block root" & preset():
    let
      b1 = addTestBlock(state[], cache, cfg = cfg).bellatrixData
      b2 = addTestBlock(state[], cache, cfg = cfg).bellatrixData
      processor = BlockProcessor.new(
        false, "", "", batchVerifier, consensusManager, validatorMonitor,
        dataColumnQuarantine, gloasColumnQuarantine, envelopeQuarantine,
        getTimeFn, invalidBlockRoots = @[b2.root])

    block:
      let res = await processor.addBlock(MsgSource.gossip, b2, noSidecars)
      check:
        res.isErr
        not dag.containsForkBlock(b1.root)
        not dag.containsForkBlock(b2.root)

    block:
      let res = await processor.addBlock(MsgSource.gossip, b1, noSidecars)
      check:
        res.isOk
        dag.containsForkBlock(b1.root)
        not dag.containsForkBlock(b2.root)
      while processor[].hasBlocks():
        await sleepAsync(0.milliseconds)
      check:
        dag.containsForkBlock(b1.root)
        not dag.containsForkBlock(b2.root)

    block:
      let res = await processor.addBlock(MsgSource.gossip, b2, noSidecars)
      check:
        res == Result[void, VerifierError].err VerifierError.Invalid
        dag.containsForkBlock(b1.root)
        not dag.containsForkBlock(b2.root)

  asyncTest "Invalidate existing block root" & preset():
    var
      cache2: StateCache
      cache3: StateCache
    let
      processor = BlockProcessor.new(
        false, "", "", batchVerifier, consensusManager, validatorMonitor,
        dataColumnQuarantine, gloasColumnQuarantine, envelopeQuarantine,
        getTimeFn)

      # 0 <- 1a <- 2a <- 3a
      #   <- 1b <- 2ba
      #         <- 2bb
      s2ba = assignClone(state[])
      b1a = addTestBlock(state[], cache, cfg = cfg).bellatrixData
      b2a = addTestBlock(state[], cache, cfg = cfg).bellatrixData
      b3a = addTestBlock(state[], cache, cfg = cfg).bellatrixData
      b1b = addTestBlock(
        s2ba[], cache2, graffiti = "b".graffiti, cfg = cfg).bellatrixData
      s2bb = assignClone(s2ba[])
      b2ba = addTestBlock(
        s2ba[], cache2, graffiti = "ba".graffiti, cfg = cfg).bellatrixData
      b2bb = addTestBlock(
        s2bb[], cache3, graffiti = "bb".graffiti, cfg = cfg).bellatrixData
    check:
      (await processor.addBlock(MsgSource.gossip, b1a, noSidecars)).isOk
      (await processor.addBlock(MsgSource.gossip, b2a, noSidecars)).isOk
      (await processor.addBlock(MsgSource.gossip, b3a, noSidecars)).isOk
      (await processor.addBlock(MsgSource.gossip, b1b, noSidecars)).isOk
      (await processor.addBlock(MsgSource.gossip, b2ba, noSidecars)).isOk
      (await processor.addBlock(MsgSource.gossip, b2bb, noSidecars)).isOk
      dag.heads.len == 3
    dag.updateHead(dag.getBlockRef(b3a.root).get(), quarantine[], [])

    let
      validatorMonitor2 = newClone(ValidatorMonitor.init(cfg))
      dag2 = ChainDAGRef.init(
        cfg, db, validatorMonitor2, {},
        invalidBlockRoots = @[b2a.root, b2bb.root])
    check:
      dag2.head.root == b1a.root
      dag2.heads.toHashSet == toHashSet [
        dag2.getBlockRef(b1a.root).expect("Valid"),
        dag2.getBlockRef(b2ba.root).expect("Valid")]
      dag2.getForkedBlock(b1b.root).isSome
      dag2.getForkedBlock(b2a.root).isNone
      dag2.getForkedBlock(b3a.root).isNone
      dag2.getForkedBlock(b2bb.root).isNone
      dag2.forkBlocksMatchHeads()

  asyncTest "Process a block from each fork (without blobs)" & preset():
    let processor = BlockProcessor.new(
      false, "", "", batchVerifier, consensusManager, validatorMonitor,
      dataColumnQuarantine, gloasColumnQuarantine, envelopeQuarantine,
      getTimeFn)

    for consensusFork in ConsensusFork.Bellatrix .. ConsensusFork.Gloas:
      process_slots(
        cfg,
        state[],
        max(
          state[].slot + 1,
          cfg.consensusForkEpoch(consensusFork).start_slot,
        ),
        cache,
        info,
        {},
      )
      .expect("OK")

      withState(state[]):
        let b0 = addTestEngineBlock(cfg, consensusFork, forkyState, cache)
        when consensusFork == ConsensusFork.Fulu:
          let sidecarsOpt = Opt.none(fulu.DataColumnSidecarsForImport)
        else:
          let sidecarsOpt = noSidecars
        check (await processor.addBlock(
          MsgSource.gossip, b0.blck, sidecarsOpt
        )).isOk()

        when consensusFork == ConsensusFork.Gloas:
          check (await processor.addPayload(
            b0.blck, b0.envelope, Opt.none(gloas.DataColumnSidecars)
          )).isOk()

  asyncTest "Process Fulu block with data column sidecars" & preset():
    # Advance to Fulu fork
    process_slots(
      cfg, state[], start_slot(cfg.FULU_FORK_EPOCH),
      cache, info, {}
    ).expect("OK")

    let processor = BlockProcessor.new(
      false, "", "", batchVerifier, consensusManager, validatorMonitor,
      dataColumnQuarantine, gloasColumnQuarantine, envelopeQuarantine,
      getTimeFn
    )

    withState(state[]):
      when consensusFork == ConsensusFork.Fulu:
        # Create valid blobs and compute cells/proofs
        let kzgBlob = createValidKzgBlob()
        let commitment = kzg.blobToKzgCommitment(kzgBlob).valueOr:
          raiseAssert "Failed to create commitment"

        var
          computed = false
          proofs: seq[kzg.KzgProof]
        kzg.computeCellsAndKzgProofs(kzgBlob).isErrOr:
          computed = true
          proofs = value.proofs.mapIt(kzg.KzgProof(it))
        doAssert computed, "Failed to compute cells and proofs"

        # Build BlobsBundle
        let blobsBundle = testblockutil.BlobsBundle(
          commitments: @[commitment],
          proofs: proofs,
          blobs: @[kzgBlob.bytes]
        )

        # Create block with blobs
        let engineBlock = addTestEngineBlock(
          cfg, ConsensusFork.Fulu, forkyState, cache,
          blobs_bundle = blobsBundle,
        )

        # Assemble data column sidecars
        let dataColumnSidecars = assemble_data_column_sidecars(
          engineBlock.blck, @[kzgBlob], proofs, supernodeMap
        )

        # Process the block with data columns
        let res = await processor.addBlock(
          MsgSource.gossip,
          engineBlock.blck,
          # Untrusted, so this also exercises the KZG check in `storeBlock`
          Opt.some(fulu.DataColumnSidecarsForImport(
            untrusted: dataColumnSidecars))
        )

        check:
          res.isOk
          dag.containsForkBlock(engineBlock.blck.root)

  asyncTest "Process Fulu block without data column sidecars" & preset():
    # Advance to Fulu fork
    process_slots(
      cfg, state[], start_slot(cfg.FULU_FORK_EPOCH),
      cache, info, {}
    ).expect("OK")

    let processor = BlockProcessor.new(
      false, "", "", batchVerifier, consensusManager, validatorMonitor,
      dataColumnQuarantine, gloasColumnQuarantine, envelopeQuarantine,
      getTimeFn
    )

    withState(state[]):
      when consensusFork == ConsensusFork.Fulu:
        # Create block without blobs
        let engineBlock = addTestEngineBlock(cfg, ConsensusFork.Fulu, forkyState, cache)

        # Verify block has no blob commitments
        check:
          engineBlock.blck.message.body.blob_kzg_commitments.len == 0

        # Process should succeed (empty commitments is valid)
        let res = await processor.addBlock(
          MsgSource.gossip,
          engineBlock.blck,
          Opt.none(fulu.DataColumnSidecarsForImport)
        )

        check:
          res.isOk
          dag.containsForkBlock(engineBlock.blck.root)

  asyncTest "Gloas block without envelope marks missing" & preset():
    # Block arrives but envelope hasn't arrived yet.
    # Block should be stored optimistically; envelope marked as missing.
    process_slots(
      cfg, state[], start_slot(cfg.GLOAS_FORK_EPOCH),
      cache, info, {}
    ).expect("OK")

    let processor = BlockProcessor.new(
      false, "", "", batchVerifier, consensusManager, validatorMonitor,
      dataColumnQuarantine, gloasColumnQuarantine, envelopeQuarantine,
      getTimeFn
    )

    withState(state[]):
      when consensusFork == ConsensusFork.Gloas:
        let engineBlock = addTestEngineBlock(
          cfg, ConsensusFork.Gloas, forkyState, cache)

        let res = await processor.addBlock(
          MsgSource.gossip, engineBlock.blck, noSidecars)

        check:
          res.isOk
          dag.containsForkBlock(engineBlock.blck.root)
          # Block stored but envelope not available, should be in missing list
          FetchRecord(root: engineBlock.blck.root) in envelopeQuarantine[].checkMissing(32)

  asyncTest "Gloas payload stays seen after its import fails" & preset():
    process_slots(
      cfg, state[], start_slot(cfg.GLOAS_FORK_EPOCH),
      cache, info, {}
    ).expect("OK")

    let processor = BlockProcessor.new(
      false, "", "", batchVerifier, consensusManager, validatorMonitor,
      dataColumnQuarantine, gloasColumnQuarantine, envelopeQuarantine,
      getTimeFn
    )

    withState(state[]):
      when consensusFork == ConsensusFork.Gloas:
        let
          commitment = kzg.blobToKzgCommitment(createValidKzgBlob()).valueOr:
            raiseAssert "Failed to create commitment"
          # The payload gets a blob transaction, but the bid has no commitments
          engineBlock = addTestEngineBlock(
            cfg, ConsensusFork.Gloas, forkyState, cache,
            blobs_bundle = testblockutil.BlobsBundle(
              commitments: @[commitment]))
          root = engineBlock.blck.root
          builderIdx = engineBlock.envelope.message.builder_index
          wallTime = getTimeFn()

        check:
          (await processor.addBlock(
            MsgSource.gossip, engineBlock.blck, noSidecars)).isOk()
          envelopeQuarantine[].peekSeen(root).isNone()

        envelopeQuarantine[].addSeen(root, builderIdx, wallTime)

        check:
          (await processor.addPayload(
            engineBlock.blck, engineBlock.envelope,
            Opt.some(default(gloas.DataColumnSidecars)))) ==
              Result[void, PayloadVerifierError].err(
                PayloadVerifierError.Invalid)
          envelopeQuarantine[].peekSeen(root) ==
            Opt.some(SeenEnvelope(
              builderIdx: builderIdx, time: wallTime, blobDataAvailable: true))
          dag.validateExecutionPayload(
            quarantine, envelopeQuarantine, engineBlock.envelope,
            wallTime).error()[0] == ValidationResult.Ignore

        var otherBuilder = engineBlock.envelope
        otherBuilder.message.builder_index = 0
        check dag.validateExecutionPayload(
          quarantine, envelopeQuarantine, otherBuilder,
          wallTime).error()[0] == ValidationResult.Reject

  asyncTest "Gloas pre-arrived envelope keeps its arrival time" & preset():
    process_slots(
      cfg, state[], start_slot(cfg.GLOAS_FORK_EPOCH),
      cache, info, {}
    ).expect("OK")

    withState(state[]):
      when consensusFork == ConsensusFork.Gloas:
        let
          engineBlock = addTestEngineBlock(
            cfg, ConsensusFork.Gloas, forkyState, cache)
          root = engineBlock.blck.root
          arrivalTime = getTimeFn()
          processor = BlockProcessor.new(
            false, "", "", batchVerifier, consensusManager, validatorMonitor,
            dataColumnQuarantine, gloasColumnQuarantine, envelopeQuarantine,
            proc(): BeaconTime = arrivalTime + chronos.seconds(4))

        check:
          dag.validateExecutionPayload(
            quarantine, envelopeQuarantine, engineBlock.envelope,
            arrivalTime).error()[0] == ValidationResult.Ignore
          (await processor.addBlock(
            MsgSource.gossip, engineBlock.blck, noSidecars)).isOk()
          envelopeQuarantine[].peekSeen(root) ==
            Opt.some(SeenEnvelope(
              builderIdx: engineBlock.envelope.message.builder_index,
              time: arrivalTime, blobDataAvailable: true))

  asyncTest "Gloas pre-arrived wrong envelope is not seen" & preset():
    process_slots(
      cfg, state[], start_slot(cfg.GLOAS_FORK_EPOCH),
      cache, info, {}
    ).expect("OK")

    let processor = BlockProcessor.new(
      false, "", "", batchVerifier, consensusManager, validatorMonitor,
      dataColumnQuarantine, gloasColumnQuarantine, envelopeQuarantine,
      getTimeFn
    )

    withState(state[]):
      when consensusFork == ConsensusFork.Gloas:
        let
          engineBlock = addTestEngineBlock(
            cfg, ConsensusFork.Gloas, forkyState, cache)
          root = engineBlock.blck.root

        # The builder signs a payload that does not match its block hash
        var wrongPayload = engineBlock.envelope
        wrongPayload.message.payload.gas_used += 1
        wrongPayload.signature = get_execution_payload_envelope_signature(
          forkyState.data.fork, forkyState.data.genesis_validators_root,
          forkyState.data.slot.epoch, wrongPayload.message,
          MockPrivKeys[engineBlock.blck.message.proposer_index]
        ).toValidatorSig()
        envelopeQuarantine[].addUntrustedOrphan(
          dag.finalizedHead.slot, wrongPayload, getTimeFn())

        check:
          (await processor.addBlock(
            MsgSource.gossip, engineBlock.blck, noSidecars)).isOk()
          envelopeQuarantine[].peekSeen(root).isNone()
          FetchRecord(root: root) in envelopeQuarantine[].checkMissing(32)
          dag.validateExecutionPayload(
            quarantine, envelopeQuarantine, engineBlock.envelope,
            getTimeFn()).isOk()

  asyncTest "Gloas block pops pre-arrived envelope from quarantine" & preset():
    # Envelope arrives before its block (orphan envelope).
    # When the block arrives, it should pop the envelope from quarantine.
    process_slots(
      cfg, state[], start_slot(cfg.GLOAS_FORK_EPOCH),
      cache, info, {}
    ).expect("OK")

    let processor = BlockProcessor.new(
      false, "", "", batchVerifier, consensusManager, validatorMonitor,
      dataColumnQuarantine, gloasColumnQuarantine, envelopeQuarantine,
      getTimeFn
    )

    withState(state[]):
      when consensusFork == ConsensusFork.Gloas:
        let engineBlock = addTestEngineBlock(
          cfg, ConsensusFork.Gloas, forkyState, cache)

        # Envelope arrives first and gets quarantined as orphan.
        let envelope = gloas.SignedExecutionPayloadEnvelope(
          message: gloas.ExecutionPayloadEnvelope(
            beacon_block_root: engineBlock.blck.root,
            builder_index: BUILDER_INDEX_SELF_BUILD,
            payload: gloas.ExecutionPayload(
              slot_number: engineBlock.blck.message.slot,
            )
          )
        )
        envelopeQuarantine[].addOrphan(dag.finalizedHead.slot, envelope)

        let res = await processor.addBlock(
          MsgSource.gossip, engineBlock.blck, noSidecars)

        check:
          res.isOk
          dag.containsForkBlock(engineBlock.blck.root)
          # Envelope was popped, not marked as orphan
          not envelopeQuarantine[].hasOrphan(envelope)

  asyncTest "Gloas envelope added twice is a duplicate" & preset():
    process_slots(
      cfg, state[], start_slot(cfg.GLOAS_FORK_EPOCH),
      cache, info, {}
    ).expect("OK")

    let processor = BlockProcessor.new(
      false, "", "", batchVerifier, consensusManager, validatorMonitor,
      dataColumnQuarantine, gloasColumnQuarantine, envelopeQuarantine,
      getTimeFn
    )

    withState(state[]):
      when consensusFork == ConsensusFork.Gloas:
        let
          engineBlock = addTestEngineBlock(
            cfg, ConsensusFork.Gloas, forkyState, cache)
          root = engineBlock.blck.root

        check (await processor.addBlock(
          MsgSource.gossip, engineBlock.blck, noSidecars)).isOk
        check:
          (await processor.addPayload(
            engineBlock.blck, engineBlock.envelope,
            Opt.some(default(gloas.DataColumnSidecars)))).isOk
          envelopeQuarantine[].peekSeen(root) ==
            Opt.some(SeenEnvelope(
              builderIdx: engineBlock.envelope.message.builder_index,
              time: getTimeFn(), blobDataAvailable: true))

        # The REST router treats this error as success, so a repeat must
        # report `Duplicate` and must not queue the envelope for a retry
        let res = await processor.addPayload(
          engineBlock.blck, engineBlock.envelope,
          Opt.none(gloas.DataColumnSidecars))
        check:
          res.isErr
          res.error == PayloadVerifierError.Duplicate
          db.containsExecutionPayloadEnvelope(root)
          not envelopeQuarantine[].hasOrphan(engineBlock.envelope)
          FetchRecord(root: root) notin envelopeQuarantine[].checkMissing(32)

        # `seenEnvelopes` is empty after a restart
        let emptyQuarantine = newClone(EnvelopeQuarantine.init())
        check dag.validateExecutionPayload(
          quarantine, emptyQuarantine, engineBlock.envelope,
          getTimeFn()).error()[0] == ValidationResult.Ignore

        var otherBuilder = engineBlock.envelope
        otherBuilder.message.builder_index = 0
        check dag.validateExecutionPayload(
          quarantine, emptyQuarantine, otherBuilder,
          getTimeFn()).error()[0] == ValidationResult.Reject

  asyncTest "Gloas column arriving after payload import is persisted" & preset():
    process_slots(
      cfg, state[], start_slot(cfg.GLOAS_FORK_EPOCH),
      cache, info, {}
    ).expect("OK")

    let
      custodyQuarantine = newClone(GloasColumnQuarantine.init(
        cfg, supernodeMap, db.getQuarantineDB(), 12, nil))
      processor = BlockProcessor.new(
        false, "", "", batchVerifier, consensusManager, validatorMonitor,
        dataColumnQuarantine, custodyQuarantine, envelopeQuarantine,
        getTimeFn
      )

    withState(state[]):
      when consensusFork == ConsensusFork.Gloas:
        let
          engineBlock = addTestEngineBlock(
            cfg, ConsensusFork.Gloas, forkyState, cache)
          root = engineBlock.blck.root
          column = (ref gloas.DataColumnSidecar)(
            index: ColumnIndex(114), slot: engineBlock.blck.message.slot,
            beacon_block_root: root)

        check (await processor.addBlock(
          MsgSource.gossip, engineBlock.blck, noSidecars)).isOk
        check (await processor.addPayload(
          engineBlock.blck, engineBlock.envelope,
          Opt.none(gloas.DataColumnSidecars))).isOk

        processor.enqueueSidecars(root, [column])

        var stored: gloas.DataColumnSidecar
        check:
          db.getDataColumnSidecar(root, ColumnIndex(114), stored)
          stored.beacon_block_root == root
          not custodyQuarantine[].hasSidecar(root, ColumnIndex(114))
          FetchRecord(root: root) notin envelopeQuarantine[].checkMissing(32)

  asyncTest "Gloas columns arriving during payload import are persisted" & preset():
    process_slots(
      cfg, state[], start_slot(cfg.GLOAS_FORK_EPOCH),
      cache, info, {}
    ).expect("OK")

    let
      custodyQuarantine = newClone(GloasColumnQuarantine.init(
        cfg, supernodeMap, db.getQuarantineDB(), 12, nil))
      processor = BlockProcessor.new(
        false, "", "", batchVerifier, consensusManager, validatorMonitor,
        dataColumnQuarantine, custodyQuarantine, envelopeQuarantine,
        getTimeFn
      )

    withState(state[]):
      when consensusFork == ConsensusFork.Gloas:
        let
          engineBlock = addTestEngineBlock(
            cfg, ConsensusFork.Gloas, forkyState, cache)
          root = engineBlock.blck.root
          column = (ref gloas.DataColumnSidecar)(
            index: ColumnIndex(13), slot: engineBlock.blck.message.slot,
            beacon_block_root: root)

        check (await processor.addBlock(
          MsgSource.gossip, engineBlock.blck, noSidecars)).isOk

        # Payload not imported yet, so this one waits in the quarantine
        processor.enqueueSidecars(root, [column])
        check custodyQuarantine[].hasSidecar(root, ColumnIndex(13))

        check (await processor.addPayload(
          engineBlock.blck, engineBlock.envelope,
          Opt.none(gloas.DataColumnSidecars))).isOk

        var stored: gloas.DataColumnSidecar
        check:
          db.getDataColumnSidecar(root, ColumnIndex(13), stored)
          not custodyQuarantine[].hasSidecar(root, ColumnIndex(13))

  asyncTest "Gloas consecutive blocks accumulate missing envelopes" & preset():
    # Multiple blocks stored optimistically, each marks its envelope as missing.
    process_slots(
      cfg, state[], start_slot(cfg.GLOAS_FORK_EPOCH),
      cache, info, {}
    ).expect("OK")

    let processor = BlockProcessor.new(
      false, "", "", batchVerifier, consensusManager, validatorMonitor,
      dataColumnQuarantine, gloasColumnQuarantine, envelopeQuarantine,
      getTimeFn
    )

    let
      b1 = addTestBlock(state[], cache, cfg = cfg).gloasData
      b2 = addTestBlock(
        state[], cache, cfg = cfg, should_extend_payload = false).gloasData

    # Process blocks in order, both without envelopes
    let res1 = await processor.addBlock(
      MsgSource.gossip, b1, noSidecars)
    check res1.isOk

    dag.updateHead(dag.getBlockRef(b1.root).get(), quarantine[], [])

    let res2 = await processor.addBlock(
      MsgSource.gossip, b2, noSidecars)
    check res2.isOk

    # Both envelopes should be missing
    let missing = envelopeQuarantine[].checkMissing(32)
    check:
      FetchRecord(root: b1.root) in missing
      FetchRecord(root: b2.root) in missing

  asyncTest "Gloas reverse order blocks with missing parent" & preset():
    # Block N+1 arrives before block N. Block N+1 goes to
    # quarantine with MissingParent. When block N arrives and is processed,
    # block N+1 should be dequeued from quarantine.
    process_slots(
      cfg, state[], start_slot(cfg.GLOAS_FORK_EPOCH),
      cache, info, {}
    ).expect("OK")

    let processor = BlockProcessor.new(
      false, "", "", batchVerifier, consensusManager, validatorMonitor,
      dataColumnQuarantine, gloasColumnQuarantine, envelopeQuarantine,
      getTimeFn
    )

    let
      b1 = addTestBlock(state[], cache, cfg = cfg).gloasData
      b2 = addTestBlock(
        state[], cache, cfg = cfg, should_extend_payload = false).gloasData

    # Block N+1 arrives first, missing parent
    let res2 = await processor.addBlock(
      MsgSource.gossip, b2, noSidecars)
    check:
      res2.error == VerifierError.MissingParent
      not dag.containsForkBlock(b2.root)

    # Block N arrives, should succeed and trigger quarantine processing
    let res1 = await processor.addBlock(
      MsgSource.gossip, b1, noSidecars)
    check:
      res1.isOk
      dag.containsForkBlock(b1.root)

    # Let async quarantine processing run
    while processor[].hasBlocks():
      await sleepAsync(0.milliseconds)

    # Block N+1 should now be in the DAG (dequeued from quarantine)
    check dag.containsForkBlock(b2.root)

  asyncTest "Gloas chain with no envelopes delivered" & preset():
    # Build a chain of blocks where no envelopes are ever delivered.
    # addTestBlock creates blocks against a state without envelopes,
    # so all blocks are consistent with each other.
    process_slots(
      cfg, state[], start_slot(cfg.GLOAS_FORK_EPOCH),
      cache, info, {}
    ).expect("OK")

    let processor = BlockProcessor.new(
      false, "", "", batchVerifier, consensusManager, validatorMonitor,
      dataColumnQuarantine, gloasColumnQuarantine, envelopeQuarantine,
      getTimeFn
    )

    let
      b1 = addTestBlock(state[], cache, cfg = cfg).gloasData
      b2 = addTestBlock(
        state[], cache, cfg = cfg, should_extend_payload = false).gloasData
      b3 = addTestBlock(
        state[], cache, cfg = cfg, should_extend_payload = false).gloasData
      b4 = addTestBlock(
        state[], cache, cfg = cfg, should_extend_payload = false).gloasData

    # Process b1-b3, none with envelopes.
    # Only update head to b1 so the DAG persists state at b1.
    # b2 and b3 are stored but head stays at b1.
    for blck in [b1, b2, b3]:
      let res = await processor.addBlock(
        MsgSource.gossip, blck, noSidecars)
      check res.isOk

    # Only advance head to b1
    dag.updateHead(dag.getBlockRef(b1.root).get(), quarantine[], [])

    # All envelopes missing
    check:
      dag.db.getExecutionPayloadEnvelope(ConsensusFork.Gloas, b1.root).isNone
      dag.db.getExecutionPayloadEnvelope(ConsensusFork.Gloas, b2.root).isNone
      dag.db.getExecutionPayloadEnvelope(ConsensusFork.Gloas, b3.root).isNone

    # Simulate node restart: reinitialize DAG from the same DB.
    # All in-memory state caches are dropped, forcing updateState to
    # replay through b1-b3 slots from disk.
    let
      validatorMonitor2 = newClone(ValidatorMonitor.init(cfg))
      dag2 = ChainDAGRef.init(cfg, db, validatorMonitor2, {})
      quarantine2 = newClone(Quarantine.init(cfg))
      attestationPool2 = newClone(AttestationPool.init(dag2, quarantine2))
      consensusManager2 = ConsensusManager.new(
        dag2, attestationPool2, quarantine2, new ELManager,
        default(ActionTracker),
        newClone(DynamicFeeRecipientsStore.init()),
        "", Opt.some default(Eth1Address), defaultGasLimit)

      state2 = newClone(dag2.headState)
      getTimeFn2 = proc(): BeaconTime =
        state2[].slot.start_beacon_time(cfg.timeParams)
      processor2 = BlockProcessor.new(
        false, "", "", batchVerifier, consensusManager2, validatorMonitor2,
        newClone(FuluColumnQuarantine()), newClone(GloasColumnQuarantine()),
        newClone(EnvelopeQuarantine.init()), getTimeFn2)

    check:
      dag2.head.root == b1.root
      dag2.heads.len == 1
      dag2.heads[0].root == b3.root
      dag2.forkBlocksMatchHeads()
      attestationPool2[].forkChoiceMatchesHeads()

    # updateState should replay through b1-b3 from
    # disk, calling applyExecutionPayloadEnvelope for each
    let res4 = await processor2.addBlock(
      MsgSource.gossip, b4, noSidecars)
    check res4.isOk

  asyncTest "Gloas block on a full parent waits for the parent payload" & preset():
    process_slots(
      cfg, state[], start_slot(cfg.GLOAS_FORK_EPOCH),
      cache, info, {}
    ).expect("OK")

    let processor = BlockProcessor.new(
      false, "", "", batchVerifier, consensusManager, validatorMonitor,
      dataColumnQuarantine, gloasColumnQuarantine, envelopeQuarantine,
      getTimeFn
    )

    withState(state[]):
      when consensusFork == ConsensusFork.Gloas:
        let b1 = addTestEngineBlock(
          cfg, ConsensusFork.Gloas, forkyState, cache)
        check (await processor.addBlock(
          MsgSource.gossip, b1.blck, noSidecars)).isOk

        process_slots(
          cfg, state[], state[].slot + 1, cache, info, {}).expect("OK")
        let b2 = addTestEngineBlock(
          cfg, ConsensusFork.Gloas, forkyState, cache)

        # The parent payload is not verified yet, so the block is quarantined,
        # and the payload is requested again
        envelopeQuarantine[].missingEvent.clear()
        check:
          (await processor.addBlock(MsgSource.sync, b2.blck, noSidecars)) ==
            Result[void, VerifierError].err(VerifierError.MissingParent)
          not dag.containsForkBlock(b2.blck.root)
          envelopeQuarantine[].missingEvent.isSet

        check (await processor.addPayload(
          b1.blck, b1.envelope, Opt.none(gloas.DataColumnSidecars))).isOk

        # Let async quarantine processing run
        while processor[].hasBlocks():
          await sleepAsync(0.milliseconds)

        check dag.containsForkBlock(b2.blck.root)

  asyncTest "Gloas proposal fcU follows the signed proposer preferences" & preset():
    process_slots(
      cfg, state[], start_slot(cfg.GLOAS_FORK_EPOCH),
      cache, info, {}
    ).expect("OK")

    let processor = BlockProcessor.new(
      false, "", "", batchVerifier, consensusManager, validatorMonitor,
      dataColumnQuarantine, gloasColumnQuarantine, envelopeQuarantine,
      getTimeFn
    )

    withState(state[]):
      when consensusFork == ConsensusFork.Gloas:
        let b1 = addTestEngineBlock(
          cfg, ConsensusFork.Gloas, forkyState, cache)
        check:
          (await processor.addBlock(
            MsgSource.gossip, b1.blck, noSidecars)).isOk
          (await processor.addPayload(
            b1.blck, b1.envelope, Opt.none(gloas.DataColumnSidecars))).isOk
          dag.head.root == b1.blck.root

    dag.head.markExecutionValid(true)
    dag.updateHeadExecutionPayload(true, true)

    let
      proposalSlot = dag.head.slot + 1
      proposer = dag.getProposer(dag.head, proposalSlot).expect("proposer")
      prepared = Eth1Address.fromHex(
        "0x00000000000000000000000000000000000000aa")
      preferences = ProposerPreferences(
        validator_index: proposer.uint64,
        proposal_slot: proposalSlot,
        fee_recipient: Eth1Address.fromHex(
          "0x00000000000000000000000000000000000000bb"),
        target_gas_limit: defaultGasLimit + 1)
      attributes = new seq[RestPayloadAttributes]
      deadline = sleepAsync(chronos.seconds(10))

    debugHezeComment "rm prepare_beacon_proposer fallback case"
    check dynamicFeeRecipientsStore[].addMapping(
      proposer, prepared, proposalSlot.epoch)
    dag.setPayloadAttributesCb(proc(data: EventPayloadAttributesObject) =
      attributes[].add data.data.payload_attributes)

    await consensusManager.prepareNextSlot(
      proposalSlot, Opt.none(ProposerPreferences), deadline)
    await consensusManager.prepareNextSlot(
      proposalSlot, Opt.some(preferences), deadline)
    await deadline.cancelAndWait()

    check:
      attributes[].len == 2
      attributes[0].suggested_fee_recipient == prepared
      attributes[0].target_gas_limit == defaultGasLimit
      attributes[1].suggested_fee_recipient == preferences.fee_recipient
      attributes[1].target_gas_limit == preferences.target_gas_limit

# Clean up KZG trusted setup at the end of all tests
doAssert kzg.freeTrustedSetup().isOk
