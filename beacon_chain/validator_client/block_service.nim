# beacon_chain
# Copyright (c) 2021-2027 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

import
  chronicles,
  ../validators/activity_metrics,
  ../spec/forks,
  ./[common, api, fallback_service]

from ../spec/helpers import get_default_auth_data
from ../spec/mev/gloas_mev import
  BuilderConfig, BuilderEntry, BuilderRequestAuth, BuilderRequestAuthData,
  SignedBuilderRequestAuth, MAX_BUILDER_ENTRIES, MAX_BUILDER_URL_SIZE,
  MAX_BUILDER_PUBKEYS

const ServiceName = "block_service"

func BlockPollInterval(timeParams: TimeParams): int64 =
  timeParams.attestationSlotOffset.nanoseconds div 4

func BlockPollOffset1(timeParams: TimeParams): TimeDiff =
  TimeDiff(nanoseconds: timeParams.BlockPollInterval)

func BlockPollOffset2(timeParams: TimeParams): TimeDiff =
  TimeDiff(nanoseconds: timeParams.BlockPollInterval * 2)

func BlockPollOffset3(timeParams: TimeParams): TimeDiff =
  TimeDiff(nanoseconds: timeParams.BlockPollInterval * 3)

logScope: service = ServiceName

func shortLog(v: Opt[UInt256]): auto =
  if v.isNone(): "<not available>" else: toString(v.get, 10)

func shortLog(v: ForkedMaybeBlindedBeaconBlock): auto =
  withForkyMaybeBlindedBlck(v):
    when consensusFork < ConsensusFork.Deneb:
      shortLog(forkyMaybeBlindedBlck)
    else:
      when isBlinded:
        shortLog(forkyMaybeBlindedBlck)
      else:
        shortLog(forkyMaybeBlindedBlck.`block`)

proc proposeBlock(
    vc: ValidatorClientRef,
    slot: Slot,
    proposerKey: ValidatorPubKey
) {.async: (raises: [CancelledError]).}

proc prepareRandao(
    vc: ValidatorClientRef,
    slot: Slot,
    proposerKey: ValidatorPubKey
) {.async: (raises: [CancelledError]).} =
  if slot == vc.beaconClock.currentSlot():
    # Its impossible to prepare RANDAO in the beginning of the epoch. Epoch
    # signature will be requested by block proposer.
    return

  if vc.getConsensusFork(vc.forkAtEpoch(slot.epoch())) == ConsensusFork.Izar:
    # [Modified in Izar] The RANDAO reveal is a proof of the VRF tree, which
    # takes no signature
    return

  let
    destSlot = slot - 1'u64
    destOffset = TimeDiff(
      nanoseconds: vc.timeParams.SLOT_DURATION.nanoseconds div 2)
    deadline = destSlot.start_beacon_time(vc.timeParams) + destOffset
    epoch = slot.epoch()
    # We going to wait to T - (T / 4 * 2), where T is proposer's
    # duty slot.
    currentSlot = (await vc.checkedWaitForSlot(destSlot, destOffset,
                   false)).valueOr:
      debug "Unable to perform RANDAO signature preparation because of " &
            "system time failure"
      return
    validator =
      vc.getValidatorForDuties(proposerKey, slot, true).valueOr: return

  if currentSlot <= destSlot:
    # We do not need result, because we want it to be cached.
    let
      start = Moment.now()
      genesisRoot = vc.beaconGenesis.genesis_validators_root
      fork = vc.forkAtEpoch(epoch)
      rsig = await validator.getEpochSignature(fork, genesisRoot, epoch)
      timeElapsed = Moment.now() - start
    if rsig.isErr():
      debug "Unable to prepare RANDAO signature", epoch = epoch,
            validator = validatorLog(validator), elapsed_time = timeElapsed,
            current_slot = currentSlot, destination_slot = destSlot,
            delay = vc.getDelay(deadline)
    else:
      debug "RANDAO signature has been prepared", epoch = epoch,
            validator = validatorLog(validator), elapsed_time = timeElapsed,
            current_slot = currentSlot, destination_slot = destSlot,
            delay = vc.getDelay(deadline)
  else:
    debug "RANDAO signature preparation timed out", epoch = epoch,
          validator = validatorLog(validator),
          current_slot = currentSlot, destination_slot = destSlot,
          delay = vc.getDelay(deadline)

proc spawnProposalTask(vc: ValidatorClientRef,
                       duty: RestProposerDuty): ProposerTask =
  ProposerTask(
    randaoFut: prepareRandao(vc, duty.slot, duty.pubkey),
    proposeFut: proposeBlock(vc, duty.slot, duty.pubkey),
    duty: duty
  )

proc publishBlockV3(
    vc: ValidatorClientRef,
    currentSlot, slot: Slot,
    fork: Fork,
    randaoReveal: ValidatorSig,
    validator: AttachedValidator
) {.async: (raises: [CancelledError]).} =
  let
    genesisRoot = vc.beaconGenesis.genesis_validators_root
    graffiti = vc.getGraffitiBytes(validator)
    vindex = validator.index.get()

  logScope:
    validator = validatorLog(validator)
    validator_index = vindex
    slot = slot
    wall_slot = currentSlot

  let
    maybeBlock =
      try:
        await vc.produceBlockV3(
          slot, randaoReveal, graffiti,
          vc.config.builderBoostFactor,
          vc.getMode()[FnKind.produceBlock])
      except ValidatorApiError as exc:
        warn "Unable to retrieve block data", reason = exc.getFailureReason()
        return
      except CancelledError as exc:
        debug "Block data production has been interrupted"
        raise exc

  withForkyMaybeBlindedBlck(maybeBlock):
    when consensusFork == ConsensusFork.Izar:
      # PQ blocks are produced by `publishPqBlock`
      warn "produceBlockV3 returned a PQ block"
      return
    elif isBlinded:
      let
        blockRoot = hash_tree_root(forkyMaybeBlindedBlck)
        blockSlot = forkyMaybeBlindedBlck.slot

      if blockSlot != slot:
        warn "Produced block data slot is not equal to proposer duty slot",
          block_type = "blinded",
          duty_slot = slot,
          bid = shortLog(BlockId(slot: blockSlot, root: blockRoot)),
          blck = shortLog(maybeBlock),
          execution_value = shortLog(maybeBlock.executionValue),
          consensus_value = shortLog(maybeBlock.consensusValue)
        return

      debug "Block produced",
            block_type = "blinded",
            bid = shortLog(BlockId(slot: blockSlot, root: blockRoot)),
            blck = shortLog(maybeBlock),
            execution_value = shortLog(maybeBlock.executionValue),
            consensus_value = shortLog(maybeBlock.consensusValue)

      let
        signingRoot =
          compute_block_signing_root(fork, genesisRoot, slot, blockRoot)
        notSlashable = vc.attachedValidators[]
          .slashingProtection
          .registerBlock(vindex, validator.pubkey, slot, signingRoot)

      logScope:
        blck = shortLog(forkyMaybeBlindedBlck)
        block_root = shortLog(blockRoot)
        signing_root = shortLog(signingRoot)

      if notSlashable.isErr():
        warn "Slashing protection activated for blinded block proposal"
        return

      let signature =
        try:
          let res = await validator.getBlockSignature(fork, genesisRoot,
                                                      blockRoot, maybeBlock)
          if res.isErr():
            warn "Unable to sign blinded block proposal using remote signer",
                 reason = res.error()
            return
          res.get()
        except CancelledError as exc:
          debug "Blinded block signature process has been interrupted"
          raise exc

      let
        signedBlock =
          ForkedSignedBlindedBeaconBlock.init(forkyMaybeBlindedBlck,
                                              blockRoot, signature)
        res =
          try:
            debug "Sending blinded block"
            await vc.publishBlindedBlockV2(
              signedBlock, BroadcastValidationType.Gossip,
              vc.getMode()[FnKind.publishBlindedBlock])
          except ValidatorApiError as exc:
            warn "Unable to publish blinded block",
                 reason = exc.getFailureReason()
            return
          except CancelledError as exc:
            debug "Blinded block publication has been interrupted"
            raise exc

      if res:
        let delay = vc.getDelay(slot.block_deadline(vc.timeParams))
        beacon_blocks_sent.inc()
        beacon_blocks_sent_delay.observe(delay.toFloatSeconds())
        notice "Blinded block published", delay = delay
      else:
        warn "Blinded block was not accepted by beacon node"
    elif consensusFork >= ConsensusFork.Izar:
      warn "Block proposals not implemented for fork", consensusFork
    else:
      let
        blockRoot = hash_tree_root(
          when consensusFork < ConsensusFork.Deneb:
            forkyMaybeBlindedBlck
          else:
            forkyMaybeBlindedBlck.`block`
        )
        blockSlot =
          when consensusFork < ConsensusFork.Deneb:
            forkyMaybeBlindedBlck.slot
          else:
            forkyMaybeBlindedBlck.`block`.slot

      if blockSlot != slot:
        warn "Produced block data slot is not equal to proposer duty slot",
          block_type = "non-blinded",
          duty_slot = slot,
          bid = shortLog(BlockId(slot: blockSlot, root: blockRoot)),
          blck = shortLog(maybeBlock),
          execution_value = shortLog(maybeBlock.executionValue),
          consensus_value = shortLog(maybeBlock.consensusValue)
        return

      debug "Block produced",
            block_type = "non-blinded",
            bid = shortLog(BlockId(slot: blockSlot, root: blockRoot)),
            blck = shortLog(maybeBlock),
            execution_value = shortLog(maybeBlock.executionValue),
            consensus_value = shortLog(maybeBlock.consensusValue)

      let
        signingRoot =
          compute_block_signing_root(fork, genesisRoot, slot, blockRoot)
        notSlashable = vc.attachedValidators[]
          .slashingProtection
          .registerBlock(vindex, validator.pubkey, slot, signingRoot)

      logScope:
        blck = shortLog(
          when consensusFork < ConsensusFork.Deneb:
            forkyMaybeBlindedBlck
          else:
            forkyMaybeBlindedBlck.`block`
        )
        block_root = shortLog(blockRoot)
        signing_root = shortLog(signingRoot)

      if notSlashable.isErr():
        warn "Slashing protection activated for block proposal"
        return

      let
        signature =
          try:
            let res = await validator.getBlockSignature(
              fork, genesisRoot, blockRoot, maybeBlock)
            if res.isErr():
              warn "Unable to sign block proposal using remote signer",
                   reason = res.error()
              return
            res.get()
          except CancelledError as exc:
            debug "Block signature process has been interrupted"
            raise exc

        signedBlockContents =
          RestPublishedSignedBlockContents.init(
            forkyMaybeBlindedBlck, blockRoot, signature)

        res =
          try:
            debug "Sending block"
            await vc.publishBlockV2(
              signedBlockContents, BroadcastValidationType.Gossip,
              vc.getMode()[FnKind.publishBlock])
          except ValidatorApiError as exc:
            warn "Unable to publish block", reason = exc.getFailureReason()
            return
          except CancelledError as exc:
            debug "Block publication has been interrupted"
            raise exc

      if res:
        let delay = vc.getDelay(slot.block_deadline(vc.timeParams))
        beacon_blocks_sent.inc()
        beacon_blocks_sent_delay.observe(delay.toFloatSeconds())
        notice "Block published", delay = delay
      else:
        warn "Block was not accepted by beacon node"

proc buildBuilderConfig(
    vc: ValidatorClientRef,
    slot: Slot,
    validator: AttachedValidator
): Future[gloas_mev.BuilderConfig] {.async: (raises: [CancelledError]).} =
  var builders: List[gloas_mev.BuilderEntry, Limit MAX_BUILDER_ENTRIES]

  if vc.config.payloadBuilderEnable:
    let genesis_fork_version = vc.forks[0].current_version
    for url in vc.config.payloadBuilderUrl:
      if url.len == 0 or url.len > MAX_BUILDER_URL_SIZE:
        continue
      let requestAuth = BuilderRequestAuth(
        data: block:
          get_default_auth_data(url).valueOr:
            warn "Invalid builder URL; skipping builder",
                 reason = error, slot = slot, url = url
            continue,
        slot: slot)
      let signature = (await validator.getBuilderRequestAuthSignature(
          genesis_fork_version, requestAuth)).valueOr:
        warn "Unable to sign builder request auth; skipping builder",
             reason = error, slot = slot, url = url
        continue

      if not builders.add(gloas_mev.BuilderEntry(
          url: BuilderUrlString.init(url),
          auth: SignedBuilderRequestAuth(
            message: requestAuth, signature: signature),
          builder_pubkeys:
            default(List[ValidatorPubKey, Limit MAX_BUILDER_PUBKEYS]),
          max_execution_payment: vc.config.builderMaxExecutionPayment.Gwei,
          min_bid: vc.config.builderMinBid.Gwei,
          builder_boost_factor: vc.config.builderBoostFactor)):
        break

  # Without a configured builder the config has no builder entries; min_bid
  # and builder_boost_factor still apply to p2p bids, so they can compete.
  gloas_mev.BuilderConfig(
    min_bid: vc.config.builderMinBid.Gwei,
    builder_boost_factor: vc.config.builderBoostFactor,
    builders: builders)

proc signAndPublishBlock(
    vc: ValidatorClientRef,
    slot: Slot,
    fork: Fork,
    genesisRoot: Eth2Digest,
    vindex: ValidatorIndex,
    validator: AttachedValidator,
    forkyBlck: ForkyBeaconBlock,
    builderUrl = Opt.none(string)
): Future[Opt[Eth2Digest]] {.async: (raises: [CancelledError]).} =
  const consensusFork = typeof(forkyBlck).kind
  static: doAssert consensusFork >= ConsensusFork.Gloas

  let blockRoot = hash_tree_root(forkyBlck)

  if forkyBlck.slot != slot:
    warn "Produced block data slot is not equal to proposer duty slot",
      duty_slot = slot,
      bid = shortLog(BlockId(slot: forkyBlck.slot, root: blockRoot))
    return Opt.none(Eth2Digest)

  let
    signingRoot =
      compute_block_signing_root(fork, genesisRoot, slot, blockRoot)
    notSlashable = vc.attachedValidators[]
      .slashingProtection
      .registerBlock(vindex, validator.pubkey, slot, signingRoot)
  if notSlashable.isErr():
    warn "Slashing protection activated for block proposal",
         block_root = shortLog(blockRoot)
    return Opt.none(Eth2Digest)

  let signature =
    try:
      (await validator.getBlockSignature(
        fork, genesisRoot, blockRoot, forkyBlck)).valueOr:
        warn "Unable to sign block proposal using remote signer",
             reason = error
        return Opt.none(Eth2Digest)
    except CancelledError as exc:
      debug "Block signature process has been interrupted"
      raise exc

  let signedBlockContents = RestPublishedSignedBlockContents.init(
    consensusFork.BlockContents(
      `block`: forkyBlck,
      kzg_proofs: default(fulu.KzgProofs),
      blobs: default(deneb.Blobs)),
    blockRoot, signature)

  let accepted =
    try:
      await vc.publishBlockV2(
        signedBlockContents, BroadcastValidationType.Gossip,
        vc.getMode()[FnKind.publishBlock], builderUrl)
    except ValidatorApiError as exc:
      warn "Unable to publish block", reason = exc.getFailureReason()
      return Opt.none(Eth2Digest)
    except CancelledError as exc:
      debug "Block publication has been interrupted"
      raise exc

  if accepted:
    let delay = vc.getDelay(slot.block_deadline(vc.timeParams))
    beacon_blocks_sent.inc()
    beacon_blocks_sent_delay.observe(delay.toFloatSeconds())
    notice "Block published",
           block_root = shortLog(blockRoot), delay = delay
    Opt.some(blockRoot)
  else:
    warn "Block was not accepted by beacon node"
    Opt.none(Eth2Digest)

proc revealPayloadEnvelope(
    vc: ValidatorClientRef,
    slot: Slot,
    blockRoot: Eth2Digest,
    fork: Fork,
    validator: AttachedValidator
) {.async: (raises: [CancelledError]).} =
  withConsensusFork(vc.getConsensusFork(fork)):
    when consensusFork >= ConsensusFork.Izar:
      debugIzarComment "stub: reveal Izar payload envelope"
    elif consensusFork >= ConsensusFork.Gloas:
      let envelope =
        try:
          (await vc.getExecutionPayloadEnvelope(
              consensusFork, slot, blockRoot)).valueOr:
            warn "No payload envelope to reveal",
                 block_root = shortLog(blockRoot)
            return
        except ValidatorApiError as exc:
          warn "Unable to fetch envelope to reveal",
               reason = exc.getFailureReason()
          return

      let signature =
        (await validator.getExecutionPayloadEnvelopeSignature(
            fork, vc.beaconGenesis.genesis_validators_root,
            slot, envelope)).valueOr:
          warn "Unable to sign execution payload envelope", reason = error
          return

      let
        signed = consensusFork.SignedExecutionPayloadEnvelope(
          message: envelope, signature: signature)
        accepted =
          try:
            await vc.publishExecutionPayloadEnvelope(
              signed, consensusFork, vc.getMode()[FnKind.publishBlock])
          except ValidatorApiError as exc:
            warn "Unable to publish execution payload envelope",
                 reason = exc.getFailureReason()
            return
      if accepted:
        notice "Execution payload envelope revealed",
               block_root = shortLog(blockRoot)
      else:
        warn "Execution payload envelope was not accepted by beacon node"
    else:
      raiseAssert "revealPayloadEnvelope unsupported in " & $consensusFork

proc revealPayloadEnvelopeContents(
    vc: ValidatorClientRef,
    slot: Slot,
    blockRoot: Eth2Digest,
    fork: Fork,
    envelope: gloas.ExecutionPayloadEnvelope | heze.ExecutionPayloadEnvelope,
    kzg_proofs: fulu.KzgProofs,
    blobs: deneb.Blobs,
    validator: AttachedValidator
) {.async: (raises: [CancelledError]).} =
  const consensusFork = typeof(envelope).kind
  let
    signature =
      (await validator.getExecutionPayloadEnvelopeSignature(
        fork, vc.beaconGenesis.genesis_validators_root, slot, envelope)).valueOr:
          warn "Unable to sign execution payload envelope", reason = error
          return

    contents = consensusFork.SignedExecutionPayloadEnvelopeContents(
      signed_execution_payload_envelope:
        consensusFork.SignedExecutionPayloadEnvelope(
          message: envelope, signature: signature),
      kzg_proofs: kzg_proofs,
      blobs: blobs)
    accepted =
      try:
        await vc.publishExecutionPayloadEnvelope(
          contents, consensusFork, vc.getMode()[FnKind.publishBlock])
      except ValidatorApiError as exc:
        warn "Unable to publish execution payload envelope contents",
             reason = exc.getFailureReason()
        return
  if accepted:
    notice "Execution payload envelope revealed (with blob data)",
           block_root = shortLog(blockRoot)
  else:
    warn "Execution payload envelope contents were not accepted by beacon node"

proc publishBlockV4(
    vc: ValidatorClientRef,
    currentSlot,
    slot: Slot,
    fork: Fork,
    randaoReveal: ValidatorSig,
    validator: AttachedValidator
) {.async: (raises: [CancelledError]).} =
  let
    genesisRoot = vc.beaconGenesis.genesis_validators_root
    graffiti = vc.getGraffitiBytes(validator)
    vindex = validator.index.get()
    builderConfig = await vc.buildBuilderConfig(slot, validator)

  logScope:
    validator = validatorLog(validator)
    validator_index = vindex
    slot = slot
    wall_slot = currentSlot

  # Derive include_payload from node topology. A multi-node VC
  # should carry the envelope itself so it can reveal on any node.
  # https://github.com/ethereum/beacon-APIs/blob/e76cf1c173be80101e130266cd08f9a108442a97/apis/validator/block.v4.yaml#L59-L72
  let includePayload = vc.beaconNodes.len > 1

  let response =
    try:
      await vc.produceBlockV4(slot, randaoReveal, graffiti, builderConfig,
                              includePayload,
                              vc.getMode()[FnKind.produceBlock])
    except ValidatorApiError as exc:
      warn "Unable to retrieve V4 block data", reason = exc.getFailureReason()
      return
    except CancelledError as exc:
      debug "V4 block production has been interrupted"
      raise exc

  case response.data.includePayload
  of true:
    withForkyProducedBlockContents(response.data.contents):
      when consensusFork == ConsensusFork.Izar:
        # PQ blocks are produced by `publishPqBlock`
        warn "produceBlockV4 returned a PQ block for a BLS RANDAO reveal"
      elif consensusFork >= ConsensusFork.Gloas:
        let blockRoot = (await vc.signAndPublishBlock(
          slot, fork, genesisRoot, vindex, validator,
          forkyContents.`block`, response.builderUrl)).valueOr:
          return
        await vc.revealPayloadEnvelopeContents(
          slot, blockRoot, fork, forkyContents.execution_payload_envelope,
          forkyContents.kzg_proofs, forkyContents.blobs, validator)
      else:
        warn "produceBlockV4 returned a pre-Gloas block"
  of false:
    withBlck(response.data.blck):
      when consensusFork == ConsensusFork.Izar:
        # PQ blocks are produced by `publishPqBlock`
        warn "produceBlockV4 returned a PQ block for a BLS RANDAO reveal"
      elif consensusFork >= ConsensusFork.Gloas:
        let blockRoot = (await vc.signAndPublishBlock(
          slot, fork, genesisRoot, vindex, validator, forkyBlck,
          response.builderUrl)).valueOr:
          return
        if forkyBlck.body.signed_execution_payload_bid.message.builder_index !=
           BUILDER_INDEX_SELF_BUILD:
          notice "Builder will reveal the payload envelope",
                 block_root = shortLog(blockRoot),
                 builder_index = forkyBlck.body.signed_execution_payload_bid
                   .message.builder_index
        else:
          await vc.revealPayloadEnvelope(slot, blockRoot, fork, validator)
      else:
        warn "produceBlockV4 returned a pre-Gloas block"

proc signAndPublishPqBlock(
    vc: ValidatorClientRef,
    slot: Slot,
    fork: Fork,
    vindex: ValidatorIndex,
    validator: AttachedValidator,
    contents: ref PqProducedBlockContents
): Future[Opt[Eth2Digest]] {.async: (raises: [CancelledError]).} =
  ## Check, sign and publish the block of ``contents``; its root if the
  ## beacon node accepted it.
  template blck: untyped = contents[].`block`
  let
    genesisRoot = vc.beaconGenesis.genesis_validators_root
    blockRoot = hash_tree_root(blck)

  logScope:
    block_root = shortLog(blockRoot)

  if blck.slot != slot:
    warn "Produced block data slot is not equal to proposer duty slot",
         block_slot = blck.slot
    return Opt.none(Eth2Digest)
  if blck.proposer_index != distinctBase(vindex):
    warn "Produced block is not a block of the proposer",
         proposer_index = blck.proposer_index
    return Opt.none(Eth2Digest)
  if contents[].execution_payload_envelope.beacon_block_root != blockRoot:
    warn "Produced payload envelope is not that of the produced block",
         envelope_block_root = shortLog(
           contents[].execution_payload_envelope.beacon_block_root)
    return Opt.none(Eth2Digest)

  let
    signingRoot =
      compute_block_signing_root(fork, genesisRoot, slot, blockRoot)
    # Slashing protection is keyed by the keystore key, as it is for the PQ
    # validators of a beacon node
    notSlashable = vc.attachedValidators[]
      .slashingProtection
      .registerBlock(vindex, validator.pubkey, slot, signingRoot)
  if notSlashable.isErr():
    warn "Slashing protection activated for block proposal"
    return Opt.none(Eth2Digest)

  # [Modified in Izar] XMSS signature at the proposer leaf of the slot
  let signature = (await validator.getPqBlockSignature(
      fork, genesisRoot, slot, blockRoot)).valueOr:
    warn "Unable to sign block proposal", reason = error
    return Opt.none(Eth2Digest)

  let accepted =
    try:
      await vc.publishBlockV2(
        RestPublishedSignedBlockContents(
          kind: ConsensusFork.Izar,
          izarData: izar.SignedBeaconBlock(
            message: blck, root: blockRoot, signature: signature)),
        BroadcastValidationType.Gossip,
        vc.getMode()[FnKind.publishBlock])
    except ValidatorApiError as exc:
      warn "Unable to publish block", reason = exc.getFailureReason()
      return Opt.none(Eth2Digest)

  if accepted:
    let delay = vc.getDelay(slot.block_deadline(vc.timeParams))
    beacon_blocks_sent.inc()
    beacon_blocks_sent_delay.observe(delay.toFloatSeconds())
    notice "Block published", blck = shortLog(blck), delay = delay
    Opt.some(blockRoot)
  else:
    warn "Block was not accepted by beacon node"
    Opt.none(Eth2Digest)

proc publishPqBlock(
    vc: ValidatorClientRef,
    currentSlot, slot: Slot,
    fork: Fork,
    validator: AttachedValidator
) {.async: (raises: [CancelledError]).} =
  ## Propose the block of ``slot`` in Izar: the beacon node builds the
  ## block and its payload envelope from the VRF proof of the slot, which
  ## stands for the RANDAO reveal; both are signed with the validator's XMSS
  ## key, the envelope once the block is published.
  let
    genesisRoot = vc.beaconGenesis.genesis_validators_root
    graffiti = vc.getGraffitiBytes(validator)
    vindex = validator.index.get()

  logScope:
    validator = validatorLog(validator)
    validator_index = vindex
    slot = slot
    wall_slot = currentSlot

  let randaoReveal = validator.getVrfProof(slot).valueOr:
    warn "Unable to generate VRF proof", reason = error
    return

  validator.doppelgangerActivity(slot.epoch)

  # [Modified in Izar] Blocks are self-built, and come with their payload
  let response =
    try:
      await vc.produceBlockV4(
        slot, randaoReveal, graffiti,
        gloas_mev.BuilderConfig(builder_boost_factor: 100),
        includePayload = true, vc.getMode()[FnKind.produceBlock])
    except ValidatorApiError as exc:
      warn "Unable to retrieve V4 block data", reason = exc.getFailureReason()
      return

  if not response.data.includePayload or
      response.data.contents.kind != ConsensusFork.Izar:
    warn "Beacon node did not produce a PQ block with its payload"
    return

  # Blocks, blobs and XMSS signatures are large: kept off the stack
  let contents = newClone(response.data.contents.izarData)

  if (await vc.signAndPublishPqBlock(
      slot, fork, vindex, validator, contents)).isNone:
    return

  # [Modified in Izar] XMSS signature at the envelope leaf of the slot
  let signature = (await validator.getPqExecutionPayloadEnvelopeSignature(
      fork, genesisRoot, slot,
      contents[].execution_payload_envelope)).valueOr:
    warn "Unable to sign execution payload envelope", reason = error
    return

  let
    signedContents = newClone(PqSignedExecutionPayloadEnvelopeContents(
      signed_execution_payload_envelope: PqSignedExecutionPayloadEnvelope(
        message: contents[].execution_payload_envelope,
        signature: signature),
      kzg_proofs: contents[].kzg_proofs,
      blobs: contents[].blobs))
    accepted =
      try:
        await vc.publishExecutionPayloadEnvelope(
          signedContents[], ConsensusFork.Izar,
          vc.getMode()[FnKind.publishBlock])
      except ValidatorApiError as exc:
        warn "Unable to publish execution payload envelope contents",
             reason = exc.getFailureReason()
        return
  if accepted:
    notice "Execution payload envelope revealed (with blob data)",
           block_root = shortLog(
             contents[].execution_payload_envelope.beacon_block_root),
           blobs = len(contents[].blobs)
  else:
    warn "Execution payload envelope contents were not accepted by beacon node"

proc publishBlock(
    vc: ValidatorClientRef,
    currentSlot, slot: Slot,
    validator: AttachedValidator
) {.async: (raises: [CancelledError]).} =
  let
    genesisRoot = vc.beaconGenesis.genesis_validators_root
    graffiti = vc.getGraffitiBytes(validator)
    fork = vc.forkAtEpoch(slot.epoch)
    vindex = validator.index.get()

  logScope:
    validator = validatorLog(validator)
    validator_index = vindex
    slot = slot
    wall_slot = currentSlot

  debug "Publishing block",
        delay = vc.getDelay(slot.block_deadline(vc.timeParams)),
        genesis_root = genesisRoot,
        graffiti = graffiti, fork = fork

  if vc.getConsensusFork(fork) == ConsensusFork.Izar:
    await vc.publishPqBlock(currentSlot, slot, fork, validator)
    return

  let
    randaoReveal =
      try:
        (await validator.getEpochSignature(fork, genesisRoot,
                                           slot.epoch())).valueOr:
          warn "Unable to generate RANDAO reveal using remote signer",
               reason = error
          return
      except CancelledError as exc:
        debug "RANDAO reveal production has been interrupted"
        raise exc

  validator.doppelgangerActivity(slot.epoch)

  if vc.getConsensusFork(fork) >= ConsensusFork.Gloas:
    await vc.publishBlockV4(currentSlot, slot, fork, randaoReveal, validator)
  else:
    await vc.publishBlockV3(currentSlot, slot, fork, randaoReveal, validator)

proc proposeBlock(
    vc: ValidatorClientRef,
    slot: Slot,
    proposerKey: ValidatorPubKey
) {.async: (raises: [CancelledError]).} =
  let
    currentSlot = (await vc.checkedWaitForSlot(slot, ZeroTimeDiff,
                                               false)).valueOr:
      error "Unable to perform block production because of system time"
      return

  if currentSlot > slot:
    warn "Skip block production for expired slot",
         current_slot = currentSlot, duties_slot = slot
    return

  let validator = vc.getValidatorForDuties(proposerKey, slot).valueOr: return

  try:
    await vc.publishBlock(currentSlot, slot, validator)
  except CancelledError as exc:
    debug "Block proposing process was interrupted",
          slot = slot, validator = validatorLog(validator)
    raise exc

proc contains(data: openArray[RestProposerDuty], task: ProposerTask): bool =
  for item in data:
    if (item.pubkey == task.duty.pubkey) and (item.slot == task.duty.slot):
      return true
  false

proc contains(data: openArray[ProposerTask], duty: RestProposerDuty): bool =
  for item in data:
    if (item.duty.pubkey == duty.pubkey) and (item.duty.slot == duty.slot):
      return true
  false

proc checkDuty(duty: RestProposerDuty, epoch: Epoch, slot: Slot): bool =
  let lastSlot = start_slot(epoch + 1'u64)
  if duty.slot >= slot:
    if duty.slot < lastSlot:
      true
    else:
      warn "Block proposal duty is in the far future, ignoring",
           duty_slot = duty.slot, pubkey = shortLog(duty.pubkey),
           wall_slot = slot, last_slot_in_epoch = (lastSlot - 1'u64)
      false
  else:
    warn "Block proposal duty is in the past, ignoring", duty_slot = duty.slot,
         pubkey = shortLog(duty.pubkey), wall_slot = slot
    false

proc addOrReplaceProposers*(vc: ValidatorClientRef, epoch: Epoch,
                            dependentRoot: Eth2Digest,
                            duties: openArray[RestProposerDuty]) =
  let
    default = ProposedData(epoch: FAR_FUTURE_EPOCH)
    currentSlot = vc.getCurrentSlot().get(Slot(0))
    epochDuties = vc.proposers.getOrDefault(epoch, default)

  if not(epochDuties.isDefault()):
    if epochDuties.dependentRoot != dependentRoot:
      let tasks =
        block:
          var res: seq[ProposerTask]
          var hashset = initHashSet[Slot]()

          for task in epochDuties.duties:
            if task notin duties:
              # Task is not relevant anymore, so cancel it.
              debug "Cancelling running proposal duty tasks",
                    slot = task.duty.slot,
                    pubkey = shortLog(task.duty.pubkey)
              task.proposeFut.cancelSoon()
              task.randaoFut.cancelSoon()
            else:
              # If task is already running for proper slot, we keep it alive.
              debug "Keep running previous proposal duty tasks",
                    slot = task.duty.slot,
                    pubkey = shortLog(task.duty.pubkey)
              res.add(task)

          for duty in duties:
            if duty notin res:
              info "Received new proposer duty", slot = duty.slot,
                    pubkey = shortLog(duty.pubkey)
              if checkDuty(duty, epoch, currentSlot):
                let task = vc.spawnProposalTask(duty)
                if duty.slot in hashset:
                  error "Multiple block proposers for this slot, " &
                        "producing blocks for all proposers", slot = duty.slot
                else:
                  hashset.incl(duty.slot)
                res.add(task)
          res
      vc.proposers[epoch] = ProposedData.init(epoch, dependentRoot, tasks)
  else:
    debug "New block proposal duties received",
          dependent_root = dependentRoot, duties_count = len(duties),
          wall_slot = currentSlot, epoch = epoch
    # Spawn new proposer tasks and modify proposers map.
    let tasks =
      block:
        var hashset = initHashSet[Slot]()
        var res: seq[ProposerTask]
        for duty in duties:
          info "Received new proposer duty", slot = duty.slot,
                pubkey = shortLog(duty.pubkey)
          if checkDuty(duty, epoch, currentSlot):
            let task = vc.spawnProposalTask(duty)
            if duty.slot in hashset:
              error "Multiple block proposers for this slot, " &
                    "producing blocks for all proposers", slot = duty.slot
            else:
              hashset.incl(duty.slot)
            res.add(task)
        res
    vc.proposers[epoch] = ProposedData.init(epoch, dependentRoot, tasks)

proc pollForEvents(service: BlockServiceRef, node: BeaconNodeServerRef,
                   response: RestHttpResponseRef, topic: static EventTopic) {.
     async: (raises: [CancelledError]).} =
  when topic == EventTopic.HeadV2:
    const topicString = "head_v2"
    type HeadChangeInfoObjectType = HeadV2ChangeInfoObject
  else:
    static: doAssert topic == EventTopic.Head
    const topicString = "head"
    type HeadChangeInfoObjectType = HeadChangeInfoObject
    template data(head: HeadChangeInfoObject): auto = head

  let vc = service.client

  logScope:
    node = node
    event_topic = topicString

  var eventTopic = topicString

  while true:
    let events =
      try:
        await response.getServerSentEvents()
      except HttpError as exc:
        debug "Unable to receive server-sent event", reason = $exc.msg
        return
      except RestError as exc:
        debug "Unable to receive server-sent event", reason = $exc.msg
        return
      except CancelledError as exc:
        raise exc

    for event in events:
      case event.name
      of "event":
        eventTopic = event.data
      of "data":
        if eventTopic == "execution_payload_available":
          let obj = EventExecutionPayloadAvailableObject
                      .decodeString(event.data).valueOr:
            debug "Got invalid execution_payload_available format",
                  reason = error
            continue
          vc.registerPayload(obj, node)
        else:
          let
            head = HeadChangeInfoObjectType.decodeString(event.data).valueOr:
              debug "Got invalid head event format", reason = error
              return
            blck = EventBeaconBlockObject(
              slot: head.data.slot,
              block_root: head.data.block_root,
              optimistic: head.data.optimistic)
          vc.registerBlock(blck, node)
          vc.registerHead(head.data)
      else:
        debug "Got some unexpected event field", event_name = event.name

    if len(events) == 0:
      break

proc runBlockEventMonitor(service: BlockServiceRef,
                          node: BeaconNodeServerRef) {.
     async: (raises: [CancelledError]).} =
  let
    vc = service.client
    roles = {BeaconNodeRole.BlockProposalData}
    statuses = {RestBeaconNodeStatus.Synced}

  logScope:
    node = node

  while true:
    while node.status notin statuses:
      await vc.waitNodes(nil, statuses, roles, true)

    let response =
      block:
        var resp: HttpClientResponseRef
        try:
          template logErrorMessage(
              resp: HttpClientResponseRef, topicString: string) =
            let body = await resp.getBodyBytes()
            await resp.closeWait()
            let
              plain = RestPlainResponse(status: resp.status,
                        contentType: resp.contentType, data: body)
              reason = plain.getErrorMessage()
            debug "Unable to obtain events stream", code = resp.status,
                  reason = reason, event_topic = topicString

          let
            currentSlot = vc.getCurrentSlot().get(Slot(0))
            afterGloas = vc.isPastGloasFork(currentSlot.epoch())
          if afterGloas:
            resp = await node.client.subscribeEventStream(
              {EventTopic.HeadV2, EventTopic.ExecutionPayloadAvailable})
            if resp.status == 200:
              Opt.some((resp: resp, useHeadV2: true))
            else:
              logErrorMessage(resp, "head_v2")
              resp = await node.client.subscribeEventStream(
                {EventTopic.Head, EventTopic.ExecutionPayloadAvailable})
              if resp.status == 200:
                Opt.some((resp: resp, useHeadV2: false))
              else:
                logErrorMessage(resp, "head")
                Opt.none(tuple[resp: HttpClientResponseRef, useHeadV2: bool])
          else:
            resp = await node.client.subscribeEventStream({EventTopic.Head})
            if resp.status == 200:
              Opt.some((resp: resp, useHeadV2: false))
            else:
              logErrorMessage(resp, "head")
              Opt.none(tuple[resp: HttpClientResponseRef, useHeadV2: bool])
        except HttpError as exc:
          debug "Unable to obtain events stream", reason = $exc.msg
          Opt.none(tuple[resp: HttpClientResponseRef, useHeadV2: bool])
        except RestError as exc:
          if not(isNil(resp)): await resp.closeWait()
          debug "Unable to obtain events stream", reason = $exc.msg
          Opt.none(tuple[resp: HttpClientResponseRef, useHeadV2: bool])
        except CancelledError as exc:
          if not(isNil(resp)): await resp.closeWait()
          debug "Block monitoring loop has been interrupted"
          raise exc

    if response.isSome():
      debug "Block monitoring connection has been established"
      vc.attesterDutiesInvalidationEvent.fire()
      vc.proposerDutiesInvalidationEvent.fire()
      vc.syncDutiesInvalidationEvent.fire()
      let (resp, useHeadV2) = response.get()
      try:
        if useHeadV2:
          await service.pollForEvents(node, resp, EventTopic.HeadV2)
        else:
          await service.pollForEvents(node, resp, EventTopic.Head)
      except CancelledError as exc:
        raise exc
      finally:
        debug "Block monitoring connection has been lost"
        await resp.closeWait()

proc pollForBlockHeaders(service: BlockServiceRef, node: BeaconNodeServerRef,
                         slot: Slot, waitTime: Duration,
                         index: int): Future[bool] {.
     async: (raises: [CancelledError]).} =
  let vc = service.client

  logScope:
    node = node
    slot = slot
    wait_time = waitTime
    schedule_index = index

  trace "Polling for block header"

  let bres =
    try:
      await sleepAsync(waitTime)
      await node.client.getBlockHeader(BlockIdent.init(BlockIdentType.Head))
    except RestError as exc:
      debug "Unable to obtain block header",
            reason = $exc.msg, error = $exc.name
      return false
    except RestResponseError as exc:
      debug "Got an error while trying to obtain block header",
            reason = exc.message, status = exc.status
      return false
    except CancelledError as exc:
      raise exc

  if bres.isNone():
    trace "Beacon node does not yet have block"
    return false

  let blockHeader = bres.get()
  if blockHeader.data.header.message.slot != slot:
    trace "Beacon node has different head slot",
          head_slot = blockHeader.data.header.message.slot,
          block_root = shortLog(blockHeader.data.root),
          optimistic = blockHeader.execution_optimistic
    return false

  let eventBlock = EventBeaconBlockObject(
    slot: blockHeader.data.header.message.slot,
    block_root: blockHeader.data.root,
    optimistic: blockHeader.execution_optimistic
  )
  vc.registerBlock(eventBlock, node)
  true

proc runBlockPollMonitor(service: BlockServiceRef,
                         node: BeaconNodeServerRef) {.
     async: (raises: [CancelledError]).} =
  let
    vc = service.client
    roles = {BeaconNodeRole.BlockProposalData}
    statuses = {RestBeaconNodeStatus.Synced}

  logScope:
    node = node

  while true:
    let currentSlot {.used.} =
      (await vc.checkedWaitForNextSlot(ZeroTimeDiff, false)).valueOr:
        continue

    while node.status notin statuses:
      await vc.waitNodes(nil, statuses, roles, true)

    let
      currentTime = vc.beaconClock.now()
      afterSlot = currentTime.slotOrZero(vc.timeParams)
      consensusFork = vc.getConsensusFork(vc.forkAtEpoch(afterSlot.epoch))

    if currentTime > afterSlot.attestation_deadline(
        vc.timeParams, consensusFork):
      # Attestation time already, lets wait for next slot.
      continue

    let
      pollTime1 = afterSlot.start_beacon_time(vc.timeParams) +
        vc.timeParams.BlockPollOffset1
      pollTime2 = afterSlot.start_beacon_time(vc.timeParams) +
        vc.timeParams.BlockPollOffset2
      pollTime3 = afterSlot.start_beacon_time(vc.timeParams) +
        vc.timeParams.BlockPollOffset3

    var pendingTasks =
      block:
        var res: seq[FutureBase]
        if currentTime <= pollTime1:
          let stime = nanoseconds((pollTime1 - currentTime).nanoseconds)
          res.add(FutureBase(
            service.pollForBlockHeaders(node, afterSlot, stime, 0)))
        if currentTime <= pollTime2:
          let stime = nanoseconds((pollTime2 - currentTime).nanoseconds)
          res.add(FutureBase(
            service.pollForBlockHeaders(node, afterSlot, stime, 1)))
        if currentTime <= pollTime3:
          let stime = nanoseconds((pollTime3 - currentTime).nanoseconds)
          res.add(FutureBase(
            service.pollForBlockHeaders(node, afterSlot, stime, 2)))
        res
    try:
      while true:
        let completedFuture =
          try:
            await race(pendingTasks)
          except ValueError:
            raiseAssert "Number of pending tasks should not be zero"
        let blockReceived =
          block:
            var res = false
            for future in pendingTasks:
              if not(future.completed()): continue
              if not(cast[Future[bool]](future).value): continue
              res = true
              break
            res
        if blockReceived:
          let pending =
            pendingTasks.filterIt(not(it.finished())).mapIt(it.cancelAndWait())
          # We use `noCancel` here because its cleanup and we have `break`
          # after it.
          await noCancel allFutures(pending)
          break
        pendingTasks.keepItIf(it != completedFuture)
        if len(pendingTasks) == 0: break
    except CancelledError as exc:
      let pending =
        pendingTasks.filterIt(not(it.finished())).mapIt(it.cancelAndWait())
      await noCancel allFutures(pending)
      raise exc

proc runBlockMonitor(
    service: BlockServiceRef
) {.async: (raises: [CancelledError]).} =
  let vc = service.client

  if vc.config.monitoringType == BlockMonitoringType.Disabled:
    info "Block monitoring disabled"
    return

  debug "Block monitoring loop is waiting for initialization"
  try:
    await allFutures(
      vc.preGenesisEvent.wait(),
      vc.forksAvailable.wait()
    )
  except CancelledError as exc:
    debug "Block monitoring loop interrupted"
    raise exc

  let
    blockNodes = vc.filterNodes(
      ResolvedBeaconNodeStatuses, {BeaconNodeRole.BlockProposalData})

  let pendingTasks =
    case vc.config.monitoringType
    of BlockMonitoringType.Disabled:
      raiseAssert "Block monitoring must not be disabled"
    of BlockMonitoringType.Poll:
      blockNodes.mapIt(service.runBlockPollMonitor(it))
    of BlockMonitoringType.Event:
      blockNodes.mapIt(service.runBlockEventMonitor(it))

  try:
    await allFutures(pendingTasks)
  except CancelledError as exc:
    let pending =
      pendingTasks.filterIt(not(it.finished())).mapIt(it.cancelAndWait())
    await noCancel allFutures(pending)
    debug "Block monitoring loop interrupted"
    raise exc

proc mainLoop(service: BlockServiceRef) {.async: (raises: []).} =
  let vc = service.client
  service.state = ServiceState.Running
  debug "Service started"
  let future = service.runBlockMonitor()
  try:
    # Future is not going to be completed, so the only way to exit, is to
    # cancel it.
    await future
  except CancelledError:
    debug "Service interrupted"

  # We going to cleanup all the pending proposer tasks.
  var res: seq[FutureBase]
  for epoch, data in vc.proposers.pairs():
    for duty in data.duties.items():
      if not(duty.proposeFut.finished()):
        res.add(duty.proposeFut.cancelAndWait())
      if not(duty.randaoFut.finished()):
        res.add(duty.randaoFut.cancelAndWait())
  await noCancel allFutures(res)

proc init*(
    t: typedesc[BlockServiceRef],
    vc: ValidatorClientRef
): Future[BlockServiceRef] {.async: (raises: []).} =
  logScope: service = ServiceName
  let res = BlockServiceRef(name: ServiceName, client: vc,
                            state: ServiceState.Initialized)
  debug "Initializing service"
  res

proc start*(service: BlockServiceRef) =
  service.lifeFut = mainLoop(service)
