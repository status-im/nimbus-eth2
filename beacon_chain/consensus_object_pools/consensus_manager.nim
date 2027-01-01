# beacon_chain
# Copyright (c) 2018-2027 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

import
  chronicles, chronos,
  ../spec/datatypes/base,
  ../spec/beaconstate,
  ../consensus_object_pools/[
    blockchain_dag, block_quarantine, attestation_pool],
  ../el/el_manager,
  ../beacon_clock,
  ./common_tools

from ../spec/eth2_apis/dynamic_fee_recipients import
  DynamicFeeRecipientsStore, getDynamicFeeRecipient
from ../validators/action_tracker import ActionTracker, getNextProposalSlot

logScope: topics = "cman"

type
  ForkchoiceUpdate = object
    wallSlot: Slot
    state: ForkchoiceStateV1
    status: PayloadExecutionStatus

  ConsensusManager* = object
    expectedSlot: Slot
    expectedBlockReceived: Future[bool].Raising([CancelledError])

    expectedEnvelopeRoot: Eth2Digest
    expectedEnvelopeReceived: Future[bool].Raising([CancelledError])

    # Validated & Verified
    # ----------------------------------------------------------------
    dag*: ChainDAGRef
    attestationPool*: ref AttestationPool

    # Missing info
    # ----------------------------------------------------------------
    quarantine*: ref Quarantine

    # Execution layer integration
    # ----------------------------------------------------------------
    elManager*: ELManager

    # Allow determination of whether there's an upcoming proposal
    # ----------------------------------------------------------------
    actionTracker*: ActionTracker

    # Allow determination of preferred fee recipient during proposals
    # ----------------------------------------------------------------
    dynamicFeeRecipientsStore: ref DynamicFeeRecipientsStore
    validatorsDir: string
    defaultFeeRecipient: Opt[Eth1Address]
    defaultGasLimit: uint64
    localPqProposerKey*:
      proc(index: ValidatorIndex): Opt[ValidatorPubKey] {.gcsafe, raises: [].}
      ## The keystore key of the local PQ validator ``index``, by which its
      ## fee recipient and gas limit are configured: the state holds no BLS
      ## key of a PQ validator

    # Tracking last proposal forkchoiceUpdated payload information
    # ----------------------------------------------------------------
    lightClientHead: tuple[bid: BlockId, execution_block_hash: Eth2Digest]
    lightClientHeadStatus: OptimisticStatus
      ## forkchoiceUpdated response about the light client head

    forkchoiceInflight: bool
      ## True when there's an async `forkchoiceUpdated` in flight
    latestFcu: ForkchoiceUpdate

# Initialization
# ------------------------------------------------------------------------------

func new*(T: type ConsensusManager,
          dag: ChainDAGRef,
          attestationPool: ref AttestationPool,
          quarantine: ref Quarantine,
          elManager: ELManager,
          actionTracker: ActionTracker,
          dynamicFeeRecipientsStore: ref DynamicFeeRecipientsStore,
          validatorsDir: string,
          defaultFeeRecipient: Opt[Eth1Address],
          defaultGasLimit: uint64
         ): ref ConsensusManager =
  (ref ConsensusManager)(
    dag: dag,
    attestationPool: attestationPool,
    quarantine: quarantine,
    elManager: elManager,
    actionTracker: actionTracker,
    dynamicFeeRecipientsStore: dynamicFeeRecipientsStore,
    validatorsDir: validatorsDir,
    defaultFeeRecipient: defaultFeeRecipient,
    defaultGasLimit: defaultGasLimit
  )

# Consensus Management
# ------------------------------------------------------------------------------

func to*(v: PayloadExecutionStatus, T: type OptimisticStatus): T =
  case v
  of PayloadExecutionStatus.valid:
    OptimisticStatus.valid
  of PayloadExecutionStatus.syncing, PayloadExecutionStatus.accepted:
    OptimisticStatus.notValidated
  of invalid, invalid_block_hash:
    OptimisticStatus.invalidated

proc checkExpectedBlock(self: var ConsensusManager) =
  if self.expectedBlockReceived == nil:
    return

  if self.dag.head.slot < self.expectedSlot or not self.dag.head.executionValid:
    # Don't trigger `expectBlock` if the head is optimistic - this gives the
    # `forkchoiceUpdated` call time to maybe update the optimistic status before
    # it's time to validate
    return

  self.expectedBlockReceived.complete(true)
  self.expectedBlockReceived = nil # Don't keep completed futures around!

proc expectBlock*(self: var ConsensusManager, expectedSlot: Slot): Future[bool]
    {.async: (raises: [CancelledError], raw: true).} =
  ## Return a future that will complete when a head is selected whose slot is
  ## equal or greater than the given slot, or a new expectation is created
  if self.expectedBlockReceived != nil:
    # Reset the old future to not leave it hanging.. an alternative would be to
    # cancel it, but it doesn't make any practical difference for now
    self.expectedBlockReceived.complete(false)

  let fut = newFuture[bool]("ConsensusManager.expectBlock")
  self.expectedSlot = expectedSlot
  self.expectedBlockReceived = fut

  # It might happen that by the time we're expecting a block, it might have
  # already been processed!
  self.checkExpectedBlock()

  return fut

proc checkExpectedEnvelope*(self: var ConsensusManager, blockRoot: Eth2Digest) =
  ## Called when the execution payload envelope for ``blockRoot`` has been
  ## added to the database, to wake up a waiting payload attestation.
  if self.expectedEnvelopeReceived == nil:
    return

  if blockRoot != self.expectedEnvelopeRoot:
    return

  self.expectedEnvelopeReceived.complete(true)
  self.expectedEnvelopeReceived = nil # Don't keep completed futures around!

proc expectEnvelope*(self: var ConsensusManager, blockRoot: Eth2Digest):
    Future[bool] {.async: (raises: [CancelledError], raw: true).} =
  ## Return a future that will complete when the execution payload envelope for
  ## ``blockRoot`` has been received, or a new expectation is created.
  if self.expectedEnvelopeReceived != nil:
    # Reset the old future to not leave it hanging.. an alternative would be to
    # cancel it, but it doesn't make any practical difference for now
    self.expectedEnvelopeReceived.complete(false)

  let fut = newFuture[bool]("ConsensusManager.expectEnvelope")
  self.expectedEnvelopeRoot = blockRoot
  self.expectedEnvelopeReceived = fut

  # The envelope might already have been received before we started,
  # waiting this is the only place we need to consult the database.
  if self.dag.db.containsExecutionPayloadEnvelope(blockRoot):
    self.checkExpectedEnvelope(blockRoot)

  fut

func shouldSyncViaLightClient*(
    lightClientSlot, dagSlot, wallSlot: Slot): bool =
  ## Determine whether the execution block hash reported to the EL client
  ## should be reported based off the light client instead of fork choice.

  # Check whether light client head is sufficiently ahead of DAG
  const minProgress = 8 * SLOTS_PER_EPOCH  # Set arbitrarily
  if lightClientSlot < dagSlot or lightClientSlot - dagSlot < minProgress:
    return false

  # Check whether light client head has synced sufficiently close to wall slot
  const maxAge = 2 * SLOTS_PER_EPOCH  # Set arbitrarily
  if lightClientSlot < max(wallSlot, maxAge.Slot) - maxAge:
    return false

  true

func shouldSyncViaLightClient*(self: ConsensusManager, wallSlot: Slot): bool =
  if self.lightClientHeadStatus == OptimisticStatus.invalidated or
      self.lightClientHead.execution_block_hash.isZero:
    return false

  shouldSyncViaLightClient(
    lightClientSlot = self.lightClientHead.bid.slot,
    dagSlot = self.dag.headState.slot,
    wallSlot = wallSlot)

func lightClientHead*(self: ConsensusManager): BlockId =
  self.lightClientHead.bid

proc setLightClientHead*(
    self: var ConsensusManager,
    bid: BlockId, execution_block_hash: Eth2Digest) =
  if self.lightClientHeadStatus == OptimisticStatus.invalidated:
    # If the light client was wrong in the past, either the execution client or
    # the light client has been compromised and we shouldn't trust either until
    # a restart
    warn "Ignoring light client head update due to previous invalidity",
      bid, execution_block_hash
  else:
    let newHead = (bid: bid, execution_block_hash: execution_block_hash)
    if self.lightClientHead != newHead:
      self.lightClientHead = newHead
      self.lightClientHeadStatus = OptimisticStatus.notValidated

func getKnownValidatorsForBlsChangeTracking(
    self: ConsensusManager, newHead: BlockRef): seq[ValidatorIndex] =
  # Ensure that large nodes won't be overwhelmed by a nice-to-have, but
  # inessential cosmetic feature.
  const MAX_CHECKED_INDICES = 32

  var res = newSeqOfCap[ValidatorIndex](min(
    len(self.actionTracker.knownValidators), MAX_CHECKED_INDICES))
  for vi in self.actionTracker.knownValidators.keys():
    res.add vi
    if res.len >= MAX_CHECKED_INDICES:
      break
  res

proc updateHead(self: var ConsensusManager, newHead: BlockRef) =
  ## Trigger fork choice and update the DAG with the new head block
  ## This does not automatically prune the DAG after finalization
  ## `pruneFinalized` must be called for pruning.

  # Store the new head in the chain DAG - this may cause epochs to be
  # justified and finalized.
  # `willSelectNewHead` (part of `selectOptimisticHead`) required before this
  self.dag.updateHead(
    newHead, self.quarantine[],
    self.getKnownValidatorsForBlsChangeTracking(newHead))
  updateSafeBlockMetrics(
    self.attestationPool[].forkChoice.retrieve_fast_confirmed_bid)
  self.checkExpectedBlock()

proc updateHead*(self: var ConsensusManager, wallSlot: Slot) =
  ## Trigger fork choice and update the DAG with the new head block
  ## This does not automatically prune the DAG after finalization
  ## `pruneFinalized` must be called for pruning.

  # Grab the new head according to our latest attestation data
  let
    wallTime = wallSlot.start_beacon_time(self.dag.timeParams)
    newHead = self.attestationPool[].selectOptimisticHead(wallTime).valueOr:
      warn "Head selection failed, using previous head",
        head = shortLog(self.dag.head), wallSlot
      return
    headChanged = newHead.blck != self.dag.head

  self.updateHead(newHead.blck)
  self.dag.updateHeadExecutionPayload(newHead.full, headChanged)

func isSynced(dag: ChainDAGRef, wallSlot: Slot): bool =
  # This is a tweaked version of the beacon_validators isSynced. TODO, refactor
  # that one so this becomes the default version, with the same information to
  # work with. For the head slot, use the DAG head regardless of what head the
  # proposer forkchoiceUpdated is using, because by the beacon_validators might
  # be ready to actually propose, it's going to do so from the DAG head. Given
  # the defaultSyncHorizon, it will start triggering in time so that potential
  # discrepancies between the head here, and the head the DAG has (which might
  # not yet be updated) won't be visible.
  if dag.head.slot + dag.timeParams.defaultSyncHorizon < wallSlot:
    false
  else:
    dag.head.executionValid

proc checkNextProposer(
    dag: ChainDAGRef, actionTracker: ActionTracker,
    dynamicFeeRecipientsStore: ref DynamicFeeRecipientsStore,
    localPqProposerKey:
      proc(index: ValidatorIndex): Opt[ValidatorPubKey] {.gcsafe, raises: [].},
    wallSlot: Slot):
    Opt[(ValidatorIndex, ValidatorPubKey)] =
  let nextWallSlot = wallSlot + 1

  # Avoid long rewinds during syncing, when it's not going to propose. Though
  # this is preparing for a proposal on `nextWallSlot`, it can't possibly yet
  # be on said slot, so still check just `wallSlot`.
  if not dag.isSynced(wallSlot):
    return Opt.none((ValidatorIndex, ValidatorPubKey))

  let proposer = ? dag.getProposer(dag.head, nextWallSlot)

  if  actionTracker.getNextProposalSlot(wallSlot) != nextWallSlot and
      dynamicFeeRecipientsStore[].getDynamicFeeRecipient(
        proposer, nextWallSlot.epoch).isNone:
    return Opt.none((ValidatorIndex, ValidatorPubKey))
  let proposerKey = dag.validatorKey(proposer).valueOr:
    # PQ validators are not in the BLS key cache: a local one is configured
    # by the key of its keystore, that of a validator client by none, as when
    # its block is built
    let localKey =
      if localPqProposerKey != nil:
        localPqProposerKey(proposer)
      else:
        Opt.none(ValidatorPubKey)
    return Opt.some((proposer, localKey.get(default(ValidatorPubKey))))
  Opt.some((proposer, proposerKey.toPubKey))

proc checkNextProposer*(self: ref ConsensusManager, wallSlot: Slot):
    Opt[(ValidatorIndex, ValidatorPubKey)] =
  self.dag.checkNextProposer(
    self.actionTracker, self.dynamicFeeRecipientsStore,
    self.localPqProposerKey, wallSlot)

proc getFeeRecipient*(
    self: ConsensusManager, pubkey: ValidatorPubKey,
    validatorIdx: Opt[ValidatorIndex], epoch: Epoch): Eth1Address =

  let validator =
    if validatorIdx.isSome():
      withState(self.dag.headState):
        when consensusFork < ConsensusFork.Izar:
          if validatorIdx.get < forkyState.data.validators.lenu64:
            Opt.some forkyState.data.validators.item(validatorIdx.get)
          else:
            Opt.none Validator
        else:
          debugIzarComment "fee recipient fallback needs `execution_address`"
          Opt.none Validator
    else:
      Opt.none Validator

  getFeeRecipient(self.dynamicFeeRecipientsStore, pubkey, validatorIdx,
                  validator, self.defaultFeeRecipient, self.validatorsDir,
                  epoch)

proc getGasLimit*(self: ConsensusManager, pubkey: ValidatorPubKey): uint64 =
  getGasLimit(self.validatorsDir, self.defaultGasLimit, pubkey)

func pendingBuilderPayment(
    state: gloas.BeaconState | heze.BeaconState | izar.BeaconState
): Opt[BuilderPendingWithdrawal] =
  ## The `BuilderPendingPayment` from `process_execution_payload_bid`
  template bid: untyped = state.latest_execution_payload_bid
  if bid.value > 0.Gwei:
    Opt.some(BuilderPendingWithdrawal(
      fee_recipient: bid.fee_recipient,
      amount: bid.value,
      builder_index: bid.builder_index))
  else:
    Opt.none(BuilderPendingWithdrawal)

proc prepareNextSlot*(
    self: ref ConsensusManager, proposalSlot: Slot,
    preferences: Opt[ProposerPreferences], deadline: DeadlineFuture
) {.async: (raises: [CancelledError]).} =
  ## Send a "warm-up" forkchoiceUpdated to the execution client, assuming that
  ## `clearanceState` has been updated to the expected epoch of the proposal -
  ## at the same time, ensure that the clearance state is ready for the next
  ## block

  # When the chain is synced, the most likely block to be produced is the block
  # right after head - we can exploit this assumption and advance the state
  # to that slot before the block arrives, thus allowing us to do the expensive
  # epoch transition ahead of time.
  # Notably, we use the clearance state here because that's what the clearance
  # function uses to validate the incoming block (or the one that's about to be
  # produced)
  let
    dag = self.dag
    head = dag.head
    nextBsi = BlockSlotId.init(head.bid, proposalSlot)
    startTick = Moment.now()

  var cache = StateCache()
  if not dag.updateState(dag.clearanceState, nextBsi, true, cache, dag.updateFlags):
    # This should never happen since we're basically advancing the slots of the
    # head state
    warn "Cannot prepare clearance state for next block - bug?"
    return

  debug "Prepared clearance state for next block",
    nextBsi, updateStateDur = Moment.now() - startTick

  discard dag.getEpochRef(head, proposalSlot.epoch, false)

  if self.forkchoiceInflight:
    debug "Skipping proposal fcU, forkchoiceUpdated already in flight", proposalSlot
    return

  let
    preSlot = proposalSlot - 1
    (validatorIndex, nextProposer) = self.checkNextProposer(preSlot).valueOr:
      debug "Skipping proposal fcU, no proposers registered", head, proposalSlot
      return

  self.forkchoiceInflight = true
  defer:
    self.forkchoiceInflight = false

  # Approximately lines up with validator_duties version. Used optimistically/
  # opportunistically, so mismatches are fine if not too frequent.
  withState(dag.clearanceState):
    when consensusFork >= ConsensusFork.Electra:
      debug "Sending proposal fcU", proposalSlot, validatorIndex, nextProposer
      when consensusFork >= ConsensusFork.Gloas:
        let shouldExtend = self.attestationPool[].forkChoice
          .should_build_on_full(
            dag, head, dag.headPayloadFull, proposalSlot)
      let
        timestamp = dag.timeParams
          .compute_timestamp_at_slot(forkyState.data, proposalSlot)
        # If the current head block still forms the basis of the eventual proposal
        # state, then its `get_randao_mix` will remain unchanged as well, as it is
        # constant until the next block.
        prevRandao = get_randao_mix(forkyState.data, get_current_epoch(forkyState.data))
        feeRecipient =
          if preferences.isSome:
            preferences.get.fee_recipient
          else:
            debugHezeComment "rm fee recipient fallback"
            self[].getFeeRecipient(
              nextProposer, Opt.some(validatorIndex), proposalSlot.epoch
            )
        beaconHead = self.attestationPool[].getBeaconHead(head)
        executionHead =
          when consensusFork >= ConsensusFork.Gloas:
            if shouldExtend:
              proposalExecutionHead(forkyState.data)
            else:
              dag.loadExecutionAndParentBlockHash(head).parentHash.valueOr:
                return
          else:
            dag.loadExecutionBlockHash(beaconHead.blck).valueOr:
              return

      if executionHead.isZero:
        return

      when consensusFork >= ConsensusFork.Gloas:
        let targetGasLimit =
          if preferences.isSome:
            preferences.get.target_gas_limit
          else:
            debugHezeComment "rm gas limit fallback"
            self[].getGasLimit(nextProposer)

      let
        withdrawals =
          when consensusFork >= ConsensusFork.Gloas:
            if shouldExtend:
              get_expected_withdrawals(
                forkyState.data, pendingBuilderPayment(forkyState.data)
              ).withdrawals
            else:
              # https://github.com/ethereum/consensus-specs/blob/v1.7.0-alpha.12/specs/gloas/validator.md#executionpayload
              # if should_build_on_full(store, head): ...
              # else: withdrawals = state.payload_expected_withdrawals
              forkyState.data.payload_expected_withdrawals.asSeq
          else:
            get_expected_withdrawals(forkyState.data)
        state = ForkchoiceStateV1.init(
          executionHead, beaconHead.safeExecutionBlockHash,
          beaconHead.finalizedExecutionBlockHash,
        )
        attributes =
          when consensusFork >= ConsensusFork.Gloas:
            PayloadAttributesV4.init(timestamp, prevRandao, feeRecipient,
              withdrawals, beaconHead.blck.bid.root, proposalSlot,
              targetGasLimit)
          else:
            # https://github.com/ethereum/execution-apis/blob/v1.0.0-beta.4/src/engine/cancun.md#payloadattributesv3
            PayloadAttributesV3.init(timestamp, prevRandao, feeRecipient,
              withdrawals, beaconHead.blck.bid.root)

        (status, _) = await self.elManager.forkchoiceUpdated(
          state, Opt.some(attributes), deadline, false
        )
      debug "Fork-choice updated for proposal", status, executionHead, attributes

      # https://github.com/ethereum/beacon-APIs/blob/v5.0.0-alpha.2/apis/eventstream/index.yaml#L132
      when consensusFork >= ConsensusFork.Gloas:
        if dag.onPayloadAttributes != nil:
          dag.onPayloadAttributes(EventPayloadAttributesObject(
            version: consensusFork.toString(),
            data: PayloadAttributesEventData(
              proposer_index: uint64(validatorIndex),
              proposal_slot: proposalSlot,
              parent_block_root: beaconHead.blck.bid.root,
              parent_block_hash: executionHead,
              payload_attributes: RestPayloadAttributes(
                timestamp: timestamp,
                prev_randao: prevRandao,
                suggested_fee_recipient: feeRecipient,
                withdrawals: withdrawals,
                parent_beacon_block_root: beaconHead.blck.bid.root,
                slot_number: uint64(proposalSlot),
                target_gas_limit: targetGasLimit))))
    elif consensusFork in ConsensusFork.Phase0 .. ConsensusFork.Deneb:
      debug "Not producing blocks in pre-Electra fork"
    else:
      {.error: "Unknown consensus fork " & $consensusFork.}

proc forkchoiceUpdated*(
    self: ref ConsensusManager,
    headSlot: Slot,
    headBlockHash, safeBlockHash, finalizedBlockHash: Eth2Digest,
    wallSlot: Slot,
    deadline: DeadlineFuture,
    retry: bool,
): Future[PayloadExecutionStatus] {.async: (raises: [CancelledError]).} =
  ## Call non-proposer version of forkchoiceUpdated using the given head slot
  ## to select the correct PayloadAttributes version.
  ##
  ## Results are cached for duplicate requests during the same wall slot

  withConsensusFork(self[].dag.cfg.consensusForkAtEpoch(headSlot.epoch)):
    when consensusFork >= ConsensusFork.Bellatrix:
      if headBlockHash.isZero:
        # Merge not yet activated
        PayloadExecutionStatus.valid
      else:
        let state = ForkchoiceStateV1.init(
          headBlockHash, safeBlockHash, finalizedBlockHash)
        if wallSlot == self.latestFcu.wallSlot and
            state == self.latestFcu.state:
          debug "Skipping fcU, state unchanged this slot",
            headBlockHash, wallSlot
          return self.latestFcu.status

        let (status, _) = await self.elManager.forkchoiceUpdated(
          state, Opt.none consensusFork.PayloadAttributes, deadline, retry)
        self.latestFcu = ForkchoiceUpdate(
          wallSlot: wallSlot, state: state, status: status)
        status
    else:
      PayloadExecutionStatus.valid

proc lightClientForkchoiceUpdated(
    self: ref ConsensusManager,
    head: BeaconHead,
    wallSlot: Slot,
    deadline: DeadlineFuture,
): Future[bool] {.async: (raises: [CancelledError]).} =
  ## Send forkchoiceUpdated to the client, return false iff the
  ## light client head was invalid and true otherwise

  let
    # No point retrying for light client sync since there will be a new attempt
    # "soon". However, we call even if the light client head hasn't changed
    # since the last slot since the finalized / safe blocks might have changed
    lightClientHead = self.lightClientHead  # Mutable during `await`
    status = await self.forkchoiceUpdated(
      lightClientHead.bid.slot, lightClientHead.execution_block_hash,
      head.safeExecutionBlockHash, head.finalizedExecutionBlockHash,
      wallSlot, deadline, retry = false)

  self.lightClientHeadStatus = status.to(OptimisticStatus)

  case self.lightClientHeadStatus
  of OptimisticStatus.valid, OptimisticStatus.notValidated,
      OptimisticStatus.missing:
    true
  of OptimisticStatus.invalidated:
    warn "Light client execution payload invalid - " &
      "the execution client or the light client data is faulty",
      payloadExecutionStatus = status,
      lightClientBlockHash = lightClientHead.execution_block_hash
    false

proc updateLightClientExecutionHead*(
    self: ref ConsensusManager,
    head: BeaconHead,
    wallSlot: Slot,
    deadline: DeadlineFuture) {.async: (raises: [CancelledError]).} =
  ## Report the light client head to the execution client,
  ## unless another `forkchoiceUpdated` is already in flight

  if self.forkchoiceInflight:
    return

  self.forkchoiceInflight = true
  defer:
    self.forkchoiceInflight = false

  discard await self.lightClientForkchoiceUpdated(head, wallSlot, deadline)

proc forkchoiceUpdated(
    self: ref ConsensusManager,
    head: BeaconHead,
    wallSlot: Slot,
    deadline: DeadlineFuture,
    retry: bool,
): Future[bool] {.async: (raises: [CancelledError]).} =
  ## Send forkchoiceUpdated to the client, return false iff the head was invalid
  ## and true otherwise

  if self[].shouldSyncViaLightClient(wallSlot):
    await self.lightClientForkchoiceUpdated(head, wallSlot, deadline)
  else:
    let
      headExecutionBlockHash = self.dag.loadExecutionBlockHash(head.blck).valueOr:
        # `BlockRef` are only created for blocks that have passed
        # execution block hash validation, either explicitly in
        # `block_processor.storeBlock`, or implicitly, e.g., through
        # checkpoint sync. With checkpoint sync, the checkpoint block
        # is initially not available, so if there is a reorg to it,
        # this may be triggered. Such a reorg could happen if the first
        # imported chain is completely invalid (after the checkpoint block)
        # and is subsequently pruned, in which case checkpoint block is head.
        # Because execution block hash validation has already passed,
        # we can treat this as `SYNCING`.
        warn "Failed to load head execution block hash", head = head.blck
        return true
      status = await self.forkchoiceUpdated(
        head.blck.slot, headExecutionBlockHash, head.safeExecutionBlockHash,
        head.finalizedExecutionBlockHash, wallSlot, deadline, retry)

    case status.to(OptimisticStatus)
    of OptimisticStatus.valid:
      head.blck.markExecutionValid(true)
      true
    of OptimisticStatus.notValidated:
      if not head.blck.isNotValidated():
        info "Previously validated block not accepted as new head by execution client",
          blck = head.blck,
          prevStatus = head.blck.optimisticStatus,
          payloadExecutionStatus = status
      true
    of OptimisticStatus.missing:
      # There is not any EL response status mapped to missing, but if so, it
      # should be same as notValidated.
      true
    of OptimisticStatus.invalidated:
      if head.blck.optimisticStatus == OptimisticStatus.valid:
        # https://github.com/ethereum/consensus-specs/blob/v1.6.0-alpha.6/sync/optimistic.md#transitioning-from-valid---invalidated-or-invalidated---valid
        warn "Previously valid execution payload turned invalid during fork choice update - check execution client for faults and restart the beacon node",
          blck = head.blck,
          prevStatus = head.blck.optimisticStatus,
          payloadExecutionStatus = status

      if self.dag.cfg.consensusForkAtEpoch(head.blck.slot.epoch) >=
          ConsensusFork.Gloas:
        # Only the payload is invalid, mark the `FULL` fork-choice variant
        # invalid and let the next head selection fall back to `EMPTY`
        self.attestationPool[].forkChoice.mark_payload_invalid(head.blck.root)
      else:
        self.attestationPool[].forkChoice.mark_root_invalid(head.blck.root)
        # TODO differentiate invalid execution from invalid consensus
        discard self.quarantine[].addUnviable(
          head.blck.root, UnviableKind.Invalid)
      head.blck.markExecutionValid(false)
      false

proc updateExecutionHead*(
    self: ref ConsensusManager,
    deadline: DeadlineFuture,
    retry: bool,
    getBeaconTimeFn: GetBeaconTimeFn,
) {.async: (raises: [CancelledError]).} =
  ## Update the execution client with consensus information from the latest
  ## head selection.
  ##
  ## In the case that we were optimistically synced and the execution client has
  ## determined that the payload was invalid, we will also attempt to update
  ## the consensus head towards a valid / nonValidated block by rerunning
  ## fork choice with the new information about invalid blocks in mind.

  if self.forkchoiceInflight:
    return

  self.forkchoiceInflight = true
  defer:
    self.forkchoiceInflight = false

  var
    attempts = 0
    wallTime = getBeaconTimeFn()
    head = self.attestationPool[].getBeaconHead(self.dag.head)

  while not (await self.forkchoiceUpdated(
      head, wallTime.slotOrZero(self.dag.timeParams), deadline, retry)):
    # Each failed call to forkchoiceUpdated that fails should reveal new
    # information about the suggested new head - a side effect of the failure is
    # that the block should be marked as invalid and removed from fork choice
    # consideration, meaning that a new fork choice should select either an
    # earlier block or a different fork (as attestations keep coming in).
    #
    # When light client data is available, we might also run into the case where
    # the light client head is broken - this is very bad and light client head
    # will simply be ignored until the next restart.

    if deadline.finished:
      # We will try again soon .. hopefully with a new head
      warn "Deadline expired while looking for valid payload", attempts, head
      break

    # Select new head for next attempt
    wallTime = getBeaconTimeFn()
    let nextHead = self.attestationPool[]
        .selectOptimisticHead(wallTime).valueOr:
      warn "Head selection failed after invalid block, using previous head",
        head, wallSlot = wallTime.slotOrZero(self.dag.timeParams)
      break

    warn "updateHeadWithExecution: attempting to recover from invalid payload",
      attempts, head, nextHead

    head = nextHead

    # Store the new head in the chain DAG - this may cause epochs to be
    # justified and finalized
    self[].updateHead(head.blck)

    attempts += 1

proc pruneStateCachesAndForkChoice*(self: var ConsensusManager) =
  ## Prune unneeded and invalidated data after finalization
  ## - the DAG state checkpoints
  ## - the DAG EpochRef
  ## - the attestation pool/fork choice

  # Cleanup DAG & fork choice if we have a finalized head
  if self.dag.needStateCachesAndForkChoicePruning():
    self.dag.pruneStateCachesDAG()
    self.attestationPool[].prune(self.dag)
