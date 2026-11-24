# beacon_chain
# Copyright (c) 2018-2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

import std/[typetraits, sets, sequtils]
import stew/base10, chronicles
import ../[beacon_chain_db, beacon_node],
       ../networking/eth2_network,
       ../consensus_object_pools/[blockchain_dag, spec_cache,
                                  attestation_pool, sync_committee_msg_pool],
       ../validators/[beacon_validators, block_payloads],
       ../spec/[beaconstate, forks, network, state_transition_block],
       ./[rest_utils, state_ttl_cache]

from ../validators/message_router_mev import submitBuilderPreferencesToBuilder

export rest_utils

logScope: topics = "rest_validatorapi"

func dutyPubkey(dag: ChainDAGRef, index: ValidatorIndex): ValidatorPubKey =
  ## The BLS key of ``index``, or zeros for PQ validators, which have none.
  let key = dag.validatorKey(index).valueOr:
    return default(ValidatorPubKey)
  key.toPubKey()

# The duties of PQ validators carry the XMSS key: the registry has no BLS
# keys.

func pqAttesterDuties(
    dag: ChainDAGRef, state: pq.BeaconState, shufflingRef: ShufflingRef,
    epoch: Epoch, indices: HashSet[ValidatorIndex]): seq[RestPqAttesterDuty] =
  ## ``state`` tells which members of a committee aggregate: there is no
  ## selection proof for a validator client to compute.
  var res: seq[RestPqAttesterDuty]
  let committees_per_slot = get_committee_count_per_slot(shufflingRef)
  for committee_index in get_committee_indices(committees_per_slot):
    for slot in epoch.slots():
      let committee =
        get_beacon_committee(shufflingRef, slot, committee_index)
      for index_in_committee, validator_index in committee:
        if validator_index notin indices:
          continue
        let pubkey = dag.pqValidatorKey(validator_index).valueOr:
          continue
        res.add(
          RestPqAttesterDuty(
            pubkey: pubkey,
            validator_index: validator_index,
            committee_index: committee_index,
            committee_length: lenu64(committee),
            committees_at_slot: committees_per_slot,
            validator_committee_index: uint64(index_in_committee),
            slot: slot,
            is_aggregator: is_aggregator(
              state, slot, committee_index, validator_index)))
  res

func pqProposerDuties(
    dag: ChainDAGRef, epochRef: EpochRef, epoch: Epoch):
    seq[RestPqProposerDuty] =
  var res: seq[RestPqProposerDuty]
  for i, bp in epochRef.beacon_proposers:
    if i == 0 and epoch == 0:
      # Slot(0) at Epoch(0) do not have a proposer.
      continue
    if bp.isSome():
      let pubkey = dag.pqValidatorKey(bp.get()).valueOr:
        continue
      res.add(
        RestPqProposerDuty(
          pubkey: pubkey,
          validator_index: bp.get(),
          slot: epoch.start_slot() + i))
  res

func pqPtcDuties(
    dag: ChainDAGRef, epochRef: EpochRef, epoch: Epoch,
    indices: HashSet[ValidatorIndex]): seq[RestPqPtcDuty] =
  var res: seq[RestPqPtcDuty]
  for slot in epoch.slots():
    var seen: HashSet[ValidatorIndex]
    for validator_index in get_ptc(epochRef, slot):
      if validator_index notin indices or
          seen.containsOrIncl(validator_index):
        continue
      let pubkey = dag.pqValidatorKey(validator_index).valueOr:
        continue
      res.add(
        RestPqPtcDuty(
          pubkey: pubkey, validator_index: validator_index, slot: slot))
  res

proc producePqBlockV4(
    node: BeaconNode, head: BlockRef, slot: Slot, proposer: ValidatorIndex,
    randaoReveal: string, graffiti: GraffitiBytes, includePayload: bool,
    contentType: MediaType
): Future[RestApiResponse] {.async: (raises: [CancelledError]).} =
  ## produceBlockV4 for a PQ block: self-built, with the VRF proof of the slot
  ## for RANDAO reveal. The envelope is the one to sign once the block is.
  let
    proof = decodeString(VRFProof, randaoReveal).valueOr:
      return RestApiResponse.jsonError(
        Http400, InvalidRandaoRevealValue, $error)
    proofValid = withState(node.dag.headState):
      when consensusFork == ConsensusFork.Pq:
        is_valid_vrf_proof(forkyState.data, proposer, slot, proof)
      else:
        false
  if not proofValid:
    return RestApiResponse.jsonError(Http400, InvalidRandaoRevealValue)

  let
    shouldExtendPayload =
      node.attestationPool[].forkChoice.should_build_on_full(
        node.dag, head, node.dag.headPayloadFull, slot)
    # A validator client has no keystore here to configure a fee recipient
    # by: the one of `prepare_beacon_proposer` or the default is used
    build = (await node.buildPqBlock(
        head, shouldExtendPayload, slot, proposer, default(ValidatorPubKey),
        proof, graffiti)).valueOr:
      # HTTP 400 error is only for incorrect parameters.
      return RestApiResponse.jsonError(Http500, error.msg)
    envelope = makePqExecutionPayloadEnvelope(
      build.eps, build.executionRequests, hash_tree_root(build.blck),
      build.blck.parent_root)

  # The blobs of the payload, for a validator client that sends the signed
  # envelope back without them
  node.pqProducedPayload = Opt.some(
    PqSignedExecutionPayloadEnvelopeContents(
      signed_execution_payload_envelope:
        PqSignedExecutionPayloadEnvelope(message: envelope),
      kzg_proofs: build.eps.blobsBundle.proofs,
      blobs: build.eps.blobsBundle.blobs))

  let response = ProduceBlockResponseV4(
    data:
      if includePayload:
        ForkedProducedBlock(
          includePayload: true,
          contents: ForkedProducedBlockContents.init(
            PqProducedBlockContents(
              `block`: build.blck,
              execution_payload_envelope: envelope,
              kzg_proofs: build.eps.blobsBundle.proofs,
              blobs: build.eps.blobsBundle.blobs)))
      else:
        ForkedProducedBlock(
          includePayload: false,
          blck: ForkedBeaconBlock.init(build.blck)),
    consensusBlockValue: Opt.some(build.consensusValue),
    executionPayloadValue: Opt.some(build.eps.blockValue),
    builderUrl: Opt.none(string))

  RestApiResponse.produceBlockV4Response(
    response, ConsensusFork.Pq, contentType, node.hasRestAllowedOrigin)

proc installValidatorApiHandlers*(router: var RestRouter, node: BeaconNode) =
  # https://ethereum.github.io/beacon-APIs/#/Validator/getAttesterDuties
  router.api2(MethodPost, "/eth/v1/validator/duties/attester/{epoch}") do (
    epoch: Epoch, contentBody: Option[ContentBody]) -> RestApiResponse:
    let indexList =
      block:
        if contentBody.isNone():
          return RestApiResponse.jsonError(Http400, EmptyRequestBodyError)
        let dres = decodeBody(seq[RestValidatorIndex], contentBody.get())
        if dres.isErr():
          return RestApiResponse.jsonError(Http400,
                                           InvalidValidatorIndexValueError,
                                           $dres.error())
        var res: HashSet[ValidatorIndex]
        let items = dres.get()
        for item in items:
          let vres = item.toValidatorIndex()
          if vres.isErr():
            case vres.error()
            of ValidatorIndexError.TooHighValue:
              return RestApiResponse.jsonError(Http400,
                                               TooHighValidatorIndexValueError)
            of ValidatorIndexError.UnsupportedValue:
              return RestApiResponse.jsonError(Http500,
                                            UnsupportedValidatorIndexValueError)
          res.incl(vres.get())
        if len(res) == 0:
          return RestApiResponse.jsonError(Http400,
                                           EmptyValidatorIndexArrayError)
        res
    let qepoch =
      block:
        if epoch.isErr():
          return RestApiResponse.jsonError(Http400, InvalidEpochValueError,
                                           $epoch.error())
        let
          res = epoch.get()
          wallEpoch = node.dag.cfg.maxSlotWithClockDisparity(
            node.beaconClock.now()).epoch
        if res > wallEpoch + 1:
          return RestApiResponse.jsonError(Http400, InvalidEpochValueError,
                                        "Cannot request duties past next epoch")
        res
    let qhead =
      block:
        let res = node.getSyncedHead(qepoch)
        if res.isErr():
          return RestApiResponse.jsonError(Http503, BeaconNodeInSyncError,
                                           $res.error())
        res.get()
    let shufflingRef = node.dag.getShufflingRef(qhead, qepoch, true).valueOr:
      return RestApiResponse.jsonError(Http400, PrunedStateError)

    if shufflingRef.isPq:
      # The aggregators of an epoch are known to a state from the epoch
      # before on: a head that is further behind is advanced
      let
        stateSlot =
          if qepoch > MIN_SEED_LOOKAHEAD:
            (qepoch - MIN_SEED_LOOKAHEAD).start_slot()
          else:
            GENESIS_SLOT
        bsi = BlockSlotId.init(qhead.bid, max(qhead.slot, stateSlot))
        optimistic = node.getShufflingOptimistic(
          shufflingRef.attester_dependent_slot,
          shufflingRef.attester_dependent_root)
      node.withStateForBlockSlotId(bsi):
        let duties = withState(state):
          when consensusFork == ConsensusFork.Pq:
            node.dag.pqAttesterDuties(
              forkyState.data, shufflingRef, qepoch, indexList)
          else:
            default(seq[RestPqAttesterDuty])
        return RestApiResponse.jsonResponseWRoot(
          duties, shufflingRef.attester_dependent_root, optimistic)
      return RestApiResponse.jsonError(Http404, StateNotFoundError)

    let duties =
      block:
        var res: seq[RestAttesterDuty]

        let
          committees_per_slot = get_committee_count_per_slot(shufflingRef)
        for committee_index in get_committee_indices(committees_per_slot):
          for slot in qepoch.slots():
            let
              committee =
                get_beacon_committee(shufflingRef, slot, committee_index)
            for index_in_committee, validator_index in committee:
              if validator_index in indexList:
                let validator_key = node.dag.validatorKey(validator_index)
                if validator_key.isSome():
                  res.add(
                    RestAttesterDuty(
                      pubkey: validator_key.get().toPubKey(),
                      validator_index: validator_index,
                      committee_index: committee_index,
                      committee_length: lenu64(committee),
                      committees_at_slot: committees_per_slot,
                      validator_committee_index: uint64(index_in_committee),
                      slot: slot
                    )
                  )
        res

    let optimistic = node.getShufflingOptimistic(
      shufflingRef.attester_dependent_slot,
      shufflingRef.attester_dependent_root)

    RestApiResponse.jsonResponseWRoot(
      duties, shufflingRef.attester_dependent_root, optimistic)

  # https://ethereum.github.io/beacon-APIs/#/Validator/getProposerDuties
  router.api2(MethodGet, "/eth/v1/validator/duties/proposer/{epoch}") do (
    epoch: Epoch) -> RestApiResponse:
    let qepoch =
      block:
        if epoch.isErr():
          return RestApiResponse.jsonError(Http400, InvalidEpochValueError,
                                           $epoch.error())
        let
          res = epoch.get()
          wallEpoch = node.dag.cfg.maxSlotWithClockDisparity(
            node.beaconClock.now()).epoch
        if res > wallEpoch + 1:
          return RestApiResponse.jsonError(Http400, InvalidEpochValueError,
                                        "Cannot request duties past next epoch")
        res
    let qhead =
      block:
        let res = node.getSyncedHead(qepoch)
        if res.isErr():
          return RestApiResponse.jsonError(Http503, BeaconNodeInSyncError,
                                           $res.error())
        res.get()
    let epochRef = node.dag.getEpochRef(qhead, qepoch, true).valueOr:
      return RestApiResponse.jsonError(Http400, PrunedStateError, $error)

    let duties =
      block:
        var res: seq[RestProposerDuty]
        for i, bp in epochRef.beacon_proposers:
          if i == 0 and qepoch == 0:
            # Fix for https://github.com/status-im/nimbus-eth2/issues/2488
            # Slot(0) at Epoch(0) do not have a proposer.
            continue

          if bp.isSome():
            res.add(
              RestProposerDuty(
                pubkey: node.dag.dutyPubkey(bp.get()),
                validator_index: bp.get(),
                slot: qepoch.start_slot() + i
              )
            )
        res

    let optimistic = node.getShufflingOptimistic(
      epochRef.proposer_dependent_slot,
      epochRef.proposer_dependent_root)

    if epochRef.shufflingRef.isPq:
      return RestApiResponse.jsonResponseWRoot(
        node.dag.pqProposerDuties(epochRef, qepoch),
        epochRef.proposer_dependent_root, optimistic)

    RestApiResponse.jsonResponseWRoot(
      duties, epochRef.proposer_dependent_root, optimistic)

  # https://ethereum.github.io/beacon-APIs/?urls.primaryName=dev#/Validator/getProposerDutiesV2
  # https://github.com/ethereum/beacon-APIs/blob/v5.0.0-alpha.2/apis/validator/duties/proposer.v2.yaml
  router.api2(MethodGet, "/eth/v2/validator/duties/proposer/{epoch}") do (
    epoch: Epoch) -> RestApiResponse:
    let qepoch =
      block:
        if epoch.isErr():
          return RestApiResponse.jsonError(Http400, InvalidEpochValueError,
                                           $epoch.error())
        let
          res = epoch.get()
          wallEpoch = node.dag.cfg.maxSlotWithClockDisparity(
            node.beaconClock.now()).epoch
        if res > wallEpoch + 1:
          return RestApiResponse.jsonError(Http400, InvalidEpochValueError,
                                        "Cannot request duties past next epoch")
        res
    let qhead =
      block:
        let res = node.getSyncedHead(qepoch)
        if res.isErr():
          return RestApiResponse.jsonError(Http503, BeaconNodeInSyncError,
                                           $res.error())
        res.get()
    let epochRef = node.dag.getEpochRef(qhead, qepoch, true).valueOr:
      return RestApiResponse.jsonError(Http400, PrunedStateError, $error)

    let duties =
      block:
        var res: seq[RestProposerDuty]
        for i, bp in epochRef.beacon_proposers:
          if i == 0 and qepoch == 0:
            # Fix for https://github.com/status-im/nimbus-eth2/issues/2488
            # Slot(0) at Epoch(0) do not have a proposer.
            continue

          if bp.isSome():
            res.add(
              RestProposerDuty(
                pubkey: node.dag.dutyPubkey(bp.get()),
                validator_index: bp.get(),
                slot: qepoch.start_slot() + i
              )
            )
        res

    let optimistic = node.getShufflingOptimistic(
      epochRef.shufflingRef.attester_dependent_slot,
      epochRef.shufflingRef.attester_dependent_root)

    if epochRef.shufflingRef.isPq:
      return RestApiResponse.jsonResponseWRoot(
        node.dag.pqProposerDuties(epochRef, qepoch),
        epochRef.shufflingRef.attester_dependent_root, optimistic)

    RestApiResponse.jsonResponseWRoot(
      duties, epochRef.shufflingRef.attester_dependent_root, optimistic)

  # https://ethereum.github.io/beacon-APIs/#/Validator/getSyncCommitteeDuties
  router.api2(MethodPost, "/eth/v1/validator/duties/sync/{epoch}") do (
    epoch: Epoch, contentBody: Option[ContentBody]) -> RestApiResponse:
    let indexList =
      block:
        if contentBody.isNone():
          return RestApiResponse.jsonError(Http400, EmptyRequestBodyError)
        let dres = decodeBody(seq[RestValidatorIndex], contentBody.get())
        if dres.isErr():
          return RestApiResponse.jsonError(Http400,
                                           InvalidValidatorIndexValueError,
                                           $dres.error())
        var res: seq[ValidatorIndex]
        let items = dres.get()
        for item in items:
          let vres = item.toValidatorIndex()
          if vres.isErr():
            case vres.error()
            of ValidatorIndexError.TooHighValue:
              return RestApiResponse.jsonError(Http400,
                                               TooHighValidatorIndexValueError)
            of ValidatorIndexError.UnsupportedValue:
              return RestApiResponse.jsonError(Http500,
                                            UnsupportedValidatorIndexValueError)
          res.add(vres.get())
        if len(res) == 0:
          return RestApiResponse.jsonError(Http400,
                                           EmptyValidatorIndexArrayError)
        res
    let qepoch =
      block:
        if epoch.isErr():
          return RestApiResponse.jsonError(Http400, InvalidEpochValueError,
                                           $epoch.error())
        let res = epoch.get()
        if res > MaxEpoch:
          return RestApiResponse.jsonError(Http400, EpochOverflowValueError)

        res

    # We use a local proc in order to:
    # * avoid code duplication
    # * reduce code bloat from `withState`
    proc produceResponse(requestedValidatorIndices: openArray[ValidatorIndex],
                         syncCommittee: openArray[ValidatorPubKey],
                         stateValidators: seq[Validator]
                        ): seq[RestSyncCommitteeDuty] {.nimcall.} =
      result = newSeqOfCap[RestSyncCommitteeDuty](len(requestedValidatorIndices))
      for requestedValidatorIdx in requestedValidatorIndices:
        if requestedValidatorIdx.uint64 >= stateValidators.lenu64:
          # If the requested validator index was not valid within this old
          # state, it's not possible that it will sit on the sync committee.
          # Since this API must omit results for validators that don't have
          # duties, we can simply ignore this requested index.
          # (we won't bother to validate it against a more recent state).
          continue

        let requestedValidatorPubkey =
          stateValidators[requestedValidatorIdx].pubkey

        var indicesInSyncCommittee = newSeq[IndexInSyncCommittee]()
        for idx, syncCommitteeMemberPubkey in syncCommittee:
          if syncCommitteeMemberPubkey == requestedValidatorPubkey:
            indicesInSyncCommittee.add(IndexInSyncCommittee idx)

        if indicesInSyncCommittee.len > 0:
          result.add RestSyncCommitteeDuty(
            pubkey: requestedValidatorPubkey,
            validator_index: requestedValidatorIdx,
            validator_sync_committee_indices: indicesInSyncCommittee)

    template emptyResponse: auto =
      newSeq[RestSyncCommitteeDuty]()

    # We check the head state first in order to avoid costly replays
    # if possible:
    let
      qSyncPeriod = sync_committee_period(qepoch)
      headEpoch = node.dag.head.slot.epoch
      headSyncPeriod = sync_committee_period(headEpoch)

      dependentSlot = max(
        node.dag.cfg.ALTAIR_FORK_EPOCH.start_slot,
        if qSyncPeriod >= 2.SyncCommitteePeriod:
          (qSyncPeriod - 1).start_slot
        else:
          GENESIS_SLOT + 1) - 1
      dependentRoot =
        if dependentSlot <= node.dag.finalizedHead.slot:
          node.dag.finalizedHead.blck.root  # No need to look up the actual root
        else:
          let bsi = node.dag.head.atSlot(dependentSlot)
          doAssert bsi.blck != nil, "Non-finalized block has `BlockRef`"
          bsi.blck.root
      optimistic = node.getShufflingOptimistic(dependentSlot, dependentRoot)

    if qSyncPeriod == headSyncPeriod:
      let res = withState(node.dag.headState):
        when consensusFork.hasSyncCommittees:
          produceResponse(indexList,
                          forkyState.data.current_sync_committee.pubkeys.data,
                          forkyState.data.validators.asSeq)
        else:
          emptyResponse()
      return RestApiResponse.jsonResponseWOpt(res, optimistic)
    elif qSyncPeriod == (headSyncPeriod + 1):
      let res = withState(node.dag.headState):
        when consensusFork.hasSyncCommittees:
          produceResponse(indexList,
                          forkyState.data.next_sync_committee.pubkeys.data,
                          forkyState.data.validators.asSeq)
        else:
          emptyResponse()
      return RestApiResponse.jsonResponseWOpt(res, optimistic)
    elif qSyncPeriod > headSyncPeriod:
      # The requested epoch may still be too far in the future.
      if not node.isSynced(node.dag.head) or not node.dag.head.executionValid:
        return RestApiResponse.jsonError(Http503, BeaconNodeInSyncError)
      else:
        return RestApiResponse.jsonError(Http400, EpochFromFutureError)
    elif qSyncPeriod >= node.dag.cfg.ALTAIR_FORK_EPOCH.sync_committee_period:
      # The slot at the start of the sync committee period is likely to have a
      # state snapshot in the database, so we can restore the state relatively
      # cheaply:
      let earliestSlotInQSyncPeriod = max(
        node.dag.cfg.ALTAIR_FORK_EPOCH.start_slot,
        qSyncPeriod.start_slot)

      # TODO
      # The DAG can offer a short-cut for getting just the information we need
      # in order to compute the sync committee for the epoch. See the following
      # discussion for more details:
      # https://github.com/status-im/nimbus-eth2/pull/3133#pullrequestreview-817184693
      let bsi = node.dag.getBlockIdAtSlot(earliestSlotInQSyncPeriod).valueOr:
        return RestApiResponse.jsonError(Http404, StateNotFoundError)

      node.withStateForBlockSlotId(bsi):
        let res = withState(state):
          when consensusFork.hasSyncCommittees:
            produceResponse(indexList,
                            forkyState.data.current_sync_committee.pubkeys.data,
                            forkyState.data.validators.asSeq)
          else:
            emptyResponse()
        return RestApiResponse.jsonResponseWOpt(res, optimistic)
    else:
      let res = emptyResponse()
      return RestApiResponse.jsonResponseWOpt(res, execOpt = Opt.some(false))

    RestApiResponse.jsonError(Http404, StateNotFoundError)

  # https://github.com/ethereum/beacon-APIs/blob/v5.0.0-alpha.2/apis/validator/duties/ptc.yaml
  router.api2(MethodPost, "/eth/v1/validator/duties/ptc/{epoch}") do (
    epoch: Epoch, contentBody: Option[ContentBody]) -> RestApiResponse:
    let
      indexList =
        block:
          if contentBody.isNone():
            return RestApiResponse.jsonError(Http400, EmptyRequestBodyError)
          let dres = decodeBody(seq[RestValidatorIndex], contentBody.get())
          if dres.isErr():
            return RestApiResponse.jsonError(Http400,
                                            InvalidValidatorIndexValueError,
                                            $dres.error())
          var res: HashSet[ValidatorIndex]
          let items = dres.get()
          for item in items:
            let vres = item.toValidatorIndex()
            if vres.isErr():
              case vres.error()
              of ValidatorIndexError.TooHighValue:
                return RestApiResponse.jsonError(Http400,
                                                TooHighValidatorIndexValueError)
              of ValidatorIndexError.UnsupportedValue:
                return RestApiResponse.jsonError(Http500,
                                            UnsupportedValidatorIndexValueError)
            res.incl(vres.get())
          if len(res) == 0:
            return RestApiResponse.jsonError(Http400,
                                            EmptyValidatorIndexArrayError)
          res
      qepoch =
        block:
          if epoch.isErr():
            return RestApiResponse.jsonError(Http400, InvalidEpochValueError,
                                            $epoch.error())
          let
            res = epoch.get()
            wallEpoch = node.dag.cfg.maxSlotWithClockDisparity(
              node.beaconClock.now()).epoch
          if res > wallEpoch + 1:
            return RestApiResponse.jsonError(Http400, InvalidEpochValueError,
                                        "Cannot request duties past next epoch")
          res
    if node.dag.cfg.consensusForkAtEpoch(qepoch) < ConsensusFork.Gloas:
      return RestApiResponse.jsonError(Http400,
                                       EpochFromTheIncorrectForkError)
    let
      qhead =
        block:
          let res = node.getSyncedHead(qepoch)
          if res.isErr():
            return RestApiResponse.jsonError(Http503, BeaconNodeInSyncError,
                                            $res.error())
          res.get()

      epochRef = node.dag.getEpochRef(qhead, qepoch, true).valueOr:
        return RestApiResponse.jsonError(Http400, PrunedStateError, $error)
      shufflingRef = epochRef.shufflingRef

      duties =
        block:
          var res: seq[RestPtcDuty]
          for slot in qepoch.slots():
            var seen: HashSet[ValidatorIndex]
            for validator_index in get_ptc(epochRef, slot):
              if validator_index notin indexList or
                  seen.containsOrIncl(validator_index):
                continue
              node.dag.validatorKey(validator_index).isErrOr:
                res.add(
                  RestPtcDuty(
                    pubkey: value.toPubKey(),
                    validator_index: validator_index,
                    slot: slot))
          res

      optimistic = node.getShufflingOptimistic(
        shufflingRef.attester_dependent_slot,
        shufflingRef.attester_dependent_root)

    if shufflingRef.isPq:
      return RestApiResponse.jsonResponseWRoot(
        node.dag.pqPtcDuties(epochRef, qepoch, indexList),
        shufflingRef.attester_dependent_root, optimistic)

    RestApiResponse.jsonResponseWRoot(
      duties, shufflingRef.attester_dependent_root, optimistic)

  router.api2(MethodGet, "/eth/v1/validator/blocks/{slot}") do (
    slot: Slot, randao_reveal: Option[ValidatorSig],
    graffiti: Option[GraffitiBytes]) -> RestApiResponse:
    RestApiResponse.jsonError(
      Http410, DeprecatedRemovalValidatorBlocksV1)

  router.api(MethodGet, "/eth/v2/validator/blocks/{slot}") do (
      slot: Slot, randao_reveal: Option[ValidatorSig],
      graffiti: Option[GraffitiBytes],
      skip_randao_verification: Option[string]) -> RestApiResponse:
    RestApiResponse.jsonError(
      Http410, DeprecatedRemovalValidatorBlocksV2)

  router.api(MethodGet, "/eth/v1/validator/blinded_blocks/{slot}") do (
      slot: Slot, randao_reveal: Option[ValidatorSig],
      graffiti: Option[GraffitiBytes],
      skip_randao_verification: Option[string]) -> RestApiResponse:
    RestApiResponse.jsonError(
      Http410, DeprecatedRemovalProduceBlindedBlockV1)

  # https://ethereum.github.io/beacon-APIs/#/Validator/produceBlockV3
  router.api(MethodGet, "/eth/v3/validator/blocks/{slot}") do (
      slot: Slot, randao_reveal: Option[ValidatorSig],
      graffiti: Option[GraffitiBytes],
      skip_randao_verification: Option[string],
      builder_boost_factor: Option[uint64]) -> RestApiResponse:
    let
      contentType = preferredContentType(jsonMediaType, sszMediaType).valueOr:
        return RestApiResponse.jsonError(Http406, ContentNotAcceptableError)
      qslot = block:
        if slot.isErr():
          return RestApiResponse.jsonError(Http400, InvalidSlotValueError,
                                           $slot.error())
        let res = slot.get()

        if res <= node.dag.finalizedHead.slot:
          return RestApiResponse.jsonError(Http400, InvalidSlotValueError,
                                           "Slot already finalized")
        if res > node.dag.cfg.maxSlotWithClockDisparity(node.beaconClock.now()):
          return RestApiResponse.jsonError(Http400, InvalidSlotValueError,
                                           "Slot cannot be in the future")
        res
      qskip_randao_verification =
        if skip_randao_verification.isNone():
          false
        else:
          let res = skip_randao_verification.get()
          if res.isErr() or res.get() != "":
            return RestApiResponse.jsonError(
              Http400, InvalidSkipRandaoVerificationValue)
          true
      qrandao =
        if randao_reveal.isNone():
          return RestApiResponse.jsonError(Http400,
                                           MissingRandaoRevealValue)
        else:
          let res = randao_reveal.get()
          if res.isErr():
            return RestApiResponse.jsonError(Http400,
                                             InvalidRandaoRevealValue,
                                             $res.error())
          res.get()
      qgraffiti =
        if graffiti.isNone():
          node.config.defaultGraffitiBytes()
        else:
          let res = graffiti.get()
          if res.isErr():
            return RestApiResponse.jsonError(Http400,
                                             InvalidGraffitiBytesValue,
                                             $res.error())
          res.get()
      qhead =
        block:
          let res = node.getSyncedHead(qslot)
          if res.isErr():
            return RestApiResponse.jsonError(Http503, BeaconNodeInSyncError,
                                             $res.error())
          let tres = res.get()
          if not tres.executionValid:
            return RestApiResponse.jsonError(Http503, BeaconNodeInSyncError)
          tres
      qboostFactor {.used.} =
        if builder_boost_factor.isNone():
          100'u64
        else:
          let res = builder_boost_factor.get()
          if res.isErr():
            return RestApiResponse.jsonError(Http400)
          res.get()
      proposer = node.dag.getProposer(qhead, qslot).valueOr:
        return RestApiResponse.jsonError(Http400, ProposerNotFoundError)

    if not node.verifyRandao(
        qslot, proposer, qrandao, qskip_randao_verification):
      return RestApiResponse.jsonError(Http400, InvalidRandaoRevealValue)

    withConsensusFork(node.dag.cfg.consensusForkAtEpoch(qslot.epoch)):
      when consensusFork >= ConsensusFork.Gloas:
        # https://github.com/ethereum/beacon-APIs/pull/552 notes that
        # produceBlockV3 won't work past Fulu.
        return RestApiResponse.jsonError(
          Http500, "Unsupported fork for block production: " & $consensusFork)
      elif consensusFork >= ConsensusFork.Fulu:
        let
          message = (await node.makeMaybeBlindedBeaconBlockForHeadAndSlot(
              consensusFork, proposer, qrandao, qgraffiti, qhead, qslot,
              qboostFactor)).valueOr:
            # HTTP 400 error is only for incorrect parameters.
            return RestApiResponse.jsonError(Http500, error)

        if contentType == sszMediaType:
          if message.blck.isBlinded:
            RestApiResponse.sszResponse(
              message.blck.blindedData, consensusFork, isBlinded = true,
              message.executionValue, message.consensusValue,
              node.hasRestAllowedOrigin)
          else:
            RestApiResponse.sszResponse(
              message.blck.data, consensusFork, isBlinded = false,
              message.executionValue, message.consensusValue,
              node.hasRestAllowedOrigin)
        elif contentType == jsonMediaType:
          let forked =
            if message.blck.isBlinded:
              ForkedMaybeBlindedBeaconBlock.init(
                message.blck.blindedData,
                Opt.some message.executionValue,
                Opt.some message.consensusValue)
            else:
              ForkedMaybeBlindedBeaconBlock.init(
                message.blck.data,
                Opt.some message.executionValue,
                Opt.some message.consensusValue)
          RestApiResponse.jsonResponsePlain(
            forked, consensusFork, message.blck.isBlinded,
            message.executionValue, message.consensusValue,
            node.hasRestAllowedOrigin)
        else:
          raiseAssert "preferredContentType() returns invalid content type"
      else:
        return RestApiResponse.jsonError(
          Http500, "Unsupported fork for block production: " & $consensusFork)

  # https://github.com/ethereum/beacon-APIs/blob/e76cf1c173be80101e130266cd08f9a108442a97/apis/validator/block.v4.yaml
  router.api(MethodPost, "/eth/v4/validator/blocks/{slot}") do (
      slot: Slot, randao_reveal: Option[string],
      graffiti: Option[GraffitiBytes],
      skip_randao_verification: Option[string],
      include_payload: Option[string],
      contentBody: Option[ContentBody]) -> RestApiResponse:
    let
      contentType = preferredContentType(jsonMediaType, sszMediaType).valueOr:
        return RestApiResponse.jsonError(Http406, ContentNotAcceptableError)
      consensusVersion = block:
        let fork = ConsensusFork.init(
          request.headers.getString("eth-consensus-version"))
        if fork.isNone():
          return RestApiResponse.jsonError(
            Http400, FailedToObtainConsensusForkError)
        if fork.get() < ConsensusFork.Gloas:
          return RestApiResponse.jsonError(
            Http400, "produceBlockV4 supports only post-Gloas forks")
        fork.get()
      qslot = block:
        if slot.isErr():
          return RestApiResponse.jsonError(Http400, InvalidSlotValueError,
                                           $slot.error())
        let res = slot.get()

        if res <= node.dag.finalizedHead.slot:
          return RestApiResponse.jsonError(Http400, InvalidSlotValueError,
                                           "Slot already finalized")
        if res > node.dag.cfg.maxSlotWithClockDisparity(node.beaconClock.now()):
          return RestApiResponse.jsonError(Http400, InvalidSlotValueError,
                                           "Slot cannot be in the future")
        res
      qskip_randao_verification =
        if skip_randao_verification.isNone():
          false
        else:
          let res = skip_randao_verification.get()
          if res.isErr() or res.get() != "":
            return RestApiResponse.jsonError(
              Http400, InvalidSkipRandaoVerificationValue)
          true
      # A BLS signature, or for PQ the SSZ encoding of a VRF proof
      qrandaoValue =
        if randao_reveal.isNone():
          return RestApiResponse.jsonError(Http400, MissingRandaoRevealValue)
        else:
          let res = randao_reveal.get()
          if res.isErr():
            return RestApiResponse.jsonError(Http400, InvalidRandaoRevealValue,
                                             $res.error())
          res.get()
      qgraffiti =
        if graffiti.isNone():
          node.config.defaultGraffitiBytes()
        else:
          let res = graffiti.get()
          if res.isErr():
            return RestApiResponse.jsonError(Http400, InvalidGraffitiBytesValue,
                                             $res.error())
          res.get()
      qinclude_payload =
        if include_payload.isNone():
          return RestApiResponse.jsonError(
            Http400, "Missing include_payload value")
        else:
          let res = include_payload.get()
          if res.isErr():
            return RestApiResponse.jsonError(
              Http400, "Invalid include_payload value")
          case res.get()
          of "true": true
          of "false": false
          else:
            return RestApiResponse.jsonError(
              Http400, "Invalid include_payload value")
      qbuilderConfig =
        if consensusVersion == ConsensusFork.Pq:
          # PQ blocks are self-built: there is no builder to configure
          default(gloas_mev.BuilderConfig)
        elif contentBody.isNone():
          return RestApiResponse.jsonError(Http400, EmptyRequestBodyError)
        else:
          let dres = decodeBodyJsonOrSsz(
              gloas_mev.BuilderConfig, contentBody.get()).valueOr:
            return RestApiResponse.jsonError(error)
          if dres.builders.anyIt(len(it.url) == 0):
            return RestApiResponse.jsonError(Http400, InvalidBuilderUrlValueError)
          dres
      qhead =
        block:
          let res = node.getSyncedHead(qslot)
          if res.isErr():
            return RestApiResponse.jsonError(Http503, BeaconNodeInSyncError,
                                             $res.error())
          let tres = res.get()
          if not tres.executionValid:
            return RestApiResponse.jsonError(Http503, BeaconNodeInSyncError)
          tres
      proposer = node.dag.getProposer(qhead, qslot).valueOr:
        return RestApiResponse.jsonError(Http400, ProposerNotFoundError)

    if consensusVersion != node.dag.cfg.consensusForkAtEpoch(qslot.epoch):
      return RestApiResponse.jsonError(
        Http400, "Eth-Consensus-Version does not match the requested slot")

    if consensusVersion == ConsensusFork.Pq:
      if qskip_randao_verification:
        # Every VRF proof is verified
        return RestApiResponse.jsonError(
          Http400, InvalidSkipRandaoVerificationValue)
      return await node.producePqBlockV4(
        qhead, qslot, proposer, qrandaoValue, qgraffiti, qinclude_payload,
        contentType)

    let qrandao = decodeString(ValidatorSig, qrandaoValue).valueOr:
      return RestApiResponse.jsonError(Http400, InvalidRandaoRevealValue,
                                       $error)

    if not node.verifyRandao(
        qslot, proposer, qrandao, qskip_randao_verification):
      return RestApiResponse.jsonError(Http400, InvalidRandaoRevealValue)

    withConsensusFork(consensusVersion):
      when consensusFork >= ConsensusFork.Gloas and
          consensusFork != ConsensusFork.Pq:
        let contents = (await node.makeBlockAndMaybeEnvelopeForHeadAndSlot(
            consensusFork, proposer, qrandao, qgraffiti, qhead, qslot,
            qbuilderConfig)).valueOr:
          # HTTP 400 error is only for incorrect parameters.
          return RestApiResponse.jsonError(Http500, error)

        let
          payloadIncluded = qinclude_payload and contents.payloadAvailable
          data =
            if payloadIncluded:
              ForkedProducedBlock(
                includePayload: true,
                contents: ForkedProducedBlockContents.init(
                  consensusFork.ProducedBlockContents(
                    `block`: contents.blck,
                    execution_payload_envelope: contents.envelope,
                    kzg_proofs: contents.kzg_proofs,
                    blobs: contents.blobs)))
            else:
              ForkedProducedBlock(
                includePayload: false,
                blck: ForkedBeaconBlock.init(contents.blck))

        if contents.payloadAvailable and not payloadIncluded:
          when consensusFork >= ConsensusFork.Heze:
            debugHezeComment "stub: cache produced Heze payload envelope"
            debugIzarComment "stub: cache produced Izar payload envelope"
          else:
            node.producedPayloadContents = Opt.some(
              gloas.SignedExecutionPayloadEnvelopeContents(
                signed_execution_payload_envelope:
                  gloas.SignedExecutionPayloadEnvelope(
                    message: contents.envelope,
                    signature: ValidatorSig.infinity()),
                kzg_proofs: contents.kzg_proofs,
                blobs: contents.blobs))

        let response = ProduceBlockResponseV4(
          data: data,
          consensusBlockValue: Opt.some(contents.consensusValue),
          executionPayloadValue: Opt.some(contents.executionValue),
          builderUrl: contents.builderUrl)

        RestApiResponse.produceBlockV4Response(
          response, consensusFork, contentType, node.hasRestAllowedOrigin)
      else:
        return RestApiResponse.jsonError(
          Http500, "Unsupported fork for block production: " & $consensusFork)

  # https://github.com/ethereum/beacon-APIs/blob/e76cf1c173be80101e130266cd08f9a108442a97/apis/validator/execution_payload_envelope.yaml
  router.api2(MethodGet,
      "/eth/v1/validator/execution_payload_envelopes/{slot}/{beacon_block_root}") do (
      slot: Slot, beacon_block_root: Eth2Digest) -> RestApiResponse:
    let
      contentType = preferredContentType(jsonMediaType, sszMediaType).valueOr:
        return RestApiResponse.jsonError(Http406, ContentNotAcceptableError)
      qslot = block:
        if slot.isErr():
          return RestApiResponse.jsonError(Http400, InvalidSlotValueError,
                                           $slot.error())
        slot.get()
      qroot = block:
        if beacon_block_root.isErr():
          return RestApiResponse.jsonError(Http400, InvalidBlockRootValueError,
                                           $beacon_block_root.error())
        beacon_block_root.get()
      consensusFork = node.dag.cfg.consensusForkAtEpoch(qslot.epoch)

      envelope =
        if node.producedPayloadContents.isSome and
           node.producedPayloadContents.get.signed_execution_payload_envelope
             .message.beacon_block_root == qroot:
          node.producedPayloadContents.get.signed_execution_payload_envelope
            .message
        else:
          return RestApiResponse.jsonError(Http404, EnvelopeNotFoundError)

    if contentType == sszMediaType:
      RestApiResponse.sszResponse(
        envelope, consensusFork, node.hasRestAllowedOrigin)
    elif contentType == jsonMediaType:
      RestApiResponse.jsonResponseWVersion(
        envelope, consensusFork, node.hasRestAllowedOrigin)
    else:
      RestApiResponse.jsonError(Http500, InvalidAcceptError)

  # https://github.com/ethereum/beacon-APIs/blob/v5.0.0-alpha.2/apis/validator/attestation_data.yaml
  router.api2(MethodGet, "/eth/v1/validator/attestation_data") do (
    slot: Option[Slot],
    committee_index: Option[CommitteeIndex]) -> RestApiResponse:
    let adata =
      block:
        let qslot =
          block:
            if slot.isNone():
              return RestApiResponse.jsonError(Http400, MissingSlotValueError)
            let res = slot.get()
            if res.isErr():
              return RestApiResponse.jsonError(Http400, InvalidSlotValueError,
                                               $res.error())
            res.get()
        if qslot <= node.dag.finalizedHead.slot:
          return RestApiResponse.jsonError(Http400, InvalidSlotValueError,
                                           "Slot already finalized")
        let wallTime = node.beaconClock.now()
        if qslot > node.dag.cfg.maxSlotWithClockDisparity(wallTime):
          return RestApiResponse.jsonError(
            Http400, InvalidSlotValueError, "Slot cannot be in the future")
        if qslot + SLOTS_PER_EPOCH < (wallTime - node.dag.cfg.gossipClockDisparityDuration)
            .slotOrZero(node.dag.timeParams):
          return RestApiResponse.jsonError(
            Http400, InvalidSlotValueError,
            "Slot cannot be more than an epoch in the past")

        let qhead =
          block:
            let res = node.getSyncedHead(qslot)
            if res.isErr():
              return RestApiResponse.jsonError(Http503, BeaconNodeInSyncError,
                                               $res.error())
            let tres = res.get()
            if tres.executionValid:
              tres
            else:
              let qbs = node.lastValidAttestedBlock.valueOr:
                return RestApiResponse.jsonError(
                  Http503, BeaconNodeInSyncError)
              if qbs.blck.slot > qslot:
                return RestApiResponse.jsonError(
                  Http503, BeaconNodeInSyncError)
              qbs.blck

        let
          epochRef = node.dag.getEpochRef(qhead, qslot.epoch, true).valueOr:
            return RestApiResponse.jsonError(Http400, PrunedStateError, $error)
          attestationHead = qhead.atSlot(qslot)
        makeAttestationData(
          epochRef, attestationHead,
          node.dag.attestationDataIndex(attestationHead.blck, qslot))
    RestApiResponse.jsonResponse(adata)

  router.api2(MethodGet, "/eth/v1/validator/aggregate_attestation") do (
    attestation_data_root: Option[Eth2Digest],
    slot: Option[Slot]) -> RestApiResponse:
    RestApiResponse.jsonError(Http410, DeprecatedRemovalElectra)

  # https://ethereum.github.io/beacon-APIs/?urls.primaryName=dev#/Validator/getAggregatedAttestationV2
  router.api2(MethodGet, "/eth/v2/validator/aggregate_attestation") do (
    attestation_data_root: Option[Eth2Digest],
    committee_index: Option[CommitteeIndex],
    slot: Option[Slot]) -> RestApiResponse:

    let qslot =
      block:
        if slot.isNone():
          return RestApiResponse.jsonError(Http400, MissingSlotValueError)
        let res = slot.get()
        if res.isErr():
          return RestApiResponse.jsonError(Http400, InvalidSlotValueError,
                                           $res.error())
        res.get()
    let committee_index =
      block:
        if committee_index.isNone():
          return RestApiResponse.jsonError(Http400,
                                           MissingCommitteeIndexValueError)
        let res = committee_index.get()
        if res.isErr():
          return RestApiResponse.jsonError(Http400,
                                           InvalidCommitteeIndexValueError,
                                           $res.error())
        res.get()
    let root =
      block:
        if attestation_data_root.isNone():
          return RestApiResponse.jsonError(Http400,
                                           MissingAttestationDataRootValueError)
        let res = attestation_data_root.get()
        if res.isErr():
          return RestApiResponse.jsonError(Http400,
                            InvalidAttestationDataRootValueError, $res.error())
        res.get()

    let qfork = node.dag.cfg.consensusForkAtEpoch(qslot.epoch)

    if qfork == ConsensusFork.Pq:
      # The aggregate of the committee with the STARK proof of its
      # signatures, which this node makes: the validator client only signs
      # it. Normally it is being proved since the aggregate deadline, see
      # `registerPqRemoteAggregator`.
      let
        contentType =
          preferredContentType(jsonMediaType, sszMediaType).valueOr:
            return RestApiResponse.jsonError(
              Http406, ContentNotAcceptableError)
        data = node.pqAttestationPool[].attestationData(
            root, committee_index).valueOr:
          return RestApiResponse.jsonError(
            Http404, PqAggregateNotFoundError)
      if data.slot != qslot:
        return RestApiResponse.jsonError(Http404, PqAggregateNotFoundError)
      let aggregate = (await node.pqAttestationPool.getAggregate(
          data, committee_index)).valueOr:
        return RestApiResponse.jsonError(Http404, PqAggregateNotFoundError)
      if aggregate.proof.lenu64 > MAX_STARK_PROOF_SIZE:
        return RestApiResponse.jsonError(
          Http500, "Aggregate proof too large")
      let response = RestPqAggregate(
        aggregate: aggregate.attestation,
        proof: AttestationProof.init(aggregate.proof))
      return
        if contentType == sszMediaType:
          RestApiResponse.sszResponse(
            response, qfork, node.hasRestAllowedOrigin)
        else:
          RestApiResponse.jsonResponseWVersion(
            response, qfork, node.hasRestAllowedOrigin)

    let
      forked =
        if qfork >= ConsensusFork.Gloas:
          let attestation =
            node.attestationPool[].getGloasAggregatedAttestation(
              qslot, root, committee_index).valueOr:
              return RestApiResponse.jsonError(Http404,
                UnableToGetAggregatedAttestationError)
          ForkedAttestation.init(attestation, qfork)
        elif qfork >= ConsensusFork.Electra:
          let attestation =
            node.attestationPool[].getElectraAggregatedAttestation(
              qslot, root, committee_index).valueOr:
              return RestApiResponse.jsonError(Http404,
                UnableToGetAggregatedAttestationError)
          ForkedAttestation.init(attestation, qfork)
        else:
          return RestApiResponse.jsonError(Http404,
            UnableToGetAggregatedAttestationError)

    RestApiResponse.jsonResponsePlain(forked, qfork, node.hasRestAllowedOrigin)

  router.api2(MethodPost, "/eth/v1/validator/aggregate_and_proofs") do (
    contentBody: Option[ContentBody]) -> RestApiResponse:
    RestApiResponse.jsonError(Http410, DeprecatedRemovalElectra)

  # https://ethereum.github.io/beacon-APIs/?urls.primaryName=dev#/Validator/publishAggregateAndProofsV2
  router.api2(MethodPost, "/eth/v2/validator/aggregate_and_proofs") do (
    contentBody: Option[ContentBody]) -> RestApiResponse:

    if contentBody.isNone():
      return RestApiResponse.jsonError(Http400, EmptyRequestBodyError)

    let
      headerVersion = request.headers.getString("eth-consensus-version")
      consensusVersion = node.consensusVersionOrPq(headerVersion)
    if consensusVersion.isNone():
      return RestApiResponse.jsonError(Http400, FailedToObtainConsensusForkError)

    var proofs: seq[Future[SendResult]]
    template addDecodedProofs(ProofType: untyped) =
      let dres = decodeBody(seq[ProofType], contentBody.get()).valueOr:
        return RestApiResponse.jsonError(Http400,
                                         InvalidAggregateAndProofObjectError,
                                         $error)
      for proof in dres:
        proofs.add(node.router.routeSignedAggregateAndProof(proof))

    case consensusVersion.get():
      of ConsensusFork.Phase0 .. ConsensusFork.Deneb:
        return RestApiResponse.jsonError(Http400,
                                         UnsupportedForkError,
                                         $UnsupportedForkError)
      of ConsensusFork.Electra .. ConsensusFork.Fulu:
        addDecodedProofs(electra.SignedAggregateAndProof)
      of ConsensusFork.Gloas, ConsensusFork.Heze:
        addDecodedProofs(gloas.SignedAggregateAndProof)
      of ConsensusFork.Pq:
        # The aggregates and proofs are those of `aggregate_attestation`,
        # signed by the aggregators
        let dres = decodeBody(
            seq[pq.SignedAggregateAndProof], contentBody.get()).valueOr:
          return RestApiResponse.jsonError(Http400,
                                           InvalidAggregateAndProofObjectError,
                                           $error)
        for proof in dres:
          proofs.add(node.router.routePqSignedAggregateAndProof(proof))

    await allFutures(proofs)
    for future in proofs:
      if future.completed():
        future.value().isOkOr:
          return RestApiResponse.jsonError(Http400,
                                           AggregateAndProofValidationError,
                                           $error)
      else:
        return RestApiResponse.jsonError(Http500,
               "Unexpected server failure, while sending aggregate and proof")
    RestApiResponse.jsonMsgResponse(AggregateAndProofValidationSuccess)

  # https://ethereum.github.io/beacon-APIs/#/Validator/prepareBeaconCommitteeSubnet
  router.api2(MethodPost,
              "/eth/v1/validator/beacon_committee_subscriptions") do (
    contentBody: Option[ContentBody]) -> RestApiResponse:
    let requests =
      block:
        if contentBody.isNone():
          return RestApiResponse.jsonError(Http400, EmptyRequestBodyError)
        let dres = decodeBody(seq[RestCommitteeSubscription],
                              contentBody.get())
        if dres.isErr():
          return RestApiResponse.jsonError(Http400,
                                           InvalidSubscriptionRequestValueError,
                                           $dres.error())
        dres.get()

    if not node.isSynced(node.dag.head):
      return RestApiResponse.jsonError(Http503, BeaconNodeInSyncError)

    let
      wallSlot = node.currentSlot
      wallEpoch = wallSlot.epoch
      head = node.dag.head

    var currentEpoch, nextEpoch: Opt[ShufflingRef]
    template getAndCacheShufflingRef(shufflingRefVar: var Opt[ShufflingRef],
                                     epoch: Epoch): ShufflingRef =
      if shufflingRefVar.isNone:
        shufflingRefVar = block:
          let tmp = node.dag.getShufflingRef(head, epoch, true).valueOr:
            return RestApiResponse.jsonError(Http400, PrunedStateError)
          Opt.some tmp

      shufflingRefVar.get

    for request in requests:
      if uint64(request.committee_index) >= uint64(MAX_COMMITTEES_PER_SLOT):
        return RestApiResponse.jsonError(Http400,
                                         InvalidCommitteeIndexValueError)
      if uint64(request.validator_index) >= node.dag.headState.validatorsLen:
        return RestApiResponse.jsonError(Http400,
                                         InvalidValidatorIndexValueError)
      if wallSlot > request.slot + 1:
        return RestApiResponse.jsonError(Http400, SlotFromThePastError)

      let
        epoch = request.slot.epoch
        shufflingRef =
          if epoch == wallEpoch:
            currentEpoch.getAndCacheShufflingRef(wallEpoch)
          elif epoch == wallEpoch + 1:
            nextEpoch.getAndCacheShufflingRef(wallEpoch + 1)
          else:
            return RestApiResponse.jsonError(Http400,
                                             SlotNotInNextWallSlotEpochError)

      if shufflingRef.isPq:
        let
          committees_per_slot = get_committee_count_per_slot(shufflingRef)
          committee_index = CommitteeIndex.init(
              request.committee_index.uint64, committees_per_slot).valueOr:
            return RestApiResponse.jsonError(Http400,
                                             InvalidCommitteeIndexValueError)
          # The state knows the aggregators: a request need not be trusted
          isAggregator = withState(node.dag.headState):
            when consensusFork == ConsensusFork.Pq:
              if not is_active_validator(
                  forkyState.data.validators.item(request.validator_index),
                  request.slot.epoch):
                return RestApiResponse.jsonError(Http400, ValidatorNotActive)
              request.is_aggregator or is_aggregator(
                forkyState.data, request.slot, committee_index,
                request.validator_index)
            else:
              request.is_aggregator

        node.consensusManager[].actionTracker.registerDuty(
          request.slot,
          compute_subnet_for_attestation_pq(
            committees_per_slot, request.slot, committee_index),
          request.validator_index, isAggregator)
        if isAggregator:
          # The aggregator signs the aggregate that this node proves
          node.registerPqRemoteAggregator(request.slot, committee_index)
        # TODO PQ: validator monitor, which knows validators by BLS key
        continue

      let subnet_id = compute_subnet_for_attestation(
        get_committee_count_per_slot(shufflingRef), request.slot,
        request.committee_index)

      if not is_active_validator(
          node.dag.headState.validators[request.validator_index],
          request.slot.epoch):
        return RestApiResponse.jsonError(Http400, ValidatorNotActive)

      node.consensusManager[].actionTracker.registerDuty(
        request.slot, subnet_id, request.validator_index,
        request.is_aggregator)

      let validator_pubkey =
        node.dag.headState.validators[request.validator_index].pubkey

      node.validatorMonitor[].addAutoMonitor(
        validator_pubkey, request.validator_index)

    RestApiResponse.jsonMsgResponse(BeaconCommitteeSubscriptionSuccess)

  # https://ethereum.github.io/beacon-APIs/#/Validator/prepareSyncCommitteeSubnets
  router.api2(MethodPost,
              "/eth/v1/validator/sync_committee_subscriptions") do (
    contentBody: Option[ContentBody]) -> RestApiResponse:
    let subscriptions =
      block:
        var res: seq[RestSyncCommitteeSubscription]
        if contentBody.isNone():
          return RestApiResponse.jsonError(Http400, EmptyRequestBodyError)
        let dres = decodeBody(seq[RestSyncCommitteeSubscription],
                              contentBody.get())
        if dres.isErr():
          return RestApiResponse.jsonError(Http400,
                                   InvalidSyncCommitteeSubscriptionRequestError)
        let subs = dres.get()
        for item in subs:
          if item.until_epoch > MaxEpoch:
            return RestApiResponse.jsonError(Http400, EpochOverflowValueError)
          if item.until_epoch < node.dag.cfg.ALTAIR_FORK_EPOCH:
            return RestApiResponse.jsonError(Http400,
                                             EpochFromTheIncorrectForkError)
          if uint64(item.validator_index) >= node.dag.headState.validatorsLen:
            return RestApiResponse.jsonError(Http400,
                                             InvalidValidatorIndexValueError)
          res.add(item)
        res

    if node.dag.headState.kind == ConsensusFork.Pq:
      # PQ removes sync committees
      return RestApiResponse.jsonError(Http400, PqUnsupportedError)

    for item in subscriptions:
      let validator_pubkey =
        node.dag.headState.validators[item.validator_index].pubkey

      node.consensusManager[].actionTracker.registerSyncDuty(
        validator_pubkey, item.until_epoch)

      node.validatorMonitor[].addAutoMonitor(
        validator_pubkey, item.validator_index)

    RestApiResponse.jsonMsgResponse(SyncCommitteeSubscriptionSuccess)

  # https://ethereum.github.io/beacon-APIs/#/Validator/produceSyncCommitteeContribution
  router.api2(MethodGet,
              "/eth/v1/validator/sync_committee_contribution") do (
    slot: Option[Slot], subcommittee_index: Option[SyncSubCommitteeIndex],
    beacon_block_root: Option[Eth2Digest]) -> RestApiResponse:
    let qslot = block:
      if slot.isNone():
        return RestApiResponse.jsonError(Http400, MissingSlotValueError)

      let res = slot.get()
      if res.isErr():
        return RestApiResponse.jsonError(Http400, InvalidSlotValueError,
                                         $res.error())
      let rslot = res.get()
      if epoch(rslot) < node.dag.cfg.ALTAIR_FORK_EPOCH:
        return RestApiResponse.jsonError(Http400,
                                         SlotFromTheIncorrectForkError)
      rslot
    if qslot <= node.dag.finalizedHead.slot:
      return RestApiResponse.jsonError(Http400, InvalidSlotValueError,
                                       "Slot already finalized")
    let qindex =
      if subcommittee_index.isNone():
        return RestApiResponse.jsonError(Http400,
                                         MissingSubCommitteeIndexValueError)
      else:
        let res = subcommittee_index.get()
        if res.isErr():
          return RestApiResponse.jsonError(Http400,
                                           InvalidSubCommitteeIndexValueError,
                                           $res.error())
        res.get()
    let qroot =
      if beacon_block_root.isNone():
        return RestApiResponse.jsonError(Http400,
                                         MissingBeaconBlockRootValueError)
      else:
        let res = beacon_block_root.get()
        if res.isErr():
          return RestApiResponse.jsonError(Http400,
                                           InvalidBeaconBlockRootValueError,
                                           $res.error())
        res.get()

    # Check if node is fully synced.
    block:
      let res = node.getSyncedHead(qslot)
      if res.isErr():
        return RestApiResponse.jsonError(Http503, BeaconNodeInSyncError,
                                         $res.error())
      let tres = res.get()
      if not tres.executionValid:
        return RestApiResponse.jsonError(Http503, BeaconNodeInSyncError)

    var contribution = SyncCommitteeContribution()
    let
      blck = node.dag.getBlockRef(qroot).valueOr:
        return RestApiResponse.jsonError(Http404, BlockNotFoundError)
      res = node.syncCommitteeMsgPool[].produceContribution(
        qslot, blck.bid, qindex, contribution)
    if not(res):
      return RestApiResponse.jsonError(Http400, ProduceContributionError)
    RestApiResponse.jsonResponse(contribution)

  # https://ethereum.github.io/beacon-APIs/#/Validator/publishContributionAndProofs
  router.api2(MethodPost,
              "/eth/v1/validator/contribution_and_proofs") do (
    contentBody: Option[ContentBody]) -> RestApiResponse:
    let proofs =
      block:
        if contentBody.isNone():
          return RestApiResponse.jsonError(Http400, EmptyRequestBodyError)
        let dres = decodeBody(seq[SignedContributionAndProof],
                              contentBody.get())
        if dres.isErr():
          return RestApiResponse.jsonError(Http400,
                                           InvalidContributionAndProofMessageError)
        dres.get()

    let pending =
      block:
        var res: seq[Future[SendResult]]
        for proof in proofs:
          res.add(node.router.routeSignedContributionAndProof(proof, true))
        res

    let failures =
      block:
        var res: seq[RestIndexedErrorMessageItem]
        await allFutures(pending)
        for index, future in pending:
          if future.completed():
            let fres = future.value()
            if fres.isErr():
              let failure = RestIndexedErrorMessageItem(index: index,
                                                        message: $fres.error())
              res.add(failure)
          elif future.failed() or future.cancelled():
            # This is unexpected failure, so we log the error message.
            let exc = future.error()
            let failure = RestIndexedErrorMessageItem(index: index,
                                                      message: $exc.msg)
            res.add(failure)
        res

    if len(failures) > 0:
      RestApiResponse.jsonErrorList(
        Http400, ContributionAndProofValidationError, failures)
    else:
      RestApiResponse.jsonMsgResponse(ContributionAndProofValidationSuccess)

  # https://ethereum.github.io/beacon-APIs/#/ValidatorRequiredApi/prepareBeaconProposer
  router.api2(MethodPost,
              "/eth/v1/validator/prepare_beacon_proposer") do (
    contentBody: Option[ContentBody]) -> RestApiResponse:
    let
      body =
        block:
          if contentBody.isNone():
            return RestApiResponse.jsonError(Http400, EmptyRequestBodyError)
          let dres = decodeBody(seq[PrepareBeaconProposer], contentBody.get())
          if dres.isErr():
            return RestApiResponse.jsonError(Http400,
                                             InvalidPrepareBeaconProposerError)
          dres.get()
      currentEpoch = node.currentSlot.epoch

    var
      numUpdated = 0
      numRefreshed = 0
    for proposerData in body:
      if node.dynamicFeeRecipientsStore[].addMapping(
          proposerData.validator_index,
          proposerData.fee_recipient,
          currentEpoch):
        inc numUpdated
      else:
        inc numRefreshed

    info "Prepared beacon proposers",
      numUpdatedFeeRecipients = numUpdated,
      numRefreshedFeeRecipients = numRefreshed

    RestApiResponse.response(Http200)

  # https://ethereum.github.io/beacon-APIs/#/Validator/registerValidator
  # https://github.com/ethereum/beacon-APIs/blob/v2.3.0/apis/validator/register_validator.yaml
  router.api2(MethodPost,
              "/eth/v1/validator/register_validator") do (
    contentBody: Option[ContentBody]) -> RestApiResponse:
    if contentBody.isNone():
      return RestApiResponse.jsonError(Http400, EmptyRequestBodyError)
    let
      body = decodeBodyJsonOrSsz(seq[SignedValidatorRegistrationV1],
                                 contentBody.get()).valueOr:
        return RestApiResponse.jsonError(error)

    for registration in body:
      # Don't validate beyond syntactically, because
      # "requests containing currently inactive or unknown validator pubkeys
      # will be accepted, as they may become active at a later epoch". Along
      # these lines, even if it's adding a validator the BN already has as a
      # local validator, the keymanager API might remove that from the BN.
      node.externalBuilderRegistrations[registration.message.pubkey] =
        registration

    RestApiResponse.response(Http200)

  # https://github.com/ethereum/beacon-APIs/blob/08b8c64e757395ab77273999a5598bb6ee81a926/apis/validator/proposer_preferences.yaml
  router.api2(MethodPost,
              "/eth/v1/validator/proposer_preferences") do (
    contentBody: Option[ContentBody]) -> RestApiResponse:
    if contentBody.isNone():
      return RestApiResponse.jsonError(Http400, EmptyRequestBodyError)
    let pending =
      if node.consensusVersionOrPq(
          request.headers.getString("eth-consensus-version")) ==
            Opt.some(ConsensusFork.Pq):
        let preferences = decodeBodyJsonOrSsz(
            seq[PqSignedProposerPreferences], contentBody.get()).valueOr:
          return RestApiResponse.jsonError(
            Http400, InvalidProposerPreferencesError)
        preferences.mapIt(node.router.routePqProposerPreferences(it))
      else:
        let preferences = decodeBodyJsonOrSsz(
            seq[SignedProposerPreferences], contentBody.get()).valueOr:
          return RestApiResponse.jsonError(
            Http400, InvalidProposerPreferencesError)
        preferences.mapIt(node.router.routeProposerPreferences(it))

    var failures: seq[RestIndexedErrorMessageItem]
    for index, future in pending:
      let res = await future
      if res.isErr():
        failures.add(RestIndexedErrorMessageItem(
          index: index, message: $res.error()))

    if len(failures) > 0:
      RestApiResponse.jsonErrorList(
        Http400, ProposerPreferencesValidationError, failures)
    else:
      RestApiResponse.jsonMsgResponse(ProposerPreferencesValidationSuccess)

  # https://ethereum.github.io/beacon-APIs/#/Validator/getLiveness
  router.api2(MethodPost, "/eth/v1/validator/liveness/{epoch}") do (
    epoch: Epoch, contentBody: Option[ContentBody]) -> RestApiResponse:
    let
      qepoch =
        block:
          if epoch.isErr():
            return RestApiResponse.jsonError(Http400, InvalidEpochValueError,
                                             $epoch.error())
          let
            res = epoch.get()
            wallEpoch = node.currentSlot().epoch()
            nextEpoch =
              if wallEpoch == FAR_FUTURE_EPOCH:
                wallEpoch
              else:
                wallEpoch + 1
            prevEpoch = get_previous_epoch(wallEpoch)
          if (res < prevEpoch) or (res > nextEpoch):
            return RestApiResponse.jsonError(Http400, InvalidEpochValueError,
                    "Requested epoch is more than one epoch from current epoch")

          if res < node.processor[].doppelgangerDetection.broadcastStartEpoch:
            # We can't accurately respond if we're not in sync and aren't
            # processing gossip
            return RestApiResponse.jsonError(Http503, BeaconNodeInSyncError)
          res
      indexList =
        block:
          if contentBody.isNone():
            return RestApiResponse.jsonError(Http400, EmptyRequestBodyError)
          let dres = decodeBody(seq[RestValidatorIndex], contentBody.get())
          if dres.isErr():
            return RestApiResponse.jsonError(Http400,
                                             InvalidValidatorIndexValueError,
                                             $dres.error())
          var
            res: seq[ValidatorIndex]
            dupset: HashSet[ValidatorIndex]

          let items = dres.get()
          for item in items:
            let vres = item.toValidatorIndex()
            if vres.isErr():
              case vres.error()
              of ValidatorIndexError.TooHighValue:
                return RestApiResponse.jsonError(Http400,
                                                TooHighValidatorIndexValueError)
              of ValidatorIndexError.UnsupportedValue:
                return RestApiResponse.jsonError(Http500,
                                            UnsupportedValidatorIndexValueError)
            let index = vres.get()
            if index in dupset:
              return RestApiResponse.jsonError(Http400,
                                              DuplicateValidatorIndexArrayError)
            dupset.incl(index)
            res.add(index)
          if len(res) == 0:
            return RestApiResponse.jsonError(Http400,
                                             EmptyValidatorIndexArrayError)
          res
      response = indexList.mapIt(
        RestLivenessItem(
          index: it,
          is_live: node.attestationPool[].validatorSeenAtEpoch(qepoch, it)
        )
      )
    RestApiResponse.jsonResponse(response)

  # https://github.com/ethereum/beacon-APIs/blob/f087fbf2764e657578a6c29bdf0261b36ee8db1e/apis/validator/beacon_committee_selections.yaml
  router.api2(MethodPost, "/eth/v1/validator/beacon_committee_selections") do (
    contentBody: Option[ContentBody]) -> RestApiResponse:
    # "Consensus clients need not support this endpoint and may return a 501."
    # https://github.com/ethereum/beacon-APIs/pull/224: "This endpoint need not
    # be implemented on the CL side. Once a validator client is aware of it and
    # able to use it when a feature flag is turned on, the intercepting
    # middleware can handle and swallow the request. I suggest a CL either
    # returns 501 Not Implemented [or] 400 Bad Request."
    RestApiResponse.jsonError(Http501, AggregationSelectionNotImplemented)

  # https://github.com/ethereum/beacon-APIs/blob/f087fbf2764e657578a6c29bdf0261b36ee8db1e/apis/validator/sync_committee_selections.yaml
  router.api2(MethodPost, "/eth/v1/validator/sync_committee_selections") do (
    contentBody: Option[ContentBody]) -> RestApiResponse:
    # "Consensus clients need not support this endpoint and may return a 501."
    # https://github.com/ethereum/beacon-APIs/pull/224: "This endpoint need not
    # be implemented on the CL side. Once a validator client is aware of it and
    # able to use it when a feature flag is turned on, the intercepting
    # middleware can handle and swallow the request. I suggest a CL either
    # returns 501 Not Implemented [or] 400 Bad Request."
    RestApiResponse.jsonError(Http501, AggregationSelectionNotImplemented)

  # https://github.com/ethereum/beacon-APIs/blob/08b8c64e757395ab77273999a5598bb6ee81a926/apis/validator/payload_attestation_data.yaml
  router.api2(MethodGet, "/eth/v1/validator/payload_attestation_data") do (
    slot: Option[Slot]) -> RestApiResponse:
    let
      contentType = preferredContentType(jsonMediaType, sszMediaType).valueOr:
        return RestApiResponse.jsonError(Http406, ContentNotAcceptableError)
      qslot = block:
        if slot.isNone():
          return RestApiResponse.jsonError(Http400, MissingSlotValueError)
        let rslot = slot.get()
        if rslot.isErr():
          return RestApiResponse.jsonError(Http400, InvalidSlotValueError,
                                           $rslot.error())
        rslot.get()
      consensusFork = node.dag.cfg.consensusForkAtEpoch(qslot.epoch)
    if consensusFork < ConsensusFork.Gloas:
      return RestApiResponse.jsonError(Http400, UnsupportedForkError,
                                       $UnsupportedForkError)

    let
      qhead = node.getSyncedHead(qslot).valueOr:
        return RestApiResponse.jsonError(Http503, BeaconNodeInSyncError,
                                         $error)
      blck = qhead.atSlot(qslot).blck
    if blck.slot != qslot:
      return RestApiResponse.response(Http204)

    let pdata = PayloadAttestationData(
      beacon_block_root: blck.root,
      slot: qslot,
      payload_present: node.checkPayloadPresent(blck),
      blob_data_available: node.checkBlobDataAvailable(blck))

    if contentType == sszMediaType:
      RestApiResponse.sszResponse(
        pdata, consensusFork, node.hasRestAllowedOrigin)
    elif contentType == jsonMediaType:
      RestApiResponse.jsonResponseWVersion(
        pdata, consensusFork, node.hasRestAllowedOrigin)
    else:
      RestApiResponse.jsonError(Http500, InvalidAcceptError)

  # https://github.com/ethereum/beacon-APIs/blob/v5.0.0-beta.0/apis/validator/builder_preferences.yaml
  router.api2(MethodPost, "/eth/v1/validator/builder_preferences") do (
      contentBody: Option[ContentBody]) -> RestApiResponse:
    let
      headerVersion = request.headers.getString("eth-consensus-version")
      consensusVersion = ConsensusFork.init(headerVersion)
    if consensusVersion.isNone():
      return RestApiResponse.jsonError(Http400, FailedToObtainConsensusForkError)
    elif consensusVersion.get() < ConsensusFork.Gloas:
      return RestApiResponse.jsonError(Http400, UnsupportedForkError)

    if contentBody.isNone():
      return RestApiResponse.jsonError(Http400, EmptyRequestBodyError)
    let dres = decodeBodyJsonOrSsz(
      RestBuilderPreferencesEntryList, contentBody.get())
    if dres.isErr():
      return RestApiResponse.jsonError(dres.error())

    proc submitEntry(
        entry: RestBuilderPreferencesEntry):
        Future[Result[void, string]] {.
        async: (raises: [CancelledError]).} =
      if len(entry.url) == 0:
        return err("Empty url")
      let client = getBuilderClientForUrl($entry.url).valueOr:
        return err("Invalid url")
      defer:
        await client.closeWait()

      await client.submitBuilderPreferencesToBuilder(
        consensusVersion.get(), entry.proposer_pubkey,
        BuilderPreferencesRequest(
          preferences: BuilderPreferences(
            max_execution_payment: entry.max_execution_payment),
          auth: entry.auth))

    let
      pendingRequests = dres.get().mapIt(submitEntry(it))
      failures = block:
        var res: seq[RestIndexedErrorMessageItem]
        await allFutures(pendingRequests)
        for i, fut in pendingRequests:
          if fut.completed():
            let fres = fut.value()
            if fres.isErr():
              res.add(RestIndexedErrorMessageItem(
                index: i, message: fres.error()))
          elif fut.failed() or fut.cancelled():
            let exc = fut.error()
            res.add(RestIndexedErrorMessageItem(
              index: i, message: $exc.msg))
        res

    if len(failures) > 0:
      RestApiResponse.jsonErrorList(
        Http400, BuilderPreferencesSubmissionError, failures)
    else:
      RestApiResponse.response(Http200)
