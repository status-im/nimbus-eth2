# beacon_chain
# Copyright (c) 2018-2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

import
  std/[typetraits, sets],
  stew/base10,
  chronicles, metrics,
  ./rest_utils,
  ./state_ttl_cache,
  ../beacon_node,
  ../consensus_object_pools/[blockchain_dag, spec_cache, validator_change_pool],
  ../spec/[
      peerdas_helpers, eth2_merkleization,
      forks, network, state_transition_block, validator],
  ../validators/message_router_mev

from ../consensus_object_pools/column_quarantine import popSidecars
from ../consensus_object_pools/payload_attestation_pool import
  getPayloadAttestations

from std/sequtils import mapIt, toSeq
from ../validators/beacon_validators import PqEnvelopeBroadcastDelay
from ../spec/column_map import supernodeMap
from ../spec/mev/rest_mev_calls import submitSignedBeaconBlock

export rest_utils

logScope: topics = "rest_beaconapi"

func validateBeaconApiQueries*(key: string, value: string): int =
  ## This is rough validation procedure which should be simple and fast,
  ## because it will be used for query routing.
  case key
  of "{epoch}":
    0
  of "{slot}":
    0
  of "{peer_id}":
    0
  of "{state_id}":
    0
  of "{block_id}":
    0
  of "{validator_id}":
    0
  of "{block_root}":
    0
  of "{beacon_block_root}":
    0
  of "{structure}":
    0
  of "{pubkey}":
    # A BLS key, or the XMSS key of a PQ validator
    int(value.len != 98 and value.len != 2 + 2 * XMSS_PUBKEY_SIZE)
  else:
    1

const
  AllValidatorFilterKinds = {
    ValidatorFilterKind.PendingInitialized,
    ValidatorFilterKind.PendingQueued,
    ValidatorFilterKind.ActiveOngoing,
    ValidatorFilterKind.ActiveExiting,
    ValidatorFilterKind.ActiveSlashed,
    ValidatorFilterKind.ExitedUnslashed,
    ValidatorFilterKind.ExitedSlashed,
    ValidatorFilterKind.WithdrawalPossible,
    ValidatorFilterKind.WithdrawalDone
  }

  AllBuilderFilterKinds = {
    BuilderFilterKind.Pending,
    BuilderFilterKind.Active,
    BuilderFilterKind.Exited
  }

func validateFilter(filters: seq[ValidatorFilter]): Result[ValidatorFilter,
                                                           cstring] =
  var res: ValidatorFilter
  for item in filters:
    if res * item != {}:
      return err("Validator status must be unique")
    res.incl(item)
  if res == {}:
    return ok(AllValidatorFilterKinds)
  ok(res)

func getStatus(validator: Validator | PqValidator,
               current_epoch: Epoch): Result[ValidatorFilterKind, cstring] =
  if validator.activation_epoch > current_epoch:
    # pending
    if validator.activation_eligibility_epoch == FAR_FUTURE_EPOCH:
      ok(ValidatorFilterKind.PendingInitialized)
    else:
      # validator.activation_eligibility_epoch < FAR_FUTURE_EPOCH:
      ok(ValidatorFilterKind.PendingQueued)
  elif (validator.activation_epoch <= current_epoch) and
       (current_epoch < validator.exit_epoch):
    # active
    if validator.exit_epoch == FAR_FUTURE_EPOCH:
      ok(ValidatorFilterKind.ActiveOngoing)
    elif not validator.slashed:
      # validator.exit_epoch < FAR_FUTURE_EPOCH
      ok(ValidatorFilterKind.ActiveExiting)
    else:
      # validator.exit_epoch < FAR_FUTURE_EPOCH and validator.slashed:
      ok(ValidatorFilterKind.ActiveSlashed)
  elif (validator.exit_epoch <= current_epoch) and
       (current_epoch < validator.withdrawable_epoch):
    # exited
    if not validator.slashed:
      ok(ValidatorFilterKind.ExitedUnslashed)
    else:
      # validator.slashed
      ok(ValidatorFilterKind.ExitedSlashed)
  elif validator.withdrawable_epoch <= current_epoch:
    # withdrawal
    if validator.effective_balance != 0.Gwei:
      ok(ValidatorFilterKind.WithdrawalPossible)
    else:
      # validator.effective_balance == 0.Gwei
      ok(ValidatorFilterKind.WithdrawalDone)
  else:
    err("Invalid validator status")

func toString*(kind: ValidatorFilterKind): string =
  case kind
  of ValidatorFilterKind.PendingInitialized:
    "pending_initialized"
  of ValidatorFilterKind.PendingQueued:
    "pending_queued"
  of ValidatorFilterKind.ActiveOngoing:
    "active_ongoing"
  of ValidatorFilterKind.ActiveExiting:
    "active_exiting"
  of ValidatorFilterKind.ActiveSlashed:
    "active_slashed"
  of ValidatorFilterKind.ExitedUnslashed:
    "exited_unslashed"
  of ValidatorFilterKind.ExitedSlashed:
    "exited_slashed"
  of ValidatorFilterKind.WithdrawalPossible:
    "withdrawal_possible"
  of ValidatorFilterKind.WithdrawalDone:
    "withdrawal_done"

func pqValidators(
    state: pq.BeaconState, indices: openArray[ValidatorIndex], all: bool,
    mask: ValidatorFilter): Result[seq[RestPqValidator], cstring] =
  ## The validators at ``indices``, or with ``all`` every validator, whose
  ## status is in ``mask``: with the XMSS key and VRF root of a PQ registry.
  let stateEpoch = get_current_epoch(state)
  var res: seq[RestPqValidator]
  template addValidator(vidx: ValidatorIndex) =
    let
      validator = state.validators.item(vidx)
      status = ? validator.getStatus(stateEpoch)
    if status in mask:
      res.add(RestPqValidator.init(
        vidx, state.balances.item(vidx), toString(status), validator))
  if all:
    for index in 0 ..< state.validators.len:
      addValidator(ValidatorIndex(index))
  else:
    for index in indices:
      addValidator(index)
  ok(res)

func pqValidatorIdentities(
    state: pq.BeaconState, indices: openArray[ValidatorIndex], all: bool):
    seq[RestPqValidatorIdentity] =
  var res: seq[RestPqValidatorIdentity]
  template addValidator(vidx: ValidatorIndex) =
    let validator = state.validators.item(vidx)
    res.add(RestPqValidatorIdentity(
      index: vidx, pubkey: validator.pubkey,
      activation_epoch: validator.activation_epoch))
  if all:
    for index in 0 ..< state.validators.len:
      addValidator(ValidatorIndex(index))
  else:
    for index in indices:
      addValidator(index)
  res

proc publishPqExecutionPayloadEnvelope(
    node: BeaconNode, body: ContentBody, blobDataHeader: string
): Future[RestApiResponse] {.async: (raises: [CancelledError]).} =
  ## The signed payload envelope of a PQ block that a validator client
  ## proposed through this node, with its blobs and cell proofs when
  ## ``blobDataHeader`` (`Eth-Blob-Data-Included`) says so.
  let blobDataIncluded =
    if blobDataHeader.len == 0:
      false
    else:
      try:
        parseBool(blobDataHeader)
      except ValueError:
        return RestApiResponse.jsonError(
          Http400, FailedToObtainHeaderBoolError)
  var contents: PqSignedExecutionPayloadEnvelopeContents
  if blobDataIncluded:
    contents = decodeBodyJsonOrSsz(
        PqSignedExecutionPayloadEnvelopeContents, body).valueOr:
      return RestApiResponse.jsonError(error)
  else:
    contents.signed_execution_payload_envelope = decodeBodyJsonOrSsz(
        PqSignedExecutionPayloadEnvelope, body).valueOr:
      return RestApiResponse.jsonError(error)
  template signedEnvelope: untyped = contents.signed_execution_payload_envelope

  if node.dag.cfg.consensusForkAtEpoch(signedEnvelope.message.slot.epoch()) !=
      ConsensusFork.Pq:
    return RestApiResponse.jsonError(Http400, SlotFromTheIncorrectForkError)

  let
    blckId = BlockId(
      root: signedEnvelope.message.beacon_block_root,
      slot: signedEnvelope.message.slot)
    signedBlck = block:
      let trustedBlck = node.dag.getBlock(
          blckId, pq.TrustedSignedBeaconBlock).valueOr:
        # Block is not found in DAG, so broadcasting the envelope only.
        if blckId.root in node.quarantine[].unviable:
          return RestApiResponse.jsonError(Http400, BlockInvalidError)
        let gres =
          await node.router.validateAndPublishEnvelope(signedEnvelope)
        return
          if gres.isOk():
            RestApiResponse.jsonError(Http202, MissingBeaconBlockError)
          else:
            RestApiResponse.jsonError(
              Http400, ExecutionPayloadEnvelopeValidationError)
      trustedBlck.asSigned()
    kzgLen = signedBlck.message.body.signed_execution_payload_bid
      .message.blob_kzg_commitments.len()
    sidecarsOpt =
      if blobDataIncluded:
        if contents.blobs.len != kzgLen:
          return RestApiResponse.jsonError(Http400, InvalidBlockObjectError)
        if contents.kzg_proofs.len !=
            contents.blobs.len * fulu.CELLS_PER_EXT_BLOB:
          return RestApiResponse.jsonError(Http400, InvalidBlockObjectError)
        Opt.some(signedBlck.assemble_data_column_sidecars(
          contents.blobs.mapIt(kzg.KzgBlob(bytes: it)),
          contents.kzg_proofs.mapIt(kzg.KzgProof(it)),
          supernodeMap))
      elif kzgLen == 0:
        Opt.some(default(gloas.DataColumnSidecars))
      elif node.pqProducedPayload.isSome and
          node.pqProducedPayload.get.signed_execution_payload_envelope
            .message.beacon_block_root == signedBlck.root:
        # The blob data of the block, which was produced here
        Opt.some(signedBlck.assemble_data_column_sidecars(
          node.pqProducedPayload.get.blobs.mapIt(kzg.KzgBlob(bytes: it)),
          node.pqProducedPayload.get.kzg_proofs.mapIt(kzg.KzgProof(it)),
          supernodeMap))
      else:
        node.gloasColumnQuarantine[].popSidecars(
          signedBlck.root, allColumns = true)

  if sidecarsOpt.isNone():
    return RestApiResponse.jsonError(Http400, MissingBlobsAndKzgProofsError)

  # A peer ignores an envelope whose block it has not imported yet: as for
  # the proposers of this node, the block that was just routed here is given
  # time to get there first.
  if node.pqBlockRoutedAt.isSome and
      node.pqBlockRoutedAt.get.root == signedBlck.root:
    let elapsed = Moment.now() - node.pqBlockRoutedAt.get.at
    if elapsed < PqEnvelopeBroadcastDelay:
      await sleepAsync(PqEnvelopeBroadcastDelay - elapsed)

  let res = await node.router.routeExecutionPayloadEnvelope(
    signedBlck, signedEnvelope, sidecarsOpt)
  if res.isErr():
    return RestApiResponse.jsonError(
      Http400, ExecutionPayloadEnvelopeValidationError, $res.error)

  if node.pqProducedPayload.isSome and
      node.pqProducedPayload.get.signed_execution_payload_envelope
        .message.beacon_block_root == signedBlck.root:
    reset(node.pqProducedPayload)
  RestApiResponse.jsonMsgResponse(ExecutionPayloadEnvelopeValidationSuccess)

proc handleDataSidecarRequest*[
    InvalidIndexValueError: static string,
    DataSidecarsType: typedesc[List];
](
    node: BeaconNode,
    mediaType: Result[MediaType, cstring],
    block_id: Result[BlockIdent, cstring],
    indices: Result[seq[uint64], cstring],
    maxDataSidecars: uint64): RestApiResponse =
  let
    contentType = mediaType.valueOr:
      return RestApiResponse.jsonError(
        Http406, ContentNotAcceptableError)
    blockIdent = block_id.valueOr:
      return RestApiResponse.jsonError(
        Http400, InvalidBlockIdValueError, $error)
    bid = node.getBlockId(blockIdent).valueOr:
      return RestApiResponse.jsonError(
        Http404, BlockNotFoundError)
    indexFilter = (block: indices.valueOr:
      return RestApiResponse.jsonError(
        Http400, InvalidIndexValueError, $error)).toHashSet()

    data = newClone(default(DataSidecarsType))
  for dataIndex in 0'u64 ..< maxDataSidecars:
    if indexFilter.len > 0 and dataIndex notin indexFilter:
      continue
    var dataSidecar: DataSidecarsType.T
    if getSidecar(node.dag.db, bid.root, dataIndex, dataSidecar):
      discard data[].add dataSidecar

  let consensusFork = node.dag.cfg.consensusForkAtEpoch(bid.slot.epoch)

  if contentType == sszMediaType:
    RestApiResponse.sszResponse(
      data[], consensusFork, node.hasRestAllowedOrigin)
  elif contentType == jsonMediaType:
    RestApiResponse.jsonResponseFinalizedWVersion(
      data[].asSeq(),
      Opt.some(node.dag.is_optimistic(bid)), node.dag.isFinalized(bid),
      consensusFork, node.hasRestAllowedOrigin)
  else:
    RestApiResponse.jsonError(Http500, InvalidAcceptError)

proc handleDataSidecarRequest*[
    InvalidIndexValueError: static string,
    DataSidecarsType: typedesc[List];
](
    node: BeaconNode,
    mediaType: Result[MediaType, cstring],
    block_id: Result[BlockIdent, cstring],
    indices: Result[seq[uint64], cstring]): RestApiResponse =
  handleDataSidecarRequest[
    InvalidIndexValueError, DataSidecarsType,
  ](node, mediaType, block_id, indices, DataSidecarsType.maxLen.uint64)

proc installBeaconApiHandlers*(router: var RestRouter, node: BeaconNode) =
  router.api2(MethodGet, "/eth/v1/beacon/deposit_snapshot") do (
    ) -> RestApiResponse:
    RestApiResponse.jsonError(Http410, DeprecatedRemovalElectra)

  # https://ethereum.github.io/beacon-APIs/#/Beacon/getGenesis
  router.api2(MethodGet, "/eth/v1/beacon/genesis") do () -> RestApiResponse:
    RestApiResponse.jsonResponse(
      (
        genesis_time: node.dag.headState.genesis_time,
        genesis_validators_root: node.dag.headState.genesis_validators_root,
        genesis_fork_version: node.dag.cfg.GENESIS_FORK_VERSION
      )
    )

  # https://ethereum.github.io/beacon-APIs/#/Beacon/getStateRoot
  router.api2(MethodGet, "/eth/v1/beacon/states/{state_id}/root") do (
    state_id: StateIdent) -> RestApiResponse:
    let
      sid = state_id.valueOr:
        return RestApiResponse.jsonError(Http400, InvalidStateIdValueError,
                                         $error)
      bslot = node.getBlockSlotId(sid).valueOr:
        return RestApiResponse.jsonError(Http404, StateNotFoundError,
                                         $error)

    node.withStateForBlockSlotId(bslot):
      return RestApiResponse.jsonResponseFinalized(
        (root: stateRoot),
        node.getStateOptimistic(state),
        node.dag.isFinalized(bslot.bid)
      )

    RestApiResponse.jsonError(Http404, StateNotFoundError)

  # https://ethereum.github.io/beacon-APIs/#/Beacon/getStateFork
  router.metricsApi2(
    MethodGet, "/eth/v1/beacon/states/{state_id}/fork",
    {RestServerMetricsType.Status, Response}) do (
    state_id: StateIdent) -> RestApiResponse:
    let
      sid = state_id.valueOr:
        return RestApiResponse.jsonError(Http400, InvalidStateIdValueError,
                                         $error)
      bslot = node.getBlockSlotId(sid).valueOr:
        return RestApiResponse.jsonError(Http404, StateNotFoundError,
                                          $error)

    node.withStateForBlockSlotId(bslot):
      return RestApiResponse.jsonResponseFinalized(
        (
          previous_version:
            state.fork.previous_version,
          current_version:
            state.fork.current_version,
          epoch:
            state.fork.epoch
        ),
        node.getStateOptimistic(state),
        node.dag.isFinalized(bslot.bid)
      )

    RestApiResponse.jsonError(Http404, StateNotFoundError)

  # https://ethereum.github.io/beacon-APIs/#/Beacon/getStateFinalityCheckpoints
  router.metricsApi2(
    MethodGet, "/eth/v1/beacon/states/{state_id}/finality_checkpoints",
    {RestServerMetricsType.Status, Response}) do (
    state_id: StateIdent) -> RestApiResponse:
    let
      sid = state_id.valueOr:
        return RestApiResponse.jsonError(Http400, InvalidStateIdValueError,
                                         $error)
      bslot = node.getBlockSlotId(sid).valueOr:
        return RestApiResponse.jsonError(Http404, StateNotFoundError,
                                         $error)

    node.withStateForBlockSlotId(bslot):
      return RestApiResponse.jsonResponseFinalized(
        (
          previous_justified:
            state.previous_justified_checkpoint,
          current_justified:
            state.current_justified_checkpoint,
          finalized:
            state.finalized_checkpoint
        ),
        node.getStateOptimistic(state),
        node.dag.isFinalized(bslot.bid)
      )

    RestApiResponse.jsonError(Http404, StateNotFoundError)

  func getIndices(
         node: BeaconNode,
         validatorIds: openArray[ValidatorIdent],
         state: ForkedHashedBeaconState
       ): Result[seq[ValidatorIndex], RestErrorMessage] =
    var
      keyset: HashSet[ValidatorPubKey]
      xmssKeyset: HashSet[XMSSPubkey]
      indexset: HashSet[ValidatorIndex]

    let validatorsCount = state.validatorsLen

    for item in validatorIds:
      case item.kind
      of ValidatorQueryKind.Key:
        # Test for uniqueness of value.
        if keyset.containsOrIncl(item.key):
          return err(RestErrorMessage.init(
            Http400, NonUniqueValidatorIdError, $item.key))
      of ValidatorQueryKind.XmssKey:
        if xmssKeyset.containsOrIncl(item.xmssKey):
          return err(RestErrorMessage.init(
            Http400, NonUniqueValidatorIdError, $item.xmssKey))
      of ValidatorQueryKind.Index:
        let vindex = item.index.toValidatorIndex().valueOr:
          case error
          of ValidatorIndexError.TooHighValue:
            return err(RestErrorMessage.init(
              Http400, TooHighValidatorIndexValueError))
          of ValidatorIndexError.UnsupportedValue:
            return err(RestErrorMessage.init(
              Http500, UnsupportedValidatorIndexValueError))
        if uint64(vindex) < validatorsCount:
          # We're only adding validator indices which are present in
          # validators list at this moment.
          if indexset.containsOrIncl(vindex):
            return err(RestErrorMessage.init(
              Http400, NonUniqueValidatorIdError,
              Base10.toString(uint64(vindex))))

    if state.kind == ConsensusFork.Pq:
      if len(keyset) > 0:
        return err(RestErrorMessage.init(Http400, PqRegistryKeyError))
      if len(xmssKeyset) > 0:
        withState(state):
          when consensusFork == ConsensusFork.Pq:
            # We ignore missing keys.
            for index in 0 ..< forkyState.data.validators.len:
              if forkyState.data.validators.item(index).pubkey in xmssKeyset:
                indexset.incl(ValidatorIndex(index))
    elif len(keyset) > 0:
      let optIndices = keysToIndices(node.restKeysCache, state, keyset.toSeq())
      # Remove all the duplicates.
      for item in optIndices:
        # We ignore missing keys.
        if item.isSome():
          indexset.incl(item.get())
    ok(indexset.toSeq())

  func getBuilderIndices(
         builderIds: openArray[ValidatorIdent],
         builders: HashSeq[Builder]
       ): Result[seq[BuilderIndex], RestErrorMessage] =
    var
      keyset: HashSet[ValidatorPubKey]
      indexset: HashSet[BuilderIndex]

    for item in builderIds:
      case item.kind
      of ValidatorQueryKind.Key:
        # Test for uniqueness of value.
        if keyset.containsOrIncl(item.key):
          return err(RestErrorMessage.init(
            Http400, NonUniqueValidatorIdError, $item.key))
      of ValidatorQueryKind.XmssKey:
        # TODO PQ: builders endpoint for `PqBuilder`
        discard
      of ValidatorQueryKind.Index:
        let index = BuilderIndex(item.index)
        if index < builders.lenu64:
          if indexset.containsOrIncl(index):
            return err(RestErrorMessage.init(
              Http400, NonUniqueValidatorIdError,
              Base10.toString(uint64(index))))

    if len(keyset) > 0:
      # Builder indices can be reused by new builders, so no pubkey
      # cache; find the keys with one pass over the list.
      for index in 0 ..< builders.lenu64:
        if builders.item(index).pubkey in keyset:
          indexset.incl(BuilderIndex(index))
    ok(indexset.toSeq())

  proc getValidators(
         node: BeaconNode,
         bslot: BlockSlotId,
         validatorsMask: ValidatorFilter,
         validatorIds: openArray[ValidatorIdent]
       ): RestApiResponse =
    node.withStateForBlockSlotId(bslot):
      let indices = node.getIndices(validatorIds, state).valueOr:
        return RestApiResponse.jsonError(error)
      if state.kind == ConsensusFork.Pq:
        let response = withState(state):
          when consensusFork == ConsensusFork.Pq:
            pqValidators(
                forkyState.data, indices, len(validatorIds) == 0,
                validatorsMask).valueOr:
              return RestApiResponse.jsonError(
                Http400, ValidatorStatusNotFoundError, $error)
          else:
            default(seq[RestPqValidator])
        return RestApiResponse.jsonResponseFinalized(
          response,
          node.getStateOptimistic(state),
          node.dag.isFinalized(bslot.bid)
        )
      let
        stateEpoch = state.slot.epoch()
        response =
          block:
            var res: seq[RestValidator]
            if len(indices) == 0:
              # Case when `len(indices) == 0 and len(validatorIds) != 0` means
              # that we can't find validator identifiers in state, so we should
              # return empty response.
              if len(validatorIds) == 0:
                # There are no indices, so we're going to filter all the
                # validators.
                for index, validator in state.validators:
                  let
                    balance = state.balances[index]
                    status = validator.getStatus(stateEpoch).valueOr:
                      return RestApiResponse.jsonError(
                        Http400, ValidatorStatusNotFoundError, $error)
                  if status in validatorsMask:
                    res.add(RestValidator.init(ValidatorIndex(index), balance,
                                               toString(status), validator))
            else:
              for index in indices:
                let
                  validator = state.validators[index]
                  balance = state.balances[index]
                  status = validator.getStatus(stateEpoch).valueOr:
                    return RestApiResponse.jsonError(
                      Http400, ValidatorStatusNotFoundError, $error)
                if status in validatorsMask:
                  res.add(RestValidator.init(index, balance, toString(status),
                                             validator))
            res
      return RestApiResponse.jsonResponseFinalized(
        response,
        node.getStateOptimistic(state),
        node.dag.isFinalized(bslot.bid)
      )
    RestApiResponse.jsonError(Http404, StateNotFoundError)

  proc getValidatorIdentities(
         node: BeaconNode,
         bslot: BlockSlotId,
         validatorIds: openArray[ValidatorIdent]
       ): RestApiResponse =
    node.withStateForBlockSlotId(bslot):
      let indices = node.getIndices(validatorIds, state).valueOr:
        return RestApiResponse.jsonError(error)
      if state.kind == ConsensusFork.Pq:
        let response = withState(state):
          when consensusFork == ConsensusFork.Pq:
            pqValidatorIdentities(
              forkyState.data, indices, len(validatorIds) == 0)
          else:
            default(seq[RestPqValidatorIdentity])
        return RestApiResponse.jsonResponseFinalized(
          response,
          node.getStateOptimistic(state),
          node.dag.isFinalized(bslot.bid)
        )
      let
        response =
          block:
            var res: seq[RestValidatorIdentity]
            if len(indices) == 0:
              # Case when `len(indices) == 0 and len(validatorIds) != 0` means
              # that we can't find validator identifiers in state, so we should
              # return empty response.
              if len(validatorIds) == 0:
                # There are no indices, so we're going to filter all the
                # validators.
                for index, validator in state.validators:
                  res.add(RestValidatorIdentity.init(ValidatorIndex(index),
                                                     validator.pubkeyData.pubkey(),
                                                     validator.activation_epoch))
            else:
              for index in indices:
                let
                  validator = state.validators[index]
                res.add(RestValidatorIdentity.init(index,
                                                   validator.pubkeyData.pubkey(),
                                                   validator.activation_epoch))
            res
      return RestApiResponse.jsonResponseFinalized(
        response,
        node.getStateOptimistic(state),
        node.dag.isFinalized(bslot.bid)
      )
    RestApiResponse.jsonError(Http404, StateNotFoundError)

  proc getBalances(
         node: BeaconNode,
         bslot: BlockSlotId,
         validatorIds: openArray[ValidatorIdent]
       ): RestApiResponse =
    node.withStateForBlockSlotId(bslot):
      let
        indices = node.getIndices(validatorIds, state).valueOr:
          return RestApiResponse.jsonError(error)
        response =
          block:
            var res: seq[RestValidatorBalance]
            if len(indices) == 0:
              # Case when `len(indices) == 0 and len(validatorIds) != 0` means
              # that we can't find validator identifiers in state, so we should
              # return empty response.
              if len(validatorIds) == 0:
                # There are no indices, so we're going to return balances of all
                # known validators.
                for index, balance in state.balances:
                  res.add(RestValidatorBalance.init(ValidatorIndex(index),
                                                    balance))
            else:
              for index in indices:
                let balance = state.balances[index]
                res.add(RestValidatorBalance.init(index, balance))
            res

      return RestApiResponse.jsonResponseFinalized(
        response,
        node.getStateOptimistic(state),
        node.dag.isFinalized(bslot.bid)
      )
    RestApiResponse.jsonError(Http404, StateNotFoundError)

  # https://ethereum.github.io/beacon-APIs/#/Beacon/getStateValidators
  router.metricsApi2(
    MethodGet, "/eth/v1/beacon/states/{state_id}/validators",
    {RestServerMetricsType.Status, Response}) do (
    state_id: StateIdent, id: seq[ValidatorIdent],
    status: seq[ValidatorFilter]) -> RestApiResponse:
    let
      sid = state_id.valueOr:
        return RestApiResponse.jsonError(Http400, InvalidStateIdValueError,
                                         $error)
      bslot = node.getBlockSlotId(sid).valueOr:
        return RestApiResponse.jsonError(
          Http404, StateNotFoundError, $error)
      validatorIds =
        block:
          if id.isErr():
            return RestApiResponse.jsonError(
              Http400, InvalidValidatorIdValueError)
          let ires = id.get()
          if len(ires) > ServerMaximumValidatorIds:
            return RestApiResponse.jsonError(
              Http414, MaximumNumberOfValidatorIdsError)
          ires
      validatorsMask =
        block:
          if status.isErr():
            return RestApiResponse.jsonError(Http400,
                                             InvalidValidatorStatusValueError)
          validateFilter(status.get()).valueOr:
            return RestApiResponse.jsonError(
              Http400, InvalidValidatorStatusValueError, $error)
    getValidators(node, bslot, validatorsMask, validatorIds)

  # https://ethereum.github.io/beacon-APIs/#/Beacon/postStateValidators
  router.metricsApi2(
    MethodPost, "/eth/v1/beacon/states/{state_id}/validators",
    {RestServerMetricsType.Status, Response}) do (
    state_id: StateIdent, contentBody: Option[ContentBody]) -> RestApiResponse:
    let
      (validatorIds, validatorsMask) =
        block:
          if contentBody.isNone():
            return RestApiResponse.jsonError(Http400, EmptyRequestBodyError)
          let request =
            decodeBody(RestValidatorRequest, contentBody.get()).valueOr:
              return RestApiResponse.jsonError(
                Http400, InvalidRequestBodyError, $error)
          let
            ids = request.ids.valueOr: @[]
            filter =
              if request.status.isNone() or len(request.status.get) == 0:
                AllValidatorFilterKinds
              else:
                request.status.get
          (ids, filter)
      sid = state_id.valueOr:
        return RestApiResponse.jsonError(Http400, InvalidStateIdValueError,
                                         $error)
      bslot = node.getBlockSlotId(sid).valueOr:
        return RestApiResponse.jsonError(Http404, StateNotFoundError, $error)
    getValidators(node, bslot, validatorsMask, validatorIds)

  # https://ethereum.github.io/beacon-APIs/#/Beacon/getStateValidator
  router.metricsApi2(
    MethodGet, "/eth/v1/beacon/states/{state_id}/validators/{validator_id}",
    {RestServerMetricsType.Status, Response}) do (
    state_id: StateIdent, validator_id: ValidatorIdent) -> RestApiResponse:
    let
      sid = state_id.valueOr:
        return RestApiResponse.jsonError(Http400, InvalidStateIdValueError,
                                         $error)
      vid = validator_id.valueOr:
        return RestApiResponse.jsonError(Http400, InvalidValidatorIdValueError,
                                         $error)
      bslot = node.getBlockSlotId(sid).valueOr:
        return RestApiResponse.jsonError(Http404, StateNotFoundError,
                                          $error)

    node.withStateForBlockSlotId(bslot):
      let
        current_epoch = state.slot.epoch()
        validatorsCount = state.validatorsLen

      let vindex =
        block:
          case vid.kind
          of ValidatorQueryKind.Key:
            if state.kind == ConsensusFork.Pq:
              return RestApiResponse.jsonError(Http400, PqRegistryKeyError)
            let optIndices = keysToIndices(node.restKeysCache, state, [vid.key])
            if optIndices[0].isNone():
              return RestApiResponse.jsonError(Http404, ValidatorNotFoundError)
            optIndices[0].get()
          of ValidatorQueryKind.XmssKey:
            let indices = node.getIndices([vid], state).valueOr:
              return RestApiResponse.jsonError(error)
            if len(indices) == 0:
              return RestApiResponse.jsonError(Http404, ValidatorNotFoundError)
            indices[0]
          of ValidatorQueryKind.Index:
            let vres = vid.index.toValidatorIndex()
            if vres.isErr():
              case vres.error
              of ValidatorIndexError.TooHighValue:
                return RestApiResponse.jsonError(Http400,
                                                TooHighValidatorIndexValueError)
              of ValidatorIndexError.UnsupportedValue:
                return RestApiResponse.jsonError(Http500,
                                            UnsupportedValidatorIndexValueError)
            let index = vres.get()
            if uint64(index) >= validatorsCount:
              return RestApiResponse.jsonError(Http404, ValidatorNotFoundError)
            index

      if state.kind == ConsensusFork.Pq:
        # With the XMSS key and the VRF root of the validator
        let response = withState(state):
          when consensusFork == ConsensusFork.Pq:
            pqValidators(
                forkyState.data, [vindex], false,
                AllValidatorFilterKinds).valueOr:
              return RestApiResponse.jsonError(
                Http400, ValidatorStatusNotFoundError, $error)
          else:
            default(seq[RestPqValidator])
        if len(response) == 0:
          return RestApiResponse.jsonError(Http404, ValidatorNotFoundError)
        return RestApiResponse.jsonResponseFinalized(
          response[0],
          node.getStateOptimistic(state),
          node.dag.isFinalized(bslot.bid)
        )

      let
        validator = state.validators[vindex]
        balance = state.balances[vindex]
        status =
          block:
            let sres = validator.getStatus(current_epoch)
            if sres.isErr():
              return RestApiResponse.jsonError(Http400,
                                               ValidatorStatusNotFoundError,
                                               $sres.get())
            toString(sres.get())
      return RestApiResponse.jsonResponseFinalized(
        RestValidator.init(vindex, balance, status, validator),
        node.getStateOptimistic(state),
        node.dag.isFinalized(bslot.bid)
      )

    RestApiResponse.jsonError(Http404, StateNotFoundError)

  # https://ethereum.github.io/beacon-APIs/#/Beacon/getStateValidatorBalances
  router.metricsApi2(
    MethodGet, "/eth/v1/beacon/states/{state_id}/validator_balances",
    {RestServerMetricsType.Status, Response}) do (
    state_id: StateIdent, id: seq[ValidatorIdent]) -> RestApiResponse:
    let
      sid = state_id.valueOr:
        return RestApiResponse.jsonError(Http400, InvalidStateIdValueError,
                                         $error)
      bslot = node.getBlockSlotId(sid).valueOr:
        return RestApiResponse.jsonError(Http404, StateNotFoundError, $error)
      validatorIds =
        block:
          if id.isErr():
            return RestApiResponse.jsonError(
              Http400, InvalidValidatorIdValueError)
          let ires = id.get()
          if len(ires) > ServerMaximumValidatorIds:
            return RestApiResponse.jsonError(
              Http400, MaximumNumberOfValidatorIdsError)
          ires
    getBalances(node, bslot, validatorIds)

  # https://ethereum.github.io/beacon-APIs/#/Beacon/postStateValidatorBalances
  router.metricsApi2(
    MethodPost, "/eth/v1/beacon/states/{state_id}/validator_balances",
    {RestServerMetricsType.Status, Response}) do (
    state_id: StateIdent, contentBody: Option[ContentBody]) -> RestApiResponse:
    let
      validatorIds =
        block:
          if contentBody.isNone():
            return RestApiResponse.jsonError(Http400, EmptyRequestBodyError)
          let body = contentBody.get()
          decodeBody(seq[ValidatorIdent], body).valueOr:
            return RestApiResponse.jsonError(
              Http400, InvalidValidatorIdValueError, $error)
      sid = state_id.valueOr:
        return RestApiResponse.jsonError(Http400, InvalidStateIdValueError,
                                         $error)
      bslot = node.getBlockSlotId(sid).valueOr:
        return RestApiResponse.jsonError(Http404, StateNotFoundError, $error)
    getBalances(node, bslot, validatorIds)

  # https://ethereum.github.io/beacon-APIs/#/Beacon/postStateValidatorIdentities
  router.metricsApi2(
    MethodPost, "/eth/v1/beacon/states/{state_id}/validator_identities",
    {RestServerMetricsType.Status, Response}) do (
    state_id: StateIdent, contentBody: Option[ContentBody]) -> RestApiResponse:
    let
      validatorIds =
        block:
          if contentBody.isNone():
            return RestApiResponse.jsonError(Http400, EmptyRequestBodyError)
          let body = contentBody.get()
          decodeBody(seq[ValidatorIdent], body).valueOr:
            return RestApiResponse.jsonError(
              Http400, InvalidValidatorIdValueError, $error)
      sid = state_id.valueOr:
        return RestApiResponse.jsonError(Http400, InvalidStateIdValueError,
                                         $error)
      bslot = node.getBlockSlotId(sid).valueOr:
        return RestApiResponse.jsonError(Http404, StateNotFoundError, $error)
    getValidatorIdentities(node, bslot, validatorIds)

  # https://ethereum.github.io/beacon-APIs/#/Beacon/getEpochCommittees
  router.metricsApi2(
    MethodGet, "/eth/v1/beacon/states/{state_id}/committees",
    {RestServerMetricsType.Status, Response}) do (
    state_id: StateIdent, epoch: Option[Epoch], index: Option[CommitteeIndex],
    slot: Option[Slot]) -> RestApiResponse:
    let
      sid = state_id.valueOr:
        return RestApiResponse.jsonError(Http400, InvalidStateIdValueError,
                                         $error)
      bslot = node.getBlockSlotId(sid).valueOr:
        return RestApiResponse.jsonError(Http404, StateNotFoundError,
                                          $error)

    let vepoch =
      if epoch.isSome():
        let repoch = epoch.get()
        if repoch.isErr():
          return RestApiResponse.jsonError(Http400, InvalidEpochValueError,
                                           $repoch.error)
        let res = repoch.get()

        if res > bslot.slot.epoch + MIN_SEED_LOOKAHEAD:
          return RestApiResponse.jsonError(
            Http400, InvalidEpochValueError,
            "Requested epoch more than 1 epoch past state epoch")

        if res + EPOCHS_PER_HISTORICAL_VECTOR <
            bslot.slot.epoch + MIN_SEED_LOOKAHEAD:
          return RestApiResponse.jsonError(
            Http400, InvalidEpochValueError,
            "Requested epoch earlier than what committees can be computed for")

        some(res)
      else:
        none[Epoch]()
    let vindex =
      if index.isSome():
        let rindex = index.get()
        if rindex.isErr():
          return RestApiResponse.jsonError(Http400,
                                           InvalidCommitteeIndexValueError,
                                           $rindex.error)
        some(rindex.get())
      else:
        none[CommitteeIndex]()
    let vslot =
      if slot.isSome():
        let rslot = slot.get()
        if rslot.isErr():
          return RestApiResponse.jsonError(Http400, InvalidSlotValueError,
                                           $rslot.error)
        let res = rslot.get()
        if vepoch.isSome():
          if res.epoch != vepoch.get():
            return RestApiResponse.jsonError(
              Http400, InvalidSlotValueError,
              "Slot does not match requested epoch")
        else:
          if res.epoch > bslot.slot.epoch + 1:
            return RestApiResponse.jsonError(
              Http400, InvalidEpochValueError,
              "Requested slot more than 1 epoch past state epoch")

          if res.epoch + EPOCHS_PER_HISTORICAL_VECTOR <
              bslot.slot.epoch + MIN_SEED_LOOKAHEAD:
            return RestApiResponse.jsonError(
              Http400, InvalidEpochValueError,
              "Requested slot earlier than what committees can be computed for")

        some(res)
      else:
        none[Slot]()

    node.withStateForBlockSlotId(bslot):
      func getCommittee(slot: Slot,
                        index: CommitteeIndex): RestBeaconStatesCommittees =
        let validators = get_beacon_committee(state, slot, index, cache)
        RestBeaconStatesCommittees(index: index, slot: slot,
                                   validators: validators)

      func forSlot(slot: Slot, cindex: Option[CommitteeIndex],
                   res: var seq[RestBeaconStatesCommittees]) =
        let committees_per_slot = get_committee_count_per_slot(
          state, slot.epoch, cache)

        if cindex.isNone:
          for committee_index in get_committee_indices(committees_per_slot):
            res.add(getCommittee(slot, committee_index))
        else:
          let
            idx = cindex.get()
          if idx < committees_per_slot:
            res.add(getCommittee(slot, idx))

      var res: seq[RestBeaconStatesCommittees]
      let qepoch =
        if vepoch.isNone:
          epoch(state.slot)
        else:
          vepoch.get()

      if vslot.isNone():
        for slot in qepoch.slots():
          forSlot(slot, vindex, res)
      else:
        forSlot(vslot.get(), vindex, res)

      return RestApiResponse.jsonResponseFinalized(
        res,
        node.getStateOptimistic(state),
        node.dag.isFinalized(bslot.bid)
      )

    RestApiResponse.jsonError(Http404, StateNotFoundError)

  # https://ethereum.github.io/beacon-APIs/#/Beacon/getEpochSyncCommittees
  router.metricsApi2(
    MethodGet, "/eth/v1/beacon/states/{state_id}/sync_committees",
    {RestServerMetricsType.Status, Response}) do (
    state_id: StateIdent, epoch: Option[Epoch]) -> RestApiResponse:
    let
      sid = state_id.valueOr:
        return RestApiResponse.jsonError(Http400, InvalidStateIdValueError,
                                         $error)
      bslot = node.getBlockSlotId(sid).valueOr:
        return RestApiResponse.jsonError(Http404, StateNotFoundError,
                                          $error)

    let qepoch =
      if epoch.isSome():
        let repoch = epoch.get()
        if repoch.isErr():
          return RestApiResponse.jsonError(Http400, InvalidEpochValueError,
                                           $repoch.error)
        let res = repoch.get()
        if res > MaxEpoch:
          return RestApiResponse.jsonError(Http400, EpochOverflowValueError)
        if res < node.dag.cfg.ALTAIR_FORK_EPOCH:
          return RestApiResponse.jsonError(Http400,
                                           EpochFromTheIncorrectForkError)
        res
      else:
        # If ``epoch`` not present then the sync committees for the epoch of
        # the state will be obtained.
        bslot.slot.epoch()

    node.withStateForBlockSlotId(bslot):
      let keys =
        block:
          let res = syncCommitteeParticipants(state, qepoch)
          if res.isErr():
            return RestApiResponse.jsonError(Http400,
                                             $res.error)
          let kres = res.get()
          if len(kres) == 0:
            return RestApiResponse.jsonError(Http500, InternalServerError,
                                 "List of sync committee participants is empty")
          kres

      let indices =
        block:
          var res: seq[ValidatorIndex]
          let optIndices = keysToIndices(node.restKeysCache, state, keys)
          # Remove all the duplicates.
          for item in optIndices:
            if item.isNone():
              # This should not be happened, because keys are from state.
              return RestApiResponse.jsonError(Http500, InternalServerError,
                                              "Could not get validator indices")
            res.add(item.get())
          res

      let aggregates =
        block:
          var
            res: seq[seq[ValidatorIndex]]
            offset = 0
          while true:
            let length = min(SYNC_SUBCOMMITTEE_SIZE, len(indices) - offset)
            if length == 0:
              break
            res.add(@(indices.toOpenArray(offset, offset + length - 1)))
            offset.inc(length)
          res

      return RestApiResponse.jsonResponseFinalized(
        RestEpochSyncCommittee(validators: indices,
                               validator_aggregates: aggregates),
        node.getStateOptimistic(state),
        node.dag.isFinalized(bslot.bid)
      )

    RestApiResponse.jsonError(Http404, StateNotFoundError)

  # https://github.com/ethereum/beacon-APIs/blob/v5.0.0-beta.0/apis/beacon/states/ptc.yaml
  router.metricsApi2(
    MethodGet, "/eth/v1/beacon/states/{state_id}/ptc",
    {RestServerMetricsType.Status, Response}) do (
    state_id: StateIdent, slot: Option[Slot]) -> RestApiResponse:
    let
      sid = state_id.valueOr:
        return RestApiResponse.jsonError(Http400, InvalidStateIdValueError,
                                         $error)
      bslot = node.getBlockSlotId(sid).valueOr:
        return RestApiResponse.jsonError(Http404, StateNotFoundError,
                                         $error)
      qslot =
        if slot.isSome():
          let rslot = slot.get()
          if rslot.isErr():
            return RestApiResponse.jsonError(Http400, InvalidSlotValueError,
                                             $rslot.error)
          rslot.get()
        else:
          bslot.slot
      stateEpoch = bslot.slot.epoch()
      contentType =
        block:
          let res = preferredContentType(jsonMediaType, sszMediaType)
          if res.isErr():
            return RestApiResponse.jsonError(Http406, ContentNotAcceptableError)
          res.get()

    if node.dag.cfg.consensusForkAtEpoch(stateEpoch) < ConsensusFork.Gloas or
        node.dag.cfg.consensusForkAtEpoch(qslot.epoch()) < ConsensusFork.Gloas:
      return RestApiResponse.jsonError(Http400, SlotFromTheIncorrectForkError)
    if qslot.epoch() + 1 < stateEpoch or
        qslot.epoch() > stateEpoch + MIN_SEED_LOOKAHEAD:
      return RestApiResponse.jsonError(
        Http400, InvalidSlotValueError,
        "Requested slot is outside the PTC window of the state")

    node.withStateForBlockSlotId(bslot):
      withState(state):
        when consensusFork >= ConsensusFork.Gloas:
          var
            committee = RestPtcCommittee(slot: qslot)
            position = 0
          for validator_index in get_ptc(
              node.dag.cfg, forkyState.data, qslot):
            committee.validators[position] = uint64(validator_index)
            inc position

          if contentType == sszMediaType:
            return RestApiResponse.sszResponse(
              committee, consensusFork, node.hasRestAllowedOrigin)
          elif contentType == jsonMediaType:
            return RestApiResponse.jsonResponseFinalized(
              committee, node.getStateOptimistic(state),
              node.dag.isFinalized(bslot.bid))
          else:
            return RestApiResponse.jsonError(Http500, InvalidAcceptError)
        else:
          return RestApiResponse.jsonError(
            Http400, SlotFromTheIncorrectForkError)

    RestApiResponse.jsonError(Http404, StateNotFoundError)

  # https://ethereum.github.io/beacon-APIs/?urls.primaryName=v3.1.0#/Beacon/getStateRandao
  # https://github.com/ethereum/beacon-APIs/blob/v3.1.0/apis/beacon/states/randao.yaml
  router.metricsApi2(
    MethodGet, "/eth/v1/beacon/states/{state_id}/randao",
    {RestServerMetricsType.Status, Response}) do (
    state_id: StateIdent, epoch: Option[Epoch]) -> RestApiResponse:
    let
      sid = state_id.valueOr:
        return RestApiResponse.jsonError(Http400, InvalidStateIdValueError,
                                         $error)
      bslot = node.getBlockSlotId(sid).valueOr:
        return RestApiResponse.jsonError(Http404, StateNotFoundError,
                                          $error)

    let qepoch =
      if epoch.isSome():
        let repoch = epoch.get()
        if repoch.isErr():
          return RestApiResponse.jsonError(Http400, InvalidEpochValueError,
                                           $repoch.error)
        let res = repoch.get()
        if res > MaxEpoch:
          return RestApiResponse.jsonError(Http400, EpochOverflowValueError)
        if res < node.dag.cfg.ALTAIR_FORK_EPOCH:
          return RestApiResponse.jsonError(Http400,
                                           EpochFromTheIncorrectForkError)
        if res > bslot.slot.epoch() + 1:
          return RestApiResponse.jsonError(Http400,
                                           EpochFromFutureError)
        res
      else:
        # If ``epoch`` not present then the RANDAO mix for the epoch of
        # the state will be obtained.
        bslot.slot.epoch()

    # Try to obtain RANDAO in an accelerated way
    let bsi = node.dag.atSlot(bslot.bid, (qepoch + 1).start_slot - 1)
    if bsi.isSome:
      let mix = node.dag.computeRandaoMix(bsi.get.bid)
      if mix.isSome:
        let bid = bsi.get.bid
        return RestApiResponse.jsonResponseFinalized(
          RestEpochRandao(randao: mix.get),
          node.getBidOptimistic(bid),
          node.dag.isFinalized(bid)
        )

    # Fall back to full state computation
    node.withStateForBlockSlotId(bslot):
      withState(state):
        return RestApiResponse.jsonResponseFinalized(
          RestEpochRandao(randao: get_randao_mix(forkyState.data, qepoch)),
          node.getStateOptimistic(state),
          node.dag.isFinalized(bslot.bid)
        )

    RestApiResponse.jsonError(Http404, StateNotFoundError)

  # https://ethereum.github.io/beacon-APIs/#/Beacon/getBlockHeaders
  router.api2(MethodGet, "/eth/v1/beacon/headers") do (
    slot: Option[Slot], parent_root: Option[Eth2Digest]) -> RestApiResponse:
    # TODO (cheatfate): This call is incomplete, because structure
    # of database do not allow to query blocks by `parent_root`.
    let qslot =
      if slot.isSome():
        let rslot = slot.get()
        if rslot.isErr():
          return RestApiResponse.jsonError(Http400, InvalidSlotValueError,
                                           $rslot.error)
        rslot.get()
      else:
        node.dag.head.slot

    if parent_root.isSome():
      let rroot = parent_root.get()
      if rroot.isErr():
        return RestApiResponse.jsonError(Http400, InvalidParentRootValueError,
                                         $rroot.error)
      return RestApiResponse.jsonError(Http500, NoImplementationError)

    let bdata = node.getForkedBlock(BlockIdent.init(qslot)).valueOr:
      return RestApiResponse.jsonError(Http404, BlockNotFoundError)

    withBlck(bdata):
      let bid = BlockId(root: forkyBlck.root, slot: forkyBlck.message.slot)
      RestApiResponse.jsonResponseFinalized(
        [
          (
            root: forkyBlck.root,
            canonical: node.dag.isCanonical(bid),
            header: (
              message: forkyBlck.toBeaconBlockHeader,
              signature: forkyBlck.signature
            )
          )
        ],
        node.getBlockOptimistic(bdata),
        node.dag.isFinalized(bid)
      )

  # https://ethereum.github.io/beacon-APIs/#/Beacon/getBlockHeader
  router.api2(MethodGet, "/eth/v1/beacon/headers/{block_id}") do (
    block_id: BlockIdent) -> RestApiResponse:
    let
      bid = block_id.valueOr:
        return RestApiResponse.jsonError(Http400, InvalidBlockIdValueError,
                                         $error)

      bdata = node.getForkedBlock(bid).valueOr:
        return RestApiResponse.jsonError(Http404, BlockNotFoundError)

    withBlck(bdata):
      let bid = BlockId(root: forkyBlck.root, slot: forkyBlck.message.slot)
      RestApiResponse.jsonResponseFinalized(
        (
          root: forkyBlck.root,
          canonical: node.dag.isCanonical(bid),
          header: (
            message: forkyBlck.toBeaconBlockHeader,
            signature: forkyBlck.signature
          )
        ),
        node.getBlockOptimistic(bdata),
        node.dag.isFinalized(bid)
      )

  router.api(MethodPost, "/eth/v1/beacon/blocks") do (
    contentBody: Option[ContentBody]) -> RestApiResponse:
    RestApiResponse.jsonError(Http410, DeprecatedRemovalElectra)

  # https://ethereum.github.io/beacon-APIs/#/Beacon/publishBlockV2
  router.api(MethodPost, "/eth/v2/beacon/blocks") do (
    broadcast_validation: Option[BroadcastValidationType],
    contentBody: Option[ContentBody]) -> RestApiResponse:
    let res =
      block:
        let
          version = request.headers.getString("eth-consensus-version")
          validation {.used.} =
            block:
              let res =
                if broadcast_validation.isNone():
                  BroadcastValidationType.Gossip
                else:
                  broadcast_validation.get().valueOr:
                    return RestApiResponse.jsonError(Http400,
                      InvalidBroadcastValidationType)
              # TODO (henridf): support 'consensus' and
              # 'consensus_and_equivocation' broadcast_validation types.
              if res != BroadcastValidationType.Gossip:
                return RestApiResponse.jsonError(Http500,
                  "Only `gossip` broadcast_validation option supported")
              res
          body =
            block:
              if contentBody.isNone():
                return RestApiResponse.jsonError(Http400, EmptyRequestBodyError)
              contentBody.get()
          restBlock = decodeBody(
            RestPublishedSignedBlockContents, body, version).valueOr:
              return RestApiResponse.jsonError(error)

        withForkyBlck(restBlock):
          # TODO (henridf): handle broadcast_validation flag
          if restBlock.kind != node.dag.cfg.consensusForkAtEpoch(
              forkyBlck.message.slot.epoch):
            doAssert strictVerification notin node.dag.updateFlags
            return RestApiResponse.jsonError(Http400, InvalidBlockObjectError)

          static: doAssert high(ConsensusFork) == ConsensusFork.Izar
          when consensusFork == ConsensusFork.Izar:
            debugIzarComment "stub: izar block routing"
            debugIzarComment("data columns")
            await node.router.routeSignedBeaconBlock(
              forkyBlck, checkValidator = true)
          elif consensusFork == ConsensusFork.Heze:
            debugHezeComment "stub: heze block routing"
            debugHezeComment("data columns")
            await node.router.routeSignedBeaconBlock(
              forkyBlck, checkValidator = true)
          elif consensusFork == ConsensusFork.Pq:
            # Self-built: the block goes out as that of a validator of this
            # node does, and its payload envelope follows once signed
            let routed = await node.router.routeSignedBeaconBlock(
              forkyBlck, checkValidator = true)
            if routed.isOk() and routed.get().isSome():
              node.pqBlockRoutedAt =
                Opt.some((root: forkyBlck.root, at: Moment.now()))
            routed
          elif consensusFork == ConsensusFork.Gloas:
            let routed = await node.router.routeSignedBeaconBlock(
              forkyBlck, checkValidator = true)
            # If a builder-API bid won, hand the signed block back to the builder
            # https://github.com/ethereum/beacon-APIs/blob/a3f065439204a19f6661a0ecfe18ac74e5f15bc0/apis/beacon/blocks/blocks.v2.yaml#L46-L55
            let builderUrl = request.headers.getString("eth-builder-url")
            if builderUrl.len > 0:
              let builderClient = getBuilderClientForUrl(builderUrl)
              if builderClient.isErr:
                warn "Unable to reach winning builder; not forwarding block",
                      builderUrl, reason = builderClient.error
              else:
                (await submitBlockToBuilder(
                  builderClient.get, forkyBlck)).isOkOr:
                  warn "Failed to forward block to winning builder",
                       builderUrl, reason = error
            routed
          elif consensusFork == ConsensusFork.Fulu:
            if blobs.len !=
                forkyBlck.message.body.blob_kzg_commitments.len:
              return RestApiResponse.jsonError(
                Http400, InvalidBlockObjectError)
            if kzg_proofs.len != blobs.len * fulu.CELLS_PER_EXT_BLOB:
              return RestApiResponse.jsonError(
                Http400, InvalidBlockObjectError)
            let data_columns = assemble_data_column_sidecars(
              forkyBlck, blobs.mapIt(kzg.KzgBlob(bytes: it)),
              kzg_proofs.mapIt(kzg.KzgProof(it)), supernodeMap)
            await node.router.routeSignedBeaconBlock(
              forkyBlck,
              data_columns,
              checkValidator = true)
          else:
            return RestApiResponse.jsonError(
              Http400, $consensusFork & " block proposals not supported")

    if res.isErr():
      return RestApiResponse.jsonError(
        Http503, BeaconNodeInSyncError, $res.error)
    if res.get().isNone():
      return RestApiResponse.jsonError(Http202, BlockValidationError)

    RestApiResponse.jsonMsgResponse(BlockValidationSuccess)

  # https://ethereum.github.io/beacon-APIs/?urls.primaryName=v2.4.2#/Beacon/getBlindedBlock
  # https://github.com/ethereum/beacon-APIs/blob/v2.4.2/apis/beacon/blocks/blinded_block.yaml
  router.api2(MethodGet, "/eth/v1/beacon/blinded_blocks/{block_id}") do (
    block_id: BlockIdent) -> RestApiResponse:
    let
      blockIdent = block_id.valueOr:
        return RestApiResponse.jsonError(Http400, InvalidBlockIdValueError,
                                         $error)
      bid = node.getBlockId(blockIdent).valueOr:
        return RestApiResponse.jsonError(Http404, BlockNotFoundError)
      contentType =
        block:
          let res = preferredContentType(jsonMediaType,
                                         sszMediaType)
          if res.isErr():
            return RestApiResponse.jsonError(Http406, ContentNotAcceptableError)
          res.get()
      bdata = node.dag.getForkedBlock(bid).valueOr:
        return RestApiResponse.jsonError(Http404, BlockNotFoundError)

    template respondSszOrJson(
        signedMaybeBlindedBlck: auto, consensusFork: ConsensusFork): untyped =
      if contentType == sszMediaType:
        RestApiResponse.sszResponse(
          signedMaybeBlindedBlck, consensusFork, node.hasRestAllowedOrigin)
      elif contentType == jsonMediaType:
        RestApiResponse.jsonResponseBlock(
          signedMaybeBlindedBlck,
          node.getBlockOptimistic(bdata),
          node.dag.isFinalized(bid),
          consensusFork, node.hasRestAllowedOrigin)
      else:
        RestApiResponse.jsonError(Http500, InvalidAcceptError)

    withBlck(bdata.asSigned()):
      when consensusFork >= ConsensusFork.Gloas:
        # Gloas and later have no concept of a blinded block
        return RestApiResponse.jsonError(Http404, BlockNotFoundError)
      elif consensusFork <= ConsensusFork.Altair:
        respondSszOrJson(forkyBlck, consensusFork)
      else:
        respondSszOrJson(toSignedBlindedBeaconBlock(forkyBlck), consensusFork)

  router.api(MethodPost, "/eth/v1/beacon/blinded_blocks") do (
    contentBody: Option[ContentBody]) -> RestApiResponse:
    RestApiResponse.jsonError(Http410, DeprecatedRemovalElectra)

  # https://ethereum.github.io/beacon-APIs/#/Beacon/publishBlindedBlockV2
  router.api(MethodPost, "/eth/v2/beacon/blinded_blocks") do (
    broadcast_validation: Option[BroadcastValidationType],
    contentBody: Option[ContentBody]) -> RestApiResponse:
    if contentBody.isNone():
      return RestApiResponse.jsonError(Http400, EmptyRequestBodyError)

    let
      currentEpochFork =
        node.dag.cfg.consensusForkAtEpoch(node.currentSlot().epoch())
      version = request.headers.getString("eth-consensus-version")
      validation {.used.} =
        if broadcast_validation.isNone():
          BroadcastValidationType.Gossip
        else:
          let res = broadcast_validation.get().valueOr:
            return RestApiResponse.jsonError(Http400,
                                             InvalidBroadcastValidationType)
          # TODO (cheatfate): support 'consensus' and
          # 'consensus_and_equivocation' broadcast_validation types.
          if res != BroadcastValidationType.Gossip:
            return RestApiResponse.jsonError(Http500,
              "Only `gossip` broadcast_validation option supported")
          res
      body = contentBody.get()

    if (body.contentType == OctetStreamMediaType) and
       (currentEpochFork.toString != version):
      return RestApiResponse.jsonError(Http400, BlockIncorrectFork)

    withConsensusFork(currentEpochFork):
      # TODO (cheatfate): handle broadcast_validation flag
      when consensusFork >= ConsensusFork.Gloas:
        RestApiResponse.jsonError(
          Http400, $consensusFork & " publishBlindedBlockV2 unsupported")
      elif consensusFork >= ConsensusFork.Fulu:
        let
          restBlock = decodeBodyJsonOrSsz(
              consensusFork.SignedBlindedBeaconBlock, body).valueOr:
            return RestApiResponse.jsonError(error)
          payloadBuilderClient = node.getPayloadBuilderClient(
              restBlock.message.proposer_index).valueOr:
            return RestApiResponse.jsonError(
              Http400, "Unable to initialize payload builder client: " & $error)
          res = await node.unblindAndRouteBlockMEV(
            payloadBuilderClient, restBlock)

        if res.isErr():
          return RestApiResponse.jsonError(
            Http500, InternalServerError, $res.error)
        if res.get().isNone():
          return RestApiResponse.jsonError(Http202, BlockValidationError)

        RestApiResponse.jsonMsgResponse(BlockValidationSuccess)
      else:
        RestApiResponse.jsonError(
          Http400, $consensusFork & " block proposals not supported")

  # https://ethereum.github.io/beacon-APIs/#/Beacon/getBlock
  router.api2(MethodGet, "/eth/v1/beacon/blocks/{block_id}") do (
    block_id: BlockIdent) -> RestApiResponse:
    RestApiResponse.jsonError(
      Http410, DeprecatedRemovalBeaconBlocksDebugStateV1)

  # https://ethereum.github.io/beacon-APIs/#/Beacon/getBlockV2
  router.api2(MethodGet, "/eth/v2/beacon/blocks/{block_id}") do (
    block_id: BlockIdent) -> RestApiResponse:
    let
      blockIdent = block_id.valueOr:
        return RestApiResponse.jsonError(Http400, InvalidBlockIdValueError,
                                         $error)
      bid = node.getBlockId(blockIdent).valueOr:
        return RestApiResponse.jsonError(Http404, BlockNotFoundError)

      contentType = block:
        let res = preferredContentType(jsonMediaType,
                                       sszMediaType)
        if res.isErr():
          return RestApiResponse.jsonError(Http406, ContentNotAcceptableError)
        res.get()
      consensusFork = node.dag.cfg.consensusForkAtEpoch(bid.slot.epoch)

    if contentType == sszMediaType:
      var data: seq[byte]
      if not node.dag.getBlockSSZ(bid, data):
        return RestApiResponse.jsonError(Http404, BlockNotFoundError)

      RestApiResponse.sszResponsePlain(
        data, consensusFork, node.hasRestAllowedOrigin)
    elif contentType == jsonMediaType:
      let bdata = node.dag.getForkedBlock(bid).valueOr:
        return RestApiResponse.jsonError(Http404, BlockNotFoundError)

      RestApiResponse.jsonResponseBlock(
        bdata.asSigned(),
        node.getBlockOptimistic(bdata),
        node.dag.isFinalized(bid),
        node.hasRestAllowedOrigin)
    else:
      RestApiResponse.jsonError(Http500, InvalidAcceptError)

  # https://ethereum.github.io/beacon-APIs/#/Beacon/getBlockRoot
  router.api2(MethodGet, "/eth/v1/beacon/blocks/{block_id}/root") do (
    block_id: BlockIdent) -> RestApiResponse:
    let
      blockIdent = block_id.valueOr:
        return RestApiResponse.jsonError(Http400, InvalidBlockIdValueError,
                                         $error)

      bid = node.getBlockId(blockIdent).valueOr:
        return RestApiResponse.jsonError(Http404, BlockNotFoundError)

      bdata = node.dag.getForkedBlock(bid).valueOr:
        return RestApiResponse.jsonError(Http404, BlockNotFoundError)

    RestApiResponse.jsonResponseFinalized(
      (root: bid.root),
      node.getBlockOptimistic(bdata),
      node.dag.isFinalized(bid)
    )

  router.api2(MethodGet,
              "/eth/v1/beacon/blocks/{block_id}/attestations") do (
    block_id: BlockIdent) -> RestApiResponse:
    RestApiResponse.jsonError(Http410, DeprecatedRemovalElectra)

  # https://ethereum.github.io/beacon-APIs/?urls.primaryName=dev#/Beacon/getBlockAttestationsV2
  router.api2(MethodGet,
             "/eth/v2/beacon/blocks/{block_id}/attestations") do (
    block_id: BlockIdent) -> RestApiResponse:
    let
      blockIdent = block_id.valueOr:
        return RestApiResponse.jsonError(Http400, InvalidBlockIdValueError,
                                         $error)
      bdata = node.getForkedBlock(blockIdent).valueOr:
        return RestApiResponse.jsonError(Http404, BlockNotFoundError)

    withBlck(bdata):
      let bid = BlockId(root: forkyBlck.root, slot: forkyBlck.message.slot)
      RestApiResponse.jsonResponseFinalizedWVersion(
        forkyBlck.message.body.attestations.asSeq(),
        node.getBlockOptimistic(bdata),
        node.dag.isFinalized(bid),
        consensusFork, node.hasRestAllowedOrigin)

  router.api2(MethodGet, "/eth/v1/beacon/pool/attestations") do (
    slot: Option[Slot],
    committee_index: Option[CommitteeIndex]) -> RestApiResponse:
    RestApiResponse.jsonError(Http410, DeprecatedRemovalElectra)

  # https://ethereum.github.io/beacon-APIs/?urls.primaryName=dev#/Beacon/getPoolAttestationsV2
  router.api2(MethodGet, "/eth/v2/beacon/pool/attestations") do (
    slot: Option[Slot],
    committee_index: Option[CommitteeIndex]) -> RestApiResponse:
    let vindex =
      if committee_index.isSome():
        let rindex = committee_index.get().valueOr:
          return RestApiResponse.jsonError(Http400,
                                           InvalidCommitteeIndexValueError,
                                           $error)
        Opt.some(rindex)
      else:
        Opt.none(CommitteeIndex)
    let vslot =
      if slot.isSome():
        let rslot = slot.get().valueOr:
          return RestApiResponse.jsonError(Http400, InvalidSlotValueError,
                                           $error)
        Opt.some(rslot)
      else:
        Opt.none(Slot)

    let consensusFork =
      if vslot.isNone():
        node.dag.cfg.consensusForkAtEpoch(node.currentSlot().epoch())
      else:
        node.dag.cfg.consensusForkAtEpoch(vslot.get().epoch)

    return
      if consensusFork >= ConsensusFork.Gloas:
        RestApiResponse.jsonResponseWVersion(
          toSeq(node.attestationPool[].gloasAttestations(vslot, vindex)),
          consensusFork,
          node.hasRestAllowedOrigin)
      elif consensusFork >= ConsensusFork.Electra:
        RestApiResponse.jsonResponseWVersion(
          toSeq(node.attestationPool[].electraAttestations(vslot, vindex)),
          consensusFork,
          node.hasRestAllowedOrigin)
      else:
        RestApiResponse.jsonResponseWVersion(
          newSeq[phase0.Attestation](),
          consensusFork,
          node.hasRestAllowedOrigin)

  router.api2(MethodPost, "/eth/v1/beacon/pool/attestations") do (
    contentBody: Option[ContentBody]) -> RestApiResponse:
    RestApiResponse.jsonError(Http410, DeprecatedRemovalElectra)

  # https://ethereum.github.io/beacon-APIs/?urls.primaryName=dev#/Beacon/submitPoolAttestationsV2
  router.api2(MethodPost, "/eth/v2/beacon/pool/attestations") do (
    contentBody: Option[ContentBody]) -> RestApiResponse:

    let
      headerVersion = request.headers.getString("eth-consensus-version")
      consensusVersion = node.consensusVersionOrPq(headerVersion)
    if consensusVersion.isNone():
      return RestApiResponse.jsonError(Http400, FailedToObtainConsensusForkError)

    if contentBody.isNone():
          return RestApiResponse.jsonError(Http400, EmptyRequestBodyError)

    var pendingAttestations: seq[Future[SendResult]]
    template decodeAttestations(AttestationType: untyped) =
      let dres = decodeBody(seq[AttestationType], contentBody.get())
      if dres.isErr():
        return RestApiResponse.jsonError(Http400,
                                         InvalidAttestationObjectError,
                                         $dres.error)
      # Since our validation logic supports batch processing, we will submit all
      # attestations for validation.
      for attestation in dres.get():
        pendingAttestations.add(node.router.routeAttestation(attestation))

    case consensusVersion.get():
      of ConsensusFork.Phase0 .. ConsensusFork.Deneb:
        return RestApiResponse.jsonError(Http400,
                                         UnsupportedForkError,
                                         $UnsupportedForkError)
      of ConsensusFork.Electra .. ConsensusFork.Gloas, ConsensusFork.Heze:
        decodeAttestations(electra.SingleAttestation)
      of ConsensusFork.Pq:
        # Each carries the XMSS signature of its attester
        let dres = decodeBody(seq[PqSingleAttestation], contentBody.get())
        if dres.isErr():
          return RestApiResponse.jsonError(Http400,
                                           InvalidAttestationObjectError,
                                           $dres.error)
        for attestation in dres.get():
          pendingAttestations.add(node.router.routePqAttestation(attestation))

    let failures =
      block:
        var res: seq[RestIndexedErrorMessageItem]
        await allFutures(pendingAttestations)
        for index, future in pendingAttestations:
          if future.completed():
            let fres = future.value()
            if fres.isErr():
              let failure = RestIndexedErrorMessageItem(index: index,
                                                        message: $fres.error)
              res.add(failure)
          elif future.failed() or future.cancelled():
            # This is unexpected failure, so we log the error message.
            let exc = future.error()
            let failure = RestIndexedErrorMessageItem(index: index,
                                                      message: $exc.msg)
            res.add(failure)
        res

    if len(failures) > 0:
      RestApiResponse.jsonErrorList(Http400, AttestationValidationError,
                                    failures)
    else:
      RestApiResponse.jsonMsgResponse(AttestationValidationSuccess)

  router.api2(MethodGet, "/eth/v1/beacon/pool/attester_slashings") do (
    ) -> RestApiResponse:
    RestApiResponse.jsonError(Http410, DeprecatedRemovalElectra)

  router.api(MethodPost, "/eth/v1/beacon/pool/attester_slashings") do (
    contentBody: Option[ContentBody]) -> RestApiResponse:
    RestApiResponse.jsonError(Http410, DeprecatedRemovalElectra)

  # https://ethereum.github.io/beacon-APIs/?urls.primaryName=dev#/Beacon/getPoolAttesterSlashingsV2
  router.api2(MethodGet, "/eth/v2/beacon/pool/attester_slashings") do (
    ) -> RestApiResponse:

    let contextFork =
      node.dag.cfg.consensusForkAtEpoch(node.currentSlot.epoch)

    withConsensusFork(contextFork):
      when consensusFork == ConsensusFork.Pq:
        RestApiResponse.jsonResponseWVersion(
          toSeq(node.validatorChangePool.pq_attester_slashings),
          contextFork, node.hasRestAllowedOrigin)
      elif consensusFork >= ConsensusFork.Gloas:
        RestApiResponse.jsonResponseWVersion(
          toSeq(node.validatorChangePool.attester_slashings),
          contextFork, node.hasRestAllowedOrigin)
      elif consensusFork >= ConsensusFork.Electra:
        RestApiResponse.jsonResponseWVersion(
          toSeq(node.validatorChangePool.attester_slashings)
            .mapIt(downgrade_attester_slashing_to_electra(it)),
          contextFork, node.hasRestAllowedOrigin)
      else:
        RestApiResponse.jsonResponseWVersion(
          default(seq[phase0.AttesterSlashing]),
          contextFork, node.hasRestAllowedOrigin)

  # https://ethereum.github.io/beacon-APIs/?urls.primaryName=dev#/Beacon/submitPoolAttesterSlashingsV2
  router.api(MethodPost, "/eth/v2/beacon/pool/attester_slashings") do (
    contentBody: Option[ContentBody]) -> RestApiResponse:

    let
      headerVersion = request.headers.getString("eth-consensus-version")
      consensusVersion = ConsensusFork.init(headerVersion)
    if consensusVersion.isNone():
      return RestApiResponse.jsonError(Http400, FailedToObtainConsensusForkError)

    if contentBody.isNone():
      return RestApiResponse.jsonError(Http400, EmptyRequestBodyError)

    template decodeAttesterSlashing(AttesterSlashingType: untyped) =
      let dres = decodeBody(AttesterSlashingType, contentBody.get())
      if dres.isErr():
        return RestApiResponse.jsonError(Http400,
                                         InvalidAttesterSlashingObjectError,
                                         $dres.error)
      let res = await node.router.routeAttesterSlashing(dres.get())
      if res.isErr():
        return RestApiResponse.jsonError(Http400,
                                         AttesterSlashingValidationError,
                                         $res.error)
      return RestApiResponse.jsonMsgResponse(AttesterSlashingValidationSuccess)

    case consensusVersion.get():
      of ConsensusFork.Phase0 .. ConsensusFork.Deneb:
        RestApiResponse.jsonError(Http400, SlotFromTheIncorrectForkError,
                                  $error)
      of ConsensusFork.Electra .. ConsensusFork.Fulu:
        decodeAttesterSlashing(electra.AttesterSlashing)
      of ConsensusFork.Pq:
        decodeAttesterSlashing(pq.AttesterSlashing)
      of ConsensusFork.Gloas, ConsensusFork.Heze:
        decodeAttesterSlashing(gloas.AttesterSlashing)

  # https://ethereum.github.io/beacon-APIs/#/Beacon/getPoolProposerSlashings
  router.api2(MethodGet, "/eth/v1/beacon/pool/proposer_slashings") do (
    ) -> RestApiResponse:
    # The headers of a proposer slashing are signed with leanXMSS in PQ
    if node.dag.cfg.consensusForkAtEpoch(node.currentSlot.epoch) ==
        ConsensusFork.Pq:
      RestApiResponse.jsonResponse(
        toSeq(node.validatorChangePool.pq_proposer_slashings))
    else:
      RestApiResponse.jsonResponse(
        toSeq(node.validatorChangePool.proposer_slashings))

  # https://ethereum.github.io/beacon-APIs/#/Beacon/submitPoolProposerSlashings
  router.api(MethodPost, "/eth/v1/beacon/pool/proposer_slashings") do (
    contentBody: Option[ContentBody]) -> RestApiResponse:
    if contentBody.isNone():
      return RestApiResponse.jsonError(Http400, EmptyRequestBodyError)

    template routeSlashing(ProposerSlashingType: untyped) =
      let dres = decodeBody(ProposerSlashingType, contentBody.get())
      if dres.isErr():
        return RestApiResponse.jsonError(Http400,
                                         InvalidProposerSlashingObjectError,
                                         $dres.error)
      let res = await node.router.routeProposerSlashing(dres.get())
      if res.isErr():
        return RestApiResponse.jsonError(Http400,
                                         ProposerSlashingValidationError,
                                         $res.error)
      return RestApiResponse.jsonMsgResponse(ProposerSlashingValidationSuccess)

    # The headers of a proposer slashing are signed with leanXMSS in PQ
    if node.dag.cfg.consensusForkAtEpoch(node.currentSlot.epoch) ==
        ConsensusFork.Pq:
      routeSlashing(PqProposerSlashing)
    else:
      routeSlashing(ProposerSlashing)

  # https://ethereum.github.io/beacon-APIs/?urls.primaryName=dev#/Beacon/getPoolBLSToExecutionChanges
  # https://github.com/ethereum/beacon-APIs/blob/86850001845df9163da5ae9605dbf15cd318d5d0/apis/beacon/pool/bls_to_execution_changes.yaml
  router.api2(MethodGet, "/eth/v1/beacon/pool/bls_to_execution_changes") do (
    ) -> RestApiResponse:
    RestApiResponse.jsonResponse(
      toSeq(node.validatorChangePool.bls_to_execution_changes_gossip) &
      toSeq(node.validatorChangePool.bls_to_execution_changes_api))

  # https://ethereum.github.io/beacon-APIs/?urls.primaryName=dev#/Beacon/submitPoolBLSToExecutionChange
  # https://github.com/ethereum/beacon-APIs/blob/86850001845df9163da5ae9605dbf15cd318d5d0/apis/beacon/pool/bls_to_execution_changes.yaml
  router.api2(MethodPost, "/eth/v1/beacon/pool/bls_to_execution_changes") do (
    contentBody: Option[ContentBody]) -> RestApiResponse:
    if node.currentSlot().epoch() < node.dag.cfg.CAPELLA_FORK_EPOCH:
      return RestApiResponse.jsonError(Http400,
                                       InvalidBlsToExecutionChangeObjectError,
                                       "Attempt to add to BLS to execution change pool pre-Capella")
    let
      bls_to_execution_changes =
        block:
          if contentBody.isNone():
            return RestApiResponse.jsonError(Http400, EmptyRequestBodyError)
          let dres =
            decodeBody(seq[SignedBLSToExecutionChange], contentBody.get())
          if dres.isErr():
            return RestApiResponse.jsonError(
              Http400, InvalidBlsToExecutionChangeObjectError, $dres.error)
          dres.get()
      pending = mapIt(bls_to_execution_changes,
                      node.router.routeBlsToExecutionChange(it))

    await allFutures(pending)

    for future in pending:
      if future.failed() or future.cancelled():
        return RestApiResponse.jsonError(Http400,
                                         BlsToExecutionChangeValidationError,
                                         $future.error().msg)
      let res = future.value()
      if res.isErr():
        return RestApiResponse.jsonError(Http400,
                                         BlsToExecutionChangeValidationError,
                                         $res.error)
    RestApiResponse.jsonMsgResponse(BlsToExecutionChangeValidationSuccess)

  # https://ethereum.github.io/beacon-APIs/#/Beacon/submitPoolSyncCommitteeSignatures
  router.api(MethodPost, "/eth/v1/beacon/pool/sync_committees") do (
    contentBody: Option[ContentBody]) -> RestApiResponse:
    let messages =
      block:
        if contentBody.isNone():
          return RestApiResponse.jsonError(Http400, EmptyRequestBodyError)
        let dres = decodeBody(seq[SyncCommitteeMessage], contentBody.get())
        if dres.isErr():
          return RestApiResponse.jsonError(Http400,
                                      InvalidSyncCommitteeSignatureMessageError)
        dres.get()

    let results = await node.router.routeSyncCommitteeMessages(messages)

    let failures =
      block:
        var res: seq[RestIndexedErrorMessageItem]
        for index, item in results:
          if item.isErr():
            res.add(RestIndexedErrorMessageItem(index: index,
                                                message: $item.error))
        res
    if len(failures) > 0:
      RestApiResponse.jsonErrorList(
        Http400, SyncCommitteeMessageValidationError, failures)
    else:
      RestApiResponse.jsonMsgResponse(
        SyncCommitteeMessageValidationSuccess)

  # https://ethereum.github.io/beacon-APIs/#/Beacon/getPoolVoluntaryExits
  router.api2(MethodGet, "/eth/v1/beacon/pool/voluntary_exits") do (
    ) -> RestApiResponse:
    return RestApiResponse.jsonResponse(
      toSeq(node.validatorChangePool.voluntary_exits))

  # https://ethereum.github.io/beacon-APIs/#/Beacon/submitPoolVoluntaryExit
  router.api(MethodPost, "/eth/v1/beacon/pool/voluntary_exits") do (
    contentBody: Option[ContentBody]) -> RestApiResponse:
    let exit =
      block:
        if contentBody.isNone():
          return RestApiResponse.jsonError(Http400, EmptyRequestBodyError)
        let dres = decodeBody(SignedVoluntaryExit, contentBody.get())
        if dres.isErr():
          return RestApiResponse.jsonError(Http400,
                                           InvalidVoluntaryExitObjectError,
                                           $dres.error)
        dres.get()
    let res = await node.router.routeSignedVoluntaryExit(exit)
    if res.isErr():
      return RestApiResponse.jsonError(
        Http400, VoluntaryExitValidationError, $res.error)
    return RestApiResponse.jsonMsgResponse(VoluntaryExitValidationSuccess)

  router.api2(MethodGet, "/eth/v1/beacon/blob_sidecars/{block_id}") do (
      block_id: BlockIdent, indices: seq[uint64]) -> RestApiResponse:
    RestApiResponse.jsonError(Http410, DeprecatedRemovalFulu)

  # https://ethereum.github.io/beacon-APIs/#/Beacon/getBlobs
  router.api2(MethodGet, "/eth/v1/beacon/blobs/{block_id}") do (
      block_id: BlockIdent,
      versioned_hashes: seq[VersionedHash]) -> RestApiResponse:
    # https://github.com/ethereum/beacon-APIs/blob/v4.0.0/apis/beacon/blobs/blobs.yaml
    let
      blockIdent = block_id.valueOr:
        return RestApiResponse.jsonError(Http400, InvalidBlockIdValueError,
                                         $error)
      vhFilter = versioned_hashes.valueOr:
        return RestApiResponse.jsonError(Http400, InvalidVersionedHashError)
      bid = node.getBlockId(blockIdent).valueOr:
        return RestApiResponse.jsonError(Http404, BlockNotFoundError,
                                         $error)

      contentType = block:
        let res = preferredContentType(jsonMediaType,
                                       sszMediaType)
        if res.isErr():
          return RestApiResponse.jsonError(Http406, ContentNotAcceptableError)
        res.get()

    let consensusFork = node.dag.cfg.consensusForkAtEpoch(bid.slot.epoch)

    template collectDataColumns(T: type): auto =
      var data_columns: seq[ref T]
      for columnIndex in 0'u64 ..< NUMBER_OF_COLUMNS:
        let dataColumnSidecar = new T
        if node.dag.db.getDataColumnSidecar(
            bid.root, columnIndex, dataColumnSidecar[]):
          data_columns.add dataColumnSidecar
      data_columns

    let data =
      if consensusFork >= ConsensusFork.Gloas:
        recover_blobs_from_data_columns(
          collectDataColumns(gloas.DataColumnSidecar))
      else:
        recover_blobs_from_data_columns(
          collectDataColumns(fulu.DataColumnSidecar))

    let final_data =
      if vhFilter.len == 0:
        data
      else:
        var blobHashes: seq[VersionedHash]
        for blb in data:
          let blb_comm = blobToKzgCommitment(KzgBlob(bytes: blb)).valueOr:
            return RestApiResponse.jsonError(Http500, InvalidAcceptError)
          blobHashes.add kzg_commitment_to_versioned_hash(blb_comm)
        selectBlobs(data.asSeq, blobHashes, vhFilter)

    if contentType == sszMediaType:
      RestApiResponse.sszResponse(
        final_data, consensusFork, node.hasRestAllowedOrigin)
    elif contentType == jsonMediaType:
      RestApiResponse.jsonResponseFinalized(
        final_data,
        Opt.some(node.dag.is_optimistic(bid)), node.dag.isFinalized(bid))
    else:
      RestApiResponse.jsonError(Http500, InvalidAcceptError)

  # https://ethereum.github.io/beacon-APIs/?urls.primaryName=dev#/Beacon/publishExecutionPayloadBid
  router.api(MethodPost, "/eth/v1/beacon/execution_payload_bids") do (
    contentBody: Option[ContentBody]) -> RestApiResponse:

    let
      headerVersion = request.headers.getString("eth-consensus-version")
      consensusVersion = ConsensusFork.init(headerVersion)
    if consensusVersion.isNone():
      return RestApiResponse.jsonError(Http400,
                                       FailedToObtainConsensusForkError)

    if contentBody.isNone():
      return RestApiResponse.jsonError(Http400, EmptyRequestBodyError)

    if consensusVersion.get() < ConsensusFork.Gloas:
      return RestApiResponse.jsonError(Http400,
                                       SlotFromTheIncorrectForkError)

    let dres = decodeBodyJsonOrSsz(
      gloas.SignedExecutionPayloadBid, contentBody.get())
    if dres.isErr():
      return RestApiResponse.jsonError(dres.error())
    let res = await node.router.routeExecutionPayloadBid(dres.get())
    if res.isErr():
      return RestApiResponse.jsonError(Http400,
                                       ExecutionPayloadBidValidationError,
                                       $res.error)
    RestApiResponse.jsonMsgResponse(ExecutionPayloadBidValidationSuccess)

  # https://ethereum.github.io/beacon-APIs/?urls.primaryName=dev#/Beacon/publishExecutionPayloadEnvelope
  # https://github.com/ethereum/beacon-APIs/blob/e20dfabd6230a3e0de8a8964fee7a4f276e480d6/apis/beacon/execution_payload/envelope_post.yaml
  router.api(MethodPost, "/eth/v1/beacon/execution_payload_envelopes") do (
    contentBody: Option[ContentBody]) -> RestApiResponse:

    if contentBody.isNone():
      return RestApiResponse.jsonError(Http400, EmptyRequestBodyError)

    let
      headerVersion = request.headers.getString("eth-consensus-version")
      consensusVersion = node.consensusVersionOrPq(headerVersion)
    if consensusVersion.isNone():
      return RestApiResponse.jsonError(
        Http400, FailedToObtainConsensusForkError)
    elif consensusVersion.get() < ConsensusFork.Gloas:
      return RestApiResponse.jsonError(Http400, SlotFromTheIncorrectForkError)
    elif consensusVersion.get() == ConsensusFork.Pq:
      return await node.publishPqExecutionPayloadEnvelope(
        contentBody.get(), request.headers.getString("eth-blob-data-included"))

    let blobDataIncluded =
      try:
        parseBool(request.headers.getString("eth-blob-data-included"))
      except ValueError:
        return RestApiResponse.jsonError(Http400, FailedToObtainHeaderBoolError)
    let (signedEnvelope, blobs, kzgProofs) =
      if blobDataIncluded:
        let dres = decodeBodyJsonOrSsz(
          gloas.SignedExecutionPayloadEnvelopeContents, contentBody.get())
        if dres.isErr():
          return RestApiResponse.jsonError(dres.error())
        (
          dres.unsafeGet().signed_execution_payload_envelope,
          dres.unsafeGet().blobs, dres.unsafeGet().kzg_proofs,
        )
      else:
        let dres = decodeBodyJsonOrSsz(
          gloas.SignedExecutionPayloadEnvelope, contentBody.get())
        if dres.isErr():
          return RestApiResponse.jsonError(dres.error())
        (dres.unsafeGet(), default(deneb.Blobs), default(fulu.KzgProofs))

    if consensusVersion.get() != node.dag.cfg.consensusForkAtEpoch(
        signedEnvelope.message.slot.epoch()):
      return RestApiResponse.jsonError(Http400, SlotFromTheIncorrectForkError)

    let res = withConsensusFork(consensusVersion.get()):
      when consensusFork == ConsensusFork.Izar:
        debugIzarComment("")
        return RestApiResponse.jsonError(Http400, SlotFromTheIncorrectForkError)
      elif consensusFork == ConsensusFork.Heze:
        debugHezeComment("")
        return RestApiResponse.jsonError(Http400, SlotFromTheIncorrectForkError)
      elif consensusFork == ConsensusFork.Gloas:
        let
          blckId = BlockId(
            root: signedEnvelope.message.beacon_block_root,
            slot: signedEnvelope.message.slot)
          signedBlck = block:
            let trustedBlck = node.dag.getBlock(
                blckId, consensusFork.TrustedSignedBeaconBlock).valueOr:
              # Block is not found in DAG, so broadcasting the envelope only.
              if blckId.root in node.quarantine[].unviable:
                return RestApiResponse.jsonError(Http400, BlockInvalidError)
              let gres = await node.router.validateAndPublishEnvelope(signedEnvelope)
              return
                if gres.isOk():
                  # Envelope should have added to quarantine in gossip
                  # validation.
                  debugGloasComment("when blobDataIncluded, blobs and kzg_proofs are discarded as no storage for them")
                  RestApiResponse.jsonError(Http202, MissingBeaconBlockError)
                else:
                  RestApiResponse.jsonError(
                    Http400, ExecutionPayloadEnvelopeValidationError)
            trustedBlck.asSigned()
          kzgLen = signedBlck.message.body.signed_execution_payload_bid
            .message.blob_kzg_commitments.len()
          sidecarsOpt =
            if blobDataIncluded:
              if blobs.len != kzgLen:
                return RestApiResponse.jsonError(
                  Http400, InvalidBlockObjectError)
              if kzgProofs.len != blobs.len * fulu.CELLS_PER_EXT_BLOB:
                return RestApiResponse.jsonError(
                  Http400, InvalidBlockObjectError)
              Opt.some(signedBlck.assemble_data_column_sidecars(
                blobs.mapIt(kzg.KzgBlob(bytes: it)),
                kzgProofs.mapIt(kzg.KzgProof(it)),
                supernodeMap))
            else:
              if kzgLen == 0:
                Opt.some(default(gloas.DataColumnSidecars))
              elif node.producedPayloadContents.isSome and
                   node.producedPayloadContents.get.signed_execution_payload_envelope
                     .message.beacon_block_root == signedBlck.root:
                let cached = node.producedPayloadContents.get
                Opt.some(signedBlck.assemble_data_column_sidecars(
                  cached.blobs.mapIt(kzg.KzgBlob(bytes: it)),
                  cached.kzg_proofs.mapIt(kzg.KzgProof(it)),
                  supernodeMap))
              else:
                node.gloasColumnQuarantine[].popSidecars(
                  signedBlck.root, allColumns = true)

        if sidecarsOpt.isNone():
          return RestApiResponse.jsonError(
            Http400, MissingBlobsAndKzgProofsError)
        await node.router.routeExecutionPayloadEnvelope(
          signedBlck, signedEnvelope, sidecarsOpt)
      else:
        return RestApiResponse.jsonError(Http400, SlotFromTheIncorrectForkError)

    if res.isErr():
      return RestApiResponse.jsonError(Http400,
                                       ExecutionPayloadEnvelopeValidationError,
                                       $res.error)
    RestApiResponse.jsonMsgResponse(ExecutionPayloadEnvelopeValidationSuccess)

  # https://github.com/ethereum/beacon-APIs/blob/v5.0.0-alpha.2/apis/beacon/execution_payload/envelope_get.yaml
  router.api2(MethodGet, "/eth/v1/beacon/execution_payload_envelopes/{block_id}") do (
      block_id: BlockIdent) -> RestApiResponse:
    let
      blockIdent = block_id.valueOr:
        return RestApiResponse.jsonError(Http400, InvalidBlockIdValueError,
                                         $error)
      bid = node.getBlockId(blockIdent).valueOr:
        return RestApiResponse.jsonError(Http404, EnvelopeNotFoundError)
      contentType = block:
        let res = preferredContentType(jsonMediaType, sszMediaType)
        if res.isErr():
          return RestApiResponse.jsonError(Http406, ContentNotAcceptableError)
        res.get()

    if consensusFork == ConsensusFork.Pq:
      # PQ envelopes carry an XMSS signature and are stored apart
      let envelope =
          node.dag.db.getPqExecutionPayloadEnvelope(bid.root).valueOr:
        return RestApiResponse.jsonError(Http404, EnvelopeNotFoundError)
      return
        if contentType == sszMediaType:
          RestApiResponse.sszResponse(
            envelope.asSigned(), consensusFork, node.hasRestAllowedOrigin)
        elif contentType == jsonMediaType:
          RestApiResponse.jsonResponseFinalized(
            envelope.asSigned(),
            Opt.some(node.dag.is_optimistic(bid)),
            node.dag.isFinalized(bid))
        else:
          RestApiResponse.jsonError(Http500, InvalidAcceptError)

    if contentType == sszMediaType:
      let envelope = node.dag.db.getExecutionPayloadEnvelope(bid.root).valueOr:
        return RestApiResponse.jsonError(Http404, EnvelopeNotFoundError)
      RestApiResponse.sszResponse(
        envelope.asSigned(), consensusFork, node.hasRestAllowedOrigin)
    elif contentType == jsonMediaType:
      let envelope = node.dag.db.getExecutionPayloadEnvelope(bid.root).valueOr:
        return RestApiResponse.jsonError(Http404, EnvelopeNotFoundError)
      RestApiResponse.jsonResponseFinalizedWVersion(
        envelope.asSigned(),
        Opt.some(node.dag.is_optimistic(bid)),
        node.dag.isFinalized(bid),
        consensusFork, node.hasRestAllowedOrigin)
    else:
      RestApiResponse.jsonError(Http500, InvalidAcceptError)

  # https://github.com/ethereum/beacon-APIs/blob/e20dfabd6/apis/beacon/pool/payload_attestations.yaml
  router.api2(MethodGet, "/eth/v1/beacon/pool/payload_attestations") do (
    slot: Option[Slot]) -> RestApiResponse:
    let
      contentType = preferredContentType(jsonMediaType, sszMediaType).valueOr:
        return RestApiResponse.jsonError(Http406, ContentNotAcceptableError)
      vslot =
        if slot.isSome():
          let rslot = slot.get().valueOr:
            return RestApiResponse.jsonError(Http400, InvalidSlotValueError,
                                             $error)
          Opt.some(rslot)
        else:
          Opt.none(Slot)
      consensusFork =
        if vslot.isNone():
          node.dag.cfg.consensusForkAtEpoch(node.currentSlot().epoch)
        else:
          node.dag.cfg.consensusForkAtEpoch(vslot.get().epoch)
      attestations =
        toSeq(node.payloadAttestationPool[].getPayloadAttestations(vslot))
    if contentType == sszMediaType:
      RestApiResponse.sszResponse(
        attestations, consensusFork, node.hasRestAllowedOrigin)
    elif contentType == jsonMediaType:
      RestApiResponse.jsonResponseWVersion(
        attestations, consensusFork, node.hasRestAllowedOrigin)
    else:
      RestApiResponse.jsonError(Http500, InvalidAcceptError)

  router.api2(MethodPost, "/eth/v1/beacon/pool/payload_attestations") do (
    contentBody: Option[ContentBody]) -> RestApiResponse:
    let
      headerVersion = request.headers.getString("eth-consensus-version")
      consensusVersion = node.consensusVersionOrPq(headerVersion)
    if consensusVersion.isNone():
      return RestApiResponse.jsonError(Http400,
                                       FailedToObtainConsensusForkError)
    if consensusVersion.get() < ConsensusFork.Gloas:
      return RestApiResponse.jsonError(Http400, UnsupportedForkError,
                                       $UnsupportedForkError)
    if contentBody.isNone():
      return RestApiResponse.jsonError(Http400, EmptyRequestBodyError)

    let pendingMessages =
      if consensusVersion.get() == ConsensusFork.Pq:
        let messages = decodeBodyJsonOrSsz(
            seq[PqPayloadAttestationMessage], contentBody.get()).valueOr:
          return RestApiResponse.jsonError(error)
        messages.mapIt(node.router.routePqPayloadAttestationMessage(it))
      else:
        let messages = decodeBodyJsonOrSsz(
            seq[PayloadAttestationMessage], contentBody.get()).valueOr:
          return RestApiResponse.jsonError(error)
        messages.mapIt(node.router.routePayloadAttestationMessage(it))

    let failures =
      block:
        var res: seq[RestIndexedErrorMessageItem]
        await allFutures(pendingMessages)
        for index, future in pendingMessages:
          if future.completed():
            let fres = future.value()
            if fres.isErr():
              res.add(RestIndexedErrorMessageItem(index: index,
                                                  message: $fres.error))
          elif future.failed() or future.cancelled():
            let exc = future.error()
            res.add(RestIndexedErrorMessageItem(index: index,
                                                message: $exc.msg))
        res

    if len(failures) > 0:
      RestApiResponse.jsonErrorList(Http400, PayloadAttestationValidationError,
                                    failures)
    else:
      RestApiResponse.jsonMsgResponse(PayloadAttestationValidationSuccess)

  # https://ethereum.github.io/beacon-APIs/?urls.primaryName=v3.1.0#/Beacon/getPendingDeposits
  router.metricsApi2(
    MethodGet, "/eth/v1/beacon/states/{state_id}/pending_deposits",
    {RestServerMetricsType.Status, Response}) do (
    state_id: StateIdent) -> RestApiResponse:
    let
      sid = state_id.valueOr:
        return RestApiResponse.jsonError(Http400, InvalidStateIdValueError,
                                         $error)
      bslot = node.getBlockSlotId(sid).valueOr:
        return RestApiResponse.jsonError(Http404, StateNotFoundError,
                                         $error)

    node.withStateForBlockSlotId(bslot):
      return withState(state):
        when consensusFork >= ConsensusFork.Electra:
          RestApiResponse.jsonResponseFinalizedWVersion(
            forkyState.data.pending_deposits,
            node.getStateOptimistic(state),
            node.dag.isFinalized(bslot.bid),
            consensusFork, node.hasRestAllowedOrigin)
        else:
          RestApiResponse.jsonError(Http400, SlotFromTheIncorrectForkError,
                                    $error)

    RestApiResponse.jsonError(Http404, StateNotFoundError)

  # https://ethereum.github.io/beacon-APIs/?urls.primaryName=v3.1.0#/Beacon/getPendingPartialWithdrawals
  router.metricsApi2(
    MethodGet, "/eth/v1/beacon/states/{state_id}/pending_partial_withdrawals",
    {RestServerMetricsType.Status, Response}) do (
    state_id: StateIdent) -> RestApiResponse:
    let
      sid = state_id.valueOr:
        return RestApiResponse.jsonError(Http400, InvalidStateIdValueError,
                                         $error)
      bslot = node.getBlockSlotId(sid).valueOr:
        return RestApiResponse.jsonError(Http404, StateNotFoundError,
                                          $error)

    node.withStateForBlockSlotId(bslot):
      return withState(state):
        when consensusFork >= ConsensusFork.Electra:
          RestApiResponse.jsonResponseFinalizedWVersion(
            forkyState.data.pending_partial_withdrawals,
            node.getStateOptimistic(state),
            node.dag.isFinalized(bslot.bid),
            consensusFork, node.hasRestAllowedOrigin)
        else:
          RestApiResponse.jsonError(Http400, SlotFromTheIncorrectForkError,
                                    $error)

    RestApiResponse.jsonError(Http404, StateNotFoundError)

  # https://ethereum.github.io/beacon-APIs/?urls.primaryName=v3.1.0#/Beacon/getPendingConsolidations
  router.metricsApi2(
    MethodGet, "/eth/v1/beacon/states/{state_id}/pending_consolidations",
    {RestServerMetricsType.Status, Response}) do (
    state_id: StateIdent) -> RestApiResponse:
    let
      sid = state_id.valueOr:
        return RestApiResponse.jsonError(Http400, InvalidStateIdValueError,
                                         $error)
      bslot = node.getBlockSlotId(sid).valueOr:
        return RestApiResponse.jsonError(Http404, StateNotFoundError,
                                          $error)

    node.withStateForBlockSlotId(bslot):
      return withState(state):
        when consensusFork >= ConsensusFork.Electra:
          RestApiResponse.jsonResponseFinalizedWVersion(
            forkyState.data.pending_consolidations,
            node.getStateOptimistic(state),
            node.dag.isFinalized(bslot.bid),
            consensusFork, node.hasRestAllowedOrigin)
        else:
          RestApiResponse.jsonError(Http400, SlotFromTheIncorrectForkError,
                                    $error)

    RestApiResponse.jsonError(Http404, StateNotFoundError)

  # https://github.com/ethereum/beacon-APIs/blob/v5.0.0-beta.0/apis/beacon/proposer_preferences.yaml
  router.api2(MethodGet, "/eth/v1/beacon/proposer_preferences") do (
    slot: Option[Slot], dependent_root: Option[Eth2Digest]) -> RestApiResponse:
    let
      qslot =
        if slot.isSome():
          let rslot = slot.get()
          if rslot.isErr():
            return RestApiResponse.jsonError(Http400, InvalidSlotValueError,
                                             $rslot.error)
          Opt.some(rslot.get())
        else:
          Opt.none(Slot)
      qroot =
        if dependent_root.isSome():
          let rroot = dependent_root.get()
          if rroot.isErr():
            return RestApiResponse.jsonError(
              Http400, InvalidDependentRootValueError, $rroot.error)
          Opt.some(rroot.get())
        else:
          Opt.none(Eth2Digest)
      contentType =
        block:
          let res = preferredContentType(jsonMediaType, sszMediaType)
          if res.isErr():
            return RestApiResponse.jsonError(
              Http406, ContentNotAcceptableError)
          res.get()
      wallSlot = node.currentSlot()

    var res: seq[SignedProposerPreferences]
    for bucket in node.processor[].seenProposerPreferences:
      for slotTable in bucket:
        for root, preferences in slotTable:
          if preferences.message.proposal_slot < wallSlot:
            continue
          if qslot.isSome() and
              preferences.message.proposal_slot != qslot.get():
            continue
          if qroot.isSome() and root != qroot.get():
            continue
          res.add(preferences)

    let version =
      if len(res) > 0:
        node.dag.cfg.consensusForkAtEpoch(res[0].message.proposal_slot.epoch())
      else:
        max(ConsensusFork.Gloas,
            node.dag.cfg.consensusForkAtEpoch(wallSlot.epoch()))

    if contentType == sszMediaType:
      RestApiResponse.sszResponse(res, version, node.hasRestAllowedOrigin)
    elif contentType == jsonMediaType:
      RestApiResponse.jsonResponseWVersion(
        res, version, node.hasRestAllowedOrigin)
    else:
      RestApiResponse.jsonError(Http500, InvalidAcceptError)

  # https://github.com/ethereum/beacon-APIs/blob/v5.0.0-beta.0/apis/beacon/states/proposer_lookahead.yaml
  router.metricsApi2(
    MethodGet, "/eth/v1/beacon/states/{state_id}/proposer_lookahead",
    {RestServerMetricsType.Status, Response}) do (
    state_id: StateIdent) -> RestApiResponse:
    let
      sid = state_id.valueOr:
        return RestApiResponse.jsonError(Http400, InvalidStateIdValueError,
                                         $error)
      bslot = node.getBlockSlotId(sid).valueOr:
        return RestApiResponse.jsonError(Http404, StateNotFoundError,
                                         $error)
      contentType =
        block:
          let res = preferredContentType(jsonMediaType, sszMediaType)
          if res.isErr():
            return RestApiResponse.jsonError(
              Http406, ContentNotAcceptableError)
          res.get()

    node.withStateForBlockSlotId(bslot):
      withState(state):
        when consensusFork >= ConsensusFork.Fulu:
          if contentType == sszMediaType:
            return RestApiResponse.sszResponse(
              forkyState.data.proposer_lookahead, consensusFork,
              node.hasRestAllowedOrigin)
          elif contentType == jsonMediaType:
            return RestApiResponse.jsonResponseFinalizedWVersion(
              forkyState.data.proposer_lookahead,
              node.getStateOptimistic(state),
              node.dag.isFinalized(bslot.bid),
              consensusFork, node.hasRestAllowedOrigin)
          else:
            return RestApiResponse.jsonError(Http500, InvalidAcceptError)
        else:
          return RestApiResponse.jsonError(
            Http400, SlotFromTheIncorrectForkError)

    RestApiResponse.jsonError(Http404, StateNotFoundError)

  # https://github.com/ethereum/beacon-APIs/blob/v5.0.0-beta.0/apis/beacon/states/builder_pending_payments.yaml
  router.metricsApi2(
    MethodGet, "/eth/v1/beacon/states/{state_id}/builder_pending_payments",
    {RestServerMetricsType.Status, Response}) do (
    state_id: StateIdent) -> RestApiResponse:
    let
      sid = state_id.valueOr:
        return RestApiResponse.jsonError(Http400, InvalidStateIdValueError,
                                         $error)
      bslot = node.getBlockSlotId(sid).valueOr:
        return RestApiResponse.jsonError(Http404, StateNotFoundError,
                                         $error)
      contentType =
        block:
          let res = preferredContentType(jsonMediaType, sszMediaType)
          if res.isErr():
            return RestApiResponse.jsonError(
              Http406, ContentNotAcceptableError)
          res.get()

    node.withStateForBlockSlotId(bslot):
      withState(state):
        when consensusFork >= ConsensusFork.Gloas:
          if contentType == sszMediaType:
            return RestApiResponse.sszResponse(
              forkyState.data.builder_pending_payments, consensusFork,
              node.hasRestAllowedOrigin)
          elif contentType == jsonMediaType:
            return RestApiResponse.jsonResponseFinalizedWVersion(
              forkyState.data.builder_pending_payments,
              node.getStateOptimistic(state),
              node.dag.isFinalized(bslot.bid),
              consensusFork, node.hasRestAllowedOrigin)
          else:
            return RestApiResponse.jsonError(Http500, InvalidAcceptError)
        else:
          return RestApiResponse.jsonError(
            Http400, SlotFromTheIncorrectForkError)

    RestApiResponse.jsonError(Http404, StateNotFoundError)

  # https://github.com/ethereum/beacon-APIs/blob/v5.0.0-beta.0/apis/beacon/states/builder_pending_withdrawals.yaml
  router.metricsApi2(
    MethodGet, "/eth/v1/beacon/states/{state_id}/builder_pending_withdrawals",
    {RestServerMetricsType.Status, Response}) do (
    state_id: StateIdent) -> RestApiResponse:
    let
      sid = state_id.valueOr:
        return RestApiResponse.jsonError(Http400, InvalidStateIdValueError,
                                         $error)
      bslot = node.getBlockSlotId(sid).valueOr:
        return RestApiResponse.jsonError(Http404, StateNotFoundError,
                                         $error)
      contentType =
        block:
          let res = preferredContentType(jsonMediaType, sszMediaType)
          if res.isErr():
            return RestApiResponse.jsonError(
              Http406, ContentNotAcceptableError)
          res.get()

    node.withStateForBlockSlotId(bslot):
      withState(state):
        when consensusFork >= ConsensusFork.Gloas:
          if contentType == sszMediaType:
            return RestApiResponse.sszResponse(
              forkyState.data.builder_pending_withdrawals, consensusFork,
              node.hasRestAllowedOrigin)
          elif contentType == jsonMediaType:
            return RestApiResponse.jsonResponseFinalizedWVersion(
              forkyState.data.builder_pending_withdrawals,
              node.getStateOptimistic(state),
              node.dag.isFinalized(bslot.bid),
              consensusFork, node.hasRestAllowedOrigin)
          else:
            return RestApiResponse.jsonError(Http500, InvalidAcceptError)
        else:
          return RestApiResponse.jsonError(
            Http400, SlotFromTheIncorrectForkError)

    RestApiResponse.jsonError(Http404, StateNotFoundError)

  # https://github.com/ethereum/beacon-APIs/blob/v5.0.0-beta.0/apis/beacon/states/builders.yaml
  router.metricsApi2(
    MethodPost, "/eth/v1/beacon/states/{state_id}/builders",
    {RestServerMetricsType.Status, Response}) do (
    state_id: StateIdent, contentBody: Option[ContentBody]) -> RestApiResponse:
    let
      (builderIds, builderFilter) =
        block:
          if contentBody.isNone():
            # The body is optional: no body means all builders, all statuses
            (newSeq[ValidatorIdent](), AllBuilderFilterKinds)
          else:
            let request =
              decodeBody(RestBuilderRequest, contentBody.get()).valueOr:
                return RestApiResponse.jsonError(
                  Http400, InvalidRequestBodyError, $error)
            let
              ids = request.ids.valueOr: @[]
              filter =
                if request.statuses.isNone() or
                    len(request.statuses.get()) == 0:
                  AllBuilderFilterKinds
                else:
                  request.statuses.get()
            (ids, filter)
      sid = state_id.valueOr:
        return RestApiResponse.jsonError(Http400, InvalidStateIdValueError,
                                         $error)
      bslot = node.getBlockSlotId(sid).valueOr:
        return RestApiResponse.jsonError(Http404, StateNotFoundError,
                                         $error)

    node.withStateForBlockSlotId(bslot):
      withState(state):
        # TODO PQ: builders endpoint for `PqBuilder`
        when consensusFork >= ConsensusFork.Gloas and
            consensusFork != ConsensusFork.Pq:
          template builders: untyped = forkyState.data.builders

          let indices = getBuilderIndices(builderIds, builders).valueOr:
            return RestApiResponse.jsonError(error)

          template builderStatus(bidx: BuilderIndex): BuilderFilterKind =
            if builders.item(bidx).withdrawable_epoch != FAR_FUTURE_EPOCH:
              BuilderFilterKind.Exited
            elif is_active_builder(forkyState.data, bidx):
              BuilderFilterKind.Active
            else:
              BuilderFilterKind.Pending

          var res: seq[RestBuilder]

          template addBuilder(bidx: BuilderIndex) =
            let status = builderStatus(bidx)
            if status in builderFilter:
              res.add(RestBuilder(
                index: bidx,
                status: $status,
                builder: builders.item(bidx)))

          if len(builderIds) == 0:
            for index in 0 ..< builders.lenu64:
              addBuilder(BuilderIndex(index))
          else:
            for index in indices:
              addBuilder(index)

          return RestApiResponse.jsonResponseFinalized(
            res,
            node.getStateOptimistic(state),
            node.dag.isFinalized(bslot.bid))
        else:
          return RestApiResponse.jsonError(
            Http400, SlotFromTheIncorrectForkError)

    RestApiResponse.jsonError(Http404, StateNotFoundError)
