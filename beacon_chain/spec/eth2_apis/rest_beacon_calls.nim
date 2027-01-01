# beacon_chain
# Copyright (c) 2018-2027 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

import
  chronos, presto/client,
  ../[forks, eth2_ssz_serialization],
  ./[rest_types, rest_common, eth2_rest_serialization]

export chronos, client, rest_types, eth2_rest_serialization

type
  ForkySignedBlockContents =
    phase0.SignedBeaconBlock |
    altair.SignedBeaconBlock |
    bellatrix.SignedBeaconBlock |
    capella.SignedBeaconBlock |
    DenebSignedBlockContents |
    ElectraSignedBlockContents |
    FuluSignedBlockContents |
    gloas.SignedBeaconBlock |
    heze.SignedBeaconBlock | izar.SignedBeaconBlock

proc getGenesis*(): RestResponse[GetGenesisResponse] {.
     rest, endpoint: "/eth/v1/beacon/genesis",
     meth: MethodGet.}
  ## https://ethereum.github.io/beacon-APIs/#/Beacon/getGenesis

proc getGenesisPlain*(): RestPlainResponse {.
     rest, endpoint: "/eth/v1/beacon/genesis",
     meth: MethodGet.}
  ## https://ethereum.github.io/beacon-APIs/#/Beacon/getGenesis

proc getStateRoot*(state_id: StateIdent): RestResponse[GetStateRootResponse] {.
     rest, endpoint: "/eth/v1/beacon/states/{state_id}/root",
     meth: MethodGet.}
  ## https://ethereum.github.io/beacon-APIs/#/Beacon/getStateRoot

proc getStateForkPlain*(state_id: StateIdent): RestPlainResponse {.
     rest, endpoint: "/eth/v1/beacon/states/{state_id}/fork",
     meth: MethodGet.}
  ## https://ethereum.github.io/beacon-APIs/#/Beacon/getStateFork

proc getStateFinalityCheckpoints*(state_id: StateIdent
          ): RestResponse[GetStateFinalityCheckpointsResponse] {.
     rest, endpoint: "/eth/v1/beacon/states/{state_id}/finality_checkpoints",
     meth: MethodGet.}
  ## https://ethereum.github.io/beacon-APIs/#/Beacon/getStateFinalityCheckpoints

proc getStateValidatorsPlain*(
       state_id: StateIdent,
       id: seq[ValidatorIdent]
     ): RestPlainResponse {.
     rest, endpoint: "/eth/v1/beacon/states/{state_id}/validators",
     meth: MethodGet.}
  ## https://ethereum.github.io/beacon-APIs/#/Beacon/getStateValidators

proc postStateValidatorsPlain*(
    state_id: StateIdent,
    body: RestValidatorRequest
): RestPlainResponse {.
    rest, endpoint: "/eth/v1/beacon/states/{state_id}/validators",
    meth: MethodPost.}
  ## https://ethereum.github.io/beacon-APIs/#/Beacon/postStateValidators

proc getStateValidatorPlain*(state_id: StateIdent,
                        validator_id: ValidatorIdent
                       ): RestPlainResponse {.
     rest,
     endpoint: "/eth/v1/beacon/states/{state_id}/validators/{validator_id}",
     meth: MethodGet.}
  ## https://ethereum.github.io/beacon-APIs/#/Beacon/getStateValidator

proc getStateValidatorBalances*(state_id: StateIdent
                        ): RestResponse[GetStateValidatorBalancesResponse] {.
     rest, endpoint: "/eth/v1/beacon/states/{state_id}/validator_balances",
     meth: MethodGet.}
  ## https://ethereum.github.io/beacon-APIs/#/Beacon/getStateValidators

proc getStateRandao*(state_id: StateIdent
             ): RestResponse[GetStateRandaoResponse] {.
     rest, endpoint: "/eth/v1/beacon/states/{state_id}/randao",
     meth: MethodGet.}
  ## https://ethereum.github.io/beacon-APIs/#/Beacon/getStateRandao

proc getEpochCommittees*(state_id: StateIdent, epoch: Option[Epoch],
                        ): RestResponse[GetEpochCommitteesResponse] {.
     rest, endpoint: "/eth/v1/beacon/states/{state_id}/committees",
     meth: MethodGet.}
  ## https://ethereum.github.io/beacon-APIs/#/Beacon/getEpochCommittees

proc getEpochSyncCommittees*(state_id: StateIdent, epoch: Option[Epoch],
                        ): RestResponse[GetEpochSyncCommitteesResponse] {.
     rest, endpoint: "/eth/v1/beacon/states/{state_id}/sync_committees",
     meth: MethodGet.}
  ## https://ethereum.github.io/beacon-APIs/#/Beacon/getEpochSyncCommittees

proc getBlockHeaders*(slot: Option[Slot], parent_root: Option[Eth2Digest]
                        ): RestResponse[GetBlockHeadersResponse] {.
     rest, endpoint: "/eth/v1/beacon/headers",
     meth: MethodGet.}
  ## https://ethereum.github.io/beacon-APIs/#/Beacon/getBlockHeaders

proc getBlockHeaderPlain*(block_id: BlockIdent): RestPlainResponse {.
     rest, endpoint: "/eth/v1/beacon/headers/{block_id}",
     meth: MethodGet.}
  ## https://ethereum.github.io/beacon-APIs/#/Beacon/getBlockHeader

proc getBlockHeader*(
    client: RestClientRef,
    block_id: BlockIdent
): Future[Opt[GetBlockHeaderResponse]] {.
   async: (raises: [CancelledError, RestError, RestResponseError]).} =
  ## https://ethereum.github.io/beacon-APIs/#/Beacon/getBlockHeader
  let resp = await client.getBlockHeaderPlain(block_id)
  return
    case resp.status
    of 200:
      let response = decodeBytes(GetBlockHeaderResponse, resp.data,
                                 resp.contentType).valueOr:
        raise newException(RestError, $error)
      Opt.some(response)
    of 404:
      Opt.none(GetBlockHeaderResponse)
    of 400, 500:
      let error = decodeBytes(RestErrorMessage, resp.data,
                              resp.contentType).valueOr:
        let msg = "Incorrect response error format (" & $resp.status &
                  ") [" & $error & "]"
        raise (ref RestResponseError)(msg: msg, status: resp.status)
      let msg = "Error response (" & $resp.status & ") [" & error.message & "]"
      raise (ref RestResponseError)(
        msg: msg, status: error.code, message: error.message)
    else:
      raiseRestResponseError(resp)

proc publishBlockV2(
    broadcast_validation: Option[BroadcastValidationType],
    body: phase0.SignedBeaconBlock
): RestPlainResponse {.rest, endpoint: "/eth/v2/beacon/blocks",
   meth: MethodPost.}
  ## https://ethereum.github.io/beacon-APIs/#/Beacon/publishBlockV2

proc publishBlockV2(
    broadcast_validation: Option[BroadcastValidationType],
    body: altair.SignedBeaconBlock
): RestPlainResponse {.rest, endpoint: "/eth/v2/beacon/blocks",
   meth: MethodPost.}
  ## https://ethereum.github.io/beacon-APIs/#/Beacon/publishBlockV2

proc publishBlockV2(
    broadcast_validation: Option[BroadcastValidationType],
    body: bellatrix.SignedBeaconBlock
): RestPlainResponse {.rest, endpoint: "/eth/v2/beacon/blocks",
   meth: MethodPost.}
  ## https://ethereum.github.io/beacon-APIs/#/Beacon/publishBlockV2

proc publishBlockV2(
    broadcast_validation: Option[BroadcastValidationType],
    body: capella.SignedBeaconBlock
): RestPlainResponse {.rest, endpoint: "/eth/v2/beacon/blocks",
   meth: MethodPost.}
  ## https://ethereum.github.io/beacon-APIs/#/Beacon/publishBlockV2

proc publishBlockV2(
    broadcast_validation: Option[BroadcastValidationType],
    body: DenebSignedBlockContents
): RestPlainResponse {.rest, endpoint: "/eth/v2/beacon/blocks",
   meth: MethodPost.}
  ## https://ethereum.github.io/beacon-APIs/#/Beacon/publishBlockV2

proc publishBlockV2(
    broadcast_validation: Option[BroadcastValidationType],
    body: ElectraSignedBlockContents
): RestPlainResponse {.rest, endpoint: "/eth/v2/beacon/blocks",
   meth: MethodPost.}
  ## https://ethereum.github.io/beacon-APIs/#/Beacon/publishBlockV2

proc publishBlockV2(
    broadcast_validation: Option[BroadcastValidationType],
    body: FuluSignedBlockContents
): RestPlainResponse {.rest, endpoint: "/eth/v2/beacon/blocks",
   meth: MethodPost.}
  ## https://ethereum.github.io/beacon-APIs/#/Beacon/publishBlockV2

proc publishBlockV2(
    broadcast_validation: Option[BroadcastValidationType],
    body: gloas.SignedBeaconBlock
): RestPlainResponse {.rest, endpoint: "/eth/v2/beacon/blocks",
   meth: MethodPost.}
  ## https://ethereum.github.io/beacon-APIs/#/Beacon/publishBlockV2

proc publishBlockV2(
    broadcast_validation: Option[BroadcastValidationType],
    body: heze.SignedBeaconBlock
): RestPlainResponse {.rest, endpoint: "/eth/v2/beacon/blocks",
   meth: MethodPost.}
  ## https://ethereum.github.io/beacon-APIs/#/Beacon/publishBlockV2

proc publishBlockV2(
    broadcast_validation: Option[BroadcastValidationType],
    body: izar.SignedBeaconBlock
): RestPlainResponse {.rest, endpoint: "/eth/v2/beacon/blocks",
   meth: MethodPost.}
  ## A PQ block is published without a contents wrapper, like a Gloas one

proc publishBlockV2*(
    client: RestClientRef,
    broadcast_validation: Option[BroadcastValidationType],
    blck: ForkySignedBlockContents,
    builderUrl = Opt.none(string)
): Future[RestPlainResponse] {.
   async: (raises: [CancelledError, RestEncodingError, RestDnsResolveError,
                    RestCommunicationError], raw: true).} =
  let consensus =
    when blck is DenebSignedBlockContents:
      ConsensusFork.Deneb.toString()
    elif blck is ElectraSignedBlockContents:
      ConsensusFork.Electra.toString()
    elif blck is FuluSignedBlockContents:
      ConsensusFork.Fulu.toString()
    else:
      typeof(blck).kind.toString()

  var headers = @[("eth-consensus-version", consensus)]
  if builderUrl.isSome:
    headers.add(("eth-builder-url", builderUrl.get()))
  client.publishBlockV2(
    broadcast_validation,
    blck,
    extraHeaders = headers)

proc publishSszBlockV2*(
    client: RestClientRef,
    broadcast_validation: Option[BroadcastValidationType],
    blck: ForkySignedBlockContents
): Future[RestPlainResponse] {.
   async: (raises: [CancelledError, RestEncodingError, RestDnsResolveError,
                    RestCommunicationError], raw: true).} =
  let consensus =
    when blck is DenebSignedBlockContents:
      ConsensusFork.Deneb.toString()
    elif blck is ElectraSignedBlockContents:
      ConsensusFork.Electra.toString()
    elif blck is FuluSignedBlockContents:
      ConsensusFork.Fulu.toString()
    else:
      typeof(blck).kind.toString()
  client.publishBlockV2(
    broadcast_validation,
    blck,
    restContentType = $OctetStreamMediaType,
    extraHeaders = @[("eth-consensus-version", consensus)])

proc publishBlindedBlockV2*(
    broadcast_validation: Option[BroadcastValidationType],
    body: electra_mev.SignedBlindedBeaconBlock
): RestPlainResponse {.rest, endpoint: "/eth/v2/beacon/blinded_blocks",
   meth: MethodPost.}
  ## https://ethereum.github.io/beacon-APIs/#/Beacon/publishBlindedBlock

proc publishBlindedBlockV2*(
    broadcast_validation: Option[BroadcastValidationType],
    body: fulu_mev.SignedBlindedBeaconBlock
): RestPlainResponse {.rest, endpoint: "/eth/v2/beacon/blinded_blocks",
   meth: MethodPost.}
  ## https://ethereum.github.io/beacon-APIs/#/Beacon/publishBlindedBlock

proc publishJsonBlindedBlockV2*(
    client: RestClientRef,
    broadcast_validation: Option[BroadcastValidationType],
    blck: ForkySignedBlindedBeaconBlock
): Future[RestPlainResponse] {.
   async: (raises: [CancelledError, RestEncodingError, RestDnsResolveError,
                    RestCommunicationError], raw: true).} =
  let consensus = typeof(blck).kind.toString()
  client.publishBlindedBlockV2(
    broadcast_validation,
    blck,
    extraHeaders = @[("eth-consensus-version", consensus)])

proc publishSszBlindedBlockV2*(
    client: RestClientRef,
    broadcast_validation: Option[BroadcastValidationType],
    blck: ForkySignedBlindedBeaconBlock
): Future[RestPlainResponse] {.
   async: (raises: [CancelledError, RestEncodingError, RestDnsResolveError,
                    RestCommunicationError], raw: true).} =
  let consensus = typeof(blck).kind.toString()
  client.publishBlindedBlockV2(
    broadcast_validation,
    blck,
    restContentType = $OctetStreamMediaType,
    extraHeaders = @[("eth-consensus-version", consensus)])

proc getBlockV2Plain*(block_id: BlockIdent): RestPlainResponse {.
     rest, endpoint: "/eth/v2/beacon/blocks/{block_id}",
     accept: preferSSZ,
     meth: MethodGet.}
  ## https://ethereum.github.io/beacon-APIs/#/Beacon/getBlockV2

proc getBlockV2*(client: RestClientRef, block_id: BlockIdent,
                 cfg: RuntimeConfig,
                 restAccept = ""): Future[Option[ref ForkedSignedBeaconBlock]] {.
     async.} =
  # Return the asked-for block, or None in case 404 is returned from the server.
  # Raises on other errors
  let resp =
    if len(restAccept) > 0:
      await client.getBlockV2Plain(block_id, restAcceptType = restAccept)
    else:
      await client.getBlockV2Plain(block_id)

  return
    case resp.status
    of 200:
      if resp.contentType.isNone() or
         isWildCard(resp.contentType.get().mediaType):
        raise newException(RestError, "Missing or incorrect Content-Type")
      else:
        let mediaType = resp.contentType.get().mediaType
        if mediaType == ApplicationJsonMediaType:
          let blck = decodeBytes(GetBlockV2Response, resp.data,
                                 resp.contentType).valueOr:
            raise newException(RestError, $error)
          some(newClone(blck))
        elif mediaType == OctetStreamMediaType:
          try:
            some newClone(readSszForkedSignedBeaconBlock(cfg, resp.data))
          except CatchableError as exc:
            raise newException(RestError, exc.msg)
        else:
          raise newException(RestError, "Unsupported Content-Type")
    of 404:
      none(ref ForkedSignedBeaconBlock)
    of 400, 500:
      let error = decodeBytes(RestErrorMessage, resp.data,
                              resp.contentType).valueOr:
        let msg = "Incorrect response error format (" & $resp.status &
                  ") [" & $error & "]"
        raise (ref RestResponseError)(msg: msg, status: resp.status)
      let msg = "Error response (" & $resp.status & ") [" & error.message & "]"
      raise (ref RestResponseError)(
        msg: msg, status: error.code, message: error.message)
    else:
      raiseRestResponseError(resp)

proc getBlockRootPlain*(block_id: BlockIdent): RestPlainResponse {.
     rest, endpoint: "/eth/v1/beacon/blocks/{block_id}/root",
     meth: MethodGet.}
  ## https://ethereum.github.io/beacon-APIs/#/Beacon/getBlockRoot

proc getBlockAttestationsV2Plain*(block_id: BlockIdent
                        ): RestPlainResponse {.
     rest, endpoint: "/eth/v2/beacon/blocks/{block_id}/attestations",
     meth: MethodGet.}
  ## https://ethereum.github.io/beacon-APIs/?urls.primaryName=dev#/Beacon/getBlockAttestationsV2

proc getPoolAttestationsV2Plain*(
    slot: Option[Slot],
    committee_index: Option[CommitteeIndex]
              ): RestPlainResponse {.
     rest, endpoint: "/eth/v2/beacon/pool/attestations",
     meth: MethodGet.}
  ## https://ethereum.github.io/beacon-APIs/?urls.primaryName=dev#/Beacon/getPoolAttestationsV2

proc submitPoolAttestationsV2Plain*(
    body: seq[ForkyAttestation]
): RestPlainResponse {.
     rest, endpoint: "/eth/v2/beacon/pool/attestations",
     meth: MethodPost.}
  ## https://ethereum.github.io/beacon-APIs/?urls.primaryName=dev#/Beacon/submitPoolAttestationsV2

proc submitPoolAttestationsV2*[T: ForkyAttestation](
    client: RestClientRef,
    fork: ConsensusFork,
    body: seq[T]
): Future[RestPlainResponse] {.
   async: (raises: [CancelledError, RestEncodingError, RestDnsResolveError,
                    RestCommunicationError], raw: true).} =
  client.submitPoolAttestationsV2Plain(
    body, extraHeaders = @[("eth-consensus-version", fork.toString())])

proc submitPoolAttestations2Ssz*[T: ForkyAttestation](
    client: RestClientRef,
    fork: ConsensusFork,
    body: seq[T]
): Future[RestPlainResponse] {.
   async: (raises: [CancelledError, RestEncodingError, RestDnsResolveError,
                    RestCommunicationError], raw: true).} =
  client.submitPoolAttestationsV2Plain(
    body,
    restContentType = $OctetStreamMediaType,
    extraHeaders = @[("eth-consensus-version", fork.toString())])

proc submitPoolPayloadAttestationsPlain*(
    body: seq[PayloadAttestationMessage]
): RestPlainResponse {.
     rest, endpoint: "/eth/v1/beacon/pool/payload_attestations",
     meth: MethodPost.}
  ## https://ethereum.github.io/beacon-APIs/?urls.primaryName=dev#/Beacon/submitPayloadAttestationMessages

proc submitPoolPayloadAttestations*(
    client: RestClientRef,
    fork: ConsensusFork,
    body: seq[PayloadAttestationMessage]
): Future[RestPlainResponse] {.
   async: (raises: [CancelledError, RestEncodingError, RestDnsResolveError,
                    RestCommunicationError], raw: true).} =
  client.submitPoolPayloadAttestationsPlain(
    body, extraHeaders = @[("eth-consensus-version", fork.toString())])

proc submitPoolPayloadAttestationsSsz*(
    client: RestClientRef,
    fork: ConsensusFork,
    body: seq[PayloadAttestationMessage]
): Future[RestPlainResponse] {.
   async: (raises: [CancelledError, RestEncodingError, RestDnsResolveError,
                    RestCommunicationError], raw: true).} =
  client.submitPoolPayloadAttestationsPlain(
    body,
    restContentType = $OctetStreamMediaType,
    extraHeaders = @[("eth-consensus-version", fork.toString())])

proc getPoolAttesterSlashingsV2Plain*(): RestPlainResponse {.
     rest, endpoint: "/eth/v2/beacon/pool/attester_slashings",
     meth: MethodGet.}
  ## https://ethereum.github.io/beacon-APIs/?urls.primaryName=dev#/Beacon/getPoolAttesterSlashingsV2

proc getPoolProposerSlashings*(): RestResponse[GetPoolProposerSlashingsResponse] {.
     rest, endpoint: "/eth/v1/beacon/pool/proposer_slashings",
     meth: MethodGet.}
  ## https://ethereum.github.io/beacon-APIs/#/Beacon/getPoolProposerSlashings

proc submitPoolProposerSlashings*(body: ProposerSlashing): RestPlainResponse {.
     rest, endpoint: "/eth/v1/beacon/pool/proposer_slashings",
     meth: MethodPost.}
  ## https://ethereum.github.io/beacon-APIs/#/Beacon/submitPoolProposerSlashings

proc submitPoolSyncCommitteeSignatures*(
       body: seq[RestSyncCommitteeMessage]
     ): RestPlainResponse {.
     rest, endpoint: "/eth/v1/beacon/pool/sync_committees",
     meth: MethodPost.}
  ## https://ethereum.github.io/beacon-APIs/#/Beacon/submitPoolSyncCommitteeSignatures

proc getPoolVoluntaryExits*(): RestResponse[GetPoolVoluntaryExitsResponse] {.
     rest, endpoint: "/eth/v1/beacon/pool/voluntary_exits",
     meth: MethodGet.}
  ## https://ethereum.github.io/beacon-APIs/#/Beacon/getPoolVoluntaryExits

proc submitPoolVoluntaryExit*(body: SignedVoluntaryExit): RestPlainResponse {.
     rest, endpoint: "/eth/v1/beacon/pool/voluntary_exits",
     meth: MethodPost.}
  ## https://ethereum.github.io/beacon-APIs/#/Beacon/submitPoolVoluntaryExit

proc submitPoolPqPayloadAttestationsPlain*(
    body: seq[PqPayloadAttestationMessage]
): RestPlainResponse {.
     rest, endpoint: "/eth/v1/beacon/pool/payload_attestations",
     meth: MethodPost.}

proc submitPoolPayloadAttestations*(
    client: RestClientRef,
    body: seq[PqPayloadAttestationMessage]
): Future[RestPlainResponse] {.
   async: (raises: [CancelledError, RestEncodingError, RestDnsResolveError,
                    RestCommunicationError], raw: true).} =
  ## The payload attestations of PQ validators, as JSON
  client.submitPoolPqPayloadAttestationsPlain(
    body,
    extraHeaders = @[("eth-consensus-version", ConsensusFork.Izar.toString())])

proc submitPoolPayloadAttestationsSsz*(
    client: RestClientRef,
    body: seq[PqPayloadAttestationMessage]
): Future[RestPlainResponse] {.
   async: (raises: [CancelledError, RestEncodingError, RestDnsResolveError,
                    RestCommunicationError], raw: true).} =
  ## The payload attestations of PQ validators, as their SSZ encodings one
  ## after another
  client.submitPoolPqPayloadAttestationsPlain(
    body,
    restContentType = $OctetStreamMediaType,
    extraHeaders = @[("eth-consensus-version", ConsensusFork.Izar.toString())])

proc getSignedExecutionPayloadEnvelopePlain*(
       block_id: BlockIdent): RestPlainResponse {.
     rest, endpoint: "/eth/v1/beacon/execution_payload_envelopes/{block_id}",
     accept: preferSSZ,
     meth: MethodGet.}
  ## https://github.com/ethereum/beacon-APIs/blob/v5.0.0-alpha.2/apis/beacon/execution_payload/envelope_get.yaml

proc getSignedExecutionPayloadEnvelope*(
    client: RestClientRef,
    consensusFork: static ConsensusFork, block_id: BlockIdent
): Future[Opt[consensusFork.SignedExecutionPayloadEnvelope]] {.async.} =
  let resp = await client.getSignedExecutionPayloadEnvelopePlain(block_id)
  return
    case resp.status
    of 200:
      if resp.contentType.isNone() or
         isWildCard(resp.contentType.get().mediaType):
        raise newException(RestError, "Missing or incorrect Content-Type")
      else:
        let mediaType = resp.contentType.get().mediaType
        if mediaType == ApplicationJsonMediaType:
          let envelope =
            decodeBytes(DataOptimisticAndFinalizedObject[
              consensusFork.SignedExecutionPayloadEnvelope], resp.data,
              resp.contentType).valueOr:
            raise newException(RestError, $error)
          Opt.some(envelope.data)
        elif mediaType == OctetStreamMediaType:
          try:
            Opt.some(SSZ.decode(
              resp.data, consensusFork.SignedExecutionPayloadEnvelope))
          except CatchableError as exc:
            raise newException(RestError, exc.msg)
        else:
          raise newException(RestError, "Unsupported Content-Type")
    of 404:
      Opt.none(consensusFork.SignedExecutionPayloadEnvelope)
    of 400, 406, 500:
      let error = decodeBytes(RestErrorMessage, resp.data,
                              resp.contentType).valueOr:
        let msg = "Incorrect response error format (" & $resp.status &
                  ") [" & $error & "]"
        raise (ref RestResponseError)(msg: msg, status: resp.status)
      let msg = "Error response (" & $resp.status & ") [" & error.message & "]"
      raise (ref RestResponseError)(
        msg: msg, status: error.code, message: error.message)
    else:
      raiseRestResponseError(resp)

proc publishExecutionPayloadEnvelope(
       body: gloas.SignedExecutionPayloadEnvelope
     ): RestPlainResponse {.
     rest, endpoint: "/eth/v1/beacon/execution_payload_envelopes",
     meth: MethodPost.}
  ## https://ethereum.github.io/beacon-APIs/?urls.primaryName=dev#/Beacon/publishExecutionPayloadEnvelope

proc publishExecutionPayloadEnvelope(
       body: heze.SignedExecutionPayloadEnvelope
     ): RestPlainResponse {.
     rest, endpoint: "/eth/v1/beacon/execution_payload_envelopes",
     meth: MethodPost.}
  ## https://ethereum.github.io/beacon-APIs/?urls.primaryName=dev#/Beacon/publishExecutionPayloadEnvelope

proc publishExecutionPayloadEnvelope*(
    client: RestClientRef,
    envelope: ForkySignedExecutionPayloadEnvelope,
    consensusFork: ConsensusFork
): Future[RestPlainResponse] {.
   async: (raises: [CancelledError, RestEncodingError, RestDnsResolveError,
                    RestCommunicationError], raw: true).} =
  # Envelope only when `Eth-Blob-Data-Included` is `false`.
  client.publishExecutionPayloadEnvelope(
    envelope,
    extraHeaders = @[
      ("eth-consensus-version", consensusFork.toString()),
      ("eth-blob-data-included", "false")])

proc publishExecutionPayloadEnvelope(
       body: gloas.SignedExecutionPayloadEnvelopeContents |
             heze.SignedExecutionPayloadEnvelopeContents
     ): RestPlainResponse {.
     rest, endpoint: "/eth/v1/beacon/execution_payload_envelopes",
     meth: MethodPost.}
  ## https://ethereum.github.io/beacon-APIs/?urls.primaryName=dev#/Beacon/publishExecutionPayloadEnvelope

proc publishExecutionPayloadEnvelope*(
    client: RestClientRef,
    contents: gloas.SignedExecutionPayloadEnvelopeContents |
              heze.SignedExecutionPayloadEnvelopeContents,
    consensusFork: ConsensusFork
): Future[RestPlainResponse] {.
   async: (raises: [CancelledError, RestEncodingError, RestDnsResolveError,
                    RestCommunicationError], raw: true).} =
  # Envelope carried with its blob data + Kzg proofs when `Eth-Blob-Data-Included` is `true`.
  client.publishExecutionPayloadEnvelope(
    contents,
    restContentType = $OctetStreamMediaType,
    extraHeaders = @[
      ("eth-consensus-version", consensusFork.toString()),
      ("eth-blob-data-included", "true")])

proc publishPqExecutionPayloadEnvelope(
       body: PqSignedExecutionPayloadEnvelope
     ): RestPlainResponse {.
     rest, endpoint: "/eth/v1/beacon/execution_payload_envelopes",
     meth: MethodPost.}

proc publishExecutionPayloadEnvelope*(
    client: RestClientRef,
    envelope: PqSignedExecutionPayloadEnvelope
): Future[RestPlainResponse] {.
   async: (raises: [CancelledError, RestEncodingError, RestDnsResolveError,
                    RestCommunicationError], raw: true).} =
  ## The envelope alone: the beacon node that produced the block has its blob
  ## data.
  client.publishPqExecutionPayloadEnvelope(
    envelope,
    restContentType = $OctetStreamMediaType,
    extraHeaders = @[
      ("eth-consensus-version", ConsensusFork.Izar.toString()),
      ("eth-blob-data-included", "false")])

proc publishPqExecutionPayloadEnvelope(
       broadcast_validation: Option[BroadcastValidationType],
       body: PqSignedExecutionPayloadEnvelopeContents
     ): RestPlainResponse {.
     rest, endpoint: "/eth/v1/beacon/execution_payload_envelopes",
     meth: MethodPost.}

proc publishExecutionPayloadEnvelope*(
    client: RestClientRef,
    contents: PqSignedExecutionPayloadEnvelopeContents
): Future[RestPlainResponse] {.
   async: (raises: [CancelledError, RestEncodingError, RestDnsResolveError,
                    RestCommunicationError], raw: true).} =
  ## The envelope with its blobs and cell proofs, for any beacon node, with
  ## `broadcast_validation=consensus` as in the REST shapes used on the PQ
  ## devnet.
  client.publishPqExecutionPayloadEnvelope(
    some(BroadcastValidationType.Consensus),
    contents,
    restContentType = $OctetStreamMediaType,
    extraHeaders = @[
      ("eth-consensus-version", ConsensusFork.Izar.toString()),
      ("eth-blob-data-included", "true")])
