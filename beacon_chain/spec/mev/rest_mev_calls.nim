# beacon_chain
# Copyright (c) 2024-2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

import
  chronos, presto/client,
  ../eth2_apis/[rest_types, eth2_rest_serialization]

from std/times import Time, fromUnix, inMilliseconds, `-`

export chronos, client, rest_types, eth2_rest_serialization

proc getStatus*(): RestPlainResponse {.
     rest, endpoint: "/eth/v1/builder/status",
     meth: MethodGet.}
  ## https://ethereum.github.io/builder-specs/#/Builder/status

proc registerValidator*(body: seq[SignedValidatorRegistrationV1]
                       ): RestPlainResponse {.
     rest, endpoint: "/eth/v1/builder/validators",
     meth: MethodPost, connection: {Dedicated, Close}.}
  ## https://github.com/ethereum/builder-specs/blob/v0.4.0/apis/builder/validators.yaml
  ## https://github.com/ethereum/beacon-APIs/blob/v2.3.0/apis/validator/register_validator.yaml

proc getHeaderPlain*(
    slot: Slot,
    parent_hash: Eth2Digest,
    pubkey: ValidatorPubKey
): RestPlainResponse {.
  rest, endpoint: "/eth/v1/builder/header/{slot}/{parent_hash}/{pubkey}",
  meth: MethodGet, connection: {Dedicated, Close}.}
  ## https://github.com/ethereum/builder-specs/blob/v0.4.0/apis/builder/header.yaml

proc getHeader*(
    client: RestClientRef,
    slot: Slot,
    parent_hash: Eth2Digest,
    pubkey: ValidatorPubKey
): Future[RestPlainResponse] {.
  async: (raises: [CancelledError, RestEncodingError, RestDnsResolveError,
                   RestCommunicationError], raw: true).} =
  client.getHeaderPlain(
    slot, parent_hash, pubkey,
    restAcceptType = "application/octet-stream,application/json;q=0.5",
  )

proc getExecutionPayloadBidPlain*(
    slot: Slot,
    parent_hash: Eth2Digest,
    parent_root: Eth2Digest,
    proposer_pubkey: ValidatorPubKey,
    body: SignedBuilderRequestAuth
): RestPlainResponse {.
  rest, endpoint:
    "/eth/v1/builder/execution_payload_bid/{slot}/{parent_hash}/{parent_root}/{proposer_pubkey}",
  meth: MethodPost, connection: {Dedicated, Close}.}
  ## https://github.com/ethereum/builder-specs/blob/38f11441c194d150386f567b4d7087ec86d4118c/apis/builder/execution_payload_bid.yaml

proc getExecutionPayloadBid*(
    client: RestClientRef,
    slot: Slot,
    parent_hash: Eth2Digest,
    parent_root: Eth2Digest,
    proposer_pubkey: ValidatorPubKey,
    consensus_version: ConsensusFork,
    req_started_at: Time,
    timeout_ms: Duration,
    body: SignedBuilderRequestAuth,
): Future[RestPlainResponse] {.
  async: (raises: [CancelledError, RestEncodingError, RestDnsResolveError,
                   RestCommunicationError], raw: true).} =
  client.getExecutionPayloadBidPlain(
    slot, parent_hash, parent_root, proposer_pubkey, body,
    restAcceptType = "application/octet-stream,application/json;q=0.5",
    extraHeaders = @[
      ("eth-consensus-version", toString(consensus_version)),
      # Unix time, which the builder compares with its own clock
      ("date-milliseconds", $(req_started_at - fromUnix(0)).inMilliseconds()),
      ("x-timeout-ms", $timeout_ms.milliseconds())
    ]
  )

proc submitBlindedBlockV2Plain*(
    body: fulu_mev.SignedBlindedBeaconBlock
): RestPlainResponse {.
  rest, endpoint: "/eth/v2/builder/blinded_blocks",
  meth: MethodPost, connection: {Dedicated, Close}.}
  ## https://github.com/ethereum/builder-specs/blob/ae1d97d080a12bfb7ca248b58fb1fc6b10aed02e/apis/builder/blinded_blocks_v2.yaml

proc submitBlindedBlock*(
    client: RestClientRef,
    body: fulu_mev.SignedBlindedBeaconBlock
): Future[RestPlainResponse] {.
  async: (raises: [CancelledError, RestEncodingError, RestDnsResolveError,
                   RestCommunicationError], raw: true).} =
  # Everyone should have upgraded by the time of fulu
  client.submitBlindedBlockV2Plain(
    body,
    restAcceptType = "application/octet-stream,application/json;q=0.5",
    extraHeaders = @[("eth-consensus-version", toString(typeof(body).kind))]
  )

proc submitSignedBeaconBlockPlain*(
    body: gloas.SignedBeaconBlock,
): RestPlainResponse {.
  rest, endpoint: "/eth/v1/builder/beacon_blocks",
  meth: MethodPost, connection: {Dedicated, Close}.}
  ## https://github.com/ethereum/builder-specs/blob/78a5546d9d8253beabf7db8baf988a58abdec87f/apis/builder/beacon_blocks.yaml

proc submitSignedBeaconBlockPlain*(
    body: heze.SignedBeaconBlock,
): RestPlainResponse {.
  rest, endpoint: "/eth/v1/builder/beacon_blocks",
  meth: MethodPost, connection: {Dedicated, Close}.}
  ## https://github.com/ethereum/builder-specs/blob/78a5546d9d8253beabf7db8baf988a58abdec87f/apis/builder/beacon_blocks.yaml

proc submitSignedBeaconBlock*(
    client: RestClientRef,
    body: gloas.SignedBeaconBlock | heze.SignedBeaconBlock,
): Future[RestPlainResponse] {.
  async: (raises: [CancelledError, RestEncodingError, RestDnsResolveError,
                   RestCommunicationError], raw: true).} =
  client.submitSignedBeaconBlockPlain(
    body,
    restAcceptType = "application/octet-stream,application/json;q=0.5",
    extraHeaders = @[("eth-consensus-version", toString(typeof(body).kind))]
  )

proc submitBuilderPreferencesPlain*(
    proposer_pubkey: ValidatorPubKey,
    body: BuilderPreferencesRequest
): RestPlainResponse {.
  rest, endpoint: "/eth/v1/builder/builder_preferences/{proposer_pubkey}",
  meth: MethodPost, connection: {Dedicated, Close}.}
  ## https://github.com/ethereum/builder-specs/blob/5aef563dc3532a5009fef02bae97ca563ec28e5b/apis/builder/builder_preferences.yaml

proc submitBuilderPreferences*(
    client: RestClientRef,
    consensus_version: ConsensusFork,
    proposer_pubkey: ValidatorPubKey,
    body: BuilderPreferencesRequest
): Future[RestPlainResponse] {.
  async: (raises: [CancelledError, RestEncodingError, RestDnsResolveError,
                   RestCommunicationError], raw: true).} =
  client.submitBuilderPreferencesPlain(
    proposer_pubkey, body,
    extraHeaders = @[("eth-consensus-version", toString(consensus_version))]
  )
