# beacon_chain
# Copyright (c) 2018-2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

import
  presto/client,
  ./[rest_types, eth2_rest_serialization]

export client, rest_types, eth2_rest_serialization

proc getAttesterDutiesPlain*(
       epoch: Epoch,
       body: seq[ValidatorIndex]
     ): RestPlainResponse {.
     rest, endpoint: "/eth/v1/validator/duties/attester/{epoch}",
     meth: MethodPost.}
  ## https://ethereum.github.io/beacon-APIs/#/Validator/getAttesterDuties

proc getProposerDutiesPlain*(
       epoch: Epoch
     ): RestPlainResponse {.
     rest, endpoint: "/eth/v1/validator/duties/proposer/{epoch}",
     meth: MethodGet.}
  ## https://ethereum.github.io/beacon-APIs/#/Validator/getProposerDuties

proc getPtcDutiesPlain*(
       epoch: Epoch,
       body: seq[ValidatorIndex]
     ): RestPlainResponse {.
     rest, endpoint: "/eth/v1/validator/duties/ptc/{epoch}",
     meth: MethodPost.}
  ## https://ethereum.github.io/beacon-APIs/?urls.primaryName=dev#/Validator/getPtcDuties

proc getSyncCommitteeDutiesPlain*(
       epoch: Epoch,
       body: seq[ValidatorIndex]
     ): RestPlainResponse {.
     rest, endpoint: "/eth/v1/validator/duties/sync/{epoch}",
     meth: MethodPost.}
  ## https://ethereum.github.io/beacon-APIs/#/Validator/getSyncCommitteeDuties

proc produceBlockV3Plain*(
       slot: Slot,
       randao_reveal: ValidatorSig,
       graffiti: GraffitiBytes,
       builder_boost_factor: uint64
     ): RestPlainResponse {.
     rest, endpoint: "/eth/v3/validator/blocks/{slot}",
     accept: preferSSZ, meth: MethodGet.}
  ## https://ethereum.github.io/beacon-APIs/#/Validator/produceBlockV3

proc produceBlockV4Plain*(
       slot: Slot,
       body: gloas_mev.BuilderConfig,
       randao_reveal: ValidatorSig,
       graffiti: GraffitiBytes,
       include_payload: bool
     ): RestPlainResponse {.
     rest, endpoint: "/eth/v4/validator/blocks/{slot}",
     accept: preferSSZ, meth: MethodPost.}
  ## https://github.com/ethereum/beacon-APIs/blob/e76cf1c173be80101e130266cd08f9a108442a97/apis/validator/block.v4.yaml

proc produceBlockV4PqPlain*(
       slot: Slot,
       body: gloas_mev.BuilderConfig,
       randao_reveal: VRFProof,
       graffiti: GraffitiBytes,
       include_payload: bool
     ): RestPlainResponse {.
     rest, endpoint: "/eth/v4/validator/blocks/{slot}",
     accept: preferSSZ, meth: MethodPost.}
  ## `produceBlockV4Plain` for a PQ block, whose RANDAO reveal is the VRF
  ## proof of the slot. To be sent with `Eth-Consensus-Version: pq`.

proc produceAttestationDataPlain*(
       slot: Slot,
       committee_index: CommitteeIndex
     ): RestPlainResponse {.
     rest, endpoint: "/eth/v1/validator/attestation_data",
     meth: MethodGet.}
  ## https://ethereum.github.io/beacon-APIs/#/Validator/produceAttestationData

proc producePayloadAttestationDataPlain*(
       slot: Slot
     ): RestPlainResponse {.
     rest, endpoint: "/eth/v1/validator/payload_attestation_data",
     meth: MethodGet.}
  ## https://ethereum.github.io/beacon-APIs/?urls.primaryName=dev#/Validator/producePayloadAttestationData

proc getAggregatedAttestationPlainV2*(
    attestation_data_root: Eth2Digest,
    slot: Slot,
    committee_index: CommitteeIndex
): RestPlainResponse {.
    rest, endpoint: "/eth/v2/validator/aggregate_attestation"
    meth: MethodGet.}
  ## https://ethereum.github.io/beacon-APIs/?urls.primaryName=dev#/Validator/getAggregatedAttestationV2

proc publishAggregateAndProofsV2Plain*(
    body: seq[ForkySignedAggregateAndProof]
): RestPlainResponse {.
    rest, endpoint: "/eth/v2/validator/aggregate_and_proofs",
    meth: MethodPost.}
  ## https://ethereum.github.io/beacon-APIs/?urls.primaryName=dev#/Validator/publishAggregateAndProofsV2

proc publishAggregateAndProofsV2*[T: ForkySignedAggregateAndProof](
    client: RestClientRef,
    fork: ConsensusFork,
    body: seq[T]
): Future[RestPlainResponse] {.
   async: (raises: [CancelledError, RestEncodingError, RestDnsResolveError,
                    RestCommunicationError], raw: true).} =
  ## https://ethereum.github.io/beacon-APIs/?urls.primaryName=dev#/Validator/publishAggregateAndProofsV2
  client.publishAggregateAndProofsV2Plain(
    body, extraHeaders = @[("eth-consensus-version", fork.toString())])

proc prepareBeaconCommitteeSubnet*(
       body: seq[RestCommitteeSubscription]
     ): RestPlainResponse {.
     rest, endpoint: "/eth/v1/validator/beacon_committee_subscriptions",
     meth: MethodPost.}
  ## https://ethereum.github.io/beacon-APIs/#/Validator/prepareBeaconCommitteeSubnet

proc prepareSyncCommitteeSubnets*(
       body: seq[RestSyncCommitteeSubscription]
     ): RestPlainResponse {.
     rest, endpoint: "/eth/v1/validator/sync_committee_subscriptions",
     meth: MethodPost.}
  ## https://ethereum.github.io/beacon-APIs/#/Validator/prepareSyncCommitteeSubnets

proc produceSyncCommitteeContributionPlain*(
       slot: Slot,
       subcommittee_index: SyncSubcommitteeIndex,
       beacon_block_root: Eth2Digest
     ): RestPlainResponse {.
     rest, endpoint: "/eth/v1/validator/sync_committee_contribution",
     meth: MethodGet.}
  ## https://ethereum.github.io/beacon-APIs/#/Validator/produceSyncCommitteeContribution

proc publishContributionAndProofs*(body: seq[RestSignedContributionAndProof]): RestPlainResponse {.
     rest, endpoint: "/eth/v1/validator/contribution_and_proofs",
     meth: MethodPost.}
  ## https://ethereum.github.io/beacon-APIs/#/Validator/publishContributionAndProofs

proc prepareBeaconProposer*(body: seq[PrepareBeaconProposer]): RestPlainResponse {.
     rest, endpoint: "/eth/v1/validator/prepare_beacon_proposer",
     meth: MethodPost.}
  ## https://ethereum.github.io/beacon-APIs/#/ValidatorRequiredApi/prepareBeaconProposer

proc registerValidator*(body: seq[SignedValidatorRegistrationV1]): RestPlainResponse {.
     rest, endpoint: "/eth/v1/validator/register_validator",
     meth: MethodPost.}
  ## https://ethereum.github.io/beacon-APIs/#/Validator/registerValidator

proc getValidatorsLiveness*(epoch: Epoch,
                            body: seq[ValidatorIndex]
                           ): RestPlainResponse {.
     rest, endpoint: "/eth/v1/validator/liveness/{epoch}",
     meth: MethodPost.}

proc submitBeaconCommitteeSelectionsPlain*(
       body: seq[RestBeaconCommitteeSelection]
     ): RestPlainResponse {.
     rest, endpoint: "/eth/v1/validator/beacon_committee_selections",
     meth: MethodPost.}
  ## https://ethereum.github.io/beacon-APIs/#/Validator/submitBeaconCommitteeSelections

proc submitSyncCommitteeSelectionsPlain*(
       body: seq[RestSyncCommitteeSelection]
     ): RestPlainResponse {.
     rest, endpoint: "/eth/v1/validator/sync_committee_selections",
     meth: MethodPost.}
  ## https://ethereum.github.io/beacon-APIs/#/Validator/submitSyncCommitteeSelections

proc getExecutionPayloadEnvelopePlain*(
       slot: Slot,
       beacon_block_root: Eth2Digest
     ): RestPlainResponse {.
     rest, endpoint:
       "/eth/v1/validator/execution_payload_envelopes/{slot}/{beacon_block_root}",
     accept: preferSSZ, meth: MethodGet.}
  ## https://github.com/ethereum/beacon-APIs/blob/e76cf1c173be80101e130266cd08f9a108442a97/apis/validator/execution_payload_envelope.yaml

proc submitProposerPreferencesPlain*(
       body: seq[SignedProposerPreferences]
     ): RestPlainResponse {.
     rest, endpoint: "/eth/v1/validator/proposer_preferences",
     meth: MethodPost.}
  ## https://ethereum.github.io/beacon-APIs/?urls.primaryName=dev#/Validator/submitProposerPreferences

proc submitProposerPreferences*(
    client: RestClientRef,
    fork: ConsensusFork,
    body: seq[SignedProposerPreferences]
): Future[RestPlainResponse] {.
   async: (raises: [CancelledError, RestEncodingError, RestDnsResolveError,
                    RestCommunicationError], raw: true).} =
  client.submitProposerPreferencesPlain(
    body, extraHeaders = @[("eth-consensus-version", fork.toString())])

proc submitPqProposerPreferencesPlain*(
       body: seq[PqSignedProposerPreferences]
     ): RestPlainResponse {.
     rest, endpoint: "/eth/v1/validator/proposer_preferences",
     meth: MethodPost.}

proc submitProposerPreferences*(
    client: RestClientRef,
    body: seq[PqSignedProposerPreferences]
): Future[RestPlainResponse] {.
   async: (raises: [CancelledError, RestEncodingError, RestDnsResolveError,
                    RestCommunicationError], raw: true).} =
  ## The proposer preferences of PQ validators, as their SSZ encodings one
  ## after another
  client.submitPqProposerPreferencesPlain(
    body,
    restContentType = $OctetStreamMediaType,
    extraHeaders = @[("eth-consensus-version", ConsensusFork.Izar.toString())])

proc getProposerDutiesV2Plain*(
       epoch: Epoch
     ): RestPlainResponse {.
     rest, endpoint: "/eth/v2/validator/duties/proposer/{epoch}",
     meth: MethodGet.}
  ## https://ethereum.github.io/beacon-APIs/?urls.primaryName=dev#/Validator/getProposerDutiesV2
