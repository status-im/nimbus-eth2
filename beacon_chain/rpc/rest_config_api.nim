# beacon_chain
# Copyright (c) 2018-2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

import std/json
import stew/[byteutils, base10], chronicles
import ../beacon_node,
       ../spec/forks,
       ./rest_utils

from std/algorithm import sorted
from std/sequtils import mapIt

export rest_utils

logScope: topics = "rest_config"

func cmpBPOconfig(x, y: BlobParameters): int =
  cmp(x.EPOCH.distinctBase, y.EPOCH.distinctBase)

proc installConfigApiHandlers*(router: var RestRouter, node: BeaconNode) =
  template cfg(): auto = node.dag.cfg
  let
    cachedForkSchedule =
      RestApiResponse.prepareJsonResponse(getForkSchedule(cfg))

    # This has been intentionally copied and sorted in ascending order
    # as the spec demands the endpoint to be sorted in this fashion.
    # The spec says:
    # There MUST NOT exist multiple blob schedule entries with the same epoch value.
    # The maximum blobs per block limit for blob schedules entries MUST be less than
    # or equal to `MAX_BLOB_COMMITMENTS_PER_BLOCK`. The blob schedule entries SHOULD
    # be sorted by epoch in ascending order. The blob schedule MAY be empty.
    sortedBlobSchedule = cfg.BLOB_SCHEDULE.sorted(cmp=cmpBPOconfig)
    restBlobSchedule = sortedBlobSchedule.mapIt(%*{
      "EPOCH": Base10.toString(uint64(it.EPOCH)),
      "MAX_BLOBS_PER_BLOCK": Base10.toString(uint64(it.MAX_BLOBS_PER_BLOCK))
    })

    cachedConfigSpec =
      RestApiResponse.prepareJsonResponse(
        (
          # https://github.com/ethereum/consensus-specs/blob/v1.5.0-beta.5/presets/mainnet/phase0.yaml
          MAX_COMMITTEES_PER_SLOT:
            Base10.toString(MAX_COMMITTEES_PER_SLOT),
          TARGET_COMMITTEE_SIZE:
            Base10.toString(TARGET_COMMITTEE_SIZE),
          MAX_VALIDATORS_PER_COMMITTEE:
            Base10.toString(MAX_VALIDATORS_PER_COMMITTEE),
          SHUFFLE_ROUND_COUNT:
            Base10.toString(SHUFFLE_ROUND_COUNT),
          HYSTERESIS_QUOTIENT:
            Base10.toString(HYSTERESIS_QUOTIENT),
          HYSTERESIS_DOWNWARD_MULTIPLIER:
            Base10.toString(HYSTERESIS_DOWNWARD_MULTIPLIER),
          HYSTERESIS_UPWARD_MULTIPLIER:
            Base10.toString(HYSTERESIS_UPWARD_MULTIPLIER),

          MIN_DEPOSIT_AMOUNT:
            Base10.toString(MIN_DEPOSIT_AMOUNT),
          MAX_EFFECTIVE_BALANCE:
            Base10.toString(MAX_EFFECTIVE_BALANCE),
          EFFECTIVE_BALANCE_INCREMENT:
            Base10.toString(EFFECTIVE_BALANCE_INCREMENT),

          MIN_ATTESTATION_INCLUSION_DELAY:
            Base10.toString(MIN_ATTESTATION_INCLUSION_DELAY),
          SLOTS_PER_EPOCH:
            Base10.toString(SLOTS_PER_EPOCH),
          MIN_SEED_LOOKAHEAD:
            Base10.toString(MIN_SEED_LOOKAHEAD),
          MAX_SEED_LOOKAHEAD:
            Base10.toString(MAX_SEED_LOOKAHEAD),
          EPOCHS_PER_ETH1_VOTING_PERIOD:
            Base10.toString(EPOCHS_PER_ETH1_VOTING_PERIOD),
          SLOTS_PER_HISTORICAL_ROOT:
            Base10.toString(SLOTS_PER_HISTORICAL_ROOT),
          MIN_EPOCHS_TO_INACTIVITY_PENALTY:
            Base10.toString(MIN_EPOCHS_TO_INACTIVITY_PENALTY),

          EPOCHS_PER_HISTORICAL_VECTOR:
            Base10.toString(EPOCHS_PER_HISTORICAL_VECTOR),
          EPOCHS_PER_SLASHINGS_VECTOR:
            Base10.toString(EPOCHS_PER_SLASHINGS_VECTOR),
          HISTORICAL_ROOTS_LIMIT:
            Base10.toString(HISTORICAL_ROOTS_LIMIT),
          VALIDATOR_REGISTRY_LIMIT:
            Base10.toString(VALIDATOR_REGISTRY_LIMIT),

          BASE_REWARD_FACTOR:
            Base10.toString(BASE_REWARD_FACTOR),
          WHISTLEBLOWER_REWARD_QUOTIENT:
            Base10.toString(WHISTLEBLOWER_REWARD_QUOTIENT),
          PROPOSER_REWARD_QUOTIENT:
            Base10.toString(PROPOSER_REWARD_QUOTIENT),
          INACTIVITY_PENALTY_QUOTIENT:
            Base10.toString(INACTIVITY_PENALTY_QUOTIENT),
          MIN_SLASHING_PENALTY_QUOTIENT:
            Base10.toString(MIN_SLASHING_PENALTY_QUOTIENT),
          PROPORTIONAL_SLASHING_MULTIPLIER:
            Base10.toString(PROPORTIONAL_SLASHING_MULTIPLIER),

          MAX_PROPOSER_SLASHINGS:
            Base10.toString(MAX_PROPOSER_SLASHINGS),
          MAX_ATTESTER_SLASHINGS:
            Base10.toString(MAX_ATTESTER_SLASHINGS),
          MAX_ATTESTATIONS:
            Base10.toString(MAX_ATTESTATIONS),
          MAX_DEPOSITS:
            Base10.toString(MAX_DEPOSITS),
          MAX_VOLUNTARY_EXITS:
            Base10.toString(MAX_VOLUNTARY_EXITS),

          # https://github.com/ethereum/consensus-specs/blob/v1.5.0-beta.5/presets/mainnet/altair.yaml
          INACTIVITY_PENALTY_QUOTIENT_ALTAIR:
            Base10.toString(INACTIVITY_PENALTY_QUOTIENT_ALTAIR),
          MIN_SLASHING_PENALTY_QUOTIENT_ALTAIR:
            Base10.toString(MIN_SLASHING_PENALTY_QUOTIENT_ALTAIR),
          PROPORTIONAL_SLASHING_MULTIPLIER_ALTAIR:
            Base10.toString(PROPORTIONAL_SLASHING_MULTIPLIER_ALTAIR),

          SYNC_COMMITTEE_SIZE:
            Base10.toString(uint64(SYNC_COMMITTEE_SIZE)),
          EPOCHS_PER_SYNC_COMMITTEE_PERIOD:
            Base10.toString(EPOCHS_PER_SYNC_COMMITTEE_PERIOD),

          MIN_SYNC_COMMITTEE_PARTICIPANTS:
            Base10.toString(uint64(MIN_SYNC_COMMITTEE_PARTICIPANTS)),
          UPDATE_TIMEOUT:
            Base10.toString(UPDATE_TIMEOUT),

          # https://github.com/ethereum/consensus-specs/blob/v1.5.0-beta.5/presets/mainnet/bellatrix.yaml
          INACTIVITY_PENALTY_QUOTIENT_BELLATRIX:
            Base10.toString(INACTIVITY_PENALTY_QUOTIENT_BELLATRIX),
          MIN_SLASHING_PENALTY_QUOTIENT_BELLATRIX:
            Base10.toString(MIN_SLASHING_PENALTY_QUOTIENT_BELLATRIX),
          PROPORTIONAL_SLASHING_MULTIPLIER_BELLATRIX:
            Base10.toString(PROPORTIONAL_SLASHING_MULTIPLIER_BELLATRIX),

          MAX_BYTES_PER_TRANSACTION:
            Base10.toString(uint64(MAX_BYTES_PER_TRANSACTION)),
          MAX_TRANSACTIONS_PER_PAYLOAD:
            Base10.toString(uint64(MAX_TRANSACTIONS_PER_PAYLOAD)),
          BYTES_PER_LOGS_BLOOM:
            Base10.toString(uint64(BYTES_PER_LOGS_BLOOM)),
          MAX_EXTRA_DATA_BYTES:
            Base10.toString(uint64(MAX_EXTRA_DATA_BYTES)),

          # https://github.com/ethereum/consensus-specs/blob/v1.5.0-beta.5/presets/mainnet/capella.yaml
          MAX_BLS_TO_EXECUTION_CHANGES:
            Base10.toString(uint64(MAX_BLS_TO_EXECUTION_CHANGES)),
          MAX_WITHDRAWALS_PER_PAYLOAD:
            Base10.toString(uint64(MAX_WITHDRAWALS_PER_PAYLOAD)),
          MAX_VALIDATORS_PER_WITHDRAWALS_SWEEP:
            Base10.toString(uint64(MAX_VALIDATORS_PER_WITHDRAWALS_SWEEP)),

          # https://github.com/ethereum/consensus-specs/blob/v1.5.0-beta.5/presets/mainnet/deneb.yaml
          FIELD_ELEMENTS_PER_BLOB:
            Base10.toString(deneb_preset.FIELD_ELEMENTS_PER_BLOB),
          MAX_BLOB_COMMITMENTS_PER_BLOCK:
            Base10.toString(MAX_BLOB_COMMITMENTS_PER_BLOCK),
          KZG_COMMITMENT_INCLUSION_PROOF_DEPTH:
            Base10.toString(uint64(KZG_COMMITMENT_INCLUSION_PROOF_DEPTH)),

          # https://github.com/ethereum/consensus-specs/blob/v1.5.0-beta.2/configs/mainnet.yaml
          PRESET_BASE:
            cfg.PRESET_BASE,
          CONFIG_NAME:
            cfg.name(),

          TERMINAL_TOTAL_DIFFICULTY:
            toString(cfg.TERMINAL_TOTAL_DIFFICULTY),
          TERMINAL_BLOCK_HASH:
            $cfg.TERMINAL_BLOCK_HASH,
          TERMINAL_BLOCK_HASH_ACTIVATION_EPOCH:
            Base10.toString(uint64(cfg.TERMINAL_BLOCK_HASH_ACTIVATION_EPOCH)),

          MIN_GENESIS_ACTIVE_VALIDATOR_COUNT:
            Base10.toString(cfg.MIN_GENESIS_ACTIVE_VALIDATOR_COUNT),
          MIN_GENESIS_TIME:
            Base10.toString(cfg.MIN_GENESIS_TIME),
          GENESIS_FORK_VERSION:
            "0x" & $cfg.GENESIS_FORK_VERSION,
          GENESIS_DELAY:
            Base10.toString(cfg.GENESIS_DELAY),

          ALTAIR_FORK_VERSION:
            "0x" & $cfg.ALTAIR_FORK_VERSION,
          ALTAIR_FORK_EPOCH:
            Base10.toString(uint64(cfg.ALTAIR_FORK_EPOCH)),
          BELLATRIX_FORK_VERSION:
            "0x" & $cfg.BELLATRIX_FORK_VERSION,
          BELLATRIX_FORK_EPOCH:
            Base10.toString(uint64(cfg.BELLATRIX_FORK_EPOCH)),
          CAPELLA_FORK_VERSION:
            "0x" & $cfg.CAPELLA_FORK_VERSION,
          CAPELLA_FORK_EPOCH:
            Base10.toString(uint64(cfg.CAPELLA_FORK_EPOCH)),
          DENEB_FORK_VERSION:
            "0x" & $cfg.DENEB_FORK_VERSION,
          DENEB_FORK_EPOCH:
            Base10.toString(uint64(cfg.DENEB_FORK_EPOCH)),
          ELECTRA_FORK_VERSION:
            "0x" & $cfg.ELECTRA_FORK_VERSION,
          ELECTRA_FORK_EPOCH:
            Base10.toString(uint64(cfg.ELECTRA_FORK_EPOCH)),
          FULU_FORK_VERSION:
            "0x" & $cfg.FULU_FORK_VERSION,
          FULU_FORK_EPOCH:
            Base10.toString(uint64(cfg.FULU_FORK_EPOCH)),
          GLOAS_FORK_VERSION:
            "0x" & $cfg.GLOAS_FORK_VERSION,
          GLOAS_FORK_EPOCH:
            Base10.toString(uint64(cfg.GLOAS_FORK_EPOCH)),
          HEZE_FORK_VERSION:
            "0x" & $cfg.HEZE_FORK_VERSION,
          HEZE_FORK_EPOCH:
            Base10.toString(uint64(cfg.HEZE_FORK_EPOCH)),
          IZAR_FORK_VERSION:
            "0x" & $cfg.IZAR_FORK_VERSION,
          IZAR_FORK_EPOCH:
            Base10.toString(uint64(cfg.IZAR_FORK_EPOCH)),
          UNREGISTERED_VALIDATOR_WITHDRAWABILITY_DELAY:
            Base10.toString(cfg.UNREGISTERED_VALIDATOR_WITHDRAWABILITY_DELAY),
          ACTIVATION_CHURN_LIMIT_QUOTIENT_IZAR:
            Base10.toString(cfg.ACTIVATION_CHURN_LIMIT_QUOTIENT_IZAR),
          CORE_SIZE:
            Base10.toString(cfg.CORE_SIZE),
          CORE_SIZE_MAX:
            Base10.toString(cfg.CORE_SIZE_MAX),
          CORE_SIZE_CYCLE_EPOCHS:
            Base10.toString(cfg.CORE_SIZE_CYCLE_EPOCHS),
          CORE_SIZE_HOLD_EPOCHS:
            Base10.toString(cfg.CORE_SIZE_HOLD_EPOCHS),
          ORBIT_SIZE:
            Base10.toString(cfg.ORBIT_SIZE),
          CORE_ENTRY_CHURN_LIMIT_QUOTIENT:
            Base10.toString(cfg.CORE_ENTRY_CHURN_LIMIT_QUOTIENT),

          SECONDS_PER_SLOT:
            Base10.toString(uint64(cfg.timeParams.SLOT_DURATION.seconds)),
          SLOT_DURATION_MS:
            Base10.toString(uint64(cfg.timeParams.SLOT_DURATION.milliseconds)),
          SECONDS_PER_ETH1_BLOCK:
            Base10.toString(cfg.SECONDS_PER_ETH1_BLOCK),
          MIN_VALIDATOR_WITHDRAWABILITY_DELAY:
            Base10.toString(cfg.MIN_VALIDATOR_WITHDRAWABILITY_DELAY),
          SHARD_COMMITTEE_PERIOD:
            Base10.toString(cfg.SHARD_COMMITTEE_PERIOD),
          ETH1_FOLLOW_DISTANCE:
            Base10.toString(cfg.ETH1_FOLLOW_DISTANCE),
          PROPOSER_REORG_CUTOFF_BPS:
            Base10.toString(cfg.timeParams.PROPOSER_REORG_CUTOFF_BPS),
          ATTESTATION_DUE_BPS:
            Base10.toString(cfg.timeParams.ATTESTATION_DUE_BPS),
          AGGREGATE_DUE_BPS:
            Base10.toString(cfg.timeParams.AGGREGATE_DUE_BPS),

          SYNC_MESSAGE_DUE_BPS:
            Base10.toString(cfg.timeParams.SYNC_MESSAGE_DUE_BPS),
          CONTRIBUTION_DUE_BPS:
            Base10.toString(cfg.timeParams.CONTRIBUTION_DUE_BPS),

          ATTESTATION_DUE_BPS_GLOAS:
            Base10.toString(cfg.timeParams.ATTESTATION_DUE_BPS_GLOAS),
          AGGREGATE_DUE_BPS_GLOAS:
            Base10.toString(cfg.timeParams.AGGREGATE_DUE_BPS_GLOAS),
          SYNC_MESSAGE_DUE_BPS_GLOAS:
            Base10.toString(cfg.timeParams.SYNC_MESSAGE_DUE_BPS_GLOAS),
          CONTRIBUTION_DUE_BPS_GLOAS:
            Base10.toString(cfg.timeParams.CONTRIBUTION_DUE_BPS_GLOAS),
          PAYLOAD_DUE_BPS:
            Base10.toString(cfg.timeParams.PAYLOAD_DUE_BPS),
          PAYLOAD_ATTESTATION_DUE_BPS:
            Base10.toString(cfg.timeParams.PAYLOAD_ATTESTATION_DUE_BPS),

          INACTIVITY_SCORE_BIAS:
            Base10.toString(cfg.INACTIVITY_SCORE_BIAS),
          INACTIVITY_SCORE_RECOVERY_RATE:
            Base10.toString(cfg.INACTIVITY_SCORE_RECOVERY_RATE),
          EJECTION_BALANCE:
            Base10.toString(cfg.EJECTION_BALANCE),
          MIN_PER_EPOCH_CHURN_LIMIT:
            Base10.toString(cfg.MIN_PER_EPOCH_CHURN_LIMIT),
          CHURN_LIMIT_QUOTIENT:
            Base10.toString(cfg.CHURN_LIMIT_QUOTIENT),
          MAX_PER_EPOCH_ACTIVATION_CHURN_LIMIT:
            Base10.toString(cfg.MAX_PER_EPOCH_ACTIVATION_CHURN_LIMIT),

          PROPOSER_SCORE_BOOST:
            Base10.toString(PROPOSER_SCORE_BOOST),
          REORG_HEAD_WEIGHT_THRESHOLD:
            Base10.toString(cfg.REORG_HEAD_WEIGHT_THRESHOLD),
          REORG_PARENT_WEIGHT_THRESHOLD:
            Base10.toString(REORG_PARENT_WEIGHT_THRESHOLD),
          REORG_MAX_EPOCHS_SINCE_FINALIZATION:
            Base10.toString(cfg.REORG_MAX_EPOCHS_SINCE_FINALIZATION),
          ATTESTER_SLASHINGS_DISABLED_EPOCH:
            Base10.toString(uint64(cfg.ATTESTER_SLASHINGS_DISABLED_EPOCH)),

          DEPOSIT_CHAIN_ID:
            Base10.toString(cfg.DEPOSIT_CHAIN_ID),
          DEPOSIT_NETWORK_ID:
            Base10.toString(cfg.DEPOSIT_NETWORK_ID),
          DEPOSIT_CONTRACT_ADDRESS:
            $cfg.DEPOSIT_CONTRACT_ADDRESS,

          MAX_PAYLOAD_SIZE:
            Base10.toString(MAX_PAYLOAD_SIZE),
          MAX_REQUEST_BLOCKS:
            Base10.toString(cfg.MAX_REQUEST_BLOCKS),
          EPOCHS_PER_SUBNET_SUBSCRIPTION:
            Base10.toString(cfg.EPOCHS_PER_SUBNET_SUBSCRIPTION),
          MIN_EPOCHS_FOR_BLOCK_REQUESTS:
            Base10.toString(cfg.MIN_EPOCHS_FOR_BLOCK_REQUESTS),
          ATTESTATION_PROPAGATION_SLOT_RANGE:
            Base10.toString(cfg.ATTESTATION_PROPAGATION_SLOT_RANGE),
          MAXIMUM_GOSSIP_CLOCK_DISPARITY:
            Base10.toString(cfg.MAXIMUM_GOSSIP_CLOCK_DISPARITY),
          MESSAGE_DOMAIN_INVALID_SNAPPY:
            to0xHex(MESSAGE_DOMAIN_INVALID_SNAPPY),
          MESSAGE_DOMAIN_VALID_SNAPPY:
            to0xHex(MESSAGE_DOMAIN_VALID_SNAPPY),
          SUBNETS_PER_NODE:
            Base10.toString(cfg.SUBNETS_PER_NODE),
          ATTESTATION_SUBNET_COUNT:
            Base10.toString(ATTESTATION_SUBNET_COUNT),
          ATTESTATION_SUBNET_COUNT_IZAR:
            Base10.toString(ATTESTATION_SUBNET_COUNT_IZAR),
          SUBNETS_PER_NODE_IZAR:
            Base10.toString(SUBNETS_PER_NODE_IZAR),
          ATTESTATION_SUBNET_EXTRA_BITS:
            Base10.toString(ATTESTATION_SUBNET_EXTRA_BITS),
          ATTESTATION_SUBNET_PREFIX_BITS:
            Base10.toString(ATTESTATION_SUBNET_PREFIX_BITS),

          MAX_REQUEST_BLOCKS_DENEB:
            Base10.toString(MAX_REQUEST_BLOCKS_DENEB),
          MIN_EPOCHS_FOR_BLOB_SIDECARS_REQUESTS:
            Base10.toString(cfg.MIN_EPOCHS_FOR_BLOB_SIDECARS_REQUESTS),
          BLOB_SIDECAR_SUBNET_COUNT:
            Base10.toString(cfg.BLOB_SIDECAR_SUBNET_COUNT),
          MAX_BLOBS_PER_BLOCK:
            Base10.toString(cfg.MAX_BLOBS_PER_BLOCK),
          MAX_REQUEST_BLOB_SIDECARS:
            Base10.toString(cfg.MAX_REQUEST_BLOB_SIDECARS),

          MIN_PER_EPOCH_CHURN_LIMIT_ELECTRA:
            Base10.toString(cfg.MIN_PER_EPOCH_CHURN_LIMIT_ELECTRA),
          MAX_PER_EPOCH_ACTIVATION_EXIT_CHURN_LIMIT:
            Base10.toString(cfg.MAX_PER_EPOCH_ACTIVATION_EXIT_CHURN_LIMIT),
          BLOB_SIDECAR_SUBNET_COUNT_ELECTRA:
            Base10.toString(cfg.BLOB_SIDECAR_SUBNET_COUNT_ELECTRA),
          MAX_BLOBS_PER_BLOCK_ELECTRA:
            Base10.toString(cfg.MAX_BLOBS_PER_BLOCK_ELECTRA),
          MAX_REQUEST_BLOB_SIDECARS_ELECTRA:
            Base10.toString(cfg.MAX_REQUEST_BLOB_SIDECARS_ELECTRA),

          NUMBER_OF_COLUMNS:
            Base10.toString(NUMBER_OF_COLUMNS.uint64),
          NUMBER_OF_CUSTODY_GROUPS:
            Base10.toString(cfg.NUMBER_OF_CUSTODY_GROUPS),
          DATA_COLUMN_SIDECAR_SUBNET_COUNT:
            Base10.toString(cfg.DATA_COLUMN_SIDECAR_SUBNET_COUNT),
          MAX_REQUEST_DATA_COLUMN_SIDECARS:
            Base10.toString(cfg.MAX_REQUEST_DATA_COLUMN_SIDECARS),
          SAMPLES_PER_SLOT:
            Base10.toString(cfg.SAMPLES_PER_SLOT),
          CUSTODY_REQUIREMENT:
            Base10.toString(cfg.CUSTODY_REQUIREMENT),
          VALIDATOR_CUSTODY_REQUIREMENT:
            Base10.toString(cfg.VALIDATOR_CUSTODY_REQUIREMENT),
          BALANCE_PER_ADDITIONAL_CUSTODY_GROUP:
            Base10.toString(cfg.BALANCE_PER_ADDITIONAL_CUSTODY_GROUP),
          BLOB_SCHEDULE:
            restBlobSchedule,
          MIN_EPOCHS_FOR_DATA_COLUMN_SIDECARS_REQUESTS:
            Base10.toString(cfg.MIN_EPOCHS_FOR_DATA_COLUMN_SIDECARS_REQUESTS),

          MIN_BUILDER_WITHDRAWABILITY_DELAY:
            Base10.toString(cfg.MIN_BUILDER_WITHDRAWABILITY_DELAY),
          MAX_REQUEST_PAYLOADS:
            Base10.toString(MAX_REQUEST_PAYLOADS.uint64),

          CONFIRMATION_BYZANTINE_THRESHOLD:
            Base10.toString(cfg.CONFIRMATION_BYZANTINE_THRESHOLD),

          # https://github.com/ethereum/consensus-specs/blob/v1.4.0-alpha.3/specs/phase0/beacon-chain.md#constants
          # GENESIS_SLOT
          # GENESIS_EPOCH
          # FAR_FUTURE_EPOCH
          # BASE_REWARDS_PER_EPOCH
          # DEPOSIT_CONTRACT_TREE_DEPTH
          # JUSTIFICATION_BITS_LENGTH
          # ENDIANNESS
          BLS_WITHDRAWAL_PREFIX:
            to0xHex([BLS_WITHDRAWAL_PREFIX]),
          ETH1_ADDRESS_WITHDRAWAL_PREFIX:
            to0xHex([ETH1_ADDRESS_WITHDRAWAL_PREFIX]),
          DOMAIN_BEACON_PROPOSER:
            to0xHex(DOMAIN_BEACON_PROPOSER.data),
          DOMAIN_BEACON_ATTESTER:
            to0xHex(DOMAIN_BEACON_ATTESTER.data),
          DOMAIN_RANDAO:
            to0xHex(DOMAIN_RANDAO.data),
          DOMAIN_DEPOSIT:
            to0xHex(DOMAIN_DEPOSIT.data),
          DOMAIN_VOLUNTARY_EXIT:
            to0xHex(DOMAIN_VOLUNTARY_EXIT.data),
          DOMAIN_SELECTION_PROOF:
            to0xHex(DOMAIN_SELECTION_PROOF.data),
          DOMAIN_AGGREGATE_AND_PROOF:
            to0xHex(DOMAIN_AGGREGATE_AND_PROOF.data),

          # https://github.com/ethereum/consensus-specs/blob/v1.3.0/specs/altair/beacon-chain.md#constants
          TIMELY_SOURCE_FLAG_INDEX:
            Base10.toString(uint64(ord(TIMELY_SOURCE_FLAG_INDEX))),
          TIMELY_TARGET_FLAG_INDEX:
            Base10.toString(uint64(ord(TIMELY_TARGET_FLAG_INDEX))),
          TIMELY_HEAD_FLAG_INDEX:
            Base10.toString(uint64(ord(TIMELY_HEAD_FLAG_INDEX))),
          TIMELY_SOURCE_WEIGHT:
            Base10.toString(uint64(TIMELY_SOURCE_WEIGHT)),
          TIMELY_TARGET_WEIGHT:
            Base10.toString(uint64(TIMELY_TARGET_WEIGHT)),
          TIMELY_HEAD_WEIGHT:
            Base10.toString(uint64(TIMELY_HEAD_WEIGHT)),
          SYNC_REWARD_WEIGHT:
            Base10.toString(uint64(SYNC_REWARD_WEIGHT)),
          PROPOSER_WEIGHT:
            Base10.toString(uint64(PROPOSER_WEIGHT)),
          WEIGHT_DENOMINATOR:
            Base10.toString(uint64(WEIGHT_DENOMINATOR)),
          DOMAIN_SYNC_COMMITTEE:
            to0xHex(DOMAIN_SYNC_COMMITTEE.data),
          DOMAIN_SYNC_COMMITTEE_SELECTION_PROOF:
            to0xHex(DOMAIN_SYNC_COMMITTEE_SELECTION_PROOF.data),
          DOMAIN_CONTRIBUTION_AND_PROOF:
            to0xHex(DOMAIN_CONTRIBUTION_AND_PROOF.data),
          # PARTICIPATION_FLAG_WEIGHTS

          # https://github.com/ethereum/consensus-specs/blob/v1.3.0/specs/capella/beacon-chain.md#domain-types
          DOMAIN_BLS_TO_EXECUTION_CHANGE:
            to0xHex(DOMAIN_BLS_TO_EXECUTION_CHANGE.data),

          # https://github.com/ethereum/consensus-specs/blob/v1.7.0-alpha.12/specs/gloas/beacon-chain.md#domains
          DOMAIN_BEACON_BUILDER:
            to0xHex(DOMAIN_BEACON_BUILDER.data),
          DOMAIN_PROPOSER_PREFERENCES:
            to0xHex(DOMAIN_PROPOSER_PREFERENCES.data),
          DOMAIN_PTC_ATTESTER:
            to0xHex(DOMAIN_PTC_ATTESTER.data),
          DOMAIN_BUILDER_DEPOSIT:
            to0xHex(DOMAIN_BUILDER_DEPOSIT.data),

          # https://github.com/ethereum/consensus-specs/blob/v1.3.0/specs/phase0/validator.md#constants
          TARGET_AGGREGATORS_PER_COMMITTEE:
            Base10.toString(TARGET_AGGREGATORS_PER_COMMITTEE),

          # https://github.com/ethereum/consensus-specs/blob/v1.4.0-beta.1/specs/altair/validator.md#constants
          TARGET_AGGREGATORS_PER_SYNC_SUBCOMMITTEE:
            Base10.toString(uint64(TARGET_AGGREGATORS_PER_SYNC_SUBCOMMITTEE)),
          SYNC_COMMITTEE_SUBNET_COUNT:
            Base10.toString(uint64(SYNC_COMMITTEE_SUBNET_COUNT)),

          # https://github.com/ethereum/consensus-specs/blob/v1.5.0-beta.1/specs/electra/beacon-chain.md
          UNSET_DEPOSIT_REQUESTS_START_INDEX:
            Base10.toString(UNSET_DEPOSIT_REQUESTS_START_INDEX),
          FULL_EXIT_REQUEST_AMOUNT:
            Base10.toString(FULL_EXIT_REQUEST_AMOUNT),
          COMPOUNDING_WITHDRAWAL_PREFIX:
            to0xHex([byte(COMPOUNDING_WITHDRAWAL_PREFIX)]),
          DEPOSIT_REQUEST_TYPE:
            to0xHex([byte(DEPOSIT_REQUEST_TYPE)]),
          WITHDRAWAL_REQUEST_TYPE:
            to0xHex([byte(WITHDRAWAL_REQUEST_TYPE)]),
          CONSOLIDATION_REQUEST_TYPE:
            to0xHex([byte(CONSOLIDATION_REQUEST_TYPE)]),
          BUILDER_DEPOSIT_REQUEST_TYPE:
            to0xHex([byte(BUILDER_DEPOSIT_REQUEST_TYPE)]),
          BUILDER_EXIT_REQUEST_TYPE:
            to0xHex([byte(BUILDER_EXIT_REQUEST_TYPE)]),
          VALIDATOR_PQ_REGISTRATION_REQUEST_TYPE:
            to0xHex([byte(VALIDATOR_PQ_REGISTRATION_REQUEST_TYPE)]),
          BUILDER_PQ_REGISTRATION_REQUEST_TYPE:
            to0xHex([byte(BUILDER_PQ_REGISTRATION_REQUEST_TYPE)]),
          MIN_ACTIVATION_BALANCE:
            Base10.toString(uint64(MIN_ACTIVATION_BALANCE)),
          MAX_EFFECTIVE_BALANCE_ELECTRA:
            Base10.toString(MAX_EFFECTIVE_BALANCE_ELECTRA),
          MIN_SLASHING_PENALTY_QUOTIENT_ELECTRA:
            Base10.toString(MIN_SLASHING_PENALTY_QUOTIENT_ELECTRA),
          WHISTLEBLOWER_REWARD_QUOTIENT_ELECTRA:
            Base10.toString(WHISTLEBLOWER_REWARD_QUOTIENT_ELECTRA),
          PENDING_DEPOSITS_LIMIT:
            Base10.toString(PENDING_DEPOSITS_LIMIT),
          PENDING_PARTIAL_WITHDRAWALS_LIMIT:
            Base10.toString(PENDING_PARTIAL_WITHDRAWALS_LIMIT),
          PENDING_CONSOLIDATIONS_LIMIT:
            Base10.toString(PENDING_CONSOLIDATIONS_LIMIT),
          MAX_ATTESTER_SLASHINGS_ELECTRA:
            Base10.toString(MAX_ATTESTER_SLASHINGS_ELECTRA),
          MAX_ATTESTATIONS_ELECTRA:
            Base10.toString(MAX_ATTESTATIONS_ELECTRA),
          MAX_DEPOSIT_REQUESTS_PER_PAYLOAD:
            Base10.toString(uint64(MAX_DEPOSIT_REQUESTS_PER_PAYLOAD)),
          MAX_WITHDRAWAL_REQUESTS_PER_PAYLOAD:
            Base10.toString(uint64(MAX_WITHDRAWAL_REQUESTS_PER_PAYLOAD)),
          MAX_CONSOLIDATION_REQUESTS_PER_PAYLOAD:
            Base10.toString(uint64(MAX_CONSOLIDATION_REQUESTS_PER_PAYLOAD)),
          MAX_PENDING_PARTIALS_PER_WITHDRAWALS_SWEEP:
            Base10.toString(uint64(MAX_PENDING_PARTIALS_PER_WITHDRAWALS_SWEEP)),
          MAX_PENDING_DEPOSITS_PER_EPOCH:
            Base10.toString(uint64(MAX_PENDING_DEPOSITS_PER_EPOCH)),
          KZG_COMMITMENTS_INCLUSION_PROOF_DEPTH:
            Base10.toString(KZG_COMMITMENTS_INCLUSION_PROOF_DEPTH),
          FIELD_ELEMENTS_PER_CELL:
            Base10.toString(FIELD_ELEMENTS_PER_CELL),
          FIELD_ELEMENTS_PER_EXT_BLOB:
            Base10.toString(fulu_preset.FIELD_ELEMENTS_PER_EXT_BLOB),
          CELLS_PER_EXT_BLOB:
            Base10.toString(uint64(fulu_preset.CELLS_PER_EXT_BLOB)),

          # https://github.com/ethereum/consensus-specs/blob/v1.7.0-alpha.12/specs/gloas/beacon-chain.md#constants
          PTC_SIZE:
            Base10.toString(uint64(PTC_SIZE)),
          MAX_PAYLOAD_ATTESTATIONS:
            Base10.toString(uint64(MAX_PAYLOAD_ATTESTATIONS)),
          MAX_BUILDER_DEPOSIT_REQUESTS_PER_PAYLOAD:
            Base10.toString(uint64(MAX_BUILDER_DEPOSIT_REQUESTS_PER_PAYLOAD)),
          MAX_BUILDER_EXIT_REQUESTS_PER_PAYLOAD:
            Base10.toString(uint64(MAX_BUILDER_EXIT_REQUESTS_PER_PAYLOAD)),
          MAX_BUILDERS_PER_WITHDRAWALS_SWEEP:
            Base10.toString(uint64(MAX_BUILDERS_PER_WITHDRAWALS_SWEEP)),
          CHURN_LIMIT_QUOTIENT_GLOAS:
            Base10.toString(cfg.CHURN_LIMIT_QUOTIENT_GLOAS),
          CONSOLIDATION_CHURN_LIMIT_QUOTIENT:
            Base10.toString(cfg.CONSOLIDATION_CHURN_LIMIT_QUOTIENT),
          MAX_PER_EPOCH_ACTIVATION_CHURN_LIMIT_GLOAS:
            Base10.toString(cfg.MAX_PER_EPOCH_ACTIVATION_CHURN_LIMIT_GLOAS),

          # https://github.com/ethereum/consensus-specs/blob/02c6914d339734be9aacc6c1cb627970b27c4cd4/specs/heze/beacon-chain.md#presets
          MAX_VALIDATOR_PQ_REGISTRATION_REQUESTS_PER_PAYLOAD:
            Base10.toString(
              uint64(MAX_VALIDATOR_PQ_REGISTRATION_REQUESTS_PER_PAYLOAD)),
          MAX_BUILDER_PQ_REGISTRATION_REQUESTS_PER_PAYLOAD:
            Base10.toString(
              uint64(MAX_BUILDER_PQ_REGISTRATION_REQUESTS_PER_PAYLOAD)),
        )
      )
    cachedDepositContract =
      RestApiResponse.prepareJsonResponse(
        (
          chain_id: $cfg.DEPOSIT_CHAIN_ID,
          address: $cfg.DEPOSIT_CONTRACT_ADDRESS
        )
      )

  # https://ethereum.github.io/beacon-APIs/#/Config/getForkSchedule
  router.api2(MethodGet,
             "/eth/v1/config/fork_schedule") do () -> RestApiResponse:
    RestApiResponse.response(cachedForkSchedule, Http200, "application/json")

  # https://ethereum.github.io/beacon-APIs/#/Config/getSpec
  router.api2(MethodGet,
             "/eth/v1/config/spec") do () -> RestApiResponse:
    RestApiResponse.response(cachedConfigSpec, Http200, "application/json")

  # https://ethereum.github.io/beacon-APIs/#/Config/getDepositContract
  router.api2(MethodGet,
             "/eth/v1/config/deposit_contract") do () -> RestApiResponse:
    RestApiResponse.response(cachedDepositContract, Http200, "application/json")
