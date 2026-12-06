# beacon_chain
# Copyright (c) 2018-2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

import
  std/[parseutils, tables, typetraits],
  chronos/timer,
  stew/[byteutils], stint, eth/common/addresses as eth,
  ./datatypes/constants

from std/algorithm import sort
from std/strutils import split, splitLines, startsWith, strip, `%`

export constants
export stint, eth

const
  # https://github.com/ethereum/consensus-specs/blob/v1.4.0-beta.6/specs/phase0/beacon-chain.md#withdrawal-prefixes
  BLS_WITHDRAWAL_PREFIX*: byte = 0
  ETH1_ADDRESS_WITHDRAWAL_PREFIX*: byte = 1

  # Constants from `validator.md` not covered by config/presets in the spec
  TARGET_AGGREGATORS_PER_COMMITTEE*: uint64 = 16

  # Not used anywhere; only for network preset checking
  MESSAGE_DOMAIN_INVALID_SNAPPY*: array[4, byte] = [0x00, 0x00, 0x00, 0x00]
  MESSAGE_DOMAIN_VALID_SNAPPY*: array[4, byte] = [0x01, 0x00, 0x00, 0x00]

  MAX_SUPPORTED_REQUEST_BLOB_SIDECARS*: uint64 = 1152

  MAX_SUPPORTED_REQUEST_INCLUSION_LIST*: uint64 = 16

type TimeParams* = object
  SLOT_DURATION*: Duration
  PROPOSER_REORG_CUTOFF_BPS*: uint16
  ATTESTATION_DUE_BPS*: uint16
  AGGREGATE_DUE_BPS*: uint16
  SYNC_MESSAGE_DUE_BPS*: uint16
  CONTRIBUTION_DUE_BPS*: uint16
  ATTESTATION_DUE_BPS_GLOAS*: uint16
  AGGREGATE_DUE_BPS_GLOAS*: uint16
  SYNC_MESSAGE_DUE_BPS_GLOAS*: uint16
  CONTRIBUTION_DUE_BPS_GLOAS*: uint16
  PAYLOAD_DUE_BPS*: uint16
  PAYLOAD_ATTESTATION_DUE_BPS*: uint16
  INCLUSION_LIST_DUE_BPS*: uint16
  AGGREGATION_CUTOFF_BPS*: uint16
  AGGREGATE_DUE_BPS_PQ*: uint16
  AGGREGATOR_DELAY_BPS*: uint16

const
  MIN_SLOT_DURATION* = seconds(1)
  MAX_SLOT_DURATION* = seconds(Duration.high.seconds)
  MAX_BPS* = 10_000'u16

  # Assumed maximum percentage of Byzantine validators among the validator set
  CONFIRMATION_BYZANTINE_THRESHOLD_RANGE* = 0'u64 .. 25'u64

func isValid*(timeParams: TimeParams): bool =
  # /!\ Keep in sync with `readRuntimeConfig`
  timeParams.SLOT_DURATION in
    MIN_SLOT_DURATION .. MAX_SLOT_DURATION and
  timeParams.PROPOSER_REORG_CUTOFF_BPS in
    0'u16 ..< MAX_BPS and
  timeParams.ATTESTATION_DUE_BPS in
    timeParams.PROPOSER_REORG_CUTOFF_BPS ..< MAX_BPS and
  timeParams.AGGREGATE_DUE_BPS in
    timeParams.ATTESTATION_DUE_BPS ..< MAX_BPS and
  timeParams.SYNC_MESSAGE_DUE_BPS ==
    timeParams.ATTESTATION_DUE_BPS and
  timeParams.CONTRIBUTION_DUE_BPS ==
    timeParams.AGGREGATE_DUE_BPS and
  timeParams.ATTESTATION_DUE_BPS_GLOAS in
    timeParams.PROPOSER_REORG_CUTOFF_BPS ..< MAX_BPS and
  timeParams.AGGREGATE_DUE_BPS_GLOAS in
    timeParams.ATTESTATION_DUE_BPS_GLOAS ..< MAX_BPS and
  timeParams.SYNC_MESSAGE_DUE_BPS_GLOAS ==
    timeParams.ATTESTATION_DUE_BPS_GLOAS and
  timeParams.CONTRIBUTION_DUE_BPS_GLOAS ==
    timeParams.AGGREGATE_DUE_BPS_GLOAS and
  timeParams.PAYLOAD_ATTESTATION_DUE_BPS in
    timeParams.AGGREGATE_DUE_BPS_GLOAS ..< MAX_BPS and
  timeParams.INCLUSION_LIST_DUE_BPS in
    0'u16 ..< MAX_BPS and
  timeParams.AGGREGATION_CUTOFF_BPS in
    timeParams.ATTESTATION_DUE_BPS_GLOAS ..< MAX_BPS and
  timeParams.AGGREGATE_DUE_BPS_PQ in
    timeParams.AGGREGATION_CUTOFF_BPS ..< MAX_BPS and
  timeParams.AGGREGATOR_DELAY_BPS in
    0'u16 ..< MAX_BPS

type
  Version* = distinct array[4, byte]

  Eth1Address* = eth.Address

  # https://github.com/ethereum/consensus-specs/blob/v1.6.0-alpha.3/specs/fulu/beacon-chain.md#new-blobparameters
  BlobParameters* = object
    EPOCH*: Epoch
    MAX_BLOBS_PER_BLOCK*: uint64

  RuntimeConfig* = object
    ## https://github.com/ethereum/consensus-specs/tree/v1.5.0-beta.2/configs
    PRESET_BASE*: string
    CONFIG_NAME*: string

    # Transition
    TERMINAL_TOTAL_DIFFICULTY*: UInt256
    TERMINAL_BLOCK_HASH*: Hash32
    TERMINAL_BLOCK_HASH_ACTIVATION_EPOCH*: Epoch  # Not actively used, but part of the spec

    # Genesis
    MIN_GENESIS_ACTIVE_VALIDATOR_COUNT*: uint64
    MIN_GENESIS_TIME*: uint64
    GENESIS_FORK_VERSION*: Version
    GENESIS_DELAY*: uint64

    # Forking
    ALTAIR_FORK_VERSION*: Version
    ALTAIR_FORK_EPOCH*: Epoch
    BELLATRIX_FORK_VERSION*: Version
    BELLATRIX_FORK_EPOCH*: Epoch
    CAPELLA_FORK_VERSION*: Version
    CAPELLA_FORK_EPOCH*: Epoch
    DENEB_FORK_VERSION*: Version
    DENEB_FORK_EPOCH*: Epoch
    ELECTRA_FORK_VERSION*: Version
    ELECTRA_FORK_EPOCH*: Epoch
    FULU_FORK_VERSION*: Version
    FULU_FORK_EPOCH*: Epoch
    GLOAS_FORK_VERSION*: Version
    GLOAS_FORK_EPOCH*: Epoch
    PQ_FORK_VERSION*: Version
    PQ_FORK_EPOCH*: Epoch
    HEZE_FORK_VERSION*: Version
    HEZE_FORK_EPOCH*: Epoch

    # Time parameters
    timeParams*: TimeParams
    SECONDS_PER_ETH1_BLOCK*: uint64
    MIN_VALIDATOR_WITHDRAWABILITY_DELAY*: uint64
    MIN_BUILDER_WITHDRAWABILITY_DELAY*: uint64
    UNREGISTERED_VALIDATOR_WITHDRAWABILITY_DELAY*: uint64
    X_MAX_COMMITTEE_COUNT_PER_SLOT*: uint64
    X_COMMITTEE_COUNTS*: seq[uint64]
      ## Committee counts per slot, eight epochs each from genesis, then
      ## from the first one again; empty for the static rule
      ## Temporary and only for testing: a devnet lowers it to put its
      ## validators into fewer, larger committees
    SHARD_COMMITTEE_PERIOD*: uint64
    ETH1_FOLLOW_DISTANCE*: uint64

    # Validator cycle
    INACTIVITY_SCORE_BIAS*: uint64
    INACTIVITY_SCORE_RECOVERY_RATE*: uint64
    EJECTION_BALANCE*: uint64
    MIN_PER_EPOCH_CHURN_LIMIT*: uint64
    CHURN_LIMIT_QUOTIENT*: uint64
    MAX_PER_EPOCH_ACTIVATION_CHURN_LIMIT*: uint64

    # Fork choice
    # TODO PROPOSER_SCORE_BOOST*: uint64
    REORG_HEAD_WEIGHT_THRESHOLD*: uint64
    # TODO REORG_PARENT_WEIGHT_THRESHOLD*: uint64
    REORG_MAX_EPOCHS_SINCE_FINALIZATION*: uint64

    # Deposit contract
    DEPOSIT_CHAIN_ID*: uint64
    DEPOSIT_NETWORK_ID*: uint64
    DEPOSIT_CONTRACT_ADDRESS*: Eth1Address

    # Networking
    # TODO MAX_PAYLOAD_SIZE*: uint64
    MAX_REQUEST_BLOCKS*: uint64
    EPOCHS_PER_SUBNET_SUBSCRIPTION*: uint64
    MIN_EPOCHS_FOR_BLOCK_REQUESTS*: uint64
    ATTESTATION_PROPAGATION_SLOT_RANGE*: uint64
    MAXIMUM_GOSSIP_CLOCK_DISPARITY*: uint64
    # TODO MESSAGE_DOMAIN_INVALID_SNAPPY*: array[4, byte]
    # TODO MESSAGE_DOMAIN_VALID_SNAPPY*: array[4, byte]
    SUBNETS_PER_NODE*: uint64
    # TODO ATTESTATION_SUBNET_COUNT*: uint64
    # TODO ATTESTATION_SUBNET_EXTRA_BITS*: uint64
    # TODO ATTESTATION_SUBNET_PREFIX_BITS*: uint64

    # Deneb
    # TODO MAX_REQUEST_BLOCKS_DENEB*: uint64
    MIN_EPOCHS_FOR_BLOB_SIDECARS_REQUESTS*: uint64
    BLOB_SIDECAR_SUBNET_COUNT*: uint64
    MAX_BLOBS_PER_BLOCK*: uint64
    MAX_REQUEST_BLOB_SIDECARS*: uint64

    # Electra
    MIN_PER_EPOCH_CHURN_LIMIT_ELECTRA*: uint64
    MAX_PER_EPOCH_ACTIVATION_EXIT_CHURN_LIMIT*: uint64
    BLOB_SIDECAR_SUBNET_COUNT_ELECTRA*: uint64
    MAX_BLOBS_PER_BLOCK_ELECTRA*: uint64
    MAX_REQUEST_BLOB_SIDECARS_ELECTRA*: uint64

    # Fulu
    NUMBER_OF_CUSTODY_GROUPS*: uint64
    DATA_COLUMN_SIDECAR_SUBNET_COUNT*: uint64
    MAX_REQUEST_DATA_COLUMN_SIDECARS*: uint64
    SAMPLES_PER_SLOT*: uint64
    CUSTODY_REQUIREMENT*: uint64
    VALIDATOR_CUSTODY_REQUIREMENT*: uint64
    BALANCE_PER_ADDITIONAL_CUSTODY_GROUP*: uint64
    MIN_EPOCHS_FOR_DATA_COLUMN_SIDECARS_REQUESTS*: uint64
    BLOB_SCHEDULE*: seq[BlobParameters]

    # Gloas
    CHURN_LIMIT_QUOTIENT_GLOAS*: uint64
    CONSOLIDATION_CHURN_LIMIT_QUOTIENT*: uint64
    MAX_PER_EPOCH_ACTIVATION_CHURN_LIMIT_GLOAS*: uint64
    MIN_TRANSACTION_GAS*: uint64 # todo: expose in API

    # Heze
    MAX_REQUEST_INCLUSION_LIST*: uint64
    MAX_TRANSACTIONS_BYTES_PER_INCLUSION_LIST*: uint64

    # Fast Confirmation Rule
    CONFIRMATION_BYZANTINE_THRESHOLD*: uint64

  PresetFile* = object
    values*: Table[string, string]
    missingValues*: seq[string]

  PresetFileError* = object of CatchableError
  PresetIncompatibleError* = object of CatchableError

func gossipClockDisparityDuration*(
    cfg: RuntimeConfig): Duration {.inline.} =
  milliseconds(cfg.MAXIMUM_GOSSIP_CLOCK_DISPARITY.int64)

const
  const_preset* {.strdefine.} = "mainnet"

  # No-longer used values from legacy config files, or quirks of BPO parsing
  ignoredValues = [
    "TERMINAL_BLOCK_HASH",  # legacy transition value; no longer consumed
    "TTFB_TIMEOUT",  # https://github.com/ethereum/consensus-specs/pull/4532
    "RESP_TIMEOUT",  # https://github.com/ethereum/consensus-specs/pull/4532
    "    MAX_BLOBS_PER_BLOCK",         # parsed separately
    "  - EPOCH",                       # parsed separately
  ]

when const_preset == "mainnet":
  import ./presets/mainnet
  export mainnet

  # The default run-time config specifies the default configuration values
  # that will be used if a particular run-time config is missing specific
  # confugration values (which will be then taken from this config object).
  # It mostly matches the mainnet config with the exception of few properties
  # such as `CONFIG_NAME`, `TERMINAL_TOTAL_DIFFICULTY`, `*_FORK_EPOCH`, etc
  # which must be effectively overriden in all network (including mainnet).
  const defaultRuntimeConfig* = RuntimeConfig(
    # Mainnet config

    # Extends the mainnet preset
    PRESET_BASE: "mainnet",

    # Free-form short name of the network that this configuration applies to - known
    # canonical network names include:
    # * 'mainnet' - there can be only one
    # * 'sepolia' - testnet
    # * 'holesky' - testnet
    # * 'hoodi' - testnet
    # Must match the regex: [a-z0-9\-]
    CONFIG_NAME: "",

    # Transition
    # ---------------------------------------------------------------
    # TBD, 2**256-2**10 is a placeholder
    TERMINAL_TOTAL_DIFFICULTY:
      u256"115792089237316195423570985008687907853269984665640564039457584007913129638912",
    # By default, don't use these params
    TERMINAL_BLOCK_HASH:
      hash32"0x0000000000000000000000000000000000000000000000000000000000000000",

    # Genesis
    # ---------------------------------------------------------------
    # `2**14` (= 16,384)
    MIN_GENESIS_ACTIVE_VALIDATOR_COUNT: 16384,
    # Dec 1, 2020, 12pm UTC
    MIN_GENESIS_TIME: 1606824000,
    # Mainnet initial fork version, recommend altering for testnets
    GENESIS_FORK_VERSION: Version [byte 0x00, 0x00, 0x00, 0x00],
    # 604800 seconds (7 days)
    GENESIS_DELAY: 604800,

    # Forking
    # ---------------------------------------------------------------
    # Some forks are disabled for now:
    #  - These may be re-assigned to another fork-version later
    #  - Temporarily set to max uint64 value: 2**64 - 1

    # Altair
    ALTAIR_FORK_VERSION: Version [byte 0x01, 0x00, 0x00, 0x00],
    ALTAIR_FORK_EPOCH: FAR_FUTURE_EPOCH,
    # Bellatrix
    BELLATRIX_FORK_VERSION: Version [byte 0x02, 0x00, 0x00, 0x00],
    BELLATRIX_FORK_EPOCH: FAR_FUTURE_EPOCH,
    # Capella
    CAPELLA_FORK_VERSION: Version [byte 0x03, 0x00, 0x00, 0x00],
    CAPELLA_FORK_EPOCH: FAR_FUTURE_EPOCH,
    # Deneb
    DENEB_FORK_VERSION: Version [byte 0x04, 0x00, 0x00, 0x00],
    DENEB_FORK_EPOCH: FAR_FUTURE_EPOCH,
    # Electra
    ELECTRA_FORK_VERSION: Version [byte 0x05, 0x00, 0x00, 0x00],
    ELECTRA_FORK_EPOCH: FAR_FUTURE_EPOCH,
    # Fulu
    FULU_FORK_VERSION: Version [byte 0x06, 0x00, 0x00, 0x00],
    FULU_FORK_EPOCH: FAR_FUTURE_EPOCH,
    # Gloas
    GLOAS_FORK_VERSION: Version [byte 0x07, 0x00, 0x00, 0x00],
    GLOAS_FORK_EPOCH: FAR_FUTURE_EPOCH,
    # PQ
    PQ_FORK_VERSION: Version [byte 0xe0, 0x00, 0x00, 0x00],
    PQ_FORK_EPOCH: FAR_FUTURE_EPOCH,
    # Heze
    HEZE_FORK_VERSION: Version [byte 0x08, 0x00, 0x00, 0x00],
    HEZE_FORK_EPOCH: FAR_FUTURE_EPOCH,

    # Time parameters
    # ---------------------------------------------------------------
    timeParams: TimeParams(
      # 12000 milliseconds
      SLOT_DURATION: milliseconds(12000),

      # 1667 basis points, ~17% of SLOT_DURATION_MS
      PROPOSER_REORG_CUTOFF_BPS: 1667,
      # 3333 basis points, ~33% of SLOT_DURATION_MS
      ATTESTATION_DUE_BPS: 3333,
      # 6667 basis points, ~67% of SLOT_DURATION_MS
      AGGREGATE_DUE_BPS: 6667,

      # Altair
      # 3333 basis points, ~33% of SLOT_DURATION_MS
      SYNC_MESSAGE_DUE_BPS: 3333,
      # 6667 basis points, ~67% of SLOT_DURATION_MS
      CONTRIBUTION_DUE_BPS: 6667,

      # Gloas
      # 2500 basis points, ~25% of SLOT_DURATION_MS
      ATTESTATION_DUE_BPS_GLOAS: 2500,
      # 5000 basis points, ~50% of SLOT_DURATION_MS
      AGGREGATE_DUE_BPS_GLOAS: 5000,
      # 2500 basis points, ~25% of SLOT_DURATION_MS
      SYNC_MESSAGE_DUE_BPS_GLOAS: 2500,
      # 5000 basis points, ~50% of SLOT_DURATION_MS
      CONTRIBUTION_DUE_BPS_GLOAS: 5000,
      # 5000 basis points, ~50% of SLOT_DURATION_MS
      PAYLOAD_DUE_BPS: 5000,
      # 7500 basis points, ~75% of SLOT_DURATION_MS
      PAYLOAD_ATTESTATION_DUE_BPS: 7500,
      # 6667 basis points, ~67% of SLOT_DURATION_MS
      INCLUSION_LIST_DUE_BPS: 6667,

      # PQ
      # 4000 basis points, 40% of SLOT_DURATION_MS
      AGGREGATION_CUTOFF_BPS: 4000,
      # 6000 basis points, 60% of SLOT_DURATION_MS
      AGGREGATE_DUE_BPS_PQ: 6000,
      # 500 basis points, 5% of SLOT_DURATION_MS
      AGGREGATOR_DELAY_BPS: 500),

    # 14 (estimate from Eth1 mainnet)
    SECONDS_PER_ETH1_BLOCK: 14,
    # 2**8 (= 256) epochs ~27 hours
    MIN_VALIDATOR_WITHDRAWABILITY_DELAY: 256,
    # 2**6 (= 64) epochs
    MIN_BUILDER_WITHDRAWABILITY_DELAY: 64,
    # 2**14 (= 16,384) epochs
    UNREGISTERED_VALIDATOR_WITHDRAWABILITY_DELAY: 16384,
    # `MAX_COMMITTEES_PER_SLOT_PQ` committees, temporary and only for testing
    X_MAX_COMMITTEE_COUNT_PER_SLOT: MAX_COMMITTEES_PER_SLOT_PQ,
    # 2**8 (= 256) epochs ~27 hours
    SHARD_COMMITTEE_PERIOD: 256,
    # 2**11 (= 2,048) Eth1 blocks ~8 hours
    ETH1_FOLLOW_DISTANCE: 2048,

    # Validator cycle
    # ---------------------------------------------------------------
    # 2**2 (= 4)
    INACTIVITY_SCORE_BIAS: 4,
    # 2**4 (= 16)
    INACTIVITY_SCORE_RECOVERY_RATE: 16,
    # 2**4 * 10**9 (= 16,000,000,000) Gwei
    EJECTION_BALANCE: 16000000000'u64,
    # 2**2 (= 4)
    MIN_PER_EPOCH_CHURN_LIMIT: 4,
    # 2**16 (= 65,536)
    CHURN_LIMIT_QUOTIENT: 65536,
    # [New in Deneb:EIP7514] 2**3 (= 8)
    MAX_PER_EPOCH_ACTIVATION_CHURN_LIMIT: 8,

    # Fork choice
    # ---------------------------------------------------------------
    REORG_HEAD_WEIGHT_THRESHOLD: 20,
    REORG_MAX_EPOCHS_SINCE_FINALIZATION: 2,

    # Deposit contract
    # ---------------------------------------------------------------
    # Ethereum PoW Mainnet
    DEPOSIT_CHAIN_ID: 1,
    DEPOSIT_NETWORK_ID: 1,
    DEPOSIT_CONTRACT_ADDRESS: default(Eth1Address),

    # Networking
    # ---------------------------------------------------------------
    # `10 * 2**20` (= 10485760, 10 MiB)
    # TODO MAX_PAYLOAD_SIZE: 10485760,
    # `2**10` (= 1024)
    MAX_REQUEST_BLOCKS: 1024,
    # `2**8` (= 256)
    EPOCHS_PER_SUBNET_SUBSCRIPTION: 256,
    # `MIN_VALIDATOR_WITHDRAWABILITY_DELAY + CHURN_LIMIT_QUOTIENT // 2` (= 33024, ~5 months)
    MIN_EPOCHS_FOR_BLOCK_REQUESTS: 33024,
    ATTESTATION_PROPAGATION_SLOT_RANGE: 32,
    # 500ms
    MAXIMUM_GOSSIP_CLOCK_DISPARITY: 500,
    # TODO MESSAGE_DOMAIN_INVALID_SNAPPY: [byte 0x00, 0x00, 0x00, 0x00],
    # TODO MESSAGE_DOMAIN_VALID_SNAPPY: [byte 0x01, 0x00, 0x00, 0x00],
    # 2 subnets per node
    SUBNETS_PER_NODE: 2,
    # 2**8 (= 64)
    # TODO ATTESTATION_SUBNET_COUNT: 64,
    # TODO ATTESTATION_SUBNET_EXTRA_BITS: 0,
    # ceillog2(ATTESTATION_SUBNET_COUNT) + ATTESTATION_SUBNET_EXTRA_BITS
    # TODO ATTESTATION_SUBNET_PREFIX_BITS: 6,

    # Deneb
    # `2**7` (=128)
    # TODO MAX_REQUEST_BLOCKS_DENEB: 128,
    # `2**12` (= 4096 epochs, ~18 days)
    MIN_EPOCHS_FOR_BLOB_SIDECARS_REQUESTS: 4096,
    # `6`
    BLOB_SIDECAR_SUBNET_COUNT: 6,
    # `uint64(6)`
    MAX_BLOBS_PER_BLOCK: 6,
    # MAX_REQUEST_BLOCKS_DENEB * MAX_BLOBS_PER_BLOCK
    MAX_REQUEST_BLOB_SIDECARS: 768,

    # Electra
    # 2**7 * 10**9 (= 128,000,000,000)
    MIN_PER_EPOCH_CHURN_LIMIT_ELECTRA: 128000000000'u64,
    # 2**8 * 10**9 (= 256,000,000,000)
    MAX_PER_EPOCH_ACTIVATION_EXIT_CHURN_LIMIT: 256000000000'u64,
    # `9`
    BLOB_SIDECAR_SUBNET_COUNT_ELECTRA: 9,
    # `uint64(9)`
    MAX_BLOBS_PER_BLOCK_ELECTRA: 9,
    # MAX_REQUEST_BLOCKS_DENEB * MAX_BLOBS_PER_BLOCK_ELECTRA
    MAX_REQUEST_BLOB_SIDECARS_ELECTRA: 1152,

    # Gloas
    # 2**15 (= 32,768)
    CHURN_LIMIT_QUOTIENT_GLOAS: 32768'u64,
    # 2**16 (= 65,536)
    CONSOLIDATION_CHURN_LIMIT_QUOTIENT: 65536'u64,
    # 2**8 * 10**9 (= 256,000,000,000)
    MAX_PER_EPOCH_ACTIVATION_CHURN_LIMIT_GLOAS: 256000000000'u64,
    # 2**12 (=4096)
    MIN_TRANSACTION_GAS: 4096'u64,

    # Fulu
    NUMBER_OF_CUSTODY_GROUPS: 128,
    DATA_COLUMN_SIDECAR_SUBNET_COUNT: 128,
    MAX_REQUEST_DATA_COLUMN_SIDECARS: 16384,
    SAMPLES_PER_SLOT: 8,
    CUSTODY_REQUIREMENT: 4,
    VALIDATOR_CUSTODY_REQUIREMENT: 8,
    BALANCE_PER_ADDITIONAL_CUSTODY_GROUP: 32000000000'u64,
    MIN_EPOCHS_FOR_DATA_COLUMN_SIDECARS_REQUESTS: 4096,

    # Heze
    # 2**4 (= 16)
    MAX_REQUEST_INCLUSION_LIST: 16,
    # 2**13 (= 8192) bytes
    MAX_TRANSACTIONS_BYTES_PER_INCLUSION_LIST: 8192,

    # Fast Confirmation Rule
    CONFIRMATION_BYZANTINE_THRESHOLD: 25,
  )

elif const_preset == "gnosis":
  import ./presets/gnosis
  export gnosis

  # The default run-time config specifies the default configuration values
  # that will be used if a particular run-time config is missing specific
  # confugration values (which will be then taken from this config object).
  # It mostly matches the gnosis config with the exception of few properties
  # such as `CONFIG_NAME`, `TERMINAL_TOTAL_DIFFICULTY`, `*_FORK_EPOCH`, etc
  # which must be effectively overriden in all network (including mainnet).
  const defaultRuntimeConfig* = RuntimeConfig(
    PRESET_BASE: "gnosis",

    # Free-form short name of the network that this configuration applies to - known
    # canonical network names include:
    # * 'gnosis' - there can be only one
    # * 'chiado' - testnet
    # Must match the regex: [a-z0-9\-]
    CONFIG_NAME: "",

    # Transition
    # ---------------------------------------------------------------
    # TBD, 2**256-2**10 is a placeholder
    TERMINAL_TOTAL_DIFFICULTY:
      u256"115792089237316195423570985008687907853269984665640564039457584007913129638912",
    # By default, don't use these params
    TERMINAL_BLOCK_HASH:
      hash32"0x0000000000000000000000000000000000000000000000000000000000000000",

    # Genesis
    # ---------------------------------------------------------------
    # `2**14` (= 16,384)
    MIN_GENESIS_ACTIVE_VALIDATOR_COUNT: 4096,
    # Dec 1, 2020, 12pm UTC
    MIN_GENESIS_TIME: 1638968400,
    # Mainnet initial fork version, recommend altering for testnets
    GENESIS_FORK_VERSION: Version [byte 0x00, 0x00, 0x00, 0x64],
    # 604800 seconds (7 days)
    GENESIS_DELAY: 604800,

    # Forking
    # ---------------------------------------------------------------
    # Some forks are disabled for now:
    #  - These may be re-assigned to another fork-version later
    #  - Temporarily set to max uint64 value: 2**64 - 1

    # Altair
    ALTAIR_FORK_VERSION: Version [byte 0x01, 0x00, 0x00, 0x64],
    ALTAIR_FORK_EPOCH: FAR_FUTURE_EPOCH,
    # Bellatrix
    BELLATRIX_FORK_VERSION: Version [byte 0x02, 0x00, 0x00, 0x64],
    BELLATRIX_FORK_EPOCH: FAR_FUTURE_EPOCH,
    # Capella
    CAPELLA_FORK_VERSION: Version [byte 0x03, 0x00, 0x00, 0x64],
    CAPELLA_FORK_EPOCH: FAR_FUTURE_EPOCH,
    # Deneb
    DENEB_FORK_VERSION: Version [byte 0x04, 0x00, 0x00, 0x64],
    DENEB_FORK_EPOCH: FAR_FUTURE_EPOCH,
    # Electra
    ELECTRA_FORK_VERSION: Version [byte 0x05, 0x00, 0x00, 0x64],
    ELECTRA_FORK_EPOCH: FAR_FUTURE_EPOCH,
    # Fulu
    FULU_FORK_VERSION: Version [byte 0x06, 0x00, 0x00, 0x64],
    FULU_FORK_EPOCH: FAR_FUTURE_EPOCH,
    # Gloas
    GLOAS_FORK_VERSION: Version [byte 0x07, 0x00, 0x00, 0x64],
    GLOAS_FORK_EPOCH: FAR_FUTURE_EPOCH,
    # PQ
    PQ_FORK_VERSION: Version [byte 0xe0, 0x00, 0x00, 0x64],
    PQ_FORK_EPOCH: FAR_FUTURE_EPOCH,
    # Heze
    HEZE_FORK_VERSION: Version [byte 0x08, 0x00, 0x00, 0x64],
    HEZE_FORK_EPOCH: FAR_FUTURE_EPOCH,

    # Time parameters
    # ---------------------------------------------------------------
    timeParams: TimeParams(
      # 5 seconds
      SLOT_DURATION: milliseconds(5000),

      # 1667 basis points, ~17% of SLOT_DURATION_MS
      PROPOSER_REORG_CUTOFF_BPS: 1667,
      # 3333 basis points, ~33% of SLOT_DURATION_MS
      ATTESTATION_DUE_BPS: 3333,
      # 6667 basis points, ~67% of SLOT_DURATION_MS
      AGGREGATE_DUE_BPS: 6667,

      # Altair
      # 3333 basis points, ~33% of SLOT_DURATION_MS
      SYNC_MESSAGE_DUE_BPS: 3333,
      # 6667 basis points, ~67% of SLOT_DURATION_MS
      CONTRIBUTION_DUE_BPS: 6667,

      # Gloas
      # 2500 basis points, ~25% of SLOT_DURATION_MS
      ATTESTATION_DUE_BPS_GLOAS: 2500,
      # 5000 basis points, ~50% of SLOT_DURATION_MS
      AGGREGATE_DUE_BPS_GLOAS: 5000,
      # 2500 basis points, ~25% of SLOT_DURATION_MS
      SYNC_MESSAGE_DUE_BPS_GLOAS: 2500,
      # 5000 basis points, ~50% of SLOT_DURATION_MS
      CONTRIBUTION_DUE_BPS_GLOAS: 5000,
      # 5000 basis points, ~50% of SLOT_DURATION_MS
      PAYLOAD_DUE_BPS: 5000,
      # 7500 basis points, ~75% of SLOT_DURATION_MS
      PAYLOAD_ATTESTATION_DUE_BPS: 7500,
      # 6667 basis points, ~67% of SLOT_DURATION_MS
      INCLUSION_LIST_DUE_BPS: 6667,

      # PQ
      # 4000 basis points, 40% of SLOT_DURATION_MS
      AGGREGATION_CUTOFF_BPS: 4000,
      # 6000 basis points, 60% of SLOT_DURATION_MS
      AGGREGATE_DUE_BPS_PQ: 6000,
      # 500 basis points, 5% of SLOT_DURATION_MS
      AGGREGATOR_DELAY_BPS: 500),

    # 14 (estimate from Eth1 mainnet)
    SECONDS_PER_ETH1_BLOCK: 5,
    # 2**8 (= 256) epochs ~27 hours
    MIN_VALIDATOR_WITHDRAWABILITY_DELAY: 256,
    # 2**6 (= 64) epochs
    MIN_BUILDER_WITHDRAWABILITY_DELAY: 64,
    # 2**14 (= 16,384) epochs
    UNREGISTERED_VALIDATOR_WITHDRAWABILITY_DELAY: 16384,
    # `MAX_COMMITTEES_PER_SLOT_PQ` committees, temporary and only for testing
    X_MAX_COMMITTEE_COUNT_PER_SLOT: MAX_COMMITTEES_PER_SLOT_PQ,
    # 2**8 (= 256) epochs ~27 hours
    SHARD_COMMITTEE_PERIOD: 256,
    # 2**11 (= 2,048) Eth1 blocks ~8 hours
    ETH1_FOLLOW_DISTANCE: 2048,


    # Validator cycle
    # ---------------------------------------------------------------
    # 2**2 (= 4)
    INACTIVITY_SCORE_BIAS: 4,
    # 2**4 (= 16)
    INACTIVITY_SCORE_RECOVERY_RATE: 16,
    # 2**4 * 10**9 (= 16,000,000,000) Gwei
    EJECTION_BALANCE: 16000000000'u64,
    # 2**2 (= 4)
    MIN_PER_EPOCH_CHURN_LIMIT: 4,
    # 2**16 (= 65,536)
    CHURN_LIMIT_QUOTIENT: 4096,
    # [New in Deneb:EIP7514] 2**3 (= 8)
    MAX_PER_EPOCH_ACTIVATION_CHURN_LIMIT: 8,

    # Fork choice
    # ---------------------------------------------------------------
    REORG_HEAD_WEIGHT_THRESHOLD: 20,
    REORG_MAX_EPOCHS_SINCE_FINALIZATION: 2,

    # Deposit contract
    # ---------------------------------------------------------------
    # Gnosis PoW Mainnet
    DEPOSIT_CHAIN_ID: 100,
    DEPOSIT_NETWORK_ID: 100,
    DEPOSIT_CONTRACT_ADDRESS: default(Eth1Address),

    # Networking
    # ---------------------------------------------------------------
    # `10 * 2**20` (= 10485760, 10 MiB)
    # TODO MAX_PAYLOAD_SIZE: 10485760,
    # `2**10` (= 1024)
    MAX_REQUEST_BLOCKS: 1024,
    # `2**8` (= 256)
    EPOCHS_PER_SUBNET_SUBSCRIPTION: 256,
    # `MIN_VALIDATOR_WITHDRAWABILITY_DELAY + CHURN_LIMIT_QUOTIENT // 2` (= 33024, ~5 months)
    MIN_EPOCHS_FOR_BLOCK_REQUESTS: 33024,
    ATTESTATION_PROPAGATION_SLOT_RANGE: 32,
    # 500ms
    MAXIMUM_GOSSIP_CLOCK_DISPARITY: 500,
    # TODO MESSAGE_DOMAIN_INVALID_SNAPPY: [byte 0x00, 0x00, 0x00, 0x00],
    # TODO MESSAGE_DOMAIN_VALID_SNAPPY: [byte 0x01, 0x00, 0x00, 0x00],
    # 2 subnets per node
    SUBNETS_PER_NODE: 2,
    # 2**8 (= 64)
    # TODO ATTESTATION_SUBNET_COUNT: 64,
    # TODO ATTESTATION_SUBNET_EXTRA_BITS: 0,
    # ceillog2(ATTESTATION_SUBNET_COUNT) + ATTESTATION_SUBNET_EXTRA_BITS
    # TODO ATTESTATION_SUBNET_PREFIX_BITS: 6,

    # Deneb
    # `2**7` (=128)
    # TODO MAX_REQUEST_BLOCKS_DENEB: 128,
    # `2**12` (= 4096 epochs, ~18 days)
    MIN_EPOCHS_FOR_BLOB_SIDECARS_REQUESTS: 16384,
    # `6`
    BLOB_SIDECAR_SUBNET_COUNT: 6,
    # `uint64(2)`
    MAX_BLOBS_PER_BLOCK: 2,
    # MAX_REQUEST_BLOCKS_DENEB * MAX_BLOBS_PER_BLOCK
    MAX_REQUEST_BLOB_SIDECARS: 768,

    # Electra
    # 2**7 * 10**9 (= 128,000,000,000)
    MIN_PER_EPOCH_CHURN_LIMIT_ELECTRA: 128000000000'u64,
    # 2**8 * 10**9 (= 256,000,000,000)
    MAX_PER_EPOCH_ACTIVATION_EXIT_CHURN_LIMIT: 256000000000'u64,
    # `2`
    BLOB_SIDECAR_SUBNET_COUNT_ELECTRA: 2,
    # `uint64(2)`
    MAX_BLOBS_PER_BLOCK_ELECTRA: 2,
    # MAX_REQUEST_BLOCKS_DENEB * MAX_BLOBS_PER_BLOCK_ELECTRA
    MAX_REQUEST_BLOB_SIDECARS_ELECTRA: 256,

    # Fulu
    NUMBER_OF_CUSTODY_GROUPS: 128,
    DATA_COLUMN_SIDECAR_SUBNET_COUNT: 128,
    MAX_REQUEST_DATA_COLUMN_SIDECARS: 16384,
    SAMPLES_PER_SLOT: 8,
    CUSTODY_REQUIREMENT: 4,
    VALIDATOR_CUSTODY_REQUIREMENT: 8,
    BALANCE_PER_ADDITIONAL_CUSTODY_GROUP: 32000000000'u64,
    MIN_EPOCHS_FOR_DATA_COLUMN_SIDECARS_REQUESTS: 4096,

    # Gloas
    CHURN_LIMIT_QUOTIENT_GLOAS: 32768'u64,
    CONSOLIDATION_CHURN_LIMIT_QUOTIENT: 65536'u64,
    MAX_PER_EPOCH_ACTIVATION_CHURN_LIMIT_GLOAS: 256000000000'u64,
    # 2**12 (=4096)
    MIN_TRANSACTION_GAS: 4096'u64,

    # Heze
    # 2**4 (= 16)
    MAX_REQUEST_INCLUSION_LIST: 16,
    # 2**13 (= 8192) bytes
    MAX_TRANSACTIONS_BYTES_PER_INCLUSION_LIST: 8192,

    # Fast Confirmation Rule
    CONFIRMATION_BYZANTINE_THRESHOLD: 25,
  )

elif const_preset == "minimal":
  import ./presets/minimal
  export minimal

  # https://github.com/ethereum/consensus-specs/blob/v1.4.0-beta.5/configs/minimal.yaml
  const defaultRuntimeConfig* = RuntimeConfig(
    # Minimal config

    # Extends the minimal preset
    PRESET_BASE: "minimal",

    # Free-form short name of the network that this configuration applies to - known
    # canonical network names include:
    # * 'minimal' - spec-testing
    # Must match the regex: [a-z0-9\-]
    CONFIG_NAME: "minimal",

    # Transition
    # ---------------------------------------------------------------
    # 2**256-2**10 for testing minimal network
    TERMINAL_TOTAL_DIFFICULTY:
      u256"115792089237316195423570985008687907853269984665640564039457584007913129638912",
    # By default, don't use these params
    TERMINAL_BLOCK_HASH:
      hash32"0x0000000000000000000000000000000000000000000000000000000000000000",

    # Genesis
    # ---------------------------------------------------------------
    # [customized]
    MIN_GENESIS_ACTIVE_VALIDATOR_COUNT: 64,
    # Jan 3, 2020
    MIN_GENESIS_TIME: 1578009600,
    # Highest byte set to 0x01 to avoid collisions with mainnet versioning
    GENESIS_FORK_VERSION: Version [byte 0x00, 0x00, 0x00, 0x01],
    # [customized] Faster to spin up testnets, but does not give validator reasonable warning time for genesis
    GENESIS_DELAY: 300,

    # Forking
    # ---------------------------------------------------------------
    # Values provided for illustrative purposes.
    # Individual tests/testnets may set different values.

    # Altair
    ALTAIR_FORK_VERSION: Version [byte 0x01, 0x00, 0x00, 0x01],
    ALTAIR_FORK_EPOCH: Epoch(uint64.high),
    # Bellatrix
    BELLATRIX_FORK_VERSION: Version [byte 0x02, 0x00, 0x00, 0x01],
    BELLATRIX_FORK_EPOCH: Epoch(uint64.high),
    # Capella
    CAPELLA_FORK_VERSION: Version [byte 0x03, 0x00, 0x00, 0x01],
    CAPELLA_FORK_EPOCH: Epoch(uint64.high),
    # Deneb
    DENEB_FORK_VERSION: Version [byte 0x04, 0x00, 0x00, 0x01],
    DENEB_FORK_EPOCH: Epoch(uint64.high),
    # Electra
    ELECTRA_FORK_VERSION: Version [byte 0x05, 0x00, 0x00, 0x01],
    ELECTRA_FORK_EPOCH: Epoch(uint64.high),
    # Fulu
    FULU_FORK_VERSION: Version [byte 0x06, 0x00, 0x00, 0x01],
    FULU_FORK_EPOCH: Epoch(uint64.high),
    # Gloas
    GLOAS_FORK_VERSION: Version [byte 0x07, 0x00, 0x00, 0x01],
    GLOAS_FORK_EPOCH: Epoch(uint64.high),
    # PQ
    PQ_FORK_VERSION: Version [byte 0xe0, 0x00, 0x00, 0x01],
    PQ_FORK_EPOCH: Epoch(uint64.high),
    # Heze
    HEZE_FORK_VERSION: Version [byte 0x08, 0x00, 0x00, 0x01],
    HEZE_FORK_EPOCH: Epoch(uint64.high),

    # Time parameters
    # ---------------------------------------------------------------
    timeParams: TimeParams(
      # [customized] 6000 milliseconds
      SLOT_DURATION: milliseconds(6000),

      # 1667 basis points, ~17% of SLOT_DURATION_MS
      PROPOSER_REORG_CUTOFF_BPS: 1667,
      # 3333 basis points, ~33% of SLOT_DURATION_MS
      ATTESTATION_DUE_BPS: 3333,
      # 6667 basis points, ~67% of SLOT_DURATION_MS
      AGGREGATE_DUE_BPS: 6667,

      # Altair
      # 3333 basis points, ~33% of SLOT_DURATION_MS
      SYNC_MESSAGE_DUE_BPS: 3333,
      # 6667 basis points, ~67% of SLOT_DURATION_MS
      CONTRIBUTION_DUE_BPS: 6667,

      # Gloas
      # 2500 basis points, ~25% of SLOT_DURATION_MS
      ATTESTATION_DUE_BPS_GLOAS: 2500,
      # 5000 basis points, ~50% of SLOT_DURATION_MS
      AGGREGATE_DUE_BPS_GLOAS: 5000,
      # 2500 basis points, ~25% of SLOT_DURATION_MS
      SYNC_MESSAGE_DUE_BPS_GLOAS: 2500,
      # 5000 basis points, ~50% of SLOT_DURATION_MS
      CONTRIBUTION_DUE_BPS_GLOAS: 5000,
      # 5000 basis points, ~50% of SLOT_DURATION_MS
      PAYLOAD_DUE_BPS: 5000,
      # 7500 basis points, ~75% of SLOT_DURATION_MS
      PAYLOAD_ATTESTATION_DUE_BPS: 7500,
      # 6667 basis points, ~67% of SLOT_DURATION_MS
      INCLUSION_LIST_DUE_BPS: 6667,

      # PQ
      # 4000 basis points, 40% of SLOT_DURATION_MS
      AGGREGATION_CUTOFF_BPS: 4000,
      # 6000 basis points, 60% of SLOT_DURATION_MS
      AGGREGATE_DUE_BPS_PQ: 6000,
      # 500 basis points, 5% of SLOT_DURATION_MS
      AGGREGATOR_DELAY_BPS: 500),

    # 14 (estimate from Eth1 mainnet)
    SECONDS_PER_ETH1_BLOCK: 14,
    # 2**8 (= 256) epochs
    MIN_VALIDATOR_WITHDRAWABILITY_DELAY: 256,
    # 2**1 (= 2) epochs
    MIN_BUILDER_WITHDRAWABILITY_DELAY: 2,
    # 2**14 (= 16,384) epochs
    UNREGISTERED_VALIDATOR_WITHDRAWABILITY_DELAY: 16384,
    # `MAX_COMMITTEES_PER_SLOT_PQ` committees, temporary and only for testing
    X_MAX_COMMITTEE_COUNT_PER_SLOT: MAX_COMMITTEES_PER_SLOT_PQ,
    # [customized] higher frequency of committee turnover and faster time to acceptable voluntary exit
    SHARD_COMMITTEE_PERIOD: 64,
    # [customized] process deposits more quickly, but insecure
    ETH1_FOLLOW_DISTANCE: 16,

    # Validator cycle
    # ---------------------------------------------------------------
    # 2**2 (= 4)
    INACTIVITY_SCORE_BIAS: 4,
    # 2**4 (= 16)
    INACTIVITY_SCORE_RECOVERY_RATE: 16,
    # 2**4 * 10**9 (= 16,000,000,000) Gwei
    EJECTION_BALANCE: 16000000000'u64,
    # [customized] more easily demonstrate the difference between this value and the activation churn limit
    MIN_PER_EPOCH_CHURN_LIMIT: 2,
    # [customized] scale queue churn at much lower validator counts for testing
    CHURN_LIMIT_QUOTIENT: 32,
    # [New in Deneb:EIP7514] [customized]
    MAX_PER_EPOCH_ACTIVATION_CHURN_LIMIT: 4,

    # Fork choice
    # ---------------------------------------------------------------
    REORG_HEAD_WEIGHT_THRESHOLD: 20,
    REORG_MAX_EPOCHS_SINCE_FINALIZATION: 2,

    # Deposit contract
    # ---------------------------------------------------------------
    # Ethereum Goerli testnet
    DEPOSIT_CHAIN_ID: 5,
    DEPOSIT_NETWORK_ID: 5,
    # Configured on a per testnet basis
    DEPOSIT_CONTRACT_ADDRESS: default(Eth1Address),

    # Networking
    # ---------------------------------------------------------------
    # `10 * 2**20` (= 10485760, 10 MiB)
    # TODO MAX_PAYLOAD_SIZE: 10485760,
    # `2**10` (= 1024)
    MAX_REQUEST_BLOCKS: 1024,
    # `2**8` (= 256)
    EPOCHS_PER_SUBNET_SUBSCRIPTION: 256,
    # [customized] `MIN_VALIDATOR_WITHDRAWABILITY_DELAY + CHURN_LIMIT_QUOTIENT // 2` (= 272)
    MIN_EPOCHS_FOR_BLOCK_REQUESTS: 272,
    ATTESTATION_PROPAGATION_SLOT_RANGE: 32,
    # 500ms
    MAXIMUM_GOSSIP_CLOCK_DISPARITY: 500,
    # TODO MESSAGE_DOMAIN_INVALID_SNAPPY: [byte 0x00, 0x00, 0x00, 0x00],
    # TODO MESSAGE_DOMAIN_VALID_SNAPPY: [byte 0x01, 0x00, 0x00, 0x00],
    # 2 subnets per node
    SUBNETS_PER_NODE: 2,
    # 2**8 (= 64)
    # TODO ATTESTATION_SUBNET_COUNT: 64,
    # TODO ATTESTATION_SUBNET_EXTRA_BITS: 0,
    # ceillog2(ATTESTATION_SUBNET_COUNT) + ATTESTATION_SUBNET_EXTRA_BITS
    # TODO ATTESTATION_SUBNET_PREFIX_BITS: 6,

    # Deneb
    # `2**7` (=128)
    # TODO MAX_REQUEST_BLOCKS_DENEB: 128,
    # `2**12` (= 4096 epochs, ~18 days)
    MIN_EPOCHS_FOR_BLOB_SIDECARS_REQUESTS: 4096,
    # `6`
    BLOB_SIDECAR_SUBNET_COUNT: 6,
    # `uint64(6)`
    MAX_BLOBS_PER_BLOCK: 6,
    # MAX_REQUEST_BLOCKS_DENEB * MAX_BLOBS_PER_BLOCK
    MAX_REQUEST_BLOB_SIDECARS: 768,

    # Electra
    # [customized] 2**6 * 10**9 (= 64,000,000,000)
    MIN_PER_EPOCH_CHURN_LIMIT_ELECTRA: 64000000000'u64,
    # [customized] 2**7 * 10**9 (= 128,000,000,000)
    MAX_PER_EPOCH_ACTIVATION_EXIT_CHURN_LIMIT: 128000000000'u64,
    # `9`
    BLOB_SIDECAR_SUBNET_COUNT_ELECTRA: 9,
    # `uint64(9)`
    MAX_BLOBS_PER_BLOCK_ELECTRA: 9,
    # MAX_REQUEST_BLOCKS_DENEB * MAX_BLOBS_PER_BLOCK_ELECTRA
    MAX_REQUEST_BLOB_SIDECARS_ELECTRA: 1152,

    # Fulu
    NUMBER_OF_CUSTODY_GROUPS: 128,
    DATA_COLUMN_SIDECAR_SUBNET_COUNT: 128,
    MAX_REQUEST_DATA_COLUMN_SIDECARS: 16384,
    SAMPLES_PER_SLOT: 8,
    CUSTODY_REQUIREMENT: 4,
    VALIDATOR_CUSTODY_REQUIREMENT: 8,
    BALANCE_PER_ADDITIONAL_CUSTODY_GROUP: 32000000000'u64,
    MIN_EPOCHS_FOR_DATA_COLUMN_SIDECARS_REQUESTS: 4096,

    # Gloas
    # [customized] 2**4 (= 16)
    CHURN_LIMIT_QUOTIENT_GLOAS: 16'u64,
    # [customized] 2**5 (= 32)
    CONSOLIDATION_CHURN_LIMIT_QUOTIENT: 32'u64,
    # [customized] 2**7 * 10**9 (= 128,000,000,000)
    MAX_PER_EPOCH_ACTIVATION_CHURN_LIMIT_GLOAS: 128000000000'u64,
    # 2**12 (=4096)
    MIN_TRANSACTION_GAS: 4096'u64,

    # Heze
    # 2**4 (= 16)
    MAX_REQUEST_INCLUSION_LIST: 16,
    # 2**13 (= 8192) bytes
    MAX_TRANSACTIONS_BYTES_PER_INCLUSION_LIST: 8192,

    # Fast Confirmation Rule
    CONFIRMATION_BYZANTINE_THRESHOLD: 25,
  )

else:
  {.error: "Only mainnet, gnosis, and minimal presets supported".}

const IsMainnetSupported*: bool =
  const_preset == "mainnet"

const IsGnosisSupported*: bool =
  const_preset == "gnosis"

const SLOTS_PER_SYNC_COMMITTEE_PERIOD* =
  SLOTS_PER_EPOCH * EPOCHS_PER_SYNC_COMMITTEE_PERIOD

# https://github.com/ethereum/consensus-specs/blob/v1.4.0-alpha.3/specs/phase0/p2p-interface.md#configuration
func safeMinEpochsForBlockRequests*(cfg: RuntimeConfig): uint64 =
  cfg.MIN_VALIDATOR_WITHDRAWABILITY_DELAY + cfg.CHURN_LIMIT_QUOTIENT div 2

func parse[T: uint16 | uint64](
    _: typedesc[T], input: string): T {.raises: [ValueError].} =
  var res: BiggestUInt
  if input.len > 2 and input[0] == '0' and input[1] == 'x':
    if parseHex(input, res) != input.len:
      raise newException(
        ValueError, "The constant value should be a valid hex integer")
  else:
    if parseBiggestUInt(input, res) != input.len:
      raise newException(
        ValueError, "The constant value should be a valid unsigned integer")
  when T.high < BiggestUInt.high:
    if res > T.high.BiggestUInt:
      raise newException(ValueError, "The constant value is too large")
  res.T

template parse(T: type byte, input: string): T =
  byte parse(uint64, input)

func parse(T: type array[4, byte], input: string): T
           {.raises: [ValueError].} =
  hexToByteArray(input, 4)

func parse(T: type Version, input: string): T
           {.raises: [ValueError].} =
  Version hexToByteArray(input, 4)

func parse(T: type seq[uint64], input: string): T
           {.raises: [ValueError].} =
  ## An inline list of integers, as in `[16, 8, 4, 2, 1]` or `[]`.
  let input = input.strip()
  if input.len < 2 or input[0] != '[' or input[^1] != ']':
    raise newException(ValueError, "The value should be an inline list")
  let items = input[1 ..^ 2].strip()
  var res: seq[uint64]
  if items.len > 0:
    for item in items.split(','):
      res.add parse(uint64, item.strip())
  res

template parse(T: type Epoch, input: string): T =
  Epoch parse(uint64, input)

template parse(T: type string, input: string): T =
  input.strip(chars = {'"', '\''})

template parse(T: type Eth1Address, input: string): T =
  Eth1Address.fromHex(input)

template parse(T: type Hash32, input: string): T =
  Hash32.fromHex(input)

template parse(T: type UInt256, input: string): T =
  parse(input, UInt256, 10)

func parse(T: type DomainType, input: string): T
           {.raises: [ValueError].} =
  DomainType hexToByteArray(input, 4)

func cmpBlobParameters*(x, y: BlobParameters): int =
  # Don't care about ties and want reverse order.
  cmp(y.EPOCH.distinctBase, x.EPOCH.distinctBase)

proc readRuntimeConfig*(
    fileContent: string, path: string): (RuntimeConfig, seq[string]) {.
    raises: [PresetFileError, PresetIncompatibleError].} =
  var
    lineNum = 0
    cfg = defaultRuntimeConfig

  template lineinfo: string =
    try: "$1($2) " % [path, $lineNum]
    except ValueError: path

  template fail(msg) =
    raise newException(PresetFileError, lineinfo() & msg)

  var values: Table[string, string]
  for line in splitLines(fileContent):
    inc lineNum
    if line.len == 0 or line[0] == '#': continue
    # remove any trailing comments
    let line = line.split("#")[0]
    let lineParts = line.split(":")
    if lineParts.len != 2:
      fail "Invalid syntax: A preset file should include only assignments in the form 'ConstName: Value'"

    if lineParts[0] in ignoredValues: continue

    values[lineParts[0]] = lineParts[1].strip

  # Accumulate BLOB_SCHEDULE entries
  var
    blobScheduleEntries: seq[BlobParameters]
    inBlobSchedule = false
    currentBPO: BlobParameters
    hasCurrentEntry = false

  lineNum = 0
  for rawLine in splitLines(fileContent):
    inc lineNum
    # Skip blank lines or full-line comments
    if rawLine.len == 0 or rawLine[0] == '#':
      continue

    # Remove trailing comments but preserve leading whitespace for indentation
    let noComment = rawLine.split("#")[0]
    let clean = noComment.strip()

    # Enter the BLOB_SCHEDULE block
    # Begin BLOB_SCHEDULE section
    if clean == "BLOB_SCHEDULE:":
      inBlobSchedule = true
      continue

    if inBlobSchedule:
      let entry = strip(noComment, leading=true, trailing=false)
      if entry.startsWith("- EPOCH:"):
        if hasCurrentEntry:
          blobScheduleEntries.add(currentBPO)
        currentBPO = BlobParameters()
        hasCurrentEntry = true
        let epochStr = entry.split(":")[1].strip()
        try:
          currentBPO.EPOCH = Epoch(parse(uint64, epochStr))
        except ValueError:
          fail("Unable to parse EPOCH: " & epochStr)
        continue
      elif entry.startsWith("MAX_BLOBS_PER_BLOCK:"):
        let maxStr = entry.split(":")[1].strip()
        try:
          currentBPO.MAX_BLOBS_PER_BLOCK = parse(uint64, maxStr)
        except ValueError:
          fail("Unable to parse MAX_BLOBS_PER_BLOCK: " & maxStr)
        continue
      # Exit section on non-indented line
      elif noComment[0] notin {' ', '\t'}:
        if hasCurrentEntry:
          blobScheduleEntries.add(currentBPO)
        hasCurrentEntry = false
        inBlobSchedule = false
      else:
        continue

    # Key: Value parsing
    if not inBlobSchedule:
      let parts = clean.split(":")
      if parts.len != 2:
        fail("Invalid syntax: expected 'Key: Value'")
      let key = parts[0]
      if key notin ignoredValues:
        values[key] = parts[1].strip()

  # Final BLOB_SCHEDULE entry
  if inBlobSchedule and hasCurrentEntry:
    blobScheduleEntries.add(currentBPO)

  # BPO entries must be sorted in reverse epoch order
  blobScheduleEntries.sort(cmp = cmpBlobParameters)

  # Certain config keys are baked into the binary at compile-time
  # and cannot be overridden via config.
  template checkCompatibility(
      constValue: untyped, name: string, operator: untyped = `==`): untyped =
    if values.hasKey(name):
      const opDesc = astToStr(operator)
      try:
        let value = parse(typeof(constValue), values[name])
        when constValue is distinct:
          if not operator(distinctBase(value), distinctBase(constValue)):
            raise (ref PresetFileError)(msg:
              "Cannot override config" &
              " (required: " & name & " " &
              opDesc & " " & $distinctBase(constValue) &
              " - config: " & name & "=" & values[name] & ")")
        else:
          if not operator(value, constValue):
            raise (ref PresetFileError)(msg:
              "Cannot override config" &
              " (required: " & name & " " & opDesc & " " & $constValue &
              " - config: " & name & "=" & values[name] & ")")
        values.del name
      except ValueError:
        raise (ref PresetFileError)(msg: "Unable to parse " & name)

  template checkCompatibility(
      constValue: untyped, operator: untyped = `==`): untyped =
    block:
      const name = astToStr(constValue)
      checkCompatibility(constValue, name, operator)

  checkCompatibility BLS_WITHDRAWAL_PREFIX

  checkCompatibility MAX_COMMITTEES_PER_SLOT
  checkCompatibility TARGET_COMMITTEE_SIZE
  checkCompatibility MAX_VALIDATORS_PER_COMMITTEE
  checkCompatibility SHUFFLE_ROUND_COUNT
  checkCompatibility HYSTERESIS_QUOTIENT
  checkCompatibility HYSTERESIS_DOWNWARD_MULTIPLIER
  checkCompatibility HYSTERESIS_UPWARD_MULTIPLIER
  checkCompatibility MIN_DEPOSIT_AMOUNT
  checkCompatibility MAX_EFFECTIVE_BALANCE
  checkCompatibility EFFECTIVE_BALANCE_INCREMENT
  checkCompatibility MIN_ATTESTATION_INCLUSION_DELAY
  checkCompatibility SLOTS_PER_EPOCH
  checkCompatibility MIN_SEED_LOOKAHEAD
  checkCompatibility MAX_SEED_LOOKAHEAD
  checkCompatibility EPOCHS_PER_ETH1_VOTING_PERIOD
  checkCompatibility SLOTS_PER_HISTORICAL_ROOT
  checkCompatibility MIN_EPOCHS_TO_INACTIVITY_PENALTY
  checkCompatibility EPOCHS_PER_HISTORICAL_VECTOR
  checkCompatibility EPOCHS_PER_SLASHINGS_VECTOR
  checkCompatibility HISTORICAL_ROOTS_LIMIT
  checkCompatibility VALIDATOR_REGISTRY_LIMIT
  checkCompatibility BASE_REWARD_FACTOR
  checkCompatibility WHISTLEBLOWER_REWARD_QUOTIENT
  checkCompatibility PROPOSER_REWARD_QUOTIENT
  checkCompatibility INACTIVITY_PENALTY_QUOTIENT
  checkCompatibility MIN_SLASHING_PENALTY_QUOTIENT
  checkCompatibility PROPORTIONAL_SLASHING_MULTIPLIER
  checkCompatibility MAX_PROPOSER_SLASHINGS
  checkCompatibility MAX_ATTESTER_SLASHINGS
  checkCompatibility MAX_ATTESTATIONS
  checkCompatibility MAX_DEPOSITS
  checkCompatibility MAX_VOLUNTARY_EXITS

  checkCompatibility TARGET_AGGREGATORS_PER_COMMITTEE

  checkCompatibility DOMAIN_BEACON_PROPOSER
  checkCompatibility DOMAIN_BEACON_ATTESTER
  checkCompatibility DOMAIN_RANDAO
  checkCompatibility DOMAIN_DEPOSIT
  checkCompatibility DOMAIN_VOLUNTARY_EXIT
  checkCompatibility DOMAIN_SELECTION_PROOF
  checkCompatibility DOMAIN_AGGREGATE_AND_PROOF
  checkCompatibility DOMAIN_SYNC_COMMITTEE
  checkCompatibility DOMAIN_SYNC_COMMITTEE_SELECTION_PROOF
  checkCompatibility DOMAIN_CONTRIBUTION_AND_PROOF

  checkCompatibility MAX_PAYLOAD_SIZE
  checkCompatibility MAX_PAYLOAD_SIZE, "GOSSIP_MAX_SIZE"
  checkCompatibility MAX_PAYLOAD_SIZE, "MAX_CHUNK_SIZE"
  checkCompatibility MESSAGE_DOMAIN_INVALID_SNAPPY
  checkCompatibility MESSAGE_DOMAIN_VALID_SNAPPY
  checkCompatibility ATTESTATION_SUBNET_COUNT
  checkCompatibility ATTESTATION_SUBNET_COUNT_PQ
  checkCompatibility ATTESTATION_SUBNET_EXTRA_BITS
  checkCompatibility ATTESTATION_SUBNET_PREFIX_BITS

  checkCompatibility MAX_REQUEST_BLOCKS_DENEB
  checkCompatibility MAX_REQUEST_PAYLOADS

  checkCompatibility MAX_SUPPORTED_REQUEST_INCLUSION_LIST,
                     "MAX_REQUEST_INCLUSION_LIST", `<=`
  checkCompatibility MIN_SLOTS_FOR_INCLUSION_LISTS_REQUESTS

  # https://github.com/ethereum/consensus-specs/blob/v1.5.0-beta.0/specs/phase0/fork-choice.md#configuration
  # Isn't being used as a preset in the usual way: at any time, there's one correct value
  checkCompatibility PROPOSER_SCORE_BOOST
  checkCompatibility REORG_PARENT_WEIGHT_THRESHOLD

  template assignValue(name: static string, field: untyped): untyped =
    when name == "SLOT_DURATION":
      if values.hasKey("SLOT_DURATION_MS"):
        let rawValue =
          try:
            parse(uint64, values["SLOT_DURATION_MS"])
          except ValueError:
            fail("Unable to parse " & "SLOT_DURATION_MS")
        if rawValue > Duration.high.milliseconds.uint64:
          fail("Too large " & "SLOT_DURATION_MS")
        field = milliseconds(rawValue.int64)
        values.del("SLOT_DURATION_MS")
      elif values.hasKey("SECONDS_PER_SLOT"):
        let rawValue =
          try:
            parse(uint64, values["SECONDS_PER_SLOT"])
          except ValueError:
            fail("Unable to parse " & "SECONDS_PER_SLOT")
        if rawValue > Duration.high.seconds.uint64:
          fail("Too large " & "SECONDS_PER_SLOT")
        field = seconds(rawValue.int64)
        values.del("SECONDS_PER_SLOT")
      else:
        discard  # Stay on default value
    elif field is TimeParams:
      if values.hasKey(name):
        fail("Unable to parse " & name)
    else:
      if values.hasKey(name):
        when field is seq[BlobParameters]:
          field = blobScheduleEntries
        else:
          try:
            field = parse(typeof(field), values[name])
          except ValueError:
            fail("Unable to parse " & name)
        values.del(name)
      elif name == "BLOB_SCHEDULE":
        when field is seq[BlobParameters]:
          field = blobScheduleEntries

  for name, field in cfg.fieldPairs():
    assignValue(name, field)
  for name, field in cfg.timeParams.fieldPairs():
    assignValue(name, field)

  if cfg.PRESET_BASE != const_preset:
    raise (ref PresetIncompatibleError)(
      msg: "Config not compatible with binary, compile with -d:const_preset=" & cfg.PRESET_BASE)

  template checkParsedValue(
      name: string, value: auto,
      constValue: untyped, operator: untyped = `==`): untyped =
    const opDesc = astToStr(operator)
    try:
      when constValue is distinct:
        if not operator(distinctBase(value), distinctBase(constValue)):
          raise (ref PresetFileError)(msg:
            "Cannot override config" &
            " (required: " & name & " " &
            opDesc & " " & $distinctBase(constValue) &
            " - config: " & name & "=" & $value & ")")
      else:
        if not operator(value, constValue):
          raise (ref PresetFileError)(msg:
            "Cannot override config" &
            " (required: " & name & " " & opDesc & " " & $constValue &
            " - config: " & name & "=" & $value & ")")
    except ValueError:
      raise (ref PresetFileError)(msg: "Unable to parse " & name)

  block:  # /!\ Keep in sync with `isValid`
    checkParsedValue(
      "SLOT_DURATION_MS", cfg.timeParams.SLOT_DURATION.milliseconds,
      MIN_SLOT_DURATION.milliseconds .. MAX_SLOT_DURATION.milliseconds, `in`)

    checkParsedValue(
      "PROPOSER_REORG_CUTOFF_BPS", cfg.timeParams.PROPOSER_REORG_CUTOFF_BPS,
      0'u16 ..< MAX_BPS, `in`)
    checkParsedValue(
      "ATTESTATION_DUE_BPS", cfg.timeParams.ATTESTATION_DUE_BPS,
      cfg.timeParams.PROPOSER_REORG_CUTOFF_BPS ..< MAX_BPS, `in`)
    checkParsedValue(
      "AGGREGATE_DUE_BPS", cfg.timeParams.AGGREGATE_DUE_BPS,
      cfg.timeParams.ATTESTATION_DUE_BPS ..< MAX_BPS, `in`)

    checkParsedValue(
      "SYNC_MESSAGE_DUE_BPS", cfg.timeParams.SYNC_MESSAGE_DUE_BPS,
      cfg.timeParams.ATTESTATION_DUE_BPS)
    checkParsedValue(
      "CONTRIBUTION_DUE_BPS", cfg.timeParams.CONTRIBUTION_DUE_BPS,
      cfg.timeParams.AGGREGATE_DUE_BPS)

    checkParsedValue(
      "ATTESTATION_DUE_BPS_GLOAS", cfg.timeParams.ATTESTATION_DUE_BPS_GLOAS,
      cfg.timeParams.PROPOSER_REORG_CUTOFF_BPS ..< MAX_BPS, `in`)
    checkParsedValue(
      "AGGREGATE_DUE_BPS_GLOAS", cfg.timeParams.AGGREGATE_DUE_BPS_GLOAS,
      cfg.timeParams.ATTESTATION_DUE_BPS_GLOAS ..< MAX_BPS, `in`)
    checkParsedValue(
      "SYNC_MESSAGE_DUE_BPS_GLOAS", cfg.timeParams.SYNC_MESSAGE_DUE_BPS_GLOAS,
      cfg.timeParams.ATTESTATION_DUE_BPS_GLOAS)
    checkParsedValue(
      "CONTRIBUTION_DUE_BPS_GLOAS", cfg.timeParams.CONTRIBUTION_DUE_BPS_GLOAS,
      cfg.timeParams.AGGREGATE_DUE_BPS_GLOAS)
    checkParsedValue(
      "PAYLOAD_DUE_BPS", cfg.timeParams.PAYLOAD_DUE_BPS,
      cfg.timeParams.AGGREGATE_DUE_BPS_GLOAS ..< MAX_BPS, `in`)
    checkParsedValue(
      "PAYLOAD_ATTESTATION_DUE_BPS", cfg.timeParams.PAYLOAD_ATTESTATION_DUE_BPS,
      cfg.timeParams.PAYLOAD_DUE_BPS ..< MAX_BPS, `in`)
    checkParsedValue(
      "INCLUSION_LIST_DUE_BPS", cfg.timeParams.INCLUSION_LIST_DUE_BPS,
      0'u16 ..< MAX_BPS, `in`)
    # It must not exceed the number of bits in `CommitteeBits`
    checkParsedValue(
      "X_MAX_COMMITTEE_COUNT_PER_SLOT", cfg.X_MAX_COMMITTEE_COUNT_PER_SLOT,
      1'u64 .. MAX_COMMITTEES_PER_SLOT_PQ, `in`)
    # https://github.com/ethereum/consensus-specs/blob/66f143ec87da07452e3059b0954584014043125e/specs/_features/pq/beacon-chain.md#experimental-committee-rotation
    for i, count in cfg.X_COMMITTEE_COUNTS:
      if count == 0 or (count and (count - 1)) != 0:
        raise (ref PresetFileError)(msg:
          "X_COMMITTEE_COUNTS entries must be powers of two" &
          " - config: " & $cfg.X_COMMITTEE_COUNTS)
      if count > cfg.X_MAX_COMMITTEE_COUNT_PER_SLOT:
        raise (ref PresetFileError)(msg:
          "X_COMMITTEE_COUNTS entries must not exceed" &
          " X_MAX_COMMITTEE_COUNT_PER_SLOT - config: " &
          $cfg.X_COMMITTEE_COUNTS)
      if count in cfg.X_COMMITTEE_COUNTS.toOpenArray(0, i - 1):
        raise (ref PresetFileError)(msg:
          "X_COMMITTEE_COUNTS entries must be distinct - config: " &
          $cfg.X_COMMITTEE_COUNTS)
    if cfg.X_COMMITTEE_COUNTS.len > 0 and cfg.PQ_FORK_EPOCH.uint64 != 0:
      raise (ref PresetFileError)(msg:
        "X_COMMITTEE_COUNTS needs the PQ fork at genesis")
    checkParsedValue(
      "AGGREGATION_CUTOFF_BPS", cfg.timeParams.AGGREGATION_CUTOFF_BPS,
      cfg.timeParams.ATTESTATION_DUE_BPS_GLOAS ..< MAX_BPS, `in`)
    checkParsedValue(
      "AGGREGATE_DUE_BPS_PQ", cfg.timeParams.AGGREGATE_DUE_BPS_PQ,
      cfg.timeParams.AGGREGATION_CUTOFF_BPS ..< MAX_BPS, `in`)
    checkParsedValue(
      "AGGREGATOR_DELAY_BPS", cfg.timeParams.AGGREGATOR_DELAY_BPS,
      0'u16 ..< MAX_BPS, `in`)
  doAssert cfg.timeParams.isValid

  # Requires initialized `cfg`
  checkCompatibility cfg.timeParams.SLOT_DURATION.seconds.uint64,
                     "SECONDS_PER_SLOT"
  checkCompatibility cfg.safeMinEpochsForBlockRequests(),
                     "MIN_EPOCHS_FOR_BLOCK_REQUESTS", `>=`
  checkCompatibility MAX_REQUEST_BLOCKS_DENEB * cfg.MAX_BLOBS_PER_BLOCK,
                     "MAX_REQUEST_BLOB_SIDECARS"
  checkCompatibility cfg.MAX_BLOBS_PER_BLOCK,
                     "MAX_BLOBS_PER_BLOCK_ELECTRA", `>=`
  checkCompatibility MAX_REQUEST_BLOCKS_DENEB * cfg.MAX_BLOBS_PER_BLOCK_ELECTRA,
                     "MAX_REQUEST_BLOB_SIDECARS_ELECTRA"

  # Guardrails
  checkParsedValue(
    "CONFIRMATION_BYZANTINE_THRESHOLD", cfg.CONFIRMATION_BYZANTINE_THRESHOLD,
    CONFIRMATION_BYZANTINE_THRESHOLD_RANGE, `in`)

  # Networking
  checkParsedValue(
    "EPOCHS_PER_SUBNET_SUBSCRIPTION",
    cfg.EPOCHS_PER_SUBNET_SUBSCRIPTION,
    1'u64 .. uint64.high, `in`)
  checkParsedValue(
    "MAXIMUM_GOSSIP_CLOCK_DISPARITY",
    cfg.MAXIMUM_GOSSIP_CLOCK_DISPARITY,
    0'u64 .. Duration.high.milliseconds.uint64, `in`)
  checkParsedValue(
    "SUBNETS_PER_NODE", cfg.SUBNETS_PER_NODE,
    0'u64 .. ATTESTATION_SUBNET_COUNT, `in`)
  checkParsedValue(
    "MAX_BLOBS_PER_BLOCK_ELECTRA", cfg.MAX_BLOBS_PER_BLOCK_ELECTRA,
    MAX_BLOB_COMMITMENTS_PER_BLOCK, `<=`)
  for entry in cfg.BLOB_SCHEDULE:
    checkParsedValue(
      "BLOB_SCHEDULE.MAX_BLOBS_PER_BLOCK", entry.MAX_BLOBS_PER_BLOCK,
      MAX_BLOB_COMMITMENTS_PER_BLOCK, `<=`)
  checkParsedValue(
    "MIN_TRANSACTION_GAS", cfg.MIN_TRANSACTION_GAS,
    1'u64 .. uint64.high, `in`)

  var unknowns: seq[string]
  for name in values.keys:
    unknowns.add name

  (cfg, unknowns)

proc readRuntimeConfig*(
    path: string): (RuntimeConfig, seq[string]) {.
    raises: [IOError, PresetFileError, PresetIncompatibleError].} =
  readRuntimeConfig(readFile(path), path)

template name*(cfg: RuntimeConfig): string =
  if cfg.CONFIG_NAME.len() > 0:
    cfg.CONFIG_NAME
  else:
    const_preset

func defaultLightClientDataMaxPeriods*(cfg: RuntimeConfig): uint64 =
  const epochsPerPeriod = EPOCHS_PER_SYNC_COMMITTEE_PERIOD
  let maxEpochs = cfg.MIN_EPOCHS_FOR_BLOCK_REQUESTS
  (maxEpochs + epochsPerPeriod - 1) div epochsPerPeriod

func defaultSyncHorizon*(timeParams: TimeParams): uint64 =
  (uint64(10 * 60) + timeParams.SLOT_DURATION.seconds.uint64 - 1) div
    timeParams.SLOT_DURATION.seconds.uint64
