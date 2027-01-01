# beacon_chain
# Copyright (c) 2022-2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

type
  Slot* = distinct uint64
  Epoch* = distinct uint64
  SyncCommitteePeriod* = distinct uint64

  # https://github.com/ethereum/consensus-specs/blob/v1.5.0-beta.2/specs/capella/beacon-chain.md#custom-types
  WithdrawalIndex* = uint64

  DomainType* = distinct array[4, byte]

const
  # https://github.com/ethereum/consensus-specs/blob/v1.5.0-alpha.8/specs/phase0/p2p-interface.md#constants
  NODE_ID_BITS* = 256

  # https://github.com/ethereum/consensus-specs/blob/v1.7.4/specs/phase0/p2p-interface.md#configs
  ATTESTATION_SUBNET_COUNT*: uint64 = 64
  ATTESTATION_SUBNET_EXTRA_BITS* = 0'u64
  ATTESTATION_SUBNET_PREFIX_BITS* = 6'u64 ## \
    ## int(ceillog2(ATTESTATION_SUBNET_COUNT) + ATTESTATION_SUBNET_EXTRA_BITS)

  # https://github.com/ethereum/consensus-specs/blob/v1.7.4/specs/izar/p2p-interface.md#configs
  ATTESTATION_SUBNET_COUNT_IZAR*: uint64 = 1

static: doAssert 1 shl (ATTESTATION_SUBNET_PREFIX_BITS - ATTESTATION_SUBNET_EXTRA_BITS) ==
  ATTESTATION_SUBNET_COUNT

const
  # 2^64 - 1 in spec
  FAR_FUTURE_SLOT* = Slot(not 0'u64)
  FAR_FUTURE_EPOCH* = Epoch(not 0'u64)
  FAR_FUTURE_PERIOD* = SyncCommitteePeriod(not 0'u64)

  # https://github.com/ethereum/consensus-specs/blob/v1.4.0/specs/phase0/beacon-chain.md#domain-types
  DOMAIN_BEACON_PROPOSER* = DomainType([byte 0x00, 0x00, 0x00, 0x00])
  DOMAIN_BEACON_ATTESTER* = DomainType([byte 0x01, 0x00, 0x00, 0x00])
  DOMAIN_RANDAO* = DomainType([byte 0x02, 0x00, 0x00, 0x00])
  DOMAIN_DEPOSIT* = DomainType([byte 0x03, 0x00, 0x00, 0x00])
  DOMAIN_VOLUNTARY_EXIT* = DomainType([byte 0x04, 0x00, 0x00, 0x00])
  DOMAIN_SELECTION_PROOF* = DomainType([byte 0x05, 0x00, 0x00, 0x00])
  DOMAIN_AGGREGATE_AND_PROOF* = DomainType([byte 0x06, 0x00, 0x00, 0x00])
  DOMAIN_APPLICATION_MASK* = DomainType([byte 0x00, 0x00, 0x00, 0x01])

  # https://github.com/ethereum/consensus-specs/blob/v1.4.0/specs/altair/beacon-chain.md#domain-types
  DOMAIN_SYNC_COMMITTEE* = DomainType([byte 0x07, 0x00, 0x00, 0x00])
  DOMAIN_SYNC_COMMITTEE_SELECTION_PROOF* = DomainType([byte 0x08, 0x00, 0x00, 0x00])
  DOMAIN_CONTRIBUTION_AND_PROOF* = DomainType([byte 0x09, 0x00, 0x00, 0x00])

  # https://github.com/ethereum/consensus-specs/blob/v1.5.0-beta.2/specs/capella/beacon-chain.md#domain-types
  DOMAIN_BLS_TO_EXECUTION_CHANGE* = DomainType([byte 0x0a, 0x00, 0x00, 0x00])

  # https://github.com/ethereum/consensus-specs/blob/v1.7.0-alpha.12/specs/gloas/beacon-chain.md#domains
  DOMAIN_BEACON_BUILDER* = DomainType([byte 0x0b, 0x00, 0x00, 0x00])
  DOMAIN_PTC_ATTESTER* = DomainType([byte 0x0c, 0x00, 0x00, 0x00])
  DOMAIN_PROPOSER_PREFERENCES* = DomainType([byte 0x0d, 0x00, 0x00, 0x00])
  DOMAIN_BUILDER_DEPOSIT* = DomainType([byte 0x0e, 0x00, 0x00, 0x00])

  # https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/izar/beacon-chain.md#domains
  DOMAIN_ORBIT* = DomainType([byte 0x12, 0x00, 0x00, 0x00])

  # https://github.com/ethereum/consensus-specs/blob/v1.4.0-beta.5/specs/phase0/fork-choice.md#configuration
  PROPOSER_SCORE_BOOST*: uint64 = 40
  REORG_PARENT_WEIGHT_THRESHOLD*: uint64 = 160

  # https://github.com/ethereum/consensus-specs/blob/v1.4.0-beta.1/specs/phase0/p2p-interface.md#configuration
  RESP_TIMEOUT* = 10'u64

  # https://github.com/ethereum/consensus-specs/blob/v1.5.0-beta.2/specs/phase0/p2p-interface.md#configuration
  MAX_PAYLOAD_SIZE* = 10'u64 * 1024 * 1024 # bytes

  # https://github.com/ethereum/consensus-specs/blob/v1.5.0-alpha.8/specs/deneb/p2p-interface.md#configuration
  MAX_REQUEST_BLOCKS_DENEB*: uint64 = 128

  # https://github.com/ethereum/consensus-specs/blob/v1.5.0-alpha.3/specs/electra/beacon-chain.md#misc
  UNSET_DEPOSIT_REQUESTS_START_INDEX*: uint64 = not 0'u64
  FULL_EXIT_REQUEST_AMOUNT*: uint64 = 0

  # https://github.com/ethereum/consensus-specs/blob/v1.5.0-alpha.5/specs/electra/beacon-chain.md#withdrawal-prefixes
  COMPOUNDING_WITHDRAWAL_PREFIX* = 0x02'u8

  # https://github.com/ethereum/consensus-specs/blob/v1.7.0-alpha.12/specs/gloas/beacon-chain.md#withdrawal-prefixes
  BUILDER_WITHDRAWAL_PREFIX* = 0xB0'u8

  # https://github.com/ethereum/consensus-specs/blob/v1.5.0-beta.1/specs/electra/beacon-chain.md#execution-layer-triggered-requests
  DEPOSIT_REQUEST_TYPE* = 0x00'u8
  WITHDRAWAL_REQUEST_TYPE* = 0x01'u8
  CONSOLIDATION_REQUEST_TYPE* = 0x02'u8

  # https://github.com/ethereum/consensus-specs/blob/v1.7.0-alpha.12/specs/gloas/beacon-chain.md#execution-layer-triggered-requests
  BUILDER_DEPOSIT_REQUEST_TYPE* = 0x03'u8
  BUILDER_EXIT_REQUEST_TYPE* = 0x04'u8

  # https://github.com/ethereum/consensus-specs/blob/02c6914d339734be9aacc6c1cb627970b27c4cd4/specs/heze/beacon-chain.md#execution-layer-triggered-requests
  VALIDATOR_PQ_REGISTRATION_REQUEST_TYPE* = 0x05'u8
  BUILDER_PQ_REGISTRATION_REQUEST_TYPE* = 0x06'u8

  # https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/izar/beacon-chain.md#xmss
  XMSS_SIGNATURE_SIZE* = 2264

  # https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/izar/beacon-chain.md#vrf
  VRF_TREE_DEPTH* = 32
  VRF_LEAF_DOMAIN* = "VRF_LEAF"

  # https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/izar/beacon-chain.md#deposits
  XMSS_DEPOSIT_PREFIX* = default(array[8, byte])

  # https://github.com/ethereum/consensus-specs/blob/v1.7.5/specs/izar/beacon-chain.md#validator-versions
  BLS_VALIDATOR_VERSION* = 0'u8
  ETH1_VALIDATOR_VERSION* = 1'u8
  COMPOUNDING_VALIDATOR_VERSION* = 2'u8
  PQ_VALIDATOR_VERSION* = 3'u8

  # https://github.com/ethereum/consensus-specs/blob/v1.7.5/specs/izar/beacon-chain.md#execution-layer-triggered-requests
  LEGACY_BUILDER_DEPOSIT_REQUEST_TYPE* = BUILDER_DEPOSIT_REQUEST_TYPE
  VALIDATOR_DEPOSIT_REQUEST_TYPE* = 0x07'u8
  BUILDER_DEPOSIT_REQUEST_TYPE_IZAR* = 0x08'u8

  # https://github.com/ethereum/consensus-specs/blob/v1.7.0-alpha.12/specs/gloas/beacon-chain.md#misc
  BUILDER_INDEX_SELF_BUILD* = high(uint64)
  BUILDER_PAYMENT_THRESHOLD_NUMERATOR* = 6'u64
  BUILDER_PAYMENT_THRESHOLD_DENOMINATOR* = 10'u64
  PAYLOAD_BUILDER_VERSION* = 0'u8

  # https://github.com/ethereum/consensus-specs/blob/v1.7.0-alpha.12/specs/gloas/beacon-chain.md#index-flags
  BUILDER_INDEX_FLAG* = 1'u64 shl 40

  # https://github.com/ethereum/consensus-specs/blob/v1.7.5/specs/izar/beacon-chain.md#protocol-refund-builder
  BUILDER_INDEX_DEPOSIT_REFUND* = BUILDER_INDEX_FLAG - 1

  # https://github.com/ethereum/consensus-specs/blob/v1.7.0-alpha.12/specs/gloas/p2p-interface.md#configuration
  MAX_REQUEST_PAYLOADS* = 128'u64
