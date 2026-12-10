# beacon_chain
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

# Mainnet preset - PQ (Gnosis version not available yet; EF mainnet for now)
# https://github.com/ethereum/consensus-specs/blob/66f143ec87da07452e3059b0954584014043125e/presets/mainnet/pq.yaml
const
  # Misc
  # ---------------------------------------------------------------
  # 2**4 (= 16) committees
  MAX_COMMITTEES_PER_SLOT_PQ*: uint64 = 16

  # Time parameters
  # ---------------------------------------------------------------
  # 2**1 (= 2) slots
  MIN_ATTESTATION_INCLUSION_DELAY_PQ*: uint64 = 2

  # XMSS
  # ---------------------------------------------------------------
  # 2**20 (= 1,048,576)
  MAX_STARK_PROOF_SIZE*: uint64 = 1048576

  # Max operations per block
  # ---------------------------------------------------------------
  # 2**4 (= 16)
  MAX_ATTESTATIONS_PQ*: uint64 = 16

  # Execution
  # ---------------------------------------------------------------
  # 2**6 (= 64)
  MAX_VALIDATOR_PREREGISTRATION_REQUESTS_PER_PAYLOAD*: uint64 = 64
  # 2**2 (= 4)
  MAX_BUILDER_PREREGISTRATION_REQUESTS_PER_PAYLOAD*: uint64 = 4
  # 2**19 (= 524,288)
  PREREGISTRATIONS_LIMIT*: uint64 = 524288
  # 2**13 (= 8,192) epochs
  PREREGISTRATION_EXPIRY_EPOCHS*: uint64 = 8192
  # 2**4 (= 16)
  MAX_VOLUNTARY_EXIT_REQUESTS_PER_PAYLOAD*: uint64 = 16

  # Type-specific SSZ bounds
  # ---------------------------------------------------------------
  # 1,055,231 bytes, ~1 MiB
  MAX_SIGNED_AGGREGATE_AND_PROOF_SIZE_PQ*: uint64 = 1055231
  # 2,621,720 bytes, ~2.5 MiB
  MAX_ATTESTER_SLASHING_SIZE_PQ*: uint64 = 2621720
  # 199,240 bytes, ~195 KiB
  MAX_SIGNED_EXECUTION_PAYLOAD_BID_SIZE_PQ*: uint64 = 199240
