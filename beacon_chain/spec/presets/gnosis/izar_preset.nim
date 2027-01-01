# beacon_chain
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

# Mainnet preset - Izar (Gnosis version not available yet; EF mainnet for now)
# https://github.com/ethereum/consensus-specs/blob/v1.7.5/presets/mainnet/izar.yaml
const
  # Misc
  # ---------------------------------------------------------------
  # 2**6 (= 64) validators
  PTC_SIZE_IZAR* = 64
  # 3 epochs
  ATTESTING_SET_EPOCHS* = 3
  # 2**14 (= 16,384) validators
  ATTESTING_SET_LIMIT* = 16384

  # Gwei values
  # ---------------------------------------------------------------
  # 2**13 * 10**9 (= 8,192,000,000,000) Gwei
  MAX_EFFECTIVE_BALANCE_IZAR*: uint64 = 8192000000000'u64

  # Max operations per block
  # ---------------------------------------------------------------
  # 2**4 (= 16)
  MAX_ATTESTATIONS_IZAR* = 16
  # 9 * 2**6 (= 576) signatures
  MAX_ATTESTATION_SIGNATURES_PER_BLOCK* = 576
  # 3 * 2**5 (= 96) signatures
  MAX_ORBIT_ATTESTATION_SIGNATURES_PER_BLOCK* = 96

  # Execution requests
  # ---------------------------------------------------------------
  # 2**6 (= 64)
  MAX_LEGACY_BUILDER_DEPOSIT_REQUESTS_PER_PAYLOAD* = 64
  # 2**6 (= 64)
  MAX_VALIDATOR_DEPOSIT_REQUESTS_PER_PAYLOAD* = 64

  # Pending deposits processing
  # ---------------------------------------------------------------
  # 2**7 (= 128) pending deposits
  MAX_PENDING_DEPOSITS_PER_EPOCH_IZAR* = 128
