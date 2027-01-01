# beacon_chain
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

# Minimal preset - Izar
# https://github.com/ethereum/consensus-specs/blob/3da78e0f1886539ed991758d1f278d6370a19f4d/presets/minimal/izar.yaml
const
  # Misc
  # ---------------------------------------------------------------
  # [customized] 2**3 (= 8) validators
  PTC_SIZE_IZAR*: uint64 = 8
  # 3 epochs
  ATTESTING_SET_EPOCHS*: uint64 = 3
  # 2**14 (= 16,384) validators
  ATTESTING_SET_LIMIT*: uint64 = 16384

  # Gwei values
  # ---------------------------------------------------------------
  # 2**13 * 10**9 (= 8,192,000,000,000) Gwei
  MAX_EFFECTIVE_BALANCE_IZAR*: uint64 = 8192000000000'u64

  # Max operations per block
  # ---------------------------------------------------------------
  # 2**4 (= 16)
  MAX_ATTESTATIONS_IZAR*: uint64 = 16
  # [customized] 2**7 (= 128) signatures
  MAX_ATTESTATION_SIGNATURES_PER_BLOCK*: uint64 = 128
  # [customized] 2**4 (= 16) signatures
  MAX_ORBIT_ATTESTATION_SIGNATURES_PER_BLOCK*: uint64 = 16

  # Execution requests
  # ---------------------------------------------------------------
  # 2**6 (= 64)
  MAX_LEGACY_BUILDER_DEPOSIT_REQUESTS_PER_PAYLOAD*: uint64 = 64
  # 2**6 (= 64)
  MAX_VALIDATOR_DEPOSIT_REQUESTS_PER_PAYLOAD*: uint64 = 64

  # Pending deposits processing
  # ---------------------------------------------------------------
  # 2**7 (= 128) pending deposits
  MAX_PENDING_DEPOSITS_PER_EPOCH_IZAR*: uint64 = 128
