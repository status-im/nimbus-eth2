# beacon_chain
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

# Mainnet preset - Izar (Gnosis version not available yet; EF mainnet for now)
# https://github.com/ethereum/consensus-specs/blob/9954c20cef5b2e7978788f819f6b6e1db1d53a33/presets/mainnet/izar.yaml
const
  # Misc
  # ---------------------------------------------------------------
  # 2**5 (= 32) validators
  PTC_SIZE_IZAR*: uint64 = 32

  # Gwei values
  # ---------------------------------------------------------------
  # 2**13 * 10**9 (= 8,192,000,000,000) Gwei
  MAX_EFFECTIVE_BALANCE_IZAR*: uint64 = 8192000000000'u64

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
  # 2**4 (= 16)
  MAX_SET_SWEEP_THRESHOLD_REQUESTS_PER_PAYLOAD*: uint64 = 16
