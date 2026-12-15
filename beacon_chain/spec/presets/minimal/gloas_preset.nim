# beacon_chain
# Copyright (c) 2025-2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

# Minimal preset - Gloas
# https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.6/presets/minimal/gloas.yaml
const
  # Misc
  # ---------------------------------------------------------------
  # [customized] 2**4 (= 16) validators
  PTC_SIZE* = 16

  # Max operations per block
  # ---------------------------------------------------------------
  # 2**2 (= 4) attestations
  MAX_PAYLOAD_ATTESTATIONS* = 4

  # Execution
  # ---------------------------------------------------------------
  # 2**6 (= 64) builder deposit requests
  MAX_BUILDER_DEPOSIT_REQUESTS_PER_PAYLOAD* = 64
  # 2**4 (= 16) builder exit requests
  MAX_BUILDER_EXIT_REQUESTS_PER_PAYLOAD* = 16

  # Withdrawals processing
  # ---------------------------------------------------------------
  # [customized] 2**4 (= 16) builders
  MAX_BUILDERS_PER_WITHDRAWALS_SWEEP* = 16
