# beacon_chain
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

# Mainnet preset - Heze (Gnosis version not available yet; EF mainnet for now)
# https://github.com/ethereum/consensus-specs/blob/02c6914d339734be9aacc6c1cb627970b27c4cd4/presets/mainnet/heze.yaml
const
  # Execution
  # ---------------------------------------------------------------
  # 2**10 (= 1,024) validator PQ registration requests
  MAX_VALIDATOR_PQ_REGISTRATION_REQUESTS_PER_PAYLOAD* = 1024
  # 2**10 (= 1,024) builder PQ registration requests
  MAX_BUILDER_PQ_REGISTRATION_REQUESTS_PER_PAYLOAD* = 1024
