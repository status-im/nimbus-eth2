# beacon_chain
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

# Mainnet preset - PQ (Gnosis version not available yet; EF mainnet for now)
# https://github.com/ethereum/consensus-specs/blob/9954c20cef5b2e7978788f819f6b6e1db1d53a33/presets/mainnet/pq.yaml
const
  # Misc
  # ---------------------------------------------------------------
  # 3 epochs
  ATTESTING_SET_EPOCHS*: uint64 = 3
  # 2**14 (= 16,384) validators
  ATTESTING_SET_LIMIT*: uint64 = 16384

  # Max operations per block
  # ---------------------------------------------------------------
  # 2**4 (= 16)
  MAX_ATTESTATIONS_PQ*: uint64 = 16
  # 2**10 (= 1,024) signatures
  MAX_ATTESTATION_SIGNATURES_PER_BLOCK*: uint64 = 1024
  # 2**7 (= 128) signatures
  MAX_ATTESTER_SLASHING_SIGNATURES_PER_BLOCK*: uint64 = 128
  # 2**7 (= 128) signatures
  MAX_ORBIT_ATTESTATION_SIGNATURES_PER_BLOCK*: uint64 = 128
  # 2**6 (= 64) attester slashings
  MAX_ATTESTER_SLASHINGS_PQ*: uint64 = 64

  # Type-specific SSZ bounds, not of the specification
  # ---------------------------------------------------------------
  # 199,240 bytes, ~195 KiB
  MAX_SIGNED_EXECUTION_PAYLOAD_BID_SIZE_PQ*: uint64 = 199240
