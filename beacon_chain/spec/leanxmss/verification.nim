# beacon_chain
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

import
  stew/endians2,
  ./keccak_batch, ./primitives

export LeanXmssPubkey, LeanXmssMessage, LeanXmssSignature

# https://github.com/ethereum/consensus-specs/blob/v1.7.4/specs/izar/beacon-chain.md#new-xmss_verify
# https://github.com/ethereum/lean-xmss-specs/blob/v0.3/formal/Scheme/Spec.lean
func xmss_verify*(
    pubkey: LeanXmssPubkey, message: LeanXmssMessage,
    signature: LeanXmssSignature): bool =
  ## Return `true` only if `signature` is a signature of `message` by `pubkey`
  ## at the leaf that `signature` carries.
  let key = pubkey.toParts()
  var
    sig = signature.toParts()
    digest {.noinit.}: array[1, Digest]
  keccak256(
    [DigestInput(
      randomizer: sig.randomizer,
      pubkey: key,
      frame: FRAME,
      message: message,
      leafIndex: sig.leafIndex)],
    digest)
  if not digest[0].hasTargetSum:
    return false

  let leafIndex = uint32.fromBytesBE(sig.leafIndex)
  advanceChains(
    key.param, leafIndex, sig.chains, digest[0].digits, LAST_DIGITS)

  var
    node = hashChainEnds(key.param, leafIndex, sig.chains)
    index = leafIndex
  for z in 0 ..< H:
    let children =
      if (index and 1) == 0:
        [node, sig.path[z]]
      else:
        [sig.path[z], node]
    index = index shr 1
    node = hashChildren(key.param, z + 1, index, children)
  node == key.root
