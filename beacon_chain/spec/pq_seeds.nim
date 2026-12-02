# beacon_chain
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

## Seeds of the post-quantum keys of a validator or builder (ERC-8517).
##
## A tree of nodes is built from a seed, usually the BIP-39 seed of a
## mnemonic, by hardened derivation with HMAC-SHA512. The key of the node at
## `m/5326/3600/<chain_id>/<role>/<account>` is the account seed of one
## validator or builder on one network, and the seed of its leanXMSS key and
## that of its VRF tree are expanded from it:
##
##   xmss_seed = HKDF-Expand(account_seed, "leanXMSS key", 32)
##   vrf_seed  = HKDF-Expand(account_seed, "VRF key", 32)
##
## https://github.com/ethereum/ERCs/blob/master/ERCS/erc-8517.md

import
  results,
  stew/[byteutils, endians2],
  nimcrypto/[hash, hmac, sha2]

export results

const
  MASTER_KEY_DOMAIN = "Ethereum PQ seed"
  PQ_PURPOSE* = 5326'u64
  COIN_TYPE* = 3600'u64
  HARDENED_OFFSET* = 1'u64 shl 31
  ROLE_VALIDATOR* = 0'u64
  ROLE_BUILDER* = 1'u64
  XMSS_SEED_INFO = "leanXMSS key"
  VRF_SEED_INFO = "VRF key"

type
  PqSeed* = array[32, byte]

  PqSeedNode* = object
    ## A node of the tree of a seed
    key*: PqSeed
    chain_code*: PqSeed

func init(T: type PqSeedNode, digest: MDigest[512]): PqSeedNode =
  var res: PqSeedNode
  res.key[0 ..< 32] = digest.data.toOpenArray(0, 31)
  res.chain_code[0 ..< 32] = digest.data.toOpenArray(32, 63)
  res

func derive_master_node*(seed: openArray[byte]): Result[PqSeedNode, cstring] =
  ## The node `m` of ``seed``, which has 16 to 64 bytes.
  if seed.len < 16 or seed.len > 64:
    return err("ERC-8517: seed must have 16 to 64 bytes")
  ok PqSeedNode.init(sha512.hmac(MASTER_KEY_DOMAIN.toBytes(), seed))

func derive_child_node*(
    node: PqSeedNode, index: uint64): Result[PqSeedNode, cstring] =
  ## The child ``index`` of ``node``. Every child is hardened.
  if index >= HARDENED_OFFSET:
    return err("ERC-8517: index must be below 2**31")
  var data {.noinit.}: array[37, byte]
  data[0] = 0x00
  data[1 ..< 33] = node.key
  data[33 ..< 37] = uint32(index + HARDENED_OFFSET).toBytesBE()
  ok PqSeedNode.init(sha512.hmac(node.chain_code, data))

func derive_role_node*(
    seed: openArray[byte], chain_id, role: uint64):
    Result[PqSeedNode, cstring] =
  ## The node `m/5326/3600/<chain_id>/<role>` of ``seed``, the parent of the
  ## accounts of one role on one network.
  if chain_id < 1 or chain_id >= HARDENED_OFFSET:
    return err("ERC-8517: chain ID must be in [1, 2**31)")
  if role != ROLE_VALIDATOR and role != ROLE_BUILDER:
    return err("ERC-8517: unsupported role")
  var node = ? derive_master_node(seed)
  for index in [PQ_PURPOSE, COIN_TYPE, chain_id, role]:
    node = ? derive_child_node(node, index)
  ok node

func derive_account_seed*(
    role_node: PqSeedNode, account: uint64): Result[PqSeed, cstring] =
  ## The account seed of ``account`` under ``role_node``.
  ok (? derive_child_node(role_node, account)).key

func derive_account_seed*(
    seed: openArray[byte], chain_id, role, account: uint64):
    Result[PqSeed, cstring] =
  ## The account seed at `m/5326/3600/<chain_id>/<role>/<account>` of
  ## ``seed``.
  derive_account_seed(? derive_role_node(seed, chain_id, role), account)

func hkdfExpand32(prk: PqSeed, info: string): PqSeed =
  ## The first block of the expand step of HKDF (RFC 5869) with SHA-256,
  ## which is all of a 32-byte output: `HMAC(prk, info || 0x01)`.
  var data = info.toBytes()
  data.add 0x01'u8
  sha256.hmac(prk, data).data

func derive_xmss_seed*(account_seed: PqSeed): PqSeed =
  ## The seed of the leanXMSS key of ``account_seed``.
  hkdfExpand32(account_seed, XMSS_SEED_INFO)

func derive_vrf_seed*(account_seed: PqSeed): PqSeed =
  ## The seed of the VRF tree of ``account_seed``. A builder has none.
  hkdfExpand32(account_seed, VRF_SEED_INFO)
