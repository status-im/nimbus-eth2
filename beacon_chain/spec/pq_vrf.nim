# beacon_chain
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

## VRF trees for the PQ fork's RANDAO (leanVRF).
##
## The VRF tree is a Merkle tree of depth `VRF_TREE_DEPTH` (32) hashed with
## `shake256`, the first 40 bytes of SHAKE256, with one leaf for each slot. A
## validator has a secret for each slot, and the leaf of the slot commits to
## it. A proof reveals the secret of its slot, followed by the branch of the
## leaf, which holds commitments only.
##
## https://github.com/ethereum/consensus-specs/blob/eda0e51e7ff0411b57e2947a285225c4f5ad059a/specs/_features/pq/validator.md#vrf-tree
##
## The trees are leanVM's `lean_vrf`, through the library of `xmss`. A devnet
## key is built over a range of slots (`vrf_slots` of the genesis tooling),
## and every subtree without a slot of the range is a surrogate: its root is
## not that of the full tree, which takes `2^32` leaves to hash. Proofs of
## such a tree verify as those of a full one.

import
  results,
  stew/byteutils,
  nimcrypto/keccak,
  json_serialization,
  ssz_serialization/codec,
  ./xmss

export results, json_serialization, codec, xmss

const
  VRF_TREE_DEPTH* = 32
  VRF_VALUE_SIZE* = 40
  VRF_PROOF_SIZE* = VRF_VALUE_SIZE * (VRF_TREE_DEPTH + 1)

type
  VRFValue* = object
    ## 40 bytes of a VRF tree: a secret, a leaf, a node or its root
    blob*: array[VRF_VALUE_SIZE, byte]

  VRFRoot* = VRFValue

  VRFProofArray* = array[VRF_TREE_DEPTH + 1, VRFValue]
    ## The secret of a slot, then the 32 siblings of its leaf, bottom up

  VrfSlotRange* = XMSSLeafRange
    ## The slots a VRF key opens, both ends included: the ranges of the keys
    ## of both kinds are written alike

  LeanVrfKeyObj {.importc: "struct LeanVrfKey", incompleteStruct.} = object
  LeanVrfKeyPtr = ptr LeanVrfKeyObj

  VrfKey* = object
    ## A VRF key, owned by the Rust library. Not copyable: share it through
    ## `ref`.
    key: LeanVrfKeyPtr
    root*: VRFRoot

  VrfKeyRef* = ref VrfKey

proc leanvrf_key_gen_many(
  seeds: ptr byte, count: csize_t, first, last: uint32, threads: csize_t,
  roots_out: ptr byte, keys_out: ptr LeanVrfKeyPtr): csize_t {.
  importc, cdecl.}
proc leanvrf_key_from_cache(
  seed: ptr byte, root: ptr byte, cache: ptr byte,
  cache_len: csize_t): LeanVrfKeyPtr {.importc, cdecl.}
proc leanvrf_key_from_cache_many(
  seeds: ptr byte, roots: ptr byte, caches: ptr ptr byte,
  cache_lens: ptr csize_t, count, threads: csize_t,
  keys_out: ptr LeanVrfKeyPtr): csize_t {.importc, cdecl.}
proc leanvrf_key_cache(
  key: LeanVrfKeyPtr, cache_out: ptr byte,
  capacity: csize_t): csize_t {.importc, cdecl.}
proc leanvrf_proof(
  key: LeanVrfKeyPtr, slot: uint32, proof_out: ptr byte): cint {.
  importc, cdecl.}
proc leanvrf_verify(
  root: ptr byte, slot: uint64, proof: ptr byte): cint {.importc, cdecl.}
proc leanvrf_key_free(key: LeanVrfKeyPtr) {.importc, cdecl.}

# https://github.com/ethereum/consensus-specs/blob/eda0e51e7ff0411b57e2947a285225c4f5ad059a/specs/_features/pq/beacon-chain.md#new-shake256
func shake256*(data: openArray[byte]): VRFValue =
  ## Return the first 40 bytes of the SHAKE256 output of ``data``.
  var ctx: keccak.shake256
  ctx.init()
  ctx.update(data)
  ctx.xof()
  discard ctx.output(result.blob)
  ctx.clear()

# ----------------------------------------------------------------------------
# Keys

proc `=destroy`*(x: var VrfKey) =
  if x.key != nil:
    leanvrf_key_free(x.key)
    x.key = nil

proc `=copy`*(dest: var VrfKey, src: VrfKey) {.error.}

func vrfCachedLevel(slots: VrfSlotRange): int =
  ## The height of the layer that the cache of a key over ``slots`` stores:
  ## half that of the range's subtree, rounded up.
  let count = uint64(slots.last - slots.first) + 1
  var log = 0
  while (1'u64 shl log) < count:
    inc log
  (log + 1) div 2

func vrfCacheSize*(slots: VrfSlotRange): int =
  ## The size of the cache of a key over ``slots``: its range, then its
  ## cached layer.
  let level = vrfCachedLevel(slots)
  8 + VRF_VALUE_SIZE * int(
    (slots.last shr level) - (slots.first shr level) + 1)

func vrfRecordSize*(slots: VrfSlotRange): int =
  ## The size of a record of the `.vrf` file of the genesis tooling for keys
  ## over ``slots``: the root, then the cache.
  VRF_VALUE_SIZE + vrfCacheSize(slots)

proc newVrfKeys*(
    seeds: openArray[array[32, byte]], slots: VrfSlotRange,
    threads = 0): seq[Opt[VrfKeyRef]] =
  ## The VRF keys of ``seeds`` over ``slots``, built in parallel on
  ## ``threads`` threads (0: one per core). A key hashes every slot of its
  ## range once: about a second for `2^20` slots.
  var res = newSeq[Opt[VrfKeyRef]](seeds.len)
  if seeds.len == 0 or not slots.isValid:
    return res
  var
    flatSeeds = newSeq[byte](32 * seeds.len)
    roots = newSeq[byte](VRF_VALUE_SIZE * seeds.len)
    keys = newSeq[LeanVrfKeyPtr](seeds.len)
  for i, seed in seeds:
    flatSeeds[32 * i ..< 32 * (i + 1)] = seed
  discard leanvrf_key_gen_many(
    addr flatSeeds[0], csize_t(seeds.len), slots.first, slots.last,
    csize_t(threads), addr roots[0], addr keys[0])
  for i in 0 ..< seeds.len:
    if keys[i] == nil:
      res[i] = Opt.none(VrfKeyRef)
    else:
      var root: VRFRoot
      root.blob[0 ..< VRF_VALUE_SIZE] = roots.toOpenArray(
        VRF_VALUE_SIZE * i, VRF_VALUE_SIZE * (i + 1) - 1)
      res[i] = Opt.some VrfKeyRef(key: keys[i], root: root)
  res

proc newVrfKey*(
    seed: openArray[byte], root: VRFRoot,
    cache: openArray[byte]): Opt[VrfKeyRef] =
  ## Loads the VRF key of the 32-byte ``seed`` from ``cache``, the `cache` of
  ## the key with root ``root`` (or the bytes after the root in a record of
  ## the `.vrf` file of the genesis tooling), without hashing its range. A
  ## cache that is not that of the key is refused.
  if seed.len != 32 or cache.len == 0:
    return Opt.none(VrfKeyRef)
  var
    seedArr: array[32, byte]
    rootArr = root.blob
  seedArr[0 ..< 32] = seed
  let key = leanvrf_key_from_cache(
    addr seedArr[0], addr rootArr[0], unsafeAddr cache[0], csize_t(cache.len))
  if key == nil:
    return Opt.none(VrfKeyRef)
  Opt.some VrfKeyRef(key: key, root: root)

proc newVrfKeysFromCaches*(
    seeds: openArray[array[32, byte]], roots: openArray[VRFRoot],
    caches: openArray[seq[byte]], threads = 0): seq[Opt[VrfKeyRef]] =
  ## `newVrfKey` for many keys, in parallel on ``threads`` threads (0: one per
  ## core): key `i` is that of `seeds[i]`, loaded from `caches[i]`, the cache
  ## of the key with root `roots[i]`. A key whose cache is refused is none.
  doAssert seeds.len == roots.len and seeds.len == caches.len
  var res = newSeq[Opt[VrfKeyRef]](seeds.len)
  if seeds.len == 0:
    return res
  var
    flatSeeds = newSeq[byte](32 * seeds.len)
    flatRoots = newSeq[byte](VRF_VALUE_SIZE * seeds.len)
    cachePtrs = newSeq[ptr byte](seeds.len)
    cacheLens = newSeq[csize_t](seeds.len)
    keys = newSeq[LeanVrfKeyPtr](seeds.len)
  for i in 0 ..< seeds.len:
    flatSeeds[32 * i ..< 32 * (i + 1)] = seeds[i]
    flatRoots[VRF_VALUE_SIZE * i ..< VRF_VALUE_SIZE * (i + 1)] = roots[i].blob
    if caches[i].len > 0:
      cachePtrs[i] = unsafeAddr caches[i][0]
      cacheLens[i] = csize_t(caches[i].len)
  discard leanvrf_key_from_cache_many(
    addr flatSeeds[0], addr flatRoots[0], addr cachePtrs[0],
    addr cacheLens[0], csize_t(seeds.len), csize_t(threads), addr keys[0])
  for i in 0 ..< seeds.len:
    if keys[i] != nil:
      res[i] = Opt.some VrfKeyRef(key: keys[i], root: roots[i])
  res

proc cache*(key: VrfKeyRef): seq[byte] =
  ## The cache of ``key``, its range and its cached layer, for `newVrfKey`;
  ## empty on failure. It holds no secret: a proof reveals such nodes.
  let len = leanvrf_key_cache(key.key, nil, 0)
  if len == 0:
    return @[]
  var res = newSeq[byte](len)
  if leanvrf_key_cache(key.key, addr res[0], len) != len:
    return @[]
  res

# https://github.com/ethereum/consensus-specs/blob/eda0e51e7ff0411b57e2947a285225c4f5ad059a/specs/_features/pq/validator.md#new-compute_vrf_proof
proc proof*(key: VrfKeyRef, slot: uint64): Opt[VRFProofArray] =
  ## `compute_vrf_proof(vrf_seed, slot)`: the secret for ``slot`` followed
  ## by the Merkle branch of its leaf. None outside the key's range.
  if slot > high(uint32).uint64:
    return Opt.none(VRFProofArray)
  var res: VRFProofArray
  if leanvrf_proof(key.key, uint32(slot), addr res[0].blob[0]) != 1:
    return Opt.none(VRFProofArray)
  Opt.some res

# https://github.com/ethereum/consensus-specs/blob/eda0e51e7ff0411b57e2947a285225c4f5ad059a/specs/_features/pq/beacon-chain.md#new-is_valid_vrf_proof
func verifyVrfProof*(
    root: VRFRoot, slot: uint64, proof: VRFProofArray): bool =
  ## Whether ``proof`` reveals the secret that the leaf at index ``slot`` of
  ## the tree under ``root`` commits to. The leaf commits to all of
  ## ``slot``, whose low 32 bits choose the path.
  static: doAssert sizeof(VRFProofArray) == VRF_PROOF_SIZE
  var
    rootArr = root.blob
    proofArr = proof
  {.noSideEffect.}:
    leanvrf_verify(addr rootArr[0], slot, addr proofArr[0].blob[0]) == 1

# ----------------------------------------------------------------------------
# Conversions, SSZ, JSON

func `==`*(a, b: VRFValue): bool = a.blob == b.blob

func isZero*(x: VRFValue): bool =
  for b in x.blob:
    if b != 0:
      return false
  true

func toHex*(x: VRFValue): string =
  "0x" & byteutils.toHex(x.blob)

func `$`*(x: VRFValue): string = x.toHex()

func shortLog*(x: VRFValue): string =
  byteutils.toHex(x.blob.toOpenArray(0, 3))

func fromRaw*(T: type VRFValue, bytes: openArray[byte]): Result[T, cstring] =
  var res: T
  if bytes.len != VRF_VALUE_SIZE:
    return err("vrf: incorrect length")
  res.blob[0 ..< VRF_VALUE_SIZE] = bytes
  ok res

func fromHex*(T: type VRFValue, hexStr: string): Result[T, cstring] =
  let bytes =
    try:
      hexToSeqByte(hexStr)
    except ValueError:
      return err("vrf: invalid hex")
  T.fromRaw(bytes)

template toSszType*(v: VRFValue): auto = v.blob

func fromSszBytes*(
    T: type VRFValue, bytes: openArray[byte]): T {.raises: [SszError].} =
  if bytes.len != VRF_VALUE_SIZE:
    raiseIncorrectSize VRFValue
  result.blob[0 ..< bytes.len] = bytes

proc writeValue*(
    writer: var JsonWriter, value: VRFValue) {.raises: [IOError].} =
  writer.writeValue(value.toHex())

proc readValue*(
    reader: var JsonReader, value: var VRFValue) {.
    raises: [SerializationError, IOError].} =
  let res = VRFValue.fromHex(reader.readValue(string))
  if res.isErr:
    raiseUnexpectedValue(reader, "Valid hex-encoded 40-byte VRF value expected")
  value = res.get
