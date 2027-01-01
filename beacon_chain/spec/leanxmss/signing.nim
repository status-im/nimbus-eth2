# beacon_chain
# Copyright (c) 2026-2027 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

## leanXMSS key generation and signing.

import
  results, stew/endians2,
  ./keccak_batch, ./primitives

from std/atomics import Atomic, fetchAdd, moRelaxed
from nimcrypto/utils import burnMem

export
  results, LeanXmssSeed, LeanXmssPubkey, LeanXmssMessage, LeanXmssSignature

const hasThreadSupport = compileOption("threads")

when hasThreadSupport:
  import taskpools/taskpools
else:
  type Taskpool = ref object

const
  CACHED_LEVEL = 10
    ## Secret keys hold the levels of the tree from here up. The levels below are
    ## hashed again for each signature, for the `2^CACHED_LEVEL` leaves around
    ## the one that signs.
  MAX_ATTEMPTS = 1'u64 shl 32

type
  LeanXmssSecretKey* = ref object
    seed: LeanXmssSeed
    prf: array[32, byte]
    param: Digest
    logLifetime: int
    upper: seq[seq[Digest]]
      ## Levels `subtreeHeight(logLifetime) .. H` of the tree. Those from
      ## `logLifetime` up, except the root, are a node followed by a surrogate.

  KeysInput = object
    tag: array[12, byte]
    firstLeaf: array[4, byte]
    lastLeaf: array[4, byte]
    address: Address
    seed: LeanXmssSeed

  KeysOutput = object
    param: Digest
    prf: array[32, byte]

  RandomizerInput = object
    prf: array[32, byte]
    param: Digest
    frame: FramedContext
    message: LeanXmssMessage
    leafIndex: array[4, byte]

  KeygenWork = object
    param: Digest
    seed: LeanXmssSeed
    height: int
    count: int
    nodes: ptr seq[Digest]
    next: Atomic[int]

static:
  doAssert sizeof(KeysInput) == 74
  doAssert sizeof(KeysOutput) == 52
  doAssert sizeof(RandomizerInput) == 116

const KEYS_TAG = block:
  var res: array[12, byte]
  for i, c in "leanXMSS":
    res[i] = byte(c)
  res

func subtreeHeight(logLifetime: int): int =
  min(CACHED_LEVEL, logLifetime)

func cacheLen(logLifetime: int): int =
  1 shl max(logLifetime - CACHED_LEVEL, 0)

# Tree
# ------------------------------------------------------------------------------

func deriveSecrets[O](
    param: Digest, address: Address, seed: LeanXmssSeed,
    output: var array[1, O]) =
  var input =
    [TweakedInput[LeanXmssSeed](param: param, address: address, data: seed)]
  shake256(input, output)
  burnMem(input)

func chainStarts(
    param: Digest, seed: LeanXmssSeed, leafIndex: uint32,
    values: var array[1, array[V, Digest]]) =
  deriveSecrets(
    param, address(AddressType.WotsPrf, leafIndex, 0, 0), seed, values)

func surrogate(param: Digest, seed: LeanXmssSeed, level: int): Digest =
  ## Stand-in for node 1 of `level`, the root of a subtree of leaves that the
  ## key does not have.
  var res {.noinit.}: array[1, Digest]
  deriveSecrets(
    param, address(AddressType.Surrogate, 0, uint32(level), 1), seed, res)
  res[0]

func hashLeaves(
    param: Digest, seed: LeanXmssSeed, first: uint32,
    leaves: var openArray[Digest]) =
  ## Set `leaves` to those from index `first` on.
  var
    secretInputs {.noinit.}: array[LANES, TweakedInput[LeanXmssSeed]]
    chains {.noinit.}: array[LANES, array[V, Digest]]
    pubkeyInputs {.noinit.}: array[LANES, TweakedInput[array[V, Digest]]]
    batch {.noinit.}: array[LANES, Digest]

  # Trees of 1 or 2 leaves don't fill a batch, and ignore the rest of it
  for start in countup(0, leaves.high, LANES):
    template leafIndex(k: int): uint32 = first + uint32(start + k)

    for k in 0 ..< LANES:
      secretInputs[k] = TweakedInput[LeanXmssSeed](
        param: param,
        address: address(AddressType.WotsPrf, leafIndex(k), 0, 0),
        data: seed)
    shake256(secretInputs, chains)
    for k in 0 ..< LANES:
      advanceChains(param, leafIndex(k), chains[k], FIRST_DIGITS, LAST_DIGITS)
      pubkeyInputs[k] = TweakedInput[array[V, Digest]](
        param: param,
        address: wotsPubkeyAddress(leafIndex(k)),
        data: chains[k])
    keccak256(pubkeyInputs, batch)
    for k in 0 ..< min(LANES, leaves.len - start):
      leaves[start + k] = batch[k]

  burnMem(secretInputs)

func hashLevel(
    param: Digest, level: int, first: uint32, children: openArray[Digest],
    parents: var openArray[Digest]) =
  ## Set `parents` to the nodes of `level` from index `first` on. They may
  ## overwrite `children` from the start, which are not read again once hashed.
  let
    count = children.len div 2
    batched = count - count mod LANES
  var
    inputs {.noinit.}: array[LANES, TweakedInput[array[2, Digest]]]
    batch {.noinit.}: array[LANES, Digest]
  for start in countup(0, batched - LANES, LANES):
    for k in 0 ..< LANES:
      let i = start + k
      inputs[k] = TweakedInput[array[2, Digest]](
        param: param,
        address: treeAddress(level, first + uint32(i)),
        data: [children[2 * i], children[2 * i + 1]])
    keccak256(inputs, batch)
    for k in 0 ..< LANES:
      parents[start + k] = batch[k]
  for i in batched ..< count:
    parents[i] = hashChildren(
      param, level, first + uint32(i),
      [children[2 * i], children[2 * i + 1]])

func hashSubtree(
    param: Digest, seed: LeanXmssSeed, leafIndex: uint32, height: int,
    path: var array[H, Digest]): Digest =
  ## Return the node of level `height` above `leafIndex`, and set `path` to the
  ## siblings of the nodes between the two, up to but excluding `height`.
  var nodes {.noinit.}: array[1 shl CACHED_LEVEL, Digest]
  let
    leaves = 1 shl height
    position = int(leafIndex and uint32(leaves - 1))
    first = leafIndex - uint32(position)
  hashLeaves(param, seed, first, nodes.toOpenArray(0, leaves - 1))
  for z in 0 ..< height:
    path[z] = nodes[(position shr z) xor 1]
    hashLevel(
      param, z + 1, first shr (z + 1),
      nodes.toOpenArray(0, (leaves shr z) - 1), nodes)
  nodes[0]

func hashUpperLevels(key: LeanXmssSecretKey) =
  ## Extend the nodes of the lowest level of `key` to the root.
  for i in 0 ..< key.upper.high:
    let z = subtreeHeight(key.logLifetime) + i
    if z >= key.logLifetime:
      key.upper[i][1] = surrogate(key.param, key.seed, z)
    hashLevel(key.param, z + 1, 0, key.upper[i], key.upper[i + 1])

# Keys
# ------------------------------------------------------------------------------

func lastLeaf(logLifetime: int): uint32 =
  uint32((1'u64 shl logLifetime) - 1)

func init(
    T: type LeanXmssSecretKey, seed: LeanXmssSeed, logLifetime: int): T =
  ## A key whose tree is allocated, but not yet computed.
  var
    input = [KeysInput(
      tag: KEYS_TAG,
      firstLeaf: 0'u32.toBytesBE(),
      lastLeaf: lastLeaf(logLifetime).toBytesBE(),
      address: address(AddressType.Keys, 0, 0, 0),
      seed: seed)]
    output {.noinit.}: array[1, KeysOutput]
  shake256(input, output)
  let
    height = subtreeHeight(logLifetime)
    key = T(
      seed: seed,
      prf: output[0].prf,
      param: output[0].param,
      logLifetime: logLifetime,
      upper: newSeq[seq[Digest]](H - height + 1))
  burnMem(input)
  burnMem(output)

  for z in height ..< H:
    key.upper[z - height] = newSeq[Digest](1 shl max(logLifetime - z, 1))
  key.upper[^1] = newSeq[Digest](1)
  key

func root(key: LeanXmssSecretKey): Digest =
  key.upper[^1][0]

func pubkey*(key: LeanXmssSecretKey): LeanXmssPubkey =
  PubkeyParts(param: key.param, root: key.root).toBytes()

func logLifetime*(key: LeanXmssSecretKey): int =
  ## The key can sign at the leaf indices below `2^logLifetime`.
  key.logLifetime

proc hashSubtrees(work: ptr KeygenWork): bool =
  var path {.noinit.}: array[H, Digest]
  while true:
    let i = work[].next.fetchAdd(1, moRelaxed)
    if i >= work[].count:
      return true
    work[].nodes[][i] = hashSubtree(
      work[].param, work[].seed, uint32(i) shl work[].height, work[].height,
      path)

proc xmss_keygen*(
    seed: LeanXmssSeed, logLifetime: int,
    taskpool: Taskpool = nil): Result[LeanXmssSecretKey, cstring] =
  ## Generate the key of `seed` that can sign at the leaf indices below
  ## `2^logLifetime`.
  if logLifetime notin 0 .. H:
    return err("leanXMSS: lifetime exceeds 2^32 leaves")

  let key = LeanXmssSecretKey.init(seed, logLifetime)
  var work = KeygenWork(
    param: key.param,
    seed: seed,
    height: subtreeHeight(logLifetime),
    count: cacheLen(logLifetime),
    nodes: addr key.upper[0])
  when hasThreadSupport:
    var helpers: seq[Flowvar[bool]]
    if taskpool != nil:
      for _ in 1 ..< min(taskpool.numThreads, work.count):
        helpers.add taskpool.spawn hashSubtrees(addr work)
  discard hashSubtrees(addr work)
  when hasThreadSupport:
    for helper in helpers.mitems:
      discard sync(move(helper))
  burnMem(work.seed)

  key.hashUpperLevels()
  ok key

func burn*(key: LeanXmssSecretKey) =
  burnMem(key.seed)
  burnMem(key.prf)
  key.upper.reset()

# Cache
# ------------------------------------------------------------------------------

func toCacheBytes*(key: LeanXmssSecretKey): seq[byte] =
  ## The part of `key` that is slow to compute, without its secrets, in the
  ## format of https://github.com/ethereum/eth-xmss-vrf
  let count = cacheLen(key.logLifetime)
  var res = newSeqOfCap[byte](8 + count * N)
  res.add 0'u32.toBytesLE()
  res.add lastLeaf(key.logLifetime).toBytesLE()
  for i in 0 ..< count:
    res.add key.upper[CACHED_LEVEL - subtreeHeight(key.logLifetime)][i]
  move(res) # With refc, returning `res` itself would copy it

proc fromCacheBytes*(
    T: type LeanXmssSecretKey, seed: LeanXmssSeed, pubkey: LeanXmssPubkey,
    cache: openArray[byte]): Result[T, cstring] =
  ## Load the key of `seed` from its `toCacheBytes`.
  ##
  ## `pubkey` must come from a trusted source, not from a file next to `cache`:
  ## this only detects a `cache` that does not match it. A key with a forged
  ## `pubkey` and `cache` signs other digests than the correct one, and thus
  ## reuses the leaf indices that the latter has already used.
  const invalidCache = cstring "leanXMSS: cache does not belong to the key"

  if cache.len < 8 or
      uint32.fromBytesLE(cache.toOpenArray(0, 3)) != 0:
    return err(invalidCache)
  let last = uint32.fromBytesLE(cache.toOpenArray(4, 7))
  var logLifetime = 0
  while lastLeaf(logLifetime) < last:
    inc logLifetime
  if lastLeaf(logLifetime) != last or
      cache.len != 8 + cacheLen(logLifetime) * N:
    return err(invalidCache)

  let key =
    if logLifetime < CACHED_LEVEL:
      # The cache does not have the levels below `CACHED_LEVEL`
      let key = ? xmss_keygen(seed, logLifetime)
      if key.toCacheBytes() != cache:
        key.burn()
        return err(invalidCache)
      key
    else:
      let key = T.init(seed, logLifetime)
      if key.param != pubkey.toParts().param:
        key.burn()
        return err(invalidCache)
      copyMem(addr key.upper[0][0], addr cache[8], cacheLen(logLifetime) * N)
      key.hashUpperLevels()
      key
  if key.pubkey != pubkey:
    key.burn()
    return err(invalidCache)
  ok key

# Signing
# ------------------------------------------------------------------------------

func plus(randomizer: Digest, offset: uint64): Digest =
  ## Big-endian addition modulo `2^(8 * N)`.
  var
    res = randomizer
    carry = offset
  for i in countdown(N - 1, 0):
    if carry == 0:
      break
    carry += uint64(res[i])
    res[i] = byte(carry and 0xff)
    carry = carry shr 8
  res

func findRandomizer(
    input: DigestInput): Opt[tuple[randomizer: Digest, digits: Digits]] =
  ## The first randomizer, counting from the one in `input`, that results in a
  ## digest which can be signed.
  var
    inputs {.noinit.}: array[LANES, DigestInput]
    digests {.noinit.}: array[LANES, Digest]
  for candidate in inputs.mitems:
    candidate = input
  for attempt in countup(0'u64, MAX_ATTEMPTS - LANES, LANES):
    for k in 0 ..< LANES:
      inputs[k].randomizer = input.randomizer.plus(attempt + uint64(k))
    keccak256(inputs, digests)
    for k in 0 ..< LANES:
      if digests[k].hasTargetSum:
        return Opt.some (inputs[k].randomizer, digests[k].digits)
  Opt.none tuple[randomizer: Digest, digits: Digits]

# https://github.com/ethereum/consensus-specs/blob/v1.7.4/specs/izar/beacon-chain.md#new-xmss_sign
# https://github.com/ethereum/lean-xmss-specs/blob/v0.3/formal/Scheme/Spec.lean
func xmss_sign*(
    key: LeanXmssSecretKey, leafIndex: uint64,
    message: LeanXmssMessage): Result[LeanXmssSignature, cstring] =
  ## Return the signature of `message` at `leafIndex`.
  if key.upper.len == 0:
    return err("leanXMSS: key has been erased")
  if leafIndex >= 1'u64 shl key.logLifetime:
    return err("leanXMSS: leaf index exceeds the lifetime of the key")

  let height = subtreeHeight(key.logLifetime)
  var sig {.noinit.}: SignatureParts
  sig.leafIndex = uint32(leafIndex).toBytesBE()

  # The signed digest depends on the root. Signing the same message under a tree
  # that is not the one of the seed, and then again under the correct one, thus
  # uses the leaf twice. Refuse if the subtree of this leaf shows such a mismatch.
  let node =
    hashSubtree(key.param, key.seed, uint32(leafIndex), height, sig.path)
  if node != key.upper[0][int(leafIndex shr height)]:
    return err("leanXMSS: cached tree does not match the seed")
  for z in height ..< H:
    sig.path[z] = key.upper[z - height][int(leafIndex shr z) xor 1]

  var
    randomizerInput = [RandomizerInput(
      prf: key.prf,
      param: key.param,
      frame: FRAME,
      message: message,
      leafIndex: sig.leafIndex)]
    randomizer {.noinit.}: array[1, Digest]
  keccak256(randomizerInput, randomizer)
  burnMem(randomizerInput)

  let (finalRandomizer, digits) = findRandomizer(DigestInput(
    randomizer: randomizer[0],
    pubkey: PubkeyParts(param: key.param, root: key.root),
    frame: FRAME,
    message: message,
    leafIndex: sig.leafIndex)).valueOr:
      return err("leanXMSS: no suitable randomizer found")
  sig.randomizer = finalRandomizer

  var chains {.noinit.}: array[1, array[V, Digest]]
  chainStarts(key.param, key.seed, uint32(leafIndex), chains)
  advanceChains(
    key.param, uint32(leafIndex), chains[0], FIRST_DIGITS, digits)
  sig.chains = chains[0]

  ok sig.toBytes()
