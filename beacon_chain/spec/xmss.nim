# beacon_chain
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

## leanXMSS signatures for Izar.
##
## The scheme comes from the `eth-xmss-vrf` crate, pinned to the revision that
## the devnet targets (see `beacon_chain/pq/leanxmss_ffi`), through a small C
## ABI static library.
##
## https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/izar/beacon-chain.md#new-xmss_sign
##
## A key is built over the leaf indices `0 .. 2^b - 1`, where `b` is its log
## lifetime: a key pruned to fewer leaves than the `2^32` of the full tree, as
## the keys of a devnet are, is another key with another public key.

import
  std/[atomics, hashes, os],
  chronos, chronos/threadsync, taskpools,
  results, stew/[byteutils, endians2],
  json_serialization,
  ssz_serialization/codec,
  nimcrypto/[hash, sha2]

export results, json_serialization, codec, taskpools

const
  XMSS_PUBKEY_SIZE* = 40
  XMSS_SIGNATURE_SIZE* = 2264
  XMSS_MESSAGE_SIZE* = 40
    ## A signing root, padded with zero bytes to the 40 bytes that leanXMSS
    ## signs, see `compute_signing_root`
  XMSS_PUBLIC_PARAM_SIZE* = 20

  XMSS_LOG_LIFETIME* = 32
    ## The height of the tree, whatever the leaves a key is pruned to
  XMSS_CACHED_LEVEL* = 13
    ## The level of the tree that the cache of a key stores, that of the
    ## caches next to ERC-8519 keystores

type
  XMSSPubkey* = object
    ## A leanXMSS public key, the public parameter followed by the Merkle root.
    data*: array[XMSS_PUBKEY_SIZE, byte]

  XMSSSignature* = object
    ## A leanXMSS signature, prefixed by its leaf index (u32 big-endian).
    data*: array[XMSS_SIGNATURE_SIZE, byte]

  TrustedXMSSSignature* = object
    ## An `XMSSSignature` that has been verified, as `TrustedSig` is for BLS
    data*: array[XMSS_SIGNATURE_SIZE, byte]

  SomeXMSSSignature* = XMSSSignature | TrustedXMSSSignature

  XMSSLeafIndex* = uint64

  XMSSLeafRange* = tuple[first, last: uint32]
    ## The leaf indices a key signs at, both ends included

  LeanXmssKeyObj {.importc: "struct LeanXmssKey", incompleteStruct.} = object
  LeanXmssKeyPtr = ptr LeanXmssKeyObj

  XMSSSecretKey* = object
    ## Expanded leanXMSS secret key, owned by the Rust library.
    ## Not copyable: share it through `ref`.
    key: LeanXmssKeyPtr
    pubkey*: XMSSPubkey

  XMSSSecretKeyRef* = ref XMSSSecretKey

# ----------------------------------------------------------------------------
# Static library linkage

const
  leanXmssFfiDir = currentSourcePath.parentDir.parentDir / "pq" / "leanxmss_ffi"

  leanXmssRustTarget =
    # Windows builds link with llvm-mingw, whose Rust target is `gnullvm`; the
    # default `msvc` target of Rust on Windows makes libraries it cannot link
    when defined(windows) and defined(amd64):
      "x86_64-pc-windows-gnullvm"
    elif defined(windows) and defined(arm64):
      "aarch64-pc-windows-gnullvm"
    else:
      ""

  leanXmssFfiLib =
    when leanXmssRustTarget.len > 0:
      leanXmssFfiDir / "target" / leanXmssRustTarget / "release" /
        "libleanxmss_ffi.a"
    else:
      leanXmssFfiDir / "target" / "release" / "libleanxmss_ffi.a"

const
  leanXmssRustFlags {.strdefine.} = ""
    ## Compiler flags of the Rust library, instead of those below

  leanXmssDefaultRustFlags =
    # leanXMSS selects its Keccak kernels at compile time: without the vector
    # ones, a signature takes 340 ms where it takes 110 ms with AVX2 and 70 ms
    # with AVX-512. As for the C code, a native build targets the build
    # host; a portable one (`-d:disableMarchNative`) targets x86-64-v3, the
    # AVX2 machines, and `xmssCpuSupport` reports a CPU that lacks it before any of that code
    # runs.
    when leanXmssRustFlags.len > 0:
      leanXmssRustFlags
    elif not defined(disableMarchNative):
      "-C target-cpu=native"
    elif defined(amd64):
      "-C target-cpu=x86-64-v3"
    else:
      ""

  leanXmssNeedsAvx2 =
    defined(amd64) and defined(disableMarchNative) and
      leanXmssRustFlags.len == 0

when leanXmssNeedsAvx2 and defined(linux):
  from std/strutils import contains
when defined(windows):
  from std/strutils import splitWhitespace
  from ../pq/leanxmss_ffi/cargo_build import cargoBuild

static:
  # Build the Rust library on demand; a no-op when it is up to date. Flags set
  # in the environment win.
  when not defined(leanXmssNoCargo):
    when defined(windows):
      # No shell runs the command on Windows
      let (output, code) = cargoBuild(
        leanXmssRustTarget, leanXmssDefaultRustFlags.splitWhitespace())
      if code != 0:
        raiseAssert "failed to build leanxmss_ffi (on Windows, `rustup " &
          "target add " & leanXmssRustTarget & "` installs the target):\n" &
          output
    else:
      let (output, code) = gorgeEx(
        "cd " & quoteShell(leanXmssFfiDir) & " && RUSTFLAGS=\"${RUSTFLAGS:-" &
          leanXmssDefaultRustFlags & "}\" cargo build --release 2>&1")
      if code != 0:
        raiseAssert "failed to build leanxmss_ffi:\n" & output

proc xmssCpuSupport*(): Result[void, string] =
  ## Whether this CPU runs the leanXMSS code of this build: a portable x86-64
  ## build needs AVX2 and BMI2, without which it stops on an illegal
  ## instruction at the first signature.
  when leanXmssNeedsAvx2 and defined(linux):
    let cpuinfo =
      try:
        readFile("/proc/cpuinfo")
      except IOError:
        return ok()
    for feature in ["avx2", "bmi2"]:
      if (" " & feature & " ") notin cpuinfo and
          (" " & feature & "\n") notin cpuinfo:
        return err("this build of the PQ signature scheme needs a CPU with " &
          feature & "; rebuild with -d:leanXmssRustFlags=\"-C " &
          "target-cpu=x86-64\" for this machine")
  ok()

{.passl: leanXmssFfiLib.}
when defined(windows):
  # The system libraries of the Rust standard library on Windows, as
  # `--print native-static-libs` lists them
  {.passl: "-lkernel32 -lntdll -luserenv -lws2_32 -ldbghelp -lsynchronization".}
else:
  {.passl: "-lpthread -ldl -lm".}

proc leanxmss_key_gen(
  seed: ptr byte, first, last: uint32,
  pubkey_out: ptr byte): LeanXmssKeyPtr {.importc, cdecl.}
proc leanxmss_key_gen_many(
  seeds: ptr byte, count: csize_t, first, last: uint32, threads: csize_t,
  pubkeys_out: ptr byte, keys_out: ptr LeanXmssKeyPtr): csize_t {.
  importc, cdecl.}
proc leanxmss_key_free(key: LeanXmssKeyPtr) {.importc, cdecl.}
proc leanxmss_public_param(
  seed: ptr byte, first, last: uint32,
  param_out: ptr byte): cint {.importc, cdecl.}
proc leanxmss_key_from_cache(
  seed: ptr byte, pubkey: ptr byte, cache: ptr byte,
  cache_len: csize_t): LeanXmssKeyPtr {.importc, cdecl.}
proc leanxmss_key_from_cache_many(
  seeds: ptr byte, pubkeys: ptr byte, caches: ptr ptr byte,
  cache_lens: ptr csize_t, count, threads: csize_t,
  keys_out: ptr LeanXmssKeyPtr): csize_t {.importc, cdecl.}
proc leanxmss_key_cache(
  key: LeanXmssKeyPtr, cache_out: ptr byte,
  capacity: csize_t): csize_t {.importc, cdecl.}
proc leanxmss_key_prepare(
  key: LeanXmssKeyPtr, leaf_index: uint32) {.importc, cdecl.}
proc leanxmss_key_leaves(
  key: LeanXmssKeyPtr, first_out, last_out: ptr uint32) {.importc, cdecl.}
proc leanxmss_sign(
  key: LeanXmssKeyPtr, message: ptr byte, leaf_index: uint32,
  signature_out: ptr byte): cint {.importc, cdecl.}
proc leanxmss_verify(
  pubkey: ptr byte, message: ptr byte,
  signature: ptr byte): cint {.importc, cdecl.}

# ----------------------------------------------------------------------------
# Key management

proc `=destroy`*(x: var XMSSSecretKey) =
  if x.key != nil:
    leanxmss_key_free(x.key)
    x.key = nil

proc `=copy`*(dest: var XMSSSecretKey, src: XMSSSecretKey) {.error.}

func isValid*(leaves: XMSSLeafRange): bool =
  leaves.first <= leaves.last

func `$`*(leaves: XMSSLeafRange): string =
  $leaves.first & ":" & $leaves.last

func lifetimeRange*(log_lifetime: uint8): XMSSLeafRange =
  ## The indices `0 .. 2^b - 1` of a tree of log lifetime ``log_lifetime``,
  ## which is at most 32.
  (0'u32, uint32((1'u64 shl min(log_lifetime, XMSS_LOG_LIFETIME)) - 1))

func isXmssLifetime*(leaves: XMSSLeafRange): bool =
  ## Whether ``leaves`` are `0 .. 2^b - 1` for some `b`: no leanXMSS key is
  ## built over other leaves.
  let count = leaves.last.uint64 + 1
  leaves.first == 0 and (count and (count - 1)) == 0

func xmssCacheSize*(leaves: XMSSLeafRange): int =
  ## The size of the cache of a key over ``leaves``: its range, then the
  ## nodes of its tree at the cached level.
  8 + XMSS_PUBLIC_PARAM_SIZE * int(
    (leaves.last shr XMSS_CACHED_LEVEL) -
      (leaves.first shr XMSS_CACHED_LEVEL) + 1)

proc newXMSSSecretKey*(
    seed: openArray[byte], leaves: XMSSLeafRange): Opt[XMSSSecretKeyRef] =
  ## Expands the 32-byte seed into the key over ``leaves``, hashing every
  ## one-time key of the range: under a second for `2^16` leaves. None for
  ## leaves that are not `isXmssLifetime`.
  if seed.len != 32 or not leaves.isValid:
    return Opt.none(XMSSSecretKeyRef)
  var
    seedArr: array[32, byte]
    pubkey: XMSSPubkey
  seedArr[0 ..< 32] = seed
  let key = leanxmss_key_gen(
    addr seedArr[0], leaves.first, leaves.last, addr pubkey.data[0])
  if key == nil:
    return Opt.none(XMSSSecretKeyRef)
  Opt.some XMSSSecretKeyRef(key: key, pubkey: pubkey)

proc newXMSSSecretKeys*(
    seeds: openArray[array[32, byte]], leaves: XMSSLeafRange,
    threads = 0): seq[Opt[XMSSSecretKeyRef]] =
  ## Expands many seeds into keys over ``leaves`` in parallel on ``threads``
  ## threads (0: one per core).
  var res = newSeq[Opt[XMSSSecretKeyRef]](seeds.len)
  if seeds.len == 0 or not leaves.isValid:
    return res
  var
    flatSeeds = newSeq[byte](32 * seeds.len)
    pubkeys = newSeq[byte](XMSS_PUBKEY_SIZE * seeds.len)
    keys = newSeq[LeanXmssKeyPtr](seeds.len)
  for i, seed in seeds:
    flatSeeds[32 * i ..< 32 * (i + 1)] = seed
  discard leanxmss_key_gen_many(
    addr flatSeeds[0], csize_t(seeds.len), leaves.first, leaves.last,
    csize_t(threads), addr pubkeys[0], addr keys[0])
  for i in 0 ..< seeds.len:
    if keys[i] == nil:
      res[i] = Opt.none(XMSSSecretKeyRef)
    else:
      var pubkey: XMSSPubkey
      pubkey.data[0 ..< XMSS_PUBKEY_SIZE] = pubkeys.toOpenArray(
        XMSS_PUBKEY_SIZE * i, XMSS_PUBKEY_SIZE * (i + 1) - 1)
      res[i] = Opt.some XMSSSecretKeyRef(key: keys[i], pubkey: pubkey)
  res

func publicParam*(pubkey: XMSSPubkey): array[XMSS_PUBLIC_PARAM_SIZE, byte] =
  ## The public parameter of `pubkey`, its first half.
  var res: array[XMSS_PUBLIC_PARAM_SIZE, byte]
  res[0 ..< XMSS_PUBLIC_PARAM_SIZE] =
    pubkey.data.toOpenArray(0, XMSS_PUBLIC_PARAM_SIZE - 1)
  res

proc xmssPublicParam*(
    seed: openArray[byte], leaves: XMSSLeafRange
): Opt[array[XMSS_PUBLIC_PARAM_SIZE, byte]] =
  ## The public parameter of the key of the 32-byte `seed` over ``leaves``:
  ## a single hash, where the rest of the public key takes the whole tree.
  if seed.len != 32 or not leaves.isValid:
    return Opt.none(array[XMSS_PUBLIC_PARAM_SIZE, byte])
  var
    seedArr: array[32, byte]
    res: array[XMSS_PUBLIC_PARAM_SIZE, byte]
  seedArr[0 ..< 32] = seed
  if leanxmss_public_param(
      addr seedArr[0], leaves.first, leaves.last, addr res[0]) != 1:
    return Opt.none(array[XMSS_PUBLIC_PARAM_SIZE, byte])
  Opt.some res

proc newXMSSSecretKey*(
    seed: openArray[byte], pubkey: XMSSPubkey,
    cache: openArray[byte]): Opt[XMSSSecretKeyRef] =
  ## Loads the secret key of the 32-byte `seed` from `cache`, the `treeCache`
  ## of the key with public key `pubkey`, in milliseconds. The cache starts with the key's
  ## range and holds no secret; it need not be trusted: a cache that is not
  ## that of the key is refused.
  if seed.len != 32 or cache.len == 0:
    return Opt.none(XMSSSecretKeyRef)
  var
    seedArr: array[32, byte]
    pk = pubkey.data
  seedArr[0 ..< 32] = seed
  let key = leanxmss_key_from_cache(
    addr seedArr[0], addr pk[0], unsafeAddr cache[0], csize_t(cache.len))
  if key == nil:
    return Opt.none(XMSSSecretKeyRef)
  Opt.some XMSSSecretKeyRef(key: key, pubkey: pubkey)

proc newXMSSSecretKeysFromCaches*(
    seeds: openArray[array[32, byte]], pubkeys: openArray[XMSSPubkey],
    caches: openArray[seq[byte]], threads = 0): seq[Opt[XMSSSecretKeyRef]] =
  ## `newXMSSSecretKey` for many keys, in parallel on ``threads`` threads (0:
  ## one per core): key `i` is that of `seeds[i]`, loaded from `caches[i]`,
  ## the cache of the key with public key `pubkeys[i]`. A key whose cache is
  ## refused is none.
  doAssert seeds.len == pubkeys.len and seeds.len == caches.len
  var res = newSeq[Opt[XMSSSecretKeyRef]](seeds.len)
  if seeds.len == 0:
    return res
  var
    flatSeeds = newSeq[byte](32 * seeds.len)
    flatPubkeys = newSeq[byte](XMSS_PUBKEY_SIZE * seeds.len)
    cachePtrs = newSeq[ptr byte](seeds.len)
    cacheLens = newSeq[csize_t](seeds.len)
    keys = newSeq[LeanXmssKeyPtr](seeds.len)
  for i in 0 ..< seeds.len:
    flatSeeds[32 * i ..< 32 * (i + 1)] = seeds[i]
    flatPubkeys[XMSS_PUBKEY_SIZE * i ..< XMSS_PUBKEY_SIZE * (i + 1)] =
      pubkeys[i].data
    if caches[i].len > 0:
      cachePtrs[i] = unsafeAddr caches[i][0]
      cacheLens[i] = csize_t(caches[i].len)
  discard leanxmss_key_from_cache_many(
    addr flatSeeds[0], addr flatPubkeys[0], addr cachePtrs[0],
    addr cacheLens[0], csize_t(seeds.len), csize_t(threads), addr keys[0])
  for i in 0 ..< seeds.len:
    if keys[i] != nil:
      res[i] = Opt.some XMSSSecretKeyRef(key: keys[i], pubkey: pubkeys[i])
  res

proc treeCache*(key: XMSSSecretKeyRef): seq[byte] =
  ## The cache of `key`, its range and the cached level of its tree, for
  ## `newXMSSSecretKey`; empty on failure.
  let len = leanxmss_key_cache(key.key, nil, 0)
  if len == 0:
    return @[]
  var res = newSeq[byte](len)
  if leanxmss_key_cache(key.key, addr res[0], len) != len:
    return @[]
  res

proc prepare*(key: XMSSSecretKeyRef, leaf_index: XMSSLeafIndex) =
  ## Have what signing at ``leaf_index`` and the leaves after it needs hashed
  ## in the background: without it, the first signature of a key takes a few
  ## tenths of a second longer. Signing goes on to do so for later leaves.
  if leaf_index <= high(uint32).uint64:
    leanxmss_key_prepare(key.key, uint32(leaf_index))

proc leaves*(key: XMSSSecretKeyRef): XMSSLeafRange =
  ## The leaf indices that `key` signs at.
  var first, last: uint32
  leanxmss_key_leaves(key.key, addr first, addr last)
  (first, last)

func toLeanLeaf(leaf_index: XMSSLeafIndex): Opt[uint32] =
  if leaf_index > high(uint32).uint64:
    Opt.none(uint32)
  else:
    Opt.some(leaf_index.uint32)

func toXmssMessage*(
    signing_root: openArray[byte]): Opt[array[XMSS_MESSAGE_SIZE, byte]] =
  ## The 40 bytes that leanXMSS signs for ``signing_root``: a 32-byte
  ## signing root padded with zero bytes, see `compute_signing_root`, or 40
  ## bytes as they are.
  var res: array[XMSS_MESSAGE_SIZE, byte]
  case signing_root.len
  of 32, XMSS_MESSAGE_SIZE:
    res[0 ..< signing_root.len] = signing_root
    Opt.some res
  else:
    Opt.none(array[XMSS_MESSAGE_SIZE, byte])

proc sign*(
    key: XMSSSecretKeyRef, leaf_index: XMSSLeafIndex,
    message: openArray[byte]): Opt[XMSSSignature] =
  ## `xmss_sign(privkey, leaf_index, message)`, for a 32-byte signing root or
  ## its 40-byte padding. None outside the key's range.
  let
    msg = toXmssMessage(message).valueOr:
      return Opt.none(XMSSSignature)
    leaf = toLeanLeaf(leaf_index).valueOr:
      return Opt.none(XMSSSignature)
  var sig: XMSSSignature
  if leanxmss_sign(key.key, unsafeAddr msg[0], leaf, addr sig.data[0]) != 1:
    return Opt.none(XMSSSignature)
  Opt.some sig

type XmssSignTask = object
  key: LeanXmssKeyPtr
  message: array[XMSS_MESSAGE_SIZE, byte]
  leaf: uint32
  signature: XMSSSignature
  ok: Atomic[bool]
  signal: ThreadSignalPtr

proc xmssSignTask(task: ptr XmssSignTask) {.nimcall.} =
  # Runs in a taskpool thread: no GC
  task[].ok.store(leanxmss_sign(
    task[].key, addr task[].message[0], task[].leaf,
    addr task[].signature.data[0]) == 1)
  discard task[].signal.fireSync()

proc spawnXmssSignTask(tp: Taskpool, task: ptr XmssSignTask) =
  # `tp.spawn` does not compile inside `{.async.}` procs, see
  # `spawnBatchVerifyTask`
  tp.spawn xmssSignTask(task)

proc signAsyncImpl(
    key: XMSSSecretKeyRef, leaf_index: XMSSLeafIndex,
    msg: array[XMSS_MESSAGE_SIZE, byte],
    taskpool: Taskpool): Future[Opt[XMSSSignature]] {.
    async: (raises: [CancelledError]).} =
  let leaf = toLeanLeaf(leaf_index).valueOr:
    return Opt.none(XMSSSignature)
  if taskpool.isNil or taskpool.numThreads <= 1:
    return key.sign(leaf_index, msg)
  let signal = ThreadSignalPtr.new().valueOr:
    return key.sign(leaf_index, msg)

  # Shared memory that outlives a cancelled caller: the thread writes to it
  let task = createShared(XmssSignTask)
  task[].key = key.key
  task[].message = msg
  task[].leaf = leaf
  task[].signal = signal
  taskpool.spawnXmssSignTask(task)
  let fired =
    try:
      await noCancel signal.wait()
      true
    except AsyncError:
      false
  # `key` owns the Rust key the thread signs with: it is kept until here
  let res =
    if fired and task[].ok.load() and key.key == task[].key:
      Opt.some task[].signature
    else:
      Opt.none(XMSSSignature)
  if fired:
    # The thread is done with the task; otherwise it may still write to it,
    # and the little memory is left to it
    freeShared(task)
    discard signal.close()
  res

proc signAsync*(
    key: XMSSSecretKeyRef, leaf_index: XMSSLeafIndex,
    message: openArray[byte],
    taskpool: Taskpool): Future[Opt[XMSSSignature]] {.
    async: (raises: [CancelledError], raw: true).} =
  ## `sign` in a thread of ``taskpool``, for a 32-byte signing root or its
  ## 40-byte padding. A signature takes tens of milliseconds, as it hashes
  ## the subtree of its leaf below the cached level, and a node with hundreds
  ## of validators signs dozens per slot: on the event loop they would starve
  ## the network. Without a thread to spare, the signature is made in place.
  let msg = toXmssMessage(message).valueOr:
    let res = Future[Opt[XMSSSignature]].Raising([CancelledError]).init(
      "signAsync")
    res.complete(Opt.none(XMSSSignature))
    return res
  signAsyncImpl(key, leaf_index, msg, taskpool)

# ----------------------------------------------------------------------------
# Verification

func getLeafIndex*(signature: XMSSSignature): XMSSLeafIndex =
  ## `xmss.GetLeafIndex(signature)`
  uint32.fromBytesBE(signature.data.toOpenArray(0, 3)).uint64

proc verifyAnyLeaf*(
    pubkey: XMSSPubkey, message: openArray[byte],
    signature: XMSSSignature): bool =
  ## `xmss_verify(pubkey, message, signature)`: whether `signature` is valid
  ## for `message`, a 32-byte signing root or its 40-byte padding, at the
  ## leaf it embeds.
  var
    pk = pubkey.data
    msg = toXmssMessage(message).valueOr:
      return false
    sig = signature.data
  {.noSideEffect.}:
    leanxmss_verify(addr pk[0], addr msg[0], addr sig[0]) == 1

func verify*(
    pubkey: XMSSPubkey, leaf_index: XMSSLeafIndex, message: openArray[byte],
    signature: XMSSSignature): bool =
  ## `xmss.Verify(pubkey, leaf_index, message, signature)`
  if signature.getLeafIndex() != leaf_index:
    return false
  {.noSideEffect.}:
    verifyAnyLeaf(pubkey, message, signature)

# ----------------------------------------------------------------------------
# Conversions, SSZ, JSON

func isZero*(x: XMSSSignature | XMSSPubkey): bool =
  for b in x.data:
    if b != 0:
      return false
  true

func `==`*(a, b: XMSSPubkey): bool = a.data == b.data
func `==`*(a, b: XMSSSignature): bool = a.data == b.data

func hash*(x: XMSSPubkey): Hash = hash(x.data)
func hash*(x: XMSSSignature): Hash = hash(x.data.toOpenArray(0, 63))

func toHex*(x: XMSSPubkey | XMSSSignature): string =
  "0x" & byteutils.toHex(x.data)

func `$`*(x: XMSSPubkey | XMSSSignature): string = x.toHex()

func shortLog*(x: XMSSPubkey): string =
  byteutils.toHex(x.data.toOpenArray(0, 3))

func shortLog*(x: XMSSSignature): string =
  "leaf:" & $x.getLeafIndex() & "/" &
    byteutils.toHex(x.data.toOpenArray(4, 7))

func fromRaw*[T: XMSSPubkey | XMSSSignature](
    _: type T, bytes: openArray[byte]): Result[T, cstring] =
  var res: T
  if bytes.len != sizeof(res.data):
    return err("xmss: incorrect length")
  res.data[0 ..< bytes.len] = bytes
  ok res

func fromHex*[T: XMSSPubkey | XMSSSignature](
    _: type T, hexStr: string): Result[T, cstring] =
  let bytes =
    try:
      hexToSeqByte(hexStr)
    except ValueError:
      return err("xmss: invalid hex")
  T.fromRaw(bytes)

func toXMSSPubkey*(data: openArray[byte]): XMSSPubkey =
  ## Unchecked conversion from 40 bytes.
  doAssert data.len == XMSS_PUBKEY_SIZE
  result.data[0 ..< XMSS_PUBKEY_SIZE] = data

func toSha256Digest*(data: openArray[byte]): array[32, byte] =
  sha256.digest(data).data

template toRaw*(v: XMSSPubkey | SomeXMSSSignature): auto = v.data

template toSszType*(v: XMSSPubkey | XMSSSignature): auto = v.data

func fromSszBytes*(
    T: type XMSSPubkey, bytes: openArray[byte]): T {.raises: [SszError].} =
  if bytes.len != XMSS_PUBKEY_SIZE:
    raiseIncorrectSize XMSSPubkey
  result.data[0 ..< bytes.len] = bytes

func fromSszBytes*(
    T: type XMSSSignature, bytes: openArray[byte]): T {.raises: [SszError].} =
  if bytes.len != XMSS_SIGNATURE_SIZE:
    raiseIncorrectSize XMSSSignature
  result.data[0 ..< bytes.len] = bytes

{.pragma: serializationRaises, raises: [SerializationError, IOError].}

proc writeValue*(
    writer: var JsonWriter, value: XMSSPubkey | XMSSSignature
) {.raises: [IOError].} =
  writer.writeValue(value.toHex())

proc readValue*(
    reader: var JsonReader, value: var XMSSPubkey) {.serializationRaises.} =
  let res = XMSSPubkey.fromHex(reader.readValue(string))
  if res.isErr:
    raiseUnexpectedValue(reader, "Valid hex-encoded XMSS public key expected")
  value = res.get

proc readValue*(
    reader: var JsonReader, value: var XMSSSignature) {.serializationRaises.} =
  let res = XMSSSignature.fromHex(reader.readValue(string))
  if res.isErr:
    raiseUnexpectedValue(reader, "Valid hex-encoded XMSS signature expected")
  value = res.get
