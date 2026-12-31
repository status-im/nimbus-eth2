# beacon_chain
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}
{.used.}

## Tests of leanXMSS with the files in `leanxmss_vectors`:
##
## - `spec.txt`, `reference.txt`: known answers of `formal/Tests/Spec.lean` and
##   `evm/test/LeanXmss.t.sol` of lean-xmss-specs, as copied by eth-xmss-vrf.
## - `known_answer.txt`, `known_answer_rejects.txt`: a signature by a key with
##   all `2^32` leaves, and invalid signatures, from the tests of eth-xmss-vrf.
## - `generated.txt`: keys, caches and signatures generated with eth-xmss-vrf.
##   `checkGenerated` has how the inputs derive from the number of a case.
## - `generated_digests.txt`: SHA-256 digests of the lines of more such cases.
## - `consensus_spec_pubkeys.bin`: public keys of the private keys 1 to 1,024 of
##   consensus-specs v1.7.4, a copy of its `xmss_pubkeys.bin`.
## - `consensus_spec_signatures.txt`: signatures in the Izar `operations` tests
##   of consensus-specs v1.7.4.
##
## https://github.com/ethereum/eth-xmss-vrf/tree/64744653b36f6a51a4c9abda8f1569dbf36fa4a2
## https://github.com/ethereum/lean-xmss-specs/tree/3b90ffe0b12ca3686240cb4024d1c30a3e7bc345

import
  std/strutils,
  stew/[byteutils, endians2], taskpools/taskpools, unittest2,
  ../../beacon_chain/spec/leanxmss/signing {.all.},
  ../../beacon_chain/spec/leanxmss/[keccak_batch, primitives, verification]

from std/importutils import privateAccess
from std/os import `/`, parentDir
from std/sequtils import countIt, filterIt, foldl, mapIt
from nimcrypto/keccak import nil
from nimcrypto/sha2 import digest

const vectorsDir = currentSourcePath.parentDir / "leanxmss_vectors"

func filled[T](value: byte): T =
  var res: T
  for x in res.mitems:
    x = value
  res

func splitMix64(state: var uint64): uint64 =
  state += 0x9e3779b97f4a7c15'u64
  var z = state
  z = (z xor (z shr 30)) * 0xbf58476d1ce4e5b9'u64
  z = (z xor (z shr 27)) * 0x94d049bb133111eb'u64
  z xor (z shr 31)

func flipped[T](x: T, i: int): T =
  var res = x
  res[i] = res[i] xor 1
  res

proc vectorLines(path: string): seq[string] {.raises: [IOError].} =
  readFile(path).splitLines().filterIt(it.len > 0 and it[0] != '#')

suite "leanXMSS hashing":
  proc compareWithNimcrypto[L, I, O: static int](
      inputs: array[L, array[I, byte]], _: type array[O, byte]) =
    var
      outputs: array[L, array[O, byte]]
      digests: array[L, array[32, byte]]
    shake256(inputs, outputs)
    keccak256(inputs, digests)
    for k in 0 ..< L:
      var
        xof: keccak.shake256
        expectedOutput: array[O, byte]
      keccak.init(xof)
      keccak.update(xof, inputs[k])
      keccak.xof(xof)
      discard keccak.output(xof, expectedOutput)

      var
        hash: keccak.keccak256
        expectedDigest: array[32, byte]
      keccak.init(hash)
      keccak.update(hash, inputs[k])
      discard keccak.finish(hash, expectedDigest)
      check:
        outputs[k] == expectedOutput
        digests[k] == expectedDigest

  proc compareWithNimcrypto[I: static int](_: type array[I, byte]) =
    var inputs: array[LANES, array[I, byte]]
    for k, input in inputs.mpairs:
      for i, x in input.mpairs:
        x = byte((i * 37 + k * 101 + 13) and 0xff)
    template compare(O: static int) =
      compareWithNimcrypto(inputs, array[O, byte])
      compareWithNimcrypto([inputs[1]], array[O, byte])
    compare(1)
    compare(52)
    compare(136)
    compare(137)
    compare(1600)

  test "Batches match nimcrypto":
    compareWithNimcrypto(array[1, byte])
    compareWithNimcrypto(array[7, byte])
    compareWithNimcrypto(array[62, byte])
    compareWithNimcrypto(array[74, byte])
    compareWithNimcrypto(array[82, byte])
    compareWithNimcrypto(array[124, byte])
    compareWithNimcrypto(array[135, byte])
    compareWithNimcrypto(array[136, byte])
    compareWithNimcrypto(array[137, byte])
    compareWithNimcrypto(array[272, byte])
    compareWithNimcrypto(array[1642, byte])

  test "Digits and their sum":
    var digest: Digest
    check:
      digest.digits == default(Digits)
      not digest.hasTargetSum
    digest[0] = 0b00_01_10_11
    digest[19] = 0b11_10_01_00
    check:
      digest.digits[0 .. 3] == [0'u8, 1, 2, 3]
      digest.digits[76 .. 79] == [3'u8, 2, 1, 0]
      filled[Digest](0b10_10_10_10).hasTargetSum
      filled[Digest](0b00_01_11_00).digits.foldl(a + int(b), 0) == 80
      not filled[Digest](0b00_01_11_00).hasTargetSum
      filled[Digest](0b11_11_01_01).hasTargetSum
    for i in 0 ..< N:
      let digest = filled[Digest](0b10_10_10_10).flipped(i)
      check:
        digest.digits.foldl(a + int(b), 0) == 161
        not digest.hasTargetSum

  test "Randomizers wrap around":
    var expected: Digest
    expected[19] = 1
    check filled[Digest](0xff).plus(2) == expected

    var randomizer = filled[Digest](0xff)
    randomizer[0 .. 3] = [0'u8, 0, 0, 7]
    expected.reset()
    expected[3] = 8
    check:
      randomizer.plus(0) == randomizer
      randomizer.plus(1) == expected

  test "Batches of chains":
    # Compare with moving one chain at a time by one position at a time
    const leafIndex = 0x89abcdef'u32
    var
      state = 0'u64
      param: Digest
    for x in param.mitems:
      x = byte(splitMix64(state) and 0xff)

    proc compare(start, stop: Digits) =
      var values: array[V, Digest]
      for i, value in values.mpairs:
        value[0] = byte(i)
      var expected = values
      for i, value in expected.mpairs:
        for position in int(start[i]) ..< int(stop[i]):
          var output: array[1, Digest]
          keccak256(
            [TweakedInput[Digest](
              param: param,
              address: address(
                AddressType.Chain, leafIndex, uint32(i), uint32(position)),
              data: value)],
            output)
          value = output[0]
      advanceChains(param, leafIndex, values, start, stop)
      check values == expected

    compare(FIRST_DIGITS, LAST_DIGITS)
    compare(LAST_DIGITS, FIRST_DIGITS)
    for active in 1 .. 2 * LANES + 1:
      # Batches that are not full must not carry over to the next position
      var start = LAST_DIGITS
      for i in 0 ..< active:
        start[(i * 29) mod V] = 0
      compare(start, LAST_DIGITS)
    for _ in 0 ..< 50:
      var start, stop: Digits
      for i in 0 ..< V:
        start[i] = uint8(splitMix64(state) mod W)
        stop[i] = uint8(splitMix64(state) mod W)
      compare(start, stop)

suite "leanXMSS reference vectors":
  test "Specification":
    let lines = vectorLines(vectorsDir / "spec.txt")
    var seed: LeanXmssSeed
    for i, x in seed.mpairs:
      x = byte(0x80 + i)
    for logLifetime in 0 .. 2:
      check xmss_keygen(seed, logLifetime).get.pubkey ==
        LeanXmssPubkey.fromHex(lines[logLifetime])

    let
      key = xmss_keygen(seed, 2).get
      message = LeanXmssMessage.fromHex(lines[3])
      signature = LeanXmssSignature.fromHex(lines[4])
    check:
      key.xmss_sign(3, message).get == signature
      xmss_verify(key.pubkey, message, signature)

  type Case = tuple[
    name: string, accept: bool, pubkey: LeanXmssPubkey,
    message: LeanXmssMessage, signature: LeanXmssSignature]

  func patch(x: var openArray[byte], patches: string) {.raises: [ValueError].} =
    if patches != "-":
      for patch in patches.split(','):
        let
          parts = patch.split(':')
          start = parseHexInt(parts[0])
        for i, b in hexToSeqByte(parts[1]):
          x[start + i] = b

  proc referenceCases(): seq[Case] {.raises: [IOError, ValueError].} =
    var cases: seq[Case]
    for line in vectorLines(vectorsDir / "reference.txt"):
      let parts = line.split(' ')
      if parts[2].startsWith '@':
        var res = cases.filterIt(it.name == parts[2][1 .. ^1])[0]
        res.name = parts[0]
        res.accept = parts[1] == "accept"
        res.pubkey.patch(parts[3])
        res.message.patch(parts[4])
        res.signature.patch(parts[5])
        cases.add res
      else:
        cases.add (
          parts[0], parts[1] == "accept", LeanXmssPubkey.fromHex(parts[2]),
          LeanXmssMessage.fromHex(parts[3]),
          LeanXmssSignature.fromHex(parts[4]))
    cases

  test "Reference signer":
    let cases = referenceCases()
    check:
      cases.len == 33
      cases.countIt(it.accept) == 6
    for c in cases:
      checkpoint c.name
      check xmss_verify(c.pubkey, c.message, c.signature) == c.accept

    let key = xmss_keygen(filled[LeanXmssSeed](9), 10).get
    for name in ["python_key0_0", "python_key0_1"]:
      let
        c = cases.filterIt(it.name == name)[0]
        leafIndex = uint32.fromBytesBE(c.signature.toOpenArray(0, 3))
      check:
        key.pubkey == c.pubkey
        key.xmss_sign(leafIndex, c.message).get == c.signature

  proc knownAnswer(): Case {.raises: [IOError, ValueError].} =
    let lines = vectorLines(vectorsDir / "known_answer.txt")
    var message: LeanXmssMessage
    for i, x in message.mpairs:
      x = byte((7 * i + 3) and 0xff)
    (
      "known_answer", true, LeanXmssPubkey.fromHex(lines[0]), message,
      LeanXmssSignature.fromHex(lines[1]))

  test "Rejected signatures":
    let
      known = knownAnswer()
      lines = vectorLines(vectorsDir / "known_answer_rejects.txt")
    check:
      lines.len == 11
      xmss_verify(known.pubkey, known.message, known.signature)
    for line in lines:
      let parts = line.split(' ')
      checkpoint parts[0]
      check not xmss_verify(
        LeanXmssPubkey.fromHex(parts[1]), LeanXmssMessage.fromHex(parts[2]),
        LeanXmssSignature.fromHex(parts[3]))

  test "Key with all 2^32 leaves":
    # Hashing all leaves takes hours. In the tree of this vector, node `i` of
    # the cached level is `i` itself, except the one above the leaf that signs.
    const leafIndex = 0xa5c37e19'u32
    let known = knownAnswer()
    var seed: LeanXmssSeed
    for i, x in seed.mpairs:
      x = byte((37 * i + 11) and 0xff)

    var cache = newSeq[byte](8 + (1 shl 22) * N)
    cache[4 .. 7] = high(uint32).toBytesLE()
    for i in 0'u32 ..< 1'u32 shl 22:
      cache[8 + int(i) * N ..< 12 + int(i) * N] = i.toBytesLE()
    # Without the node above the leaf, the root is another one
    check LeanXmssSecretKey.fromCacheBytes(seed, known.pubkey, cache).isErr

    const node = leafIndex shr 10
    var path: array[H, Digest]
    cache[8 + int(node) * N ..< 8 + int(node + 1) * N] = hashSubtree(
      known.pubkey.toParts().param, seed, node shl 10, 10, path)

    let key = LeanXmssSecretKey.fromCacheBytes(seed, known.pubkey, cache).get
    check:
      key.logLifetime == 32
      key.xmss_sign(leafIndex, known.message).get == known.signature
      key.toCacheBytes() == cache

      # Made-up nodes are not what the seed results in
      key.xmss_sign(leafIndex xor (1 shl 10), known.message).isErr
      key.xmss_sign(1'u64 shl 32, known.message).isErr
      key.xmss_sign(1'u64 shl 32 + leafIndex, known.message).isErr

# Vectors that take longer to check. Workers only see plain memory, as garbage
# collected memory must not be shared between threads.
type
  GeneratedCase = object
    number: uint64
    logLifetime: int
    digest: array[32, byte]

  SignatureCase = object
    leafIndex: uint64
    message: LeanXmssMessage
    digest: array[32, byte]

  ConsensusSpecKey = object
    seed: LeanXmssSeed
    pubkey: LeanXmssPubkey
    signatures: ptr seq[SignatureCase]

proc checkGenerated(c: ptr GeneratedCase): bool =
  var
    state = c[].number
    seed: LeanXmssSeed
    message: LeanXmssMessage
  for x in seed.mitems:
    x = byte(splitMix64(state) and 0xff)
  for x in message.mitems:
    x = byte(splitMix64(state) and 0xff)
  let
    leafIndex = splitMix64(state) mod (1'u64 shl c[].logLifetime)
    key = xmss_keygen(seed, c[].logLifetime).valueOr:
      return false
    signature = key.xmss_sign(leafIndex, message).valueOr:
      return false
    line = [
      $c[].number, $c[].logLifetime, seed.toHex(), key.pubkey.toHex(),
      key.toCacheBytes().toHex(), $leafIndex, message.toHex(),
      signature.toHex()].join(" ")
  sha2.sha256.digest(line).data == c[].digest and
    xmss_verify(key.pubkey, message, signature)

proc checkConsensusSpecKey(c: ptr ConsensusSpecKey): bool =
  let key = xmss_keygen(c[].seed, 10).valueOr:
    return false
  if key.pubkey != c[].pubkey:
    return false
  template signatures: untyped = c[].signatures[]
  for i in 0 ..< signatures.len:
    let
      signature = key.xmss_sign(
          signatures[i].leafIndex, signatures[i].message).valueOr:
        return false
      other = signatures[(i + 1) mod signatures.len].message
    if sha2.sha256.digest(signature).data != signatures[i].digest or
        not xmss_verify(c[].pubkey, signatures[i].message, signature) or
        xmss_verify(c[].pubkey, other, signature) !=
          (other == signatures[i].message):
      return false
  true

template failures[T](cases: seq[T], checkCase: untyped): seq[int] =
  ## Positions of the `cases` for which `checkCase` returns `false`.
  var
    taskpool = Taskpool.new()
    pending: seq[Flowvar[bool]]
    res: seq[int]
  for i in 0 ..< cases.len:
    pending.add taskpool.spawn checkCase(addr cases[i])
  for i, ok in pending.mpairs:
    if not sync(move(ok)):
      res.add i
  taskpool.shutdown()
  # The garbage collector does not know that the workers use `cases`
  doAssert pending.len == cases.len
  res

suite "leanXMSS generated vectors":
  test "Keys, caches and signatures":
    var taskpool = Taskpool.new(numThreads = 4)
    defer: taskpool.shutdown()

    let lines = vectorLines(vectorsDir / "generated.txt")
    check lines.len == 14
    for line in lines:
      let
        parts = line.split(' ')
        logLifetime = parseInt(parts[1])
        seed = LeanXmssSeed.fromHex(parts[2])
        pubkey = LeanXmssPubkey.fromHex(parts[3])
        cache = hexToSeqByte(parts[4])
        leafIndex = parseBiggestUInt(parts[5])
        message = LeanXmssMessage.fromHex(parts[6])
        signature = LeanXmssSignature.fromHex(parts[7])
      checkpoint "Case " & parts[0]

      let key = xmss_keygen(seed, logLifetime, taskpool).get
      check:
        key.pubkey == pubkey
        key.logLifetime == logLifetime
        key.toCacheBytes() == cache
        key.xmss_sign(leafIndex, message).get == signature
        xmss_verify(pubkey, message, signature)

        LeanXmssSecretKey.fromCacheBytes(seed, pubkey, cache).get
          .xmss_sign(leafIndex, message).get == signature

  test "Digests":
    var cases: seq[GeneratedCase]
    for line in vectorLines(vectorsDir / "generated_digests.txt"):
      let parts = line.split(' ')
      cases.add GeneratedCase(
        number: parseBiggestUInt(parts[0]),
        logLifetime: parseInt(parts[1]),
        digest: array[32, byte].fromHex(parts[2]))
    check:
      cases.len == 603
      failures(cases, checkGenerated).mapIt(cases[it].number) ==
        newSeq[uint64]()

  test "Consensus spec keys and signatures":
    # Private key `i` of the consensus specs is the number `i + 1`
    const keys = 1024
    let pubkeys = readFile(vectorsDir / "consensus_spec_pubkeys.bin")
    check pubkeys.len == keys * sizeof(LeanXmssPubkey)

    var signatures = newSeq[seq[SignatureCase]](keys)
    for line in vectorLines(vectorsDir / "consensus_spec_signatures.txt"):
      let parts = line.split(' ')
      signatures[parseInt(parts[0])].add SignatureCase(
        leafIndex: parseBiggestUInt(parts[1]),
        message: LeanXmssMessage.fromHex(parts[2]),
        digest: array[32, byte].fromHex(parts[3]))

    var cases = newSeq[ConsensusSpecKey](keys)
    for i, c in cases.mpairs:
      c.seed[24 .. 31] = uint64(i + 1).toBytesBE()
      c.pubkey[0 .. ^1] = pubkeys.toOpenArrayByte(
        i * sizeof(LeanXmssPubkey), (i + 1) * sizeof(LeanXmssPubkey) - 1)
      c.signatures = addr signatures[i]
    check:
      failures(cases, checkConsensusSpecKey) == newSeq[int]()
      # After the above, so that `signatures` outlives the pointers to it
      signatures.foldl(a + b.len, 0) == 420

suite "leanXMSS keys and signatures":
  const
    seed = filled[LeanXmssSeed](2)
    message = filled[LeanXmssMessage](0x42)

  test "Every byte of a signature matters":
    let
      key = xmss_keygen(seed, 3).get
      signature = key.xmss_sign(5, message).get
    check:
      xmss_verify(key.pubkey, message, signature)
      key.xmss_sign(5, message).get == signature
    for i in 0 ..< signature.len:
      check not xmss_verify(key.pubkey, message, signature.flipped(i))
    for i in 0 ..< message.len:
      check not xmss_verify(key.pubkey, message.flipped(i), signature)
    for i in 0 ..< key.pubkey.len:
      check not xmss_verify(key.pubkey.flipped(i), message, signature)

  test "Search for randomizers":
    # Both reference signers agree on these. Messages are a number, then zeros.
    const cases = [
      # Digests with few 0 digits, thus few chains that start at position 0
      (20691'u64,
        "19e7b070eb8fa0d65b66f0d60f351badeca8598b5c675c73e8787cef3c690652"),
      (30223'u64,
        "febab353d99f04c3ca264127558ccdbe9378739ca12a3e08d882eb0b4a9abcb6"),
      # Two suitable randomizers in the same batch
      (57238'u64,
        "e66ade90d9d20f6b858c1db5e4280d8edb03d10be403ac39ca59230dbd138c84"),
      (75721'u64,
        "1e253759e83c2eb35cd74b126a442db95c4b47717651102603036fcc2a761d85"),
      # More than 2^20 attempts
      (32608'u64,
        "8661c86669e494234f127b1cf6ea39c20803e4ed0b5ded27dee6189e37d799dd")]
    let key = xmss_keygen(seed, 0).get
    for (number, digest) in cases:
      var message: LeanXmssMessage
      message[0 .. 7] = number.toBytesBE()
      let signature = key.xmss_sign(0, message).get
      checkpoint "Message " & $number
      check:
        sha2.sha256.digest(signature).data.toHex() == digest
        xmss_verify(key.pubkey, message, signature)

  test "Lifetime":
    check:
      xmss_keygen(seed, -1).isErr
      xmss_keygen(seed, 33).isErr
      xmss_keygen(seed, 3).get.pubkey != xmss_keygen(seed, 4).get.pubkey
    for logLifetime in [0, 1, 3, 10, 11]:
      let
        key = xmss_keygen(seed, logLifetime).get
        leaves = 1'u64 shl logLifetime
      for leafIndex in [0'u64, leaves div 2, leaves - 1]:
        check xmss_verify(
          key.pubkey, message, key.xmss_sign(leafIndex, message).get)
      for leafIndex in [leaves, leaves + 1, 1'u64 shl 32, high(uint64)]:
        check key.xmss_sign(leafIndex, message).isErr

  test "Erased keys":
    privateAccess(LeanXmssSecretKey)
    let key = xmss_keygen(seed, 3).get
    check:
      key.seed == seed
      key.prf != default(array[32, byte])
    key.burn()
    check:
      key.seed == default(LeanXmssSeed)
      key.prf == default(array[32, byte])
      key.upper.len == 0
      key.xmss_sign(0, message).isErr

  test "Invalid caches":
    template load(pubkey: LeanXmssPubkey, cache: openArray[byte]): untyped =
      LeanXmssSecretKey.fromCacheBytes(seed, pubkey, cache)

    let otherSeed = filled[LeanXmssSeed](9)
    for logLifetime in [0, 4, 9, 10, 12]:
      let
        pubkey = xmss_keygen(seed, logLifetime).get.pubkey
        cache = xmss_keygen(seed, logLifetime).get.toCacheBytes()
        otherPubkey = xmss_keygen(otherSeed, logLifetime).get.pubkey
      check:
        load(pubkey, cache).isOk
        load(otherPubkey, cache).isErr
        load(pubkey.flipped(N), cache).isErr
        LeanXmssSecretKey.fromCacheBytes(otherSeed, pubkey, cache).isErr
        load(pubkey, cache & newSeq[byte](N)).isErr
        load(pubkey, cache & 0'u8).isErr
      for len in 0 ..< cache.len:
        check load(pubkey, cache.toOpenArray(0, len - 1)).isErr
      for i in 0 ..< cache.len:
        check load(pubkey, cache.flipped(i)).isErr
      for lastLeaf in [0x1ffe'u32, 0x1000, 0x8000_0000'u32, high(uint32)]:
        var other = cache
        other[4 .. 7] = lastLeaf.toBytesLE()
        check load(pubkey, other).isErr