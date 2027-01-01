# beacon_chain
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

## Building blocks shared between signing and verification
## https://github.com/ethereum/lean-xmss-specs/blob/v0.3/formal/Scheme/Spec.lean

import
  stew/endians2,
  ./keccak_batch

from std/bitops import countSetBits
from nimcrypto/utils import burnMem

const
  N* = 20 ## Bytes of a hash value
  V* = 80 ## Hash chains of a one-time key, each signs a base-`W` digit
  W* = 4 ## Positions of a hash chain
  H* = 32 ## Height of the tree, there are `2^H` leaves
  TARGET_SUM* = 160 ## Sum of the digits of each signed digest

type
  LeanXmssSeed* = array[32, byte]
  LeanXmssPubkey* = array[2 * N, byte]
  LeanXmssMessage* = array[40, byte]
  LeanXmssSignature* = array[4 + N + V * N + H * N, byte]

  Digest* = array[N, byte]
  Digits* = array[V, uint8]

  # Address types, 0 to 5 are shared with FIPS 205
  AddressType* {.pure.} = enum
    Chain = 0
    WotsPubkey = 1
    Tree = 2
    WotsPrf = 5
    Surrogate = 8
    Keys = 9

  # FIPS 205 compressed address `ADRSc`
  Address* = array[22, byte]

  PubkeyParts* = object
    param*: Digest
    root*: Digest

  SignatureParts* = object
    leafIndex*: array[4, byte]
    randomizer*: Digest
    chains*: array[V, Digest]
    path*: array[H, Digest]

  TweakedInput*[T] = object
    param*: Digest
    address*: Address
    data*: T

  FramedContext* = array[20, byte]

  DigestInput* = object
    randomizer*: Digest
    pubkey*: PubkeyParts
    frame*: FramedContext
    message*: LeanXmssMessage
    leafIndex*: array[4, byte]

const
  # FIPS 205 framing of a message under a context, `0x00 | len | context`.
  # The context itself is `leanXMSS:160-v1`, followed by three zero bytes.
  FRAME* = block:
    const context = "leanXMSS:160-v1"
    var res: FramedContext
    res[1] = byte(res.len - 2)
    for i, c in context:
      res[2 + i] = byte(c)
    res

  FIRST_DIGITS* = default(Digits)
  LAST_DIGITS* = block:
    var res: Digits
    for digit in res.mitems:
      digit = W - 1
    res

static:
  doAssert sizeof(PubkeyParts) == sizeof(LeanXmssPubkey)
  doAssert sizeof(SignatureParts) == sizeof(LeanXmssSignature)
  doAssert sizeof(LeanXmssSignature) == 2264
  doAssert sizeof(DigestInput) == 124
  doAssert sizeof(TweakedInput[Digest]) == N + sizeof(Address) + N

func toBytes*(x: PubkeyParts): LeanXmssPubkey =
  var res {.noinit.}: LeanXmssPubkey
  copyMem(addr res, addr x, sizeof(res))
  res

func toBytes*(x: SignatureParts): LeanXmssSignature =
  var res {.noinit.}: LeanXmssSignature
  copyMem(addr res, addr x, sizeof(res))
  res

func toParts*(x: LeanXmssPubkey): PubkeyParts =
  var res {.noinit.}: PubkeyParts
  copyMem(addr res, addr x, sizeof(res))
  res

func toParts*(x: LeanXmssSignature): SignatureParts =
  var res {.noinit.}: SignatureParts
  copyMem(addr res, addr x, sizeof(res))
  res

func address*(
    typ: AddressType, keypair, word2, word3: uint32): Address {.inline.} =
  # Layer (1 byte) and tree (8 bytes) are always 0
  var res: Address
  res[9] = byte(ord(typ))
  res[10 .. 13] = keypair.toBytesBE()
  res[14 .. 17] = word2.toBytesBE()
  res[18 .. 21] = word3.toBytesBE()
  res

func tweakedHash[T](param: Digest, address: Address, data: T): Digest =
  var res {.noinit.}: array[1, Digest]
  keccak256(
    [TweakedInput[T](param: param, address: address, data: data)], res)
  res[0]

func treeAddress*(level: int, index: uint32): Address =
  address(AddressType.Tree, 0, uint32(level), index)

func hashChildren*(
    param: Digest, level: int, index: uint32,
    children: array[2, Digest]): Digest =
  ## The node at `index` of `level`, whose children are on the level below.
  tweakedHash(param, treeAddress(level, index), children)

func wotsPubkeyAddress*(leafIndex: uint32): Address =
  address(AddressType.WotsPubkey, leafIndex, 0, 0)

func hashChainEnds*(
    param: Digest, leafIndex: uint32, ends: array[V, Digest]): Digest =
  ## The leaf at `leafIndex`, which commits to the ends of its hash chains.
  tweakedHash(param, wotsPubkeyAddress(leafIndex), ends)

func advanceChains*(
    param: Digest, leafIndex: uint32, values: var array[V, Digest],
    start, stop: Digits) =
  ## Move each of the hash chains of the one-time key at `leafIndex` from its
  ## position in `start` to the one in `stop`.
  var
    inputs {.noinit.}: array[LANES, TweakedInput[Digest]]
    outputs {.noinit.}: array[LANES, Digest]
    chains {.noinit.}: array[LANES, int]
    input {.noinit.}: array[1, TweakedInput[Digest]]
    output {.noinit.}: array[1, Digest]

  for position in 0'u8 ..< W - 1:
    var count = 0
    for i in 0 ..< V:
      if position >= start[i] and position < stop[i]:
        inputs[count] = TweakedInput[Digest](
          param: param,
          address: address(
            AddressType.Chain, leafIndex, uint32(i), uint32(position)),
          data: values[i])
        chains[count] = i
        inc count
        if count == LANES:
          keccak256(inputs, outputs)
          for k in 0 ..< LANES:
            values[chains[k]] = outputs[k]
          count = 0
    for k in 0 ..< count:
      input[0] = inputs[k]
      keccak256(input, output)
      values[chains[k]] = output[0]

  # When signing, the values before `stop` are secret
  burnMem(inputs)
  burnMem(outputs)
  burnMem(input)
  burnMem(output)

func digits*(digest: Digest): Digits =
  ## Two bits per digit, starting from the most significant ones of each byte.
  var res {.noinit.}: Digits
  for i in 0 ..< V:
    res[i] = (digest[i div 4] shr (6 - 2 * (i mod 4))) and 3
  res

func hasTargetSum*(digest: Digest): bool =
  ## Whether the `digits` of `digest` sum to `TARGET_SUM`. Nobody can move all
  ## hash chains of a signature forward to sign another such digest.
  var sum = 0
  for i in countup(0, N - 1, 4):
    let word = uint32.fromBytesLE(digest.toOpenArray(i, i + 3))
    sum += countSetBits(word) + countSetBits(word and 0xaaaaaaaa'u32)
  sum == TARGET_SUM
