# beacon_chain
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

## Keccak-256 and SHAKE256 of either 1 or `LANES` equally long inputs at once.

from std/typetraits import supportsCopyMem
from eth/keccak/keccak_xkcp import keccakF, keccakFx4
from nimcrypto/utils import burnMem

const
  LANES* = 4
  RATE = 136 # Block size of both Keccak-256 and SHAKE256
  KECCAK256_PAD = 0x01'u8
  SHAKE256_PAD = 0x1f'u8

type KeccakState = array[25, uint64]

func xorByte(state: var KeccakState, i: int, value: byte) =
  state[i div 8] = state[i div 8] xor (uint64(value) shl (8 * (i mod 8)))

func absorb(state: var KeccakState, input: openArray[byte]) =
  let words = input.len div sizeof(uint64)
  for i in 0 ..< words:
    var word {.noinit.}: uint64
    copyMem(addr word, addr input[i * sizeof(uint64)], sizeof(uint64))
    state[i] = state[i] xor word
  for i in words * sizeof(uint64) ..< input.len:
    state.xorByte(i, input[i])

func permute(states: var array[1, KeccakState]) =
  keccakF(states[0])

func permute(states: var array[LANES, KeccakState]) =
  keccakFx4(states[0], states[1], states[2], states[3])

func sponge[L: static int, I, O](
    inputs: array[L, I], outputs: var array[L, O], pad: static byte) =
  static:
    # Hash inputs are described by objects made of byte arrays only, thus there
    # is no padding between their fields
    doAssert alignof(I) == 1 and alignof(O) == 1
    doAssert supportsCopyMem(I) and supportsCopyMem(O)

  const tailStart = sizeof(I) - sizeof(I) mod RATE
  template input(k: int): ptr UncheckedArray[byte] =
    cast[ptr UncheckedArray[byte]](addr inputs[k])
  template output(k: int): ptr UncheckedArray[byte] =
    cast[ptr UncheckedArray[byte]](addr outputs[k])

  var states: array[L, KeccakState]
  for start in countup(0, tailStart - RATE, RATE):
    for k in 0 ..< L:
      states[k].absorb(input(k).toOpenArray(start, start + RATE - 1))
    states.permute()
  for k in 0 ..< L:
    states[k].absorb(input(k).toOpenArray(tailStart, sizeof(I) - 1))
    states[k].xorByte(sizeof(I) - tailStart, pad)
    states[k].xorByte(RATE - 1, 0x80)

  for start in countup(0, sizeof(O) - 1, RATE):
    states.permute()
    for k in 0 ..< L:
      copyMem(addr output(k)[start], addr states[k], min(RATE, sizeof(O) - start))

  burnMem(states)

func keccak256*[L: static int, I, O](
    inputs: array[L, I], outputs: var array[L, O]) =
  ## Set each output to the first `sizeof(O)` bytes of the Keccak-256 digest of
  ## the input at the same position.
  static: doAssert sizeof(O) <= 32
  sponge(inputs, outputs, KECCAK256_PAD)

func shake256*[L: static int, I, O](
    inputs: array[L, I], outputs: var array[L, O]) =
  ## Set each output to the first `sizeof(O)` bytes of the SHAKE256 output of
  ## the input at the same position.
  sponge(inputs, outputs, SHAKE256_PAD)
