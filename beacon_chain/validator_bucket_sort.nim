# beacon_chain
# Copyright (c) 2024-2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

import std/typetraits
import ./spec/crypto
from ./spec/datatypes/base import ValidatorIndex, `==`
from ./spec/datatypes/phase0 import Validator, pubkey
from ./spec/datatypes/gloas import Builder
from ./spec/datatypes/izar import XMSSPubkey, toRaw

const
  BUCKET_BITS = 9    # >= 13 gets slow to construct
  NUM_BUCKETS = 1 shl BUCKET_BITS

type
  BucketSortedValidators* = object
    bucketSorted*: seq[ValidatorIndex]
    bucketUpperBounds: array[NUM_BUCKETS, uint] # avoids over/underflow checks
    extraItems*: seq[ValidatorIndex]

template getBucketNumber(h: ValidatorPubKey | XMSSPubkey): uint =
  # This assumes https://en.wikipedia.org/wiki/Avalanche_effect for uniform
  # distribution across pubkeys. ValidatorPubKey specifically satisfies this
  # criterion. Can use more input bytes, but it does not affect correctness,
  # only speed.

  # Otherwise need more than 2 bytes of input
  static: doAssert BUCKET_BITS <= 16

  const BUCKET_MASK = (NUM_BUCKETS - 1)
  ((h.toRaw[0] * 256 + h.toRaw[1]) and BUCKET_MASK)

func sortValidatorBuckets*(
    validators: seq[Builder] | seq[izar.Builder] | seq[Validator] |
                seq[izar.Validator]):
    ref BucketSortedValidators {.noinline.} =
  var bucketSizes: array[NUM_BUCKETS, uint]
  for validator in validators:
    inc bucketSizes[getBucketNumber(validator.pubkey)]

  var
    bucketInsertPositions: array[NUM_BUCKETS, uint]
    accum: uint
  for i, s in bucketSizes:
    accum += s
    bucketInsertPositions[i] = accum
  doAssert accum == validators.len.uint
  let res = (ref BucketSortedValidators)(
    bucketSorted: newSeqUninit[ValidatorIndex](validators.len),
    bucketUpperBounds: bucketInsertPositions)

  for i, validator in validators:
    let insertPos =
      addr bucketInsertPositions[getBucketNumber(validator.pubkey)]
    dec insertPos[]
    res.bucketSorted[insertPos[]] = i.ValidatorIndex

  doAssert bucketInsertPositions[0] == 0
  for i in 1 ..< NUM_BUCKETS:
    doAssert res.bucketUpperBounds[i - 1] == bucketInsertPositions[i]

  res

func add*(
    bucketSortedValidators: var BucketSortedValidators,
    validatorIndex: ValidatorIndex) =
  bucketSortedValidators.extraItems.add validatorIndex

func findValidatorIndex*(
    validators: seq[Builder] | seq[izar.Builder] | seq[Validator] |
                seq[izar.Validator],
    bsv: BucketSortedValidators, pubkey: ValidatorPubKey | XMSSPubkey):
    Opt[ValidatorIndex] =
  for validatorIndex in bsv.extraItems:
    if validators[validatorIndex.distinctBase].pubkey == pubkey:
      return Opt.some validatorIndex
  let
    bucketNumber = getBucketNumber(pubkey)
    lowerBounds =
      if bucketNumber == 0:
        0'u
      else:
        bsv.bucketUpperBounds[bucketNumber - 1]

  for i in lowerBounds ..< bsv.bucketUpperBounds[bucketNumber]:
    if validators[bsv.bucketSorted[i].distinctBase].pubkey == pubkey:
      return Opt.some bsv.bucketSorted[i]
  Opt.none ValidatorIndex
