# beacon_chain
# Copyright (c) 2018-2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

# This file contains data types that are part of the spec and thus subject to
# serialization and spec updates.
#
# The spec folder in general contains code that has been hoisted from the
# specification and that follows the spec as closely as possible, so as to make
# it easy to keep up-to-date.
#
# These datatypes are used as specifications for serialization - thus should not
# be altered outside of what the spec says. Likewise, they should not be made
# `ref` - this can be achieved by wrapping them in higher-level
# types / composition.
#
# Most integers in the spec correspond to little-endian `uint64` in their binary
# SSZ encoding and thus may take values from the full `uint64` range. Some
# integers have maximum valid values specified in spec constants, but still use
# an `uint64` in the SSZ encoding, meaning that out-of-range values may be seen
# in the encoded byte stream.
#
# In types derived from the spec, we use unsigned integers throughout which
# cover the full range of possible values in the binary encoding. This leads to
# some friction compared to "normal" Nim code, and special care must be taken
# on the boundary between the "raw" `uint64` data from the wire (which may not
# be trusted, generally) and "sanitized" data. In many cases, we use `uint64`
# directly in code:
#
# * Unsigned arithmetic is not overflow-checked - instead, it wraps at the
#   boundary
# * Converting an unsigned integer to a signed integer may lead to a Defect -
#   before doing so, the value must always be checked in the unsigned domain
# * Because unsigned arithmetic was added late to the language, there are
#   lingering edge cases and bugs - when using features on the boundary between
#   signed and unsigned, careful testing is advised
#
# In cases where the range of valid values are statically known, we further
# "sanitize" data using `distinct` types such as `CommitteeIndex` - in these
# cases, two levels of sanitization is possible:
#
# * static range checking, where valid range is known at compile time
# * dynamic range checking, where valid is tied to a particular state or block,
#   such as a list index
#
# For static range checking, we use `distinct` types to mark that the range
# check has been performed. However, this does not imply that the value is
# valid for a particular state or block - dynamic range checking must still be
# performed at every usage site - this applies in particular to `ValidatorIndex`
# and `CommitteeIndex` which have upper bounds in the spec that are far above
# their dynamically valid range when used to access lists in the state.

# TODO Careful, not nil analysis is broken / incomplete and the semantics will
#      likely change in future versions of the language:
#      https://github.com/nim-lang/RFCs/issues/250
{.experimental: "notnil".}

import
  std/[hashes, sets, strutils, tables, typetraits],
  results,
  stew/[assign2, base10, byteutils, endians2], stew/shims/macros,
  chronicles,
  json_serialization,
  ssz_serialization/types as sszTypes,
  ../../version,
  ../[beacon_time, crypto, digest, presets]

from eth/common/eth_types_json_serialization import readValue, writeValue

from std/algorithm import isSorted, sorted

export
  tables, results, endians2, json_serialization, sszTypes, beacon_time, crypto,
  digest, presets, eth, eth_types_json_serialization.readValue,
  eth_types_json_serialization.writeValue

# https://github.com/ethereum/consensus-specs/releases
const SPEC_VERSION* = "1.7.1"
## Spec version we're aiming to be compatible with, right now

const
  # Not part of spec. Still useful, pending removing usage if appropriate.
  ZERO_HASH* = Eth2Digest()
  MAX_GRAFFITI_SIZE* = 32

  SLOTS_PER_ETH1_VOTING_PERIOD* =
    EPOCHS_PER_ETH1_VOTING_PERIOD * SLOTS_PER_EPOCH

  DEPOSIT_CONTRACT_TREE_DEPTH* = 32
  BASE_REWARDS_PER_EPOCH* = 4

  # https://github.com/ethereum/consensus-specs/blob/v1.4.0-beta.6/specs/phase0/beacon-chain.md#misc
  JUSTIFICATION_BITS_LENGTH* = 4

# Block validation flow
# We distinguish 4 cases depending
# if the signature and/or transition logic of a
# a block have been verified:
#
# |                            | Signature unchecked             | Signature verified          |
# |----------------------------|-------------------------------  |-----------------------------|
# | State transition unchecked | - UntrustedBeaconBlock          | - SigVerifiedBeaconBlock    |
# |                            | - UntrustedIndexedAttestation   | - TrustedIndexedAttestation |
# |                            | - UntrustedAttestation          | - TrustedAttestation        |
# |----------------------------|-------------------------------  |-----------------------------|
# | State transition verified  | - TransitionVerifiedBeaconBlock | - TrustedSignedBeaconBlock  |
# |                            | - UntrustedIndexedAttestation   | - TrustedIndexedAttestation |
# |                            | - UntrustedAttestation          | - TrustedAttestation        |
#
# At the moment we only introduce SigVerifiedBeaconBlock
# and keep the old naming where BeaconBlock == UntrustedbeaconBlock
# Also for Attestation, IndexedAttestation, AttesterSlashing, ProposerSlashing.
# We only distinguish between the base version and the Trusted version
# (i.e. Attestation and TrustedAttestation)
# The Trusted version, at the moment, implies that the cryptographic signature was checked.
# It DOES NOT imply that the state transition was verified.
# Currently the code MUST verify the state transition as soon as the signature is verified
#
# TODO We could implement the trust level as either static enums or generic tags
# and reduce duplication and improve maintenance and readability,
# however this caused problems respectively of:
# - ambiguous calls, in particular for chronicles, with static enums
# - broke the compiler in SSZ and nim-serialization

type
  Wei* = UInt256
  Gwei* = distinct uint64
  Ether* = distinct uint64

template ethAmountUnit*(typ: type) {.dirty.} =
  func `+`*(x, y: typ): typ {.borrow.}
  func `-`*(x, y: typ): typ {.borrow.}
  func `*`*(x: typ, y: distinctBase(typ)): typ {.borrow.}
  func `*`*(x: distinctBase(typ), y: typ): typ {.borrow.}
  func `div`*(x, y: typ): distinctBase(typ) {.borrow.}
  func `div`*(x: typ, y: distinctBase(typ)): typ {.borrow.}
  func `mod`*(x, y: typ): typ {.borrow.}

  func `+=`*(x: var typ, y: typ) {.borrow.}
  func `-=`*(x: var typ, y: typ) {.borrow.}

  func `<`*(x, y: typ): bool {.borrow.}
  func `<=`*(x, y: typ): bool {.borrow.}
  func `==`*(x, y: typ): bool {.borrow.}

  func `$`*(x: typ): string {.borrow.}

  func u256*(n: typ): UInt256 {.borrow.}

  func toString*(B: typedesc[Base10], value: typ): string {.borrow.}

  proc writeValue*(writer: var JsonWriter, value: typ) {.raises: [IOError].} =
    writer.writeValue(distinctBase(value))

  proc readValue*(
      reader: var JsonReader,
      value: var typ) {.raises: [IOError, SerializationError].} =
    reader.readValue(distinctBase(value))

ethAmountUnit Gwei
ethAmountUnit Ether

type
  # https://github.com/ethereum/consensus-specs/blob/v1.4.0-beta.6/specs/phase0/beacon-chain.md#custom-types
  Eth2Domain* = array[32, byte]

  ValidatorIndex* = distinct uint32
    ## Each validator has an index that is used in lieu of the public key to
    ## identify the validator. The index is assigned according to the order of
    ## deposits in the deposit contract, skipping the invalid ones
    ## (deposit index >= validator index).
    ##
    ## According to the spec, up to 1^40 (VALIDATOR_REGISTRY_LIMIT) validator
    ## indices may be assigned, but given that each validator has an entry in
    ## the beacon state and we keep the full beacon state in memory,
    ## pragmatically a much lower limit applies.
    ##
    ## In the wire encoding, validator indices are `uint64`, but we use `uint32`
    ## instead to save memory and to work around limitations in seq indexing on
    ## 32-bit platforms (https://github.com/nim-lang/Nim/issues/574).
    ##
    ## `ValidatorIndex` is not used in types used for serialization (to allow
    ## reading invalid data) - validation happens on use instead, via `init`.

  CommitteeIndex* = distinct uint8
    ## Index identifying a per-slot committee - depending on the active
    ## validator count, there may be up to `MAX_COMMITTEES_PER_SLOT` committees
    ## working in each slot.
    ##
    ## The `CommitteeIndex` type is constrained to values in the range
    ## `[0, MAX_COMMITTEES_PER_SLOT)` during initialization - to find out if
    ## a committee index is valid for a particular state, see
    ## `check_attestation_index`.
    ##
    ## `CommitteIndex` is not used in types used for serialization (to allow
    ## reading invalid data) - validation happens on use instead, via `init`.

  SubnetId* = distinct uint8
    ## The subnet id maps which gossip subscription to use to publish an
    ## attestation - it is distinct from the CommitteeIndex in particular
    ##
    ## The `SubnetId` type is constrained to values in the range
    ## `[0, ATTESTATION_SUBNET_COUNT)` during initialization.

  # BitVector[4] in the spec, ie 4 bits which end up encoded as a byte for
  # SSZ / hashing purposes
  JustificationBits* = distinct uint8

  # https://github.com/ethereum/consensus-specs/blob/v1.7.0-alpha.4/specs/altair/beacon-chain.md#custom-types
  ParticipationFlags* = uint8

  # https://github.com/ethereum/consensus-specs/blob/v1.5.0-beta.4/specs/phase0/beacon-chain.md#proposerslashing
  ProposerSlashing* = object
    signed_header_1*: SignedBeaconBlockHeader
    signed_header_2*: SignedBeaconBlockHeader

  TrustedProposerSlashing* = object
    # The Trusted version, at the moment, implies that the cryptographic signature was checked.
    # It DOES NOT imply that the state transition was verified.
    # Currently the code MUST verify the state transition as soon as the signature is verified
    signed_header_1*: TrustedSignedBeaconBlockHeader
    signed_header_2*: TrustedSignedBeaconBlockHeader

  CommitteeValidatorsBits* = BitList[Limit MAX_VALIDATORS_PER_COMMITTEE]

  ForkDigest* = distinct array[4, byte]

  # https://github.com/ethereum/consensus-specs/blob/v1.5.0-alpha.8/specs/phase0/beacon-chain.md#forkdata
  ForkData* = object
    current_version*: Version
    genesis_validators_root*: Eth2Digest

  # https://github.com/ethereum/consensus-specs/blob/v1.5.0-beta.0/specs/phase0/beacon-chain.md#checkpoint
  Checkpoint* = object
    epoch*: Epoch
    root*: Eth2Digest

  # https://github.com/ethereum/consensus-specs/blob/v1.4.0-beta.6/specs/phase0/beacon-chain.md#AttestationData
  AttestationData* = object
    slot*: Slot

    index*: uint64 ## `CommitteeIndex` after validation

    # LMD GHOST vote
    beacon_block_root*: Eth2Digest

    # FFG vote
    source*: Checkpoint
    target*: Checkpoint

  # https://github.com/ethereum/consensus-specs/blob/v1.5.0-alpha.8/specs/phase0/beacon-chain.md#deposit
  Deposit* = object
    proof*: array[DEPOSIT_CONTRACT_TREE_DEPTH + 1, Eth2Digest]
      ## Merkle path to deposit root

    data*: DepositData

  # https://github.com/ethereum/consensus-specs/blob/v1.4.0-beta.6/specs/phase0/beacon-chain.md#depositmessage
  DepositMessage* = object
    pubkey*: ValidatorPubKey
    withdrawal_credentials*: Eth2Digest
    amount*: Gwei

  # https://github.com/ethereum/consensus-specs/blob/v1.5.0-beta.0/specs/phase0/beacon-chain.md#depositdata
  DepositData* = object
    pubkey*: ValidatorPubKey
    withdrawal_credentials*: Eth2Digest
    amount*: Gwei
    # Cannot use TrustedSig here as invalid signatures are possible and determine
    # if the deposit should be added or not during processing
    signature*: ValidatorSig
      ## Signing over DepositMessage

  # https://github.com/ethereum/consensus-specs/blob/v1.5.0-beta.0/specs/phase0/beacon-chain.md#voluntaryexit
  VoluntaryExit* = object
    epoch*: Epoch
      ## Earliest epoch when voluntary exit can be processed
    validator_index*: uint64 # `ValidatorIndex` after validation

  SomeProposerSlashing* = ProposerSlashing | TrustedProposerSlashing
  SomeSignedBeaconBlockHeader* = SignedBeaconBlockHeader | TrustedSignedBeaconBlockHeader
  SomeSignedVoluntaryExit* = SignedVoluntaryExit | TrustedSignedVoluntaryExit

  # Legacy database type, see BeaconChainDB
  ImmutableValidatorData* = object
    pubkey*: ValidatorPubKey
    withdrawal_credentials*: Eth2Digest

  # Non-spec type that represents the immutable part of a validator - an
  # uncompressed key serialization is used to speed up loading from database
  ImmutableValidatorDataDb2* = object
    pubkey*: UncompressedPubKey
    withdrawal_credentials*: Eth2Digest

  ImmutableValidatorData2* = object
    pubkey*: CookedPubKey
    withdrawal_credentials*: Eth2Digest

  HashedValidatorPubKeyItem* = object
    key*: ValidatorPubKey
    root*: Eth2Digest

  HashedValidatorPubKey* = object
    value*: ptr HashedValidatorPubKeyItem

  # https://github.com/ethereum/consensus-specs/blob/v1.5.0-alpha.8/specs/phase0/beacon-chain.md#validator
  Validator* = object
    pubkeyData*{.serializedFieldName: "pubkey".}: HashedValidatorPubKey

    withdrawal_credentials*: Eth2Digest
      ## Commitment to pubkey for withdrawals and transfers

    effective_balance*: Gwei
      ## Balance at stake

    slashed*: bool

    # Status epochs
    activation_eligibility_epoch*: Epoch
      ## When criteria for activation were met

    activation_epoch*: Epoch
    exit_epoch*: Epoch

    withdrawable_epoch*: Epoch
      ## When validator can withdraw funds

  # https://github.com/ethereum/consensus-specs/blob/v1.5.0-alpha.8/specs/phase0/beacon-chain.md#pendingattestation
  PendingAttestation* = object
    aggregation_bits*: CommitteeValidatorsBits
    data*: AttestationData

    inclusion_delay*: uint64

    proposer_index*: uint64 # `ValidatorIndex` after validation

  # https://github.com/ethereum/consensus-specs/blob/v1.5.0-beta.0/specs/phase0/beacon-chain.md#historicalbatch
  HistoricalBatch* = object
    block_roots* : array[SLOTS_PER_HISTORICAL_ROOT, Eth2Digest]
    state_roots* : array[SLOTS_PER_HISTORICAL_ROOT, Eth2Digest]

  # https://github.com/ethereum/consensus-specs/blob/v1.5.0-beta.0/specs/phase0/beacon-chain.md#fork
  Fork* = object
    previous_version*: Version
    current_version*: Version

    epoch*: Epoch
      ## Epoch of latest fork

  # https://github.com/ethereum/consensus-specs/blob/v1.4.0-beta.6/specs/phase0/beacon-chain.md#eth1data
  Eth1Data* = object
    deposit_root*: Eth2Digest
    deposit_count*: uint64
    block_hash*: Eth2Digest

  # https://github.com/ethereum/consensus-specs/blob/v1.5.0-beta.0/specs/phase0/beacon-chain.md#signedvoluntaryexit
  SignedVoluntaryExit* = object
    message*: VoluntaryExit
    signature*: ValidatorSig

  TrustedSignedVoluntaryExit* = object
    message*: VoluntaryExit
    signature*: TrustedSig

  # https://github.com/ethereum/consensus-specs/blob/v1.5.0-alpha.8/specs/phase0/beacon-chain.md#beaconblockheader
  BeaconBlockHeader* = object
    slot*: Slot
    proposer_index*: uint64 # `ValidatorIndex` after validation
    parent_root*: Eth2Digest
    state_root*: Eth2Digest
    body_root*: Eth2Digest

  # https://github.com/ethereum/consensus-specs/blob/v1.5.0-alpha.8/specs/phase0/beacon-chain.md#signingdata
  SigningData* = object
    object_root*: Eth2Digest
    domain*: Eth2Domain

  GraffitiBytes* = distinct array[MAX_GRAFFITI_SIZE, byte]

  BoundedString*[maxLen: static Limit] = distinct List[byte, maxLen]
    ## Text of at most `maxLen` bytes. SSZ en/decoding is identical to
    ## `List[byte, maxLen]`; JSON en/decoding uses a plain JSON string instead
    ## of the `0x`-prefixed hex string used for `ByteList[N]`.

  # https://github.com/ethereum/consensus-specs/blob/v1.4.0/specs/phase0/beacon-chain.md#signedbeaconblockheader
  SignedBeaconBlockHeader* = object
    message*: BeaconBlockHeader
    signature*: ValidatorSig

  TrustedSignedBeaconBlockHeader* = object
    message*: BeaconBlockHeader
    signature*: TrustedSig

  SyncCommitteeCache* = object
    current_sync_committee*: array[SYNC_COMMITTEE_SIZE, ValidatorIndex]
    next_sync_committee*: array[SYNC_COMMITTEE_SIZE, ValidatorIndex]

  ShufflingRef* = ref object
    ## Attestation committee shuffling that determines when validators have
    ## duties - determined with one epoch of look-ahead - the dependent root is
    ## the block root that is the last to affect the shuffling outcome.
    epoch*: Epoch
    attester_dependent_root*: Eth2Digest
      ## Root of the block that determined the shuffling - this is the last
      ## block that was applied in (epoch - 2).

    shuffled_active_validator_indices*: seq[ValidatorIndex]

    committee_aggregates*: seq[Opt[CookedPubKey]]
      ## Sum of the public keys of each beacon committee, computed on first use
      ## and indexed by `slot_in_epoch * committees_per_slot + committee_index`

    isPq*: bool
      ## Whether the shuffling is of a PQ epoch

  # https://github.com/ethereum/consensus-specs/blob/v1.7.0-alpha.4/specs/altair/beacon-chain.md#participation-flag-indices
  TimelyFlag* {.pure.} = enum
    TIMELY_SOURCE_FLAG_INDEX = 0
    TIMELY_TARGET_FLAG_INDEX = 1
    TIMELY_HEAD_FLAG_INDEX = 2

  ParticipatingBalances* = object
    previous_epoch*: array[TimelyFlag, Gwei]
    current_epoch_TIMELY_TARGET*: Gwei
    current_epoch*: Gwei  # aka total_active_balance

    # PQ only: justification counts the core, rewards scale with the stake of
    # all active validators and the attesting set of the previous epoch
    core_current_epoch*: Gwei  # get_total_core_balance
    core_previous_epoch_TIMELY_TARGET*: Gwei
    core_current_epoch_TIMELY_TARGET*: Gwei
    previous_epoch_attesting*: Gwei
    total_active_stake*: Gwei

  # This doesn't know about forks or branches in the DAG. It's for straight,
  # linear chunks of the chain.
  StateCache* = object
    total_active_balance*: Table[Epoch, Gwei]
    shuffled_active_validator_indices*: Table[Epoch, seq[ValidatorIndex]]
    shufflings*: Table[Epoch, ShufflingRef]
      ## Shufflings shared with other states, with their committee sums - the
      ## cache doesn't know which fork it's for, so check the dependent root
      ## against the state before using one
    beacon_proposer_indices*: Table[Slot, Opt[ValidatorIndex]]
    sync_committees*: Table[SyncCommitteePeriod, SyncCommitteeCache]
    participating*: Opt[tuple[slot: Slot, balances: ParticipatingBalances]]

  # https://github.com/ethereum/consensus-specs/blob/v1.4.0/specs/phase0/beacon-chain.md#validator
  ValidatorStatus* = object
    # This is a validator without the expensive, immutable, append-only parts
    # serialized. They're represented in memory to allow in-place SSZ reading
    # and writing compatibly with the full Validator object.

    pubkeyData* {.dontSerialize.}: HashedValidatorPubKey

    withdrawal_credentials* {.dontSerialize.}: Eth2Digest
      ## Commitment to pubkey for withdrawals

    effective_balance*: Gwei
      ## Balance at stake

    slashed*: bool

    # Status epochs
    activation_eligibility_epoch*: Epoch
      ## When criteria for activation were met

    activation_epoch*: Epoch
    exit_epoch*: Epoch

    withdrawable_epoch*: Epoch
      ## When validator can withdraw funds

  # https://github.com/ethereum/consensus-specs/blob/v1.5.0-alpha.8/specs/phase0/beacon-chain.md#validator
  ValidatorStatusCapella* = object
    # This is a validator without the expensive, immutable, append-only parts
    # serialized. They're represented in memory to allow in-place SSZ reading
    # and writing compatibly with the full Validator object.

    pubkeyData* {.dontSerialize.}: HashedValidatorPubKey

    withdrawal_credentials*: Eth2Digest
      ## Commitment to pubkey for withdrawals

    effective_balance*: Gwei
      ## Balance at stake

    slashed*: bool

    # Status epochs
    activation_eligibility_epoch*: Epoch
      ## When criteria for activation were met

    activation_epoch*: Epoch
    exit_epoch*: Epoch

    withdrawable_epoch*: Epoch
      ## When validator can withdraw funds

  # https://github.com/ethereum/consensus-specs/blob/v1.4.0-beta.5/specs/phase0/p2p-interface.md#eth2-field
  ENRForkID* = object
    fork_digest*: ForkDigest
    next_fork_version*: Version
    next_fork_epoch*: Epoch

  AttnetBits* = BitArray[int ATTESTATION_SUBNET_COUNT]

type
  # Caches for computing justificiation, rewards and penalties - based on
  # implementation in Lighthouse:
  # https://github.com/sigp/lighthouse/blob/master/consensus/state_processing/src/per_epoch_processing/validator_statuses.rs
  RewardDelta* = object
    rewards*: Gwei
    penalties*: Gwei

  InclusionInfo* = object
    delay*: uint64
      ## The distance between the attestation slot and the slot that attestation
      ## was included in block.
    proposer_index*: uint64 # `ValidatorIndex` after validation
      ## The index of the proposer at the slot where the attestation was included

  RewardFlags* {.pure.} = enum
    isSlashed
    canWithdrawInCurrentEpoch
    isActiveInPreviousEpoch
    isCurrentEpochAttester

    # the validator's beacon block root attestation for the first slot
    # of the _current_ epoch matches the block root known to the state.
    isCurrentEpochTargetAttester

    # Set if the validator's beacon block root attestation for the first slot of
    # the _previous_ epoch matches the block root known to the state.
    # Information used to reward the block producer of this validators
    # earliest-included attestation.
    isPreviousEpochTargetAttester
    # True if the validator's beacon block root attestation in the _previous_
    # epoch at the attestation's slot (`attestation_data.slot`) matches the
    # block root known to the state.
    isPreviousEpochHeadAttester

  RewardStatus* = object
    ## Data detailing the status of a single validator with respect to the
    ## reward processing

    # The validator's effective balance in the _current_ epoch.
    current_epoch_effective_balance*: Gwei

    # True if the validator had an attestation included in the _previous_ epoch.
    is_previous_epoch_attester*: Opt[InclusionInfo]

    # Total rewards and penalties for this validator
    delta*: RewardDelta

    flags*: set[RewardFlags]

  ExitQueueInfo* = object
    exit_queue_epoch*: Epoch
    exit_queue_churn*: uint64

func pubkey*(v: HashedValidatorPubKey): ValidatorPubKey =
  if isNil(v.value):
    # This should never happen but we guard against it in case a
    # default-initialized Validator instance makes it through the other safety
    # nets
    ValidatorPubKey()
  else:
    v.value[].key

template pubkey*(v: Validator): ValidatorPubKey =
  v.pubkeyData.pubkey

func hash_tree_root*(v: HashedValidatorPubKey): Eth2Digest =
  if isNil(v.value):
    # Safety net - have to use a constant because the general hash_tree_root
    # function is not yet declared at this point
    const zeroPubkeyHash = Eth2Digest.fromHex(
      "fa324a462bcb0f10c24c9e17c326a4e0ebad204feced523eccaf346c686f06ee")
    zeroPubkeyHash
  else:
    v.value[].root

func getImmutableValidatorData*(validator: Validator): ImmutableValidatorData2 =
  let cookedKey = validator.pubkey.loadValid()  # `Validator` has valid key
  ImmutableValidatorData2(
    pubkey: cookedKey,
    withdrawal_credentials: validator.withdrawal_credentials)

template makeLimitedUInt*(T: untyped, limit: SomeUnsignedInt) =
  static: doAssert limit <= distinctBase(T).high()
  # Many `uint64` values in the spec have a more limited range of valid values
  func init*(t: type T, value: uint64): Result[T, cstring] =
    if value < limit:
      ok(Result[T, cstring], T(value))
    else:
      err(Result[T, cstring], name(T) & " out of range")

  iterator items*(t: type T): T =
    for i in 0'u64..<limit:
      yield T(i)

  proc writeValue*(writer: var JsonWriter, value: T) {.raises: [IOError].} =
    writeValue(writer, distinctBase value)

  proc readValue*(reader: var JsonReader, value: var T)
                {.raises: [IOError, SerializationError].} =
    let v = T.init(reader.readValue(uint64))
    if v.isSome():
      value = v.get()
    else:
      raiseUnexpectedValue(reader, $v.error())

  template `==`*(x, y: T): bool = distinctBase(x) == distinctBase(y)
  template `==`*(x: T, y: uint64): bool = distinctBase(x) == y
  template `==`*(x: uint64, y: T): bool = x == distinctBase(y)

  template `<`*(x, y: T): bool = distinctBase(x) < distinctBase(y)
  template `<`*(x: T, y: uint64): bool = distinctBase(x) < y
  template `<`*(x: uint64, y: T): bool = x < distinctBase(y)

  template hash*(x: T): Hash =
    hash distinctBase(x)

  template `$`*(x: T): string = $ distinctBase(x)

  template asInt*(x: T): int = int(distinctBase(x))
  template asUInt64*(x: T): uint64 = uint64(distinctBase(x))

  func toSszType*(x: T): uint64 {.error:
    "Limited types should not be used with SSZ (ABI differences)".}

template makeLimitedU8*(T: untyped, limit: uint8) =
  makeLimitedUInt(T, limit)

template makeLimitedU16*(T: type, limit: uint16) =
  makeLimitedUInt(T, limit)

template makeLimitedU64*(T: untyped, limit: uint64) =
  makeLimitedUInt(T, limit)

makeLimitedU64(CommitteeIndex, MAX_COMMITTEES_PER_SLOT)
makeLimitedU64(SubnetId, ATTESTATION_SUBNET_COUNT)

const
  validatorIndexLimit = min(uint64(int32.high), VALIDATOR_REGISTRY_LIMIT)
    ## Because we limit ourselves to what is practically possible to index in a
    ## seq, we will discard some otherwise "potentially valid" validator indices
    ## here - this is a tradeoff made for code simplicity.
    ##
    ## In general, `ValidatorIndex` is assumed to be convertible to/from an
    ## `int`. This should be valid for a long time, because
    ## https://github.com/ethereum/annotated-spec/blob/master/phase0/beacon-chain.md#configuration
    ## notes that "The maximum supported validator count is 2**22 (=4,194,304),
    ## or ~134 million ETH staking. Assuming 32 slots per epoch and 64
    ## committees per slot, this gets us to a max 2048 validators in a
    ## committee."
    ## That's only active validators, so in principle, it can grow larger, but
    ## it should be orders of magnitude more validators than expected in the
    ## next couple of years, than int32 indexing supports.
static: doAssert high(int) >= high(int32)

makeLimitedU64(ValidatorIndex, validatorIndexLimit)

func init*(T: type CommitteeIndex, index, committees_per_slot: uint64):
    Result[CommitteeIndex, cstring] =
  if index < min(committees_per_slot, MAX_COMMITTEES_PER_SLOT):
    ok(CommitteeIndex(index))
  else:
    err("Committee index out of range for epoch")

template writeValue*(
    writer: var JsonWriter, value: Version | ForkDigest | DomainType) =
  writeValue(writer, to0xHex(distinctBase(value)))

proc readValue*(
    reader: var JsonReader, value: var (Version | ForkDigest | DomainType))
               {.raises: [IOError, SerializationError].} =
  let hex = reader.readValue(string)
  try:
    hexToByteArray(hex, distinctBase(value))
  except ValueError:
    raiseUnexpectedValue(reader, "Hex string of 4 bytes expected")

func `$`*(x: JustificationBits): string =
  to0xHex([uint8(x)])

proc readValue*(reader: var JsonReader, value: var JustificationBits)
    {.raises: [IOError, SerializationError].} =
  let hex = reader.readValue(string)
  if not hex.startsWith("0x"):
    raiseUnexpectedValue(reader, "Hex string of 1 byte expected")
  let bits =
    try:
      hexToByteArrayStrict(hex, 1)[0]
    except ValueError:
      raiseUnexpectedValue(reader, "Hex string of 1 byte expected")
  if (bits shr JUSTIFICATION_BITS_LENGTH) != 0:
    raiseUnexpectedValue(reader, "Justification bits padding must be zero")
  value = JustificationBits(bits)

proc writeValue*(
    writer: var JsonWriter, value: JustificationBits) {.raises: [IOError].} =
  writer.writeValue $value

# `ValidatorIndex` seq handling.
template `[]=`*[T](a: var seq[T], b: ValidatorIndex, c: T) =
  a[b.int] = c

template `[]`*[T](a: seq[T], b: ValidatorIndex): auto = # Also var seq (!)
  a[b.int]

iterator vindices*(
    a: HashList[Validator, Limit VALIDATOR_REGISTRY_LIMIT]): ValidatorIndex =
  static: doAssert distinctBase(ValidatorIndex) is uint32
  for i in 0..<a.len.uint32:
    yield i.ValidatorIndex

iterator vindices*[T: object](a: HashSeq[T]): ValidatorIndex =
  ## Gloas and later validator registries (`Validator`, PQ's `PqValidator`)
  static: doAssert distinctBase(ValidatorIndex) is uint32
  for i in 0..<a.len.uint32:
    yield i.ValidatorIndex

func isSortedAndUnique*(a: openArray[uint64]): bool =
  for i in 1 ..< a.len:
    if a[i - 1] >= a[i]:
      return false
  true

iterator commonIndices*(a, b: openArray[uint64]): uint64 =
  template merge(x, y: untyped) =
    var i, j = 0
    while i < x.len and j < y.len:
      if x[i] < y[j]:
        inc i
      elif x[i] > y[j]:
        inc j
      else:
        yield x[i]
        inc i
        inc j

  if a.isSortedAndUnique and b.isSortedAndUnique:
    merge(a, b)
  else:
    let
      sortedA = sorted(a)
      sortedB = sorted(b)
    merge(sortedA, sortedB)

template `==`*(x, y: JustificationBits): bool =
  distinctBase(x) == distinctBase(y)

template asSeq*[T](x: seq[T]): seq[T] = x

func `as`*(d: DepositData, T: type DepositMessage): T =
  T(pubkey: d.pubkey,
    withdrawal_credentials: d.withdrawal_credentials,
    amount: d.amount)

template newClone*[T: not ref](x: T): ref T =
  # TODO not nil in return type: https://github.com/nim-lang/Nim/issues/14146
  # TODO use only when x is a function call that returns a new instance!
  let res = new typeof(x) # TODO safe to do noinit here?
  res[] = x
  res

template assignClone*[T: not ref](x: T): ref T =
  # This is a bit of a mess: if x is an rvalue (temporary), RVO kicks in for
  # newClone - if it's not, `genericAssign` will be called which is ridiculously
  # slow - so `assignClone` should be used when RVO doesn't work. sigh.
  mixin assign
  let res = new typeof(x) # TODO safe to do noinit here?
  assign(res[], x)
  res

# TODO Careful, not nil analysis is broken / incomplete and the semantics will
#      likely change in future versions of the language:
#      https://github.com/nim-lang/RFCs/issues/250
template newClone*[T](x: ref T not nil): ref T =
  newClone(x[])

template lenu64*(x: untyped): untyped =
  uint64(len(x))

func `$`*(v: ForkDigest | Version | DomainType): string =
  toHex(distinctBase(v))

func toGaugeValue*[T: uint64 | Gwei | Slot | Epoch](x: T): int64 =
  if x > uint64(int64.high).T:
    int64.high
  else:
    int64(x)

# TODO where's borrow support when you need it
func `==`*(a, b: ForkDigest | Version | DomainType): bool =
  array[4, byte](a) == array[4, byte](b)
func `<`*(a, b: ForkDigest | Version): bool =
  uint32.fromBytesBE(array[4, byte](a)) < uint32.fromBytesBE(array[4, byte](b))
func len*(v: ForkDigest | Version | DomainType): int = sizeof(v)
func low*(v: ForkDigest | Version): int = 0
func high*(v: ForkDigest | Version): int = len(v) - 1
func `[]`*(v: ForkDigest | Version | DomainType, idx: int): byte =
  array[4, byte](v)[idx]

template data*(v: ForkDigest | Version | DomainType): array[4, byte] =
  distinctBase(v)

func shortLog*(v: BeaconBlockHeader): auto =
  (
    slot: shortLog(v.slot),
    proposer_index: v.proposer_index,
    parent_root: shortLog(v.parent_root),
    state_root: shortLog(v.state_root)
  )

func shortLog*(v: SomeSignedBeaconBlockHeader): auto =
  (
    message: shortLog(v.message),
    signature: shortLog(v.signature)
  )

func shortLog*(v: DepositData): auto =
  (
    pubkey: shortLog(v.pubkey),
    withdrawal_credentials: shortLog(v.withdrawal_credentials),
    amount: v.amount,
    signature: shortLog(v.signature)
  )

func shortLog*(v: Checkpoint): auto =
  # epoch:root when logging epoch, root:slot when logging slot!
  $shortLog(v.epoch) & ":" & shortLog(v.root)

func shortLog*(v: AttestationData): auto =
  (
    slot: shortLog(v.slot),
    index: v.index,
    beacon_block_root: shortLog(v.beacon_block_root),
    source: shortLog(v.source),
    target: shortLog(v.target),
  )

func shortLog*(v: PendingAttestation): auto =
  (
    aggregation_bits: v.aggregation_bits,
    data: shortLog(v.data),
    inclusion_delay: v.inclusion_delay,
    proposer_index: v.proposer_index
  )

func shortLog*(v: SomeProposerSlashing): auto =
  (
    signed_header_1: shortLog(v.signed_header_1),
    signed_header_2: shortLog(v.signed_header_2)
  )

func shortLog*(v: VoluntaryExit): auto =
  (
    epoch: shortLog(v.epoch),
    validator_index: v.validator_index
  )

func shortLog*(v: SomeSignedVoluntaryExit): auto =
  (
    message: shortLog(v.message),
    signature: shortLog(v.signature)
  )

chronicles.formatIt AttestationData: it.shortLog
chronicles.formatIt Checkpoint: it.shortLog

const
  # http://facweb.cs.depaul.edu/sjost/it212/documents/ascii-pr.htm
  PrintableAsciiChars = {' '..'~'}

func toPrettyString*(bytes: openArray[byte]): string =
  result = strip(string.fromBytes(bytes),
                 leading = false,
                 chars = Whitespace + {'\0'})

  # TODO: Perhaps handle UTF-8 at some point
  if not allCharsInSet(result, PrintableAsciiChars):
    result = "0x" & toHex(bytes)

func `$`*(value: GraffitiBytes): string = toPrettyString(distinctBase value)

func init*(T: type GraffitiBytes, input: string): GraffitiBytes
          {.raises: [ValueError].} =
  if input.len > 2 and input[0] == '0' and input[1] == 'x':
    if input.len > sizeof(GraffitiBytes) * 2 + 2:
      raise newException(ValueError, "The graffiti bytes should be less than 32")
    elif input.len mod 2 != 0:
      raise newException(ValueError, "The graffiti hex string should have an even length")

    hexToByteArray(input, distinctBase(result))
  else:
    if input.len > MAX_GRAFFITI_SIZE:
      raise newException(ValueError, "The graffiti value should be 32 characters or less")
    distinctBase(result)[0 ..< input.len] = toBytes(input)

func defaultGraffitiBytes*(): GraffitiBytes =
  const graffitiBytes =
    toBytes("Nimbus/" & fullVersionStr)
  static: doAssert graffitiBytes.len <= MAX_GRAFFITI_SIZE
  distinctBase(result)[0 ..< graffitiBytes.len] = graffitiBytes

proc writeValue*(
    w: var JsonWriter, value: GraffitiBytes) {.raises: [IOError].} =
  w.writeValue $value

template `==`*(lhs, rhs: GraffitiBytes): bool =
  distinctBase(lhs) == distinctBase(rhs)

proc readValue*(r: var JsonReader, T: type GraffitiBytes): T
               {.raises: [IOError, SerializationError].} =
  try:
    init(GraffitiBytes, r.readValue(string))
  except ValueError as err:
    r.raiseUnexpectedValue err.msg

func init*[N: static Limit](
    T: type BoundedString[N], x: seq[byte]): BoundedString[N] =
  ## Like `List.init`, the length is not checked against `N`.
  BoundedString[N](List[byte, N].init(x))

func init*[N: static Limit](
    T: type BoundedString[N], s: string): BoundedString[N] =
  ## Like `List.init`, the length is not checked against `N`.
  BoundedString[N].init(toBytes(s))

template asSeq*(x: BoundedString): seq[byte] = distinctBase(x)
template len*(x: BoundedString): int = len(distinctBase(x))
template `==`*(a, b: BoundedString): bool = distinctBase(a) == distinctBase(b)
func `$`*(x: BoundedString): string = string.fromBytes(distinctBase(x))

proc writeValue*[N: static Limit](
    w: var JsonWriter, value: BoundedString[N]) {.raises: [IOError].} =
  w.writeValue $value

proc readValue*[N: static Limit](
    r: var JsonReader, value: var BoundedString[N]
) {.raises: [IOError, SerializationError].} =
  let s = r.readValue(string)
  if s.len > N:
    r.raiseUnexpectedValue(
      "String value exceeds the maximum length of " & $N & " bytes")
  value = BoundedString[N].init(s)

func load*(
    validators: openArray[ImmutableValidatorData2],
    index: ValidatorIndex | uint64): Opt[CookedPubKey] =
  if validators.lenu64() <= index.uint64:
    Opt.none(CookedPubKey)
  else:
    Opt.some(validators[index.int].pubkey)

template hash*(header: BeaconBlockHeader): Hash =
  hash(header.state_root)

static:
  # Sanity checks - these types should be trivial enough to copy with memcpy
  doAssert supportsCopyMem(Validator)
  doAssert supportsCopyMem(Eth2Digest)
  doAssert ATTESTATION_SUBNET_COUNT <= high(distinctBase SubnetId)

func addSizeofSig(
    res: var seq[(string, int, int)], T: NimNode, n: int = 0) {.compileTime.} =
  let impl = T.getTypeImpl
  case impl.kind
  of nnkObjectTy:
    for field in recordFields(impl):
      # TrustedSig and ValidatorSig differ in that they have otherwise identical
      # fields where one is "blob" and the other is "data". They're structurally
      # isomorphic, regardless. Grandfather that exception in, but in general it
      # is still better to keep field names parallel.
      var name = $field.name
      if name == "blob":
        name = "data"
      if field.caseBranchValues != nil:
        name = field.caseBranchValues.repr & ": " & name
      res.addSizeofSig(field.typ, n + 1)
      res.add((name, field.typ.getSize, n))
  of nnkDistinctTy, nnkPtrTy:
    res.addSizeofSig(impl[0], n)
  of nnkBracketExpr:
    if impl.typeKind notin {ntyArray, ntySequence}:
      error "Unsupported type: " & impl.repr, T
    res.addSizeofSig(impl[^1], n)
  else:
    case impl.typeKind
    of ntyBool, ntyChar, ntyEnum, ntyInt .. ntyUInt64:
      discard
    else:
      error "Unsupported type: " & impl.repr, T

func getSizeofSig[T](_: typedesc[T]): seq[(string, int, int)] {.compileTime.} =
  const sig = block:
    var res: seq[(string, int, int)]
    res.addSizeofSig(getTypeInst(T))
    res
  sig

## At the GC-level, the GC is type-agnostic; it's all type-erased so
## casting between seq[Attestation] and seq[TrustedAttestation] will
## not disrupt GC operations.
##
## These SHOULD be used in function calls to avoid expensive temporary.
## see https://github.com/status-im/nimbus-eth2/pull/2250#discussion_r562010679
template isomorphicCast*[T](x: auto): T =
  # Each of these pairs of types has ABI-compatible memory representations.
  type U = typeof(x)

  static: doAssert (T is ref) == (U is ref)
  when T is ref:
    when not defined(release):
      type
        TT = pointerBase(T)
        UU = pointerBase(U)
      static:
        doAssert sizeof(TT) == sizeof(UU)
        doAssert getSizeofSig(TT) == getSizeofSig(UU)
    cast[T](x)
  else:
    # CI undefines `release` when testing the build
    when not defined(release):
      static:
        doAssert sizeof(T) == sizeof(U)
        doAssert getSizeofSig(T) == getSizeofSig(U)
    cast[ptr T](addr x)[]

func prune*(cache: var StateCache, epoch: Epoch) =
  # Prune all cache information that is no longer relevant in order to process
  # the given epoch
  if epoch < 2: return

  let
    pruneEpoch = epoch - 2

  var drops: seq[Slot]
  block:
    for k in cache.total_active_balance.keys:
      if k < pruneEpoch:
        drops.add pruneEpoch.start_slot
    for drop in drops:
      cache.total_active_balance.del drop.epoch
    drops.setLen(0)

  block:
    for k in cache.shuffled_active_validator_indices.keys:
      if k < pruneEpoch:
        drops.add pruneEpoch.start_slot
    for drop in drops:
      cache.shuffled_active_validator_indices.del drop.epoch
    drops.setLen(0)

  block:
    for k in cache.beacon_proposer_indices.keys:
      if k < pruneEpoch.start_slot:
        drops.add k
    for drop in drops:
      cache.beacon_proposer_indices.del drop
    drops.setLen(0)

  block:
    for k in cache.sync_committees.keys:
      if k < pruneEpoch.sync_committee_period:
        drops.add(k.start_epoch.start_slot)
    for drop in drops:
      cache.sync_committees.del drop.sync_committee_period
    drops.setLen(0)

  cache.participating.isErrOr:
    if value.slot.epoch < pruneEpoch:
      cache.participating.reset()

func clear*(cache: var StateCache) =
  cache.total_active_balance.clear
  cache.shuffled_active_validator_indices.clear
  cache.beacon_proposer_indices.clear
  cache.sync_committees.clear
  cache.participating.reset()

func checkForkConsistency(cfg: RuntimeConfig) =
  let forkVersions =
    [cfg.GENESIS_FORK_VERSION, cfg.ALTAIR_FORK_VERSION,
     cfg.BELLATRIX_FORK_VERSION, cfg.CAPELLA_FORK_VERSION,
     cfg.DENEB_FORK_VERSION, cfg.ELECTRA_FORK_VERSION,
     cfg.FULU_FORK_VERSION, cfg.GLOAS_FORK_VERSION, cfg.PQ_FORK_VERSION,
     cfg.HEZE_FORK_VERSION, cfg.IZAR_FORK_VERSION]

  for i in 0 ..< forkVersions.len:
    for j in i+1 ..< forkVersions.len:
      doAssert distinctBase(forkVersions[i]) != distinctBase(forkVersions[j])

  template assertForkEpochOrder(
      firstForkEpoch: Epoch, secondForkEpoch: Epoch) =
    doAssert distinctBase(firstForkEpoch) <= distinctBase(secondForkEpoch)

    # https://github.com/ethereum/consensus-specs/issues/2902 multiple
    # fork transitions per epoch don't work in a well-defined way.
    doAssert distinctBase(firstForkEpoch) < distinctBase(secondForkEpoch) or
             firstForkEpoch in [GENESIS_EPOCH, FAR_FUTURE_EPOCH]

  assertForkEpochOrder(cfg.ALTAIR_FORK_EPOCH, cfg.BELLATRIX_FORK_EPOCH)
  assertForkEpochOrder(cfg.BELLATRIX_FORK_EPOCH, cfg.CAPELLA_FORK_EPOCH)
  assertForkEpochOrder(cfg.CAPELLA_FORK_EPOCH, cfg.DENEB_FORK_EPOCH)
  assertForkEpochOrder(cfg.DENEB_FORK_EPOCH, cfg.ELECTRA_FORK_EPOCH)
  assertForkEpochOrder(cfg.ELECTRA_FORK_EPOCH, cfg.FULU_FORK_EPOCH)
  assertForkEpochOrder(cfg.FULU_FORK_EPOCH, cfg.GLOAS_FORK_EPOCH)
  assertForkEpochOrder(cfg.GLOAS_FORK_EPOCH, cfg.HEZE_FORK_EPOCH)
  assertForkEpochOrder(cfg.HEZE_FORK_EPOCH, cfg.IZAR_FORK_EPOCH)
  assertForkEpochOrder(cfg.HEZE_FORK_EPOCH, cfg.PQ_FORK_EPOCH)
  # The PQ upgrade applies the Izar upgrade first, in the same slot, so that
  # Izar is supported only together with PQ
  doAssert cfg.IZAR_FORK_EPOCH == cfg.PQ_FORK_EPOCH,
    "IZAR_FORK_EPOCH must be PQ_FORK_EPOCH"

  doAssert isSorted(cfg.BLOB_SCHEDULE, cmp = cmpBlobParameters)

func checkConfigConsistency*(cfg: RuntimeConfig) =
  cfg.checkForkConsistency()
  doAssert cfg.NUMBER_OF_CUSTODY_GROUPS <= NUMBER_OF_COLUMNS

template debugGloasComment*(_: string) = discard
template debugHezeComment*(_: string) = discard
template debugIzarComment*(_: string) = discard
