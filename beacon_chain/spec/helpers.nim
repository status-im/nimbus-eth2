# beacon_chain
# Copyright (c) 2018-2027 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

# Uncategorized helper functions from the spec

import
  # Status libraries
  stew/[byteutils, endians2, objects],
  nimcrypto/[keccak, sha2],
  chronicles,
  eth/common/[eth_types, eth_types_rlp],
  eth/rlp, eth/trie/ordered_trie,
  # Internal
  ./[eth2_merkleization, forks, ssz_codec]

from std/algorithm import sort
from std/sequtils import allIt
from std/strutils import toLowerAscii, contains, endsWith
from std/uri import parseUri, UriParseError
from std/net import parseIpAddress
from stew/shims/macros import hasField

# TODO although eth2_merkleization already exports ssz_codec, *sometimes* code
# fails to compile if the export is not done here also. Exporting rlp avoids a
# generics sandwich where rlp/writer.append() is not seen, by a caller outside
# this module via compute_execution_block_hash() called from block_processor.
export
  eth2_merkleization, forks, ssz_codec, rlp, ordered_trie, eth_types_rlp.append,
  isRlpObject

# https://github.com/ethereum/consensus-specs/blob/v1.6.0-alpha.0/specs/phase0/weak-subjectivity.md#constants
const
  ETH_TO_GWEI* = 1_000_000_000.Gwei
  GWEI_TO_WEI* = 1_000_000_000'u64 # 1 Gwei = 10^9 Wei

# https://github.com/ethereum/consensus-specs/blob/v1.6.0-beta.0/specs/gloas/beacon-chain.md#new-is_builder_withdrawal_credential
func is_builder_withdrawal_credential*(
    withdrawal_credentials: Eth2Digest): bool =
  withdrawal_credentials.data[0] == BUILDER_WITHDRAWAL_PREFIX

func toEther*(gwei: Gwei): Ether =
  (gwei div ETH_TO_GWEI).Ether

func toEtherWithRemainder*(gwei: Gwei): (Ether, Gwei) =
  (gwei.toEther, gwei mod ETH_TO_GWEI)

func formatGwei*(amount: Gwei): string =
  ## Display Gwei as ETH with up through 9 decimal digits,
  ## without trailing zeros.
  let (eth, remainder) = amount.toEtherWithRemainder
  result = $eth
  if remainder != 0.Gwei:
    result.add '.'
    let remainderStr = $remainder
    for i in remainderStr.len ..< 9:
      result.add '0'
    result.add remainderStr
    while result[^1] == '0':
      result.setLen(result.len - 1)

type
  FinalityCheckpoints* = object
    justified*: Checkpoint
    finalized*: Checkpoint

func shortLog*(v: FinalityCheckpoints): auto =
  (
    justified: shortLog(v.justified),
    finalized: shortLog(v.finalized)
  )

chronicles.formatIt FinalityCheckpoints: it.shortLog

# https://github.com/ethereum/consensus-specs/blob/v1.4.0-beta.7/specs/phase0/beacon-chain.md#integer_squareroot
func integer_squareroot*(n: SomeInteger): SomeInteger =
  ## Return the largest integer ``x`` such that ``x**2 <= n``.
  doAssert n >= 0'u64

  if n == high(uint64):
    return 4294967295'u64

  var
    x = n
    y = (x + 1) div 2
  while y < x:
    x = y
    y = (x + n div x) div 2
  x

# https://github.com/ethereum/consensus-specs/blob/v1.4.0-beta.7/specs/phase0/beacon-chain.md#is_active_validator
func is_active_validator*(validator: AnyValidator, epoch: Epoch): bool =
  ## Check if ``validator`` is active.
  validator.activation_epoch <= epoch and epoch < validator.exit_epoch

func is_exited_validator*(validator: AnyValidator, epoch: Epoch): bool =
  ## Check if ``validator`` is exited.
  validator.exit_epoch <= epoch

func is_withdrawable_validator*(validator: AnyValidator, epoch: Epoch): bool =
  epoch >= validator.withdrawable_epoch

# https://github.com/ethereum/consensus-specs/blob/v1.5.0-beta.0/specs/phase0/beacon-chain.md#get_active_validator_indices
iterator get_active_validator_indices*(
    state: phase0.BeaconState | altair.BeaconState | bellatrix.BeaconState |
           capella.BeaconState | deneb.BeaconState | electra.BeaconState |
           fulu.BeaconState | gloas.BeaconState | heze.BeaconState,
    epoch: Epoch): ValidatorIndex =
  for vidx in state.validators.vindices:
    if is_active_validator(state.validators[vidx], epoch):
      yield vidx

func get_active_validator_indices*(
    state: phase0.BeaconState | altair.BeaconState | bellatrix.BeaconState |
           capella.BeaconState | deneb.BeaconState | electra.BeaconState |
           fulu.BeaconState | gloas.BeaconState | heze.BeaconState,
    epoch: Epoch): seq[ValidatorIndex] =
  ## Return the sequence of active validator indices at ``epoch``.
  var res = newSeqOfCap[ValidatorIndex](state.validators.len)
  for vidx in get_active_validator_indices(state, epoch):
    res.add vidx
  res

func get_active_validator_indices_len*(
    state: phase0.BeaconState | altair.BeaconState | bellatrix.BeaconState |
           capella.BeaconState | deneb.BeaconState | electra.BeaconState |
           fulu.BeaconState | gloas.BeaconState | heze.BeaconState,
    epoch: Epoch): uint64 =
  for vidx in state.validators.vindices:
    if is_active_validator(state.validators.item(vidx), epoch):
      inc result

# https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/izar/beacon-chain.md#new-get_attesting_set
func has_attesting_set*(state: izar.BeaconState, epoch: Epoch): bool =
  ## Whether ``state`` holds the attesting set of ``epoch``: those of the
  ## previous, current and next epochs.
  state.attesting_sets.item(epoch mod ATTESTING_SET_EPOCHS).epoch == epoch

template get_attesting_set*(state: izar.BeaconState, epoch: Epoch): AttestingSet =
  ## Return the attesting set of ``epoch``, which `has_attesting_set` must
  ## hold for.
  state.attesting_sets.item(epoch mod ATTESTING_SET_EPOCHS)

# https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/izar/beacon-chain.md#modified-get_active_validator_indices
func get_attesting_set_indices*(state: izar.BeaconState, epoch: Epoch):
    seq[ValidatorIndex] =
  ## [Modified in Izar:EIP8558] Return the attesting set (core and orbit) of
  ## ``epoch``, in the order of the indices. It is empty for an epoch whose
  ## attesting set ``state`` does not hold, where the spec fails.
  if not state.has_attesting_set(epoch):
    return
  template attesting_set: untyped = state.get_attesting_set(epoch)
  var res = newSeqOfCap[ValidatorIndex](
    attesting_set.core.len + attesting_set.orbit.len)
  for index in attesting_set.core:
    res.add ValidatorIndex(index)
  for index in attesting_set.orbit:
    res.add ValidatorIndex(index)
  res.sort()
  res

func get_active_validator_indices*(state: izar.BeaconState, epoch: Epoch):
    seq[ValidatorIndex] =
  get_attesting_set_indices(state, epoch)

iterator get_active_validator_indices*(state: izar.BeaconState, epoch: Epoch):
    ValidatorIndex =
  for vidx in get_attesting_set_indices(state, epoch):
    yield vidx

func get_active_validator_indices_len*(state: izar.BeaconState, epoch: Epoch):
    uint64 =
  if state.has_attesting_set(epoch):
    template attesting_set: untyped = state.get_attesting_set(epoch)
    attesting_set.core.lenu64 + attesting_set.orbit.lenu64
  else:
    0

# https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/izar/beacon-chain.md#new-get_attesting_candidates
iterator get_attesting_candidates*(state: izar.BeaconState, epoch: Epoch):
    ValidatorIndex =
  ## The validators that can be in the attesting set at ``epoch``.
  for vidx in state.validators.vindices:
    let validator = state.validators.item(vidx)
    if is_active_validator(validator, epoch) and not validator.slashed:
      yield vidx

# https://github.com/ethereum/consensus-specs/blob/v1.5.0-beta.0/specs/phase0/beacon-chain.md#get_current_epoch
func get_current_epoch*(state: ForkyBeaconState): Epoch =
  ## Return the current epoch.
  state.slot.epoch

# https://github.com/ethereum/consensus-specs/blob/v1.6.0-alpha.0/specs/phase0/beacon-chain.md#get_current_epoch
func get_current_epoch*(state: ForkedHashedBeaconState): Epoch =
  ## Return the current epoch.
  withState(state): get_current_epoch(forkyState.data)

# https://github.com/ethereum/consensus-specs/blob/v1.4.0-beta.6/specs/phase0/beacon-chain.md#get_previous_epoch
func get_previous_epoch*(
    state: ForkyBeaconState | ForkedHashedBeaconState): Epoch =
  ## Return the previous epoch (unless the current epoch is ``GENESIS_EPOCH``).
  get_previous_epoch(get_current_epoch(state))

# https://github.com/ethereum/consensus-specs/blob/v1.4.0/specs/phase0/beacon-chain.md#get_randao_mix
func get_randao_mix*(state: ForkyBeaconState, epoch: Epoch): Eth2Digest =
  ## Return the randao mix at a recent ``epoch``.
  state.randao_mixes[epoch mod EPOCHS_PER_HISTORICAL_VECTOR]

func bytes_to_uint64*(data: openArray[byte]): uint64 =
  doAssert data.len == 8

  # Little-endian data representation
  uint64.fromBytesLE(data)

func uint_to_bytes*(x: uint64): array[8, byte] = toBytesLE(x)
func uint_to_bytes*(x: uint32): array[4, byte] = toBytesLE(x)

# https://github.com/ethereum/consensus-specs/blob/v1.7.5/specs/izar/beacon-chain.md#new-shake256
template withShake256*(body: untyped): array[40, byte] =
  block:
    var
      h {.inject.}: keccak.shake256
      res {.noinit.}: array[40, byte]
    init(h)
    body
    xof(h)
    discard output(h, res)
    res

# https://github.com/ethereum/consensus-specs/blob/v1.7.5/specs/izar/beacon-chain.md#new-compute_vrf_leaf
func compute_vrf_leaf*(secret: VRFRoot, index: uint64): array[40, byte] =
  ## Return the leaf at ``index`` of a VRF tree, which commits to ``secret``.
  withShake256:
    h.update(VRF_LEAF_DOMAIN)
    h.update(secret.data)
    h.update(uint_to_bytes(index))

# https://github.com/ethereum/consensus-specs/blob/v1.4.0-beta.7/specs/phase0/beacon-chain.md#compute_domain
func compute_domain*(
    domain_type: DomainType,
    fork_version: Version,
    genesis_validators_root: Eth2Digest = ZERO_HASH): Eth2Domain =
  ## Return the domain for the ``domain_type`` and ``fork_version``.
  #
  # TODO toOpenArray can't be used from JavaScript backend
  # https://github.com/nim-lang/Nim/issues/15952
  let fork_data_root =
    compute_fork_data_root(fork_version, genesis_validators_root)
  result[0..3] = domain_type.data
  result[4..31] = fork_data_root.data.toOpenArray(0, 27)

# https://github.com/ethereum/consensus-specs/blob/v1.5.0-alpha.8/specs/phase0/beacon-chain.md#get_domain
func get_domain*(
    fork: Fork,
    domain_type: DomainType,
    epoch: Epoch,
    genesis_validators_root: Eth2Digest): Eth2Domain =
  ## Return the signature domain (fork version concatenated with domain type)
  ## of a message.
  let fork_version =
    if epoch < fork.epoch:
      fork.previous_version
    else:
      fork.current_version
  compute_domain(domain_type, fork_version, genesis_validators_root)

# https://github.com/ethereum/consensus-specs/blob/v1.4.0-beta.6/specs/phase0/beacon-chain.md#compute_signing_root
func compute_signing_root*(ssz_object: auto, domain: Eth2Domain): Eth2Digest =
  ## Return the signing root for the corresponding signing data.
  let domain_wrapped_object = SigningData(
    object_root: hash_tree_root(ssz_object),
    domain: domain
  )
  hash_tree_root(domain_wrapped_object)

# https://github.com/ethereum/consensus-specs/blob/v1.5.0-beta.4/specs/phase0/beacon-chain.md#get_seed
func get_seed*(
    epoch: Epoch, domain_type: DomainType, mix: Eth2Digest): Eth2Digest =
  ## Return the seed at ``epoch``.
  var seed_input {.noinit.}: array[4+8+32, byte]
  seed_input[0..3] = domain_type.data
  seed_input[4..11] = uint_to_bytes(epoch.uint64)
  seed_input[12..43] = mix.data
  eth2digest(seed_input)

func get_seed*(state: ForkyBeaconState, epoch: Epoch, domain_type: DomainType):
    Eth2Digest =
  # Detect potential underflow
  static: doAssert EPOCHS_PER_HISTORICAL_VECTOR > MIN_SEED_LOOKAHEAD
  let mix = get_randao_mix(state, # Avoid underflow
    epoch + EPOCHS_PER_HISTORICAL_VECTOR - MIN_SEED_LOOKAHEAD - 1)
  get_seed(epoch, domain_type, mix)

# https://github.com/ethereum/consensus-specs/blob/v1.5.0-beta.4/specs/altair/beacon-chain.md#add_flag
func add_flag*(flags: ParticipationFlags, flag_index: TimelyFlag): ParticipationFlags =
  let flag = ParticipationFlags(1'u8 shl ord(flag_index))
  flags or flag

# https://github.com/ethereum/consensus-specs/blob/v1.6.0-alpha.0/specs/altair/beacon-chain.md#has_flag
func has_flag*(flags: ParticipationFlags, flag_index: TimelyFlag): bool =
  let flag = ParticipationFlags(1'u8 shl ord(flag_index))
  (flags and flag) == flag

# https://github.com/ethereum/consensus-specs/blob/v1.5.0-beta.0/specs/altair/light-client/sync-protocol.md#is_sync_committee_update
template is_sync_committee_update*(update: SomeForkyLightClientUpdate): bool =
  when update is SomeForkyLightClientUpdateWithSyncCommittee:
    update.next_sync_committee_branch !=
      static(default(typeof(update.next_sync_committee_branch)))
  else:
    false

# https://github.com/ethereum/consensus-specs/blob/v1.5.0-beta.0/specs/altair/light-client/sync-protocol.md#is_finality_update
template is_finality_update*(update: SomeForkyLightClientUpdate): bool =
  when update is SomeForkyLightClientUpdateWithFinality:
    update.finality_branch !=
      static(default(typeof(update.finality_branch)))
  else:
    false

# https://github.com/ethereum/consensus-specs/blob/v1.5.0-beta.0/specs/altair/light-client/sync-protocol.md#is_next_sync_committee_known
template is_next_sync_committee_known*(store: ForkyLightClientStore): bool =
  not store.next_sync_committee.isZero

# https://github.com/ethereum/consensus-specs/blob/v1.4.0-beta.5/specs/altair/light-client/sync-protocol.md#get_safety_threshold
func get_safety_threshold*(store: ForkyLightClientStore): uint64 =
  max(
    store.previous_max_active_participants,
    store.current_max_active_participants
  ) div 2

# https://github.com/ethereum/consensus-specs/blob/v1.5.0-beta.4/specs/altair/light-client/sync-protocol.md#is_better_update
type LightClientUpdateMetadata* = object
  attested_slot*, finalized_slot*, signature_slot*: Slot
  has_sync_committee*, has_finality*: bool
  num_active_participants*: uint64

func toMeta*(update: SomeForkyLightClientUpdate): LightClientUpdateMetadata =
  var meta {.noinit.}: LightClientUpdateMetadata
  meta.attested_slot =
    update.attested_header.beacon.slot
  meta.finalized_slot =
    when update is SomeForkyLightClientUpdateWithFinality:
      update.finalized_header.beacon.slot
    else:
      GENESIS_SLOT
  meta.signature_slot =
    update.signature_slot
  meta.has_sync_committee =
    when update is SomeForkyLightClientUpdateWithSyncCommittee:
      update.is_sync_committee_update
    else:
      false
  meta.has_finality =
    when update is SomeForkyLightClientUpdateWithFinality:
      update.is_finality_update
    else:
      false
  meta.num_active_participants =
    update.sync_aggregate.num_active_participants.uint64
  meta

template toMeta*(
    update: SomeForkedLightClientUpdate): LightClientUpdateMetadata =
  withForkyObject(update):
    when lcDataFork > LightClientDataFork.None:
      forkyObject.toMeta()
    else:
      default(LightClientUpdateMetadata)

func is_better_data*(new_meta, old_meta: LightClientUpdateMetadata): bool =
  # Compare supermajority (> 2/3) sync committee participation
  let
    new_has_supermajority =
      hasSupermajoritySyncParticipation(new_meta.num_active_participants)
    old_has_supermajority =
      hasSupermajoritySyncParticipation(old_meta.num_active_participants)
  if new_has_supermajority != old_has_supermajority:
    return new_has_supermajority
  if not new_has_supermajority and
      new_meta.num_active_participants != old_meta.num_active_participants:
    return new_meta.num_active_participants > old_meta.num_active_participants

  # Compare presence of relevant sync committee
  let
    new_has_relevant_sync_committee = new_meta.has_sync_committee and
      new_meta.attested_slot.sync_committee_period ==
      new_meta.signature_slot.sync_committee_period
    old_has_relevant_sync_committee = old_meta.has_sync_committee and
      old_meta.attested_slot.sync_committee_period ==
      old_meta.signature_slot.sync_committee_period
  if new_has_relevant_sync_committee != old_has_relevant_sync_committee:
    return new_has_relevant_sync_committee

  # Compare indication of any finality
  if new_meta.has_finality != old_meta.has_finality:
    return new_meta.has_finality

  # Compare sync committee finality
  if new_meta.has_finality:
    let
      new_has_sync_committee_finality =
        new_meta.finalized_slot.sync_committee_period ==
        new_meta.attested_slot.sync_committee_period
      old_has_sync_committee_finality =
        old_meta.finalized_slot.sync_committee_period ==
        old_meta.attested_slot.sync_committee_period
    if new_has_sync_committee_finality != old_has_sync_committee_finality:
      return new_has_sync_committee_finality

  # Tiebreaker 1: Sync committee participation beyond supermajority
  if new_meta.num_active_participants != old_meta.num_active_participants:
    return new_meta.num_active_participants > old_meta.num_active_participants

  # Tiebreaker 2: Prefer older data (fewer changes to best)
  if new_meta.attested_slot != old_meta.attested_slot:
    return new_meta.attested_slot < old_meta.attested_slot

  # Tiebreaker 3: Prefer updates with earlier signature slots
  new_meta.signature_slot < old_meta.signature_slot

template is_better_update*[
    A, B: SomeForkyLightClientUpdate | ForkedLightClientUpdate](
    new_update: A, old_update: B): bool =
  is_better_data(toMeta(new_update), toMeta(old_update))

# https://github.com/ethereum/consensus-specs/blob/v1.4.0-beta.5/specs/altair/light-client/p2p-interface.md#getlightclientbootstrap
func contextEpoch*(bootstrap: ForkyLightClientBootstrap): Epoch =
  bootstrap.header.beacon.slot.epoch

# https://github.com/ethereum/consensus-specs/blob/v1.4.0-beta.5/specs/altair/light-client/p2p-interface.md#lightclientupdatesbyrange
# https://github.com/ethereum/consensus-specs/blob/v1.4.0-beta.5/specs/altair/light-client/p2p-interface.md#getlightclientfinalityupdate
# https://github.com/ethereum/consensus-specs/blob/v1.6.0-alpha.3/specs/altair/light-client/p2p-interface.md#getlightclientoptimisticupdate
func contextEpoch*(update: SomeForkyLightClientUpdate): Epoch =
  update.attested_header.beacon.slot.epoch

# https://github.com/ethereum/consensus-specs/blob/v1.5.0-beta.3/specs/bellatrix/beacon-chain.md#is_merge_transition_complete
func is_merge_transition_complete*(
    state: bellatrix.BeaconState | capella.BeaconState | deneb.BeaconState |
           electra.BeaconState | fulu.BeaconState): bool =
  const defaultExecutionPayloadHeader =
    default(typeof(state.latest_execution_payload_header))
  state.latest_execution_payload_header != defaultExecutionPayloadHeader

func is_merge_transition_complete*(
    state: gloas.BeaconState | heze.BeaconState | izar.BeaconState): bool =
  not state.latest_block_hash.isZero

# https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.4/specs/heze/p2p-interface.md#modified-verify_block_body_operation_limits
func verify_block_body_operation_limits*(
    body: gloas.SomeBeaconBlockBody | heze.SomeBeaconBlockBody
): Result[void, cstring] =
  when typeof(body).kind >= ConsensusFork.Izar:
    # [Modified in Izar:EIP8558]
    const max_attestations = MAX_ATTESTATIONS_IZAR
  else:
    const max_attestations = MAX_ATTESTATIONS_ELECTRA

  if body.proposer_slashings.lenu64 > MAX_PROPOSER_SLASHINGS:
    return err("too many proposer slashings")
  if body.attester_slashings.lenu64 > MAX_ATTESTER_SLASHINGS_ELECTRA:
    return err("too many attester slashings")
  if body.attestations.lenu64 > max_attestations:
    return err("too many attestations")
  when typeof(body).kind < ConsensusFork.Izar:
    if body.voluntary_exits.lenu64 > MAX_VOLUNTARY_EXITS:
      return err("too many voluntary exits")
    if body.bls_to_execution_changes.lenu64 > MAX_BLS_TO_EXECUTION_CHANGES:
      return err("too many bls to execution changes")
    if body.payload_attestations.lenu64 > MAX_PAYLOAD_ATTESTATIONS:
      return err("too many payload attestations")
  ok()

# https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.5/specs/gloas/p2p-interface.md#new-verify_execution_requests_limits
# https://github.com/ethereum/consensus-specs/blob/02c6914d339734be9aacc6c1cb627970b27c4cd4/specs/heze/p2p-interface.md#modified-verify_execution_requests_limits
# https://github.com/ethereum/consensus-specs/blob/v1.7.5/specs/izar/beacon-chain.md#new-legacybuilderdepositrequests
# https://github.com/ethereum/consensus-specs/blob/v1.7.5/specs/izar/beacon-chain.md#new-validatordepositrequests
func verify_execution_requests_limits*(
    execution_requests: gloas.ExecutionRequests | heze.ExecutionRequests |
                        izar.ExecutionRequests
): Result[void, cstring] =
  ## Verify that each execution request count is within its limit.
  if execution_requests.withdrawals.lenu64 >
      MAX_WITHDRAWAL_REQUESTS_PER_PAYLOAD:
    return err("too many withdrawal requests")
  if execution_requests.consolidations.lenu64 >
      MAX_CONSOLIDATION_REQUESTS_PER_PAYLOAD:
    return err("too many consolidation requests")
  if execution_requests.builder_deposits.lenu64 >
      MAX_BUILDER_DEPOSIT_REQUESTS_PER_PAYLOAD:
    return err("too many builder deposit requests")
  if execution_requests.builder_exits.lenu64 >
      MAX_BUILDER_EXIT_REQUESTS_PER_PAYLOAD:
    return err("too many builder exit requests")
  when execution_requests isnot gloas.ExecutionRequests:
    # [New in Heze:EIP8483]
    if execution_requests.validator_pq_registrations.lenu64 >
        MAX_VALIDATOR_PQ_REGISTRATION_REQUESTS_PER_PAYLOAD:
      return err("too many validator PQ registration requests")
    # [New in Heze:EIP8483]
    if execution_requests.builder_pq_registrations.lenu64 >
        MAX_BUILDER_PQ_REGISTRATION_REQUESTS_PER_PAYLOAD:
      return err("too many builder PQ registration requests")
  when execution_requests is izar.ExecutionRequests:
    # [New in Izar:EIP8394]
    if execution_requests.legacy_builder_deposits.lenu64 >
        MAX_LEGACY_BUILDER_DEPOSIT_REQUESTS_PER_PAYLOAD:
      return err("too many legacy builder deposit requests")
    # [New in Izar:EIP8394]
    if execution_requests.validator_deposits.lenu64 >
        MAX_VALIDATOR_DEPOSIT_REQUESTS_PER_PAYLOAD:
      return err("too many validator deposit requests")
  ok()

func toIzarExecutionRequests*(
    requests: heze.ExecutionRequests): izar.ExecutionRequests =
  ## The requests of a Heze payload as the first Izar block carries them: its
  ## builder deposits are legacy ones from then on.
  izar.ExecutionRequests(
    deposits: requests.deposits,
    withdrawals: requests.withdrawals,
    consolidations: requests.consolidations,
    legacy_builder_deposits: requests.builder_deposits,
    builder_exits: requests.builder_exits,
    validator_pq_registrations: requests.validator_pq_registrations,
    builder_pq_registrations: requests.builder_pq_registrations)

func toHezeExecutionRequests*(
    requests: izar.ExecutionRequests): Result[heze.ExecutionRequests, cstring] =
  ## The inverse of `toIzarExecutionRequests`
  if requests.validator_deposits.len != 0 or
      requests.builder_deposits.len != 0:
    return err("Izar deposit requests in pre-fork parent payload")
  ok heze.ExecutionRequests(
    deposits: requests.deposits,
    withdrawals: requests.withdrawals,
    consolidations: requests.consolidations,
    builder_deposits: requests.legacy_builder_deposits,
    builder_exits: requests.builder_exits,
    validator_pq_registrations: requests.validator_pq_registrations,
    builder_pq_registrations: requests.builder_pq_registrations)

func verify_block_body_operation_limits*(
    body: izar.SomeBeaconBlockBody): Result[void, cstring] =
  ## The limits of the progressive lists of ``body``, which its SSZ type does
  ## not bound; `has_valid_signature_counts` bounds its signatures.
  if body.proposer_slashings.lenu64 > MAX_PROPOSER_SLASHINGS:
    return err("too many proposer slashings")
  if body.attester_slashings.lenu64 > MAX_ATTESTER_SLASHINGS_ELECTRA:
    return err("too many attester slashings")
  if body.attestations.lenu64 > MAX_ATTESTATIONS_IZAR:
    return err("too many attestations")
  # [Modified in Izar] Voluntary exits, BLS to execution changes and payload
  # attestations have no limit of their own
  ok()

# https://github.com/ethereum/consensus-specs/blob/v1.5.0-alpha.9/sync/optimistic.md#helpers
func is_execution_block*(body: SomeForkyBeaconBlockBody): bool =
  when typeof(body).kind >= ConsensusFork.Gloas:
    # Execution payload should always be enabled since Gloas.
    true
  elif typeof(body).kind >= ConsensusFork.Bellatrix:
    const defaultExecutionPayload = default(typeof(body.execution_payload))
    body.execution_payload != defaultExecutionPayload
  else:
    false

func is_execution_block*(blck: SomeForkyBeaconBlock): bool =
  blck.body.is_execution_block

# https://github.com/ethereum/consensus-specs/blob/v1.5.0-alpha.8/specs/bellatrix/beacon-chain.md#is_merge_transition_block
func is_merge_transition_block(
    state: bellatrix.BeaconState | capella.BeaconState | deneb.BeaconState |
           electra.BeaconState | fulu.BeaconState,
    body: SomeForkyBeaconBlockBody | SomeForkyBlindedBeaconBlockBody): bool =
  when body is SomeForkyBlindedBeaconBlockBody:
    const defaultExecutionPayload = default(typeof(body.execution_payload_header))
    not is_merge_transition_complete(state) and
      body.execution_payload_header != defaultExecutionPayload
  elif typeof(body).kind >= ConsensusFork.Bellatrix:
    const defaultExecutionPayload = default(typeof(body.execution_payload))
    not is_merge_transition_complete(state) and
      body.execution_payload != defaultExecutionPayload
  else:
    false

# https://github.com/ethereum/consensus-specs/blob/v1.6.0-alpha.0/specs/bellatrix/beacon-chain.md#is_execution_enabled
func is_execution_enabled*(
    state: bellatrix.BeaconState | capella.BeaconState | deneb.BeaconState |
           electra.BeaconState | fulu.BeaconState,
    body: SomeForkyBeaconBlockBody | SomeForkyBlindedBeaconBlockBody): bool =
  is_merge_transition_block(state, body) or is_merge_transition_complete(state)

# https://github.com/ethereum/consensus-specs/blob/v1.5.0-alpha.8/specs/bellatrix/beacon-chain.md#compute_timestamp_at_slot
func compute_timestamp_at_slot*(
    timeParams: TimeParams, state: ForkyBeaconState, slot: Slot): uint64 =
  # Note: This function is unsafe with respect to overflows and underflows.
  let slots_since_genesis = slot - GENESIS_SLOT
  state.genesis_time +
    slots_since_genesis * timeParams.SLOT_DURATION.seconds.uint64

template append*(
    w: var (RlpWriter | RlpBufWriter), v: bellatrix.Transaction | gloas.Transaction
) =
  w.appendRawBytes(distinctBase v)

template append*(w: var RlpWriter, withdrawal: capella.Withdrawal) =
  w.appendRecordType(EthWithdrawal(
    index: withdrawal.index,
    validatorIndex: withdrawal.validator_index,
    address: withdrawal.address,
    amount: distinctBase(withdrawal.amount)))

template append*(w: var RlpBufWriter, withdrawal: capella.Withdrawal) =
  w.append(
    EthWithdrawal(
      index: withdrawal.index,
      validatorIndex: withdrawal.validator_index,
      address: withdrawal.address,
      amount: distinctBase(withdrawal.amount),
    )
  )

func computeTransactionsTrieRoot(payload: ForkyExecutionPayload): EthHash32 =
  orderedTrieRoot(payload.transactions.asSeq)

# https://eips.ethereum.org/EIPS/eip-7685
func computeRequestsHash*(
    requests: electra.ExecutionRequests): EthHash32 =

  template individualHash(requestType, requestList): Digest =
    computeDigest:
      h.update([requestType.byte])
      for request in requestList:
        h.update SSZ.encode(request)

  let requestsHash = computeDigest:
    template mixInRequests(requestType, requestList): untyped =
      if requestList.len > 0:
        h.update(individualHash(requestType, requestList).data)

    static:
      doAssert DEPOSIT_REQUEST_TYPE < WITHDRAWAL_REQUEST_TYPE
      doAssert WITHDRAWAL_REQUEST_TYPE < CONSOLIDATION_REQUEST_TYPE
    mixInRequests(DEPOSIT_REQUEST_TYPE, requests.deposits)
    mixInRequests(WITHDRAWAL_REQUEST_TYPE, requests.withdrawals)
    mixInRequests(CONSOLIDATION_REQUEST_TYPE, requests.consolidations)

  requestsHash.to(EthHash32)

# https://eips.ethereum.org/EIPS/eip-7685
# [Modified in Gloas:EIP8282] also commits to builder deposit/exit requests
# [Modified in Heze:EIP8483] also commits to PQ registration requests
func computeRequestsHash*(
    requests: gloas.ExecutionRequests | heze.ExecutionRequests |
              izar.ExecutionRequests): EthHash32 =

  template individualHash(requestType, requestList): Digest =
    computeDigest:
      h.update([requestType.byte])
      for request in requestList:
        h.update SSZ.encode(request)

  let requestsHash = computeDigest:
    template mixInRequests(requestType, requestList): untyped =
      if requestList.len > 0:
        h.update(individualHash(requestType, requestList).data)

    static:
      doAssert DEPOSIT_REQUEST_TYPE < WITHDRAWAL_REQUEST_TYPE
      doAssert WITHDRAWAL_REQUEST_TYPE < CONSOLIDATION_REQUEST_TYPE
      doAssert CONSOLIDATION_REQUEST_TYPE < BUILDER_DEPOSIT_REQUEST_TYPE
      doAssert BUILDER_DEPOSIT_REQUEST_TYPE < BUILDER_EXIT_REQUEST_TYPE
      doAssert BUILDER_EXIT_REQUEST_TYPE <
        VALIDATOR_PQ_REGISTRATION_REQUEST_TYPE
      doAssert VALIDATOR_PQ_REGISTRATION_REQUEST_TYPE <
        BUILDER_PQ_REGISTRATION_REQUEST_TYPE
      doAssert BUILDER_PQ_REGISTRATION_REQUEST_TYPE <
        VALIDATOR_DEPOSIT_REQUEST_TYPE
      doAssert VALIDATOR_DEPOSIT_REQUEST_TYPE <
        BUILDER_DEPOSIT_REQUEST_TYPE_IZAR
    mixInRequests(DEPOSIT_REQUEST_TYPE, requests.deposits)
    mixInRequests(WITHDRAWAL_REQUEST_TYPE, requests.withdrawals)
    mixInRequests(CONSOLIDATION_REQUEST_TYPE, requests.consolidations)
    when requests is izar.ExecutionRequests:
      mixInRequests(
        LEGACY_BUILDER_DEPOSIT_REQUEST_TYPE, requests.legacy_builder_deposits)
    else:
      mixInRequests(BUILDER_DEPOSIT_REQUEST_TYPE, requests.builder_deposits)
    mixInRequests(BUILDER_EXIT_REQUEST_TYPE, requests.builder_exits)
    when requests isnot gloas.ExecutionRequests:
      mixInRequests(
        VALIDATOR_PQ_REGISTRATION_REQUEST_TYPE,
        requests.validator_pq_registrations)
      mixInRequests(
        BUILDER_PQ_REGISTRATION_REQUEST_TYPE,
        requests.builder_pq_registrations)
    when requests is izar.ExecutionRequests:
      mixInRequests(
        VALIDATOR_DEPOSIT_REQUEST_TYPE, requests.validator_deposits)
      mixInRequests(
        BUILDER_DEPOSIT_REQUEST_TYPE_IZAR, requests.builder_deposits)

  requestsHash.to(EthHash32)

func toExecutionBlockHeader(
    payload: ForkyExecutionPayload,
    parentRoot: Opt[Eth2Digest],
    requestsHash = Opt.none(EthHash32)): EthHeader =
  static:  # `GasInt` is signed. We only use it for hashing.
    doAssert sizeof(GasInt) == sizeof(payload.gas_limit)
    doAssert sizeof(GasInt) == sizeof(payload.gas_used)

  let
    txRoot = payload.computeTransactionsTrieRoot()
    withdrawalsRoot =
      when typeof(payload).hasField("withdrawals"):
        Opt.some orderedTrieRoot(payload.withdrawals.asSeq)
      else:
        Opt.none(EthHash32)
    blobGasUsed =
      when typeof(payload).hasField("blob_gas_used"):
        Opt.some payload.blob_gas_used
      else:
        Opt.none(uint64)
    excessBlobGas =
      when typeof(payload).hasField("excess_blob_gas"):
        Opt.some payload.excess_blob_gas
      else:
        Opt.none(uint64)
    parentBeaconBlockRoot =
      if parentRoot.isSome():
        Opt.some(parentRoot.get().to(EthHash32))
      else:
        Opt.none(EthHash32)
    blockAccessListHash =
      when typeof(payload).hasField("block_access_list"):
        Opt.some keccak256(payload.block_access_list.asSeq)
      else:
        Opt.none(EthHash32)
    slotNumber =
      when typeof(payload).hasField("slot_number"):
        Opt.some payload.slot_number.uint64
      else:
        Opt.none(uint64)

  EthHeader(
    parentHash            : payload.parent_hash.to(Hash32),
    ommersHash            : EMPTY_UNCLE_HASH,
    coinbase              : EthAddress payload.fee_recipient.data,
    stateRoot             : payload.state_root.to(Root),
    transactionsRoot      : txRoot,
    receiptsRoot          : payload.receipts_root.to(Root),
    logsBloom             : Bloom payload.logs_bloom.data.to(Bloom),
    difficulty            : default(DifficultyInt),
    number                : payload.block_number,
    gasLimit              : payload.gas_limit,
    gasUsed               : payload.gas_used,
    timestamp             : EthTime(payload.timestamp),
    extraData             : toExtraData(payload.extra_data.asSeq),
    mixHash               : Bytes32 payload.prev_randao.data, # EIP-4399 `mixHash` -> `prevRandao`
    nonce                 : default(Bytes8),
    baseFeePerGas         : Opt.some payload.base_fee_per_gas,
    withdrawalsRoot       : withdrawalsRoot,
    blobGasUsed           : blobGasUsed,           # EIP-4844
    excessBlobGas         : excessBlobGas,         # EIP-4844
    parentBeaconBlockRoot : parentBeaconBlockRoot, # EIP-4788
    requestsHash          : requestsHash,          # EIP-7685
    blockAccessListHash   : blockAccessListHash,   # EIP-7928
    slotNumber            : slotNumber)            # EIP-7843

func compute_execution_block_hash*(
    consensusFork: static ConsensusFork,
    payload: ForkyExecutionPayload,
    parentRoot: Eth2Digest,
    requestsHash = Opt.none(EthHash32),
): Eth2Digest =
  let header =
    when consensusFork >= ConsensusFork.Electra:
      payload.toExecutionBlockHeader(Opt.some parentRoot, requestsHash)
    elif consensusFork >= ConsensusFork.Deneb:
      payload.toExecutionBlockHeader(Opt.some parentRoot)
    else:
      payload.toExecutionBlockHeader(Opt.none(Eth2Digest))

  header.computeBlockHash().to(Eth2Digest)

func compute_execution_block_hash*(
    body: ForkyBeaconBlockBody, parentRoot: Eth2Digest
): Eth2Digest =
  const consensusFork = typeof(body).kind
  when consensusFork >= ConsensusFork.Electra:
    compute_execution_block_hash(
      consensusFork,
      body.execution_payload,
      parentRoot,
      Opt.some body.execution_requests.computeRequestsHash(),
    )
  else:
    compute_execution_block_hash(
      consensusFork, body.execution_payload, parentRoot
    )

func compute_execution_block_hash*(blck: ForkyBeaconBlock): Eth2Digest =
  blck.body.compute_execution_block_hash(blck.parent_root)

func compute_execution_block_hash*(
    envelope: gloas.ExecutionPayloadEnvelope | heze.ExecutionPayloadEnvelope |
              izar.PqExecutionPayloadEnvelope): Eth2Digest =
  const consensusFork = typeof(envelope).kind
  compute_execution_block_hash(
    consensusFork,
    envelope.payload,
    envelope.parent_beacon_block_root,
    Opt.some envelope.execution_requests.computeRequestsHash(),
  )

func attestation_deadline*(
    s: Slot, timeParams: TimeParams,
    consensusFork: ConsensusFork): BeaconTime =
  if consensusFork >= ConsensusFork.Gloas:
    attestation_deadline_gloas(s, timeParams)
  else:
    attestation_deadline_legacy(s, timeParams)

func aggregate_deadline*(
    s: Slot, timeParams: TimeParams,
    consensusFork: ConsensusFork): BeaconTime =
  # PQ has no aggregates
  if consensusFork >= ConsensusFork.Gloas:
    aggregate_deadline_gloas(s, timeParams)
  else:
    aggregate_deadline_legacy(s, timeParams)

func sync_committee_message_deadline*(
    s: Slot, timeParams: TimeParams,
    consensusFork: ConsensusFork): BeaconTime =
  if consensusFork >= ConsensusFork.Gloas:
    sync_committee_message_deadline_gloas(s, timeParams)
  else:
    sync_committee_message_deadline_legacy(s, timeParams)

func sync_contribution_deadline*(
    s: Slot, timeParams: TimeParams,
    consensusFork: ConsensusFork): BeaconTime =
  if consensusFork >= ConsensusFork.Gloas:
    sync_contribution_deadline_gloas(s, timeParams)
  else:
    sync_contribution_deadline_legacy(s, timeParams)

# https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.5/specs/altair/light-client/p2p-interface.md#light_client_finality_update
func light_client_finality_update_time*(
    s: Slot, timeParams: TimeParams,
    consensusFork: ConsensusFork): BeaconTime =
  sync_committee_message_deadline(s, timeParams, consensusFork)

# https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.5/specs/altair/light-client/p2p-interface.md#light_client_optimistic_update
func light_client_optimistic_update_time*(
    s: Slot, timeParams: TimeParams,
    consensusFork: ConsensusFork): BeaconTime =
  sync_committee_message_deadline(s, timeParams, consensusFork)

func hexNoPad(v: uint16): string =
  ## Lowercase hex with no leading zeros ("0" for zero).
  const digits = "0123456789abcdef"
  if v == 0:
    return "0"
  var
    res: string
    x = v
  while x > 0:
    res.insert($digits[int(x and 0xF)], 0)
    x = x shr 4
  res

func compressIpv6(address: array[16, byte]): string =
  ## RFC 5952 canonical form, same output as Python's
  ## `ipaddress.IPv6Address(...).compressed`.
  var hextets: array[8, uint16]
  for i in 0 .. 7:
    hextets[i] = (uint16(address[2*i]) shl 8) or uint16(address[2*i + 1])

  # Find the longest run of zero hextets; the first one wins on a tie.
  var
    bestStart = -1
    bestLen = 0
    curStart = -1
    curLen = 0
  for i in 0 .. 7:
    if hextets[i] == 0:
      if curStart < 0:
        curStart = i
        curLen = 0
      inc curLen
      if curLen > bestLen:
        bestStart = curStart
        bestLen = curLen
    else:
      curStart = -1
      curLen = 0

  # A single zero hextet is never replaced by "::".
  if bestLen < 2:
    bestStart = -1

  var
    res: string
    i = 0
  while i < 8:
    if i == bestStart:
      res.add("::")
      i += bestLen
      continue
    if res.len > 0 and not res.endsWith(':'):
      res.add(':')
    res.add(hexNoPad(hextets[i]))
    inc i
  res

# https://github.com/ethereum/builder-specs/blob/61aeca42d9ba8eb467ae230d191ebc1c3f38107d/specs/gloas/validator.md#default-auth-data
func get_default_auth_data*(
    url: string): Result[BuilderRequestAuthData, cstring] =
  let
    host =
      try:
        parseUri(url).hostname.toLowerAscii()
      except UriParseError:
        return err("invalid url")
    isAscii = host.allIt(ord(it) < 128)

  if not (len(host) > 0 and isAscii):
    return err("invalid hostname")

  let compressedHost =
    if ":" in host:
      let
        ipAddressV6 =
          try:
            parseIpAddress(host).address_v6
          except ValueError:
            return err("invalid ipv6 address")
        compressed = compressIpv6(ipAddressV6)
      "[" & compressed & "]"
    else:
      host
  ok(BuilderRequestAuthData.init(toBytes(compressedHost)))
