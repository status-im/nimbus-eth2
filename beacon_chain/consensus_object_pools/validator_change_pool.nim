# beacon_chain
# Copyright (c) 2020-2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

import
  # Standard libraries
  std/[deques, sets],
  # Internal
  ../spec/datatypes/base,
  ../spec/helpers,
  ./[attestation_pool, blockchain_dag]

from ../spec/beaconstate import check_bls_to_execution_change
from ../spec/state_transition_block import
  check_attester_slashing, check_proposer_slashing, check_voluntary_exit

export base, deques, blockchain_dag

const
  ATTESTER_SLASHINGS_BOUND = MAX_ATTESTER_SLASHINGS * 4
  PROPOSER_SLASHINGS_BOUND = MAX_PROPOSER_SLASHINGS * 4
  VOLUNTARY_EXITS_BOUND = MAX_VOLUNTARY_EXITS * 4

  # For Capella launch; scale back later
  BLS_TO_EXECUTION_CHANGES_BOUND = 16384'u64

type
  OnVoluntaryExitCallback =
    proc(data: SignedVoluntaryExit) {.gcsafe, raises: [].}
  OnBLSToExecutionChangeCallback =
    proc(data: SignedBLSToExecutionChange) {.gcsafe, raises: [].}
  OnProposerSlashingCallback =
    proc(data: ProposerSlashing) {.gcsafe, raises: [].}
  OnAttesterSlashingCallback =
    proc(data: gloas.AttesterSlashing) {.gcsafe, raises: [].}

  ValidatorChangePool* = object
    ## The validator change pool tracks attester slashings, proposer slashings,
    ## voluntary exits, and BLS to execution changes that could be added to a
    ## proposed block.

    attester_slashings*: Deque[gloas.AttesterSlashing]  ## \
    ## Not a function of chain DAG branch; just used as a FIFO queue for blocks

    proposer_slashings*: Deque[ProposerSlashing]  ## \
    ## Not a function of chain DAG branch; just used as a FIFO queue for blocks

    pq_attester_slashings*: Deque[pq.AttesterSlashing]  ## \
    ## The attester slashings of the PQ fork, whose attestations carry a proof
    ## in place of a signature: they are of no use to a block of another fork,
    ## as those of other forks are of none to a PQ block.

    pq_proposer_slashings*: Deque[PqProposerSlashing]  ## \
    ## The proposer slashings of the PQ fork, whose headers are signed with
    ## leanXMSS.

    voluntary_exits*: Deque[SignedVoluntaryExit]  ## \
    ## Not a function of chain DAG branch; just used as a FIFO queue for blocks

    bls_to_execution_changes_gossip*: Deque[SignedBLSToExecutionChange]  ## \
    ## Not a function of chain DAG branch; just used as a FIFO queue for blocks

    bls_to_execution_changes_api*: Deque[SignedBLSToExecutionChange]  ## \
    ## Not a function of chain DAG branch; just used as a FIFO queue for blocks

    prior_seen_attester_slashed_indices: HashSet[uint64] ## \
    ## Records attester-slashed indices seen. Share these across attester
    ## slashing types.

    prior_seen_proposer_slashed_indices: HashSet[uint64] ## \
    ## Records proposer-slashed indices seen.

    prior_seen_voluntary_exit_indices: HashSet[uint64] ##\
    ## Records voluntary exit indices seen.

    prior_seen_bls_to_execution_change_indices: HashSet[uint64] ##\
    ## Records BLS to execution change indices seen.

    dag*: ChainDAGRef
    attestationPool: ref AttestationPool
    onVoluntaryExitReceived*: OnVoluntaryExitCallback
    onBLSToExecutionChangeReceived*: OnBLSToExecutionChangeCallback
    onProposerSlashingReceived*: OnProposerSlashingCallback
    onAttesterSlashingReceived*: OnAttesterSlashingCallback

func init*(T: type ValidatorChangePool, dag: ChainDAGRef,
           attestationPool: ref AttestationPool = nil,
           onVoluntaryExit: OnVoluntaryExitCallback = nil,
           onBLSToExecutionChange: OnBLSToExecutionChangeCallback = nil,
           onProposerSlashing: OnProposerSlashingCallback = nil,
           onAttesterSlashing: OnAttesterSlashingCallback = nil):
           T =
  ## Initialize an ValidatorChangePool from the dag `headState`
  T(
    # Allow filtering some validator change messages during block production
    attester_slashings: initDeque[gloas.AttesterSlashing](
      initialSize = ATTESTER_SLASHINGS_BOUND.int),
    proposer_slashings:
      initDeque[ProposerSlashing](initialSize = PROPOSER_SLASHINGS_BOUND.int),
    pq_attester_slashings: initDeque[pq.AttesterSlashing](
      initialSize = ATTESTER_SLASHINGS_BOUND.int),
    pq_proposer_slashings: initDeque[PqProposerSlashing](
      initialSize = PROPOSER_SLASHINGS_BOUND.int),
    voluntary_exits:
      initDeque[SignedVoluntaryExit](initialSize = VOLUNTARY_EXITS_BOUND.int),
    bls_to_execution_changes_gossip:
      # TODO scale-back to BLS_TO_EXECUTION_CHANGES_BOUND post-capella, but
      # given large bound, allow to grow dynamically rather than statically
      # allocate all at once
      initDeque[SignedBLSToExecutionChange](initialSize = 1024),
    bls_to_execution_changes_api:
      # TODO scale-back to BLS_TO_EXECUTION_CHANGES_BOUND post-capella, but
      # given large bound, allow to grow dynamically rather than statically
      # allocate all at once
      initDeque[SignedBLSToExecutionChange](initialSize = 1024),
    dag: dag,
    attestationPool: attestationPool,
    onVoluntaryExitReceived: onVoluntaryExit,
    onBLSToExecutionChangeReceived: onBLSToExecutionChange,
    onProposerSlashingReceived: onProposerSlashing,
    onAttesterSlashingReceived: onAttesterSlashing)

func addValidatorChangeMessage(
    subpool: var auto, validatorChangeMessage: auto, bound: static[uint64]) =
  # Prefer newer to older validator change messages. A dropped message stays
  # seen, so gossip still ignores later messages for its validators.
  while subpool.lenu64 >= bound:
    discard subpool.popFirst()

  subpool.addLast(validatorChangeMessage)
  doAssert subpool.lenu64 <= bound

iterator getValidatorIndices*(
    proposer_slashing: ProposerSlashing | PqProposerSlashing): uint64 =
  yield proposer_slashing.signed_header_1.message.proposer_index

iterator getValidatorIndices(voluntary_exit: SignedVoluntaryExit): uint64 =
  yield voluntary_exit.message.validator_index

iterator getValidatorIndices(
    bls_to_execution_change: SignedBLSToExecutionChange): uint64 =
  yield bls_to_execution_change.message.validator_index

func isSeen*(
    pool: ValidatorChangePool,
    msg: electra.AttesterSlashing | gloas.AttesterSlashing |
         pq.AttesterSlashing): bool =
  for idx in getValidatorIndices(msg):
    # One index is enough!
    if idx notin pool.prior_seen_attester_slashed_indices:
      return false
  true

func isSeen*(
    pool: ValidatorChangePool,
    msg: ProposerSlashing | PqProposerSlashing): bool =
  msg.signed_header_1.message.proposer_index in
    pool.prior_seen_proposer_slashed_indices

func isSeen*(pool: ValidatorChangePool, msg: SignedVoluntaryExit): bool =
  msg.message.validator_index in pool.prior_seen_voluntary_exit_indices

func isSeen*(pool: ValidatorChangePool, msg: SignedBLSToExecutionChange): bool =
  msg.message.validator_index in
    pool.prior_seen_bls_to_execution_change_indices

func addMessage*(
    pool: var ValidatorChangePool,
    msg: electra.AttesterSlashing | gloas.AttesterSlashing |
         pq.AttesterSlashing) =
  for idx in getValidatorIndices(msg):
    pool.prior_seen_attester_slashed_indices.incl idx
    if not pool.attestationPool.isNil:
      let i = ValidatorIndex.init(idx).valueOr:
        continue
      pool.attestationPool.forkChoice.process_equivocation(i)

  when msg is pq.AttesterSlashing:
    pool.pq_attester_slashings.addValidatorChangeMessage(
      msg, ATTESTER_SLASHINGS_BOUND)
  elif msg is gloas.AttesterSlashing:
    pool.attester_slashings.addValidatorChangeMessage(
      msg, ATTESTER_SLASHINGS_BOUND)
  else:
    pool.attester_slashings.addValidatorChangeMessage(
      upgrade_attester_slashing_to_gloas(msg), ATTESTER_SLASHINGS_BOUND)

func addMessage*(
    pool: var ValidatorChangePool, msg: ProposerSlashing | PqProposerSlashing) =
  pool.prior_seen_proposer_slashed_indices.incl(
    msg.signed_header_1.message.proposer_index)
  when msg is PqProposerSlashing:
    pool.pq_proposer_slashings.addValidatorChangeMessage(
      msg, PROPOSER_SLASHINGS_BOUND)
  else:
    pool.proposer_slashings.addValidatorChangeMessage(
      msg, PROPOSER_SLASHINGS_BOUND)

func addMessage*(pool: var ValidatorChangePool, msg: SignedVoluntaryExit) =
  pool.prior_seen_voluntary_exit_indices.incl(
    msg.message.validator_index)
  pool.voluntary_exits.addValidatorChangeMessage(
    msg, VOLUNTARY_EXITS_BOUND)

func addMessage*(
    pool: var ValidatorChangePool, msg: SignedBLSToExecutionChange,
    localPriorityMessage: bool) =
  pool.prior_seen_bls_to_execution_change_indices.incl(
    msg.message.validator_index)
  template addMessageAux(subpool) =
    addValidatorChangeMessage(subpool, msg, BLS_TO_EXECUTION_CHANGES_BOUND)
  if localPriorityMessage:
    addMessageAux(pool.bls_to_execution_changes_api)
  else:
    addMessageAux(pool.bls_to_execution_changes_gossip)

proc validateValidatorChangeMessage(
    _: RuntimeConfig, state: ForkyBeaconState,
    msg: ProposerSlashing | PqProposerSlashing): bool =
  check_proposer_slashing(state, msg, {}).isOk
proc validateValidatorChangeMessage(
    _: RuntimeConfig, state: ForkyBeaconState,
    msg: electra.AttesterSlashing | gloas.AttesterSlashing |
         pq.AttesterSlashing): bool =
  check_attester_slashing(state, msg, {}).isOk
proc validateValidatorChangeMessage(
    cfg: RuntimeConfig, state: ForkyBeaconState,
    msg: SignedVoluntaryExit): bool =
  check_voluntary_exit(cfg, state, msg, {}).isOk
proc validateValidatorChangeMessage(
    cfg: RuntimeConfig, state: ForkyBeaconState,
    msg: SignedBLSToExecutionChange): bool =
  check_bls_to_execution_change(cfg.GENESIS_FORK_VERSION, state, msg, {}).isOk

proc getValidatorChangeMessagesForBlock(
    subpool: var Deque, cfg: RuntimeConfig, state: ForkyBeaconState,
    seen: var HashSet, output: var seq, cap: uint64) =
  # Approach taken here is to simply collect messages, effectively, a circular
  # buffer and only re-validate that they haven't already found themselves out
  # of the network eventually via some exit message at block construction time
  # at which point we use exit_epoch. It doesn't matter which of these message
  # types has triggered that exit, as the validation on incoming messages will
  # find it to either be IGNORE (if it's the same type of exit message) or, if
  # it's a different type, REJECT. Neither is worth packaging into BeaconBlock
  # messages we broadcast.
  #
  # Beyond that, it may happen that messages were signed in an epoch pre-dating
  # the current state by two or more forks - such messages can no longer be
  # validated in the context of the given state and are therefore dropped.
  #
  # This overall approach handles a scenario wherein we receive an exit message
  # over gossip and put it in the pool; receive a block X, with that message in
  # it, and select it as head; then orphan block X and build instead on X-1. If
  # this occurs, only validating after the fact ensures that we still broadcast
  # out those exit messages that were in orphaned block X by not having eagerly
  # removed them, if we have the chance.
  while subpool.len > 0 and output.lenu64 < cap:
    # Prefer recent messages
    let validator_change_message = subpool.popLast()
    # Re-check that message is still valid in the state that we're proposing
    if not validateValidatorChangeMessage(cfg, state, validator_change_message):
      continue

    # Filter messages that don't affect any new validators
    var skip = true
    for slashed_index in getValidatorIndices(validator_change_message):
      if not seen.containsOrIncl(slashed_index):
        skip = false
    if skip:
      continue

    output.add validator_change_message

proc getBeaconBlockValidatorChanges*(
    pool: var ValidatorChangePool, cfg: RuntimeConfig,
    state: electra.BeaconState | fulu.BeaconState | gloas.BeaconState |
           heze.BeaconState | izar.BeaconState):
    BeaconBlockValidatorChanges =
  var res: BeaconBlockValidatorChanges

  # Exits (with priority on slashings)
  block:
    var indices: HashSet[uint64]
    # https://github.com/ethereum/consensus-specs/blob/v1.7.1/specs/gloas/validator.md#attester-slashings
    # https://github.com/ethereum/consensus-specs/blob/v1.7.1/specs/izar/validator.md#attester-slashings
    when typeof(state).kind notin ConsensusFork.Gloas .. ConsensusFork.Heze:
      getValidatorChangeMessagesForBlock(
        pool.attester_slashings, cfg, state, indices,
        res.attester_slashings, MAX_ATTESTER_SLASHINGS_ELECTRA)
    getValidatorChangeMessagesForBlock(
      pool.proposer_slashings, cfg, state, indices,
      res.proposer_slashings, MAX_PROPOSER_SLASHINGS)
    getValidatorChangeMessagesForBlock(
      pool.voluntary_exits, cfg, state, indices,
      res.voluntary_exits, MAX_VOLUNTARY_EXITS)

  # Credential changes (can be combined with exit)
  when typeof(state).kind >= ConsensusFork.Capella:
    block:
      var indices: HashSet[uint64]
      # Prioritize those from API
      getValidatorChangeMessagesForBlock(
        pool.bls_to_execution_changes_api, cfg, state, indices,
        res.bls_to_execution_changes, MAX_BLS_TO_EXECUTION_CHANGES)
      getValidatorChangeMessagesForBlock(
        pool.bls_to_execution_changes_gossip, cfg, state, indices,
        res.bls_to_execution_changes, MAX_BLS_TO_EXECUTION_CHANGES)

  res

# https://github.com/ethereum/consensus-specs/blob/9954c20cef5b2e7978788f819f6b6e1db1d53a33/specs/_features/pq/validator.md#attester-slashings
proc getPqBeaconBlockValidatorChanges*(
    pool: var ValidatorChangePool, cfg: RuntimeConfig,
    state: pq.BeaconState): PqBeaconBlockValidatorChanges =
  ## The slashings for a block on `state`. Voluntary exits and credential
  ## changes are requests of the execution layer in PQ and are not in a block.
  ## The attester slashings come first, with at most
  ## `MAX_ATTESTER_SLASHING_SIGNATURES_PER_BLOCK` signatures in all: those
  ## that do not fit are left for a later block.
  var
    res: PqBeaconBlockValidatorChanges
    indices: HashSet[uint64]
  getValidatorChangeMessagesForBlock(
    pool.pq_attester_slashings, cfg, state, indices,
    res.attester_slashings, MAX_ATTESTER_SLASHINGS_PQ)
  var
    attester_slashings: seq[pq.AttesterSlashing]
    signature_count = 0'u64
  for attester_slashing in res.attester_slashings:
    let count = attester_slashing.attestation_1.attesting_indices.lenu64 +
      attester_slashing.attestation_2.attesting_indices.lenu64
    if signature_count + count <= MAX_ATTESTER_SLASHING_SIGNATURES_PER_BLOCK:
      signature_count += count
      attester_slashings.add attester_slashing
  res.attester_slashings = attester_slashings
  getValidatorChangeMessagesForBlock(
    pool.pq_proposer_slashings, cfg, state, indices,
    res.proposer_slashings, MAX_PROPOSER_SLASHINGS)
  res
