# beacon_chain
# Copyright (c) 2020-2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}
{.used.}

import
  ../beacon_chain/spec/[forks, presets, signatures, state_transition],
  ../beacon_chain/consensus_object_pools/[
    block_quarantine, blockchain_dag, validator_change_pool],
  ./[testutil, testblockutil, testdbutil]

func makeSignedBeaconBlockHeader(
    fork: Fork, genesis_validators_root: Eth2Digest, slot: Slot,
    proposer_index: uint64, parent_root: Eth2Digest): SignedBeaconBlockHeader =
  let tmp = BeaconBlockHeader(
    slot: slot, proposer_index: proposer_index, parent_root: parent_root)

  SignedBeaconBlockHeader(
    message: tmp,
    signature: get_block_signature(
      fork, genesis_validators_root, slot, hash_tree_root(tmp),
      MockPrivKeys[proposer_index]).toValidatorSig())

func makeSignedVoluntaryExit(
    fork: Fork, genesis_validators_root: Eth2Digest, epoch: Epoch,
    validator_index: uint64): SignedVoluntaryExit =
  let tmp = VoluntaryExit(epoch: epoch, validator_index: validator_index)

  SignedVoluntaryExit(
    message: tmp,
    signature: get_voluntary_exit_signature(
      fork, genesis_validators_root, tmp,
      MockPrivKeys[validator_index]).toValidatorSig)

from std/sequtils import allIt

suite "Validator change pool testing suite":
  setup:
    let
      cfg = block:
        var tmp = defaultRuntimeConfig
        tmp.ALTAIR_FORK_EPOCH = Epoch(tmp.SHARD_COMMITTEE_PERIOD)
        tmp.BELLATRIX_FORK_EPOCH = Epoch(tmp.SHARD_COMMITTEE_PERIOD) + 1
        tmp.CAPELLA_FORK_EPOCH = Epoch(tmp.SHARD_COMMITTEE_PERIOD) + 2
        tmp.DENEB_FORK_EPOCH = Epoch(tmp.SHARD_COMMITTEE_PERIOD) + 3
        tmp.ELECTRA_FORK_EPOCH = Epoch(tmp.SHARD_COMMITTEE_PERIOD) + 4
        tmp.FULU_FORK_EPOCH = Epoch(tmp.SHARD_COMMITTEE_PERIOD) + 5
        tmp

      validatorMonitor = newClone(ValidatorMonitor.init(cfg))
      dag = ChainDAGRef.init(
        cfg, cfg.makeTestDB(SLOTS_PER_EPOCH * 3), validatorMonitor, {})
      fork {.used.} = dag.forkAtEpoch(Epoch(0))
      genesis_validators_root = dag.genesis_validators_root
      pool = newClone(ValidatorChangePool.init(dag))

  test "addValidatorChangeMessage/getProposerSlashingMessage":
    for i in 0'u64 .. MAX_PROPOSER_SLASHINGS + 5:
      for j in 0'u64 .. i:
        let
          msg = ProposerSlashing(
            signed_header_1:
              makeSignedBeaconBlockHeader(
                fork, genesis_validators_root, Slot(1), j, makeFakeHash(0)),
            signed_header_2:
              makeSignedBeaconBlockHeader(
                fork, genesis_validators_root, Slot(1), j, makeFakeHash(1)))

        if i == 0:
          check not pool[].isSeen(msg)

        pool[].addMessage(msg)
        check: pool[].isSeen(msg)
      withState(dag.headState):
        when consensusFork >= ConsensusFork.Electra and
            consensusFork != ConsensusFork.Izar:
          check:
            pool[].getBeaconBlockValidatorChanges(
                cfg, forkyState.data).proposer_slashings.lenu64 ==
              min(i + 1, MAX_PROPOSER_SLASHINGS)

  test "addValidatorChangeMessage/getAttesterSlashingMessage (Electra)":
    var
      cache: StateCache
      info: ForkedEpochInfo
    process_slots(
      dag.cfg, dag.headState,
      Epoch(dag.cfg.SHARD_COMMITTEE_PERIOD).start_slot + 1 + SLOTS_PER_EPOCH * 5,
      cache, info, {}).expect("ok")

    for i in 0'u64 .. MAX_ATTESTER_SLASHINGS_ELECTRA + 5:
      for j in 0'u64 .. i:
        let msg = dag.headState.makeAttesterSlashing(
          [j], Slot(1), makeFakeHash(0), makeFakeHash(1))

        if i == 0:
          check not pool[].isSeen(msg)

        pool[].addMessage(msg)
        check: pool[].isSeen(msg)
      withState(dag.headState):
        when consensusFork >= ConsensusFork.Electra and
            consensusFork != ConsensusFork.Izar:
          check:
            pool[].getBeaconBlockValidatorChanges(
                cfg, forkyState.data).attester_slashings.lenu64 ==
              min(i + 1, MAX_ATTESTER_SLASHINGS_ELECTRA)

  test "No attester slashings from ATTESTER_SLASHINGS_DISABLED_EPOCH":
    var
      cache: StateCache
      info: ForkedEpochInfo
    process_slots(
      dag.cfg, dag.headState, dag.cfg.FULU_FORK_EPOCH.start_slot + 1,
      cache, info, {}).expect("ok")
    let msg = dag.headState.makeAttesterSlashing(
      [0'u64], Slot(1), makeFakeHash(0), makeFakeHash(1))

    withState(dag.headState):
      when consensusFork == ConsensusFork.Fulu:
        let epoch = get_current_epoch(forkyState.data)
        for (disabledEpoch, expected) in [(epoch, 0), (epoch + 1, 1)]:
          var disabledCfg = cfg
          disabledCfg.ATTESTER_SLASHINGS_DISABLED_EPOCH = disabledEpoch
          pool[].addMessage(msg)
          check pool[].getBeaconBlockValidatorChanges(
            disabledCfg, forkyState.data).attester_slashings.len == expected
      else:
        raiseAssert "Unexpected fork: " & $consensusFork

  test "addValidatorChangeMessage/getVoluntaryExitMessage":
    # Need to advance state or it will not accept voluntary exits
    var
      cache: StateCache
      info: ForkedEpochInfo
    process_slots(
      dag.cfg, dag.headState,
      Epoch(dag.cfg.SHARD_COMMITTEE_PERIOD).start_slot + 1, cache, info,
      {}).expect("ok")
    let fork = dag.forkAtEpoch(dag.headState.get_current_epoch())

    for i in 0'u64 .. MAX_VOLUNTARY_EXITS + 5:
      for j in 0'u64 .. i:
        let msg = makeSignedVoluntaryExit(
          fork, genesis_validators_root, dag.headState.get_current_epoch(), j)
        if i == 0:
          check not pool[].isSeen(msg)

        pool[].addMessage(msg)
        check: pool[].isSeen(msg)

      withState(dag.headState):
        when consensusFork >= ConsensusFork.Electra and
            consensusFork != ConsensusFork.Izar:
          check:
            pool[].getBeaconBlockValidatorChanges(
                cfg, forkyState.data).voluntary_exits.lenu64 ==
              min(i + 1, MAX_VOLUNTARY_EXITS)

  test "addValidatorChangeMessage/getBlsToExecutionChange":
    # Need to advance state or it will not accept execution changes
    var
      cache: StateCache
      info: ForkedEpochInfo
    process_slots(
      dag.cfg, dag.headState,
      Epoch(dag.cfg.SHARD_COMMITTEE_PERIOD).start_slot + 1 + SLOTS_PER_EPOCH * 2,
      cache, info, {}).expect("ok")

    for i in 0'u64 .. MAX_BLS_TO_EXECUTION_CHANGES + 5:
      var priorityMessages: seq[SignedBLSToExecutionChange]
      for j in 0'u64 .. i:
        var msg = SignedBLSToExecutionChange(
          message: BLSToExecutionChange(
            validator_index: j,
            from_bls_pubkey: MockPubKeys[j]))
        msg.signature = toValidatorSig(get_bls_to_execution_change_signature(
          dag.cfg.GENESIS_FORK_VERSION, dag.genesis_validators_root, msg.message,
          MockPrivKeys[msg.message.validator_index]))
        if i == 0:
          check not pool[].isSeen(msg)

        let isPriorityMessage = i mod 2 == 0
        pool[].addMessage(msg, localPriorityMessage = isPriorityMessage)
        if isPriorityMessage:
          priorityMessages.add msg
        check: pool[].isSeen(msg)

      withState(dag.headState):
        when consensusFork >= ConsensusFork.Electra and
            consensusFork != ConsensusFork.Izar:
          let blsToExecutionChanges = pool[].getBeaconBlockValidatorChanges(
            cfg, forkyState.data).bls_to_execution_changes
          check:
            blsToExecutionChanges.lenu64 == min(i + 1, MAX_BLS_TO_EXECUTION_CHANGES)

            # Ensure priority of API to gossip messages is observed
            allIt(priorityMessages, pool[].isSeen(it))

  test "addValidatorChangeMessage/getBlsToExecutionChange - dropped message stays seen":
    # The gossip pool keeps at most `BLS_TO_EXECUTION_CHANGES_BOUND` messages.
    # Adding one more drops the oldest, whose validator must stay seen.
    const count = 16384'u64 + 1
    for i in 0'u64 ..< count:
      pool[].addMessage(
        SignedBLSToExecutionChange(
          message: BLSToExecutionChange(validator_index: i)),
        localPriorityMessage = false)
    check:
      pool[].bls_to_execution_changes_gossip.lenu64 == count - 1
      pool[].isSeen(SignedBLSToExecutionChange(
        message: BLSToExecutionChange(validator_index: 0)))

  test "pre-pre-fork voluntary exit":
    var
      cache: StateCache
      info: ForkedEpochInfo
    process_slots(
      dag.cfg, dag.headState,
      Epoch(dag.cfg.SHARD_COMMITTEE_PERIOD).start_slot + 1, cache, info,
      {}).expect("ok")

    let msg = makeSignedVoluntaryExit(
      fork, genesis_validators_root, dag.headState.get_current_epoch(), 0)

    pool[].addMessage(msg)
    check: pool[].isSeen(msg)

    process_slots(
      dag.cfg, dag.headState,
      (Epoch(dag.cfg.SHARD_COMMITTEE_PERIOD) + 1).start_slot + 1, cache, info,
      {}).expect("ok")

    withState(dag.headState):
      when consensusFork >= ConsensusFork.Electra and
          consensusFork != ConsensusFork.Izar:
        check:
          # Message signed with a (fork-2) domain can no longer be added as that
          # fork is not present in the BeaconState and thus fails transition
          pool[].getBeaconBlockValidatorChanges(
            cfg, forkyState.data).voluntary_exits.len == 0
