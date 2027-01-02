# beacon_chain
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}
{.used.}

import
  std/sequtils,
  chronos/unittest2/asynctests,
  chronos/apps/http/httpclient,
  ../beacon_chain/[beacon_chain_db, beacon_node],
  ../beacon_chain/spec/datatypes/deneb,
  ../beacon_chain/rpc/rest_utils,
  ./teststateutil

from std/uri import parseUri
from ../beacon_chain/rpc/rest_beacon_api import
  getStatus, installBeaconApiHandlers

func makeBlobs(tags: openArray[byte]): seq[deneb.Blob] =
  # A `Blob` is 128 KiB: fill the blobs in place on the heap and compare them
  # as seqs, because `Blob` temporaries on the stack exceed the stack usage
  # limit of the CI build
  var res = newSeq[deneb.Blob](tags.len)
  for i, tag in tags:
    res[i][0] = tag
  res

func makeHash(tag: byte): VersionedHash =
  var res: VersionedHash
  res.data[0] = 0x01
  res.data[1] = tag
  res

suite "REST API utilities":
  setup:
    # Block with blobs A, B, A: the commitment of A appears at two indices
    let
      blobs = makeBlobs([1'u8, 2, 1])
      blobHashes = @[makeHash(1), makeHash(2), makeHash(1)]

  test "selectBlobs returns one blob per requested versioned hash":
    let res = selectBlobs(blobs, blobHashes, [makeHash(1)]).asSeq
    check res == blobs[0 .. 0]

  test "selectBlobs ignores repeated versioned hashes in the request":
    let res = selectBlobs(blobs, blobHashes, [makeHash(1), makeHash(1)]).asSeq
    check res == blobs[0 .. 0]

  test "selectBlobs orders blobs by first occurrence in the block":
    let res = selectBlobs(
      blobs, blobHashes, [makeHash(2), makeHash(3), makeHash(1)]).asSeq
    check res == blobs[0 .. 1]

func makeRewards(rewards: openArray[(int, int)]): seq[RestSyncCommitteeReward] =
  rewards.mapIt(RestSyncCommitteeReward(
    validator_index: RestValidatorIndex(uint64(it[0])),
    reward: RestReward(int64(it[1]))))

func toPairs(rewards: openArray[RestSyncCommitteeReward]): seq[(int, int)] =
  rewards.mapIt((int(uint64(it.validator_index)), int(int64(it.reward))))

suite "REST API utilities - sync committee rewards":
  test "sumByValidator sums the rewards of a validator with several positions":
    # Validator 2 missed each of its 8 positions
    check sumByValidator(makeRewards(newSeqWith(8, (2, -177)))).toPairs ==
      @[(2, -1416)]

  test "sumByValidator adds rewards and penalties of the same validator":
    check sumByValidator(makeRewards(
      [(5, 100), (5, -100), (5, 100), (6, 100), (6, -100)])).toPairs ==
        @[(5, 100), (6, 0)]

  test "sumByValidator orders validators by their first position":
    check sumByValidator(makeRewards(
      [(7, 100), (3, -100), (7, 100), (9, 100), (3, -100)])).toPairs ==
        @[(7, 200), (3, -200), (9, 100)]

suite "REST API utilities - validator status":
  setup:
    let validator = Validator(
      activation_eligibility_epoch: Epoch(0),
      activation_epoch: Epoch(1),
      exit_epoch: Epoch(5),
      withdrawable_epoch: Epoch(10),
      effective_balance: 32_000_000_000.Gwei)

  test "Withdrawal status follows the balance, not the effective balance":
    var emptied = validator
    emptied.effective_balance = 0.Gwei
    check:
      validator.getStatus(1.Gwei, Epoch(10)).get() ==
        ValidatorFilterKind.WithdrawalPossible
      # Withdrawn, but the effective balance is only updated at the epoch end
      validator.getStatus(0.Gwei, Epoch(10)).get() ==
        ValidatorFilterKind.WithdrawalDone
      # Topped up after the withdrawal, by less than an effective balance step
      emptied.getStatus(1.Gwei, Epoch(10)).get() ==
        ValidatorFilterKind.WithdrawalPossible
      emptied.getStatus(0.Gwei, Epoch(10)).get() ==
        ValidatorFilterKind.WithdrawalDone

  test "Balance does not matter before the withdrawable epoch":
    for balance in [0.Gwei, 1.Gwei]:
      check:
        validator.getStatus(balance, Epoch(0)).get() ==
          ValidatorFilterKind.PendingQueued
        validator.getStatus(balance, Epoch(4)).get() ==
          ValidatorFilterKind.ActiveExiting
        validator.getStatus(balance, Epoch(9)).get() ==
          ValidatorFilterKind.ExitedUnslashed

suite "REST API utilities - state RANDAO":
  const
    stateEpoch = Epoch(EPOCHS_PER_HISTORICAL_VECTOR + 10)
    oldestEpoch = stateEpoch - EPOCHS_PER_HISTORICAL_VECTOR + 1

  proc checkRandaoEpochs(cfg: RuntimeConfig) {.async.} =
    # Checkpoint state without earlier history, one mix per epoch
    let state = initGenesisState(cfg)
    withState(state[]):
      forkyState.data.slot = stateEpoch.start_slot
      forkyState.data.latest_block_header.slot = stateEpoch.start_slot
      for epoch in oldestEpoch .. stateEpoch:
        forkyState.data.randao_mixes[epoch mod EPOCHS_PER_HISTORICAL_VECTOR] =
          eth2digest(uint_to_bytes(epoch.uint64))
      forkyState.root = hash_tree_root(forkyState.data)
    let db = BeaconChainDB.new("", cfg, inMemory = true)
    ChainDAGRef.preInit(db, state[])

    let node = BeaconNode(
      dag: ChainDAGRef.init(
        cfg, db, newClone(ValidatorMonitor.init(cfg)), {}),
      beaconClock: BeaconClock.init(
        cfg.timeParams, state[].genesis_time).get)
    var router = RestRouter.init(proc(p: string, v: string): int = 0)
    router.installBeaconApiHandlers(node)
    let
      server = RestServerRef.new(router, initTAddress("127.0.0.1:0")).get
      session = HttpSessionRef.new()
    server.start()

    proc getRandao(epoch: Epoch): Future[HttpResponseTuple] {.async.} =
      await session.fetch(parseUri(
        "http://" & $server.localAddress() &
        "/eth/v1/beacon/states/head/randao?epoch=" & $epoch))

    for epoch in [oldestEpoch, stateEpoch - 1, stateEpoch]:
      let response = await getRandao(epoch)
      check response.status == 200
      if response.status == 200:
        check RestJson.decode(
          response.data, GetStateRandaoResponse).data.randao ==
            eth2digest(uint_to_bytes(epoch.uint64))

    for epoch in [GENESIS_EPOCH, oldestEpoch - 1, stateEpoch + 1]:
      let response = await getRandao(epoch)
      check response.status == 400

    await session.closeWait()
    await server.stop()
    await server.closeWait()

  asyncTest "RANDAO of a phase0 state for the epochs in randao_mixes":
    await checkRandaoEpochs(defaultRuntimeConfig)

  asyncTest "RANDAO of an Altair state for the epochs in randao_mixes":
    var cfg = defaultRuntimeConfig
    cfg.ALTAIR_FORK_EPOCH = GENESIS_EPOCH
    await checkRandaoEpochs(cfg)
