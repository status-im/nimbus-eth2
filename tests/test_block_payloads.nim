# beacon_chain
# Copyright (c) 2024-2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [].}
{.used.}

import
  unittest2,
  ../beacon_chain/spec/eth2_apis/eth2_rest_serialization,
  ../beacon_chain/validators/block_payloads

from std/sequtils import mapIt
from ../beacon_chain/el/engine_api_conversions import asEngineExecutionRequests
from ../beacon_chain/spec/helpers import GWEI_TO_WEI, computeRequestsHash

func gweiToWei(gwei: uint64): UInt256 =
  gwei.u256 * GWEI_TO_WEI.u256

suite "Beacon validators test suite":
  test "builderBetterBid(builderBoostFactor) test":
    const TestVectors =
      [
        (
          # zero comparison
          "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
          "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
          0'u64,
          false
        ),
        (
          # less or equal
          "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
          "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
          100'u64,
          true
        ),
        (
          # overflow #1
          "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
          "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
          101'u64,
          true
        ),
        (
          # overflow #2
          "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
          "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
          0xffffffffffffffff'u64,
          true
        ),
        (
          "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe",
          "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
          0'u64,
          false
        ),
        (
          # less
          "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe",
          "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
          100'u64,
          false
        ),
        (
          # overflow #1
          "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe",
          "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
          101'u64,
          true
        ),
        (
          # overflow #2
          "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe",
          "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
          0xffffffffffffffff'u64,
          true
        ),
        (
          # zeros
          "0",
          "0",
          0'u64,
          false
        ),
        (
          # 10 * (50 div 100) < 6
          "a",
          "6",
          50'u64,
          false
        ),
        (
          # 10 * (50 div 100) >= 5
          "a",
          "5",
          50'u64,
          true
        ),
        (
          # 5 * (150 div 100) < 8
          "5",
          "8",
          150'u64,
          false
        ),
        (
          # 5 * (150 div 100) >= 7
          "5",
          "7",
          150'u64,
          true
        ),
      ]

    for index, vector in TestVectors.pairs():
      let
        builderValue = strictParse(vector[0], UInt256, 16).get()
        engineValue = Wei(strictParse(vector[1], UInt256, 16).get())
      check builderBetterBid(vector[2], builderValue, engineValue) == vector[3]

  test "builderBetterBid(localBlockValueBoost) with Gwei-to-Wei conversion":
    # Simulates P2P bid selection: bid value is in Gwei, engine value in Wei
    # builder bid of 1 Gwei vs engine value of 0 Wei, bid wins (default 10% boost)
    check builderBetterBid(
      10'u8, gweiToWei(1), Wei(0.u256)) == true

    # builder bid of 100 Gwei vs engine value of 100 Gwei in Wei, bid loses (110 > 100)
    check builderBetterBid(
      10'u8, gweiToWei(100), gweiToWei(100)) == false

    # builder bid of 111 Gwei vs engine value of 100 Gwei, bid wins (111 > 110)
    check builderBetterBid(
      10'u8, gweiToWei(111), gweiToWei(100)) == true

    # builder bid of 109 Gwei vs engine value of 100 Gwei, bid loses (109 < 110)
    check builderBetterBid(
      10'u8, gweiToWei(109), gweiToWei(100)) == false

    # Zero boost, bid should exceed engine value
    check builderBetterBid(
      0'u8, gweiToWei(100), gweiToWei(100)) == false
    check builderBetterBid(
      0'u8, gweiToWei(101), gweiToWei(100)) == true

    # Max boost (255%), bid needs to be very high
    check builderBetterBid(
      255'u8, gweiToWei(100), gweiToWei(100)) == false
    check builderBetterBid(
      255'u8, gweiToWei(356), gweiToWei(100)) == true

  test "checkProposerPreferences":
    const parentGasLimit = 60_000_000'u64
    let
      feeRecipient = ExecutionAddress.fromHex(
        "0x00000000000000000000000000000000000000aa")
      preferences = ProposerPreferences(
        fee_recipient: feeRecipient, target_gas_limit: parentGasLimit)
      bid = gloas.ExecutionPayloadBid(
        fee_recipient: feeRecipient, gas_limit: parentGasLimit)

    check bid.checkProposerPreferences(
      preferences, Opt.some(parentGasLimit)).isOk

    # fee recipient mismatch
    var otherRecipient = bid
    otherRecipient.fee_recipient = ExecutionAddress.fromHex(
      "0x00000000000000000000000000000000000000bb")
    check otherRecipient.checkProposerPreferences(
      preferences, Opt.some(parentGasLimit)).isErr

    # incompatible gas limit
    var otherGasLimit = bid
    otherGasLimit.gas_limit = parentGasLimit + 1
    check otherGasLimit.checkProposerPreferences(
      preferences, Opt.some(parentGasLimit)).isErr

suite "Execution requests":
  func bytes[N: static int](first: byte): array[N, byte] =
    for i in 0 ..< N:
      result[i] = first + byte(i mod 7)

  let
    pubkeyA = ValidatorPubKey(blob: bytes[48](0x11))
    pubkeyB = ValidatorPubKey(blob: bytes[48](0x22))
    hezeRequests = heze.ExecutionRequests(
      withdrawals: @[WithdrawalRequest(
        source_address: ExecutionAddress.copyFrom(bytes[20](0x01)),
        validator_pubkey: pubkeyA,
        amount: 5.Gwei)],
      builder_exits: @[gloas.BuilderExitRequest(
        source_address: ExecutionAddress.copyFrom(bytes[20](0x02)),
        pubkey: pubkeyB)],
      validator_pq_registrations: @[
        heze.ValidatorPQRegistrationRequest(
          source_address: ExecutionAddress.copyFrom(bytes[20](0x03)),
          validator_pubkey: pubkeyA,
          pq_data: heze.Bytes80(data: bytes[80](0x40)),
          sweep_threshold: 32),
        heze.ValidatorPQRegistrationRequest(
          source_address: ExecutionAddress.copyFrom(bytes[20](0x04)),
          validator_pubkey: pubkeyB,
          pq_data: heze.Bytes80(data: bytes[80](0x50)),
          sweep_threshold: 2048)],
      builder_pq_registrations: @[heze.BuilderPQRegistrationRequest(
        source_address: ExecutionAddress.copyFrom(bytes[20](0x05)),
        builder_pubkey: pubkeyB,
        pq_data: heze.Bytes40(data: bytes[40](0x60)))])

  test "Heze execution requests are encoded for the engine API":
    let requestsList = hezeRequests.asEngineExecutionRequests()
    check:
      # Empty request lists are omitted, the others are in ascending order
      requestsList.mapIt(it[0]) == @[
        WITHDRAWAL_REQUEST_TYPE, BUILDER_EXIT_REQUEST_TYPE,
        VALIDATOR_PQ_REGISTRATION_REQUEST_TYPE,
        BUILDER_PQ_REGISTRATION_REQUEST_TYPE]
      # The records are those returned by the predeploy contracts
      requestsList[2].len == 1 + 2 * 150
      requestsList[3].len == 1 + 108
      default(heze.ExecutionRequests).asEngineExecutionRequests().len == 0

  template eps(requests: seq[seq[byte]]): gloas.ExecutionPayloadForSigning =
    gloas.ExecutionPayloadForSigning(executionRequests: requests)

  test "Heze execution requests roundtrip through the engine API":
    let requestsList = hezeRequests.asEngineExecutionRequests()
    check:
      decodePayloadRequests(ConsensusFork.Heze, eps(requestsList)) ==
        Result[heze.ExecutionRequests, string].ok(hezeRequests)
      decodePayloadRequests(ConsensusFork.Heze, eps(@[])) ==
        Result[heze.ExecutionRequests, string].ok(
          default(heze.ExecutionRequests))

  test "PQ registration requests are rejected before Heze":
    let requestsList = hezeRequests.asEngineExecutionRequests()
    check:
      decodePayloadRequests(ConsensusFork.Gloas, eps(requestsList)).isErr
      decodePayloadRequests(ConsensusFork.Gloas, eps(requestsList[0 .. 1])) ==
        Result[gloas.ExecutionRequests, string].ok(gloas.ExecutionRequests(
          withdrawals: hezeRequests.withdrawals,
          builder_exits: hezeRequests.builder_exits))
      decodePayloadRequests(ConsensusFork.Fulu, eps(requestsList[2 .. 2])).isErr

  test "Malformed Heze execution requests are rejected":
    let requestsList = hezeRequests.asEngineExecutionRequests()
    check:
      # Not in ascending order
      decodePayloadRequests(ConsensusFork.Heze, eps(
        @[requestsList[3], requestsList[2]])).isErr
      # Duplicated
      decodePayloadRequests(ConsensusFork.Heze, eps(
        @[requestsList[2], requestsList[2]])).isErr
      # Empty request data
      decodePayloadRequests(ConsensusFork.Heze, eps(
        @[@[VALIDATOR_PQ_REGISTRATION_REQUEST_TYPE]])).isErr
      # Truncated record
      decodePayloadRequests(ConsensusFork.Heze, eps(
        @[requestsList[3][0 ..< requestsList[3].len - 1]])).isErr
      # Unknown request type
      decodePayloadRequests(ConsensusFork.Heze, eps(
        @[@[BUILDER_PQ_REGISTRATION_REQUEST_TYPE + 1, 0'u8]])).isErr

  test "Heze requests hash commits to PQ registration requests":
    # https://eips.ethereum.org/EIPS/eip-7685#execution-layer
    var preimage: seq[byte]
    for request in hezeRequests.asEngineExecutionRequests():
      preimage.add eth2digest(request).data
    let expected = eth2digest(preimage)
    var withoutPQ = hezeRequests
    withoutPQ.validator_pq_registrations.setLen(0)
    withoutPQ.builder_pq_registrations.setLen(0)
    let gloasRequests = gloas.ExecutionRequests(
      withdrawals: hezeRequests.withdrawals,
      builder_exits: hezeRequests.builder_exits)
    check:
      computeRequestsHash(hezeRequests).data == expected.data
      # Empty request lists are not committed to
      computeRequestsHash(withoutPQ) == computeRequestsHash(gloasRequests)
      computeRequestsHash(withoutPQ) != computeRequestsHash(hezeRequests)
