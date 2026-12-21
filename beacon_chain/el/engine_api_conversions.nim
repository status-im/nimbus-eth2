# beacon_chain
# Copyright (c) 2024-2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

import
  kzg4844/[kzg_abi, kzg],
  ../spec/datatypes/[bellatrix, capella, deneb, electra, fulu, gloas, heze, pq],
  ../spec/[eth2_ssz_serialization, state_transition_block],
  web3/engine_api_types

from std/sequtils import mapIt
from web3/eth_api_types import BlockObject

func asEth2Digest*(x: Hash32|Bytes32): Eth2Digest =
  Eth2Digest(data: array[32, byte](x))

template asBlockHash*(x: Eth2Digest): Hash32 =
  Hash32(x.data)

func asConsensusWithdrawal*(w: WithdrawalV1): capella.Withdrawal =
  capella.Withdrawal(
    index: w.index.uint64,
    validator_index: w.validatorIndex.uint64,
    address: w.address,
    amount: Gwei w.amount)

func asEngineWithdrawal*(w: capella.Withdrawal): WithdrawalV1 =
  WithdrawalV1(
    index: Quantity(w.index),
    validatorIndex: Quantity(w.validator_index),
    address: w.address,
    amount: Quantity(w.amount))

func asConsensusType*(rpcExecutionPayload: ExecutionPayloadV1):
    bellatrix.ExecutionPayload =
  template getTransaction(tt: TypedTransaction): bellatrix.Transaction =
    bellatrix.Transaction.init(tt.distinctBase)

  bellatrix.ExecutionPayload(
    parent_hash: rpcExecutionPayload.parentHash.asEth2Digest,
    feeRecipient: rpcExecutionPayload.feeRecipient,
    state_root: rpcExecutionPayload.stateRoot.asEth2Digest,
    receipts_root: rpcExecutionPayload.receiptsRoot.asEth2Digest,
    logs_bloom: BloomLogs(data: rpcExecutionPayload.logsBloom.distinctBase),
    prev_randao: rpcExecutionPayload.prevRandao.asEth2Digest,
    block_number: rpcExecutionPayload.blockNumber.uint64,
    gas_limit: rpcExecutionPayload.gasLimit.uint64,
    gas_used: rpcExecutionPayload.gasUsed.uint64,
    timestamp: rpcExecutionPayload.timestamp.uint64,
    extra_data: ByteList[MAX_EXTRA_DATA_BYTES].init(rpcExecutionPayload.extraData.data),
    base_fee_per_gas: rpcExecutionPayload.baseFeePerGas,
    block_hash: rpcExecutionPayload.blockHash.asEth2Digest,
    transactions: List[bellatrix.Transaction, MAX_TRANSACTIONS_PER_PAYLOAD].init(
      mapIt(rpcExecutionPayload.transactions, it.getTransaction)))

func asConsensusType*(rpcExecutionPayload: ExecutionPayloadV2):
    capella.ExecutionPayload =
  template getTransaction(tt: TypedTransaction): bellatrix.Transaction =
    bellatrix.Transaction.init(tt.distinctBase)

  capella.ExecutionPayload(
    parent_hash: rpcExecutionPayload.parentHash.asEth2Digest,
    feeRecipient: rpcExecutionPayload.feeRecipient,
    state_root: rpcExecutionPayload.stateRoot.asEth2Digest,
    receipts_root: rpcExecutionPayload.receiptsRoot.asEth2Digest,
    logs_bloom: BloomLogs(data: rpcExecutionPayload.logsBloom.distinctBase),
    prev_randao: rpcExecutionPayload.prevRandao.asEth2Digest,
    block_number: rpcExecutionPayload.blockNumber.uint64,
    gas_limit: rpcExecutionPayload.gasLimit.uint64,
    gas_used: rpcExecutionPayload.gasUsed.uint64,
    timestamp: rpcExecutionPayload.timestamp.uint64,
    extra_data: ByteList[MAX_EXTRA_DATA_BYTES].init(rpcExecutionPayload.extraData.data),
    base_fee_per_gas: rpcExecutionPayload.baseFeePerGas,
    block_hash: rpcExecutionPayload.blockHash.asEth2Digest,
    transactions: List[bellatrix.Transaction, MAX_TRANSACTIONS_PER_PAYLOAD].init(
      mapIt(rpcExecutionPayload.transactions, it.getTransaction)),
    withdrawals: List[capella.Withdrawal, MAX_WITHDRAWALS_PER_PAYLOAD].init(
      mapIt(rpcExecutionPayload.withdrawals, it.asConsensusWithdrawal)))

func asConsensusType*(
    rpcExecutionPayload: ExecutionPayloadV3):
    deneb.ExecutionPayload =
  template getTransaction(tt: TypedTransaction): bellatrix.Transaction =
    bellatrix.Transaction.init(tt.distinctBase)

  deneb.ExecutionPayload(
    parent_hash: rpcExecutionPayload.parentHash.asEth2Digest,
    feeRecipient: rpcExecutionPayload.feeRecipient,
    state_root: rpcExecutionPayload.stateRoot.asEth2Digest,
    receipts_root: rpcExecutionPayload.receiptsRoot.asEth2Digest,
    logs_bloom: BloomLogs(data: rpcExecutionPayload.logsBloom.distinctBase),
    prev_randao: rpcExecutionPayload.prevRandao.asEth2Digest,
    block_number: rpcExecutionPayload.blockNumber.uint64,
    gas_limit: rpcExecutionPayload.gasLimit.uint64,
    gas_used: rpcExecutionPayload.gasUsed.uint64,
    timestamp: rpcExecutionPayload.timestamp.uint64,
    extra_data: ByteList[MAX_EXTRA_DATA_BYTES].init(rpcExecutionPayload.extraData.data),
    base_fee_per_gas: rpcExecutionPayload.baseFeePerGas,
    block_hash: rpcExecutionPayload.blockHash.asEth2Digest,
    transactions: List[bellatrix.Transaction, MAX_TRANSACTIONS_PER_PAYLOAD].init(
      mapIt(rpcExecutionPayload.transactions, it.getTransaction)),
    withdrawals: List[capella.Withdrawal, MAX_WITHDRAWALS_PER_PAYLOAD].init(
      mapIt(rpcExecutionPayload.withdrawals, it.asConsensusWithdrawal)),
    blob_gas_used: rpcExecutionPayload.blobGasUsed.uint64,
    excess_blob_gas: rpcExecutionPayload.excessBlobGas.uint64)

func asConsensusType*(
    rpcExecutionPayload: ExecutionPayloadV4):
    gloas.ExecutionPayload =
  template getTransaction(tt: TypedTransaction): gloas.Transaction =
    gloas.Transaction(tt.distinctBase)

  gloas.ExecutionPayload(
    parent_hash: rpcExecutionPayload.parentHash.asEth2Digest,
    feeRecipient: rpcExecutionPayload.feeRecipient,
    state_root: rpcExecutionPayload.stateRoot.asEth2Digest,
    receipts_root: rpcExecutionPayload.receiptsRoot.asEth2Digest,
    logs_bloom: BloomLogs(data: rpcExecutionPayload.logsBloom.distinctBase),
    prev_randao: rpcExecutionPayload.prevRandao.asEth2Digest,
    block_number: rpcExecutionPayload.blockNumber.uint64,
    gas_limit: rpcExecutionPayload.gasLimit.uint64,
    gas_used: rpcExecutionPayload.gasUsed.uint64,
    timestamp: rpcExecutionPayload.timestamp.uint64,
    extra_data: ByteList[MAX_EXTRA_DATA_BYTES].init(
      rpcExecutionPayload.extraData.data),
    base_fee_per_gas: rpcExecutionPayload.baseFeePerGas,
    block_hash: rpcExecutionPayload.blockHash.asEth2Digest,
    transactions: mapIt(rpcExecutionPayload.transactions, it.getTransaction),
    withdrawals:
      mapIt(rpcExecutionPayload.withdrawals, it.asConsensusWithdrawal),
    blob_gas_used: rpcExecutionPayload.blobGasUsed.uint64,
    excess_blob_gas: rpcExecutionPayload.excessBlobGas.uint64,
    block_access_list:
      gloas.BlockAccessList(rpcExecutionPayload.blockAccessList),
    slot_number: Slot(rpcExecutionPayload.slotNumber))

func asConsensusType*(
    payload: GetPayloadV5Response): fulu.ExecutionPayloadForSigning =
  fulu.ExecutionPayloadForSigning(
    executionPayload: payload.executionPayload.asConsensusType,
    blockValue: payload.blockValue,
    # TODO
    # The `mapIt` calls below are necessary only because we use different distinct
    # types for KZG commitments and Blobs in the `web3` and the `deneb` spec types.
    # Both are defined as `array[N, byte]` under the hood.
    blobsBundle: fulu.BlobsBundle(
      commitments: KzgCommitments.init(
        payload.blobsBundle.commitments.mapIt(
          kzg_abi.KzgCommitment(bytes: it.data))),
      proofs: fulu.KzgProofs.init(
        payload.blobsBundle.proofs.mapIt(
          kzg_abi.KzgProof(bytes: it.data))),
      blobs: Blobs.init(
        payload.blobsBundle.blobs.mapIt(it.data))),
    executionRequests: payload.executionRequests)

func asConsensusType*(
    payload: GetPayloadV6Response): gloas.ExecutionPayloadForSigning =
  gloas.ExecutionPayloadForSigning(
    executionPayload: payload.executionPayload.asConsensusType(),
    blockValue: payload.blockValue,
    # TODO
    # The `mapIt` calls below are necessary only because we use different distinct
    # types for KZG commitments and Blobs in the `web3` and the `deneb` spec types.
    # Both are defined as `array[N, byte]` under the hood.
    blobsBundle: fulu.BlobsBundle(
      commitments: KzgCommitments.init(
        payload.blobsBundle.commitments.mapIt(
          kzg_abi.KzgCommitment(bytes: it.data))),
      proofs: fulu.KzgProofs.init(
        payload.blobsBundle.proofs.mapIt(
          kzg_abi.KzgProof(bytes: it.data))),
      blobs: Blobs.init(
        payload.blobsBundle.blobs.mapIt(it.data))),
    executionRequests: payload.executionRequests)

func asEngineExecutionPayload*(executionPayload: bellatrix.ExecutionPayload):
    ExecutionPayloadV1 =
  template getTypedTransaction(tt: bellatrix.Transaction): TypedTransaction =
    TypedTransaction(tt.distinctBase)

  engine_api_types.ExecutionPayloadV1(
    parentHash: executionPayload.parent_hash.asBlockHash,
    feeRecipient: executionPayload.fee_recipient,
    stateRoot: executionPayload.state_root.asBlockHash,
    receiptsRoot: executionPayload.receipts_root.asBlockHash,
    logsBloom:
      FixedBytes[BYTES_PER_LOGS_BLOOM](executionPayload.logs_bloom.data),
    prevRandao: executionPayload.prev_randao.data.to(Bytes32),
    blockNumber: Quantity(executionPayload.block_number),
    gasLimit: Quantity(executionPayload.gas_limit),
    gasUsed: Quantity(executionPayload.gas_used),
    timestamp: Quantity(executionPayload.timestamp),
    extraData: DynamicBytes[0, MAX_EXTRA_DATA_BYTES](executionPayload.extra_data),
    baseFeePerGas: executionPayload.base_fee_per_gas,
    blockHash: executionPayload.block_hash.asBlockHash,
    transactions: mapIt(executionPayload.transactions, it.getTypedTransaction))

template toEngineWithdrawal*(w: capella.Withdrawal): WithdrawalV1 =
  WithdrawalV1(
    index: Quantity(w.index),
    validatorIndex: Quantity(w.validator_index),
    address: w.address,
    amount: Quantity(w.amount))

func asEngineExecutionPayload*(executionPayload: capella.ExecutionPayload):
    ExecutionPayloadV2 =
  template getTypedTransaction(tt: bellatrix.Transaction): TypedTransaction =
    TypedTransaction(tt.distinctBase)
  engine_api_types.ExecutionPayloadV2(
    parentHash: executionPayload.parent_hash.asBlockHash,
    feeRecipient: executionPayload.fee_recipient,
    stateRoot: executionPayload.state_root.asBlockHash,
    receiptsRoot: executionPayload.receipts_root.asBlockHash,
    logsBloom:
      FixedBytes[BYTES_PER_LOGS_BLOOM](executionPayload.logs_bloom.data),
    prevRandao: executionPayload.prev_randao.data.to(Bytes32),
    blockNumber: Quantity(executionPayload.block_number),
    gasLimit: Quantity(executionPayload.gas_limit),
    gasUsed: Quantity(executionPayload.gas_used),
    timestamp: Quantity(executionPayload.timestamp),
    extraData: DynamicBytes[0, MAX_EXTRA_DATA_BYTES](executionPayload.extra_data),
    baseFeePerGas: executionPayload.base_fee_per_gas,
    blockHash: executionPayload.block_hash.asBlockHash,
    transactions: mapIt(executionPayload.transactions, it.getTypedTransaction),
    withdrawals: mapIt(executionPayload.withdrawals, it.toEngineWithdrawal))

func asEngineExecutionPayload*(executionPayload: deneb.ExecutionPayload):
    ExecutionPayloadV3 =
  template getTypedTransaction(tt: bellatrix.Transaction): TypedTransaction =
    TypedTransaction(tt.distinctBase)

  engine_api_types.ExecutionPayloadV3(
    parentHash: executionPayload.parent_hash.asBlockHash,
    feeRecipient: executionPayload.fee_recipient,
    stateRoot: executionPayload.state_root.asBlockHash,
    receiptsRoot: executionPayload.receipts_root.asBlockHash,
    logsBloom:
      FixedBytes[BYTES_PER_LOGS_BLOOM](executionPayload.logs_bloom.data),
    prevRandao: executionPayload.prev_randao.data.to(Bytes32),
    blockNumber: Quantity(executionPayload.block_number),
    gasLimit: Quantity(executionPayload.gas_limit),
    gasUsed: Quantity(executionPayload.gas_used),
    timestamp: Quantity(executionPayload.timestamp),
    extraData: DynamicBytes[0, MAX_EXTRA_DATA_BYTES](executionPayload.extra_data),
    baseFeePerGas: executionPayload.base_fee_per_gas,
    blockHash: executionPayload.block_hash.asBlockHash,
    transactions: mapIt(executionPayload.transactions, it.getTypedTransaction),
    withdrawals: mapIt(executionPayload.withdrawals, it.asEngineWithdrawal),
    blobGasUsed: Quantity(executionPayload.blob_gas_used),
    excessBlobGas: Quantity(executionPayload.excess_blob_gas))

func asEngineExecutionPayload*(executionPayload: gloas.ExecutionPayload):
    ExecutionPayloadV4 =
  template getTypedTransaction(tt: gloas.Transaction): TypedTransaction =
    TypedTransaction(distinctBase(tt))

  engine_api_types.ExecutionPayloadV4(
    parentHash: executionPayload.parent_hash.asBlockHash,
    feeRecipient: executionPayload.fee_recipient,
    stateRoot: executionPayload.state_root.asBlockHash,
    receiptsRoot: executionPayload.receipts_root.asBlockHash,
    logsBloom:
      FixedBytes[BYTES_PER_LOGS_BLOOM](executionPayload.logs_bloom.data),
    prevRandao: executionPayload.prev_randao.data.to(Bytes32),
    blockNumber: Quantity(executionPayload.block_number),
    gasLimit: Quantity(executionPayload.gas_limit),
    gasUsed: Quantity(executionPayload.gas_used),
    timestamp: Quantity(executionPayload.timestamp),
    extraData: DynamicBytes[0, MAX_EXTRA_DATA_BYTES](executionPayload.extra_data),
    baseFeePerGas: executionPayload.base_fee_per_gas,
    blockHash: executionPayload.block_hash.asBlockHash,
    transactions: mapIt(executionPayload.transactions, it.getTypedTransaction),
    withdrawals: mapIt(executionPayload.withdrawals, it.asEngineWithdrawal),
    blobGasUsed: Quantity(executionPayload.blob_gas_used),
    excessBlobGas: Quantity(executionPayload.excess_blob_gas),
    blockAccessList: executionPayload.block_access_list.asSeq,
    slotNumber: Quantity(executionPayload.slot_number))

func asEngineExecutionPayload*(
    header: BlockObject, body: ExecutionPayloadBodyV2):
    Opt[ExecutionPayloadV4] =
  if header.isNil or
      header.baseFeePerGas.isNone or header.blobGasUsed.isNone or
      header.excessBlobGas.isNone or header.slotNumber.isNone or
      body.withdrawals.isNone or body.blockAccessList.isNone or
      header.extraData.data.len > MAX_EXTRA_DATA_BYTES:
    return Opt.none(ExecutionPayloadV4)

  Opt.some(ExecutionPayloadV4(
    parentHash: header.parentHash,
    feeRecipient: header.miner,
    stateRoot: header.stateRoot,
    receiptsRoot: header.receiptsRoot,
    logsBloom: header.logsBloom,
    prevRandao: Bytes32(header.mixHash),
    blockNumber: header.number,
    gasLimit: header.gasLimit,
    gasUsed: header.gasUsed,
    timestamp: header.timestamp,
    extraData: DynamicBytes[0, MAX_EXTRA_DATA_BYTES](header.extraData.data),
    baseFeePerGas: header.baseFeePerGas.get(),
    blockHash: header.hash,
    transactions: body.transactions,
    withdrawals: body.withdrawals.get(),
    blobGasUsed: header.blobGasUsed.get(),
    excessBlobGas: header.excessBlobGas.get(),
    blockAccessList: body.blockAccessList.get(),
    slotNumber: Quantity(header.slotNumber.get())
  ))

proc asEngineVersionedHashes*(
    blob_kzg_commitments: deneb.KzgCommitments | gloas.KzgCommitments
): seq[VersionedHash] =
  # https://github.com/ethereum/consensus-specs/blob/v1.4.0-alpha.1/specs/deneb/beacon-chain.md#process_execution_payload

  mapIt(blob_kzg_commitments, kzg_commitment_to_versioned_hash(it))

proc asEngineExecutionRequests*(
    execution_requests: electra.ExecutionRequests): seq[seq[byte]] =
  # https://github.com/ethereum/execution-apis/blob/v1.0.0-beta.7/src/engine/prague.md#request
  # "Each list element is a `requests` byte array as defined by
  # EIP-7685. The first byte of each element is the `request_type`
  # and the remaining bytes are the `request_data`. Elements of
  # the list MUST be ordered by `request_type` in ascending order.
  # Elements with empty `request_data` MUST be excluded from the
  # list."
  var requests: seq[seq[byte]]
  for request_type, request_data in [
    SSZ.encode(execution_requests.deposits),
    SSZ.encode(execution_requests.withdrawals),
    SSZ.encode(execution_requests.consolidations),
  ]:
    if request_data.len > 0:
      requests.add @[request_type.byte] & request_data
  requests

# https://github.com/ethereum/consensus-specs/blob/9954c20cef5b2e7978788f819f6b6e1db1d53a33/specs/izar/beacon-chain.md#modified-get_execution_requests_list
proc asEngineExecutionRequests*(
    execution_requests: pq.ExecutionRequests): seq[seq[byte]] =
  var requests: seq[seq[byte]]
  for (request_type, request_data) in [
      (DEPOSIT_REQUEST_TYPE, SSZ.encode(execution_requests.deposits)),
      (WITHDRAWAL_REQUEST_TYPE, SSZ.encode(execution_requests.withdrawals)),
      (CONSOLIDATION_REQUEST_TYPE,
       SSZ.encode(execution_requests.consolidations)),
      (BUILDER_DEPOSIT_REQUEST_TYPE,
       SSZ.encode(execution_requests.builder_deposits)),
      (BUILDER_EXIT_REQUEST_TYPE, SSZ.encode(execution_requests.builder_exits)),
      (VALIDATOR_PQ_REGISTRATION_REQUEST_TYPE,
       SSZ.encode(execution_requests.validator_pq_registrations)),
      (BUILDER_PQ_REGISTRATION_REQUEST_TYPE,
       SSZ.encode(execution_requests.builder_pq_registrations)),
      (VALIDATOR_PREREGISTRATION_REQUEST_TYPE,
       SSZ.encode(execution_requests.validator_preregistrations)),
      (BUILDER_PREREGISTRATION_REQUEST_TYPE,
       SSZ.encode(execution_requests.builder_preregistrations)),
      (VOLUNTARY_EXIT_REQUEST_TYPE,
       SSZ.encode(execution_requests.voluntary_exits)),
      (SWEEP_THRESHOLD_REQUEST_TYPE,
       SSZ.encode(execution_requests.sweep_thresholds))]:
    if request_data.len > 0:
      requests.add @[request_type.byte] & request_data
  requests

# https://eips.ethereum.org/EIPS/eip-7685
# [Modified in Gloas:EIP8282] also emits builder deposit/exit requests
proc asEngineExecutionRequests*(
    execution_requests: gloas.ExecutionRequests): seq[seq[byte]] =
  # https://github.com/ethereum/execution-apis/blob/v1.0.0-beta.7/src/engine/prague.md#request
  # "Each list element is a `requests` byte array as defined by
  # EIP-7685. The first byte of each element is the `request_type`
  # and the remaining bytes are the `request_data`. Elements of
  # the list MUST be ordered by `request_type` in ascending order.
  # Elements with empty `request_data` MUST be excluded from the
  # list."
  var requests: seq[seq[byte]]
  for request_type, request_data in [
    SSZ.encode(execution_requests.deposits),
    SSZ.encode(execution_requests.withdrawals),
    SSZ.encode(execution_requests.consolidations),
    SSZ.encode(execution_requests.builder_deposits),
    SSZ.encode(execution_requests.builder_exits),
  ]:
    if request_data.len > 0:
      requests.add @[request_type.byte] & request_data
  requests

# https://github.com/ethereum/consensus-specs/blob/02c6914d339734be9aacc6c1cb627970b27c4cd4/specs/heze/beacon-chain.md#modified-get_execution_requests_list
proc asEngineExecutionRequests*(
    execution_requests: heze.ExecutionRequests): seq[seq[byte]] =
  static:
    doAssert DEPOSIT_REQUEST_TYPE == 0
    doAssert WITHDRAWAL_REQUEST_TYPE == 1
    doAssert CONSOLIDATION_REQUEST_TYPE == 2
    doAssert BUILDER_DEPOSIT_REQUEST_TYPE == 3
    doAssert BUILDER_EXIT_REQUEST_TYPE == 4
    doAssert VALIDATOR_PQ_REGISTRATION_REQUEST_TYPE == 5
    doAssert BUILDER_PQ_REGISTRATION_REQUEST_TYPE == 6
  var requests: seq[seq[byte]]
  for request_type, request_data in [
    SSZ.encode(execution_requests.deposits),
    SSZ.encode(execution_requests.withdrawals),
    SSZ.encode(execution_requests.consolidations),
    SSZ.encode(execution_requests.builder_deposits),
    SSZ.encode(execution_requests.builder_exits),
    SSZ.encode(execution_requests.validator_pq_registrations),
    SSZ.encode(execution_requests.builder_pq_registrations),
  ]:
    if request_data.len > 0:
      requests.add @[request_type.byte] & request_data
  requests
