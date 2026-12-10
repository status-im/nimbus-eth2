# beacon_chain
# Copyright (c) 2018-2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

import ./helpers
from std/algorithm import sort, upperBound

export base

const
  # https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.0/specs/phase0/p2p-interface.md#topics-and-messages
  # https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.0/specs/capella/p2p-interface.md#topics-and-messages
  # https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.0/specs/gloas/p2p-interface.md#topics-and-messages
  topicBeaconBlocksSuffix = "beacon_block/ssz_snappy"
  topicVoluntaryExitsSuffix = "voluntary_exit/ssz_snappy"
  topicProposerSlashingsSuffix = "proposer_slashing/ssz_snappy"
  topicAttesterSlashingsSuffix = "attester_slashing/ssz_snappy"
  topicAggregateAndProofsSuffix = "beacon_aggregate_and_proof/ssz_snappy"
  topicBlsToExecutionChangeSuffix = "bls_to_execution_change/ssz_snappy"
  topicExecutionPayloadBidSuffix = "execution_payload_bid/ssz_snappy"
  topicExecutionPayloadSuffix = "execution_payload/ssz_snappy"
  topicPayloadAttestationMessageSuffix = "payload_attestation_message/ssz_snappy"
  topicProposerPreferencesSuffix = "proposer_preferences/ssz_snappy"

const
  # The spec now includes this as a bare uint64 as `RESP_TIMEOUT`
  RESP_TIMEOUT_DUR* = RESP_TIMEOUT.int64.seconds

  # https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.0/specs/altair/light-client/p2p-interface.md#configs
  MAX_REQUEST_LIGHT_CLIENT_UPDATES* = 128

  # https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.0/specs/fulu/p2p-interface.md#new-compute_max_request_data_column_sidecars
  MAX_REQUEST_DATA_COLUMN_SIDECARS*: uint64 =
    MAX_REQUEST_BLOCKS_DENEB * NUMBER_OF_COLUMNS

  defaultEth2TcpPort* = 9000
  defaultEth2TcpPortDesc* = $defaultEth2TcpPort

  defaultEth2QuicPort* = 9001
  defaultEth2QuicPortDesc* = $defaultEth2QuicPort

  # This is not part of the spec! But it's port which Lighthouse uses
  defaultEth2RestPort* = 5052
  defaultEth2RestPortDesc* = $defaultEth2RestPort
  defaultVcKeymanagerPort* = 5062
  defaultVcKeymanagerPortDesc* = $defaultVcKeymanagerPort

  enrAttestationSubnetsField* = "attnets"
  enrSyncSubnetsField* = "syncnets"
  enrCustodyGroupCountField* = "cgc"
  enrNextForkDigestField* = "nfd"
  enrForkIdField* = "eth2"
  quicField* = "quic"

# https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.2/specs/phase0/p2p-interface.md#is_future_slot
func is_future_slot*(
    timeParams: TimeParams, slot: Slot, current_time: BeaconTime,
    gossipClockDisparity: Duration): bool =
  ## Check if the given slot is in the future
  ## (with MAXIMUM_GOSSIP_CLOCK_DISPARITY allowance).
  let slot_time = slot.start_beacon_time(timeParams)
  current_time + gossipClockDisparity < slot_time

func is_future_slot*(
    cfg: RuntimeConfig, slot: Slot, current_time: BeaconTime): bool =
  cfg.timeParams.is_future_slot(
    slot, current_time, cfg.gossipClockDisparityDuration)

# https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.2/specs/phase0/p2p-interface.md#is_future_epoch
func is_future_epoch*(
    cfg: RuntimeConfig, epoch: Epoch, current_time: BeaconTime): bool =
  ## Check if the given epoch is in the future
  ## (with MAXIMUM_GOSSIP_CLOCK_DISPARITY allowance).
  let current_slot =
    (current_time + cfg.gossipClockDisparityDuration).toSlot(cfg.timeParams)
  not current_slot.afterGenesis or current_slot.slot.epoch < epoch

template eth2Prefix(forkDigest: ForkDigest): string =
  "/eth2/" & $forkDigest & "/"

func getBeaconBlocksTopic*(forkDigest: ForkDigest): string =
  eth2Prefix(forkDigest) & topicBeaconBlocksSuffix

func getVoluntaryExitsTopic*(forkDigest: ForkDigest): string =
  eth2Prefix(forkDigest) & topicVoluntaryExitsSuffix

func getProposerSlashingsTopic*(forkDigest: ForkDigest): string =
  eth2Prefix(forkDigest) & topicProposerSlashingsSuffix

func getAttesterSlashingsTopic*(forkDigest: ForkDigest): string =
  eth2Prefix(forkDigest) & topicAttesterSlashingsSuffix

func getAggregateAndProofsTopic*(forkDigest: ForkDigest): string =
  eth2Prefix(forkDigest) & topicAggregateAndProofsSuffix

# https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.0/specs/capella/p2p-interface.md#topics-and-messages
func getBlsToExecutionChangeTopic*(forkDigest: ForkDigest): string =
  eth2Prefix(forkDigest) & topicBlsToExecutionChangeSuffix

# https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.0/specs/gloas/p2p-interface.md#new-execution_payload_bid
func getExecutionPayloadBidTopic*(forkDigest: ForkDigest): string =
  eth2Prefix(forkDigest) & topicExecutionPayloadBidSuffix

# https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.0/specs/gloas/p2p-interface.md#new-execution_payload
func getExecutionPayloadTopic*(forkDigest: ForkDigest): string =
  eth2Prefix(forkDigest) & topicExecutionPayloadSuffix

# https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.0/specs/gloas/p2p-interface.md#new-payload_attestation_message
func getPayloadAttestationMessageTopic*(forkDigest: ForkDigest): string =
  eth2Prefix(forkDigest) & topicPayloadAttestationMessageSuffix

# https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.0/specs/gloas/p2p-interface.md#new-proposer_preferences
func getProposerPreferencesTopic*(forkDigest: ForkDigest): string =
  eth2Prefix(forkDigest) & topicProposerPreferencesSuffix

# https://github.com/ethereum/consensus-specs/blob/v1.5.0-beta.2/specs/phase0/validator.md#broadcast-attestation
func compute_subnet_for_attestation*(
    committees_per_slot: uint64, slot: Slot, committee_index: CommitteeIndex):
    SubnetId =
  ## Compute the correct subnet for an attestation for Phase 0.
  # Note, this mimics expected future behavior where attestations will be
  # mapped to their shard subnet.
  let
    slots_since_epoch_start = slot.since_epoch_start()
    committees_since_epoch_start =
      committees_per_slot * slots_since_epoch_start

  SubnetId(
    (committees_since_epoch_start + committee_index.asUInt64) mod
    ATTESTATION_SUBNET_COUNT)

# https://github.com/ethereum/consensus-specs/blob/66f143ec87da07452e3059b0954584014043125e/specs/_features/pq/validator.md#modified-compute_subnet_for_attestation
func compute_subnet_for_attestation_pq*(
    committees_per_slot: uint64, slot: Slot,
    committee_index: CommitteeIndex): SubnetId =
  let
    slots_since_epoch_start = slot.since_epoch_start()
    committees_since_epoch_start =
      committees_per_slot * slots_since_epoch_start
  SubnetId(
    (committees_since_epoch_start + committee_index.asUInt64) mod
      ATTESTATION_SUBNET_COUNT_PQ)

# https://github.com/ethereum/consensus-specs/blob/v1.5.0-beta.2/specs/phase0/validator.md#broadcast-attestation
func getAttestationTopic*(forkDigest: ForkDigest,
                          subnetId: SubnetId): string =
  ## For subscribing and unsubscribing to/from a subnet.
  eth2Prefix(forkDigest) & "beacon_attestation_" & $(subnetId) & "/ssz_snappy"

# https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.0/specs/altair/p2p-interface.md#topics-and-messages
func getSyncCommitteeTopic*(forkDigest: ForkDigest,
                            subcommitteeIdx: SyncSubcommitteeIndex): string =
  ## For subscribing and unsubscribing to/from a subnet.
  eth2Prefix(forkDigest) & "sync_committee_" & $subcommitteeIdx & "/ssz_snappy"

# https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.0/specs/altair/p2p-interface.md#topics-and-messages
func getSyncCommitteeContributionAndProofTopic*(forkDigest: ForkDigest): string =
  ## For subscribing and unsubscribing to/from a subnet.
  eth2Prefix(forkDigest) & "sync_committee_contribution_and_proof/ssz_snappy"

# https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.0/specs/fulu/p2p-interface.md#new-compute_subnet_for_data_column_sidecar
func compute_subnet_for_data_column_sidecar*(column_index: ColumnIndex): uint64 =
  # Parts of Nimbus use the subnet number and column ID semi-interchangeably
  static: doAssert DATA_COLUMN_SIDECAR_SUBNET_COUNT == NUMBER_OF_COLUMNS

  column_index mod DATA_COLUMN_SIDECAR_SUBNET_COUNT

# https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.0/specs/altair/light-client/p2p-interface.md#new-light_client_finality_update
func getLightClientFinalityUpdateTopic*(forkDigest: ForkDigest): string =
  ## For broadcasting or obtaining the latest `LightClientFinalityUpdate`.
  eth2Prefix(forkDigest) & "light_client_finality_update/ssz_snappy"

# https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.0/specs/altair/light-client/p2p-interface.md#new-light_client_optimistic_update
func getLightClientOptimisticUpdateTopic*(forkDigest: ForkDigest): string =
  ## For broadcasting or obtaining the latest `LightClientOptimisticUpdate`.
  eth2Prefix(forkDigest) & "light_client_optimistic_update/ssz_snappy"

func getForkDigest(
    cfg: RuntimeConfig, genesis_validators_root: Eth2Digest,
    current_fork_version: Version, epoch: Epoch): ForkDigest =
  if epoch >= cfg.FULU_FORK_EPOCH:
    compute_fork_digest_fulu(cfg, genesis_validators_root, epoch)
  else:
    compute_fork_digest(current_fork_version, genesis_validators_root)

func getENRForkID*(cfg: RuntimeConfig,
                   epoch: Epoch,
                   genesis_validators_root: Eth2Digest): ENRForkID =
  let
    current_fork_version = cfg.forkVersionAtEpoch(epoch)
    next_fork_version = if cfg.nextForkEpochAtEpoch(epoch) == FAR_FUTURE_EPOCH:
      current_fork_version
    else:
      cfg.forkVersionAtEpoch(cfg.nextForkEpochAtEpoch(epoch))
    fork_digest = cfg.getForkDigest(
      genesis_validators_root, current_fork_version, epoch)
  ENRForkID(
    fork_digest: fork_digest,
    next_fork_version: next_fork_version,
    next_fork_epoch: cfg.nextForkEpochAtEpoch(epoch))

func getDiscoveryForkID*(cfg: RuntimeConfig,
                         epoch: Epoch,
                         genesis_validators_root: Eth2Digest): ENRForkID =
  # Until 1 epoch from fork, return pre-fork value.
  if cfg.nextForkEpochAtEpoch(epoch) - epoch <= 1:
    getENRForkID(cfg, epoch, genesis_validators_root)
  else:
    let
      current_fork_version = cfg.forkVersionAtEpoch(epoch)
      fork_digest = cfg.getForkDigest(
        genesis_validators_root, current_fork_version, epoch)
    ENRForkID(
      fork_digest: fork_digest,
      next_fork_version: current_fork_version,
      # https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.0/specs/phase0/p2p-interface.md#eth2-field
      # "`next_fork_epoch` is the epoch at which the next fork is planned and
      # the `current_fork_version` will be updated. If no future fork is
      # planned, set `next_fork_epoch = FAR_FUTURE_EPOCH` to signal this fact"
      #
      # https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.0/specs/fulu/p2p-interface.md#eth2-field
      # "`next_fork_epoch` is the epoch at which the next fork (whether a
      # regular fork *or a BPO fork*) is planned. If no future fork is planned,
      # set `next_fork_epoch = FAR_FUTURE_EPOCH` to signal this fact."
      next_fork_epoch: cfg.nextForkEpochAtEpoch(epoch))

# https://github.com/ethereum/network-specs/issues/2
type PqWoofMode* {.pure.} = enum
  ## The WOOF (EIP-8529) parameter sets that the PQ devnets compare
  AnnouncePull = "announce-pull"
    ## `PUSH_PHASE` and `REQUEST_DELAY` are zero: only the aggregator pushes;
    ## every other node announces the chunks it holds and requests the ones it
    ## lacks as soon as a peer announces them
  WithPushes = "with-pushes"
    ## Every node also pushes the chunks that become valid within 250 ms of
    ## its first chunk of an aggregate, and requests nothing in the first
    ## 100 ms of tracking it

# https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.0/specs/altair/p2p-interface.md#transitioning-the-gossip
type GossipState* = HashSet[Epoch]
func getTargetGossipState*(epoch: Epoch, cfg: RuntimeConfig, isBehind: bool):
    GossipState =
  if isBehind:
    return static(HashSet[Epoch]())

  static: doAssert high(ConsensusFork) == ConsensusFork.Heze
  var epochs = newSeqOfCap[Epoch](
    int(high(ConsensusFork)) + 1 + len(cfg.BLOB_SCHEDULE))
  for bpo in cfg.BLOB_SCHEDULE:
    epochs.add bpo.EPOCH
  epochs.add GENESIS_EPOCH
  epochs.add cfg.ALTAIR_FORK_EPOCH
  epochs.add cfg.BELLATRIX_FORK_EPOCH
  epochs.add cfg.CAPELLA_FORK_EPOCH
  epochs.add cfg.DENEB_FORK_EPOCH
  epochs.add cfg.ELECTRA_FORK_EPOCH
  epochs.add cfg.FULU_FORK_EPOCH
  epochs.add cfg.GLOAS_FORK_EPOCH
  epochs.add cfg.PQ_FORK_EPOCH

  # Fusaka, Glamsterdam, and further forks' BPOs epochs interleave with fork
  # epochs; ensure they're treated uniformly.
  epochs.sort()

  # Either the next epoch marker:
  # (a) doesn't exist, because the chain is past all the known transitions;
  # (b) points to a next epoch 1 epoch away; or
  # (c) points to a next epoch more than 1 epoch away.
  #
  # (a) and (c) result in a single-epoch return, (b) in both current and next
  # epoch boundaries.

  # Because GENESIS_EPOCH is always present, should never be 0.
  let nextEpochIdx = upperBound(epochs, epoch)
  doAssert nextEpochIdx > 0

  let curEpochBoundary = epochs[nextEpochIdx - 1]
  if nextEpochIdx == len(epochs) or epochs[nextEpochIdx] > epoch + 1: # (a)/(c)
    toHashSet([curEpochBoundary])
  else:                                                               # (b)
    toHashSet([curEpochBoundary, epochs[nextEpochIdx]])

func nearSyncCommitteePeriod*(epoch: Epoch): Opt[uint64] =
  # https://github.com/ethereum/consensus-specs/blob/v1.5.0-alpha.10/specs/altair/validator.md#sync-committee-subnet-stability
  if epoch.is_sync_committee_period():
    return Opt.some 0'u64
  let epochsBefore =
    EPOCHS_PER_SYNC_COMMITTEE_PERIOD - epoch.since_sync_committee_period_start()
  if epochsBefore <= SYNC_COMMITTEE_SUBNET_COUNT:
    return Opt.some epochsBefore

  Opt.none(uint64)

func getSyncSubnets*(
    nodeHasPubkey: proc(pubkey: ValidatorPubKey):
      bool {.noSideEffect, raises: [].},
    syncCommittee: SyncCommittee): SyncnetBits =
  var res: SyncnetBits
  for i, pubkey in syncCommittee.pubkeys:
    if not nodeHasPubkey(pubkey):
      continue

    # https://github.com/ethereum/consensus-specs/blob/v1.6.0-alpha.0/specs/altair/validator.md#broadcast-sync-committee-message
    # The first quarter of the pubkeys map to subnet 0, the second quarter to
    # subnet 1, the third quarter to subnet 2 and the final quarter to subnet
    # 3.
    res.setBit(i div (SYNC_COMMITTEE_SIZE div SYNC_COMMITTEE_SUBNET_COUNT))
  res

# https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.0/specs/fulu/p2p-interface.md#new-data_column_sidecar_subnet_id
func getDataColumnSidecarTopic*(forkDigest: ForkDigest,
                                subnet_id: uint64): string =
  eth2Prefix(forkDigest) & "data_column_sidecar_" & $subnet_id & "/ssz_snappy"

# https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.3/specs/gloas/p2p-interface.md#new-compute_max_data_column_sidecar_size
func compute_max_data_column_sidecar_size*(cfg: RuntimeConfig): uint64 =
  ## Return the maximum size of a serialized ``DataColumnSidecar`` computed
  ## using the largest ``max_blobs_per_block`` value from the blob schedule,
  ## regardless of whether or not that is the current ``max_blobs_per_block``.
  var max_blobs = cfg.MAX_BLOBS_PER_BLOCK_ELECTRA
  for entry in cfg.BLOB_SCHEDULE:
    max_blobs = max(max_blobs, entry.MAX_BLOBS_PER_BLOCK)
  fixedPortionSize(gloas.DataColumnSidecar).uint64 +
  max_blobs * (fixedPortionSize(KzgCell) + fixedPortionSize(KzgProof)).uint64

# https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.0/specs/fulu/partial-columns/p2p-interface.md#partial-message-group-id
# When sending a partial message, the gossipsub group ID MUST be the SSZ encoded
# `PartialDataColumnGroupID` prefixed with a single version byte. The version
# byte MUST be `0x00`. Implementations MUST ignore unknown versions. Other
# versions may be defined later.
#
# Gloas modifies the container -- it gains `slot` -- but not the version byte.
const
  PARTIAL_DATA_COLUMN_GROUP_ID_VERSION* = 0x00'u8

  PARTIAL_DATA_COLUMN_GROUP_ID_LEN* =
    1 + fixedPortionSize(gloas.PartialDataColumnGroupID)

func encodePartialDataColumnGroupId*(
    group_id: gloas.PartialDataColumnGroupID): seq[byte] =
  var id = newSeqOfCap[byte](PARTIAL_DATA_COLUMN_GROUP_ID_LEN)
  id.add(PARTIAL_DATA_COLUMN_GROUP_ID_VERSION)
  id.add(SSZ.encode(group_id))
  id

func decodePartialDataColumnGroupId*(
    id: openArray[byte]): Result[gloas.PartialDataColumnGroupID, cstring] =
  if id.len != PARTIAL_DATA_COLUMN_GROUP_ID_LEN:
    return err("PartialDataColumnGroupID: unexpected length")
  # Implementations MUST ignore unknown versions.
  if id[0] != PARTIAL_DATA_COLUMN_GROUP_ID_VERSION:
    return err("PartialDataColumnGroupID: unsupported version")
  try:
    ok(SSZ.decode(id.toOpenArray(1, id.high), gloas.PartialDataColumnGroupID))
  except SerializationError:
    err("PartialDataColumnGroupID: malformed")
