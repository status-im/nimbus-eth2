# beacon_chain
# Copyright (c) 2021-2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

import
  std/[tables, os, sets, sequtils, strutils, uri, algorithm],
  results,
  stew/[assign2, base10, byteutils], stew/shims/macros,
  bearssl/rand, chronos, presto, presto/client as presto_client,
  chronicles, confutils,
  metrics, metrics/chronos_httpserver,
  ../spec/datatypes/[base, phase0, altair],
  ../spec/[eth2_merkleization, helpers, signatures, validator],
  ../spec/eth2_apis/[eth2_rest_serialization, rest_beacon_client,
                       dynamic_fee_recipients],
  ../consensus_object_pools/[block_pools_types, common_tools],
  ../validators/[keystore_management, validator_pool, slashing_protection,
                   validator_duties],
  ../[conf, beacon_clock, version, nimbus_binary_common, nimbus_rest_common]

from std/times import Time, toUnix, fromUnix, getTime

export
  os, sets, sequtils, chronos, chronicles, confutils, nimbus_binary_common,
  nimbus_rest_common, version, conf, tables, results, base10,
  byteutils, presto_client, eth2_rest_serialization, rest_beacon_client,
  phase0, altair, helpers, signatures, validator, eth2_merkleization,
  beacon_clock, keystore_management, slashing_protection, validator_pool,
  dynamic_fee_recipients, Time, toUnix, fromUnix, getTime, block_pools_types,
  base, metrics

const
  SYNC_TOLERANCE* = 4'u64
  SLOT_LOOKAHEAD* = 1.seconds
  HISTORICAL_DUTIES_EPOCHS* = 2'u64
  TIME_DELAY_FROM_SLOT* = 79.milliseconds
  SUBSCRIPTION_BUFFER_SLOTS* = 2'u64
    # `SUBSCRIPTION_BUFFER_SLOTS` depends on `AGGREGATION_PRE_COMPUTE_SLOTS` and
    # should not be bigger than this value. Otherwise beacon committee
    # subscription will not be able to properly calculate `is_aggregator` field.

  # https://github.com/ethereum/builder-specs/blob/v0.4.0/specs/bellatrix/validator.md#constants
  EPOCHS_BETWEEN_VALIDATOR_REGISTRATION* = 1

  ZeroTimeDiff* = TimeDiff(nanoseconds: 0'i64)

static: doAssert(high(ConsensusFork) == ConsensusFork.Heze,
          "Update OptionalForks constant!")
const
  OptionalForks* = {ConsensusFork.Gloas, ConsensusFork.Pq, ConsensusFork.Heze}
    ## When a new ConsensusFork is added and before this fork is activated on
    ## `mainnet`, it should be part of `OptionalForks`.
    ## In this case, the client will ignore missing <FORKNAME>_VERSION
    ## and <FORKNAME>_EPOCH constants from the data reported by BN via
    ## `/eth/v1/config/spec` API call.

type
  ServiceState* {.pure.} = enum
    Initialized, Running, Error, Closing, Closed

  RegistrationKind* {.pure.} = enum
    Cached, IncorrectTime, MissingIndex, MissingFee, MissingGasLimit,
    ErrorSignature, NoSignature

  PendingValidatorRegistration* = object
    registration*: SignedValidatorRegistrationV1
    future*: Future[SignatureResult]

  ClientServiceRef* = ref object of RootObj
    name*: string
    state*: ServiceState
    lifeFut*: Future[void].Raising([])
    client*: ValidatorClientRef

  DutiesServiceRef* = ref object of ClientServiceRef
    pollingAttesterDutiesTask*: Future[void]
    pollingPtcDutiesTask*: Future[void]
    pollingSyncDutiesTask*: Future[void]
    fillingSelectionProofsTask*: Future[void]
    pruneSlashingDatabaseTask*: Future[void]
    syncSubscriptionEpoch*: Opt[Epoch]
    lastSlashingEpoch*: Opt[Epoch]

  FallbackServiceRef* = ref object of ClientServiceRef
    changesEvent*: AsyncEvent

  ForkServiceRef* = ref object of ClientServiceRef

  AttestationServiceRef* = ref object of ClientServiceRef

  BlockServiceRef* = ref object of ClientServiceRef

  SyncCommitteeServiceRef* = ref object of ClientServiceRef

  PayloadAttestationServiceRef* = ref object of ClientServiceRef

  DoppelgangerServiceRef* = ref object of ClientServiceRef
    enabled*: bool

  DutyAndProof* = object
    epoch*: Epoch
    dependentRoot*: Eth2Digest
    data*: RestAttesterDuty
    slotSig*: Opt[ValidatorSig]
    isAggregator*: bool
      ## `is_aggregator` of a PQ duty: the beacon node selects the
      ## aggregators, without a selection proof

  SyncCommitteeDuty* = RestSyncCommitteeDuty

  SyncCommitteeSubscriptionInfo* = object
    validator_index*: ValidatorIndex
    validator_sync_committee_indices*: seq[IndexInSyncCommittee]

  ProposerTask* = object
    duty*: RestProposerDuty
    proposeFut*: Future[void]
    randaoFut*: Future[void]

  ProposedData* = object
    epoch*: Epoch
    dependentRoot*: Eth2Digest
    duties*: seq[ProposerTask]

  PtcDuties* = object
    dependentRoot*: Eth2Digest
    duties*: seq[RestPtcDuty]

  BeaconNodeRole* {.pure.} = enum
    Duties,
    AttestationData, AttestationPublish,
    AggregatedData, AggregatedPublish,
    BlockProposalData, BlockProposalPublish,
    SyncCommitteeData, SyncCommitteePublish,
    PayloadAttestationData, PayloadAttestationPublish,
    NoTimeCheck

  RestBeaconNodeFeature* {.pure.} = enum
    NoNimbusExtensions, ## BN does not support Nimbus Extensions

  TimeOffset* = object
    value: int64

  BeaconNodeServer* = object
    client*: RestClientRef
    uri*: Uri
    endpoint*: string
    config*: VCRuntimeConfig
    ident*: Opt[string]
    genesis*: Opt[RestGenesis]
    syncInfo*: Opt[RestSyncInfo]
    status*: RestBeaconNodeStatus
    features*: set[RestBeaconNodeFeature]
    roles*: set[BeaconNodeRole]
    logIdent*: string
    index*: int
    timeOffset*: Opt[TimeOffset]

  EpochSelectionProof* = object
    signatures*: array[SLOTS_PER_EPOCH.int, Opt[ValidatorSig]]
    sync_committee_index*: IndexInSyncCommittee

  SyncCommitteeSelectionProof* = seq[EpochSelectionProof]

  EpochDuties* = object
    duties*: Table[Epoch, DutyAndProof]

  SyncPeriodDuties* = object
    duties*: Table[SyncCommitteePeriod, SyncCommitteeDuty]

  SyncCommitteeProofs* = object
    proofs*: Table[ValidatorPubKey, SyncCommitteeSelectionProof]

  RestBeaconNodeStatus* {.pure.} = enum
    Invalid,            ## BN address is invalid.
    Noname,             ## BN address could not be resolved yet.
    Offline,            ## BN is offline.
    Online,             ## BN is online, passed checkOnline() check.
    Incompatible,       ## BN configuration is NOT compatible with VC.
    Compatible,         ## BN configuration is compatible with VC configuration.
    NotSynced,          ## BN is not in sync.
    OptSynced,          ## BN is optimistically synced (EL is not in sync).
    Synced,             ## BN and EL are synced.
    UnexpectedCode,     ## BN sends unexpected/incorrect HTTP status code .
    UnexpectedResponse, ## BN sends unexpected/incorrect response.
    BrokenClock,        ## BN wall clock is broken or has significan offset.
    InternalError       ## BN reports internal error.

  FnKind* {.pure.} = enum
    getProposerDuties
    getAttesterDuties
    getSyncCommitteeDuties
    getHeadBlockRoot
    getValidators
    produceAttestationData
    submitPoolAttestations
    getAggregatedAttestation
    publishAggregateAndProofs
    produceBlock
    publishBlock
    publishBlindedBlock
    produceSyncCommitteeContribution
    submitPoolSyncCommitteeSignature
    publishContributionAndProofs
    submitBeaconCommitteeSelections
    submitSyncCommitteeSelections
    producePayloadAttestationData
    submitPoolPayloadAttestations

  VCBeaconNodeMode* = array[int(high(FnKind)) + 1, ApiStrategyKind]

  BeaconNodesCounters* = object
    data*: array[int(high(RestBeaconNodeStatus)) + 1, int]

  BeaconNodeServerRef* = ref BeaconNodeServer

  AttesterMap* = Table[ValidatorPubKey, EpochDuties]
  SyncCommitteeDutiesMap* = Table[ValidatorPubKey, SyncPeriodDuties]
  ProposerMap* = Table[Epoch, ProposedData]
  SyncCommitteeProofsMap* = Table[Epoch, SyncCommitteeProofs]
  PtcDutiesMap* = Table[Epoch, PtcDuties]

  DoppelgangerStatus* {.pure.} = enum
    None, Checking, Passed

  DoppelgangerAttempt* {.pure.} = enum
    None, Failure, SuccessTrue, SuccessFalse

  BlockWaiter* = object
    future*: Future[seq[Eth2Digest]]
    count*: int

  BlockDataItem* = object
    blocks: seq[Eth2Digest]
    waiters*: seq[BlockWaiter]

  PayloadDataItem* = object
    available*: bool
    waiters*: seq[Future[void].Raising([CancelledError])]

  ValidatorClient* = object
    config*: ValidatorClientConf
    metricsServer*: Opt[MetricsHttpServerRef]
    beaconNodes*: seq[BeaconNodeServerRef]
    fallbackService*: FallbackServiceRef
    forkService*: ForkServiceRef
    dutiesService*: DutiesServiceRef
    attestationService*: AttestationServiceRef
    blockService*: BlockServiceRef
    syncCommitteeService*: SyncCommitteeServiceRef
    payloadAttestationService*: PayloadAttestationServiceRef
    doppelgangerService*: DoppelgangerServiceRef
    runSlotLoopFut*: Future[void].Raising([CancelledError])
    runKeystoreCachePruningLoopFut*: Future[void]
    sigintHandleFut*: Future[void]
    sigtermHandleFut*: Future[void]
    keymanagerHost*: ref KeymanagerHost
    keymanagerServer*: RestServerRef
    keystoreCache*: KeystoreCacheRef
    beaconClock*: BeaconClock
    attachedValidators*: ref ValidatorPool
    forks*: seq[Fork]
    forkConfig*: Opt[VCForkConfig]
    preGenesisEvent*: AsyncEvent
    genesisEvent*: AsyncEvent
    forksAvailable*: AsyncEvent
    nodesAvailable*: AsyncEvent
    indicesAvailable*: AsyncEvent
    doppelExit*: AsyncEvent
    attesterDutiesInvalidationEvent*: AsyncEvent
    proposerDutiesInvalidationEvent*: AsyncEvent
    syncDutiesInvalidationEvent*: AsyncEvent
    ptcDutiesInvalidationEvent*: AsyncEvent
    attesterDependentRoots*: Table[Epoch, Eth2Digest]
    proposerDependentRoots*: Table[Epoch, Eth2Digest]
    attesters*: AttesterMap
    proposers*: ProposerMap
    ptcDuties*: PtcDutiesMap
    syncCommitteeDuties*: SyncCommitteeDutiesMap
    syncCommitteeProofs*: SyncCommitteeProofsMap
    timeParams*: TimeParams
    beaconGenesis*: RestGenesis
    proposerTasks*: Table[Slot, seq[ProposerTask]]
    sentProposerPreferences*: array[2, HashSet[(uint64, Slot)]]
    dynamicFeeRecipientsStore*: ref DynamicFeeRecipientsStore
    blocksSeen*: Table[Slot, BlockDataItem]
    rootsSeen*: Table[Eth2Digest, Slot]
    payloadsSeen*: Table[Slot, PayloadDataItem]
    pqUnsupportedLogged*: HashSet[ValidatorPubKey]
      ## Validators that were reported not to be able to sign for the PQ fork
    pqSeedSourceLogged*: bool
      ## Whether an unusable `--pq-seed-mnemonic-file` was reported
    pqUnregisteredLogged*: bool
      ## Whether local validators without a PQ key in the registry were
      ## reported
    pqArtifactsFetched*: bool
      ## Whether the files of `--vrf-state-url` and `--xmss-cache-url` were
      ## looked at for the first local validators
    pqVrfTreeStates*: seq[byte]
      ## The file of `--vrf-state-url`, kept for validators added later
    pqVrfRetryAt*: Moment
    pqVrfRetryPause*: Duration
      ## When to download the file of `--vrf-state-url` again, which failed,
      ## and the pause before that
    pqLeavesAheadEpoch*: Opt[Epoch]
      ## Epoch the XMSS bottom trees were last built ahead of
    processingDelay*: Opt[Duration]
    finalizedEpoch*: Opt[Epoch]
    rng*: ref HmacDrbgContext

  ApiStrategyKind* {.pure.} = enum
    Priority, Best, First

  ApiFailure* {.pure.} = enum
    Communication, Invalid, NotFound, OptSynced, NotSynced, Internal,
    NotImplemented, UnexpectedCode, UnexpectedResponse, UnsupportedContentType,
    NoError

  ApiNodeFailure* = object
    node*: BeaconNodeServerRef
    request*: string
    strategy*: Opt[ApiStrategyKind]
    failure*: ApiFailure
    status*: Opt[int]
    reason*: string

  ValidatorClientRef* = ref ValidatorClient

  ValidatorClientError* = object of CatchableError
  ValidatorApiError* = object of ValidatorClientError
    data*: seq[ApiNodeFailure]

const
  DefaultDutyAndProof* = DutyAndProof(epoch: FAR_FUTURE_EPOCH)
  DefaultSyncCommitteeDuty* = SyncCommitteeDuty()
  AllBeaconNodeRoles* = {
    BeaconNodeRole.Duties,
    BeaconNodeRole.AttestationData,
    BeaconNodeRole.AttestationPublish,
    BeaconNodeRole.AggregatedData,
    BeaconNodeRole.AggregatedPublish,
    BeaconNodeRole.BlockProposalData,
    BeaconNodeRole.BlockProposalPublish,
    BeaconNodeRole.SyncCommitteeData,
    BeaconNodeRole.SyncCommitteePublish,
    BeaconNodeRole.PayloadAttestationData,
    BeaconNodeRole.PayloadAttestationPublish
  }
    ## AllBeaconNodeRoles missing BeaconNodeRole.NoTimeCheck, because timecheks
    ## are enabled by default.

  AllBeaconNodeStatuses* = {
    RestBeaconNodeStatus.Invalid,
    RestBeaconNodeStatus.Noname,
    RestBeaconNodeStatus.Offline,
    RestBeaconNodeStatus.Online,
    RestBeaconNodeStatus.Incompatible,
    RestBeaconNodeStatus.Compatible,
    RestBeaconNodeStatus.NotSynced,
    RestBeaconNodeStatus.OptSynced,
    RestBeaconNodeStatus.Synced,
    RestBeaconNodeStatus.UnexpectedCode,
    RestBeaconNodeStatus.UnexpectedResponse,
    RestBeaconNodeStatus.BrokenClock,
    RestBeaconNodeStatus.InternalError
  }

  ResolvedBeaconNodeStatuses* = {
    RestBeaconNodeStatus.Offline,
    RestBeaconNodeStatus.Online,
    RestBeaconNodeStatus.Incompatible,
    RestBeaconNodeStatus.Compatible,
    RestBeaconNodeStatus.NotSynced,
    RestBeaconNodeStatus.OptSynced,
    RestBeaconNodeStatus.Synced,
    RestBeaconNodeStatus.UnexpectedCode,
    RestBeaconNodeStatus.UnexpectedResponse,
    RestBeaconNodeStatus.BrokenClock,
    RestBeaconNodeStatus.InternalError
  }

  BestScoreMode* = VCBeaconNodeMode([
    ApiStrategyKind.First,     # getProposerDuties
    ApiStrategyKind.First,     # getAttesterDuties
    ApiStrategyKind.First,     # getSyncCommitteeDuties
    ApiStrategyKind.Best,      # getHeadBlockRoot
    ApiStrategyKind.First,     # getValidators
    ApiStrategyKind.Best,      # produceAttestationData
    ApiStrategyKind.First,     # submitPoolAttestations
    ApiStrategyKind.Best,      # getAggregatedAttestation
    ApiStrategyKind.First,     # publishAggregateAndProofs
    ApiStrategyKind.Best,      # produceBlock
    ApiStrategyKind.First,     # publishBlock
    ApiStrategyKind.First,     # publishBlindedBlock
    ApiStrategyKind.Best,      # produceSyncCommitteeContribution
    ApiStrategyKind.First,     # submitPoolSyncCommitteeSignature
    ApiStrategyKind.First,     # publishContributionAndProofs
    ApiStrategyKind.Best,      # submitBeaconCommitteeSelections
    ApiStrategyKind.Best,      # submitSyncCommitteeSelections
    ApiStrategyKind.First,     # producePayloadAttestationData
    ApiStrategyKind.First,     # submitPoolPayloadAttestations
  ])

  FallbackMode* = VCBeaconNodeMode([
    ApiStrategyKind.Priority,  # getProposerDuties
    ApiStrategyKind.Priority,  # getAttesterDuties
    ApiStrategyKind.Priority,  # getSyncCommitteeDuties
    ApiStrategyKind.Priority,  # getHeadBlockRoot
    ApiStrategyKind.Priority,  # getValidators
    ApiStrategyKind.Priority,  # produceAttestationData
    ApiStrategyKind.Priority,  # submitPoolAttestations
    ApiStrategyKind.Priority,  # getAggregatedAttestation
    ApiStrategyKind.Priority,  # publishAggregateAndProofs
    ApiStrategyKind.Priority,  # produceBlock
    ApiStrategyKind.Priority,  # publishBlock
    ApiStrategyKind.Priority,  # publishBlindedBlock
    ApiStrategyKind.Priority,  # produceSyncCommitteeContribution
    ApiStrategyKind.Priority,  # submitPoolSyncCommitteeSignature
    ApiStrategyKind.Priority,  # publishContributionAndProofs
    ApiStrategyKind.Priority,  # submitBeaconCommitteeSelections
    ApiStrategyKind.Priority,  # submitSyncCommitteeSelections
    ApiStrategyKind.Priority,  # producePayloadAttestationData
    ApiStrategyKind.Priority   # submitPoolPayloadAttestations
  ])

template `[]`*(vcs: VCBeaconNodeMode, index: FnKind): ApiStrategyKind =
  vcs[int(index)]

func SlotDuration*(vc: ValidatorClientRef): Duration =
  vc.timeParams.SLOT_DURATION

func SlotDurationSoft*(vc: ValidatorClientRef): Duration =
  vc.SlotDuration div 2

func BlockProposalDurationSoft*(vc: ValidatorClientRef): Duration =
  vc.SlotDuration div 6

func AttestationToAggregationDuration*(vc: ValidatorClientRef): Duration =
  nanoseconds(vc.timeParams.aggregateSlotOffset.nanoseconds) -
  nanoseconds(vc.timeParams.attestationSlotOffset.nanoseconds)

func AttestationToAggregationDurationSoft*(vc: ValidatorClientRef): Duration =
  vc.AttestationToAggregationDuration div 2

func AggregationToSlotEndDuration*(vc: ValidatorClientRef): Duration =
  vc.timeParams.SLOT_DURATION -
  nanoseconds(vc.timeParams.aggregateSlotOffset.nanoseconds)

func AggregationToSlotEndDurationSoft*(vc: ValidatorClientRef): Duration =
  vc.AggregationToSlotEndDuration div 2

func SyncContributionToSlotEndDuration*(vc: ValidatorClientRef): Duration =
  vc.timeParams.SLOT_DURATION -
  nanoseconds(vc.timeParams.syncContributionSlotOffset.nanoseconds)

func SyncContributionToSlotEndDurationSoft*(vc: ValidatorClientRef): Duration =
  vc.SyncContributionToSlotEndDuration div 2

func PayloadAttestationToSlotEndDuration*(vc: ValidatorClientRef): Duration =
  vc.timeParams.SLOT_DURATION -
  nanoseconds(vc.timeParams.payloadAttestationSlotOffset.nanoseconds)

func PayloadAttestationToSlotEndDurationSoft*(vc: ValidatorClientRef): Duration =
  vc.PayloadAttestationToSlotEndDuration div 2

proc `$`*(to: TimeOffset): string =
  if to.value < 0:
    "-" & $chronos.nanoseconds(-to.value)
  else:
    $chronos.nanoseconds(to.value)

chronicles.formatIt(TimeOffset):
  $it

chronicles.formatIt(Opt[TimeOffset]):
  if it.isSome(): $(it.get()) else: "<unknown>"

chronicles.expandIt(Opt[RestSyncInfo]):
  last_head_slot =
    if it.isSome(): $(it.get().head_slot) else: "unavailable"
  last_sync_distance =
    if it.isSome(): $(it.get().sync_distance) else: "unavailable"
  last_optimistic =
    if it.isSome(): $(it.get().is_optimistic.get(false)) else: "unavailable"

proc `$`*(roles: set[BeaconNodeRole]): string =
  if card(roles) > 0:
    if roles != AllBeaconNodeRoles:
      var res: seq[string]
      if BeaconNodeRole.Duties in roles:
        res.add("duties")
      if BeaconNodeRole.AttestationData in roles:
        res.add("attestation-data")
      if BeaconNodeRole.AttestationPublish in roles:
        res.add("attestation-publish")
      if BeaconNodeRole.AggregatedData in roles:
        res.add("aggregated-data")
      if BeaconNodeRole.AggregatedPublish in roles:
        res.add("aggregated-publish")
      if BeaconNodeRole.BlockProposalData in roles:
        res.add("block-data")
      if BeaconNodeRole.BlockProposalPublish in roles:
        res.add("block-publish")
      if BeaconNodeRole.SyncCommitteeData in roles:
        res.add("sync-data")
      if BeaconNodeRole.SyncCommitteePublish in roles:
        res.add("sync-publish")
      if BeaconNodeRole.PayloadAttestationData in roles:
        res.add("payload-attestation-data")
      if BeaconNodeRole.PayloadAttestationPublish in roles:
        res.add("payload-attestation-publish")
      if BeaconNodeRole.NoTimeCheck in roles:
        res.add("no-timecheck")
      res.join(",")
    else:
      "{all}"
  else:
    "{}"

proc `$`*(status: RestBeaconNodeStatus): string =
  case status
  of RestBeaconNodeStatus.Invalid: "invalid-address"
  of RestBeaconNodeStatus.Noname: "dns-error"
  of RestBeaconNodeStatus.Offline: "offline"
  of RestBeaconNodeStatus.Online: "online"
  of RestBeaconNodeStatus.Incompatible: "incompatible"
  of RestBeaconNodeStatus.Compatible: "compatible"
  of RestBeaconNodeStatus.NotSynced: "bn-unsynced"
  of RestBeaconNodeStatus.OptSynced: "el-unsynced"
  of RestBeaconNodeStatus.Synced: "synced"
  of RestBeaconNodeStatus.UnexpectedCode: "unexpected code"
  of RestBeaconNodeStatus.UnexpectedResponse: "unexpected data"
  of RestBeaconNodeStatus.InternalError: "internal error"
  of RestBeaconNodeStatus.BrokenClock: "broken clock"

proc `$`*(failure: ApiFailure): string =
  case failure
  of ApiFailure.Communication: "communication"
  of ApiFailure.Invalid: "invalid-request"
  of ApiFailure.NotFound: "not-found"
  of ApiFailure.NotSynced: "not-synced"
  of ApiFailure.OptSynced: "opt-synced"
  of ApiFailure.Internal: "internal-issue"
  of ApiFailure.NotImplemented: "not-implemented"
  of ApiFailure.UnexpectedCode: "unexpected-code"
  of ApiFailure.UnexpectedResponse: "unexpected-data"
  of ApiFailure.UnsupportedContentType: "unsupported-content-type"
  of ApiFailure.NoError: "status-update"

proc getNodeCounts*(vc: ValidatorClientRef): BeaconNodesCounters =
  var res = BeaconNodesCounters()
  for node in vc.beaconNodes: inc(res.data[int(node.status)])
  res

proc hash*(f: ApiNodeFailure): Hash =
  hash(f.failure)

proc toString*(strategy: ApiStrategyKind): string =
  case strategy
  of ApiStrategyKind.First:
    "first"
  of ApiStrategyKind.Best:
    "best"
  of ApiStrategyKind.Priority:
    "priority"

func getFailureReason*(failure: ApiNodeFailure): string =
  let status =
    if failure.status.isSome():
      Base10.toString(uint32(failure.status.get()))
    else:
      "n/a"
  let request =
    if failure.strategy.isSome():
      failure.request & "(" & failure.strategy.get().toString() & ")"
    else:
      failure.request & "()"
  [failure.reason, status, request, $failure.failure].join(";")

proc getFailureReason*(exc: ref ValidatorApiError): string =
  let
    errors = exc[].data
    errorsCount = len(errors)

  if errorsCount > 1:
    let distinctErrors =
      block:
        var res: seq[ApiNodeFailure]
        for item in errors.toHashSet().items():
          res.add(item)
        res
    if len(distinctErrors) > 1:
      # If we have many unique errors, we going to report only failures,
      # full reasons could be obtained via previosly made log statements.
      "[" & distinctErrors.mapIt($it.failure).join(",") & "]"
    else:
      getFailureReason(distinctErrors[0])
  elif errorsCount == 1:
    getFailureReason(errors[0])
  else:
    exc.msg

proc shortLog*(roles: set[BeaconNodeRole]): string =
  var r = "AGBSPDT"
  if BeaconNodeRole.AttestationData in roles:
    if BeaconNodeRole.AttestationPublish in roles: r[0] = 'A' else: r[0] = 'a'
  else:
    if BeaconNodeRole.AttestationPublish in roles: r[0] = '+' else: r[0] = '-'
  if BeaconNodeRole.AggregatedData in roles:
    if BeaconNodeRole.AggregatedPublish in roles: r[1] = 'G' else: r[1] = 'g'
  else:
    if BeaconNodeRole.AggregatedPublish in roles: r[1] = '+' else: r[1] = '-'
  if BeaconNodeRole.BlockProposalData in roles:
    if BeaconNodeRole.BlockProposalPublish in roles: r[2] = 'B' else: r[2] = 'b'
  else:
    if BeaconNodeRole.BlockProposalPublish in roles: r[2] = '+' else: r[2] = '-'
  if BeaconNodeRole.SyncCommitteeData in roles:
    if BeaconNodeRole.SyncCommitteePublish in roles:
      r[3] = 'S' else: r[3] = 's'
  else:
    if BeaconNodeRole.SyncCommitteePublish in roles:
      r[3] = '+' else: r[3] = '-'
  if BeaconNodeRole.PayloadAttestationData in roles:
    if BeaconNodeRole.PayloadAttestationPublish in roles:
      r[4] = 'P' else: r[4] = 'p'
  else:
    if BeaconNodeRole.PayloadAttestationPublish in roles:
      r[4] = '+' else: r[4] = '-'
  if BeaconNodeRole.Duties in roles: r[5] = 'D' else: r[5] = '-'
  if BeaconNodeRole.NoTimeCheck notin roles: r[6] = 'T' else: r[6] = '-'
  r

proc `$`*(bn: BeaconNodeServerRef): string =
  if bn.ident.isSome():
    bn.logIdent & "[" & bn.ident.get() & "]"
  else:
    bn.logIdent

proc validatorLog*(key: ValidatorPubKey,
                   index: ValidatorIndex): string =
  var res = shortLog(key)
  res.add('@')
  res.add(Base10.toString(uint64(index)))
  res

proc validatorLog*(validator: AttachedValidator): string =
  var res = shortLog(validator)
  res.add('@')
  if validator.index.isSome():
    res.add(Base10.toString(uint64(validator.index.get())))
  else:
    res.add("<missing>")
  res

chronicles.expandIt(BeaconNodeServerRef):
  node = $it
  node_index = it.index
  node_roles = shortLog(it.roles)

chronicles.expandIt(RestAttesterDuty):
  pubkey = shortLog(it.pubkey)
  slot = it.slot
  validator_index = it.validator_index
  committee_index = it.committee_index
  committee_length = it.committee_length
  committees_at_slot = it.committees_at_slot
  validator_committee_index = it.validator_committee_index

chronicles.expandIt(SyncCommitteeDuty):
  pubkey = shortLog(it.pubkey)
  validator_index = it.validator_index
  validator_sync_committee_indices = it.validator_sync_committee_indices

func parseConfigValue[T: uint16 | uint64](_: typedesc[T], str: string): Opt[T] =
  let res = Base10.decode(T, str).valueOr:
    return Opt.none T
  Opt.some res

func parseConfigValue[T: DomainType](_: typedesc[T], str: string): Opt[T] =
  try:
    var res: DomainType
    hexToByteArrayStrict(str, distinctBase(res))
    Opt.some res
  except ValueError:
    Opt.none T

func equals*[T](info: VCRuntimeConfig, name: string, check: T): bool =
  let str = info.getOrDefault(name, "missing")
  if str == "missing": return false
  let value = T.parseConfigValue(str).valueOr:
    return false
  value == check

func equals*(info: VCRuntimeConfig, name: string, check: Epoch): bool =
  info.equals(name, uint64(check))

func checkConfig*(c: VCRuntimeConfig): bool =
  c.equals("MAX_VALIDATORS_PER_COMMITTEE", MAX_VALIDATORS_PER_COMMITTEE) and
  c.equals("SLOTS_PER_EPOCH", SLOTS_PER_EPOCH) and
  c.equals("EPOCHS_PER_ETH1_VOTING_PERIOD", EPOCHS_PER_ETH1_VOTING_PERIOD) and
  c.equals("SLOTS_PER_HISTORICAL_ROOT", SLOTS_PER_HISTORICAL_ROOT) and
  c.equals("EPOCHS_PER_HISTORICAL_VECTOR", EPOCHS_PER_HISTORICAL_VECTOR) and
  c.equals("EPOCHS_PER_SLASHINGS_VECTOR", EPOCHS_PER_SLASHINGS_VECTOR) and
  c.equals("HISTORICAL_ROOTS_LIMIT", HISTORICAL_ROOTS_LIMIT) and
  c.equals("VALIDATOR_REGISTRY_LIMIT", VALIDATOR_REGISTRY_LIMIT) and
  c.equals("MAX_PROPOSER_SLASHINGS", MAX_PROPOSER_SLASHINGS) and
  c.equals("MAX_ATTESTER_SLASHINGS", MAX_ATTESTER_SLASHINGS) and
  c.equals("MAX_ATTESTATIONS", MAX_ATTESTATIONS) and
  c.equals("MAX_DEPOSITS", MAX_DEPOSITS) and
  c.equals("MAX_VOLUNTARY_EXITS", MAX_VOLUNTARY_EXITS) and
  c.equals("DOMAIN_BEACON_PROPOSER", DOMAIN_BEACON_PROPOSER) and
  c.equals("DOMAIN_BEACON_ATTESTER", DOMAIN_BEACON_ATTESTER) and
  c.equals("DOMAIN_RANDAO", DOMAIN_RANDAO) and
  c.equals("DOMAIN_DEPOSIT", DOMAIN_DEPOSIT) and
  c.equals("DOMAIN_VOLUNTARY_EXIT", DOMAIN_VOLUNTARY_EXIT) and
  c.equals("DOMAIN_SELECTION_PROOF", DOMAIN_SELECTION_PROOF) and
  c.equals("DOMAIN_AGGREGATE_AND_PROOF", DOMAIN_AGGREGATE_AND_PROOF) and
  c.hasKey("ALTAIR_FORK_VERSION") and c.hasKey("ALTAIR_FORK_EPOCH") and
  not(c.equals("ALTAIR_FORK_EPOCH", FAR_FUTURE_EPOCH))

func checkConfig*(c: VCRuntimeConfig, timeParams: TimeParams): bool =
  c.checkConfig and (
    # If SLOT_DURATION_MS is present, it has to match local config
    not c.hasKey("SLOT_DURATION_MS") or
    c.equals("SLOT_DURATION_MS", timeParams.SLOT_DURATION.milliseconds.uint64)
  ) and (
    # If SECONDS_PER_SLOT is present, it has to match local config
    not c.hasKey("SECONDS_PER_SLOT") or
    c.equals("SECONDS_PER_SLOT", timeParams.SLOT_DURATION.seconds.uint64)
  ) and (
    # If defaults are used, local config must also use defaults
    (c.hasKey("SLOT_DURATION_MS") or c.hasKey("SECONDS_PER_SLOT")) or
    timeParams.SLOT_DURATION == defaultRuntimeConfig.timeParams.SLOT_DURATION
  )

func getTimeParams*(c: VCRuntimeConfig): Opt[TimeParams] =
  let SLOT_DURATION =
    if c.hasKey("SLOT_DURATION_MS"):
      let rawValue = ? uint64.parseConfigValue(
        c.getOrDefault("SLOT_DURATION_MS", "missing"))
      if rawValue > Duration.high.milliseconds.uint64:
        return Opt.none TimeParams
      milliseconds(rawValue.int64)
    elif c.hasKey("SECONDS_PER_SLOT"):
      let rawValue = ? uint64.parseConfigValue(
        c.getOrDefault("SECONDS_PER_SLOT", "missing"))
      if rawValue > Duration.high.seconds.uint64:
        return Opt.none TimeParams
      seconds(rawValue.int64)
    else:
      defaultRuntimeConfig.timeParams.SLOT_DURATION

  template parseBps(key: static[string]): uint16 =
    const defaultStr = Base10.toString(
      defaultRuntimeConfig.timeParams.field(key))
    ? uint16.parseConfigValue(c.getOrDefault(key, defaultStr))

  debugGloasComment "when all BNs have synchronized to post-5414 PAYLOAD_DUE_BPS, parse it again"
  let res = Opt.some TimeParams(
    SLOT_DURATION: SLOT_DURATION,
    PROPOSER_REORG_CUTOFF_BPS: parseBps "PROPOSER_REORG_CUTOFF_BPS",
    ATTESTATION_DUE_BPS: parseBps "ATTESTATION_DUE_BPS",
    AGGREGATE_DUE_BPS: parseBps "AGGREGATE_DUE_BPS",
    SYNC_MESSAGE_DUE_BPS: parseBps "SYNC_MESSAGE_DUE_BPS",
    CONTRIBUTION_DUE_BPS: parseBps "CONTRIBUTION_DUE_BPS",
    ATTESTATION_DUE_BPS_GLOAS: parseBps "ATTESTATION_DUE_BPS_GLOAS",
    AGGREGATE_DUE_BPS_GLOAS: parseBps "AGGREGATE_DUE_BPS_GLOAS",
    SYNC_MESSAGE_DUE_BPS_GLOAS: parseBps "SYNC_MESSAGE_DUE_BPS_GLOAS",
    CONTRIBUTION_DUE_BPS_GLOAS: parseBps "CONTRIBUTION_DUE_BPS_GLOAS",
    # Ignore pre-https://github.com/ethereum/consensus-specs/pull/5414
    # PAYLOAD_DUE_BPS values from Lighthouse 8.2.2 and Caplin
    PAYLOAD_DUE_BPS: defaultRuntimeConfig.timeParams.PAYLOAD_DUE_BPS,
    PAYLOAD_ATTESTATION_DUE_BPS: parseBps "PAYLOAD_ATTESTATION_DUE_BPS",
    AGGREGATION_CUTOFF_BPS: parseBps "AGGREGATION_CUTOFF_BPS",
    AGGREGATE_DUE_BPS_PQ: parseBps "AGGREGATE_DUE_BPS_PQ",
    AGGREGATOR_DELAY_BPS: parseBps "AGGREGATOR_DELAY_BPS")
  if not res.get.isValid:
    return Opt.none TimeParams
  res

proc updateStatus*(node: BeaconNodeServerRef,
                   status: RestBeaconNodeStatus,
                   failure: ApiNodeFailure) =
  logScope:
    node = node

  case status
  of RestBeaconNodeStatus.Invalid:
    if node.status != status:
      warn "Beacon node could not be used"
      node.status = status
  of RestBeaconNodeStatus.Noname:
    if node.status != status:
      warn "Beacon node address cannot be resolved"
      node.status = status
  of RestBeaconNodeStatus.Offline:
    if node.status != status:
      if node.status in {RestBeaconNodeStatus.Invalid,
                         RestBeaconNodeStatus.Noname}:
        notice "Beacon node address has been resolved"
        node.status = status
      else:
        warn "Beacon node down", reason = failure.getFailureReason()
        node.status = status
  of RestBeaconNodeStatus.Online:
    if node.status != status:
      let version = if node.ident.isSome(): node.ident.get() else: "<missing>"
      notice "Beacon node is online", agent_version = version
      node.status = status
  of RestBeaconNodeStatus.Incompatible:
    if node.status != status:
      warn "Beacon node has incompatible configuration",
           reason = failure.getFailureReason()
      node.status = status
  of RestBeaconNodeStatus.Compatible:
    if node.status != status:
      notice "Beacon node is compatible"
      node.status = status
  of RestBeaconNodeStatus.NotSynced:
    if node.status notin {RestBeaconNodeStatus.NotSynced,
                          RestBeaconNodeStatus.OptSynced}:
      warn "Beacon node not in sync",
        sync_info = node.syncInfo, reason = failure.getFailureReason()
      node.status = status
  of RestBeaconNodeStatus.OptSynced:
    if node.status != status:
      notice "Beacon node optimistically synced (Execution client not in sync)",
        sync_info = node.syncInfo, reason = failure.getFailureReason()
      node.status = status
  of RestBeaconNodeStatus.Synced:
    if node.status != status:
      notice "Beacon node is in sync",
        sync_info = node.syncInfo
      node.status = status
  of RestBeaconNodeStatus.UnexpectedResponse:
    if node.status != status:
      error "Beacon node provides unexpected response",
            reason = failure.getFailureReason()
      node.status = status
  of RestBeaconNodeStatus.UnexpectedCode:
    if node.status != status:
      error "Beacon node provides unexpected status code",
            reason = failure.getFailureReason()
      node.status = status
  of RestBeaconNodeStatus.InternalError:
    if node.status != status:
      warn "Beacon node reports internal error",
           reason = failure.getFailureReason()
      node.status = status
  of RestBeaconNodeStatus.BrokenClock:
    if node.status != status:
      warn "Beacon node's clock is out of order, (beacon node is unusable)"
      node.status = status

proc stop*(csr: ClientServiceRef) {.async: (raises: []).} =
  debug "Stopping service", service = csr.name
  if csr.state == ServiceState.Running:
    csr.state = ServiceState.Closing
    if not(csr.lifeFut.finished()):
      await csr.lifeFut.cancelAndWait()
    csr.state = ServiceState.Closed
    debug "Service stopped", service = csr.name

proc isDefault*(dap: DutyAndProof): bool =
  dap.epoch == FAR_FUTURE_EPOCH

proc isDefault*(prd: ProposedData): bool =
  prd.epoch == FAR_FUTURE_EPOCH

proc isDefault*(scd: SyncCommitteeDuty): bool =
  len(scd.validator_sync_committee_indices) == 0

proc parseRoles*(data: string): Result[set[BeaconNodeRole], cstring] =
  var res: set[BeaconNodeRole]
  if len(data) == 0:
    return ok(AllBeaconNodeRoles)
  let parts = data.split("roles=")
  if (len(parts) != 2) or (len(parts[0]) != 0):
    return err("Invalid beacon node roles string")
  let sroles = parts[1].split(",")
  for srole in sroles:
    case toLower(strip(srole))
    of "":
      discard
    of "all":
      res.incl(AllBeaconNodeRoles)
    of "attestation":
      res.incl({BeaconNodeRole.AttestationData,
                BeaconNodeRole.AttestationPublish})
    of "block":
      res.incl({BeaconNodeRole.BlockProposalData,
                BeaconNodeRole.BlockProposalPublish})
    of "aggregated":
      res.incl({BeaconNodeRole.AggregatedData,
                BeaconNodeRole.AggregatedPublish})
    of "sync":
      res.incl({BeaconNodeRole.SyncCommitteeData,
                BeaconNodeRole.SyncCommitteePublish})
    of "payload-attestation":
      res.incl({BeaconNodeRole.PayloadAttestationData,
                BeaconNodeRole.PayloadAttestationPublish})
    of "attestation-data":
      res.incl(BeaconNodeRole.AttestationData)
    of "attestation-publish":
      res.incl(BeaconNodeRole.AttestationPublish)
    of "aggregated-data":
      res.incl(BeaconNodeRole.AggregatedData)
    of "aggregated-publish":
      res.incl(BeaconNodeRole.AggregatedPublish)
    of "block-data":
      res.incl(BeaconNodeRole.BlockProposalData)
    of "block-publish":
      res.incl(BeaconNodeRole.BlockProposalPublish)
    of "sync-data":
      res.incl(BeaconNodeRole.SyncCommitteeData)
    of "sync-publish":
      res.incl(BeaconNodeRole.SyncCommitteePublish)
    of "payload-attestation-data":
      res.incl(BeaconNodeRole.PayloadAttestationData)
    of "payload-attestation-publish":
      res.incl(BeaconNodeRole.PayloadAttestationPublish)
    of "data":
      res.incl({BeaconNodeRole.AttestationData,
                BeaconNodeRole.AggregatedData,
                BeaconNodeRole.BlockProposalData,
                BeaconNodeRole.SyncCommitteeData,
                BeaconNodeRole.PayloadAttestationData})
    of "publish":
      res.incl({BeaconNodeRole.AttestationPublish,
                BeaconNodeRole.AggregatedPublish,
                BeaconNodeRole.BlockProposalPublish,
                BeaconNodeRole.SyncCommitteePublish,
                BeaconNodeRole.PayloadAttestationPublish})
    of "duties":
      res.incl(BeaconNodeRole.Duties)
    of "no-timecheck":
      res.incl(BeaconNodeRole.NoTimeCheck)
    else:
      return err("Invalid beacon node role string found")
  if res == {BeaconNodeRole.NoTimeCheck}:
    res.incl(AllBeaconNodeRoles)
  ok(res)

proc normalizeUri*(r: Uri): Result[Uri, cstring] =
  const
    MissingPortNumber = cstring("Missing port number")
    MissingHostname = cstring("Missing hostname")
    UnknownScheme = cstring("Unknown scheme value")

  if ($r).toLowerAscii().startsWith("http://") or
     ($r).toLowerAscii().startsWith("https://"):
    # When a scheme is provided, only a hostname is required
    if len(r.hostname) == 0: return err(MissingHostname)
    return ok(r)

  # Check for unknown scheme
  if ($r).contains("://"):
    return err(UnknownScheme)

  # Add the default scheme (http)
  let normalized =
    if ($r).startsWith("//"):
      parseUri("http:" & $r)
    else:
      parseUri("http://" & $r)

  if len(normalized.hostname) == 0:
    return err(MissingHostname)

  if len(normalized.port) == 0:
    return err(MissingPortNumber)

  ok(normalized)

proc initClient*(uri: Uri): Result[RestClientRef, HttpAddressErrorType] =
  let
    flags = {
      RestClientFlag.CommaSeparatedArray,
      RestClientFlag.ResolveAlways
    }
    socketFlags = {SocketFlags.TcpNoDelay}
    address = ? getHttpAddress(uri)
    client = RestClientRef.new(address, flags = flags,
                               socketFlags = socketFlags,
                               userAgent = nimbusAgentStr)
  ok(client)

proc init*(t: typedesc[BeaconNodeServerRef], remote: Uri,
           index: int): Result[BeaconNodeServerRef, string] =
  doAssert(index >= 0)
  let
    remoteUri = normalizeUri(remote).valueOr:
      return err($error)
    roles = parseRoles(remoteUri.anchor).valueOr:
      return err($error)
    server =
      block:
        let res = initClient(remoteUri)
        if res.isOk():
          BeaconNodeServerRef(
            client: res.get(), endpoint: $remoteUri, index: index,
            roles: roles, logIdent: $(res.get().address.getUri()),
            uri: remoteUri, status: RestBeaconNodeStatus.Offline)
        else:
          if res.error.isCriticalError():
            return err(res.error.toString())
          BeaconNodeServerRef(
            client: nil, endpoint: $remoteUri, index: index,
            roles: roles, logIdent: $remoteUri, uri: remoteUri,
            status: RestBeaconNodeStatus.Noname)
  ok(server)

proc getMissingRoles*(n: openArray[BeaconNodeServerRef]): set[BeaconNodeRole] =
  var res: set[BeaconNodeRole] = AllBeaconNodeRoles
  for node in n.items():
    res.excl(node.roles)
  res

proc init*(t: typedesc[DutyAndProof], epoch: Epoch, dependentRoot: Eth2Digest,
           duty: RestAttesterDuty,
           slotSig: Opt[ValidatorSig]): DutyAndProof =
  DutyAndProof(epoch: epoch, dependentRoot: dependentRoot, data: duty,
               slotSig: slotSig)

proc init*(t: typedesc[ProposedData], epoch: Epoch, dependentRoot: Eth2Digest,
           data: openArray[ProposerTask]): ProposedData =
  ProposedData(epoch: epoch, dependentRoot: dependentRoot, duties: @data)

proc getCurrentSlot*(vc: ValidatorClientRef): Opt[Slot] =
  let res = vc.beaconClock.now().toSlot(vc.timeParams)
  if res.afterGenesis:
    Opt.some(res.slot)
  else:
    Opt.none(Slot)

func getConsensusFork*(
    forkConfig: VCForkConfig, fork: Fork): ConsensusFork =
  for key, value in forkConfig.pairs():
    if value.version == fork.current_version:
      return key
  # The fork schedule of the beacon node has a fork that its configuration
  # does not name, such as one of a devnet that this client or the beacon
  # node knows nothing of: it is taken for the latest configured fork before
  # it, which is what the client can do duties for.
  var res = ConsensusFork.Phase0
  for key, value in forkConfig.pairs():
    if value.epoch != FAR_FUTURE_EPOCH and value.epoch <= fork.epoch and
        key > res:
      res = key
  res

proc getConsensusFork*(vc: ValidatorClientRef, fork: Fork): ConsensusFork =
  doAssert(vc.forkConfig.isSome())
  vc.forkConfig.get().getConsensusFork(fork)

proc getConsensusForkConfig*(
    vc: ValidatorClientRef,
    fork: Fork
): Opt[tuple[key: ConsensusFork, value: ForkConfigItem]] =
  doAssert(vc.forkConfig.isSome())
  for key, value in vc.forkConfig.get().pairs():
    if value.version == fork.current_version:
      return Opt.some((key, value))
  Opt.none(tuple[key: ConsensusFork, value: ForkConfigItem])

proc forkAtEpoch*(vc: ValidatorClientRef, epoch: Epoch): Fork =
  # If schedule is present, it MUST not be empty.
  doAssert(len(vc.forks) > 0)
  var res: Fork
  for item in vc.forks:
    if item.epoch <= epoch:
      res = item
    else:
      break
  res

func localPubkey(
    pool: ValidatorPool, index: ValidatorIndex,
    xmss: XMSSPubkey): Opt[ValidatorPubKey] =
  ## The keystore key of the local validator ``index``, if ``xmss`` is its
  ## XMSS public key.
  let validator = ? pool.getValidator(index)
  if validator.xmssPubkey != Opt.some(xmss):
    return Opt.none(ValidatorPubKey)
  Opt.some(validator.pubkey)

func toLocalDuty*(
    pool: ValidatorPool, duty: RestPqAttesterDuty): Opt[RestAttesterDuty] =
  ## The duty of a PQ validator, which names it by XMSS public key, as the
  ## duty of the local validator it is of, named by keystore key as the
  ## validator client knows its validators; `none` for a duty that is not of
  ## a local validator.
  Opt.some(RestAttesterDuty(
    pubkey: ? pool.localPubkey(duty.validator_index, duty.pubkey),
    validator_index: duty.validator_index,
    committee_index: duty.committee_index,
    committee_length: duty.committee_length,
    committees_at_slot: duty.committees_at_slot,
    validator_committee_index: duty.validator_committee_index,
    slot: duty.slot))

func toLocalDuty*(
    pool: ValidatorPool, duty: RestPqProposerDuty): Opt[RestProposerDuty] =
  Opt.some(RestProposerDuty(
    pubkey: ? pool.localPubkey(duty.validator_index, duty.pubkey),
    validator_index: duty.validator_index,
    slot: duty.slot))

func toLocalDuty*(
    pool: ValidatorPool, duty: RestPqPtcDuty): Opt[RestPtcDuty] =
  Opt.some(RestPtcDuty(
    pubkey: ? pool.localPubkey(duty.validator_index, duty.pubkey),
    validator_index: duty.validator_index,
    slot: duty.slot))

proc getAttesterDutiesForSlot*(vc: ValidatorClientRef,
                               slot: Slot): seq[DutyAndProof] =
  ## Returns all `DutyAndProof` for the given `slot`.
  var res: seq[DutyAndProof]
  let epoch = slot.epoch()
  for key, item in mpairs(vc.attesters):
    item.duties.withValue(epoch, duty):
      if duty[].data.slot == slot:
        res.add(duty[])
  res

proc getPtcDutiesForSlot*(vc: ValidatorClientRef,
                          slot: Slot): seq[RestPtcDuty] =
  ## Returns all PTC duties for the given `slot`.
  var res: seq[RestPtcDuty]
  vc.ptcDuties.withValue(slot.epoch(), entry):
    for duty in entry[].duties:
      if duty.slot == slot:
        res.add(duty)
  res

proc getSyncCommitteeDutiesForSlot*(vc: ValidatorClientRef,
                                    slot: Slot): seq[SyncCommitteeDuty] =
  ## Returns all `SyncCommitteeDuty` for the given `slot`.
  var res: seq[SyncCommitteeDuty]
  let period = slot.sync_committee_period()
  for key, item in mpairs(vc.syncCommitteeDuties):
    item.duties.withValue(period, duty):
      res.add(duty[])
  res

proc getDurationToNextAttestation*(vc: ValidatorClientRef,
                                   slot: Slot): string =
  var minSlot = FAR_FUTURE_SLOT
  let
    currentEpoch = slot.epoch()
    consensusFork = vc.getConsensusFork(vc.forkAtEpoch(currentEpoch))

  for epoch in [currentEpoch, currentEpoch + 1'u64]:
    for key, item in vc.attesters:
      let duty = item.duties.getOrDefault(epoch, DefaultDutyAndProof)
      if not(duty.isDefault()):
        if (duty.data.slot < minSlot) and (duty.data.slot >= slot):
          minSlot = duty.data.slot
    if minSlot != FAR_FUTURE_SLOT:
      break

  if minSlot == FAR_FUTURE_SLOT:
    "<unknown>"
  else:
    $(minSlot.attestation_deadline(vc.timeParams, consensusFork) -
      slot.start_beacon_time(vc.timeParams))

proc getDurationToNextBlock*(vc: ValidatorClientRef, slot: Slot): string =
  var minSlot = FAR_FUTURE_SLOT
  let currentEpoch = slot.epoch()
  for epoch in [currentEpoch, currentEpoch + 1'u64]:
    let data = vc.proposers.getOrDefault(epoch)
    if not(data.isDefault()):
      for item in data.duties:
        if item.duty.pubkey in vc.attachedValidators[]:
          if (item.duty.slot < minSlot) and (item.duty.slot >= slot):
            minSlot = item.duty.slot
    if minSlot != FAR_FUTURE_SLOT:
      break
  if minSlot == FAR_FUTURE_SLOT:
    "<unknown>"
  else:
    $(minSlot.block_deadline(vc.timeParams) -
      slot.start_beacon_time(vc.timeParams))

iterator attesterDutiesForEpoch*(vc: ValidatorClientRef,
                                 epoch: Epoch): DutyAndProof =
  for key, item in vc.attesters:
    let epochDuties = item.duties.getOrDefault(epoch)
    if not(isDefault(epochDuties)):
      yield epochDuties

iterator syncDutiesForPeriod*(vc: ValidatorClientRef,
                              period: SyncCommitteePeriod): SyncCommitteeDuty =
  for key, item in vc.syncCommitteeDuties:
    let periodDuties = item.duties.getOrDefault(period)
    if not(isDefault(periodDuties)):
      yield periodDuties

proc syncMembersSubscriptionInfoForPeriod*(
       vc: ValidatorClientRef,
       period: SyncCommitteePeriod
     ): seq[SyncCommitteeSubscriptionInfo] =
  var res: seq[SyncCommitteeSubscriptionInfo]
  for key, item in mpairs(vc.syncCommitteeDuties):
    var cur: SyncCommitteeSubscriptionInfo
    var initialized = false

    item.duties.withValue(period, periodDuties):
      if not(initialized):
        cur.validator_index = periodDuties[].validator_index
        initialized = true
      cur.validator_sync_committee_indices.add(
        periodDuties[].validator_sync_committee_indices)

    if initialized:
      res.add(cur)
  res

proc getDelay*(vc: ValidatorClientRef, deadline: BeaconTime): TimeDiff =
  vc.beaconClock.now() - deadline

proc getValidatorForDuties*(vc: ValidatorClientRef,
                            key: ValidatorPubKey, slot: Slot,
                            slashingSafe = false): Opt[AttachedValidator] =
  vc.attachedValidators[].getValidatorForDuties(key, slot, slashingSafe)

proc isPastConsensusFork(
    vc: ValidatorClientRef,
    consensusFork: static ConsensusFork,
    epoch: Epoch): bool =
  doAssert(len(vc.forks) > 0)
  doAssert(vc.forkConfig.isSome())

  let forkVersion =
    try:
      vc.forkConfig.get()[consensusFork].version
    except KeyError:
      raiseAssert $consensusFork & " fork should be in forks configuration"

  var res = false
  for item in vc.forks:
    if item.epoch <= epoch:
      if item.current_version == forkVersion:
        res = true
    else:
      break
  res

proc isPastGloasFork*(vc: ValidatorClientRef, epoch: Epoch): bool =
  # The PQ fork builds on Gloas, whichever forks the schedule of a network
  # that starts with it lists
  vc.isPastConsensusFork(ConsensusFork.Gloas, epoch) or
    vc.isPastConsensusFork(ConsensusFork.Pq, epoch)

proc isPastPqFork*(vc: ValidatorClientRef, epoch: Epoch): bool =
  ## `false` as well when the beacon nodes do not configure the PQ fork.
  vc.isPastConsensusFork(ConsensusFork.Pq, epoch)

func isPqScheduled*(vc: ValidatorClientRef): bool =
  ## Whether the beacon nodes configure the PQ fork at some epoch.
  if vc.forkConfig.isNone():
    return false
  vc.forkConfig.get().getOrDefault(
    ConsensusFork.Pq,
    ForkConfigItem(epoch: FAR_FUTURE_EPOCH)).epoch != FAR_FUTURE_EPOCH

proc isPastElectraFork*(vc: ValidatorClientRef, epoch: Epoch): bool =
  vc.isPastConsensusFork(ConsensusFork.Electra, epoch)

proc isPastAltairFork*(vc: ValidatorClientRef, epoch: Epoch): bool =
  vc.isPastConsensusFork(ConsensusFork.Altair, epoch)

proc getForkEpoch*(vc: ValidatorClientRef, fork: ConsensusFork): Opt[Epoch] =
  doAssert(len(vc.forks) > 0)
  doAssert(vc.forkConfig.isSome())

  let forkVersion =
    try:
      vc.forkConfig.get()[fork].version
    except KeyError:
      raiseAssert $fork & " fork should be in forks configuration"

  for item in vc.forks:
    if item.current_version == forkVersion:
      return Opt.some(item.epoch)
  Opt.none(Epoch)

proc getAltairEpoch*(vc: ValidatorClientRef): Epoch =
  getForkEpoch(vc, ConsensusFork.Altair).get()

proc getSubcommitteeIndex*(index: IndexInSyncCommittee): SyncSubcommitteeIndex =
  SyncSubcommitteeIndex(uint16(index) div SYNC_SUBCOMMITTEE_SIZE)

proc currentSlot*(vc: ValidatorClientRef): Slot =
  vc.beaconClock.now().slotOrZero(vc.timeParams)

proc addValidator*(vc: ValidatorClientRef, keystore: KeystoreData) =
  let
    withdrawalAddress =
      if vc.keymanagerHost.isNil:
        Opt.none Eth1Address
      else:
        vc.keymanagerHost[].getValidatorWithdrawalAddress(keystore.pubkey)
    perValidatorDefaultFeeRecipient = getPerValidatorDefaultFeeRecipient(
      vc.config.defaultFeeRecipient, withdrawalAddress)
    feeRecipient = vc.config.validatorsDir.getSuggestedFeeRecipient(
      keystore.pubkey, perValidatorDefaultFeeRecipient).valueOr(
        perValidatorDefaultFeeRecipient)
    gasLimit = vc.config.validatorsDir.getSuggestedGasLimit(
      keystore.pubkey, vc.config.suggestedGasLimit).valueOr(
        vc.config.suggestedGasLimit)

  discard vc.attachedValidators[].addValidator(keystore, feeRecipient, gasLimit)

proc removeValidator*(vc: ValidatorClientRef,
                      pubkey: ValidatorPubKey) {.
     async: (raises: [CancelledError]).} =
  let validator = vc.attachedValidators[].getValidator(pubkey).valueOr:
    return
  # Remove validator from ValidatorPool.
  vc.attachedValidators[].removeValidator(pubkey)

  case validator.kind
  of ValidatorKind.Local:
    discard
  of ValidatorKind.Remote:
    # We must close all the REST clients running for the remote validator.
    let pending =
      block:
        var res: seq[Future[void]]
        for item in validator.clients:
          res.add(item[0].closeWait())
        res
    await allFutures(pending)

proc getFeeRecipient*(vc: ValidatorClientRef, validator: AttachedValidator,
                      epoch: Epoch): Eth1Address =
  getFeeRecipient(vc.dynamicFeeRecipientsStore, validator.pubkey,
                  validator.index, validator.validator,
                  vc.config.defaultFeeRecipient(),
                  vc.config.validatorsDir(), epoch)

proc getGasLimit*(vc: ValidatorClientRef,
                  validator: AttachedValidator): uint64 =
  getGasLimit(vc.config.validatorsDir, vc.config.suggestedGasLimit,
              validator.pubkey)

proc prepareProposersList*(vc: ValidatorClientRef,
                           epoch: Epoch): seq[PrepareBeaconProposer] =
  var res: seq[PrepareBeaconProposer]
  for validator in vc.attachedValidators[].items():
    if validator.index.isSome():
      let
        index = validator.index.get()
        feeRecipient = vc.getFeeRecipient(validator, epoch)
      res.add(PrepareBeaconProposer(validator_index: index,
                                    fee_recipient: feeRecipient))
  res

proc isDefault*(reg: SignedValidatorRegistrationV1): bool =
  (reg.message.timestamp == 0'u64) or (reg.message.gas_limit == 0'u64)

proc isExpired(vc: ValidatorClientRef,
               reg: SignedValidatorRegistrationV1, slot: Slot): bool =
  # https://github.com/ethereum/builder-specs/blob/v0.4.0/specs/bellatrix/validator.md#registration-dissemination
  # This specification suggests validators re-submit to builder software every
  # `EPOCHS_PER_VALIDATOR_REGISTRATION_SUBMISSION` epochs.
  let
    regTime = fromUnix(int64(reg.message.timestamp))
    regSlot =
      block:
        let res = vc.beaconClock.toSlot(regTime)
        if not(res.afterGenesis):
          # This case should not have happened, but it could in case of time
          # jumps (time could be modified by admin or ntpd).
          return false
        uint64(res.slot)

  if regSlot > slot:
    # This case should not have happened, but if it happens (time could be
    # modified by admin or ntpd).
    false
  else:
    (slot - regSlot) div SLOTS_PER_EPOCH >=
      EPOCHS_BETWEEN_VALIDATOR_REGISTRATION

proc getValidatorRegistration(
    vc: ValidatorClientRef,
    validator: AttachedValidator,
    timestamp: Time,
    genesis_fork_version: Version,
): Result[PendingValidatorRegistration, RegistrationKind] =
  if validator.index.isNone():
    debug "Validator registration missing validator index",
          validator = validatorLog(validator)
    return err(RegistrationKind.MissingIndex)

  let
    currentSlot =
      block:
        let res = vc.beaconClock.toSlot(timestamp)
        if not(res.afterGenesis):
          return err(RegistrationKind.IncorrectTime)
        res.slot

  if validator.externalBuilderRegistration.isSome():
    let cached = validator.externalBuilderRegistration.get()
    return
      if not(vc.isExpired(cached, currentSlot)):
        err(RegistrationKind.Cached)
      else:
        ok(PendingValidatorRegistration(registration: cached, future: nil))

  let
    feeRecipient = vc.getFeeRecipient(validator, currentSlot.epoch())
    gasLimit = vc.getGasLimit(validator)

  var registration =
    SignedValidatorRegistrationV1(
      message: ValidatorRegistrationV1(
        fee_recipient: feeRecipient,
        gas_limit: gasLimit,
        timestamp: uint64(timestamp.toUnix()),
        pubkey: validator.pubkey
      )
    )

  let sigfut = validator.getBuilderSignature(genesis_fork_version, registration.message)
  if sigfut.finished():
    # This is short-path if we able to create signature locally.
    if not(sigfut.completed()):
      let exc = sigfut.error()
      debug "Got unexpected exception while signing validator registration",
            validator = validatorLog(validator), error = exc.name,
            reason = exc.msg
      return err(RegistrationKind.ErrorSignature)

    registration.signature = sigfut.value().valueOr:
      debug "Failed to get signature for validator registration",
            validator = validatorLog(validator), reason = error
      return err(RegistrationKind.NoSignature)

    assign(validator.externalBuilderRegistration, Opt.some(registration))
    ok(PendingValidatorRegistration(registration: registration, future: nil))
  else:
    ok(PendingValidatorRegistration(registration: registration, future: sigfut))

proc isConsistent(
    vc: ValidatorClientRef,
    validatorRegistration: SignedValidatorRegistrationV1,
    validator: AttachedValidator,
    epoch: Epoch): bool =
  validatorRegistration.message.fee_recipient ==
    vc.getFeeRecipient(validator, epoch) and
  validatorRegistration.message.gas_limit ==
    vc.getGasLimit(validator)

proc prepareRegistrationList*(
    vc: ValidatorClientRef,
    timestamp: Time,
    genesis_fork_version: Version,
): Future[seq[SignedValidatorRegistrationV1]] {.
  async: (raises: [CancelledError]).} =

  var
    messages: seq[SignedValidatorRegistrationV1]
    validators: seq[AttachedValidator]
    futures: seq[Future[SignatureResult]]
    registrations: seq[SignedValidatorRegistrationV1]
    total = vc.attachedValidators[].count()
    succeed = 0
    bad = 0
    errors = 0
    indexMissing = 0
    feeMissing = 0
    gasLimit = 0
    cached = 0
    timed = 0
    stale = 0

  for validator in vc.attachedValidators[].items():
    let res = vc.getValidatorRegistration(validator, timestamp, genesis_fork_version)
    if res.isOk():
      let preg = res.get()
      if preg.future.isNil():
        registrations.add(preg.registration)
      else:
        messages.add(preg.registration)
        validators.add(validator)
        futures.add(preg.future)
    else:
      case res.error()
      of RegistrationKind.Cached: inc(cached)
      of RegistrationKind.IncorrectTime: inc(timed)
      of RegistrationKind.NoSignature: inc(bad)
      of RegistrationKind.ErrorSignature: inc(errors)
      of RegistrationKind.MissingIndex: inc(indexMissing)
      of RegistrationKind.MissingFee: inc(feeMissing)
      of RegistrationKind.MissingGasLimit: inc(gasLimit)

  succeed = len(registrations)

  if len(futures) > 0:
    await allFutures(futures)

  for index, future in futures.pairs():
    if future.completed():
      let sres = future.value
      if sres.isOk():
        var reg = messages[index]
        reg.signature = sres.get()
        let
          validator = validators[index]
          currentSlot = vc.beaconClock.toSlot(timestamp).slot
        if not vc.isConsistent(reg, validator, currentSlot.epoch()):
          inc(stale)
          continue
        registrations.add(reg)
        validator.externalBuilderRegistration = Opt.some(reg)
        inc(succeed)
      else:
        inc(bad)
    else:
      inc(errors)

  debug "Validator registrations prepared", total = total, succeed = succeed,
        cached = cached, bad = bad, errors = errors,
        index_missing = indexMissing, fee_missing = feeMissing,
        incorrect_time = timed, stale = stale

  registrations

func init*(t: typedesc[ApiNodeFailure], failure: ApiFailure,
           request: string, strategy: ApiStrategyKind,
           node: BeaconNodeServerRef): ApiNodeFailure =
  ApiNodeFailure(node: node, request: request, strategy: Opt.some(strategy),
                 failure: failure)

func init*(t: typedesc[ApiNodeFailure], failure: ApiFailure,
           request: string, strategy: ApiStrategyKind,
           node: BeaconNodeServerRef, reason: string): ApiNodeFailure =
  ApiNodeFailure(node: node, request: request, strategy: Opt.some(strategy),
                 failure: failure, reason: reason)

func init*(t: typedesc[ApiNodeFailure], failure: ApiFailure,
           request: string, strategy: ApiStrategyKind,
           node: BeaconNodeServerRef, status: int,
           reason: string): ApiNodeFailure =
  ApiNodeFailure(node: node, request: request, strategy: Opt.some(strategy),
                 failure: failure, status: Opt.some(status), reason: reason)

func init*(t: typedesc[ApiNodeFailure], failure: ApiFailure,
           request: string, node: BeaconNodeServerRef, status: int,
           reason: string): ApiNodeFailure =
  ApiNodeFailure(node: node, request: request,
                 failure: failure, status: Opt.some(status), reason: reason)

func init*(t: typedesc[ApiNodeFailure], failure: ApiFailure,
           request: string, node: BeaconNodeServerRef,
           reason: string): ApiNodeFailure =
  ApiNodeFailure(node: node, request: request, failure: failure, reason: reason)

proc checkedWaitForSlot*(vc: ValidatorClientRef, destinationSlot: Slot,
                         offset: TimeDiff,
                         showLogs: bool): Future[Opt[Slot]] {.
     async: (raises: [CancelledError]).} =
  let
    currentTime = vc.beaconClock.now()
    currentSlot = currentTime.slotOrZero(vc.timeParams)
    chronosOffset = chronos.nanoseconds(
      if offset.nanoseconds < 0: 0'i64 else: offset.nanoseconds)

  var timeToSlot =
    (destinationSlot.start_beacon_time(vc.timeParams) - currentTime) +
    chronosOffset

  logScope:
    start_time = shortLog(currentTime)
    start_slot = shortLog(currentSlot)
    dest_slot = shortLog(destinationSlot)
    time_to_slot = shortLog(timeToSlot)

  while true:
    await sleepAsync(timeToSlot)

    let
      wallTime = vc.beaconClock.now()
      wallSlot = wallTime.slotOrZero(vc.timeParams)

    logScope:
      wall_time = shortLog(wallTime)
      wall_slot = shortLog(wallSlot)

    if wallSlot < destinationSlot:
      # While we were sleeping, the system clock changed and time moved
      # backwards!
      if wallSlot + 1 < destinationSlot:
        # This is a critical condition where it's hard to reason about what
        # to do next - we'll call the attention of the user here by shutting
        # down.
        if showLogs:
          fatal "System time adjusted backwards significantly - " &
                "clock may be inaccurate - shutting down"
        return Opt.none(Slot)
      else:
        # Time moved back by a single slot - this could be a minor adjustment,
        # for example when NTP does its thing after not working for a while
        timeToSlot =
          (destinationSlot.start_beacon_time(vc.timeParams) - wallTime) +
          chronosOffset
        if showLogs:
          warn "System time adjusted backwards, rescheduling slot actions"
        continue

    elif wallSlot > destinationSlot + SLOTS_PER_EPOCH:
      if showLogs:
        warn "Time moved forwards by more than an epoch, skipping ahead"
      return Opt.some(wallSlot)

    elif wallSlot > destinationSlot:
      if showLogs:
        notice "Missed expected slot start, catching up"
      return Opt.some(wallSlot)

    else:
      return Opt.some(destinationSlot)

proc checkedWaitForNextSlot*(vc: ValidatorClientRef, curSlot: Opt[Slot],
                             offset: TimeDiff,
                             showLogs: bool): Future[Opt[Slot]] {.
     async: (raises: [CancelledError], raw: true).} =
  let
    currentSlot = curSlot.valueOr: vc.currentSlot()
    nextSlot = currentSlot + 1
  vc.checkedWaitForSlot(nextSlot, offset, showLogs)

proc checkedWaitForNextSlot*(vc: ValidatorClientRef, offset: TimeDiff,
                             showLogs: bool): Future[Opt[Slot]] {.
     async: (raises: [CancelledError], raw: true).} =
  let
    currentSlot = vc.currentSlot()
    nextSlot = currentSlot + 1
  vc.checkedWaitForSlot(nextSlot, offset, showLogs)

proc expectBlock*(vc: ValidatorClientRef, slot: Slot,
                  confirmations: int = 1): Future[seq[Eth2Digest]] {.
     async: (raises: [CancelledError], raw: true).}=
  var
    retFuture = newFuture[seq[Eth2Digest]]("expectBlock")
    waiter = BlockWaiter(future: retFuture, count: confirmations)

  proc cancellation(udata: pointer) =
    vc.blocksSeen.withValue(slot, adata):
      adata[].waiters.keepItIf(it.future != retFuture)

  proc scheduleCallbacks(data: var BlockDataItem,
                         waiter: BlockWaiter) =
    data.waiters.add(waiter)
    for mitem in data.waiters.mitems():
      if mitem.count <= len(data.blocks):
        if not(mitem.future.finished()): mitem.future.complete(data.blocks)

  vc.blocksSeen.mgetOrPut(slot, BlockDataItem()).scheduleCallbacks(waiter)
  if not(retFuture.finished()): retFuture.cancelCallback = cancellation
  retFuture

proc registerBlock*(vc: ValidatorClientRef, eblck: EventBeaconBlockObject,
                    node: BeaconNodeServerRef) =
  let
    wallTime = vc.beaconClock.now()
    delay = wallTime - eblck.slot.start_beacon_time(vc.timeParams)

  debug "Block received", slot = eblck.slot,
        block_root = shortLog(eblck.block_root), optimistic = eblck.optimistic,
        node = node, delay = delay

  proc scheduleCallbacks(data: var BlockDataItem,
                         blck: EventBeaconBlockObject) =
    vc.rootsSeen[blck.block_root] = blck.slot
    data.blocks.add(blck.block_root)
    for mitem in data.waiters.mitems():
      if mitem.count >= len(data.blocks):
        if not(mitem.future.finished()): mitem.future.complete(data.blocks)

  vc.blocksSeen.mgetOrPut(eblck.slot, BlockDataItem()).scheduleCallbacks(eblck)

proc registerHead*(
    vc: ValidatorClientRef,
    head: HeadChangeInfoObject | HeadV2ChangeInfoObjectData) =
  when head is HeadChangeInfoObject:
    template current_epoch_dependent_root(head: HeadChangeInfoObject): auto =
      head.previous_duty_dependent_root
    template next_epoch_dependent_root(head: HeadChangeInfoObject): auto =
      head.current_duty_dependent_root

  if vc.attachedValidators[].count() == 0:
    return

  let
    currentSlot = vc.getCurrentSlot().get(Slot(0))
    currentEpoch = currentSlot.epoch()
    nextEpoch = currentEpoch + 1'u64

    headEpoch = head.slot.epoch()

  template didInvalidate(
      dependentRoots: Table[Epoch, Eth2Digest],
      epoch: Epoch, dependentRoot: Eth2Digest): bool =
    dependentRoots.getOrDefault(epoch, dependentRoot) != dependentRoot

  if not(vc.attesterDutiesInvalidationEvent.isSet()) or
     not(vc.ptcDutiesInvalidationEvent.isSet()):
    let didInvalidate =
      if nextEpoch == headEpoch:
        vc.attesterDependentRoots.didInvalidate(
          nextEpoch, head.current_epoch_dependent_root)
      elif currentEpoch == headEpoch:
        vc.attesterDependentRoots.didInvalidate(
          currentEpoch, head.current_epoch_dependent_root) or
        vc.attesterDependentRoots.didInvalidate(
          nextEpoch, head.next_epoch_dependent_root)
      elif currentEpoch == headEpoch + 1:
        vc.attesterDependentRoots.didInvalidate(
          currentEpoch, head.next_epoch_dependent_root) or
        vc.attesterDependentRoots.didInvalidate(
          nextEpoch, head.block_root)
      elif currentEpoch > headEpoch + 1:
        vc.attesterDependentRoots.didInvalidate(
          currentEpoch, head.block_root) or
        vc.attesterDependentRoots.didInvalidate(
          nextEpoch, head.block_root)
      else:
        false
    if didInvalidate:
      debug "Attester and PTC duties invalidated by head event",
            head_slot = head.slot, block_root = shortLog(head.block_root)
      vc.attesterDutiesInvalidationEvent.fire()
      vc.ptcDutiesInvalidationEvent.fire()

  if not(vc.proposerDutiesInvalidationEvent.isSet()):
    let didInvalidate =
      if vc.isPastGloasFork(currentEpoch):
        if nextEpoch == headEpoch:
          vc.proposerDependentRoots.didInvalidate(
            nextEpoch, head.current_epoch_dependent_root)
        elif currentEpoch == headEpoch:
          vc.proposerDependentRoots.didInvalidate(
            currentEpoch, head.current_epoch_dependent_root) or
          vc.proposerDependentRoots.didInvalidate(
            nextEpoch, head.next_epoch_dependent_root)
        elif currentEpoch == headEpoch + 1:
          vc.proposerDependentRoots.didInvalidate(
            currentEpoch, head.next_epoch_dependent_root) or
          vc.proposerDependentRoots.didInvalidate(
            nextEpoch, head.block_root)
        elif currentEpoch > headEpoch + 1:
          vc.proposerDependentRoots.didInvalidate(
            currentEpoch, head.block_root) or
          vc.proposerDependentRoots.didInvalidate(
            nextEpoch, head.block_root)
        else:
          false
      else:
        if nextEpoch == headEpoch:
          vc.proposerDependentRoots.didInvalidate(
            currentEpoch, head.current_epoch_dependent_root)
        elif currentEpoch == headEpoch:
          vc.proposerDependentRoots.didInvalidate(
            currentEpoch, head.next_epoch_dependent_root)
        elif currentEpoch > headEpoch:
          vc.proposerDependentRoots.didInvalidate(
            currentEpoch, head.block_root)
        else:
          false
    if didInvalidate:
      debug "Proposer duties invalidated by head event",
            head_slot = head.slot, block_root = shortLog(head.block_root)
      vc.proposerDutiesInvalidationEvent.fire()

proc pruneBlocksSeen*(vc: ValidatorClientRef, epoch: Epoch) =
  var blocksSeen: Table[Slot, BlockDataItem]
  for slot, item in vc.blocksSeen.pairs():
    if (slot.epoch() + HISTORICAL_DUTIES_EPOCHS) >= epoch:
      blocksSeen[slot] = item
    else:
      for root in item.blocks: vc.rootsSeen.del(root)
      let blockRoot =
        if len(item.blocks) == 0:
          "<missing>"
        elif len(item.blocks) == 1:
          shortLog(item.blocks[0])
        else:
          "[" & item.blocks.mapIt(shortLog(it)).join(", ") & "]"
      debug "Block data has been pruned", slot = slot, blocks = blockRoot
  vc.blocksSeen = blocksSeen

proc prunePayloadsSeen*(vc: ValidatorClientRef, epoch: Epoch) =
  var payloadsSeen: Table[Slot, PayloadDataItem]
  for slot, item in vc.payloadsSeen.pairs():
    if (slot.epoch() + HISTORICAL_DUTIES_EPOCHS) >= epoch:
      payloadsSeen[slot] = item
    else:
      debug "Payload data has been pruned", slot = slot
  vc.payloadsSeen = payloadsSeen

proc waitForBlock*(
       vc: ValidatorClientRef,
       slot: Slot,
       timediff: TimeDiff,
       confirmations: int = 1
     ): Future[void] {.async: (raises: [CancelledError]).} =
  ## This procedure will wait for a block proposal for a ``slot`` received
  ## by the beacon node.
  let
    startTime = Moment.now()
    waitTime =
      (slot.start_beacon_time(vc.timeParams) + timediff) - vc.beaconClock.now()

  logScope:
    slot = slot
    timediff = timediff
    wait_time = waitTime

  debug "Waiting for block proposal"

  if waitTime.nanoseconds <= 0'i64:
    # We do not have time to wait for block.
    return

  let blocks =
    try:
      let timeout = nanoseconds(waitTime.nanoseconds)
      await vc.expectBlock(slot, confirmations).wait(timeout)
    except AsyncTimeoutError:
      let dur = Moment.now() - startTime
      debug "Block has not been received in time", duration = dur
      return
    except CancelledError as exc:
      let dur = Moment.now() - startTime
      debug "Block awaiting was interrupted", duration = dur
      raise exc

  let
    dur = Moment.now() - startTime
    blockRoot =
      if len(blocks) == 0:
        "<missing>"
      elif len(blocks) == 1:
        shortLog(blocks[0])
      else:
        "[" & blocks.mapIt(shortLog(it)).join(", ") & "]"
    consensusFork = vc.getConsensusFork(vc.forkAtEpoch(slot.epoch))

  debug "Block proposal awaited", duration = dur,
        block_root = blockRoot

  try:
    await waitAfterBlockCutoff(vc.beaconClock, slot, consensusFork)
  except CancelledError as exc:
    let dur = Moment.now() - startTime
    debug "Waiting for block cutoff was interrupted", duration = dur
    raise exc

proc expectPayload*(vc: ValidatorClientRef, slot: Slot): Future[void] {.
     async: (raises: [CancelledError], raw: true).} =
  ## Completes when the execution payload for ``slot`` is available.
  var retFuture = Future[void].Raising([CancelledError]).init("expectPayload")

  proc cancellation(udata: pointer) =
    vc.payloadsSeen.withValue(slot, adata):
      adata[].waiters.keepItIf(it != retFuture)

  proc scheduleCallbacks(
      data: var PayloadDataItem, fut: Future[void].Raising([CancelledError])) =
    data.waiters.add(fut)
    if data.available:
      for mitem in data.waiters.mitems():
        if not(mitem.finished()): mitem.complete()

  vc.payloadsSeen.mgetOrPut(slot, PayloadDataItem()).scheduleCallbacks(retFuture)
  if not(retFuture.finished()): retFuture.cancelCallback = cancellation
  retFuture

proc registerPayload*(vc: ValidatorClientRef,
                      obj: EventExecutionPayloadAvailableObject,
                      node: BeaconNodeServerRef) =
  let delay = vc.beaconClock.now() - obj.slot.start_beacon_time(vc.timeParams)
  debug "Execution payload available", slot = obj.slot,
        block_root = shortLog(obj.block_root), node = node, delay = delay

  proc scheduleCallbacks(data: var PayloadDataItem) =
    data.available = true
    for mitem in data.waiters.mitems():
      if not(mitem.finished()): mitem.complete()

  vc.payloadsSeen.mgetOrPut(obj.slot, PayloadDataItem()).scheduleCallbacks()

proc waitForPayload*(vc: ValidatorClientRef, slot: Slot,
                     timediff: TimeDiff): Future[void] {.
     async: (raises: [CancelledError]).} =
  let
    startTime = Moment.now()
    waitTime =
      (slot.start_beacon_time(vc.timeParams) + timediff) - vc.beaconClock.now()
  if waitTime.nanoseconds <= 0'i64:
    return
  try:
    await vc.expectPayload(slot).wait(nanoseconds(waitTime.nanoseconds))
  except AsyncTimeoutError:
    debug "Execution payload not available in time", slot = slot,
          duration = Moment.now() - startTime
    return

iterator chunks*[T](data: openArray[T], maxCount: Positive): seq[T] =
  for i in countup(0, len(data) - 1, maxCount):
    yield @(data.toOpenArray(i, min(i + maxCount, len(data)) - 1))

func init*(t: typedesc[TimeOffset], duration: Duration): TimeOffset =
  TimeOffset(value: duration.nanoseconds)

func init*(t: typedesc[TimeOffset], offset: int64): TimeOffset =
  TimeOffset(value: offset)

func abs*(to: TimeOffset): TimeOffset =
  TimeOffset(value: abs(to.value))

func milliseconds*(to: TimeOffset): int64 =
  if to.value < 0:
    -nanoseconds(-to.value).milliseconds
  else:
    nanoseconds(-to.value).milliseconds

func `<`*(a, b: TimeOffset): bool = a.value < b.value
func `<=`*(a, b: TimeOffset): bool = a.value <= b.value
func `==`*(a, b: TimeOffset): bool = a.value == b.value

func nanoseconds*(to: TimeOffset): int64 = to.value

proc waitForNextEpoch*(service: ClientServiceRef,
                       delay: Duration): Future[void] {.
     async: (raises: [CancelledError], raw: true) .}=
  let
    vc = service.client
    currentSlot = vc.beaconClock.now().toSlot(vc.timeParams)
    nextEpochTime = currentSlot.nextEpochStartTime(vc.timeParams)
    sleepTime = vc.beaconClock.fromNow(nextEpochTime).durationOrZero() + delay
  debug "Sleeping until next epoch", service = service.name,
                                     sleep_time = sleepTime, delay = delay
  sleepAsync(sleepTime)

proc waitForNextEpoch*(service: ClientServiceRef): Future[void] {.
     async: (raises: [CancelledError], raw: true).}=
  waitForNextEpoch(service, ZeroDuration)

proc waitForNextSlot*(
       vc: ValidatorClientRef,
       currentSlot: tuple[afterGenesis: bool, slot: Slot]
     ): Future[void] {.async: (raises: [CancelledError], raw: true).} =
  let
    nextSlotTime = currentSlot.nextSlotStartTime(vc.timeParams)
    sleepTime = vc.beaconClock.fromNow(nextSlotTime).durationOrZero()
  sleepAsync(sleepTime)

proc waitForNextSlot*(service: ClientServiceRef): Future[void] {.
     async: (raises: [CancelledError], raw: true).} =
  let
    vc = service.client
    currentSlot = vc.beaconClock.now().toSlot(vc.timeParams)
  service.client.waitForNextSlot(currentSlot)

func compareUnsorted*[T](a, b: openArray[T]): bool =
  if len(a) != len(b):
    return false

  case len(a)
  of 0:
    true
  of 1:
    a[0] == b[0]
  of 2:
    ((a[0] == b[0]) and (a[1] == b[1])) or ((a[0] == b[1]) and (a[1] == b[0]))
  else:
    let asorted = sorted(a)
    let bsorted = sorted(b)
    for index, item in asorted.pairs():
      if item != bsorted[index]:
        return false
    true

func `==`*(a, b: SyncCommitteeDuty): bool =
  (a.pubkey == b.pubkey) and
  (a.validator_index == b.validator_index) and
  compareUnsorted(a.validator_sync_committee_indices,
                  b.validator_sync_committee_indices)

proc validateForkCompatibility(
    vc: ValidatorClientRef,
    consensusFork: ConsensusFork,
    forkVersion: Version,
    forkEpoch: Epoch,
    forkConfig: VCForkConfig
): Result[void, string] =
  let
    storedConfig =
      try:
        vc.forkConfig.get()[consensusFork]
      except KeyError:
        raiseAssert "Fork should be present in configuration"

  if forkEpoch != storedConfig.epoch:
    if forkEpoch == FAR_FUTURE_EPOCH:
      return err("Beacon node do not know about " &
                 $consensusFork & " starting epoch")
    else:
      if storedConfig.epoch != FAR_FUTURE_EPOCH:
        return err("Beacon node has conflicting " &
                   consensusFork.forkEpochConfigKey() & " value")
  else:
    if forkEpoch != FAR_FUTURE_EPOCH:
      if forkVersion != storedConfig.version:
        return err("Beacon node has conflicting " &
                   consensusFork.forkVersionConfigKey() & " value")
  ok()

proc updateRuntimeConfig*(
    vc: ValidatorClientRef,
    node: BeaconNodeServerRef,
    info: VCRuntimeConfig
): Result[void, string] =
  let forkConfig = ? info.getConsensusForkConfig(OptionalForks)

  if vc.forkConfig.isNone():
    vc.forkConfig = Opt.some(forkConfig)
  else:
    var localForkConfig = vc.forkConfig.get()
    for fork in ConsensusFork:
      try:
        let item = forkConfig[fork]
        ? vc.validateForkCompatibility(fork, item.version, item.epoch,
                                       localForkConfig)
        # Save newly discovered forks.
        if localForkConfig[fork].epoch == FAR_FUTURE_EPOCH:
          localForkConfig[fork].epoch = item.epoch
          localForkConfig[fork].version = item.version
      except KeyError:
        raiseAssert "All the forks should be present inside forks configuration"
    vc.forkConfig = Opt.some(localForkConfig)
  ok()

proc updateForkConfig*(vc: ValidatorClientRef) =
  if vc.forkConfig.isNone():
    return

  var config = vc.forkConfig.get()
  for fork in ConsensusFork:
    let configItem =
      try:
        config[fork]
      except KeyError:
        raiseAssert "All the forks should be present inside forks configuration"
    for scheduleItem in vc.forks:
      if scheduleItem.current_version == configItem.version:
        if configItem.epoch == FAR_FUTURE_EPOCH:
          # Fork schedule knows about Fork's epoch.
          config[fork] = ForkConfigItem(version: scheduleItem.current_version,
                                        epoch: scheduleItem.epoch)
        break
  vc.forkConfig = Opt.some(config)

proc `+`*(slot: Slot, epochs: Epoch): Slot =
  slot + uint64(epochs) * SLOTS_PER_EPOCH

func finish_slot*(epoch: Epoch): Slot =
  ## Return the last slot of ``epoch``.
  (epoch + 1).start_slot() - 1

func getMode*(vc: ValidatorClientRef): VCBeaconNodeMode =
  case vc.config.beaconNodeMode
  of BeaconNodeMode.BestScore:
    BestScoreMode
  of BeaconNodeMode.Fallback:
    FallbackMode

proc getGraffitiBytes*(vc: ValidatorClientRef,
                       validator: AttachedValidator): GraffitiBytes =
  getGraffiti(vc.config.validatorsDir, vc.config.defaultGraffitiBytes(),
              validator.pubkey)

proc contains*(a, b: openArray[Fork]): bool =
  if len(a) < len(b):
    return false
  for bfork in b:
    var found = false
    block subLoop:
      for afork in a:
        if afork == bfork:
          found = true
          break subLoop
    if not(found):
      return false
  true
