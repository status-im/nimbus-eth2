# beacon_chain
# Copyright (c) 2018-2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

import
  std/[tables, json, streams, sequtils, uri, sets],
  chronos, chronicles, metrics,
  json_serialization/std/net,
  presto/client,
  stew/[endians2, io2],

  ../spec/[keystore, signatures, helpers, crypto, pq_seeds, pq_vrf, xmss],
  ../spec/datatypes/[phase0, altair],
  ../spec/eth2_apis/[rest_types, eth2_rest_serialization,
                     rest_remote_signer_calls],
  ../filepath, ../conf,
  ./[pq_tree_cache, slashing_protection, xmss_leaf_record]

from std/os import fileExists
from std/strutils import split, parseBiggestUInt

export
  streams, keystore, phase0, altair, tables, uri, crypto, signatures,
  rest_types, eth2_rest_serialization, rest_remote_signer_calls,
  slashing_protection, xmss_leaf_record

const
  WEB3_SIGNER_DELAY_TOLERANCE = 3.seconds
  WEB3_SIGNER_ATTEMPTS_COUNT = 4

declareGauge validators,
  "Number of validators attached to the beacon node"

logScope: topics = "val_pool"

type
  ValidatorKind* {.pure.} = enum
    Local, Remote

  ValidatorAndIndex* = object
    index*: ValidatorIndex
    validator*: Validator

  AttachedValidator* = ref object
    data*: KeystoreData
    case kind*: ValidatorKind
    of ValidatorKind.Local:
      discard
    of ValidatorKind.Remote:
      clients*: seq[(RestClientRef, RemoteSignerInfo)]
      threshold*: uint32

    updated*: bool
    index*: Opt[ValidatorIndex]
      ## Validator index which is assigned after the eth1 deposit has been
      ## processed - this index is valid across all eth2 forks for fork depths
      ## up to ETH1_FOLLOW_DISTANCE - we don't support changing indices.

    activationEpoch*: Epoch
      ## Epoch when validator activated - this happens at the time or some time
      ## after the validator index has been assigned depending on how many
      ## validators are in the activation queue - this is the first epoch that
      ## the validator starts performing duties

    # Cache the latest slot signature - the slot signature is used to determine
    # if the validator will be aggregating (in the near future)
    slotSignature*: Opt[tuple[slot: Slot, signature: ValidatorSig]]

    # Cache the latest epoch signature - the epoch signature is used for block
    # proposing.
    epochSignature*: Opt[tuple[epoch: Epoch, signature: ValidatorSig]]

    # For the external payload builder; each epoch, the external payload
    # builder should be informed of current validators
    externalBuilderRegistration*: Opt[SignedValidatorRegistrationV1]

    doppelCheck*: Opt[Epoch]
      ## The epoch where doppelganger detection last performed a check
    doppelActivity*: Opt[Epoch]
      ## The last time we attempted to perform a duty with this validator

    validator*: Opt[Validator]
      ## Copy of validator's entry from head state. Used by validator client,
      ## to calculate feeRecipient address.

    lastWarning*: Opt[Slot]

    pqKeys*: PqValidatorKeys
      ## leanXMSS key and VRF tree of local validators for Izar; `nil`
      ## until derived
    pqAccountSeed*: Opt[PqSeed]
      ## ERC-8517 account seed that the PQ keys derive from, when known: that
      ## of the validator's ERC-8519 keystore, or the one found for its BLS
      ## key in the mnemonic. Else the PQ keys derive from the BLS secret
      ## key, as on the first PQ devnets
    pqAccount*: Opt[uint64]
      ## The ERC-8517 account of ``pqAccountSeed``, when it was found in the
      ## mnemonic: the index of the validator's records in the files of the
      ## genesis tooling of a devnet
    pqAccountSeedLookedUp: bool
      ## Whether the account seed has been looked for in the mnemonic
    pqKeystoreRefused: bool
      ## Whether the validator's ERC-8519 keystore cannot be used: it is of
      ## another network, pruned where that is not allowed, or names other keys
      ## than those of its seed. Its keys are then not derived again

  PqValidatorKeys* = ref object
    xmss*: XMSSSecretKeyRef
    vrf*: VrfKeyRef
    leafCounter: XMSSLeafCounter
      ## The next leaf to sign at: an XMSS key must never sign two different
      ## messages at the same leaf, so each message gets a leaf of its own
    leafRecord: XmssLeafRecord
      ## Persistent copy of `leafCounter`, when configured
    recentSignatures: Table[Eth2Digest, XMSSSignature]
      ## Signatures of the last signing roots: one asked for again is given
      ## again, without using another leaf
    signedPreferences: Table[Slot, Eth2Digest]
      ## The signing root of the proposer preferences signed for each proposal
      ## slot: no others are signed for it
    taskpool: Taskpool
      ## Threads that sign, when configured
    cachedByKeystore: bool
      ## Whether the trees were read from the caches next to the keystore: the
      ## node does not keep its own copy of them then

  PqKeyRanges* = object
    ## The ranges that PQ keys are built over, `xmss_leaves` and `vrf_slots`
    ## of the genesis tooling: a key over another range is another key. An
    ## ERC-8519 keystore names those of its keys.
    xmss*: XMSSLeafRange
    vrf*: VrfSlotRange

  PqSeedSource* = object
    ## The accounts `accountMin ..< accountMax` of the validator role of a
    ## seed on a network. The validator whose BLS key is at index `i` of the
    ## seed (ERC-2334) has account `i`.
    seed*: KeySeed
    chainId*: uint64
    accountMin*: uint64
    accountMax*: uint64

  PqTreeCacheSummary = tuple[xmssPubkey: XMSSPubkey, vrfRoot: Opt[VRFRoot]]
    ## The keys whose caches are in the record of a validator in the file of
    ## its trees

  SignResponse* = Web3SignerDataResponse

  SignatureResult* = Result[ValidatorSig, string]
  SyncCommitteeMessageResult* = Result[SyncCommitteeMessage, string]

  ValidatorPool* = object
    validators*: Table[ValidatorPubKey, AttachedValidator]
    indexSet*: HashSet[ValidatorIndex]
    byIndex*: Table[ValidatorIndex, AttachedValidator]
      ## Validators by index, for PQ validators, which are not in the BLS key
      ## cache of the DAG
    slashingProtection*: SlashingProtectionDB
    xmssLeafRecord*: XmssLeafRecord
      ## The leaf counters of the XMSS keys of PQ validators, kept across
      ## restarts
    pqTaskpool*: Taskpool
      ## Threads that make the XMSS signatures of PQ validators
    pqKeyRanges*: Opt[PqKeyRanges]
      ## The ranges the PQ keys of the network are built over, for validators
      ## without an ERC-8519 keystore; none while not known, when the keys of
      ## those cannot be derived
    pqChainId*: Opt[uint64]
      ## `DEPOSIT_CHAIN_ID` of the network, which ERC-8519 keystores have to
      ## name; none while not known, when their keys are not derived
    pqAllowPruning*: bool
      ## Whether ERC-8519 keystores of keys that are pruned to fewer leaves or
      ## slots than `2^32` are used, as on a devnet
    pqTreeCachePath*: string
      ## File that the trees of the PQ keys are kept in across restarts, see
      ## `pq_tree_cache`; none when empty
    pqTreeCacheOnDisk: Table[ValidatorPubKey, PqTreeCacheSummary]
      ## What that file holds for each validator
    pqSeedSource*: Opt[PqSeedSource]
      ## Where the ERC-8517 account seeds of local validators come from
    doppelgangerDetectionEnabled*: bool

  AddValidatorProc* = proc(keystore: KeystoreData) {.gcsafe, raises: [].}

template pubkey*(v: AttachedValidator): ValidatorPubKey =
  v.data.pubkey

func pqKeystorePubkey*(v: AttachedValidator): Opt[XMSSPubkey] =
  ## The leanXMSS public key that the validator's keystore names, when it is
  ## an ERC-8519 one. Such a validator has no BLS key: `pubkey` is then only
  ## its local name, see `pqLocalKey`.
  if v.kind == ValidatorKind.Local and v.data.kind == KeystoreKind.Local and
      v.data.pqKey.isSome:
    Opt.some XMSSPubkey(blob: distinctBase(v.data.pqKey.get.pubkey))
  else:
    Opt.none(XMSSPubkey)

func pqKeystoreKey(v: AttachedValidator): Opt[PqKeystoreKey] =
  ## What the ERC-8519 keystore of ``v`` holds, when it has one.
  if v.kind == ValidatorKind.Local and v.data.kind == KeystoreKind.Local:
    v.data.pqKey
  else:
    Opt.none(PqKeystoreKey)

func shortLog*(v: AttachedValidator): string =
  case v.kind
  of ValidatorKind.Local:
    let xmssPubkey = v.pqKeystorePubkey.valueOr:
      return shortLog(v.pubkey)
    shortLog(xmssPubkey)
  of ValidatorKind.Remote:
    shortLog(v.pubkey)

func init*(T: type ValidatorPool,
           slashingProtectionDB: SlashingProtectionDB,
           doppelgangerDetectionEnabled: bool): T =
  ## Initialize the validator pool and the slashing protection service
  ## `genesis_validators_root` is used as an unique ID for the
  ## blockchain
  ## `backend` is the KeyValue Store backend
  T(
    slashingProtection: slashingProtectionDB,
    doppelgangerDetectionEnabled: doppelgangerDetectionEnabled)

template count*(pool: ValidatorPool): int =
  len(pool.validators)

proc addLocalValidator(
    pool: var ValidatorPool, keystore: KeystoreData,
    feeRecipient: Eth1Address, gasLimit: uint64): AttachedValidator =
  doAssert keystore.kind == KeystoreKind.Local
  let v = AttachedValidator(
    kind: ValidatorKind.Local,
    data: keystore,
    externalBuilderRegistration: Opt.none SignedValidatorRegistrationV1,
    activationEpoch: FAR_FUTURE_EPOCH
  )
  pool.validators[v.pubkey] = v

  # Fee recipient may change after startup, but we log the initial value here
  if keystore.pqKey.isSome:
    # The account seed is in the keystore: nothing to look up in a mnemonic
    v.pqAccountSeed = Opt.some keystore.pqKey.get.seed
    v.pqAccountSeedLookedUp = true
    notice "Local validator attached",
      pubkey = v.pubkey,
      validator = shortLog(v),
      xmss_pubkey = "0x" & keystore.pqKey.get.pubkey.toHex(),
      initial_fee_recipient = feeRecipient.toHex(),
      initial_gas_limit = gasLimit
  else:
    notice "Local validator attached",
      pubkey = v.pubkey,
      validator = shortLog(v),
      initial_fee_recipient = feeRecipient.toHex(),
      initial_gas_limit = gasLimit
  validators.set(pool.count().int64)

  v

proc addRemoteValidator(pool: var ValidatorPool, keystore: KeystoreData,
                        clients: seq[(RestClientRef, RemoteSignerInfo)],
                        feeRecipient: Eth1Address,
                        gasLimit: uint64): AttachedValidator =
  doAssert keystore.kind == KeystoreKind.Remote
  let v = AttachedValidator(
    kind: ValidatorKind.Remote,
    data: keystore,
    clients: clients,
    externalBuilderRegistration: Opt.none SignedValidatorRegistrationV1,
    activationEpoch: FAR_FUTURE_EPOCH,
  )
  pool.validators[v.pubkey] = v
  if RemoteKeystoreFlag.DynamicKeystore in keystore.flags:
    notice "Dynamic remote validator attached", pubkey = v.pubkey,
           validator = shortLog(v), remote_signer = $keystore.remotes,
           initial_fee_recipient = feeRecipient.toHex(),
           initial_gas_limit = gasLimit
  else:
    notice "Remote validator attached", pubkey = v.pubkey,
           validator = shortLog(v), remote_signer = $keystore.remotes,
           initial_fee_recipient = feeRecipient.toHex(),
           initial_gas_limit = gasLimit

  validators.set(pool.count().int64)

  v

proc addRemoteValidator(pool: var ValidatorPool,
                        keystore: KeystoreData,
                        feeRecipient: Eth1Address,
                        gasLimit: uint64): AttachedValidator =
  let
    httpFlags =
      if RemoteKeystoreFlag.IgnoreSSLVerification in keystore.flags:
        {HttpClientFlag.NoVerifyHost, HttpClientFlag.NoVerifyServerName}
      else:
        {}
    prestoFlags = {RestClientFlag.CommaSeparatedArray,
                   RestClientFlag.ResolveAlways}
    socketFlags = {SocketFlags.TcpNoDelay}
    clients =
      block:
        var res: seq[(RestClientRef, RemoteSignerInfo)]
        for remote in keystore.remotes:
          let client = RestClientRef.new(
            $remote.url, prestoFlags, httpFlags, socketFlags = socketFlags)
          if client.isErr():
            # TODO keep trying in case of temporary network failure
            warn "Unable to resolve distributed signer address",
                  remote_url = $remote.url, validator = $remote.pubkey
          else:
            res.add((client.get(), remote))
        res

  pool.addRemoteValidator(keystore, clients, feeRecipient, gasLimit)

proc addValidator*(pool: var ValidatorPool,
                   keystore: KeystoreData,
                   feeRecipient: Eth1Address,
                   gasLimit: uint64): AttachedValidator =
  pool.validators.withValue(keystore.pubkey, v):
    notice "Adding already-known validator", validator = shortLog(v[])
    return v[]

  case keystore.kind
  of KeystoreKind.Local:
    pool.addLocalValidator(keystore, feeRecipient, gasLimit)
  of KeystoreKind.Remote:
    pool.addRemoteValidator(keystore, feeRecipient, gasLimit)

func getValidator*(pool: ValidatorPool,
                   validatorKey: ValidatorPubKey): Opt[AttachedValidator] =
  let v = pool.validators.getOrDefault(validatorKey)
  if v == nil: Opt.none(AttachedValidator) else: Opt.some(v)

func contains*(pool: ValidatorPool, pubkey: ValidatorPubKey): bool =
  ## Returns ``true`` if validator with key ``pubkey`` present in ``pool``.
  pool.validators.contains(pubkey)

func contains*(pool: ValidatorPool, index: ValidatorIndex): bool =
  ## Returns ``true`` if validator with index ``index`` present in ``pool``.
  pool.indexSet.contains(index)

func setValidatorIndex*(pool: var ValidatorPool, validator: AttachedValidator,
                        index: ValidatorIndex) =
  pool.indexSet.incl(index)
  pool.byIndex[index] = validator
  validator.index = Opt.some(index)

func removeValidatorIndex(pool: var ValidatorPool, index: ValidatorIndex) =
  pool.indexSet.excl(index)
  pool.byIndex.del(index)

func getValidator*(pool: ValidatorPool,
                   index: ValidatorIndex): Opt[AttachedValidator] =
  let v = pool.byIndex.getOrDefault(index)
  if v == nil: Opt.none(AttachedValidator) else: Opt.some(v)

proc removeValidator*(pool: var ValidatorPool, pubkey: ValidatorPubKey) =
  ## Delete validator with public key ``pubkey`` from ``pool``.
  let validator = pool.validators.getOrDefault(pubkey)
  if not(isNil(validator)):
    if validator.index.isSome():
      pool.removeValidatorIndex(validator.index.get)
    pool.validators.del(pubkey)
    case validator.kind
    of ValidatorKind.Local:
      notice "Local validator detached", pubkey, validator = shortLog(validator)
    of ValidatorKind.Remote:
      if RemoteKeystoreFlag.DynamicKeystore in validator.data.flags:
        notice "Dynamic remote validator detached", pubkey,
               validator = shortLog(validator)
      else:
        notice "Remote validator detached", pubkey,
               validator = shortLog(validator)
    validators.set(pool.count().int64)

proc isDynamic*(pool: var ValidatorPool, pubkey: ValidatorPubKey): bool =
  ## Returns ``true`` if attached validator exists it is dynamic.
  let validator = pool.validators.getOrDefault(pubkey)
  if not(isNil(validator)):
    if (validator.kind == ValidatorKind.Remote) and
       (RemoteKeystoreFlag.DynamicKeystore in validator.data.flags):
      return true
  false

func needsUpdate*(validator: AttachedValidator): bool =
  validator.index.isNone() or validator.activationEpoch == FAR_FUTURE_EPOCH

proc updateValidator*(pool: var ValidatorPool,
                      validator: AttachedValidator,
                      validatorData: Opt[ValidatorAndIndex]) =
  defer: validator.updated = true

  let
    data = validatorData.valueOr:
      if not validator.updated:
        notice "Validator deposit not yet processed, monitoring",
          pubkey = validator.pubkey

      return
    index = data.index
    activationEpoch = data.validator.activation_epoch

  ## Update activation information for a validator
  if validator.index != Opt.some data.index:
    pool.setValidatorIndex(validator, data.index)
    validator.validator = Opt.some data.validator

  if validator.activationEpoch != data.validator.activation_epoch:
    # In theory, activation epoch could change but that's rare enough that it
    # shouldn't practically matter for the current uses
    info "Validator activation updated",
      validator = shortLog(validator), pubkey = validator.pubkey, index,
      activationEpoch

    validator.activationEpoch = activationEpoch

func invalidateValidatorRegistration*(
    pool: var ValidatorPool, pubkey: ValidatorPubKey) =
  # When the per-validator fee recipient changes via keymanager, the builder
  # API validator registration needs to be recomputed. This will happen when
  # next the registrations are sent, but ensure here that will happen rather
  # than relying on a now-outdated, cached, validator registration.
  pool.getValidator(pubkey).isErrOr:
    value.externalBuilderRegistration.reset()

proc close*(pool: var ValidatorPool) =
  ## Unlock and close all validator keystore's files managed by ``pool``.
  for validator in pool.validators.values():
    let res = validator.data.handle.closeLockedFile()
    if res.isErr():
      notice "Could not unlock validator's keystore file",
             pubkey = validator.pubkey, validator = shortLog(validator)
  pool.validators.clear()

iterator indices*(pool: ValidatorPool): ValidatorIndex =
  for item in pool.validators.values():
    if item.index.isSome():
      yield item.index.get()

iterator items*(pool: ValidatorPool): AttachedValidator =
  for item in pool.validators.values():
    yield item

proc doppelgangerChecked*(validator: AttachedValidator, epoch: Epoch) =
  ## Call when the validator was checked for activity in the given epoch

  if validator.doppelCheck.isNone():
    debug "Doppelganger first check",
      validator = shortLog(validator), epoch
  else:
    let check = validator.doppelCheck.get()
    if check > epoch:
      # Shouldn't happen but due to `await`, it may - consider turning into
      # assert
      debug "Doppelganger reordered check",
        validator = shortLog(validator), check, epoch
      return

    if epoch - check > 1:
      debug "Doppelganger stale check",
        validator = shortLog(validator), check, epoch

  validator.doppelCheck = Opt.some epoch

proc doppelgangerActivity*(validator: AttachedValidator, epoch: Epoch) =
  ## Call when we performed a doppelganger-monitored activity in the epoch
  if validator.doppelActivity.isNone():
    debug "Doppelganger first activity",
      validator = shortLog(validator), epoch
  else:
    let activity = validator.doppelActivity.get()
    if activity > epoch:
      # Shouldn't happen but due to `await`, it may - consider turning into
      # assert
      debug "Doppelganger reordered activity",
        validator = shortLog(validator), activity, epoch
      return

    if epoch - activity > 1:
      # We missed work in some epoch
      debug "Doppelganger stale activity",
        validator = shortLog(validator), activity, epoch

  validator.doppelActivity = Opt.some epoch

func triggersDoppelganger*(v: AttachedValidator, epoch: Epoch): bool =
  ## Returns true iff we have proof that an activity in the given epoch
  ## triggers doppelganger detection: this means the network was active for this
  ## validator during the given epoch (via doppelgangerChecked) but the activity
  ## did not originate from this instance.

  if v.doppelActivity.isSome() and v.doppelActivity.get() >= epoch:
    false # This was our own activity
  elif v.doppelCheck.isNone():
    false # Can't prove that the activity triggers the check
  else:
    v.doppelCheck.get() == epoch

func doppelgangerReady*(validator: AttachedValidator, slot: Slot): bool =
  ## Returns true iff the validator has passed doppelganger detection by being
  ## monitored in the previous epoch (or the given epoch is the activation
  ## epoch, in which case we always consider it ready)
  ##
  ## If we checked doppelganger, we allow the check to lag by one slot to avoid
  ## a race condition where the check for epoch N is ongoing and block
  ## block production for slot_start(N+1) is about to happen
  let epoch = slot.epoch
  epoch == validator.activationEpoch or
    (validator.doppelCheck.isSome and
      (((validator.doppelCheck.get() + 1) == epoch) or
      (((validator.doppelCheck.get() + 2).start_slot) == slot)))

func nonSlashableDutiesSafe*(consensusFork: ConsensusFork): bool =
  ## Whether duties that are not slashable can run during doppelganger
  ## detection.
  ## A PQ message is signed with XMSS, and each signature spends a one-time
  ## leaf.
  ## Two instances of one key would sign different messages with the same
  ## leaf, which exposes the key.
  consensusFork != ConsensusFork.Izar

proc getValidatorForDuties*(
    pool: ValidatorPool, key: ValidatorPubKey | ValidatorIndex, slot: Slot,
    slashingSafe: bool):
    Opt[AttachedValidator] =
  ## Return validator only if it is ready for duties (has index and has passed
  ## doppelganger check where applicable)
  let validator = ? pool.getValidator(key)
  if validator.index.isNone():
    return Opt.none(AttachedValidator)

  # Sync committee duties are not slashable, so we perform them even during
  # doppelganger detection
  if pool.doppelgangerDetectionEnabled and
      not validator.doppelgangerReady(slot) and
      not slashingSafe:
    notice "Doppelganger detection active - " &
          "skipping validator duties while observing the network",
            validator = shortLog(validator),
            slot,
            doppelCheck = validator.doppelCheck,
            activationEpoch = shortLog(validator.activationEpoch)

    return Opt.none(AttachedValidator)

  return Opt.some(validator)

func triggersDoppelganger*(
    pool: ValidatorPool, pubkey: ValidatorPubKey, epoch: Epoch): bool =
  let v = pool.getValidator(pubkey)
  v.isSome() and v[].triggersDoppelganger(epoch)

proc updateDynamicValidators*(pool: ref ValidatorPool,
                              web3signerUrl: Web3SignerUrl,
                              keystores: openArray[KeystoreData],
                              addProc: AddValidatorProc) =
  var
    keystoresTable: Table[ValidatorPubKey, Opt[KeystoreData]]
    deleteValidators: seq[ValidatorPubKey]

  for keystore in keystores:
    keystoresTable[keystore.pubkey] = Opt.some(keystore)

  # We preserve `Local` and `Remote` keystores which are not from dynamic set,
  # and also we removing all the dynamic keystores which are not part of new
  # dynamic set.
  for validator in pool[].items():
    if validator.kind == ValidatorKind.Remote:
      if RemoteKeystoreFlag.DynamicKeystore in validator.data.flags:
        let keystore = keystoresTable.getOrDefault(validator.pubkey)
        if keystore.isSome():
          # Just update validator's `data` field with new data from keystore.
          validator.data = keystore.get()
        elif validator.data.remotes[0].url == HttpHostUri(web3signerUrl.url):
          # The "dynamic" keystores are guaratneed to not be distributed
          # so they have a single remote. This code ensures that we are
          # deleting all previous dynamically obtained keystores which
          # were associated with a particular Web3Signer when the same
          # signer no longer serves them.
          deleteValidators.add(validator.pubkey)

  for pubkey in deleteValidators:
    pool[].removeValidator(pubkey)

  # Adding new dynamic keystores.
  for keystore in keystores.items():
    let res = pool[].getValidator(keystore.pubkey)
    if res.isSome():
      let validator = res.get()
      if validator.kind != ValidatorKind.Remote or
         RemoteKeystoreFlag.DynamicKeystore notin validator.data.flags:
        warn "Attempt to replace local validator with dynamic remote validator",
             pubkey = validator.pubkey, validator = shortLog(validator),
             remote_signer = $keystore.remotes,
             local_validator_kind = validator.kind
    else:
      addProc(keystore)

proc signWithDistributedKey(v: AttachedValidator,
                            request: Web3SignerRequest): Future[SignatureResult]
                           {.async: (raises: [CancelledError]).} =
  doAssert v.data.threshold <= uint32(v.clients.len)

  let
    deadline = sleepAsync(WEB3_SIGNER_DELAY_TOLERANCE)
    signatureReqs = mapIt(v.clients,
      it[0].signData(it[1].pubkey, deadline, WEB3_SIGNER_ATTEMPTS_COUNT,
                     request))

  await allFutures(signatureReqs)

  if not(deadline.finished()): await cancelAndWait(deadline)

  var shares: seq[SignatureShare]
  var neededShares = v.data.threshold

  for i, req in signatureReqs:
    template shareInfo: untyped = v.clients[i][1]
    if req.completed() and req.value().isOk:
      shares.add req.value.get.toSignatureShare(shareInfo.id)
      neededShares = neededShares - 1
    else:
      warn "Failed to obtain signature from remote signer",
           pubkey = shareInfo.pubkey,
           signerUrl = $(v.clients[i][0].address),
           reason = req.read.error.message,
           kind = req.read.error.kind

    if neededShares == 0:
      let recovered = shares.recoverSignature()
      return SignatureResult.ok recovered.toValidatorSig

  SignatureResult.err "Not enough shares to recover the signature"

proc signWithSingleKey(v: AttachedValidator,
                       request: Web3SignerRequest): Future[SignatureResult]
                       {.async: (raises: [CancelledError]).} =
  doAssert v.clients.len == 1
  let
    deadline = sleepAsync(WEB3_SIGNER_DELAY_TOLERANCE)
    (client, info) = v.clients[0]
    res = await client.signData(
      info.pubkey, deadline, WEB3_SIGNER_ATTEMPTS_COUNT, request)

  if not(deadline.finished()): await cancelAndWait(deadline)
  if res.isErr():
    SignatureResult.err(res.error.message)
  else:
    SignatureResult.ok(res.get().toValidatorSig())

proc signData(v: AttachedValidator,
              request: Web3SignerRequest): Future[SignatureResult]
              {.async: (raises: [CancelledError], raw: true).} =
  doAssert v.kind == ValidatorKind.Remote
  debug "Signing request with remote signer",
    validator = shortLog(v), kind = request.kind
  if v.clients.len == 1:
    v.signWithSingleKey(request)
  else:
    v.signWithDistributedKey(request)

proc init(T: type Web3SignerForkedBeaconBlock, blck: ForkyBeaconBlock | ForkyBlindedBeaconBlock): Web3SignerForkedBeaconBlock =
  Web3SignerForkedBeaconBlock(kind: typeof(blck).kind, data: blck.toBeaconBlockHeader())

proc forkIndex(
    prop: ProvenProperty, fork: static ConsensusFork): GeneralizedIndex =
  when fork < ConsensusFork.Fulu:
    static: raiseAssert "Unsupported fork " & $fork
  elif fork == ConsensusFork.Fulu:
    prop.fuluIndex
  elif fork == ConsensusFork.Gloas or fork == ConsensusFork.Izar:
    prop.gloasIndex
  elif fork == ConsensusFork.Heze:
    debugHezeComment "add hezeIndex to ProvenProperty"
    prop.gloasIndex
  else:
    static: raiseAssert "Unknown fork " & $fork

# https://github.com/ethereum/consensus-specs/blob/v1.5.0-beta.2/specs/phase0/validator.md#signature
proc getBlockSignature*(v: AttachedValidator, fork: Fork,
                        genesis_validators_root: Eth2Digest,
                        block_root: Eth2Digest,
                        blck: ForkyBeaconBlock | ForkyBlindedBeaconBlock
                       ): Future[SignatureResult]
                       {.async: (raises: [CancelledError]).} =
  case v.kind
  of ValidatorKind.Local:
    SignatureResult.ok(
      get_block_signature(
        fork, genesis_validators_root, blck.slot, block_root,
        v.data.privateKey).toValidatorSig())
  of ValidatorKind.Remote:
    const consensusFork = typeof(blck).kind
    when consensusFork >= ConsensusFork.Bellatrix:
      let
        fbb = Web3SignerForkedBeaconBlock.init(blck)
        web3signerRequest =
          case v.data.remoteType
          of RemoteSignerType.Web3Signer:
            Web3SignerRequest.init(fork, genesis_validators_root, fbb)
          of RemoteSignerType.VerifyingWeb3Signer:
            when consensusFork >= ConsensusFork.Fulu:
              template blockPropertiesProofs(): seq[Web3SignerMerkleProof] =
                var proofs: seq[Web3SignerMerkleProof]

                for prop in v.data.provenBlockProperties:
                  let idx = prop.forkIndex(consensusFork)
                  if idx > 0.GeneralizedIndex:
                    proofs.add Web3SignerMerkleProof(
                      index: idx,
                      proof: ?build_proof(blck.body, idx))
                  else:
                    warn "Skipping proof of unsupported property",
                      consensusFork, prop = prop.path

                proofs

              Web3SignerRequest.init(
                fork, genesis_validators_root, fbb, blockPropertiesProofs())
            else:
              return err("Unsupported fork for verifying Web3Signer: " & $typeof(blck).kind)

      await v.signData(web3signerRequest)
    else:
      return err("Unsupported fork for Web3Signer: " & $consensusFork)

proc getBlockSignature*(v: AttachedValidator, fork: Fork,
                        genesis_validators_root: Eth2Digest,
                        block_root: Eth2Digest,
                        blck: ForkedBeaconBlock
                       ): Future[SignatureResult]
                       {.async: (raises: [CancelledError], raw: true).} =
  withBlck(blck):
    getBlockSignature(v, fork, genesis_validators_root, block_root, forkyBlck)

proc getBlockSignature*(v: AttachedValidator, fork: Fork,
                        genesis_validators_root: Eth2Digest,
                        block_root: Eth2Digest,
                        blck: ForkyBlockContents
                       ): Future[SignatureResult]
                       {.async: (raises: [CancelledError], raw: true).} =
  v.getBlockSignature(fork, genesis_validators_root, block_root, blck.`block`)

proc getBlockSignature*(v: AttachedValidator, fork: Fork,
                        genesis_validators_root: Eth2Digest,
                        block_root: Eth2Digest,
                        blck: ForkedMaybeBlindedBeaconBlock
                       ): Future[SignatureResult]
                       {.async: (raises: [CancelledError], raw: true).} =
  withForkyMaybeBlindedBlck(blck):
    v.getBlockSignature(fork, genesis_validators_root, block_root, forkyMaybeBlindedBlck)

# https://github.com/ethereum/consensus-specs/blob/v1.4.0/specs/phase0/validator.md#aggregate-signature
proc getAttestationSignature*(v: AttachedValidator, fork: Fork,
                              genesis_validators_root: Eth2Digest,
                              data: AttestationData
                             ): Future[SignatureResult]
                             {.async: (raises: [CancelledError]).} =
  case v.kind
  of ValidatorKind.Local:
    SignatureResult.ok(
      get_attestation_signature(
        fork, genesis_validators_root, data,
        v.data.privateKey).toValidatorSig())
  of ValidatorKind.Remote:
    let request = Web3SignerRequest.init(fork, genesis_validators_root, data)
    await v.signData(request)

# https://github.com/ethereum/consensus-specs/blob/v1.4.0/specs/phase0/validator.md#broadcast-aggregate
proc getAggregateAndProofSignature*(
    v: AttachedValidator,
    fork: Fork,
    genesis_validators_root: Eth2Digest,
    aggregate_and_proof:
      phase0.AggregateAndProof | electra.AggregateAndProof |
      gloas.AggregateAndProof,
): Future[SignatureResult] {.async: (raises: [CancelledError]).} =
  case v.kind
  of ValidatorKind.Local:
    SignatureResult.ok(
      get_aggregate_and_proof_signature(
        fork, genesis_validators_root, aggregate_and_proof,
        v.data.privateKey).toValidatorSig()
    )
  of ValidatorKind.Remote:
    let request = Web3SignerRequest.init(
      fork, genesis_validators_root, aggregate_and_proof)
    await v.signData(request)

# https://github.com/ethereum/consensus-specs/blob/v1.5.0-alpha.10/specs/altair/validator.md#prepare-sync-committee-message
proc getSyncCommitteeMessage*(v: AttachedValidator,
                              fork: Fork,
                              genesis_validators_root: Eth2Digest,
                              slot: Slot,
                              beacon_block_root: Eth2Digest
                             ): Future[SyncCommitteeMessageResult]
                             {.async: (raises: [CancelledError]).} =
  let signature =
    case v.kind
    of ValidatorKind.Local:
      SignatureResult.ok(get_sync_committee_message_signature(
        fork, genesis_validators_root, slot, beacon_block_root,
        v.data.privateKey).toValidatorSig())
    of ValidatorKind.Remote:
      let request = Web3SignerRequest.init(
        fork, genesis_validators_root, beacon_block_root, slot)
      await v.signData(request)

  if signature.isErr:
    return err("Failed to obtain signature")

  ok(
    SyncCommitteeMessage(
      slot: slot,
      beacon_block_root: beacon_block_root,
      validator_index: uint64(v.index.get()),
      signature: signature.get()
    )
  )

# https://github.com/ethereum/consensus-specs/blob/v1.5.0-beta.2/specs/altair/validator.md#aggregation-selection
proc getSyncCommitteeSelectionProof*(v: AttachedValidator, fork: Fork,
                                     genesis_validators_root: Eth2Digest,
                                     slot: Slot,
                                     subcommittee_index: SyncSubcommitteeIndex
                                    ): Future[SignatureResult]
                                    {.async: (raises: [CancelledError]).} =
  case v.kind
  of ValidatorKind.Local:
    SignatureResult.ok(get_sync_committee_selection_proof(
      fork, genesis_validators_root, slot, subcommittee_index,
      v.data.privateKey).toValidatorSig())
  of ValidatorKind.Remote:
    let request = Web3SignerRequest.init(
      fork, genesis_validators_root,
      SyncAggregatorSelectionData(
        slot: slot, subcommittee_index: uint64 subcommittee_index)
    )
    await v.signData(request)

# https://github.com/ethereum/consensus-specs/blob/v1.5.0-alpha.10/specs/altair/validator.md#broadcast-sync-committee-contribution
proc getContributionAndProofSignature*(v: AttachedValidator, fork: Fork,
                                       genesis_validators_root: Eth2Digest,
                                       contribution_and_proof: ContributionAndProof
                                      ): Future[SignatureResult]
                                      {.async: (raises: [CancelledError]).} =
  case v.kind
  of ValidatorKind.Local:
    SignatureResult.ok(get_contribution_and_proof_signature(
      fork, genesis_validators_root, contribution_and_proof,
      v.data.privateKey).toValidatorSig())
  of ValidatorKind.Remote:
    let request = Web3SignerRequest.init(
      fork, genesis_validators_root, contribution_and_proof)
    await v.signData(request)

# https://github.com/ethereum/consensus-specs/blob/v1.5.0-beta.2/specs/phase0/validator.md#randao-reveal
proc getEpochSignature*(v: AttachedValidator, fork: Fork,
                        genesis_validators_root: Eth2Digest, epoch: Epoch
                       ): Future[SignatureResult]
                       {.async: (raises: [CancelledError]).} =
  if v.epochSignature.isSome and v.epochSignature.get.epoch == epoch:
    return SignatureResult.ok(v.epochSignature.get.signature)

  let signature =
    case v.kind
    of ValidatorKind.Local:
      SignatureResult.ok(get_epoch_signature(
        fork, genesis_validators_root, epoch,
        v.data.privateKey).toValidatorSig())
    of ValidatorKind.Remote:
      let request = Web3SignerRequest.init(
        fork, genesis_validators_root, epoch)
      await v.signData(request)

  if signature.isErr:
    return signature

  v.epochSignature = Opt.some((epoch, signature.get))
  signature

# https://github.com/ethereum/consensus-specs/blob/v1.5.0-beta.4/specs/phase0/validator.md#aggregation-selection
proc getSlotSignature*(v: AttachedValidator, fork: Fork,
                       genesis_validators_root: Eth2Digest, slot: Slot
                      ): Future[SignatureResult]
                      {.async: (raises: [CancelledError]).} =
  if v.slotSignature.isSome and v.slotSignature.get.slot == slot:
    return SignatureResult.ok(v.slotSignature.get.signature)

  let signature =
    case v.kind
    of ValidatorKind.Local:
      SignatureResult.ok(get_slot_signature(
        fork, genesis_validators_root, slot,
        v.data.privateKey).toValidatorSig())
    of ValidatorKind.Remote:
      let request = Web3SignerRequest.init(fork, genesis_validators_root, slot)
      await v.signData(request)

  if signature.isErr:
    return signature

  v.slotSignature = Opt.some((slot, signature.get))
  return signature

proc getValidatorExitSignature*(v: AttachedValidator, fork: Fork,
                                genesis_validators_root: Eth2Digest,
                                voluntary_exit: VoluntaryExit
                               ): Future[SignatureResult]
                               {.async: (raises: [CancelledError]).} =
  case v.kind
  of ValidatorKind.Local:
    SignatureResult.ok(get_voluntary_exit_signature(
      fork, genesis_validators_root, voluntary_exit,
      v.data.privateKey).toValidatorSig())
  of ValidatorKind.Remote:
    let request = Web3SignerRequest.init(fork, genesis_validators_root,
                                          voluntary_exit)
    await v.signData(request)

# https://github.com/ethereum/builder-specs/blob/v0.4.0/specs/bellatrix/builder.md#signing
proc getBuilderSignature*(v: AttachedValidator, genesis_fork_version: Version,
    validatorRegistration: ValidatorRegistrationV1):
    Future[SignatureResult] {.async: (raises: [CancelledError]).} =
  case v.kind
  of ValidatorKind.Local:
    SignatureResult.ok(get_builder_signature(
      genesis_fork_version, validatorRegistration, v.data.privateKey).toValidatorSig())
  of ValidatorKind.Remote:
    let request = Web3SignerRequest.init(ZERO_HASH, validatorRegistration)
    await v.signData(request)

# https://github.com/ethereum/consensus-specs/blob/v1.6.1/specs/gloas/validator.md#constructing-payload_attestations
proc getPayloadAttestationSignature*(v: AttachedValidator, fork: Fork,
                              genesis_validators_root: Eth2Digest,
                              data: PayloadAttestationData,
                             ): Future[SignatureResult]
                             {.async: (raises: [CancelledError]).} =
  case v.kind
  of ValidatorKind.Local:
    SignatureResult.ok(
      get_payload_attestation_message_signature(
        fork, genesis_validators_root, data,
        v.data.privateKey).toValidatorSig())
  of ValidatorKind.Remote:
    await v.signData(
      Web3SignerRequest.init(fork, genesis_validators_root, data))

proc getExecutionPayloadEnvelopeSignature*(v: AttachedValidator, fork: Fork,
                              genesis_validators_root: Eth2Digest,
                              slot: Slot,
                              envelope: gloas.ExecutionPayloadEnvelope |
                                        heze.ExecutionPayloadEnvelope,
                             ): Future[SignatureResult]
                             {.async: (raises: [CancelledError]).} =
  case v.kind
  of ValidatorKind.Local:
    SignatureResult.ok(
      get_execution_payload_envelope_signature(
        fork, genesis_validators_root, slot.epoch, envelope,
        v.data.privateKey).toValidatorSig())
  of ValidatorKind.Remote:
    when typeof(envelope).kind >= ConsensusFork.Heze:
      debugHezeComment "remote signing of Heze execution payload envelopes"
      SignatureResult.err(
        "Remote signing of Heze execution payload envelopes not supported")
    else:
      await v.signData(
        Web3SignerRequest.init(fork, genesis_validators_root, envelope))

proc getProposerPreferencesSignature*(v: AttachedValidator, fork: Fork,
                              genesis_validators_root: Eth2Digest,
                              data: ProposerPreferences,
                             ): Future[SignatureResult]
                             {.async: (raises: [CancelledError]).} =
  case v.kind
  of ValidatorKind.Local:
    SignatureResult.ok(
      get_proposer_preferences_signature(
        fork, genesis_validators_root, data,
        v.data.privateKey).toValidatorSig())
  of ValidatorKind.Remote:
    await v.signData(
      Web3SignerRequest.init(fork, genesis_validators_root, data))

proc getBuilderRequestAuthSignature*(
    v: AttachedValidator, genesis_fork_version: Version,
    request_auth: BuilderRequestAuth):
    Future[SignatureResult] {.async: (raises: [CancelledError]).} =
  case v.kind
  of ValidatorKind.Local:
    SignatureResult.ok(
      get_builder_request_auth_signature(
        genesis_fork_version, request_auth,
        v.data.privateKey).toValidatorSig())
  of ValidatorKind.Remote:
    await v.signData(Web3SignerRequest.init(request_auth))

# PQ: leanXMSS signing
# https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/izar/validator.md
#
# The seeds of the PQ keys of a validator are expanded from its ERC-8517
# account seed: the secret of its keystore when that is an ERC-8519 one, else
# the one found for its BLS key when the node has the mnemonic of its keys
# (`pqSeedSource`). Without either they derive from the BLS secret key, as on
# the first PQ devnets:
# the XMSS seed is `sha256("leanxmss-seed" || sk)` and the VRF seed
# `sha256("vrf-seed" || sk)`.

type PqSignatureResult* = Result[XMSSSignature, string]

func xmssSeed(validator: AttachedValidator): array[32, byte] =
  if validator.pqAccountSeed.isSome:
    derive_xmss_seed(validator.pqAccountSeed.get)
  else:
    toSha256Digest(
      @("leanxmss-seed".toOpenArrayByte(0, 12)) &
      @(validator.data.privateKey.toRaw()))

func vrfSeed(validator: AttachedValidator): array[32, byte] =
  if validator.pqAccountSeed.isSome:
    derive_vrf_seed(validator.pqAccountSeed.get)
  else:
    toSha256Digest(
      @("vrf-seed".toOpenArrayByte(0, 7)) &
      @(validator.data.privateKey.toRaw()))

const PQ_SEED_ACCOUNT_SCAN = 1'u64 shl 17
  ## Accounts of the mnemonic looked through for the keys of local
  ## validators when no upper bound is configured

proc loadPqSeedSource*(
    mnemonicFile: string, chainId, accountMin, accountMax: uint64):
    Result[PqSeedSource, string] =
  ## The source of ERC-8517 account seeds that the mnemonic in
  ## ``mnemonicFile`` gives on the network of ``chainId``. Its accounts are
  ## looked through from ``accountMin`` up to ``accountMax``, or a fixed
  ## number of them when that is not above ``accountMin``.
  if chainId < 1 or chainId >= HARDENED_OFFSET:
    return err("chain ID " & $chainId & " is not in [1, 2**31)")
  if accountMin >= HARDENED_OFFSET or accountMax > HARDENED_OFFSET:
    return err("accounts must be below 2**31")
  let words = readAllChars(mnemonicFile).valueOr:
    return err("cannot read " & mnemonicFile & ": " & ioErrorMsg(error))
  var mnemonic: Mnemonic
  if not validateMnemonic(words, mnemonic):
    return err(mnemonicFile & " does not hold a valid mnemonic")
  let source = PqSeedSource(
    seed: getSeed(mnemonic, KeystorePass.init ""),
    chainId: chainId, accountMin: accountMin, accountMax: accountMax)
  burnMem(mnemonic)
  ok source

proc assignPqAccountSeeds*(pool: var ValidatorPool) =
  ## Find the ERC-8517 account seed of each local validator that has none:
  ## that of the account whose index is the ERC-2334 index of the validator's
  ## BLS key in the seed of `pqSeedSource`. A validator whose key is not found
  ## there keeps deriving its PQ keys from its BLS key.
  let source = pool.pqSeedSource.valueOr:
    return
  var pending: Table[ValidatorPubKey, AttachedValidator]
  for validator in pool.validators.values:
    if validator.kind == ValidatorKind.Local and validator.pqKeys.isNil and
        validator.pqAccountSeed.isNone and not validator.pqAccountSeedLookedUp:
      pending[validator.pubkey] = validator
  if pending.len == 0:
    return

  let
    roleNode = derive_role_node(
        seq[byte](source.seed), source.chainId, ROLE_VALIDATOR).valueOr:
      error "Cannot derive PQ seeds from the mnemonic",
        chainId = source.chainId, reason = error
      return
    accountMax = min(
      HARDENED_OFFSET,
      if source.accountMax > source.accountMin: source.accountMax
      else: source.accountMin + PQ_SEED_ACCOUNT_SCAN)
    # m/12381/3600: the BLS signing key of account `i` is at `/i/0/0`
    blsParent = deriveMasterKey(source.seed).deriveChildKey(baseKeyPath)
    total = pending.len
  info "Looking up PQ account seeds of local validators",
    validators = total, accountMin = source.accountMin, accountMax

  var account = source.accountMin
  while account < accountMax and pending.len > 0:
    let pubkey = blsParent.deriveChildKey(
      [Natural account, 0, 0]).toPubKey().toPubKey()
    var validator: AttachedValidator
    if pending.pop(pubkey, validator):
      validator.pqAccountSeed = Opt.some(
        derive_account_seed(roleNode, account, generation = 0).expect(
          "checked range"))
      validator.pqAccount = Opt.some account
      validator.pqAccountSeedLookedUp = true
    inc account

  for validator in pending.values:
    validator.pqAccountSeedLookedUp = true
    warn "Validator key is not an account of the PQ seed mnemonic, " &
      "deriving its PQ keys from its BLS key",
      validator = shortLog(validator), accountMin = source.accountMin,
      accountMax
  info "PQ account seeds of local validators found",
    found = total - pending.len, missing = pending.len

func pqKeysFromBlsKey*(validator: AttachedValidator): bool =
  ## Whether the PQ keys of the local ``validator`` derive from its BLS key,
  ## for want of an account seed.
  validator.kind == ValidatorKind.Local and validator.pqAccountSeed.isNone

func needsPqKeys*(validator: AttachedValidator): bool =
  ## Whether the PQ keys of ``validator`` are still to be derived.
  validator.kind == ValidatorKind.Local and validator.pqKeys.isNil and
    not validator.pqKeystoreRefused

type
  XmssTreeCache* = object
    ## The caches of the PQ keys of a local validator, see `--xmss-cache-url`
    ## and `--vrf-cache-url`.
    pubkey*: XMSSPubkey
      ## The XMSS public key the cache is expected to be of
    trees*: seq[byte]
      ## The `treeCache` of the XMSS key; empty when not known
    vrfRecord*: seq[byte]
      ## The root of the VRF key followed by its `cache`; empty when not known

  XmssTreeCaches* = Table[ValidatorPubKey, XmssTreeCache]

  XmssPublicParam* = tuple
    pubkey: ValidatorPubKey
    param: array[XMSS_PUBLIC_PARAM_SIZE, byte]

func needsPqKeyRanges*(pool: ValidatorPool): bool =
  ## Whether the keys of a validator are still to be derived over the ranges
  ## of the network, for want of an ERC-8519 keystore that names its own.
  for validator in pool.validators.values:
    if validator.needsPqKeys and validator.pqKeystorePubkey.isNone:
      return true
  false

func hasPqKeystores*(pool: ValidatorPool): bool =
  ## Whether the keys of a validator are still to be derived from its
  ## ERC-8519 keystore.
  for validator in pool.validators.values:
    if validator.needsPqKeys and validator.pqKeystorePubkey.isSome:
      return true
  false

func parsePqRange*(value: string): Result[tuple[first, last: uint32], string] =
  ## A range `first:last` of leaf indices or slots, both ends included, or
  ## `full`, as the genesis tooling writes them.
  if value == "full":
    return ok((0'u32, high(uint32)))
  let parts = value.split(':')
  if parts.len != 2:
    return err("expected first:last or full, got " & value)
  try:
    let
      first = parseBiggestUInt(parts[0])
      last = parseBiggestUInt(parts[1])
    if first > last or last > high(uint32):
      return err("invalid range " & value)
    ok((uint32(first), uint32(last)))
  except ValueError:
    err("invalid range " & value)

proc pqPublicParams*(pool: ValidatorPool): seq[XmssPublicParam] =
  ## The public parameter of the XMSS key of each local validator whose PQ
  ## keys are not derived yet and that has no ERC-8519 keystore, which names
  ## the key. It is the first half of the XMSS public key and, unlike the
  ## second half, takes a single hash to compute.
  var res: seq[XmssPublicParam]
  let ranges = pool.pqKeyRanges.valueOr:
    return res
  for validator in pool.validators.values:
    if validator.needsPqKeys and validator.pqKeystorePubkey.isNone:
      let param = xmssPublicParam(xmssSeed(validator), ranges.xmss).valueOr:
        continue
      res.add (validator.pubkey, param)
  res

func vrfRecordRoot(record: openArray[byte]): Opt[VRFRoot] =
  ## The root a VRF record starts with, see `XmssTreeCache.vrfRecord`.
  if record.len <= VRF_VALUE_SIZE:
    return Opt.none(VRFRoot)
  var root: VRFRoot
  root.blob[0 ..< VRF_VALUE_SIZE] = record.toOpenArray(0, VRF_VALUE_SIZE - 1)
  Opt.some root

const PQ_MAX_HASHED_INDICES = 1'u64 shl 24
  ## The most leaves or slots of a key that are hashed for want of a cache:
  ## minutes on all cores. The `2^32` of a full tree take hours.

func isTooLong(range: XMSSLeafRange): bool =
  uint64(range.last) - uint64(range.first) >= PQ_MAX_HASHED_INDICES

func isCacheOver(
    cache: openArray[byte], range: XMSSLeafRange, size: int): bool =
  ## Whether ``cache`` is as long as one over ``range`` and starts with it.
  cache.len == size and
    uint32.fromBytesLE(cache.toOpenArray(0, 3)) == range.first and
    uint32.fromBytesLE(cache.toOpenArray(4, 7)) == range.last

proc readKeystoreCache(
    path: string, level: int, range: XMSSLeafRange, size: int): seq[byte] =
  ## The cache over ``range`` in the file at ``path``, next to an ERC-8519
  ## keystore: the version and the level of the file, then the cache. Empty
  ## when there is no such file, or not one that can be used.
  const version = 1'u8
  if not fileExists(path):
    return @[]
  let fileSize = getFileSize(path).valueOr:
    warn "Unable to read cache of PQ key", path, err = ioErrorMsg(error)
    return @[]
  if fileSize != int64(size + 2):
    warn "Cache of PQ key has another size than that of its key, not using it",
      path, size = fileSize, expected = size + 2, level
    return @[]
  let data = readAllBytes(path).valueOr:
    warn "Unable to read cache of PQ key", path, err = ioErrorMsg(error)
    return @[]
  if data.len != size + 2 or data[0] != version or data[1] != uint8(level) or
      not isCacheOver(data.toOpenArray(2, data.high), range, size):
    warn "Cache of PQ key is of another version, level or range than that of " &
      "its key, not using it", path, level, range = $range
    return @[]
  data[2 .. ^1]

proc checkPqKeystore(
    pool: ValidatorPool, key: PqKeystoreKey, chainId: uint64,
    ranges: PqKeyRanges, xmssSeed: array[32, byte]): Result[void, string] =
  ## The checks of an ERC-8519 keystore that come before its trees are hashed.
  if key.chainId != chainId:
    return err("the keystore is for the network with chain ID " &
      $key.chainId & ", not " & $chainId)
  if not pool.pqAllowPruning and (
      key.xmssLogLifetime != pqMaxLogLifetime or
      key.vrfLogLifetime != pqMaxLogLifetime):
    return err("the keys are pruned, which is for devnets only, see " &
      "--allow-devnet-pruning")
  let
    named = XMSSPubkey(blob: distinctBase(key.pubkey))
    param = xmssPublicParam(xmssSeed, ranges.xmss)
  if param != Opt.some(named.publicParam):
    return err("the public parameter of the leanXMSS key in the keystore is " &
      "not that of its seed")
  ok()

proc initPqKeys*(
    pool: var ValidatorPool, caches: XmssTreeCaches, currentSlot: Slot) =
  ## Derive the PQ keys of local validators that do not have them yet. A key
  ## with a cache in ``caches``, or next to its ERC-8519 keystore, loads in
  ## about a millisecond; hashing the trees of the others takes about a second
  ## per key for the ranges of a devnet. Both run on all cores.
  ##
  ## A key whose leaves used are not recorded skips some, by ``currentSlot``,
  ## see `unrecordedCounter`.
  type Pending = object
    validator: AttachedValidator
    keystore: Opt[PqKeystoreKey]
    ranges: PqKeyRanges
    xmssSeed, vrfSeed: array[32, byte]
    xmss: Opt[XMSSSecretKeyRef]
    vrf: Opt[VrfKeyRef]
    xmssBeside, vrfBeside: bool
      # Whether the cache is the one next to the keystore
  var
    pending: seq[Pending]
    noRanges, noChainId = 0
  for validator in pool.validators.values:
    if not validator.needsPqKeys:
      continue
    let
      keystore = validator.pqKeystoreKey
      xmssSeed = xmssSeed(validator)
    var ranges: PqKeyRanges
    if keystore.isSome:
      let chainId = pool.pqChainId.valueOr:
        inc noChainId
        continue
      ranges = PqKeyRanges(
        xmss: lifetimeRange(keystore.get.xmssLogLifetime),
        vrf: lifetimeRange(keystore.get.vrfLogLifetime))
      pool.checkPqKeystore(keystore.get, chainId, ranges, xmssSeed).isOkOr:
        error "Not using the keystore of a PQ validator",
          validator = shortLog(validator), pubkey = validator.pubkey,
          reason = error
        validator.pqKeystoreRefused = true
        continue
    else:
      ranges = pool.pqKeyRanges.valueOr:
        inc noRanges
        continue
    pending.add Pending(
      validator: validator, keystore: keystore, ranges: ranges,
      xmssSeed: xmssSeed, vrfSeed: vrfSeed(validator))
  if noRanges > 0:
    error "The ranges of the PQ keys of the network are not known, PQ " &
      "validator keys cannot be derived; see --pq-xmss-leaves and " &
      "--pq-vrf-slots", validators = noRanges
  if noChainId > 0:
    error "The chain ID of the network is not known, the keystores of PQ " &
      "validators cannot be used", validators = noChainId
  if pending.len == 0:
    return

  # Loading from a cache is about a millisecond per key: run on all cores,
  # a thousand keys take well under a second
  var
    # The caches to load from, `xmssCaches[j]` that of `pending[xmssAt[j]]`
    xmssAt, vrfAt: seq[int]
    xmssPubkeys: seq[XMSSPubkey]
    vrfRoots: seq[VRFRoot]
    xmssCaches, vrfCaches: seq[seq[byte]]
    xmssLoaded, vrfLoaded = 0
  let loadStart = Moment.now()
  for i, item in pending.mpairs:
    let
      xmssSize = xmssCacheSize(item.ranges.xmss)
      vrfSize = vrfCacheSize(item.ranges.vrf)
    var
      cache = caches.getOrDefault(item.validator.pubkey)
      vrfRoot = vrfRecordRoot(cache.vrfRecord)
      vrfCache: seq[byte]
    if vrfRoot.isSome:
      vrfCache = cache.vrfRecord[VRF_VALUE_SIZE .. ^1]
    if item.keystore.isSome:
      # The cache is checked against the key that the keystore names: that
      # of another key is not used. Else there may be one next to the keystore
      let
        key = item.keystore.get
        named = XMSSPubkey(blob: distinctBase(key.pubkey))
        namedRoot = VRFRoot(blob: distinctBase(key.vrfRoot))
      if cache.pubkey != named or
          not cache.trees.isCacheOver(item.ranges.xmss, xmssSize):
        cache.trees =
          if key.cachePath.len > 0:
            readKeystoreCache(
              key.cachePath & pqXmssCacheSuffix, XMSS_CACHED_LEVEL,
              item.ranges.xmss, xmssSize)
          else:
            @[]
        item.xmssBeside = true
      cache.pubkey = named
      if vrfRoot != Opt.some(namedRoot) or
          not vrfCache.isCacheOver(item.ranges.vrf, vrfSize):
        vrfCache =
          if key.cachePath.len > 0:
            readKeystoreCache(
              key.cachePath & pqVrfCacheSuffix, vrfCachedLevel(item.ranges.vrf),
              item.ranges.vrf, vrfSize)
          else:
            @[]
        item.vrfBeside = true
      vrfRoot = Opt.some namedRoot
    if cache.trees.len > 0:
      xmssAt.add i
      xmssPubkeys.add cache.pubkey
      xmssCaches.add cache.trees
    if vrfRoot.isSome and vrfCache.len > 0:
      vrfAt.add i
      vrfRoots.add vrfRoot.get
      vrfCaches.add vrfCache
  if xmssAt.len > 0:
    let loaded = newXMSSSecretKeysFromCaches(
      xmssAt.mapIt(pending[it].xmssSeed), xmssPubkeys, xmssCaches)
    for j, at in xmssAt:
      if loaded[j].isSome and loaded[j].get.leaves == pending[at].ranges.xmss:
        pending[at].xmss = loaded[j]
        inc xmssLoaded
      else:
        pending[at].xmssBeside = false
        # The cache is that of another key, or damaged
        warn "XMSS tree cache does not match the validator key, hashing " &
          "its trees instead", validator = shortLog(pending[at].validator),
          xmss_pubkey = shortLog(xmssPubkeys[j])
  if vrfAt.len > 0:
    let loaded = newVrfKeysFromCaches(
      vrfAt.mapIt(pending[it].vrfSeed), vrfRoots, vrfCaches)
    for j, at in vrfAt:
      let slots = pending[at].ranges.vrf
      if loaded[j].isSome and vrfCaches[j].isCacheOver(
          slots, vrfCacheSize(slots)):
        pending[at].vrf = loaded[j]
        inc vrfLoaded
      else:
        pending[at].vrfBeside = false
        warn "VRF tree cache does not match the validator key, hashing " &
          "its tree instead", validator = shortLog(pending[at].validator),
          vrf_root = shortLog(vrfRoots[j])
  if xmssLoaded > 0 or vrfLoaded > 0:
    info "Loaded PQ validator keys from their caches",
      xmss_keys = xmssLoaded, vrf_keys = vrfLoaded,
      dur = Moment.now() - loadStart

  # The keys over the same range are hashed together
  var xmssToDerive, vrfToDerive: Table[XMSSLeafRange, seq[int]]
  for i, item in pending.mpairs:
    if item.xmss.isNone:
      item.xmssBeside = false
      if item.ranges.xmss.isTooLong:
        error "No usable cache of a leanXMSS key with too many leaves to " &
          "hash them here", validator = shortLog(item.validator),
          leaves = $item.ranges.xmss
      else:
        xmssToDerive.mgetOrPut(item.ranges.xmss, @[]).add i
    if item.vrf.isNone:
      item.vrfBeside = false
      if item.ranges.vrf.isTooLong:
        error "No usable cache of a VRF key with too many slots to hash " &
          "them here", validator = shortLog(item.validator),
          slots = $item.ranges.vrf
      else:
        vrfToDerive.mgetOrPut(item.ranges.vrf, @[]).add i
  for leaves, at in xmssToDerive:
    info "Deriving XMSS keys of PQ validators",
      count = at.len, leaves = $leaves
    let derived = newXMSSSecretKeys(at.mapIt(pending[it].xmssSeed), leaves)
    for j, i in at:
      pending[i].xmss = derived[j]
  for slots, at in vrfToDerive:
    info "Hashing VRF trees of PQ validators",
      count = at.len, slots = $slots
    let derived = newVrfKeys(at.mapIt(pending[it].vrfSeed), slots)
    for j, i in at:
      pending[i].vrf = derived[j]

  var unrecorded = 0
  for item in pending:
    let
      validator = item.validator
      key = item.xmss.valueOr:
        warn "Unable to derive XMSS key", validator = shortLog(validator)
        validator.pqKeystoreRefused = item.keystore.isSome
        continue
      vrf = item.vrf.valueOr:
        warn "Unable to derive VRF key", validator = shortLog(validator)
        validator.pqKeystoreRefused = item.keystore.isSome
        continue
    if item.keystore.isSome:
      # ERC-8519: a keystore that names other keys than those of its seed is
      # refused. The tool that made it computed them wrongly
      let
        named = XMSSPubkey(blob: distinctBase(item.keystore.get.pubkey))
        namedRoot = VRFRoot(blob: distinctBase(item.keystore.get.vrfRoot))
      if named != key.pubkey or namedRoot != vrf.root:
        error "The keys of the seed in the keystore are not those that the " &
          "keystore names, not using the keystore",
          validator = shortLog(validator), pubkey = validator.pubkey,
          keystore_xmss_pubkey = named.toHex(),
          derived_xmss_pubkey = key.pubkey.toHex(),
          keystore_vrf_root = namedRoot.toHex(),
          derived_vrf_root = vrf.root.toHex()
        validator.pqKeystoreRefused = true
        continue
    let recorded =
      if pool.xmssLeafRecord.isNil:
        Opt.none(XMSSLeafCounter)
      else:
        pool.xmssLeafRecord.counter(key.pubkey).valueOr:
          # Signing reads the record again, and fails as long as this does
          error "Unable to read the leaf counter of an XMSS key",
            validator = shortLog(validator), xmss_pubkey = shortLog(key.pubkey),
            err = error
          Opt.none(XMSSLeafCounter)
    if recorded.isNone:
      inc unrecorded
    validator.pqKeys = PqValidatorKeys(
      xmss: key,
      vrf: vrf,
      leafCounter: recorded.get(unrecordedCounter(key.leaves, currentSlot)),
      leafRecord: pool.xmssLeafRecord,
      taskpool: pool.pqTaskpool,
      cachedByKeystore: item.xmssBeside and item.vrfBeside)
    key.prepare(validator.pqKeys.leafCounter.next_leaf_index)
    debug "Derived PQ validator keys",
      validator = shortLog(validator), xmss_pubkey = shortLog(key.pubkey),
      vrf_root = shortLog(vrf.root)

  if unrecorded > 0 and currentSlot > GENESIS_SLOT:
    warn "No leaf counter is recorded for XMSS keys, skipping leaves that " &
      "they may have signed at. This is expected for new validators. If the " &
      "keys were used before, restore the latest " & XmssLeafRecordName &
      " database of the validators directory instead",
      validators = unrecorded, slot = currentSlot

func xmssPubkey*(v: AttachedValidator): Opt[XMSSPubkey] =
  if v.pqKeys.isNil:
    Opt.none(XMSSPubkey)
  else:
    Opt.some v.pqKeys.xmss.pubkey

func vrfRoot*(v: AttachedValidator): Opt[VRFRoot] =
  ## The root of the VRF tree behind the validator's RANDAO reveals.
  if v.pqKeys.isNil:
    Opt.none(VRFRoot)
  else:
    Opt.some v.pqKeys.vrf.root

proc loadPqTreeCache*(pool: var ValidatorPool): XmssTreeCaches =
  ## The caches of the PQ keys of local validators that the node wrote to its
  ## file of them when it last ran, see `savePqTreeCache`: those of the
  ## validators whose PQ keys are not derived yet.
  var res: XmssTreeCaches
  if pool.pqTreeCachePath.len == 0:
    return res
  let start = Moment.now()
  pool.pqTreeCacheOnDisk.clear()
  for record in readPqTreeCache(pool.pqTreeCachePath):
    pool.pqTreeCacheOnDisk[record.pubkey] = (
      record.xmssPubkey, vrfRecordRoot(record.vrfRecord))
    let validator = pool.validators.getOrDefault(record.pubkey)
    if validator.isNil or validator.kind != ValidatorKind.Local or
        not validator.pqKeys.isNil:
      continue
    res[record.pubkey] = XmssTreeCache(
      pubkey: record.xmssPubkey, trees: record.xmssTrees,
      vrfRecord: record.vrfRecord)
  if pool.pqTreeCacheOnDisk.len > 0:
    info "Read trees of PQ validator keys",
      path = pool.pqTreeCachePath, records = pool.pqTreeCacheOnDisk.len,
      validators = res.len, dur = Moment.now() - start
  res

proc savePqTreeCache*(pool: var ValidatorPool) =
  ## Write the caches of the PQ keys of local validators to the file the node
  ## keeps them in, unless it holds them already: when the node starts again,
  ## it loads them instead of hashing the trees, which takes a second per key.
  ## Keys whose caches are next to their keystores are left out.
  if pool.pqTreeCachePath.len == 0:
    return
  var
    current: Table[ValidatorPubKey, PqTreeCacheSummary]
    changed = false
  for validator in pool.validators.values:
    if validator.pqKeys.isNil or validator.pqKeys.cachedByKeystore:
      continue
    let summary: PqTreeCacheSummary = (
      validator.pqKeys.xmss.pubkey, Opt.some validator.pqKeys.vrf.root)
    if pool.pqTreeCacheOnDisk.getOrDefault(validator.pubkey) != summary:
      changed = true
    current[validator.pubkey] = summary
  if current.len == 0 or
      (not changed and current.len == pool.pqTreeCacheOnDisk.len):
    return

  let start = Moment.now()
  var writer = PqTreeCacheWriter.init(pool.pqTreeCachePath).valueOr:
    warn "Unable to write trees of PQ validator keys",
      path = pool.pqTreeCachePath, err = error
    return
  for validator in pool.validators.values:
    if validator.pqKeys.isNil or validator.pqKeys.cachedByKeystore:
      continue
    writer.add(PqTreeCacheRecord(
        pubkey: validator.pubkey, xmssPubkey: validator.pqKeys.xmss.pubkey,
        xmssTrees: validator.pqKeys.xmss.treeCache(),
        vrfRecord:
          @(validator.pqKeys.vrf.root.blob) & validator.pqKeys.vrf.cacheRecord())
    ).isOkOr:
      writer.abandon()
      warn "Unable to write trees of PQ validator keys",
        path = pool.pqTreeCachePath, err = error
      return
  writer.finish().isOkOr:
    warn "Unable to write trees of PQ validator keys",
      path = pool.pqTreeCachePath, err = error
    return
  pool.pqTreeCacheOnDisk = current
  info "Wrote trees of PQ validator keys",
    path = pool.pqTreeCachePath, validators = current.len,
    dur = Moment.now() - start

const MaxRecentSignatures = 64

proc xmssSign(
    v: AttachedValidator, signing_root: Eth2Digest
): Future[PqSignatureResult] {.async: (raises: [CancelledError]).} =
  ## Sign ``signing_root`` at the next unused leaf of the key, in a thread when
  ## the pool has any. The leaf is recorded as used before, on the event loop.
  ##
  ## https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/izar/validator.md#protection-best-practices
  if v.kind != ValidatorKind.Local:
    return err("PQ signing supports local validators only")
  if v.pqKeys.isNil:
    return err("PQ keys not derived")
  v.pqKeys.recentSignatures.withValue(signing_root, signature):
    return ok signature[]
  let
    keys = v.pqKeys
    leaf_index =
      if keys.leafRecord.isNil:
        ? keys.leafCounter.nextLeaf(keys.xmss.leaves)
      else:
        ? keys.leafRecord.reserve(
          keys.xmss.pubkey, keys.xmss.leaves, keys.leafCounter)
    signature = (await keys.xmss.signAsync(
        leaf_index, signing_root.data, keys.taskpool)).valueOr:
      return err("XMSS signing failed")
  if keys.recentSignatures.len >= MaxRecentSignatures:
    keys.recentSignatures.clear()
  keys.recentSignatures[signing_root] = signature
  ok signature

proc getVrfProof*(v: AttachedValidator, slot: Slot): Result[VRFProof, string] =
  ## The RANDAO reveal of a PQ block: the VRF tree leaf of ``slot`` and its
  ## Merkle branch.
  if v.pqKeys.isNil:
    return err("PQ keys not derived")
  if distinctBase(slot) >= (1'u64 shl VRF_TREE_DEPTH):
    return err("Slot beyond the VRF tree")
  let proof = v.pqKeys.vrf.proof(distinctBase(slot)).valueOr:
    return err("Slot outside the range of the VRF key, see --pq-vrf-slots")
  ok proof

proc getPqBlockSignature*(
    v: AttachedValidator, fork: Fork, genesis_validators_root: Eth2Digest,
    slot: Slot, block_root: Eth2Digest): Future[PqSignatureResult] {.
    async: (raises: [CancelledError], raw: true).} =
  v.xmssSign(
    compute_block_signing_root(fork, genesis_validators_root, slot, block_root))

proc getPqAttestationSignature*(
    v: AttachedValidator, fork: Fork, genesis_validators_root: Eth2Digest,
    data: AttestationData): Future[PqSignatureResult] {.
    async: (raises: [CancelledError], raw: true).} =
  v.xmssSign(
    compute_attestation_signing_root(fork, genesis_validators_root, data))

proc getPqPayloadAttestationSignature*(
    v: AttachedValidator, fork: Fork, genesis_validators_root: Eth2Digest,
    data: PayloadAttestationData): Future[PqSignatureResult] {.
    async: (raises: [CancelledError], raw: true).} =
  v.xmssSign(
    compute_payload_attestation_message_signing_root(
      fork, genesis_validators_root, data))

proc getPqExecutionPayloadEnvelopeSignature*(
    v: AttachedValidator, fork: Fork, genesis_validators_root: Eth2Digest,
    block_slot: Slot, envelope: PqExecutionPayloadEnvelope):
    Future[PqSignatureResult] {.
    async: (raises: [CancelledError], raw: true).} =
  v.xmssSign(
    compute_execution_payload_envelope_signing_root(
      fork, genesis_validators_root, envelope.slot.epoch, envelope))

proc getPqProposerPreferencesSignature*(
    v: AttachedValidator, fork: Fork, genesis_validators_root: Eth2Digest,
    data: ProposerPreferences): Future[PqSignatureResult] {.
    async: (raises: [CancelledError]).} =
  ## A validator MUST NOT sign two different preferences for the same
  ## proposal slot, even if the dependent root changes.
  if v.pqKeys.isNil:
    return err("PQ keys not derived")
  let signing_root = compute_proposer_preferences_signing_root(
    fork, genesis_validators_root, data)
  v.pqKeys.signedPreferences.withValue(data.proposal_slot, signed):
    if signed[] != signing_root:
      return err("Other proposer preferences are signed for slot " &
        $data.proposal_slot)
  do:
    # Those of past epochs are of no more use
    var past: seq[Slot]
    for slot in v.pqKeys.signedPreferences.keys:
      if slot.epoch + 2 < data.proposal_slot.epoch:
        past.add slot
    for slot in past:
      v.pqKeys.signedPreferences.del slot
    v.pqKeys.signedPreferences[data.proposal_slot] = signing_root
  await v.xmssSign(signing_root)
