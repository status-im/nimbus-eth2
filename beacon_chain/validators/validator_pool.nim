# beacon_chain
# Copyright (c) 2018-2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

import
  std/[algorithm, cpuinfo, tables, json, streams, sequtils, uri, sets],
  chronos, chronicles, metrics,
  json_serialization/std/net,
  presto/client,
  stew/io2,

  ../spec/[keystore, signatures, helpers, crypto, pq_seeds, pq_vrf, xmss],
  ../spec/datatypes/[phase0, altair],
  ../spec/eth2_apis/[rest_types, eth2_rest_serialization,
                     rest_remote_signer_calls],
  ../filepath, ../conf,
  ./[pq_tree_cache, slashing_protection, xmss_leaf_record]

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
      ## leanXMSS key and VRF tree of local validators for the PQ fork; `nil`
      ## until derived
    pqAccountSeed*: Opt[PqSeed]
      ## ERC-8517 account seed that the PQ keys derive from, when known: that
      ## of the validator's ERC-8519 keystore, or the one found for its BLS
      ## key in the mnemonic. Else the PQ keys derive from the BLS secret
      ## key, as on the first PQ devnets
    pqAccountSeedLookedUp: bool
      ## Whether the account seed has been looked for in the mnemonic
    pqKeystoreRefused: bool
      ## Whether the validator's ERC-8519 keystore names another leanXMSS key
      ## than that of its seed: its keys are then not derived again

  PqValidatorKeys* = ref object
    xmss*: XMSSSecretKeyRef
    vrf*: VrfTree
    signedLeaves: Table[uint64, Eth2Digest]
      ## Signing root signed at each leaf: an XMSS key must never sign two
      ## different messages at the same leaf.
    leafRecord: XmssLeafRecord
      ## Persistent copy of `signedLeaves`, when configured
    taskpool: Taskpool
      ## Threads that sign, when configured

  PqSeedSource* = object
    ## The accounts `accountMin ..< accountMax` of the validator role of a
    ## seed on a network. The validator whose BLS key is at index `i` of the
    ## seed (ERC-2334) has account `i`.
    seed*: KeySeed
    chainId*: uint64
    accountMin*: uint64
    accountMax*: uint64

  PqTreeCacheSummary = tuple[xmssBottomTrees: seq[uint32], vrf: bool]
    ## The XMSS bottom trees, sorted, and whether the VRF subtree roots are
    ## in the record of a validator in the file of its trees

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
      ## Signed XMSS leaves of PQ validators, kept across restarts
    pqTaskpool*: Taskpool
      ## Threads that make the XMSS signatures of PQ validators
    pqAheadTrees: seq[uint64]
      ## XMSS bottom trees last built ahead of the wall clock
    pqAheadKeys: int
      ## Number of PQ keys they were built for
    pqAheadBusy: bool
      ## Whether such trees are being built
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
  consensusFork != ConsensusFork.Pq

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
  elif fork == ConsensusFork.Gloas or fork == ConsensusFork.Pq:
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
                              envelope: gloas.ExecutionPayloadEnvelope,
                             ): Future[SignatureResult]
                             {.async: (raises: [CancelledError]).} =
  case v.kind
  of ValidatorKind.Local:
    SignatureResult.ok(
      get_execution_payload_envelope_signature(
        fork, genesis_validators_root, slot.epoch, envelope,
        v.data.privateKey).toValidatorSig())
  of ValidatorKind.Remote:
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
# https://github.com/ethereum/consensus-specs/blob/66f143ec87da07452e3059b0954584014043125e/specs/_features/pq/validator.md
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
    vrfSeed(validator.data.privateKey.toRaw())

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
        derive_account_seed(roleNode, account).expect("checked range"))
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

func needsPqKeys(validator: AttachedValidator): bool =
  ## Whether the PQ keys of ``validator`` are still to be derived.
  validator.kind == ValidatorKind.Local and validator.pqKeys.isNil and
    not validator.pqKeystoreRefused

type
  XmssTreeCache* = object
    ## The precomputed trees of the XMSS key of a local validator, see
    ## `--xmss-cache-url`.
    pubkey*: XMSSPubkey
    trees*: seq[byte]
    vrfSubtreeRoots*: seq[byte]
      ## The roots of the subtrees of the VRF tree of the validator, when its
      ## trees come from the file the node keeps them in; empty otherwise

  XmssTreeCaches* = Table[ValidatorPubKey, XmssTreeCache]

  XmssPublicParam* = tuple
    pubkey: ValidatorPubKey
    param: array[XMSS_PUBLIC_PARAM_SIZE, byte]

proc pqPublicParams*(pool: ValidatorPool): seq[XmssPublicParam] =
  ## The public parameter of the XMSS key of each local validator whose PQ
  ## keys are not derived yet. It is the second half of the XMSS public key
  ## and, unlike the first half, takes a single hash to compute.
  var res: seq[XmssPublicParam]
  for validator in pool.validators.values:
    if validator.needsPqKeys:
      let param = xmssPublicParam(xmssSeed(validator)).valueOr:
        continue
      res.add (validator.pubkey, param)
  res

proc pqVrfSecondLeaves*(
    pool: ValidatorPool): Table[Eth2Digest, ValidatorPubKey] =
  ## Leaf 1 of the VRF tree of each local validator whose PQ keys are not
  ## derived yet: two hashes, which the validator's record in the file of
  ## `--vrf-state-url` starts with.
  var res: Table[Eth2Digest, ValidatorPubKey]
  for validator in pool.validators.values:
    if validator.needsPqKeys:
      res[vrfLeaf(vrfSeed(validator), 1)] = validator.pubkey
  res

proc initPqKeys*(pool: var ValidatorPool, caches: XmssTreeCaches) =
  ## Derive the PQ keys of local validators that do not have them yet. An
  ## XMSS key with a tree cache in ``caches`` loads in milliseconds; hashing
  ## the trees of the others takes a few seconds per key. The populated part
  ## of each VRF tree is hashed as well, a second per key. Both run on all
  ## cores.
  var
    pending: seq[AttachedValidator]
    xmssKeys: seq[Opt[XMSSSecretKeyRef]]
    toDerive: seq[int]
    seeds: seq[array[32, byte]]
    vrfSeeds: seq[array[32, byte]]
    vrfRoots: seq[seq[byte]]
    loaded = 0
  for validator in pool.validators.values:
    if not validator.needsPqKeys:
      continue
    let seed = xmssSeed(validator)
    var
      key = Opt.none(XMSSSecretKeyRef)
      roots: seq[byte]
    caches.withValue(validator.pubkey, cache):
      key = newXMSSSecretKey(seed, cache.pubkey, cache.trees)
      if key.isSome:
        inc loaded
        if cache.vrfSubtreeRoots.len == VRF_SUBTREE_ROOTS_SIZE:
          roots = cache.vrfSubtreeRoots
      else:
        # The cache is that of another key, or damaged
        warn "XMSS tree cache does not match the validator key, hashing " &
          "its trees instead", validator = shortLog(validator),
          xmss_pubkey = shortLog(cache.pubkey)
    if key.isNone:
      toDerive.add pending.len
      seeds.add seed
    pending.add validator
    xmssKeys.add key
    vrfSeeds.add vrfSeed(validator)
    vrfRoots.add roots
  if pending.len == 0:
    return

  if loaded > 0:
    info "Loaded PQ validator keys from tree caches", count = loaded
  if toDerive.len > 0:
    info "Deriving PQ validator keys", count = toDerive.len
    let derived = newXMSSSecretKeys(seeds)
    for i, at in toDerive:
      xmssKeys[at] = derived[i]

  var
    toHash: seq[int]
    hashSeeds: seq[array[32, byte]]
  for i, roots in vrfRoots:
    if roots.len == 0:
      toHash.add i
      hashSeeds.add vrfSeeds[i]
  if toHash.len < pending.len:
    info "Loaded VRF trees of PQ validators",
      count = pending.len - toHash.len
  if toHash.len > 0:
    info "Hashing VRF trees", count = toHash.len
    let hashed = vrfSubtreeRoots(hashSeeds, VRF_SUBTREE_COUNT)
    for i, at in toHash:
      vrfRoots[at] = hashed[i]
  for i, validator in pending:
    let key = xmssKeys[i].valueOr:
      warn "Unable to derive XMSS key", validator = shortLog(validator)
      continue
    let named = validator.pqKeystorePubkey
    if named.isSome and named.get != key.pubkey:
      # ERC-8519: such a keystore is refused. Its public key was replaced,
      # or it is that of another scheme
      error "leanXMSS key of the seed in the keystore is not the public " &
        "key that the keystore names, not using the keystore",
        validator = shortLog(validator), pubkey = validator.pubkey,
        keystore_xmss_pubkey = named.get.toHex(),
        derived_xmss_pubkey = key.pubkey.toHex()
      validator.pqKeystoreRefused = true
      continue
    validator.pqKeys = PqValidatorKeys(
      xmss: key,
      # Hashed here when the batch above failed
      vrf: VrfTree.init(vrfSeeds[i], vrfRoots[i]),
      leafRecord: pool.xmssLeafRecord,
      taskpool: pool.pqTaskpool)
    debug "Derived PQ validator key",
      validator = shortLog(validator), xmss_pubkey = shortLog(key.pubkey)

func xmssPubkey*(v: AttachedValidator): Opt[XMSSPubkey] =
  if v.pqKeys.isNil:
    Opt.none(XMSSPubkey)
  else:
    Opt.some v.pqKeys.xmss.pubkey

func vrfRoot*(v: AttachedValidator): Opt[Eth2Digest] =
  ## The root of the VRF tree behind the validator's RANDAO reveals.
  if v.pqKeys.isNil:
    Opt.none(Eth2Digest)
  else:
    v.pqKeys.vrf.root

func needsVrfTreeState*(v: AttachedValidator): bool =
  ## Whether the VRF tree of the validator's PQ keys lacks its precomputed
  ## state: the validator cannot propose before it is loaded.
  not v.pqKeys.isNil and v.pqKeys.vrf.root.isNone

proc pqVrfMissingLeaves*(
    pool: ValidatorPool): Table[Eth2Digest, ValidatorPubKey] =
  ## `pqVrfSecondLeaves` for the local validators whose PQ keys are derived
  ## and whose VRF tree lacks its state.
  var res: Table[Eth2Digest, ValidatorPubKey]
  for validator in pool.validators.values:
    if validator.needsVrfTreeState:
      res[vrfLeaf(vrfSeed(validator), 1)] = validator.pubkey
  res

proc loadPqTreeCache*(pool: var ValidatorPool): XmssTreeCaches =
  ## The trees of the PQ keys of local validators that the node wrote to its
  ## file of them when it last ran, see `savePqTreeCache`: those of the
  ## validators whose PQ keys are not derived yet.
  var res: XmssTreeCaches
  if pool.pqTreeCachePath.len == 0:
    return res
  let start = Moment.now()
  pool.pqTreeCacheOnDisk.clear()
  for record in readPqTreeCache(pool.pqTreeCachePath):
    pool.pqTreeCacheOnDisk[record.pubkey] = (
      sorted(xmssBottomTrees(record.xmssTrees)),
      record.vrfSubtreeRoots.len > 0)
    let validator = pool.validators.getOrDefault(record.pubkey)
    if validator.isNil or validator.kind != ValidatorKind.Local or
        not validator.pqKeys.isNil:
      continue
    res[record.pubkey] = XmssTreeCache(
      pubkey: record.xmssPubkey, trees: record.xmssTrees,
      vrfSubtreeRoots: record.vrfSubtreeRoots)
  if pool.pqTreeCacheOnDisk.len > 0:
    info "Read trees of PQ validator keys",
      path = pool.pqTreeCachePath, records = pool.pqTreeCacheOnDisk.len,
      validators = res.len, dur = Moment.now() - start
  res

proc savePqTreeCache*(pool: var ValidatorPool) =
  ## Write the trees of the PQ keys of local validators to the file the node
  ## keeps them in, unless it holds them already: when the node starts again,
  ## it loads them instead of hashing them, which takes seconds per key.
  if pool.pqTreeCachePath.len == 0:
    return
  var
    current: Table[ValidatorPubKey, PqTreeCacheSummary]
    changed = false
  for validator in pool.validators.values:
    if validator.pqKeys.isNil:
      continue
    let summary: PqTreeCacheSummary = (
      sorted(xmssBottomTrees(validator.pqKeys.xmss.treeCache())), true)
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
    if validator.pqKeys.isNil:
      continue
    let xmssTrees = validator.pqKeys.xmss.treeCache()
    # A tree built since the summary was made is written as well
    current[validator.pubkey] = (sorted(xmssBottomTrees(xmssTrees)), true)
    writer.add(PqTreeCacheRecord(
        pubkey: validator.pubkey, xmssPubkey: validator.pqKeys.xmss.pubkey,
        xmssTrees: xmssTrees,
        vrfSubtreeRoots: validator.pqKeys.vrf.subtreeRoots)).isOkOr:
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

proc loadVrfTreeStates*(
    pool: var ValidatorPool,
    states: openArray[(AttachedValidator, VrfTreeState)]
): seq[AttachedValidator] =
  ## Complete the VRF trees of validators with their precomputed states, and
  ## return the validators whose state is not that of their tree. A state
  ## that starts with leaf 1 of the validator's tree is that of the tree: when
  ## it does not follow from the subtree roots held here, those roots are
  ## wrong. They came from a tree cache; they are hashed again, about a second
  ## per tree on all cores, and the cache is written anew.
  var
    res: seq[AttachedValidator]
    rehash: seq[int]
  for i, (validator, state) in states:
    if validator.pqKeys.isNil or validator.pqKeys.vrf.load(state):
      continue
    if state.siblings[0] == vrfLeaf(vrfSeed(validator), 1):
      rehash.add i
    else:
      res.add validator
  if rehash.len == 0:
    return res

  warn "VRF trees of PQ validators do not match their VRF tree states, " &
    "hashing them instead", count = rehash.len
  let
    seeds = rehash.mapIt(vrfSeed(states[it][0]))
    hashed = vrfSubtreeRoots(seeds, VRF_SUBTREE_COUNT)
  for k, i in rehash:
    let (validator, state) = states[i]
    # Hashed here when the batch failed
    validator.pqKeys.vrf = VrfTree.init(seeds[k], hashed[k])
    if not validator.pqKeys.vrf.load(state):
      res.add validator
    pool.pqTreeCacheOnDisk.withValue(validator.pubkey, onDisk):
      # The roots on disk are those that were wrong
      onDisk[].vrf = false
  pool.savePqTreeCache()
  res

func pqTreeJobs(
    pool: ValidatorPool, leaf_indices: openArray[uint64]
): tuple[keys: seq[XMSSSecretKeyRef], leaves: seq[uint64], validators: int] =
  ## One leaf of each bottom tree of ``leaf_indices`` for every local PQ key.
  ## Two leaves of one tree would have two threads build that tree at once.
  var
    res: tuple[
      keys: seq[XMSSSecretKeyRef], leaves: seq[uint64], validators: int]
    distinctLeaves: seq[uint64]
  for leaf_index in leaf_indices:
    if not distinctLeaves.anyIt(it.bottomTree == leaf_index.bottomTree):
      distinctLeaves.add leaf_index
  for validator in pool.validators.values:
    if validator.pqKeys.isNil:
      continue
    inc res.validators
    for leaf_index in distinctLeaves:
      res.keys.add validator.pqKeys.xmss
      res.leaves.add leaf_index
  res

proc preparePqLeaves*(
    pool: ValidatorPool, leaf_indices: openArray[uint64]) =
  ## Build the XMSS bottom trees of ``leaf_indices`` for all local PQ keys in
  ## parallel, so that signing at them does not stall the event loop: building
  ## a tree takes seconds, signing in a built one milliseconds. A tree that is
  ## already built is found without work.
  let (keys, leaves, _) = pool.pqTreeJobs(leaf_indices)
  if keys.len == 0:
    return
  let built = prepareMany(keys, leaves)
  debug "Prepared XMSS bottom trees", requested = keys.len, built

proc buildPqLeavesAhead(
    pool: ref ValidatorPool, trees: seq[uint64],
    keys: seq[XMSSSecretKeyRef], leaves: seq[uint64],
    validators: int) {.async: (raises: []).} =
  let
    # A few threads of their own: those of the taskpool sign and verify
    threads =
      if pool[].pqTaskpool.isNil: 1
      else: max(pool[].pqTaskpool.numThreads div 4, 1)
    start = Moment.now()
  info "Building XMSS bottom trees ahead",
    validators, trees = keys.len, threads
  let built =
    try:
      await prepareManyAsync(keys, leaves, threads)
    except CancelledError:
      Opt.none(int)
  pool[].pqAheadBusy = false
  if built.isSome:
    pool[].pqAheadTrees = trees
    pool[].pqAheadKeys = validators
    info "Built XMSS bottom trees ahead",
      validators, trees = built.get, dur = Moment.now() - start
    pool[].savePqTreeCache()
  else:
    # Signing at a leaf of a missing tree builds it, in the signing thread
    warn "Unable to build XMSS bottom trees ahead", validators

proc preparePqLeavesAhead*(
    pool: ref ValidatorPool, leaf_indices: openArray[uint64]) =
  ## Build the XMSS bottom trees of ``leaf_indices`` for all local PQ keys in
  ## the background, hours before the node signs at them. A key signs in one
  ## tree for thousands of slots, and at the first leaf of the next tree every
  ## key needs a new one at once: building them only then, a few seconds per
  ## key, keeps a node with hundreds of validators from signing for minutes.
  ## Does nothing when these trees were built already.
  if pool[].pqAheadBusy:
    return
  var
    trees: seq[uint64]
    keys: seq[XMSSSecretKeyRef]
    leaves: seq[uint64]
    validators = 0
  for leaf_index in leaf_indices:
    trees.add leaf_index.bottomTree
  for validator in pool[].validators.values:
    if validator.pqKeys.isNil:
      continue
    inc validators
    for leaf_index in leaf_indices:
      keys.add validator.pqKeys.xmss
      leaves.add leaf_index
  if validators == 0 or
      (trees == pool[].pqAheadTrees and validators == pool[].pqAheadKeys):
    return
  pool[].pqAheadBusy = true
  asyncSpawn pool.buildPqLeavesAhead(trees, keys, leaves, validators)

const PQ_PREPARE_AHEAD_EPOCHS* = 128
  ## How far ahead of the wall clock the XMSS bottom trees of local validators
  ## are built. A key signs in one tree for 256 epochs, and building the next
  ## one takes several seconds per key on the few threads left to it: hours
  ## for thousands of keys.

proc preparePqLeavesAhead*(pool: ref ValidatorPool, slot: Slot) =
  ## See that the XMSS bottom trees of the leaves signed at
  ## `PQ_PREPARE_AHEAD_EPOCHS` from ``slot`` are built or being built, in the
  ## background.
  let ahead = slot + PQ_PREPARE_AHEAD_EPOCHS * SLOTS_PER_EPOCH
  pool.preparePqLeavesAhead([
    compute_xmss_attestation_leaf_index(ahead.epoch).expect(
      "the epoch of a slot has a leaf"),
    compute_xmss_leaf_index(ahead, LEAF_OFFSET_BEACON_PROPOSER)])

func pqLeavesFrom(wallSlot: Slot): array[3, uint64] =
  ## The leaves signed at in the epochs from ``wallSlot``: one in each bottom
  ## tree that the local PQ keys sign in next.
  [compute_xmss_attestation_leaf_index(wallSlot.epoch).expect(
     "the epoch of a slot has a leaf"),
   compute_xmss_leaf_index(wallSlot, LEAF_OFFSET_BEACON_PROPOSER),
   compute_xmss_leaf_index(
     wallSlot + 3 * SLOTS_PER_EPOCH, LEAF_OFFSET_EXECUTION_PAYLOAD_ENVELOPE)]

proc preparePqLeavesFrom*(pool: ref ValidatorPool, wallSlot: Slot) =
  ## Build the XMSS bottom trees of the leaves signed at in the epochs from
  ## ``wallSlot``, for the local PQ keys just derived, and start building
  ## those ahead; `preparePqLeavesAhead` keeps them ahead of the wall clock
  ## afterwards. Blocks until the trees are built: for a node that does not
  ## serve the network yet; see `preparePqLeavesFromAsync` otherwise.
  pool[].preparePqLeaves(pqLeavesFrom(wallSlot))
  pool.preparePqLeavesAhead(wallSlot)

proc preparePqLeavesFromAsync*(
    pool: ref ValidatorPool, wallSlot: Slot) {.
    async: (raises: [CancelledError]).} =
  ## `preparePqLeavesFrom` off the event loop, on one thread per core: the
  ## trees of hundreds of keys take minutes, during which the validator client
  ## keeps doing the duties of its other validators. Builds them in place
  ## when no thread can be started.
  let (keys, leaves, _) = pool[].pqTreeJobs(pqLeavesFrom(wallSlot))
  if keys.len > 0:
    let
      start = Moment.now()
      built = await prepareManyAsync(keys, leaves, max(countProcessors(), 1))
    if built.isSome:
      debug "Prepared XMSS bottom trees", requested = keys.len,
        built = built.get, dur = Moment.now() - start
    else:
      warn "Unable to build XMSS bottom trees in a thread, building them " &
        "on the event loop", requested = keys.len
      pool[].preparePqLeaves(pqLeavesFrom(wallSlot))
  pool.preparePqLeavesAhead(wallSlot)

proc prepareXmssLeaf*(v: AttachedValidator, leaf_index: uint64) =
  ## Build the bottom tree of ``leaf_index`` ahead of signing at it.
  if not v.pqKeys.isNil:
    discard v.pqKeys.xmss.prepare(leaf_index)

proc xmssSign(
    v: AttachedValidator, leaf_index: uint64,
    signing_root: Eth2Digest): Future[PqSignatureResult] {.
    async: (raises: [CancelledError]).} =
  ## Sign ``signing_root`` at ``leaf_index``, in a thread when the pool has
  ## any. The leaf is recorded as signed before, on the event loop.
  if v.kind != ValidatorKind.Local:
    return err("PQ signing supports local validators only")
  if v.pqKeys.isNil:
    return err("PQ keys not derived")
  v.pqKeys.signedLeaves.withValue(leaf_index, signed):
    if signed[] != signing_root:
      return err("Refusing to sign another message at XMSS leaf " &
        $leaf_index)
  if not v.pqKeys.leafRecord.isNil:
    v.pqKeys.leafRecord.register(
        v.pqKeys.xmss.pubkey, leaf_index, signing_root).isOkOr:
      return err("Refusing to sign: " & error)
  v.pqKeys.signedLeaves[leaf_index] = signing_root
  let signature = (await v.pqKeys.xmss.signAsync(
      leaf_index, signing_root.data, v.pqKeys.taskpool)).valueOr:
    return err("XMSS signing failed")
  ok signature

proc getVrfProof*(v: AttachedValidator, slot: Slot): Result[VRFProof, string] =
  ## The RANDAO reveal of a PQ block: the VRF tree leaf of ``slot`` and its
  ## Merkle branch.
  if v.pqKeys.isNil:
    return err("PQ keys not derived")
  if distinctBase(slot) >= (1'u64 shl VRF_TREE_DEPTH):
    return err("Slot beyond the VRF tree")
  let proof = v.pqKeys.vrf.proof(distinctBase(slot)).valueOr:
    return err("No VRF tree state loaded, or slot beyond the hashed leaves")
  ok proof

proc getPqBlockSignature*(
    v: AttachedValidator, fork: Fork, genesis_validators_root: Eth2Digest,
    slot: Slot, block_root: Eth2Digest): Future[PqSignatureResult] {.
    async: (raises: [CancelledError], raw: true).} =
  v.xmssSign(
    compute_xmss_leaf_index(slot, LEAF_OFFSET_BEACON_PROPOSER),
    compute_block_signing_root(fork, genesis_validators_root, slot, block_root))

proc getPqAttestationSignature*(
    v: AttachedValidator, fork: Fork, genesis_validators_root: Eth2Digest,
    data: AttestationData): Future[PqSignatureResult] {.
    async: (raises: [CancelledError]).} =
  let leaf_index = compute_xmss_attestation_leaf_index(
      data.target.epoch).valueOr:
    return err("Target epoch has no XMSS leaf")
  await v.xmssSign(
    leaf_index,
    compute_attestation_signing_root(fork, genesis_validators_root, data))

proc getPqAggregateAndProofSignature*(
    v: AttachedValidator, fork: Fork, genesis_validators_root: Eth2Digest,
    aggregate_and_proof: pq.AggregateAndProof): Future[PqSignatureResult] {.
    async: (raises: [CancelledError], raw: true).} =
  v.xmssSign(
    compute_xmss_leaf_index(
      aggregate_and_proof.aggregate.data.slot,
      LEAF_OFFSET_AGGREGATE_AND_PROOF),
    compute_aggregate_and_proof_signing_root(
      fork, genesis_validators_root, aggregate_and_proof))

proc getPqAggregateHeaderSignature*(
    v: AttachedValidator, fork: Fork, genesis_validators_root: Eth2Digest,
    aggregate_header: pq.AggregateHeader): Future[PqSignatureResult] {.
    async: (raises: [CancelledError], raw: true).} =
  ## EIP-8529: the header takes the leaf of the `AggregateAndProof` of the
  ## slot, so an aggregator signs one or the other, never both.
  v.xmssSign(
    compute_xmss_leaf_index(
      aggregate_header.aggregate.data.slot, LEAF_OFFSET_AGGREGATE_AND_PROOF),
    compute_aggregate_and_proof_signing_root(
      fork, genesis_validators_root, aggregate_header))

proc getPqPayloadAttestationSignature*(
    v: AttachedValidator, fork: Fork, genesis_validators_root: Eth2Digest,
    data: PayloadAttestationData): Future[PqSignatureResult] {.
    async: (raises: [CancelledError], raw: true).} =
  v.xmssSign(
    compute_xmss_leaf_index(data.slot, LEAF_OFFSET_PTC_ATTESTER),
    compute_payload_attestation_message_signing_root(
      fork, genesis_validators_root, data))

proc getPqExecutionPayloadEnvelopeSignature*(
    v: AttachedValidator, fork: Fork, genesis_validators_root: Eth2Digest,
    block_slot: Slot, envelope: PqExecutionPayloadEnvelope):
    Future[PqSignatureResult] {.
    async: (raises: [CancelledError], raw: true).} =
  ## The envelope is signed at the leaf of the slot of its beacon block.
  v.xmssSign(
    compute_xmss_leaf_index(block_slot, LEAF_OFFSET_EXECUTION_PAYLOAD_ENVELOPE),
    compute_execution_payload_envelope_signing_root(
      fork, genesis_validators_root, envelope.slot.epoch, envelope))

proc getPqProposerPreferencesSignature*(
    v: AttachedValidator, fork: Fork, genesis_validators_root: Eth2Digest,
    data: ProposerPreferences): Future[PqSignatureResult] {.
    async: (raises: [CancelledError], raw: true).} =
  ## A validator MUST NOT sign two different preferences for the same
  ## proposal slot, even if the dependent root changes.
  v.xmssSign(
    compute_xmss_leaf_index(
      data.proposal_slot, LEAF_OFFSET_PROPOSER_PREFERENCES),
    compute_proposer_preferences_signing_root(
      fork, genesis_validators_root, data))
