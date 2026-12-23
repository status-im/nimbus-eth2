# beacon_chain
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

import
  std/[sets, sequtils],
  chronicles,
  ./[common, api]

const ServiceName = "payload_attestation_service"

logScope: service = ServiceName

type
  PayloadAttestationItem = object
    validator_index: uint64
    validator: AttachedValidator

proc servePayloadAttestation(
    service: PayloadAttestationServiceRef,
    data: PayloadAttestationData,
    item: PayloadAttestationItem
): Future[bool] {.async: (raises: [CancelledError]).} =
  let
    vc = service.client
    slot = data.slot
    fork = vc.forkAtEpoch(slot.epoch())
    consensusFork = vc.getConsensusFork(fork)

  logScope:
    slot = slot
    validator_index = item.validator_index

  logScope:
    delay = vc.getDelay(slot.payload_attestation_deadline(vc.timeParams))

  template signAndSubmit(Message: typedesc, getSignature: untyped): untyped =
    let message =
      block:
        let sres = await getSignature(
          item.validator, fork, vc.beaconGenesis.genesis_validators_root,
          data)
        if sres.isErr():
          warn "Unable to sign payload attestation", reason = sres.error()
          return false
        Message(
          validator_index: item.validator_index,
          data: data,
          signature: sres.get())

    await vc.submitPoolPayloadAttestations(
      @[message], consensusFork,
      vc.getMode()[FnKind.submitPoolPayloadAttestations])

  let res =
    try:
      if consensusFork == ConsensusFork.Izar:
        # [Modified in Izar] XMSS signature at the PTC leaf of the slot
        signAndSubmit(
          PqPayloadAttestationMessage, getPqPayloadAttestationSignature)
      else:
        signAndSubmit(PayloadAttestationMessage, getPayloadAttestationSignature)
    except ValidatorApiError as exc:
      warn "Unable to publish payload attestation",
           reason = exc.getFailureReason()
      return false
    except CancelledError as exc:
      debug "Payload attestation publishing was interrupted"
      raise exc

  if res:
    notice "Payload attestation published"
  else:
    warn "Payload attestation was not accepted by beacon node"
  res

proc servePayloadAttestations(
    service: PayloadAttestationServiceRef,
    slot: Slot,
    duties: seq[RestPtcDuty]
) {.async: (raises: [CancelledError]).} =
  let vc = service.client

  logScope:
    slot = slot

  await vc.waitForPayload(slot, vc.timeParams.payloadSlotOffset)
  
  let deadline = slot.start_beacon_time(vc.timeParams) +
    vc.timeParams.payloadAttestationSlotOffset

  proc producePayloadData(): Future[Opt[PayloadAttestationData]] {.
       async: (raises: [CancelledError]).} =
    try:
      await vc.producePayloadAttestationData(
        slot, vc.getMode()[FnKind.producePayloadAttestationData])
    except ValidatorApiError as exc:
      warn "Unable to produce payload attestation data",
           duties_count = len(duties), reason = exc.getFailureReason()
      Opt.none(PayloadAttestationData)

  var data = (await producePayloadData()).valueOr:
    debug "No block seen for slot, not casting payload attestation"
    return

  # If blobs aren't available, we wait for the deadline and
  # reproduce rather than cast `blob_data_available = false`.
  if not data.blob_data_available:
    let remaining = deadline - vc.beaconClock.now()
    if remaining.nanoseconds > 0'i64:
      debug "Blob data not yet available; waiting for deadline",
            slot = slot, payload_present = data.payload_present
      await sleepAsync(nanoseconds(remaining.nanoseconds))
      let payloadPresent = data.payload_present
      data = (await producePayloadData()).valueOr:
        return
      data.payload_present = payloadPresent

  if data.slot != slot:
    warn "Inconsistent payload attestation data received",
         data_slot = data.slot
    return

  let items =
    block:
      var 
        res: seq[PayloadAttestationItem]
        seen: HashSet[uint64]
      for duty in duties:
        if seen.containsOrIncl(uint64(duty.validator_index)):
          continue
        let validator = vc.getValidatorForDuties(
            duty.pubkey, slot, slashingSafe = nonSlashableDutiesSafe(
              vc.getConsensusFork(vc.forkAtEpoch(slot.epoch)))).valueOr:
          continue
        res.add(PayloadAttestationItem(
          validator_index: uint64(duty.validator_index),
          validator: validator))
      res

  if len(items) == 0:
    debug "No payload attestation duties for slot"
    return

  let pending =
    items.mapIt(service.servePayloadAttestation(data, it))

  try:
    await allFutures(pending)
  except CancelledError as exc:
    let unfinished =
      pending.filterIt(not(it.finished())).mapIt(it.cancelAndWait())
    await noCancel allFutures(unfinished)
    raise exc

  let published = pending.countIt(it.completed() and it.value)
  if published == 0:
    debug "No payload attestations were published", duties_count = len(items)
  else:
    debug "Payload attestations published", count = published,
          duties_count = len(items)

proc spawnPayloadAttestationTasks(
    service: PayloadAttestationServiceRef,
    slot: Slot
) {.async: (raises: [CancelledError]).} =
  let
    vc = service.client
    duties = vc.getPtcDutiesForSlot(slot)

  if len(duties) == 0:
    return

  try:
    let timeout = vc.beaconClock.fromNow(slot + 1).durationOrZero()
    await service.servePayloadAttestations(slot, duties).wait(timeout)
  except AsyncTimeoutError:
    discard
  except CancelledError as exc:
    raise exc

proc mainLoop(service: PayloadAttestationServiceRef) {.async: (raises: []).} =
  let vc = service.client
  service.state = ServiceState.Running
  debug "Service started"

  debug "Payload attestation loop is waiting for initialization"
  try:
    await allFutures(
      vc.preGenesisEvent.wait(),
      vc.genesisEvent.wait(),
      vc.indicesAvailable.wait(),
      vc.forksAvailable.wait()
    )
  except CancelledError:
    debug "Service interrupted"
    return

  doAssert(len(vc.forks) > 0, "Fork schedule must not be empty at this point")

  var currentSlot: Opt[Slot]
  while true:
    try:
      let slot = await vc.checkedWaitForNextSlot(
        currentSlot, ZeroTimeDiff, false)
      if slot.isNone():
        debug "System time adjusted backwards significantly, exiting"
        return

      currentSlot = slot
      if vc.isPastGloasFork(currentSlot.get().epoch()):
        await service.spawnPayloadAttestationTasks(currentSlot.get())
    except CancelledError:
      debug "Service interrupted"
      return

proc init*(
    t: typedesc[PayloadAttestationServiceRef],
    vc: ValidatorClientRef
): Future[PayloadAttestationServiceRef] {.async: (raises: []).} =
  logScope: service = ServiceName
  let res = PayloadAttestationServiceRef(name: ServiceName,
                                         client: vc,
                                         state: ServiceState.Initialized)
  debug "Initializing service"
  res

proc start*(service: PayloadAttestationServiceRef) =
  service.lifeFut = mainLoop(service)
