# beacon_chain
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

## The `orbit` family of measurement events: how a proposer packs the
## signatures of attestations into its block, and how a node verifies those
## of the blocks it imports.
##
## https://github.com/ethDreamer/pq-measurement-spec/blob/main/spec/orbit.md
##
## What this node records, and where:
##
## * `eth.orbit.duty_scheduled`, `eth.orbit.duty_completed`: the proposal of
##   a validator attached to the beacon node, from when it takes the duty up
##   at its slot (`beacon_validators.proposeBlock`) to the publication of the
##   block or the failure of the proposal.
## * `eth.orbit.proposal_attempt`: each building of a PQ block, with the call
##   of `PqAttestationPool.getAttestationsForBlock` that packs its
##   attestations.
## * `eth.orbit.block_verification`: the verification of the signatures of
##   the attestations of a block before it is imported
##   (`block_clearance.addHeadBlockWithParent`, `verifyPqBlockAttestations`).

import
  ../spec/datatypes/base,
  ./telemetry

export telemetry, base

const XmssSignatureBytes* = 2264

type
  OrbitPacking* = object
    ## What the packer of a proposal did
    started*, selectionCut*, finished*: TelTime
    eligibleCore*, eligibleOrbit*: int
    selectedCore*, selectedOrbit*: int
    slashingSelected*: int
    ordinaryLimit*: int

  OrbitDuty* = object
    ## A proposal duty that is recorded
    active*: bool
    id*: string
    slot*: Slot
    proposerIndex*: uint64

template orbitTel*(): bool =
  telemetryEnabled(TelFamily.Orbit)

# ----------------------------------------------------------------------------
# Context

proc recordOrbitContext*(
    genesisValidatorsRoot: Eth2Digest, genesisTime, slotNanos: uint64,
    forkDigest: openArray[byte], clientRevision: string,
    totalLimit, orbitLimit, slashingLimit: uint64) =
  ## `eth.orbit.context`: what the other records of the family are read
  ## against.
  if not orbitTel():
    return
  let tel = telemetry()

  func hook(status, description: string): TelValue =
    tmap(("status", tv(status)), ("description", tv(description)))

  tel.record(TelEvent.OrbitContext, tel.now(), tmap(
    ("chain", tmap(
      ("genesis_validators_root", hex(genesisValidatorsRoot.data)),
      ("genesis_time_unix_seconds", tv(genesisTime)),
      ("slot_duration_ns", ns(slotNanos)))),
    ("fork_digest", hex(forkDigest)),
    ("client_revision", tv(clientRevision)),
    ("instrumentation_revision", tv(TelemetryInstrumentationRevision)),
    ("deployment_ref", tv("deployment/" & tel.config.nodeId)),
    ("clock", tmap(
      ("source_process_id", tv(tel.processId)),
      ("wall_resolution_ns", ns(1)),
      ("monotonic_resolution_ns", ns(1)),
      ("monotonic_origin", tv("start of the measurement events")))),
    ("hooks", tmap(
      ("duty", hook("available",
        "beacon_validators.proposeBlock: a validator attached to the beacon " &
        "node is the proposer of the slot, known when the slot starts and " &
        "the node takes the duty up; the earlier knowledge of the proposer " &
        "lookahead is not recorded. Proposals of a separate validator " &
        "client are not duties of this process. The duty is published when " &
        "the gossip library has taken the block")),
      ("packing", hook("available",
        "PqAttestationPool.getAttestationsForBlock: the whole call, on the " &
        "thread of the event loop, without waits. It reads the pool as it " &
        "is when it starts, which is the selection cut. Every single " &
        "attestation of the pool is assessed (scope snapshot): eligible are " &
        "those of an attester of the committee that earn it a flag. No " &
        "signatures are reserved for attester slashings: those of the " &
        "block take their part of the limit")),
      ("verification", hook("available",
        "verifyPqBlockAttestations, from block_clearance before the import " &
        "of a PQ block: the checks of the attestations of the block, with " &
        "the verification of each of their XMSS signatures in turn, on the " &
        "thread of the event loop. There is no cache of verified " &
        "signatures: each one is verified afresh")))),
    ("signature_limits", tmap(
      ("total", tv(totalLimit)),
      ("orbit", tv(orbitLimit)),
      ("attester_slashing", tv(slashingLimit)),
      ("xmss_signature_bytes", tv(XmssSignatureBytes))))), context = true)

# ----------------------------------------------------------------------------
# Duties

proc beginOrbitDuty*(
    slot: Slot, proposerIndex: uint64,
    scheduledPublishUnixNs: uint64): OrbitDuty =
  ## `eth.orbit.duty_scheduled`: the node takes up the proposal of ``slot``.
  if not orbitTel():
    return OrbitDuty()
  let
    tel = telemetry()
    known = tel.now()
    duty = OrbitDuty(
      active: true, id: tel.newId("duty"), slot: slot,
      proposerIndex: proposerIndex)
  tel.record(TelEvent.OrbitDutyScheduled, known, tmap(
    ("duty", tel.reference(duty.id)),
    ("revision", tv(0)),
    ("slot", tv(slot.uint64)),
    ("proposer_index", tv(proposerIndex)),
    ("known", tel.point(known)),
    ("scheduled_publish_unix_ns", ns(scheduledPublishUnixNs))))
  duty

proc complete*(
    duty: var OrbitDuty, outcome, reason: string, attempt: string,
    blockRoot: Opt[Eth2Digest], publishedAt: TelTime) =
  ## `eth.orbit.duty_completed`: the duty ended with ``outcome``.
  if not duty.active:
    return
  duty.active = false
  let
    tel = telemetry()
    closed = tel.now()
  tel.record(TelEvent.OrbitDutyCompleted, closed, tmap(
    ("duty", tel.reference(duty.id)),
    ("revision", tv(0)),
    ("slot", tv(duty.slot.uint64)),
    ("proposer_index", tv(duty.proposerIndex)),
    ("closed", tel.closure(closed)),
    ("outcome", tv(outcome)),
    ("reason", tv(reason)),
    ("proposal_attempt",
      if attempt.len > 0: tel.reference(attempt)
      else: missing("not_reached")),
    ("block_root",
      if blockRoot.isSome: hex(blockRoot.get.data)
      else: missing("not_reached")),
    # The publication of the `cl` family has no reference to give back
    ("cl_publication", missing("not_exposed")),
    ("published_at",
      if outcome == "published": tel.pointOr(publishedAt, "not_exposed")
      else: missing("not_reached"))))

# ----------------------------------------------------------------------------
# Proposal attempts

proc recordProposalAttempt*(
    duty: OrbitDuty, slot: Slot, proposerIndex: uint64,
    parentRoot: Eth2Digest, packing: Opt[OrbitPacking],
    candidateRoot: Opt[Eth2Digest], outcome, reason: string): string =
  ## `eth.orbit.proposal_attempt`: a building of a block resolved; return its
  ## identifier, empty when it is not recorded.
  if not orbitTel():
    return ""
  let
    tel = telemetry()
    closed = tel.now()
    attempt = tel.newId("attempt")
    packingValue =
      if packing.isSome:
        let p = packing.get
        tmap(
          ("selection_cut", tel.point(p.selectionCut)),
          ("started", tel.point(p.started)),
          ("finished", tel.point(p.finished)),
          ("outcome", tv("completed")),
          ("eligible", tmap(
            ("scope", tv("snapshot")),
            ("core", tv(p.eligibleCore)),
            ("orbit", tv(p.eligibleOrbit)))),
          ("selected", tmap(
            ("core", tv(p.selectedCore)),
            ("orbit", tv(p.selectedOrbit)))),
          ("attester_slashing", tmap(
            ("reserved", missing("not_applicable")),
            ("selected", tv(p.slashingSelected)))),
          ("ordinary_limit", tv(p.ordinaryLimit)))
      else:
        tmap(
          ("selection_cut", missing("not_reached")),
          ("started", missing("not_reached")),
          ("finished", missing("not_reached")),
          ("outcome", tv("not_reached")),
          ("eligible", tmap(
            ("scope", tv("not_reached")),
            ("core", missing("not_reached")),
            ("orbit", missing("not_reached")))),
          ("selected", tmap(
            ("core", missing("not_reached")),
            ("orbit", missing("not_reached")))),
          ("attester_slashing", tmap(
            ("reserved", missing("not_reached")),
            ("selected", missing("not_reached")))),
          ("ordinary_limit", missing("not_reached")))
  tel.record(TelEvent.OrbitProposalAttempt, closed, tmap(
    ("attempt", tel.reference(attempt)),
    ("duty",
      if duty.active:
        tmap(("duty", tel.reference(duty.id)), ("revision", tv(0)))
      else:
        missing("not_exposed")),
    ("slot", tv(slot.uint64)),
    ("proposer_index", tv(proposerIndex)),
    ("closed", tel.closure(closed)),
    ("outcome", tv(outcome)),
    ("reason", tv(reason)),
    ("candidate_root",
      if candidateRoot.isSome: hex(candidateRoot.get.data)
      else: missing("not_reached")),
    ("packing", packingValue),
    ("parent_root", hex(parentRoot.data))))
  attempt

# ----------------------------------------------------------------------------
# Block verification

proc recordBlockVerification*(
    slot: Slot, blockRoot: Eth2Digest, processing: Opt[string],
    inputSignatures: int, started, finished: TelTime,
    outcome, reason: string) =
  ## `eth.orbit.block_verification`: the signatures of the attestations of a
  ## block were verified, or the verification did not run (``outcome`` of
  ## `not_reached`). A valid block had each of its signatures verified; how
  ## many an invalid one had before the one that failed is not exposed.
  if not orbitTel():
    return
  let
    tel = telemetry()
    closed = tel.now()
    reached = outcome != "not_reached"
    empty = reached and inputSignatures == 0
    valid = outcome == "valid"
  tel.record(TelEvent.OrbitBlockVerification, closed, tmap(
    ("attempt", tel.reference(tel.newId("verification"))),
    ("slot", tv(slot.uint64)),
    ("block_root", hex(blockRoot.data)),
    ("cl_processing",
      if processing.isSome: tel.reference(processing.get)
      else: missing("not_exposed")),
    ("closed", tel.closure(closed)),
    ("outcome", tv(outcome)),
    ("reason", tv(reason)),
    ("started",
      if not reached: missing("not_reached")
      elif empty: missing("not_applicable")
      else: tel.point(started)),
    ("finished",
      if not reached: missing("not_reached")
      elif empty: missing("not_applicable")
      else: tel.point(finished)),
    ("counts_coverage", tv(
      if valid: "complete" elif reached: "partial" else: "not_reached")),
    ("input_signatures", tv(inputSignatures)),
    ("fresh_verifications",
      if valid: tv(inputSignatures)
      elif reached: missing("not_exposed")
      else: missing("not_reached")),
    ("cache_hits", if reached: tv(0) else: missing("not_reached"))))
