# beacon_chain
# Copyright (c) 2021-2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

import
  results,
  stew/[assign2, staticcase],
  chronicles,
  ../extras,
  ./[
    block_id, eth2_merkleization, eth2_ssz_serialization,
    forks_light_client, presets],
  ./datatypes/[phase0, altair, bellatrix, capella, deneb, electra, fulu, gloas,
               pq, heze, izar],
  ./mev/[bellatrix_mev, capella_mev, deneb_mev, electra_mev, fulu_mev, gloas_mev]

from std/algorithm import sort
from std/sequtils import deduplicate, filterIt, mapIt
from stew/staticfor import staticFor

export
  extras, block_id, eth2_merkleization, eth2_ssz_serialization, forks_light_client,
  presets,
  phase0, altair, bellatrix, capella, deneb, electra, fulu, gloas, pq, heze,
  izar,
  bellatrix_mev, capella_mev, deneb_mev, electra_mev, fulu_mev, gloas_mev

# This file contains helpers for dealing with forks - we have two ways we can
# deal with forks:
# * generics - this means using the static typing and differentiating forks
#   at compile time - this is preferred in fork-specific code where the fork
#   is known up-front, for example spec functions.
# * variants - this means using a variant object and determining the fork at
#   runtime - this carries the obvious risk and complexity of dealing with
#   runtime checking, but is of course needed for external data that may be
#   of any fork kind.
#
# For generics, we define `Forky*` type classes that cover "similar" objects
# across forks - for variants, they're called `Forked*` instead.
# See withXxx and `init` for convenient ways of moving between these two worlds.
# A clever programmer would use templates, macros and dark magic to create all
# these types and converters :)

type
  ConsensusFork* {.pure.} = enum
    ## Fork names spelled as in beacon API spec
    Phase0 = "phase0"
    Altair = "altair"
    Bellatrix = "bellatrix"
    Capella = "capella"
    Deneb = "deneb"
    Electra = "electra"
    Fulu = "fulu"
    Gloas = "gloas"
    Heze = "heze"
    Izar = "izar"
    Pq = "pq"
      ## PQ follows Heze, whose PQ registrations it takes the keys of. A
      ## network that schedules PQ leaves Izar unscheduled

  ForkyBeaconState* =
    phase0.BeaconState |
    altair.BeaconState |
    bellatrix.BeaconState |
    capella.BeaconState |
    deneb.BeaconState |
    electra.BeaconState |
    fulu.BeaconState |
    gloas.BeaconState |
    pq.BeaconState |
    heze.BeaconState | izar.BeaconState

  ForkyHashedBeaconState* =
    phase0.HashedBeaconState |
    altair.HashedBeaconState |
    bellatrix.HashedBeaconState |
    capella.HashedBeaconState |
    deneb.HashedBeaconState |
    electra.HashedBeaconState |
    fulu.HashedBeaconState |
    gloas.HashedBeaconState |
    pq.HashedBeaconState |
    heze.HashedBeaconState | izar.HashedBeaconState

  ForkedHashedBeaconState* = object
    case kind*: ConsensusFork
    of ConsensusFork.Phase0:    phase0Data*:    phase0.HashedBeaconState
    of ConsensusFork.Altair:    altairData*:    altair.HashedBeaconState
    of ConsensusFork.Bellatrix: bellatrixData*: bellatrix.HashedBeaconState
    of ConsensusFork.Capella:   capellaData*:   capella.HashedBeaconState
    of ConsensusFork.Deneb:     denebData*:     deneb.HashedBeaconState
    of ConsensusFork.Electra:   electraData*:   electra.HashedBeaconState
    of ConsensusFork.Fulu:      fuluData*:      fulu.HashedBeaconState
    of ConsensusFork.Gloas:     gloasData*:     gloas.HashedBeaconState
    of ConsensusFork.Pq:        pqData*:        pq.HashedBeaconState
    of ConsensusFork.Heze:      hezeData*:      heze.HashedBeaconState
    of ConsensusFork.Izar:      izarData*:      izar.HashedBeaconState

  ForkyExecutionPayload* =
    bellatrix.ExecutionPayload |
    capella.ExecutionPayload |
    deneb.ExecutionPayload |
    gloas.ExecutionPayload

  ForkyExecutionPayloadHeader* =
    bellatrix.ExecutionPayloadHeader |
    capella.ExecutionPayloadHeader |
    deneb.ExecutionPayloadHeader

  ForkyExecutionPayloadOrHeader* =
    ForkyExecutionPayload | ForkyExecutionPayloadHeader

  ForkyBeaconBlockBody* =
    phase0.BeaconBlockBody |
    altair.BeaconBlockBody |
    bellatrix.BeaconBlockBody |
    capella.BeaconBlockBody |
    deneb.BeaconBlockBody |
    electra.BeaconBlockBody |
    fulu.BeaconBlockBody |
    gloas.BeaconBlockBody |
    pq.BeaconBlockBody |
    heze.BeaconBlockBody | izar.BeaconBlockBody

  ForkySigVerifiedBeaconBlockBody* =
    phase0.SigVerifiedBeaconBlockBody |
    altair.SigVerifiedBeaconBlockBody |
    bellatrix.SigVerifiedBeaconBlockBody |
    capella.SigVerifiedBeaconBlockBody |
    deneb.SigVerifiedBeaconBlockBody |
    electra.SigVerifiedBeaconBlockBody |
    fulu.SigVerifiedBeaconBlockBody |
    gloas.SigVerifiedBeaconBlockBody |
    pq.SigVerifiedBeaconBlockBody |
    heze.SigVerifiedBeaconBlockBody | izar.SigVerifiedBeaconBlockBody

  ForkyTrustedBeaconBlockBody* =
    phase0.TrustedBeaconBlockBody |
    altair.TrustedBeaconBlockBody |
    bellatrix.TrustedBeaconBlockBody |
    capella.TrustedBeaconBlockBody |
    deneb.TrustedBeaconBlockBody |
    electra.TrustedBeaconBlockBody |
    fulu.TrustedBeaconBlockBody |
    gloas.TrustedBeaconBlockBody |
    pq.TrustedBeaconBlockBody |
    heze.TrustedBeaconBlockBody | izar.TrustedBeaconBlockBody

  SomeForkyBeaconBlockBody* =
    ForkyBeaconBlockBody |
    ForkySigVerifiedBeaconBlockBody |
    ForkyTrustedBeaconBlockBody

  ForkyBeaconBlock* =
    phase0.BeaconBlock |
    altair.BeaconBlock |
    bellatrix.BeaconBlock |
    capella.BeaconBlock |
    deneb.BeaconBlock |
    electra.BeaconBlock |
    fulu.BeaconBlock |
    gloas.BeaconBlock |
    pq.BeaconBlock |
    heze.BeaconBlock | izar.BeaconBlock

  ForkySigVerifiedBeaconBlock* =
    phase0.SigVerifiedBeaconBlock |
    altair.SigVerifiedBeaconBlock |
    bellatrix.SigVerifiedBeaconBlock |
    capella.SigVerifiedBeaconBlock |
    deneb.SigVerifiedBeaconBlock |
    electra.SigVerifiedBeaconBlock |
    fulu.SigVerifiedBeaconBlock |
    gloas.SigVerifiedBeaconBlock |
    pq.SigVerifiedBeaconBlock |
    heze.SigVerifiedBeaconBlock | izar.SigVerifiedBeaconBlock

  ForkyTrustedBeaconBlock* =
    phase0.TrustedBeaconBlock |
    altair.TrustedBeaconBlock |
    bellatrix.TrustedBeaconBlock |
    capella.TrustedBeaconBlock |
    deneb.TrustedBeaconBlock |
    electra.TrustedBeaconBlock |
    fulu.TrustedBeaconBlock |
    gloas.TrustedBeaconBlock |
    pq.TrustedBeaconBlock |
    heze.TrustedBeaconBlock | izar.TrustedBeaconBlock

  SomeForkyBeaconBlock* =
    ForkyBeaconBlock |
    ForkySigVerifiedBeaconBlock |
    ForkyTrustedBeaconBlock

  ForkyExecutionPayloadForSigning* =
    bellatrix.ExecutionPayloadForSigning |
    capella.ExecutionPayloadForSigning |
    deneb.ExecutionPayloadForSigning |
    electra.ExecutionPayloadForSigning |
    fulu.ExecutionPayloadForSigning |
    gloas.ExecutionPayloadForSigning

  ForkyBlindedBeaconBlock* =
    fulu_mev.BlindedBeaconBlock

  SomeForkyBlindedBeaconBlock* =
    ForkyBlindedBeaconBlock |
    fulu_mev.SigVerifiedBlindedBeaconBlock

  SomeForkyBlindedBeaconBlockBody* =
    fulu_mev.BlindedBeaconBlockBody |
    fulu_mev.SigVerifiedBlindedBeaconBlockBody

  ForkyBuilderBid* =
    fulu_mev.BuilderBid

  ForkyBlobsBundle* =
    fulu.BlobsBundle

  ForkySignedBuilderBid* =
    fulu_mev.SignedBuilderBid

  ForkySignedExecutionPayloadBid* =
    gloas.SignedExecutionPayloadBid |
    pq.SignedExecutionPayloadBid

  ForkyBlockContents* =
    deneb.BlockContents |
    electra.BlockContents |
    fulu.BlockContents |
    gloas.BlockContents |
    pq.BlockContents |
    heze.BlockContents | izar.BlockContents

  ForkyAggregateAndProof* =
    phase0.AggregateAndProof |
    electra.AggregateAndProof |
    gloas.AggregateAndProof

  ForkySignedAggregateAndProof* =
    phase0.SignedAggregateAndProof |
    electra.SignedAggregateAndProof |
    gloas.SignedAggregateAndProof

  ForkyAttestation* =
    phase0.Attestation |
    electra.SingleAttestation |
    pq.PqSingleAttestation

  ForkedAttestation* = object
    case kind*: ConsensusFork
    of ConsensusFork.Phase0:    phase0Data*:    phase0.Attestation
    of ConsensusFork.Altair:    altairData*:    phase0.Attestation
    of ConsensusFork.Bellatrix: bellatrixData*: phase0.Attestation
    of ConsensusFork.Capella:   capellaData*:   phase0.Attestation
    of ConsensusFork.Deneb:     denebData*:     phase0.Attestation
    of ConsensusFork.Electra:   electraData*:   electra.Attestation
    of ConsensusFork.Fulu:      fuluData*:      electra.Attestation
    of ConsensusFork.Gloas:     gloasData*:     gloas.Attestation
    of ConsensusFork.Pq:        pqData*:        pq.Attestation
    of ConsensusFork.Heze:      hezeData*:      gloas.Attestation
    of ConsensusFork.Izar:      izarData*:      gloas.Attestation

  ForkedBeaconBlock* = object
    case kind*: ConsensusFork
    of ConsensusFork.Phase0:    phase0Data*:    phase0.BeaconBlock
    of ConsensusFork.Altair:    altairData*:    altair.BeaconBlock
    of ConsensusFork.Bellatrix: bellatrixData*: bellatrix.BeaconBlock
    of ConsensusFork.Capella:   capellaData*:   capella.BeaconBlock
    of ConsensusFork.Deneb:     denebData*:     deneb.BeaconBlock
    of ConsensusFork.Electra:   electraData*:   electra.BeaconBlock
    of ConsensusFork.Fulu:      fuluData*:      fulu.BeaconBlock
    of ConsensusFork.Gloas:     gloasData*:     gloas.BeaconBlock
    of ConsensusFork.Pq:        pqData*:        pq.BeaconBlock
    of ConsensusFork.Heze:      hezeData*:      heze.BeaconBlock
    of ConsensusFork.Izar:      izarData*:      izar.BeaconBlock

  ForkedMaybeBlindedBeaconBlock* = object
    case kind*: ConsensusFork
    of ConsensusFork.Phase0:
      phase0Data*: phase0.BeaconBlock
    of ConsensusFork.Altair:
      altairData*: altair.BeaconBlock
    of ConsensusFork.Bellatrix:
      bellatrixData*: bellatrix.BeaconBlock
    of ConsensusFork.Capella:
      capellaData*: capella.BeaconBlock
    of ConsensusFork.Deneb:
      denebData*: deneb.BlockContents
    of ConsensusFork.Electra:
      electraData*: electra.BlockContents
    of ConsensusFork.Fulu:
      fuluData*: fulu_mev.MaybeBlindedBeaconBlock
    of ConsensusFork.Gloas:
      gloasData*: gloas.BlockContents
    of ConsensusFork.Pq:
      pqData*: pq.BlockContents
    of ConsensusFork.Heze:
      hezeData*: heze.BlockContents
    of ConsensusFork.Izar:
      izarData*: izar.BlockContents
    consensusValue*: Opt[UInt256]
    executionValue*: Opt[UInt256]

  Web3SignerForkedBeaconBlock* = object
    kind*: ConsensusFork
    data*: BeaconBlockHeader
      ## From Bellatrix onwards, a header is all that's needed

  Web3SignerForkedAggregateAndProof* = object
    case kind*: ConsensusFork
    of ConsensusFork.Gloas .. ConsensusFork.high:
      gloasData*: gloas.AggregateAndProof
    of ConsensusFork.Electra .. ConsensusFork.Fulu:
      electraData*: electra.AggregateAndProof
    of ConsensusFork.Phase0 .. ConsensusFork.Deneb:
      discard

  ForkySignedBeaconBlock* =
    phase0.SignedBeaconBlock |
    altair.SignedBeaconBlock |
    bellatrix.SignedBeaconBlock |
    capella.SignedBeaconBlock |
    deneb.SignedBeaconBlock |
    electra.SignedBeaconBlock |
    fulu.SignedBeaconBlock |
    gloas.SignedBeaconBlock |
    pq.SignedBeaconBlock |
    heze.SignedBeaconBlock | izar.SignedBeaconBlock

  ForkedSignedBeaconBlock* = object
    case kind*: ConsensusFork
    of ConsensusFork.Phase0:    phase0Data*:    phase0.SignedBeaconBlock
    of ConsensusFork.Altair:    altairData*:    altair.SignedBeaconBlock
    of ConsensusFork.Bellatrix: bellatrixData*: bellatrix.SignedBeaconBlock
    of ConsensusFork.Capella:   capellaData*:   capella.SignedBeaconBlock
    of ConsensusFork.Deneb:     denebData*:     deneb.SignedBeaconBlock
    of ConsensusFork.Electra:   electraData*:   electra.SignedBeaconBlock
    of ConsensusFork.Fulu:      fuluData*:      fulu.SignedBeaconBlock
    of ConsensusFork.Gloas:     gloasData*:     gloas.SignedBeaconBlock
    of ConsensusFork.Pq:        pqData*:        pq.SignedBeaconBlock
    of ConsensusFork.Heze:      hezeData*:      heze.SignedBeaconBlock
    of ConsensusFork.Izar:      izarData*:      izar.SignedBeaconBlock

  ForkedSignedExecutionPayloadEnvelope* = object
    ## An execution payload envelope from req/resp, whose type depends on the
    ## fork of its context bytes
    case kind*: ConsensusFork
    of ConsensusFork.Pq: pqData*: PqSignedExecutionPayloadEnvelope
    else: gloasData*: gloas.SignedExecutionPayloadEnvelope

  ForkedEnvelopePayloadView* = object
    slot_number*: Slot

  ForkedEnvelopeMessageView* = object
    ## The fields shared by the envelope messages of all forks
    payload*: ForkedEnvelopePayloadView
    builder_index*: uint64
    beacon_block_root*: Eth2Digest
    parent_beacon_block_root*: Eth2Digest

  ForkySignedBlindedBeaconBlock* =
    phase0.SignedBeaconBlock |
    altair.SignedBeaconBlock |
    bellatrix_mev.SignedBlindedBeaconBlock |
    capella_mev.SignedBlindedBeaconBlock |
    deneb_mev.SignedBlindedBeaconBlock |
    electra_mev.SignedBlindedBeaconBlock |
    fulu_mev.SignedBlindedBeaconBlock

  ForkedSignedBlindedBeaconBlock* = object
    case kind*: ConsensusFork
    of ConsensusFork.Phase0:    phase0Data*:    phase0.SignedBeaconBlock
    of ConsensusFork.Altair:    altairData*:    altair.SignedBeaconBlock
    of ConsensusFork.Bellatrix: bellatrixData*: bellatrix_mev.SignedBlindedBeaconBlock
    of ConsensusFork.Capella:   capellaData*:   capella_mev.SignedBlindedBeaconBlock
    of ConsensusFork.Deneb:     denebData*:     deneb_mev.SignedBlindedBeaconBlock
    of ConsensusFork.Electra:   electraData*:   electra_mev.SignedBlindedBeaconBlock
    of ConsensusFork.Fulu:      fuluData*:      fulu_mev.SignedBlindedBeaconBlock
    of ConsensusFork.Gloas:     gloasData*:     fulu_mev.SignedBlindedBeaconBlock
    of ConsensusFork.Pq:        pqData*:        fulu_mev.SignedBlindedBeaconBlock
    of ConsensusFork.Heze:      hezeData*:      fulu_mev.SignedBlindedBeaconBlock
    of ConsensusFork.Izar:      izarData*:      fulu_mev.SignedBlindedBeaconBlock

  ForkySigVerifiedSignedBeaconBlock* =
    phase0.SigVerifiedSignedBeaconBlock |
    altair.SigVerifiedSignedBeaconBlock |
    bellatrix.SigVerifiedSignedBeaconBlock |
    capella.SigVerifiedSignedBeaconBlock |
    deneb.SigVerifiedSignedBeaconBlock |
    electra.SigVerifiedSignedBeaconBlock |
    fulu.SigVerifiedSignedBeaconBlock |
    gloas.SigVerifiedSignedBeaconBlock |
    pq.SigVerifiedSignedBeaconBlock |
    heze.SigVerifiedSignedBeaconBlock | izar.SigVerifiedSignedBeaconBlock

  ForkyTrustedSignedBeaconBlock* =
    phase0.TrustedSignedBeaconBlock |
    altair.TrustedSignedBeaconBlock |
    bellatrix.TrustedSignedBeaconBlock |
    capella.TrustedSignedBeaconBlock |
    deneb.TrustedSignedBeaconBlock |
    electra.TrustedSignedBeaconBlock |
    fulu.TrustedSignedBeaconBlock |
    gloas.TrustedSignedBeaconBlock |
    pq.TrustedSignedBeaconBlock |
    heze.TrustedSignedBeaconBlock | izar.TrustedSignedBeaconBlock

  ForkedTrustedSignedBeaconBlock* = object
    case kind*: ConsensusFork
    of ConsensusFork.Phase0:    phase0Data*:    phase0.TrustedSignedBeaconBlock
    of ConsensusFork.Altair:    altairData*:    altair.TrustedSignedBeaconBlock
    of ConsensusFork.Bellatrix: bellatrixData*: bellatrix.TrustedSignedBeaconBlock
    of ConsensusFork.Capella:   capellaData*:   capella.TrustedSignedBeaconBlock
    of ConsensusFork.Deneb:     denebData*:     deneb.TrustedSignedBeaconBlock
    of ConsensusFork.Electra:   electraData*:   electra.TrustedSignedBeaconBlock
    of ConsensusFork.Fulu:      fuluData*:      fulu.TrustedSignedBeaconBlock
    of ConsensusFork.Gloas:     gloasData*:     gloas.TrustedSignedBeaconBlock
    of ConsensusFork.Pq:        pqData*:        pq.TrustedSignedBeaconBlock
    of ConsensusFork.Heze:      hezeData*:      heze.TrustedSignedBeaconBlock
    of ConsensusFork.Izar:      izarData*:      izar.TrustedSignedBeaconBlock

  SomeForkySignedBeaconBlock* =
    ForkySignedBeaconBlock |
    ForkySigVerifiedSignedBeaconBlock |
    ForkyTrustedSignedBeaconBlock

  SomeForkedSignedBeaconBlock* =
    ForkedSignedBeaconBlock |
    ForkedTrustedSignedBeaconBlock |
    ForkedSignedBlindedBeaconBlock

  EpochInfoFork* {.pure.} = enum
    Phase0
    Altair

  ForkedEpochInfo* = object
    case kind*: EpochInfoFork
    of EpochInfoFork.Phase0: phase0Data*: phase0.EpochInfo
    of EpochInfoFork.Altair: altairData*: altair.EpochInfo

  ForkyEpochInfo* = phase0.EpochInfo | altair.EpochInfo

  ForkDigests* = object
    phase0*:   ForkDigest
    altair*:   ForkDigest
    bellatrix: ForkDigest
    capella:   ForkDigest
    deneb:     ForkDigest
    electra:   ForkDigest
    bpos:      seq[(Epoch, ConsensusFork, ForkDigest)]

  NoEnvelope* = typeof(())

  ForkyExecutionPayloadEnvelope* =
    gloas.ExecutionPayloadEnvelope |
    heze.ExecutionPayloadEnvelope | izar.ExecutionPayloadEnvelope |
    PqExecutionPayloadEnvelope

  ForkySignedExecutionPayloadEnvelope* =
    gloas.SignedExecutionPayloadEnvelope |
    heze.SignedExecutionPayloadEnvelope | izar.SignedExecutionPayloadEnvelope |
    PqSignedExecutionPayloadEnvelope

const noEnvelope* = default(NoEnvelope)

template kind*(
    x: typedesc[
      phase0.BeaconState |
      phase0.HashedBeaconState |
      phase0.BeaconBlock |
      phase0.SignedBeaconBlock |
      phase0.TrustedBeaconBlock |
      phase0.BeaconBlockBody |
      phase0.SigVerifiedBeaconBlockBody |
      phase0.TrustedBeaconBlockBody |
      phase0.SigVerifiedSignedBeaconBlock |
      phase0.TrustedSignedBeaconBlock |
      phase0.AggregateAndProof |
      phase0.SignedAggregateAndProof]): ConsensusFork =
  ConsensusFork.Phase0

template kind*(
    x: typedesc[
      altair.BeaconState |
      altair.HashedBeaconState |
      altair.BeaconBlock |
      altair.SignedBeaconBlock |
      altair.TrustedBeaconBlock |
      altair.BeaconBlockBody |
      altair.SigVerifiedBeaconBlockBody |
      altair.TrustedBeaconBlockBody |
      altair.SigVerifiedSignedBeaconBlock |
      altair.TrustedSignedBeaconBlock]): ConsensusFork =
  ConsensusFork.Altair

template kind*(
    x: typedesc[
      bellatrix.BeaconState |
      bellatrix.HashedBeaconState |
      bellatrix.ExecutionPayloadForSigning |
      bellatrix.BeaconBlock |
      bellatrix.SignedBeaconBlock |
      bellatrix.TrustedBeaconBlock |
      bellatrix.BeaconBlockBody |
      bellatrix.SigVerifiedBeaconBlockBody |
      bellatrix.TrustedBeaconBlockBody |
      bellatrix.SigVerifiedSignedBeaconBlock |
      bellatrix.TrustedSignedBeaconBlock] |
      bellatrix_mev.SignedBlindedBeaconBlock): ConsensusFork =
  ConsensusFork.Bellatrix

template kind*(
    x: typedesc[
      capella.BeaconState |
      capella.HashedBeaconState |
      capella.ExecutionPayloadForSigning |
      capella.BeaconBlock |
      capella.SignedBeaconBlock |
      capella.TrustedBeaconBlock |
      capella.BeaconBlockBody |
      capella.SigVerifiedBeaconBlockBody |
      capella.TrustedBeaconBlockBody |
      capella.SigVerifiedSignedBeaconBlock |
      capella.TrustedSignedBeaconBlock |
      capella_mev.SignedBlindedBeaconBlock]): ConsensusFork =
  ConsensusFork.Capella

template kind*(
    x: typedesc[
      deneb.BeaconState |
      deneb.HashedBeaconState |
      deneb.ExecutionPayloadForSigning |
      deneb.BeaconBlock |
      deneb.SignedBeaconBlock |
      deneb.TrustedBeaconBlock |
      deneb.BeaconBlockBody |
      deneb.SigVerifiedBeaconBlockBody |
      deneb.TrustedBeaconBlockBody |
      deneb.SigVerifiedSignedBeaconBlock |
      deneb.TrustedSignedBeaconBlock |
      deneb_mev.SignedBlindedBeaconBlock]): ConsensusFork =
  ConsensusFork.Deneb

template kind*(
    x: typedesc[
      electra.BeaconState |
      electra.HashedBeaconState |
      electra.ExecutionPayloadForSigning |
      electra.BeaconBlock |
      electra.SignedBeaconBlock |
      electra.TrustedBeaconBlock |
      electra.BeaconBlockBody |
      electra.SigVerifiedBeaconBlockBody |
      electra.TrustedBeaconBlockBody |
      electra.SigVerifiedSignedBeaconBlock |
      electra.TrustedSignedBeaconBlock |
      electra.AggregateAndProof |
      electra.SignedAggregateAndProof |
      electra_mev.SignedBlindedBeaconBlock]): ConsensusFork =
  ConsensusFork.Electra

template kind*(
    x: typedesc[
      fulu.BeaconState |
      fulu.HashedBeaconState |
      fulu.ExecutionPayloadForSigning |
      fulu.BeaconBlock |
      fulu.SignedBeaconBlock |
      fulu.TrustedBeaconBlock |
      fulu.BeaconBlockBody |
      fulu.SigVerifiedBeaconBlockBody |
      fulu.TrustedBeaconBlockBody |
      fulu.SigVerifiedSignedBeaconBlock |
      fulu.TrustedSignedBeaconBlock |
      fulu_mev.BlindedBeaconBlock |
      fulu_mev.SignedBlindedBeaconBlock |
      fulu_mev.SignedBuilderBid]): ConsensusFork =
  ConsensusFork.Fulu

template kind*(
    x: typedesc[
      gloas.BeaconState |
      gloas.HashedBeaconState |
      gloas.ExecutionPayloadForSigning |
      gloas.BeaconBlock |
      gloas.SignedBeaconBlock |
      gloas.TrustedBeaconBlock |
      gloas.BeaconBlockBody |
      gloas.SigVerifiedBeaconBlockBody |
      gloas.TrustedBeaconBlockBody |
      gloas.SigVerifiedSignedBeaconBlock |
      gloas.TrustedSignedBeaconBlock |
      gloas.SignedExecutionPayloadBid |
      gloas.AggregateAndProof |
      gloas.SignedExecutionPayloadEnvelope |
      gloas.TrustedSignedExecutionPayloadEnvelope |
      gloas.ExecutionPayloadEnvelope |
      gloas.TrustedExecutionPayloadEnvelope]): ConsensusFork =
  ConsensusFork.Gloas

template kind*(
    x: typedesc[
      pq.BeaconState |
      pq.HashedBeaconState |
      pq.BeaconBlock |
      pq.SignedBeaconBlock |
      pq.SigVerifiedBeaconBlock |
      pq.TrustedBeaconBlock |
      pq.BeaconBlockBody |
      pq.SigVerifiedBeaconBlockBody |
      pq.TrustedBeaconBlockBody |
      pq.SigVerifiedSignedBeaconBlock |
      pq.TrustedSignedBeaconBlock |
      pq.SignedExecutionPayloadBid |
      pq.PqSignedExecutionPayloadEnvelope |
      pq.PqTrustedSignedExecutionPayloadEnvelope |
      pq.PqExecutionPayloadEnvelope |
      pq.PqTrustedExecutionPayloadEnvelope]): ConsensusFork =
  ConsensusFork.Pq

template kind*(
    x: typedesc[
      heze.BeaconState |
      heze.HashedBeaconState |
      heze.BeaconBlock |
      heze.SignedBeaconBlock |
      heze.SigVerifiedBeaconBlock |
      heze.TrustedBeaconBlock |
      heze.BeaconBlockBody |
      heze.SigVerifiedBeaconBlockBody |
      heze.TrustedBeaconBlockBody |
      heze.SigVerifiedSignedBeaconBlock |
      heze.TrustedSignedBeaconBlock |
      heze.SignedExecutionPayloadEnvelope |
      heze.TrustedSignedExecutionPayloadEnvelope |
      heze.ExecutionPayloadEnvelope |
      heze.TrustedExecutionPayloadEnvelope]): ConsensusFork =
  ConsensusFork.Heze

template kind*(
    x: typedesc[
      izar.BeaconState |
      izar.HashedBeaconState |
      izar.BeaconBlock |
      izar.SignedBeaconBlock |
      izar.SigVerifiedBeaconBlock |
      izar.TrustedBeaconBlock |
      izar.BeaconBlockBody |
      izar.SigVerifiedBeaconBlockBody |
      izar.TrustedBeaconBlockBody |
      izar.SigVerifiedSignedBeaconBlock |
      izar.TrustedSignedBeaconBlock |
      izar.SignedExecutionPayloadEnvelope |
      izar.TrustedSignedExecutionPayloadEnvelope |
      izar.ExecutionPayloadEnvelope |
      izar.TrustedExecutionPayloadEnvelope]): ConsensusFork =
  ConsensusFork.Izar

template BeaconState*(kind: static ConsensusFork): typedesc =
  when kind == ConsensusFork.Izar:
    izar.BeaconState
  elif kind == ConsensusFork.Heze:
    heze.BeaconState
  elif kind == ConsensusFork.Pq:
    pq.BeaconState
  elif kind == ConsensusFork.Gloas:
    gloas.BeaconState
  elif kind == ConsensusFork.Fulu:
    fulu.BeaconState
  elif kind == ConsensusFork.Electra:
    electra.BeaconState
  elif kind == ConsensusFork.Deneb:
    deneb.BeaconState
  elif kind == ConsensusFork.Capella:
    capella.BeaconState
  elif kind == ConsensusFork.Bellatrix:
    bellatrix.BeaconState
  elif kind == ConsensusFork.Altair:
    altair.BeaconState
  elif kind == ConsensusFork.Phase0:
    phase0.BeaconState
  else:
    {.error: "BeaconState unsupported in " & $kind.}

template BeaconBlock*(kind: static ConsensusFork): typedesc =
  when kind == ConsensusFork.Izar:
    izar.BeaconBlock
  elif kind == ConsensusFork.Heze:
    heze.BeaconBlock
  elif kind == ConsensusFork.Pq:
    pq.BeaconBlock
  elif kind == ConsensusFork.Gloas:
    gloas.BeaconBlock
  elif kind == ConsensusFork.Fulu:
    fulu.BeaconBlock
  elif kind == ConsensusFork.Electra:
    electra.BeaconBlock
  elif kind == ConsensusFork.Deneb:
    deneb.BeaconBlock
  elif kind == ConsensusFork.Capella:
    capella.BeaconBlock
  elif kind == ConsensusFork.Bellatrix:
    bellatrix.BeaconBlock
  elif kind == ConsensusFork.Altair:
    altair.BeaconBlock
  elif kind == ConsensusFork.Phase0:
    phase0.BeaconBlock
  else:
    {.error: "BeaconBlock unsupported in " & $kind.}

template BeaconBlockBody*(kind: static ConsensusFork): typedesc =
  when kind == ConsensusFork.Izar:
    izar.BeaconBlockBody
  elif kind == ConsensusFork.Heze:
    heze.BeaconBlockBody
  elif kind == ConsensusFork.Pq:
    pq.BeaconBlockBody
  elif kind == ConsensusFork.Gloas:
    gloas.BeaconBlockBody
  elif kind == ConsensusFork.Fulu:
    fulu.BeaconBlockBody
  elif kind == ConsensusFork.Electra:
    electra.BeaconBlockBody
  elif kind == ConsensusFork.Deneb:
    deneb.BeaconBlockBody
  elif kind == ConsensusFork.Capella:
    capella.BeaconBlockBody
  elif kind == ConsensusFork.Bellatrix:
    bellatrix.BeaconBlockBody
  elif kind == ConsensusFork.Altair:
    altair.BeaconBlockBody
  elif kind == ConsensusFork.Phase0:
    phase0.BeaconBlockBody
  else:
    {.error: "BeaconBlockBody unsupported in " & $kind.}

template SignedBeaconBlock*(kind: static ConsensusFork): typedesc =
  when kind == ConsensusFork.Izar:
    izar.SignedBeaconBlock
  elif kind == ConsensusFork.Heze:
    heze.SignedBeaconBlock
  elif kind == ConsensusFork.Pq:
    pq.SignedBeaconBlock
  elif kind == ConsensusFork.Gloas:
    gloas.SignedBeaconBlock
  elif kind == ConsensusFork.Fulu:
    fulu.SignedBeaconBlock
  elif kind == ConsensusFork.Electra:
    electra.SignedBeaconBlock
  elif kind == ConsensusFork.Deneb:
    deneb.SignedBeaconBlock
  elif kind == ConsensusFork.Capella:
    capella.SignedBeaconBlock
  elif kind == ConsensusFork.Bellatrix:
    bellatrix.SignedBeaconBlock
  elif kind == ConsensusFork.Altair:
    altair.SignedBeaconBlock
  elif kind == ConsensusFork.Phase0:
    phase0.SignedBeaconBlock
  else:
    {.error: "SignedBeaconBlock unsupported in " & $kind.}

template TrustedSignedBeaconBlock*(kind: static ConsensusFork): typedesc =
  when kind == ConsensusFork.Izar:
    izar.TrustedSignedBeaconBlock
  elif kind == ConsensusFork.Heze:
    heze.TrustedSignedBeaconBlock
  elif kind == ConsensusFork.Pq:
    pq.TrustedSignedBeaconBlock
  elif kind == ConsensusFork.Gloas:
    gloas.TrustedSignedBeaconBlock
  elif kind == ConsensusFork.Fulu:
    fulu.TrustedSignedBeaconBlock
  elif kind == ConsensusFork.Electra:
    electra.TrustedSignedBeaconBlock
  elif kind == ConsensusFork.Deneb:
    deneb.TrustedSignedBeaconBlock
  elif kind == ConsensusFork.Capella:
    capella.TrustedSignedBeaconBlock
  elif kind == ConsensusFork.Bellatrix:
    bellatrix.TrustedSignedBeaconBlock
  elif kind == ConsensusFork.Altair:
    altair.TrustedSignedBeaconBlock
  elif kind == ConsensusFork.Phase0:
    phase0.TrustedSignedBeaconBlock
  else:
    {.error: "TrustedSignedBeaconBlock unsupported in " & $kind.}

template ExecutionPayloadHeader*(kind: static ConsensusFork): typedesc =
  when kind in ConsensusFork.Deneb .. ConsensusFork.Gloas:
    deneb.ExecutionPayloadHeader
  elif kind == ConsensusFork.Capella:
    capella.ExecutionPayloadHeader
  elif kind == ConsensusFork.Bellatrix:
    bellatrix.ExecutionPayloadHeader
  else:
    {.error: "ExecutionPayloadHeader unsupported in " & $kind.}

template ExecutionPayloadForSigning*(kind: static ConsensusFork): typedesc =
  when kind == ConsensusFork.Izar:
    gloas.ExecutionPayloadForSigning
  elif kind == ConsensusFork.Heze:
    gloas.ExecutionPayloadForSigning
  elif kind == ConsensusFork.Pq:
    gloas.ExecutionPayloadForSigning
  elif kind == ConsensusFork.Gloas:
    gloas.ExecutionPayloadForSigning
  elif kind == ConsensusFork.Fulu:
    fulu.ExecutionPayloadForSigning
  elif kind == ConsensusFork.Electra:
    electra.ExecutionPayloadForSigning
  elif kind == ConsensusFork.Deneb:
    deneb.ExecutionPayloadForSigning
  elif kind == ConsensusFork.Capella:
    capella.ExecutionPayloadForSigning
  elif kind == ConsensusFork.Bellatrix:
    bellatrix.ExecutionPayloadForSigning
  else:
    {.error: "ExecutionPayloadForSigning unsupported in " & $kind.}

template ExecutionRequests*(kind: static ConsensusFork): typedesc =
  when kind == ConsensusFork.Pq:
    pq.ExecutionRequests
  elif kind >= ConsensusFork.Heze:
    heze.ExecutionRequests
  elif kind >= ConsensusFork.Gloas:
    gloas.ExecutionRequests
  else:
    electra.ExecutionRequests

template ExecutionPayloadEnvelope*(kind: static ConsensusFork): typedesc =
  when kind == ConsensusFork.Pq:
    PqExecutionPayloadEnvelope
  elif kind >= ConsensusFork.Izar:
    izar.ExecutionPayloadEnvelope
  elif kind >= ConsensusFork.Heze:
    heze.ExecutionPayloadEnvelope
  elif kind >= ConsensusFork.Gloas:
    gloas.ExecutionPayloadEnvelope
  else:
    {.error: "ExecutionPayloadEnvelope unsupported in " & $kind.}

template SignedExecutionPayloadEnvelope*(
    kind: static ConsensusFork): typedesc =
  when kind == ConsensusFork.Pq:
    PqSignedExecutionPayloadEnvelope
  elif kind >= ConsensusFork.Izar:
    izar.SignedExecutionPayloadEnvelope
  elif kind >= ConsensusFork.Heze:
    heze.SignedExecutionPayloadEnvelope
  elif kind >= ConsensusFork.Gloas:
    gloas.SignedExecutionPayloadEnvelope
  else:
    {.error: "SignedExecutionPayloadEnvelope unsupported in " & $kind.}

template TrustedSignedExecutionPayloadEnvelope*(
    kind: static ConsensusFork): typedesc =
  when kind == ConsensusFork.Pq:
    PqTrustedSignedExecutionPayloadEnvelope
  elif kind >= ConsensusFork.Izar:
    izar.TrustedSignedExecutionPayloadEnvelope
  elif kind >= ConsensusFork.Heze:
    heze.TrustedSignedExecutionPayloadEnvelope
  elif kind >= ConsensusFork.Gloas:
    gloas.TrustedSignedExecutionPayloadEnvelope
  else:
    {.error: "TrustedSignedExecutionPayloadEnvelope unsupported in " & $kind.}

template KzgCommitments*(kind: static ConsensusFork): typedesc =
  when kind >= ConsensusFork.Gloas:
    gloas.KzgCommitments
  else:
    deneb.KzgCommitments

template SignedExecutionPayloadBid*(kind: static ConsensusFork): typedesc =
  when kind == ConsensusFork.Pq:
    pq.SignedExecutionPayloadBid
  else:
    gloas.SignedExecutionPayloadBid

template BlindedBeaconBlock*(kind: static ConsensusFork): auto =
  when kind == ConsensusFork.Fulu:
    fulu_mev.BlindedBeaconBlock
  else:
    {.error: "BlindedBeaconBlock unsupported in " & $kind.}

template MaybeBlindedBeaconBlock*(kind: static ConsensusFork): auto =
  when kind == ConsensusFork.Fulu:
    fulu_mev.MaybeBlindedBeaconBlock
  else:
    {.error: "MaybeBlindedBeaconBlock unsupported in " & $kind.}

template SignedBlindedBeaconBlock*(kind: static ConsensusFork): typedesc =
  when kind == ConsensusFork.Fulu:
    fulu_mev.SignedBlindedBeaconBlock
  else:
    {.error: "SignedBlindedBeaconBlock unsupported in " & $kind.}

template BuilderBid*(kind: static ConsensusFork): typedesc =
  when kind == ConsensusFork.Fulu:
    fulu_mev.BuilderBid
  else:
    {.error: "BuilderBid unsupported in " & $kind.}

template SignedBuilderBid*(kind: static ConsensusFork): typedesc =
  when kind == ConsensusFork.Fulu:
    fulu_mev.SignedBuilderBid
  else:
    {.error: "SignedBuilderBid unsupported in " & $kind.}

template BlobsBundle*(kind: static ConsensusFork): typedesc =
  when kind in ConsensusFork.Fulu .. ConsensusFork.Izar:
    fulu.BlobsBundle
  elif kind in ConsensusFork.Deneb .. ConsensusFork.Electra:
    deneb.BlobsBundle
  else:
    {.error: "BlobsBundle unsupported in " & $kind.}

template Forky*(
    x: typedesc[ForkedSignedBeaconBlock],
    kind: static ConsensusFork): auto =
  kind.SignedBeaconBlock

template withAll*(
    x: typedesc[ConsensusFork], body: untyped): untyped =
  static: doAssert ConsensusFork.high == ConsensusFork.Pq
  debugIzarComment "add Izar to withAll (currently only used by tests)"
  block:
    const consensusFork {.inject, used.} = ConsensusFork.Pq
    body
  block:
    const consensusFork {.inject, used.} = ConsensusFork.Heze
    body
  block:
    const consensusFork {.inject, used.} = ConsensusFork.Gloas
    body
  block:
    const consensusFork {.inject, used.} = ConsensusFork.Fulu
    body
  block:
    const consensusFork {.inject, used.} = ConsensusFork.Electra
    body
  block:
    const consensusFork {.inject, used.} = ConsensusFork.Deneb
    body
  block:
    const consensusFork {.inject, used.} = ConsensusFork.Capella
    body
  block:
    const consensusFork {.inject, used.} = ConsensusFork.Bellatrix
    body
  block:
    const consensusFork {.inject, used.} = ConsensusFork.Altair
    body
  block:
    const consensusFork {.inject, used.} = ConsensusFork.Phase0
    body

template withConsensusFork*(
    x: ConsensusFork, body: untyped
): untyped {.staticCase(consensusFork).} =
  body

template hasSyncCommittees*(consensusFork: ConsensusFork): bool =
  ## Sync committees exist from Altair on, except in PQ, which removes them
  ## along with the light client protocol.
  consensusFork >= ConsensusFork.Altair and consensusFork != ConsensusFork.Pq

template BlockContents*(kind: static ConsensusFork): typedesc =
  when kind == ConsensusFork.Izar:
    izar.BlockContents
  elif kind == ConsensusFork.Heze:
    heze.BlockContents
  elif kind == ConsensusFork.Pq:
    pq.BlockContents
  elif kind == ConsensusFork.Gloas:
    gloas.BlockContents
  elif kind == ConsensusFork.Fulu:
    fulu.BlockContents
  elif kind == ConsensusFork.Electra:
    electra.BlockContents
  elif kind == ConsensusFork.Deneb:
    deneb.BlockContents
  elif kind == ConsensusFork.Capella:
    capella.BeaconBlock
  elif kind == ConsensusFork.Bellatrix:
    bellatrix.BeaconBlock
  elif kind == ConsensusFork.Altair:
    altair.BeaconBlock
  elif kind == ConsensusFork.Phase0:
    phase0.BeaconBlock
  else:
    {.error: "BlockContents unsupported in " & $kind.}

template BlindedBlockContents*(
    kind: static ConsensusFork): auto =
  when kind == ConsensusFork.Fulu:
    fulu_mev.BlindedBeaconBlock
  elif kind == ConsensusFork.Electra:
    electra_mev.BlindedBeaconBlock
  else:
    {.error: "BlindedBlockContents unsupported in " & $kind.}

template PayloadAttributes*(
    kind: static ConsensusFork): typedesc =
  # This also determines what `engine_forkchoiceUpdated` version will be used.
  when kind >= ConsensusFork.Gloas:
    PayloadAttributesV4
  elif kind >= ConsensusFork.Deneb:
    PayloadAttributesV3
  elif kind >= ConsensusFork.Capella:
    # https://github.com/ethereum/execution-apis/blob/v1.0.0-beta.3/src/engine/shanghai.md#specification-1
    # Consensus layer client MUST call this method instead of
    # `engine_forkchoiceUpdatedV1` under any of the following conditions:
    # `headBlockHash` references a block which `timestamp` is greater or
    # equal to the Shanghai timestamp
    PayloadAttributesV2
  elif kind >= ConsensusFork.Bellatrix:
    PayloadAttributesV1
  else:
    {.error: "PayloadAttributes unsupported in " & $kind.}

# `eth2_merkleization` cannot import `forks` (circular), so the check is here
debugHezeComment "actually verify this"
debugIzarComment "actually verify this"
static: doAssert ConsensusFork.high == ConsensusFork.Pq,
  "eth2_merkleization has been checked and `hash_tree_root` is up to date"

# TODO when https://github.com/nim-lang/Nim/issues/21086 fixed, use return type
# `ref T`
func new*(T: type ForkedHashedBeaconState, data: phase0.BeaconState):
    ref ForkedHashedBeaconState =
  (ref T)(kind: ConsensusFork.Phase0, phase0Data: phase0.HashedBeaconState(
    data: data, root: hash_tree_root(data)))
func new*(T: type ForkedHashedBeaconState, data: altair.BeaconState):
    ref ForkedHashedBeaconState =
  (ref T)(kind: ConsensusFork.Altair, altairData: altair.HashedBeaconState(
    data: data, root: hash_tree_root(data)))
func new*(T: type ForkedHashedBeaconState, data: bellatrix.BeaconState):
    ref ForkedHashedBeaconState =
  (ref T)(kind: ConsensusFork.Bellatrix, bellatrixData: bellatrix.HashedBeaconState(
    data: data, root: hash_tree_root(data)))
func new*(T: type ForkedHashedBeaconState, data: capella.BeaconState):
    ref ForkedHashedBeaconState =
  (ref T)(kind: ConsensusFork.Capella, capellaData: capella.HashedBeaconState(
    data: data, root: hash_tree_root(data)))
func new*(T: type ForkedHashedBeaconState, data: deneb.BeaconState):
    ref ForkedHashedBeaconState =
  (ref T)(kind: ConsensusFork.Deneb, denebData: deneb.HashedBeaconState(
    data: data, root: hash_tree_root(data)))
func new*(T: type ForkedHashedBeaconState, data: electra.BeaconState):
    ref ForkedHashedBeaconState =
  (ref T)(kind: ConsensusFork.Electra, electraData: electra.HashedBeaconState(
    data: data, root: hash_tree_root(data)))
func new*(T: type ForkedHashedBeaconState, data: fulu.BeaconState):
    ref ForkedHashedBeaconState =
  (ref T)(kind: ConsensusFork.Fulu, fuluData: fulu.HashedBeaconState(
    data: data, root: hash_tree_root(data)))
func new*(T: type ForkedHashedBeaconState, data: gloas.BeaconState):
    ref ForkedHashedBeaconState =
  (ref T)(kind: ConsensusFork.Gloas, gloasData: gloas.HashedBeaconState(
    data: data, root: hash_tree_root(data)))
func new*(T: type ForkedHashedBeaconState, data: pq.BeaconState):
    ref ForkedHashedBeaconState =
  (ref T)(kind: ConsensusFork.Pq, pqData: pq.HashedBeaconState(
    data: data, root: hash_tree_root(data)))
func new*(T: type ForkedHashedBeaconState, data: heze.BeaconState):
    ref ForkedHashedBeaconState =
  (ref T)(kind: ConsensusFork.Heze, hezeData: heze.HashedBeaconState(
    data: data, root: hash_tree_root(data)))
func new*(T: type ForkedHashedBeaconState, data: izar.BeaconState):
    ref ForkedHashedBeaconState =
  (ref T)(kind: ConsensusFork.Izar, izarData: izar.HashedBeaconState(
    data: data, root: hash_tree_root(data)))

template init*(T: type ForkedBeaconBlock, blck: electra.BeaconBlock): T =
  T(kind: ConsensusFork.Electra, electraData: blck)
template init*(T: type ForkedBeaconBlock, blck: fulu.BeaconBlock): T =
  T(kind: ConsensusFork.Fulu, fuluData: blck)
template init*(T: type ForkedBeaconBlock, blck: gloas.BeaconBlock): T =
  T(kind: ConsensusFork.Gloas, gloasData: blck)
template init*(T: type ForkedBeaconBlock, blck: pq.BeaconBlock): T =
  T(kind: ConsensusFork.Pq, pqData: blck)
template init*(T: type ForkedBeaconBlock, blck: heze.BeaconBlock): T =
  T(kind: ConsensusFork.Heze, hezeData: blck)
template init*(T: type ForkedBeaconBlock, blck: izar.BeaconBlock): T =
  T(kind: ConsensusFork.Izar, izarData: blck)

template init*(T: type ForkedSignedBeaconBlock, blck: phase0.SignedBeaconBlock): T =
  T(kind: ConsensusFork.Phase0, phase0Data: blck)
template init*(T: type ForkedSignedBeaconBlock, blck: altair.SignedBeaconBlock): T =
  T(kind: ConsensusFork.Altair, altairData: blck)
template init*(T: type ForkedSignedBeaconBlock, blck: bellatrix.SignedBeaconBlock): T =
  T(kind: ConsensusFork.Bellatrix, bellatrixData: blck)
template init*(T: type ForkedSignedBeaconBlock, blck: capella.SignedBeaconBlock): T =
  T(kind: ConsensusFork.Capella, capellaData: blck)
template init*(T: type ForkedSignedBeaconBlock, blck: deneb.SignedBeaconBlock): T =
  T(kind: ConsensusFork.Deneb, denebData: blck)
template init*(T: type ForkedSignedBeaconBlock, blck: electra.SignedBeaconBlock): T =
  T(kind: ConsensusFork.Electra, electraData: blck)
template init*(T: type ForkedSignedBeaconBlock, blck: fulu.SignedBeaconBlock): T =
  T(kind: ConsensusFork.Fulu, fuluData: blck)
template init*(T: type ForkedSignedBeaconBlock, blck: gloas.SignedBeaconBlock): T =
  T(kind: ConsensusFork.Gloas, gloasData: blck)
template init*(T: type ForkedSignedBeaconBlock, blck: pq.SignedBeaconBlock): T =
  T(kind: ConsensusFork.Pq, pqData: blck)
template init*(T: type ForkedSignedBeaconBlock, blck: heze.SignedBeaconBlock): T =
  T(kind: ConsensusFork.Heze, hezeData: blck)
template init*(T: type ForkedSignedBeaconBlock, blck: izar.SignedBeaconBlock): T =
  T(kind: ConsensusFork.Izar, izarData: blck)

template init*(T: type ForkedSignedBlindedBeaconBlock,
               blck: fulu_mev.BlindedBeaconBlock, blockRoot: Eth2Digest,
               signature: ValidatorSig): T =
  T(kind: ConsensusFork.Fulu,
    fuluData: fulu_mev.SignedBlindedBeaconBlock(
      message: blck, signature: signature))

template init*(T: type ForkedTrustedSignedBeaconBlock, blck: phase0.TrustedSignedBeaconBlock): T =
  T(kind: ConsensusFork.Phase0, phase0Data: blck)
template init*(T: type ForkedTrustedSignedBeaconBlock, blck: altair.TrustedSignedBeaconBlock): T =
  T(kind: ConsensusFork.Altair, altairData: blck)
template init*(T: type ForkedTrustedSignedBeaconBlock, blck: bellatrix.TrustedSignedBeaconBlock): T =
  T(kind: ConsensusFork.Bellatrix, bellatrixData: blck)
template init*(T: type ForkedTrustedSignedBeaconBlock, blck: capella.TrustedSignedBeaconBlock): T =
  T(kind: ConsensusFork.Capella, capellaData: blck)
template init*(T: type ForkedTrustedSignedBeaconBlock, blck: deneb.TrustedSignedBeaconBlock): T =
  T(kind: ConsensusFork.Deneb,   denebData: blck)
template init*(T: type ForkedTrustedSignedBeaconBlock, blck: electra.TrustedSignedBeaconBlock): T =
  T(kind: ConsensusFork.Electra, electraData: blck)
template init*(T: type ForkedTrustedSignedBeaconBlock, blck: fulu.TrustedSignedBeaconBlock): T =
  T(kind: ConsensusFork.Fulu, fuluData: blck)
template init*(T: type ForkedTrustedSignedBeaconBlock, blck: gloas.TrustedSignedBeaconBlock): T =
  T(kind: ConsensusFork.Gloas, gloasData: blck)
template init*(T: type ForkedTrustedSignedBeaconBlock, blck: pq.TrustedSignedBeaconBlock): T =
  T(kind: ConsensusFork.Pq, pqData: blck)
template init*(T: type ForkedTrustedSignedBeaconBlock, blck: heze.TrustedSignedBeaconBlock): T =
  T(kind: ConsensusFork.Heze, hezeData: blck)
template init*(T: type ForkedTrustedSignedBeaconBlock, blck: izar.TrustedSignedBeaconBlock): T =
  T(kind: ConsensusFork.Izar, izarData: blck)

template toString*(kind: ConsensusFork): string =
  $kind

template init*(T: typedesc[ConsensusFork], value: string): Opt[ConsensusFork] =
  case value
  of "izar":
    Opt.some ConsensusFork.Izar
  of "heze":
    Opt.some ConsensusFork.Heze
  of "pq":
    Opt.some ConsensusFork.Pq
  of "gloas":
    Opt.some ConsensusFork.Gloas
  of "fulu":
    Opt.some ConsensusFork.Fulu
  of "electra":
    Opt.some ConsensusFork.Electra
  of "deneb":
    Opt.some ConsensusFork.Deneb
  of "capella":
    Opt.some ConsensusFork.Capella
  of "bellatrix":
    Opt.some ConsensusFork.Bellatrix
  of "altair":
    Opt.some ConsensusFork.Altair
  of "phase0":
    Opt.some ConsensusFork.Phase0
  else:
    Opt.none(ConsensusFork)

static:
  for fork in ConsensusFork:
    doAssert ConsensusFork.init(fork.toString()).expect("init defined") == fork

template withState*(
    x: ForkedHashedBeaconState, body: untyped
): untyped {.staticCase(consensusFork, forkyState).} =
  body

template forky*(
    x:
      ForkedBeaconBlock |
      ForkedSignedBeaconBlock |
      ForkedHashedBeaconState,
    kind: static ConsensusFork): untyped =
  when kind == ConsensusFork.Izar:
    x.izarData
  elif kind == ConsensusFork.Heze:
    x.hezeData
  elif kind == ConsensusFork.Pq:
    x.pqData
  elif kind == ConsensusFork.Gloas:
    x.gloasData
  elif kind == ConsensusFork.Fulu:
    x.fuluData
  elif kind == ConsensusFork.Electra:
    x.electraData
  elif kind == ConsensusFork.Deneb:
    x.denebData
  elif kind == ConsensusFork.Capella:
    x.capellaData
  elif kind == ConsensusFork.Bellatrix:
    x.bellatrixData
  elif kind == ConsensusFork.Altair:
    x.altairData
  elif kind == ConsensusFork.Phase0:
    x.phase0Data
  else:
    {.error: "Unreachable: " & $kind.}

template withEpochInfo*(
    x: ForkedEpochInfo, body: untyped
): untyped {.staticCase(infoFork, info).} =
  body

template withEpochInfo*(
    state: phase0.BeaconState, x: var ForkedEpochInfo, body: untyped): untyped =
  if x.kind != EpochInfoFork.Phase0:
    # Rare, should never happen even, so efficiency a non-issue
    x = ForkedEpochInfo(kind: EpochInfoFork.Phase0)
  template info: untyped {.inject.} = x.phase0Data
  body

template withEpochInfo*(
    state: altair.BeaconState | bellatrix.BeaconState | capella.BeaconState |
           deneb.BeaconState | electra.BeaconState | fulu.BeaconState |
           gloas.BeaconState | pq.BeaconState | heze.BeaconState | izar.BeaconState,
    x: var ForkedEpochInfo, body: untyped): untyped =
  if x.kind != EpochInfoFork.Altair:
    # Rare, so efficiency not critical
    x = ForkedEpochInfo(kind: EpochInfoFork.Altair)
  template info: untyped {.inject.} = x.altairData
  body

func root*(state: ForkedHashedBeaconState): lent Eth2Digest =
  (block: withState(state): addr forkyState.root)[]

func genesis_time*(state: ForkedHashedBeaconState): uint64 =
  withState(state): forkyState.data.genesis_time

func genesis_validators_root*(state: ForkedHashedBeaconState): lent Eth2Digest =
  (block: withState(state): addr forkyState.data.genesis_validators_root)[]

func slot*(state: ForkedHashedBeaconState): Slot =
  withState(state): forkyState.data.slot

func fork*(state: ForkedHashedBeaconState): Fork =
  withState(state): forkyState.data.fork

func latest_block_header*(state: ForkedHashedBeaconState): lent BeaconBlockHeader =
  (block: withState(state): addr forkyState.data.latest_block_header)[]

func block_roots*(state: ForkedHashedBeaconState): lent HashArray[Limit SLOTS_PER_HISTORICAL_ROOT, Eth2Digest] =
  (block: withState(state): addr forkyState.data.block_roots)[]

func state_roots*(state: ForkedHashedBeaconState): lent HashArray[Limit SLOTS_PER_HISTORICAL_ROOT, Eth2Digest] =
  (block: withState(state): addr forkyState.data.state_roots)[]

func historical_roots*(state: ForkedHashedBeaconState): lent HashList[Eth2Digest, Limit HISTORICAL_ROOTS_LIMIT] =
  (block: withState(state): addr forkyState.data.historical_roots)[]

func validators*(state: ForkedHashedBeaconState): lent seq[Validator] =
  (block:
    withState(state):
      when consensusFork == ConsensusFork.Pq:
        raiseAssert "PQ validators are `pq.Validator`, use `withState`"
      else:
        addr forkyState.data.validators.asSeq)[]

func validatorsLen*(state: ForkedHashedBeaconState): uint64 =
  ## Number of validators, whatever the validator type of the fork
  withState(state): forkyState.data.validators.lenu64

func balances*(state: ForkedHashedBeaconState): lent seq[Gwei] =
  (block: withState(state): addr forkyState.data.balances.asSeq)[]

func previous_justified_checkpoint*(state: ForkedHashedBeaconState): lent Checkpoint =
  (block: withState(state): addr forkyState.data.previous_justified_checkpoint)[]

func current_justified_checkpoint*(state: ForkedHashedBeaconState): lent Checkpoint =
  (block: withState(state): addr forkyState.data.current_justified_checkpoint)[]

func finalized_checkpoint*(state: ForkedHashedBeaconState): lent Checkpoint =
  (block: withState(state): addr forkyState.data.finalized_checkpoint)[]

# https://github.com/ethereum/consensus-specs/blob/v1.6.0-alpha.2/specs/fulu/beacon-chain.md#new-get_blob_parameters
func get_blob_parameters*(cfg: RuntimeConfig, epoch: Epoch): BlobParameters =
  ## Return the blob parameters at a given epoch.
  for entry in cfg.BLOB_SCHEDULE:
    if epoch >= entry.EPOCH:
      return entry
  BlobParameters(
    EPOCH: cfg.ELECTRA_FORK_EPOCH,
    MAX_BLOBS_PER_BLOCK: cfg.MAX_BLOBS_PER_BLOCK_ELECTRA)

func consensusForkEpoch*(
    cfg: RuntimeConfig, consensusFork: ConsensusFork): Epoch =
  case consensusFork
  of ConsensusFork.Izar:
    cfg.IZAR_FORK_EPOCH
  of ConsensusFork.Heze:
    cfg.HEZE_FORK_EPOCH
  of ConsensusFork.Pq:
    cfg.PQ_FORK_EPOCH
  of ConsensusFork.Gloas:
    cfg.GLOAS_FORK_EPOCH
  of ConsensusFork.Fulu:
    cfg.FULU_FORK_EPOCH
  of ConsensusFork.Electra:
    cfg.ELECTRA_FORK_EPOCH
  of ConsensusFork.Deneb:
    cfg.DENEB_FORK_EPOCH
  of ConsensusFork.Capella:
    cfg.CAPELLA_FORK_EPOCH
  of ConsensusFork.Bellatrix:
    cfg.BELLATRIX_FORK_EPOCH
  of ConsensusFork.Altair:
    cfg.ALTAIR_FORK_EPOCH
  of ConsensusFork.Phase0:
    GENESIS_EPOCH

func consensusForkAtEpoch*(cfg: RuntimeConfig, epoch: Epoch): ConsensusFork =
  ## Return the current fork for the given epoch.
  static:
    doAssert high(ConsensusFork) == ConsensusFork.Pq
    doAssert ConsensusFork.Pq        > ConsensusFork.Izar
    doAssert ConsensusFork.Izar      > ConsensusFork.Heze
    doAssert ConsensusFork.Heze      > ConsensusFork.Gloas
    doAssert ConsensusFork.Gloas     > ConsensusFork.Fulu
    doAssert ConsensusFork.Fulu      > ConsensusFork.Electra
    doAssert ConsensusFork.Electra   > ConsensusFork.Deneb
    doAssert ConsensusFork.Deneb     > ConsensusFork.Capella
    doAssert ConsensusFork.Capella   > ConsensusFork.Bellatrix
    doAssert ConsensusFork.Bellatrix > ConsensusFork.Altair
    doAssert ConsensusFork.Altair    > ConsensusFork.Phase0
    doAssert GENESIS_EPOCH == 0

  if   epoch >= cfg.PQ_FORK_EPOCH:        ConsensusFork.Pq
  elif epoch >= cfg.IZAR_FORK_EPOCH:      ConsensusFork.Izar
  elif epoch >= cfg.HEZE_FORK_EPOCH:      ConsensusFork.Heze
  elif epoch >= cfg.GLOAS_FORK_EPOCH:     ConsensusFork.Gloas
  elif epoch >= cfg.FULU_FORK_EPOCH:      ConsensusFork.Fulu
  elif epoch >= cfg.ELECTRA_FORK_EPOCH:   ConsensusFork.Electra
  elif epoch >= cfg.DENEB_FORK_EPOCH:     ConsensusFork.Deneb
  elif epoch >= cfg.CAPELLA_FORK_EPOCH:   ConsensusFork.Capella
  elif epoch >= cfg.BELLATRIX_FORK_EPOCH: ConsensusFork.Bellatrix
  elif epoch >= cfg.ALTAIR_FORK_EPOCH:    ConsensusFork.Altair
  else:                                   ConsensusFork.Phase0

func consensusForkForDigest*(
    forkDigests: ForkDigests, forkDigest: ForkDigest): Opt[ConsensusFork] =
  # For Fulu and later forks, all information is in bpos
  if   forkDigest == forkDigests.electra:
    ok ConsensusFork.Electra
  elif forkDigest == forkDigests.deneb:
    ok ConsensusFork.Deneb
  elif forkDigest == forkDigests.capella:
    ok ConsensusFork.Capella
  elif forkDigest == forkDigests.bellatrix:
    ok ConsensusFork.Bellatrix
  elif forkDigest == forkDigests.altair:
    ok ConsensusFork.Altair
  elif forkDigest == forkDigests.phase0:
    ok ConsensusFork.Phase0
  else:
    for (_, consensusFork, bpoForkDigest) in forkDigests.bpos:
      if forkDigest == bpoForkDigest:
        return ok consensusFork
    err()

func atConsensusFork(
    forkDigests: ForkDigests, consensusFork: ConsensusFork): ForkDigest =
  case consensusFork
  of ConsensusFork.Electra:
    forkDigests.electra
  of ConsensusFork.Deneb:
    forkDigests.deneb
  of ConsensusFork.Capella:
    forkDigests.capella
  of ConsensusFork.Bellatrix:
    forkDigests.bellatrix
  of ConsensusFork.Altair:
    forkDigests.altair
  of ConsensusFork.Phase0:
    forkDigests.phase0
  else:
    # Fulu and later live in the bpos list, so scan in reverse order, to find
    # the chronologically earliest fork or bpo corresponding to the fork
    for i in countdown(forkDigests.bpos.len - 1, 0):
      let (_, bpoConsensusFork, bpoForkDigest) = forkDigests.bpos[i]
      if consensusFork == bpoConsensusFork:
        return bpoForkDigest

    raiseAssert "post-Electra forks should always be part of BPO list"

template atEpoch*(
    forkDigests: ForkDigests, epoch: Epoch, cfg: RuntimeConfig): ForkDigest =
  if epoch >= cfg.FULU_FORK_EPOCH:
    var res: Opt[ForkDigest]
    for (bpoEpoch, _, forkDigest) in forkDigests.bpos:
      if epoch >= bpoEpoch:
        res = Opt[ForkDigest].ok(forkDigest)
        break
    res.valueOr:
      # In BPO-compatible fork, without BPOs
      forkDigests.atConsensusFork(cfg.consensusForkAtEpoch(epoch))
  else:
    forkDigests.atConsensusFork(cfg.consensusForkAtEpoch(epoch))

iterator forkDigests*(
    consensusFork: ConsensusFork, forkDigests: ForkDigests): ForkDigest =
  # In Fulu and newer, all forkdigests live in bpos;
  # don't refer to legacy fields at all
  if consensusFork < ConsensusFork.Fulu:
    yield forkDigests.atConsensusFork(consensusFork)
  else:
    for (_, bpoAndConsensusFork, forkDigest) in forkDigests.bpos:
      if bpoAndConsensusFork == consensusFork:
        yield forkDigest

template asSigned*(
    x: ForkedTrustedSignedBeaconBlock): ForkedSignedBeaconBlock =
  isomorphicCast[ForkedSignedBeaconBlock](x)

template asTrusted*(
    x: ForkedSignedBeaconBlock): ForkedTrustedSignedBeaconBlock =
  isomorphicCast[ForkedTrustedSignedBeaconBlock](x)

func init*(
    T: type ForkedSignedExecutionPayloadEnvelope,
    envelope: gloas.SignedExecutionPayloadEnvelope): T =
  T(kind: ConsensusFork.Gloas, gloasData: envelope)

func init*(
    T: type ForkedSignedExecutionPayloadEnvelope,
    envelope: PqSignedExecutionPayloadEnvelope): T =
  T(kind: ConsensusFork.Pq, pqData: envelope)

func message*(
    envelope: ForkedSignedExecutionPayloadEnvelope): ForkedEnvelopeMessageView =
  template view(m: untyped): ForkedEnvelopeMessageView =
    ForkedEnvelopeMessageView(
      payload: ForkedEnvelopePayloadView(slot_number: m.payload.slot_number),
      builder_index: m.builder_index,
      beacon_block_root: m.beacon_block_root,
      parent_beacon_block_root: m.parent_beacon_block_root)
  case envelope.kind
  of ConsensusFork.Pq: view(envelope.pqData.message)
  else: view(envelope.gloasData.message)

func slot*(envelope: ForkedSignedExecutionPayloadEnvelope): Slot =
  case envelope.kind
  of ConsensusFork.Pq: envelope.pqData.message.payload.slot_number
  else: envelope.gloasData.message.payload.slot_number

template forky*(
    envelope: ForkedSignedExecutionPayloadEnvelope,
    consensusFork: static ConsensusFork): untyped =
  ## The envelope of ``consensusFork``, which must match ``envelope.kind``.
  when consensusFork == ConsensusFork.Pq:
    envelope.pqData
  else:
    envelope.gloasData

template withBlck*(
    x: ForkedBeaconBlock | ForkedSignedBeaconBlock |
       ForkedTrustedSignedBeaconBlock | ForkedSignedBlindedBeaconBlock,
    body: untyped
): untyped {.staticCase(consensusFork, forkyBlck).} =
  body

func hash_tree_root*(x: ForkedBeaconBlock): Eth2Digest =
  withBlck(x): hash_tree_root(forkyBlck)

func hash_tree_root*(x: Web3SignerForkedBeaconBlock): Eth2Digest =
  hash_tree_root(x.data)

func hash_tree_root*(_: Opt[auto]) {.error.}

func signature*(x: ForkedSignedBeaconBlock | ForkedSignedBlindedBeaconBlock): ValidatorSig =
  withBlck(x):
    when forkyBlck.signature is XMSSSignature:
      # [Modified in PQ] XMSS signatures; use `withBlck` to access them
      default(ValidatorSig)
    else:
      forkyBlck.signature

func signature*(x: ForkedTrustedSignedBeaconBlock): TrustedSig =
  withBlck(x):
    when forkyBlck.signature is XMSSSignature:
      default(TrustedSig)
    else:
      forkyBlck.signature

func root*(x: SomeForkedSignedBeaconBlock): lent Eth2Digest =
  (block: withBlck(x): addr forkyBlck.root)[]

func slot*(x: SomeForkedSignedBeaconBlock): Slot =
  withBlck(x): forkyBlck.message.slot

func proposer_index*(x: SomeForkedSignedBeaconBlock): uint64 =
  withBlck(x): forkyBlck.message.proposer_index

func parent_root*(x: SomeForkedSignedBeaconBlock): lent Eth2Digest =
  (block: withBlck(x): addr forkyBlck.message.parent_root)[]

func state_root*(x: SomeForkedSignedBeaconBlock): lent Eth2Digest =
  (block: withBlck(x): addr forkyBlck.message.state_root)[]

func shortLog*(x: ForkedBeaconBlock): auto =
  withBlck(x): shortLog(forkyBlck)

func shortLog*(x: SomeForkedSignedBeaconBlock): auto =
  withBlck(x): shortLog(forkyBlck)

chronicles.formatIt ForkedBeaconBlock: it.shortLog
chronicles.formatIt ForkedSignedBeaconBlock: it.shortLog
chronicles.formatIt ForkedTrustedSignedBeaconBlock: it.shortLog

template withForkyMaybeBlindedBlck*(
    b: ForkedMaybeBlindedBeaconBlock,
    body: untyped): untyped =
  case b.kind
  of ConsensusFork.Izar:
    const
      consensusFork {.inject, used.} = ConsensusFork.Izar
      isBlinded {.inject, used.} = false
    template forkyMaybeBlindedBlck: untyped {.inject, used.} = b.izarData
    body
  of ConsensusFork.Heze:
    const
      consensusFork {.inject, used.} = ConsensusFork.Heze
      isBlinded {.inject, used.} = false
    template forkyMaybeBlindedBlck: untyped {.inject, used.} = b.hezeData
    body
  of ConsensusFork.Pq:
    const
      consensusFork {.inject, used.} = ConsensusFork.Pq
      isBlinded {.inject, used.} = false
    template forkyMaybeBlindedBlck: untyped {.inject, used.} = b.pqData
    body
  of ConsensusFork.Gloas:
    const
      consensusFork {.inject, used.} = ConsensusFork.Gloas
      isBlinded {.inject, used.} = false
    template forkyMaybeBlindedBlck: untyped {.inject, used.} = b.gloasData
    body
  of ConsensusFork.Fulu:
    const consensusFork {.inject, used.} = ConsensusFork.Fulu
    template d: untyped = b.fuluData
    case d.isBlinded:
    of true:
      const isBlinded {.inject, used.} = true
      template forkyMaybeBlindedBlck: untyped {.inject, used.} = d.blindedData
      body
    of false:
      const isBlinded {.inject, used.} = false
      template forkyMaybeBlindedBlck: untyped {.inject, used.} = d.data
      body
  of ConsensusFork.Electra:
    const
      consensusFork {.inject, used.} = ConsensusFork.Electra
      isBlinded {.inject, used.} = false
    template forkyMaybeBlindedBlck: untyped {.inject, used.} = b.electraData
    body
  of ConsensusFork.Deneb:
    const
      consensusFork {.inject, used.} = ConsensusFork.Deneb
      isBlinded {.inject, used.} = false
    template forkyMaybeBlindedBlck: untyped {.inject, used.} = b.denebData
    body
  of ConsensusFork.Capella:
    const
      consensusFork {.inject, used.} = ConsensusFork.Capella
      isBlinded {.inject, used.} = false
    template forkyMaybeBlindedBlck: untyped {.inject, used.} = b.capellaData
    body
  of ConsensusFork.Bellatrix:
    const
      consensusFork {.inject, used.} = ConsensusFork.Bellatrix
      isBlinded {.inject, used.} = false
    template forkyMaybeBlindedBlck: untyped {.inject, used.} = b.bellatrixData
    body
  of ConsensusFork.Altair:
    const
      consensusFork {.inject, used.} = ConsensusFork.Altair
      isBlinded {.inject, used.} = false
    template forkyMaybeBlindedBlck: untyped {.inject, used.} = b.altairData
    body
  of ConsensusFork.Phase0:
    const
      consensusFork {.inject, used.} = ConsensusFork.Phase0
      isBlinded {.inject, used.} = false
    template forkyMaybeBlindedBlck: untyped {.inject, used.} = b.phase0Data
    body

template shortLog*(x: ForkedMaybeBlindedBeaconBlock): auto =
  withForkyMaybeBlindedBlck(x):
    when consensusFork >= ConsensusFork.Deneb:
      when isBlinded == true:
        shortLog(forkyMaybeBlindedBlck)
      else:
        shortLog(forkyMaybeBlindedBlck.`block`)
    else:
      shortLog(forkyMaybeBlindedBlck)

template withStateAndBlck*(
    s: ForkedHashedBeaconState,
    b: ForkedBeaconBlock | ForkedSignedBeaconBlock |
       ForkedTrustedSignedBeaconBlock,
    body: untyped
): untyped {.staticCase(consensusFork, forkyState, forkyBlck).} =
  body

template withAttestation*(
    a: ForkedAttestation, body: untyped
): untyped {.staticCase(consensusFork, forkyAttestation).} =
  body

func toBeaconBlockHeader*(
    blck: SomeForkyBeaconBlock | ForkyBlindedBeaconBlock,
    body_root = Opt.none(Eth2Digest)): BeaconBlockHeader =
  ## Reduce a given `BeaconBlock` to its `BeaconBlockHeader`.
  BeaconBlockHeader(
    slot: blck.slot,
    proposer_index: blck.proposer_index,
    parent_root: blck.parent_root,
    state_root: blck.state_root,
    body_root: body_root.valueOr(blck.body.hash_tree_root()))

template toBeaconBlockHeader*(
    blck: SomeForkyBeaconBlock | ForkyBlindedBeaconBlock,
    body_root: Eth2Digest): BeaconBlockHeader =
  blck.toBeaconBlockHeader(Opt.some(body_root))

template toBeaconBlockHeader*(
    blck: SomeForkySignedBeaconBlock): BeaconBlockHeader =
  ## Reduce a given `SignedBeaconBlock` to its `BeaconBlockHeader`.
  blck.message.toBeaconBlockHeader()

func toSignedBeaconBlockHeader*(
    signedBlock: SomeForkySignedBeaconBlock |
                 deneb_mev.SignedBlindedBeaconBlock): SignedBeaconBlockHeader =
  ## Reduce a given `SignedBeaconBlock` to its `SignedBeaconBlockHeader`.
  SignedBeaconBlockHeader(
    message: signedBlock.message.toBeaconBlockHeader(),
    signature: signedBlock.signature)

func toSignedBeaconBlockHeader*(
    signedBlock: pq.SomeSignedBeaconBlock): pq.SignedBeaconBlockHeader =
  pq.SignedBeaconBlockHeader(
    message: signedBlock.message.toBeaconBlockHeader(),
    signature: signedBlock.signature)

func genesisFork*(cfg: RuntimeConfig): Fork =
  Fork(
    previous_version: cfg.GENESIS_FORK_VERSION,
    current_version: cfg.GENESIS_FORK_VERSION,
    epoch: GENESIS_EPOCH)

func altairFork*(cfg: RuntimeConfig): Fork =
  Fork(
    previous_version: cfg.GENESIS_FORK_VERSION,
    current_version: cfg.ALTAIR_FORK_VERSION,
    epoch: cfg.ALTAIR_FORK_EPOCH)

func bellatrixFork*(cfg: RuntimeConfig): Fork =
  Fork(
    previous_version: cfg.ALTAIR_FORK_VERSION,
    current_version: cfg.BELLATRIX_FORK_VERSION,
    epoch: cfg.BELLATRIX_FORK_EPOCH)

func capellaFork*(cfg: RuntimeConfig): Fork =
  Fork(
    previous_version: cfg.BELLATRIX_FORK_VERSION,
    current_version: cfg.CAPELLA_FORK_VERSION,
    epoch: cfg.CAPELLA_FORK_EPOCH)

func denebFork*(cfg: RuntimeConfig): Fork =
  Fork(
    previous_version: cfg.CAPELLA_FORK_VERSION,
    current_version: cfg.DENEB_FORK_VERSION,
    epoch: cfg.DENEB_FORK_EPOCH)

func electraFork*(cfg: RuntimeConfig): Fork =
  Fork(
    previous_version: cfg.DENEB_FORK_VERSION,
    current_version: cfg.ELECTRA_FORK_VERSION,
    epoch: cfg.ELECTRA_FORK_EPOCH)

func fuluFork*(cfg: RuntimeConfig): Fork =
  Fork(
    previous_version: cfg.ELECTRA_FORK_VERSION,
    current_version: cfg.FULU_FORK_VERSION,
    epoch: cfg.FULU_FORK_EPOCH)

func gloasFork*(cfg: RuntimeConfig): Fork =
  Fork(
    previous_version: cfg.FULU_FORK_VERSION,
    current_version: cfg.GLOAS_FORK_VERSION,
    epoch: cfg.GLOAS_FORK_EPOCH)

# https://github.com/ethereum/consensus-specs/blob/9954c20cef5b2e7978788f819f6b6e1db1d53a33/specs/_features/pq/fork.md#upgrading-the-state
func pqFork*(cfg: RuntimeConfig): Fork =
  ## The PQ upgrade follows the Izar upgrade, at the same epoch
  Fork(
    previous_version: cfg.IZAR_FORK_VERSION,
    current_version: cfg.PQ_FORK_VERSION,
    epoch: cfg.PQ_FORK_EPOCH)

func hezeFork*(cfg: RuntimeConfig): Fork =
  Fork(
    previous_version: cfg.GLOAS_FORK_VERSION,
    current_version: cfg.HEZE_FORK_VERSION,
    epoch: cfg.HEZE_FORK_EPOCH)

func izarFork*(cfg: RuntimeConfig): Fork =
  Fork(
    previous_version: cfg.HEZE_FORK_VERSION,
    current_version: cfg.IZAR_FORK_VERSION,
    epoch: cfg.IZAR_FORK_EPOCH)

func forkAtEpoch*(cfg: RuntimeConfig, epoch: Epoch): Fork =
  case cfg.consensusForkAtEpoch(epoch)
  of ConsensusFork.Izar:      cfg.izarFork
  of ConsensusFork.Heze:      cfg.hezeFork
  of ConsensusFork.Pq:        cfg.pqFork
  of ConsensusFork.Gloas:     cfg.gloasFork
  of ConsensusFork.Fulu:      cfg.fuluFork
  of ConsensusFork.Electra:   cfg.electraFork
  of ConsensusFork.Deneb:     cfg.denebFork
  of ConsensusFork.Capella:   cfg.capellaFork
  of ConsensusFork.Bellatrix: cfg.bellatrixFork
  of ConsensusFork.Altair:    cfg.altairFork
  of ConsensusFork.Phase0:    cfg.genesisFork

func forkVersionAtEpoch*(cfg: RuntimeConfig, epoch: Epoch): Version =
  case cfg.consensusForkAtEpoch(epoch)
  of ConsensusFork.Izar:      cfg.IZAR_FORK_VERSION
  of ConsensusFork.Heze:      cfg.HEZE_FORK_VERSION
  of ConsensusFork.Pq:        cfg.PQ_FORK_VERSION
  of ConsensusFork.Gloas:     cfg.GLOAS_FORK_VERSION
  of ConsensusFork.Fulu:      cfg.FULU_FORK_VERSION
  of ConsensusFork.Electra:   cfg.ELECTRA_FORK_VERSION
  of ConsensusFork.Deneb:     cfg.DENEB_FORK_VERSION
  of ConsensusFork.Capella:   cfg.CAPELLA_FORK_VERSION
  of ConsensusFork.Bellatrix: cfg.BELLATRIX_FORK_VERSION
  of ConsensusFork.Altair:    cfg.ALTAIR_FORK_VERSION
  of ConsensusFork.Phase0:    cfg.GENESIS_FORK_VERSION

func nextForkEpochAtEpoch*(cfg: RuntimeConfig, epoch: Epoch): Epoch =
  ## Used to construct the eth2 field of ENRs
  case cfg.consensusForkAtEpoch(epoch)
  of ConsensusFork.Electra:   cfg.FULU_FORK_EPOCH
  of ConsensusFork.Deneb:     cfg.ELECTRA_FORK_EPOCH
  of ConsensusFork.Capella:   cfg.DENEB_FORK_EPOCH
  of ConsensusFork.Bellatrix: cfg.CAPELLA_FORK_EPOCH
  of ConsensusFork.Altair:    cfg.BELLATRIX_FORK_EPOCH
  of ConsensusFork.Phase0:    cfg.ALTAIR_FORK_EPOCH
  else:
    # New post-Fulu forks are picked up automatically via the enum.
    var res = FAR_FUTURE_EPOCH
    for fork in ConsensusFork.Fulu .. high(ConsensusFork):
      # Not the first later fork: PQ follows Heze where Izar is unscheduled
      let forkEpoch = cfg.consensusForkEpoch(fork)
      if forkEpoch > epoch and forkEpoch < res:
        res = forkEpoch
    for entry in cfg.BLOB_SCHEDULE:
      if entry.EPOCH > epoch and entry.EPOCH < res:
        res = entry.EPOCH
    res

func nextForkDigestAtEpoch*(
    cfg: RuntimeConfig, forkDigests: ForkDigests, epoch: Epoch): ForkDigest =
  ## Compute the next fork digest for ENR `nfd` field.
  # https://github.com/ethereum/consensus-specs/blob/v1.7.0-alpha.5/specs/fulu/p2p-interface.md#next-fork-digest
  let nextForkEpoch = cfg.nextForkEpochAtEpoch(epoch)
  # If no next fork is scheduled, `nfd` should be zeros by default.
  if nextForkEpoch == FAR_FUTURE_EPOCH:
    default(ForkDigest)
  else:
    forkDigests.atEpoch(nextForkEpoch, cfg)

func lcDataForkAtConsensusFork*(
    consensusFork: ConsensusFork): LightClientDataFork =
  static: doAssert LightClientDataFork.high == LightClientDataFork.Gloas
  if consensusFork == ConsensusFork.Pq:
    # [Modified in PQ] Sync committees and the light client protocol are removed
    LightClientDataFork.None
  elif consensusFork >= ConsensusFork.Gloas:
    LightClientDataFork.Gloas
  elif consensusFork >= ConsensusFork.Electra:
    LightClientDataFork.Electra
  elif consensusFork >= ConsensusFork.Deneb:
    LightClientDataFork.Deneb
  elif consensusFork >= ConsensusFork.Capella:
    LightClientDataFork.Capella
  elif consensusFork >= ConsensusFork.Altair:
    LightClientDataFork.Altair
  else:
    LightClientDataFork.None

static:
  for consensusFork in ConsensusFork:
    withConsensusFork(consensusFork):
      const lcDataFork = lcDataForkAtConsensusFork(consensusFork)
      when lcDataFork > LightClientDataFork.None:
        template check(gindex, T: untyped, path: varargs[untyped]): untyped =
          doAssert gindex == consensusFork.T.get_generalized_index(path)

        check lcDataFork.sync_aggregate_gindex,
          BeaconBlockBody, "sync_aggregate"
        check lcDataFork.finalized_root_gindex,
          BeaconState, "finalized_checkpoint", "root"
        check lcDataFork.current_sync_committee_gindex,
          BeaconState, "current_sync_committee"
        check lcDataFork.next_sync_committee_gindex,
          BeaconState, "next_sync_committee"

        when lcDataFork >= LightClientDataFork.Capella:
          when consensusFork >= ConsensusFork.Gloas:
            check EXECUTION_BLOCK_HASH_GINDEX_GLOAS, BeaconBlockBody,
              "signed_execution_payload_bid", "message", "parent_block_hash"
          else:
            check EXECUTION_PAYLOAD_GINDEX,
              BeaconBlockBody, "execution_payload"
            const latest_block_hash_gindex =
              when consensusFork >= ConsensusFork.Deneb:
                EXECUTION_BLOCK_HASH_GINDEX_DENEB
              else:
                EXECUTION_BLOCK_HASH_GINDEX
            check latest_block_hash_gindex,
              BeaconBlockBody, "execution_payload", "block_hash"
        else:
          discard  # Light client data does not track execution data

func getForkSchedule*(cfg: RuntimeConfig): array[10, Fork] =
  ## This procedure returns list of known and/or scheduled forks.
  ##
  ## This procedure is used by HTTP REST framework and validator client.
  ##
  ## NOTE: Update this procedure when new fork will be scheduled.
  debugIzarComment "add izarFork to getForkSchedule"
  static: doAssert high(ConsensusFork) == ConsensusFork.Pq
  [cfg.genesisFork(), cfg.altairFork(), cfg.bellatrixFork(), cfg.capellaFork(),
   cfg.denebFork(), cfg.electraFork(), cfg.fuluFork(), cfg.gloasFork(),
   cfg.hezeFork(), cfg.pqFork()]

type
  # The first few fields of a state, shared across all forks
  BeaconStateHeader* = object
    genesis_time*: uint64
    genesis_validators_root*: Eth2Digest
    slot*: Slot

func readSszForkedHashedBeaconState*(
    consensusFork: ConsensusFork, data: openArray[byte]):
    ForkedHashedBeaconState {.raises: [SszError].} =
  # TODO https://github.com/nim-lang/Nim/issues/19357
  result = ForkedHashedBeaconState(kind: consensusFork)

  withState(result):
    readSszBytes(data, forkyState.data)
    forkyState.root = hash_tree_root(forkyState.data)

template readSszForkedHashedBeaconState*(
    cfg: RuntimeConfig, slot: Slot, data: openArray[byte]):
    ForkedHashedBeaconState =
  cfg.consensusForkAtEpoch(slot.epoch()).readSszForkedHashedBeaconState(data)

func readSszForkedHashedBeaconState*(cfg: RuntimeConfig, data: openArray[byte]):
    ForkedHashedBeaconState {.raises: [SerializationError].} =
  ## Read a state picking the right fork by first reading the slot from the byte
  ## source
  const numHeaderBytes = fixedPortionSize(BeaconStateHeader)
  if data.len() < numHeaderBytes:
    raise (ref MalformedSszError)(msg: "Incomplete BeaconState header")
  let header = SSZ.decode(
    data.toOpenArray(0, numHeaderBytes - 1), BeaconStateHeader)

  # TODO https://github.com/nim-lang/Nim/issues/19357
  result = readSszForkedHashedBeaconState(cfg, header.slot, data)

func readSszForkedSignedBeaconBlock*(
    cfg: RuntimeConfig, data: openArray[byte]):
    ForkedSignedBeaconBlock {.raises: [SerializationError].} =
  ## Helper to read a header from bytes when it's not certain what kind of block
  ## it is
  # `SignedBeaconBlock` starts with the offset of `message`, whose first field
  # is the slot. The offset depends on the signature size (BLS or XMSS).
  if data.len() < 4:
    raise (ref MalformedSszError)(msg: "Incomplete SignedBeaconBlock header")
  let messageOffset = int(uint32.fromBytesLE(data.toOpenArray(0, 3)))
  if messageOffset < 4 or data.len() < messageOffset + 8:
    raise (ref MalformedSszError)(msg: "Incomplete SignedBeaconBlock header")
  let slot = Slot(uint64.fromBytesLE(
    data.toOpenArray(messageOffset, messageOffset + 7)))

  # TODO https://github.com/nim-lang/Nim/issues/19357
  result = ForkedSignedBeaconBlock(
    kind: cfg.consensusForkAtEpoch(slot.epoch()))

  withBlck(result):
    readSszBytes(data, forkyBlck)

# https://github.com/ethereum/consensus-specs/blob/v1.4.0/specs/phase0/beacon-chain.md#compute_fork_data_root
func compute_fork_data_root*(current_version: Version,
    genesis_validators_root: Eth2Digest): Eth2Digest =
  ## Return the 32-byte fork data root for the ``current_version`` and
  ## ``genesis_validators_root``.
  ## This is used primarily in signature domains to avoid collisions across
  ## forks/chains.
  hash_tree_root(ForkData(
    current_version: current_version,
    genesis_validators_root: genesis_validators_root
  ))

# https://github.com/ethereum/consensus-specs/blob/v1.5.0-beta.4/specs/phase0/beacon-chain.md#compute_fork_digest
func compute_fork_digest*(current_version: Version,
                          genesis_validators_root: Eth2Digest): ForkDigest =
  ## Return the 4-byte fork digest for the ``current_version`` and
  ## ``genesis_validators_root``.
  ## This is a digest primarily used for domain separation on the p2p layer.
  ## 4-bytes suffices for practical separation of forks/chains.
  array[4, byte](result)[0..3] =
    compute_fork_data_root(
      current_version, genesis_validators_root).data.toOpenArray(0, 3)

# https://github.com/ethereum/consensus-specs/blob/v1.6.0-alpha.2/specs/fulu/beacon-chain.md#modified-compute_fork_digest
func compute_fork_digest_fulu*(
    cfg: RuntimeConfig, genesis_validators_root: Eth2Digest, epoch: Epoch):
    ForkDigest =
  ## Return the 4-byte fork digest for the ``version`` and
  ## ``genesis_validators_root`` XOR'd with the hash of the blob parameters for
  ## ``epoch``.
  ##
  ## This is a digest primarily used for domain separation on the p2p layer.
  ## 4-bytes suffices for practical separation of forks/chains.
  let
    fork_version = forkVersionAtEpoch(cfg, epoch)
    base_digest = compute_fork_data_root(fork_version, genesis_validators_root)
    blob_parameters = get_blob_parameters(cfg, epoch)

  var bpo_buf: array[16, byte]
  bpo_buf[0 .. 7] = toBytesLE(distinctBase(blob_parameters.EPOCH))
  bpo_buf[8 .. 15] = toBytesLE(blob_parameters.MAX_BLOBS_PER_BLOCK)
  let bpo_digest = eth2digest(bpo_buf)
  var res: array[4, byte]
  staticFor i, 0 ..< len(res):
    res[i] = base_digest.data[i] xor bpo_digest.data[i]
  ForkDigest(res)

func init*(T: type ForkDigests,
           cfg: RuntimeConfig,
           genesis_validators_root: Eth2Digest): T =
  T(
    phase0:
      compute_fork_digest(cfg.GENESIS_FORK_VERSION, genesis_validators_root),
    altair:
      compute_fork_digest(cfg.ALTAIR_FORK_VERSION, genesis_validators_root),
    bellatrix:
      compute_fork_digest(cfg.BELLATRIX_FORK_VERSION, genesis_validators_root),
    capella:
      compute_fork_digest(cfg.CAPELLA_FORK_VERSION, genesis_validators_root),
    deneb:
      compute_fork_digest(cfg.DENEB_FORK_VERSION, genesis_validators_root),
    electra:
      compute_fork_digest(cfg.ELECTRA_FORK_VERSION, genesis_validators_root),
    bpos:
      block:
        var bpos =
          @[(cfg.FULU_FORK_EPOCH, ConsensusFork.Fulu, compute_fork_digest_fulu(
            cfg, genesis_validators_root, cfg.FULU_FORK_EPOCH)),
           (cfg.GLOAS_FORK_EPOCH, ConsensusFork.Gloas, compute_fork_digest_fulu(
            cfg, genesis_validators_root, cfg.GLOAS_FORK_EPOCH)),
           (cfg.HEZE_FORK_EPOCH, ConsensusFork.Heze, compute_fork_digest_fulu(
            cfg, genesis_validators_root, cfg.HEZE_FORK_EPOCH)),
           (cfg.IZAR_FORK_EPOCH, ConsensusFork.Izar, compute_fork_digest_fulu(
            cfg, genesis_validators_root, cfg.IZAR_FORK_EPOCH)),
           (cfg.PQ_FORK_EPOCH, ConsensusFork.Pq, compute_fork_digest_fulu(
            cfg, genesis_validators_root, cfg.PQ_FORK_EPOCH))]
            .filterIt(it[0] != FAR_FUTURE_EPOCH and
                      consensusForkAtEpoch(cfg, it[0]) == it[1]) &
          mapIt(cfg.BLOB_SCHEDULE, (
            it.EPOCH,
            consensusForkAtEpoch(cfg, it.EPOCH),
            compute_fork_digest_fulu(cfg, genesis_validators_root, it.EPOCH)))

        # BPOs need to be reverse-epoch sorted
        bpos.sort(cmp = proc(x, y: auto): int = system.cmp(y[0], x[0]))
        # A fork-list entry at the same epoch as a BLOB_SCHEDULE entry
        # produces an identical tuple.
        bpos.deduplicate
  )

func toBlockId*(header: BeaconBlockHeader): BlockId =
  BlockId(root: header.hash_tree_root(), slot: header.slot)

func toBlockId*(blck: SomeForkySignedBeaconBlock): BlockId =
  BlockId(root: blck.root, slot: blck.message.slot)

func toBlockId*(blck: ForkedSignedBeaconBlock |
                      ForkedTrustedSignedBeaconBlock): BlockId =
  withBlck(blck): BlockId(root: forkyBlck.root, slot: forkyBlck.message.slot)

func historical_summaries*(state: ForkedHashedBeaconState):
    HashList[HistoricalSummary, Limit HISTORICAL_ROOTS_LIMIT] =
  withState(state):
    when consensusFork >= ConsensusFork.Capella:
      forkyState.data.historical_summaries
    else:
      HashList[HistoricalSummary, Limit HISTORICAL_ROOTS_LIMIT]()

template init*(T: type ForkedMaybeBlindedBeaconBlock,
               blck: phase0.BeaconBlock): T =
  ForkedMaybeBlindedBeaconBlock(
    kind: ConsensusFork.Phase0,
    phase0Data: blck)

template init*(T: type ForkedMaybeBlindedBeaconBlock,
               blck: altair.BeaconBlock): T =
  ForkedMaybeBlindedBeaconBlock(
    kind: ConsensusFork.Altair,
    altairData: blck)

template init*(T: type ForkedMaybeBlindedBeaconBlock,
               blck: bellatrix.BeaconBlock,
               evalue: Opt[UInt256], cvalue: Opt[UInt256]): T =
  ForkedMaybeBlindedBeaconBlock(
    kind: ConsensusFork.Bellatrix,
    bellatrixData: blck,
    consensusValue: cvalue,
    executionValue: evalue)

template init*(T: type ForkedMaybeBlindedBeaconBlock,
               blck: capella.BeaconBlock,
               evalue: Opt[UInt256], cvalue: Opt[UInt256]): T =
  ForkedMaybeBlindedBeaconBlock(
    kind: ConsensusFork.Capella,
    capellaData: blck,
    consensusValue: cvalue,
    executionValue: evalue)

template init*(T: type ForkedMaybeBlindedBeaconBlock,
               blck: deneb.BlockContents,
               evalue: Opt[UInt256], cvalue: Opt[UInt256]): T =
  ForkedMaybeBlindedBeaconBlock(
    kind: ConsensusFork.Deneb,
    denebData: blck,
    consensusValue: cvalue,
    executionValue: evalue)

template init*(T: type ForkedMaybeBlindedBeaconBlock,
               blck: electra.BlockContents,
               evalue: Opt[UInt256], cvalue: Opt[UInt256]): T =
  ForkedMaybeBlindedBeaconBlock(
    kind: ConsensusFork.Electra,
    electraData: blck,
    consensusValue: cvalue,
    executionValue: evalue)


template init*(T: type ForkedMaybeBlindedBeaconBlock,
               blck: fulu.BlockContents,
               evalue: Opt[UInt256], cvalue: Opt[UInt256]): T =
  ForkedMaybeBlindedBeaconBlock(
    kind: ConsensusFork.Fulu,
    fuluData: fulu_mev.MaybeBlindedBeaconBlock(
      isBlinded: false,
      data: blck),
    consensusValue: cvalue,
    executionValue: evalue)

template init*(T: type ForkedMaybeBlindedBeaconBlock,
               blck: gloas.BlockContents): T =
  ForkedMaybeBlindedBeaconBlock(
    kind: ConsensusFork.Gloas,
    gloasData: blck)

template init*(T: type ForkedMaybeBlindedBeaconBlock,
               blck: pq.BlockContents): T =
  ForkedMaybeBlindedBeaconBlock(
    kind: ConsensusFork.Pq,
    pqData: blck)

template init*(T: type ForkedMaybeBlindedBeaconBlock,
               blck: heze.BlockContents): T =
  ForkedMaybeBlindedBeaconBlock(
    kind: ConsensusFork.Heze,
    hezeData: blck)

template init*(T: type ForkedMaybeBlindedBeaconBlock,
               blck: izar.BlockContents): T =
  ForkedMaybeBlindedBeaconBlock(
    kind: ConsensusFork.Izar,
    izarData: blck)

template init*(T: type ForkedMaybeBlindedBeaconBlock,
               blck: fulu_mev.BlindedBeaconBlock,
               evalue: Opt[UInt256], cvalue: Opt[UInt256]): T =
  ForkedMaybeBlindedBeaconBlock(
    kind: ConsensusFork.Fulu,
    fuluData: fulu_mev.MaybeBlindedBeaconBlock(
      isBlinded: true,
      blindedData: blck),
    consensusValue: cvalue,
    executionValue: evalue)

template init*(
    T: type ForkedAttestation,
    attestation: electra.Attestation,
    fork: ConsensusFork): T =
  case fork
  of ConsensusFork.Phase0 .. ConsensusFork.Deneb:
    raiseAssert $fork & " fork should not be used for this type of attestation"
  of ConsensusFork.Electra:
    ForkedAttestation(kind: ConsensusFork.Electra, electraData: attestation)
  of ConsensusFork.Fulu:
    ForkedAttestation(kind: ConsensusFork.Fulu, fuluData: attestation)
  of ConsensusFork.Gloas .. ConsensusFork.high:
    raiseAssert $fork & " fork should not be used for this type of attestation"

template init*(
    T: type ForkedAttestation,
    attestation: gloas.Attestation,
    fork: ConsensusFork): T =
  case fork
  of ConsensusFork.Phase0 .. ConsensusFork.Fulu:
    raiseAssert $fork & " fork should not be used for this type of attestation"
  of ConsensusFork.Gloas:
    ForkedAttestation(kind: ConsensusFork.Gloas, gloasData: attestation)
  of ConsensusFork.Pq:
    raiseAssert $fork & " fork should not be used for this type of attestation"
  of ConsensusFork.Heze:
    ForkedAttestation(kind: ConsensusFork.Heze, hezeData: attestation)
  of ConsensusFork.Izar:
    ForkedAttestation(kind: ConsensusFork.Izar, izarData: attestation)

template init*(
    T: type ForkedAttestation,
    attestation: pq.Attestation,
    fork: ConsensusFork): T =
  doAssert fork == ConsensusFork.Pq
  ForkedAttestation(kind: ConsensusFork.Pq, pqData: attestation)

func kzg_commitments*(eps: ForkyExecutionPayloadForSigning): auto =
  when typeof(eps).kind >= ConsensusFork.Gloas:
    eps.blobsBundle.commitments.asSeq
  elif typeof(eps).kind >= ConsensusFork.Deneb:
    eps.blobsBundle.commitments
  else:
    default(deneb.KzgCommitments)

# These need access to eth_merkleization indirectly
func toSignedBlindedBeaconBlock*(
    blck: bellatrix.SignedBeaconBlock
): bellatrix_mev.SignedBlindedBeaconBlock =
  SignedBlindedBeaconBlock(
    message: bellatrix_mev.BlindedBeaconBlock(
      slot: blck.message.slot,
      proposer_index: blck.message.proposer_index,
      parent_root: blck.message.parent_root,
      state_root: blck.message.state_root,
      body: bellatrix_mev.BlindedBeaconBlockBody(
        randao_reveal: blck.message.body.randao_reveal,
        eth1_data: blck.message.body.eth1_data,
        graffiti: blck.message.body.graffiti,
        proposer_slashings: blck.message.body.proposer_slashings,
        attester_slashings: blck.message.body.attester_slashings,
        attestations: blck.message.body.attestations,
        deposits: blck.message.body.deposits,
        voluntary_exits: blck.message.body.voluntary_exits,
        sync_aggregate: blck.message.body.sync_aggregate,
        execution_payload_header:
          blck.message.body.execution_payload.toExecutionPayloadHeader(),
      ),
    ),
    signature: blck.signature,
  )

func toSignedBlindedBeaconBlock*(
    blck: capella.SignedBeaconBlock
): capella_mev.SignedBlindedBeaconBlock =
  capella_mev.SignedBlindedBeaconBlock(
    message: capella_mev.BlindedBeaconBlock(
      slot: blck.message.slot,
      proposer_index: blck.message.proposer_index,
      parent_root: blck.message.parent_root,
      state_root: blck.message.state_root,
      body: capella_mev.BlindedBeaconBlockBody(
        randao_reveal: blck.message.body.randao_reveal,
        eth1_data: blck.message.body.eth1_data,
        graffiti: blck.message.body.graffiti,
        proposer_slashings: blck.message.body.proposer_slashings,
        attester_slashings: blck.message.body.attester_slashings,
        attestations: blck.message.body.attestations,
        deposits: blck.message.body.deposits,
        voluntary_exits: blck.message.body.voluntary_exits,
        sync_aggregate: blck.message.body.sync_aggregate,
        execution_payload_header:
          blck.message.body.execution_payload.toExecutionPayloadHeader(),
        bls_to_execution_changes: blck.message.body.bls_to_execution_changes,
      ),
    ),
    signature: blck.signature,
  )

func toSignedBlindedBeaconBlock*(
    blck: deneb.SignedBeaconBlock
): deneb_mev.SignedBlindedBeaconBlock =
  deneb_mev.SignedBlindedBeaconBlock(
    message: deneb_mev.BlindedBeaconBlock(
      slot: blck.message.slot,
      proposer_index: blck.message.proposer_index,
      parent_root: blck.message.parent_root,
      state_root: blck.message.state_root,
      body: deneb_mev.BlindedBeaconBlockBody(
        randao_reveal: blck.message.body.randao_reveal,
        eth1_data: blck.message.body.eth1_data,
        graffiti: blck.message.body.graffiti,
        proposer_slashings: blck.message.body.proposer_slashings,
        attester_slashings: blck.message.body.attester_slashings,
        attestations: blck.message.body.attestations,
        deposits: blck.message.body.deposits,
        voluntary_exits: blck.message.body.voluntary_exits,
        sync_aggregate: blck.message.body.sync_aggregate,
        execution_payload_header:
          blck.message.body.execution_payload.toExecutionPayloadHeader(),
        bls_to_execution_changes: blck.message.body.bls_to_execution_changes,
        blob_kzg_commitments: blck.message.body.blob_kzg_commitments,
      ),
    ),
    signature: blck.signature,
  )

func toSignedBlindedBeaconBlock*(
    blck: electra.SignedBeaconBlock
): electra_mev.SignedBlindedBeaconBlock =
  electra_mev.SignedBlindedBeaconBlock(
    message: electra_mev.BlindedBeaconBlock(
      slot: blck.message.slot,
      proposer_index: blck.message.proposer_index,
      parent_root: blck.message.parent_root,
      state_root: blck.message.state_root,
      body: electra_mev.BlindedBeaconBlockBody(
        randao_reveal: blck.message.body.randao_reveal,
        eth1_data: blck.message.body.eth1_data,
        graffiti: blck.message.body.graffiti,
        proposer_slashings: blck.message.body.proposer_slashings,
        attester_slashings: blck.message.body.attester_slashings,
        attestations: blck.message.body.attestations,
        deposits: blck.message.body.deposits,
        voluntary_exits: blck.message.body.voluntary_exits,
        sync_aggregate: blck.message.body.sync_aggregate,
        execution_payload_header:
          blck.message.body.execution_payload.toExecutionPayloadHeader(),
        bls_to_execution_changes: blck.message.body.bls_to_execution_changes,
        blob_kzg_commitments: blck.message.body.blob_kzg_commitments,
        execution_requests: blck.message.body.execution_requests,
      ),
    ),
    signature: blck.signature,
  )

func toSignedBlindedBeaconBlock*(
    blck: fulu.SignedBeaconBlock
): fulu_mev.SignedBlindedBeaconBlock =
  fulu_mev.SignedBlindedBeaconBlock(
    message: fulu_mev.BlindedBeaconBlock(
      slot: blck.message.slot,
      proposer_index: blck.message.proposer_index,
      parent_root: blck.message.parent_root,
      state_root: blck.message.state_root,
      body: fulu_mev.BlindedBeaconBlockBody(
        randao_reveal: blck.message.body.randao_reveal,
        eth1_data: blck.message.body.eth1_data,
        graffiti: blck.message.body.graffiti,
        proposer_slashings: blck.message.body.proposer_slashings,
        attester_slashings: blck.message.body.attester_slashings,
        attestations: blck.message.body.attestations,
        deposits: blck.message.body.deposits,
        voluntary_exits: blck.message.body.voluntary_exits,
        sync_aggregate: blck.message.body.sync_aggregate,
        execution_payload_header:
          blck.message.body.execution_payload.toExecutionPayloadHeader(),
        bls_to_execution_changes: blck.message.body.bls_to_execution_changes,
        blob_kzg_commitments: blck.message.body.blob_kzg_commitments,
        execution_requests: blck.message.body.execution_requests,
      ),
    ),
    signature: blck.signature,
  )
