# beacon_chain
# Copyright (c) 2020-2027 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [].}

import
  stew/io2,
  ../tests/[testblockutil, teststateutil], ../tests/consensus_spec/os_ops,
  ../beacon_chain/spec/[beaconstate, forks]

from std/stats import RunningStat, mean, push, standardDeviationS
from std/strformat import `&`
from std/times import cpuTime
from stew/assign2 import assign
from ../beacon_chain/filepath import secureCreatePath

template withTimer*(stats: var RunningStat, body: untyped) =
  # TODO unify timing somehow
  let start = cpuTime()

  block:
    body

  let stop = cpuTime()
  stats.push stop - start

template withTimerRet*(stats: var RunningStat, body: untyped): untyped =
  let start = cpuTime()
  let tmp = block:
    body
  let stop = cpuTime()
  stats.push stop - start

  tmp

func verifyConsensus*(state: ForkedHashedBeaconState, attesterRatio: float) =
  if attesterRatio < 0.63:
    doAssert state.current_justified_checkpoint.epoch == 0
    doAssert state.finalized_checkpoint.epoch == 0

  # Quorum is 2/3 of validators, and at low numbers, quantization effects
  # can dominate, so allow for play above/below attesterRatio of 2/3.
  if attesterRatio < 0.72:
    return

  let current_epoch = get_current_epoch(state)
  if current_epoch >= 3:
    doAssert state.current_justified_checkpoint.epoch + 1 >= current_epoch
  if current_epoch >= 4:
    doAssert state.finalized_checkpoint.epoch + 2 >= current_epoch

func getSimulationConfig*(): RuntimeConfig {.compileTime.} =
  var cfg = defaultRuntimeConfig
  cfg.ALTAIR_FORK_EPOCH = 0.Epoch
  cfg.BELLATRIX_FORK_EPOCH = 0.Epoch
  cfg.CAPELLA_FORK_EPOCH = 0.Epoch
  cfg.DENEB_FORK_EPOCH = 0.Epoch
  cfg.ELECTRA_FORK_EPOCH = 0.Epoch
  cfg.FULU_FORK_EPOCH = 0.Epoch
  cfg.GLOAS_FORK_EPOCH = 0.Epoch
  cfg.HEZE_FORK_EPOCH = 1.Epoch
  cfg.IZAR_FORK_EPOCH = 4.Epoch
  cfg

proc loadGenesis*(validators: Natural): ref ForkedHashedBeaconState =
  const genesisDir = "test_sim"
  if (let res = secureCreatePath(genesisDir); res.isErr):
    fatal "Could not create directory",
      path = genesisDir, err = ioErrorMsg(res.error)
    quit 1

  let
    suffix = const_preset & "_" & $validators & "_" & SPEC_VERSION
    genesisFn = genesisDir /
      "genesis_eth1_credentials_" & suffix & ".ssz"
  const cfg = getSimulationConfig()

  if fileExists(genesisFn):
    let res =
      try:
        newClone(readSszForkedHashedBeaconState(
          cfg, readAllBytes(genesisFn).tryGet()))
      except ResultError[IoErrorCode] as exc:
        fatal "Genesis file failed to load",
          fileName = genesisFn, exc = exc.msg
        quit 1
      except SerializationError as exc:
        fatal "Genesis file malformed",
          fileName = genesisFn, exc = exc.msg
        quit 1

    withState(res[]):
      if forkyState.data.slot != GENESIS_SLOT:
        fatal "Can only start from genesis state"
        quit 1

      if forkyState.data.validators.len != validators:
        fatal "Supplied genesis file has unexpected number of validators",
          numExpectedValidators = validators,
          numActualValidators = forkyState.data.validators.len
        quit 1

      info "Loaded genesis file", fileName = genesisFn

      # TODO check that the private keys are EF test keys
      res
  else:
    warn "Genesis file not found, making one up",
      hint = "use nimbus_beacon_node createTestnet to make one"

    info "Generating Genesis..."
    var deposits = makeInitialDeposits(
      cfg, validators.uint64, {skipBlsValidation})
    for deposit in deposits.mitems:
      deposit.withdrawal_credentials.data[0] = ETH1_ADDRESS_WITHDRAWAL_PREFIX
    let res = initGenesisState(
      cfg, mockEth1BlockHash, 0, deposits, {skipBlsValidation})

    info "Saving genesis file", fileName = genesisFn
    try:
      SSZ.saveFile(genesisFn, res.gloasData.data)
    except IOError as exc:
      fatal "Genesis file failed to save",
        fileName = genesisFn, exc = exc.msg
      quit 1

    res

proc makeValidatorPQRegistrations*(
    state: heze.BeaconState, first_index: uint64):
    heze.ValidatorPQRegistrationRequests =
  var requests: heze.ValidatorPQRegistrationRequests
  let end_index = min(
    state.validators.lenu64,
    first_index + MAX_VALIDATOR_PQ_REGISTRATION_REQUESTS_PER_PAYLOAD)
  for validator_index in first_index ..< end_index:
    template validator: untyped = state.validators.item(validator_index)
    let
      pubkey = MockXmssPubKeys[validator_index]
      vrf_root = get_vrf_root(validator_index)
    var request = heze.ValidatorPQRegistrationRequest(
      validator_pubkey: validator.pubkey)
    assign(
      request.source_address.data,
      validator.withdrawal_credentials.data.toOpenArray(12, 31))
    assign(request.pq_data.data.toOpenArray(0, 39), pubkey.data)
    assign(request.pq_data.data.toOpenArray(40, 79), vrf_root.data)
    requests.add request
  requests

proc printTimers*[Timers: enum](
    validate: bool,
    timers: array[Timers, RunningStat]) =
  func fmtTime(t: float): string =
    try:
      &"{t * 1000 :>12.3f}, "
    except ValueError as exc:
      raiseAssert "formatValue failed unexpectedly: " & $exc.msg

  try:
    echo "All time are ms"
    echo &"{\"Average\" :>12}, {\"StdDev\" :>12}, {\"Min\" :>12}, " &
      &"{\"Max\" :>12}, {\"Samples\" :>12}, {\"Test\" :>12}"

    if not validate:
      echo "Validation is turned off; no BLS operations are performed"

    for t in Timers:
      echo fmtTime(timers[t].mean), fmtTime(timers[t].standardDeviationS),
        fmtTime(timers[t].min), fmtTime(timers[t].max), &"{timers[t].n :>12}, ",
        $t
  except ValueError as exc:
    raiseAssert "formatValue failed unexpectedly: " & $exc.msg

proc printTimers*[Timers: enum](
    state: ForkedHashedBeaconState, attesters: RunningStat, validate: bool,
    timers: array[Timers, RunningStat]) =
  withState(state):
    echo "Validators: ", forkyState.data.validators.len,
      ", epoch length: ", SLOTS_PER_EPOCH
  echo "Validators per attestation (mean): ", attesters.mean
  printTimers(validate, timers)
