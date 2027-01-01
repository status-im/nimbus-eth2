# beacon_chain
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}
{.used.}

# The core sizes that orb-devnet-2 measures, which the reference tests of the
# mainline spec do not cover:
# https://github.com/ethereum/consensus-specs/blob/3da78e0f1886539ed991758d1f278d6370a19f4d/specs/izar/beacon-chain.md#new-compute_core_size

import
  std/[algorithm, sequtils],
  unittest2,
  ../beacon_chain/spec/[beaconstate, helpers, presets, validator]

suite "Izar core size sweep":
  const
    candidates = 8 * SLOTS_PER_EPOCH
    hold = 2'u64
    levels = 4'u64
  func sweepConfig(): RuntimeConfig =
    # Cores of 1, 2, 3 and 4 validators per slot, for 2 epochs each
    var cfg = defaultRuntimeConfig
    cfg.CORE_SIZE = SLOTS_PER_EPOCH
    cfg.CORE_SIZE_MAX = 4 * SLOTS_PER_EPOCH
    cfg.CORE_SIZE_CYCLE_EPOCHS = levels
    cfg.CORE_SIZE_HOLD_EPOCHS = hold
    cfg.ORBIT_SIZE = SLOTS_PER_EPOCH
    cfg

  func initState(): ref izar.BeaconState =
    let state = (ref izar.BeaconState)()
    for i in 0'u64 ..< candidates:
      doAssert state[].validators.add PqValidator(
        effective_balance: MIN_ACTIVATION_BALANCE.Gwei,
        max_effective_balance: MIN_ACTIVATION_BALANCE.Gwei,
        exit_epoch: FAR_FUTURE_EPOCH, withdrawable_epoch: FAR_FUTURE_EPOCH)
      doAssert state[].balances.add MIN_ACTIVATION_BALANCE.Gwei
    for i in 0'u64 ..< EPOCHS_PER_HISTORICAL_VECTOR:
      var mix: Eth2Digest
      mix.data[0 .. 7] = toBytesLE(i)
      state[].randao_mixes[i] = mix
    state

  test "Core size of each epoch":
    let cfg = sweepConfig()
    for epoch in 0'u64 ..< 3 * levels * hold:
      check compute_core_size(cfg, Epoch(epoch)) ==
        SLOTS_PER_EPOCH * (1 + (epoch div hold) mod levels)

  test "One size level keeps the core at CORE_SIZE":
    var cfg = sweepConfig()
    cfg.CORE_SIZE_CYCLE_EPOCHS = 1
    for epoch in 0'u64 ..< 40:
      check compute_core_size(cfg, Epoch(epoch)) == cfg.CORE_SIZE

  when const_preset == "mainnet":
    test "Scheduled votes per slot of orb-devnet-2":
      # From https://notes.ethereum.org/@ethpandaops/orb-devnet-2
      template cfg: untyped = defaultRuntimeConfig
      for (epoch, votes) in [
          (0'u64, 160'u64), (1'u64, 160'u64), (6'u64, 256'u64),
          (7'u64, 256'u64), (30'u64, 640'u64), (31'u64, 640'u64),
          (32'u64, 160'u64)]:
        check votes * SLOTS_PER_EPOCH ==
          compute_core_size(cfg, Epoch(epoch)) + cfg.ORBIT_SIZE
      check:
        cfg.CORE_SIZE_MAX + cfg.ORBIT_SIZE <= ATTESTING_SET_LIMIT
        compute_core_size(cfg, Epoch(2)) == 5120

  test "Cores are held for a size level, and orbits are not":
    let
      cfg = sweepConfig()
      state = initState()
    var cache: StateCache
    initialize_attesting_sets(cfg, state[], cache)

    var sets = @[
      state[].get_attesting_set(Epoch(0)), state[].get_attesting_set(Epoch(1))]
    for epoch in 0'u64 ..< 2 * levels * hold:
      # As at the end of the epoch
      state[].slot = Epoch(epoch).start_slot + SLOTS_PER_EPOCH - 1
      process_attesting_set_update(cfg, state[], cache)
      let next = Epoch(epoch + 2)
      check:
        state[].has_attesting_set(next)
        state[].has_attesting_set(next - 1)
        state[].has_attesting_set(next - 2)
      sets.add state[].get_attesting_set(next)

    for i, attesting_set in sets:
      let
        epoch = Epoch(i)
        core = attesting_set.core
        orbit = attesting_set.orbit
      check:
        attesting_set.epoch == epoch
        core.lenu64 == compute_core_size(cfg, epoch)
        core.isSorted()
        core.deduplicate(isSorted = true).len == core.len
        orbit.lenu64 == cfg.ORBIT_SIZE
        orbit.allIt(it notin core)
        attesting_set.orbit_candidate_count == candidates - core.lenu64
      if i > 0:
        let previous = sets[i - 1]
        # The committees of the epochs of a size level have the same core
        check (previous.core == core) == (i.uint64 mod hold != 0)
        check previous.orbit != orbit
    # The entry churn of the mainline spec is not used
    check state[].core_entry_balance == 0.Gwei

  test "Exiting validators are not selected for the next size level":
    let
      cfg = sweepConfig()
      state = initState()
    var cache: StateCache
    initialize_attesting_sets(cfg, state[], cache)
    let leaving = state[].get_attesting_set(Epoch(0)).core[0]
    state[].validators.mitem(leaving).exit_epoch = Epoch(20)
    for epoch in 0'u64 ..< 2 * levels * hold:
      state[].slot = Epoch(epoch).start_slot + SLOTS_PER_EPOCH - 1
      process_attesting_set_update(cfg, state[], cache)
      check leaving notin state[].get_attesting_set(
        Epoch(epoch + 2)).core

  test "Initialization at the last epoch of a size level":
    # Of the two epochs, the second has the next size
    let
      cfg = sweepConfig()
      state = initState()
      epoch = Epoch(2 * hold - 1)
    var cache: StateCache
    state[].slot = epoch.start_slot
    initialize_attesting_sets(cfg, state[], cache)
    check:
      state[].get_attesting_set(epoch - 1).core.len == 0
      state[].get_attesting_set(epoch).core.lenu64 == 2 * SLOTS_PER_EPOCH
      state[].get_attesting_set(epoch + 1).core.lenu64 == 3 * SLOTS_PER_EPOCH

  test "Core sizes that cannot be used are refused":
    func config(size, max, cycle, hold: uint64): string =
      "PRESET_BASE: " & const_preset & "\n" &
        "CORE_SIZE: " & $size & "\n" &
        "CORE_SIZE_MAX: " & $max & "\n" &
        "CORE_SIZE_CYCLE_EPOCHS: " & $cycle & "\n" &
        "CORE_SIZE_HOLD_EPOCHS: " & $hold & "\n"
    let (cfg, _) = readRuntimeConfig(
      config(2 * SLOTS_PER_EPOCH, 4 * SLOTS_PER_EPOCH, 3, 5), "test")
    check:
      cfg.CORE_SIZE == 2 * SLOTS_PER_EPOCH
      cfg.CORE_SIZE_MAX == 4 * SLOTS_PER_EPOCH
      cfg.CORE_SIZE_CYCLE_EPOCHS == 3
      cfg.CORE_SIZE_HOLD_EPOCHS == 5
    # The largest size is not used with one size level
    discard readRuntimeConfig(config(SLOTS_PER_EPOCH + 1, 0, 1, 1), "test")
    for (size, max, cycle, hold) in [
        (SLOTS_PER_EPOCH, SLOTS_PER_EPOCH, 0'u64, 2'u64),
        (SLOTS_PER_EPOCH, SLOTS_PER_EPOCH, 2'u64, 0'u64),
        (2 * SLOTS_PER_EPOCH, SLOTS_PER_EPOCH, 2'u64, 2'u64),
        (SLOTS_PER_EPOCH + 1, 2 * SLOTS_PER_EPOCH, 2'u64, 2'u64),
        (SLOTS_PER_EPOCH, 2 * SLOTS_PER_EPOCH + 1, 2'u64, 2'u64)]:
      expect PresetFileError:
        discard readRuntimeConfig(config(size, max, cycle, hold), "test")
