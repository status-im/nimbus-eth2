# beacon_chain
# Copyright (c) 2018-2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}
{.used.}

import
  std/sequtils,
  unittest2,
  ../beacon_chain/consensus_object_pools/[
    block_dag, blockchain_dag, spec_cache],
  ../beacon_chain/fork_choice/fast_confirmation

suite "BlockRef and helpers":
  test "isAncestorOf sanity":
    let
      s0 = BlockRef(bid: BlockId(slot: Slot(0)))
      s1 = BlockRef(bid: BlockId(slot: Slot(1)), parent: s0)
      s2 = BlockRef(bid: BlockId(slot: Slot(2)), parent: s1)

    check:
      s0.isAncestorOf(s0)
      s0.isAncestorOf(s1)
      s0.isAncestorOf(s2)
      s1.isAncestorOf(s1)
      s1.isAncestorOf(s2)

      not s2.isAncestorOf(s0)
      not s2.isAncestorOf(s1)
      not s1.isAncestorOf(s0)

  test "get_ancestor sanity":
    let
      s0 = BlockRef(bid: BlockId(slot: Slot(0)))
      s1 = BlockRef(bid: BlockId(slot: Slot(1)), parent: s0)
      s2 = BlockRef(bid: BlockId(slot: Slot(2)), parent: s1)
      s4 = BlockRef(bid: BlockId(slot: Slot(4)), parent: s2)

    check:
      s0.get_ancestor(Slot(0)) == s0
      s0.get_ancestor(Slot(1)) == s0

      s1.get_ancestor(Slot(0)) == s0
      s1.get_ancestor(Slot(1)) == s1

      s4.get_ancestor(Slot(0)) == s0
      s4.get_ancestor(Slot(1)) == s1
      s4.get_ancestor(Slot(2)) == s2
      s4.get_ancestor(Slot(3)) == s2
      s4.get_ancestor(Slot(4)) == s4

  test "executionParent sanity":
    let
      h0 = Eth2Digest.fromHex("0xE000000000000000000000000000000000000000000000000000000000000000")
      h1 = Eth2Digest.fromHex("0xE000000000000000000000000000000000000000000000000000000000000001")
      h2 = Eth2Digest.fromHex("0xE000000000000000000000000000000000000000000000000000000000000002")
      h3 = Eth2Digest.fromHex("0xE000000000000000000000000000000000000000000000000000000000000003")
      h4 = Eth2Digest.fromHex("0xE000000000000000000000000000000000000000000000000000000000000004")

      # Genesis
      genesis = BlockRef(bid: BlockId(slot: Slot(0)))
      # Pre-Gloas
      f1 = BlockRef(bid: BlockId(slot: Slot(1)), parent: genesis,
        executionParentHash: Opt.some(ZERO_HASH), executionBlockHash: Opt.some(h0))
      f2 = BlockRef(bid: BlockId(slot: Slot(2)), parent: f1,
        executionParentHash: Opt.some(ZERO_HASH), executionBlockHash: Opt.some(h1))
      # Gloas
      g1 = BlockRef(bid: BlockId(slot: Slot(32)), parent: genesis,
        executionParentHash: Opt.some(ZERO_HASH))
      g2 = BlockRef(bid: BlockId(slot: Slot(33)), parent: f1,
        executionParentHash: Opt.some(h0), executionBlockHash: Opt.some(h2))
      g3 = BlockRef(bid: BlockId(slot: Slot(34)), parent: g2,
        executionParentHash: Opt.some(h0), executionBlockHash: Opt.some(h3))
      g4 = BlockRef(bid: BlockId(slot: Slot(35)), parent: g3,
        executionParentHash: Opt.some(h2), executionBlockHash: Opt.some(h4))
      g5 = BlockRef(bid: BlockId(slot: Slot(36)), parent: g4,
        executionParentHash: Opt.some(h4))

    check:
      f1.executionParent == Opt.some(genesis)
      f2.executionParent == Opt.some(f1)
      g1.executionParent == Opt.some(genesis)
      g2.executionParent == Opt.some(f1)
      g3.executionParent == Opt.some(f1)
      g4.executionParent == Opt.some(g2)
      g5.executionParent == Opt.some(g4)

  test "executionParent across a long run of payload-absent blocks":
    let
      h0 = Eth2Digest.fromHex("0xE000000000000000000000000000000000000000000000000000000000000000")
      genesis = BlockRef(bid: BlockId(slot: Slot(0)))
      base = BlockRef(bid: BlockId(slot: Slot(1)), parent: genesis,
        executionParentHash: Opt.some(ZERO_HASH),
        executionBlockHash: Opt.some(h0),
        optimisticStatus: OptimisticStatus.valid)

    var cur = base
    for i in 0 ..< 20:
      var h: Eth2Digest
      h.data[0] = byte(i + 1)
      cur = BlockRef(bid: BlockId(slot: Slot(2 + i)), parent: cur,
        executionParentHash: Opt.some(h0),
        executionBlockHash: Opt.some(h),
        optimisticStatus: OptimisticStatus.missing)

    check:
      cur.executionParent == Opt.some(base)
      cur.executionValid

suite "BlockSlot and helpers":
  test "atSlot sanity":
    let
      s0 = BlockRef(bid: BlockId(slot: Slot(0)))
      s1 = BlockRef(bid: BlockId(slot: Slot(1)), parent: s0)
      s2 = BlockRef(bid: BlockId(slot: Slot(2)), parent: s1)
      s4 = BlockRef(bid: BlockId(slot: Slot(4)), parent: s2)

    check:
      s0.atSlot(Slot(0)).blck == s0
      s0.atSlot(Slot(0)) == s1.atSlot(Slot(0))
      s1.atSlot(Slot(1)).blck == s1

      s4.atSlot(Slot(0)).blck == s0

      s4.atSlot() == s4.atSlot(s4.slot)

  test "parent sanity":
    let
      root = block:
        var d: Eth2Digest
        d.data[0] = 1
        d
      s0 = BlockRef(bid: BlockId(slot: Slot(0)))
      s00 = BlockSlot(blck: s0, slot: Slot(0))
      s01 = BlockSlot(blck: s0, slot: Slot(1))
      s2 = BlockRef(bid: BlockId(slot: Slot(2), root: root), parent: s0)
      s22 = BlockSlot(blck: s2, slot: Slot(2))
      s24 = BlockSlot(blck: s2, slot: Slot(4))

    check:
      s00.parent == BlockSlot(blck: nil, slot: Slot(0))
      s01.parent == s00
      s01.parentOrSlot == s00
      s22.parent == s01
      s22.parentOrSlot == BlockSlot(blck: s0, slot: Slot(2))
      s24.parent == BlockSlot(blck: s2, slot: Slot(3))
      s24.parent.parent == s22

      s22.isProposed()
      not s24.isProposed()

suite "BlockId and helpers":
  test "atSlot sanity":
    let
      s0 = BlockRef(bid: BlockId(slot: Slot(0)))
      s1 = BlockRef(bid: BlockId(slot: Slot(1)), parent: s0)
      s2 = BlockRef(bid: BlockId(slot: Slot(2)), parent: s1)
      s4 = BlockRef(bid: BlockId(slot: Slot(4)), parent: s2)

    check:
      s0.atSlot(Slot(0)).blck == s0
      s0.atSlot(Slot(0)) == s1.atSlot(Slot(0))
      s1.atSlot(Slot(1)).blck == s1

      s4.atSlot(Slot(0)).blck == s0

  test "parent sanity":
    let
      s0 = BlockRef(bid: BlockId(slot: Slot(0)))
      s00 = BlockSlot(blck: s0, slot: Slot(0))
      s01 = BlockSlot(blck: s0, slot: Slot(1))
      s2 = BlockRef(bid: BlockId(slot: Slot(2)), parent: s0)
      s22 = BlockSlot(blck: s2, slot: Slot(2))
      s24 = BlockSlot(blck: s2, slot: Slot(4))

    check:
      s00.parent == BlockSlot(blck: nil, slot: Slot(0))
      s01.parent == s00
      s01.parentOrSlot == s00
      s22.parent == s01
      s22.parentOrSlot == BlockSlot(blck: s0, slot: Slot(2))
      s24.parent == BlockSlot(blck: s2, slot: Slot(3))
      s24.parent.parent == s22

func makeRoot(v: byte): Eth2Digest =
  result.data[0] = v

func makeBlock(slot: Slot, parent: BlockRef): BlockRef =
  BlockRef(
    bid: BlockId(slot: slot, root: makeRoot(byte(distinctBase(slot) + 1))),
    parent: parent)

func makeChain(slots: openArray[Slot]): seq[BlockRef] =
  result.setLen(slots.len)
  for i, s in slots:
    result[i] = makeBlock(s, if i > 0: result[i - 1] else: nil)

func makeFullChain(last: Slot): seq[BlockRef] =
  makeChain(toSeq(0.Slot .. last))

func makeVote(root: Eth2Digest, slot: Slot): VoteTracker =
  VoteTracker(next_root: root, slot: slot)

func makeVote(chain: seq[BlockRef], slot: Slot): VoteTracker =
  doAssert chain[distinctBase(slot)].bid.slot == slot
  makeVote(chain[distinctBase(slot)].bid.root, slot)

func makeEquivocation(): VoteTracker =
  makeVote(ZERO_HASH, FAR_FUTURE_SLOT)

func makeBackend(votes: seq[VoteTracker]): ForkChoiceBackend =
  ForkChoiceBackend(votes: votes)

suite "get_ancestor_info":
  template checkAllSlotsFilled(current_slot: Slot) =
    let
      prev_epoch_start = (current_slot.epoch - 1).start_slot
      chain = makeFullChain(current_slot)
      res = get_ancestor_info(chain[^1], chain[0].bid, current_slot)
    check:
      res.lenu64 == current_slot - prev_epoch_start + 2
      res[0].blck == chain[^1]
      res[^2].blck == chain[distinctBase(prev_epoch_start)]
      res[^1].blck == chain[distinctBase(prev_epoch_start) - 1]

  test "All slots filled - mid epoch":
    checkAllSlotsFilled(3.Epoch.start_slot + 3)

  test "All slots filled - start of epoch":
    checkAllSlotsFilled(3.Epoch.start_slot)

  test "All slots filled - end of epoch":
    checkAllSlotsFilled(4.Epoch.start_slot - 1)

  template checkTerminal(current_slot, terminal_slot: Slot) =
    let
      chain = makeFullChain(current_slot)
      terminal_bid = chain[distinctBase(terminal_slot)].bid
      res = get_ancestor_info(chain[^1], terminal_bid, current_slot)
    check:
      res.lenu64 == current_slot - terminal_slot + 1
      res[0].blck == chain[^1]
      res[1].blck == chain[^2]
      res[^1].blck == chain[distinctBase(terminal_slot)]

  test "Terminal in prev epoch":
    checkTerminal(
      current_slot = 3.Epoch.start_slot + 3,
      terminal_slot = 2.Epoch.start_slot + 4)

  test "Terminal in current epoch":
    checkTerminal(
      current_slot = 3.Epoch.start_slot + 3,
      terminal_slot = 3.Epoch.start_slot + 1)

  test "Terminal not an ancestor":
    let
      current_slot = 3.Epoch.start_slot + 3
      chain = makeFullChain(current_slot)
      fake_bid = BlockId(slot: 1.Epoch.start_slot + 2, root: makeRoot(255))
      res = get_ancestor_info(chain[^1], fake_bid, current_slot)
    check res.lenu64 == 0

  test "Gap in current epoch":
    let
      current_slot = 3.Epoch.start_slot + 3
      prev_epoch_start = 2.Epoch.start_slot
      chain = makeChain(
        toSeq(0.Slot .. 3.Epoch.start_slot) &
        toSeq(3.Epoch.start_slot + 2 .. 3.Epoch.start_slot + 3))
      res = get_ancestor_info(chain[^1], chain[0].bid, current_slot)
    check:
      res.lenu64 == current_slot - prev_epoch_start + 2
      res[0].blck == chain[^1]
      res[1].blck == chain[^2]
      res[current_slot - (3.Epoch.start_slot + 1)].blck ==
        chain[distinctBase(3.Epoch.start_slot)]
      res[current_slot - (3.Epoch.start_slot + 0)].blck ==
        chain[distinctBase(3.Epoch.start_slot)]
      res[^1].blck == chain[distinctBase(prev_epoch_start) - 1]

  test "Gap crossing epoch boundary":
    let
      current_slot = 3.Epoch.start_slot + 3
      prev_epoch_start = 2.Epoch.start_slot
      chain = makeChain(
        toSeq(0.Slot .. 2.Epoch.start_slot - 3) &
        toSeq(2.Epoch.start_slot + 2 .. 3.Epoch.start_slot + 3))
      res = get_ancestor_info(chain[^1], chain[0].bid, current_slot)
    check:
      res.lenu64 == current_slot - prev_epoch_start + 2
      res[0].blck == chain[^1]
      res[current_slot - (2.Epoch.start_slot + 2)].blck ==
        chain[distinctBase(2.Epoch.start_slot) - 2]
      res[current_slot - (2.Epoch.start_slot + 1)].blck ==
        chain[distinctBase(2.Epoch.start_slot) - 3]
      res[^2].blck == chain[distinctBase(2.Epoch.start_slot) - 3]
      res[^1].blck == chain[distinctBase(2.Epoch.start_slot) - 3]

  test "Entire prev epoch empty":
    let
      current_slot = 3.Epoch.start_slot + 3
      prev_epoch_start = 2.Epoch.start_slot
      chain = makeChain [
        #[0]# 0.Slot,
        #[1]# 1.Epoch.start_slot - 1,
        #[2]# 3.Epoch.start_slot,
        #[3]# 3.Epoch.start_slot + 1,
        #[4]# 3.Epoch.start_slot + 2,
        #[5]# 3.Epoch.start_slot + 3]
      res = get_ancestor_info(chain[^1], chain[0].bid, current_slot)
    check:
      res.lenu64 == current_slot - prev_epoch_start + 2
      res[0].blck == chain[^1]
      res[current_slot - (3.Epoch.start_slot + 0)].blck == chain[2]
      res[current_slot - (3.Epoch.start_slot - 1)].blck == chain[1]
      res[^2].blck == chain[1]
      res[^1].blck == chain[1]

  test "Sparse chain with terminal mid-gap":
    let
      current_slot = 3.Epoch.start_slot + 3
      prev_epoch_start = 2.Epoch.start_slot
      chain = makeChain [
        #[0]# 0.Slot,
        #[1]# 1.Epoch.start_slot - 3,
        #[2]# 1.Epoch.start_slot + 2,
        #[3]# 2.Epoch.start_slot + 4,
        #[4]# 3.Epoch.start_slot,
        #[5]# 3.Epoch.start_slot + 3]
      terminal = BlockId(slot: 2.Epoch.start_slot + 2, root: chain[2].bid.root)
      res = get_ancestor_info(chain[^1], terminal, current_slot)
    check:
      res.lenu64 == current_slot - prev_epoch_start + 2
      res[0].blck == chain[^1]
      res[current_slot - (3.Epoch.start_slot + 2)].blck == chain[4]
      res[current_slot - (3.Epoch.start_slot + 0)].blck == chain[4]
      res[current_slot - (3.Epoch.start_slot - 1)].blck == chain[3]
      res[current_slot - (2.Epoch.start_slot + 4)].blck == chain[3]
      res[current_slot - (2.Epoch.start_slot + 3)].blck == chain[2]
      res[current_slot - (2.Epoch.start_slot + 2)].blck == chain[2]
      res[^2].blck == chain[2]
      res[^1].blck == chain[2]

  template checkEarlyEpoch(current_slot: Slot) =
    let
      chain = makeFullChain(current_slot)
      res = get_ancestor_info(chain[^1], chain[0].bid, current_slot)
    check:
      res.lenu64 == distinctBase(current_slot) + 1
      res[0].blck == chain[^1]
      res[^1].blck == chain[0]

  test "Current_slot = 0":
    let
      current_slot = 0.Slot
      chain = makeFullChain(current_slot)
      res = get_ancestor_info(chain[0], chain[0].bid, current_slot)
    check:
      res.lenu64 == 1
      res[0].blck == chain[0]

  test "Current_slot = 1":
    let
      current_slot = 1.Slot
      chain = makeFullChain(current_slot)
      res = get_ancestor_info(chain[^1], chain[0].bid, current_slot)
    check:
      res.lenu64 == 2
      res[0].blck == chain[^1]
      res[1].blck == chain[0]

  test "Mid epoch 0":
    checkEarlyEpoch((SLOTS_PER_EPOCH div 2).Slot)

  test "Start of epoch 1":
    checkEarlyEpoch(1.Epoch.start_slot)

  test "Start of epoch 2":
    checkAllSlotsFilled(2.Epoch.start_slot)

  test "Only genesis":
    let
      current_slot = 2.Epoch.start_slot
      prev_epoch_start = 1.Epoch.start_slot
      chain = makeChain [0.Slot]
      res = get_ancestor_info(chain[0], chain[0].bid, current_slot)
    check:
      res.lenu64 == current_slot - prev_epoch_start + 2
      res[0].blck == chain[0]
      res[^1].blck == chain[0]

  test "Only one block after genesis":
    let
      current_slot = 3.Epoch.start_slot + 3
      prev_epoch_start = 2.Epoch.start_slot
      chain = makeChain [0.Slot, 2.Epoch.start_slot + 2]
      res = get_ancestor_info(chain[^1], chain[0].bid, current_slot)
    check:
      res.lenu64 == current_slot - prev_epoch_start + 2
      res[0].blck == chain[1]
      res[current_slot - (2.Epoch.start_slot + 2)].blck == chain[1]
      res[current_slot - (2.Epoch.start_slot + 1)].blck == chain[0]
      res[^1].blck == chain[0]

suite "get_ancestor_support_by_slot":
  func get_ancestor_support_by_slot(
      self: ForkChoiceBackend, balance_source: BalanceSource,
      blck: BlockRef, terminal_bid: BlockId,
      current_slot: Slot): seq[SlotInfo] =
    self.get_ancestor_support_by_slot(
      balance_source, @[blck], blck, terminal_bid, current_slot)

  func makeBalance(eb: Gwei): ForkChoiceBalance =
    ForkChoiceBalance(distinctBase(eb))

  func asSlashed(balance: ForkChoiceBalance): ForkChoiceBalance =
    ForkChoiceBalance(distinctBase(balance) or SlashedBit)

  func withAssignedSlots(
      balance: ForkChoiceBalance, slots: varargs[Slot]): ForkChoiceBalance =
    result = balance
    for slot in slots:
      let
        i = slot.epoch.shuffling_index
        offset = AttesterDutyOffsets[i]
        duty_mask = (slot.since_epoch_start + 1) shl offset
      result = ForkChoiceBalance(distinctBase(result) or duty_mask)

  func makeBalanceSource(
      balances: seq[ForkChoiceBalance],
      current_epoch: Epoch): BalanceSource =
    result = BalanceSource(
      info: BalanceCheckpoint(balances: balances),
      shuffling_epochs: DefaultShufflingEpochs)
    for epoch in countdown(current_epoch, max(current_epoch, 2.Epoch) - 2):
      result.shuffling_epochs[epoch.shuffling_index] = epoch

  test "Basic support":
    let
      current_slot = 3.Epoch.start_slot + 3
      prev_epoch_start = 2.Epoch.start_slot
      chain = makeFullChain(current_slot)
      backend = makeBackend(@[
        chain.makeVote(current_slot - 1),
        chain.makeVote(current_slot - 2),
        chain.makeVote(prev_epoch_start + 4)])
      balance_source = makeBalanceSource(
        @[makeBalance(10.Gwei).withAssignedSlots(current_slot - 1),
          makeBalance(20.Gwei).withAssignedSlots(current_slot - 2),
          makeBalance(30.Gwei).withAssignedSlots(prev_epoch_start + 4)],
        3.Epoch)
      res = backend.get_ancestor_support_by_slot(
        balance_source, chain[^1], chain[0].bid, current_slot)
    check:
      res.lenu64 == current_slot - prev_epoch_start + 2
      res[0].support == 0.Gwei
      res[1].support == 10.Gwei
      res[2].support == 20.Gwei
      res[current_slot - (prev_epoch_start + 4)].support == 30.Gwei
      res[0].total_support == 0.Gwei
      res[1].total_support == 10.Gwei
      res[2].total_support == 30.Gwei
      res[current_slot - (prev_epoch_start + 4)].total_support == 60.Gwei
      res[^1].total_support == 60.Gwei
      res[0].adversarial == 0.Gwei
      res[^1].total_adversarial == 0.Gwei

  test "No match":
    let
      current_slot = 3.Epoch.start_slot + 3
      prev_epoch_start = 2.Epoch.start_slot
      chain = makeFullChain(current_slot)
      backend = makeBackend(@[makeVote(makeRoot(255), 3.Epoch.start_slot + 1)])
      balance_source = makeBalanceSource(
        @[makeBalance(10.Gwei).withAssignedSlots(3.Epoch.start_slot + 1)],
        3.Epoch)
      res = backend.get_ancestor_support_by_slot(
        balance_source, chain[^1], chain[0].bid, current_slot)
    check:
      res.lenu64 == current_slot - prev_epoch_start + 2
      res[0].support == 0.Gwei
      res[2].support == 0.Gwei
      res[^1].total_support == 0.Gwei

  test "Votes outside range":
    let
      current_slot = 3.Epoch.start_slot + 3
      prev_epoch_start = 2.Epoch.start_slot
      chain = makeFullChain(current_slot)
      backend = makeBackend(@[
        chain.makeVote(1.Epoch.start_slot),
        chain.makeVote(prev_epoch_start - 1)])
      balance_source = makeBalanceSource(
        @[makeBalance(10.Gwei).withAssignedSlots(1.Epoch.start_slot),
          makeBalance(20.Gwei).withAssignedSlots(prev_epoch_start - 1)],
        3.Epoch)
      res = backend.get_ancestor_support_by_slot(
        balance_source, chain[^1], chain[0].bid, current_slot)
    check:
      res.lenu64 == current_slot - prev_epoch_start + 2
      res[^1].total_support == 0.Gwei

  test "Slashed validator":
    let
      current_slot = 3.Epoch.start_slot + 3
      prev_epoch_start = 2.Epoch.start_slot
      chain = makeFullChain(current_slot)
      backend = makeBackend(@[chain.makeVote(3.Epoch.start_slot + 1)])
      balance_source = makeBalanceSource(
        @[makeBalance(10.Gwei).asSlashed.withAssignedSlots(
          3.Epoch.start_slot + 1)],
        3.Epoch)
      res = backend.get_ancestor_support_by_slot(
        balance_source, chain[^1], chain[0].bid, current_slot)
    check:
      res.lenu64 == current_slot - prev_epoch_start + 2
      res[2].support == 0.Gwei
      res[^1].total_support == 0.Gwei
      res[^1].total_adversarial == 0.Gwei

  test "Balance source, all validator states":
    let
      current_slot = 3.Epoch.start_slot + 3
      prev_epoch_start = 2.Epoch.start_slot
      chain = makeFullChain(current_slot)
      backend = makeBackend(@[
        makeEquivocation(), makeEquivocation(),
        makeEquivocation(), makeEquivocation()])
      balances = get_fork_choice_balances([
        Validator(
          effective_balance: 10.Gwei, slashed: false,
          activation_epoch: 0.Epoch, exit_epoch: FAR_FUTURE_EPOCH),
        Validator(
          effective_balance: 20.Gwei, slashed: false,
          activation_epoch: 3.Epoch, exit_epoch: FAR_FUTURE_EPOCH),
        Validator(
          effective_balance: 30.Gwei, slashed: true,
          activation_epoch: 0.Epoch, exit_epoch: FAR_FUTURE_EPOCH),
        Validator(
          effective_balance: 40.Gwei, slashed: true,
          activation_epoch: 3.Epoch, exit_epoch: FAR_FUTURE_EPOCH)],
        2.Epoch)
      balance_source = makeBalanceSource(
        @[balances[0].withAssignedSlots(3.Epoch.start_slot + 1),
          balances[1].withAssignedSlots(3.Epoch.start_slot + 1),
          balances[2].withAssignedSlots(3.Epoch.start_slot + 1),
          balances[3].withAssignedSlots(3.Epoch.start_slot + 1)],
        3.Epoch)
      res = backend.get_ancestor_support_by_slot(
        balance_source, chain[^1], chain[0].bid, current_slot)
    check:
      res.lenu64 == current_slot - prev_epoch_start + 2
      res[current_slot - (3.Epoch.start_slot + 1)].adversarial == 40.Gwei
      res[^1].total_adversarial == 40.Gwei

  test "Equivocating, single slot in range":
    let
      current_slot = 3.Epoch.start_slot + 3
      prev_epoch_start = 2.Epoch.start_slot
      chain = makeFullChain(current_slot)
      backend = makeBackend(@[makeEquivocation()])
      balance_source = makeBalanceSource(
        @[makeBalance(10.Gwei).withAssignedSlots(
            1.Epoch.start_slot + 2,
            2.Epoch.start_slot,
            3.Epoch.start_slot + 1)],
        3.Epoch)
      res = backend.get_ancestor_support_by_slot(
        balance_source, chain[^1], chain[0].bid, current_slot)
    check:
      res.lenu64 == current_slot - prev_epoch_start + 2
      res[current_slot - 2.Epoch.start_slot].adversarial == 10.Gwei
      res[0].total_adversarial == 0.Gwei
      res[current_slot - 2.Epoch.start_slot].total_adversarial == 10.Gwei
      res[^1].total_adversarial == 10.Gwei

  test "Equivocating, cross-epoch, same block":
    let
      current_slot = 3.Epoch.start_slot + 3
      prev_epoch_start = 2.Epoch.start_slot
      chain = makeChain [0.Slot, 2.Epoch.start_slot - 1, current_slot]
      backend = makeBackend(@[makeEquivocation()])
      balance_source = makeBalanceSource(
        @[makeBalance(10.Gwei).withAssignedSlots(
            1.Epoch.start_slot + 2,
            2.Epoch.start_slot + 1,
            3.Epoch.start_slot + 1)],
        3.Epoch)
      res = backend.get_ancestor_support_by_slot(
        balance_source, chain[^1], chain[0].bid, current_slot)
    check:
      res.lenu64 == current_slot - prev_epoch_start + 2
      res[current_slot - (3.Epoch.start_slot + 1)].adversarial == 10.Gwei
      res[current_slot - (2.Epoch.start_slot + 1)].adversarial == 0.Gwei
      res[0].total_adversarial == 0.Gwei
      res[current_slot - (3.Epoch.start_slot + 1)].total_adversarial == 10.Gwei
      res[^1].total_adversarial == 10.Gwei

  test "Equivocating, cross-epoch, different blocks":
    let
      current_slot = 3.Epoch.start_slot + 3
      prev_epoch_start = 2.Epoch.start_slot
      chain = makeFullChain(current_slot)
      backend = makeBackend(@[makeEquivocation()])
      balance_source = makeBalanceSource(
        @[makeBalance(10.Gwei).withAssignedSlots(
            1.Epoch.start_slot + 2,
            2.Epoch.start_slot + 4,
            3.Epoch.start_slot + 1)],
        3.Epoch)
      res = backend.get_ancestor_support_by_slot(
        balance_source, chain[^1], chain[0].bid, current_slot)
    check:
      res.lenu64 == current_slot - prev_epoch_start + 2
      res[current_slot - (3.Epoch.start_slot + 1)].adversarial == 10.Gwei
      res[current_slot - (2.Epoch.start_slot + 4)].adversarial == 10.Gwei
      res[0].total_adversarial == 0.Gwei
      res[current_slot - (3.Epoch.start_slot + 1)].total_adversarial == 10.Gwei
      res[^1].total_adversarial == 10.Gwei

  test "Equivocating, assigned slot at current_slot":
    let
      current_slot = 3.Epoch.start_slot + 3
      prev_epoch_start = 2.Epoch.start_slot
      chain = makeFullChain(current_slot)
      backend = makeBackend(@[makeEquivocation()])
      balance_source = makeBalanceSource(
        @[makeBalance(10.Gwei).withAssignedSlots(
            1.Epoch.start_slot + 2,
            2.Epoch.start_slot + 4,
            3.Epoch.start_slot + 3)],
        3.Epoch)
      res = backend.get_ancestor_support_by_slot(
        balance_source, chain[^1], chain[0].bid, current_slot)
    check:
      res.lenu64 == current_slot - prev_epoch_start + 2
      res[0].adversarial == 0.Gwei
      res[current_slot - (2.Epoch.start_slot + 4)].adversarial == 10.Gwei
      res[0].total_adversarial == 0.Gwei
      res[current_slot - (2.Epoch.start_slot + 4)].total_adversarial == 10.Gwei

  test "Equivocating, last block before previous epoch":
    let
      current_slot = 3.Epoch.start_slot + 3
      prev_epoch_start = 2.Epoch.start_slot
      chain = makeChain [0.Slot, 2.Epoch.start_slot, current_slot]
      backend = makeBackend(@[makeEquivocation()])
      balance_source = makeBalanceSource(
        @[makeBalance(10.Gwei).withAssignedSlots(
            3.Epoch.start_slot + 1,
            2.Epoch.start_slot + 4,
            1.Epoch.start_slot + 2)],
        3.Epoch)
      res = backend.get_ancestor_support_by_slot(
        balance_source, chain[^1], chain[0].bid, current_slot)
    check:
      res.lenu64 == current_slot - prev_epoch_start + 2
      res[current_slot - (3.Epoch.start_slot + 1)].adversarial == 10.Gwei
      res[current_slot - (2.Epoch.start_slot + 4)].adversarial == 0.Gwei
      res[^1].adversarial == 10.Gwei
      res[current_slot - (3.Epoch.start_slot + 1)].total_adversarial ==
        10.Gwei
      res[^1].total_adversarial == 10.Gwei

  test "Equivocating, duties on different blocks":
    let
      current_slot = 3.Epoch.start_slot + 3
      prev_epoch_start = 2.Epoch.start_slot
      chain = makeChain [
        0.Slot, 5.Slot, 2.Epoch.start_slot,
        2.Epoch.start_slot + 6, current_slot]
      backend = makeBackend(@[makeEquivocation()])
      balance_source = makeBalanceSource(
        @[makeBalance(10.Gwei).withAssignedSlots(
            3.Epoch.start_slot + 1,
            2.Epoch.start_slot + 4,
            1.Epoch.start_slot + 2)],
        3.Epoch)
      res = backend.get_ancestor_support_by_slot(
        balance_source, chain[^1], chain[0].bid, current_slot)
    check:
      res.lenu64 == current_slot - prev_epoch_start + 2
      res[current_slot - (3.Epoch.start_slot + 1)].adversarial == 10.Gwei
      res[current_slot - (2.Epoch.start_slot + 4)].adversarial == 10.Gwei
      res[^1].adversarial == 10.Gwei
      res[current_slot - (3.Epoch.start_slot + 1)].total_adversarial ==
        10.Gwei
      res[^1].total_adversarial == 10.Gwei

  test "Mixed validators":
    let
      current_slot = 3.Epoch.start_slot + 3
      prev_epoch_start = 2.Epoch.start_slot
      chain = makeFullChain(current_slot)
      backend = makeBackend(@[
        chain.makeVote(3.Epoch.start_slot + 1),
        makeEquivocation(),
        chain.makeVote(1.Epoch.start_slot),
        chain.makeVote(2.Epoch.start_slot + 4)])
      balance_source = makeBalanceSource(
        @[makeBalance(10.Gwei).withAssignedSlots(3.Epoch.start_slot + 1),
          makeBalance(20.Gwei).withAssignedSlots(
            1.Epoch.start_slot + 2,
            2.Epoch.start_slot + 2,
            3.Epoch.start_slot + 1),
          makeBalance(30.Gwei).withAssignedSlots(1.Epoch.start_slot),
          makeBalance(40.Gwei).asSlashed.withAssignedSlots(
            2.Epoch.start_slot + 4)],
        3.Epoch)
      res = backend.get_ancestor_support_by_slot(
        balance_source, chain[^1], chain[0].bid, current_slot)
    check:
      res.lenu64 == current_slot - prev_epoch_start + 2
      res[current_slot - (3.Epoch.start_slot + 1)].support == 10.Gwei
      res[current_slot - (3.Epoch.start_slot + 1)].adversarial == 20.Gwei
      res[current_slot - (2.Epoch.start_slot + 2)].adversarial == 20.Gwei
      res[current_slot - (2.Epoch.start_slot + 4)].support == 0.Gwei
      res[^1].total_support == 10.Gwei
      res[^1].total_adversarial == 20.Gwei

  test "Empty result":
    let
      current_slot = 3.Epoch.start_slot + 3
      chain = makeFullChain(current_slot)
      fake_bid = BlockId(slot: 1.Epoch.start_slot + 2, root: makeRoot(255))
      backend = makeBackend(@[chain.makeVote(3.Epoch.start_slot + 1)])
      balance_source = makeBalanceSource(
        @[makeBalance(10.Gwei).withAssignedSlots(3.Epoch.start_slot + 1)],
        3.Epoch)
      res = backend.get_ancestor_support_by_slot(
        balance_source, chain[^1], fake_bid, current_slot)
    check res.len == 0

  test "Early epochs":
    let
      current_slot = (SLOTS_PER_EPOCH div 2).Slot
      chain = makeFullChain(current_slot)
      backend = makeBackend(@[chain.makeVote(2.Slot)])
      balance_source = makeBalanceSource(
        @[makeBalance(10.Gwei).withAssignedSlots(2.Slot)],
        0.Epoch)
      res = backend.get_ancestor_support_by_slot(
        balance_source, chain[^1], chain[0].bid, current_slot)
    check:
      res.lenu64 == distinctBase(current_slot) + 1
      res[current_slot - 2.Slot].support == 10.Gwei
      res[^1].total_support == 10.Gwei

  test "Early epochs with 3 shufflings":
    let
      current_slot = 2.Epoch.start_slot + 3
      prev_epoch_start = 1.Epoch.start_slot
      chain = makeFullChain(current_slot)
      backend = makeBackend(@[
        chain.makeVote(1.Epoch.start_slot + 2),
        chain.makeVote(2.Epoch.start_slot + 1)])
      balance_source = makeBalanceSource(
        @[makeBalance(10.Gwei).withAssignedSlots(1.Epoch.start_slot + 2),
          makeBalance(20.Gwei).withAssignedSlots(2.Epoch.start_slot + 1)],
        2.Epoch)
      res = backend.get_ancestor_support_by_slot(
        balance_source, chain[^1], chain[0].bid, current_slot)
    check:
      res.lenu64 == current_slot - prev_epoch_start + 2
      res[current_slot - (1.Epoch.start_slot + 2)].support == 10.Gwei
      res[current_slot - (2.Epoch.start_slot + 1)].support == 20.Gwei
      res[^1].total_support == 30.Gwei

  test "Gap in chain":
    let
      current_slot = 3.Epoch.start_slot + 3
      prev_epoch_start = 2.Epoch.start_slot
      gap_slot = 3.Epoch.start_slot + 1
      chain = makeChain(
        toSeq(0.Slot .. 3.Epoch.start_slot) &
        toSeq(gap_slot + 1 .. current_slot))
      backend = makeBackend(@[
        makeVote(chain[distinctBase(3.Epoch.start_slot)].bid.root, gap_slot)])
      balance_source = makeBalanceSource(
        @[makeBalance(10.Gwei).withAssignedSlots(gap_slot)],
        3.Epoch)
      res = backend.get_ancestor_support_by_slot(
        balance_source, chain[^1], chain[0].bid, current_slot)
    check:
      res.lenu64 == current_slot - prev_epoch_start + 2
      res[current_slot - gap_slot].support == 10.Gwei
      res[current_slot - 3.Epoch.start_slot].total_support == 10.Gwei
      res[^1].total_support == 10.Gwei

  test "Gap in chain, parent support by payload status":
    let
      current_slot = 3.Epoch.start_slot + 5
      parent_slot = 3.Epoch.start_slot
      child_slot = parent_slot + 3
      chain = makeChain(
        toSeq(0.Slot .. parent_slot) & toSeq(child_slot .. current_slot))
      parent_root = chain[distinctBase(parent_slot)].bid.root
      backend = makeBackend(@[
        # FULL node of the parent
        VoteTracker(
          next_root: parent_root, slot: parent_slot + 1,
          next_payload_present: true),
        # EMPTY node of the parent
        VoteTracker(next_root: parent_root, slot: parent_slot + 2),
        # Pending node of the parent
        VoteTracker(
          next_root: parent_root, slot: parent_slot, next_pending: true)])
      balance_source = makeBalanceSource(
        @[makeBalance(10.Gwei).withAssignedSlots(parent_slot + 1),
          makeBalance(20.Gwei).withAssignedSlots(parent_slot + 2),
          makeBalance(40.Gwei).withAssignedSlots(parent_slot + 2)],
        3.Epoch)
      empty_slots = parent_slot + 1 ..< child_slot
      i = (current_slot - child_slot).int
    var res = backend.get_ancestor_support_by_slot(
      balance_source, chain[^1], chain[0].bid, current_slot)
    check:
      res[current_slot - (parent_slot + 1)].full_support == 10.Gwei
      res[current_slot - (parent_slot + 2)].empty_support == 20.Gwei
      res[current_slot - (parent_slot + 2)].support == 60.Gwei
      not res[i].parent_full
      res.get_parent_support_between_slots(i, empty_slots, current_slot) ==
        60.Gwei
    res[i].parent_full = true
    check res.get_parent_support_between_slots(
      i, empty_slots, current_slot) == 50.Gwei

  test "Gap in chain, vote from later epoch":
    let
      current_slot = 3.Epoch.start_slot + 3
      prev_epoch_start = 2.Epoch.start_slot
      gap_slot = 2.Epoch.start_slot + 1
      vote_slot = 3.Epoch.start_slot + 2
      chain = makeChain(
        toSeq(0.Slot .. 2.Epoch.start_slot) &
        toSeq(gap_slot + 1 .. current_slot))
      backend = makeBackend(@[
        makeVote(chain[distinctBase(2.Epoch.start_slot)].bid.root, vote_slot)])
      balance_source = makeBalanceSource(
        @[makeBalance(10.Gwei).withAssignedSlots(gap_slot, vote_slot)],
        3.Epoch)
      res = backend.get_ancestor_support_by_slot(
        balance_source, chain[^1], chain[0].bid, current_slot)
    check:
      res.lenu64 == current_slot - prev_epoch_start + 2
      res[current_slot - gap_slot].support == 10.Gwei
      res[current_slot - vote_slot].support == 0.Gwei
      res[current_slot - gap_slot].total_support == 10.Gwei
      res[^1].total_support == 10.Gwei

  test "Gap in chain, vote from earlier epoch":
    let
      current_slot = 3.Epoch.start_slot + 3
      prev_epoch_start = 2.Epoch.start_slot
      gap_slot = 3.Epoch.start_slot
      vote_slot = 2.Epoch.start_slot + 1
      chain = makeChain(
        toSeq(0.Slot .. vote_slot) &
        toSeq(gap_slot + 1 .. current_slot))
      backend = makeBackend(@[
        makeVote(chain[distinctBase(vote_slot)].bid.root, vote_slot)])
      balance_source = makeBalanceSource(
        @[makeBalance(10.Gwei).withAssignedSlots(gap_slot, vote_slot)],
        3.Epoch)
      res = backend.get_ancestor_support_by_slot(
        balance_source, chain[^1], chain[0].bid, current_slot)
    check:
      res.lenu64 == current_slot - prev_epoch_start + 2
      res[current_slot - gap_slot].support == 10.Gwei
      res[current_slot - vote_slot].support == 0.Gwei
      res[current_slot - gap_slot].total_support == 10.Gwei
      res[^1].total_support == 10.Gwei

  test "Gap in chain, vote in both epochs":
    let
      current_slot = 3.Epoch.start_slot + 3
      prev_epoch_start = 2.Epoch.start_slot
      gap_slot = 3.Epoch.start_slot + 1
      prev_vote_slot = 2.Epoch.start_slot + 4
      parent_slot = 2.Epoch.start_slot + 2
      chain = makeChain(
        toSeq(0.Slot .. parent_slot) &
        toSeq(gap_slot + 1 .. current_slot))
      backend = makeBackend(@[
        makeVote(chain[distinctBase(parent_slot)].bid.root, gap_slot)])
      balance_source = makeBalanceSource(
        @[makeBalance(10.Gwei).withAssignedSlots(prev_vote_slot, gap_slot)],
        3.Epoch)
      res = backend.get_ancestor_support_by_slot(
        balance_source, chain[^1], chain[0].bid, current_slot)
    check:
      res.lenu64 == current_slot - prev_epoch_start + 2
      res[current_slot - gap_slot].support == 10.Gwei
      res[current_slot - prev_vote_slot].support == 0.Gwei
      res[current_slot - gap_slot].total_support == 10.Gwei
      res[^1].total_support == 10.Gwei

  test "Stale view, vote from later epoch":
    let
      current_slot = 3.Epoch.start_slot + 3
      prev_epoch_start = 2.Epoch.start_slot
      stale_slot = 2.Epoch.start_slot + 4
      vote_slot = 3.Epoch.start_slot + 2
      chain = makeFullChain(current_slot)
      backend = makeBackend(@[
        makeVote(chain[distinctBase(stale_slot)].bid.root, vote_slot)])
      balance_source = makeBalanceSource(
        @[makeBalance(10.Gwei).withAssignedSlots(stale_slot, vote_slot)],
        3.Epoch)
      res = backend.get_ancestor_support_by_slot(
        balance_source, chain[^1], chain[0].bid, current_slot)
    check:
      res.lenu64 == current_slot - prev_epoch_start + 2
      res[current_slot - stale_slot].support == 10.Gwei
      res[current_slot - vote_slot].support == 0.Gwei
      res[current_slot - stale_slot].total_support == 10.Gwei
      res[^1].total_support == 10.Gwei

  test "Stale view, no assigned slot at stale block":
    let
      current_slot = 3.Epoch.start_slot + 3
      prev_epoch_start = 2.Epoch.start_slot
      stale_slot = 2.Epoch.start_slot + 4
      vote_slot = 3.Epoch.start_slot + 2
      chain = makeFullChain(current_slot)
      backend = makeBackend(@[
        makeVote(chain[distinctBase(stale_slot)].bid.root, vote_slot)])
      balance_source = makeBalanceSource(
        @[makeBalance(10.Gwei).withAssignedSlots(vote_slot)],
        3.Epoch)
      res = backend.get_ancestor_support_by_slot(
        balance_source, chain[^1], chain[0].bid, current_slot)
    check:
      res.lenu64 == current_slot - prev_epoch_start + 2
      res[current_slot - stale_slot].total_support == 10.Gwei

  test "Vote at terminal slot, duty in gap":
    let
      current_slot = 3.Epoch.start_slot + 3
      prev_epoch_start = 2.Epoch.start_slot
      terminal_slot = 1.Epoch.start_slot + 2
      gap_slot = 2.Epoch.start_slot + 4
      chain = makeChain(toSeq(0.Slot .. terminal_slot) & @[current_slot])
      terminal_bid = chain[distinctBase(terminal_slot)].bid
      backend = makeBackend(@[makeVote(terminal_bid.root, terminal_slot)])
      balance_source = makeBalanceSource(
        @[makeBalance(10.Gwei).withAssignedSlots(terminal_slot, gap_slot)],
        3.Epoch)
      res = backend.get_ancestor_support_by_slot(
        balance_source, chain[^1], terminal_bid, current_slot)
    check:
      res.lenu64 == current_slot - prev_epoch_start + 2
      res[current_slot - gap_slot].support == 10.Gwei
      res[^1].total_support == 10.Gwei

  test "Running totals verification":
    let
      current_slot = 3.Epoch.start_slot + 3
      prev_epoch_start = 2.Epoch.start_slot
      chain = makeFullChain(current_slot)
      backend = makeBackend(@[
        chain.makeVote(current_slot - 1),
        chain.makeVote(3.Epoch.start_slot + 1),
        chain.makeVote(2.Epoch.start_slot + 4),
        makeEquivocation(),
        makeEquivocation()])
      balance_source = makeBalanceSource(
        @[makeBalance(10.Gwei).withAssignedSlots(current_slot - 1),
          makeBalance(20.Gwei).withAssignedSlots(3.Epoch.start_slot + 1),
          makeBalance(30.Gwei).withAssignedSlots(2.Epoch.start_slot + 4),
          makeBalance(40.Gwei).withAssignedSlots(
            1.Epoch.start_slot + 2,
            2.Epoch.start_slot + 2,
            3.Epoch.start_slot + 1),
          makeBalance(50.Gwei).withAssignedSlots(
            1.Epoch.start_slot + 2,
            2.Epoch.start_slot + 6,
            3.Epoch.start_slot + 0)],
        3.Epoch)
      res = backend.get_ancestor_support_by_slot(
        balance_source, chain[^1], chain[0].bid, current_slot)
    check:
      res.lenu64 == current_slot - prev_epoch_start + 2

      res[0].support == 0.Gwei
      res[1].support == 10.Gwei
      res[current_slot - (3.Epoch.start_slot + 1)].support == 20.Gwei
      res[current_slot - (2.Epoch.start_slot + 4)].support == 30.Gwei

      res[current_slot - (3.Epoch.start_slot + 1)].adversarial == 40.Gwei
      res[current_slot - (3.Epoch.start_slot + 0)].adversarial == 50.Gwei
      res[current_slot - (2.Epoch.start_slot + 6)].adversarial == 50.Gwei
      res[current_slot - (2.Epoch.start_slot + 2)].adversarial == 40.Gwei

      res[0].total_support == 0.Gwei
      res[1].total_support == 10.Gwei
      res[current_slot - (3.Epoch.start_slot + 1)].total_support == 30.Gwei
      res[current_slot - (2.Epoch.start_slot + 4)].total_support == 60.Gwei
      res[^1].total_support == 60.Gwei

      res[0].total_adversarial == 0.Gwei
      res[1].total_adversarial == 0.Gwei
      res[current_slot - (3.Epoch.start_slot + 1)].total_adversarial == 40.Gwei
      res[current_slot - 3.Epoch.start_slot].total_adversarial == 90.Gwei
      res[^1].total_adversarial == 90.Gwei

  test "Non-canonical, single vote":
    let
      current_slot = 3.Epoch.start_slot + 3
      prev_epoch_start = 2.Epoch.start_slot
      chain = makeFullChain(current_slot)
      fork_slot = 3.Epoch.start_slot
      head2 = BlockRef(
        bid: BlockId(slot: fork_slot + 1, root: makeRoot(200)),
        parent: chain[distinctBase(fork_slot)])
      backend = makeBackend(@[
        makeVote(head2.bid.root, fork_slot + 1)])
      balance_source = makeBalanceSource(
        @[makeBalance(10.Gwei).withAssignedSlots(fork_slot + 1)],
        3.Epoch)
      res = backend.get_ancestor_support_by_slot(
        balance_source, @[chain[^1], head2],
        chain[^1], chain[0].bid, current_slot)
    check:
      res.lenu64 == current_slot - prev_epoch_start + 2
      res[current_slot - fork_slot].total_support == 10.Gwei
      res[^1].total_support == 10.Gwei

  test "Non-canonical, deep fork":
    let
      current_slot = 3.Epoch.start_slot + 3
      prev_epoch_start = 2.Epoch.start_slot
      chain = makeFullChain(current_slot)
      fork_slot = 2.Epoch.start_slot + 4
      fork_blck = BlockRef(
        bid: BlockId(slot: fork_slot + 1, root: makeRoot(200)),
        parent: chain[distinctBase(fork_slot)])
      head2 = BlockRef(
        bid: BlockId(slot: fork_slot + 2, root: makeRoot(201)),
        parent: fork_blck)
      backend = makeBackend(@[
        makeVote(head2.bid.root, fork_slot + 2),
        makeVote(fork_blck.bid.root, fork_slot + 1)])
      balance_source = makeBalanceSource(
        @[makeBalance(10.Gwei).withAssignedSlots(fork_slot + 2),
          makeBalance(20.Gwei).withAssignedSlots(fork_slot + 1)],
        3.Epoch)
      res = backend.get_ancestor_support_by_slot(
        balance_source, @[chain[^1], head2],
        chain[^1], chain[0].bid, current_slot)
    check:
      res.lenu64 == current_slot - prev_epoch_start + 2
      res[current_slot - fork_slot].total_support == 30.Gwei
      res[^1].total_support == 30.Gwei

  test "Non-canonical, three forks":
    let
      current_slot = 3.Epoch.start_slot + 3
      prev_epoch_start = 2.Epoch.start_slot
      chain = makeFullChain(current_slot)
      fork_slot = 3.Epoch.start_slot
      head2 = BlockRef(
        bid: BlockId(slot: fork_slot + 1, root: makeRoot(200)),
        parent: chain[distinctBase(fork_slot)])
      head3 = BlockRef(
        bid: BlockId(slot: fork_slot + 1, root: makeRoot(201)),
        parent: chain[distinctBase(fork_slot)])
      head4 = BlockRef(
        bid: BlockId(slot: fork_slot + 2, root: makeRoot(202)),
        parent: head2)
      backend = makeBackend(@[
        makeVote(head2.bid.root, fork_slot + 1),
        makeVote(head3.bid.root, fork_slot + 1),
        makeVote(head4.bid.root, fork_slot + 2)])
      balance_source = makeBalanceSource(
        @[makeBalance(10.Gwei).withAssignedSlots(fork_slot + 1),
          makeBalance(20.Gwei).withAssignedSlots(fork_slot + 1),
          makeBalance(30.Gwei).withAssignedSlots(fork_slot + 2)],
        3.Epoch)
      res = backend.get_ancestor_support_by_slot(
        balance_source, @[chain[^1], head2, head3, head4],
        chain[^1], chain[0].bid, current_slot)
    check:
      res.lenu64 == current_slot - prev_epoch_start + 2
      res[current_slot - fork_slot].total_support == 60.Gwei
      res[^1].total_support == 60.Gwei

  test "Non-canonical, mixed with canonical":
    let
      current_slot = 3.Epoch.start_slot + 3
      prev_epoch_start = 2.Epoch.start_slot
      chain = makeFullChain(current_slot)
      fork_slot = 3.Epoch.start_slot
      head2 = BlockRef(
        bid: BlockId(slot: fork_slot + 1, root: makeRoot(200)),
        parent: chain[distinctBase(fork_slot)])
      backend = makeBackend(@[
        chain.makeVote(fork_slot + 1),
        makeVote(head2.bid.root, fork_slot + 1)])
      balance_source = makeBalanceSource(
        @[makeBalance(10.Gwei).withAssignedSlots(fork_slot + 1),
          makeBalance(20.Gwei).withAssignedSlots(fork_slot + 1)],
        3.Epoch)
      res = backend.get_ancestor_support_by_slot(
        balance_source, @[chain[^1], head2],
        chain[^1], chain[0].bid, current_slot)
    check:
      res.lenu64 == current_slot - prev_epoch_start + 2
      res[current_slot - (fork_slot + 1)].support == 10.Gwei
      res[current_slot - (fork_slot + 0)].total_support == 30.Gwei
      res[^1].total_support == 30.Gwei

  test "Non-canonical, fork before range":
    let
      current_slot = 3.Epoch.start_slot + 3
      prev_epoch_start = 2.Epoch.start_slot
      chain = makeFullChain(current_slot)
      head2 = BlockRef(
        bid: BlockId(
          slot: prev_epoch_start + 1, root: makeRoot(200)),
        parent: chain[distinctBase(prev_epoch_start) - 2])
      backend = makeBackend(@[makeVote(head2.bid.root, prev_epoch_start + 1)])
      balance_source = makeBalanceSource(
        @[makeBalance(10.Gwei).withAssignedSlots(prev_epoch_start + 1)],
        3.Epoch)
      res = backend.get_ancestor_support_by_slot(
        balance_source, @[chain[^1], head2],
        chain[^1], chain[0].bid, current_slot)
    check:
      res.lenu64 == current_slot - prev_epoch_start + 2
      res[^1].total_support == 0.Gwei

  test "assign_shufflings replaces duties":
    var dst = makeBalanceSource(
      @[makeBalance(10.Gwei).withAssignedSlots(
          3.Epoch.start_slot + 1,
          2.Epoch.start_slot + 4,
          1.Epoch.start_slot + 2)],
      3.Epoch)
    let src = makeBalanceSource(
      @[makeBalance(10.Gwei).withAssignedSlots(
          3.Epoch.start_slot + 3,
          2.Epoch.start_slot + 2,
          1.Epoch.start_slot + 5)],
      3.Epoch)
    dst.assign_shufflings(src)
    check toSeq(dst.assigned_slots(0.ValidatorIndex)) == @[
      3.Epoch.start_slot + 3,
      2.Epoch.start_slot + 2,
      1.Epoch.start_slot + 5]

  test "assign_shufflings dst longer than src":
    var dst = makeBalanceSource(
      @[makeBalance(10.Gwei).withAssignedSlots(
          3.Epoch.start_slot + 1,
          2.Epoch.start_slot + 4,
          1.Epoch.start_slot + 2),
        makeBalance(20.Gwei).withAssignedSlots(
          3.Epoch.start_slot + 3,
          2.Epoch.start_slot + 2,
          1.Epoch.start_slot + 5)],
      3.Epoch)
    let src = makeBalanceSource(
      @[makeBalance(10.Gwei).withAssignedSlots(
          3.Epoch.start_slot + 5,
          2.Epoch.start_slot + 1,
          1.Epoch.start_slot + 7)],
      3.Epoch)
    dst.assign_shufflings(src)
    check:
      toSeq(dst.assigned_slots(0.ValidatorIndex)) == @[
        3.Epoch.start_slot + 5,
        2.Epoch.start_slot + 1,
        1.Epoch.start_slot + 7]
      dst.assigned_slots(1.ValidatorIndex).countIt(true) == 0

suite "get_current_target_info":
  func makeValidator(eb: Gwei, slashed = false, active = true): Validator =
    Validator(
      effective_balance: eb,
      slashed: slashed,
      activation_epoch: 0.Epoch,
      exit_epoch: if active: FAR_FUTURE_EPOCH else: 0.Epoch)

  func get_current_target_info(
      self: ForkChoiceBackend, blck: BlockRef, heads: seq[BlockRef],
      validators: openArray[Validator], current_slot: Slot
  ): tuple[info: CurrentTargetInfo, assigned_slots: seq[Opt[Slot]]] =
    let
      roots = blck.all_current_target_descendants(heads, current_slot)
      state = ForkedHashedBeaconState.new(
        (ref phase0.BeaconState)(slot: current_slot)[])
    withState(state[]):
      when consensusFork < ConsensusFork.Izar:
        for validator in validators:
          doAssert forkyState.data.validators.add(validator)
    var cache: StateCache
    let shufflingRef = ShufflingRef.init(state[], cache, current_slot.epoch)
    result.info = self.get_current_target_info(
      roots, shufflingRef, state[].validators, current_slot)
    result.assigned_slots.setLen(validators.len)
    for slot in current_slot.epoch.slots:
      for committee_index in get_committee_indices(shufflingRef):
        for _, val in shufflingRef.get_beacon_committee(slot, committee_index):
          doAssert val < validators.lenu64
          result.assigned_slots[val].ok slot

  func singleVoterInfo(
      validator: Validator, vote_slot: Slot): CurrentTargetInfo =
    let
      current_slot = 3.Epoch.start_slot + 3
      chain = makeFullChain(current_slot)
      heads = @[chain[^1]]
      backend = makeBackend(@[chain.makeVote(vote_slot)])
    backend.get_current_target_info(
      chain[^1], heads, @[validator], current_slot).info

  test "Basic support":
    let info = singleVoterInfo(
      makeValidator(10.Gwei), 3.Epoch.start_slot + 1)
    check:
      info.total_active_balance == 10.Gwei
      info.total_support == 10.Gwei
      info.total_adversarial == 0.Gwei

  test "Vote for target at epoch start":
    let info = singleVoterInfo(
      makeValidator(10.Gwei), 3.Epoch.start_slot)
    check:
      info.total_active_balance == 10.Gwei
      info.total_support == 10.Gwei
      info.total_adversarial == 0.Gwei

  test "Slashed excluded":
    let info = singleVoterInfo(
      makeValidator(10.Gwei, slashed = true), 3.Epoch.start_slot + 1)
    check:
      info.total_active_balance == 10.Gwei
      info.total_support == 0.Gwei
      info.total_adversarial == 0.Gwei

  test "Inactive excluded":
    let info = singleVoterInfo(
      makeValidator(10.Gwei, active = false), 3.Epoch.start_slot + 1)
    check:
      info.total_active_balance == 0.Gwei
      info.total_support == 0.Gwei
      info.total_adversarial == 0.Gwei

  test "Vote in previous epoch":
    let info = singleVoterInfo(
      makeValidator(10.Gwei), 2.Epoch.start_slot + 4)
    check:
      info.total_active_balance == 10.Gwei
      info.total_support == 0.Gwei
      info.total_adversarial == 0.Gwei

  test "Equivocating excluded":
    for slot_in_epoch in 0'u64 ..< SLOTS_PER_EPOCH:
      let
        current_slot = 3.Epoch.start_slot + slot_in_epoch
        chain = makeFullChain(current_slot)
        heads = @[chain[^1]]
        backend = makeBackend(@[makeEquivocation()])
        (info, assigned_slots) = backend.get_current_target_info(
          chain[^1], heads, @[makeValidator(10.Gwei)], current_slot)
      check:
        info.total_active_balance == 10.Gwei
        info.total_support == 0.Gwei
      if assigned_slots[0].get < current_slot:
        check info.total_adversarial == 10.Gwei
      else:
        check info.total_adversarial == 0.Gwei

  test "Vote for unknown block":
    let
      current_slot = 3.Epoch.start_slot + 3
      target_slot = current_slot.epoch.start_slot
      chain = makeFullChain(current_slot)
      heads = @[chain[^1]]
      backend = makeBackend(@[makeVote(makeRoot(255), target_slot + 1)])
      (info, _) = backend.get_current_target_info(
        chain[^1], heads, @[makeValidator(10.Gwei)], current_slot)
    check:
      info.total_active_balance == 10.Gwei
      info.total_support == 0.Gwei
      info.total_adversarial == 0.Gwei

  test "Multiple voters":
    let
      current_slot = 3.Epoch.start_slot + 4
      target_slot = current_slot.epoch.start_slot
      chain = makeFullChain(current_slot)
      heads = @[chain[^1]]
      validators = @[
        makeValidator(10.Gwei),
        makeValidator(20.Gwei),
        makeValidator(30.Gwei)]
      backend = makeBackend(@[
        chain.makeVote(target_slot + 1),
        chain.makeVote(target_slot + 2),
        chain.makeVote(target_slot + 3)])
      (info, _) = backend.get_current_target_info(
        chain[^1], heads, validators, current_slot)
    check:
      info.total_active_balance == 60.Gwei
      info.total_support == 60.Gwei
      info.total_adversarial == 0.Gwei

  test "Multiple heads":
    let
      current_slot = 3.Epoch.start_slot + 3
      target_slot = current_slot.epoch.start_slot
      chain = makeFullChain(current_slot)
      target = chain[distinctBase(target_slot)]
      head1 = makeBlock(target_slot + 1, target)
      head2 = makeBlock(target_slot + 2, target)
      heads = @[head1, head2]
      validators = @[
        makeValidator(10.Gwei),
        makeValidator(20.Gwei)]
      backend = makeBackend(@[
        makeVote(head1.root, target_slot + 1),
        makeVote(head2.root, target_slot + 2)])
      (info, _) = backend.get_current_target_info(
        target, heads, validators, current_slot)
    check:
      info.total_active_balance == 30.Gwei
      info.total_support == 30.Gwei
      info.total_adversarial == 0.Gwei

  test "Empty votes":
    let
      current_slot = 3.Epoch.start_slot + 3
      chain = makeFullChain(current_slot)
      heads = @[chain[^1]]
      backend = makeBackend(newSeq[VoteTracker]())
      (info, _) = backend.get_current_target_info(
        chain[^1], heads, newSeq[Validator](), current_slot)
    check:
      info.total_active_balance == 0.Gwei
      info.total_support == 0.Gwei
      info.total_adversarial == 0.Gwei

  test "Gap at epoch start":
    let
      current_slot = 3.Epoch.start_slot + 3
      target_slot = current_slot.epoch.start_slot
      chain = makeChain(
        toSeq(0.Slot .. target_slot - 1) &
        toSeq(target_slot + 1 .. current_slot))
      target = chain[distinctBase(target_slot) - 1]
      heads = @[chain[^1]]
      validators = @[
        makeValidator(10.Gwei),
        makeValidator(20.Gwei)]
      backend = makeBackend(@[
        makeVote(chain[distinctBase(target_slot)].bid.root, target_slot + 1),
        makeVote(chain[^1].bid.root, current_slot - 1)])
      (info, _) = backend.get_current_target_info(
        chain[^1], heads, validators, current_slot)
    check:
      target.slot == target_slot - 1
      info.total_active_balance == 30.Gwei
      info.total_support == 30.Gwei
      info.total_adversarial == 0.Gwei

  test "Mixed":
    let validators = @[
      #[0]# makeValidator(10.Gwei),
      #[1]# makeValidator(20.Gwei, slashed = true),
      #[2]# makeValidator(30.Gwei, active = false),
      #[3]# makeValidator(40.Gwei),
      #[4]# makeValidator(50.Gwei),
      #[5]# makeValidator(60.Gwei),
      #[6]# makeValidator(70.Gwei)]
    for slot_in_epoch in 3'u64 ..< SLOTS_PER_EPOCH:
      let
        current_slot = 3.Epoch.start_slot + slot_in_epoch
        target_slot = current_slot.epoch.start_slot
        chain = makeFullChain(current_slot)
        target = chain[distinctBase(target_slot)]
        head2 = makeBlock(target_slot + 1, target)
        heads = @[chain[^1], head2]
        backend = makeBackend(@[
          #[0]# chain.makeVote(target_slot + 1),
          #[1]# chain.makeVote(target_slot + 2),
          #[2]# chain.makeVote(target_slot + 1),
          #[3]# makeEquivocation(),
          #[4]# chain.makeVote(2.Epoch.start_slot + 4),
          #[5]# makeVote(makeRoot(255), target_slot + 1),
          #[6]# makeVote(head2.root, target_slot + 1)])
        (info, assigned_slots) = backend.get_current_target_info(
          chain[^1], heads, validators, current_slot)
      check:
        info.total_active_balance == 250.Gwei
        info.total_support == 80.Gwei
      if assigned_slots[3].get < current_slot:
        check info.total_adversarial == 40.Gwei
      else:
        check info.total_adversarial == 0.Gwei
