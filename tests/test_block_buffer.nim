# beacon_chain
# Copyright (c) 2025-2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [].}
{.used.}

import
  unittest2,
  ../beacon_chain/spec/datatypes/constants,
  ../beacon_chain/spec/forks,
  ../beacon_chain/consensus_object_pools/block_pools_types,
  ../beacon_chain/sync/[block_buffer, sync_range, sync_response]

type SlotRange = object
  slota, slotb: Slot

func init(t: typedesc[SlotRange], a, b: Slot): SlotRange =
  SlotRange(slota: a, slotb: b)

iterator items(srange: SlotRange): Slot =
  if srange.slota <= srange.slotb:
    for slot in countup(uint64(srange.slota), uint64(srange.slotb)):
      yield Slot(slot)
  else:
    for slot in countdown(uint64(srange.slota), uint64(srange.slotb)):
      yield Slot(slot)

proc createRoot(i: int): Eth2Digest =
  var res = Eth2Digest()
  res.data[0] = byte(i and 255)
  res

proc createBlock(slot: Slot, root, parent_root: Eth2Digest): SyncResponseItem =
  SyncResponseItem.init(
    newClone ForkedSignedBeaconBlock.init(
      deneb.SignedBeaconBlock(
        message: deneb.BeaconBlock(slot: slot, parent_root: parent_root), root: root
      )
    ),
    nil,
  )

suite "BlocksRangeBuffer test suite":
  test "Range overlap test [forward and backward]":
    const TestVectors = [
      (Slot(96), 3'u64, true), # Strictly inside the buffer
      (Slot(95), 6'u64, true), # Exact buffer range
      (Slot(94), 8'u64, true), # Covers the buffer
      (Slot(93), 4'u64, true), # Partial overlap below
      (Slot(99), 4'u64, true), # Partial overlap above
      (Slot(93), 3'u64, true), # Touches the lower boundary
      (Slot(100), 3'u64, true), # Touches the upper boundary
      (Slot(95), 1'u64, true),
      (Slot(100), 1'u64, true),
      (Slot(93), 2'u64, false), # Entirely below
      (Slot(101), 2'u64, false), # Entirely above
    ]
    for direction in [SyncQueueKind.Forward, SyncQueueKind.Backward]:
      var buffer = BlocksRangeBuffer.init(direction)
      for vector in TestVectors:
        check not buffer.contains(SyncRange.init(vector[0], vector[1]))

      let slots =
        case direction
        of SyncQueueKind.Forward:
          SlotRange.init(Slot(95), Slot(100))
        of SyncQueueKind.Backward:
          SlotRange.init(Slot(100), Slot(95))
      for slot in slots:
        check buffer
          .add(createBlock(slot, createRoot(int(slot)), createRoot(int(slot) - 1)))
          .isOk()

      for vector in TestVectors:
        check buffer.contains(SyncRange.init(vector[0], vector[1])) == vector[2]

  test "Single block range overlap test [forward and backward]":
    for direction in [SyncQueueKind.Forward, SyncQueueKind.Backward]:
      var buffer = BlocksRangeBuffer.init(direction)
      check buffer.add(createBlock(Slot(100), createRoot(1), createRoot(0))).isOk()
      check:
        SyncRange.init(Slot(100), 1'u64) in buffer
        SyncRange.init(Slot(99), 3'u64) in buffer
        SyncRange.init(Slot(99), 1'u64) notin buffer
        SyncRange.init(Slot(101), 1'u64) notin buffer

  test "Range overlap includes skipped slots [forward and backward]":
    for direction in [SyncQueueKind.Forward, SyncQueueKind.Backward]:
      var buffer = BlocksRangeBuffer.init(direction)
      let
        lower = createBlock(Slot(95), createRoot(1), createRoot(0))
        upper = createBlock(Slot(100), createRoot(2), createRoot(1))
      case direction
      of SyncQueueKind.Forward:
        check buffer.add(lower).isOk()
        check buffer.add(upper).isOk()
      of SyncQueueKind.Backward:
        check buffer.add(upper).isOk()
        check buffer.add(lower).isOk()
      check:
        buffer[Slot(97)].isNone()
        SyncRange.init(Slot(97), 1'u64) in buffer

  test "Overlapping backward rewind preserves newer blocks":
    var buffer = BlocksRangeBuffer.init(SyncQueueKind.Backward)
    for slot in SlotRange.init(Slot(100), Slot(95)):
      check buffer
        .add(createBlock(slot, createRoot(int(slot)), createRoot(int(slot) - 1)))
        .isOk()

    let request = SyncRange.init(Slot(96), 3'u64)
    if request in buffer:
      buffer.invalidate(request.last_slot())
    else:
      buffer.reset()

    check len(buffer) == 2
    if len(buffer) == 2:
      check:
        buffer.startSlot() == Slot(100)
        buffer.lastSlot() == Slot(99)
        buffer[Slot(100)].isSome()
        buffer[Slot(99)].isSome()
        buffer[Slot(98)].isNone()

  test "Add and query blocks test [forward]":
    var buffer = BlocksRangeBuffer.init(SyncQueueKind.Forward)
    const TestChain = [
      (Slot(1923340), createRoot(1), createRoot(0)),
      (Slot(1923341), createRoot(2), createRoot(1)),
      (Slot(1923342), createRoot(3), createRoot(2)),
      (Slot(1923345), createRoot(4), createRoot(3)),
      (Slot(1923350), createRoot(5), createRoot(4)),
    ]
    for vector in TestChain:
      check buffer.add(createBlock(vector[0], vector[1], vector[2])).isOk()
    for slot in SlotRange.init(Slot(1923330), Slot(1923339)):
      check buffer[slot].isNone() == true
    check:
      buffer[GENESIS_SLOT].isNone() == true
      buffer[Slot(1923340)].isNone() == false
      buffer[Slot(1923340)].get().signedBlock[].slot == Slot(1923340)
      buffer[Slot(1923341)].isNone() == false
      buffer[Slot(1923341)].get().signedBlock[].slot == Slot(1923341)
      buffer[Slot(1923342)].isNone() == false
      buffer[Slot(1923342)].get().signedBlock[].slot == Slot(1923342)
      buffer[Slot(1923343)].isNone() == true
      buffer[Slot(1923344)].isNone() == true
      buffer[Slot(1923345)].isNone() == false
      buffer[Slot(1923345)].get().signedBlock[].slot == Slot(1923345)
      buffer[Slot(1923346)].isNone() == true
      buffer[Slot(1923347)].isNone() == true
      buffer[Slot(1923348)].isNone() == true
      buffer[Slot(1923349)].isNone() == true
      buffer[Slot(1923350)].isNone() == false
      buffer[Slot(1923350)].get().signedBlock[].slot == Slot(1923350)
      buffer[Slot(1923351)].isNone() == true
      buffer[FAR_FUTURE_SLOT].isNone() == true

  test "Add and query blocks test [backward]":
    var buffer = BlocksRangeBuffer.init(SyncQueueKind.Backward)
    const TestChain = [
      (Slot(1923340), createRoot(5), createRoot(4)),
      (Slot(1923339), createRoot(4), createRoot(3)),
      (Slot(1923338), createRoot(3), createRoot(2)),
      (Slot(1923335), createRoot(2), createRoot(1)),
      (Slot(1923330), createRoot(1), createRoot(0)),
    ]
    for vector in TestChain:
      let res = buffer.add(createBlock(vector[0], vector[1], vector[2]))
      check res.isOk() == true
    for slot in SlotRange.init(Slot(1923350), Slot(1923341)):
      check buffer[slot].isNone() == true
    check:
      buffer[FAR_FUTURE_SLOT].isNone() == true
      buffer[Slot(1923340)].isNone() == false
      buffer[Slot(1923340)].get().signedBlock[].slot == Slot(1923340)
      buffer[Slot(1923339)].isNone() == false
      buffer[Slot(1923339)].get().signedBlock[].slot == Slot(1923339)
      buffer[Slot(1923338)].isNone() == false
      buffer[Slot(1923338)].get().signedBlock[].slot == Slot(1923338)
      buffer[Slot(1923337)].isNone() == true
      buffer[Slot(1923336)].isNone() == true
      buffer[Slot(1923335)].isNone() == false
      buffer[Slot(1923335)].get().signedBlock[].slot == Slot(1923335)
      buffer[Slot(1923334)].isNone() == true
      buffer[Slot(1923333)].isNone() == true
      buffer[Slot(1923332)].isNone() == true
      buffer[Slot(1923331)].isNone() == true
      buffer[Slot(1923330)].isNone() == false
      buffer[Slot(1923330)].get().signedBlock[].slot == Slot(1923330)
      buffer[Slot(1923329)].isNone() == true
      buffer[GENESIS_SLOT].isNone() == true

  test "Block insertion test [forward]":
    var buffer = BlocksRangeBuffer.init(SyncQueueKind.Forward)
    const TestChain = [
      (Slot(1923340), createRoot(1), createRoot(0)),
      (Slot(1923341), createRoot(2), createRoot(1)),
      (Slot(1923342), createRoot(3), createRoot(2)),
      (Slot(1923345), createRoot(4), createRoot(3)),
      (Slot(1923350), createRoot(5), createRoot(4)),
    ]
    for vector in TestChain:
      check buffer.add(createBlock(vector[0], vector[1], vector[2])).isOk()

    check:
      len(buffer) == 11

    let r1 = buffer.add(createBlock(Slot(1923350), createRoot(6), createRoot(0)))
    check:
      r1.isErr() == true
      r1.error == VerifierError.MissingParent

    let r2 = buffer.add(createBlock(Slot(1923350), createRoot(7), createRoot(4)))
    check:
      r2.isOk() == true
      buffer[Slot(1923350)].get().signedBlock[].root == createRoot(7)
      len(buffer) == 11

    let r3 = buffer.add(createBlock(Slot(1923349), createRoot(8), createRoot(3)))
    check:
      r3.isErr() == true
      r3.error == VerifierError.MissingParent

    let r4 = buffer.add(createBlock(Slot(1923349), createRoot(8), createRoot(4)))
    check:
      r4.isOk() == true
      buffer[Slot(1923350)].isNone() == true
      buffer[Slot(1923349)].get().signedBlock[].root == createRoot(8)
      len(buffer) == 10

    let r5 = buffer.add(createBlock(Slot(1923346), createRoot(9), createRoot(2)))
    check:
      r5.isErr() == true
      r5.error == VerifierError.MissingParent

    let r6 = buffer.add(createBlock(Slot(1923346), createRoot(9), createRoot(4)))
    check r6.isOk() == true
    for slot in SlotRange.init(Slot(1923350), Slot(1923347)):
      check buffer[slot].isNone() == true
    check:
      buffer[Slot(1923346)].get().signedBlock[].root == createRoot(9)
      len(buffer) == 7

    let r7 = buffer.add(createBlock(Slot(1923345), createRoot(10), createRoot(3)))
    check r7.isOk() == true
    for slot in SlotRange.init(Slot(1923350), Slot(1923346)):
      check buffer[slot].isNone() == true
    check:
      buffer[Slot(1923345)].get().signedBlock[].root == createRoot(10)
      len(buffer) == 6

    let r8 = buffer.add(createBlock(Slot(1923345), createRoot(11), createRoot(3)))
    check r8.isOk() == true
    for slot in SlotRange.init(Slot(1923350), Slot(1923346)):
      check buffer[slot].isNone() == true
    check:
      buffer[Slot(1923345)].get().signedBlock[].root == createRoot(11)
      len(buffer) == 6

    let r9 = buffer.add(createBlock(Slot(1923344), createRoot(12), createRoot(3)))
    check r9.isOk() == true
    for slot in SlotRange.init(Slot(1923350), Slot(1923345)):
      check buffer[slot].isNone() == true
    check:
      buffer[Slot(1923344)].get().signedBlock[].root == createRoot(12)
      len(buffer) == 5

    let r10 = buffer.add(createBlock(Slot(1923343), createRoot(13), createRoot(3)))
    check r10.isOk() == true
    for slot in SlotRange.init(Slot(1923350), Slot(1923344)):
      check buffer[slot].isNone() == true
    check:
      buffer[Slot(1923343)].get().signedBlock[].root == createRoot(13)
      len(buffer) == 4

    let r11 = buffer.add(createBlock(Slot(1923342), createRoot(14), createRoot(2)))
    check r11.isOk() == true
    for slot in SlotRange.init(Slot(1923350), Slot(1923343)):
      check buffer[slot].isNone() == true
    check:
      buffer[Slot(1923342)].get().signedBlock[].root == createRoot(14)
      len(buffer) == 3

    let r12 = buffer.add(createBlock(Slot(1923341), createRoot(15), createRoot(1)))
    check r12.isOk() == true
    for slot in SlotRange.init(Slot(1923350), Slot(1923342)):
      check buffer[slot].isNone() == true
    check:
      buffer[Slot(1923341)].get().signedBlock[].root == createRoot(15)
      len(buffer) == 2

    let r13 = buffer.add(createBlock(Slot(1923340), createRoot(16), createRoot(0)))
    check r13.isOk() == true
    for slot in SlotRange.init(Slot(1923350), Slot(1923341)):
      check buffer[slot].isNone() == true
    check:
      buffer[Slot(1923340)].get().signedBlock[].root == createRoot(16)
      len(buffer) == 1

    let r14 = buffer.add(createBlock(Slot(1923339), createRoot(17), createRoot(0)))
    check r14.isOk() == true
    for slot in SlotRange.init(Slot(1923350), Slot(1923340)):
      check buffer[slot].isNone() == true
    check:
      buffer[Slot(1923339)].get().signedBlock[].root == createRoot(17)
      len(buffer) == 1

    let r15 = buffer.add(createBlock(Slot(1923335), createRoot(18), createRoot(0)))
    check r15.isOk() == true
    for slot in SlotRange.init(Slot(1923350), Slot(1923336)):
      check buffer[slot].isNone() == true
    check:
      buffer[Slot(1923335)].get().signedBlock[].root == createRoot(18)
      len(buffer) == 1

    let r16 = buffer.add(createBlock(Slot(1923330), createRoot(19), createRoot(0)))
    check r16.isOk() == true
    for slot in SlotRange.init(Slot(1923350), Slot(1923331)):
      check buffer[slot].isNone() == true
    check:
      buffer[Slot(1923330)].get().signedBlock[].root == createRoot(19)
      len(buffer) == 1

    let r17 = buffer.add(createBlock(Slot(1923329), createRoot(20), createRoot(0)))
    check:
      r17.isOk()
      len(buffer) == 1
      buffer[Slot(1923329)].get().signedBlock[].root == createRoot(20)

  test "Block insertion test [backward]":
    var buffer = BlocksRangeBuffer.init(SyncQueueKind.Backward)
    const TestChain = [
      (Slot(1923340), createRoot(5), createRoot(4)),
      (Slot(1923339), createRoot(4), createRoot(3)),
      (Slot(1923338), createRoot(3), createRoot(2)),
      (Slot(1923335), createRoot(2), createRoot(1)),
      (Slot(1923330), createRoot(1), createRoot(0)),
    ]
    for vector in TestChain:
      check buffer.add(createBlock(vector[0], vector[1], vector[2])).isOk()

    check:
      len(buffer) == 11

    let r1 = buffer.add(createBlock(Slot(1923330), createRoot(6), createRoot(0)))
    check:
      r1.isErr() == true
      r1.error == VerifierError.MissingParent

    let r2 = buffer.add(createBlock(Slot(1923330), createRoot(1), createRoot(10)))
    check:
      r2.isOk() == true
      buffer[Slot(1923330)].get().signedBlock[].root == createRoot(1)
      len(buffer) == 11

    let r3 = buffer.add(createBlock(Slot(1923331), createRoot(8), createRoot(3)))
    check:
      r3.isErr() == true
      r3.error == VerifierError.MissingParent

    let r4 = buffer.add(createBlock(Slot(1923331), createRoot(1), createRoot(11)))
    check:
      r4.isOk() == true
      buffer[Slot(1923330)].isNone() == true
      buffer[Slot(1923331)].get().signedBlock[].root == createRoot(1)
      len(buffer) == 10

    let r5 = buffer.add(createBlock(Slot(1923334), createRoot(9), createRoot(2)))
    check:
      r5.isErr() == true
      r5.error == VerifierError.MissingParent

    let r6 = buffer.add(createBlock(Slot(1923334), createRoot(1), createRoot(12)))
    check r6.isOk() == true
    for slot in SlotRange.init(Slot(1923330), Slot(1923333)):
      check buffer[slot].isNone() == true
    check:
      buffer[Slot(1923334)].get().signedBlock[].root == createRoot(1)
      len(buffer) == 7

    let r7 = buffer.add(createBlock(Slot(1923335), createRoot(2), createRoot(13)))
    check r7.isOk() == true
    for slot in SlotRange.init(Slot(1923330), Slot(1923334)):
      check buffer[slot].isNone() == true
    check:
      buffer[Slot(1923335)].get().signedBlock[].root == createRoot(2)
      len(buffer) == 6

    let r8 = buffer.add(createBlock(Slot(1923335), createRoot(2), createRoot(14)))
    check r8.isOk() == true
    for slot in SlotRange.init(Slot(1923330), Slot(1923334)):
      check buffer[slot].isNone() == true
    check:
      buffer[Slot(1923335)].get().signedBlock[].root == createRoot(2)
      len(buffer) == 6

    let r9 = buffer.add(createBlock(Slot(1923336), createRoot(2), createRoot(15)))
    check r9.isOk() == true
    for slot in SlotRange.init(Slot(1923330), Slot(1923335)):
      check buffer[slot].isNone() == true
    check:
      buffer[Slot(1923336)].get().signedBlock[].root == createRoot(2)
      len(buffer) == 5

    let r10 = buffer.add(createBlock(Slot(1923337), createRoot(2), createRoot(16)))
    check r10.isOk() == true
    for slot in SlotRange.init(Slot(1923330), Slot(1923336)):
      check buffer[slot].isNone() == true
    check:
      buffer[Slot(1923337)].get().signedBlock[].root == createRoot(2)
      len(buffer) == 4

    let r11 = buffer.add(createBlock(Slot(1923338), createRoot(3), createRoot(17)))
    check r11.isOk() == true
    for slot in SlotRange.init(Slot(1923330), Slot(1923337)):
      check buffer[slot].isNone() == true
    check:
      buffer[Slot(1923338)].get().signedBlock[].root == createRoot(3)
      len(buffer) == 3

    let r12 = buffer.add(createBlock(Slot(1923339), createRoot(4), createRoot(18)))
    check r12.isOk() == true
    for slot in SlotRange.init(Slot(1923330), Slot(1923338)):
      check buffer[slot].isNone() == true
    check:
      buffer[Slot(1923339)].get().signedBlock[].root == createRoot(4)
      len(buffer) == 2

    let r13 = buffer.add(createBlock(Slot(1923340), createRoot(16), createRoot(0)))
    check r13.isOk() == true
    for slot in SlotRange.init(Slot(1923330), Slot(1923339)):
      check buffer[slot].isNone() == true
    check:
      buffer[Slot(1923340)].get().signedBlock[].root == createRoot(16)
      len(buffer) == 1

    let r14 = buffer.add(createBlock(Slot(1923341), createRoot(17), createRoot(0)))
    check r14.isOk() == true
    for slot in SlotRange.init(Slot(1923330), Slot(1923340)):
      check buffer[slot].isNone() == true
    check:
      buffer[Slot(1923341)].get().signedBlock[].root == createRoot(17)
      len(buffer) == 1

    let r15 = buffer.add(createBlock(Slot(1923345), createRoot(18), createRoot(0)))
    check r15.isOk() == true
    for slot in SlotRange.init(Slot(1923330), Slot(1923344)):
      check buffer[slot].isNone() == true
    check:
      buffer[Slot(1923345)].get().signedBlock[].root == createRoot(18)
      len(buffer) == 1

    let r16 = buffer.add(createBlock(Slot(1923350), createRoot(19), createRoot(0)))
    check r16.isOk() == true
    for slot in SlotRange.init(Slot(1923330), Slot(1923349)):
      check buffer[slot].isNone() == true
    check:
      buffer[Slot(1923350)].get().signedBlock[].root == createRoot(19)
      len(buffer) == 1

    let r17 = buffer.add(createBlock(Slot(1923351), createRoot(20), createRoot(0)))
    check:
      r17.isOk()
      len(buffer) == 1
      buffer[Slot(1923351)].get().signedBlock[].root == createRoot(20)

  test "Buffer advance test [forward]":
    var buffer = BlocksRangeBuffer.init(SyncQueueKind.Forward)
    const TestChain = [
      (Slot(1923340), createRoot(1), createRoot(0)),
      (Slot(1923341), createRoot(2), createRoot(1)),
      (Slot(1923342), createRoot(3), createRoot(2)),
      (Slot(1923345), createRoot(4), createRoot(3)),
      (Slot(1923350), createRoot(5), createRoot(4)),
    ]
    const TestVectors = [
      (Slot(1923320), Slot(1923340), Slot(1923350), 11),
      (Slot(1923330), Slot(1923340), Slot(1923350), 11),
      (Slot(1923335), Slot(1923340), Slot(1923350), 11),
      (Slot(1923340), Slot(1923340), Slot(1923350), 11),
      (Slot(1923341), Slot(1923341), Slot(1923350), 10),
      (Slot(1923342), Slot(1923342), Slot(1923350), 9),
      (Slot(1923343), Slot(1923345), Slot(1923350), 6),
      (Slot(1923344), Slot(1923345), Slot(1923350), 6),
      (Slot(1923345), Slot(1923345), Slot(1923350), 6),
      (Slot(1923346), Slot(1923350), Slot(1923350), 1),
      (Slot(1923347), Slot(1923350), Slot(1923350), 1),
      (Slot(1923348), Slot(1923350), Slot(1923350), 1),
      (Slot(1923349), Slot(1923350), Slot(1923350), 1),
      (Slot(1923350), Slot(1923350), Slot(1923350), 1),
    ]
    for vector in TestChain:
      check buffer.add(createBlock(vector[0], vector[1], vector[2])).isOk()

    check:
      buffer.startSlot == Slot(1923340)
      buffer.lastSlot == Slot(1923350)
      len(buffer) == 11

    for vector in TestVectors:
      buffer.advance(vector[0])
      check:
        buffer.startSlot == vector[1]
        buffer.lastSlot == vector[2]
        len(buffer) == vector[3]

    buffer.advance(Slot(1923351))
    check:
      len(buffer) == 0

  test "Buffer advance test [backward]":
    var buffer = BlocksRangeBuffer.init(SyncQueueKind.Backward)
    const TestChain = [
      (Slot(1923340), createRoot(5), createRoot(4)),
      (Slot(1923339), createRoot(4), createRoot(3)),
      (Slot(1923338), createRoot(3), createRoot(2)),
      (Slot(1923335), createRoot(2), createRoot(1)),
      (Slot(1923330), createRoot(1), createRoot(0)),
    ]
    const TestVectors = [
      (Slot(1923360), Slot(1923340), Slot(1923330), 11),
      (Slot(1923350), Slot(1923340), Slot(1923330), 11),
      (Slot(1923345), Slot(1923340), Slot(1923330), 11),
      (Slot(1923340), Slot(1923340), Slot(1923330), 11),
      (Slot(1923339), Slot(1923339), Slot(1923330), 10),
      (Slot(1923338), Slot(1923338), Slot(1923330), 9),
      (Slot(1923337), Slot(1923335), Slot(1923330), 6),
      (Slot(1923336), Slot(1923335), Slot(1923330), 6),
      (Slot(1923335), Slot(1923335), Slot(1923330), 6),
      (Slot(1923334), Slot(1923330), Slot(1923330), 1),
      (Slot(1923333), Slot(1923330), Slot(1923330), 1),
      (Slot(1923332), Slot(1923330), Slot(1923330), 1),
      (Slot(1923331), Slot(1923330), Slot(1923330), 1),
      (Slot(1923330), Slot(1923330), Slot(1923330), 1),
    ]

    for vector in TestChain:
      check buffer.add(createBlock(vector[0], vector[1], vector[2])).isOk()

    check:
      buffer.startSlot == Slot(1923340)
      buffer.lastSlot == Slot(1923330)
      len(buffer) == 11

    for vector in TestVectors:
      buffer.advance(vector[0])
      check:
        buffer.startSlot == vector[1]
        buffer.lastSlot == vector[2]
        len(buffer) == vector[3]

    buffer.advance(Slot(1923329))
    check:
      len(buffer) == 0

  test "Buffer invalidate test [forward]":
    const TestChain = [
      (Slot(1923340), createRoot(1), createRoot(0)),
      (Slot(1923341), createRoot(2), createRoot(1)),
      (Slot(1923342), createRoot(3), createRoot(2)),
      (Slot(1923345), createRoot(4), createRoot(3)),
      (Slot(1923350), createRoot(5), createRoot(4)),
    ]
    const TestVectors = [
      (GENESIS_SLOT, GENESIS_SLOT, GENESIS_SLOT, 0),
      (Slot(1923339), GENESIS_SLOT, GENESIS_SLOT, 0),
      (Slot(1923340), GENESIS_SLOT, GENESIS_SLOT, 0),
      (Slot(1923341), Slot(1923340), Slot(1923340), 1),
      (Slot(1923342), Slot(1923340), Slot(1923341), 2),
      (Slot(1923343), Slot(1923340), Slot(1923342), 3),
      (Slot(1923344), Slot(1923340), Slot(1923342), 3),
      (Slot(1923345), Slot(1923340), Slot(1923342), 3),
      (Slot(1923346), Slot(1923340), Slot(1923345), 6),
      (Slot(1923347), Slot(1923340), Slot(1923345), 6),
      (Slot(1923348), Slot(1923340), Slot(1923345), 6),
      (Slot(1923349), Slot(1923340), Slot(1923345), 6),
      (Slot(1923350), Slot(1923340), Slot(1923345), 6),
      (Slot(1923351), Slot(1923340), Slot(1923350), 11),
    ]
    for vector in TestVectors:
      var buffer = BlocksRangeBuffer.init(SyncQueueKind.Forward)
      for blck in TestChain:
        check buffer.add(createBlock(blck[0], blck[1], blck[2])).isOk()

      check:
        buffer.startSlot == Slot(1923340)
        buffer.lastSlot == Slot(1923350)
        len(buffer) == 11

      buffer.invalidate(vector[0])
      check:
        len(buffer) == vector[3]
      if len(buffer) > 0:
        check:
          buffer.startSlot == vector[1]
          buffer.lastSlot == vector[2]

  test "Buffer invalidate test [backward]":
    const TestChain = [
      (Slot(1923340), createRoot(5), createRoot(4)),
      (Slot(1923339), createRoot(4), createRoot(3)),
      (Slot(1923338), createRoot(3), createRoot(2)),
      (Slot(1923335), createRoot(2), createRoot(1)),
      (Slot(1923330), createRoot(1), createRoot(0)),
    ]
    const TestVectors = [
      (FAR_FUTURE_SLOT, FAR_FUTURE_SLOT, FAR_FUTURE_SLOT, 0),
      (Slot(1923341), FAR_FUTURE_SLOT, FAR_FUTURE_SLOT, 0),
      (Slot(1923340), FAR_FUTURE_SLOT, FAR_FUTURE_SLOT, 0),
      (Slot(1923339), Slot(1923340), Slot(1923340), 1),
      (Slot(1923338), Slot(1923340), Slot(1923339), 2),
      (Slot(1923337), Slot(1923340), Slot(1923338), 3),
      (Slot(1923336), Slot(1923340), Slot(1923338), 3),
      (Slot(1923335), Slot(1923340), Slot(1923338), 3),
      (Slot(1923334), Slot(1923340), Slot(1923335), 6),
      (Slot(1923333), Slot(1923340), Slot(1923335), 6),
      (Slot(1923332), Slot(1923340), Slot(1923335), 6),
      (Slot(1923331), Slot(1923340), Slot(1923335), 6),
      (Slot(1923330), Slot(1923340), Slot(1923335), 6),
      (Slot(1923329), Slot(1923340), Slot(1923330), 11),
    ]
    for vector in TestVectors:
      var buffer = BlocksRangeBuffer.init(SyncQueueKind.Backward)
      for blck in TestChain:
        check buffer.add(createBlock(blck[0], blck[1], blck[2])).isOk()

      check:
        buffer.startSlot == Slot(1923340)
        buffer.lastSlot == Slot(1923330)
        len(buffer) == 11

      buffer.invalidate(vector[0])
      check:
        len(buffer) == vector[3]
      if len(buffer) > 0:
        check:
          buffer.startSlot == vector[1]
          buffer.lastSlot == vector[2]

  test "Range peek test [forward]":
    var buffer = BlocksRangeBuffer.init(SyncQueueKind.Forward)
    const TestChain = [
      (Slot(1923340), createRoot(1), createRoot(0)),
      (Slot(1923341), createRoot(2), createRoot(1)),
      (Slot(1923342), createRoot(3), createRoot(2)),
      (Slot(1923345), createRoot(4), createRoot(3)),
      (Slot(1923350), createRoot(5), createRoot(4)),
    ]
    const TestVectors = [
      (
        Slot(1923320),
        Slot(1923360),
        5,
        @[Slot(1923340), Slot(1923341), Slot(1923342), Slot(1923345), Slot(1923350)],
      ),
      (
        Slot(1923330),
        Slot(1923360),
        5,
        @[Slot(1923340), Slot(1923341), Slot(1923342), Slot(1923345), Slot(1923350)],
      ),
      (
        Slot(1923340),
        Slot(1923360),
        5,
        @[Slot(1923340), Slot(1923341), Slot(1923342), Slot(1923345), Slot(1923350)],
      ),
      (
        Slot(1923341),
        Slot(1923360),
        4,
        @[Slot(1923341), Slot(1923342), Slot(1923345), Slot(1923350)],
      ),
      (Slot(1923342), Slot(1923360), 3, @[Slot(1923342), Slot(1923345), Slot(1923350)]),
      (Slot(1923343), Slot(1923360), 2, @[Slot(1923345), Slot(1923350)]),
      (Slot(1923344), Slot(1923350), 2, @[Slot(1923345), Slot(1923350)]),
      (Slot(1923345), Slot(1923345), 1, @[Slot(1923345)]),
      (Slot(1923346), Slot(1923350), 1, @[Slot(1923350)]),
      (Slot(1923350), Slot(1923350), 1, @[Slot(1923350)]),
      (Slot(1923350), Slot(1923360), 1, @[Slot(1923350)]),
      (Slot(1923351), Slot(1923360), 0, default(seq[Slot])),
      (Slot(1923320), Slot(1923329), 0, default(seq[Slot])),
      (Slot(1923320), Slot(1923340), 1, @[Slot(1923340)]),
      (Slot(1923330), Slot(1923341), 2, @[Slot(1923340), Slot(1923341)]),
      (Slot(1923341), Slot(1923342), 2, @[Slot(1923341), Slot(1923342)]),
      (Slot(1923341), Slot(1923344), 2, @[Slot(1923341), Slot(1923342)]),
    ]
    for vector in TestChain:
      check buffer.add(createBlock(vector[0], vector[1], vector[2])).isOk()

    for vector in TestVectors:
      let
        count = int(vector[1] - vector[0] + 1)
        res = buffer.peekRange(SyncRange.init(vector[0], uint64(count)))
      check len(res) == vector[2]
      for i in 0 ..< len(vector[3]):
        check res[i].signedBlock[].slot == vector[3][i]

  test "Range peek test [backward]":
    var buffer = BlocksRangeBuffer.init(SyncQueueKind.Backward)
    const TestChain = [
      (Slot(1923340), createRoot(5), createRoot(4)),
      (Slot(1923339), createRoot(4), createRoot(3)),
      (Slot(1923338), createRoot(3), createRoot(2)),
      (Slot(1923335), createRoot(2), createRoot(1)),
      (Slot(1923330), createRoot(1), createRoot(0)),
    ]
    const TestVectors = [
      (
        Slot(1923320),
        Slot(1923360),
        5,
        @[Slot(1923330), Slot(1923335), Slot(1923338), Slot(1923339), Slot(1923340)],
      ),
      (
        Slot(1923330),
        Slot(1923360),
        5,
        @[Slot(1923330), Slot(1923335), Slot(1923338), Slot(1923339), Slot(1923340)],
      ),
      (
        Slot(1923330),
        Slot(1923360),
        5,
        @[Slot(1923330), Slot(1923335), Slot(1923338), Slot(1923339), Slot(1923340)],
      ),
      (
        Slot(1923331),
        Slot(1923360),
        4,
        @[Slot(1923335), Slot(1923338), Slot(1923339), Slot(1923340)],
      ),
      (
        Slot(1923332),
        Slot(1923360),
        4,
        @[Slot(1923335), Slot(1923338), Slot(1923339), Slot(1923340)],
      ),
      (
        Slot(1923333),
        Slot(1923360),
        4,
        @[Slot(1923335), Slot(1923338), Slot(1923339), Slot(1923340)],
      ),
      (
        Slot(1923334),
        Slot(1923360),
        4,
        @[Slot(1923335), Slot(1923338), Slot(1923339), Slot(1923340)],
      ),
      (
        Slot(1923335),
        Slot(1923360),
        4,
        @[Slot(1923335), Slot(1923338), Slot(1923339), Slot(1923340)],
      ),
      (Slot(1923336), Slot(1923360), 3, @[Slot(1923338), Slot(1923339), Slot(1923340)]),
      (Slot(1923337), Slot(1923360), 3, @[Slot(1923338), Slot(1923339), Slot(1923340)]),
      (Slot(1923338), Slot(1923360), 3, @[Slot(1923338), Slot(1923339), Slot(1923340)]),
      (Slot(1923339), Slot(1923360), 2, @[Slot(1923339), Slot(1923340)]),
      (Slot(1923340), Slot(1923360), 1, @[Slot(1923340)]),
      (Slot(1923341), Slot(1923341), 0, default(seq[Slot])),
      (Slot(1923320), Slot(1923320), 0, default(seq[Slot])),
      (Slot(1923360), Slot(1923360), 0, default(seq[Slot])),
      (Slot(1923310), Slot(1923330), 1, @[Slot(1923330)]),
      (Slot(1923340), Slot(1923340), 1, @[Slot(1923340)]),
      (Slot(1923340), Slot(1923341), 1, @[Slot(1923340)]),
      (Slot(1923336), Slot(1923338), 1, @[Slot(1923338)]),
      (Slot(1923335), Slot(1923338), 2, @[Slot(1923335), Slot(1923338)]),
      (Slot(1923337), Slot(1923339), 2, @[Slot(1923338), Slot(1923339)]),
      (Slot(1923339), Slot(1923360), 2, @[Slot(1923339), Slot(1923340)]),
    ]

    for vector in TestChain:
      check buffer.add(createBlock(vector[0], vector[1], vector[2])).isOk()

    for vector in TestVectors:
      let
        count = int(vector[1] - vector[0] + 1)
        res = buffer.peekRange(SyncRange.init(vector[0], uint64(count)))
      check len(res) == vector[2]
      for i in 0 ..< len(vector[3]):
        check res[i].signedBlock[].slot == vector[3][i]

  test "Range peek real test cases [forward]":
    var
      buffer1 = BlocksRangeBuffer.init(SyncQueueKind.Forward)
      buffer2 = BlocksRangeBuffer.init(SyncQueueKind.Forward)

    const TestChain = [
      (Slot(1254722), createRoot(1), createRoot(0)),
      (Slot(1254723), createRoot(2), createRoot(1)),
      (Slot(1254724), createRoot(3), createRoot(2)),
      (Slot(1254725), createRoot(4), createRoot(3)),
      (Slot(1254726), createRoot(5), createRoot(4)),
      (Slot(1254727), createRoot(6), createRoot(5)),
      (Slot(1254728), createRoot(7), createRoot(6)),
      (Slot(1254729), createRoot(8), createRoot(7)),
      (Slot(1254731), createRoot(9), createRoot(8)),
      (Slot(1254732), createRoot(10), createRoot(9)),
      (Slot(1254733), createRoot(11), createRoot(10)),
      (Slot(1254734), createRoot(12), createRoot(11)),
      (Slot(1254735), createRoot(13), createRoot(12)),
      (Slot(1254736), createRoot(14), createRoot(13)),
      (Slot(1254737), createRoot(15), createRoot(14)),
      (Slot(1254738), createRoot(16), createRoot(15)),
      (Slot(1254739), createRoot(17), createRoot(16)),
      (Slot(1254740), createRoot(18), createRoot(17)),
      (Slot(1254741), createRoot(19), createRoot(18)),
      (Slot(1254743), createRoot(20), createRoot(19)),
      (Slot(1254745), createRoot(21), createRoot(20)),
      (Slot(1254746), createRoot(22), createRoot(21)),
      (Slot(1254747), createRoot(23), createRoot(22)),
      (Slot(1254748), createRoot(24), createRoot(23)),
      (Slot(1254749), createRoot(25), createRoot(24)),
      (Slot(1254750), createRoot(26), createRoot(25)),
      (Slot(1254752), createRoot(27), createRoot(26)),
      (Slot(1254753), createRoot(28), createRoot(27)),
    ]

    const TestVectors = [
      (
        Slot(1254720),
        Slot(1254751),
        26,
        @[
          Slot(1254722),
          Slot(1254723),
          Slot(1254724),
          Slot(1254725),
          Slot(1254726),
          Slot(1254727),
          Slot(1254728),
          Slot(1254729),
          Slot(1254731),
          Slot(1254732),
          Slot(1254733),
          Slot(1254734),
          Slot(1254735),
          Slot(1254736),
          Slot(1254737),
          Slot(1254738),
          Slot(1254739),
          Slot(1254740),
          Slot(1254741),
          Slot(1254743),
          Slot(1254745),
          Slot(1254746),
          Slot(1254747),
          Slot(1254748),
          Slot(1254749),
          Slot(1254750),
        ],
      )
    ]

    for vector in TestChain:
      check buffer1.add(createBlock(vector[0], vector[1], vector[2])).isOk()
      check buffer2.add(createBlock(vector[0], vector[1], vector[2])).isOk()

    for vector in TestVectors:
      let
        count = int(vector[1] - vector[0] + 1)
        res1 = buffer1.peekRange(SyncRange.init(vector[0], uint64(count)))
        res2 = buffer2.peekRange(SyncRange.init(vector[0], uint64(count)))
      check:
        len(res1) == vector[2]
        len(res2) == vector[2]

      for i in 0 ..< len(res1):
        check res1[i].signedBlock[].slot == vector[3][i]
      for i in 0 ..< len(res2):
        check res2[i].signedBlock[].slot == vector[3][i]
