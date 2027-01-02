# beacon_chain
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest


SLOTS = 8192


def record(kind, data=b""):
    return struct.pack("<2sI2x", kind, len(data)) + data


def slot_index(start, offsets):
    count = len(offsets)
    return record(b"i2", struct.pack(f"<Q{count}qQ", start, *offsets, count))


def era(first_block, nimbus):
    # The reader only needs record positions, not SSZ payloads.
    group = record(b"e2")
    block_pos = len(group)
    if first_block is not None:
        group += record(b"\x01\x00", b"block")
    state_pos = len(group)
    group += record(b"\x02\x00", b"state")

    index_pos = len(group)
    offsets = [-index_pos if nimbus else 0] * SLOTS
    if first_block is not None:
        offsets[first_block] = block_pos - index_pos
    group += slot_index(0, offsets)
    return group + slot_index(SLOTS, [state_pos - len(group)])


class EraReaderTests(unittest.TestCase):
    def check_groups(self, data, starts):
        script = Path(__file__).with_name("e2store.py")
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "test.era"
            path.write_bytes(data)
            result = subprocess.run(
                [sys.executable, str(script), "era", str(path)],
                text=True, capture_output=True, timeout=10,
            )
        self.assertEqual(result.returncode, 0, result.stderr)
        lines = result.stdout.splitlines()
        self.assertEqual(
            [int(line.split()[-1]) for line in lines if line.startswith("Previous group starts at:")],
            starts,
        )
        self.assertEqual(lines[-1], f"Groups in file: {len(starts)}")

    def test_empty_slots(self):
        for nimbus in (False, True):
            for first_block in (0, 1, None):
                with self.subTest(nimbus=nimbus, first_block=first_block):
                    self.check_groups(era(first_block, nimbus), [0])

    def test_concatenated_eras(self):
        state = record(b"\x02\x00", b"genesis")
        genesis = record(b"e2") + state + slot_index(0, [-len(state)])
        for first_block in (1, None):
            with self.subTest(first_block=first_block):
                self.check_groups(genesis + era(first_block, True), [len(genesis), 0])


if __name__ == "__main__":
    unittest.main()
