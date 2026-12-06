# beacon_chain
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

from pathlib import Path
import subprocess
import sys
import unittest


class SlowLogTests(unittest.TestCase):
    def test_seconds_and_fractional_seconds(self):
        script = Path(__file__).with_name("slowlogs.py")
        for suffix in ("", ".000", ".000000", ".000000000"):
            with self.subTest(suffix=suffix):
                result = subprocess.run(
                    [sys.executable, str(script), "0.75"],
                    input=f"2026-11-22 10:00:00{suffix} first\n2026-11-22 10:00:02{suffix} second\n",
                    text=True, capture_output=True,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertTrue(result.stdout.startswith("2.0\n"), result.stdout)
                self.assertIn("first", result.stdout)
                self.assertIn("second", result.stdout)


if __name__ == "__main__":
    unittest.main()
