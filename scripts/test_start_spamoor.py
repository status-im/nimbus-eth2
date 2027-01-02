# beacon_chain
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

from pathlib import Path
import subprocess
import tempfile
import unittest


START_WITH_CAPTURE = r"""
set -euo pipefail
DATA_DIR="$1"
GETH_NUM_NODES="$2"
NIMBUS_ETH1_NUM_NODES="$3"
RUN_GETH=0
RUN_NIMBUS_ETH1=0
BASE_EL_RPC_PORT=8545
EL_PORT_OFFSET=10
CONST_PRESET=minimal
mkdir -p "$DATA_DIR/logs" "$DATA_DIR/pids"

if (( GETH_NUM_NODES > 0 )); then
  RUN_GETH=1
  source scripts/geth_vars.sh
fi
if (( NIMBUS_ETH1_NUM_NODES > 0 )); then
  RUN_NIMBUS_ETH1=1
  source scripts/nimbus_el_vars.sh
fi

log() { :; }
capture_rpc_hosts() {
  while (( $# > 0 )); do
    if [[ "$1" == "--rpchost" ]]; then
      printf '%s\n' "$2"
      shift
    fi
    shift
  done > "$DATA_DIR/rpc-hosts"
}
SPAMOOR_BINARIES_SOURCED=1
SPAMOOR_BINARY=capture_rpc_hosts
source scripts/start_spamoor.sh
wait "$PID"
"""


class SpamoorStartupTests(unittest.TestCase):
    def test_rpc_endpoints(self):
        repo = Path(__file__).resolve().parents[1]
        cases = (
            (1, 0, [8545]),
            (2, 0, [8555]),
            (1, 1, [8546]),
            (2, 2, [8555, 8546, 8556]),
            (0, 1, [8546]),
            (0, 0, []),
        )
        for geth_nodes, nimbus_nodes, expected_ports in cases:
            with (
                self.subTest(geth=geth_nodes, nimbus_el=nimbus_nodes),
                tempfile.TemporaryDirectory() as data_dir,
            ):
                result = subprocess.run(
                    [
                        "bash", "-c", START_WITH_CAPTURE, "test-start-spamoor",
                        data_dir, str(geth_nodes), str(nimbus_nodes),
                    ],
                    cwd=repo, text=True, capture_output=True, timeout=10,
                )
                rpc_hosts = Path(data_dir, "rpc-hosts")
                if expected_ports:
                    self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                    self.assertEqual(rpc_hosts.read_text().splitlines(), [
                        f"http://127.0.0.1:{port}" for port in expected_ports
                    ])
                else:
                    self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                    self.assertIn("Could not find any supported EL instances for spamoor", result.stdout)
                    self.assertFalse(rpc_hosts.exists())


if __name__ == "__main__":
    unittest.main()
