# beacon_chain
# Copyright (c) 2018-2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

mode = ScriptMode.Verbose

version       = "26.12.0"
author        = "Status Research & Development GmbH"
description   = "The Nimbus beacon chain node is a highly efficient Ethereum consensus client"
license       = "MIT or Apache License 2.0"

requires(
  "nim == 2.4.4",
  "bearssl >= 0.3.1",
  "blscurve >= 0.0.1",
  "chronicles >= 0.12.4",
  "chronos >= 4.4.0",
  "confutils >= 0.2.0",
  "eth >= 0.10.0",
  "faststreams >= 0.6.0",
  "httputils >= 0.5.1",
  "json_rpc >= 0.8.0",
  "json_serialization >= 0.5.1",
  "libbacktrace >= 0.2.1",
  "libp2p >= 2.5.4",
  "metrics >= 0.2.3",
  "minilru >= 0.2.2",
  "nimcrypto >= 0.7.3",
  "normalize >= 0.9.0",
  "presto >= 0.1.3",
  "results >= 0.5.1",
  "secp256k1 >= 0.8.0.8.0",
  "serialization >= 0.5.5",
  "snappy >= 0.1.0",
  "sqlite3_abi >= 3.54.1.0",
  "ssz_serialization >= 0.1.1",
  "stew >= 0.7.0",
  "stint >= 0.8.2",
  "taskpools >= 0.2.3",
  "testutils >= 0.9.0",
  "toml_serialization >= 0.2.20",
  "unicodedb >= 0.14.1",
  "unittest2 >= 0.3.0",
  "web3 >= 0.9.0",
  "yaml >= 2.3.0",
  "zxcvbn >= 0.1.0",

  "https://github.com/status-im/nim-kzg4844.git >= 0.2.0",
  "https://github.com/status-im/nimbus-security-resources.git >= 0.1.0",
)

import std/tables
namedBin = {
  "beacon_chain/nimbus_beacon_node": "nimbus_beacon_node",
  "beacon_chain/nimbus_validator_client": "nimbus_validator_client",
  "ncli/ncli": "ncli",
}.toTable()

binDir = "build"

skipDirs = @[
  ".github",
  ".vscode",
  "docker",
  "grafana",
  "installer",
  "media",
  "nfuzz",
  "research",
  "scripts",
  "tests",
  "tools",
  "wasm",
]

# Only the subdirectories actually read at compile time by
# beacon_chain/networking/network_metadata.nim (via `vendorDir`, derived
# from currentSourcePath) are installed, preserving their path relative to
# the package root so the compile-time reads and the `.S` `.incbin`
# directives (with `-I vendorDir`) keep resolving. Everything else in the
# non-nimble vendor submodules (ansible/terraform, test vectors, tooling
# bootstrap, benchmarks) is not needed to build the binaries.
installDirs = @[
  "ncli",
  "vendor/mainnet/metadata",
  "vendor/hoodi/metadata",
  "vendor/gnosis-chain-configs/mainnet",
  "vendor/gnosis-chain-configs/chiado",
  "vendor/sepolia/metadata",
  "vendor/glamsterdam-devnets/network-configs/devnet-8/metadata",
]

# Without this, building from the installed copy loses the compiler
# defines/flags (libbacktrace `--import`, march, nimcache, ...) in config.nims.
installFiles = @["config.nims"]

proc getLang(): string =
  var lang = "c"
  if existsEnv"TEST_LANG":
    lang = getEnv"TEST_LANG"
  lang

proc test(name: string, defaultLang = getLang()) =
  if not dirExists "build":
    mkDir "build"
  --run
  switch("out", ("./build/" & name))
  setCommand defaultLang, "tests/" & name & ".nim"

task test, "Run all tests":
  test "all_tests"
