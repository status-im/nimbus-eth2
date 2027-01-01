# beacon_chain
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [].}

## Builds this crate at compile time where no shell runs the command, as on
## Windows.
##
## `gorgeEx` runs a command in the directory of the source file that calls it,
## so Cargo runs here, in the crate directory, where Rustup finds
## `rust-toolchain.toml` and Cargo finds `.cargo/config.toml`. The settings of
## the build go to a file that `--config` names, so that the command has no
## quotes for a shell or the Windows command line to read differently.

import std/os

const crateDir = currentSourcePath.parentDir

proc cargoBuild*(
    target: string, rustflags: openArray[string]
): tuple[output: string, exitCode: int] {.compileTime.} =
  ## `cargo build --release` for ``target`` with ``rustflags``, which
  ## `RUSTFLAGS` overrides when it is set. The compiler wrapper of
  ## `.cargo/config.toml` is a shell script, so it is left out: the CPU tiers
  ## of the prover are then built without the instructions of their tier, and
  ## the prover runs its baseline variant.
  var config = "[build]\nrustc-wrapper = \"\"\nrustflags = ["
  for i, flag in rustflags:
    if i > 0:
      config.add ", "
    config.add "\"" & flag & "\""
  config.add "]\n"
  let configDir = crateDir / "target"
  try:
    createDir(configDir)
    writeFile(configDir / "nim-build.toml", config)
  except OSError as exc:
    return ("cannot write the Cargo configuration: " & exc.msg, 1)
  except IOError as exc:
    return ("cannot write the Cargo configuration: " & exc.msg, 1)
  gorgeEx(
    "cargo build --release --target " & target &
      " --config target/nim-build.toml")
