# beacon_chain
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

## Where the reference tests of Izar are looked for. The suites of this
## directory are left out for a preset that has none.

import
  std/strutils,
  ../fixtures_utils, ../os_ops

from ../../../beacon_chain/spec/presets import const_preset

const IzarTestsDir* = SszTestsDir/const_preset/"izar"

proc hasIzarTests*(): bool =
  dirExists(IzarTestsDir)

proc testCases*(runnerDir: string): seq[string] {.raises: [OSError].} =
  ## The directories of the test cases of a runner, whatever their handler
  ## and suite.
  var cases: seq[string]
  if not dirExists(runnerDir):
    return cases
  for handler in walkDir(runnerDir, relative = true, checkDir = true):
    for suite in walkDir(
        runnerDir/handler.path, relative = true, checkDir = true):
      for testCase in walkDir(
          runnerDir/handler.path/suite.path, relative = true,
          checkDir = true):
        cases.add runnerDir/handler.path/suite.path/testCase.path
  cases

proc handlerCases*(handlerDir: string): seq[string] {.raises: [OSError].} =
  ## The names of the test cases of a handler, of all its suites: none when
  ## the tests have no such handler.
  var cases: seq[string]
  if not dirExists(handlerDir):
    return cases
  for suite in walkDir(handlerDir, relative = true, checkDir = true):
    for testCase in walkDir(
        handlerDir/suite.path, relative = true, checkDir = true):
      cases.add suite.path/testCase.path
  cases

proc handlers*(runnerDir: string): seq[string] {.raises: [OSError].} =
  var names: seq[string]
  for handler in walkDir(runnerDir, relative = true, checkDir = true):
    names.add handler.path
  names

func caseName*(path: string): string =
  path.rsplit(DirSep, 1)[^1]
