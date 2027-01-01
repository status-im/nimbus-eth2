# beacon_chain
# Copyright (c) 2018-2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

## This module implements the version tagging details of all binaries included
## in the Nimbus release process (i.e. beacon_node, validator_client, etc)

import std/[os, sequtils, strutils]

proc gitFolderExists(path: string): bool {.compileTime.} =
  # walk up parent folder to find `.git` folder
  #
  # Only ever runs on the host at compile time, but `dirExists` checks
  # the cross-compile target, not the host, so it's unavailable here.
  when defined(`any`) or defined(standalone):
    false
  else:
    var currPath = path
    while true:
      if dirExists(currPath & "/.git"):
        return true
      let parts = splitPath(currPath)
      if parts.tail.len == 0:
        break
      currPath = parts.head
    false

const
  compileYear* = CompileDate[0 ..< 4] # YYYY-MM-DD (UTC)

# `nim check` runs `staticExec` in a sandboxed mode that returns an empty
# string, so default to a placeholder revision instead.
when defined(nimcheck):
  const GitRevisionOverride {.strdefine.} = "00000000"
  const nimFullBanner* = ""
else:
  const GitRevisionOverride {.strdefine.} = ""
  const nimFullBanner* = staticExec("nim --version")

template generateGitRevision*(repoPath: string): untyped =
  # strip: remove spaces
  # --short=8: ensure we get 8 chars of commit hash
  # -C sourcePath: get the correct git hash no matter where the current dir is.
  when GitRevisionOverride.len > 0:
    static:
      doAssert(
        GitRevisionOverride.len == 8, "GitRevisionOverride must consist of 8 characters"
      )
      doAssert(
        GitRevisionOverride.allIt(it in HexDigits),
        "GitRevisionOverride should contains only hex chars",
      )

    GitRevisionOverride
  else:
    if gitFolderExists(repoPath):
      # only using git if the parent dir is a git repo.
      strip(
        staticExec("git -C " & strutils.escape(repoPath) & " rev-parse --short=8 HEAD")
      )
    else:
      # otherwise we use revision number given by build system.
      # e.g. user download from release tarball, or Github zip download.
      "00000000"

func getNimGitHash(): string =
  const gitPrefix = "git hash: "
  let tmp = splitLines(nimFullBanner)
  if tmp.len == 0:
    return
  for line in tmp:
    if line.startsWith(gitPrefix) and line.len > 8 + gitPrefix.len:
      result = line[gitPrefix.len ..< gitPrefix.len + 8]

func nimBanner*(): string =
  let gitHash = getNimGitHash()
  let tmp = splitLines(nimFullBanner)
  if gitHash.len > 0:
    tmp[0] & " (" & gitHash & ")"
  else:
    tmp[0]

when not defined(nimscript):
  import metrics
  declareGauge nimVersionGauge,
    "Nim version info", ["version", "nim_commit"], name = "nim_version"
  nimVersionGauge.set(1, labelValues = [NimVersion, getNimGitHash()])
