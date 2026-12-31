# beacon_chain
# Copyright (c) 2020-2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

import std/strutils

switch("noNimblePath")

const currentDir = currentSourcePath()[0 .. ^(len("config.nims") + 1)]

when withDir(thisDir(), system.fileExists("nimbus-build-system.paths")):
  if getEnv("NIMBUS_BUILD_SYSTEM") == "yes":
    include "nimbus-build-system.paths"

const nimCachePathOverride {.strdefine.} = ""
when nimCachePathOverride == "":
  when defined(release):
    let nimCachePath = "nimcache/release/" & projectName()
  else:
    let nimCachePath = "nimcache/debug/" & projectName()
else:
  let nimCachePath = nimCachePathOverride
switch("nimcache", nimCachePath)

# `-flto` gives a significant improvement in processing speed, specially hash tree and state transition (basically any CPU-bound code implemented in nim)
# With LTO enabled, optimization flags should be passed to both compiler and linker!
if defined(release) and not defined(disableLTO):
  # TODO https://github.com/nim-lang/Nim/issues/25847
  # https://github.com/nim-lang/Nim/blob/bfeb3146d1638b39f69007a4ae5a23e23ae4e5ef/config/nim.cfg#L331
  template extend(name, value) =
    put(name, get(name) & value)

  extend "vcc.options.always", " /GL /Gw /Gy"
  extend "vcc.cpp.options.always", " /GL /Gw /Gy"
  extend "vcc.options.linker", " /link /LTCG:incremental"
  extend "vcc.cpp.options.linker", " /link /LTCG:incremental"
  extend "clang_cl.options.always", " -flto=thin"
  extend "clang.cpp.options.always", " -flto=thin"
  extend "clang.options.always", " -flto=thin"
  extend "clang.cpp.options.always", " -flto=thin"
  extend "clang.options.linker", " -flto=thin"
  extend "clang.cpp.options.linker", " -flto=thin"
  extend "icl.options.always", " /Qipo"
  extend "icl.cpp.options.always", " /Qipo"
  extend "gcc.options.always", " -flto=auto -finline-limit=100000"
  extend "gcc.cpp.options.always", " -flto=auto -finline-limit=100000"
  extend "gcc.options.linker",
    " -flto=auto -Wno-stringop-overflow -Wno-stringop-overread -finline-limit=100000"
    # https://github.com/nim-lang/Nim/issues/21595
  extend "gcc.cpp.options.linker",
    " -flto=auto -Wno-stringop-overflow -Wno-stringop-overread -finline-limit=100000"

  if defined(macosx) and not defined(emscripten):
    # https://clang.llvm.org/docs/CommandGuide/clang.html#cmdoption-flto
    extend "clang.options.linker", " -Wl,-object_path_lto," & nimCachePath & "/lto"
    extend "clang.cpp.options.linker", " -Wl,-object_path_lto," & nimCachePath & "/lto"

# TODO https://github.com/nim-lang/Nim/issues/27093
put("arm.linux.gcc.linkerexe", "arm-linux-gnueabihf-g++")
put("arm64.linux.gcc.linkerexe", "aarch64-linux-gnu-g++")

# Hidden visibility allows for better position-independent codegen - it also
# resolves a build issue in BLST where otherwise private symbols would require
# an unsupported relocation on PIE-enabled distros such as ubuntu - BLST itself
# solves this via a linker script which is messy
switch("passC", "-fvisibility=hidden")

# show C compiler warnings
if defined(cwarnings):
  let common_gcc_options = "-Wno-discarded-qualifiers -Wno-incompatible-pointer-types"
  if defined(windows):
    put("gcc.options.always", "-mno-ms-bitfields " & common_gcc_options)
    put("clang.options.always", "-mno-ms-bitfields " & common_gcc_options)
  else:
    put("gcc.options.always", common_gcc_options)
    put("clang.options.always", common_gcc_options)

if defined(limitStackUsage):
  # This limits stack usage of each individual function to 1MB - the option is
  # available on some GCC versions but not all - run with `-d:limitStackUsage`
  # and look for .su files in "./build/", "./nimcache/" or $TMPDIR that list the
  # stack size of each function.
  switch("passC", "-fstack-usage -Werror=stack-usage=720896")
  switch("passL", "-fstack-usage -Werror=stack-usage=720896")

  # QUIC does variable stack allocations
  put("lsquic_enc_sess_ietf.always", "-fno-lto -Wno-stack-usage")
  put("lsquic_handshake.always", "-fno-lto -Wno-stack-usage")
  put("lsquic_hkdf.always", "-fno-lto -Wno-stack-usage")

block:
  const e = (2, 4, 4)
  doAssert (NimMajor, NimMinor, NimPatch) >= e, "requires Nim " & $e

switch("reportLargeStackObjects", "720896")

if defined(windows):
  # disable timestamps in Windows PE headers - https://wiki.debian.org/ReproducibleBuilds/TimestampsInPEBinaries
  switch("passL", "-Wl,--no-insert-timestamp")
  # increase stack size
  switch("passL", "-Wl,--stack,8388608")
  # https://github.com/nim-lang/Nim/issues/4057
  switch("tlsEmulation", "off")

  # Avoid some rare stack corruption while using exceptions with a SEH-enabled
  # toolchain: https://github.com/status-im/nimbus-eth2/issues/3121
  switch("define", "nimRawSetjmp")

# https://github.com/status-im/nimbus-eth2/blob/stable/docs/cpu_features.md#ssse3-supplemental-sse3
# suggests that SHA256 hashing with SSSE3 is 20% faster than without SSSE3, so
# given its near-ubiquity in the x86 installed base, it renders a distribution
# build more viable on an overall broader range of hardware.
#
if defined(disableMarchNative):
  if defined(i386) or defined(amd64):
    if defined(marchOptimized):
      # https://github.com/status-im/nimbus-eth2/blob/stable/docs/cpu_features.md#bmi2--adx
      switch("passC", "-march=broadwell -mtune=generic")
      switch("passL", "-march=broadwell -mtune=generic")
    else:
      switch("passC", "-mssse3")
      switch("passL", "-mssse3")
elif defined(riscv64):
  # riscv64 needs specification of ISA with extensions. 'gc' is widely supported
  # and seems to be the minimum extensions needed to build.
  switch("passC", "-march=rv64gc")
  switch("passL", "-march=rv64gc")
elif not (defined(macosx) and defined(arm64)):
  # Apple's Clang can't handle "-march=native" on M1: https://github.com/status-im/nimbus-eth2/issues/2758
  switch("passC", "-march=native")
  switch("passL", "-march=native")
  if defined(i386) or defined(amd64):
    # https://gcc.gnu.org/bugzilla/show_bug.cgi?id=65782
    # ("-fno-asynchronous-unwind-tables" breaks Nim's exception raising, sometimes)
    # For non-Windows targets, https://github.com/bitcoin-core/secp256k1/issues/1623
    # also suggests disabling the same flag to address Ubuntu 22.04/recent AMD CPUs.
    switch("passC", "-mno-avx512f")
    switch("passL", "-mno-avx512f")

# omitting frame pointers in nim breaks the GC
# https://github.com/nim-lang/Nim/issues/10625
switch("passC", "-fno-omit-frame-pointer")
switch("passL", "-fno-omit-frame-pointer")

switch("threads", "on")
switch("opt", "speed")
# Use refc unless the command line selects a memory manager
var useRefc = true
for i in 1 .. system.paramCount():
  let param = system.paramStr(i)
  if param.startsWith("--mm:") or param.startsWith("--mm="):
    useRefc = false
if useRefc:
  switch("mm", "refc")

switch("excessiveStackTrace", "on")
# enable metric collection
switch("define", "metrics")
switch("define", "chronicles_line_numbers") # These are disabled for release binaries
# for heap-usage-by-instance-type metrics and object base-type strings
switch("define", "nimTypeNames")

# https://github.com/status-im/nim-libp2p#use-identify-metrics
switch("define", "libp2p_agents_metrics")
switch("define", "KnownLibP2PAgents=nimbus,lighthouse,lodestar,prysm,teku,grandine")

switch("define", "nim_compiler_path=" & currentDir & "env.sh nim")

when not defined(disable_libbacktrace):
  switch("define", "nimStackTraceOverride")
  switch("stacktrace", "off")
  switch("import", "libbacktrace")
else:
  switch("stacktrace", "on")
  switch("linetrace", "on")

var canEnableDebuggingSymbols = true
if defined(macosx):
  # The default open files limit is too low on macOS (512), breaking the
  # "--debugger:native" build. It can be increased with `ulimit -n 1024`.
  let openFilesLimitTarget = 1024
  var openFilesLimit = 0
  try:
    openFilesLimit =
      staticExec("ulimit -n").strip(chars = Whitespace + Newlines).parseInt()
    if openFilesLimit < openFilesLimitTarget:
      echo "Open files limit too low to enable debugging symbols and lightweight stack traces."
      echo "Increase it with \"ulimit -n " & $openFilesLimitTarget & "\""
      canEnableDebuggingSymbols = false
  except:
    echo "ulimit error"
# We ignore this resource limit on Windows, where a default `ulimit -n` of 256
# in Git Bash is apparently ignored by the OS, and on Linux where the default of
# 1024 is good enough for us.

if canEnableDebuggingSymbols:
  # add debugging symbols and original files and line numbers
  switch("debugger", "native")

switch("warningAsError", "BareExcept:on")
switch("warningAsError", "CaseTransition:on")
switch("warningAsError", "CStringConv:on")
switch("warningAsError", "CycleCreated:on")
switch("warningAsError", "ImplicitDefaultValue:on")
switch("warningAsError", "ImplicitTemplateRedefinition:on")
switch("warningAsError", "InvalidCmpOp:on")
switch("warningAsError", "LargeStackObject:on")
switch("warningAsError", "LongLiterals:on")
switch("warningAsError", "StmtListLambda:on")
switch("warningAsError", "UnreachableCode:on")
switch("warningAsError", "UnreachableElse:on")
switch("warningAsError", "UnusedImport:on")
switch("hintAsError", "ConvFromXtoItselfNotNeeded:on")
switch("hintAsError", "DuplicateModuleImport:on")

#   1 nimbus-eth2/vendor/nim-testutils/testutils/moduletests.nim(17, 24) Hint: 'main' cannot raise 'CatchableError' [XCannotRaiseY]
#   2 nimbus-eth2/tests/consensus_spec/test_fixture_light_client_sync.nim(135, 20) Hint: 'loadTestMeta' cannot raise 'YamlConstructionError' [XCannotRaiseY]
#   2 nimbus-eth2/tests/consensus_spec/test_fixture_light_client_sync.nim(135, 43) Hint: 'loadTestMeta' cannot raise 'YamlParserError' [XCannotRaiseY]
#   2 nimbus-eth2/vendor/nim-toml-serialization/toml_serialization/reader.nim(213, 58) Hint: 'readValue' cannot raise 'IOError' [XCannotRaiseY]
#   3 nimbus-eth2/vendor/nim-toml-serialization/toml_serialization/reader.nim(369, 38) Hint: 'readValue' cannot raise 'SerializationError' [XCannotRaiseY]
#   3 nimbus-eth2/vendor/nim-toml-serialization/toml_serialization/reader.nim(369, 58) Hint: 'readValue' cannot raise 'IOError' [XCannotRaiseY]
#   4 nimbus-eth2/vendor/nim-serialization/serialization.nim(27, 86) Hint: 'readValue' cannot raise 'IOError' [XCannotRaiseY]
# 116 nimbus-eth2/vendor/nim-ssz-serialization/ssz_serialization.nim(51, 77) Hint: 'writeFixedSized' cannot raise 'IOError' [XCannotRaiseY]
switch("hint", "XCannotRaiseY:off")

# Useful for Chronos metrics.
#--define:chronosFutureTracking

switch("define", "kzgExternalBlst")

# ############################################################
#
#                    No LTO for crypto
#
# ############################################################

# This applies per-file compiler flags to C files
# which do not support {.localPassC: "-fno-lto".}
# Unfortunately this is filename based instead of path-based
# Assumes GCC

# BLST
put("server.always", "-fno-lto")
put("assembly.always", "-fno-lto")

# Secp256k1
# -fomit-frame-pointer for:
# https://github.com/status-im/nimbus-eth1/issues/2127
# https://github.com/status-im/nimbus-eth2/issues/6324
put("secp256k1.always", "-fno-lto -fomit-frame-pointer")

# BearSSL - only RNGs
put("aesctr_drbg.always", "-fno-lto")
put("hmac_drbg.always", "-fno-lto")
put("sysrng.always", "-fno-lto")

# ############################################################
#
#                    Spurious warnings
#
# ############################################################

# sqlite3.c: In function ‘sqlite3SelectNew’:
# vendor/nim-sqlite3-abi/sqlite3.c:124500: warning: function may return address of local variable [-Wreturn-local-addr]
put("sqlite3.always", "-fno-lto") # -Wno-return-local-addr

# ############################################################
#
#                QUIC does variable stack allocations
#
# ############################################################

put("lsquic_enc_sess_ietf.always", "-fno-lto -Wno-stack-usage")
put("lsquic_handshake.always", "-fno-lto -Wno-stack-usage")
put("lsquic_hkdf.always", "-fno-lto -Wno-stack-usage")

# ############################################################
#
#  Required for BoringSSL warning about frees on offset pointers
#
# ############################################################

put("mem.always", "-Wno-free-nonheap-object")
