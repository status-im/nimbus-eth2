# beacon_chain
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}
{.used.}

import
  std/[options, os],
  unittest2,
  stew/[byteutils, io2],
  ../beacon_chain/spec/[pq_vrf, xmss],
  ../beacon_chain/beacon_clock,
  ../beacon_chain/validators/[pq_key_files, pq_tree_cache, validator_duties],
  ../beacon_chain/validator_client/common,
  ./testblockutil

func forkKeys(
    forks: openArray[(string, string, uint64)]): VCRuntimeConfig =
  ## The `_FORK_VERSION` and `_FORK_EPOCH` values of a `/eth/v1/config/spec`
  ## response.
  var res: VCRuntimeConfig
  res["GENESIS_FORK_VERSION"] = "0x10000038"
  for (name, version, epoch) in forks:
    res[name & "_FORK_VERSION"] = version
    res[name & "_FORK_EPOCH"] = $epoch
  res

const
  fuluForks = [
    ("ALTAIR", "0x20000038", 0'u64), ("BELLATRIX", "0x30000038", 0'u64),
    ("CAPELLA", "0x40000038", 0'u64), ("DENEB", "0x50000038", 0'u64),
    ("ELECTRA", "0x60000038", 0'u64), ("FULU", "0x70000038", 0'u64)]
  izarVersion = Version([byte 0x90, 0, 0, 0x38])
  testRanges = PqKeyRanges(
    # Small ranges, so that the tests hash few keys
    xmss: (0'u32, 2047'u32), vrf: (0'u32, 4095'u32))
  gloasVersion = Version([byte 0x80, 0, 0, 0x38])
  hezeVersion = Version([byte 0xa0, 0, 0, 0x38])

proc validatorClientTests() =
  suite "PQ validator client":
    test "Fork configuration of a beacon node that does not know Izar":
      let config = forkKeys(fuluForks).getConsensusForkConfig(OptionalForks)
      check:
        config.isOk
        config.get()[ConsensusFork.Fulu].epoch == Epoch(0)
        config.get()[ConsensusFork.Gloas].epoch == FAR_FUTURE_EPOCH
        config.get()[ConsensusFork.Izar].epoch == FAR_FUTURE_EPOCH
        config.get()[ConsensusFork.Heze].epoch == FAR_FUTURE_EPOCH

    test "Fork configuration with later forks scheduled and Izar not":
      let config = forkKeys(
        @fuluForks & @[("GLOAS", "0x80000038", 5'u64),
                       ("HEZE", "0xa0000038", 9'u64)]
      ).getConsensusForkConfig(OptionalForks)
      check:
        config.isOk
        config.get()[ConsensusFork.Gloas].epoch == Epoch(5)
        config.get()[ConsensusFork.Izar].epoch == FAR_FUTURE_EPOCH
        config.get()[ConsensusFork.Heze].epoch == Epoch(9)

    test "Fork configuration of an Izar network":
      let config = forkKeys(
        @fuluForks & @[("GLOAS", "0x80000038", 0'u64),
                       ("HEZE", "0xa0000038", 0'u64),
                       ("IZAR", "0x90000038", 0'u64)]
      ).getConsensusForkConfig(OptionalForks)
      check:
        config.isOk
        config.get()[ConsensusFork.Heze].epoch == Epoch(0)
        config.get()[ConsensusFork.Izar].epoch == Epoch(0)
        config.get()[ConsensusFork.Izar].version == izarVersion

    test "Fork configuration with Izar before the fork it builds on":
      check:
        forkKeys(
          @fuluForks & @[("GLOAS", "0x80000038", 1'u64),
                         ("HEZE", "0xa0000038", 7'u64),
                         ("IZAR", "0x90000038", 3'u64)]
        ).getConsensusForkConfig(OptionalForks).isErr
        # Izar follows Heze
        forkKeys(
          @fuluForks & @[("GLOAS", "0x80000038", 1'u64),
                         ("IZAR", "0x90000038", 3'u64)]
        ).getConsensusForkConfig(OptionalForks).isErr
        # A fork that is not optional has to be configured
        forkKeys(fuluForks).getConsensusForkConfig({ConsensusFork.Heze}).isErr

    test "Consensus fork of a fork version":
      let
        known = forkKeys(
          @fuluForks & @[("GLOAS", "0x80000038", 2'u64),
                         ("HEZE", "0xa0000038", 3'u64),
                         ("IZAR", "0x90000038", 4'u64)]
        ).getConsensusForkConfig(OptionalForks).expect("valid")
        unknown = forkKeys(
          @fuluForks & @[("GLOAS", "0x80000038", 2'u64)]
        ).getConsensusForkConfig(OptionalForks).expect("valid")
        izarFork = Fork(
          previous_version: hezeVersion, current_version: izarVersion,
          epoch: Epoch(4))
      check:
        known.getConsensusFork(izarFork) == ConsensusFork.Izar
        known.getConsensusFork(Fork(
          previous_version: gloasVersion, current_version: gloasVersion,
          epoch: Epoch(2))) == ConsensusFork.Gloas
        # A scheduled fork that the configuration does not name is taken for
        # the latest configured fork before it
        unknown.getConsensusFork(izarFork) == ConsensusFork.Gloas
        unknown.getConsensusFork(Fork(
          previous_version: gloasVersion, current_version: izarVersion,
          epoch: Epoch(1))) == ConsensusFork.Fulu

    test "Files of the genesis tooling":
      let
        none = pqKeyFiles(none(string), none(string))
        both = pqKeyFiles(some("/a/keys.xmss"), some("/b/keys.vrf"))
        fromVrf = pqKeyFiles(none(string), some("https://host/keys.vrf"))
        fromXmss = pqKeyFiles(some("/a/keys.xmss"), none(string))
        other = pqKeyFiles(none(string), some("https://host/keys.bin"))
      check:
        none.xmss.isNone and none.vrf.isNone and none.params.isNone
        both.xmss == Opt.some("/a/keys.xmss")
        both.vrf == Opt.some("/b/keys.vrf")
        both.params == Opt.some("/a/keys.json")
        not both.guessed
        fromVrf.xmss == Opt.some("https://host/keys.xmss")
        fromVrf.params == Opt.some("https://host/keys.json")
        fromVrf.guessed
        fromXmss.vrf == Opt.some("/a/keys.vrf")
        # Only files of known suffixes have others beside them
        other.vrf == Opt.some("https://host/keys.bin")
        other.xmss.isNone and other.params.isNone

    test "Runs of PQ key cache records":
      check:
        toRuns(default(seq[uint64])).len == 0
        toRuns([3'u64, 4, 5, 9, 11, 12]) ==
          @[(first: 3'u64, count: 3'u64), (first: 9'u64, count: 1'u64),
            (first: 11'u64, count: 2'u64)]

    test "Ranges of PQ keys":
      check:
        parsePqRange("0:65535") == Result[tuple[first, last: uint32], string].ok(
          (0'u32, 65535'u32))
        parsePqRange("full").get() == (0'u32, high(uint32))
        parsePqRange("5:4").isErr
        parsePqRange("0:4294967296").isErr
        parsePqRange("0-5").isErr
        parsePqRange("a:5").isErr
      let ranges = parsePqKeyParams((
        """{"leanvm":"0.25","xmss_leaves":"0:65535",""" &
        """"vrf_slots":"0:1048575"}""").toBytes).expect("ranges")
      check:
        ranges.xmss == (0'u32, 65535'u32)
        ranges.vrf == (0'u32, 1048575'u32)
        # Those of builders, who have no VRF key
        parsePqKeyParams(
          """{"leanvm":"0.25","xmss_leaves":"0:65535"}""".toBytes).isErr
        parsePqKeyParams("""{"leanvm":"0.25"}""".toBytes).isErr

    test "Duties of local validators by XMSS public key":
      var pool = ValidatorPool.init(nil, false)
      let
        validator = pool.addValidator(
          KeystoreData(
            kind: KeystoreKind.Local,
            pubkey: MockPubKeys[ValidatorIndex(0)],
            privateKey: MockPrivKeys[ValidatorIndex(0)]),
          default(Eth1Address), 0'u64)
        other = pool.addValidator(
          KeystoreData(
            kind: KeystoreKind.Local,
            pubkey: MockPubKeys[ValidatorIndex(1)],
            privateKey: MockPrivKeys[ValidatorIndex(1)]),
          default(Eth1Address), 0'u64)
        index = ValidatorIndex(7)

      # Without PQ keys, a validator has no duties in a PQ epoch
      pool.setValidatorIndex(validator, index)
      check pool.toLocalDuty(RestPqProposerDuty(
        validator_index: index, slot: Slot(3))).isNone

      # Without the ranges of the keys of the network, none is derived
      check pool.pqPublicParams().len == 0
      pool.initPqKeys(default(XmssTreeCaches), GENESIS_SLOT)
      check validator.xmssPubkey.isNone
      pool.pqKeyRanges = Opt.some testRanges
      check pool.pqPublicParams().len == 2
      pool.initPqKeys(default(XmssTreeCaches), GENESIS_SLOT)
      let
        xmssKey = validator.xmssPubkey.expect("derived")
        otherKey = other.xmssPubkey.expect("derived")
      check:
        xmssKey != otherKey
        xmssKey.publicParam ==
          xmssPublicParam(toSha256Digest(
            @("leanxmss-seed".toOpenArrayByte(0, 12)) &
            @(MockPrivKeys[ValidatorIndex(0)].toRaw())),
            testRanges.xmss).expect("param")
        validator.vrfRoot.isSome
        pool.pqPublicParams().len == 0

      let attesterDuty = pool.toLocalDuty(RestPqAttesterDuty(
        pubkey: xmssKey, validator_index: index,
        committee_index: CommitteeIndex(2), committee_length: 11,
        committees_at_slot: 4, validator_committee_index: 6, slot: Slot(9)))
      check:
        attesterDuty == Opt.some(RestAttesterDuty(
          pubkey: validator.pubkey, validator_index: index,
          committee_index: CommitteeIndex(2), committee_length: 11,
          committees_at_slot: 4, validator_committee_index: 6, slot: Slot(9)))
        pool.toLocalDuty(RestPqProposerDuty(
          pubkey: xmssKey, validator_index: index, slot: Slot(3))) ==
          Opt.some(RestProposerDuty(
            pubkey: validator.pubkey, validator_index: index, slot: Slot(3)))
        pool.toLocalDuty(RestPqPtcDuty(
          pubkey: xmssKey, validator_index: index, slot: Slot(4))) ==
          Opt.some(RestPtcDuty(
            pubkey: validator.pubkey, validator_index: index, slot: Slot(4)))
        # The duty of another validator at an index of ours, of a validator
        # whose index is not known yet and of a validator that is not ours
        pool.toLocalDuty(RestPqProposerDuty(
          pubkey: otherKey, validator_index: index, slot: Slot(3))).isNone
        pool.toLocalDuty(RestPqProposerDuty(
          pubkey: otherKey, validator_index: ValidatorIndex(8),
          slot: Slot(3))).isNone
        pool.toLocalDuty(RestPqPtcDuty(
          pubkey: xmssKey, validator_index: ValidatorIndex(1000),
          slot: Slot(3))).isNone

proc testRecord(index: int, xmssNodes = 2, vrfNodes = 64): PqTreeCacheRecord =
  ## A record with caches of the layout of real ones; the file does not look
  ## into them.
  var record = PqTreeCacheRecord(
    pubkey: MockPubKeys[ValidatorIndex(index)],
    xmssTrees: newSeq[byte](8 + XMSS_PUBLIC_PARAM_SIZE * xmssNodes),
    vrfRecord:
      if vrfNodes == 0: @[]
      else: newSeq[byte](VRF_VALUE_SIZE + 8 + VRF_VALUE_SIZE * vrfNodes))
  record.xmssPubkey.data[0] = byte(index + 1)
  for i in 0 ..< record.xmssTrees.len:
    record.xmssTrees[i] = byte((i + index) mod 251)
  for i in 0 ..< record.vrfRecord.len:
    record.vrfRecord[i] = byte((i * 7 + index) mod 253)
  record

proc writeRecords(path: string, records: openArray[PqTreeCacheRecord]) =
  var writer = PqTreeCacheWriter.init(path).expect("writer")
  for record in records:
    writer.add(record).expect("record written")
  writer.finish().expect("file replaced")

proc testPath(): string =
  getTempDir() / "nimbus_pq_tree_cache_test_" & $getCurrentProcessId() & ".bin"

proc attestationTimingTests() =
  suite "PQ attestation timing":
    # The clock is the wall clock: a genesis whole seconds ago puts now in the
    # first second of a slot, or in its sixth
    let timeParams = defaultRuntimeConfig.timeParams
    doAssert timeParams.SLOT_DURATION.seconds == 12

    proc clockAt(secondOfSlot: uint64): BeaconClock =
      BeaconClock.init(
        timeParams, uint64(getTime().toUnix()) - 10 * 12 - secondOfSlot).get()

    test "Attestations to a block are held back for a sixth of the deadline":
      let
        clock = clockAt(0)
        delay = clock.afterBlockDelay(clock.currentSlot(), ConsensusFork.Izar)
      check:
        timeParams.attestationSlotOffsetGloas.nanoseconds == 3_000_000_000
        delay <= chronos.milliseconds(500)
        delay > chronos.milliseconds(250)

    test "Attestations to a block before PQ are held back as they were":
      let
        clock = clockAt(0)
        delay = clock.afterBlockDelay(clock.currentSlot(), ConsensusFork.Fulu)
      check:
        delay <= chronos.milliseconds(2000)
        delay > chronos.milliseconds(1750)

    test "Attestations to a block after the deadline are not held back":
      let clock = clockAt(5)
      check:
        clock.afterBlockDelay(clock.currentSlot(), ConsensusFork.Izar) ==
          ZeroDuration

proc treeCacheTests() =
  suite "PQ tree cache":
    setup:
      let path = testPath()

    teardown:
      discard tryRemoveFile(path)
      discard tryRemoveFile(path & ".tmp")

    test "Records are read back":
      let records = [testRecord(0), testRecord(1, 5), testRecord(2, vrfNodes = 0)]
      writeRecords(path, records)
      check:
        readPqTreeCache(path) == @records
        not fileExists(path & ".tmp")
        readPqTreeCache(path & ".absent").len == 0

    test "Caches of unexpected sizes are not written":
      var
        writer = PqTreeCacheWriter.init(path).expect("writer")
        record = testRecord(0)
      record.xmssTrees.setLen(record.xmssTrees.len - 1)
      check writer.add(record).isErr
      record = testRecord(0, xmssNodes = 0)
      check writer.add(record).isErr
      record = testRecord(0)
      record.vrfRecord.setLen(VRF_VALUE_SIZE + 8)
      check writer.add(record).isErr
      record = testRecord(0)
      record.vrfRecord.setLen(record.vrfRecord.len - 1)
      check writer.add(record).isErr
      writer.abandon()
      check:
        not fileExists(path)
        not fileExists(path & ".tmp")

    test "A damaged record ends the reading":
      let records = [testRecord(0), testRecord(1), testRecord(2)]
      writeRecords(path, records)
      let data = io2.readAllBytes(path).expect("file")

      # In the caches of the second record
      var damaged = data
      damaged[data.len div 2] = damaged[data.len div 2] xor 1
      check io2.writeFile(path, damaged).isOk
      check readPqTreeCache(path) == @[records[0]]

      # Cut short within the third record
      check io2.writeFile(path, data.toOpenArray(0, data.len - 10)).isOk
      check readPqTreeCache(path) == @[records[0], records[1]]

      # Not such a file
      damaged = data
      damaged[0] = damaged[0] xor 1
      check io2.writeFile(path, damaged).isOk
      check readPqTreeCache(path).len == 0

    test "A file that is not finished leaves the previous one":
      let records = [testRecord(0)]
      writeRecords(path, records)
      var writer = PqTreeCacheWriter.init(path).expect("writer")
      writer.add(testRecord(1)).expect("record written")
      writer.abandon()
      check:
        readPqTreeCache(path) == @records
        not fileExists(path & ".tmp")

    proc newPool(path: string): ValidatorPool =
      var pool = ValidatorPool.init(nil, false)
      for i in 0 ..< 2:
        discard pool.addValidator(
          KeystoreData(
            kind: KeystoreKind.Local,
            pubkey: MockPubKeys[ValidatorIndex(i)],
            privateKey: MockPrivKeys[ValidatorIndex(i)]),
          default(Eth1Address), 0'u64)
      pool.pqTreeCachePath = path
      pool.pqKeyRanges = Opt.some testRanges
      pool

    proc validator(pool: ValidatorPool, index: int): AttachedValidator =
      pool.getValidator(MockPubKeys[ValidatorIndex(index)]).expect("validator")

    test "Keys of local validators are kept across restarts":
      # The first run hashes the trees and writes their caches
      var first = newPool(path)
      check first.loadPqTreeCache().len == 0
      first.initPqKeys(default(XmssTreeCaches), GENESIS_SLOT)
      check not fileExists(path)
      first.savePqTreeCache()
      let written = readPqTreeCache(path)
      check written.len == 2
      for record in written:
        check:
          record.xmssTrees.len == xmssCacheSize(testRanges.xmss)
          record.vrfRecord.len == vrfRecordSize(testRanges.vrf)

      # The next one loads them
      var second = newPool(path)
      let caches = second.loadPqTreeCache()
      check caches.len == 2
      second.initPqKeys(caches, GENESIS_SLOT)
      for i in 0 ..< 2:
        let
          loaded = second.validator(i)
          hashed = first.validator(i)
        check:
          loaded.xmssPubkey.isSome
          loaded.xmssPubkey == hashed.xmssPubkey
          loaded.vrfRoot == hashed.vrfRoot
          loaded.pqKeys.vrf.proof(77) == hashed.pqKeys.vrf.proof(77)
      # Validators with PQ keys are not loaded again
      check second.loadPqTreeCache().len == 0

      # The file is written again only when the keys have changed
      check tryRemoveFile(path)
      second.savePqTreeCache()
      check not fileExists(path)

    test "Caches of other keys are not used: the trees are hashed":
      var first = newPool(path)
      first.initPqKeys(default(XmssTreeCaches), GENESIS_SLOT)
      first.savePqTreeCache()

      # The XMSS cache of the first validator is that of another key, and its
      # VRF cache is damaged, with a digest that matches them
      var records = readPqTreeCache(path)
      check records.len == 2
      for record in records.mitems:
        if record.pubkey == MockPubKeys[ValidatorIndex(0)]:
          record.xmssPubkey.data[0] = record.xmssPubkey.data[0] xor 1
          record.vrfRecord[^1] = record.vrfRecord[^1] xor 1
      writeRecords(path, records)

      var second = newPool(path)
      second.initPqKeys(second.loadPqTreeCache(), GENESIS_SLOT)
      for i in 0 ..< 2:
        check:
          second.validator(i).xmssPubkey == first.validator(i).xmssPubkey
          second.validator(i).vrfRoot == first.validator(i).vrfRoot
      # The keys hashed again are written anew
      second.savePqTreeCache()
      for record in readPqTreeCache(path):
        let i = if record.pubkey == MockPubKeys[ValidatorIndex(0)]: 0 else: 1
        check record.xmssPubkey == first.validator(i).xmssPubkey.get

    test "Keys over other ranges are other keys":
      var
        first = newPool(path)
        second = newPool(path & ".other")
      second.pqKeyRanges = Opt.some PqKeyRanges(
        xmss: (0'u32, 1023'u32), vrf: (0'u32, 2047'u32))
      first.initPqKeys(default(XmssTreeCaches), GENESIS_SLOT)
      second.initPqKeys(default(XmssTreeCaches), GENESIS_SLOT)
      check:
        first.validator(0).xmssPubkey != second.validator(0).xmssPubkey
        first.validator(0).vrfRoot != second.validator(0).vrfRoot
        # A slot outside the range of the VRF key has no RANDAO reveal
        second.validator(0).getVrfProof(Slot(2047)).isOk
        second.validator(0).getVrfProof(Slot(2048)).isErr

proc leafRecordTests() =
  suite "PQ leaf record of the validator pool":
    let dir =
      getTempDir() / "nimbus-test-pq-pool-leaves-" & $getCurrentProcessId()

    proc removeRecord() =
      try:
        os.removeDir(dir)
      except OSError:
        raiseAssert "temporary directory"

    setup:
      removeRecord()
    teardown:
      removeRecord()

    proc signedLeaves(currentSlot: Slot, targets: Slice[int]): seq[uint64] =
      ## The leaves that a node started at ``currentSlot`` signs at
      var pool = ValidatorPool.init(nil, false)
      pool.pqKeyRanges = Opt.some testRanges
      pool.xmssLeafRecord = XmssLeafRecord.init(dir).expect("record")
      let validator = pool.addValidator(
        KeystoreData(
          kind: KeystoreKind.Local,
          pubkey: MockPubKeys[ValidatorIndex(0)],
          privateKey: MockPrivKeys[ValidatorIndex(0)]),
        default(Eth1Address), 0'u64)
      pool.initPqKeys(default(XmssTreeCaches), currentSlot)
      var res: seq[uint64]
      for target in targets:
        let signature =
          try:
            waitFor validator.getPqAttestationSignature(
              Fork(), default(Eth2Digest),
              AttestationData(slot: Slot(target)))
          except CancelledError:
            raiseAssert "not cancelled"
        res.add signature.expect("signed").getLeafIndex()
      pool.xmssLeafRecord.close()
      res

    test "No leaf is used again after a restart or without the record":
      check:
        # Leaf 0 is that of the proof of possession of a registered key
        signedLeaves(Slot(0), 0 .. 2) == @[1'u64, 2, 3]
        # A restart continues from the record, whatever the slot
        signedLeaves(Slot(100), 3 .. 4) == @[4'u64, 5]
      # The record is lost, or the key has moved to another node
      removeRecord()
      check:
        signedLeaves(Slot(100), 5 .. 6) == @[100'u64, 101]
        signedLeaves(Slot(200), 7 .. 7) == @[102'u64]

# In procedures: the garbage collector takes a limited number of global
# variables, which those of the suites of `all_tests` would exceed
validatorClientTests()
attestationTimingTests()
treeCacheTests()
leafRecordTests()
