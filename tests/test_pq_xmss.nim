# beacon_chain
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}
{.used.}

import
  unittest2,
  chronos, taskpools,
  stew/byteutils,
  ../beacon_chain/spec/xmss

const
  # A small range, so that the tests hash few one-time keys
  leaves: XMSSLeafRange = (0'u32, 2047'u32)

proc leanXmssTests() =
  suite "PQ leanXMSS":
    test "Sign and verify inside the range of the key":
      let
        key = newXMSSSecretKey(toSha256Digest("seed".toBytes), leaves).expect(
          "key")
        msg = toSha256Digest("message".toBytes)
        leaf = 1005'u64
      let sig = key.sign(leaf, msg).expect("sig")
      check:
        key.leaves == leaves
        sig.getLeafIndex() == leaf
        verify(key.pubkey, leaf, msg, sig)
        not verify(key.pubkey, leaf + 1, msg, sig)
        not verify(key.pubkey, leaf, toSha256Digest("other".toBytes), sig)
        # A signing root is signed padded with zero bytes to 40 bytes
        toXmssMessage(msg).get()[32 ..< 40] == default(array[8, byte])
        verify(key.pubkey, leaf, toXmssMessage(msg).get(), sig)
        key.sign(leaf, msg.toOpenArray(0, 30)).isNone
        # Outside the range
        key.sign(2048, msg).isNone
      # The leaves of a key are `0 .. 2^b - 1`
      for range in [
          (5'u32, 4'u32), (0'u32, 2'u32), (1'u32, 2'u32), (8'u32, 15'u32)]:
        check:
          not range.isXmssLifetime
          newXMSSSecretKey(toSha256Digest("seed".toBytes), range).isNone
          xmssPublicParam(toSha256Digest("seed".toBytes), range).isNone

    test "Leaves by log lifetime":
      check:
        lifetimeRange(0) == (0'u32, 0'u32)
        lifetimeRange(16) == (0'u32, 65535'u32)
        lifetimeRange(32) == (0'u32, high(uint32))
      for b in 0'u8 .. 32'u8:
        check lifetimeRange(b).isXmssLifetime

    test "Signing around the end of a subtree of the cached level":
      # The next subtree is hashed ahead in the background, which changes
      # nothing about the signatures
      let
        range = lifetimeRange(14)
        key = newXMSSSecretKey(toSha256Digest("seed".toBytes), range).expect(
          "key")
        msg = toSha256Digest("message".toBytes)
        boundary = 1'u64 shl XMSS_CACHED_LEVEL
      key.prepare(0)
      key.prepare(1'u64 shl 40)
      for leaf in [0'u64, boundary - 1000, boundary - 1, boundary,
          boundary + 1, 2 * boundary - 1]:
        check verify(key.pubkey, leaf, msg, key.sign(leaf, msg).expect("sig"))

    test "Public parameter is the first half of the public key":
      let
        seed = toSha256Digest("seed".toBytes)
        key = newXMSSSecretKey(seed, leaves).expect("key")
      check:
        xmssPublicParam(seed, leaves) == Opt.some(key.pubkey.publicParam)
        # A key over another range is another key
        xmssPublicParam(seed, lifetimeRange(12)) !=
          Opt.some(key.pubkey.publicParam)
        xmssPublicParam(toSha256Digest("other".toBytes), leaves) !=
          Opt.some(key.pubkey.publicParam)
        xmssPublicParam(seed.toOpenArray(0, 30), leaves).isNone

    test "Key loads from its tree cache":
      let
        seed = toSha256Digest("seed".toBytes)
        key = newXMSSSecretKey(seed, leaves).expect("key")
        msg = toSha256Digest("message".toBytes)
        cache = key.treeCache()
      check:
        cache.len == xmssCacheSize(leaves)
        xmssCacheSize(lifetimeRange(16)) == 8 + 20 * 8
        xmssCacheSize(lifetimeRange(32)) == 10485770 - 2
      let loaded = newXMSSSecretKey(seed, key.pubkey, cache).expect("loaded")
      check:
        loaded.pubkey == key.pubkey
        loaded.leaves == leaves
      for leaf in [0'u64, 1500, 2047]:
        let sig = loaded.sign(leaf, msg).expect("sig")
        check:
          verify(key.pubkey, leaf, msg, sig)
          # A loaded key signs as the key it was saved from
          sig == key.sign(leaf, msg).expect("sig")

    test "Signing in a thread gives the same signatures":
      let
        key = newXMSSSecretKey(toSha256Digest("seed".toBytes), leaves).expect(
          "key")
        msg = toSha256Digest("message".toBytes)
      var taskpool = Taskpool.new(numThreads = 3)
      var futures: seq[Future[Opt[XMSSSignature]].Raising([CancelledError])]
      for leaf in 1000'u64 ..< 1006:
        futures.add key.signAsync(leaf, msg, taskpool)
      for leaf in 1000'u64 ..< 1006:
        let sig = waitFor(futures[int(leaf - 1000)]).expect("sig")
        check:
          verify(key.pubkey, leaf, msg, sig)
          sig == key.sign(leaf, msg).expect("sig")
      check:
        # Beyond the leaves of a key
        waitFor(key.signAsync(1'u64 shl 32, msg, taskpool)).isNone
        waitFor(key.signAsync(2048, msg, taskpool)).isNone
        # Without a thread to spare, in place
        waitFor(key.signAsync(1009, msg, nil)) == key.sign(1009, msg)
      taskpool.shutdown()

    test "Keys made in a batch are the keys made one by one":
      let
        seeds = [toSha256Digest("one".toBytes), toSha256Digest("two".toBytes)]
        keys = newXMSSSecretKeys(seeds, leaves, threads = 2)
      check:
        keys.len == 2
        newXMSSSecretKeys(default(seq[array[32, byte]]), leaves).len == 0
      for i, seed in seeds:
        check keys[i].expect("key").pubkey ==
          newXMSSSecretKey(seed, leaves).expect("key").pubkey

    test "Tree cache of another key is refused":
      let
        seed = toSha256Digest("seed".toBytes)
        otherSeed = toSha256Digest("other".toBytes)
        key = newXMSSSecretKey(seed, leaves).expect("key")
        other = newXMSSSecretKey(otherSeed, leaves).expect("other")
      var cache = key.treeCache()
      check:
        newXMSSSecretKey(otherSeed, other.pubkey, cache).isNone
        newXMSSSecretKey(otherSeed, key.pubkey, cache).isNone
        newXMSSSecretKey(seed, other.pubkey, cache).isNone
        # Truncated
        newXMSSSecretKey(
          seed, key.pubkey, cache.toOpenArray(0, cache.len - 2)).isNone
        newXMSSSecretKey(seed, key.pubkey, default(seq[byte])).isNone
      # A damaged range, and a damaged node
      cache[0] = cache[0] xor 1
      check newXMSSSecretKey(seed, key.pubkey, cache).isNone
      cache[0] = cache[0] xor 1
      cache[^1] = cache[^1] xor 1
      check newXMSSSecretKey(seed, key.pubkey, cache).isNone
      cache[^1] = cache[^1] xor 1
      check newXMSSSecretKey(seed, key.pubkey, cache).isSome

import ../beacon_chain/spec/pq_vrf

proc vrfTreeTests() =
  suite "PQ VRF tree":
    test "VRF root matches the shared test vector":
      # The test vector of Lighthouse's orb-devnet-0 VRF tree (leanVM
      # bindings-v0.24.0-beta.1, whose VRF keys are kept since): seed `[9; 32]` over
      # the slots `0..=1023`
      var seed: array[32, byte]
      for b in seed.mitems: b = 9
      let key = newVrfKeys([seed], (0'u32, 1023'u32))[0].expect("key")
      check key.root.toHex() == "0x0f698fdb8356588072fd0dbb0b78dbb07a48ed3e" &
        "1d338a4fd70aa01a7c30f2452663a997808be731"

    test "VRF proofs verify under their root and slot only":
      let
        slots: VrfSlotRange = (4096'u32, 4096'u32 + 4095)
        key = newVrfKeys(
          [toSha256Digest("vrf".toBytes)], slots)[0].expect("key")
        proof = key.proof(5000).expect("proof")
      check:
        verifyVrfProof(key.root, 5000, proof)
        not verifyVrfProof(key.root, 5001, proof)
        # The leaf commits to all 64 bits of the slot
        not verifyVrfProof(key.root, 5000 + (1'u64 shl 32), proof)
        key.proof(4095).isNone
        key.proof(4096 + 4096).isNone
        key.proof(1'u64 shl 32).isNone
      var tampered = proof
      tampered[0].blob[0] = tampered[0].blob[0] xor 1
      check not verifyVrfProof(key.root, 5000, tampered)

    test "VRF key loads from its cache only":
      let
        seed = toSha256Digest("vrf".toBytes)
        slots: VrfSlotRange = (0'u32, 2047'u32)
        key = newVrfKeys([seed], slots)[0].expect("key")
        cache = key.cacheRecord()
      # The layout of the records of the `.vrf` file of the genesis tooling,
      # after their root
      check:
        cache.len == vrfCacheSize(slots)
        vrfRecordSize((0'u32, 1048575'u32)) == 41008
      let loaded = newVrfKey(seed, key.root, cache).expect("loaded")
      for slot in [0'u64, 777, 2047]:
        check loaded.proof(slot) == key.proof(slot)
      var damaged = cache
      damaged[^1] = damaged[^1] xor 1
      check:
        newVrfKey(seed, key.root, damaged).isNone
        newVrfKey(toSha256Digest("other".toBytes), key.root, cache).isNone
        newVrfKey(seed, key.root, cache.toOpenArray(0, cache.len - 2)).isNone

    test "VRF keys made in a batch are the keys made one by one":
      let
        seeds = [toSha256Digest("one".toBytes), toSha256Digest("two".toBytes)]
        slots: VrfSlotRange = (0'u32, 1023'u32)
        keys = newVrfKeys(seeds, slots, threads = 2)
      check:
        keys[0].get.root != keys[1].get.root
        keys[1].get.root == newVrfKeys([seeds[1]], slots)[0].get.root

import ../beacon_chain/spec/beaconstate

proc legacyKeysTests() =
  suite "PQ legacy keys":
    test "Key of a validator that did not register is the start of its BLS key":
      var pubkey: ValidatorPubKey
      for i in 0 ..< pubkey.blob.len:
        pubkey.blob[i] = byte(i + 1)
      let key = compute_legacy_xmss_pubkey(pubkey)
      check:
        key.blob[0] == 1
        key.blob[^1] == 40

import ../beacon_chain/spec/[keystore, pq_seeds]

proc keySeedsTests() =
  suite "PQ key seeds (ERC-8517)":
    const
      trezorSeed = "c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e5" &
        "3495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04"
      hoodiChainId = 560048'u64

    proc accountSeed(
        seed: string, chainId, role, account, generation: uint64): string {.
        raises: [ValueError].} =
      derive_account_seed(
        hexToSeqByte(seed), chainId, role, account, generation).get().toHex()

    test "Master node":
      let master = derive_master_node(hexToSeqByte(trezorSeed)).get()
      check:
        master.key.toHex() ==
          "677bd6e9a2326115c3ab6bba3b781135e055220703b4049b3a68f3b44e3bc6ce"
        master.chain_code.toHex() ==
          "608452b43eb5cffb4c40cad053235bd7daae1dcab03c53ccdfea69a7e92982ce"

    test "Validator accounts":
      let account0 = derive_account_seed(
        hexToSeqByte(trezorSeed), 1, ROLE_VALIDATOR, 0, 0).get()
      check:
        account0.toHex() ==
          "ee1d40066f53bd0d20a88ab57c1280de92664310e9d761cbbdaeca74a4f423ee"
        derive_xmss_seed(account0).toHex() ==
          "ba3b36677abd2e43ea745ce0e5edb213f30ed7d9e57d12af13108bfca66f4143"
        derive_vrf_seed(account0).toHex() ==
          "e1519a65ee50baa9d450c011348cc35676a172de941b5f38b627e104001ede12"

      let account1 = derive_account_seed(
        hexToSeqByte(trezorSeed), 1, ROLE_VALIDATOR, 1, 0).get()
      check:
        account1.toHex() ==
          "608358cb660b25413ae950b20d1b48a247e48b4639cb367d9d7e0864949217ac"
        derive_xmss_seed(account1).toHex() ==
          "c8d90e161986b65ba4006bde8028cdb6d6e4a48fa7d5deaea918a41024d93da4"
        derive_vrf_seed(account1).toHex() ==
          "0456e2076e24bd7881540204d23594b8531e75fdbcd63e03013b56b90efc3149"

    test "Generations of an account have keys of their own":
      let next = derive_account_seed(
        hexToSeqByte(trezorSeed), 1, ROLE_VALIDATOR, 0, 1).get()
      check:
        next.toHex() ==
          "43068227ffb4a0eccf2aa741137bcfce1def34d269be0061751daabdf7e4572e"
        derive_xmss_seed(next).toHex() ==
          "8d256532b45f1ce581becdb15f4f91c2044bc79d2414d8a0326bdc337c4c51cc"
        derive_vrf_seed(next).toHex() ==
          "b233521492f5a56d01591f0b6ed089747049dd5eee459c581a55858051ee273d"

    test "Paths of accounts":
      check:
        parse_account_path("m/5326/3600/560048/1/7/2").get() == PqAccountPath(
          chain_id: 560048, role: ROLE_BUILDER, account: 7, generation: 2)
        parse_account_path("m/5326/3600/1/0/2147483647/0").isOk()
      for path in [
          "", "m", "m/5326/3600/1/0/0", "m/5326/3600/1/0/0/0/0",
          "m/12381/3600/1/0/0/0", "m/5326/3601/1/0/0/0",
          "m/5326/3600/1/0/2147483648/0", "m/5326/3600/1/0/0/2147483648",
          "m/5326/3600/1/0/-1/0", "m/5326/3600/1/0//0", "m/5326/3600/1/0/0/0'",
          "M/5326/3600/1/0/0/0", "m/5326/3600/1/0/18446744073709551616/0"]:
        check parse_account_path(path).isErr()

    test "Roles and networks have keys of their own":
      let builder = derive_account_seed(
        hexToSeqByte(trezorSeed), 1, ROLE_BUILDER, 0, 0).get()
      check:
        builder.toHex() ==
          "470b58a1f4c83393bb23a1624580572e97498ee71db90638020242ba5e32dfb8"
        derive_xmss_seed(builder).toHex() ==
          "52789e0af71ff8a311bb238c676102c07041405c3459462593751183b1914791"

      let hoodi = derive_account_seed(
        hexToSeqByte(trezorSeed), hoodiChainId, ROLE_VALIDATOR, 0, 0).get()
      check:
        hoodi.toHex() ==
          "18a45e80de0890e3fd960d7c292d99d1f1e47c2f718ca3519a3882765a58374e"
        derive_xmss_seed(hoodi).toHex() ==
          "77b9c9d51131b2838a1925b1a96b13a8d4365ab2d7422d2ce09cad8b0164101a"
        derive_vrf_seed(hoodi).toHex() ==
          "895afc24e4eb57281c848149244f667446b10ad73f327e0eb5e60471563b4fed"

    test "Largest chain ID, account and generation":
      const seed =
        "3141592653589793238462643383279502884197169399375105820974944592"
      let
        master = derive_master_node(hexToSeqByte(seed)).get()
        account = derive_account_seed(
          hexToSeqByte(seed), HARDENED_OFFSET - 1, ROLE_VALIDATOR,
          HARDENED_OFFSET - 1, HARDENED_OFFSET - 1).get()
      check:
        master.key.toHex() ==
          "4c6871abf495324e1cc4cf7822d24dcfca7e268cd86fb81c79447a3bfe33d433"
        master.chain_code.toHex() ==
          "3f1a9d39e9ecb890cc8f41786055e60eef457d02d00c3f330379057556eb5965"
        account.toHex() ==
          "ee80d82949019113c4bac1dc6179d02ab0dcf2c2a57cf22a7e34af531d97097e"
        derive_xmss_seed(account).toHex() ==
          "a25e5720b4f13345f1dff03ef8ecb7498fe88160f0789260a253b24464345d24"
        derive_vrf_seed(account).toHex() ==
          "835f93ded2fcbf3503f479e018dcaa9a0746e637696a2c2b9530131665701239"

    test "Values out of range are refused":
      let seed = hexToSeqByte(trezorSeed)
      check:
        derive_master_node(seed.toOpenArray(0, 14)).isErr()
        derive_master_node(seed & @[0'u8]).isErr()
        derive_master_node(seed.toOpenArray(0, 15)).isOk()
        derive_account_seed(seed, 0, ROLE_VALIDATOR, 0, 0).isErr()
        derive_account_seed(
          seed, HARDENED_OFFSET, ROLE_VALIDATOR, 0, 0).isErr()
        derive_account_seed(seed, 1, 2, 0, 0).isErr()
        derive_account_seed(
          seed, 1, ROLE_VALIDATOR, HARDENED_OFFSET, 0).isErr()
        derive_account_seed(
          seed, 1, ROLE_VALIDATOR, 0, HARDENED_OFFSET).isErr()
        accountSeed(trezorSeed, 1, ROLE_VALIDATOR, 0, 0) !=
          accountSeed(trezorSeed, 2, ROLE_VALIDATOR, 0, 0)

    test "Accounts of a devnet mnemonic":
      # Accounts 0 and 1 of the validators of a devnet with chain ID 3151908
      const
        mnemonic = "giant issue aisle success illegal bike spike question " &
          "tent bar rely arctic volcano long crawl hungry vocal artwork " &
          "sniff fantasy very lucky have athlete"
        chainId = 3151908'u64
      var validated: Mnemonic
      check validateMnemonic(mnemonic, validated)
      let
        seed = seq[byte](getSeed(validated, KeystorePass.init ""))
        account0 = derive_account_seed(seed, chainId, ROLE_VALIDATOR, 0, 0).get()
        account1 = derive_account_seed(seed, chainId, ROLE_VALIDATOR, 1, 0).get()
      check:
        account0.toHex() ==
          "08ff642e4873042f298490810603a8818db998a1fd82c0a8caa0686251c638d5"
        derive_xmss_seed(account0).toHex() ==
          "f4bba5841818d70d819165f08be97dca2b8c04d0521ae32f99e2dae850fe395e"
        derive_vrf_seed(account0).toHex() ==
          "0e9cfb3775e75f766d2bd88b80e60547a18d20d7d242bb9056243d21936eec5c"
        account1.toHex() ==
          "b4bac393b3e092e32f58782aee23825531d5eb32c0772522c9831388845e966e"
        derive_xmss_seed(account1).toHex() ==
          "709b985b39c3ea2633cb64b3705a85d6dfe67f056d3e46ba7860f52c421dfd9e"
        derive_vrf_seed(account1).toHex() ==
          "51ba069682a45b11a149e8dca3f084d373e12fdd517e06a845071fbf5570ded7"

import
  std/os,
  eth/db/kvstore_sqlite3,
  ../beacon_chain/spec/[signatures, forks],
  ../beacon_chain/validators/xmss_leaf_record

proc xmssLeafCounterTests() =
  suite "PQ XMSS leaf counter":
    test "get_next_xmss_leaf_index stops at XMSS_KEY_LEAVES":
      var counter = XMSSLeafCounter(next_leaf_index: XMSS_KEY_LEAVES - 1)
      check:
        get_next_xmss_leaf_index(counter) == Opt.some(XMSS_KEY_LEAVES - 1)
        counter.next_leaf_index == XMSS_KEY_LEAVES
        get_next_xmss_leaf_index(counter).isNone()

    test "Leaves within the range of the key, each once":
      var counter: XMSSLeafCounter
      check:
        counter.nextLeaf((5'u32, 6'u32)) == Result[uint64, string].ok(5'u64)
        counter.nextLeaf((5'u32, 6'u32)) == Result[uint64, string].ok(6'u64)
        counter.nextLeaf((5'u32, 6'u32)).isErr()
        counter.nextLeaf((5'u32, 6'u32)).isErr()

    test "The record keeps the counter across restarts":
      let
        dir = getTempDir() / "nimbus-test-xmss-leaf-record-" & $getCurrentProcessId()
        a = default(XMSSPubkey)
        b = block:
          var res: XMSSPubkey
          res.blob[0] = 1
          res
      try:
        os.removeDir(dir)
        os.createDir(dir)
      except OSError:
        raiseAssert "temporary directory"
      block:
        let record = XmssLeafRecord.init(dir).expect("record")
        var ca, cb: XMSSLeafCounter
        check:
          record.counter(a).get().isNone()
          record.reserve(a, leaves, ca).get() == 0
          record.reserve(a, leaves, ca).get() == 1
          record.reserve(b, leaves, cb).get() == 0
          record.counter(a).get() == Opt.some XMSSLeafCounter(next_leaf_index: 2)
        record.close()
      block:
        # A counter in memory that is behind the record, as after a restart,
        # continues from the record
        let record = XmssLeafRecord.init(dir).expect("record")
        var ca: XMSSLeafCounter
        check record.reserve(a, leaves, ca).get() == 2
        record.close()
      try:
        os.removeDir(dir)
      except OSError:
        discard

    test "A key without a recorded counter skips leaves by slot":
      check:
        # The first leaf is skipped at genesis as well
        unrecordedCounter((5'u32, 104'u32), Slot(0)).next_leaf_index == 6
        unrecordedCounter((5'u32, 104'u32), Slot(1)).next_leaf_index == 6
        unrecordedCounter((5'u32, 104'u32), Slot(2)).next_leaf_index == 7
        unrecordedCounter((5'u32, 104'u32), Slot(30)).next_leaf_index == 35
        # Half of the leaves are left to sign with
        unrecordedCounter((5'u32, 104'u32), Slot(50)).next_leaf_index == 55
        unrecordedCounter((5'u32, 104'u32), Slot(51)).next_leaf_index == 55
        unrecordedCounter((5'u32, 6'u32), Slot(51)).next_leaf_index == 6
        unrecordedCounter(
          (0'u32, high(uint32)), FAR_FUTURE_SLOT).next_leaf_index == 1'u64 shl 31

    test "The first leaf is left to the proof of possession of the key":
      for first in [0'u32, 5'u32]:
        var counter = unrecordedCounter((first, first + 2), GENESIS_SLOT)
        check:
          counter.nextLeaf((first, first + 2)).get() == first.uint64 + 1
          counter.nextLeaf((first, first + 2)).get() == first.uint64 + 2
          counter.nextLeaf((first, first + 2)).isErr()
        # A key of a single leaf has none left to sign with
        var single = unrecordedCounter((first, first), GENESIS_SLOT)
        check single.nextLeaf((first, first)).isErr()

    test "A damaged counter is not taken for that of an unused key":
      let dir =
        getTempDir() / "nimbus-test-xmss-leaf-damaged-" & $getCurrentProcessId()
      try:
        os.removeDir(dir)
        os.createDir(dir)
      except OSError:
        raiseAssert "temporary directory"
      block:
        let
          db = SqStoreRef.init(dir, XmssLeafRecordName).expect("database")
          table = db.openKvStore("leaf_counters", withoutRowid = true).expect(
            "table")
        table.put(default(XMSSPubkey).blob, [byte 1, 2, 3]).expect("written")
        table.close()
        db.close()
      block:
        let record = XmssLeafRecord.init(dir).expect("record")
        var counter: XMSSLeafCounter
        check:
          record.counter(default(XMSSPubkey)).isErr()
          record.reserve(default(XMSSPubkey), leaves, counter).isErr()
        record.close()
      try:
        os.removeDir(dir)
      except OSError:
        discard

    test "Messages are verified at the leaf their signature carries":
      let
        key = newXMSSSecretKey(toSha256Digest("seed".toBytes), leaves).expect(
          "key")
        fork = Fork()
        gvr = default(Eth2Digest)
        data = AttestationData(slot: Slot(3))
      for leaf in [1000'u64, 1777]:
        let sig = get_attestation_signature(
          fork, gvr, data, key, leaf).expect("sig")
        check:
          sig.getLeafIndex() == leaf
          verify_attestation_signature(fork, gvr, data, key.pubkey, sig)
          not verify_attestation_signature(
            fork, gvr, AttestationData(slot: Slot(4)), key.pubkey, sig)

# In procedures: the garbage collector takes a limited number of global
# variables, which those of the suites of `all_tests` would exceed
leanXmssTests()
vrfTreeTests()
legacyKeysTests()
keySeedsTests()
xmssLeafCounterTests()
