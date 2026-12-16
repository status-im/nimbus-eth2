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
  leaves: XMSSLeafRange = (1000'u32, 1000'u32 + 2047)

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
      key.sign(999, msg).isNone
      key.sign(1000 + 2048, msg).isNone
      newXMSSSecretKey(toSha256Digest("seed".toBytes), (5'u32, 4'u32)).isNone

  test "Public parameter is the second half of the public key":
    let
      seed = toSha256Digest("seed".toBytes)
      key = newXMSSSecretKey(seed, leaves).expect("key")
    check:
      xmssPublicParam(seed, leaves) == Opt.some(key.pubkey.publicParam)
      # A key over another range is another key
      xmssPublicParam(seed, (1000'u32, 1000'u32 + 2048)) !=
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
    # The layout of the records of the `.xmss` file of the genesis tooling
    check:
      cache.len == xmssCacheSize(leaves)
      xmssCacheSize((0'u32, 65535'u32)) == 1288
    let loaded = newXMSSSecretKey(seed, key.pubkey, cache).expect("loaded")
    check:
      loaded.pubkey == key.pubkey
      loaded.leaves == leaves
    for leaf in [1000'u64, 2500, 3047]:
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
      waitFor(key.signAsync(999, msg, taskpool)).isNone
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

suite "PQ VRF tree":
  test "VRF root matches the shared test vector":
    # The test vector of Lighthouse's orb-devnet-0 VRF tree (leanVM
    # bindings-v0.24.0-beta.1, whose keys 0.24.0 keeps): seed `[9; 32]` over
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
      cache = key.cache()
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

suite "PQ legacy keys":
  test "Keys of validators that did not register are derived with shake256":
    # A BLS public key of 48 bytes of 9, and the first 40 bytes of what
    # SHAKE256 makes of it with the domain byte of each key appended
    var pubkey: ValidatorPubKey
    for i in 0 ..< pubkey.blob.len:
      pubkey.blob[i] = 9
    check:
      compute_legacy_xmss_pubkey(pubkey).toHex() ==
        "0x43844de7232bfa4d10b40a1c6e0503ac87ad4144903bc9dd93de072369aa7dba" &
        "b5d9911892ff9a31"
      compute_legacy_vrf_root(pubkey).toHex() ==
        "0xf8695a12224a51d6d6e7dc06d8d8f072f7e037dbfd3c2b1c1c28a230cf40f35e" &
        "8122c6e79fb4aa3e"
      is_legacy_pubkey(pubkey)
      compute_deposit_pubkey(pubkey) == compute_legacy_xmss_pubkey(pubkey)

  test "An XMSS key in a deposit follows an 8-byte prefix":
    var pubkey: ValidatorPubKey
    for i in 8 ..< pubkey.blob.len:
      pubkey.blob[i] = byte(i)
    let key = compute_deposit_pubkey(pubkey)
    check:
      not is_legacy_pubkey(pubkey)
      key.blob[0] == 8
      key.blob[^1] == 47
      key.toDepositPubkey() == pubkey

import ../beacon_chain/spec/[keystore, pq_seeds]

suite "PQ key seeds (ERC-8517)":
  const
    trezorSeed = "c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e5" &
      "3495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04"
    hoodiChainId = 560048'u64

  proc accountSeed(seed: string, chainId, role, account: uint64): string {.
      raises: [ValueError].} =
    derive_account_seed(
      hexToSeqByte(seed), chainId, role, account).get().toHex()

  test "Master node":
    let master = derive_master_node(hexToSeqByte(trezorSeed)).get()
    check:
      master.key.toHex() ==
        "677bd6e9a2326115c3ab6bba3b781135e055220703b4049b3a68f3b44e3bc6ce"
      master.chain_code.toHex() ==
        "608452b43eb5cffb4c40cad053235bd7daae1dcab03c53ccdfea69a7e92982ce"

  test "Validator accounts":
    let account0 = derive_account_seed(
      hexToSeqByte(trezorSeed), 1, ROLE_VALIDATOR, 0).get()
    check:
      account0.toHex() ==
        "78897286a417216b2c8fed7023496767bff03e25ce194c3c8123ab1a93feaed1"
      derive_xmss_seed(account0).toHex() ==
        "aa81fb7ad2abaadad451a643181480e0c96b3edbfd71a09aea5fe5032072227e"
      derive_vrf_seed(account0).toHex() ==
        "e5048c4e07939596458c5b78ce63143c8ba44d228254ab5d8e8325349d740b42"

    let account1 = derive_account_seed(
      hexToSeqByte(trezorSeed), 1, ROLE_VALIDATOR, 1).get()
    check:
      account1.toHex() ==
        "6f2f82f43e691d722ec3b2c3c6acd4e27e171089c32147e5b9287d18be9c34c1"
      derive_xmss_seed(account1).toHex() ==
        "635f163bd9e56ed4bfd6728a222848d9b165dc239f14addaa92f0831549555bb"
      derive_vrf_seed(account1).toHex() ==
        "8d3511f06d95a8e1a6ec04693bb5ad23c6315981472872529f70ef95795f528b"

  test "Roles and networks have keys of their own":
    let builder = derive_account_seed(
      hexToSeqByte(trezorSeed), 1, ROLE_BUILDER, 0).get()
    check:
      builder.toHex() ==
        "c7e588290de2bacb01c12a2fdab2e5cb7d92d3eaa0ca7dd4964cc5dadc0004c6"
      derive_xmss_seed(builder).toHex() ==
        "00d635c0a0c0ff0790158dde24c629ccfdf0e91ee5d3d871fc902a470b68c203"

    let hoodi = derive_account_seed(
      hexToSeqByte(trezorSeed), hoodiChainId, ROLE_VALIDATOR, 0).get()
    check:
      hoodi.toHex() ==
        "0c605f1757ec93579bd21b36fc405485831805b12c83f7192a6d8e2e2288f029"
      derive_xmss_seed(hoodi).toHex() ==
        "0e3230b57757ab5f11b934431ddf1e487ef36d66bbd334b00aec0e70f95345ea"
      derive_vrf_seed(hoodi).toHex() ==
        "170aed89e7a5927d5d51f4879f26c35f20fc09fdc4d921bae4e9decd336b8e53"

  test "Largest chain ID and account":
    const seed =
      "3141592653589793238462643383279502884197169399375105820974944592"
    let
      master = derive_master_node(hexToSeqByte(seed)).get()
      account = derive_account_seed(
        hexToSeqByte(seed), HARDENED_OFFSET - 1, ROLE_VALIDATOR,
        HARDENED_OFFSET - 1).get()
    check:
      master.key.toHex() ==
        "4c6871abf495324e1cc4cf7822d24dcfca7e268cd86fb81c79447a3bfe33d433"
      master.chain_code.toHex() ==
        "3f1a9d39e9ecb890cc8f41786055e60eef457d02d00c3f330379057556eb5965"
      account.toHex() ==
        "467efb6bfc0ee03abf8895395464b3b44600de04dd19d1454ca105ddccc3d0c6"
      derive_xmss_seed(account).toHex() ==
        "3379ba16de185155bdb07f291453a6bd7892c2ec2bd18ee4133d849a38b29ca6"
      derive_vrf_seed(account).toHex() ==
        "44c79c2244df1d8e6b4b30393e223681ed1e6f60c8d74640a63dcd7841b49ca6"

  test "Values out of range are refused":
    let seed = hexToSeqByte(trezorSeed)
    check:
      derive_master_node(seed.toOpenArray(0, 14)).isErr()
      derive_master_node(seed & @[0'u8]).isErr()
      derive_master_node(seed.toOpenArray(0, 15)).isOk()
      derive_account_seed(seed, 0, ROLE_VALIDATOR, 0).isErr()
      derive_account_seed(seed, HARDENED_OFFSET, ROLE_VALIDATOR, 0).isErr()
      derive_account_seed(seed, 1, 2, 0).isErr()
      derive_account_seed(seed, 1, ROLE_VALIDATOR, HARDENED_OFFSET).isErr()
      accountSeed(trezorSeed, 1, ROLE_VALIDATOR, 0) !=
        accountSeed(trezorSeed, 2, ROLE_VALIDATOR, 0)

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
      account0 = derive_account_seed(seed, chainId, ROLE_VALIDATOR, 0).get()
      account1 = derive_account_seed(seed, chainId, ROLE_VALIDATOR, 1).get()
    check:
      account0.toHex() ==
        "55fbb215782cdb01ef92bcbdea7b437a5515b505513175c63c89155c75204f8e"
      derive_xmss_seed(account0).toHex() ==
        "b4d657dc50d99079133fae51fcc31fad26ec6b0c015fa5935996a3cebe3f92ce"
      derive_vrf_seed(account0).toHex() ==
        "8f08bcd86f555c7254b14cb2f9b35afaea02a09eb79e7c60b59d11ec9f5ca9fa"
      account1.toHex() ==
        "fd3783c0cad0af04cbca453c255fae510bb581569e125798d321be01fb45de13"
      derive_xmss_seed(account1).toHex() ==
        "b6903608efa51df64db66792d6000d31fc2d5b95e1f7ed53a8dc203bc1838cb1"
      derive_vrf_seed(account1).toHex() ==
        "7982f43ebd688c15a05996ac701abbf8968821a2753ec5d66f30b68971d2292d"


suite "PQ committees":
  test "The committee count per slot follows the cap of the network":
    var cfg = defaultRuntimeConfig
    let validators = 4'u64 * SLOTS_PER_EPOCH * TARGET_COMMITTEE_SIZE
    check:
      cfg.X_MAX_COMMITTEE_COUNT_PER_SLOT == MAX_COMMITTEES_PER_SLOT_PQ
      cfg.X_COMMITTEE_COUNTS.len == 0
      committeeCountPerSlotPq(validators, Epoch(0)) == 4
    cfg.X_MAX_COMMITTEE_COUNT_PER_SLOT = 1
    setXMaxCommitteeCountPerSlot(cfg)
    check:
      committeeCountPerSlotPq(validators, Epoch(0)) == 1
      get_committee_count_per_slot(
        ConsensusFork.Pq, validators, Epoch(0)) == 1
      get_committee_count_per_slot(
        ConsensusFork.Gloas, validators, Epoch(0)) == 4
    setXMaxCommitteeCountPerSlot(defaultRuntimeConfig)
    check committeeCountPerSlotPq(validators, Epoch(0)) == 4

  test "The committee count rotates through the configured counts":
    var cfg = defaultRuntimeConfig
    let validators = 4'u64 * SLOTS_PER_EPOCH * TARGET_COMMITTEE_SIZE
    cfg.PQ_FORK_EPOCH = GENESIS_EPOCH
    cfg.X_COMMITTEE_COUNTS = @[4'u64, 2, 1]
    setXMaxCommitteeCountPerSlot(cfg)
    check:
      # Each count is held for eight epochs, whatever the validator count
      committeeCountPerSlotPq(validators, Epoch(0)) == 4
      committeeCountPerSlotPq(validators, Epoch(7)) == 4
      committeeCountPerSlotPq(validators, Epoch(8)) == 2
      committeeCountPerSlotPq(validators, Epoch(15)) == 2
      committeeCountPerSlotPq(validators, Epoch(16)) == 1
      committeeCountPerSlotPq(validators, Epoch(23)) == 1
      # ... and the list starts over after the last one
      committeeCountPerSlotPq(validators, Epoch(24)) == 4
      committeeCountPerSlotPq(2 * validators, Epoch(9)) == 2
      get_committee_count_per_slot(
        ConsensusFork.Pq, validators, Epoch(40)) == 1
      get_committee_count_per_slot(
        ConsensusFork.Gloas, validators, Epoch(40)) == 4
    cfg.X_COMMITTEE_COUNTS = @[1'u64]
    setXMaxCommitteeCountPerSlot(cfg)
    check committeeCountPerSlotPq(validators, Epoch(100)) == 1
    setXMaxCommitteeCountPerSlot(defaultRuntimeConfig)
    check committeeCountPerSlotPq(validators, Epoch(8)) == 4

  test "A genesis has to fit every configured committee count":
    var cfg = defaultRuntimeConfig
    let perCommittee = SLOTS_PER_EPOCH * TARGET_COMMITTEE_SIZE
    check check_x_committee_counts(cfg, 1).isOk()
    cfg.PQ_FORK_EPOCH = GENESIS_EPOCH
    cfg.X_COMMITTEE_COUNTS = @[4'u64, 2, 1]
    check:
      check_x_committee_counts(cfg, 4 * perCommittee).isOk()
      # Too few validators for the stage of four committees
      check_x_committee_counts(cfg, 4 * perCommittee - 1).isErr()
      # Too many for the stage of one committee
      check_x_committee_counts(
        cfg, SLOTS_PER_EPOCH * MAX_VALIDATORS_PER_COMMITTEE + 1).isErr()
    cfg.X_COMMITTEE_COUNTS = @[3'u64]
    check check_x_committee_counts(cfg, 4 * perCommittee).isErr()
    cfg.X_COMMITTEE_COUNTS = @[2'u64]
    cfg.X_MAX_COMMITTEE_COUNT_PER_SLOT = 1
    check check_x_committee_counts(cfg, 4 * perCommittee).isErr()
    cfg.X_MAX_COMMITTEE_COUNT_PER_SLOT = MAX_COMMITTEES_PER_SLOT_PQ
    cfg.PQ_FORK_EPOCH = Epoch(1)
    check check_x_committee_counts(cfg, 4 * perCommittee).isErr()

import ../beacon_chain/spec/pq_stark

proc starkFixtures(): auto =
  let
    keys = newXMSSSecretKeys([toSha256Digest("a".toBytes),
                              toSha256Digest("b".toBytes)], leaves)
    k0 = keys[0].get
    k1 = keys[1].get
    leaf = 1007'u64
    msgA = Eth2Digest(data: toSha256Digest("msgA".toBytes))
    msgB = Eth2Digest(data: toSha256Digest("msgB".toBytes))
  (XMSSAggregateStatement(pubkeys: @[k0.pubkey, k1.pubkey],
                          leaf_index: leaf, message: msgA),
   XMSSAggregateStatement(pubkeys: @[k1.pubkey], leaf_index: leaf, message: msgB),
   @[k0.sign(leaf, msgA.data).get, k1.sign(leaf, msgA.data).get],
   @[k1.sign(leaf, msgB.data).get])

suite "PQ STARK backends":
  for kind in [StarkBackendKind.Reference, StarkBackendKind.LeanVM]:
    test "Prove, verify and merge: " & $kind:
      block:
        let (stA, stB, sigsA, sigsB) = starkFixtures()
        check configureStark(StarkConfig(
          kind: kind, logInvRate: DefaultLogInvRate)).isOk
        let
          pA = waitFor(proveAggregates(@[stA], @[sigsA])).expect("proof A")
          pB = waitFor(proveAggregates(@[stB], @[sigsB])).expect("proof B")
        check:
          verifyAggregates([stA], pA)
          verifyAggregates([stB], pB)
          not verifyAggregates([stB], pA)
          verifyAggregates([], [])
        let merged = waitFor(mergeProofs(@[(@[stA], pA), (@[stB], pB)])).expect("merge")
        check:
          verifyAggregates([stA, stB], merged)
          not verifyAggregates([stA], merged)
        # The tests that follow prove nothing with leanVM
        check configureStark(StarkConfig(
          kind: StarkBackendKind.Reference,
          logInvRate: DefaultLogInvRate)).isOk
