# beacon_chain
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}
{.used.}

import
  std/[os, strutils, typetraits],
  unittest2,
  stew/[byteutils, io2],
  ../beacon_chain/filepath,
  ../beacon_chain/spec/[crypto, keystore, pq_seeds, pq_vrf, xmss],
  ../beacon_chain/validators/[keystore_management, validator_pool]

# The test cases of ERC-8519:
# https://github.com/ethereum/ERCs/blob/6604c3ba0df34ad6c5be614cdf0027e63d8e1fed/ERCS/erc-8519.md#test-cases
const
  scryptVector = """
{
    "crypto": {
        "kdf": {
            "function": "scrypt",
            "params": {
                "dklen": 64,
                "n": 262144,
                "p": 1,
                "r": 8,
                "salt": "cf891b609508bcbb105fd9147f881d9c9e195e1bbd5817b7185be614015de811"
            },
            "message": ""
        },
        "checksum": {
            "function": "sha256",
            "params": {},
            "message": "65b3997a19b966955ccbcbc6ceacb60c8cd0aaddb85d3bc9b19de0d5f4c74bbb"
        },
        "cipher": {
            "function": "aes-256-ctr",
            "params": {
                "iv": "757fb40f98a9654c92ac2497f32d3e46"
            },
            "message": "1eff6e1449779c95f5d2c99d3eb9d6a9a741fdbb8b0cb5a8cec360a4ebf343e1"
        }
    },
    "description": "This is a test keystore that uses scrypt to secure the secret.",
    "scheme": "leanxmss",
    "chain_id": 1,
    "role": 0,
    "pubkey": "a0269a5e0a6e89aa7d01e5b71fa2d2b1796734a007d57ef201f937965ddd48441e9ab761923d6b4f",
    "vrf_root": "52ab4f181f3a989d155dbe786814ad2be2f74e5321ce908cc2ab1c5df996f3f2dc01c333f8dffd3f",
    "path": "m/5326/3600/1/0/0/0",
    "uuid": "8c5b9f4a-2f0e-4b6d-9a3c-1e7d5f2b8a60",
    "version": 5
}"""

  pbkdf2Vector = """
{
    "crypto": {
        "kdf": {
            "function": "pbkdf2",
            "params": {
                "dklen": 64,
                "c": 262144,
                "prf": "hmac-sha256",
                "salt": "794c69e6325692f74cfa6c9c5ec9c9675e5d6027a02acf6152fffc5924cec4eb"
            },
            "message": ""
        },
        "checksum": {
            "function": "sha256",
            "params": {},
            "message": "ad26a4489b8010e3bfe4f102e2686fe16f6a4a9e3efdcbc4a26836723e8cb30f"
        },
        "cipher": {
            "function": "aes-256-ctr",
            "params": {
                "iv": "9e52c11a7896584fcb7adced787c1b07"
            },
            "message": "1351dd9ec0b3b38451fb2873e62caea09e200ec01c9f2fb8243dd27c6ada90bb"
        }
    },
    "description": "This is a test keystore that uses PBKDF2 to secure the secret.",
    "scheme": "leanxmss",
    "chain_id": 1,
    "role": 0,
    "pubkey": "a0269a5e0a6e89aa7d01e5b71fa2d2b1796734a007d57ef201f937965ddd48441e9ab761923d6b4f",
    "vrf_root": "52ab4f181f3a989d155dbe786814ad2be2f74e5321ce908cc2ab1c5df996f3f2dc01c333f8dffd3f",
    "path": "m/5326/3600/1/0/0/0",
    "uuid": "3e1f7a92-6c4d-4b8e-b5a1-9d2c0f6e7b34",
    "version": 5
}"""

  builderVector = """
{
    "crypto": {
        "kdf": {
            "function": "pbkdf2",
            "params": {
                "dklen": 64,
                "c": 262144,
                "prf": "hmac-sha256",
                "salt": "e1c1abd3a7d8834ed4cbc2a3fc06c25c069b436d8ec3245ced8ebba9c2ba7288"
            },
            "message": ""
        },
        "checksum": {
            "function": "sha256",
            "params": {},
            "message": "ac27fcb66a942c3a144363b55a168e6cb68b0e98c70a24d930eb87f18df44190"
        },
        "cipher": {
            "function": "aes-256-ctr",
            "params": {
                "iv": "8464b4ab65957a6ff69e6f86664e876f"
            },
            "message": "67d50f570d7397a9248f459ec6fedc95befca08af74fa59bc73bdddf09dcaa7a"
        }
    },
    "description": "This is a test keystore for a builder that uses PBKDF2 to secure the secret.",
    "scheme": "leanxmss",
    "chain_id": 1,
    "role": 1,
    "pubkey": "ab64f6242ab6f940b5aef800a76804a47858437b985486d0f4e0a1d95a0e2042faa5c5693cd3702c",
    "path": "m/5326/3600/1/1/0/0",
    "uuid": "4cd4b4de-6875-4032-95e6-0c0920d4ea32",
    "version": 5
}"""

  # The validator with leaves 0 to 3 and VRF slots 0 to 7
  prunedVector = """
{
    "crypto": {
        "kdf": {
            "function": "pbkdf2",
            "params": {
                "dklen": 64,
                "c": 262144,
                "prf": "hmac-sha256",
                "salt": "1212121212121212121212121212121212121212121212121212121212121212"
            },
            "message": ""
        },
        "checksum": {
            "function": "sha256",
            "params": {},
            "message": "68769b65992a311387fa0bc46feba4349910523be351662223691c6e280974b1"
        },
        "cipher": {
            "function": "aes-256-ctr",
            "params": {
                "iv": "13131313131313131313131313131313"
            },
            "message": "07bd9f1d5e28ee0b3bc1ec6865b5ef2e6320361067cfdeab6e332c20cdf03ff2"
        }
    },
    "description": "This is a test keystore that uses PBKDF2 to secure the secret.",
    "scheme": "leanxmss",
    "chain_id": 12345,
    "role": 0,
    "pubkey": "e286c0b665d14c236e86e5bb44eecb2d059c40fb31264802dba2ecbe51cb73385e36bc95a8d91b54",
    "vrf_root": "365fafdde7525be731d78ac0bfdafb8cb593515d31a6052319eda46c5613efdb41fd9cb5c8cf4654",
    "path": "",
    "uuid": "3e1f7a92-6c4d-4b8e-b5a1-9d2c0f6e7b34",
    "version": 5,
    "xmss_log_lifetime": 2,
    "vrf_log_lifetime": 3
}"""
  prunedXmssCache =
    "010d0000000003000000de475bc0e98c313618e30e17cb34f32e5701ae3e"
  prunedVrfCache =
    "010200000000070000001260209ae35a612583aae5a9c8e70c6b928980ccab93c138cc62" &
    "50df03b00d54f36f5e877f89ddc69c022e58f5ea471f40b8419894546f44f43ff52a889a" &
    "27db4ed738c88643c3ff125b3fbd5aa4bab5"
  prunedXmssPubkey =
    "e286c0b665d14c236e86e5bb44eecb2d059c40fb31264802dba2ecbe51cb73385e36bc95a8d91b54"
  prunedVrfRoot =
    "365fafdde7525be731d78ac0bfdafb8cb593515d31a6052319eda46c5613efdb41fd9cb5c8cf4654"
  prunedChainId = 12345'u64

  # The password of the test cases is "testpassword" in mathematical Fraktur
  # letters (U+1D51E is the `a`) followed by the key emoji U+1F511. It is
  # written here by code point. Normalised (NFKD) it is the plain
  # "testpassword" and the emoji, whose UTF-8 bytes are `encodedPassword`.
  writtenPassword =
    "\u{1D531}\u{1D522}\u{1D530}\u{1D531}" &
    "\u{1D52D}\u{1D51E}\u{1D530}\u{1D530}" &
    "\u{1D534}\u{1D52C}\u{1D52F}\u{1D521}" &
    "\u{1F511}"
  encodedPassword = "7465737470617373776f7264f09f9491"
  accountSeed =
    "ee1d40066f53bd0d20a88ab57c1280de92664310e9d761cbbdaeca74a4f423ee"
  xmssSeed =
    "ba3b36677abd2e43ea745ce0e5edb213f30ed7d9e57d12af13108bfca66f4143"
  xmssPubkey =
    "a0269a5e0a6e89aa7d01e5b71fa2d2b1796734a007d57ef201f937965ddd48441e9ab761923d6b4f"
  vrfRoot =
    "52ab4f181f3a989d155dbe786814ad2be2f74e5321ce908cc2ab1c5df996f3f2dc01c333f8dffd3f"
  badPassword = "Invalid password, or the keystore was modified"
  keyName = "0x" & xmssPubkey

  testDataDir = "./test_pq_keystore_data"

proc password(): KeystorePass {.raises: [ValueError].} =
  KeystorePass.init string.fromBytes(hexToSeqByte(encodedPassword))

proc writeKeystoreDir(
    name, keystore: string): tuple[validators, secrets: string] {.
    raises: [ValueError].} =
  ## A validators directory and a secrets directory that hold ``keystore``
  ## and its password under ``keyName``, laid out as the node reads them.
  let
    validatorsDir = testDataDir / name / "validators"
    secretsDir = testDataDir / name / "secrets"
  doAssert secureCreatePath(validatorsDir / keyName).isOk
  doAssert secureCreatePath(secretsDir).isOk
  doAssert secureWriteFile(
    validatorsDir / keyName / KeystoreFileName, keystore).isOk
  doAssert secureWriteFile(
    secretsDir / keyName, string.fromBytes(hexToSeqByte(encodedPassword))).isOk
  (validatorsDir, secretsDir)

proc removeTestDir() =
  try:
    os.removeDir(testDataDir)
  except OSError:
    discard

# The suites are in procs: at the level of the module, the variables of
# their tests would be globals, of which the one binary of all tests can
# only have so many.
proc formatTests() =
  suite "PQ keystore (ERC-8519)":
    test "Scrypt test vector":
      let
        keystore = parsePqKeystore(scryptVector)
        seed = decryptPqKeystore(keystore, password())
      check:
        keystore.version == 5
        keystore.scheme == "leanxmss"
        keystore.pubkey.toHex() == xmssPubkey
        string(keystore.path) == "m/5326/3600/1/0/0/0"
        keystore.uuid == "8c5b9f4a-2f0e-4b6d-9a3c-1e7d5f2b8a60"
        seed.isOk
        seed.get().toHex() == accountSeed
        derive_xmss_seed(seed.get()).toHex() == xmssSeed

    test "PBKDF2 test vector":
      let
        keystore = parsePqKeystore(pbkdf2Vector)
        seed = decryptPqKeystore(keystore, password())
      check:
        keystore.pubkey.toHex() == xmssPubkey
        keystore.uuid == "3e1f7a92-6c4d-4b8e-b5a1-9d2c0f6e7b34"
        seed.isOk
        seed.get().toHex() == accountSeed

    test "Public parameter of the test vectors is that of their seed":
      check xmssPublicParam(hexToSeqByte(xmssSeed), lifetimeRange(32)).get() ==
        XMSSPubkey.fromHex("0x" & xmssPubkey).get().publicParam

    test "Builder test vector":
      let
        keystore = parsePqKeystore(builderVector)
        seed = decryptPqKeystore(keystore, password())
      check:
        keystore.role == ROLE_BUILDER
        keystore.vrf_root.isNone
        seed.get().toHex() ==
          "470b58a1f4c83393bb23a1624580572e97498ee71db90638020242ba5e32dfb8"
      # A builder has no VRF tree
      for field in [
          "\"vrf_root\": \"" & vrfRoot & "\",", "\"vrf_log_lifetime\": 32,"]:
        check decryptPqKeystore(
          parsePqKeystore(builderVector.replace(
            "\"role\": 1,", "\"role\": 1, " & field)),
          password()).error == "Builder keystore has a field of a VRF tree"

    test "Test vector of a pruned key":
      let
        keystore = parsePqKeystore(prunedVector)
        seed = decryptPqKeystore(keystore, password()).expect("seed")
        xmss = newXMSSSecretKey(
          derive_xmss_seed(seed), lifetimeRange(2)).expect("key")
        vrf = newVrfKeys([derive_vrf_seed(seed)], lifetimeRange(3))[0].expect(
          "key")
      check:
        keystore.effectiveXmssLifetime == 2
        keystore.effectiveVrfLifetime == 3
        byteutils.toHex(xmss.pubkey.blob) == prunedXmssPubkey
        byteutils.toHex(vrf.root.blob) == prunedVrfRoot
        "010d" & byteutils.toHex(xmss.treeCache()) == prunedXmssCache
        "0102" & byteutils.toHex(vrf.cacheRecord()) == prunedVrfCache
      for (value, replacement) in [
          ("\"xmss_log_lifetime\": 2", "\"xmss_log_lifetime\": 3"),
          ("\"vrf_log_lifetime\": 3", "\"vrf_log_lifetime\": 4"),
          ("\"xmss_log_lifetime\": 2,", "")]:
        check decryptPqKeystore(
          parsePqKeystore(prunedVector.replace(value, replacement)),
          password()).error == badPassword

    test "Context of the checksum":
      # Changes that leave the checksum, or are covered by it
      for (value, replacement) in [
          ("m/5326/3600/1/0/0/0", ""),
          ("\"version\": 5", "\"version\": 5, \"xmss_log_lifetime\": 32"),
          ("\"version\": 5", "\"version\": 5, \"vrf_log_lifetime\": 32.0"),
          ("\"version\": 5", "\"version\": 5, \"vrf_log_lifetime\": 3.2e1"),
          ("\"version\": 5", "\"version\": 5, \"vrf_log_lifetime\": 320E-1")]:
        let changed = pbkdf2Vector.replace(value, replacement)
        check:
          changed != pbkdf2Vector
          decryptPqKeystore(
            parsePqKeystore(changed), password()).get().toHex() == accountSeed
      for (value, replacement) in [
          ("9e52c11a7896584fcb7adced787c1b07",
           "9e52c11a7896584fcb7adced787c1b06"),
          ("\"52ab4f18", "\"53ab4f18"),
          ("\"a0269a5e", "\"a1269a5e"),
          ("\"chain_id\": 1", "\"chain_id\": 2")]:
        let changed = pbkdf2Vector.replace(value, replacement).replace(
          "m/5326/3600/1/0/0/0", "")
        check decryptPqKeystore(
          parsePqKeystore(changed), password()).error == badPassword
      let asBuilder = pbkdf2Vector.replace("\"role\": 0", "\"role\": 1").
        replace("\"vrf_root\": \"" & vrfRoot & "\",", "").
        replace("m/5326/3600/1/0/0/0", "")
      check decryptPqKeystore(
        parsePqKeystore(asBuilder), password()).error == badPassword

    test "Path of another account format, network or role is refused":
      for path in [
          "m/5326/3600/1/0/0", "m/5326/3600/2/0/0/0", "m/5326/3600/1/1/0/0"]:
        check decryptPqKeystore(
          parsePqKeystore(pbkdf2Vector.replace("m/5326/3600/1/0/0/0", path)),
          password()).isErr

    test "Fields out of range are refused":
      for (value, replacement) in [
          ("\"chain_id\": 1", "\"chain_id\": 0"),
          ("\"chain_id\": 1", "\"chain_id\": 2147483648"),
          ("\"role\": 0", "\"role\": 2"),
          ("\"vrf_root\": \"" & vrfRoot & "\",", "")]:
        let changed = pbkdf2Vector.replace(value, replacement)
        check changed != pbkdf2Vector
        let res = decryptPqKeystore(parsePqKeystore(changed), password())
        check:
          res.isErr
          res.error != badPassword

    test "Password is normalised":
      let keystore = parsePqKeystore(pbkdf2Vector)
      check:
        KeystorePass.init(writtenPassword).str ==
          string.fromBytes(hexToSeqByte(encodedPassword))
        decryptPqKeystore(
          keystore, KeystorePass.init writtenPassword).get().toHex() ==
            accountSeed

    test "Decryption key cache":
      let
        keystore = parsePqKeystore(pbkdf2Vector)
        cache = KeystoreCacheRef.init()
        first = decryptPqKeystore(keystore, password(), cache)
        second = decryptPqKeystore(keystore, password(), cache)
      check:
        first.get().toHex() == accountSeed
        second.get().toHex() == accountSeed
        # The key of another password is not taken from the cache
        decryptPqKeystore(
          keystore, KeystorePass.init "wrong pass", cache).isErr

    test "Wrong password and modified ciphertext are refused":
      let
        keystore = parsePqKeystore(pbkdf2Vector)
        modified = parsePqKeystore(pbkdf2Vector.replace(
          "1351dd9ec0b3b384", "1351dd9ec0b3b385"))
      check:
        decryptPqKeystore(keystore, KeystorePass.init "wrong pass") ==
          KsResult[PqKeystoreSeed].err(badPassword)
        decryptPqKeystore(keystore, KeystorePass.init "") ==
          KsResult[PqKeystoreSeed].err(badPassword)
        decryptPqKeystore(modified, password()) ==
          KsResult[PqKeystoreSeed].err(badPassword)

    test "Unknown scheme and other versions are refused":
      let
        otherScheme = parsePqKeystore(pbkdf2Vector.replace(
          "\"leanxmss\"", "\"leanxmss2\""))
        otherVersion = parsePqKeystore(pbkdf2Vector.replace(
          "\"version\": 5", "\"version\": 6"))
      check:
        decryptPqKeystore(otherScheme, password()) ==
          KsResult[PqKeystoreSeed].err("Unknown keystore scheme 'leanxmss2'")
        decryptPqKeystore(otherVersion, password()) ==
          KsResult[PqKeystoreSeed].err("Keystore version 6 is not 5")

    test "Key layout of ERC-2335 is refused":
      let
        shortKey = parsePqKeystore(pbkdf2Vector.replace(
          "\"dklen\": 64", "\"dklen\": 32"))
        shortScryptKey = parsePqKeystore(scryptVector.replace(
          "\"dklen\": 64", "\"dklen\": 32"))
        longKey = parsePqKeystore(pbkdf2Vector.replace(
          "\"dklen\": 64", "\"dklen\": 128"))
        aes128 = parsePqKeystore(pbkdf2Vector.replace(
          "aes-256-ctr", "aes-128-ctr"))
      check:
        decryptPqKeystore(shortKey, password()) ==
          KsResult[PqKeystoreSeed].err("Invalid keystore")
        decryptPqKeystore(shortScryptKey, password()) ==
          KsResult[PqKeystoreSeed].err("Invalid keystore")
        decryptPqKeystore(longKey, password()) ==
          KsResult[PqKeystoreSeed].err("Invalid keystore")
        decryptPqKeystore(aes128, password()) ==
          KsResult[PqKeystoreSeed].err("Invalid keystore")

    test "Key derivation parameters out of range are refused":
      for (value, replacement) in [
          ("\"n\": 262144", "\"n\": 262143"), ("\"n\": 262144", "\"n\": 1"),
          ("\"n\": 262144", "\"n\": 0"),
          ("\"n\": 262144", "\"n\": 1073741824"),
          ("\"r\": 8", "\"r\": 0"), ("\"p\": 1", "\"p\": 0"),
          ("\"r\": 8", "\"r\": 1048576")]:
        let keystore = parsePqKeystore(scryptVector.replace(value, replacement))
        check decryptPqKeystore(keystore, password()) ==
          KsResult[PqKeystoreSeed].err("Invalid keystore")
      let noRounds = parsePqKeystore(pbkdf2Vector.replace(
        "\"c\": 262144", "\"c\": 0"))
      check decryptPqKeystore(noRounds, password()) ==
        KsResult[PqKeystoreSeed].err("Invalid keystore")

    test "Other key derivation parameters are those of the keystore":
      # A keystore made with fewer rounds than the test vectors: its
      # checksum does not verify, which shows its own parameters were used
      # and the key derivation ran
      let
        fewRounds = parsePqKeystore(pbkdf2Vector.replace(
          "\"c\": 262144", "\"c\": 2"))
        smallScrypt = parsePqKeystore(scryptVector.replace(
          "\"n\": 262144", "\"n\": 16"))
      check:
        decryptPqKeystore(fewRounds, password()) ==
          KsResult[PqKeystoreSeed].err(badPassword)
        decryptPqKeystore(smallScrypt, password()) ==
          KsResult[PqKeystoreSeed].err(badPassword)

    test "Malformed keystores are not parsed":
      for (value, replacement) in [
          # A public key of another length, and one that is not hexadecimal
          (xmssPubkey, xmssPubkey[0 ..< 78]),
          (xmssPubkey, xmssPubkey & "00"),
          (xmssPubkey, "zz" & xmssPubkey[2 .. ^1]),
          # A VRF root that is not 80 lowercase digits without a prefix
          (vrfRoot, vrfRoot[0 ..< 78]), (vrfRoot, "0x" & vrfRoot),
          (vrfRoot, vrfRoot.toUpperAscii()),
          # Log lifetimes that are not integers from 0 to 32
          ("\"version\": 5", "\"version\": 5, \"xmss_log_lifetime\": 33"),
          ("\"version\": 5", "\"version\": 5, \"xmss_log_lifetime\": -1"),
          ("\"version\": 5", "\"version\": 5, \"vrf_log_lifetime\": true"),
          ("\"version\": 5", "\"version\": 5, \"vrf_log_lifetime\": \"32\""),
          ("\"version\": 5",
           "\"version\": 5, \"vrf_log_lifetime\": 31.9999999999999999"),
          ("\"version\": 5", "\"version\": 5, \"vrf_log_lifetime\": 1e9999"),
          # Fields that the format requires
          ("\"scheme\": \"leanxmss\",", ""),
          ("\"path\": \"m/5326/3600/1/0/0/0\",", ""),
          ("\"chain_id\": 1,", ""), ("\"role\": 0,", ""),
          ("\"version\": 5", "\"version_\": 5"),
          # A cipher that is not known
          ("aes-256-ctr", "aes-256-gcm")]:
        let malformed = pbkdf2Vector.replace(value, replacement)
        check malformed != pbkdf2Vector
        expect SerializationError:
          discard parsePqKeystore(malformed)

    test "Public key with a prefix or in upper case, and an unknown path":
      let
        prefixed = parsePqKeystore(pbkdf2Vector.replace(
          xmssPubkey, "0x" & xmssPubkey.toUpperAscii()))
        noPath = parsePqKeystore(pbkdf2Vector.replace(
          "m/5326/3600/1/0/0/0", ""))
      check:
        prefixed.pubkey == parsePqKeystore(pbkdf2Vector).pubkey
        string(noPath.path) == ""
        decryptPqKeystore(noPath, password()).get().toHex() == accountSeed

    test "Version of a keystore file":
      check:
        keystoreVersion(scryptVector) == Opt.some(5)
        keystoreVersion(pbkdf2Vector) == Opt.some(5)
        keystoreVersion(pbkdf2Vector.replace(
          "\"version\": 5", "\"version\": 4")) == Opt.some(4)
        keystoreVersion("{}").isNone
        keystoreVersion("{\"version\": \"5\"}").isNone
        keystoreVersion("not a keystore").isNone
        keystoreVersion("").isNone

    test "Readers of ERC-2335 keystores refuse the format":
      # The account seed must never be taken for a BLS secret key
      check:
        decryptKeystore(JsonString scryptVector, password()).isErr
        decryptKeystore(JsonString pbkdf2Vector, password()).isErr
      expect SerializationError:
        discard parseKeystore(pbkdf2Vector)

      # Nor is the cipher of the format taken in an ERC-2335 keystore
      const blsPubkey =
        "9612d7a727c9d0a22e185a1c768478dfe919cada9266988cb32359c11f2b7b27" &
        "f4ae4040902382ae2910c15e2b420d07"
      let mixed = parseKeystore(pbkdf2Vector.replace(xmssPubkey, blsPubkey))
      check:
        mixed.crypto.cipher.function == aes256CtrCipher
        decryptKeystore(mixed, password()).isErr
        decryptKeystore(mixed, password()).error == "Invalid keystore"

    test "Local name of a validator without a BLS key":
      var
        seed: PqKeystoreSeed
        other: PqKeystoreSeed
      seed[0 ..< 32] = hexToSeqByte(accountSeed)
      other = seed
      other[31] = other[31] xor 1
      let
        name = pqLocalKey(seed).toPubKey().toPubKey()
        # What the BLS key generation of ERC-2333 makes of the seed itself,
        # and of the seeds expanded from it
        ofSeed = deriveMasterKey(KeySeed @seed).toPubKey().toPubKey()
        ofXmssSeed = deriveMasterKey(
          KeySeed @(derive_xmss_seed(seed))).toPubKey().toPubKey()
        ofVrfSeed = deriveMasterKey(
          KeySeed @(derive_vrf_seed(seed))).toPubKey().toPubKey()
      check:
        name == pqLocalKey(seed).toPubKey().toPubKey()
        name != pqLocalKey(other).toPubKey().toPubKey()
        name != ofSeed
        name != ofXmssSeed
        name != ofVrfSeed
        name.toHex() ==
          "a425803c00d73b8c5d3eb083c0f7a2c0285ee5e09a2440c4b788138eaba0c1e9" &
          "e132b7228e36e1da5bf7cad1bb2a9cf3"

proc directoryTests() =
  suite "PQ keystore directories":
    setup:
      removeTestDir()

    teardown:
      removeTestDir()

    test "Keystore and its password are loaded":
      let
        (validatorsDir, secretsDir) = writeKeystoreDir("loaded", scryptVector)
        loaded = loadKeystore(validatorsDir, secretsDir, keyName, true, nil)
      check loaded.isSome
      let keystore = loaded.get()
      check:
        keystore.kind == KeystoreKind.Local
        keystore.version == 5
        keystore.uuid == "8c5b9f4a-2f0e-4b6d-9a3c-1e7d5f2b8a60"
        string(keystore.path) == "m/5326/3600/1/0/0/0"
        keystore.pqKey.isSome
        keystore.pqKey.get.seed.toHex() == accountSeed
        keystore.pqKey.get.pubkey.toHex() == xmssPubkey
        # No BLS key: the public key is the local name of the validator
        keystore.pubkey ==
          pqLocalKey(keystore.pqKey.get.seed).toPubKey().toPubKey()
        keystore.pubkey == keystore.privateKey.toPubKey().toPubKey()
        keystore.handle.closeLockedFile().isOk

    test "Keystore directories are listed":
      let (validatorsDir, secretsDir) =
        writeKeystoreDir("listed", pbkdf2Vector)
      var found: seq[KeystoreData]
      for keystore in listLoadableKeystores(
          validatorsDir, secretsDir, true, {KeystoreKind.Local}, nil):
        found.add keystore
      check:
        found.len == 1
        found[0].pqKey.isSome
        found[0].pqKey.get.seed.toHex() == accountSeed
        found[0].handle.closeLockedFile().isOk

    test "Keystore without its password is not loaded":
      let (validatorsDir, secretsDir) =
        writeKeystoreDir("nopass", pbkdf2Vector)
      check:
        io2.removeFile(secretsDir / keyName).isOk
        loadKeystore(validatorsDir, secretsDir, keyName, true, nil).isNone

    test "Keystore with another password is not loaded":
      let (validatorsDir, secretsDir) =
        writeKeystoreDir("wrongpass", pbkdf2Vector)
      check:
        secureWriteFile(secretsDir / keyName, "wrong pass").isOk
        loadKeystore(validatorsDir, secretsDir, keyName, true, nil).isNone

    test "Keystore of an unknown scheme is refused":
      let (validatorsDir, secretsDir) = writeKeystoreDir(
        "scheme", pbkdf2Vector.replace("\"leanxmss\"", "\"other\""))
      check loadKeystore(validatorsDir, secretsDir, keyName, true, nil).isNone

    proc loadPruned(
        name: string, keystore = prunedVector, xmssCache = "", vrfCache = ""):
        KeystoreData {.raises: [ValueError].} =
      let (validatorsDir, secretsDir) = writeKeystoreDir(name, keystore)
      if xmssCache.len > 0:
        doAssert io2.writeFile(
          validatorsDir / keyName / "keystore.xmsscache",
          hexToSeqByte(xmssCache)).isOk
      if vrfCache.len > 0:
        doAssert io2.writeFile(
          validatorsDir / keyName / "keystore.vrfcache",
          hexToSeqByte(vrfCache)).isOk
      loadKeystore(validatorsDir, secretsDir, keyName, true, nil).expect(
        "loaded")

    func devnetPool(): ValidatorPool =
      var pool = ValidatorPool.init(nil, false)
      pool.pqChainId = Opt.some prunedChainId
      pool.pqAllowPruning = true
      pool

    test "Keystore of a builder is not loaded":
      let (validatorsDir, secretsDir) =
        writeKeystoreDir("builder", builderVector)
      check loadKeystore(validatorsDir, secretsDir, keyName, true, nil).isNone

    test "Validator signs with the keys of the seed in its keystore":
      # Without caches, with those of the test vectors, and with caches that
      # are not those of the key, which are not used
      func changed(cache: string, octet: int, value: string): string =
        var res = cache
        res[2 * octet ..< 2 * octet + 2] = value
        res
      for i, (xmssCache, vrfCache, kept) in [
          ("", "", true),
          (prunedXmssCache, prunedVrfCache, false),
          (prunedXmssCache, "", true),
          # Another version, level, range, node or length
          (changed(prunedXmssCache, 0, "02"), prunedVrfCache, true),
          (changed(prunedXmssCache, 1, "0a"), prunedVrfCache, true),
          (changed(prunedXmssCache, 2, "01"), prunedVrfCache, true),
          (changed(prunedXmssCache, 6, "07"), prunedVrfCache, true),
          (changed(prunedXmssCache, 10, "df"), prunedVrfCache, true),
          (prunedXmssCache & "00", prunedVrfCache, true),
          (prunedXmssCache, changed(prunedVrfCache, 2, "01"), true),
          (prunedXmssCache, changed(
            changed(prunedVrfCache, 1, "01"), 6, "03"), true),
          (prunedXmssCache, changed(prunedVrfCache, 10, "13"), true)]:
        let keystore = loadPruned(
          "pool" & $i, xmssCache = xmssCache, vrfCache = vrfCache)
        var pool = devnetPool()
        pool.pqTreeCachePath = testDataDir / ("trees" & $i)
        let validator = pool.addValidator(keystore, default(Eth1Address), 0'u64)
        check:
          validator.kind == ValidatorKind.Local
          validator.pqAccountSeed.isSome
          not validator.pqKeysFromBlsKey
          byteutils.toHex(validator.pqKeystorePubkey.get().blob) ==
            prunedXmssPubkey
          shortLog(validator) == prunedXmssPubkey[0 ..< 8]
          # Neither the ranges of the network nor its key files are needed
          not pool.needsPqKeyRanges
          pool.hasPqKeystores
          pool.pqPublicParams().len == 0
          validator.xmssPubkey.isNone
        let seed = validator.pqAccountSeed

        # A mnemonic is not asked for the seed of such a validator
        pool.assignPqAccountSeeds()
        check validator.pqAccountSeed == seed

        pool.initPqKeys(default(XmssTreeCaches), GENESIS_SLOT)
        check:
          validator.xmssPubkey == validator.pqKeystorePubkey
          byteutils.toHex(validator.vrfRoot.get().blob) == prunedVrfRoot
          validator.getVrfProof(Slot(7)).isOk
          validator.getVrfProof(Slot(8)).isErr
          keystore.handle.closeLockedFile().isOk

        # The trees are kept unless they are next to the keystore already
        pool.savePqTreeCache()
        check fileExists(pool.pqTreeCachePath) == kept
        if kept:
          var second = devnetPool()
          second.pqTreeCachePath = pool.pqTreeCachePath
          let again = second.addValidator(
            keystore, default(Eth1Address), 0'u64)
          second.initPqKeys(second.loadPqTreeCache(), GENESIS_SLOT)
          check again.xmssPubkey == validator.xmssPubkey

    test "Keystore that is not for the node is not signed with":
      proc attached(
          pool: var ValidatorPool, keystore: KeystoreData): bool =
        let validator = pool.addValidator(
          keystore, default(Eth1Address), 0'u64)
        pool.initPqKeys(default(XmssTreeCaches), GENESIS_SLOT)
        # Its keys are not asked for again
        doAssert validator.xmssPubkey.isSome or
          not validator.needsPqKeys or pool.pqChainId.isNone
        validator.xmssPubkey.isSome
      let keystore = loadPruned("refused")
      var
        usable = devnetPool()
        otherNetwork = devnetPool()
        unknownNetwork = devnetPool()
        noPruning = devnetPool()
      otherNetwork.pqChainId = Opt.some 1'u64
      unknownNetwork.pqChainId = Opt.none(uint64)
      noPruning.pqAllowPruning = false
      check:
        usable.attached(keystore)
        not otherNetwork.attached(keystore)
        not unknownNetwork.attached(keystore)
        not noPruning.attached(keystore)
        keystore.handle.closeLockedFile().isOk

    test "Keystore that names other keys is not signed with":
      # The checksum is right, so the tool that made the keystore was wrong:
      # another public parameter, Merkle root, VRF root or range
      let keystore = loadPruned("othernames")
      for change in 0 ..< 6:
        var
          changed = keystore
          key = keystore.pqKey.get
        case change
        of 0: distinctBase(key.pubkey)[0] = 0xe3
        of 1: distinctBase(key.pubkey)[39] = 0x55
        of 2: distinctBase(key.vrfRoot)[0] = 0x37
        of 3: key.xmssLogLifetime = 3
        of 4: key.vrfLogLifetime = 4
        else: discard
        changed.pqKey = Opt.some key
        var pool = devnetPool()
        let validator = pool.addValidator(
          changed, default(Eth1Address), 0'u64)
        pool.initPqKeys(default(XmssTreeCaches), GENESIS_SLOT)
        check:
          validator.xmssPubkey.isSome == (change == 5)
          not validator.needsPqKeys
      check keystore.handle.closeLockedFile().isOk

    test "Keys over the full ranges are not hashed for want of a cache":
      let
        (validatorsDir, secretsDir) = writeKeystoreDir("full", pbkdf2Vector)
        keystore = loadKeystore(
          validatorsDir, secretsDir, keyName, true, nil).expect("loaded")
      var pool = ValidatorPool.init(nil, false)
      pool.pqChainId = Opt.some 1'u64
      let validator = pool.addValidator(keystore, default(Eth1Address), 0'u64)
      pool.initPqKeys(default(XmssTreeCaches), GENESIS_SLOT)
      check:
        validator.xmssPubkey.isNone
        not validator.needsPqKeys
        keystore.handle.closeLockedFile().isOk

    test "Validators with a BLS key are told apart":
      var pool = ValidatorPool.init(nil, false)
      let
        privateKey = pqLocalKey(default(PqKeystoreSeed))
        validator = pool.addValidator(
          KeystoreData(
            kind: KeystoreKind.Local,
            pubkey: privateKey.toPubKey().toPubKey(),
            privateKey: privateKey),
          default(Eth1Address), 0'u64)
      check:
        validator.pqKeystorePubkey.isNone
        validator.pqAccountSeed.isNone
        validator.pqKeysFromBlsKey
        shortLog(validator) == shortLog(validator.pubkey)

formatTests()
directoryTests()
