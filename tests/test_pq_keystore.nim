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

# The test cases of ERC-8519 before its leanVM 0.25 revision, with the
# leanVM 0.25 public key (P ‖ root) of their seed over the leaves 0 to 2047.
# The revision that names keys over all 2^32 leaves and puts `pubkey` under
# the checksum is not followed yet:
# https://github.com/ethereum/ERCs/blob/master/ERCS/erc-8519.md#test-cases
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
                "salt": "d4e56740f876aef8c010b86a40d5f56745a118d0906a34e69aec8c0db1cb8fa3"
            },
            "message": ""
        },
        "checksum": {
            "function": "sha256",
            "params": {},
            "message": "beacf7fc11c7cc9d51031d749e111ba5fcbd0d7afc7e4bac9d071b4deb3a1003"
        },
        "cipher": {
            "function": "aes-256-ctr",
            "params": {
                "iv": "264daa3f303d7259501c93d997d84fe6"
            },
            "message": "418939abcc4966a0a8e8a9963704429ba647c66579fe594b08964fa5dbce5fb2"
        }
    },
    "description": "This is a test keystore that uses scrypt to secure the secret.",
    "scheme": "leanxmss",
    "pubkey": "72e87f14d1a7adcfbf123361eccc246a163ffcb289ba39e34921c5d2aba4389787570fcbcbba456e",
    "path": "m/5326/3600/1/0/0",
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
                "salt": "d4e56740f876aef8c010b86a40d5f56745a118d0906a34e69aec8c0db1cb8fa3"
            },
            "message": ""
        },
        "checksum": {
            "function": "sha256",
            "params": {},
            "message": "a205b2c54f55e442302f1b9757abdb17e218c19ec0c507c15bcaea08022c0168"
        },
        "cipher": {
            "function": "aes-256-ctr",
            "params": {
                "iv": "264daa3f303d7259501c93d997d84fe6"
            },
            "message": "8e4864769eed6c16d233a8f0a3ae8b273d0369f9acc79a562d171ab1b132e1b8"
        }
    },
    "description": "This is a test keystore that uses PBKDF2 to secure the secret.",
    "scheme": "leanxmss",
    "pubkey": "72e87f14d1a7adcfbf123361eccc246a163ffcb289ba39e34921c5d2aba4389787570fcbcbba456e",
    "path": "m/5326/3600/1/0/0",
    "uuid": "3e1f7a92-6c4d-4b8e-b5a1-9d2c0f6e7b34",
    "version": 5
}"""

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
    "78897286a417216b2c8fed7023496767bff03e25ce194c3c8123ab1a93feaed1"
  xmssSeed =
    "aa81fb7ad2abaadad451a643181480e0c96b3edbfd71a09aea5fe5032072227e"
  # The leaves of the key that the public key of the test vectors names
  leaves: XMSSLeafRange = (0'u32, 2047'u32)
  xmssPubkey =
    "72e87f14d1a7adcfbf123361eccc246a163ffcb289ba39e34921c5d2aba4389787570fcbcbba456e"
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
        string(keystore.path) == "m/5326/3600/1/0/0"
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

    test "Public key of the test vectors is that of their seed":
      let key = newXMSSSecretKey(hexToSeqByte(xmssSeed), leaves).expect("key")
      check:
        byteutils.toHex(key.pubkey.blob) == xmssPubkey
        xmssPublicParam(hexToSeqByte(xmssSeed), leaves) ==
          Opt.some(key.pubkey.publicParam)
        # The key over other leaves is another key
        newXMSSSecretKey(hexToSeqByte(xmssSeed), (0'u32, 4095'u32)).expect(
          "key").pubkey != key.pubkey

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
          "8e4864769eed6c16", "8e4864769eed6c17"))
      check:
        decryptPqKeystore(keystore, KeystorePass.init "wrong pass") ==
          KsResult[PqKeystoreSeed].err("Invalid password")
        decryptPqKeystore(keystore, KeystorePass.init "") ==
          KsResult[PqKeystoreSeed].err("Invalid password")
        decryptPqKeystore(modified, password()) ==
          KsResult[PqKeystoreSeed].err("Invalid password")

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
          KsResult[PqKeystoreSeed].err("Invalid password")
        decryptPqKeystore(smallScrypt, password()) ==
          KsResult[PqKeystoreSeed].err("Invalid password")

    test "Malformed keystores are not parsed":
      for (value, replacement) in [
          # A public key of another length, and one that is not hexadecimal
          (xmssPubkey, xmssPubkey[0 ..< 78]),
          (xmssPubkey, xmssPubkey & "00"),
          (xmssPubkey, "zz" & xmssPubkey[2 .. ^1]),
          # Fields that the format requires
          ("\"scheme\": \"leanxmss\",", ""),
          ("\"path\": \"m/5326/3600/1/0/0\",", ""),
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
          "m/5326/3600/1/0/0", ""))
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
          "989f7e1322b1723e185d2ed2421a7465fbcec756dee0a51c54e11de92c01532f" &
          "54ac7bd8bae261ae215e33133088d493"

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
        string(keystore.path) == "m/5326/3600/1/0/0"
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

    test "Validator signs with the keys of the seed in its keystore":
      let
        (validatorsDir, secretsDir) = writeKeystoreDir("pool", pbkdf2Vector)
        keystore = loadKeystore(
          validatorsDir, secretsDir, keyName, true, nil).expect("loaded")
      var
        pool = ValidatorPool.init(nil, false)
        seed: PqSeed
      seed[0 ..< 32] = hexToSeqByte(accountSeed)
      pool.pqKeyRanges = Opt.some PqKeyRanges(
        xmss: leaves, vrf: (0'u32, 4095'u32))
      let validator = pool.addValidator(keystore, default(Eth1Address), 0'u64)
      check:
        validator.kind == ValidatorKind.Local
        validator.pqAccountSeed == Opt.some(seed)
        not validator.pqKeysFromBlsKey
        byteutils.toHex(validator.pqKeystorePubkey.get().blob) == xmssPubkey
        shortLog(validator) == xmssPubkey[0 ..< 8]
        pool.pqPublicParams().len == 1
        pool.pqPublicParams()[0].param ==
          validator.pqKeystorePubkey.get().publicParam
        validator.xmssPubkey.isNone

      # A mnemonic is not asked for the seed of such a validator
      pool.assignPqAccountSeeds()
      check validator.pqAccountSeed == Opt.some(seed)

      pool.initPqKeys(default(XmssTreeCaches), GENESIS_SLOT)
      check:
        validator.xmssPubkey == validator.pqKeystorePubkey
        # The VRF tree is that of the seed as well
        validator.vrfRoot.isSome
        validator.vrfRoot ==
          Opt.some newVrfKeys([derive_vrf_seed(seed)], (0'u32, 4095'u32))[0].
            expect("key").root
        pool.pqPublicParams().len == 0
        keystore.handle.closeLockedFile().isOk

    test "Keystore that names another public key is not signed with":
      # Another public parameter (the first half of the key), another Merkle
      # root (the second), or the key over other leaves: the key of the seed
      # is compared with it once it is derived
      func flip(c: char): string =
        if c == '0': "1" else: "0"
      for (name, replacement, ranges) in [
          ("param", flip(xmssPubkey[0]) & xmssPubkey[1 .. ^1], leaves),
          ("root", xmssPubkey[0 ..< 79] & flip(xmssPubkey[79]), leaves),
          ("leaves", xmssPubkey, (0'u32, 4095'u32))]:
        let
          (validatorsDir, secretsDir) = writeKeystoreDir(
            name, pbkdf2Vector.replace(xmssPubkey, replacement))
          keystore = loadKeystore(
            validatorsDir, secretsDir, keyName, true, nil).expect("loaded")
        var pool = ValidatorPool.init(nil, false)
        pool.pqKeyRanges = Opt.some PqKeyRanges(
          xmss: ranges, vrf: (0'u32, 4095'u32))
        let validator = pool.addValidator(
          keystore, default(Eth1Address), 0'u64)
        pool.initPqKeys(default(XmssTreeCaches), GENESIS_SLOT)
        check:
          validator.xmssPubkey.isNone
          # Its keys are not asked for again
          pool.pqPublicParams().len == 0
          keystore.handle.closeLockedFile().isOk

    test "Keys are not derived before their leaves are known":
      let
        (validatorsDir, secretsDir) = writeKeystoreDir("noranges", pbkdf2Vector)
        keystore = loadKeystore(
          validatorsDir, secretsDir, keyName, true, nil).expect("loaded")
      var pool = ValidatorPool.init(nil, false)
      let validator = pool.addValidator(keystore, default(Eth1Address), 0'u64)
      pool.initPqKeys(default(XmssTreeCaches), GENESIS_SLOT)
      check:
        validator.xmssPubkey.isNone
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
