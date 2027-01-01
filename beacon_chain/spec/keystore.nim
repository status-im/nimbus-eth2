# beacon_chain
# Copyright (c) 2018-2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

import
  # Standard library
  std/[strformat, strutils, typetraits, unicode, uri, hashes],
  # Third-party libraries
  normalize,
  # Status libraries
  results,
  stew/[bitops2, base10, io2, endians2], stew/shims/macros,
  eth/keyfile/uuid, blscurve,
  json_serialization, json_serialization/std/options,
  chronos/timer,
  nimcrypto/[sha2, rijndael, pbkdf2, bcmode, hash, hmac, scrypt],
  # Local modules
  libp2p/crypto/crypto as lcrypto,
  ./datatypes/base, ./[pq_seeds, ssz_codec, signatures]

from ssz_serialization/proofs import get_generalized_index
from ./datatypes/fulu import BeaconBlockBody
from ./datatypes/gloas import BeaconBlockBody
from ./datatypes/heze import BeaconBlockBody

from std/algorithm import binarySearch
from std/math import `^`
from std/parseutils import parseBiggestUInt

export base, uri, io2, options

# We use `ncrutils` for constant-time hexadecimal encoding/decoding procedures.
import nimcrypto/utils as ncrutils

export
  results, burnMem, writeValue, readValue

{.localPassC: "-fno-lto".} # no LTO for crypto

type
  KeystoreMode* = enum
    Secure, Fast

  ChecksumFunctionKind* = enum
    sha256Checksum = "sha256"

  Sha256Params* = object
  Sha256Digest* = MDigest[256]

  ChecksumBytes* = distinct seq[byte]

  Checksum* = object
    case function*: ChecksumFunctionKind
    of sha256Checksum:
      params*: Sha256Params
      message*: Sha256Digest

  Aes128CtrIv* = distinct seq[byte]

  Aes128CtrParams* = object
    iv*: Aes128CtrIv

  CipherFunctionKind* = enum
    aes128CtrCipher = "aes-128-ctr"
    aes256CtrCipher = "aes-256-ctr"
      ## Of ERC-8519 keystores only, see `PqKeystore`

  CipherBytes* = distinct seq[byte]

  Cipher* = object
    case function*: CipherFunctionKind
    of aes128CtrCipher, aes256CtrCipher:
      params*: Aes128CtrParams
    message*: CipherBytes

  KdfKind* = enum
    kdfPbkdf2 = "pbkdf2"
    kdfScrypt = "scrypt"

  ScryptSalt* = distinct seq[byte]

  ScryptParams* = object
    dklen*: uint64
    n*, p*, r*: int
    salt*: ScryptSalt

  Pbkdf2Salt* = distinct seq[byte]

  PrfKind* = enum # Pseudo-random-function Kind
    HmacSha256 = "hmac-sha256"

  Pbkdf2Params* = object
    dklen*: uint64
    c*: uint64
    prf*: PrfKind
    salt*: Pbkdf2Salt

  DecryptionStatus* = enum
    Success = "Success"
    InvalidPassword = "Invalid password"
    InvalidKeystore = "Invalid keystore"

  # https://github.com/ethereum/EIPs/blob/4494da0966afa7318ec0157948821b19c4248805/EIPS/eip-2386.md#specification
  Wallet* = object
    uuid*: UUID
    name*: WalletName
    version*: uint
    walletType* {.serializedFieldName: "type"}: string
    # TODO: The use of `JsonString` can be removed once we
    #       solve the serialization problem for `Crypto[T]`
    crypto*: Crypto
    nextAccount* {.serializedFieldName: "nextaccount".}: Natural

  Kdf* = object
    case function*: KdfKind
    of kdfPbkdf2:
      pbkdf2Params* {.serializedFieldName: "params".}: Pbkdf2Params
    of kdfScrypt:
      scryptParams* {.serializedFieldName: "params".}: ScryptParams
    message*: string

  Crypto* = object
    kdf*: Kdf
    checksum*: Checksum
    cipher*: Cipher

  Keystore* = object
    crypto*: Crypto
    description*: Option[string]
    pubkey*: ValidatorPubKey
    path*: KeyPath
    uuid*: string
    version*: int

  PqKeystorePubkey* = distinct array[40, byte]
    ## A leanXMSS public key as an ERC-8519 keystore names it

  PqKeystoreVrfRoot* = distinct array[40, byte]
    ## The root of a VRF tree as an ERC-8519 keystore names it

  PqLogLifetime* = distinct uint8
    ## The indices `0 .. 2^b - 1` that a tree of an ERC-8519 keystore covers,
    ## as `b`, which is at most 32

  PqKeystoreSeed* = array[32, byte]
    ## The secret of an ERC-8519 keystore: an ERC-8517 account seed

  # https://github.com/ethereum/ERCs/blob/6604c3ba0df34ad6c5be614cdf0027e63d8e1fed/ERCS/erc-8519.md
  PqKeystore* = object
    ## The keystore of the account seed that the post-quantum keys of a
    ## validator or builder are expanded from: an ERC-2335 keystore with a
    ## 64-byte decryption key, AES-256 and the version `5`, whose checksum
    ## covers the public fields as well.
    crypto*: Crypto
    description*: Option[string]
    scheme*: string
    chain_id*: uint64
    role*: uint64
    xmss_log_lifetime*: Option[PqLogLifetime]
    vrf_log_lifetime*: Option[PqLogLifetime]
    pubkey*: PqKeystorePubkey
    vrf_root*: Option[PqKeystoreVrfRoot]
    path*: KeyPath
    uuid*: string
    version*: int

  KeystoreVersion* = object
    ## The field that tells the formats of keystores apart
    version*: int

  PqKeystoreKey* = object
    ## What the ERC-8519 keystore of a validator gives once decrypted
    seed*: PqKeystoreSeed
    pubkey*: PqKeystorePubkey
    vrfRoot*: PqKeystoreVrfRoot
    chainId*: uint64
      ## The `DEPOSIT_CHAIN_ID` of the network that the keys are for
    xmssLogLifetime*: uint8
    vrfLogLifetime*: uint8
    cachePath*: string
      ## Path of the caches next to the keystore without their extension,
      ## see `pqXmssCacheSuffix`; empty when there are none to look for

  KeystoreKind* = enum
    Local, Remote

  RemoteKeystoreFlag* {.pure.} = enum
    IgnoreSSLVerification, DynamicKeystore

  HttpHostUri* = distinct Uri

  RemoteSignerInfo* = object
    url*: HttpHostUri
    id*: uint32
    pubkey*: ValidatorPubKey

  FileLockHandle* = ref object
    ioHandle*: IoLockHandle
    opened*: bool

  RemoteSignerType* {.pure.} = enum
    Web3Signer, VerifyingWeb3Signer

  ProvenProperty* = object
    path*: string
    description*: Option[string]
    fuluIndex*: GeneralizedIndex
    gloasIndex*: GeneralizedIndex
    hezeIndex*: GeneralizedIndex

  KeystoreData* = object
    version*: uint64
    pubkey*: ValidatorPubKey
    description*: Option[string]
    handle*: FileLockHandle
    case kind*: KeystoreKind
    of KeystoreKind.Local:
      privateKey*: ValidatorPrivKey
      path*: KeyPath
      uuid*: string
      pqKey*: Opt[PqKeystoreKey]
        ## Set when the keystore is an ERC-8519 one. Such a validator has no
        ## BLS key: `privateKey` and `pubkey` are then a local name of it,
        ## see `pqLocalKey`.
    of KeystoreKind.Remote:
      flags*: set[RemoteKeystoreFlag]
      remotes*: seq[RemoteSignerInfo]
      threshold*: uint32
      case remoteType*: RemoteSignerType
      of RemoteSignerType.Web3Signer:
        discard
      of RemoteSignerType.VerifyingWeb3Signer:
        provenBlockProperties*: seq[ProvenProperty]

  NetKeystore* = object
    crypto*: Crypto
    description*: Option[string]
    pubkey*: lcrypto.PublicKey
    uuid*: string
    version*: int

  RemoteKeystore* = object
    version*: uint64
    description*: Option[string]
    case remoteType*: RemoteSignerType
    of RemoteSignerType.Web3Signer:
      discard
    of RemoteSignerType.VerifyingWeb3Signer:
      provenBlockProperties*: seq[ProvenProperty]
    pubkey*: ValidatorPubKey
    flags*: set[RemoteKeystoreFlag]
    remotes*: seq[RemoteSignerInfo]
    threshold*: uint32

  KsResult*[T] = Result[T, string]

  Eth2KeyKind* = enum
    signingKeyKind # Also known as voting key
    withdrawalKeyKind

  UUID* = distinct string
  WalletName* = distinct string
  Mnemonic* = distinct string
  KeyPath* = distinct string
  KeySeed* = distinct seq[byte]
  KeystorePass* = object
    str*: string

  Credentials* = object
    mnemonic*: Mnemonic
    keystore*: Keystore
    signingKey*: ValidatorPrivKey
    withdrawalKey*: ValidatorPrivKey

  SimpleHexEncodedTypes* = ScryptSalt|ChecksumBytes|CipherBytes

  CacheItemFlag {.pure.} = enum
    Missing, Present

  KeystoreCacheItem = object
    flag: CacheItemFlag
    kdf: Kdf
    cipher: Cipher
    decryptionKey: seq[byte]
    timestamp: Moment

  KdfSaltKey* = distinct array[32, byte]

  KeystoreCache* = object
    expireTime*: Duration
    table*: Table[KdfSaltKey, KeystoreCacheItem]

  KeystoreCacheRef* = ref KeystoreCache

const
  keyLen = 32

  pqKeystoreVersion* = 5
  pqKeystoreScheme* = "leanxmss"
  pqMaxLogLifetime* = 32'u8
  pqXmssCacheSuffix* = ".xmsscache"
  pqVrfCacheSuffix* = ".vrfcache"
  pqKeyLen = 64
    ## Decryption key of an ERC-8519 keystore: the AES-256 key followed by
    ## the key of the checksum
  pqScryptMaxMem = 1'u64 shl 31
    ## Memory a scrypt key derivation of an ERC-8519 keystore may ask for

  scryptParams = ScryptParams(
    dklen: uint64 keyLen,
    n: 2^18,
    p: 1,
    r: 8
  )

  pbkdf2Params = Pbkdf2Params(
    dklen: uint64 keyLen,
    c: uint64(2^18),
    prf: HmacSha256
  )

  # https://eips.ethereum.org/EIPS/eip-2334
  eth2KeyPurpose = 12381
  eth2CoinType* = 3600
  baseKeyPath* = [Natural eth2KeyPurpose, eth2CoinType]

  # https://github.com/bitcoin/bips/blob/master/bip-0039/bip-0039-wordlists.md
  wordListLen = 2048
  maxWordLen = 16

  KeystoreCachePruningTime* = 5.minutes

UUID.serializesAsBase Json
KeyPath.serializesAsBase Json
WalletName.serializesAsBase Json

ChecksumFunctionKind.serializesAsTextInJson
CipherFunctionKind.serializesAsTextInJson
PrfKind.serializesAsTextInJson
KdfKind.serializesAsTextInJson

template `$`*(u: HttpHostUri): string =
  `$`(Uri(u))

template `==`*(lhs, rhs: HttpHostUri): bool =
  Uri(lhs) == Uri(rhs)

template `<`*(lhs, rhs: HttpHostUri): bool =
  $Uri(lhs) < $Uri(rhs)

template `$`*(m: Mnemonic): string =
  string(m)

template `$`*(x: WalletName): string =
  string(x)

# TODO: `burnMem` in nimcrypto could use distinctBase
#       to make its usage less error-prone.
template burnMem*(m: var (Mnemonic|string)) =
  ncrutils.burnMem(distinctBase m)

template burnMem*(m: var KeySeed) =
  ncrutils.burnMem(distinctBase m)

template burnMem*(m: var KeystorePass) =
  ncrutils.burnMem(m.str)

func longName*(wallet: Wallet): string =
  if wallet.name.string == wallet.uuid.string:
    wallet.name.string
  else:
    wallet.name.string & " (" & wallet.uuid.string & ")"

macro wordListArray*(filename: static string,
                     maxWords: static int = 0,
                     minWordLen: static int = 0,
                     maxWordLen: static int = high(int)): untyped =
  result = newTree(nnkBracket)
  let words = slurp(filename.replace('\\', '/')).splitLines()
  for word in words:
    if word.len >= minWordLen and word.len <= maxWordLen:
      result.add newCall("cstring", newLit(word))
      if maxWords > 0 and result.len >= maxWords:
        return

const
  englishWords = wordListArray("english_word_list.txt",
                                maxWords = wordListLen,
                                maxWordLen = maxWordLen)
  englishWordsDigest =
    "AD90BF3BEB7B0EB7E5ACD74727DC0DA96E0A280A258354E7293FB7E211AC03DB".toDigest

func checkEnglishWords(): bool =
  if len(englishWords) != wordListLen:
    false
  else:
    var ctx: sha256
    ctx.init()
    for item in englishWords:
      ctx.update($item)
    ctx.finish() == englishWordsDigest

static:
  doAssert(checkEnglishWords(), "English words array is corrupted!")

func validateKeyPath*(path: string): Result[KeyPath, cstring] =
  var number: BiggestUInt
  try:
    for elem in path.split("/"):
      # TODO: doesn't "m" have to be the first character and is it the only
      # place where it is valid?
      if elem == "m":
        continue
      # https://eips.ethereum.org/EIPS/eip-2334#path
      # https://eips.ethereum.org/EIPS/eip-2333#derive_child_sk
      # Each node is a decimal index below 2^32 - `parseBiggestUInt` alone
      # would accept a numeric prefix such as "12abc", a leading "+" or "_"
      if elem.len == 0 or not elem.allCharsInSet(Digits):
        return err("Invalid derivation path")
      # parseBiggestUInt can raise if overflow
      discard elem.parseBiggestUInt(number)
      if number > uint32.high:
        return err("KeyPath contains invalid number(s)")
  except ValueError:
    return err("KeyPath contains invalid number(s)")

  return ok(KeyPath path)

iterator pathNodes(path: KeyPath): Natural =
  # TODO: we have exceptions there
  # and this iterator is used to derive secret keys
  # if we fail we want to scrub secrets from memory
  try:
    for elem in path.string.split("/"):
      if elem == "m": continue
      yield parseBiggestUInt(elem)
  except ValueError:
    doAssert false, "Make sure you've validated the key path with `validateKeyPath`"

func makeKeyPath*(validatorIdx: Natural,
                  keyType: Eth2KeyKind): KeyPath =
  # https://eips.ethereum.org/EIPS/eip-2334
  let use = case keyType
            of withdrawalKeyKind: "0"
            of signingKeyKind: "0/0"

  try:
    KeyPath &"m/{eth2KeyPurpose}/{eth2CoinType}/{validatorIdx}/{use}"
  except ValueError:
    raiseAssert "All values above can be converted successfully to strings"

func isControlRune(r: Rune): bool =
  let r = int r
  (r >= 0 and r < 0x20) or (r >= 0x7F and r < 0xA0)

func init*(T: type KeystorePass, input: string): T =
  for rune in toNFKD(input):
    if not isControlRune(rune):
      result.str.add rune

func getSeed*(mnemonic: Mnemonic, password: KeystorePass): KeySeed =
  # https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki#from-mnemonic-to-seed
  let salt = toNFKD("mnemonic" & password.str)
  KeySeed sha512.pbkdf2(mnemonic.string, salt, 2048, 64)

template add(m: var Mnemonic, s: cstring) =
  m.string.add s

func generateMnemonic*(
    rng: var HmacDrbgContext,
    words: openArray[cstring] = englishWords,
    entropyParam: openArray[byte] = @[]): Mnemonic =
  ## Generates a valid BIP-0039 mnenomic:
  ## https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki#generating-the-mnemonic
  var entropy =
    if entropyParam.len == 0:
      rng.generateBytes(32)
    else:
      doAssert entropyParam.len >= 128 and
               entropyParam.len <= 256 and
               entropyParam.len mod 32 == 0
      @entropyParam

  let
    checksumBits = entropy.len div 4 # ranges from 4 to 8
    mnemonicWordCount = 12 + (checksumBits - 4) * 3
    checksum = sha256.digest(entropy)

  entropy.add byte(checksum.data.getBitsBE(0 ..< checksumBits))

  # Make sure the string won't be reallocated as this may
  # leave partial copies of the mnemonic in memory:
  result = Mnemonic newStringOfCap(mnemonicWordCount * maxWordLen)
  result.add words[entropy.getBitsBE(0..10)]

  for i in 1 ..< mnemonicWordCount:
    let
      firstBit = i*11
      lastBit = firstBit + 10
    result.add " "
    result.add words[entropy.getBitsBE(firstBit..lastBit)]

func cmpIgnoreCase(lhs: cstring, rhs: string): int =
  # TODO: This is a bit silly.
  # Nim should have a `cmp` function for C strings.
  cmpIgnoreCase($lhs, rhs)

func validateMnemonic*(inputWords: string,
                       outputMnemonic: var Mnemonic): bool =
  ## Accept a case-insensitive input string and returns `true`
  ## if it represents a valid mnenomic. The `outputMnemonic`
  ## value will be populated with a normalized lower-case
  ## version of the mnemonic using a single space separator.
  ##
  ## The `outputMnemonic` value may be populated partially
  ## with sensitive data even in case of validator failure.
  ## Make sure to burn the received data after usage.

  # TODO consider using a SecretString type for inputWords

  let words = strutils.strip(inputWords.toNFKD).split(Whitespace)
  if words.len < 12 or words.len > 24 or words.len mod 3 != 0:
    return false

  # Make sure the string won't be re-allocated as this may
  # leave partial copies of the mnemonic in memory:
  outputMnemonic = Mnemonic newStringOfCap(words.len * maxWordLen)

  for word in words:
    let foundIdx = binarySearch(englishWords, word, cmpIgnoreCase)
    if foundIdx == -1:
      return false
    if outputMnemonic.string.len > 0:
      outputMnemonic.add " "
    outputMnemonic.add englishWords[foundIdx]

  return true

func deriveChildKey*(parentKey: ValidatorPrivKey,
                     index: Natural): ValidatorPrivKey =
  let success = derive_child_secretKey(SecretKey result,
                                       SecretKey parentKey,
                                       uint32 index)
  # TODO `derive_child_secretKey` is reporting pre-condition
  #       failures with return values. We should turn the checks
  #       into asserts inside the function.
  doAssert success

func deriveMasterKey*(seed: KeySeed): ValidatorPrivKey =
  let success = derive_master_secretKey(SecretKey result,
                                        seq[byte] seed)
  # TODO `derive_master_secretKey` is reporting pre-condition
  #       failures with return values. We should turn the checks
  #       into asserts inside the function.
  doAssert success

func deriveMasterKey*(mnemonic: Mnemonic,
                      password: KeystorePass): ValidatorPrivKey =
  deriveMasterKey(getSeed(mnemonic, password))

func deriveChildKey*(masterKey: ValidatorPrivKey,
                     path: KeyPath): ValidatorPrivKey =
  result = masterKey
  for idx in pathNodes(path):
    result = deriveChildKey(result, idx)

func deriveChildKey*(masterKey: ValidatorPrivKey,
                     path: openArray[Natural]): ValidatorPrivKey =
  result = masterKey
  for idx in path:
    # TODO: we have exceptions in pathNodes unless `validateKeyPath`
    # was called,
    # and this iterator is used to derive secret keys
    # if we fail we want to scrub secrets from memory
    result = deriveChildKey(result, idx)

func shaChecksum(key, cipher: openArray[byte]): Sha256Digest =
  var ctx: sha256
  ctx.init()
  ctx.update(key)
  ctx.update(cipher)
  result = ctx.finish()
  ctx.clear()

proc writeJsonHexString(s: OutputStream, data: openArray[byte])
                       {.raises: [IOError].} =
  s.write '"'
  s.write ncrutils.toHex(data, {HexFlags.LowerCase})
  s.write '"'

proc readValue*(r: var JsonReader, value: var Pbkdf2Salt)
               {.raises: [SerializationError, IOError].} =
  let s = r.readValue(string)

  if s.len == 0 or s.len mod 16 != 0:
    r.raiseUnexpectedValue(
      "The Pbkdf2Salt salt must have a non-zero length divisible by 16")

  value = Pbkdf2Salt ncrutils.fromHex(s)
  let length = len(seq[byte](value))
  if length == 0 or (length mod 8) != 0:
    r.raiseUnexpectedValue(
      "The Pbkdf2Salt must be a valid hex string")

proc readValue*(r: var JsonReader, value: var Aes128CtrIv)
               {.raises: [SerializationError, IOError].} =
  let s = r.readValue(string)

  if s.len != 32:
    r.raiseUnexpectedValue(
      "The AES-CTR IV must be a string of length 32")

  value = Aes128CtrIv ncrutils.fromHex(s)
  if len(seq[byte](value)) != 16:
    r.raiseUnexpectedValue(
      "The AES-CTR IV must be a valid hex string")

proc readValue*(r: var JsonReader, value: var PqKeystorePubkey)
               {.raises: [SerializationError, IOError].} =
  let
    s = r.readValue(string)
    offset = if s.startsWith("0x"): 2 else: 0
  if s.len - offset != 80 or not allCharsInSet(
      s.substr(offset), {'0'..'9', 'a'..'f', 'A'..'F'}):
    r.raiseUnexpectedValue(
      "The leanXMSS public key must be 80 hexadecimal characters")
  let bytes = ncrutils.fromHex(s.substr(offset))
  if bytes.len != 40:
    r.raiseUnexpectedValue(
      "The leanXMSS public key must be 80 hexadecimal characters")
  var res: array[40, byte]
  res[0 ..< 40] = bytes
  value = PqKeystorePubkey res

func `==`*(a, b: PqKeystorePubkey): bool {.borrow.}

func toHex*(pubkey: PqKeystorePubkey): string =
  ncrutils.toHex(distinctBase pubkey, {HexFlags.LowerCase})

proc readValue*(r: var JsonReader, value: var PqKeystoreVrfRoot)
               {.raises: [SerializationError, IOError].} =
  let s = r.readValue(string)
  if s.len != 80 or not allCharsInSet(s, {'0'..'9', 'a'..'f'}):
    r.raiseUnexpectedValue(
      "The VRF root must be 80 lowercase hexadecimal characters")
  let bytes = ncrutils.fromHex(s)
  if bytes.len != 40:
    r.raiseUnexpectedValue(
      "The VRF root must be 80 lowercase hexadecimal characters")
  var res: array[40, byte]
  res[0 ..< 40] = bytes
  value = PqKeystoreVrfRoot res

func `==`*(a, b: PqKeystoreVrfRoot): bool {.borrow.}

func toHex*(root: PqKeystoreVrfRoot): string =
  ncrutils.toHex(distinctBase root, {HexFlags.LowerCase})

func `==`*(a, b: PqLogLifetime): bool {.borrow.}

func toLogLifetime(number: JsonNumber[string]): Opt[PqLogLifetime] =
  ## The integer from 0 to 32 that ``number`` is exactly, as `32`, `32.0` and
  ## `3.2e1` are.
  var
    digits = (number.integer & number.fraction).strip(
      trailing = false, chars = {'0'})
    exponent = 0
  let significant = digits.strip(leading = false, chars = {'0'})
  if significant.len == 0:
    # Zero, whatever its exponent and sign
    return Opt.some PqLogLifetime(0)
  if number.sign == JsonSign.Neg:
    return Opt.none(PqLogLifetime)
  let exponentDigits = number.exponent.strip(trailing = false, chars = {'0'})
  if exponentDigits.len > 4:
    # No number of the few digits that a JSON number may have is in range
    return Opt.none(PqLogLifetime)
  for c in exponentDigits:
    exponent = exponent * 10 + (ord(c) - ord('0'))
  if number.expSign == JsonSign.Neg:
    exponent = -exponent
  # `significant * 10^exponent` is the number
  exponent += digits.len - significant.len - number.fraction.len
  if exponent < 0 or significant.len + exponent > 2:
    return Opt.none(PqLogLifetime)
  var res = 0
  for c in significant:
    res = res * 10 + (ord(c) - ord('0'))
  for _ in 0 ..< exponent:
    res = res * 10
  if res > int(pqMaxLogLifetime):
    return Opt.none(PqLogLifetime)
  Opt.some PqLogLifetime(res)

proc readValue*(r: var JsonReader, value: var PqLogLifetime)
               {.raises: [SerializationError, IOError].} =
  const expected = "The log lifetime must be an integer from 0 to 32"
  if r.tokKind != JsonValueKind.Number:
    r.raiseUnexpectedValue(expected)
  value = toLogLifetime(r.parseNumber(string)).valueOr:
    r.raiseUnexpectedValue(expected)

proc readValue*[T: SimpleHexEncodedTypes](r: var JsonReader, value: var T) {.
     raises: [SerializationError, IOError].} =
  value = T ncrutils.fromHex(r.readValue(string))
  if len(seq[byte](value)) == 0:
    r.raiseUnexpectedValue("Valid hex string expected")

template readValueImpl(r: var JsonReader, value: var Checksum) =
  var
    functionSpecified = false
    paramsSpecified = false
    messageSpecified = false

  for fieldName in readObjectFields(r):
    case fieldName
    of "function":
      value = Checksum(function: r.readValue(ChecksumFunctionKind))
      functionSpecified = true

    of "params":
      if functionSpecified:
        case value.function
        of sha256Checksum:
          r.readValue(value.params)
      else:
        r.raiseUnexpectedValue(
          "The 'params' field must be specified after the 'function' field")
      paramsSpecified = true

    of "message":
      if functionSpecified:
        case value.function
        of sha256Checksum:
          r.readValue(value.message)
      else:
        r.raiseUnexpectedValue(
          "The 'message' field must be specified after the 'function' field")
      messageSpecified = true

    else:
      r.raiseUnexpectedField(fieldName, "Checksum")

  if not (functionSpecified and paramsSpecified and messageSpecified):
    r.raiseUnexpectedValue(
      "The Checksum value should have sub-fields named " &
      "'function', 'params', and 'message'")

{.push warning[ProveField]:off.}  # https://github.com/nim-lang/Nim/issues/22060
proc readValue*(r: var JsonReader[Json], value: var Checksum)
    {.raises: [SerializationError, IOError].} =
  readValueImpl(r, value)
{.pop.}

template readValueImpl(r: var JsonReader, value: var Cipher) =
  var
    functionSpecified = false
    paramsSpecified = false
    messageSpecified = false

  for fieldName in readObjectFields(r):
    case fieldName
    of "function":
      value = Cipher(
        function: r.readValue(CipherFunctionKind), message: value.message)
      functionSpecified = true

    of "params":
      if functionSpecified:
        case value.function
        of aes128CtrCipher, aes256CtrCipher:
          r.readValue(value.params)
      else:
        r.raiseUnexpectedValue(
          "The 'params' field must be specified after the 'function' field")
      paramsSpecified = true

    of "message":
      r.readValue(value.message)
      messageSpecified = true

    else:
      r.raiseUnexpectedField(fieldName, "Cipher")

  if not (functionSpecified and paramsSpecified and messageSpecified):
    r.raiseUnexpectedValue(
      "The Cipher value should have sub-fields named " &
      "'function', 'params', and 'message'")

{.push warning[ProveField]:off.}  # https://github.com/nim-lang/Nim/issues/22060
proc readValue*(r: var JsonReader[Json], value: var Cipher)
    {.raises: [SerializationError, IOError].} =
  readValueImpl(r, value)
{.pop.}

template readValueImpl(r: var JsonReader, value: var Kdf) =
  var
    functionSpecified = false
    paramsSpecified = false

  for fieldName in readObjectFields(r):
    case fieldName
    of "function":
      value = Kdf(function: r.readValue(KdfKind), message: value.message)
      functionSpecified = true

    of "params":
      if functionSpecified:
        case value.function
        of kdfPbkdf2:
          r.readValue(value.pbkdf2Params)
        of kdfScrypt:
          r.readValue(value.scryptParams)
      else:
        r.raiseUnexpectedValue(
          "The 'params' field must be specified after the 'function' field")
      paramsSpecified = true

    of "message":
      r.readValue(value.message)

    else:
      r.raiseUnexpectedField(fieldName, "Kdf")

  if not (functionSpecified and paramsSpecified):
    r.raiseUnexpectedValue(
      "The Kdf value should have sub-fields named 'function' and 'params'")

{.push warning[ProveField]:off.}  # https://github.com/nim-lang/Nim/issues/22060
proc readValue*(r: var JsonReader[Json], value: var Kdf)
    {.raises: [SerializationError, IOError].} =
  readValueImpl(r, value)
{.pop.}

func readValue*(r: var JsonReader, value: var (Checksum|Cipher|Kdf)) =
  static: raiseAssert "Unknown flavor `JsonReader[" & $typeof(r).Flavor &
    "]` for `readValue` of `" & $typeof(value) & "`"

# HttpHostUri
proc readValue*(reader: var JsonReader, value: var HttpHostUri) {.
     raises: [IOError, SerializationError].} =
  let svalue = reader.readValue(string)
  let res = parseUri(svalue)
  if res.scheme != "http" and res.scheme != "https":
    reader.raiseUnexpectedValue("Incorrect URL scheme")
  if len(res.hostname) == 0:
    reader.raiseUnexpectedValue("Missing URL hostname")
  value = HttpHostUri(res)

proc writeValue*(
    writer: var JsonWriter, value: HttpHostUri) {.raises: [IOError].} =
  writer.writeValue($distinctBase(value))

# RemoteKeystore
proc writeValue*(
    writer: var JsonWriter, value: RemoteKeystore) {.raises: [IOError].} =
  writer.beginRecord()
  writer.writeField("version", value.version)
  writer.writeField("pubkey", "0x" & value.pubkey.toHex())
  writer.writeField("remotes", value.remotes)
  writer.writeField("threshold", value.threshold)
  case value.remoteType
  of RemoteSignerType.Web3Signer:
    writer.writeField("type", "web3signer")
  of RemoteSignerType.VerifyingWeb3Signer:
    writer.writeField("type", "verifying-web3signer")
    writer.writeField("proven_block_properties", value.provenBlockProperties)
  if value.description.isSome():
    writer.writeField("description", value.description.get())
  if RemoteKeystoreFlag.IgnoreSSLVerification in value.flags:
    writer.writeField("ignore_ssl_verification", true)
  writer.endRecord()

template writeValue*(w: var JsonWriter,
                     value: Pbkdf2Salt|SimpleHexEncodedTypes|Aes128CtrIv) =
  writeJsonHexString(w.stream, distinctBase value)

func parseProvenBlockProperty*(
    propertyPath: string): Result[ProvenProperty, string] =
  template gindexOrZero(path: varargs[untyped]): GeneralizedIndex =
    when compiles(static(get_generalized_index(path))):
      const gi = get_generalized_index(path)
      gi
    else:
      0.GeneralizedIndex

  template initProvenProperty(
      pathArgs: varargs[untyped]): ProvenProperty =
    ProvenProperty(
      path: propertyPath,
      fuluIndex: fulu.BeaconBlockBody.gindexOrZero(pathArgs),
      gloasIndex: gloas.BeaconBlockBody.gindexOrZero(pathArgs),
      hezeIndex: heze.BeaconBlockBody.gindexOrZero(pathArgs))

  case propertyPath
  of ".execution_payload.fee_recipient":
    let res = ProvenProperty(
      path: propertyPath,
      fuluIndex: fulu.BeaconBlockBody.gindexOrZero(
        "execution_payload", "fee_recipient"),
      gloasIndex: gloas.BeaconBlockBody.gindexOrZero(
        "signed_execution_payload_bid", "message", "fee_recipient"),
      hezeIndex: heze.BeaconBlockBody.gindexOrZero(
        "signed_execution_payload_bid", "message", "fee_recipient"))
    ok res
  of ".graffiti":
    let res = initProvenProperty("graffiti")
    ok res
  else:
    err("Keystores with proven properties different than " &
        "`.execution_payload.fee_recipient` and `.graffiti` " &
        "require a more recent version of Nimbus")

static:
  doAssert parseProvenBlockProperty(".execution_payload.fee_recipient").get ==
    ProvenProperty(
      path: ".execution_payload.fee_recipient",
      fuluIndex: 801.GeneralizedIndex,
      gloasIndex: 22859.GeneralizedIndex,
      hezeIndex: 22859.GeneralizedIndex)
  doAssert parseProvenBlockProperty(".graffiti").get ==
    ProvenProperty(
      path: ".graffiti",
      fuluIndex: 18.GeneralizedIndex,
      gloasIndex: 41.GeneralizedIndex,
      hezeIndex: 41.GeneralizedIndex)

proc readValue*(reader: var JsonReader, value: var RemoteKeystore)
               {.raises: [SerializationError, IOError].} =
  var
    version: Option[uint64]
    description: Option[string]
    remote: Option[HttpHostUri]
    remotes: Option[seq[RemoteSignerInfo]]
    remoteType: Option[RemoteSignerType]
    provenBlockProperties: Option[seq[ProvenProperty]]
    ignoreSslVerification: Option[bool]
    pubkey: Option[ValidatorPubKey]
    threshold: Option[uint32]

  # TODO: implementing deserializers for versioned objects
  #       manually is extremely error-prone. This should use
  #       the auto-generated deserializer from nim-json-serialization
  for fieldName in readObjectFields(reader):
    case fieldName:
    of "pubkey":
      if pubkey.isSome:
        reader.raiseUnexpectedField("Multiple `pubkey` fields found",
                                    "RemoteKeystore")
      pubkey = some(reader.readValue(ValidatorPubKey))
    of "remote":
      if remote.isSome:
        reader.raiseUnexpectedField("Multiple `remote` fields found",
                                    "RemoteKeystore")
      if remotes.isSome:
        reader.raiseUnexpectedField("The `remote` field cannot be specified together with `remotes`",
                                    "RemoteKeystore")
      remote = some(reader.readValue(HttpHostUri))
    of "remotes":
      if remotes.isSome:
        reader.raiseUnexpectedField("Multiple `remote` fields found",
                                    "RemoteKeystore")
      if remote.isSome:
        reader.raiseUnexpectedField("The `remotes` field cannot be specified together with `remote`",
                                    "RemoteKeystore")
      if version.isNone:
        reader.raiseUnexpectedField(
          "The `remotes` field should be specified after the `version` field of the keystore",
          "RemoteKeystore")
      if version.get < 2:
        reader.raiseUnexpectedField(
          "The `remotes` field is valid only past version 2 of the remote keystore format",
          "RemoteKeystore")
      remotes = some(reader.readValue(seq[RemoteSignerInfo]))
    of "version":
      if version.isSome:
        reader.raiseUnexpectedField("Multiple `version` fields found",
                                    "RemoteKeystore")
      version = some(reader.readValue(uint64))
      if version.get > 3'u64:
        reader.raiseUnexpectedValue(
          "Remote keystore version " & $version.get &
          " requires a more recent version of Nimbus")
    of "description":
      if description.isSome:
        reader.raiseUnexpectedField("Multiple `description` fields found",
                                    "RemoteKeystore")
      description = some(reader.readValue(string))
    of "ignore_ssl_verification":
      if ignoreSslVerification.isSome:
        reader.raiseUnexpectedField("Multiple conflicting options found",
                                    "RemoteKeystore")
      ignoreSslVerification = some(reader.readValue(bool))
    of "type":
      if remoteType.isSome:
        reader.raiseUnexpectedField("Multiple `type` fields found",
                                    "RemoteKeystore")
      let remoteTypeValue = case reader.readValue(string).toLowerAscii()
        of "web3signer":
          RemoteSignerType.Web3Signer
        of "verifying-web3signer":
          RemoteSignerType.VerifyingWeb3Signer
        else:
          reader.raiseUnexpectedValue("Unsupported remote signer `type` value")
      remoteType = some remoteTypeValue
    of "proven_block_properties":
      if provenBlockProperties.isSome:
        reader.raiseUnexpectedField("Multiple `proven_block_properties` fields found",
                                    "RemoteKeystore")
      if version.isNone:
        reader.raiseUnexpectedField(
          "The `proven_block_properties` field should be specified after the `version` field of the keystore",
          "RemoteKeystore")
      if version.get < 3:
        reader.raiseUnexpectedField(
          "The `proven_block_properties` field is valid only past version 3 of the remote keystore format",
          "RemoteKeystore")
      if remoteType.isNone:
        reader.raiseUnexpectedField(
          "The `proven_block_properties` field should be specified after the `type` field of the keystore",
          "RemoteKeystore")
      if remoteType.get != RemoteSignerType.VerifyingWeb3Signer:
        reader.raiseUnexpectedField(
          "The `proven_block_properties` field can be specified only when the remote signer type is 'verifying-web3signer'",
          "RemoteKeystore")
      var provenProperties = reader.readValue(seq[ProvenProperty])
      for prop in provenProperties.mitems:
        prop = parseProvenBlockProperty(prop.path).valueOr:
          reader.raiseUnexpectedValue(error)
      provenBlockProperties = some provenProperties
    of "threshold":
      if threshold.isSome:
        reader.raiseUnexpectedField("Multiple `threshold` fields found",
                                    "RemoteKeystore")
      if version.isNone:
        reader.raiseUnexpectedField(
          "The `threshold` field should be specified after the `version` field of the keystore",
          "RemoteKeystore")
      if version.get < 2:
        reader.raiseUnexpectedField(
          "The `threshold` field is valid only past version 2 of the remote keystore format",
          "RemoteKeystore")
      threshold = some(reader.readValue(uint32))
    else:
      # Ignore unknown field names.
      discard

  if version.isNone():
    reader.raiseUnexpectedValue("The required field `version` is missing")
  if remotes.isNone():
    if remote.isSome and pubkey.isSome:
      remotes = some @[RemoteSignerInfo(
        pubkey: pubkey.get,
        id: 0,
        url: remote.get
      )]
    else:
      reader.raiseUnexpectedValue("The required field `remotes` is missing")

  if threshold.isNone:
    if remotes.get.len > 1:
      reader.raiseUnexpectedValue("The `threshold` field must be specified when using distributed keystores")
  else:
    if threshold.get.uint64 > remotes.get.lenu64:
      reader.raiseUnexpectedValue("The specified `threshold` must be lower than the number of remote signers")

  if pubkey.isNone():
    reader.raiseUnexpectedValue("Field `pubkey` is missing")

  if version.get >= 3:
    if remoteType.isNone:
      reader.raiseUnexpectedValue("The required field `type` is missing")
    case remoteType.get
    of RemoteSignerType.Web3Signer:
      discard
    of RemoteSignerType.VerifyingWeb3Signer:
      if provenBlockProperties.isNone:
        reader.raiseUnexpectedValue("The required field `proven_block_properties` is missing")

  value = case remoteType.get(RemoteSignerType.Web3Signer)
    of RemoteSignerType.Web3Signer:
      RemoteKeystore(
        version: 2'u64,
        pubkey: pubkey.get,
        description: description,
        remoteType: RemoteSignerType.Web3Signer,
        remotes: remotes.get,
        threshold: threshold.get(1))
    of RemoteSignerType.VerifyingWeb3Signer:
      RemoteKeystore(
        version: 2'u64,
        pubkey: pubkey.get,
        description: description,
        remoteType: RemoteSignerType.VerifyingWeb3Signer,
        provenBlockProperties: provenBlockProperties.get,
        remotes: remotes.get,
        threshold: threshold.get(1))

template bytes(value: Pbkdf2Salt|SimpleHexEncodedTypes|Aes128CtrIv): seq[byte] =
  distinctBase value

func scrypt(password: openArray[char], salt: openArray[byte],
            N, r, p: int; keyLen: static[int]): array[keyLen, byte] =
  let (xyvLen, bLen) = scryptCalc(N, r, p)
  var xyv = newSeq[uint32](xyvLen)
  var b = newSeq[byte](bLen)
  discard scrypt(password, salt, N, r, p, xyv, b, result)

func areValid(params: Pbkdf2Params): bool =
  if params.c == 0 or params.dklen < 32 or params.salt.bytes.len == 0:
    return false

  # https://www.ietf.org/rfc/rfc2898.txt
  let hLen = case params.prf
    of HmacSha256: 256 / 8
  params.dklen <= high(uint32).uint64 * hLen.uint64

func areValid(params: ScryptParams): bool =
  static: doAssert scryptParams.dklen >= 32

  params.dklen == scryptParams.dklen and
  params.n == scryptParams.n and
  params.r == scryptParams.r and
  params.p == scryptParams.p and
  params.salt.bytes.len > 0

func decryptCryptoField*(crypto: Crypto, decKey: openArray[byte],
                         outSecret: var seq[byte]): DecryptionStatus =
  if crypto.cipher.message.bytes.len == 0:
    return DecryptionStatus.InvalidKeystore
  if len(decKey) < keyLen:
    return DecryptionStatus.InvalidKeystore
  if crypto.cipher.function != aes128CtrCipher:
    # AES-256 goes with the key layout of `decryptPqKeystore`
    return DecryptionStatus.InvalidKeystore
  let valid =
    case crypto.checksum.function
    of sha256Checksum:
      template message: auto = crypto.checksum.message
      message == shaChecksum(decKey.toOpenArray(16, 31),
                             crypto.cipher.message.bytes)
  if not valid:
    return DecryptionStatus.InvalidPassword

  block:
    template params: auto = crypto.cipher.params
    var aesCipher: CTR[aes128]
    outSecret.setLen(crypto.cipher.message.bytes.len)
    aesCipher.init(decKey.toOpenArray(0, 15), params.iv.bytes)
    aesCipher.decrypt(crypto.cipher.message.bytes, outSecret)
    aesCipher.clear()
  DecryptionStatus.Success

func getDecryptionKey*(crypto: Crypto, password: KeystorePass,
                       decKey: var seq[byte]): DecryptionStatus =
  let res =
    case crypto.kdf.function
    of kdfPbkdf2:
      template params: auto = crypto.kdf.pbkdf2Params
      if not params.areValid or params.c > high(int).uint64:
        return DecryptionStatus.InvalidKeystore
      Eth2DigestCtx.pbkdf2(password.str, params.salt.bytes, int(params.c),
                           int(params.dklen))
    of kdfScrypt:
      template params: auto = crypto.kdf.scryptParams
      if not params.areValid:
        return DecryptionStatus.InvalidKeystore
      @(scrypt(password.str, params.salt.bytes, scryptParams.n,
               scryptParams.r, scryptParams.p, int(scryptParams.dklen)))
  decKey = res
  DecryptionStatus.Success

func decryptCryptoField*(crypto: Crypto,
                         password: KeystorePass,
                         outSecret: var seq[byte]): DecryptionStatus =
  # https://github.com/ethereum/wiki/wiki/Web3-Secret-Storage-Definition
  var decKey: seq[byte]
  if crypto.cipher.message.bytes.len == 0:
    return InvalidKeystore

  let res = getDecryptionKey(crypto, password, decKey)
  if res != DecryptionStatus.Success:
    return res

  decryptCryptoField(crypto, decKey, outSecret)

func cstringToStr(v: cstring): string = $v

template parseKeystore*(jsonContent: string): Keystore =
  Json.decode(jsonContent, Keystore,
              requireAllFields = true,
              allowUnknownFields = true)

template parsePqKeystore*(jsonContent: string): PqKeystore =
  Json.decode(jsonContent, PqKeystore,
              requireAllFields = true,
              allowUnknownFields = true)

proc keystoreVersion*(jsonContent: string): Opt[int] =
  ## The `version` of a keystore file, which tells an ERC-8519 keystore (`5`)
  ## from an ERC-2335 one (`4`); none when the file has no such field.
  try:
    Opt.some Json.decode(
      jsonContent, KeystoreVersion,
      requireAllFields = true, allowUnknownFields = true).version
  except SerializationError:
    Opt.none(int)

template parseNetKeystore*(jsonContent: string): NetKeystore =
  Json.decode(jsonContent, NetKeystore,
              requireAllFields = true,
              allowUnknownFields = true)

template parseRemoteKeystore*(jsonContent: string): RemoteKeystore =
  Json.decode(jsonContent, RemoteKeystore,
              requireAllFields = false,
              allowUnknownFields = true)

func getSaltKey(crypto: Crypto, password: KeystorePass): KdfSaltKey =
  let digest =
    case crypto.kdf.function
    of kdfPbkdf2:
      template params: auto = crypto.kdf.pbkdf2Params
      withEth2Hash:
        h.update(seq[byte](params.salt))
        h.update(password.str.toOpenArrayByte(0, len(password.str) - 1))
        h.update(toBytesLE(params.dklen))
        h.update(toBytesLE(params.c))
        let prf = $params.prf
        h.update(prf.toOpenArrayByte(0, len(prf) - 1))
    of kdfScrypt:
      template params: auto = crypto.kdf.scryptParams
      withEth2Hash:
        h.update(seq[byte](params.salt))
        h.update(password.str.toOpenArrayByte(0, len(password.str) - 1))
        h.update(toBytesLE(params.dklen))
        h.update(toBytesLE(uint64(params.n)))
        h.update(toBytesLE(uint64(params.p)))
        h.update(toBytesLE(uint64(params.r)))
  KdfSaltKey(digest.data)

func `==`*(a, b: KdfSaltKey): bool {.borrow.}
func hash*(salt: KdfSaltKey): Hash {.borrow.}

{.push warning[ProveField]:off.}
func `==`*(a, b: Kdf): bool =
  # We do not care about `message` field.
  if a.function != b.function:
    return false
  case a.function
  of kdfPbkdf2:
    template aparams: auto = a.pbkdf2Params
    template bparams: auto = b.pbkdf2Params
    (aparams.dklen == bparams.dklen) and (aparams.c == bparams.c) and
    (aparams.prf == bparams.prf) and (len(seq[byte](aparams.salt)) > 0) and
    (seq[byte](aparams.salt) == seq[byte](bparams.salt))
  of kdfScrypt:
    template aparams: auto = a.scryptParams
    template bparams: auto = b.scryptParams
    (aparams.dklen == bparams.dklen) and (aparams.n == bparams.n) and
    (aparams.p == bparams.p) and (aparams.r == bparams.r) and
    (len(seq[byte](aparams.salt)) > 0) and
    (seq[byte](aparams.salt) == seq[byte](bparams.salt))
{.pop.}

func `==`*(a, b: Cipher): bool =
  # We do not care about `params` and `message` fields.
  a.function == b.function

func init*(t: typedesc[KeystoreCacheRef],
           expireTime = KeystoreCachePruningTime): KeystoreCacheRef =
  KeystoreCacheRef(
    table: initTable[KdfSaltKey, KeystoreCacheItem](),
    expireTime: expireTime
  )

func clear*(cache: KeystoreCacheRef) =
  cache.table.clear()

proc pruneExpiredKeys*(cache: KeystoreCacheRef) =
  if cache.expireTime == InfiniteDuration:
    return
  let currentTime = Moment.now()
  var keys: seq[KdfSaltKey]
  for key, value in cache.table.mpairs():
    if currentTime - value.timestamp >= cache.expireTime:
      keys.add(key)
      burnMem(value.decryptionKey)
  for item in keys:
    cache.table.del(item)

proc init*(t: typedesc[KeystoreCacheItem], crypto: Crypto,
           key: openArray[byte]): KeystoreCacheItem =
  KeystoreCacheItem(flag: CacheItemFlag.Present, kdf: crypto.kdf,
                    cipher: crypto.cipher, decryptionKey: @key,
                    timestamp: Moment.now())

proc init*(t: typedesc[KeystoreCacheItem], keystore: Keystore,
           key: openArray[byte]): KeystoreCacheItem =
  KeystoreCacheItem.init(keystore.crypto, key)

func getCachedKey(cache: KeystoreCacheRef,
                  crypto: Crypto, password: KeystorePass): Opt[seq[byte]] =
  if isNil(cache): return Opt.none(seq[byte])
  let
    saltKey = crypto.getSaltKey(password)
    item = cache.table.getOrDefault(saltKey)
  case item.flag
  of CacheItemFlag.Present:
    if (item.kdf == crypto.kdf) and (item.cipher == crypto.cipher):
      Opt.some(item.decryptionKey)
    else:
      Opt.none(seq[byte])
  else:
    Opt.none(seq[byte])

func getCachedKey*(cache: KeystoreCacheRef,
                   keystore: Keystore, password: KeystorePass): Opt[seq[byte]] =
  cache.getCachedKey(keystore.crypto, password)

proc setCachedKey(cache: KeystoreCacheRef, crypto: Crypto,
                  password: KeystorePass, key: openArray[byte]) =
  if isNil(cache): return
  let saltKey = crypto.getSaltKey(password)
  cache.table[saltKey] = KeystoreCacheItem.init(crypto, key)

proc setCachedKey*(cache: KeystoreCacheRef, keystore: Keystore,
                   password: KeystorePass, key: openArray[byte]) =
  cache.setCachedKey(keystore.crypto, password, key)

func destroyCacheKey(cache: KeystoreCacheRef,
                     crypto: Crypto, password: KeystorePass) =
  if isNil(cache): return
  let saltKey = crypto.getSaltKey(password)
  cache.table.withValue(saltKey, item):
    burnMem(item[].decryptionKey)
  cache.table.del(saltKey)

func destroyCacheKey*(cache: KeystoreCacheRef,
                      keystore: Keystore, password: KeystorePass) =
  cache.destroyCacheKey(keystore.crypto, password)

proc decryptKeystore*(keystore: Keystore,
                      password: KeystorePass,
                      cache: KeystoreCacheRef): KsResult[ValidatorPrivKey] =
  var secret: seq[byte]
  defer: burnMem(secret)

  while true:
    let res = cache.getCachedKey(keystore, password)
    if res.isNone():
      var decKey: seq[byte]
      defer: burnMem(decKey)

      let kres = getDecryptionKey(keystore.crypto, password, decKey)
      if kres != DecryptionStatus.Success:
        return err($kres)
      let dres = decryptCryptoField(keystore.crypto, decKey, secret)
      if dres != DecryptionStatus.Success:
        return err($dres)
      cache.setCachedKey(keystore, password, decKey)
      break
    else:
      var decKey = res.get()
      defer: burnMem(decKey)

      let dres = decryptCryptoField(keystore.crypto, decKey, secret)
      if dres == DecryptionStatus.Success:
        break

      cache.destroyCacheKey(keystore, password)

  ValidatorPrivKey.fromRaw(secret).mapErr(cstringToStr)

proc decryptKeystore*(keystore: JsonString,
                      password: KeystorePass,
                      cache: KeystoreCacheRef): KsResult[ValidatorPrivKey] =
  let keystore =
    try:
      parseKeystore(string(keystore))
    except SerializationError as e:
      return err(e.formatMsg("<keystore>"))

  decryptKeystore(keystore, password, cache)

proc decryptKeystore*(keystore: Keystore,
                      password: KeystorePass): KsResult[ValidatorPrivKey] =
  decryptKeystore(keystore, password, nil)

proc decryptKeystore*(keystore: JsonString,
                      password: KeystorePass): KsResult[ValidatorPrivKey] =
  decryptKeystore(keystore, password, nil)

# ERC-8519: keystore of the account seed of the post-quantum keys
# https://github.com/ethereum/ERCs/blob/6604c3ba0df34ad6c5be614cdf0027e63d8e1fed/ERCS/erc-8519.md

func effectiveXmssLifetime*(keystore: PqKeystore): uint8 =
  ## The leaves of the leanXMSS key, those of the full tree by default.
  uint8(keystore.xmss_log_lifetime.get(PqLogLifetime pqMaxLogLifetime))

func effectiveVrfLifetime*(keystore: PqKeystore): uint8 =
  ## The slots of the VRF tree, those of the full tree by default.
  uint8(keystore.vrf_log_lifetime.get(PqLogLifetime pqMaxLogLifetime))

func checkFields(keystore: PqKeystore): Result[void, string] =
  ## Whether the fields of ``keystore`` are those of its role.
  if keystore.version != pqKeystoreVersion:
    return err("Keystore version " & $keystore.version & " is not " &
      $pqKeystoreVersion)
  if keystore.scheme != pqKeystoreScheme:
    return err("Unknown keystore scheme '" & keystore.scheme & "'")
  if keystore.chain_id < 1 or keystore.chain_id >= HARDENED_OFFSET:
    return err("Keystore chain ID is not in [1, 2**31)")
  case keystore.role
  of ROLE_VALIDATOR:
    if keystore.vrf_root.isNone:
      return err("Validator keystore has no VRF root")
  of ROLE_BUILDER:
    if keystore.vrf_root.isSome or keystore.vrf_log_lifetime.isSome:
      return err("Builder keystore has a field of a VRF tree")
  else:
    return err("Unsupported keystore role " & $keystore.role)
  ok()

func checkPath(keystore: PqKeystore): Result[void, string] =
  ## Whether the path of ``keystore``, when it is known, is one of its network
  ## and role. The checksum does not cover the path.
  if string(keystore.path).len == 0:
    return ok()
  let path = parse_account_path(string keystore.path).valueOr:
    return err($error)
  if path.chain_id != keystore.chain_id or path.role != keystore.role:
    return err("Keystore path is not one of the keystore's network and role")
  ok()

func pqChecksum(keystore: PqKeystore, key: openArray[byte]): Sha256Digest =
  ## The checksum of ``keystore`` for ``key``, the second half of its
  ## decryption key.
  var ctx: sha256
  ctx.init()
  ctx.update(key)
  ctx.update(keystore.crypto.cipher.params.iv.bytes)
  ctx.update(keystore.crypto.cipher.message.bytes)
  ctx.update(distinctBase keystore.pubkey)
  if keystore.vrf_root.isSome:
    ctx.update(distinctBase keystore.vrf_root.get)
  ctx.update(uint32(keystore.chain_id).toBytesBE())
  ctx.update(uint32(keystore.role).toBytesBE())
  ctx.update(uint32(keystore.effectiveXmssLifetime).toBytesBE())
  if keystore.role == ROLE_VALIDATOR:
    ctx.update(uint32(keystore.effectiveVrfLifetime).toBytesBE())
  result = ctx.finish()
  ctx.clear()

func getPqDecryptionKey(crypto: Crypto, password: KeystorePass,
                        decKey: var seq[byte]): DecryptionStatus =
  ## The 64-byte decryption key of an ERC-8519 keystore. The parameters of
  ## the key derivation are those of the keystore, whatever its tool chose.
  case crypto.kdf.function
  of kdfPbkdf2:
    template params: auto = crypto.kdf.pbkdf2Params
    if params.dklen != pqKeyLen or params.c == 0 or
        params.c > high(int32).uint64 or params.salt.bytes.len == 0:
      return DecryptionStatus.InvalidKeystore
    decKey = Eth2DigestCtx.pbkdf2(
      password.str, params.salt.bytes, int(params.c), pqKeyLen)
  of kdfScrypt:
    template params: auto = crypto.kdf.scryptParams
    if params.dklen != pqKeyLen or params.salt.bytes.len == 0 or
        params.n <= 1 or params.n > (1 shl 30) or
        params.r <= 0 or params.r > (1 shl 20) or
        params.p <= 0 or params.p > (1 shl 20) or
        128'u64 * uint64(params.r) * (uint64(params.n) + uint64(params.p)) >
          pqScryptMaxMem:
      return DecryptionStatus.InvalidKeystore
    let (xyvLen, bLen) = scryptCalc(params.n, params.r, params.p)
    var
      xyv = newSeq[uint32](xyvLen)
      b = newSeq[byte](bLen)
      key = newSeq[byte](pqKeyLen)
    # Zero when `n` is not a power of two
    let written = scrypt(
      password.str, params.salt.bytes, params.n, params.r, params.p, xyv, b,
      key)
    burnMem(xyv)
    burnMem(b)
    if written != pqKeyLen:
      return DecryptionStatus.InvalidKeystore
    decKey = move(key)
  if decKey.len != pqKeyLen:
    return DecryptionStatus.InvalidKeystore
  DecryptionStatus.Success

func decryptPqCryptoField(keystore: PqKeystore, decKey: openArray[byte],
                          outSecret: var seq[byte]): DecryptionStatus =
  ## The secret of an ERC-8519 keystore: the checksum is over the second half
  ## of the decryption key, the first half is the AES-256 key.
  template crypto: untyped = keystore.crypto
  if crypto.cipher.function != aes256CtrCipher or
      crypto.cipher.message.bytes.len == 0 or len(decKey) != pqKeyLen:
    return DecryptionStatus.InvalidKeystore
  let valid =
    case crypto.checksum.function
    of sha256Checksum:
      crypto.checksum.message ==
        keystore.pqChecksum(decKey.toOpenArray(32, 63))
  if not valid:
    return DecryptionStatus.InvalidPassword

  var aesCipher: CTR[aes256]
  outSecret.setLen(crypto.cipher.message.bytes.len)
  aesCipher.init(decKey.toOpenArray(0, 31), crypto.cipher.params.iv.bytes)
  aesCipher.decrypt(crypto.cipher.message.bytes, outSecret)
  aesCipher.clear()
  DecryptionStatus.Success

proc decryptPqKeystore*(keystore: PqKeystore,
                        password: KeystorePass,
                        cache: KeystoreCacheRef): KsResult[PqKeystoreSeed] =
  ## The account seed that ``keystore`` holds. The caller checks that the
  ## keystore is of its network and role, and that the leanXMSS key and the
  ## VRF root of the seed are those that the keystore names.
  ? keystore.checkFields()

  var secret: seq[byte]
  defer: burnMem(secret)

  while true:
    let res = cache.getCachedKey(keystore.crypto, password)
    if res.isNone():
      var decKey: seq[byte]
      defer: burnMem(decKey)

      let kres = getPqDecryptionKey(keystore.crypto, password, decKey)
      if kres != DecryptionStatus.Success:
        return err($kres)
      let dres = decryptPqCryptoField(keystore, decKey, secret)
      if dres == DecryptionStatus.InvalidPassword:
        # The two cannot be told apart
        return err("Invalid password, or the keystore was modified")
      if dres != DecryptionStatus.Success:
        return err($dres)
      cache.setCachedKey(keystore.crypto, password, decKey)
      break
    else:
      var decKey = res.get()
      defer: burnMem(decKey)

      let dres = decryptPqCryptoField(keystore, decKey, secret)
      if dres == DecryptionStatus.Success:
        break

      cache.destroyCacheKey(keystore.crypto, password)

  ? keystore.checkPath()

  var seed: PqKeystoreSeed
  if secret.len != seed.len:
    return err("The secret of the keystore is not 32 bytes")
  seed[0 ..< seed.len] = secret
  ok seed

proc decryptPqKeystore*(keystore: PqKeystore,
                        password: KeystorePass): KsResult[PqKeystoreSeed] =
  decryptPqKeystore(keystore, password, nil)

# Key derivation of many keystores on several threads: the decryption key of
# each is derived apart from the cache, which is not shared between threads,
# then stored in it, where `decryptKeystore` and `decryptPqKeystore` find it.

type
  KdfKeyJob* = object
    ## The key derivation of one keystore, for `deriveKdfKey`. Holds no
    ## garbage-collected memory of its own, so that another thread may run
    ## it: ``crypto`` and ``password`` must outlive the job.
    crypto*: ptr Crypto
    password*: ptr KeystorePass
    pq*: bool
      ## An ERC-8519 keystore, whose decryption key is `pqKeyLen` bytes
    status*: DecryptionStatus
    keyLen*: int
    key*: array[pqKeyLen, byte]

proc deriveKdfKey*(job: var KdfKeyJob) {.gcsafe, raises: [].} =
  ## Runs the key derivation function of ``job``, the costly part of
  ## decrypting a keystore. Safe on any thread.
  var decKey: seq[byte]
  job.status =
    if job.pq:
      getPqDecryptionKey(job.crypto[], job.password[], decKey)
    else:
      getDecryptionKey(job.crypto[], job.password[], decKey)
  if job.status == DecryptionStatus.Success:
    if decKey.len > job.key.len:
      job.status = DecryptionStatus.InvalidKeystore
    else:
      job.keyLen = decKey.len
      job.key[0 ..< decKey.len] = decKey
  burnMem(decKey)

func hasCachedKey*(cache: KeystoreCacheRef, crypto: Crypto,
                   password: KeystorePass): bool =
  cache.getCachedKey(crypto, password).isSome()

proc setCachedKey*(cache: KeystoreCacheRef, job: var KdfKeyJob) =
  ## Stores the key that ``job`` derived, then erases it from ``job``.
  if job.status == DecryptionStatus.Success:
    cache.setCachedKey(
      job.crypto[], job.password[], job.key.toOpenArray(0, job.keyLen - 1))
  burnMem(job.key)

func pqLocalKey*(seed: PqKeystoreSeed): ValidatorPrivKey =
  ## Validators are known to the validator pool, the slashing protection
  ## database and the keymanager API by a BLS public key. The validator of an
  ## ERC-8519 keystore has none, so it gets this one as a local name. It is
  ## derived one-way from the account seed with a domain of its own, so that
  ## it tells nothing about the seed or the keys expanded from it, and it
  ## signs no message of a PQ network.
  const domain = "local name of a PQ validator"
  var digest = sha256.hmac(seed, domain.toOpenArrayByte(0, domain.high))
  let key = deriveMasterKey(KeySeed @(digest.data))
  burnMem(digest)
  key

proc writeValue*(
    writer: var JsonWriter, value: lcrypto.PublicKey
) {.inline, raises: [IOError].} =
  writer.writeValue(ncrutils.toHex(value.getBytes().get(),
                                   {HexFlags.LowerCase}))

proc readValue*(reader: var JsonReader, value: var lcrypto.PublicKey) {.
     raises: [SerializationError, IOError].} =
  let res = init(lcrypto.PublicKey, reader.readValue(string))
  if res.isOk():
    value = res.get()
  else:
    # TODO: Can we provide better diagnostic?
    raiseUnexpectedValue(reader, "Valid hex-encoded public key expected")

func decryptNetKeystore*(nkeystore: NetKeystore,
                         password: KeystorePass): KsResult[lcrypto.PrivateKey] =
  var secret: seq[byte]
  defer: burnMem(secret)
  let status = decryptCryptoField(nkeystore.crypto, password, secret)
  case status
  of Success:
    let res = lcrypto.PrivateKey.init(secret)
    if res.isOk:
      ok res.get
    else:
      err "Invalid key"
  else:
    err $status

func generateKeystoreSalt*(rng: var HmacDrbgContext): seq[byte] =
  rng.generateBytes(keyLen)

func createCryptoField(kdfKind: KdfKind,
                       rng: var HmacDrbgContext,
                       secret: openArray[byte],
                       password = KeystorePass.init "",
                       salt: openArray[byte] = @[],
                       iv: openArray[byte] = @[],
                       mode = Secure): Crypto =
  type AES = aes128

  let kdfSalt =
    if salt.len > 0:
      doAssert salt.len == keyLen
      @salt
    else:
      rng.generateBytes(keyLen)

  let aesIv = if iv.len > 0:
    doAssert iv.len == AES.sizeBlock
    @iv
  else:
    rng.generateBytes(AES.sizeBlock)

  var decKey: seq[byte]
  let kdf = case kdfKind
    of kdfPbkdf2:
      var params = pbkdf2Params
      params.salt = Pbkdf2Salt kdfSalt
      if mode == Fast: params.c = 1
      decKey = sha256.pbkdf2(password.str,
                             kdfSalt,
                             int params.c,
                             int params.dklen)
      Kdf(function: kdfPbkdf2, pbkdf2Params: params, message: "")
    of kdfScrypt:
      var params = scryptParams
      params.salt = ScryptSalt kdfSalt
      if mode == Fast: params.n = 1
      decKey = @(scrypt(password.str, kdfSalt,
                        params.n, params.r, params.p, keyLen))
      Kdf(function: kdfScrypt, scryptParams: params, message: "")

  var
    aesCipher: CTR[AES]
    cipherMsg = newSeq[byte](secret.len)

  aesCipher.init(decKey.toOpenArray(0, 15), aesIv)
  aesCipher.encrypt(secret, cipherMsg)
  aesCipher.clear()

  let sum = shaChecksum(decKey.toOpenArray(16, 31), cipherMsg)

  Crypto(
    kdf: kdf,
    checksum: Checksum(
      function: sha256Checksum,
      message: sum),
    cipher: Cipher(
      function: aes128CtrCipher,
      params: Aes128CtrParams(iv: Aes128CtrIv aesIv),
      message: CipherBytes cipherMsg))

proc createNetKeystore*(kdfKind: KdfKind,
                        rng: var HmacDrbgContext,
                        privKey: lcrypto.PrivateKey,
                        password = KeystorePass.init "",
                        description = "",
                        salt: openArray[byte] = @[],
                        iv: openArray[byte] = @[]): NetKeystore =
  let
    secret = privKey.getBytes().get()
    cryptoField = createCryptoField(kdfKind, rng, secret, password, salt, iv)
    pubkey = privKey.getPublicKey().get()
    uuid = uuidGenerate().expect("Random bytes should be available")

  NetKeystore(
    crypto: cryptoField,
    pubkey: pubkey,
    description: if len(description) > 0: some(description)
                 else: none[string](),
    uuid: $uuid,
    version: 1
  )

proc createKeystore*(kdfKind: KdfKind,
                     rng: var HmacDrbgContext,
                     privKey: ValidatorPrivKey,
                     password = KeystorePass.init "",
                     path = KeyPath "",
                     description = "",
                     salt: openArray[byte] = @[],
                     iv: openArray[byte] = @[],
                     mode = Secure): Keystore =
  let
    secret = privKey.toRaw[^32..^1]
    cryptoField = createCryptoField(kdfKind, rng, secret, password, salt, iv, mode)
    pubkey = privKey.toPubKey()
    uuid = uuidGenerate().expect("Random bytes should be available")

  Keystore(
    crypto: cryptoField,
    pubkey: pubkey.toPubKey(),
    path: path,
    description: if len(description) > 0: some(description)
                 else: none[string](),
    uuid: $uuid,
    version: 4)

func createRemoteKeystore*(pubKey: ValidatorPubKey, remoteUri: HttpHostUri,
                           version = 1'u64, description = "",
                           remoteType = RemoteSignerType.Web3Signer,
                          flags: set[RemoteKeystoreFlag] = {}): RemoteKeystore =
  let signerInfo = RemoteSignerInfo(
    url: remoteUri,
    pubkey: pubKey,
    id: 0
  )
  RemoteKeystore(
    version: version,
    description: if len(description) > 0: some(description)
                 else: none[string](),
    remoteType: remoteType,
    pubkey: pubKey,
    remotes: @[signerInfo],
    flags: flags
  )

proc createWallet*(kdfKind: KdfKind,
                   rng: var HmacDrbgContext,
                   seed: KeySeed,
                   name = WalletName "",
                   salt: openArray[byte] = @[],
                   iv: openArray[byte] = @[],
                   password = KeystorePass.init "",
                   nextAccount = none(Natural),
                   pretty = true): Wallet =
  let
    uuid = UUID $(uuidGenerate().expect("Random bytes should be available"))
    crypto = createCryptoField(kdfKind, rng, distinctBase seed,
                               password, salt, iv)
  Wallet(
    uuid: uuid,
    name: if name.string.len > 0: name
          else: WalletName(uuid),
    version: 1,
    walletType: "hierarchical deterministic",
    crypto: crypto,
    nextAccount: nextAccount.get(0))

# https://github.com/ethereum/consensus-specs/blob/v1.5.0-beta.2/specs/phase0/validator.md#bls_withdrawal_prefix
func makeWithdrawalCredentials*(k: ValidatorPubKey): Eth2Digest =
  var bytes = eth2digest(k.toRaw())
  bytes.data[0] = BLS_WITHDRAWAL_PREFIX.uint8
  bytes

# https://github.com/ethereum/consensus-specs/blob/v1.5.0-beta.0/specs/phase0/deposit-contract.md#withdrawal-credentials
func makeWithdrawalCredentials*(k: CookedPubKey): Eth2Digest =
  makeWithdrawalCredentials(k.toPubKey())

func prepareDeposit*(genesis_fork_version: Version,
                     withdrawalPubKey: CookedPubKey,
                     signingKey: ValidatorPrivKey, signingPubKey: CookedPubKey,
                     amount = MAX_EFFECTIVE_BALANCE.Gwei): DepositData =
  var res = DepositData(
    amount: amount,
    pubkey: signingPubKey.toPubKey(),
    withdrawal_credentials: makeWithdrawalCredentials(withdrawalPubKey))

  res.signature =
    get_deposit_signature(genesis_fork_version, res, signingKey).toValidatorSig()
  res
