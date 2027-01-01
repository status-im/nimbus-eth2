# beacon_chain
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

## The files of the genesis tooling of a PQ network (`pq-keys` of
## eth2-val-tools) that a beacon node or a validator client reads for its
## validators, side by side under one name:
##
## - `<name>.json`: the ranges the keys are built over, as in
##   `{"leanvm":"0.25","xmss_leaves":"0:65535","vrf_slots":"0:1048575"}`
## - `<name>.xmss`: per account, the cache of its leanXMSS key
##   (`--xmss-cache-url`), at level 13 of the tree: the level-10 caches of
##   leanVM 0.25 and before are not read
## - `<name>.vrf`: per account, the root of its VRF key followed by the cache
##   of the key (`--vrf-cache-url`)
##
## The records of one file have the size that its ranges give. Record `i` is
## that of the validator of index `i`, as the accounts of a devnet mnemonic
## are its validators in order; a record that turns out not to be that of
## the local key is not used, and the key's trees are hashed instead.
##
## The caches of a validator with an ERC-8519 keystore are not read from here
## but from the files next to the keystore, see `initPqKeys`.

import
  std/[algorithm, options, sequtils, strutils, tables, uri],
  stew/io2,
  chronos, chronos/apps/http/httpclient,
  chronicles,
  json_serialization,
  ../spec/[crypto, digest, pq_vrf, xmss],
  ./validator_pool

export options, tables, validator_pool

const
  paramsSuffix = ".json"
  xmssCacheSuffix = ".xmss"
  vrfCacheSuffix = ".vrf"

type
  PqKeyFileRun* = tuple[first, count: uint64]
    ## Consecutive records of a file of caches

  XmssCacheOwner* = tuple[pubkey: ValidatorPubKey, xmss: XMSSPubkey]
    ## The local validator a record of the files of caches is expected to be
    ## of, and its XMSS public key

  PqKeyFiles* = object
    ## Where the files of the genesis tooling are; a file named after another
    ## is `guessed`, and need not exist.
    params*: Opt[string]
    xmss*: Opt[string]
    vrf*: Opt[string]
    guessed*: bool

  PqKeyParams = object
    leanvm: string
    xmss_leaves: string
    vrf_slots: Option[string]

func isRemote(source: string): bool =
  source.startsWith("http://") or source.startsWith("https://")

func stem(source, suffix: string): Opt[string] =
  if source.endsWith(suffix):
    Opt.some source[0 ..^ (suffix.len + 1)]
  else:
    Opt.none(string)

func pqKeyFiles*(xmssCacheUrl, vrfCacheUrl: Option[string]): PqKeyFiles =
  ## The files of the genesis tooling: those configured, and the others named
  ## after them.
  var res = PqKeyFiles(
    xmss: if xmssCacheUrl.isSome: Opt.some xmssCacheUrl.get
          else: Opt.none(string),
    vrf: if vrfCacheUrl.isSome: Opt.some vrfCacheUrl.get
         else: Opt.none(string))
  let name =
    if res.xmss.isSome: stem(res.xmss.get, xmssCacheSuffix)
    elif res.vrf.isSome: stem(res.vrf.get, vrfCacheSuffix)
    else: Opt.none(string)
  if name.isSome:
    res.params = Opt.some(name.get & paramsSuffix)
    if res.xmss.isNone:
      res.xmss = Opt.some(name.get & xmssCacheSuffix)
      res.guessed = true
    if res.vrf.isNone:
      res.vrf = Opt.some(name.get & vrfCacheSuffix)
      res.guessed = true
  res

proc fetchFile(source: string): Future[Opt[seq[byte]]] {.
    async: (raises: [CancelledError]).} =
  if not source.isRemote:
    let data = io2.readAllBytes(source).valueOr:
      return Opt.none(seq[byte])
    return Opt.some data
  let session = HttpSessionRef.new()
  defer:
    await session.closeWait()
  try:
    let response = await session.fetch(parseUri(source))
    if response.status != 200:
      return Opt.none(seq[byte])
    Opt.some response.data
  except HttpError:
    Opt.none(seq[byte])

func parsePqKeyParams*(data: openArray[byte]): Result[PqKeyRanges, string] =
  ## The ranges of a `<name>.json` of the genesis tooling.
  let params =
    try:
      Json.decode(data, PqKeyParams, allowUnknownFields = true)
    except SerializationError as exc:
      return err(exc.formatMsg("<name>.json"))
  if params.vrf_slots.isNone:
    return err("no vrf_slots: the keys are those of builders")
  ok PqKeyRanges(
    xmss: ? parsePqRange(params.xmss_leaves),
    vrf: ? parsePqRange(params.vrf_slots.get))

proc fetchPqKeyRanges*(
    files: PqKeyFiles, xmssLeaves, vrfSlots: Option[string]
): Future[Result[PqKeyRanges, string]] {.async: (raises: [CancelledError]).} =
  ## The ranges of the PQ keys of the network: those configured, the others
  ## from the `<name>.json` of the genesis tooling.
  var
    xmss = Opt.none(XMSSLeafRange)
    vrf = Opt.none(VrfSlotRange)
  if xmssLeaves.isSome:
    xmss = Opt.some((? parsePqRange(xmssLeaves.get)))
  if vrfSlots.isSome:
    vrf = Opt.some((? parsePqRange(vrfSlots.get)))
  if (xmss.isNone or vrf.isNone) and files.params.isSome:
    let data = await fetchFile(files.params.get)
    if data.isSome:
      let ranges = parsePqKeyParams(data.get).valueOr:
        return err(files.params.get & ": " & error)
      if xmss.isNone:
        xmss = Opt.some ranges.xmss
      if vrf.isNone:
        vrf = Opt.some ranges.vrf
      info "Read ranges of PQ keys", source = files.params.get,
        xmss_leaves = $ranges.xmss, vrf_slots = $ranges.vrf
  if xmss.isNone or vrf.isNone:
    return err("ranges of PQ keys not known: set --pq-xmss-leaves and " &
      "--pq-vrf-slots, or --xmss-cache-url next to a <name>.json")
  if not xmss.get.isXmssLifetime:
    return err("leaves " & $xmss.get & " of XMSS keys are not 0:2^b-1")
  ok PqKeyRanges(xmss: xmss.get, vrf: vrf.get)

func toRuns*(indices: openArray[uint64]): seq[PqKeyFileRun] =
  ## ``indices``, sorted, as runs of consecutive indices.
  var res: seq[PqKeyFileRun]
  for index in indices:
    if res.len > 0 and res[^1].first + res[^1].count == index:
      inc res[^1].count
    else:
      res.add (index, 1'u64)
  res

proc readRun(
    path: string, recordSize: uint64, run: PqKeyFileRun): Opt[seq[byte]] =
  ## The records of ``run`` in the local file at ``path``.
  var res = newSeq[byte](run.count * recordSize)
  try:
    let file = open(path, fmRead)
    defer: file.close()
    file.setFilePos(int64(run.first * recordSize))
    if file.readBytes(res, 0, res.len) != res.len:
      return Opt.none(seq[byte])
  except IOError:
    return Opt.none(seq[byte])
  Opt.some res

proc downloadRun(
    session: HttpSessionRef, url: string, recordSize: uint64,
    run: PqKeyFileRun): Future[Opt[seq[byte]]] {.
    async: (raises: [CancelledError]).} =
  ## The records of ``run`` in the file at ``url``, with a range request.
  let
    first = run.first * recordSize
    size = run.count * recordSize
    request = HttpClientRequestRef.new(
      session, url, headers = [
        ("Range", "bytes=" & $first & "-" & $(first + size - 1)),
        ("Accept-Encoding", "identity")]).valueOr:
      warn "Invalid URL of PQ key caches", url, err = error
      return Opt.none(seq[byte])
  try:
    let response = await request.fetch()
    if response.status == 206 and response.data.lenu64 == size:
      Opt.some response.data
    elif response.status == 200 and response.data.lenu64 >= first + size:
      # The server ignored the range and sent the whole file
      Opt.some response.data[first ..< first + size]
    else:
      warn "Unable to download PQ key caches",
        url, status = response.status, received = response.data.len,
        expected = size
      Opt.none(seq[byte])
  except HttpError as exc:
    warn "Unable to download PQ key caches", url, err = exc.msg
    Opt.none(seq[byte])

proc fetchRecords(
    source: string, recordSize: uint64, indices: seq[uint64],
    logMissing: bool): Future[Table[uint64, seq[byte]]] {.
    async: (raises: [CancelledError]).} =
  ## The records of ``indices`` in the file at ``source``.
  var res: Table[uint64, seq[byte]]
  let
    remote = source.isRemote
    session = if remote: HttpSessionRef.new() else: nil
  defer:
    if not session.isNil:
      await session.closeWait()
  for run in toRuns(sorted(indices)):
    let records =
      if remote:
        await session.downloadRun(source, recordSize, run)
      else:
        readRun(source, recordSize, run)
    if records.isNone:
      if logMissing and not remote:
        warn "Unable to read PQ key caches",
          path = source, first_validator = run.first, validators = run.count
      continue
    for i in 0'u64 ..< run.count:
      res[run.first + i] =
        records.get[i * recordSize ..< (i + 1) * recordSize]
  res

proc fetchXmssTreeCaches*(
    files: PqKeyFiles, ranges: PqKeyRanges,
    owners: Table[uint64, XmssCacheOwner],
    localValidators: int): Future[XmssTreeCaches] {.
    async: (raises: [CancelledError]).} =
  ## The caches of the PQ keys of the validators of ``owners``, by the index
  ## of their records in the files of the genesis tooling. A validator
  ## without a usable record is left out: its trees are hashed instead.
  var res: XmssTreeCaches
  if owners.len == 0:
    return res
  let
    start = Moment.now()
    indices = toSeq(owners.keys)
  var xmss, vrf: Table[uint64, seq[byte]]
  if files.xmss.isSome:
    xmss = await fetchRecords(
      files.xmss.get, uint64(xmssCacheSize(ranges.xmss)), indices,
      logMissing = not files.guessed)
  if files.vrf.isSome:
    vrf = await fetchRecords(
      files.vrf.get, uint64(vrfRecordSize(ranges.vrf)), indices,
      logMissing = not files.guessed)
  for index, (pubkey, xmssPubkey) in owners:
    let
      trees = xmss.getOrDefault(index)
      vrfRecord = vrf.getOrDefault(index)
    if trees.len > 0 or vrfRecord.len > 0:
      res[pubkey] = XmssTreeCache(
        pubkey: xmssPubkey, trees: trees, vrfRecord: vrfRecord)
  info "Fetched PQ key caches",
    xmss = files.xmss.get(""), vrf = files.vrf.get(""),
    guessed = files.guessed, xmss_caches = xmss.len, vrf_caches = vrf.len,
    local_validators = localValidators, dur = Moment.now() - start
  res
