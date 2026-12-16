# beacon_chain
# Copyright (c) 2022-2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [].}

import
  # Status libraries
  stew/base10,
  chronicles,
  eth/db/kvstore_sqlite3,
  # Beacon chain internals
  spec/datatypes/altair,
  spec/[eth2_ssz_serialization, helpers],
  ./db_utils

logScope:
  topics = "lcdata"

# `lc_xxxxx_headers` contains a copy of historic `LightClientHeader`.
# Data is only kept for blocks that are used in `LightClientBootstrap` objects.
# Caching is necessary to support longer retention for LC data than state data.
# SSZ because this data does not compress well, and because this data
# needs to be bundled together with other data to fulfill requests.
# Mainnet data size (all columns):
# - Altair: ~38 KB per `SyncCommitteePeriod` (~1.0 MB per month)
# - Capella: ~221 KB per `SyncCommitteePeriod` (~6.0 MB per month)
# - Deneb: ~225 KB per `SyncCommitteePeriod` (~6.2 MB per month)
# - Electra: ~225 KB per `SyncCommitteePeriod` (~6.2 MB per month)
# - Gloas: ~134 KB per `SyncCommitteePeriod` (~3.7 MB per month)
#
# `lc_xxxxx_current_branches` holds Merkle proofs needed to
# construct `LightClientBootstrap` objects.
# SSZ because this data does not compress well, and because this data
# needs to be bundled together with other data to fulfill requests.
# Mainnet data size (all columns):
# - Altair ... Deneb: ~42 KB per `SyncCommitteePeriod` (~1.1 MB per month)
# - Electra: ~50 KB per `SyncCommitteePeriod` (~1.4 MB per month)
# - Gloas: ~90 KB per `SyncCommitteePeriod` (~2.5 MB per month)
#
# `lc_altair_sync_committees` contains a copy of finalized sync committees.
# They are initially populated from the main DAG (usually a fast state access).
# Caching is necessary to support longer retention for LC data than state data.
# SSZ because this data does not compress well, and because this data
# needs to be bundled together with other data to fulfill requests.
# Mainnet data size (all columns):
# - All forks: ~24 KB per `SyncCommitteePeriod` (~0.7 MB per month)
#
# `lc_best_updates` holds full `LightClientUpdate` objects in SSZ form.
# These objects are frequently queried in bulk, but there is only one per
# sync committee period, so storing the full sync committee is acceptable.
# This data could be stored as SZSSZ to avoid on-the-fly compression when a
# libp2p request is handled. However, the space savings are quite small.
# Furthermore, `LightClientUpdate` is consulted on each new block to attempt
# improving it. Continuously decompressing and recompressing seems inefficient.
# Finally, the libp2p context bytes depend on `attested_header.beacon.slot` for
# deriving the fork digest; the `kind` column is not sufficient to derive
# the fork digest, because the same storage format may be used across forks.
# SSZ storage selected due to the small size and reduced logic complexity.
# Mainnet data size (all columns):
# - Altair: ~25 KB per `SyncCommitteePeriod` (~0.7 MB per month)
# - Capella: ~26 KB per `SyncCommitteePeriod` (~0.7 MB per month)
# - Deneb: ~26 KB per `SyncCommitteePeriod` (~0.7 MB per month)
# - Electra: ~26 KB per `SyncCommitteePeriod` (~0.7 MB per month)
# - Gloas: ~26 KB per `SyncCommitteePeriod` (~0.7 MB per month)
#
# `lc_sealed_periods` contains the sync committee periods for which
# full light client data was imported. Data for these periods may no longer
# improve regardless of further block processing. The listed periods are skipped
# when restarting the program.
# Mainnet data size (all columns):
# - All forks: 8 bytes per `SyncCommitteePeriod` (~0.0 MB per month)
#
# `lc_backfill_data` holds all information to prove that backfilled light client
# data is "canonical best", indicating that no other data exists on the network
# that may improve it. SSZ because this data needs to be bundled together with
# `LightClientBootstrap` data to fulfill requests.
# Mainnet data size (all columns):
# - Altair ... Deneb: ~2202 KB per `SyncCommitteePeriod` (~60.2 MB per month)
# - Electra: ~2210 KB per `SyncCommitteePeriod` (~60.4 MB per month)
# - Gloas: ~3250 KB per `SyncCommitteePeriod` (~88.9 MB per month)
#
# Header computations:
# - Altair: 256*(112+40)/1024*28/1024
# - Capella: 256*(112+4+600+128+40)/1024*28/1024
#   600 = 32+20+32+32+256+32+8+8+8+8+4+32+32+32+32+32
# - Deneb: 256*(112+4+616+128+40)/1024*28/1024
#   616 = 32+20+32+32+256+32+8+8+8+8+4+32+32+32+32+32+8+8
# - Electra: 256*(112+4+616+128+40)/1024*28/1024
#   616 = 32+20+32+32+256+32+8+8+8+8+4+32+32+32+32+32+8+8
# - Gloas: 256*(112+32+11*32+40)/1024*28/1024
#
# Committee branch computations:
# - Altair: 256*(5*32+8)/1024*28/1024
# - Electra: 256*(6*32+8)/1024*28/1024
# - Gloas: 256*(11*32+8)/1024*28/1024
#
# Finality branch computations:
# - Altair: 256*(6*32+8)/1024*28/1024
# - Electra: 256*(7*32+8)/1024*28/1024
# - Gloas: 256*(9*32+8)/1024*28/1024
#
# Committee computations:
# - Altair: (24624+8)/1024*28/1024
#   513*48 = 24624
#
# Aggregate computations:
# - Altair: 160 = 512/8+96
#
# Update computations:
# - Altair: (112+24624+5*32+112+6*32+160+8+16)/1024*28/1024
# - Capella: (4+844+24624+5*32+4+844+6*32+160+8+16)/1024*28/1024
# - Deneb: (4+860+24624+5*32+4+860+6*32+160+8+16)/1024*28/1024
# - Electra: (4+860+24624+6*32+4+860+7*32+160+8+16)/1024*28/1024
# - Gloas: (496+24624+11*32+496+9*32+160+8+16)/1024*28/1024
#
# Backfill data computations:
# - Altair: 256*(8+112+32*264+32+6*32+16)/1024*28/1024
#   264 = 8+32+512/8+32+4*32
# - Electra: 256*(8+112+32*264+32+7*32+16)/1024*28/1024
#   264 = 8+32+512/8+32+4*32
# - Gloas: 256*(8+112+32*392+32+9*32+16)/1024*28/1024
#   392 = 8+32+512/8+32+8*32

type
  LightClientHeaderStore = object
    getStmt: SqliteStmt[array[32, byte], seq[byte]]
    getBySlotStmt: SqliteStmt[int64, seq[byte]]
    putStmt: SqliteStmt[(array[32, byte], int64, seq[byte]), void]
    keepFromStmt: SqliteStmt[int64, void]

  BranchFork {.pure.} = enum
    None = 0
    Altair
    Electra
    Gloas

  CurrentSyncCommitteeBranchStore = object
    containsStmt: SqliteStmt[int64, int64]
    getStmt: SqliteStmt[int64, seq[byte]]
    putStmt: SqliteStmt[(int64, seq[byte]), void]
    keepFromStmt: SqliteStmt[int64, void]

  SyncCommitteeStore = object
    containsStmt: SqliteStmt[int64, int64]
    getStmt: SqliteStmt[int64, seq[byte]]
    putStmt: SqliteStmt[(int64, seq[byte]), void]
    keepFromStmt: SqliteStmt[int64, void]

  LegacyBestLightClientUpdateStore = object
    getStmt: SqliteStmt[int64, (int64, seq[byte])]
    putStmt: SqliteStmt[(int64, seq[byte]), void]
    delStmt: SqliteStmt[int64, void]
    keepFromStmt: SqliteStmt[int64, void]

  BestLightClientUpdateStore = object
    getStmt: SqliteStmt[int64, (int64, seq[byte])]
    putStmt: SqliteStmt[(int64, int64, seq[byte]), void]
    delStmt: SqliteStmt[int64, void]
    keepFromStmt: SqliteStmt[int64, void]

  SealedSyncCommitteePeriodStore = object
    containsStmt: SqliteStmt[int64, int64]
    putStmt: SqliteStmt[int64, void]
    keepFromStmt: SqliteStmt[int64, void]

  LightClientBackfillDataStore = object
    containsStmt: SqliteStmt[int64, int64]
    getStmt: SqliteStmt[int64, (int64, seq[byte])]
    putStmt: SqliteStmt[(int64, int64, seq[byte]), void]
    keepFromStmt: SqliteStmt[int64, void]

  LightClientDataDB* = ref object
    backend: SqStoreRef ## SQLite backend

    headers: array[LightClientDataFork, LightClientHeaderStore]
      ## Eth2Digest -> (Slot, LightClientHeader)
      ## Cached block headers to support longer retention than block storage.

    currentBranches: array[BranchFork, CurrentSyncCommitteeBranchStore]
      ## Slot -> CurrentSyncCommitteeBranch
      ## Cached data for creating future `LightClientBootstrap` instances.
      ## Key is the block slot of which the post state was used to get the data.
      ## Data stored for all finalized epoch boundary blocks.

    syncCommittees: SyncCommitteeStore
      ## SyncCommitteePeriod -> altair.SyncCommittee
      ## Cached sync committees to support longer retention than state storage.

    legacyBestUpdates: LegacyBestLightClientUpdateStore
      ## SyncCommitteePeriod -> altair.LightClientUpdate
      ## Used through Bellatrix.

    bestUpdates: BestLightClientUpdateStore
      ## SyncCommitteePeriod -> (LightClientDataFork, LightClientUpdate)
      ## Stores the `LightClientUpdate` with the most `sync_committee_bits` per
      ## `SyncCommitteePeriod`. Sync committee finality gives precedence.

    sealedPeriods: SealedSyncCommitteePeriodStore
      ## {SyncCommitteePeriod}
      ## Tracks the finalized sync committee periods for which complete data
      ## has been imported (from `dag.tail.slot`).

    backfillData: LightClientBackfillDataStore
      ## Epoch -> (LightClientDataFork, LightClientBackfillData)
      ## Data for enabling other peers to sync missing "canonical best" data.

proc initHeadersStore(
    backend: SqStoreRef, name, typeName: string
): KvResult[LightClientHeaderStore] =
  if name == "":
    return ok LightClientHeaderStore()
  if not backend.readOnly:
    ?backend.exec(
      """
      CREATE TABLE IF NOT EXISTS `""" & name & """` (
        `block_root` BLOB PRIMARY KEY,  -- `Eth2Digest`
        `slot` INTEGER,                 -- `Slot`
        `header` BLOB                   -- `""" &
        typeName & """` (SSZ)
      );
    """
    )
    ?backend.exec(
      """
      CREATE UNIQUE INDEX IF NOT EXISTS `""" & name & """_islot`
      ON `""" &
        name & """`(`slot`);
    """
    )
  if not ?backend.hasTable(name):
    return ok LightClientHeaderStore()

  let
    getStmt = backend
      .prepareStmt(
        """
      SELECT `header`
      FROM `""" & name & """`
      WHERE `block_root` = ?;
    """,
        array[32, byte],
        seq[byte],
        managed = false,
      )
      .expect("SQL query OK")
    getBySlotStmt = backend
      .prepareStmt(
        """
      SELECT `header`
      FROM `""" & name & """`
      WHERE `slot` = ?;
    """,
        int64,
        seq[byte],
        managed = false,
      )
      .expect("SQL query OK")
    putStmt = backend
      .prepareStmt(
        """
      REPLACE INTO `""" & name & """` (
        `block_root`, `slot`, `header`
      ) VALUES (?, ?, ?);
    """,
        (array[32, byte], int64, seq[byte]),
        void,
        managed = false,
      )
      .expect("SQL query OK")
    keepFromStmt = backend
      .prepareStmt(
        """
      DELETE FROM `""" & name & """`
      WHERE `slot` < ?;
    """,
        int64,
        void,
        managed = false,
      )
      .expect("SQL query OK")

  ok LightClientHeaderStore(
    getStmt: getStmt,
    getBySlotStmt: getBySlotStmt,
    putStmt: putStmt,
    keepFromStmt: keepFromStmt,
  )

func close(store: var LightClientHeaderStore) =
  store.getStmt.disposeSafe()
  store.getBySlotStmt.disposeSafe()
  store.putStmt.disposeSafe()
  store.keepFromStmt.disposeSafe()

proc getHeader*[T: ForkyLightClientHeader](
    db: LightClientDataDB, blockRoot: Eth2Digest
): Opt[T] =
  if distinctBase(db.headers[T.kind].getStmt) == nil:
    return Opt.none(T)
  var header: seq[byte]
  for res in db.headers[T.kind].getStmt.exec(blockRoot.data, header):
    res.expect("SQL query OK")
    try:
      return ok decodeSSZ(header, T)
    except SerializationError as exc:
      error "LC data store corrupted",
        store = "headers", kind = T.kind, blockRoot, exc = exc.msg
      return Opt.none(T)

proc getHeader*[T: ForkyLightClientHeader](db: LightClientDataDB, slot: Slot): Opt[T] =
  doAssert slot.isSupportedBySQLite
  if distinctBase(db.headers[T.kind].getBySlotStmt) == nil:
    return Opt.none(T)
  var header: seq[byte]
  for res in db.headers[T.kind].getBySlotStmt.exec(slot.int64, header):
    res.expect("SQL query OK")
    try:
      return ok decodeSSZ(header, T)
    except SerializationError as exc:
      error "LC data store corrupted",
        store = "headers", kind = T.kind, slot, exc = exc.msg
      return Opt.none(T)

func putHeader*[T: ForkyLightClientHeader](db: LightClientDataDB, header: T) =
  doAssert not db.backend.readOnly and distinctBase(db.headers[T.kind].putStmt) != nil
  let
    blockRoot = hash_tree_root(header.beacon)
    slot = header.beacon.slot
    res =
      db.headers[T.kind].putStmt.exec((blockRoot.data, slot.int64, SSZ.encode(header)))
  res.expect("SQL query OK")

proc initCurrentBranchesStore(
    backend: SqStoreRef, name, typeName: string
): KvResult[CurrentSyncCommitteeBranchStore] =
  if name == "":
    return ok CurrentSyncCommitteeBranchStore()
  if not backend.readOnly:
    ?backend.exec(
      """
      CREATE TABLE IF NOT EXISTS `""" & name & """` (
        `slot` INTEGER PRIMARY KEY,  -- `Slot` (up through 2^63-1)
        `branch` BLOB                -- `""" &
        typeName & """` (SSZ)
      );
    """
    )
  if not ?backend.hasTable(name):
    return ok CurrentSyncCommitteeBranchStore()

  let
    containsStmt = backend
      .prepareStmt(
        """
      SELECT 1 AS `exists`
      FROM `""" & name & """`
      WHERE `slot` = ?;
    """,
        int64,
        int64,
        managed = false,
      )
      .expect("SQL query OK")
    getStmt = backend
      .prepareStmt(
        """
      SELECT `branch`
      FROM `""" & name & """`
      WHERE `slot` = ?;
    """,
        int64,
        seq[byte],
        managed = false,
      )
      .expect("SQL query OK")
    putStmt = backend
      .prepareStmt(
        """
      REPLACE INTO `""" & name & """` (
        `slot`, `branch`
      ) VALUES (?, ?);
    """,
        (int64, seq[byte]),
        void,
        managed = false,
      )
      .expect("SQL query OK")
    keepFromStmt = backend
      .prepareStmt(
        """
      DELETE FROM `""" & name & """`
      WHERE `slot` < ?;
    """,
        int64,
        void,
        managed = false,
      )
      .expect("SQL query OK")

  ok CurrentSyncCommitteeBranchStore(
    containsStmt: containsStmt,
    getStmt: getStmt,
    putStmt: putStmt,
    keepFromStmt: keepFromStmt,
  )

func close(store: var CurrentSyncCommitteeBranchStore) =
  store.containsStmt.disposeSafe()
  store.getStmt.disposeSafe()
  store.putStmt.disposeSafe()
  store.keepFromStmt.disposeSafe()

template kind(x: typedesc[altair.CurrentSyncCommitteeBranch]): BranchFork =
  BranchFork.Altair

template kind(x: typedesc[electra.CurrentSyncCommitteeBranch]): BranchFork =
  BranchFork.Electra

template kind(x: typedesc[gloas.CurrentSyncCommitteeBranch]): BranchFork =
  BranchFork.Gloas

func hasCurrentSyncCommitteeBranch*[T: ForkyCurrentSyncCommitteeBranch](
    db: LightClientDataDB, slot: Slot
): bool =
  if not slot.isSupportedBySQLite or
      distinctBase(db.currentBranches[T.kind].containsStmt) == nil:
    return false
  var exists: int64
  for res in db.currentBranches[T.kind].containsStmt.exec(slot.int64, exists):
    res.expect("SQL query OK")
    doAssert exists == 1
    return true
  false

proc getCurrentSyncCommitteeBranch*[T: ForkyCurrentSyncCommitteeBranch](
    db: LightClientDataDB, slot: Slot
): Opt[T] =
  if not slot.isSupportedBySQLite or
      distinctBase(db.currentBranches[T.kind].getStmt) == nil:
    return Opt.none(T)
  var branch: seq[byte]
  for res in db.currentBranches[T.kind].getStmt.exec(slot.int64, branch):
    res.expect("SQL query OK")
    try:
      return ok decodeSSZ(branch, T)
    except SerializationError as exc:
      error "LC data store corrupted",
        store = "currentBranches", kind = T.kind, slot, exc = exc.msg
      return Opt.none(T)

func putCurrentSyncCommitteeBranch*[T: ForkyCurrentSyncCommitteeBranch](
    db: LightClientDataDB, slot: Slot, branch: T
) =
  doAssert not db.backend.readOnly # All `stmt` are non-nil
  if not slot.isSupportedBySQLite:
    return
  let res = db.currentBranches[T.kind].putStmt.exec((slot.int64, SSZ.encode(branch)))
  res.expect("SQL query OK")

proc initSyncCommitteesStore(
    backend: SqStoreRef, name: string
): KvResult[SyncCommitteeStore] =
  if not backend.readOnly:
    ?backend.exec(
      """
      CREATE TABLE IF NOT EXISTS `""" & name & """` (
        `period` INTEGER PRIMARY KEY,  -- `SyncCommitteePeriod`
        `sync_committee` BLOB          -- `altair.SyncCommittee` (SSZ)
      );
    """
    )
  if not ?backend.hasTable(name):
    return ok SyncCommitteeStore()

  let
    containsStmt = backend
      .prepareStmt(
        """
      SELECT 1 AS `exists`
      FROM `""" & name & """`
      WHERE `period` = ?;
    """,
        int64,
        int64,
        managed = false,
      )
      .expect("SQL query OK")
    getStmt = backend
      .prepareStmt(
        """
      SELECT `sync_committee`
      FROM `""" & name & """`
      WHERE `period` = ?;
    """,
        int64,
        seq[byte],
        managed = false,
      )
      .expect("SQL query OK")
    putStmt = backend
      .prepareStmt(
        """
      REPLACE INTO `""" & name & """` (
        `period`, `sync_committee`
      ) VALUES (?, ?);
    """,
        (int64, seq[byte]),
        void,
        managed = false,
      )
      .expect("SQL query OK")
    keepFromStmt = backend
      .prepareStmt(
        """
      DELETE FROM `""" & name & """`
      WHERE `period` < ?;
    """,
        int64,
        void,
        managed = false,
      )
      .expect("SQL query OK")

  ok SyncCommitteeStore(
    containsStmt: containsStmt,
    getStmt: getStmt,
    putStmt: putStmt,
    keepFromStmt: keepFromStmt,
  )

func close(store: var SyncCommitteeStore) =
  store.containsStmt.disposeSafe()
  store.getStmt.disposeSafe()
  store.putStmt.disposeSafe()
  store.keepFromStmt.disposeSafe()

func hasSyncCommittee*(db: LightClientDataDB, period: SyncCommitteePeriod): bool =
  doAssert period.isSupportedBySQLite
  if distinctBase(db.syncCommittees.containsStmt) == nil:
    return false
  var exists: int64
  for res in db.syncCommittees.containsStmt.exec(period.int64, exists):
    res.expect("SQL query OK")
    doAssert exists == 1
    return true
  false

proc getSyncCommittee*(
    db: LightClientDataDB, period: SyncCommitteePeriod
): Opt[altair.SyncCommittee] =
  doAssert period.isSupportedBySQLite
  if distinctBase(db.syncCommittees.getStmt) == nil:
    return Opt.none(altair.SyncCommittee)
  var branch: seq[byte]
  for res in db.syncCommittees.getStmt.exec(period.int64, branch):
    res.expect("SQL query OK")
    try:
      return ok decodeSSZ(branch, altair.SyncCommittee)
    except SerializationError as exc:
      error "LC data store corrupted", store = "syncCommittees", period, exc = exc.msg
      return Opt.none(altair.SyncCommittee)

func putSyncCommittee*(
    db: LightClientDataDB,
    period: SyncCommitteePeriod,
    syncCommittee: altair.SyncCommittee,
) =
  doAssert not db.backend.readOnly # All `stmt` are non-nil
  doAssert period.isSupportedBySQLite
  let res = db.syncCommittees.putStmt.exec((period.int64, SSZ.encode(syncCommittee)))
  res.expect("SQL query OK")

proc initLegacyBestUpdatesStore(
    backend: SqStoreRef, name: string
): KvResult[LegacyBestLightClientUpdateStore] =
  if not backend.readOnly:
    ?backend.exec(
      """
      CREATE TABLE IF NOT EXISTS `""" & name & """` (
        `period` INTEGER PRIMARY KEY,  -- `SyncCommitteePeriod`
        `update` BLOB                  -- `altair.LightClientUpdate` (SSZ)
      );
    """
    )
  if not ?backend.hasTable(name):
    return ok LegacyBestLightClientUpdateStore()

  const legacyKind = Base10.toString(ord(LightClientDataFork.Altair).uint)
  let
    getStmt = backend
      .prepareStmt(
        """
      SELECT """ & legacyKind & """ AS `kind`, `update`
      FROM `""" &
          name & """`
      WHERE `period` = ?;
    """,
        int64,
        (int64, seq[byte]),
        managed = false,
      )
      .expect("SQL query OK")
    putStmt = backend
      .prepareStmt(
        """
      REPLACE INTO `""" & name & """` (
        `period`, `update`
      ) VALUES (?, ?);
    """,
        (int64, seq[byte]),
        void,
        managed = false,
      )
      .expect("SQL query OK")
    delStmt = backend
      .prepareStmt(
        """
      DELETE FROM `""" & name & """`
      WHERE `period` = ?;
    """,
        int64,
        void,
        managed = false,
      )
      .expect("SQL query OK")
    keepFromStmt = backend
      .prepareStmt(
        """
      DELETE FROM `""" & name & """`
      WHERE `period` < ?;
    """,
        int64,
        void,
        managed = false,
      )
      .expect("SQL query OK")

  ok LegacyBestLightClientUpdateStore(
    getStmt: getStmt, putStmt: putStmt, delStmt: delStmt, keepFromStmt: keepFromStmt
  )

func close(store: var LegacyBestLightClientUpdateStore) =
  store.getStmt.disposeSafe()
  store.putStmt.disposeSafe()
  store.delStmt.disposeSafe()
  store.keepFromStmt.disposeSafe()

proc initBestUpdatesStore(
    backend: SqStoreRef, name, legacyAltairName: string
): KvResult[BestLightClientUpdateStore] =
  if not backend.readOnly:
    ?backend.exec(
      """
      CREATE TABLE IF NOT EXISTS `""" & name & """` (
        `period` INTEGER PRIMARY KEY,  -- `SyncCommitteePeriod`
        `kind` INTEGER,                -- `LightClientDataFork`
        `update` BLOB                  -- `LightClientUpdate` (SSZ)
      );
    """
    )
    if ?backend.hasTable(legacyAltairName):
      # SyncCommitteePeriod -> altair.LightClientUpdate
      const legacyKind = Base10.toString(ord(LightClientDataFork.Altair).uint)
      ?backend.exec(
        """
        INSERT OR IGNORE INTO `""" & name & """` (
          `period`, `kind`, `update`
        )
        SELECT `period`, """ &
          legacyKind & """ AS `kind`, `update`
        FROM `""" & legacyAltairName &
          """`;
      """
      )
  if not ?backend.hasTable(name):
    return ok BestLightClientUpdateStore()

  let
    getStmt = backend
      .prepareStmt(
        """
      SELECT `kind`, `update`
      FROM `""" & name & """`
      WHERE `period` = ?;
    """,
        int64,
        (int64, seq[byte]),
        managed = false,
      )
      .expect("SQL query OK")
    putStmt = backend
      .prepareStmt(
        """
      REPLACE INTO `""" & name & """` (
        `period`, `kind`, `update`
      ) VALUES (?, ?, ?);
    """,
        (int64, int64, seq[byte]),
        void,
        managed = false,
      )
      .expect("SQL query OK")
    delStmt = backend
      .prepareStmt(
        """
      DELETE FROM `""" & name & """`
      WHERE `period` = ?;
    """,
        int64,
        void,
        managed = false,
      )
      .expect("SQL query OK")
    keepFromStmt = backend
      .prepareStmt(
        """
      DELETE FROM `""" & name & """`
      WHERE `period` < ?;
    """,
        int64,
        void,
        managed = false,
      )
      .expect("SQL query OK")

  ok BestLightClientUpdateStore(
    getStmt: getStmt, putStmt: putStmt, delStmt: delStmt, keepFromStmt: keepFromStmt
  )

func close(store: var BestLightClientUpdateStore) =
  store.getStmt.disposeSafe()
  store.putStmt.disposeSafe()
  store.delStmt.disposeSafe()
  store.keepFromStmt.disposeSafe()

proc getBestUpdate*(
    db: LightClientDataDB, period: SyncCommitteePeriod
): ForkedLightClientUpdate =
  doAssert period.isSupportedBySQLite

  var update: (int64, seq[byte])
  proc processUpdate(): ForkedLightClientUpdate =
    try:
      withAll(LightClientDataFork):
        when lcDataFork > LightClientDataFork.None:
          if update[0] == ord(lcDataFork).int64:
            return ForkedLightClientUpdate.init(
              decodeSSZ(update[1], lcDataFork.LightClientUpdate)
            )
      warn "Unsupported LC data store kind",
        store = "bestUpdates", period, kind = update[0]
      return default(ForkedLightClientUpdate)
    except SerializationError as exc:
      error "LC data store corrupted",
        store = "bestUpdates", period, kind = update[0], exc = exc.msg
      return default(ForkedLightClientUpdate)

  if distinctBase(db.bestUpdates.getStmt) != nil:
    for res in db.bestUpdates.getStmt.exec(period.int64, update):
      res.expect("SQL query OK")
      return processUpdate()
  if distinctBase(db.legacyBestUpdates.getStmt) != nil:
    for res in db.legacyBestUpdates.getStmt.exec(period.int64, update):
      res.expect("SQL query OK")
      return processUpdate()
  default(ForkedLightClientUpdate)

func putBestUpdate*(
    db: LightClientDataDB, period: SyncCommitteePeriod, update: ForkedLightClientUpdate
) =
  doAssert not db.backend.readOnly # All `stmt` are non-nil
  doAssert period.isSupportedBySQLite
  withForkyUpdate(update):
    when lcDataFork > LightClientDataFork.None:
      let numParticipants = forkyUpdate.sync_aggregate.num_active_participants
      if numParticipants < MIN_SYNC_COMMITTEE_PARTICIPANTS:
        block:
          let res = db.bestUpdates.delStmt.exec(period.int64)
          res.expect("SQL query OK")
        block:
          let res = db.legacyBestUpdates.delStmt.exec(period.int64)
          res.expect("SQL query OK")
      else:
        block:
          let res = db.bestUpdates.putStmt.exec(
            (period.int64, lcDataFork.int64, SSZ.encode(forkyUpdate))
          )
          res.expect("SQL query OK")
        when lcDataFork == LightClientDataFork.Altair:
          let res =
            db.legacyBestUpdates.putStmt.exec((period.int64, SSZ.encode(forkyUpdate)))
          res.expect("SQL query OK")
        else:
          # Keep legacy table at best Altair update.
          discard
    else:
      block:
        let res = db.bestUpdates.delStmt.exec(period.int64)
        res.expect("SQL query OK")
      block:
        let res = db.legacyBestUpdates.delStmt.exec(period.int64)
        res.expect("SQL query OK")

proc initSealedPeriodsStore(
    backend: SqStoreRef, name: string
): KvResult[SealedSyncCommitteePeriodStore] =
  if not backend.readOnly:
    ?backend.exec(
      """
      CREATE TABLE IF NOT EXISTS `""" & name & """` (
        `period` INTEGER PRIMARY KEY  -- `SyncCommitteePeriod`
      );
    """
    )
  if not ?backend.hasTable(name):
    return ok SealedSyncCommitteePeriodStore()

  let
    containsStmt = backend
      .prepareStmt(
        """
      SELECT 1 AS `exists`
      FROM `""" & name & """`
      WHERE `period` = ?;
    """,
        int64,
        int64,
        managed = false,
      )
      .expect("SQL query OK")
    putStmt = backend
      .prepareStmt(
        """
      REPLACE INTO `""" & name & """` (
        `period`
      ) VALUES (?);
    """,
        int64,
        void,
        managed = false,
      )
      .expect("SQL query OK")
    keepFromStmt = backend
      .prepareStmt(
        """
      DELETE FROM `""" & name & """`
      WHERE `period` < ?;
    """,
        int64,
        void,
        managed = false,
      )
      .expect("SQL query OK")

  ok SealedSyncCommitteePeriodStore(
    containsStmt: containsStmt, putStmt: putStmt, keepFromStmt: keepFromStmt
  )

func close(store: var SealedSyncCommitteePeriodStore) =
  store.containsStmt.disposeSafe()
  store.putStmt.disposeSafe()
  store.keepFromStmt.disposeSafe()

func isPeriodSealed*(db: LightClientDataDB, period: SyncCommitteePeriod): bool =
  doAssert period.isSupportedBySQLite
  if distinctBase(db.sealedPeriods.containsStmt) == nil:
    return false
  var exists: int64
  for res in db.sealedPeriods.containsStmt.exec(period.int64, exists):
    res.expect("SQL query OK")
    doAssert exists == 1
    return true
  false

func sealPeriod*(db: LightClientDataDB, period: SyncCommitteePeriod) =
  doAssert not db.backend.readOnly # All `stmt` are non-nil
  doAssert period.isSupportedBySQLite
  let res = db.sealedPeriods.putStmt.exec(period.int64)
  res.expect("SQL query OK")

proc initBackfillDataStore(
    backend: SqStoreRef, name: string
): KvResult[LightClientBackfillDataStore] =
  if name == "":
    return ok LightClientBackfillDataStore()
  if not backend.readOnly:
    ?backend.exec(
      """
      CREATE TABLE IF NOT EXISTS `""" & name & """` (
        `epoch` INTEGER PRIMARY KEY,  -- `Epoch` (up through 2^63-1)
        `kind` INTEGER,               -- `LightClientDataFork`
        `backfill_data` BLOB          -- `LightClientBackfillData` (SSZ)
      );
    """
    )
  if not ?backend.hasTable(name):
    return ok LightClientBackfillDataStore()

  let
    containsStmt = backend
      .prepareStmt(
        """
      SELECT 1 AS `exists`
      FROM `""" & name & """`
      WHERE `epoch` = ?;
    """,
        int64,
        int64,
        managed = false,
      )
      .expect("SQL query OK")
    getStmt = backend
      .prepareStmt(
        """
      SELECT `kind`, `backfill_data`
      FROM `""" & name & """`
      WHERE `epoch` = ?;
    """,
        int64,
        (int64, seq[byte]),
        managed = false,
      )
      .expect("SQL query OK")
    putStmt = backend
      .prepareStmt(
        """
      REPLACE INTO `""" & name & """` (
        `epoch`, `kind`, `backfill_data`
      ) VALUES (?, ?, ?);
    """,
        (int64, int64, seq[byte]),
        void,
        managed = false,
      )
      .expect("SQL query OK")
    keepFromStmt = backend
      .prepareStmt(
        """
      DELETE FROM `""" & name & """`
      WHERE `epoch` < ?;
    """,
        int64,
        void,
        managed = false,
      )
      .expect("SQL query OK")

  ok LightClientBackfillDataStore(
    containsStmt: containsStmt,
    getStmt: getStmt,
    putStmt: putStmt,
    keepFromStmt: keepFromStmt,
  )

func close(store: var LightClientBackfillDataStore) =
  store.containsStmt.disposeSafe()
  store.getStmt.disposeSafe()
  store.putStmt.disposeSafe()
  store.keepFromStmt.disposeSafe()

func hasBackfillData*(db: LightClientDataDB, epoch: Epoch): bool =
  if not epoch.isSupportedBySQLite or distinctBase(db.backfillData.containsStmt) == nil:
    return false
  var exists: int64
  for res in db.backfillData.containsStmt.exec(epoch.int64, exists):
    res.expect("SQL query OK")
    doAssert exists == 1
    return true
  false

proc getBackfillData*(
    db: LightClientDataDB, epoch: Epoch
): ForkedLightClientBackfillData =
  if not epoch.isSupportedBySQLite or distinctBase(db.backfillData.getStmt) == nil:
    return default(ForkedLightClientBackfillData)
  var data: (int64, seq[byte])
  for res in db.backfillData.getStmt.exec(epoch.int64, data):
    res.expect("SQL query OK")
    try:
      withAll(LightClientDataFork):
        when lcDataFork > LightClientDataFork.None:
          if data[0] == ord(lcDataFork).int64:
            return ForkedLightClientBackfillData.init(
              decodeSSZ(data[1], lcDataFork.LightClientBackfillData)
            )
      warn "Unsupported LC data store kind",
        store = "backfillData", epoch, kind = data[0]
      return default(ForkedLightClientBackfillData)
    except SerializationError as exc:
      error "LC data store corrupted",
        store = "backfillData", epoch, kind = data[0], exc = exc.msg
      return default(ForkedLightClientBackfillData)
  default(ForkedLightClientBackfillData)

func putBackfillData*[T: ForkyLightClientBackfillData](db: LightClientDataDB, data: T) =
  doAssert not db.backend.readOnly and distinctBase(db.backfillData.putStmt) != nil
  doAssert data.epoch.isSupportedBySQLite
  let res =
    db.backfillData.putStmt.exec((data.epoch.int64, T.kind.int64, SSZ.encode(data)))
  res.expect("SQL query OK")

func keepPeriodsFrom*(db: LightClientDataDB, minPeriod: SyncCommitteePeriod) =
  doAssert not db.backend.readOnly # All `stmt` are non-nil
  doAssert minPeriod.isSupportedBySQLite
  block:
    let res = db.sealedPeriods.keepFromStmt.exec(minPeriod.int64)
    res.expect("SQL query OK")
  block:
    let res = db.bestUpdates.keepFromStmt.exec(minPeriod.int64)
    res.expect("SQL query OK")
  block:
    let res = db.legacyBestUpdates.keepFromStmt.exec(minPeriod.int64)
    res.expect("SQL query OK")
  block:
    let res = db.syncCommittees.keepFromStmt.exec(
      (max(minPeriod, 1.SyncCommitteePeriod) - 1).int64
    )
    res.expect("SQL query OK")
  let minEpoch = min(minPeriod.start_epoch, int64.high.Epoch)
  if distinctBase(db.backfillData.keepFromStmt) != nil:
    let res = db.backfillData.keepFromStmt.exec(minEpoch.int64)
    res.expect("SQL query OK")
  let minSlot = min((max(minEpoch, 1.Epoch) - 1).start_slot, int64.high.Slot)
  for branchFork, store in db.currentBranches:
    if branchFork > BranchFork.None and distinctBase(store.keepFromStmt) != nil:
      let res = store.keepFromStmt.exec(minSlot.int64)
      res.expect("SQL query OK")
  for lcDataFork, store in db.headers:
    if lcDataFork > LightClientDataFork.None and distinctBase(store.keepFromStmt) != nil:
      let res = store.keepFromStmt.exec(minSlot.int64)
      res.expect("SQL query OK")

type LightClientDataDBNames* = object
  altairHeaders*: string
  capellaHeaders*: string
  denebHeaders*: string
  electraHeaders*: string
  gloasHeaders*: string
  altairCurrentBranches*: string
  electraCurrentBranches*: string
  gloasCurrentBranches*: string
  altairSyncCommittees*: string
  legacyAltairBestUpdates*: string
  bestUpdates*: string
  sealedPeriods*: string
  backfillData*: string

proc initLightClientDataDB*(
    backend: SqStoreRef, names: LightClientDataDBNames
): KvResult[LightClientDataDB] =
  static:
    doAssert LightClientDataFork.high == LightClientDataFork.Gloas
  let
    headers = [
      # LightClientDataFork.None
      LightClientHeaderStore(),
      # LightClientDataFork.Altair
      ?backend.initHeadersStore(names.altairHeaders, "altair.LightClientHeader"),
      # LightClientDataFork.Capella
      ?backend.initHeadersStore(names.capellaHeaders, "capella.LightClientHeader"),
      # LightClientDataFork.Deneb
      ?backend.initHeadersStore(names.denebHeaders, "deneb.LightClientHeader"),
      # LightClientDataFork.Electra
      ?backend.initHeadersStore(names.electraHeaders, "electra.LightClientHeader"),
      # LightClientDataFork.Gloas
      ?backend.initHeadersStore(names.gloasHeaders, "gloas.LightClientHeader"),
    ]
    currentBranches = [
      # BranchFork.None
      CurrentSyncCommitteeBranchStore(),
      # BranchFork.Altair
      ?backend.initCurrentBranchesStore(
        names.altairCurrentBranches, "altair.CurrentSyncCommitteeBranch"
      ),
      # BranchFork.Electra
      ?backend.initCurrentBranchesStore(
        names.electraCurrentBranches, "electra.CurrentSyncCommitteeBranch"
      ),
      # BranchFork.Gloas
      ?backend.initCurrentBranchesStore(
        names.gloasCurrentBranches, "gloas.CurrentSyncCommitteeBranch"
      ),
    ]
    syncCommittees = ?backend.initSyncCommitteesStore(names.altairSyncCommittees)
    legacyBestUpdates =
      ?backend.initLegacyBestUpdatesStore(names.legacyAltairBestUpdates)
    bestUpdates =
      ?backend.initBestUpdatesStore(names.bestUpdates, names.legacyAltairBestUpdates)
    sealedPeriods = ?backend.initSealedPeriodsStore(names.sealedPeriods)
    backfillData = ?backend.initBackfillDataStore(names.backfillData)

  ok LightClientDataDB(
    headers: headers,
    backend: backend,
    currentBranches: currentBranches,
    syncCommittees: syncCommittees,
    legacyBestUpdates: legacyBestUpdates,
    bestUpdates: bestUpdates,
    sealedPeriods: sealedPeriods,
    backfillData: backfillData,
  )

proc close*(db: LightClientDataDB) =
  if db.backend != nil:
    for lcDataFork in LightClientDataFork:
      if lcDataFork > LightClientDataFork.None:
        db.headers[lcDataFork].close()
    for branchFork in BranchFork:
      if branchFork > BranchFork.None:
        db.currentBranches[branchFork].close()
    db.syncCommittees.close()
    db.legacyBestUpdates.close()
    db.bestUpdates.close()
    db.sealedPeriods.close()
    db.backfillData.close()
    db[].reset()
