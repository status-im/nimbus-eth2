# beacon_chain
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

## Persistent leaf counters of the XMSS keys of local PQ validators.
##
## An XMSS key must never sign two different messages at the same leaf: the
## second signature exposes the leaf and lets others forge signatures at it.
## Each message is signed at a new leaf, the next one of the key's counter
## (`get_next_xmss_leaf_index`), and the counter is written past it before the
## signature is made, so that no leaf is used twice across restarts.
##
## https://github.com/ethereum/consensus-specs/blob/eda0e51e7ff0411b57e2947a285225c4f5ad059a/specs/_features/pq/validator.md#protection-best-practices

import
  results,
  eth/db/kvstore_sqlite3,
  stew/endians2,
  ../spec/datatypes/pq

export results

const XmssLeafRecordName* = "pq_xmss_leaf_counters"
  ## Not the `pq_xmss_leaves` of earlier versions, which recorded the leaves
  ## of the fixed leaf layout that the PQ fork no longer has

type
  XmssLeafRecord* = ref object
    backend: SqStoreRef
    counters: SqKeyspaceRef

proc init*(
    T: type XmssLeafRecord, basePath: string,
    name = XmssLeafRecordName): Result[T, string] =
  let
    backend = SqStoreRef.init(basePath, name).valueOr:
      return err("cannot open XMSS leaf record: " & error)
    counters = backend.openKvStore("leaf_counters", withoutRowid = true).valueOr:
      backend.close()
      return err("cannot open XMSS leaf record table: " & error)
  ok T(backend: backend, counters: counters)

proc close*(record: XmssLeafRecord) =
  if record.isNil:
    return
  record.counters.close()
  record.backend.close()

proc counter*(
    record: XmssLeafRecord, pubkey: XMSSPubkey): Result[Opt[XMSSLeafCounter], string] =
  ## The counter of ``pubkey``, none if it has not signed yet.
  var res = Opt.none(XMSSLeafCounter)
  discard record.counters.get(pubkey.blob, proc(data: openArray[byte]) =
    if data.len == sizeof(uint64):
      res = Opt.some XMSSLeafCounter(
        next_leaf_index: uint64.fromBytesBE(data))
  ).valueOr:
    return err("cannot read XMSS leaf record: " & error)
  ok res

func nextLeaf*(
    counter: var XMSSLeafCounter, leaves: XMSSLeafRange): Result[uint64, string] =
  ## `get_next_xmss_leaf_index` for a key built over ``leaves``: it signs at
  ## none before the first of them, and at none after the last.
  if counter.next_leaf_index < leaves.first.uint64:
    counter.next_leaf_index = leaves.first.uint64
  if counter.next_leaf_index > leaves.last.uint64:
    return err("all leaves of the XMSS key are used, it signs no more; " &
      "the key is to be rotated")
  let leaf_index = get_next_xmss_leaf_index(counter).valueOr:
    return err("all leaves of the XMSS key are used")
  ok leaf_index

proc reserve*(
    record: XmssLeafRecord, pubkey: XMSSPubkey, leaves: XMSSLeafRange,
    counter: var XMSSLeafCounter): Result[uint64, string] =
  ## The next leaf of ``pubkey``, whose counter in memory is ``counter``. The
  ## counter is written past the leaf before the leaf is returned; the
  ## counter on disk wins when it is further, as after a restart.
  let stored = ? record.counter(pubkey)
  if stored.isSome and
      stored.get.next_leaf_index > counter.next_leaf_index:
    counter = stored.get
  let leaf_index = ? counter.nextLeaf(leaves)
  record.counters.put(
      pubkey.blob, counter.next_leaf_index.toBytesBE()).isOkOr:
    # Not signed: the leaf is not known to be recorded as used
    counter.next_leaf_index = leaf_index
    return err("cannot write XMSS leaf record: " & error)
  ok leaf_index
