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
## A key without a counter may have signed elsewhere: it was moved here from
## another node or client, or the record was lost. It starts past the leaves
## that it can be expected to have used, see `unrecordedCounter`. A record that
## was restored from an old backup cannot be told from a current one.
##
## https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/izar/validator.md#protection-best-practices

import
  results,
  eth/db/kvstore_sqlite3,
  stew/endians2,
  ../spec/datatypes/izar

export results

const XmssLeafRecordName* = "pq_xmss_leaf_counters"
  ## Not the `pq_xmss_leaves` of earlier versions, which recorded the leaves
  ## of the fixed leaf layout that Izar no longer has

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
  ## The counter of ``pubkey``, none if it has not signed with this record.
  var res = Opt.none(XMSSLeafCounter)
  let found = record.counters.get(pubkey.blob, proc(data: openArray[byte]) =
    if data.len == sizeof(uint64):
      res = Opt.some XMSSLeafCounter(
        next_leaf_index: uint64.fromBytesBE(data))
  ).valueOr:
    return err("cannot read XMSS leaf record: " & error)
  if found and res.isNone:
    # The key has signed, at leaves that are not known
    return err("damaged counter in XMSS leaf record")
  ok res

func unrecordedCounter*(
    leaves: XMSSLeafRange, currentSlot: Slot): XMSSLeafCounter =
  ## The counter to start a key over ``leaves`` with that has none recorded: a
  ## leaf further for each slot since genesis. A validator attests once per
  ## epoch and has few other duties, so that it uses far fewer leaves than that,
  ## except on networks of a few validators.
  ##
  ## The first leaf is always skipped, also at genesis: the proof of possession
  ## of a registered key (EIP-8483) is signed at it, outside of this node.
  ##
  ## Otherwise at most half of the leaves are skipped, so that a key over a
  ## small range can still sign.
  let count = leaves.last.uint64 - leaves.first.uint64 + 1
  XMSSLeafCounter(next_leaf_index:
    leaves.first.uint64 + max(min(distinctBase(currentSlot), count div 2), 1))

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
