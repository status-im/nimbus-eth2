# beacon_chain
# Copyright (c) 2018-2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [].}

import
  # Standard library
  std/[tables, typetraits],
  # Status libraries
  chronicles,
  results,
  # Internal
  ../spec/datatypes/base,
  ../spec/helpers,
  # Fork choice
  ./fork_choice_types

logScope:
  topics = "fork_choice"

export results

# https://github.com/ethereum/consensus-specs/blob/v1.3.0/specs/phase0/fork-choice.md
# This is a port of https://github.com/sigp/lighthouse/pull/804
# which is a port of "Proto-Array": https://github.com/protolambda/lmd-ghost
# See also:
# - Protolambda port of Lighthouse: https://github.com/protolambda/eth2-py-hacks/blob/ae286567/proto_array.py
# - Prysmatic writeup: https://hackmd.io/bABJiht3Q9SyV3Ga4FT9lQ#High-level-concept
# - Gasper Whitepaper: https://arxiv.org/abs/2003.03052

# Helpers
# ----------------------------------------------------------------------

func tiebreak(a, b: Eth2Digest): bool =
  ## Fork-Choice tie-break between 2 digests
  ## Currently implemented as `>=` (greater or equal)
  ## on the binary representation
  for i in 0 ..< a.data.len:
    if a.data[i] < b.data[i]:
      return false
    elif a.data[i] > b.data[i]:
      return true
    # else we have equality so far
  true

template unsafeGet*[K, V](table: Table[K, V], key: K): V =
  ## Get a value from a Nim Table, turning KeyError into
  ## an AssertionError defect
  try:
    table[key]
  except KeyError as exc:
    raiseAssert(exc.msg)

func `[]`(nodes: ProtoNodes, idx: Index): Opt[ProtoNode] =
  ## Retrieve a ProtoNode at "Index"
  if idx < nodes.offset:
    return Opt.none(ProtoNode)
  let i = idx - nodes.offset
  if i >= nodes.buf.len:
    return Opt.none(ProtoNode)
  Opt.some(nodes.buf[i])

func contains(nodes: ProtoNodes, idx: Index): bool =
  if idx < nodes.offset:
    return false
  let i = idx - nodes.offset
  if i >= nodes.buf.len:
    return false
  true

func len*(nodes: ProtoNodes): int =
  nodes.buf.len

func add(nodes: var ProtoNodes, node: ProtoNode) =
  nodes.buf.add node

func find(self: ProtoArray, root: Eth2Digest): Index =
  self.indices.getOrDefault(root, -1)

func findFull(self: ProtoArray, root: Eth2Digest): Index =
  self.fullBlockIndices.getOrDefault(root, -1)

func contains*(self: ProtoArray, root: Eth2Digest): bool =
  self.find(root) in self.nodes

func slot*(self: ProtoArray, root: Eth2Digest): Opt[Slot] =
  ok (? self.nodes[self.find(root)]).bid.slot

func voting_source*(self: ProtoArray, root: Eth2Digest): Opt[Checkpoint] =
  ok (? self.nodes[self.find(root)]).checkpoints.justified

func unrealized_justified*(
    self: ProtoArray, root: Eth2Digest): Opt[Checkpoint] =
  let
    idx = self.find(root)
    checkpoints = (? self.nodes[idx]).checkpoints
  ok self.unrealized.getOrDefault(idx, checkpoints).justified

type NodeCheckpoints* = object
  voting_source*: Checkpoint
  unrealized_justified*: Checkpoint

func checkpoints*(self: ProtoArray, root: Eth2Digest): Opt[NodeCheckpoints] =
  let
    idx = self.find(root)
    checkpoints = (? self.nodes[idx]).checkpoints
  result.ok NodeCheckpoints(
    voting_source: checkpoints.justified,
    unrealized_justified:
      self.unrealized.getOrDefault(idx, checkpoints).justified)

func node*(self: ProtoArray, idx: Index): Opt[ProtoNode] =
  self.nodes[idx]

func node*(self: ProtoArray, root: Eth2Digest): Opt[ProtoNode] =
  self.nodes[self.find(root)]

func isFullNode*(self: ProtoArray, root: Eth2Digest, idx: Index): bool =
  self.findFull(root) == idx

func buildsOnFull*(self: ProtoArray, root: Eth2Digest): bool =
  ## Whether the block builds on the payload of its parent block
  let
    node = self.nodes[self.find(root)].valueOr:
      return false
    parentIdx = node.parent.valueOr:
      return false
    parent = self.nodes[parentIdx].valueOr:
      return false
  self.isFullNode(parent.bid.root, parentIdx)

# Forward declarations
# ----------------------------------------------------------------------

func maybeUpdateBestChildAndDescendant(self: var ProtoArray,
                                       parentIdx: Index,
                                       childIdx: Index): FcResult[void]

func payloadVariantOutranks(
    self: ProtoArray, full, empty: ProtoNode): bool

func nodeIsViableForHead*(
    self: var ProtoArray, node: ProtoNode, nodeIdx: Index): bool
func nodeLeadsToViableHead(
    self: var ProtoArray, node: ProtoNode, nodeIdx: Index): FcResult[bool]

# ProtoArray routines
# ----------------------------------------------------------------------

func init*(
    T: type ProtoArray,
    finalized: Checkpoint, finalizedSlot, currentSlot: Slot): T =
  let node = ProtoNode(
    bid: BlockId(slot: finalizedSlot, root: finalized.root),
    parent: Opt.none(int),
    checkpoints: FinalityCheckpoints(
      justified: finalized,
      finalized: finalized))

  T(currentSlot: currentSlot,
    checkpoints: node.checkpoints,
    nodes: ProtoNodes(buf: @[node], offset: 0),
    indices: {node.bid.root: 0}.toTable())

template updateIfBetter(
    best: var Checkpoint, bestIdx: var Index,
    unrealized: Checkpoint, unrealizedIdx: Index) =
  if unrealized.epoch > best.epoch or
      (unrealized.epoch == best.epoch and unrealizedIdx < bestIdx):
    best = unrealized
    bestIdx = unrealizedIdx

func unrealized_justified*(
    self: ProtoArray, justified: Checkpoint): Checkpoint =
  result = justified
  var bestIdx = Index.high
  for idx, unrealized in self.unrealized:
    result.updateIfBetter(bestIdx, unrealized.justified, idx)

func realizePendingCheckpoints*(
    self: var ProtoArray,
    checkpoints: FinalityCheckpoints): FinalityCheckpoints =
  # Pull-up chain tips from previous epoch
  var jIdx, fIdx = Index.high
  result = checkpoints
  for idx, unrealized in self.unrealized:
    let physicalIdx = idx - self.nodes.offset
    if unrealized != self.nodes.buf[physicalIdx].checkpoints:
      trace "Pulling up chain tip",
        blck = self.nodes.buf[physicalIdx].bid.root,
        checkpoints = self.nodes.buf[physicalIdx].checkpoints,
        unrealized
      self.nodes.buf[physicalIdx].checkpoints = unrealized
      let fullIdx = self.findFull(self.nodes.buf[physicalIdx].bid.root)
      if fullIdx >= self.nodes.offset:
        self.nodes.buf[fullIdx - self.nodes.offset].checkpoints = unrealized                                                                                                   
    result.justified.updateIfBetter(jIdx, unrealized.justified, idx)
    result.finalized.updateIfBetter(fIdx, unrealized.finalized, idx)

  # Reset tip tracking for new epoch
  self.unrealized.clear()

# https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.4/specs/phase0/fork-choice.md#calculate_committee_fraction
func calculate_committee_fraction*(
    unslashed_active_balance: Gwei, committee_percent: uint64): Gwei =
  let committee_weight = unslashed_active_balance div SLOTS_PER_EPOCH
  (committee_weight * committee_percent) div 100

# https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.4/specs/phase0/fork-choice.md#compute_proposer_score
func compute_proposer_score*(unslashed_active_balance: Gwei): Gwei =
  calculate_committee_fraction(unslashed_active_balance, PROPOSER_SCORE_BOOST)

func applyScoreChanges*(
    self: var ProtoArray,
    deltas: var openArray[Delta],
    currentSlot: Slot,
    checkpoints: FinalityCheckpoints,
    justifiedUnslashedActiveBalance: Gwei,
    proposerBoostRoot: Eth2Digest,
    emptyPreferredRoot: Eth2Digest = ZERO_HASH): FcResult[void] =
  ## Iterate backwards through the array, touching all nodes and their parents
  ## and potentially the best-child of each parent.
  #
  # The structure of `self.nodes` array ensures that the child of each node
  # is always touched before its parent.
  #
  # For each node the following is done:
  #
  # 1. Update the node's weight with the corresponding delta.
  # 2. Backpropagate each node's delta to its parent's delta.
  # 3. Compare the current node with the parent's best-child,
  #    updating if the current node should become the best-child
  # 4. If required, update the parent's best-descendant with the current node
  #    or its best-descendant
  doAssert self.indices.len + self.fullBlockIndices.len == self.nodes.len # By construction
  if deltas.len != self.nodes.len:
    return err ForkChoiceError(
      kind: fcInvalidDeltaLen,
      deltasLen: deltas.len,
      indicesLen: self.indices.len)

  doAssert currentSlot >= self.currentSlot
  self.currentSlot = currentSlot

  doAssert checkpoints.finalized.epoch >= self.checkpoints.finalized.epoch
  doAssert checkpoints.finalized.epoch > self.checkpoints.finalized.epoch or
    checkpoints.finalized.root == self.checkpoints.finalized.root or
    self.checkpoints.finalized.epoch == GENESIS_EPOCH
  self.checkpoints = checkpoints
  self.emptyPreferredRoot = emptyPreferredRoot

  ## Alias
  # This cannot raise the IndexError exception, how to tell compiler?
  template node: untyped {.dirty.} =
    self.nodes.buf[nodePhysicalIdx]

  # Default value, if not otherwise set in first node loop
  var proposerBoostScore: Gwei

  # Iterate backwards through all the indices in `self.nodes`
  for nodePhysicalIdx in countdown(self.nodes.len - 1, 0):
    if node.bid.root.isZero:
      continue

    var nodeDelta =
      if node.invalid:
        # If the node is invalid, remove its weight from ancestors.
        # Note this makes future deltas for this node inconsistent,
        # but that is not relevant as node.invalid can never be reset.
        -node.weight
      else:
        deltas[nodePhysicalIdx]

    if not node.invalid:
      # If we find the node for which the proposer boost was previously applied,
      # decrease the delta by the previous score amount.
      let nodeLogicalIdx = nodePhysicalIdx + self.nodes.offset
      if  (not self.previousProposerBoostRoot.isZero) and
          self.previousProposerBoostRoot == node.bid.root and
          not self.isFullNode(node.bid.root, nodeLogicalIdx):
            if  nodeDelta < 0 and
                nodeDelta - low(Delta) < self.previousProposerBoostScore.int64:
              return err ForkChoiceError(
                kind: fcDeltaUnderflow,
                index: nodePhysicalIdx)
            nodeDelta -= self.previousProposerBoostScore.int64

      # If we find the node matching the current proposer boost root, increase
      # the delta by the new score amount.
      #
      # https://github.com/ethereum/consensus-specs/blob/v1.4.0-beta.3/specs/phase0/fork-choice.md#get_weight
      if  (not proposerBoostRoot.isZero) and proposerBoostRoot == node.bid.root and
          not self.isFullNode(node.bid.root, nodeLogicalIdx):
        proposerBoostScore =
          compute_proposer_score(justifiedUnslashedActiveBalance)
        if  nodeDelta >= 0 and
            high(Delta) - nodeDelta < proposerBoostScore.int64:
          return err ForkChoiceError(
            kind: fcDeltaOverflow,
            index: nodePhysicalIdx)
        nodeDelta += proposerBoostScore.int64

    # Apply the delta to the node
    # We fail fast if underflow, which shouldn't happen.
    # Note that delta can be negative but weight cannot
    let weight = node.weight + nodeDelta
    if weight < 0:
      return err ForkChoiceError(
        kind: fcDeltaUnderflow,
        index: nodePhysicalIdx)
    node.weight = weight

    # If the node has a parent, try to update its best-child and best-descendent
    if node.parent.isSome():
      let
        parentLogicalIdx = node.parent.unsafeGet()
        parentPhysicalIdx = parentLogicalIdx - self.nodes.offset
      if parentPhysicalIdx < 0:
        # Orphan, for example
        #          0
        #         / \
        #        2   1
        #            |
        #            3
        #            |
        #            4
        # -------pruned here ------
        #          5   6
        #          |
        #          7
        #          |
        #          8
        #         / \
        #        9  10
        #
        # with 5 the canonical chain and 6 a discarded fork
        # that will be pruned next.
        continue

      if parentPhysicalIdx >= deltas.len:
        return err ForkChoiceError(
          kind: fcInvalidParentDelta,
          index: parentPhysicalIdx)

      # Back-propagate the nodes delta to its parent.
      deltas[parentPhysicalIdx] += nodeDelta

  # After applying all deltas, update the `previous_proposer_boost`.
  self.previousProposerBoostRoot = proposerBoostRoot
  self.previousProposerBoostScore = proposerBoostScore

  for nodePhysicalIdx in countdown(self.nodes.len - 1, 0):
    if node.bid.root.isZero:
      continue

    if node.parent.isSome():
      let
        parentLogicalIdx = node.parent.unsafeGet()
        parentPhysicalIdx = parentLogicalIdx - self.nodes.offset
      if parentPhysicalIdx < 0:
        # Orphan
        continue

      let nodeLogicalIdx = nodePhysicalIdx + self.nodes.offset
      ? self.maybeUpdateBestChildAndDescendant(parentLogicalIdx, nodeLogicalIdx)

  ok()

func onBlock*(
    self: var ProtoArray,
    bid: BlockId,
    parent: Eth2Digest,
    checkpoints: FinalityCheckpoints,
    unrealized = Opt.none(FinalityCheckpoints),
    parent_payload_status = PAYLOAD_STATUS_PENDING): FcResult[void] =
  ## Register a block with the fork choice
  ## A block `hasParentInForkChoice` may be false
  ## on fork choice initialization:
  ## - either from Genesis
  ## - or from a finalized state loaded from database

  # Note: if parent is an "Opt" type, we can run out of stack space.

  # If the block is already known, ignore it
  if bid.root in self.indices:
    return ok()

  let baseParentIdx = self.find(parent)
  if baseParentIdx < 0:
    return err ForkChoiceError(
      kind: fcUnknownParent,
      childRoot: bid.root,
      parentRoot: parent)

  let parentIdx =
    if parent_payload_status == PAYLOAD_STATUS_FULL:
      self.fullBlockIndices.getOrDefault(parent, baseParentIdx)
    else:
      baseParentIdx

  let
    nodeLogicalIdx = self.nodes.offset + self.nodes.buf.len
    parentNode = self.nodes[parentIdx]
    node = ProtoNode(
      bid: bid,
      parent: Opt.some(parentIdx),
      checkpoints: checkpoints,
      invalid: parentNode.isSome and parentNode.unsafeGet.invalid)

  self.indices[node.bid.root] = nodeLogicalIdx
  self.nodes.add node

  if unrealized.isSome:
    self.unrealized[nodeLogicalIdx] = unrealized.get

  ? self.maybeUpdateBestChildAndDescendant(parentIdx, nodeLogicalIdx)

  ok()

func onPayloadVerified*(
    self: var ProtoArray, root: Eth2Digest): FcResult[void] =
  if root in self.fullBlockIndices:
    return ok()

  let blockIdx = self.find(root)
  if blockIdx < 0:
    return ok()

  let blockNode = self.nodes[blockIdx].valueOr:
    return ok()

  let fullIdx = self.nodes.offset + self.nodes.buf.len
  let fullNode = ProtoNode(
    bid: blockNode.bid,
    parent: blockNode.parent,
    checkpoints: blockNode.checkpoints,
    sharedFinalizedEpoch: blockNode.sharedFinalizedEpoch,
    weight: 0,
    invalid: blockNode.invalid)

  self.fullBlockIndices[root] = fullIdx
  self.nodes.add fullNode

  if blockNode.parent.isSome:
    ? self.maybeUpdateBestChildAndDescendant(
        blockNode.parent.unsafeGet, fullIdx)

  ok()

func findHead*(self: var ProtoArray, head: var Eth2Digest,
               headIsFull: var bool): FcResult[void] =
  ## Follows the best-descendant links to find the best-block (i.e. head-block)
  ## and reports whether the chosen head node is the block's FULL variant.
  ##
  ## ️ Warning
  ## The result may not be accurate if `onBlock` is not followed by
  ## `applyScoreChanges` as `onBlock` does not update the whole tree.
  template justifiedRoot: Eth2Digest = self.checkpoints.justified.root
  let justifiedIdx = self.find(justifiedRoot)
  if justifiedIdx < 0:
    return err ForkChoiceError(
      kind: fcJustifiedNodeUnknown,
      blockRoot: justifiedRoot)
  let justifiedNode = self.nodes[justifiedIdx].valueOr:
    return err ForkChoiceError(
      kind: fcInvalidJustifiedIndex,
      index: justifiedIdx)

  # The justified block appears as two payload variants (EMPTY and, if its payload
  # was verified, FULL). Start at PENDING(justified) and expands to both variants:
  # pick the better one, then follow that variant's bestDescendant.
  # 
  var
    startIdx = justifiedIdx
    startBestDescendant = justifiedNode.bestDescendant
  let fullIdx = self.findFull(justifiedRoot)
  if fullIdx >= 0:
    let
      fullNode = self.nodes[fullIdx].valueOr:
        return err ForkChoiceError(
          kind: fcInvalidJustifiedIndex,
          index: fullIdx)
      fullLeadsToViableHead = ? self.nodeLeadsToViableHead(fullNode, fullIdx)
      emptyLeadsToViableHead =
        ? self.nodeLeadsToViableHead(justifiedNode, justifiedIdx)
    if fullLeadsToViableHead and (not emptyLeadsToViableHead or
        self.payloadVariantOutranks(fullNode, justifiedNode)):
      startIdx = fullIdx
      startBestDescendant = fullNode.bestDescendant

  let bestDescendantIdx = startBestDescendant.get(startIdx)

  let bestNode = self.nodes[bestDescendantIdx].valueOr:
    return err ForkChoiceError(
      kind: fcInvalidBestDescendant,
      index: bestDescendantIdx)

  # Perform a sanity check to ensure the node can be head
  if not self.nodeIsViableForHead(bestNode, bestDescendantIdx):
    return err ForkChoiceError(
      kind: fcInvalidBestNode,
      startRoot: justifiedRoot,
      fkChoiceCheckpoints: self.checkpoints,
      headRoot: justifiedNode.bid.root,
      headCheckpoints: justifiedNode.checkpoints)

  head = bestNode.bid.root
  headIsFull = self.isFullNode(bestNode.bid.root, bestDescendantIdx)

  ok()

func remapIdx(idx: Opt[Index], oldToNew: Table[Index, Index]): Opt[Index] =
  # Remap a logical node index through the prune survivor
  # table; drops it if the referenced node did not survive.
  idx.isErrOr:
    let n = oldToNew.getOrDefault(value, -1)
    if n >= 0:
      return Opt.some(n)
  Opt.none(Index)

func prune*(
    self: var ProtoArray,
    checkpoints: FinalityCheckpoints): FcResult[void] =
  ## Update the tree with new finalization information.
  ## The tree is pruned if and only if:
  ## - `checkpoints.finalized.root` and finalized epoch
  ##   are different from current
  ##
  ## Returns error if:
  ## - The finalized epoch is less than the current one
  ## - The finalized epoch matches the current one but the f
  ##   inalized root is different
  ## - Internal error due to invalid indices in `self`

  let finalizedIdx = self.find(checkpoints.finalized.root)
  if finalizedIdx < 0:
    return err ForkChoiceError(
      kind: fcFinalizedNodeUnknown,
      blockRoot: checkpoints.finalized.root)

  if finalizedIdx == self.nodes.offset:
    # Nothing to do
    return ok()

  if finalizedIdx < self.nodes.offset:
    return err ForkChoiceError(
      kind: fcPruningFromOutdatedFinalizedRoot,
      finalizedRoot: checkpoints.finalized.root)

  trace "Pruning blocks from fork choice", checkpoints

  # `onPayloadVerified` appends a FULL node whenever a payload is
  # verified, so a pruned ancestor whose payload verified late can have its FULL
  # node sitting after the finalized block. Truncating would keep that stray
  # node while deleting its index entry, breaking the
  # `indices.len + fullBlockIndices.len == nodes.len` invariant.
  # So we rebuild rather than truncate by buffer position 
  let newOffset = finalizedIdx
  var
    newBuf = newSeqOfCap[ProtoNode](self.nodes.buf.len)
    oldToNew: Table[Index, Index]
    isFull: seq[bool]
  for physIdx in 0 ..< self.nodes.buf.len:
    let
      oldLogicalIdx = physIdx + self.nodes.offset
      root = self.nodes.buf[physIdx].bid.root
    if self.find(root) >= finalizedIdx:
      oldToNew[oldLogicalIdx] = newOffset + newBuf.len
      isFull.add(self.isFullNode(root, oldLogicalIdx))
      newBuf.add self.nodes.buf[physIdx]

  # Rebuild the index tables, `unrealized`, and the parent/best-child/
  # best-descendant links against the new logical indices of the survivors.
  # `var` because under refc, `let` aliases the table and `clear` empties both
  var oldUnrealized = self.unrealized
  self.indices.clear()
  self.fullBlockIndices.clear()
  self.unrealized.clear()
  for i in 0 ..< newBuf.len:
    let newLogicalIdx = newOffset + i
    newBuf[i].parent = remapIdx(newBuf[i].parent, oldToNew)
    newBuf[i].bestChild = remapIdx(newBuf[i].bestChild, oldToNew)
    newBuf[i].bestDescendant = remapIdx(newBuf[i].bestDescendant, oldToNew)
    if isFull[i]:
      self.fullBlockIndices[newBuf[i].bid.root] = newLogicalIdx
    else:
      self.indices[newBuf[i].bid.root] = newLogicalIdx
  for oldLogicalIdx, cp in oldUnrealized:
    let n = oldToNew.getOrDefault(oldLogicalIdx, -1)
    if n >= 0:
      self.unrealized[n] = cp

  self.nodes.buf = newBuf
  self.nodes.offset = newOffset

  ok()

func payloadVariantOutranks(
    self: ProtoArray, full, empty: ProtoNode): bool =
  ## Rank a block's two payload variants by the spec `get_head`
  ## order `(get_weight, get_payload_status_tiebreaker)`
  let
    # https://github.com/ethereum/consensus-specs/blob/v1.7.0-alpha.12/specs/gloas/fork-choice.md#is_previous_slot_payload_decision
    isPrevSlot = full.bid.slot + 1 == self.currentSlot
    # The proposer boost belongs to the EMPTY node; drop it before comparing.
    boost =
      if empty.bid.root == self.previousProposerBoostRoot:
        self.previousProposerBoostScore.int64
      else: 0'i64
    fullWeight =
      if isPrevSlot: 0'i64 else: full.weight - full.pendingWeight
    emptyWeight =
      if isPrevSlot: 0'i64 else: empty.weight - empty.pendingWeight - boost
  if fullWeight != emptyWeight:
    fullWeight > emptyWeight
  elif isPrevSlot:
    # get_payload_status_tiebreaker: FULL (2) beats EMPTY (1), unless the payload
    # should not be extended (0), captured by `emptyPreferredRoot`.
    # https://github.com/ethereum/consensus-specs/blob/v1.7.0-alpha.12/specs/gloas/fork-choice.md#get_payload_status_tiebreaker
    full.bid.root != self.emptyPreferredRoot
  else:
    true

func wholeBlockWeight(
    self: ProtoArray, node: ProtoNode, nodeIdx: Index): int64 =
  # The block's EMPTY-variant weight + FULL-variant weight
  var weight = node.weight

  let
    fullIdx = self.findFull(node.bid.root)
    variantIdx =
      if fullIdx == nodeIdx: self.find(node.bid.root)
      else: fullIdx

  if variantIdx >= 0:
    let variant = self.nodes[variantIdx]
    if variant.isSome:
      weight += variant.unsafeGet.weight
  weight

func maybeUpdateBestChildAndDescendant(
    self: var ProtoArray, parentIdx: Index, childIdx: Index): FcResult[void] =
  ## Observe the parent at `parentIdx` with respect to the child at `childIdx` and
  ## potentially modify the `parent.bestChild` and `parent.bestDescendant` values
  ##
  ## There are four scenarios:
  ##
  ## 1. The child is already the best child
  ##    but it's now invalid due to a FFG change and should be removed.
  ## 2. The child is already the best child
  ##    and the parent is updated with the new best descendant
  ## 3. The child is not the best child but becomes the best child
  ## 4. The child is not the best child and does not become the best child

  let
    child = self.nodes[childIdx].valueOr:
      return err ForkChoiceError(
        kind: fcInvalidNodeIndex,
        index: childIdx)
    parent = self.nodes[parentIdx].valueOr:
      return err ForkChoiceError(
        kind: fcInvalidNodeIndex,
        index: parentIdx)
    childLeadsToViableHead =
      ? self.nodeLeadsToViableHead(child, childIdx)

    # A block's EMPTY and FULL nodes fork the descendant tree: a block that
    # built on EMPTY is not a descendant of FULL (and vice versa). A childless
    # node's best-descendant is itself.
    childIsFull = self.isFullNode(child.bid.root, childIdx)
    effectiveBestDescendant = child.bestDescendant

    # Aliases to the 3 possible (bestChild, bestDescendant) tuples
    changeToNone = (Opt.none(Index), Opt.none(Index))
    changeToChild = (
        Opt.some(childIdx),
        if effectiveBestDescendant.isSome(): effectiveBestDescendant
        else: Opt.some(childIdx)
      )
    noChange = (parent.bestChild, parent.bestDescendant)

    # TODO: state-machine? The control-flow is messy
    (newBestChild, newBestDescendant) = block:
      if parent.bestChild.isSome:
        let bestChildIdx = parent.bestChild.unsafeGet()
        if bestChildIdx == childIdx and not childLeadsToViableHead:
          # The child is already the best-child of the parent
          # but it's not viable to be the head block => remove it
          changeToNone
        elif bestChildIdx == childIdx:
          # If the child is the best-child already, set it again to ensure
          # that the best-descendant of the parent is up-to-date.
          changeToChild
        else:
          let
            bestChild = self.nodes[bestChildIdx].valueOr:
              return err ForkChoiceError(
                kind: fcInvalidBestDescendant,
                index: bestChildIdx)
            bestChildLeadsToViableHead =
              ? self.nodeLeadsToViableHead(bestChild, bestChildIdx)
          if childLeadsToViableHead and not bestChildLeadsToViableHead:
            # The child leads to a viable head, but the current best-child doesn't
            changeToChild
          elif not childLeadsToViableHead and bestChildLeadsToViableHead:
            # The best child leads to a viable head, but the child doesn't
            noChange
          elif child.bid.root == bestChild.bid.root:
            # Same block's two payload variants, rank by the spec get_head order.
            let
              (full, empty) =
                if childIsFull: (child, bestChild) else: (bestChild, child)
              fullOutranks = self.payloadVariantOutranks(full, empty)
            # The child wins iff the winning variant is the child's own variant.
            if fullOutranks == childIsFull: changeToChild else: noChange
          else:
            let
              cw = self.wholeBlockWeight(child, childIdx)
              bw = self.wholeBlockWeight(bestChild, bestChildIdx)
            if cw == bw:
              if child.bid.root.tiebreak(bestChild.bid.root):
                changeToChild
              else:
                noChange
            elif cw > bw:
              changeToChild
            else:
              noChange
      else:
        if childLeadsToViableHead:
          # There is no current best-child and the child is viable
          changeToChild
        else:
          # There is no current best-child but the child is not viable
          noChange

  self.nodes.buf[parentIdx - self.nodes.offset]
    .bestChild = newBestChild
  self.nodes.buf[parentIdx - self.nodes.offset]
    .bestDescendant = newBestDescendant
  ok()

func nodeLeadsToViableHead(
    self: var ProtoArray, node: ProtoNode, nodeIdx: Index): FcResult[bool] =
  ## Indicates if the node itself or its best-descendant are viable
  ## for blockchain head
  let bestDescendantIsViableForHead = block:
    if node.bestDescendant.isSome():
      let
        bestDescendantIdx = node.bestDescendant.unsafeGet()
        bestDescendant = self.nodes[bestDescendantIdx].valueOr:
          return err ForkChoiceError(
            kind: fcInvalidBestDescendant,
            index: bestDescendantIdx)
      self.nodeIsViableForHead(bestDescendant, bestDescendantIdx)
    else:
      false

  ok(bestDescendantIsViableForHead or self.nodeIsViableForHead(node, nodeIdx))

func nodeIsViableForHead*(
    self: var ProtoArray, node: ProtoNode, nodeIdx: Index): bool =
  ## This is the equivalent of `filter_block_tree` function in consensus specs
  ## https://github.com/ethereum/consensus-specs/blob/v1.3.0/specs/phase0/fork-choice.md#filter_block_tree

  if node.invalid:
    return false

  # The voting source should be at the same height as the store's
  # justified checkpoint
  var correctJustified =
    self.checkpoints.justified.epoch == GENESIS_EPOCH or
    node.checkpoints.justified.epoch == self.checkpoints.justified.epoch

  if not correctJustified:
    # The voting source should be either at the same height as the store's
    # justified checkpoint or not more than two epochs ago
    correctJustified =
      node.checkpoints.justified.epoch + 2 >= self.currentSlot.epoch

  if not correctJustified:
    false
  elif self.checkpoints.finalized.epoch == GENESIS_EPOCH:
    true
  elif node.sharedFinalizedEpoch == self.checkpoints.finalized.epoch:
    # Already checked to share history with `self.checkpoints.finalized`.
    # `self.checkpoints.finalized` cannot reorg, see `applyScoreChanges`
    true
  else:
    # Check that this node is not going to be pruned
    let
      finalizedEpoch = self.checkpoints.finalized.epoch
      finalizedSlot = finalizedEpoch.start_slot
    var ancestor = Opt.some node
    while ancestor.isSome and ancestor.unsafeGet.bid.slot > finalizedSlot and
        ancestor.unsafeGet.sharedFinalizedEpoch != finalizedEpoch:
      if ancestor.unsafeGet.parent.isSome:
        ancestor = self.nodes[ancestor.unsafeGet.parent.unsafeGet]
      else:
        ancestor.reset()
    if ancestor.isNone:
      false
    elif ancestor.unsafeGet.sharedFinalizedEpoch != finalizedEpoch and
        ancestor.unsafeGet.bid.root != self.checkpoints.finalized.root:
      false
    else:
      # An ancestor was already checked to share canonical history,
      # or we reached the `finalizedSlot` and the root matches expectations
      let ancestorSlot = ancestor.unsafeGet.bid.slot
      var idx = nodeIdx
      template mutableNode: untyped = self.nodes.buf[idx - self.nodes.offset]
      while mutableNode.bid.slot > ancestorSlot:
        mutableNode.sharedFinalizedEpoch = finalizedEpoch
        idx = mutableNode.parent.unsafeGet
      mutableNode.sharedFinalizedEpoch = finalizedEpoch
      true

func propagateInvalidity*(
    self: var ProtoArray, startPhysicalIdx: Index) =
  # Called when startPhysicalIdx is updated in a parent role, so the pairs of
  # indices generated of (parent, child) where both >= startPhysicalIdx, mean
  # the loop in general from the child's perspective starts one index higher.
  for nodePhysicalIdx in startPhysicalIdx + 1 ..< self.nodes.len:
    let nodeParent = self.nodes.buf[nodePhysicalIdx].parent
    if nodeParent.isNone:
      continue

    let
      parentLogicalIdx = nodeParent.unsafeGet()
      parentPhysicalIdx = parentLogicalIdx - self.nodes.offset

    # Former case is orphaned, latter is invalid, but caught in score updates
    if parentPhysicalIdx < 0 or parentPhysicalIdx >= self.nodes.len:
      continue

    # Invalidity transmits to all descendants
    if self.nodes.buf[parentPhysicalIdx].invalid:
      self.nodes.buf[nodePhysicalIdx].invalid = true

# Diagnostics
# ----------------------------------------------------------------------
# Helpers to dump internal state

type ProtoArrayItem* = object
  bid*: BlockId
  parent*: Eth2Digest
  checkpoints*: FinalityCheckpoints
  unrealized*: Opt[FinalityCheckpoints]
  weight*: uint64
  pendingWeight*: uint64
  invalid*: bool
  isFull*: bool
  parentIsFull*: bool
  bestChild*: Eth2Digest
  bestDescendant*: Eth2Digest

func root(self: ProtoNodes, logicalIdx: Opt[Index]): Eth2Digest =
  if logicalIdx.isNone:
    return ZERO_HASH
  let node = self[logicalIdx.unsafeGet]
  if node.isNone:
    return ZERO_HASH
  node.unsafeGet.bid.root

iterator items*(self: ProtoArray): ProtoArrayItem =
  ## Iterate over all nodes known by fork choice.
  doAssert self.indices.len + self.fullBlockIndices.len == self.nodes.len
  for nodePhysicalIdx, node in self.nodes.buf:
    if node.bid.root.isZero:
      continue

    let
      nodeLogicalIdx = nodePhysicalIdx + self.nodes.offset
      unrealized = block:
        if self.unrealized.hasKey(nodeLogicalIdx):
          Opt.some self.unrealized.unsafeGet(nodeLogicalIdx)
        else:
          Opt.none(FinalityCheckpoints)
      parentRoot = self.nodes.root(node.parent)
      parentIsFull =
        node.parent.isSome and
          self.isFullNode(parentRoot, node.parent.unsafeGet)

    yield ProtoArrayItem(
      bid: node.bid,
      parent: parentRoot,
      checkpoints: node.checkpoints,
      unrealized: unrealized,
      weight: cast[uint64](node.weight),
      pendingWeight: cast[uint64](node.pendingWeight),
      invalid: node.invalid,
      isFull: self.isFullNode(node.bid.root, nodeLogicalIdx),
      parentIsFull: parentIsFull,
      bestChild: self.nodes.root(node.bestChild),
      bestDescendant: self.nodes.root(node.bestDescendant))

# Sanity checks
# ----------------------------------------------------------------------
# Sanity checks on internal private procedures

when isMainModule:
  import nimcrypto/hash

  echo "Sanity checks on fork choice tiebreaks"

  block:
    const a = Eth2Digest.fromHex("0x0000000000000001000000000000000000000000000000000000000000000000")
    const b = Eth2Digest.fromHex("0x0000000000000000000000000000000000000000000000000000000000000000") # sha256(1)

    doAssert tiebreak(a, b)

  block:
    const a = Eth2Digest.fromHex("0x0000000000000002000000000000000000000000000000000000000000000000")
    const b = Eth2Digest.fromHex("0x0000000000000001000000000000000000000000000000000000000000000000") # sha256(1)

    doAssert tiebreak(a, b)

  block:
    const a = Eth2Digest.fromHex("0xD86E8112F3C4C4442126F8E9F44F16867DA487F29052BF91B810457DB34209A4") # sha256(2)
    const b = Eth2Digest.fromHex("0x7C9FA136D4413FA6173637E883B6998D32E1D675F88CDDFF9DCBCF331820F4B8") # sha256(1)

    doAssert tiebreak(a, b)
