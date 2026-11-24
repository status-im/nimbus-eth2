# beacon_chain
# Copyright (c) 2021-2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

import std/strutils
import chronicles, stew/base10
import ../spec/eth2_apis/eth2_rest_serialization,
       ../spec/datatypes/[phase0, altair]
import ./[common, fallback_service, scoring]

from std/json import JsonNodeKind, getStr

export eth2_rest_serialization, common

const
  ResponseContentTypeError = "Content-type is not supported"
  ResponseInvalidError = "Received invalid request response"
  ResponseInternalError = "Received internal error response"
  ResponseUnexpectedError = "Received unexpected error response"
  ResponseNotFoundError = "Received resource missing error response"
  ResponseNoSyncError = "Received nosync error response"
  ResponseDecodeError = "Received response could not be decoded"
  ResponseECNotInSyncError* = "Execution client not in sync"
  ResponseNotImplementedError =
    "Received endpoint not implemented error response"

type
  ApiResponse*[T] = Result[T, string]
  ApiOperation = enum
    Success, Timeout, Failure, Interrupt

  ApiNodeResponse*[T] = object
    node*: BeaconNodeServerRef
    data*: ApiResponse[T]

  ApiResponseSeq*[T] = object
    status*: ApiOperation
    data*: seq[ApiNodeResponse[T]]

  ApiScore*[T] = object
    index*: int
    score*: Opt[T]

  BestNodeResponse*[T, X] = object
    node*: BeaconNodeServerRef
    data*: ApiResponse[T]
    score*: X

  DoubleTimeoutState {.pure.} = enum
    Soft, Hard

  DoubleTimeout* = object
    startTime: Moment
    softTimeout: Duration
    hardTimeout: Duration
    betweenTimeout: Duration
    timeoutFuture*: Future[void].Raising([CancelledError])
    state: DoubleTimeoutState

const
  ViableNodeStatus* = {
    RestBeaconNodeStatus.Compatible,
    RestBeaconNodeStatus.NotSynced,
    RestBeaconNodeStatus.OptSynced,
    RestBeaconNodeStatus.Synced
  }

proc init(
    t: typedesc[DoubleTimeout],
    softTimeout, hardTimeout: Duration
): DoubleTimeout =
  let
    betweenTimeout =
      if softTimeout == InfiniteDuration:
        ZeroDuration
      else:
        if hardTimeout == InfiniteDuration:
          ZeroDuration
        else:
          doAssert(hardTimeout >= softTimeout,
            "Hard timeout should be bigger than soft timeout")
          hardTimeout - softTimeout
    future =
      if softTimeout == InfiniteDuration:
        nil
      else:
        sleepAsync(softTimeout)

  DoubleTimeout(
    startTime: Moment.now(),
    softTimeout: softTimeout,
    hardTimeout: hardTimeout,
    betweenTimeout: betweenTimeout,
    timeoutFuture: future,
    state: DoubleTimeoutState.Soft
  )

func getMaxAggregationBitsLength(fork: ConsensusFork): uint64 =
  withConsensusFork(fork):
    when consensusFork < ConsensusFork.Electra:
      MAX_VALIDATORS_PER_COMMITTEE
    elif consensusFork <= ConsensusFork.Izar:
      MAX_VALIDATORS_PER_COMMITTEE * MAX_COMMITTEES_PER_SLOT
    else:
      {.error: "getMaxAggregationBitsLength: unsupported fork!"}

func isPqVersion(version: JsonNode): bool =
  ## Whether the `version` of a response names the PQ fork.
  not version.isNil and version.kind == JsonNodeKind.JString and
    version.getStr() == ConsensusFork.Pq.toString()

func getMaxSubCommitteeBitsLength(): uint64 =
  SYNC_SUBCOMMITTEE_SIZE

func checkAggregationBitsLength*(
    forked: ForkedAttestation): Result[void, string] =
  ## A beacon node response is untrusted: an `aggregation_bits` list longer
  ## than the fork's bound would later trip the SSZ merkleizer limit assertion
  ## while signing, so it must be rejected before it is used.
  withAttestation(forked):
    let maxLength = getMaxAggregationBitsLength(consensusFork)
    if lenu64(forkyAttestation.aggregation_bits) > maxLength:
      Result[void, string].err("Incorrect aggregation_bits length")
    else:
      Result[void, string].ok()

func checkAggregationBitsLength*(
    contrib: SyncCommitteeContribution): Result[void, string] =
  let maxLength = getMaxSubCommitteeBitsLength()
  if lenu64(contrib.aggregation_bits) > maxLength:
    Result[void, string].err("Incorrect aggregation_bits size")
  else:
    Result[void, string].ok()

func timedOut(dt: DoubleTimeout): bool =
  if isNil(dt.timeoutFuture):
    false
  else:
    dt.timeoutFuture.finished()

func hardTimedOut(dt: DoubleTimeout): bool =
  (dt.state == DoubleTimeoutState.Hard) and dt.timedOut()

func softTimedOut(dt: DoubleTimeout): bool =
  (dt.state == DoubleTimeoutState.Hard) or
    ((dt.state == DoubleTimeoutState.Soft) and dt.timedOut())

proc switch(dt: var DoubleTimeout) =
  if dt.state == DoubleTimeoutState.Hard:
    # It's too late to switch, so doing nothing
    return
  if not(dt.timedOut()):
    # Timeout is not exceeded yet, so doing nothing
    return
  dt.state = DoubleTimeoutState.Hard
  dt.timeoutFuture =
    if dt.hardTimeout == InfiniteDuration:
      nil
    else:
      sleepAsync(dt.betweenTimeout)

proc timePassed(dt: DoubleTimeout): Duration =
  Moment.now() - dt.startTime

proc close(dt: DoubleTimeout): Future[void] {.async: (raises: []).} =
  if not(isNil(dt.timeoutFuture)):
    await cancelAndWait(dt.timeoutFuture)

proc `$`*[T](s: ApiScore[T]): string =
  var res = Base10.toString(uint64(s.index))
  res.add(": ")
  if s.score.isSome():
    res.add(shortScore(s.score.get()))
  else:
    res.add("<n/a>")
  res

proc `$`*[T](ss: openArray[ApiScore[T]]): string =
  "[" & ss.mapIt($it).join(",") & "]"

chronicles.formatIt(seq[ApiScore]):
  $it

func init*(t: typedesc[ApiScore], node: BeaconNodeServerRef,
           score: float64): ApiScore[float64] =
  ApiScore[float64](index: node.index, score: Opt.some(score))

func init*(t: typedesc[ApiScore], node: BeaconNodeServerRef,
           score: UInt256): ApiScore[UInt256] =
  ApiScore[UInt256](index: node.index, score: Opt.some(score))

func init*(tt: typedesc[ApiScore],
           node: BeaconNodeServerRef, T: typedesc): ApiScore[T] =
  ApiScore[T](index: node.index, score: Opt.none(T))

func init*[T, X](t: typedesc[BestNodeResponse], node: BeaconNodeServerRef,
                 data: ApiResponse[T], score: X): BestNodeResponse[T, X] =
  BestNodeResponse[T, X](node: node, data: data, score: score)

proc lazyWaiter(
    node: BeaconNodeServerRef,
    request: FutureBase,
    requestName: string,
    strategy: ApiStrategyKind
) {.async: (raises: []).} =
  try:
    await request.join()
    if request.failed():
      let failure = ApiNodeFailure.init(
        ApiFailure.Communication, requestName, strategy, node,
        $request.error.msg)
      node.updateStatus(RestBeaconNodeStatus.Offline, failure)
  except CancelledError:
    await cancelAndWait(request)

proc lazyWait(
    nodes: seq[BeaconNodeServerRef],
    requests: seq[FutureBase],
    timerFut: Future[void],
    requestName: string,
    strategy: ApiStrategyKind
) {.async: (raises: [CancelledError]).} =
  doAssert(len(nodes) == len(requests))
  if len(nodes) == 0:
    return

  var futures: seq[Future[void]]
  for index in 0 ..< len(requests):
    futures.add(lazyWaiter(nodes[index], requests[index], requestName,
                           strategy))

  if not(isNil(timerFut)):
    discard await race(allFutures(futures), timerFut)
    if timerFut.finished():
      let pending = futures.mapIt(it.cancelAndWait())
      await allFutures(pending)
    else:
      await cancelAndWait(timerFut)
  else:
    await allFutures(futures)

proc lazyWait(
    nodes: seq[BeaconNodeServerRef],
    requests: seq[FutureBase],
    timeout: ref DoubleTimeout,
    requestName: string,
    strategy: ApiStrategyKind
) {.async: (raises: [CancelledError]).} =
  doAssert(len(nodes) == len(requests))
  if len(nodes) == 0:
    return

  var futures: seq[Future[void]]
  for index in 0 ..< len(requests):
    futures.add(lazyWaiter(nodes[index], requests[index], requestName,
                           strategy))

  if isNil(timeout[].timeoutFuture):
    await allFutures(futures)
    return

  while true:
    try:
      await allFutures(futures).wait(timeout[].timeoutFuture)
      # All pending jobs finished successfully, exiting
      break
    except AsyncTimeoutError:
      if timeout[].hardTimedOut():
        # Hard timeout exceeded, terminating all the jobs.
        let pending =
          futures.filterIt(not(it.finished())).mapIt(it.cancelAndWait())
        await noCancel allFutures(pending)
        break
      else:
        # Soft timeout exceeded, switching to hard timeout future.
        timeout[].switch()

proc apiResponseOr[T](future: FutureBase, timerFut: Future[void],
                      message: string): ApiResponse[T] =
  if future.finished() and not(future.cancelled()):
    if future.failed():
      ApiResponse[T].err($future.error.msg)
    else:
      ApiResponse[T].ok(Future[T](future).value())
  else:
    if timerFut.finished():
      ApiResponse[T].err(message)
    else:
      ApiResponse[T].err("Interrupted by the caller")

template firstSuccessParallel*(
           vc: ValidatorClientRef,
           responseType: typedesc,
           handlerType: typedesc,
           timeout: Duration,
           statuses: set[RestBeaconNodeStatus],
           roles: set[BeaconNodeRole],
           body1, body2: untyped
         ): ApiResponse[handlerType] =
  var
    it {.inject.}: RestClientRef
    iterations = 0

  var timerFut =
    if timeout != InfiniteDuration:
      sleepAsync(timeout)
    else:
      nil

  var retRes: ApiResponse[handlerType]
  while true:
    var resultReady = false
    let onlineNodes =
      try:
        if iterations == 0:
          # We are not going to wait for BNs if there some available.
          await vc.waitNodes(timerFut, statuses, roles, false)
        else:
          # We get here only, if all the requests are failed. To avoid requests
          # spam we going to wait for changes in BNs statuses.
          await vc.waitNodes(timerFut, statuses, roles, true)
        vc.filterNodes(statuses, roles)
      except CancelledError as exc:
        if not(isNil(timerFut)) and not(timerFut.finished()):
          await timerFut.cancelAndWait()
        raise exc

    if len(onlineNodes) == 0:
      retRes = ApiResponse[handlerType].err("No online beacon node(s)")
      resultReady = true
    else:
      var
        (pendingRequests, pendingNodes) =
          block:
            var requests: seq[FutureBase]
            var nodes: seq[BeaconNodeServerRef]
            for node {.inject.} in onlineNodes:
              it = node.client
              let fut = FutureBase(body1)
              requests.add(fut)
              nodes.add(node)
            (requests, nodes)
        raceFut: Future[FutureBase]
        requestsCancelled = false

      while true:
        try:
          if len(pendingRequests) == 0:
            if not(isNil(timerFut)) and not(timerFut.finished()):
              await timerFut.cancelAndWait()
            retRes = ApiResponse[handlerType].err(
              "Beacon node(s) unable to satisfy request")
            resultReady = true
            break
          else:
            raceFut = race(pendingRequests)

            if not(isNil(timerFut)):
              discard await race(raceFut, timerFut)
            else:
              await allFutures(raceFut)

            let
              index =
                if not(isNil(timerFut)) and timerFut.finished():
                  # Timeout exceeded first.
                  if not(requestsCancelled):
                    var pending: seq[Future[void]]
                    pending.add(raceFut.cancelAndWait())
                    for future in pendingRequests.items():
                      if not(future.finished()):
                        pending.add(future.cancelAndWait())
                    await allFutures(pending)
                    requestsCancelled = true
                  0
                else:
                  let res = pendingRequests.find(raceFut.value)
                  doAssert(res >= 0)
                  res
              requestFut = pendingRequests[index]
              beaconNode = pendingNodes[index]

            # Remove completed future from pending list.
            pendingRequests.del(index)
            pendingNodes.del(index)

            let
              node {.inject, used.} = beaconNode
              apiResponse {.inject.} =
                apiResponseOr[responseType](requestFut, timerFut,
                  "Timeout exceeded while awaiting for the response")
              handlerResponse =
                try:
                  body2
                except CancelledError as exc:
                  raise exc

            if handlerResponse.isOk():
              retRes = handlerResponse
              resultReady = true
              asyncSpawn lazyWait(pendingNodes, pendingRequests, timerFut,
                                  RequestName, strategy)
              break

        except CancelledError as exc:
          var pendingCancel: seq[Future[void]]
          if not(isNil(raceFut)) and not(raceFut.finished()):
            pendingCancel.add(raceFut.cancelAndWait())
          if not(isNil(timerFut)) and not(timerFut.finished()):
            pendingCancel.add(timerFut.cancelAndWait())
          for future in pendingRequests.items():
            if not(future.finished()):
              pendingCancel.add(future.cancelAndWait())
          await noCancel allFutures(pendingCancel)
          raise exc

        if resultReady:
          break
    if resultReady:
      break

    inc(iterations)
  retRes

template bestSuccess*(
    vc: ValidatorClientRef,
    responseType: typedesc,
    handlerType: typedesc,
    scoreType: typedesc,
    softTimeout: Duration,
    hardTimeout: Duration,
    statuses: set[RestBeaconNodeStatus],
    roles: set[BeaconNodeRole],
    bodyRequest,
    bodyScore,
    bodyHandler: untyped
): ApiResponse[handlerType] =
  var
    it {.inject.}: RestClientRef
    iterations = 0
    timeout = newClone(DoubleTimeout.init(softTimeout, hardTimeout))
    retRes: ApiResponse[handlerType]
    scores: seq[ApiScore[scoreType]]
    bestResponse: Opt[BestNodeResponse[handlerType, scoreType]]

  block mainLoop:
    while true:
      let onlineNodes =
        try:
          if iterations == 0:
            # We are not going to wait for BNs if there some available.
            await vc.waitNodes(timeout[].timeoutFuture, statuses, roles, false)
          else:
            # We get here only, if all the requests are failed. To avoid
            # requests spam we going to wait for changes in BNs statuses.
            await vc.waitNodes(timeout[].timeoutFuture, statuses, roles, true)
          vc.filterNodes(statuses, roles)
        except CancelledError as exc:
          await timeout[].close()
          raise exc

      if len(onlineNodes) == 0:
        if timeout[].hardTimedOut():
          retRes = ApiResponse[handlerType].err("No online beacon node(s)")
          break mainLoop
        else:
          debug "Soft timeout exceeded while waiting for beacon node(s)",
                time_passed = timeout[].timePassed()
          timeout[].switch()
      else:
        var
          (pendingRequests, pendingNodes) =
            block:
              var
                requests: seq[FutureBase]
                nodes: seq[BeaconNodeServerRef]
              for node {.inject.} in onlineNodes:
                it = node.client
                let fut = FutureBase(bodyRequest)
                requests.add(fut)
                nodes.add(node)
              (requests, nodes)
          perfectScoreFound = false

        block innerLoop:
          while len(pendingRequests) > 0:
            var
              finishedRequests: seq[FutureBase]
              finishedNodes: seq[BeaconNodeServerRef]
            try:
              if not(isNil(timeout.timeoutFuture)):
                try:
                  discard await race(pendingRequests).wait(
                    timeout.timeoutFuture)
                except ValueError:
                  raiseAssert "pendingRequests sequence must not be empty!"
                except AsyncTimeoutError:
                  discard
              else:
                try:
                  discard await race(pendingRequests)
                except ValueError:
                  raiseAssert "pendingRequests sequence must not be empty!"

              for index, future in pendingRequests.pairs():
                if future.finished() or timeout[].hardTimedOut():
                  finishedRequests.add(future)
                  finishedNodes.add(pendingNodes[index])
                  let
                    node {.inject.} = pendingNodes[index]
                    apiResponse {.inject.} =
                      apiResponseOr[responseType](future, timeout.timeoutFuture,
                        "Timeout exceeded while awaiting for the response")
                    handlerResponse =
                      try:
                        bodyHandler
                      except CancelledError as exc:
                        raise exc

                  if handlerResponse.isOk():
                    let
                      itresponse {.inject.} = handlerResponse.get()
                      score =
                        try:
                          bodyScore
                        except CancelledError as exc:
                          raise exc

                    scores.add(ApiScore.init(node, score))
                    if bestResponse.isNone() or
                       (score > bestResponse.get().score):
                      bestResponse = Opt.some(
                        BestNodeResponse.init(node, handlerResponse, score))
                      if perfectScore(score):
                        perfectScoreFound = true
                        break
                  else:
                    scores.add(ApiScore.init(node, scoreType))

              if timeout[].softTimedOut():
                timeout[].switch()
                if bestResponse.isSome():
                  perfectScoreFound = true

              if perfectScoreFound:
                # lazyWait will cancel `pendingRequests` on timeout.
                asyncSpawn lazyWait(
                  pendingNodes, pendingRequests, timeout, RequestName, strategy)
                break innerLoop

              if timeout[].hardTimedOut():
                # If timeout is exceeded we need to cancel all the tasks which
                # are still running.
                var pendingCancel: seq[Future[void]]
                for future in pendingRequests.items():
                  if not(future.finished()):
                    pendingCancel.add(future.cancelAndWait())
                await allFutures(pendingCancel)
                break innerLoop

              pendingRequests.keepItIf(it notin finishedRequests)
              pendingNodes.keepItIf(it notin finishedNodes)

            except CancelledError as exc:
              var pendingCancel: seq[Future[void]]
              # `race` operation does not cancelling Futures passed as
              # arguments.
              pendingCancel.add(timeout[].close())
              # We should cancel all the requests which are still pending.
              for future in pendingRequests.items():
                if not(future.finished()):
                  pendingCancel.add(future.cancelAndWait())
              # Awaiting cancellations.
              await noCancel allFutures(pendingCancel)
              raise exc

        if bestResponse.isSome():
          retRes = bestResponse.get().data
          break mainLoop
        else:
          if timeout[].hardTimedOut():
            retRes = ApiResponse[handlerType].err(
                       "Timeout exceeded while awaiting for responses")
            break mainLoop
          else:
            # When all requests failed
            discard

      inc(iterations)

  if retRes.isOk():
    debug "Best score result selected",
          request = RequestName, available_scores = scores,
          best_score = shortScore(bestResponse.get().score),
          best_node = bestResponse.get().node,
          time_passed = timeout[].timePassed()
  retRes

template onceToAll*(
           vc: ValidatorClientRef,
           responseType: typedesc,
           timeout: Duration,
           statuses: set[RestBeaconNodeStatus],
           roles: set[BeaconNodeRole],
           body: untyped
         ): ApiResponseSeq[responseType] =
  var it {.inject.}: RestClientRef
  type BodyType = typeof(body)

  var timerFut =
    if timeout != InfiniteDuration:
      sleepAsync(timeout)
    else:
      nil

  let onlineNodes =
    try:
      await vc.waitNodes(timerFut, statuses, roles, false)
      vc.filterNodes(statuses, roles)
    except CancelledError as exc:
      if not(isNil(timerFut)) and not(timerFut.finished()):
        await timerFut.cancelAndWait()
      raise exc

  if len(onlineNodes) == 0:
    # Timeout exceeded or operation was cancelled
    ApiResponseSeq[responseType](status: ApiOperation.Timeout)
  else:
    let (pendingRequests, pendingNodes) =
      block:
        var requests: seq[BodyType]
        var nodes: seq[BeaconNodeServerRef]
        for node {.inject.} in onlineNodes:
          it = node.client
          let fut = body
          requests.add(fut)
          nodes.add(node)
        (requests, nodes)

    let status =
      try:
        if isNil(timerFut):
          await allFutures(pendingRequests)
          ApiOperation.Success
        else:
          let waitFut = allFutures(pendingRequests)
          discard await race(waitFut, timerFut)
          if not(waitFut.finished()):
            await waitFut.cancelAndWait()
            ApiOperation.Timeout
          else:
            if not(timerFut.finished()):
              await timerFut.cancelAndWait()
            ApiOperation.Success
      except CancelledError as exc:
        # We should cancel all the pending requests and timer before we return
        # result.
        var pendingCancel: seq[Future[void]]
        for fut in pendingRequests:
          if not(fut.finished()):
            pendingCancel.add(fut.cancelAndWait())
        if not(isNil(timerFut)) and not(timerFut.finished()):
          pendingCancel.add(timerFut.cancelAndWait())
        await noCancel allFutures(pendingCancel)
        raise exc

    let responses =
      block:
        var res: seq[ApiNodeResponse[responseType]]
        for idx, pnode in pendingNodes.pairs():
          let apiResponse =
            block:
              let fut = pendingRequests[idx]
              if fut.finished():
                if fut.failed() or fut.cancelled():
                  let exc = fut.error
                  ApiNodeResponse[responseType](
                    node: pnode,
                    data: ApiResponse[responseType].err("[" & $exc.name & "] " &
                                                        $exc.msg)
                  )
                else:
                  ApiNodeResponse[responseType](
                    node: pnode,
                    data: ApiResponse[responseType].ok(fut.value)
                  )
              else:
                case status
                of ApiOperation.Interrupt:
                  ApiNodeResponse[responseType](
                    node: pnode,
                    data: ApiResponse[responseType].err("Operation interrupted")
                  )
                of ApiOperation.Timeout:
                  pendingNodes[idx].status = RestBeaconNodeStatus.Offline
                  ApiNodeResponse[responseType](
                    node: pnode,
                    data: ApiResponse[responseType].err(
                            "Operation timeout exceeded")
                  )
                of ApiOperation.Success, ApiOperation.Failure:
                  # This should not be happened, because all Futures should be
                  # finished, and `Failure` processed when Future is finished.
                  ApiNodeResponse[responseType](
                    node: pnode,
                    data: ApiResponse[responseType].err("Unexpected error")
                  )
          res.add(apiResponse)
        res

    ApiResponseSeq[responseType](status: status, data: responses)

template firstSuccessSequential*(
           vc: ValidatorClientRef,
           responseType: typedesc,
           timeout: Duration,
           statuses: set[RestBeaconNodeStatus],
           roles: set[BeaconNodeRole],
           body: untyped,
           handlers: untyped
         ): untyped =
  doAssert(timeout != ZeroDuration)
  var
    it {.inject.}: RestClientRef
    iterations = 0

  var timerFut =
    if timeout != InfiniteDuration:
      sleepAsync(timeout)
    else:
      nil

  while true:
    let onlineNodes =
      try:
        if iterations == 0:
          # We are not going to wait for BNs if there some available.
          await vc.waitNodes(timerFut, statuses, roles, false)
        else:
          # We get here only, if all the requests are failed. To avoid requests
          # spam we going to wait for changes in BNs statuses.
          await vc.waitNodes(timerFut, statuses, roles, true)
        vc.filterNodes(statuses, roles)
      except CancelledError as exc:
        # waitNodes do not cancel `timoutFuture`.
        if not(isNil(timerFut)) and not(timerFut.finished()):
          await timerFut.cancelAndWait()
        raise exc

    if len(onlineNodes) == 0:
      # `onlineNodes` sequence is empty only if operation timeout exceeded.
      break

    if iterations != 0:
      debug "Request got failed", iterations_count = iterations

    var exitNow = false

    for node {.inject.} in onlineNodes:
      it = node.client
      var bodyFut = body

      let resOp =
        block:
          if isNil(timerFut):
            try:
              # We use `allFutures()` to keep result in `bodyFut`, but still
              # be able to check errors.
              await allFutures(bodyFut)
              ApiOperation.Success
            except CancelledError as exc:
              # `allFutures()` could not cancel Futures.
              if not(bodyFut.finished()):
                await bodyFut.cancelAndWait()
              raise exc
          else:
            try:
              discard await race(bodyFut, timerFut)
              if bodyFut.finished():
                ApiOperation.Success
              else:
                await bodyFut.cancelAndWait()
                ApiOperation.Timeout
            except CancelledError as exc:
              # `race()` could not cancel Futures.
              var pending: seq[Future[void]]
              if not(bodyFut.finished()):
                pending.add(bodyFut.cancelAndWait())
              if not(isNil(timerFut)) and not(timerFut.finished()):
                pending.add(timerFut.cancelAndWait())
              await noCancel allFutures(pending)
              raise exc

      var handlerStatus = false
      block:
        let apiResponse {.inject.} =
          block:
            if bodyFut.finished():
              if bodyFut.failed() or bodyFut.cancelled():
                let exc = bodyFut.error
                ApiResponse[responseType].err("[" & $exc.name & "] " & $exc.msg)
              else:
                ApiResponse[responseType].ok(bodyFut.value)
            else:
              case resOp
              of ApiOperation.Interrupt:
                ApiResponse[responseType].err("Operation was interrupted")
              of ApiOperation.Timeout:
                ApiResponse[responseType].err("Operation timeout exceeded")
              of ApiOperation.Success, ApiOperation.Failure:
                # This should not be happened, because all Futures should be
                # finished, and `Failure` processed when Future is finished.
                ApiResponse[responseType].err("Unexpected error")

        handlerStatus = handlers

      if resOp == ApiOperation.Success:
        if handlerStatus:
          exitNow = true
          break
      else:
        exitNow = true
        break

    if exitNow:
      break

proc getErrorMessage*(response: RestPlainResponse): string =
  let res =
    decodeBytes(RestErrorMessage, response.data, response.contentType).valueOr:
      return "Unable to decode error response: [" & $error & "]"

  if res.stacktraces.isSome():
    res.message & ": [" & res.stacktraces.get().join("; ") & "]"
  else:
    res.message

proc unpackErrorMessage*(response: RestPlainResponse): RestIndexedErrorMessage =
  decodeBytes(RestIndexedErrorMessage, response.data,
              response.contentType).valueOr:
    let message = "Unable to decode error response: [" & $error & "]"
    return RestIndexedErrorMessage(
      code: -1,
      message: message,
      failures: default(seq[RestIndexedErrorMessageItem]))

proc getErrorMessage*(msg: RestIndexedErrorMessage): string =
  if len(msg.failures) > 0:
    msg.message & ": [" &
      msg.failures.mapIt($it.index & ":" & it.message).join("; ") & "]"
  else:
    msg.message

template handleCommunicationError(): untyped {.dirty.} =
  let failure = ApiNodeFailure.init(ApiFailure.Communication, RequestName,
    strategy, node, apiResponse.error)
  node.updateStatus(RestBeaconNodeStatus.Offline, failure)
  failures.add(failure)

template handleUnexpectedCode(): untyped {.dirty.} =
  let failure = ApiNodeFailure.init(ApiFailure.UnexpectedCode, RequestName,
    strategy, node, response.status, response.getErrorMessage())
  node.updateStatus(RestBeaconNodeStatus.UnexpectedCode, failure)
  failures.add(failure)

template handleUnexpectedData(): untyped {.dirty.} =
  let failure = ApiNodeFailure.init(ApiFailure.UnexpectedResponse, RequestName,
    strategy, node, response.status, $res.error)
  node.updateStatus(RestBeaconNodeStatus.UnexpectedResponse, failure)
  failures.add(failure)

template handleUnexpectedData(msg: untyped): untyped {.dirty.} =
  let failure = ApiNodeFailure.init(ApiFailure.UnexpectedResponse, RequestName,
    strategy, node, response.status, msg)
  node.updateStatus(RestBeaconNodeStatus.UnexpectedResponse, failure)
  failures.add(failure)

template handleOptimistic(): untyped {.dirty.} =
  let failure = ApiNodeFailure.init(ApiFailure.OptSynced, RequestName,
    strategy, node, response.status,
    "Response was sent by optimistically synced node")
  node.updateStatus(RestBeaconNodeStatus.OptSynced, failure)

template handle400(): untyped {.dirty.} =
  let failure = ApiNodeFailure.init(ApiFailure.Invalid, RequestName,
    strategy, node, response.status, response.getErrorMessage())
  node.updateStatus(RestBeaconNodeStatus.Incompatible, failure)
  failures.add(failure)

template handle400Indexed(): untyped {.dirty.} =
  let failure = ApiNodeFailure.init(ApiFailure.Invalid, RequestName,
    strategy, node, response.status,
    response.unpackErrorMessage().getErrorMessage())
  node.updateStatus(RestBeaconNodeStatus.Incompatible, failure)
  failures.add(failure)

template handle404(): untyped {.dirty.} =
  let failure = ApiNodeFailure.init(ApiFailure.NotFound, RequestName,
    strategy, node, response.status, response.getErrorMessage())
  node.updateStatus(RestBeaconNodeStatus.Incompatible, failure)
  failures.add(failure)

template handle415(): untyped {.dirty.} =
  let failure = ApiNodeFailure.init(ApiFailure.UnsupportedContentType,
    RequestName, strategy, node, response.status, response.getErrorMessage())
  node.updateStatus(RestBeaconNodeStatus.Incompatible, failure)
  failures.add(failure)

template handle500(): untyped {.dirty.} =
  let failure = ApiNodeFailure.init(ApiFailure.Internal, RequestName,
    strategy, node, response.status, response.getErrorMessage())
  node.updateStatus(RestBeaconNodeStatus.InternalError, failure)
  failures.add(failure)

template handle501(): untyped {.dirty.} =
  let failure = ApiNodeFailure.init(ApiFailure.NotImplemented, RequestName,
    strategy, node, response.status, response.getErrorMessage())
  node.updateStatus(RestBeaconNodeStatus.Incompatible, failure)
  failures.add(failure)

template handle503(): untyped {.dirty.} =
  let failure = ApiNodeFailure.init(ApiFailure.NotSynced, RequestName,
    strategy, node, response.status, response.getErrorMessage())
  node.updateStatus(RestBeaconNodeStatus.NotSynced, failure)
  failures.add(failure)

proc getProposerDutiesAs[T](
    vc: ValidatorClientRef,
    epoch: Epoch,
    strategy: ApiStrategyKind
): Future[T] {.
   async: (raises: [CancelledError, ValidatorApiError]).} =
  const RequestName = "getProposerDuties"

  let useV2 = vc.isPastGloasFork(epoch)

  var failures: seq[ApiNodeFailure]

  case strategy
  of ApiStrategyKind.First, ApiStrategyKind.Best:
    let res = vc.firstSuccessParallel(RestPlainResponse,
                                      T,
                                      vc.SlotDuration,
                                      ViableNodeStatus,
                                      {BeaconNodeRole.Duties},
                                      (if useV2:
                                         getProposerDutiesV2Plain(it, epoch)
                                       else:
                                         getProposerDutiesPlain(it, epoch))):
      if apiResponse.isErr():
        handleCommunicationError()
        ApiResponse[T].err(apiResponse.error)
      else:
        let response = apiResponse.get()
        case response.status
        of 200:
          let res = decodeBytes(T, response.data,
                                response.contentType)
          if res.isErr():
            handleUnexpectedData()
            ApiResponse[T].err($res.error)
          else:
            let data = res.get()
            if data.execution_optimistic.get(false):
              handleOptimistic()
            ApiResponse[T].ok(data)
        of 400:
          handle400()
          ApiResponse[T].err(ResponseInvalidError)
        of 500:
          handle500()
          ApiResponse[T].err(ResponseInternalError)
        of 503:
          handle503()
          ApiResponse[T].err(ResponseNoSyncError)
        else:
          handleUnexpectedCode()
          ApiResponse[T].err(ResponseUnexpectedError)

    if res.isErr():
      raise (ref ValidatorApiError)(msg: res.error, data: failures)
    return res.get()

  of ApiStrategyKind.Priority:
    vc.firstSuccessSequential(RestPlainResponse,
                              vc.SlotDuration,
                              ViableNodeStatus,
                              {BeaconNodeRole.Duties},
                              (if useV2:
                                 getProposerDutiesV2Plain(it, epoch)
                               else:
                                 getProposerDutiesPlain(it, epoch))):
      if apiResponse.isErr():
        handleCommunicationError()
        false
      else:
        let response = apiResponse.get()
        case response.status
        of 200:
          let res = decodeBytes(T, response.data,
                                response.contentType)
          if res.isOk():
            let data = res.get()
            if data.execution_optimistic.get(false):
              handleOptimistic()
            return data
          handleUnexpectedData()
          false
        of 400:
          handle400()
          false
        of 500:
          handle500()
          false
        of 503:
          handle503()
          false
        else:
          handleUnexpectedCode()
          false

    raise (ref ValidatorApiError)(
      msg: "Failed to get proposer duties", data: failures)

proc getProposerDuties*(
    vc: ValidatorClientRef,
    epoch: Epoch,
    strategy: ApiStrategyKind
): Future[GetProposerDutiesResponse] {.
   async: (raises: [CancelledError, ValidatorApiError], raw: true).} =
  getProposerDutiesAs[GetProposerDutiesResponse](vc, epoch, strategy)

proc getPqProposerDuties*(
    vc: ValidatorClientRef,
    epoch: Epoch,
    strategy: ApiStrategyKind
): Future[GetPqProposerDutiesResponse] {.
   async: (raises: [CancelledError, ValidatorApiError], raw: true).} =
  ## `getProposerDuties` for an epoch of the PQ fork, whose duties name the
  ## validators by XMSS public key
  getProposerDutiesAs[GetPqProposerDutiesResponse](vc, epoch, strategy)

proc getAttesterDutiesAs[T](
    vc: ValidatorClientRef,
    epoch: Epoch,
    validators: seq[ValidatorIndex],
    strategy: ApiStrategyKind
): Future[T] {.
   async: (raises: [CancelledError, ValidatorApiError]).} =
  const RequestName = "getAttesterDuties"

  var failures: seq[ApiNodeFailure]

  case strategy
  of ApiStrategyKind.First, ApiStrategyKind.Best:
    let res = vc.firstSuccessParallel(RestPlainResponse,
                                      T,
                                      vc.SlotDuration,
                                      ViableNodeStatus,
                                      {BeaconNodeRole.Duties},
                                      getAttesterDutiesPlain(it, epoch,
                                                             validators)):
      if apiResponse.isErr():
        handleCommunicationError()
        ApiResponse[T].err(apiResponse.error)
      else:
        let response = apiResponse.get()
        case response.status
        of 200:
          let res = decodeBytes(T, response.data,
                                response.contentType)
          if res.isErr():
            handleUnexpectedData()
            ApiResponse[T].err($res.error)
          else:
            let data = res.get()
            if data.execution_optimistic.get(false):
              handleOptimistic()
            ApiResponse[T].ok(data)
        of 400:
          handle400()
          ApiResponse[T].err(ResponseInvalidError)
        of 500:
          handle500()
          ApiResponse[T].err(ResponseInternalError)
        of 503:
          handle503()
          ApiResponse[T].err(ResponseNoSyncError)
        else:
          handleUnexpectedCode()
          ApiResponse[T].err(ResponseUnexpectedError)

    if res.isErr():
      raise (ref ValidatorApiError)(msg: res.error, data: failures)
    return res.get()

  of ApiStrategyKind.Priority:
    vc.firstSuccessSequential(RestPlainResponse,
                              vc.SlotDuration,
                              ViableNodeStatus,
                              {BeaconNodeRole.Duties},
                              getAttesterDutiesPlain(it, epoch, validators)):
      if apiResponse.isErr():
        handleCommunicationError()
        false
      else:
        let response = apiResponse.get()
        case response.status
        of 200:
          let res = decodeBytes(T, response.data,
                                response.contentType)
          if res.isOk():
            let data = res.get()
            if data.execution_optimistic.get(false):
              handleOptimistic()
            return data
          handleUnexpectedData()
          false
        of 400:
          handle400()
          false
        of 500:
          handle500()
          false
        of 503:
          handle503()
          false
        else:
          handleUnexpectedCode()
          false

    raise (ref ValidatorApiError)(
      msg: "Failed to get attester duties", data: failures)

proc getAttesterDuties*(
    vc: ValidatorClientRef,
    epoch: Epoch,
    validators: seq[ValidatorIndex],
    strategy: ApiStrategyKind
): Future[GetAttesterDutiesResponse] {.
   async: (raises: [CancelledError, ValidatorApiError], raw: true).} =
  getAttesterDutiesAs[GetAttesterDutiesResponse](
    vc, epoch, validators, strategy)

proc getPqAttesterDuties*(
    vc: ValidatorClientRef,
    epoch: Epoch,
    validators: seq[ValidatorIndex],
    strategy: ApiStrategyKind
): Future[GetPqAttesterDutiesResponse] {.
   async: (raises: [CancelledError, ValidatorApiError], raw: true).} =
  ## `getAttesterDuties` for an epoch of the PQ fork, whose duties name the
  ## validators by XMSS public key
  getAttesterDutiesAs[GetPqAttesterDutiesResponse](
    vc, epoch, validators, strategy)

proc getPtcDutiesAs[T](
    vc: ValidatorClientRef,
    epoch: Epoch,
    validators: seq[ValidatorIndex],
    strategy: ApiStrategyKind
): Future[T] {.
   async: (raises: [CancelledError, ValidatorApiError]).} =
  const RequestName = "getPtcDuties"

  var failures: seq[ApiNodeFailure]

  case strategy
  of ApiStrategyKind.First, ApiStrategyKind.Best:
    let res = vc.firstSuccessParallel(RestPlainResponse,
                                      T,
                                      vc.SlotDuration,
                                      ViableNodeStatus,
                                      {BeaconNodeRole.Duties},
                                      getPtcDutiesPlain(it, epoch,
                                                        validators)):
      if apiResponse.isErr():
        handleCommunicationError()
        ApiResponse[T].err(apiResponse.error)
      else:
        let response = apiResponse.get()
        case response.status
        of 200:
          let res = decodeBytes(T, response.data,
                                response.contentType)
          if res.isErr():
            handleUnexpectedData()
            ApiResponse[T].err($res.error)
          else:
            let data = res.get()
            if data.execution_optimistic.get(false):
              handleOptimistic()
            ApiResponse[T].ok(data)
        of 400:
          handle400()
          ApiResponse[T].err(ResponseInvalidError)
        of 500:
          handle500()
          ApiResponse[T].err(ResponseInternalError)
        of 503:
          handle503()
          ApiResponse[T].err(ResponseNoSyncError)
        else:
          handleUnexpectedCode()
          ApiResponse[T].err(ResponseUnexpectedError)

    if res.isErr():
      raise (ref ValidatorApiError)(msg: res.error, data: failures)
    return res.get()

  of ApiStrategyKind.Priority:
    vc.firstSuccessSequential(RestPlainResponse,
                              vc.SlotDuration,
                              ViableNodeStatus,
                              {BeaconNodeRole.Duties},
                              getPtcDutiesPlain(it, epoch, validators)):
      if apiResponse.isErr():
        handleCommunicationError()
        false
      else:
        let response = apiResponse.get()
        case response.status
        of 200:
          let res = decodeBytes(T, response.data,
                                response.contentType)
          if res.isOk():
            let data = res.get()
            if data.execution_optimistic.get(false):
              handleOptimistic()
            return data
          handleUnexpectedData()
          false
        of 400:
          handle400()
          false
        of 500:
          handle500()
          false
        of 503:
          handle503()
          false
        else:
          handleUnexpectedCode()
          false

    raise (ref ValidatorApiError)(
      msg: "Failed to get ptc duties", data: failures)

proc getPtcDuties*(
    vc: ValidatorClientRef,
    epoch: Epoch,
    validators: seq[ValidatorIndex],
    strategy: ApiStrategyKind
): Future[GetPtcDutiesResponse] {.
   async: (raises: [CancelledError, ValidatorApiError], raw: true).} =
  getPtcDutiesAs[GetPtcDutiesResponse](
    vc, epoch, validators, strategy)

proc getPqPtcDuties*(
    vc: ValidatorClientRef,
    epoch: Epoch,
    validators: seq[ValidatorIndex],
    strategy: ApiStrategyKind
): Future[GetPqPtcDutiesResponse] {.
   async: (raises: [CancelledError, ValidatorApiError], raw: true).} =
  ## `getPtcDuties` for an epoch of the PQ fork, whose duties name the
  ## validators by XMSS public key
  getPtcDutiesAs[GetPqPtcDutiesResponse](
    vc, epoch, validators, strategy)

proc getSyncCommitteeDuties*(
    vc: ValidatorClientRef,
    epoch: Epoch,
    validators: seq[ValidatorIndex],
    strategy: ApiStrategyKind
): Future[GetSyncCommitteeDutiesResponse] {.
   async: (raises: [CancelledError, ValidatorApiError]).} =
  const RequestName = "getSyncCommitteeDuties"

  var failures: seq[ApiNodeFailure]

  case strategy
  of ApiStrategyKind.First, ApiStrategyKind.Best:
    let res = vc.firstSuccessParallel(
      RestPlainResponse,
      GetSyncCommitteeDutiesResponse,
      vc.SlotDuration,
      ViableNodeStatus,
      {BeaconNodeRole.Duties},
      getSyncCommitteeDutiesPlain(it, epoch, validators)):
      if apiResponse.isErr():
        handleCommunicationError()
        ApiResponse[GetSyncCommitteeDutiesResponse].err(apiResponse.error)
      else:
        let response = apiResponse.get()
        case response.status
        of 200:
          let res = decodeBytes(GetSyncCommitteeDutiesResponse, response.data,
                                response.contentType)
          if res.isErr():
            handleUnexpectedData()
            ApiResponse[GetSyncCommitteeDutiesResponse].err($res.error)
          else:
            let data = res.get()
            if data.execution_optimistic.get(false):
              handleOptimistic()
            ApiResponse[GetSyncCommitteeDutiesResponse].ok(data)
        of 400:
          handle400()
          ApiResponse[GetSyncCommitteeDutiesResponse].err(ResponseInvalidError)
        of 500:
          handle500()
          ApiResponse[GetSyncCommitteeDutiesResponse].err(ResponseInternalError)
        of 503:
          handle503()
          ApiResponse[GetSyncCommitteeDutiesResponse].err(ResponseNoSyncError)
        else:
          handleUnexpectedCode()
          ApiResponse[GetSyncCommitteeDutiesResponse].err(
            ResponseUnexpectedError)

    if res.isErr():
      raise (ref ValidatorApiError)(msg: res.error, data: failures)
    return res.get()

  of ApiStrategyKind.Priority:
    vc.firstSuccessSequential(
      RestPlainResponse,
      vc.SlotDuration,
      ViableNodeStatus,
      {BeaconNodeRole.Duties},
      getSyncCommitteeDutiesPlain(it, epoch, validators)):
      if apiResponse.isErr():
        handleCommunicationError()
        false
      else:
        let response = apiResponse.get()
        case response.status
        of 200:
          let res = decodeBytes(GetSyncCommitteeDutiesResponse, response.data,
                                response.contentType)
          if res.isOk():
            let data = res.get()
            if data.execution_optimistic.get(false):
              handleOptimistic()
            return data
          handleUnexpectedData()
          false
        of 400:
          handle400()
          false
        of 500:
          handle500()
          false
        of 503:
          handle503()
          false
        else:
          handleUnexpectedCode()
          false

    raise (ref ValidatorApiError)(
      msg: "Failed to get sync committee duties", data: failures)

proc getForkSchedule*(
    vc: ValidatorClientRef
): Future[seq[Fork]] {.async: (raises: [CancelledError]).} =
  const RequestName = "getForkSchedule"

  let
    resp = vc.onceToAll(RestPlainResponse,
                        vc.SlotDuration,
                        ViableNodeStatus,
                        {BeaconNodeRole.Duties},
                        getForkSchedulePlain(it))
  case resp.status
  of ApiOperation.Timeout:
    debug "Unable to obtain fork schedule in time", timeout = vc.SlotDuration
    default(seq[Fork])
  of ApiOperation.Interrupt:
    debug "Fork schedule request was interrupted"
    default(seq[Fork])
  of ApiOperation.Failure:
    debug "Unexpected error happened while trying to get fork schedule"
    default(seq[Fork])
  of ApiOperation.Success:
    var
      biggestForkSchedule: seq[Fork]
      biggestNode: BeaconNodeServerRef
    for apiResponse in resp.data:
      if apiResponse.data.isErr():
        debug "Unable to get fork schedule",
              endpoint = apiResponse.node, reason = apiResponse.data.error
      else:
        let response = apiResponse.data.get()
        case response.status
        of 200:
          let schedule = decodeBytes(GetForkScheduleResponse, response.data,
                                     response.contentType).valueOr:
            let failure = ApiNodeFailure.init(
              ApiFailure.UnexpectedResponse, RequestName,
              apiResponse.node, response.status, $error)
            debug ResponseDecodeError, reason = getFailureReason(failure)
            apiResponse.node.updateStatus(
              RestBeaconNodeStatus.Incompatible, failure)
            continue

          if len(schedule.data) > len(biggestForkSchedule):
            if biggestForkSchedule notin schedule.data:
              let failure = ApiNodeFailure.init(
                ApiFailure.UnexpectedResponse, RequestName,
                apiResponse.node, response.status, "Incompatible fork schedule")
              debug "Incompatible fork schedule", endpoint = biggestNode
              biggestNode.updateStatus(
                RestBeaconNodeStatus.Incompatible, failure)
            biggestForkSchedule = schedule.data
            biggestNode = apiResponse.node
          else:
            if schedule.data notin biggestForkSchedule:
              let failure = ApiNodeFailure.init(
                ApiFailure.UnexpectedResponse, RequestName,
                apiResponse.node, response.status, "Incompatible fork schedule")
              debug "Incompatible fork schedule", endpoint = apiResponse.node
              apiResponse.node.updateStatus(
                RestBeaconNodeStatus.Incompatible, failure)
              continue
        of 500:
          let failure =
            ApiNodeFailure.init(ApiFailure.Internal, RequestName,
              apiResponse.node, response.status, response.getErrorMessage())
          apiResponse.node.updateStatus(
            RestBeaconNodeStatus.InternalError, failure)
          continue
        else:
          let failure =
            ApiNodeFailure.init(ApiFailure.UnexpectedCode, RequestName,
              apiResponse.node, response.status, response.getErrorMessage())
          debug ResponseUnexpectedError, reason = getFailureReason(failure)
          apiResponse.node.updateStatus(
            RestBeaconNodeStatus.Incompatible, failure)
          continue

    biggestForkSchedule

proc getHeadBlockRoot*(
    vc: ValidatorClientRef,
    strategy: ApiStrategyKind
): Future[DataOptimisticObject[RestRoot]] {.
   async: (raises: [CancelledError, ValidatorApiError]).} =
  const RequestName = "getHeadBlockRoot"

  var failures: seq[ApiNodeFailure]

  let blockIdent = BlockIdent.init(BlockIdentType.Head)

  case strategy
  of ApiStrategyKind.First:
    let res = vc.firstSuccessParallel(RestPlainResponse,
                                      GetBlockRootResponse,
                                      vc.SlotDuration,
                                      ViableNodeStatus,
                                      {BeaconNodeRole.SyncCommitteeData},
                                      getBlockRootPlain(it, blockIdent)):
      if apiResponse.isErr():
        handleCommunicationError()
        ApiResponse[GetBlockRootResponse].err(apiResponse.error)
      else:
        let response = apiResponse.get()
        case response.status
        of 200:
          let res = decodeBytes(GetBlockRootResponse, response.data,
                                response.contentType)
          if res.isErr():
            handleUnexpectedData()
            ApiResponse[GetBlockRootResponse].err($res.error)
          else:
            let data = res.get()
            if data.execution_optimistic.get(false):
              handleOptimistic()
              failures.add(failure)
              ApiResponse[GetBlockRootResponse].err(ResponseECNotInSyncError)
            else:
              ApiResponse[GetBlockRootResponse].ok(data)
        of 400:
          handle400()
          ApiResponse[GetBlockRootResponse].err(ResponseInvalidError)
        of 404:
          handle404()
          ApiResponse[GetBlockRootResponse].err(ResponseNotFoundError)
        of 500:
          handle500()
          ApiResponse[GetBlockRootResponse].err(ResponseInternalError)
        else:
          handleUnexpectedCode()
          ApiResponse[GetBlockRootResponse].err(ResponseUnexpectedError)

    if res.isErr():
      raise (ref ValidatorApiError)(msg: res.error, data: failures)
    return res.get()

  of ApiStrategyKind.Best:
    let res = vc.bestSuccess(
      RestPlainResponse,
      GetBlockRootResponse,
      float64,
      vc.SlotDurationSoft,
      vc.SlotDuration,
      ViableNodeStatus,
      {BeaconNodeRole.SyncCommitteeData},
      getBlockRootPlain(it, blockIdent),
      getSyncCommitteeMessageDataScore(vc, itresponse)):
      if apiResponse.isErr():
        handleCommunicationError()
        ApiResponse[GetBlockRootResponse].err(apiResponse.error)
      else:
        let response = apiResponse.get()
        case response.status
        of 200:
          let res = decodeBytes(GetBlockRootResponse, response.data,
                                response.contentType)
          if res.isErr():
            handleUnexpectedData()
            ApiResponse[GetBlockRootResponse].err($res.error)
          else:
            let data = res.get()
            if data.execution_optimistic.get(false):
              handleOptimistic()
              failures.add(failure)
              ApiResponse[GetBlockRootResponse].err(ResponseECNotInSyncError)
            else:
              ApiResponse[GetBlockRootResponse].ok(data)
        of 400:
          handle400()
          ApiResponse[GetBlockRootResponse].err(ResponseInvalidError)
        of 404:
          handle404()
          ApiResponse[GetBlockRootResponse].err(ResponseNotFoundError)
        of 500:
          handle500()
          ApiResponse[GetBlockRootResponse].err(ResponseInternalError)
        else:
          handleUnexpectedCode()
          ApiResponse[GetBlockRootResponse].err(ResponseUnexpectedError)

    if res.isErr():
      raise (ref ValidatorApiError)(msg: res.error, data: failures)
    return res.get()

  of ApiStrategyKind.Priority:
    vc.firstSuccessSequential(RestPlainResponse, #RestResponse[GetBlockRootResponse],
                              vc.SlotDuration,
                              ViableNodeStatus,
                              {BeaconNodeRole.SyncCommitteeData},
                              getBlockRootPlain(it, blockIdent)):
      if apiResponse.isErr():
        handleCommunicationError()
        false
      else:
        let response = apiResponse.get()
        case response.status
        of 200:
          let res = decodeBytes(GetBlockRootResponse, response.data,
                                response.contentType)
          if res.isErr():
            handleUnexpectedData()
            false
          else:
            let data = res.get()
            if data.execution_optimistic.get(false):
              handleOptimistic()
              failures.add(failure)
              false
            else:
              return data
        of 400:
          handle400()
          false
        of 404:
          handle404()
          false
        of 500:
          handle500()
          false
        else:
          handleUnexpectedCode()
          false

    raise (ref ValidatorApiError)(
      msg: "Failed to get head block root", data: failures)

proc postValidators*(
    vc: ValidatorClientRef,
    id: seq[ValidatorIdent],
    strategy: ApiStrategyKind
): Future[seq[RestValidator]] {.
   async: (raises: [CancelledError, ValidatorApiError]).} =
  const RequestName = "postStateValidators"

  let
    stateIdent = StateIdent.init(StateIdentType.Head)
    request = RestValidatorRequest(
      ids: Opt.some(id), status: Opt.some({
        ValidatorFilterKind.ActiveOngoing, ValidatorFilterKind.ActiveExiting,
        ValidatorFilterKind.ActiveSlashed}))

  var failures: seq[ApiNodeFailure]

  case strategy
  of ApiStrategyKind.First, ApiStrategyKind.Best:
    let res = vc.firstSuccessParallel(
      RestPlainResponse,
      GetStateValidatorsResponse,
      vc.SlotDuration,
      ViableNodeStatus,
      {BeaconNodeRole.Duties},
      postStateValidatorsPlain(it, stateIdent, request)):
      if apiResponse.isErr():
        handleCommunicationError()
        ApiResponse[GetStateValidatorsResponse].err(apiResponse.error)
      else:
        let response = apiResponse.get()
        case response.status
        of 200:
          let res = decodeBytes(GetStateValidatorsResponse, response.data,
                                response.contentType)
          if res.isErr():
            handleUnexpectedData()
            ApiResponse[GetStateValidatorsResponse].err($res.error)
          else:
            let data = res.get()
            if data.execution_optimistic.get(false):
              handleOptimistic()
            ApiResponse[GetStateValidatorsResponse].ok(data)
        of 400:
          handle400()
          ApiResponse[GetStateValidatorsResponse].err(ResponseInvalidError)
        of 404:
          handle404()
          ApiResponse[GetStateValidatorsResponse].err(ResponseNotFoundError)
        of 500:
          handle500()
          ApiResponse[GetStateValidatorsResponse].err(ResponseInternalError)
        else:
          handleUnexpectedCode()
          ApiResponse[GetStateValidatorsResponse].err(ResponseUnexpectedError)

    if res.isErr():
      raise (ref ValidatorApiError)(msg: res.error, data: failures)
    return res.get().data

  of ApiStrategyKind.Priority:
    vc.firstSuccessSequential(RestPlainResponse,
                              vc.SlotDuration,
                              ViableNodeStatus,
                              {BeaconNodeRole.Duties},
                              postStateValidatorsPlain(
                                it, stateIdent, request)):
      if apiResponse.isErr():
        handleCommunicationError()
        false
      else:
        let response = apiResponse.get()
        case response.status
        of 200:
          let res = decodeBytes(GetStateValidatorsResponse, response.data,
                                response.contentType)
          if res.isOk():
            let data = res.get()
            if data.execution_optimistic.get(false):
              handleOptimistic()
            return data.data
          handleUnexpectedData()
          false
        of 400:
          handle400()
          false
        of 404:
          handle404()
          false
        of 500:
          handle500()
          false
        else:
          handleUnexpectedCode()
          false

    raise (ref ValidatorApiError)(
      msg: "Failed to get state's validators", data: failures)

proc getValidators*(
    vc: ValidatorClientRef,
    id: seq[ValidatorIdent],
    strategy: ApiStrategyKind
): Future[seq[RestValidator]] {.
   async: (raises: [CancelledError, ValidatorApiError]).} =
  const RequestName = "getStateValidators"

  let stateIdent = StateIdent.init(StateIdentType.Head)

  var failures: seq[ApiNodeFailure]

  case strategy
  of ApiStrategyKind.First, ApiStrategyKind.Best:
    let res = vc.firstSuccessParallel(
      RestPlainResponse,
      GetStateValidatorsResponse,
      vc.SlotDuration,
      ViableNodeStatus,
      {BeaconNodeRole.Duties},
      getStateValidatorsPlain(it, stateIdent, id)):
      if apiResponse.isErr():
        handleCommunicationError()
        ApiResponse[GetStateValidatorsResponse].err(apiResponse.error)
      else:
        let response = apiResponse.get()
        case response.status
        of 200:
          let res = decodeBytes(GetStateValidatorsResponse, response.data,
                                response.contentType)
          if res.isErr():
            handleUnexpectedData()
            ApiResponse[GetStateValidatorsResponse].err($res.error)
          else:
            let data = res.get()
            if data.execution_optimistic.get(false):
              handleOptimistic()
            ApiResponse[GetStateValidatorsResponse].ok(data)
        of 400:
          handle400()
          ApiResponse[GetStateValidatorsResponse].err(ResponseInvalidError)
        of 404:
          handle404()
          ApiResponse[GetStateValidatorsResponse].err(ResponseNotFoundError)
        of 500:
          handle500()
          ApiResponse[GetStateValidatorsResponse].err(ResponseInternalError)
        else:
          handleUnexpectedCode()
          ApiResponse[GetStateValidatorsResponse].err(ResponseUnexpectedError)

    if res.isErr():
      raise (ref ValidatorApiError)(msg: res.error, data: failures)
    return res.get().data

  of ApiStrategyKind.Priority:
    vc.firstSuccessSequential(RestPlainResponse,
                              vc.SlotDuration,
                              ViableNodeStatus,
                              {BeaconNodeRole.Duties},
                              getStateValidatorsPlain(it, stateIdent, id)):
      if apiResponse.isErr():
        handleCommunicationError()
        false
      else:
        let response = apiResponse.get()
        case response.status
        of 200:
          let res = decodeBytes(GetStateValidatorsResponse, response.data,
                                response.contentType)
          if res.isOk():
            let data = res.get()
            if data.execution_optimistic.get(false):
              handleOptimistic()
            return data.data
          handleUnexpectedData()
          false
        of 400:
          handle400()
          false
        of 404:
          handle404()
          false
        of 500:
          handle500()
          false
        else:
          handleUnexpectedCode()
          false

    raise (ref ValidatorApiError)(
      msg: "Failed to get state's validators", data: failures)

proc getPqValidator*(
    vc: ValidatorClientRef,
    id: ValidatorIdent,
    strategy: ApiStrategyKind
): Future[Opt[RestPqValidator]] {.
   async: (raises: [CancelledError, ValidatorApiError]).} =
  ## The validator ``id``, an XMSS public key or an index, of the head state
  ## of a PQ chain; `none` when it is not in the registry.
  const RequestName = "getStateValidator"

  let stateIdent = StateIdent.init(StateIdentType.Head)

  var failures: seq[ApiNodeFailure]

  case strategy
  of ApiStrategyKind.First, ApiStrategyKind.Best:
    let res = vc.firstSuccessParallel(
      RestPlainResponse,
      Opt[RestPqValidator],
      vc.SlotDuration,
      ViableNodeStatus,
      {BeaconNodeRole.Duties},
      getStateValidatorPlain(it, stateIdent, id)):
      if apiResponse.isErr():
        handleCommunicationError()
        ApiResponse[Opt[RestPqValidator]].err(apiResponse.error)
      else:
        let response = apiResponse.get()
        case response.status
        of 200:
          let res = decodeBytes(GetPqStateValidatorResponse, response.data,
                                response.contentType)
          if res.isErr():
            handleUnexpectedData()
            ApiResponse[Opt[RestPqValidator]].err($res.error)
          else:
            ApiResponse[Opt[RestPqValidator]].ok(Opt.some(res.get().data))
        of 400:
          handle400()
          ApiResponse[Opt[RestPqValidator]].err(ResponseInvalidError)
        of 404:
          ApiResponse[Opt[RestPqValidator]].ok(Opt.none(RestPqValidator))
        of 500:
          handle500()
          ApiResponse[Opt[RestPqValidator]].err(ResponseInternalError)
        else:
          handleUnexpectedCode()
          ApiResponse[Opt[RestPqValidator]].err(ResponseUnexpectedError)

    if res.isErr():
      raise (ref ValidatorApiError)(msg: res.error, data: failures)
    return res.get()

  of ApiStrategyKind.Priority:
    vc.firstSuccessSequential(
      RestPlainResponse,
      vc.SlotDuration,
      ViableNodeStatus,
      {BeaconNodeRole.Duties},
      getStateValidatorPlain(it, stateIdent, id)):
      if apiResponse.isErr():
        handleCommunicationError()
        false
      else:
        let response = apiResponse.get()
        case response.status
        of 200:
          let res = decodeBytes(GetPqStateValidatorResponse, response.data,
                                response.contentType)
          if res.isOk():
            return Opt.some(res.get().data)
          handleUnexpectedData()
          false
        of 400:
          handle400()
          false
        of 404:
          return Opt.none(RestPqValidator)
        of 500:
          handle500()
          false
        else:
          handleUnexpectedCode()
          false

    raise (ref ValidatorApiError)(
      msg: "Failed to get validator's information", data: failures)

proc produceAttestationData*(
    vc: ValidatorClientRef,
    slot: Slot,
    committee_index: CommitteeIndex,
    strategy: ApiStrategyKind
): Future[AttestationData] {.
   async: (raises: [CancelledError, ValidatorApiError]).} =
  const RequestName = "produceAttestationData"

  var failures: seq[ApiNodeFailure]

  case strategy
  of ApiStrategyKind.First:
    let res = vc.firstSuccessParallel(
      RestPlainResponse,
      ProduceAttestationDataResponse,
      vc.AttestationToAggregationDuration,
      ViableNodeStatus,
      {BeaconNodeRole.AttestationData},
      produceAttestationDataPlain(it, slot, committee_index)):
      if apiResponse.isErr():
        handleCommunicationError()
        ApiResponse[ProduceAttestationDataResponse].err(apiResponse.error)
      else:
        let response = apiResponse.get()
        case response.status
        of 200:
          let res = decodeBytes(ProduceAttestationDataResponse, response.data,
                                response.contentType)
          if res.isErr():
            handleUnexpectedData()
            ApiResponse[ProduceAttestationDataResponse].err($res.error)
          else:
            ApiResponse[ProduceAttestationDataResponse].ok(res.get())
        of 400:
          handle400()
          ApiResponse[ProduceAttestationDataResponse].err(ResponseInvalidError)
        of 500:
          handle500()
          ApiResponse[ProduceAttestationDataResponse].err(ResponseInternalError)
        of 503:
          handle503()
          ApiResponse[ProduceAttestationDataResponse].err(
            ResponseNoSyncError)
        else:
          handleUnexpectedCode()
          ApiResponse[ProduceAttestationDataResponse].err(
            ResponseUnexpectedError)

    if res.isErr():
      raise (ref ValidatorApiError)(msg: res.error, data: failures)
    return res.get().data

  of ApiStrategyKind.Best:
    let res = vc.bestSuccess(
      RestPlainResponse,
      ProduceAttestationDataResponse,
      float64,
      vc.AttestationToAggregationDurationSoft,
      vc.AttestationToAggregationDuration,
      ViableNodeStatus,
      {BeaconNodeRole.AttestationData},
      produceAttestationDataPlain(it, slot, committee_index),
      getAttestationDataScore(vc, itresponse)):
      if apiResponse.isErr():
        handleCommunicationError()
        ApiResponse[ProduceAttestationDataResponse].err(apiResponse.error)
      else:
        let response = apiResponse.get()
        case response.status
        of 200:
          let res = decodeBytes(ProduceAttestationDataResponse, response.data,
                                response.contentType)
          if res.isErr():
            handleUnexpectedData()
            ApiResponse[ProduceAttestationDataResponse].err($res.error)
          else:
            ApiResponse[ProduceAttestationDataResponse].ok(res.get())
        of 400:
          handle400()
          ApiResponse[ProduceAttestationDataResponse].err(ResponseInvalidError)
        of 500:
          handle500()
          ApiResponse[ProduceAttestationDataResponse].err(ResponseInternalError)
        of 503:
          handle503()
          ApiResponse[ProduceAttestationDataResponse].err(
            ResponseNoSyncError)
        else:
          handleUnexpectedCode()
          ApiResponse[ProduceAttestationDataResponse].err(
            ResponseUnexpectedError)
    if res.isErr():
      raise (ref ValidatorApiError)(msg: res.error, data: failures)
    return res.get().data

  of ApiStrategyKind.Priority:
    vc.firstSuccessSequential(
      RestPlainResponse,
      vc.AttestationToAggregationDuration,
      ViableNodeStatus,
      {BeaconNodeRole.AttestationData},
      produceAttestationDataPlain(it, slot, committee_index)):

      if apiResponse.isErr():
        handleCommunicationError()
        false
      else:
        let response = apiResponse.get()
        case response.status
        of 200:
          let res = decodeBytes(ProduceAttestationDataResponse, response.data,
                                response.contentType)
          if res.isOk(): return res.get().data

          handleUnexpectedData()
          false
        of 400:
          handle400()
          false
        of 500:
          handle500()
          false
        of 503:
          handle503()
          false
        else:
          handleUnexpectedCode()
          false

    raise (ref ValidatorApiError)(
      msg: "Failed to produce attestation data", data: failures)

proc producePayloadAttestationData*(
    vc: ValidatorClientRef,
    slot: Slot,
    strategy: ApiStrategyKind
): Future[Opt[PayloadAttestationData]] {.
   async: (raises: [CancelledError, ValidatorApiError]).} =
  const RequestName = "producePayloadAttestationData"

  var failures: seq[ApiNodeFailure]

  case strategy
  of ApiStrategyKind.First:
    let res = vc.firstSuccessParallel(
      RestPlainResponse,
      Opt[PayloadAttestationData],
      vc.SlotDuration,
      ViableNodeStatus,
      {BeaconNodeRole.PayloadAttestationData},
      producePayloadAttestationDataPlain(it, slot)):
      if apiResponse.isErr():
        handleCommunicationError()
        ApiResponse[Opt[PayloadAttestationData]].err(
          apiResponse.error)
      else:
        let response = apiResponse.get()
        case response.status
        of 200:
          let res = decodeBytes(ProducePayloadAttestationDataResponse,
                                response.data, response.contentType)
          if res.isErr():
            handleUnexpectedData()
            ApiResponse[Opt[PayloadAttestationData]].err($res.error)
          else:
            ApiResponse[Opt[PayloadAttestationData]].ok(
              Opt.some(res.get().data))
        of 204:
          ApiResponse[Opt[PayloadAttestationData]].ok(
            Opt.none(PayloadAttestationData))
        of 400:
          handle400()
          ApiResponse[Opt[PayloadAttestationData]].err(
            ResponseInvalidError)
        of 406:
          # 406 (Not Acceptable) is handled like 415 here, because
          # they are both content-negotiation mismatches.
          handle415()
          ApiResponse[Opt[PayloadAttestationData]].err(
            ResponseContentTypeError)
        of 500:
          handle500()
          ApiResponse[Opt[PayloadAttestationData]].err(
            ResponseInternalError)
        of 503:
          handle503()
          ApiResponse[Opt[PayloadAttestationData]].err(
            ResponseNoSyncError)
        else:
          handleUnexpectedCode()
          ApiResponse[Opt[PayloadAttestationData]].err(
            ResponseUnexpectedError)
    if res.isErr():
      raise(ref ValidatorApiError)(msg: res.error, data: failures)
    return res.get()

  of ApiStrategyKind.Best:
    let res = vc.bestSuccess(
      RestPlainResponse,
      Opt[PayloadAttestationData],
      float64,
      vc.PayloadAttestationToSlotEndDurationSoft,
      vc.PayloadAttestationToSlotEndDuration,
      ViableNodeStatus,
      {BeaconNodeRole.PayloadAttestationData},
      producePayloadAttestationDataPlain(it, slot),
      getPayloadAttestationDataScore(vc, itresponse)):
      if apiResponse.isErr():
        handleCommunicationError()
        ApiResponse[Opt[PayloadAttestationData]].err(
          apiResponse.error)
      else:
        let response = apiResponse.get()
        case response.status
        of 200:
          let res = decodeBytes(ProducePayloadAttestationDataResponse,
                                response.data, response.contentType)
          if res.isErr():
            handleUnexpectedData()
            ApiResponse[Opt[PayloadAttestationData]].err($res.error)
          else:
            ApiResponse[Opt[PayloadAttestationData]].ok(
              Opt.some(res.get().data))
        of 204:
          ApiResponse[Opt[PayloadAttestationData]].ok(
            Opt.none(PayloadAttestationData))
        of 400:
          handle400()
          ApiResponse[Opt[PayloadAttestationData]].err(
            ResponseInvalidError)
        of 406:
          handle415()
          ApiResponse[Opt[PayloadAttestationData]].err(
            ResponseContentTypeError)
        of 500:
          handle500()
          ApiResponse[Opt[PayloadAttestationData]].err(
            ResponseInternalError)
        of 503:
          handle503()
          ApiResponse[Opt[PayloadAttestationData]].err(
            ResponseNoSyncError)
        else:
          handleUnexpectedCode()
          ApiResponse[Opt[PayloadAttestationData]].err(
            ResponseUnexpectedError)
    if res.isErr():
      raise(ref ValidatorApiError)(msg: res.error, data: failures)
    return res.get()

  of ApiStrategyKind.Priority:
    vc.firstSuccessSequential(
      RestPlainResponse,
      vc.SlotDuration,
      ViableNodeStatus,
      {BeaconNodeRole.PayloadAttestationData},
      producePayloadAttestationDataPlain(it, slot)):

      if apiResponse.isErr():
        handleCommunicationError()
        false
      else:
        let response = apiResponse.get()
        case response.status
        of 200:
          let res = decodeBytes(ProducePayloadAttestationDataResponse,
                                response.data, response.contentType)
          if res.isOk(): return Opt.some(res.get().data)

          handleUnexpectedData()
          false
        of 204:
          return Opt.none(PayloadAttestationData)
        of 400:
          handle400()
          false
        of 406:
          # 406 (Not Acceptable) is handled like 415 here, because
          # they are both content-negotiation mismatches.
          handle415()
          false
        of 500:
          handle500()
          false
        of 503:
          handle503()
          false
        else:
          handleUnexpectedCode()
          false

  raise (ref ValidatorApiError)(
    msg: "Failed to produce payload attestation data", data: failures)

proc submitPoolAttestationsV2*(
    vc: ValidatorClientRef,
    data: seq[ForkyAttestation],
    fork: ConsensusFork,
    strategy: ApiStrategyKind
): Future[bool] {.async: (raises: [CancelledError, ValidatorApiError]).} =
  const
    RequestName = "submitPoolAttestationsV2"

  var failures: seq[ApiNodeFailure]

  case strategy
  of ApiStrategyKind.First, ApiStrategyKind.Best:
    let res = vc.firstSuccessParallel(RestPlainResponse,
                                      bool,
                                      vc.SlotDuration,
                                      ViableNodeStatus,
                                      {BeaconNodeRole.AttestationPublish},
                                      submitPoolAttestationsV2(it, fork, data)):
      if apiResponse.isErr():
        handleCommunicationError()
        ApiResponse[bool].err(apiResponse.error)
      else:
        let response = apiResponse.get()
        case response.status
        of 200:
          ApiResponse[bool].ok(true)
        of 400:
          handle400Indexed()
          ApiResponse[bool].err(ResponseInvalidError)
        of 500:
          handle500()
          ApiResponse[bool].err(ResponseInternalError)
        else:
          handleUnexpectedCode()
          ApiResponse[bool].err(ResponseUnexpectedError)

    if res.isErr():
      raise (ref ValidatorApiError)(msg: res.error, data: failures)
    return res.get()

  of ApiStrategyKind.Priority:
    vc.firstSuccessSequential(RestPlainResponse,
                              vc.SlotDuration,
                              ViableNodeStatus,
                              {BeaconNodeRole.AttestationPublish},
                              submitPoolAttestationsV2(it, fork, data)):
      if apiResponse.isErr():
        handleCommunicationError()
        false
      else:
        let response = apiResponse.get()
        case response.status
        of 200:
          return true
        of 400:
          handle400Indexed()
          false
        of 500:
          handle500()
          false
        else:
          handleUnexpectedCode()
          false

    raise (ref ValidatorApiError)(
      msg: "Failed to submit attestations", data: failures)

proc submitPoolAttestations2Ssz*(
    vc: ValidatorClientRef,
    data: seq[ForkyAttestation],
    fork: ConsensusFork,
    strategy: ApiStrategyKind
): Future[bool] {.async: (raises: [CancelledError, ValidatorApiError]).} =
  const
    RequestName = "submitPoolAttestations2Ssz"

  var failures: seq[ApiNodeFailure]

  case strategy
  of ApiStrategyKind.First, ApiStrategyKind.Best:
    let res = vc.firstSuccessParallel(RestPlainResponse,
                                      bool,
                                      vc.SlotDuration,
                                      ViableNodeStatus,
                                      {BeaconNodeRole.AttestationPublish},
                                      submitPoolAttestations2Ssz(it, fork, data)):
      if apiResponse.isErr():
        handleCommunicationError()
        ApiResponse[bool].err(apiResponse.error)
      else:
        let response = apiResponse.get()
        case response.status
        of 200:
          ApiResponse[bool].ok(true)
        of 400:
          handle400Indexed()
          ApiResponse[bool].err(ResponseInvalidError)
        of 500:
          handle500()
          ApiResponse[bool].err(ResponseInternalError)
        else:
          handleUnexpectedCode()
          ApiResponse[bool].err(ResponseUnexpectedError)

    if res.isErr():
      raise (ref ValidatorApiError)(msg: res.error, data: failures)
    return res.get()

  of ApiStrategyKind.Priority:
    vc.firstSuccessSequential(RestPlainResponse,
                              vc.SlotDuration,
                              ViableNodeStatus,
                              {BeaconNodeRole.AttestationPublish},
                              submitPoolAttestations2Ssz(it, fork, data)):
      if apiResponse.isErr():
        handleCommunicationError()
        false
      else:
        let response = apiResponse.get()
        case response.status
        of 200:
          return true
        of 400:
          handle400Indexed()
          false
        of 500:
          handle500()
          false
        else:
          handleUnexpectedCode()
          false

    raise (ref ValidatorApiError)(
      msg: "Failed to submit attestations", data: failures)

template submitPoolPayloadAttestationsRequest(
    client: RestClientRef, fork: ConsensusFork, data: untyped): untyped =
  when data is seq[PqPayloadAttestationMessage]:
    # The SSZ encodings one after another
    submitPoolPayloadAttestationsSsz(client, data)
  else:
    submitPoolPayloadAttestations(client, fork, data)

proc submitPoolPayloadAttestations*(
    vc: ValidatorClientRef,
    data: seq[PayloadAttestationMessage] | seq[PqPayloadAttestationMessage],
    fork: ConsensusFork,
    strategy: ApiStrategyKind
): Future[bool] {.async: (raises: [CancelledError, ValidatorApiError]).} =
  const RequestName = "submitPoolPayloadAttestations"

  var failures: seq[ApiNodeFailure]

  case strategy
  of ApiStrategyKind.First, ApiStrategyKind.Best:
    let res = vc.firstSuccessParallel(
        RestPlainResponse,
        bool,
        vc.SlotDuration,
        ViableNodeStatus,
        {BeaconNodeRole.PayloadAttestationPublish},
        submitPoolPayloadAttestationsRequest(it, fork, data)):
      if apiResponse.isErr():
        handleCommunicationError()
        ApiResponse[bool].err(apiResponse.error)
      else:
        let response = apiResponse.get()
        case response.status
        of 200:
          ApiResponse[bool].ok(true)
        of 400:
          handle400Indexed()
          ApiResponse[bool].err(ResponseInvalidError)
        of 415:
          handle415()
          ApiResponse[bool].err(ResponseContentTypeError)
        of 500:
          handle500()
          ApiResponse[bool].err(ResponseInternalError)
        else:
          handleUnexpectedCode()
          ApiResponse[bool].err(ResponseUnexpectedError)

    if res.isErr():
      raise (ref ValidatorApiError)(msg: res.error, data: failures)
    return res.get()

  of ApiStrategyKind.Priority:
    vc.firstSuccessSequential(
      RestPlainResponse,
      vc.SlotDuration,
      ViableNodeStatus,
      {BeaconNodeRole.PayloadAttestationPublish},
      submitPoolPayloadAttestationsRequest(it, fork, data)):
      if apiResponse.isErr():
        handleCommunicationError()
        false
      else:
        let response = apiResponse.get()
        case response.status
        of 200:
          return true
        of 400:
          handle400Indexed()
          false
        of 415:
          handle415()
          false
        of 500:
          handle500()
          false
        else:
          handleUnexpectedCode()
          false

    raise (ref ValidatorApiError)(
      msg: "Failed to submit payload attestations", data: failures)

proc submitPoolSyncCommitteeSignature*(
    vc: ValidatorClientRef,
    data: SyncCommitteeMessage,
    strategy: ApiStrategyKind
): Future[bool] {.async: (raises: [CancelledError, ValidatorApiError]).} =
  const
    RequestName = "submitPoolSyncCommitteeSignatures"

  let restData = RestSyncCommitteeMessage.init(
    data.slot,
    data.beacon_block_root,
    data.validator_index,
    data.signature
  )

  var failures: seq[ApiNodeFailure]

  case strategy
  of ApiStrategyKind.First, ApiStrategyKind.Best:
    let res =  vc.firstSuccessParallel(
      RestPlainResponse,
      bool,
      vc.SlotDuration,
      ViableNodeStatus,
      {BeaconNodeRole.SyncCommitteePublish},
      submitPoolSyncCommitteeSignatures(it, @[restData])):
      if apiResponse.isErr():
        handleCommunicationError()
        ApiResponse[bool].err(apiResponse.error)
      else:
        let response = apiResponse.get()
        case response.status
        of 200:
          ApiResponse[bool].ok(true)
        of 400:
          handle400Indexed()
          ApiResponse[bool].err(ResponseInvalidError)
        of 500:
          handle500()
          ApiResponse[bool].err(ResponseInternalError)
        else:
          handleUnexpectedCode()
          ApiResponse[bool].err(ResponseUnexpectedError)

    if res.isErr():
      raise (ref ValidatorApiError)(msg: res.error, data: failures)
    return res.get()

  of ApiStrategyKind.Priority:
    vc.firstSuccessSequential(
      RestPlainResponse,
      vc.SlotDuration,
      ViableNodeStatus,
      {BeaconNodeRole.SyncCommitteePublish},
      submitPoolSyncCommitteeSignatures(it, @[restData])):
      if apiResponse.isErr():
        handleCommunicationError()
        false
      else:
        let response = apiResponse.get()
        case response.status
        of 200:
          return true
        of 400:
          handle400Indexed()
          false
        of 500:
          handle500()
          false
        else:
          handleUnexpectedCode()
          false

    raise (ref ValidatorApiError)(
      msg: "Failed to submit sync committee message", data: failures)

proc getAggregatedAttestationV2*(
    vc: ValidatorClientRef,
    slot: Slot,
    root: Eth2Digest,
    committee_index: CommitteeIndex,
    strategy: ApiStrategyKind
): Future[ForkedAttestation] {.
   async: (raises: [CancelledError, ValidatorApiError]).} =
  const
    RequestName = "getAggregatedAttestationV2"

  var failures: seq[ApiNodeFailure]

  case strategy
  of ApiStrategyKind.First:
    let res = vc.firstSuccessParallel(
      RestPlainResponse,
      GetAggregatedAttestationV2Response,
      vc.AggregationToSlotEndDuration,
      ViableNodeStatus,
      {BeaconNodeRole.AggregatedData},
      getAggregatedAttestationPlainV2(it, root, slot, committee_index)):
      if apiResponse.isErr():
        handleCommunicationError()
        ApiResponse[GetAggregatedAttestationV2Response].err(apiResponse.error)
      else:
        let response = apiResponse.get()
        case response.status:
        of 200:
          let res = decodeBytes(GetAggregatedAttestationV2Response,
                                response.data, response.contentType)
          if res.isErr():
            handleUnexpectedData()
            ApiResponse[GetAggregatedAttestationV2Response].err($res.error)
          else:
            let
              forked = res.get()
              check = checkAggregationBitsLength(forked)
            if check.isErr():
              handleUnexpectedData(check.error)
              ApiResponse[GetAggregatedAttestationV2Response].err(check.error)
            else:
              ApiResponse[GetAggregatedAttestationV2Response].ok(forked)
        of 400:
          handle400()
          ApiResponse[GetAggregatedAttestationV2Response].err(
            ResponseInvalidError)
        of 404:
          handle404()
          ApiResponse[GetAggregatedAttestationV2Response].err(
            ResponseNotFoundError)
        of 500:
          handle500()
          ApiResponse[GetAggregatedAttestationV2Response].err(
            ResponseInternalError)
        else:
          handleUnexpectedCode()
          ApiResponse[GetAggregatedAttestationV2Response].err(
            ResponseUnexpectedError)

    if res.isErr():
      raise (ref ValidatorApiError)(msg: res.error, data: failures)
    res.get()

  of ApiStrategyKind.Best:
    let res = vc.bestSuccess(
      RestPlainResponse,
      GetAggregatedAttestationV2Response,
      float64,
      vc.AggregationToSlotEndDurationSoft,
      vc.AggregationToSlotEndDuration,
      ViableNodeStatus,
      {BeaconNodeRole.AggregatedData},
      getAggregatedAttestationPlainV2(it, root, slot, committee_index),
      getAggregatedAttestationDataScore(itresponse)):
      if apiResponse.isErr():
        handleCommunicationError()
        ApiResponse[GetAggregatedAttestationV2Response].err(apiResponse.error)
      else:
        let response = apiResponse.get()
        case response.status:
        of 200:
          let res = decodeBytes(GetAggregatedAttestationV2Response,
                                response.data, response.contentType)
          if res.isErr():
            handleUnexpectedData()
            ApiResponse[GetAggregatedAttestationV2Response].err($res.error)
          else:
            let
              forked = res.get()
              check = checkAggregationBitsLength(forked)
            if check.isErr():
              handleUnexpectedData(check.error)
              ApiResponse[GetAggregatedAttestationV2Response].err(check.error)
            else:
              ApiResponse[GetAggregatedAttestationV2Response].ok(forked)
        of 400:
          handle400()
          ApiResponse[GetAggregatedAttestationV2Response].err(
            ResponseInvalidError)
        of 404:
          # A 404 error must be returned if no attestation is available for the
          # requested `attestation_data_root`.
          ApiResponse[GetAggregatedAttestationV2Response].ok(
            ForkedAttestation.init(
              LowestScoreAggregatedGloasAttestation, ConsensusFork.Gloas))
        of 500:
          handle500()
          ApiResponse[GetAggregatedAttestationV2Response].err(
            ResponseInternalError)
        else:
          handleUnexpectedCode()
          ApiResponse[GetAggregatedAttestationV2Response].err(
            ResponseUnexpectedError)

    if res.isErr():
      raise (ref ValidatorApiError)(msg: res.error, data: failures)
    res.get()

  of ApiStrategyKind.Priority:
    vc.firstSuccessSequential(
      RestPlainResponse,
      vc.AggregationToSlotEndDuration,
      ViableNodeStatus,
      {BeaconNodeRole.AggregatedData},
      getAggregatedAttestationPlainV2(it, root, slot, committee_index)):
      if apiResponse.isErr():
        handleCommunicationError()
        false
      else:
        let response = apiResponse.get()
        case response.status:
        of 200:
          let res = decodeBytes(GetAggregatedAttestationV2Response,
                                response.data, response.contentType)
          if res.isOk():
            let
              forked = res.get()
              check = checkAggregationBitsLength(forked)
            if check.isOk():
              return forked
            handleUnexpectedData(check.error)
            false
          else:
            handleUnexpectedData()
            false
        of 400:
          handle400()
          false
        of 404:
          handle404()
          false
        of 500:
          handle500()
          false
        else:
          handleUnexpectedCode()
          false

    raise (ref ValidatorApiError)(
      msg: "Failed to get aggregated attestation", data: failures)

proc getPqAggregate*(
    vc: ValidatorClientRef,
    slot: Slot,
    root: Eth2Digest,
    committee_index: CommitteeIndex,
    strategy: ApiStrategyKind
): Future[Opt[RestPqAggregate]] {.
   async: (raises: [CancelledError, ValidatorApiError]).} =
  ## The aggregate of the attestations of ``committee_index`` with the
  ## attestation data ``root`` and the STARK proof of their signatures, which
  ## the beacon node makes for its aggregators; `none` when the beacon node
  ## has none (yet).
  const
    RequestName = "getPqAggregate"

  var failures: seq[ApiNodeFailure]

  template decodePqAggregate(
      response: RestPlainResponse): Result[RestPqAggregate, string] =
    block:
      let res = decodeBytes(GetPqAggregateResponse, response.data,
                            response.contentType)
      if res.isErr():
        Result[RestPqAggregate, string].err($res.error)
      elif not res.get().version.isPqVersion():
        Result[RestPqAggregate, string].err("Aggregate is not a PQ aggregate")
      elif lenu64(res.get().data.aggregate.aggregation_bits) >
          getMaxAggregationBitsLength(ConsensusFork.Pq):
        Result[RestPqAggregate, string].err(
          "Incorrect aggregation_bits length")
      else:
        Result[RestPqAggregate, string].ok(res.get().data)

  case strategy
  of ApiStrategyKind.First, ApiStrategyKind.Best:
    let res = vc.firstSuccessParallel(
      RestPlainResponse,
      Opt[RestPqAggregate],
      vc.AggregationToSlotEndDuration,
      ViableNodeStatus,
      {BeaconNodeRole.AggregatedData},
      getAggregatedAttestationPlainV2(it, root, slot, committee_index)):
      if apiResponse.isErr():
        handleCommunicationError()
        ApiResponse[Opt[RestPqAggregate]].err(apiResponse.error)
      else:
        let response = apiResponse.get()
        case response.status:
        of 200:
          let res = decodePqAggregate(response)
          if res.isErr():
            handleUnexpectedData(res.error)
            ApiResponse[Opt[RestPqAggregate]].err(res.error)
          else:
            ApiResponse[Opt[RestPqAggregate]].ok(Opt.some(res.get()))
        of 400:
          handle400()
          ApiResponse[Opt[RestPqAggregate]].err(ResponseInvalidError)
        of 404:
          # The beacon node has no aggregate with these attestation data
          ApiResponse[Opt[RestPqAggregate]].ok(Opt.none(RestPqAggregate))
        of 500:
          handle500()
          ApiResponse[Opt[RestPqAggregate]].err(ResponseInternalError)
        else:
          handleUnexpectedCode()
          ApiResponse[Opt[RestPqAggregate]].err(ResponseUnexpectedError)

    if res.isErr():
      raise (ref ValidatorApiError)(msg: res.error, data: failures)
    res.get()

  of ApiStrategyKind.Priority:
    vc.firstSuccessSequential(
      RestPlainResponse,
      vc.AggregationToSlotEndDuration,
      ViableNodeStatus,
      {BeaconNodeRole.AggregatedData},
      getAggregatedAttestationPlainV2(it, root, slot, committee_index)):
      if apiResponse.isErr():
        handleCommunicationError()
        false
      else:
        let response = apiResponse.get()
        case response.status:
        of 200:
          let res = decodePqAggregate(response)
          if res.isOk(): return Opt.some(res.get())
          handleUnexpectedData(res.error)
          false
        of 400:
          handle400()
          false
        of 404:
          return Opt.none(RestPqAggregate)
        of 500:
          handle500()
          false
        else:
          handleUnexpectedCode()
          false

    raise (ref ValidatorApiError)(
      msg: "Failed to get PQ aggregate", data: failures)

proc produceSyncCommitteeContribution*(
    vc: ValidatorClientRef,
    slot: Slot,
    subcommitteeIndex: SyncSubcommitteeIndex,
    root: Eth2Digest,
    strategy: ApiStrategyKind
): Future[SyncCommitteeContribution] {.
   async: (raises: [CancelledError, ValidatorApiError]).} =
  const
    RequestName = "produceSyncCommitteeContribution"

  var failures: seq[ApiNodeFailure]

  case strategy
  of ApiStrategyKind.First:
    let res = vc.firstSuccessParallel(
      RestPlainResponse,
      ProduceSyncCommitteeContributionResponse,
      vc.SyncContributionToSlotEndDuration,
      ViableNodeStatus,
      {BeaconNodeRole.SyncCommitteeData},
      produceSyncCommitteeContributionPlain(it, slot, subcommitteeIndex, root)):
      if apiResponse.isErr():
        handleCommunicationError()
        ApiResponse[ProduceSyncCommitteeContributionResponse].err(
          apiResponse.error)
      else:
        let response = apiResponse.get()
        case response.status:
        of 200:
          let res = decodeBytes(ProduceSyncCommitteeContributionResponse,
                                response.data, response.contentType)
          if res.isErr():
            handleUnexpectedData()
            ApiResponse[ProduceSyncCommitteeContributionResponse].err(
              $res.error)
          else:
            let
              contrib = res.get()
              check = checkAggregationBitsLength(contrib.data)
            if check.isErr():
              handleUnexpectedData(check.error)
              ApiResponse[ProduceSyncCommitteeContributionResponse].err(
                check.error)
            else:
              ApiResponse[ProduceSyncCommitteeContributionResponse].ok(
                contrib)
        of 400:
          handle400()
          ApiResponse[ProduceSyncCommitteeContributionResponse].err(
            ResponseInvalidError)
        of 500:
          handle500()
          ApiResponse[ProduceSyncCommitteeContributionResponse].err(
            ResponseInternalError)
        else:
          handleUnexpectedCode()
          ApiResponse[ProduceSyncCommitteeContributionResponse].err(
            ResponseUnexpectedError)

    if res.isErr():
      raise (ref ValidatorApiError)(msg: res.error, data: failures)
    return res.get().data

  of ApiStrategyKind.Best:
    let res = vc.bestSuccess(
      RestPlainResponse,
      ProduceSyncCommitteeContributionResponse,
      float64,
      vc.SyncContributionToSlotEndDurationSoft,
      vc.SyncContributionToSlotEndDuration,
      ViableNodeStatus,
      {BeaconNodeRole.SyncCommitteeData},
      produceSyncCommitteeContributionPlain(it, slot, subcommitteeIndex, root),
      getSyncCommitteeContributionDataScore(itresponse)):
      if apiResponse.isErr():
        handleCommunicationError()
        ApiResponse[ProduceSyncCommitteeContributionResponse].err(
          apiResponse.error)
      else:
        let response = apiResponse.get()
        case response.status:
        of 200:
          let res = decodeBytes(ProduceSyncCommitteeContributionResponse,
                                response.data, response.contentType)
          if res.isErr():
            handleUnexpectedData()
            ApiResponse[ProduceSyncCommitteeContributionResponse].err(
              $res.error)
          else:
            let
              contrib = res.get()
              check = checkAggregationBitsLength(contrib.data)
            if check.isErr():
              handleUnexpectedData(check.error)
              ApiResponse[ProduceSyncCommitteeContributionResponse].err(
                check.error)
            else:
              ApiResponse[ProduceSyncCommitteeContributionResponse].ok(
                contrib)
        of 400:
          handle400()
          ApiResponse[ProduceSyncCommitteeContributionResponse].err(
            ResponseInvalidError)
        of 500:
          handle500()
          ApiResponse[ProduceSyncCommitteeContributionResponse].err(
            ResponseInternalError)
        else:
          handleUnexpectedCode()
          ApiResponse[ProduceSyncCommitteeContributionResponse].err(
            ResponseUnexpectedError)

    if res.isErr():
      raise (ref ValidatorApiError)(msg: res.error, data: failures)
    return res.get().data

  of ApiStrategyKind.Priority:
    vc.firstSuccessSequential(
      RestPlainResponse,
      vc.SyncContributionToSlotEndDuration,
      ViableNodeStatus,
      {BeaconNodeRole.SyncCommitteeData},
      produceSyncCommitteeContributionPlain(it, slot, subcommitteeIndex, root)):
      if apiResponse.isErr():
        handleCommunicationError()
        false
      else:
        let response = apiResponse.get()
        case response.status:
        of 200:
          let res = decodeBytes(ProduceSyncCommitteeContributionResponse,
                                response.data, response.contentType)
          if res.isOk():
            let
              contrib = res.get().data
              check = checkAggregationBitsLength(contrib)
            if check.isOk():
              return contrib
            handleUnexpectedData(check.error)
            false
          else:
            handleUnexpectedData()
            false
        of 400:
          handle400()
          false
        of 500:
          handle500()
          false
        else:
          handleUnexpectedCode()
          false

    raise (ref ValidatorApiError)(
      msg: "Failed to produce sync committee contribution", data: failures)

proc publishAggregateAndProofsV2*(
    vc: ValidatorClientRef,
    data: seq[ForkySignedAggregateAndProof],
    fork: ConsensusFork,
    strategy: ApiStrategyKind
): Future[bool] {.async: (raises: [CancelledError, ValidatorApiError]).} =
  const
    RequestName = "publishAggregateAndProofsV2"

  var failures: seq[ApiNodeFailure]

  case strategy
  of ApiStrategyKind.First, ApiStrategyKind.Best:
    let res = vc.firstSuccessParallel(
      RestPlainResponse, bool, vc.SlotDuration, ViableNodeStatus,
      {BeaconNodeRole.AggregatedPublish},
      publishAggregateAndProofsV2(it, fork, data)):
      if apiResponse.isErr():
        handleCommunicationError()
        ApiResponse[bool].err(apiResponse.error)
      else:
        let response = apiResponse.get()
        case response.status:
        of 200:
          ApiResponse[bool].ok(true)
        of 400:
          handle400()
          ApiResponse[bool].err(ResponseInvalidError)
        of 404:
          handle404()
          ApiResponse[bool].err(ResponseNotFoundError)
        of 500:
          handle500()
          ApiResponse[bool].err(ResponseInternalError)
        else:
          handleUnexpectedCode()
          ApiResponse[bool].err(ResponseUnexpectedError)

    if res.isErr():
      raise (ref ValidatorApiError)(msg: res.error, data: failures)
    res.get()

  of ApiStrategyKind.Priority:
    vc.firstSuccessSequential(
      RestPlainResponse, vc.SlotDuration, ViableNodeStatus,
      {BeaconNodeRole.AggregatedPublish},
      publishAggregateAndProofsV2(it, fork, data)):
      if apiResponse.isErr():
        handleCommunicationError()
        false
      else:
        let response = apiResponse.get()
        case response.status:
        of 200:
          return true
        of 400:
          handle400()
          false
        of 404:

          false
        of 500:
          handle500()
          false
        else:
          handleUnexpectedCode()
          false

    raise (ref ValidatorApiError)(
      msg: "Failed to publish aggregated attestation", data: failures)

proc publishContributionAndProofs*(
    vc: ValidatorClientRef,
    data: seq[RestSignedContributionAndProof],
    strategy: ApiStrategyKind
): Future[bool] {.
   async: (raises: [CancelledError, ValidatorApiError]).} =
  const
    RequestName = "publishContributionAndProofs"

  var failures: seq[ApiNodeFailure]

  case strategy
  of ApiStrategyKind.First, ApiStrategyKind.Best:
    let res = vc.firstSuccessParallel(RestPlainResponse,
                                      bool,
                                      vc.SlotDuration,
                                      ViableNodeStatus,
                                      {BeaconNodeRole.SyncCommitteePublish},
                                      publishContributionAndProofs(it, data)):
      if apiResponse.isErr():
        handleCommunicationError()
        ApiResponse[bool].err(apiResponse.error)
      else:
        let response = apiResponse.get()
        case response.status:
        of 200:
          ApiResponse[bool].ok(true)
        of 400:
          handle400()
          ApiResponse[bool].err(ResponseInvalidError)
        of 500:
          handle500()
          ApiResponse[bool].err(ResponseInternalError)
        else:
          handleUnexpectedCode()
          ApiResponse[bool].err(ResponseUnexpectedError)

    if res.isErr():
      raise (ref ValidatorApiError)(msg: res.error, data: failures)
    return res.get()

  of ApiStrategyKind.Priority:
    vc.firstSuccessSequential(RestPlainResponse,
                              vc.SlotDuration,
                              ViableNodeStatus,
                              {BeaconNodeRole.SyncCommitteePublish},
                              publishContributionAndProofs(it, data)):
      if apiResponse.isErr():
        handleCommunicationError()
        false
      else:
        let response = apiResponse.get()
        case response.status:
        of 200:
          return true
        of 400:
          handle400()
          false
        of 500:
          handle500()
          false
        else:
          handleUnexpectedCode()
          false

    raise (ref ValidatorApiError)(
      msg: "Failed to publish sync committee contribution", data: failures)

proc produceBlockV3*(
    vc: ValidatorClientRef,
    slot: Slot,
    randao_reveal: ValidatorSig,
    graffiti: GraffitiBytes,
    builder_boost_factor: uint64,
    strategy: ApiStrategyKind
): Future[ProduceBlockResponseV3] {.
   async: (raises: [CancelledError, ValidatorApiError]).} =
  const
    RequestName = "produceBlockV3"

  var failures: seq[ApiNodeFailure]

  case strategy
  of ApiStrategyKind.Best:
    let res = vc.bestSuccess(
      RestPlainResponse,
      ProduceBlockResponseV3,
      UInt256,
      vc.BlockProposalDurationSoft,
      vc.SlotDuration,
      ViableNodeStatus,
      {BeaconNodeRole.BlockProposalData},
      produceBlockV3Plain(it, slot, randao_reveal, graffiti,
                          builder_boost_factor),
      getProduceBlockResponseV3Score(itresponse)):
      if apiResponse.isErr():
        handleCommunicationError()
        ApiResponse[ProduceBlockResponseV3].err(apiResponse.error)
      else:
        let response = apiResponse.get()
        case response.status
        of 200:
          let
            version = response.headers.getString("eth-consensus-version")
            blinded =
              response.headers.getString("eth-execution-payload-blinded")
            executionValue =
              response.headers.getString("eth-execution-payload-value")
            consensusValue =
              response.headers.getString("eth-consensus-block-value")
            res = decodeBytes(ProduceBlockResponseV3, response.data,
                              response.contentType, version, blinded,
                              executionValue, consensusValue)
          if res.isErr():
            handleUnexpectedData()
            ApiResponse[ProduceBlockResponseV3].err($res.error)
          else:
            ApiResponse[ProduceBlockResponseV3].ok(res.get())
        of 400:
          handle400()
          ApiResponse[ProduceBlockResponseV3].err(ResponseInvalidError)
        of 500:
          handle500()
          ApiResponse[ProduceBlockResponseV3].err(ResponseInternalError)
        of 503:
          handle503()
          ApiResponse[ProduceBlockResponseV3].err(
            ResponseNoSyncError)
        else:
          handleUnexpectedCode()
          ApiResponse[ProduceBlockResponseV3].err(
            ResponseUnexpectedError)
    if res.isErr():
      raise (ref ValidatorApiError)(msg: res.error, data: failures)
    return res.get()

  of ApiStrategyKind.First:
    let res = vc.firstSuccessParallel(
      RestPlainResponse,
      ProduceBlockResponseV3,
      vc.SlotDuration,
      ViableNodeStatus,
      {BeaconNodeRole.BlockProposalData},
      produceBlockV3Plain(it, slot, randao_reveal, graffiti,
                          builder_boost_factor)):
      if apiResponse.isErr():
        handleCommunicationError()
        ApiResponse[ProduceBlockResponseV3].err(apiResponse.error)
      else:
        let response = apiResponse.get()
        case response.status:
        of 200:
          let
            version = response.headers.getString("eth-consensus-version")
            blinded =
              response.headers.getString("eth-execution-payload-blinded")
            executionValue =
              response.headers.getString("eth-execution-payload-value")
            consensusValue =
              response.headers.getString("eth-consensus-block-value")
            res = decodeBytes(ProduceBlockResponseV3, response.data,
                              response.contentType, version, blinded,
                              executionValue, consensusValue)
          if res.isErr():
            handleUnexpectedData()
            ApiResponse[ProduceBlockResponseV3].err($res.error)
          else:
            ApiResponse[ProduceBlockResponseV3].ok(res.get())
        of 400:
          handle400()
          ApiResponse[ProduceBlockResponseV3].err(ResponseInvalidError)
        of 500:
          handle500()
          ApiResponse[ProduceBlockResponseV3].err(ResponseInternalError)
        of 503:
          handle503()
          ApiResponse[ProduceBlockResponseV3].err(ResponseNoSyncError)
        else:
          handleUnexpectedCode()
          ApiResponse[ProduceBlockResponseV3].err(ResponseUnexpectedError)

    if res.isErr():
      raise (ref ValidatorApiError)(msg: res.error, data: failures)
    res.get()

  of ApiStrategyKind.Priority:
    vc.firstSuccessSequential(
      RestPlainResponse,
      vc.SlotDuration,
      ViableNodeStatus,
      {BeaconNodeRole.BlockProposalData},
      produceBlockV3Plain(it, slot, randao_reveal, graffiti,
                          builder_boost_factor)):
      if apiResponse.isErr():
        handleCommunicationError()
        false
      else:
        let response = apiResponse.get()
        case response.status:
        of 200:
          let
            version = response.headers.getString("eth-consensus-version")
            blinded =
              response.headers.getString("eth-execution-payload-blinded")
            executionValue =
              response.headers.getString("eth-execution-payload-value")
            consensusValue =
              response.headers.getString("eth-consensus-block-value")
            res = decodeBytes(ProduceBlockResponseV3, response.data,
                              response.contentType, version, blinded,
                              executionValue, consensusValue)
          if res.isOk(): return res.get()
          handleUnexpectedData()
          false
        of 400:
          handle400()
          false
        of 500:
          handle500()
          false
        of 503:
          handle503()
          false
        else:
          handleUnexpectedCode()
          false

    raise (ref ValidatorApiError)(
      msg: "Failed to produce block", data: failures)

template produceBlockV4Request(
    client: RestClientRef, slot: Slot, builderConfig: gloas_mev.BuilderConfig,
    randao_reveal: ValidatorSig | VRFProof, graffiti: GraffitiBytes,
    includePayload: bool, requestVersion: string): untyped =
  when randao_reveal is VRFProof:
    # [Modified in PQ] The RANDAO reveal is the VRF proof of the slot
    produceBlockV4PqPlain(
      client, slot, builderConfig, randao_reveal, graffiti, includePayload,
      extraHeaders = @[("eth-consensus-version", requestVersion)])
  else:
    produceBlockV4Plain(
      client, slot, builderConfig, randao_reveal, graffiti, includePayload,
      extraHeaders = @[("eth-consensus-version", requestVersion)])

proc produceBlockV4*(
    vc: ValidatorClientRef,
    slot: Slot,
    randao_reveal: ValidatorSig | VRFProof,
    graffiti: GraffitiBytes,
    builderConfig: gloas_mev.BuilderConfig,
    includePayload: bool,
    strategy: ApiStrategyKind
): Future[ProduceBlockResponseV4] {.
   async: (raises: [CancelledError, ValidatorApiError]).} =
  const RequestName = "produceBlockV4"

  let requestVersion =
    vc.getConsensusFork(vc.forkAtEpoch(slot.epoch())).toString()

  var failures: seq[ApiNodeFailure]

  case strategy
  of ApiStrategyKind.Best:
    let res = vc.bestSuccess(
      RestPlainResponse,
      ProduceBlockResponseV4,
      UInt256,
      vc.BlockProposalDurationSoft,
      vc.SlotDuration,
      ViableNodeStatus,
      {BeaconNodeRole.BlockProposalData},
      produceBlockV4Request(it, slot, builderConfig, randao_reveal, graffiti,
                            includePayload, requestVersion),
      getProduceBlockResponseV4Score(itresponse)):
      if apiResponse.isErr():
        handleCommunicationError()
        ApiResponse[ProduceBlockResponseV4].err(apiResponse.error)
      else:
        let response = apiResponse.get()
        case response.status:
        of 200:
          let
            version = response.headers.getString("eth-consensus-version")
            payloadIncluded =
              response.headers.getString("eth-execution-payload-included")
            executionValue =
              response.headers.getString("eth-execution-payload-value")
            consensusValue =
              response.headers.getString("eth-consensus-block-value")
            builderUrl = response.headers.getString("eth-builder-url")
            res = decodeBytes(ProduceBlockResponseV4, response.data,
                              response.contentType, version, payloadIncluded,
                              executionValue, consensusValue, builderUrl)
          if res.isErr():
            handleUnexpectedData()
            ApiResponse[ProduceBlockResponseV4].err($res.error)
          else:
            ApiResponse[ProduceBlockResponseV4].ok(res.get())
        of 400:
          handle400()
          ApiResponse[ProduceBlockResponseV4].err(ResponseInvalidError)
        of 500:
          handle500()
          ApiResponse[ProduceBlockResponseV4].err(ResponseInternalError)
        of 503:
          handle503()
          ApiResponse[ProduceBlockResponseV4].err(ResponseNoSyncError)
        of 406, 415:
          handle415()
          ApiResponse[ProduceBlockResponseV4].err(ResponseContentTypeError)
        else:
          handleUnexpectedCode()
          ApiResponse[ProduceBlockResponseV4].err(ResponseUnexpectedError)
    if res.isErr():
      raise (ref ValidatorApiError)(msg: res.error, data: failures)
    return res.get()

  of ApiStrategyKind.First:
    let res = vc.firstSuccessParallel(
      RestPlainResponse,
      ProduceBlockResponseV4,
      vc.SlotDuration,
      ViableNodeStatus,
      {BeaconNodeRole.BlockProposalData},
      produceBlockV4Request(it, slot, builderConfig, randao_reveal, graffiti,
                            includePayload, requestVersion)):
      if apiResponse.isErr():
        handleCommunicationError()
        ApiResponse[ProduceBlockResponseV4].err(apiResponse.error)
      else:
        let response = apiResponse.get()
        case response.status:
        of 200:
          let
            version = response.headers.getString("eth-consensus-version")
            payloadIncluded =
              response.headers.getString("eth-execution-payload-included")
            executionValue =
              response.headers.getString("eth-execution-payload-value")
            consensusValue =
              response.headers.getString("eth-consensus-block-value")
            builderUrl = response.headers.getString("eth-builder-url")
            res = decodeBytes(ProduceBlockResponseV4, response.data,
                              response.contentType, version, payloadIncluded,
                              executionValue, consensusValue, builderUrl)
          if res.isErr():
            handleUnexpectedData()
            ApiResponse[ProduceBlockResponseV4].err($res.error)
          else:
            ApiResponse[ProduceBlockResponseV4].ok(res.get())
        of 400:
          handle400()
          ApiResponse[ProduceBlockResponseV4].err(ResponseInvalidError)
        of 500:
          handle500()
          ApiResponse[ProduceBlockResponseV4].err(ResponseInternalError)
        of 503:
          handle503()
          ApiResponse[ProduceBlockResponseV4].err(ResponseNoSyncError)
        of 406, 415:
          handle415()
          ApiResponse[ProduceBlockResponseV4].err(ResponseContentTypeError)
        else:
          handleUnexpectedCode()
          ApiResponse[ProduceBlockResponseV4].err(ResponseUnexpectedError)
    if res.isErr():
      raise (ref ValidatorApiError)(msg: res.error, data: failures)
    res.get()

  of ApiStrategyKind.Priority:
    vc.firstSuccessSequential(
      RestPlainResponse,
      vc.SlotDuration,
      ViableNodeStatus,
      {BeaconNodeRole.BlockProposalData},
      produceBlockV4Request(it, slot, builderConfig, randao_reveal, graffiti,
                            includePayload, requestVersion)):
      if apiResponse.isErr():
        handleCommunicationError()
        false
      else:
        let response = apiResponse.get()
        case response.status:
        of 200:
          let
            version = response.headers.getString("eth-consensus-version")
            payloadIncluded =
              response.headers.getString("eth-execution-payload-included")
            executionValue =
              response.headers.getString("eth-execution-payload-value")
            consensusValue =
              response.headers.getString("eth-consensus-block-value")
            builderUrl = response.headers.getString("eth-builder-url")
            res = decodeBytes(ProduceBlockResponseV4, response.data,
                              response.contentType, version, payloadIncluded,
                              executionValue, consensusValue, builderUrl)
          if res.isOk(): return res.get()
          handleUnexpectedData()
          false
        of 400:
          handle400()
          false
        of 500:
          handle500()
          false
        of 503:
          handle503()
          false
        of 406, 415:
          handle415()
          false
        else:
          handleUnexpectedCode()
          false

    raise (ref ValidatorApiError)(
      msg: "Failed to produce V4 block", data: failures)

proc getExecutionPayloadEnvelope*(
    vc: ValidatorClientRef,
    slot: Slot,
    beacon_block_root: Eth2Digest
): Future[Opt[gloas.ExecutionPayloadEnvelope]] {.
   async: (raises: [CancelledError, ValidatorApiError]).} =
  const
    RequestName = "getExecutionPayloadEnvelope"
    strategy = ApiStrategyKind.Priority

  var failures: seq[ApiNodeFailure]

  # In practice only a single-BN self-build reaches here because a
  # multi-node VC would carry the envelope inline from the produceBlockV4
  # response, making just a sequential priority-order walk here sufficient.
  vc.firstSuccessSequential(
    RestPlainResponse,
    vc.SlotDuration,
    ViableNodeStatus,
    {BeaconNodeRole.BlockProposalData},
    getExecutionPayloadEnvelopePlain(it, slot, beacon_block_root)):
    if apiResponse.isErr():
      handleCommunicationError()
      false
    else:
      let response = apiResponse.get()
      case response.status:
      of 200:
        let res =
          if response.contentType.isSome() and
             response.contentType.get().mediaType == OctetStreamMediaType:
            try:
              Result[gloas.ExecutionPayloadEnvelope, string].ok(
                SSZ.decode(response.data, gloas.ExecutionPayloadEnvelope))
            except CatchableError as exc:
              Result[gloas.ExecutionPayloadEnvelope, string].err(exc.msg)
          else:
            let jsonRes = decodeBytes(
              DataVersionEnclosedObject[gloas.ExecutionPayloadEnvelope],
              response.data, response.contentType)
            if jsonRes.isOk():
              Result[gloas.ExecutionPayloadEnvelope, string].ok(jsonRes.get().data)
            else:
              Result[gloas.ExecutionPayloadEnvelope, string].err($jsonRes.error)
        if res.isOk():
          return Opt.some(res.get())
        handleUnexpectedData()
        false
      of 404:
        return Opt.none(gloas.ExecutionPayloadEnvelope)
      of 400:
        handle400()
        false
      of 406:
        handle415()
        false
      of 500:
        handle500()
        false
      else:
        handleUnexpectedCode()
        false

  raise (ref ValidatorApiError)(
    msg: "Failed to get execution payload envelope", data: failures)

template publishExecutionPayloadEnvelopeRequest(
    client: RestClientRef, payload: untyped,
    consensusFork: ConsensusFork): untyped =
  when payload is PqSignedExecutionPayloadEnvelopeContents:
    publishExecutionPayloadEnvelope(client, payload)
  else:
    publishExecutionPayloadEnvelope(client, payload, consensusFork)

proc publishExecutionPayloadEnvelope*(
    vc: ValidatorClientRef,
    payload: gloas.SignedExecutionPayloadEnvelope |
             gloas.SignedExecutionPayloadEnvelopeContents |
             PqSignedExecutionPayloadEnvelopeContents,
    consensusFork: ConsensusFork,
    strategy: ApiStrategyKind
): Future[bool] {.async: (raises: [CancelledError, ValidatorApiError]).} =
  const
    RequestName = "publishExecutionPayloadEnvelope"

  var failures: seq[ApiNodeFailure]

  case strategy
  of ApiStrategyKind.First, ApiStrategyKind.Best:
    let res = vc.firstSuccessParallel(
      RestPlainResponse,
      bool,
      vc.SlotDuration,
      ViableNodeStatus,
      {BeaconNodeRole.BlockProposalPublish},
      publishExecutionPayloadEnvelopeRequest(it, payload, consensusFork)):
      if apiResponse.isErr():
        handleCommunicationError()
        ApiResponse[bool].err(apiResponse.error)
      else:
        let response = apiResponse.get()
        case response.status:
        of 200, 202:
          ApiResponse[bool].ok(true)
        of 400:
          handle400()
          ApiResponse[bool].err(ResponseInvalidError)
        of 500:
          handle500()
          ApiResponse[bool].err(ResponseInternalError)
        of 503:
          handle503()
          ApiResponse[bool].err(ResponseNoSyncError)
        of 415:
          handle415()
          ApiResponse[bool].err(ResponseContentTypeError)
        else:
          handleUnexpectedCode()
          ApiResponse[bool].err(ResponseUnexpectedError)
    if res.isErr():
      raise (ref ValidatorApiError)(msg: res.error, data: failures)
    return res.get()

  of ApiStrategyKind.Priority:
    vc.firstSuccessSequential(
      RestPlainResponse,
      vc.SlotDuration,
      ViableNodeStatus,
      {BeaconNodeRole.BlockProposalPublish},
      publishExecutionPayloadEnvelopeRequest(it, payload, consensusFork)):
      if apiResponse.isErr():
        handleCommunicationError()
        false
      else:
        let response = apiResponse.get()
        case response.status:
        of 200, 202:
          return true
        of 400:
          handle400()
          false
        of 500:
          handle500()
          false
        of 503:
          handle503()
          false
        of 415:
          handle415()
          false
        else:
          handleUnexpectedCode()
          false

    raise (ref ValidatorApiError)(
      msg: "Failed to publish execution payload envelope", data: failures)

proc publishBlockV2*(
    vc: ValidatorClientRef,
    data: RestPublishedSignedBlockContents,
    broadcast_validation: BroadcastValidationType,
    strategy: ApiStrategyKind,
    builderUrl = Opt.none(string)
): Future[bool] {.async: (raises: [CancelledError, ValidatorApiError]).} =
  const
    RequestName = "publishBlockV2"
    BlockBroadcasted = "Block not passed validation, but still published"

  var failures: seq[ApiNodeFailure]

  case strategy
  of ApiStrategyKind.First, ApiStrategyKind.Best:
    let res = block:
      vc.firstSuccessParallel(RestPlainResponse,
                              bool,
                              vc.SlotDuration,
                              ViableNodeStatus,
                              {BeaconNodeRole.BlockProposalPublish}):
        case data.kind
        of ConsensusFork.Phase0:
          publishBlockV2(it, some(broadcast_validation), data.phase0Data)
        of ConsensusFork.Altair:
          publishBlockV2(it, some(broadcast_validation), data.altairData)
        of ConsensusFork.Bellatrix:
          publishBlockV2(it, some(broadcast_validation), data.bellatrixData)
        of ConsensusFork.Capella:
          publishBlockV2(it, some(broadcast_validation), data.capellaData)
        of ConsensusFork.Deneb:
          publishBlockV2(it, some(broadcast_validation), data.denebData)
        of ConsensusFork.Electra:
          publishBlockV2(it, some(broadcast_validation), data.electraData)
        of ConsensusFork.Fulu:
          publishBlockV2(it, some(broadcast_validation), data.fuluData)
        of ConsensusFork.Gloas:
          publishBlockV2(it, some(broadcast_validation), data.gloasData,
                         builderUrl)
        of ConsensusFork.Heze:
          publishBlockV2(it, some(broadcast_validation), data.hezeData,
                         builderUrl)
        of ConsensusFork.Izar:
          publishBlockV2(it, some(broadcast_validation), data.izarData,
                         builderUrl)
        of ConsensusFork.Pq:
          # SSZ, without `broadcast_validation`, as in the REST shapes used on
          # the PQ devnet
          publishSszBlockV2(it, none(BroadcastValidationType), data.pqData)
      do:
        if apiResponse.isErr():
          handleCommunicationError()
          ApiResponse[bool].err(apiResponse.error)
        else:
          let response = apiResponse.get()
          case response.status:
          of 200:
            ApiResponse[bool].ok(true)
          of 202:
            debug BlockBroadcasted, node = node,
                  blck = shortLog(ForkedSignedBeaconBlock.init(data))
            ApiResponse[bool].ok(true)
          of 400:
            handle400()
            ApiResponse[bool].err(ResponseInvalidError)
          of 415:
            handle415()
            ApiResponse[bool].err(ResponseContentTypeError)
          of 500:
            handle500()
            ApiResponse[bool].err(ResponseInternalError)
          of 503:
            handle503()
            ApiResponse[bool].err(ResponseNoSyncError)
          else:
            handleUnexpectedCode()
            ApiResponse[bool].err(ResponseUnexpectedError)

    if res.isErr():
      raise (ref ValidatorApiError)(msg: res.error, data: failures)
    res.get()

  of ApiStrategyKind.Priority:
    vc.firstSuccessSequential(RestPlainResponse,
                              vc.SlotDuration,
                              ViableNodeStatus,
                              {BeaconNodeRole.BlockProposalPublish}):
      case data.kind
      of ConsensusFork.Phase0:
        publishBlockV2(it, some(broadcast_validation), data.phase0Data)
      of ConsensusFork.Altair:
        publishBlockV2(it, some(broadcast_validation), data.altairData)
      of ConsensusFork.Bellatrix:
        publishBlockV2(it, some(broadcast_validation), data.bellatrixData)
      of ConsensusFork.Capella:
        publishBlockV2(it, some(broadcast_validation), data.capellaData)
      of ConsensusFork.Deneb:
        publishBlockV2(it, some(broadcast_validation), data.denebData)
      of ConsensusFork.Electra:
        publishBlockV2(it, some(broadcast_validation), data.electraData)
      of ConsensusFork.Fulu:
        publishBlockV2(it, some(broadcast_validation), data.fuluData)
      of ConsensusFork.Gloas:
        publishBlockV2(it, some(broadcast_validation), data.gloasData)
      of ConsensusFork.Heze:
        publishBlockV2(it, some(broadcast_validation), data.hezeData)
      of ConsensusFork.Izar:
        publishBlockV2(it, some(broadcast_validation), data.izarData)
      of ConsensusFork.Pq:
        # SSZ, without `broadcast_validation`, as in the REST shapes used on
        # the PQ devnet
        publishSszBlockV2(it, none(BroadcastValidationType), data.pqData)

    do:
      if apiResponse.isErr():
        handleCommunicationError()
        false
      else:
        let response = apiResponse.get()
        case response.status:
        of 200:
          return true
        of 202:
          debug BlockBroadcasted, node = node,
                blck = shortLog(ForkedSignedBeaconBlock.init(data))
          return true
        of 400:
          handle400()
          false
        of 415:
          handle415()
          false
        of 500:
          handle500()
          false
        of 503:
          handle503()
          false
        else:
          handleUnexpectedCode()
          false

    raise (ref ValidatorApiError)(
      msg: "Failed to publish block", data: failures)

proc publishBlindedBlockV2*(
    vc: ValidatorClientRef,
    data: ForkedSignedBlindedBeaconBlock,
    broadcast_validation: BroadcastValidationType,
    strategy: ApiStrategyKind
): Future[bool] {.async: (raises: [CancelledError, ValidatorApiError]).} =
  const
    RequestName = "publishBlindedBlockV2"
    BlockBroadcasted = "Block not passed validation, but still published"

  var failures: seq[ApiNodeFailure]

  case strategy
  of ApiStrategyKind.First, ApiStrategyKind.Best:
    let res = block:
      vc.firstSuccessParallel(RestPlainResponse,
                              bool,
                              vc.SlotDuration,
                              ViableNodeStatus,
                              {BeaconNodeRole.BlockProposalPublish}):
        case data.kind
        of ConsensusFork.Electra:
          publishJsonBlindedBlockV2(it, some(broadcast_validation),
            data.electraData)
        of ConsensusFork.Fulu:
          publishJsonBlindedBlockV2(it, some(broadcast_validation),
            data.fuluData)
        else:
          # ePBS (Gloas and later) doesn't use blinded blocks this way
          raiseAssert "Unable to publish block of that kind"
      do:
        if apiResponse.isErr():
          handleCommunicationError()
          ApiResponse[bool].err(apiResponse.error)
        else:
          let response = apiResponse.get()
          case response.status:
          of 200:
            ApiResponse[bool].ok(true)
          of 202:
            debug BlockBroadcasted, node = node, blck = shortLog(data)
            ApiResponse[bool].ok(true)
          of 400:
            handle400()
            ApiResponse[bool].err(ResponseInvalidError)
          of 415:
            handle415()
            ApiResponse[bool].err(ResponseContentTypeError)
          of 500:
            handle500()
            ApiResponse[bool].err(ResponseInternalError)
          of 503:
            handle503()
            ApiResponse[bool].err(ResponseNoSyncError)
          else:
            handleUnexpectedCode()
            ApiResponse[bool].err(ResponseUnexpectedError)

    if res.isErr():
      raise (ref ValidatorApiError)(msg: res.error, data: failures)
    res.get()

  of ApiStrategyKind.Priority:
    vc.firstSuccessSequential(RestPlainResponse,
                              vc.SlotDuration,
                              ViableNodeStatus,
                              {BeaconNodeRole.BlockProposalPublish}):
      case data.kind
      of ConsensusFork.Electra:
        publishJsonBlindedBlockV2(it, some(broadcast_validation),
          data.electraData)
      of ConsensusFork.Fulu:
        publishJsonBlindedBlockV2(it, some(broadcast_validation),
          data.fuluData)
      else:
        # ePBS (Gloas and later) doesn't use blinded blocks this way
        raiseAssert "Unable to publish block of that kind"
    do:
      if apiResponse.isErr():
        handleCommunicationError()
        false
      else:
        let response = apiResponse.get()
        case response.status:
        of 200:
          return true
        of 202:
          debug BlockBroadcasted, node = node, blck = shortLog(data)
          return true
        of 400:
          handle400()
          false
        of 415:
          handle415()
          false
        of 500:
          handle500()
          false
        of 503:
          handle503()
          false
        else:
          handleUnexpectedCode()
          false

    raise (ref ValidatorApiError)(
      msg: "Failed to publish blinded block", data: failures)

proc prepareBeaconCommitteeSubnet*(
    vc: ValidatorClientRef,
    data: seq[RestCommitteeSubscription],
): Future[int] {.async: (raises: [CancelledError, ValidatorApiError]).} =
  logScope: request = "prepareBeaconCommitteeSubnet"
  let resp = vc.onceToAll(RestPlainResponse,
                          vc.SlotDuration,
                          ViableNodeStatus,
                          {BeaconNodeRole.AggregatedData},
                          prepareBeaconCommitteeSubnet(it, data))
  if len(resp.data) == 0:
    # We did not get any response from beacon nodes.
    case resp.status
    of ApiOperation.Success:
      # This should not be happened, there should be present at least one
      # successfull response.
      return 0
    of ApiOperation.Timeout:
      debug "Unable to subscribe to beacon committee subnets in time",
            timeout = vc.SlotDuration
      return 0
    of ApiOperation.Interrupt:
      debug "Beacon committee subscription request was interrupted"
      return 0
    of ApiOperation.Failure:
      debug "Unexpected error happened while subscribing to beacon committee " &
            "subnets"
      return 0
  else:
    var count = 0
    for apiResponse in resp.data:
      if apiResponse.data.isErr():
        debug "Unable to subscribe to beacon committee subnets",
              endpoint = apiResponse.node, error = apiResponse.data.error
      else:
        let response = apiResponse.data.get()
        if response.status == 200:
          inc(count)
        else:
          debug "Subscription to beacon commitee subnets failed",
                 status = response.status, endpoint = apiResponse.node,
                 reason = response.getErrorMessage()
    return count

proc prepareSyncCommitteeSubnets*(
    vc: ValidatorClientRef,
    data: seq[RestSyncCommitteeSubscription],
): Future[int] {.async: (raises: [CancelledError, ValidatorApiError]).} =
  logScope: request = "prepareSyncCommitteeSubnet"
  let resp = vc.onceToAll(RestPlainResponse,
                          vc.SlotDuration,
                          ViableNodeStatus,
                          {BeaconNodeRole.SyncCommitteeData},
                          prepareSyncCommitteeSubnets(it, data))
  if len(resp.data) == 0:
    # We did not get any response from beacon nodes.
    case resp.status
    of ApiOperation.Success:
      # This should not be happened, there should be present at least one
      # successfull response.
      return 0
    of ApiOperation.Timeout:
      debug "Unable to prepare sync committee subnets in time",
            timeout = vc.SlotDuration
      return 0
    of ApiOperation.Interrupt:
      debug "Sync committee subnets preparation request was interrupted"
      return 0
    of ApiOperation.Failure:
      debug "Unexpected error happened while preparing sync committee subnets"
      return 0
  else:
    var count = 0
    for apiResponse in resp.data:
      if apiResponse.data.isErr():
        debug "Unable to prepare sync committee subnets",
              endpoint = apiResponse.node, error = apiResponse.data.error
      else:
        let response = apiResponse.data.get()
        if response.status == 200:
          inc(count)
        else:
          debug "Sync committee subnets preparation failed",
                 status = response.status, endpoint = apiResponse.node,
                 message = response.getErrorMessage()
    count

proc prepareBeaconProposer*(
    vc: ValidatorClientRef,
    data: seq[PrepareBeaconProposer]
): Future[int] {.async: (raises: [CancelledError, ValidatorApiError]).} =
  logScope: request = "prepareBeaconProposer"
  let resp = vc.onceToAll(RestPlainResponse,
                          vc.SlotDuration,
                          ViableNodeStatus,
                          {BeaconNodeRole.BlockProposalPublish},
                          prepareBeaconProposer(it, data))
  if len(resp.data) == 0:
    # We did not get any response from beacon nodes.
    case resp.status
    of ApiOperation.Success:
      # This should not be happened, there should be present at least one
      # successfull response.
      return 0
    of ApiOperation.Timeout:
      debug "Unable to perform beacon proposer preparation request in time",
            timeout = vc.SlotDuration
      return 0
    of ApiOperation.Interrupt:
      debug "Beacon proposer's preparation request was interrupted"
      return 0
    of ApiOperation.Failure:
      debug "Unexpected error happened while preparing beacon proposers"
      return 0
  else:
    var count = 0
    for apiResponse in resp.data:
      if apiResponse.data.isErr():
        debug "Unable to perform beacon proposer preparation request",
              endpoint = apiResponse.node, error = apiResponse.data.error
      else:
        let response = apiResponse.data.get()
        if response.status == 200:
          inc(count)
        else:
          debug "Beacon proposer preparation failed", status = response.status,
                endpoint = apiResponse.node, reason = response.getErrorMessage()
    count

proc registerValidator*(
    vc: ValidatorClientRef,
    data: seq[SignedValidatorRegistrationV1]
): Future[int] {.async: (raises: [CancelledError, ValidatorApiError]).} =
  logScope: request = "registerValidators"
  let resp = vc.onceToAll(RestPlainResponse,
                          vc.SlotDuration,
                          ViableNodeStatus,
                          {BeaconNodeRole.BlockProposalPublish},
                          registerValidator(it, data))
  if len(resp.data) == 0:
    # We did not get any response from beacon nodes.
    case resp.status
    of ApiOperation.Success:
      # This should not be happened, there should be present at least one
      # successfull response.
      return 0
    of ApiOperation.Timeout:
      debug "Unable to register validators in time",
            timeout = vc.SlotDuration
      return 0
    of ApiOperation.Interrupt:
      debug "Validator registration was interrupted"
      return 0
    of ApiOperation.Failure:
      debug "Unexpected error happened while registering validators"
      return 0
  else:
    var count = 0
    for apiResponse in resp.data:
      if apiResponse.data.isErr():
        debug "Unable to register validator with beacon node",
              endpoint = apiResponse.node, error = apiResponse.data.error
      else:
        let response = apiResponse.data.get()
        if response.status == 200:
          inc(count)
        else:
          debug "Unable to register validators with beacon node",
                status = response.status, endpoint = apiResponse.node,
                reason = response.getErrorMessage()
    return count

proc getValidatorsLiveness*(
    vc: ValidatorClientRef,
    epoch: Epoch,
    validators: seq[ValidatorIndex]
): Future[GetValidatorsLivenessResponse] {.async: (raises: [CancelledError]).} =
  const
    RequestName = "getLiveness"
  let resp = vc.onceToAll(RestPlainResponse,
                          vc.SlotDuration,
                          ViableNodeStatus,
                          {BeaconNodeRole.Duties},
                          getValidatorsLiveness(it, epoch, validators))
  case resp.status
  of ApiOperation.Timeout:
    debug "Unable to perform validator's liveness request in time",
          timeout = vc.SlotDuration
    return GetValidatorsLivenessResponse()
  of ApiOperation.Interrupt:
    debug "Validator's liveness request was interrupted"
    return GetValidatorsLivenessResponse()
  of ApiOperation.Failure:
    debug "Unexpected error happened while receiving validator's liveness"
    return GetValidatorsLivenessResponse()
  of ApiOperation.Success:
    let defaultLiveness = RestLivenessItem(index: ValidatorIndex(high(uint32)))
    var activities: Table[ValidatorIndex, RestLivenessItem]
    for apiResponse in resp.data:
      if apiResponse.data.isErr():
        debug "Unable to retrieve validators liveness data",
              endpoint = apiResponse.node, error = apiResponse.data.error
      else:
        let response = apiResponse.data.get()
        case response.status
        of 200:
          let res = decodeBytes(GetValidatorsLivenessResponse,
                                response.data, response.contentType)
          if res.isOk():
            let list = res.get().data
            if len(list) != len(validators):
              debug "Received incomplete validators liveness response",
                    endpoint = apiResponse.node,
                    validators_count = len(validators),
                    activities_count = len(list)
              continue
            else:
              var updated = 0
              for item in list:
                activities.withValue(item.index, stored):
                  if item.is_live:
                    stored[].is_live = true
                    inc(updated)
                do:
                  activities[item.index] = item
                  inc(updated)
              debug "Received validators liveness response",
                    endpoint = apiResponse.node,
                    validators_count = len(validators),
                    activities_count = len(list),
                    updated_count = updated
          else:
            discard ApiNodeFailure.init(
              ApiFailure.UnexpectedResponse, RequestName,
              apiResponse.node, response.status, $res.error)
            # We do not update beacon node's status anymore because of
            # issue #5377.
            continue
        of 400:
          discard ApiNodeFailure.init(
            ApiFailure.Invalid, RequestName,
            apiResponse.node, response.status, response.getErrorMessage())
          # We do not update beacon node's status anymore because of
          # issue #5377.
          continue
        of 500:
          discard ApiNodeFailure.init(
            ApiFailure.Internal, RequestName,
            apiResponse.node, response.status, response.getErrorMessage())
          # We do not update beacon node's status anymore because of
          # issue #5377.
          continue
        of 503:
          discard ApiNodeFailure.init(
            ApiFailure.NotSynced, RequestName,
            apiResponse.node, response.status, response.getErrorMessage())
          # We do not update beacon node's status anymore because of
          # issue #5377.
          continue
        else:
          discard ApiNodeFailure.init(
            ApiFailure.UnexpectedCode, RequestName,
            apiResponse.node, response.status, response.getErrorMessage())
          # We do not update beacon node's status anymore because of
          # issue #5377.
          continue

    var response =
      block:
        var res: seq[RestLivenessItem]
        for vindex in validators:
          let item = activities.getOrDefault(vindex, defaultLiveness)
          if item == defaultLiveness:
            debug "Validator is missing in response",
                  validator_index = vindex
            return GetValidatorsLivenessResponse()
          else:
            res.add(item)
        res

    return GetValidatorsLivenessResponse(data: response)

proc getFinalizedBlockHeader*(
    vc: ValidatorClientRef,
): Future[Opt[GetBlockHeaderResponse]] {.async: (raises: [CancelledError]).} =
  const RequestName = "getFinalizedBlockHeader"

  let
    blockIdent = BlockIdent.init(BlockIdentType.Finalized)
    resp = vc.onceToAll(RestPlainResponse,
                        vc.SlotDuration,
                        ViableNodeStatus,
                        {BeaconNodeRole.Duties},
                        getBlockHeaderPlain(it, blockIdent))
  case resp.status
  of ApiOperation.Timeout:
    debug "Unable to obtain finalized block header in time",
          timeout = vc.SlotDuration
    return Opt.none(GetBlockHeaderResponse)
  of ApiOperation.Interrupt:
    debug "Finalized block header request was interrupted"
    return Opt.none(GetBlockHeaderResponse)
  of ApiOperation.Failure:
    debug "Unexpected error happened while trying to get finalized block header"
    return Opt.none(GetBlockHeaderResponse)
  of ApiOperation.Success:
    var oldestBlockHeader: GetBlockHeaderResponse
    var oldestEpoch: Opt[Epoch]
    for apiResponse in resp.data:
      if apiResponse.data.isErr():
        debug "Unable to get finalized block header",
              endpoint = apiResponse.node, error = apiResponse.data.error
      else:
        let response = apiResponse.data.get()
        case response.status
        of 200:
          let res = decodeBytes(GetBlockHeaderResponse,
                                response.data, response.contentType)
          if res.isOk():
            let
              rdata = res.get()
              epoch = rdata.data.header.message.slot.epoch()
            if oldestEpoch.get(FAR_FUTURE_EPOCH) > epoch:
              oldestEpoch = Opt.some(epoch)
              oldestBlockHeader = rdata
          else:
            let failure = ApiNodeFailure.init(
              ApiFailure.UnexpectedResponse, RequestName,
              apiResponse.node, response.status, $res.error)
            # We do not update beacon node's status anymore because of
            # issue #5377.
            debug ResponseDecodeError, reason = getFailureReason(failure)
            continue
        of 400:
          let failure = ApiNodeFailure.init(
            ApiFailure.Invalid, RequestName,
            apiResponse.node, response.status, response.getErrorMessage())
          # We do not update beacon node's status anymore because of
          # issue #5377.
          debug ResponseInvalidError, reason = getFailureReason(failure)
          continue
        of 404:
          let failure = ApiNodeFailure.init(
            ApiFailure.NotFound, RequestName,
            apiResponse.node, response.status, response.getErrorMessage())
          # We do not update beacon node's status anymore because of
          # issue #5377.
          debug ResponseNotFoundError, reason = getFailureReason(failure)
          continue
        of 500:
          let failure = ApiNodeFailure.init(
            ApiFailure.Internal, RequestName,
            apiResponse.node, response.status, response.getErrorMessage())
          # We do not update beacon node's status anymore because of
          # issue #5377.
          debug ResponseInternalError, reason = getFailureReason(failure)
          continue
        else:
          let failure = ApiNodeFailure.init(
            ApiFailure.UnexpectedCode, RequestName,
            apiResponse.node, response.status, response.getErrorMessage())
          # We do not update beacon node's status anymore because of
          # issue #5377.
          debug ResponseUnexpectedError, reason = getFailureReason(failure)
          continue

    if oldestEpoch.isSome():
      return Opt.some(oldestBlockHeader)
    else:
      return Opt.none(GetBlockHeaderResponse)

proc submitBeaconCommitteeSelections*(
    vc: ValidatorClientRef,
    data: seq[RestBeaconCommitteeSelection],
    strategy: ApiStrategyKind
): Future[SubmitBeaconCommitteeSelectionsResponse] {.
   async: (raises: [CancelledError, ValidatorApiError]).} =
  const
    RequestName = "submitBeaconCommitteeSelections"

  var failures: seq[ApiNodeFailure]

  case strategy
  of ApiStrategyKind.First, ApiStrategyKind.Best:
    let res =  vc.firstSuccessParallel(
      RestPlainResponse,
      SubmitBeaconCommitteeSelectionsResponse,
      vc.SlotDuration,
      ViableNodeStatus,
      {BeaconNodeRole.Duties},
      submitBeaconCommitteeSelectionsPlain(it, data)):
      if apiResponse.isErr():
        handleCommunicationError()
        ApiResponse[SubmitBeaconCommitteeSelectionsResponse].err(
          apiResponse.error)
      else:
        let response = apiResponse.get()
        case response.status
        of 200:
          let res = decodeBytes(SubmitBeaconCommitteeSelectionsResponse,
                                response.data, response.contentType)
          if res.isErr():
            handleUnexpectedData()
            ApiResponse[SubmitBeaconCommitteeSelectionsResponse].err($res.error)
          else:
            ApiResponse[SubmitBeaconCommitteeSelectionsResponse].ok(res.get())
        of 400:
          handle400()
          ApiResponse[SubmitBeaconCommitteeSelectionsResponse].err(
            ResponseInvalidError)
        of 500:
          handle500()
          ApiResponse[SubmitBeaconCommitteeSelectionsResponse].err(
            ResponseInternalError)
        of 501:
          handle501()
          ApiResponse[SubmitBeaconCommitteeSelectionsResponse].err(
            ResponseNotImplementedError)
        of 503:
          handle503()
          ApiResponse[SubmitBeaconCommitteeSelectionsResponse].err(
            ResponseNoSyncError)
        else:
          handleUnexpectedCode()
          ApiResponse[SubmitBeaconCommitteeSelectionsResponse].err(
            ResponseUnexpectedError)

    if res.isErr():
      raise (ref ValidatorApiError)(msg: res.error, data: failures)
    return res.get()

  of ApiStrategyKind.Priority:
    vc.firstSuccessSequential(RestPlainResponse,
                              vc.SlotDuration,
                              ViableNodeStatus,
                              {BeaconNodeRole.Duties},
                              submitBeaconCommitteeSelectionsPlain(it, data)):
      if apiResponse.isErr():
        handleCommunicationError()
        false
      else:
        let response = apiResponse.get()
        case response.status
        of 200:
          let res = decodeBytes(SubmitBeaconCommitteeSelectionsResponse,
                                response.data, response.contentType)
          if res.isOk(): return res.get()
          handleUnexpectedData()
          false
        of 400:
          handle400()
          false
        of 500:
          handle500()
          false
        of 501:
          handle501()
          false
        of 503:
          handle503()
          false
        else:
          handleUnexpectedCode()
          false

    raise (ref ValidatorApiError)(
      msg: "Failed to submit beacon committee selections", data: failures)

proc submitSyncCommitteeSelections*(
    vc: ValidatorClientRef,
    data: seq[RestSyncCommitteeSelection],
    strategy: ApiStrategyKind
): Future[SubmitSyncCommitteeSelectionsResponse] {.
   async: (raises: [CancelledError, ValidatorApiError]).} =
  const
    RequestName = "submitBeaconCommitteeSelections"

  var failures: seq[ApiNodeFailure]

  case strategy
  of ApiStrategyKind.First, ApiStrategyKind.Best:
    let res =  vc.firstSuccessParallel(
      RestPlainResponse,
      SubmitSyncCommitteeSelectionsResponse,
      vc.SlotDuration,
      ViableNodeStatus,
      {BeaconNodeRole.Duties},
      submitSyncCommitteeSelectionsPlain(it, data)):
      if apiResponse.isErr():
        handleCommunicationError()
        ApiResponse[SubmitSyncCommitteeSelectionsResponse].err(
          apiResponse.error)
      else:
        let response = apiResponse.get()
        case response.status
        of 200:
          let res = decodeBytes(SubmitSyncCommitteeSelectionsResponse,
                                response.data, response.contentType)
          if res.isErr():
            handleUnexpectedData()
            ApiResponse[SubmitSyncCommitteeSelectionsResponse].err($res.error)
          else:
            ApiResponse[SubmitSyncCommitteeSelectionsResponse].ok(res.get())
        of 400:
          handle400()
          ApiResponse[SubmitSyncCommitteeSelectionsResponse].err(
            ResponseInvalidError)
        of 500:
          handle500()
          ApiResponse[SubmitSyncCommitteeSelectionsResponse].err(
            ResponseInternalError)
        of 501:
          handle501()
          ApiResponse[SubmitSyncCommitteeSelectionsResponse].err(
            ResponseNotImplementedError)
        of 503:
          handle503()
          ApiResponse[SubmitSyncCommitteeSelectionsResponse].err(
            ResponseNoSyncError)
        else:
          handleUnexpectedCode()
          ApiResponse[SubmitSyncCommitteeSelectionsResponse].err(
            ResponseUnexpectedError)

    if res.isErr():
      raise (ref ValidatorApiError)(msg: res.error, data: failures)
    return res.get()

  of ApiStrategyKind.Priority:
    vc.firstSuccessSequential(RestPlainResponse,
                              vc.SlotDuration,
                              ViableNodeStatus,
                              {BeaconNodeRole.Duties},
                              submitSyncCommitteeSelectionsPlain(it, data)):
      if apiResponse.isErr():
        handleCommunicationError()
        false
      else:
        let response = apiResponse.get()
        case response.status
        of 200:
          let res = decodeBytes(SubmitSyncCommitteeSelectionsResponse,
                                response.data, response.contentType)
          if res.isOk(): return res.get()
          handleUnexpectedData()
          false
        of 400:
          handle400()
          false
        of 500:
          handle500()
          false
        of 501:
          handle501()
          false
        of 503:
          handle503()
          false
        else:
          handleUnexpectedCode()
          false

    raise (ref ValidatorApiError)(
      msg: "Failed to submit sync committee selections", data: failures)

template submitProposerPreferencesRequest(
    client: RestClientRef, fork: ConsensusFork, data: untyped): untyped =
  when data is seq[PqSignedProposerPreferences]:
    submitProposerPreferences(client, data)
  else:
    submitProposerPreferences(client, fork, data)

proc submitProposerPreferences*(
    vc: ValidatorClientRef,
    data: seq[SignedProposerPreferences] | seq[PqSignedProposerPreferences]
): Future[int] {.async: (raises: [CancelledError, ValidatorApiError]).} =
  logScope: request = "submitProposerPreferences"
  if len(data) == 0:
    return 0
  let fork = vc.getConsensusFork(
    vc.forkAtEpoch(data[0].message.proposal_slot.epoch))
  let resp = vc.onceToAll(RestPlainResponse,
                          vc.SlotDuration,
                          ViableNodeStatus,
                          {BeaconNodeRole.BlockProposalPublish},
                          submitProposerPreferencesRequest(it, fork, data))
  if len(resp.data) == 0:
    # We did not get any response from beacon nodes.
    case resp.status
    of ApiOperation.Success:
      # This should not happen, there should be at least one
      # successfull response.
      return 0
    of ApiOperation.Timeout:
      debug "Unable to submit proposer preferences in time",
            timeout = vc.SlotDuration
      return 0
    of ApiOperation.Interrupt:
      debug "Proposer preferences submission was interrupted"
      return 0
    of ApiOperation.Failure:
      debug "Unexpected error happened while submitting proposer preferences"
      return 0
  else:
    var count = 0
    for apiResponse in resp.data:
      if apiResponse.data.isErr():
        debug "Unable to submit proposer preferences to beacon node",
              endpoint = apiResponse.node, error = apiResponse.data.error
      else:
        let response = apiResponse.data.get()
        if response.status == 200:
          inc(count)
        else:
          debug "Unable to submit proposer preferences to beacon node",
                status = response.status, endpoint = apiResponse.node,
                reason = response.getErrorMessage()
    return count
