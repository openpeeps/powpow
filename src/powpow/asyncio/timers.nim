# Timer helpers: `sleepAsync` and timeouts.
#
# Built on powpow's hierarchical timer wheel (`addTimer`/`cancelTimer`).

from ../loop import Loop, addTimer, deferCall
import ./futures
import ./eventloop as asyncloop
import ./asyncmacro
export futures
export asyncmacro

proc sleepAsync*(ms: int, loop: Loop = nil): Future[void] =
  ## Complete after `ms` milliseconds without blocking the loop.
  let lp = resolveLoop(loop)
  result = newFuture[void]("sleepAsync")
  if ms <= 0:
    let fut = result
    lp.deferCall(proc() =
      if not fut.finished:
        fut.complete())
  else:
    let fut = result
    discard lp.addTimer(ms) do (id: int):
      if not fut.finished:
        fut.complete()

proc withTimeout*[T](fut: Future[T], timeoutMs: int,
    loop: Loop = nil): Future[T] {.async.} =
  ## Await `fut`, raising `TimeoutError` if it takes longer than `timeoutMs`.
  ## `timeoutMs < 0` waits indefinitely.
  if timeoutMs < 0:
    return await fut
  let lp = resolveLoop(loop)
  let timeoutFut = sleepAsync(timeoutMs, lp)
  var winner: int = -1
  let wf = acquireVoidFuture("withTimeout.race")
  proc onDone(idx: int): CallbackFunc =
    result = proc() {.closure, gcsafe.} =
      if not wf.finished:
        winner = idx
        wf.complete()
  let cb0 = onDone(0)
  let cb1 = onDone(1)
  fut.addCallback(cb0)
  timeoutFut.addCallback(cb1)
  if fut.finished and not wf.finished:
    winner = 0
    wf.complete()
  elif timeoutFut.finished and not wf.finished:
    winner = 1
    wf.complete()
  await wf
  releaseVoidFuture(wf)
  if winner == 0:
    return fut.read()
  else:
    if not fut.finished:
      fut.cancel()
    raise newException(TimeoutError, "operation timed out after " &
      $timeoutMs & "ms")
