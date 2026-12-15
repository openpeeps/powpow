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
  # Barrier must outlive this proc: the loser's callback fires after we
  # return (e.g. a 2s sleep outliving a fast win) and still touches the
  # barrier. A pooled void future would be reused by then, so the stale
  # callback would complete a *new* barrier early (or corrupt its winner).
  # Use a dedicated heap barrier + non-pooled future instead; stale
  # callbacks observe `done.finished` and become harmless no-ops.
  type Barrier = ref object
    winner: int
    done: Future[void]
  let bar = Barrier(winner: -1, done: newFuture[void]("withTimeout.race"))
  let b0 = bar
  fut.addCallback(proc() {.closure, gcsafe.} =
    if not b0.done.finished:
      b0.winner = 0
      b0.done.complete())
  let b1 = bar
  timeoutFut.addCallback(proc() {.closure, gcsafe.} =
    if not b1.done.finished:
      b1.winner = 1
      b1.done.complete())
  if fut.finished and not bar.done.finished:
    bar.winner = 0
    bar.done.complete()
  elif timeoutFut.finished and not bar.done.finished:
    bar.winner = 1
    bar.done.complete()
  await bar.done
  if bar.winner == 0:
    return fut.read()
  else:
    if not fut.finished:
      fut.cancel()
    raise newException(TimeoutError, "operation timed out after " &
      $timeoutMs & "ms")
