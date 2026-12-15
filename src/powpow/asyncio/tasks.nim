# Task combinators mirroring `std/asyncdispatch` names.
#
# `waitFor` blocks the calling thread driving the loop; everything else is
# itself async (`gather`, `race`, `withTimeout` lives in timers).

from ../loop import Loop
import ./futures
import ./eventloop as asyncloop
import ./asyncmacro
export futures
export asyncmacro

proc waitFor*[T](fut: Future[T], loop: Loop = nil): T =
  ## Block driving `loop` until `fut` settles. Returns/raises like `read`.
  runUntilComplete(fut, resolveLoop(loop))

proc waitFor*(fut: Future[void], loop: Loop = nil) =
  runUntilComplete(fut, resolveLoop(loop))

proc asyncCheck*[T](fut: Future[T]) =
  ## Hold a reference so the future's continuations keep running; log errors.
  fut.addCallback(proc() {.closure, gcsafe.} =
    if fut.failed:
      try:
        raise fut.error
      except Exception as e:
        stderr.writeLine("asyncCheck: unhandled exception: " & e.msg))

proc gather*[T](futs: seq[Future[T]]): Future[seq[T]] {.async.} =
  ## Wait for all futures, in order. Fails fast on the first error.
  when T is void:
    {.error: "use allFutures() or the Future[void] gather() overload for void futures".}
  result = newSeq[T](futs.len)
  for i, f in futs:
    result[i] = await f

proc gather*(futs: seq[Future[void]]): Future[void] {.async.} =
  ## Void-future overload: waits for all, returns nothing.
  for f in futs:
    await f

proc allFutures*[T](futs: seq[Future[T]]): Future[void] {.async.} =
  ## Wait for every future to settle, discarding values. Fails fast on error.
  for f in futs:
    await f

proc race*[T](futs: seq[Future[T]]): Future[T] {.async.} =
  ## Complete with the first settled future (value or error).
  if futs.len == 0:
    raise newException(ValueError, "race() requires at least one future")
  # Same lifetime rule as withTimeout: loser callbacks fire after we return
  # (cancelled losers settle via callSoon) and must not touch a pooled future
  # that a later race/withTimeout has reused. Dedicated heap barrier instead.
  type Barrier = ref object
    winner: int
    done: Future[void]
  let bar = Barrier(winner: -1, done: newFuture[void]("race"))
  for i, f in futs:
    let idx = i
    let ff = f
    let b = bar
    ff.addCallback(proc() {.closure, gcsafe.} =
      if not b.done.finished:
        b.winner = idx
        b.done.complete())
  for f in futs:
    if f.finished and not bar.done.finished:
      bar.winner = 0
      for i, ff in futs:
        if ff.finished:
          bar.winner = i
          break
      bar.done.complete()
      break
  await bar.done
  var winner = bar.winner
  if winner < 0:
    winner = 0
    for i, f in futs:
      if f.finished:
        winner = i
        break
  for i, f in futs:
    if i != winner and not f.finished:
      f.cancel()
  return futs[winner].read()
