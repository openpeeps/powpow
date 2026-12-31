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

proc awaitAll[T](futs: seq[Future[T]]): Future[void] {.async.} =
  ## Barrier over `futs`: settle when all succeed, or fail fast on the
  ## first error (chronological; settle callbacks run inline at
  ## completion) after cancelling every unfinished sibling.
  ## Cancelling settles the sibling's result future; the async driver
  ## drops its stale continuation, so no double-complete.
  if futs.len == 0:
    return
  for f in futs:
    if f == nil:
      raise newException(ValueError, "awaitAll: nil future in seq")
  # Dedicated heap barrier (same lifetime rule as race/withTimeout):
  # sibling callbacks may fire after this proc has returned and must
  # never touch pooled state.
  type Barrier = ref object
    remaining: int
    firstErr: ref Exception
    done: Future[void]
  let bar = Barrier(remaining: futs.len, firstErr: nil,
                    done: newFuture[void]("awaitAll"))
  let b = bar
  # One shared settle closure for the whole barrier (receives the
  # settled future, runs inline when it settles on the loop thread).
  let onSettle = proc(doneFut: FutureBase) {.closure, gcsafe.} =
    if b.done.finished or b.firstErr != nil:
      return
    let f = cast[Future[T]](doneFut)
    if f.failed or f.cancelled:
      b.firstErr = f.error
      for sf in futs:
        if sf != nil and not sf.finished:
          sf.cancel()
      if not b.done.finished:
        b.done.complete()
      return
    dec b.remaining
    if b.remaining == 0 and not b.done.finished:
      b.done.complete()
  for f in futs:
    f.addSettleCallback(onSettle)
  await bar.done
  if bar.firstErr != nil:
    raise bar.firstErr

proc gather*[T](futs: seq[Future[T]]): Future[seq[T]] {.async.} =
  ## Wait for all futures concurrently, collecting values in input
  ## order. Fails fast: the first error (chronological) cancels every
  ## unfinished sibling and is re-raised here.
  when T is void:
    {.error: "use allFutures() or the Future[void] gather() overload for void futures".}
  result = newSeq[T](futs.len)
  await awaitAll(futs)
  for i, f in futs:
    result[i] = f.read()

proc gather*(futs: seq[Future[void]]): Future[void] {.async.} =
  ## Void-future overload: waits for all, returns nothing. Fails fast
  ## like the generic overload (siblings cancelled on first error).
  await awaitAll(futs)

proc allFutures*[T](futs: seq[Future[T]]): Future[void] {.async.} =
  ## Wait for every future, discarding values. Fails fast on the
  ## first error observed, cancelling unfinished siblings.
  await awaitAll(futs)

type TaskGroup* = ref object
  ## Structured-concurrency nursery: spawn futures into the group,
  ## then `join` once. The first spawned future to fail (or be
  ## cancelled) cancels every other unfinished member and makes
  ## `join` re-raise that error. Spawn all members before joining;
  ## spawning after `join` raises ValueError.
  remaining: int
  firstErr: ref Exception
  doneFut: Future[void]
  cancels: seq[proc() {.closure, gcsafe.}]
  sealed: bool

proc newTaskGroup*(): TaskGroup =
  TaskGroup(remaining: 0, firstErr: nil,
            doneFut: newFuture[void]("TaskGroup.join"),
            cancels: @[], sealed: false)

proc spawn*[T](g: TaskGroup, fut: Future[T]): Future[T] {.discardable.} =
  ## Register `fut` in group `g` and return it (await it directly or
  ## after `join`). Call from the loop thread. Registration only
  ## tracks settlement: on the first member failure/cancellation the
  ## group cancels all other members.
  if g == nil:
    raise newException(ValueError, "spawn: nil TaskGroup")
  if fut == nil:
    raise newException(ValueError, "spawn: nil future")
  if g.sealed:
    raise newException(ValueError, "spawn: TaskGroup already joined")
  result = fut
  inc g.remaining
  let ff = fut
  g.cancels.add(proc() {.closure, gcsafe.} =
    if not ff.finished:
      ff.cancel())
  ff.addSettleCallback(proc(doneFut: FutureBase) {.closure, gcsafe.} =
    if g.doneFut.finished:
      return
    let f = cast[Future[T]](doneFut)
    if f.failed or f.cancelled:
      if g.firstErr == nil:
        g.firstErr = f.error
        for c in g.cancels:
          c()
        if not g.doneFut.finished:
          g.doneFut.complete()
      return
    dec g.remaining
    if g.remaining == 0 and g.sealed and not g.doneFut.finished:
      g.doneFut.complete())

proc join*(g: TaskGroup): Future[void] {.async.} =
  ## Seal the group and wait for all members. Re-raises the first
  ## member error (chronological); members were cancelled when it
  ## landed. Seals against further `spawn` calls.
  if g == nil:
    raise newException(ValueError, "join: nil TaskGroup")
  g.sealed = true
  if g.firstErr == nil and g.remaining == 0 and not g.doneFut.finished:
    g.doneFut.complete()
  await g.doneFut
  if g.firstErr != nil:
    raise g.firstErr

proc cancel*(g: TaskGroup) =
  ## Cancel every unfinished member. `join` then raises the resulting
  ## CancelledError (unless a real error landed first).
  if g == nil:
    return
  for c in g.cancels:
    c()

type RaceBarrier = ref object
  winner: int
  done: Future[void]

proc watchRace[T](f: Future[T]; idx: int; bar: RaceBarrier) {.inline.} =
  ## Per-call helper: `idx` arrives as a parameter, so each callback
  ## captures its own copy. A loop-body `let idx = i` is shared
  ## across iterations by Nim closures - every callback then
  ## reported the last index, race returned a still-pending loser's
  ## `read()` (the default value) and never cancelled the rest.
  f.addCallback(proc() {.closure, gcsafe.} =
    if not bar.done.finished:
      bar.winner = idx
      bar.done.complete())

proc race*[T](futs: seq[Future[T]]): Future[T] {.async.} =
  ## Complete with the first settled future (value or error).
  if futs.len == 0:
    raise newException(ValueError, "race() requires at least one future")
  # Same lifetime rule as withTimeout: loser callbacks fire after we return
  # (cancelled losers settle via callSoon) and must not touch a pooled future
  # that a later race/withTimeout has reused. Dedicated heap barrier instead.
  let bar = RaceBarrier(winner: -1, done: newFuture[void]("race"))
  for i, f in futs:
    watchRace(f, i, bar)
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
