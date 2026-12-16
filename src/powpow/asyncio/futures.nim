# Async futures for the powpow event loop.
#
# Mirrors the `std/asyncfutures` API shape (`Future[T]`, `newFuture`,
# `complete`, `fail`, `addCallback`, ...) so code written against
# `std/asyncdispatch` ports easily. The dispatcher hook (`callSoon`) is
# wired to `powpow/loop.postToLoop` by `powpow/asyncio/eventloop` instead of the
# asyncdispatch dispatcher.

type
  CallbackFunc* = proc() {.closure, gcsafe.}
  SettleFunc* = proc(fut: FutureBase) {.closure, gcsafe.}

  FutureBase* = ref object of RootObj
    callbacks: seq[CallbackFunc]
    # Sync settle callbacks (addSettleCallback, loop-thread only):
    # inline small-buffer storage avoids a seq allocation on the
    # first registration per future (barriers register once each).
    settleInline: array[2, SettleFunc]
    settleCount: int
    settleOverflow: seq[SettleFunc]
    finished*: bool
    error*: ref Exception
    cancelled*: bool

  Future*[T] = ref object of FutureBase
    value: T

  FutureVar*[T] = distinct Future[T]

  FutureError* = object of Defect
    cause*: FutureBase

  CancelledError* = object of CatchableError
  TimeoutError* = object of CatchableError

const NimAsyncContinueSuffix* = "NimAsyncContinue"

var callSoonProc {.threadvar.}: proc(cbproc: CallbackFunc) {.closure, gcsafe.}

proc getCallSoonProc*(): proc(cbproc: CallbackFunc) {.closure, gcsafe.} =
  callSoonProc

proc setCallSoonProc*(p: proc(cbproc: CallbackFunc) {.closure, gcsafe.}) =
  callSoonProc = p

proc callSoon*(cbproc: CallbackFunc) =
  if callSoonProc.isNil:
    cbproc()
  else:
    callSoonProc(cbproc)

proc newFuture*[T](fromProc: string = "unspecified"): Future[T] =
  ## Create a pending future. `fromProc` is kept for API parity and debugging.
  result = Future[T]()
  result.callbacks = @[]
  result.finished = false
  result.cancelled = false
  when compiles(result.value):
    discard fromProc

proc newFutureVar*[T](fromProc = "unspecified"): FutureVar[T] =
  let fo = newFuture[T](fromProc)
  result = FutureVar[T](fo)

# ── Internal void-future pool ─────────────────────────────────────────────────
# Scope-local one-shot waiters (locks, events, queues, stream reads) are
# created, awaited exactly once and dropped. Recycling those instead of
# allocating per wait is safe precisely because they never escape: no user
# code can hold, re-await or read them afterwards, and no callback outlives
# the wait (wakeOne removes the waiter before completing it).
# withTimeout/race barriers are deliberately NOT pooled: the loser's callback
# stays registered after the winner resumes us and would complete a recycled
# object belonging to a later barrier (see timers.withTimeout, tasks.race).
# Leaks are always in the safe direction (a missed release just allocates).

const MaxVoidPoolSize* = 256

var
  voidPool {.threadvar.}: seq[Future[void]]
  voidPoolHits {.threadvar.}: int
  voidPoolAllocs {.threadvar.}: int

proc acquireVoidFuture*(fromProc = "internal"): Future[void] =
  ## Pop a recycled `Future[void]` or allocate a fresh one. Pair with
  ## `releaseVoidFuture` once settled and never awaited/stored again.
  if voidPool.len > 0:
    inc voidPoolHits
    result = voidPool.pop()
    result.finished = false
    result.cancelled = false
    result.error = nil
  else:
    inc voidPoolAllocs
    result = newFuture[void](fromProc)

proc releaseVoidFuture*(fut: Future[void]) =
  ## Return a settled scope-local waiter for reuse. The caller guarantees it
  ## will never be awaited, completed or read again. Never call this on a
  ## future that escapes to user code (send/connectAsync results, sleepAsync,
  ## gather elements): a recycled-then-reused object would corrupt readers.
  if fut != nil and voidPool.len < MaxVoidPoolSize:
    fut.callbacks.setLen(0) # keep the buffer for the next waiter list
    fut.settleInline = default(array[2, SettleFunc])
    fut.settleCount = 0
    fut.settleOverflow.setLen(0)
    voidPool.add(fut)

proc futurePoolStats*(): tuple[hits, allocs: int] =
  ## Pool effectiveness counters (acquire hits vs fresh allocations).
  (voidPoolHits, voidPoolAllocs)

proc clean*[T](future: FutureVar[T]) =
  ## Reset a `FutureVar` so it can be awaited again.
  let f = Future[T](future)
  f.finished = false
  f.error = nil
  f.cancelled = false

proc checkFinished[T](future: Future[T]) =
  when not defined(release):
    if future.finished:
      var err = newException(FutureError,
        "An attempt was made to complete a Future more than once.")
      err.cause = future
      raise err

proc invokeCallbacks(fut: FutureBase) =
  var cbs = move(fut.callbacks)
  # Synchronous settle callbacks first (internal loop-thread barriers):
  # they observe settlement inline, before queued continuations run.
  # Take-and-nil each slot before calling: a settle callback may
  # complete or cancel other futures reentrantly, and this future is
  # already finished so no new slot can be appended meanwhile.
  let nInline = fut.settleCount
  fut.settleCount = 0
  var overCbs = move(fut.settleOverflow)
  for i in 0 ..< nInline:
    let cb = fut.settleInline[i]
    fut.settleInline[i] = nil
    cb(fut)
  for cb in overCbs:
    cb(fut)
  overCbs.setLen(0)
  if fut.settleOverflow.len == 0:
    fut.settleOverflow = move(overCbs)
  # fut.callbacks is empty while these run; hand the buffer back afterwards
  # so pooled waiters reuse it instead of reallocating per wait.
  for cb in cbs:
    callSoon(cb)
  cbs.setLen(0)
  if fut.callbacks.len == 0:
    fut.callbacks = move(cbs)
  # else: a synchronously-dispatched callback (pre-loop callSoon) appended
  # meanwhile — keep that list, drop the recycled buffer.

proc complete*[T](fut: Future[T], val: T) =
  ## Complete with a value. Raises `FutureError` on double completion.
  ## The `when` guard matters for generic async procs (e.g. `race[T]`
  ## instantiated with `T = void`): the transform emits this generic
  ## call, and void futures have no `value` field to assign.
  checkFinished(fut)
  when T isnot void:
    fut.value = val
  fut.finished = true
  invokeCallbacks(fut)

proc complete*(fut: Future[void], val: Future[void] = nil) =
  ## Complete a `Future[void]`. The optional second arg exists so the
  ## `{.async.}` transform can emit uniform `complete(retFut, result)` code
  ## for void and non-void procs alike.
  checkFinished(fut)
  fut.finished = true
  invokeCallbacks(fut)

proc complete*[T](fv: FutureVar[T]) =
  ## Complete a `FutureVar[T]` from its current `result` value.
  ## Used by the `{.async.}` transform for `FutureVar` params.
  let fut = Future[T](fv)
  if not fut.finished:
    fut.finished = true
    invokeCallbacks(fut)

proc complete*[T](fv: FutureVar[T], val: T) =
  let fut = Future[T](fv)
  complete(fut, val)

proc fail*[T](fut: Future[T], error: ref Exception) =
  ## Fail with an exception. Raises `FutureError` on double completion.
  checkFinished(fut)
  fut.error = error
  fut.finished = true
  invokeCallbacks(fut)

proc cancel*[T](fut: Future[T]) =
  ## Cancel a pending future. Completed futures are left untouched.
  if fut.finished:
    return
  fut.cancelled = true
  fut.error = newException(CancelledError, "Future cancelled")
  fut.finished = true
  invokeCallbacks(fut)

proc finished*[T](fut: Future[T]): bool {.inline.} =
  fut != nil and fut.finished

proc finished*(fut: FutureBase): bool {.inline.} =
  fut != nil and fut.finished

proc failed*[T](fut: Future[T]): bool {.inline.} =
  fut.finished and fut.error != nil and not fut.cancelled

proc cancelled*[T](fut: Future[T]): bool {.inline.} =
  fut != nil and fut.cancelled

proc read*[T](fut: Future[T]): T =
  ## Get the value, re-raising stored errors. Must only be called when finished.
  ## For `Future[void]` this just re-raises on failure.
  if fut.cancelled:
    raise fut.error
  if fut.error != nil:
    raise fut.error
  when T isnot void:
    result = fut.value

proc addCallback*[T](fut: Future[T], cb: proc() {.closure, gcsafe.}) =
  ## Run `cb` when `fut` settles. Runs immediately (via `callSoon`) if already finished.
  if fut.finished:
    callSoon(cb)
  else:
    fut.callbacks.add(cb)

proc addCallback*[T](fut: Future[T], cb: proc(fut: Future[T]) {.closure, gcsafe.}) =
  let wrapper = proc() {.closure, gcsafe.} =
    cb(fut)
  addCallback(fut, wrapper)

proc addCallback*(fut: FutureBase, cb: proc() {.closure, gcsafe.}) =
  if fut.finished:
    callSoon(cb)
  else:
    fut.callbacks.add(cb)

proc addSettleCallback*[T](fut: Future[T], cb: SettleFunc) =
  ## Internal synchronous settlement hook for loop-thread barriers
  ## (awaitAll/TaskGroup). Unlike `addCallback`, `cb` runs inline on
  ## the thread completing `fut`, before queued continuations:
  ## loop-thread callers only (futures settle on the loop thread via
  ## `complete`/`completeThreadsafe`). Already-finished futures run
  ## `cb(fut)` immediately. One shared closure can serve a whole
  ## barrier (it receives the settled future), avoiding one queued
  ## microtask and one closure allocation per future at scale.
  if fut.finished:
    cb(fut)
  elif fut.settleCount < fut.settleInline.len:
    fut.settleInline[fut.settleCount] = cb
    inc fut.settleCount
  else:
    fut.settleOverflow.add(cb)

proc `==`*[T](a, b: Future[T]): bool {.inline.} =
  cast[pointer](a) == cast[pointer](b)

proc readyFuture*[T](val: T): Future[T] =
  ## An already-completed future, useful for fast paths.
  result = newFuture[T]("readyFuture")
  result.complete(val)

proc readyFuture*(): Future[void] =
  result = newFuture[void]("readyFuture")
  result.complete()

proc failedFuture*[T](err: ref Exception): Future[T] =
  result = newFuture[T]("failedFuture")
  result.fail(err)
