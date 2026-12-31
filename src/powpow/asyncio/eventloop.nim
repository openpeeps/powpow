# Default-loop management + blocking drivers on top of powpow.
#
# Both loop models are supported: pass an explicit `powpow.Loop` everywhere,
# or rely on the thread-local default (`getDefaultLoop`). Async procs take an
# optional `loop` param defaulting to nil meaning "use the default".

import std/typetraits
import ../loop
import ./futures
export Loop, TimerId, newLoop
export futures

var defaultLoop {.threadvar.}: Loop

proc ensureCallSoonHook*(loop: Loop) =
  ## Wire future continuations into this loop. Loop-thread continuations use
  ## `nextTick` (no wake: `poll` drains microtasks before blocking); off-thread
  ## completions fall back to `postToLoop` with wake. `runUntilComplete` keeps
  ## its explicit wake-on-settle for the watched future itself.
  ## NOTE: completing a future off the loop thread is legacy/unsupported —
  ## the foreign closure + queue realloc risk heap unsoundness. Complete from
  ## workers via `completeThreadsafe`/`failThreadsafe`, which settle on the
  ## loop thread so continuations always take the `nextTick` path.
  let captured = loop
  setCallSoonProc(proc(cbproc: CallbackFunc) {.closure, gcsafe.} =
    if captured.isLoopThread():
      captured.nextTick(cbproc)
    else:
      captured.postToLoop(cbproc))

proc getDefaultLoop*(): Loop =
  ## Thread-local default loop, created on first use.
  if defaultLoop == nil or defaultLoop.closed:
    defaultLoop = newLoop()
    ensureCallSoonHook(defaultLoop)
  result = defaultLoop

proc setDefaultLoop*(loop: Loop) =
  defaultLoop = loop
  if loop != nil and not loop.closed:
    ensureCallSoonHook(loop)

proc resolveLoop*(loop: Loop = nil): Loop {.inline.} =
  ## nil means "use the default loop".
  if loop == nil: getDefaultLoop() else: loop

proc pumpOnce*(loop: Loop = nil, timeoutMs: int = -1) {.inline.} =
  ## Single poll iteration. `timeoutMs < 0` lets the loop derive the wait
  ## from its timer wheel.
  resolveLoop(loop).poll(timeoutMs)

proc runUntilComplete*[T](fut: Future[T],
    loop: Loop = nil): T =
  ## Block driving `loop` until `fut` settles, then return/raise.
  let lp = resolveLoop(loop)
  ensureCallSoonHook(lp)
  # Wake-on-settle: the blocking wait inside poll() must not outlive this
  # future. A completion can land mid-poll() (deferred/posted/timer phase),
  # after which that same poll() would block with nothing left to wake it —
  # the watched future itself carries no callbacks (waitFor polls the flag).
  # Registering a no-op wake guarantees the wait is interrupted.
  fut.addCallback(proc() {.closure, gcsafe.} =
    lp.postToLoop(proc() = discard))
  while not fut.finished:
    if lp.stopped or lp.closed:
      break
    # Non-blocking pass first: completions scheduled from callbacks
    # (drainPosted/deferred/timers) must be observed before any blocking
    # wait — a future can settle mid-poll(), and a blind blocking poll()
    # would then sleep forever with nothing left to wake it.
    lp.poll(0)
    if not fut.finished and not lp.stopped and not lp.closed:
      lp.poll()
  when T is void:
    fut.read()
  else:
    result = fut.read()

proc runMain*[T](main: Future[T], loop: Loop = nil): T =
  ## Entry point for programs: drive until `main` settles.
  runUntilComplete(main, loop)

proc voidCompleteFn(data: pointer) {.nimcall.} =
  let f = cast[Future[void]](data)
  if f != nil and not f.finished:
    f.complete()

proc completeThreadsafe*(loop: Loop, fut: Future[void]) =
  ## Complete a `Future[void]` on the loop thread. Safe from any thread:
  ## only a raw pointer crosses threads; the future itself is touched on the
  ## loop thread only. `loop` must be non-nil (workers have no thread-local
  ## default — pass the loop explicitly) and `fut` must be kept alive on the
  ## loop thread until delivery (an active `waitFor`/`await` does this).
  ## No-op when finished.
  ##
  ## Ownership rule (compiler-verified): on a foreign thread, pass `loop` and
  ## `fut` transiently — `cast[Loop](p).completeThreadsafe(...)` — and never
  ## bind a foreign `ref` to a named local or keep a `ref`-returning call
  ## result alive: both emit a cross-thread `eqdestroy` that corrupts ORC's
  ## per-thread cycle collector (verified crash). `string`/`seq[byte]`
  ## payloads are exempt (owned by-value copies, balanced on the poster).
  loop.postRaw(voidCompleteFn, cast[pointer](fut))

# ── Unmanaged completion slots (worker → loop value transfer) ────────────────
#
# No GC-tracked memory may cross threads (worker-created closures capturing
# managed state corrupt ORC's per-thread cycle registry — verified crash).
# Payloads therefore travel as raw bits: `supportsCopyMem` values move through
# an `allocShared` slot; strings/byte-seqs travel as byte copies rebuilt on
# the loop heap. Every refcount op runs on the thread that owns the count.

type
  ValueCompletion[T] = object  # unmanaged; allocShared on poster, freed on loop
    futP: pointer
    val: T                     # plain-bits payload (`supportsCopyMem` only)

  BytesCompletion = object     # unmanaged string/seq[byte] transfer
    futP: pointer
    isStr: bool
    len: int
    buf: pointer               # allocShared bytes, nil when len == 0

  FailCompletion = object      # unmanaged failure transfer
    futP: pointer
    len: int
    buf: pointer               # allocShared message bytes

proc completeValueFn[T](data: pointer) {.nimcall.} =
  let s = cast[ptr ValueCompletion[T]](data)
  let f = cast[Future[T]](s.futP)
  if f != nil and not f.finished:
    f.complete(s.val)
  `=destroy`(s[])
  deallocShared(s)

proc completeBytesFn[T](data: pointer) {.nimcall.} =
  let b = cast[ptr BytesCompletion](data)
  let f = cast[Future[T]](b.futP)
  if f != nil and not f.finished:
    when T is string:
      var str = newString(b.len)
      if b.len > 0:
        copyMem(addr str[0], b.buf, b.len)
      f.complete(str)
    else:
      var bs = newSeq[byte](b.len)
      if b.len > 0:
        copyMem(addr bs[0], b.buf, b.len)
      f.complete(bs)
  if b.buf != nil:
    deallocShared(b.buf)
  deallocShared(b)

proc completeThreadsafe*[T](loop: Loop, fut: Future[T], val: T) =
  ## Complete `fut` with `val` on the loop thread. Safe from any thread for
  ## plain-bits payloads (`supportsCopyMem(T)` — ints, floats, bools, enums,
  ## value objects) plus `string` / `seq[byte]` (byte-copied, rebuilt on the
  ## loop heap). Other managed types are rejected at compile time — move
  ## complex results via `threadpool.submitWork` or a `Channel`. `fut` must
  ## be kept alive on the loop thread until delivery (an active `waitFor` /
  ## `await` does this). No-op when already finished. Worker-side calls must
  ## pass `loop`/`fut` transiently — e.g. `cast[Loop](p).completeThreadsafe(...)`
  ## — never bind a foreign ref to a named local or hold a `ref`-returning
  ## call result (both emit a cross-thread `eqdestroy`, corrupting ORC's
  ## per-thread cycle collector).
  when supportsCopyMem(T):
    let s = cast[ptr ValueCompletion[T]](allocShared(sizeof(ValueCompletion[T])))
    s.futP = cast[pointer](fut)
    s.val = val
    loop.postRaw(completeValueFn[T], s)
  elif T is string or T is seq[byte]:
    let n = val.len
    var buf: pointer = nil
    if n > 0:
      buf = allocShared(n)
      copyMem(buf, unsafeAddr val[0], n)
    let s = cast[ptr BytesCompletion](allocShared(sizeof(BytesCompletion)))
    s.futP = cast[pointer](fut)
    s.isStr = T is string
    s.len = n
    s.buf = buf
    loop.postRaw(completeBytesFn[T], s)
  else:
    {.error: "completeThreadsafe supports plain-bits types (supportsCopyMem), string and seq[byte]; move complex results via threadpool.submitWork or a Channel".}

proc failFn[T](data: pointer) {.nimcall.} =
  let s = cast[ptr FailCompletion](data)
  let f = cast[Future[T]](s.futP)
  if f != nil and not f.finished:
    var msg = newString(s.len)
    if s.len > 0:
      copyMem(addr msg[0], s.buf, s.len)
    f.fail(newException(CatchableError, msg))
  if s.buf != nil:
    deallocShared(s.buf)
  deallocShared(s)

proc failThreadsafe*[T](loop: Loop, fut: Future[T], msg: string) =
  ## Fail `fut` with a `CatchableError(msg)` built on the loop thread. Safe
  ## from any thread: only message bytes cross (copied). Same lifetime and
  ## transient-call rules as `completeThreadsafe`. No-op when already finished.
  let n = msg.len
  var buf: pointer = nil
  if n > 0:
    buf = allocShared(n)
    copyMem(buf, unsafeAddr msg[0], n)
  let s = cast[ptr FailCompletion](allocShared(sizeof(FailCompletion)))
  s.futP = cast[pointer](fut)
  s.len = n
  s.buf = buf
  loop.postRaw(failFn[T], s)

proc stopLoop*(loop: Loop = nil) {.inline.} =
  resolveLoop(loop).stop()

proc closeLoop*(loop: Loop = nil) =
  let lp = if loop == nil: defaultLoop else: loop
  if lp != nil and not lp.closed:
    lp.close()
  if loop == nil or lp == defaultLoop:
    defaultLoop = nil
