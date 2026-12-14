# Default-loop management + blocking drivers on top of powpow.
#
# Both loop models are supported: pass an explicit `powpow.Loop` everywhere,
# or rely on the thread-local default (`getDefaultLoop`). Async procs take an
# optional `loop` param defaulting to nil meaning "use the default".

import ../loop
import ./futures
export Loop, TimerId, newLoop
export futures

var defaultLoop {.threadvar.}: Loop

proc ensureCallSoonHook(loop: Loop) =
  ## Wire future continuations into this loop via `postToLoop`: they run on the
  ## next poll iteration and wake a blocking `poll()`. A bare `deferCall` would
  ## deadlock `runUntilComplete`: a continuation queued during `poll()`'s
  ## deferred phase would sit unrun while the same `poll()` sleeps forever.
  let captured = loop
  setCallSoonProc(proc(cbproc: CallbackFunc) {.closure, gcsafe.} =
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

proc stopLoop*(loop: Loop = nil) {.inline.} =
  resolveLoop(loop).stop()

proc closeLoop*(loop: Loop = nil) =
  let lp = if loop == nil: defaultLoop else: loop
  if lp != nil and not lp.closed:
    lp.close()
  if loop == nil or lp == defaultLoop:
    defaultLoop = nil
