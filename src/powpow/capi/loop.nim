# A high-performance, event notification library for Nim.
#
# (c) 2026 George Lemon | MIT License
#          Made by Humans from OpenPeeps
#          https://github.com/openpeeps/powpow

## powpow/capi/loop.nim - the event loop as a C ABI (powpow/loop.h).
##
## Wraps `powpow/loop.nim` behind opaque handles. Threading contract, which
## the C header documents function by function:
## - The embedder owns the thread that calls `powpow_loop_run`; every
##   callback fires there.
## - `powpow_loop_stop` and `powpow_loop_post` are safe from any thread.
##   Post uses `loop.postRaw` with an `allocShared` box, the one cross-thread
##   path the Nim loop documents as sound (no Nim closure environment ever
##   crosses threads; the loop thread frees the box after running the
##   callback).
## - Timers, defer and fd watching are loop-thread-only (or before run /
##   after it returns), matching the underlying Nim procs.
##
## Timer/fd/defer callbacks are C function pointer + userdata pairs captured
## in a small `ref` box that the Nim closure owns. Loop-thread confinement
## makes that capture safe: it is created, executed and released through the
## loop's own queues on one thread.

import ../loop
import ../types
import ./core

type
  PowpowLoopHandle* = ref object
    ## Opaque handle handed to C. Rooted in core's registry at create time.
    loop*: Loop

  PowpowLoopOptions* = object
    ## `powpow_loop_options_t` in C. First field records the compiled size.
    structSize*: uint32
    entries*: uint32

  PowpowLoopCallback* = proc(userdata: pointer) {.cdecl.}
  PowpowTimerCallback* = proc(userdata: pointer; timerId: uint64) {.cdecl.}
  PowpowFdCallback* = proc(userdata: pointer; fd: cint; events: uint32) {.cdecl.}

  LoopBox = ref object
    cb: PowpowLoopCallback
    userdata: pointer

  TimerBox = ref object
    cb: PowpowTimerCallback
    userdata: pointer

  FdBox = ref object
    cb: PowpowFdCallback
    userdata: pointer

  PostBox = object
    ## Unmanaged cell for cross-thread posts: plain fields only, allocated
    ## with allocShared by the posting thread, freed by the loop thread.
    cb: PowpowLoopCallback
    userdata: pointer

const
  evRead = 1'u32
  evWrite = 1'u32 shl 1
  evError = 1'u32 shl 2
  evHup = 1'u32 shl 3
  evAllKnown = evRead or evWrite or evError or evHup
  maxWatchableFd = cint(1_048_576) # watcher table bound, see loop.h

proc loopFromHandle*(h: pointer): Loop {.inline.} =
  ## The Nim loop behind a C handle. Internal helper for sibling CAPI
  ## modules; the caller must have validated `h` is non-nil. The handle
  ## pointer IS the wrapper ref value (object address), so convert it back
  ## to the ref type directly rather than dereferencing it.
  if h == nil:
    return nil
  var wrapper = cast[PowpowLoopHandle](h)
  result = wrapper.loop
  wasMoved(wrapper)

proc invalidArg(msg: string): cint {.inline.} =
  setLastError(msg)
  powErrInvalidArg

# ── Options and lifecycle ────────────────────────────────────────────────────

proc powpow_loop_options_init*(opts: ptr PowpowLoopOptions): cint {.
  exportc, cdecl, dynlib.} =
  ## Fill loop creation options with defaults (see loop.h).
  ffiGuard:
    if opts == nil:
      return invalidArg("powpow_loop_options_init: opts is NULL")
    if opts.structSize != 0 and
        opts.structSize < uint32(sizeof(PowpowLoopOptions)):
      return invalidArg("powpow_loop_options_init: struct_size too small")
    opts.structSize = uint32(sizeof(PowpowLoopOptions))
    opts.entries = 4096
    return powOk
  return powErrInternal

proc powpow_loop_create*(options: ptr PowpowLoopOptions;
                         outLoop: ptr ptr PowpowLoopHandle): cint {.
  exportc, cdecl, dynlib.} =
  ## Create an event loop (see loop.h). `options` may be nil for defaults.
  ffiGuard:
    if outLoop == nil:
      return invalidArg("powpow_loop_create: out_loop is NULL")
    outLoop[] = nil
    var entries = 4096
    if options != nil:
      if options.structSize != 0 and
          options.structSize < uint32(sizeof(PowpowLoopOptions)):
        return invalidArg("powpow_loop_create: options.struct_size too small")
      if options.entries != 0:
        entries = int(options.entries)
    let wrapper = PowpowLoopHandle(loop: newLoop(entries))
    let handle = cast[ptr PowpowLoopHandle](wrapper)
    var rootCast = cast[ref RootObj](cast[pointer](wrapper))
    registerHandle(cast[pointer](handle), rootCast)
    wasMoved(rootCast)
    outLoop[] = handle
    return powOk
  return powErrInternal

proc powpow_loop_destroy*(loop: ptr PowpowLoopHandle): cint {.
  exportc, cdecl, dynlib.} =
  ## Destroy a loop. NULL-safe. Call only after the run thread is joined.
  ensureInit()
  if loop == nil:
    return powOk
  try:
    var root = unregisterHandle(cast[pointer](loop))
    if root == nil:
      return invalidArg("powpow_loop_destroy: unknown loop handle")
    # Ownership of the registry root transfers to `wrapper` without a
    # refcount change (the cast does not inc), so mark `root` moved: both
    # variables alive at scope exit would otherwise decrement twice and
    # free the wrapper under itself.
    var wrapper = cast[PowpowLoopHandle](cast[pointer](root))
    wasMoved(root)
    wrapper.loop.close()
    return powOk
  except CatchableError as e:
    setLastError(e.msg)
    return powErrInternal
  except Defect as e:
    setLastError(e.msg)
    return powErrInternal

proc powpow_loop_run*(loop: ptr PowpowLoopHandle): cint {.exportc, cdecl, dynlib.} =
  ## Block serving events until powpow_loop_stop (see loop.h).
  ffiGuard:
    if loop == nil:
      return invalidArg("powpow_loop_run: loop is NULL")
    let lp = loopFromHandle(cast[pointer](loop))
    if lp.closed:
      setLastError("powpow_loop_run: loop is closed")
      return powErrClosed
    lp.run()
    return powOk
  return powErrInternal

proc powpow_loop_run_once*(loop: ptr PowpowLoopHandle;
                           timeoutMs: cint): cint {.exportc, cdecl, dynlib.} =
  ## Run a single poll iteration bounded by `timeout_ms` (see loop.h).
  ffiGuard:
    if loop == nil:
      return invalidArg("powpow_loop_run_once: loop is NULL")
    let lp = loopFromHandle(cast[pointer](loop))
    if lp.closed:
      setLastError("powpow_loop_run_once: loop is closed")
      return powErrClosed
    lp.beginRun()
    lp.poll(int(timeoutMs))
    lp.endRun()
    return powOk
  return powErrInternal

proc powpow_loop_stop*(loop: ptr PowpowLoopHandle): cint {.exportc, cdecl, dynlib.} =
  ## Thread-safe stop request. NULL-safe no-op.
  ensureInit()
  if loop == nil:
    return powOk
  try:
    loopFromHandle(cast[pointer](loop)).stop()
    return powOk
  except CatchableError as e:
    setLastError(e.msg)
    return powErrInternal
  except Defect as e:
    setLastError(e.msg)
    return powErrInternal

proc powpow_loop_is_running*(loop: ptr PowpowLoopHandle): cint {.
  exportc, cdecl, dynlib.} =
  ## 1 while the loop is running on some thread, else 0.
  ensureInit()
  if loop == nil:
    return cint(0)
  try:
    result = cint(loopFromHandle(cast[pointer](loop)).isRunning())
  except CatchableError:
    result = cint(0)
  except Defect:
    result = cint(0)

# ── Deferred and posted calls ────────────────────────────────────────────────

proc powpow_loop_defer*(loop: ptr PowpowLoopHandle;
                        cb: PowpowLoopCallback; userdata: pointer): cint {.
  exportc, cdecl, dynlib.} =
  ## Queue a callback for the next loop iteration (loop thread only).
  ffiGuard:
    if loop == nil:
      return invalidArg("powpow_loop_defer: loop is NULL")
    if cb == nil:
      return invalidArg("powpow_loop_defer: cb is NULL")
    let box = LoopBox(cb: cb, userdata: userdata)
    loopFromHandle(cast[pointer](loop)).deferCall(proc() =
      if box.cb != nil:
        box.cb(box.userdata))
    return powOk
  return powErrInternal

proc postTrampoline(data: pointer) {.nimcall, gcsafe.} =
  ## Loop-thread side of powpow_loop_post: unwrap the shared box, free it,
  ## then invoke the C callback. Runs via loop.postRaw, so no Nim closure
  ## environment crosses threads.
  let box = cast[ptr PostBox](data)
  let cb = box.cb
  let userdata = box.userdata
  deallocShared(data)
  {.cast(gcsafe).}:
    if cb != nil:
      cb(userdata)

proc powpow_loop_post*(loop: ptr PowpowLoopHandle;
                       cb: PowpowLoopCallback; userdata: pointer): cint {.
  exportc, cdecl, dynlib.} =
  ## Queue a callback from any thread (see loop.h). The callback owns
  ## `userdata` and must release it.
  ffiGuard:
    if loop == nil:
      return invalidArg("powpow_loop_post: loop is NULL")
    if cb == nil:
      return invalidArg("powpow_loop_post: cb is NULL")
    let box = cast[ptr PostBox](allocShared0(sizeof(PostBox)))
    box.cb = cb
    box.userdata = userdata
    loopFromHandle(cast[pointer](loop)).postRaw(postTrampoline,
                                                 cast[pointer](box))
    return powOk
  return powErrInternal

# ── Timers ───────────────────────────────────────────────────────────────────

proc timerIdToCu64(id: TimerId): uint64 {.inline.} =
  uint64(int(id))

proc powpow_loop_add_timer*(loop: ptr PowpowLoopHandle; delayMs: uint64;
                            cb: PowpowTimerCallback; userdata: pointer;
                            outTimerId: ptr uint64): cint {.exportc, cdecl, dynlib.} =
  ## Fire a callback once after `delay_ms` (see loop.h).
  ffiGuard:
    if loop == nil:
      return invalidArg("powpow_loop_add_timer: loop is NULL")
    if cb == nil:
      return invalidArg("powpow_loop_add_timer: cb is NULL")
    if outTimerId == nil:
      return invalidArg("powpow_loop_add_timer: out_timer_id is NULL")
    if delayMs > uint64(int.high):
      return invalidArg("powpow_loop_add_timer: delay_ms too large")
    let box = TimerBox(cb: cb, userdata: userdata)
    let id = loopFromHandle(cast[pointer](loop)).addTimer(int(delayMs),
      proc(timerId: int) =
        if box.cb != nil:
          box.cb(box.userdata, uint64(timerId)))
    outTimerId[] = timerIdToCu64(id)
    return powOk
  return powErrInternal

proc powpow_loop_add_interval*(loop: ptr PowpowLoopHandle; intervalMs: uint64;
                               cb: PowpowTimerCallback; userdata: pointer;
                               outTimerId: ptr uint64): cint {.exportc, cdecl, dynlib.} =
  ## Fire a callback every `interval_ms` until cancelled (see loop.h).
  ffiGuard:
    if loop == nil:
      return invalidArg("powpow_loop_add_interval: loop is NULL")
    if cb == nil:
      return invalidArg("powpow_loop_add_interval: cb is NULL")
    if outTimerId == nil:
      return invalidArg("powpow_loop_add_interval: out_timer_id is NULL")
    if intervalMs == 0:
      return invalidArg("powpow_loop_add_interval: interval_ms must be > 0")
    if intervalMs > uint64(int.high):
      return invalidArg("powpow_loop_add_interval: interval_ms too large")
    let box = TimerBox(cb: cb, userdata: userdata)
    let id = loopFromHandle(cast[pointer](loop)).addInterval(int(intervalMs),
      proc(timerId: int) =
        if box.cb != nil:
          box.cb(box.userdata, uint64(timerId)))
    outTimerId[] = timerIdToCu64(id)
    return powOk
  return powErrInternal

proc powpow_loop_cancel_timer*(loop: ptr PowpowLoopHandle;
                               timerId: uint64): cint {.exportc, cdecl, dynlib.} =
  ## Cancel a timer by id (see loop.h).
  ffiGuard:
    if loop == nil:
      return invalidArg("powpow_loop_cancel_timer: loop is NULL")
    if timerId == 0:
      return invalidArg("powpow_loop_cancel_timer: timer_id is 0 (invalid)")
    loopFromHandle(cast[pointer](loop)).cancelTimer(TimerId(int(timerId)))
    return powOk
  return powErrInternal

proc powpow_loop_pause_timer*(loop: ptr PowpowLoopHandle;
                              timerId: uint64): cint {.exportc, cdecl, dynlib.} =
  ## Pause a timer (see loop.h).
  ffiGuard:
    if loop == nil:
      return invalidArg("powpow_loop_pause_timer: loop is NULL")
    if timerId == 0:
      return invalidArg("powpow_loop_pause_timer: timer_id is 0 (invalid)")
    loopFromHandle(cast[pointer](loop)).pauseTimer(TimerId(int(timerId)))
    return powOk
  return powErrInternal

proc powpow_loop_resume_timer*(loop: ptr PowpowLoopHandle;
                               timerId: uint64): cint {.exportc, cdecl, dynlib.} =
  ## Resume a paused timer (see loop.h).
  ffiGuard:
    if loop == nil:
      return invalidArg("powpow_loop_resume_timer: loop is NULL")
    if timerId == 0:
      return invalidArg("powpow_loop_resume_timer: timer_id is 0 (invalid)")
    loopFromHandle(cast[pointer](loop)).resumeTimer(TimerId(int(timerId)))
    return powOk
  return powErrInternal

# ── Fd watching ──────────────────────────────────────────────────────────────

proc eventsToMask(events: set[EventType]): uint32 {.inline.} =
  result = 0
  if Read in events: result = result or evRead
  if Write in events: result = result or evWrite
  if Error in events: result = result or evError
  if Hup in events: result = result or evHup

proc powpow_loop_watch_fd*(loop: ptr PowpowLoopHandle; fd: cint;
                           events: uint32; edgeTriggered: cint;
                           cb: PowpowFdCallback; userdata: pointer): cint {.
  exportc, cdecl, dynlib.} =
  ## Watch a descriptor for readiness (see loop.h).
  ffiGuard:
    if loop == nil:
      return invalidArg("powpow_loop_watch_fd: loop is NULL")
    if cb == nil:
      return invalidArg("powpow_loop_watch_fd: cb is NULL")
    if fd < 0 or fd >= maxWatchableFd:
      return invalidArg("powpow_loop_watch_fd: fd out of supported range")
    if events == 0 or (events and not evAllKnown) != 0:
      return invalidArg("powpow_loop_watch_fd: events has unknown bits")
    var ev: set[EventType]
    if (events and evRead) != 0: ev.incl(Read)
    if (events and evWrite) != 0: ev.incl(Write)
    if (events and evError) != 0: ev.incl(Error)
    if (events and evHup) != 0: ev.incl(Hup)
    let box = FdBox(cb: cb, userdata: userdata)
    loopFromHandle(cast[pointer](loop)).register(int(fd), ev,
      proc(watchedFd: int; watchedEvents: set[EventType]) =
        if box.cb != nil:
          box.cb(box.userdata, cint(watchedFd), eventsToMask(watchedEvents)),
      edgeTriggered != 0)
    return powOk
  return powErrInternal

proc powpow_loop_unwatch_fd*(loop: ptr PowpowLoopHandle; fd: cint): cint {.
  exportc, cdecl, dynlib.} =
  ## Stop watching a descriptor (see loop.h).
  ffiGuard:
    if loop == nil:
      return invalidArg("powpow_loop_unwatch_fd: loop is NULL")
    if fd < 0 or fd >= maxWatchableFd:
      return invalidArg("powpow_loop_unwatch_fd: fd out of supported range")
    loopFromHandle(cast[pointer](loop)).unregister(int(fd))
    return powOk
  return powErrInternal
