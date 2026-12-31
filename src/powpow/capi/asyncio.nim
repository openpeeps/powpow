# A high-performance, event notification library for Nim.
#
# (c) 2026 George Lemon | MIT License
#          Made by Humans from OpenPeeps
#          https://github.com/openpeeps/powpow

## powpow/capi/asyncio.nim - awaitable operations as a C ABI
## (powpow/asyncio.h).
##
## Design: ONE opaque future handle with a runtime kind tag
## (VOID/INT64/BUFFER/HOSTS) instead of a C type per payload. State,
## error, cancel, callback, wait and the combinators (with_timeout,
## race, gather) therefore have a single signature each; only payload
## reads/completions are per-kind functions, and they validate the
## tag at runtime. Internally one wrapper holds the matching native
## `Future[T]`; combinators delegate to the native generics per kind
## (timers.withTimeout, tasks.race) and gather is a small settle-
## callback barrier mirroring tasks.awaitAll's fail-fast semantics.
##
## Loops: a NULL loop argument resolves to the calling thread's
## default loop (eventloop.getDefaultLoop / setDefaultLoop), matching
## the native `resolveLoop`. The default-loop handle handed to C is
## an unregistered alias wrapper: powpow_loop_destroy on it is
## rejected as an unknown handle, so hosts cannot destroy a loop the
## library owns; close goes through powpow_asyncio_close_default_loop.
##
## Threading: everything except the *_threadsafe completions is
## loop-thread confined (documented in the header). Threadsafe
## completion follows the verified pattern from asyncio/files.nim:
## only raw pointers are extracted on the foreign thread and cast
## back in call position, so no refcount op ever runs on a reference
## owned by another thread; payloads cross as copies.
##
## Destroying a pending future marks its callback boxes dead: the
## native callbacks still run on settle but suppress the C call.

import ../asyncio/futures
import ../asyncio/eventloop
import ../asyncio/timers
import ../asyncio/tasks
import ../asyncio/sync
import ../asyncio/resolve
import ../asyncio/files
from ../net/dns import DnsError
import ../threadpool
import ./core
import ./loop as capiloop
import ./threadpool as capipool

type
  PowpowFutureKind = enum
    fkVoid = 0, fkInt64 = 1, fkBuffer = 2, fkHosts = 3

  PowpowFutureState = enum
    fsPending = 0, fsSucceeded = 1, fsFailed = 2, fsCancelled = 3

  PowpowFutureErrorKind = enum
    fekNone = 0, fekCancelled = 1, fekTimeout = 2, fekIo = 3, fekOther = 4

  PowpowFutureCallback* = proc(fut: ptr PowpowFutureHandle;
                                userdata: pointer) {.cdecl.}

  FutureCallbackBox = ref object
    cb: PowpowFutureCallback
    userdata: pointer
    wrapper: PowpowFutureHandle
    alive: bool

  PowpowFutureHandle* = ref object
    ## Opaque future handle, rooted in this module's registry.
    kind: PowpowFutureKind
    loop: Loop
    futVoid: Future[void]
    futInt: Future[int64]
    futBuf: Future[seq[byte]]
    futHosts: Future[seq[string]]
    boxes: seq[FutureCallbackBox]
    hostsCache: seq[string]   # filled lazily by hosts_at (read() copies)
    hostsCached: bool
    errorMsg: string          # captured on first error_message query
    destroyed: bool

  PowpowAsyncLockHandle* = ref object
    lockObj: AsyncLock
    loop: Loop

  PowpowAsyncEventHandle* = ref object
    eventObj: AsyncEvent
    loop: Loop

  PowpowAsyncSemaphoreHandle* = ref object
    semObj: AsyncSemaphore
    loop: Loop

  PowpowAsyncQueueBytesHandle* = ref object
    queueObj: AsyncQueue[seq[byte]]
    loop: Loop

  GatherBarrier = ref object
    remaining: int
    firstErr: ref Exception
    done: Future[void]
    cancels: seq[proc() {.closure, gcsafe.}]

var
  futureRegistry: HandleRegistry[PowpowFutureHandle]
  lockRegistry: HandleRegistry[PowpowAsyncLockHandle]
  eventRegistry: HandleRegistry[PowpowAsyncEventHandle]
  semRegistry: HandleRegistry[PowpowAsyncSemaphoreHandle]
  queueRegistry: HandleRegistry[PowpowAsyncQueueBytesHandle]
  defaultBox {.threadvar.}: capiloop.PowpowLoopHandle

initRegistry(futureRegistry)
initRegistry(lockRegistry)
initRegistry(eventRegistry)
initRegistry(semRegistry)
initRegistry(queueRegistry)

proc invalidArg(msg: string): cint {.inline.} =
  setLastError(msg)
  powErrInvalidArg

# ── Loop resolution ──────────────────────────────────────────────────────────

proc resolveLoopH(loopH: ptr capiloop.PowpowLoopHandle): Loop {.inline.} =
  ## NULL means the calling thread's default loop (native parity).
  ## Resolving also wires the futures callSoon hook to `loop` on this
  ## thread, so continuations of futures created here dispatch on it.
  if loopH == nil:
    result = getDefaultLoop()
  else:
    result = capiloop.loopFromHandle(cast[pointer](loopH))
  if result != nil and not result.closed:
    ensureCallSoonHook(result)

proc loopClosed(lp: Loop; what: string): bool {.inline.} =
  if lp == nil or lp.closed:
    setLastError(what & ": loop is closed")
    true
  else:
    false

# ── Future wrappers ──────────────────────────────────────────────────────────

proc futureFromHandle(h: ptr PowpowFutureHandle): PowpowFutureHandle {.inline.} =
  if h == nil:
    return nil
  var tmp = cast[PowpowFutureHandle](cast[pointer](h))
  result = tmp
  wasMoved(tmp)

proc baseOf(w: PowpowFutureHandle): FutureBase {.inline.} =
  case w.kind
  of fkVoid: cast[FutureBase](w.futVoid)
  of fkInt64: cast[FutureBase](w.futInt)
  of fkBuffer: cast[FutureBase](w.futBuf)
  of fkHosts: cast[FutureBase](w.futHosts)

proc stateOf(base: FutureBase): PowpowFutureState {.inline.} =
  if base == nil or not base.finished:
    fsPending
  elif base.cancelled:
    fsCancelled
  elif base.error != nil:
    fsFailed
  else:
    fsSucceeded

proc errorKindOf(w: PowpowFutureHandle): PowpowFutureErrorKind {.inline.} =
  let base = baseOf(w)
  if base == nil or not base.finished or base.error == nil and not base.cancelled:
    return fekNone
  if base.cancelled:
    return fekCancelled
  if base.error of TimeoutError:
    return fekTimeout
  if base.error of IOError or base.error of DnsError:
    return fekIo
  fekOther

proc errorMsgOf(w: PowpowFutureHandle): string {.inline.} =
  ## Stored error text ("" when pending/succeeded). Mutates the
  ## wrapper cache; callers are loop-thread confined.
  let base = baseOf(w)
  if base != nil and base.error != nil:
    w.errorMsg = base.error.msg
    result = w.errorMsg
  elif base != nil and base.cancelled:
    w.errorMsg = "future cancelled"
    result = w.errorMsg
  else:
    result = w.errorMsg

proc registerVoid(lp: Loop; fut: Future[void]): PowpowFutureHandle {.inline.} =
  result = PowpowFutureHandle(kind: fkVoid, loop: lp, futVoid: fut,
                              boxes: @[])
  registryRegister(futureRegistry, result)

proc registerInt64(lp: Loop; fut: Future[int64]): PowpowFutureHandle {.inline.} =
  result = PowpowFutureHandle(kind: fkInt64, loop: lp, futInt: fut,
                              boxes: @[])
  registryRegister(futureRegistry, result)

proc registerBuffer(lp: Loop; fut: Future[seq[byte]]): PowpowFutureHandle {.inline.} =
  result = PowpowFutureHandle(kind: fkBuffer, loop: lp, futBuf: fut,
                              boxes: @[])
  registryRegister(futureRegistry, result)

proc registerHosts(lp: Loop; fut: Future[seq[string]]): PowpowFutureHandle {.inline.} =
  result = PowpowFutureHandle(kind: fkHosts, loop: lp, futHosts: fut,
                              boxes: @[])
  registryRegister(futureRegistry, result)

proc wrapVoid(lp: Loop; fut: Future[void]): ptr PowpowFutureHandle {.inline.} =
  cast[ptr PowpowFutureHandle](registerVoid(lp, fut))

proc wrapInt64(lp: Loop; fut: Future[int64]): ptr PowpowFutureHandle {.inline.} =
  cast[ptr PowpowFutureHandle](registerInt64(lp, fut))

proc wrapBuffer(lp: Loop; fut: Future[seq[byte]]): ptr PowpowFutureHandle {.inline.} =
  cast[ptr PowpowFutureHandle](registerBuffer(lp, fut))

proc wrapHosts(lp: Loop; fut: Future[seq[string]]): ptr PowpowFutureHandle {.inline.} =
  cast[ptr PowpowFutureHandle](registerHosts(lp, fut))

proc kindGate(w: PowpowFutureHandle; want: PowpowFutureKind;
              what: string): cint {.inline.} =
  if w.kind != want:
    invalidArg(what & ": future kind mismatch")
  else:
    powOk

proc settledGate(w: PowpowFutureHandle; what: string): cint {.inline.} =
  ## POWPOW_OK when succeeded; otherwise the documented read mapping.
  let base = baseOf(w)
  if base == nil or not base.finished:
    setLastError(what & ": future is still pending")
    powErrNotRunning
  elif base.cancelled:
    setLastError(errorMsgOf(w))
    powErrClosed
  elif base.error != nil:
    setLastError(errorMsgOf(w))
    powErrInternal
  else:
    powOk

proc cancelNative(w: PowpowFutureHandle) {.inline.} =
  case w.kind
  of fkVoid: w.futVoid.cancel()
  of fkInt64: w.futInt.cancel()
  of fkBuffer: w.futBuf.cancel()
  of fkHosts: w.futHosts.cancel()

proc failNative(w: PowpowFutureHandle; err: ref Exception) {.inline.} =
  case w.kind
  of fkVoid: w.futVoid.fail(err)
  of fkInt64: w.futInt.fail(err)
  of fkBuffer: w.futBuf.fail(err)
  of fkHosts: w.futHosts.fail(err)

proc driveNative(w: PowpowFutureHandle; lp: Loop) {.inline.} =
  ## runUntilComplete re-raises stored errors; callers inspect state.
  case w.kind
  of fkVoid: runUntilComplete(w.futVoid, lp)
  of fkInt64: discard runUntilComplete(w.futInt, lp)
  of fkBuffer: discard runUntilComplete(w.futBuf, lp)
  of fkHosts: discard runUntilComplete(w.futHosts, lp)

proc sameLoop(a: Loop; b: Loop): bool {.inline.} =
  cast[pointer](a) == cast[pointer](b)

proc bytesFromC(data: pointer; len: csize_t): seq[byte] {.inline.} =
  result = newSeq[byte](int(len))
  if len > 0:
    copyMem(addr result[0], data, int(len))

proc bufferOut(data: pointer; len: csize_t;
               outBuf: ptr PowpowBuffer): cint {.inline.} =
  ## Fill an owned powpow_buffer_t copy (core's malloc buffer path).
  outBuf.data = nil
  outBuf.len = 0
  if len == 0:
    return powOk
  powpow_buffer_from_bytes(cast[ptr uint8](data), len, outBuf)

# ── Future lifecycle ─────────────────────────────────────────────────────────

proc powpow_future_create*(loopH: ptr capiloop.PowpowLoopHandle;
                           kind: cint;
                           outFuture: ptr ptr PowpowFutureHandle): cint {.
  exportc, cdecl, dynlib.} =
  ## Create a pending future (see asyncio.h).
  ffiGuard:
    if outFuture == nil:
      return invalidArg("powpow_future_create: out_future is NULL")
    outFuture[] = nil
    if kind < 0 or kind > 3:
      return invalidArg("powpow_future_create: kind out of range")
    let lp = resolveLoopH(loopH)
    if loopClosed(lp, "powpow_future_create"):
      return powErrClosed
    let k = PowpowFutureKind(kind)
    case k
    of fkVoid:
      outFuture[] = wrapVoid(lp, newFuture[void]("powpow_future_create"))
    of fkInt64:
      outFuture[] = wrapInt64(lp, newFuture[int64]("powpow_future_create"))
    of fkBuffer:
      outFuture[] = wrapBuffer(lp, newFuture[seq[byte]]("powpow_future_create"))
    of fkHosts:
      outFuture[] = wrapHosts(lp, newFuture[seq[string]]("powpow_future_create"))
    return powOk
  return powErrInternal

proc powpow_future_ready_void*(loopH: ptr capiloop.PowpowLoopHandle;
                               outFuture: ptr ptr PowpowFutureHandle): cint {.
  exportc, cdecl, dynlib.} =
  ## An already-succeeded void future (see asyncio.h).
  ffiGuard:
    if outFuture == nil:
      return invalidArg("powpow_future_ready_void: out_future is NULL")
    outFuture[] = nil
    let lp = resolveLoopH(loopH)
    if loopClosed(lp, "powpow_future_ready_void"):
      return powErrClosed
    let fut = newFuture[void]("powpow_future_ready_void")
    fut.complete()
    outFuture[] = wrapVoid(lp, fut)
    return powOk
  return powErrInternal

proc powpow_future_ready_int64*(loopH: ptr capiloop.PowpowLoopHandle;
                                value: int64;
                                outFuture: ptr ptr PowpowFutureHandle): cint {.
  exportc, cdecl, dynlib.} =
  ## An already-succeeded int64 future (see asyncio.h).
  ffiGuard:
    if outFuture == nil:
      return invalidArg("powpow_future_ready_int64: out_future is NULL")
    outFuture[] = nil
    let lp = resolveLoopH(loopH)
    if loopClosed(lp, "powpow_future_ready_int64"):
      return powErrClosed
    let fut = newFuture[int64]("powpow_future_ready_int64")
    fut.complete(value)
    outFuture[] = wrapInt64(lp, fut)
    return powOk
  return powErrInternal

proc powpow_future_ready_buffer*(loopH: ptr capiloop.PowpowLoopHandle;
                                 data: ptr uint8; len: csize_t;
                                 outFuture: ptr ptr PowpowFutureHandle): cint {.
  exportc, cdecl, dynlib.} =
  ## An already-succeeded buffer future (see asyncio.h).
  ffiGuard:
    if outFuture == nil:
      return invalidArg("powpow_future_ready_buffer: out_future is NULL")
    outFuture[] = nil
    if len > 0 and data == nil:
      return invalidArg("powpow_future_ready_buffer: data is NULL but len > 0")
    if len > csize_t(int.high):
      return invalidArg("powpow_future_ready_buffer: len too large")
    let lp = resolveLoopH(loopH)
    if loopClosed(lp, "powpow_future_ready_buffer"):
      return powErrClosed
    let fut = newFuture[seq[byte]]("powpow_future_ready_buffer")
    fut.complete(bytesFromC(cast[pointer](data), len))
    outFuture[] = wrapBuffer(lp, fut)
    return powOk
  return powErrInternal

proc powpow_future_destroy*(futH: ptr PowpowFutureHandle): cint {.
  exportc, cdecl, dynlib.} =
  ## Destroy a future handle (see asyncio.h). NULL-safe.
  ensureInit()
  if futH == nil:
    return powOk
  try:
    let wrapper = registryUnregister(futureRegistry, cast[pointer](futH))
    if wrapper == nil:
      return invalidArg("powpow_future_destroy: unknown future handle")
    wrapper.destroyed = true
    for box in wrapper.boxes:
      box.alive = false
    wrapper.boxes.setLen(0)
    return powOk
  except CatchableError as e:
    setLastError(e.msg)
    return powErrInternal
  except Defect as e:
    setLastError(e.msg)
    return powErrInternal

# ── Future introspection and control ─────────────────────────────────────────

proc powpow_future_kind*(futH: ptr PowpowFutureHandle;
                         outKind: ptr cint): cint {.
  exportc, cdecl, dynlib.} =
  ## The future's kind tag (see asyncio.h).
  ffiGuard:
    if outKind == nil:
      return invalidArg("powpow_future_kind: out_kind is NULL")
    let w = futureFromHandle(futH)
    if w == nil:
      return invalidArg("powpow_future_kind: fut is NULL")
    outKind[] = cint(ord(w.kind))
    return powOk
  return powErrInternal

proc powpow_future_state*(futH: ptr PowpowFutureHandle;
                          outState: ptr cint): cint {.
  exportc, cdecl, dynlib.} =
  ## The future's settlement state (see asyncio.h).
  ffiGuard:
    if outState == nil:
      return invalidArg("powpow_future_state: out_state is NULL")
    let w = futureFromHandle(futH)
    if w == nil:
      return invalidArg("powpow_future_state: fut is NULL")
    outState[] = cint(ord(stateOf(baseOf(w))))
    return powOk
  return powErrInternal

proc powpow_future_is_finished*(futH: ptr PowpowFutureHandle): cint {.
  exportc, cdecl, dynlib.} =
  ## 1 once settled, else 0 (see asyncio.h).
  ensureInit()
  if futH == nil:
    return cint(0)
  try:
    let w = futureFromHandle(futH)
    result = cint(w != nil and baseOf(w).finished)
  except CatchableError:
    result = cint(0)
  except Defect:
    result = cint(0)

proc powpow_future_error_kind*(futH: ptr PowpowFutureHandle;
                               outKind: ptr cint): cint {.
  exportc, cdecl, dynlib.} =
  ## Coarse error classification (see asyncio.h).
  ffiGuard:
    if outKind == nil:
      return invalidArg("powpow_future_error_kind: out_kind is NULL")
    let w = futureFromHandle(futH)
    if w == nil:
      return invalidArg("powpow_future_error_kind: fut is NULL")
    outKind[] = cint(ord(errorKindOf(w)))
    return powOk
  return powErrInternal

proc powpow_future_error_message*(futH: ptr PowpowFutureHandle;
                                  outMessage: ptr PowpowString): cint {.
  exportc, cdecl, dynlib.} =
  ## Borrowed error detail view (see asyncio.h).
  ffiGuard:
    if outMessage == nil:
      return invalidArg("powpow_future_error_message: out_message is NULL")
    let w = futureFromHandle(futH)
    if w == nil:
      return invalidArg("powpow_future_error_message: fut is NULL")
    let msg = errorMsgOf(w)
    setStringView(outMessage,
                  if msg.len > 0: cast[pointer](unsafeAddr msg[0]) else: nil,
                  msg.len)
    return powOk
  return powErrInternal

proc powpow_future_cancel*(futH: ptr PowpowFutureHandle): cint {.
  exportc, cdecl, dynlib.} =
  ## Cancel a pending future (see asyncio.h).
  ffiGuard:
    let w = futureFromHandle(futH)
    if w == nil:
      return invalidArg("powpow_future_cancel: fut is NULL")
    cancelNative(w)
    return powOk
  return powErrInternal

proc powpow_future_add_callback*(futH: ptr PowpowFutureHandle;
                                 cb: PowpowFutureCallback;
                                 userdata: pointer): cint {.
  exportc, cdecl, dynlib.} =
  ## Register a settlement callback (see asyncio.h).
  ffiGuard:
    let w = futureFromHandle(futH)
    if w == nil:
      return invalidArg("powpow_future_add_callback: fut is NULL")
    if cb == nil:
      return powOk
    if w.loop != nil and not w.loop.closed:
      ensureCallSoonHook(w.loop)
    let box = FutureCallbackBox(cb: cb, userdata: userdata, wrapper: w,
                                alive: true)
    w.boxes.add(box)
    let trampoline = proc() {.closure, gcsafe.} =
      if box.alive and box.cb != nil:
        {.cast(gcsafe).}:
          try:
            box.cb(cast[ptr PowpowFutureHandle](box.wrapper), box.userdata)
          except CatchableError as e:
            setLastError(e.msg)
          except Defect as e:
            setLastError(e.msg)
    case w.kind
    of fkVoid: w.futVoid.addCallback(trampoline)
    of fkInt64: w.futInt.addCallback(trampoline)
    of fkBuffer: w.futBuf.addCallback(trampoline)
    of fkHosts: w.futHosts.addCallback(trampoline)
    return powOk
  return powErrInternal

# ── Completion (loop thread) ─────────────────────────────────────────────────

proc settleGate(w: PowpowFutureHandle; what: string): cint {.inline.} =
  if baseOf(w).finished:
    invalidArg(what & ": future already settled")
  else:
    powOk

proc powpow_future_complete_void*(futH: ptr PowpowFutureHandle): cint {.
  exportc, cdecl, dynlib.} =
  ## Settle a void future (see asyncio.h).
  ffiGuard:
    let w = futureFromHandle(futH)
    if w == nil:
      return invalidArg("powpow_future_complete_void: fut is NULL")
    let g = kindGate(w, fkVoid, "powpow_future_complete_void")
    if g != powOk: return g
    let s = settleGate(w, "powpow_future_complete_void")
    if s != powOk: return s
    w.futVoid.complete()
    return powOk
  return powErrInternal

proc powpow_future_complete_int64*(futH: ptr PowpowFutureHandle;
                                   value: int64): cint {.
  exportc, cdecl, dynlib.} =
  ## Settle an int64 future (see asyncio.h).
  ffiGuard:
    let w = futureFromHandle(futH)
    if w == nil:
      return invalidArg("powpow_future_complete_int64: fut is NULL")
    let g = kindGate(w, fkInt64, "powpow_future_complete_int64")
    if g != powOk: return g
    let s = settleGate(w, "powpow_future_complete_int64")
    if s != powOk: return s
    w.futInt.complete(value)
    return powOk
  return powErrInternal

proc powpow_future_complete_buffer*(futH: ptr PowpowFutureHandle;
                                    data: ptr uint8; len: csize_t): cint {.
  exportc, cdecl, dynlib.} =
  ## Settle a buffer future, copying the payload (see asyncio.h).
  ffiGuard:
    let w = futureFromHandle(futH)
    if w == nil:
      return invalidArg("powpow_future_complete_buffer: fut is NULL")
    let g = kindGate(w, fkBuffer, "powpow_future_complete_buffer")
    if g != powOk: return g
    if len > 0 and data == nil:
      return invalidArg("powpow_future_complete_buffer: data is NULL but len > 0")
    if len > csize_t(int.high):
      return invalidArg("powpow_future_complete_buffer: len too large")
    let s = settleGate(w, "powpow_future_complete_buffer")
    if s != powOk: return s
    w.futBuf.complete(bytesFromC(cast[pointer](data), len))
    return powOk
  return powErrInternal

proc powpow_future_fail*(futH: ptr PowpowFutureHandle;
                         message: cstring): cint {.
  exportc, cdecl, dynlib.} =
  ## Settle a future as failed (see asyncio.h).
  ffiGuard:
    let w = futureFromHandle(futH)
    if w == nil:
      return invalidArg("powpow_future_fail: fut is NULL")
    let s = settleGate(w, "powpow_future_fail")
    if s != powOk: return s
    let msg = if message == nil: "" else: $message
    failNative(w, newException(CatchableError, msg))
    return powOk
  return powErrInternal

# ── Completion (any thread) ──────────────────────────────────────────────────
#
# Only raw pointers are extracted on the calling (possibly foreign)
# thread and cast back in call position - the pattern asyncio/files
# verifies: no refcount op touches a reference owned by another
# thread. Payloads cross as copies (native completeThreadsafe
# byte-copies string/seq[byte]; int64 travels as plain bits).

proc powpow_future_complete_void_threadsafe*(
    futH: ptr PowpowFutureHandle): cint {.exportc, cdecl, dynlib.} =
  ## Threadsafe void completion (see asyncio.h).
  ensureInit()
  try:
    if futH == nil:
      setLastError("powpow_future_complete_void_threadsafe: fut is NULL")
      return powErrInvalidArg
    # Transient borrowed ref: field reads are plain loads, the
    # pointers extracted below are bits, and wasMoved suppresses
    # any destroy - no refcount op runs on this thread.
    var raw = cast[PowpowFutureHandle](cast[pointer](futH))
    let kind = raw.kind
    let destroyed = raw.destroyed
    let lpP = cast[pointer](raw.loop)
    let futP = cast[pointer](raw.futVoid)
    wasMoved(raw)
    if kind != fkVoid:
      setLastError("powpow_future_complete_void_threadsafe: kind mismatch")
      return powErrInvalidArg
    if destroyed:
      setLastError("powpow_future_complete_void_threadsafe: future destroyed")
      return powErrClosed
    cast[Loop](lpP).completeThreadsafe(cast[Future[void]](futP))
    return powOk
  except CatchableError as e:
    setLastError(e.msg)
    return powErrInternal
  except Defect as e:
    setLastError(e.msg)
    return powErrInternal

proc powpow_future_complete_int64_threadsafe*(
    futH: ptr PowpowFutureHandle; value: int64): cint {.
  exportc, cdecl, dynlib.} =
  ## Threadsafe int64 completion (see asyncio.h).
  ensureInit()
  try:
    if futH == nil:
      setLastError("powpow_future_complete_int64_threadsafe: fut is NULL")
      return powErrInvalidArg
    var raw = cast[PowpowFutureHandle](cast[pointer](futH))
    let kind = raw.kind
    let destroyed = raw.destroyed
    let lpP = cast[pointer](raw.loop)
    let futP = cast[pointer](raw.futInt)
    wasMoved(raw)
    if kind != fkInt64:
      setLastError("powpow_future_complete_int64_threadsafe: kind mismatch")
      return powErrInvalidArg
    if destroyed:
      setLastError("powpow_future_complete_int64_threadsafe: future destroyed")
      return powErrClosed
    cast[Loop](lpP).completeThreadsafe(cast[Future[int64]](futP), value)
    return powOk
  except CatchableError as e:
    setLastError(e.msg)
    return powErrInternal
  except Defect as e:
    setLastError(e.msg)
    return powErrInternal

proc powpow_future_complete_buffer_threadsafe*(
    futH: ptr PowpowFutureHandle; data: ptr uint8; len: csize_t): cint {.
  exportc, cdecl, dynlib.} =
  ## Threadsafe buffer completion; payload copied (see asyncio.h).
  ensureInit()
  try:
    if futH == nil:
      setLastError("powpow_future_complete_buffer_threadsafe: fut is NULL")
      return powErrInvalidArg
    if len > 0 and data == nil:
      setLastError("powpow_future_complete_buffer_threadsafe: data is NULL but len > 0")
      return powErrInvalidArg
    if len > csize_t(int.high):
      setLastError("powpow_future_complete_buffer_threadsafe: len too large")
      return powErrInvalidArg
    var raw = cast[PowpowFutureHandle](cast[pointer](futH))
    let kind = raw.kind
    let destroyed = raw.destroyed
    let lpP = cast[pointer](raw.loop)
    let futP = cast[pointer](raw.futBuf)
    wasMoved(raw)
    if kind != fkBuffer:
      setLastError("powpow_future_complete_buffer_threadsafe: kind mismatch")
      return powErrInvalidArg
    if destroyed:
      setLastError("powpow_future_complete_buffer_threadsafe: future destroyed")
      return powErrClosed
    # Owned copy on this thread; completeThreadsafe byte-copies it
    # into the delivery slot and the local balances out here.
    let payload = bytesFromC(cast[pointer](data), len)
    cast[Loop](lpP).completeThreadsafe(cast[Future[seq[byte]]](futP), payload)
    return powOk
  except CatchableError as e:
    setLastError(e.msg)
    return powErrInternal
  except Defect as e:
    setLastError(e.msg)
    return powErrInternal

proc powpow_future_fail_threadsafe*(
    futH: ptr PowpowFutureHandle; message: cstring): cint {.
  exportc, cdecl, dynlib.} =
  ## Threadsafe failure; message copied (see asyncio.h).
  ensureInit()
  try:
    if futH == nil:
      setLastError("powpow_future_fail_threadsafe: fut is NULL")
      return powErrInvalidArg
    var raw = cast[PowpowFutureHandle](cast[pointer](futH))
    let kind = raw.kind
    let destroyed = raw.destroyed
    let lpP = cast[pointer](raw.loop)
    var futP: pointer = nil
    case kind
    of fkVoid: futP = cast[pointer](raw.futVoid)
    of fkInt64: futP = cast[pointer](raw.futInt)
    of fkBuffer: futP = cast[pointer](raw.futBuf)
    of fkHosts: futP = cast[pointer](raw.futHosts)
    wasMoved(raw)
    if destroyed:
      setLastError("powpow_future_fail_threadsafe: future destroyed")
      return powErrClosed
    let msg = if message == nil: "" else: $message
    case kind
    of fkVoid:
      cast[Loop](lpP).failThreadsafe(cast[Future[void]](futP), msg)
    of fkInt64:
      cast[Loop](lpP).failThreadsafe(cast[Future[int64]](futP), msg)
    of fkBuffer:
      cast[Loop](lpP).failThreadsafe(cast[Future[seq[byte]]](futP), msg)
    of fkHosts:
      cast[Loop](lpP).failThreadsafe(cast[Future[seq[string]]](futP), msg)
    return powOk
  except CatchableError as e:
    setLastError(e.msg)
    return powErrInternal
  except Defect as e:
    setLastError(e.msg)
    return powErrInternal

# ── Blocking wait and payload reads ──────────────────────────────────────────

proc powpow_future_wait*(loopH: ptr capiloop.PowpowLoopHandle;
                         futH: ptr PowpowFutureHandle): cint {.
  exportc, cdecl, dynlib.} =
  ## Block driving loopH until the future settles (see asyncio.h).
  ffiGuard:
    let w = futureFromHandle(futH)
    if w == nil:
      return invalidArg("powpow_future_wait: fut is NULL")
    if baseOf(w).finished:
      return powOk
    let lp = resolveLoopH(loopH)
    if loopClosed(lp, "powpow_future_wait"):
      return powErrClosed
    if w.loop != nil and not sameLoop(lp, w.loop):
      return invalidArg("powpow_future_wait: loop does not match the " &
                        "future's loop")
    try:
      driveNative(w, lp)
    except CatchableError:
      discard # settled-with-error: state accessors report it
    except Defect:
      discard
    if baseOf(w).finished:
      return powOk
    setLastError("powpow_future_wait: loop stopped before future settled")
    return powErrNotRunning
  return powErrInternal

proc powpow_future_read_int64*(futH: ptr PowpowFutureHandle;
                               outValue: ptr int64): cint {.
  exportc, cdecl, dynlib.} =
  ## Read an int64 payload (see asyncio.h).
  ffiGuard:
    if outValue == nil:
      return invalidArg("powpow_future_read_int64: out_value is NULL")
    let w = futureFromHandle(futH)
    if w == nil:
      return invalidArg("powpow_future_read_int64: fut is NULL")
    let g = kindGate(w, fkInt64, "powpow_future_read_int64")
    if g != powOk: return g
    let s = settledGate(w, "powpow_future_read_int64")
    if s != powOk: return s
    outValue[] = w.futInt.read()
    return powOk
  return powErrInternal

proc powpow_future_read_buffer*(futH: ptr PowpowFutureHandle;
                                outBuffer: ptr PowpowBuffer): cint {.
  exportc, cdecl, dynlib.} =
  ## Read a buffer payload as an owned copy (see asyncio.h).
  ffiGuard:
    if outBuffer == nil:
      return invalidArg("powpow_future_read_buffer: out_buffer is NULL")
    outBuffer.data = nil
    outBuffer.len = 0
    let w = futureFromHandle(futH)
    if w == nil:
      return invalidArg("powpow_future_read_buffer: fut is NULL")
    let g = kindGate(w, fkBuffer, "powpow_future_read_buffer")
    if g != powOk: return g
    let s = settledGate(w, "powpow_future_read_buffer")
    if s != powOk: return s
    let payload = w.futBuf.read()
    if payload.len > 0:
      return bufferOut(cast[pointer](unsafeAddr payload[0]),
                       csize_t(payload.len), outBuffer)
    return powOk
  return powErrInternal

proc powpow_future_hosts_count*(futH: ptr PowpowFutureHandle;
                                outCount: ptr int64): cint {.
  exportc, cdecl, dynlib.} =
  ## Number of DNS result entries (see asyncio.h).
  ffiGuard:
    if outCount == nil:
      return invalidArg("powpow_future_hosts_count: out_count is NULL")
    let w = futureFromHandle(futH)
    if w == nil:
      return invalidArg("powpow_future_hosts_count: fut is NULL")
    let g = kindGate(w, fkHosts, "powpow_future_hosts_count")
    if g != powOk: return g
    let s = settledGate(w, "powpow_future_hosts_count")
    if s != powOk: return s
    outCount[] = int64(w.futHosts.read().len)
    return powOk
  return powErrInternal

proc powpow_future_hosts_at*(futH: ptr PowpowFutureHandle;
                             index: int64;
                             outHost: ptr PowpowString): cint {.
  exportc, cdecl, dynlib.} =
  ## Borrowed view of one DNS result entry (see asyncio.h).
  ffiGuard:
    if outHost == nil:
      return invalidArg("powpow_future_hosts_at: out_host is NULL")
    setStringView(outHost, nil, 0)
    let w = futureFromHandle(futH)
    if w == nil:
      return invalidArg("powpow_future_hosts_at: fut is NULL")
    let g = kindGate(w, fkHosts, "powpow_future_hosts_at")
    if g != powOk: return g
    let s = settledGate(w, "powpow_future_hosts_at")
    if s != powOk: return s
    if not w.hostsCached:
      w.hostsCache = w.futHosts.read()
      w.hostsCached = true
    if index < 0 or index >= int64(w.hostsCache.len):
      return invalidArg("powpow_future_hosts_at: index out of range")
    let host = w.hostsCache[int(index)]
    setStringView(outHost,
                  if host.len > 0: cast[pointer](unsafeAddr host[0])
                  else: nil,
                  host.len)
    return powOk
  return powErrInternal

# ── Combinators ──────────────────────────────────────────────────────────────

proc powpow_future_with_timeout*(futH: ptr PowpowFutureHandle;
                                 timeoutMs: int64;
                                 loopH: ptr capiloop.PowpowLoopHandle;
                                 outFuture: ptr ptr PowpowFutureHandle): cint {.
  exportc, cdecl, dynlib.} =
  ## Wrap a future with a deadline (see asyncio.h).
  ffiGuard:
    if outFuture == nil:
      return invalidArg("powpow_future_with_timeout: out_future is NULL")
    outFuture[] = nil
    let w = futureFromHandle(futH)
    if w == nil:
      return invalidArg("powpow_future_with_timeout: fut is NULL")
    if timeoutMs > int64(int.high):
      return invalidArg("powpow_future_with_timeout: timeout_ms too large")
    let lp = resolveLoopH(loopH)
    if loopClosed(lp, "powpow_future_with_timeout"):
      return powErrClosed
    if w.loop != nil and not sameLoop(lp, w.loop):
      return invalidArg("powpow_future_with_timeout: loop does not match " &
                        "the future's loop")
    case w.kind
    of fkVoid:
      outFuture[] = wrapVoid(lp, withTimeout(w.futVoid, int(timeoutMs), lp))
    of fkInt64:
      outFuture[] = wrapInt64(lp, withTimeout(w.futInt, int(timeoutMs), lp))
    of fkBuffer:
      outFuture[] = wrapBuffer(lp, withTimeout(w.futBuf, int(timeoutMs), lp))
    of fkHosts:
      outFuture[] = wrapHosts(lp, withTimeout(w.futHosts, int(timeoutMs), lp))
    return powOk
  return powErrInternal

proc collectInputs(futs: ptr ptr PowpowFutureHandle; count: csize_t;
                   what: string): tuple[gate: cint;
    wrappers: seq[PowpowFutureHandle]] {.inline.} =
  ## Validate and borrow the input wrappers. Gate is powOk or the
  ## error status to return; count 0 is the caller's decision.
  result.gate = powOk
  if count == 0:
    result.gate = invalidArg(what & ": count must be at least 1")
    return
  if futs == nil:
    result.gate = invalidArg(what & ": futs is NULL")
    return
  if count > csize_t(int.high):
    result.gate = invalidArg(what & ": count too large")
    return
  let arr = cast[ptr UncheckedArray[ptr PowpowFutureHandle]](futs)
  result.wrappers = newSeq[PowpowFutureHandle](int(count))
  for i in 0 ..< int(count):
    let w = futureFromHandle(arr[i])
    if w == nil:
      result.gate = invalidArg(what & ": futs[" & $i & "] is NULL")
      return
    result.wrappers[i] = w

proc powpow_future_race*(futs: ptr ptr PowpowFutureHandle;
                         count: csize_t;
                         loopH: ptr capiloop.PowpowLoopHandle;
                         outFuture: ptr ptr PowpowFutureHandle): cint {.
  exportc, cdecl, dynlib.} =
  ## First-settled-wins over same-kind futures (see asyncio.h).
  ffiGuard:
    if outFuture == nil:
      return invalidArg("powpow_future_race: out_future is NULL")
    outFuture[] = nil
    let collected = collectInputs(futs, count, "powpow_future_race")
    if collected.gate != powOk:
      return collected.gate
    let lp = resolveLoopH(loopH)
    if loopClosed(lp, "powpow_future_race"):
      return powErrClosed
    let kind = collected.wrappers[0].kind
    for w in collected.wrappers:
      if w.kind != kind:
        return invalidArg("powpow_future_race: all futures must share " &
                          "one kind")
      if w.loop != nil and not sameLoop(lp, w.loop):
        return invalidArg("powpow_future_race: loop does not match an " &
                          "input future's loop")
    case kind
    of fkVoid:
      var seqFut: seq[Future[void]] = @[]
      for w in collected.wrappers: seqFut.add(w.futVoid)
      outFuture[] = wrapVoid(lp, race(seqFut))
    of fkInt64:
      var seqFut: seq[Future[int64]] = @[]
      for w in collected.wrappers: seqFut.add(w.futInt)
      outFuture[] = wrapInt64(lp, race(seqFut))
    of fkBuffer:
      var seqFut: seq[Future[seq[byte]]] = @[]
      for w in collected.wrappers: seqFut.add(w.futBuf)
      outFuture[] = wrapBuffer(lp, race(seqFut))
    of fkHosts:
      var seqFut: seq[Future[seq[string]]] = @[]
      for w in collected.wrappers: seqFut.add(w.futHosts)
      outFuture[] = wrapHosts(lp, race(seqFut))
    return powOk
  return powErrInternal

proc addGatherCancel[T](f: Future[T];
                        cancels: var seq[proc() {.closure, gcsafe.}]) {.inline.} =
  ## Per-call helper so each cancel closure captures its own future.
  cancels.add(proc() {.closure, gcsafe.} =
    if not f.finished: f.cancel())

proc gatherOnSettle(bar: GatherBarrier; futBase: FutureBase) {.inline.} =
  ## Fail-fast barrier step, mirroring tasks.awaitAll: first failure
  ## or cancellation settles the barrier with that error and cancels
  ## every unfinished sibling; otherwise count down to success.
  if bar.done.finished or bar.firstErr != nil:
    return
  if futBase.cancelled or futBase.error != nil:
    bar.firstErr = if futBase.error != nil: futBase.error
                   else: newException(CancelledError, "future cancelled")
    for c in bar.cancels:
      c()
    if not bar.done.finished:
      bar.done.fail(bar.firstErr)
    return
  dec bar.remaining
  if bar.remaining == 0 and not bar.done.finished:
    bar.done.complete()

proc powpow_future_gather*(futs: ptr ptr PowpowFutureHandle;
                           count: csize_t;
                           loopH: ptr capiloop.PowpowLoopHandle;
                           outFuture: ptr ptr PowpowFutureHandle): cint {.
  exportc, cdecl, dynlib.} =
  ## Fail-fast barrier over mixed-kind futures (see asyncio.h).
  ffiGuard:
    if outFuture == nil:
      return invalidArg("powpow_future_gather: out_future is NULL")
    outFuture[] = nil
    let lp = resolveLoopH(loopH)
    if loopClosed(lp, "powpow_future_gather"):
      return powErrClosed
    var wrappers: seq[PowpowFutureHandle] = @[]
    if count > 0:
      let collected = collectInputs(futs, count, "powpow_future_gather")
      if collected.gate != powOk:
        return collected.gate
      wrappers = collected.wrappers
      for w in wrappers:
        if w.loop != nil and not sameLoop(lp, w.loop):
          return invalidArg("powpow_future_gather: loop does not match " &
                            "an input future's loop")
    let bar = GatherBarrier(remaining: wrappers.len, firstErr: nil,
                            done: newFuture[void]("powpow_future_gather"),
                            cancels: @[])
    if wrappers.len == 0:
      bar.done.complete()
      outFuture[] = wrapVoid(lp, bar.done)
      return powOk
    # Pre-build every cancel closure before registering settles, so a
    # synchronously-failing first input can cancel all siblings.
    # addGatherCancel takes the future as a parameter so each closure
    # captures its own copy (loop-body lets are shared across Nim
    # closure iterations - see tasks.watchRace).
    for w in wrappers:
      case w.kind
      of fkVoid: addGatherCancel(w.futVoid, bar.cancels)
      of fkInt64: addGatherCancel(w.futInt, bar.cancels)
      of fkBuffer: addGatherCancel(w.futBuf, bar.cancels)
      of fkHosts: addGatherCancel(w.futHosts, bar.cancels)
    for w in wrappers:
      let b = bar
      case w.kind
      of fkVoid:
        w.futVoid.addSettleCallback(proc(doneFut: FutureBase)
            {.closure, gcsafe.} =
          gatherOnSettle(b, doneFut))
      of fkInt64:
        w.futInt.addSettleCallback(proc(doneFut: FutureBase)
            {.closure, gcsafe.} =
          gatherOnSettle(b, doneFut))
      of fkBuffer:
        w.futBuf.addSettleCallback(proc(doneFut: FutureBase)
            {.closure, gcsafe.} =
          gatherOnSettle(b, doneFut))
      of fkHosts:
        w.futHosts.addSettleCallback(proc(doneFut: FutureBase)
            {.closure, gcsafe.} =
          gatherOnSettle(b, doneFut))
    outFuture[] = wrapVoid(lp, bar.done)
    return powOk
  return powErrInternal

# ── Default loop management ──────────────────────────────────────────────────

proc powpow_asyncio_default_loop*(outLoop: ptr ptr capiloop.PowpowLoopHandle): cint {.
  exportc, cdecl, dynlib.} =
  ## The calling thread's default loop handle (see asyncio.h).
  ffiGuard:
    if outLoop == nil:
      return invalidArg("powpow_asyncio_default_loop: out_loop is NULL")
    outLoop[] = nil
    let lp = getDefaultLoop()
    if defaultBox == nil or
        not sameLoop(defaultBox.loop, lp):
      # Unregistered alias wrapper: rooted in the threadvar, and
      # powpow_loop_destroy rejects it (never in loopRegistry), so
      # hosts cannot destroy the library-owned default loop.
      defaultBox = capiloop.PowpowLoopHandle(loop: lp)
    outLoop[] = cast[ptr capiloop.PowpowLoopHandle](defaultBox)
    return powOk
  return powErrInternal

proc powpow_asyncio_set_default_loop*(
    loopH: ptr capiloop.PowpowLoopHandle): cint {.exportc, cdecl, dynlib.} =
  ## Set or clear the calling thread's default loop (see asyncio.h).
  ffiGuard:
    if loopH == nil:
      setDefaultLoop(nil)
      defaultBox = nil
      return powOk
    let lp = capiloop.loopFromHandle(cast[pointer](loopH))
    if lp == nil or lp.closed:
      setLastError("powpow_asyncio_set_default_loop: loop is closed")
      return powErrClosed
    setDefaultLoop(lp)
    if defaultBox != nil and not sameLoop(defaultBox.loop, lp):
      defaultBox = nil
    return powOk
  return powErrInternal

proc powpow_asyncio_close_default_loop*(): cint {.exportc, cdecl, dynlib.} =
  ## Close and clear the calling thread's default loop (see asyncio.h).
  ffiGuard:
    closeLoop(nil)
    defaultBox = nil
    return powOk
  return powErrInternal

# ── Sleep ────────────────────────────────────────────────────────────────────

proc powpow_asyncio_sleep*(loopH: ptr capiloop.PowpowLoopHandle;
                           ms: int64;
                           outFuture: ptr ptr PowpowFutureHandle): cint {.
  exportc, cdecl, dynlib.} =
  ## Delayed void future without blocking the loop (see asyncio.h).
  ffiGuard:
    if outFuture == nil:
      return invalidArg("powpow_asyncio_sleep: out_future is NULL")
    outFuture[] = nil
    if ms > int64(int.high):
      return invalidArg("powpow_asyncio_sleep: ms too large")
    let lp = resolveLoopH(loopH)
    if loopClosed(lp, "powpow_asyncio_sleep"):
      return powErrClosed
    outFuture[] = wrapVoid(lp, sleepAsync(int(ms), lp))
    return powOk
  return powErrInternal

# ── AsyncLock ────────────────────────────────────────────────────────────────

proc lockFromHandle(h: ptr PowpowAsyncLockHandle): PowpowAsyncLockHandle {.inline.} =
  if h == nil: return nil
  var tmp = cast[PowpowAsyncLockHandle](cast[pointer](h))
  result = tmp
  wasMoved(tmp)

proc powpow_async_lock_create*(loopH: ptr capiloop.PowpowLoopHandle;
                               outLock: ptr ptr PowpowAsyncLockHandle): cint {.
  exportc, cdecl, dynlib.} =
  ## Create an unlocked async lock (see asyncio.h).
  ffiGuard:
    if outLock == nil:
      return invalidArg("powpow_async_lock_create: out_lock is NULL")
    outLock[] = nil
    let lp = resolveLoopH(loopH)
    if loopClosed(lp, "powpow_async_lock_create"):
      return powErrClosed
    let wrapper = PowpowAsyncLockHandle(lockObj: newAsyncLock(), loop: lp)
    registryRegister(lockRegistry, wrapper)
    outLock[] = cast[ptr PowpowAsyncLockHandle](wrapper)
    return powOk
  return powErrInternal

proc powpow_async_lock_destroy*(h: ptr PowpowAsyncLockHandle): cint {.
  exportc, cdecl, dynlib.} =
  ## Destroy a lock handle. NULL-safe (see asyncio.h).
  ensureInit()
  if h == nil:
    return powOk
  try:
    if registryUnregister(lockRegistry, cast[pointer](h)) == nil:
      return invalidArg("powpow_async_lock_destroy: unknown lock handle")
    return powOk
  except CatchableError as e:
    setLastError(e.msg)
    return powErrInternal
  except Defect as e:
    setLastError(e.msg)
    return powErrInternal

proc powpow_async_lock_is_locked*(h: ptr PowpowAsyncLockHandle;
                                  outLocked: ptr cint): cint {.
  exportc, cdecl, dynlib.} =
  ## Whether the lock is held (see asyncio.h).
  ffiGuard:
    if outLocked == nil:
      return invalidArg("powpow_async_lock_is_locked: out_locked is NULL")
    let w = lockFromHandle(h)
    if w == nil:
      return invalidArg("powpow_async_lock_is_locked: lock is NULL")
    outLocked[] = cint(w.lockObj.locked)
    return powOk
  return powErrInternal

proc powpow_async_lock_try_acquire*(h: ptr PowpowAsyncLockHandle;
                                    outAcquired: ptr cint): cint {.
  exportc, cdecl, dynlib.} =
  ## Non-blocking acquire attempt (see asyncio.h).
  ffiGuard:
    if outAcquired == nil:
      return invalidArg("powpow_async_lock_try_acquire: out_acquired is NULL")
    let w = lockFromHandle(h)
    if w == nil:
      return invalidArg("powpow_async_lock_try_acquire: lock is NULL")
    outAcquired[] = cint(w.lockObj.tryAcquire())
    return powOk
  return powErrInternal

proc powpow_async_lock_acquire*(h: ptr PowpowAsyncLockHandle;
                                outFuture: ptr ptr PowpowFutureHandle): cint {.
  exportc, cdecl, dynlib.} =
  ## Awaitable acquire (see asyncio.h).
  ffiGuard:
    if outFuture == nil:
      return invalidArg("powpow_async_lock_acquire: out_future is NULL")
    outFuture[] = nil
    let w = lockFromHandle(h)
    if w == nil:
      return invalidArg("powpow_async_lock_acquire: lock is NULL")
    outFuture[] = wrapVoid(w.loop, w.lockObj.acquire())
    return powOk
  return powErrInternal

proc powpow_async_lock_release*(h: ptr PowpowAsyncLockHandle): cint {.
  exportc, cdecl, dynlib.} =
  ## Release the lock (see asyncio.h).
  ffiGuard:
    let w = lockFromHandle(h)
    if w == nil:
      return invalidArg("powpow_async_lock_release: lock is NULL")
    if not w.lockObj.locked:
      return invalidArg("powpow_async_lock_release: lock is not held")
    w.lockObj.release()
    return powOk
  return powErrInternal

# ── AsyncEvent ───────────────────────────────────────────────────────────────

proc eventFromHandle(h: ptr PowpowAsyncEventHandle): PowpowAsyncEventHandle {.inline.} =
  if h == nil: return nil
  var tmp = cast[PowpowAsyncEventHandle](cast[pointer](h))
  result = tmp
  wasMoved(tmp)

proc powpow_async_event_create*(loopH: ptr capiloop.PowpowLoopHandle;
                                initiallySet: cint;
                                outEvent: ptr ptr PowpowAsyncEventHandle): cint {.
  exportc, cdecl, dynlib.} =
  ## Create an async event (see asyncio.h).
  ffiGuard:
    if outEvent == nil:
      return invalidArg("powpow_async_event_create: out_event is NULL")
    outEvent[] = nil
    let lp = resolveLoopH(loopH)
    if loopClosed(lp, "powpow_async_event_create"):
      return powErrClosed
    let wrapper = PowpowAsyncEventHandle(
      eventObj: newAsyncEvent(initiallySet != 0), loop: lp)
    registryRegister(eventRegistry, wrapper)
    outEvent[] = cast[ptr PowpowAsyncEventHandle](wrapper)
    return powOk
  return powErrInternal

proc powpow_async_event_destroy*(h: ptr PowpowAsyncEventHandle): cint {.
  exportc, cdecl, dynlib.} =
  ## Destroy an event handle. NULL-safe (see asyncio.h).
  ensureInit()
  if h == nil:
    return powOk
  try:
    if registryUnregister(eventRegistry, cast[pointer](h)) == nil:
      return invalidArg("powpow_async_event_destroy: unknown event handle")
    return powOk
  except CatchableError as e:
    setLastError(e.msg)
    return powErrInternal
  except Defect as e:
    setLastError(e.msg)
    return powErrInternal

proc powpow_async_event_is_set*(h: ptr PowpowAsyncEventHandle;
                                outIsSet: ptr cint): cint {.
  exportc, cdecl, dynlib.} =
  ## Whether the event is set (see asyncio.h).
  ffiGuard:
    if outIsSet == nil:
      return invalidArg("powpow_async_event_is_set: out_is_set is NULL")
    let w = eventFromHandle(h)
    if w == nil:
      return invalidArg("powpow_async_event_is_set: event is NULL")
    outIsSet[] = cint(w.eventObj.isSet())
    return powOk
  return powErrInternal

proc powpow_async_event_set*(h: ptr PowpowAsyncEventHandle): cint {.
  exportc, cdecl, dynlib.} =
  ## Set the event, completing waiters (see asyncio.h).
  ffiGuard:
    let w = eventFromHandle(h)
    if w == nil:
      return invalidArg("powpow_async_event_set: event is NULL")
    w.eventObj.set()
    return powOk
  return powErrInternal

proc powpow_async_event_clear*(h: ptr PowpowAsyncEventHandle): cint {.
  exportc, cdecl, dynlib.} =
  ## Clear the event (see asyncio.h).
  ffiGuard:
    let w = eventFromHandle(h)
    if w == nil:
      return invalidArg("powpow_async_event_clear: event is NULL")
    w.eventObj.clear()
    return powOk
  return powErrInternal

proc powpow_async_event_wait*(h: ptr PowpowAsyncEventHandle;
                              outFuture: ptr ptr PowpowFutureHandle): cint {.
  exportc, cdecl, dynlib.} =
  ## Awaitable event wait (see asyncio.h).
  ffiGuard:
    if outFuture == nil:
      return invalidArg("powpow_async_event_wait: out_future is NULL")
    outFuture[] = nil
    let w = eventFromHandle(h)
    if w == nil:
      return invalidArg("powpow_async_event_wait: event is NULL")
    outFuture[] = wrapVoid(w.loop, w.eventObj.wait())
    return powOk
  return powErrInternal

# ── AsyncSemaphore ───────────────────────────────────────────────────────────

proc semFromHandle(h: ptr PowpowAsyncSemaphoreHandle): PowpowAsyncSemaphoreHandle {.inline.} =
  if h == nil: return nil
  var tmp = cast[PowpowAsyncSemaphoreHandle](cast[pointer](h))
  result = tmp
  wasMoved(tmp)

proc powpow_async_semaphore_create*(loopH: ptr capiloop.PowpowLoopHandle;
                                    value: int64;
                                    outSem: ptr ptr PowpowAsyncSemaphoreHandle): cint {.
  exportc, cdecl, dynlib.} =
  ## Create a counting semaphore (see asyncio.h).
  ffiGuard:
    if outSem == nil:
      return invalidArg("powpow_async_semaphore_create: out_semaphore is NULL")
    outSem[] = nil
    if value < 0 or value > int64(int.high):
      return invalidArg("powpow_async_semaphore_create: value out of range")
    let lp = resolveLoopH(loopH)
    if loopClosed(lp, "powpow_async_semaphore_create"):
      return powErrClosed
    let wrapper = PowpowAsyncSemaphoreHandle(semObj: newAsyncSemaphore(int(value)),
                                             loop: lp)
    registryRegister(semRegistry, wrapper)
    outSem[] = cast[ptr PowpowAsyncSemaphoreHandle](wrapper)
    return powOk
  return powErrInternal

proc powpow_async_semaphore_destroy*(h: ptr PowpowAsyncSemaphoreHandle): cint {.
  exportc, cdecl, dynlib.} =
  ## Destroy a semaphore handle. NULL-safe (see asyncio.h).
  ensureInit()
  if h == nil:
    return powOk
  try:
    if registryUnregister(semRegistry, cast[pointer](h)) == nil:
      return invalidArg("powpow_async_semaphore_destroy: unknown semaphore handle")
    return powOk
  except CatchableError as e:
    setLastError(e.msg)
    return powErrInternal
  except Defect as e:
    setLastError(e.msg)
    return powErrInternal

proc powpow_async_semaphore_acquire*(h: ptr PowpowAsyncSemaphoreHandle;
                                     outFuture: ptr ptr PowpowFutureHandle): cint {.
  exportc, cdecl, dynlib.} =
  ## Awaitable permit acquire (see asyncio.h).
  ffiGuard:
    if outFuture == nil:
      return invalidArg("powpow_async_semaphore_acquire: out_future is NULL")
    outFuture[] = nil
    let w = semFromHandle(h)
    if w == nil:
      return invalidArg("powpow_async_semaphore_acquire: semaphore is NULL")
    outFuture[] = wrapVoid(w.loop, w.semObj.acquire())
    return powOk
  return powErrInternal

proc powpow_async_semaphore_release*(h: ptr PowpowAsyncSemaphoreHandle): cint {.
  exportc, cdecl, dynlib.} =
  ## Return one permit (see asyncio.h).
  ffiGuard:
    let w = semFromHandle(h)
    if w == nil:
      return invalidArg("powpow_async_semaphore_release: semaphore is NULL")
    w.semObj.release()
    return powOk
  return powErrInternal

# ── AsyncQueue[byte] ─────────────────────────────────────────────────────────

proc queueFromHandle(h: ptr PowpowAsyncQueueBytesHandle): PowpowAsyncQueueBytesHandle {.inline.} =
  if h == nil: return nil
  var tmp = cast[PowpowAsyncQueueBytesHandle](cast[pointer](h))
  result = tmp
  wasMoved(tmp)

proc powpow_async_queue_bytes_create*(loopH: ptr capiloop.PowpowLoopHandle;
                                      maxSize: int64;
                                      outQueue: ptr ptr PowpowAsyncQueueBytesHandle): cint {.
  exportc, cdecl, dynlib.} =
  ## Create a bounded/unbounded byte queue (see asyncio.h).
  ffiGuard:
    if outQueue == nil:
      return invalidArg("powpow_async_queue_bytes_create: out_queue is NULL")
    outQueue[] = nil
    if maxSize > int64(int.high):
      return invalidArg("powpow_async_queue_bytes_create: max_size too large")
    let lp = resolveLoopH(loopH)
    if loopClosed(lp, "powpow_async_queue_bytes_create"):
      return powErrClosed
    let wrapper = PowpowAsyncQueueBytesHandle(
      queueObj: newAsyncQueue[seq[byte]](int(maxSize)), loop: lp)
    registryRegister(queueRegistry, wrapper)
    outQueue[] = cast[ptr PowpowAsyncQueueBytesHandle](wrapper)
    return powOk
  return powErrInternal

proc powpow_async_queue_bytes_destroy*(h: ptr PowpowAsyncQueueBytesHandle): cint {.
  exportc, cdecl, dynlib.} =
  ## Destroy a queue handle. NULL-safe (see asyncio.h).
  ensureInit()
  if h == nil:
    return powOk
  try:
    if registryUnregister(queueRegistry, cast[pointer](h)) == nil:
      return invalidArg("powpow_async_queue_bytes_destroy: unknown queue handle")
    return powOk
  except CatchableError as e:
    setLastError(e.msg)
    return powErrInternal
  except Defect as e:
    setLastError(e.msg)
    return powErrInternal

proc powpow_async_queue_bytes_len*(h: ptr PowpowAsyncQueueBytesHandle;
                                   outLen: ptr int64): cint {.
  exportc, cdecl, dynlib.} =
  ## Queued item count (see asyncio.h).
  ffiGuard:
    if outLen == nil:
      return invalidArg("powpow_async_queue_bytes_len: out_len is NULL")
    let w = queueFromHandle(h)
    if w == nil:
      return invalidArg("powpow_async_queue_bytes_len: queue is NULL")
    outLen[] = int64(w.queueObj.len())
    return powOk
  return powErrInternal

proc powpow_async_queue_bytes_is_empty*(h: ptr PowpowAsyncQueueBytesHandle;
                                        outEmpty: ptr cint): cint {.
  exportc, cdecl, dynlib.} =
  ## Whether the queue holds no items (see asyncio.h).
  ffiGuard:
    if outEmpty == nil:
      return invalidArg("powpow_async_queue_bytes_is_empty: out_empty is NULL")
    let w = queueFromHandle(h)
    if w == nil:
      return invalidArg("powpow_async_queue_bytes_is_empty: queue is NULL")
    outEmpty[] = cint(w.queueObj.empty())
    return powOk
  return powErrInternal

proc powpow_async_queue_bytes_is_full*(h: ptr PowpowAsyncQueueBytesHandle;
                                       outFull: ptr cint): cint {.
  exportc, cdecl, dynlib.} =
  ## Whether a bounded queue is at capacity (see asyncio.h).
  ffiGuard:
    if outFull == nil:
      return invalidArg("powpow_async_queue_bytes_is_full: out_full is NULL")
    let w = queueFromHandle(h)
    if w == nil:
      return invalidArg("powpow_async_queue_bytes_is_full: queue is NULL")
    outFull[] = cint(w.queueObj.full())
    return powOk
  return powErrInternal

proc queuePayload(data: ptr uint8; len: csize_t; what: string): tuple[gate: cint;
    payload: seq[byte]] {.inline.} =
  result.gate = powOk
  if len > 0 and data == nil:
    result.gate = invalidArg(what & ": data is NULL but len > 0")
    return
  if len > csize_t(int.high):
    result.gate = invalidArg(what & ": len too large")
    return
  result.payload = bytesFromC(cast[pointer](data), len)

proc powpow_async_queue_bytes_try_put*(h: ptr PowpowAsyncQueueBytesHandle;
                                       data: ptr uint8; len: csize_t;
                                       outPut: ptr cint): cint {.
  exportc, cdecl, dynlib.} =
  ## Non-blocking put (see asyncio.h).
  ffiGuard:
    if outPut == nil:
      return invalidArg("powpow_async_queue_bytes_try_put: out_put is NULL")
    outPut[] = 0
    let w = queueFromHandle(h)
    if w == nil:
      return invalidArg("powpow_async_queue_bytes_try_put: queue is NULL")
    let p = queuePayload(data, len, "powpow_async_queue_bytes_try_put")
    if p.gate != powOk: return p.gate
    outPut[] = cint(w.queueObj.tryPut(p.payload))
    return powOk
  return powErrInternal

proc powpow_async_queue_bytes_put*(h: ptr PowpowAsyncQueueBytesHandle;
                                   data: ptr uint8; len: csize_t;
                                   outFuture: ptr ptr PowpowFutureHandle): cint {.
  exportc, cdecl, dynlib.} =
  ## Awaitable put (see asyncio.h).
  ffiGuard:
    if outFuture == nil:
      return invalidArg("powpow_async_queue_bytes_put: out_future is NULL")
    outFuture[] = nil
    let w = queueFromHandle(h)
    if w == nil:
      return invalidArg("powpow_async_queue_bytes_put: queue is NULL")
    let p = queuePayload(data, len, "powpow_async_queue_bytes_put")
    if p.gate != powOk: return p.gate
    outFuture[] = wrapVoid(w.loop, w.queueObj.put(p.payload))
    return powOk
  return powErrInternal

proc powpow_async_queue_bytes_try_get*(h: ptr PowpowAsyncQueueBytesHandle;
                                       outBuffer: ptr PowpowBuffer;
                                       outGot: ptr cint): cint {.
  exportc, cdecl, dynlib.} =
  ## Non-blocking get into an owned buffer (see asyncio.h).
  ffiGuard:
    if outBuffer == nil:
      return invalidArg("powpow_async_queue_bytes_try_get: out_buffer is NULL")
    if outGot == nil:
      return invalidArg("powpow_async_queue_bytes_try_get: out_got is NULL")
    outBuffer.data = nil
    outBuffer.len = 0
    outGot[] = 0
    let w = queueFromHandle(h)
    if w == nil:
      return invalidArg("powpow_async_queue_bytes_try_get: queue is NULL")
    var item: seq[byte]
    if w.queueObj.tryGet(item):
      outGot[] = 1
      if item.len > 0:
        return bufferOut(cast[pointer](unsafeAddr item[0]),
                         csize_t(item.len), outBuffer)
    return powOk
  return powErrInternal

proc powpow_async_queue_bytes_get*(h: ptr PowpowAsyncQueueBytesHandle;
                                   outFuture: ptr ptr PowpowFutureHandle): cint {.
  exportc, cdecl, dynlib.} =
  ## Awaitable get (see asyncio.h).
  ffiGuard:
    if outFuture == nil:
      return invalidArg("powpow_async_queue_bytes_get: out_future is NULL")
    outFuture[] = nil
    let w = queueFromHandle(h)
    if w == nil:
      return invalidArg("powpow_async_queue_bytes_get: queue is NULL")
    outFuture[] = wrapBuffer(w.loop, w.queueObj.get())
    return powOk
  return powErrInternal

# ── Async file I/O ───────────────────────────────────────────────────────────

proc fileJobArgs(loopH: ptr capiloop.PowpowLoopHandle;
                 poolH: ptr capipool.PowpowThreadpoolHandle;
                 path: cstring;
                 outFuture: pointer;
                 what: string): tuple[gate: cint; lp: Loop;
    pool: ThreadPool; pathStr: string] {.inline.} =
  ## Shared validation for the async file operations. `outFuture`
  ## is only null-checked here (its type varies by operation).
  result.gate = powOk
  if outFuture == nil:
    result.gate = invalidArg(what & ": out_future is NULL")
    return
  if poolH == nil:
    result.gate = invalidArg(what & ": pool is NULL")
    return
  result.pool = capipool.poolFromHandle(poolH)
  if result.pool == nil:
    result.gate = invalidArg(what & ": pool handle is invalid")
    return
  if path == nil:
    result.gate = invalidArg(what & ": path is NULL")
    return
  result.pathStr = $path
  if result.pathStr.len == 0:
    result.gate = invalidArg(what & ": path is empty")
    return
  result.lp = resolveLoopH(loopH)
  if loopClosed(result.lp, what):
    result.gate = powErrClosed

proc bridgeInt64(lp: Loop; src: Future[int]): ptr PowpowFutureHandle {.inline.} =
  ## The native file writers settle Future[int]; the C INT64 kind is
  ## Future[int64], so forward settlement through a callback bridge.
  let dst = newFuture[int64]("powpow_asyncio_write")
  src.addCallback(proc() {.closure, gcsafe.} =
    if dst.finished:
      return
    if src.cancelled:
      dst.cancel()
    elif src.error != nil:
      dst.fail(src.error)
    else:
      dst.complete(int64(src.read())))
  wrapInt64(lp, dst)

proc powpow_asyncio_read_file*(loopH: ptr capiloop.PowpowLoopHandle;
                               poolH: ptr capipool.PowpowThreadpoolHandle;
                               path: cstring;
                               outFuture: ptr ptr PowpowFutureHandle): cint {.
  exportc, cdecl, dynlib.} =
  ## Whole-file read on the pool (see asyncio.h).
  ffiGuard:
    if outFuture == nil:
      return invalidArg("powpow_asyncio_read_file: out_future is NULL")
    outFuture[] = nil
    let a = fileJobArgs(loopH, poolH, path, cast[pointer](outFuture),
                        "powpow_asyncio_read_file")
    if a.gate != powOk: return a.gate
    outFuture[] = wrapBuffer(a.lp, readFileAsync(a.pathStr, a.pool, a.lp))
    return powOk
  return powErrInternal

proc powpow_asyncio_read_range*(loopH: ptr capiloop.PowpowLoopHandle;
                                poolH: ptr capipool.PowpowThreadpoolHandle;
                                path: cstring;
                                offset: int64; count: int64;
                                outFuture: ptr ptr PowpowFutureHandle): cint {.
  exportc, cdecl, dynlib.} =
  ## Ranged read on the pool (see asyncio.h).
  ffiGuard:
    if outFuture == nil:
      return invalidArg("powpow_asyncio_read_range: out_future is NULL")
    outFuture[] = nil
    if offset < 0 or offset > int64(int.high):
      return invalidArg("powpow_asyncio_read_range: offset out of range")
    if count < 0 or count > int64(int.high):
      return invalidArg("powpow_asyncio_read_range: count out of range")
    let a = fileJobArgs(loopH, poolH, path, cast[pointer](outFuture),
                        "powpow_asyncio_read_range")
    if a.gate != powOk: return a.gate
    outFuture[] = wrapBuffer(a.lp, readRangeAsync(a.pathStr, int(offset),
                                                  int(count), a.pool, a.lp))
    return powOk
  return powErrInternal

proc powpow_asyncio_write_file*(loopH: ptr capiloop.PowpowLoopHandle;
                                poolH: ptr capipool.PowpowThreadpoolHandle;
                                path: cstring;
                                data: ptr uint8; len: csize_t;
                                appendMode: cint;
                                outFuture: ptr ptr PowpowFutureHandle): cint {.
  exportc, cdecl, dynlib.} =
  ## Whole-file write on the pool (see asyncio.h).
  ffiGuard:
    if outFuture == nil:
      return invalidArg("powpow_asyncio_write_file: out_future is NULL")
    outFuture[] = nil
    let p = queuePayload(data, len, "powpow_asyncio_write_file")
    if p.gate != powOk: return p.gate
    let a = fileJobArgs(loopH, poolH, path, cast[pointer](outFuture),
                        "powpow_asyncio_write_file")
    if a.gate != powOk: return a.gate
    outFuture[] = bridgeInt64(a.lp, writeFileAsync(a.pathStr, p.payload, a.pool,
                                                   appendMode != 0, a.lp))
    return powOk
  return powErrInternal

proc powpow_asyncio_write_range*(loopH: ptr capiloop.PowpowLoopHandle;
                                 poolH: ptr capipool.PowpowThreadpoolHandle;
                                 path: cstring;
                                 data: ptr uint8; len: csize_t;
                                 offset: int64;
                                 outFuture: ptr ptr PowpowFutureHandle): cint {.
  exportc, cdecl, dynlib.} =
  ## Ranged write on the pool (see asyncio.h).
  ffiGuard:
    if outFuture == nil:
      return invalidArg("powpow_asyncio_write_range: out_future is NULL")
    outFuture[] = nil
    if offset < 0 or offset > int64(int.high):
      return invalidArg("powpow_asyncio_write_range: offset out of range")
    let p = queuePayload(data, len, "powpow_asyncio_write_range")
    if p.gate != powOk: return p.gate
    let a = fileJobArgs(loopH, poolH, path, cast[pointer](outFuture),
                        "powpow_asyncio_write_range")
    if a.gate != powOk: return a.gate
    outFuture[] = bridgeInt64(a.lp, writeRangeAsync(a.pathStr, p.payload,
                                                    int(offset), a.pool, a.lp))
    return powOk
  return powErrInternal

# ── Async DNS ────────────────────────────────────────────────────────────────

proc powpow_asyncio_resolve_host*(loopH: ptr capiloop.PowpowLoopHandle;
                                  address: cstring;
                                  port: cint;
                                  outFuture: ptr ptr PowpowFutureHandle): cint {.
  exportc, cdecl, dynlib.} =
  ## Async DNS resolution (see asyncio.h).
  ffiGuard:
    if outFuture == nil:
      return invalidArg("powpow_asyncio_resolve_host: out_future is NULL")
    outFuture[] = nil
    if address == nil:
      return invalidArg("powpow_asyncio_resolve_host: address is NULL")
    if port < 1 or port > 65535:
      return invalidArg("powpow_asyncio_resolve_host: port out of range")
    let lp = resolveLoopH(loopH)
    if loopClosed(lp, "powpow_asyncio_resolve_host"):
      return powErrClosed
    outFuture[] = wrapHosts(lp, resolveHost($address, int(port), lp))
    return powOk
  return powErrInternal
