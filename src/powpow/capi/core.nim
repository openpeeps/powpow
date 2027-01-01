# A high-performance, event notification library for Nim.
#
# (c) 2026 George Lemon | MIT License
#          Made by Humans from OpenPeeps
#          https://github.com/openpeeps/powpow

## powpow/capi/core.nim - shared plumbing for the libpowpow C ABI.
##
## This module (and its siblings `loop.nim` / `http_server.nim`) implements
## the `{exportc, cdecl}` surface declared in `bindings/c/include/powpow/`.
## It is intentionally NOT re-exported from `powpow.nim`: Nim users keep
## using the native API, and only the library build
## (`bindings/libpowpow.nim`) imports this layer.
##
## Ground rules for every export below:
## - Nim exceptions never cross the ABI. Each export runs inside `ffiGuard`,
##   which converts failures to a `powpow_status_t` plus a thread-local
##   `powpow_last_error()` message.
## - Handles handed to C are opaque. Each owning wrapper is a Nim `ref`
##   rooted in a per-module typed registry (`HandleRegistry` below), because
##   a raw pointer cast alone would let the GC collect the object. destroy
##   removes the root first, closes the underlying object, and only then
##   lets the wrapper die on the destroying thread.
## - Borrowed string views point into storage owned by the underlying Nim
##   object (parser caches, connection caches, static literals), so they stay
##   valid for exactly the documented scope (usually one callback).
## - Owned buffers are C `malloc` copies (`powpow_buffer_from_bytes`), so the
##   host frees them with `powpow_buffer_free`, never with a Nim allocator.

import std/[locks, atomics]

# ── Lazy runtime initialization (static linking) ─────────────────────────────
#
# A dynamic libpowpow runs Nim's NimMain from its library constructor at load
# time. A statically linked archive has no constructor: the host process
# never initializes the Nim runtime, its globals, locks or threadvars. To
# keep the consumer contract identical for both linkages, every export calls
# `ensureInit` first: the first caller (which should be the host's main
# thread, before spawning workers) runs NimMain exactly once; later callers
# spin briefly if initialization is in flight and then take the fast path.
# Module top-level code below also marks the state done, which covers the
# dynamic-load path where NimMain already ran before any export is called.

var nimInitState: Atomic[int] # 0 = not started, 1 = initializing, 2 = done

proc cNimMain() {.importc: "NimMain".}

proc ensureInit*() {.inline.} =
  ## Run NimMain on first use (static builds); no-op afterwards.
  if nimInitState.load() == 2:
    return
  var expected = 0
  if nimInitState.compareExchange(expected, 1):
    cNimMain()
    nimInitState.store(2)
  else:
    while nimInitState.load() != 2:
      discard

# std/cmdline (pulled into the archive on some platforms via std/os)
# imports cmdLine/cmdCount, which a Nim application main normally
# provides. Whether the generated library main object also defines
# them varies by platform and app mode (shared Linux builds do,
# static builds do not), so they are defined weak here: a strong
# definition from the main object wins where one exists, and ours
# fill in where none does. Without them Linux consumers fail to
# link (undefined references from cmdline.o). They stay zero:
# libpowpow never reads the host's argv.
when defined(gcc) or defined(clang):
  {.emit: "__attribute__((weak)) int cmdCount;".}
  {.emit: "__attribute__((weak)) char **cmdLine;".}

# ── Status codes (mirror bindings/c/include/powpow/core.h) ───────────────────

const
  powOk* = cint(0)
  powErrInvalidArg* = cint(-1)
  powErrOutOfMemory* = cint(-2)
  powErrNotRunning* = cint(-3)
  powErrNotFound* = cint(-4)
  powErrClosed* = cint(-5)
  powErrInternal* = cint(-100)

# ── C string/memory interop ──────────────────────────────────────────────────

proc cMalloc(n: csize_t): pointer {.
  importc: "malloc", header: "<stdlib.h>".}
proc cFree(p: pointer) {.
  importc: "free", header: "<stdlib.h>".}
proc cStrlen(s: cstring): csize_t {.
  importc: "strlen", header: "<string.h>".}

proc strLen*(s: cstring): csize_t {.inline.} =
  ## Length of a NUL terminated C string (0 for nil). Exported for the
  ## sibling CAPI modules.
  if s == nil: 0 else: cStrlen(s)

# ── Thread-local last error ──────────────────────────────────────────────────

var lastError {.threadvar.}: string
const emptyCString: cstring = ""

proc setLastError*(msg: string) {.inline.} =
  ## Record `msg` as this thread's last-error text (see powpow_last_error).
  lastError = msg

template ffiGuard*(body: untyped) =
  ## Run `body` inside the ABI error boundary: any Nim exception becomes a
  ## powpow_status_t return plus a last-error message, never a crash in host
  ## code. Used as a statement wrapper inside exports that return cint;
  ## `body` finishes with an explicit `return`.
  try:
    ensureInit()
    body
  except CatchableError as e:
    setLastError(e.msg)
    return powErrInternal
  except Defect as e:
    setLastError(e.msg)
    return powErrInternal

# ── C structs crossing the ABI ───────────────────────────────────────────────

type
  PowpowString* = object
    ## `powpow_string_t` in C: a borrowed (data, len) byte view. `data` may
    ## be nil when `len` is 0. Not NUL terminated.
    data*: cstring
    len*: csize_t

  PowpowBuffer* = object
    ## `powpow_buffer_t` in C: a malloc-owned copy, released with
    ## powpow_buffer_free. `data` may be nil when `len` is 0.
    data*: ptr uint8
    len*: csize_t

proc setStringView*(outStr: ptr PowpowString; data: pointer; len: int) {.inline.} =
  ## Fill a borrowed string view from raw storage the caller guarantees
  ## outlives the view's documented scope.
  if outStr == nil: return
  outStr.data = cast[cstring](data)
  outStr.len = csize_t(len)

proc bytesToString*(data: pointer; len: csize_t): string {.inline.} =
  ## Copy borrowed C bytes into an owned Nim string (for arguments the host
  ## only lends us for the duration of one call).
  result = newString(int(len))
  if len > 0:
    copyMem(addr result[0], data, int(len))

# ── Handle registries (GC roots for opaque handles) ──────────────────────────
#
# Each CAPI module owns a registry of its concrete wrapper type. Entries are
# stored as properly typed references (normal refcounting on add/remove);
# the cast-borrowed `ref RootObj` storage used previously corrupted counts
# because cast results do not inc the refcount, so destroying the stored
# reference could decrement a count nobody owned (ORC rememberCycle crash
# on the rejected-upgrade path, reproduced in isolation).

type
  HandleRegistry*[T: ref object] = object
    ## Lock-guarded list of live wrappers of one concrete handle type.
    lock*: Lock
    entries*: seq[T]

proc initRegistry*[T](r: var HandleRegistry[T]) {.inline.} =
  ## Initialize a registry's lock. Call once at module load.
  initLock(r.lock)

proc registryRegister*[T](r: var HandleRegistry[T]; entry: T) {.inline.} =
  ## Root `entry` until `registryUnregister` removes it. The seq add takes
  ## a counted reference; callers drop their own afterwards.
  withLock(r.lock):
    r.entries.add(entry)

proc registryUnregister*[T](r: var HandleRegistry[T]; key: pointer): T {.inline.} =
  ## Remove and return the entry whose object address is `key`, or nil when
  ## no live handle matches (already destroyed, or never registered). The
  ## returned reference is owned by the caller.
  result = nil
  withLock(r.lock):
    for i in 0 ..< r.entries.len:
      if cast[pointer](r.entries[i]) == key:
        result = r.entries[i]
        r.entries.delete(i)
        break

# ── Version and last-error exports ───────────────────────────────────────────

const
  powVersionMajor = 0'u32
  powVersionMinor = 3'u32
  powVersionPatch = 0'u32

proc powpow_version*(): uint32 {.exportc, cdecl, dynlib.} =
  ## Packed library version: MAJOR << 16 | MINOR << 8 | PATCH.
  ensureInit()
  (powVersionMajor shl 16) or (powVersionMinor shl 8) or powVersionPatch

proc powpow_version_string*(): cstring {.exportc, cdecl, dynlib.} =
  ## Dotted version string ("0.3.0"), valid for the program lifetime.
  ensureInit()
  const s: cstring = "0.3.0"
  s

proc powpow_last_error*(): cstring {.exportc, cdecl, dynlib.} =
  ## Message for the most recent failed call on this thread, "" when none.
  ## The pointer is invalidated by the next failing call on this thread.
  ensureInit()
  if lastError.len > 0:
    cast[cstring](unsafeAddr lastError[0])
  else:
    emptyCString

var threadInited {.threadvar.}: bool

proc powpow_thread_init*(): cint {.exportc, cdecl, dynlib.} =
  ## Initialize the Nim runtime TLS on the calling thread (see core.h).
  ## Foreign threads (host pthreads, Rust/Zig worker threads) have no
  ## Nim thread state until this runs once; any libpowpow entry point
  ## called from such a thread before init can fault inside the
  ## allocator. Idempotent and safe on the main thread. Re-runs the
  ## per-thread module init via NimMain directly (not ensureInit's
  ## global once-guard): NimMain is exactly the per-thread init entry
  ## in both linkages, whereas NimMainInit only exists in the shared
  ## build (verified in the generated objects).
  ensureInit()
  if not threadInited:
    cNimMain()
    threadInited = true
  powOk

proc powpow_clear_last_error*() {.exportc, cdecl, dynlib.} =
  ## Clear this thread's last-error message.
  ensureInit()
  try:
    lastError.setLen(0)
  except CatchableError:
    discard
  except Defect:
    discard

# ── Owned buffer exports ─────────────────────────────────────────────────────

proc powpow_buffer_from_bytes*(data: ptr uint8; len: csize_t;
                               outBuf: ptr PowpowBuffer): cint {.
  exportc, cdecl, dynlib.} =
  ## Copy `len` bytes into a malloc-owned buffer (see core.h).
  ffiGuard:
    if outBuf == nil:
      setLastError("powpow_buffer_from_bytes: out buffer is NULL")
      return powErrInvalidArg
    outBuf.data = nil
    outBuf.len = 0
    if len > 0 and data == nil:
      setLastError("powpow_buffer_from_bytes: data is NULL but len is " &
        $len)
      return powErrInvalidArg
    if len > 0:
      let p = cMalloc(len)
      if p == nil:
        setLastError("powpow_buffer_from_bytes: malloc failed")
        return powErrOutOfMemory
      copyMem(p, cast[pointer](data), int(len))
      outBuf.data = cast[ptr uint8](p)
      outBuf.len = len
    return powOk
  return powErrInternal

proc powpow_buffer_free*(buf: ptr PowpowBuffer): cint {.exportc, cdecl, dynlib.} =
  ## Release a buffer from powpow_buffer_from_bytes (NULL-safe, idempotent).
  ffiGuard:
    if buf == nil:
      return powOk
    if buf.data != nil:
      cFree(cast[pointer](buf.data))
    buf.data = nil
    buf.len = 0
    return powOk
  return powErrInternal
