# A high-performance, event notification library for Nim.
#
# (c) 2026 George Lemon | MIT License
#          Made by Humans from OpenPeeps
#          https://github.com/openpeeps/powpow

## powpow/capi/fswatch.nim - file system watching as a C ABI (powpow/fswatch.h).
##
## Wraps `powpow/fswatch`: one watcher per path, events delivered as a
## bitmask on the loop thread. The callback trampoline captures a small
## box (C function + userdata + the wrapper, filled in right after creation
## before the loop can deliver an event) and converts the Nim
## `set[FileSystemEvent]` into the C bitmask.

import ./core
import ./loop as capiloop
import ../fswatch as fswmod

type
  PowpowFswatchWatcherHandle* = ref object
    watcher: fswmod.FileWatcher

  FswatchBox = ref object
    cb: PowpowFswatchCallback
    userdata: pointer
    handle: PowpowFswatchWatcherHandle

  PowpowFswatchCallback* = proc(watcher: ptr PowpowFswatchWatcherHandle;
                                events: uint32;
                                userdata: pointer) {.cdecl.}

var watcherRegistry: HandleRegistry[PowpowFswatchWatcherHandle]
initRegistry(watcherRegistry)

proc invalidArg(msg: string): cint {.inline.} =
  setLastError(msg)
  powErrInvalidArg

proc eventsMask(events: set[fswmod.FileSystemEvent]): uint32 {.inline.} =
  if fswmod.fseModified in events: result = result or 1'u32
  if fswmod.fseCreated in events: result = result or (1'u32 shl 1)
  if fswmod.fseDeleted in events: result = result or (1'u32 shl 2)
  if fswmod.fseRenamed in events: result = result or (1'u32 shl 3)
  if fswmod.fseAttrib in events: result = result or (1'u32 shl 4)
  if fswmod.fseLinkCount in events: result = result or (1'u32 shl 5)
  if fswmod.fseRevoke in events: result = result or (1'u32 shl 6)

proc watcherFromHandle(h: ptr PowpowFswatchWatcherHandle): fswmod.FileWatcher {.inline.} =
  if h == nil:
    return nil
  var tmp = cast[PowpowFswatchWatcherHandle](cast[pointer](h))
  result = tmp.watcher
  wasMoved(tmp)

proc powpow_fswatch_watcher_create*(loopH: ptr capiloop.PowpowLoopHandle;
                                    path: cstring;
                                    recursive: cint;
                                    debounceMs: cint;
                                    cb: PowpowFswatchCallback;
                                    userdata: pointer;
                                    outWatcher: ptr ptr PowpowFswatchWatcherHandle): cint {.
  exportc, cdecl, dynlib.} =
  ## Create a file watcher (see fswatch.h).
  ffiGuard:
    if loopH == nil:
      return invalidArg("powpow_fswatch_watcher_create: loop is NULL")
    if path == nil:
      return invalidArg("powpow_fswatch_watcher_create: path is NULL")
    if debounceMs < 0:
      return invalidArg("powpow_fswatch_watcher_create: debounce_ms must be >= 0")
    if outWatcher == nil:
      return invalidArg("powpow_fswatch_watcher_create: out_watcher is NULL")
    outWatcher[] = nil
    let lp = capiloop.loopFromHandle(cast[pointer](loopH))
    if lp == nil:
      return invalidArg("powpow_fswatch_watcher_create: loop is NULL")
    if lp.closed:
      setLastError("powpow_fswatch_watcher_create: loop is closed")
      return powErrClosed
    let box = FswatchBox(cb: cb, userdata: userdata, handle: nil)
    let watcher = fswmod.newFileWatcher(lp, $path,
      proc(w: fswmod.FileWatcher; events: set[fswmod.FileSystemEvent]) =
        if box.cb != nil:
          try:
            box.cb(cast[ptr PowpowFswatchWatcherHandle](box.handle),
                   eventsMask(events), box.userdata)
          except CatchableError as e:
            setLastError(e.msg)
          except Defect as e:
            setLastError(e.msg),
      recursive = recursive != 0, debounceMs = int(debounceMs))
    if watcher == nil:
      setLastError("powpow_fswatch_watcher_create: cannot watch path " &
        $path & " (does it exist?)")
      return powErrNotFound
    let wrapper = PowpowFswatchWatcherHandle(watcher: watcher)
    box.handle = wrapper
    registryRegister(watcherRegistry, wrapper)
    outWatcher[] = cast[ptr PowpowFswatchWatcherHandle](wrapper)
    return powOk
  return powErrInternal

proc powpow_fswatch_watcher_destroy*(watcherH: ptr PowpowFswatchWatcherHandle): cint {.
  exportc, cdecl, dynlib.} =
  ## Destroy a watcher. NULL-safe (see fswatch.h).
  ensureInit()
  if watcherH == nil:
    return powOk
  try:
    let wrapper = registryUnregister(watcherRegistry, cast[pointer](watcherH))
    if wrapper == nil:
      return invalidArg("powpow_fswatch_watcher_destroy: unknown watcher handle")
    wrapper.watcher.close()
    return powOk
  except CatchableError as e:
    setLastError(e.msg)
    return powErrInternal
  except Defect as e:
    setLastError(e.msg)
    return powErrInternal

proc powpow_fswatch_watcher_path*(watcherH: ptr PowpowFswatchWatcherHandle;
                                  outStr: ptr PowpowString): cint {.
  exportc, cdecl, dynlib.} =
  ## The watched path (see fswatch.h).
  ffiGuard:
    if outStr == nil:
      return invalidArg("powpow_fswatch_watcher_path: out is NULL")
    let watcher = watcherFromHandle(watcherH)
    if watcher == nil:
      return invalidArg("powpow_fswatch_watcher_path: watcher is NULL")
    if watcher.path.len > 0:
      setStringView(outStr, cast[pointer](unsafeAddr watcher.path[0]),
                    watcher.path.len)
    else:
      setStringView(outStr, nil, 0)
    return powOk
  return powErrInternal
