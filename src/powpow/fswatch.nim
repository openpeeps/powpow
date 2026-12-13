# A high-performance, event notification library for Nim.
#
# (c) 2026 George Lemon | MIT License
#          Made by Humans from OpenPeeps
#          https://github.com/openpeeps/powpow


## Monitors file/directory changes using kqueue (macOS/BSD), inotify (Linux),
## or polling (Windows). Integrates with the powpow event loop.
##
## `recursive` opts into recursive directory snapshots (Windows polling
## always snapshots; kqueue/inotify watch only `path` itself for now).
## `debounceMs` coalesces rapid bursts: 0 (default) delivers immediately,
## preserving the historic behavior; >0 batches events per interval.

import ./loop, ./types

when defined(macosx) or defined(bsd):
  import std/[kqueue, posix]
elif defined(linux):
  import std/posix
elif defined(windows):
  import std/[os, tables, times]

type
  FileSystemEvent* = enum
    fseModified
    fseCreated
    fseDeleted
    fseRenamed
    fseAttrib
    fseLinkCount
    fseRevoke

  FileWatcherCb* = proc(w: FileWatcher; events: set[FileSystemEvent]) {.closure.}

  FileWatcher* = ref object
    loop*:     Loop
    ownsLoop*: bool
    path*:     string
    callback*: FileWatcherCb
    recursive*: bool
    debounceMs*: int
    pending: set[FileSystemEvent]
    debounceTimer: TimerId
    when defined(macosx) or defined(bsd):
      kq:       int
      fileFd:   int
    elif defined(linux):
      inotifyFd: int
      watchWd:  int
    elif defined(windows):
      pollTimer: TimerId
      snapshot: Table[string, tuple[mtimeNs: int64, size: int64]]

when defined(macosx) or defined(bsd):
  const
    O_EVTONLY = 0x8000
    NOTE_DELETE = 0x0001
    NOTE_WRITE  = 0x0002
    NOTE_EXTEND = 0x0004
    NOTE_ATTRIB = 0x0008
    NOTE_LINK   = 0x0010
    NOTE_RENAME = 0x0020
    NOTE_REVOKE = 0x0040

  func toFileEvents(fflags: uint32): set[FileSystemEvent] =
    if (fflags and NOTE_DELETE) != 0: result.incl fseDeleted
    if (fflags and NOTE_WRITE) != 0:  result.incl fseModified
    if (fflags and NOTE_EXTEND) != 0: result.incl fseModified
    if (fflags and NOTE_ATTRIB) != 0: result.incl fseAttrib
    if (fflags and NOTE_LINK) != 0:   result.incl fseLinkCount
    if (fflags and NOTE_RENAME) != 0: result.incl fseRenamed
    if (fflags and NOTE_REVOKE) != 0: result.incl fseRevoke

elif defined(linux):
  type
    InotifyEvent {.importc: "struct inotify_event", header: "<sys/inotify.h>",
                   pure, final.} = object
      wd:       int32
      mask:     uint32
      cookie:   uint32
      len:      uint32

  proc inotify_init1(flags: cint): cint {.
    importc: "inotify_init1", header: "<sys/inotify.h>".}
  proc inotify_add_watch(fd: cint; path: cstring; mask: uint32): cint {.
    importc: "inotify_add_watch", header: "<sys/inotify.h>".}
  proc inotify_rm_watch(fd: cint; wd: cint): cint {.
    importc: "inotify_rm_watch", header: "<sys/inotify.h>".}

  const IN_NONBLOCK = 0x800
  const
    IN_MODIFY      = 0x00000002
    IN_CREATE      = 0x00000100
    IN_DELETE      = 0x00000200
    IN_MOVED_FROM  = 0x00000040
    IN_MOVED_TO    = 0x00000080
    IN_ATTRIB      = 0x00000004
    IN_DELETE_SELF = 0x00000400
    IN_MOVE_SELF   = 0x00000800
    IN_IGNORED     = 0x00008000

  const InWatchMask = IN_MODIFY or IN_CREATE or IN_DELETE or
                      IN_MOVED_FROM or IN_MOVED_TO or
                      IN_ATTRIB or IN_DELETE_SELF or IN_MOVE_SELF

  func toFileEvents(mask: uint32): set[FileSystemEvent] =
    if (mask and IN_MODIFY) != 0:      result.incl fseModified
    if (mask and IN_CREATE) != 0:      result.incl fseCreated
    if (mask and IN_DELETE) != 0:      result.incl fseDeleted
    if (mask and IN_DELETE_SELF) != 0: result.incl fseDeleted
    if (mask and IN_MOVED_FROM) != 0:  result.incl fseRenamed
    if (mask and IN_MOVED_TO) != 0:    result.incl fseRenamed
    if (mask and IN_MOVE_SELF) != 0:   result.incl fseRenamed
    if (mask and IN_ATTRIB) != 0:      result.incl fseAttrib
    if (mask and IN_IGNORED) != 0:     result.incl fseRevoke

proc fireDebounced(w: FileWatcher, ev: set[FileSystemEvent]) =
  ## Deliver `ev` immediately when `debounceMs <= 0`, else coalesce into
  ## `pending` and flush once per debounce window.
  if ev == {} or w == nil or w.callback == nil: return
  if w.debounceMs <= 0:
    w.callback(w, ev)
    return
  w.pending.incl(ev)
  if w.debounceTimer != TimerId(0): return
  let ww = w
  w.debounceTimer = w.loop.addTimer(w.debounceMs) do (id: int):
    ww.debounceTimer = TimerId(0)
    let batch = ww.pending
    ww.pending = {}
    if batch != {}:
      ww.callback(ww, batch)

when defined(windows):
  const WinPollIntervalMs* = 100

  proc snapOne(path: string, t: var Table[string, tuple[mtimeNs: int64, size: int64]]) =
    try:
      let fi = getFileInfo(path)
      let ts = fi.lastWriteTime
      # Full nanosecond stamp: `toUnix()` truncates to seconds, which misses
      # same-second rewrites (the common case for tests and editors).
      t[path] = (mtimeNs: ts.toUnix() * 1_000_000_000 + ts.nanosecond.int64,
                 size: fi.size)
    except OSError:
      discard

  proc snapPath(path: string, recursive: bool,
                t: var Table[string, tuple[mtimeNs: int64, size: int64]]) =
    t.clear()
    try:
      if fileExists(path):
        snapOne(path, t)
      elif dirExists(path):
        if recursive:
          for p in walkDirRec(path):
            snapOne(p, t)
          snapOne(path, t)
        else:
          snapOne(path, t)
          for kind, p in walkDir(path):
            snapOne(p, t)
    except OSError:
      discard

  proc diffSnap(old, cur: Table[string, tuple[mtimeNs: int64, size: int64]]): set[FileSystemEvent] =
    for k, v in cur:
      if k notin old:
        return {fseCreated}
    for k, v in old:
      if k notin cur:
        return {fseDeleted}
    for k, v in cur:
      let o = old[k]
      if v.mtimeNs != o.mtimeNs or v.size != o.size:
        return {fseModified}
    {}

proc newFileWatcher*(loop: Loop, path: string,
                     callback: FileWatcherCb,
                     recursive = false,
                     debounceMs = 0): FileWatcher =
  ## Watch `path`. `recursive` snapshots subtrees (Windows polling honors it
  ## today; kqueue/inotify watch only `path` itself). `debounceMs` coalesces
  ## bursts (0 = immediate, historic behavior).
  when defined(macosx) or defined(bsd):
    let fileFd = posix.open(path, O_EVTONLY, 0)
    if fileFd < 0:
      return nil
    let kq = kqueue()
    if kq < 0:
      discard posix.close(fileFd)
      return nil

    var ev: KEvent
    ev.ident = fileFd.csize_t
    ev.filter = EVFILT_VNODE
    ev.flags = EV_ADD or EV_CLEAR
    ev.fflags = NOTE_WRITE or NOTE_DELETE or NOTE_RENAME or
                NOTE_ATTRIB or NOTE_EXTEND or NOTE_LINK
    ev.udata = nil
    ev.data = 0

    if kevent(kq, addr ev, 1, nil, 0, nil) < 0:
      discard posix.close(kq)
      discard posix.close(fileFd)
      return nil

    result = FileWatcher(
      loop: loop, ownsLoop: false, path: path, callback: callback,
      recursive: recursive, debounceMs: debounceMs,
      kq: kq.int, fileFd: fileFd.int)
    let w = result

    loop.register(kq.int, {Read}) do (fd: int, ev: set[EventType]):
      if Read notin ev: return
      var kev: KEvent
      var zeroTs: Timespec
      zeroTs.tv_sec = Time(0)
      zeroTs.tv_nsec = 0
      while true:
        let n = kevent(kq, nil, 0, addr kev, 1, addr zeroTs)
        if n <= 0: break
        let fev = toFileEvents(kev.fflags)
        if fev != {}:
          fireDebounced(w, fev)

  elif defined(linux):
    let ifd = inotify_init1(IN_NONBLOCK)
    if ifd < 0:
      return nil
    let wd = inotify_add_watch(ifd, path, InWatchMask)
    if wd < 0:
      discard posix.close(ifd)
      return nil

    result = FileWatcher(
      loop: loop, ownsLoop: false, path: path, callback: callback,
      recursive: recursive, debounceMs: debounceMs,
      inotifyFd: ifd.int, watchWd: wd.int)
    let w = result

    loop.register(ifd.int, {Read}) do (fd: int, ev: set[EventType]):
      if Read notin ev: return
      var buf {.noInit.}: array[4096, byte]
      let n = posix.read(fd.cint, cast[pointer](addr buf[0]), 4096)
      if n <= 0: return
      var off = 0
      while off < n:
        let ie = cast[ptr InotifyEvent](addr buf[off])
        let fev = toFileEvents(ie.mask)
        if fev != {}:
          fireDebounced(w, fev)
        off += sizeof(InotifyEvent) + ie.len.int

  elif defined(windows):
    result = FileWatcher(
      loop: loop, ownsLoop: false, path: path, callback: callback,
      recursive: recursive, debounceMs: debounceMs,
      snapshot: initTable[string, tuple[mtimeNs: int64, size: int64]]())
    snapPath(path, recursive, result.snapshot)
    let w = result
    w.pollTimer = loop.addInterval(WinPollIntervalMs) do (id: int):
      var cur = initTable[string, tuple[mtimeNs: int64, size: int64]]()
      snapPath(w.path, w.recursive, cur)
      let ev = diffSnap(w.snapshot, cur)
      w.snapshot = cur
      if ev != {}:
        fireDebounced(w, ev)

  else:
    discard

proc newFileWatcher*(path: string,
                     callback: FileWatcherCb,
                     recursive = false,
                     debounceMs = 0): FileWatcher =
  ## Create a file watcher with its own internal event loop.
  ## The loop is owned by the watcher: `run` drives it and
  ## `close` frees it. Use `getLoop` to share the loop.
  let loop = newLoop()
  result = newFileWatcher(loop, path, callback, recursive, debounceMs)
  if result != nil:
    result.ownsLoop = true
  else:
    loop.close()

proc getLoop*(w: FileWatcher): Loop {.inline.} =
  ## The event loop driving this watcher (owned or borrowed).
  w.loop

proc close*(w: FileWatcher) =
  if w == nil: return
  if w.loop != nil and not w.loop.closed:
    if w.debounceTimer != TimerId(0):
      w.loop.cancelTimer(w.debounceTimer)
      w.debounceTimer = TimerId(0)
  when defined(macosx) or defined(bsd):
    if w.kq >= 0:
      if w.loop != nil and not w.loop.closed:
        w.loop.unregister(w.kq)
      discard posix.close(w.kq.cint)
      w.kq = -1
    if w.fileFd >= 0:
      discard posix.close(w.fileFd.cint)
      w.fileFd = -1
  elif defined(linux):
    if w.inotifyFd >= 0:
      if w.loop != nil and not w.loop.closed:
        w.loop.unregister(w.inotifyFd)
      discard posix.close(w.inotifyFd.cint)
      w.inotifyFd = -1
  elif defined(windows):
    if w.pollTimer != TimerId(0):
      if w.loop != nil and not w.loop.closed:
        w.loop.cancelTimer(w.pollTimer)
      w.pollTimer = TimerId(0)
  if w.ownsLoop and w.loop != nil and not w.loop.closed:
    if w.loop.isRunning():
      w.loop.stop()
    else:
      w.loop.close()

proc run*(w: FileWatcher) =
  ## Block driving the watcher's event loop until `stop`/`close`.
  ## When the watcher owns its loop, the loop is freed on exit,
  ## so `run` is terminal for owned watchers.
  w.loop.run()
  if w.ownsLoop and w.loop != nil and not w.loop.closed:
    w.close()

proc stop*(w: FileWatcher) {.inline.} =
  ## Stop the watcher's event loop (use from a callback).
  ## Prefer `close`, which also frees an owned loop.
  w.close()
