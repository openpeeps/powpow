# A high-performance, event notification library for Nim.
#
# (c) 2026 George Lemon | MIT License
#          Made by Humans from OpenPeeps
#          https://github.com/openpeeps/powpow

## powpow/process.nim — Child-process supervision on the event loop.
##
## `watchChild(loop, pid, cb)` delivers `(pid, status)` when the child exits,
## driven by SIGCHLD through the loop's signal plumbing (no polling thread).
## `spawnChild` forks + execs with stdout piped through an `IoStream`.
##
## ```nim
## import powpow/process
## let h = watchChild(loop, pid) do (pid: int, status: int):
##   echo "exited ", exitCode(status)
## ```
##
## POSIX only. Windows stubs raise `ProcessError`.
## Fork-safety: call `spawnChild` from the loop thread before worker threads
## fork (fork after threads is unsafe). One-shot semantics: each pid fires
## at most once; PID reuse is the caller's responsibility to avoid by
## reaping promptly.

when defined(windows):
  type
    ChildExitCb* = proc(pid: int, status: int) {.closure.}
    ChildHandle* = ref object
      pid*: int
    ChildProcess* = ref object
      pid*: int
    ProcessError* = object of CatchableError

  proc watchChild*(loop: pointer, pid: int, cb: ChildExitCb): ChildHandle =
    raise newException(ProcessError, "process supervision is not supported on Windows")

  proc unwatchChild*(h: ChildHandle) =
    raise newException(ProcessError, "process supervision is not supported on Windows")

  proc exitCode*(status: int): int =
    raise newException(ProcessError, "process supervision is not supported on Windows")

  proc signaled*(status: int): int =
    raise newException(ProcessError, "process supervision is not supported on Windows")
else:
  import std/[posix, tables]
  import ./loop, ./types
  import ./signal
  import ./stream
  import ./net/common

  proc c_exit(status: cint) {.importc: "_exit", header: "<unistd.h>", noreturn.}

  type
    ProcessError* = object of CatchableError

    ChildExitCb* = proc(pid: int, status: int) {.closure.}

    ChildHandle* = ref object
      loop*: Loop
      pid*: int
      cb: ChildExitCb
      active: bool

    ChildProcess* = ref object
      pid*: int
      stdoutStream*: IoStream
      handle*: ChildHandle

    LoopWatcher = ref object
      relay: SignalRelay
      children: Table[int, ChildHandle]

  var watchersByLoop {.global.}: Table[pointer, LoopWatcher]

  proc exitCode*(status: int): int =
    ## Normal exit code, or -1 when killed by a signal.
    let st = status.cint
    if WIFEXITED(st): WEXITSTATUS(st)
    else: -1

  proc signaled*(status: int): int =
    ## Terminating signal number, or 0 for normal exit.
    let st = status.cint
    if WIFSIGNALED(st): WTERMSIG(st)
    else: 0

  proc reapLoop(loop: Loop) =
    let w = watchersByLoop.getOrDefault(cast[pointer](loop), nil)
    if w == nil: return
    while true:
      var status: cint = 0
      let pid = waitpid(-1, status, WNOHANG)
      if pid.int > 0:
        let h = w.children.getOrDefault(pid.int, nil)
        if h != nil:
          w.children.del(pid.int)
          h.active = false
          if h.cb != nil:
            h.cb(pid.int, status.int)
      elif pid.int == 0:
        break
      else:
        if errno == EINTR: continue
        break

  proc ensureWatcher(loop: Loop): LoopWatcher =
    let key = cast[pointer](loop)
    result = watchersByLoop.getOrDefault(key, nil)
    if result == nil:
      let relay = newOsSignalRelay(loop)
      result = LoopWatcher(relay: relay, children: initTable[int, ChildHandle]())
      watchersByLoop[key] = result
      relay.watchOsSignal(SignalChild)
      let l = loop
      discard relay.listen(SignalChild, proc() = reapLoop(l))
      loop.addCleanup(proc() = watchersByLoop.del(key))

  proc watchChild*(loop: Loop, pid: int, cb: ChildExitCb): ChildHandle =
    ## Watch `pid`; `cb(pid, rawStatus)` fires once on exit. Use
    ## `exitCode(status)` / `signaled(status)` to interpret. Returns a handle
    ## for `unwatchChild`. Reaps an already-exited child synchronously.
    if loop == nil or loop.closed:
      raise newException(ProcessError, "loop is closed")
    if pid <= 0:
      raise newException(ProcessError, "invalid pid")
    if cb == nil:
      raise newException(ProcessError, "nil exit callback")
    let w = ensureWatcher(loop)
    result = ChildHandle(loop: loop, pid: pid, cb: cb, active: true)
    w.children[pid] = result
    # Race: child may have exited between fork and registration (zombie).
    reapLoop(loop)

  proc unwatchChild*(h: ChildHandle) =
    ## Stop watching. No callback fires afterwards. Harmless on spent handles.
    if h == nil or not h.active: return
    h.active = false
    if h.loop != nil:
      let w = watchersByLoop.getOrDefault(cast[pointer](h.loop), nil)
      if w != nil:
        w.children.del(h.pid)
    h.cb = nil

  proc terminateChild*(pid: int, sig: cint = SIGTERM) {.inline.} =
    ## Send a signal (default SIGTERM) to a child. Returns true on success.
    discard kill(pid.Pid, sig) == 0

  proc spawnChild*(loop: Loop, executable: string,
                   args: openArray[string] = [],
                   onExit: ChildExitCb = nil,
                   onStdout: proc(data: openArray[byte]) {.closure.} = nil): ChildProcess =
    ## Fork + exec `executable args` with stdout piped through an `IoStream`
    ## on `loop`. `onExit(pid, status)` fires via `watchChild`; `onStdout`
    ## receives stdout chunks. Stderr is inherited. Raises `ProcessError`
    ## on pipe/fork/exec-setup failure (exec failure in the child exits 127
    ## and surfaces as a normal exit, not a raise).
    if loop == nil or loop.closed:
      raise newException(ProcessError, "loop is closed")
    if executable.len == 0:
      raise newException(ProcessError, "empty executable")
    var fds: array[2, cint]
    if pipe(fds) != 0:
      raise newException(ProcessError, "pipe() failed")
    var argv = @[executable]
    for a in args: argv.add(a)
    var cargv = allocCStringArray(argv)
    let pid = fork()
    if pid < 0:
      discard close(fds[0])
      discard close(fds[1])
      deallocCStringArray(cargv)
      raise newException(ProcessError, "fork() failed")
    if pid == 0:
      # Child: wire stdout to the pipe, exec. No Nim heap/GC calls here
      # beyond the exec setup; _exit on failure.
      discard close(fds[0])
      discard dup2(fds[1], STDOUT_FILENO)
      discard close(fds[1])
      discard execvp(executable.cstring, cargv)
      c_exit(127)
    # Parent.
    discard close(fds[1])
    deallocCStringArray(cargv)
    setNonBlocking(SocketHandle(fds[0]))
    var outStream: IoStream = nil
    if onStdout != nil:
      let cb = onStdout
      outStream = openStream(loop, fds[0].int,
        onData = proc(s: IoStream, data: openArray[byte]) = cb(data))
    else:
      outStream = openStream(loop, fds[0].int,
        onData = proc(s: IoStream, data: openArray[byte]) = discard)
    let cp = ChildProcess(pid: pid.int, stdoutStream: outStream)
    if onExit != nil:
      let s = outStream
      let userCb = onExit
      cp.handle = watchChild(loop, pid.int,
        proc(epid: int, status: int) =
          s.close()
          userCb(epid, status))
    else:
      let s = outStream
      cp.handle = watchChild(loop, pid.int,
        proc(epid: int, status: int) =
          s.close())
    result = cp
