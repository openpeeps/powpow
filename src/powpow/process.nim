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
## POSIX uses SIGCHLD reaping; Windows polls the process handle from a
## loop timer (10ms) and reads pipes via PeekNamedPipe. `status` is the
## raw wait status on POSIX and the process exit code on Windows
## (`exitCode`/`signaled` interpret both). On Windows there is no
## signal grace period: `terminateChildProcess` terminates
## immediately (`timeoutMs` ignored) and the pipe `IoStream` fields
## stay nil (capture is delivered via the callbacks).
## Fork-safety (POSIX): call `spawnChild` from the loop thread before
## worker threads fork (fork after threads is unsafe). One-shot
## semantics: each pid fires at most once; PID reuse is the caller's
## responsibility to avoid by reaping promptly.

when defined(windows):
  import std/unicode
  import ./loop, ./types, ./stream

  const SIGTERM*: cint = 15   ## ignored on Windows (keeps the POSIX signature)

  type
    HANDLE = pointer
    DWORD = uint32
    BOOL = int32

    SecurityAttributes = object
      nLength: DWORD
      lpSecurityDescriptor: pointer
      bInheritHandle: BOOL

    StartupInfoW = object
      cb: DWORD
      lpReserved: pointer
      lpDesktop: pointer
      lpTitle: pointer
      dwX: DWORD
      dwY: DWORD
      dwXSize: DWORD
      dwYSize: DWORD
      dwXCountChars: DWORD
      dwYCountChars: DWORD
      dwFillAttribute: DWORD
      dwFlags: DWORD
      wShowWindow: uint16
      cbReserved2: uint16
      lpReserved2: pointer
      hStdInput: HANDLE
      hStdOutput: HANDLE
      hStdError: HANDLE

    ProcessInformation = object
      hProcess: HANDLE
      hThread: HANDLE
      dwProcessId: DWORD
      dwThreadId: DWORD

  proc createPipe(readEnd, writeEnd: ptr HANDLE,
                  sa: ptr SecurityAttributes, size: DWORD): BOOL {.
    importc: "CreatePipe", stdcall, dynlib: "kernel32".}
  proc createProcessW(appName, cmdLine: pointer,
                      procAttr, threadAttr: ptr SecurityAttributes,
                      inheritHandles: BOOL, creationFlags: DWORD,
                      env, cwd: pointer, si: ptr StartupInfoW,
                      pi: ptr ProcessInformation): BOOL {.
    importc: "CreateProcessW", stdcall, dynlib: "kernel32".}
  proc closeHandle(h: HANDLE): BOOL {.
    importc: "CloseHandle", stdcall, dynlib: "kernel32".}
  proc getStdHandle(nStdHandle: DWORD): HANDLE {.
    importc: "GetStdHandle", stdcall, dynlib: "kernel32".}
  proc openProcess(access: DWORD, inheritHandle: BOOL, pid: DWORD): HANDLE {.
    importc: "OpenProcess", stdcall, dynlib: "kernel32".}
  proc terminateProcess(h: HANDLE, exitCode: cint): BOOL {.
    importc: "TerminateProcess", stdcall, dynlib: "kernel32".}
  proc getExitCodeProcess(h: HANDLE, code: ptr DWORD): BOOL {.
    importc: "GetExitCodeProcess", stdcall, dynlib: "kernel32".}
  proc readFile(h: HANDLE, buf: pointer, nToRead: DWORD,
                nRead: ptr DWORD, overlapped: pointer): BOOL {.
    importc: "ReadFile", stdcall, dynlib: "kernel32".}
  proc writeFile(h: HANDLE, buf: pointer, nToWrite: DWORD,
                 nWritten: ptr DWORD, overlapped: pointer): BOOL {.
    importc: "WriteFile", stdcall, dynlib: "kernel32".}
  proc peekNamedPipe(h: HANDLE, buf: pointer, nBufferSize: DWORD,
                     totalRead, totalAvail, bytesLeft: ptr DWORD): BOOL {.
    importc: "PeekNamedPipe", stdcall, dynlib: "kernel32".}
  proc getLastErrorWin(): cint {.
    importc: "GetLastError", stdcall, dynlib: "kernel32".}

  const
    STARTF_USESTDHANDLES = 0x100'u32
    STILL_ACTIVE = 259'u32
    PROCESS_TERMINATE_W = 0x0001'u32
    PROCESS_QUERY_INFO_W = 0x0400'u32
    PROCESS_SYNCHRONIZE_W = 0x100000'u32
    STD_INPUT_W = 0xFFFFFFF6'u32
    STD_OUTPUT_W = 0xFFFFFFF7'u32
    STD_ERROR_W = 0xFFFFFFF8'u32
    ERROR_BROKEN_PIPE_W = 109

  type
    ProcessError* = object of CatchableError

    ChildExitCb* = proc(pid: int, status: int) {.closure.}

    ChildHandle* = ref object
      loop*: Loop
      pid*: int
      cb: ChildExitCb
      active*: bool
      procHandle: HANDLE
      pollTimer: TimerId

    WinPipeReader = ref object
      loop: Loop
      handle: HANDLE
      timer: TimerId
      cb: proc(data: openArray[byte]) {.closure.}
      buf: seq[byte]
      active: bool

    ChildProcess* = ref object
      pid*: int
      stdoutStream*: IoStream   # always nil on Windows (callback capture)
      stderrStream*: IoStream   # always nil on Windows
      stdinStream*: IoStream    # always nil on Windows (use writeChildStdin)
      handle*: ChildHandle
      exited*: bool
      status*: int              # process exit code
      stdinHandle: HANDLE
      outReader: WinPipeReader
      errReader: WinPipeReader
      termCb: ChildExitCb

  proc exitCode*(status: int): int =
    ## The process exit code (Windows wait status is the code itself).
    status

  proc signaled*(status: int): int =
    ## Always 0 on Windows: processes are not terminated by signals.
    discard status
    0

  proc toWide(s: string): seq[uint16] =
    for r in s.runes:
      let v = int32(r)
      if v > 0xFFFF:
        let u = v - 0x10000
        result.add uint16(0xD800 + (u shr 10))
        result.add uint16(0xDC00 + (u and 0x3FF))
      else:
        result.add uint16(v)
    result.add 0

  proc quoteArg(s: string): string =
    var needs = s.len == 0
    for c in s:
      if c == ' ' or c == '"' or c == '\t':
        needs = true
        break
    if not needs:
      return s
    result = "\""
    for c in s:
      if c == '"':
        result.add "\\\""
      else:
        result.add c
    result.add "\""

  proc pollExit(h: ChildHandle) =
    if h == nil or not h.active:
      return
    var code: DWORD = 0
    if getExitCodeProcess(h.procHandle, addr code) != 0 and
        code != STILL_ACTIVE:
      h.active = false
      if h.pollTimer != TimerId(0):
        h.loop.cancelTimer(h.pollTimer)
        h.pollTimer = TimerId(0)
      discard closeHandle(h.procHandle)
      h.procHandle = nil
      if h.cb != nil:
        h.cb(h.pid, code.int)

  proc watchHandle(loop: Loop, procHandle: HANDLE, pid: int,
                   cb: ChildExitCb): ChildHandle =
    result = ChildHandle(loop: loop, pid: pid, cb: cb, active: true,
                         procHandle: procHandle, pollTimer: TimerId(0))
    let h = result
    h.pollTimer = loop.addInterval(10) do (id: int):
      pollExit(h)
    pollExit(h)   # synchronous delivery if already exited

  proc watchChild*(loop: Loop, pid: int, cb: ChildExitCb): ChildHandle =
    ## Watch `pid` via a polled process handle; `cb(pid, exitCode)`
    ## fires once on exit. Raises `ProcessError` if the process
    ## cannot be opened (already gone or insufficient rights).
    if loop == nil or loop.closed:
      raise newException(ProcessError, "loop is closed")
    if pid <= 0:
      raise newException(ProcessError, "invalid pid")
    if cb == nil:
      raise newException(ProcessError, "nil exit callback")
    let hnd = openProcess(PROCESS_QUERY_INFO_W or PROCESS_SYNCHRONIZE_W,
                          0, pid.DWORD)
    if hnd == nil or cast[uint](hnd) == cast[uint](-1):
      raise newException(ProcessError,
        "OpenProcess failed for pid " & $pid)
    result = watchHandle(loop, hnd, pid, cb)

  proc unwatchChild*(h: ChildHandle) =
    if h == nil or not h.active: return
    h.active = false
    if h.pollTimer != TimerId(0) and h.loop != nil and not h.loop.closed:
      h.loop.cancelTimer(h.pollTimer)
      h.pollTimer = TimerId(0)
    if h.procHandle != nil:
      discard closeHandle(h.procHandle)
      h.procHandle = nil
    h.cb = nil

  proc terminateChild*(pid: int, sig: cint = SIGTERM) {.inline.} =
    ## Terminate `pid` immediately (TerminateProcess). `sig` is ignored.
    discard sig
    let hnd = openProcess(PROCESS_TERMINATE_W, 0, pid.DWORD)
    if hnd != nil and cast[uint](hnd) != cast[uint](-1):
      discard terminateProcess(hnd, 1)
      discard closeHandle(hnd)

  proc stopReader(r: WinPipeReader) =
    if r == nil or not r.active:
      return
    r.active = false
    if r.timer != TimerId(0) and r.loop != nil and not r.loop.closed:
      r.loop.cancelTimer(r.timer)
      r.timer = TimerId(0)
    if r.handle != nil:
      discard closeHandle(r.handle)
      r.handle = nil

  proc readerTick(r: WinPipeReader) =
    if r == nil or not r.active:
      return
    var avail: DWORD = 0
    if peekNamedPipe(r.handle, nil, 0, nil, addr avail, nil) == 0:
      if getLastErrorWin() == ERROR_BROKEN_PIPE_W:
        stopReader(r)
      return
    if avail == 0:
      return
    let want = min(int(avail), r.buf.len)
    var nRead: DWORD = 0
    if readFile(r.handle, addr r.buf[0], want.DWORD, addr nRead, nil) != 0 and
        nRead > 0 and r.cb != nil:
      r.cb(r.buf.toOpenArray(0, int(nRead) - 1))

  proc startReader(loop: Loop, handle: HANDLE,
                   cb: proc(data: openArray[byte]) {.closure.}): WinPipeReader =
    result = WinPipeReader(loop: loop, handle: handle, timer: TimerId(0),
                           cb: cb, buf: newSeq[byte](65536), active: true)
    let r = result
    r.timer = loop.addInterval(10) do (id: int):
      readerTick(r)

  proc terminateChildProcess*(cp: ChildProcess, timeoutMs = 3000,
                              onDone: ChildExitCb = nil): bool {.discardable.} =
    ## Terminate `cp` immediately (Windows has no signal grace period;
    ## `timeoutMs` is ignored). `onDone(pid, exitCode)` fires on exit.
    discard timeoutMs
    if cp == nil:
      raise newException(ValueError, "terminateChildProcess: nil ChildProcess")
    if cp.exited:
      if onDone != nil:
        onDone(cp.pid, cp.status)
      return false
    cp.termCb = onDone
    terminateChild(cp.pid)
    true

  proc writeChildStdin*(cp: ChildProcess, data: openArray[byte]): int =
    ## Write to a `pipeStdin` child's stdin via WriteFile. Returns
    ## bytes written, or -1 when the child has no stdin pipe.
    if cp == nil or cp.stdinHandle == nil:
      return -1
    if data.len == 0:
      return 0
    var written: DWORD = 0
    if writeFile(cp.stdinHandle, unsafeAddr data[0], data.len.DWORD,
                 addr written, nil) == 0:
      return -1
    written.int

  proc writeChildStdin*(cp: ChildProcess, data: string): int =
    if data.len == 0: return 0
    cp.writeChildStdin(data.toOpenArrayByte(0, data.high))

  proc closeChildStdin*(cp: ChildProcess) =
    ## Close a `pipeStdin` child's stdin (EOF for the child).
    if cp != nil and cp.stdinHandle != nil:
      discard closeHandle(cp.stdinHandle)
      cp.stdinHandle = nil

  proc closeChild*(cp: ChildProcess) =
    ## Stop pipe readers and close stdin. Does not terminate the child.
    if cp == nil: return
    stopReader(cp.outReader)
    stopReader(cp.errReader)
    cp.closeChildStdin()

  proc spawnChild*(loop: Loop, executable: string,
                   args: openArray[string] = [],
                   onExit: ChildExitCb = nil,
                   onStdout: proc(data: openArray[byte]) {.closure.} = nil,
                   onStderr: proc(data: openArray[byte]) {.closure.} = nil,
                   pipeStdin = false): ChildProcess =
    ## CreateProcessW `executable args`. Stdout is always piped and
    ## drained by a polling reader (chunks discarded when `onStdout`
    ## is nil); stderr likewise when `onStderr` is given (else
    ## inherited); stdin is piped when `pipeStdin` (write via
    ## `writeChildStdin`, else inherited). `onExit(pid, exitCode)`
    ## fires via `watchChild`. Raises `ProcessError` on failure.
    if loop == nil or loop.closed:
      raise newException(ProcessError, "loop is closed")
    if executable.len == 0:
      raise newException(ProcessError, "empty executable")
    var sa: SecurityAttributes
    sa.nLength = sizeof(sa).DWORD
    sa.lpSecurityDescriptor = nil
    sa.bInheritHandle = 1
    var outRead, outWrite: HANDLE
    if createPipe(addr outRead, addr outWrite, addr sa, 0) == 0:
      raise newException(ProcessError, "CreatePipe (stdout) failed")
    let haveErr = onStderr != nil
    var errRead, errWrite: HANDLE = nil
    if haveErr and createPipe(addr errRead, addr errWrite, addr sa, 0) == 0:
      discard closeHandle(outRead); discard closeHandle(outWrite)
      raise newException(ProcessError, "CreatePipe (stderr) failed")
    var inRead, inWrite: HANDLE = nil
    if pipeStdin and createPipe(addr inRead, addr inWrite, addr sa, 0) == 0:
      discard closeHandle(outRead); discard closeHandle(outWrite)
      if haveErr:
        discard closeHandle(errRead); discard closeHandle(errWrite)
      raise newException(ProcessError, "CreatePipe (stdin) failed")
    var si: StartupInfoW
    si.cb = sizeof(si).DWORD
    si.dwFlags = STARTF_USESTDHANDLES
    si.hStdOutput = outWrite
    si.hStdError = if haveErr: errWrite else: getStdHandle(STD_ERROR_W)
    si.hStdInput = if pipeStdin: inRead else: getStdHandle(STD_INPUT_W)
    var cmd = quoteArg(executable)
    for a in args:
      cmd.add " "
      cmd.add quoteArg(a)
    var wide = toWide(cmd)
    var pi: ProcessInformation
    let ok = createProcessW(nil, cast[pointer](addr wide[0]), nil, nil, 1,
                            0, nil, nil, addr si, addr pi)
    discard closeHandle(outWrite)
    if haveErr:
      discard closeHandle(errWrite)
    if pipeStdin:
      discard closeHandle(inRead)
    if ok == 0:
      discard closeHandle(outRead)
      if haveErr:
        discard closeHandle(errRead)
      if pipeStdin:
        discard closeHandle(inWrite)
      raise newException(ProcessError,
        "CreateProcess failed for " & executable)
    discard closeHandle(pi.hThread)
    let cp = ChildProcess(pid: pi.dwProcessId.int,
                          stdinHandle: if pipeStdin: inWrite else: nil,
                          exited: false, status: 0)
    var outCb: proc(data: openArray[byte]) {.closure.}
    if onStdout != nil:
      outCb = onStdout
    else:
      outCb = proc(data: openArray[byte]) {.closure.} = discard
    cp.outReader = startReader(loop, outRead, outCb)
    if haveErr:
      cp.errReader = startReader(loop, errRead, onStderr)
    let userCb = onExit
    cp.handle = watchHandle(loop, pi.hProcess, cp.pid,
      proc(epid: int, status: int) =
        cp.exited = true
        cp.status = status
        if cp.termCb != nil:
          let tcb = cp.termCb
          cp.termCb = nil
          tcb(epid, status)
        if userCb != nil:
          userCb(epid, status))
    result = cp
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
      stderrStream*: IoStream  # nil unless onStderr was given (POSIX)
      stdinStream*: IoStream   # write side, nil unless pipeStdin (POSIX)
      handle*: ChildHandle
      exited*: bool
      status*: int             # raw wait status (POSIX) / exit code (Windows)
      termTimer: TimerId
      termCb: ChildExitCb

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

  proc terminateChildProcess*(cp: ChildProcess, timeoutMs = 3000,
                              onDone: ChildExitCb = nil): bool {.discardable.} =
    ## Terminate `cp` gracefully: SIGTERM now, SIGKILL after
    ## `timeoutMs` if still running. `onDone(pid, status)` fires when
    ## the child actually exits (synchronously, with the recorded
    ## status, if it already exited — returns false then). Returns
    ## true when termination was initiated (or already in progress;
    ## a repeat call replaces `onDone`). The spawn-time `onExit`
    ## still fires as usual.
    if cp == nil:
      raise newException(ValueError, "terminateChildProcess: nil ChildProcess")
    if cp.exited:
      if onDone != nil:
        onDone(cp.pid, cp.status)
      return false
    if cp.termTimer != TimerId(0):
      if onDone != nil:
        cp.termCb = onDone
      return true
    cp.termCb = onDone
    discard kill(cp.pid.Pid, SIGTERM)
    let lp = cp.handle.loop
    cp.termTimer = lp.addTimer(max(timeoutMs, 1)) do (id: int):
      cp.termTimer = TimerId(0)
      if not cp.exited:
        discard kill(cp.pid.Pid, SIGKILL)
    true

  proc writeChildStdin*(cp: ChildProcess, data: openArray[byte]): int =
    ## Write to a `pipeStdin` child's stdin. Returns bytes accepted
    ## (buffered past EAGAIN), or -1 when the child has no stdin pipe.
    if cp == nil or cp.stdinStream == nil:
      return -1
    cp.stdinStream.write(data)

  proc writeChildStdin*(cp: ChildProcess, data: string): int =
    if data.len == 0: return 0
    cp.writeChildStdin(data.toOpenArrayByte(0, data.high))

  proc closeChildStdin*(cp: ChildProcess) =
    ## Close a `pipeStdin` child's stdin (EOF for the child).
    if cp != nil and cp.stdinStream != nil:
      cp.stdinStream.close()

  proc closeChild*(cp: ChildProcess) =
    ## Close the child's pipe streams (stdout/stderr/stdin). Does not
    ## terminate the child; still-running pipe readers just stop.
    if cp == nil: return
    if cp.stdoutStream != nil: cp.stdoutStream.close()
    if cp.stderrStream != nil: cp.stderrStream.close()
    cp.closeChildStdin()

  proc spawnChild*(loop: Loop, executable: string,
                   args: openArray[string] = [],
                   onExit: ChildExitCb = nil,
                   onStdout: proc(data: openArray[byte]) {.closure.} = nil,
                   onStderr: proc(data: openArray[byte]) {.closure.} = nil,
                   pipeStdin = false): ChildProcess =
    ## Fork + exec `executable args` with stdout piped through an
    ## `IoStream` on `loop` (chunks discarded when `onStdout` is nil).
    ## `onExit(pid, status)` fires via `watchChild`; `onStdout`
    ## receives stdout chunks. With `onStderr`, stderr is piped the
    ## same way (else inherited); with `pipeStdin`, stdin is a pipe
    ## exposed as `cp.stdinStream` for `writeChildStdin` (else
    ## inherited). Raises `ProcessError` on pipe/fork/exec-setup
    ## failure (exec failure in the child exits 127 and surfaces as
    ## a normal exit, not a raise).
    if loop == nil or loop.closed:
      raise newException(ProcessError, "loop is closed")
    if executable.len == 0:
      raise newException(ProcessError, "empty executable")
    var outFds, errFds, inFds: array[2, cint]
    let haveErr = onStderr != nil
    if pipe(outFds) != 0:
      raise newException(ProcessError, "pipe() failed")
    if haveErr and pipe(errFds) != 0:
      discard close(outFds[0]); discard close(outFds[1])
      raise newException(ProcessError, "pipe() failed")
    if pipeStdin and pipe(inFds) != 0:
      discard close(outFds[0]); discard close(outFds[1])
      if haveErr:
        discard close(errFds[0]); discard close(errFds[1])
      raise newException(ProcessError, "pipe() failed")
    var argv = @[executable]
    for a in args: argv.add(a)
    var cargv = allocCStringArray(argv)
    let pid = fork()
    if pid < 0:
      discard close(outFds[0]); discard close(outFds[1])
      if haveErr:
        discard close(errFds[0]); discard close(errFds[1])
      if pipeStdin:
        discard close(inFds[0]); discard close(inFds[1])
      deallocCStringArray(cargv)
      raise newException(ProcessError, "fork() failed")
    if pid == 0:
      # Child: wire pipes to stdio, exec. No Nim heap/GC calls here
      # beyond the exec setup; _exit on failure.
      discard close(outFds[0])
      discard dup2(outFds[1], STDOUT_FILENO)
      discard close(outFds[1])
      if haveErr:
        discard close(errFds[0])
        discard dup2(errFds[1], STDERR_FILENO)
        discard close(errFds[1])
      if pipeStdin:
        discard close(inFds[1])
        discard dup2(inFds[0], STDIN_FILENO)
        discard close(inFds[0])
      discard execvp(executable.cstring, cargv)
      c_exit(127)
    # Parent.
    discard close(outFds[1])
    if haveErr:
      discard close(errFds[1])
    if pipeStdin:
      discard close(inFds[0])
    deallocCStringArray(cargv)
    setNonBlocking(SocketHandle(outFds[0]))
    var outStream: IoStream = nil
    if onStdout != nil:
      let cb = onStdout
      outStream = openStream(loop, outFds[0].int,
        onData = proc(s: IoStream, data: openArray[byte]) = cb(data))
    else:
      outStream = openStream(loop, outFds[0].int,
        onData = proc(s: IoStream, data: openArray[byte]) = discard)
    var errStream: IoStream = nil
    if haveErr:
      setNonBlocking(SocketHandle(errFds[0]))
      let ecb = onStderr
      errStream = openStream(loop, errFds[0].int,
        onData = proc(s: IoStream, data: openArray[byte]) = ecb(data))
    var inStream: IoStream = nil
    if pipeStdin:
      # Write end: never readable; openStream rearms Write on demand
      # from `write` buffering. onData never fires for a write pipe.
      inStream = openStream(loop, inFds[1].int,
        onData = proc(s: IoStream, data: openArray[byte]) = discard)
    let cp = ChildProcess(pid: pid.int, stdoutStream: outStream,
                          stderrStream: errStream, stdinStream: inStream,
                          exited: false, status: 0)
    let lp = loop
    let userCb = onExit
    cp.handle = watchChild(loop, pid.int,
      proc(epid: int, status: int) =
        cp.exited = true
        cp.status = status
        if cp.termTimer != TimerId(0):
          lp.cancelTimer(cp.termTimer)
          cp.termTimer = TimerId(0)
        if cp.termCb != nil:
          let tcb = cp.termCb
          cp.termCb = nil
          tcb(epid, status)
        if cp.stdoutStream != nil: cp.stdoutStream.close()
        if cp.stderrStream != nil: cp.stderrStream.close()
        if userCb != nil:
          userCb(epid, status))
    result = cp
