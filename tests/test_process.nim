## process supervision tests (POSIX only).
import ../src/powpow/loop
import ../src/powpow/process
import std/[unittest, strutils]

when defined(windows):
  test "exit_code_helpers_windows":
    check exitCode(3) == 3
    check exitCode(0) == 0
    check signaled(3) == 0

  test "spawn_captures_stdout_windows":
    let loop = newLoop()
    var done = false
    var outp = ""
    discard spawnChild(loop, "cmd.exe", ["/c", "echo", "hello-powpow"],
      onExit = proc(pid: int, status: int) =
        done = true
        loop.stop(),
      onStdout = proc(data: openArray[byte]) =
        for b in data: outp.add(char(b)))
    discard loop.addTimer(5000) do (id: int):
      loop.stop()
    loop.run()
    check done == true
    check outp.contains("hello-powpow")
    loop.close()

  test "spawn_exit_three_windows":
    let loop = newLoop()
    var done = false
    var code = -99
    discard spawnChild(loop, "cmd.exe", ["/c", "exit", "3"],
      onExit = proc(pid: int, status: int) =
        code = exitCode(status)
        done = true
        loop.stop())
    discard loop.addTimer(5000) do (id: int):
      loop.stop()
    loop.run()
    check done == true
    check code == 3
    loop.close()
else:
  test "exit_code_helpers":
    check exitCode(0) == 0
    check exitCode(0x0300) == 3
    check signaled(0x0300) == 0
    check signaled(15) == 15

  test "spawn_true_exits_zero":
    let loop = newLoop()
    var done = false
    var code = -99
    var cp = spawnChild(loop, "/bin/sh", ["-c", "exit 0"],
      onExit = proc(pid: int, status: int) =
        code = exitCode(status)
        done = true
        loop.stop())
    check cp.pid > 0
    discard loop.addTimer(5000) do (id: int):
      loop.stop()
    loop.run()
    check done == true
    check code == 0
    loop.close()

  test "spawn_exit_three":
    let loop = newLoop()
    var done = false
    var code = -99
    discard spawnChild(loop, "/bin/sh", ["-c", "exit 3"],
      onExit = proc(pid: int, status: int) =
        code = exitCode(status)
        done = true
        loop.stop())
    discard loop.addTimer(5000) do (id: int):
      loop.stop()
    loop.run()
    check done == true
    check code == 3
    loop.close()

  test "spawn_captures_stdout":
    let loop = newLoop()
    var done = false
    var outp = ""
    discard spawnChild(loop, "/bin/echo", ["hello-powpow"],
      onExit = proc(pid: int, status: int) =
        done = true
        loop.stop(),
      onStdout = proc(data: openArray[byte]) =
        for b in data: outp.add(char(b)))
    discard loop.addTimer(5000) do (id: int):
      loop.stop()
    loop.run()
    check done == true
    check outp.contains("hello-powpow")
    loop.close()

  test "spawn_captures_stderr":
    let loop = newLoop()
    var done = false
    var errp = ""
    discard spawnChild(loop, "/bin/sh", ["-c", "echo oops-powpow >&2"],
      onExit = proc(pid: int, status: int) =
        done = true
        loop.stop(),
      onStderr = proc(data: openArray[byte]) =
        for b in data: errp.add(char(b)))
    discard loop.addTimer(5000) do (id: int):
      loop.stop()
    loop.run()
    check done == true
    check errp.contains("oops-powpow")
    loop.close()

  test "spawn_pipes_stdin_to_cat":
    let loop = newLoop()
    var done = false
    var outp = ""
    var cp = spawnChild(loop, "/bin/cat", [],
      onExit = proc(pid: int, status: int) =
        done = true
        loop.stop(),
      onStdout = proc(data: openArray[byte]) =
        for b in data: outp.add(char(b)),
      pipeStdin = true)
    check cp.stdinStream != nil
    check cp.writeChildStdin("hello-stdin\n") == len("hello-stdin\n")
    cp.closeChildStdin()
    discard loop.addTimer(5000) do (id: int):
      loop.stop()
    loop.run()
    check done == true
    check cp.exited
    check outp.contains("hello-stdin")
    loop.close()

  test "terminate_child_process_sends_sigterm":
    let loop = newLoop()
    var doneStatus = -99
    var cp = spawnChild(loop, "/bin/sh", ["-c", "exec sleep 30"])
    check terminateChildProcess(cp, 2000,
      proc(pid: int, status: int) =
        doneStatus = status
        loop.stop())
    discard loop.addTimer(5000) do (id: int):
      loop.stop()
    loop.run()
    check cp.exited
    check signaled(doneStatus) == 15
    loop.close()

  test "terminate_child_process_escalates_to_sigkill":
    let loop = newLoop()
    var doneStatus = -99
    var cp = spawnChild(loop, "/bin/sh",
      ["-c", "trap \"\" TERM; while :; do sleep 1; done"])
    # Let the child exec and install its TERM trap first; terminating
    # during the fork/exec window would kill it by the initial SIGTERM.
    discard loop.addTimer(300) do (id: int):
      check terminateChildProcess(cp, 200,
        proc(pid: int, status: int) =
          doneStatus = status
          loop.stop())
    discard loop.addTimer(5000) do (id: int):
      loop.stop()
    loop.run()
    check cp.exited
    check signaled(doneStatus) == 9
    loop.close()

  test "unwatch_prevents_callback":
    let loop = newLoop()
    var fired = false
    var h = watchChild(loop, 1,
      proc(pid: int, status: int) =
        fired = true)
    check h.pid == 1
    h.unwatchChild()
    # Reap cycle must not fire (pid 1 is launchd/init, never our child).
    discard loop.addTimer(100) do (id: int):
      loop.stop()
    loop.run()
    check fired == false
    loop.close()
