## process supervision tests (POSIX only).
import ../src/powpow/loop
import ../src/powpow/process
import std/[unittest, strutils]

when defined(windows):
  test "process_unsupported":
    check true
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
