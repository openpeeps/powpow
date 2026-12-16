## tests/test_loop_l1.nim — Loop L1: microtasks, threadsafe posts, slow hook, inspector.
##
## Compile/run with `--threads:on` (cross-thread tests need real threads).
##
## Threading discipline (compiler-verified): on a foreign thread, pass loop
## and future refs TRANSIENTLY — `cast[Loop](p).completeThreadsafe(...)` —
## and never bind a foreign `ref` to a named local or hold a `ref`-returning
## call result: both emit a cross-thread `eqdestroy` that corrupts ORC's
## per-thread cycle collector. Raw pointers (`ptr CrossWork`) carry no counts.

import ../src/powpow/loop
import ../src/powpow/asyncio
import std/[unittest, typedthreads, os, strutils]

when defined(linux) or defined(macosx) or defined(bsd):
  import std/posix

type CrossWork = object
  lp: pointer
  fi, fs, fv, fe: pointer
  i: int

proc mkWork(lp: Loop, fi, fs, fv, fe: pointer, i: int): ptr CrossWork =
  result = cast[ptr CrossWork](allocShared(sizeof(CrossWork)))
  result.lp = cast[pointer](lp)
  result.fi = fi
  result.fs = fs
  result.fv = fv
  result.fe = fe
  result.i = i

proc bumpOne(data: pointer) {.nimcall.} =
  inc cast[ptr int](data)[]

type RawOrderSlot = object
  ## postRaw payload for the budget order test: points at the vals
  ## array and the order seq (both on the test frame, outliving polls).
  vals: pointer    # ptr UncheckedArray[int]
  order: pointer   # ptr seq[int]
  idx: int

proc appendRawIdx(data: pointer) {.nimcall.} =
  let s = cast[ptr RawOrderSlot](data)
  let v = cast[ptr UncheckedArray[int]](s.vals)[][s.idx]
  cast[ptr seq[int]](s.order)[].add(v)
  deallocShared(s)

proc orderCb(order: ptr seq[int], v: int): Callback =
  ## Factory so each posted callback captures its own `v` (a loop-body
  ## `let` is shared across iterations in Nim closures).
  result = proc() =
    order[].add(v)

proc postBump(wp: ptr CrossWork) {.thread.} =
  {.gcsafe.}:
    cast[Loop](wp.lp).postRaw(bumpOne, wp.fi)
  # fi doubles as the counter slot here (main-stack memory, never freed).
  deallocShared(wp)

proc postOne(wp: ptr CrossWork) {.thread.} =
  let a = wp.i
  {.gcsafe.}:
    cast[Loop](wp.lp).completeThreadsafe(cast[Future[int]](wp.fi), a)
  deallocShared(wp)

proc postFail(wp: ptr CrossWork) {.thread.} =
  {.gcsafe.}:
    cast[Loop](wp.lp).failThreadsafe(cast[Future[int]](wp.fe), "boom")
  deallocShared(wp)

proc postAll(wp: ptr CrossWork) {.thread.} =
  let a = wp.i
  {.gcsafe.}:
    cast[Loop](wp.lp).completeThreadsafe(cast[Future[int]](wp.fi), a)
    cast[Loop](wp.lp).completeThreadsafe(cast[Future[string]](wp.fs), "payload-" & $a)
    cast[Loop](wp.lp).completeThreadsafe(cast[Future[void]](wp.fv))
    cast[Loop](wp.lp).failThreadsafe(cast[Future[int]](wp.fe), "bad-" & $a)
  deallocShared(wp)

test "microtasks run before deferred and timers":
  let lp = newLoop()
  var order: seq[string] = @[]
  lp.deferCall(proc() = order.add("deferred"))
  lp.nextTick(proc() = order.add("micro1"))
  lp.nextTick(proc() = order.add("micro2"))
  discard lp.addTimer(5) do (id: int):
    order.add("timer")
    lp.stop()
  lp.run()
  doAssert order == @["micro1", "micro2", "deferred", "timer"], $order
  lp.close()

test "microtask drain is bounded per poll":
  let lp = newLoop()
  var count = 0
  for i in 0 ..< 2000:
    lp.nextTick(proc() = inc count)
  lp.poll(0)
  doAssert lp.info().microtasks > 0, "bound must leave work for next turn"
  doAssert count < 2000, "must not drain everything in one poll"
  var guard = 0
  while lp.info().microtasks > 0 and guard < 100:
    lp.poll(0)
    inc guard
  doAssert count == 2000, $count
  lp.close()

test "self-requeueing microtask terminates":
  let lp = newLoop()
  var count = 0
  proc requeue() =
    inc count
    if count < 100:
      lp.nextTick(requeue)
  lp.nextTick(requeue)
  var guard = 0
  while count < 100 and guard < 100:
    lp.poll(0)
    inc guard
  doAssert count == 100, $count
  lp.close()

test "callSoonThreadsafe cancel suppresses callback":
  let lp = newLoop()
  var ran = false
  let h = lp.callSoonThreadsafe(proc() = ran = true)
  h.cancel()
  discard lp.addTimer(10) do (id: int):
    lp.stop()
  lp.run()
  doAssert not ran, "cancelled handle must not run"
  lp.close()

test "callSoonThreadsafe fires when not cancelled":
  let lp = newLoop()
  var ran = false
  discard lp.callSoonThreadsafe(proc() =
    ran = true
    lp.stop())
  lp.run()
  doAssert ran
  lp.close()

test "raw post from worker runs on loop":
  let lp = newLoop()
  var hits = 0
  var th: Thread[ptr CrossWork]
  # CrossWork.fi carries the counter address for this test.
  createThread(th, postBump, mkWork(lp, cast[pointer](addr hits), nil, nil, nil, 0))
  joinThread(th)
  discard lp.addTimer(20) do (id: int):
    lp.stop()
  lp.run()
  doAssert hits == 1, $hits
  lp.close()

test "completeThreadsafe resolves future from worker":
  let lp = newLoop()
  var fut = newFuture[int]("cross")
  var th: Thread[ptr CrossWork]
  createThread(th, postOne, mkWork(lp, cast[pointer](fut), nil, nil, nil, 42))
  let v = waitFor(fut, lp)
  joinThread(th)
  doAssert v == 42, $v
  lp.close()

test "failThreadsafe raises on loop":
  let lp = newLoop()
  var fut = newFuture[int]("cross2")
  var th: Thread[ptr CrossWork]
  createThread(th, postFail, mkWork(lp, nil, nil, nil, cast[pointer](fut), 0))
  var raised = false
  try:
    discard waitFor(fut, lp)
  except CatchableError:
    raised = true
  joinThread(th)
  doAssert raised
  lp.close()

test "slow hook fires on slow callback":
  let lp = newLoop()
  var slowHits = 0
  lp.setSlowHook(5, proc(name: string, ms: int64) = inc slowHits)
  lp.nextTick(proc() = sleep(15))
  discard lp.addTimer(20) do (id: int):
    lp.stop()
  lp.run()
  doAssert slowHits >= 1, $slowHits
  lp.close()

test "slow hook disabled by default":
  let lp = newLoop()
  var slowHits = 0
  lp.setSlowHook(0, proc(name: string, ms: int64) = inc slowHits)
  lp.nextTick(proc() = sleep(15))
  discard lp.addTimer(20) do (id: int):
    lp.stop()
  lp.run()
  doAssert slowHits == 0
  lp.close()

test "slow hook fires once on slow posted callback":
  let lp = newLoop()
  var hits = 0
  var lastName = ""
  lp.setSlowHook(5, proc(name: string, ms: int64) =
    inc hits
    lastName = name)
  lp.postToLoop(proc() = sleep(15))
  discard lp.addTimer(30) do (id: int):
    lp.stop()
  lp.run()
  doAssert hits == 1, $hits
  doAssert lastName == "postToLoop", lastName
  # callSoonThreadsafe delivery is timed by drainPosted too: exactly one
  # further hit, not a double report from wrapper plus drain.
  discard lp.callSoonThreadsafe(proc() = sleep(15))
  discard lp.addTimer(30) do (id: int):
    lp.stop()
  lp.run()
  doAssert hits == 2, $hits
  lp.close()

test "deferred drain budget leaves work for later drains":
  let lp = newLoop()
  lp.maxDeferredPerTurn = 3
  var ran = 0
  for i in 0 ..< 10:
    lp.deferCall(proc() = inc ran)
  lp.poll(0)
  # Two deferred drains per poll (top + post-I/O), 3 callbacks each.
  doAssert ran == 6, $ran
  doAssert lp.info().deferred == 4, $lp.info().deferred
  lp.poll(0)
  doAssert ran == 10, $ran
  doAssert lp.info().deferred == 0
  lp.close()

test "posted drain budget requeues leftover in order":
  let lp = newLoop()
  lp.maxPostedPerTurn = 2
  var order: seq[int] = @[]
  for i in 0 ..< 5:
    lp.postToLoop(orderCb(addr order, i))
  lp.poll(0)
  doAssert order == @[0, 1, 2, 3], $order
  lp.poll(0)
  doAssert order == @[0, 1, 2, 3, 4], $order
  lp.close()

test "posted drain budget preserves raw post order":
  let lp = newLoop()
  lp.maxPostedPerTurn = 2
  var vals: array[5, int]
  for i in 0 ..< 5:
    vals[i] = i
  var order: seq[int] = @[]
  for i in 0 ..< 5:
    let s = cast[ptr RawOrderSlot](allocShared(sizeof(RawOrderSlot)))
    s.vals = addr vals[0]
    s.order = addr order
    s.idx = i
    lp.postRaw(appendRawIdx, s)
  lp.poll(0)
  doAssert order == @[0, 1, 2, 3], $order
  lp.poll(0)
  doAssert order == @[0, 1, 2, 3, 4], $order
  lp.close()

test "lag hook fires when pre-wait work delays loop past deadline":
  let lp = newLoop()
  doAssert lp.info().lagMs == 0, $lp.info().lagMs
  doAssert lp.info().maxLagMs == 0, $lp.info().maxLagMs
  var hits = 0
  var lastLag = 0'i64
  lp.setLagHook(10, proc(ms: int64) =
    inc hits
    lastLag = ms)
  # The microtask runs at poll start and blocks 50ms. The 80ms timer's
  # expected wake is anchored at the poll-start `now` sample (the same
  # sample the finite wait timeout derives from), so entering the wait
  # 50ms late makes it return ~50ms past the expected deadline.
  lp.nextTick(proc() = sleep(50))
  var fired = false
  discard lp.addTimer(80) do (id: int):
    fired = true
    lp.stop()
  lp.run()
  doAssert fired
  doAssert hits >= 1, $hits
  doAssert lastLag >= 30, $lastLag
  doAssert lp.info().maxLagMs >= lastLag,
    $lp.info().maxLagMs & " < " & $lastLag
  doAssert "lagMs=" in lp.dump()
  lp.close()

test "lag counters update without a hook":
  let lp = newLoop()
  discard lp.addTimer(10) do (id: int):
    lp.stop()
  lp.run()
  doAssert lp.info().lagMs >= 0
  doAssert lp.info().maxLagMs >= lp.info().lagMs
  lp.close()

test "info and dump reflect queued work":
  let lp = newLoop()
  discard lp.addTimer(1000) do (id: int): discard
  lp.deferCall(proc() = discard)
  lp.nextTick(proc() = discard)
  let i = lp.info()
  doAssert i.timers == 1, $i.timers
  doAssert i.deferred == 1, $i.deferred
  doAssert i.microtasks == 1, $i.microtasks
  doAssert i.nextDeadlineMs > 0 and i.nextDeadlineMs <= 1000, $i.nextDeadlineMs
  let s = lp.dump()
  doAssert "timers=1" in s, s
  lp.close()

test "mixed threadsafe roundtrips survive stress":
  for i in 0 ..< 60:
    let lp = newLoop()
    var fi = newFuture[int]("i")
    var fs = newFuture[string]("s")
    var fv = newFuture[void]("v")
    var fe = newFuture[int]("e")
    var th: Thread[ptr CrossWork]
    createThread(th, postAll, mkWork(lp, cast[pointer](fi), cast[pointer](fs),
      cast[pointer](fv), cast[pointer](fe), i))
    doAssert waitFor(fi, lp) == i
    doAssert waitFor(fs, lp) == "payload-" & $i
    waitFor(fv, lp)
    var raised = false
    try:
      discard waitFor(fe, lp)
    except CatchableError as e:
      raised = e.msg == "bad-" & $i
    joinThread(th)
    doAssert raised, "iter " & $i
    lp.close()

# ── liveWatchers accounting (selector-skip invariant) ────────────────────────
# The poll selector-skip fast path fires only when liveWatchers == 0, so
# the counter must exactly track alive registrations: never under-report
# a live watcher (skip would strand its events), never drift negative.

when defined(linux) or defined(macosx) or defined(bsd):
  test "liveWatchers accounting survives register cycles":
    let lp = newLoop()
    var fds: array[2, cint]
    doAssert posix.pipe(fds) == 0, "pipe() failed"
    doAssert lp.info().fdsAlive == 0
    lp.register(fds[0].int, {Read}) do (fd: int, ev: set[EventType]):
      discard
    doAssert lp.info().fdsAlive == 1, $lp.info().fdsAlive
    # Overwrite on the same fd: still exactly one live watcher.
    lp.register(fds[0].int, {Read}) do (fd: int, ev: set[EventType]):
      discard
    doAssert lp.info().fdsAlive == 1, $lp.info().fdsAlive
    lp.unregister(fds[0].int)
    doAssert lp.info().fdsAlive == 0, $lp.info().fdsAlive
    # Repeat teardowns are no-ops, not negative drift.
    lp.unregister(fds[0].int)
    lp.unregisterFd(fds[0].int)
    doAssert lp.info().fdsAlive == 0, $lp.info().fdsAlive
    # Dormant: a closed fd fails the fcntl probe and must not count.
    discard posix.close(fds[0])
    lp.register(fds[0].int, {Read}) do (fd: int, ev: set[EventType]):
      discard
    doAssert lp.info().fdsAlive == 0, $lp.info().fdsAlive
    discard posix.close(fds[1])
    lp.close()

  test "pending loop work does not skip selector while watcher alive":
    # Timer fires in the processTimers phase and queues deferred work,
    # so at timeout computation pendingLoopWork is true and totalTimers
    # has dropped to 0. liveWatchers == 1 must still force a poll(0)
    # this same turn, or the ready pipe event is stranded.
    let lp = newLoop()
    var fds: array[2, cint]
    doAssert posix.pipe(fds) == 0, "pipe() failed"
    var got = false
    lp.register(fds[0].int, {Read}) do (fd: int, ev: set[EventType]):
      got = true
      var buf: array[8, byte]
      discard posix.read(fd.cint, addr buf[0], 8)
      lp.unregister(fd)
    var one: byte = 1
    discard posix.write(fds[1], addr one, 1)
    discard lp.addTimer(0) do (id: int):
      lp.deferCall(proc() = discard)
    lp.poll(0)
    doAssert got, "ready fd event stranded behind selector-skip"
    doAssert lp.info().fdsAlive == 0, $lp.info().fdsAlive
    discard posix.close(fds[0])
    discard posix.close(fds[1])
    lp.close()

when (defined(linux) or defined(macosx) or defined(bsd)) and not iouEnabled:
  test "deferred and posted work from I/O callbacks runs same poll":
    # The post-I/O drain runs deferred/posted work queued by fd
    # callbacks in the same poll() turn, instead of deferring it to
    # the next poll() call's top-of-turn drain.
    let lp = newLoop()
    var fds: array[2, cint]
    doAssert posix.pipe(fds) == 0, "pipe() failed"
    var deferredRan = false
    var postedRan = false
    lp.register(fds[0].int, {Read}) do (fd: int, ev: set[EventType]):
      var buf: array[8, byte]
      discard posix.read(fd.cint, addr buf[0], 8)
      lp.unregister(fd)
      lp.deferCall(proc() = deferredRan = true)
      lp.postToLoop(proc() = postedRan = true)
    var one: byte = 1
    discard posix.write(fds[1], addr one, 1)
    lp.poll(0)
    doAssert deferredRan, "deferred work from I/O callback waited a turn"
    doAssert postedRan, "posted work from I/O callback waited a turn"
    discard posix.close(fds[0])
    discard posix.close(fds[1])
    lp.close()

when defined(linux) and not iouEnabled:
  test "failed register rolls back liveWatchers (epoll rejects file)":
    # epoll_ctl ADD on a regular file fails EPERM inside platform.add,
    # after the watcher is installed. The rollback must restore the
    # count exactly — an under-count here arms the selector-skip while
    # the phantom watcher still occupies the slot.
    let lp = newLoop()
    let path = getTempDir() / "powpow_loop_regular_file_test"
    writeFile(path, "not pollable")
    let fd = posix.open(path.cstring, O_RDONLY)
    doAssert fd >= 0, "open() failed"
    var raised = false
    try:
      lp.register(fd.int, {Read}) do (f: int, ev: set[EventType]):
        discard
    except CatchableError:
      raised = true
    doAssert raised, "epoll rejected regular file must propagate"
    doAssert lp.info().fdsAlive == 0, $lp.info().fdsAlive
    lp.unregister(fd.int)
    lp.unregisterFd(fd.int)
    doAssert lp.info().fdsAlive == 0, $lp.info().fdsAlive
    # A subsequent good registration still counts exactly once.
    var fds: array[2, cint]
    doAssert posix.pipe(fds) == 0, "pipe() failed"
    lp.register(fds[0].int, {Read}) do (f: int, ev: set[EventType]):
      discard
    doAssert lp.info().fdsAlive == 1, $lp.info().fdsAlive
    lp.unregister(fds[0].int)
    doAssert lp.info().fdsAlive == 0, $lp.info().fdsAlive
    discard posix.close(fds[0])
    discard posix.close(fds[1])
    discard posix.close(fd)
    removeFile(path)
    lp.close()
