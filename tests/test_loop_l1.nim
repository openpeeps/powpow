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
