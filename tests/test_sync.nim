import unittest
import powpow/asyncio

suite "sync primitives":
  test "lock serializes access":
    let lock = newAsyncLock()
    var order: seq[int] = @[]
    proc worker(i: int): Future[void] {.async.} =
      await lock.acquire()
      order.add(i)
      await sleepAsync(10)
      lock.release()
    proc go(): Future[void] {.async.} =
      await gather(@[worker(1), worker(2), worker(3)])
    waitFor(go())
    check order.len == 3

  test "event signals waiters":
    let ev = newAsyncEvent()
    var woken = 0
    proc waiter(): Future[void] {.async.} =
      await ev.wait()
      inc woken
    proc go(): Future[void] {.async.} =
      let w1 = waiter()
      let w2 = waiter()
      await sleepAsync(20)
      ev.set()
      await w1
      await w2
    waitFor(go())
    check woken == 2

  test "queue passes items through":
    let q = newAsyncQueue[int]()
    proc producer(): Future[void] {.async.} =
      for i in 0 ..< 5:
        await q.put(i)
    proc consumer(): Future[seq[int]] {.async.} =
      result = @[]
      for _ in 0 ..< 5:
        result.add(await q.get())
    proc go(): Future[seq[int]] {.async.} =
      let p = producer()
      let c = consumer()
      await p
      return await c
    check waitFor(go()) == @[0, 1, 2, 3, 4]

  test "semaphore limits concurrency":
    let sem = newAsyncSemaphore(2)
    var live = 0
    var peak = 0
    proc worker(): Future[void] {.async.} =
      await sem.acquire()
      inc live
      peak = max(peak, live)
      await sleepAsync(20)
      dec live
      sem.release()
    proc go(): Future[void] {.async.} =
      await gather(@[worker(), worker(), worker(), worker()])
    waitFor(go())
    check peak <= 2
    check peak == 2
