import unittest
import std/times
import powpow/asyncio

suite "futures + async/await core":
  test "await returns values in order":
    proc one(): Future[int] {.async.} =
      return 1
    proc two(): Future[int] {.async.} =
      let a = await one()
      let b = await one()
      return a + b
    check waitFor(two()) == 2

  test "void async proc runs":
    var ran = false
    proc go(): Future[void] {.async.} =
      ran = true
    waitFor(go())
    check ran

  test "sleepAsync actually waits":
    proc go(): Future[void] {.async.} =
      await sleepAsync(120)
    let t0 = epochTime()
    waitFor(go())
    check epochTime() - t0 >= 0.09

  test "sleepAsync(0) yields without hanging":
    proc go(): Future[int] {.async.} =
      await sleepAsync(0)
      return 7
    check waitFor(go()) == 7

  test "sleepAsync(0) does not complete synchronously":
    # Contract: ms <= 0 is a macrotask-style yield (deferred queue), never
    # an immediate completion. The future must still be pending right
    # after the call, and settle once the loop turns.
    let f = sleepAsync(0)
    check not f.finished
    waitFor(f)
    check f.finished

  test "exceptions propagate through await":
    proc boom(): Future[int] {.async.} =
      raise newException(ValueError, "kaboom")
    proc outer(): Future[int] {.async.} =
      let x = await boom()
      return x + 1
    expect ValueError:
      discard waitFor(outer())

  test "try/except inside async catches":
    proc go(): Future[string] {.async.} =
      try:
        await sleepAsync(5)
        raise newException(IOError, "oops")
      except IOError:
        return "caught"
    check waitFor(go()) == "caught"

  test "chained awaits keep order":
    var log = ""
    proc step(s: string): Future[void] {.async.} =
      await sleepAsync(5)
      log.add(s)
    proc go(): Future[void] {.async.} =
      await step("a")
      await step("b")
      await step("c")
    waitFor(go())
    check log == "abc"
