import unittest
import powpow/asyncio

suite "task combinators":
  test "gather collects in order":
    proc val(i: int): Future[int] {.async.} =
      await sleepAsync(10 * (3 - i))
      return i
    proc go(): Future[seq[int]] {.async.} =
      return await gather(@[val(0), val(1), val(2)])
    check waitFor(go()) == @[0, 1, 2]

  test "race returns the fastest":
    proc fast(): Future[string] {.async.} =
      await sleepAsync(10)
      return "fast"
    proc slow(): Future[string] {.async.} =
      await sleepAsync(500)
      return "slow"
    proc go(): Future[string] {.async.} =
      return await race(@[slow(), fast()])
    check waitFor(go()) == "fast"

  test "withTimeout raises on slow future":
    proc slow(): Future[int] {.async.} =
      await sleepAsync(300)
      return 1
    proc go(): Future[int] {.async.} =
      return await withTimeout(slow(), 50)
    expect TimeoutError:
      discard waitFor(go())

  test "withTimeout passes fast future through":
    proc quick(): Future[int] {.async.} =
      await sleepAsync(5)
      return 42
    proc go(): Future[int] {.async.} =
      return await withTimeout(quick(), 500)
    check waitFor(go()) == 42

  test "asyncCheck runs fire-and-forget":
    var done = false
    proc bg(): Future[void] {.async.} =
      await sleepAsync(30)
      done = true
    proc go(): Future[void] {.async.} =
      asyncCheck bg()
      await sleepAsync(100)
    waitFor(go())
    check done
