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

  test "gather fails fast and cancels siblings":
    proc boom(): Future[int] {.async.} =
      await sleepAsync(10)
      raise newException(ValueError, "boom")
    proc slow(): Future[int] {.async.} =
      await sleepAsync(500)
      return 9
    proc go(): Future[bool] {.async.} =
      let s = slow()
      let b = boom()
      try:
        discard await gather(@[s, b])
      except ValueError:
        return s.cancelled
      return false
    check waitFor(go())

  test "gather void fails fast and cancels siblings":
    proc boom(): Future[void] {.async.} =
      await sleepAsync(10)
      raise newException(ValueError, "void boom")
    proc slow(): Future[void] {.async.} =
      await sleepAsync(500)
    proc go(): Future[bool] {.async.} =
      let s = slow()
      let b = boom()
      try:
        await gather(@[s, b])
      except ValueError:
        return s.cancelled
      return false
    check waitFor(go())

  test "allFutures fails fast and cancels siblings":
    proc boom(): Future[int] {.async.} =
      await sleepAsync(10)
      raise newException(ValueError, "boom")
    proc slow(): Future[int] {.async.} =
      await sleepAsync(500)
      return 9
    proc go(): Future[bool] {.async.} =
      let s = slow()
      let b = boom()
      try:
        await allFutures(@[s, b])
      except ValueError:
        return s.cancelled
      return false
    check waitFor(go())

  test "gather of empty seq returns empty":
    proc go(): Future[seq[int]] {.async.} =
      return await gather(newSeq[Future[int]]())
    check waitFor(go()).len == 0

  test "gather with nil future raises ValueError":
    proc go(): Future[seq[int]] {.async.} =
      var nf: Future[int]
      return await gather(@[nf])
    expect ValueError:
      discard waitFor(go())

  test "task group joins successful members":
    proc val(i: int): Future[int] {.async.} =
      await sleepAsync(10 * (3 - i))
      return i
    proc go(): Future[seq[int]] {.async.} =
      let g = newTaskGroup()
      let a = g.spawn(val(0))
      let b = g.spawn(val(1))
      let c = g.spawn(val(2))
      await g.join()
      return @[await a, await b, await c]
    check waitFor(go()) == @[0, 1, 2]

  test "task group first error cancels siblings":
    proc boom(): Future[int] {.async.} =
      await sleepAsync(10)
      raise newException(ValueError, "group boom")
    proc slow(): Future[int] {.async.} =
      await sleepAsync(500)
      return 9
    proc go(): Future[bool] {.async.} =
      let g = newTaskGroup()
      let s = g.spawn(slow())
      discard g.spawn(boom())
      try:
        await g.join()
      except ValueError:
        return s.cancelled
      return false
    check waitFor(go())

  test "task group spawn after join raises":
    let g = newTaskGroup()
    discard g.spawn(newFuture[int]("pending"))
    discard g.join()
    expect ValueError:
      discard g.spawn(newFuture[int]("late"))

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

  test "race over Future[void] compiles and cancels the loser":
    proc go(): Future[void] {.async.} =
      await race(@[sleepAsync(0), sleepAsync(60_000)])
    waitFor(go())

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
