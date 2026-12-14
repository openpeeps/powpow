import unittest
import powpow/asyncio

const
  PortRecycle = 18540
  PortClose = 18541
  PortBig = 18542
  PortPipe = 18543
  PortExplicit = 18544

suite "hardening":
  test "connect refused raises":
    proc go(): Future[void] {.async.} =
      discard await connectAsync("127.0.0.1", PortClose)
    expect IOError:
      waitFor(go())

  test "pooled connection recycle serves new conn":
    ## Regression: powpow pools server Connection objects. A new connection
    ## reusing a pooled object must not be misrouted to the dead stream.
    proc handle(s: AsyncStream): Future[void] {.async.} =
      while not s.isClosed:
        let chunk =
          try:
            await s.recvExactly(4)
          except AsyncStreamClosedError:
            break
        await s.send(chunk)
    proc go(): Future[string] {.async.} =
      let srv = serve("127.0.0.1", PortRecycle, handle)
      await sleepAsync(20)
      result = ""
      for _ in 0 ..< 3:
        let s = await connectAsync("127.0.0.1", PortRecycle)
        await s.send("ping")
        result.add(await s.recvExactly(4))
        s.close()
        await sleepAsync(20)
      srv.close()
    proc guarded(): Future[string] {.async.} =
      return await withTimeout(go(), 10_000)
    check waitFor(guarded()) == "pingpingping"

  test "server close raises on active conn":
    proc handle(s: AsyncStream): Future[void] {.async.} =
      try:
        discard await s.recvExactly(4)
      except AsyncStreamClosedError:
        discard
    proc go(): Future[bool] {.async.} =
      let srv = serve("127.0.0.1", PortClose, handle)
      await sleepAsync(20)
      let s = await connectAsync("127.0.0.1", PortClose)
      await sleepAsync(20)
      srv.close()
      try:
        discard await withTimeout(s.recvExactly(4), 2_000)
        return false
      except AsyncStreamClosedError:
        return true
      except TimeoutError:
        return false
    check waitFor(go())

  test "1MB echo round-trips":
    proc handle(s: AsyncStream): Future[void] {.async.} =
      while not s.isClosed:
        let chunk =
          try:
            await s.recvExactly(64 * 1024)
          except AsyncStreamClosedError:
            break
        await s.send(chunk)
    proc go(): Future[bool] {.async.} =
      let srv = serve("127.0.0.1", PortBig, handle)
      await sleepAsync(20)
      let s = await connectAsync("127.0.0.1", PortBig)
      var sent = newString(1024 * 1024)
      for i in 0 ..< sent.len:
        sent[i] = char(i and 0xFF)
      for off in countup(0, sent.len - 1, 64 * 1024):
        await s.send(sent.toOpenArrayByte(off, min(off + 64 * 1024 - 1, sent.high)))
      var back = ""
      while back.len < sent.len:
        back.add(await s.recvExactly(min(64 * 1024, sent.len - back.len)))
      s.close()
      srv.close()
      return back == sent
    proc guarded(): Future[bool] {.async.} =
      return await withTimeout(go(), 15_000)
    check waitFor(guarded())

  test "pipelined sends match echoes in order":
    proc handle(s: AsyncStream): Future[void] {.async.} =
      while not s.isClosed:
        let chunk =
          try:
            await s.recvExactly(2)
          except AsyncStreamClosedError:
            break
        await s.send(chunk)
    proc go(): Future[string] {.async.} =
      let srv = serve("127.0.0.1", PortPipe, handle)
      await sleepAsync(20)
      let s = await connectAsync("127.0.0.1", PortPipe)
      await s.send("aa")
      await s.send("bb")
      await s.send("cc")
      result = ""
      result.add(await s.recvExactly(2))
      result.add(await s.recvExactly(2))
      result.add(await s.recvExactly(2))
      s.close()
      srv.close()
    proc guarded(): Future[string] {.async.} =
      return await withTimeout(go(), 10_000)
    check waitFor(guarded()) == "aabbcc"

  test "recv withTimeout raises TimeoutError":
    proc handle(s: AsyncStream): Future[void] {.async.} =
      await sleepAsync(500)
      s.close()
    proc go(): Future[bool] {.async.} =
      let srv = serve("127.0.0.1", PortPipe + 10, handle)
      await sleepAsync(20)
      let s = await connectAsync("127.0.0.1", PortPipe + 10)
      try:
        discard await withTimeout(s.recvExactly(4), 100)
        s.close()
        srv.close()
        return false
      except TimeoutError:
        s.close()
        srv.close()
        return true
    check waitFor(go())

  test "withTimeout cancels the slow future":
    proc slow(): Future[int] {.async.} =
      await sleepAsync(30_000)
      return 1
    proc go(): Future[bool] {.async.} =
      let inner = slow()
      try:
        discard await withTimeout(inner, 50)
        return false
      except TimeoutError:
        return inner.cancelled
    check waitFor(go())

  test "explicit loop param works end to end":
    let lp = newLoop()
    proc handle(s: AsyncStream): Future[void] {.async.} =
      let chunk = await s.recvExactly(2)
      await s.send(chunk)
    proc go(): Future[string] {.async.} =
      let srv = serve("127.0.0.1", PortExplicit, handle, lp)
      await sleepAsync(20, lp)
      let s = await connectAsync("127.0.0.1", PortExplicit, lp)
      await s.send("hi")
      result = await s.recvExactly(2)
      s.close()
      srv.close()
    check waitFor(go(), lp) == "hi"
    closeLoop(lp)

  test "FutureVar complete and clean":
    var fv = newFutureVar[int]()
    check not Future[int](fv).finished
    Future[int](fv).complete(41)
    check Future[int](fv).read() == 41
    clean(fv)
    check not Future[int](fv).finished

  test "bounded queue applies backpressure":
    let q = newAsyncQueue[int](2)
    proc go(): Future[seq[int]] {.async.} =
      await q.put(1)
      await q.put(2)
      check not q.tryPut(3)
      result = @[]
      result.add(await q.get())
      await q.put(3)
      result.add(await q.get())
      result.add(await q.get())
    check waitFor(go()) == @[1, 2, 3]

  test "lock double release raises":
    let lock = newAsyncLock()
    expect ValueError:
      lock.release()
