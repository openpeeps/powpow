import unittest
import powpow/asyncio

const TestPort = 18431

suite "tcp streams":
  test "echo server round-trips":
    proc handle(s: AsyncStream): Future[void] {.async.} =
      while not s.isClosed:
        let chunk =
          try:
            await s.recvSome(4096)
          except AsyncStreamClosedError:
            break
        await s.send(chunk)
        break

    proc client(): Future[string] {.async.} =
      let s = await connectAsync("127.0.0.1", TestPort)
      await s.send("hello powpow")
      let back = await s.recvExactly(12)
      s.close()
      return back

    proc go(): Future[string] {.async.} =
      let srv = serve("127.0.0.1", TestPort, handle)
      await sleepAsync(50)
      let back = await client()
      srv.close()
      return back

    check waitFor(go()) == "hello powpow"

  test "recvLine splits lines":
    proc handle(s: AsyncStream): Future[void] {.async.} =
      for _ in 0 ..< 2:
        let line = await s.recvLine()
        await s.send("echo:" & line)

    proc client(): Future[string] {.async.} =
      let s = await connectAsync("127.0.0.1", TestPort + 1)
      await s.send("one\ntwo\n")
      let a = await s.recvLine()
      let b = await s.recvLine()
      s.close()
      return a & b

    proc go(): Future[string] {.async.} =
      let srv = serve("127.0.0.1", TestPort + 1, handle)
      await sleepAsync(50)
      let res = await client()
      srv.close()
      return res

    check waitFor(go()) == "echo:one\necho:two\n"
