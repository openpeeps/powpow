## Async H2 tests: per-server `asyncHandler` + `runAsync`, and `AsyncH2Client`.
##
## The server owns its loop pumped cooperatively with asyncdispatch while
## `AsyncH2Client` pumps its own — proving the two loops cooperate on one
## thread, with streams multiplexing independently.

import std/[unittest, asyncdispatch, strutils]
import ../src/powpow

func bs(b: seq[byte]): string =
  if b.len == 0:
    return ""
  result = newString(b.len)
  copyMem(addr result[0], unsafeAddr b[0], b.len)

test "h2_async_handler_echo":
  proc main() {.async.} =
    let server = newAsyncH2Server(
      proc(req: H2Request, res: H2Response): Future[void] {.async.} =
        await sleepAsync(5)
        res.send("h2-hello:" & req.path)
    )
    server.listen("127.0.0.1", 29930)
    let srvFut = server.runAsync()
    await sleepAsync(5)
    let client = newAsyncH2Client()
    let res = await client.get("127.0.0.1", 29930, false, "/hi")
    check res.status == 200
    check bs(res.body) == "h2-hello:/hi"
    # keep-alive reuse: second request over the pooled connection
    let res2 = await client.get("127.0.0.1", 29930, false, "/again")
    check bs(res2.body) == "h2-hello:/again"
    client.close()
    server.stop()
    await srvFut
  waitFor main()

test "h2_async_handler_multiplexed":
  # The headline case: N concurrent awaits, one connection, all streams
  # proceed while each handler awaits — no single-flight guard.
  proc main() {.async.} =
    let server = newAsyncH2Server(
      proc(req: H2Request, res: H2Response): Future[void] {.async.} =
        await sleepAsync(10)
        res.send("n:" & req.path)
    )
    server.listen("127.0.0.1", 29931)
    let srvFut = server.runAsync()
    await sleepAsync(5)
    let client = newAsyncH2Client()
    var futs: seq[Future[H2ClientResponse]] = @[]
    for i in 0 ..< 8:
      futs.add(client.get("127.0.0.1", 29931, false, "/n" & $i))
    for i in 0 ..< 8:
      let r = await futs[i]
      check r.status == 200
      check bs(r.body) == "n:/n" & $i
    client.close()
    server.stop()
    await srvFut
  waitFor main()

test "h2_async_handler_awaits_client":
  # Async H2 handler awaiting an async H2 client to a second server.
  proc main() {.async.} =
    let backend = newH2Server(
      proc(req: H2Request, res: H2Response) {.gcsafe.} =
        res.send("backend-ok")
    )
    backend.listen("127.0.0.1", 29932)
    let backendFut = backend.runAsync()

    let front = newAsyncH2Server(
      proc(req: H2Request, res: H2Response): Future[void] {.async.} =
        let bc = newAsyncH2Client()
        try:
          let r = await bc.get("127.0.0.1", 29932, false, "/data")
          res.send("front:" & bs(r.body))
        finally:
          bc.close()
    )
    front.listen("127.0.0.1", 29933)
    let frontFut = front.runAsync()
    await sleepAsync(5)

    let client = newAsyncH2Client()
    let res = await client.get("127.0.0.1", 29933, false, "/")
    check res.status == 200
    check bs(res.body) == "front:backend-ok"
    client.close()
    front.stop()
    backend.stop()
    await frontFut
    await backendFut
  waitFor main()

test "h2_async_handler_error_is_500":
  proc main() {.async.} =
    let server = newAsyncH2Server(
      proc(req: H2Request, res: H2Response): Future[void] {.async.} =
        await sleepAsync(1)
        raise newException(CatchableError, "boom")
    )
    server.listen("127.0.0.1", 29934)
    let srvFut = server.runAsync()
    await sleepAsync(5)
    let client = newAsyncH2Client()
    let res = await client.get("127.0.0.1", 29934, false, "/")
    check res.status == 500
    client.close()
    server.stop()
    await srvFut
  waitFor main()

test "h2_async_handler_no_response_is_500":
  proc main() {.async.} =
    let server = newAsyncH2Server(
      proc(req: H2Request, res: H2Response): Future[void] {.async.} =
        await sleepAsync(1)
        # never responds: fail closed, don't hang the stream
    )
    server.listen("127.0.0.1", 29935)
    let srvFut = server.runAsync()
    await sleepAsync(5)
    let client = newAsyncH2Client()
    let res = await client.get("127.0.0.1", 29935, false, "/")
    check res.status == 500
    # stream still usable after the 500
    let res2 = await client.get("127.0.0.1", 29935, false, "/")
    check res2.status == 500
    client.close()
    server.stop()
    await srvFut
  waitFor main()

test "h2_async_handler_streaming":
  proc main() {.async.} =
    let server = newAsyncH2Server(
      proc(req: H2Request, res: H2Response): Future[void] {.async.} =
        res.sendHeaders()
        await sleepAsync(5)
        res.sendChunk("chunk-one-")
        await sleepAsync(5)
        res.sendChunk("chunk-two")
        res.finish()
    )
    server.listen("127.0.0.1", 29936)
    let srvFut = server.runAsync()
    await sleepAsync(5)
    let client = newAsyncH2Client()
    let res = await client.get("127.0.0.1", 29936, false, "/stream")
    check res.status == 200
    check bs(res.body) == "chunk-one-chunk-two"
    client.close()
    server.stop()
    await srvFut
  waitFor main()

test "h2_async_client_timeout":
  proc main() {.async.} =
    let server = newAsyncH2Server(
      proc(req: H2Request, res: H2Response): Future[void] {.async.} =
        await sleepAsync(2000)
        res.send("too-late")
    )
    server.listen("127.0.0.1", 29937)
    let srvFut = server.runAsync()
    await sleepAsync(5)
    let client = newAsyncH2Client(timeoutMs = 150)
    try:
      discard await client.get("127.0.0.1", 29937, false, "/slow")
      check false  # must raise, not return
    except H2ClientError as e:
      # Note: crossing `await` appends an "Async traceback" suffix to the
      # message (standard asyncdispatch behavior), so match the prefix.
      check e.msg.startsWith("request timed out")
    client.close()
    server.stop()
    await srvFut
  waitFor main()

test "h2_async_client_generous_timeout_succeeds":
  # Timeouts configured but far above handler latency: no false fire.
  proc main() {.async.} =
    let server = newAsyncH2Server(
      proc(req: H2Request, res: H2Response): Future[void] {.async.} =
        await sleepAsync(20)
        res.send("in-time")
    )
    server.listen("127.0.0.1", 29938)
    let srvFut = server.runAsync()
    await sleepAsync(5)
    let client = newAsyncH2Client(timeoutMs = 5000, connectTimeoutMs = 2000)
    let res = await client.get("127.0.0.1", 29938, false, "/")
    check res.status == 200
    check bs(res.body) == "in-time"
    client.close()
    server.stop()
    await srvFut
  waitFor main()

test "h2_async_shared_loop":
  # No runAsync: server lives on the client's loop, driven by the client's
  # own pump. Async handler awaits still progress via asyncdispatch.
  let client = newAsyncH2Client()
  let server = newAsyncH2Server(client.loop,
    proc(req: H2Request, res: H2Response): Future[void] {.async.} =
      await sleepAsync(5)
      res.send("shared-ok")
  )
  server.listen("127.0.0.1", 29939)

  let res = waitFor(client.get("127.0.0.1", 29939, false, "/"))
  check res.status == 200
  check bs(res.body) == "shared-ok"

  server.close()
  client.close()
