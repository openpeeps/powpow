## tests/test_http_async_asyncio.nim — async HTTP server/client under
## `--features:asyncio`: `asyncHandler` + `runAsync` with powpow/asyncio
## futures instead of std/asyncdispatch.

when not defined(features.powpow.asyncio):
  {.warning: "test_http_async_asyncio requires --features:asyncio; skipping.".}
else:
  import std/httpcore except HttpMethod
  import std/[strutils, unittest]
  import ../src/powpow
  import ../src/powpow/asyncio

  test "asyncio_handler_echo":
    proc main() {.async.} =
      let server = newAsyncHttpServer()
      server.asyncHandler = proc(req: HttpRequest, res: HttpResponse): Future[void] {.async.} =
        await sleepAsync(5)
        res.status(Http200).send("hello-async:" & $req.getPath())
      server.listen("127.0.0.1", 19870)
      let srvFut = server.runAsync()
      await sleepAsync(5)
      let client = newAsyncHttpClient()
      let res = await client.get("http://127.0.0.1:19870/hi")
      check res.getStatusCode() == Http200
      check res.getBodyString() == "hello-async:/hi"
      let res2 = await client.get("http://127.0.0.1:19870/again")
      check res2.getBodyString() == "hello-async:/again"
      client.close()
      server.stop()
      await srvFut
    waitFor main()

  test "asyncio_handler_awaits_client":
    proc main() {.async.} =
      let backend = newAsyncHttpServer()
      backend.handler = proc(req: HttpRequest, res: HttpResponse) {.gcsafe.} =
        res.status(Http200).send("backend-ok")
      backend.listen("127.0.0.1", 19871)
      let backendFut = backend.runAsync()

      let front = newAsyncHttpServer()
      front.asyncHandler = proc(req: HttpRequest, res: HttpResponse): Future[void] {.async.} =
        let bc = newAsyncHttpClient()
        try:
          let r = await bc.get("http://127.0.0.1:19871/data")
          res.status(Http200).send("front:" & r.getBodyString())
        finally:
          bc.close()
      front.listen("127.0.0.1", 19872)
      let frontFut = front.runAsync()
      await sleepAsync(5)

      let client = newAsyncHttpClient()
      let res = await client.get("http://127.0.0.1:19872/")
      check res.getBodyString() == "front:backend-ok"
      client.close()
      front.stop()
      backend.stop()
      await frontFut
      await backendFut
    waitFor main()

  test "asyncio_handler_error_is_500":
    proc main() {.async.} =
      let server = newAsyncHttpServer()
      server.asyncHandler = proc(req: HttpRequest, res: HttpResponse): Future[void] {.async.} =
        await sleepAsync(1)
        raise newException(CatchableError, "boom")
      server.listen("127.0.0.1", 19874)
      let srvFut = server.runAsync()
      await sleepAsync(5)
      let client = newAsyncHttpClient()
      let res = await client.get("http://127.0.0.1:19874/")
      check res.getStatusCode() == Http500
      client.close()
      server.stop()
      await srvFut
    waitFor main()

  test "asyncio_handler_no_response_is_500":
    proc main() {.async.} =
      let server = newAsyncHttpServer()
      server.asyncHandler = proc(req: HttpRequest, res: HttpResponse): Future[void] {.async.} =
        await sleepAsync(1)
      server.listen("127.0.0.1", 19876)
      let srvFut = server.runAsync()
      await sleepAsync(5)
      let client = newAsyncHttpClient()
      let res = await client.get("http://127.0.0.1:19876/")
      check res.getStatusCode() == Http500
      let res2 = await client.get("http://127.0.0.1:19876/")
      check res2.getStatusCode() == Http500
      client.close()
      server.stop()
      await srvFut
    waitFor main()

  test "asyncio_handler_sse":
    proc main() {.async.} =
      let server = newAsyncHttpServer()
      server.asyncHandler = proc(req: HttpRequest, res: HttpResponse): Future[void] {.async.} =
        await sleepAsync(1)
        let s = res.startSse()
        s.sendEvent("hello-sse")
        s.close()
      server.listen("127.0.0.1", 19878)
      let srvFut = server.runAsync()
      await sleepAsync(5)
      let client = newAsyncHttpClient()
      let res = await client.get("http://127.0.0.1:19878/events")
      check res.getStatusCode() == Http200
      check "hello-sse" in res.getBodyString()
      client.close()
      server.stop()
      await srvFut
    waitFor main()
