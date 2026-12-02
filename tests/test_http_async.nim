## Async HTTP server tests: per-server `asyncHandler` + `runAsync`.
##
## Each test serves on its own loop pumped cooperatively with asyncdispatch
## (`poll(0)` + `sleepAsync`), while `AsyncHttpClient` pumps its own loop —
## proving the two loops cooperate on one thread.

import std/httpcore except HttpMethod
import std/[asyncdispatch, strutils, unittest]
import ../src/powpow

test "async_handler_echo":
  proc main() {.async.} =
    let server = newHttpServer()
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
    # keep-alive reuse: second request on the same client + connection
    let res2 = await client.get("http://127.0.0.1:19870/again")
    check res2.getBodyString() == "hello-async:/again"
    client.close()
    server.stop()
    await srvFut
  waitFor main()

test "async_handler_awaits_client":
  # The motivating case: handler awaits another async client (own loop).
  proc main() {.async.} =
    let backend = newHttpServer()
    backend.handler = proc(req: HttpRequest, res: HttpResponse) {.gcsafe.} =
      res.status(Http200).send("backend-ok")
    backend.listen("127.0.0.1", 19871)
    let backendFut = backend.runAsync()

    let front = newHttpServer()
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

test "async_handler_error_is_500":
  proc main() {.async.} =
    let server = newHttpServer()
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

test "async_handler_no_response_is_500":
  proc main() {.async.} =
    let server = newHttpServer()
    server.asyncHandler = proc(req: HttpRequest, res: HttpResponse): Future[void] {.async.} =
      await sleepAsync(1)
      # never sends: fail closed, don't hang the connection
    server.listen("127.0.0.1", 19876)
    let srvFut = server.runAsync()
    await sleepAsync(5)
    let client = newAsyncHttpClient()
    let res = await client.get("http://127.0.0.1:19876/")
    check res.getStatusCode() == Http500
    # connection still reusable after the 500
    let res2 = await client.get("http://127.0.0.1:19876/")
    check res2.getStatusCode() == Http500
    client.close()
    server.stop()
    await srvFut
  waitFor main()

test "async_handler_sse":
  proc main() {.async.} =
    let server = newHttpServer()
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

test "async_handler_shared_loop":
  # No runAsync: server lives on the client's loop, driven by the client's
  # own pump. Async handler awaits still progress via asyncdispatch.
  let client = newAsyncHttpClient()
  let server = newHttpServer(client.loop)
  server.asyncHandler = proc(req: HttpRequest, res: HttpResponse): Future[void] {.async.} =
    await sleepAsync(5)
    res.status(Http200).send("shared-ok")
  server.listen("127.0.0.1", 19880)

  let res = waitFor(client.get("http://127.0.0.1:19880/"))
  check res.getBodyString() == "shared-ok"

  server.close()
  client.close()
