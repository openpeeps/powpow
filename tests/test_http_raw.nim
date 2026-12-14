## tests/test_http_raw.nim — Asyncio raw-HTTP serving over `serve`/`connectAsync`.
##
## Imports the responder straight from the wrk example so the benchmarked
## code path is the tested one. No powpow HTTP module involved (pure asyncio
## transport + minimal framing).

import ../examples/http_raw_asyncio
import powpow/asyncio
import std/[unittest, strutils]

suite "http raw asyncio":
  test "framer answers 200 keep-alive by default":
    let (resp, close) = respondTo("GET /hello HTTP/1.1\r\nhost: x\r\n\r\n")
    check not close
    check resp.startsWith("HTTP/1.1 200 OK")
    check "content-length: 12" in resp
    check resp.endsWith("hello-async\n")

  test "framer honors connection close and HTTP/1.0":
    let (_, c1) = respondTo(
      "GET /h HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n")
    check c1
    let (_, c2) = respondTo("GET /h HTTP/1.0\r\nhost: x\r\n\r\n")
    check c2
    let (_, c3) = respondTo(
      "GET /h HTTP/1.0\r\nhost: x\r\nconnection: keep-alive\r\n\r\n")
    check not c3

  test "serve round-trips raw GET with keep-alive then close":
    proc go(): Future[string] {.async.} =
      let srv = serve("127.0.0.1", 19040, handleHttp)
      await sleepAsync(50)
      let s = await connectAsync("127.0.0.1", 19040)
      await s.send("GET /hello HTTP/1.1\r\nhost: x\r\n\r\n")
      # Fixed 101-byte response: 89 header bytes + 12 body bytes.
      let r1 = await s.recvExactly(101)
      await s.send("GET /again HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n")
      var tail = ""
      try:
        while true:
          tail.add(await s.recvSome(4096))
      except AsyncStreamClosedError:
        discard
      s.close()
      srv.close()
      return r1 & "|" & tail
    let body = waitFor(go())
    let parts = body.split('|')
    check parts.len == 2
    check parts[0].startsWith("HTTP/1.1 200 OK")
    check parts[0].endsWith("hello-async\n")
    check "connection: keep-alive" in parts[0]
    check parts[1].startsWith("HTTP/1.1 200 OK")
    check "connection: close" in parts[1]
