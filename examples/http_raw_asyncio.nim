## examples/http_raw_asyncio.nim — Minimal HTTP/1.1 server on asyncio + powpow TCP.
##
## Hand-rolled framing (request line + headers, fixed 200 response) over
## `AsyncStream`: no router, no pipelining, keep-alive by default,
## `Connection: close` (or HTTP/1.0 without keep-alive) closes. Enough for
## wrk, which never pipelines (one outstanding request per connection).
##
##   clue build examples/http_raw_asyncio.nim --release --out:/tmp/http_aio
##   ./tmp/http_aio & wrk -t4 -c100 -d10s http://127.0.0.1:9031/hello
##
## `respondTo` is shared with the test suite (import this module; the server
## itself only runs under `when isMainModule`).

import ../src/powpow
import ../src/powpow/asyncio
import std/strutils

const
  RespBody = "hello-async\n"
  RespHeadOk = "HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ncontent-length: " &
    $RespBody.len & "\r\n"

proc respondTo*(reqHead: string): tuple[resp: string, close: bool] =
  ## Pure request-head → response mapping. `reqHead` is everything through the
  ## blank line; returns the full response bytes and whether to close after.
  let lower = reqHead.toLowerAscii()
  let eol = reqHead.find("\r\n")
  let firstLine = if eol >= 0: reqHead[0 ..< eol] else: reqHead
  let is10 = firstLine.endsWith(" HTTP/1.0")
  let wantClose = lower.contains("connection: close") or
    (is10 and not lower.contains("connection: keep-alive"))
  let connTok = if wantClose: "close" else: "keep-alive"
  (RespHeadOk & "connection: " & connTok & "\r\n\r\n" & RespBody, wantClose)

proc handleHttp*(s: AsyncStream): Future[void] {.async.} =
  ## One connection: sequential request/response turns until close/EOF.
  var buf = ""
  try:
    while not s.isClosed:
      var headEnd = -1
      while true:
        headEnd = buf.find("\r\n\r\n")
        if headEnd >= 0: break
        if buf.len > 65536:
          s.close()
          return
        buf.add(await s.recvSome(4096))
      headEnd += 4
      let (resp, close) = respondTo(buf[0 ..< headEnd])
      buf = buf[headEnd .. ^1]
      await s.send(resp)
      if close:
        s.close()
        return
  except AsyncStreamClosedError:
    discard

when isMainModule:
  let srv = serve("127.0.0.1", 9031, handleHttp)
  echo "raw asyncio HTTP on http://127.0.0.1:9031/hello (Ctrl+C to stop)"
  waitFor newFuture[void]("serve-forever")
