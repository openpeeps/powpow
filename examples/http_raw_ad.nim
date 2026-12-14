## examples/http_raw_ad.nim — Minimal HTTP/1.1 server on std/asyncdispatch.
##
## Byte-for-byte the same workload as `http_raw_asyncio.nim` (same framer,
## same response bytes, same keep-alive rules) so wrk numbers compare the
## stacks, not the bytes on the wire:
##
##   clue build examples/http_raw_ad.nim --release --out:/tmp/http_ad
##   ./tmp/http_ad & wrk -t4 -c100 -d10s http://127.0.0.1:9032/hello

import std/[asyncdispatch, asyncnet, strutils]

const
  RespBodyAd = "hello-async\n"
  RespHeadOkAd = "HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ncontent-length: " &
    $RespBodyAd.len & "\r\n"

proc respondToAd(reqHead: string): tuple[resp: string, close: bool] =
  let lower = reqHead.toLowerAscii()
  let eol = reqHead.find("\r\n")
  let firstLine = if eol >= 0: reqHead[0 ..< eol] else: reqHead
  let is10 = firstLine.endsWith(" HTTP/1.0")
  let wantClose = lower.contains("connection: close") or
    (is10 and not lower.contains("connection: keep-alive"))
  let connTok = if wantClose: "close" else: "keep-alive"
  (RespHeadOkAd & "connection: " & connTok & "\r\n\r\n" & RespBodyAd, wantClose)

proc handleAd(c: AsyncSocket): Future[void] {.async.} =
  var buf = ""
  try:
    while not c.isClosed:
      var headEnd = -1
      while true:
        headEnd = buf.find("\r\n\r\n")
        if headEnd >= 0: break
        if buf.len > 65536:
          c.close()
          return
        let chunk = await c.recv(4096)
        if chunk.len == 0:
          c.close()
          return
        buf.add(chunk)
      headEnd += 4
      let (resp, close) = respondToAd(buf[0 ..< headEnd])
      buf = buf[headEnd .. ^1]
      await c.send(resp)
      if close:
        c.close()
        return
  except CatchableError:
    try: c.close()
    except CatchableError: discard

proc serveAd(): Future[void] {.async.} =
  # Unbuffered: stock `recv(n)` on buffered sockets blocks for the FULL n
  # bytes (or EOF), which deadlocks request framing on keep-alive conns.
  # Unbuffered `recv` returns available bytes, like asyncio's `recvSome`.
  let srv = newAsyncSocket(buffered = false)
  srv.setSockOpt(OptReuseAddr, true)
  srv.bindAddr(Port(9032))
  srv.listen()
  while true:
    let c = await srv.accept()
    asyncCheck handleAd(c)

when isMainModule:
  asyncCheck serveAd()
  echo "raw asyncdispatch HTTP on http://127.0.0.1:9032/hello (Ctrl+C to stop)"
  runForever()
