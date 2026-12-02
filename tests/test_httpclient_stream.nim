## Streaming HTTP client tests: `requestStream` chunk iteration and SSE.
##
## The server (or raw TCP peer) lives on the async client's loop, driven by
## the client's pump while the stream is consumed incrementally.

import std/httpcore except HttpMethod
import std/[asyncdispatch, options, strutils, unittest]
import ../src/powpow

proc toStr(b: seq[byte]): string =
  if b.len == 0:
    return ""
  result = newString(b.len)
  copyMem(addr result[0], unsafeAddr b[0], b.len)

proc drain(stream: StreamedResponse): string =
  ## Collect a whole stream (test helper).
  while true:
    let c = waitFor(stream.nextChunk())
    if c.isNone:
      return result
    result.add(toStr(c.get))

test "stream_chunked_order":
  let client = newAsyncHttpClient()
  let server = newTcpServer(client.loop,
    onAccept = proc(conn: Connection) = discard,
    onData = proc(conn: Connection, data: openArray[byte]) =
      discard conn.send("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n" &
                        "Connection: close\r\n\r\n" &
                        "7\r\nHello, \r\n6\r\nWorld!\r\n0\r\n\r\n")
      conn.shutdown()
    ,
    onClose = proc(conn: Connection) = discard,
  )
  server.listen("127.0.0.1", 19750)

  let stream = waitFor(client.getStream("http://127.0.0.1:19750/"))
  check stream.getStatusCode() == Http200
  check drain(stream) == "Hello, World!"

  server.close()
  client.close()

test "stream_large_body_bypasses_max_body_size":
  # Total is uncapped for streams: 60 x 512 B chunks (30 KiB) flow through a
  # 2 KiB cap because the consumer drains between paced arrivals. A regular
  # `get` with this maxBodySize would fail the second kilobyte outright.
  let client = newAsyncHttpClient(maxBodySize = 2048)
  var sent = 0
  var timer: TimerId
  let server = newTcpServer(client.loop,
    onAccept = proc(conn: Connection) = discard,
    onData = proc(conn: Connection, data: openArray[byte]) =
      discard conn.send("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
      var chunk = newSeq[byte](512)
      for i in 0 ..< 512: chunk[i] = byte('a')
      timer = client.loop.addInterval(10) do (id: int):
        discard conn.send("200\r\n")
        discard conn.send(chunk)
        discard conn.send("\r\n")
        inc sent
        if sent >= 60:
          client.loop.cancelTimer(timer)
          discard conn.send("0\r\n\r\n")
    ,
    onClose = proc(conn: Connection) = discard,
  )
  server.listen("127.0.0.1", 19751)

  let stream = waitFor(client.getStream("http://127.0.0.1:19751/big"))
  check stream.getStatusCode() == Http200
  var total = 0
  while true:
    let c = waitFor(stream.nextChunk())
    if c.isNone:
      break
    total += c.get.len
  check total == 60 * 512

  server.close()
  client.close()

test "stream_queue_cap_follows_max_body_size":
  # No per-request cap passed: the queue cap falls back to the client's
  # maxBodySize, so both knobs are tuned in one place.
  let client = newAsyncHttpClient(maxBodySize = 32)
  let server = newTcpServer(client.loop,
    onAccept = proc(conn: Connection) = discard,
    onData = proc(conn: Connection, data: openArray[byte]) =
      discard conn.send("HTTP/1.1 200 OK\r\nContent-Length: 1024\r\n" &
                        "Connection: close\r\n\r\n")
      var chunk = newSeq[byte](1024)
      for i in 0 ..< 1024: chunk[i] = byte('c')
      discard conn.send(chunk)
    ,
    onClose = proc(conn: Connection) = discard,
  )
  server.listen("127.0.0.1", 19757)

  let stream = waitFor(client.getStream("http://127.0.0.1:19757/"))
  check stream.getStatusCode() == Http200
  try:
    discard drain(stream)
    check false
  except HttpError as e:
    check e.msg.contains("stream buffer overflow")

  server.close()
  client.close()

test "stream_queue_overflow_fails":
  # 1 KiB arrives at once with a 16-byte queue: headers publish first,
  # then the queue cap fails the request instead of growing.
  let client = newAsyncHttpClient()
  let server = newTcpServer(client.loop,
    onAccept = proc(conn: Connection) = discard,
    onData = proc(conn: Connection, data: openArray[byte]) =
      discard conn.send("HTTP/1.1 200 OK\r\nContent-Length: 1024\r\n" &
                        "Connection: close\r\n\r\n")
      var chunk = newSeq[byte](1024)
      for i in 0 ..< 1024: chunk[i] = byte('b')
      discard conn.send(chunk)
    ,
    onClose = proc(conn: Connection) = discard,
  )
  server.listen("127.0.0.1", 19752)

  let stream = waitFor(client.getStream("http://127.0.0.1:19752/",
                                        maxQueueBytes = 16))
  check stream.getStatusCode() == Http200
  try:
    discard drain(stream)
    check false
  except HttpError as e:
    check e.msg.contains("stream buffer overflow")

  server.close()
  client.close()

test "stream_inactivity_timeout":
  # Headers arrive, then silence: the inactivity deadline fails the headers
  # future itself.
  let client = newAsyncHttpClient()
  let server = newTcpServer(client.loop,
    onAccept = proc(conn: Connection) = discard,
    onData = proc(conn: Connection, data: openArray[byte]) =
      discard conn.send("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n")
      # ... and then nothing.
    ,
    onClose = proc(conn: Connection) = discard,
  )
  server.listen("127.0.0.1", 19753)

  try:
    discard waitFor(client.getStream("http://127.0.0.1:19753/stalled",
                                     inactivityTimeoutMs = 100))
    check false
  except HttpError as e:
    check e.msg.contains("read timed out")

  server.close()
  client.close()

test "stream_sse_events":
  let client = newAsyncHttpClient()
  let server = newHttpServer(client.loop)
  server.handler = proc(req: HttpRequest, res: HttpResponse) {.gcsafe.} =
    let s = res.startSse()
    s.sendEvent("hello", event = "greet", id = "1")
    s.sendEvent("multi\nline")
    s.sendComment("quiet")
    s.sendEvent("bye", event = "done", retry = 1500)
    s.close()
  server.listen("127.0.0.1", 19754)

  let stream = waitFor(client.getStream("http://127.0.0.1:19754/events"))
  check stream.getStatusCode() == Http200
  check stream.getHeaderValue("content-type").contains("text/event-stream")

  let e1 = waitFor(stream.nextEvent())
  check e1.isSome
  check e1.get.event == "greet"
  check e1.get.data == "hello"
  check e1.get.id == "1"

  let e2 = waitFor(stream.nextEvent())
  check e2.isSome
  check e2.get.event == ""
  check e2.get.data == "multi\nline"

  let e3 = waitFor(stream.nextEvent())
  check e3.isSome
  check e3.get.event == "done"
  check e3.get.data == "bye"
  check e3.get.retry == 1500

  let e4 = waitFor(stream.nextEvent())
  check e4.isNone

  server.close()
  client.close()

test "stream_redirect_not_followed":
  let client = newAsyncHttpClient(maxRedirects = 5)
  let server = newTcpServer(client.loop,
    onAccept = proc(conn: Connection) = discard,
    onData = proc(conn: Connection, data: openArray[byte]) =
      discard conn.send("HTTP/1.1 302 Found\r\nLocation: /land\r\n" &
                        "Content-Length: 0\r\nConnection: close\r\n\r\n")
      conn.shutdown()
    ,
    onClose = proc(conn: Connection) = discard,
  )
  server.listen("127.0.0.1", 19755)

  let stream = waitFor(client.getStream("http://127.0.0.1:19755/go"))
  check stream.getStatusCode() == Http302
  check stream.getHeaderValue("location") == "/land"
  check drain(stream) == ""

  server.close()
  client.close()

test "stream_mid_close_errors_after_partial":
  let client = newAsyncHttpClient()
  let server = newTcpServer(client.loop,
    onAccept = proc(conn: Connection) = discard,
    onData = proc(conn: Connection, data: openArray[byte]) =
      discard conn.send("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nhello")
      conn.shutdown()
    ,
    onClose = proc(conn: Connection) = discard,
  )
  server.listen("127.0.0.1", 19756)

  let stream = waitFor(client.getStream("http://127.0.0.1:19756/cut"))
  var body = ""
  try:
    while true:
      let c = waitFor(stream.nextChunk())
      if c.isNone:
        break
      body.add(toStr(c.get))
    check false
  except HttpError:
    check body == "hello"

  server.close()
  client.close()
