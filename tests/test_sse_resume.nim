## tests/test_sse_resume.nim — resumable SSE (1d.4, SseClient): reconnect
## with Last-Event-ID, infinite-until-close, clean EOS stays terminal.
import std/[asyncdispatch, options, unittest]
import ../src/powpow

test "sse_wait_ms_units":
  check sseWaitMs(3000, 30000, 0) == 3000
  check sseWaitMs(3000, 30000, 500) == 500
  check sseWaitMs(3000, 1000, 5000) == 1000
  check sseWaitMs(3000, 1000, 0) == 1000
  check sseWaitMs(50, 100, 0) == 50

test "sse_resume_after_drop":
  let client = newAsyncHttpClient()
  var conns = 0
  var seenIds: seq[string] = @[]
  let server = newHttpServer(client.loop)
  server.handler = proc(req: HttpRequest, res: HttpResponse) {.gcsafe.} =
    {.gcsafe.}:
      inc conns
      seenIds.add(req.getHeaderValue("last-event-id"))
      let s = res.startSse()
      if conns == 1:
        s.sendEvent("e1", id = "1")
        s.sendEvent("e2", id = "2")
        # Hard drop mid-stream (after the client had time to receive).
        let c = res.getConn()
        discard client.loop.addTimer(300) do (id: int):
          c.close()
      else:
        s.sendEvent("e3", id = "3")
        s.sendEvent("e4", id = "4")
        s.close()
  server.listen("127.0.0.1", 20100)
  let sub = openSseClient(client, "http://127.0.0.1:20100/ev",
                          defaultRetryMs = 50, maxRetryMs = 100)
  var ids: seq[string] = @[]
  var datas: seq[string] = @[]
  while true:
    let ev = waitFor(sub.nextEvent())
    if ev.isNone: break
    ids.add(ev.get.id)
    datas.add(ev.get.data)
    if ids.len > 10: break # fail-safe: never loop forever on reconnect bugs
  check ids == @["1", "2", "3", "4"]
  check datas == @["e1", "e2", "e3", "e4"]
  check seenIds.len == 2
  check seenIds[0] == ""
  check seenIds[1] == "2"
  check sub.lastEventId() == "4"
  server.close()
  client.close()

test "sse_seed_last_event_id":
  let client = newAsyncHttpClient()
  var firstSeen = "<unset>"
  let server = newHttpServer(client.loop)
  server.handler = proc(req: HttpRequest, res: HttpResponse) {.gcsafe.} =
    {.gcsafe.}:
      firstSeen = req.getHeaderValue("last-event-id")
      let s = res.startSse()
      s.sendEvent("e10", id = "10")
      s.close()
  server.listen("127.0.0.1", 20101)
  let sub = openSseClient(client, "http://127.0.0.1:20101/ev",
                          lastEventId = "9")
  let ev = waitFor(sub.nextEvent())
  check ev.isSome
  check ev.get.id == "10"
  check waitFor(sub.nextEvent()).isNone
  check firstSeen == "9"
  server.close()
  client.close()

test "sse_clean_eos_no_reconnect":
  let client = newAsyncHttpClient()
  var conns = 0
  let server = newHttpServer(client.loop)
  server.handler = proc(req: HttpRequest, res: HttpResponse) {.gcsafe.} =
    {.gcsafe.}:
      inc conns
      let s = res.startSse()
      s.sendEvent("only", id = "1")
      s.close()
  server.listen("127.0.0.1", 20102)
  let sub = openSseClient(client, "http://127.0.0.1:20102/ev",
                          defaultRetryMs = 20, maxRetryMs = 50)
  var n = 0
  while true:
    let ev = waitFor(sub.nextEvent())
    if ev.isNone: break
    inc n
    if n > 3: break
  check n == 1
  check conns == 1
  server.close()
  client.close()

test "sse_close_ends_subscription":
  let client = newAsyncHttpClient()
  let server = newHttpServer(client.loop)
  server.handler = proc(req: HttpRequest, res: HttpResponse) {.gcsafe.} =
    let s = res.startSse()
    s.sendEvent("e1", id = "1")
  server.listen("127.0.0.1", 20103)
  let sub = openSseClient(client, "http://127.0.0.1:20103/ev")
  let ev = waitFor(sub.nextEvent())
  check ev.isSome
  check ev.get.id == "1"
  sub.close()
  check waitFor(sub.nextEvent()).isNone
  server.close()
  client.close()
