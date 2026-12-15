## tests/test_sse_resume_asyncio.nim — SseClient under
## `--features:asyncio`: resume + clean EOS with powpow/asyncio futures
## instead of std/asyncdispatch.

when not defined(features.powpow.asyncio):
  {.warning: "test_sse_resume_asyncio requires --features:asyncio; skipping.".}
else:
  import std/[options, unittest]
  import ../src/powpow
  import ../src/powpow/asyncio

  test "sse_resume_asyncio":
    proc main() {.async.} =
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
            let c = res.getConn()
            discard client.loop.addTimer(300) do (id: int):
              c.close()
          else:
            s.sendEvent("e3", id = "3")
            s.sendEvent("e4", id = "4")
            s.close()
      server.listen("127.0.0.1", 20110)
      let sub = openSseClient(client, "http://127.0.0.1:20110/ev",
                              defaultRetryMs = 50, maxRetryMs = 100)
      var ids: seq[string] = @[]
      while true:
        let ev = await sub.nextEvent()
        if ev.isNone: break
        ids.add(ev.get.id)
        if ids.len > 10: break # fail-safe, mirrors the dispatch test
      check ids == @["1", "2", "3", "4"]
      check seenIds == @["", "2"]
      check sub.lastEventId() == "4"
      server.close()
      client.close()
    waitFor(main())

  test "sse_clean_eos_asyncio":
    proc main() {.async.} =
      let client = newAsyncHttpClient()
      var conns = 0
      let server = newHttpServer(client.loop)
      server.handler = proc(req: HttpRequest, res: HttpResponse) {.gcsafe.} =
        {.gcsafe.}:
          inc conns
          let s = res.startSse()
          s.sendEvent("only", id = "1")
          s.close()
      server.listen("127.0.0.1", 20111)
      let sub = openSseClient(client, "http://127.0.0.1:20111/ev",
                              defaultRetryMs = 20, maxRetryMs = 50)
      var n = 0
      while true:
        let ev = await sub.nextEvent()
        if ev.isNone: break
        inc n
        if n > 3: break
      check n == 1
      check conns == 1
      server.close()
      client.close()
    waitFor(main())
