## examples/httpserver_async.nim — Async HTTP server demo.
##
## The per-server async handler may `await` directly (DB, timers,
## `AsyncHttpClient`, ...) while the loop is pumped cooperatively with
## asyncdispatch (`runAsync`: `poll(0)` + `sleepAsync`).
##
## Run:
##   nim c -r examples/httpserver_async.nim
##
## Test:
##   curl http://localhost:9001/
##   curl http://localhost:9001/slow
##   curl http://localhost:9001/events

import ../src/powpow
import std/asyncdispatch
import std/httpcore except HttpMethod

proc handler(req: HttpRequest, res: HttpResponse): Future[void] {.async.} =
  let path = $req.getPath()
  if path == "/slow":
    # Simulate async work (DB query, upstream fetch, ...) without
    # blocking the loop: other connections are served meanwhile.
    await sleepAsync(50)
    res.status(Http200)
      .header("Content-Type", "text/plain; charset=utf-8")
      .send("slow response (awaited 50ms)")
  elif path == "/events":
    await sleepAsync(10)
    let s = res.startSse()
    s.sendEvent("hello from async sse")
    s.close()
  else:
    res.status(Http200)
      .header("Content-Type", "text/plain; charset=utf-8")
      .send("async powpow (" & path & ")")

proc main() {.async.} =
  let server = newAsyncHttpServer()
  echo "async powpow HTTP server listening on http://localhost:9001"
  echo "  try: / /slow /events"
  await server.startAsync(handler, Port(9001))

waitFor main()
