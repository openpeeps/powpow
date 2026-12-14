## examples/asyn_httpserver.nim — HttpServer + std/asyncdispatch benchmark server.
##
## Same workload as the asyncio twin (`asyncio_httpserver.nim`): full
## `HttpServer` (parser, keep-alive, connection handling) with one awaited
## `sleepAsync` per request, then the same 12-byte body. wrk compares the
## async drivers, not the HTTP stack or response bytes.
##
##   clue build examples/asyn_httpserver.nim --release --out:/tmp/asyn_http
##   /tmp/asyn_http & wrk -t4 -c100 -d10s http://127.0.0.1:9032/hello

import ../src/powpow
import std/asyncdispatch
import std/httpcore except HttpMethod

const BenchBody = "hello-async\n"

proc benchHandler(req: HttpRequest, res: HttpResponse): Future[void] {.async.} =
  await sleepAsync(0)
  res.status(Http200)
    .header("Content-Type", "text/plain")
    .send(BenchBody)

proc main() {.async.} =
  let server = newAsyncHttpServer()
  server.asyncHandler = benchHandler
  server.listen("127.0.0.1", 9032)
  echo "httpserver+asyncdispatch on http://127.0.0.1:9032/hello (Ctrl+C to stop)"
  await server.runAsync()

when isMainModule:
  waitFor main()
