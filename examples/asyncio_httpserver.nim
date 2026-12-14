## examples/asyncio_httpserver.nim — HttpServer + powpow/asyncio benchmark server.
##
## Same workload as the asyncdispatch twin (`asyn_httpserver.nim`): full
## `HttpServer` (parser, keep-alive, connection handling) with one awaited
## `sleepAsync` per request, then the same 12-byte body. Built with
## `--features:asyncio` (see `asyncio_httpserver.nims`) so the whole library —
## `HttpServer.runAsync`, `asyncHandler`, clients — switches from
## `std/asyncdispatch` futures to `powpow/asyncio` futures.
##
##   clue build examples/asyncio_httpserver.nim --release --out:/tmp/asyncio_http
##   /tmp/asyncio_http & wrk -t4 -c100 -d10s http://127.0.0.1:9031/hello

import ../src/powpow
import ../src/powpow/asyncio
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
  server.listen("127.0.0.1", 9031)
  echo "httpserver+asyncio on http://127.0.0.1:9031/hello (Ctrl+C to stop)"
  await server.runAsync()

when isMainModule:
  waitFor main()
