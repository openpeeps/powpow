## examples/asyncio_httpserver_threads.nim — HttpServer + powpow/asyncio, multi-threaded.
##
## Same 12-byte `/hello` workload as the asyncdispatch twin
## (`asyn_httpserver_threads.nim`): one event-loop worker per core
## (SO_REUSEPORT / shared listener via `MultiThreadHttpServer`), each
## driving `HttpServer` with a `powpow/asyncio` async handler. Built with
## `--features:asyncio` (see `asyncio_httpserver_threads.nims`) so the whole
## library switches to asyncio futures.
##
##   clue build examples/asyncio_httpserver_threads.nim --threads:on --release --out:/tmp/asyncio_http_mt
##   /tmp/asyncio_http_mt & wrk -t8 -c400 -d10s http://127.0.0.1:9041/hello

import ../src/powpow
import ../src/powpow/asyncio
import std/httpcore except HttpMethod
when not defined(windows):
  import std/cpuinfo

const BenchBodyMt = "hello-async\n"

proc handlerAioMt(req: HttpRequest, res: HttpResponse): Future[void] {.async.} =
  await sleepAsync(0)
  res.status(Http200)
    .header("Content-Type", "text/plain")
    .send(BenchBodyMt)

when not defined(windows):
  let server = newHttpServer(countProcessors())
  echo "httpserver+asyncio x", countProcessors(),
    " on http://127.0.0.1:9041/hello (Ctrl+C to stop)"
  server.startAsync(handlerAioMt, "0.0.0.0", Port(9041))
else:
  {.warning: "asyncio_httpserver_threads requires POSIX threads; skipping.".}
