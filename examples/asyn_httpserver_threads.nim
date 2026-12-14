## examples/asyn_httpserver_threads.nim — HttpServer + asyncdispatch, multi-threaded.
##
## Same 12-byte `/hello` workload as the asyncio twin
## (`asyncio_httpserver_threads.nim`): one event-loop worker per core
## (SO_REUSEPORT / shared listener via `MultiThreadHttpServer`), each
## driving `HttpServer` with a stock `std/asyncdispatch` async handler.
##
##   clue build examples/asyn_httpserver_threads.nim --threads:on --release --out:/tmp/asyn_http_mt
##   /tmp/asyn_http_mt & wrk -t8 -c400 -d10s http://127.0.0.1:9042/hello

import ../src/powpow
import std/asyncdispatch
import std/httpcore except HttpMethod
when not defined(windows):
  import std/cpuinfo

const BenchBodyMt = "hello-async\n"

proc handlerAdMt(req: HttpRequest, res: HttpResponse): Future[void] {.async.} =
  await sleepAsync(0)
  res.status(Http200)
    .header("Content-Type", "text/plain")
    .send(BenchBodyMt)

when not defined(windows):
  let server = newHttpServer(countProcessors())
  echo "httpserver+asyncdispatch x", countProcessors(),
    " on http://127.0.0.1:9042/hello (Ctrl+C to stop)"
  server.startAsync(handlerAdMt, "0.0.0.0", Port(9042))
else:
  {.warning: "asyn_httpserver_threads requires POSIX threads; skipping.".}
