## tests/test_client_policy_1a.nim — H1 client 1a: redirect policy,
## retry budget, gzip/br decode, ETag cache.
import std/httpcore except HttpMethod
import std/[asyncdispatch, strutils, unittest]
import ../src/powpow
import pkg/archive/gzipf
import pkg/archive/formats/brotli
from pkg/archive/io import openInputString, newOutput, take

proc brCompress*(s: string): string =
  ## One-shot brotli encode for fixtures (archive wrapper, nbrotli backend).
  var dst = newOutput(s.len div 2 + 32)
  brotliCompressInto(openInputString(s), dst)
  take(dst)

const BigText = "compressible payload line. ".repeat(200)

test "redirect_policy_disabled_returns_as_is":
  let client = newHttpClient(maxRedirects = 3, redirectPolicy = rpDisabled)
  let server = newHttpServer(client.getLoop())
  server.handler = proc(req: HttpRequest, res: HttpResponse) {.gcsafe.} =
    if req.getPath() == "/old":
      res.status(Http302).header("Location", "/new").send("")
    else:
      res.status(Http200).send("new-body")
  server.listen("127.0.0.1", 19990)
  let r = client.get("http://127.0.0.1:19990/old")
  check r.getStatusCode() == Http302
  server.close()
  client.close()

test "redirect_policy_same_origin_only":
  let client = newHttpClient(maxRedirects = 3,
    redirectPolicy = rpSameOriginOnly)
  let server = newHttpServer(client.getLoop())
  server.handler = proc(req: HttpRequest, res: HttpResponse) {.gcsafe.} =
    {.gcsafe.}:
      if req.getPath() == "/same":
        res.status(Http302).header("Location", "/land").send("")
      elif req.getPath() == "/cross":
        res.status(Http302)
          .header("Location", "http://127.0.0.1:19992/land").send("")
      else:
        res.status(Http200).send("landed")
  server.listen("127.0.0.1", 19991)
  let serverB = newHttpServer(client.getLoop())
  serverB.handler = proc(req: HttpRequest, res: HttpResponse) {.gcsafe.} =
    res.status(Http200).send("landed-b")
  serverB.listen("127.0.0.1", 19992)
  let s = client.get("http://127.0.0.1:19991/same")
  check s.getStatusCode() == Http200
  check s.getBodyString() == "landed"
  let c = client.get("http://127.0.0.1:19991/cross")
  check c.getStatusCode() == Http302
  server.close()
  serverB.close()
  client.close()

test "retry_helpers_units":
  check isIdempotent(HttpGet)
  check isIdempotent(HttpHead)
  check not isIdempotent(HttpPost)
  check not isIdempotent(HttpPatch)
  check isRetryableTransportError("connection closed before response completed")
  check isRetryableTransportError("read timed out")
  check not isRetryableTransportError("invalid URL (expected scheme://host)")
  check not isRetryableTransportError("CR/LF in HTTP header")
  check sameOrigin("http://a:8080/x", "http://a:8080/y")
  check not sameOrigin("http://a:8080/x", "http://b:8080/y")
  check not sameOrigin("http://a:8080/x", "https://a:8080/y")
  check retryDelayMs(0, 0) == 0
  check retryDelayMs(0, 100) >= 100
  check retryDelayMs(10, 100) <= DefaultMaxRetryBackoffMs
  check retryDelayMs(0, 100, 250) == 250
  check retryDelayMs(0, 100, 999_999) == DefaultMaxRetryBackoffMs

test "retry_503_then_200_sync":
  var hits = 0
  let client = newHttpClient(maxRetries = 3, retryBackoffMs = 0)
  let server = newHttpServer(client.getLoop())
  server.handler = proc(req: HttpRequest, res: HttpResponse) {.gcsafe.} =
    {.gcsafe.}:
      inc hits
      if hits <= 2:
        res.status(Http503).header("Retry-After", "0").send("busy")
      else:
        res.status(Http200).send("recovered")
  server.listen("127.0.0.1", 19993)
  let r = client.get("http://127.0.0.1:19993/flaky")
  check r.getStatusCode() == Http200
  check r.getBodyString() == "recovered"
  check hits == 3
  server.close()
  client.close()

test "retry_503_no_retry_by_default":
  var hits = 0
  let client = newHttpClient()
  let server = newHttpServer(client.getLoop())
  server.handler = proc(req: HttpRequest, res: HttpResponse) {.gcsafe.} =
    {.gcsafe.}:
      inc hits
    res.status(Http503).send("busy")
  server.listen("127.0.0.1", 19994)
  let r = client.get("http://127.0.0.1:19994/flaky")
  check r.getStatusCode() == Http503
  check hits == 1
  server.close()
  client.close()

test "retry_post_not_retried_by_default":
  var hits = 0
  let client = newHttpClient(maxRetries = 3, retryBackoffMs = 0)
  let server = newHttpServer(client.getLoop())
  server.handler = proc(req: HttpRequest, res: HttpResponse) {.gcsafe.} =
    {.gcsafe.}:
      inc hits
    res.status(Http503).send("busy")
  server.listen("127.0.0.1", 19995)
  let r = client.post("http://127.0.0.1:19995/submit", "data")
  check r.getStatusCode() == Http503
  check hits == 1
  server.close()
  client.close()

test "gzip_decode_transparent":
  let client = newHttpClient(autoDecompress = true)
  let server = newHttpServer(client.getLoop())
  server.compressEnabled = true
  server.compressMinLen = 64
  server.handler = proc(req: HttpRequest, res: HttpResponse) {.gcsafe.} =
    discard res.header("Content-Type", "text/plain")
    res.send(BigText)
  server.listen("127.0.0.1", 19996)
  let r = client.get("http://127.0.0.1:19996/big")
  check r.getHeaderValue("content-encoding") == "gzip"
  check r.getBodyString() == BigText
  server.close()
  client.close()

test "gzip_no_decode_by_default":
  let client = newHttpClient()
  let server = newHttpServer(client.getLoop())
  server.compressEnabled = true
  server.compressMinLen = 64
  server.handler = proc(req: HttpRequest, res: HttpResponse) {.gcsafe.} =
    discard res.header("Content-Type", "text/plain")
    res.send(BigText)
  server.listen("127.0.0.1", 19997)
  let r = client.get("http://127.0.0.1:19997/big",
    [("Accept-Encoding", "gzip")])
  check r.getHeaderValue("content-encoding") == "gzip"
  check r.getBodyString() != BigText
  check gzipDecompress(r.getBodyString()) == BigText
  server.close()
  client.close()

test "br_decode_transparent":
  let wire = brCompress(BigText)
  let client = newHttpClient(autoDecompress = true)
  let server = newTcpServer(client.getLoop(),
    onAccept = proc(conn: Connection) = discard,
    onData = proc(conn: Connection, data: openArray[byte]) =
      discard conn.send("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n" &
        "Content-Encoding: br\r\nContent-Length: " & $wire.len &
        "\r\nConnection: close\r\n\r\n" & wire)
    ,
    onClose = proc(conn: Connection) = discard,
  )
  server.listen("127.0.0.1", 19998)
  let r = client.get("http://127.0.0.1:19998/br")
  check r.getHeaderValue("content-encoding") == "br"
  check r.getBodyString() == BigText
  server.close()
  client.close()

test "etag_304_served_from_cache":
  let client = newHttpClient()
  client.etagCache = newETagCache()
  let server = newHttpServer(client.getLoop())
  server.handler = proc(req: HttpRequest, res: HttpResponse) {.gcsafe.} =
    {.gcsafe.}:
      if req.getHeaderValue("if-none-match") == "\"v1\"":
        res.status(Http304).send("")
      else:
        discard res.header("ETag", "\"v1\"")
        res.status(Http200).send("version-one")
  server.listen("127.0.0.1", 19999)
  let a = client.get("http://127.0.0.1:19999/res")
  check a.getStatusCode() == Http200
  check a.getBodyString() == "version-one"
  let b = client.get("http://127.0.0.1:19999/res")
  check b.getStatusCode() == Http304
  check b.fromCache
  check b.getBodyString() == "version-one"
  server.close()
  client.close()

test "retry_503_then_200_async":
  var hits = 0
  let client = newAsyncHttpClient(maxRetries = 3, retryBackoffMs = 5)
  let server = newHttpServer(client.loop)
  server.handler = proc(req: HttpRequest, res: HttpResponse) {.gcsafe.} =
    {.gcsafe.}:
      inc hits
      if hits <= 2:
        res.status(Http503).header("Retry-After", "0").send("busy")
      else:
        res.status(Http200).send("async-recovered")
  server.listen("127.0.0.1", 20000)
  let r = waitFor(client.get("http://127.0.0.1:20000/flaky"))
  check r.getStatusCode() == Http200
  check r.getBodyString() == "async-recovered"
  check hits == 3
  server.close()
  client.close()