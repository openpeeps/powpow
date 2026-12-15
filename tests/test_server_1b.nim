## tests/test_server_1b.nim — H1 server 1b: 103 Early Hints, trailers,
## precompressed static, CONNECT tunnel.
import std/httpcore except HttpMethod
import std/[os, strutils, unittest]
import pkg/archive/gzipf
import pkg/archive/formats/brotli
from pkg/archive/io import openInputString, newOutput, take

proc brCompress(s: string): string =
  var dst = newOutput(s.len div 2 + 32)
  brotliCompressInto(openInputString(s), dst)
  take(dst)
import ../src/powpow

proc rawReq(port: int, req: string): string =
  ## One request with `Connection: close`; returns the full raw response.
  let loop = newLoop()
  let server = newHttpServer(loop)
  server.handler = proc(req: HttpRequest, res: HttpResponse) {.gcsafe.} =
    {.gcsafe.}:
      if req.getPath() == "/hints":
        res.earlyHints("</style.css>; rel=preload; as=style")
        res.status(Http200).send("final-body")
      elif req.getPath() == "/hints-multi":
        res.earlyHints("</a.js>; rel=preload")
        res.earlyHints([("Link", "</b.css>; rel=preload"),
                        ("X-Hint", "yes")])
        res.status(Http200).send("multi")
      elif req.getPath() == "/late-hints":
        res.status(Http200).send("done")
        res.earlyHints("</late.css>; rel=preload")
  server.listen("127.0.0.1", port)
  var received = ""
  loop.connect("127.0.0.1", port,
    onConnect = proc(conn: Connection) =
      discard conn.send(req),
    onData = proc(conn: Connection, data: openArray[byte]) =
      {.gcsafe.}:
        for b in data:
          received.add(char(b)),
    onClose = proc(conn: Connection) =
      {.gcsafe.}:
        loop.stop()
  )
  discard loop.addTimer(8000) do (id: int):
    server.close()
    loop.stop()
  loop.run()
  loop.close()
  received

test "early_hints_raw_interim_then_final":
  let raw = rawReq(20010, "GET /hints HTTP/1.1\r\nHost: x\r\n" &
    "Connection: close\r\n\r\n")
  let i103 = raw.find("HTTP/1.1 103 Early Hints")
  let i200 = raw.find("HTTP/1.1 200 OK")
  check i103 >= 0
  check i200 > i103
  check "Link: </style.css>; rel=preload; as=style" in raw
  check raw.endsWith("final-body")

test "early_hints_multi_and_headers_overload":
  let raw = rawReq(20011, "GET /hints-multi HTTP/1.1\r\nHost: x\r\n" &
    "Connection: close\r\n\r\n")
  check raw.count("HTTP/1.1 103 Early Hints") == 2
  check "Link: </a.js>; rel=preload" in raw
  check "X-Hint: yes" in raw
  check raw.endsWith("multi")

test "early_hints_after_send_is_noop":
  let raw = rawReq(20012, "GET /late-hints HTTP/1.1\r\nHost: x\r\n" &
    "Connection: close\r\n\r\n")
  check "103" notin raw
  check raw.endsWith("done")

test "early_hints_client_skips_interim":
  let client = newHttpClient()
  let server = newHttpServer(client.getLoop())
  server.handler = proc(req: HttpRequest, res: HttpResponse) {.gcsafe.} =
    res.earlyHints("</style.css>; rel=preload; as=style")
    res.status(Http200).send("client-body")
  server.listen("127.0.0.1", 20013)
  let r = client.get("http://127.0.0.1:20013/")
  check r.getStatusCode() == Http200
  check r.getBodyString() == "client-body"
  server.close()
  client.close()

# ── Request / response trailers ────────────────────────────────────────────

test "request_trailers_parsed":
  let loop = newLoop()
  let server = newHttpServer(loop)
  server.handler = proc(req: HttpRequest, res: HttpResponse) {.gcsafe.} =
    {.gcsafe.}:
      let cs = req.getTrailer("x-checksum")
      let body = req.getBodyString()
      res.status(Http200).send(body & "|" & cs)
  server.listen("127.0.0.1", 20014)
  var received = ""
  loop.connect("127.0.0.1", 20014,
    onConnect = proc(conn: Connection) =
      discard conn.send("POST /up HTTP/1.1\r\nHost: x\r\n" &
        "Transfer-Encoding: chunked\r\nTrailer: X-Checksum\r\n" &
        "Connection: close\r\n\r\n" &
        "5\r\nhello\r\n0\r\nX-Checksum: abc123\r\n\r\n"),
    onData = proc(conn: Connection, data: openArray[byte]) =
      {.gcsafe.}:
        for b in data:
          received.add(char(b)),
    onClose = proc(conn: Connection) =
      {.gcsafe.}:
        loop.stop()
  )
  discard loop.addTimer(8000) do (id: int):
    server.close()
    loop.stop()
  loop.run()
  loop.close()
  check received.endsWith("hello|abc123")

test "response_trailers_chunked_close":
  let loop = newLoop()
  let server = newHttpServer(loop)
  server.handler = proc(req: HttpRequest, res: HttpResponse) {.gcsafe.} =
    let s = res.startChunked("text/plain")
    s.writeChunk("hi")
    s.close([("X-Checksum", "abc123")])
  server.listen("127.0.0.1", 20015)
  var received = ""
  loop.connect("127.0.0.1", 20015,
    onConnect = proc(conn: Connection) =
      discard conn.send("GET / HTTP/1.1\r\nHost: x\r\n" &
        "Connection: close\r\n\r\n"),
    onData = proc(conn: Connection, data: openArray[byte]) =
      {.gcsafe.}:
        for b in data:
          received.add(char(b)),
    onClose = proc(conn: Connection) =
      {.gcsafe.}:
        loop.stop()
  )
  discard loop.addTimer(8000) do (id: int):
    server.close()
    loop.stop()
  loop.run()
  loop.close()
  check "2\r\nhi\r\n" in received
  check "0\r\nX-Checksum: abc123\r\n\r\n" in received

test "response_trailers_client_ignores":
  let client = newHttpClient()
  let server = newHttpServer(client.getLoop())
  server.handler = proc(req: HttpRequest, res: HttpResponse) {.gcsafe.} =
    let s = res.startChunked("text/plain")
    s.writeChunk("hi")
    s.close([("X-Checksum", "abc123")])
  server.listen("127.0.0.1", 20016)
  let r = client.get("http://127.0.0.1:20016/")
  check r.getStatusCode() == Http200
  check r.getBodyString() == "hi"
  server.close()
  client.close()

# ── Precompressed static ───────────────────────────────────────────────────

const PreBody = "console.log('precompressed sidecar');\n".repeat(40)

proc writePreFixtures(dir: string) =
  createDir(dir)
  writeFile(dir / "app.js", PreBody)
  writeFile(dir / "app.js.gz", gzipCompress(PreBody))
  writeFile(dir / "app.js.br", brCompress(PreBody))

test "accepts_encoding_token_units":
  check acceptsEncodingToken("gzip", "gzip")
  check acceptsEncodingToken("gzip, br", "br")
  check acceptsEncodingToken("Br, GZip", "br")
  check acceptsEncodingToken("*", "br")
  check acceptsEncodingToken("br;q=0.5, *;q=0.1", "br")
  check not acceptsEncodingToken("", "br")
  check not acceptsEncodingToken("deflate", "br")
  check not acceptsEncodingToken("br;q=0", "br")
  check not acceptsEncodingToken("br;q=0, *;q=1", "br")
  check not acceptsEncodingToken("gzip;q=0, *;q=0", "gzip")

test "precompressed_br_preferred":
  let dir = getTempDir() / "pp_pre_1"
  writePreFixtures(dir)
  let client = newHttpClient()
  let server = newHttpServer(client.getLoop())
  server.handler = proc(req: HttpRequest, res: HttpResponse) {.gcsafe.} =
    {.gcsafe.}:
      discard res.serveStatic(req, "/s", dir, precompressed = true)
  server.listen("127.0.0.1", 20017)
  let r = client.get("http://127.0.0.1:20017/s/app.js",
    [("Accept-Encoding", "gzip, br")])
  check r.getStatusCode() == Http200
  check r.getHeaderValue("content-encoding") == "br"
  check r.getHeaderValue("content-type").contains("javascript")
  check r.getHeaderValue("vary") == "Accept-Encoding"
  check r.getBodyString() == readFile(dir / "app.js.br")
  server.close()
  client.close()

test "precompressed_gzip_fallback_and_identity":
  let dir = getTempDir() / "pp_pre_2"
  writePreFixtures(dir)
  let client = newHttpClient()
  let server = newHttpServer(client.getLoop())
  server.handler = proc(req: HttpRequest, res: HttpResponse) {.gcsafe.} =
    {.gcsafe.}:
      discard res.serveStatic(req, "/s", dir, precompressed = true)
  server.listen("127.0.0.1", 20018)
  let g = client.get("http://127.0.0.1:20018/s/app.js",
    [("Accept-Encoding", "br;q=0, gzip")])
  check g.getHeaderValue("content-encoding") == "gzip"
  check g.getBodyString() == readFile(dir / "app.js.gz")
  let ident = client.get("http://127.0.0.1:20018/s/app.js")
  check ident.getHeaderValue("content-encoding") == ""
  check ident.getBodyString() == PreBody
  server.close()
  client.close()

test "precompressed_range_falls_back_to_identity":
  let dir = getTempDir() / "pp_pre_3"
  writePreFixtures(dir)
  let client = newHttpClient()
  let server = newHttpServer(client.getLoop())
  server.handler = proc(req: HttpRequest, res: HttpResponse) {.gcsafe.} =
    {.gcsafe.}:
      discard res.serveStatic(req, "/s", dir, precompressed = true)
  server.listen("127.0.0.1", 20019)
  let r = client.get("http://127.0.0.1:20019/s/app.js",
    [("Accept-Encoding", "br"), ("Range", "bytes=0-3")])
  check r.getStatusCode() == Http206
  check r.getHeaderValue("content-encoding") == ""
  check r.getBodyString() == PreBody[0 .. 3]
  server.close()
  client.close()

test "precompressed_etag_304":
  let dir = getTempDir() / "pp_pre_4"
  writePreFixtures(dir)
  let client = newHttpClient()
  let server = newHttpServer(client.getLoop())
  server.handler = proc(req: HttpRequest, res: HttpResponse) {.gcsafe.} =
    {.gcsafe.}:
      discard res.serveStatic(req, "/s", dir, precompressed = true)
  server.listen("127.0.0.1", 20020)
  let a = client.get("http://127.0.0.1:20020/s/app.js",
    [("Accept-Encoding", "br")])
  check a.getStatusCode() == Http200
  let etag = a.getHeaderValue("etag")
  check etag.len > 0
  let b = client.get("http://127.0.0.1:20020/s/app.js",
    [("Accept-Encoding", "br"), ("If-None-Match", etag)])
  check b.getStatusCode() == Http304
  server.close()
  client.close()

test "precompressed_client_auto_decode_end_to_end":
  let dir = getTempDir() / "pp_pre_5"
  writePreFixtures(dir)
  let client = newHttpClient(autoDecompress = true)
  let server = newHttpServer(client.getLoop())
  server.handler = proc(req: HttpRequest, res: HttpResponse) {.gcsafe.} =
    {.gcsafe.}:
      discard res.serveStatic(req, "/s", dir, precompressed = true)
  server.listen("127.0.0.1", 20021)
  let r = client.get("http://127.0.0.1:20021/s/app.js")
  check r.getHeaderValue("content-encoding") == "br"
  check r.getBodyString() == PreBody
  server.close()
  client.close()

test "servefile_precompressed_flag":
  let dir = getTempDir() / "pp_pre_6"
  writePreFixtures(dir)
  let client = newHttpClient()
  let server = newHttpServer(client.getLoop())
  server.handler = proc(req: HttpRequest, res: HttpResponse) {.gcsafe.} =
    {.gcsafe.}:
      discard res.serveFile(req, dir / "app.js", precompressed = true)
  server.listen("127.0.0.1", 20022)
  let r = client.get("http://127.0.0.1:20022/any",
    [("Accept-Encoding", "gzip")])
  check r.getHeaderValue("content-encoding") == "gzip"
  check r.getBodyString() == readFile(dir / "app.js.gz")
  server.close()
  client.close()

# ── CONNECT tunnel ─────────────────────────────────────────────────────────

test "parse_connect_authority_units":
  check parseConnectAuthority("example.com:443") == ("example.com", 443, true)
  check parseConnectAuthority("127.0.0.1:8080") == ("127.0.0.1", 8080, true)
  check parseConnectAuthority("[::1]:443") == ("::1", 443, true)
  check parseConnectAuthority("example.com:1") == ("example.com", 1, true)
  check parseConnectAuthority("example.com:65535") ==
    ("example.com", 65535, true)
  check parseConnectAuthority("noport") == ("", 0, false)
  check parseConnectAuthority(":80") == ("", 0, false)
  check parseConnectAuthority("host:abc") == ("", 0, false)
  check parseConnectAuthority("host:") == ("", 0, false)
  check parseConnectAuthority("host:0") == ("", 0, false)
  check parseConnectAuthority("host:99999") == ("", 0, false)
  check parseConnectAuthority("[::1]") == ("", 0, false)

test "connect_tunnel_echo":
  let loop = newLoop()
  let echoSrv = newTcpServer(loop,
    onAccept = proc(conn: Connection) = discard,
    onData = proc(conn: Connection, data: openArray[byte]) =
      discard conn.send(data)
    ,
    onClose = proc(conn: Connection) = discard,
  )
  echoSrv.listen("127.0.0.1", 20030)
  let server = newHttpServer(loop)
  server.handler = proc(req: HttpRequest, res: HttpResponse) {.gcsafe.} =
    {.gcsafe.}:
      if req.httpMethod == HttpMethod.HttpConnect:
        let (host, port, ok) = parseConnectAuthority($req.getPath())
        if not ok:
          res.sendError(Http400, "bad CONNECT target")
        else:
          discard res.startConnectTunnel(host, port)
      else:
        res.sendError(Http405, "use CONNECT")
  server.listen("127.0.0.1", 20031)
  var received = ""
  var sentPing = false
  loop.connect("127.0.0.1", 20031,
    onConnect = proc(conn: Connection) =
      discard conn.send("CONNECT 127.0.0.1:20030 HTTP/1.1\r\n" &
        "Host: 127.0.0.1:20030\r\n\r\n"),
    onData = proc(conn: Connection, data: openArray[byte]) =
      {.gcsafe.}:
        for b in data:
          received.add(char(b))
        if not sentPing and
           received.find("200 Connection Established") >= 0:
          sentPing = true
          discard conn.send("ping-tunnel")
        elif sentPing and "ping-tunnel" in received:
          conn.close(),
    onClose = proc(conn: Connection) =
      {.gcsafe.}:
        loop.stop()
  )
  discard loop.addTimer(8000) do (id: int):
    server.close()
    echoSrv.close()
    loop.stop()
  loop.run()
  loop.close()
  check "200 Connection Established" in received
  check "ping-tunnel" in received

test "connect_bad_target_is_400":
  let loop = newLoop()
  let server = newHttpServer(loop)
  server.handler = proc(req: HttpRequest, res: HttpResponse) {.gcsafe.} =
    {.gcsafe.}:
      if req.httpMethod == HttpMethod.HttpConnect:
        let (host, port, ok) = parseConnectAuthority($req.getPath())
        if not ok:
          res.sendError(Http400, "bad CONNECT target")
        else:
          discard res.startConnectTunnel(host, port)
      else:
        res.sendError(Http405, "use CONNECT")
  server.listen("127.0.0.1", 20032)
  var received = ""
  loop.connect("127.0.0.1", 20032,
    onConnect = proc(conn: Connection) =
      discard conn.send("CONNECT not-a-target HTTP/1.1\r\n" &
        "Host: x\r\nConnection: close\r\n\r\n"),
    onData = proc(conn: Connection, data: openArray[byte]) =
      {.gcsafe.}:
        for b in data:
          received.add(char(b)),
    onClose = proc(conn: Connection) =
      {.gcsafe.}:
        loop.stop()
  )
  discard loop.addTimer(8000) do (id: int):
    server.close()
    loop.stop()
  loop.run()
  loop.close()
  check received.startsWith("HTTP/1.1 400")
