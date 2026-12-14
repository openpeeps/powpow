## L7 reverse proxy tests: forwarding, LB, health, headers, CONNECT, drain.
##
## End-to-end tests host backends + proxy on the sync HttpClient's own loop
## (see `getLoop`): each blocking `hc.get/post` pumps every server while the
## request is in flight. One CONNECT test drives its own loop with a raw
## TCP client instead.

import ../src/powpow
import ../src/powpow/ws
import ../examples/devcert
import std/httpcore except HttpMethod
import std/[unittest, strutils, os]

type
  BackendCtx = ref object
    hits: int
    healthHits: int
    lastPath: string
    lastXff: string
    lastHost: string
    lastVia: string
    lastMethod: string
    lastCustom: string
    failAll: bool

proc backendHandler(tag: string, ctx: BackendCtx): OnRequestCallback =
  result = proc(req: HttpRequest, res: HttpResponse) {.gcsafe.} =
    if $req.getPath() == "/healthz":
      inc ctx.healthHits
      res.status(Http200)
      res.send("ok")
      return
    inc ctx.hits
    ctx.lastPath = $req.getUrl()
    ctx.lastMethod = $req.getMethod()
    ctx.lastXff = $req.getHeaderValue("x-forwarded-for")
    ctx.lastHost = $req.getHeaderValue("host")
    ctx.lastVia = $req.getHeaderValue("via")
    ctx.lastCustom = $req.getHeaderValue("x-route")
    if ctx.failAll:
      res.status(Http500)
      res.send("sick:" & tag)
    else:
      res.status(Http200)
      res.send(tag & ":" & $req.getMethod() & " " & $req.getUrl() &
        " b=" & cast[string](req.getBody()))

proc newBackend(loop: Loop, port: int, tag: string,
                ctx: BackendCtx): HttpServer =
  result = newHttpServer(loop)
  result.handler = backendHandler(tag, ctx)
  result.listen("127.0.0.1", port)

test "l7_round_robin_and_forwarding":
  let hc = newHttpClient()
  let loop = hc.getLoop()
  let ctxA = BackendCtx()
  let ctxB = BackendCtx()
  let srvA = newBackend(loop, 19932, "A", ctxA)
  let srvB = newBackend(loop, 19933, "B", ctxB)
  let proxy = newReverseProxy(loop)
  proxy.addUpstream("127.0.0.1", 19932)
  proxy.addUpstream("127.0.0.1", 19933)
  proxy.listen("127.0.0.1", 19931)
  for i in 0 ..< 4:
    let r = hc.get("http://127.0.0.1:19931/hello?q=1")
    check r.getStatusCode() == Http200
    check r.getBodyString().contains("/hello?q=1")
  check ctxA.hits == 2
  check ctxB.hits == 2
  check ctxA.lastMethod == "GET"
  check ctxA.lastPath == "/hello?q=1"
  proxy.stop()
  srvA.close()
  srvB.close()
  hc.close()

test "l7_weighted_round_robin_counts":
  let hc = newHttpClient()
  let loop = hc.getLoop()
  let ctxA = BackendCtx()
  let ctxB = BackendCtx()
  let srvA = newBackend(loop, 19932, "A", ctxA)
  let srvB = newBackend(loop, 19933, "B", ctxB)
  let proxy = newReverseProxy(loop)
  proxy.addUpstream("127.0.0.1", 19932, weight = 2)
  proxy.addUpstream("127.0.0.1", 19933, weight = 1)
  proxy.listen("127.0.0.1", 19931)
  for i in 0 ..< 6:
    discard hc.get("http://127.0.0.1:19931/w")
  check ctxA.hits == 4
  check ctxB.hits == 2
  proxy.stop()
  srvA.close()
  srvB.close()
  hc.close()

test "l7_post_body_and_headers":
  let hc = newHttpClient()
  let loop = hc.getLoop()
  let ctxA = BackendCtx()
  let srvA = newBackend(loop, 19932, "A", ctxA)
  let proxy = newReverseProxy(loop)
  proxy.addUpstream("127.0.0.1", 19932)
  proxy.setVia("1.1 testproxy")
  proxy.listen("127.0.0.1", 19931)
  let r = hc.post("http://127.0.0.1:19931/submit",
                  "payload-xyz", [("X-Custom", "yes")])
  check r.getStatusCode() == Http200
  check r.getBodyString() == "A:POST /submit b=payload-xyz"
  check ctxA.lastXff.contains("127.0.0.1")
  check ctxA.lastHost == "127.0.0.1:19932"
  check ctxA.lastVia == "1.1 testproxy"
  proxy.stop()
  srvA.close()
  hc.close()

test "l7_upstream_500_forwarded_not_generated":
  let hc = newHttpClient()
  let loop = hc.getLoop()
  let ctxA = BackendCtx(failAll: true)
  let srvA = newBackend(loop, 19932, "A", ctxA)
  let proxy = newReverseProxy(loop)
  proxy.addUpstream("127.0.0.1", 19932)
  proxy.setHealthPolicy(100, 60_000)  # never mark down in this test
  proxy.listen("127.0.0.1", 19931)
  let r = hc.get("http://127.0.0.1:19931/boom")
  check r.getStatusCode() == Http500
  check r.getBodyString() == "sick:A"
  proxy.stop()
  srvA.close()
  hc.close()

test "l7_dead_upstream_502_then_503":
  let hc = newHttpClient()
  let loop = hc.getLoop()
  let proxy = newReverseProxy(loop)
  proxy.addUpstream("127.0.0.1", 19939)  # nothing listens: refused
  proxy.setHealthPolicy(1, 60_000)
  proxy.listen("127.0.0.1", 19931)
  check hc.get("http://127.0.0.1:19931/x").getStatusCode() == Http502
  # One failure with maxFails=1 downs the only upstream: 503 afterwards.
  check hc.get("http://127.0.0.1:19931/x").getStatusCode() == Http503
  check proxy.rejected == 1
  proxy.stop()
  hc.close()

test "l7_passive_down_then_active_recovery":
  let hc = newHttpClient()
  let loop = hc.getLoop()
  let ctxH = BackendCtx(failAll: true)
  let srvH = newBackend(loop, 19938, "H", ctxH)
  let proxy = newReverseProxy(loop)
  proxy.addUpstream("127.0.0.1", 19938)
  proxy.setHealthPolicy(2, 60_000)
  proxy.listen("127.0.0.1", 19937)
  check hc.get("http://127.0.0.1:19937/app").getStatusCode() == Http500
  check hc.get("http://127.0.0.1:19937/app").getStatusCode() == Http500
  check hc.get("http://127.0.0.1:19937/app").getStatusCode() == Http503
  # /healthz is healthy: arm active checks, pump, expect recovery to 500s.
  proxy.setActiveHealth("/healthz", 50)
  for i in 0 ..< 30:
    loop.poll(10)
  check ctxH.healthHits >= 1
  check hc.get("http://127.0.0.1:19937/app").getStatusCode() == Http500
  proxy.stop()
  srvH.close()
  hc.close()

test "l7_pick_least_conn_down_and_half_open":
  # White-box LB (no I/O): distribution, down-skip, half-open probe.
  let px = newReverseProxy()
  px.addUpstream("127.0.0.1", 19932)
  px.addUpstream("127.0.0.1", 19933)
  px.setLB(LbLeastConn)
  px.setHealthPolicy(1, 60_000)
  let nowMs = monoMs()
  px.upstreams[0].inflight = 2
  check px.pickUpstream(nowMs) == 1
  px.upstreams[1].inflight = 0
  # Mark 1 down: picks must skip it.
  px.upstreams[1].alive = false
  px.upstreams[1].cooldownUntilMs = nowMs + 60_000
  check px.pickUpstream(nowMs) == 0
  # Expired cooldown: half-open probe, exactly once.
  px.upstreams[1].cooldownUntilMs = nowMs - 1
  check px.pickUpstream(nowMs) == 1
  check px.upstreams[1].probing == true
  check px.pickUpstream(nowMs) == 0  # probing: not eligible
  px.settleUpstream(1, Http200)
  check px.upstreams[1].alive == true
  check px.upstreams[1].probing == false
  px.stop()

test "l7_pick_round_robin_weights":
  let px = newReverseProxy()
  px.addUpstream("127.0.0.1", 19932, weight = 2)
  px.addUpstream("127.0.0.1", 19933, weight = 1)
  let nowMs = monoMs()
  var got = [0, 0]
  for i in 0 ..< 6:
    let ui = px.pickUpstream(nowMs)
    inc got[ui]
    px.settleUpstream(ui, Http200)
  check got == [4, 2]
  px.stop()

test "l7_connect_tunnel":
  # CONNECT hijacks into a raw TCP tunnel to the LB upstream (echo server).
  let loop = newLoop()
  var echoSrv = newTcpServer(loop,
    onAccept = proc(conn: Connection) = discard,
    onData = proc(conn: Connection, data: openArray[byte]) =
      discard conn.send(data))
  echoSrv.listen("127.0.0.1", 19934)
  let proxy = newReverseProxy(loop)
  proxy.addUpstream("127.0.0.1", 19934)
  proxy.listen("127.0.0.1", 19936)
  var stage = 0
  var buf: seq[byte] = @[]
  var done = false
  loop.connect("127.0.0.1", 19936,
    onConnect = proc(conn: Connection) =
      discard conn.send("CONNECT anything HTTP/1.1\r\nHost: x\r\n\r\n"),
    onData = proc(conn: Connection, data: openArray[byte]) =
      buf.add(@data)
      if stage == 0 and cast[string](buf).contains("\r\n\r\n"):
        doAssert cast[string](buf).startsWith("HTTP/1.1 200"),
          "expected 200, got: " & cast[string](buf)
        stage = 1
        buf.setLen(0)
        discard conn.send("ping-tunnel")
      elif stage == 1 and cast[string](buf).contains("ping-tunnel"):
        done = true
        conn.close()
        proxy.stop()
        loop.stop()
  )
  discard loop.addTimer(5000) do (id: int):
    loop.stop()
  loop.run()
  check done == true
  check stage == 1
  loop.close()

test "l7_drain_idle_fires":
  let hc = newHttpClient()
  let loop = hc.getLoop()
  let ctxA = BackendCtx()
  let srvA = newBackend(loop, 19932, "A", ctxA)
  let proxy = newReverseProxy(loop)
  proxy.addUpstream("127.0.0.1", 19932)
  proxy.listen("127.0.0.1", 19931)
  check hc.get("http://127.0.0.1:19931/ok").getStatusCode() == Http200
  var drained = false
  proxy.drain(2000, proc() {.closure, gcsafe.} =
    {.gcsafe.}:
      drained = true
      loop.stop()
  )
  if not drained:
    # In-flight sessions settle through the loop; an already-idle server
    # fires synchronously above and there is nothing to pump.
    loop.run()
  check drained == true
  proxy.stop()
  srvA.close()
  hc.close()

test "l7_route_prefix_rewrite_and_header_rules":
  let hc = newHttpClient()
  let loop = hc.getLoop()
  let ctxA = BackendCtx()
  let ctxB = BackendCtx()
  let srvA = newBackend(loop, 19942, "A", ctxA)
  let srvB = newBackend(loop, 19943, "B", ctxB)
  let proxy = newReverseProxy(loop)
  proxy.addUpstream("127.0.0.1", 19943)  # default pool -> B
  let api = newProxyRoute("api", pathPrefix = "/api/")
  api.addUpstream("127.0.0.1", 19942)
  api.setRewrite(stripPrefix = "/api")
  api.headerUpSet("X-Route", "r1")
  api.headerDownSet("X-Proxy-Mine", "yes")
  proxy.addRoute(api)
  proxy.listen("127.0.0.1", 19941)
  let r = hc.get("http://127.0.0.1:19941/api/hello?q=1")
  check r.getStatusCode() == Http200
  check r.getBodyString().contains("A:GET /hello?q=1")
  check ctxA.lastPath == "/hello?q=1"
  check ctxA.lastCustom == "r1"
  check r.getHeaders()["X-Proxy-Mine"] == "yes"
  check ctxB.hits == 0
  discard hc.get("http://127.0.0.1:19941/other")
  check ctxB.hits == 1
  proxy.stop()
  srvA.close()
  srvB.close()
  hc.close()

test "l7_route_host_and_header_condition":
  # Host-exact route wins for api.test; header-conditioned route for tenants.
  # All-raw on one loop (a second loop would starve the proxy's loop).
  let loop = newLoop()
  let ctxA = BackendCtx()
  let ctxB = BackendCtx()
  let ctxC = BackendCtx()
  let srvA = newBackend(loop, 19956, "A", ctxA)
  let srvB = newBackend(loop, 19957, "B", ctxB)
  let srvC = newBackend(loop, 19960, "C", ctxC)
  let proxy = newReverseProxy(loop)
  proxy.addUpstream("127.0.0.1", 19957)  # default -> B
  let hostR = newProxyRoute("host", hostExact = "api.test")
  hostR.addUpstream("127.0.0.1", 19956)
  proxy.addRoute(hostR)
  let tenant = newProxyRoute("tenant", headerName = "X-Tenant",
                             headerValue = "acme")
  tenant.addUpstream("127.0.0.1", 19960)
  proxy.addRoute(tenant)
  proxy.listen("127.0.0.1", 19955)
  proc rawGet(host: string, tenantHdr = ""): string =
    var body = ""
    var req = "GET /things HTTP/1.1\r\nHost: " & host & "\r\n"
    if tenantHdr.len > 0:
      req.add("X-Tenant: " & tenantHdr & "\r\n")
    req.add("Connection: close\r\n\r\n")
    let captured = req
    loop.connect("127.0.0.1", 19955,
      onConnect = proc(conn: Connection) =
        discard conn.send(captured),
      onData = proc(conn: Connection, data: openArray[byte]) =
        body.add(cast[string](@data)),
      onClose = proc(conn: Connection) =
        loop.stop())
    discard loop.addTimer(5000) do (id: int):
      loop.stop()
    loop.run()
    body
  check rawGet("api.test").contains("A:GET /things")
  check rawGet("other.test", "acme").contains("C:GET /things")
  check rawGet("other.test").contains("B:GET /things")
  proxy.stop()
  srvA.close()
  srvB.close()
  srvC.close()
  loop.close()

test "l7_nginx_retry_next_upstream":
  # A always 500s; with 2 attempts the proxy must fail over to B.
  let hc = newHttpClient()
  let loop = hc.getLoop()
  let ctxA = BackendCtx(failAll: true)
  let ctxB = BackendCtx()
  let srvA = newBackend(loop, 19945, "A", ctxA)
  let srvB = newBackend(loop, 19946, "B", ctxB)
  let proxy = newReverseProxy(loop)
  let route = newProxyRoute("retry")
  route.addUpstream("127.0.0.1", 19945)
  route.addUpstream("127.0.0.1", 19946)
  route.setRetryPolicy(2, {R500, R502, R503, R504, RTransport, RTimeout})
  proxy.addRoute(route)
  proxy.listen("127.0.0.1", 19944)
  let r = hc.get("http://127.0.0.1:19944/flaky")
  check r.getStatusCode() == Http200
  check r.getBodyString().startsWith("B:")
  check ctxA.hits == 1
  check ctxB.hits == 1
  proxy.stop()
  srvA.close()
  srvB.close()
  hc.close()

test "l7_before_after_hooks_and_access_log":
  let hc = newHttpClient()
  let loop = hc.getLoop()
  let ctxA = BackendCtx()
  let srvA = newBackend(loop, 19948, "A", ctxA)
  let proxy = newReverseProxy(loop)
  proxy.addUpstream("127.0.0.1", 19948)
  proxy.setBeforeAll(
    proc(req: HttpRequest, res: HttpResponse,
         route: ProxyRoute): ProxyVerdict {.closure, gcsafe.} =
      if $req.getPath() == "/blocked":
        res.status(Http403)
        res.send("blocked by hook")
        return ProxyResponded
      ProxyContinue)
  let route = newProxyRoute("hooked", pathPrefix = "/")
  route.addUpstream("127.0.0.1", 19948)
  route.setAfter(
    proc(req: HttpRequest, res: HttpResponse, route: ProxyRoute,
         code: HttpCode) {.closure, gcsafe.} =
      discard res.header("X-After", "1"))
  proxy.addRoute(route)
  var logs: seq[ProxyLogEntry] = @[]
  proxy.setAccessLog(
    proc(e: ProxyLogEntry) {.closure, gcsafe.} =
      {.gcsafe.}:
        logs.add(e))
  proxy.listen("127.0.0.1", 19947)
  let b = hc.get("http://127.0.0.1:19947/blocked")
  check b.getStatusCode() == Http403
  check ctxA.hits == 0
  let ok = hc.get("http://127.0.0.1:19947/ok")
  check ok.getStatusCode() == Http200
  check ok.getHeaders()["X-After"] == "1"
  check logs.len == 2
  check logs[1].routeName == "hooked"
  check logs[1].code == 200
  proxy.stop()
  srvA.close()
  hc.close()

test "l7_redirect_route":
  let hc = newHttpClient()
  let loop = hc.getLoop()
  let proxy = newReverseProxy(loop)
  let route = newProxyRoute("old", pathPrefix = "/old/")
  route.setRewrite(stripPrefix = "/old")
  route.setRedirect(301, "/new")
  proxy.addRoute(route)
  proxy.listen("127.0.0.1", 19949)
  let r = hc.get("http://127.0.0.1:19949/old/abc?q=1")
  check r.getStatusCode() == Http301
  check r.getHeaders()["Location"] == "/new/abc?q=1"
  proxy.stop()
  hc.close()

test "l7_iphash_sticky_whitebox":
  let px = newReverseProxy()
  px.addUpstream("127.0.0.1", 19932)
  px.addUpstream("127.0.0.1", 19933)
  px.setLB(LbIpHash)
  let nowMs = monoMs()
  let first = px.pickUpstreamForIp("10.0.0.7", nowMs)
  for i in 0 ..< 8:
    check px.pickUpstreamForIp("10.0.0.7", nowMs) == first
    px.settleUpstream(first, Http200)
  # Down the pinned upstream: traffic must move to the survivor.
  px.upstreams[first].alive = false
  px.upstreams[first].cooldownUntilMs = nowMs + 60_000
  check px.pickUpstreamForIp("10.0.0.7", nowMs) == 1 - first
  px.stop()

test "l7_ws_passthrough_echo":
  let loop = newLoop()
  let wss = newWsServer(loop)
  wss.onMessage do (ws: WsConnection, kind: WsFrameKind,
                    data: openArray[byte]):
    if kind == wsText:
      ws.sendText(cast[string](@data))
  wss.listen("127.0.0.1", 19961)
  let proxy = newReverseProxy(loop)
  proxy.addUpstream("127.0.0.1", 19961)
  proxy.listen("127.0.0.1", 19962)
  var echoed = ""
  discard loop.addTimer(10) do (id: int):
    let ws = connectWs(loop, "127.0.0.1", 19962, "/",
      onOpen = proc(ws: WsConnection) =
        ws.sendText("via-proxy"),
      onMessage = proc(ws: WsConnection, kind: WsFrameKind,
                       data: openArray[byte]) =
        if kind == wsText:
          echoed = cast[string](@data)
          ws.closeWs(1000, "done"),
      onClose = proc(ws: WsConnection, code: int, reason: string) =
        loop.stop(),
      onError = proc(ws: WsConnection, err: string) =
        loop.stop())
    check ws != nil
  discard loop.addTimer(15_000) do (id: int):
    loop.stop()
  loop.run()
  check echoed == "via-proxy"
  proxy.stop()
  wss.close()
  loop.close()

when not defined(windows):
  test "l7_frontend_tls_termination":
    let (cert, key) = writeDevCert("powpow-l7proxy-test")
    let hc = newHttpClient(newClientTlsContext(verifyPeer = false))
    let loop = hc.getLoop()
    let ctxA = BackendCtx()
    let srvA = newBackend(loop, 19963, "A", ctxA)
    let proxy = newReverseProxy(loop)
    proxy.addUpstream("127.0.0.1", 19963)
    proxy.setFrontendTls(cert, key)
    proxy.listen("127.0.0.1", 19964)
    let r = hc.get("https://127.0.0.1:19964/hello")
    check r.getStatusCode() == Http200
    check r.getBodyString().startsWith("A:")
    proxy.stop()
    srvA.close()
    hc.close()

  test "l7_upstream_tls_reencryption":
    let (cert, key) = writeDevCert("powpow-l7proxy-test")
    let hc = newHttpClient()
    let loop = hc.getLoop()
    let ctxA = BackendCtx()
    let srvA = newHttpServer(loop)
    srvA.sslCtx = newServerTlsContext(cert, key)
    srvA.handler = backendHandler("A", ctxA)
    srvA.listen("127.0.0.1", 19965)
    let proxy = newReverseProxy(loop)
    proxy.setUpstreamTlsContext(newClientTlsContext(verifyPeer = false))
    proxy.addUpstream("127.0.0.1", 19965, tls = true)
    proxy.listen("127.0.0.1", 19966)
    let r = hc.get("http://127.0.0.1:19966/hello")
    check r.getStatusCode() == Http200
    check r.getBodyString().startsWith("A:")
    proxy.stop()
    srvA.close()
    hc.close()
