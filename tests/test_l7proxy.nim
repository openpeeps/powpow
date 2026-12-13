## L7 reverse proxy tests: forwarding, LB, health, headers, CONNECT, drain.
##
## End-to-end tests host backends + proxy on the sync HttpClient's own loop
## (see `getLoop`): each blocking `hc.get/post` pumps every server while the
## request is in flight. One CONNECT test drives its own loop with a raw
## TCP client instead.

import ../src/powpow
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
