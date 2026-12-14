# A high-performance, event notification library for Nim.
#
# (c) 2026 George Lemon | MIT License
#          Made by Humans from OpenPeeps
#          https://github.com/openpeeps/powpow

## powpow/proto/httpreverseproxy.nim — HTTP (L7) reverse proxy.
##
## A `HttpReverseProxy` owns (or borrows) a `Loop`, fronts it with an
## `HttpServer`, and forwards each request to a pool of HTTP/1.1 upstreams
## over reused keep-alive connections (`net/httpclient` pool). Nothing here
## blocks the loop: the frontend uses the async handler (the request parks
## with `asyncPending` until the upstream settles, with the server's stale
## guards applying), and upstream I/O rides `requestImpl` callbacks.
##
## ```nim
## import powpow/proto/httpreverseproxy
##
## let proxy = newReverseProxy("127.0.0.1", 9001)
## proxy.addUpstream("127.0.0.1", 9002)
## proxy.addUpstream("127.0.0.1", 9003)
## proxy.setLB(LbLeastConn)
## proxy.listen("0.0.0.0", 9020)
## proxy.run()  # blocks: loop.run()
## ```
##
## Semantics (v1):
## - Bodies are buffered in both directions, bounded by caps: the frontend
##   `HttpServer` bounds the client body (`maxBodySize`), the upstream
##   client bounds the response (`setMaxBodySize`, default 64 MiB). Requests
##   whose bodies spill to server temp files/streamers are rejected with 413
##   (proxying spooled bodies is future work); responses stream only in the
##   sense that they are bounded — a true streaming response path (needing an
##   on-headers hook in `net/httpclient`) is future work too.
## - `Host` is always the upstream authority (virtual-host preservation is
##   future work); hop-by-hop headers are stripped both ways, `X-Forwarded-*`
##   is appended, `Via` is opt-in.
## - `CONNECT` tunnels raw TCP to the load-balanced upstream (reverse-proxy
##   role: the target comes from LB, never from the client request, so the
##   proxy cannot be abused as an open relay).
## - Health: passive consecutive-failure counting with cooldown + half-open
##   probe, plus optional active `GET <healthPath>` checks. No retries: one
##   upstream attempt per client request (a stale pooled connection gets the
##   client's own transparent `retryFresh` inside `requestImpl`).
## - HTTPS upstreams need `setTlsContext` (SNI follows the upstream host).

import std/[tables, strutils, asyncdispatch]
import std/httpcore except HttpMethod
import ../loop
import ../types
import ../net/tcp
import ../net/common
import ../net/tls
import ./http
import ./httpserver
import ./httpclient

export Port
export loop
export tcp
export types

# ── Types ────────────────────────────────────────────────────────────────────

type
  LbPolicy* = enum
    LbRoundRobin,   ## Smooth weighted round-robin (nginx-style).
    LbLeastConn     ## Fewest in-flight proxied requests; ties favor rotation.

  Upstream* = object
    host*: string
    port*: int
    tls*: bool
    weight*: int
    alive*: bool
    consecFails*: int
    inflight*: int
    cooldownUntilMs*: int64
    probing*: bool      ## Half-open probe in flight (not picked for new work).
    healthBusy*: bool   ## Active check in flight (not re-armed meanwhile).

  HttpReverseProxy* = ref object
    loop: Loop
    server: HttpServer
    client: HttpClient
    upstreams*: seq[Upstream]
      ## Configured origins (observable LB/health state; mutated only by the
      ## proxy on its loop thread).
    wcurrent: seq[int]    ## Smooth-WRR cursors, parallel to `upstreams`.
    rrCursor: int
    lb*: LbPolicy
    maxFails*: int
    cooldownMs*: int64
    totalTimeoutMs*: int
    viaValue*: string
    healthPath*: string
    healthIntervalMs*: int
    healthTimer: TimerId
    ownsLoop*: bool
    closed: bool
    forwarded*: int64
    failed*: int64
    rejected*: int64

const
  DefaultProxyMaxFails* = 3
  DefaultProxyCooldownMs* = 30_000
  DefaultProxyTimeoutMs* = 30_000
  DefaultProxyMaxBody* = 64 * 1024 * 1024

  HopByHopReq = ["connection", "keep-alive", "proxy-authenticate",
    "proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade",
    "host", "content-length", "expect"]
    ## Stripped from client→upstream. `host`/`content-length`/`connection`
    ## are set by `net/httpclient` itself from the URL/body/policy; forwarding
    ## the client's copies would duplicate or desync them.

  HopByHopRes = ["connection", "keep-alive", "proxy-authenticate",
    "proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade",
    "date", "content-length"]
    ## Stripped from upstream→client. `sendResponse` emits `Date`,
    ## `Content-Length` and `Connection` itself.

# ── Internal: health accounting ───────────────────────────────────────────────

proc recordSuccess(px: HttpReverseProxy, ui: int) =
  px.upstreams[ui].consecFails = 0
  px.upstreams[ui].alive = true
  px.upstreams[ui].probing = false

proc recordFail(px: HttpReverseProxy, ui: int, nowMs: int64) =
  let u = addr px.upstreams[ui]
  inc u.consecFails
  u.probing = false
  if u.consecFails >= max(px.maxFails, 1):
    u.alive = false
    u.cooldownUntilMs = nowMs + px.cooldownMs

proc settleInflight(px: HttpReverseProxy, ui: int) =
  if px.upstreams[ui].inflight > 0:
    dec px.upstreams[ui].inflight

# ── Internal: picking ────────────────────────────────────────────────────────

proc eligible(px: HttpReverseProxy, i: int, nowMs: int64): bool {.inline.} =
  ## Up for LB: alive, or down-but-due for a single half-open probe.
  px.upstreams[i].alive or (not px.upstreams[i].probing and
    nowMs >= px.upstreams[i].cooldownUntilMs and px.upstreams[i].cooldownUntilMs > 0)

proc pickUpstream*(px: HttpReverseProxy, nowMs: int64): int =
  ## Index of the upstream to use, or -1 when none is eligible. Honours
  ## `px.lb`; marks half-open probes (`probing`) and bumps `inflight`.
  ## Exported for white-box unit tests (no I/O).
  var total = 0
  var count = 0
  for i in 0 ..< px.upstreams.len:
    if px.eligible(i, nowMs):
      total += max(px.upstreams[i].weight, 1)
      inc count
  if count == 0:
    return -1
  var best = -1
  case px.lb
  of LbRoundRobin:
    for i in 0 ..< px.upstreams.len:
      if not px.eligible(i, nowMs): continue
      px.wcurrent[i] += max(px.upstreams[i].weight, 1)
      if best < 0 or px.wcurrent[i] > px.wcurrent[best]:
        best = i
    px.wcurrent[best] -= total
  of LbLeastConn:
    var bestLoad = high(int)
    for k in 0 ..< px.upstreams.len:
      let i = (px.rrCursor + k) mod px.upstreams.len
      if not px.eligible(i, nowMs): continue
      if px.upstreams[i].inflight < bestLoad:
        bestLoad = px.upstreams[i].inflight
        best = i
    px.rrCursor = (best + 1) mod px.upstreams.len
  if not px.upstreams[best].alive:
    px.upstreams[best].probing = true
  inc px.upstreams[best].inflight
  best

proc settleUpstream*(px: HttpReverseProxy, ui: int, code: HttpCode) =
  ## Settle a completed upstream response: health by status, inflight--.
  ## Exported for white-box unit tests (no I/O).
  px.settleInflight(ui)
  if code.int >= 500:
    inc px.failed
    px.recordFail(ui, monoMs())
  else:
    inc px.forwarded
    px.recordSuccess(ui)

proc settleUpstreamErr*(px: HttpReverseProxy, ui: int) =
  ## Settle a transport/timeout failure: counts against health, inflight--.
  ## Exported for white-box unit tests (no I/O).
  px.settleInflight(ui)
  inc px.failed
  px.recordFail(ui, monoMs())

proc settleUpstreamAbort*(px: HttpReverseProxy, ui: int) =
  ## Settle when the client went away mid-flight: inflight--, probe released,
  ## no health change (never punish an upstream for client behavior).
  ## White-box tested.
  px.settleInflight(ui)
  px.upstreams[ui].probing = false

# ── Internal: header forwarding ──────────────────────────────────────────────

proc isHopByHop(name: string, extra: openArray[string]): bool =
  for h in HopByHopReq:
    if cmpIgnoreCase(name, h) == 0: return true
  for h in extra:
    if cmpIgnoreCase(name, h) == 0: return true
  false

proc connectionTokens(h: HttpHeaders): seq[string] =
  ## Extra hop-by-hop header names listed in `Connection:` (RFC 9110 §7.6.1).
  for k, v in h.pairs():
    if cmpIgnoreCase(k, "connection") == 0:
      for tok in v.split(','):
        let t = tok.strip()
        if t.len > 0: result.add(t)

proc clientIpOf(req: HttpRequest): string {.inline.} =
  req.getClientIp()

# ── Internal: CONNECT tunnel ─────────────────────────────────────────────────

type
  TunnelPair = ref object
    client: Connection
    upstream: Connection
    pending: seq[byte]

proc teardownTunnel(px: HttpReverseProxy, p: TunnelPair) =
  if p.upstream != nil and p.upstream.state != Closed:
    p.upstream.close()
  if p.client != nil and p.client.state != Closed:
    p.client.close()

proc openTunnel(px: HttpReverseProxy, req: HttpRequest, res: HttpResponse,
                fut: Future[void]) =
  ## CONNECT: 200 + hijack the connection into a raw TCP tunnel to the
  ## load-balanced upstream (never the client-supplied authority).
  let nowMs = monoMs()
  let ui = px.pickUpstream(nowMs)
  if ui < 0:
    inc px.rejected
    if req.conn.state == Connected:
      res.sendError(Http503, "No healthy upstream")
    if not fut.finished: fut.complete()
    return
  let host = px.upstreams[ui].host
  let port = px.upstreams[ui].port
  if req.conn.state != Connected:
    px.settleUpstreamAbort(ui)
    if not fut.finished: fut.complete()
    return
  res.status(Http200)
  let conn = res.getConn()
  # Bypass res.send: the 200 goes out raw and the connection is hijacked
  # (a client `Connection: close` must not FIN the socket under the tunnel).
  # markSent keeps finishAsyncRequest from emitting its 500 fallback.
  res.markSent()
  discard conn.send("HTTP/1.1 200 Connection Established\r\n\r\n")
  px.server.removeSession(conn)
  inc px.forwarded
  let pair = TunnelPair(client: conn, pending: @[])
  let capturedUi = ui
  # Re-register for raw tunneling (mirrors the WS upgrade handoff).
  conn.loop.register(conn.fd.int, {Read}, edgeTriggered = true,
    callback = proc(fd: int, ev: set[EventType]) =
      if Error in ev and Read notin ev:
        px.teardownTunnel(pair)
        return
      if Read in ev or Hup in ev:
        var buf {.noInit.}: array[8192, byte]
        while true:
          when defined(windows):
            let n = conn.loop.platform.getReadData(conn.fd.int,
              cast[ptr UncheckedArray[byte]](addr buf[0]), buf.len)
            if n > 0:
              if pair.upstream != nil:
                discard pair.upstream.send(buf.toOpenArray(0, n - 1))
              elif pair.pending.len + n <= 1024 * 1024:
                let old = pair.pending.len
                pair.pending.setLen(old + n)
                copyMem(addr pair.pending[old], addr buf[0], n)
              else:
                px.teardownTunnel(pair)
                return
            elif n == 0:
              px.teardownTunnel(pair)
              return
            else:
              break
          else:
            let n = sockRecv(conn.fd, addr buf[0], buf.len)
            if n > 0:
              if pair.upstream != nil:
                discard pair.upstream.send(buf.toOpenArray(0, n - 1))
              elif pair.pending.len + n <= 1024 * 1024:
                let old = pair.pending.len
                pair.pending.setLen(old + n)
                copyMem(addr pair.pending[old], addr buf[0], n)
              else:
                px.teardownTunnel(pair)
                return
            elif n == 0:
              px.teardownTunnel(pair)
              return
            else:
              if sockWouldBlock(): return
              px.teardownTunnel(pair)
              return
  )
  px.loop.connect(host, port,
    onConnect = proc(upstream: Connection) =
      if pair.client.state == Closed:
        upstream.close()
        px.settleUpstreamAbort(capturedUi)
        return
      pair.upstream = upstream
      px.settleUpstream(capturedUi, Http200)
      if pair.pending.len > 0:
        discard upstream.send(pair.pending)
        pair.pending.setLen(0)
    ,
    onData = proc(upstream: Connection, data: openArray[byte]) =
      if pair.client.state != Closed:
        discard pair.client.send(data)
      else:
        px.teardownTunnel(pair)
    ,
    onClose = proc(upstream: Connection) =
      px.teardownTunnel(pair)
    ,
    onError = proc(err: string) =
      # Settle only when the dial itself failed (pair.upstream == nil).
      # Mid-tunnel errors tear down without touching LB accounting.
      if pair.upstream == nil:
        px.settleUpstreamErr(capturedUi)
      px.teardownTunnel(pair)
  )
  if not fut.finished: fut.complete()

# ── Internal: request handling ───────────────────────────────────────────────

proc forwardResponse(px: HttpReverseProxy, res: HttpResponse,
                     r: HttpClientResponse) =
  let code = r.getStatusCode()
  res.status(code)
  let hdrs = r.getHeaders()
  let extra = connectionTokens(hdrs)
  for k, v in hdrs.pairs():
    var skip = false
    for h in HopByHopRes:
      if cmpIgnoreCase(k, h) == 0:
        skip = true
        break
    if not skip:
      for t in extra:
        if cmpIgnoreCase(k, t) == 0:
          skip = true
          break
    if not skip:
      discard res.header(k, v)
  res.send(r.getBody())

proc handleProxyRequest(px: HttpReverseProxy, req: HttpRequest,
                        res: HttpResponse): Future[void] =
  let fut = newFuture[void]()
  result = fut
  if req.getMethod() == HttpConnect:
    px.openTunnel(req, res, fut)
    return fut
  if req.streamPath.len > 0 or req.streamer != nil:
    # Spooled request bodies (temp file / multipart streamer) cannot be
    # re-emitted upstream in v1: fail closed instead of truncating.
    if req.conn.state == Connected:
      res.sendError(Http413, "Request body too large to proxy")
      inc px.failed
    if not fut.finished: fut.complete()
    return fut
  let ui = px.pickUpstream(monoMs())
  if ui < 0:
    inc px.rejected
    if req.conn.state == Connected:
      res.sendError(Http503, "No healthy upstream")
    if not fut.finished: fut.complete()
    return fut
  let up = px.upstreams[ui]
  let scheme = if up.tls: "https" else: "http"
  let authority = up.host & (if (scheme == "http" and up.port == 80) or
      (scheme == "https" and up.port == 443): "" else: ":" & $up.port)
  let url = scheme & "://" & authority & $req.getUrl()
  var fwd: seq[(string, string)] = @[]
  let reqHdrs = req.getHeaders()
  let extra = connectionTokens(reqHdrs)
  for k, v in reqHdrs.pairs():
    if not isHopByHop(k, extra):
      fwd.add((k, v))
  # X-Forwarded-For append (client, then any received chain).
  var xff = ""
  for k, v in reqHdrs.pairs():
    if cmpIgnoreCase(k, "x-forwarded-for") == 0:
      xff = v
      break
  let cip = req.clientIpOf()
  fwd.add(("X-Forwarded-For",
    if xff.len > 0: xff & ", " & cip else: cip))
  fwd.add(("X-Forwarded-Proto",
    if px.server.sslCtx != nil: "https" else: "http"))
  fwd.add(("X-Forwarded-Host", $req.getHeaderValue("host")))
  if px.viaValue.len > 0:
    fwd.add(("Via", px.viaValue))
  let body = req.getBody()
  let meth = req.getMethod()
  try:
    discard requestImpl(px.client, px.loop, meth, url, body, fwd, "",
        px.totalTimeoutMs,
      onResponse = proc(r: HttpClientResponse) =
        px.settleUpstream(ui, r.getStatusCode())
        if req.conn.state == Connected:
          px.forwardResponse(res, r)
        if not fut.finished: fut.complete()
      ,
      onBodyData = nil,
      onError = proc(msg: string) =
        px.settleUpstreamErr(ui)
        if req.conn.state == Connected:
          if msg.contains("timed out") or msg.contains("timeout"):
            res.sendError(Http504, "Gateway Timeout")
          else:
            res.sendError(Http502, "Bad Gateway")
        if not fut.finished: fut.complete()
    )
  except HttpError as e:
    px.settleUpstreamErr(ui)
    if req.conn.state == Connected:
      res.sendError(Http502, "Bad Gateway")
    if not fut.finished: fut.complete()
  return fut

proc runHealthChecks(px: HttpReverseProxy) =
  if px.healthPath.len == 0 or px.closed: return
  let nowMs = monoMs()
  for i in 0 ..< px.upstreams.len:
    if px.upstreams[i].healthBusy: continue
    px.upstreams[i].healthBusy = true
    let ui = i
    let up = px.upstreams[ui]
    let scheme = if up.tls: "https" else: "http"
    let url = scheme & "://" & up.host & ":" & $up.port & px.healthPath
    try:
      discard requestImpl(px.client, px.loop, HttpGet, url, [],
          [("Connection", "close")], "", 5_000,
        onResponse = proc(r: HttpClientResponse) =
          px.upstreams[ui].healthBusy = false
          if r.getStatusCode().int < 400:
            px.recordSuccess(ui)
          else:
            px.recordFail(ui, nowMs)
        ,
        onBodyData = nil,
        onError = proc(msg: string) =
          px.upstreams[ui].healthBusy = false
          px.recordFail(ui, nowMs)
      )
    except HttpError:
      px.upstreams[ui].healthBusy = false
      px.recordFail(ui, nowMs)

# ── Construction ─────────────────────────────────────────────────────────────

proc newReverseProxy*(loop: Loop): HttpReverseProxy =
  ## Create a reverse proxy that uses `loop`. The loop is not owned.
  result = HttpReverseProxy(
    loop: loop,
    server: newHttpServer(loop),
    client: newHttpClient(),
    upstreams: @[],
    wcurrent: @[],
    lb: LbRoundRobin,
    maxFails: DefaultProxyMaxFails,
    cooldownMs: DefaultProxyCooldownMs,
    totalTimeoutMs: DefaultProxyTimeoutMs,
    ownsLoop: false,
  )
  let px = result
  result.server.asyncHandler =
    proc(req: HttpRequest, res: HttpResponse): Future[void] {.closure.} =
      px.handleProxyRequest(req, res)

proc newReverseProxy*(): HttpReverseProxy =
  ## Create a proxy with its own event loop (like `newHttpServer()`).
  let loop = newLoop()
  result = newReverseProxy(loop)
  result.ownsLoop = true

proc newReverseProxy*(upstreamHost: string, upstreamPort: int,
                      loop: Loop = nil): HttpReverseProxy =
  ## Convenience: create a proxy already pointed at one upstream.
  let l = if loop != nil: loop else: newLoop()
  result = HttpReverseProxy(
    loop: l,
    server: newHttpServer(l),
    client: newHttpClient(),
    upstreams: @[],
    wcurrent: @[],
    lb: LbRoundRobin,
    maxFails: DefaultProxyMaxFails,
    cooldownMs: DefaultProxyCooldownMs,
    totalTimeoutMs: DefaultProxyTimeoutMs,
    ownsLoop: loop == nil,
  )
  let px = result
  result.server.asyncHandler =
    proc(req: HttpRequest, res: HttpResponse): Future[void] {.closure.} =
      px.handleProxyRequest(req, res)
  # Same defaults as addUpstream(host, port) (defined below); inlined to
  # avoid a forward declaration.
  if upstreamHost.len == 0 or upstreamPort <= 0 or upstreamPort > 65535:
    raise newException(ValueError, "newReverseProxy: bad upstream host/port")
  px.upstreams.add(Upstream(host: upstreamHost, port: upstreamPort,
    weight: 1, alive: true))
  px.wcurrent.add(0)

# ── Upstream config ──────────────────────────────────────────────────────────

proc addUpstream*(px: HttpReverseProxy, host: string, port: int,
                  weight: int = 1, tls: bool = false) =
  ## Add an upstream origin. `weight` selects smooth-WRR share (clamped to
  ## >= 1). `tls = true` needs `setTlsContext` first (raises otherwise).
  if host.len == 0 or port <= 0 or port > 65535:
    raise newException(ValueError, "addUpstream: bad host/port")
  if tls and px.client.tlsCtx == nil:
    raise newException(ValueError,
      "addUpstream: https upstream needs setTlsContext first")
  px.upstreams.add(Upstream(host: host, port: port, tls: tls,
    weight: max(weight, 1), alive: true))
  px.wcurrent.add(0)

proc setLB*(px: HttpReverseProxy, policy: LbPolicy) =
  ## Load-balancing policy across healthy upstreams (default round-robin).
  px.lb = policy

proc setHealthPolicy*(px: HttpReverseProxy, maxFails: int,
                      cooldownMs: int64) =
  ## Passive policy: `maxFails` consecutive failures (transport errors and
  ## 5xx) mark an upstream down for `cooldownMs`, then one half-open probe.
  px.maxFails = max(maxFails, 1)
  px.cooldownMs = max(cooldownMs, 0)

proc setTimeouts*(px: HttpReverseProxy, connectMs, readMs,
                  totalMs: int) =
  ## Upstream dial/read/total deadlines. Total applies per client request.
  px.client.connectTimeoutMs = connectMs
  px.client.readTimeoutMs = readMs
  px.totalTimeoutMs = totalMs

proc setMaxBodySize*(px: HttpReverseProxy, bytes: int) =
  ## Cap on buffered upstream response bodies (default 64 MiB); larger
  ## bodies fail the request with 502 rather than growing RAM without bound.
  px.client.maxBodySize = bytes

proc setVia*(px: HttpReverseProxy, value: string) =
  ## Value for the appended `Via` header ("" disables; default disabled).
  px.viaValue = value

proc setActiveHealth*(px: HttpReverseProxy, path: string,
                      intervalMs: int) =
  ## `GET path` on every upstream every `intervalMs` ("" disables). 2xx/3xx
  ## marks healthy (and revives downed upstreams); anything else counts as a
  ## passive failure. Guarded against overlap: one check per upstream max.
  px.healthPath = path
  px.healthIntervalMs = intervalMs
  if px.healthTimer != TimerId(0):
    px.loop.cancelTimer(px.healthTimer)
    px.healthTimer = TimerId(0)
  if path.len > 0 and intervalMs > 0 and not px.closed:
    px.healthTimer = px.loop.addInterval(intervalMs) do (id: int):
      px.runHealthChecks()

proc setTlsContext*(px: HttpReverseProxy, ctx: SslContext) =
  ## TLS context for https upstreams (SNI follows the upstream host).
  px.client.tlsCtx = ctx

# ── Loop / lifecycle ─────────────────────────────────────────────────────────

proc getLoop*(px: HttpReverseProxy): Loop {.inline.} =
  ## The event loop owned (or borrowed) by this proxy.
  px.loop

proc run*(px: HttpReverseProxy) {.inline.} =
  ## Run the event loop. Blocks until `stop()` or `close()` from a callback.
  px.loop.run()

proc listen*(px: HttpReverseProxy, address: string, port: int) =
  ## Bind a frontend listen socket. Additive — call repeatedly for
  ## multi-port fronting.
  px.server.listen(address, port)

proc start*(px: HttpReverseProxy, port: Port) =
  ## Shorthand: `listen("0.0.0.0", port)` then `loop.run()` (blocking).
  px.listen("0.0.0.0", port.int)
  px.loop.run()

proc start*(px: HttpReverseProxy, ports: varargs[Port]) =
  ## Multi-port: `proxy.start(Port(9020), Port(9021))` on `0.0.0.0`.
  if ports.len == 0:
    raise newException(ValueError, "start: at least one Port is required")
  for p in ports:
    px.listen("0.0.0.0", p.int)
  px.loop.run()

proc start*(px: HttpReverseProxy, address: string, ports: varargs[Port]) =
  ## Multi-port on explicit `address`.
  if ports.len == 0:
    raise newException(ValueError, "start: at least one Port is required")
  for p in ports:
    px.listen(address, p.int)
  px.loop.run()

proc drain*(px: HttpReverseProxy, timeoutMs = 30_000,
            onDrained: DrainCallback = nil) =
  ## Graceful shutdown: delegates to the frontend `HttpServer.drain`.
  ## In-flight proxied requests hold their sessions (via `asyncPending`)
  ## and delay `onDrained` until they settle; the deadline force-closes.
  px.server.drain(timeoutMs, onDrained)

proc close*(px: HttpReverseProxy) =
  ## Tear down frontends, upstream pool and health checks. Keeps the loop
  ## alive so the caller can reuse it; use `stop` to also close the loop.
  ## In-flight proxied requests settle against closed connections and are
  ## dropped by the server's stale guards.
  if px.closed: return
  px.closed = true
  if px.healthTimer != TimerId(0):
    if px.loop != nil and not px.loop.closed:
      px.loop.cancelTimer(px.healthTimer)
    px.healthTimer = TimerId(0)
  px.server.close()
  px.client.close()
  px.closed = false

proc stop*(px: HttpReverseProxy) =
  ## `close` + close the owned loop (if any). No-op for a borrowed loop.
  px.close()
  if px.ownsLoop and px.loop != nil:
    px.loop.close()
