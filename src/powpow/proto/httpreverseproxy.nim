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
## Code-first routing (nginx/caddy-style, no DSL):
##
## ```nim
## let api = newProxyRoute("api", pathPrefix = "/api/")
## api.addUpstream("127.0.0.1", 9002)
## api.addUpstream("127.0.0.1", 9003)
## api.setLB(LbRoundRobin)
## api.setRetryPolicy(2)              # nginx-like proxy_next_upstream
## api.headerUpSet("X-Api", "1")
## api.setRewrite(stripPrefix = "/api")
## proxy.addRoute(api)
## proxy.setNginxRetry(2)
## proxy.setAccessLog(proc(e: ProxyLogEntry) = echo e.code, " ", e.path)
## ```
##
## Semantics:
## - Bodies are buffered in both directions, bounded by caps: the frontend
##   `HttpServer` bounds the client body (`maxBodySize`), the upstream
##   client bounds the response (`setMaxBodySize`, default 64 MiB). Requests
##   whose bodies spill to server temp files/streamers are rejected with 413
##   (proxying spooled bodies is future work); responses stream only in the
##   sense that they are bounded — a true streaming response path (needing an
##   on-headers hook in `net/httpclient`) is future work too.
## - `Host` is the upstream authority by default; `X-Forwarded-*` is
##   appended, `Via` is opt-in, plus global/route header rules. Hop-by-hop
##   headers are stripped both ways (except the WS handshake, below).
## - `CONNECT` tunnels raw TCP to the load-balanced upstream (reverse-proxy
##   role: the target comes from LB, never from the client request, so the
##   proxy cannot be abused as an open relay).
## - `Upgrade: websocket` is detected and tunneled after the upstream 101
##   (WS passthrough, disable with `setWsPassthrough(false)`). Non-101
##   handshake answers are relayed then the pair is torn down.
## - Retries are nginx-like and opt-in: `setNginxRetry(n)` / per-route
##   `setRetryPolicy` with `nginxRetryOn()` (transport/timeout/502/503/504).
##   Each failed attempt counts toward health before the next pick.
## - Health: passive consecutive-failure counting with cooldown + half-open
##   probe, plus optional active `GET <healthPath>` checks (global and
##   per-route paths share the proxy interval).
## - Frontend TLS termination via `setFrontendTls`; HTTPS/WSS upstreams via
##   `setUpstreamTlsContext` (SNI follows the upstream host).
## - Routing is first-match wins over `routes`; a route without upstreams
##   uses the default pool. `before` hooks can short-circuit (auth,
##   redirects); `after` hooks observe/mutate downstream headers; `accessLog`
##   fires per completed HTTP request (tunnels are counted, not logged).

import std/[tables, strutils, hashes]
when defined(features.powpow.asyncio):
  import ../asyncio/futures
else:
  import std/asyncdispatch
import std/httpcore except HttpMethod
import pkg/buffalo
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
export http

# ── Types ────────────────────────────────────────────────────────────────────

type
  LbPolicy* = enum
    LbRoundRobin,   ## Smooth weighted round-robin (nginx-style).
    LbLeastConn,    ## Fewest in-flight proxied requests; ties favor rotation.
    LbIpHash        ## Hash of the client IP, modulo eligible upstreams
      ## (nginx-style `ip_hash`; downed upstreams are skipped, so the
      ## mapping shifts only when eligibility changes).

  RetryReason* = enum
    RTransport,     ## Dial refused/reset/closed before any response bytes.
    RTimeout,       ## Connect/read/total deadline exceeded.
    R500,           ## Upstream answered 500.
    R502,           ## Upstream answered 502.
    R503,           ## Upstream answered 503.
    R504            ## Upstream answered 504.

  RetryPolicy* = object
    attempts*: int            ## Total tries including the first (>= 1).
      ## 0 = inherit (routes), 1 = no retry (default).
    retryOn*: set[RetryReason]

  HeaderDir* = enum
    HUp,            ## Client -> upstream.
    HDown           ## Upstream -> client.

  HeaderAction* = enum
    HSet,           ## Replace any existing values, then add.
    HAdd,           ## Append without removing existing values.
    HRemove         ## Drop the header (value ignored).

  ProxyHeaderRule* = object
    dir*: HeaderDir
    action*: HeaderAction
    name*: string
    value*: string    ## Ignored for HRemove.

  ProxyMatch* = object
    ## First-match wins (routes are evaluated in `addRoute` order, so list
    ## specific routes before general ones). Every set field must match;
    ## empty fields are wildcards.
    hostExact*: string    ## Exact `Host` authority or bare host, case-insensitive.
    hostSuffix*: string   ## E.g. "example.com" matches "a.example.com".
    pathPrefix*: string   ## E.g. "/api/" matches "/api/v1".
    pathExact*: string    ## E.g. "/healthz".
    methods*: set[HttpMethod]  ## Empty = any method.
    headerName*: string   ## Optional single header condition (exact value,
    headerValue*: string  ## empty value = presence check).

  ProxyRewrite* = object
    stripPrefix*: string  ## Remove this leading path prefix before proxying.
    addPrefix*: string    ## Prepend after stripping (e.g. "/v1").
    setPath*: string      ## Full path override (query preserved); "" = no override.
    redirectCode*: int    ## 0 = proxy; else 301/302/307/308 with Location below.
    redirectTarget*: string
      ## Redirect base. "{path}" is replaced with the original path+query,
      ## otherwise the remainder after `stripPrefix` is appended.

  ProxyVerdict* = enum
    ProxyContinue,  ## Keep proxying the request.
    ProxyResponded  ## Hook already sent a response; skip proxying.

  ProxyRoute* = ref object
    name*: string
    match*: ProxyMatch
    upstreams*: seq[Upstream]
    wcurrent*: seq[int]
    rrCursor*: int
    lb*: LbPolicy
    maxFails*: int
    cooldownMs*: int64
    connectMs*: int       ## 0 = inherit the proxy client's knob.
    readMs*: int          ## 0 = inherit.
    totalTimeoutMs*: int  ## 0 = inherit `HttpReverseProxy.totalTimeoutMs`.
    headerRules*: seq[ProxyHeaderRule]
    rewrite*: ProxyRewrite
    retry*: RetryPolicy
    wsPassthrough*: bool  ## Honor `Upgrade: websocket` on this route.
    healthPath*: string   ## Per-route active health path (falls back to proxy).
    healthIntervalMs*: int ## Reserved: shares the proxy health interval.
    forwarded*: int64
    failed*: int64
    rejected*: int64
    before*: ProxyBeforeHook
    after*: ProxyAfterHook

  ProxyBeforeHook* = proc(req: HttpRequest, res: HttpResponse,
                          route: ProxyRoute): ProxyVerdict {.closure, gcsafe.}
    ## Runs after routing/redirect, before the upstream attempt. Inspect or
    ## mutate `req`/`res` (e.g. auth, custom redirects); return
    ## `ProxyResponded` when the hook already sent a response.

  ProxyAfterHook* = proc(req: HttpRequest, res: HttpResponse,
                         route: ProxyRoute,
                         upstreamCode: HttpCode) {.closure, gcsafe.}
    ## Runs after an upstream response arrives, before it is forwarded.
    ## Observe or add downstream headers via `res.header`; do not send.

  ProxyLogEntry* = object
    routeName*: string
    httpMethod*: HttpMethod
    host*: string
    path*: string
    upstream*: string   ## "host:port" or "" when no upstream was tried.
    code*: int          ## Status sent downstream; 0 = transport failure.
    attempts*: int
    durationMs*: int64
    msg*: string

  ProxyAccessLog* = proc(entry: ProxyLogEntry) {.closure, gcsafe.}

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
      ## Default-pool origins (observable LB/health state; mutated only by the
      ## proxy on its loop thread). Used when no route matches, or when a
      ## route has no upstreams of its own.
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
    routes*: seq[ProxyRoute]
      ## Code-first routing table, first-match wins. Empty = legacy
      ## single-pool behavior.
    upHeaderRules*: seq[ProxyHeaderRule]   ## Global client->upstream rules.
    downHeaderRules*: seq[ProxyHeaderRule] ## Global upstream->client rules.
    defaultRetry*: RetryPolicy
    wsPassthrough*: bool  ## Global default for routes (default true).
    beforeAll*: ProxyBeforeHook
    afterAll*: ProxyAfterHook
    accessLog*: ProxyAccessLog

const
  DefaultProxyMaxFails* = 3
  DefaultProxyCooldownMs* = 30_000
  DefaultProxyTimeoutMs* = 30_000
  DefaultProxyMaxBody* = 64 * 1024 * 1024
  DefaultProxyMaxIdlePerHost* = 128
    ## Upstream keep-alive pool: idle conns kept per origin. Sized for a
    ## proxy (many concurrent frontend conns into few upstreams), not a
    ## client — the `HttpClient` default (4) churns dials under fan-in.
  DefaultProxyMaxIdleTotal* = 512
    ## Cap on total idle upstream conns across origins.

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

proc recordSuccessAt(upstreams: var seq[Upstream], ui: int) {.inline.} =
  upstreams[ui].consecFails = 0
  upstreams[ui].alive = true
  upstreams[ui].probing = false

proc recordFailAt(upstreams: var seq[Upstream], ui: int, nowMs: int64,
                  maxFails: int, cooldownMs: int64) {.inline.} =
  let u = addr upstreams[ui]
  inc u.consecFails
  u.probing = false
  if u.consecFails >= max(maxFails, 1):
    u.alive = false
    u.cooldownUntilMs = nowMs + cooldownMs

proc settleInflightAt(upstreams: var seq[Upstream], ui: int) {.inline.} =
  if upstreams[ui].inflight > 0:
    dec upstreams[ui].inflight

proc recordSuccess(px: HttpReverseProxy, ui: int) =
  recordSuccessAt(px.upstreams, ui)

proc recordFail(px: HttpReverseProxy, ui: int, nowMs: int64) =
  recordFailAt(px.upstreams, ui, nowMs, px.maxFails, px.cooldownMs)

proc settleInflight(px: HttpReverseProxy, ui: int) =
  settleInflightAt(px.upstreams, ui)

proc recordRouteSuccess(route: ProxyRoute, ui: int) =
  recordSuccessAt(route.upstreams, ui)

proc recordRouteFail(route: ProxyRoute, ui: int, nowMs: int64) =
  recordFailAt(route.upstreams, ui, nowMs, route.maxFails, route.cooldownMs)

proc settleRouteInflight(route: ProxyRoute, ui: int) =
  settleInflightAt(route.upstreams, ui)

# ── Internal: picking ────────────────────────────────────────────────────────

proc eligibleAt(upstreams: seq[Upstream], i: int, nowMs: int64): bool {.inline.} =
  ## Up for LB: alive, or down-but-due for a single half-open probe.
  upstreams[i].alive or (not upstreams[i].probing and
    nowMs >= upstreams[i].cooldownUntilMs and upstreams[i].cooldownUntilMs > 0)

proc pickIndex(upstreams: var seq[Upstream], wcurrent: var seq[int],
               rrCursor: var int, lb: LbPolicy, nowMs: int64,
               hashKey: uint64 = 0, useHash: bool = false): int =
  var total = 0
  var count = 0
  for i in 0 ..< upstreams.len:
    if eligibleAt(upstreams, i, nowMs):
      total += max(upstreams[i].weight, 1)
      inc count
  if count == 0:
    return -1
  var best = -1
  case lb
  of LbRoundRobin:
    for i in 0 ..< upstreams.len:
      if not eligibleAt(upstreams, i, nowMs): continue
      wcurrent[i] += max(upstreams[i].weight, 1)
      if best < 0 or wcurrent[i] > wcurrent[best]:
        best = i
    wcurrent[best] -= total
  of LbLeastConn:
    var bestLoad = high(int)
    for k in 0 ..< upstreams.len:
      let i = (rrCursor + k) mod upstreams.len
      if not eligibleAt(upstreams, i, nowMs): continue
      if upstreams[i].inflight < bestLoad:
        bestLoad = upstreams[i].inflight
        best = i
    rrCursor = (best + 1) mod upstreams.len
  of LbIpHash:
    var eligibleIdx: seq[int] = @[]
    for i in 0 ..< upstreams.len:
      if eligibleAt(upstreams, i, nowMs):
        eligibleIdx.add(i)
    best = eligibleIdx[int(hashKey mod uint64(eligibleIdx.len))]
    rrCursor = (best + 1) mod upstreams.len
  if not upstreams[best].alive:
    upstreams[best].probing = true
  inc upstreams[best].inflight
  best

proc ipHashKey(ip: string): uint64 {.inline.} =
  uint64(hash(ip))

proc eligible(px: HttpReverseProxy, i: int, nowMs: int64): bool {.inline.} =
  eligibleAt(px.upstreams, i, nowMs)

proc eligibleRoute(route: ProxyRoute, i: int, nowMs: int64): bool {.inline.} =
  eligibleAt(route.upstreams, i, nowMs)

proc pickUpstream*(px: HttpReverseProxy, nowMs: int64): int =
  ## Index of the upstream to use, or -1 when none is eligible. Honours
  ## `px.lb`; marks half-open probes (`probing`) and bumps `inflight`.
  ## Exported for white-box unit tests (no I/O).
  pickIndex(px.upstreams, px.wcurrent, px.rrCursor, px.lb, nowMs)

proc pickUpstreamForIp*(px: HttpReverseProxy, clientIp: string,
                        nowMs: int64): int =
  ## `LbIpHash` variant: hash `clientIp` over the eligible set. Other
  ## policies ignore the IP and behave like `pickUpstream`.
  pickIndex(px.upstreams, px.wcurrent, px.rrCursor, px.lb, nowMs,
    ipHashKey(clientIp), px.lb == LbIpHash)

proc pickRouteUpstream*(route: ProxyRoute, nowMs: int64): int =
  ## White-box pick on a route pool (no I/O).
  pickIndex(route.upstreams, route.wcurrent, route.rrCursor, route.lb, nowMs)

proc pickRouteUpstreamForIp*(route: ProxyRoute, clientIp: string,
                             nowMs: int64): int =
  pickIndex(route.upstreams, route.wcurrent, route.rrCursor, route.lb, nowMs,
    ipHashKey(clientIp), route.lb == LbIpHash)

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

proc settleRouteUpstream*(route: ProxyRoute, ui: int, code: HttpCode) =
  ## White-box settle on a route pool (no I/O).
  settleInflightAt(route.upstreams, ui)
  if code.int >= 500:
    inc route.failed
    recordRouteFail(route, ui, monoMs())
  else:
    inc route.forwarded
    recordRouteSuccess(route, ui)

proc settleRouteUpstreamErr*(route: ProxyRoute, ui: int) =
  settleInflightAt(route.upstreams, ui)
  inc route.failed
  recordRouteFail(route, ui, monoMs())

proc settleRouteUpstreamAbort*(route: ProxyRoute, ui: int) =
  settleRouteInflight(route, ui)
  route.upstreams[ui].probing = false

# ── Retry ────────────────────────────────────────────────────────────────────

proc nginxRetryOn*(): set[RetryReason] =
  ## nginx-like `proxy_next_upstream` default: transport errors, timeouts,
  ## and 502/503/504. Idempotent and non-idempotent requests alike are
  ## retried here; restrict `attempts` to idempotent routes if needed.
  {RTransport, RTimeout, R502, R503, R504}

proc effectiveRetry(px: HttpReverseProxy, route: ProxyRoute): RetryPolicy =
  if route != nil and route.retry.attempts > 0:
    result.attempts = route.retry.attempts
    result.retryOn = if route.retry.retryOn != {}: route.retry.retryOn
                     else: px.defaultRetry.retryOn
  else:
    result = px.defaultRetry
  if result.attempts <= 0:
    result.attempts = 1

proc retryableCode(code: HttpCode, on: set[RetryReason]): bool =
  case code.int
  of 500: R500 in on
  of 502: R502 in on
  of 503: R503 in on
  of 504: R504 in on
  else: false

proc retryableErr(msg: string, on: set[RetryReason]): set[RetryReason] =
  let m = msg.toLowerAscii()
  if m.contains("timed out") or m.contains("timeout"):
    if RTimeout in on: {RTimeout} else: {}
  else:
    if RTransport in on: {RTransport} else: {}

# ── Routing / rewrite / headers ─────────────────────────────────────────────

proc bareHost(authority: string): string =
  let h = authority.strip()
  if h.len > 0 and h[0] == '[':
    let c = h.find(']')
    if c > 0: return h[1 ..< c].toLowerAscii()
    return h.toLowerAscii()
  let colon = h.rfind(':')
  if colon > 0 and h.find(':') == colon:
    return h[0 ..< colon].toLowerAscii()
  h.toLowerAscii()

proc routeMatches*(route: ProxyRoute, host, path: string,
                   meth: HttpMethod, req: HttpRequest): bool =
  ## All set match fields must hold; empty fields are wildcards.
  let m = route.match
  if m.hostExact.len > 0:
    if bareHost(host) != bareHost(m.hostExact):
      return false
  if m.hostSuffix.len > 0:
    let h = bareHost(host)
    let s = m.hostSuffix.strip(chars = {'.'}).toLowerAscii()
    if h != s and not h.endsWith("." & s):
      return false
  if m.pathExact.len > 0:
    if path != m.pathExact:
      return false
  if m.pathPrefix.len > 0:
    if not path.startsWith(m.pathPrefix):
      return false
  if m.methods != {}:
    if meth notin m.methods:
      return false
  if m.headerName.len > 0:
    let v = $req.getHeaderValue(m.headerName)
    if m.headerValue.len == 0:
      if v.len == 0: return false
    elif v != m.headerValue:
      return false
  true

proc matchRoute*(px: HttpReverseProxy, req: HttpRequest): ProxyRoute =
  ## First-match wins; nil = default pool.
  let host = $req.getHeaderValue("host")
  let path = $req.getPath()
  let meth = req.getMethod()
  for r in px.routes:
    if r.routeMatches(host, path, meth, req):
      return r
  nil

proc applyRewrite*(pathAndQuery: string, rw: ProxyRewrite): string =
  ## Apply strip/add/setPath to the path part, preserving "?query".
  var path = pathAndQuery
  var query = ""
  let q = pathAndQuery.find('?')
  if q >= 0:
    path = pathAndQuery[0 ..< q]
    query = pathAndQuery[q .. ^1]
  if rw.setPath.len > 0:
    path = rw.setPath
  else:
    if rw.stripPrefix.len > 0 and path.startsWith(rw.stripPrefix):
      path = path[rw.stripPrefix.len .. ^1]
      if path.len == 0 or path[0] != '/':
        path = "/" & path
    if rw.addPrefix.len > 0:
      var ap = rw.addPrefix
      if ap[^1] == '/' and path.startsWith("/"):
        path = ap[0 .. ^2] & path
      else:
        path = ap & path
  path & query

proc redirectTarget*(originalPathAndQuery: string,
                     rw: ProxyRewrite): string =
  if rw.redirectTarget.contains("{path}"):
    rw.redirectTarget.replace("{path}", originalPathAndQuery)
  elif rw.stripPrefix.len > 0 and
       originalPathAndQuery.startsWith(rw.stripPrefix):
    rw.redirectTarget &
      originalPathAndQuery[rw.stripPrefix.len .. ^1]
  else:
    rw.redirectTarget

proc applyUpRules*(headers: var seq[(string, string)],
                   rules: openArray[ProxyHeaderRule]) =
  for r in rules:
    if r.dir != HUp: continue
    case r.action
    of HRemove:
      var kept: seq[(string, string)] = @[]
      for kv in headers:
        if cmpIgnoreCase(kv[0], r.name) != 0:
          kept.add(kv)
      headers = move(kept)
    of HSet:
      var kept: seq[(string, string)] = @[]
      for kv in headers:
        if cmpIgnoreCase(kv[0], r.name) != 0:
          kept.add(kv)
      kept.add((r.name, r.value))
      headers = move(kept)
    of HAdd:
      headers.add((r.name, r.value))

proc applyDownRules*(res: HttpResponse,
                     rules: openArray[ProxyHeaderRule]) =
  ## Downstream Set behaves as append (last wins downstream); Remove cannot
  ## retract already-queued headers, so it is scoped to upstream-forwarded
  ## headers handled by the caller via `downRemovals`.
  for r in rules:
    if r.dir != HDown: continue
    case r.action
    of HSet, HAdd:
      discard res.header(r.name, r.value)
    of HRemove:
      discard

proc downRemovals(rules: openArray[ProxyHeaderRule]): seq[string] =
  for r in rules:
    if r.dir == HDown and r.action == HRemove and r.name.len > 0:
      result.add(r.name)

# ── WebSocket upgrade detection ─────────────────────────────────────────────

proc hasToken(headers: HttpHeaders, name, token: string): bool =
  for k, v in headers.pairs():
    if cmpIgnoreCase(k, name) == 0:
      for tok in v.split(','):
        if tok.strip().cmpIgnoreCase(token) == 0:
          return true
  false

proc isWsUpgrade*(req: HttpRequest): bool =
  ## True for `GET` with `Upgrade: websocket` + `Connection: upgrade`.
  if req.getMethod() != HttpGet:
    return false
  let h = req.getHeaders()
  hasToken(h, "upgrade", "websocket") and hasToken(h, "connection", "upgrade")

proc wsEnabled(px: HttpReverseProxy, route: ProxyRoute): bool =
  if route != nil:
    return route.wsPassthrough
  px.wsPassthrough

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

# ── Internal: raw tunnels (CONNECT + WS passthrough) ──────────────────────────

type
  TunnelPair = ref object
    client: Connection
    upstream: Connection
    pending: seq[byte]
    hsBuf: seq[byte]     ## WS: buffered upstream handshake until 101.
    hsDone: bool         ## WS: true once 101 was relayed (plain pipe after).
    wsMode: bool

proc teardownTunnel(px: HttpReverseProxy, p: TunnelPair) =
  if p.upstream != nil and p.upstream.state != Closed:
    p.upstream.close()
  if p.client != nil and p.client.state != Closed:
    p.client.close()

proc armClientTunnel(px: HttpReverseProxy, conn: Connection,
                     pair: TunnelPair) =
  ## Re-register a hijacked frontend connection for raw piping
  ## (mirrors the WS upgrade handoff). TLS-aware: decrypted reads when the
  ## frontend terminated TLS, IOCP buffer drain on Windows, raw recv 소elsewhere.
  conn.loop.register(conn.fd.int, {Read}, edgeTriggered = true,
    callback = proc(fd: int, ev: set[EventType]) =
      if Error in ev and Read notin ev:
        px.teardownTunnel(pair)
        return
      if Read in ev or Hup in ev:
        var buf {.noInit.}: array[8192, byte]
        while true:
          var n: int
          if conn.tlsState == TlsActive:
            n = conn.tlsRead(addr buf[0], buf.len)
            if n == -2:
              return
          else:
            when defined(windows):
              n = conn.loop.platform.getReadData(conn.fd.int,
                cast[ptr UncheckedArray[byte]](addr buf[0]), buf.len)
              if n < 0:
                return
            else:
              n = sockRecv(conn.fd, addr buf[0], buf.len)
              if n < 0:
                if sockWouldBlock(): return
                px.teardownTunnel(pair)
                return
          if n > 0:
            if pair.upstream != nil and (not pair.wsMode or pair.hsDone):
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
            return
  )

proc wrapUpstreamTls(px: HttpReverseProxy, upstream: Connection,
                     host: string) =
  ## Opportunistic TLS to the upstream (https/wss). Buffered sends flush
  ## once the handshake completes (see `wrapTls`).
  if px.client.tlsCtx == nil:
    raise newException(ValueError,
      "https/wss upstream needs setUpstreamTlsContext first")
  upstream.wrapTls(px.client.tlsCtx, host)

type
  PoolPick = tuple[ui: int, isRoute: bool, host: string, port: int, tls: bool]

proc pickPool(px: HttpReverseProxy, route: ProxyRoute,
              clientIp: string, nowMs: int64): PoolPick =
  if route != nil and route.upstreams.len > 0:
    let lb = route.lb
    let ui =
      if lb == LbIpHash: route.pickRouteUpstreamForIp(clientIp, nowMs)
      else: route.pickRouteUpstream(nowMs)
    if ui < 0:
      return (ui: -1, isRoute: true, host: "", port: 0, tls: false)
    let u = route.upstreams[ui]
    return (ui: ui, isRoute: true, host: u.host, port: u.port, tls: u.tls)
  let ui =
    if px.lb == LbIpHash: px.pickUpstreamForIp(clientIp, nowMs)
    else: px.pickUpstream(nowMs)
  if ui < 0:
    return (ui: -1, isRoute: false, host: "", port: 0, tls: false)
  let u = px.upstreams[ui]
  (ui: ui, isRoute: false, host: u.host, port: u.port, tls: u.tls)

proc settlePickSuccess(px: HttpReverseProxy, route: ProxyRoute,
                       pick: PoolPick, code: HttpCode) =
  if pick.isRoute and route != nil:
    settleInflightAt(route.upstreams, pick.ui)
    if code.int >= 500:
      inc route.failed
      inc px.failed
      recordRouteFail(route, pick.ui, monoMs())
    else:
      inc route.forwarded
      inc px.forwarded
      recordRouteSuccess(route, pick.ui)
  else:
    px.settleUpstream(pick.ui, code)

proc settlePickErr(px: HttpReverseProxy, route: ProxyRoute, pick: PoolPick) =
  if pick.isRoute and route != nil:
    settleInflightAt(route.upstreams, pick.ui)
    inc route.failed
    inc px.failed
    recordRouteFail(route, pick.ui, monoMs())
  else:
    px.settleUpstreamErr(pick.ui)

proc settlePickAbort(px: HttpReverseProxy, route: ProxyRoute, pick: PoolPick) =
  if pick.isRoute and route != nil:
    settleRouteUpstreamAbort(route, pick.ui)
  else:
    px.settleUpstreamAbort(pick.ui)

proc openTunnel(px: HttpReverseProxy, req: HttpRequest, res: HttpResponse,
                fut: Future[void], route: ProxyRoute = nil) =
  ## CONNECT: 200 + hijack the connection into a raw TCP tunnel to the
  ## load-balanced upstream (never the client-supplied authority).
  let nowMs = monoMs()
  let cip = req.clientIpOf()
  let pick = px.pickPool(route, cip, nowMs)
  if pick.ui < 0:
    if route != nil: inc route.rejected
    inc px.rejected
    if req.conn.state == Connected:
      res.sendError(Http503, "No healthy upstream")
    if not fut.finished: fut.complete()
    return
  if req.conn.state != Connected:
    px.settlePickAbort(route, pick)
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
  let pair = TunnelPair(client: conn, pending: @[], hsDone: true)
  let captured = pick
  let capturedRoute = route
  px.armClientTunnel(conn, pair)
  if pick.isRoute and route != nil:
    inc route.forwarded
  inc px.forwarded
  # Settle the LB pick as a success: the tunnel itself has no status code
  # and mid-tunnel errors must not touch LB accounting (see onError below).
  if pick.isRoute and route != nil:
    settleInflightAt(route.upstreams, pick.ui)
    recordRouteSuccess(route, pick.ui)
  else:
    settleInflightAt(px.upstreams, pick.ui)
    recordSuccessAt(px.upstreams, pick.ui)
  px.loop.connect(pick.host, pick.port,
    onConnect = proc(upstream: Connection) =
      if pair.client.state == Closed:
        upstream.close()
        px.settlePickAbort(capturedRoute, captured)
        return
      if captured.tls:
        try:
          px.wrapUpstreamTls(upstream, captured.host)
        except CatchableError:
          upstream.close()
          px.settlePickErr(capturedRoute, captured)
          px.teardownTunnel(pair)
          return
      pair.upstream = upstream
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
        px.settlePickErr(capturedRoute, captured)
      px.teardownTunnel(pair)
  )
  if not fut.finished: fut.complete()

proc openWsTunnel(px: HttpReverseProxy, req: HttpRequest, res: HttpResponse,
                  fut: Future[void], route: ProxyRoute,
                  outgoingPath: string, fwdExtra: seq[(string, string)]) =
  ## WS passthrough: forward the upgrade handshake over raw TCP to the
  ## LB upstream, relay the 101, then pipe frames both ways. The target
  ## comes from LB, never from the client request.
  let nowMs = monoMs()
  let cip = req.clientIpOf()
  let pick = px.pickPool(route, cip, nowMs)
  if pick.ui < 0:
    if route != nil: inc route.rejected
    inc px.rejected
    if req.conn.state == Connected:
      res.sendError(Http503, "No healthy upstream")
    if not fut.finished: fut.complete()
    return
  if req.conn.state != Connected:
    px.settlePickAbort(route, pick)
    if not fut.finished: fut.complete()
    return
  # Build the upstream handshake: request line + Host + forwarded headers.
  # Upgrade/Connection/Sec-WebSocket-* are end-to-end here (unlike plain
  # proxying, where they are hop-by-hop and stripped).
  let authority = pick.host &
    (if pick.port == 80 or pick.port == 443: "" else: ":" & $pick.port)
  var head = "GET " & outgoingPath & " HTTP/1.1\r\nHost: " & authority & "\r\n"
  let reqHdrs = req.getHeaders()
  let extra = connectionTokens(reqHdrs)
  for k, v in reqHdrs.pairs():
    let kl = k.toLowerAscii()
    if kl == "host" or kl == "content-length" or kl == "content_length":
      continue
    if kl == "connection" or kl == "keep-alive" or kl == "upgrade":
      continue
    if kl == "proxy-authenticate" or kl == "proxy-authorization" or
       kl == "te" or kl == "trailer" or kl == "transfer-encoding" or
       kl == "expect":
      continue
    var skip = false
    for t in extra:
      if cmpIgnoreCase(k, t) == 0:
        skip = true
        break
    if not skip:
      head.add(k & ": " & v & "\r\n")
  var xff = ""
  for k, v in reqHdrs.pairs():
    if cmpIgnoreCase(k, "x-forwarded-for") == 0:
      xff = v
      break
  head.add("X-Forwarded-For: " &
    (if xff.len > 0: xff & ", " & cip else: cip) & "\r\n")
  head.add("X-Forwarded-Proto: " &
    (if px.server.sslCtx != nil: "https" else: "http") & "\r\n")
  head.add("X-Forwarded-Host: " & $req.getHeaderValue("host") & "\r\n")
  if px.viaValue.len > 0:
    head.add("Via: " & px.viaValue & "\r\n")
  for kv in fwdExtra:
    head.add(kv[0] & ": " & kv[1] & "\r\n")
  head.add("Connection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
  let conn = res.getConn()
  res.markSent()
  px.server.removeSession(conn)
  let pair = TunnelPair(client: conn, pending: @[], hsBuf: @[],
                        hsDone: false, wsMode: true)
  let captured = pick
  let capturedRoute = route
  let totalMs =
    if route != nil and route.totalTimeoutMs > 0: route.totalTimeoutMs
    else: px.totalTimeoutMs
  px.armClientTunnel(conn, pair)
  if not fut.finished: fut.complete()
  if totalMs > 0:
    let cap = pair
    discard px.loop.addTimer(totalMs) do (id: int):
      if not cap.hsDone and cap.upstream == nil:
        px.teardownTunnel(cap)
      elif not cap.hsDone and cap.client.state != Closed:
        # Handshake never completed: fail closed, free the half-open pair.
        px.teardownTunnel(cap)
  px.loop.connect(pick.host, pick.port,
    onConnect = proc(upstream: Connection) =
      if pair.client.state == Closed:
        upstream.close()
        px.settlePickAbort(capturedRoute, captured)
        return
      if captured.tls:
        try:
          px.wrapUpstreamTls(upstream, captured.host)
        except CatchableError:
          upstream.close()
          px.settlePickErr(capturedRoute, captured)
          if pair.client.state == Connected:
            discard pair.client.send(
              "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
          px.teardownTunnel(pair)
          return
      pair.upstream = upstream
      discard upstream.send(head)
    ,
    onData = proc(upstream: Connection, data: openArray[byte]) =
      if pair.client.state == Closed:
        px.teardownTunnel(pair)
        return
      if not pair.hsDone:
        let old = pair.hsBuf.len
        pair.hsBuf.setLen(old + data.len)
        copyMem(addr pair.hsBuf[old], unsafeAddr data[0], data.len)
        if pair.hsBuf.len > 65536:
          px.settlePickErr(capturedRoute, captured)
          px.teardownTunnel(pair)
          return
        let s = cast[string](pair.hsBuf)
        let term = s.find("\r\n\r\n")
        if term < 0:
          return
        let headBlock = s[0 ..< term]
        let eol = headBlock.find("\r\n")
        let statusLine =
          if eol >= 0: headBlock[0 ..< eol] else: headBlock
        var code = -1
        let sp = statusLine.find(' ')
        if sp >= 0 and statusLine.len >= sp + 4:
          try:
            code = parseInt(statusLine[sp + 1 ..< sp + 4])
          except ValueError:
            discard
        if code == 101:
          pair.hsDone = true
          px.settlePickSuccess(capturedRoute, captured, Http101)
          discard pair.client.send(pair.hsBuf)
          pair.hsBuf.setLen(0)
          if pair.pending.len > 0:
            discard upstream.send(pair.pending)
            pair.pending.setLen(0)
        else:
          # Forward non-101 (auth failure, etc.) then fail closed.
          if code >= 500:
            px.settlePickErr(capturedRoute, captured)
          elif code >= 0:
            px.settlePickSuccess(capturedRoute, captured, HttpCode(code))
          else:
            px.settlePickErr(capturedRoute, captured)
          discard pair.client.send(pair.hsBuf)
          pair.hsBuf.setLen(0)
          px.teardownTunnel(pair)
      else:
        discard pair.client.send(data)
    ,
    onClose = proc(upstream: Connection) =
      px.teardownTunnel(pair)
    ,
    onError = proc(err: string) =
      if not pair.hsDone:
        px.settlePickErr(capturedRoute, captured)
        if pair.client.state == Connected:
          discard pair.client.send(
            "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
      px.teardownTunnel(pair)
  )

# ── Internal: request handling ───────────────────────────────────────────────

proc forwardResponse(px: HttpReverseProxy, res: HttpResponse,
                     r: HttpClientResponse, route: ProxyRoute = nil) =
  let code = r.getStatusCode()
  res.status(code)
  let hdrs = r.getHeaders()
  let extra = connectionTokens(hdrs)
  var removals = downRemovals(px.downHeaderRules)
  if route != nil:
    for n in downRemovals(route.headerRules):
      removals.add(n)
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
      for rm in removals:
        if cmpIgnoreCase(k, rm) == 0:
          skip = true
          break
    if not skip:
      discard res.header(k, v)
  applyDownRules(res, px.downHeaderRules)
  if route != nil:
    applyDownRules(res, route.headerRules)
  res.send(r.getBody())

proc emitLog(px: HttpReverseProxy, route: ProxyRoute, req: HttpRequest,
              upstream: string, code: int, attempts, startMs: int64,
              msg: string) =
  if px.accessLog == nil: return
  let meth =
    try: req.getMethod()
    except CatchableError: HttpGet
  var host, path: string
  try: host = $req.getHeaderValue("host")
  except CatchableError: discard
  try: path = $req.getUrl()
  except CatchableError: discard
  px.accessLog(ProxyLogEntry(
    routeName: if route != nil: route.name else: "",
    httpMethod: meth, host: host, path: path, upstream: upstream,
    code: code, attempts: attempts, durationMs: monoMs() - startMs, msg: msg))

proc buildForwardHeaders(px: HttpReverseProxy, req: HttpRequest,
                         route: ProxyRoute): seq[(string, string)] =
  ## Single pass: forwardable headers + X-Forwarded-For chain in one scan,
  ## presized (no growth reallocs). The XFF value is assembled once.
  let reqHdrs = req.getHeaders()
  let extra = connectionTokens(reqHdrs)
  result = newSeqOfCap[(string, string)](reqHdrs.len + 5)
  var xff = ""
  var xffSet = false
  for k, v in reqHdrs.pairs():
    if not xffSet and cmpIgnoreCase(k, "x-forwarded-for") == 0:
      xff = v
      xffSet = true
    if not isHopByHop(k, extra):
      result.add((k, v))
  let cip = req.clientIpOf()
  buffaloScope:
    var sb {.buffalo.}: StaticBuffer[byte, 512]
    if xff.len > 0:
      if xff.len + 2 + cip.len > 512:
        result.add(("X-Forwarded-For", xff & ", " & cip))
      else:
        sb.appendMany(xff)
        sb.appendMany(", ")
        sb.appendMany(cip)
        result.add(("X-Forwarded-For", sb.toString()))
    else:
      result.add(("X-Forwarded-For", cip))
  result.add(("X-Forwarded-Proto",
    if px.server.sslCtx != nil: "https" else: "http"))
  result.add(("X-Forwarded-Host", $req.getHeaderValue("host")))
  if px.viaValue.len > 0:
    result.add(("Via", px.viaValue))
  var tmp = result
  applyUpRules(tmp, px.upHeaderRules)
  if route != nil:
    applyUpRules(tmp, route.headerRules)
  result = move(tmp)

proc handleProxyRequest(px: HttpReverseProxy, req: HttpRequest,
                        res: HttpResponse): Future[void] =
  let fut = newFuture[void]()
  result = fut
  let startMs = monoMs()
  let route = px.matchRoute(req)
  let meth = req.getMethod()
  var origUrl = ""
  try: origUrl = $req.getUrl()
  except CatchableError: origUrl = "/"
  let rw =
    if route != nil: route.rewrite
    else: ProxyRewrite()
  # Redirect short-circuit (no upstream touched).
  if rw.redirectCode != 0:
    let target = redirectTarget(origUrl, rw)
    if req.conn.state == Connected:
      res.status(HttpCode(rw.redirectCode))
      discard res.header("Location", target)
      res.send("")
    px.emitLog(route, req, "", rw.redirectCode, 0, startMs, "redirect")
    if not fut.finished: fut.complete()
    return fut
  # Before hooks: global then route. A hook that sends a response returns
  # ProxyResponded to skip proxying.
  if px.beforeAll != nil:
    try:
      if px.beforeAll(req, res, route) == ProxyResponded:
        px.emitLog(route, req, "", 0, 0, startMs,
          "before-hook")
        if not fut.finished: fut.complete()
        return fut
    except CatchableError as e:
      if req.conn.state == Connected:
        res.sendError(Http500, "Proxy hook failed")
      px.emitLog(route, req, "", 500, 0, startMs, e.msg)
      if not fut.finished: fut.complete()
      return fut
  if route != nil and route.before != nil:
    try:
      if route.before(req, res, route) == ProxyResponded:
        px.emitLog(route, req, "", 0, 0, startMs,
          "before-hook")
        if not fut.finished: fut.complete()
        return fut
    except CatchableError as e:
      if req.conn.state == Connected:
        res.sendError(Http500, "Proxy hook failed")
      px.emitLog(route, req, "", 500, 0, startMs, e.msg)
      if not fut.finished: fut.complete()
      return fut
  if req.streamPath.len > 0 or req.streamer != nil:
    # Spooled request bodies (temp file / multipart streamer) cannot be
    # re-emitted upstream in v1: fail closed instead of truncating.
    if req.conn.state == Connected:
      res.sendError(Http413, "Request body too large to proxy")
      inc px.failed
      if route != nil: inc route.failed
    px.emitLog(route, req, "", 413, 0, startMs, "spooled body rejected")
    if not fut.finished: fut.complete()
    return fut
  if meth == HttpConnect:
    px.openTunnel(req, res, fut, route)
    return fut
  if req.isWsUpgrade() and px.wsEnabled(route):
    let outPath =
      if route == nil: origUrl
      else: applyRewrite(origUrl, rw)
    var extraRules: seq[(string, string)] = @[]
    for r in px.upHeaderRules:
      if r.dir == HUp and r.action != HRemove:
        extraRules.add((r.name, r.value))
    if route != nil:
      for r in route.headerRules:
        if r.dir == HUp and r.action != HRemove:
          extraRules.add((r.name, r.value))
    px.openWsTunnel(req, res, fut, route, outPath, extraRules)
    return fut
  let outPath =
    if route == nil: origUrl
    else: applyRewrite(origUrl, rw)
  var fwd = px.buildForwardHeaders(req, route)
  let retry = px.effectiveRetry(route)
  let totalMs =
    if route != nil and route.totalTimeoutMs > 0: route.totalTimeoutMs
    else: px.totalTimeoutMs
  let routeConnectMs = if route != nil: route.connectMs else: 0
  let routeReadMs = if route != nil: route.readMs else: 0
  let body = req.getBody()
  var attemptsMade = 0
  var lastUpstream = ""
  proc attempt(remaining: int) =
    if req.conn.state != Connected:
      if not fut.finished: fut.complete()
      return
    let nowMs = monoMs()
    let cip = req.clientIpOf()
    let pick = px.pickPool(route, cip, nowMs)
    if pick.ui < 0:
      if route != nil: inc route.rejected
      inc px.rejected
      if req.conn.state == Connected:
        res.sendError(Http503, "No healthy upstream")
      px.emitLog(route, req, "", 503, attemptsMade, startMs,
        "no healthy upstream")
      if not fut.finished: fut.complete()
      return
    inc attemptsMade
    lastUpstream = pick.host & ":" & $pick.port
    let scheme = if pick.tls: "https" else: "http"
    let authority = pick.host &
      (if (scheme == "http" and pick.port == 80) or
          (scheme == "https" and pick.port == 443): ""
       else: ":" & $pick.port)
    # Single-alloc URL: scratch assembly + one copy-out (the owned string
    # must outlive this scope into the async callbacks). Heap fallback
    # past 2 KiB (absurd hosts/paths).
    var url: string
    if scheme.len + 3 + authority.len + outPath.len <= 2048:
      buffaloScope:
        var ub {.buffalo.}: StaticBuffer[byte, 2048]
        ub.appendMany(scheme)
        ub.appendMany("://")
        ub.appendMany(authority)
        ub.appendMany(outPath)
        url = ub.toString()
    else:
      url = scheme & "://" & authority & outPath
    let savedConnect = px.client.connectTimeoutMs
    let savedRead = px.client.readTimeoutMs
    if routeConnectMs > 0: px.client.connectTimeoutMs = routeConnectMs
    if routeReadMs > 0: px.client.readTimeoutMs = routeReadMs
    try:
      discard requestImpl(px.client, px.loop, meth, url, body, fwd, "",
          totalMs,
        onResponse = proc(r: HttpClientResponse) =
          px.client.connectTimeoutMs = savedConnect
          px.client.readTimeoutMs = savedRead
          let code = r.getStatusCode()
          if code.retryableCode(retry.retryOn) and remaining > 1 and
             req.conn.state == Connected:
            px.settlePickErr(route, pick)
            attempt(remaining - 1)
            return
          if code.int >= 500:
            px.settlePickErr(route, pick)
          else:
            px.settlePickSuccess(route, pick, code)
          if req.conn.state == Connected:
            if route != nil and route.after != nil:
              try: route.after(req, res, route, code)
              except CatchableError: discard
            if px.afterAll != nil:
              try: px.afterAll(req, res, route, code)
              except CatchableError: discard
            px.forwardResponse(res, r, route)
          px.emitLog(route, req, lastUpstream, code.int, attemptsMade,
            startMs, "")
          if not fut.finished: fut.complete()
        ,
        onBodyData = nil,
        onError = proc(msg: string) =
          px.client.connectTimeoutMs = savedConnect
          px.client.readTimeoutMs = savedRead
          let retryable = retryableErr(msg, retry.retryOn) != {}
          if retryable and remaining > 1 and
             req.conn.state == Connected:
            px.settlePickErr(route, pick)
            attempt(remaining - 1)
            return
          px.settlePickErr(route, pick)
          var code = 502
          if msg.contains("timed out") or msg.contains("timeout"):
            code = 504
          if req.conn.state == Connected:
            if code == 504:
              res.sendError(Http504, "Gateway Timeout")
            else:
              res.sendError(Http502, "Bad Gateway")
          px.emitLog(route, req, lastUpstream, code, attemptsMade, startMs,
            msg)
          if not fut.finished: fut.complete()
      )
    except HttpError as e:
      px.client.connectTimeoutMs = savedConnect
      px.client.readTimeoutMs = savedRead
      let retryable = retryableErr(e.msg, retry.retryOn) != {}
      if retryable and remaining > 1 and req.conn.state == Connected:
        px.settlePickErr(route, pick)
        attempt(remaining - 1)
        return
      px.settlePickErr(route, pick)
      if req.conn.state == Connected:
        res.sendError(Http502, "Bad Gateway")
      px.emitLog(route, req, lastUpstream, 502, attemptsMade, startMs, e.msg)
      if not fut.finished: fut.complete()
  attempt(max(retry.attempts, 1))
  return fut

proc runHealthChecks(px: HttpReverseProxy) =
  if px.closed: return
  let nowMs = monoMs()
  template checkOne(upstreams: var seq[Upstream],
                    onOk, onFail: untyped) =
    for i in 0 ..< upstreams.len:
      if upstreams[i].healthBusy: continue
      upstreams[i].healthBusy = true
      let ui = i
      let up = upstreams[ui]
      let scheme = if up.tls: "https" else: "http"
      let url = scheme & "://" & up.host & ":" & $up.port & px.healthPath
      try:
        discard requestImpl(px.client, px.loop, HttpGet, url, [],
            [("Connection", "close")], "", 5_000,
          onResponse = proc(r: HttpClientResponse) =
            upstreams[ui].healthBusy = false
            if r.getStatusCode().int < 400:
              onOk(ui)
            else:
              onFail(ui)
          ,
          onBodyData = nil,
          onError = proc(msg: string) =
            upstreams[ui].healthBusy = false
            onFail(ui)
        )
      except HttpError:
        upstreams[ui].healthBusy = false
        onFail(ui)
  if px.healthPath.len > 0:
    checkOne(px.upstreams,
      (proc(ui: int) = px.recordSuccess(ui)),
      (proc(ui: int) = px.recordFail(ui, nowMs)))
  for route in px.routes:
    let hp =
      if route.healthPath.len > 0: route.healthPath else: px.healthPath
    if hp.len == 0: continue
    for i in 0 ..< route.upstreams.len:
      if route.upstreams[i].healthBusy: continue
      route.upstreams[i].healthBusy = true
      let ui = i
      let up = route.upstreams[ui]
      let scheme = if up.tls: "https" else: "http"
      let url = scheme & "://" & up.host & ":" & $up.port & hp
      let captured = route
      try:
        discard requestImpl(px.client, px.loop, HttpGet, url, [],
            [("Connection", "close")], "", 5_000,
          onResponse = proc(r: HttpClientResponse) =
            captured.upstreams[ui].healthBusy = false
            if r.getStatusCode().int < 400:
              recordRouteSuccess(captured, ui)
            else:
              recordRouteFail(captured, ui, nowMs)
          ,
          onBodyData = nil,
          onError = proc(msg: string) =
            captured.upstreams[ui].healthBusy = false
            recordRouteFail(captured, ui, nowMs)
        )
      except HttpError:
        route.upstreams[ui].healthBusy = false
        recordRouteFail(route, ui, nowMs)

# ── Construction ─────────────────────────────────────────────────────────────

proc sizeProxyPool*(px: HttpReverseProxy) =
  ## Size the upstream keep-alive pool for proxy fan-in (many concurrent
  ## frontend conns into few upstreams). Applied at construction; call
  ## `setPoolSizes` to tune afterwards.
  px.client.pool.maxPerHost = DefaultProxyMaxIdlePerHost
  px.client.pool.maxTotal = DefaultProxyMaxIdleTotal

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
    routes: @[],
    upHeaderRules: @[],
    downHeaderRules: @[],
    defaultRetry: RetryPolicy(attempts: 1,
      retryOn: {RTransport, RTimeout, R502, R503, R504}),
    wsPassthrough: true,
  )
  let px = result
  px.sizeProxyPool()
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
    routes: @[],
    upHeaderRules: @[],
    downHeaderRules: @[],
    defaultRetry: RetryPolicy(attempts: 1,
      retryOn: {RTransport, RTimeout, R502, R503, R504}),
    wsPassthrough: true,
  )
  let px = result
  px.sizeProxyPool()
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

proc setPoolSizes*(px: HttpReverseProxy, maxIdlePerHost, maxIdleTotal: int) =
  ## Tune the upstream keep-alive pool. Defaults (`DefaultProxyMaxIdlePerHost`
  ## / `DefaultProxyMaxIdleTotal`) suit proxy fan-in; raise them when
  ## fronting more concurrent conns than idle slots, or the excess pays a
  ## fresh dial per request.
  px.client.pool.maxPerHost = max(maxIdlePerHost, 1)
  px.client.pool.maxTotal = max(maxIdleTotal, 1)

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

proc setUpstreamTlsContext*(px: HttpReverseProxy, ctx: SslContext) =
  ## Alias of `setTlsContext`: client context for https/wss upstreams.
  px.client.tlsCtx = ctx

proc setFrontendTls*(px: HttpReverseProxy, certFile, keyFile: string) =
  ## Terminate TLS on the frontend (HTTPS/WSS): every accepted connection
  ## is wrapped with `newServerTlsContext`. Upstream TLS is independent
  ## (see `setUpstreamTlsContext`): termination + re-encryption composes.
  px.server.sslCtx = newServerTlsContext(certFile, keyFile)

# ── Routes (code-first nginx/caddy-style config) ─────────────────────────────

proc newProxyRoute*(name: string,
                    hostExact = "", hostSuffix = "",
                    pathPrefix = "", pathExact = "",
                    methods: set[HttpMethod] = {},
                    headerName = "", headerValue = ""): ProxyRoute =
  ## Code-first route. Empty match fields are wildcards; first-match wins
  ## in `addRoute` order, so add specific routes before general ones.
  ProxyRoute(
    name: name,
    match: ProxyMatch(hostExact: hostExact, hostSuffix: hostSuffix,
      pathPrefix: pathPrefix, pathExact: pathExact, methods: methods,
      headerName: headerName, headerValue: headerValue),
    upstreams: @[], wcurrent: @[],
    lb: LbRoundRobin,
    maxFails: DefaultProxyMaxFails,
    cooldownMs: DefaultProxyCooldownMs,
    wsPassthrough: true,
  )

proc addRoute*(px: HttpReverseProxy, route: ProxyRoute) =
  ## Append a route (first-match wins). A route with no upstreams falls
  ## back to the default pool at request time.
  if route == nil:
    raise newException(ValueError, "addRoute: nil route")
  px.routes.add(route)

proc removeRoute*(px: HttpReverseProxy, name: string): bool =
  ## Remove the first route called `name`. Returns true when removed.
  for i in 0 ..< px.routes.len:
    if px.routes[i].name == name:
      px.routes.del(i)
      return true
  false

proc clearRoutes*(px: HttpReverseProxy) =
  ## Drop all routes (back to legacy single-pool behavior).
  px.routes.setLen(0)

proc addUpstream*(route: ProxyRoute, host: string, port: int,
                  weight: int = 1, tls: bool = false) =
  ## Route-scoped upstream. `tls` is recorded; the proxy must have an
  ## upstream TLS context before dialing (validated at dial time so routes
  ## can be built before `setUpstreamTlsContext`).
  if host.len == 0 or port <= 0 or port > 65535:
    raise newException(ValueError, "addUpstream: bad host/port")
  route.upstreams.add(Upstream(host: host, port: port, tls: tls,
    weight: max(weight, 1), alive: true))
  route.wcurrent.add(0)

proc setLB*(route: ProxyRoute, policy: LbPolicy) =
  route.lb = policy

proc setHealthPolicy*(route: ProxyRoute, maxFails: int, cooldownMs: int64) =
  route.maxFails = max(maxFails, 1)
  route.cooldownMs = max(cooldownMs, 0)

proc setTimeouts*(route: ProxyRoute, connectMs, readMs, totalMs: int) =
  route.connectMs = connectMs
  route.readMs = readMs
  route.totalTimeoutMs = totalMs

proc setRetryPolicy*(route: ProxyRoute, attempts: int,
                     retryOn: set[RetryReason] = nginxRetryOn()) =
  ## nginx-like `proxy_next_upstream`: try up to `attempts` upstreams when
  ## the failure class is in `retryOn`.
  route.retry = RetryPolicy(attempts: max(attempts, 1), retryOn: retryOn)

proc setActiveHealth*(route: ProxyRoute, path: string) =
  ## Per-route active health path (uses the proxy health interval).
  route.healthPath = path

proc setWsPassthrough*(route: ProxyRoute, enabled: bool) =
  route.wsPassthrough = enabled

proc setBefore*(route: ProxyRoute, hook: ProxyBeforeHook) =
  route.before = hook

proc setAfter*(route: ProxyRoute, hook: ProxyAfterHook) =
  route.after = hook

proc headerUpSet*(route: ProxyRoute, name, value: string) =
  route.headerRules.add(ProxyHeaderRule(dir: HUp, action: HSet,
    name: name, value: value))

proc headerUpAdd*(route: ProxyRoute, name, value: string) =
  route.headerRules.add(ProxyHeaderRule(dir: HUp, action: HAdd,
    name: name, value: value))

proc headerUpRemove*(route: ProxyRoute, name: string) =
  route.headerRules.add(ProxyHeaderRule(dir: HUp, action: HRemove, name: name))

proc headerDownSet*(route: ProxyRoute, name, value: string) =
  route.headerRules.add(ProxyHeaderRule(dir: HDown, action: HSet,
    name: name, value: value))

proc headerDownAdd*(route: ProxyRoute, name, value: string) =
  route.headerRules.add(ProxyHeaderRule(dir: HDown, action: HAdd,
    name: name, value: value))

proc headerDownRemove*(route: ProxyRoute, name: string) =
  route.headerRules.add(ProxyHeaderRule(dir: HDown, action: HRemove,
    name: name))

proc setRewrite*(route: ProxyRoute, stripPrefix = "", addPrefix = "",
                 setPath = "") =
  route.rewrite = ProxyRewrite(stripPrefix: stripPrefix, addPrefix: addPrefix,
    setPath: setPath, redirectCode: route.rewrite.redirectCode,
    redirectTarget: route.rewrite.redirectTarget)

proc setRedirect*(route: ProxyRoute, code: int, target: string) =
  ## Short-circuit redirect: `target` supports "{path}" which expands to
  ## the original path+query, else the remainder after `stripPrefix`.
  if code notin [301, 302, 303, 307, 308]:
    raise newException(ValueError, "setRedirect: bad code")
  route.rewrite.redirectCode = code
  route.rewrite.redirectTarget = target

# ── Global policy ────────────────────────────────────────────────────────────

proc setRetryPolicy*(px: HttpReverseProxy, attempts: int,
                     retryOn: set[RetryReason] = nginxRetryOn()) =
  ## nginx-like default for the default pool and routes without their own
  ## policy. `attempts = 1` (default) preserves the legacy no-retry behavior.
  px.defaultRetry = RetryPolicy(attempts: max(attempts, 1), retryOn: retryOn)

proc setNginxRetry*(px: HttpReverseProxy, attempts: int) =
  ## Shorthand: `attempts` tries with the nginx-like set
  ## (transport/timeout/502/503/504).
  px.setRetryPolicy(attempts, nginxRetryOn())

proc setWsPassthrough*(px: HttpReverseProxy, enabled: bool) =
  px.wsPassthrough = enabled

proc headerUpSet*(px: HttpReverseProxy, name, value: string) =
  px.upHeaderRules.add(ProxyHeaderRule(dir: HUp, action: HSet,
    name: name, value: value))

proc headerUpAdd*(px: HttpReverseProxy, name, value: string) =
  px.upHeaderRules.add(ProxyHeaderRule(dir: HUp, action: HAdd,
    name: name, value: value))

proc headerUpRemove*(px: HttpReverseProxy, name: string) =
  px.upHeaderRules.add(ProxyHeaderRule(dir: HUp, action: HRemove, name: name))

proc headerDownSet*(px: HttpReverseProxy, name, value: string) =
  px.downHeaderRules.add(ProxyHeaderRule(dir: HDown, action: HSet,
    name: name, value: value))

proc headerDownAdd*(px: HttpReverseProxy, name, value: string) =
  px.downHeaderRules.add(ProxyHeaderRule(dir: HDown, action: HAdd,
    name: name, value: value))

proc headerDownRemove*(px: HttpReverseProxy, name: string) =
  px.downHeaderRules.add(ProxyHeaderRule(dir: HDown, action: HRemove,
    name: name))

proc setBeforeAll*(px: HttpReverseProxy, hook: ProxyBeforeHook) =
  px.beforeAll = hook

proc setAfterAll*(px: HttpReverseProxy, hook: ProxyAfterHook) =
  px.afterAll = hook

proc setAccessLog*(px: HttpReverseProxy, cb: ProxyAccessLog) =
  px.accessLog = cb

# ── Admin (runtime, loop thread) ─────────────────────────────────────────────

proc findUpstream(upstreams: seq[Upstream], host: string,
                  port: int): int =
  for i, u in upstreams:
    if u.host == host and u.port == port:
      return i
  -1

proc removeUpstream*(px: HttpReverseProxy, host: string, port: int): bool =
  let i = px.upstreams.findUpstream(host, port)
  if i < 0: return false
  px.upstreams.del(i)
  px.wcurrent.del(i)
  true

proc pauseUpstream*(px: HttpReverseProxy, host: string, port: int): bool =
  let i = px.upstreams.findUpstream(host, port)
  if i < 0: return false
  px.upstreams[i].alive = false
  px.upstreams[i].cooldownUntilMs = high(int64)
  true

proc resumeUpstream*(px: HttpReverseProxy, host: string, port: int): bool =
  let i = px.upstreams.findUpstream(host, port)
  if i < 0: return false
  px.upstreams[i].alive = true
  px.upstreams[i].consecFails = 0
  px.upstreams[i].probing = false
  px.upstreams[i].cooldownUntilMs = 0
  true

proc removeUpstream*(route: ProxyRoute, host: string, port: int): bool =
  let i = route.upstreams.findUpstream(host, port)
  if i < 0: return false
  route.upstreams.del(i)
  route.wcurrent.del(i)
  true

proc pauseUpstream*(route: ProxyRoute, host: string, port: int): bool =
  let i = route.upstreams.findUpstream(host, port)
  if i < 0: return false
  route.upstreams[i].alive = false
  route.upstreams[i].cooldownUntilMs = high(int64)
  true

proc resumeUpstream*(route: ProxyRoute, host: string, port: int): bool =
  let i = route.upstreams.findUpstream(host, port)
  if i < 0: return false
  route.upstreams[i].alive = true
  route.upstreams[i].consecFails = 0
  route.upstreams[i].probing = false
  route.upstreams[i].cooldownUntilMs = 0
  true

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
