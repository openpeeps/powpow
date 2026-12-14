## examples/http_proxy.nim — HTTP (L7) reverse proxy demo.
##
## Demonstrates `HttpReverseProxy`: a frontend that forwards each request
## to a pool of HTTP/1.1 upstreams over reused keep-alive connections, with
## code-first routing (nginx/caddy-style, no DSL), header transforms,
## nginx-like retries, hooks, WS passthrough, and TLS on either side.
## Compare with `examples/tcp_proxy.nim` (raw TCP) and
## `examples/proxyserver.nim` (high-level TCP `ProxyServer`): here the
## proxy understands HTTP (headers, bodies, status codes), not just bytes.
##
## This file is self-contained: it starts two backend `HttpServer`s on
## :9081/:9082 plus the proxy frontend on :9080, all sharing one `Loop`.
##
## Run:
##   nim c -r examples/http_proxy.nim
##
## Test (round-robin across A/B, /api/ pinned to A with /api stripped):
##   curl http://127.0.0.1:9080/hello?q=1
##   curl http://127.0.0.1:9080/hello?q=1   # hits the other backend
##   curl http://127.0.0.1:9080/api/hello   # always A, seen as /hello
##   curl -X POST http://127.0.0.1:9080/submit -d 'payload-xyz'
##
## CONNECT tunnels raw TCP to the load-balanced upstream (the target comes
## from LB, never from the client request, so this cannot be abused as an
## open relay). `Upgrade: websocket` is tunneled the same way after the
## upstream 101. The `Via` header and `X-Forwarded-*` are appended so
## backends can see what the proxy did.

import ../src/powpow
import std/httpcore except HttpMethod

const ProxyPort = 9080
const BackendAPort = 9081
const BackendBPort = 9082

let loop = newLoop()

# ── Backends ─────────────────────────────────────────────────────────────────

proc backendHandler(tag: string): OnRequestCallback =
  result = proc(req: HttpRequest, res: HttpResponse) {.gcsafe.} =
    if $req.getPath() == "/healthz":
      res.status(Http200)
      res.send("ok")
      return
    let xff = $req.getHeaderValue("x-forwarded-for")
    res.status(Http200)
    res.header("Content-Type", "text/plain; charset=utf-8")
    res.send(tag & ":" & $req.getMethod() & " " & $req.getUrl() &
      " b=" & cast[string](req.getBody()) & " xff=" & xff)

let backendA = newHttpServer(loop)
backendA.handler = backendHandler("A")
backendA.listen("127.0.0.1", BackendAPort)

let backendB = newHttpServer(loop)
backendB.handler = backendHandler("B")
backendB.listen("127.0.0.1", BackendBPort)

echo "backends on 127.0.0.1:" & $BackendAPort & " (A) and 127.0.0.1:" &
  $BackendBPort & " (B)"

# ── Reverse proxy ────────────────────────────────────────────────────────────

let proxy = newReverseProxy(loop)
proxy.addUpstream("127.0.0.1", BackendAPort)
proxy.addUpstream("127.0.0.1", BackendBPort)
# Weighted round-robin: proxy.addUpstream("127.0.0.1", 9083, weight = 2)
# Least-conn / IP-hash LB: proxy.setLB(LbLeastConn) / proxy.setLB(LbIpHash)
proxy.setVia("1.1 powpow-proxy")
proxy.setHealthPolicy(3, 30_000)          # 3 straight failures -> 30s cooldown
proxy.setActiveHealth("/healthz", 5_000)  # GET /healthz every 5s revives downs
proxy.setNginxRetry(2)                    # try a second upstream on
                                          # transport/timeout/502/503/504
proxy.headerDownSet("X-Proxy", "powpow")  # downstream header on every reply
proxy.setAccessLog(proc(e: ProxyLogEntry) {.closure, gcsafe.} =
  echo "proxy ", e.httpMethod, " ", e.path, " -> ", e.upstream,
    " ", e.code, " (", e.attempts, " attempt(s))")
# Timeouts / caps:
# proxy.setTimeouts(connectMs = 5_000, readMs = 10_000, totalMs = 30_000)
# proxy.setMaxBodySize(64 * 1024 * 1024)
# TLS: termination up front, re-encryption to upstreams are independent:
# proxy.setFrontendTls("cert.pem", "key.pem")
# proxy.setUpstreamTlsContext(newClientTlsContext())

# Pinned route: /api/* always goes to A with /api stripped.
let api = newProxyRoute("api", pathPrefix = "/api/")
api.addUpstream("127.0.0.1", BackendAPort)
api.setRewrite(stripPrefix = "/api")
api.headerUpSet("X-Route", "api")
proxy.addRoute(api)

# Host-routed vhost (try: curl -H 'Host: api.test' http://127.0.0.1:9080/):
# let vhost = newProxyRoute("vhost", hostExact = "api.test")
# vhost.addUpstream("127.0.0.1", BackendAPort)
# proxy.addRoute(vhost)

proxy.listen("0.0.0.0", ProxyPort)
echo "L7 reverse proxy on 0.0.0.0:" & $ProxyPort &
  " -> 127.0.0.1:" & $BackendAPort & " + 127.0.0.1:" & $BackendBPort
echo "  Try: curl http://127.0.0.1:" & $ProxyPort & "/hello?q=1"
echo "  Try: curl http://127.0.0.1:" & $ProxyPort & "/api/hello"
echo "  Press Ctrl+C to stop"
proxy.run()
