## examples/l7proxy_bench.nim — bench topology for the L7 reverse proxy.
##
## Starts N plain backends returning a fixed-size body, optionally fronted
## by an `HttpReverseProxy`. Used by `scripts/bench_l7proxy.sh` with `wrk`.
##
## Flags (all optional, `--key=value`):
##   --mode=direct|proxy|backend
##     direct:  backends only (wrk hits backend 0) — baseline, one process.
##     proxy:   proxy frontend only (upstreams at backendBase ports);
##              run a `backend` process alongside so the proxy loop does
##              proxy work only (fair two-process topology).
##     backend: backends only (loopback origins for a `proxy` process).
##   --backends=2          number of backends
##   --body=13             response body bytes (repeating 'x')
##   --routes=0            route-table entries; request matches the LAST one
##                         (worst-case linear scan) at /r<routes-1>/hello
##   --rules=0             global header rules each way (X-Bench-Up-i / Down-i)
##   --retry=1             total attempts (2 = nginx-like failover path armed)
##   --poisonfirst         backend 0 answers 500 (failover/5xx-forwarding cell)
##   --proxyPort=9180      frontend port (proxy mode)
##   --backendBase=9181    first backend port
##
## Examples:
##   nim c -d:release examples/l7proxy_bench.nim
##   ./examples/l7proxy_bench --mode=proxy --backends=2 --body=13 &
##   wrk -t4 -c100 -d10s --latency http://127.0.0.1:9180/hello

import ../src/powpow
import std/httpcore except HttpMethod
import std/[strutils, os]

proc argVal(key, default: string): string =
  for i in 1 .. paramCount():
    let p = paramStr(i)
    if p.startsWith("--" & key & "="):
      return p[(key.len + 3) .. ^1]
  default

proc argFlag(key: string): bool =
  for i in 1 .. paramCount():
    if paramStr(i) == "--" & key:
      return true
  false

let mode = argVal("mode", "proxy")
let nBackends = max(argVal("backends", "2").parseInt(), 1)
let bodyLen = max(argVal("body", "13").parseInt(), 1)
let nRoutes = max(argVal("routes", "0").parseInt(), 0)
let nRules = max(argVal("rules", "0").parseInt(), 0)
let retryAttempts = max(argVal("retry", "1").parseInt(), 1)
let retry500 = argFlag("retry500")
let poisonFirst = argFlag("poisonfirst")
let proxyPort = argVal("proxyPort", "9180").parseInt()
let backendBase = argVal("backendBase", "9181").parseInt()

let payload = "x".repeat(bodyLen)

var benchPayload: string
benchPayload = payload

let loop = newLoop()

# ── Backends ─────────────────────────────────────────────────────────────────

proc startBackend(loop: Loop, port: int, poisoned: bool, tag: string) =
  ## One backend per call: proc params give each handler its own captures
  ## (loop-body `var`s would be shared across iterations' closures).
  let srv = newHttpServer(loop)
  srv.handler = proc(req: HttpRequest, res: HttpResponse) {.gcsafe.} =
    {.gcsafe.}:
      if poisoned:
        res.status(Http500)
        res.send("poisoned")
        return
      res.status(Http200)
      res.header("Content-Type", "text/plain")
      res.send(benchPayload)
  srv.listen("127.0.0.1", port)
  echo "backend ", tag, " on 127.0.0.1:", port,
    (if poisoned: " (poisoned 500)" else: ""), " body=", benchPayload.len, "B"

if mode != "proxy":
  for bi in 0 ..< nBackends:
    startBackend(loop, backendBase + bi, poisonFirst and bi == 0, "b" & $bi)

# ── Proxy frontend ───────────────────────────────────────────────────────────

if mode == "proxy":
  let proxy = newReverseProxy(loop)
  for bi in 0 ..< nBackends:
    proxy.addUpstream("127.0.0.1", backendBase + bi)
  if retryAttempts > 1:
    if retry500:
      proxy.setRetryPolicy(retryAttempts,
        {R500, R502, R503, R504, RTransport, RTimeout})
    else:
      proxy.setNginxRetry(retryAttempts)
  for i in 0 ..< nRules:
    proxy.headerUpSet("X-Bench-Up-" & $i, "1")
    proxy.headerDownSet("X-Bench-Down-" & $i, "1")
  for i in 0 ..< nRoutes:
    let r = newProxyRoute("r" & $i, pathPrefix = "/r" & $i & "/")
    r.addUpstream("127.0.0.1", backendBase + (i mod nBackends))
    proxy.addRoute(r)
  proxy.setHealthPolicy(1_000_000, 60_000)  # never mark down during bench
  proxy.listen("0.0.0.0", proxyPort)
  echo "proxy on 0.0.0.0:", proxyPort, " routes=", nRoutes,
    " rules(each way)=", nRules, " retry=", retryAttempts
  echo "READY target=http://127.0.0.1:" & $proxyPort & "/" &
    (if nRoutes > 0: "r" & $(nRoutes - 1) & "/hello" else: "hello")
else:
  echo "READY target=http://127.0.0.1:" & $backendBase & "/hello"

flushFile(stdout)
loop.run()
