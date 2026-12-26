## tests/test_servefile_pump.nim — parked file pump for serveFile paths.
##
## The gzip-compress and userspace-TLS file paths used to stream the
## whole file inside the request handler's turn. They now park on the
## session (FilePump) and move at most FilePumpChunksPerTurn chunks per
## loop turn. Cover: content integrity through the pump (gzip chunked,
## userspace TLS identity), per-turn boundedness via the slow-callback
## hook, and keep-alive/pipelining resumption after a pumped download.

import std/httpcore except HttpMethod
import std/[os, strutils, unittest]
import pkg/archive/gzipf
import ../src/powpow

proc genText(size: int): string =
  ## Word-salad text: compresses at realistic gzip rates (not the
  ## near-instant rate of a repeated pattern).
  const words = ["alpha", "bravo", "charlie", "delta", "echo",
                 "foxtrot", "golf", "hotel", "india", "juliet"]
  var x = 88172645463325252'u64
  result = newString(size)
  var i = 0
  while i < size:
    x = x * 6364136223846793005'u64 + 1442695040888963407'u64
    let w = words[int((x shr 33) mod 10)]
    for ch in w:
      if i < size:
        result[i] = ch
        inc i
    if i < size:
      result[i] = ' '
      inc i

proc writeBigFile(dir, name: string, size: int): tuple[path, content: string] =
  discard existsOrCreateDir(dir)
  result.content = genText(size)
  result.path = dir / name
  writeFile(result.path, result.content)

proc dechunk(raw: string, start: int): tuple[body: string, after: int] =
  ## Parse a chunked body starting at `start`; returns the decoded body
  ## and the index just past the terminal chunk.
  var i = start
  while true:
    let eol = raw.find("\r\n", i)
    doAssert eol >= 0, "dechunk: unterminated chunk size"
    var n = 0
    for ch in raw[i ..< eol]:
      n = n * 16 + (if ch in '0' .. '9': ord(ch) - ord('0')
                    elif ch in 'a' .. 'f': ord(ch) - ord('a') + 10
                    elif ch in 'A' .. 'F': ord(ch) - ord('A') + 10
                    else: 0)
    if n == 0:
      return (result.body, eol + 4)
    result.body.add(raw[eol + 2 ..< eol + 2 + n])
    i = eol + 2 + n + 2

proc chunkedComplete(raw: string, start: int): bool =
  ## True once the terminal chunk of the chunked body at `start` is
  ## fully present in `raw` (incomplete input is false). No trailers:
  ## the terminal unit is "0\r\n" plus the final CRLF.
  var i = start
  while i < raw.len:
    let eol = raw.find("\r\n", i)
    if eol < 0:
      return false
    var n = 0
    var hexDone = false
    for ch in raw[i ..< eol]:
      if ch == ';':
        hexDone = true
      if hexDone:
        continue
      n = n * 16 + (if ch in '0' .. '9': ord(ch) - ord('0')
                    elif ch in 'a' .. 'f': ord(ch) - ord('a') + 10
                    elif ch in 'A' .. 'F': ord(ch) - ord('A') + 10
                    else: 0)
    if n == 0:
      return eol + 4 <= raw.len
    i = eol + 2 + n + 2
    if i > raw.len:
      return false
  false

test "gzip_pump_client_roundtrip":
  let dir = getTempDir() / "pp_pump_1"
  let (path, content) = writeBigFile(dir, "big.txt", 300_000)
  let client = newHttpClient(autoDecompress = true)
  let server = newHttpServer(client.getLoop())
  server.compressEnabled = true
  server.handler = proc(req: HttpRequest, res: HttpResponse) {.gcsafe.} =
    {.gcsafe.}:
      discard res.serveFile(req, path)
  server.listen("127.0.0.1", 20031)
  let r = client.get("http://127.0.0.1:20031/big.txt",
                     [("Accept-Encoding", "gzip")])
  check r.getStatusCode() == Http200
  check r.getHeaderValue("content-encoding") == "gzip"
  check r.getBodyString() == content
  server.close()
  client.close()

test "gzip_pump_bounded_turns_slow_hook":
  ## 8 MiB through the gzip pump: work must stay spread across pump
  ## turns instead of landing in one callback (the old synchronous
  ## loop compressed the whole file inside the handler turn).
  ## The bound is proportional, not absolute milliseconds: in a
  ## non-release build every 128 KiB pump turn takes >= 25 ms (measured
  ## locally and on ubuntu-24.04-arm CI: slowCount 61 at a 25 ms hook),
  ## so an absolute threshold calibrated to a release build flakes
  ## there, while a proportional bound still catches the whole-file
  ## turn at any hardware or build speed.
  let dir = getTempDir() / "pp_pump_2"
  let (path, content) = writeBigFile(dir, "big.txt", 8_000_000)
  let loop = newLoop()
  let server = newHttpServer(loop)
  server.compressEnabled = true
  server.handler = proc(req: HttpRequest, res: HttpResponse) {.gcsafe.} =
    {.gcsafe.}:
      discard res.serveFile(req, path)
  server.listen("127.0.0.1", 20032)
  var slowMaxMs: int64 = 0
  var deferredMaxMs: int64 = 0
  var fdMaxMs: int64 = 0
  loop.setSlowHook(1) do (name: string, elapsedMs: int64):
    slowMaxMs = max(slowMaxMs, elapsedMs)
    if name == "deferred":
      deferredMaxMs = max(deferredMaxMs, elapsedMs)
    elif name == "fd":
      fdMaxMs = max(fdMaxMs, elapsedMs)
  var received = ""
  # Transfer window measured client-side (request send to terminal
  # chunk), not loop.run() wall time: EOF delivery after the final
  # chunk is platform-timing dependent (on macOS/kqueue the peer close
  # can arrive with the last data event and never re-fire), which used
  # to park this test on its watchdog instead of measuring anything.
  var startMs: int64 = 0
  var endMs: int64 = 0
  loop.connect("127.0.0.1", 20032,
    onConnect = proc(conn: Connection) =
      startMs = monoMs()
      discard conn.send("GET /big.txt HTTP/1.1\r\nHost: x\r\n" &
        "Accept-Encoding: gzip\r\nConnection: close\r\n\r\n"),
    onData = proc(conn: Connection, data: openArray[byte]) =
      {.gcsafe.}:
        if data.len > 0:
          let oldLen = received.len
          received.setLen(oldLen + data.len)
          copyMem(addr received[oldLen], unsafeAddr data[0], data.len)
        if endMs == 0 and received.endsWith("\r\n0\r\n\r\n"):
          let sep = received.find("\r\n\r\n")
          if sep >= 0 and chunkedComplete(received, sep + 4):
            endMs = monoMs()
            conn.close()
            loop.stop(),
    onClose = proc(conn: Connection) =
      {.gcsafe.}:
        if endMs == 0:
          endMs = monoMs()
        loop.stop()
  )
  # Watchdog only: a slow debug Windows runner needs well over 60 s for
  # this 8 MiB transfer (~600 ms per pump turn worst-case). The server's
  # 30 s read timeout is an inactivity bound — pump turns touch
  # lastActive — so it must not (and no longer does) cut the transfer off.
  discard loop.addTimer(240_000) do (id: int):
    loop.stop()
  loop.run()
  server.close()
  loop.close()
  let totalMs = (if endMs != 0: endMs else: monoMs()) - startMs
  echo "pump_turns: slowMaxMs=", slowMaxMs, " deferredMaxMs=", deferredMaxMs,
       " fdMaxMs=", fdMaxMs, " totalMs=", totalMs,
       " receivedLen=", received.len
  check startMs != 0
  check endMs != 0
  # Proportional bound (see test docstring): the old loop spent ~all of
  # totalMs inside one handler callback; the pump spreads the same work
  # over ~61 turns, so the slowest single callback is a small share.
  check slowMaxMs * 8 < totalMs
  let sep = received.find("\r\n\r\n")
  check sep >= 0
  # Gate on actual framing completeness, not just endMs (onClose also
  # sets endMs, including when a platform close truncates the body;
  # dechunk would then slice past the end and crash instead of failing
  # the check cleanly).
  let complete = sep >= 0 and chunkedComplete(received, sep + 4)
  check complete
  if complete:
    let (gzBody, _) = dechunk(received, sep + 4)
    check gzipDecompress(gzBody) == content

test "gzip_pump_survives_read_timeout_while_progressing":
  ## Regression: pumpTurn must touch lastActive (like SseStream touches
  ## per chunk). The sweep enforces readTimeoutMs as inactivity from
  ## accept/last-request, so a parked pump that never touches it was
  ## killed mid-transfer once accept+readTimeoutMs passed — on slow
  ## Windows CI that truncated this 8 MiB download at ~30 s with a
  ## partial body.
  ##
  ## The timeout must sit well above the largest legitimate gap between
  ## pump turns, yet well below the total transfer time, and the client
  ## must drain at full speed: sleeping in onData (same loop) throttles
  ## the drain of a parked pump's backlog until the pump itself looks
  ## inactive for >1 s (observed on macOS CI: killed at 88,577 bytes),
  ## and a 250 ms timeout flaked on Windows CI where legitimate gaps
  ## reach ~270 ms (debug-gzip turn + delayed-ACK/scheduling quanta,
  ## including the accept-to-first-turn interval). So: no artificial
  ## pacing. The 8 MiB transfer takes ~4 s in a debug build (see the
  ## bounded-turns test above) against a 1.5 s timeout — without the
  ## touch the sweep kills it at accept+1.5 s; with it, every turn
  ## refreshes lastActive and it completes intact. (In a release build
  ## the transfer finishes inside the timeout and this test passes
  ## trivially; CI runs debug.)
  let dir = getTempDir() / "pp_pump_4"
  let (path, content) = writeBigFile(dir, "big.txt", 8_000_000)
  let loop = newLoop()
  let server = newHttpServer(loop)
  server.compressEnabled = true
  server.readTimeoutMs = 1500
  server.timeoutSweepMs = 25
  server.handler = proc(req: HttpRequest, res: HttpResponse) {.gcsafe.} =
    {.gcsafe.}:
      discard res.serveFile(req, path)
  server.listen("127.0.0.1", 20035)
  var received = ""
  var done = false
  loop.connect("127.0.0.1", 20035,
    onConnect = proc(conn: Connection) =
      discard conn.send("GET /big.txt HTTP/1.1\r\nHost: x\r\n" &
        "Accept-Encoding: gzip\r\nConnection: close\r\n\r\n"),
    onData = proc(conn: Connection, data: openArray[byte]) =
      {.gcsafe.}:
        if data.len > 0:
          let oldLen = received.len
          received.setLen(oldLen + data.len)
          copyMem(addr received[oldLen], unsafeAddr data[0], data.len)
        if not done and received.endsWith("\r\n0\r\n\r\n"):
          let sep = received.find("\r\n\r\n")
          if sep >= 0 and chunkedComplete(received, sep + 4):
            done = true
            conn.close()
            loop.stop(),
    onClose = proc(conn: Connection) =
      {.gcsafe.}:
        loop.stop()
  )
  discard loop.addTimer(240_000) do (id: int):
    loop.stop()
  loop.run()
  server.close()
  loop.close()
  echo "pump_timeout: done=", done, " receivedLen=", received.len
  check done
  let sep = received.find("\r\n\r\n")
  check sep >= 0
  if sep >= 0 and chunkedComplete(received, sep + 4):
    let (gzBody, _) = dechunk(received, sep + 4)
    check gzipDecompress(gzBody) == content

test "gzip_pump_pipelined_next_request":
  ## A request pipelined behind a pumped download is held until the
  ## pump finishes, then served on the same connection.
  let dir = getTempDir() / "pp_pump_3"
  let (path, content) = writeBigFile(dir, "big.txt", 300_000)
  let loop = newLoop()
  let server = newHttpServer(loop)
  server.compressEnabled = true
  server.handler = proc(req: HttpRequest, res: HttpResponse) {.gcsafe.} =
    {.gcsafe.}:
      if req.getPath() == "/small":
        res.send("small-ok")
      else:
        discard res.serveFile(req, path)
  server.listen("127.0.0.1", 20033)
  var received = ""
  loop.connect("127.0.0.1", 20033,
    onConnect = proc(conn: Connection) =
      discard conn.send("GET /big.txt HTTP/1.1\r\nHost: x\r\n" &
        "Accept-Encoding: gzip\r\n\r\n" &
        "GET /small HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"),
    onData = proc(conn: Connection, data: openArray[byte]) =
      {.gcsafe.}:
        for b in data:
          received.add(char(b))
        if "small-ok" in received:
          conn.close()
          loop.stop()
    ,
    onClose = proc(conn: Connection) =
      {.gcsafe.}:
        loop.stop()
  )
  discard loop.addTimer(30_000) do (id: int):
    loop.stop()
  loop.run()
  server.close()
  loop.close()
  let sep = received.find("\r\n\r\n")
  check sep >= 0
  let (gzBody, after) = dechunk(received, sep + 4)
  check gzipDecompress(gzBody) == content
  let second = received[after .. ^1]
  check second.startsWith("HTTP/1.1 200")
  check "small-ok" in second

const TestCert = """-----BEGIN CERTIFICATE-----
MIIDJTCCAg2gAwIBAgIUQ9SLaN1JcfaYyluaCXKsGhNnIa4wDQYJKoZIhvcNAQEL
BQAwFDESMBAGA1UEAwwJbG9jYWxob3N0MB4XDTI2MDgwMTE3MzA0OFoXDTM2MDcy
OTE3MzA0OFowFDESMBAGA1UEAwwJbG9jYWxob3N0MIIBIjANBgkqhkiG9w0BAQEF
AAOCAQ8AMIIBCgKCAQEAq4ro9mtmVj4qD9CQeHd9hCpIhw8zTO8jaWl/UI9OtTBS
vI2whQXQaZVCs46HG8Rgu6ANG1vq5oByUQdlBgjY43FF7QpBz/e+0XPMscdSduCE
mMQYx2WJ/3Zb3vbMDvphkTHW/tx+VddCUqIIAp/mUKC705Z3lG/pRtOXIOPMrc4t
2NoPrB0kqNAFrAwAPhjFg2Mf+vGdAOxjrU5GSP5Qi3MjlYL4D45PtUiLgTvuuBeE
OZbh7zXWNtZYQXqpzYYog187ATZpuOczAuY7cMfHUoQkWnCTdFveNQbG4m8nAmK1
9zHGnGGgD4jjrs+uPIn6LO5E+zzJvee+VmWJMwdrvwIDAQABo28wbTAdBgNVHQ4E
FgQUw3eKgdg8j4+CzZA2uo8HnPtptbMwHwYDVR0jBBgwFoAUw3eKgdg8j4+CzZA2
uo8HnPtptbMwDwYDVR0TAQH/BAUwAwEB/zAaBgNVHREEEzARgglsb2NhbGhvc3SH
BH8AAAEwDQYJKoZIhvcNAQELBQADggEBAIA+6ROUO4b+oAIQaHhxYMs0D2hHwHdI
uCDr62J24k3m4bVI8f8oJx3WD3Fcfn3qrQ71wMN2VUGzthgmMpn2DX2CXij4+srY
bC1Jl1qdIFtKl5qQKCdvYeHmeU0f5LOthHvCE9vNYnV+4dwegsGlXKmGbDjyHoM/
oar62mvSVYJB/DecAtbuHt9TuJsxFdgKVHBp/bcfJRsncj9Li6FMCrui/Vxda1KY
ceSa+lAGb5Wen43pAyTl9MsBqQrCTLRMHnDb6Bu2cJ8A6+2PeqeHG+QzKcCzaJEw
dl/RF6X9UQUNOyY5hNM4p7nrOqNHjrrwEBRIrLeP+VDQguOeIdGC3/k=
-----END CERTIFICATE-----
"""

const TestKey = """-----BEGIN PRIVATE KEY-----
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQCriuj2a2ZWPioP
0JB4d32EKkiHDzNM7yNpaX9Qj061MFK8jbCFBdBplUKzjocbxGC7oA0bW+rmgHJR
B2UGCNjjcUXtCkHP977Rc8yxx1J24ISYxBjHZYn/dlve9swO+mGRMdb+3H5V10JS
oggCn+ZQoLvTlneUb+lG05cg48ytzi3Y2g+sHSSo0AWsDAA+GMWDYx/68Z0A7GOt
TkZI/lCLcyOVgvgPjk+1SIuBO+64F4Q5luHvNdY21lhBeqnNhiiDXzsBNmm45zMC
5jtwx8dShCRacJN0W941BsbibycCYrX3McacYaAPiOOuz648ifos7kT7PMm9575W
ZYkzB2u/AgMBAAECggEABVRkB4qaW9yY6Z6Ka+ET2mrb5QJWZDIGhiG7zbtzb71d
cglEQ5Bvg2WanxczCxb6Bb+jw0atpiq1zTRZxwBjCLH+FllxZljlVKmbNvzL4EX6
ff/oYILpm4ZzCprdXSvEo0Jf/SbJmrjSO9ytO15PcBAxCxJg4GZCYlZ0RWvTx08/
Bij1aBRESLGATn2bA5ZA4CIojaVNQ3fyKADfE9PbAOxvjdPpXlE2k3ylRd2vhd8z
UWtHYCqA+GYheLY69Gx6qhy5BwQkHMcZ09mWCWf+xaH5eOB1eeNoJzKJKZQ+Sv/V
ejoOAaqvQVkGlbr4pxCTrs8IE10lyVie4WZctyHxsQKBgQDkH5NHC6AxhJDiqRDI
6BtTFZINYQSET3ShcCP/ZyiQMiv0+vq0v4zWn5hNhN82JVcLqXhl0kt4gwIT0qw3
EvyxT3VZhW65kPtRlCkJieILS320o8f4wfnQzA3jjRuAtSRSoM6wyrqA4gPvzqnM
D6u0Qt6IKJwkrd7POnHGi3KrrwKBgQDAgU84TyRp5S4PFcR7j2nT8a2y+BJSqToz
MIayVRJaDl+o3EVEmpfa8AbFqgQ+lyUnaZe7XDvh6oHpbTr984qQq/8ca09ElhKn
an8EOOiwBoMfdLPqzcOhwQ/PDlL5Zbk0abP1+3mI6OEY/twuPDhN1Bhipey2GW8k
X2pz3d/08QKBgQCp1jg39JfXRfL4TRaJ/QQa3zxVaZ2LQ/x5FJw4Uf0JHdFMGm78
kn+wajFhxULJdRNRQ2K3q9E0b5TkXTyJ5EDtYVLky0qcLSxul/fVeioobpOwIR+I
PCJZKRJOD4giUrowKji3trcTrTFxIFOZ8TDMi9xRUqqtRCVV8xUx1DATUQKBgD7O
cZBHkfPSyBI34eEGS1rQ8QEBGslJWSm2XVv1kYU8R02KgDb/0SenRC5daAEbww12
0ABa+Vad8kC8WJDeUokc9KDLChOweumQP1ybTJ+RoFo08zZaZ8dwe73sSHoCDEjj
a8mHgIGAqWBEVoXnM9+AoWweAnrvFWnij5K6AwWhAoGBAM7ZUnaWa7Y7Cp8zHFZV
07thnzAnt1BNxGwxT+e+DtThKQgn7GvPdIIoMI6dapHQc7gvq7yCbd7jIlqMGxht
Ej96vuq5B7s7RGFqwt0VkSC5JDAGMKFSj5pAzsgM/+hxW/TbcKeYPxknUdsPkcFA
K41fk5DdTExX/C2iR5wWzVbN
-----END PRIVATE KEY-----
"""


when not defined(windows):
  test "tls_pump_roundtrip":
    ## Userspace-TLS identity path (no kTLS): the parked fpTls pump must
    ## deliver the exact file bytes. Bounded-turn behaviour shares the
    ## gzip pump's turn path (covered by the slow-hook test above).
    let dir = getTempDir() / "pp_pump_tls"
    discard existsOrCreateDir(dir)
    let cert = dir / "c.pem"
    let key = dir / "k.pem"
    let file = dir / "payload.bin"
    writeFile(cert, TestCert)
    writeFile(key, TestKey)
    var payload = newSeq[byte](300_000)
    for i in 0 ..< payload.len:
      payload[i] = byte((i * 31 + 7) and 0xFF)
    writeFile(file, cast[string](payload))

    let serverCtx = newServerTlsContext(cert, key)
    let loop = newLoop()
    let httpServer = newHttpServer(loop)
    httpServer.sslCtx = serverCtx
    httpServer.handler = proc(req: HttpRequest, res: HttpResponse) {.gcsafe.} =
      {.gcsafe.}:
        if req.getPath() == "/payload":
          discard serveFile(res, req, file)
        else:
          res.sendError(Http404, "not found")
    httpServer.listen("127.0.0.1", 20034)

    var body: seq[byte] = @[]
    var done = false
    discard loop.addTimer(50) do (id: int):
      let clientCtx = newClientTlsContext(verifyPeer = false)
      loop.connect("127.0.0.1", 20034,
        onConnect = proc(conn: Connection) =
          conn.wrapTls(clientCtx)
          discard conn.send("GET /payload HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        ,
        onData = proc(conn: Connection, data: openArray[byte]) =
          body.add(data)
        ,
        onClose = proc(conn: Connection) =
          done = true
          loop.stop()
        ,
      )
    discard loop.addTimer(30_000) do (id: int):
      loop.stop()
    loop.run()
    httpServer.close()
    loop.close()
    check done
    let text = cast[string](body)
    let sep = text.find("\r\n\r\n")
    check sep >= 0
    check cast[string](body[(sep + 4) .. ^1]) == cast[string](payload)
