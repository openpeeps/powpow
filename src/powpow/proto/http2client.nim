# A high-performance, event notification library for Nim.
#
# (c) 2026 George Lemon | MIT License
#          Made by Humans from OpenPeeps
#          https://github.com/openpeeps/powpow

## powpow/proto/http2client.nim — HTTP/2 client (RFC 7540).
##
## `H2ClientConn` is one multiplexed connection: many concurrent `request`
## calls share it, each on its own stream with its own callback. Flow
## control, HPACK, and framing ride on `H2Conn` (client role); this module
## adds connection lifecycle (cleartext preface, TLS+ALPN), per-request
## queueing while the peer's SETTINGS are unknown, and graceful GOAWAY
## draining.
##
## `H2ClientPool` keys connections by origin `(host, port, tls)` and
## multiplexes requests across the least-loaded one, opening more (up to
## `maxPerOrigin`) as needed. Overflow waits on the least-loaded
## connection's queue — natural backpressure, no extra timers.

import std/[tables, strutils]
when defined(features.powpow.asyncio):
  import ../asyncio/[futures, asyncmacro, timers]
else:
  import std/asyncdispatch

import ../net/tcp
import ../net/tls
import ../loop
import ./http2
import ./hpack
import ./http2conn

type
  H2ClientError* = object of CatchableError
    ## Raised by `AsyncH2Client` requests on transport failure or timeout.
    ## Timeout messages mirror the H1 client: `"request timed out"` for the
    ## total deadline, `"connect timed out"` for the open-stream window.

  H2WaitingReq = object
    meth, path, scheme, authority: string
    headers: seq[(string, string)]
    body: seq[byte]
    cb: H2ClientCallback
    onOpen: proc(c: H2ClientConn, sid: int32) {.closure.}
      ## Fired with the owning connection when a queued request's stream
      ## actually opens (nil = not interested). Lets the async wrapper track
      ## connect-done and RST late opens after a timeout.

  H2ClientConn* = ref object
    loop*: Loop
    conn*: Connection
    h2*: H2Conn
    host*: string
    port*: int
    tls*: bool
    ready*: bool
    closed*: bool
    waiting*: seq[H2WaitingReq]
    onCloseCb*: proc(c: H2ClientConn) {.closure.}

  H2PoolKey = tuple[host: string, port: int, tls: bool]

  H2ClientPool* = ref object
    loop*: Loop
    tlsCtx*: SslContext
    maxPerOrigin*: int
    maxStreamsHint*: int
    autotuneCap*: int
    initialWindow*: int
    conns*: Table[H2PoolKey, seq[H2ClientConn]]
    draining*: bool
    drainCb*: proc() {.closure, gcsafe.}
    drainChecker*: TimerId
    drainTimer*: TimerId

const H2ClientMaxStreamsHint* = 100

proc failStreams(c: H2ClientConn, err: string) =
  ## Deliver `err` to every in-flight stream callback (e.g. TCP dropped).
  if c.h2 == nil:
    return
  var endCbs: seq[proc(err: string) {.closure.}]
  for _, st in c.h2.streams.mpairs:
    let cb = st.clientCb
    st.clientCb = nil
    if cb != nil:
      cb(H2ClientResponse(), err)
    elif st.clientEndCb != nil:
      # Streaming streams (RFC 8441) end through their end callback;
      # collected and fired after the table clear below.
      endCbs.add(st.clientEndCb)
      st.clientEndCb = nil
      st.clientDataCb = nil
      st.clientHeadCb = nil
  c.h2.streams.clear()
  c.h2.openCount = 0
  c.h2.pending.setLen(0)
  for ecb in endCbs:
    ecb(err)

proc close*(c: H2ClientConn) =
  if c.closed:
    return
  c.closed = true
  for w in c.waiting:
    if w.cb != nil:
      w.cb(H2ClientResponse(), "closed")
  c.waiting.setLen(0)
  c.failStreams("closed")
  if c.h2 != nil and not c.h2.goawaySent and not c.h2.h2Closed():
    c.h2.goawaySent = true
    c.h2.stageFrame(encodeGoaway(c.h2.lastPeerSid, H2NoError))
    c.h2.flushSendBuf()  # close() follows: cannot wait for turn end
  c.conn.close()

proc failWaiting(c: H2ClientConn, err: string) =
  for w in c.waiting:
    if w.cb != nil:
      w.cb(H2ClientResponse(), err)
  c.waiting.setLen(0)

proc tryWaiting(c: H2ClientConn) =
  ## Open queued requests while the connection has capacity.
  if c.closed or not c.ready or c.h2 == nil:
    return
  if c.h2.goawaySent:
    # We asked to go away (pool drain): queued requests will never open
    # here — fail them fast so the drain can settle.
    c.failWaiting("draining")
    return
  var i = 0
  while i < c.waiting.len:
    let w = c.waiting[i]
    var hs = @[HpackHeader(name: ":method", value: w.meth),
               HpackHeader(name: ":scheme", value: w.scheme),
               HpackHeader(name: ":path", value: w.path),
               HpackHeader(name: ":authority", value: w.authority)]
    for (n, v) in w.headers:
      hs.add(HpackHeader(name: n.toLowerAscii(), value: v))
    let sid = c.h2.openClientStream(hs, w.body, true, w.cb)
    if sid < 0:
      inc i  # still no capacity; later requests wait behind it
    else:
      if w.onOpen != nil:
        w.onOpen(c, sid)
      c.waiting.delete(i)

proc requestWithOpen*(c: H2ClientConn, meth, path: string,
                       headers: openArray[(string, string)], body: seq[byte],
                       cb: H2ClientCallback,
                       onOpen: proc(c: H2ClientConn, sid: int32) {.closure.}) =
  ## `request` plus an `onOpen` hook fired with the stream id once the
  ## stream actually opens (immediately or after queueing). Powers the async
  ## wrapper's connect-done tracking and timeout RSTs.
  let scheme = if c.tls: "https" else: "http"
  if c.closed:
    cb(H2ClientResponse(), "closed")
    return
  var hs = @[HpackHeader(name: ":method", value: meth),
             HpackHeader(name: ":scheme", value: scheme),
             HpackHeader(name: ":path", value: path),
             HpackHeader(name: ":authority", value: c.host)]
  for (n, v) in headers:
    hs.add(HpackHeader(name: n.toLowerAscii(), value: v))
  if c.ready and c.h2 != nil:
    let sid = c.h2.openClientStream(hs, body, true, cb)
    if sid >= 0:
      if onOpen != nil:
        onOpen(c, sid)
      return
    if c.h2.h2Draining() or c.h2.goawaySent or c.h2.h2Closed():
      cb(H2ClientResponse(), "goaway")
      return
  c.waiting.add(H2WaitingReq(meth: meth, path: path, scheme: scheme,
                             authority: c.host, headers: @headers,
                             body: body, cb: cb, onOpen: onOpen))

proc request*(c: H2ClientConn, meth, path: string,
              headers: openArray[(string, string)], body: seq[byte],
              cb: H2ClientCallback) =
  ## Multiplexed request. The callback fires exactly once — with the full
  ## response, or with `err` when the stream is reset, refused, or the
  ## connection dies first.
  c.requestWithOpen(meth, path, headers, body, cb, nil)

proc request*(c: H2ClientConn, meth, path: string,
              headers: openArray[(string, string)], body: string,
              cb: H2ClientCallback) =
  var b = newSeq[byte](body.len)
  for i, ch in body:
    b[i] = byte(ch)
  c.request(meth, path, headers, b, cb)

proc feedClient(c: H2ClientConn, data: openArray[byte]) =
  when not defined(windows):
    if c.tls:
      if not c.conn.isTlsActive():
        return
      if not c.h2.alpnChecked:
        c.h2.alpnChecked = true
        if c.conn.alpnSelected() != "h2":
          c.failWaiting("alpn mismatch")
          c.close()
          return
  c.h2.feedH2(data)

proc finishConnect(c: H2ClientConn) =
  c.h2.startClientPreface()
  c.ready = true
  c.tryWaiting()

proc connectH2*(loop: Loop, host: string, port: int,
                onConn: proc(c: H2ClientConn,
                             err: string) {.closure.},
                autotuneCap = H2AutotuneCap,
                initialWindow = H2DefaultWindowSize) =
  ## Open a cleartext (h2c, prior knowledge) connection.
  var holder: H2ClientConn
  holder = H2ClientConn(loop: loop, host: host, port: port, tls: false,
                        ready: false, closed: false, waiting: @[])
  loop.ensureH2FlushHook()
  let c = holder
  loop.connect(host, port,
    onConnect = proc(conn: Connection) =
      c.conn = conn
      c.h2 = newH2Conn(conn, H2ClientRole, nil,
                       autotuneCap = autotuneCap,
                       initialWindow = initialWindow)
      c.h2.onConnDeath = proc(h: H2Conn) {.closure.} =
        # Socket died under a turn-end flush: no further loop events will
        # arrive, so fail pending work now. Idempotent with onClose via
        # `c.closed` (checked first, set before failing).
        if c.closed:
          return
        c.closed = true
        c.failWaiting("closed")
        c.failStreams("closed")
      c.h2.onSettingsApplied = proc(h: H2Conn) {.closure.} =
        c.tryWaiting()
      c.finishConnect()
      onConn(c, "")
    ,
    onData = proc(conn: Connection, data: openArray[byte]) =
      c.feedClient(data)
    ,
    onClose = proc(conn: Connection) =
      if not c.closed:
        c.closed = true
        c.failWaiting("closed")
        c.failStreams("closed")
        if c.onCloseCb != nil:
          c.onCloseCb(c)
    ,
    onError = proc(err: string) =
      if not c.ready and not c.closed:
        c.closed = true
        c.failWaiting(err)
        onConn(c, err)
  )

proc connectH2Tls*(loop: Loop, host: string, port: int, tlsCtx: SslContext,
                   onConn: proc(c: H2ClientConn,
                                err: string) {.closure.},
                   autotuneCap = H2AutotuneCap,
                   initialWindow = H2DefaultWindowSize) =
  ## Open an `h2` (TLS + ALPN) connection. `tlsCtx` must advertise `h2`
  ## (call `setAlpnProtocols(["h2"])`) — anything else fails the connect.
  when defined(windows):
    onConn(nil, "TLS is not supported on Windows")
  else:
    var holder: H2ClientConn
    holder = H2ClientConn(loop: loop, host: host, port: port, tls: true,
                          ready: false, closed: false, waiting: @[])
    loop.ensureH2FlushHook()
    let c = holder
    loop.connect(host, port,
      onConnect = proc(conn: Connection) =
        c.conn = conn
        conn.wrapTls(tlsCtx, serverName = host)
        c.h2 = newH2Conn(conn, H2ClientRole, nil,
                         autotuneCap = autotuneCap,
                         initialWindow = initialWindow)
        c.h2.onConnDeath = proc(h: H2Conn) {.closure.} =
          if c.closed:
            return
          c.closed = true
          c.failWaiting("closed")
          c.failStreams("closed")
        c.h2.onSettingsApplied = proc(h: H2Conn) {.closure.} =
          c.tryWaiting()
        c.finishConnect()
        onConn(c, "")
      ,
      onData = proc(conn: Connection, data: openArray[byte]) =
        c.feedClient(data)
      ,
      onClose = proc(conn: Connection) =
        if not c.closed:
          c.closed = true
          c.failWaiting("closed")
          c.failStreams("closed")
          if c.onCloseCb != nil:
            c.onCloseCb(c)
      ,
      onError = proc(err: string) =
        if not c.ready and not c.closed:
          c.closed = true
          c.failWaiting(err)
          onConn(c, err)
    )

# ── Origin pool ───────────────────────────────────────────────────────

proc newH2ClientPool*(loop: Loop, tlsCtx: SslContext = nil,
                      maxPerOrigin = 4,
                      autotuneCap = H2AutotuneCap,
                      initialWindow = H2DefaultWindowSize): H2ClientPool =
  H2ClientPool(loop: loop, tlsCtx: tlsCtx, maxPerOrigin: maxPerOrigin,
               maxStreamsHint: H2ClientMaxStreamsHint,
               autotuneCap: autotuneCap, initialWindow: initialWindow,
               conns: initTable[H2PoolKey, seq[H2ClientConn]]())

proc poolPrune(pool: H2ClientPool, key: H2PoolKey) =
  if not pool.conns.hasKey(key):
    return
  var alive: seq[H2ClientConn] = @[]
  for c in pool.conns[key]:
    if not c.closed:
      alive.add(c)
  if alive.len == 0:
    pool.conns.del(key)
  else:
    pool.conns[key] = alive

proc requestWithOpen*(pool: H2ClientPool, host: string, port: int, tls: bool,
                       meth, path: string, headers: openArray[(string, string)],
                       body: seq[byte], cb: H2ClientCallback,
                       onOpen: proc(c: H2ClientConn, sid: int32) {.closure.}) =
  ## `request` plus an `onOpen` hook (see `H2ClientConn.requestWithOpen`).
  ## Powers the async wrapper's connect-done tracking and timeout RSTs.
  ## While `drain` is active new requests fail fast with `"draining"`.
  if pool.draining:
    cb(H2ClientResponse(), "draining")
    return
  let key: H2PoolKey = (host, port, tls)
  pool.poolPrune(key)
  var best: H2ClientConn = nil
  var bestLoad = high(int)
  var total = 0
  if pool.conns.hasKey(key):
    for c in pool.conns[key]:
      inc total
      if c.closed or not c.ready or c.h2 == nil:
        continue
      if c.h2.goawayReceived or c.h2.goawaySent:
        continue
      let load = c.h2.openCount + c.waiting.len
      let cap = min(c.h2.peerMaxConcurrent, pool.maxStreamsHint)
      if load < cap and load < bestLoad:
        best = c
        bestLoad = load
  if best != nil:
    best.requestWithOpen(meth, path, headers, body, cb, onOpen)
    return
  if total < pool.maxPerOrigin:
    # Open another connection for this origin; the request rides it.
    # Materialize capturables: openArray params cannot be closed over.
    let loop = pool.loop
    let tlsCtx = pool.tlsCtx
    let hdrs = @headers
    let acap = pool.autotuneCap
    let iwin = pool.initialWindow
    proc onConn(c: H2ClientConn, err: string) {.closure.} =
      if err != "" or c == nil:
        cb(H2ClientResponse(), if err != "": err else: "connect failed")
        return
      pool.poolPrune(key)
      if not pool.conns.hasKey(key):
        pool.conns[key] = @[]
      pool.conns[key].add(c)
      c.onCloseCb = proc(closed: H2ClientConn) {.closure.} =
        pool.poolPrune(key)
      c.requestWithOpen(meth, path, hdrs, body, cb, onOpen)
    if tls:
      if tlsCtx == nil:
        cb(H2ClientResponse(), "no TLS context for https origin")
        return
      connectH2Tls(loop, host, port, tlsCtx, onConn,
                    autotuneCap = acap, initialWindow = iwin)
    else:
      connectH2(loop, host, port, onConn,
                autotuneCap = acap, initialWindow = iwin)
    return
  # At capacity: wait on the least-loaded live connection.
  var waitOn: H2ClientConn = nil
  var waitLoad = high(int)
  if pool.conns.hasKey(key):
    for c in pool.conns[key]:
      if c.closed:
        continue
      if c.waiting.len < waitLoad:
        waitOn = c
        waitLoad = c.waiting.len
  if waitOn != nil:
    let scheme = if tls: "https" else: "http"
    waitOn.waiting.add(H2WaitingReq(meth: meth, path: path, scheme: scheme,
                                    authority: host, headers: @headers,
                                    body: body, cb: cb, onOpen: onOpen))
  else:
    cb(H2ClientResponse(), "pool exhausted")

proc request*(pool: H2ClientPool, host: string, port: int, tls: bool,
              meth, path: string, headers: openArray[(string, string)],
              body: seq[byte], cb: H2ClientCallback) =
  ## One multiplexed request through the pool. Connections are shared per
  ## origin; overflow waits on the least-loaded connection.
  pool.requestWithOpen(host, port, tls, meth, path, headers, body, cb, nil)

proc request*(pool: H2ClientPool, host: string, port: int, tls: bool,
              meth, path: string, headers: openArray[(string, string)],
              body: string, cb: H2ClientCallback) =
  var b = newSeq[byte](body.len)
  for i, ch in body:
    b[i] = byte(ch)
  pool.request(host, port, tls, meth, path, headers, b, cb)

proc close*(pool: H2ClientPool) =
  for _, seqConns in pool.conns:
    for c in seqConns:
      c.close()
  pool.conns.clear()
  pool.draining = false
  pool.drainCb = nil

proc poolDrained(pool: H2ClientPool): bool =
  ## True when no connection has in-flight streams or queued requests.
  for _, seqConns in pool.conns:
    for c in seqConns:
      if not c.closed and
         (c.waiting.len > 0 or (c.h2 != nil and c.h2.openCount > 0)):
        return false
  true

proc finishPoolDrain(pool: H2ClientPool) =
  ## Settle a drain: cancel timers, close everything, fire the callback once.
  if pool.drainChecker != TimerId(0):
    if pool.loop != nil and not pool.loop.closed:
      pool.loop.cancelTimer(pool.drainChecker)
    pool.drainChecker = TimerId(0)
  if pool.drainTimer != TimerId(0):
    if pool.loop != nil and not pool.loop.closed:
      pool.loop.cancelTimer(pool.drainTimer)
    pool.drainTimer = TimerId(0)
  let cb = pool.drainCb
  pool.close()
  pool.drainCb = nil
  pool.draining = false
  if cb != nil:
    {.cast(gcsafe).}:
      cb()

proc drain*(pool: H2ClientPool, timeoutMs = 30_000,
            onDrained: proc() {.closure, gcsafe.} = nil) =
  ## Graceful pool shutdown: GOAWAY every connection with in-flight work
  ## (no new streams — `request` fails fast with `"draining"`), in-flight
  ## requests run to completion, then everything closes and `onDrained`
  ## fires once on the loop thread. `timeoutMs` (0 = no deadline)
  ## force-closes whatever remains. Idempotent while draining.
  if pool == nil:
    return
  if pool.draining:
    if pool.drainCb == nil and onDrained != nil:
      pool.drainCb = onDrained
    return
  pool.draining = true
  pool.drainCb = onDrained
  for _, seqConns in pool.conns.mpairs:
    for c in seqConns.mitems:
      if c.closed or c.h2 == nil:
        continue
      if c.h2.openCount > 0 or c.waiting.len > 0:
        # Graceful GOAWAY: the peer opens no new streams here and ours
        # are refused locally via goawaySent until the queue drains.
        if not c.h2.goawaySent and not c.h2.h2Closed():
          c.h2.goawaySent = true
          c.h2.stageFrame(encodeGoaway(c.h2.lastPeerSid, H2NoError))
          c.h2.flushSendBuf()
      else:
        c.close()
  if pool.poolDrained():
    pool.finishPoolDrain()
    return
  pool.drainChecker = pool.loop.addInterval(100) do (id: int):
    if pool.poolDrained():
      pool.finishPoolDrain()
  if timeoutMs > 0:
    pool.drainTimer = pool.loop.addTimer(timeoutMs) do (id: int):
      if pool.draining:
        pool.finishPoolDrain()

# ── Async API (await-able) ───────────────────────────────────────────────────

type
  AsyncH2Client* = ref object
    ## `asyncdispatch`-awaitable H2 client. Owns a private event loop and a
    ## per-origin connection pool; `await` requests like `AsyncHttpClient`:
    ##
    ##   ```nim
    ##   import std/asyncdispatch
    ##
    ##   let client = newAsyncH2Client()
    ##   proc main() {.async.} =
    ##     let res = await client.get("127.0.0.1", 8443, false, "/")
    ##     echo res.status
    ##     client.close()
    ##   waitFor main()
    ##   ```
    ##
    ## Unlike `AsyncHttpClient`, concurrent awaits on one client are
    ## supported and expected — streams multiplex over shared connections.
    ## Per-request deadlines mirror the H1 client: `timeoutMs` bounds the
    ## whole request, `connectTimeoutMs` the open-stream window (queue +
    ## connect + SETTINGS). 0 disables. There is no read-inactivity knob:
    ## the client callback delivers the whole response at once, so nothing
    ## exists to re-arm it.
    loop*: Loop
    pool*: H2ClientPool
    tlsCtx*: SslContext
    maxPerOrigin*: int
    timeoutMs*: int
    connectTimeoutMs*: int

proc newAsyncH2Client*(tlsCtx: SslContext = nil, maxPerOrigin = 4,
                       timeoutMs = 0,
                       connectTimeoutMs = 0,
                       autotuneCap = H2AutotuneCap,
                       initialWindow = H2DefaultWindowSize): AsyncH2Client =
  ## Create an async H2 client with its own event loop. Await the request
  ## methods from an `async` proc with asyncdispatch.
  let loop = newLoop()
  AsyncH2Client(loop: loop,
                pool: newH2ClientPool(loop, tlsCtx, maxPerOrigin,
                                      autotuneCap, initialWindow),
                tlsCtx: tlsCtx, maxPerOrigin: maxPerOrigin,
                timeoutMs: timeoutMs, connectTimeoutMs: connectTimeoutMs)

proc close*(client: AsyncH2Client) =
  ## Close all pooled connections and the client's event loop.
  client.pool.close()
  client.loop.close()

proc request*(client: AsyncH2Client, host: string, port: int, tls: bool,
              meth, path: string,
              headers: openArray[(string, string)] = [],
              body: seq[byte] = @[],
              timeoutMs = -1): Future[H2ClientResponse] =
  ## Send an async H2 request and await the full response. The client owns
  ## its event loop, driven cooperatively with asyncdispatch while the
  ## request is in flight. `timeoutMs`: -1 = client default, 0 = no timeout,
  ## >0 = override. Raises `H2ClientError` on transport failure or timeout.
  let fut = newFuture[H2ClientResponse]()
  let timeout = if timeoutMs < 0: client.timeoutMs else: timeoutMs
  let startMs = monoMs()
  let deadlineTotal = if timeout > 0: startMs + timeout.int64 else: 0'i64
  var done = false
  var opened = false
  var oc: H2ClientConn = nil
  var osid = -1'i32
  var timer: TimerId = TimerId(0)
  var failMsg = ""
  proc cancelTimer() =
    if timer != TimerId(0):
      client.loop.cancelTimer(timer)
      timer = TimerId(0)
  proc arm(delayMs: int) =
    cancelTimer()
    timer = client.loop.addTimer(delayMs) do (id: int):
      if done:
        return
      done = true
      timer = TimerId(0)
      # Total first (H1 precedence), then the connect window. Past the open,
      # only the total can fire — the connect phase is over.
      if deadlineTotal > 0 and monoMs() >= deadlineTotal:
        failMsg = "request timed out"
        if opened and oc != nil and oc.h2 != nil:
          # RST + deliver the error to our callback, which the done-guard
          # below drops (the Future already fails here).
          oc.h2.failClientStream(osid, failMsg)
        fut.fail(newException(H2ClientError, failMsg))
      else:
        failMsg = "connect timed out"
        fut.fail(newException(H2ClientError, failMsg))
        # A late open RSTs via onOpen's done-check below.
  block armInitial:
    var best = int64.high
    var any = false
    if deadlineTotal > 0:
      best = min(best, deadlineTotal - startMs)
      any = true
    if client.connectTimeoutMs > 0:
      best = min(best, client.connectTimeoutMs.int64)
      any = true
    if any:
      arm(max(best, 0).int)
  try:
    client.pool.requestWithOpen(host, port, tls, meth, path, headers, body,
      cb = proc(resp: H2ClientResponse, err: string) =
        if done:
          return
        done = true
        cancelTimer()
        if err.len > 0:
          fut.fail(newException(H2ClientError, err))
        else:
          fut.complete(resp)
      ,
      onOpen = proc(c: H2ClientConn, sid: int32) =
        if done:
          # Timed out while queued: RST the just-opened stream (its callback
          # fires into the done-guard and is dropped).
          c.h2.failClientStream(sid,
            if failMsg.len > 0: failMsg else: "connect timed out")
          return
        opened = true
        oc = c
        osid = sid
        # Connect window done: re-arm to the total remainder, if any.
        if deadlineTotal > 0:
          arm(max(deadlineTotal - monoMs(), 0).int)
        else:
          cancelTimer()
    )
  except CatchableError as e:
    if not done:
      done = true
      cancelTimer()
      fut.fail(newException(H2ClientError, e.msg))
  proc pump() {.async.} =
    ## Drive the client's loop in lockstep with the asyncdispatch dispatcher
    ## until the request completes.
    while not done:
      client.loop.poll(0)
      if not done:
        await sleepAsync(1)
  discard pump()
  fut

proc request*(client: AsyncH2Client, host: string, port: int, tls: bool,
              meth, path: string,
              headers: openArray[(string, string)],
              body: string,
              timeoutMs = -1): Future[H2ClientResponse] =
  var b = newSeq[byte](body.len)
  for i, ch in body:
    b[i] = byte(ch)
  client.request(host, port, tls, meth, path, headers, b, timeoutMs)

template h2asyncVerb(verb, meth) =
  proc verb*(client: AsyncH2Client, host: string, port: int, tls: bool,
             path: string,
             headers: openArray[(string, string)] = [],
             timeoutMs = -1): Future[H2ClientResponse] =
    client.request(host, port, tls, meth, path, headers, @[], timeoutMs)

  proc verb*(client: AsyncH2Client, host: string, port: int, tls: bool,
             path: string, body: string,
             headers: openArray[(string, string)] = [],
             timeoutMs = -1): Future[H2ClientResponse] =
    client.request(host, port, tls, meth, path, headers, body, timeoutMs)

h2asyncVerb(get, "GET")
h2asyncVerb(post, "POST")
h2asyncVerb(put, "PUT")
h2asyncVerb(delete, "DELETE")
h2asyncVerb(head, "HEAD")
h2asyncVerb(patch, "PATCH")
h2asyncVerb(options, "OPTIONS")
