# Async TCP streams on top of powpow's callback transport.
#
# `AsyncStream` owns an inbound byte queue fed by powpow's `onData`; `recv*`
# procs await bytes without blocking the loop, `send` hands bytes to powpow's
# (buffered) write path. Servers accept via `serve` + per-connection handler.

from ../loop import Loop
import ../net/tcp
import ./futures
import ./eventloop as asyncloop
import ./asyncmacro
export futures
export asyncmacro

type
  AsyncStreamClosedError* = object of IOError

  AsyncStream* = ref object
    conn*: Connection
    loop*: Loop
    pending: seq[byte]
    head: int
    closed*: bool
    dataWaiters: seq[Future[void]]

  AsyncServer* = ref object
    server*: TcpServer
    loop*: Loop
    streams: seq[AsyncStream]

proc compactIfNeeded(s: AsyncStream) =
  if s.head > 4096 and s.head * 2 > s.pending.len:
    s.pending = s.pending[s.head .. ^1]
    s.head = 0

proc wakeReaders(s: AsyncStream) =
  while s.dataWaiters.len > 0:
    let w = s.dataWaiters[0]
    s.dataWaiters.del(0)
    if not w.finished:
      w.complete()
      return

proc feedData(s: AsyncStream, data: openArray[byte]) =
  if data.len == 0: return
  let oldLen = s.pending.len
  s.pending.setLen(oldLen + data.len)
  copyMem(addr s.pending[oldLen], unsafeAddr data[0], data.len)
  wakeReaders(s)

proc markClosed(s: AsyncStream) =
  if s.closed: return
  s.closed = true
  let ws = move(s.dataWaiters)
  s.dataWaiters = @[]
  for w in ws:
    if not w.finished:
      w.complete()

proc available(s: AsyncStream): int {.inline.} =
  s.pending.len - s.head

proc isClosed*(s: AsyncStream): bool {.inline.} =
  s == nil or s.closed or s.conn == nil or s.conn.state == Closed

proc close*(s: AsyncStream) =
  if s == nil or s.closed: return
  s.markClosed()
  try:
    if s.conn != nil:
      s.conn.close()
  except CatchableError:
    discard

proc sendBytes(s: AsyncStream, data: openArray[byte]): bool =
  if s.isClosed: return false
  if data.len == 0: return true
  let n = s.conn.send(data)
  n == data.len

proc send*(s: AsyncStream, data: string): Future[void] =
  ## Hand bytes to powpow's buffered write path. Completes once accepted
  ## (kernel or powpow write buffer), not once ACKed.
  result = newFuture[void]("AsyncStream.send")
  if s.isClosed:
    result.fail(newException(AsyncStreamClosedError, "send on closed stream"))
    return result
  if data.len == 0:
    result.complete()
    return result
  if s.sendBytes(data.toOpenArrayByte(0, data.high)):
    result.complete()
  else:
    result.fail(newException(AsyncStreamClosedError,
      "send failed: connection lost"))

proc send*(s: AsyncStream, data: openArray[byte]): Future[void] =
  result = newFuture[void]("AsyncStream.send")
  if s.isClosed:
    result.fail(newException(AsyncStreamClosedError, "send on closed stream"))
    return result
  if data.len == 0:
    result.complete()
    return result
  if s.sendBytes(data):
    result.complete()
  else:
    result.fail(newException(AsyncStreamClosedError,
      "send failed: connection lost"))

proc waitForData(s: AsyncStream, atleast: int): Future[void] =
  ## Complete once `available >= atleast` or the stream closes. The threshold
  ## is load-bearing: completing on *any* data while the reader needs *more*
  ## would resume it without progress, and the driver's synchronous fast path
  ## would turn that into a livelock that starves the loop (no new data can
  ## arrive while we never yield). Callers pass what they actually need.
  ## Waiters come from the internal pool; callers release them after awaiting.
  result = acquireVoidFuture("AsyncStream.waitForData")
  if s.available >= atleast or s.closed:
    result.complete()
  else:
    s.dataWaiters.add(result)

proc recvSome*(s: AsyncStream, maxLen: int): Future[string] {.async.} =
  ## Return up to `maxLen` bytes, waiting for at least one unless closed.
  if maxLen <= 0:
    raise newException(ValueError, "recvSome maxLen must be > 0")
  while s.available == 0 and not s.closed:
    let w = s.waitForData(1)
    await w
    releaseVoidFuture(w)
  if s.available == 0:
    raise newException(AsyncStreamClosedError, "connection closed by peer")
  let n = min(maxLen, s.available)
  result = newString(n)
  copyMem(addr result[0], addr s.pending[s.head], n)
  s.head += n
  s.compactIfNeeded()

proc recvExactly*(s: AsyncStream, n: int): Future[string] {.async.} =
  ## Return exactly `n` bytes or raise `AsyncStreamClosedError` on EOF.
  if n < 0:
    raise newException(ValueError, "recvExactly n must be >= 0")
  if n == 0: return ""
  while s.available < n and not s.closed:
    let w = s.waitForData(n)
    await w
    releaseVoidFuture(w)
  if s.available < n:
    raise newException(AsyncStreamClosedError,
      "connection closed before " & $n & " bytes arrived")
  result = newString(n)
  copyMem(addr result[0], addr s.pending[s.head], n)
  s.head += n
  s.compactIfNeeded()

proc recvLine*(s: AsyncStream, maxLen: int = 64 * 1024): Future[string] {.async.} =
  ## Return one `\n`-terminated line (including `\n`), or the tail on EOF.
  while true:
    var nl = -1
    for i in s.head ..< s.pending.len:
      if s.pending[i] == byte('\n'):
        nl = i
        break
    if nl >= 0:
      let n = nl - s.head + 1
      if n > maxLen:
        raise newException(ValueError, "line exceeds maxLen")
      result = newString(n)
      copyMem(addr result[0], addr s.pending[s.head], n)
      s.head = nl + 1
      s.compactIfNeeded()
      return
    if s.closed:
      if s.available == 0:
        raise newException(AsyncStreamClosedError, "connection closed")
      let n = s.available
      result = newString(n)
      copyMem(addr result[0], addr s.pending[s.head], n)
      s.head = s.pending.len
      s.compactIfNeeded()
      return
    if s.available >= maxLen:
      raise newException(ValueError, "line exceeds maxLen")
    # Wait for *more* data than we have now (or close): waking on the current
    # partial buffer would rescan it forever without progress (see waitForData).
    let w = s.waitForData(s.available + 1)
    await w
    releaseVoidFuture(w)

proc connectAsync*(address: string, port: int,
    loop: Loop = nil): Future[AsyncStream] =
  ## Non-blocking TCP connect. DNS + fallback handled inside powpow.
  let lp = resolveLoop(loop)
  result = newFuture[AsyncStream]("connectAsync")
  let fut = result
  var stream = AsyncStream(loop: lp, pending: @[], head: 0, closed: false,
    dataWaiters: @[])
  lp.connect(address, port,
    onConnect = proc(conn: Connection) =
      stream.conn = conn
      if not fut.finished:
        fut.complete(stream),
    onData = proc(conn: Connection, data: openArray[byte]) =
      stream.feedData(data),
    onClose = proc(conn: Connection) =
      stream.markClosed(),
    onError = proc(err: string) =
      if not fut.finished:
        stream.markClosed()
        fut.fail(newException(IOError, "connect to " & address & ":" &
          $port & " failed: " & err)))

proc serve*(address: string, port: int,
    handler: proc(s: AsyncStream): Future[void] {.closure.},
    loop: Loop = nil): AsyncServer =
  ## Listen and invoke `handler` per connection (via `asyncCheck`-style hold).
  let lp = resolveLoop(loop)
  result = AsyncServer(loop: lp, streams: @[])
  let srv = result
  let tcpSrv = newTcpServer(lp,
    onData = proc(conn: Connection, data: openArray[byte]) =
      # Dispatched via conn.data, not by searching srv.streams: powpow pools
      # and reuses Connection objects, so a stale `==` match would feed a new
      # connection's bytes to a dead stream and stall the new one.
      let s = cast[AsyncStream](conn.data)
      if s != nil:
        s.feedData(data),
    onAccept = proc(conn: Connection) =
      let s = AsyncStream(conn: conn, loop: lp, pending: @[], head: 0,
        closed: false, dataWaiters: @[])
      conn.data = cast[pointer](s)
      srv.streams.add(s)
      let f = handler(s)
      f.addCallback(proc() {.closure, gcsafe.} =
        if f.failed:
          try:
            raise f.error
          except Exception as e:
            stderr.writeLine("serve handler error: " & e.msg)),
    onClose = proc(conn: Connection) =
      let s = cast[AsyncStream](conn.data)
      conn.data = nil
      if s != nil:
        s.markClosed()
        for i in 0 ..< srv.streams.len:
          if srv.streams[i] == s:
            srv.streams.del(i)
            break)
  tcpSrv.listen(address, port)
  srv.server = tcpSrv

proc close*(srv: AsyncServer) =
  if srv == nil: return
  for s in srv.streams:
    s.close()
  srv.streams.setLen(0)
  try:
    if srv.server != nil:
      srv.server.close()
  except CatchableError:
    discard
