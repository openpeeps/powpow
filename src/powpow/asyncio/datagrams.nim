# Async UDP datagrams on top of powpow's callback transport.
#
# `AsyncUdpSocket` owns an inbound datagram queue fed by powpow's `onData`;
# `recvFrom` awaits whole datagrams without blocking the loop, `sendTo` hands
# bytes to the send path. Connectionless: every datagram carries its sender,
# and `sendTo` addresses each datagram explicitly (or use a connected socket
# with `send`).
#
# Notes: powpow resolves string peers per `sendTo` with a per-socket cache —
# numeric IPs never touch DNS; hostnames use a blocking resolver, so prefer
# `resolveHost` up front for those. Incoming datagrams larger than the loop's
# read buffer are truncated by the transport; keep datagrams well under that
# (typical MTU-sized payloads are fine).

import ../net/udp
from ../net/common import Sockaddr_storage, AF_INET, AF_INET6
from ../net/tcp import formatIp
import ./futures
import ./eventloop as asyncloop
import ./asyncmacro
export futures
export asyncmacro

type
  AsyncUdpError* = object of IOError
  AsyncUdpClosedError* = object of AsyncUdpError

  UdpEndpoint* = tuple[host: string, port: int]
  UdpDatagram* = tuple[data: string, sender: UdpEndpoint]

  AsyncUdpSocket* = ref object
    sock*: UdpSocket
    loop*: Loop
    pending: seq[UdpDatagram]
    closed*: bool
    waiters: seq[Future[void]]

proc sockaddrPort(sa: Sockaddr_storage): int {.inline.} =
  ## Port in host order. IPv4 and IPv6 share the family(2) + port(2) prefix.
  let raw = cast[ptr UncheckedArray[byte]](unsafeAddr sa)
  if sa.ss_family != AF_INET.cushort and sa.ss_family != AF_INET6.cushort:
    return 0
  (raw[2].int shl 8) or raw[3].int

proc sockaddrEndpoint(sa: Sockaddr_storage): UdpEndpoint {.inline.} =
  (formatIp(sa), sockaddrPort(sa))

proc wakeWaiters(s: AsyncUdpSocket) =
  while s.waiters.len > 0:
    let w = s.waiters[0]
    s.waiters.del(0)
    if not w.finished:
      w.complete()
      return

proc feedDatagram(s: AsyncUdpSocket, sender: Sockaddr_storage,
    data: openArray[byte]) =
  var payload = newString(data.len)
  if data.len > 0:
    copyMem(addr payload[0], unsafeAddr data[0], data.len)
  s.pending.add((payload, sockaddrEndpoint(sender)))
  s.wakeWaiters()

proc markClosed(s: AsyncUdpSocket) =
  if s.closed: return
  s.closed = true
  let ws = move(s.waiters)
  s.waiters = @[]
  for w in ws:
    if not w.finished:
      w.complete()

proc isClosed*(s: AsyncUdpSocket): bool {.inline.} =
  s == nil or s.closed

proc close*(s: AsyncUdpSocket) =
  if s == nil or s.closed: return
  s.markClosed()
  try:
    if s.sock != nil:
      s.sock.close()
  except CatchableError:
    discard

proc bindAsyncUdp*(address: string, port: int,
    loop: Loop = nil): AsyncUdpSocket =
  ## Bind a UDP socket. Synchronous (bind never blocks); raises `NetError`
  ## on failure. Received datagrams queue up until `recvFrom`.
  let lp = resolveLoop(loop)
  result = AsyncUdpSocket(loop: lp, pending: @[], closed: false, waiters: @[])
  let s = result
  s.sock = bindUdp(lp, address, port,
    proc(sender: Sockaddr_storage, data: openArray[byte]) =
      s.feedDatagram(sender, data))

proc connectAsyncUdp*(address: string, port: int,
    loop: Loop = nil): AsyncUdpSocket =
  ## "Connect" a UDP socket to a peer (kernel filters inbound to that peer;
  ## use `send` for peerless writes). Synchronous; raises `NetError`.
  let lp = resolveLoop(loop)
  result = AsyncUdpSocket(loop: lp, pending: @[], closed: false, waiters: @[])
  let s = result
  s.sock = connectUdp(lp, address, port,
    proc(sender: Sockaddr_storage, data: openArray[byte]) =
      s.feedDatagram(sender, data))

proc recvFrom*(s: AsyncUdpSocket): Future[UdpDatagram] {.async.} =
  ## Next inbound datagram `(data, sender)`. Raises `AsyncUdpClosedError`
  ## once closed and drained.
  while s.pending.len == 0 and not s.closed:
    let w = acquireVoidFuture("AsyncUdpSocket.recvFrom")
    s.waiters.add(w)
    await w
    releaseVoidFuture(w)
  if s.pending.len == 0:
    raise newException(AsyncUdpClosedError, "UDP socket closed")
  result = move(s.pending[0])
  s.pending.del(0)

proc sendTo*(s: AsyncUdpSocket, data: string, host: string,
    port: int): Future[void] =
  ## Send one datagram to `host:port`. Completes once handed to the transport
  ## (not on delivery — UDP). Fails fast when the socket would block or is
  ## closed; keep datagrams small and retry on failure.
  result = newFuture[void]("AsyncUdpSocket.sendTo")
  if s.isClosed:
    result.fail(newException(AsyncUdpClosedError, "send on closed socket"))
    return result
  if data.len == 0:
    result.complete()
    return result
  let n = s.sock.sendTo(data, host, port)
  if n == data.len:
    result.complete()
  else:
    result.fail(newException(AsyncUdpError,
      "sendTo failed (would block or error)"))

proc sendTo*(s: AsyncUdpSocket, data: openArray[byte], host: string,
    port: int): Future[void] =
  if data.len == 0:
    result = newFuture[void]("AsyncUdpSocket.sendTo")
    result.complete()
    return result
  var tmp = newString(data.len)
  copyMem(addr tmp[0], unsafeAddr data[0], data.len)
  result = s.sendTo(tmp, host, port)

proc send*(s: AsyncUdpSocket, data: string): Future[void] =
  ## Send on a connected socket (`connectAsyncUdp`).
  result = newFuture[void]("AsyncUdpSocket.send")
  if s.isClosed:
    result.fail(newException(AsyncUdpClosedError, "send on closed socket"))
    return result
  if data.len == 0:
    result.complete()
    return result
  let n = s.sock.send(data)
  if n == data.len:
    result.complete()
  else:
    result.fail(newException(AsyncUdpError,
      "send failed (would block or error)"))
