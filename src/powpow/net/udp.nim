# A high-performance, event notification library for Nim.
#
# (c) 2026 George Lemon | MIT License
#          Made by Humans from OpenPeeps
#          https://github.com/openpeeps/powpow

## This module provides UDP socket support for powpow, including both server (bind) and client (connect) modes.
## It defines the `UdpSocket` type and related procedures for sending and receiving UDP messages in an event
## loop.
##
## Backends share this single module:
##   - readiness (default): the fd is registered for {Read} and datagrams are
##     drained with `recvfrom`/`sendto` in the event callback.
##   - io_uring (`when iouEnabled`): reads use a persistent `IORING_OP_RECVMSG`
##     (sender address captured per datagram); writes use `IORING_OP_SENDMSG`
##     with one in-flight op and a bounded queue, preserving datagram boundaries.

import ../types
when not defined(windows):
  import std/posix
import std/[tables, strutils]
import ../loop
import common
when iouEnabled:
  import ../io/uring

# ── Types ────────────────────────────────────────────────────────────────────

when iouEnabled:
  type
    MsgHdr = object
      msg_name:       pointer
      msg_namelen:    SockLen
      msg_iov:        ptr IOVec
      msg_iovlen:     csize_t
      msg_control:    pointer
      msg_controllen: csize_t
      msg_flags:      cint

    PendingSend = object
      addrBuf: Sockaddr_storage
      hasAddr: bool
      data:    seq[byte]

type
  OnUdpData* = proc(sender: Sockaddr_storage; data: openArray[byte]) {.closure.}

  UdpSocket* = ref object
    fd*:        SocketHandle
    loop*:      Loop
    ownsLoop*:  bool
    onData:     OnUdpData
    readBuf:    ptr UncheckedArray[byte]
    readBufLen: int
    sendCache*: Table[string, Sockaddr_storage]  ## Resolved address cache for string sendTo
    cacheHits*: int
    cacheMisses*: int
    when iouEnabled:
      recvToken:  uint64
      sendToken:  uint64
      fixedFd:    bool   # fd is registered in the loop's fixed-file table
      sendQueue:  seq[PendingSend]
      sendMsgHdr: MsgHdr
      sendIov:    IOVec
      sendAddr:   Sockaddr_storage
      sendData:   seq[byte]
      msgHdr:     MsgHdr
      iov:        IOVec
      senderAddr: Sockaddr_storage
      senderLen:  SockLen
      connected:  bool

const UdpSendCacheCap* = 256
  ## Max cached address strings per socket. Cleared wholesale on overflow.

# ── Multicast constants (header-imported, no hardcoding) ─────────────────────

when defined(windows):
  var WsIpAddMemb {.importc: "IP_ADD_MEMBERSHIP", header: "<ws2tcpip.h>".}: cint
  var WsIpDropMemb {.importc: "IP_DROP_MEMBERSHIP", header: "<ws2tcpip.h>".}: cint
  var WsIpMcastLoop {.importc: "IP_MULTICAST_LOOP", header: "<ws2tcpip.h>".}: cint
  var WsIpMcastTtl {.importc: "IP_MULTICAST_TTL", header: "<ws2tcpip.h>".}: cint
  var WsIpMcastIf {.importc: "IP_MULTICAST_IF", header: "<ws2tcpip.h>".}: cint
  var WsIpv6Join {.importc: "IPV6_ADD_MEMBERSHIP", header: "<ws2tcpip.h>".}: cint
  var WsIpv6Leave {.importc: "IPV6_DROP_MEMBERSHIP", header: "<ws2tcpip.h>".}: cint
  var WsIpv6McastLoop {.importc: "IPV6_MULTICAST_LOOP", header: "<ws2tcpip.h>".}: cint
  var WsIpv6McastHops {.importc: "IPV6_MULTICAST_HOPS", header: "<ws2tcpip.h>".}: cint
else:
  var PosixIpAddMemb {.importc: "IP_ADD_MEMBERSHIP", header: "<netinet/in.h>".}: cint
  var PosixIpDropMemb {.importc: "IP_DROP_MEMBERSHIP", header: "<netinet/in.h>".}: cint
  var PosixIpMcastLoop {.importc: "IP_MULTICAST_LOOP", header: "<netinet/in.h>".}: cint
  var PosixIpMcastTtl {.importc: "IP_MULTICAST_TTL", header: "<netinet/in.h>".}: cint
  var PosixIpMcastIf {.importc: "IP_MULTICAST_IF", header: "<netinet/in.h>".}: cint
  var PosixIpv6Join {.importc: "IPV6_JOIN_GROUP", header: "<netinet/in.h>".}: cint
  var PosixIpv6Leave {.importc: "IPV6_LEAVE_GROUP", header: "<netinet/in.h>".}: cint
  var PosixIpv6McastLoop {.importc: "IPV6_MULTICAST_LOOP", header: "<netinet/in.h>".}: cint
  var PosixIpv6McastHops {.importc: "IPV6_MULTICAST_HOPS", header: "<netinet/in.h>".}: cint

const
  IpProtoIp* = 0.cint
  IpProtoIpv6* = 41.cint

type
  IpMreqBlob = object
    multi: array[4, byte]
    iface: array[4, byte]
  Ipv6MreqBlob = object
    multi: array[16, byte]
    ifindex: uint32

# ── io_uring read/write machinery ────────────────────────────────────────────

when iouEnabled:
  proc initMsgHdr(sock: UdpSocket) =
    sock.senderLen = sizeof(sock.senderAddr).SockLen
    sock.iov = IOVec(iov_base: sock.readBuf, iov_len: sock.readBufLen.csize_t)
    sock.msgHdr = MsgHdr(
      msg_name:      addr sock.senderAddr,
      msg_namelen:   sock.senderLen,
      msg_iov:       addr sock.iov,
      msg_iovlen:    1,
    )

  proc armRecv(sock: UdpSocket) =
    if sock.recvToken != 0 or sock.fd.int < 0:
      return
    let sqe = sock.loop.getOpSqe()
    if sqe == nil:
      sock.loop.deferCall(proc() =
        if sock.fd.int >= 0 and sock.recvToken == 0:
          sock.armRecv())
      return
    sqe.opcode = IORING_OP_RECVMSG.uint8
    sqe.fd = sock.fd.int32
    if sock.fixedFd:
      sqe.flags = IOSQE_FIXED_FILE.uint8
    sqe.paddr = cast[uint64](addr sock.msgHdr)
    sqe.len = 1
    sock.recvToken = sock.loop.commitOp(sqe, proc(token: uint64, res: int32, flags: uint32) =
      if sock.recvToken != token:
        # Stale completion from a previous lifecycle (closed/reused socket).
        return
      sock.recvToken = 0
      if res > 0:
        if sock.onData != nil:
          sock.onData(sock.senderAddr, sock.readBuf.toOpenArray(0, res - 1))
        if sock.recvToken == 0:
          sock.armRecv()
      elif res == 0:
        sock.armRecv()
      else:
        if res != -EAGAIN and res != -EINTR and res != -ECONNREFUSED:
          discard
        sock.armRecv())

  proc armSend(sock: UdpSocket) =
    if sock.sendToken != 0 or sock.sendQueue.len == 0 or sock.fd.int < 0:
      return
    let item = sock.sendQueue[0]
    sock.sendData = item.data
    sock.sendIov = IOVec(iov_base: addr sock.sendData[0],
                         iov_len: sock.sendData.len.csize_t)
    if item.hasAddr:
      sock.sendAddr = item.addrBuf
      sock.sendMsgHdr = MsgHdr(
        msg_name:    addr sock.sendAddr,
        msg_namelen: getSockLen(addr sock.sendAddr),
        msg_iov:     addr sock.sendIov,
        msg_iovlen:  1,
      )
    else:
      sock.sendMsgHdr = MsgHdr(
        msg_name:    nil,
        msg_namelen: 0,
        msg_iov:     addr sock.sendIov,
        msg_iovlen:  1,
      )
    let sqe = sock.loop.getOpSqe()
    if sqe == nil:
      sock.loop.deferCall(proc() =
        if sock.fd.int >= 0 and sock.sendToken == 0:
          sock.armSend())
      return
    sqe.opcode = IORING_OP_SENDMSG.uint8
    sqe.fd = sock.fd.int32
    if sock.fixedFd:
      sqe.flags = IOSQE_FIXED_FILE.uint8
    sqe.paddr = cast[uint64](addr sock.sendMsgHdr)
    sqe.len = 1
    sock.sendToken = sock.loop.commitOp(sqe, proc(token: uint64, res: int32, flags: uint32) =
      if sock.sendToken != token:
        return
      sock.sendToken = 0
      if sock.sendQueue.len > 0:
        sock.sendQueue.delete(0)
      sock.armSend())

# ── Lifecycle ────────────────────────────────────────────────────────────────

proc close*(sock: UdpSocket) =
  if sock == nil: return
  if sock.loop != nil and not sock.loop.closed:
    if sock.fd.int >= 0:
      when iouEnabled:
        if sock.recvToken != 0:
          sock.loop.cancelOp(sock.recvToken)
          sock.recvToken = 0
        if sock.sendToken != 0:
          sock.loop.cancelOp(sock.sendToken)
          sock.sendToken = 0
        sock.sendQueue.setLen(0)
        sock.loop.unregisterFd(sock.fd.int)
        if sock.fixedFd:
          sock.loop.unregisterFixedFd(sock.fd.int)
          sock.fixedFd = false
      else:
        sock.loop.unregister(sock.fd.int)
      sockClose(sock.fd)
      sock.fd = SocketHandle(-1)
    if sock.readBuf != nil:
      releaseBuf(sock.loop, sock.readBuf)
      sock.readBuf = nil
  else:
    sock.fd = SocketHandle(-1)
    sock.readBuf = nil
  if sock.ownsLoop and sock.loop != nil and not sock.loop.closed:
    # Owned loops are private to this thread; stop/close are safe here.
    {.cast(gcsafe).}:
      if sock.loop.isRunning():
        sock.loop.stop()
      else:
        sock.loop.close()

proc getLoop*(sock: UdpSocket): Loop {.inline.} =
  ## The event loop driving this socket (owned or borrowed).
  sock.loop

proc run*(sock: UdpSocket) =
  ## Block driving the socket's event loop until `stop`/`close`.
  ## When the socket owns its loop, the loop is freed on exit.
  sock.loop.run()
  if sock.ownsLoop and sock.loop != nil and not sock.loop.closed:
    sock.close()

proc stop*(sock: UdpSocket) {.inline.} =
  ## Stop the socket (use from a callback). Frees an owned loop
  ## via `close` semantics once `run` returns.
  sock.close()

# ── I/O ──────────────────────────────────────────────────────────────────────

proc cacheKey(address: string, port: int): string {.inline.} =
  address & ":" & $port

proc resolveCached(sock: UdpSocket, address: string, port: int): Sockaddr_storage =
  ## Resolve with a per-socket cache. IP literals use `sockaddrFromIp`
  ## (no getaddrinfo); hostnames use `resolveAddr`. Never raises for
  ## cache bookkeeping — resolution errors propagate from the helpers.
  let k = cacheKey(address, port)
  if sock.sendCache.hasKey(k):
    inc sock.cacheHits
    return sock.sendCache[k]
  inc sock.cacheMisses
  let a = if isIpAddress(address): sockaddrFromIp(address, port)
          else: resolveAddr(address, port, SOCK_DGRAM)
  if sock.sendCache.len >= UdpSendCacheCap:
    sock.sendCache.clear()
  sock.sendCache[k] = a
  a

proc clearSendCache*(sock: UdpSocket) =
  ## Drop all cached resolutions. Call after DNS changes.
  if sock != nil:
    sock.sendCache.clear()

proc sendCacheLen*(sock: UdpSocket): int {.inline.} =
  ## Number of cached address strings.
  if sock == nil: 0 else: sock.sendCache.len

proc sendTo*(sock: UdpSocket, data: openArray[byte],
             addrBuf: Sockaddr_storage): int {.inline.} =
  ## Send a datagram to an already-resolved peer address (no re-resolution).
  if data.len == 0: return 0
  when iouEnabled:
    var item: PendingSend
    item.addrBuf = addrBuf
    item.hasAddr = true
    item.data = @data
    sock.sendQueue.add(item)
    sock.armSend()
    sock.loop.submitNow()   # ensure the datagram is in flight before return
    data.len
  else:
    let sLen = getSockLen(addr addrBuf)
    let n = sendto(sock.fd,
                   unsafeAddr data[0], data.len.cint, 0,
                   cast[ptr Sockaddr](addr addrBuf), sLen)
    if n < 0:
      if sockWouldBlock():
        return 0
      return -1
    return n.int

proc sendTo*(sock: UdpSocket, data: openArray[byte],
             address: string, port: int): int {.inline.} =
  if data.len == 0: return 0
  sock.sendTo(data, sock.resolveCached(address, port))

proc sendTo*(sock: UdpSocket, data: string,
             address: string, port: int): int {.inline.} =
  if data.len == 0: return 0
  sock.sendTo(data.toOpenArrayByte(0, data.high), address, port)

proc sendTo*(sock: UdpSocket, data: string,
             addrBuf: Sockaddr_storage): int {.inline.} =
  if data.len == 0: return 0
  sock.sendTo(data.toOpenArrayByte(0, data.high), addrBuf)

proc send*(sock: UdpSocket, data: openArray[byte]): int {.inline.} =
  if data.len == 0: return 0
  when iouEnabled:
    var item: PendingSend
    item.hasAddr = false
    item.data = @data
    sock.sendQueue.add(item)
    sock.armSend()
    sock.loop.submitNow()   # ensure the datagram is in flight before return
    data.len
  else:
    let n = sockSend(sock.fd, unsafeAddr data[0], data.len)
    if n < 0:
      if sockWouldBlock():
        return 0
      return -1
    return n

proc send*(sock: UdpSocket, data: string): int {.inline.} =
  if data.len == 0: return 0
  sock.send(data.toOpenArrayByte(0, data.high))

# ── Multicast ────────────────────────────────────────────────────────────────

proc parseV4Bytes(ip: string, outB: var array[4, byte]): bool =
  inet_pton(AF_INET, ip.cstring, cast[pointer](addr outB[0])) == 1

proc parseV6Bytes(ip: string, outB: var array[16, byte],
                  scopeId: var uint32): bool =
  var addrPart = ip
  var scopePart = ""
  let pct = ip.find('%')
  if pct >= 0:
    addrPart = ip[0 ..< pct]
    scopePart = ip[pct + 1 .. ^1]
  if inet_pton(AF_INET6, addrPart.cstring, cast[pointer](addr outB[0])) != 1:
    return false
  if scopePart.len > 0:
    try:
      scopeId = parseUInt(scopePart).uint32
    except ValueError:
      when not defined(windows):
        scopeId = if_nametoindex(scopePart.cstring).uint32
      else:
        scopeId = 0
  else:
    scopeId = 0
  true

proc ifaceV6Index(iface: string): uint32 =
  if iface.len == 0 or iface == "0":
    return 0
  try:
    return parseUInt(iface).uint32
  except ValueError:
    when not defined(windows):
      return if_nametoindex(iface.cstring).uint32
    else:
      return 0

proc joinMulticast*(sock: UdpSocket, group: string, iface = ""): bool =
  ## Join a multicast group. `group` is a numeric multicast literal
  ## (`224.0.0.0/4` or `ff00::/8`). `iface` selects the local interface:
  ## IPv4 address (default `0.0.0.0` = ANY), IPv6 index/name/`%scope`
  ## (default 0). Returns false on any failure, never raises for
  ## setsockopt errors. Returns false for invalid literals.
  if sock == nil or sock.fd.cint < 0 or group.len == 0:
    return false
  if group.find(':') < 0:
    var multi: array[4, byte]
    if not parseV4Bytes(group, multi):
      return false
    var ifb: array[4, byte]
    if iface.len > 0 and iface != "0.0.0.0":
      if not parseV4Bytes(iface, ifb):
        return false
    var mreq: IpMreqBlob
    mreq.multi = multi
    mreq.iface = ifb
    when defined(windows):
      return setsockopt(sock.fd, IpProtoIp, WsIpAddMemb,
                        addr mreq, sizeof(mreq).SockLen) == 0
    else:
      return setsockopt(sock.fd, IpProtoIp, PosixIpAddMemb,
                        addr mreq, sizeof(mreq).SockLen) == 0
  else:
    var multi: array[16, byte]
    var scope: uint32 = 0
    if not parseV6Bytes(group, multi, scope):
      return false
    var idx = ifaceV6Index(iface)
    if idx == 0:
      idx = scope
    var mreq6: Ipv6MreqBlob
    mreq6.multi = multi
    mreq6.ifindex = idx
    when defined(windows):
      return setsockopt(sock.fd, IpProtoIpv6, WsIpv6Join,
                        addr mreq6, sizeof(mreq6).SockLen) == 0
    else:
      return setsockopt(sock.fd, IpProtoIpv6, PosixIpv6Join,
                        addr mreq6, sizeof(mreq6).SockLen) == 0

proc leaveMulticast*(sock: UdpSocket, group: string, iface = ""): bool =
  ## Leave a multicast group previously joined with `joinMulticast`.
  ## Same `group`/`iface` convention. Returns false on failure.
  if sock == nil or sock.fd.cint < 0 or group.len == 0:
    return false
  if group.find(':') < 0:
    var multi: array[4, byte]
    if not parseV4Bytes(group, multi):
      return false
    var ifb: array[4, byte]
    if iface.len > 0 and iface != "0.0.0.0":
      if not parseV4Bytes(iface, ifb):
        return false
    var mreq: IpMreqBlob
    mreq.multi = multi
    mreq.iface = ifb
    when defined(windows):
      return setsockopt(sock.fd, IpProtoIp, WsIpDropMemb,
                        addr mreq, sizeof(mreq).SockLen) == 0
    else:
      return setsockopt(sock.fd, IpProtoIp, PosixIpDropMemb,
                        addr mreq, sizeof(mreq).SockLen) == 0
  else:
    var multi: array[16, byte]
    var scope: uint32 = 0
    if not parseV6Bytes(group, multi, scope):
      return false
    var idx = ifaceV6Index(iface)
    if idx == 0:
      idx = scope
    var mreq6: Ipv6MreqBlob
    mreq6.multi = multi
    mreq6.ifindex = idx
    when defined(windows):
      return setsockopt(sock.fd, IpProtoIpv6, WsIpv6Leave,
                        addr mreq6, sizeof(mreq6).SockLen) == 0
    else:
      return setsockopt(sock.fd, IpProtoIpv6, PosixIpv6Leave,
                        addr mreq6, sizeof(mreq6).SockLen) == 0

proc setMulticastLoop*(sock: UdpSocket, on: bool = true): bool =
  ## Toggle multicast loopback. Loopback on (default) lets multicast
  ## datagrams sent by this host reach its own joined sockets — required
  ## for loopback tests. Applies to both v4 and v6; true if either succeeds.
  if sock == nil or sock.fd.cint < 0:
    return false
  var v4: cint = if on: 1 else: 0
  var v6: cuint = if on: 1 else: 0
  var ok = false
  when defined(windows):
    if setsockopt(sock.fd, IpProtoIp, WsIpMcastLoop,
                  addr v4, sizeof(v4).SockLen) == 0:
      ok = true
    if setsockopt(sock.fd, IpProtoIpv6, WsIpv6McastLoop,
                  addr v6, sizeof(v6).SockLen) == 0:
      ok = true
  else:
    if setsockopt(sock.fd, IpProtoIp, PosixIpMcastLoop,
                  addr v4, sizeof(v4).SockLen) == 0:
      ok = true
    if setsockopt(sock.fd, IpProtoIpv6, PosixIpv6McastLoop,
                  addr v6, sizeof(v6).SockLen) == 0:
      ok = true
  ok

proc setMulticastTtl*(sock: UdpSocket, ttl: int): bool =
  ## Set multicast TTL (v4) / hops (v6). `ttl=1` restricts to the local
  ## subnet. Returns true if either family accepts it.
  if sock == nil or sock.fd.cint < 0 or ttl < 0 or ttl > 255:
    return false
  var v4: cint = ttl.cint
  var v6: cint = ttl.cint
  var ok = false
  when defined(windows):
    if setsockopt(sock.fd, IpProtoIp, WsIpMcastTtl,
                  addr v4, sizeof(v4).SockLen) == 0:
      ok = true
    if setsockopt(sock.fd, IpProtoIpv6, WsIpv6McastHops,
                  addr v6, sizeof(v6).SockLen) == 0:
      ok = true
  else:
    if setsockopt(sock.fd, IpProtoIp, PosixIpMcastTtl,
                  addr v4, sizeof(v4).SockLen) == 0:
      ok = true
    if setsockopt(sock.fd, IpProtoIpv6, PosixIpv6McastHops,
                  addr v6, sizeof(v6).SockLen) == 0:
      ok = true
  ok

proc setMulticastIf*(sock: UdpSocket, iface: string): bool =
  ## Pin the outgoing multicast interface to the IPv4 `iface`
  ## (e.g. `"127.0.0.1"` for hermetic loopback tests). Returns false on
  ## failure or invalid literals, never raises for setsockopt errors.
  if sock == nil or sock.fd.cint < 0 or iface.len == 0:
    return false
  var ifb: array[4, byte]
  if not parseV4Bytes(iface, ifb):
    return false
  when defined(windows):
    return setsockopt(sock.fd, IpProtoIp, WsIpMcastIf,
                      addr ifb, sizeof(ifb).SockLen) == 0
  else:
    return setsockopt(sock.fd, IpProtoIp, PosixIpMcastIf,
                      addr ifb, sizeof(ifb).SockLen) == 0

# ── Internal read handler (readiness backend) ────────────────────────────────

when not iouEnabled:
  proc handleRead(sock: UdpSocket) =
    while true:
      when not defined(windows):
        var sender {.noInit.}: Sockaddr_storage
        var senderLen: SockLen = sizeof(sender).SockLen
        let n = recvfrom(sock.fd, addr sock.readBuf[0],
                         sock.readBufLen.cint, 0,
                         cast[ptr Sockaddr](addr sender), addr senderLen)
        if n > 0:
          sock.onData(sender, sock.readBuf.toOpenArray(0, n - 1))
        elif n == 0:
          return
        else:
          if sockWouldBlock():
            return
          return
      else:
        # On Windows, UDP sockets are polled via select() (not WSARecv)
        # because WSARecv doesn't return the sender address. When select()
        # reports readability, recvfrom will find a datagram.
        var sender {.noInit.}: Sockaddr_storage
        var senderLen: SockLen = sizeof(sender).SockLen
        let n = recvfrom(sock.fd, addr sock.readBuf[0],
                         sock.readBufLen.cint, 0,
                         cast[ptr Sockaddr](addr sender), addr senderLen)
        if n > 0:
          sock.onData(sender, sock.readBuf.toOpenArray(0, n - 1))
        else:
          return

# ── Server (bind + listen) ───────────────────────────────────────────────────

proc bindUdp*(loop: Loop, address: string, port: int,
              onData: OnUdpData): UdpSocket =
  let addrBuf = resolveAddr(address, port, SOCK_DGRAM)
  let fd = socket(cast[ptr Sockaddr](addr addrBuf).sa_family.cint,
                  SOCK_DGRAM, 0)
  if fd.cint < 0:
    raise newException(NetError, "socket() failed")

  setNonBlocking(fd)
  setReuseAddr(fd)

  let sLen = getSockLen(addr addrBuf)
  if bindSocket(fd, cast[ptr Sockaddr](addr addrBuf), sLen) < 0:
    sockClose(fd)
    raise newException(NetError, "bind() failed")

  let sock = UdpSocket(
    fd:         fd,
    loop:       loop,
    ownsLoop:   false,
    onData:     onData,
    readBuf:    acquireBuf(loop),
    readBufLen: DefaultBufSize,
  )
  sock.sendCache = initTable[string, Sockaddr_storage]()

  when iouEnabled:
    sock.fixedFd = loop.registerFixedFd(fd.int)
    sock.initMsgHdr()
    sock.armRecv()
  else:
    loop.register(fd.int, {Read}) do (rfd: int, ev: set[EventType]):
      if Read in ev:
        sock.handleRead()

  return sock

proc bindUdp*(address: string, port: int,
              onData: OnUdpData): UdpSocket =
  ## Bind a UDP socket with its own internal event loop.
  ## `run` drives it; `close` frees the socket and the owned loop.
  let loop = newLoop()
  try:
    result = bindUdp(loop, address, port, onData)
    result.ownsLoop = true
  except CatchableError:
    loop.close()
    raise

# ── Client (connect to a specific peer) ──────────────────────────────────────

proc connectUdp*(loop: Loop, address: string, port: int,
                 onData: OnUdpData = nil): UdpSocket =
  let addrBuf = resolveAddr(address, port, SOCK_DGRAM)
  let fd = socket(cast[ptr Sockaddr](addr addrBuf).sa_family.cint,
                  SOCK_DGRAM, 0)
  if fd.cint < 0:
    raise newException(NetError, "socket() failed")

  setNonBlocking(fd)

  let sLen = getSockLen(addr addrBuf)
  let ret = connect(fd, cast[ptr Sockaddr](addr addrBuf), sLen)
  if ret < 0 and not sockInProgress():
    sockClose(fd)
    raise newException(NetError, "connect() failed")

  let sock = UdpSocket(
    fd:         fd,
    loop:       loop,
    ownsLoop:   false,
    onData:     onData,
    readBuf:    acquireBuf(loop),
    readBufLen: DefaultBufSize,
  )
  sock.sendCache = initTable[string, Sockaddr_storage]()

  when iouEnabled:
    sock.fixedFd = loop.registerFixedFd(fd.int)
    sock.connected = true
    if onData != nil:
      sock.initMsgHdr()
      sock.armRecv()
  else:
    if onData != nil:
      loop.register(fd.int, {Read}) do (rfd: int, ev: set[EventType]):
        if Read in ev:
          sock.handleRead()

  return sock

proc connectUdp*(address: string, port: int,
                 onData: OnUdpData = nil): UdpSocket =
  ## Connect a UDP socket with its own internal event loop.
  ## `run` drives it; `close` frees the socket and the owned loop.
  let loop = newLoop()
  try:
    result = connectUdp(loop, address, port, onData)
    result.ownsLoop = true
  except CatchableError:
    loop.close()
    raise
