# A high-performance, event notification library for Nim.
#
# (c) 2026 George Lemon | MIT License
#          Made by Humans from OpenPeeps
#          https://github.com/openpeeps/powpow

## powpow/net/tcp.nim — Non-blocking TCP server and client connections.
##
## This module provides a non-blocking TCP server and client implementation using the powpow event loop.
## It supports connection pooling, zero-copy file sending, and efficient read/write buffering.
##
## Both backends share this single module, selected at compile time:
##   - readiness (default): connections are watched for {Read}/{Write} and I/O
##     happens synchronously in the event callbacks (recv/send/accept/connect).
##   - io_uring (`when iouEnabled`): I/O is submitted to the ring — one-shot
##     `IORING_OP_ACCEPT`/`RECV`/`SEND`/`CONNECT` per connection, one in flight
##     each; TLS runs over memory BIOs (OpenSSL) or the pure-Nim ntls engine;
##     close() drains pending writes
##     before tearing the socket down.
## The public API, pooling, close semantics and connect fallback are shared.

import ../types
when not defined(windows):
  import std/posix
import ../loop
import ../net/common
import dns
import ../asyncio/futures
import ../asyncio/asyncmacro
from ../asyncio/eventloop import resolveLoop
when iouEnabled:
  import ../io/uring
when ntlsEnabled:
  import pkg/nimcypher/tls/client
  import pkg/nimcypher/tls/server
  import pkg/nimcypher/tls/config
  import pkg/nimcypher/tls/keys
  import pkg/nimcypher/tls/handshake

export loop.acquireBuf, loop.releaseBuf

when defined(linux):
  proc c_accept4(s: SocketHandle; a: ptr Sockaddr;
                 l: ptr SockLen; flags: cint): SocketHandle {.
    importc: "accept4", header: "<sys/socket.h>".}
  const
    Accept4Nonblock = 2048.cint   # SOCK_NONBLOCK
    Accept4Cloexec = 524288.cint  # SOCK_CLOEXEC

const
  maxWriteBufferSize* {.intdefine.} = 32
  maxBufPoolSize* {.intdefine.} = 1024
  maxConnPoolSize* {.intdefine.} = 1024
  connectTimeoutMs {.intdefine.} = 3000
  maxRetainedBufferCap {.intdefine.} = 65536

  MaxBufPoolSize* = maxBufPoolSize
  MaxConnPoolSize* = maxConnPoolSize
  ConnectTimeoutMs = connectTimeoutMs
    ## How long a non-blocking connect may stay in progress before it is treated
    ## as failed and the next resolved address is tried. On some platforms a
    ## connect to an unreachable/refused address can hang without producing a
    ## writable event (e.g. Windows loopback to an unused 127.0.0.x), so the
    ## multi-address fallback must not depend on the OS refusing promptly.
  MaxWriteBufferSize = maxWriteBufferSize * 1024 * 1024
    ## Per-connection cap on the queued write buffer. A client that stops
    ## reading while the server writes a large response (e.g. a TLS file
    ## download) must not make the server accumulate the whole payload in RAM
    ## per connection (slow-read memory DoS).
  MaxRetainedBufferCap = maxRetainedBufferCap
    ## Pooled connections keep their writeBuf/tlsCoalesce capacity so the pool
    ## does not re-allocate per request. Above this cap the capacity is dropped
    ## on release — an idle pooled connection must not pin a huge buffer it
    ## once needed for a single large response.

proc trimRetainedBuffer(buf: var seq[byte]) {.inline.} =
  ## Drop a pooled connection's buffer capacity when it exceeds the retained
  ## cap, so an idle pooled connection does not pin a huge once-used buffer.
  if buf.capacity > MaxRetainedBufferCap:
    buf = @[]

proc setLinger0(fd: SocketHandle) {.inline.} =
  var lin {.noInit.}: TLinger
  when defined(windows):
    lin.l_onoff = 1.cushort
    lin.l_linger = 0.cushort
  else:
    lin.l_onoff = 1.cint
    lin.l_linger = 0.cint
  discard setsockopt(fd, SOL_SOCKET, SO_LINGER, addr lin, sizeof(lin).SockLen)

from std/net import IpAddress, IpAddressFamily, `$`

proc formatIp*(saAddr: Sockaddr_storage): string =
  ## Format a socket address as a numeric IP literal ("127.0.0.1", "::1").
  ##
  ## Reads the address bytes directly out of the sockaddr instead of calling
  ## getnameinfo(): macOS resolves 127.0.0.1 to "localhost" even with
  ## NI_NUMERICHOST, which silently breaks consumers that need the literal
  ## address (SPF evaluation, per-IP rate limiting, logs). IPv4-mapped IPv6
  ## addresses are presented as plain dotted quads. Returns "" for address
  ## families other than IPv4/IPv6.
  let family = saAddr.ss_family
  let raw = cast[ptr UncheckedArray[byte]](unsafeAddr saAddr)
  if family == AF_INET.cushort:
    var a4: array[4, uint8]
    for i in 0 ..< 4:
      a4[i] = raw[i + 4]   # sockaddr_in: family(2) + port(2) -> sin_addr @4
    result = $IpAddress(family: IpAddressFamily.IPv4, address_v4: a4)
  elif family == AF_INET6.cushort:
    # RFC 4291 v4-mapped (::ffff:a.b.c.d): present as a plain IPv4 literal
    # addr bytes are raw[8..23]; mapped form = 10 zero octets + ff ff + 4 octets
    if raw[8] == 0 and raw[9] == 0 and raw[10] == 0 and raw[11] == 0 and
       raw[12] == 0 and raw[13] == 0 and raw[14] == 0 and raw[15] == 0 and
       raw[16] == 0 and raw[17] == 0 and
       raw[18] == 0xff'u8 and raw[19] == 0xff'u8:
      var a4: array[4, uint8]
      for i in 0 ..< 4:
        a4[i] = raw[i + 20]  # mapped v4 octets sit at byte offset 20
      result = $IpAddress(family: IpAddressFamily.IPv4, address_v4: a4)
    else:
      var a6: array[16, uint8]
      for i in 0 ..< 16:
        a6[i] = raw[i + 8]   # sockaddr_in6: ...flowinfo(4) -> addr @8
      result = $IpAddress(family: IpAddressFamily.IPv6, address_v6: a6)
  else:
    result = ""

# ── Types ────────────────────────────────────────────────────────────────────

when iouEnabled:
  type
    SendFileState = enum
      sfIdle
      sfReading
      sfSending
      sfSpliceRead     # SPLICE(file → pipe) in flight
      sfSpliceSend     # SPLICE(pipe → socket) in flight
      # NOTE: there is no IORING_OP_SENDFILE. Zero-copy file→socket transfers
      # use IORING_OP_SPLICE (file→pipe→socket); the READ + SEND chunk pump is
      # the fallback.

  const
    MaxEagainRetries = 1
    AcceptBatch = 8   # outstanding one-shot IORING_OP_ACCEPT ops per listener
    AcceptReserveSlots = 2   # SQ slots kept free for the timeout + re-arms
    F_SETPIPE_SZ = 1031   # fcntl(2): resize a pipe buffer (linux/fcntl.h)
    SendZcThreshold = when defined(powpowSendZcThreshold): powpowSendZcThreshold else: 64 * 1024
    SpliceChunkSize = when defined(powpowSpliceChunk): powpowSpliceChunk else: 1_048_576
      ## Bytes moved per file→pipe SPLICE. Kernel-to-kernel, so unlike the
      ## READ + SEND fallback there is no user-space buffer — a large chunk
      ## (and a matching pipe) keeps the number of ops/completions low and
      ## approaches sendfile(2) throughput.
      ## Payloads at or above this size are sent with IORING_OP_SEND_ZC (below it
      ## the page-pinning cost exceeds the copy the zero-copy send avoids).

when ntlsEnabled:
  type
    PureTlsSession* = ref object
      ## One live ntls (nimcypher) TLS session. Exactly one of
      ## `client`/`server` is meaningful, selected by `isClient`.
      ## `plainBuf` stages decrypted application bytes between `feed`
      ## (which fills the engine's appIncoming) and the backend read
      ## paths, so `readApp` is drained eagerly at feed time.
      isClient: bool
      client: TlsClientConn
      server: TlsServerConn
      plainBuf: seq[byte]
      plainPos: int
      onTicket*: proc(t: SessionTicket) {.closure.}
        ## Client side: fired when a new resumption ticket arrives in
        ## the traffic phase (harvested by net/tls into the SslContext).
      onTicketsIssued*: proc(n: int) {.closure.}
        ## Server side: fired with the delta when tickets are issued.
      lastTicketSeen: seq[byte]
      ticketsIssuedSeen: int

  proc newPureClient*(config: ClientConfig, hostname: string): PureTlsSession =
    PureTlsSession(isClient: true, client: newClientConn(config, hostname))

  proc newPureServer*(config: ServerConfig, chainPem: string,
                      key: PrivateKey): PureTlsSession =
    PureTlsSession(isClient: false,
                   server: newServerConn(config, chainPem, key))

  proc pureEstablished*(s: PureTlsSession): bool {.inline.} =
    if s.isClient: s.client.established else: s.server.established

  proc pureFailed*(s: PureTlsSession): bool {.inline.} =
    if s.isClient: s.client.failed else: s.server.failed

  proc pureFailReason*(s: PureTlsSession): string {.inline.} =
    if s.isClient: s.client.failReason else: s.server.failReason

  proc pureAlpn*(s: PureTlsSession): string {.inline.} =
    if s.isClient: s.client.alpnSelected else: s.server.alpnSelected

  proc pureResumed*(s: PureTlsSession): bool {.inline.} =
    if s.isClient: s.client.resumed else: s.server.resumed

  proc purePlainAvail*(s: PureTlsSession): int {.inline.} =
    s.plainBuf.len - s.plainPos

  proc feedPure*(s: PureTlsSession, data: openArray[byte]) {.gcsafe.} =
    ## Push ciphertext into the engine and stage decrypted application
    ## bytes for the backend read paths.
    ## `{.gcsafe.}` by contract: sessions are loop-thread confined (the
    ## caller is always the owning loop thread), exactly like the OpenSSL
    ## contexts in this file. nimcypher's own feed is not annotated
    ## gcsafe (curve globals), hence the cast.
    {.cast(gcsafe).}:
      if s.isClient: s.client.feed(data) else: s.server.feed(data)
      let app = if s.isClient: s.client.readApp() else: s.server.readApp()
      if app.len > 0:
        if s.plainPos > 0:
          let rem = s.plainBuf.len - s.plainPos
          if rem == 0:
            s.plainBuf.setLen(0)
          else:
            for i in 0 ..< rem:
              s.plainBuf[i] = s.plainBuf[s.plainPos + i]
            s.plainBuf.setLen(rem)
          s.plainPos = 0
        s.plainBuf.add(app)
    # Harvest resumption tickets into the owning SslContext (sinks set
    # by net/tls at wrapTls time). Runs on the loop thread like feed.
    {.cast(gcsafe).}:
      if s.isClient:
        if s.onTicket != nil:
          let lt = s.client.lastTicket
          if lt.identity.len > 0 and lt.identity != s.lastTicketSeen:
            s.lastTicketSeen = lt.identity
            s.onTicket(lt)
      elif s.onTicketsIssued != nil and
          s.server.ticketsIssued > s.ticketsIssuedSeen:
        let delta = s.server.ticketsIssued - s.ticketsIssuedSeen
        s.ticketsIssuedSeen = s.server.ticketsIssued
        s.onTicketsIssued(delta)

  proc pureEncrypt*(s: PureTlsSession, data: openArray[byte]) {.gcsafe.} =
    ## Raises ValueError when the handshake is not complete (callers
    ## only encrypt once traffic keys exist). Gcsafe by the same
    ## loop-thread confinement contract as `feedPure`.
    {.cast(gcsafe).}:
      if s.isClient: s.client.encryptApp(data) else: s.server.encryptApp(data)

  proc pureTakeOutbox*(s: PureTlsSession): seq[byte] {.inline.} =
    if s.isClient: s.client.takeOutbox() else: s.server.takeOutbox()

  proc pureCloseNotify*(s: PureTlsSession) {.gcsafe.} =
    {.cast(gcsafe).}:
      if s.isClient: s.client.sendCloseNotify() else: s.server.sendCloseNotify()

type
  ConnState* = enum
    Connecting
    Connected
    Closing
    Closed

  Connection* = ref object
    fd*:              SocketHandle
    loop*:            Loop
    ownsLoop*:        bool
    server*:          TcpServer
    state*:           ConnState
    clientIp*:        string
    readBuf:          ptr UncheckedArray[byte]
    readBufLen:       int
    writeBuf:         seq[byte]
    writePos:         int
    tlsCoalesce:      seq[byte]   ## Reused TLS sendv coalesce buffer
    corked:           bool
    batchWrites*:     bool
      ## When true, plaintext `send`/`sendv` coalesce into `writeBuf`
      ## instead of issuing one syscall per call; the write watcher drains
      ## the backlog in bulk on the next loop pass. Opt-in via
      ## `setBatching` — off by default so isolated sends (e.g. REQ/REP
      ## lockstep) still hit the wire immediately. No effect on the
      ## io_uring backend yet (POSIX only for now).
    stableArmed*:     bool
      ## httpclient stable-watcher marker (POSIX non-io_uring only): true
      ## once the shared per-connection watcher replaced the transient
      ## connect watcher. Never trust across object reuse — reset on
      ## recycle; client conns are fresh objects, server conns never arm.
    closeAfterFlush:  bool
    gracefulCloseAfterFlush: bool
      ## Windows selector only: closeAfterFlush completion takes the
      ## graceful finCloseNow FIN path instead of conn.close()'s
      ## SO_LINGER=0 RST, which discards kernel-queued response bytes a
      ## lagging peer has not read yet (userspace drain completes while
      ## the kernel send buffer is still full). Set by closeAfterDrain
      ## on Windows plaintext conns; cleared by releaseConnection.
    sendFileFd*:      int
    sendFileOff*:     int64
    sendFileRemain*:  int64
    sendFileKeepOpen*: bool
      ## When true, powpow leaves `sendFileFd` open after the transfer ends
      ## (completion or error) so callers can stream many ranges from one
      ## long-lived fd. Defaults to false (legacy single-shot behavior).
    sendFileOnComplete*: proc() {.closure.}
      ## Fired once when the queued range fully drains (remain == 0).
    sendFileOnError*: proc(msg: string) {.closure.}
      ## Fired instead of OnComplete when the transfer fails mid-flight.
    onWritable*:      proc(conn: Connection) {.closure.}
      ## Fired when the userspace write buffer fully drains (selector
      ## backends: the sharedCb Write path; io_uring: writeDrained).
      ## Higher layers with parked send work (the HTTP file pump) set
      ## this to resume sending under backpressure. Cleared by
      ## releaseConnection so pooled connections never carry a stale hook.
    data*:            pointer
    clientAddr:       Sockaddr_storage
    when ntlsEnabled:
      pureTls*:         PureTlsSession
        ## Live ntls session (nil = TLS off). Replaces the OpenSSL
        ## `ssl` handle, which only exists when ntls is off.
      pureOut:          seq[byte]
        ## Selector backend: staged ciphertext awaiting socket space.
      pureOutPos:       int
    else:
      ssl*:             pointer
    tlsState*:        TlsState
    ktlsMode*:        KtlsMode
      ## Requested kTLS policy, copied from the `SslContext` at `wrapTls`
      ## time. `KtlsRequired` makes the connection fail closed if offload
      ## does not engage.
    ktlsTx*:          bool
      ## Whether the kernel encrypts this connection's transmit path. False
      ## on io_uring/memory-BIO backends and off Linux. Only meaningful
      ## once `ktlsTxFinal` — read via `ktlsTxActive` (net/tls), never
      ## directly.
    ktlsRx*:          bool
      ## Receive-side counterpart of `ktlsTx`. Installed during the
      ## handshake, so it is final almost immediately.
    ktlsTxFinal*:     bool
      ## True once `ktlsTx` can no longer change: either the kernel is
      ## already encrypting, or a TLS write has gone out. Until then
      ## `ktlsTx` is re-read on demand, because a "not yet" answer is
      ## normal and a cached one would be wrong for good. See
      ## `refreshKtlsState`.
    ktlsRxFinal*:     bool
    when iouEnabled:
      connectAddr:    Sockaddr_storage   # persistent IORING_OP_CONNECT target
      closeAfterDrain: bool
      onDataCb:       OnData
      onCloseCb:      OnClose
      readToken:      uint64
      writeToken:     uint64
      connectToken:   uint64
      sendFileToken:  uint64
      sendChunk:      seq[byte]
      sendState:      SendFileState
      shutdownAfterSend: bool
      closePending:   bool
      takeoverCbSet:  bool
      sendEagainRetries: int
      fixedFd:        bool   # fd is registered in the loop's fixed-file table
      tlsOutBuf:      seq[byte]   # encrypted output drained from the SSL write BIO
      tlsOutPos:      int
      tlsWriteToken:  uint64
      # Cached per-op completion callbacks, allocated once per connection
      # instead of once per submitted op (the old inline-closure style put a
      # fresh GC allocation on every RECV/SEND/TLS-SEND/README/SEND path).
      readCb:         OpCallback
      writeCb:        OpCallback
      tlsWriteCb:     OpCallback
      sendFileReadCb: OpCallback
      spliceCb:       OpCallback
      shutdownCb:     OpCallback
      bufferReadCb:   OpCallback
      # Per-connection pipe for zero-copy SPLICE file transfers. A shared loop
      # pipe is not safe: concurrent transfers would interleave in the FIFO and
      # splice the wrong peer's bytes to a socket.
      splicePipe:     array[2, cint]   # [0] = read end, [1] = write end
      splicePipeOk:   bool
      spliceChunk:    int    # bytes currently in the pipe awaiting socket send
      spliceSent:     int    # bytes of the current chunk already sent to socket
      # Coalesce buffer for writes arriving while a SEND op references
      # writeBuf/tlsOutBuf (appending to the in-flight seq could reallocate the
      # very memory the kernel SEND is reading). Merged once the op drains.
      pendingBuf:     seq[byte]
      tlsPending:     seq[byte]
      # Zero-copy send in flight: writeBuf's pages are pinned by the kernel until
      # the IORING_CQE_F_NOTIF completion arrives, so writeBuf must not be
      # touched/reused before it does. Until then, new writes coalesce into
      # pendingBuf exactly like they do while a plain SEND op is in flight.
      zcPending:      bool
      # Bytes a taken-over multishot RECV swallowed between the takeover and the
      # cancel settling (e.g. a WebSocket upgrade's first frame). The takeover
      # watcher drains it before reading the socket.
      pendingRead*:   seq[byte]
      # This connection's in-flight SEND_ZC references the loop's shared
      # registered buffer (send_zc_fixed); its NOTIF releases that buffer.
      zcFixedActive:  bool
      # Retired connection: closed while an op was still in flight. Its read
      # buffer / send chunk stay alive until every outstanding op settles, so
      # the kernel can never write into a re-pooled buffer.
      retiring:       bool
      retireTokens:   array[4, uint64]
      retireCount:    int

  OnAccept*  = proc(conn: Connection) {.closure.}
  OnData*    = proc(conn: Connection, data: openArray[byte]) {.closure.}
  OnClose*   = proc(conn: Connection) {.closure.}
  OnError*   = proc(err: string) {.closure.}

  TcpServer* = ref object
    fd*:       SocketHandle
    loop*:     Loop
    ownsLoop*: bool
    onAccept:  OnAccept
    onData:    OnData
    onClose*:  OnClose
    connPool*: seq[Connection]
    fdConn:    seq[Connection]  # live conns indexed by fd (nil = free slot)
    fdConnCount: int            # live entries (for maxConnections)
    unixPath:  string
    maxConnections*: int
    sharedFd:  bool   # fd was adopted via adoptListenFd and is owned by the
                      # caller (a multi-worker server shares one listen socket);
                      # close() must not sockClose it. False = we own it.
    when iouEnabled:
      acceptTokens: array[AcceptBatch, uint64]
      acceptAddrs:  array[AcceptBatch, Sockaddr_storage]
      acceptAddrLens: array[AcceptBatch, SockLen]
      acceptCb:     OpCallback
      acceptMultishot: bool    # a single IORING_OP_ACCEPT multishot op is armed
      acceptMultishotFailed: bool  # kernel rejected multishot; use the batch
      fixedFd:      bool   # listener fd is registered in the loop's fixed-file table
    else:
      sharedCb:  FdCallback

proc newConnection*(fd: SocketHandle, loop: Loop, server: TcpServer,
                    readBuf: ptr UncheckedArray[byte], readBufLen: int): Connection {.inline.} =
  result = Connection(
    fd: fd, loop: loop, server: server, state: Closed,
    readBuf: readBuf, readBufLen: readBufLen,
    sendFileFd: -1)
  when iouEnabled:
    result.splicePipe = [-1.cint, -1.cint]

proc hasTls*(conn: Connection): bool {.inline.} =
  ## True when this connection carries a TLS session (either backend).
  when ntlsEnabled:
    conn.pureTls != nil
  else:
    conn.ssl != nil

proc resetTlsState(conn: Connection) {.inline.} =
  ## Forget every scrap of TLS/kTLS state so a pooled `Connection` can be
  ## handed to a new socket. Kept as one proc on purpose: `ktlsTx` gates the
  ## raw `sendfile(2)` path, so a connection recycled with a stale
  ## a stale `ktlsTx` would put unencrypted file bytes on the wire of a
  ## userspace-TLS session. Every reset site must go through here.
  when ntlsEnabled:
    conn.pureTls = nil
    conn.pureOut.setLen(0)
    conn.pureOutPos = 0
  else:
    conn.ssl = nil
  conn.tlsState = TlsOff
  conn.ktlsMode = KtlsOff
  conn.ktlsTx = false
  conn.ktlsRx = false
  # Marked final so a recycled connection is never re-probed: a new
  # `wrapTls` reopens both in `progressHandshake`.
  conn.ktlsTxFinal = true
  conn.ktlsRxFinal = true

proc shutWrVal(): cint {.inline.} =
  when defined(windows): 1 else: SHUT_WR

proc getClientIp*(conn: Connection): string {.inline.} =
  if conn.clientIp.len == 0 and conn.fd.int >= 0:
    conn.clientIp = formatIp(conn.clientAddr)
  conn.clientIp

proc getClientSockAddr*(conn: Connection): Sockaddr_storage {.inline.} =
  ## Return the client's raw socket address (set at accept/connect time).
  conn.clientAddr

# ── fd-indexed connection table ──────────────────────────────────────────────
# Fd numbers are small and dense (the kernel allocates the lowest free fd),
# so a seq indexed by fd beats a hash table: no hashing, no rehash stalls,
# and the epoll per-event lookup (`sharedCb`) becomes a bounds check + load.
# `fdConnCount` tracks live entries for `maxConnections` (Table.len before).

proc fdConnEnsure(server: TcpServer, fd: int) {.inline, gcsafe.} =
  ## Grow the table so `fd` is addressable. Growth is rare after warmup
  ## (fds are reused), so the steady state allocates nothing.
  if fd >= server.fdConn.len:
    server.fdConn.setLen(max(server.fdConn.len * 2, fd + 1))

proc fdConnAdd(server: TcpServer, fd: int, conn: Connection) {.inline, gcsafe.} =
  ## Index a live connection by fd (fresh accepts / injected fds).
  server.fdConnEnsure(fd)
  if server.fdConn[fd] == nil:
    inc server.fdConnCount
  server.fdConn[fd] = conn

proc fdConnDel(server: TcpServer, fd: int) {.inline, gcsafe.} =
  ## Remove an fd mapping (close paths). No-op on missing/empty slots so a
  ## double teardown can't drift the count (same tolerance as Table.del).
  if fd >= 0 and fd < server.fdConn.len and server.fdConn[fd] != nil:
    server.fdConn[fd] = nil
    dec server.fdConnCount

proc fdConnGet(server: TcpServer, fd: int): Connection {.inline, gcsafe.} =
  ## Lookup for the event/writability callbacks (nil = unknown fd).
  if fd >= 0 and fd < server.fdConn.len:
    result = server.fdConn[fd]

proc setSendBufferSize*(conn: Connection, bytes: int) =
  ## Hint the kernel send-buffer size for this connection (see
  ## `setSendBufferSize` in net/common). Prefer modest values; an explicit
  ## size can cap autotuning. No-op when not connected.
  if conn != nil and conn.state == Connected:
    setSendBufferSize(conn.fd, bytes)

proc setRecvBufferSize*(conn: Connection, bytes: int) =
  ## Hint the kernel receive-buffer size for this connection.
  if conn != nil and conn.state == Connected:
    setRecvBufferSize(conn.fd, bytes)

proc setNoDelay*(conn: Connection, on: bool = true) =
  ## Toggle Nagle's algorithm on a live connection. No-op when not connected.
  if conn != nil and conn.state == Connected:
    setTcpNoDelay(conn.fd, on)

proc setKeepAlive*(conn: Connection, on: bool = true, idleSec: int = 7200,
                   intervalSec: int = 75, count: int = 9) =
  ## Toggle TCP keepalive with optional idle/interval/count tuning.
  ## Best-effort per OS (see `setKeepAlive` in net/common). No-op when
  ## not connected.
  if conn != nil and conn.state == Connected:
    setKeepAlive(conn.fd, on, idleSec, intervalSec, count)

proc setTcpFastOpen*(conn: Connection, queueLen: int = 5) =
  ## Opt-in TCP_FASTOPEN on a live connection. Best-effort, silently ignores
  ## unsupported platforms. No-op when not connected.
  if conn != nil and conn.state == Connected:
    setTcpFastOpen(conn.fd, queueLen)

proc getTcpInfo*(conn: Connection): TcpInfo =
  ## Read-only TCP introspection (RTT/cwnd/retransmits). Returns
  ## `ok == false` off Linux or when not connected. Never raises.
  if conn != nil and conn.state == Connected:
    getTcpInfo(conn.fd)
  else:
    TcpInfo(ok: false)

# ── Happy Eyeballs (RFC 6555 / RFC 8305) ─────────────────────────────────────
#
# Client connects race the resolved address list instead of walking it
# sequentially: the first attempt starts immediately and every further
# address joins ConnectionAttemptDelayMs later while earlier attempts are
# still in flight. The first successful connect wins; all other attempts are
# torn down. The scheduling core below is shared by both backends — each
# backend's `connect` supplies only the per-attempt socket/connect
# initiation and completion plumbing.

const ConnectionAttemptDelayMs = 250

type
  HeAttempt = ref object
    idx: int                # index into HeState.addrs
    conn: Connection        # nil until the socket is created
    timer: TimerId          # per-attempt connect timeout
    dead: bool              # failed / timed out / torn down

  HeState = ref object
    loop: Loop
    host: string            # original hostname (for error messages)
    addrs: seq[Sockaddr_storage]   # RFC 8305 ordered (IPv6-first)
    nextIdx: int            # next address index to start
    staggerTimer: TimerId   # inter-attempt delay timer
    attempts: seq[HeAttempt]
    finished: bool          # a terminal outcome was delivered
    onConnect: proc(conn: Connection) {.closure.}
    onError: OnError

when iouEnabled:
  when not ntlsEnabled:
    import ./tlsapi

  # ── io_uring backend (submission-based) ─────────────────────────────

  type
    HandshakeState = enum
      hsDone, hsWantRead, hsWantWrite, hsError

  proc tlsFree(conn: Connection) {.gcsafe.} =
    when not ntlsEnabled:
      if conn.ssl != nil:
        discard SSL_shutdown(cast[SslPtr](conn.ssl))
        SSL_free(cast[SslPtr](conn.ssl))
    resetTlsState(conn)

  # Forward declarations (TLS + write paths, defined below `close`).
  proc driveHandshake*(conn: Connection): bool {.gcsafe.}
  proc tlsRead*(conn: Connection, buf: pointer, count: int): int {.gcsafe.}
  proc tlsWrite*(conn: Connection, buf: pointer, count: int): int {.gcsafe.}
  proc armRead(conn: Connection) {.gcsafe.}
  proc armWrite(conn: Connection) {.gcsafe.}
  proc pumpSendFile(conn: Connection)
  proc fireClose(conn: Connection)

  proc finishSendFile(conn: Connection, errMsg = "") =
    ## End the current file transfer: close fd unless keep-open, fire callback.
    if conn.sendFileFd >= 0 and not conn.sendFileKeepOpen:
      closeFile(conn.sendFileFd)
    conn.sendFileFd = -1
    conn.sendFileOff = 0
    conn.sendFileRemain = 0
    conn.onWritable = nil
    conn.sendState = sfIdle
    if errMsg.len > 0:
      if conn.sendFileOnError != nil:
        let cb = conn.sendFileOnError
        conn.sendFileOnError = nil
        {.cast(gcsafe).}:
          cb(errMsg)
    else:
      if conn.sendFileOnComplete != nil:
        let cb = conn.sendFileOnComplete
        conn.sendFileOnComplete = nil
        {.cast(gcsafe).}:
          cb()

  proc afterData(conn: Connection) {.inline.}
  proc handleTlsData(conn: Connection, data: ptr UncheckedArray[byte], n: int)
  proc tlsSend(conn: Connection, data: openArray[byte]) {.gcsafe.}
  proc sslPutRead(conn: Connection, buf: ptr UncheckedArray[byte], n: int) {.gcsafe.}
  proc pumpBioWrite(conn: Connection) {.gcsafe.}
  proc armTlsWrite(conn: Connection) {.gcsafe.}
  proc releaseConnection(server: TcpServer, conn: Connection)
  proc beginRetire(conn: Connection) {.gcsafe.}
  proc retireSettled(conn: Connection, token: uint64): bool {.gcsafe.}
  proc retireFinalize(conn: Connection) {.gcsafe.}
  proc closeSplicePipe(conn: Connection) {.gcsafe.}

  # ── Connection ───────────────────────────────────────────────────────────────

  proc finishClose(conn: Connection) {.gcsafe.} =
    ## Actual socket teardown, extracted so `close` can defer it until pending
    ## writes (in-flight SEND ops) have delivered their bytes.
    if conn.fd.int >= 0:
      setLinger0(conn.fd)
      conn.loop.unregisterFd(conn.fd.int)
      if conn.fixedFd:
        conn.loop.unregisterFixedFd(conn.fd.int)
        conn.fixedFd = false
      if conn.hasTls():
        conn.tlsFree()
      sockClose(conn.fd)
      conn.fd = SocketHandle(-1)
    conn.closeSplicePipe()
    conn.writeBuf.setLen(0)
    conn.writePos = 0

  proc close*(conn: Connection) {.gcsafe.} =
    if conn.state == Closed:
      if conn.ownsLoop and conn.loop != nil and not conn.loop.closed:
        {.cast(gcsafe).}:
          if conn.loop.isRunning():
            conn.loop.stop()
          else:
            conn.loop.close()
      return
    conn.state = Closed
    if conn.server != nil:
      conn.server.fdConnDel(conn.fd.int)
    if conn.sendFileFd >= 0:
      # Teardown: an owned fd dies with the connection; a keep-open fd
      # belongs to the caller and is left untouched.
      if not conn.sendFileKeepOpen:
        closeFile(conn.sendFileFd)
      conn.sendFileFd = -1
      txDrop(conn.fd)
    # Cancel in-flight ops. Any op that can still write into a connection buffer
    # (RECV → readBuf, sendfile READ → sendChunk, CONNECT → connectAddr, SEND →
    # writeBuf) begins the retire path: the connection and its buffers stay
    # alive until every such op settles, so the kernel can never write into a
    # re-pooled buffer after the fd number has been reused.
    if conn.readToken != 0:
      conn.loop.cancelOp(conn.readToken)
    if conn.connectToken != 0:
      conn.loop.cancelOp(conn.connectToken)
    conn.loop.clearTakeoverCb(conn.fd.int)
    if conn.sendFileToken != 0:
      conn.loop.cancelOp(conn.sendFileToken)
    conn.beginRetire()
    if conn.writeToken != 0 or conn.writeBuf.len > 0 or
       conn.pendingBuf.len > 0 or
       conn.tlsWriteToken != 0 or conn.tlsOutBuf.len > 0:
      # Pending writes: drain them first. A SEND queued by `send` immediately
      # before `close` (e.g. a WebSocket close frame) must still deliver its
      # bytes; the write machinery finishes the teardown once drained.
      conn.closePending = true
      conn.closeAfterFlush = true
      conn.armWrite()
      conn.armTlsWrite()
    else:
      conn.finishClose()
    if conn.ownsLoop and conn.loop != nil and not conn.loop.closed:
      # Owned loops are private to this thread; stop/close are safe here.
      {.cast(gcsafe).}:
        if conn.loop.isRunning():
          conn.loop.stop()
        else:
          conn.loop.close()

  proc beginRetire(conn: Connection) {.gcsafe.} =
    ## Hold the connection (and the buffers its ops may still write) until every
    ## in-flight op settles. A retired connection is never returned to the pool;
    ## retireFinalize releases its read buffer once all ops have settled.
    ##
    ## Only ops that write into buffers released at close time are tracked: RECV
    ## (→ readBuf) and the sendfile READ (→ sendChunk). Read-only ops (SEND,
    ## CONNECT) keep the connection object — and thus writeBuf/connectAddr —
    ## alive via their completion callbacks until they settle.
    if conn.retiring:
      return
    if conn.readToken == 0 and conn.sendFileToken == 0:
      return
    conn.retiring = true
    conn.retireCount = 0
    if conn.readToken != 0:
      conn.retireTokens[conn.retireCount] = conn.readToken
      inc conn.retireCount
    if conn.sendFileToken != 0:
      conn.retireTokens[conn.retireCount] = conn.sendFileToken
      inc conn.retireCount

  proc retireSettled(conn: Connection, token: uint64): bool {.gcsafe.} =
    ## Mark one retired op's completion as received. Returns true when every
    ## retired op has settled (the connection has been finalized).
    if not conn.retiring:
      return false
    for i in 0 ..< conn.retireCount:
      if conn.retireTokens[i] == token:
        conn.retireTokens[i] = conn.retireTokens[conn.retireCount - 1]
        dec conn.retireCount
        break
    if conn.retireCount == 0:
      conn.retireFinalize()
      true
    else:
      false

  proc retireFinalize(conn: Connection) {.gcsafe.} =
    ## Every in-flight op has settled, so the kernel can no longer write into
    ## conn's read buffer: release it. The connection object is left otherwise
    ## intact — no external references remain (fdConn entry deleted, session
    ## removed, op callbacks consumed), so it is collected by the GC.
    conn.retiring = false
    conn.retireCount = 0
    if conn.readBuf != nil:
      releaseBuf(conn.loop, conn.readBuf)
      conn.readBuf = nil
    conn.sendChunk.setLen(0)

  proc queueWrite(conn: Connection, data: openArray[byte]): bool {.gcsafe.} =
    if data.len == 0:
      return true
    # A SEND op references writeBuf[writePos .. ^1]; appending to it could
    # reallocate the buffer the kernel is reading (use-after-free). The same
    # holds while a SEND_ZC op is in flight and writeBuf's pages are pinned.
    # Coalesce into pendingBuf instead and promote it once the in-flight op
    # drains (see onWriteComplete).
    if conn.writeToken != 0 or conn.zcPending:
      if conn.writeBuf.len + conn.pendingBuf.len + data.len > MaxWriteBufferSize:
        conn.close()
        return false
      let oldLen = conn.pendingBuf.len
      conn.pendingBuf.setLenUninit(oldLen + data.len)
      copyMem(addr conn.pendingBuf[oldLen], unsafeAddr data[0], data.len)
    else:
      if conn.writeBuf.len + data.len > MaxWriteBufferSize:
        conn.close()
        return false
      let oldLen = conn.writeBuf.len
      conn.writeBuf.setLenUninit(oldLen + data.len)
      copyMem(addr conn.writeBuf[oldLen], unsafeAddr data[0], data.len)
    true

  proc socketWritableWait(conn: Connection) =
    ## One-shot POLL_ADD Write watcher: retry the write pump once the socket is
    ## writable again (a SEND completed with -EAGAIN).
    conn.loop.register(conn.fd.int, {Write}) do (fd: int, ev: set[EventType]):
      conn.loop.unregister(fd)
      conn.sendEagainRetries = 0
      conn.armWrite()
      conn.armTlsWrite()
      conn.pumpSendFile()

  proc handleSendEagain(conn: Connection) =
    ## FAST_POLL write retry: on the first SEND -EAGAIN, re-queue the send
    ## immediately instead of taking a POLL_ADD/POLLOUT completion round-trip.
    ## If the socket drained in between (small buffered writes, a fast peer) the
    ## retry succeeds with no extra wait; if it is still full the retry EAGAINs
    ## once more and we fall back to the POLLOUT watcher, so we never spin.
    if conn.sendEagainRetries < MaxEagainRetries:
      inc conn.sendEagainRetries
      if conn.tlsState != TlsOff:
        conn.armTlsWrite()
      else:
        conn.armWrite()
    else:
      conn.sendEagainRetries = 0
      conn.socketWritableWait()

  # ── Read path ────────────────────────────────────────────────────────────────

  proc onReadComplete(conn: Connection, token: uint64, res: int32, flags: uint32) =
    if conn.readToken != token:
      # Stale completion from a previous lifecycle (a pooled connection reused
      # for a new client); the current read token belongs to a newer op.
      return
    if conn.retireSettled(token):
      # Retired connection: this was the last in-flight op; the read buffer has
      # been released and the connection must not be touched further.
      return
    conn.readToken = 0
    if conn.state == Closed or conn.state == Connecting:
      return
    if res == -ECANCELED:
      # Deliberately canceled (e.g. a higher layer took the fd over with its own
      # readiness watcher); the connection is managed by that layer now.
      return
    if res < 0:
      if res == -ECONNRESET or res == -ECONNABORTED or res == -ENOTCONN or
         res == -EPIPE or res == -ECONNREFUSED:
        conn.close()
        conn.fireClose()
      else:
        # EAGAIN / spurious: keep reading
        conn.armRead()
      return
    if res == 0:
      # EOF (peer closed or shutdown)
      conn.close()
      conn.fireClose()
      return
    if conn.state != Connected:
      # write side shut down (graceful close): discard stragglers, wait for FIN
      conn.armRead()
      return
    if conn.tlsState != TlsOff:
      # Feed the ciphertext to SSL and deliver plaintext via the TLS path.
      conn.handleTlsData(cast[ptr UncheckedArray[byte]](conn.readBuf), res)
      conn.afterData()
      if conn.state == Closed: return
      conn.armRead()
      return
    if conn.onDataCb != nil:
      conn.onDataCb(conn, conn.readBuf.toOpenArray(0, res - 1))
    elif conn.server != nil and conn.server.onData != nil:
      conn.server.onData(conn, conn.readBuf.toOpenArray(0, res - 1))
    conn.afterData()
    if conn.state == Closed:
      return
    conn.armRead()

  when defined(powpowBufferSelect):
    proc onBufferReadComplete(conn: Connection, token: uint64, res: int32, flags: uint32) =
      ## Completion for a multishot RECV over the shared provided-buffer group.
      ## The RECV stays armed (IORING_CQE_F_MORE) across reads; each completion
      ## carries the selected buffer id in the upper 16 bits of cqe.flags (older
      ## kernels: res' upper 16 bits). The buffer is recycled right after the
      ## data is delivered so the kernel can select it for the next event
      ## without a re-arm.
      if conn.readToken != token:
        # Stale completion from a previous lifecycle (pooled connection reused):
        # any selected group buffer must still be recycled or the group leaks.
        if res > 0:
          let bufId =
            if (flags and 0xFFFF0000'u32) != 0: (flags shr 16).int
            else: (res shr 16).int
          if conn.loop.isWatched(conn.fd.int):
            # A watcher took this connection over (e.g. a WebSocket upgrade), but
            # the still-armed multishot RECV grabbed these bytes before the
            # cancel settled. Buffer them for the takeover watcher and poke it
            # once so the upgrade never misses the peer's first frame.
            let bytes = res and 0xFFFF
            let buf = conn.loop.readBufAt(bufId)
            let old = conn.pendingRead.len
            conn.pendingRead.setLen(old + bytes)
            copyMem(addr conn.pendingRead[old], buf, bytes)
            conn.loop.recycleReadBuf(bufId)
            conn.loop.pokeFdWatcher(conn.fd.int)
            return
          conn.loop.recycleReadBuf(bufId)
        return
      if (flags and uring.IORING_CQE_F_MORE) == 0:
        conn.readToken = 0
        if conn.retireSettled(token):
          return
      if conn.state == Closed or conn.state == Connecting:
        # A buffer selected by a stale/closed lifecycle must still be recycled —
        # it is removed from the group until PROVIDE_BUFFERS returns it.
        if res > 0:
          let bufId =
            if (flags and 0xFFFF0000'u32) != 0: (flags shr 16).int
            else: (res shr 16).int
          conn.loop.recycleReadBuf(bufId)
        return
      if res == -ECANCELED:
        return
      if res == -ENOBUFS:
        # The group is momentarily empty: every buffer is held by completions
        # still in this reap batch, which recycle each as they are processed.
        conn.loop.deferCall(proc() =
          if conn.state != Closed and conn.readToken == 0:
            conn.armRead())
        return
      if res < 0:
        if res == -ECONNRESET or res == -ECONNABORTED or res == -ENOTCONN or
           res == -EPIPE or res == -ECONNREFUSED:
          conn.close()
          conn.fireClose()
          return
        # EAGAIN / spurious: keep waiting; re-arm only if the op ended.
        if conn.readToken == 0:
          conn.armRead()
        return
      if res == 0:
        # EOF (peer closed or shutdown)
        conn.close()
        conn.fireClose()
        return
      let bytes = res and 0xFFFF
      let bufId =
        if (flags and 0xFFFF0000'u32) != 0: (flags shr 16).int
        else: (res shr 16).int
      let buf = conn.loop.readBufAt(bufId)
      if conn.state != Connected:
        # write side shut down (graceful close): discard stragglers, wait for FIN
        conn.loop.recycleReadBuf(bufId)
        if conn.readToken == 0:
          conn.armRead()
        return
      if conn.tlsState != TlsOff:
        # STARTTLS-style upgrade: the multishot RECV is already armed and keeps
        # reading; feed the ciphertext to SSL instead of the plaintext path.
        conn.handleTlsData(buf, bytes)
        conn.afterData()
        conn.loop.recycleReadBuf(bufId)
        if conn.state == Closed: return
        if conn.readToken == 0:
          conn.armRead()
        return
      if conn.onDataCb != nil:
        conn.onDataCb(conn, buf.toOpenArray(0, bytes - 1))
      elif conn.server != nil and conn.server.onData != nil:
        conn.server.onData(conn, buf.toOpenArray(0, bytes - 1))
      conn.afterData()
      conn.loop.recycleReadBuf(bufId)
      if conn.state == Closed:
        return
      if conn.readToken == 0:
        conn.armRead()

  proc armRead(conn: Connection) {.gcsafe.} =
    if conn.state != Connected and conn.state != Closing:
      return
    if conn.readToken != 0:
      return
    if conn.loop.isWatched(conn.fd.int):
      # A higher layer took the connection over with its own readiness watcher
      # (e.g. the HTTP client or standalone WebSocket server); it owns the reads.
      return
    if not conn.takeoverCbSet:
      conn.takeoverCbSet = true
      conn.loop.setTakeoverCb(conn.fd.int, proc() =
        if conn.readToken != 0:
          # Synchronous cancel first: a multishot buffer-select RECV stays armed
          # and would race the async cancel, swallowing bytes the takeover
          # watcher (e.g. a WebSocket upgrade) is meant to read. Falls back to
          # the async cancel when the kernel blocks the register op (WSL2).
          conn.loop.syncCancelOp(conn.readToken)
          conn.readToken = 0)
    when defined(powpowBufferSelect):
      if conn.tlsState == TlsOff and conn.loop.bufferSelectEnabled():
        # Multishot RECV over the shared provided-buffer group: one submission
        # stays armed for the connection's lifetime. Each completion delivers a
        # group buffer that is recycled right after delivery, so reads need no
        # per-read re-arm and no per-connection read buffer.
        let sqe = conn.loop.getOpSqe()
        if sqe == nil:
          conn.loop.deferCall(proc() =
            if conn.state != Closed:
              conn.armRead())
          return
        sqe.opcode = IORING_OP_RECV.uint8
        sqe.fd = conn.fd.int32
        sqe.flags = IOSQE_BUFFER_SELECT.uint8
        sqe.ioprio = IORING_RECV_MULTISHOT.uint16
        sqe.setBufGroup(ReadBufBgid)
        conn.readToken = conn.loop.commitOp(sqe, conn.bufferReadCb)
        return
    let sqe = conn.loop.getOpSqe()
    if sqe == nil:
      conn.loop.deferCall(proc() =
        if conn.state != Closed:
          conn.armRead())
      return
    sqe.opcode = IORING_OP_RECV.uint8
    sqe.fd = conn.fd.int32
    if conn.fixedFd:
      sqe.flags = IOSQE_FIXED_FILE.uint8
    sqe.paddr = cast[uint64](conn.readBuf)
    sqe.len = conn.readBufLen.uint32
    conn.readToken = conn.loop.commitOp(sqe, conn.readCb)

  # ── Write path ───────────────────────────────────────────────────────────────

  proc onShutdownComplete(conn: Connection, token: uint64, res: int32, flags: uint32) =
    ## Verification IORING_OP_SHUTDOWN completion. On success the ring is marked
    ## safe to skip completions for later SHUTDOWN ops
    ## (IOSQE_CQE_SKIP_SUCCESS); on failure (e.g. an old kernel / WSL2 rejecting
    ## the opcode) it is marked failed so every subsequent close uses the
    ## syscall, and the syscall is used for this connection too so the FIN still
    ## delivers.
    if res >= 0:
      conn.loop.markShutdownVerified()
    else:
      conn.loop.markShutdownFailed()
      if conn.state != Closed and conn.fd.int >= 0:
        sockShutdown(conn.fd, shutWrVal())

  proc ringShutdown(conn: Connection) =
    ## Gracefully shut down the write side with IORING_OP_SHUTDOWN (the FIN is
    ## sent when the op completes; the state machine does not wait on it).
    ##
    ## The kernel's support is verified lazily: the first op runs with a
    ## completion; on success later ops are submitted with
    ## IOSQE_CQE_SKIP_SUCCESS (no CQE, no callback, no extra enter wakeup) so
    ## graceful close costs no syscall and no completion. On rejection the state
    ## is locked to "failed" and every close goes straight to sockShutdown(2) —
    ## a WSL2 6.18 kernel returns -EINVAL for the opcode despite the probe being
    ## unavailable, and retrying the SQE per close is slower than the syscall.
    ## When the probe is authoritative (real kernels) a supported opcode starts
    ## in the verified state without a test op. `-d:powpowNoShutdownOp` forces
    ## the syscall unconditionally.
    if conn.fd.int < 0:
      return
    when defined(powpowNoShutdownOp):
      sockShutdown(conn.fd, shutWrVal())
      return
    if conn.loop.shutdownFailed() or
       not conn.loop.supportsOp(uring.IORING_OP_SHUTDOWN):
      sockShutdown(conn.fd, shutWrVal())
      return
    if conn.loop.probeAuthoritative():
      conn.loop.markShutdownVerified()
    let sqe = conn.loop.getOpSqe()
    if sqe == nil:
      sockShutdown(conn.fd, shutWrVal())
      return
    if conn.loop.shutdownVerified():
      if not conn.loop.hasFeature(uring.IORING_FEAT_CQE_SKIP):
        sockShutdown(conn.fd, shutWrVal())
        return
      sqe.opcode = IORING_OP_SHUTDOWN.uint8
      sqe.fd = conn.fd.int32
      sqe.opFlags = shutWrVal().uint32
      sqe.flags = uring.IOSQE_CQE_SKIP_SUCCESS.uint8
      return
    sqe.opcode = IORING_OP_SHUTDOWN.uint8
    sqe.fd = conn.fd.int32
    sqe.opFlags = shutWrVal().uint32
    discard conn.loop.commitOp(sqe, conn.shutdownCb)

  proc writeDrained(conn: Connection) =
    ## writeBuf has been fully handed to the kernel and the kernel no longer
    ## references it (a plain SEND completion, or the SEND_ZC NOTIF). Reset it,
    ## promote any coalesced pending writes, and drive the post-write state
    ## machine (close-after-flush / shutdown-after-send / read re-arm).
    conn.writeBuf.setLen(0)
    conn.writePos = 0
    if conn.pendingBuf.len > 0:
      # Writes queued while a SEND was in flight: promote them (shared data
      # pointer, so nothing is copied) and keep the write pump going.
      conn.writeBuf = conn.pendingBuf
      conn.pendingBuf.setLen(0)
      if not conn.corked:
        setTcpCork(conn.fd, true)
        conn.corked = true
      conn.armWrite()
      return
    if conn.corked:
      setTcpCork(conn.fd, false)
      conn.corked = false
    if conn.closePending:
      conn.closePending = false
      conn.finishClose()
      if conn.server != nil:
        conn.server.releaseConnection(conn)
      elif not conn.retiring:
        if conn.readBuf != nil:
          releaseBuf(conn.loop, conn.readBuf)
          conn.readBuf = nil
    elif conn.sendFileFd >= 0:
      conn.pumpSendFile()
    elif conn.closeAfterFlush:
      conn.close()
      conn.fireClose()
    elif conn.shutdownAfterSend:
      conn.state = Closing
      conn.ringShutdown()
    else:
      conn.armRead()
      if conn.onWritable != nil and conn.state == Connected:
        conn.onWritable(conn)

  proc onWriteComplete(conn: Connection, token: uint64, res: int32, flags: uint32) =
    if conn.writeToken != token:
      return
    if (flags and uring.IORING_CQE_F_NOTIF) != 0:
      # Zero-copy notification: the kernel is done with writeBuf's pages (and,
      # for a SEND_ZC_FIXED, with the loop's shared registered buffer). The
      # token was kept set since the SEND_ZC data completion, so nothing reused
      # the buffer in between; settle it now.
      if conn.zcFixedActive:
        conn.zcFixedActive = false
        conn.loop.sendZcFixedBusy = false
      conn.writeToken = 0
      conn.zcPending = false
      if conn.writePos >= conn.writeBuf.len:
        conn.writeDrained()
      else:
        # A partial ZC send left a remainder in writeBuf; continue it now that
        # the pages are safe to reference again.
        conn.armWrite()
      return
    if conn.sendState == sfSending:
      # Completion of a sendfile chunk SEND (the writeToken slot is shared with
      # the regular write pump; the state machine tells the two apart).
      conn.writeToken = 0
      if conn.state == Closed:
        # Connection closed while a chunk SEND was in flight: finish the
        # deferred teardown now that the op has settled.
        if conn.closePending:
          conn.closePending = false
          conn.finishClose()
        return
      if res <= 0:
        conn.close()
        conn.fireClose()
        return
      conn.sendFileOff += res.int64
      conn.sendFileRemain -= res.int64
      conn.sendState = sfIdle
      conn.pumpSendFile()
      return
    if conn.state != Connected and conn.state != Closing and not conn.closePending:
      conn.writeToken = 0
      return
    if res == -ECANCELED:
      conn.writeToken = 0
      return
    if res < 0:
      let wasZc = conn.zcPending
      conn.writeToken = 0
      conn.zcPending = false
      if wasZc and (res == -EINVAL or res == -EOPNOTSUPP):
        # Kernel does not support SEND_ZC; disable it for the loop and retry the
        # same buffer as a plain SEND.
        conn.loop.zcFailed = true
        conn.armWrite()
        return
      if res == -EAGAIN:
        conn.handleSendEagain()
        return
      if conn.closePending:
        # The peer is gone before the pending writes drained; tear down now.
        conn.closePending = false
        conn.finishClose()
        return
      if res == -ECONNRESET or res == -ECONNABORTED or res == -EPIPE or
         res == -ENOTCONN or res == -ECONNREFUSED:
        conn.close()
        conn.fireClose()
        return
      conn.close()
      conn.fireClose()
      return
    if conn.writePos + res > conn.writeBuf.len:
      conn.close()
      return
    conn.writePos += res
    conn.sendEagainRetries = 0
    if (flags and uring.IORING_CQE_F_MORE) != 0:
      # SEND_ZC data completion: every byte was queued to the kernel, but its
      # pages stay pinned until the IORING_CQE_F_NOTIF completion. Keep the
      # write token set so armWrite/send coalesce into pendingBuf and never
      # reuse writeBuf; the NOTIF settles it.
      conn.zcPending = true
      return
    conn.writeToken = 0
    if conn.writePos >= conn.writeBuf.len:
      conn.writeDrained()
    else:
      conn.armWrite()

  proc armWrite(conn: Connection) {.gcsafe.} =
    if conn.writeToken != 0 or conn.writeBuf.len == 0 or conn.zcPending:
      return
    if conn.tlsState != TlsOff:
      # TLS conns never send raw plaintext; ciphertext goes through armTlsWrite.
      return
    if conn.state != Connected and conn.state != Closing and not conn.closePending:
      return
    let start = conn.writePos
    let remaining = conn.writeBuf.len - start
    let sqe = conn.loop.getOpSqe()
    if sqe == nil:
      conn.loop.deferCall(proc() =
        if conn.state != Closed:
          conn.armWrite())
      return
    if conn.loop.zcEnabled() and remaining >= SendZcThreshold:
      # Zero-copy send: the kernel pins writeBuf's pages and reports completion
      # in two CQEs — a data completion (IORING_CQE_F_MORE) and, once the pages
      # may be reused, a notification (IORING_CQE_F_NOTIF). writeToken stays set
      # until the NOTIF so nothing touches writeBuf in between.
      if conn.loop.zcFixedEnabled() and remaining <= conn.loop.sendZcFixedSize:
        # SEND_ZC_FIXED against the loop's registered buffer: one copy into it,
        # then the op avoids per-op page pinning entirely. The loop serializes
        # these (one shared buffer); the NOTIF releases it.
        copyMem(conn.loop.sendZcFixedBuf, unsafeAddr conn.writeBuf[start],
                remaining)
        sqe.opcode = IORING_OP_SEND_ZC.uint8
        sqe.fd = conn.fd.int32
        if conn.fixedFd:
          sqe.flags = IOSQE_FIXED_FILE.uint8
        sqe.paddr = cast[uint64](conn.loop.sendZcFixedBuf)
        sqe.len = remaining.uint32
        sqe.setBufIndex(0)   # fixed buffer slot 0
        conn.writeToken = conn.loop.commitOp(sqe, conn.writeCb)
        conn.zcPending = true
        conn.zcFixedActive = true
        conn.loop.sendZcFixedBusy = true
        return
      sqe.opcode = IORING_OP_SEND_ZC.uint8
      sqe.fd = conn.fd.int32
      if conn.fixedFd:
        sqe.flags = IOSQE_FIXED_FILE.uint8
      sqe.paddr = cast[uint64](addr conn.writeBuf[start])
      sqe.len = remaining.uint32
      conn.writeToken = conn.loop.commitOp(sqe, conn.writeCb)
      conn.zcPending = true
      return
    sqe.opcode = IORING_OP_SEND.uint8
    sqe.fd = conn.fd.int32
    if conn.fixedFd:
      sqe.flags = IOSQE_FIXED_FILE.uint8
    sqe.paddr = cast[uint64](addr conn.writeBuf[start])
    sqe.len = remaining.uint32
    conn.writeToken = conn.loop.commitOp(sqe, conn.writeCb)

  # ── sendfile (READ + SEND pump) ──────────────────────────────────────────────

  proc sendFileSendChunk(conn: Connection, n: int) =
    conn.sendState = sfSending
    let sqe = conn.loop.getOpSqe()
    if sqe == nil:
      conn.writeToken = 0   # ring full: same contract as submitOp returning 0
      return
    sqe.opcode = IORING_OP_SEND.uint8
    sqe.fd = conn.fd.int32
    if conn.fixedFd:
      sqe.flags = IOSQE_FIXED_FILE.uint8
    sqe.paddr = cast[uint64](addr conn.sendChunk[0])
    sqe.len = n.uint32
    conn.writeToken = conn.loop.commitOp(sqe, conn.writeCb)

  proc onSendFileReadComplete(conn: Connection, token: uint64, res: int32, flags: uint32) =
    if conn.sendFileToken != token:
      return
    if conn.retireSettled(token):
      return
    conn.sendFileToken = 0
    if conn.state == Closed:
      return
    if res <= 0:
      # res == 0: file EOF before declared length — report completion with
      # what was sent; res < 0: hard read error.
      let msg = if res < 0: "sendfile read failed (errno " & $lastSocketError() & ")" else: ""
      conn.finishSendFile(msg)
      conn.pumpSendFile()
      return
    conn.sendFileSendChunk(res)

  # ── sendfile zero-copy via IORING_OP_SPLICE (file → pipe → socket) ──────────
  # The pipe is per-connection so concurrent transfers never interleave in a
  # shared FIFO. File offset advances on the file→pipe leg; the pipe→socket leg
  # retries on -EAGAIN (socket send buffer full) via the writability watcher.

  proc closeSplicePipe(conn: Connection) {.gcsafe.} =
    ## Tear down the per-connection splice pipe. Guarded by `splicePipeOk`: a
    ## fresh Connection's `splicePipe` defaults to [0, 0] (zeroed memory), so
    ## without the guard this would close fd 0/1 (the wake eventfd, stdin) and
    ## corrupt the loop under connection churn.
    if not conn.splicePipeOk:
      conn.splicePipe = [-1.cint, -1.cint]
      return
    if conn.splicePipe[0] >= 0:
      discard posix.close(conn.splicePipe[0])
      discard posix.close(conn.splicePipe[1])
      conn.splicePipe = [-1.cint, -1.cint]
    conn.splicePipeOk = false

  proc ensureSplicePipe(conn: Connection): bool =
    if conn.splicePipeOk:
      return true
    var fds: array[2, cint]
    if pipe(fds) != 0:
      return false
    discard fcntl(fds[0], F_SETFL, O_NONBLOCK)
    discard fcntl(fds[1], F_SETFL, O_NONBLOCK)
    # Size the pipe to hold two chunks so a file→pipe fill never stalls on a
    # small pipe and the pipe→socket leg can drain a full chunk at a time.
    # (F_SETPIPE_SZ may be capped by /proc/sys/fs/pipe-max-size; on failure the
    # pipe keeps its default size and splicing still works, just in more ops.)
    discard fcntl(fds[1], F_SETPIPE_SZ, (SpliceChunkSize * 2).cint)
    conn.splicePipe = fds
    conn.splicePipeOk = true
    true

  proc submitSpliceFileToPipe(conn: Connection) =
    ## SPLICE(file → pipeW): move a chunk of the file into the splice pipe.
    let toMove = min(conn.sendFileRemain, SpliceChunkSize.int64).int
    conn.sendState = sfSpliceRead
    let sqe = conn.loop.getOpSqe()
    if sqe == nil:
      conn.sendFileToken = 0   # ring full: same contract as submitOp returning 0
      return
    sqe.prepSplice(conn.sendFileFd, conn.sendFileOff,
                   conn.splicePipe[1].int, -1, toMove, 0)
    conn.sendFileToken = conn.loop.commitOp(sqe, conn.spliceCb)

  proc submitSplicePipeToSocket(conn: Connection) =
    ## SPLICE(pipeR → socket): push the bytes currently in the pipe to the peer.
    let toMove = conn.spliceChunk - conn.spliceSent
    conn.sendState = sfSpliceSend
    let sqe = conn.loop.getOpSqe()
    if sqe == nil:
      conn.sendFileToken = 0   # ring full: same contract as submitOp returning 0
      return
    sqe.prepSplice(conn.splicePipe[0].int, -1,
                   conn.fd.int, -1, toMove, 0)
    conn.sendFileToken = conn.loop.commitOp(sqe, conn.spliceCb)

  proc onSpliceComplete(conn: Connection, token: uint64, res: int32, flags: uint32) =
    if conn.sendFileToken != token:
      return
    if conn.retireSettled(token):
      return
    conn.sendFileToken = 0
    if conn.state == Closed:
      return
    case conn.sendState
    of sfSpliceRead:
      if res <= 0:
        # EOF (0) or error on the file leg. A file shorter than the declared
        # Content-Length still sends what it has; pumpSendFile sees remain > 0
        # and just finishes the transfer.
        let msg = if res < 0: "sendfile splice failed (errno " & $lastSocketError() & ")" else: ""
        conn.closeSplicePipe()
        conn.finishSendFile(msg)
        conn.pumpSendFile()
        return
      conn.spliceChunk = res
      conn.spliceSent = 0
      conn.sendFileOff += res.int64
      conn.sendFileRemain -= res.int64
      conn.submitSplicePipeToSocket()
    of sfSpliceSend:
      if res < 0:
        if res == -EAGAIN:
          conn.socketWritableWait()
          return
        conn.closeSplicePipe()
        conn.close()
        conn.fireClose()
        return
      if res == 0:
        # Socket can't take more right now; retry when it drains.
        conn.socketWritableWait()
        return
      conn.spliceSent += res
      if conn.spliceSent >= conn.spliceChunk:
        conn.sendState = sfIdle
        conn.pumpSendFile()
      else:
        conn.submitSplicePipeToSocket()
    else:
      discard

  proc pumpSendFile(conn: Connection) =
    if conn.sendFileFd < 0:
      # Transfer complete (or never started): the splice pipe is not needed.
      conn.closeSplicePipe()
      if conn.writeBuf.len > 0:
        conn.armWrite()
      elif conn.closePending:
        conn.closePending = false
        conn.finishClose()
        if conn.server != nil:
          conn.server.releaseConnection(conn)
        elif not conn.retiring:
          if conn.readBuf != nil:
            releaseBuf(conn.loop, conn.readBuf)
            conn.readBuf = nil
      elif conn.closeAfterFlush:
        conn.close()
        conn.fireClose()
      elif conn.shutdownAfterSend:
        conn.state = Closing
        conn.ringShutdown()
      else:
        conn.armRead()
      return
    if conn.writeToken != 0 or conn.sendFileToken != 0:
      return
    if conn.writeBuf.len > 0:
      conn.armWrite()
      return
    case conn.sendState
    of sfIdle:
      if conn.sendFileRemain <= 0:
        conn.finishSendFile()
        conn.pumpSendFile()
        return
      when not defined(powpowNoSplice):
        if conn.loop.supportsOp(uring.IORING_OP_SPLICE) and
           conn.ensureSplicePipe():
          # Zero-copy: SPLICE the file into a per-connection pipe, then SPLICE
          # the pipe to the socket — page cache → socket without a user-space
          # copy.
          conn.submitSpliceFileToPipe()
          return
      # READ + SEND chunk pump: read a chunk of the file into sendChunk, then
      # SEND it to the socket.
      if conn.sendChunk.len == 0:
        conn.sendChunk = newSeq[byte](SendFileChunkSize)
      let toRead = min(conn.sendFileRemain, SendFileChunkSize.int64).int
      conn.sendState = sfReading
      let sqe = conn.loop.getOpSqe()
      if sqe == nil:
        conn.sendFileToken = 0   # ring full: same contract as submitOp returning 0
        return
      sqe.opcode = IORING_OP_READ.uint8
      sqe.fd = conn.sendFileFd.int32
      sqe.paddr = cast[uint64](addr conn.sendChunk[0])
      sqe.len = toRead.uint32
      sqe.off = conn.sendFileOff.uint64
      conn.sendFileToken = conn.loop.commitOp(sqe, conn.sendFileReadCb)
    of sfSpliceSend:
      # Pipe→socket leg parked on -EAGAIN/0: retry once the socket drains.
      if conn.spliceSent < conn.spliceChunk:
        conn.submitSplicePipeToSocket()
      else:
        conn.sendState = sfIdle
        conn.pumpSendFile()
    of sfReading, sfSending, sfSpliceRead:
      discard

  proc continueSendFile*(conn: Connection): bool =
    ## Public API parity with net/tcp.nim: kick the op-driven sendfile pump.
    conn.pumpSendFile()
    true

  proc sendFileActive*(conn: Connection): bool {.inline.} =
    ## True while a queued file range is still transferring.
    conn.sendFileFd >= 0

  proc cancelSendFile*(conn: Connection) =
    ## Abort the in-flight transfer. The fd is closed unless the transfer was
    ## started with keepOpen; callbacks are dropped, not fired.
    if conn.sendFileToken != 0:
      conn.loop.cancelOp(conn.sendFileToken)
      conn.sendFileToken = 0
    conn.sendFileOnComplete = nil
    conn.sendFileOnError = nil
    if conn.sendFileFd >= 0 and not conn.sendFileKeepOpen:
      closeFile(conn.sendFileFd)
    conn.sendFileFd = -1
    conn.sendState = sfIdle

  proc sendFile*(conn: Connection; fd: cint; offset: int64; length: int64;
                 keepOpen = false;
                 onComplete: proc() {.closure, gcsafe.} = nil;
                 onError: proc(msg: string) {.closure, gcsafe.} = nil): bool =
    ## Queue `length` bytes from `fd` starting at `offset` for zero-copy
    ## transfer (SPLICE / READ+SEND ops). See the POSIX-backend twin for the
    ## full contract: keepOpen leaves fd ownership with the caller so many
    ## ranges can be streamed sequentially from one file.
    if conn.state != Connected: return false
    if conn.tlsState != TlsOff: return false
    if conn.sendFileActive(): return false
    if length <= 0: return true
    conn.sendFileFd = fd.int
    conn.sendFileOff = offset
    conn.sendFileRemain = length
    conn.sendFileKeepOpen = keepOpen
    conn.sendFileOnComplete = onComplete
    conn.sendFileOnError = onError
    discard conn.continueSendFile()
    result = true

  proc flushWriteBuffer*(conn: Connection): bool =
    ## API parity with net/tcp.nim (used by the standalone WebSocket server's
    ## Write-watcher path). Writes are submitted asynchronously via SEND ops, so
    ## this just kicks the pump and reports whether the buffer is currently empty.
    conn.armWrite()
    conn.writeBuf.len == 0 and conn.writeToken == 0

  proc pendingBytes*(conn: Connection): int {.inline.} =
    ## Bytes queued in userspace but not yet acknowledged by the kernel —
    ## a backpressure signal (0 = fully drained). Counts the SEND-op
    ## buffer, the write-coalesce buffer, and the TLS output buffers.
    if conn == nil or conn.state != Connected: return 0
    conn.writeBuf.len + conn.pendingBuf.len + conn.tlsOutBuf.len +
      conn.tlsPending.len

  proc setBatching*(conn: Connection, on: bool) =
    ## Opts a connection into (or out of) userspace write batching.
    ## On the io_uring backend sends already flow through the op pump;
    ## this records the flag for API parity (POSIX honors it, see below).
    conn.batchWrites = on
    if not on:
      discard conn.flushWriteBuffer()

  # ── Connection API ───────────────────────────────────────────────────────────

  proc send*(conn: Connection, data: openArray[byte]): int {.gcsafe.} =
    if conn.state != Connected: return 0
    if conn.tlsState != TlsOff:
      conn.tlsSend(data)
      if conn.state == Closed: return -1
      return data.len
    if conn.writeToken == 0 and conn.writeBuf.len == 0 and conn.sendFileFd < 0 and not conn.zcPending:
      # Synchronous-write fast path: small responses fit the socket buffer, so
      # send immediately and skip the SEND op + completion round-trip entirely.
      var pos = 0
      while pos < data.len:
        let n = sockSend(conn.fd, unsafeAddr data[pos], data.len - pos)
        if n < 0:
          if sockWouldBlock():
            break
          conn.close()
          return -1
        if n == 0:
          break
        pos += n
      if pos >= data.len:
        return data.len
      # Partial write: buffer the remainder and let the SEND-op pump drain it.
      conn.writeBuf.setLen(data.len - pos)
      copyMem(addr conn.writeBuf[0], unsafeAddr data[pos], data.len - pos)
      conn.writePos = 0
      if not conn.corked:
        setTcpCork(conn.fd, true)
        conn.corked = true
      conn.armWrite()
      return data.len
    if not conn.queueWrite(data):
      return 0
    if not conn.corked:
      setTcpCork(conn.fd, true)
      conn.corked = true
    conn.armWrite()
    data.len

  proc send*(conn: Connection, data: string): int {.gcsafe.} =
    conn.send(data.toOpenArrayByte(0, data.high))

  proc sendv*(conn: Connection,
              parts: openArray[tuple[data: ptr UncheckedArray[byte],
                                     len: int]]): int =
    if conn.state != Connected: return 0
    var totalLen = 0
    for part in parts:
      totalLen += part.len
    if totalLen == 0: return 0
    if conn.tlsState != TlsOff:
      conn.tlsCoalesce.setLen(totalLen)
      var pos = 0
      for part in parts:
        copyMem(addr conn.tlsCoalesce[pos], part.data, part.len)
        pos += part.len
      return conn.send(conn.tlsCoalesce)
    if conn.writeToken == 0 and conn.writeBuf.len == 0 and conn.sendFileFd < 0 and not conn.zcPending:
      # Synchronous-write fast path (writev): in the common case the whole
      # scatter list fits the socket buffer, so send immediately and skip the
      # SEND op + completion round-trip. Falls back to the SEND-op pump on a
      # partial write / EAGAIN.
      const MaxStackIovs = 128
      var stackIovs: array[MaxStackIovs, IOVec]
      var heapIovs: seq[IOVec]
      var iovBuf: ptr IOVec
      var iovLen: int
      template initIovec(base: ptr UncheckedArray[byte], ln: int): IOVec =
        IOVec(iov_base: base, iov_len: ln.csize_t)
      if parts.len <= MaxStackIovs:
        iovBuf = addr stackIovs[0]
        iovLen = parts.len
        for i in 0 ..< parts.len:
          stackIovs[i] = initIovec(parts[i].data, parts[i].len)
      else:
        heapIovs = newSeq[IOVec](parts.len)
        iovBuf = addr heapIovs[0]
        iovLen = parts.len
        for i in 0 ..< parts.len:
          heapIovs[i] = initIovec(parts[i].data, parts[i].len)
      let n = sockWritev(conn.fd, iovBuf, iovLen)
      if n >= totalLen:
        return totalLen
      if n < 0:
        if not sockWouldBlock():
          conn.close()
          return -1
        # EAGAIN: nothing written; coalesce everything for the SEND-op pump.
        conn.writeBuf.setLen(totalLen)
        var pos = 0
        for part in parts:
          copyMem(addr conn.writeBuf[pos], part.data, part.len)
          pos += part.len
        conn.writePos = 0
        if not conn.corked:
          setTcpCork(conn.fd, true)
          conn.corked = true
        conn.armWrite()
        return totalLen
      # Partial write: buffer only the unsent remainder.
      var skipParts = 0
      var partOff = 0
      var consumed = n
      while skipParts < parts.len and consumed > 0:
        let avail = parts[skipParts].len - partOff
        if consumed >= avail:
          consumed -= avail
          inc skipParts
          partOff = 0
        else:
          partOff += consumed
          consumed = 0
      let remaining = totalLen - n
      conn.writeBuf.setLen(remaining)
      var pos = 0
      var sp = skipParts
      var off = partOff
      while sp < parts.len:
        let take = parts[sp].len - off
        copyMem(addr conn.writeBuf[pos],
                cast[ptr UncheckedArray[byte]](cast[uint](parts[sp].data) + off.uint), take)
        pos += take
        inc sp
        off = 0
      conn.writePos = 0
      if not conn.corked:
        setTcpCork(conn.fd, true)
        conn.corked = true
      conn.armWrite()
      return totalLen
    if conn.writeBuf.len > 0 or conn.writeToken != 0:
      for part in parts:
        if part.len > 0:
          if not conn.queueWrite(part.data.toOpenArray(0, part.len - 1)):
            return 0
      if not conn.corked:
        setTcpCork(conn.fd, true)
        conn.corked = true
      conn.armWrite()
      return totalLen
    # Fast path: coalesce into the write buffer and send in one op.
    let oldLen = conn.writeBuf.len
    conn.writeBuf.setLen(oldLen + totalLen)
    var pos = oldLen
    for part in parts:
      copyMem(addr conn.writeBuf[pos], part.data, part.len)
      pos += part.len
    if not conn.corked:
      setTcpCork(conn.fd, true)
      conn.corked = true
    conn.armWrite()
    totalLen

  proc shutdown*(conn: Connection) {.gcsafe.} =
    if conn.state != Connected: return
    if conn.writeBuf.len > 0:
      conn.shutdownAfterSend = true
      conn.armWrite()
    else:
      conn.state = Closing
      conn.ringShutdown()

  proc finCloseNow(conn: Connection) {.gcsafe.} =
    ## FIN + immediate close for `Connection: close` small responses (mirrors
    ## the readiness backend). `shutdown(WR)` queues FIN after the already
    ## flushed response bytes; the fd is freed right away instead of holding
    ## `Closing` + SHUTDOWN op + RECV for the peer FIN. Only when the sync
    ## fast path flushed everything (writeBuf empty, no SEND/sendfile/TLS in
    ## flight, readToken already consumed by the dispatching completion).
    if conn.state == Closed: return
    if conn.state != Connected: return
    if conn.sendFileFd >= 0:
      if not conn.sendFileKeepOpen:
        closeFile(conn.sendFileFd)
      conn.sendFileFd = -1
    if conn.corked:
      setTcpCork(conn.fd, false)
      conn.corked = false
    conn.state = Closed
    if conn.server != nil:
      conn.server.fdConnDel(conn.fd.int)
    conn.loop.unregisterFd(conn.fd.int)
    conn.loop.clearTakeoverCb(conn.fd.int)
    if conn.fixedFd:
      conn.loop.unregisterFixedFd(conn.fd.int)
      conn.fixedFd = false
    # Graceful FIN (no SO_LINGER=0 RST): shutdown queues FIN after the queued
    # response, plain close lets the kernel deliver data + FIN in background
    # while the fd number is immediately reusable.
    sockShutdown(conn.fd, shutWrVal())
    sockClose(conn.fd)
    conn.fd = SocketHandle(-1)
    conn.writeBuf.setLen(0)
    conn.writePos = 0

  proc closeAfterDrain*(conn: Connection) {.inline, gcsafe.} =
    if conn.state == Closed: return
    if conn.writeBuf.len == 0 and conn.sendFileFd < 0:
      when defined(linux):
        if conn.tlsState == TlsOff:
          conn.state = Closing
          conn.ringShutdown()
          conn.armRead()
        else:
          conn.close()
      else:
        conn.close()
    else:
      conn.closeAfterFlush = true
      conn.armWrite()

  proc closeAfterSend*(conn: Connection) {.inline, gcsafe.} =
    ## Fast teardown when the sync fast path already flushed the response
    ## (writeBuf empty, no SEND/sendfile/TLS/ZC in flight): FIN + close inline,
    ## no SHUTDOWN op + RECV round-trip. Otherwise fall back to closeAfterDrain.
    if conn.state == Closed: return
    if conn.state != Connected:
      conn.closeAfterDrain()
      return
    if conn.writeBuf.len == 0 and conn.sendFileFd < 0 and
       conn.writeToken == 0 and conn.sendFileToken == 0 and
       conn.tlsWriteToken == 0 and conn.tlsState == TlsOff and
       not conn.zcPending and conn.readToken == 0 and
       conn.pendingBuf.len == 0:
      conn.finCloseNow()
    else:
      conn.closeAfterDrain()

  proc closeAndRelease*(conn: Connection) {.inline, gcsafe.} =
    conn.close()
    if conn.retiring:
      # In-flight ops still reference the read buffer; retireFinalize releases
      # it once they settle.
      return
    if conn.readBuf != nil:
      releaseBuf(conn.loop, conn.readBuf)
      conn.readBuf = nil

  proc fireClose(conn: Connection) =
    if conn.closePending:
      # close() deferred the teardown until pending writes drain; onWriteComplete
      # finishes the socket and releases the connection.
      return
    if conn.server != nil:
      let srv = conn.server
      if srv.onClose != nil: srv.onClose(conn)
      srv.releaseConnection(conn)
    else:
      if conn.onCloseCb != nil: conn.onCloseCb(conn)
      conn.closeAndRelease()

  proc afterData(conn: Connection) {.inline.} =
    ## Post-`onData` semantics mirroring net/tcp.nim's handleClientRead: if the
    ## application changed the connection state while handling data (close /
    ## graceful close), notify onClose; release pooled connections once closed.
    if conn.state != Connected:
      if conn.server != nil and conn.server.onClose != nil:
        conn.server.onClose(conn)
      elif conn.onCloseCb != nil:
        conn.onCloseCb(conn)
      if conn.state == Closed and not conn.closePending:
        if conn.server != nil:
          conn.server.releaseConnection(conn)
        else:
          conn.closeAndRelease()



  # ── TLS (memory-BIO) ─────────────────────────────────────────────────────────

  proc sslPutRead(conn: Connection, buf: ptr UncheckedArray[byte], n: int) {.gcsafe.} =
    ## Feed `n` ciphertext bytes into the TLS engine (from a RECV completion).
    when ntlsEnabled:
      if conn.pureTls != nil:
        conn.pureTls.feedPure(buf.toOpenArray(0, n - 1))
    else:
      if conn.ssl == nil: return
      var bio = SSL_get_rbio(cast[SslPtr](conn.ssl))
      let written = BIO_write(bio, buf, n.cint)
      if written != n.cint:
        conn.close()

  proc ktlsTxOffloaded*(conn: Connection): bool = false
  proc ktlsRxOffloaded*(conn: Connection): bool = false
  proc refreshKtlsState*(conn: Connection) = discard

  proc tlsRead*(conn: Connection, buf: pointer, count: int): int {.gcsafe.} =
    when ntlsEnabled:
      let s = conn.pureTls
      if s == nil: return -1
      let avail = s.purePlainAvail()
      if avail == 0:
        return (if s.pureFailed(): 0 else: -2)
      let n = min(count, avail)
      copyMem(buf, unsafeAddr s.plainBuf[s.plainPos], n)
      s.plainPos += n
      n
    else:
      if conn.ssl == nil: return -1
      let r = SSL_read(cast[SslPtr](conn.ssl), cast[cstring](buf), count.cint)
      if r > 0: return r
      let e = SSL_get_error(cast[SslPtr](conn.ssl), r)
      if e == SSL_ERROR_WANT_READ or e == SSL_ERROR_WANT_WRITE:
        return -2
      0

  proc tlsWrite*(conn: Connection, buf: pointer, count: int): int {.gcsafe.} =
    when ntlsEnabled:
      let s = conn.pureTls
      if s == nil: return -1
      if count == 0: return 0
      if not s.pureEstablished(): return -2
      try:
        s.pureEncrypt(
          cast[ptr UncheckedArray[byte]](buf).toOpenArray(0, count - 1))
      except ValueError:
        return -1
      count
    else:
      if conn.ssl == nil: return -1
      let r = SSL_write(cast[SslPtr](conn.ssl), cast[cstring](buf), count.cint)
      if r > 0: return r
      let e = SSL_get_error(cast[SslPtr](conn.ssl), r)
      if e == SSL_ERROR_WANT_READ or e == SSL_ERROR_WANT_WRITE:
        return -2
      -1

  proc tlsSend(conn: Connection, data: openArray[byte]) {.gcsafe.} =
    ## SSL_write then pump any ciphertext the BIO produced into the TLS output
    ## queue. Plaintext is only ever buffered (never sent raw): during the
    ## handshake it waits; when SSL_write reports WANT_WRITE the remainder waits
    ## and is re-fed once the encrypted queue drains.
    if conn.tlsState == TlsHandshaking:
      discard conn.queueWrite(data)
      return
    var pos = 0
    while pos < data.len:
      let n = conn.tlsWrite(unsafeAddr data[pos], data.len - pos)
      if n <= 0:
        if n == -2:
          conn.pumpBioWrite()
          break
        conn.close()
        return
      pos += n
    if pos < data.len:
      discard conn.queueWrite(data.toOpenArray(pos, data.len - 1))
    conn.pumpBioWrite()

  proc onTlsWriteComplete(conn: Connection, token: uint64, res: int32, flags: uint32) =
    if conn.tlsWriteToken != token:
      return
    conn.tlsWriteToken = 0
    if conn.state != Connected and conn.state != Closing and not conn.closePending:
      return
    if res == -ECANCELED:
      return
    if res < 0:
      if res == -EAGAIN:
        conn.handleSendEagain()
        return
      if conn.closePending:
        conn.closePending = false
        conn.finishClose()
        return
      conn.close()
      conn.fireClose()
      return
    conn.tlsOutPos += res
    conn.sendEagainRetries = 0
    if conn.tlsOutPos >= conn.tlsOutBuf.len:
      conn.tlsOutBuf.setLen(0)
      conn.tlsOutPos = 0
      if conn.tlsPending.len > 0:
        conn.tlsOutBuf = conn.tlsPending
        conn.tlsPending.setLen(0)
        conn.armTlsWrite()
        return
      if conn.closePending:
        conn.closePending = false
        conn.finishClose()
        if conn.server != nil:
          conn.server.releaseConnection(conn)
        elif not conn.retiring:
          if conn.readBuf != nil:
            releaseBuf(conn.loop, conn.readBuf)
            conn.readBuf = nil
      elif conn.tlsState == TlsActive and conn.writeBuf.len > 0:
        # Re-feed plaintext buffered during WANT_WRITE once the encrypted queue
        # drains. During the handshake the buffered plaintext is flushed by
        # driveHandshake when the handshake completes (never re-queued).
        let data = conn.writeBuf
        conn.writeBuf.setLen(0)
        conn.writePos = 0
        conn.tlsSend(data)
    else:
      conn.armTlsWrite()

  proc armTlsWrite(conn: Connection) {.gcsafe.} =
    ## Submit a SEND op for the encrypted output queued in `tlsOutBuf`. One
    ## in-flight at a time; on completion, buffered plaintext is re-fed through
    ## SSL once the queue drains.
    if conn.tlsWriteToken != 0 or conn.tlsOutBuf.len == 0:
      return
    if conn.state != Connected and conn.state != Closing and not conn.closePending:
      return
    let start = conn.tlsOutPos
    let sqe = conn.loop.getOpSqe()
    if sqe == nil:
      conn.loop.deferCall(proc() =
        if conn.state != Closed:
          conn.armTlsWrite())
      return
    sqe.opcode = IORING_OP_SEND.uint8
    sqe.fd = conn.fd.int32
    if conn.fixedFd:
      sqe.flags = IOSQE_FIXED_FILE.uint8
    sqe.paddr = cast[uint64](addr conn.tlsOutBuf[start])
    sqe.len = (conn.tlsOutBuf.len - start).uint32
    conn.tlsWriteToken = conn.loop.commitOp(sqe, conn.tlsWriteCb)

  proc pumpBioWrite(conn: Connection) {.gcsafe.} =
    ## Drain ciphertext queued in the TLS engine into the TLS output queue
    ## and submit it. TLS ciphertext never shares the raw writeBuf path.
    when ntlsEnabled:
      let s = conn.pureTls
      if s == nil: return
      let cipher = s.pureTakeOutbox()
      if cipher.len == 0: return
      if conn.tlsWriteToken != 0:
        # A SEND is in flight referencing tlsOutBuf; coalesce here instead
        # of growing the in-flight seq (see OpenSSL branch below).
        conn.tlsPending.add(cipher)
      else:
        conn.tlsOutBuf.add(cipher)
      if conn.tlsOutBuf.len > 0:
        conn.armTlsWrite()
    else:
      if conn.ssl == nil: return
      var bio = SSL_get_wbio(cast[SslPtr](conn.ssl))
      var buf: array[16 * 1024, byte]
      while true:
        let n = BIO_read(bio, addr buf[0], buf.len.cint)
        if n <= 0:
          break
        if conn.tlsWriteToken != 0:
          # A SEND is in flight referencing tlsOutBuf; coalesce here instead of
          # growing the in-flight seq (a reallocation would free the very memory
          # the kernel SEND is reading).
          conn.tlsPending.add(buf.toOpenArray(0, n - 1))
        else:
          conn.tlsOutBuf.add(buf.toOpenArray(0, n - 1))
      if conn.tlsOutBuf.len > 0:
        conn.armTlsWrite()

  proc handleTlsData(conn: Connection, data: ptr UncheckedArray[byte], n: int) =
    conn.sslPutRead(data, n)
    case conn.tlsState
    of TlsHandshaking:
      discard conn.driveHandshake()
    of TlsActive:
      var outBuf: array[16 * 1024, byte]
      while true:
        let r = conn.tlsRead(addr outBuf[0], outBuf.len)
        if r == -2:
          break
        if r <= 0:
          break
        if conn.onDataCb != nil:
          conn.onDataCb(conn, outBuf.toOpenArray(0, r - 1))
        elif conn.server != nil and conn.server.onData != nil:
          conn.server.onData(conn, outBuf.toOpenArray(0, r - 1))
      when ntlsEnabled:
        if conn.pureTls != nil and conn.pureTls.pureFailed():
          # Flush the queued fatal alert via close()'s TLS drain, then tear
          # down (close defers finishClose until the SEND completes).
          conn.pumpBioWrite()
          conn.close()
          return
      conn.pumpBioWrite()
    of TlsOff:
      discard

  proc driveHandshake*(conn: Connection): bool {.gcsafe.} =
    ## Progress the memory-BIO TLS handshake. Returns true when TLS is active.
    ## With memory BIOs, every SSL_do_handshake call may write ciphertext to the
    ## write BIO (e.g. the client's ClientHello on the first call, which returns
    ## WANT_READ), so the BIO is drained after every attempt regardless of the
    ## WANT_READ/WANT_WRITE result.
    when ntlsEnabled:
      let s = conn.pureTls
      if s == nil or conn.tlsState == TlsActive:
        return true
      conn.pumpBioWrite()
      if s.pureFailed():
        conn.close()
        return false
      if s.pureEstablished():
        conn.tlsState = TlsActive
        if conn.writeBuf.len > 0:
          # Flush plaintext buffered while the handshake was in progress.
          let data = conn.writeBuf
          conn.writeBuf.setLen(0)
          conn.writePos = 0
          conn.tlsSend(data)
        return true
      return false
    if conn.ssl == nil or conn.tlsState == TlsActive:
      return true
    let r = SSL_do_handshake(cast[SslPtr](conn.ssl))
    conn.pumpBioWrite()
    if r == 1:
      conn.tlsState = TlsActive
      if conn.writeBuf.len > 0:
        # Flush plaintext buffered while the handshake was in progress.
        let data = conn.writeBuf
        conn.writeBuf.setLen(0)
        conn.writePos = 0
        conn.tlsSend(data)
      return true
    let e = SSL_get_error(cast[SslPtr](conn.ssl), r)
    if e == SSL_ERROR_WANT_READ or e == SSL_ERROR_WANT_WRITE:
      return false
    conn.close()
    false

  # ── Pooling ──────────────────────────────────────────────────────────────────

  proc initOpCallbacks(conn: Connection) =
    ## Allocate the per-connection op completion callbacks once. They persist
    ## for the connection's whole lifetime (including across pooling), so the
    ## hot path (armRead/armWrite/armTlsWrite) allocates nothing per op.
    if conn.readCb != nil:
      return
    conn.readCb = proc(token: uint64, res: int32, flags: uint32) =
      conn.onReadComplete(token, res, flags)
    conn.writeCb = proc(token: uint64, res: int32, flags: uint32) =
      conn.onWriteComplete(token, res, flags)
    conn.tlsWriteCb = proc(token: uint64, res: int32, flags: uint32) =
      conn.onTlsWriteComplete(token, res, flags)
    conn.sendFileReadCb = proc(token: uint64, res: int32, flags: uint32) =
      conn.onSendFileReadComplete(token, res, flags)
    conn.spliceCb = proc(token: uint64, res: int32, flags: uint32) =
      conn.onSpliceComplete(token, res, flags)
    conn.shutdownCb = proc(token: uint64, res: int32, flags: uint32) =
      conn.onShutdownComplete(token, res, flags)
    when defined(powpowBufferSelect):
      conn.bufferReadCb = proc(token: uint64, res: int32, flags: uint32) =
        conn.onBufferReadComplete(token, res, flags)

  proc acquireConnection(server: TcpServer, fd: SocketHandle): Connection {.gcsafe.} =
    if server.connPool.len > 0:
      bumpStat(server.loop, tcpConnPoolHits)
      result = server.connPool.pop()
      result.fd = fd
      result.sendFileFd = -1
      result.loop = server.loop
      result.server = server
      result.state = Connected
      result.resetTlsState()
      result.readToken = 0
      result.writeToken = 0
      result.connectToken = 0
      result.sendState = sfIdle
      result.shutdownAfterSend = false
      result.closeAfterDrain = false
      result.closePending = false
      result.takeoverCbSet = false
      result.sendEagainRetries = 0
      result.fixedFd = false
      result.tlsOutBuf.setLen(0)
      result.tlsOutPos = 0
      result.tlsWriteToken = 0
      result.zcPending = false
      result.zcFixedActive = false
      result.splicePipe = [-1.cint, -1.cint]
      result.splicePipeOk = false
      result.spliceChunk = 0
      result.spliceSent = 0
      result.pendingBuf.setLen(0)
      result.tlsPending.setLen(0)
      result.pendingRead.setLen(0)
    else:
      bumpStat(server.loop, tcpConnPoolAllocs)
      result = Connection(
        fd:        fd,
        loop:      server.loop,
        server:    server,
        state:     Connected,
        sendFileFd: -1,
        readBuf:   acquireBuf(server.loop),
        readBufLen: DefaultBufSize,
        splicePipe: [-1.cint, -1.cint],
      )
    result.initOpCallbacks()

  proc releaseConnection(server: TcpServer, conn: Connection) =
    if conn.retiring:
      # A retired connection's buffers stay alive until its in-flight ops
      # settle; retireFinalize releases them. Never re-pool it.
      return
    conn.state = Closed
    conn.fd = SocketHandle(-1)
    conn.corked = false
    conn.stableArmed = false
    conn.closeAfterFlush = false
    conn.gracefulCloseAfterFlush = false
    conn.closePending = false
    conn.tlsOutBuf.setLen(0)
    conn.tlsOutPos = 0
    conn.tlsWriteToken = 0
    conn.shutdownAfterSend = false
    conn.sendFileFd = -1
    conn.sendFileOff = 0
    conn.sendFileRemain = 0
    conn.onWritable = nil
    conn.sendState = sfIdle
    conn.writeBuf.setLen(0)
    conn.writePos = 0
    conn.writeBuf.trimRetainedBuffer()
    conn.tlsCoalesce.setLen(0)
    conn.tlsCoalesce.trimRetainedBuffer()
    conn.clientIp = ""
    resetTlsState(conn)
    conn.fixedFd = false
    conn.zcPending = false
    conn.zcFixedActive = false
    conn.splicePipe = [-1.cint, -1.cint]
    conn.splicePipeOk = false
    conn.spliceChunk = 0
    conn.spliceSent = 0
    conn.pendingBuf.setLen(0)
    conn.tlsPending.setLen(0)
    conn.pendingRead.setLen(0)
    if server.connPool.len < MaxConnPoolSize:
      server.connPool.add(conn)
    else:
      if conn.readBuf != nil:
        releaseBuf(conn.loop, conn.readBuf)
        conn.readBuf = nil

  # ── TcpServer ────────────────────────────────────────────────────────────────

  proc armAcceptSlot(server: TcpServer, slot: int): bool =
    ## Submit one one-shot IORING_OP_ACCEPT into `slot`. Returns false when the
    ## SQE could not be claimed (ring full) — the caller defers a retry.
    if server.acceptTokens[slot] != 0:
      return true
    let sqe = server.loop.getOpSqe()
    if sqe == nil:
      return false
    server.acceptAddrLens[slot] = sizeof(server.acceptAddrs[slot]).SockLen
    sqe.opcode = IORING_OP_ACCEPT.uint8
    sqe.fd = server.fd.int32
    if server.fixedFd:
      sqe.flags = IOSQE_FIXED_FILE.uint8
    # Like accept4(SOCK_NONBLOCK|SOCK_CLOEXEC): the accepted fd arrives
    # non-blocking, saving 1 ioctl per accept (strace: ioctl+setsockopt were
    # 2/5 syscalls in Connection: close mode). setTcpNoDelay still runs.
    sqe.opFlags = (Accept4Nonblock or Accept4Cloexec).uint32
    sqe.paddr = cast[uint64](addr server.acceptAddrs[slot])
    sqe.off = cast[uint64](addr server.acceptAddrLens[slot])  # kernel 5.15: socklen_t* in addr2
    server.acceptTokens[slot] = server.loop.commitOp(sqe, server.acceptCb)
    true

  proc armAccept(server: TcpServer) =
    ## Keep accepts armed. On kernel >= 6.0 (unless disabled or rejected) a
    ## single multishot IORING_OP_ACCEPT delivers every pending connection as a
    ## completion with no re-arm; otherwise up to `AcceptBatch` one-shot ACCEPT
    ## ops stay in flight so a connection burst drains in one enter pass.
    when not defined(powpowNoMultishotAccept):
      if server.acceptMultishot:
        return
      if not server.acceptMultishotFailed and server.loop.probeAuthoritative() and
         kernelAtLeast(6, 0) and server.loop.supportsOp(uring.IORING_OP_ACCEPT):
        let sqe = server.loop.getOpSqe()
        if sqe == nil:
          server.loop.deferCall(proc() =
            if server.fd.int >= 0:
              server.armAccept())
          return
        sqe.opcode = IORING_OP_ACCEPT.uint8
        sqe.fd = server.fd.int32
        if server.fixedFd:
          sqe.flags = IOSQE_FIXED_FILE.uint8
        # addr/addrlen must be NULL for multishot accept (the client address is
        # read via getpeername in the completion handler). Accepted fds arrive
        # non-blocking like accept4 (saves 1 ioctl per accept).
        sqe.opFlags = (IORING_ACCEPT_MULTISHOT or
          Accept4Nonblock.int or Accept4Cloexec.int).uint32
        server.acceptTokens[0] = server.loop.commitOp(sqe, server.acceptCb)
        server.acceptMultishot = true
        return
    for slot in 0 ..< AcceptBatch:
      if server.acceptTokens[slot] != 0:
        continue
      # Never monopolize a small SQ ring: leave room for the loop's timeout and
      # wake/re-arm ops, or the next idle iteration cannot arm a timeout and
      # the blocking io_uring_enter would sleep forever on completions that
      # never come.
      if server.loop.pendingSubmit() + AcceptReserveSlots >=
         server.loop.ringEntries():
        server.loop.deferCall(proc() =
          if server.fd.int >= 0:
            server.armAccept())
        return
      if not server.armAcceptSlot(slot):
        server.loop.deferCall(proc() =
          if server.fd.int >= 0:
            server.armAccept())
        return

  proc onAcceptComplete(server: TcpServer, token: uint64, res: int32, flags: uint32) =
    var slot = -1
    for i in 0 ..< AcceptBatch:
      if server.acceptTokens[i] == token:
        slot = i
        break
    if slot < 0:
      # Stale completion from a prior lifecycle; ignore.
      return
    if server.fd.int < 0:
      return
    when not defined(powpowNoMultishotAccept):
      if server.acceptMultishot:
        # One multishot op stays armed as long as IORING_CQE_F_MORE is set; slot
        # 0 is only released when the op truly ends.
        if res < 0:
          server.acceptTokens[slot] = 0
          server.acceptMultishot = false
          if res == -EINVAL:
            # Kernel does not support multishot accept; use the one-shot batch.
            server.acceptMultishotFailed = true
          server.armAccept()
          return
        let clientFd = SocketHandle(res)
        # Already non-blocking via ACCEPT SOCK_NONBLOCK flag; only NODELAY left.
        setTcpNoDelay(clientFd)
        if server.maxConnections > 0 and
           server.fdConnCount >= server.maxConnections:
          sockClose(clientFd)
        else:
          let conn = server.acquireConnection(clientFd)
          conn.fixedFd = server.loop.registerFixedFd(clientFd.int)
          var addrLen: SockLen = sizeof(conn.clientAddr).SockLen
          discard getpeername(clientFd,
                              cast[ptr Sockaddr](addr conn.clientAddr), addr addrLen)
          if server.onAccept != nil:
            server.onAccept(conn)
          if conn.state == Closed:
            server.releaseConnection(conn)
          else:
            server.fdConnAdd(clientFd.int, conn)
            conn.armRead()
        if (flags and IORING_CQE_F_MORE.uint32) == 0:
          server.acceptTokens[slot] = 0
          server.armAccept()
        return
    server.acceptTokens[slot] = 0
    if res < 0:
      # EAGAIN/EINTR/errors: keep the slot armed.
      discard server.armAcceptSlot(slot)
      return
    let clientFd = SocketHandle(res)
    # Already non-blocking via ACCEPT SOCK_NONBLOCK flag; only NODELAY left.
    setTcpNoDelay(clientFd)
    if server.maxConnections > 0 and
       server.fdConnCount >= server.maxConnections:
      sockClose(clientFd)
      discard server.armAcceptSlot(slot)
      return
    let conn = server.acquireConnection(clientFd)
    conn.fixedFd = server.loop.registerFixedFd(clientFd.int)
    conn.clientAddr = server.acceptAddrs[slot]
    if server.onAccept != nil:
      server.onAccept(conn)
    if conn.state == Closed:
      server.releaseConnection(conn)
      discard server.armAcceptSlot(slot)
      return
    server.fdConnAdd(clientFd.int, conn)
    conn.armRead()
    discard server.armAcceptSlot(slot)

  proc listen*(server: TcpServer, address: string, port: int) =
    let addrBuf = resolveAddr(address, port, SOCK_STREAM)
    let fd = socket(cast[ptr Sockaddr](addr addrBuf).sa_family.cint,
                    SOCK_STREAM, 0)
    if fd.cint < 0:
      raise newException(NetError, "socket() failed")

    setNonBlocking(fd)
    setReuseAddr(fd)
    setReusePort(fd)

    let sLen = getSockLen(addr addrBuf)
    if bindSocket(fd, cast[ptr Sockaddr](addr addrBuf), sLen) < 0:
      sockClose(fd)
      raise newException(NetError, "bind() failed")

    if listen(fd, SOMAXCONN) < 0:
      sockClose(fd)
      raise newException(NetError, "listen() failed")

    server.fd = fd
    server.fixedFd = server.loop.registerFixedFd(fd.int)
    server.armAccept()

  when not defined(windows):
    proc listenUnix*(server: TcpServer, path: string; mode: int = 0o660) =
      let fd = socket(AF_UNIX.cint, SOCK_STREAM, 0)
      if fd.cint < 0:
        raise newException(NetError, "socket(AF_UNIX) failed")

      setNonBlocking(fd)

      proc c_unlink(path: cstring): cint {.importc: "unlink", header: "<unistd.h>".}
      discard c_unlink(path.cstring)

      var sockAddr: Sockaddr_un
      sockAddr.sun_family = AF_UNIX.uint8
      let pathLen = path.len
      if pathLen > UNIX_PATH_MAX:
        sockClose(fd)
        raise newException(NetError,
          "Unix socket path \"" & path & "\" exceeds max length (" & $UNIX_PATH_MAX & ")")
      copyMem(addr sockAddr.sun_path[0], path.cstring, pathLen + 1)

      let sLen = (sizeof(sockAddr.sun_family) + pathLen + 1).SockLen
      if bindSocket(fd, cast[ptr Sockaddr](addr sockAddr), sLen) < 0:
        sockClose(fd)
        raise newException(NetError, "bind(AF_UNIX) failed for " & path)

      proc c_chmod(path: cstring, mode: cint): cint {.importc: "chmod", header: "<sys/stat.h>".}
      discard c_chmod(path.cstring, mode.cint)

      if listen(fd, SOMAXCONN) < 0:
        sockClose(fd)
        raise newException(NetError, "listen() failed on AF_UNIX socket")

      server.fd = fd
      server.unixPath = path
      server.fixedFd = server.loop.registerFixedFd(fd.int)
      server.armAccept()

  proc close*(server: TcpServer) {.gcsafe.} =
    if server.loop != nil and not server.loop.closed:
      for conn in server.connPool:
        if conn.readBuf != nil:
          releaseBuf(conn.loop, conn.readBuf)
          conn.readBuf = nil
      server.connPool.setLen(0)
      when iouEnabled:
        for i in 0 ..< AcceptBatch:
          if server.acceptTokens[i] != 0:
            server.loop.cancelOp(server.acceptTokens[i])
            server.acceptTokens[i] = 0
      if server.fd.int >= 0:
        server.loop.unregister(server.fd.int)
        if server.fixedFd:
          server.loop.unregisterFixedFd(server.fd.int)
          server.fixedFd = false
        sockClose(server.fd)
        server.fd = SocketHandle(-1)
    else:
      server.connPool.setLen(0)
      server.fd = SocketHandle(-1)
    if server.unixPath.len > 0:
      when not defined(windows):
        proc c_unlink(path: cstring): cint {.importc: "unlink", header: "<unistd.h>".}
        discard c_unlink(server.unixPath.cstring)
      server.unixPath.setLen(0)
    if server.ownsLoop and server.loop != nil and not server.loop.closed:
      {.cast(gcsafe).}:
        if server.loop.isRunning():
          server.loop.stop()
        else:
          server.loop.close()

  proc injectFd*(server: TcpServer, clientFd: SocketHandle) =
    let conn = server.acquireConnection(clientFd)
    conn.fixedFd = server.loop.registerFixedFd(clientFd.int)
    if server.onAccept != nil:
      server.onAccept(conn)
    if conn.state == Closed:
      return
    server.fdConnAdd(clientFd.int, conn)
    conn.armRead()

  proc newTcpServer*(loop: Loop,
                     onData: OnData,
                     onAccept: OnAccept = nil,
                     onClose: OnClose = nil): TcpServer =
    let srv = TcpServer(
      fd:       SocketHandle(-1),
      loop:     loop,
      ownsLoop: false,
      onAccept: onAccept,
      onData:   onData,
      onClose:  onClose,
      connPool: @[],
      fdConn:   newSeq[Connection](256),
      fdConnCount: 0,
      unixPath: "",
      maxConnections: 0,
    )
    srv.acceptCb = proc(token: uint64, res: int32, flags: uint32) =
      srv.onAcceptComplete(token, res, flags)
    # Higher layers signal writability for an op-driven connection (e.g. the HTTP
    # server resumes a zero-copy sendfile after `modify(fd, {Read, Write})`); the
    # io_uring backend turns that into a one-shot POLL_ADD Write poll and resumes
    # the sendfile pump here.
    loop.addWritabilityHook(proc(fd: int) =
      let conn = srv.fdConnGet(fd)
      if conn != nil and conn.sendFileFd >= 0:
        conn.pumpSendFile())
    srv

  # ── Client connect ───────────────────────────────────────────────────────────

  proc connect*(loop: Loop, address: string, port: int,
                onConnect: proc(conn: Connection) {.closure.},
                onData: OnData,
                onClose: OnClose = nil,
                onError: OnError = nil) =
    resolveAddr(loop, address, port, SOCK_STREAM,
      proc(addrs: seq[Sockaddr_storage]; err: string) =
        if err.len > 0:
          if onError != nil:
            onError(err)
          return
        if addrs.len == 0:
          if onError != nil:
            onError("connect: no addresses resolved for " & address)
          return

        var tryIdx = 0
        var connTimer: TimerId = TimerId(0)
        proc attemptNext() {.closure.} =
          if connTimer != TimerId(0):
            loop.cancelTimer(connTimer)
            connTimer = TimerId(0)
          if tryIdx >= addrs.len:
            if onError != nil:
              onError("connect() failed on all resolved addresses for " & address)
            return
          let addrBuf = addrs[tryIdx]
          inc tryIdx

          let fd = socket(cast[ptr Sockaddr](addr addrBuf).sa_family.cint,
                          SOCK_STREAM, 0)
          if fd.cint < 0:
            if onError != nil:
              onError("socket() failed")
            return

          setNonBlocking(fd)
          setTcpNoDelay(fd)

          let conn = Connection(
            fd:        fd,
            loop:      loop,
            state:     Connecting,
            readBuf:   acquireBuf(loop),
            readBufLen: DefaultBufSize,
            onDataCb:  onData,
            onCloseCb: onClose,
            sendFileFd: -1,
            splicePipe: [-1.cint, -1.cint],
          )
          conn.initOpCallbacks()
          let sLen = getSockLen(addr addrBuf)
          conn.connectAddr = addrBuf
          conn.fixedFd = loop.registerFixedFd(fd.int)
          let cSqe = loop.getOpSqe()
          if cSqe == nil:
            conn.closeAndRelease()
            attemptNext()
            return
          cSqe.opcode = IORING_OP_CONNECT.uint8
          cSqe.fd = fd.int32
          if conn.fixedFd:
            cSqe.flags = IOSQE_FIXED_FILE.uint8
          cSqe.paddr = cast[uint64](addr conn.connectAddr)
          cSqe.off = sLen.uint64   # kernel 5.15: sockaddr length in addr2 (offset 8)
          conn.connectToken = loop.commitOp(cSqe, proc(token: uint64, res: int32, flags: uint32) =
              if conn.connectToken != token:
                return
              conn.connectToken = 0
              if connTimer != TimerId(0):
                loop.cancelTimer(connTimer)
                connTimer = TimerId(0)
              if conn.state == Closed:
                return
              if res < 0:
                conn.closeAndRelease()
                attemptNext()
                return
              conn.state = Connected
              conn.clientAddr = addrBuf
              onConnect(conn)
              if conn.state == Closed:
                return
              conn.armRead())
          if conn.connectToken == 0:
            conn.closeAndRelease()
            attemptNext()
            return
          connTimer = loop.addTimer(ConnectTimeoutMs) do (id: int):
            if conn.connectToken != 0:
              conn.closeAndRelease()
              attemptNext()
        attemptNext()
    )

  # ── Client connect — Happy Eyeballs (RFC 6555) ─────────────────────────────

  proc connectHe*(loop: Loop, address: string, port: int,
                  onConnect: proc(conn: Connection) {.closure.},
                  onData: OnData,
                  onClose: OnClose = nil,
                  onError: OnError = nil) =
    ## Non-blocking TCP connect with Happy Eyeballs (RFC 6555): both address
    ## families are resolved, the first attempt starts immediately and further
    ## addresses join every ConnectionAttemptDelayMs while earlier attempts are
    ## still connecting. The first successful connect wins.
    resolveAddrBoth(loop, address, port,
      proc(addrs: seq[Sockaddr_storage]; err: string) =
        if err.len > 0:
          if onError != nil:
            onError(err)
          return
        if addrs.len == 0:
          if onError != nil:
            onError("connect: no addresses resolved for " & address)
          return

        let he = HeState(
          loop: loop, host: address, addrs: addrs,
          onConnect: onConnect, onError: onError,
        )

        proc failAll() {.closure.} =
          if he.finished: return
          he.finished = true
          if he.staggerTimer != TimerId(0):
            loop.cancelTimer(he.staggerTimer)
            he.staggerTimer = TimerId(0)
          if onError != nil:
            onError("connect() failed on all resolved addresses for " & address)

        proc attemptDead(a: HeAttempt) {.closure.} =
          if a.dead: return
          a.dead = true
          if a.timer != TimerId(0):
            loop.cancelTimer(a.timer)
            a.timer = TimerId(0)
          if he.finished: return
          if he.nextIdx >= he.addrs.len:
            for o in he.attempts:
              if not o.dead: return
            failAll()

        proc reportSuccess(a: HeAttempt): bool {.closure.} =
          if he.finished:
            a.dead = true
            if a.timer != TimerId(0):
              loop.cancelTimer(a.timer)
              a.timer = TimerId(0)
            return false
          he.finished = true
          if he.staggerTimer != TimerId(0):
            loop.cancelTimer(he.staggerTimer)
            he.staggerTimer = TimerId(0)
          for o in he.attempts:
            if o != a and not o.dead:
              o.dead = true
              if o.timer != TimerId(0):
                loop.cancelTimer(o.timer)
                o.timer = TimerId(0)
              if o.conn != nil:
                o.conn.closeAndRelease()
                o.conn = nil
          a.dead = true
          if a.timer != TimerId(0):
            loop.cancelTimer(a.timer)
            a.timer = TimerId(0)
          return true

        proc armTimeout(a: HeAttempt) {.closure.} =
          a.timer = loop.addTimer(ConnectTimeoutMs) do (id: int):
            a.timer = TimerId(0)
            if a.dead or he.finished: return
            if a.conn != nil:
              a.conn.closeAndRelease()
              a.conn = nil
            attemptDead(a)

        proc startOne(idx: int) {.closure.} =
          let addrBuf = he.addrs[idx]
          let a = HeAttempt(idx: idx)
          he.attempts.add(a)

          let fd = socket(cast[ptr Sockaddr](addr addrBuf).sa_family.cint,
                          SOCK_STREAM, 0)
          if fd.cint < 0:
            attemptDead(a)
            return

          setNonBlocking(fd)
          setTcpNoDelay(fd)

          let conn = Connection(
            fd:        fd,
            loop:      loop,
            state:     Connecting,
            readBuf:   acquireBuf(loop),
            readBufLen: DefaultBufSize,
            onDataCb:  onData,
            onCloseCb: onClose,
            sendFileFd: -1,
            splicePipe: [-1.cint, -1.cint],
          )
          conn.initOpCallbacks()
          a.conn = conn
          let sLen = getSockLen(addr addrBuf)
          conn.connectAddr = addrBuf
          conn.fixedFd = loop.registerFixedFd(fd.int)
          let cSqe = loop.getOpSqe()
          if cSqe == nil:
            conn.closeAndRelease()
            attemptDead(a)
            return
          cSqe.opcode = IORING_OP_CONNECT.uint8
          cSqe.fd = fd.int32
          if conn.fixedFd:
            cSqe.flags = IOSQE_FIXED_FILE.uint8
          cSqe.paddr = cast[uint64](addr conn.connectAddr)
          cSqe.off = sLen.uint64   # kernel 5.15: sockaddr length in addr2 (offset 8)
          conn.connectToken = loop.commitOp(cSqe, proc(token: uint64, res: int32, flags: uint32) =
              if conn.connectToken != token:
                return
              conn.connectToken = 0
              if conn.state == Closed:
                return
              if res < 0:
                conn.closeAndRelease()
                attemptDead(a)
                return
              if reportSuccess(a):
                conn.state = Connected
                conn.clientAddr = addrBuf
                onConnect(conn)
                if conn.state == Closed:
                  return
                conn.armRead()
              else:
                conn.closeAndRelease())
          if conn.connectToken == 0:
            conn.closeAndRelease()
            attemptDead(a)
            return
          armTimeout(a)

        proc armStagger() {.closure.} =
          he.staggerTimer = loop.addTimer(ConnectionAttemptDelayMs) do (id: int):
            he.staggerTimer = TimerId(0)
            if he.finished: return
            if he.nextIdx < he.addrs.len:
              let i = he.nextIdx
              inc he.nextIdx
              startOne(i)
              if he.nextIdx < he.addrs.len:
                armStagger()

        he.nextIdx = 1
        startOne(0)
        if not he.finished and he.nextIdx < he.addrs.len:
          armStagger()
    )

  when not defined(windows):
    proc connectUnix*(loop: Loop; path: string;
                      onConnect: proc(conn: Connection) {.closure.};
                      onData: OnData;
                      onClose: OnClose = nil) =
      let fd = socket(AF_UNIX.cint, SOCK_STREAM, 0)
      if fd.cint < 0:
        raise newException(NetError, "socket(AF_UNIX) failed")

      setNonBlocking(fd)

      let conn = Connection(
        fd:        fd,
        loop:      loop,
        state:     Connecting,
        readBuf:   acquireBuf(loop),
        readBufLen: DefaultBufSize,
        onDataCb:  onData,
        onCloseCb: onClose,
        sendFileFd: -1,
        splicePipe: [-1.cint, -1.cint],
      )
      conn.initOpCallbacks()

      var sockAddr: Sockaddr_un
      sockAddr.sun_family = AF_UNIX.uint8
      let pathLen = path.len
      if pathLen > UNIX_PATH_MAX:
        conn.closeAndRelease()
        raise newException(NetError,
          "Unix socket path \"" & path & "\" exceeds max length (" & $UNIX_PATH_MAX & ")")
      copyMem(addr sockAddr.sun_path[0], path.cstring, pathLen + 1)
      let sLen = (sizeof(sockAddr.sun_family) + pathLen + 1).SockLen
      copyMem(addr conn.connectAddr, addr sockAddr, sLen)

      conn.fixedFd = loop.registerFixedFd(fd.int)
      let cSqe = loop.getOpSqe()
      if cSqe == nil:
        conn.closeAndRelease()
        return
      cSqe.opcode = IORING_OP_CONNECT.uint8
      cSqe.fd = fd.int32
      if conn.fixedFd:
        cSqe.flags = IOSQE_FIXED_FILE.uint8
      cSqe.paddr = cast[uint64](addr conn.connectAddr)
      cSqe.off = sLen.uint64   # kernel 5.15: sockaddr length in addr2 (offset 8)
      conn.connectToken = loop.commitOp(cSqe, proc(token: uint64, res: int32, flags: uint32) =
          if conn.connectToken != token:
            return
          conn.connectToken = 0
          if conn.state == Closed:
            return
          if res < 0:
            conn.closeAndRelease()
            raise newException(NetError, "connect(AF_UNIX) failed for " & path)
          conn.state = Connected
          onConnect(conn)
          if conn.state == Closed:
            return
          conn.armRead())
      if conn.connectToken == 0:
        conn.closeAndRelease()
        raise newException(NetError, "connect(AF_UNIX) ring full")

else:
  {.push gcsafe.}
  proc driveHandshake*(conn: Connection): bool
  proc tlsRead*(conn: Connection, buf: pointer, count: int): int
  proc tlsWrite*(conn: Connection, buf: pointer, count: int): int
  proc tlsFree*(conn: Connection)
  when ntlsEnabled:
    proc drainPureOut(conn: Connection): bool

  # ── Connection ───────────────────────────────────────────────────────────────

  proc close*(conn: Connection) =
    if conn.state == Closed:
      if conn.ownsLoop and conn.loop != nil and not conn.loop.closed:
        {.cast(gcsafe).}:
          if conn.loop.isRunning():
            conn.loop.stop()
          else:
            conn.loop.close()
      return
    conn.state = Closed
    if conn.server != nil:
      conn.server.fdConnDel(conn.fd.int)
    if conn.sendFileFd >= 0:
      # Teardown: an owned fd dies with the connection; a keep-open fd
      # belongs to the caller and is left untouched.
      if not conn.sendFileKeepOpen:
        closeFile(conn.sendFileFd)
      conn.sendFileFd = -1
      txDrop(conn.fd)
    setLinger0(conn.fd)
    conn.loop.unregisterFd(conn.fd.int)
    if conn.hasTls():
      conn.tlsFree()
    sockClose(conn.fd)
    conn.fd = SocketHandle(-1)   # never close/register a reused fd via stale state
    conn.writeBuf.setLen(0)
    conn.writePos = 0
    if conn.ownsLoop and conn.loop != nil and not conn.loop.closed:
      {.cast(gcsafe).}:
        if conn.loop.isRunning():
          conn.loop.stop()
        else:
          conn.loop.close()

  proc queueWrite(conn: Connection, data: openArray[byte]): bool =
    ## Append `data` to the connection's write buffer, closing the connection if
    ## the buffer would exceed `MaxWriteBufferSize`. Returns true on success.
    if data.len == 0:
      return true
    if conn.writeBuf.len + data.len > MaxWriteBufferSize:
      conn.close()
      return false
    let oldLen = conn.writeBuf.len
    conn.writeBuf.setLenUninit(oldLen + data.len)
    copyMem(addr conn.writeBuf[oldLen], unsafeAddr data[0], data.len)
    true

  proc flushWriteBuffer*(conn: Connection): bool =
    when ntlsEnabled:
      if conn.pureTls != nil and conn.tlsState == TlsActive:
        discard conn.drainPureOut()
    while conn.writePos < conn.writeBuf.len:
      let remaining = conn.writeBuf.len - conn.writePos
      let n = if conn.tlsState == TlsActive:
                conn.tlsWrite(unsafeAddr conn.writeBuf[conn.writePos], remaining)
              else:
                sockSend(conn.fd,
                         unsafeAddr conn.writeBuf[conn.writePos], remaining)
      if n < 0:
        if n == -2 or sockWouldBlock():
          if conn.corked:
            setTcpCork(conn.fd, false)
            conn.corked = false
          return false
        conn.close()
        return true

      conn.writePos += n

    conn.writeBuf.setLen(0)
    conn.writePos = 0
    if conn.corked:
      setTcpCork(conn.fd, false)
      conn.corked = false
    when ntlsEnabled:
      if conn.pureTls != nil:
        return conn.pureOutPos >= conn.pureOut.len
    return true

  proc pendingBytes*(conn: Connection): int {.inline.} =
    ## Bytes queued in userspace but not yet written to the socket — a
    ## backpressure signal (0 = fully drained). TLS ciphertext still
    ## inside the OpenSSL BIO is not visible here; plaintext queued in
    ## `writeBuf` is.
    if conn == nil or conn.state != Connected: return 0
    result = conn.writeBuf.len - conn.writePos
    when ntlsEnabled:
      if conn.pureTls != nil:
        result += conn.pureOut.len - conn.pureOutPos

  # ── TLS ───────────────────────────────────────────────────────────────────────
  # The connection carries an optional OpenSSL `SSL*` pointer (`ssl`). When set,
  # all reads/writes are routed through SSL_read/SSL_write and the handshake is
  # driven non-blockingly from the event loop (see wrapTls in net/tls.nim).

  when ntlsEnabled:
    # Pure-Nim TLS (nimcypher) over the selector backend. Unlike the
    # OpenSSL socket-BIO shape (SSL_read pulls the fd itself), ciphertext
    # is staged explicitly: reads recv + feed, writes encrypt into
    # `pureOut` and drain on writability (see drainPureOut).
    type
      HandshakeState = enum
        hsDone, hsWantRead, hsWantWrite, hsError

    proc queryKtlsState(conn: Connection) =
      conn.ktlsTx = false
      conn.ktlsRx = false

    proc refreshKtlsState*(conn: Connection) = discard
    proc enforceKtlsMode(conn: Connection): bool = true
    proc settleKtlsAfterWrite(conn: Connection) = discard
    proc ktlsTxOffloaded*(conn: Connection): bool = false
    proc ktlsRxOffloaded*(conn: Connection): bool = false

    proc drainPureOut(conn: Connection): bool =
      ## Send staged ciphertext. True when fully drained; on would-block
      ## the remainder stays staged and writability is armed.
      while conn.pureOutPos < conn.pureOut.len:
        if conn.fd.int < 0:
          conn.pureOut.setLen(0)
          conn.pureOutPos = 0
          return true
        let n = sockSend(conn.fd,
                         unsafeAddr conn.pureOut[conn.pureOutPos],
                         conn.pureOut.len - conn.pureOutPos)
        if n > 0:
          conn.pureOutPos += n
          continue
        if n < 0 and sockInterrupted():
          continue
        if n < 0 and not sockWouldBlock():
          conn.close()
          return true
        # Would-block (or a 0 return): wait for the socket to drain.
        if conn.loop != nil:
          conn.loop.modify(conn.fd.int, {Read, Write})
        return false
      conn.pureOut.setLen(0)
      conn.pureOutPos = 0
      true

    proc pureStageOut(conn: Connection) =
      ## Move engine outbox (handshake flight, records, alerts) into the
      ## staged ciphertext buffer, compacting any sent prefix first.
      let cipher = conn.pureTls.pureTakeOutbox()
      if cipher.len == 0: return
      if conn.pureOutPos > 0:
        if conn.pureOutPos >= conn.pureOut.len:
          conn.pureOut.setLen(0)
        else:
          let rem = conn.pureOut.len - conn.pureOutPos
          for i in 0 ..< rem:
            conn.pureOut[i] = conn.pureOut[conn.pureOutPos + i]
          conn.pureOut.setLen(rem)
        conn.pureOutPos = 0
      conn.pureOut.add(cipher)

    proc pureRecvOnce(conn: Connection, buf: pointer, len: int): int =
      ## One non-blocking ciphertext recv: >0 bytes, 0 = EOF, -1 = would-block.
      when defined(windows):
        result = conn.loop.platform.getReadData(conn.fd.int,
          cast[ptr UncheckedArray[byte]](buf), len)
      else:
        while true:
          result = sockRecv(conn.fd, buf, len)
          if result >= 0 or not sockInterrupted():
            break

    proc progressHandshake(conn: Connection): HandshakeState =
      let s = conn.pureTls
      if s == nil: return hsDone
      # Feed whatever ciphertext is available (socket-BIO OpenSSL pulls
      # inside SSL_do_handshake; ntls has no fd-pulling engine).
      var tmp: array[16384, byte]
      var eof = false
      while true:
        let n = conn.pureRecvOnce(addr tmp[0], tmp.len)
        if n > 0:
          s.feedPure(tmp.toOpenArray(0, n - 1))
          continue
        eof = n == 0
        break
      conn.pureStageOut()
      if eof or s.pureFailed():
        discard conn.drainPureOut() # best-effort alert/flight flush
        conn.close()
        return hsError
      if s.pureEstablished():
        conn.tlsState = TlsActive
        conn.ktlsTx = false
        conn.ktlsRx = false
        conn.ktlsTxFinal = true
        conn.ktlsRxFinal = true
        return hsDone
      if conn.pureOutPos < conn.pureOut.len:
        return (if conn.drainPureOut(): hsWantRead else: hsWantWrite)
      hsWantRead

    proc driveHandshake*(conn: Connection): bool =
      ## Advance the ntls handshake (client kick-off or loop-driven progress).
      let s = conn.pureTls
      if s == nil or conn.tlsState == TlsActive: return true
      case conn.progressHandshake()
      of hsDone:
        if conn.writeBuf.len > 0:
          if not conn.flushWriteBuffer():
            conn.loop.modify(conn.fd.int, {Read, Write})
        return true
      of hsWantWrite:
        conn.loop.modify(conn.fd.int, {Read, Write})
        false
      of hsWantRead:
        conn.loop.modify(conn.fd.int, {Read})
        false
      of hsError:
        false

    proc tlsRead*(conn: Connection, buf: pointer, count: int): int =
      ## Serve staged plaintext; recv + feed more ciphertext as needed.
      ## -2 = would-block, 0 = EOF or fatal engine failure (caller closes).
      let s = conn.pureTls
      if s == nil: return -1
      var tmp: array[16384, byte]
      while s.purePlainAvail() == 0 and not s.pureFailed():
        let n = conn.pureRecvOnce(addr tmp[0], tmp.len)
        if n > 0:
          s.feedPure(tmp.toOpenArray(0, n - 1))
          conn.pureStageOut()
          discard conn.drainPureOut()
          continue
        if n == 0:
          return 0 # EOF
        break # would-block
      let avail = s.purePlainAvail()
      if avail == 0:
        return (if s.pureFailed(): 0 else: -2)
      let take = min(count, avail)
      copyMem(buf, unsafeAddr s.plainBuf[s.plainPos], take)
      s.plainPos += take
      take

    proc tlsWrite*(conn: Connection, buf: pointer, count: int): int =
      ## Encrypt into the staged ciphertext buffer and try to send.
      ## Returns bytes consumed (all of them; backpressure is tracked by
      ## the staged buffer, see flushWriteBuffer), -2 before traffic keys
      ## exist, -1 on engine failure.
      let s = conn.pureTls
      if s == nil: return -1
      if count == 0: return 0
      if not s.pureEstablished(): return -2
      try:
        s.pureEncrypt(
          cast[ptr UncheckedArray[byte]](buf).toOpenArray(0, count - 1))
      except ValueError:
        return -1
      conn.pureStageOut()
      discard conn.drainPureOut()
      count

    proc tlsFree*(conn: Connection) =
      conn.pureTls = nil
      conn.pureOut.setLen(0)
      conn.pureOutPos = 0
      conn.tlsState = TlsOff
      conn.ktlsTx = false
      conn.ktlsRx = false
      conn.ktlsTxFinal = true
      conn.ktlsRxFinal = true

  elif not defined(windows):
    import ./tlsapi

    type
      HandshakeState = enum
        hsDone, hsWantRead, hsWantWrite, hsError

    proc queryKtlsState(conn: Connection) =
      ## Ask the kernel where each direction's record layer terminates.
      conn.ktlsTx = ktlsTxInstalled(conn.fd)
      conn.ktlsRx = ktlsRxInstalled(conn.fd)

    proc refreshKtlsState*(conn: Connection) =
      ## Re-read TX offload while the answer is still open.
      ##
      ## "Not offloaded" is not a final answer on the transmit path, and
      ## caching it as one is the whole bug this proc exists to avoid.
      ## OpenSSL installs kTLS RX during the handshake but does not set up
      ## kTLS TX until it first records application data, so a probe taken
      ## before that legitimately answers "no" and a connection would then
      ## be locked out of the zero-copy `sendfile(2)` path for good — which
      ## is exactly what an HTTP server does first thing on every connection.
      ##
      ## So: re-read on demand, settle as soon as the kernel is encrypting,
      ## and let `tlsWrite` settle the negative case once a record has
      ## actually gone out. That bounds this to a couple of `getsockopt`s per
      ## connection, all of them before the hot path.
      if conn.ktlsTxFinal or conn.tlsState != TlsActive:
        return
      conn.ktlsTx = ktlsTxInstalled(conn.fd)
      if conn.ktlsTx:
        conn.ktlsTxFinal = true

    proc enforceKtlsMode(conn: Connection): bool =
      ## `KtlsRequired` gate: drop the connection rather than serve it with
      ## the kernel doing no crypto at all. Returns false once closed.
      if conn.ktlsMode == KtlsRequired and
         not conn.ktlsTx and not conn.ktlsRx:
        conn.close()
        return false
      true

    proc settleKtlsAfterWrite(conn: Connection) =
      ## Called once a TLS record has been written. OpenSSL has necessarily
      ## been through its record layer by now, so whatever TX says is final.
      if not conn.ktlsTxFinal:
        conn.ktlsTx = ktlsTxInstalled(conn.fd)
        conn.ktlsTxFinal = true

    proc ktlsTxOffloaded*(conn: Connection): bool =
      ## True when the kernel encrypts this connection's transmit path.
      ## Single source of truth for the zero-copy `sendfile(2)` gate here and
      ## for the public `ktlsTxActive` in `net/tls`; the two must not drift.
      conn.refreshKtlsState()
      conn.state != Closed and conn.ktlsTx

    proc ktlsRxOffloaded*(conn: Connection): bool =
      ## True when the kernel decrypts this connection's receive path.
      ## Installed during the handshake, so this needs no re-probing.
      conn.state != Closed and conn.ktlsRx

    proc progressHandshake(conn: Connection): HandshakeState =
      ## Progress the non-blocking TLS handshake one step.
      if conn.ssl == nil: return hsDone
      let r = SSL_do_handshake(cast[SslPtr](conn.ssl))
      if r == 1:
        conn.tlsState = TlsActive
        # RX is installed during the handshake, so it is readable now and
        # final. TX is not (see `refreshKtlsState`), so leave it open.
        conn.ktlsRx = ktlsRxInstalled(conn.fd)
        conn.ktlsRxFinal = true
        conn.ktlsTx = ktlsTxInstalled(conn.fd)
        conn.ktlsTxFinal = conn.ktlsTx
        return hsDone
      let e = SSL_get_error(cast[SslPtr](conn.ssl), r)
      if e == SSL_ERROR_WANT_READ: return hsWantRead
      if e == SSL_ERROR_WANT_WRITE: return hsWantWrite
      conn.close()
      hsError

    proc driveHandshake*(conn: Connection): bool =
      ## Advance the connection's TLS handshake (client kick-off or loop-driven
      ## progress). Returns true once TLS is active. Writes queued during the
      ## handshake are flushed on completion.
      ##
      ## OpenSSL may buffer handshake output and return WANT_WRITE (e.g. writing
      ## the ServerHello / client Finished). The connection must then be watched
      ## for writability — registering {Read} only deadlocks the handshake.
      if conn.ssl == nil or conn.tlsState == TlsActive:
        return true
      case conn.progressHandshake()
      of hsDone:
        if conn.writeBuf.len > 0:
          if not conn.flushWriteBuffer():
            conn.loop.modify(conn.fd.int, {Read, Write})
        return true
      of hsWantWrite:
        conn.loop.modify(conn.fd.int, {Read, Write})
        false
      of hsWantRead:
        conn.loop.modify(conn.fd.int, {Read})
        false
      of hsError:
        false

    proc tlsRead*(conn: Connection, buf: pointer, count: int): int =
      ## SSL_read wrapper. Returns bytes read, -2 when the operation would
      ## block, 0 on clean EOF or error (connection is closed by caller).
      if conn.ssl == nil: return -1
      let r = SSL_read(cast[SslPtr](conn.ssl), cast[cstring](buf), count.cint)
      if r > 0:
        # A successful read means the record layer is live. This is where a
        # TLS 1.3 server has consumed the client's Finished, so a
        # `KtlsRequired` connection can be rejected before the application
        # is handed anything. Callers already check `conn.state` before
        # delivering to `onData`, so a rejection here drops the connection
        # rather than serving it.
        if not conn.enforceKtlsMode(): return 0
        return r
      let e = SSL_get_error(cast[SslPtr](conn.ssl), r)
      if e == SSL_ERROR_WANT_READ or e == SSL_ERROR_WANT_WRITE:
        return -2
      0

    proc tlsWrite*(conn: Connection, buf: pointer, count: int): int =
      ## SSL_write wrapper. Returns bytes written or -2 when the operation
      ## would block (caller buffers and waits for a Write event).
      if conn.ssl == nil: return -1
      # By the time a response is being written the peer's Finished has been
      # consumed, so this is the last point at which a `KtlsRequired`
      # connection can be closed before it emits application data. No-op
      # once offload is engaged, and on pre-handshake writes.
      conn.refreshKtlsState()
      if not conn.enforceKtlsMode(): return -1
      let r = SSL_write(cast[SslPtr](conn.ssl), cast[cstring](buf), count.cint)
      if r > 0:
        conn.settleKtlsAfterWrite()
        return r
      let e = SSL_get_error(cast[SslPtr](conn.ssl), r)
      if e == SSL_ERROR_WANT_READ or e == SSL_ERROR_WANT_WRITE:
        return -2
      -1

    proc tlsFree*(conn: Connection) =
      ## Tear down the TLS session and release the SSL object.
      if conn.ssl != nil:
        discard SSL_shutdown(cast[SslPtr](conn.ssl))
        SSL_free(cast[SslPtr](conn.ssl))
        conn.ssl = nil
      conn.tlsState = TlsOff
      conn.ktlsTx = false
      conn.ktlsRx = false
      conn.ktlsTxFinal = true
      conn.ktlsRxFinal = true
  else:
    proc driveHandshake*(conn: Connection): bool = true
    proc tlsRead*(conn: Connection, buf: pointer, count: int): int = -1
    proc tlsWrite*(conn: Connection, buf: pointer, count: int): int = -1
    proc tlsFree*(conn: Connection) = discard
    proc queryKtlsState(conn: Connection) =
      conn.ktlsTx = false
      conn.ktlsRx = false
    proc refreshKtlsState*(conn: Connection) = discard
    proc enforceKtlsMode(conn: Connection): bool = true
    proc settleKtlsAfterWrite(conn: Connection) = discard
    proc ktlsTxOffloaded*(conn: Connection): bool = false
    proc ktlsRxOffloaded*(conn: Connection): bool = false

  proc watchWritable(conn: Connection) {.inline.} =
    ## Watch for writability so a partially-buffered write can flush.
    conn.loop.modify(conn.fd.int, {Read, Write})

  proc corkAndWatch(conn: Connection) {.inline.} =
    ## Enable TCP corking for the queued writes and watch for writability.
    if not conn.corked:
      setTcpCork(conn.fd, true)
      conn.corked = true
    conn.loop.modify(conn.fd.int, {Read, Write})

  proc setBatching*(conn: Connection, on: bool) =
    ## Opts a connection into (or out of) userspace write batching. While
    ## on, plaintext `send`/`sendv` append to the write buffer and the
    ## backlog drains in bulk on the next loop pass instead of one syscall
    ## per call — a large win for floods, at the cost of up to one loop
    ## turn of delay per backlog. Off by default so isolated sends (e.g.
    ## REQ/REP lockstep) still hit the wire immediately. TLS and sendfile
    ## flows always take the unbatched path. Turning it off flushes
    ## eagerly; any remainder still queued finishes via the write watcher.
    conn.batchWrites = on
    if not on and conn.writeBuf.len > conn.writePos:
      conn.corkAndWatch()
      discard conn.flushWriteBuffer()

  proc send*(conn: Connection, data: openArray[byte]): int =
    if conn.state != Connected: return 0

    if conn.tlsState != TlsOff:
      # TLS: every byte must go through SSL_write. During the handshake (or when
      # a write is already pending) we simply queue — the flush happens once the
      # handshake completes / the socket becomes writable.
      if conn.tlsState == TlsHandshaking or conn.writeBuf.len > 0:
        let oldLen = conn.writeBuf.len
        conn.writeBuf.setLen(oldLen + data.len)
        copyMem(addr conn.writeBuf[oldLen], unsafeAddr data[0], data.len)
        return data.len
      let n = conn.tlsWrite(unsafeAddr data[0], data.len)
      if n == -2:
        conn.writeBuf.setLen(data.len)
        copyMem(addr conn.writeBuf[0], unsafeAddr data[0], data.len)
        conn.writePos = 0
        conn.watchWritable()
        return data.len
      if n < 0:
        conn.close()
        return -1
      if n < data.len:
        # SSL_write accepts at most one record (~16KB) per call; drain the rest
        # so we never buffer while the socket is still writable (edge-triggered).
        var pos = n
        while pos < data.len:
          let m = conn.tlsWrite(unsafeAddr data[pos], data.len - pos)
          if m == -2:
            break
          if m < 0:
            conn.close()
            return -1
          if m == 0:
            break
          pos += m
        if pos < data.len:
          let remaining = data.len - pos
          conn.writeBuf.setLenUninit(remaining)
          copyMem(addr conn.writeBuf[0], unsafeAddr data[pos], remaining)
          conn.writePos = 0
          conn.watchWritable()
      return data.len

    if conn.writeBuf.len > 0:
      if not conn.queueWrite(data):
        return 0
      return data.len

    if conn.batchWrites and conn.sendFileFd < 0:
      # Batched mode (see setBatching): coalesce instead of issuing one
      # syscall per call. The write watcher (armed below on the
      # empty→non-empty transition) drains the backlog in bulk.
      let wasEmpty = conn.writeBuf.len == 0
      if not conn.queueWrite(data):
        return 0
      if wasEmpty:
        conn.corkAndWatch()
      return data.len

    # Direct write, draining until EAGAIN. Edge-triggered Write events only fire
    # on a readiness transition, so we must never buffer the remainder while the
    # socket is still writable — otherwise no Write event will ever re-arm us
    # and the connection stalls.
    var pos = 0
    while pos < data.len:
      let n = sockSend(conn.fd, unsafeAddr data[pos], data.len - pos)
      if n < 0:
        if sockWouldBlock():
          break
        conn.close()
        return -1
      if n == 0:
        break  # defensive: send() returning 0 with len > 0 (peer closed)
      pos += n

    if pos < data.len:
      let remaining = data.len - pos
      conn.writeBuf.setLenUninit(remaining)
      copyMem(addr conn.writeBuf[0], unsafeAddr data[pos], remaining)
      conn.writePos = 0
      conn.corkAndWatch()

    return data.len

  proc send*(conn: Connection, data: string): int =
    conn.send(data.toOpenArrayByte(0, data.high))

  proc sendv*(conn: Connection,
              parts: openArray[tuple[data: ptr UncheckedArray[byte],
                                     len: int]]): int =
    if conn.state != Connected: return 0

    var totalLen = 0
    for part in parts:
      totalLen += part.len

    if totalLen == 0: return 0

    if conn.tlsState != TlsOff:
      # No writev over TLS: coalesce and send through SSL_write. The coalesce
      # buffer is bounded so an attacker-controlled response body reflected via
      # sendv cannot force an arbitrarily large allocation (reflection DoS);
      # oversized payloads stream through a bounded chunk buffer instead.
      const MaxTlsCoalesce = 1 shl 20  # 1 MB
      if totalLen <= MaxTlsCoalesce:
        conn.tlsCoalesce.setLen(totalLen)
        var pos = 0
        for part in parts:
          copyMem(addr conn.tlsCoalesce[pos], part.data, part.len)
          pos += part.len
        return conn.send(conn.tlsCoalesce)
      conn.tlsCoalesce.setLen(MaxTlsCoalesce)
      var pos = 0
      for part in parts:
        var off = 0
        while off < part.len:
          let n = min(part.len - off, conn.tlsCoalesce.len - pos)
          copyMem(addr conn.tlsCoalesce[pos],
                  cast[ptr UncheckedArray[byte]](cast[uint](part.data) + off.uint), n)
          pos += n
          off += n
          if pos == conn.tlsCoalesce.len:
            discard conn.send(conn.tlsCoalesce.toOpenArray(0, pos - 1))
            pos = 0
      if pos > 0:
        discard conn.send(conn.tlsCoalesce.toOpenArray(0, pos - 1))
      return totalLen

    if conn.batchWrites and conn.sendFileFd < 0 and
        conn.writeBuf.len == 0:
      # Batched mode (see setBatching): queue instead of issuing one
      # syscall per call. The armed watcher drains the backlog in bulk
      # on the next loop pass.
      conn.corkAndWatch()
      if totalLen > MaxWriteBufferSize:
        conn.close()
        return 0
      conn.writeBuf.setLenUninit(totalLen)
      var pos = 0
      for part in parts:
        if part.len > 0:
          copyMem(addr conn.writeBuf[pos], part.data, part.len)
          pos += part.len
      return totalLen

    if conn.writeBuf.len > 0:
      # Single setLen + raw copies for all parts. queueWrite() would grow and
      # copy per part; the overflow guard is identical (cumulative sums are
      # linear, so the up-front total check closes exactly when the per-part
      # checks would). Buffer contents on close are irrelevant (see close()).
      if conn.writeBuf.len + totalLen > MaxWriteBufferSize:
        conn.close()
        return 0
      var pos = conn.writeBuf.len
      conn.writeBuf.setLenUninit(pos + totalLen)
      for part in parts:
        if part.len > 0:
          copyMem(addr conn.writeBuf[pos], part.data, part.len)
          pos += part.len
      return totalLen

    const MaxStackIovs = 128
    var stackIovs: array[MaxStackIovs, IOVec]
    var heapIovs: seq[IOVec]
    var iovBuf: ptr IOVec
    var iovLen: int

    template initIovec(base: ptr UncheckedArray[byte], ln: int): IOVec =
      when defined(windows):
        IOVec(iov_base: base, iov_len: ln)
      else:
        IOVec(iov_base: base, iov_len: ln.csize_t)

    if parts.len <= MaxStackIovs:
      iovBuf = addr stackIovs[0]
      iovLen = parts.len
      for i in 0 ..< parts.len:
        stackIovs[i] = initIovec(parts[i].data, parts[i].len)
    else:
      heapIovs = newSeq[IOVec](parts.len)
      iovBuf = addr heapIovs[0]
      iovLen = parts.len
      for i in 0 ..< parts.len:
        heapIovs[i] = initIovec(parts[i].data, parts[i].len)

    let n = sockWritev(conn.fd, iovBuf, iovLen)
    if n < 0:
      if sockWouldBlock():
        conn.writeBuf.setLen(totalLen)
        var pos = 0
        for part in parts:
          copyMem(addr conn.writeBuf[pos], part.data, part.len)
          pos += part.len
        conn.writePos = 0
        conn.corkAndWatch()
        return totalLen
      conn.close()
      return -1

    if n < totalLen:
      # Advance to the unsent region, then keep writing until EAGAIN.
      # Edge-triggered Write events only fire on a readiness transition, so the
      # remainder must never be buffered while the socket is still writable —
      # otherwise no Write event will re-arm us and the connection stalls.
      var skipParts = 0
      var partOff = 0
      var consumed = n
      while skipParts < parts.len and consumed > 0:
        let avail = parts[skipParts].len - partOff
        if consumed >= avail:
          consumed -= avail
          inc skipParts
          partOff = 0
        else:
          partOff += consumed
          consumed = 0
      var subStack: array[MaxStackIovs, IOVec]
      var subIovs: seq[IOVec]
      var sentTotal = n
      var blocked = false
      while sentTotal < totalLen:
        let remaining = parts.len - skipParts
        if remaining <= 0: break
        var subBuf: ptr IOVec
        if remaining <= MaxStackIovs:
          subBuf = addr subStack[0]
          for i in 0 ..< remaining:
            let p = skipParts + i
            subStack[i] = initIovec(
              cast[ptr UncheckedArray[byte]](
                cast[uint](parts[p].data) + (if i == 0: partOff.uint else: 0.uint)),
              parts[p].len - (if i == 0: partOff else: 0))
        else:
          subIovs.setLen(remaining)
          subBuf = addr subIovs[0]
          for i in 0 ..< remaining:
            let p = skipParts + i
            subIovs[i] = initIovec(
              cast[ptr UncheckedArray[byte]](
                cast[uint](parts[p].data) + (if i == 0: partOff.uint else: 0.uint)),
              parts[p].len - (if i == 0: partOff else: 0))
        let m = sockWritev(conn.fd, subBuf, remaining)
        if m < 0:
          if sockWouldBlock():
            blocked = true
            break
          conn.close()
          return -1
        if m == 0:
          blocked = true   # defensive: writev returning 0 with len > 0
          break
        sentTotal += m
        var rm = m
        while skipParts < parts.len and rm > 0:
          let avail = parts[skipParts].len - partOff
          if rm >= avail:
            rm -= avail
            inc skipParts
            partOff = 0
          else:
            partOff += rm
            rm = 0
      if blocked and sentTotal < totalLen:
        # Buffer the still-unsent remainder and wait for a Write event (the
        # socket is genuinely not writable now, so the transition will fire).
        let remaining = totalLen - sentTotal
        conn.writeBuf.setLen(remaining)
        var pos = 0
        var sp = skipParts
        var off = partOff
        while sp < parts.len:
          let take = parts[sp].len - off
          copyMem(addr conn.writeBuf[pos],
                  cast[ptr UncheckedArray[byte]](cast[uint](parts[sp].data) + off.uint), take)
          pos += take
          inc sp
          off = 0
        conn.writePos = 0
        conn.corkAndWatch()

    return totalLen

  proc shutdown*(conn: Connection) =
    if conn.state != Connected: return
    if conn.writeBuf.len > 0:
      discard conn.flushWriteBuffer()
    elif conn.corked:
      setTcpCork(conn.fd, false)
      conn.corked = false
    if conn.state != Connected: return
    conn.state = Closing
    sockShutdown(conn.fd, shutWrVal())

  proc finCloseNow*(conn: Connection) =
    ## FIN + immediate close for `Connection: close` small responses.
    ## `shutdown(WR)` queues FIN after the already-flushed response bytes, so
    ## delivery stays reliable (unlike `SO_LINGER=0` RST, which discards the
    ## kernel send queue). The fd is freed right away instead of waiting for
    ## the peer FIN in a second event-loop turn: no extra `modify()` + `recv`,
    ## no `Closing` state held in `fdConn`/sweep tables, no in-process
    ## TIME_WAIT hold (the peer's later FIN gets RST once the socket is gone).
    ## Pooling is preserved — the `Connection` wrapper + `readBuf` are
    ## recycled by the outer `releaseConnection`; only the fd is torn down.
    if conn.state == Closed: return
    if conn.state != Connected: return
    if conn.sendFileFd >= 0:
      if not conn.sendFileKeepOpen:
        closeFile(conn.sendFileFd)
      conn.sendFileFd = -1
    if conn.corked:
      setTcpCork(conn.fd, false)
      conn.corked = false
    conn.state = Closed
    if conn.server != nil:
      conn.server.fdConnDel(conn.fd.int)
    conn.loop.unregisterFd(conn.fd.int)
    if conn.hasTls():
      conn.tlsFree()
    # NOTE: no setLinger0 here — RST would discard queued response bytes.
    # Plain close lets the kernel deliver data + FIN in the background while
    # the fd number is immediately reusable.
    sockShutdown(conn.fd, shutWrVal())
    sockClose(conn.fd)
    conn.fd = SocketHandle(-1)   # never close/register a reused fd via stale state
    conn.writeBuf.setLen(0)
    conn.writePos = 0

  proc closeAfterDrain*(conn: Connection) {.inline.} =
    if conn.state == Closed: return
    if conn.writeBuf.len == 0:
      when defined(linux):
        # Graceful close: send FIN via shutdown() and let the peer drain the
        # response before closing. An immediate SO_LINGER=0 RST on Linux
        # discards the peer's unread receive buffer, silently dropping
        # just-sent responses. The connection is reclaimed when the peer closes
        # (handleClientRead sees EOF) or by the timeout sweep.
        if conn.tlsState == TlsOff:
          conn.shutdown()
          conn.loop.modify(conn.fd.int, {Read})
        else:
          # TLS: same graceful FIN. An RST here (conn.close) discards the
          # kernel send queue and truncates multi-write responses whose
          # tail was just SSL_written (e.g. sendFile headers + body
          # chunks). A best-effort close_notify goes first so peers see a
          # clean shutdown rather than a truncation-style EOF.
          when ntlsEnabled:
            if conn.pureTls != nil and conn.pureTls.pureEstablished():
              conn.pureTls.pureCloseNotify()
              conn.pureStageOut()
              discard conn.drainPureOut()
          elif not defined(windows):
            if conn.ssl != nil:
              discard SSL_shutdown(cast[SslPtr](conn.ssl))
          conn.shutdown()
          conn.loop.modify(conn.fd.int, {Read})
      else:
        when defined(windows):
          if conn.tlsState == TlsOff:
            # Windows: the linger-0 RST used below for macOS/BSD discards
            # kernel-queued response bytes a lagging peer has not read
            # yet (userspace writeBuf is empty here, but the kernel send
            # buffer can still hold most of a large response; observed
            # truncating an 8 MiB pumped download at ~65% on CI).
            # finCloseNow queues FIN after kernel bytes and frees the
            # fd immediately (no loop-held Closing state).
            conn.finCloseNow()
          else:
            conn.close()
        else:
          # macOS/BSD: a graceful FIN close collapses `Connection: close`
          # throughput ~8x under a wrk-style load generator on macOS/kqueue
          # (even though well-behaved clients are unaffected). Use the fast
          # SO_LINGER=0 RST close here; it does not drop just-sent responses
          # on these platforms the way it can on Linux (or Windows, above).
          conn.close()
    else:
      conn.closeAfterFlush = true
      when defined(windows):
        if conn.tlsState == TlsOff:
          # Drain completion must take the graceful FIN path (see the
          # writeBuf==0 branch above), not close()'s linger-0 RST.
          conn.gracefulCloseAfterFlush = true
          conn.watchWritable()

  proc closeAfterSend*(conn: Connection) {.inline.} =
    ## Fast teardown for `Connection: close` responses sent via `send/sendv`.
    ## Takes the FIN+close path when the response fully flushed (user-space
    ## buffer empty, no sendfile/TLS in flight); otherwise falls back to the
    ## existing `closeAfterDrain` (buffered-close / graceful) path.
    if conn.state == Closed: return
    if conn.writeBuf.len == 0 and conn.sendFileFd < 0 and
       conn.tlsState == TlsOff:
      conn.finCloseNow()
    else:
      conn.closeAfterDrain()

  proc closeAndRelease*(conn: Connection) {.inline.} =
    conn.close()
    if conn.readBuf != nil:
      releaseBuf(conn.loop, conn.readBuf)
      conn.readBuf = nil

  proc finishSendFile(conn: Connection, errMsg = "") =
    ## End the current file transfer: close fd unless keep-open, fire callback.
    if conn.sendFileFd >= 0 and not conn.sendFileKeepOpen:
      closeFile(conn.sendFileFd)
    conn.sendFileFd = -1
    conn.sendFileOff = 0
    conn.sendFileRemain = 0
    if errMsg.len > 0:
      if conn.sendFileOnError != nil:
        let cb = conn.sendFileOnError
        conn.sendFileOnError = nil
        {.cast(gcsafe).}:
          cb(errMsg)
    else:
      if conn.sendFileOnComplete != nil:
        let cb = conn.sendFileOnComplete
        conn.sendFileOnComplete = nil
        {.cast(gcsafe).}:
          cb()

  proc continueSendFile*(conn: Connection): bool =
    ## Resume an in-progress zero-copy file send when the socket becomes writable.
    ## Drains as much data as possible per edge-triggered Write event.
    ## Returns true when the send is complete (or error), false if more Write events needed.
    if conn.sendFileFd < 0: return true
    # Flush any buffered headers before sending file content
    if conn.writeBuf.len > 0:
      discard conn.flushWriteBuffer()
      if conn.writeBuf.len > 0:
        return false
    # Drain sendfile until EAGAIN (edge-triggered: send all we can per event)
    var failed = ""
    while conn.sendFileFd >= 0:
      if conn.sendFileRemain <= 0:
        break
      let n = sendFileChunk(conn.fd, conn.sendFileFd, conn.sendFileOff, conn.sendFileRemain)
      if n < 0:
        failed = "sendfile failed (errno " & $lastSocketError() & ")"
        break
      if n == 0:
        return false  # socket buffer full; retry on next Write event
      # n > 0: sendFileChunk advanced sendFileOff/sendFileRemain internally

    if conn.sendFileFd >= 0:
      # Transfer ended (completed or failed) — finalize ownership/callbacks.
      conn.finishSendFile(failed)
    # All file data sent; flush any remaining headers
    if conn.writeBuf.len > 0:
      discard conn.flushWriteBuffer()
      if conn.writeBuf.len > 0:
        return false
    if conn.closeAfterFlush:
      conn.close()
    return true

  proc sendFileActive*(conn: Connection): bool {.inline.} =
    ## True while a queued file range is still transferring.
    conn.sendFileFd >= 0

  proc cancelSendFile*(conn: Connection) =
    ## Abort the in-flight transfer. The fd is closed unless the transfer was
    ## started with keepOpen; callbacks are dropped, not fired.
    conn.sendFileOnComplete = nil
    conn.sendFileOnError = nil
    if conn.sendFileFd >= 0 and not conn.sendFileKeepOpen:
      closeFile(conn.sendFileFd)
    txDrop(conn.fd)
    conn.sendFileFd = -1
    conn.sendFileOff = 0
    conn.sendFileRemain = 0

  proc sendFile*(conn: Connection; fd: cint; offset: int64; length: int64;
                 keepOpen = false;
                 onComplete: proc() {.closure, gcsafe.} = nil;
                 onError: proc(msg: string) {.closure, gcsafe.} = nil): bool =
    ## Queue `length` bytes from `fd` starting at `offset` for zero-copy
    ## transfer to this connection via sendfile(2).
    ##
    ## With keepOpen=false (default) powpow closes fd when the range drains or
    ## fails — matching single-shot usage. With keepOpen=true the fd stays open
    ## so callers can stream many ranges sequentially (e.g. media tags); call
    ## again once `sendFileActive` turns false, or react to onComplete.
    ##
    ## Returns false when another transfer is active, the connection is not
    ## connected, or TLS is enabled without kTLS TX offload (only a
    ## kernel-encrypted socket can take raw sendfile(2) bytes).
    ## On success the transfer self-pumps across Write events on both server
    ## and client connections.
    if conn.state != Connected:
      return false
    if conn.tlsState != TlsOff:
      # Only a socket the *kernel* encrypts may be handed raw file bytes.
      # `ktlsTxOffloaded` re-reads the state if the handshake-end snapshot
      # was still provisional, so a connection that offloaded late (TLS 1.3
      # server) is not permanently locked out of the fast path.
      if conn.ktlsTxOffloaded(): discard else: return false
    if conn.sendFileActive():
      return false
    if length <= 0:
      return true   # nothing to do; treat as instant success
    conn.sendFileFd = fd.int
    conn.sendFileOff = offset
    conn.sendFileRemain = length
    conn.sendFileKeepOpen = keepOpen
    conn.sendFileOnComplete = onComplete
    conn.sendFileOnError = onError
    # Kick the first pump; if the socket takes EAGAIN, watch writability so
    # the client/server watchers keep pumping continueSendFile.
    # Note: deliberately NOT corking — TCP_NOPUSH can stall the first
    # sendfile segment on macOS/BSD.
    let pumped = conn.continueSendFile()
    if not pumped:
      conn.loop.modify(conn.fd.int, {Read, Write})
    result = true

  {.pop.}
  proc acquireConnection(server: TcpServer, fd: SocketHandle): Connection =
    if server.connPool.len > 0:
      bumpStat(server.loop, tcpConnPoolHits)
      result = server.connPool.pop()
      result.fd = fd
      result.sendFileFd = -1
      result.loop = server.loop
      result.server = server
      result.state = Connected
      result.resetTlsState()
    else:
      bumpStat(server.loop, tcpConnPoolAllocs)
      result = Connection(
        fd:        fd,
        loop:      server.loop,
        server:    server,
        state:     Connected,
        sendFileFd: -1,
        readBuf:   acquireBuf(server.loop),
        readBufLen: DefaultBufSize,
      )

  proc releaseConnection(server: TcpServer, conn: Connection) =
    conn.state = Closed
    conn.fd = SocketHandle(-1)
    conn.corked = false
    conn.stableArmed = false
    conn.closeAfterFlush = false
    conn.gracefulCloseAfterFlush = false
    conn.sendFileFd = -1
    conn.sendFileOff = 0
    conn.sendFileRemain = 0
    conn.onWritable = nil
    conn.writeBuf.setLen(0)
    conn.writePos = 0
    conn.writeBuf.trimRetainedBuffer()
    conn.tlsCoalesce.setLen(0)
    conn.tlsCoalesce.trimRetainedBuffer()
    conn.clientIp = ""
    resetTlsState(conn)
    if server.connPool.len < MaxConnPoolSize:
      server.connPool.add(conn)
    else:
      if conn.readBuf != nil:
        releaseBuf(conn.loop, conn.readBuf)
        conn.readBuf = nil

  # ── TcpServer ────────────────────────────────────────────────────────────────

  proc handleClientRead(conn: Connection, onData: OnData, onClose: OnClose) =
    while conn.state == Connected or conn.state == Closing:
      if conn.tlsState == TlsHandshaking:
        # The handshake is driven from the event-loop callback, not here.
        return
      var n: int
      if conn.tlsState == TlsActive:
        n = conn.tlsRead(addr conn.readBuf[0], conn.readBufLen)
      else:
        when defined(windows):
          n = conn.loop.platform.getReadData(
            conn.fd.int, cast[ptr UncheckedArray[byte]](addr conn.readBuf[0]), conn.readBufLen)
        else:
          n = sockRecv(conn.fd, addr conn.readBuf[0], conn.readBufLen)
      if n > 0:
        if conn.state != Connected:
          # The write side was shut down (graceful close); discard any straggler
          # data and keep waiting for the peer's FIN.
          continue
        let tlsWasOff = conn.tlsState == TlsOff
        onData(conn, conn.readBuf.toOpenArray(0, n - 1))
        if conn.state != Connected:
          if onClose != nil: onClose(conn)
          return
        if tlsWasOff and conn.tlsState != TlsOff:
          # TLS was enabled during onData (STARTTLS-style upgrade); the
          # handshake is now driven from the event loop. Already-active TLS
          # connections must keep draining here — returning unconditionally
          # delivers only one TLS record per Read event and stalls
          # multi-record responses under edge-triggered watchers.
          return
        when not defined(windows):
          # Short-read fast exit: a stream recv() returns every byte available
          # up to the buffer length, so n < readBufLen proves the socket is
          # drained — looping would only burn one EAGAIN probe per request.
          # Correct under edge-triggered epoll/kqueue: any data arriving later
          # is an empty→non-empty transition and re-fires the event; pipelined
          # bytes arriving together are consumed by the same recv. Full reads
          # (n == readBufLen) may leave data behind, so those keep draining.
          # Gated to plain TCP: TLS record framing has its own drain rules.
          if conn.tlsState == TlsOff and n < conn.readBufLen:
            return
      elif n == 0:
        conn.close()
        if onClose != nil: onClose(conn)
        return
      else:
        if n == -2:
          return
        when defined(windows):
          return
        else:
          if sockInterrupted():
            continue
          return

  proc acceptClients(server: TcpServer) =
    when defined(windows):
      # On Windows the listen socket is driven by AcceptEx (pure IOCP): accepted
      # sockets are queued by the platform backend and drained here. This matches
      # the epoll/kqueue methodology — no select() in the hot path.
      while true:
        let clientFd = server.loop.platform.takeAcceptedSocket(server.fd.int)
        if clientFd < 0: return
        var clientAddr {.noInit.}: Sockaddr_storage
        var addrLen: SockLen = sizeof(clientAddr).SockLen
        discard getpeername(clientFd.cint,
                            cast[ptr Sockaddr](addr clientAddr), addr addrLen)
        setNonBlocking(SocketHandle(clientFd))
        setTcpNoDelay(SocketHandle(clientFd))
        if server.maxConnections > 0 and
           server.fdConnCount >= server.maxConnections:
          sockClose(SocketHandle(clientFd))
          continue
        let conn = acquireConnection(server, SocketHandle(clientFd))
        conn.clientAddr = clientAddr
        if server.onAccept != nil:
          server.onAccept(conn)
        if conn.state == Closed:
          continue
        server.fdConnAdd(clientFd.int, conn)
        conn.loop.register(clientFd.int, {Read}, edgeTriggered = true,
                           callback = server.sharedCb, freshFd = true)
        conn.handleClientRead(server.onData, server.onClose)
        if conn.state == Closed:
          server.releaseConnection(conn)
          continue
    else:
      while true:
        var clientAddr {.noInit.}: Sockaddr_storage
        var addrLen: SockLen = sizeof(clientAddr).SockLen
        when defined(linux):
          # Single-syscall accept + nonblock + cloexec. Falls back to
          # accept()+ioctl() when the kernel lacks accept4 (ENOSYS).
          var clientFd = c_accept4(server.fd,
                            cast[ptr Sockaddr](addr clientAddr),
                            addr addrLen,
                            Accept4Nonblock or Accept4Cloexec)
          if clientFd.int < 0 and errno == ENOSYS:
            clientFd = accept(server.fd,
                              cast[ptr Sockaddr](addr clientAddr),
                              addr addrLen)
            if clientFd.int >= 0:
              setNonBlocking(clientFd)
          if clientFd.int >= 0:
            setTcpNoDelay(clientFd)
        else:
          let clientFd = accept(server.fd,
                                cast[ptr Sockaddr](addr clientAddr),
                                addr addrLen)
          if clientFd.int >= 0:
            setNonBlocking(clientFd)
            setTcpNoDelay(clientFd)

        if clientFd.int < 0:
          if sockWouldBlock():
            return
          return
      
        if server.maxConnections > 0 and
           server.fdConnCount >= server.maxConnections:
          sockClose(clientFd)
          return
      
        let conn = acquireConnection(server, clientFd)
        conn.clientAddr = clientAddr

        if server.onAccept != nil:
          server.onAccept(conn)
        if conn.state == Closed:
          continue

        server.fdConnAdd(clientFd.int, conn)
        conn.loop.register(clientFd.int, {Read}, edgeTriggered = true,
                           callback = server.sharedCb, freshFd = true)
        conn.handleClientRead(server.onData, server.onClose)
        if conn.state == Closed:
          server.releaseConnection(conn)
          continue

  proc createListenSocket*(address: string, port: int): SocketHandle =
    ## Create a bound, listening TCP socket. Exposed so a multi-worker server
    ## can create one listener in the parent thread and hand the fd to every
    ## worker via `adoptListenFd`, rather than one SO_REUSEPORT socket per
    ## worker. Darwin permits the shared bind under plain SO_REUSEPORT but
    ## does NOT load-balance the group (every connection goes to one member),
    ## so per-worker sockets there leave all workers but one idle.
    let addrBuf = resolveAddr(address, port, SOCK_STREAM)
    let fd = socket(cast[ptr Sockaddr](addr addrBuf).sa_family.cint,
                    SOCK_STREAM, 0)
    if fd.cint < 0:
      raise newException(NetError, "socket() failed")

    setNonBlocking(fd)
    setReuseAddr(fd)
    setReusePort(fd)

    let sLen = getSockLen(addr addrBuf)
    if bindSocket(fd, cast[ptr Sockaddr](addr addrBuf), sLen) < 0:
      sockClose(fd)
      raise newException(NetError, "bind() failed")

    if listen(fd, SOMAXCONN) < 0:
      sockClose(fd)
      raise newException(NetError, "listen() failed")

    return fd

  proc adoptListenFd*(server: TcpServer, fd: SocketHandle) =
    ## Serve on an already-bound listen socket (see `createListenSocket`).
    ## Registers the fd in *this* server's loop. Ownership stays with the
    ## caller: `close()` will not sockClose it.
    ##
    ## Registering one fd in several independent loops is intentional — each
    ## loop observes the shared listener as readable and whichever accepts
    ## first wins, so all workers take connections without cross-thread
    ## traffic. The cost is a thundering herd on accept, which is amortized
    ## under keep-alive.
    if fd.int < 0:
      raise newException(NetError, "adoptListenFd: invalid listen fd")
    server.fd = fd
    server.sharedFd = true
    server.loop.register(fd.int, {Read}) do (listenFd: int, ev: set[EventType]):
      server.acceptClients()

  proc listen*(server: TcpServer, address: string, port: int) =
    ## Create and serve on a new, owned SO_REUSEPORT listen socket.
    let fd = createListenSocket(address, port)
    server.fd = fd
    server.sharedFd = false

    server.loop.register(fd.int, {Read}) do (listenFd: int, ev: set[EventType]):
      server.acceptClients()

  when not defined(windows):
    proc listenUnix*(server: TcpServer, path: string; mode: int = 0o660) =
      let fd = socket(AF_UNIX.cint, SOCK_STREAM, 0)
      if fd.cint < 0:
        raise newException(NetError, "socket(AF_UNIX) failed")

      setNonBlocking(fd)

      proc c_unlink(path: cstring): cint {.importc: "unlink", header: "<unistd.h>".}
      discard c_unlink(path.cstring)

      var sockAddr: Sockaddr_un
      sockAddr.sun_family = AF_UNIX.uint8
      let pathLen = path.len
      if pathLen > UNIX_PATH_MAX:
        sockClose(fd)
        raise newException(NetError,
          "Unix socket path \"" & path & "\" exceeds max length (" & $UNIX_PATH_MAX & ")")
      copyMem(addr sockAddr.sun_path[0], path.cstring, pathLen + 1)

      let sLen = (sizeof(sockAddr.sun_family) + pathLen + 1).SockLen
      if bindSocket(fd, cast[ptr Sockaddr](addr sockAddr), sLen) < 0:
        sockClose(fd)
        raise newException(NetError, "bind(AF_UNIX) failed for " & path)

      proc c_chmod(path: cstring, mode: cint): cint {.importc: "chmod", header: "<sys/stat.h>".}
      discard c_chmod(path.cstring, mode.cint)

      if listen(fd, SOMAXCONN) < 0:
        sockClose(fd)
        raise newException(NetError, "listen() failed on AF_UNIX socket")

      server.fd = fd
      server.unixPath = path

      server.loop.register(fd.int, {Read}) do (listenFd: int, ev: set[EventType]):
        server.acceptClients()

  proc close*(server: TcpServer) =
    if server.loop != nil and not server.loop.closed:
      for conn in server.connPool:
        if conn.readBuf != nil:
          releaseBuf(conn.loop, conn.readBuf)
          conn.readBuf = nil
      server.connPool.setLen(0)
      if server.fd.int >= 0:
        server.loop.unregister(server.fd.int)
        if not server.sharedFd:
          sockClose(server.fd)
        server.fd = SocketHandle(-1)
    else:
      server.connPool.setLen(0)
      server.fd = SocketHandle(-1)
    if server.unixPath.len > 0:
      when not defined(windows):
        proc c_unlink(path: cstring): cint {.importc: "unlink", header: "<unistd.h>".}
        discard c_unlink(server.unixPath.cstring)
      server.unixPath.setLen(0)
    if server.ownsLoop and server.loop != nil and not server.loop.closed:
      {.cast(gcsafe).}:
        if server.loop.isRunning():
          server.loop.stop()
        else:
          server.loop.close()

  proc injectFd*(server: TcpServer, clientFd: SocketHandle) =
    let conn = acquireConnection(server, clientFd)

    if server.onAccept != nil:
      server.onAccept(conn)
    if conn.state == Closed:
      return

    server.fdConnAdd(clientFd.int, conn)
    conn.loop.register(clientFd.int, {Read}, edgeTriggered = true,
                       callback = server.sharedCb)

  proc newTcpServer*(loop: Loop,
                     onData: OnData,
                     onAccept: OnAccept = nil,
                     onClose: OnClose = nil): TcpServer =
    let srv {.cursor.} = TcpServer(
      fd:       SocketHandle(-1),
      loop:     loop,
      ownsLoop: false,
      onAccept: onAccept,
      onData:   onData,
      onClose:  onClose,
      connPool: @[],
      fdConn:   newSeq[Connection](256),
      fdConnCount: 0,
      sharedCb: nil,
      unixPath: "",
      maxConnections: 0,
    )
    # Create one shared callback for all connections — no closure allocation per accept
    srv.sharedCb = proc(fd: int, ev: set[EventType]) {.closure.} =
      let conn = srv.fdConnGet(fd)
      if conn == nil: return
      if Error in ev and (conn.tlsState == TlsHandshaking or
                             (Read notin ev and Hup notin ev)):
        conn.close()
        if srv.onClose != nil: srv.onClose(conn)
        srv.releaseConnection(conn)
        return
      if conn.tlsState == TlsHandshaking:
        # Progress the TLS handshake on any I/O; return until it completes.
        if not conn.driveHandshake():
          return
      if Write in ev:
        if conn.sendFileFd >= 0:
          if conn.continueSendFile():
            if conn.state == Connected:
              conn.loop.modify(fd, {Read})
              conn.handleClientRead(srv.onData, srv.onClose)
        elif conn.flushWriteBuffer():
          if conn.closeAfterFlush:
            if conn.gracefulCloseAfterFlush and conn.state == Connected:
              conn.finCloseNow()
            else:
              conn.close()
            if srv.onClose != nil: srv.onClose(conn)
            srv.releaseConnection(conn)
            return
          if conn.state == Connected:
            conn.loop.modify(fd, {Read})
            if conn.onWritable != nil:
              conn.onWritable(conn)
      if conn.sendFileFd < 0:
        # No zero-copy file pump in flight — reads must not interleave with it.
        if Read in ev or Hup in ev:
          conn.handleClientRead(srv.onData, srv.onClose)
      if (Error in ev or Hup in ev) and conn.state == Connected:
        conn.close()
        if srv.onClose != nil: srv.onClose(conn)
      if conn.state == Closed:
        srv.releaseConnection(conn)
    srv

  # ── Client connect ───────────────────────────────────────────────────────────

  proc connect*(loop: Loop, address: string, port: int,
                onConnect: proc(conn: Connection) {.closure.},
                onData: OnData,
                onClose: OnClose = nil,
                onError: OnError = nil) =
    ## Non-blocking TCP connect. DNS resolution is performed asynchronously on
    ## the loop (see net/dns), so a slow resolver never blocks the event loop.
    ## When a host resolves to multiple addresses they are tried in order —
    ## if one is unreachable the next is attempted before `onError` fires.
    ## `onError` reports DNS / socket() / connect() failures; when nil these are
    ## dropped silently (matching the existing non-blocking connect failure path).
    resolveAddr(loop, address, port, SOCK_STREAM,
      proc(addrs: seq[Sockaddr_storage]; err: string) =
        if err.len > 0:
          if onError != nil:
            onError(err)
          return
        if addrs.len == 0:
          if onError != nil:
            onError("connect: no addresses resolved for " & address)
          return

        var tryIdx = 0
        var connTimer: TimerId = TimerId(0)
        proc attemptNext() {.closure.} =
          if connTimer != TimerId(0):
            loop.cancelTimer(connTimer)
            connTimer = TimerId(0)
          if tryIdx >= addrs.len:
            if onError != nil:
              onError("connect() failed on all resolved addresses for " & address)
            return
          let addrBuf = addrs[tryIdx]
          inc tryIdx

          let fd = socket(cast[ptr Sockaddr](addr addrBuf).sa_family.cint,
                          SOCK_STREAM, 0)
          if fd.cint < 0:
            if onError != nil:
              onError("socket() failed")
            return

          setNonBlocking(fd)
          setTcpNoDelay(fd)

          let conn = Connection(
            fd:        fd,
            loop:      loop,
            state:     Connecting,
            readBuf:   acquireBuf(loop),
            readBufLen: DefaultBufSize,
            sendFileFd: -1,
          )

          let sLen = getSockLen(addr addrBuf)
          let ret = connect(fd, cast[ptr Sockaddr](addr addrBuf), sLen)
          if ret < 0 and not sockInProgress():
            conn.closeAndRelease()
            attemptNext()
            return

          if ret == 0:
            conn.state = Connected
            conn.loop.register(fd.int, {Read}) do (rfd: int, ev: set[EventType]):
              if Error in ev and (conn.tlsState == TlsHandshaking or
                                     (Read notin ev and Hup notin ev)):
                conn.closeAndRelease()
                if onClose != nil: onClose(conn)
                return
              if conn.tlsState == TlsHandshaking:
                if not conn.driveHandshake():
                  return
              if Write in ev:
                if conn.sendFileFd >= 0:
                  # Keep pumping an in-flight sendfile until it drains.
                  if conn.continueSendFile() and conn.state == Connected:
                    conn.loop.modify(rfd, {Read})
                elif conn.flushWriteBuffer():
                  if conn.closeAfterFlush:
                    conn.closeAndRelease()
                    if onClose != nil: onClose(conn)
                    return
                  if conn.state == Connected:
                    conn.loop.modify(rfd, {Read})
              if Read in ev or Hup in ev:
                if conn.sendFileFd < 0:
                  conn.handleClientRead(onData, onClose)
              if (Error in ev or Hup in ev) and conn.state == Connected:
                conn.closeAndRelease()
                if onClose != nil: onClose(conn)
            onConnect(conn)
            if conn.state == Closed: return
          else:
            conn.loop.register(fd.int, {Write}) do (wfd: int, ev: set[EventType]):
              if connTimer != TimerId(0):
                loop.cancelTimer(connTimer)
                connTimer = TimerId(0)
              conn.loop.unregister(wfd)
              if conn.fd.int != wfd:
                # The watcher fired for a stale event after this connection's fd
                # was closed and the number reused by another socket. Never act
                # on an fd this connection no longer owns.
                return
              # kqueue reports a refused connect as EV_ERROR (mapped to the Error
              # event here) with the errno in the kevent data — SO_ERROR may read
              # 0 on that path, so a refused address must be detected from the
              # event set too (otherwise we misdetect success and never fall
              # back to the next address).
              if Error in ev:
                conn.closeAndRelease()
                attemptNext()
                return
              var err: cint = 0
              var errLen: SockLen = sizeof(err).SockLen
              discard getsockopt(fd, SOL_SOCKET, SO_ERROR, addr err, addr errLen)
              if err != 0:
                conn.closeAndRelease()
                attemptNext()
                return

              conn.state = Connected
              setTcpNoDelay(SocketHandle(wfd))
              conn.loop.register(wfd, {Read}) do (rfd: int, ev: set[EventType]):
                if Error in ev and (conn.tlsState == TlsHandshaking or
                                       (Read notin ev and Hup notin ev)):
                  conn.closeAndRelease()
                  if onClose != nil: onClose(conn)
                  return
                if conn.tlsState == TlsHandshaking:
                  if not conn.driveHandshake():
                    return
                if Write in ev:
                  if conn.sendFileFd >= 0:
                    # Keep pumping an in-flight sendfile until it drains.
                    if conn.continueSendFile() and conn.state == Connected:
                      conn.loop.modify(rfd, {Read})
                  elif conn.flushWriteBuffer():
                    if conn.closeAfterFlush:
                      conn.closeAndRelease()
                      if onClose != nil: onClose(conn)
                      return
                    if conn.state == Connected:
                      conn.loop.modify(rfd, {Read})
                if Read in ev or Hup in ev:
                  if conn.sendFileFd < 0:
                    conn.handleClientRead(onData, onClose)
                if (Error in ev or Hup in ev) and conn.state == Connected:
                  conn.closeAndRelease()
                  if onClose != nil: onClose(conn)
              onConnect(conn)
              if conn.state == Closed: return
            # The connect may never complete (no writable event on some platforms);
            # fall back to the next address after a timeout instead of hanging.
            connTimer = loop.addTimer(ConnectTimeoutMs) do (id: int):
              conn.closeAndRelease()
              attemptNext()
        attemptNext()
    )

  # ── Client connect — Happy Eyeballs (RFC 6555) ─────────────────────────────

  proc connectHe*(loop: Loop, address: string, port: int,
                  onConnect: proc(conn: Connection) {.closure.},
                  onData: OnData,
                  onClose: OnClose = nil,
                  onError: OnError = nil) =
    ## Non-blocking TCP connect with Happy Eyeballs (RFC 6555): both address
    ## families are resolved, the first attempt starts immediately and further
    ## addresses join every ConnectionAttemptDelayMs while earlier attempts are
    ## still connecting. The first successful connect wins.
    resolveAddrBoth(loop, address, port,
      proc(addrs: seq[Sockaddr_storage]; err: string) =
        if err.len > 0:
          if onError != nil:
            onError(err)
          return
        if addrs.len == 0:
          if onError != nil:
            onError("connect: no addresses resolved for " & address)
          return

        let he = HeState(
          loop: loop, host: address, addrs: addrs,
          onConnect: onConnect, onError: onError,
        )

        proc failAll() {.closure.} =
          if he.finished: return
          he.finished = true
          if he.staggerTimer != TimerId(0):
            loop.cancelTimer(he.staggerTimer)
            he.staggerTimer = TimerId(0)
          if onError != nil:
            onError("connect() failed on all resolved addresses for " & address)

        proc attemptDead(a: HeAttempt) {.closure.} =
          if a.dead: return
          a.dead = true
          if a.timer != TimerId(0):
            loop.cancelTimer(a.timer)
            a.timer = TimerId(0)
          if he.finished: return
          if he.nextIdx >= he.addrs.len:
            for o in he.attempts:
              if not o.dead: return
            failAll()

        proc reportSuccess(a: HeAttempt): bool {.closure.} =
          if he.finished:
            a.dead = true
            if a.timer != TimerId(0):
              loop.cancelTimer(a.timer)
              a.timer = TimerId(0)
            return false
          he.finished = true
          if he.staggerTimer != TimerId(0):
            loop.cancelTimer(he.staggerTimer)
            he.staggerTimer = TimerId(0)
          for o in he.attempts:
            if o != a and not o.dead:
              o.dead = true
              if o.timer != TimerId(0):
                loop.cancelTimer(o.timer)
                o.timer = TimerId(0)
              if o.conn != nil:
                o.conn.closeAndRelease()
                o.conn = nil
          a.dead = true
          if a.timer != TimerId(0):
            loop.cancelTimer(a.timer)
            a.timer = TimerId(0)
          return true

        proc armTimeout(a: HeAttempt) {.closure.} =
          a.timer = loop.addTimer(ConnectTimeoutMs) do (id: int):
            a.timer = TimerId(0)
            if a.dead or he.finished: return
            if a.conn != nil:
              a.conn.closeAndRelease()
              a.conn = nil
            attemptDead(a)

        proc startOne(idx: int) {.closure.} =
          let addrBuf = he.addrs[idx]
          let a = HeAttempt(idx: idx)
          he.attempts.add(a)

          let fd = socket(cast[ptr Sockaddr](addr addrBuf).sa_family.cint,
                          SOCK_STREAM, 0)
          if fd.cint < 0:
            attemptDead(a)
            return

          setNonBlocking(fd)
          setTcpNoDelay(fd)

          let conn = Connection(
            fd:        fd,
            loop:      loop,
            state:     Connecting,
            readBuf:   acquireBuf(loop),
            readBufLen: DefaultBufSize,
            sendFileFd: -1,
          )

          let sLen = getSockLen(addr addrBuf)
          let ret = connect(fd, cast[ptr Sockaddr](addr addrBuf), sLen)
          if ret < 0 and not sockInProgress():
            conn.closeAndRelease()
            attemptDead(a)
            return

          a.conn = conn

          if ret == 0:
            if reportSuccess(a):
              conn.state = Connected
              conn.loop.register(fd.int, {Read}) do (rfd: int, ev: set[EventType]):
                if Error in ev and (conn.tlsState == TlsHandshaking or
                                       (Read notin ev and Hup notin ev)):
                  conn.closeAndRelease()
                  if onClose != nil: onClose(conn)
                  return
                if conn.tlsState == TlsHandshaking:
                  if not conn.driveHandshake():
                    return
                if Write in ev:
                  if conn.sendFileFd >= 0:
                    # Keep pumping an in-flight sendfile until it drains.
                    if conn.continueSendFile() and conn.state == Connected:
                      conn.loop.modify(rfd, {Read})
                  elif conn.flushWriteBuffer():
                    if conn.closeAfterFlush:
                      conn.closeAndRelease()
                      if onClose != nil: onClose(conn)
                      return
                    if conn.state == Connected:
                      conn.loop.modify(rfd, {Read})
                if Read in ev or Hup in ev:
                  if conn.sendFileFd < 0:
                    conn.handleClientRead(onData, onClose)
                if (Error in ev or Hup in ev) and conn.state == Connected:
                  conn.closeAndRelease()
                  if onClose != nil: onClose(conn)
              onConnect(conn)
              if conn.state == Closed: return
            else:
              conn.closeAndRelease()
            return

          conn.loop.register(fd.int, {Write}) do (wfd: int, ev: set[EventType]):
            conn.loop.unregister(wfd)
            if conn.fd.int != wfd:
              return
            if Error in ev:
              conn.closeAndRelease()
              attemptDead(a)
              return
            var err: cint = 0
            var errLen: SockLen = sizeof(err).SockLen
            discard getsockopt(fd, SOL_SOCKET, SO_ERROR, addr err, addr errLen)
            if err != 0:
              conn.closeAndRelease()
              attemptDead(a)
              return

            if reportSuccess(a):
              conn.state = Connected
              setTcpNoDelay(SocketHandle(wfd))
              conn.loop.register(wfd, {Read}) do (rfd: int, ev: set[EventType]):
                if Error in ev and (conn.tlsState == TlsHandshaking or
                                       (Read notin ev and Hup notin ev)):
                  conn.closeAndRelease()
                  if onClose != nil: onClose(conn)
                  return
                if conn.tlsState == TlsHandshaking:
                  if not conn.driveHandshake():
                    return
                if Write in ev:
                  if conn.sendFileFd >= 0:
                    # Keep pumping an in-flight sendfile until it drains.
                    if conn.continueSendFile() and conn.state == Connected:
                      conn.loop.modify(rfd, {Read})
                  elif conn.flushWriteBuffer():
                    if conn.closeAfterFlush:
                      conn.closeAndRelease()
                      if onClose != nil: onClose(conn)
                      return
                    if conn.state == Connected:
                      conn.loop.modify(rfd, {Read})
                if Read in ev or Hup in ev:
                  if conn.sendFileFd < 0:
                    conn.handleClientRead(onData, onClose)
                if (Error in ev or Hup in ev) and conn.state == Connected:
                  conn.closeAndRelease()
                  if onClose != nil: onClose(conn)
              onConnect(conn)
              if conn.state == Closed: return
            else:
              conn.closeAndRelease()
          armTimeout(a)

        proc armStagger() {.closure.} =
          he.staggerTimer = loop.addTimer(ConnectionAttemptDelayMs) do (id: int):
            he.staggerTimer = TimerId(0)
            if he.finished: return
            if he.nextIdx < he.addrs.len:
              let i = he.nextIdx
              inc he.nextIdx
              startOne(i)
              if he.nextIdx < he.addrs.len:
                armStagger()

        he.nextIdx = 1
        startOne(0)
        if not he.finished and he.nextIdx < he.addrs.len:
          armStagger()
    )

  when not defined(windows):
    proc connectUnix*(loop: Loop; path: string;
                      onConnect: proc(conn: Connection) {.closure.};
                      onData: OnData;
                      onClose: OnClose = nil) =
      let fd = socket(AF_UNIX.cint, SOCK_STREAM, 0)
      if fd.cint < 0:
        raise newException(NetError, "socket(AF_UNIX) failed")

      setNonBlocking(fd)

      let conn = Connection(
        fd:        fd,
        loop:      loop,
        state:     Connecting,
        readBuf:   acquireBuf(loop),
        readBufLen: DefaultBufSize,
        sendFileFd: -1,
      )

      var sockAddr: Sockaddr_un
      sockAddr.sun_family = AF_UNIX.uint8
      let pathLen = path.len
      if pathLen > UNIX_PATH_MAX:
        conn.closeAndRelease()
        raise newException(NetError,
          "Unix socket path \"" & path & "\" exceeds max length (" & $UNIX_PATH_MAX & ")")
      copyMem(addr sockAddr.sun_path[0], path.cstring, pathLen + 1)
      let sLen = (sizeof(sockAddr.sun_family) + pathLen + 1).SockLen

      let ret = connect(fd, cast[ptr Sockaddr](addr sockAddr), sLen)
      if ret < 0 and not sockInProgress():
        conn.closeAndRelease()
        raise newException(NetError, "connect(AF_UNIX) failed for " & path)

      if ret == 0:
        conn.state = Connected
        conn.loop.register(fd.int, {Read}) do (rfd: int, ev: set[EventType]):
          if Error in ev and (conn.tlsState == TlsHandshaking or
                                 (Read notin ev and Hup notin ev)):
            conn.closeAndRelease()
            if onClose != nil: onClose(conn)
            return
          if conn.tlsState == TlsHandshaking:
            if not conn.driveHandshake():
              return
          if Write in ev:
            if conn.sendFileFd >= 0:
              if conn.continueSendFile() and conn.state == Connected:
                conn.loop.modify(rfd, {Read})
            elif conn.flushWriteBuffer():
              if conn.closeAfterFlush:
                conn.closeAndRelease()
                if onClose != nil: onClose(conn)
                return
              if conn.state == Connected:
                conn.loop.modify(rfd, {Read})
          if Read in ev or Hup in ev:
            if conn.sendFileFd < 0:
              conn.handleClientRead(onData, onClose)
          if (Error in ev or Hup in ev) and conn.state == Connected:
            conn.closeAndRelease()
            if onClose != nil: onClose(conn)
        onConnect(conn)
        if conn.state == Closed: return
      else:
        conn.loop.register(fd.int, {Write}) do (wfd: int, ev: set[EventType]):
          conn.loop.unregister(wfd)
          var err: cint = 0
          var errLen: SockLen = sizeof(err).SockLen
          discard getsockopt(fd, SOL_SOCKET, SO_ERROR, addr err, addr errLen)
          if err != 0:
            conn.closeAndRelease()
            return

          conn.state = Connected
          conn.loop.register(wfd, {Read}) do (rfd: int, ev: set[EventType]):
            if Error in ev and (conn.tlsState == TlsHandshaking or
                                   (Read notin ev and Hup notin ev)):
              conn.closeAndRelease()
              if onClose != nil: onClose(conn)
              return
            if conn.tlsState == TlsHandshaking:
              if not conn.driveHandshake():
                return
            if Write in ev:
              if conn.sendFileFd >= 0:
                if conn.continueSendFile() and conn.state == Connected:
                  conn.loop.modify(rfd, {Read})
              elif conn.flushWriteBuffer():
                if conn.closeAfterFlush:
                  conn.closeAndRelease()
                  if onClose != nil: onClose(conn)
                  return
                if conn.state == Connected:
                  conn.loop.modify(rfd, {Read})
            if Read in ev or Hup in ev:
              if conn.sendFileFd < 0:
                conn.handleClientRead(onData, onClose)
            if (Error in ev or Hup in ev) and conn.state == Connected:
              conn.closeAndRelease()
              if onClose != nil: onClose(conn)
          onConnect(conn)
          if conn.state == Closed: return

# ── Owned-loop overloads (no Loop param) ──────────────────────────────────────
#
# Each creates a private loop, marks the handle as its owner, and ties the
# loop lifetime to the handle: `close` frees the loop (stopping it first when
# called from a callback), `run` blocks and frees the loop on exit.

proc newTcpServer*(onData: OnData,
                   onAccept: OnAccept = nil,
                   onClose: OnClose = nil): TcpServer =
  ## Create a TCP server with its own internal event loop.
  ## `run`/`start` drive it; `close`/`stop` free it.
  ## Use `getLoop` to share the loop with other subsystems.
  let loop = newLoop()
  result = newTcpServer(loop, onData, onAccept, onClose)
  result.ownsLoop = true

proc getLoop*(server: TcpServer): Loop {.inline.} =
  ## The event loop driving this server (owned or borrowed).
  server.loop

proc getLoop*(conn: Connection): Loop {.inline.} =
  ## The event loop driving this connection (owned or borrowed).
  conn.loop

proc run*(server: TcpServer) =
  ## Block serving until `stop`/`close`. When the server owns its loop,
  ## the server is closed and the loop freed on exit.
  server.loop.run()
  if server.ownsLoop and server.loop != nil and not server.loop.closed:
    server.close()

proc run*(conn: Connection) =
  ## Block driving the connection's loop until `stop`/`close`.
  ## When the connection owns its loop, the loop is freed on exit.
  conn.loop.run()
  if conn.ownsLoop and conn.loop != nil and not conn.loop.closed:
    conn.close()

proc stop*(server: TcpServer) {.inline.} =
  ## Stop the server (use from a callback). Frees an owned loop
  ## via `close` semantics once `run` returns.
  server.close()

proc stop*(conn: Connection) {.inline.} =
  ## Stop the connection (use from a callback).
  conn.close()

proc start*(server: TcpServer, address: string, port: int) =
  ## Shorthand: `listen(address, port)` then `run()` (blocking).
  server.listen(address, port)
  server.run()

when not defined(windows):
  proc startUnix*(server: TcpServer, path: string; mode: int = 0o660) =
    ## Shorthand: `listenUnix(path)` then `run()` (blocking).
    server.listenUnix(path, mode)
    server.run()

proc connect*(address: string, port: int,
              onConnect: proc(conn: Connection) {.closure.},
              onData: OnData,
              onClose: OnClose = nil,
              onError: OnError = nil) =
  ## Blocking TCP connect with an internal event loop. Returns after the
  ## connection closes (or the connect fails); the loop is freed on exit.
  ## For concurrent clients sharing one loop, use the `loop`-taking
  ## overload with an explicit loop instead.
  let loop = newLoop()
  var syncFailed = false
  var syncErr = ""
  var owned: Connection = nil
  loop.connect(address, port,
    onConnect = proc(conn: Connection) =
      conn.ownsLoop = true
      owned = conn
      onConnect(conn),
    onData = onData,
    onClose = onClose,
    onError = proc(err: string) =
      if loop.isRunning():
        if onError != nil: onError(err)
        loop.stop()
      else:
        syncFailed = true
        syncErr = err)
  if syncFailed:
    loop.close()
    if onError != nil: onError(syncErr)
    return
  loop.run()
  if not loop.closed:
    if owned != nil and owned.state != Closed:
      owned.ownsLoop = false
      owned.close()
    loop.close()

proc connectHe*(address: string, port: int,
                onConnect: proc(conn: Connection) {.closure.},
                onData: OnData,
                onClose: OnClose = nil,
                onError: OnError = nil) =
  ## Blocking Happy-Eyeballs connect (RFC 6555) with an internal loop.
  ## See `connect` for lifetime semantics.
  let loop = newLoop()
  var syncFailed = false
  var syncErr = ""
  var ownedHe: Connection = nil
  loop.connectHe(address, port,
    onConnect = proc(conn: Connection) =
      conn.ownsLoop = true
      ownedHe = conn
      onConnect(conn),
    onData = onData,
    onClose = onClose,
    onError = proc(err: string) =
      if loop.isRunning():
        if onError != nil: onError(err)
        loop.stop()
      else:
        syncFailed = true
        syncErr = err)
  if syncFailed:
    loop.close()
    if onError != nil: onError(syncErr)
    return
  loop.run()
  if not loop.closed:
    if ownedHe != nil and ownedHe.state != Closed:
      ownedHe.ownsLoop = false
      ownedHe.close()
    loop.close()

when not defined(windows):
  proc connectUnix*(path: string,
                    onConnect: proc(conn: Connection) {.closure.},
                    onData: OnData,
                    onClose: OnClose = nil) =
    ## Blocking Unix-socket connect with an internal event loop.
    ## See `connect` for lifetime semantics.
    let loop = newLoop()
    var ownedUx: Connection = nil
    loop.connectUnix(path,
      onConnect = proc(conn: Connection) =
        conn.ownsLoop = true
        ownedUx = conn
        onConnect(conn),
      onData = onData,
      onClose = onClose)
    loop.run()
    if not loop.closed:
      if ownedUx != nil and ownedUx.state != Closed:
        ownedUx.ownsLoop = false
        ownedUx.close()
      loop.close()

# ── Async TCP (awaitable) ──────────────────────────────────────────────────────
#
# Same transport as above, `{.async.}`/`await`-friendly: `AsyncStream` owns an
# inbound byte queue fed by powpow's `onData`; `recv*` procs await bytes
# without blocking the loop, `send` hands bytes to powpow's (buffered) write
# path. Servers accept via `serve` + per-connection handler.
#
# Lives here (not in `powpow/asyncio`) so sync + async TCP share one module
# and one `Connection` lifecycle; `powpow/asyncio` re-exports the async
# names. Only asyncio leaf modules are used (`futures` for `Future`,
# `asyncmacro` for `{.async.}`/`await`, `eventloop` for the default loop) —
# never anything asyncdispatch-dependent, so there is no import cycle (none
# of those modules imports `net/tcp`).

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

proc newAsyncServerWith(lp: Loop,
    handler: proc(s: AsyncStream): Future[void] {.closure.}):
    tuple[srv: AsyncServer, tcpSrv: TcpServer] =
  ## Shared construction for `serve`/`serveSharedFd`: wires per-connection
  ## dispatch through `conn.data` (see `serve`). Returns both halves so the
  ## caller can bind the listener its own way.
  let srv = AsyncServer(loop: lp, streams: @[])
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
  (srv, tcpSrv)

proc serve*(address: string, port: int,
    handler: proc(s: AsyncStream): Future[void] {.closure.},
    loop: Loop = nil): AsyncServer =
  ## Listen and invoke `handler` per connection (via `asyncCheck`-style hold).
  let lp = resolveLoop(loop)
  let (srv, tcpSrv) = newAsyncServerWith(lp, handler)
  tcpSrv.listen(address, port)
  srv.server = tcpSrv
  result = srv

when not iouEnabled:
  proc serveSharedFd*(listenFd: int,
      handler: proc(s: AsyncStream): Future[void] {.closure.},
      loop: Loop = nil): AsyncServer =
    ## Serve on an already-bound listen socket shared with other loops/threads
    ## (see `createListenSocket` + `adoptListenFd`): every worker adopts the
    ## same fd and whichever accepts first wins. Ownership stays with the
    ## caller — closing the server does not close the shared fd.
    ## Readiness backends only (no io_uring `adoptListenFd`).
    let lp = resolveLoop(loop)
    let (srv, tcpSrv) = newAsyncServerWith(lp, handler)
    tcpSrv.adoptListenFd(cast[SocketHandle](listenFd))
    srv.server = tcpSrv
    result = srv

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
