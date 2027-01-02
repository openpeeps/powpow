# A high-performance, event notification library for Nim.
#
# (c) 2026 George Lemon | MIT License
#          Made by Humans from OpenPeeps
#          https://github.com/openpeeps/powpow

## RFC 6455 WebSocket server.
##
## Two modes of operation:
##
## 1. Standalone — dedicated WebSocket server on its own TCP port:
##
##   ```nim
##   let loop = newLoop()
##   let wss = newWsServer(loop)
##   wss.onOpen do (ws: WsConnection):
##     echo "client connected"
##   wss.onMessage do (ws: WsConnection, kind: WsFrameKind, data: openArray[byte]):
##     ws.sendText("echo: " & cast[string](@data))
##   wss.listen("0.0.0.0", 9001)
##   loop.run()
##   ```
##
## 2. Upgraded from HttpServer — route handler performs the handshake:
##
##   ```nim
##   server.get("/ws") do (req: HttpRequest, res: Response):
##     websocketUpgrade(res, req, onOpen, onMessage, onClose)
##   ```
##
## 3. RFC 8441 extended CONNECT over HTTP/2 (`acceptWsH2` on the server,
##    `connectWsH2` on the client): RFC 6455 frames ride one H2 stream.

import std/httpcore except HttpMethod
import std/[base64, tables, strutils, random]
import pkg/checksums/sha1
import pkg/archive/[flate, io]
when defined(threads):
  import std/threads

import ../net/tcp
import ../net/common
import ../net/tls
import ../loop
import ../types
import ../proto/http
import ../proto/httpserver
import ./http2conn
import ./http2client
import ./http2
import ./hpack

# ── Constants ────────────────────────────────────────────────────────────────

const
  wsGuid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
  MaxControlPayload = 125       ## Max payload for control frames (RFC 6455 §5.5)
  DefaultWsBufSize  = 65536    ## Initial frame parser buffer
  DefaultMaxFrameSize* = 10 * 1024 * 1024  ## Default max WebSocket frame size (10 MB)
  WsHardMaxFrameSize = 512 * 1024 * 1024  ## Absolute allocation cap: applied even
    ## when maxFrameSize == 0, so a hostile 64-bit frame length can never drive an
    ## unbounded newSeq (OOM / negative-length allocation) or an unbounded
    ## fragmented-message assembly.

# ── Types ────────────────────────────────────────────────────────────────────

type
  WsFrameKind* = enum
    ## WebSocket frame opcodes.
    wsContinuation = 0x0
    wsText         = 0x1
    wsBinary       = 0x2
    wsClose        = 0x8
    wsPing         = 0x9
    wsPong         = 0xA

  WsTransportKind* = enum
    wstTcp        ## RFC 6455 over a TCP (or TLS) Connection
    wstH2         ## RFC 8441 extended CONNECT over one HTTP/2 stream

  WsConnection* = ref object of RootObj
    ## A WebSocket connection. Wraps a TCP connection (or, for wstH2, one
    ## HTTP/2 stream) with frame parsing, fragmentation reassembly, and
    ## control frame handling.
    conn*:       Connection       ## Underlying TCP connection (wstTcp)
    transport*:  WsTransportKind  ## wstTcp or wstH2 (RFC 8441)
    wsLoop*:     Loop             ## owning loop (wstH2; wstTcp uses conn.loop)
    h2*:         H2Conn           ## HTTP/2 connection (wstH2)
    h2StreamId*: int32            ## the tunnelled stream id (wstH2)
    h2Res*:      H2Response       ## server-side stream response (wstH2)
    h2Client*:   H2ClientConn     ## client-side connection owner (wstH2)
    h2Closed*:   bool             ## wstH2: no further frames may be sent
    parser:      WsFrameParser    ## Incremental frame parser
    onMessage*:  WsMessageCb
    onClose*:    WsCloseCb
    onError*:    WsErrorCb
    onOpen*:     WsOpenCb
    maxFrameSize*: int
    # Fragmentation reassembly
    assembling:  bool
    fragOpcode:  int
    assembleBuf: seq[byte]
    fragCompressed: bool     ## assembling message arrived with RSV1 (deflate)
    # permessage-deflate (RFC 7692, no-context-takeover only both directions —
    # each message is one stateless one-shot; context takeover is refused).
    offerDeflate: bool       ## client: offer deflate in the upgrade request
    permessageDeflate*: bool ## negotiated: compress/decompress data messages
    # Post-upgrade idle/read timeout (0 = disabled). Bumped on every parsed
    # frame; a sweep/one-shot timer closes the connection if no frame arrives
    # within `idleTimeoutMs` — an upgraded but silent client must not hold the
    # connection + fd forever.
    lastActive: int64
    idleTimer:  TimerId
    idleTimeoutMs: int
    # Client mode (RFC 6455 §5.1): clients mask outgoing frames and accept
    # unmasked incoming frames; servers are the opposite.
    clientMode: bool
    sendMask: array[4, uint8]     ## Per-connection mask key for client frames
    clientKey: string             ## Sec-WebSocket-Key sent in the handshake
    expectedAccept: string        ## Expected Sec-WebSocket-Accept response
    handshakeBuf: seq[byte]       ## Buffered handshake response bytes
    handshakeDone: bool           ## True once the 101 upgrade completed
    handshakeTimer: TimerId
    # Client-side extras (populated by connectWs / upgradeToWs)
    offeredProtocols: seq[string] ## Subprotocols offered in our upgrade request
    negotiatedProtocol: string    ## Subprotocol the server selected ("" = none)
    pingTimer: TimerId            ## Repeating client keepalive-ping interval
    pingIntervalMs: int           ## 0 disables client-initiated pings
    closeNotified: bool           ## onClose fired once per session (either side)

  WsError* = object of CatchableError
    ## Raised by client-side helpers on invalid input (e.g. parseWsUrl).

  WsDeflateError* = object of CatchableError
    ## Compressed payload corrupt (connection fails with 1002).

  WsDeflateTooLarge* = object of WsDeflateError
    ## Decompressed payload over the size cap (connection fails with 1009).

  WsMessageCb* = proc(ws: WsConnection, kind: WsFrameKind,
                       data: openArray[byte]) {.closure.}
  WsCloseCb*   = proc(ws: WsConnection, code: int,
                       reason: string) {.closure.}
  WsErrorCb*   = proc(ws: WsConnection, err: string) {.closure.}
  WsOpenCb*    = proc(ws: WsConnection) {.closure.}

  # Frame parser state machine
  WsParsePhase = enum
    WsPhaseHeader       ## Reading the 2-byte frame header
    WsPhaseLength16     ## Reading 16-bit extended length
    WsPhaseLength64     ## Reading 64-bit extended length
    WsPhaseMask         ## Reading 4-byte mask key
    WsPhasePayload      ## Reading payload bytes
    WsPhaseReady        ## Complete frame available

  WsFrameParser = ref object
    phase:       WsParsePhase
    # Parsed fields from the current frame
    fin:         bool
    rsv1:        bool
    opcode:      int
    masked:      bool
    payloadLen:  uint64
    maskKey:     array[4, uint8]
    maskIdx:     int            # bytes read so far for mask key
    lengthBuf:   array[8, uint8]
    lengthIdx:   int            # bytes read so far for extended length
    # Payload accumulation
    payload:     seq[byte]
    payloadOff:  int            # bytes consumed so far

  WsServer* = ref object
    ## Standalone WebSocket server.
    tcpServer: TcpServer
    loop:      Loop
    ownsLoop*: bool
    conns:     Table[int, WsConnection]  ## fd → connection
    wsPool:    seq[WsConnection]         ## idle connections recycled across upgrades
    maxFrameSize*: int
    handshakeSessions: Table[int, HttpParser]  ## fd → pre-upgrade HTTP parser
    handshakeTimers:   Table[int, TimerId]     ## fd → handshake timeout timer
    handshakeTimeoutMs*: int
      ## Close connections that never complete the HTTP→WebSocket handshake
      ## within this many ms (0 = disabled). Prevents handshake-stall DoS.
    idleTimeoutMs*: int
      ## Close upgraded connections that send no frames within this many ms
      ## (0 = disabled). Prevents post-upgrade idle connections from holding a
      ## connection + fd forever.
    pingIntervalMs*: int
      ## Send a ping to every upgraded connection on this interval (0 =
      ## disabled). Keeps NAT mappings alive and surfaces dead peers.
    permessageDeflate*: bool
      ## Accept RFC 7692 permessage-deflate (no-context-takeover only) when
      ## the client offers it. Negotiated sessions compress data messages.
    maxHandshakeSessions*: int
      ## Hard cap on in-flight handshake sessions (0 = unlimited).
    # User callbacks (applied to all connections)
    defaultOpen:    WsOpenCb
    defaultMessage: WsMessageCb
    defaultClose:   WsCloseCb
    defaultError:   WsErrorCb

# ── Frame parser ─────────────────────────────────────────────────────────────

proc newWsFrameParser(): WsFrameParser {.inline.} =
  WsFrameParser(
    phase: WsPhaseHeader,
    payload: newSeq[byte](DefaultWsBufSize),
  )

proc reset*(p: WsFrameParser) =
  ## Reset the parser for the next frame.
  p.phase = WsPhaseHeader
  p.fin = false
  p.rsv1 = false
  p.opcode = 0
  p.masked = false
  p.payloadLen = 0
  p.maskIdx = 0
  p.lengthIdx = 0
  p.payloadOff = 0

# ── permessage-deflate (RFC 7692, no-context-takeover only) ───────────────────

const WsDeflateTail = [0x00'u8, 0x00, 0xFF, 0xFF, 0x01, 0x00, 0x00, 0xFF, 0xFF]
  ## Suffix appended before inflate: the stripped sync-flush marker (empty
  ## stored block, BFINAL=0) plus a final empty stored block (BFINAL=1) so the
  ## stock one-shot `inflateInto` — which loops until BFINAL — terminates.

var wsDeflStrm {.threadvar.}: DeflateStream
  ## Deflate tables allocated once per thread, reused across messages.
var wsDeflOut {.threadvar.}: Output
  ## Reusable compressed-output buffer (reset per message).

proc wsDeflate*(data: openArray[byte]): string =
  ## Compress one message with the stateful fixed-Huffman stream: a single
  ## non-final content block (no 32 KB split — one block can reference the
  ## whole window) closed by `finishDeflate`'s empty final block. Byte 0
  ## therefore always carries BFINAL=0, which is exactly the non-final
  ## prefix the receiver's `WsDeflateTail` suffix completes — no bit
  ## flipping, no tail math, any message size. Thread-local reuse: no
  ## steady-state allocations.
  if wsDeflOut == nil:
    wsDeflOut = newOutput(data.len + 16)
  else:
    reset(wsDeflOut)
  if not deflateTablesReady(wsDeflStrm):
    openDeflateStream(wsDeflStrm, wsDeflOut)
  else:
    resetDeflateStream(wsDeflStrm, wsDeflOut)
  if data.len > 0:
    writeDeflate(wsDeflStrm, data)
  finishDeflate(wsDeflStrm)
  take(wsDeflOut)

proc wsDeflate*(data: string): string =
  ## String convenience overload.
  if data.len == 0:
    wsDeflate([])
  else:
    wsDeflate(data.toOpenArrayByte(0, data.high))

proc wsInflate*(data: openArray[byte], maxSize: int): string =
  ## Decompress one permessage-deflate payload, capped at `maxSize` bytes.
  ## Raises WsDeflateError when corrupt or over the cap (caller fails the
  ## connection — 1002 for corrupt, 1009 for oversize).
  if data.len == 0:
    # An empty compressed payload is never valid: even an empty message
    # compresses to a 2-byte block. Treat as corrupt, not as empty.
    raise newException(WsDeflateError, "empty deflate payload")
  var s = newString(data.len + WsDeflateTail.len)
  copyMem(addr s[0], unsafeAddr data[0], data.len)
  for i, b in WsDeflateTail:
    s[data.len + i] = char(b)
  # Bounded inflate: stream decoded output through a callback sink that
  # aborts the moment the cap is exceeded, so a zip-bomb payload never
  # materializes more than `maxSize` bytes (plus one 64 KiB sink stage)
  # instead of inflating to completion and checking afterwards.
  if maxSize < 0:
    raise newException(WsDeflateTooLarge,
      "decompressed message exceeds limit")
  type InflateSink = ref object
    buf: string
    total: int
  let sink = InflateSink(buf: "", total: 0)
  let dst = newPipeOutput(proc(p: pointer; n: int) {.closure.} =
    if n > 0:
      if sink.total + n > maxSize:
        raise newException(WsDeflateTooLarge,
          "decompressed message exceeds limit")
      let off = sink.buf.len
      sink.buf.setLen(off + n)
      copyMem(addr sink.buf[off], p, n)
      sink.total += n)
  try:
    inflateInto(openInputString(s), dst)
    flushSink(dst)
  except WsDeflateTooLarge:
    raise
  except FlateError as e:
    raise newException(WsDeflateError, "deflate corrupt: " & e.msg)
  result = sink.buf

proc wsInflate*(data: string, maxSize: int): string =
  ## String convenience overload.
  if data.len == 0:
    wsInflate([], maxSize)
  else:
    wsInflate(data.toOpenArrayByte(0, data.high), maxSize)

func parseDeflateOffer*(extHeader: string): bool =
  ## True when `extHeader` (Sec-WebSocket-Extensions value) offers
  ## permessage-deflate with *both* client_no_context_takeover and
  ## server_no_context_takeover. Anything else using the extension name —
  ## window-bits params, context takeover — is refused (returns false):
  ## this endpoint only does stateless one-shots.
  for ext in extHeader.split(','):
    let parts = ext.split(';')
    if parts.len == 0: continue
    if parts[0].strip().toLowerAscii() != "permessage-deflate": continue
    var clientNoTakeover = false
    var serverNoTakeover = false
    for i in 1 ..< parts.len:
      let kv = parts[i].split('=', maxsplit = 1)
      let k = kv[0].strip().toLowerAscii()
      if k == "client_no_context_takeover" and kv.len == 1:
        clientNoTakeover = true
      elif k == "server_no_context_takeover" and kv.len == 1:
        serverNoTakeover = true
      elif k in ["client_max_window_bits", "server_max_window_bits"]:
        return false  # window-bits tuning is not supported: refuse deflate
    if clientNoTakeover and serverNoTakeover:
      return true
  false

const WsDeflateAccept = "permessage-deflate; server_no_context_takeover; " &
  "client_no_context_takeover"
  ## What we send back when accepting: the same stateless-only terms.

# ── WS handshake helpers ─────────────────────────────────────────────────────

func computeAcceptKey*(clientKey: string): string =
  ## Compute the Sec-WebSocket-Accept value from the client's key.
  let digest = sha1.secureHash(clientKey & wsGuid)
  let shaArray = cast[array[0..19, uint8]](digest)
  result = base64.encode(shaArray)

proc buildHandshakeResponse*(acceptKey: string,
                               extensions: string = ""): string =
  ## Build the HTTP 101 Switching Protocols response for a WebSocket upgrade.
  result = "HTTP/1.1 101 Switching Protocols\r\n" &
           "Upgrade: websocket\r\n" &
           "Connection: Upgrade\r\n" &
           "Sec-WebSocket-Accept: " & acceptKey & "\r\n"
  if extensions.len > 0:
    result.add("Sec-WebSocket-Extensions: " & extensions & "\r\n")
  result.add("\r\n")

proc sendHandshake*(conn: Connection, clientKey: string,
                    protocol: string = "", extensions: string = "") {.inline.} =
  ## Send the 101 Switching Protocols response. `protocol`, when non-empty,
  ## is echoed back as Sec-WebSocket-Protocol; `extensions`, when non-empty,
  ## as Sec-WebSocket-Extensions (e.g. the accepted permessage-deflate terms).
  var response = buildHandshakeResponse(computeAcceptKey(clientKey), extensions)
  if protocol.len > 0:
    response.insert("Sec-WebSocket-Protocol: " & protocol & "\r\n",
                    response.len - 2)
  discard conn.send(response)

# ── Frame writer ─────────────────────────────────────────────────────────────

proc writeFrame*(conn: Connection, opcode: int, payload: openArray[byte],
                  rsv1 = false) =
  ## Write a single WebSocket frame to the connection. `rsv1` sets the RSV1
  ## bit (RFC 7692: first frame of a compressed message).
  ## Server frames are never masked (RFC 6455 §5.1).
  if conn.state != Connected: return

  var header: array[10, uint8]
  var hlen = 2

  header[0] = uint8(0x80 or (opcode and 0x0F))  # FIN=1 + opcode
  if rsv1:
    header[0] = header[0] or 0x40

  let n = payload.len
  if n < 126:
    header[1] = uint8(n)
    hlen = 2
  elif n <= 0xFFFF:
    header[1] = 126
    header[2] = uint8((n shr 8) and 0xFF)
    header[3] = uint8(n and 0xFF)
    hlen = 4
  else:
    header[1] = 127
    var v = uint64(n)
    for i in 0 ..< 8:
      header[9 - i] = uint8(v and 0xFF)
      v = v shr 8
    hlen = 10

  let hdrPtr = cast[ptr UncheckedArray[byte]](addr header[0])
  if n > 0:
    discard conn.sendv([(hdrPtr, hlen), (cast[ptr UncheckedArray[byte]](unsafeAddr payload[0]), n)])
  else:
    discard conn.send(header.toOpenArray(0, hlen - 1))

proc writeFrameMasked*(conn: Connection, opcode: int, payload: openArray[byte],
                       mask: array[4, uint8], rsv1 = false) =
  ## Write a masked WebSocket frame (for client-to-server; servers don't
  ## mask). `rsv1` sets the RSV1 bit (first frame of a compressed message).
  var header: array[14, uint8]  # max header: 2 + 8 + 4
  var hlen = 2

  header[0] = uint8(0x80 or (opcode and 0x0F))
  if rsv1:
    header[0] = header[0] or 0x40
  header[1] = 0x80  # mask bit

  let n = payload.len
  if n < 126:
    header[1] = header[1] or uint8(n)
    hlen = 2
  elif n <= 0xFFFF:
    header[1] = header[1] or 126
    header[2] = uint8((n shr 8) and 0xFF)
    header[3] = uint8(n and 0xFF)
    hlen = 4
  else:
    header[1] = header[1] or 127
    var v = uint64(n)
    for i in 0 ..< 8:
      header[9 - i] = uint8(v and 0xFF)
      v = v shr 8
    hlen = 10

  for i in 0 ..< 4:
    header[hlen + i] = mask[i]
  hlen += 4

  discard conn.send(header.toOpenArray(0, hlen - 1))
  if n > 0:
    # Mask and send payload
    var masked = newSeq[byte](n)
    for i in 0 ..< n:
      masked[i] = uint8(payload[i]) xor mask[i mod 4]
    discard conn.send(masked)

proc buildWsFrameBytes(opcode: int, payload: openArray[byte],
                       mask: openArray[byte], rsv1 = false): seq[byte] =
  ## Serialise one frame into a fresh buffer (masked iff `mask.len == 4`).
  ## The H2 transport sends whole DATA payloads, unlike the TCP writers'
  ## sendv streaming; masking rules are identical (RFC 8441 §5: the
  ## stream is treated as the TCP connection).
  let masked = mask.len == 4
  var header: array[14, uint8]
  var hlen = 2
  header[0] = uint8(0x80 or (opcode and 0x0F))
  if rsv1:
    header[0] = header[0] or 0x40
  let n = payload.len
  if n < 126:
    header[1] = uint8(n)
    hlen = 2
  elif n <= 0xFFFF:
    header[1] = 126
    header[2] = uint8((n shr 8) and 0xFF)
    header[3] = uint8(n and 0xFF)
    hlen = 4
  else:
    header[1] = 127
    var v = uint64(n)
    for i in 0 ..< 8:
      header[9 - i] = uint8(v and 0xFF)
      v = v shr 8
    hlen = 10
  if masked:
    header[1] = header[1] or 0x80
    for i in 0 ..< 4:
      header[hlen + i] = mask[i]
    hlen += 4
  result = newSeq[byte](hlen + n)
  for i in 0 ..< hlen:
    result[i] = header[i]
  if masked:
    for i in 0 ..< n:
      result[hlen + i] = uint8(payload[i]) xor mask[i mod 4]
  elif n > 0:
    copyMem(addr result[hlen], unsafeAddr payload[0], n)

proc wsLoopOf(ws: WsConnection): Loop {.inline.} =
  ## The owning loop across transports (wstH2 keeps it explicitly since
  ## `conn` is nil there). Loop-thread use only: callers on worker threads
  ## must use the transient cast chains in `sendSafe` (ORC rules).
  if ws.wsLoop != nil: ws.wsLoop
  elif ws.conn != nil: ws.conn.loop
  else: nil

proc wsIsOpen(ws: WsConnection): bool {.inline.} =
  ## Transport-aware "still connected" check replacing raw
  ## `conn.state == Connected` tests on shared paths.
  if ws.transport == wstH2: not ws.h2Closed
  elif ws.conn != nil: ws.conn.state == Connected
  else: false

proc writeFrameFor(ws: WsConnection, opcode: int, payload: openArray[byte],
                    rsv1 = false) =
  ## Write a frame honouring the connection's mode: client frames are masked,
  ## server frames are not (RFC 6455 §5.1).
  if ws.transport == wstH2:
    if ws.h2Closed: return
    let bytes = if ws.clientMode:
      buildWsFrameBytes(opcode, payload, ws.sendMask.toOpenArray(0, 3), rsv1)
    else:
      buildWsFrameBytes(opcode, payload, newSeq[byte](0), rsv1)
    if ws.h2Res != nil:
      ws.h2Res.sendChunk(bytes)
    elif ws.h2 != nil:
      discard ws.h2.sendStreamData(ws.h2StreamId, bytes, false)
    return
  if ws.clientMode:
    ws.conn.writeFrameMasked(opcode, payload, ws.sendMask, rsv1)
  else:
    ws.conn.writeFrame(opcode, payload, rsv1)

# ── WsConnection send helpers ────────────────────────────────────────────────

proc sendDeflated(ws: WsConnection, opcode: int, data: openArray[byte]) =
  ## Compress one data message (RSV1=1 on its single frame). Falls back to
  ## an uncompressed frame when compression fails — a failed compressor
  ## must not kill the session.
  try:
    let c = wsDeflate(data)
    if c.len > 0:
      ws.writeFrameFor(opcode, c.toOpenArrayByte(0, c.high), rsv1 = true)
    else:
      ws.writeFrameFor(opcode, data)
  except CatchableError:
    ws.writeFrameFor(opcode, data)

type WsSendSlot = object  # unmanaged; allocShared on sender, freed on loop
  wsP: pointer
  connP: pointer
  opcode: int
  len: int
  buf: pointer  # allocShared payload bytes, nil when len == 0

proc wsSendFn(data: pointer) {.nimcall.} =
  let s = cast[ptr WsSendSlot](data)
  let ws = cast[WsConnection](s.wsP)
  let conn = cast[Connection](s.connP)
  if ws != nil and ((ws.transport == wstH2 and not ws.h2Closed) or
      (conn != nil and ws.conn == conn and conn.state == Connected)):
    var payload = newSeq[byte](s.len)
    if s.len > 0:
      copyMem(addr payload[0], s.buf, s.len)
    ws.writeFrameFor(s.opcode, payload)
  if s.buf != nil:
    deallocShared(s.buf)
  deallocShared(s)

proc sendSafe(ws: WsConnection, opcode: int, data: openArray[byte]) =
  ## Thread-safe frame write. When called from a thread other than the loop's
  ## (e.g. a background file-watcher thread notifying clients), the write is
  ## deferred to the loop thread via `postRaw` so the connection's buffers,
  ## the fd watcher and `ws.conn` are only ever touched on the loop thread —
  ## no managed memory crosses threads (payload bytes are copied through an
  ## unmanaged slot). The loop side re-checks that the ws still owns the same
  ## connection and that it is still open, so a recycled/closed ws is never
  ## written to. The caller must guarantee `ws`/`conn` outlive the post
  ## (e.g. join notifier threads before closing the server): raw pointers do
  ## not keep them alive, and a post racing `close()` is dropped.
  ##
  ## Ownership rule: the off-loop-thread branch uses transient chains only —
  ## never bind `ws.conn` to a named local there (cross-thread `eqdestroy`).
  when defined(threads):
    # Transient chains only on this branch (ORC rules above): never bind
    # `ws.conn`/`ws.wsLoop` refs to named locals.
    if ws.transport == wstH2:
      if ws.wsIsOpen() and
          not cast[Loop](cast[pointer](ws.wsLoop)).isLoopThread():
        let s = cast[ptr WsSendSlot](allocShared(sizeof(WsSendSlot)))
        var buf: pointer = nil
        if data.len > 0:
          buf = allocShared(data.len)
          copyMem(buf, unsafeAddr data[0], data.len)
        s.wsP = cast[pointer](ws)
        s.connP = nil
        s.opcode = opcode
        s.len = data.len
        s.buf = buf
        cast[Loop](cast[pointer](ws.wsLoop)).postRaw(wsSendFn, s)
        return
    elif ws.conn != nil and
        not cast[Loop](cast[pointer](ws.conn.loop)).isLoopThread():
      if cast[Connection](cast[pointer](ws.conn)).state != Connected:
        return
      let s = cast[ptr WsSendSlot](allocShared(sizeof(WsSendSlot)))
      var buf: pointer = nil
      if data.len > 0:
        buf = allocShared(data.len)
        copyMem(buf, unsafeAddr data[0], data.len)
      s.wsP = cast[pointer](ws)
      s.connP = cast[pointer](ws.conn)
      s.opcode = opcode
      s.len = data.len
      s.buf = buf
      let loopP = cast[pointer](ws.conn.loop)
      cast[Loop](loopP).postRaw(wsSendFn, s)
      return
  if not ws.wsIsOpen():
    return
  ws.writeFrameFor(opcode, data)

proc sendText*(ws: WsConnection, s: string) {.inline.} =
  ## Sends a text message, deflated with RSV1 when negotiated.
  if ws.permessageDeflate and s.len > 0:
    ws.sendDeflated(0x1, s.toOpenArrayByte(0, s.high))
  elif s.len == 0:
    ws.sendSafe(0x1, [])
  else:
    ws.sendSafe(0x1, s.toOpenArrayByte(0, s.high))

proc sendBinary*(ws: WsConnection, data: openArray[byte]) {.inline.} =
  ## Sends a binary message, deflated with RSV1 when negotiated.
  if ws.permessageDeflate and data.len > 0:
    ws.sendDeflated(0x2, data)
  elif data.len == 0:
    ws.sendSafe(0x2, [])
  else:
    ws.sendSafe(0x2, data)

proc sendPing*(ws: WsConnection, data: openArray[byte] = []) {.inline.} =
  if data.len == 0:
    ws.sendSafe(0x9, [])
  else:
    ws.sendSafe(0x9, data)

proc sendPong*(ws: WsConnection, data: openArray[byte] = []) {.inline.} =
  if data.len == 0:
    ws.sendSafe(0xA, [])
  else:
    ws.sendSafe(0xA, data)

proc notifyClose(ws: WsConnection, code: int, reason: string) =
  ## Fire onClose exactly once per session, whether the close originated
  ## locally (self-initiated closeWs, idle timeout) or remotely.
  if ws.closeNotified: return
  ws.closeNotified = true
  if not ws.onClose.isNil:
    ws.onClose(ws, code, reason)

proc sendMessage*(ws: WsConnection, data: string) {.inline.} =
  ## High-level send: strings go out as text frames.
  ws.sendText(data)

proc sendMessage*(ws: WsConnection, data: seq[byte]) {.inline.} =
  ## High-level send: byte sequences go out as binary frames.
  ws.sendBinary(data)

proc cancelWsTimers(ws: WsConnection) =
  ## Cancel idle/ping/handshake timers on whichever loop owns this
  ## connection (shared by the TCP and H2 close paths).
  let lp = ws.wsLoopOf()
  if lp == nil: return
  if ws.idleTimer != TimerId(0):
    lp.cancelTimer(ws.idleTimer)
    ws.idleTimer = TimerId(0)
  if ws.pingTimer != TimerId(0):
    lp.cancelTimer(ws.pingTimer)
    ws.pingTimer = TimerId(0)
  if ws.handshakeTimer != TimerId(0):
    lp.cancelTimer(ws.handshakeTimer)
    ws.handshakeTimer = TimerId(0)

proc h2TransportClose(ws: WsConnection, err: string) =
  ## The H2 stream ended without a WS close handshake completing here
  ## (END_STREAM, RST_STREAM, stream teardown, or connection death).
  ## Mirrors the TCP EOF paths (registerClientFd/websocketUpgrade fd
  ## callbacks): pre-handshake failures go to `onError`, established
  ## sessions to onClose(1006) — a received close frame already notified
  ## with its real code, and `notifyClose` is idempotent. Idempotent.
  if ws.h2Closed: return
  ws.h2Closed = true
  ws.cancelWsTimers()
  if not ws.handshakeDone:
    if not ws.onError.isNil:
      ws.onError(ws, if err.len > 0: err
                     else: "Connection closed during WebSocket handshake")
  else:
    notifyClose(ws, 1006, "Connection lost")

proc gracefulWsClose(ws: WsConnection) =
  ## Flush pending frame bytes, then FIN (shutdown WR) so the peer receives
  ## everything sent before the teardown. An abortive RST close (SO_LINGER=0)
  ## can discard kernel-buffered bytes the peer has not read yet — on Windows
  ## a close frame sent just before the RST never arrives (the peer then
  ## reports 1001/1006 instead of the real close code). The socket is fully
  ## closed when the peer's FIN/EOF arrives (the read watchers treat Closing
  ## accordingly); half-open peers linger like the Linux graceful path in
  ## `closeAfterDrain`.
  if ws.transport == wstH2:
    # END_STREAM is the flush-then-FIN analog (RFC 8441 §5): staged
    # frames (close reply included) flush before it in sendBuf order.
    if ws.h2Res != nil:
      ws.h2Res.finish()
    elif ws.h2 != nil:
      discard ws.h2.sendStreamData(ws.h2StreamId, newSeq[byte](0), true)
    ws.h2Closed = true
    return
  when iouEnabled:
    ws.conn.close()
  else:
    discard ws.conn.flushWriteBuffer()
    if ws.conn.state == Connected:
      ws.conn.shutdown()
    else:
      ws.conn.close()

proc closeWs*(ws: WsConnection, code: int = 1000, reason: string = "") =
  ## Send a close frame and shut down the connection.
  ws.cancelWsTimers()
  var payload: seq[byte] = @[]
  if code != 0:
    payload.setLen(2 + reason.len)
    payload[0] = uint8((code shr 8) and 0xFF)
    payload[1] = uint8(code and 0xFF)
    for i, ch in reason:
      payload[2 + i] = uint8(ch.ord and 0xFF)
  ws.writeFrameFor(0x8, payload)
  notifyClose(ws, code, reason)
  ws.gracefulWsClose()

# ── Frame parser (incremental, state-machine) ────────────────────────────────

proc deliverDeflated(ws: WsConnection, opcode: int, data: openArray[byte]) =
  ## Decompress one complete deflated message and deliver it. Failures
  ## close the session: 1009 when the decompressed size breaks the cap,
  ## 1002 when the payload is not a valid deflate stream.
  let frameLimit = if ws.maxFrameSize > 0: int64(ws.maxFrameSize)
                   else: int64(WsHardMaxFrameSize)
  try:
    let dec = wsInflate(data, int(frameLimit))
    if not ws.onMessage.isNil:
      if dec.len > 0:
        ws.onMessage(ws, cast[WsFrameKind](opcode),
                     dec.toOpenArrayByte(0, dec.high))
      else:
        ws.onMessage(ws, cast[WsFrameKind](opcode), [])
  except WsDeflateTooLarge:
    ws.closeWs(1009, "Message too large")
  except WsDeflateError:
    ws.closeWs(1002, "Decompression failed")
  except CatchableError:
    ws.closeWs(1002, "Decompression failed")

template dispatchFrame(ws: WsConnection; p: WsFrameParser) =
  let opcode = p.opcode
  let plen = int(p.payloadLen)
  let compressed = p.rsv1
  p.phase = WsPhaseHeader
  case opcode
  of 0x0:
    if not ws.assembling:
      if not ws.onError.isNil:
        ws.onError(ws, "Unexpected continuation frame")
      ws.closeWs(1002, "Protocol error")
      return
    if compressed:
      # Only the first frame of a compressed message carries RSV1.
      ws.closeWs(1002, "RSV1 on continuation frame")
      return
    if ws.maxFrameSize > 0 and (ws.assembleBuf.len + plen) > ws.maxFrameSize:
      ws.closeWs(1009, "Message too large")
      return
    if ws.maxFrameSize == 0 and (ws.assembleBuf.len + plen) > WsHardMaxFrameSize:
      ws.closeWs(1009, "Message too large")
      return
    if plen > 0:
      ws.assembleBuf.add p.payload.toOpenArray(0, plen - 1)
    if p.fin:
      let finalOp = ws.fragOpcode
      let wasCompressed = ws.fragCompressed
      ws.assembling = false
      ws.fragCompressed = false
      if wasCompressed:
        ws.deliverDeflated(finalOp, ws.assembleBuf)
        ws.assembleBuf.setLen(0)
        if not ws.wsIsOpen():
          return
      elif not ws.onMessage.isNil:
        ws.onMessage(ws, cast[WsFrameKind](finalOp), ws.assembleBuf)
      ws.assembleBuf.setLen(0)
  of 0x1, 0x2:
    if compressed and not ws.permessageDeflate:
      ws.closeWs(1002, "RSV1 without negotiated deflate")
      return
    if ws.assembling:
      ws.closeWs(1002, "Unexpected data frame during fragmentation")
      return
    if not p.fin and ws.maxFrameSize > 0 and plen > ws.maxFrameSize:
      ws.closeWs(1009, "Message too large")
      return
    if not p.fin and ws.maxFrameSize == 0 and plen > WsHardMaxFrameSize:
      ws.closeWs(1009, "Message too large")
      return
    if p.fin:
      if compressed:
        if plen > 0:
          ws.deliverDeflated(opcode, p.payload.toOpenArray(0, plen - 1))
        else:
          ws.closeWs(1002, "Empty compressed frame")
        if not ws.wsIsOpen():
          return
      elif not ws.onMessage.isNil:
        if plen > 0:
          ws.onMessage(ws, cast[WsFrameKind](opcode), p.payload.toOpenArray(0, plen - 1))
        else:
          ws.onMessage(ws, cast[WsFrameKind](opcode), [])
    else:
      ws.assembling = true
      ws.fragOpcode = opcode
      ws.fragCompressed = compressed
      ws.assembleBuf.setLen(0)
      if plen > 0:
        ws.assembleBuf.add p.payload.toOpenArray(0, plen - 1)
  of 0x8:
    if compressed:
      ws.closeWs(1002, "RSV1 on control frame")
      return
    if plen == 1:
      ws.closeWs(1002, "Invalid close payload length")
      return
    var closeCode = 1000
    var reason = ""
    if plen >= 2:
      closeCode = (int(p.payload[0]) shl 8) or int(p.payload[1])
      if closeCode != 1000 and closeCode != 1001 and
         closeCode != 1002 and closeCode != 1003 and
         closeCode != 1007 and closeCode != 1008 and
         closeCode != 1009 and closeCode != 1010 and
         closeCode != 1011 and
         not (closeCode in 3000..4999):
        ws.closeWs(1002, "Invalid close code")
        return
    if plen > 2:
      reason = newString(plen - 2)
      copyMem(addr reason[0], unsafeAddr p.payload[2], plen - 2)
    if plen > 0:
      ws.writeFrameFor(0x8, p.payload.toOpenArray(0, plen - 1))
    else:
      ws.writeFrameFor(0x8, [])
    notifyClose(ws, closeCode, reason)
    ws.gracefulWsClose()
    return
  of 0x9:
    if compressed:
      ws.closeWs(1002, "RSV1 on control frame")
      return
    if plen > 0:
      ws.writeFrameFor(0xA, p.payload.toOpenArray(0, plen - 1))
    else:
      ws.writeFrameFor(0xA, [])
  of 0xA:
    if compressed:
      ws.closeWs(1002, "RSV1 on control frame")
      return
    discard
  else:
    if not ws.onError.isNil:
      ws.onError(ws, "Unsupported opcode: " & $opcode)
    ws.closeWs(1003, "Unsupported opcode")
    return

proc parseWsFrames*(ws: WsConnection, data: openArray[byte]) =
  ## Feed incoming TCP data into the WebSocket frame parser.
  ## Dispatches complete frames to the appropriate callbacks.
  ws.lastActive = monoMs()
  var i = 0
  let dataLen = data.len

  let frameLimit = if ws.maxFrameSize > 0: uint64(ws.maxFrameSize)
                   else: uint64(WsHardMaxFrameSize)

  while i < dataLen:
    let p = ws.parser

    case p.phase
    of WsPhaseHeader:
      if dataLen - i < 2:
        # Need at least 2 bytes for the header; wait for more data
        return

      let b0 = uint8(data[i]); inc i
      let b1 = uint8(data[i]); inc i

      p.fin    = (b0 shr 7) == 1
      p.rsv1   = ((b0 shr 6) and 1) == 1
      if (b0 and 0x30) != 0:  # RSV2/RSV3: no extension defines them
        ws.closeWs(1002, "RSV2/RSV3 set")
        return
      p.opcode = int(b0 and 0x0F)
      p.masked = (b1 shr 7) == 1
      let len7 = b1 and 0x7F

      if not p.masked and not ws.clientMode:
        ws.closeWs(1002, "Unmasked frame from client")
        return

      if p.opcode in {0x8, 0x9, 0xA} and len7 > MaxControlPayload:
        ws.closeWs(1002, "Control frame too large")
        return

      if len7 < 126:
        p.payloadLen = uint64(len7)
        if p.masked:
          p.phase = WsPhaseMask
          p.maskIdx = 0
        elif p.payloadLen == 0:
          p.phase = WsPhaseReady
        else:
          p.phase = WsPhasePayload
          if int(p.payloadLen) > p.payload.len:
            p.payload = newSeq[byte](int(p.payloadLen))
          p.payloadOff = 0
      elif len7 == 126:
        p.phase = WsPhaseLength16
        p.lengthIdx = 0
      else: # 127
        p.phase = WsPhaseLength64
        p.lengthIdx = 0

    of WsPhaseLength16:
      while p.lengthIdx < 2 and i < dataLen:
        p.lengthBuf[p.lengthIdx] = uint8(data[i])
        inc p.lengthIdx
        inc i
      if p.lengthIdx == 2:
        p.payloadLen = (uint64(p.lengthBuf[0]) shl 8) or uint64(p.lengthBuf[1])
        if p.payloadLen > frameLimit:
          ws.closeWs(1009, "Frame too large")
          return
        if p.opcode in {0x8, 0x9, 0xA} and p.payloadLen > MaxControlPayload:
          ws.closeWs(1002, "Control frame too large")
          return
        if p.masked:
          p.phase = WsPhaseMask
          p.maskIdx = 0
        elif p.payloadLen == 0:
          p.phase = WsPhaseReady
        else:
          p.phase = WsPhasePayload
          if int(p.payloadLen) > p.payload.len:
            p.payload = newSeq[byte](int(p.payloadLen))
          p.payloadOff = 0

    of WsPhaseLength64:
      while p.lengthIdx < 8 and i < dataLen:
        p.lengthBuf[p.lengthIdx] = uint8(data[i])
        inc p.lengthIdx
        inc i
      if p.lengthIdx == 8:
        var v: uint64 = 0
        for j in 0 ..< 8:
          v = (v shl 8) or uint64(p.lengthBuf[j])
        p.payloadLen = v
        if p.payloadLen > frameLimit:
          ws.closeWs(1009, "Frame too large")
          return
        if p.opcode in {0x8, 0x9, 0xA} and p.payloadLen > MaxControlPayload:
          ws.closeWs(1002, "Control frame too large")
          return
        if p.masked:
          p.phase = WsPhaseMask
          p.maskIdx = 0
        elif p.payloadLen == 0:
          p.phase = WsPhaseReady
        else:
          p.phase = WsPhasePayload
          if int(p.payloadLen) > p.payload.len:
            p.payload = newSeq[byte](int(p.payloadLen))
          p.payloadOff = 0

    of WsPhaseMask:
      while p.maskIdx < 4 and i < dataLen:
        p.maskKey[p.maskIdx] = uint8(data[i])
        inc p.maskIdx
        inc i
      if p.maskIdx == 4:
        if p.payloadLen > frameLimit:
          ws.closeWs(1009, "Frame too large")
          return
        if p.opcode in {0x8, 0x9, 0xA} and p.payloadLen > MaxControlPayload:
          ws.closeWs(1002, "Control frame too large")
          return
        if p.payloadLen == 0:
          p.phase = WsPhaseReady
        else:
          p.phase = WsPhasePayload
          if int(p.payloadLen) > p.payload.len:
            p.payload = newSeq[byte](int(p.payloadLen))
          p.payloadOff = 0

    of WsPhasePayload:
      let remaining = int(p.payloadLen) - p.payloadOff
      let avail = dataLen - i
      let toCopy = min(remaining, avail)
      if toCopy > 0:
        if p.masked:
          let mk = p.maskKey
          var di = i
          var po = p.payloadOff
          let poEnd = po + toCopy
          while po + 4 <= poEnd:
            p.payload[po]   = uint8(data[di])   xor mk[po and 3]
            p.payload[po+1] = uint8(data[di+1]) xor mk[(po+1) and 3]
            p.payload[po+2] = uint8(data[di+2]) xor mk[(po+2) and 3]
            p.payload[po+3] = uint8(data[di+3]) xor mk[(po+3) and 3]
            po += 4; di += 4
          while po < poEnd:
            p.payload[po] = uint8(data[di]) xor mk[po and 3]
            inc po; inc di
          p.payloadOff = po
          i = di
        else:
          copyMem(addr p.payload[p.payloadOff], unsafeAddr data[i], toCopy)
          p.payloadOff += toCopy
          i += toCopy
      if p.payloadOff >= int(p.payloadLen):
        p.phase = WsPhaseReady

    of WsPhaseReady:
      dispatchFrame(ws, p)

  if ws.parser.phase == WsPhaseReady:
    # Frame ended exactly at data boundary — dispatch the pending frame
    dispatchFrame(ws, ws.parser)

# ── WsConnection lifecycle ───────────────────────────────────────────────────

proc newWsConnection*(conn: Connection; maxFrameSize: int = DefaultMaxFrameSize): WsConnection =
  ## Create a new WebSocket connection wrapping a TCP connection.
  WsConnection(
    conn:       conn,
    parser:     newWsFrameParser(),
    maxFrameSize: maxFrameSize,
    assembling: false,
    fragOpcode: 0,
    assembleBuf: @[],
    fragCompressed: false,
    offerDeflate: false,
    permessageDeflate: false,
    lastActive: monoMs(),
    idleTimer: TimerId(0),
    idleTimeoutMs: 0,
    clientMode: false,
    sendMask: [0'u8, 0, 0, 0],
    clientKey: "",
    expectedAccept: "",
    handshakeBuf: @[],
    handshakeDone: false,
    handshakeTimer: TimerId(0),
    closeNotified: false,
  )

proc resetWs(ws: WsConnection; conn: Connection; maxFrameSize: int) =
  ## Reset a pooled WsConnection for reuse with a new TCP connection.
  ws.conn = conn
  ws.maxFrameSize = maxFrameSize
  ws.onOpen = nil
  ws.onMessage = nil
  ws.onClose = nil
  ws.onError = nil
  ws.assembling = false
  ws.fragOpcode = 0
  ws.assembleBuf.setLen(0)
  ws.fragCompressed = false
  ws.offerDeflate = false
  ws.permessageDeflate = false
  ws.idleTimer = TimerId(0)
  ws.idleTimeoutMs = 0
  ws.lastActive = monoMs()
  ws.parser.reset()
  ws.clientMode = false
  ws.sendMask = [0'u8, 0, 0, 0]
  ws.clientKey = ""
  ws.expectedAccept = ""
  ws.handshakeBuf.setLen(0)
  ws.handshakeDone = false
  ws.handshakeTimer = TimerId(0)
  ws.closeNotified = false
  ws.offeredProtocols = @[]
  ws.negotiatedProtocol = ""
  ws.pingTimer = TimerId(0)
  ws.pingIntervalMs = 0
  ws.transport = wstTcp
  ws.wsLoop = nil
  ws.h2 = nil
  ws.h2Res = nil
  ws.h2Client = nil
  ws.h2StreamId = 0
  ws.h2Closed = false

proc acquireWsConnection(wss: WsServer, conn: Connection): WsConnection =
  ## Get a WsConnection for `conn`, recycling one from the pool when available.
  if wss.wsPool.len > 0:
    result = wss.wsPool.pop()
    result.resetWs(conn, wss.maxFrameSize)
  else:
    result = newWsConnection(conn, wss.maxFrameSize)

proc releaseWsConnection(wss: WsServer, ws: WsConnection) =
  ## Return `ws` to the server's pool. Must be called exactly once per
  ## connection from the fd callback / server close paths. The idle and ping
  ## timers are cancelled first so a stale wheel entry can never close a
  ## recycled connection or keep the object alive.
  if ws.idleTimer != TimerId(0):
    ws.conn.loop.cancelTimer(ws.idleTimer)
    ws.idleTimer = TimerId(0)
  if ws.pingTimer != TimerId(0):
    ws.conn.loop.cancelTimer(ws.pingTimer)
    ws.pingTimer = TimerId(0)
  if wss.wsPool.len < MaxWsPoolSize:
    ws.conn = nil
    ws.onOpen = nil
    ws.onMessage = nil
    ws.onClose = nil
    ws.onError = nil
    wss.wsPool.add(ws)

proc acquireWs(server: HttpServer, conn: Connection,
               maxFrameSize: int): WsConnection =
  ## Get a WsConnection for the HTTP→WS upgrade path, recycling one from the
  ## HttpServer pool when available. `server` may be nil (no pooling).
  if server != nil:
    let pooled = server.wsPoolPop()
    if pooled != nil:
      result = cast[WsConnection](pooled)
      result.resetWs(conn, maxFrameSize)
      return
  result = newWsConnection(conn, maxFrameSize)

proc releaseWs(server: HttpServer, ws: WsConnection) =
  ## Return `ws` to the HttpServer pool (upgrade path). `ws.conn == nil` marks
  ## it as already released, guarding against double-release. The idle and
  ## ping timers are cancelled first so a stale wheel entry can never fire on
  ## a recycled object.
  if ws.conn == nil: return
  if ws.idleTimer != TimerId(0):
    ws.conn.loop.cancelTimer(ws.idleTimer)
    ws.idleTimer = TimerId(0)
  if ws.pingTimer != TimerId(0):
    ws.conn.loop.cancelTimer(ws.pingTimer)
    ws.pingTimer = TimerId(0)
  ws.conn = nil
  ws.onOpen = nil
  ws.onMessage = nil
  ws.onClose = nil
  ws.onError = nil
  if server != nil:
    server.wsPoolAdd(cast[ref RootObj](ws))

proc armServerPings(ws: WsConnection) =
  ## Start the repeating server-side keepalive ping interval. Self-cancels
  ## once the session is no longer connected; `closeWs` and both release
  ## paths cancel it explicitly.
  let interval = ws.pingIntervalMs
  if interval <= 0: return
  let loop = ws.wsLoopOf()
  if loop == nil: return
  ws.pingTimer = loop.addInterval(interval) do (id: int):
    if ws.wsIsOpen():
      ws.sendPing()
    else:
      if ws.pingTimer != TimerId(0):
        loop.cancelTimer(TimerId(id))
        ws.pingTimer = TimerId(0)

proc pendingBytes*(ws: WsConnection): int {.inline.} =
  ## Bytes queued in the connection's userspace write buffers but not yet
  ## written to the socket — a backpressure signal (0 = fully drained).
  ## For wstH2 this is the stream's queued DATA in the H2 pending queue.
  if ws == nil: return 0
  if ws.transport == wstH2:
    if ws.h2 == nil: return 0
    return ws.h2.streamPendingBytes(ws.h2StreamId)
  if ws.conn == nil: return 0
  ws.conn.pendingBytes()

proc armIdleTimeout(ws: WsConnection) =
  ## Arm (or re-arm) the post-upgrade idle timer so it fires `idleTimeoutMs`
  ## after the last received frame. The timer only re-arms when it fires, so a
  ## busy connection does not churn the timer wheel on every frame.
  let timeout = ws.idleTimeoutMs
  if timeout <= 0: return
  let lp = ws.wsLoopOf()
  if lp == nil: return
  if ws.idleTimer != TimerId(0):
    lp.cancelTimer(ws.idleTimer)
  let elapsed = int(min(int64(timeout), monoMs() - ws.lastActive))
  ws.idleTimer = lp.addTimer(max(timeout - elapsed, 1)) do (id: int):
    ws.idleTimer = TimerId(0)
    if not ws.wsIsOpen(): return
    if monoMs() - ws.lastActive >= ws.idleTimeoutMs:
      ws.closeWs(1001, "Idle timeout")
    else:
      ws.armIdleTimeout()

# ── Standalone WsServer ──────────────────────────────────────────────────────

proc close*(wss: WsServer)

func headerValue(headers: HttpHeaders, key: string): string {.inline.} =
  ## Get a header value or "" if not present.
  if headers.hasKey(key):
    let vals = headers[key]
    if vals.len > 0: return vals
  return ""

proc newWsServer*(loop: Loop; maxFrameSize: int = DefaultMaxFrameSize;
                   pingIntervalMs: int = 0,
                   permessageDeflate: bool = false): WsServer =
  ## Create a standalone WebSocket server. Register callbacks then call listen().
  ## `pingIntervalMs` sends a keepalive ping to every upgraded connection on
  ## that interval (0 = disabled). `permessageDeflate` accepts RFC 7692
  ## permessage-deflate (no-context-takeover only) when the client offers it.
  WsServer(
    tcpServer: nil,
    loop:      loop,
    ownsLoop:  false,
    conns:     initTable[int, WsConnection](64),
    wsPool:    @[],
    maxFrameSize: maxFrameSize,
    pingIntervalMs: pingIntervalMs,
    permessageDeflate: permessageDeflate,
    handshakeSessions: initTable[int, HttpParser](64),
    handshakeTimers:   initTable[int, TimerId](64),
    handshakeTimeoutMs: 0,   # set to DefaultHandshakeTimeoutMs at listen()
    maxHandshakeSessions: 0,
  )

proc newWsServer*(maxFrameSize: int = DefaultMaxFrameSize;
                   pingIntervalMs: int = 0,
                   permessageDeflate: bool = false): WsServer =
  ## Create a standalone WebSocket server with its own event loop.
  ## `run`/`start` drive it; `close` frees it. Use `getLoop`
  ## to share the loop with other subsystems.
  let loop = newLoop()
  try:
    result = newWsServer(loop, maxFrameSize, pingIntervalMs, permessageDeflate)
    result.ownsLoop = true
  except CatchableError:
    loop.close()
    raise

proc getLoop*(wss: WsServer): Loop {.inline.} =
  ## The event loop driving this server (owned or borrowed).
  wss.loop

proc start*(wss: WsServer) =
  ## Start the server's event loop. Blocks until the loop is stopped.
  ## When the server owns its loop, the server is closed and the loop
  ## freed on exit.
  wss.loop.run()
  if wss.ownsLoop and wss.loop != nil and not wss.loop.closed:
    wss.close()

proc stop*(wss: WsServer) =
  ## Stop the server (use from a callback). Frees an owned loop
  ## via `close` semantics once `run` returns.
  wss.close()

proc onOpen*(wss: WsServer, cb: WsOpenCb) =
  ## Set the callback for new WebSocket connections.
  wss.defaultOpen = cb

proc onMessage*(wss: WsServer, cb: WsMessageCb) =
  ## Set the callback for incoming messages.
  wss.defaultMessage = cb

proc onClose*(wss: WsServer, cb: WsCloseCb) =
  ## Set the callback for closed connections.
  wss.defaultClose = cb

proc onError*(wss: WsServer, cb: WsErrorCb) =
  ## Set the callback for errors.
  wss.defaultError = cb

const DefaultHandshakeTimeoutMs = 10_000

proc handshakeCount*(wss: WsServer): int {.inline.} =
  ## Number of connections currently in the HTTP→WebSocket handshake phase.
  wss.handshakeSessions.len

proc armHandshakeTimeout(wss: WsServer, conn: Connection) =
  ## Arm a timer that closes the connection if the HTTP→WebSocket handshake
  ## does not complete in time (slowloris-style handshake-stall defense).
  let fd = conn.fd.int
  if wss.handshakeTimeoutMs <= 0: return
  if fd in wss.handshakeTimers:
    wss.loop.cancelTimer(wss.handshakeTimers[fd])
  wss.handshakeTimers[fd] = wss.loop.addTimer(wss.handshakeTimeoutMs) do (id: int):
    wss.handshakeTimers.del(fd)
    if fd notin wss.handshakeSessions:
      return  # handshake already completed
    wss.handshakeSessions.del(fd)
    conn.close()

proc endHandshake(wss: WsServer, fd: int) =
  ## Tear down a handshake session (and its timeout timer).
  wss.handshakeSessions.del(fd)
  if fd in wss.handshakeTimers:
    wss.loop.cancelTimer(wss.handshakeTimers[fd])
    wss.handshakeTimers.del(fd)

proc listen*(wss: WsServer, address: string, port: int) =
  ## Bind and start accepting WebSocket connections on a dedicated port.
  # We need per-connection HTTP parsers for the handshake phase.
  if wss.handshakeTimeoutMs == 0:
    wss.handshakeTimeoutMs = DefaultHandshakeTimeoutMs

  wss.tcpServer = newTcpServer(wss.loop,
    onAccept = proc(conn: Connection) =
      let fd = conn.fd.int
      # Bound the number of in-flight handshakes (handshake-stall DoS defense)
      if wss.maxHandshakeSessions > 0 and
         wss.handshakeSessions.len >= wss.maxHandshakeSessions:
        conn.close()
        return
      wss.handshakeSessions[fd] = newHttpParser()
      wss.armHandshakeTimeout(conn)
    ,
    onData = proc(conn: Connection, data: openArray[byte]) =
      let fd = conn.fd.int

      if fd in wss.conns:
        # Already upgraded — parse WebSocket frames
        wss.conns[fd].parseWsFrames(data)
        return

      # Not yet upgraded — feed into HTTP parser for handshake
      if fd notin wss.handshakeSessions:
        wss.handshakeSessions[fd] = newHttpParser()
        wss.armHandshakeTimeout(conn)

      let parser = addr wss.handshakeSessions[fd]
      parser[].feed(data)

      if parser[].isComplete():
        let req = parser[].getRequest()
        let headers = req.getHeaders()

        let clientKey = headerValue(headers, "Sec-WebSocket-Key")
        let upgradeHeader = headerValue(headers, "Upgrade")
        let wsVersion = headerValue(headers, "Sec-WebSocket-Version")
        if clientKey.len == 0 or upgradeHeader.toLowerAscii() != "websocket" or
           wsVersion != "13":
          discard conn.send("HTTP/1.1 400 Bad Request\r\nContent-Length: 11\r\n\r\nBad Request")
          conn.close()
          wss.endHandshake(fd)
          return

        # Check if there are remaining bytes after the HTTP headers
        let remaining = parser[].getRemainingData()

        # Clean up the HTTP parser session
        wss.endHandshake(fd)

        # Create the WebSocket connection
        let ws = wss.acquireWsConnection(conn)
        ws.onOpen    = wss.defaultOpen
        ws.onMessage = wss.defaultMessage
        ws.onClose   = wss.defaultClose
        ws.onError   = wss.defaultError
        # permessage-deflate (RFC 7692): accept only our stateless-only
        # terms; anything else leaves the session uncompressed.
        ws.permessageDeflate = wss.permessageDeflate and
          parseDeflateOffer(headerValue(headers, "Sec-WebSocket-Extensions"))
        let deflateExt = if ws.permessageDeflate: WsDeflateAccept else: ""

        # Send 101 Switching Protocols
        conn.sendHandshake(clientKey, "", deflateExt)

        ws.idleTimeoutMs = wss.idleTimeoutMs
        ws.armIdleTimeout()
        ws.pingIntervalMs = wss.pingIntervalMs
        ws.armServerPings()

        wss.conns[fd] = ws

        # Re-register fd for raw WebSocket frame handling
        # Re-register in place (register() replaces the existing watcher; an
        # unregister first would orphan the in-flight WSARecv on Windows/IOCP).
        conn.loop.register(fd, {Read}, edgeTriggered = true,
          callback = proc(efd: int, ev: set[EventType]) =
            if ws.conn == nil: return
            if Error in ev and Read notin ev:
              notifyClose(ws, 1006, "Connection lost")
              ws.conn.close()
              if efd in wss.conns:
                wss.conns.del(efd)
                wss.releaseWsConnection(ws)
              return
            if Write in ev:
              if ws.conn.flushWriteBuffer():
                if ws.conn.state == Connected:
                  ws.conn.loop.modify(efd, {Read})
            if Read in ev or Hup in ev:
              when iouEnabled:
                # A still-armed multishot RECV may have swallowed the peer's
                # first frame between this watcher taking the connection over
                # and its cancel settling (see tcp.nim's buffer-select path).
                # Drain it before reading the socket so no frame is lost.
                if ws.conn.pendingRead.len > 0:
                  let pending = ws.conn.pendingRead
                  ws.conn.pendingRead.setLen(0)
                  ws.parseWsFrames(pending)
                  if ws.conn.state != Connected:
                    if efd in wss.conns:
                      wss.conns.del(efd)
                      wss.releaseWsConnection(ws)
                    return
              var buf: array[65536, byte]
              while true:
                when defined(windows):
                  let n = ws.conn.loop.platform.getReadData(
                    ws.conn.fd.int,
                    cast[ptr UncheckedArray[byte]](addr buf[0]), buf.len)
                  if n > 0:
                    ws.parseWsFrames(buf.toOpenArray(0, n - 1))
                    if ws.conn.state == Closed:
                      if efd in wss.conns:
                        wss.conns.del(efd)
                        wss.releaseWsConnection(ws)
                      return
                    elif ws.conn.state == Closing:
                      # Graceful close sent our FIN; keep watching for the
                      # peer's EOF instead of orphaning the half-open socket.
                      ws.conn.loop.modify(efd, {Read})
                      return
                  elif n == 0:
                    # Peer EOF (FIN): mirror the POSIX branch below. The
                    # closeNotified guard avoids re-firing onClose after a
                    # graceful closeWs already reported the close.
                    if not ws.closeNotified and not ws.onClose.isNil:
                      ws.onClose(ws, 1000, "")
                    ws.conn.close()
                    if efd in wss.conns:
                      wss.conns.del(efd)
                      wss.releaseWsConnection(ws)
                    return
                  else:
                    break
                else:
                  let n = sockRecv(ws.conn.fd, addr buf[0], buf.len)
                  if n > 0:
                    ws.parseWsFrames(buf.toOpenArray(0, n - 1))
                    if ws.conn.state != Connected:
                      if efd in wss.conns:
                        wss.conns.del(efd)
                        wss.releaseWsConnection(ws)
                      return
                  elif n == 0:
                    if not ws.closeNotified and not ws.onClose.isNil:
                      ws.onClose(ws, 1000, "")
                    ws.conn.close()
                    if efd in wss.conns:
                      wss.conns.del(efd)
                      wss.releaseWsConnection(ws)
                    return
                  else:
                    if sockWouldBlock():
                      break
                    if sockInterrupted():
                      continue
                    if not ws.onError.isNil:
                      ws.onError(ws, "recv error: " & $lastSocketError())
                    ws.conn.close()
                    if efd in wss.conns:
                      wss.conns.del(efd)
                      wss.releaseWsConnection(ws)
                    return
              # Hup was reported but the drain neither parsed a close frame nor
              # hit EOF — the connection was lost without a close handshake.
              if (Hup in ev or Error in ev) and ws.conn.state == Connected:
                notifyClose(ws, 1006, "Connection lost")
                ws.conn.close()
                if efd in wss.conns:
                  wss.conns.del(efd)
                  wss.releaseWsConnection(ws)
        )

        # Fire onOpen
        if not ws.onOpen.isNil:
          ws.onOpen(ws)

        # Process any remaining bytes from the initial TCP read
        if remaining.len > 0:
          ws.parseWsFrames(remaining)

      elif parser[].isError():
        let badRequest = "Bad Request"
        discard conn.send("HTTP/1.1 400 Bad Request\r\nContent-Length: " & $(badRequest.len) & "\r\n\r\n" & badRequest)
        conn.close()
        wss.endHandshake(fd)
    ,
    onClose = proc(conn: Connection) =
      let fd = conn.fd.int
      wss.endHandshake(fd)
      if fd in wss.conns:
        let ws = wss.conns[fd]
        if not ws.onClose.isNil:
          ws.onClose(ws, 1000, "")
        wss.conns.del(fd)
        wss.releaseWsConnection(ws)
    ,
  )
  wss.tcpServer.listen(address, port)

proc close*(wss: WsServer) =
  ## Shut down the WebSocket server. When the server owns its loop
  ## (created via `newWsServer()` without a loop), the loop is stopped
  ## (if running) or freed; a borrowed loop is left alive.
  if wss == nil: return
  if wss.tcpServer != nil:
    wss.tcpServer.close()
  if wss.loop != nil and not wss.loop.closed:
    for fd, id in wss.handshakeTimers:
      wss.loop.cancelTimer(id)
  wss.handshakeTimers.clear()
  wss.handshakeSessions.clear()
  for fd, ws in wss.conns:
    if wss.loop != nil and not wss.loop.closed and ws.idleTimer != TimerId(0):
      wss.loop.cancelTimer(ws.idleTimer)
    # notifyClose-guarded conns already reported their close (e.g. a close
    # frame); don't overwrite a real close code with 1001 on shutdown.
    if not ws.closeNotified and not ws.onClose.isNil:
      ws.onClose(ws, 1001, "Server shutting down")
    ws.conn.close()
    wss.releaseWsConnection(ws)
  wss.conns.clear()
  wss.wsPool.setLen(0)
  if wss.ownsLoop and wss.loop != nil and not wss.loop.closed:
    if wss.loop.isRunning():
      wss.loop.stop()
    else:
      wss.loop.close()

# ── HTTP → WebSocket upgrade ─────────────────────────────────────────────────

proc websocketUpgrade*(
    res: HttpResponse,
    req: HttpRequest,
    server: HttpServer = nil,
    onOpen: WsOpenCb = nil,
    onMessage: WsMessageCb = nil,
    onClose: WsCloseCb = nil,
    onError: WsErrorCb = nil,
    maxFrameSize: int = DefaultMaxFrameSize,
    protocols: openArray[string] = [],
    pingIntervalMs: int = 0,
    permessageDeflate: bool = false
): WsConnection {.gcsafe, discardable.} =
  ## Upgrade an HTTP connection to WebSocket. Call this from an HTTP route handler.
  ##
  ## After the upgrade, the connection is no longer managed by the HttpServer —
  ## all future data goes directly to the WebSocket callbacks.
  ##
  ## `protocols` are the subprotocols this endpoint supports. When the client
  ## offers any of them, the first match (in client preference order) is
  ## selected and echoed back as Sec-WebSocket-Protocol; otherwise the header
  ## is omitted and the handshake still succeeds.
  ##
  ## The `server` argument is optional: it is derived from the response when
  ## omitted, so the connection is always detached from the HTTP session
  ## tracking and the post-upgrade idle timeout applies.
  ##
  ## .. code-block:: nim
  ##    server.get("/ws") do (req: HttpRequest, res: Response):
  ##      let ws = websocketUpgrade(res, req, server,
  ##        onOpen = proc(ws: WsConnection) = echo "open!",
  ##        onMessage = proc(ws: WsConnection, kind: WsFrameKind, data: openArray[byte]) =
  ##          ws.sendText(cast[string](@data)),
  ##      )
  {.gcsafe.}:
    var owner = server
    let headers = req.getHeaders()
    let clientKey = headerValue(headers, "Sec-WebSocket-Key")
    let upgradeHeader = headerValue(headers, "Upgrade")
    let wsVersion = headerValue(headers, "Sec-WebSocket-Version")

    if clientKey.len == 0 or upgradeHeader.toLowerAscii() != "websocket" or
       wsVersion != "13":
      res.status(Http400)
        .send("Bad Request: missing WebSocket headers")
      return nil

    # Get the underlying connection before sending the handshake
    let conn = res.getConn()

    res.markSent()

    # The owning HttpServer can be derived from the response, so a route that
    # calls websocketUpgrade without passing `server` still detaches the
    # connection from the HTTP session tracking. Otherwise the server-wide
    # timeout sweep keeps treating the upgraded connection as an idle HTTP
    # connection and closes it out from under the WebSocket.
    if owner == nil:
      owner = res.server
    if owner != nil:
      owner.removeSession(conn)

    # Subprotocol selection: first protocol the client offered that we
    # support, in the client's preference order (RFC 6455 §4.1).
    var chosenProto = ""
    let requested = headerValue(headers, "Sec-WebSocket-Protocol")
    if requested.len > 0 and protocols.len > 0:
      for candidate in requested.split(','):
        let c = candidate.strip()
        if c.len == 0: continue
        for offered in protocols:
          if cmpIgnoreCase(c, offered) == 0:
            chosenProto = c
            break
        if chosenProto.len > 0: break

    # permessage-deflate (RFC 7692): accept only our stateless-only terms.
    let deflateOk = permessageDeflate and
      parseDeflateOffer(headerValue(headers, "Sec-WebSocket-Extensions"))
    let deflateExt = if deflateOk: WsDeflateAccept else: ""

    # Send the 101 Switching Protocols response
    conn.sendHandshake(clientKey, chosenProto, deflateExt)

    # Create WebSocket connection
    let ws = owner.acquireWs(conn, maxFrameSize)
    ws.onOpen    = onOpen
    ws.onMessage = onMessage
    ws.onClose   = onClose
    ws.onError   = onError
    ws.permessageDeflate = deflateOk
    ws.pingIntervalMs = pingIntervalMs
    ws.armServerPings()
    if owner != nil:
      ws.idleTimeoutMs = owner.wsIdleTimeoutMs
      ws.armIdleTimeout()

    # Re-register the fd for raw WebSocket frame handling.
    # register() replaces the existing watcher; unregistering first would
    # orphan the in-flight WSARecv on Windows/IOCP and lose the first frame.
    conn.loop.register(conn.fd.int, {Read}, edgeTriggered = true,
      callback = proc(fd: int, ev: set[EventType]) =
        # The ws may already be released (conn detached) if a stale event slips
        # through — never dereference a nil connection.
        if ws.conn == nil: return
        if Error in ev and Read notin ev:
          notifyClose(ws, 1006, "Connection lost")
          ws.conn.close()
          owner.releaseWs(ws)
          return
        if Write in ev:
          # A buffered frame write (sendText armed {Read, Write}) needs flushing;
          # without this the ws send stalls forever under socket backpressure.
          if ws.conn.flushWriteBuffer():
            if ws.conn.state == Connected:
              ws.conn.loop.modify(fd, {Read})
        if Read in ev or Hup in ev:
          var buf: array[65536, byte]
          while true:
            when defined(windows):
              let n = ws.conn.loop.platform.getReadData(
                ws.conn.fd.int,
                cast[ptr UncheckedArray[byte]](addr buf[0]), buf.len)
              if n > 0:
                ws.parseWsFrames(buf.toOpenArray(0, n - 1))
                if ws.conn.state == Closed:
                  owner.releaseWs(ws)
                  return
                elif ws.conn.state == Closing:
                  ws.conn.loop.modify(fd, {Read})
                  return
              elif n == 0:
                if not ws.closeNotified and not ws.onClose.isNil:
                  ws.onClose(ws, 1000, "")
                ws.conn.close()
                owner.releaseWs(ws)
                return
              else:
                break
            else:
              var n: int
              if ws.conn.tlsState == TlsActive:
                # TLS connection (wss upgrade): read decrypted plaintext.
                n = ws.conn.tlsRead(addr buf[0], buf.len)
                if n == -2:
                  break
              else:
                n = sockRecv(ws.conn.fd, addr buf[0], buf.len)
              if n > 0:
                ws.parseWsFrames(buf.toOpenArray(0, n - 1))
                if ws.conn.state == Closed:
                  owner.releaseWs(ws)
                  return
                elif ws.conn.state == Closing:
                  ws.conn.loop.modify(fd, {Read})
                  return
              elif n == 0:
                if not ws.closeNotified and not ws.onClose.isNil:
                  ws.onClose(ws, 1000, "")
                ws.conn.close()
                owner.releaseWs(ws)
                return
              else:
                if sockWouldBlock():
                  break
                if sockInterrupted():
                  continue
                if not ws.onError.isNil:
                  ws.onError(ws, "recv error: " & $lastSocketError())
                ws.conn.close()
                owner.releaseWs(ws)
                return
          # Hup was reported but the drain neither parsed a close frame nor hit
          # EOF — the connection was lost without a close handshake.
          if Hup in ev and ws.conn.state == Connected:
            notifyClose(ws, 1006, "Connection lost")
            ws.conn.close()
            owner.releaseWs(ws)
    )

    # Fire onOpen
    if not ws.onOpen.isNil:
      ws.onOpen(ws)

    return ws

# ── WebSocket over HTTP/2 (RFC 8441 extended CONNECT) ────────────────────────

proc acceptWsH2*(
    req: H2Request,
    res: H2Response,
    onOpen: WsOpenCb = nil,
    onMessage: WsMessageCb = nil,
    onClose: WsCloseCb = nil,
    onError: WsErrorCb = nil,
    maxFrameSize: int = DefaultMaxFrameSize,
    protocols: openArray[string] = [],
    pingIntervalMs: int = 0,
    permessageDeflate: bool = false,
    idleTimeoutMs: int = 0
): WsConnection {.discardable.} =
  ## Upgrade an extended-CONNECT HTTP/2 stream to WebSocket (RFC 8441).
  ## Call from an `H2Server` (or async handler) route when
  ## `req.protocol == "websocket"`. Per RFC 8441 §5 there is no
  ## Sec-WebSocket-Key/Accept exchange: the `:protocol` pseudo-header
  ## replaces it, `sec-websocket-version: 13` is still required (a
  ## mismatch is answered `400` here), and the response is `:status 200`
  ## plus any selected subprotocol/extension headers, after which the
  ## stream carries raw RFC 6455 frames. Returns nil without touching
  ## `res` when `req` is not a websocket extended CONNECT, so the
  ## handler can fall through to normal routing; app-level rejections
  ## (origin, auth) should likewise return before calling this.
  ##
  ## The returned connection is not pooled and outlives the handler:
  ## inbound DATA feeds the frame parser, END_STREAM/RST/connection
  ## death run the usual close path, and `closeWs` ends the stream
  ## with END_STREAM. Works from both the sync handler and
  ## `asyncHandler` (headersSent exempts the stream from the
  ## fail-closed "no response" guard).
  if req.protocol != "websocket":
    return nil
  proc hv(name: string): string =
    for (n, v) in req.headers:
      if cmpIgnoreCase(n, name) == 0:
        return v
    ""
  if hv("sec-websocket-version") != "13":
    res.sendError(400, "Bad Request: missing Sec-WebSocket-Version")
    return nil

  # Subprotocol selection: first protocol the client offered that we
  # support, in the client's preference order (RFC 6455 §4.1), matching
  # the HTTP/1 upgrade path.
  var chosenProto = ""
  let requested = hv("sec-websocket-protocol")
  if requested.len > 0 and protocols.len > 0:
    for candidate in requested.split(','):
      let c = candidate.strip()
      if c.len == 0: continue
      for offered in protocols:
        if cmpIgnoreCase(c, offered) == 0:
          chosenProto = c
          break
      if chosenProto.len > 0: break

  # permessage-deflate (RFC 7692): accept only our stateless-only terms.
  let deflateOk = permessageDeflate and
    parseDeflateOffer(hv("sec-websocket-extensions"))

  let ws = newWsConnection(nil, maxFrameSize)
  ws.transport = wstH2
  ws.h2 = res.h2
  ws.h2StreamId = req.streamId
  ws.h2Res = res
  ws.wsLoop = res.h2.conn.loop
  ws.onOpen = onOpen
  ws.onMessage = onMessage
  ws.onClose = onClose
  ws.onError = onError
  ws.permessageDeflate = deflateOk
  ws.negotiatedProtocol = chosenProto
  ws.pingIntervalMs = pingIntervalMs
  ws.idleTimeoutMs = idleTimeoutMs
  ws.handshakeDone = true

  # Take over the stream before any DATA can arrive (same loop-thread
  # turn: frames queued behind these HEADERS process after we return).
  if res.h2.streams.hasKey(req.streamId):
    let st = res.h2.streams[req.streamId]
    st.extDataCb = proc(data: openArray[byte]) =
      if not ws.h2Closed:
        ws.parseWsFrames(data)
    st.extEndCb = proc() =
      ws.h2TransportClose("")

  if chosenProto.len > 0:
    discard res.header("sec-websocket-protocol", chosenProto)
  if deflateOk:
    discard res.header("sec-websocket-extensions", WsDeflateAccept)
  res.sendHeaders()

  ws.armServerPings()
  if idleTimeoutMs > 0:
    ws.armIdleTimeout()
  if not ws.onOpen.isNil:
    ws.onOpen(ws)
  ws

# ── WebSocket client ─────────────────────────────────────────────────────────

proc parseWsUrl*(url: string): tuple[host: string, port: int,
                                     path: string, tls: bool] =
  ## Parse a ws:// or wss:// URL into its components. Scheme case is
  ## insignificant; default ports are 80 (ws) and 443 (wss); a missing path
  ## defaults to "/". IPv6 hosts use bracket notation ([::1]:8080).
  ## Raises `WsError` on anything else.
  var u = url.strip()
  var rest: string
  if u.len > 5 and cmpIgnoreCase(u[0 .. 4], "ws://") == 0:
    rest = u[5 .. ^1]
  elif u.len > 6 and cmpIgnoreCase(u[0 .. 5], "wss://") == 0:
    rest = u[6 .. ^1]
    result.tls = true
  else:
    raise newException(WsError, "URL must start with ws:// or wss://")

  let slash = rest.find('/')
  if slash >= 0:
    result.path = rest[slash .. ^1]
    rest = rest[0 ..< slash]
  else:
    result.path = "/"

  # Strip userinfo if present (user:pass@host) — credentials are ignored.
  let at = rest.rfind('@')
  if at >= 0:
    rest = rest[(at + 1) .. ^1]

  if rest.len == 0:
    raise newException(WsError, "URL has no host")

  if rest[0] == '[':
    # [v6addr] or [v6addr]:port
    let close = rest.find(']')
    if close < 2:
      raise newException(WsError, "malformed IPv6 host")
    result.host = rest[1 ..< close]
    if close + 1 < rest.len:
      if rest[close + 1] != ':' or close + 2 >= rest.len:
        raise newException(WsError, "malformed port after IPv6 host")
      try:
        result.port = parseInt(rest[(close + 2) .. ^1])
      except ValueError:
        raise newException(WsError, "invalid port")
    else:
      result.port = if result.tls: 443 else: 80
  else:
    let colon = rest.rfind(':')
    if colon > 0:
      result.host = rest[0 ..< colon]
      try:
        result.port = parseInt(rest[(colon + 1) .. ^1])
      except ValueError:
        raise newException(WsError, "invalid port")
    else:
      result.host = rest
      result.port = if result.tls: 443 else: 80

  if result.port <= 0 or result.port > 65535:
    raise newException(WsError, "port out of range")
  if result.host.len == 0:
    raise newException(WsError, "URL has no host")

proc getProtocol*(ws: WsConnection): string {.inline.} =
  ## The subprotocol the server selected during the handshake ("" when none).
  ws.negotiatedProtocol

proc getProtocolView*(ws: WsConnection): tuple[data: ptr UncheckedArray[byte];
    len: int] {.inline.} =
  ## Zero-copy view of the negotiated subprotocol into connection storage
  ## (valid until the connection closes). Used by the libpowpow C ABI,
  ## which cannot bind the lent-style string copy across the boundary.
  if ws.negotiatedProtocol.len > 0:
    (cast[ptr UncheckedArray[byte]](unsafeAddr ws.negotiatedProtocol[0]),
     ws.negotiatedProtocol.len)
  else:
    (nil, 0)

proc armClientIdleTimeout(ws: WsConnection) =
  ## Client-side idle timeout. Unlike the server sweep, the application's
  ## `onClose` fires with 1001 before the local teardown, because a
  ## self-initiated close never produces an inbound close frame.
  let timeout = ws.idleTimeoutMs
  if timeout <= 0: return
  let lp = ws.wsLoopOf()
  if lp == nil: return
  if ws.idleTimer != TimerId(0):
    lp.cancelTimer(ws.idleTimer)
  let elapsed = int(min(int64(timeout), monoMs() - ws.lastActive))
  ws.idleTimer = lp.addTimer(max(timeout - elapsed, 1)) do (id: int):
    ws.idleTimer = TimerId(0)
    if not ws.wsIsOpen(): return
    if monoMs() - ws.lastActive >= ws.idleTimeoutMs:
      if not ws.onClose.isNil:
        ws.onClose(ws, 1001, "Idle timeout")
      ws.closeWs(1001, "Idle timeout")
    else:
      ws.armClientIdleTimeout()

proc isEstablished*(ws: WsConnection): bool {.inline.} =
  ## True once the client handshake completed and the transport is still open.
  ws.handshakeDone and ws.wsIsOpen()

proc armClientPings(ws: WsConnection) =
  ## Start the repeating client keepalive ping interval. Self-cancels once the
  ## session is no longer connected, so no explicit teardown is needed on
  ## abnormal drops.
  let interval = ws.pingIntervalMs
  if interval <= 0: return
  let loop = ws.wsLoopOf()
  if loop == nil: return
  ws.pingTimer = loop.addInterval(interval) do (id: int):
    if ws.wsIsOpen() and ws.handshakeDone:
      ws.sendPing()
    else:
      if ws.pingTimer != TimerId(0):
        loop.cancelTimer(TimerId(id))
        ws.pingTimer = TimerId(0)

proc prepareClientWs(maxFrameSize: int): WsConnection =
  ## Create a client-mode WsConnection with a fresh Sec-WebSocket-Key and
  ## per-connection mask, both sourced from the OS-seeded std/random RNG.
  result = newWsConnection(nil, maxFrameSize)
  result.clientMode = true
  var rng = initRand()
  var keyBytes: array[16, byte]
  for i in 0 ..< 16:
    keyBytes[i] = byte(rng.rand(255))
  result.clientKey = base64.encode(keyBytes)
  result.expectedAccept = computeAcceptKey(result.clientKey)
  for i in 0 ..< 4:
    result.sendMask[i] = uint8(rng.rand(255))

proc sendHandshakeRequest*(ws: WsConnection, path, host: string,
                           extraHeaders: openArray[(string, string)] = [],
                           protocols: openArray[string] = [],
                           deflate: bool = false) =
  ## Send the RFC 6455 client upgrade request over the connected TCP socket.
  ## `extraHeaders` are appended verbatim as `name: value` lines; `protocols`
  ## go out as one Sec-WebSocket-Protocol header and are remembered for
  ## validating the server's selection in `finishHandshake`.
  let p = if path.len > 0: path else: "/"
  let h = if host.len > 0: host else: "localhost"
  ws.offeredProtocols = @protocols
  ws.offerDeflate = deflate
  var req = "GET " & p & " HTTP/1.1\r\n" &
            "Host: " & h & "\r\n" &
            "Upgrade: websocket\r\n" &
            "Connection: Upgrade\r\n" &
            "Sec-WebSocket-Key: " & ws.clientKey & "\r\n" &
            "Sec-WebSocket-Version: 13\r\n"
  if deflate:
    req.add("Sec-WebSocket-Extensions: " & WsDeflateAccept & "\r\n")
  if protocols.len > 0:
    req.add("Sec-WebSocket-Protocol: " & join(protocols, ", ") & "\r\n")
  for (name, value) in extraHeaders:
    req.add(name & ": " & value & "\r\n")
  req.add("\r\n")
  discard ws.conn.send(req)

proc armClientHandshakeTimeout(ws: WsConnection, timeoutMs: int) =
  ## Close the connection if the handshake does not complete in time.
  if timeoutMs <= 0: return
  ws.handshakeTimer = ws.conn.loop.addTimer(timeoutMs) do (id: int):
    ws.handshakeTimer = TimerId(0)
    if not ws.handshakeDone:
      if not ws.onError.isNil:
        ws.onError(ws, "WebSocket handshake timed out")
      ws.conn.close()

proc finishHandshake(ws: WsConnection): bool =
  ## Advance the client handshake with the buffered response bytes. Returns
  ## true once the handshake phase is resolved — either upgraded (onOpen fired
  ## and any leftover bytes fed to the frame parser) or failed with the
  ## connection closed. Returns false when more data is required.
  const MaxHandshakeSize = 8192
  if ws.handshakeBuf.len > MaxHandshakeSize:
    if not ws.onError.isNil:
      ws.onError(ws, "WebSocket handshake response too large")
    ws.conn.close()
    return true
  var resp = newString(ws.handshakeBuf.len)
  if ws.handshakeBuf.len > 0:
    copyMem(addr resp[0], unsafeAddr ws.handshakeBuf[0], ws.handshakeBuf.len)
  let headerEnd = resp.find("\r\n\r\n")
  if headerEnd < 0:
    return false  # not enough data yet
  if ws.handshakeTimer != TimerId(0):
    ws.conn.loop.cancelTimer(ws.handshakeTimer)
    ws.handshakeTimer = TimerId(0)
  let lines = resp[0 ..< headerEnd].split("\r\n")
  var statusOk = false
  var acceptOk = false
  var statusLine = ""
  var serverProto = ""
  var serverExts = ""
  for i, line in lines:
    if i == 0:
      statusLine = line
      let parts = line.split(" ")
      statusOk = parts.len >= 2 and parts[1] == "101"
    else:
      let colon = line.find(":")
      if colon > 0:
        let name = line[0 ..< colon].strip().toLowerAscii()
        let value = line[colon + 1 .. ^1].strip()
        if name == "sec-websocket-accept":
          acceptOk = value == ws.expectedAccept
        elif name == "sec-websocket-protocol":
          serverProto = value
        elif name == "sec-websocket-extensions":
          if serverExts.len > 0: serverExts.add(", ")
          serverExts.add(value)
  if not statusOk:
    if not ws.onError.isNil:
      ws.onError(ws, "WebSocket handshake rejected (expected 101, got: " & statusLine & ")")
    ws.conn.close()
    return true
  if not acceptOk:
    if not ws.onError.isNil:
      ws.onError(ws, "WebSocket handshake failed: Sec-WebSocket-Accept mismatch")
    ws.conn.close()
    return true
  if ws.offeredProtocols.len > 0 and serverProto.len > 0:
    var protoOk = false
    for offered in ws.offeredProtocols:
      if cmpIgnoreCase(offered, serverProto) == 0:
        protoOk = true
        break
    if not protoOk:
      if not ws.onError.isNil:
        ws.onError(ws, "WebSocket handshake failed: server selected unoffered subprotocol \"" &
                   serverProto & "\"")
      ws.conn.close()
      return true
  ws.negotiatedProtocol = serverProto
  # Deflate is negotiated only when we offered it and the server answers
  # with the same stateless-only terms; anything else (context takeover,
  # window bits, or an unoffered extension) leaves the session uncompressed.
  ws.permessageDeflate = ws.offerDeflate and serverExts.len > 0 and
    parseDeflateOffer(serverExts)
  ws.handshakeBuf.setLen(0)
  ws.handshakeDone = true
  # Client keepalive: periodic pings plus the post-upgrade idle timeout
  # (shared with the server side). Both self-cancel on teardown.
  armClientPings(ws)
  if ws.idleTimeoutMs > 0:
    ws.armClientIdleTimeout()
  if not ws.onOpen.isNil:
    ws.onOpen(ws)
  let leftoverStart = headerEnd + 4
  if resp.len > leftoverStart:
    ws.parseWsFrames(resp.toOpenArrayByte(leftoverStart, resp.high))
  true

proc registerClientFd(ws: WsConnection) =
  ## Re-register the fd for raw WebSocket frame handling once the TCP
  ## connection is established. Drives the handshake to completion, then
  ## dispatches frames through `parseWsFrames`.
  let conn = ws.conn
  conn.loop.register(conn.fd.int, {Read}, edgeTriggered = true,
    callback = proc(fd: int, ev: set[EventType]) =
      if ws.conn == nil: return
      if Error in ev and Read notin ev:
        if not ws.handshakeDone:
          if not ws.onError.isNil:
            ws.onError(ws, "Connection lost during WebSocket handshake")
        else:
          notifyClose(ws, 1006, "Connection lost")
        ws.conn.close()
        return
      if Write in ev:
        if ws.conn.flushWriteBuffer():
          if ws.conn.state == Connected:
            ws.conn.loop.modify(fd, {Read})
      if Read in ev or Hup in ev:
        when iouEnabled:
          # Drain bytes a still-armed multishot RECV swallowed during the
          # takeover before the socket is read (see tcp.nim's buffer-select path).
          if ws.conn.pendingRead.len > 0:
            let pending = ws.conn.pendingRead
            ws.conn.pendingRead.setLen(0)
            if ws.handshakeDone:
              ws.parseWsFrames(pending)
            else:
              ws.handshakeBuf.add(pending)
              discard ws.finishHandshake()
            if ws.conn.state != Connected:
              return
        var buf: array[65536, byte]
        while true:
          when defined(windows):
            # On Windows/IOCP the bytes arrive buffered by the in-flight WSARecv;
            # a direct sockRecv returns WSAEWOULDBLOCK and the response stays
            # stranded. getReadData drains the platform's read buffer instead.
            let n = ws.conn.loop.platform.getReadData(
              ws.conn.fd.int,
              cast[ptr UncheckedArray[byte]](addr buf[0]), buf.len)
            if n > 0:
              if ws.handshakeDone:
                ws.parseWsFrames(buf.toOpenArray(0, n - 1))
                if ws.conn.state != Connected:
                  return
              else:
                ws.handshakeBuf.add(buf.toOpenArray(0, n - 1))
                if not ws.finishHandshake():
                  discard  # wait for more response bytes
                if ws.conn.state != Connected:
                  return
            elif n == 0:
              # Peer EOF: mirror the POSIX branch below (notifyClose is
              # already idempotent via closeNotified).
              if not ws.handshakeDone:
                if not ws.onError.isNil:
                  ws.onError(ws, "Connection closed during WebSocket handshake")
              else:
                notifyClose(ws, 1006, "")
              ws.conn.close()
              return
            else:
              break
          else:
            let n = sockRecv(ws.conn.fd, addr buf[0], buf.len)
            if n > 0:
              if ws.handshakeDone:
                ws.parseWsFrames(buf.toOpenArray(0, n - 1))
                if ws.conn.state != Connected:
                  return
              else:
                ws.handshakeBuf.add(buf.toOpenArray(0, n - 1))
                if not ws.finishHandshake():
                  discard  # wait for more response bytes
                if ws.conn.state != Connected:
                  return
            elif n == 0:
              if not ws.handshakeDone:
                if not ws.onError.isNil:
                  ws.onError(ws, "Connection closed during WebSocket handshake")
              else:
                notifyClose(ws, 1006, "")
              ws.conn.close()
              return
            else:
              if sockWouldBlock():
                break
              if sockInterrupted():
                continue
              if not ws.onError.isNil:
                ws.onError(ws, "recv error: " & $lastSocketError())
              ws.conn.close()
              return
        # Hup was reported but the drain neither parsed a close frame nor hit
        # EOF — the connection was lost without a close handshake.
        if Hup in ev and ws.conn.state == Connected:
          if not ws.handshakeDone:
            if not ws.onError.isNil:
              ws.onError(ws, "Connection lost during WebSocket handshake")
          else:
            notifyClose(ws, 1006, "Connection lost")
          ws.conn.close()
  )

proc upgradeToWs*(
    conn: Connection,
    path: string = "/",
    host: string = "",
    onOpen: WsOpenCb = nil,
    onMessage: WsMessageCb = nil,
    onClose: WsCloseCb = nil,
    onError: WsErrorCb = nil,
    maxFrameSize: int = DefaultMaxFrameSize,
    handshakeTimeoutMs: int = DefaultHandshakeTimeoutMs,
    extraHeaders: openArray[(string, string)] = [],
    protocols: openArray[string] = [],
    pingIntervalMs: int = 0,
    idleTimeoutMs: int = 0,
    permessageDeflate: bool = false,
): WsConnection =
  ## Upgrade an already-connected TCP `conn` to a WebSocket client. Sends the
  ## RFC 6455 handshake and takes over the fd for frame handling. `onOpen`
  ## fires once the server accepts the upgrade; `onError` fires (and the
  ## connection is closed) if the server rejects it or the handshake stalls.
  ## Returns the WsConnection so it can be stored for later sends.
  ##
  ## `extraHeaders` are sent verbatim in the upgrade request; `protocols` are
  ## offered as Sec-WebSocket-Protocol (the server's pick is validated and
  ## readable via `getProtocol`). `pingIntervalMs` enables client keepalive
  ## pings; `idleTimeoutMs` closes sessions that receive no frames for that
  ## long. `permessageDeflate` offers RFC 7692 compression (no-context-takeover
  ## only). The connection must NOT already be TLS-wrapped by this proc — pass
  ## a wrapped conn only if your transport set it up beforehand.
  let ws = prepareClientWs(maxFrameSize)
  ws.conn = conn
  ws.onOpen = onOpen
  ws.onMessage = onMessage
  ws.onClose = onClose
  ws.onError = onError
  ws.pingIntervalMs = pingIntervalMs
  ws.idleTimeoutMs = idleTimeoutMs
  ws.sendHandshakeRequest(path, host, extraHeaders, protocols, permessageDeflate)
  ws.armClientHandshakeTimeout(handshakeTimeoutMs)
  ws.registerClientFd()
  ws

proc connectWs*(
    loop: Loop,
    address: string,
    port: int,
    path: string = "/",
    host: string = "",
    onOpen: WsOpenCb = nil,
    onMessage: WsMessageCb = nil,
    onClose: WsCloseCb = nil,
    onError: WsErrorCb = nil,
    maxFrameSize: int = DefaultMaxFrameSize,
    handshakeTimeoutMs: int = DefaultHandshakeTimeoutMs,
    tlsCtx: SslContext = nil,
    extraHeaders: openArray[(string, string)] = [],
    protocols: openArray[string] = [],
    pingIntervalMs: int = 0,
    idleTimeoutMs: int = 0,
    permessageDeflate: bool = false,
): WsConnection =
  ## Non-blocking WebSocket client connect. DNS is resolved on the loop (see
  ## `connect`), then the TCP connection is upgraded to WebSocket via
  ## `upgradeToWs`. Returns the WsConnection immediately; the handshake runs
  ## asynchronously and `onOpen` fires when the upgrade completes.
  ##
  ## Pass a client `tlsCtx` (e.g. from `newClientTlsContext`) for wss://:
  ## TLS wraps the fresh TCP connection before the handshake goes out, with
  ## SNI taken from `host` (or the address). All other parameters forward to
  ## `upgradeToWs`.
  let ws = prepareClientWs(maxFrameSize)
  ws.onOpen = onOpen
  ws.onMessage = onMessage
  ws.onClose = onClose
  ws.onError = onError
  let effHost = if host.len > 0: host else: address
  # Copies for the closures (openArray params cannot be captured).
  let hdrs = @extraHeaders
  let protos = @protocols

  # TLS mode: the connection's built-in readiness watcher drives the OpenSSL
  # handshake and delivers plaintext through `onData`; a raw fd takeover would
  # read ciphertext. Plain mode keeps the edge-triggered takeover below.
  proc pump(conn: Connection, data: openArray[byte]) =
    if not ws.handshakeDone:
      ws.handshakeBuf.add(data)
      discard ws.finishHandshake()
    else:
      ws.parseWsFrames(data)

  loop.connect(address, port,
    onConnect = proc(conn: Connection) =
      ws.conn = conn
      if tlsCtx != nil:
        try:
          conn.wrapTls(tlsCtx, effHost)
        except CatchableError as e:
          if not ws.onError.isNil:
            ws.onError(ws, "TLS handshake failed: " & e.msg)
          conn.close()
          return
      ws.pingIntervalMs = pingIntervalMs
      ws.idleTimeoutMs = idleTimeoutMs
      ws.sendHandshakeRequest(path, effHost, hdrs, protos, permessageDeflate)
      ws.armClientHandshakeTimeout(handshakeTimeoutMs)
      if tlsCtx == nil:
        ws.registerClientFd()
    ,
    onData = proc(conn: Connection, data: openArray[byte]) =
      if tlsCtx != nil:
        pump(conn, data)
    ,
    onClose = proc(conn: Connection) =
      if not ws.handshakeDone and not ws.onError.isNil:
        ws.onError(ws, "Connection closed during WebSocket handshake")
    ,
    onError = proc(err: string) =
      if not ws.onError.isNil:
        ws.onError(ws, err)
  )
  ws

proc connectWsH2*(
    loop: Loop,
    address: string,
    port: int,
    path: string = "/",
    host: string = "",
    onOpen: WsOpenCb = nil,
    onMessage: WsMessageCb = nil,
    onClose: WsCloseCb = nil,
    onError: WsErrorCb = nil,
    maxFrameSize: int = DefaultMaxFrameSize,
    handshakeTimeoutMs: int = DefaultHandshakeTimeoutMs,
    tlsCtx: SslContext = nil,
    extraHeaders: openArray[(string, string)] = [],
    protocols: openArray[string] = [],
    pingIntervalMs: int = 0,
    idleTimeoutMs: int = 0,
    permessageDeflate: bool = false
): WsConnection =
  ## Non-blocking WebSocket client over HTTP/2 (RFC 8441 extended
  ## CONNECT). Opens a dedicated h2c connection (prior knowledge) or,
  ## with `tlsCtx`, an h2 TLS connection (the context must advertise
  ## ALPN `h2`), waits for the peer's
  ## `SETTINGS_ENABLE_CONNECT_PROTOCOL`, then bootstraps one stream:
  ## `:method CONNECT`, `:protocol websocket`, `sec-websocket-version:
  ## 13`, plus offered subprotocols/extensions/extra headers. `onOpen`
  ## fires once the server answers `:status 200` (and any selected
  ## subprotocol was among those offered); rejections, a missing
  ## setting, and stalls surface through `onError`. The connection
  ## multiplexes normally: other `H2ClientConn.request` traffic can
  ## share `ws.h2Client` while the socket is open.
  let ws = prepareClientWs(maxFrameSize)
  ws.transport = wstH2
  ws.wsLoop = loop
  ws.onOpen = onOpen
  ws.onMessage = onMessage
  ws.onClose = onClose
  ws.onError = onError
  ws.pingIntervalMs = pingIntervalMs
  ws.idleTimeoutMs = idleTimeoutMs
  let effHost = if host.len > 0: host else: address
  # Copies for the closures (openArray params cannot be captured).
  let hdrs = @extraHeaders
  let protos = @protocols
  ws.offeredProtocols = protos
  ws.offerDeflate = permessageDeflate
  var started = false

  proc failHandshake(msg: string) =
    if ws.h2Closed: return
    ws.h2Closed = true
    ws.cancelWsTimers()
    if not ws.onError.isNil:
      ws.onError(ws, msg)

  proc openStream(c: H2ClientConn) =
    if ws.h2Closed or started: return
    started = true
    ws.h2Client = c
    ws.h2 = c.h2
    var hs = @[
      HpackHeader(name: ":method", value: "CONNECT"),
      HpackHeader(name: ":protocol", value: "websocket"),
      HpackHeader(name: ":scheme",
                  value: if tlsCtx != nil: "https" else: "http"),
      HpackHeader(name: ":path", value: if path.len > 0: path else: "/"),
      HpackHeader(name: ":authority", value: effHost),
      HpackHeader(name: "sec-websocket-version", value: "13"),
    ]
    if permessageDeflate:
      hs.add(HpackHeader(name: "sec-websocket-extensions",
                         value: WsDeflateAccept))
    if protos.len > 0:
      hs.add(HpackHeader(name: "sec-websocket-protocol",
                         value: join(protos, ", ")))
    for (name, value) in hdrs:
      hs.add(HpackHeader(name: name.toLowerAscii(), value: value))
    let sid = c.h2.openClientStreamEx(hs,
      headCb = proc(status: int,
                    headers: seq[(string, string)]) =
        if ws.handshakeTimer != TimerId(0):
          loop.cancelTimer(ws.handshakeTimer)
          ws.handshakeTimer = TimerId(0)
        if status != 200:
          failHandshake("WebSocket over HTTP/2 rejected (status " &
                        $status & ")")
          if ws.h2StreamId != 0:
            c.h2.failClientStream(ws.h2StreamId,
                                  "handshake rejected", H2ProtocolError)
          return
        var serverProto = ""
        var serverExts = ""
        for (n, v) in headers:
          if cmpIgnoreCase(n, "sec-websocket-protocol") == 0:
            serverProto = v
          elif cmpIgnoreCase(n, "sec-websocket-extensions") == 0:
            if serverExts.len > 0: serverExts.add(", ")
            serverExts.add(v)
        if protos.len > 0 and serverProto.len > 0:
          var protoOk = false
          for offered in protos:
            if cmpIgnoreCase(offered, serverProto) == 0:
              protoOk = true
              break
          if not protoOk:
            failHandshake("WebSocket handshake failed: server selected " &
                          "unoffered subprotocol \"" & serverProto & "\"")
            if ws.h2StreamId != 0:
              c.h2.failClientStream(ws.h2StreamId,
                                    "handshake rejected", H2ProtocolError)
            return
        ws.negotiatedProtocol = serverProto
        # Deflate negotiated only when offered and answered with the
        # same stateless-only terms (mirrors the HTTP/1 client).
        ws.permessageDeflate = permessageDeflate and serverExts.len > 0 and
          parseDeflateOffer(serverExts)
        ws.handshakeDone = true
        ws.armClientPings()
        if ws.idleTimeoutMs > 0:
          ws.armClientIdleTimeout()
        if not ws.onOpen.isNil:
          ws.onOpen(ws)
      ,
      dataCb = proc(data: openArray[byte]) =
        if ws.handshakeDone and not ws.h2Closed:
          ws.parseWsFrames(data)
      ,
      endCb = proc(err: string) =
        ws.h2TransportClose(err)
    )
    if sid < 0:
      failHandshake("WebSocket over HTTP/2 stream refused")
      c.close()
      return
    ws.h2StreamId = sid

  proc onReady(c: H2ClientConn, err: string) =
    if err.len > 0:
      failHandshake(err)
      return
    if c == nil:
      failHandshake("WebSocket connection failed")
      return
    if c.h2.peerEnableConnect:
      openStream(c)
    else:
      # The peer's SETTINGS land after `onConn`: chain the apply hook
      # and open the stream only once ENABLE_CONNECT_PROTOCOL arrives
      # (the handshake timer bounds the wait).
      let orig = c.h2.onSettingsApplied
      c.h2.onSettingsApplied = proc(h: H2Conn) =
        if orig != nil:
          orig(h)
        if h.peerEnableConnect:
          openStream(c)

  if handshakeTimeoutMs > 0:
    ws.handshakeTimer = loop.addTimer(handshakeTimeoutMs) do (id: int):
      ws.handshakeTimer = TimerId(0)
      if not ws.handshakeDone:
        failHandshake("WebSocket handshake timed out")
        if ws.h2Client != nil:
          ws.h2Client.close()

  if tlsCtx != nil:
    connectH2Tls(loop, address, port, tlsCtx, onReady)
  else:
    connectH2(loop, address, port, onReady)
  ws
