# A high-performance, event notification library for Nim.
#
# (c) 2026 George Lemon | MIT License
#          Made by Humans from OpenPeeps
#          https://github.com/openpeeps/powpow

## powpow/proto/http2conn.nim — HTTP/2 connection state machine + h2c server.
##
## Shared `H2Conn` framing core (RFC 7540 §5–§6) with a server role (this
## milestone) and room for the client role (M4): connection preface,
## SETTINGS exchange, stream lifecycle, HPACK block reassembly across
## CONTINUATION, receive/send flow control, and GOAWAY draining.
##
## `H2Server` serves cleartext (h2c) with prior knowledge (§3.4) and
## `Upgrade: h2c` (§3.2) on one port, or `h2` over TLS (ALPN) when built
## with `sslCtx`. The TLS port is h2-only: other ALPN outcomes are closed.
## Handler API is H2-native (`H2Request`/`H2Response`); sharing the H1
## `OnRequestCallback` is M5 work.
##
## Deliberate simplifications, all documented at the call site:
## - PRIORITY is validated and stored as a per-stream weight for deficit
##   round-robin DATA scheduling (the dependency tree is not tracked).
## - PUSH_PROMISE is a connection error (push deferred).
##
## Request bodies spill to tempfiles past `streamThreshold` (bounded RAM);
## responses stream via `sendHeaders`/`sendChunk`/`finish`; per-stream
## inactivity timeouts are opt-in (`streamTimeoutMs`).

import std/[tables, strutils, sequtils, base64, os, oids]
when defined(features.powpow.asyncio):
  import ../asyncio/[futures, asyncmacro, timers]
else:
  import std/asyncdispatch
import pkg/multipart

import ../net/tcp
import ../net/tls
import ../loop
import ./http2
import ./hpack

type
  H2Role* = enum
    H2ServerRole, H2ClientRole

  H2StreamState* = enum
    HsOpen, HsHalfClosedRemote, HsHalfClosedLocal, HsClosed

  H2Stream* = ref object
    id*: int32
    state*: H2StreamState
    reqHeaders*: seq[HpackHeader]
    reqBody*: seq[byte]
    respHeaders*: seq[HpackHeader]
    respBody*: seq[byte]
    clientCb*: H2ClientCallback
    extConnect*: bool       ## RFC 8441 extended CONNECT: dispatched at
      ## HEADERS time, inbound DATA delivered to `extDataCb` instead of
      ## accumulating into `reqBody`
    extDataCb*: proc(data: openArray[byte]) {.closure.}
    extEndCb*: proc() {.closure.}
      ## Fired exactly once when an extConnect stream ends (END_STREAM,
      ## RST_STREAM, teardown, or connection death), before/without any
      ## further dispatch. The WS-over-H2 transport hooks its close path
      ## here.
    clientDataCb*: proc(data: openArray[byte]) {.closure.}
    clientHeadCb*: proc(status: int,
                        headers: seq[(string, string)]) {.closure.}
    clientEndCb*: proc(err: string) {.closure.}
      ## Client streaming mode (openClientStreamEx): header/data/end
      ## callbacks replace the whole-response `clientCb` accumulation.
    clientHeadDone*: bool   ## `clientHeadCb` already fired
    recvWindow*: int32
    sendWindow*: int32
    weight*: int               ## DATA scheduling weight (1..256, default 16)
    bodyFile*: File            ## tempfile while a big upload spills (server)
    bodyPath*: string          ## its path ("" when buffered)
    bodyStreamed*: bool        ## body bytes went/are going to `bodyFile`
    bodyLen*: int64            ## total request bytes (buffered + spilled)
    lastActiveMs*: int64       ## last inbound frame (streamTimeoutMs sweep)
    windowBase*: int32         ## autotuned receive window (starts 65535)
    zeroStalls*: int           ## consecutive exhausted-window top-ups

  H2ClientResponse* = object
    ## A complete response as delivered to `H2ClientCallback`.
    status*: int
    headers*: seq[(string, string)]
    body*: seq[byte]

  H2ClientCallback* = proc(resp: H2ClientResponse,
                           err: string) {.closure.}
    ## `err == ""` on success. Errors: `"reset by peer"`, `"refused"`,
    ## `"goaway"`, `"closed"`, `"protocol error"`. Plain `closure` (like
    ## the TCP layer) so callers may capture locals.

  H2Request* = object
    streamId*: int32
    meth*: string
    path*: string
    scheme*: string
    authority*: string
    headers*: seq[(string, string)]
    body*: seq[byte]
    streamPath*: string  ## tempfile for spilled uploads ("" when buffered)
    protocol*: string    ## :protocol pseudo-header (extended CONNECT, "" if none)
    clientIp*: string

  H2Response* = ref object
    h2*: H2Conn
    streamId*: int32
    status*: uint16
    headers*: seq[(string, string)]
    sent*: bool         ## terminal: send()/finish()/reset() ran
    headersSent*: bool  ## HEADERS emitted (sendHeaders or send)

  OnH2RequestCallback* = proc(req: H2Request,
                              res: H2Response) {.closure, gcsafe.}

  OnAsyncH2RequestCallback* = proc(req: H2Request,
                                   res: H2Response): Future[void] {.closure.}
    ## Async H2 handler, awaited via `asyncdispatch`. Set as
    ## `H2Server.asyncHandler` and drive with `runAsync`/`startAsync`.
    ## `H2Request` is a value type and `H2Response` a fresh ref per stream,
    ## so nothing is pooled under the handler and sibling streams multiplex
    ## unaffected while one awaits. Late completions are safe: every send
    ## guards on the stream still being open. Deliberately NOT `gcsafe`
    ## (same rationale as H1's async handler): the handler always runs on
    ## the loop thread.

  H2PendingWrite = object
    sid: int32
    data: seq[byte]
    offset: int
    endStream: bool

  H2ConnState = enum
    CsSniff, CsPreface, CsReady, CsDraining, CsClosed

  H2Conn* = ref object
    conn*: Connection
    role*: H2Role
    state*: H2ConnState
    parser*: H2FrameParser
    encCtx*: HpackContext
    decCtx*: HpackContext
    streams*: Table[int32, H2Stream]
    sniffBuf*: seq[byte]
    fragStream*: int32   ## Stream with an open HEADERS block, -1 when none.
    fragBuf*: seq[byte]
    fragEndStream*: bool ## The opening HEADERS carried END_STREAM.
    prefaceSettingsSeen*: bool
    lastPeerSid*: int32
    openCount*: int
    recvWindow*: int32
    sendWindow*: int32
    peerInitWindow*: int32
    peerMaxFrame*: int
    peerMaxConcurrent*: int
    nextStreamId*: int32
    maxConcurrentLocal*: int
    maxHeaderList*: int
    maxBody*: int
    streamThreshold*: int     ## spill uploads past this many bytes (0 = never)
    connectProtocol*: bool    ## advertise + honor RFC 8441 extended CONNECT
    peerEnableConnect*: bool  ## peer SETTINGS_ENABLE_CONNECT_PROTOCOL
    peerAckedSettings*: bool
    goawayReceived*: bool
    goawaySent*: bool
    autotuneCap*: int32    ## per-stream receive-window growth bound
    initialWindow*: int32  ## per-stream initial receive window
    connAutotuneCap*: int32 ## connection receive-window growth bound
    connWindowBase*: int32  ## autotuned connection receive window
    connZeroStalls*: int    ## consecutive saturated-window conn top-ups
    pending*: seq[H2PendingWrite]
    pendingBytes*: int       ## queued (unframed) DATA bytes across streams
    fragFrags*: int          ## CONTINUATION frames in the current header block
    fragBombs*: int          ## lifetime header-block budget violations
    onRequest*: OnH2RequestCallback
    onRequestAsync*: OnAsyncH2RequestCallback
      ## Per-connection snapshot of `H2Server.asyncHandler` at accept time
      ## (mirrors `onRequest`). When set, `dispatchStream` routes through it.
    onSettingsApplied*: proc(h2: H2Conn) {.closure.}
    onConnDeath*: proc(h2: H2Conn) {.closure.}
      ## Fired by `flushStagedH2` when the socket dies under a turn-end
      ## flush (e.g. peer vanished after bytes were staged). Owners that
      ## track liveness above the frame layer (the H2 client with its
      ## waiting queue) fail their pending work here — a dead socket
      ## produces no further loop events, so without this the streams
      ## would hang forever. Must be idempotent; must not stage.
    alpnChecked*: bool
    sendBuf*: seq[byte]  ## Staged outbound frames, flushed once per loop
      ## turn (see `flushStagedH2`). Batching many small frames into one
      ## `conn.send` is the single biggest h2 throughput lever: without it
      ## every HEADERS+DATA response costs 2 syscalls.
    sendStaged*: bool    ## True while queued in `h2StagedConns`.
    huffScratch*: seq[byte]  ## Reused Huffman scratch for response encodes.

  H2DrainCallback* = proc() {.closure, gcsafe.}
    ## Fired once on the loop thread when `drain` empties the server.

  H2Server* = ref object
    loop*: Loop
    ownsLoop*: bool
    tcp*: TcpServer
    handler*: OnH2RequestCallback
    asyncHandler*: OnAsyncH2RequestCallback
      ## Per-server async handler (see `OnAsyncH2RequestCallback`). When set,
      ## every stream is dispatched through it; `handler` is ignored.
    sslCtx*: SslContext
    conns*: Table[int, H2Conn]
    maxConcurrent*: int
    maxHeaderList*: int
    maxBody*: int
    streamTimeoutMs*: int      ## per-stream inactivity timeout (0 = off)
    streamThreshold*: int      ## spill uploads past this (0 = never spill)
    enableConnectProtocol*: bool  ## RFC 8441 extended CONNECT (default true)
    autotuneCap*: int          ## per-stream receive-window growth bound
    initialWindow*: int32      ## per-stream initial receive window
    connAutotuneCap*: int      ## connection receive-window growth bound
    draining*: bool            ## graceful shutdown in progress
    drainTimer: TimerId        ## force-close deadline while draining
    drainChecker: TimerId      ## completion poll while draining
    drainCb: H2DrainCallback   ## fired once when the last stream closes
    sweepTimer: TimerId        ## stream-timeout sweep (lazy, one per server)
    sweepStale: seq[int32]     ## scratch for the timeout sweep (no per-pass alloc)

const
  H2ConnMagic = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
  H2UpgradeMethods = ["GET ", "POST ", "PUT ", "HEAD ", "OPTIONS ", "DELETE ",
                      "PATCH ", "CONNECT ", "TRACE ", "PROPFIND ", "PROPPATCH ",
                      "MKCOL ", "COPY ", "MOVE ", "LOCK ", "UNLOCK "]
  H2DefaultMaxConcurrent* = 128
  H2DefaultMaxHeaderList* = 16 * 1024
  H2DefaultMaxBody* = 8 * 1024 * 1024
  H2DefaultStreamThreshold* = 64 * 1024
    ## Spill request bodies past this size (mirrors H1 MinStreamBodySize).
  H2AutotuneCap* = 4 * 1024 * 1024
    ## Receive-window autotune ceiling (flow-control growth bound).
  H2MaxPendingBytes* {.intdefine.} = 16 * 1024 * 1024
    ## Cap for queued (unframed) response DATA per connection: a stalled
    ## peer (tiny/closed windows) cannot grow `pending` without bound.
    ## Exceeding it resets the stream (INTERNAL_ERROR). Tune with
    ## `-d:H2MaxPendingBytes=<bytes>`.
  H2MaxBlockFrags* {.intdefine.} = 128
    ## Max CONTINUATION frames per header block: more fragments than this
    ## is a flood, not a header (each fragment carries at least the 9-byte
    ## frame header against the byte budget too). Tune with
    ## `-d:H2MaxBlockFrags=<n>`.
  H2FragBombLimit* {.intdefine.} = 2
    ## Header-block budget violations before the connection dies: the first
    ## kills only the offending stream (COMPRESSION_ERROR), the Nth is a
    ## connection error (COMPRESSION_ERROR + GOAWAY). Tune with
    ## `-d:H2FragBombLimit=<n>`.
  H2WindowTopUpAt = 32768
  H2SniffCap = 8192
  H2SendBufCap* {.intdefine.} = 65536
    ## Per-connection staging cap: `stageFrame` flushes inline past this so
    ## a bulk sender cannot grow `sendBuf` without bound. Tune with
    ## `-d:H2SendBufCap=<bytes>`.

var h2StagedConns {.threadvar.}: seq[H2Conn]
  ## Conns with staged bytes, drained by `flushStagedH2` at turn end.
  ## Thread-local: each loop/worker thread owns its conns, no locking.

proc flushSendBuf*(h2: H2Conn) =
  ## Emit staged bytes in a single `conn.send`. Partial writes fall back to
  ## the connection's own `writeBuf` machinery, which preserves FIFO order
  ## with later stages. Bytes are dropped only when the socket itself is
  ## unusable — NOT on `CsClosed`: teardown paths (GOAWAY + close) stage
  ## and flush inline after marking the conn closed.
  if h2.sendBuf.len == 0:
    return
  if h2.conn.state != Connected:
    h2.sendBuf.setLen(0)
    return
  let n = h2.conn.send(h2.sendBuf)
  h2.sendBuf.setLen(0)  # keep capacity for the next turn

proc flushStagedH2*() =
  ## Turn-end hook: flush every conn that staged frames this turn. Conns
  ## that closed mid-turn drop their staged bytes (teardown paths already
  ## flushed inline). A conn whose socket dies under the flush fires
  ## `onConnDeath` — it will see no further loop events. The batch is
  ## moved out first so death callbacks cannot corrupt the queue.
  if h2StagedConns.len == 0:
    return
  var batch = move(h2StagedConns)
  for h2 in batch:
    h2.sendStaged = false
    if h2.conn.loop != nil and h2.conn.loop.closed:
      # Staged by a loop that has since closed (its final turn never
      # flushed): the fd numbers may already be reused by sockets of a
      # newer loop, so sending (or firing onConnDeath into the dead
      # loop's callbacks) would corrupt unrelated connections. Drop
      # the bytes; the dead loop's teardown already closed the sockets.
      h2.sendBuf.setLen(0)
      continue
    if h2.state == CsClosed or h2.conn.state != Connected:
      h2.sendBuf.setLen(0)
    else:
      h2.flushSendBuf()
    if h2.conn.state != Connected and h2.onConnDeath != nil:
      h2.onConnDeath(h2)

proc ensureH2FlushHook*(loop: Loop) =
  ## Register the turn-end flush on `loop` (once per loop, via tag dedupe).
  loop.addTurnEndHook("h2flush", flushStagedH2)

proc stageFrame*(h2: H2Conn, data: openArray[byte]) =
  ## Buffer an encoded frame for the turn-end flush instead of a syscall.
  if data.len == 0:
    return
  if not h2.sendStaged:
    h2.sendStaged = true
    h2StagedConns.add(h2)
  let off = h2.sendBuf.len
  h2.sendBuf.setLen(off + data.len)
  copyMem(addr h2.sendBuf[off], unsafeAddr data[0], data.len)
  if h2.sendBuf.len >= H2SendBufCap:
    h2.flushSendBuf()

proc stageFrame*(h2: H2Conn, s: string) =
  ## String variant (H1 upgrade interim responses).
  if s.len == 0:
    return
  if not h2.sendStaged:
    h2.sendStaged = true
    h2StagedConns.add(h2)
  let off = h2.sendBuf.len
  h2.sendBuf.setLen(off + s.len)
  copyMem(addr h2.sendBuf[off], unsafeAddr s[0], s.len)
  if h2.sendBuf.len >= H2SendBufCap:
    h2.flushSendBuf()

proc markStaged(h2: H2Conn) {.inline.} =
  ## Enqueue `h2` for the turn-end flush ahead of direct `sendBuf` appends
  ## (used by the Into-style encoders that stage without intermediaries).
  if not h2.sendStaged:
    h2.sendStaged = true
    h2StagedConns.add(h2)

proc checkSendCap(h2: H2Conn) {.inline.} =
  ## Bound `sendBuf` for bulk senders: flush inline past the cap.
  if h2.sendBuf.len >= H2SendBufCap:
    h2.flushSendBuf()

proc appendUint(buf: var seq[byte], v: int) =
  ## Decimal digits, no `$` allocation.
  if v == 0:
    buf.add(byte('0'))
    return
  var tmp: array[20, byte]
  var n = 0
  var x = v
  while x > 0:
    tmp[n] = byte(ord('0') + x mod 10)
    inc n
    x = x div 10
  for i in countdown(n - 1, 0):
    buf.add(tmp[i])

proc digitCount(v: int): int =
  if v == 0:
    return 1
  var x = v
  while x > 0:
    inc result
    x = x div 10

const emptyH2Body*: seq[byte] = @[]
  ## Typed empty body for header-only responses (no allocation).

proc discardStreamBody(stream: H2Stream) {.gcsafe.}
  ## Forward declaration: drop a stream's spilled upload (defined below,
  ## next to handleData). Called by every stream teardown path.

{.push gcsafe.}
## Frame staging, teardown and response serializers run on the loop thread
## only (sync dispatch, async completion via the cooperative pump), like
## H1's send path — hence the shared `gcsafe` marking, which also lets
## `{.async.}` handlers call the response API without tripping the
## closure-conversion GC-safety proof.

# ── Connection / stream teardown ────────────────────────────────────

proc purgePending(h2: H2Conn, sid: int32) {.gcsafe.} =
  ## Drop queued bytes for a retired stream so the pending-bytes cap
  ## accounting stays exact (flushPending otherwise only meets them lazily).
  var i = 0
  while i < h2.pending.len:
    if h2.pending[i].sid == sid:
      h2.pendingBytes -= h2.pending[i].data.len - h2.pending[i].offset
      h2.pending.delete(i)
    else:
      inc i

proc connError(h2: H2Conn, code: H2ErrorCode) =
  ## Connection error: GOAWAY + TCP close. Idempotent.
  ## The GOAWAY must reach the peer before the socket tears down: an abortive
  ## RST close (SO_LINGER=0) can discard kernel-buffered bytes that the peer
  ## has not read yet — on Windows the ACK + GOAWAY sent just before the RST
  ## never arrive. Flush, then FIN (shutdown WR) so the peer reads GOAWAY +
  ## FIN in order; the socket is reclaimed when the peer's FIN/EOF arrives
  ## (same reclamation as the Linux graceful path in closeAfterDrain).
  if h2.state == CsClosed:
    return
  h2.state = CsClosed
  if not h2.goawaySent:
    h2.goawaySent = true
    h2.stageFrame(encodeGoaway(h2.lastPeerSid, code))
    h2.flushSendBuf()  # teardown follows: cannot wait for turn end
  when iouEnabled:
    h2.conn.close()
  else:
    discard h2.conn.flushWriteBuffer()
    if h2.conn.state == Connected:
      h2.conn.shutdown()

proc maybeDrain(h2: H2Conn) =
  ## After our peer asked to go away, close once in-flight streams finish.
  if h2.goawayReceived and h2.openCount <= 0 and not h2.goawaySent:
    h2.goawaySent = true
    if h2.state != CsClosed:
      h2.stageFrame(encodeGoaway(h2.lastPeerSid, H2NoError))
      h2.flushSendBuf()  # close() follows: cannot wait for turn end
    h2.state = CsClosed
    h2.conn.close()

proc streamError(h2: H2Conn, sid: int32, code: H2ErrorCode) =
  ## Stream error: RST_STREAM + drop stream state.
  var endCb: proc() {.closure, gcsafe.}
  if h2.streams.hasKey(sid):
    endCb = cast[type(endCb)](h2.streams[sid].extEndCb)
    h2.streams[sid].extEndCb = nil
    h2.streams[sid].discardStreamBody()
    h2.streams.del(sid)
    dec h2.openCount
  h2.purgePending(sid)
  if h2.state != CsClosed:
    h2.stageFrame(encodeRstStream(sid, code))
  h2.maybeDrain()
  if endCb != nil:
    endCb()

proc closeStream(h2: H2Conn, sid: int32) =
  var endCb: proc() {.closure, gcsafe.}
  if h2.streams.hasKey(sid):
    endCb = cast[type(endCb)](h2.streams[sid].extEndCb)
    h2.streams[sid].extEndCb = nil
    h2.streams[sid].discardStreamBody()
    h2.streams.del(sid)
    dec h2.openCount
  h2.purgePending(sid)
  h2.maybeDrain()
  if endCb != nil:
    endCb()

proc queuePending(h2: H2Conn, sid: int32, data: seq[byte], offset: int,
                  endStream: bool): bool =
  ## Append an owned queue entry, enforcing the pending-bytes cap. Returns
  ## false when the cap would blow: the stream is reset (INTERNAL_ERROR)
  ## and its other queued bytes are dropped.
  let queued = data.len - offset
  if h2.pendingBytes + queued > H2MaxPendingBytes:
    h2.streamError(sid, H2InternalError)
    h2.purgePending(sid)
    return false
  h2.pending.add(H2PendingWrite(sid: sid, data: data, offset: offset,
                                endStream: endStream))
  h2.pendingBytes += queued
  true

proc sendWindowUpdate(h2: H2Conn, sid: int32, increment: uint32) =
  h2.stageFrame(encodeWindowUpdate(sid, increment))

proc topUpRecv(h2: H2Conn, sid: int32, stream: H2Stream) =
  ## Restore connection- and stream-level receive windows past the
  ## threshold so well-behaved senders never stall. Both levels autotune:
  ## when a sender keeps the pipe full (two consecutive top-ups from below
  ## two max-frames), the window doubles up to its cap — bulk uploads
  ## converge on fewer WINDOW_UPDATEs without unbounded receive buffering.
  if h2.recvWindow < H2WindowTopUpAt:
    if h2.recvWindow < 2 * h2.peerMaxFrame:
      inc h2.connZeroStalls
      if h2.connZeroStalls >= 2:
        h2.connZeroStalls = 0
        h2.connWindowBase = min(h2.connWindowBase * 2, h2.connAutotuneCap)
    else:
      h2.connZeroStalls = 0
    let inc = uint32(int(h2.connWindowBase) - int(h2.recvWindow))
    h2.recvWindow = h2.connWindowBase
    h2.sendWindowUpdate(0, inc)
  if stream.recvWindow < H2WindowTopUpAt:
    if stream.recvWindow < 2 * h2.peerMaxFrame:
      inc stream.zeroStalls
      if stream.zeroStalls >= 2:
        stream.zeroStalls = 0
        stream.windowBase = min(stream.windowBase * 2, h2.autotuneCap)
    else:
      stream.zeroStalls = 0
    let inc = uint32(int(stream.windowBase) - int(stream.recvWindow))
    stream.recvWindow = stream.windowBase
    h2.sendWindowUpdate(sid, inc)

{.pop.}
# ── SETTINGS ──────────────────────────────────────────────────────────

proc applyPeerSettings(h2: H2Conn, settings: seq[H2Setting]) =
  for s in settings:
    case int(s.id)
    of 1:  # HEADER_TABLE_SIZE: caps our encoder.
      h2.encCtx.maxAllowedSize = int(s.value)
      if h2.encCtx.maxTableSize > int(s.value):
        h2.encCtx.setMaxTableSize(int(s.value))
    of 2:  # ENABLE_PUSH: accepted and ignored (push deferred).
      discard
    of 3:  # MAX_CONCURRENT_STREAMS: caps streams a client may open.
      h2.peerMaxConcurrent = int(s.value)
    of 4:  # INITIAL_WINDOW_SIZE.
      if s.value > uint32(H2MaxWindowSize):
        h2.connError(H2FlowControlError)
        return
      let delta = int(s.value) - int(h2.peerInitWindow)
      h2.peerInitWindow = int32(s.value)
      for _, st in h2.streams.mpairs:
        if st.state == HsOpen or st.state == HsHalfClosedRemote:
          let w = int64(st.sendWindow) + int64(delta)
          if w > int64(H2MaxWindowSize):
            h2.connError(H2FlowControlError)
            return
          st.sendWindow = int32(w)
    of 5:  # MAX_FRAME_SIZE.
      if s.value < uint32(H2MaxFrameSizeMin) or
         s.value > uint32(H2MaxFrameSizeMax):
        h2.connError(H2ProtocolError)
        return
      h2.peerMaxFrame = int(s.value)
    of 6:  # MAX_HEADER_LIST_SIZE: advisory, stored.
      discard
    of 8:  # ENABLE_CONNECT_PROTOCOL (RFC 8441): extended CONNECT gate.
      h2.peerEnableConnect = s.value == 1
    else:
      discard  # Unknown settings are ignored (§6.5).

proc handleSettings(h2: H2Conn, f: H2Frame) =
  if (f.flags and H2FlagAck) != 0:
    h2.peerAckedSettings = true
    return
  var settings: seq[H2Setting]
  try:
    settings = f.decodeSettings()
  except H2Error as e:
    h2.connError(e.code)
    return
  h2.applyPeerSettings(settings)
  if h2.state == CsClosed:
    return
  h2.stageFrame(encodeSettingsAck())
  if h2.onSettingsApplied != nil:
    h2.onSettingsApplied(h2)

# ── Response path ─────────────────────────────────────────────────────
{.push gcsafe.}

proc flushPending(h2: H2Conn) =
  ## Drain queued DATA with deficit round-robin across backlogged streams
  ## (RFC 7540 §5.3, flat weights — no dependency tree): each stream sends
  ## up to `weight/16` max-frames per round. Per-stream byte order is
  ## preserved; a stream stalled on its own window never blocks other
  ## streams (only connection-window exhaustion stops the drain). Frames are
  ## staged straight into `sendBuf` (no per-chunk frame allocation).
  if h2.pending.len == 0:
    return
  # Prune retired streams up front (their bytes are dropped, cap refunded).
  var k = 0
  while k < h2.pending.len:
    if h2.streams.hasKey(h2.pending[k].sid):
      inc k
    else:
      h2.pendingBytes -= h2.pending[k].data.len - h2.pending[k].offset
      h2.pending.delete(k)
  if h2.pending.len == 0:
    h2.checkSendCap()
    return
  # Backlogged streams in first-appearance order (stable across rounds).
  var order: seq[int32] = @[]
  for p in h2.pending:
    if p.sid notin order:
      order.add(p.sid)
  var madeProgress = true
  while madeProgress and h2.pending.len > 0:
    if h2.state == CsClosed:
      return
    madeProgress = false
    if h2.sendWindow <= 0:
      break # connection window blocks every stream
    for sid in order:
      if h2.state == CsClosed or h2.sendWindow <= 0:
        break
      if not h2.streams.hasKey(sid):
        continue
      let stream = h2.streams[sid]
      var quantum = max(1, stream.weight * h2.peerMaxFrame div 16)
      while quantum > 0:
        if h2.sendWindow <= 0:
          break
        var idx = -1
        for i in 0 ..< h2.pending.len:
          if h2.pending[i].sid == sid:
            idx = i
            break
        if idx < 0:
          break # stream drained this round
        var head = h2.pending[idx]
        let avail = min([h2.sendWindow, stream.sendWindow,
                         int32(h2.peerMaxFrame), int32(quantum)])
        if avail <= 0:
          break # stream window shut: next stream, same round
        let n = min(avail, int32(head.data.len - head.offset))
        let last = head.offset + int(n) == head.data.len and head.endStream
        var flags: uint8 = 0
        if last:
          flags = flags or H2FlagEndStream
        markStaged(h2)
        encodeFrameInto(h2.sendBuf, 0, flags, head.sid,
          head.data.toOpenArray(head.offset, head.offset + int(n) - 1))
        h2.sendWindow -= n
        stream.sendWindow -= n
        h2.pendingBytes -= int(n)
        quantum -= int(n)
        madeProgress = true
        head.offset += int(n)
        if head.offset >= head.data.len:
          h2.pending.delete(idx)
          if last and h2.streams.hasKey(head.sid):
            # Mirror sendDataChunked: only a half-closed (remote) stream is
            # done; otherwise we are half-closed (local) and still expect
            # the peer's END_STREAM (client request path).
            if h2.streams[head.sid].state == HsHalfClosedRemote:
              h2.closeStream(head.sid)
            else:
              h2.streams[head.sid].state = HsHalfClosedLocal
        else:
          h2.pending[idx] = head
  h2.checkSendCap()

proc sendDataChunked(h2: H2Conn, sid: int32, body: openArray[byte],
                     endStream: bool) =
  ## Stage DATA frames straight into `sendBuf` (single copy). `body` is
  ## borrowed — only the flow-control stall path copies the remainder into
  ## an owned `pending` entry.
  var offset = 0
  while offset < body.len:
    if not h2.streams.hasKey(sid) or h2.state == CsClosed:
      return
    let stream = h2.streams[sid]
    let avail = min([h2.sendWindow, stream.sendWindow,
                     int32(h2.peerMaxFrame)])
    if avail <= 0:
      var owned = newSeq[byte](body.len - offset)
      if owned.len > 0:
        copyMem(addr owned[0], unsafeAddr body[offset], owned.len)
      # Cap-checked queueing: a stalled peer cannot grow `pending` without
      # bound (a tripped cap resets the stream inside queuePending).
      discard h2.queuePending(sid, owned, 0, endStream)
      return
    let n = min(avail, int32(body.len - offset))
    let last = offset + int(n) == body.len and endStream
    var flags: uint8 = 0
    if last:
      flags = flags or H2FlagEndStream
    markStaged(h2)
    encodeFrameInto(h2.sendBuf, 0, flags, sid,
      body.toOpenArray(offset, offset + int(n) - 1))
    h2.sendWindow -= n
    stream.sendWindow -= n
    offset += int(n)
  if offset >= body.len and endStream and h2.streams.hasKey(sid):
    if h2.streams[sid].state == HsHalfClosedRemote:
      h2.closeStream(sid)
    else:
      h2.streams[sid].state = HsHalfClosedLocal
  h2.checkSendCap()

proc respond431(h2: H2Conn, sid: int32) =
  ## Oversize header block → HTTP 431 + close the stream (§10.5).
  if not h2.streams.hasKey(sid):
    return
  let blk =
    try:
      h2.encCtx.encode(@[HpackHeader(name: ":status", value: "431")])
    except HpackError:
      h2.streamError(sid, H2InternalError)
      return
  h2.stageFrame(encodeHeaders(sid, blk, endStream = false))
  var body = newSeq[byte]("Request Header Fields Too Large".len)
  const msg = "Request Header Fields Too Large"
  for i, c in msg:
    body[i] = byte(c)
  h2.sendDataChunked(sid, body, endStream = true)
  # Done with this stream regardless of which half closed first.
  if h2.streams.hasKey(sid):
    h2.closeStream(sid)

proc status*(res: H2Response, code: uint16): H2Response {.discardable.} =
  res.status = code
  res

proc header*(res: H2Response, name, value: string): H2Response {.discardable.} =
  res.headers.add((name.toLowerAscii(), value))
  res

proc stageResponseHeaders(h2: H2Conn, sid: int32, status: uint16,
                          contentLen: int,
                          headers: openArray[(string, string)],
                          endStream: bool) =
  ## Encode response HEADERS straight into `sendBuf`: static-indexed
  ## `:status` (no `$`), digit-written `content-length`, custom headers as
  ## literals WITHOUT indexing (B3 — no dynamic-table insert/evict churn).
  ## Single copy of every byte; zero allocations in steady state.
  markStaged(h2)
  let pos = reserveFrameHeader(h2.sendBuf)
  case status
  of 200: encodeIntInto(h2.sendBuf, 8, 7, 0x80'u8)
  of 204: encodeIntInto(h2.sendBuf, 9, 7, 0x80'u8)
  of 206: encodeIntInto(h2.sendBuf, 10, 7, 0x80'u8)
  of 304: encodeIntInto(h2.sendBuf, 11, 7, 0x80'u8)
  of 400: encodeIntInto(h2.sendBuf, 12, 7, 0x80'u8)
  of 404: encodeIntInto(h2.sendBuf, 13, 7, 0x80'u8)
  of 500: encodeIntInto(h2.sendBuf, 14, 7, 0x80'u8)
  else:
    # Literal without indexing, indexed `:status` name (static 8).
    encodeIntInto(h2.sendBuf, 8, 4, 0x00'u8)
    h2.huffScratch.setLen(0)
    var tmp: array[8, byte]
    var n = 0
    var x = int(status)
    if x == 0:
      tmp[0] = byte('0')
      n = 1
    else:
      while x > 0:
        tmp[n] = byte(ord('0') + x mod 10)
        inc n
        x = x div 10
    encodeIntInto(h2.sendBuf, n, 7, 0x00'u8)
    for i in countdown(n - 1, 0):
      h2.sendBuf.add(tmp[i])
  # `content-length`, indexed name (static 28), literal value. Skipped for
  # streamed responses (contentLen < 0): DATA framing delimits the body and
  # a wrong length would fail strict peers.
  if contentLen >= 0:
    encodeIntInto(h2.sendBuf, 28, 4, 0x00'u8)
    let dcnt = digitCount(contentLen)
    encodeIntInto(h2.sendBuf, dcnt, 7, 0x00'u8)
    appendUint(h2.sendBuf, contentLen)
  for (n, v) in headers:
    if n == ":status" or n == "content-length":
      continue
    let hh = HpackHeader(name: n, value: v)
    h2.encCtx.encodeInto([hh], h2.sendBuf, h2.huffScratch, true, false)
  var flags = H2FlagEndHeaders
  if endStream:
    flags = flags or H2FlagEndStream
  patchFrameHeader(h2.sendBuf, pos, 1, flags, sid)

proc endStreamData(h2: H2Conn, sid: int32) =
  ## Emit the terminal zero-length DATA frame and account stream closure —
  ## the streaming counterpart to a HEADERS-carried END_STREAM. When
  ## flow-control has queued DATA for this stream, the terminator is queued
  ## behind it (flushPending closes the stream on drain); otherwise it is
  ## staged immediately.
  for p in h2.pending:
    if p.sid == sid:
      discard h2.queuePending(sid, @[], 0, true)
      return
  h2.stageFrame(encodeData(sid, emptyH2Body, endStream = true))
  if h2.streams.hasKey(sid):
    if h2.streams[sid].state == HsHalfClosedRemote:
      h2.closeStream(sid)
    else:
      h2.streams[sid].state = HsHalfClosedLocal
  h2.checkSendCap()

proc send*(res: H2Response, body: openArray[byte]) =
  let h2 = res.h2
  if res.sent or not h2.streams.hasKey(res.streamId):
    return
  res.sent = true
  if not res.headersSent:
    res.headersSent = true
    h2.stageResponseHeaders(res.streamId, res.status, body.len, res.headers,
                            body.len == 0)
    if body.len == 0:
      # HEADERS already ended the stream; only the state bookkeeping below.
      if h2.streams.hasKey(res.streamId):
        if h2.streams[res.streamId].state == HsHalfClosedRemote:
          h2.closeStream(res.streamId)
        else:
          h2.streams[res.streamId].state = HsHalfClosedLocal
      h2.checkSendCap()
      return
  if body.len > 0:
    h2.sendDataChunked(res.streamId, body, endStream = true)
  else:
    # Headers went out earlier (streaming): terminate with an empty DATA.
    h2.endStreamData(res.streamId)
  h2.checkSendCap()

proc sendHeaders*(res: H2Response) =
  ## Start a streamed response: HEADERS without END_STREAM and without a
  ## content-length (DATA framing delimits the body). Follow with
  ## `sendChunk` and terminate with `finish` (or `send`).
  let h2 = res.h2
  if res.sent or res.headersSent or not h2.streams.hasKey(res.streamId):
    return
  res.headersSent = true
  h2.stageResponseHeaders(res.streamId, res.status, -1, res.headers,
                          endStream = false)

proc sendChunk*(res: H2Response, data: openArray[byte]) =
  ## Stream one DATA frame (no END_STREAM). Flow-control stalls queue the
  ## remainder and resume on WINDOW_UPDATE — same as `send`.
  let h2 = res.h2
  if res.sent or not h2.streams.hasKey(res.streamId):
    return
  if not res.headersSent:
    res.sendHeaders()
  if data.len > 0:
    h2.sendDataChunked(res.streamId, data, endStream = false)
  h2.checkSendCap()

proc sendChunk*(res: H2Response, data: string) {.inline.} =
  ## String variant: the body is borrowed, never duplicated.
  if data.len > 0:
    res.sendChunk(data.toOpenArrayByte(0, data.high))

proc finish*(res: H2Response) =
  ## Terminate a streamed response: zero-length DATA with END_STREAM (or a
  ## header-only completion when nothing was sent). Terminal, like `send`.
  let h2 = res.h2
  if res.sent or not h2.streams.hasKey(res.streamId):
    return
  res.sent = true
  if not res.headersSent:
    res.headersSent = true
    h2.stageResponseHeaders(res.streamId, res.status, 0, res.headers,
                            endStream = true)
  else:
    h2.endStreamData(res.streamId)

proc send*(res: H2Response, body: string) =
  ## Zero-copy string variant: the body is borrowed, never duplicated.
  if body.len == 0:
    res.send(emptyH2Body)
  else:
    res.send(body.toOpenArrayByte(0, body.high))

proc reset*(res: H2Response, code = H2Cancelled) =
  ## Abort the stream with RST_STREAM (e.g. handler rejects the request).
  let h2 = res.h2
  if res.sent or not h2.streams.hasKey(res.streamId):
    return
  res.sent = true
  h2.streamError(res.streamId, code)

proc sendError*(res: H2Response, code: uint16, msg = "") =
  ## Send a status-only (or short-message) response. Terminal like `send`.
  res.status(code)
  res.send(msg)

proc sendFile*(res: H2Response, path: string) =
  ## Serve a file as DATA chunks (64 KiB). Emits HEADERS first unless the
  ## handler already did, then streams the file and finishes with
  ## END_STREAM. Missing/unreadable files become a 404 via `sendError`.
  ## (No Range support yet; the whole file is sent.)
  let h2 = res.h2
  if res.sent or not h2.streams.hasKey(res.streamId):
    return
  var f: File
  if not open(f, path):
    res.sendError(404, "Not Found")
    return
  var size = -1'i64
  try:
    size = getFileSize(f)
  except IOError:
    try:
      f.close()
    except IOError:
      discard
    res.sendError(404, "Not Found")
    return
  if not res.headersSent:
    res.headersSent = true
    h2.stageResponseHeaders(res.streamId, res.status, size.int, res.headers,
                            endStream = false)
  const FileChunk = 65536
  var buf = newSeq[byte](FileChunk)
  try:
    while true:
      let n = readBuffer(f, addr buf[0], FileChunk)
      if n <= 0:
        break
      h2.sendDataChunked(res.streamId, buf.toOpenArray(0, n - 1),
                         endStream = false)
      if not h2.streams.hasKey(res.streamId):
        break  # peer reset mid-file
  except IOError:
    discard
  try:
    f.close()
  except IOError:
    discard
  if not res.sent and h2.streams.hasKey(res.streamId):
    res.finish()
{.pop.}

# ── H2Request accessors (H1-handler surface parity) ───────────────────────

proc getMethod*(req: H2Request): string {.inline.} =
  ## Lowercase HTTP method (`:method`), e.g. "get".
  req.meth.toLowerAscii()

proc getPath*(req: H2Request): string =
  ## Request target without the query string.
  let q = req.path.find('?')
  if q < 0: req.path else: req.path[0 ..< q]

proc getQuery*(req: H2Request): string =
  ## Query string without the leading `?` ("" when absent).
  let q = req.path.find('?')
  if q < 0 or q + 1 > req.path.high: "" else: req.path[q + 1 .. ^1]

proc getScheme*(req: H2Request): string {.inline.} =
  req.scheme

proc getAuthority*(req: H2Request): string {.inline.} =
  req.authority

proc getHeaders*(req: H2Request): seq[(string, string)] {.inline.} =
  ## Regular headers (`:pseudo` headers excluded by the parser).
  req.headers

proc getHeaderValue*(req: H2Request, name: string): string =
  ## First header value matching `name` (case-insensitive), or "".
  let needle = name.toLowerAscii()
  for (k, v) in req.headers:
    if k == needle:
      return v
  ""

proc getBody*(req: H2Request): seq[byte] {.inline.} =
  ## Buffered body (empty when the upload spilled — see `streamPath`).
  req.body

proc getBodyString*(req: H2Request): string =
  let b = req.body
  if b.len == 0:
    return ""
  result = newString(b.len)
  copyMem(addr result[0], unsafeAddr b[0], b.len)

proc getClientIp*(req: H2Request): string {.inline.} =
  req.clientIp

# ── Request validation + dispatch ─────────────────────────────────────

proc splitRequestHeaders(hs: seq[HpackHeader]): tuple[ok: bool, req: H2Request] =
  ## Validate pseudo-headers (§8.1.2) and split regular headers. Uppercase
  ## names, connection-specific headers, and missing pseudo-headers fail
  ## with ok == false (caller sends RST_STREAM(PROTOCOL_ERROR)).
  var req = H2Request(headers: @[], body: @[])
  var seenMethod, seenScheme, seenPath: bool
  for h in hs:
    if h.name.len == 0:
      return (false, req)
    if h.name[0] == ':':
      if req.headers.len > 0:
        return (false, req)  # pseudo-header after regular headers
      case h.name
      of ":method":
        if seenMethod: return (false, req)
        seenMethod = true
        req.meth = h.value
      of ":scheme":
        if seenScheme: return (false, req)
        seenScheme = true
        req.scheme = h.value
      of ":path":
        if seenPath: return (false, req)
        seenPath = true
        req.path = h.value
      of ":authority":
        req.authority = h.value
      of ":protocol":
        if req.protocol.len > 0 or h.value.len == 0:
          return (false, req)
        req.protocol = h.value
      else:
        return (false, req)
    else:
      for c in h.name:
        if c >= 'A' and c <= 'Z':
          return (false, req)
      case h.name
      of "connection", "keep-alive", "transfer-encoding", "upgrade":
        return (false, req)
      of "te":
        if h.value != "trailers":
          return (false, req)
        req.headers.add((h.name, h.value))
      else:
        req.headers.add((h.name, h.value))
  if not (seenMethod and seenScheme and seenPath):
    return (false, req)
  if req.meth.len == 0 or req.path.len == 0:
    return (false, req)
  (true, req)

proc hasClientHandler(st: H2Stream): bool {.inline.} =
  st != nil and (st.clientCb != nil or st.clientDataCb != nil)

proc extConnectProtocol(hs: seq[HpackHeader]): string =
  ## The `:protocol` pseudo-header value ("" when absent): non-empty marks
  ## an RFC 8441 extended CONNECT request.
  for h in hs:
    if h.name == ":protocol":
      return h.value
  ""

proc dispatchStreamAsync(h2: H2Conn, stream: H2Stream, req: H2Request,
                           res: H2Response) =
  ## Dispatch one stream through `onRequestAsync`, holding `req`/`res` across
  ## the await. Needs no finalize/resume machinery (unlike H1): `H2Request`
  ## is a value and `H2Response` a fresh ref, and stream ids are never reused
  ## within a connection, so `streams.hasKey(sid)` unambiguously identifies
  ## our stream — stale completions (peer RST, timeout sweep, GOAWAY) simply
  ## find it gone and every send already guards the same way.
  stream.lastActiveMs = monoMs()
  var fut: Future[void]
  try:
    fut = h2.onRequestAsync(req, res)
  except CatchableError:
    if not res.sent and h2.streams.hasKey(stream.id):
      res.sendError(500, "Internal Server Error")
    elif h2.streams.hasKey(stream.id):
      h2.streamError(stream.id, H2InternalError)
    return
  if fut == nil:
    # Completed synchronously without returning a Future.
    if not res.sent and not res.headersSent and h2.streams.hasKey(stream.id):
      res.sendError(500, "No response sent")
    return
  let sid = stream.id
  fut.addCallback(proc(f: Future[void]) {.closure, gcsafe.} =
    {.cast(gcsafe).}:
      if f.failed:
        if not res.sent and h2.streams.hasKey(sid):
          res.sendError(500, "Internal Server Error")
      elif not res.sent and not res.headersSent and h2.streams.hasKey(sid):
        # Returned cleanly but never responded (and did not stream):
        # fail closed rather than hanging the stream.
        res.sendError(500, "No response sent")
  )

proc dispatchStream(h2: H2Conn, stream: H2Stream, hs: seq[HpackHeader]) =
  ## `hs` is the complete header list: passed straight through for
  ## single-block requests (no intermediate copy), or `stream.reqHeaders`
  ## when headers arrived across fragments/trailers.
  let (ok, mutReq) = splitRequestHeaders(hs)
  if not ok:
    h2.streamError(stream.id, H2ProtocolError)
    return
  if mutReq.protocol.len > 0 and
     (mutReq.meth != "CONNECT" or not h2.connectProtocol):
    # Extended CONNECT (RFC 8441 §3): the setting is the SERVER
    # advertising that clients MAY use extended CONNECT, so the gate is
    # our own advertised `connectProtocol` (sent in the preface), not
    # the peer's SETTINGS_ENABLE_CONNECT_PROTOCOL (receipt by a server
    # has no impact; clients enforce the server's advertisement on
    # their side via `peerEnableConnect` before sending `:protocol`).
    h2.streamError(stream.id, H2ProtocolError)
    return
  var req = mutReq
  req.streamId = stream.id
  req.clientIp = h2.conn.getClientIp()
  req.body = stream.reqBody
  # Spill ownership transfers to the handler (mirrors H1 req.streamPath):
  # teardown after this point must not delete the handler's file.
  req.streamPath = stream.bodyPath
  stream.bodyPath = ""
  var contentLength = -1'i64
  for (n, v) in req.headers:
    if n == "content-length":
      try:
        contentLength = parseBiggestInt(v)
      except ValueError:
        h2.streamError(stream.id, H2ProtocolError)
        return
      break
  if contentLength >= 0 and stream.bodyLen != contentLength:
    h2.streamError(stream.id, H2ProtocolError)
    return
  let res = H2Response(h2: h2, streamId: stream.id, status: 200,
                       headers: @[], sent: false)
  if h2.onRequestAsync != nil:
    h2.dispatchStreamAsync(stream, req, res)
    return
  try:
    h2.onRequest(req, res)
  except CatchableError:
    if not res.sent and h2.streams.hasKey(stream.id):
      res.status = 500
      res.send("Internal Server Error")
    elif h2.streams.hasKey(stream.id):
      h2.streamError(stream.id, H2InternalError)
  if not res.sent and not res.headersSent and h2.streams.hasKey(stream.id):
    # Handler returned without responding: fail safe with 500.
    res.status = 500
    res.send("Internal Server Error")

# ── HEADERS / CONTINUATION / DATA ─────────────────────────────────────

proc headerListSize(hs: seq[HpackHeader]): int =
  for h in hs:
    result += h.name.len + h.value.len

proc fragBlockTooBig(h2: H2Conn, addLen: int): bool {.inline.} =
  ## Incremental header-block budget: wire bytes accumulated for the current
  ## block must stay within maxHeaderList plus one frame of framing slop
  ## (raw literals carry a few overhead bytes per header, so wire can
  ## legitimately exceed decoded size by a small margin). Decoded size is
  ## still checked exactly at END_HEADERS (431 path); this bounds per-stream
  ## RAM at ~2x budget instead of unbounded (CONTINUATION bomb).
  h2.fragBuf.len + addLen > h2.maxHeaderList + H2DefaultMaxFrameSize

proc failClientStream*(h2: H2Conn, sid: int32, err: string,
                       code = H2Cancelled)
  ## Forward: RST the stream and deliver exactly one error to its callback
  ## (defined below, next to finishClientStream).

proc fragBomb(h2: H2Conn, sid: int32) =
  ## Header-block budget blown (bytes or fragment count): drop the block and
  ## refuse the stream. The Nth lifetime offense (H2FragBombLimit) kills the
  ## connection instead — one oversize block is a client bug, a repeat is a
  ## flood. A legit block never trips this: completed blocks are checked
  ## against maxHeaderList exactly (431 path), so only wire that could never
  ## decode cleanly lands here.
  inc h2.fragBombs
  h2.fragStream = -1
  h2.fragEndStream = false
  h2.fragFrags = 0
  if h2.fragBombs >= H2FragBombLimit:
    h2.connError(H2CompressionError)
  else:
    h2.streamError(sid, H2CompressionError)

proc fragBombClient(h2: H2Conn, sid: int32) =
  ## Client-role twin of fragBomb: fail the response stream (exact-once
  ## callback), kill the connection on repeat offenses.
  inc h2.fragBombs
  h2.fragStream = -1
  h2.fragEndStream = false
  h2.fragFrags = 0
  if h2.fragBombs >= H2FragBombLimit:
    h2.connError(H2CompressionError)
  else:
    h2.failClientStream(sid, "header block too large", H2CompressionError)

proc decodeFragBlock(h2: H2Conn, sid: int32,
                     decoded: var seq[HpackHeader]): bool =
  ## HPACK-decode `fragBuf`. Returns false after raising a stream error.
  ## The caller owns `decoded`: single-block requests dispatch it directly
  ## (no copy through `stream.reqHeaders`); fragmented/trailer blocks are
  ## appended by the caller only when retention is needed.
  let stream = h2.streams.getOrDefault(sid)
  if stream == nil:
    return false
  try:
    decoded = h2.decCtx.decode(h2.fragBuf)
  except HpackError:
    h2.streamError(sid, H2CompressionError)
    return false
  true

proc headersWeight(h2: H2Conn, sid: int32, fragment: var seq[byte]): int =
  ## Strip PRIORITY octets from a HEADERS fragment, returning the scheduling
  ## weight (1..256, default 16 when absent). Connection-errors on a short
  ## block or self-dependency — the caller must bail when `h2.state ==
  ## CsClosed` afterwards. The dependency tree itself is not tracked (flat
  ## weighted fair queueing); the exclusive bit is ignored.
  if fragment.len < 5:
    h2.connError(H2ProtocolError)
    return 16
  let dep = int32(((uint32(fragment[0]) and 0x7F) shl 24) or
                  (uint32(fragment[1]) shl 16) or
                  (uint32(fragment[2]) shl 8) or uint32(fragment[3]))
  if dep == sid:
    h2.connError(H2ProtocolError)
    return 16
  let w = max(1, int(fragment[4]))
  fragment = if fragment.len == 5: @[] else: fragment[5 .. ^1]
  w

proc handleHeaders(h2: H2Conn, f: H2Frame) =
  if h2.fragStream >= 0:
    h2.connError(H2ProtocolError)  # HEADERS mid-CONTINUATION
    return
  let sid = f.streamId
  var fragment = f.payload
  var priWeight = -1
  if (f.flags and H2FlagPriority) != 0:
    # PRIORITY data rides the first 5 octets: validated + stripped here,
    # weight applied once the target stream is validated below.
    priWeight = h2.headersWeight(sid, fragment)
    if h2.state == CsClosed:
      return
  if h2.streams.hasKey(sid):
    # Trailer block on a half-closed (remote) stream.
    let stream = h2.streams[sid]
    if stream.state != HsHalfClosedRemote or
       (f.flags and H2FlagEndStream) == 0:
      h2.connError(H2ProtocolError)
      return
    if priWeight >= 0:
      stream.weight = priWeight
    if (f.flags and H2FlagEndHeaders) != 0:
      h2.fragBuf = fragment
      var decoded: seq[HpackHeader]
      if not h2.decodeFragBlock(sid, decoded):
        return
      for h in decoded:
        stream.reqHeaders.add(h)
      if headerListSize(stream.reqHeaders) > h2.maxHeaderList:
        h2.respond431(sid)
        return
      stream.state = HsClosed
      stream.lastActiveMs = monoMs()
      h2.dispatchStream(stream, stream.reqHeaders)
    else:
      stream.lastActiveMs = monoMs()
      h2.fragStream = sid
      h2.fragBuf = fragment
      h2.fragFrags = 0
      if h2.fragBlockTooBig(0):
        # First fragment alone exceeds the block budget: refuse the stream
        # (COMPRESSION_ERROR, RFC 7540 §4.3). Counted: repeats kill the conn.
        h2.fragBomb(sid)
        return
      h2.fragEndStream = true
    return
  # New stream: client-initiated ids are odd and increasing.
  if sid == 0 or (sid and 1) == 0 or sid <= h2.lastPeerSid:
    h2.connError(H2ProtocolError)
    return
  if h2.goawaySent:
    # We asked to go away (drain): refuse, don't process. The client
    # retries elsewhere; lastPeerSid stays at the last admitted stream.
    h2.streamError(sid, H2RefusedStream)
    return
  if h2.goawayReceived:
    h2.streamError(sid, H2RefusedStream)
    return
  if h2.openCount >= h2.maxConcurrentLocal:
    h2.streamError(sid, H2RefusedStream)
    return
  h2.lastPeerSid = sid
  let stream = H2Stream(id: sid, state: HsOpen, reqHeaders: @[],
                        reqBody: @[],
                        recvWindow: h2.initialWindow,
                        sendWindow: h2.peerInitWindow,
                        lastActiveMs: monoMs(),
                        weight: (if priWeight >= 0: priWeight else: 16),
                        windowBase: h2.initialWindow)
  h2.streams[sid] = stream
  inc h2.openCount
  if (f.flags and H2FlagEndHeaders) != 0:
    h2.fragBuf = fragment
    var decoded: seq[HpackHeader]
    if not h2.decodeFragBlock(sid, decoded):
      return
    if (f.flags and H2FlagEndStream) != 0:
      # Complete single-block request: dispatch the decoded block
      # directly, skipping the `reqHeaders` copy.
      if headerListSize(decoded) > h2.maxHeaderList:
        h2.respond431(sid)
        return
      stream.state = HsHalfClosedRemote
      h2.dispatchStream(stream, decoded)
    else:
      # Headers complete but the stream stays open (body to come):
      # retain for dispatch at END_STREAM — except extended CONNECT
      # tunnels (RFC 8441), which dispatch now and stream DATA to the
      # handler's extDataCb (a WS-over-H2 client never END_STREAMs
      # until it closes).
      for h in decoded:
        stream.reqHeaders.add(h)
      if headerListSize(stream.reqHeaders) > h2.maxHeaderList:
        h2.respond431(sid)
        return
      if extConnectProtocol(decoded).len > 0:
        stream.extConnect = true
        h2.dispatchStream(stream, stream.reqHeaders)
  else:
    h2.fragStream = sid
    h2.fragBuf = fragment
    h2.fragFrags = 0
    if h2.fragBlockTooBig(0):
      # First fragment alone exceeds the block budget (see above).
      h2.fragBomb(sid)
      return
    h2.fragEndStream = (f.flags and H2FlagEndStream) != 0

proc handleContinuation(h2: H2Conn, f: H2Frame) =
  if h2.fragStream < 0 or f.streamId != h2.fragStream:
    h2.connError(H2ProtocolError)
    return
  let sid = f.streamId
  inc h2.fragFrags
  if h2.fragFrags > H2MaxBlockFrags:
    # CONTINUATION flood: far more fragments than any legitimate header
    # block needs. Same bomb path as the byte-budget blowout.
    h2.fragBomb(sid)
    return
  let wasTrailer = h2.streams.hasKey(sid) and
    h2.streams[sid].reqHeaders.len > 0
  if h2.fragBlockTooBig(f.payload.len):
    # CONTINUATION bomb: block budget exceeded mid-block. Drop the fragment
    # state and refuse the stream instead of buffering further.
    h2.fragBomb(sid)
    return
  appendBytes(h2.fragBuf, f.payload)
  if (f.flags and H2FlagEndHeaders) == 0:
    return
  let endStream = h2.fragEndStream
  h2.fragStream = -1
  h2.fragEndStream = false
  if not h2.streams.hasKey(sid):
    h2.connError(H2ProtocolError)
    return
  let stream = h2.streams[sid]
  var decoded: seq[HpackHeader]
  if not h2.decodeFragBlock(sid, decoded):
    return
  # CONTINUATION never carries END_STREAM; the flag arrived on the HEADERS
  # that opened the block. A trailer block always ends the stream.
  if wasTrailer:
    for h in decoded:
      stream.reqHeaders.add(h)
    if headerListSize(stream.reqHeaders) > h2.maxHeaderList:
      h2.respond431(sid)
      return
    stream.state = HsClosed
    h2.dispatchStream(stream, stream.reqHeaders)
  elif endStream:
    if headerListSize(decoded) > h2.maxHeaderList:
      h2.respond431(sid)
      return
    stream.state = HsHalfClosedRemote
    h2.dispatchStream(stream, decoded)
  else:
    for h in decoded:
      stream.reqHeaders.add(h)
    if headerListSize(stream.reqHeaders) > h2.maxHeaderList:
      h2.respond431(sid)
      return
    if extConnectProtocol(decoded).len > 0:
      # Extended CONNECT (see handleHeaders): dispatch at HEADERS time.
      stream.extConnect = true
      h2.dispatchStream(stream, stream.reqHeaders)

proc discardStreamBody(stream: H2Stream) =
  ## Drop a stream's spilled upload (close + unlink). No-op for buffered
  ## streams. Ownership transfers to the handler at dispatch (streamPath),
  ## so teardown after a transfer never deletes the handler's file.
  ## Explicitly `gcsafe` (loop thread only): the teardown/response regions
  ## above call it from inside `push gcsafe`.
  if stream.bodyPath.len > 0:
    try:
      stream.bodyFile.close()
    except IOError:
      discard
    try:
      removeFile(stream.bodyPath)
    except OSError:
      discard
    stream.bodyPath = ""
    stream.bodyStreamed = false

proc startBodySpill(h2: H2Conn, stream: H2Stream): bool =
  ## Move a growing upload to a private tempfile and spill everything after.
  ## Returns false when no temp file could be created (caller refuses).
  let dir = getTempDir()
  try:
    discard existsOrCreateDir(dir)
  except OSError:
    return false
  for _ in 0 ..< 8:
    let path = dir / $genOid()
    try:
      stream.bodyFile = openPrivateFile(path)
      stream.bodyPath = path
    except IOError:
      continue
    try:
      if stream.reqBody.len > 0:
        discard stream.bodyFile.writeBuffer(unsafeAddr stream.reqBody[0],
                                            stream.reqBody.len)
      stream.reqBody.setLen(0)
      stream.bodyStreamed = true
      return true
    except IOError:
      try:
        stream.bodyFile.close()
      except IOError:
        discard
      try:
        removeFile(path)
      except OSError:
        discard
      stream.bodyPath = ""
      return false
  false

proc handleData(h2: H2Conn, f: H2Frame) =
  if h2.fragStream >= 0:
    h2.connError(H2ProtocolError)  # DATA mid-CONTINUATION
    return
  let sid = f.streamId
  if not h2.streams.hasKey(sid):
    if sid <= h2.lastPeerSid:
      # Data for a closed stream.
      if h2.state != CsClosed:
        h2.stageFrame(encodeRstStream(sid, H2StreamClosed))
    else:
      h2.connError(H2ProtocolError)  # DATA on idle stream
    return
  let stream = h2.streams[sid]
  if stream.state != HsOpen:
    h2.streamError(sid, H2StreamClosed)
    return
  if int64(f.payload.len) > int64(stream.recvWindow) or
     int64(f.payload.len) > int64(h2.recvWindow):
    h2.connError(H2FlowControlError)
    return
  stream.recvWindow -= int32(f.payload.len)
  h2.recvWindow -= int32(f.payload.len)
  let endStream = (f.flags and H2FlagEndStream) != 0
  if stream.extConnect:
    # Tunnelled stream (RFC 8441): DATA bypasses body accumulation, the
    # spill-to-disk path, and maxBody — framing/flow control above still
    # apply, and the innermost protocol (e.g. WebSocket) bounds sizes.
    stream.bodyLen += int64(f.payload.len)
    stream.lastActiveMs = monoMs()
    h2.topUpRecv(sid, stream)
    if stream.extDataCb != nil and f.payload.len > 0:
      stream.extDataCb(f.payload)
    if endStream:
      stream.state = HsHalfClosedRemote
      if stream.extEndCb != nil:
        let cb = stream.extEndCb
        stream.extEndCb = nil
        cb()
    return
  if stream.bodyLen + int64(f.payload.len) > int64(h2.maxBody):
    h2.streamError(sid, H2Cancelled)
    return
  if not stream.bodyStreamed and
     stream.bodyLen + int64(f.payload.len) > int64(h2.streamThreshold) and
     h2.streamThreshold > 0 and not endStream:
    # Big in-flight upload: spill what we have and everything after to
    # disk. Bodies that end within maxBody stay buffered (no tempfile
    # churn for complete-in-time uploads).
    if not h2.startBodySpill(stream):
      h2.streamError(sid, H2InternalError)
      return
  if stream.bodyStreamed:
    try:
      if f.payload.len > 0:
        discard stream.bodyFile.writeBuffer(unsafeAddr f.payload[0],
                                            f.payload.len)
    except IOError:
      h2.streamError(sid, H2InternalError)
      return
  else:
    appendBytes(stream.reqBody, f.payload)
  stream.bodyLen += int64(f.payload.len)
  stream.lastActiveMs = monoMs()
  h2.topUpRecv(sid, stream)
  if endStream:
    stream.state = HsHalfClosedRemote
    if stream.bodyStreamed:
      # C stdio buffers file output: flush before dispatch so a handler
      # reading `streamPath` sees every byte (mirrors H1, which closes its
      # spill file at body end). A flush failure means the upload never
      # fully landed — refuse instead of dispatching a short file.
      try:
        flushFile(stream.bodyFile)
      except IOError:
        h2.streamError(sid, H2InternalError)
        return
    if h2.fragStream < 0:
      h2.dispatchStream(stream, stream.reqHeaders)

# ── Client role (M4) ────────────────────────────────────────────────
#
# Client streams live in the same `streams` table (odd ids opened locally).
# Responses accumulate on the stream's `respHeaders`/`respBody`; completion
# or failure delivers exactly one `clientCb` invocation, then the stream is
# dropped. The shared send path (`sendDataChunked`, `flushPending`) and
# receive top-ups are reused verbatim.

proc sendHeaderBlock(h2: H2Conn, sid: int32, blk: seq[byte],
                     endStream: bool) =
  ## Emit HEADERS, fragmenting across CONTINUATION past `peerMaxFrame`.
  ## Frames go straight into `sendBuf` (header reserve + patch, no copies).
  markStaged(h2)
  if blk.len <= h2.peerMaxFrame:
    var flags = H2FlagEndHeaders
    if endStream:
      flags = flags or H2FlagEndStream
    let pos = reserveFrameHeader(h2.sendBuf)
    appendBytes(h2.sendBuf, blk)
    patchFrameHeader(h2.sendBuf, pos, 1, flags, sid)
    h2.checkSendCap()
    return
  var off = 0
  var first = true
  while off < blk.len:
    let n = min(h2.peerMaxFrame, blk.len - off)
    let last = off + n == blk.len
    var fl: uint8 = 0
    if first and endStream:
      fl = fl or H2FlagEndStream
    if last:
      fl = fl or H2FlagEndHeaders
    let pos = reserveFrameHeader(h2.sendBuf)
    appendBytes(h2.sendBuf, blk.toOpenArray(off, off + n - 1))
    patchFrameHeader(h2.sendBuf, pos, if first: 1 else: 9, fl, sid)
    off += n
    first = false
  h2.checkSendCap()

proc startClientPreface*(h2: H2Conn) =
  ## Switch a fresh `H2Conn` to the client role and emit the preface:
  ## magic + SETTINGS with push disabled. The peer's frames drive the rest.
  h2.state = CsReady
  h2.prefaceSettingsSeen = true
  h2.stageFrame(H2ConnMagic)
  h2.stageFrame(encodeSettings([H2Setting(id: 2, value: 0)]))

proc openClientStream*(h2: H2Conn, headers: seq[HpackHeader],
                       body: seq[byte], endStream: bool,
                       cb: H2ClientCallback): int32 =
  ## Open a client-initiated stream and send the request. Returns the
  ## stream id, or -1 when refused (closed, GOAWAY received or sent, no
  ## capacity, id exhaustion, HPACK failure) — the callback is NOT invoked
  ## on -1.
  if h2.state == CsClosed or h2.goawayReceived or h2.goawaySent:
    return -1
  if h2.openCount >= min(h2.peerMaxConcurrent, h2.maxConcurrentLocal):
    return -1
  if h2.nextStreamId > 2147483647'i32 - 2:
    return -1
  var blk: seq[byte]
  try:
    blk = h2.encCtx.encode(headers)
  except HpackError:
    return -1
  let sid = h2.nextStreamId
  h2.nextStreamId += 2
  let stream = H2Stream(id: sid, state: HsOpen, reqHeaders: @[],
                        reqBody: @[], respHeaders: @[], respBody: @[],
                        clientCb: cb,
                        recvWindow: h2.initialWindow,
                        sendWindow: h2.peerInitWindow,
                        lastActiveMs: monoMs(),
                        weight: 16,
                        windowBase: h2.initialWindow)
  h2.streams[sid] = stream
  inc h2.openCount
  h2.sendHeaderBlock(sid, blk, endStream and body.len == 0)
  if body.len > 0:
    h2.sendDataChunked(sid, body, endStream)
  elif endStream:
    stream.state = HsHalfClosedLocal
  sid

proc openClientStreamEx*(h2: H2Conn, headers: seq[HpackHeader],
                         headCb: proc(status: int,
                                      headers: seq[(string, string)]) {.closure.},
                         dataCb: proc(data: openArray[byte]) {.closure.},
                         endCb: proc(err: string) {.closure.}): int32 =
  ## Open a streaming client stream (no request body, no END_STREAM):
  ## response HEADERS go to `headCb` once, DATA frames to `dataCb` as they
  ## arrive, and exactly one `endCb` fires at END_STREAM (err == "") or on
  ## reset/failure. This is the RFC 8441 extended-CONNECT shape: the
  ## caller sends further DATA via `sendStreamData`. Returns the stream
  ## id, or -1 when refused (same conditions as `openClientStream`; no
  ## callback fires on -1).
  if h2.state == CsClosed or h2.goawayReceived or h2.goawaySent:
    return -1
  if h2.openCount >= min(h2.peerMaxConcurrent, h2.maxConcurrentLocal):
    return -1
  if h2.nextStreamId > 2147483647'i32 - 2:
    return -1
  var blk: seq[byte]
  try:
    blk = h2.encCtx.encode(headers)
  except HpackError:
    return -1
  let sid = h2.nextStreamId
  h2.nextStreamId += 2
  let stream = H2Stream(id: sid, state: HsOpen, reqHeaders: @[],
                        reqBody: @[], respHeaders: @[], respBody: @[],
                        clientDataCb: dataCb, clientHeadCb: headCb,
                        clientEndCb: endCb,
                        recvWindow: h2.initialWindow,
                        sendWindow: h2.peerInitWindow,
                        lastActiveMs: monoMs(),
                        weight: 16,
                        windowBase: h2.initialWindow)
  h2.streams[sid] = stream
  inc h2.openCount
  h2.sendHeaderBlock(sid, blk, endStream = false)
  sid

proc sendStreamData*(h2: H2Conn, sid: int32, data: openArray[byte],
                     endStream = false): bool =
  ## Send DATA on an open (client-opened streaming) stream, honouring
  ## flow control via the shared pending queue. `endStream = true` with
  ## empty data emits the terminal zero-length DATA. Returns false when
  ## the stream is gone.
  if not h2.streams.hasKey(sid):
    return false
  if data.len > 0:
    h2.sendDataChunked(sid, data, endStream)
  elif endStream:
    h2.endStreamData(sid)
  h2.checkSendCap()
  true

proc streamPendingBytes*(h2: H2Conn, sid: int32): int =
  ## Bytes queued (unframed) for one stream in the pending-DATA queue.
  for p in h2.pending:
    if p.sid == sid:
      result += p.data.len - p.offset

proc failClientStream*(h2: H2Conn, sid: int32, err: string,
                       code: H2ErrorCode) =
  ## RST the stream and deliver exactly one error to its callback.
  if not h2.streams.hasKey(sid):
    return
  let stream = h2.streams[sid]
  let cb = stream.clientCb
  let endCb = stream.clientEndCb
  stream.clientCb = nil
  stream.clientDataCb = nil
  stream.clientHeadCb = nil
  stream.clientEndCb = nil
  if h2.state != CsClosed:
    h2.stageFrame(encodeRstStream(sid, code))
  h2.closeStream(sid)
  if cb != nil:
    cb(H2ClientResponse(), err)
  elif endCb != nil:
    endCb(err)

proc finishClientStream(h2: H2Conn, sid: int32) =
  ## Assemble the response and deliver it, then drop the stream.
  if not h2.streams.hasKey(sid):
    return
  let stream = h2.streams[sid]
  let cb = stream.clientCb
  stream.clientCb = nil
  let body = stream.respBody
  var status = -1
  var headers: seq[(string, string)] = @[]
  for h in stream.respHeaders:
    if h.name.len > 0 and h.name[0] == ':':
      if h.name == ":status":
        try:
          status = parseInt(h.value)
        except ValueError:
          status = -1
    else:
      headers.add((h.name, h.value))
  h2.closeStream(sid)
  if cb != nil:
    if status < 0:
      cb(H2ClientResponse(), "protocol error")
    else:
      cb(H2ClientResponse(status: status, headers: headers, body: body),
         "")

proc finishClientStreamStreaming(h2: H2Conn, sid: int32, err: string) =
  ## Streaming-mode counterpart of `finishClientStream`: drop the stream
  ## and deliver exactly one `clientEndCb` (err == "" for END_STREAM).
  if not h2.streams.hasKey(sid):
    return
  let stream = h2.streams[sid]
  let cb = stream.clientEndCb
  stream.clientCb = nil
  stream.clientDataCb = nil
  stream.clientHeadCb = nil
  stream.clientEndCb = nil
  h2.closeStream(sid)
  if cb != nil:
    cb(err)

proc fireClientHeaders(h2: H2Conn, sid: int32) =
  ## Deliver the first response header block to a streaming stream's
  ## `clientHeadCb` (exactly once per stream).
  let stream = h2.streams.getOrDefault(sid)
  if stream == nil or stream.clientHeadCb == nil or stream.clientHeadDone:
    return
  stream.clientHeadDone = true
  var status = -1
  var headers: seq[(string, string)] = @[]
  for h in stream.respHeaders:
    if h.name.len > 0 and h.name[0] == ':':
      if h.name == ":status":
        try:
          status = parseInt(h.value)
        except ValueError:
          status = -1
    else:
      headers.add((h.name, h.value))
  let cb = stream.clientHeadCb
  cb(status, headers)

proc decodeFragBlockResp(h2: H2Conn, sid: int32): bool =
  let stream = h2.streams.getOrDefault(sid)
  if stream == nil or not hasClientHandler(stream):
    return false
  var decoded: seq[HpackHeader]
  try:
    decoded = h2.decCtx.decode(h2.fragBuf)
  except HpackError:
    h2.failClientStream(sid, "protocol error", H2CompressionError)
    return false
  for h in decoded:
    stream.respHeaders.add(h)
  true

proc handleClientHeaders(h2: H2Conn, f: H2Frame) =
  let sid = f.streamId
  if sid <= 0 or (sid and 1) == 0:
    h2.connError(H2ProtocolError)  # servers never open streams (no push)
    return
  if not h2.streams.hasKey(sid):
    if sid < h2.nextStreamId:
      if h2.state != CsClosed:
        h2.stageFrame(encodeRstStream(sid, H2StreamClosed))
    else:
      h2.connError(H2ProtocolError)  # response for an idle stream
    return
  let stream = h2.streams[sid]
  if not hasClientHandler(stream):
    h2.connError(H2ProtocolError)
    return
  if h2.fragStream >= 0 and h2.fragStream != sid:
    h2.connError(H2ProtocolError)
    return
  var fragment = f.payload
  if (f.flags and H2FlagPriority) != 0:
    if fragment.len < 5:
      h2.connError(H2ProtocolError)
      return
    fragment = if fragment.len == 5: @[] else: fragment[5 .. ^1]
  let firstBlock = stream.respHeaders.len == 0
  h2.fragBuf = fragment
  if (f.flags and H2FlagEndHeaders) == 0:
    h2.fragStream = sid
    h2.fragFrags = 0
    h2.fragEndStream = (f.flags and H2FlagEndStream) != 0
    if h2.fragBlockTooBig(0):
      # First response fragment alone exceeds the budget: same bomb path
      # as the server role (fail this stream, kill the conn on repeats).
      h2.fragBombClient(sid)
    return
  h2.fragEndStream = false
  if not h2.decodeFragBlockResp(sid):
    return
  if firstBlock and not stream.respHeaders.anyIt(it.name == ":status"):
    h2.failClientStream(sid, "protocol error", H2ProtocolError)
    return
  h2.fireClientHeaders(sid)
  if (f.flags and H2FlagEndStream) != 0:
    if stream.clientDataCb != nil:
      h2.finishClientStreamStreaming(sid, "")
    else:
      h2.finishClientStream(sid)

proc handleClientContinuation(h2: H2Conn, f: H2Frame) =
  if h2.fragStream < 0 or f.streamId != h2.fragStream:
    h2.connError(H2ProtocolError)
    return
  let sid = f.streamId
  if not h2.streams.hasKey(sid) or not hasClientHandler(h2.streams[sid]):
    h2.connError(H2ProtocolError)
    return
  inc h2.fragFrags
  if h2.fragFrags > H2MaxBlockFrags:
    h2.fragBombClient(sid)
    return
  if h2.fragBlockTooBig(f.payload.len):
    h2.fragBombClient(sid)
    return
  let stream = h2.streams[sid]
  let firstBlock = stream.respHeaders.len == 0
  for b in f.payload:
    h2.fragBuf.add(b)
  if (f.flags and H2FlagEndHeaders) == 0:
    return
  h2.fragStream = -1
  if not h2.decodeFragBlockResp(sid):
    return
  if firstBlock and not stream.respHeaders.anyIt(it.name == ":status"):
    h2.failClientStream(sid, "protocol error", H2ProtocolError)
    return
  h2.fireClientHeaders(sid)
  if h2.fragEndStream:
    h2.fragEndStream = false
    if not h2.streams.hasKey(sid):
      return
    if h2.streams[sid].clientDataCb != nil:
      h2.finishClientStreamStreaming(sid, "")
    else:
      h2.finishClientStream(sid)

proc handleClientData(h2: H2Conn, f: H2Frame) =
  if h2.fragStream >= 0:
    h2.connError(H2ProtocolError)
    return
  let sid = f.streamId
  if not h2.streams.hasKey(sid):
    if sid <= 0 or (sid and 1) == 0:
      h2.connError(H2ProtocolError)
    elif sid < h2.nextStreamId:
      if h2.state != CsClosed:
        h2.stageFrame(encodeRstStream(sid, H2StreamClosed))
    else:
      h2.connError(H2ProtocolError)  # DATA on idle stream
    return
  let stream = h2.streams[sid]
  if not hasClientHandler(stream):
    h2.connError(H2ProtocolError)
    return
  if stream.respHeaders.len == 0:
    # DATA before any response HEADERS.
    h2.failClientStream(sid, "protocol error", H2ProtocolError)
    return
  if int64(f.payload.len) > int64(stream.recvWindow) or
     int64(f.payload.len) > int64(h2.recvWindow):
    h2.connError(H2FlowControlError)
    return
  stream.recvWindow -= int32(f.payload.len)
  h2.recvWindow -= int32(f.payload.len)
  if stream.clientDataCb != nil:
    # Streaming mode: deliver straight to the callback; no accumulation
    # and no maxBody cap (the tunnelled protocol bounds message sizes).
    h2.topUpRecv(sid, stream)
    if f.payload.len > 0:
      stream.clientDataCb(f.payload)
    if (f.flags and H2FlagEndStream) != 0:
      h2.finishClientStreamStreaming(sid, "")
    return
  if stream.respBody.len + f.payload.len > h2.maxBody:
    h2.failClientStream(sid, "response too large")
    return
  for b in f.payload:
    stream.respBody.add(b)
  h2.topUpRecv(sid, stream)
  if (f.flags and H2FlagEndStream) != 0:
    h2.finishClientStream(sid)

proc handleClientRst(h2: H2Conn, f: H2Frame) =
  let sid = f.streamId
  if not h2.streams.hasKey(sid):
    if sid <= 0 or (sid and 1) == 0 or sid >= h2.nextStreamId:
      h2.connError(H2ProtocolError)
    return
  let stream = h2.streams[sid]
  if not hasClientHandler(stream):
    h2.connError(H2ProtocolError)
    return
  if stream.clientDataCb != nil:
    h2.finishClientStreamStreaming(sid, "reset by peer")
    return
  let cb = stream.clientCb
  stream.clientCb = nil
  h2.closeStream(sid)
  if cb != nil:
    cb(H2ClientResponse(), "reset by peer")

# ── PING / WINDOW_UPDATE / RST / GOAWAY ───────────────────────────────

proc handlePing(h2: H2Conn, f: H2Frame) =
  if (f.flags and H2FlagAck) != 0:
    return  # client-role hook lands in M4
  var opaque: array[8, byte]
  try:
    opaque = f.decodePing()
  except H2Error as e:
    h2.connError(e.code)
    return
  h2.stageFrame(encodePingAck(opaque))

proc handleWindowUpdate(h2: H2Conn, f: H2Frame) =
  var inc: uint32
  try:
    inc = f.decodeWindowUpdate()
  except H2Error as e:
    h2.connError(e.code)
    return
  if f.streamId == 0:
    if int64(h2.sendWindow) + int64(inc) > int64(H2MaxWindowSize):
      h2.connError(H2FlowControlError)
      return
    h2.sendWindow += int32(inc)
  else:
    let sid = f.streamId
    if not h2.streams.hasKey(sid):
      if sid > h2.lastPeerSid:
        h2.connError(H2ProtocolError)
      return
    let stream = h2.streams[sid]
    if int64(stream.sendWindow) + int64(inc) > int64(H2MaxWindowSize):
      h2.connError(H2FlowControlError)
      return
    stream.sendWindow += int32(inc)
  h2.flushPending()

proc handleRst(h2: H2Conn, f: H2Frame) =
  let sid = f.streamId
  if not h2.streams.hasKey(sid):
    if sid > h2.lastPeerSid:
      h2.connError(H2ProtocolError)
    return
  h2.closeStream(sid)

proc handleGoaway(h2: H2Conn, f: H2Frame) =
  try:
    discard f.decodeGoaway()
  except H2Error as e:
    h2.connError(e.code)
    return
  h2.goawayReceived = true
  if h2.openCount <= 0:
    h2.state = CsClosed
    h2.conn.close()

proc handlePriority(h2: H2Conn, f: H2Frame) =
  ## PRIORITY (RFC 7540 §6.2): length and stream 0 already rejected by the
  ## codec. Stores the weight for deficit-round-robin DATA scheduling; the
  ## dependency tree is intentionally not tracked. Unknown (idle or retired)
  ## streams are ignored — their weight defaults to 16 at creation.
  var dep: int32
  var w: uint8
  try:
    let dec = f.decodePriority()
    dep = dec.depId
    w = dec.weight
  except H2Error as e:
    h2.connError(e.code)
    return
  if dep == f.streamId:
    h2.connError(H2ProtocolError)  # streams cannot depend on themselves
    return
  let stream = h2.streams.getOrDefault(f.streamId)
  if stream != nil:
    stream.weight = max(1, int(w))

proc handleFrame(h2: H2Conn, f: H2Frame) =
  let clientRole = h2.role == H2ClientRole
  case f.rawType
  of 0:
    if clientRole: h2.handleClientData(f)
    else: h2.handleData(f)
  of 1:
    if clientRole: h2.handleClientHeaders(f)
    else: h2.handleHeaders(f)
  of 2: h2.handlePriority(f)  # validated by the codec; weight stored.
  of 3:
    if clientRole: h2.handleClientRst(f)
    else: h2.handleRst(f)
  of 4: h2.handleSettings(f)
  of 5: h2.connError(H2ProtocolError)  # PUSH_PROMISE deferred.
  of 6: h2.handlePing(f)
  of 7: h2.handleGoaway(f)
  of 8: h2.handleWindowUpdate(f)
  of 9:
    if clientRole: h2.handleClientContinuation(f)
    else: h2.handleContinuation(f)
  else: discard  # Unknown frames are ignored (§5.5).

# ── Preface: prior knowledge + Upgrade ────────────────────────────────

proc sendServerPreface(h2: H2Conn) =
  if h2.connectProtocol:
    h2.stageFrame(encodeSettings(@[H2Setting(id: 8, value: 1)]))
  else:
    h2.stageFrame(encodeSettings(newSeq[H2Setting]()))

proc b64urlDecode(s: string): seq[byte] =
  ## HTTP2-Settings is base64url without padding (§3.2).
  var std = s
  std = std.replace('-', '+').replace('_', '/')
  while std.len mod 4 != 0:
    std.add('=')
  let raw =
    try:
      decode(std)
    except CatchableError:
      raise hpackError("h2: bad HTTP2-Settings encoding")
  result = newSeq[byte](raw.len)
  for i, c in raw:
    result[i] = byte(c)

proc parseH1Headers(buf: seq[byte]): tuple[ok: bool, meth, target: string,
    headers: Table[string, string]] =
  var headers = initTable[string, string]()
  var text = newString(buf.len)
  for i, b in buf: text[i] = char(b)
  let headEnd = text.find("\r\n\r\n")
  if headEnd < 0:
    return (false, "", "", headers)
  let head = text[0 ..< headEnd].split("\r\n")
  if head.len == 0:
    return (false, "", "", headers)
  let parts = head[0].split(' ')
  if parts.len != 3 or not parts[2].startsWith("HTTP/1."):
    return (false, "", "", headers)
  for i in 1 ..< head.len:
    let c = head[i].find(':')
    if c < 0:
      continue
    headers[head[i][0 ..< c].strip().toLowerAscii()] =
      head[i][c+1 .. ^1].strip()
  (true, parts[0], parts[1], headers)

proc looksLikeH1(buf: seq[byte]): bool =
  if buf.len == 0:
    return false
  for m in H2UpgradeMethods:
    if buf.len >= m.len:
      var match = true
      for i in 0 ..< m.len:
        if char(buf[i]) != m[i]:
          match = false
          break
      if match:
        return true
  false

proc isMagicPrefix(buf: seq[byte]): bool =
  for i in 0 ..< min(buf.len, H2ConnMagic.len):
    if char(buf[i]) != H2ConnMagic[i]:
      return false
  true

proc handleUpgrade(h2: H2Conn): bool =
  ## Attempt an H1 → h2c upgrade from `sniffBuf`. Returns true when the
  ## connection reached a terminal decision (upgraded or rejected).
  let (ok, meth, target, headers) = parseH1Headers(h2.sniffBuf)
  if not ok:
    if h2.sniffBuf.len >= H2SniffCap:
      h2.conn.close()
      h2.state = CsClosed
      return true
    return false
  proc reject(statusLine: string) =
    h2.stageFrame(statusLine & "Content-Length: 0\r\n" &
      "Connection: close\r\n\r\n")
    h2.flushSendBuf()  # close() follows: cannot wait for turn end
    h2.conn.close()
    h2.state = CsClosed
  let upgrade = headers.getOrDefault("upgrade", "").toLowerAscii()
  let settingsB64 = headers.getOrDefault("http2-settings", "")
  if not upgrade.split(',').anyIt(it.strip() == "h2c") or
     settingsB64.len == 0:
    # Not for us: 426 then close (h2c-only port in M2).
    reject("HTTP/1.1 426 Upgrade Required\r\nUpgrade: h2c\r\n")
    return true
  if headers.getOrDefault("content-length", "0") != "0":
    reject("HTTP/1.1 400 Bad Request\r\n")
    return true
  var settingsRaw: seq[byte]
  try:
    settingsRaw = b64urlDecode(settingsB64)
  except HpackError:
    h2.conn.close()
    h2.state = CsClosed
    return true
  if settingsRaw.len mod 6 != 0:
    h2.conn.close()
    h2.state = CsClosed
    return true
  # The H1 request becomes stream 1, half-closed (remote).
  let stream = H2Stream(id: 1, state: HsHalfClosedRemote, reqHeaders: @[],
                        reqBody: @[],
                        recvWindow: h2.initialWindow,
                        sendWindow: h2.peerInitWindow,
                        lastActiveMs: monoMs(),
                        weight: 16,
                        windowBase: h2.initialWindow)
  stream.reqHeaders.add(HpackHeader(name: ":method", value: meth))
  stream.reqHeaders.add(HpackHeader(name: ":path", value: target))
  stream.reqHeaders.add(HpackHeader(name: ":scheme", value: "http"))
  stream.reqHeaders.add(HpackHeader(name: ":authority",
    value: headers.getOrDefault("host", "")))
  for k, v in headers:
    if k in ["connection", "upgrade", "http2-settings", "host",
             "content-length"]:
      continue
    stream.reqHeaders.add(HpackHeader(name: k, value: v))
  # Embedded SETTINGS stand in for the client's SETTINGS frame: applied,
  # never ACKed (no SETTINGS frame was received).
  var embedded: seq[H2Setting]
  var pos = 0
  while pos < settingsRaw.len:
    embedded.add(H2Setting(
      id: uint16((uint16(settingsRaw[pos]) shl 8) or
                 uint16(settingsRaw[pos+1])),
      value: (uint32(settingsRaw[pos+2]) shl 24) or
             (uint32(settingsRaw[pos+3]) shl 16) or
             (uint32(settingsRaw[pos+4]) shl 8) or
             uint32(settingsRaw[pos+5])))
    pos += 6
  h2.stageFrame("HTTP/1.1 101 Switching Protocols\r\n" &
    "Connection: Upgrade\r\nUpgrade: h2c\r\n\r\n")
  h2.sendServerPreface()
  h2.applyPeerSettings(embedded)
  if h2.state == CsClosed:
    return true
  h2.streams[1] = stream
  h2.lastPeerSid = 1
  inc h2.openCount
  h2.sniffBuf.setLen(0)
  h2.state = CsPreface  # upgraded conns still open with the client magic
  h2.prefaceSettingsSeen = true  # embedded settings replace the frame
  h2.dispatchStream(stream, stream.reqHeaders)
  true

proc feedReady(h2: H2Conn, data: openArray[byte]) =
  let frames =
    try:
      h2.parser.feed(data)
    except H2Error as e:
      h2.connError(e.code)
      return
  for f in frames:
    h2.handleFrame(f)
    if h2.state == CsClosed or h2.state == CsDraining:
      return

proc feedPreface(h2: H2Conn, data: openArray[byte])
proc feedSniff(h2: H2Conn, data: openArray[byte]) =
  for b in data:
    h2.sniffBuf.add(b)
  if h2.sniffBuf.len > H2SniffCap:
    h2.conn.close()
    h2.state = CsClosed
    return
  if isMagicPrefix(h2.sniffBuf):
    if h2.sniffBuf.len < H2ConnMagic.len:
      return  # wait for the full magic
    var rest = newSeq[byte](h2.sniffBuf.len - H2ConnMagic.len)
    for i in 0 ..< rest.len:
      rest[i] = h2.sniffBuf[H2ConnMagic.len + i]
    h2.sniffBuf.setLen(0)
    h2.state = CsPreface
    h2.sendServerPreface()
    if rest.len > 0:
      # Route through the preface gate (not feedReady): the client's
      # SETTINGS may be in this batch and must flip prefaceSettingsSeen.
      h2.feedPreface(rest)
    return
  # Not the magic: either an H1 upgrade or garbage.
  if looksLikeH1(h2.sniffBuf):
    var text = newString(h2.sniffBuf.len)
    for i, b in h2.sniffBuf: text[i] = char(b)
    if text.find("\r\n\r\n") >= 0:
      discard h2.handleUpgrade()
    return
  if h2.sniffBuf.len >= 8:
    # Neither magic prefix nor H1 method: not our protocol.
    h2.conn.close()
    h2.state = CsClosed

proc feedPreface(h2: H2Conn, data: openArray[byte]) =
  ## Upgraded conns open with the 24-byte client magic; prior-knowledge
  ## conns open with a SETTINGS frame.
  if h2.prefaceSettingsSeen:
    for b in data:
      h2.sniffBuf.add(b)
    if h2.sniffBuf.len < H2ConnMagic.len:
      return
    if h2.sniffBuf.len > H2SniffCap:
      h2.conn.close()
      h2.state = CsClosed
      return
    for i in 0 ..< H2ConnMagic.len:
      if char(h2.sniffBuf[i]) != H2ConnMagic[i]:
        h2.connError(H2ProtocolError)
        return
    var rest = newSeq[byte](h2.sniffBuf.len - H2ConnMagic.len)
    for i in 0 ..< rest.len:
      rest[i] = h2.sniffBuf[H2ConnMagic.len + i]
    h2.sniffBuf.setLen(0)
    h2.state = CsReady
    if rest.len > 0:
      h2.feedReady(rest)
    return
  # Prior knowledge: frames directly; the first MUST be SETTINGS.
  let frames =
    try:
      h2.parser.feed(data)
    except H2Error as e:
      h2.connError(e.code)
      return
  for f in frames:
    if not h2.prefaceSettingsSeen:
      if f.rawType != 4:
        h2.connError(H2ProtocolError)
        return
      h2.prefaceSettingsSeen = true
      h2.state = CsReady
    h2.handleFrame(f)
    if h2.state == CsClosed or h2.state == CsDraining:
      return

proc feedH2*(h2: H2Conn, data: openArray[byte]) =
  ## Entry point for inbound TCP bytes.
  case h2.state
  of CsSniff: h2.feedSniff(data)
  of CsPreface: h2.feedPreface(data)
  of CsReady: h2.feedReady(data)
  of CsDraining, CsClosed: discard

proc h2Closed*(h2: H2Conn): bool {.inline.} =
  ## True once the connection reached its terminal state.
  h2 == nil or h2.state == CsClosed

proc h2Draining*(h2: H2Conn): bool {.inline.} =
  ## True once the peer asked to go away (no new streams accepted).
  h2 != nil and h2.goawayReceived

proc newH2Conn*(conn: Connection, role: H2Role,
                onRequest: OnH2RequestCallback,
                maxConcurrent = H2DefaultMaxConcurrent,
                maxHeaderList = H2DefaultMaxHeaderList,
                maxBody = H2DefaultMaxBody,
                streamThreshold = H2DefaultStreamThreshold,
                connectProtocol = true,
                autotuneCap = H2AutotuneCap,
                initialWindow = H2DefaultWindowSize,
                connAutotuneCap = H2AutotuneCap): H2Conn =
  ## `autotuneCap` bounds per-stream receive-window growth (clamped to
  ## `H2DefaultWindowSize..H2MaxWindowSize`); `initialWindow` is the
  ## per-stream starting receive window (clamped to `1..H2MaxWindowSize`).
  ## `connAutotuneCap` bounds connection-level receive-window growth
  ## (clamped to `H2DefaultWindowSize..H2MaxWindowSize`).
  let cap = int32(min(max(autotuneCap, H2DefaultWindowSize), H2MaxWindowSize))
  let initWin = int32(min(max(initialWindow, 1), H2MaxWindowSize))
  let ccap = int32(min(max(connAutotuneCap, H2DefaultWindowSize),
                       H2MaxWindowSize))
  H2Conn(conn: conn, role: role, state: CsSniff,
         parser: newH2FrameParser(),
         encCtx: newHpackContext(), decCtx: newHpackContext(),
         streams: initTable[int32, H2Stream](16),
         sniffBuf: @[], fragStream: -1, fragBuf: @[],
         fragEndStream: false,
         prefaceSettingsSeen: false, lastPeerSid: 0, openCount: 0,
         recvWindow: H2DefaultWindowSize, sendWindow: H2DefaultWindowSize,
         peerInitWindow: H2DefaultWindowSize,
         peerMaxFrame: H2DefaultMaxFrameSize,
         peerMaxConcurrent: high(int), nextStreamId: 1,
          maxConcurrentLocal: maxConcurrent, maxHeaderList: maxHeaderList,
          maxBody: maxBody, streamThreshold: streamThreshold,
          connectProtocol: connectProtocol, peerEnableConnect: false,
          peerAckedSettings: false,
          goawayReceived: false, goawaySent: false, pending: @[],
          pendingBytes: 0, fragFrags: 0, fragBombs: 0,
          autotuneCap: cap, initialWindow: initWin,
          connAutotuneCap: ccap, connWindowBase: H2DefaultWindowSize,
          connZeroStalls: 0,
          onRequest: onRequest, onSettingsApplied: nil, alpnChecked: false,
          sendBuf: @[], sendStaged: false, huffScratch: @[])

# ── H2Server ──────────────────────────────────────────────────────────

proc newH2Server*(loop: Loop, handler: OnH2RequestCallback,
                maxConcurrent = H2DefaultMaxConcurrent,
                maxHeaderList = H2DefaultMaxHeaderList,
                maxBody = H2DefaultMaxBody,
                sslCtx: SslContext = nil,
                streamTimeoutMs = 0,
                streamThreshold = H2DefaultStreamThreshold,
                enableConnectProtocol = true,
                autotuneCap = H2AutotuneCap,
                initialWindow = H2DefaultWindowSize,
                connAutotuneCap = H2AutotuneCap): H2Server =
  ## Create an h2c server, or an
  ## Create an h2c server, or an `h2` (TLS) server when `sslCtx` is given.
  ## A TLS server advertises ALPN `["h2"]` only: peers negotiating anything
  ## else are closed after the handshake (H1 fallback on the same port is
  ## future work).
  ## `autotuneCap`/`initialWindow` tune per-stream receive-window growth;
  ## `connAutotuneCap` bounds the connection-level window the same way;
  ## see `newH2Conn`.
  let s = H2Server(loop: loop, ownsLoop: false, handler: handler, sslCtx: sslCtx,
                   conns: initTable[int, H2Conn](64),
                   maxConcurrent: maxConcurrent,
                   maxHeaderList: maxHeaderList, maxBody: maxBody,
                   streamTimeoutMs: streamTimeoutMs,
                   streamThreshold: streamThreshold,
                   enableConnectProtocol: enableConnectProtocol,
                   autotuneCap: autotuneCap,
                   connAutotuneCap: connAutotuneCap,
                   initialWindow: int32(min(max(initialWindow, 1),
                                            H2MaxWindowSize)))
  loop.ensureH2FlushHook()
  when not defined(windows):
    if sslCtx != nil:
      sslCtx.setAlpnProtocols(["h2"])
  let tcp = newTcpServer(loop,
    onAccept = proc(conn: Connection) =
      when not defined(windows):
        if s.sslCtx != nil:
          conn.wrapTls(s.sslCtx)
      let h2 = newH2Conn(conn, H2ServerRole, s.handler, s.maxConcurrent,
                         s.maxHeaderList, s.maxBody, s.streamThreshold,
                         s.enableConnectProtocol, s.autotuneCap,
                         int(s.initialWindow), s.connAutotuneCap)
      h2.onRequestAsync = s.asyncHandler
      s.conns[conn.fd.int] = h2
    ,
    onData = proc(conn: Connection, data: openArray[byte]) =
      let h2 = s.conns.getOrDefault(conn.fd.int)
      if h2 == nil:
        conn.close()
        return
      when not defined(windows):
        if s.sslCtx != nil:
          # The TCP layer only delivers post-handshake plaintext here.
          if not conn.isTlsActive():
            return
          if not h2.alpnChecked:
            h2.alpnChecked = true
            if conn.alpnSelected() != "h2":
              s.conns.del(conn.fd.int)
              conn.close()
              return
      h2.feedH2(data)
      if h2.state == CsClosed and h2.openCount <= 0 and
         h2.pending.len == 0:
        s.conns.del(conn.fd.int)
    ,
    onClose = proc(conn: Connection) =
      let dead = s.conns.getOrDefault(conn.fd.int)
      var endCbs: seq[proc() {.closure.}]
      if dead != nil:
        for _, st in dead.streams:
          st.discardStreamBody()
          if st.extEndCb != nil:
            endCbs.add(st.extEndCb)
            st.extEndCb = nil
      s.conns.del(conn.fd.int)
      for cb in endCbs:
        cb()
  )
  s.tcp = tcp
  s

proc startTimeoutSweep(s: H2Server) =
  ## Arm the single server-wide stream-timeout sweep (one timer per server,
  ## not per stream). Each pass closes streams idle past `streamTimeoutMs`.
  if s.sweepTimer != TimerId(0) or s.streamTimeoutMs <= 0:
    return
  s.sweepTimer = s.loop.addInterval(200) do (id: int):
    let now = monoMs()
    for _, h2 in s.conns:
      if h2.state == CsClosed:
        continue
      for sid, st in h2.streams:
        # Extended CONNECT tunnels are exempt: their lifetime is the
        # tunnelled protocol's (e.g. the WS idle timer), not a request
        # stream's inactivity bound.
        if not st.extConnect and now - st.lastActiveMs > s.streamTimeoutMs:
          # Collect-then-act: streamError mutates the table mid-iteration.
          s.sweepStale.add(sid)
      for sid in s.sweepStale:
        if h2.streams.hasKey(sid):
          h2.streamError(sid, H2Cancelled)
      s.sweepStale.setLen(0)

proc serverDrained(s: H2Server): bool =
  ## True when no connection has in-flight streams or queued DATA.
  for _, h2 in s.conns:
    if h2.openCount > 0 or h2.pending.len > 0:
      return false
  true

proc finishDrain(s: H2Server) =
  ## Settle a drain: cancel timers, close everything, fire the callback once.
  if s.drainChecker != TimerId(0):
    if s.loop != nil and not s.loop.closed:
      s.loop.cancelTimer(s.drainChecker)
    s.drainChecker = TimerId(0)
  if s.drainTimer != TimerId(0):
    if s.loop != nil and not s.loop.closed:
      s.loop.cancelTimer(s.drainTimer)
    s.drainTimer = TimerId(0)
  for _, h2 in s.conns:
    h2.state = CsClosed
    h2.conn.close()
  s.conns.clear()
  let cb = s.drainCb
  s.drainCb = nil
  s.draining = false
  if cb != nil:
    {.cast(gcsafe).}:
      cb()

proc drain*(s: H2Server, timeoutMs = 30_000,
            onDrained: H2DrainCallback = nil) =
  ## Graceful shutdown: GOAWAY every connection (no new streams — in-flight
  ## ones run to completion), then close once empty and fire `onDrained`
  ## once on the loop thread. `timeoutMs` (0 = no deadline) force-closes
  ## whatever remains. Idempotent while draining (a missing callback can
  ## still be attached). Do NOT stop the loop inside `onDrained`: teardown
  ## writes flush on subsequent polls.
  if s == nil:
    return
  if s.draining:
    if s.drainCb == nil and onDrained != nil:
      s.drainCb = onDrained
    return
  s.draining = true
  s.drainCb = onDrained
  # Stop accepting: in-flight streams run to completion on open conns.
  s.tcp.close()
  for _, h2 in s.conns:
    if h2.state != CsClosed and not h2.goawaySent:
      h2.goawaySent = true
      h2.stageFrame(encodeGoaway(h2.lastPeerSid, H2NoError))
      h2.flushSendBuf()  # keep serving: cannot wait for turn end
  if s.serverDrained():
    s.finishDrain()
    return
  s.drainChecker = s.loop.addInterval(100) do (id: int):
    if s.serverDrained():
      s.finishDrain()
  if timeoutMs > 0:
    s.drainTimer = s.loop.addTimer(timeoutMs) do (id: int):
      if s.drainCb != nil or s.draining:
        s.finishDrain()

proc listen*(s: H2Server, address: string, port: int) =
  s.tcp.listen(address, port)
  s.startTimeoutSweep()

proc close*(s: H2Server) =
  ## Shut down the H2 server. When the server owns its loop (created via
  ## `newH2Server()` without a loop), the loop is stopped (if running)
  ## or freed; a borrowed loop is left alive.
  if s == nil: return
  if s.loop != nil and not s.loop.closed:
    if s.sweepTimer != TimerId(0):
      s.loop.cancelTimer(s.sweepTimer)
      s.sweepTimer = TimerId(0)
    if s.drainChecker != TimerId(0):
      s.loop.cancelTimer(s.drainChecker)
      s.drainChecker = TimerId(0)
    if s.drainTimer != TimerId(0):
      s.loop.cancelTimer(s.drainTimer)
      s.drainTimer = TimerId(0)
  else:
    s.sweepTimer = TimerId(0)
    s.drainChecker = TimerId(0)
    s.drainTimer = TimerId(0)
  s.draining = false
  s.drainCb = nil
  for _, h2 in s.conns:
    if not h2.goawaySent and h2.state != CsClosed:
      h2.goawaySent = true
      h2.stageFrame(encodeGoaway(h2.lastPeerSid, H2NoError))
      h2.flushSendBuf()  # close() follows: cannot wait for turn end
    h2.state = CsClosed
    h2.conn.close()
  s.conns.clear()
  s.tcp.close()
  if s.ownsLoop and s.loop != nil and not s.loop.closed:
    if s.loop.isRunning():
      s.loop.stop()
    else:
      s.loop.close()

proc newH2Server*(handler: OnH2RequestCallback,
                  maxConcurrent = H2DefaultMaxConcurrent,
                  maxHeaderList = H2DefaultMaxHeaderList,
                  maxBody = H2DefaultMaxBody,
                  sslCtx: SslContext = nil,
                  streamTimeoutMs = 0,
                  streamThreshold = H2DefaultStreamThreshold,
                  enableConnectProtocol = true,
                  autotuneCap = H2AutotuneCap,
                  initialWindow = H2DefaultWindowSize,
                  connAutotuneCap = H2AutotuneCap): H2Server =
  ## Create an h2c server with its own internal event loop.
  ## `run` drives it; `close` frees it. Use `getLoop`
  ## to share the loop with other subsystems.
  let loop = newLoop()
  try:
    result = newH2Server(loop, handler, maxConcurrent,
                         maxHeaderList, maxBody, sslCtx, streamTimeoutMs,
                         streamThreshold, enableConnectProtocol,
                         autotuneCap, initialWindow, connAutotuneCap)
    result.ownsLoop = true
  except CatchableError:
    loop.close()
    raise

proc newAsyncH2Server*(loop: Loop, handler: OnAsyncH2RequestCallback,
                       maxConcurrent = H2DefaultMaxConcurrent,
                       maxHeaderList = H2DefaultMaxHeaderList,
                       maxBody = H2DefaultMaxBody,
                       sslCtx: SslContext = nil,
                       streamTimeoutMs = 0,
                       streamThreshold = H2DefaultStreamThreshold,
                       enableConnectProtocol = true,
                       autotuneCap = H2AutotuneCap,
                       initialWindow = H2DefaultWindowSize,
                       connAutotuneCap = H2AutotuneCap): H2Server =
  ## Create an H2 server on the given loop, intended for async handlers.
  ## Same type as `newH2Server` — async is a serving mode, not a distinct
  ## type (mirrors `newHttpServer` / `newAsyncHttpServer`).
  result = newH2Server(loop, nil, maxConcurrent,
                       maxHeaderList, maxBody, sslCtx, streamTimeoutMs,
                       streamThreshold, enableConnectProtocol,
                       autotuneCap, initialWindow, connAutotuneCap)
  result.asyncHandler = handler

proc newAsyncH2Server*(handler: OnAsyncH2RequestCallback,
                       maxConcurrent = H2DefaultMaxConcurrent,
                       maxHeaderList = H2DefaultMaxHeaderList,
                       maxBody = H2DefaultMaxBody,
                       sslCtx: SslContext = nil,
                       streamTimeoutMs = 0,
                       streamThreshold = H2DefaultStreamThreshold,
                       enableConnectProtocol = true,
                       autotuneCap = H2AutotuneCap,
                       initialWindow = H2DefaultWindowSize,
                       connAutotuneCap = H2AutotuneCap): H2Server =
  ## Owned-loop variant of `newAsyncH2Server`: `runAsync`/`startAsync`
  ## drive it and `close` frees the loop on exit, mirroring `run`.
  let loop = newLoop()
  try:
    result = newAsyncH2Server(loop, handler, maxConcurrent,
                              maxHeaderList, maxBody, sslCtx,
                              streamTimeoutMs, streamThreshold,
                              enableConnectProtocol, autotuneCap,
                              initialWindow, connAutotuneCap)
    result.ownsLoop = true
  except CatchableError:
    loop.close()
    raise

proc getLoop*(s: H2Server): Loop {.inline.} =
  ## The event loop driving this server (owned or borrowed).
  s.loop

proc run*(s: H2Server) =
  ## Block serving until `stop`/`close`. When the server owns its loop,
  ## the server is closed and the loop freed on exit.
  s.loop.run()
  if s.ownsLoop and s.loop != nil and not s.loop.closed:
    s.close()

proc stop*(s: H2Server) {.inline.} =
  ## Stop the server (use from a callback). Frees an owned loop
  ## via `close` semantics once `run` returns.
  s.close()

proc runAsync*(s: H2Server): Future[void] {.async.} =
  ## Serve cooperatively with the `asyncdispatch` dispatcher until
  ## `stop`/`close`: `poll(0)` + `sleepAsync(1)` (same pattern as the H1
  ## `runAsync`, `AsyncHttpClient` and `resolve*Async`). Handlers set via
  ## `asyncHandler` / `newAsyncH2Server` / `startAsync` may `await` directly.
  ## When the server owns its loop it is closed on exit, mirroring `run`.
  ## Note: with a borrowed loop, exit `runAsync` by stopping the loop itself
  ## (`getLoop(s).stop()`) — `stop(s)` leaves a borrowed loop alive.
  s.loop.beginRun()
  try:
    while not s.loop.stopped():
      s.loop.poll(0)
      if s.loop.stopped():
        break
      await sleepAsync(1)
  finally:
    s.loop.endRun()
    if s.ownsLoop and s.loop != nil and not s.loop.closed:
      s.close()

proc startAsync*(s: H2Server, address: string, port: int): Future[void] =
  ## Shorthand: `listen(address, port)` then `runAsync()`. The sync `handler`
  ## (if any) is ignored while `asyncHandler` is set.
  s.handler = nil
  s.listen(address, port)
  return s.runAsync()

proc start*(s: H2Server, address: string, port: int) =
  ## Shorthand: `listen(address, port)` then `run()` (blocking).
  ## Clears `asyncHandler`: blocking `run()` cannot pump `asyncdispatch`,
  ## so an async handler would hang — use `startAsync` for those.
  s.asyncHandler = nil
  s.listen(address, port)
  s.run()
  s.tcp.close()
