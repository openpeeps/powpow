## tests/test_h2_tuning_1c.nim — HTTP/2 tuning (1c): weighted DATA
## scheduling, connection-window autotune, CONTINUATION flood caps.
import ../src/powpow
import ../src/powpow/proto/[http2, hpack, http2conn]
import ./h2peer
import std/[unittest, tables]

const TuneBulkLen = 128 * 1024

proc bs(s: string): seq[byte] =
  result = newSeq[byte](s.len)
  for i, c in s: result[i] = byte(c)

proc tuneHandler(req: H2Request, res: H2Response) {.gcsafe.} =
  {.gcsafe.}:
    if req.path == "/bulk":
      var big = newString(TuneBulkLen)
      for i in 0 ..< big.len: big[i] = 'x'
      res.send(big)
    elif req.path == "/bulkbig":
      var big = newString(1024 * 1024)
      for i in 0 ..< big.len: big[i] = 'x'
      res.send(big)
    elif req.path == "/small":
      res.send("small-3")
    elif req.path == "/up":
      res.send("got:" & $req.body.len)

proc tuneServer(port: int, loop: Loop): H2Server =
  let srv = newH2Server(loop, tuneHandler)
  srv.listen("127.0.0.1", port)
  srv

test "prio_drr_high_weight_first":
  let loop = newLoop()
  let srv = tuneServer(30100, loop)
  var peer: H2Peer
  var snapBulk = -1
  loop.connect("127.0.0.1", 30100,
    onConnect = proc(conn: Connection) =
      peer = newPeer(conn)
      peer.peerSendStr(H2Magic)
      peer.peerSend(encodeSettings(newSeq[H2Setting]()))
      # Bulk on stream 1, deprioritized; small on stream 3, boosted.
      peer.peerHeaders(1, "GET", "/bulk")
      peer.peerSend(encodePriority(1, 0, 1))
      peer.peerHeaders(3, "GET", "/small")
      peer.peerSend(encodePriority(3, 0, 255))
      peer.onFrame = proc(p: H2Peer, f: H2Frame) {.closure.} =
        # Per-frame observation (packet-coalescing-proof): when stream 3
        # ends, how many stream-1 bytes preceded it on the wire?
        if f.rawType == 0 and f.streamId == 3 and
           (f.flags and H2FlagEndStream) != 0:
          snapBulk = p.respBody.getOrDefault(1, @[]).len
    ,
    onData = proc(conn: Connection, data: openArray[byte]) =
      peer.peerFeed(data)
      if peer.respDone.getOrDefault(1, false) and
         peer.respDone.getOrDefault(3, false):
        conn.close()
        srv.close()
        loop.stop()
    ,
  )
  h2watchdog(loop, srv)
  loop.run()
  loop.close()
  check peer.respBody.getOrDefault(3, @[]) == bs("small-3")
  check peer.respBody.getOrDefault(1, @[]).len == TuneBulkLen
  # FIFO head-blocking would serve stream 1's ~64 KiB queued bulk first
  # (snap ~= 128 KiB); DRR gives stream 3 the first rounds instead: only
  # the directly-staged window (~64 KiB) plus one 1 KiB quantum precede it.
  check snapBulk >= 0
  check snapBulk < 65535 + 16384

test "prio_headers_embedded_weight":
  let loop = newLoop()
  let srv = tuneServer(30101, loop)
  var peer: H2Peer
  var firstEnd = -1i32
  loop.connect("127.0.0.1", 30101,
    onConnect = proc(conn: Connection) =
      peer = newPeer(conn)
      peer.peerSendStr(H2Magic)
      peer.peerSend(encodeSettings(newSeq[H2Setting]()))
      # Stream 1: default weight, 1 MiB bulk. Stream 5: weight 200 in
      # HEADERS, 128 KiB bulk. Stream 5 drains at >= stream 1's rate every
      # round with far less total, so it must finish first.
      peer.peerHeaders(1, "GET", "/bulkbig")
      var blk = peer.enc.encode(@[
        HpackHeader(name: ":method", value: "GET"),
        HpackHeader(name: ":scheme", value: "http"),
        HpackHeader(name: ":path", value: "/bulk"),
        HpackHeader(name: ":authority", value: "127.0.0.1")])
      var payload = @[0'u8, 0, 0, 0, 200'u8]
      for b in blk: payload.add(b)
      peer.peerSend(encodeFrame(1,
        H2FlagEndHeaders or H2FlagEndStream or H2FlagPriority, 5, payload))
      peer.streamSend[5] = 65535
      peer.streamRecv[5] = 65535
      peer.onFrame = proc(p: H2Peer, f: H2Frame) {.closure.} =
        if f.rawType == 0 and (f.flags and H2FlagEndStream) != 0 and
           firstEnd < 0:
          firstEnd = f.streamId
    ,
    onData = proc(conn: Connection, data: openArray[byte]) =
      peer.peerFeed(data)
      if peer.respDone.getOrDefault(1, false) and
         peer.respDone.getOrDefault(5, false):
        conn.close()
        srv.close()
        loop.stop()
    ,
  )
  h2watchdog(loop, srv)
  loop.run()
  loop.close()
  check firstEnd == 5
  check peer.respBody.getOrDefault(1, @[]).len == 1024 * 1024
  check peer.respBody.getOrDefault(5, @[]).len == TuneBulkLen

test "prio_self_dep_goaway":
  let loop = newLoop()
  let srv = tuneServer(30102, loop)
  var peer: H2Peer
  loop.connect("127.0.0.1", 30102,
    onConnect = proc(conn: Connection) =
      peer = newPeer(conn)
      peer.peerSendStr(H2Magic)
      peer.peerSend(encodeSettings(newSeq[H2Setting]()))
      peer.peerHeaders(1, "GET", "/small")
      peer.peerSend(encodePriority(1, 1, 16))
    ,
    onData = proc(conn: Connection, data: openArray[byte]) =
      peer.peerFeed(data)
      if peer.gotGoaway:
        conn.close()
        srv.close()
        loop.stop()
    ,
  )
  h2watchdog(loop, srv)
  loop.run()
  loop.close()
  check peer.gotGoaway
  check peer.goawayCode == H2ProtocolError

test "conn_window_autotunes_up":
  let loop = newLoop()
  # Spill disabled (threshold 0): isolate receive-window growth from the
  # tempfile path (covered by the spill suites) with a 1 MiB buffered body.
  let srv = newH2Server(loop, tuneHandler, H2DefaultMaxConcurrent,
                        H2DefaultMaxHeaderList, H2DefaultMaxBody, nil, 0, 0)
  srv.listen("127.0.0.1", 30103)
  var peer: H2Peer
  var maxConnInc = 0u32
  var big = newSeq[byte](1024 * 1024)
  for i in 0 ..< big.len: big[i] = byte(ord('a') + (i mod 26))
  loop.connect("127.0.0.1", 30103,
    onConnect = proc(conn: Connection) =
      peer = newPeer(conn)
      peer.peerSendStr(H2Magic)
      peer.peerSend(encodeSettings(newSeq[H2Setting]()))
      peer.onFrame = proc(p: H2Peer, f: H2Frame) {.closure.} =
        if f.rawType == 8 and f.streamId == 0:
          let inc = f.decodeWindowUpdate()
          if inc > maxConnInc:
            maxConnInc = inc
      peer.peerHeaders(1, "POST", "/up", endStream = false)
      peer.peerBody(1, big)
    ,
    onData = proc(conn: Connection, data: openArray[byte]) =
      peer.peerFeed(data)
      if peer.respDone.getOrDefault(1, false):
        conn.close()
        srv.close()
        loop.stop()
    ,
  )
  h2watchdog(loop, srv)
  loop.run()
  loop.close()
  check peer.respDone.getOrDefault(1, false)
  check peer.respBody.getOrDefault(1, @[]) == bs("got:1048576")
  # Flat 64 KiB top-ups would never exceed 65535; a doubled base does.
  check maxConnInc > 65535

test "cont_frag_count_rst_then_goaway":
  let loop = newLoop()
  let srv = tuneServer(30104, loop)
  var peer: H2Peer
  var wave2 = false
  loop.connect("127.0.0.1", 30104,
    onConnect = proc(conn: Connection) =
      peer = newPeer(conn)
      peer.peerSendStr(H2Magic)
      peer.peerSend(encodeSettings(newSeq[H2Setting]()))
      # Block 1: HEADERS without END_HEADERS + 129 one-byte CONTINUATIONs.
      peer.peerHeaders(1, "GET", "/small", endStream = true,
                       endHeaders = false)
      for _ in 0 ..< 129:
        peer.peerSend(encodeFrame(9, 0, 1, @[0'u8]))
    ,
    onData = proc(conn: Connection, data: openArray[byte]) =
      peer.peerFeed(data)
      if peer.streamReset.getOrDefault(1, false) and not wave2 and
         not peer.gotGoaway:
        # Second offense on a fresh stream must kill the connection.
        wave2 = true
        peer.peerHeaders(3, "GET", "/small", endStream = true,
                         endHeaders = false)
        for _ in 0 ..< 129:
          peer.peerSend(encodeFrame(9, 0, 3, @[0'u8]))
      if peer.gotGoaway:
        conn.close()
        srv.close()
        loop.stop()
    ,
  )
  h2watchdog(loop, srv)
  loop.run()
  loop.close()
  check peer.streamReset.getOrDefault(1, false)
  check not peer.respDone.getOrDefault(1, false)
  check peer.gotGoaway
  check peer.goawayCode == H2CompressionError
