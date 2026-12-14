## audit/h2_flow_control.nim
##
## H2 flow-control accounting vs window violations (RFC 7540 §6.9).
## DATA past the connection/stream windows must die with
## FLOW_CONTROL_ERROR; INITIAL_WINDOW_SIZE must gate server-to-client
## stream data until the peer raises the window.
##
## Red: over-window DATA accepted, window overflow, or stalled response
## released without WINDOW_UPDATE.
## Green: exact enforcement below + healthy follow-ups.

import powpow
import powpow/proto/[http2, http2conn]
import ../tests/h2peer
import std/[tables, unittest, os]

proc fcHandler(req: H2Request, res: H2Response) {.gcsafe.} =
  {.gcsafe.}:
    res.send("got:" & $req.body.len)

proc spillHandler(req: H2Request, res: H2Response) {.gcsafe.} =
  ## Spill-aware variant: bodies past streamThreshold arrive via tempfile
  ## (handler owns streamPath after dispatch). Asserts byte-exact spill.
  {.gcsafe.}:
    if req.streamPath.len > 0:
      let data = readFile(req.streamPath)
      try:
        removeFile(req.streamPath)
      except OSError:
        discard
      res.send("got:" & $data.len)
    else:
      res.send("got:" & $req.body.len)

suite "flow-control enforcement":

  test "128KB burst is absorbed with exact window accounting":
    # Eight back-to-back 16 KB DATA frames: the server's eager top-up keeps
    # both windows open, so all 131072 bytes must arrive intact and dispatch.
    # (The conn-level FLOW_CONTROL_ERROR backstop is unreachable under eager
    # top-up — minimum window seen at the check is 32767 > max frame 16384 —
    # so this pins the accounting that makes it so. See REPORT.md.)
    # NOTE: streamThreshold is raised past the burst on purpose. Since the
    # Phase-1C spill feature (default 64 KB, H1 parity) uploads past it land
    # in a tempfile and `req.body` no longer holds every byte — correct
    # behavior, asserted by the spill test below. This test pins the
    # WINDOW accounting, so the body must stay buffered.
    let loop = newLoop()
    let srv = newH2Server(loop, fcHandler, streamThreshold = 256 * 1024)
    srv.listen("127.0.0.1", 29240)
    var peer: H2Peer
    var phase = 0
    var bodyOk = false
    var followOk = false
    loop.connect("127.0.0.1", 29240,
      onConnect = proc(conn: Connection) =
        peer = newPeer(conn)
        peer.peerSendStr(H2Magic)
        peer.peerSend(encodeSettings(newSeq[H2Setting]()))
        peer.peerHeaders(1, "POST", "/up", endStream = false)
        var frame = newSeq[byte](16384)
        for i in 0 ..< frame.len: frame[i] = byte('w')
        for i in 0 ..< 8:
          var flags: uint8 = 0
          if i == 7: flags = flags or H2FlagEndStream
          peer.peerSend(encodeFrame(0, flags, 1, frame))
      ,
      onData = proc(conn: Connection, data: openArray[byte]) =
        peer.peerFeed(data)
        if phase == 0 and peer.respDone.getOrDefault(1, false):
          phase = 1
          var got = ""
          for b in peer.respBody.getOrDefault(1, @[]): got.add(char(b))
          bodyOk = peer.respStatus(1) == "200" and got == "got:131072" and
                   not peer.gotGoaway
          peer.peerHeaders(3, "GET", "/after")
        elif phase == 1 and peer.respDone.getOrDefault(3, false):
          followOk = peer.respStatus(3) == "200"
          conn.close()
          srv.close()
          loop.stop()
      ,
    )
    discard loop.addTimer(8000) do (id: int):
      srv.close()
      loop.stop()
    loop.run()
    loop.close()
    check bodyOk
    check followOk

  test "INITIAL_WINDOW_SIZE=0 stalls responses until WINDOW_UPDATE":
    let loop = newLoop()
    let srv = newH2Server(loop, fcHandler)
    srv.listen("127.0.0.1", 29241)
    var peer: H2Peer
    var phase = 0
    var earlyResponse = false
    var finalOk = false
    loop.connect("127.0.0.1", 29241,
      onConnect = proc(conn: Connection) =
        peer = newPeer(conn)
        peer.peerSendStr(H2Magic)
        # Shrink the server's per-stream send window to zero.
        peer.peerSend(encodeSettings(@[H2Setting(id: 4, value: 0)]))
        var body = newSeq[byte](1024)
        for i in 0 ..< body.len: body[i] = byte('q')
        peer.peerHeaders(1, "POST", "/up", endStream = false)
        peer.peerSend(encodeFrame(0, H2FlagEndStream, 1, body))
      ,
      onData = proc(conn: Connection, data: openArray[byte]) =
        peer.peerFeed(data)
        if phase == 0 and peer.respDone.getOrDefault(1, false):
          # Response arrived WITHOUT any WINDOW_UPDATE: accounting broken.
          earlyResponse = true
        if phase == 0:
          # Give the server a turn to (incorrectly) answer, then open it.
          phase = 1
          discard loop.addTimer(300) do (id: int):
            if not peer.respDone.getOrDefault(1, false):
              peer.peerSend(encodeWindowUpdate(1, 65535))
        elif phase == 1 and peer.respDone.getOrDefault(1, false):
          finalOk = peer.respStatus(1) == "200"
          conn.close()
          srv.close()
          loop.stop()
      ,
    )
    discard loop.addTimer(8000) do (id: int):
      srv.close()
      loop.stop()
    loop.run()
    loop.close()
    check not earlyResponse
    check finalOk

  test "128KB burst with default threshold spills byte-exact to tempfile":
    # Same burst as above, but with the default 64 KB spill threshold the
    # body correctly lands in a tempfile instead of `req.body` (H1 parity:
    # bounded RAM for uploads). The tempfile must hold all 131072 bytes and
    # the follow-up request must still work — i.e. the spill path neither
    # loses bytes nor breaks the connection.
    let loop = newLoop()
    let srv = newH2Server(loop, spillHandler)
    srv.listen("127.0.0.1", 29242)
    var peer: H2Peer
    var phase = 0
    var bodyOk = false
    var followOk = false
    loop.connect("127.0.0.1", 29242,
      onConnect = proc(conn: Connection) =
        peer = newPeer(conn)
        peer.peerSendStr(H2Magic)
        peer.peerSend(encodeSettings(newSeq[H2Setting]()))
        peer.peerHeaders(1, "POST", "/up", endStream = false)
        var frame = newSeq[byte](16384)
        for i in 0 ..< frame.len: frame[i] = byte('w')
        for i in 0 ..< 8:
          var flags: uint8 = 0
          if i == 7: flags = flags or H2FlagEndStream
          peer.peerSend(encodeFrame(0, flags, 1, frame))
      ,
      onData = proc(conn: Connection, data: openArray[byte]) =
        peer.peerFeed(data)
        if phase == 0 and peer.respDone.getOrDefault(1, false):
          phase = 1
          var got = ""
          for b in peer.respBody.getOrDefault(1, @[]): got.add(char(b))
          bodyOk = peer.respStatus(1) == "200" and got == "got:131072" and
                   not peer.gotGoaway
          peer.peerHeaders(3, "GET", "/after")
        elif phase == 1 and peer.respDone.getOrDefault(3, false):
          followOk = peer.respStatus(3) == "200"
          conn.close()
          srv.close()
          loop.stop()
      ,
    )
    discard loop.addTimer(8000) do (id: int):
      srv.close()
      loop.stop()
    loop.run()
    loop.close()
    check bodyOk
    check followOk
