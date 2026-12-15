## tests/test_h2_pendingcap.nim — pending-DATA cap (1c.2, second half).
##
## response far larger than `H2MaxPendingBytes` (whatever it is compiled
## with — default 16 MiB) against a 64 KiB window queues past the cap, so
## the stream is reset (INTERNAL_ERROR) while the connection stays healthy
## for the next stream. Runs under plain `nim c -r` like every other suite.
import ../src/powpow
import ../src/powpow/proto/[http2, http2conn]
import ./h2peer
import std/[unittest, tables]

const BigLen = H2MaxPendingBytes + 131072
  ## Well past the cap even after the first window (64 KiB) stages inline.

proc capHandler(req: H2Request, res: H2Response) {.gcsafe.} =
  {.gcsafe.}:
    if req.path == "/big":
      var big = newString(BigLen)
      for i in 0 ..< big.len: big[i] = 'y'
      res.send(big)
    else:
      res.send("small-ok")

test "pending_cap_resets_stream_conn_healthy":
  let loop = newLoop()
  let srv = newH2Server(loop, capHandler)
  srv.listen("127.0.0.1", 30110)
  var peer: H2Peer
  loop.connect("127.0.0.1", 30110,
    onConnect = proc(conn: Connection) =
      peer = newPeer(conn)
      peer.peerSendStr(H2Magic)
      peer.peerSend(encodeSettings(newSeq[H2Setting]()))
      peer.peerHeaders(1, "GET", "/big")
    ,
    onData = proc(conn: Connection, data: openArray[byte]) =
      peer.peerFeed(data)
      if peer.streamReset.getOrDefault(1, false) and
         not peer.respDone.getOrDefault(3, false) and
         not peer.gotGoaway:
        peer.peerHeaders(3, "GET", "/small")
      if peer.respDone.getOrDefault(3, false):
        conn.close()
        srv.close()
        loop.stop()
    ,
  )
  h2watchdog(loop, srv)
  loop.run()
  loop.close()
  # Queued bulk tripped the cap: stream reset, never completed, no GOAWAY.
  check peer.streamReset.getOrDefault(1, false)
  check not peer.respDone.getOrDefault(1, false)
  check not peer.gotGoaway
  # Connection healthy: follow-up stream completes normally.
  check peer.respDone.getOrDefault(3, false)
  var exp: seq[byte] = @[]
  for c in "small-ok": exp.add(byte(c))
  check peer.respBody.getOrDefault(3, @[]) == exp
