## tests/test_net.nim — Tests for the powpow transport layer.
##
## Tests: TCP server echo, TCP client connect, UDP bind/send/recv.

import ../src/powpow
import std/unittest

# ── Test 1: TCP echo server ──────────────────────────────────────────────────

test "test_tcp_echo":
  var received: seq[byte] = @[]
  var clientConnected = false
  var clientReceived: seq[byte] = @[]
  var serverDone = false

  let loop = newLoop()

  # Create server
  let server = newTcpServer(loop,
    onAccept = proc(conn: Connection) =
      discard  # accepted
    ,
    onData = proc(conn: Connection, data: openArray[byte]) =
      # Echo back
      let sent = conn.send(data)
      doAssert sent == data.len, "server echo send failed"
    ,
  )
  server.listen("127.0.0.1", 19876)

  # After a short delay, connect a client
  discard loop.addTimer(50) do (id: int):
    loop.connect("127.0.0.1", 19876,
      onConnect = proc(conn: Connection) =
        clientConnected = true
        discard conn.send("hello powpow")
      ,
      onData = proc(conn: Connection, data: openArray[byte]) =
        clientReceived = @data
        conn.close()
        server.close()
        serverDone = true
        loop.stop()
      ,
    )

  # Safety timeout — don't hang forever
  discard loop.addTimer(3000) do (id: int):
    server.close()
    serverDone = true
    loop.stop()

  loop.run()

  doAssert clientConnected, "client should have connected"
  doAssert clientReceived.len > 0, "client should have received echo"
  doAssert cast[string](clientReceived) == "hello powpow",
    "echo mismatch: " & cast[string](clientReceived)
  loop.close()

# ── Test 2: TCP server close callback ────────────────────────────────────────

test "test_tcp_close":
  var serverClosed = false
  let loop = newLoop()
  var server: TcpServer
  server = newTcpServer(loop,
    onAccept = proc(conn: Connection) = discard,
    onData = proc(conn: Connection, data: openArray[byte]) =
      # Just close immediately
      conn.close()
    ,
    onClose = proc(conn: Connection) =
      serverClosed = true
      server.close()
      loop.stop()
    ,
  )
  server.listen("127.0.0.1", 19877)

  discard loop.addTimer(50) do (id: int):
    loop.connect("127.0.0.1", 19877,
      onConnect = proc(conn: Connection) =
        discard conn.send("close me")
      ,
      onData = proc(conn: Connection, data: openArray[byte]) =
        discard
      ,
    )

  discard loop.addTimer(3000) do (id: int):
    server.close()
    loop.stop()

  loop.run()

  doAssert serverClosed, "onClose should have fired"
  loop.close()

# ── Test 3: UDP send/recv ────────────────────────────────────────────────────

test "test_udp":
  var gotMsg = false
  var recvData: seq[byte] = @[]
  let loop = newLoop()

  # Bind a UDP listener
  var server: UdpSocket
  server = loop.bindUdp("127.0.0.1", 19878,
    onData = proc(sender: common.Sockaddr_storage; data: openArray[byte]) =
      recvData = @data
      gotMsg = true
      server.close()
      loop.stop()
  )

  # Send a datagram after a short delay
  discard loop.addTimer(50) do (id: int):
    let sender = loop.connectUdp("127.0.0.1", 19878)
    discard sender.send("yo powpow")
    sender.close()

  # Safety timeout
  discard loop.addTimer(3000) do (id: int):
    server.close()
    loop.stop()

  loop.run()

  doAssert gotMsg, "UDP listener should have received a datagram"
  doAssert cast[string](recvData) == "yo powpow",
    "UDP data mismatch: " & cast[string](recvData)
  loop.close()

# ── Test 4: TCP write buffering ─────────────────────────────────────────────

test "test_tcp_write_buffering":
  var clientConnected = false

  let loop = newLoop()

  # Create a large payload that will trigger EAGAIN (default socket buffer ~128KB)
  var largePayload: string
  for i in 0..8000:
    largePayload.add("Hello powpow! This is a test message for write buffering. ")
  # Pre-size: avoids repeated realloc/copy churn while 100+ 4KB chunks arrive.
  var totalReceived = newSeqOfCap[byte](largePayload.len)

  var server: TcpServer
  server = newTcpServer(loop,
    onAccept = proc(conn: Connection) = discard,
    onData = proc(conn: Connection, data: openArray[byte]) =
      totalReceived.add(@data)
      if totalReceived.len >= largePayload.len:
        # Full payload received — stop from inside the callback so a slow or
        # heavily loaded runner does not have to observe completion via the
        # poll loop below.
        server.close()
        loop.stop()
    ,
  )
  server.listen("127.0.0.1", 19879)

  discard loop.addTimer(50) do (id: int):
    loop.connect("127.0.0.1", 19879,
      onConnect = proc(conn: Connection) =
        clientConnected = true
        let sent = conn.send(largePayload)
        doAssert sent == largePayload.len
      ,
      onData = proc(conn: Connection, data: openArray[byte]) = discard,
    )

  # Poll until all data arrives. Generous wall-clock deadline: a transfer that
  # takes milliseconds locally can take seconds on a heavily loaded CI runner
  # (observed: 449KB/464KB in 5s on a macos Intel runner).
  let t0 = monoMs()
  let deadline = t0 + 15000
  while totalReceived.len < largePayload.len and monoMs() < deadline:
    loop.poll(1)
  doAssert totalReceived.len == largePayload.len,
    "timeout after " & $(monoMs() - t0) & "ms: received " & $totalReceived.len &
    " of " & $largePayload.len & " (clientConnected=" & $clientConnected & ")"

  doAssert clientConnected, "client should have connected"
  doAssert totalReceived.len == largePayload.len, "server should have received all data"
  doAssert cast[string](totalReceived) == largePayload, "received data mismatch"
  server.close()
  loop.close()

# ── Test 5: maxConnections cap (fd-table accounting) ─────────────────────────

test "test_max_connections":
  # With maxConnections = 2 the third concurrent connection is rejected at
  # accept (no onAccept, client sees EOF with no data); closing one frees a
  # slot so a fourth connects. Exercises the fd-indexed table add/del/count
  # on both backends, including fd reuse across the churn.
  let loop = newLoop()
  var accepts = 0
  var srvConns: seq[Connection] = @[]
  var senders: seq[pointer] = @[]
  var clientConns: seq[Connection] = @[]
  var c3Data = false
  var c3Closed = false
  var c4Data = false
  var done = false

  var server: TcpServer
  server = newTcpServer(loop,
    onAccept = proc(conn: Connection) =
      inc accepts
      srvConns.add(conn)
    ,
    onData = proc(conn: Connection, data: openArray[byte]) =
      let p = cast[pointer](conn)
      var known = false
      for q in senders:
        if q == p:
          known = true
          break
      if not known:
        senders.add(p)
      if cast[string](@data) == "from-c4":
        c4Data = true
    ,
    onClose = proc(conn: Connection) = discard,
  )
  server.maxConnections = 2
  server.listen("127.0.0.1", 19883)

  proc openClient(tag: string, onDataCb: OnData, onCloseCb: OnClose) =
    loop.connect("127.0.0.1", 19883,
      onConnect = proc(conn: Connection) =
        clientConns.add(conn)
        discard conn.send(tag)
      ,
      onData = onDataCb,
      onClose = onCloseCb,
    )

  discard loop.addTimer(50) do (id: int):
    openClient("from-c1",
      proc(conn: Connection, data: openArray[byte]) = discard,
      proc(conn: Connection) = discard)
  discard loop.addTimer(120) do (id: int):
    openClient("from-c2",
      proc(conn: Connection, data: openArray[byte]) = discard,
      proc(conn: Connection) = discard)
  # Third concurrent connection: over the cap, must be rejected.
  discard loop.addTimer(190) do (id: int):
    openClient("from-c3",
      proc(conn: Connection, data: openArray[byte]) =
        c3Data = true
      ,
      proc(conn: Connection) =
        c3Closed = true
      )
  # Free a slot server-side, then a fourth client must get in.
  discard loop.addTimer(400) do (id: int):
    if srvConns.len > 0:
      srvConns[0].close()
  discard loop.addTimer(470) do (id: int):
    openClient("from-c4",
      proc(conn: Connection, data: openArray[byte]) = discard,
      proc(conn: Connection) = discard)
  discard loop.addTimer(900) do (id: int):
    for c in clientConns:
      if c.state != Closed:
        c.close()
    server.close()
    done = true
    loop.stop()

  discard loop.addTimer(5000) do (id: int):
    server.close()
    loop.stop()

  loop.run()

  doAssert done, "test should have completed"
  doAssert accepts == 3, "expected 3 accepts (c1, c2, c4), got " & $accepts
  doAssert senders.len == 3, "expected 3 distinct senders, got " & $senders.len
  doAssert not c3Data, "rejected client must receive no data"
  doAssert c3Closed, "rejected client must observe close"
  doAssert c4Data, "client after slot freed must deliver data"
  loop.close()

