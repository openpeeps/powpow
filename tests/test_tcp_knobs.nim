## tests/test_tcp_knobs.nim — TCP socket knobs + TCP_INFO introspection.
##
## Covers item 2 of the 0.2.11 hardening plan: setNoDelay, setKeepAlive,
## setSendBufferSize/setRecvBufferSize hints, setTcpFastOpen opt-in, and
## read-only getTcpInfo. All knobs are best-effort and must never raise;
## getTcpInfo returns ok == false where the platform has no readout.

import ../src/powpow
import std/unittest

test "test_knobs_echo_with_nodelay_keepalive_buffers":
  var clientConnected = false
  var clientReceived: seq[byte] = @[]
  let loop = newLoop()
  let server = newTcpServer(loop,
    onAccept = proc(conn: Connection) =
      conn.setNoDelay(true)
      conn.setKeepAlive(true, 60, 10, 3)
      conn.setSendBufferSize(256 * 1024)
      conn.setRecvBufferSize(256 * 1024)
    ,
    onData = proc(conn: Connection, data: openArray[byte]) =
      discard conn.send(data)
    ,
  )
  server.listen("127.0.0.1", 19911)

  discard loop.addTimer(50) do (id: int):
    loop.connect("127.0.0.1", 19911,
      onConnect = proc(conn: Connection) =
        clientConnected = true
        conn.setNoDelay(true)
        conn.setNoDelay(false)
        conn.setNoDelay(true)
        conn.setKeepAlive(true, 60, 10, 3)
        conn.setKeepAlive(false)
        conn.setKeepAlive(true)
        conn.setSendBufferSize(256 * 1024)
        conn.setRecvBufferSize(256 * 1024)
        conn.setTcpFastOpen()
        discard conn.send("knobs")
      ,
      onData = proc(conn: Connection, data: openArray[byte]) =
        clientReceived = @data
        conn.close()
        server.close()
        loop.stop()
      ,
    )

  discard loop.addTimer(3000) do (id: int):
    server.close()
    loop.stop()

  loop.run()
  doAssert clientConnected, "client should have connected"
  doAssert cast[string](clientReceived) == "knobs", "echo mismatch"
  loop.close()

test "test_tcp_info_after_data_flow":
  var sawInfo = false
  var infoOk = false
  let loop = newLoop()
  let server = newTcpServer(loop,
    onAccept = proc(conn: Connection) = discard,
    onData = proc(conn: Connection, data: openArray[byte]) =
      discard conn.send(data)
    ,
  )
  server.listen("127.0.0.1", 19912)

  discard loop.addTimer(50) do (id: int):
    loop.connect("127.0.0.1", 19912,
      onConnect = proc(conn: Connection) =
        discard conn.send("info-probe-payload")
      ,
      onData = proc(conn: Connection, data: openArray[byte]) =
        let info = conn.getTcpInfo()
        sawInfo = true
        infoOk = info.ok
        when defined(linux):
          doAssert info.ok, "TCP_INFO should succeed on Linux loopback"
          doAssert info.cwnd > 0, "cwnd should be non-zero, got " & $info.cwnd
        conn.close()
        server.close()
        loop.stop()
      ,
    )

  discard loop.addTimer(3000) do (id: int):
    server.close()
    loop.stop()

  loop.run()
  doAssert sawInfo, "should have read TCP info after data flow"
  when not defined(linux):
    doAssert not infoOk, "off Linux getTcpInfo must report ok == false"
  loop.close()

test "test_knobs_nil_and_closed_safe":
  let loop = newLoop()
  var nilConn: Connection = nil
  # Must not raise on nil.
  nilConn.setNoDelay(true)
  nilConn.setKeepAlive(true)
  nilConn.setSendBufferSize(65536)
  nilConn.setRecvBufferSize(65536)
  nilConn.setTcpFastOpen()
  doAssert not nilConn.getTcpInfo().ok, "nil conn info must be ok == false"

  # Closed conn: knobs become no-ops, info reports not-ok.
  var server: TcpServer
  server = newTcpServer(loop,
    onAccept = proc(conn: Connection) =
      conn.close()
      conn.setNoDelay(true)
      conn.setKeepAlive(true)
      conn.setTcpFastOpen()
      doAssert not conn.getTcpInfo().ok, "closed conn info must be ok == false"
      server.close()
      loop.stop()
    ,
    onData = proc(conn: Connection, data: openArray[byte]) = discard,
  )
  server.listen("127.0.0.1", 19913)
  discard loop.addTimer(50) do (id: int):
    loop.connect("127.0.0.1", 19913,
      onConnect = proc(conn: Connection) = discard,
      onData = proc(conn: Connection, data: openArray[byte]) = discard,
    )
  discard loop.addTimer(3000) do (id: int):
    server.close()
    loop.stop()
  loop.run()
  loop.close()
