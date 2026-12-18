## WebSocket over HTTP/2 (RFC 8441 extended CONNECT): acceptWsH2 on
## H2Server, connectWsH2 client, raw-frame masking/version enforcement,
## and the settings gate.

import std/[unittest, strutils]
import ../src/powpow
import ../src/powpow/ws
import ../src/powpow/proto/[http2conn, http2client, hpack]

type SrvState = ref object
  echo: bool
  protos: seq[string]
  deflate: bool
  idleTimeoutMs: int
  closeAfterMsg: bool        ## server closeWs(1001) after first message
  bogusProto: bool           ## answer 200 + unoffered subprotocol by hand
  opened: int
  negotiated: string
  msgCount: int
  lastText: string
  lastBin: seq[byte]
  closeCode: int
  closed: int

proc makeHandler(st: SrvState): OnH2RequestCallback =
  result = proc(req: H2Request, res: H2Response) =
    {.cast(gcsafe).}:
      if req.protocol == "websocket":
        if st.bogusProto:
          discard res.header("sec-websocket-protocol", "bogus")
          res.sendHeaders()
          return
        let ws = acceptWsH2(req, res,
          onOpen = proc(w: WsConnection) =
            inc st.opened
            st.negotiated = w.getProtocol()
          ,
          onMessage = proc(w: WsConnection, kind: WsFrameKind,
                           data: openArray[byte]) =
            inc st.msgCount
            case kind
            of wsText:
              st.lastText = cast[string](@data)
              if st.echo:
                w.sendText(st.lastText)
            of wsBinary:
              st.lastBin = @data
              if st.echo:
                w.sendBinary(data)
            else:
              discard
            if st.closeAfterMsg:
              st.closeAfterMsg = false
              w.closeWs(1001, "going away")
          ,
          onClose = proc(w: WsConnection, code: int, reason: string) =
            st.closeCode = code
            inc st.closed
          ,
          protocols = st.protos,
          permessageDeflate = st.deflate,
          idleTimeoutMs = st.idleTimeoutMs)
        discard ws
      elif req.path == "/hello":
        res.send("hello-h2")
      else:
        res.sendError(404, "nope")

proc startWsH2Server(loop: Loop, port: int, st: SrvState,
                     enableConnectProtocol = true): H2Server =
  result = newH2Server(loop, makeHandler(st),
                       enableConnectProtocol = enableConnectProtocol)
  result.listen("127.0.0.1", port)

proc watchdog(loop: Loop, ms = 12_000) =
  discard loop.addTimer(ms) do (id: int):
    loop.stop()

test "ws_h2_echo_roundtrip":
  let st = SrvState(echo: true, closeCode: -1)
  let loop = newLoop()
  let srv = startWsH2Server(loop, 19961, st)
  var echoText = ""
  var echoBin = newSeq[byte](0)
  var clientOpened = 0
  var clientIsH2 = false
  var clientEstablished = false
  var cliErr = ""
  discard loop.addTimer(10) do (id: int):
    discard connectWsH2(loop, "127.0.0.1", 19961, "/chat",
      onOpen = proc(ws: WsConnection) =
        inc clientOpened
        clientIsH2 = ws.transport == wstH2
        clientEstablished = ws.isEstablished()
        ws.sendText("hello")
        ws.sendBinary([1.byte, 2, 3])
      ,
      onMessage = proc(ws: WsConnection, kind: WsFrameKind,
                       data: openArray[byte]) =
        case kind
        of wsText: echoText = cast[string](@data)
        of wsBinary: echoBin = @data
        else: discard
        if echoText.len > 0 and echoBin.len > 0:
          ws.closeWs(1000, "done")
      ,
      onClose = proc(ws: WsConnection, code: int, reason: string) =
        # Grace delay: let the server process the close frame (its
        # onClose records the code) before stopping the loop.
        discard loop.addTimer(200) do (id: int):
          loop.stop()
      ,
      onError = proc(ws: WsConnection, err: string) =
        cliErr = err
        loop.stop())
  watchdog(loop)
  loop.run()
  srv.close()
  loop.close()
  check cliErr == ""
  check clientOpened == 1
  check clientIsH2
  check clientEstablished
  check st.opened == 1
  check echoText == "hello"
  check echoBin == @[1.byte, 2, 3]
  check st.closeCode == 1000

test "ws_h2_multiplex_same_connection":
  ## A normal H2 request shares the WS connection while the tunnel is open.
  let st = SrvState(echo: true, closeCode: -1)
  let loop = newLoop()
  let srv = startWsH2Server(loop, 19962, st)
  var httpBody = ""
  var httpErr = "unset"
  var wsEchoed = false
  var cliErr = ""
  discard loop.addTimer(10) do (id: int):
    discard connectWsH2(loop, "127.0.0.1", 19962, "/chat",
      onOpen = proc(ws: WsConnection) =
        ws.h2Client.request("GET", "/hello", [], "",
          proc(resp: H2ClientResponse, err: string) =
            httpBody = cast[string](resp.body)
            httpErr = err
            ws.sendText("still-open")
          )
      ,
      onMessage = proc(ws: WsConnection, kind: WsFrameKind,
                       data: openArray[byte]) =
        if kind == wsText and cast[string](@data) == "still-open":
          wsEchoed = true
          ws.closeWs(1000, "done")
      ,
      onClose = proc(ws: WsConnection, code: int, reason: string) =
        loop.stop()
      ,
      onError = proc(ws: WsConnection, err: string) =
        cliErr = err
        loop.stop())
  watchdog(loop)
  loop.run()
  srv.close()
  loop.close()
  check cliErr == ""
  check httpErr == ""
  check httpBody == "hello-h2"
  check wsEchoed

test "ws_h2_subprotocol_negotiation":
  let st = SrvState(echo: true, closeCode: -1, protos: @["super"])
  let loop = newLoop()
  let srv = startWsH2Server(loop, 19963, st)
  var clientProto = "unset"
  discard loop.addTimer(10) do (id: int):
    discard connectWsH2(loop, "127.0.0.1", 19963, "/chat",
      onOpen = proc(ws: WsConnection) =
        clientProto = ws.getProtocol()
        ws.closeWs(1000, "done")
      ,
      onClose = proc(ws: WsConnection, code: int, reason: string) =
        loop.stop()
      ,
      onError = proc(ws: WsConnection, err: string) =
        loop.stop(),
      protocols = ["chat", "super"])
  watchdog(loop)
  loop.run()
  srv.close()
  loop.close()
  check clientProto == "super"
  check st.negotiated == "super"

test "ws_h2_no_common_subprotocol_opens_without_protocol":
  let st = SrvState(echo: true, closeCode: -1, protos: @["other"])
  let loop = newLoop()
  let srv = startWsH2Server(loop, 19964, st)
  var clientProto = "unset"
  var opened = false
  var cliErr = ""
  discard loop.addTimer(10) do (id: int):
    discard connectWsH2(loop, "127.0.0.1", 19964, "/chat",
      onOpen = proc(ws: WsConnection) =
        opened = true
        clientProto = ws.getProtocol()
        ws.closeWs(1000, "done")
      ,
      onClose = proc(ws: WsConnection, code: int, reason: string) =
        loop.stop()
      ,
      onError = proc(ws: WsConnection, err: string) =
        cliErr = err
        loop.stop(),
      protocols = ["chat"])
  watchdog(loop)
  loop.run()
  srv.close()
  loop.close()
  check cliErr == ""
  check opened
  check clientProto == ""

test "ws_h2_unoffered_subprotocol_rejected_by_client":
  let st = SrvState(bogusProto: true)
  let loop = newLoop()
  let srv = startWsH2Server(loop, 19965, st)
  var opened = false
  var errMsg = ""
  discard loop.addTimer(10) do (id: int):
    discard connectWsH2(loop, "127.0.0.1", 19965, "/chat",
      onOpen = proc(ws: WsConnection) =
        opened = true
      ,
      onError = proc(ws: WsConnection, err: string) =
        errMsg = err
        loop.stop(),
      protocols = ["chat"])
  watchdog(loop)
  loop.run()
  srv.close()
  loop.close()
  check not opened
  check "unoffered" in errMsg

test "ws_h2_deflate_echo":
  let st = SrvState(echo: true, closeCode: -1, deflate: true)
  let loop = newLoop()
  let srv = startWsH2Server(loop, 19966, st)
  var payload = newSeq[byte](10_000)
  for i in 0 ..< payload.len:
    payload[i] = byte((i * 7) mod 251)
  var echoed = false
  var cliErr = ""
  discard loop.addTimer(10) do (id: int):
    discard connectWsH2(loop, "127.0.0.1", 19966, "/chat",
      onOpen = proc(ws: WsConnection) =
        ws.sendBinary(payload)
      ,
      onMessage = proc(ws: WsConnection, kind: WsFrameKind,
                       data: openArray[byte]) =
        echoed = kind == wsBinary and @data == payload
        ws.closeWs(1000, "done")
      ,
      onClose = proc(ws: WsConnection, code: int, reason: string) =
        loop.stop()
      ,
      onError = proc(ws: WsConnection, err: string) =
        cliErr = err
        loop.stop(),
      permessageDeflate = true)
  watchdog(loop)
  loop.run()
  srv.close()
  loop.close()
  check cliErr == ""
  check echoed

test "ws_h2_large_binary_echo":
  ## 1 MiB crosses many flow-control windows in both directions.
  let st = SrvState(echo: true, closeCode: -1)
  let loop = newLoop()
  let srv = startWsH2Server(loop, 19967, st)
  var payload = newSeq[byte](1_000_000)
  for i in 0 ..< payload.len:
    payload[i] = byte((i * 31 + (i shr 8)) mod 256)
  var echoed = false
  discard loop.addTimer(10) do (id: int):
    discard connectWsH2(loop, "127.0.0.1", 19967, "/chat",
      onOpen = proc(ws: WsConnection) =
        ws.sendBinary(payload)
      ,
      onMessage = proc(ws: WsConnection, kind: WsFrameKind,
                       data: openArray[byte]) =
        echoed = kind == wsBinary and @data == payload
        ws.closeWs(1000, "done")
      ,
      onClose = proc(ws: WsConnection, code: int, reason: string) =
        loop.stop()
      ,
      onError = proc(ws: WsConnection, err: string) =
        loop.stop())
  watchdog(loop)
  loop.run()
  srv.close()
  loop.close()
  check echoed
  check st.lastBin == payload

test "ws_h2_server_initiated_close":
  let st = SrvState(echo: true, closeCode: -1, closeAfterMsg: true)
  let loop = newLoop()
  let srv = startWsH2Server(loop, 19968, st)
  var clientCloseCode = -1
  var cliErr = ""
  discard loop.addTimer(10) do (id: int):
    discard connectWsH2(loop, "127.0.0.1", 19968, "/chat",
      onOpen = proc(ws: WsConnection) =
        ws.sendText("hi")
      ,
      onClose = proc(ws: WsConnection, code: int, reason: string) =
        clientCloseCode = code
        loop.stop()
      ,
      onError = proc(ws: WsConnection, err: string) =
        cliErr = err
        loop.stop())
  watchdog(loop)
  loop.run()
  srv.close()
  loop.close()
  check cliErr == ""
  check clientCloseCode == 1001

test "ws_h2_idle_timeout_closes":
  let st = SrvState(closeCode: -1, idleTimeoutMs: 300)
  let loop = newLoop()
  let srv = startWsH2Server(loop, 19969, st)
  discard loop.addTimer(10) do (id: int):
    discard connectWsH2(loop, "127.0.0.1", 19969, "/chat",
      onClose = proc(ws: WsConnection, code: int, reason: string) =
        loop.stop()
      ,
      onError = proc(ws: WsConnection, err: string) =
        loop.stop())
  watchdog(loop)
  loop.run()
  srv.close()
  loop.close()
  # Reaching the watchdog with no close also stops the loop; the code
  # check distinguishes a real idle close (1001) from a stall.
  check st.closeCode == 1001

proc rawWsHeaders(path: string, withVersion: bool): seq[HpackHeader] =
  result = @[
    HpackHeader(name: ":method", value: "CONNECT"),
    HpackHeader(name: ":protocol", value: "websocket"),
    HpackHeader(name: ":scheme", value: "http"),
    HpackHeader(name: ":path", value: path),
    HpackHeader(name: ":authority", value: "127.0.0.1"),
  ]
  if withVersion:
    result.add(HpackHeader(name: "sec-websocket-version", value: "13"))

test "ws_h2_unmasked_client_frame_rejected":
  let st = SrvState(echo: true, closeCode: -1)
  let loop = newLoop()
  let srv = startWsH2Server(loop, 19970, st)
  var status = -1
  var sawCloseFrame = false
  discard loop.addTimer(10) do (id: int):
    connectH2(loop, "127.0.0.1", 19970,
      proc(c: H2ClientConn, err: string) =
        if err.len > 0:
          loop.stop()
          return
        var sid: int32
        sid = c.h2.openClientStreamEx(rawWsHeaders("/chat", true),
          headCb = proc(s: int, headers: seq[(string, string)]) =
            status = s
            var frame = @[0x81.byte, 5.byte]
            for ch in "hello":
              frame.add(byte(ch))
            discard c.h2.sendStreamData(sid, frame, false)
          ,
          dataCb = proc(data: openArray[byte]) =
            if data.len >= 4 and data[0] == 0x88.byte and
                data[2] == 0x03.byte and data[3] == 0xEA.byte:
              sawCloseFrame = true
              loop.stop()
          ,
          endCb = proc(e: string) =
            loop.stop())
      )
  watchdog(loop)
  loop.run()
  srv.close()
  loop.close()
  check status == 200
  check st.msgCount == 0
  check st.closeCode == 1002 or sawCloseFrame

test "ws_h2_bad_version_rejected":
  let st = SrvState(echo: true, closeCode: -1)
  let loop = newLoop()
  let srv = startWsH2Server(loop, 19971, st)
  var status = -1
  discard loop.addTimer(10) do (id: int):
    connectH2(loop, "127.0.0.1", 19971,
      proc(c: H2ClientConn, err: string) =
        if err.len > 0:
          loop.stop()
          return
        discard c.h2.openClientStreamEx(rawWsHeaders("/chat", false),
          headCb = proc(s: int, headers: seq[(string, string)]) =
            status = s
            loop.stop()
          ,
          dataCb = proc(data: openArray[byte]) =
            discard
          ,
          endCb = proc(e: string) =
            loop.stop())
      )
  watchdog(loop)
  loop.run()
  srv.close()
  loop.close()
  check status == 400
  check st.opened == 0

test "ws_h2_connect_protocol_not_advertised":
  let st = SrvState(echo: true, closeCode: -1)
  let loop = newLoop()
  let srv = startWsH2Server(loop, 19972, st, enableConnectProtocol = false)
  var opened = false
  var errMsg = ""
  discard loop.addTimer(10) do (id: int):
    discard connectWsH2(loop, "127.0.0.1", 19972, "/chat",
      onOpen = proc(ws: WsConnection) =
        opened = true
      ,
      onError = proc(ws: WsConnection, err: string) =
        errMsg = err
        loop.stop(),
      handshakeTimeoutMs = 1_500)
  watchdog(loop)
  loop.run()
  srv.close()
  loop.close()
  check not opened
  check errMsg.len > 0
  check st.opened == 0
