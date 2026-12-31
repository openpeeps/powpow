# A high-performance, event notification library for Nim.
#
# (c) 2026 George Lemon | MIT License
#          Made by Humans from OpenPeeps
#          https://github.com/openpeeps/powpow

## powpow/capi/udp.nim - UDP sockets as a C ABI (powpow/udp.h).
##
## Wraps `powpow/net/udp` bind/connect behind registry-rooted handles. The
## Nim onData callback receives a `Sockaddr_storage` sender; the C callback
## instead gets a formatted numeric IP view (formatted into a trampoline
## local, valid for the call) plus the numeric port extracted from the
## sockaddr bytes, so hosts never see platform socket-address types.
##
## The onData trampoline is registered with bindUdp/connectUdp before the
## socket wrapper exists; it captures a small box whose handle field is
## filled in right after creation, before the loop can deliver a datagram.

import ../loop as powloop
import ./core
import ./loop as capiloop
import ../net/udp as udpm
import ../net/tcp as tcpm
import ../net/common as netcommon

type
  PowpowUdpSocketHandle* = ref object
    ## Opaque socket handle owned by the host, rooted in core's registry.
    sock*: udpm.UdpSocket

  PowpowUdpDataCallback* = proc(sock: ptr PowpowUdpSocketHandle;
                                senderIp: ptr PowpowString;
                                senderPort: uint16;
                                data: ptr uint8; len: csize_t;
                                userdata: pointer) {.cdecl.}

  UdpBox = ref object
    cb: PowpowUdpDataCallback
    userdata: pointer
    handle: PowpowUdpSocketHandle

proc invalidArg(msg: string): cint {.inline.} =
  setLastError(msg)
  powErrInvalidArg

proc senderPort(sa: netcommon.Sockaddr_storage): uint16 {.inline.} =
  ## UDP port from a sockaddr_storage: sin_port/sin6_port both sit at byte
  ## offset 2 in network byte order (same layout trick as tcp.formatIp).
  let raw = cast[ptr UncheckedArray[byte]](unsafeAddr sa)
  (uint16(raw[2]) shl 8) or uint16(raw[3])

proc makeOnData(box: UdpBox): udpm.OnUdpData {.inline.} =
  ## Nim onData trampoline: format sender ip/port, borrow the datagram.
  result = proc(sender: netcommon.Sockaddr_storage; data: openArray[byte]) =
    if box.cb == nil:
      return
    try:
      let ip = tcpm.formatIp(sender)
      var ipView: PowpowString
      setStringView(addr ipView,
                    if ip.len > 0: cast[pointer](unsafeAddr ip[0]) else: nil,
                    ip.len)
      let ptrData = if data.len > 0: unsafeAddr data[0] else: nil
      box.cb(cast[ptr PowpowUdpSocketHandle](box.handle), addr ipView,
             senderPort(sender), cast[ptr uint8](ptrData),
             csize_t(data.len), box.userdata)
    except CatchableError as e:
      setLastError(e.msg)
    except Defect as e:
      setLastError(e.msg)

proc registerUdp(wrapper: PowpowUdpSocketHandle;
                 outSocket: ptr ptr PowpowUdpSocketHandle) {.inline.} =
  let handle = cast[ptr PowpowUdpSocketHandle](wrapper)
  var rootCast = cast[ref RootObj](cast[pointer](wrapper))
  registerHandle(cast[pointer](handle), rootCast)
  wasMoved(rootCast)
  outSocket[] = handle

proc sockFromHandle(h: ptr PowpowUdpSocketHandle): udpm.UdpSocket {.inline.} =
  if h == nil:
    return nil
  var tmp = cast[PowpowUdpSocketHandle](cast[pointer](h))
  result = tmp.sock
  wasMoved(tmp)

proc checkedLoop(loopH: ptr capiloop.PowpowLoopHandle;
                 what: string): tuple[lp: powloop.Loop; st: cint] {.inline.} =
  ## Resolve and validate a loop handle; on failure `lp` is nil and `st` is
  ## the status to return (also recorded as the last error).
  if loopH == nil:
    setLastError(what & ": loop is NULL")
    return (nil, powErrInvalidArg)
  result.lp = capiloop.loopFromHandle(cast[pointer](loopH))
  if result.lp == nil:
    setLastError(what & ": loop is NULL")
    result.st = powErrInvalidArg
  elif result.lp.closed:
    setLastError(what & ": loop is closed")
    result.st = powErrClosed
  else:
    result.st = powOk

# ── Creation ─────────────────────────────────────────────────────────────────

proc powpow_udp_bind*(loopH: ptr capiloop.PowpowLoopHandle;
                      address: cstring; port: uint16;
                      onData: PowpowUdpDataCallback; userdata: pointer;
                      outSocket: ptr ptr PowpowUdpSocketHandle): cint {.
  exportc, cdecl, dynlib.} =
  ## Bind a UDP socket (see udp.h).
  ffiGuard:
    if address == nil:
      return invalidArg("powpow_udp_bind: address is NULL")
    if port == 0:
      return invalidArg("powpow_udp_bind: port must be non-zero")
    if outSocket == nil:
      return invalidArg("powpow_udp_bind: out_socket is NULL")
    outSocket[] = nil
    let (lp, checkSt) = checkedLoop(loopH, "powpow_udp_bind")
    if lp == nil:
      return checkSt
    let box = UdpBox(cb: onData, userdata: userdata, handle: nil)
    let sock = udpm.bindUdp(lp, $address, int(port), makeOnData(box))
    let wrapper = PowpowUdpSocketHandle(sock: sock)
    box.handle = wrapper
    registerUdp(wrapper, outSocket)
    return powOk
  return powErrInternal

proc powpow_udp_connect*(loopH: ptr capiloop.PowpowLoopHandle;
                         address: cstring; port: uint16;
                         onData: PowpowUdpDataCallback; userdata: pointer;
                         outSocket: ptr ptr PowpowUdpSocketHandle): cint {.
  exportc, cdecl, dynlib.} =
  ## Connect a UDP socket to one peer (see udp.h).
  ffiGuard:
    if address == nil:
      return invalidArg("powpow_udp_connect: address is NULL")
    if port == 0:
      return invalidArg("powpow_udp_connect: port must be non-zero")
    if outSocket == nil:
      return invalidArg("powpow_udp_connect: out_socket is NULL")
    outSocket[] = nil
    let (lp, checkSt) = checkedLoop(loopH, "powpow_udp_connect")
    if lp == nil:
      return checkSt
    let box = UdpBox(cb: onData, userdata: userdata, handle: nil)
    let onDataCb: udpm.OnUdpData =
      if onData != nil: makeOnData(box) else: nil
    let sock = udpm.connectUdp(lp, $address, int(port), onDataCb)
    let wrapper = PowpowUdpSocketHandle(sock: sock)
    box.handle = wrapper
    registerUdp(wrapper, outSocket)
    return powOk
  return powErrInternal

# ── Send and destroy ─────────────────────────────────────────────────────────

proc powpow_udp_socket_send_to*(sockH: ptr PowpowUdpSocketHandle;
                                data: ptr uint8; len: csize_t;
                                address: cstring; port: uint16;
                                outSent: ptr int64): cint {.
  exportc, cdecl, dynlib.} =
  ## Send a datagram to an explicit address (see udp.h).
  ffiGuard:
    let sock = sockFromHandle(sockH)
    if sock == nil:
      return invalidArg("powpow_udp_socket_send_to: sock is NULL")
    if address == nil:
      return invalidArg("powpow_udp_socket_send_to: address is NULL")
    if port == 0:
      return invalidArg("powpow_udp_socket_send_to: port must be non-zero")
    if len > 0 and data == nil:
      return invalidArg("powpow_udp_socket_send_to: data is NULL but len > 0")
    if outSent != nil:
      outSent[] = 0
    if len == 0:
      return powOk
    let sent = sock.sendTo(cast[ptr UncheckedArray[byte]](data).toOpenArray(
      0, int(len) - 1), $address, int(port))
    if outSent != nil:
      outSent[] = int64(sent)
    return powOk
  return powErrInternal

proc powpow_udp_socket_send*(sockH: ptr PowpowUdpSocketHandle;
                             data: ptr uint8; len: csize_t;
                             outSent: ptr int64): cint {.
  exportc, cdecl, dynlib.} =
  ## Send a datagram to the connected peer (see udp.h).
  ffiGuard:
    let sock = sockFromHandle(sockH)
    if sock == nil:
      return invalidArg("powpow_udp_socket_send: sock is NULL")
    if len > 0 and data == nil:
      return invalidArg("powpow_udp_socket_send: data is NULL but len > 0")
    if outSent != nil:
      outSent[] = 0
    if len == 0:
      return powOk
    let sent = sock.send(cast[ptr UncheckedArray[byte]](data).toOpenArray(
      0, int(len) - 1))
    if outSent != nil:
      outSent[] = int64(sent)
    return powOk
  return powErrInternal

proc powpow_udp_socket_destroy*(sockH: ptr PowpowUdpSocketHandle): cint {.
  exportc, cdecl, dynlib.} =
  ## Destroy a UDP socket. NULL-safe (see udp.h).
  ensureInit()
  if sockH == nil:
    return powOk
  try:
    var root = unregisterHandle(cast[pointer](sockH))
    if root == nil:
      return invalidArg("powpow_udp_socket_destroy: unknown socket handle")
    var wrapper = cast[PowpowUdpSocketHandle](cast[pointer](root))
    wasMoved(root)
    wrapper.sock.close()
    return powOk
  except CatchableError as e:
    setLastError(e.msg)
    return powErrInternal
  except Defect as e:
    setLastError(e.msg)
    return powErrInternal
