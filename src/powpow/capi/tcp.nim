# A high-performance, event notification library for Nim.
#
# (c) 2026 George Lemon | MIT License
#          Made by Humans from OpenPeeps
#          https://github.com/openpeeps/powpow

## powpow/capi/tcp.nim - raw TCP servers and connections as a C ABI.
##
## Wraps `powpow/net/tcp` behind opaque handles (powpow/tcp.h). The design
## points that differ from the HTTP layer:
##
## - Connection handles are heap wrappers, one per connection, rooted by the
##   owning server's client list (or by the client session record). Unlike
##   HTTP request handles they stay valid for the connection's whole life,
##   which is what makes broadcast patterns (send to a stored peer from
##   another connection's callback) work. They stop being valid after the
##   close callback returns; the wrapper is unrooted there.
## - Incoming data pointers borrow the connection read buffer for the
##   duration of the data callback only, like the Nim `openArray[byte]`.
## - Client connects are session based: a registry-rooted session record
##   holds the callbacks and the connection wrapper, unregisters itself on
##   close/error, and delivers DNS/connect failures through on_error
##   instead of raising across the ABI.

import ../loop as powloop
import ./core
import ./loop as capiloop
import ./tls as powtls
import ../net/tcp as tcpm
import ../net/tls as tlsmod

type
  PowpowTcpConnectionHandle* = ref object
    ## One live connection. Alive while rooted by its server's client list
    ## or client session; invalid after the close callback returns.
    conn*: tcpm.Connection

  PowpowTcpServerHandle = ref object
    ## Opaque server handle owned by the host, rooted in core's registry.
    server: tcpm.TcpServer
    loop: powloop.Loop
    onAccept: PowpowTcpAcceptCallback
    onData: PowpowTcpDataCallback
    onClose: PowpowTcpCloseCallback
    userdata: pointer
    clients: seq[PowpowTcpConnectionHandle]

  PowpowTcpClientSession = ref object
    ## Rooted record for one in-flight or live client connection.
    loop: powloop.Loop
    connHandle: PowpowTcpConnectionHandle
    onConnect: PowpowTcpAcceptCallback
    onData: PowpowTcpDataCallback
    onClose: PowpowTcpCloseCallback
    onError: PowpowTcpErrorCallback
    userdata: pointer

  PowpowTcpServerOptions* = object
    ## `powpow_tcp_server_options_t` in C.
    structSize*: uint32
    maxConnections*: cint

  PowpowTcpAcceptCallback* = proc(conn: ptr PowpowTcpConnectionHandle;
                                  userdata: pointer) {.cdecl.}
  PowpowTcpDataCallback* = proc(conn: ptr PowpowTcpConnectionHandle;
                                data: ptr uint8; len: csize_t;
                                userdata: pointer) {.cdecl.}
  PowpowTcpCloseCallback* = proc(conn: ptr PowpowTcpConnectionHandle;
                                 userdata: pointer) {.cdecl.}
  PowpowTcpErrorCallback* = proc(message: ptr PowpowString;
                                 userdata: pointer) {.cdecl.}

proc invalidArg(msg: string): cint {.inline.} =
  setLastError(msg)
  powErrInvalidArg

proc connFromHandle(h: ptr PowpowTcpConnectionHandle): tcpm.Connection {.inline.} =
  if h == nil:
    return nil
  var tmp = cast[PowpowTcpConnectionHandle](cast[pointer](h))
  result = tmp.conn
  wasMoved(tmp)

proc findClient(w: PowpowTcpServerHandle;
                conn: tcpm.Connection): PowpowTcpConnectionHandle {.inline.} =
  ## The wrapper for `conn`, or nil. Linear scan over live clients: the
  ## wrapper pointer cannot ride in `Connection.data` (asyncio streams own
  ## that field), and accept rates make the scan a non-issue at chat scale.
  for c in w.clients:
    if cast[pointer](c.conn) == cast[pointer](conn):
      return c
  nil

proc removeClient(w: PowpowTcpServerHandle;
                  conn: tcpm.Connection) {.inline.} =
  for i in 0 ..< w.clients.len:
    if cast[pointer](w.clients[i].conn) == cast[pointer](conn):
      w.clients[i] = w.clients[^1]
      w.clients.setLen(w.clients.len - 1)
      return

proc callAccept(cb: PowpowTcpAcceptCallback;
                ch: PowpowTcpConnectionHandle; userdata: pointer) {.inline.} =
  if cb != nil:
    try:
      cb(cast[ptr PowpowTcpConnectionHandle](ch), userdata)
    except CatchableError as e:
      setLastError(e.msg)
    except Defect as e:
      setLastError(e.msg)

proc callData(cb: PowpowTcpDataCallback;
              ch: PowpowTcpConnectionHandle; data: openArray[byte];
              userdata: pointer) {.inline.} =
  if cb != nil:
    try:
      let ptrData = if data.len > 0: unsafeAddr data[0] else: nil
      cb(cast[ptr PowpowTcpConnectionHandle](ch),
         cast[ptr uint8](ptrData), csize_t(data.len), userdata)
    except CatchableError as e:
      setLastError(e.msg)
    except Defect as e:
      setLastError(e.msg)

proc callClose(cb: PowpowTcpCloseCallback;
               ch: PowpowTcpConnectionHandle; userdata: pointer) {.inline.} =
  if cb != nil:
    try:
      cb(cast[ptr PowpowTcpConnectionHandle](ch), userdata)
    except CatchableError as e:
      setLastError(e.msg)
    except Defect as e:
      setLastError(e.msg)

# ── Server options and lifecycle ─────────────────────────────────────────────

proc powpow_tcp_server_options_init*(opts: ptr PowpowTcpServerOptions): cint {.
  exportc, cdecl, dynlib.} =
  ## Fill TCP server options with defaults (see tcp.h).
  ffiGuard:
    if opts == nil:
      return invalidArg("powpow_tcp_server_options_init: opts is NULL")
    if opts.structSize != 0 and
        opts.structSize < uint32(sizeof(PowpowTcpServerOptions)):
      return invalidArg("powpow_tcp_server_options_init: struct_size too small")
    opts.structSize = uint32(sizeof(PowpowTcpServerOptions))
    opts.maxConnections = 0
    return powOk
  return powErrInternal

proc powpow_tcp_server_create*(loopH: ptr capiloop.PowpowLoopHandle;
                               options: ptr PowpowTcpServerOptions;
                               onAccept: PowpowTcpAcceptCallback;
                               onData: PowpowTcpDataCallback;
                               onClose: PowpowTcpCloseCallback;
                               userdata: pointer;
                               outServer: ptr ptr PowpowTcpServerHandle): cint {.
  exportc, cdecl, dynlib.} =
  ## Create a TCP server (see tcp.h). Callbacks may be nil.
  ffiGuard:
    if loopH == nil:
      return invalidArg("powpow_tcp_server_create: loop is NULL")
    if outServer == nil:
      return invalidArg("powpow_tcp_server_create: out_server is NULL")
    outServer[] = nil
    if options != nil and options.structSize != 0 and
        options.structSize < uint32(sizeof(PowpowTcpServerOptions)):
      return invalidArg("powpow_tcp_server_create: struct_size too small")
    let lp = capiloop.loopFromHandle(cast[pointer](loopH))
    if lp == nil or lp.closed:
      setLastError("powpow_tcp_server_create: loop is closed")
      return powErrClosed
    let wrapper = PowpowTcpServerHandle(
      loop: lp, onAccept: onAccept, onData: onData, onClose: onClose,
      userdata: userdata, clients: @[], server: nil)
    wrapper.server = tcpm.newTcpServer(lp,
      proc(conn: tcpm.Connection; data: openArray[byte]) =
        let ch = wrapper.findClient(conn)
        if ch != nil:
          callData(wrapper.onData, ch, data, wrapper.userdata),
      proc(conn: tcpm.Connection) =
        let ch = PowpowTcpConnectionHandle(conn: conn)
        wrapper.clients.add(ch)
        callAccept(wrapper.onAccept, ch, wrapper.userdata),
      proc(conn: tcpm.Connection) =
        let ch = wrapper.findClient(conn)
        if ch != nil:
          callClose(wrapper.onClose, ch, wrapper.userdata)
        wrapper.removeClient(conn))
    if options != nil:
      wrapper.server.maxConnections = int(options.maxConnections)
    let handle = cast[ptr PowpowTcpServerHandle](wrapper)
    var rootCast = cast[ref RootObj](cast[pointer](wrapper))
    registerHandle(cast[pointer](handle), rootCast)
    wasMoved(rootCast)
    outServer[] = handle
    return powOk
  return powErrInternal

proc powpow_tcp_server_listen*(server: ptr PowpowTcpServerHandle;
                               address: cstring; port: uint16): cint {.
  exportc, cdecl, dynlib.} =
  ## Bind a listen socket (see tcp.h).
  ffiGuard:
    if server == nil:
      return invalidArg("powpow_tcp_server_listen: server is NULL")
    if port == 0:
      return invalidArg("powpow_tcp_server_listen: port must be non-zero")
    var addrStr = "0.0.0.0"
    if address != nil:
      addrStr = $address
      if addrStr.len == 0:
        return invalidArg("powpow_tcp_server_listen: address is empty")
    var tmp = cast[PowpowTcpServerHandle](cast[pointer](server))
    result = powOk
    tmp.server.listen(addrStr, int(port))
    wasMoved(tmp)
    return powOk
  return powErrInternal

proc powpow_tcp_server_stop*(server: ptr PowpowTcpServerHandle): cint {.
  exportc, cdecl, dynlib.} =
  ## Stop listening and release pooled buffers (see tcp.h).
  ffiGuard:
    if server == nil:
      return powOk
    var tmp = cast[PowpowTcpServerHandle](cast[pointer](server))
    tmp.server.close()
    wasMoved(tmp)
    return powOk
  return powErrInternal

proc powpow_tcp_server_destroy*(server: ptr PowpowTcpServerHandle): cint {.
  exportc, cdecl, dynlib.} =
  ## Destroy a TCP server handle. NULL-safe.
  ensureInit()
  if server == nil:
    return powOk
  try:
    var root = unregisterHandle(cast[pointer](server))
    if root == nil:
      return invalidArg("powpow_tcp_server_destroy: unknown server handle")
    var wrapper = cast[PowpowTcpServerHandle](cast[pointer](root))
    wasMoved(root)
    wrapper.server.close()
    return powOk
  except CatchableError as e:
    setLastError(e.msg)
    return powErrInternal
  except Defect as e:
    setLastError(e.msg)
    return powErrInternal

# ── Client connect ───────────────────────────────────────────────────────────

proc powpow_tcp_connect*(loopH: ptr capiloop.PowpowLoopHandle;
                         address: cstring; port: uint16;
                         onConnect: PowpowTcpAcceptCallback;
                         onData: PowpowTcpDataCallback;
                         onClose: PowpowTcpCloseCallback;
                         onError: PowpowTcpErrorCallback;
                         userdata: pointer): cint {.exportc, cdecl, dynlib.} =
  ## Start a non-blocking client connection (see tcp.h).
  ffiGuard:
    if loopH == nil:
      return invalidArg("powpow_tcp_connect: loop is NULL")
    if address == nil:
      return invalidArg("powpow_tcp_connect: address is NULL")
    if port == 0:
      return invalidArg("powpow_tcp_connect: port must be non-zero")
    let lp = capiloop.loopFromHandle(cast[pointer](loopH))
    if lp == nil or lp.closed:
      setLastError("powpow_tcp_connect: loop is closed")
      return powErrClosed
    let session = PowpowTcpClientSession(
      loop: lp, connHandle: nil, onConnect: onConnect, onData: onData,
      onClose: onClose, onError: onError, userdata: userdata)
    let sessionPtr = cast[pointer](session)
    var rootCast = cast[ref RootObj](sessionPtr)
    registerHandle(sessionPtr, rootCast)
    wasMoved(rootCast)
    tcpm.connect(lp, $address, int(port),
      proc(conn: tcpm.Connection) =
        let ch = PowpowTcpConnectionHandle(conn: conn)
        session.connHandle = ch
        callAccept(session.onConnect, ch, session.userdata),
      proc(conn: tcpm.Connection; data: openArray[byte]) =
        if session.connHandle != nil:
          callData(session.onData, session.connHandle, data,
                   session.userdata),
      proc(conn: tcpm.Connection) =
        let ch = session.connHandle
        if ch != nil:
          callClose(session.onClose, ch, session.userdata)
        session.connHandle = nil
        discard unregisterHandle(sessionPtr),
      proc(err: string) =
        if session.onError != nil:
          try:
            var view: PowpowString
            setStringView(addr view,
                          if err.len > 0: cast[pointer](unsafeAddr err[0])
                          else: nil,
                          err.len)
            session.onError(addr view, session.userdata)
          except CatchableError as e:
            setLastError(e.msg)
          except Defect as e:
            setLastError(e.msg)
        discard unregisterHandle(sessionPtr))
    return powOk
  return powErrInternal

# ── Connection operations ────────────────────────────────────────────────────

proc powpow_tcp_connection_send*(conn: ptr PowpowTcpConnectionHandle;
                                 data: ptr uint8; len: csize_t;
                                 outSent: ptr int64): cint {.
  exportc, cdecl, dynlib.} =
  ## Queue bytes for sending (see tcp.h).
  ffiGuard:
    let c = connFromHandle(conn)
    if c == nil:
      return invalidArg("powpow_tcp_connection_send: conn is NULL")
    if len > 0 and data == nil:
      return invalidArg("powpow_tcp_connection_send: data is NULL but len > 0")
    if len > csize_t(int.high):
      return invalidArg("powpow_tcp_connection_send: len too large")
    if outSent != nil:
      outSent[] = 0
    if len == 0:
      return powOk
    let sent = c.send(cast[ptr UncheckedArray[byte]](data).toOpenArray(
      0, int(len) - 1))
    if outSent != nil:
      outSent[] = int64(sent)
    return powOk
  return powErrInternal

proc powpow_tcp_connection_send_text*(conn: ptr PowpowTcpConnectionHandle;
                                      text: cstring;
                                      outSent: ptr int64): cint {.
  exportc, cdecl, dynlib.} =
  ## Send a NUL terminated string (see tcp.h).
  ffiGuard:
    let c = connFromHandle(conn)
    if c == nil:
      return invalidArg("powpow_tcp_connection_send_text: conn is NULL")
    if text == nil:
      return invalidArg("powpow_tcp_connection_send_text: text is NULL")
    if outSent != nil:
      outSent[] = 0
    let n = strLen(text)
    if n == 0:
      return powOk
    let sent = c.send(cast[ptr UncheckedArray[byte]](
      cast[pointer](text)).toOpenArray(0, int(n) - 1))
    if outSent != nil:
      outSent[] = int64(sent)
    return powOk
  return powErrInternal

proc powpow_tcp_connection_close*(conn: ptr PowpowTcpConnectionHandle): cint {.
  exportc, cdecl, dynlib.} =
  ## Close a connection now (see tcp.h).
  ffiGuard:
    let c = connFromHandle(conn)
    if c == nil:
      return invalidArg("powpow_tcp_connection_close: conn is NULL")
    c.close()
    return powOk
  return powErrInternal

proc powpow_tcp_connection_close_after_drain*(
    conn: ptr PowpowTcpConnectionHandle): cint {.exportc, cdecl, dynlib.} =
  ## Flush queued writes, then close (see tcp.h).
  ffiGuard:
    let c = connFromHandle(conn)
    if c == nil:
      return invalidArg(
        "powpow_tcp_connection_close_after_drain: conn is NULL")
    c.closeAfterDrain()
    return powOk
  return powErrInternal

proc powpow_tcp_connection_client_ip*(conn: ptr PowpowTcpConnectionHandle;
                                      outStr: ptr PowpowString): cint {.
  exportc, cdecl, dynlib.} =
  ## Peer IP literal (see tcp.h).
  ffiGuard:
    if outStr == nil:
      return invalidArg("powpow_tcp_connection_client_ip: out is NULL")
    let c = connFromHandle(conn)
    if c == nil:
      return invalidArg("powpow_tcp_connection_client_ip: conn is NULL")
    discard c.getClientIp() # populate the cached clientIp field
    if c.clientIp.len > 0:
      setStringView(outStr, cast[pointer](unsafeAddr c.clientIp[0]),
                    c.clientIp.len)
    else:
      setStringView(outStr, nil, 0)
    return powOk
  return powErrInternal

proc powpow_tcp_connection_fd*(conn: ptr PowpowTcpConnectionHandle;
                               outFd: ptr cint): cint {.
  exportc, cdecl, dynlib.} =
  ## Raw descriptor value (see tcp.h).
  ffiGuard:
    if outFd == nil:
      return invalidArg("powpow_tcp_connection_fd: out_fd is NULL")
    let c = connFromHandle(conn)
    if c == nil:
      return invalidArg("powpow_tcp_connection_fd: conn is NULL")
    outFd[] = cint(c.fd.int)
    return powOk
  return powErrInternal

proc powpow_tcp_connection_wrap_tls*(conn: ptr PowpowTcpConnectionHandle;
                                     ctx: ptr powtls.PowpowTlsContextHandle;
                                     serverName: cstring): cint {.
  exportc, cdecl, dynlib.} =
  ## Begin a TLS handshake on a connection (see tcp.h).
  ffiGuard:
    let c = connFromHandle(conn)
    if c == nil:
      return invalidArg("powpow_tcp_connection_wrap_tls: conn is NULL")
    if ctx == nil:
      return invalidArg("powpow_tcp_connection_wrap_tls: ctx is NULL")
    let tlsCtx = powtls.contextFromHandle(cast[pointer](ctx))
    if tlsCtx == nil:
      return invalidArg("powpow_tcp_connection_wrap_tls: ctx is NULL")
    c.wrapTls(tlsCtx, if serverName == nil: "" else: $serverName)
    return powOk
  return powErrInternal
