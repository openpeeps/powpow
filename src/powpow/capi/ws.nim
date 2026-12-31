# A high-performance, event notification library for Nim.
#
# (c) 2026 George Lemon | MIT License
#          Made by Humans from OpenPeeps
#          https://github.com/openpeeps/powpow

## powpow/capi/ws.nim - WebSocket servers, upgrade, and clients as a C ABI.
##
## Wraps `powpow/proto/ws` (powpow/ws.h). Connection handles are heap
## wrappers (one per session), rooted by the owning server's client list,
## the client session record, or the core registry, and unrooted in the
## close trampoline after the C close callback returns. Every trampoline
## first syncs the wrapper's WsConnection from its callback argument: the
## HTTP upgrade path fires on_open synchronously before `websocketUpgrade`
## has returned the connection, and the placeholder wrapper created before
## the call must already point at the live object by then.
##
## The client side uses the low-level `connectWs` on the caller's loop
## (like powpow_tcp_connect), not the self-managed `powpow/ws` facade with
## its private loop and reconnect policy; that facade can be layered on
## additively later without changing this surface.

import ../loop as powloop
import ./core
import ./loop as capiloop
import ./tls as powtls
import ./http_server as httpcapi
import ../proto/ws as wsproto
import ../net/tcp as tcpm
import ../net/tls as tlsmod
import ../ws as wsfacade

type
  PowpowWsConnectionHandle* = ref object
    ## One live WebSocket session, rooted as described above.
    ws*: wsproto.WsConnection

  PowpowWsServerHandle = ref object
    ## Opaque standalone server handle, rooted in core's registry.
    server: wsproto.WsServer
    loop: powloop.Loop
    cbOpen: PowpowWsOpenCallback
    cbMessage: PowpowWsMessageCallback
    cbClose: PowpowWsCloseCallback
    cbError: PowpowWsErrorCallback
    userdata: pointer
    clients: seq[PowpowWsConnectionHandle]

  WsCallbackBox = ref object
    ## Per-session callback record for client connects and HTTP upgrades.
    cbOpen: PowpowWsOpenCallback
    cbMessage: PowpowWsMessageCallback
    cbClose: PowpowWsCloseCallback
    cbError: PowpowWsErrorCallback
    userdata: pointer
    handle: PowpowWsConnectionHandle

  PowpowWsServerOptions* = object
    ## `powpow_ws_server_options_t` in C.
    structSize*: uint32
    maxFrameSize*: int64
    pingIntervalMs*: cint
    handshakeTimeoutMs*: cint
    idleTimeoutMs*: cint
    permessageDeflate*: cint

  PowpowWsConnectOptions* = object
    ## `powpow_ws_connect_options_t` in C.
    structSize*: uint32
    maxFrameSize*: int64
    handshakeTimeoutMs*: cint
    pingIntervalMs*: cint
    idleTimeoutMs*: cint
    permessageDeflate*: cint
    protocols*: ptr cstring
    protocolCount*: csize_t
    extraHeaders*: ptr httpcapi.PowpowHttpHeaderPair
    extraHeaderCount*: csize_t

  PowpowWsUpgradeOptions* = object
    ## `powpow_ws_upgrade_options_t` in C.
    structSize*: uint32
    maxFrameSize*: int64
    pingIntervalMs*: cint
    permessageDeflate*: cint
    protocols*: ptr cstring
    protocolCount*: csize_t

  PowpowWsClientOptions* = object
    ## `powpow_ws_client_options_t` in C.
    structSize*: uint32
    maxRetries*: cint
    backoffStartMs*: cint
    backoffMaxMs*: cint
    jitter*: cdouble
    maxFrameSize*: int64
    handshakeTimeoutMs*: cint

  PowpowWsClientHandle = ref object
    ## Reconnecting facade client (owns its loop, driven by client_run).
    client: wsfacade.WsClient
    cbOpen: PowpowWsOpenCallback
    cbMessage: PowpowWsMessageCallback
    cbClose: PowpowWsCloseCallback
    cbError: PowpowWsErrorCallback
    cbRetry: PowpowWsRetryCallback
    cbGiveUp: PowpowWsGiveupCallback
    userdata: pointer
    curHandle: PowpowWsConnectionHandle
    closed: bool

  PowpowWsOpenCallback* = proc(conn: ptr PowpowWsConnectionHandle;
                               userdata: pointer) {.cdecl.}
  PowpowWsMessageCallback* = proc(conn: ptr PowpowWsConnectionHandle;
                                  kind: cint; data: ptr uint8;
                                  len: csize_t; userdata: pointer) {.cdecl.}
  PowpowWsCloseCallback* = proc(conn: ptr PowpowWsConnectionHandle;
                                code: uint16;
                                reason: ptr PowpowString;
                                userdata: pointer) {.cdecl.}
  PowpowWsErrorCallback* = proc(conn: ptr PowpowWsConnectionHandle;
                                message: ptr PowpowString;
                                userdata: pointer) {.cdecl.}
  PowpowWsRetryCallback* = proc(attempt: cint; delayMs: cint;
                                userdata: pointer) {.cdecl.}
  PowpowWsGiveupCallback* = proc(attempts: cint; userdata: pointer) {.cdecl.}

var
  wsServerRegistry: HandleRegistry[PowpowWsServerHandle]
  wsConnRegistry: HandleRegistry[PowpowWsConnectionHandle]
  wsClientRegistry: HandleRegistry[PowpowWsClientHandle]

initRegistry(wsServerRegistry)
initRegistry(wsConnRegistry)
initRegistry(wsClientRegistry)

proc invalidArg(msg: string): cint {.inline.} =
  setLastError(msg)
  powErrInvalidArg

proc connFromHandle(h: ptr PowpowWsConnectionHandle): wsproto.WsConnection {.inline.} =
  if h == nil:
    return nil
  var tmp = cast[PowpowWsConnectionHandle](cast[pointer](h))
  result = tmp.ws
  wasMoved(tmp)

proc registerConnHandle(ch: PowpowWsConnectionHandle) {.inline.} =
  registryRegister(wsConnRegistry, ch)

proc findOrCreateClient(w: PowpowWsServerHandle;
                        ws: wsproto.WsConnection): PowpowWsConnectionHandle {.inline.} =
  for c in w.clients:
    if cast[pointer](c.ws) == cast[pointer](ws):
      return c
  result = PowpowWsConnectionHandle(ws: ws)
  w.clients.add(result)

proc removeClient(w: PowpowWsServerHandle; ws: wsproto.WsConnection) {.inline.} =
  for i in 0 ..< w.clients.len:
    if cast[pointer](w.clients[i].ws) == cast[pointer](ws):
      w.clients[i] = w.clients[^1]
      w.clients.setLen(w.clients.len - 1)
      return

proc callOpen(cb: PowpowWsOpenCallback; ch: PowpowWsConnectionHandle;
              userdata: pointer) {.inline.} =
  if cb != nil:
    try:
      cb(cast[ptr PowpowWsConnectionHandle](ch), userdata)
    except CatchableError as e:
      setLastError(e.msg)
    except Defect as e:
      setLastError(e.msg)

proc callMessage(cb: PowpowWsMessageCallback; ch: PowpowWsConnectionHandle;
                 kind: wsproto.WsFrameKind; data: openArray[byte];
                 userdata: pointer) {.inline.} =
  if cb != nil:
    try:
      let ptrData = if data.len > 0: unsafeAddr data[0] else: nil
      cb(cast[ptr PowpowWsConnectionHandle](ch), cint(ord(kind)),
         cast[ptr uint8](ptrData), csize_t(data.len), userdata)
    except CatchableError as e:
      setLastError(e.msg)
    except Defect as e:
      setLastError(e.msg)

proc callClose(cb: PowpowWsCloseCallback; ch: PowpowWsConnectionHandle;
               code: int; reason: string; userdata: pointer) {.inline.} =
  if cb != nil:
    try:
      var view: PowpowString
      setStringView(addr view,
                    if reason.len > 0: cast[pointer](unsafeAddr reason[0])
                    else: nil,
                    reason.len)
      cb(cast[ptr PowpowWsConnectionHandle](ch), uint16(code), addr view,
         userdata)
    except CatchableError as e:
      setLastError(e.msg)
    except Defect as e:
      setLastError(e.msg)

proc callError(cb: PowpowWsErrorCallback; ch: PowpowWsConnectionHandle;
               err: string; userdata: pointer) {.inline.} =
  if cb != nil:
    try:
      var view: PowpowString
      setStringView(addr view,
                    if err.len > 0: cast[pointer](unsafeAddr err[0])
                    else: nil,
                    err.len)
      cb(cast[ptr PowpowWsConnectionHandle](ch), addr view, userdata)
    except CatchableError as e:
      setLastError(e.msg)
    except Defect as e:
      setLastError(e.msg)

proc syncBoxHandle(box: WsCallbackBox; ws: wsproto.WsConnection) {.inline.} =
  ## Point the placeholder handle at the live session (upgrade on_open
  ## fires before websocketUpgrade returns the connection).
  if box.handle != nil and ws != nil:
    box.handle.ws = ws

# ── Standalone server ────────────────────────────────────────────────────────

proc powpow_ws_server_options_init*(opts: ptr PowpowWsServerOptions): cint {.
  exportc, cdecl, dynlib.} =
  ## Fill standalone server options with defaults (see ws.h).
  ffiGuard:
    if opts == nil:
      return invalidArg("powpow_ws_server_options_init: opts is NULL")
    if opts.structSize != 0 and
        opts.structSize < uint32(sizeof(PowpowWsServerOptions)):
      return invalidArg("powpow_ws_server_options_init: struct_size too small")
    opts.structSize = uint32(sizeof(PowpowWsServerOptions))
    opts.maxFrameSize = int64(wsproto.DefaultMaxFrameSize)
    opts.pingIntervalMs = 0
    opts.handshakeTimeoutMs = 0
    opts.idleTimeoutMs = 0
    opts.permessageDeflate = 0
    return powOk
  return powErrInternal

proc powpow_ws_server_create*(loopH: ptr capiloop.PowpowLoopHandle;
                              options: ptr PowpowWsServerOptions;
                              onOpen: PowpowWsOpenCallback;
                              onMessage: PowpowWsMessageCallback;
                              onClose: PowpowWsCloseCallback;
                              onError: PowpowWsErrorCallback;
                              userdata: pointer;
                              outServer: ptr ptr PowpowWsServerHandle): cint {.
  exportc, cdecl, dynlib.} =
  ## Create a standalone WebSocket server (see ws.h).
  ffiGuard:
    if loopH == nil:
      return invalidArg("powpow_ws_server_create: loop is NULL")
    if outServer == nil:
      return invalidArg("powpow_ws_server_create: out_server is NULL")
    outServer[] = nil
    if options != nil and options.structSize != 0 and
        options.structSize < uint32(sizeof(PowpowWsServerOptions)):
      return invalidArg("powpow_ws_server_create: struct_size too small")
    let lp = capiloop.loopFromHandle(cast[pointer](loopH))
    if lp == nil or lp.closed:
      setLastError("powpow_ws_server_create: loop is closed")
      return powErrClosed
    var maxFrameSize = wsproto.DefaultMaxFrameSize
    var pingIntervalMs = 0
    var permessageDeflate = false
    if options != nil:
      if options.maxFrameSize != 0:
        maxFrameSize = int(options.maxFrameSize)
      pingIntervalMs = int(options.pingIntervalMs)
      permessageDeflate = options.permessageDeflate != 0
    let wrapper = PowpowWsServerHandle(
      loop: lp, cbOpen: onOpen, cbMessage: onMessage, cbClose: onClose,
      cbError: onError, userdata: userdata, clients: @[], server: nil)
    let srv = wsproto.newWsServer(lp, maxFrameSize = maxFrameSize,
                                  pingIntervalMs = pingIntervalMs,
                                  permessageDeflate = permessageDeflate)
    wrapper.server = srv
    if options != nil:
      if options.handshakeTimeoutMs != 0:
        srv.handshakeTimeoutMs = int(options.handshakeTimeoutMs)
      if options.idleTimeoutMs != 0:
        srv.idleTimeoutMs = int(options.idleTimeoutMs)
    wsproto.onOpen(srv, proc(ws: wsproto.WsConnection) =
      callOpen(wrapper.cbOpen, wrapper.findOrCreateClient(ws),
               wrapper.userdata))
    wsproto.onMessage(srv, proc(ws: wsproto.WsConnection; kind: wsproto.WsFrameKind;
                       data: openArray[byte]) =
      callMessage(wrapper.cbMessage, wrapper.findOrCreateClient(ws), kind,
                  data, wrapper.userdata))
    wsproto.onClose(srv, proc(ws: wsproto.WsConnection; code: int; reason: string) =
      let ch = wrapper.findOrCreateClient(ws)
      callClose(wrapper.cbClose, ch, code, reason, wrapper.userdata)
      wrapper.removeClient(ws))
    wsproto.onError(srv, proc(ws: wsproto.WsConnection; err: string) =
      callError(wrapper.cbError, wrapper.findOrCreateClient(ws), err,
                wrapper.userdata))
    let handle = cast[ptr PowpowWsServerHandle](wrapper)
    registryRegister(wsServerRegistry, wrapper)
    outServer[] = handle
    return powOk
  return powErrInternal

proc powpow_ws_server_listen*(server: ptr PowpowWsServerHandle;
                              address: cstring; port: uint16): cint {.
  exportc, cdecl, dynlib.} =
  ## Bind the WebSocket listen socket (see ws.h).
  ffiGuard:
    if server == nil:
      return invalidArg("powpow_ws_server_listen: server is NULL")
    if port == 0:
      return invalidArg("powpow_ws_server_listen: port must be non-zero")
    var addrStr = "0.0.0.0"
    if address != nil:
      addrStr = $address
      if addrStr.len == 0:
        return invalidArg("powpow_ws_server_listen: address is empty")
    var tmp = cast[PowpowWsServerHandle](cast[pointer](server))
    tmp.server.listen(addrStr, int(port))
    wasMoved(tmp)
    return powOk
  return powErrInternal

proc powpow_ws_server_stop*(server: ptr PowpowWsServerHandle): cint {.
  exportc, cdecl, dynlib.} =
  ## Shut the server down (see ws.h). Idempotent.
  ffiGuard:
    if server == nil:
      return powOk
    var tmp = cast[PowpowWsServerHandle](cast[pointer](server))
    tmp.server.close()
    wasMoved(tmp)
    return powOk
  return powErrInternal

proc powpow_ws_server_destroy*(server: ptr PowpowWsServerHandle): cint {.
  exportc, cdecl, dynlib.} =
  ## Destroy a WebSocket server handle. NULL-safe.
  ensureInit()
  if server == nil:
    return powOk
  try:
    let wrapper = registryUnregister(wsServerRegistry, cast[pointer](server))
    if wrapper == nil:
      return invalidArg("powpow_ws_server_destroy: unknown server handle")
    wrapper.server.close()
    return powOk
  except CatchableError as e:
    setLastError(e.msg)
    return powErrInternal
  except Defect as e:
    setLastError(e.msg)
    return powErrInternal

# ── Client connect ───────────────────────────────────────────────────────────

proc connectImpl(loopH: ptr capiloop.PowpowLoopHandle;
                 host: cstring; port: uint16; path: cstring;
                 tlsCtxH: ptr powtls.PowpowTlsContextHandle;
                 options: ptr PowpowWsConnectOptions;
                 onOpen: PowpowWsOpenCallback;
                 onMessage: PowpowWsMessageCallback;
                 onClose: PowpowWsCloseCallback;
                 onError: PowpowWsErrorCallback;
                 userdata: pointer;
                 outConnection: ptr ptr PowpowWsConnectionHandle): cint =
  ## Shared body of powpow_ws_connect / powpow_ws_connect_ex.
  ## Start a non-blocking WebSocket client connection (see ws.h).
  ffiGuard:
    if loopH == nil:
      return invalidArg("powpow_ws_connect: loop is NULL")
    if host == nil:
      return invalidArg("powpow_ws_connect: host is NULL")
    if port == 0:
      return invalidArg("powpow_ws_connect: port must be non-zero")
    if outConnection == nil:
      return invalidArg("powpow_ws_connect: out_connection is NULL")
    outConnection[] = nil
    let lp = capiloop.loopFromHandle(cast[pointer](loopH))
    if lp == nil or lp.closed:
      setLastError("powpow_ws_connect: loop is closed")
      return powErrClosed
    var tlsCtx: tlsmod.SslContext
    if tlsCtxH != nil:
      tlsCtx = powtls.contextFromHandle(cast[pointer](tlsCtxH))
      if tlsCtx == nil:
        return invalidArg("powpow_ws_connect: tls_ctx is NULL")
    let box = WsCallbackBox(cbOpen: onOpen, cbMessage: onMessage,
                            cbClose: onClose, cbError: onError,
                            userdata: userdata, handle: nil)
    let handleWrapper = PowpowWsConnectionHandle(ws: nil)
    box.handle = handleWrapper
    registerConnHandle(handleWrapper)
    var maxFrameSize = wsproto.DefaultMaxFrameSize
    var handshakeTimeoutMs = 10_000
    var pingIntervalMs = 0
    var idleTimeoutMs = 0
    var permessageDeflate = false
    var protocols: seq[string]
    var extraHeaders: seq[(string, string)]
    if options != nil:
      if options.structSize != 0 and
          options.structSize < uint32(sizeof(PowpowWsConnectOptions)):
        return invalidArg("powpow_ws_connect: options.struct_size too small")
      if options.maxFrameSize != 0:
        maxFrameSize = int(options.maxFrameSize)
      if options.handshakeTimeoutMs != 0:
        handshakeTimeoutMs = int(options.handshakeTimeoutMs)
      pingIntervalMs = int(options.pingIntervalMs)
      idleTimeoutMs = int(options.idleTimeoutMs)
      permessageDeflate = options.permessageDeflate != 0
      if options.protocolCount > 0:
        if options.protocols == nil:
          return invalidArg("powpow_ws_connect: protocols is NULL but count > 0")
        let arr = cast[ptr UncheckedArray[cstring]](options.protocols)
        for i in 0 ..< int(options.protocolCount):
          if arr[i] == nil:
            return invalidArg("powpow_ws_connect: protocol entry is NULL")
          protocols.add($arr[i])
      if options.extraHeaderCount > 0:
        if options.extraHeaders == nil:
          return invalidArg("powpow_ws_connect: extra_headers is NULL but count > 0")
        let pairs = cast[ptr UncheckedArray[httpcapi.PowpowHttpHeaderPair]](
          options.extraHeaders)
        for i in 0 ..< int(options.extraHeaderCount):
          extraHeaders.add((
            bytesToString(cast[pointer](pairs[i].name.data), pairs[i].name.len),
            bytesToString(cast[pointer](pairs[i].value.data),
                          pairs[i].value.len)))
    let ws = wsproto.connectWs(lp, $host, int(port),
      path = if path == nil or $path == "": "/" else: $path,
      host = $host,
      onOpen = proc(w: wsproto.WsConnection) =
        box.syncBoxHandle(w)
        callOpen(box.cbOpen, box.handle, box.userdata),
      onMessage = proc(w: wsproto.WsConnection; kind: wsproto.WsFrameKind;
                       data: openArray[byte]) =
        box.syncBoxHandle(w)
        callMessage(box.cbMessage, box.handle, kind, data, box.userdata),
      onClose = proc(w: wsproto.WsConnection; code: int; reason: string) =
        box.syncBoxHandle(w)
        callClose(box.cbClose, box.handle, code, reason, box.userdata)
        discard registryUnregister(wsConnRegistry, cast[pointer](box.handle))
        box.handle = nil,
      onError = proc(w: wsproto.WsConnection; err: string) =
        box.syncBoxHandle(w)
        let established = w.isEstablished()
        callError(box.cbError, box.handle, err, box.userdata)
        if not established:
          discard registryUnregister(wsConnRegistry, cast[pointer](box.handle))
          box.handle = nil,
      tlsCtx = tlsCtx,
      maxFrameSize = maxFrameSize,
      handshakeTimeoutMs = handshakeTimeoutMs,
      extraHeaders = extraHeaders,
      protocols = protocols,
      pingIntervalMs = pingIntervalMs,
      idleTimeoutMs = idleTimeoutMs,
      permessageDeflate = permessageDeflate)
    handleWrapper.ws = ws
    outConnection[] = cast[ptr PowpowWsConnectionHandle](handleWrapper)
    return powOk
  return powErrInternal

proc powpow_ws_connect*(loopH: ptr capiloop.PowpowLoopHandle;
                        host: cstring; port: uint16; path: cstring;
                        tlsCtxH: ptr powtls.PowpowTlsContextHandle;
                        onOpen: PowpowWsOpenCallback;
                        onMessage: PowpowWsMessageCallback;
                        onClose: PowpowWsCloseCallback;
                        onError: PowpowWsErrorCallback;
                        userdata: pointer;
                        outConnection: ptr ptr PowpowWsConnectionHandle): cint {.
  exportc, cdecl, dynlib.} =
  ## Start a non-blocking WebSocket client connection (see ws.h).
  connectImpl(loopH, host, port, path, tlsCtxH, nil, onOpen, onMessage,
              onClose, onError, userdata, outConnection)

proc powpow_ws_connect_ex*(loopH: ptr capiloop.PowpowLoopHandle;
                           host: cstring; port: uint16; path: cstring;
                           tlsCtxH: ptr powtls.PowpowTlsContextHandle;
                           options: ptr PowpowWsConnectOptions;
                           onOpen: PowpowWsOpenCallback;
                           onMessage: PowpowWsMessageCallback;
                           onClose: PowpowWsCloseCallback;
                           onError: PowpowWsErrorCallback;
                           userdata: pointer;
                           outConnection: ptr ptr PowpowWsConnectionHandle): cint {.
  exportc, cdecl, dynlib.} =
  ## powpow_ws_connect with extended options (see ws.h).
  connectImpl(loopH, host, port, path, tlsCtxH, options, onOpen, onMessage,
              onClose, onError, userdata, outConnection)

# ── HTTP upgrade ─────────────────────────────────────────────────────────────

proc upgradeImpl(reqH: ptr httpcapi.PowpowHttpRequestHandle;
                 resH: ptr httpcapi.PowpowHttpResponseHandle;
                 onOpen: PowpowWsOpenCallback;
                 onMessage: PowpowWsMessageCallback;
                 onClose: PowpowWsCloseCallback;
                 onError: PowpowWsErrorCallback;
                 userdata: pointer;
                 maxFrameSize: int64;
                 options: ptr PowpowWsUpgradeOptions;
                 outConnection: ptr ptr PowpowWsConnectionHandle): cint =
  ## Shared body of websocket_upgrade / websocket_upgrade_ex.
  ## Upgrade an HTTP handler connection to WebSocket (see http_server.h).
  ffiGuard:
    if outConnection == nil:
      return invalidArg(
        "powpow_http_server_websocket_upgrade: out_connection is NULL")
    outConnection[] = nil
    let req = httpcapi.httpRequestRef(reqH)
    let res = httpcapi.httpResponseRef(resH)
    if req == nil:
      return invalidArg("powpow_http_server_websocket_upgrade: req is NULL")
    if res == nil:
      return invalidArg("powpow_http_server_websocket_upgrade: res is NULL")
    let box = WsCallbackBox(cbOpen: onOpen, cbMessage: onMessage,
                            cbClose: onClose, cbError: onError,
                            userdata: userdata, handle: nil)
    let handleWrapper = PowpowWsConnectionHandle(ws: nil)
    box.handle = handleWrapper
    registerConnHandle(handleWrapper)
    var mfs = if maxFrameSize != 0: int(maxFrameSize)
              else: wsproto.DefaultMaxFrameSize
    var pingIntervalMs = 0
    var permessageDeflate = false
    var protocols: seq[string]
    if options != nil:
      if options.structSize != 0 and
          options.structSize < uint32(sizeof(PowpowWsUpgradeOptions)):
        return invalidArg(
          "powpow_http_server_websocket_upgrade: options.struct_size too small")
      if options.maxFrameSize != 0:
        mfs = int(options.maxFrameSize)
      pingIntervalMs = int(options.pingIntervalMs)
      permessageDeflate = options.permessageDeflate != 0
      if options.protocolCount > 0:
        if options.protocols == nil:
          return invalidArg(
            "powpow_http_server_websocket_upgrade: protocols is NULL but count > 0")
        let arr = cast[ptr UncheckedArray[cstring]](options.protocols)
        for i in 0 ..< int(options.protocolCount):
          if arr[i] == nil:
            return invalidArg(
              "powpow_http_server_websocket_upgrade: protocol entry is NULL")
          protocols.add($arr[i])
    # on_open fires synchronously inside this call; syncBoxHandle in the
    # trampolines points the placeholder wrapper at the live session first.
    let ws = wsproto.websocketUpgrade(res, req, nil,
      onOpen = proc(w: wsproto.WsConnection) =
        box.syncBoxHandle(w)
        callOpen(box.cbOpen, box.handle, box.userdata),
      onMessage = proc(w: wsproto.WsConnection; kind: wsproto.WsFrameKind;
                       data: openArray[byte]) =
        box.syncBoxHandle(w)
        callMessage(box.cbMessage, box.handle, kind, data, box.userdata),
      onClose = proc(w: wsproto.WsConnection; code: int; reason: string) =
        box.syncBoxHandle(w)
        callClose(box.cbClose, box.handle, code, reason, box.userdata)
        discard registryUnregister(wsConnRegistry, cast[pointer](box.handle))
        box.handle = nil,
      onError = proc(w: wsproto.WsConnection; err: string) =
        box.syncBoxHandle(w)
        callError(box.cbError, box.handle, err, box.userdata),
      maxFrameSize = mfs,
      protocols = protocols,
      pingIntervalMs = pingIntervalMs,
      permessageDeflate = permessageDeflate)
    httpcapi.markHttpResponseSent(resH) # upgraded, or the 400 was already sent
    if ws == nil:
      discard registryUnregister(wsConnRegistry, cast[pointer](handleWrapper))
      box.handle = nil
      return powOk
    handleWrapper.ws = ws
    outConnection[] = cast[ptr PowpowWsConnectionHandle](handleWrapper)
    return powOk
  return powErrInternal

proc powpow_http_server_websocket_upgrade*(
    reqH: ptr httpcapi.PowpowHttpRequestHandle;
    resH: ptr httpcapi.PowpowHttpResponseHandle;
    onOpen: PowpowWsOpenCallback;
    onMessage: PowpowWsMessageCallback;
    onClose: PowpowWsCloseCallback;
    onError: PowpowWsErrorCallback;
    userdata: pointer;
    maxFrameSize: int64;
    outConnection: ptr ptr PowpowWsConnectionHandle): cint {.
  exportc, cdecl, dynlib.} =
  ## Upgrade an HTTP handler connection to WebSocket (see http_server.h).
  upgradeImpl(reqH, resH, onOpen, onMessage, onClose, onError, userdata,
              maxFrameSize, nil, outConnection)

proc powpow_http_server_websocket_upgrade_ex*(
    reqH: ptr httpcapi.PowpowHttpRequestHandle;
    resH: ptr httpcapi.PowpowHttpResponseHandle;
    onOpen: PowpowWsOpenCallback;
    onMessage: PowpowWsMessageCallback;
    onClose: PowpowWsCloseCallback;
    onError: PowpowWsErrorCallback;
    userdata: pointer;
    options: ptr PowpowWsUpgradeOptions;
    outConnection: ptr ptr PowpowWsConnectionHandle): cint {.
  exportc, cdecl, dynlib.} =
  ## websocket_upgrade with extended options (see http_server.h).
  upgradeImpl(reqH, resH, onOpen, onMessage, onClose, onError, userdata,
              0, options, outConnection)

# ── Connection operations ────────────────────────────────────────────────────

proc powpow_ws_connection_send_text*(conn: ptr PowpowWsConnectionHandle;
                                     text: cstring): cint {.
  exportc, cdecl, dynlib.} =
  ## Send a text frame (see ws.h).
  ffiGuard:
    let ws = connFromHandle(conn)
    if ws == nil:
      return invalidArg("powpow_ws_connection_send_text: conn is NULL")
    if text == nil:
      return invalidArg("powpow_ws_connection_send_text: text is NULL")
    ws.sendText(bytesToString(cast[pointer](text), strLen(text)))
    return powOk
  return powErrInternal

proc powpow_ws_connection_send_binary*(conn: ptr PowpowWsConnectionHandle;
                                      data: ptr uint8; len: csize_t): cint {.
  exportc, cdecl, dynlib.} =
  ## Send a binary frame (see ws.h).
  ffiGuard:
    let ws = connFromHandle(conn)
    if ws == nil:
      return invalidArg("powpow_ws_connection_send_binary: conn is NULL")
    if len > 0 and data == nil:
      return invalidArg("powpow_ws_connection_send_binary: data is NULL but len > 0")
    if len > csize_t(int.high):
      return invalidArg("powpow_ws_connection_send_binary: len too large")
    if len > 0:
      ws.sendBinary(cast[ptr UncheckedArray[byte]](data).toOpenArray(
        0, int(len) - 1))
    else:
      ws.sendBinary(newSeq[byte](0))
    return powOk
  return powErrInternal

proc powpow_ws_connection_send_ping*(conn: ptr PowpowWsConnectionHandle;
                                     data: ptr uint8; len: csize_t): cint {.
  exportc, cdecl, dynlib.} =
  ## Send a ping control frame (see ws.h).
  ffiGuard:
    let ws = connFromHandle(conn)
    if ws == nil:
      return invalidArg("powpow_ws_connection_send_ping: conn is NULL")
    if len > 0 and data == nil:
      return invalidArg("powpow_ws_connection_send_ping: data is NULL but len > 0")
    if len > csize_t(int.high):
      return invalidArg("powpow_ws_connection_send_ping: len too large")
    if len > 0:
      ws.sendPing(cast[ptr UncheckedArray[byte]](data).toOpenArray(
        0, int(len) - 1))
    else:
      ws.sendPing()
    return powOk
  return powErrInternal

proc powpow_ws_connection_send_pong*(conn: ptr PowpowWsConnectionHandle;
                                     data: ptr uint8; len: csize_t): cint {.
  exportc, cdecl, dynlib.} =
  ## Send a pong control frame (see ws.h).
  ffiGuard:
    let ws = connFromHandle(conn)
    if ws == nil:
      return invalidArg("powpow_ws_connection_send_pong: conn is NULL")
    if len > 0 and data == nil:
      return invalidArg("powpow_ws_connection_send_pong: data is NULL but len > 0")
    if len > csize_t(int.high):
      return invalidArg("powpow_ws_connection_send_pong: len too large")
    if len > 0:
      ws.sendPong(cast[ptr UncheckedArray[byte]](data).toOpenArray(
        0, int(len) - 1))
    else:
      ws.sendPong()
    return powOk
  return powErrInternal

proc powpow_ws_connection_close*(conn: ptr PowpowWsConnectionHandle;
                                 code: uint16; reason: PowpowString): cint {.
  exportc, cdecl, dynlib.} =
  ## Start the closing handshake (see ws.h).
  ffiGuard:
    let ws = connFromHandle(conn)
    if ws == nil:
      return invalidArg("powpow_ws_connection_close: conn is NULL")
    let reasonStr = bytesToString(cast[pointer](reason.data), reason.len)
    ws.closeWs(int(code), reasonStr)
    return powOk
  return powErrInternal

proc powpow_ws_connection_is_closed*(conn: ptr PowpowWsConnectionHandle): cint {.
  exportc, cdecl, dynlib.} =
  ## 1 when not established, else 0 (see ws.h).
  ensureInit()
  if conn == nil:
    return cint(1)
  try:
    let ws = connFromHandle(conn)
    result = cint(not ws.isEstablished())
  except CatchableError:
    result = cint(1)
  except Defect:
    result = cint(1)

proc powpow_ws_connection_client_ip*(conn: ptr PowpowWsConnectionHandle;
                                     outStr: ptr PowpowString): cint {.
  exportc, cdecl, dynlib.} =
  ## Peer IP literal (see ws.h).
  ffiGuard:
    if outStr == nil:
      return invalidArg("powpow_ws_connection_client_ip: out is NULL")
    let ws = connFromHandle(conn)
    if ws == nil:
      return invalidArg("powpow_ws_connection_client_ip: conn is NULL")
    if ws.conn == nil:
      setStringView(outStr, nil, 0)
      return powOk
    discard ws.conn.getClientIp() # populate the cached clientIp field
    if ws.conn.clientIp.len > 0:
      setStringView(outStr, cast[pointer](unsafeAddr ws.conn.clientIp[0]),
                    ws.conn.clientIp.len)
    else:
      setStringView(outStr, nil, 0)
    return powOk
  return powErrInternal

proc powpow_ws_connection_subprotocol*(conn: ptr PowpowWsConnectionHandle;
                                       outStr: ptr PowpowString): cint {.
  exportc, cdecl, dynlib.} =
  ## Negotiated subprotocol view (see ws.h).
  ffiGuard:
    if outStr == nil:
      return invalidArg("powpow_ws_connection_subprotocol: out is NULL")
    let ws = connFromHandle(conn)
    if ws == nil:
      return invalidArg("powpow_ws_connection_subprotocol: conn is NULL")
    let view = ws.getProtocolView()
    setStringView(outStr, cast[pointer](view.data), view.len)
    return powOk
  return powErrInternal

# ── Extended options initializers ────────────────────────────────────────────

proc powpow_ws_connect_options_init*(opts: ptr PowpowWsConnectOptions): cint {.
  exportc, cdecl, dynlib.} =
  ## Fill client connect options with defaults (see ws.h).
  ffiGuard:
    if opts == nil:
      return invalidArg("powpow_ws_connect_options_init: opts is NULL")
    if opts.structSize != 0 and
        opts.structSize < uint32(sizeof(PowpowWsConnectOptions)):
      return invalidArg("powpow_ws_connect_options_init: struct_size too small")
    opts.structSize = uint32(sizeof(PowpowWsConnectOptions))
    opts.maxFrameSize = 0
    opts.handshakeTimeoutMs = 0
    opts.pingIntervalMs = 0
    opts.idleTimeoutMs = 0
    opts.permessageDeflate = 0
    opts.protocols = nil
    opts.protocolCount = 0
    opts.extraHeaders = nil
    opts.extraHeaderCount = 0
    return powOk
  return powErrInternal

proc powpow_ws_upgrade_options_init*(opts: ptr PowpowWsUpgradeOptions): cint {.
  exportc, cdecl, dynlib.} =
  ## Fill upgrade options with defaults (see ws.h).
  ffiGuard:
    if opts == nil:
      return invalidArg("powpow_ws_upgrade_options_init: opts is NULL")
    if opts.structSize != 0 and
        opts.structSize < uint32(sizeof(PowpowWsUpgradeOptions)):
      return invalidArg("powpow_ws_upgrade_options_init: struct_size too small")
    opts.structSize = uint32(sizeof(PowpowWsUpgradeOptions))
    opts.maxFrameSize = 0
    opts.pingIntervalMs = 0
    opts.permessageDeflate = 0
    opts.protocols = nil
    opts.protocolCount = 0
    return powOk
  return powErrInternal

proc powpow_ws_client_options_init*(opts: ptr PowpowWsClientOptions): cint {.
  exportc, cdecl, dynlib.} =
  ## Fill facade client options with defaults (see ws.h).
  ffiGuard:
    if opts == nil:
      return invalidArg("powpow_ws_client_options_init: opts is NULL")
    if opts.structSize != 0 and
        opts.structSize < uint32(sizeof(PowpowWsClientOptions)):
      return invalidArg("powpow_ws_client_options_init: struct_size too small")
    opts.structSize = uint32(sizeof(PowpowWsClientOptions))
    opts.maxRetries = -1
    opts.backoffStartMs = 500
    opts.backoffMaxMs = 10_000
    opts.jitter = 0.25
    opts.maxFrameSize = 0
    opts.handshakeTimeoutMs = 0
    return powOk
  return powErrInternal

# ── Reconnecting facade client ───────────────────────────────────────────────

proc clientFromHandle(h: ptr PowpowWsClientHandle): PowpowWsClientHandle {.inline.} =
  if h == nil:
    return nil
  var tmp = cast[PowpowWsClientHandle](cast[pointer](h))
  result = tmp
  wasMoved(tmp)

proc syncClientHandle(w: PowpowWsClientHandle;
                      ws: wsproto.WsConnection): PowpowWsConnectionHandle {.inline.} =
  ## Current-session handle for facade callbacks: a fresh wrapper whenever
  ## the session object changes (reconnect attempts create new sessions).
  if w.curHandle != nil and cast[pointer](w.curHandle.ws) == cast[pointer](ws):
    return w.curHandle
  if w.curHandle != nil:
    discard registryUnregister(wsConnRegistry,
                               cast[pointer](w.curHandle))
  let ch = PowpowWsConnectionHandle(ws: ws)
  registryRegister(wsConnRegistry, ch)
  w.curHandle = ch
  result = ch

proc powpow_ws_client_create*(options: ptr PowpowWsClientOptions;
                              onOpen: PowpowWsOpenCallback;
                              onMessage: PowpowWsMessageCallback;
                              onClose: PowpowWsCloseCallback;
                              onError: PowpowWsErrorCallback;
                              onRetry: PowpowWsRetryCallback;
                              onGiveup: PowpowWsGiveupCallback;
                              userdata: pointer;
                              outClient: ptr ptr PowpowWsClientHandle): cint {.
  exportc, cdecl, dynlib.} =
  ## Create a reconnecting facade client (see ws.h).
  ffiGuard:
    if outClient == nil:
      return invalidArg("powpow_ws_client_create: out_client is NULL")
    outClient[] = nil
    if options != nil and options.structSize != 0 and
        options.structSize < uint32(sizeof(PowpowWsClientOptions)):
      return invalidArg("powpow_ws_client_create: struct_size too small")
    var client: wsfacade.WsClient
    if options == nil:
      client = wsfacade.newWsClient()
    else:
      let mfs = if options.maxFrameSize != 0: int(options.maxFrameSize)
                else: wsproto.DefaultMaxFrameSize
      let hs = if options.handshakeTimeoutMs != 0:
                 int(options.handshakeTimeoutMs)
               else: 10_000
      client = wsfacade.newWsClient(
        policy = wsfacade.WsReconnectPolicy(
          maxRetries: int(options.maxRetries),
          backoffStartMs: int(options.backoffStartMs),
          backoffMaxMs: int(options.backoffMaxMs),
          jitter: float(options.jitter)),
        maxFrameSize = mfs, handshakeTimeoutMs = hs)
    let wrapper = PowpowWsClientHandle(
      client: client, cbOpen: onOpen, cbMessage: onMessage,
      cbClose: onClose, cbError: onError, cbRetry: onRetry,
      cbGiveUp: onGiveup, userdata: userdata, curHandle: nil, closed: false)
    wsfacade.onOpen(client, proc(ws: wsproto.WsConnection) =
      callOpen(wrapper.cbOpen, wrapper.syncClientHandle(ws), wrapper.userdata))
    wsfacade.onMessage(client, proc(ws: wsproto.WsConnection;
                                    kind: wsproto.WsFrameKind;
                                    data: openArray[byte]) =
      callMessage(wrapper.cbMessage, wrapper.syncClientHandle(ws), kind, data,
                  wrapper.userdata))
    wsfacade.onClose(client, proc(ws: wsproto.WsConnection; code: int;
                                  reason: string) =
      let ch = wrapper.syncClientHandle(ws)
      callClose(wrapper.cbClose, ch, code, reason, wrapper.userdata)
      discard registryUnregister(wsConnRegistry, cast[pointer](ch))
      wrapper.curHandle = nil)
    wsfacade.onError(client, proc(ws: wsproto.WsConnection; err: string) =
      callError(wrapper.cbError, wrapper.syncClientHandle(ws), err,
                wrapper.userdata))
    if onRetry != nil:
      wsfacade.onRetry(client, proc(attempt: int; delayMs: int) =
        try:
          wrapper.cbRetry(cint(attempt), cint(delayMs), wrapper.userdata)
        except CatchableError as e:
          setLastError(e.msg)
        except Defect as e:
          setLastError(e.msg))
    if onGiveup != nil:
      wsfacade.onGiveUp(client, proc(attempts: int) =
        try:
          wrapper.cbGiveUp(cint(attempts), wrapper.userdata)
        except CatchableError as e:
          setLastError(e.msg)
        except Defect as e:
          setLastError(e.msg))
    registryRegister(wsClientRegistry, wrapper)
    outClient[] = cast[ptr PowpowWsClientHandle](wrapper)
    return powOk
  return powErrInternal

proc powpow_ws_client_set_tls_context*(clientH: ptr PowpowWsClientHandle;
                                       ctxH: ptr powtls.PowpowTlsContextHandle): cint {.
  exportc, cdecl, dynlib.} =
  ## Set the facade client's TLS context (see ws.h).
  ffiGuard:
    let wrapper = clientFromHandle(clientH)
    if wrapper == nil:
      return invalidArg("powpow_ws_client_set_tls_context: client is NULL")
    if ctxH == nil:
      return invalidArg("powpow_ws_client_set_tls_context: ctx is NULL")
    let tlsCtx = powtls.contextFromHandle(cast[pointer](ctxH))
    if tlsCtx == nil:
      return invalidArg("powpow_ws_client_set_tls_context: ctx is NULL")
    wsfacade.setTlsContext(wrapper.client, tlsCtx)
    return powOk
  return powErrInternal

proc powpow_ws_client_connect*(clientH: ptr PowpowWsClientHandle;
                               url: cstring;
                               outStarted: ptr cint): cint {.
  exportc, cdecl, dynlib.} =
  ## Arm a facade client connect (see ws.h).
  ffiGuard:
    let wrapper = clientFromHandle(clientH)
    if wrapper == nil:
      return invalidArg("powpow_ws_client_connect: client is NULL")
    if url == nil:
      return invalidArg("powpow_ws_client_connect: url is NULL")
    let started = wsfacade.connect(wrapper.client, $url)
    if outStarted != nil:
      outStarted[] = cint(started)
    return powOk
  return powErrInternal

proc powpow_ws_client_run*(clientH: ptr PowpowWsClientHandle): cint {.
  exportc, cdecl, dynlib.} =
  ## Drive the facade client's private loop (see ws.h).
  ffiGuard:
    let wrapper = clientFromHandle(clientH)
    if wrapper == nil:
      return invalidArg("powpow_ws_client_run: client is NULL")
    wsfacade.run(wrapper.client)
    wrapper.closed = true
    return powOk
  return powErrInternal

proc powpow_ws_client_close*(clientH: ptr PowpowWsClientHandle;
                             code: uint16; reason: PowpowString): cint {.
  exportc, cdecl, dynlib.} =
  ## Deliberate facade client shutdown (see ws.h).
  ffiGuard:
    let wrapper = clientFromHandle(clientH)
    if wrapper == nil:
      return invalidArg("powpow_ws_client_close: client is NULL")
    let reasonStr = bytesToString(cast[pointer](reason.data), reason.len)
    wsfacade.close(wrapper.client, int(code), reasonStr)
    wrapper.closed = true
    return powOk
  return powErrInternal

proc powpow_ws_client_send_text*(clientH: ptr PowpowWsClientHandle;
                                 text: cstring): cint {.
  exportc, cdecl, dynlib.} =
  ## Send a text frame on the current session (see ws.h).
  ffiGuard:
    let wrapper = clientFromHandle(clientH)
    if wrapper == nil:
      return invalidArg("powpow_ws_client_send_text: client is NULL")
    if text == nil:
      return invalidArg("powpow_ws_client_send_text: text is NULL")
    wsfacade.sendMessage(wrapper.client,
                         bytesToString(cast[pointer](text), strLen(text)))
    return powOk
  return powErrInternal

proc powpow_ws_client_send_binary*(clientH: ptr PowpowWsClientHandle;
                                   data: ptr uint8; len: csize_t): cint {.
  exportc, cdecl, dynlib.} =
  ## Send a binary frame on the current session (see ws.h).
  ffiGuard:
    let wrapper = clientFromHandle(clientH)
    if wrapper == nil:
      return invalidArg("powpow_ws_client_send_binary: client is NULL")
    if len > 0 and data == nil:
      return invalidArg("powpow_ws_client_send_binary: data is NULL but len > 0")
    if len > csize_t(int.high):
      return invalidArg("powpow_ws_client_send_binary: len too large")
    var buf = newSeq[byte](int(len))
    if len > 0:
      copyMem(addr buf[0], cast[pointer](data), int(len))
    wsfacade.sendMessage(wrapper.client, buf)
    return powOk
  return powErrInternal

proc powpow_ws_client_is_connected*(clientH: ptr PowpowWsClientHandle): cint {.
  exportc, cdecl, dynlib.} =
  ## 1 when the current session is established (see ws.h).
  ensureInit()
  if clientH == nil:
    return cint(0)
  try:
    let wrapper = clientFromHandle(clientH)
    result = cint(wrapper.client.isConnected())
  except CatchableError:
    result = cint(0)
  except Defect:
    result = cint(0)

proc powpow_ws_client_attempt_count*(clientH: ptr PowpowWsClientHandle;
                                     outCount: ptr int64): cint {.
  exportc, cdecl, dynlib.} =
  ## Total dial attempts (see ws.h).
  ffiGuard:
    if outCount == nil:
      return invalidArg("powpow_ws_client_attempt_count: out_count is NULL")
    let wrapper = clientFromHandle(clientH)
    if wrapper == nil:
      return invalidArg("powpow_ws_client_attempt_count: client is NULL")
    outCount[] = int64(wrapper.client.attemptCount())
    return powOk
  return powErrInternal

proc powpow_ws_client_destroy*(clientH: ptr PowpowWsClientHandle): cint {.
  exportc, cdecl, dynlib.} =
  ## Destroy a facade client handle. NULL-safe (see ws.h).
  ensureInit()
  if clientH == nil:
    return powOk
  try:
    let wrapper = registryUnregister(wsClientRegistry,
                                     cast[pointer](clientH))
    if wrapper == nil:
      return invalidArg("powpow_ws_client_destroy: unknown client handle")
    if not wrapper.closed:
      wsfacade.close(wrapper.client, 1000, "")
    return powOk
  except CatchableError as e:
    setLastError(e.msg)
    return powErrInternal
  except Defect as e:
    setLastError(e.msg)
    return powErrInternal
