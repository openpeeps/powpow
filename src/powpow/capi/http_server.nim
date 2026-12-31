# A high-performance, event notification library for Nim.
#
# (c) 2026 George Lemon | MIT License
#          Made by Humans from OpenPeeps
#          https://github.com/openpeeps/powpow

## powpow/capi/http_server.nim - the HTTP/1.1 server as a C ABI.
##
## Wraps `powpow/proto/httpserver.nim` behind opaque handles
## (powpow/http_server.h). The two rules that shape everything here:
##
## - Request/response handles are borrowed. The trampoline creates fresh
##   stack wrapper objects per dispatch on the loop thread; their addresses
##   are valid handles for exactly the duration of the C handler call and
##   not one byte longer, with zero allocation on the hot path. All string
##   views handed out point into the pooled parser/request/connection
##   storage, which the server recycles after dispatch returns.
## - The handler must send exactly once. The response wrapper tracks sends
##   made through this CAPI; if the C handler returns without sending, the
##   trampoline answers 500 so the client is not left hanging (the Nim
##   dispatcher itself would simply drop the unsent response).
##
## Header/path strings passed INTO response calls are copied into Nim
## strings synchronously, so host buffers may be reused as soon as each call
## returns. Body bytes go through the zero-copy `sendPtr` path: the caller
## buffer is read only for the duration of the send call (the serializer
## copies it into the connection buffers synchronously, exactly as for
## Nim `send(string)`), never retained.

import ../loop as powloop
import ../types
import ./core
import ./loop as capiloop
import ./tls as powtls
import ../proto/http as httpp
import ../proto/httpserver as httpserver
import std/httpcore except HttpMethod
import pkg/multipart as multipartmod

export httpp.HttpRequest, httpserver.HttpResponse

type
  PowpowHttpServerHandle* = ref object
    ## Opaque server handle owned by the host, rooted in core's registry.
    server: httpserver.HttpServer
    loop: powloop.Loop
    cb: PowpowHttpRequestHandler
    userdata: pointer
    tlsCtx: powtls.PowpowTlsContextHandle
      ## Attached TLS context wrapper (keeps the SslContext alive for as
      ## long as the server handle lives; nil until set_tls_context).
    drainBox: DrainBox
      ## Pending drain callback record, dropped after it fires.

  PowpowHttpRequestHandle* = object
    ## Borrowed per-dispatch handle (stack object in the trampoline frame);
    ## only valid inside the handler call.
    req: httpp.HttpRequest

  PowpowHttpResponseHandle* = object
    ## Borrowed per-dispatch handle (stack object in the trampoline frame);
    ## `sent` is touched on the loop thread only (response calls and the
    ## trampoline both run there).
    res: httpserver.HttpResponse
    req: httpp.HttpRequest
    sent: bool

  PowpowHttpServerOptions = object
    ## `powpow_http_server_options_t` in C, mirroring Nim `HttpSettings`.
    structSize*: uint32
    maxBodySize*: int64
    maxStreamBodySize*: int64
    minStreamBodySize*: int64
    maxFileSize*: int64
    maxFieldSize*: int64
    maxConnections*: cint
    maxPipelineDepth*: cint
    readTimeoutMs*: cint
    keepAliveMs*: cint
    timeoutSweepMs*: cint
    compressEnabled*: cint
    compressMinLen*: cint
    compressLevel*: cint
    proxyProtocol*: cint

  PowpowHttpStreamHandle = ref object
    ## Owned streaming response handle, rooted in core's registry from
    ## start_chunked/start_sse until powpow_http_stream_close.
    stream: httpserver.SseStream

  PowpowHttpBodyStreamHandle = ref object
    ## Handler-scoped pull reader over the buffered request body.
    stream: httpp.BodyStream
    req: httpp.HttpRequest ## roots the parser for the handler duration

  PowpowHttpMultipartHandle = ref object
    ## Handler-scoped lazy multipart parse result.
    mp: multipartmod.MultipartStreamerRef

  PowpowHttpMultipartBoundary* = object
    ## `powpow_http_multipart_boundary_t` in C.
    isFile*: cint
    fieldName*: PowpowString
    fileName*: PowpowString
    fileType*: PowpowString
    filePath*: PowpowString
    fileSize*: int64
    value*: PowpowString

  PowpowHttpHeaderPair* = object
    ## `powpow_http_header_pair_t` in C: borrowed name/value views.
    name*: PowpowString
    value*: PowpowString

  DrainBox = ref object
    cb: PowpowHttpDrainedCallback
    userdata: pointer

  PowpowHttpDrainedCallback* = proc(userdata: pointer) {.cdecl.}

  PowpowHttpRequestHandler* = proc(req: ptr PowpowHttpRequestHandle;
                                   res: ptr PowpowHttpResponseHandle;
                                   userdata: pointer) {.cdecl.}
  PowpowHttpHeaderVisitor* = proc(userdata: pointer;
                                  name: ptr PowpowString;
                                  value: ptr PowpowString): cint {.cdecl.}

var
  serverRegistry: HandleRegistry[PowpowHttpServerHandle]
  streamRegistry: HandleRegistry[PowpowHttpStreamHandle]
  bodyStreamRegistry: HandleRegistry[PowpowHttpBodyStreamHandle]
  multipartRegistry: HandleRegistry[PowpowHttpMultipartHandle]

initRegistry(serverRegistry)
initRegistry(streamRegistry)
initRegistry(bodyStreamRegistry)
initRegistry(multipartRegistry)

proc invalidArg(msg: string): cint {.inline.} =
  setLastError(msg)
  powErrInvalidArg

# Server/loop handles handed to C are wrapper ref values themselves (object
# addresses), so convert them straight back to the ref type. They must NOT
# be dereferenced: there is no ref variable living at that address. The
# cast does not inc the refcount, so assign through a moved-from temporary:
# `result = tmp` incs (the caller owns that reference and destroys it),
# `wasMoved(tmp)` cancels the temporary's own decrement. Net zero.
# (Request/response handles are plain stack objects instead; see below.)
proc serverFromHandle(h: ptr PowpowHttpServerHandle): PowpowHttpServerHandle {.inline.} =
  var tmp = cast[PowpowHttpServerHandle](cast[pointer](h))
  result = tmp
  wasMoved(tmp)

proc reqFromHandle(h: ptr PowpowHttpRequestHandle): httpp.HttpRequest {.inline.} =
  if h == nil: nil else: h[].req

proc resFromHandle(h: ptr PowpowHttpResponseHandle): ptr PowpowHttpResponseHandle {.inline.} =
  # The handle is a plain stack object, so the C pointer converts directly;
  # field writes through it (e.g. `sent`) mutate the trampoline's object.
  h

# Cross-module accessors for capi/ws.nim (HTTP-to-WebSocket upgrade). These
# return borrowed Nim objects owned by the dispatch frame; callers must not
# retain them past the handler call.
proc httpRequestRef*(h: ptr PowpowHttpRequestHandle): httpp.HttpRequest {.inline.} =
  reqFromHandle(h)

proc httpResponseRef*(h: ptr PowpowHttpResponseHandle): httpserver.HttpResponse {.inline.} =
  let p = resFromHandle(h)
  if p == nil: nil else: p[].res

proc httpServerRef*(h: ptr PowpowHttpServerHandle): httpserver.HttpServer {.inline.} =
  if h == nil: nil else: serverFromHandle(h).server

proc markHttpResponseSent*(h: ptr PowpowHttpResponseHandle) {.inline.} =
  if h != nil:
    h[].sent = true

proc validStatusCode(code: uint16): bool {.inline.} =
  code >= 100 and code <= 599

# ── Options and lifecycle ────────────────────────────────────────────────────

proc powpow_http_server_options_init*(opts: ptr PowpowHttpServerOptions): cint {.
  exportc, cdecl, dynlib.} =
  ## Fill server options with the documented defaults (see http_server.h).
  ffiGuard:
    if opts == nil:
      return invalidArg("powpow_http_server_options_init: opts is NULL")
    if opts.structSize != 0 and
        opts.structSize < uint32(sizeof(PowpowHttpServerOptions)):
      return invalidArg("powpow_http_server_options_init: struct_size too small")
    opts.structSize = uint32(sizeof(PowpowHttpServerOptions))
    opts.maxBodySize = 0
    opts.maxStreamBodySize = 0
    opts.minStreamBodySize = 0
    opts.maxFileSize = 0
    opts.maxFieldSize = 0
    opts.maxConnections = 0
    opts.maxPipelineDepth = 0
    opts.readTimeoutMs = 30_000
    opts.keepAliveMs = 5_000
    opts.timeoutSweepMs = 200
    opts.compressEnabled = 0
    opts.compressMinLen = 1024
    opts.compressLevel = 6
    opts.proxyProtocol = 0
    return powOk
  return powErrInternal

proc powpow_http_server_create*(loopH: ptr capiloop.PowpowLoopHandle;
                                options: ptr PowpowHttpServerOptions;
                                outServer: ptr ptr PowpowHttpServerHandle): cint {.
  exportc, cdecl, dynlib.} =
  ## Create a server bound to an existing loop (see http_server.h).
  ffiGuard:
    if loopH == nil:
      return invalidArg("powpow_http_server_create: loop is NULL " &
        "(a loop handle from powpow_loop_create is required)")
    if outServer == nil:
      return invalidArg("powpow_http_server_create: out_server is NULL")
    outServer[] = nil
    var settings: httpserver.HttpSettings
    if options != nil:
      if options.structSize != 0 and
          options.structSize < uint32(sizeof(PowpowHttpServerOptions)):
        return invalidArg("powpow_http_server_create: struct_size too small")
      settings = httpserver.HttpSettings(
        maxBodySize: options.maxBodySize,
        maxStreamBodySize: options.maxStreamBodySize,
        minStreamBodySize: options.minStreamBodySize,
        maxFileSize: options.maxFileSize,
        maxFieldSize: options.maxFieldSize,
        maxConnections: int(options.maxConnections),
        maxPipelineDepth: int(options.maxPipelineDepth),
        readTimeoutMs: int(options.readTimeoutMs),
        keepAliveMs: int(options.keepAliveMs),
        timeoutSweepMs: int(options.timeoutSweepMs),
        compressEnabled: options.compressEnabled != 0,
        compressMinLen: int(options.compressMinLen),
        compressLevel: int(options.compressLevel),
        proxyProtocol: options.proxyProtocol != 0)
    let lp = capiloop.loopFromHandle(cast[pointer](loopH))
    if lp == nil or lp.closed:
      setLastError("powpow_http_server_create: loop is closed")
      return powErrClosed
    let wrapper = PowpowHttpServerHandle(
      server: httpserver.newHttpServer(lp, true, settings),
      loop: lp, cb: nil, userdata: nil)
    let handle = cast[ptr PowpowHttpServerHandle](wrapper)
    registryRegister(serverRegistry, wrapper)
    outServer[] = handle
    return powOk
  return powErrInternal

proc powpow_http_server_destroy*(server: ptr PowpowHttpServerHandle): cint {.
  exportc, cdecl, dynlib.} =
  ## Destroy a server (NULL-safe). The loop is left untouched.
  ensureInit()
  if server == nil:
    return powOk
  try:
    let wrapper = registryUnregister(serverRegistry, cast[pointer](server))
    if wrapper == nil:
      return invalidArg("powpow_http_server_destroy: unknown server handle")
    wrapper.server.close()
    return powOk
  except CatchableError as e:
    setLastError(e.msg)
    return powErrInternal
  except Defect as e:
    setLastError(e.msg)
    return powErrInternal

proc powpow_http_server_stop*(server: ptr PowpowHttpServerHandle): cint {.
  exportc, cdecl, dynlib.} =
  ## Close listeners and connections, keep the handle (see http_server.h).
  ffiGuard:
    if server == nil:
      return powOk
    serverFromHandle(server).server.close()
    return powOk
  return powErrInternal

proc powpow_http_server_drain*(server: ptr PowpowHttpServerHandle;
                               timeoutMs: cint;
                               onDrained: PowpowHttpDrainedCallback;
                               userdata: pointer): cint {.
  exportc, cdecl, dynlib.} =
  ## Graceful shutdown (see http_server.h).
  ffiGuard:
    if server == nil:
      return invalidArg("powpow_http_server_drain: server is NULL")
    if timeoutMs < 0:
      return invalidArg("powpow_http_server_drain: timeout_ms must be >= 0")
    let wrapper = serverFromHandle(server)
    if onDrained == nil:
      wrapper.drainBox = nil
      wrapper.server.drain(int(timeoutMs), nil)
      return powOk
    let box = DrainBox(cb: onDrained, userdata: userdata)
    wrapper.drainBox = box
    let captured = wrapper
    wrapper.server.drain(int(timeoutMs), proc() {.gcsafe.} =
      {.cast(gcsafe).}:
        try:
          box.cb(box.userdata)
        except CatchableError as e:
          setLastError(e.msg)
        except Defect as e:
          setLastError(e.msg)
        captured.drainBox = nil)
    return powOk
  return powErrInternal

proc powpow_http_server_set_tls_context*(
    server: ptr PowpowHttpServerHandle;
    ctx: ptr powtls.PowpowTlsContextHandle): cint {.exportc, cdecl, dynlib.} =
  ## Attach (or detach, with NULL) a server TLS context (see http_server.h).
  ffiGuard:
    if server == nil:
      return invalidArg("powpow_http_server_set_tls_context: server is NULL")
    let wrapper = serverFromHandle(server)
    # populatePools pre-creates one unbound TcpServer (fd < 0); only a bound
    # listener means start() already ran and the context would come too late.
    for ts in wrapper.server.tcpServers:
      if ts.fd.int >= 0:
        return invalidArg("powpow_http_server_set_tls_context: must be " &
          "called before the first powpow_http_server_start")
    if ctx == nil:
      wrapper.tlsCtx = nil
      wrapper.server.sslCtx = nil
      return powOk
    var tlsWrapper = cast[powtls.PowpowTlsContextHandle](cast[pointer](ctx))
    if tlsWrapper == nil or tlsWrapper.ctx == nil:
      return invalidArg("powpow_http_server_set_tls_context: ctx is NULL")
    wrapper.tlsCtx = tlsWrapper
    wrapper.server.sslCtx = tlsWrapper.ctx
    wasMoved(tlsWrapper) # the field assignment above now owns the reference
    return powOk
  return powErrInternal

proc powpow_http_server_start*(server: ptr PowpowHttpServerHandle;
                               address: cstring; port: uint16;
                               handler: PowpowHttpRequestHandler;
                               userdata: pointer): cint {.exportc, cdecl, dynlib.} =
  ## Register the handler and bind a listener (see http_server.h).
  ffiGuard:
    if server == nil:
      return invalidArg("powpow_http_server_start: server is NULL")
    if handler == nil:
      return invalidArg("powpow_http_server_start: handler is NULL")
    if port == 0:
      return invalidArg("powpow_http_server_start: port must be non-zero")
    var addrStr = "0.0.0.0"
    if address != nil:
      addrStr = $address
      if addrStr.len == 0:
        return invalidArg("powpow_http_server_start: address is empty")
    let wrapper = serverFromHandle(server)
    if wrapper.loop.isRunning() and not wrapper.loop.isLoopThread():
      return invalidArg("powpow_http_server_start: must be called before " &
        "powpow_loop_run or on the loop thread")
    wrapper.cb = handler
    wrapper.userdata = userdata
    let captured = wrapper
    wrapper.server.handler = proc(req: httpp.HttpRequest;
                                  res: httpserver.HttpResponse) {.gcsafe.} =
      {.cast(gcsafe).}:
        # Loop-thread confined by construction (the Nim dispatcher calls the
        # handler synchronously), so the cast(gcsafe) contract of the native
        # OnRequestCallback applies here as well.
        var reqH = PowpowHttpRequestHandle(req: req)
        var resH = PowpowHttpResponseHandle(res: res, req: req)
        try:
          if captured.cb != nil:
            captured.cb(addr reqH, addr resH, captured.userdata)
        except CatchableError as e:
          setLastError(e.msg)
        except Defect as e:
          setLastError(e.msg)
        if not resH.sent:
          try:
            res.sendError(HttpCode(500),
                          "handler did not send a response")
          except CatchableError:
            discard
          except Defect:
            discard
    wrapper.server.listen(addrStr, int(port))
    return powOk
  return powErrInternal

# ── Request accessors ────────────────────────────────────────────────────────

proc methodToC(m: HttpMethod): cint {.inline.} =
  case m
  of HttpHead: cint(1)
  of HttpGet: cint(2)
  of HttpPost: cint(3)
  of HttpPut: cint(4)
  of HttpDelete: cint(5)
  of HttpTrace: cint(6)
  of HttpOptions: cint(7)
  of HttpConnect: cint(8)
  of HttpPatch: cint(9)
  else: cint(0) # extension verbs registered via voodoo

const methodNames: array[10, tuple[data: cstring; len: csize_t]] = [
  ("UNKNOWN", csize_t(7)), ("HEAD", csize_t(4)), ("GET", csize_t(3)),
  ("POST", csize_t(4)), ("PUT", csize_t(3)), ("DELETE", csize_t(6)),
  ("TRACE", csize_t(5)), ("OPTIONS", csize_t(7)), ("CONNECT", csize_t(7)),
  ("PATCH", csize_t(5))]

proc powpow_http_request_method*(req: ptr PowpowHttpRequestHandle): cint {.
  exportc, cdecl, dynlib.} =
  ## The parsed method as a powpow_http_method_t value (0 when unknown).
  ensureInit()
  result = cint(0)
  try:
    let r = reqFromHandle(req)
    if r != nil:
      result = methodToC(r.getMethod())
  except CatchableError:
    discard
  except Defect:
    discard

proc powpow_http_method_string*(methodValue: cint;
                                outStr: ptr PowpowString): cint {.
  exportc, cdecl, dynlib.} =
  ## Static method token for a method value (see http_server.h).
  ffiGuard:
    if outStr == nil:
      return invalidArg("powpow_http_method_string: out is NULL")
    if methodValue < 0 or methodValue > 9:
      return invalidArg("powpow_http_method_string: method out of range")
    setStringView(outStr, cast[pointer](methodNames[methodValue].data),
                  int(methodNames[methodValue].len))
    return powOk
  return powErrInternal

proc powpow_http_request_method_string*(
    req: ptr PowpowHttpRequestHandle; outStr: ptr PowpowString): cint {.
  exportc, cdecl, dynlib.} =
  ## Exact wire bytes of the request method (see http_server.h).
  ffiGuard:
    if outStr == nil:
      return invalidArg("powpow_http_request_method_string: out is NULL")
    let r = reqFromHandle(req)
    if r == nil:
      return invalidArg("powpow_http_request_method_string: req is NULL")
    let view = r.peekMethodView()
    setStringView(outStr, cast[pointer](view.data), view.len)
    return powOk
  return powErrInternal

proc powpow_http_request_path*(req: ptr PowpowHttpRequestHandle;
                               outStr: ptr PowpowString): cint {.
  exportc, cdecl, dynlib.} =
  ## Request path without query (borrowed, see http_server.h).
  ffiGuard:
    if outStr == nil:
      return invalidArg("powpow_http_request_path: out is NULL")
    let r = reqFromHandle(req)
    if r == nil:
      return invalidArg("powpow_http_request_path: req is NULL")
    let view = r.getPathView()
    setStringView(outStr, cast[pointer](view.data), view.len)
    return powOk
  return powErrInternal

proc powpow_http_request_query*(req: ptr PowpowHttpRequestHandle;
                                outStr: ptr PowpowString): cint {.
  exportc, cdecl, dynlib.} =
  ## Raw query string without '?' (borrowed, see http_server.h).
  ffiGuard:
    if outStr == nil:
      return invalidArg("powpow_http_request_query: out is NULL")
    let r = reqFromHandle(req)
    if r == nil:
      return invalidArg("powpow_http_request_query: req is NULL")
    let view = r.getQueryView()
    setStringView(outStr, cast[pointer](view.data), view.len)
    return powOk
  return powErrInternal

proc powpow_http_request_url*(req: ptr PowpowHttpRequestHandle;
                              outStr: ptr PowpowString): cint {.
  exportc, cdecl, dynlib.} =
  ## Path plus query (borrowed, see http_server.h).
  ffiGuard:
    if outStr == nil:
      return invalidArg("powpow_http_request_url: out is NULL")
    let r = reqFromHandle(req)
    if r == nil:
      return invalidArg("powpow_http_request_url: req is NULL")
    let view = r.getUrlView()
    setStringView(outStr, cast[pointer](view.data), view.len)
    return powOk
  return powErrInternal

proc powpow_http_request_version*(req: ptr PowpowHttpRequestHandle;
                                  outMajor: ptr cint;
                                  outMinor: ptr cint): cint {.exportc, cdecl, dynlib.} =
  ## HTTP version of the request line (see http_server.h).
  ffiGuard:
    let r = reqFromHandle(req)
    if r == nil:
      return invalidArg("powpow_http_request_version: req is NULL")
    if outMajor != nil:
      outMajor[] = cint(1) # the parser only accepts HTTP/1.x
    if outMinor != nil:
      outMinor[] = cint(r.parser.getHttpMinor())
    return powOk
  return powErrInternal

proc powpow_http_request_content_length*(req: ptr PowpowHttpRequestHandle;
                                         outLen: ptr int64): cint {.
  exportc, cdecl, dynlib.} =
  ## Content-Length value, or -1 when absent (see http_server.h).
  ffiGuard:
    if outLen == nil:
      return invalidArg("powpow_http_request_content_length: out_len is NULL")
    let r = reqFromHandle(req)
    if r == nil:
      return invalidArg("powpow_http_request_content_length: req is NULL")
    outLen[] = int64(r.getContentLength())
    return powOk
  return powErrInternal

proc powpow_http_request_header*(req: ptr PowpowHttpRequestHandle;
                                 name: PowpowString;
                                 outValue: ptr PowpowString): cint {.
  exportc, cdecl, dynlib.} =
  ## Last value of a request header, case-insensitive (see http_server.h).
  ffiGuard:
    if outValue == nil:
      return invalidArg("powpow_http_request_header: out_value is NULL")
    let r = reqFromHandle(req)
    if r == nil:
      return invalidArg("powpow_http_request_header: req is NULL")
    let nameStr = bytesToString(cast[pointer](name.data), name.len)
    let view = r.getHeaderValueView(nameStr)
    setStringView(outValue, cast[pointer](view.data), view.len)
    return powOk
  return powErrInternal

proc powpow_http_request_visit_headers*(
    req: ptr PowpowHttpRequestHandle;
    visitor: PowpowHttpHeaderVisitor; userdata: pointer): cint {.
  exportc, cdecl, dynlib.} =
  ## Visit every materialised request header (see http_server.h).
  ffiGuard:
    if visitor == nil:
      return invalidArg("powpow_http_request_visit_headers: visitor is NULL")
    let r = reqFromHandle(req)
    if r == nil:
      return invalidArg("powpow_http_request_visit_headers: req is NULL")
    let headers = r.getHeaders()
    var nameView, valueView: PowpowString
    for k, v in headers.pairs():
      setStringView(addr nameView,
                    if k.len > 0: cast[pointer](unsafeAddr k[0]) else: nil,
                    k.len)
      setStringView(addr valueView,
                    if v.len > 0: cast[pointer](unsafeAddr v[0]) else: nil,
                    v.len)
      if visitor(userdata, addr nameView, addr valueView) != 0:
        return powOk
    return powOk
  return powErrInternal

proc powpow_http_request_body*(req: ptr PowpowHttpRequestHandle;
                               outStr: ptr PowpowString): cint {.
  exportc, cdecl, dynlib.} =
  ## Buffered request body bytes (borrowed, see http_server.h).
  ffiGuard:
    if outStr == nil:
      return invalidArg("powpow_http_request_body: out is NULL")
    let r = reqFromHandle(req)
    if r == nil:
      return invalidArg("powpow_http_request_body: req is NULL")
    # Zero-copy view into the parser buffer (bodyView): unlike getBody(),
    # whose seq return would be an owned copy dying with this frame, this
    # pointer borrows parser storage that lives through the handler call.
    let view = r.bodyView()
    setStringView(outStr, cast[pointer](view.data), view.len)
    return powOk
  return powErrInternal

proc powpow_http_request_client_ip*(req: ptr PowpowHttpRequestHandle;
                                    outStr: ptr PowpowString): cint {.
  exportc, cdecl, dynlib.} =
  ## Peer IP literal (borrowed, see http_server.h).
  ffiGuard:
    if outStr == nil:
      return invalidArg("powpow_http_request_client_ip: out is NULL")
    let r = reqFromHandle(req)
    if r == nil:
      return invalidArg("powpow_http_request_client_ip: req is NULL")
    discard r.getClientIp() # populate the connection's cached clientIp
    if r.conn == nil or r.conn.clientIp.len == 0:
      setStringView(outStr, nil, 0)
    else:
      # Address the connection field directly: binding it to a local would
      # copy the string and the copy would die with this frame.
      setStringView(outStr,
                    cast[pointer](unsafeAddr r.conn.clientIp[0]),
                    r.conn.clientIp.len)
    return powOk
  return powErrInternal

# ── Response mutators ────────────────────────────────────────────────────────

proc powpow_http_response_status*(res: ptr PowpowHttpResponseHandle;
                                  statusCode: uint16): cint {.exportc, cdecl, dynlib.} =
  ## Set the response status code (see http_server.h).
  ffiGuard:
    let h = resFromHandle(res)
    if h == nil:
      return invalidArg("powpow_http_response_status: res is NULL")
    if not validStatusCode(statusCode):
      return invalidArg("powpow_http_response_status: code outside 100..599")
    discard h.res.status(HttpCode(int(statusCode)))
    return powOk
  return powErrInternal

proc powpow_http_response_header*(res: ptr PowpowHttpResponseHandle;
                                  name: PowpowString;
                                  value: PowpowString): cint {.exportc, cdecl, dynlib.} =
  ## Append a response header (bytes are copied, see http_server.h).
  ffiGuard:
    let h = resFromHandle(res)
    if h == nil:
      return invalidArg("powpow_http_response_header: res is NULL")
    let nameStr = bytesToString(cast[pointer](name.data), name.len)
    let valueStr = bytesToString(cast[pointer](value.data), value.len)
    discard h.res.header(nameStr, valueStr)
    return powOk
  return powErrInternal

proc powpow_http_response_close*(res: ptr PowpowHttpResponseHandle): cint {.
  exportc, cdecl, dynlib.} =
  ## Close the connection after this response (see http_server.h).
  ffiGuard:
    let h = resFromHandle(res)
    if h == nil:
      return invalidArg("powpow_http_response_close: res is NULL")
    discard h.res.close()
    return powOk
  return powErrInternal

proc powpow_http_response_send*(res: ptr PowpowHttpResponseHandle;
                                data: ptr uint8; len: csize_t): cint {.
  exportc, cdecl, dynlib.} =
  ## Send response body bytes (copied synchronously, see http_server.h).
  ffiGuard:
    let h = resFromHandle(res)
    if h == nil:
      return invalidArg("powpow_http_response_send: res is NULL")
    if len > 0 and data == nil:
      return invalidArg("powpow_http_response_send: data is NULL but len > 0")
    if len > csize_t(int.high):
      return invalidArg("powpow_http_response_send: len too large")
    h.res.sendPtr(cast[pointer](data), int(len))
    h.sent = true
    return powOk
  return powErrInternal

proc powpow_http_response_send_text*(res: ptr PowpowHttpResponseHandle;
                                     text: cstring): cint {.exportc, cdecl, dynlib.} =
  ## Send a NUL terminated string as the response body (see http_server.h).
  ffiGuard:
    let h = resFromHandle(res)
    if h == nil:
      return invalidArg("powpow_http_response_send_text: res is NULL")
    if text == nil:
      return invalidArg("powpow_http_response_send_text: text is NULL")
    h.res.sendPtr(cast[pointer](text), int(strLen(text)))
    h.sent = true
    return powOk
  return powErrInternal

proc powpow_http_response_send_error*(res: ptr PowpowHttpResponseHandle;
                                      statusCode: uint16;
                                      message: PowpowString): cint {.
  exportc, cdecl, dynlib.} =
  ## Send a plain-text error response and close (see http_server.h).
  ffiGuard:
    let h = resFromHandle(res)
    if h == nil:
      return invalidArg("powpow_http_response_send_error: res is NULL")
    if not validStatusCode(statusCode):
      return invalidArg("powpow_http_response_send_error: code outside 100..599")
    let msg = bytesToString(cast[pointer](message.data), message.len)
    h.res.sendError(HttpCode(int(statusCode)), msg)
    h.sent = true
    return powOk
  return powErrInternal

proc powpow_http_response_send_file*(res: ptr PowpowHttpResponseHandle;
                                     path: cstring): cint {.exportc, cdecl, dynlib.} =
  ## Send a file as an attachment (see http_server.h).
  ffiGuard:
    let h = resFromHandle(res)
    if h == nil:
      return invalidArg("powpow_http_response_send_file: res is NULL")
    if path == nil:
      return invalidArg("powpow_http_response_send_file: path is NULL")
    h.res.sendFile($path, h.req)
    h.sent = true
    return powOk
  return powErrInternal

proc powpow_http_response_compress*(res: ptr PowpowHttpResponseHandle;
                                    data: ptr uint8; len: csize_t): cint {.
  exportc, cdecl, dynlib.} =
  ## Compressing send of body bytes (see http_server.h).
  ffiGuard:
    let h = resFromHandle(res)
    if h == nil:
      return invalidArg("powpow_http_response_compress: res is NULL")
    if len > 0 and data == nil:
      return invalidArg("powpow_http_response_compress: data is NULL but len > 0")
    if len > csize_t(int.high):
      return invalidArg("powpow_http_response_compress: len too large")
    h.res.compressPtr(cast[pointer](data), int(len))
    h.sent = true
    return powOk
  return powErrInternal

proc powpow_http_response_compress_text*(res: ptr PowpowHttpResponseHandle;
                                         text: cstring): cint {.
  exportc, cdecl, dynlib.} =
  ## Compressing send of a NUL terminated string (see http_server.h).
  ffiGuard:
    let h = resFromHandle(res)
    if h == nil:
      return invalidArg("powpow_http_response_compress_text: res is NULL")
    if text == nil:
      return invalidArg("powpow_http_response_compress_text: text is NULL")
    h.res.compressPtr(cast[pointer](text), int(strLen(text)))
    h.sent = true
    return powOk
  return powErrInternal

# ── Streaming responses ──────────────────────────────────────────────────────

proc streamFromHandle(h: ptr PowpowHttpStreamHandle): httpserver.SseStream {.inline.} =
  if h == nil:
    return nil
  var tmp = cast[PowpowHttpStreamHandle](cast[pointer](h))
  result = tmp.stream
  wasMoved(tmp)

proc registerStream(stream: httpserver.SseStream;
                    outStream: ptr ptr PowpowHttpStreamHandle) {.inline.} =
  let wrapper = PowpowHttpStreamHandle(stream: stream)
  registryRegister(streamRegistry, wrapper)
  outStream[] = cast[ptr PowpowHttpStreamHandle](wrapper)

proc powpow_http_response_start_chunked*(res: ptr PowpowHttpResponseHandle;
                                         contentType: PowpowString;
                                         outStream: ptr ptr PowpowHttpStreamHandle): cint {.
  exportc, cdecl, dynlib.} =
  ## Start a chunked response (see http_server.h).
  ffiGuard:
    let h = resFromHandle(res)
    if h == nil:
      return invalidArg("powpow_http_response_start_chunked: res is NULL")
    if outStream == nil:
      return invalidArg("powpow_http_response_start_chunked: out_stream is NULL")
    outStream[] = nil
    if h.sent:
      return invalidArg("powpow_http_response_start_chunked: response already sent")
    let ct = bytesToString(cast[pointer](contentType.data), contentType.len)
    let stream = h.res.startChunked(ct)
    if stream == nil:
      return invalidArg("powpow_http_response_start_chunked: response already sent")
    h.sent = true
    registerStream(stream, outStream)
    return powOk
  return powErrInternal

proc powpow_http_response_start_sse*(res: ptr PowpowHttpResponseHandle;
                                     outStream: ptr ptr PowpowHttpStreamHandle): cint {.
  exportc, cdecl, dynlib.} =
  ## Start an SSE response (see http_server.h).
  ffiGuard:
    let h = resFromHandle(res)
    if h == nil:
      return invalidArg("powpow_http_response_start_sse: res is NULL")
    if outStream == nil:
      return invalidArg("powpow_http_response_start_sse: out_stream is NULL")
    outStream[] = nil
    if h.sent:
      return invalidArg("powpow_http_response_start_sse: response already sent")
    let stream = h.res.startSse()
    if stream == nil:
      return invalidArg("powpow_http_response_start_sse: response already sent")
    h.sent = true
    registerStream(stream, outStream)
    return powOk
  return powErrInternal

proc powpow_http_stream_write*(stream: ptr PowpowHttpStreamHandle;
                               data: ptr uint8; len: csize_t): cint {.
  exportc, cdecl, dynlib.} =
  ## Write one raw chunk (see http_server.h).
  ffiGuard:
    let s = streamFromHandle(stream)
    if s == nil:
      return invalidArg("powpow_http_stream_write: stream is NULL")
    if len > 0 and data == nil:
      return invalidArg("powpow_http_stream_write: data is NULL but len > 0")
    if len > csize_t(int.high):
      return invalidArg("powpow_http_stream_write: len too large")
    if len > 0:
      s.writeChunk(cast[ptr UncheckedArray[byte]](data).toOpenArray(
        0, int(len) - 1))
    return powOk
  return powErrInternal

proc powpow_http_stream_write_text*(stream: ptr PowpowHttpStreamHandle;
                                    text: cstring): cint {.
  exportc, cdecl, dynlib.} =
  ## Write one raw chunk from a NUL terminated string (see http_server.h).
  ffiGuard:
    let s = streamFromHandle(stream)
    if s == nil:
      return invalidArg("powpow_http_stream_write_text: stream is NULL")
    if text == nil:
      return invalidArg("powpow_http_stream_write_text: text is NULL")
    let n = strLen(text)
    if n > 0:
      s.writeChunk(cast[ptr UncheckedArray[byte]](
        cast[pointer](text)).toOpenArray(0, int(n) - 1))
    return powOk
  return powErrInternal

proc powpow_http_stream_send_event*(stream: ptr PowpowHttpStreamHandle;
                                    data: ptr uint8; len: csize_t;
                                    event: PowpowString; id: PowpowString;
                                    retryMs: cint): cint {.
  exportc, cdecl, dynlib.} =
  ## Send one SSE event (see http_server.h).
  ffiGuard:
    let s = streamFromHandle(stream)
    if s == nil:
      return invalidArg("powpow_http_stream_send_event: stream is NULL")
    if len > 0 and data == nil:
      return invalidArg("powpow_http_stream_send_event: data is NULL but len > 0")
    if len > csize_t(int.high):
      return invalidArg("powpow_http_stream_send_event: len too large")
    let eventStr = bytesToString(cast[pointer](event.data), event.len)
    let idStr = bytesToString(cast[pointer](id.data), id.len)
    if len > 0:
      s.sendEvent(cast[ptr UncheckedArray[byte]](data).toOpenArray(
        0, int(len) - 1), eventStr, idStr, int(retryMs))
    else:
      s.sendEvent(newSeq[byte](0), eventStr, idStr, int(retryMs))
    return powOk
  return powErrInternal

proc powpow_http_stream_send_comment*(stream: ptr PowpowHttpStreamHandle;
                                      comment: PowpowString): cint {.
  exportc, cdecl, dynlib.} =
  ## Send an SSE comment/heartbeat (see http_server.h).
  ffiGuard:
    let s = streamFromHandle(stream)
    if s == nil:
      return invalidArg("powpow_http_stream_send_comment: stream is NULL")
    let commentStr = bytesToString(cast[pointer](comment.data), comment.len)
    s.sendComment(commentStr)
    return powOk
  return powErrInternal

proc powpow_http_stream_is_closed*(stream: ptr PowpowHttpStreamHandle): cint {.
  exportc, cdecl, dynlib.} =
  ## 1 once closed or the connection died, else 0 (see http_server.h).
  ensureInit()
  if stream == nil:
    return cint(1)
  try:
    let s = streamFromHandle(stream)
    result = cint(s.isClosed())
  except CatchableError:
    result = cint(1)
  except Defect:
    result = cint(1)

proc powpow_http_stream_close*(stream: ptr PowpowHttpStreamHandle;
                               trailers: ptr PowpowHttpHeaderPair;
                               trailerCount: csize_t): cint {.
  exportc, cdecl, dynlib.} =
  ## Terminate the stream and free the handle (see http_server.h).
  ensureInit()
  if stream == nil:
    return powOk
  if trailerCount > 0 and trailers == nil:
    return invalidArg("powpow_http_stream_close: trailers is NULL but count > 0")
  try:
    var trailerSeq: seq[(string, string)]
    if trailerCount > 0:
      let pairs = cast[ptr UncheckedArray[PowpowHttpHeaderPair]](trailers)
      trailerSeq = newSeq[(string, string)](int(trailerCount))
      for i in 0 ..< int(trailerCount):
        trailerSeq[i] = (
          bytesToString(cast[pointer](pairs[i].name.data), pairs[i].name.len),
          bytesToString(cast[pointer](pairs[i].value.data),
                        pairs[i].value.len))
    let wrapper = registryUnregister(streamRegistry, cast[pointer](stream))
    if wrapper == nil:
      return invalidArg("powpow_http_stream_close: unknown stream handle")
    wrapper.stream.close(trailerSeq)
    return powOk
  except CatchableError as e:
    setLastError(e.msg)
    return powErrInternal
  except Defect as e:
    setLastError(e.msg)
    return powErrInternal

# ── Request body streaming and multipart ─────────────────────────────────────

proc bodyStreamFromHandle(h: ptr PowpowHttpBodyStreamHandle): PowpowHttpBodyStreamHandle {.inline.} =
  ## Owned wrapper reference for one export call (cast + wasMoved pattern).
  if h == nil:
    return nil
  var tmp = cast[PowpowHttpBodyStreamHandle](cast[pointer](h))
  result = tmp
  wasMoved(tmp)

proc multipartFromHandle(h: ptr PowpowHttpMultipartHandle): PowpowHttpMultipartHandle {.inline.} =
  if h == nil:
    return nil
  var tmp = cast[PowpowHttpMultipartHandle](cast[pointer](h))
  result = tmp
  wasMoved(tmp)

proc setFieldView(outView: ptr PowpowString; s: string) {.inline.} =
  ## Borrowed view into a string field's own buffer. The caller passes a
  ## field of an object that outlives the view's documented scope; taking
  ## the element address directly avoids a dying local copy (see the
  ## client-ip accessor for the full story).
  if s.len > 0:
    setStringView(outView, cast[pointer](unsafeAddr s[0]), s.len)
  else:
    setStringView(outView, nil, 0)

proc powpow_http_request_body_stream*(req: ptr PowpowHttpRequestHandle;
                                      outStream: ptr ptr PowpowHttpBodyStreamHandle): cint {.
  exportc, cdecl, dynlib.} =
  ## Open a pull-based body read stream (see http_server.h).
  ffiGuard:
    if outStream == nil:
      return invalidArg("powpow_http_request_body_stream: out_stream is NULL")
    outStream[] = nil
    let r = reqFromHandle(req)
    if r == nil:
      return invalidArg("powpow_http_request_body_stream: req is NULL")
    let wrapper = PowpowHttpBodyStreamHandle(stream: r.getBodyStream(), req: r)
    registryRegister(bodyStreamRegistry, wrapper)
    outStream[] = cast[ptr PowpowHttpBodyStreamHandle](wrapper)
    return powOk
  return powErrInternal

proc powpow_http_request_body_stream_read*(streamH: ptr PowpowHttpBodyStreamHandle;
                                           buf: ptr uint8; bufLen: csize_t;
                                           outRead: ptr int64): cint {.
  exportc, cdecl, dynlib.} =
  ## Copy the next body chunk into the caller's buffer (see http_server.h).
  ffiGuard:
    let wrapper = bodyStreamFromHandle(streamH)
    if wrapper == nil:
      return invalidArg("powpow_http_request_body_stream_read: stream is NULL")
    if outRead != nil:
      outRead[] = 0
    if bufLen > 0 and buf == nil:
      return invalidArg(
        "powpow_http_request_body_stream_read: buf is NULL but len > 0")
    if bufLen == 0:
      return powOk
    let view = wrapper.stream.peekChunk(int(bufLen))
    if view.len > 0:
      copyMem(cast[pointer](buf), cast[pointer](view.data), view.len)
      wrapper.stream.drainChunk(view.len)
    if outRead != nil:
      outRead[] = int64(view.len)
    return powOk
  return powErrInternal

proc powpow_http_request_body_stream_remaining*(
    streamH: ptr PowpowHttpBodyStreamHandle; outRemaining: ptr int64): cint {.
  exportc, cdecl, dynlib.} =
  ## Bytes remaining in the buffered body stream (see http_server.h).
  ffiGuard:
    if outRemaining == nil:
      return invalidArg(
        "powpow_http_request_body_stream_remaining: out_remaining is NULL")
    let wrapper = bodyStreamFromHandle(streamH)
    if wrapper == nil:
      return invalidArg(
        "powpow_http_request_body_stream_remaining: stream is NULL")
    outRemaining[] = int64(wrapper.stream.peekChunk(int.high).len)
    return powOk
  return powErrInternal

proc powpow_http_request_body_stream_destroy*(
    streamH: ptr PowpowHttpBodyStreamHandle): cint {.
  exportc, cdecl, dynlib.} =
  ## Free a body stream handle. NULL-safe.
  ensureInit()
  if streamH == nil:
    return powOk
  try:
    let wrapper = registryUnregister(bodyStreamRegistry,
                                     cast[pointer](streamH))
    if wrapper == nil:
      return invalidArg(
        "powpow_http_request_body_stream_destroy: unknown stream handle")
    discard wrapper
    return powOk
  except CatchableError as e:
    setLastError(e.msg)
    return powErrInternal
  except Defect as e:
    setLastError(e.msg)
    return powErrInternal

proc powpow_http_request_stream_path*(req: ptr PowpowHttpRequestHandle;
                                      outStr: ptr PowpowString): cint {.
  exportc, cdecl, dynlib.} =
  ## Spilled-body temp path, if any (see http_server.h).
  ffiGuard:
    if outStr == nil:
      return invalidArg("powpow_http_request_stream_path: out is NULL")
    let r = reqFromHandle(req)
    if r == nil:
      return invalidArg("powpow_http_request_stream_path: req is NULL")
    if r.streamPath.len > 0:
      setStringView(outStr, cast[pointer](unsafeAddr r.streamPath[0]),
                    r.streamPath.len)
    else:
      setStringView(outStr, nil, 0)
    return powOk
  return powErrInternal

proc powpow_http_request_stream_to_file*(req: ptr PowpowHttpRequestHandle;
                                         tmpDir: cstring;
                                         outStr: ptr PowpowString): cint {.
  exportc, cdecl, dynlib.} =
  ## Stream the body to a temp file (see http_server.h).
  ffiGuard:
    if outStr == nil:
      return invalidArg("powpow_http_request_stream_to_file: out is NULL")
    let r = reqFromHandle(req)
    if r == nil:
      return invalidArg("powpow_http_request_stream_to_file: req is NULL")
    discard r.streamToFile(if tmpDir == nil: "" else: $tmpDir)
    if r.streamPath.len > 0:
      setStringView(outStr, cast[pointer](unsafeAddr r.streamPath[0]),
                    r.streamPath.len)
    else:
      setStringView(outStr, nil, 0)
    return powOk
  return powErrInternal

proc powpow_http_request_multipart*(req: ptr PowpowHttpRequestHandle;
                                    tmpDir: cstring;
                                    outMultipart: ptr ptr PowpowHttpMultipartHandle): cint {.
  exportc, cdecl, dynlib.} =
  ## Lazily parse multipart/form-data (see http_server.h).
  ffiGuard:
    if outMultipart == nil:
      return invalidArg("powpow_http_request_multipart: out_multipart is NULL")
    outMultipart[] = nil
    let r = reqFromHandle(req)
    if r == nil:
      return invalidArg("powpow_http_request_multipart: req is NULL")
    let mp = r.getMultipart(if tmpDir == nil: "" else: $tmpDir)
    if mp == nil:
      return powOk # not multipart / malformed: NULL out, by design
    let wrapper = PowpowHttpMultipartHandle(mp: mp)
    registryRegister(multipartRegistry, wrapper)
    outMultipart[] = cast[ptr PowpowHttpMultipartHandle](wrapper)
    return powOk
  return powErrInternal

proc powpow_http_multipart_is_complete*(mpH: ptr PowpowHttpMultipartHandle): cint {.
  exportc, cdecl, dynlib.} =
  ## 1 when parsing completed, else 0 (NULL counts as incomplete).
  ensureInit()
  if mpH == nil:
    return cint(0)
  try:
    let wrapper = multipartFromHandle(mpH)
    result = cint(wrapper.mp.isComplete())
  except CatchableError:
    result = cint(0)
  except Defect:
    result = cint(0)

proc powpow_http_multipart_count*(mpH: ptr PowpowHttpMultipartHandle;
                                  outCount: ptr int64): cint {.
  exportc, cdecl, dynlib.} =
  ## Number of parsed parts (see http_server.h).
  ffiGuard:
    if outCount == nil:
      return invalidArg("powpow_http_multipart_count: out_count is NULL")
    let wrapper = multipartFromHandle(mpH)
    if wrapper == nil:
      return invalidArg("powpow_http_multipart_count: multipart is NULL")
    outCount[] = int64(wrapper.mp.len())
    return powOk
  return powErrInternal

proc powpow_http_multipart_boundary_at*(mpH: ptr PowpowHttpMultipartHandle;
                                        index: int64;
                                        outBoundary: ptr PowpowHttpMultipartBoundary): cint {.
  exportc, cdecl, dynlib.} =
  ## Fill one boundary record (see http_server.h).
  ffiGuard:
    if outBoundary == nil:
      return invalidArg("powpow_http_multipart_boundary_at: out is NULL")
    let wrapper = multipartFromHandle(mpH)
    if wrapper == nil:
      return invalidArg("powpow_http_multipart_boundary_at: multipart is NULL")
    let bounds = wrapper.mp.boundaries()
    if index < 0 or index >= int64(bounds.len):
      setLastError("powpow_http_multipart_boundary_at: index out of range")
      return powErrNotFound
    let b = bounds[int(index)]
    outBoundary.isFile = cint(b.dataType == multipartmod.MultipartFile)
    setFieldView(addr outBoundary.fieldName, b.fieldName)
    if b.dataType == multipartmod.MultipartFile:
      setFieldView(addr outBoundary.fileName, b.fileName)
      setFieldView(addr outBoundary.fileType, b.fileType)
      setFieldView(addr outBoundary.filePath, b.filePath)
      outBoundary.fileSize = b.fileSize
      setStringView(addr outBoundary.value, nil, 0)
    else:
      setStringView(addr outBoundary.fileName, nil, 0)
      setStringView(addr outBoundary.fileType, nil, 0)
      setStringView(addr outBoundary.filePath, nil, 0)
      outBoundary.fileSize = 0
      setFieldView(addr outBoundary.value, b.value)
    return powOk
  return powErrInternal

proc powpow_http_multipart_cleanup*(mpH: ptr PowpowHttpMultipartHandle): cint {.
  exportc, cdecl, dynlib.} =
  ## Delete all file-part temp files (see http_server.h).
  ffiGuard:
    let wrapper = multipartFromHandle(mpH)
    if wrapper == nil:
      return invalidArg("powpow_http_multipart_cleanup: multipart is NULL")
    wrapper.mp.cleanup()
    return powOk
  return powErrInternal

proc powpow_http_multipart_destroy*(mpH: ptr PowpowHttpMultipartHandle): cint {.
  exportc, cdecl, dynlib.} =
  ## Free a multipart handle (no implicit cleanup). NULL-safe.
  ensureInit()
  if mpH == nil:
    return powOk
  try:
    let wrapper = registryUnregister(multipartRegistry, cast[pointer](mpH))
    if wrapper == nil:
      return invalidArg("powpow_http_multipart_destroy: unknown multipart handle")
    discard wrapper
    return powOk
  except CatchableError as e:
    setLastError(e.msg)
    return powErrInternal
  except Defect as e:
    setLastError(e.msg)
    return powErrInternal
