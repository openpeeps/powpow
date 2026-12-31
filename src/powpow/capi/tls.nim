# A high-performance, event notification library for Nim.
#
# (c) 2026 George Lemon | MIT License
#          Made by Humans from OpenPeeps
#          https://github.com/openpeeps/powpow

## powpow/capi/tls.nim - TLS contexts as a C ABI (powpow/tls.h).
##
## Wraps `powpow/net/tls` server/client context constructors behind opaque,
## registry-rooted handles. The context object handed to C is a wrapper ref
## holding the Nim `SslContext`; attaching it to an HTTP server (see
## `powpow_http_server_set_tls_context` in capi/http_server.nim) takes an
## additional owning reference, and `powpow_tcp_connection_wrap_tls`
## (capi/tcp.nim) passes it straight to `wrapTls`.
##
## Backend caveats surface as ordinary error statuses: the OpenSSL backend
## is POSIX-only in Nim powpow (the Windows stubs raise `SslError`, which
## ffiGuard converts), while the pure-Nim `ntls` backend works everywhere
## the library builds.

import ../net/tls as tlsmod
import ./core

type
  PowpowTlsContextHandle* = ref object
    ## Opaque context handle handed to C. Rooted in core's registry.
    ctx*: tlsmod.SslContext

proc invalidArg(msg: string): cint {.inline.} =
  setLastError(msg)
  powErrInvalidArg

proc contextFromHandle*(h: pointer): tlsmod.SslContext {.inline.} =
  ## The Nim TLS context behind a C handle, with ownership transferred to
  ## the caller (see the wasMoved pattern in capi/loop.nim destroy).
  if h == nil:
    return nil
  var wrapper = cast[PowpowTlsContextHandle](h)
  result = wrapper.ctx
  wasMoved(wrapper)

proc powpow_tls_server_context_create*(certFile: cstring; keyFile: cstring;
                                       outContext: ptr ptr PowpowTlsContextHandle): cint {.
  exportc, cdecl, dynlib.} =
  ## Create a server TLS context from PEM files (see tls.h).
  ffiGuard:
    ensureInit()
    if certFile == nil:
      return invalidArg("powpow_tls_server_context_create: cert_file is NULL")
    if keyFile == nil:
      return invalidArg("powpow_tls_server_context_create: key_file is NULL")
    if outContext == nil:
      return invalidArg("powpow_tls_server_context_create: out_context is NULL")
    outContext[] = nil
    let wrapper = PowpowTlsContextHandle(
      ctx: tlsmod.newServerTlsContext($certFile, $keyFile))
    let handle = cast[ptr PowpowTlsContextHandle](wrapper)
    var rootCast = cast[ref RootObj](cast[pointer](wrapper))
    registerHandle(cast[pointer](handle), rootCast)
    wasMoved(rootCast)
    outContext[] = handle
    return powOk
  return powErrInternal

proc powpow_tls_client_context_create*(verifyPeer: cint;
                                       outContext: ptr ptr PowpowTlsContextHandle): cint {.
  exportc, cdecl, dynlib.} =
  ## Create a client TLS context (see tls.h).
  ffiGuard:
    ensureInit()
    if outContext == nil:
      return invalidArg("powpow_tls_client_context_create: out_context is NULL")
    outContext[] = nil
    let wrapper = PowpowTlsContextHandle(
      ctx: tlsmod.newClientTlsContext(verifyPeer = verifyPeer != 0))
    let handle = cast[ptr PowpowTlsContextHandle](wrapper)
    var rootCast = cast[ref RootObj](cast[pointer](wrapper))
    registerHandle(cast[pointer](handle), rootCast)
    wasMoved(rootCast)
    outContext[] = handle
    return powOk
  return powErrInternal

proc powpow_tls_context_destroy*(ctx: ptr PowpowTlsContextHandle): cint {.
  exportc, cdecl, dynlib.} =
  ## Destroy a TLS context. NULL-safe. Callers must detach/destroy every
  ## server or connection using it first (see tls.h).
  ensureInit()
  if ctx == nil:
    return powOk
  try:
    var root = unregisterHandle(cast[pointer](ctx))
    if root == nil:
      return invalidArg("powpow_tls_context_destroy: unknown TLS context handle")
    var wrapper = cast[PowpowTlsContextHandle](cast[pointer](root))
    wasMoved(root)
    # Dropping the wrapper (and with it the SslContext ref) happens as this
    # proc returns. The OpenSSL backend keeps no Nim destructor for the
    # underlying SSL_CTX, so it lives until process exit there; the ntls
    # backend state is plain Nim objects and is freed here.
    return powOk
  except CatchableError as e:
    setLastError(e.msg)
    return powErrInternal
  except Defect as e:
    setLastError(e.msg)
    return powErrInternal
