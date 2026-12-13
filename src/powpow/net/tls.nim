# A high-performance, event notification library for Nim.
#
# (c) 2026 George Lemon | MIT License
#          Made by Humans from OpenPeeps
#          https://github.com/openpeeps/powpow

## powpow/net/tls.nim — Non-blocking TLS over powpow Connections (OpenSSL).
##
## This module lets you wrap a `Connection` in TLS, both as a server (implicit
## TLS on accept, or an in-place STARTTLS-style upgrade) and as a client
## (immediately after connect). The handshake is driven by the event loop's
## read/write notifications; once `TlsActive`, all reads/writes on the
## connection are transparently encrypted.
##
## TLS is currently only compiled on POSIX platforms (macOS, BSD, Linux).
## On Windows the API is present but every call raises `SslError`.
##
## ```nim
## import powpow
##
## let loop = newLoop()
## let server = newTcpServer(loop,
##   onAccept = proc(conn: Connection) =
##     conn.wrapTls(serverCtx)
##   ,
##   onData = proc(conn: Connection, data: openArray[byte]) =
##     discard conn.send("pong")
##   ,
## )
## server.listen("0.0.0.0", 8443)
## loop.run()
## ```

import ./tcp
import ./common
import ../types
import ./tlsapi
import std/tables

type
  TlsRole* = enum
    TlsServer, TlsClient

  VerifyMode* = enum
    ## Server/client peer-verification policy for `setVerifyMode`.
    VerifyNone,    ## Do not verify the peer (`SSL_VERIFY_NONE`).
    VerifyPeer,    ## Verify the peer when it presents a cert.
    VerifyRequire  ## Verify and abort the handshake when the peer
                  ## presents no cert (`PEER | FAIL_IF_CLIENT_CERT`).
                  ## On a client ctx this equals `VerifyPeer`.

  SslContext* = ref object
    ctx:  SslCtx
    role: TlsRole
    alpnProtos*: seq[string]
    alpnWire: string
    ktlsMode*: KtlsMode
      ## Requested kernel-TLS policy. Set with `configureKtls`; applied to
      ## every `SSL*` that `wrapTls` creates on a socket-BIO backend, and
      ## ignored on memory-BIO backends (io_uring) where OpenSSL never sees
      ## the fd and so cannot offload.
    ktlsZerocopySendfile*: bool
      ## Additionally set `SSL_OP_ENABLE_KTLS_TX_ZEROCOPY_SENDFILE`. Only
      ## meaningful alongside a `KtlsMode` other than `KtlsOff`.
    resumption*: bool
      ## Auto-carry the latest session onto the next client connection
      ## (`setSessionCache`). Loop-affine: use a client ctx from one loop
      ## thread when resumption is on.
    lastSession: SslSession
      ## Latest cached session (owned ref, freed on replace). Client side.

  SslError* = object of CatchableError

when not defined(windows):
  var alpnProtosByCtx {.global.}: Table[pointer, seq[string]]
  var resumptionCtxByPtr {.global.}: Table[pointer, SslContext]

  proc rememberSessionCb(ssl: SslPtr; sess: SslSession): cint {.cdecl.} =
    ## `new_session_cb`: remember the latest session on its ctx so the next
    ## client `wrapTls` can offer it (`SSL_set_session`). Returns 1 so the
    ## session is also added to the internal cache (`sess_number`
    ## introspection keeps working). Same loop-thread pattern as
    ## `alpnSelectCb` above.
    if ssl != nil and sess != nil:
      let ctxPtr = SSL_get_SSL_CTX(ssl)
      if ctxPtr != nil and resumptionCtxByPtr.hasKey(ctxPtr):
        let ctx = resumptionCtxByPtr[ctxPtr]
        if ctx.resumption:
          if SSL_SESSION_up_ref(sess) == 1:
            if ctx.lastSession != nil:
              SSL_SESSION_free(ctx.lastSession)
            ctx.lastSession = sess
    return 1

  proc alpnSelectCb(ssl: SslPtr; outProto: ptr ptr uint8;
                    outlen: ptr uint8; input: ptr uint8;
                    inlen: cuint; arg: pointer): cint {.cdecl.} =
    ## Server-side ALPN selection: prefer server order, point `out` into the
    ## client's `input` buffer per OpenSSL contract. Returns SSL_TLSEXT_ERR_*
    ## (0 = negotiated, 3 = no overlap, continue without ALPN).
    if ssl == nil or outProto == nil or outlen == nil:
      return SSL_TLSEXT_ERR_NOACK.cint
    let ctxPtr = SSL_get_SSL_CTX(ssl)
    if ctxPtr == nil or not alpnProtosByCtx.hasKey(ctxPtr):
      return SSL_TLSEXT_ERR_NOACK.cint
    let serverProtos = alpnProtosByCtx[ctxPtr]
    if input == nil or inlen == 0:
      return SSL_TLSEXT_ERR_NOACK.cint
    let clientBuf = cast[ptr UncheckedArray[uint8]](input)
    # Walk server preference order; for each, scan the client list.
    for sp in serverProtos:
      var i = 0
      while i < int(inlen):
        let n = int(clientBuf[i])
        inc i
        if n <= 0 or i + n > int(inlen):
          break
        if n == sp.len:
          var match = true
          for k in 0 ..< n:
            if char(clientBuf[i + k]) != sp[k]:
              match = false
              break
          if match:
            outProto[] = cast[ptr uint8](addr clientBuf[i])
            outlen[] = uint8(n)
            return SSL_TLSEXT_ERR_OK.cint
        i += n
    return SSL_TLSEXT_ERR_NOACK.cint

  proc encodeAlpnWire(protos: openArray[string]): string =
    result = ""
    for p in protos:
      if p.len < 1 or p.len > 255:
        raise newException(SslError, "ALPN protocol name must be 1..255 bytes")
      result.add(char(p.len))
      result.add(p)
    if result.len == 0:
      raise newException(SslError, "ALPN protocol list must not be empty")

  proc setAlpnProtocols*(ctx: SslContext, protos: openArray[string]) =
    ## Advertise ALPN protocols (e.g. `["h2", "http/1.1"]`). For servers this
    ## also installs the select callback preferring server order; for clients
    ## the list is applied per-`SSL*` in `wrapTls`.
    when defined(windows):
      raise newException(SslError, "TLS is not supported on Windows")
    else:
      let wire = encodeAlpnWire(protos)
      if SSL_CTX_set_alpn_protos(ctx.ctx, cast[ptr uint8](wire[0].addr),
                                 cuint(wire.len)) != 0:
        raise newException(SslError, "SSL_CTX_set_alpn_protos() failed: " &
          opensslError())
      ctx.alpnProtos = @protos
      ctx.alpnWire = wire
      if ctx.role == TlsServer:
        alpnProtosByCtx[ctx.ctx] = @protos
        discard SSL_CTX_set_alpn_select_cb(ctx.ctx, alpnSelectCb, nil)

  proc configureKtls*(ctx: SslContext, mode: KtlsMode,
                      zerocopySendfile = false) =
    ## Choose how hard this context tries to move the TLS record layer into
    ## the kernel. `wrapTls` then sets `SSL_OP_ENABLE_KTLS` on each new `SSL*`
    ## (plus `SSL_OP_ENABLE_KTLS_TX_ZEROCOPY_SENDFILE` when
    ## `zerocopySendfile` is true).
    ##
    ## - `KtlsOff` — never offload. This is the default.
    ## - `KtlsAuto` — ask for offload and carry on in userspace if it does
    ##   not happen. The TLS handshake is unaffected either way.
    ## - `KtlsRequired` — ask for offload and drop the connection if it does
    ##   not engage. Use this to make a missing `tls` module, a libssl built
    ##   without `enable-ktls`, or an unsupported cipher a loud failure
    ##   instead of a silent, permanently slower deployment.
    ##
    ## Offload additionally needs: the Linux `tls` module loaded (`modprobe
    ## tls`), OpenSSL >= 3.0 built with `enable-ktls`, a kTLS-capable cipher,
    ## and a socket-BIO backend (the epoll/kqueue readiness loop — the
    ## io_uring backend uses memory BIOs and never offloads). Check the
    ## kernel half up front with `ktlsSupported`, and a live connection with
    ## `ktlsTxActive` / `ktlsRxActive`.
    ##
    ## Call before wrapping connections; changing it later only affects
    ## subsequently wrapped connections.
    when defined(windows):
      raise newException(SslError, "TLS is not supported on Windows")
    else:
      ctx.ktlsMode = mode
      ctx.ktlsZerocopySendfile = zerocopySendfile and mode != KtlsOff

  proc enableKtls*(ctx: SslContext, zerocopySendfile = false) =
    ## Opt in to best-effort kTLS offload. Shorthand for
    ## `configureKtls(ctx, KtlsAuto, zerocopySendfile)`.
    ctx.configureKtls(KtlsAuto, zerocopySendfile)

  proc disableKtls*(ctx: SslContext) =
    ## Stop requesting kTLS offload. Connections already wrapped keep the
    ## offload state they negotiated.
    ctx.configureKtls(KtlsOff)

  proc setVerifyMode*(ctx: SslContext, mode: VerifyMode) =
    ## Set the peer-verification policy. `VerifyRequire` on a server ctx
    ## aborts handshakes from clients that present no certificate; pair
    ## with `loadVerifyCaFile` pointing at the client-CA bundle. On a
    ## client ctx `VerifyRequire` behaves as `VerifyPeer` (hostname checks
    ## still only apply when `wrapTls` receives a `serverName`).
    when defined(windows):
      raise newException(SslError, "TLS is not supported on Windows")
    else:
      case mode
      of VerifyNone:
        SSL_CTX_set_verify(ctx.ctx, SSL_VERIFY_NONE, nil)
      of VerifyPeer:
        SSL_CTX_set_verify(ctx.ctx, SSL_VERIFY_PEER, nil)
      of VerifyRequire:
        if ctx.role == TlsServer:
          SSL_CTX_set_verify(ctx.ctx,
            SSL_VERIFY_PEER or SSL_VERIFY_FAIL_IF_CLIENT_CERT, nil)
        else:
          SSL_CTX_set_verify(ctx.ctx, SSL_VERIFY_PEER, nil)

  proc loadVerifyCaFile*(ctx: SslContext, caFile: string) =
    ## Trust anchor bundle for verifying the peer (mTLS server side, or a
    ## client ctx instead of the system store). Raises `SslError` when the
    ## file cannot be loaded.
    when defined(windows):
      raise newException(SslError, "TLS is not supported on Windows")
    else:
      if SSL_CTX_load_verify_locations(ctx.ctx, caFile.cstring, nil) != 1:
        raise newException(SslError, "CA file load failed: " & opensslError())

  proc loadClientCert*(ctx: SslContext, certFile, keyFile: string) =
    ## Install a certificate/key pair on a client ctx so the peer can verify
    ## us (mTLS). Also usable on a server ctx before any handshake. Raises
    ## `SslError` on load or mismatch.
    when defined(windows):
      raise newException(SslError, "TLS is not supported on Windows")
    else:
      if SSL_CTX_use_certificate_file(ctx.ctx, certFile.cstring,
                                      SSL_FILETYPE_PEM) != 1:
        raise newException(SslError, "certificate load failed: " & opensslError())
      if SSL_CTX_use_PrivateKey_file(ctx.ctx, keyFile.cstring,
                                     SSL_FILETYPE_PEM) != 1:
        raise newException(SslError, "private key load failed: " & opensslError())
      if SSL_CTX_check_private_key(ctx.ctx) != 1:
        raise newException(SslError,
          "certificate/private key mismatch: " & opensslError())

  proc setCiphers*(ctx: SslContext, ciphers: string) =
    ## Restrict the TLS <= 1.2 cipher list (see `ciphers(1)`). Raises
    ## `SslError` when OpenSSL rejects the list (e.g. unknown cipher).
    when defined(windows):
      raise newException(SslError, "TLS is not supported on Windows")
    else:
      if SSL_CTX_set_cipher_list(ctx.ctx, ciphers.cstring) != 1:
        raise newException(SslError, "cipher list rejected: " & opensslError())

  proc setCipherSuites*(ctx: SslContext, suites: string) =
    ## Restrict the TLS 1.3 ciphersuites (see `ciphers(1)`, e.g.
    ## `"TLS_AES_128_GCM_SHA256"`). Raises `SslError` when rejected.
    when defined(windows):
      raise newException(SslError, "TLS is not supported on Windows")
    else:
      if SSL_CTX_set_ciphersuites(ctx.ctx, suites.cstring) != 1:
        raise newException(SslError, "ciphersuites rejected: " & opensslError())

  proc setSessionCache*(ctx: SslContext, on: bool = true) =
    ## Enable session caching for resumption across connections sharing this
    ## ctx (client and server sides), plus automatic client-side carry-over:
    ## the latest server session is remembered via `new_session_cb` and the
    ## next client `wrapTls` offers it (`SSL_set_session`), so a second
    ## connection from the same client ctx reports `tlsSessionReused()`.
    ##
    ## Background: OpenSSL clients never offer cached sessions on their own
    ## (a fresh `SSL` starts session-less and nothing consults the ctx
    ## cache), so without the carry-over `pre_shared_key` is never sent.
    ## Loop-affine: use a resuming client ctx from one loop thread.
    when defined(windows):
      raise newException(SslError, "TLS is not supported on Windows")
    else:
      # `SSL_CTX_set_session_cache_mode` is a macro, not a linkable symbol:
      # drive `SSL_CTX_ctrl` directly (see tlsapi).
      if on:
        discard SSL_CTX_ctrl(ctx.ctx, SSL_CTRL_SET_SESS_CACHE_MODE,
                             SSL_SESS_CACHE_BOTH, nil)
        ctx.resumption = true
        resumptionCtxByPtr[ctx.ctx] = ctx
        SSL_CTX_sess_set_new_cb(ctx.ctx, rememberSessionCb)
      else:
        discard SSL_CTX_ctrl(ctx.ctx, SSL_CTRL_SET_SESS_CACHE_MODE,
                             SSL_SESS_CACHE_OFF, nil)
        ctx.resumption = false
        if ctx.lastSession != nil:
          SSL_SESSION_free(ctx.lastSession)
          ctx.lastSession = nil

  proc setSessionTimeout*(ctx: SslContext, secs: int) =
    ## How long cached sessions stay resumable. Raises `SslError` on
    ## negative values.
    when defined(windows):
      raise newException(SslError, "TLS is not supported on Windows")
    else:
      if secs < 0:
        raise newException(SslError, "session timeout must be >= 0")
      discard SSL_CTX_set_timeout(ctx.ctx, clong(secs))

  proc setSessionIdContext*(ctx: SslContext, appId: string) =
    ## Application session-id context required for TLS <= 1.2 server-side
    ## session-ID resumption (see `SSL_CTX_set_session_id_context(3)`).
    ## Call once on a server ctx (e.g. `setSessionIdContext(ctx, "powpow")`)
    ## before accepting connections when you use `setSessionCache`.
    when defined(windows):
      raise newException(SslError, "TLS is not supported on Windows")
    else:
      if appId.len == 0 or appId.len > 32:
        raise newException(SslError, "session id context must be 1..32 bytes")
      if SSL_CTX_set_session_id_context(ctx.ctx, appId[0].unsafeAddr,
                                         cuint(appId.len)) != 1:
        raise newException(SslError,
          "set session id context failed: " & opensslError())

  proc reloadCerts*(ctx: SslContext, certFile, keyFile: string) =
    ## Hot-swap the certificate/key pair on a live server ctx without
    ## restarting listeners: new handshakes use the new cert, existing
    ## connections are unaffected. Raises `SslError` on load or mismatch;
    ## on failure the previous cert stays installed.
    when defined(windows):
      raise newException(SslError, "TLS is not supported on Windows")
    else:
      if SSL_CTX_use_certificate_file(ctx.ctx, certFile.cstring,
                                      SSL_FILETYPE_PEM) != 1:
        raise newException(SslError, "certificate load failed: " & opensslError())
      if SSL_CTX_use_PrivateKey_file(ctx.ctx, keyFile.cstring,
                                     SSL_FILETYPE_PEM) != 1:
        raise newException(SslError, "private key load failed: " & opensslError())
      if SSL_CTX_check_private_key(ctx.ctx) != 1:
        raise newException(SslError,
          "certificate/private key mismatch: " & opensslError())

  proc ktlsSupported*(): bool =
    ## True when this kernel can attach the TLS ULP to a TCP socket, i.e.
    ## kTLS offload is at all possible. Always false off Linux.
    ##
    ## Necessary but not sufficient: engagement also needs OpenSSL with
    ## `enable-ktls`, a kTLS-capable cipher, and a socket-BIO backend.
    ## A false result here means the `tls` module is not loaded —
    ## `modprobe tls` (and loading it at boot) fixes it.
    when defined(linux):
      # The ULP can only be attached to an established TCP socket, so probe
      # with a throwaway loopback pair. Cheaper to ask than to guess.
      let srvFd = socket(AF_INET.cint, SOCK_STREAM.cint, 0)
      if srvFd.int < 0: return false
      defer: sockClose(srvFd)

      var one: cint = 1
      discard setsockopt(srvFd, SOL_SOCKET, SO_REUSEADDR, addr one,
                         sizeof(one).SockLen)
      var bindAddr: Sockaddr_in
      bindAddr.sin_family = AF_INET.int.uint8
      bindAddr.sin_port = 0
      bindAddr.sin_addr.s_addr = 0x0100007F'u32   # 127.0.0.1, network order
      if bindSocket(srvFd, cast[ptr SockAddr](addr bindAddr),
                   sizeof(bindAddr).SockLen) < 0:
        return false
      if listen(srvFd, 1) < 0: return false

      var boundAddr: Sockaddr_in
      var boundLen = sizeof(boundAddr).SockLen
      if getsockname(srvFd, cast[ptr SockAddr](addr boundAddr),
                      addr boundLen) < 0: return false

      let cliFd = socket(AF_INET.cint, SOCK_STREAM.cint, 0)
      if cliFd.int < 0: return false
      defer: sockClose(cliFd)
      if connect(cliFd, cast[ptr SockAddr](addr boundAddr),
                  sizeof(boundAddr).SockLen) < 0:
        return false

      let accFd = accept(srvFd, nil, nil)
      if accFd.int < 0: return false
      defer: sockClose(accFd)

      ktlsUlpAttach(cliFd)
    else:
      false

  proc alpnSelected*(conn: Connection): string =
    ## Negotiated ALPN protocol after the handshake, or "" if none.
    ## Safe to call pre-handshake (returns "").
    if conn.ssl == nil:
      return ""
    var data: ptr uint8 = nil
    var dlen: cuint = 0
    SSL_get0_alpn_selected(cast[SslPtr](conn.ssl), addr data, addr dlen)
    if data == nil or dlen == 0:
      return ""
    result = newString(dlen)
    let src = cast[ptr UncheckedArray[uint8]](data)
    for i in 0 ..< int(dlen):
      result[i] = char(src[i])

when not defined(windows):
  proc newServerTlsContext*(certFile, keyFile: string): SslContext =
    ## Creates a server-side TLS context loaded from the given PEM certificate
    ## and private key files. Raises `SslError` on failure.

    let tlsMethod = TLS_server_method()
    if tlsMethod == nil:
      raise newException(SslError, "TLS_server_method() failed")
    let ctx = SSL_CTX_new(tlsMethod)
    if ctx == nil:
      raise newException(SslError, "SSL_CTX_new() failed")

    if SSL_CTX_use_certificate_file(ctx, certFile.cstring, SSL_FILETYPE_PEM) != 1:
      let err = opensslError()
      SSL_CTX_free(ctx)
      raise newException(SslError, "certificate load failed: " & err)
    if SSL_CTX_use_PrivateKey_file(ctx, keyFile.cstring, SSL_FILETYPE_PEM) != 1:
      let err = opensslError()
      SSL_CTX_free(ctx)
      raise newException(SslError, "private key load failed: " & err)
    if SSL_CTX_check_private_key(ctx) != 1:
      let err = opensslError()
      SSL_CTX_free(ctx)
      raise newException(SslError, "certificate/private key mismatch: " & err)

    result = SslContext(ctx: ctx, role: TlsServer)

  proc newClientTlsContext*(verifyPeer = true): SslContext =
    ## Creates a client-side TLS context. With `verifyPeer` (the default) the
    ## peer certificate chain is verified against the system CA store, so
    ## untrusted / self-signed servers are rejected — set it to `false` only
    ## for self-signed or testing servers.
    let tlsMethod = TLS_client_method()
    if tlsMethod == nil:
      raise newException(SslError, "TLS_client_method() failed")
    let ctx = SSL_CTX_new(tlsMethod)
    if ctx == nil:
      raise newException(SslError, "SSL_CTX_new() failed")
    if verifyPeer:
      if SSL_CTX_set_default_verify_paths(ctx) != 1:
        SSL_CTX_free(ctx)
        raise newException(SslError, "SSL_CTX_set_default_verify_paths() failed")
      SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, nil)
    else:
      SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, nil)
    result = SslContext(ctx: ctx, role: TlsClient)

  proc wrapTls*(conn: Connection, ctx: SslContext, serverName = "") =
    ## Wrap an existing connected `Connection` in TLS and begin a non-blocking
    ## handshake. For a server this is used for implicit TLS (e.g. SMTP 465) or
    ## an in-place STARTTLS upgrade; for a client it must be called from the
    ## connect callback.
    ##
    ## For clients, pass `serverName` (the host that was connected to) to send
    ## SNI and enforce hostname verification — the peer certificate must match
    ## it in addition to the chain.
    ##
    ## The handshake completes asynchronously on the event loop; any data sent
    ## with `conn.send` before it completes is buffered and flushed once TLS is
    ## active.
    if conn.ssl != nil:
      return
    let ssl = SSL_new(ctx.ctx)
    if ssl == nil:
      raise newException(SslError, "SSL_new() failed")
    if ctx.role == TlsClient and ctx.resumption and ctx.lastSession != nil:
      # Offer the remembered session (carried over via new_session_cb):
      # without this the client never sends pre_shared_key.
      discard SSL_set_session(ssl, ctx.lastSession)
    when iouEnabled:
      # io_uring backend: TLS runs over memory BIOs. Ciphertext from the ring's
      # RECV completions is fed into the read BIO (see io/tcp), and SSL output is
      # drained from the write BIO and sent via SEND ops. No fd binding.
      let rbio = BIO_new(BIO_s_mem())
      let wbio = BIO_new(BIO_s_mem())
      if rbio == nil or wbio == nil:
        SSL_free(ssl)
        raise newException(SslError, "BIO_new() failed")
      SSL_set_bio(ssl, rbio, wbio)
    else:
      if SSL_set_fd(ssl, cint(conn.fd)) != 1:
        SSL_free(ssl)
        raise newException(SslError, "SSL_set_fd() failed")
      if ctx.ktlsMode != KtlsOff:
        # Permit kernel-TLS offload. OpenSSL engages only when the kernel and
        # the negotiated cipher cooperate; otherwise this is a no-op and
        # userspace crypto is used. `SSL_set_options` (not
        # `SSL_ctrl(SSL_CTRL_OPTIONS)`) so the bit-34 zerocopy-sendfile
        # option survives on ILP32 targets.
        var ops = SslOpEnableKtls
        if ctx.ktlsZerocopySendfile:
          ops = ops or SslOpEnableKtlsTxZerocopySendfile
        discard SSL_set_options(ssl, ops)
    if ctx.alpnWire.len > 0 and ctx.role == TlsClient:
      # Per-connection ALPN list; servers advertise via the SSL_CTX instead.
      if SSL_set_alpn_protos(ssl, cast[ptr uint8](ctx.alpnWire[0].addr),
                             cuint(ctx.alpnWire.len)) != 0:
        SSL_free(ssl)
        raise newException(SslError, "SSL_set_alpn_protos() failed")
    case ctx.role
    of TlsServer:
      SSL_set_accept_state(ssl)
    of TlsClient:
      SSL_set_connect_state(ssl)
      if serverName.len > 0:
        discard SSL_ctrl(ssl, SSL_CTRL_SET_TLSEXT_HOSTNAME, 0,
                         cast[pointer](serverName.cstring))   # SNI
        discard SSL_set1_host(ssl, serverName.cstring)        # hostname check
    conn.ssl = cast[pointer](ssl)
    conn.tlsState = TlsHandshaking
    conn.ktlsMode = ctx.ktlsMode
    conn.ktlsTxFinal = false
    conn.ktlsRxFinal = false
    # Clients must kick the handshake off by writing the ClientHello; servers
    # are driven by their first read event (accept) or STARTTLS upgrade.
    if ctx.role == TlsClient:
      discard conn.driveHandshake()

  proc isTlsActive*(conn: Connection): bool {.inline.} =
    ## True once the connection's TLS handshake has completed.
    conn.tlsState == TlsActive

  proc tlsSessionReused*(conn: Connection): bool {.inline.} =
    ## True when this connection resumed a cached TLS session instead of a
    ## full handshake. Only meaningful once `isTlsActive`; false otherwise.
    ## Used to verify `setSessionCache` resumption in tests.
    when defined(windows):
      false
    else:
      if conn.ssl == nil or conn.tlsState != TlsActive:
        return false
      SSL_session_reused(cast[SslPtr](conn.ssl)) == 1

  proc sessionCacheSize*(ctx: SslContext): int =
    ## Number of sessions currently in this ctx's session cache.
    ## Observability for resumption tests (grows after a full handshake as
    ## a client, or as a server with `setSessionCache`). Always 0 on Windows.
    when defined(windows):
      0
    else:
      int(SSL_CTX_sess_number(ctx.ctx))

  proc ktlsTxActive*(conn: Connection): bool =
    ## True when the kernel encrypts this connection's transmit path. This is
    ## what unlocks the zero-copy `sendfile(2)` path: only a kernel-encrypted
    ## socket may be handed raw file bytes, so a false result means file
    ## bodies fall back to a userspace `SSL_write` chunk loop.
    conn.ktlsTxOffloaded()

  proc ktlsRxActive*(conn: Connection): bool =
    ## True when the kernel decrypts this connection's receive path.
    conn.ktlsRxOffloaded()

  proc ktlsActive*(conn: Connection): bool =
    ## True when the kernel terminates TLS on this connection in either
    ## direction. False on memory-BIO backends (io_uring) and off Linux,
    ## which cannot offload at all.
    conn.ktlsTxActive() or conn.ktlsRxActive()

else:
  proc newServerTlsContext*(certFile, keyFile: string): SslContext =
    raise newException(SslError, "TLS is not supported on Windows")

  proc newClientTlsContext*(verifyPeer = true): SslContext =
    raise newException(SslError, "TLS is not supported on Windows")

  proc wrapTls*(conn: Connection, ctx: SslContext, serverName = "") =
    raise newException(SslError, "TLS is not supported on Windows")

  proc setAlpnProtocols*(ctx: SslContext, protos: openArray[string]) =
    raise newException(SslError, "TLS is not supported on Windows")

  proc alpnSelected*(conn: Connection): string = ""

  proc isTlsActive*(conn: Connection): bool {.inline.} = false

  proc configureKtls*(ctx: SslContext, mode: KtlsMode,
                      zerocopySendfile = false) =
    raise newException(SslError, "TLS is not supported on Windows")

  proc enableKtls*(ctx: SslContext, zerocopySendfile = false) =
    raise newException(SslError, "TLS is not supported on Windows")

  proc disableKtls*(ctx: SslContext) =
    raise newException(SslError, "TLS is not supported on Windows")

  proc setVerifyMode*(ctx: SslContext, mode: VerifyMode) =
    raise newException(SslError, "TLS is not supported on Windows")

  proc loadVerifyCaFile*(ctx: SslContext, caFile: string) =
    raise newException(SslError, "TLS is not supported on Windows")

  proc loadClientCert*(ctx: SslContext, certFile, keyFile: string) =
    raise newException(SslError, "TLS is not supported on Windows")

  proc setCiphers*(ctx: SslContext, ciphers: string) =
    raise newException(SslError, "TLS is not supported on Windows")

  proc setCipherSuites*(ctx: SslContext, suites: string) =
    raise newException(SslError, "TLS is not supported on Windows")

  proc setSessionCache*(ctx: SslContext, on: bool = true) =
    raise newException(SslError, "TLS is not supported on Windows")

  proc setSessionTimeout*(ctx: SslContext, secs: int) =
    raise newException(SslError, "TLS is not supported on Windows")

  proc setSessionIdContext*(ctx: SslContext, appId: string) =
    raise newException(SslError, "TLS is not supported on Windows")

  proc reloadCerts*(ctx: SslContext, certFile, keyFile: string) =
    raise newException(SslError, "TLS is not supported on Windows")

  proc tlsSessionReused*(conn: Connection): bool {.inline.} = false

  proc sessionCacheSize*(ctx: SslContext): int {.inline.} = 0

  proc ktlsSupported*(): bool = false

  proc ktlsActive*(conn: Connection): bool {.inline.} = false

  proc ktlsTxActive*(conn: Connection): bool {.inline.} = false

  proc ktlsRxActive*(conn: Connection): bool {.inline.} = false
