# A high-performance, event notification library for Nim.
#
# (c) 2026 George Lemon | MIT License
#          Made by Humans from OpenPeeps
#          https://github.com/openpeeps/powpow

## powpow/net/tls.nim: Non-blocking TLS over powpow Connections.
##
## This module lets you wrap a `Connection` in TLS, both as a server (implicit
## TLS on accept, or an in-place STARTTLS-style upgrade) and as a client
## (immediately after connect). The handshake is driven by the event loop's
## read/write notifications; once `TlsActive`, all reads/writes on the
## connection are transparently encrypted.
##
## Two backends, selected at compile time by the `ntls` feature
## (`when ntlsEnabled`, see powpow/types):
## - Default: OpenSSL (POSIX only; on Windows the API is present but
##   every call raises `SslError`). TLS 1.2/1.3, resumption, client
##   certificates, and kTLS offload are supported.
## - `ntls` (`-d:powpowNtls` / `--features:ntls`): pure Nim TLS 1.3 via
##   nimcypher, no libssl/libcrypto link, works on Windows. TLS 1.3
##   only, with stateless-ticket resumption and client authentication;
##   no early data (0-RTT) or kTLS offload (`KtlsRequired` raises).
##   DTLS stays OpenSSL-only and leaves the umbrella import under ntls
##   (import powpow/net/dtls directly to opt back in).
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
when not ntlsEnabled:
  import ./tlsapi
import std/tables
when ntlsEnabled:
  import pkg/nimcypher/tls/config
  import pkg/nimcypher/tls/keys
  import pkg/nimcypher/tls/verify
  import pkg/nimcypher/tls/enums
  import pkg/nimcypher/tls/handshake
  import pkg/nimcypher/tls/x509
  import pkg/nimcypher/tls/pem
  import pkg/nimcypher/utils
  import std/strutils
  import std/times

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
    role: TlsRole
    alpnProtos*: seq[string]
    ktlsMode*: KtlsMode
      ## Requested kernel-TLS policy. Set with `configureKtls`; applied to
      ## every `SSL*` that `wrapTls` creates on a socket-BIO backend, and
      ## ignored on memory-BIO backends (io_uring) where OpenSSL never sees
      ## the fd and so cannot offload. Under the ntls backend offload is
      ## impossible: `KtlsRequired` raises at `wrapTls`, others are inert.
    ktlsZerocopySendfile*: bool
      ## Additionally set `SSL_OP_ENABLE_KTLS_TX_ZEROCOPY_SENDFILE`. Only
      ## meaningful alongside a `KtlsMode` other than `KtlsOff`.
    resumption*: bool
      ## Auto-carry the latest session onto the next client connection
      ## (`setSessionCache`). Loop-affine: use a client ctx from one loop
      ## thread when resumption is on. Under ntls this carries the latest
      ## harvested PSK ticket instead of an OpenSSL session.
    when ntlsEnabled:
      verifyPeer: bool
        ## Client side: verify chain + hostname (see `skipVerify` in
        ## nimcypher). Server side: unused; the peer policy lives in
        ## `serverVerify` below (mTLS via `setVerifyMode`).
      roots: TrustStore
        ## Client trust anchors. System roots unless `loadVerifyCaFile`
        ## replaced them.
      suites: seq[CipherSuiteId]
        ## `setCipherSuites` restriction (empty = nimcypher defaults).
      certFile: string
        ## Server cert chain file (re-read by `reloadCerts`).
      keyFile: string
        ## Server private key file.
      chainPem: string
        ## Parsed-at-construct cert chain PEM (leaf first).
      key: PrivateKey
        ## Parsed server private key; validated against the leaf.
      lastTicket: SessionTicket
        ## Client side: latest harvested resumption ticket, offered on
        ## the next `wrapTls` when `resumption` is on.
      ticketKey: seq[byte]
        ## Server side: 32-byte stateless ticket sealing key.
      ticketsIssued: int
        ## Server side: tickets issued so far (sessionCacheSize).
      clientRoots: TrustStore
        ## Server side: trust anchors for client certificates.
      clientChainPem: string
        ## Client side: cert chain PEM from `loadClientCert`.
      clientKey: PrivateKey
        ## Client side: signing key matching clientChainPem's leaf.
      hasClientCert: bool
      serverVerify: VerifyMode
        ## Server-side peer policy (`setVerifyMode`).
      sessionTimeoutSecs: int
        ## -1 = unset. Server: issued ticket lifetime. Client: max
        ## accepted ticket age on top of the server-granted lifetime.
      sessionIdContext: string
        ## Stored for API compatibility; unused by TLS 1.3 PSK.
    else:
      ctx:  SslCtx
      alpnWire: string
      lastSession: SslSession
        ## Latest cached session (owned ref, freed on replace). Client side.

  SslError* = object of CatchableError

when ntlsEnabled:
  # Pure-Nim TLS 1.3 backend (nimcypher), same public API as the OpenSSL
  # backend below. TLS 1.3 only, with stateless-ticket PSK resumption
  # and client authentication; no early data (0-RTT) or kTLS offload.
  # Still-unsupported knobs (TLS 1.2 cipher lists, KtlsRequired) raise
  # SslError (loud over silent).
  proc raiseNtlsUnsupported(what: string) {.noreturn.} =
    raise newException(SslError,
      what & " is not supported by the ntls (pure Nim) TLS backend")

  proc loadServerPair(certFile, keyFile: string):
      tuple[chainPem: string, key: PrivateKey] =
    ## Read + validate a server cert/key pair. Raises SslError; on failure
    ## the caller keeps whatever pair it already had.
    try:
      result.chainPem = readFile(certFile)
    except IOError as e:
      raise newException(SslError, "certificate load failed: " & e.msg)
    try:
      result.key = loadPrivateKeyPem(readFile(keyFile))
    except IOError as e:
      raise newException(SslError, "private key load failed: " & e.msg)
    except ValueError as e:
      raise newException(SslError, "private key parse failed: " & e.msg)
    try:
      discard newPureServer(defaultServerConfig(), result.chainPem, result.key)
    except ValueError as e:
      raise newException(SslError,
        "certificate/private key mismatch: " & e.msg)

  proc setAlpnProtocols*(ctx: SslContext, protos: openArray[string]) =
    ## Advertise ALPN protocols. Same validation as the OpenSSL backend;
    ## selection itself happens inside the nimcypher handshake.
    if protos.len == 0:
      raise newException(SslError, "ALPN protocol list must not be empty")
    for p in protos:
      if p.len < 1 or p.len > 255:
        raise newException(SslError, "ALPN protocol name must be 1..255 bytes")
    ctx.alpnProtos = @protos

  proc configureKtls*(ctx: SslContext, mode: KtlsMode,
                      zerocopySendfile = false) =
    ## Stored for API parity. The ntls backend never offloads (userspace
    ## crypto only), so `KtlsRequired` fails at `wrapTls` instead.
    ctx.ktlsMode = mode
    ctx.ktlsZerocopySendfile = zerocopySendfile and mode != KtlsOff

  proc enableKtls*(ctx: SslContext, zerocopySendfile = false) =
    ctx.configureKtls(KtlsAuto, zerocopySendfile)

  proc disableKtls*(ctx: SslContext) =
    ctx.configureKtls(KtlsOff)

  proc setVerifyMode*(ctx: SslContext, mode: VerifyMode) =
    ## Client: VerifyNone disables chain+hostname checks; VerifyPeer and
    ## VerifyRequire both verify (hostname checks need a serverName at
    ## wrapTls). Server: selects the client-auth policy (none / optional
    ## / required) mirroring the OpenSSL backend.
    ctx.serverVerify = mode
    case mode
    of VerifyNone:
      ctx.verifyPeer = false
    of VerifyPeer, VerifyRequire:
      ctx.verifyPeer = true

  proc loadVerifyCaFile*(ctx: SslContext, caFile: string) =
    ## Add a trust-anchor bundle for verifying the peer (client certs on
    ## a server ctx, server certs on a client ctx).
    try:
      if ctx.role == TlsServer:
        ctx.clientRoots.addPemFile(caFile)
      else:
        ctx.roots.addPemFile(caFile)
    except IOError as e:
      raise newException(SslError, "CA file load failed: " & e.msg)
    except ValueError as e:
      raise newException(SslError, "CA file load failed: " & e.msg)

  proc loadClientCert*(ctx: SslContext, certFile, keyFile: string) =
    ## Install a certificate/key pair presented when the server asks for
    ## a client certificate (mTLS). Raises SslError on load, parse, or
    ## key/leaf mismatch.
    var chainPem: string
    try:
      chainPem = readFile(certFile)
    except IOError as e:
      raise newException(SslError, "certificate load failed: " & e.msg)
    var key: PrivateKey
    try:
      key = loadPrivateKeyPem(readFile(keyFile))
    except IOError as e:
      raise newException(SslError, "private key load failed: " & e.msg)
    except ValueError as e:
      raise newException(SslError, "private key parse failed: " & e.msg)
    let blocks = pemBlocks(chainPem)
    if blocks.len == 0:
      raise newException(SslError,
        "certificate load failed: no certificate in file")
    try:
      let leaf = parseCertificate(blocks[0])
      if not privateKeyMatchesSpki(key, leaf.tbs.spki):
        raise newException(SslError,
          "certificate/private key mismatch: key does not own the leaf")
    except ValueError as e:
      raise newException(SslError, "certificate load failed: " & e.msg)
    ctx.clientChainPem = chainPem
    ctx.clientKey = key
    ctx.hasClientCert = true

  proc setCiphers*(ctx: SslContext, ciphers: string) =
    raiseNtlsUnsupported("TLS 1.2 cipher lists (setCiphers)")

  proc setCipherSuites*(ctx: SslContext, suites: string) =
    ## Restrict the TLS 1.3 ciphersuites by name (comma-separated, e.g.
    ## `"TLS_AES_128_GCM_SHA256"`). Unknown names raise SslError.
    var parsed: seq[CipherSuiteId]
    for part in suites.split(','):
      let name = part.strip()
      if name.len == 0: continue
      case name
      of "TLS_AES_128_GCM_SHA256": parsed.add(TlsAes128GcmSha256)
      of "TLS_AES_256_GCM_SHA384": parsed.add(TlsAes256GcmSha384)
      of "TLS_CHACHA20_POLY1305_SHA256": parsed.add(TlsChacha20Poly1305Sha256)
      else:
        raise newException(SslError, "ciphersuite rejected: unknown suite " & name)
    if parsed.len == 0:
      raise newException(SslError, "ciphersuites rejected: empty list")
    ctx.suites = parsed

  proc setSessionCache*(ctx: SslContext, on: bool = true) =
    ## Enable session resumption: client ctxs carry the latest ticket
    ## onto the next connection; server ctxs issue stateless tickets.
    ## Loop-affine like the OpenSSL backend.
    ctx.resumption = on

  proc setSessionTimeout*(ctx: SslContext, secs: int) =
    ## Ticket lifetime (server) / max accepted ticket age (client).
    ## Raises SslError on negative values.
    if secs < 0:
      raise newException(SslError, "session timeout must be >= 0")
    ctx.sessionTimeoutSecs = secs

  proc setSessionIdContext*(ctx: SslContext, appId: string) =
    ## Accepted for API compatibility with the OpenSSL backend (which
    ## needs it for TLS <= 1.2 server resumption). TLS 1.3 PSK tickets
    ## do not use a session-id context, so it is validated and stored.
    if appId.len == 0 or appId.len > 32:
      raise newException(SslError, "session id context must be 1..32 bytes")
    ctx.sessionIdContext = appId

  proc reloadCerts*(ctx: SslContext, certFile, keyFile: string) =
    ## Hot-swap the certificate/key pair on a live server ctx. New
    ## handshakes use the new pair; existing connections are unaffected.
    ## Raises SslError on load/parse/mismatch; the previous pair stays.
    if ctx.role != TlsServer:
      raise newException(SslError, "reloadCerts requires a server context")
    let (chainPem, key) = loadServerPair(certFile, keyFile)
    ctx.certFile = certFile
    ctx.keyFile = keyFile
    ctx.chainPem = chainPem
    ctx.key = key

  proc ktlsSupported*(): bool =
    ## Always false under ntls: the record layer is userspace Nim crypto.
    false

  proc alpnSelected*(conn: Connection): string =
    ## Negotiated ALPN protocol after the handshake, or "" if none.
    if conn.pureTls == nil:
      return ""
    conn.pureTls.pureAlpn()

  proc newServerTlsContext*(certFile, keyFile: string): SslContext =
    ## Server context from PEM certificate chain + private key files.
    ## Raises SslError on load, parse, or key/leaf mismatch.
    let (chainPem, key) = loadServerPair(certFile, keyFile)
    let tk = randomBytes[32]()
    result = SslContext(role: TlsServer, certFile: certFile, keyFile: keyFile,
                        chainPem: chainPem, key: key, verifyPeer: true,
                        sessionTimeoutSecs: -1)
    result.ticketKey = newSeq[byte](32)
    for i in 0 ..< 32: result.ticketKey[i] = tk[i]

  proc newClientTlsContext*(verifyPeer = true): SslContext =
    ## Client context. With `verifyPeer` (default) the peer chain is
    ## verified against the system roots and the hostname (SNI name from
    ## `wrapTls`); set false only for self-signed or testing servers.
    result = SslContext(role: TlsClient, verifyPeer: verifyPeer,
                        sessionTimeoutSecs: -1)
    if verifyPeer:
      result.roots = loadSystemRoots()

  proc wrapTls*(conn: Connection, ctx: SslContext, serverName = "") =
    ## Wrap a connected `Connection` in TLS and begin a non-blocking
    ## handshake. For clients, `serverName` is sent as SNI and (when the
    ## ctx verifies) matched against the peer certificate; empty means
    ## no SNI and no hostname check. Raises SslError on setup failure
    ## (empty serverName never raises here; unknown suite/config does).
    if conn.pureTls != nil:
      return
    if ctx.ktlsMode == KtlsRequired:
      raise newException(SslError,
        "kTLS offload required but the ntls backend cannot offload")
    var session: PureTlsSession
    try:
      case ctx.role
      of TlsServer:
        var cfg = defaultServerConfig()
        # ALPN mirrors the OpenSSL backend: advertised only when the
        # user called setAlpnProtocols (nimcypher defaults to h2/http1.1,
        # which would silently switch HTTP/1.1 servers to h2 on peers
        # that offer it). Explicit h2 setups (http2conn) set it themselves.
        cfg.alpn = ctx.alpnProtos
        if ctx.suites.len > 0: cfg.suites = ctx.suites
        cfg.ticketKey = ctx.ticketKey
        cfg.ticketLifetime = if ctx.resumption:
          (if ctx.sessionTimeoutSecs >= 0: ctx.sessionTimeoutSecs else: 300)
        else:
          0
        cfg.clientAuth = case ctx.serverVerify
          of VerifyNone: caNone
          of VerifyPeer: caOptional
          of VerifyRequire: caRequired
        cfg.clientRoots = ctx.clientRoots
        session = newPureServer(cfg, ctx.chainPem, ctx.key)
        session.onTicketsIssued = proc(n: int) {.closure.} =
          ctx.ticketsIssued += n
      of TlsClient:
        var cfg = defaultClientConfigWithRoots(ctx.roots)
        cfg.skipVerify = not ctx.verifyPeer
        cfg.alpn = ctx.alpnProtos
        if ctx.suites.len > 0: cfg.suites = ctx.suites
        if ctx.resumption:
          var t = ctx.lastTicket
          if ctx.sessionTimeoutSecs >= 0 and t.obtainedAt > 0 and
              getTime().toUnix() - t.obtainedAt >=
                int64(ctx.sessionTimeoutSecs):
            t = SessionTicket() # past local timeout: full handshake
          cfg.ticket = t
        if ctx.hasClientCert:
          cfg.hasClientCert = true
          cfg.clientChainPem = ctx.clientChainPem
          cfg.clientKey = ctx.clientKey
        session = newPureClient(cfg, serverName)
        session.onTicket = proc(t: SessionTicket) {.closure.} =
          ctx.lastTicket = t
    except ValueError as e:
      raise newException(SslError, "TLS session setup failed: " & e.msg)
    conn.pureTls = session
    conn.tlsState = TlsHandshaking
    conn.ktlsMode = ctx.ktlsMode
    conn.ktlsTx = false
    conn.ktlsRx = false
    conn.ktlsTxFinal = true
    conn.ktlsRxFinal = true
    if ctx.role == TlsClient:
      discard conn.driveHandshake()

  proc isTlsActive*(conn: Connection): bool {.inline.} =
    conn.tlsState == TlsActive

  proc tlsSessionReused*(conn: Connection): bool {.inline.} =
    ## True when this connection resumed via an accepted PSK ticket.
    conn.pureTls != nil and conn.pureTls.pureResumed()

  proc sessionCacheSize*(ctx: SslContext): int =
    ## Client ctx: 1 when a resumption ticket is stored, else 0.
    ## Server ctx: number of stateless tickets issued so far (tickets
    ## are not stored server-side, so this is a counter, not a cache).
    case ctx.role
    of TlsClient:
      if ctx.lastTicket.identity.len > 0: 1 else: 0
    of TlsServer:
      ctx.ticketsIssued

  proc ktlsTxActive*(conn: Connection): bool =
    conn.ktlsTxOffloaded()

  proc ktlsRxActive*(conn: Connection): bool =
    conn.ktlsRxOffloaded()

  proc ktlsActive*(conn: Connection): bool =
    conn.ktlsTxActive() or conn.ktlsRxActive()

elif not defined(windows):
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

when not ntlsEnabled and not defined(windows):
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

when not ntlsEnabled and defined(windows):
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
