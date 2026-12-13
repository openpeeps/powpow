# A high-performance, event notification library for Nim.
#
# (c) 2026 George Lemon | MIT License
#          Made by Humans from OpenPeeps
#          https://github.com/openpeeps/powpow

## powpow/net/tlsapi.nim — Minimal OpenSSL bindings used by powpow's TLS layer.
##
## Unlike `std/openssl` (which `dlopen`s a versioned `libssl` at runtime and can
## accidentally mix libraries), this module declares the handful of OpenSSL
## entry points powpow needs and links `libssl`/`libcrypto` directly at compile
## time, so the whole process always uses a single, deterministic TLS library.
##
## The bindings are declared with `{.importc.}` and no header, so they work as
## long as the linker can find `-lssl -lcrypto` (system, Homebrew, MacPorts, ...).

when not defined(windows):
  {.passL: "-lssl -lcrypto".}

type
  SslCtx* = pointer  ## `SSL_CTX*`
  SslPtr* = pointer  ## `SSL*`
  BioPtr* = pointer  ## `BIO*`

const
  SSL_FILETYPE_PEM* = 1
  SSL_VERIFY_NONE*  = 0
  SSL_VERIFY_PEER*  = 1

  SSL_ERROR_NONE*       = 0
  SSL_ERROR_SSL*        = 1
  SSL_ERROR_WANT_READ*  = 2
  SSL_ERROR_WANT_WRITE* = 3
  SSL_ERROR_SYSCALL*    = 5
  SSL_ERROR_ZERO_RETURN* = 6

proc TLS_server_method*(): pointer {.importc: "TLS_server_method".}
proc TLS_client_method*(): pointer {.importc: "TLS_client_method".}

proc SSL_CTX_new*(m: pointer): SslCtx {.importc: "SSL_CTX_new".}
proc SSL_CTX_free*(c: SslCtx) {.importc: "SSL_CTX_free".}
proc SSL_CTX_use_certificate_file*(c: SslCtx; file: cstring; typ: cint): cint {.
  importc: "SSL_CTX_use_certificate_file".}
proc SSL_CTX_use_PrivateKey_file*(c: SslCtx; file: cstring; typ: cint): cint {.
  importc: "SSL_CTX_use_PrivateKey_file".}
proc SSL_CTX_check_private_key*(c: SslCtx): cint {.
  importc: "SSL_CTX_check_private_key".}
proc SSL_CTX_set_verify*(c: SslCtx; mode: cint; cb: pointer) {.
  importc: "SSL_CTX_set_verify".}
proc SSL_CTX_set_default_verify_paths*(c: SslCtx): cint {.
  importc: "SSL_CTX_set_default_verify_paths".}
proc SSL_CTX_load_verify_locations*(c: SslCtx; caFile, caPath: cstring): cint {.
  importc: "SSL_CTX_load_verify_locations".}
proc SSL_CTX_set_cipher_list*(c: SslCtx; str: cstring): cint {.
  importc: "SSL_CTX_set_cipher_list".}
proc SSL_CTX_set_ciphersuites*(c: SslCtx; str: cstring): cint {.
  importc: "SSL_CTX_set_ciphersuites".}
proc SSL_CTX_set_session_id_context*(c: SslCtx; sidCtx: pointer;
                                      sidCtxLen: cuint): cint {.
  importc: "SSL_CTX_set_session_id_context".}
proc SSL_CTX_set_timeout*(c: SslCtx; t: clong): clong {.
  importc: "SSL_CTX_set_timeout".}
proc SSL_session_reused*(s: SslPtr): cint {.importc: "SSL_session_reused".}

const
  SSL_SESS_CACHE_OFF*    = 0.clong
  SSL_SESS_CACHE_CLIENT* = 1.clong
  SSL_SESS_CACHE_SERVER* = 2.clong
  SSL_SESS_CACHE_BOTH*   = 3.clong
  SSL_VERIFY_FAIL_IF_CLIENT_CERT* = 2.cint

proc SSL_new*(c: SslCtx): SslPtr {.importc: "SSL_new".}
proc SSL_free*(s: SslPtr) {.importc: "SSL_free".}
proc SSL_set_fd*(s: SslPtr; fd: cint): cint {.importc: "SSL_set_fd".}
proc SSL_set_bio*(s: SslPtr; rbio, wbio: BioPtr) {.importc: "SSL_set_bio".}
proc SSL_get_rbio*(s: SslPtr): BioPtr {.importc: "SSL_get_rbio".}
proc SSL_get_wbio*(s: SslPtr): BioPtr {.importc: "SSL_get_wbio".}
proc SSL_get_pending_write*(s: SslPtr): cint {.importc: "SSL_get_pending_write".}
proc BIO_new*(b: BioPtr): BioPtr {.importc: "BIO_new".}
proc BIO_s_mem*(): BioPtr {.importc: "BIO_s_mem".}
proc BIO_write*(b: BioPtr; buf: pointer; len: cint): cint {.importc: "BIO_write".}
proc BIO_read*(b: BioPtr; buf: pointer; len: cint): cint {.importc: "BIO_read".}
proc SSL_set_accept_state*(s: SslPtr) {.importc: "SSL_set_accept_state".}
proc SSL_set_connect_state*(s: SslPtr) {.importc: "SSL_set_connect_state".}
proc SSL_do_handshake*(s: SslPtr): cint {.importc: "SSL_do_handshake".}
proc SSL_read*(s: SslPtr; buf: pointer; num: cint): cint {.importc: "SSL_read".}
proc SSL_write*(s: SslPtr; buf: pointer; num: cint): cint {.importc: "SSL_write".}
proc SSL_shutdown*(s: SslPtr): cint {.importc: "SSL_shutdown".}
proc SSL_get_error*(s: SslPtr; ret: cint): cint {.importc: "SSL_get_error".}
proc SSL_ctrl*(s: SslPtr; cmd: cint; larg: clong; parg: pointer): cint {.
  importc: "SSL_ctrl".}
proc SSL_set1_host*(s: SslPtr; hostname: cstring): cint {.
  importc: "SSL_set1_host".}

const SSL_CTRL_SET_TLSEXT_HOSTNAME* = 55
  ## `SSL_set_tlsext_host_name` is a macro over `SSL_ctrl` in OpenSSL 1.1.1+/3,
  ## so it is not linkable; use SSL_ctrl with this command for SNI.

# ── Kernel TLS offload (RFC-less; OpenSSL ≥ 3.0 built with `enable-ktls`) ────
#
# `SSL_OP_ENABLE_KTLS` permits OpenSSL to move the record layer into the
# kernel once the handshake negotiates a kTLS-capable cipher (AES-GCM/CCM,
# ChaCha20-Poly1305, …) on a socket-BIO connection. When the kernel or the
# cipher does not cooperate, OpenSSL silently stays in userspace — setting
# the option never fails the handshake. Declared here (statically linked
# via `-lssl -lcrypto`) rather than taken from the `ktls` package, whose
# `openssl` module binds `libssl.so` through `dynlib` (see module docstring
# above about not mixing TLS libraries).

const
  SslOpEnableKtls* = 8'u64
    ## `SSL_OP_ENABLE_KTLS` = `SSL_OP_BIT(3)`.
  SslOpEnableKtlsTxZerocopySendfile* = 17179869184'u64
    ## `SSL_OP_ENABLE_KTLS_TX_ZEROCOPY_SENDFILE` = `SSL_OP_BIT(34)`.
    ## Lets `sendfile(2)` on the kTLS fd skip the in-kernel copy when a
    ## capable NIC owns the crypto; the file must not change while sending.
    ##
    ## Set through `SSL_set_options`, not `SSL_ctrl(SSL_CTRL_OPTIONS)`:
    ## the latter takes a `long` argument, so on ILP32 targets this bit-34
    ## value is truncated to zero and the flag is silently dropped.

# ── ALPN (RFC 7301, used by HTTP/2 RFC 7540 section 3.3) ─────────────────────
#
# Wire format is a sequence of length-prefixed protocol names, e.g. "h2" as
# `\x02h2`. The client sends its list; the server picks one via the select
# callback. `SSL_select_next_proto` implements NPN-style selection order.

const
  OPENSSL_NPN_UNSUPPORTED* = 0
  OPENSSL_NPN_NEGOTIATED* = 1
  OPENSSL_NPN_NO_OVERLAP* = 2

  SSL_TLSEXT_ERR_OK* = 0
  SSL_TLSEXT_ERR_ALERT_WARNING* = 1
  SSL_TLSEXT_ERR_ALERT_FATAL* = 2
  SSL_TLSEXT_ERR_NOACK* = 3

type
  AlpnSelectCb* = proc(ssl: SslPtr; outProto: ptr ptr uint8;
                       outlen: ptr uint8; input: ptr uint8;
                       inlen: cuint; arg: pointer): cint {.cdecl.}

proc SSL_CTX_set_alpn_protos*(ctx: SslCtx; protos: ptr uint8;
                              protosLen: cuint): cint {.
  importc: "SSL_CTX_set_alpn_protos".}
proc SSL_set_alpn_protos*(ssl: SslPtr; protos: ptr uint8;
                          protosLen: cuint): cint {.
  importc: "SSL_set_alpn_protos".}
proc SSL_get0_alpn_selected*(ssl: SslPtr; data: ptr ptr uint8;
                             len: ptr cuint) {.
  importc: "SSL_get0_alpn_selected".}
proc SSL_CTX_set_alpn_select_cb*(ctx: SslCtx; cb: AlpnSelectCb;
                                 arg: pointer): cint {.
  importc: "SSL_CTX_set_alpn_select_cb".}
proc SSL_select_next_proto*(outProto: ptr ptr uint8; outlen: ptr uint8;
                            server: ptr uint8; serverLen: cuint;
                            client: ptr uint8; clientLen: cuint): cint {.
  importc: "SSL_select_next_proto".}
proc SSL_get_SSL_CTX*(ssl: SslPtr): SslCtx {.importc: "SSL_get_SSL_CTX".}

proc ERR_get_error*(): culong {.importc: "ERR_get_error".}
proc ERR_error_string_n*(e: culong; buf: cstring; len: csize_t) {.
  importc: "ERR_error_string_n".}

proc opensslError*(): string =
  ## Most recent OpenSSL error from the queue, or "" if empty.
  ## Uses the length-bounded ERR_error_string_n (ERR_error_string's static
  ## buffer is not thread-safe, and the unbounded form can overflow a fixed
  ## buffer).
  let e = ERR_get_error()
  if e == 0: return ""
  var buf {.noinit.}: array[256, char]
  ERR_error_string_n(e, cast[cstring](addr buf[0]), buf.len.csize_t)
  result = $cast[cstring](addr buf[0])

# ── DTLS bindings ─────────────────────────────────────────────────────────────
#
# OpenSSL supports DTLS 1.2 (RFC 6347) via the DTLS_server_method /
# DTLS_client_method family. DTLS records ride datagrams, so the transport
# layer is a UDP socket rather than TCP.  The handshake is driven through
# memory BIOs the same way the io_uring TLS path already does for TCP:
# ciphertext is fed into a read BIO; SSL_do_handshake / SSL_read /
## SSL_write output is drained from a write BIO and sent via sendto.

const
  DTLS1_2_VERSION* = 0xFEFD
    ## `DTLS1_2_VERSION` — minimum and maximum supported version.

  SSL_CTRL_SET_MIN_PROTO_VERSION* = 123
  SSL_CTRL_SET_MAX_PROTO_VERSION* = 124
  SSL_CTRL_SET_MTU* = 17

  DTLS_CTRL_GET_TIMEOUT* = 73
  DTLS_CTRL_HANDLE_TIMEOUT* = 74
  DTLS_CTRL_SET_LINK_MTU* = 120

  SSL_OP_COOKIE_EXCHANGE* = 1'u64 shl 13
    ## Enable the DTLS cookie exchange on the server side.  When set, the
    ## server issues a HelloVerifyRequest carrying an HMAC cookie before
    ## allocating session state — stateless DoS mitigation per RFC 6347 §4.2.

proc DTLS_server_method*(): pointer {.importc: "DTLS_server_method".}
proc DTLS_client_method*(): pointer {.importc: "DTLS_client_method".}

proc SSL_CTX_set_options*(ctx: SslCtx; options: uint64): uint64 {.
  importc: "SSL_CTX_set_options".}
proc SSL_set_options*(ssl: SslPtr; options: uint64): uint64 {.
  importc: "SSL_set_options".}

proc SSL_CTX_ctrl*(ctx: SslCtx; cmd: cint; larg: clong;
                   parg: pointer): clong {.importc: "SSL_CTX_ctrl".}

const
  SSL_CTRL_SET_SESS_CACHE_MODE* = 44.cint
    ## `SSL_CTX_set_session_cache_mode` is a macro over `SSL_CTX_ctrl` in
    ## OpenSSL 1.1.1+/3, so it is not linkable; use `SSL_CTX_ctrl` directly
    ## (same pattern as `SSL_CTRL_SET_TLSEXT_HOSTNAME` above).
  SSL_CTRL_SESS_NUMBER* = 20.cint
    ## For `SSL_CTX_sess_number` (also a macro over `SSL_CTX_ctrl`).

proc SSL_CTX_sess_number*(c: SslCtx): clong =
  ## `SSL_CTX_sess_number` is a macro over `SSL_CTX_ctrl` — call it directly.
  SSL_CTX_ctrl(c, SSL_CTRL_SESS_NUMBER, 0, nil)

proc RAND_bytes*(buf: pointer; num: cint): cint {.importc: "RAND_bytes".}

type
  DtlsCookieGenerateCb* = proc(ssl: SslPtr; cookie: ptr UncheckedArray[byte];
                                cookieLen: ptr cuint): cint {.cdecl.}
  DtlsCookieVerifyCb* = proc(ssl: SslPtr; cookie: ptr UncheckedArray[byte];
                              cookieLen: cuint): cint {.cdecl.}

proc SSL_CTX_set_cookie_generate_cb*(ctx: SslCtx;
    cb: DtlsCookieGenerateCb) {.importc: "SSL_CTX_set_cookie_generate_cb".}
proc SSL_CTX_set_cookie_verify_cb*(ctx: SslCtx;
    cb: DtlsCookieVerifyCb) {.importc: "SSL_CTX_set_cookie_verify_cb".}

# ── Session resumption (client-side auto-carry) ─────────────────────────────
#
# OpenSSL clients do NOT offer cached sessions automatically: `s->session`
# for a fresh SSL is empty and `ssl_get_new_session` never consults the ctx
# cache, so `pre_shared_key` is never sent. The application must carry the
# session itself (`SSL_get1_session` → `SSL_set_session`), ideally via the
# `new_session_cb` hook (see `SSL_get_session(3)` notes on late TLS 1.3
# tickets). powpow wires that hook up in `net/tls.setSessionCache`.

type
  SslSession* = pointer  ## `SSL_SESSION*`

  NewSessionCb* = proc(ssl: SslPtr; sess: SslSession): cint {.cdecl.}

proc SSL_get1_session*(s: SslPtr): SslSession {.importc: "SSL_get1_session".}
proc SSL_SESSION_free*(s: SslSession) {.importc: "SSL_SESSION_free".}
proc SSL_SESSION_up_ref*(s: SslSession): cint {.importc: "SSL_SESSION_up_ref".}
proc SSL_set_session*(s: SslPtr; session: SslSession): cint {.
  importc: "SSL_set_session".}
proc SSL_CTX_sess_set_new_cb*(ctx: SslCtx; cb: NewSessionCb) {.
  importc: "SSL_CTX_sess_set_new_cb".}

# ── HMAC (cookie integrity) ───────────────────────────────────────────────────

type EvpMdPtr* = pointer  ## `EVP_MD*`

proc EVP_sha256*(): EvpMdPtr {.importc: "EVP_sha256".}

proc HMAC*(evp_md: EvpMdPtr; key: pointer; key_len: cint;
           data: pointer; data_len: cint;
           md: ptr UncheckedArray[byte]; md_len: ptr cuint): pointer {.
  importc: "HMAC".}

const
  CookieSecretLen* = 32
  CookieMacLen* = 16

# ── SSL ex_data (per-object app data) ─────────────────────────────────────────
#
# `SSL_get_ex_new_index` is a macro over `CRYPTO_get_ex_new_index` (OpenSSL
# 1.1+/3), so bind the crypto-layer function and pass CRYPTO_EX_INDEX_SSL.

const CRYPTO_EX_INDEX_SSL* = 0.cint

proc CRYPTO_get_ex_new_index*(cls: cint; argl: clong; argp: pointer;
                              newCb, dupCb, freeCb: pointer): cint {.
  importc: "CRYPTO_get_ex_new_index".}
proc SSL_set_ex_data*(ssl: SslPtr; idx: cint; arg: pointer): cint {.
  importc: "SSL_set_ex_data".}
proc SSL_get_ex_data*(ssl: SslPtr; idx: cint): pointer {.
  importc: "SSL_get_ex_data".}

const SSL_OP_NO_QUERY_MTU* = 1'u64 shl 12
  ## Memory BIOs cannot report an MTU; pair with DTLS_set_link_mtu.

# ── RSA (SSH host keys, RSASSA-PKCS1-v1_5 sign/verify) ───────────────────────
#
# Minimal BIGNUM/RSA entry points. Same convention as the rest of this
# module: `{.importc.}` with no header, link `-lssl -lcrypto` at compile
# time (see top of file), so the process uses one deterministic TLS lib.

type
  Rsa* = pointer    ## `RSA*`
  Bignum* = pointer ## `BIGNUM*`

const
  NID_sha256* = 672 ## digest selector for RSA_sign/RSA_verify, SHA-256
  NID_sha512* = 674 ## digest selector for RSA_sign/RSA_verify, SHA-512

proc RSA_new*(): Rsa {.importc: "RSA_new".}
proc RSA_free*(r: Rsa) {.importc: "RSA_free".}
proc BN_bin2bn*(s: pointer; len: cint; ret: Bignum): Bignum {.
  importc: "BN_bin2bn".}
proc BN_free*(b: Bignum) {.importc: "BN_free".}
proc RSA_set0_key*(r: Rsa; n, e, d: Bignum): cint {.
  importc: "RSA_set0_key".}
proc RSA_verify*(typ: cint; m: pointer; m_len: cuint; sigbuf: pointer;
                 siglen: cuint; rsa: Rsa): cint {.importc: "RSA_verify".}
proc RSA_sign*(typ: cint; m: pointer; m_len: cuint; sigret: pointer;
               siglen: ptr cuint; rsa: Rsa): cint {.importc: "RSA_sign".}
