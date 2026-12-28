## tests/test_tls_policy.nim — TLS policy knobs for powpow (0.2.11 item 3).
##
## Covers: session resumption across connections sharing a client ctx,
## mTLS verify mode (require + reject paths), cipher/ciphersuite config,
## cert hot reload, and session-timeout validation.

import ../src/powpow
import std/[unittest, os]

const TestCert = """-----BEGIN CERTIFICATE-----
MIIDJTCCAg2gAwIBAgIUQ9SLaN1JcfaYyluaCXKsGhNnIa4wDQYJKoZIhvcNAQEL
BQAwFDESMBAGA1UEAwwJbG9jYWxob3N0MB4XDTI2MDgwMTE3MzA0OFoXDTM2MDcy
OTE3MzA0OFowFDESMBAGA1UEAwwJbG9jYWxob3N0MIIBIjANBgkqhkiG9w0BAQEF
AAOCAQ8AMIIBCgKCAQEAq4ro9mtmVj4qD9CQeHd9hCpIhw8zTO8jaWl/UI9OtTBS
vI2whQXQaZVCs46HG8Rgu6ANG1vq5oByUQdlBgjY43FF7QpBz/e+0XPMscdSduCE
mMQYx2WJ/3Zb3vbMDvphkTHW/tx+VddCUqIIAp/mUKC705Z3lG/pRtOXIOPMrc4t
2NoPrB0kqNAFrAwAPhjFg2Mf+vGdAOxjrU5GSP5Qi3MjlYL4D45PtUiLgTvuuBeE
OZbh7zXWNtZYQXqpzYYog187ATZpuOczAuY7cMfHUoQkWnCTdFveNQbG4m8nAmK1
9zHGnGGgD4jjrs+uPIn6LO5E+zzJvee+VmWJMwdrvwIDAQABo28wbTAdBgNVHQ4E
FgQUw3eKgdg8j4+CzZA2uo8HnPtptbMwHwYDVR0jBBgwFoAUw3eKgdg8j4+CzZA2
uo8HnPtptbMwDwYDVR0TAQH/BAUwAwEB/zAaBgNVHREEEzARgglsb2NhbGhvc3SH
BH8AAAEwDQYJKoZIhvcNAQELBQADggEBAIA+6ROUO4b+oAIQaHhxYMs0D2hHwHdI
uCDr62J24k3m4bVI8f8oJx3WD3Fcfn3qrQ71wMN2VUGzthgmMpn2DX2CXij4+srY
bC1Jl1qdIFtKl5qQKCdvYeHmeU0f5LOthHvCE9vNYnV+4dwegsGlXKmGbDjyHoM/
oar62mvSVYJB/DecAtbuHt9TuJsxFdgKVHBp/bcfJRsncj9Li6FMCrui/Vxda1KY
ceSa+lAGb5Wen43pAyTl9MsBqQrCTLRMHnDb6Bu2cJ8A6+2PeqeHG+QzKcCzaJEw
dl/RF6X9UQUNOyY5hNM4p7nrOqNHjrrwEBRIrLeP+VDQguOeIdGC3/k=
-----END CERTIFICATE-----
"""

const TestKey = """-----BEGIN PRIVATE KEY-----
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQCriuj2a2ZWPioP
0JB4d32EKkiHDzNM7yNpaX9Qj061MFK8jbCFBdBplUKzjocbxGC7oA0bW+rmgHJR
B2UGCNjjcUXtCkHP977Rc8yxx1J24ISYxBjHZYn/dlve9swO+mGRMdb+3H5V10JS
oggCn+ZQoLvTlneUb+lG05cg48ytzi3Y2g+sHSSo0AWsDAA+GMWDYx/68Z0A7GOt
TkZI/lCLcyOVgvgPjk+1SIuBO+64F4Q5luHvNdY21lhBeqnNhiiDXzsBNmm45zMC
5jtwx8dShCRacJN0W941BsbibycCYrX3McacYaAPiOOuz648ifos7kT7PMm9575W
ZYkzB2u/AgMBAAECggEABVRkB4qaW9yY6Z6Ka+ET2mrb5QJWZDIGhiG7zbtzb71d
cglEQ5Bvg2WanxczCxb6Bb+jw0atpiq1zTRZxwBjCLH+FllxZljlVKmbNvzL4EX6
ff/oYILpm4ZzCprdXSvEo0Jf/SbJmrjSO9ytO15PcBAxCxJg4GZCYlZ0RWvTx08/
Bij1aBRESLGATn2bA5ZA4CIojaVNQ3fyKADfE9PbAOxvjdPpXlE2k3ylRd2vhd8z
UWtHYCqA+GYheLY69Gx6qhy5BwQkHMcZ09mWCWf+xaH5eOB1eeNoJzKJKZQ+Sv/V
ejoOAaqvQVkGlbr4pxCTrs8IE10lyVie4WZctyHxsQKBgQDkH5NHC6AxhJDiqRDI
6BtTFZINYQSET3ShcCP/ZyiQMiv0+vq0v4zWn5hNhN82JVcLqXhl0kt4gwIT0qw3
EvyxT3VZhW65kPtRlCkJieILS320o8f4wfnQzA3jjRuAtSRSoM6wyrqA4gPvzqnM
D6u0Qt6IKJwkrd7POnHGi3KrrwKBgQDAgU84TyRp5S4PFcR7j2nT8a2y+BJSqToz
MIayVRJaDl+o3EVEmpfa8AbFqgQ+lyUnaZe7XDvh6oHpbTr984qQq/8ca09ElhKn
an8EOOiwBoMfdLPqzcOhwQ/PDlL5Zbk0abP1+3mI6OEY/twuPDhN1Bhipey2GW8k
X2pz3d/08QKBgQCp1jg39JfXRfL4TRaJ/QQa3zxVaZ2LQ/x5FJw4Uf0JHdFMGm78
kn+wajFhxULJdRNRQ2K3q9E0b5TkXTyJ5EDtYVLky0qcLSxul/fVeioobpOwIR+I
PCJZKRJOD4giUrowKji3trcTrTFxIFOZ8TDMi9xRUqqtRCVV8xUx1DATUQKBgD7O
cZBHkfPSyBI34eEGS1rQ8QEBGslJWSm2XVv1kYU8R02KgDb/0SenRC5daAEbww12
0ABa+Vad8kC8WJDeUokc9KDLChOweumQP1ybTJ+RoFo08zZaZ8dwe73sSHoCDEjj
a8mHgIGAqWBEVoXnM9+AoWweAnrvFWnij5K6AwWhAoGBAM7ZUnaWa7Y7Cp8zHFZV
07thnzAnt1BNxGwxT+e+DtThKQgn7GvPdIIoMI6dapHQc7gvq7yCbd7jIlqMGxht
Ej96vuq5B7s7RGFqwt0VkSC5JDAGMKFSj5pAzsgM/+hxW/TbcKeYPxknUdsPkcFA
K41fk5DdTExX/C2iR5wWzVbN
-----END PRIVATE KEY-----
"""

proc writePolicyCert(): tuple[cert, key: string] =
  let dir = getTempDir() / "powpow-tls-policy-test"
  discard existsOrCreateDir(dir)
  result.cert = dir / "test-cert.pem"
  result.key = dir / "test-key.pem"
  writeFile(result.cert, TestCert)
  writeFile(result.key, TestKey)

when not defined(windows):
  when not ntlsEnabled:
    test "tls_session_resumption":
      let (cert, key) = writePolicyCert()
      let serverCtx = newServerTlsContext(cert, key)
      serverCtx.setSessionCache(true)
      serverCtx.setSessionIdContext("powpow-test")
      let clientCtx = newClientTlsContext(verifyPeer = false)
      clientCtx.setSessionCache(true)
      let loop = newLoop()
      var reused1 = false
      var reused2 = false
      var done1, done2 = false

      var server: TcpServer
      server = newTcpServer(loop,
        onAccept = proc(conn: Connection) =
          conn.wrapTls(serverCtx)
        ,
        onData = proc(conn: Connection, data: openArray[byte]) =
          discard conn.send(data)
        ,
      )
      server.listen("127.0.0.1", 29911)

      proc secondConnect() =
        loop.connect("127.0.0.1", 29911,
          onConnect = proc(conn: Connection) =
            conn.wrapTls(clientCtx)
            discard conn.send("second")
          ,
          onData = proc(conn: Connection, data: openArray[byte]) =
            reused2 = conn.tlsSessionReused()
            done2 = true
            conn.close()
            server.close()
            loop.stop()
          ,
        )

      discard loop.addTimer(50) do (id: int):
        loop.connect("127.0.0.1", 29911,
          onConnect = proc(conn: Connection) =
            conn.wrapTls(clientCtx)
            discard conn.send("first")
          ,
          onData = proc(conn: Connection, data: openArray[byte]) =
            reused1 = conn.tlsSessionReused()
            done1 = true
            conn.close()
            # Tickets arrive post-handshake; give the client ctx time to
            # store the session before the second handshake.
            discard loop.addTimer(300) do (id2: int):
              secondConnect()
          ,
        )

      discard loop.addTimer(5000) do (id: int):
        server.close()
        loop.stop()

      loop.run()
      doAssert done1, "first TLS connection should complete"
      doAssert done2, "second TLS connection should complete"
      doAssert not reused1, "first handshake must be full, got reused=true"
      doAssert reused2, "second handshake should resume the session"
      loop.close()

  when not ntlsEnabled:
    test "tls_mtls_require_with_client_cert":
      let (cert, key) = writePolicyCert()
      let serverCtx = newServerTlsContext(cert, key)
      serverCtx.loadVerifyCaFile(cert)  # self-signed test cert is its own CA
      serverCtx.setVerifyMode(VerifyRequire)
      let loop = newLoop()
      var gotEcho = false

      var server: TcpServer
      server = newTcpServer(loop,
        onAccept = proc(conn: Connection) =
          conn.wrapTls(serverCtx)
        ,
        onData = proc(conn: Connection, data: openArray[byte]) =
          discard conn.send(data)
        ,
      )
      server.listen("127.0.0.1", 29912)

      discard loop.addTimer(50) do (id: int):
        let clientCtx = newClientTlsContext(verifyPeer = false)
        clientCtx.loadClientCert(cert, key)
        loop.connect("127.0.0.1", 29912,
          onConnect = proc(conn: Connection) =
            conn.wrapTls(clientCtx)
            discard conn.send("mtls hello")
          ,
          onData = proc(conn: Connection, data: openArray[byte]) =
            gotEcho = true
            conn.close()
            server.close()
            loop.stop()
          ,
        )

      discard loop.addTimer(5000) do (id: int):
        server.close()
        loop.stop()

      loop.run()
      doAssert gotEcho, "mTLS client with cert should get an echo"
      loop.close()

  when not ntlsEnabled:
    test "tls_mtls_require_rejects_bare_client":
      let (cert, key) = writePolicyCert()
      let serverCtx = newServerTlsContext(cert, key)
      serverCtx.loadVerifyCaFile(cert)
      serverCtx.setVerifyMode(VerifyRequire)
      let loop = newLoop()
      var clientGotData = false

      var server: TcpServer
      server = newTcpServer(loop,
        onAccept = proc(conn: Connection) =
          conn.wrapTls(serverCtx)
        ,
        onData = proc(conn: Connection, data: openArray[byte]) =
          discard conn.send(data)
        ,
      )
      server.listen("127.0.0.1", 29913)

      discard loop.addTimer(50) do (id: int):
        let clientCtx = newClientTlsContext(verifyPeer = false)
        # No client cert: the server must abort the handshake.
        loop.connect("127.0.0.1", 29913,
          onConnect = proc(conn: Connection) =
            conn.wrapTls(clientCtx)
            discard conn.send("no cert")
          ,
          onData = proc(conn: Connection, data: openArray[byte]) =
            clientGotData = true
          ,
          onClose = proc(conn: Connection) =
            server.close()
            loop.stop()
          ,
        )

      discard loop.addTimer(3000) do (id: int):
        server.close()
        loop.stop()

      loop.run()
      doAssert not clientGotData,
        "bare client must not exchange data with a VerifyRequire server"
      loop.close()

  when not ntlsEnabled:
    test "tls_cipher_config":
      let (cert, key) = writePolicyCert()
      let ctxA = newServerTlsContext(cert, key)
      ctxA.setCiphers("DEFAULT")  # must not raise
      ctxA.setCipherSuites("TLS_AES_128_GCM_SHA256")  # must not raise
      var rejected = 0
      try:
        ctxA.setCiphers("BOGUS-CIPHER-XYZ-NOPE")
      except SslError:
        inc rejected
      try:
        ctxA.setCipherSuites("BOGUS-SUITE-XYZ-NOPE")
      except SslError:
        inc rejected
      doAssert rejected == 2, "bogus cipher/suite must raise SslError"

      # A server restricted to DEFAULT still handshakes.
      let loop = newLoop()
      var gotEcho = false
      var server: TcpServer
      server = newTcpServer(loop,
        onAccept = proc(conn: Connection) =
          conn.wrapTls(ctxA)
        ,
        onData = proc(conn: Connection, data: openArray[byte]) =
          discard conn.send(data)
        ,
      )
      server.listen("127.0.0.1", 29914)

      discard loop.addTimer(50) do (id: int):
        let clientCtx = newClientTlsContext(verifyPeer = false)
        loop.connect("127.0.0.1", 29914,
          onConnect = proc(conn: Connection) =
            conn.wrapTls(clientCtx)
            discard conn.send("ciphers")
          ,
          onData = proc(conn: Connection, data: openArray[byte]) =
            gotEcho = true
            conn.close()
            server.close()
            loop.stop()
          ,
        )

      discard loop.addTimer(5000) do (id: int):
        server.close()
        loop.stop()

      loop.run()
      doAssert gotEcho, "handshake with DEFAULT ciphers should succeed"
      loop.close()

  test "tls_reload_certs":
    let (cert, key) = writePolicyCert()
    let serverCtx = newServerTlsContext(cert, key)
    serverCtx.reloadCerts(cert, key)  # same files: must not raise
    var rejected = false
    try:
      serverCtx.reloadCerts("/nonexistent/cert.pem", "/nonexistent/key.pem")
    except SslError:
      rejected = true
    doAssert rejected, "reload with bogus paths must raise SslError"

    # Previous cert stays installed: the server still serves.
    let loop = newLoop()
    var gotEcho = false
    var server: TcpServer
    server = newTcpServer(loop,
      onAccept = proc(conn: Connection) =
        conn.wrapTls(serverCtx)
      ,
      onData = proc(conn: Connection, data: openArray[byte]) =
        discard conn.send(data)
      ,
    )
    server.listen("127.0.0.1", 29915)

    discard loop.addTimer(50) do (id: int):
      let clientCtx = newClientTlsContext(verifyPeer = false)
      loop.connect("127.0.0.1", 29915,
        onConnect = proc(conn: Connection) =
          conn.wrapTls(clientCtx)
          discard conn.send("after reload")
        ,
        onData = proc(conn: Connection, data: openArray[byte]) =
          gotEcho = true
          conn.close()
          server.close()
          loop.stop()
        ,
      )

    discard loop.addTimer(5000) do (id: int):
      server.close()
      loop.stop()

    loop.run()
    doAssert gotEcho, "server must serve after reload"
    loop.close()

  when not ntlsEnabled:
    test "tls_session_timeout_validation":
      let (cert, key) = writePolicyCert()
      let ctx = newServerTlsContext(cert, key)
      ctx.setSessionTimeout(300)  # must not raise
      var rejected = false
      try:
        ctx.setSessionTimeout(-1)
      except SslError:
        rejected = true
      doAssert rejected, "negative session timeout must raise SslError"
      var badCtx = false
      try:
        ctx.setSessionIdContext("")
      except SslError:
        badCtx = true
      doAssert badCtx, "empty session id context must raise SslError"

  test "tls_load_verify_ca_rejects_bogus":
    let (cert, key) = writePolicyCert()
    let ctx = newServerTlsContext(cert, key)
    var rejected = false
    try:
      ctx.loadVerifyCaFile("/nonexistent/ca.pem")
    except SslError:
      rejected = true
    doAssert rejected, "bogus CA file must raise SslError"
