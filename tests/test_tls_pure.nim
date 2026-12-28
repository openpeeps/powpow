## tests/test_tls_pure.nim — pure-Nim TLS backend (ntls / nimcypher) tests.
##
## Only meaningful when built with the ntls backend (`-d:powpowNtls` or
## `--features:ntls`); under the OpenSSL backend this suite is empty.
## Covers end-to-end loopback echo (small + large payloads, exercising
## record fragmentation and the staged-ciphertext paths), peer
## verification against a CA file, ALPN negotiation, and the
## unsupported-knob SslError contract.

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

proc writeTestCert(): tuple[cert, key: string] =
  let dir = getTempDir() / "powpow-ntls-test"
  discard existsOrCreateDir(dir)
  result.cert = dir / "test-cert.pem"
  result.key = dir / "test-key.pem"
  writeFile(result.cert, TestCert)
  writeFile(result.key, TestKey)

when ntlsEnabled:
  proc pkt(data: openArray[byte]): string =
    result = newString(data.len)
    if data.len > 0:
      copyMem(addr result[0], unsafeAddr data[0], data.len)

  proc runEchoCase(port: int, payload: string, clientCtx: SslContext,
                   serverName = "", expectDone = true): string =
    ## Server echoes whatever it receives. Returns what the client got
    ## back; when `expectDone` is false the handshake must never complete
    ## (no app data either way).
    let (cert, key) = writeTestCert()
    let serverCtx = newServerTlsContext(cert, key)
    let loop = newLoop()
    var cliReceived = ""
    var done = false

    let server = newTcpServer(loop,
      onAccept = proc(conn: Connection) =
        conn.wrapTls(serverCtx)
      ,
      onData = proc(conn: Connection, data: openArray[byte]) =
        discard conn.send(data)
      ,
    )
    server.listen("127.0.0.1", port)

    discard loop.addTimer(50) do (id: int):
      loop.connect("127.0.0.1", port,
        onConnect = proc(conn: Connection) =
          conn.wrapTls(clientCtx, serverName)
          discard conn.send(payload)
        ,
        onData = proc(conn: Connection, data: openArray[byte]) =
          cliReceived.add(pkt(data))
          if cliReceived.len >= payload.len:
            done = true
            conn.close()
            server.close()
            loop.stop()
        ,
      )

    discard loop.addTimer(8000) do (id: int):
      server.close()
      loop.stop()

    loop.run()
    doAssert done == expectDone,
      "echo completion mismatch on port " & $port & ": done=" & $done
    loop.close()
    result = cliReceived

  test "ntls_loopback_echo_small_and_large":
    let small = newClientTlsContext(verifyPeer = false)
    check runEchoCase(29893, "ping", small) == "ping"

    var big = newString(100_000)
    for i in 0 ..< big.len:
      big[i] = char(byte(i mod 251))
    let large = newClientTlsContext(verifyPeer = false)
    check runEchoCase(29894, big, large) == big

  test "ntls_verify_peer_with_ca_file":
    let (cert, _) = writeTestCert()
    let clientCtx = newClientTlsContext(verifyPeer = true)
    clientCtx.loadVerifyCaFile(cert)
    check runEchoCase(29895, "ping", clientCtx, "localhost") == "ping"

  test "ntls_verify_peer_rejects_untrusted":
    let clientCtx = newClientTlsContext(verifyPeer = true)
    check runEchoCase(29896, "ping", clientCtx, "localhost",
                      expectDone = false) == ""

  test "ntls_alpn_negotiates_h2":
    let (cert, key) = writeTestCert()
    let serverCtx = newServerTlsContext(cert, key)
    serverCtx.setAlpnProtocols(["h2", "http/1.1"])
    let clientCtx = newClientTlsContext(verifyPeer = false)
    clientCtx.setAlpnProtocols(["h2", "http/1.1"])
    let loop = newLoop()
    var serverAlpn = "<unset>"
    var clientAlpn = "<unset>"
    var done = false
    let server = newTcpServer(loop,
      onAccept = proc(conn: Connection) =
        conn.wrapTls(serverCtx)
      ,
      onData = proc(conn: Connection, data: openArray[byte]) =
        serverAlpn = conn.alpnSelected()
        discard conn.send(data)
      ,
    )
    server.listen("127.0.0.1", 29897)
    discard loop.addTimer(50) do (id: int):
      loop.connect("127.0.0.1", 29897,
        onConnect = proc(conn: Connection) =
          conn.wrapTls(clientCtx)
          discard conn.send("ping")
        ,
        onData = proc(conn: Connection, data: openArray[byte]) =
          clientAlpn = conn.alpnSelected()
          done = true
          conn.close()
          server.close()
          loop.stop()
        ,
      )
    discard loop.addTimer(8000) do (id: int):
      server.close()
      loop.stop()
    loop.run()
    doAssert done, "ALPN echo should have completed"
    doAssert serverAlpn == "h2", "server ALPN mismatch: got '" & serverAlpn & "'"
    doAssert clientAlpn == "h2", "client ALPN mismatch: got '" & clientAlpn & "'"
    loop.close()

  test "ntls_supported_and_unsupported_knobs":
    let (cert, key) = writeTestCert()
    let serverCtx = newServerTlsContext(cert, key)
    let clientCtx = newClientTlsContext(verifyPeer = false)
    # Resumption + client-auth knobs are supported now: must not raise.
    serverCtx.setSessionCache(true)
    check serverCtx.resumption
    clientCtx.setSessionCache(true)
    check clientCtx.resumption
    clientCtx.setSessionTimeout(300)
    expect(SslError):
      clientCtx.setSessionTimeout(-1)
    serverCtx.setSessionIdContext("powpow-test")
    expect(SslError):
      serverCtx.setSessionIdContext("")
    clientCtx.loadClientCert(cert, key)
    serverCtx.setVerifyMode(VerifyRequire)
    serverCtx.setVerifyMode(VerifyPeer)
    # Still unsupported under ntls: TLS 1.2 cipher lists.
    expect(SslError):
      clientCtx.setCiphers("DEFAULT")
    expect(SslError):
      clientCtx.setCipherSuites("BOGUS-SUITE-XYZ-NOPE")
    clientCtx.setCipherSuites("TLS_AES_128_GCM_SHA256") # must not raise
    check clientCtx.sessionCacheSize() == 0
    check not ktlsSupported()
    let kr = newClientTlsContext(verifyPeer = false)
    kr.configureKtls(KtlsRequired)
    let dummy = new(Connection)
    expect(SslError):
      dummy.wrapTls(kr)

else:
  echo "SKIP test_tls_pure: ntls backend not enabled"
