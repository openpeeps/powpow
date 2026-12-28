## HttpSettings: ref-object runtime knobs, nil = const defaults.
import std/unittest
import ../src/powpow/proto/httpserver

suite "HttpSettings":
  test "nil settings apply the const defaults":
    let srv = newHttpServer(populate = false)
    srv.maxBodySize = 99
    srv.setKeepAliveTimeout(1)
    srv.applySettings(nil)
    check srv.maxBodySize == 0
    check srv.readTimeoutMs == DefaultReadTimeoutMs
    check srv.timeoutSweepMs == DefaultTimeoutSweepMs
    check srv.compressMinLen == 1024
    check srv.compressLevel == 6
    check not srv.compressEnabled
    check not srv.proxyProtocol

  test "defaultHttpSettings matches constructor defaults":
    let s = defaultHttpSettings()
    check s.keepAliveMs == DefaultKeepAliveMs
    check s.readTimeoutMs == DefaultReadTimeoutMs
    check s.timeoutSweepMs == DefaultTimeoutSweepMs
    check s.maxBodySize == 0
    check s.maxStreamBodySize == 0
    check s.minStreamBodySize == 0
    check s.maxFileSize == 0
    check s.maxFieldSize == 0
    check s.maxConnections == 0
    check s.maxPipelineDepth == 0
    check s.wsIdleTimeoutMs == 0
    check not s.compressEnabled
    check s.compressMinLen == 1024
    check s.compressLevel == 6
    check not s.proxyProtocol

  test "applySettings applies literally and passes at construction":
    let s = defaultHttpSettings()
    s.maxBodySize = 1234
    s.maxStreamBodySize = 5678
    s.minStreamBodySize = 9012
    s.maxFileSize = 345
    s.maxFieldSize = 678
    s.maxConnections = 42
    s.maxPipelineDepth = 7
    s.readTimeoutMs = 111
    s.wsIdleTimeoutMs = 222
    s.timeoutSweepMs = 333
    s.keepAliveMs = 444
    s.compressEnabled = true
    s.compressMinLen = 55
    s.compressLevel = 9
    s.proxyProtocol = true
    let srv = newHttpServer(populate = false, settings = s)
    check srv.maxBodySize == 1234
    check srv.maxStreamBodySize == 5678
    check srv.minStreamBodySize == 9012
    check srv.maxFileSize == 345
    check srv.maxFieldSize == 678
    check srv.maxConnections == 42
    check srv.maxPipelineDepth == 7
    check srv.readTimeoutMs == 111
    check srv.wsIdleTimeoutMs == 222
    check srv.timeoutSweepMs == 333
    check srv.compressEnabled
    check srv.compressMinLen == 55
    check srv.compressLevel == 9
    check srv.proxyProtocol

  test "applyOptions keeps its subset semantics":
    let srv = newHttpServer(populate = false)
    srv.minStreamBodySize = 77
    srv.compressMinLen = 88
    let o = defaultHttpServerOptions()
    srv.applyOptions(o)
    check srv.readTimeoutMs == DefaultReadTimeoutMs
    check srv.minStreamBodySize == 77
    check srv.compressMinLen == 88
