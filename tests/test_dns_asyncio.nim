## tests/test_dns_asyncio.nim — `resolve*Async` under `--features:asyncio`.
##
## Same surface as `test_dns_async.nim`, but the futures are
## `powpow/asyncio` ones driven by our `waitFor` (no `std/asyncdispatch`).
## Build with the flag, e.g.:
##   clue build tests/test_dns_asyncio.nim --features:asyncio --out:/tmp/dnsaio
##
## Covers: owned-loop one-shots (IP literal, /etc/hosts) and a loop-taking
## future pumped by `waitFor` itself (no manual pump helper needed).

when not defined(features.powpow.asyncio):
  {.warning: "test_dns_asyncio requires --features:asyncio; skipping.".}
else:
  import ../src/powpow
  import powpow/asyncio
  import std/[unittest, strutils]

  suite "dns asyncio path":
    test "owned numeric literal, no I/O":
      proc go(): Future[seq[Sockaddr_storage]] {.async.} =
        return await resolveAddrAsync("10.1.2.3", 8080, SOCK_STREAM)
      let addrs = waitFor(go())
      check addrs.len == 1

    test "owned localhost via hosts file":
      proc go(): Future[seq[string]] {.async.} =
        return await resolveHost("localhost", 80)
      check "127.0.0.1" in waitFor(go())

    test "loop-taking future resolves on an explicit loop":
      let lp = newLoop()
      let fut = resolveAddrAsync(lp, "127.0.0.1", 80, SOCK_STREAM)
      let addrs = waitFor(fut, lp)
      check addrs.len == 1
      closeLoop(lp)

    test "invalid literal raises DnsError (offline failure path)":
      let lp = newLoop()
      proc go(): Future[void] {.async.} =
        discard await resolveAddrAsync(lp, "999.999.999.999", 80, SOCK_STREAM)
      expect DnsError:
        waitFor(go(), lp)
      closeLoop(lp)
