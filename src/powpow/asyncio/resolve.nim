# Async DNS resolution on top of powpow's in-loop resolver.
#
# `powpow/net/dns.resolveAddrAsync` returns a `std` future; this module wraps
# the same callback API (`resolveAddr`) in asyncio futures so user code never
# touches two future types. Numeric literals and `/etc/hosts` hits settle
# without any DNS I/O; real queries run on the loop (never blocking it).

from ../net/common import Sockaddr_storage, SOCK_STREAM
from ../net/dns import resolveAddr, DnsError
from ../net/tcp import formatIp
import ./futures
import ./eventloop as asyncloop
export futures
export DnsError

proc resolveHost*(address: string, port: int,
    loop: Loop = nil): Future[seq[string]] =
  ## Resolve `address` to numeric IP literals (`["127.0.0.1"]`, …) on `loop`.
  ## `port` is only used for resolution; it is not part of the result.
  ## Failures raise `DnsError`.
  let lp = resolveLoop(loop)
  result = newFuture[seq[string]]("resolveHost")
  let fut = result
  resolveAddr(lp, address, port, SOCK_STREAM,
    proc(addrs: seq[Sockaddr_storage]; err: string) =
      if fut.finished:
        return
      if err.len > 0:
        fut.fail(newException(DnsError, err))
      else:
        var hosts: seq[string] = @[]
        for a in addrs:
          let h = formatIp(a)
          if h.len > 0:
            hosts.add(h)
        fut.complete(hosts))
