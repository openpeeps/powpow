import unittest
import powpow/asyncio

const UdpPort = 18560

suite "udp + dns":
  test "resolveHost numeric literal":
    proc go(): Future[seq[string]] {.async.} =
      return await resolveHost("127.0.0.1", 80)
    check waitFor(go()) == @["127.0.0.1"]

  test "resolveHost localhost":
    proc go(): Future[seq[string]] {.async.} =
      return await resolveHost("localhost", 80)
    let addrs = waitFor(go())
    check "127.0.0.1" in addrs

  test "udp echo round-trips with sender":
    proc go(): Future[tuple[data: string, host: string]] {.async.} =
      let srv = bindAsyncUdp("127.0.0.1", UdpPort)
      let cli = connectAsyncUdp("127.0.0.1", UdpPort)
      await sleepAsync(20)
      await cli.send("ping-udp")
      let (data, sender) = await withTimeout(srv.recvFrom(), 5_000)
      check data == "ping-udp"
      await srv.sendTo("pong-udp", sender.host, sender.port)
      let (back, _) = await withTimeout(cli.recvFrom(), 5_000)
      let host = sender.host
      cli.close()
      srv.close()
      return (back, host)
    let (back, host) = waitFor(go())
    check back == "pong-udp"
    check host == "127.0.0.1"
