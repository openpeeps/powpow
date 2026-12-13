## UDP send cache + multicast tests.
import ../src/powpow
import ../src/powpow/net/udp
import ../src/powpow/net/common
import std/[unittest, os]

test "send_cache_hit_miss":
  let loop = newLoop()
  var dummy = loop.bindUdp("127.0.0.1", 19890,
    onData = proc(sender: Sockaddr_storage; data: openArray[byte]) = discard)
  check dummy.sendCacheLen() == 0
  check dummy.cacheHits == 0
  check dummy.cacheMisses == 0
  discard dummy.sendTo("hello", "127.0.0.1", 19891)
  check dummy.cacheMisses == 1
  check dummy.sendCacheLen() == 1
  discard dummy.sendTo("hello", "127.0.0.1", 19891)
  check dummy.cacheHits == 1
  check dummy.sendCacheLen() == 1
  discard dummy.sendTo("hello", "127.0.0.1", 19892)
  check dummy.sendCacheLen() == 2
  dummy.clearSendCache()
  check dummy.sendCacheLen() == 0
  dummy.close()
  loop.close()

test "multicast_join_leave_api":
  let loop = newLoop()
  var sock = loop.bindUdp("0.0.0.0", 19893,
    onData = proc(sender: Sockaddr_storage; data: openArray[byte]) = discard)
  check sock.setMulticastLoop(true) == true
  check sock.setMulticastTtl(1) == true
  check sock.setMulticastTtl(-1) == false
  check sock.setMulticastTtl(300) == false
  # Valid v4 join/leave round-trip (loopback interface ANY).
  check sock.joinMulticast("239.0.0.37") == true
  check sock.leaveMulticast("239.0.0.37") == true
  # Invalid literals never raise, just false.
  check sock.joinMulticast("not-an-ip") == false
  check sock.joinMulticast("") == false
  check sock.leaveMulticast("999.999.999.999") == false
  check sock.joinMulticast("239.0.0.37", "999.999.999.999") == false
  check sock.setMulticastIf("127.0.0.1") == true
  check sock.setMulticastIf("999.999.999.999") == false
  check sock.setMulticastIf("") == false
  sock.close()
  loop.close()

test "multicast_loopback_v4":
  # Loopback delivery needs a real multicast-capable interface; containers
  # and locked-down CI nets often have none (join succeeds, nothing ever
  # arrives). The token + resends tolerate loss and duplicates; when nothing
  # arrives by the deadline the data path is skipped instead of failed.
  # NOTE: `skip()` does not abort the test body, so the content check must
  # live in the `else` branch — anything after `skip()` still runs.
  let loop = newLoop()
  var got = false
  var recvData: seq[byte] = @[]
  let token = "mcast-ping-" & $getCurrentProcessId()
  var receiver: UdpSocket
  receiver = loop.bindUdp("0.0.0.0", 19894,
    onData = proc(sender: Sockaddr_storage; data: openArray[byte]) =
      if cast[string](@data) == token:
        recvData = @data
        got = true
        receiver.close()
        loop.stop())
  check receiver.joinMulticast("239.0.0.38") == true
  check receiver.setMulticastLoop(true) == true
  check receiver.setMulticastTtl(1) == true
  var sender = loop.bindUdp("127.0.0.1", 19895,
    onData = proc(sender: Sockaddr_storage; data: openArray[byte]) = discard)
  proc sendPing() =
    discard sender.sendTo(token, "239.0.0.38", 19894)
  discard loop.addTimer(50) do (id: int):
    sendPing()
  let resend = loop.addInterval(300) do (id: int):
    if not got:
      sendPing()
  var timedOut = false
  discard loop.addTimer(5000) do (id: int):
    timedOut = true
    receiver.close()
    sender.close()
    loop.stop()
  loop.run()
  loop.cancelTimer(resend)
  sender.close()
  if got:
    check cast[string](recvData) == token
  else:
    doAssert timedOut, "loopback should have either arrived or timed out"
    skip()
  loop.close()
