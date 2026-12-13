## UDP send cache + multicast tests.
import ../src/powpow
import ../src/powpow/net/udp
import ../src/powpow/net/common
import std/[unittest]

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
  sock.close()
  loop.close()

test "multicast_loopback_v4":
  let loop = newLoop()
  var got = false
  var recvData: seq[byte] = @[]
  var receiver: UdpSocket
  receiver = loop.bindUdp("0.0.0.0", 19894,
    onData = proc(sender: Sockaddr_storage; data: openArray[byte]) =
      recvData = @data
      got = true
      receiver.close()
      loop.stop())
  check receiver.joinMulticast("239.0.0.38") == true
  check receiver.setMulticastLoop(true) == true
  check receiver.setMulticastTtl(1) == true
  var sender = loop.bindUdp("127.0.0.1", 19895,
    onData = proc(sender: Sockaddr_storage; data: openArray[byte]) = discard)
  discard loop.addTimer(50) do (id: int):
    discard sender.sendTo("mcast-ping", "239.0.0.38", 19894)
  # Some CI nets (containers, VMs) have no multicast route: join succeeds
  # but the looped-back datagram never arrives. API coverage lives in the
  # test above; skip the data path here instead of failing the suite.
  var timedOut = false
  discard loop.addTimer(3000) do (id: int):
    timedOut = true
    receiver.close()
    sender.close()
    loop.stop()
  loop.run()
  sender.close()
  if not got:
    doAssert timedOut, "loopback should have either arrived or timed out"
    loop.close()
    skip()
  check cast[string](recvData) == "mcast-ping"
  loop.close()
