# TCP echo benchmark (Chronos baseline for bench_echo.nim).
#
# One server, sequential ping-pong then C concurrent connections.
# Own port (18533) so all three echo benches can run side by side:
#
#   nim c -r examples/benches/bench_echo_chronos.nim   (flags in bench_echo_chronos.nims)

import std/[monotimes, times, algorithm, strformat]
import chronos

const
  Addr = "127.0.0.1:18533"
  Msg = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" # 64B

proc handle(server: StreamServer, transp: StreamTransport) {.async: (raises: []).} =
  var buf = newSeq[byte](Msg.len)
  try:
    while true:
      await transp.readExactly(addr buf[0], Msg.len)
      discard await transp.write(Msg)
  except CatchableError:
    discard
  try:
    await transp.closeWait()
  except CatchableError:
    discard

proc ping(transp: StreamTransport, n: int): Future[seq[int64]] {.async.} =
  result = newSeqOfCap[int64](n)
  var buf = newSeq[byte](Msg.len)
  for _ in 0 ..< n:
    let t0 = getMonoTime()
    discard await transp.write(Msg)
    await transp.readExactly(addr buf[0], Msg.len)
    result.add((getMonoTime() - t0).inNanoseconds)

proc percentile(xs: seq[int64], p: float): float =
  let s = sorted(xs)
  s[min(s.high, int(p * float(s.len)))].float / 1000.0

proc report(name: string, lat: seq[int64]) =
  let totalUs = block:
    var t = 0i64
    for x in lat: t += x
    t.float / 1000.0
  echo &"{name}: {float(lat.len) / (totalUs / 1_000_000.0):.0f} req/s  " &
    &"p50={percentile(lat, 0.5):.1f}us  p99={percentile(lat, 0.99):.1f}us  (n={lat.len})"

proc main(): Future[void] {.async.} =
  let address = initTAddress(Addr)
  let srv = createStreamServer(address, handle)
  srv.start()
  await sleepAsync(chronos.milliseconds(50))

  block sequential:
    let s = await connect(address)
    discard await ping(s, 500) # warmup
    report("1 conn x 5000 sequential", await ping(s, 5000))
    await s.closeWait()

  block concurrent:
    const C = 8
    const N = 1000
    var conns = newSeq[StreamTransport](C)
    var futs = newSeq[Future[seq[int64]]](C)
    for i in 0 ..< C:
      conns[i] = await connect(address)
      futs[i] = ping(conns[i], N)
    var all: seq[int64] = @[]
    for f in futs:
      for x in await f:
        all.add(x)
    for c in conns:
      await c.closeWait()
    report($C & " conns x " & $N & " concurrent  ", all)

  srv.stop()
  # No join(): like the asyncdispatch baseline, the server is abandoned here
  # and the process exits. join() would wait on lingering handler transports.

waitFor main()
