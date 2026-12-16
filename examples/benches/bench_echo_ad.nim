# TCP echo benchmark (std/asyncdispatch + asyncnet baseline for bench_echo.nim).
#
# Same workload: 64B ping-pong, sequential then 8 concurrent connections,
# req/s + p50/p99 round-trip latency.
#
#   clue build examples/benches/bench_echo_ad.nim --release --out:bench/bin/bench_echo_ad
#   ./examples/bin/bench_echo_ad

import std/[monotimes, times, algorithm, strformat, asyncdispatch, asyncnet]

const
  Port = Port(18531)
  Msg = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" # 64B

proc recvExactly(s: AsyncSocket, n: int): Future[string] {.async.} =
  result = ""
  while result.len < n:
    let chunk = await s.recv(n - result.len)
    if chunk.len == 0:
      raise newException(IOError, "connection closed")
    result.add(chunk)

proc handle(s: AsyncSocket): Future[void] {.async.} =
  while not s.isClosed:
    let chunk =
      try:
        await recvExactly(s, Msg.len)
      except IOError:
        break
    if chunk.len == 0: break
    await s.send(chunk)

proc serve(): Future[void] {.async.} =
  let srv = newAsyncSocket()
  srv.setSockOpt(OptReuseAddr, true)
  srv.bindAddr(Port)
  srv.listen()
  while true:
    let c = await srv.accept()
    asyncCheck handle(c)

proc ping(n: int): Future[seq[int64]] {.async.} =
  let s = newAsyncSocket()
  await s.connect("127.0.0.1", Port)
  result = newSeqOfCap[int64](n)
  for _ in 0 ..< n:
    let t0 = getMonoTime()
    await s.send(Msg)
    discard await recvExactly(s, Msg.len)
    result.add((getMonoTime() - t0).inNanoseconds)
  s.close()

proc percentile(xs: seq[int64], p: float): float =
  let s = sorted(xs)
  s[min(s.high, int(p * float(s.len)))].float / 1000.0

proc report(name: string, lat: seq[int64]) =
  var totalUs = 0.0
  for x in lat: totalUs += x.float / 1000.0
  echo &"{name}: {float(lat.len) / (totalUs / 1_000_000.0):.0f} req/s  " &
    &"p50={percentile(lat, 0.5):.1f}us  p99={percentile(lat, 0.99):.1f}us  (n={lat.len})"

proc main(): Future[void] {.async.} =
  asyncCheck serve()
  await sleepAsync(50)

  block sequential:
    discard await ping(500) # warmup
    report("1 conn x 5000 sequential", await ping(5000))

  block concurrent:
    const C = 8
    const N = 1000
    var futs = newSeq[Future[seq[int64]]](C)
    for i in 0 ..< C:
      futs[i] = ping(N)
    var al: seq[int64] = @[]
    for f in await all(futs):
      for x in f:
        al.add(x)
    report($C & " conns x " & $N & " concurrent  ", al)

waitFor main()
