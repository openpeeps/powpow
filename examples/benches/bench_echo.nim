# TCP echo benchmark: req/s + p50/p99 round-trip latency over `AsyncStream`.
#
# One server, sequential ping-pong then C concurrent connections:
#
#   clue build examples/benches/bench_echo.nim --release --out:bench/bin
#   ./examples/bin/bench_echo

import std/[monotimes, times, algorithm, strformat]
import powpow/asyncio

const
  Port = 18531
  Msg = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" # 64B

proc handle(s: AsyncStream): Future[void] {.async.} =
  while not s.isClosed:
    let chunk =
      try:
        await s.recvExactly(Msg.len)
      except AsyncStreamClosedError:
        break
    await s.send(chunk)

proc ping(s: AsyncStream, n: int): Future[seq[int64]] {.async.} =
  result = newSeqOfCap[int64](n)
  for _ in 0 ..< n:
    let t0 = getMonoTime()
    await s.send(Msg)
    discard await s.recvExactly(Msg.len)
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
  let srv = serve("127.0.0.1", Port, handle)
  await sleepAsync(50)

  block sequential:
    let s = await connectAsync("127.0.0.1", Port)
    discard await ping(s, 500) # warmup
    report("1 conn x 5000 sequential", await ping(s, 5000))
    s.close()

  block concurrent:
    const C = 8
    const N = 1000
    var futs = newSeq[Future[seq[int64]]](C)
    for i in 0 ..< C:
      let s = await connectAsync("127.0.0.1", Port)
      futs[i] = ping(s, N)
    var all: seq[int64] = @[]
    for f in futs:
      for x in await f:
        all.add(x)
    report($C & " conns x " & $N & " concurrent  ", all)

  let (hits, allocs) = futurePoolStats()
  echo &"void-future pool: {hits} hits / {allocs} allocs"

  srv.close()

waitFor main()
