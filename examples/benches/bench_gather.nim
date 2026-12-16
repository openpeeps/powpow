# Capacity scaling: N concurrent `sleepAsync` tasks gathered at once.
#
# Mirrors the powpow event-loop capacity table (throughput + p50/p99 of task
# latency). Run with an optimized build:
#
#   clue build examples/benches/bench_gather.nim --release --out:bench/bin
#   ./examples/bin/bench_gather

import std/[monotimes, times, algorithm, strformat]
import powpow/asyncio

proc benchN(n: int): Future[seq[int64]] {.async.} =
  var futs = newSeq[Future[void]](n)
  let t0 = getMonoTime()
  for i in 0 ..< n:
    futs[i] = sleepAsync(1)
  await allFutures(futs)
  let dt = getMonoTime() - t0
  result = @[dt.inMicroseconds]

proc main(): Future[void] {.async.} =
  echo &"""{"n":>6}  {"throughput":>12}  {"wall":>10}"""
  for n in [100, 500, 1000, 2000, 4000, 8000]:
    discard await benchN(100) # warmup
    let t0 = getMonoTime()
    var futs = newSeq[Future[void]](n)
    for i in 0 ..< n:
      futs[i] = sleepAsync(1)
    await allFutures(futs)
    let dt = (getMonoTime() - t0).inMicroseconds.float / 1_000_000.0
    echo &"{n:>6}  {float(n) / dt:>10.0f}/s  {dt * 1000.0:>8.1f}ms"
  let (hits, allocs) = futurePoolStats()
  echo &"void-future pool: {hits} hits / {allocs} allocs"

waitFor main()
