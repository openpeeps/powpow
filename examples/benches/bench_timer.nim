# Micro-benchmark: sequential 1ms timer granularity.
#
# N sequential sleepAsync(1) round-trips. The reported excess over the
# requested 1000us shows timer wheel granularity plus poll wakeup cost
# per framework. Wall-bound by construction (N * 1ms minimum).
#
#   clue build examples/benches/bench_timer.nim --release --out:bench/bin
#   ./examples/bin/bench_timer

import std/[monotimes, times, algorithm, strformat]
import powpow/asyncio

proc percentile(xs: seq[int64], p: float): float =
  if xs.len == 0: return 0.0
  let s = sorted(xs)
  s[min(s.high, int(p * float(s.len)))].float / 1000.0

proc benchOnce(n: int): Future[seq[int64]] {.async.} =
  result = newSeqOfCap[int64](n)
  for _ in 0 ..< n:
    let t0 = getMonoTime()
    await sleepAsync(1)
    result.add((getMonoTime() - t0).inNanoseconds)

proc main(): Future[void] {.async.} =
  const N = 600
  const Reps = 3
  discard await benchOnce(50) # warmup
  var allLat: seq[int64] = @[]
  for _ in 0 ..< Reps:
    allLat.add(await benchOnce(N))
  let p50 = percentile(allLat, 0.5)
  echo &"sleep(1ms) sequential: p50={p50:.1f}us  excess={p50 - 1000.0:.1f}us  p99={percentile(allLat, 0.99):.1f}us  (n={N}, reps={Reps})"
  let (hits, allocs) = futurePoolStats()
  echo &"void-future pool: {hits} hits / {allocs} allocs"

waitFor main()
