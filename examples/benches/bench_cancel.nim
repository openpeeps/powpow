# Micro-benchmark: cancellation latency.
#
# Each iteration starts a sleeper parked on a 60s timer, yields once so it
# is parked, then cancels it and measures from the cancel call until the
# CancelledError is observed at the await point. Sequential: exercises
# cancel propagation through the async driver, not throughput.
#
#   clue build examples/benches/bench_cancel.nim --release --out:bench/bin
#   ./examples/bin/bench_cancel

import std/[monotimes, times, algorithm, strformat]
import powpow/asyncio

proc percentile(xs: seq[int64], p: float): float =
  if xs.len == 0: return 0.0
  let s = sorted(xs)
  s[min(s.high, int(p * float(s.len)))].float / 1000.0

proc median(xs: seq[float]): float =
  let s = sorted(xs)
  s[s.len div 2]

proc sleeper(): Future[void] {.async.} =
  await sleepAsync(60_000)

proc benchOnce(n: int): Future[seq[int64]] {.async.} =
  result = newSeqOfCap[int64](n)
  for _ in 0 ..< n:
    let f = sleeper()
    await sleepAsync(0) # let the sleeper park on its timer
    let t0 = getMonoTime()
    f.cancel()
    try:
      await f
    except CancelledError:
      discard
    result.add((getMonoTime() - t0).inNanoseconds)

proc main(): Future[void] {.async.} =
  const N = 20_000
  const Reps = 3
  discard await benchOnce(1_000) # warmup
  var walls: seq[float] = @[]
  var allLat: seq[int64] = @[]
  for _ in 0 ..< Reps:
    let t0 = getMonoTime()
    let lat = await benchOnce(N)
    walls.add((getMonoTime() - t0).inMicroseconds.float / 1_000_000.0)
    allLat.add(lat)
  echo &"cancel settle: {float(N) / median(walls):.0f}/s (median)  p50={percentile(allLat, 0.5):.2f}us  p99={percentile(allLat, 0.99):.2f}us  (n={N}, reps={Reps})"

waitFor main()
