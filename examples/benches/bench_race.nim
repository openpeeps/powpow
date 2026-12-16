# Micro-benchmark: first-settle racing (race + loser cancellation).
#
# Sequentially races sleepAsync(0) against sleepAsync(1000). powpow's
# `race` cancels the loser before returning, so the measured latency
# includes first-settle detection plus loser cancellation, back to back.
# A 1s timer is pending throughout: the empty-selector fast path is inert.
#
#   clue build examples/benches/bench_race.nim --release --out:bench/bin
#   ./examples/bin/bench_race

import std/[monotimes, times, algorithm, strformat]
import powpow/asyncio

proc percentile(xs: seq[int64], p: float): float =
  if xs.len == 0: return 0.0
  let s = sorted(xs)
  s[min(s.high, int(p * float(s.len)))].float / 1000.0

proc median(xs: seq[float]): float =
  let s = sorted(xs)
  s[s.len div 2]

proc benchOnce(n: int): Future[seq[int64]] {.async.} =
  result = newSeqOfCap[int64](n)
  for _ in 0 ..< n:
    let t0 = getMonoTime()
    let short = sleepAsync(0)
    let long = sleepAsync(1000)
    await race(@[short, long])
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
  echo &"race+cancel loser: {float(N) / median(walls):.0f}/s (median)  p50={percentile(allLat, 0.5):.2f}us  p99={percentile(allLat, 0.99):.2f}us  (n={N}, reps={Reps})"

waitFor main()
