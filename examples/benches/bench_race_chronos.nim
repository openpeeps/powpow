# Micro-benchmark (Chronos baseline for bench_race.nim).
#
# Sequentially races sleepAsync(0) against sleepAsync(1000ms). Chronos
# `race` returns the winning future but does NOT cancel the loser, so
# the twin cancels the loser explicitly via cancelAndWait, matching the
# powpow race semantics (measured latency includes that extra tick:
# it is the idiomatic chronos cost of the same operation).
#
#   nim c -r examples/benches/bench_race_chronos.nim   (flags in bench_race_chronos.nims)

import std/[monotimes, times, algorithm, strformat]
import chronos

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
    let short = sleepAsync(chronos.milliseconds(0))
    let long = sleepAsync(chronos.milliseconds(1000))
    let w = await race(short, long)
    let loser = if w == short: long else: short
    await loser.cancelAndWait()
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
