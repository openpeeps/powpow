# Micro-benchmark (Chronos baseline for bench_timer.nim).
#
# Same workload on Chronos: N sequential sleepAsync(1ms) round-trips,
# excess over the requested 1000us reported.
#
#   nim c -r examples/benches/bench_timer_chronos.nim   (flags in bench_timer_chronos.nims)

import std/[monotimes, times, algorithm, strformat]
import chronos

proc percentile(xs: seq[int64], p: float): float =
  if xs.len == 0: return 0.0
  let s = sorted(xs)
  s[min(s.high, int(p * float(s.len)))].float / 1000.0

proc benchOnce(n: int): Future[seq[int64]] {.async.} =
  result = newSeqOfCap[int64](n)
  for _ in 0 ..< n:
    let t0 = getMonoTime()
    await sleepAsync(chronos.milliseconds(1))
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

waitFor main()
