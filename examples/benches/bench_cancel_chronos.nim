# Micro-benchmark (Chronos baseline for bench_cancel.nim).
#
# Same workload on Chronos: sleeper parked on a 60s timer, one yield,
# then cancelSoon and measure until CancelledError is observed.
# Chronos cancellation is delivered on the next tick at the earliest
# (cancelSoon retries tryCancel until the child accepts it), which is
# the idiomatic chronos cost of the same operation.
#
#   nim c -r examples/benches/bench_cancel_chronos.nim   (flags in bench_cancel_chronos.nims)

import std/[monotimes, times, algorithm, strformat]
import chronos

proc percentile(xs: seq[int64], p: float): float =
  if xs.len == 0: return 0.0
  let s = sorted(xs)
  s[min(s.high, int(p * float(s.len)))].float / 1000.0

proc median(xs: seq[float]): float =
  let s = sorted(xs)
  s[s.len div 2]

proc sleeper(): Future[void] {.async.} =
  await sleepAsync(chronos.milliseconds(60_000))

proc benchOnce(n: int): Future[seq[int64]] {.async.} =
  result = newSeqOfCap[int64](n)
  for _ in 0 ..< n:
    let f = sleeper()
    await sleepAsync(chronos.milliseconds(0)) # let the sleeper park
    let t0 = getMonoTime()
    f.cancelSoon()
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
