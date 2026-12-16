# Micro-benchmark: awaiting an already-completed future.
#
# Floor cost of the future machinery alone: `await readyFuture(42)` in a
# loop. No timer, no deferred queue, no poll turn participates (the loop
# registers no fds and no timers, so powpow's empty-selector fast path also
# applies — see bench_await.nim). Compare against bench_await: the gap is
# the sleep(0) scheduling cost. Run with an optimized build:
#
#   clue build examples/benches/bench_ready.nim --release --out:bench/bin
#   ./examples/bin/bench_ready

import std/[monotimes, times, algorithm, strformat]
import powpow/asyncio

proc percentile(xs: seq[int64], p: float): float =
  if xs.len == 0: return 0.0
  let s = sorted(xs)
  s[min(s.high, int(p * float(s.len)))].float / 1000.0

proc median(xs: seq[float]): float =
  let s = sorted(xs)
  s[s.len div 2]

proc benchOnce(n: int): Future[tuple[lat: seq[int64], acc: int]] {.async.} =
  var lat = newSeqOfCap[int64](n)
  var acc = 0
  for _ in 0 ..< n:
    let t0 = getMonoTime()
    acc += await readyFuture(42)
    lat.add((getMonoTime() - t0).inNanoseconds)
  result = (lat, acc)

proc main(): Future[void] {.async.} =
  const N = 100_000
  const Reps = 3
  discard await benchOnce(10_000) # warmup
  var walls: seq[float] = @[]
  var allLat: seq[int64] = @[]
  var acc = 0
  for _ in 0 ..< Reps:
    let t0 = getMonoTime()
    let (lat, a) = await benchOnce(N)
    acc += a
    walls.add((getMonoTime() - t0).inMicroseconds.float / 1_000_000.0)
    allLat.add(lat)
  let ops = median(walls)
  echo &"ready await: {float(N) / ops:.0f}/s (median)  p50={percentile(allLat, 0.5):.2f}us  p99={percentile(allLat, 0.99):.2f}us  (n={N}, reps={Reps}, acc={acc})"

waitFor main()
