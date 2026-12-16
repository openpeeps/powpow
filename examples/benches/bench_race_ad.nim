# Micro-benchmark (std/asyncdispatch baseline for bench_race.nim).
#
# Sequentially races sleepAsync(0) against sleepAsync(60000). std has no
# built-in race and (in this toolchain) no Future.cancel, so the twin
# hand-rolls the canonical callback form (result future + addCallback on
# each side, winner completes the result and settles the loser with
# fail(CancelledError), which settles a bare sleep future the same way
# cancellation would; its 60s timer is abandoned and never fires during
# the bench). powpow's race cancels natively, chronos needs an explicit
# cancelAndWait tick: see those headers for the asymmetries.
#
#   clue build examples/benches/bench_race_ad.nim --release --out:bench/bin/bench_race_ad
#   ./examples/bin/bench_race_ad

import std/[monotimes, times, algorithm, strformat, asyncdispatch]

# This toolchain's slim stdlib futures expose no CancelledError type.
type CancelledError = object of CatchableError

proc percentile(xs: seq[int64], p: float): float =
  if xs.len == 0: return 0.0
  let s = sorted(xs)
  s[min(s.high, int(p * float(s.len)))].float / 1000.0

proc median(xs: seq[float]): float =
  let s = sorted(xs)
  s[s.len div 2]

proc settleCancelled(f: Future[void]) =
  if not f.finished:
    f.fail(newException(CancelledError, "race loser"))

proc race2(a, b: Future[void]): Future[void] {.async.} =
  let res = newFuture[void]()
  a.addCallback(proc(f: Future[void]) {.closure.} =
    if not res.finished:
      res.complete()
      settleCancelled(b))
  b.addCallback(proc(f: Future[void]) {.closure.} =
    if not res.finished:
      res.complete()
      settleCancelled(a))
  await res

proc benchOnce(n: int): Future[seq[int64]] {.async.} =
  result = newSeqOfCap[int64](n)
  for _ in 0 ..< n:
    let t0 = getMonoTime()
    let short = sleepAsync(0)
    let long = sleepAsync(60_000)
    await race2(short, long)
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
