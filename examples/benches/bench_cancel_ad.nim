# Micro-benchmark (std/asyncdispatch baseline for bench_cancel.nim).
#
# Same workload on the stock dispatcher: sleeper parked on a 60s timer,
# one yield, then cancel and measure until CancelledError is observed.
# This toolchain's stdlib exposes no Future.cancel, so the twin
# hand-rolls cancellation the only way available: the sleeper races its
# sleep against an external cancel future via callbacks and raises
# CancelledError when the cancel side wins (its 60s timer is abandoned).
# asyncio and chronos cancel natively: see those headers.
#
#   clue build examples/benches/bench_cancel_ad.nim --release --out:bench/bin/bench_cancel_ad
#   ./examples/bin/bench_cancel_ad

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

proc sleeper(cancelFut: Future[void]): Future[void] {.async.} =
  let sleepFut = sleepAsync(60_000)
  let res = newFuture[int]()
  sleepFut.addCallback(proc(f: Future[void]) {.closure.} =
    if not res.finished:
      res.complete(0))
  cancelFut.addCallback(proc(f: Future[void]) {.closure.} =
    if not res.finished:
      res.complete(1))
  if (await res) == 1:
    raise newException(CancelledError, "cancelled")

proc benchOnce(n: int): Future[seq[int64]] {.async.} =
  result = newSeqOfCap[int64](n)
  for _ in 0 ..< n:
    let cf = newFuture[void]()
    let f = sleeper(cf)
    await sleepAsync(0) # let the sleeper park on its timer
    let t0 = getMonoTime()
    cf.complete()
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
