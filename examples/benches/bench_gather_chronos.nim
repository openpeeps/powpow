# Capacity scaling (Chronos baseline for bench_gather.nim).
#
# N concurrent `sleepAsync(1)` tasks awaited serially once started
# (same shape as the asyncdispatch baseline). Run with an optimized build:
#
#   nim c -r examples/benches/bench_gather_chronos.nim   (flags in bench_gather_chronos.nims)

import std/[monotimes, times, strformat]
import chronos

proc main(): Future[void] {.async.} =
  echo &"""{"n":>6}  {"throughput":>12}  {"wall":>10}"""
  for n in [100, 500, 1000, 2000, 4000, 8000]:
    var warm = newSeq[Future[void]](100)
    for i in 0 ..< 100:
      warm[i] = sleepAsync(chronos.milliseconds(1))
    for f in warm: await f # warmup
    let t0 = getMonoTime()
    var futs = newSeq[Future[void]](n)
    for i in 0 ..< n:
      futs[i] = sleepAsync(chronos.milliseconds(1))
    for f in futs: await f
    let dt = (getMonoTime() - t0).inMicroseconds.float / 1_000_000.0
    echo &"{n:>6}  {float(n) / dt:>10.0f}/s  {dt * 1000.0:>8.1f}ms"

waitFor main()
