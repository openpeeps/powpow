# Capacity scaling (std/asyncdispatch baseline for bench_gather.nim).
#
# N concurrent `sleepAsync(1)` tasks awaited via `all()`.
#
#   clue build examples/benches/bench_gather_ad.nim --release --out:bench/bin/bench_gather_ad
#   ./examples/bin/bench_gather_ad

import std/[monotimes, times, strformat, asyncdispatch]

proc main(): Future[void] {.async.} =
  echo &"""{"n":>6}  {"throughput":>12}  {"wall":>10}"""
  for n in [100, 500, 1000, 2000, 4000, 8000]:
    var warm = newSeq[Future[void]](100)
    for i in 0 ..< 100:
      warm[i] = sleepAsync(1)
    for f in warm: await f # warmup
    let t0 = getMonoTime()
    var futs = newSeq[Future[void]](n)
    for i in 0 ..< n:
      futs[i] = sleepAsync(1)
    for f in futs: await f
    let dt = (getMonoTime() - t0).inMicroseconds.float / 1_000_000.0
    echo &"{n:>6}  {float(n) / dt:>10.0f}/s  {dt * 1000.0:>8.1f}ms"

waitFor main()
