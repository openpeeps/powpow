# Capacity scaling (std/asyncdispatch baseline for bench_spawn.nim).
#
# N real `{.async.}` worker procs awaiting sleepAsync(0) once, started
# concurrently and joined by awaiting each in turn (same idiom as the
# bench_gather baseline).
#
#   clue build examples/benches/bench_spawn_ad.nim --release --out:bench/bin/bench_spawn_ad
#   ./examples/bin/bench_spawn_ad

import std/[monotimes, times, strformat, asyncdispatch]

proc worker(): Future[void] {.async.} =
  await sleepAsync(0)

proc main(): Future[void] {.async.} =
  echo &"""{"n":>6}  {"throughput":>12}  {"wall":>10}"""
  for n in [100, 500, 1000, 2000, 4000, 8000]:
    var warm = newSeq[Future[void]](100)
    for i in 0 ..< 100:
      warm[i] = worker()
    for f in warm: await f # warmup
    let t0 = getMonoTime()
    var futs = newSeq[Future[void]](n)
    for i in 0 ..< n:
      futs[i] = worker()
    for f in futs: await f
    let dt = (getMonoTime() - t0).inMicroseconds.float / 1_000_000.0
    echo &"{n:>6}  {float(n) / dt:>10.0f}/s  {dt * 1000.0:>8.1f}ms"

waitFor main()
