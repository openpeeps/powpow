# Capacity scaling: spawning N async-proc tasks at once.
#
# Each worker is a real `{.async.}` proc awaiting sleepAsync(0) once, so
# the wall includes async frame creation at spawn time (which bench_gather
# does not measure: it spawns bare sleep futures). Join via allFutures.
#
#   clue build examples/benches/bench_spawn.nim --release --out:bench/bin
#   ./examples/bin/bench_spawn

import std/[monotimes, times, strformat]
import powpow/asyncio

proc worker(): Future[void] {.async.} =
  await sleepAsync(0)

proc main(): Future[void] {.async.} =
  echo &"""{"n":>6}  {"throughput":>12}  {"wall":>10}"""
  for n in [100, 500, 1000, 2000, 4000, 8000]:
    var warm = newSeq[Future[void]](100)
    for i in 0 ..< 100:
      warm[i] = worker()
    await allFutures(warm) # warmup
    let t0 = getMonoTime()
    var futs = newSeq[Future[void]](n)
    for i in 0 ..< n:
      futs[i] = worker()
    await allFutures(futs)
    let dt = (getMonoTime() - t0).inMicroseconds.float / 1_000_000.0
    echo &"{n:>6}  {float(n) / dt:>10.0f}/s  {dt * 1000.0:>8.1f}ms"
  let (hits, allocs) = futurePoolStats()
  echo &"void-future pool: {hits} hits / {allocs} allocs"

waitFor main()
