# Micro-benchmark: `await` scheduling overhead.
#
# Measures completed `sleepAsync(0)` round-trips per second plus p50/p99 of a
# single await cycle. Run with an optimized build:
#
#   clue build examples/benches/bench_await.nim --release --out:bench/bin
#   ./examples/bin/bench_await
#
# NOTE: this loop registers no fds and no timers, so powpow's poll turns with
# pending deferred/microtask work skip the selector syscall entirely (a
# guaranteed-empty readiness wait; ~13.6us per `kevent(0)` on macOS). This
# measures pure scheduling cost in the empty-selector regime. Server
# workloads always have watchers/timers pending, where the fast path is
# inert — see bench_echo for that regime.

import std/[monotimes, times, algorithm, strformat]
import powpow/asyncio

proc benchAwait(n: int): Future[seq[int64]] {.async.} =
  result = newSeqOfCap[int64](n)
  for _ in 0 ..< n:
    let t0 = getMonoTime()
    await sleepAsync(0)
    result.add((getMonoTime() - t0).inNanoseconds)

proc percentile(xs: seq[int64], p: float): float =
  if xs.len == 0: return 0.0
  let s = sorted(xs)
  s[min(s.high, int(p * float(s.len)))].float / 1000.0

proc main(): Future[void] {.async.} =
  const N = 20_000
  discard await benchAwait(1000) # warmup
  let t0 = getMonoTime()
  let lat = await benchAwait(N)
  let dt = (getMonoTime() - t0).inMicroseconds.float / 1_000_000.0
  echo &"await cycle: {float(N) / dt:.0f}/s  p50={percentile(lat, 0.5):.2f}us  p99={percentile(lat, 0.99):.2f}us  (n={N})"
  let (hits, allocs) = futurePoolStats()
  echo &"void-future pool: {hits} hits / {allocs} allocs"

waitFor main()
