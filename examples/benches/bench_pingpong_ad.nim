# Micro-benchmark (std/asyncdispatch baseline for bench_pingpong.nim).
#
# Same workload on the stock dispatcher: two tasks swap a token through a
# shared pair of Future[void] slots, N hops, median of 3 reps. The stock
# dispatcher resumes continuations inline inside complete(), so a direct
# token pass recurses once per hop and overflows the stack: the twin
# yields via sleepAsync(0) after each pass to trampoline through the
# dispatcher loop (asyncio and chronos trampoline internally). Measured
# cost here is therefore hop + yield, an asymmetry of the dispatcher.
#
#   clue build examples/benches/bench_pingpong_ad.nim --release --out:bench/bin/bench_pingpong_ad
#   ./examples/bin/bench_pingpong_ad

import std/[monotimes, times, algorithm, strformat, asyncdispatch]

type PP = ref object
  inbox: array[2, Future[void]]
  hops: int
  target: int

proc player(pp: PP, me: int): Future[void] {.async.} =
  let other = 1 - me
  while true:
    await pp.inbox[me]
    if pp.hops >= pp.target:
      let o = pp.inbox[other]
      if not o.finished:
        o.complete()
      return
    inc pp.hops
    pp.inbox[me] = newFuture[void]()
    pp.inbox[other].complete()
    await sleepAsync(0) # trampoline: stock continuations resume inline

proc benchOnce(target: int): Future[float] {.async.} =
  let pp = PP(inbox: [newFuture[void](), newFuture[void]()], hops: 0,
      target: target)
  var futs: array[2, Future[void]]
  let t0 = getMonoTime()
  futs[0] = player(pp, 0)
  futs[1] = player(pp, 1)
  pp.inbox[0].complete()
  for f in futs: await f
  result = (getMonoTime() - t0).inMicroseconds.float / 1_000_000.0

proc median(xs: seq[float]): float =
  let s = sorted(xs)
  s[s.len div 2]

proc main(): Future[void] {.async.} =
  const N = 100_000
  const Reps = 3
  discard await benchOnce(10_000) # warmup
  var walls: seq[float] = @[]
  for _ in 0 ..< Reps:
    walls.add(await benchOnce(N))
  echo &"pingpong hops: {float(N) / median(walls):.0f}/s (median, n={N}, reps={Reps})"

waitFor main()
