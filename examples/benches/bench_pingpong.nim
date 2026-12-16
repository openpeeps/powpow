# Micro-benchmark: inter-task resumption cost (token ping-pong).
#
# Two tasks swap a token through a shared pair of Future[void] slots: each
# receive completes the partner's slot. N hops, no timers, no fds, so this
# isolates scheduler resumption (microtask queue handoff) from timer and
# poll costs. The hand-rolled future handoff is identical in all three
# framework twins: no AsyncQueue implementation differences confound it.
#
#   clue build examples/benches/bench_pingpong.nim --release --out:bench/bin
#   ./examples/bin/bench_pingpong

import std/[monotimes, times, algorithm, strformat]
import powpow/asyncio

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

proc benchOnce(target: int): Future[float] {.async.} =
  let pp = PP(inbox: [newFuture[void](), newFuture[void]()], hops: 0,
      target: target)
  var futs: array[2, Future[void]]
  let t0 = getMonoTime()
  futs[0] = player(pp, 0)
  futs[1] = player(pp, 1)
  pp.inbox[0].complete()
  await allFutures(@[futs[0], futs[1]])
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
