# Micro-benchmark (Chronos baseline for bench_pingpong.nim).
#
# Same workload on Chronos: two tasks swap a token through a shared pair
# of Future[void] slots, N hops, median of 3 reps.
#
#   nim c -r examples/benches/bench_pingpong_chronos.nim   (flags in bench_pingpong_chronos.nims)

import std/[monotimes, times, algorithm, strformat]
import chronos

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
