# Async synchronization primitives: locks, events, queues, semaphores.
#
# Single-loop affinity: create and use each primitive from one thread/loop.
# Cross-thread completion uses `completeThreadsafe`/`failThreadsafe`
# (raw-pointer handoff, no managed captures on workers); not wrapped here.

import ./futures
import ./asyncmacro
export futures
export asyncmacro

# ── AsyncLock ────────────────────────────────────────────────────────────────

type
  AsyncLock* = ref object
    locked: bool
    waiters: seq[Future[void]]

proc newAsyncLock*(): AsyncLock =
  AsyncLock(locked: false, waiters: @[])

proc locked*(l: AsyncLock): bool {.inline.} = l.locked

proc tryAcquire*(l: AsyncLock): bool =
  if l.locked: false
  else:
    l.locked = true
    true

proc acquire*(l: AsyncLock): Future[void] {.async.} =
  while l.locked:
    let w = acquireVoidFuture("AsyncLock.acquire")
    l.waiters.add(w)
    await w
    releaseVoidFuture(w)
  l.locked = true

proc release*(l: AsyncLock) =
  if not l.locked:
    raise newException(ValueError, "release of unlocked AsyncLock")
  l.locked = false
  while l.waiters.len > 0:
    let w = l.waiters[0]
    l.waiters.del(0)
    if not w.finished:
      w.complete()
      break

# ── AsyncEvent ───────────────────────────────────────────────────────────────

type
  AsyncEvent* = ref object
    flag: bool
    waiters: seq[Future[void]]

proc newAsyncEvent*(flag = false): AsyncEvent =
  AsyncEvent(flag: flag, waiters: @[])

proc isSet*(ev: AsyncEvent): bool {.inline.} = ev.flag

proc set*(ev: AsyncEvent) =
  ev.flag = true
  let ws = move(ev.waiters)
  ev.waiters = @[]
  for w in ws:
    if not w.finished:
      w.complete()

proc clear*(ev: AsyncEvent) {.inline.} =
  ev.flag = false

proc wait*(ev: AsyncEvent): Future[void] {.async.} =
  while not ev.flag:
    let w = acquireVoidFuture("AsyncEvent.wait")
    ev.waiters.add(w)
    await w
    releaseVoidFuture(w)

# ── AsyncQueue ───────────────────────────────────────────────────────────────

type
  AsyncQueue*[T] = ref object
    items: seq[T]
    head: int
    maxSize: int
    getWaiters: seq[Future[void]]
    putWaiters: seq[Future[void]]

proc newAsyncQueue*[T](maxSize = 0): AsyncQueue[T] =
  ## Unbounded when `maxSize <= 0`.
  AsyncQueue[T](items: @[], head: 0, maxSize: maxSize,
    getWaiters: @[], putWaiters: @[])

proc len*[T](q: AsyncQueue[T]): int {.inline.} = q.items.len - q.head
proc empty*[T](q: AsyncQueue[T]): bool {.inline.} = q.len == 0
proc full*[T](q: AsyncQueue[T]): bool {.inline.} =
  q.maxSize > 0 and q.len >= q.maxSize

proc compactIfNeeded[T](q: AsyncQueue[T]) =
  if q.head > 64 and q.head * 2 > q.items.len:
    q.items = q.items[q.head .. ^1]
    q.head = 0

proc wakeOne(waiters: var seq[Future[void]]) =
  while waiters.len > 0:
    let w = waiters[0]
    waiters.del(0)
    if not w.finished:
      w.complete()
      return

proc put*[T](q: AsyncQueue[T], val: T): Future[void] {.async.} =
  while q.full:
    let w = acquireVoidFuture("AsyncQueue.put")
    q.putWaiters.add(w)
    await w
    releaseVoidFuture(w)
  q.items.add(val)
  wakeOne(q.getWaiters)

proc tryPut*[T](q: AsyncQueue[T], val: T): bool =
  if q.full: false
  else:
    q.items.add(val)
    wakeOne(q.getWaiters)
    true

proc get*[T](q: AsyncQueue[T]): Future[T] {.async.} =
  while q.head >= q.items.len:
    let w = acquireVoidFuture("AsyncQueue.get")
    q.getWaiters.add(w)
    await w
    releaseVoidFuture(w)
  result = move(q.items[q.head])
  inc q.head
  q.compactIfNeeded()
  wakeOne(q.putWaiters)

proc tryGet*[T](q: AsyncQueue[T], val: var T): bool =
  if q.head >= q.items.len: false
  else:
    val = move(q.items[q.head])
    inc q.head
    q.compactIfNeeded()
    wakeOne(q.putWaiters)
    true

# ── AsyncSemaphore ───────────────────────────────────────────────────────────

type
  AsyncSemaphore* = ref object
    count: int
    maxCount: int
    waiters: seq[Future[void]]

proc newAsyncSemaphore*(value: int): AsyncSemaphore =
  if value < 0:
    raise newException(ValueError, "semaphore value must be >= 0")
  AsyncSemaphore(count: value, maxCount: value, waiters: @[])

proc acquire*(s: AsyncSemaphore): Future[void] {.async.} =
  while s.count <= 0:
    let w = acquireVoidFuture("AsyncSemaphore.acquire")
    s.waiters.add(w)
    await w
    releaseVoidFuture(w)
  dec s.count

proc release*(s: AsyncSemaphore) =
  inc s.count
  wakeOne(s.waiters)
