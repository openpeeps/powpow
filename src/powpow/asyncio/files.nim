# Async file I/O on top of the thread pool.
#
# Regular files are not pollable, so readiness loops cannot wait on
# them; the work runs on pool workers and the result settles the
# caller's future on the loop thread via `completeThreadsafe` /
# `failThreadsafe` (unmanaged slots, raw pointers only across
# threads — see eventloop.nim for the ownership rules). Jobs open the
# path themselves on the worker: the loop thread never touches a File
# handle, and every operation is offset-explicit (pread/pwrite
# semantics), so concurrent operations on one path do not share a
# file position.
#
# Call from the loop thread. A nil pool raises ValueError
# synchronously; a shut-down pool fails the future.

import std/os
import ../loop
import ./futures
import ./eventloop
import ../threadpool

proc submitFileJob[T](pool: ThreadPool, lp: Loop,
                      job: proc(): T {.closure.}): Future[T] =
  result = newFuture[T]("asyncFile")
  let fut = result
  # Only raw pointers cross into the pool dispatch thread's callbacks:
  # casting them back in call position emits no refcount ops there.
  let lpP = cast[pointer](lp)
  let futP = cast[pointer](fut)
  let ok = pool.submitWork(job = job,
    cb = proc(res: T) {.closure.} =
      cast[Loop](lpP).completeThreadsafe(cast[Future[T]](futP), res),
    onError = proc(err: ref CatchableError) {.closure.} =
      cast[Loop](lpP).failThreadsafe(cast[Future[T]](futP), err.msg))
  if not ok:
    fut.fail(newException(IOError, "thread pool is shut down"))

proc checkPool(pool: ThreadPool) =
  if pool == nil:
    raise newException(ValueError,
      "async file I/O requires a ThreadPool (newThreadPool)")

# ── Worker-side synchronous jobs (pool worker threads) ───────────────────────

proc readRangeSync(path: string, offset: int64, count: int): seq[byte] =
  let f = open(path, fmRead)
  try:
    if offset > 0:
      setFilePos(f, offset)
    var buf {.noInit.}: array[65536, byte]
    while result.len < count:
      let want = min(buf.len, count - result.len)
      let n = readBuffer(f, addr buf[0], want)
      if n <= 0: break
      result.add buf.toOpenArray(0, n - 1)
  finally:
    close(f)

proc readAllSync(path: string): seq[byte] =
  let f = open(path, fmRead)
  try:
    let size = getFileSize(f)
    if size > 0:
      result = newSeq[byte](size.int)
      var got = 0
      while got < size.int:
        let n = readBuffer(f, addr result[got], size.int - got)
        if n <= 0: break
        got += n
      result.setLen(got)
    else:
      # Size unknown or zero (special files): stream until EOF.
      var buf {.noInit.}: array[65536, byte]
      while true:
        let n = readBuffer(f, addr buf[0], buf.len)
        if n <= 0: break
        result.add buf.toOpenArray(0, n - 1)
  finally:
    close(f)

proc writeAllSync(path: string, data: seq[byte], appendMode: bool): int =
  let f = open(path, if appendMode: fmAppend else: fmWrite)
  try:
    var off = 0
    while off < data.len:
      let n = writeBuffer(f, unsafeAddr data[off], data.len - off)
      if n <= 0:
        raise newException(IOError, "short write to " & path)
      off += n
    result = off
  finally:
    close(f)

proc writeRangeSync(path: string, data: seq[byte], offset: int64): int =
  var f: File = nil
  try:
    try:
      # fmReadWriteExisting preserves contents (fmReadWrite clears).
      f = open(path, fmReadWriteExisting)
    except IOError:
      f = open(path, fmWrite)
    if offset > 0:
      setFilePos(f, offset)
    var off = 0
    while off < data.len:
      let n = writeBuffer(f, unsafeAddr data[off], data.len - off)
      if n <= 0:
        raise newException(IOError, "short write to " & path)
      off += n
    result = off
  finally:
    if f != nil:
      close(f)

# ── Public API (loop thread) ─────────────────────────────────────────────────

proc readFileAsync*(path: string, pool: ThreadPool,
                    loop: Loop = nil): Future[seq[byte]] =
  ## Read the whole file without blocking the loop. Fails with IOError
  ## on open/read errors, or when the pool is shut down.
  checkPool(pool)
  let payload = path
  pool.submitFileJob(resolveLoop(loop),
    proc(): seq[byte] {.closure.} =
      readAllSync(payload))

proc readRangeAsync*(path: string, offset: int, count: int,
                     pool: ThreadPool,
                     loop: Loop = nil): Future[seq[byte]] =
  ## Read up to `count` bytes starting at `offset` (pread semantics:
  ## the file position is not shared with other operations). Returns
  ## fewer bytes at EOF.
  checkPool(pool)
  if offset < 0 or count < 0:
    raise newException(ValueError, "offset and count must be >= 0")
  let payload = path
  pool.submitFileJob(resolveLoop(loop),
    proc(): seq[byte] {.closure.} =
      readRangeSync(payload, offset.int64, count))

proc writeFileAsync*(path: string, data: openArray[byte], pool: ThreadPool,
                     appendMode = false,
                     loop: Loop = nil): Future[int] =
  ## Write all `data` (truncating by default, or appending when
  ## `appendMode`). Resolves with the number of bytes written.
  checkPool(pool)
  let payload = path
  let bytes = @data
  let app = appendMode
  pool.submitFileJob(resolveLoop(loop),
    proc(): int {.closure.} =
      writeAllSync(payload, bytes, app))

proc writeRangeAsync*(path: string, data: openArray[byte], offset: int,
                      pool: ThreadPool,
                      loop: Loop = nil): Future[int] =
  ## Write `data` at `offset` (pwrite semantics), creating the file if
  ## needed. Resolves with the number of bytes written.
  checkPool(pool)
  if offset < 0:
    raise newException(ValueError, "offset must be >= 0")
  let payload = path
  let bytes = @data
  pool.submitFileJob(resolveLoop(loop),
    proc(): int {.closure.} =
      writeRangeSync(payload, bytes, offset.int64))
