## tests/test_files_asyncio.nim — threadpool-backed async file I/O
## under `--features:asyncio` (powpow/asyncio futures).

when not defined(features.powpow.asyncio):
  {.warning: "test_files_asyncio requires --features:asyncio; skipping.".}
else:
  import std/[os, unittest]
  import ../src/powpow/asyncio
  import ../src/powpow/threadpool

  proc sb(s: string): seq[byte] =
    result = newSeq[byte](s.len)
    if s.len > 0:
      copyMem(addr result[0], unsafeAddr s[0], s.len)

  proc bs(b: openArray[byte]): string =
    result = newString(b.len)
    if b.len > 0:
      copyMem(addr result[0], unsafeAddr b[0], b.len)

  test "async file io roundtrip":
    proc main(): Future[int] {.async.} =
      let pool = newThreadPool(2)
      let path = getTempDir() / "powpow_files_asyncio_test.bin"
      if fileExists(path):
        removeFile(path)
      var checks = 0
      # Seed synchronously, then read the whole file on a worker.
      writeFile(path, "hello world")
      let data = await readFileAsync(path, pool)
      doAssert bs(data) == "hello world", bs(data)
      inc checks
      # Range read (pread): offset does not disturb other reads.
      let ranged = await readRangeAsync(path, 6, 5, pool)
      doAssert bs(ranged) == "world", bs(ranged)
      inc checks
      let again = await readRangeAsync(path, 0, 5, pool)
      doAssert bs(again) == "hello", bs(again)
      inc checks
      # Short read at EOF.
      let tail = await readRangeAsync(path, 9, 100, pool)
      doAssert bs(tail) == "ld", bs(tail)
      inc checks
      # Truncating write, then append.
      let wn = await writeFileAsync(path, sb("abc"), pool)
      doAssert wn == 3, $wn
      inc checks
      let an = await writeFileAsync(path, sb("def"), pool,
                                    appendMode = true)
      doAssert an == 3, $an
      inc checks
      # Offset write (pwrite): overwrite in place, file keeps length.
      let pn = await writeRangeAsync(path, sb("Z"), 1, pool)
      doAssert pn == 1, $pn
      inc checks
      doAssert readFile(path) == "aZcdef", readFile(path)
      inc checks
      # Missing file fails the future, loop stays alive.
      var failed = false
      try:
        discard await readFileAsync(path & ".missing", pool)
      except CatchableError:
        failed = true
      doAssert failed
      inc checks
      closeThreadPool(pool)
      # Shut-down pool rejects new work as a failed future.
      var rejected = false
      try:
        discard await readFileAsync(path, pool)
      except CatchableError:
        rejected = true
      doAssert rejected
      inc checks
      removeFile(path)
      return checks
    check waitFor(main()) == 10
