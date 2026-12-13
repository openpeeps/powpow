## fswatch tests: modify detection + debounce batching.
import ../src/powpow/loop
import ../src/powpow/fswatch
import std/[unittest, os]

test "fswatch_modify_file":
  let dir = getTempDir() / "powpow-fswatch-test"
  discard existsOrCreateDir(dir)
  let path = dir / "watch.txt"
  writeFile(path, "v1")
  let loop = newLoop()
  var hits = 0
  var evs: set[FileSystemEvent] = {}
  var w: FileWatcher
  w = newFileWatcher(loop, path,
    proc(w: FileWatcher, ev: set[FileSystemEvent]) =
      inc hits
      evs = ev
      w.close()
      loop.stop())
  check w != nil
  discard loop.addTimer(80) do (id: int):
    writeFile(path, "v2")
  discard loop.addTimer(3000) do (id: int):
    w.close()
    loop.stop()
  loop.run()
  check hits == 1
  check fseModified in evs
  loop.close()

test "fswatch_debounce_batches":
  let dir = getTempDir() / "powpow-fswatch-test"
  discard existsOrCreateDir(dir)
  let path = dir / "debounce.txt"
  writeFile(path, "v1")
  let loop = newLoop()
  var hits = 0
  let cb = proc(w: FileWatcher, ev: set[FileSystemEvent]) =
    inc hits
  var w = newFileWatcher(loop, path, cb, false, 120)
  check w != nil
  discard loop.addTimer(60) do (id: int):
    writeFile(path, "v2")
  discard loop.addTimer(90) do (id: int):
    writeFile(path, "v3")
  discard loop.addTimer(700) do (id: int):
    w.close()
    loop.stop()
  loop.run()
  # Two rapid writes inside one debounce window collapse to one delivery.
  check hits == 1
  loop.close()
