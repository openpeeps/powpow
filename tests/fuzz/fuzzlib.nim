## tests/fuzz/fuzzlib.nim — shared plumbing for the coverage-guided fuzz
## targets in this directory.
##
## Every target exposes the same shape:
##
##   proc fuzzOne*(data: ptr UncheckedArray[byte], size: csize_t): cint
##     ## One input -> parser under test. Invariant violations `doAssert`
##     (libFuzzer reports the abort as a crash); expected parse errors are
##     caught by the target itself.
##   proc LLVMFuzzerTestOneInput(...): cint {.exportc.}  ## libFuzzer entry
##
## Built with `-d:fuzzStandalone` a target gains a `main` that runs
## `fuzzOne` over each file argument (or stdin) — used by the seed
## regression test and for quick local smoke runs without libFuzzer:
##
##   clue build tests/fuzz/fuzz_http1_request.nim -d:fuzzStandalone --out:/tmp/fr
##   /tmp/fr tests/fuzz/seeds/http1-request/seed-00

import std/os

proc inputBytes*(data: ptr UncheckedArray[byte], size: csize_t): seq[byte] =
  ## Copy a fuzz input into an owned buffer (parsers may retain views).
  let n = int(size)
  if n <= 0:
    return @[]
  result = newSeq[byte](n)
  if data != nil:
    copyMem(addr result[0], data, n)

proc inputText*(data: ptr UncheckedArray[byte], size: csize_t): string =
  ## Copy a fuzz input into a string (byte-preserving, NULs included).
  let n = int(size)
  if n <= 0:
    return ""
  result = newString(n)
  if data != nil:
    copyMem(addr result[0], data, n)

proc splitPoint*(len: int): int =
  ## Deterministic mid-input split for incremental-feed comparisons.
  if len < 2: 0 else: len div 2

proc standaloneMain*(run: proc(data: ptr UncheckedArray[byte];
                               size: csize_t): cint): cint =
  ## `-d:fuzzStandalone` entry: run `run` over every file argument, or
  ## over stdin when no arguments are given. Returns 0 on completion.
  let args = commandLineParams()
  if args.len == 0:
    var data = readAll(stdin)
    if data.len > 0:
      discard run(cast[ptr UncheckedArray[byte]](unsafeAddr data[0]),
                  csize_t(data.len))
    else:
      discard run(nil, 0)
    return 0
  for path in args:
    let content = readFile(path)
    if content.len > 0:
      discard run(cast[ptr UncheckedArray[byte]](unsafeAddr content[0]),
                  csize_t(content.len))
    else:
      discard run(nil, 0)
  0
