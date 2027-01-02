## tests/fuzz/fuzz_multipart.nim — libFuzzer target: multipart/form-data.
##
## Both parsers (buffered `initMultipart`/`parse` and streaming
## `newMultipartStreamer`/`feed`) against a fixed boundary, with explicit
## size limits. Expected failures (`MultipartSizeLimitError`,
## `MultipartConfigError`, `MultipartInvalidHeader`) are caught; temp
## files are cleaned up on every path. Boundary counts must stay within
## the parser's own MaxBoundaries cap.
##
## Build/run: scripts/fuzz.sh multipart <seconds>

import ./fuzzlib
import std/os
import pkg/multipart
when defined(fuzzTarget):
  import smuggler/adapters/libfuzzer  # only libFuzzer builds need smuggler

when defined(fuzzTarget):
  proc nimMain() {.importc: "NimMain".}
  var nimInited = false

  proc LLVMFuzzerInitialize*(): cint {.exportc, dynlib.} =
    # libFuzzer never calls NimMain itself; without it module-level
    # initializers (e.g. loop.monoTimebase) stay zero.
    if not nimInited:
      nimInited = true
      nimMain()
    libFuzzerProfile = fpStructured
    0

const ContentType = "multipart/form-data; boundary=x"

proc limits(): MultipartSizeLimit =
  MultipartSizeLimit(maxFileSize: 1_048_576, maxBodySize: 1_048_576,
                     maxFieldSize: 65_536)

var tmpCounter = 0

proc fuzzOne*(data: ptr UncheckedArray[byte], size: csize_t): cint =
  let input = inputBytes(data, size)
  inc tmpCounter
  let tmp = getTempDir() / ("powpow-fuzz-" & $getCurrentProcessId() &
                            "-" & $tmpCounter)
  discard existsOrCreateDir(tmp)
  try:
    # Buffered parser.
    var mp = initMultipart(ContentType, sizeLimit = limits(), tmpDir = tmp)
    try:
      mp.parse(input)
    except MultipartSizeLimitError, MultipartConfigError,
           MultipartInvalidHeader:
      discard
    doAssert mp.len <= MaxBoundaries, "buffered parser exceeded boundary cap"
    mp.cleanup()

    # Streaming parser, fed in two chunks at a deterministic split.
    var ms = newMultipartStreamer(ContentType, sizeLimit = limits(),
                                  tmpDir = tmp,
                                  bodySize = int64(input.len))
    try:
      let mid = splitPoint(input.len)
      ms.feed(input[0 ..< mid])
      ms.feed(input[mid ..< input.len])
    except MultipartSizeLimitError, MultipartConfigError,
           MultipartInvalidHeader:
      discard
    doAssert ms.len <= MaxBoundaries, "streaming parser exceeded boundary cap"
    discard ms.isComplete
    ms.cleanupInvalid()
    ms.cleanup()
  finally:
    try:
      removeDir(tmp)
    except OSError:
      discard
  0

when defined(fuzzTarget):
  proc LLVMFuzzerTestOneInput*(data: ptr UncheckedArray[byte];
                              size: csize_t): cint {.exportc, dynlib.} =
    fuzzOne(data, size)

when defined(fuzzStandalone) and isMainModule:
  quit(standaloneMain(fuzzOne))
