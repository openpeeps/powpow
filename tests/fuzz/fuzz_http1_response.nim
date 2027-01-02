## tests/fuzz/fuzz_http1_response.nim — libFuzzer target: HTTP/1.1 response parser.
##
## Same `HttpParser` in `responseMode`: status line, headers, Content-Length
## and chunked bodies, trailers. Invariants mirror the request target plus
## status-code sanity; split feeds must agree with whole feeds.
##
## Build/run: scripts/fuzz.sh http1-response <seconds>

import ./fuzzlib
import powpow/proto/http
when defined(fuzzTarget):
  import smuggler/adapters/libfuzzer  # only libFuzzer builds need smuggler

const MaxBody = 1_048_576'i64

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

type Outcome = tuple[complete, error: bool, status: int, bodyLen: int,
                     bufLen: int]

proc runParser(data: seq[byte]; split: int): Outcome =
  let p = newHttpParser()
  p.responseMode = true
  p.maxBodySize = MaxBody
  if split < 0:
    discard p.feed(data)
  else:
    discard p.feed(data[0 ..< split])
    discard p.feed(data[split ..< data.len])
  result.complete = p.isComplete()
  result.error = p.isError()
  result.status = int(p.statusCode)
  result.bufLen = p.bufLen
  if result.complete:
    result.bodyLen = p.getBody().len

proc fuzzOne*(data: ptr UncheckedArray[byte], size: csize_t): cint =
  let input = inputBytes(data, size)
  let whole = runParser(input, -1)
  doAssert whole.bufLen <= input.len + 4096, "parser buffer outgrew input"
  doAssert whole.status >= 0 and whole.status <= 999,
    "implausible status code stored"

  if input.len > 1:
    let split = runParser(input, splitPoint(input.len))
    doAssert split.complete == whole.complete and split.error == whole.error,
      "split feed changed completion/error decision"
    doAssert split.status == whole.status, "split feed changed status code"
    if whole.complete:
      doAssert split.bodyLen == whole.bodyLen, "split feed changed body"

  if whole.complete:
    doAssert whole.status >= 100 and whole.status <= 599,
      "completed response with non-response status"

  # Streaming callback: streamed bytes must match the buffered decode.
  let sp = newHttpParser()
  sp.responseMode = true
  sp.maxBodySize = MaxBody
  var streamed = 0'i64
  sp.onBodyData = proc(chunk: openArray[byte]; done: bool) {.closure.} =
    streamed += int64(chunk.len)
  discard sp.feed(input)
  doAssert streamed >= 0 and streamed <= MaxBody,
    "streamed more than the body cap"
  if whole.complete and sp.isComplete():
    doAssert streamed == int64(whole.bodyLen),
      "streamed body length differs from buffered decode"
  0

when defined(fuzzTarget):
  proc LLVMFuzzerTestOneInput*(data: ptr UncheckedArray[byte];
                              size: csize_t): cint {.exportc, dynlib.} =
    fuzzOne(data, size)

when defined(fuzzStandalone) and isMainModule:
  quit(standaloneMain(fuzzOne))
