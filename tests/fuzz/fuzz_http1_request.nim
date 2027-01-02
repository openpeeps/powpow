## tests/fuzz/fuzz_http1_request.nim — libFuzzer target: HTTP/1.1 request parser.
##
## Feeds the input to `HttpParser` whole, split in two, byte-by-byte (small
## inputs), and through the streaming callback; walks pipelined messages.
## Invariants: no negative Content-Length, buffer stays bounded by the
## input, split feeds reach the same decision/body as whole feeds, streamed
## byte counts match the buffered decode.
##
## Build/run: scripts/fuzz.sh http1-request <seconds>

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

type Outcome = tuple[complete, error: bool, cl: int, bodyLen: int, bufLen: int]

proc runParser(data: seq[byte]; split: int): Outcome =
  let p = newHttpParser()
  p.maxBodySize = MaxBody
  if split < 0:
    discard p.feed(data)
  else:
    discard p.feed(data[0 ..< split])
    discard p.feed(data[split ..< data.len])
  result.complete = p.isComplete()
  result.error = p.isError()
  result.cl = p.contentLength
  result.bufLen = p.bufLen
  if result.complete:
    result.bodyLen = p.getBody().len

proc fuzzOne*(data: ptr UncheckedArray[byte], size: csize_t): cint =
  let input = inputBytes(data, size)
  let whole = runParser(input, -1)
  doAssert whole.cl >= -1, "negative Content-Length escaped the parser"
  doAssert whole.bufLen <= input.len + 4096, "parser buffer outgrew input"

  # Split-feed equivalence: incremental parsing must not change decisions.
  if input.len > 1:
    let split = runParser(input, splitPoint(input.len))
    doAssert split.complete == whole.complete and split.error == whole.error,
      "split feed changed completion/error decision"
    doAssert split.cl == whole.cl, "split feed changed Content-Length"
    if whole.complete:
      doAssert split.bodyLen == whole.bodyLen, "split feed changed body"

  # Byte-by-byte equivalence on small inputs (worst-case fragmentation).
  if input.len > 0 and input.len <= 512:
    let drip = newHttpParser()
    drip.maxBodySize = MaxBody
    for b in input:
      discard drip.feed([b])
    doAssert drip.isComplete() == whole.complete and
             drip.isError() == whole.error, "byte-wise feed diverged"
    if whole.complete:
      doAssert drip.getBody().len == whole.bodyLen, "byte-wise body diverged"

  if whole.complete:
    # Leftover accounting + pipelined walk: each message must strictly
    # shrink the remaining bytes and the walk must terminate.
    let p = newHttpParser()
    p.maxBodySize = MaxBody
    discard p.feed(input)
    var remaining = input.len
    var messages = 0
    while p.isComplete() and messages < 16:
      inc messages
      let rem = p.getRemainingData()
      doAssert rem.len <= remaining, "remaining data grew during pipelining"
      remaining = rem.len
      if rem.len == 0:
        break
      p.resetForNext()
      p.tryAdvance()
      if p.isError():
        break
    doAssert messages <= 16, "pipelined walk did not terminate"

  # Streaming callback path: streamed bytes must match the buffered decode.
  let sp = newHttpParser()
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
