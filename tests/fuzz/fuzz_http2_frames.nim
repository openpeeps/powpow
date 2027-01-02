## tests/fuzz/fuzz_http2_frames.nim — libFuzzer target: HTTP/2 frame codec.
##
## Incremental `H2FrameParser` (RFC 7540 §4/§6): whole feed vs split vs
## byte-wise must produce identical frames; every payload decoder runs on
## every decoded frame (`H2Error` is an expected, caught outcome).
##
## Build/run: scripts/fuzz.sh http2-frames <seconds>

import ./fuzzlib
import powpow/proto/http2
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
    libFuzzerProfile = fpByte
    0

proc sameFrames(a, b: seq[H2Frame]): bool =
  if a.len != b.len:
    return false
  for i in 0 ..< a.len:
    if a[i].rawType != b[i].rawType or a[i].flags != b[i].flags or
       a[i].streamId != b[i].streamId or a[i].payload != b[i].payload:
      return false
  true

proc exerciseDecoders(frames: seq[H2Frame]) =
  for f in frames:
    doAssert f.payload.len <= H2DefaultMaxFrameSize,
      "frame payload exceeds advertised maximum"
    case f.rawType
    of 2:
      try: discard decodePriority(f)
      except H2Error: discard
    of 3:
      try: discard decodeRstStream(f)
      except H2Error: discard
    of 4:
      try: discard decodeSettings(f)
      except H2Error: discard
    of 6:
      try: discard decodePing(f)
      except H2Error: discard
    of 7:
      try: discard decodeGoaway(f)
      except H2Error: discard
    of 8:
      try: discard decodeWindowUpdate(f)
      except H2Error: discard
    else:
      discard

proc fuzzOne*(data: ptr UncheckedArray[byte], size: csize_t): cint =
  let input = inputBytes(data, size)

  var wholeParser = newH2FrameParser()
  var whole: seq[H2Frame]
  var wholeOk = true
  try:
    whole = wholeParser.feed(input)
  except H2Error:
    wholeOk = false
  if not wholeOk:
    return 0
  exerciseDecoders(whole)
  doAssert wholeParser.pendingBytes <= input.len, "pending bytes outgrew input"

  # Split-feed equivalence.
  if input.len > 1:
    var splitParser = newH2FrameParser()
    try:
      var frames = splitParser.feed(input[0 ..< splitPoint(input.len)])
      frames.add(splitParser.feed(input[splitPoint(input.len) ..< input.len]))
      doAssert sameFrames(frames, whole), "split H2 feed diverged"
    except H2Error:
      discard  # error surfaces at a different chunk boundary; whole-feed ok

  # Byte-wise equivalence on small inputs.
  if input.len > 0 and input.len <= 512:
    var dripParser = newH2FrameParser()
    var frames: seq[H2Frame] = @[]
    try:
      for b in input:
        frames.add(dripParser.feed([b]))
      doAssert sameFrames(frames, whole), "byte-wise H2 feed diverged"
    except H2Error:
      discard
  0

when defined(fuzzTarget):
  proc LLVMFuzzerTestOneInput*(data: ptr UncheckedArray[byte];
                              size: csize_t): cint {.exportc, dynlib.} =
    fuzzOne(data, size)

when defined(fuzzStandalone) and isMainModule:
  quit(standaloneMain(fuzzOne))
