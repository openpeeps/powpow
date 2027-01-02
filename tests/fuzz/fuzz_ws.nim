## tests/fuzz/fuzz_ws.nim — libFuzzer target: WebSocket frame decoder.
##
## Drives the real `parseWsFrames` state machine (RFC 6455 §5: FIN/RSV,
## masking, extended lengths, control-frame rules, fragmentation
## reassembly) over a socket-less fake connection, and `wsInflate`
## (RFC 7692 permessage-deflate) with a small output cap. Protocol
## violations close the fake connection with a close code; delivered
## messages must respect the frame-size cap.
##
## Build/run: scripts/fuzz.sh ws <seconds>

import ./fuzzlib
import powpow/proto/ws
import powpow/loop
import powpow/net/tcp
import powpow/net/common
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

const MaxFrame = 65_536

var sharedLoop: Loop

proc makeFakeConn(loop: Loop): Connection =
  result = newConnection(SocketHandle(-1), loop, nil, nil, 0)
  result.state = Connected
  result.sendFileFd = -1

proc fuzzOne*(data: ptr UncheckedArray[byte], size: csize_t): cint =
  let input = inputBytes(data, size)

  # Bounded inflate: output must never exceed the cap it was given.
  try:
    let dec = wsInflate(input, 8192)
    doAssert dec.len <= 8192, "wsInflate exceeded its output cap"
  except WsDeflateError:
    discard

  if sharedLoop == nil:
    sharedLoop = newLoop()
  let conn = makeFakeConn(sharedLoop)
  let ws = newWsConnection(conn, maxFrameSize = MaxFrame)
  ws.permessageDeflate = true
  var messages = 0
  var totalBytes = 0
  ws.onMessage = proc(w: WsConnection, kind: WsFrameKind;
                      d: openArray[byte]) {.closure.} =
    inc messages
    totalBytes += d.len
    doAssert d.len <= MaxFrame, "message delivered over the frame cap"
  ws.parseWsFrames(input)
  doAssert messages <= input.len + 1, "more messages than input frames"
  doAssert totalBytes <= MaxFrame * max(1, messages),
    "delivered bytes exceed per-message caps"
  0

when defined(fuzzTarget):
  proc LLVMFuzzerTestOneInput*(data: ptr UncheckedArray[byte];
                              size: csize_t): cint {.exportc, dynlib.} =
    fuzzOne(data, size)

when defined(fuzzStandalone) and isMainModule:
  quit(standaloneMain(fuzzOne))
