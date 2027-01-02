## tests/fuzz/fuzz_http_misc.nim — libFuzzer target: PROXY protocol + SSE.
##
## PROXY: `parseProxyHeader` (v1 text + v2 binary) must keep its contract on
## arbitrary prefixes: `proxyNeedMore`/`proxyBad` consume nothing, `proxyOk`
## consumes a bounded header with a plausible source address.
##
## SSE: `SseParser.feed` whole vs split must dispatch identical events, and
## `formatSseEvent` output must round-trip through the parser as one event.
##
## Build/run: scripts/fuzz.sh http-misc <seconds>

import ./fuzzlib
import powpow/proto/http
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

proc fuzzOne*(data: ptr UncheckedArray[byte], size: csize_t): cint =
  let input = inputBytes(data, size)

  # ── PROXY protocol preface ──────────────────────────────────────────────
  let pr = parseProxyHeader(input)
  doAssert pr.consumed >= 0 and pr.consumed <= input.len,
    "PROXY consumed out of bounds"
  case pr.status
  of proxyNeedMore, proxyBad:
    doAssert pr.consumed == 0, "incomplete/bad PROXY header consumed bytes"
    doAssert pr.srcIp.len == 0, "srcIp set on non-ok PROXY result"
  of proxyIgnored:
    doAssert pr.consumed > 0, "ignored PROXY header consumed nothing"
  of proxyOk:
    doAssert pr.consumed > 0, "ok PROXY header consumed nothing"
    doAssert pr.srcIp.len > 0, "ok PROXY header without source address"
    for ch in pr.srcIp:
      doAssert ch notin {' ', '\t', '\r', '\n'},
        "whitespace/control in PROXY source address"

  # ── SSE incremental parser: whole vs split vs byte-wise must agree ─────
  let whole = newSseParser()
  let wholeEvents = whole.feed(input)
  doAssert wholeEvents.len <= input.len + 1, "more SSE events than bytes"

  if input.len > 1:
    let split = newSseParser()
    var splitEvents: seq[SseEvent] = @[]
    let mid = splitPoint(input.len)
    splitEvents.add(split.feed(input[0 ..< mid]))
    splitEvents.add(split.feed(input[mid ..< input.len]))
    doAssert splitEvents.len == wholeEvents.len,
      "split SSE feed changed event count"
    for i in 0 ..< wholeEvents.len:
      doAssert splitEvents[i].data == wholeEvents[i].data and
               splitEvents[i].event == wholeEvents[i].event and
               splitEvents[i].id == wholeEvents[i].id,
        "split SSE feed changed event payload"

  if input.len > 0 and input.len <= 512:
    let drip = newSseParser()
    var dripCount = 0
    for b in input:
      dripCount += drip.feed([b]).len
    doAssert dripCount == wholeEvents.len, "byte-wise SSE feed diverged"

  # ── formatSseEvent round-trip: formatted output parses back as 1 event ─
  if input.len > 0:
    let n = min(input.len, 32)
    let formatted = formatSseEvent(input[0 ..< n], event = "x", id = "1")
    let rp = newSseParser()
    let evts = rp.feed(formatted)
    doAssert evts.len == 1, "formatted SSE event did not round-trip as one"
  0

when defined(fuzzTarget):
  proc LLVMFuzzerTestOneInput*(data: ptr UncheckedArray[byte];
                              size: csize_t): cint {.exportc, dynlib.} =
    fuzzOne(data, size)

when defined(fuzzStandalone) and isMainModule:
  quit(standaloneMain(fuzzOne))
