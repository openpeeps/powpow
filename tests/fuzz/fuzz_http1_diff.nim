## tests/fuzz/fuzz_http1_diff.nim — libFuzzer target: HTTP/1 differential oracle.
##
## Feeds the identical bytes to powpow's parser and to the independent
## RFC-strict reference in `refhttp.nim` (shared with the two-server
## integration test). Any disagreement on the accept/reject decision — or
## on the decoded body length of an accepted request — is a finding:
## that is exactly the request-smuggling desync class.
##
##   ref accepts (200)  -> powpow must complete with identical body length
##   ref rejects (!= 0) -> powpow must be in the error state
##   ref needs more     -> powpow must not report complete on partial input
##
## Build/run: scripts/fuzz.sh http1-diff <seconds>  (max_len 8192: the
## reference has no 8 KiB header cap, so inputs stay below powpow's
## MaxHeaderSize where both parsers make framing decisions)

import ./fuzzlib
import ./refhttp
import std/strutils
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
  let raw = inputText(data, size)
  let r = refParseOne(raw, RefMaxBody)

  let p = newHttpParser()
  p.maxBodySize = RefMaxBody
  discard p.feed(raw)

  if r.done and r.status == 200:
    doAssert p.isComplete(),
      "reference accepts but powpow does not complete: " & raw.escape()
    doAssert p.getBody().len == r.bodyLen,
      "body length disagreement: powpow=" & $p.getBody().len &
      " ref=" & $r.bodyLen & " raw=" & raw.escape()
  elif r.done:
    doAssert p.isError(),
      "reference rejects (" & $r.status & ") but powpow does not error: " &
      raw.escape()
  else:
    doAssert not p.isComplete(),
      "powpow completed on input the reference considers partial: " &
      raw.escape()
  0

when defined(fuzzTarget):
  proc LLVMFuzzerTestOneInput*(data: ptr UncheckedArray[byte];
                              size: csize_t): cint {.exportc, dynlib.} =
    fuzzOne(data, size)

when defined(fuzzStandalone) and isMainModule:
  quit(standaloneMain(fuzzOne))
