## tests/test_fuzz_seeds.nim — fuzz seed regression suite.
##
## Runs every seed in tests/fuzz/seeds/<target>/ through the corresponding
## libFuzzer harness core (`fuzzOne`). Seeds include the minimized inputs
## from real fuzz findings (chunk-size packetization divergence, bare-CR
## chunk extensions, status-code range, split-CRLF SSE dispatch, the
## multipart empty-boundaries IndexDefect), so a regression in any of
## those fixes fails here deterministically, without needing libFuzzer.

import std/[unittest, os, algorithm]
import ./fuzz/fuzz_http1_request as hreq
import ./fuzz/fuzz_http1_response as hresp
import ./fuzz/fuzz_http1_diff as hdiff
import ./fuzz/fuzz_http_misc as hmisc
import ./fuzz/fuzz_hpack as hhpack
import ./fuzz/fuzz_http2_frames as hh2
import ./fuzz/fuzz_ws as hws
import ./fuzz/fuzz_multipart as hmp

type FuzzFn = proc(data: ptr UncheckedArray[byte], size: csize_t): cint

proc seedDir(target: string): string =
  getCurrentDir() / "tests" / "fuzz" / "seeds" / target

proc runSeeds(target: string; fn: FuzzFn) =
  var files: seq[string] = @[]
  for f in walkFiles(seedDir(target) / "*"):
    files.add(f)
  files.sort()
  doAssert files.len > 0, "no seeds for target " & target
  for f in files:
    let content = readFile(f)
    if content.len > 0:
      discard fn(cast[ptr UncheckedArray[byte]](unsafeAddr content[0]),
                 csize_t(content.len))
    else:
      discard fn(nil, 0)

test "fuzz seeds: http1-request":
  runSeeds("http1-request", hreq.fuzzOne)

test "fuzz seeds: http1-response":
  runSeeds("http1-response", hresp.fuzzOne)

test "fuzz seeds: http1-diff":
  runSeeds("http1-diff", hdiff.fuzzOne)

test "fuzz seeds: http-misc (PROXY + SSE)":
  runSeeds("http-misc", hmisc.fuzzOne)

test "fuzz seeds: hpack":
  runSeeds("hpack", hhpack.fuzzOne)

test "fuzz seeds: http2-frames":
  runSeeds("http2-frames", hh2.fuzzOne)

test "fuzz seeds: ws":
  runSeeds("ws", hws.fuzzOne)

test "fuzz seeds: multipart":
  runSeeds("multipart", hmp.fuzzOne)
