## audit/fuzz_chunked_packetization.nim
##
## Fuzz findings (libFuzzer http1-request/http1-diff targets): the
## accept/reject decision for a malformed chunk-size line depended on how
## the bytes were packetized.
##
##  1. parseChunkSize returned "incomplete" (-2) for a CR not followed by
##     LF even when the next byte was already buffered (and not LF), so a
##     whole-buffer feed waited forever (PhaseBody) while the same bytes
##     drip-fed byte-by-byte errored 400 once the >16-byte line cap hit.
##  2. A bare CR inside a chunk extension (`0;a\r\x03b`) was "incomplete"
##     forever instead of malformed.
##  3. A bare SP after the size (`0 junk`) was treated as a chunk
##     extension and accepted (RFC 9112 allows BWS only before ';').
##
## Pre-fix: (1) whole-feed stays PhaseBody, (2) never errors,
## (3) completes. Post-fix: all three error 400 under every packetization,
## and valid extensions (with or without BWS before ';') still parse.

import powpow/proto/http
import std/[httpcore, unittest]

const ChunkedPrefix =
  "POST /x HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n"

proc seqOf(s: string): seq[byte] =
  result = newSeq[byte](s.len)
  for i, c in s:
    result[i] = byte(c)

proc feedWhole(raw: string): HttpParser =
  result = newHttpParser()
  discard result.feed(raw)

proc feedDrip(raw: string): HttpParser =
  result = newHttpParser()
  for c in raw:
    discard result.feed([byte(c)])

suite "chunk-size line: packetization must not change the decision":

  test "bare CR in chunk-size line errors whole and byte-wise (fuzz seed)":
    # Minimized libFuzzer input: size digits, then CR + non-LF junk, then
    # LF-terminated junk lines and a late CRLF.
    let raw = ChunkedPrefix & "51\r\x01\x00\x00d\xea\xea\xea\nK.os=\n1\r\nHo!0\nPX:"
    let whole = feedWhole(raw)
    check whole.isError()
    check whole.error() == Http400
    let drip = feedDrip(raw)
    check drip.isError()
    check drip.error() == Http400

  test "bare CR inside chunk extension is malformed, not incomplete":
    let raw = ChunkedPrefix & "0;a\r\x03b\r\n\r\n"
    check feedWhole(raw).isError()
    check feedDrip(raw).isError()

  test "space-separated junk after chunk size is not an extension":
    let raw = ChunkedPrefix & "0 junk\r\n\r\n"
    check feedWhole(raw).isError()
    check feedDrip(raw).isError()

  test "valid chunk extensions still parse (with and without BWS)":
    for sizeLine in ["5;ext=value", "5 ;ext=value", "5\t;ext=value"]:
      let raw = ChunkedPrefix & sizeLine & "\r\nhello\r\n0\r\n\r\n"
      let p = feedWhole(raw)
      check p.isComplete()
      check p.getBody() == seqOf("hello")
      let d = feedDrip(raw)
      check d.isComplete()
      check d.getBody() == seqOf("hello")
