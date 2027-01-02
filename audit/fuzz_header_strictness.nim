## audit/fuzz_header_strictness.nim
##
## Fuzz findings (libFuzzer http1-diff target vs the RFC-strict reference):
##
##  1. Control bytes in a header line were accepted: a bare CR inside a
##     field name (`I\r:0`) completed the request, and NUL/DEL bytes in
##     field values were not rejected at scan time.
##  2. A bare `Transfer-Encoding:` header (empty value, exactly 18 bytes)
##     escaped CL+TE ambiguity detection (`lineLen >= 19` gate) and was
##     framed by Content-Length instead of rejected.
##  3. Control bytes in chunked trailer lines were accepted.
##
## Pre-fix: (1) and (3) complete, (2) completes via Content-Length.
## Post-fix: all rejected with 400; ordinary requests still parse.

import powpow/proto/http
import std/[httpcore, unittest]

suite "header line strictness":

  test "bare CR inside a field name is rejected":
    let p = newHttpParser()
    p.feed("POST /x HTTP/1.0\r\nI\r:0\r\n\r\n")
    check p.isError()
    check p.error() == Http400

  test "control bytes in a field value are rejected":
    for raw in [
      "GET / HTTP/1.1\r\nHost: a\x00b\r\n\r\n",
      "GET / HTTP/1.1\r\nHost: a\x7fb\r\n\r\n",
      "GET / HTTP/1.1\r\nHost: a\rb\r\n\r\n",
    ]:
      let p = newHttpParser()
      p.feed(raw)
      check p.isError()
      check p.error() == Http400

  test "empty Transfer-Encoding still counts as TE present (CL+TE)":
    let p = newHttpParser()
    p.feed("POST /x HTTP/1.1\r\nHost: h\r\nContent-Length: 5\r\n" &
           "Transfer-Encoding:\r\n\r\nhello")
    check p.isError()
    check p.error() == Http400

  test "control bytes in chunked trailers are rejected":
    let p = newHttpParser()
    p.feed("POST /x HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n" &
           "1\r\na\r\n0\r\nX-Trailer: \x01v\r\n\r\n")
    check p.isError()
    check p.error() == Http400

  test "ordinary requests still parse":
    let p = newHttpParser()
    p.feed("POST /x HTTP/1.1\r\nHost: h\r\nContent-Length: 5\r\n\r\nhello")
    check p.isComplete()
