## audit/fuzz_response_status.nim
##
## Fuzz finding (libFuzzer http1-response target): parseResponseLine
## accepted any three digits as a status code — `000` completed as a
## valid response with status 0, codes above 599 produced an
## unrepresentable HttpCode (RangeDefect on use), and a fourth digit
## (`2000`) was silently absorbed into the reason phrase.
##
## Pre-fix: 000 completes; 615 completes (then RangeDefect on int());
## 2000 completes as 200. Post-fix: all three rejected with 400.

import powpow/proto/http
import std/[httpcore, unittest]

proc feedResponse(raw: string): HttpParser =
  result = newHttpParser()
  result.responseMode = true
  discard result.feed(raw)

suite "response status code strictness":

  test "status 000 is rejected":
    let p = feedResponse("HTTP/1.1 000 Nope\r\nContent-Length: 0\r\n\r\n")
    check p.isError()
    check p.error() == Http400

  test "status above 599 is rejected (not representable in HttpCode)":
    let p = feedResponse("HTTP/1.1 615 Weird\r\nContent-Length: 0\r\n\r\n")
    check p.isError()
    check p.error() == Http400

  test "four-digit status is rejected":
    let p = feedResponse("HTTP/1.1 2000 OK\r\nContent-Length: 0\r\n\r\n")
    check p.isError()
    check p.error() == Http400

  test "ordinary responses still parse":
    let p = feedResponse("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")
    check p.isComplete()
    check int(p.statusCode) == 200
    check p.getBody().len == 5
