## audit/fuzz_sse_boundaries.nim
##
## Fuzz findings (libFuzzer http-misc target):
##
##  1. SseParser.feed normalized a trailing CR to LF immediately, so a
##     CRLF split across two feeds became TWO line breaks — a spurious
##     blank line that dispatched the event early. The same stream fed
##     whole vs byte-by-byte produced different events.
##  2. formatSseEvent passed a lone CR in data through raw; on the wire
##     it acted as a line break without a `data:` prefix, letting the
##     following bytes be parsed as a new SSE field (id injection).
##
## Pre-fix: (1) byte-wise feed of one 2-line event yields 2 events,
## (2) formatSseEvent("a\rid: 9\nb") round-trips as data="a", id="9".
## Post-fix: packetization-independent dispatch; every break flavour
## becomes a fresh `data:` line.

import powpow/proto/http
import std/[unittest, strutils]

suite "SSE feed packetization independence":

  test "CRLF split across feeds is one line break":
    let raw = "data: a\r\ndata: b\r\n\r\n"
    let whole = newSseParser()
    let wholeEvents = whole.feed(raw)
    check wholeEvents.len == 1
    check wholeEvents[0].data == "a\nb"

    let drip = newSseParser()
    var dripEvents: seq[SseEvent] = @[]
    for c in raw:
      dripEvents.add(drip.feed([byte(c)]))
    check dripEvents.len == 1
    check dripEvents[0].data == "a\nb"

  test "lone CR at a feed boundary does not dispatch early":
    let p = newSseParser()
    check p.feed("data: x\r").len == 0
    check p.feed("\n").len == 0
    let evts = p.feed("\r\n")
    check evts.len == 1
    check evts[0].data == "x"

suite "formatSseEvent lone-CR handling":

  test "lone CR in data cannot inject an id field":
    let wire = formatSseEvent("a\rid: 9\nb")
    let p = newSseParser()
    let evts = p.feed(wire)
    check evts.len == 1
    check evts[0].data == "a\nid: 9\nb"
    check evts[0].id == ""

  test "existing multiline formatting is unchanged":
    check formatSseEvent("a\nb\r\nc") == "data: a\ndata: b\ndata: c\n\n"
    check formatSseEvent("hello") == "data: hello\n\n"
