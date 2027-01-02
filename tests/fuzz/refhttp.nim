## tests/fuzz/refhttp.nim — independent RFC-strict HTTP/1.x reference parser.
##
## Deliberately NOT powpow's parser: a separate, deliberately simple
## implementation of the same RFC rules (RFC 9112 framing, strict
## Content-Length, obs-fold rejection, CL+TE ambiguity, chunked decoding
## with trailers). Shared by two consumers:
##
##   - `tests/smuggler_integration.nim` Part B (two-server differential):
##     the reference runs as a live server and powpow must agree with it.
##   - `tests/fuzz/fuzz_http1_diff.nim` (in-process differential fuzz
##     target): any disagreement between this oracle and powpow's parser
##     is a fuzz finding.
##
## `refParseOne` parses one request from a whole buffer:
##   status 0 = need more data (not done); on completion status is 200
##   (ok) or 400/413/505 (reject). `bodyLen` is the decoded body length.
## `maxBody` mirrors the server's body cap (413 above it).

import std/[strutils, sequtils]

const RefMaxBody* = 1_048_576

type RefFrame* = tuple
  cl: int          # -1 if absent
  anyTe: bool      # any Transfer-Encoding header present
  chunked: bool    # final TE token is exactly "chunked"
  err: int         # 0 = ok, 400/413 = reject with that code

proc stripOws(s: string): string =
  ## Trim only spaces/tabs (HTTP OWS). A bare CR/LF inside a field value is
  ## malformed input, not padding — `strutils.strip` would eat it and make
  ## the reference laxer than a conformant parser.
  var a = 0
  var b = s.len
  while a < b and s[a] in {' ', '\t'}:
    inc a
  while b > a and s[b - 1] in {' ', '\t'}:
    dec b
  if a == 0 and b == s.len: s else: s[a ..< b]

proc rstripOws(s: string): string =
  ## Trim trailing SP/HTAB only. Leading BWS before a chunk-size is not
  ## permitted (the size must start the line), so it must not be eaten.
  var b = s.len
  while b > 0 and s[b - 1] in {' ', '\t'}:
    dec b
  if b == s.len: s else: s[0 ..< b]

proc refHeaderScan*(buf: string; sep: int; maxBody = RefMaxBody): RefFrame =
  result = (cl: -1, anyTe: false, chunked: false, err: 0)
  var i = 0
  var headerCount = 0
  let rlEnd = buf.find("\r\n")
  if rlEnd < 0 or rlEnd > sep:
    result.err = 400
    return
  i = rlEnd + 2
  while i < sep:
    let le = buf.find("\r\n", i)
    let lineEnd = if le < 0 or le > sep: sep else: le
    if lineEnd > i:
      inc headerCount
      if headerCount > 100:       # mirrors powpow MaxHeaders (431)
        result.err = 431
        return
      # Field values must not contain controls (NUL, bare CR/LF, DEL):
      # RFC 9110 field-line grammar allows HTAB, SP..~ and obs-text only.
      for k in i ..< lineEnd:
        let o = ord(buf[k])
        if (o < 0x20 and buf[k] != '\t') or o == 0x7F:
          result.err = 400
          return
      let first = buf[i]
      if first == ' ' or first == '\t':
        result.err = 400          # obs-fold / leading-ws header
        return
      # Field name must be non-empty and followed by a colon.
      var colon = i
      while colon < lineEnd and buf[colon] != ':':
        inc colon
      if colon == i or colon >= lineEnd:
        result.err = 400
        return
      let lower = buf[i .. lineEnd - 1].toLowerAscii()
      if lower.startsWith("content-length:"):
        let val = stripOws(buf[i + 15 .. lineEnd - 1])
        if val.len == 0 or not val.allIt(it in {'0'..'9'}):
          result.err = 400
          return
        var num = 0
        for ch in val:
          if num > (high(int) - (ord(ch) - ord('0'))) div 10:
            result.err = 413
            return
          num = num * 10 + (ord(ch) - ord('0'))
        if num > maxBody:
          result.err = 413
          return
        if result.cl >= 0 and result.cl != num:
          result.err = 400        # conflicting duplicate CL
          return
        result.cl = num
      elif lower.startsWith("transfer-encoding:"):
        result.anyTe = true
        var val = stripOws(buf[i + 18 .. lineEnd - 1])
        let comma = val.rfind(',')
        if comma >= 0:
          val = val[comma + 1 .. ^1]
        if stripOws(val).toLowerAscii() == "chunked":
          result.chunked = true
    i = lineEnd + 2

proc refMethodOk*(buf: string; mEnd: int): bool =
  ## The method token must be one of the standard methods (near-miss
  ## tokens like GETTY/GIT/PET are 400).
  if mEnd == 0: return false
  const standard = ["GET", "POST", "PUT", "PATCH", "DELETE",
                    "HEAD", "OPTIONS", "CONNECT", "TRACE"]
  for m in standard:
    if mEnd == m.len and buf[0 ..< mEnd] == m:
      return true
  false

proc refRequestLineOk*(buf: string; rlEnd: int): int =
  ## "METHOD SP PATH SP HTTP/x.y": 0 ok, 400 malformed, 505 well-formed
  ## but unsupported HTTP version.
  var i = 0
  while i < rlEnd and buf[i] != ' ':
    if i >= 10:
      return 400
    inc i
  if i >= rlEnd:
    return 400                    # no space after method
  if not refMethodOk(buf, i):
    return 400                    # near-miss / non-standard method token
  inc i                             # skip exactly one space
  let pathStart = i
  while i < rlEnd and buf[i] != ' ':
    inc i
  if i >= rlEnd:
    return 400                    # no space after path
  if i == pathStart:
    return 400                    # empty request-target
  if buf[pathStart] == '?':
    return 400                    # empty path before query (origin-form
                                  # absolute-path must be non-empty)
  inc i                             # skip exactly one space
  if i + 8 > rlEnd:
    return 400
  if buf[i] != 'H' or buf[i + 1] != 'T' or buf[i + 2] != 'T' or
     buf[i + 3] != 'P' or buf[i + 4] != '/':
    return 400
  if buf[i + 5] < '0' or buf[i + 5] > '9' or
     buf[i + 7] < '0' or buf[i + 7] > '9':
    return 400
  # Well-formed but unsupported HTTP version -> 505 (RFC 9112 §2.3).
  if buf[i + 5] != '1' or buf[i + 7] > '1':
    return 505
  var k = i + 8
  while k < rlEnd and (buf[k] == ' ' or buf[k] == '\t'):
    inc k
  if k < rlEnd:
    return 400                    # trailing garbage after HTTP/x.y
  0

proc refParseOne*(buf: string; maxBody = RefMaxBody):
    tuple[status: int; bodyLen: int; done: bool] =
  ## Parse one request incrementally from a whole buffer.
  let rlEnd = buf.find("\r\n")
  if rlEnd < 0:
    if buf.len > 64 * 1024:
      return (413, 0, true)
    return (0, 0, false)
  let rlCode = refRequestLineOk(buf, rlEnd)
  if rlCode != 0:
    return (rlCode, 0, true)
  let sep = buf.find("\r\n\r\n")
  if sep < 0:
    if buf.len > 64 * 1024:
      return (413, 0, true)
    return (0, 0, false)
  let headerEnd = sep + 4
  let frame = refHeaderScan(buf, sep, maxBody)
  if frame.err != 0:
    return (frame.err, 0, true)
  if frame.anyTe and frame.cl >= 0:
    return (400, 0, true)         # CL + TE ambiguity (RFC 9112 §6.3)
  if frame.chunked:
    var pos = headerEnd
    var total = 0
    while true:
      if pos >= buf.len:
        return (0, 0, false)
      let crlf = buf.find("\r\n", pos)
      if crlf < 0:
        return (0, 0, false)
      let sizeLine = buf[pos .. crlf - 1]
      if '\r' in sizeLine:
        return (400, 0, true)     # bare CR inside size/ext line
      let semi = sizeLine.find(';')
      let hexs = rstripOws(if semi >= 0: sizeLine[0 .. semi - 1] else: sizeLine)
      if hexs.len == 0:
        return (400, 0, true)
      var size = 0
      for ch in hexs:
        let d = case ch
          of '0'..'9': ord(ch) - ord('0')
          of 'a'..'f': ord(ch) - ord('a') + 10
          of 'A'..'F': ord(ch) - ord('A') + 10
          else: -1
        if d < 0 or size > high(int) div 16:
          return (400, 0, true)
        size = size * 16 + d
      pos = crlf + 2
      if size == 0:
        # Trailer section (RFC 9112 §7.1.3): `Name: value` lines terminated
        # by a blank line, validated with header-line strictness.
        var tpos = pos
        var trailerCount = 0
        while true:
          if tpos + 2 > buf.len:
            return (0, 0, false)
          if buf[tpos] == '\r' and buf[tpos + 1] == '\n':
            return (200, total, true)
          inc trailerCount
          if trailerCount > 100:     # mirrors powpow MaxHeaders for trailers
            return (431, 0, true)
          let tle = buf.find("\r\n", tpos)
          if tle < 0:
            return (0, 0, false)
          for k in tpos ..< tle:
            let o = ord(buf[k])
            if (o < 0x20 and buf[k] != '\t') or o == 0x7F:
              return (400, 0, true)   # control byte in trailer line
          if tle > tpos and (buf[tpos] == ' ' or buf[tpos] == '\t'):
            return (400, 0, true)   # obs-fold trailer
          var colon = tpos
          while colon < tle and buf[colon] != ':':
            inc colon
          if colon == tpos or colon >= tle:
            return (400, 0, true)   # malformed trailer line
          tpos = tle + 2
      if pos + size + 2 > buf.len:
        return (0, 0, false)
      total += size
      if buf[pos + size] != '\r' or buf[pos + size + 1] != '\n':
        return (400, 0, true)
      pos += size + 2
  elif frame.cl >= 0:
    if buf.len - headerEnd >= frame.cl:
      return (200, frame.cl, true)
    return (0, 0, false)
  else:
    return (200, 0, true)
