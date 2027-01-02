# A high-performance, event notification library for Nim.
#
# (c) 2026 George Lemon | MIT License
#          Made by Humans from OpenPeeps
#          https://github.com/openpeeps/powpow

## High-performance HTTP/1.1 request parser.
##
## Design goals:
##   - Incremental: feed bytes as they arrive from the socket
##   - Zero-copy: parse into byte offsets, materialize strings lazily
##   - Minimal allocations: only allocate when data is accessed
##   - Fast method dispatch: switch on first byte for O(1) method detection
##
## Uses powpow/types `HttpMethod` (extensible via pkg/voodoo) and
## std/httpcore `HttpCode`, `HttpHeaders`, `HttpVersion`.

import std/httpcore except HttpMethod
import std/[strutils, oids, os]
from std/net import IpAddress, IpAddressFamily, `$`
import pkg/multipart

import ../types
import ./simdscan
import ../net/tcp

# ── Constants ────────────────────────────────────────────────────────────────

const
  MaxHeaderSize*  = 8192   ## Max header section size in bytes (default 8KB)
  MaxRequestLine* = 8192   ## Max request line size
  MaxHeaders*     = 100    ## Max number of headers
  DefaultBodyBuf* = 65536  ## Default body read buffer
  HeaderBufCap    = MaxRequestLine + MaxHeaderSize  ## feed()-time bound on the
    ## header-section buffer: a single oversized packet must be rejected (414/431)
    ## BEFORE ensureCapacity grows the buffer to its size.
  MaxStreamBodySize* = 512 * 1024 * 1024  ## Absolute cap for streamed bodies
    ## (onBodyData) when maxBodySize == 0: a hostile client can't drive
    ## unbounded disk/RAM via a streaming upload.
  MinStreamBodySize* = 64 * 1024  ## Bodies smaller than this are always
    ## buffered in the parser so `getBodyString`/`getBody` work; larger bodies
    ## may be auto-streamed to a temp file when they arrive split across reads.


# ── Types ────────────────────────────────────────────────────────────────────

type
  HttpBodyCallback* = proc(data: openArray[byte]; done: bool) {.closure.}
    ## Callback invoked as body data arrives from the network.
    ## When set on an HttpParser, body bytes are streamed to this callback
    ## instead of being buffered in the parser. The callback receives raw
    ## (non-chunk-decoded) data for Content-Length bodies, or decoded data
    ## for chunked transfer encoding. `done` is true when this is the last
    ## body chunk.

  ParsePhase* = enum
    ## Parser state machine phases.
    PhaseRequestLine  ## Parsing the request line
    PhaseHeaders      ## Parsing header lines
    PhaseBody         ## Reading body (if Content-Length > 0)
    PhaseComplete     ## Request fully parsed
    PhaseError        ## Parse error occurred

  HttpParser* = ref object
    ## Incremental HTTP/1.1 request parser.
    buf*:      seq[byte]       ## Accumulation buffer
    bufLen*:   int              ## Current buffer length
    maxBodySize*: int64         ## Max body size (0 = unlimited)
    maxStreamBodySize*: int64   ## Hard cap for streamed/chunked bodies when
      ## maxBodySize == 0 (0 = use MaxStreamBodySize). Lets an operator lower
      ## the 512 MB backstop without changing code.

    # Request line fields (byte offsets into buf)
    methodStr:  array[16, char] ## Raw method bytes (fast path, fits PROPPATCH=9)
    methodLen:  int
    pathStart:  int
    pathEnd:    int             ## End of path (before '?' or ' ')
    queryStart: int             ## -1 if no query
    queryEnd:   int
    reqLineEnd: int             ## Byte offset past the request-line \r\n.
      ## Set by parseRequestLine, consumed by scanHeaders to skip re-walking
      ## the request line. -1 when unset; cleared by reset/resetForNext.
    httpMajor:  int
    httpMinor:  int

    # Header section
    headerEnd*: int             ## Byte offset past \r\n\r\n
    headerCount: int            ## Number of headers parsed
    contentLength*: int          ## From Content-Length header (-1 if absent)
    transferEncoded: bool       ## Any Transfer-Encoding header present
    transferChunked*: bool      ## Transfer-Encoding: chunked (server arms spill hooks)
    connectionClose*: bool      ## Connection: close seen
    contentTypeStart: int       ## -1 if no Content-Type (lazy materialization)
    contentTypeLen: int

    # Chunked transfer encoding state
    chunkStart: int             ## Start of current chunk data
    chunkSize: int              ## Size of current chunk
    chunkParsed: int            ## Bytes parsed in current chunk
    bodyStart: int              ## Start of body data
    bodyLen: int                ## Total body length (for Content-Length)
    chunkBodyLen: int           ## Total decoded chunked body length

    # Chunked trailers (RFC 9112 §7.1.3): header lines after the zero-size
    # chunk. Materialized eagerly during parse — they are small and rare, and
    # buffer offsets shift when keep-alive pipelining consumes the message.
    trailers*:     seq[(string, string)]  ## Parsed trailer key/value pairs
    trailerBytes:  int                    ## Total trailer-section bytes seen

    # Expect: 100-continue
    expectContinue*: bool         ## Client sent Expect: 100-continue

    # Streaming body callback
    onBodyData*: HttpBodyCallback ## Called as body bytes arrive (nil = buffered mode)
    bodyStreamed*: int64           ## Bytes streamed via callback so far
    streamingBody*: bool         ## true when body is being streamed to callback

    # Header-completion hook (pre-arm streaming before first body byte)
    onHeadersComplete*: proc(p: HttpParser) {.closure.}
      ## Fired exactly once per request right after the headers complete
      ## (nil = disabled). The hook may arm onBodyData/onBodyThreshold so
      ## body bytes arriving in the same packet stream instead of buffering.
      ## Must not call feed/tryAdvance (reentrancy): the in-flight call
      ## continues into PhaseBody when the hook returns. May call setError
      ## (callers check the phase after the hook returns).
    headersHookFired: bool      ## Per-request guard for onHeadersComplete
    onBodyThreshold*: proc(p: HttpParser) {.closure.}
      ## Spill hook for unknown-size (chunked) bodies: fired once when the
      ## unstreamed decoded bytes reach bodyThreshold. Typically arms
      ## onBodyData (temp file); may call setError instead.
    bodyThreshold*: int64        ## Unstreamed-byte spill threshold (0 = disabled)
    thresholdFired: bool         ## One-shot guard for onBodyThreshold

    # Cached materialized values (filled during feed())
    methodCache*:  HttpMethod
    pathCache:     string
    queryCache:    string
    contentTypeVal: string
    headerValCache: string  ## Scratch for getHeaderValue (single value reuse)

    phase*:     ParsePhase
    errorCode:  HttpCode

    # Response mode (client-side parsing). When `responseMode` is true the
    # first line is parsed as "HTTP/x.y <code> <reason>" instead of a request
    # line; everything downstream (headers, Content-Length, chunked, body) is
    # shared with request parsing.
    responseMode*: bool
    statusCode*:   HttpCode
    statusTextStart: int
    statusTextLen:   int
    statusTextCache: string
    respHeaders:   HttpHeaders
    respHeadersReady: bool
    respBody:      seq[byte]
    respBodyReady: bool

  HttpRequest* = ref object
    ## A parsed HTTP request with lazy accessor methods.
    parser*:     HttpParser
    httpMethod*: HttpMethod
    conn*:       Connection
    streamer*:   MultipartStreamerRef
    streamPath*: string

    # Lazily materialized fields
    urlVal*:      string
    headersVal*:  HttpHeaders
    headersReady*: bool
    bodyVal*:     seq[byte]
    bodyReady*:   bool

  BodyStream* = object
    ## A stream for reading the request body in chunks.
    parser:  HttpParser
      # The parser's buffer is rearranged as body bytes are consumed, so the
      # BodyStream always reads from the start of the buffer (offset 0) and tracks
      # the current read position separately
    readPos: int
      # Current read offset, relative to headerEnd

# ── Fast method parser ───────────────────────────────────────────────────────

func contentEnd(p: HttpParser): int {.inline.} =
  ## Byte offset just past the Content-Length body. Saturates at high(int)
  ## instead of overflowing when contentLength is near high(int) — a hostile
  ## `Content-Length: 9223372036854775808` header must not crash the parser.
  if p.contentLength > high(int) - p.headerEnd:
    high(int)
  else:
    p.headerEnd + p.contentLength

func streamCap(p: HttpParser): int64 {.inline.} =
  ## Effective cap for buffered/streamed/chunked bodies: maxBodySize when set,
  ## otherwise the operator-configurable maxStreamBodySize, otherwise
  ## MaxStreamBodySize.
  if p.maxBodySize > 0: p.maxBodySize
  elif p.maxStreamBodySize > 0: p.maxStreamBodySize
  else: int64(MaxStreamBodySize)

func parseMethod(buf: ptr UncheckedArray[byte], len: int): HttpMethod {.inline.} =
  # Parse HTTP method from raw bytes. Switch on first char for speed.
  # Extended verbs (WebDAV etc.) are injected at compile time via
  # `extendCaseStmt("powpow.parseMethod")` before importing this module.
  if len == 0: return HttpGet  # default
  extendableCase "powpow.parseMethod":
    case char(buf[0])
    of 'G': return HttpGet
    of 'P':
      # Second byte selects the verb (jump table, not a compare chain).
      # Length guards stay per-branch: POST/PUT need 3 bytes, PATCH needs 5.
      if len < 3:
        # Extension point for `P*` verbs (PROPFIND, PROPPATCH, ...).
        # Register with `injectSnippet("powpow.parseMethod.P")` before
        # importing this module. Snippet must `return` on match.
        placeholderSnippet("powpow.parseMethod.P")
        return HttpPost  # fallback
      case char(buf[1])
      of 'O': return HttpPost
      of 'U': return HttpPut
      of 'A':
        if len >= 5: return HttpPatch
        placeholderSnippet("powpow.parseMethod.P")
        return HttpPost  # fallback
      else:
        placeholderSnippet("powpow.parseMethod.P")
        return HttpPost  # fallback
    of 'D': return HttpDelete
    of 'H': return HttpHead
    of 'O': return HttpOptions
    of 'C':
      # Extension point for `C*` verbs (COPY vs CONNECT).
      # Register with `injectSnippet("powpow.parseMethod.C")` before
      # importing this module. Snippet must `return` on match.
      placeholderSnippet("powpow.parseMethod.C")
      return HttpConnect
    of 'T': return HttpTrace
    else:
      # Extension point for new first letters (M, L, U, ...). New `of`
      # branches can also be injected via
      # `extendCaseStmt("powpow.parseMethod")`; this snippet catches
      # anything the injected branches do not handle.
      placeholderSnippet("powpow.parseMethod.unknown")
      return HttpGet  # fallback for unknown methods

func methodToken(m: HttpMethod): cstring {.inline.} =
  ## Canonical wire token for a resolved method, used to reject near-miss
  ## tokens like "GETTY" that the first-byte fast path would otherwise accept.
  ## Extended verbs inject branches via
  ## `extendCaseStmt("powpow.methodToken")` (required: `case` is exhaustive,
  ## so a missing branch fails loudly instead of misrouting).
  extendableCase "powpow.methodToken":
    case m
    of HttpHead:    return "HEAD"
    of HttpGet:     return "GET"
    of HttpPost:    return "POST"
    of HttpPut:     return "PUT"
    of HttpDelete:  return "DELETE"
    of HttpTrace:   return "TRACE"
    of HttpOptions: return "OPTIONS"
    of HttpConnect: return "CONNECT"
    of HttpPatch:   return "PATCH"

# ── Parser lifecycle ─────────────────────────────────────────────────────────

proc newHttpParser*(initialBufSize = 4096): HttpParser =
  ## Create a new HTTP request parser.
  HttpParser(
    buf:           newSeq[byte](initialBufSize),
    bufLen:        0,
    headerEnd:     -1,
    pathStart:     -1,
    queryStart:    -1,
    reqLineEnd:    -1,
    contentLength: -1,
    chunkStart:    0,
    chunkSize:     -1,
    chunkParsed:   0,
    bodyStart:     0,
    bodyLen:       0,
    chunkBodyLen:  0,
    maxBodySize:   0,
    maxStreamBodySize: 0,
    methodCache:   HttpGet,
    pathCache:     "",
    queryCache:    "",
    contentTypeVal:"",
    headerValCache: "",
    contentTypeStart: -1,
    contentTypeLen: 0,
    expectContinue: false,
    phase:         PhaseRequestLine,
    errorCode:     Http200,
    responseMode:  false,
    statusCode:    Http200,
    statusTextStart: 0,
    statusTextLen:   0,
    statusTextCache: "",
    respHeaders:   nil,
    respHeadersReady: false,
    respBody:      @[],
    respBodyReady: false,
  )

proc reset*(p: HttpParser) =
  p.bufLen        = 0
  p.headerEnd     = -1
  p.methodLen     = 0
  p.pathStart     = -1
  p.pathEnd       = -1
  p.queryStart    = -1
  p.queryEnd      = -1
  p.reqLineEnd    = -1
  p.httpMajor     = 1
  p.httpMinor     = 1
  p.headerEnd     = -1
  p.headerCount   = 0
  p.contentLength = -1
  p.transferEncoded = false
  p.transferChunked = false
  p.connectionClose = false
  p.expectContinue = false
  p.chunkStart    = 0
  p.chunkSize     = -1
  p.chunkParsed   = 0
  p.bodyStart     = 0
  p.bodyLen       = 0
  p.chunkBodyLen  = 0
  p.trailers.setLen(0)
  p.trailerBytes  = 0
  p.bodyStreamed  = 0
  p.streamingBody = false
  p.onBodyData    = nil
  p.onHeadersComplete = nil
  p.headersHookFired = false
  p.onBodyThreshold = nil
  p.bodyThreshold = 0
  p.thresholdFired = false
  p.phase         = PhaseRequestLine
  p.errorCode     = Http200
  p.methodCache   = HttpGet
  p.pathCache.setLen(0)
  p.queryCache.setLen(0)
  p.contentTypeVal.setLen(0)
  p.headerValCache.setLen(0)
  p.contentTypeStart = -1
  p.contentTypeLen = 0
  p.statusCode    = Http200
  p.statusTextStart = 0
  p.statusTextLen   = 0
  p.statusTextCache.setLen(0)
  p.respHeaders  = nil
  p.respHeadersReady = false
  p.respBody.setLen(0)
  p.respBodyReady = false

proc resetForNext*(p: HttpParser) =
  ## Reset the parser for the next pipelined request, preserving any
  ## unconsumed bytes in the buffer (e.g. bytes belonging to a subsequent
  ## request that arrived in the same TCP read).
  ##
  ## For streaming mode, the buffer has already been rearranged to contain
  ## only leftover bytes from the next request — no copy needed.
  let consumed = if p.streamingBody: 0  # buffer already contains only next-request bytes
                 elif p.transferChunked: p.bodyStart  # past the final CRLF (set by parseChunkedBody)
                 elif p.contentLength > 0: p.contentEnd
                 else: p.headerEnd
  let leftover = p.bufLen - consumed

  if leftover > 0 and consumed >= 0:
    moveMem(addr p.buf[0], addr p.buf[consumed], leftover)

  p.bufLen        = max(leftover, 0)
  # Reuse the slab across requests instead of churn: the streaming steady
  # state is ~headers (HeaderBufCap-sized), so only slabs that grew past
  # 64 KB (large buffered bodies) shrink — and back to the working size,
  # not 4 KB, so the next request doesn't immediately regrow.
  if p.buf.len > 65536:
    p.buf.setLen(HeaderBufCap)
  p.headerEnd     = -1
  p.methodLen     = 0
  p.pathStart     = -1
  p.pathEnd      = -1
  p.queryStart   = -1
  p.queryEnd     = -1
  p.reqLineEnd   = -1
  p.httpMajor     = 1
  p.httpMinor     = 1
  p.headerCount   = 0
  p.contentLength = -1
  p.transferEncoded = false
  p.transferChunked = false
  p.connectionClose = false
  p.expectContinue = false
  p.chunkStart    = 0
  p.chunkSize     = -1
  p.chunkParsed   = 0
  p.bodyStart     = 0
  p.bodyLen       = 0
  p.chunkBodyLen  = 0
  p.trailers.setLen(0)
  p.trailerBytes  = 0
  p.bodyStreamed  = 0
  p.streamingBody = false
  p.onBodyData    = nil  # handoff nils this at dispatch; clear defensively
  # Connection-scoped hooks (set once per connection) survive pipelining;
  # only the per-request fired flags reset here.
  p.headersHookFired = false
  p.thresholdFired = false
  p.expectContinue = false
  p.phase         = PhaseRequestLine
  p.errorCode     = Http200
  p.methodCache   = HttpGet
  p.pathCache.setLen(0)
  p.queryCache.setLen(0)
  p.contentTypeVal.setLen(0)
  p.headerValCache.setLen(0)
  p.contentTypeStart = -1
  p.contentTypeLen = 0
  p.statusCode    = Http200
  p.statusTextStart = 0
  p.statusTextLen   = 0
  p.statusTextCache.setLen(0)
  p.respHeaders  = nil
  p.respHeadersReady = false
  p.respBody.setLen(0)
  p.respBodyReady = false

func phase*(p: HttpParser): ParsePhase {.inline.} = p.phase

# ── Internal: parse request line ─────────────────────────────────────────────

proc parseRequestLine(p: HttpParser): bool =
  ## Parse "METHOD /path?query HTTP/1.x\r\n" from the buffer.
  let buf = cast[ptr UncheckedArray[byte]](addr p.buf[0])
  when defined(powpowPewPew):
    # Fast path for the overwhelmingly common shape
    # `METHOD SP TARGET SP HTTP/1.1 CRLF`: one forward scan, no SIMD
    # pre-scan, literal version match. Any deviation (split arrival,
    # other version, 1.0, garbage, overlong token) falls through to the
    # strict path below, which keeps exact 400/414/505 semantics.
    block fastLine:
      if p.bufLen < 14: # shortest shape: "G / HTTP/1.1\r\n"
        break fastLine
      var j = 0
      while j < p.bufLen and char(buf[j]) != ' ':
        if j >= 16 or j >= MaxRequestLine:
          break fastLine # let the strict path raise 400/414
        p.methodStr[j] = char(buf[j])
        inc j
      if j >= p.bufLen or char(buf[j]) != ' ':
        break fastLine # method split across reads: strict path waits
      p.methodLen = j
      inc j # skip space
      let tStart = j
      var qStart = -1
      while j < p.bufLen and char(buf[j]) != ' ':
        if j - tStart > MaxRequestLine:
          break fastLine
        if char(buf[j]) == '?' and qStart < 0:
          qStart = j + 1
        inc j
      if j >= p.bufLen or char(buf[j]) != ' ':
        break fastLine # target split across reads: strict path waits
      if j == tStart:
        break fastLine # empty target: strict path raises 400
      p.pathStart = tStart
      if qStart >= 0:
        p.pathEnd = qStart - 1
        p.queryStart = qStart
        p.queryEnd = j
      else:
        p.pathEnd = j
        p.queryStart = -1
        p.queryEnd = -1
      inc j # skip space
      if j + 10 > p.bufLen:
        break fastLine # version split across reads: strict path waits
      if not equalMem(addr buf[j], "HTTP/1.1\r\n".cstring, 10):
        break fastLine # other version/garbage: strict path codes it
      p.methodCache = parseMethod(cast[ptr UncheckedArray[byte]](addr p.buf[0]), p.methodLen)
      let mToken = methodToken(p.methodCache)
      if p.methodLen == 0 or p.methodLen != mToken.len or
         not equalMem(addr p.methodStr[0], mToken, p.methodLen):
        break fastLine # e.g. "GETTY": strict path raises 400
      p.httpMajor = 1
      p.httpMinor = 1
      p.reqLineEnd = j + 10
      p.phase = PhaseHeaders
      return true
  let crlf = findCRLF(buf, 0, p.bufLen)
  if crlf < 0:
    if p.bufLen > MaxRequestLine:
      p.phase = PhaseError
      p.errorCode = Http414  # URI Too Long
      return false
    return false  # need more data

  # Parse method (cap matches methodStr; fits PROPPATCH=9 with headroom)
  var i = 0
  while i < crlf and char(buf[i]) != ' ':
    if i >= 16:
      p.phase = PhaseError
      p.errorCode = Http400
      return false
    p.methodStr[i] = char(buf[i])
    inc i
  p.methodLen = i

  if i >= crlf:
    p.phase = PhaseError
    p.errorCode = Http400
    return false
  inc i  # skip space

  # Parse path (and optional query)
  p.pathStart = i
  p.pathEnd = i
  p.queryStart = -1
  p.queryEnd = -1
  while i < crlf and char(buf[i]) != ' ':
    if char(buf[i]) == '?' and p.queryStart < 0:
      p.pathEnd = i
      p.queryStart = i + 1
    inc i
  if p.queryStart >= 0:
    p.queryEnd = i
  else:
    p.pathEnd = i

  # An empty request-target (`GET  HTTP/1.1` or `GET HTTP/1.1`) is malformed.
  if p.pathEnd == p.pathStart:
    p.phase = PhaseError
    p.errorCode = Http400
    return false

  p.methodCache = parseMethod(cast[ptr UncheckedArray[byte]](addr p.buf[0]), p.methodLen)
  # parseMethod is a first-byte fast path, not a validator — reject tokens that
  # merely share a prefix with a known method ("GETTY", "GIT", "PET", "get").
  let mToken = methodToken(p.methodCache)
  if p.methodLen == 0 or p.methodLen != mToken.len or
     not equalMem(addr p.methodStr[0], mToken, p.methodLen):
    p.phase = PhaseError
    p.errorCode = Http400
    return false

  if i >= crlf:
    p.phase = PhaseError
    p.errorCode = Http400
    return false
  inc i  # skip space

  # Parse HTTP version: "HTTP/x.y"
  if i + 8 > crlf or
     char(buf[i]) != 'H' or char(buf[i+1]) != 'T' or char(buf[i+2]) != 'T' or
     char(buf[i+3]) != 'P' or char(buf[i+4]) != '/':
    p.phase = PhaseError
    p.errorCode = Http400
    return false
  let majCh = char(buf[i+5])
  let minCh = char(buf[i+7])
  if majCh < '0' or majCh > '9' or minCh < '0' or minCh > '9':
    p.phase = PhaseError
    p.errorCode = Http400
    return false
  p.httpMajor = int(majCh) - ord('0')
  p.httpMinor = int(minCh) - ord('0')
  # Reject well-formed but unsupported versions (HTTP/1.3, HTTP/0.2, HTTP/2.0)
  # with 505 (RFC 7230 §2.6). Malformed versions are already 400 above.
  if p.httpMajor != 1 or p.httpMinor > 1:
    p.phase = PhaseError
    p.errorCode = Http505
    return false
  # Reject trailing garbage after the version token (`HTTP/1.1x`, extra spaces
  # are tolerated since some clients send them).
  var k = i + 8
  while k < crlf and (char(buf[k]) == ' ' or char(buf[k]) == '\t'):
    inc k
  if k < crlf:
    p.phase = PhaseError
    p.errorCode = Http400
    return false

  # Advance past the request line \r\n. Cache the offset so scanHeaders
  # does not re-walk the request line byte-by-byte.
  p.reqLineEnd = crlf + 2
  p.phase = PhaseHeaders
  return true

proc parseResponseLine(p: HttpParser): bool =
  ## Parse "HTTP/x.y <code> <reason>\r\n" from the buffer (client side).
  let buf = cast[ptr UncheckedArray[byte]](addr p.buf[0])
  let crlf = findCRLF(buf, 0, p.bufLen)
  if crlf < 0:
    if p.bufLen > MaxRequestLine:
      p.phase = PhaseError
      p.errorCode = Http400
      return false
    return false  # need more data

  # "HTTP/x.y"
  if crlf < 8 or
     char(buf[0]) != 'H' or char(buf[1]) != 'T' or char(buf[2]) != 'T' or
     char(buf[3]) != 'P' or char(buf[4]) != '/':
    p.phase = PhaseError
    p.errorCode = Http400
    return false
  let majCh = char(buf[5])
  let minCh = char(buf[7])
  if majCh < '0' or majCh > '9' or minCh < '0' or minCh > '9':
    p.phase = PhaseError
    p.errorCode = Http400
    return false
  p.httpMajor = int(majCh) - ord('0')
  p.httpMinor = int(minCh) - ord('0')
  if p.httpMajor != 1 or p.httpMinor > 1:
    p.phase = PhaseError
    p.errorCode = Http505
    return false

  var i = 8
  while i < crlf and (char(buf[i]) == ' ' or char(buf[i]) == '\t'):
    inc i

  # Status code: exactly three digits
  if i + 3 > crlf:
    p.phase = PhaseError
    p.errorCode = Http400
    return false
  let d1 = char(buf[i]); let d2 = char(buf[i+1]); let d3 = char(buf[i+2])
  if d1 < '0' or d1 > '9' or d2 < '0' or d2 > '9' or d3 < '0' or d3 > '9':
    p.phase = PhaseError
    p.errorCode = Http400
    return false
  let codeVal = (ord(d1) - ord('0')) * 100 +
                (ord(d2) - ord('0')) * 10 +
                (ord(d3) - ord('0'))
  # Status codes outside 100-599 are not representable in HttpCode (its
  # enumerators stop at 599); exactly three digits must be followed by
  # SP/HTAB or end of line.
  if codeVal < 100 or codeVal > 599:
    p.phase = PhaseError
    p.errorCode = Http400
    return false
  p.statusCode = HttpCode(codeVal)
  i += 3
  if i < crlf and char(buf[i]) != ' ' and char(buf[i]) != '\t':
    p.phase = PhaseError
    p.errorCode = Http400
    return false

  # Reason phrase (optional; recorded as byte offsets for lazy materialization)
  while i < crlf and (char(buf[i]) == ' ' or char(buf[i]) == '\t'):
    inc i
  p.statusTextStart = i
  p.statusTextLen   = crlf - i

  p.phase = PhaseHeaders
  return true

# ── Internal: scan headers ───────────────────────────────────────────────────

proc scanHeaders(p: HttpParser): bool =
  ## Scan header section for \r\n\r\n. Extract Content-Length and Transfer-Encoding
  ## during the scan. Header values are NOT materialized yet (lazy).
  let sepEnd = findDoubleCRLF(cast[ptr UncheckedArray[byte]](addr p.buf[0]),
                               0, p.bufLen)
  if sepEnd < 0:
    if p.bufLen > MaxHeaderSize:
      p.phase = PhaseError
      p.errorCode = Http431  # Request Header Fields Too Large
      return false
    return false  # need more data

  p.headerEnd = sepEnd

  when defined(powpowPewPew):
    # Benchmark-only minimal header scan: skip obs-fold/colon/MaxHeaders
    # validation and Expect extraction. Content-Length, Connection: close,
    # Transfer-Encoding: chunked and Content-Type offsets are still detected
    # so chunked/multipart bodies keep working; cheap framing guards
    # (CL overflow/duplicate/trailing-garbage, CL+TE ambiguity, maxBodySize)
    # are kept.
    block pewScan:
      let buf = cast[ptr UncheckedArray[byte]](addr p.buf[0])
      var i = 0
      # Skip request line via cached offset when valid (same guards as below).
      if not p.responseMode and p.reqLineEnd >= 2 and p.reqLineEnd <= sepEnd - 1 and
         char(buf[p.reqLineEnd - 2]) == '\r' and char(buf[p.reqLineEnd - 1]) == '\n':
        i = p.reqLineEnd
      else:
        while i < sepEnd - 3:
          if char(buf[i]) == '\r' and char(buf[i+1]) == '\n':
            i += 2
            break
          inc i
      var lineStart = i
      while i < sepEnd - 1:
        if char(buf[i]) == '\r' and char(buf[i+1]) == '\n':
          let lineLen = i - lineStart
          if lineLen > 0:
            case char(buf[lineStart])
            of 'C', 'c':
              # Content-Length with strict value checks (same codes as below).
              if lineLen >= 15:
                const clKey = "content-length:"
                var isCL = true
                for j in 0 ..< clKey.len:
                  let ch = char(buf[lineStart + j])
                  if ch != clKey[j] and ch != (char(ord(clKey[j]) xor 32)):
                    isCL = false
                    break
                if isCL:
                  var v = lineStart + clKey.len
                  while v < i and (char(buf[v]) == ' ' or char(buf[v]) == '\t'):
                    inc v
                  if v < i and char(buf[v]) == '-':
                    p.phase = PhaseError
                    p.errorCode = Http400
                    return false
                  var num = 0
                  var digits = 0
                  while v < i and char(buf[v]) >= '0' and char(buf[v]) <= '9':
                    let d = ord(char(buf[v])) - ord('0')
                    if num > high(int) div 10:
                      p.phase = PhaseError
                      p.errorCode = Http413
                      return false
                    num = num * 10 + d
                    inc v
                    inc digits
                  if digits == 0:
                    p.phase = PhaseError
                    p.errorCode = Http400
                    return false
                  while v < i and (char(buf[v]) == ' ' or char(buf[v]) == '\t'):
                    inc v
                  if v != i:
                    p.phase = PhaseError
                    p.errorCode = Http400
                    return false
                  if p.contentLength >= 0 and p.contentLength != num:
                    p.phase = PhaseError
                    p.errorCode = Http400
                    return false
                  if p.maxBodySize > 0 and num > p.maxBodySize:
                    p.phase = PhaseError
                    p.errorCode = Http413
                    return false
                  p.contentLength = num
              # Connection: close?
              if lineLen >= 12:
                const conKey = "connection:"
                var isCon = true
                for j in 0 ..< conKey.len:
                  let ch = char(buf[lineStart + j])
                  if ch != conKey[j] and ch != (char(ord(conKey[j]) xor 32)):
                    isCon = false
                    break
                if isCon:
                  var v = lineStart + conKey.len
                  while v < i and char(buf[v]) == ' ':
                    inc v
                  if i - v >= 5 and
                     (char(buf[v]) == 'c' or char(buf[v]) == 'C') and
                      (char(buf[v+1]) == 'l' or char(buf[v+1]) == 'L') and
                      (char(buf[v+2]) == 'o' or char(buf[v+2]) == 'O') and
                      (char(buf[v+3]) == 's' or char(buf[v+3]) == 'S') and
                      (char(buf[v+4]) == 'e' or char(buf[v+4]) == 'E'):
                    p.connectionClose = true
              # Content-Type offset (for multipart pre-arm).
              if lineLen >= 14:
                const ctKey = "content-type:"
                var isCT = true
                for j in 0 ..< ctKey.len:
                  let ch = char(buf[lineStart + j])
                  if ch != ctKey[j] and ch != (char(ord(ctKey[j]) xor 32)):
                    isCT = false
                    break
                if isCT:
                  var v = lineStart + ctKey.len
                  while v < i and char(buf[v]) == ' ':
                    inc v
                  if v < i:
                    p.contentTypeStart = v
                    p.contentTypeLen = i - v
            of 'T', 't':
              # Transfer-Encoding: chunked iff final token is "chunked".
              if lineLen >= 18:  # bare "Transfer-Encoding:" (empty value) still counts as TE present
                const teKey = "transfer-encoding:"
                var isTE = true
                for j in 0 ..< teKey.len:
                  let ch = char(buf[lineStart + j])
                  if ch != teKey[j] and ch != (char(ord(teKey[j]) xor 32)):
                    isTE = false
                    break
                if isTE:
                  p.transferEncoded = true
                  var j = i - 1
                  while j >= lineStart + teKey.len and
                      (char(buf[j]) == ' ' or char(buf[j]) == '\t'):
                    dec j
                  let tokEnd = j + 1
                  while j >= lineStart + teKey.len and char(buf[j]) != ',':
                    dec j
                  var tokStart = j + 1
                  while tokStart < tokEnd and
                      (char(buf[tokStart]) == ' ' or char(buf[tokStart]) == '\t'):
                    inc tokStart
                  if tokEnd - tokStart == 7:
                    const chunkedTok = "chunked"
                    var isChunked = true
                    for k in 0 ..< 7:
                      let ch = char(buf[tokStart + k])
                      if ch != chunkedTok[k] and ch != (char(ord(chunkedTok[k]) xor 32)):
                        isChunked = false
                        break
                    if isChunked:
                      p.transferChunked = true
            else:
              discard
          inc i, 2
          lineStart = i
        else:
          inc i
      if p.contentLength > 0 or p.transferChunked:
        if p.transferEncoded and p.contentLength >= 0:
          # Keep the CL+TE desync guard even on the benchmark path.
          p.phase = PhaseError
          p.errorCode = Http400
          return false
        p.phase = PhaseBody
      else:
        p.phase = PhaseComplete
      return true

  # Quick scan for Content-Length and Transfer-Encoding
  let buf = cast[ptr UncheckedArray[byte]](addr p.buf[0])
  var i = 0
  var lineStart = 0

  # Skip request line. parseRequestLine already located its terminating
  # CRLF for this message — reuse the cached offset when it is verifiably
  # still the request-line terminator in the current buffer, otherwise fall
  # back to the byte walk. The cache is only trusted for request-mode
  # parsers (response-mode status lines never populate it) and only when the
  # bytes at the cached offset are actually \r\n, so a stale offset can never
  # skip a header line and its security checks.
  if not p.responseMode and p.reqLineEnd >= 2 and p.reqLineEnd <= sepEnd - 1 and
     char(buf[p.reqLineEnd - 2]) == '\r' and char(buf[p.reqLineEnd - 1]) == '\n':
    i = p.reqLineEnd
    lineStart = i
  else:
    while i < sepEnd - 3:
      if char(buf[i]) == '\r' and char(buf[i+1]) == '\n':
        i += 2
        lineStart = i
        break
      inc i

  # Scan header lines
  while i < sepEnd - 1:
    if char(buf[i]) == '\r' and char(buf[i+1]) == '\n':
      # Process header line from lineStart to i
      let lineLen = i - lineStart
      if lineLen > 0:
        # Reject obs-fold / leading-whitespace header lines (RFC 7230 §3.2.4):
        # a header whose name begins with SP/HTAB is a smuggling/parsing hazard.
        let lc = char(buf[lineStart])
        if lc == ' ' or lc == '\t':
          p.phase = PhaseError
          p.errorCode = Http400
          return false
        # Reject header lines without a colon, or with an empty field name
        # (RFC 7230 §3.2): a name-less or colon-less line is malformed and a
        # proxy/back-end desync hazard.
        var colonPos = lineStart
        while colonPos < i and char(buf[colonPos]) != ':':
          inc colonPos
        if colonPos == lineStart or colonPos >= i:
          p.phase = PhaseError
          p.errorCode = Http400
          return false
        inc p.headerCount
        if p.headerCount > MaxHeaders:
          p.phase = PhaseError
          p.errorCode = Http431
          return false

        # Header-kind dispatch on the first byte (case-insensitive): each
        # known header has a distinct initial, so a line can only match one
        # kind — no line needs more than one key comparison. Byte-identical
        # semantics to the previous sequential checks: Content-Length,
        # Transfer-Encoding, Connection and Expect set `matched`; Content-Type
        # is independent of it (it only shares the 'C' initial, and a
        # Content-Length line can never spell "content-type:").
        var matched = false
        case char(buf[lineStart])
        of 'C', 'c':
          # Quick check for Content-Length (case-insensitive prefix match)
          if lineLen >= 15:
            var isCL = true
            const clKey = "content-length:"
            if lineLen >= clKey.len:
              for j in 0 ..< clKey.len:
                let ch = char(buf[lineStart + j])
                if ch != clKey[j] and ch != (char(ord(clKey[j]) xor 32)):
                  isCL = false
                  break
            if isCL:
              matched = true
              var valStart = lineStart + clKey.len
              while valStart < i and (char(buf[valStart]) == ' ' or char(buf[valStart]) == '\t'):
                inc valStart
              if valStart < i and char(buf[valStart]) == '-':
                p.phase = PhaseError
                p.errorCode = Http400
                return false
              var num = 0
              var j = valStart
              while j < i and char(buf[j]) in '0'..'9':
                let digit = ord(char(buf[j])) - ord('0')
                if num > (high(int) - digit) div 10:
                  p.phase = PhaseError
                  p.errorCode = Http413
                  return false
                num = num * 10 + digit
                inc j
              if j == valStart:
                p.phase = PhaseError
                p.errorCode = Http400
                return false
              # The entire field-value after leading OWS must be digits
              # (trailing OWS allowed). A value like `5x`, `1e3` or `5.0`
              # is not a valid Content-Length and must be rejected — silently
              # truncating it (e.g. to 5/1) would make two servers disagree on
              # the message boundary.
              var k = j
              while k < i and (char(buf[k]) == ' ' or char(buf[k]) == '\t'):
                inc k
              if k < i:
                p.phase = PhaseError
                p.errorCode = Http400
                return false
              if p.maxBodySize > 0 and num > p.maxBodySize:
                p.phase = PhaseError
                p.errorCode = Http413
                return false
              if p.contentLength >= 0 and p.contentLength != num:
                p.phase = PhaseError
                p.errorCode = Http400
                return false
              p.contentLength = num

          # Quick check for Connection: close
          if not matched and lineLen >= 12:
            var isCon = true
            const conKey = "connection:"
            if lineLen >= conKey.len:
              for j in 0 ..< conKey.len:
                let ch = char(buf[lineStart + j])
                if ch != conKey[j] and ch != (char(ord(conKey[j]) xor 32)):
                  isCon = false
                  break
              if isCon:
                matched = true
                var valStart = lineStart + conKey.len
                while valStart < i and char(buf[valStart]) == ' ':
                  inc valStart
                let valLen = i - valStart
                const closeKey = "close"
                if valLen >= closeKey.len:
                  var isClose = true
                  for j in 0 ..< closeKey.len:
                    let ch = char(buf[valStart + j])
                    if ch != closeKey[j] and ch != (char(ord(closeKey[j]) xor 32)):
                      isClose = false
                      break
                  if isClose:
                    p.connectionClose = true

          # Quick check for Content-Type
          if lineLen >= 14:
            const ctKey = "content-type:"
            if lineLen >= ctKey.len:
              var isCT = true
              for j in 0 ..< ctKey.len:
                let ch = char(buf[lineStart + j])
                if ch != ctKey[j] and ch != (char(ord(ctKey[j]) xor 32)):
                  isCT = false
                  break
              if isCT:
                var valStart = lineStart + ctKey.len
                while valStart < i and char(buf[valStart]) == ' ':
                  inc valStart
                let valLen = i - valStart
                if valLen > 0:
                  p.contentTypeStart = valStart
                  p.contentTypeLen = valLen
        of 'T', 't':
          # Quick check for Transfer-Encoding
          if lineLen >= 18:  # bare "Transfer-Encoding:" (empty value) still counts as TE present
            var isTE = true
            const teKey = "transfer-encoding:"
            if lineLen >= teKey.len:
              for j in 0 ..< teKey.len:
                let ch = char(buf[lineStart + j])
                if ch != teKey[j] and ch != (char(ord(teKey[j]) xor 32)):
                  isTE = false
                  break
              if isTE:
                matched = true
                p.transferEncoded = true
                var valStart = lineStart + teKey.len
                while valStart < i and char(buf[valStart]) == ' ':
                  inc valStart
                # Only enable chunked framing when the FINAL comma-separated
                # token is exactly "chunked" (RFC 7230 §3.3.1). A TE value like
                # "gzip" or "identity" must NOT enable chunked body parsing.
                var j = i - 1
                while j >= valStart and (char(buf[j]) == ' ' or char(buf[j]) == '\t'):
                  dec j
                let tokEnd = j + 1
                while j >= valStart and char(buf[j]) != ',':
                  dec j
                var tokStart = j + 1
                while tokStart < tokEnd and
                      (char(buf[tokStart]) == ' ' or char(buf[tokStart]) == '\t'):
                  inc tokStart
                let tokLen = tokEnd - tokStart
                if tokLen == 7:
                  const chunkedTok = "chunked"
                  var isChunked = true
                  for k in 0 ..< 7:
                    let ch = char(buf[tokStart + k])
                    if ch != chunkedTok[k] and ch != (char(ord(chunkedTok[k]) xor 32)):
                      isChunked = false
                      break
                  if isChunked:
                    p.transferChunked = true
        of 'E', 'e':
          # Quick check for Expect: 100-continue
          if lineLen >= 16:
            var isExp = true
            const expKey = "expect:"
            if lineLen >= expKey.len:
              for j in 0 ..< expKey.len:
                let ch = char(buf[lineStart + j])
                if ch != expKey[j] and ch != (char(ord(expKey[j]) xor 32)):
                  isExp = false
                  break
              if isExp:
                var valStart = lineStart + expKey.len
                while valStart < i and char(buf[valStart]) == ' ':
                  inc valStart
                let valLen = i - valStart
                const expectKey = "100-continue"
                if valLen >= expectKey.len:
                  var isEC = true
                  for j in 0 ..< expectKey.len:
                    let ch = char(buf[valStart + j])
                    if ch != expectKey[j]:
                      isEC = false
                      break
                  if isEC:
                    p.expectContinue = true
        else:
          discard

        inc i  # skip \r
      inc i  # skip \n
      lineStart = i
    else:
      # Reject control bytes inside a header line (bare CR/LF, NUL, DEL):
      # field lines are HTAB / SP..0x7E / obs-text only (RFC 9110 §5.5).
      # A bare CR here is one not followed by LF (CRLF pairs are consumed
      # by the branch above), so packetization cannot smuggle it through.
      let c = buf[i]
      if (c < 0x20'u8 and c != byte('\t')) or c == 0x7F'u8:
        p.phase = PhaseError
        p.errorCode = Http400
        return false
      inc i

  # Reject ambiguous framing: a message carrying BOTH Content-Length and
  # Transfer-Encoding is a request-smuggling vector (RFC 7230 §3.3.3 / RFC 9112
  # §6.3). The two interpretations cannot coincide, so a proxy front-end that
  # honours one and a back-end that honours the other would desync. Reject it.
  if p.transferEncoded and p.contentLength >= 0:
    p.phase = PhaseError
    p.errorCode = Http400
    return false

  # Determine body presence
  if p.contentLength > 0 or p.transferChunked:
    p.phase = PhaseBody
  else:
    p.phase = PhaseComplete

  return true

# ── Feed bytes ───────────────────────────────────────────────────────────────

proc ensureCapacity(p: HttpParser, needed: int) {.inline.} =
  if p.bufLen + needed > p.buf.len:
    let newCap = max(p.buf.len * 2, p.bufLen + needed)
    p.buf.setLen(newCap)

proc parseChunkSize(buf: ptr UncheckedArray[byte], start, maxLen: int): int {.inline.} =
  ## Parse hexadecimal chunk size. Returns -1 on error, -2 if incomplete.
  ## Handles chunk extensions (e.g., "5;ext=value").
  var i = start
  var size = 0
  var foundDigit = false

  while i < maxLen:
    let c = char(buf[i])
    case c
    of '0'..'9':
      if size > high(int) div 16:
        return -1
      size = size * 16 + (ord(c) - ord('0'))
      foundDigit = true
    of 'a'..'f':
      if size > high(int) div 16:
        return -1
      size = size * 16 + (ord(c) - ord('a') + 10)
      foundDigit = true
    of 'A'..'F':
      if size > high(int) div 16:
        return -1
      size = size * 16 + (ord(c) - ord('A') + 10)
      foundDigit = true
    of ';', ' ', '\t':
      # Chunk extension (RFC 9112 §7.1): BWS may precede the ';', but a
      # bare SP/HTAB not followed by ';' or CRLF is malformed — treating
      # it as an extension would let `0 junk` end a chunked body that a
      # strict peer rejects. Skip BWS, then require ';' or the CRLF.
      while i < maxLen and char(buf[i]) in {' ', '\t'}:
        inc i
      if i >= maxLen:
        return -2
      if char(buf[i]) == ';':
        inc i
        while i < maxLen:
          if char(buf[i]) == '\r':
            if i + 1 >= maxLen:
              return -2  # CR at buffer end: LF may arrive in a later feed
            if char(buf[i + 1]) == '\n':
              if foundDigit:
                return size
              return -1
            return -1  # CR followed by a non-LF byte: malformed
          inc i
        return -2
      elif char(buf[i]) == '\r':
        if i + 1 >= maxLen:
          return -2
        if char(buf[i + 1]) == '\n':
          if foundDigit:
            return size
          return -1
        return -1
      else:
        return -1
    of '\r':
      if i + 1 >= maxLen:
        return -2  # CR at buffer end: LF may arrive in a later feed
      if char(buf[i + 1]) == '\n':
        if foundDigit:
          return size
        return -1
      return -1  # CR followed by a non-LF byte: malformed, not incomplete
    else:
      return -1
    inc i

  if not foundDigit:
    return -1
  return -2

proc maybeSpillChunked(p: HttpParser): bool =
  ## Fire onBodyThreshold once when unstreamed decoded chunked bytes reach
  ## bodyThreshold. When the hook arms onBodyData, flush the decoded bytes
  ## buffered so far and continue incrementally (bodyStreamed becomes the
  ## delivered high-water mark). Returns false when the hook put the parser
  ## in PhaseError — callers must stop immediately.
  if p.onBodyThreshold == nil or p.thresholdFired or p.bodyThreshold <= 0 or
     p.onBodyData != nil or
     int64(p.chunkBodyLen) - p.bodyStreamed < p.bodyThreshold:
    return true
  p.thresholdFired = true
  p.onBodyThreshold(p)
  if p.phase == PhaseError:
    return false
  if p.onBodyData != nil and not p.streamingBody:
    p.streamingBody = true
    let buffered = p.chunkBodyLen - int(p.bodyStreamed)
    if buffered > 0:
      p.onBodyData(p.buf.toOpenArray(p.headerEnd + int(p.bodyStreamed),
                                     p.headerEnd + p.chunkBodyLen - 1), false)
      p.bodyStreamed = p.chunkBodyLen
  return true

proc parseChunkedBody(p: HttpParser): bool =
  ## Parse chunked transfer encoding. Returns true when complete.
  ## The decoded-body cap is enforced even when maxBodySize == 0 (a hostile
  ## client must not drive unbounded RAM/disk through a chunked upload).
  ##
  ## After the zero-size chunk, an optional trailer section is parsed
  ## (RFC 9112 §7.1.3): `Name: value` lines terminated by an empty line.
  let cap = p.streamCap()
  var buf = cast[ptr UncheckedArray[byte]](addr p.buf[0])
  var pos = p.bodyStart

  if p.onBodyData != nil and not p.streamingBody:
    # Pre-armed at header time (e.g. multipart+chunked): decoded bytes were
    # never buffered, so enter streaming mode with nothing to flush. Later
    # arming (threshold spill) flushes via maybeSpillChunked below.
    p.streamingBody = true

  if p.streamingBody and p.onBodyData != nil:
    # Streaming mode entry: deliver any decoded-but-unstreamed bytes, then
    # compact consumed framing so split arrivals never accumulate raw bytes
    # in p.buf (peak stays ~one arrival + threshold, not the whole body).
    let unstreamed = p.chunkBodyLen - int(p.bodyStreamed)
    if unstreamed > 0:
      p.onBodyData(p.buf.toOpenArray(p.headerEnd + int(p.bodyStreamed),
                                     p.headerEnd + p.chunkBodyLen - 1), false)
      p.bodyStreamed = p.chunkBodyLen
    let consumed = p.bodyStart - p.headerEnd
    if consumed > 0 and p.bodyStart <= p.bufLen:
      let pending = p.bufLen - p.bodyStart
      if pending > 0:
        moveMem(addr p.buf[p.headerEnd], addr p.buf[p.bodyStart], pending)
      p.bodyStart = p.headerEnd
      p.bufLen = p.headerEnd + pending
    pos = p.bodyStart  # compaction moved the frontier

  while pos < p.bufLen:
    # Check if this is the last chunk (size 0)
    if p.chunkSize == 0:
      # Trailer section: `Name: value\r\n` lines until an empty line (`\r\n`).
      # Incremental: committed lines advance bodyStart so a re-entry after
      # more data arrives never double-counts them; the scan resumes at the
      # first unconsumed byte. Strictness mirrors the main header parser:
      # CRLF only (no bare LF), colon required, no leading whitespace
      # (obs-fold), bounded count and size.
      while pos < p.bufLen:
        # Find end of this trailer line (or the terminating empty line).
        var lineEnd = -1
        var i = pos
        while i + 1 < p.bufLen:
          if char(buf[i]) == '\r' and char(buf[i+1]) == '\n':
            lineEnd = i
            break
          inc i
        if lineEnd < 0:
          # No complete line yet — enforce the section size cap.
          if p.trailerBytes + (p.bufLen - pos) > MaxHeaderSize:
            p.phase = PhaseError
            p.errorCode = Http431
            return false
          p.bodyStart = pos
          return false  # need more data

        let lineLen = lineEnd - pos
        if lineLen == 0:
          # Empty line: end of trailer section — message complete.
          p.phase = PhaseComplete
          # Advance past the final CRLF so resetForNext/getRemainingData know
          # the exact end of the chunked message.
          p.bodyStart = lineEnd + 2
          return true

        inc p.trailerBytes, lineLen + 2
        if p.trailerBytes > MaxHeaderSize:
          p.phase = PhaseError
          p.errorCode = Http431
          return false

        # Validate "Name: value" (mirrors header strictness).
        for j in 0 ..< lineLen:
          let tc = buf[pos + j]
          if (tc < 0x20'u8 and tc != byte('\t')) or tc == 0x7F'u8:
            p.phase = PhaseError
            p.errorCode = Http400
            return false
        var colonPos = -1
        for j in 0 ..< lineLen:
          if char(buf[pos + j]) == ':':
            colonPos = j
            break
        if colonPos <= 0 or char(buf[pos]) == ' ' or char(buf[pos]) == '\t':
          # Missing colon, empty name, or leading whitespace (obs-fold).
          p.phase = PhaseError
          p.errorCode = Http400
          return false
        if p.trailers.len >= MaxHeaders:
          p.phase = PhaseError
          p.errorCode = Http431
          return false

        var name = newString(colonPos)
        copyMem(addr name[0], addr buf[pos], colonPos)
        var valStart = pos + colonPos + 1
        while valStart < lineEnd and char(buf[valStart]) == ' ':
          inc valStart
        let valLen = lineEnd - valStart
        var value = newString(valLen)
        if valLen > 0:
          copyMem(addr value[0], addr buf[valStart], valLen)

        # Commit this trailer and consume its bytes before waiting for more.
        p.trailers.add((name, value))
        pos = lineEnd + 2
        p.bodyStart = pos

      # Buffer exhausted mid-trailers.
      p.bodyStart = pos
      return false

    # Need at least chunk size + CRLF
    if p.chunkSize < 0:
      # Parse chunk size
      let sizeEnd = findCRLF(buf, pos, p.bufLen)
      if sizeEnd < 0:
        # Incomplete - need more data. The bound matches the whole-feed
        # path (a complete line is parsed regardless of length up to the
        # header cap), so the accept/reject decision for a chunk-size
        # line must not depend on how the bytes were packetized.
        if p.bufLen - pos > MaxHeaderSize:
          p.phase = PhaseError
          p.errorCode = Http400
          return false
        p.bodyStart = pos
        return false

      # Parse chunk size - pass sizeEnd + 2 to include the CRLF
      let chunkSize = parseChunkSize(buf, pos, sizeEnd + 2)
      if chunkSize == -1:
        p.phase = PhaseError
        p.errorCode = Http400
        return false
      if chunkSize == -2:
        p.bodyStart = pos
        return false

      if int64(p.chunkBodyLen) + chunkSize > cap:
        p.phase = PhaseError
        p.errorCode = Http413
        return false

      p.chunkSize = chunkSize
      p.chunkParsed = 0
      pos = sizeEnd + 2  # Skip CRLF

      # If this is the last chunk, continue to the next iteration to handle it
      if p.chunkSize == 0:
        continue

    # Read chunk data - make sure we're still within buffer
    if pos >= p.bufLen:
      p.bodyStart = pos
      return false  # Need more data

    let remaining = p.chunkSize - p.chunkParsed
    let available = p.bufLen - pos

    if available >= remaining:
      # Have enough data for this chunk
      # Copy chunk data to body buffer
      let oldBodyLen = p.chunkBodyLen
      p.chunkBodyLen += remaining
      if int64(p.chunkBodyLen) > cap:
        p.phase = PhaseError
        p.errorCode = Http413
        return false

      if p.streamingBody and p.onBodyData != nil:
        # Incremental mode: forward decoded bytes straight to the callback.
        # The body area is bypassed entirely, so it never grows with the
        # body size (entry compaction above keeps the raw side bounded too).
        if remaining > 0:
          p.onBodyData(toOpenArray(buf, pos, pos + remaining - 1), false)
          p.bodyStreamed += remaining
      else:
        # Ensure body buffer capacity
        if p.buf.len < p.headerEnd + p.chunkBodyLen:
          p.buf.setLen(max(p.buf.len * 2, p.headerEnd + p.chunkBodyLen))
          buf = cast[ptr UncheckedArray[byte]](addr p.buf[0])  # setLen may realloc

        # Copy chunk data to body area. `buf` aliases `p.buf` (see the setLen
        # re-cast above), so source and destination can overlap — this is a
        # memmove, not a memcpy.
        if remaining > 0:
          moveMem(addr p.buf[p.headerEnd + oldBodyLen], addr buf[pos], remaining)

      if not p.maybeSpillChunked():
        return false

      pos += remaining
      p.chunkParsed = p.chunkSize

      # Expect CRLF after chunk data - need at least 2 more bytes
      if pos + 1 < p.bufLen and char(buf[pos]) == '\r' and char(buf[pos + 1]) == '\n':
        pos += 2
        p.chunkSize = -1  # Ready for next chunk
        p.chunkParsed = 0
      elif pos >= p.bufLen or (pos + 1 >= p.bufLen):
        # Incomplete - need more data for CRLF
        p.bodyStart = pos
        return false
      else:
        p.phase = PhaseError
        p.errorCode = Http400
        return false
    else:
      # Partial chunk - forward or buffer what we have
      if p.streamingBody and p.onBodyData != nil:
        # Incremental mode: forward the partial decoded bytes directly.
        if available > 0:
          p.chunkBodyLen += available
          if int64(p.chunkBodyLen) > cap:
            p.phase = PhaseError
            p.errorCode = Http413
            return false
          p.onBodyData(toOpenArray(buf, pos, pos + available - 1), false)
          p.bodyStreamed += available
          p.chunkParsed += available
        pos = p.bufLen
        p.bodyStart = pos
        if not p.maybeSpillChunked():
          return false
        return false  # Need more data
      if available > 0:
        let oldBodyLen = p.chunkBodyLen
        p.chunkBodyLen += available
        if int64(p.chunkBodyLen) > cap:
          p.phase = PhaseError
          p.errorCode = Http413
          return false

        # Ensure body buffer capacity
        if p.buf.len < p.headerEnd + p.chunkBodyLen:
          p.buf.setLen(max(p.buf.len * 2, p.headerEnd + p.chunkBodyLen))
          buf = cast[ptr UncheckedArray[byte]](addr p.buf[0])  # setLen may realloc

        # Copy partial chunk data — memmove: `buf` aliases `p.buf`.
        moveMem(addr p.buf[p.headerEnd + oldBodyLen], addr buf[pos], available)

        p.chunkParsed += available
      pos = p.bufLen
      p.bodyStart = pos
      if not p.maybeSpillChunked():
        return false
      return false  # Need more data

  p.bodyStart = pos
  return false  # Need more data

# ── Streaming internals ──────────────────────────────────────────────────────

const emptyBodyChunk: array[0, byte] = []
  ## Terminal `done=true` payload when every body byte was already delivered
  ## incrementally (streaming/chunked-spill mode): the callback still needs
  ## the completion signal (e.g. to close the temp file).

proc finishHeaders(p: HttpParser) {.inline.} =
  ## Fire onHeadersComplete exactly once per request, right after the headers
  ## complete. The hook may arm onBodyData/onBodyThreshold (or setError);
  ## callers must re-check `p.phase` afterwards.
  if p.phase == PhaseBody and not p.headersHookFired:
    p.headersHookFired = true
    if p.onHeadersComplete != nil:
      p.onHeadersComplete(p)

proc streamBodyBytes(p: HttpParser, data: openArray[byte]) =
  ## Forward Content-Length body bytes to onBodyData; buffer only the
  ## pipelined next-request leftover. (Extracted from feed's streaming path.)
  let remaining = p.contentLength - p.bodyStreamed
  if remaining <= 0:
    p.bodyLen = p.contentLength
    p.phase = PhaseComplete
    return
  let bodyBytes = min(data.len, remaining)
  let cap = p.streamCap()
  if p.bodyStreamed + int64(bodyBytes) > cap:
    # Upload exceeds the cap — reject before writing more to disk/RAM.
    p.phase = PhaseError
    p.errorCode = Http413
    return
  if bodyBytes > 0 and p.onBodyData != nil:
    p.onBodyData(data.toOpenArray(0, bodyBytes - 1), bodyBytes >= remaining)
  p.bodyStreamed += bodyBytes
  if p.bodyStreamed >= p.contentLength:
    p.bodyLen = p.contentLength
    p.phase = PhaseComplete
  # Buffer any leftover bytes for the next pipelined request
  let leftover = data.len - bodyBytes
  if leftover > 0:
    p.ensureCapacity(leftover)
    moveMem(addr p.buf[p.bufLen], unsafeAddr data[bodyBytes], leftover)
    p.bufLen += leftover

proc streamBufferedBody(p: HttpParser) =
  ## Stream body bytes already sitting in p.buf (headers excluded) to
  ## onBodyData, then compact so only pipelined next-request bytes remain.
  ## Call once at the buffered→streaming transition (streamingBody already
  ## true); bodyStreamed is assigned, not accumulated.
  let bodyStart = p.headerEnd
  let bodyInBuf = p.bufLen - bodyStart
  if bodyInBuf > 0:
    let bytesToStream = if p.contentLength > 0:
                          min(bodyInBuf, p.contentLength)
                        else:
                          bodyInBuf
    if bytesToStream > 0:
      let doneAfter = p.contentLength > 0 and p.bodyStreamed + bytesToStream >= p.contentLength
      p.onBodyData(p.buf.toOpenArray(bodyStart, bodyStart + bytesToStream - 1), doneAfter)
    p.bodyStreamed = bytesToStream
    # Move leftover bytes (from next pipelined request) to start of buffer
    let leftoverStart = bodyStart + bytesToStream
    let leftover = p.bufLen - leftoverStart
    if leftover > 0:
      moveMem(addr p.buf[0], addr p.buf[leftoverStart], leftover)
      p.bufLen = leftover
    else:
      p.bufLen = 0
  else:
    p.bufLen = 0

proc armStreaming(p: HttpParser) {.inline.} =
  ## Transition to streaming (caller verified onBodyData != nil, non-chunked):
  ## flush already-buffered body bytes, compact, complete if all arrived.
  p.streamingBody = true
  p.streamBufferedBody()
  # For Content-Length, check if we already have all the body
  if p.contentLength > 0:
    if p.bodyStreamed >= p.contentLength:
      p.bodyLen = p.contentLength
      p.phase = PhaseComplete

proc feed*(p: HttpParser, data: openArray[byte]): ParsePhase {.discardable.} =
  ## Feed raw bytes from the network into the parser.
  ## Returns the current parse phase after processing.
  ##
  ## Keep calling `feed()` as data arrives. When the return value is
  ## `PhaseComplete`, the request is ready. `PhaseError` means bad request.
  ##
  ## If `onBodyData` is set, body bytes are streamed to the callback
  ## instead of being buffered in `p.buf`. This dramatically reduces
  ## memory for large uploads since `p.buf` only needs to hold headers.
  if p.phase == PhaseComplete or p.phase == PhaseError:
    return p.phase

  # Streaming mode: after headers are parsed, body bytes go to callback.
  # Chunked bodies decode incrementally: with onBodyData armed, decoded
  # bytes are forwarded per chunk (see parseChunkedBody) and only the
  # terminal done=true arrives here; raw chunk framing is never forwarded.
  # (Chunked requests keep falling through to the buffering below so raw
  # framing accumulates for parseChunkedBody, which forwards decoded bytes
  # itself when streaming.)
  if p.streamingBody and p.phase == PhaseBody and not p.transferChunked:
    # Content-Length streaming: only forward body bytes, buffer leftover for next request
    p.streamBodyBytes(data)
    return p.phase

  # Bound header-section buffering so an attacker cannot force a large
  # allocation with one oversized packet: while the header section is still
  # incomplete, only buffer up to HeaderBufCap, let the 414/431 checks run,
  # then buffer any body bytes that follow a completed header section.
  if p.phase == PhaseRequestLine or p.phase == PhaseHeaders:
    if p.bufLen + data.len > HeaderBufCap:
      let headRoom = HeaderBufCap - p.bufLen
      if headRoom > 0:
        p.ensureCapacity(headRoom)
        moveMem(addr p.buf[p.bufLen], unsafeAddr data[0], headRoom)
        p.bufLen += headRoom
      if p.phase == PhaseRequestLine:
        let ok = if p.responseMode: p.parseResponseLine()
                 else: p.parseRequestLine()
        if not ok: return p.phase
      if p.phase == PhaseHeaders:
        if not p.scanHeaders(): return p.phase
        p.finishHeaders()  # pre-arm streaming before body bytes are consumed
        if p.phase == PhaseError: return p.phase  # hook rejected the request
      if p.phase == PhaseBody:
        let offset = headRoom
        if p.onBodyData != nil and not p.streamingBody and not p.transferChunked:
          # Pre-armed above: forward the rest of this packet straight to the
          # callback — p.buf never holds body bytes, so a large single-packet
          # upload peaks at ~headers instead of the whole body.
          p.armStreaming()
          if p.phase != PhaseComplete and offset < data.len:
            p.streamBodyBytes(data.toOpenArray(offset, data.high))
          return p.phase
        # Headers completed inside the capped prefix — buffer the rest as body.
        if data.len - offset > 0:
          p.ensureCapacity(data.len - offset)
          moveMem(addr p.buf[p.bufLen], unsafeAddr data[offset], data.len - offset)
          p.bufLen += data.len - offset
        # Fall through so the PhaseBody completion check below runs.
      elif p.phase != PhaseError:
        # Headers still incomplete at the cap — reject without further growth.
        p.phase = PhaseError
        p.errorCode = Http431
        return p.phase
    else:
      p.ensureCapacity(data.len)
      if data.len > 0:
        moveMem(addr p.buf[p.bufLen], unsafeAddr data[0], data.len)
        p.bufLen += data.len
  else:
    p.ensureCapacity(data.len)
    if data.len > 0:
      moveMem(addr p.buf[p.bufLen], unsafeAddr data[0], data.len)
      p.bufLen += data.len

  # State machine advancement
  if p.phase == PhaseRequestLine:
    let ok = if p.responseMode: p.parseResponseLine()
             else: p.parseRequestLine()
    if not ok:
      return p.phase

  if p.phase == PhaseHeaders:
    if not p.scanHeaders():
      return p.phase
    p.finishHeaders()  # pre-arm streaming before body bytes are consumed
    if p.phase == PhaseError: return p.phase  # hook rejected the request

  if p.phase == PhaseBody:
    if p.onBodyData != nil and not p.streamingBody and not p.transferChunked:
      # Activate streaming mode instead of buffering the body.
      # This must happen before the buffered body completion check
      # so that even a fully-arrived body is streamed via callback.
      # Chunked bodies are excluded here: parseChunkedBody manages its own
      # streaming transition (header pre-arm or threshold spill).
      p.armStreaming()
      return p.phase

    if p.transferChunked:
      # Chunked transfer encoding: decode incrementally (streaming when
      # armed, buffered otherwise) — see the note above.
      if p.bodyStart == 0:
        p.bodyStart = p.headerEnd
      if p.parseChunkedBody():
        p.phase = PhaseComplete
        if p.onBodyData != nil:
          if p.streamingBody:
            p.onBodyData(emptyBodyChunk, true)
          elif p.chunkBodyLen > 0:
            p.onBodyData(p.buf.toOpenArray(p.headerEnd, p.headerEnd + p.chunkBodyLen - 1), true)
        p.bodyStreamed = p.chunkBodyLen.int64
    else:
      # Content-Length based
      let expected = p.contentEnd
      if p.bufLen >= expected:
        p.bodyLen = p.contentLength
        p.phase = PhaseComplete

  return p.phase

proc feed*(p: HttpParser, data: string): ParsePhase {.inline, discardable.} =
  ## Convenience overload for feeding string data.
  p.feed(data.toOpenArrayByte(0, data.high))

proc tryAdvance*(p: HttpParser) =
  ## Advance the parser state machine using existing buffer data.
  ## Equivalent to `feed(@[])` but without allocating an empty seq.
  ## Used after `resetForNext()` to process pipelined request bytes.
  if p.phase in {PhaseComplete, PhaseError}: return
  if p.phase == PhaseRequestLine:
    let ok = if p.responseMode: p.parseResponseLine()
             else: p.parseRequestLine()
    if not ok: return
  if p.phase == PhaseHeaders:
    if not p.scanHeaders(): return
    p.finishHeaders()  # pre-arm streaming before body bytes are consumed
  if p.phase == PhaseBody:
    if p.onBodyData != nil and not p.streamingBody and not p.transferChunked:
      # Same late-arm transition as feed (split arrivals armed after feed).
      p.armStreaming()
      return
    if p.transferChunked:
      if p.bodyStart == 0:
        p.bodyStart = p.headerEnd
      if p.parseChunkedBody():
        p.phase = PhaseComplete
        if p.onBodyData != nil:
          if p.streamingBody:
            p.onBodyData(emptyBodyChunk, true)
          elif p.chunkBodyLen > 0:
            p.onBodyData(p.buf.toOpenArray(p.headerEnd, p.headerEnd + p.chunkBodyLen - 1), true)
        p.bodyStreamed = p.chunkBodyLen.int64
    elif p.contentLength > 0:
      let expected = p.contentEnd
      if p.bufLen >= expected:
        p.bodyLen = p.contentLength
        p.phase = PhaseComplete

func isComplete*(p: HttpParser): bool {.inline.} =
  p.phase == PhaseComplete

func isError*(p: HttpParser): bool {.inline.} =
  p.phase == PhaseError

proc setError*(p: HttpParser, code: HttpCode) {.inline.} =
  ## Put the parser into the error state with the given HTTP status code.
  p.phase = PhaseError
  p.errorCode = code

func error*(p: HttpParser): HttpCode {.inline.} =
  p.errorCode

# ── Peek accessors (available during PhaseBody) ────────────────────────────────

func peekMethod*(p: HttpParser): HttpMethod {.inline.} =
  p.methodCache

proc peekPath*(p: HttpParser): lent string {.inline.} =
  if p.pathCache.len == 0 and p.pathEnd > p.pathStart:
    let buf = cast[ptr UncheckedArray[byte]](addr p.buf[0])
    let plen = p.pathEnd - p.pathStart
    p.pathCache.setLen(plen)
    copyMem(addr p.pathCache[0], addr buf[p.pathStart], plen)
  p.pathCache

proc peekContentType*(p: HttpParser): lent string {.inline.} =
  if p.contentTypeVal.len == 0 and p.contentTypeStart >= 0:
    let buf = cast[ptr UncheckedArray[byte]](addr p.buf[0])
    p.contentTypeVal.setLen(p.contentTypeLen)
    copyMem(addr p.contentTypeVal[0], addr buf[p.contentTypeStart], p.contentTypeLen)
  p.contentTypeVal

proc getHeaderValues*(p: HttpParser, name: string): seq[string] =
  ## All values of header `name` (case-insensitive ASCII), in wire order.
  ## Unlike `getHeaderValue` (last-wins), this preserves repeats such as
  ## multiple `Set-Cookie` lines (which `getHeaders` also collapses — it
  ## materializes into a Table). Empty when absent. Each value is a fresh
  ## string, safe to retain.
  result = @[]
  if name.len == 0 or p.headerEnd < 0 or p.buf.len == 0:
    return
  let buf = cast[ptr UncheckedArray[byte]](addr p.buf[0])
  var i = 0
  # Same first-line skip as getHeaderValue/materializeHeaders.
  if not p.responseMode and p.reqLineEnd >= 2 and p.reqLineEnd <= p.headerEnd - 1 and
     char(buf[p.reqLineEnd - 2]) == '\r' and char(buf[p.reqLineEnd - 1]) == '\n':
    i = p.reqLineEnd
  else:
    while i < p.headerEnd - 1:
      if char(buf[i]) == '\r' and char(buf[i+1]) == '\n':
        i += 2
        break
      inc i
  while i < p.headerEnd - 1:
    if char(buf[i]) == '\r' and char(buf[i+1]) == '\n':
      inc i, 2
      continue
    let lineStart = i
    while i < p.headerEnd - 1:
      if char(buf[i]) == '\r':
        break
      inc i
    var colonPos = lineStart
    while colonPos < i and char(buf[colonPos]) != ':':
      inc colonPos
    if colonPos < i and colonPos > lineStart and
       colonPos - lineStart == name.len:
      var eq = true
      for k in 0 ..< name.len:
        var a = buf[lineStart + k]
        var b = byte(name[k])
        if a >= byte('A') and a <= byte('Z'): a += byte('a') - byte('A')
        if b >= byte('A') and b <= byte('Z'): b += byte('a') - byte('A')
        if a != b:
          eq = false
          break
      if eq:
        var valStart = colonPos + 1
        while valStart < i and char(buf[valStart]) == ' ':
          inc valStart
        if i - valStart > 0:
          var value = newString(i - valStart)
          copyMem(addr value[0], addr buf[valStart], i - valStart)
          result.add(value)
        else:
          result.add("")
    if i < p.headerEnd - 1 and char(buf[i]) == '\r':
      inc i
    inc i

proc getHeaderValue*(p: HttpParser, name: string): lent string =
  ## Value of header `name` (case-insensitive ASCII), or "" when absent.
  ## Zero-alloc lookup: scans the raw header bytes and copies only the matched
  ## value into reused per-parser scratch — no table, no per-header strings
  ## (compare `getHeaders`, which materializes every header). Last-wins on
  ## duplicates, same as `peekContentType`. The result aliases parser
  ## scratch: copy it before calling this again or resetting the parser.
  p.headerValCache.setLen(0)
  if name.len == 0 or p.headerEnd < 0:
    return p.headerValCache
  let buf = cast[ptr UncheckedArray[byte]](addr p.buf[0])
  var i = 0
  # Same first-line skip as materializeHeaders (cached request-line offset,
  # with the walk fallback for response-mode parsers).
  if not p.responseMode and p.reqLineEnd >= 2 and p.reqLineEnd <= p.headerEnd - 1 and
     char(buf[p.reqLineEnd - 2]) == '\r' and char(buf[p.reqLineEnd - 1]) == '\n':
    i = p.reqLineEnd
  else:
    while i < p.headerEnd - 1:
      if char(buf[i]) == '\r' and char(buf[i+1]) == '\n':
        i += 2
        break
      inc i
  var matchStart = -1
  var matchLen = 0
  while i < p.headerEnd - 1:
    if char(buf[i]) == '\r' and char(buf[i+1]) == '\n':
      inc i, 2
      continue
    let lineStart = i
    while i < p.headerEnd - 1:
      if char(buf[i]) == '\r':
        break
      inc i
    var colonPos = lineStart
    while colonPos < i and char(buf[colonPos]) != ':':
      inc colonPos
    if colonPos < i and colonPos > lineStart and
       colonPos - lineStart == name.len:
      # Length pre-check, then ASCII case-insensitive compare (no alloc).
      var eq = true
      for k in 0 ..< name.len:
        var a = buf[lineStart + k]
        var b = byte(name[k])
        if a >= byte('A') and a <= byte('Z'): a += byte('a') - byte('A')
        if b >= byte('A') and b <= byte('Z'): b += byte('a') - byte('A')
        if a != b:
          eq = false
          break
      if eq:
        var valStart = colonPos + 1
        while valStart < i and char(buf[valStart]) == ' ':
          inc valStart
        matchStart = valStart  # last-wins: keep scanning for duplicates
        matchLen = i - valStart
    if i < p.headerEnd - 1 and char(buf[i]) == '\r':
      inc i
    inc i
  if matchStart >= 0:
    p.headerValCache.setLen(matchLen)
    if matchLen > 0:
      copyMem(addr p.headerValCache[0], addr buf[matchStart], matchLen)
  p.headerValCache

# ── HttpRequest: lazy accessors ──────────────────────────────────────────────

proc getRequest*(p: HttpParser): HttpRequest =
  assert p.phase == PhaseComplete
  result = HttpRequest(
    parser:     p,
    httpMethod: p.methodCache,
    headersReady: false,
    bodyReady:  false,
  )

proc getMethod*(req: HttpRequest): HttpMethod {.inline.} =
  req.httpMethod

proc getPath*(req: HttpRequest): lent string {.inline.} =
  let p = req.parser
  if p.pathCache.len == 0 and p.pathEnd > p.pathStart:
    let buf = cast[ptr UncheckedArray[byte]](addr p.buf[0])
    let plen = p.pathEnd - p.pathStart
    p.pathCache.setLen(plen)
    copyMem(addr p.pathCache[0], addr buf[p.pathStart], plen)
  p.pathCache

var peekEmptyScratch {.threadvar.}: array[1, byte]
  ## Backing for empty `peekPathBytes` views (never indexed, len is 0).

template peekPathBytes*(req: HttpRequest): openArray[byte] =
  ## Zero-copy view of the request path, borrowed from the parser buffer.
  ## Unlike `getPath` this performs no allocation — prefer it on hot paths
  ## where the bytes are consumed synchronously (routing prefix checks,
  ## `send(ptr, len)`). Valid only during dispatch: the next pipelined
  ## request on the connection may recycle the buffer.
  block:
    let peekParser = req.parser
    if peekParser != nil and peekParser.pathStart >= 0 and
       peekParser.pathEnd > peekParser.pathStart and
       peekParser.pathEnd <= peekParser.bufLen and
       peekParser.bufLen <= peekParser.buf.len and peekParser.buf.len > 0:
      peekParser.buf.toOpenArray(peekParser.pathStart, peekParser.pathEnd - 1)
    else:
      peekEmptyScratch.toOpenArray(0, -1)

proc peekMethodView*(req: HttpRequest): tuple[data: ptr UncheckedArray[byte];
    len: int] {.inline.} =
  ## Zero-copy view of the raw request method bytes, borrowed from the
  ## parser's fixed token buffer. Unlike `getMethod()` this preserves
  ## extension verbs registered via voodoo (`extendEnum`) byte for byte.
  ## Valid only during dispatch: the next request on the connection may
  ## recycle the buffer. Used by the libpowpow C ABI (`src/powpow/capi/`).
  let p = req.parser
  if p != nil and p.methodLen > 0 and p.methodLen <= p.methodStr.len:
    (cast[ptr UncheckedArray[byte]](addr p.methodStr[0]), p.methodLen)
  else:
    (nil, 0)

proc getQuery*(req: HttpRequest): lent string {.inline.} =
  let p = req.parser
  if p.queryCache.len == 0 and p.queryStart >= 0:
    let buf = cast[ptr UncheckedArray[byte]](addr p.buf[0])
    let qlen = p.queryEnd - p.queryStart
    p.queryCache.setLen(qlen)
    copyMem(addr p.queryCache[0], addr buf[p.queryStart], qlen)
  p.queryCache

proc getUrl*(req: HttpRequest): lent string =
  if req.urlVal.len == 0:
    let path = req.getPath()
    let query = req.getQuery()
    if query.len > 0:
      req.urlVal.setLen(path.len + query.len + 1)
      if path.len > 0:
        copyMem(addr req.urlVal[0], unsafeAddr path[0], path.len)
      req.urlVal[path.len] = '?'
      copyMem(addr req.urlVal[path.len + 1], unsafeAddr query[0], query.len)
    else:
      req.urlVal.setLen(path.len)
      if path.len > 0:
        copyMem(addr req.urlVal[0], unsafeAddr path[0], path.len)
  req.urlVal

proc materializeHeaders(p: HttpParser, h: HttpHeaders) =
  ## Scan the header section of `p.buf` (skipping the first line — a request
  ## or a response status line) and fill `h`. Shared by request and response
  ## accessors.
  let buf = cast[ptr UncheckedArray[byte]](addr p.buf[0])
  h.clear()
  var i = 0
  # Skip the first line. parseRequestLine already located the request-line
  # CRLF — reuse the cached offset when it is verifiably still the terminator
  # (same guards as scanHeaders; response-mode parsers never populate the
  # cache and fall back to the walk).
  if not p.responseMode and p.reqLineEnd >= 2 and p.reqLineEnd <= p.headerEnd - 1 and
     char(buf[p.reqLineEnd - 2]) == '\r' and char(buf[p.reqLineEnd - 1]) == '\n':
    i = p.reqLineEnd
  else:
    while i < p.headerEnd - 1:
      if char(buf[i]) == '\r' and char(buf[i+1]) == '\n':
        i += 2
        break
      inc i
  # Parse headers — scan for colon directly in buffer, avoid intermediate line string
  while i < p.headerEnd - 1:
    if char(buf[i]) == '\r' and char(buf[i+1]) == '\n':
      inc i, 2
      continue
    let lineStart = i
    while i < p.headerEnd - 1:
      if char(buf[i]) == '\r':
        break
      inc i
    let lineLen = i - lineStart
    if lineLen > 0:
      var colonPos = lineStart
      while colonPos < i and char(buf[colonPos]) != ':':
        inc colonPos
      if colonPos < i and colonPos > lineStart:
        let keyLen = colonPos - lineStart
        var key = newString(keyLen)
        copyMem(addr key[0], addr buf[lineStart], keyLen)
        var valStart = colonPos + 1
        while valStart < i and char(buf[valStart]) == ' ':
          inc valStart
        let valLen = i - valStart
        if valLen > 0:
          var value = newString(valLen)
          copyMem(addr value[0], addr buf[valStart], valLen)
          h.add(key, value)
        else:
          h.add(key, "")
    if i < p.headerEnd - 1 and char(buf[i]) == '\r':
      inc i
    inc i

proc getHeaders*(req: HttpRequest): HttpHeaders =
  if not req.headersReady:
    if req.headersVal.isNil:
      req.headersVal = newHttpHeaders()
    req.parser.materializeHeaders(req.headersVal)
    req.headersReady = true
  return req.headersVal

proc getHeaderValue*(req: HttpRequest, name: string): lent string {.inline.} =
  ## Zero-alloc single-header lookup (see the parser twin). Prefer this over
  ## `getHeaders()` when a handler needs one header value.
  req.parser.getHeaderValue(name)

proc hasTrailers*(p: HttpParser): bool {.inline.} =
  ## True when the chunked message carried a non-empty trailer section.
  p.trailers.len > 0

func getTrailers*(p: HttpParser): lent seq[(string, string)] {.inline.} =
  ## Trailers sent after the zero-size chunk of a chunked body (RFC 9112
  ## §7.1.3). Empty for non-chunked messages or when no trailers were sent.
  ## Only meaningful once `phase` is `PhaseComplete`.
  p.trailers

proc getTrailer*(p: HttpParser, name: string): string =
  ## First trailer value matching `name` (case-insensitive), or "".
  for (k, v) in p.trailers:
    if k.toLowerAscii() == name.toLowerAscii():
      return v
  ""

proc getTrailers*(req: HttpRequest): lent seq[(string, string)] {.inline.} =
  req.parser.getTrailers()

proc hasTrailers*(req: HttpRequest): bool {.inline.} =
  req.parser.hasTrailers()

proc getTrailer*(req: HttpRequest, name: string): string {.inline.} =
  req.parser.getTrailer(name)

proc getHeaders*(p: HttpParser): HttpHeaders =
  ## Materialize the response headers (response mode).
  if not p.respHeadersReady:
    if p.respHeaders.isNil:
      p.respHeaders = newHttpHeaders()
    p.materializeHeaders(p.respHeaders)
    p.respHeadersReady = true
  p.respHeaders

func getStatusCode*(p: HttpParser): HttpCode {.inline.} =
  p.statusCode

func getHttpMinor*(p: HttpParser): int {.inline.} =
  p.httpMinor

func isChunked*(p: HttpParser): bool {.inline.} =
  p.transferChunked

func headersDone*(p: HttpParser): bool {.inline.} =
  p.headerEnd >= 0

func getStatusText*(p: HttpParser): lent string =
  if p.statusTextCache.len == 0 and p.statusTextLen > 0:
    let buf = cast[ptr UncheckedArray[byte]](addr p.buf[0])
    p.statusTextCache.setLen(p.statusTextLen)
    copyMem(addr p.statusTextCache[0], addr buf[p.statusTextStart], p.statusTextLen)
  p.statusTextCache

func getContentLength*(p: HttpParser): int {.inline.} =
  p.contentLength

func getConnectionClose*(p: HttpParser): bool {.inline.} =
  p.connectionClose

proc getBody*(p: HttpParser): seq[byte] =
  ## Get the response body. Returns empty seq if no body.
  if not p.respBodyReady:
    if p.transferChunked and p.chunkBodyLen > 0:
      p.respBody.setLen(p.chunkBodyLen)
      copyMem(addr p.respBody[0], addr p.buf[p.headerEnd], p.chunkBodyLen)
    elif p.contentLength > 0 and p.bufLen >= p.contentEnd:
      p.respBody.setLen(p.contentLength)
      copyMem(addr p.respBody[0], addr p.buf[p.headerEnd], p.contentLength)
    else:
      p.respBody.setLen(0)
    p.respBodyReady = true
  p.respBody

proc finalizeCloseDelimited*(p: HttpParser) =
  ## For a response without Content-Length / Transfer-Encoding whose body is
  ## delimited by connection close, promote every buffered byte after the
  ## header section to the body. Call when the peer closes the connection and
  ## the response was otherwise complete.
  if p.transferChunked or p.contentLength >= 0: return
  let remaining = p.bufLen - p.headerEnd
  if remaining > 0:
    p.contentLength = remaining
    p.bodyLen = remaining
    p.phase = PhaseComplete
    p.respBodyReady = false

func getContentLength*(req: HttpRequest): int {.inline.} =
  req.parser.contentLength

func getConnectionClose*(req: HttpRequest): bool {.inline.} =
  req.parser.connectionClose

proc getClientIp*(req: HttpRequest): string {.inline.} =
  if req.conn != nil: req.conn.getClientIp() else: ""

proc getBody*(req: HttpRequest): seq[byte] =
  ## Get the request body. Returns empty seq if no body.
  if not req.bodyReady:
    let p = req.parser
    if p.transferChunked and p.chunkBodyLen > 0:
      # Chunked body - already decoded into buffer
      req.bodyVal.setLen(p.chunkBodyLen)
      copyMem(addr req.bodyVal[0],
              addr p.buf[p.headerEnd], p.chunkBodyLen)
    elif p.contentLength > 0 and p.bufLen >= p.contentEnd:
      # Content-Length body
      req.bodyVal.setLen(p.contentLength)
      copyMem(addr req.bodyVal[0],
              addr p.buf[p.headerEnd], p.contentLength)
    else:
      req.bodyVal.setLen(0)
    req.bodyReady = true
  return req.bodyVal

proc getBodyString*(req: HttpRequest): string =
  ## Get the request body as a string.
  let body = req.getBody()
  if body.len == 0: return ""
  result = newString(body.len)
  copyMem(addr result[0], unsafeAddr body[0], body.len)

# ── Body streaming ────────────────────────────────────────────────────────────

template bodyLen(p: HttpParser): int =
  if p.transferChunked: p.chunkBodyLen
  elif p.contentLength > 0: p.contentLength
  else: 0

proc getBodyStream*(req: HttpRequest): BodyStream =
  ## Returns a BodyStream for reading the request body in chunks.
  result.parser = req.parser
  result.readPos = 0

proc readChunk*(stream: var BodyStream; maxLen: Natural): seq[byte] =
  ## Reads up to maxLen bytes from the body stream.
  ## Returns empty seq when no more data is available.
  let p = stream.parser
  let blen = bodyLen(p)
  let available = blen - stream.readPos
  if available <= 0: return @[]
  let toRead = min(available, maxLen)
  result = newSeq[byte](toRead)
  if toRead > 0:
    let src = cast[ptr UncheckedArray[byte]](addr p.buf[p.headerEnd + stream.readPos])
    copyMem(addr result[0], src, toRead)
    stream.readPos += toRead

proc readChunkString*(stream: var BodyStream; maxLen: Natural): string =
  ## Reads up to maxLen bytes from the body stream as a string.
  let p = stream.parser
  let blen = bodyLen(p)
  let available = blen - stream.readPos
  if available <= 0: return ""
  let toRead = min(available, maxLen)
  result = newString(toRead)
  if toRead > 0:
    let src = cast[ptr UncheckedArray[byte]](addr p.buf[p.headerEnd + stream.readPos])
    copyMem(addr result[0], src, toRead)
    stream.readPos += toRead

proc peekChunk*(stream: var BodyStream; maxLen: Natural): tuple[data: ptr UncheckedArray[byte]; len: int] =
  ## Returns a pointer and length to the next available chunk (up to maxLen).
  ## No copy is performed. The pointer is only valid until the next buffer operation.
  let p = stream.parser
  let blen = bodyLen(p)
  let available = blen - stream.readPos
  if available <= 0: return (nil, 0)
  let toRead = min(available, maxLen)
  result = (cast[ptr UncheckedArray[byte]](addr p.buf[p.headerEnd + stream.readPos]), toRead)

proc drainChunk*(stream: var BodyStream; len: Natural) {.inline.} =
  let p = stream.parser
  let blen = bodyLen(p)
  let available = blen - stream.readPos
  stream.readPos += min(len, available)

proc readChunkInto*(stream: var BodyStream; buf: var seq[byte]; maxLen: Natural): int =
  ## Reads up to maxLen bytes into a pre-allocated buffer.
  ## Returns the number of bytes written (0 = EOF).
  ## The caller can reuse `buf` across calls — no per-chunk allocation.
  let p = stream.parser
  let blen = bodyLen(p)
  let available = blen - stream.readPos
  if available <= 0: return 0
  let toRead = min(available, maxLen)
  buf.setLen(toRead)
  if toRead > 0:
    let src = cast[ptr UncheckedArray[byte]](addr p.buf[p.headerEnd + stream.readPos])
    copyMem(addr buf[0], src, toRead)
    stream.readPos += toRead
  result = toRead

proc peekAll*(stream: BodyStream): tuple[data: ptr UncheckedArray[byte]; len: int] =
  ## Zero-copy view of the entire remaining body. No allocation.
  ## The pointer is valid for the duration of the request handler.
  let p = stream.parser
  let blen = bodyLen(p)
  let remaining = blen - stream.readPos
  if remaining <= 0: return (nil, 0)
  result = (cast[ptr UncheckedArray[byte]](addr p.buf[p.headerEnd + stream.readPos]), remaining)

# ── Zero-copy body view ───────────────────────────────────────────────────────

proc getBodyView*(p: HttpParser): tuple[data: ptr UncheckedArray[byte]; len: int] =
  ## Zero-copy pointer into the parser buffer for the entire body.
  ## No allocation. The pointer is valid until `feed()` is called again.
  ##
  ## For Content-Length bodies: points to p.buf[p.headerEnd], len = contentLength.
  ## For chunked bodies: points to decoded data in p.buf[p.headerEnd], len = chunkBodyLen.
  ## Returns (nil, 0) if no body is present.
  if p.transferChunked and p.chunkBodyLen > 0:
    result = (cast[ptr UncheckedArray[byte]](addr p.buf[p.headerEnd]), p.chunkBodyLen)
  elif p.contentLength > 0 and p.bufLen >= p.contentEnd:
    result = (cast[ptr UncheckedArray[byte]](addr p.buf[p.headerEnd]), p.contentLength)
  else:
    result = (nil, 0)

proc bodyView*(req: HttpRequest): tuple[data: ptr UncheckedArray[byte]; len: int] =
  ## Zero-copy pointer into the parser buffer for the entire body.
  ## No allocation. The pointer is valid for the duration of the request handler.
  req.parser.getBodyView()

# ── Zero-copy field views (used by the libpowpow C ABI) ───────────────────────
#
# These return raw pointers into parser/request-owned storage. They exist
# because the lent-string accessors (getPath/getQuery/getUrl/getHeaderValue)
# cannot have their results bound to a local in another module and have the
# element address escape: that binding copies, and the copy dies with the
# binding frame. A tuple view computed here points straight at the owning
# field's buffer instead. All views are valid only during dispatch.

proc getPathView*(req: HttpRequest): tuple[data: ptr UncheckedArray[byte];
    len: int] {.inline.} =
  ## View of the request path in `pathCache` storage. Materializes via
  ## `getPath()` first (like the native accessor): for streamed/spilled
  ## bodies the parser buffer has been compacted to leftover bytes only,
  ## so raw path offsets into it are meaningless, while the lazily filled
  ## cache (read from the retained slab, exactly as `getPath()` does)
  ## still holds the path. Valid during dispatch.
  discard req.getPath()
  let p = req.parser
  if p != nil and p.pathCache.len > 0:
    (cast[ptr UncheckedArray[byte]](unsafeAddr p.pathCache[0]),
     p.pathCache.len)
  else:
    (nil, 0)

proc getQueryView*(req: HttpRequest): tuple[data: ptr UncheckedArray[byte];
    len: int] {.inline.} =
  ## View of the raw query in `queryCache` storage (see `getPathView` for
  ## why this materializes first instead of slicing the parser buffer).
  discard req.getQuery()
  let p = req.parser
  if p != nil and p.queryCache.len > 0:
    (cast[ptr UncheckedArray[byte]](unsafeAddr p.queryCache[0]),
     p.queryCache.len)
  else:
    (nil, 0)

proc getUrlView*(req: HttpRequest): tuple[data: ptr UncheckedArray[byte];
    len: int] {.inline.} =
  ## Zero-copy view of the materialised URL (`req.urlVal` storage). Fills the
  ## cache via `getUrl()` first (the returned copy is discarded; the field
  ## storage is what the view points into).
  discard req.getUrl()
  if req.urlVal.len > 0:
    (cast[ptr UncheckedArray[byte]](unsafeAddr req.urlVal[0]), req.urlVal.len)
  else:
    (nil, 0)

proc getHeaderValueView*(req: HttpRequest; name: string):
    tuple[data: ptr UncheckedArray[byte]; len: int] {.inline.} =
  ## Zero-copy view of a header value in parser scratch (see
  ## `getHeaderValue`): valid until the next header lookup on this parser.
  ## Fills the scratch via `getHeaderValue()` first, then points straight
  ## into the scratch field.
  discard req.parser.getHeaderValue(name)
  let p = req.parser
  if p.headerValCache.len > 0:
    (cast[ptr UncheckedArray[byte]](unsafeAddr p.headerValCache[0]),
     p.headerValCache.len)
  else:
    (nil, 0)

# ── Lazy multipart accessor ────────────────────────────────────────────────────

proc getMultipart*(req: HttpRequest; tmpDir = ""): MultipartStreamerRef =
  ## Lazily parse multipart/form-data from the request body on first call.
  ## Returns a `MultipartStreamerRef` with parsed boundaries, or nil if
  ## the Content-Type is not multipart/form-data.
  ##
  ## Uses `bodyView()` internally for zero-copy access to the parser buffer.
  ## Feeds in 64KB chunks for lightweight per-chunk processing (magic number
  ## checking, file writes, etc). For streaming routes (auto-detected multipart
  ## Content-Type), the parser buffer is bypassed entirely and `req.streamer`
  ## is pre-populated — returns immediately with zero additional work.
  ##
  ## Memory (lazy, already-buffered body): parser buffer + 64KB write buffer.
  ## Memory (streaming, auto-detected): ~4KB headers + 64KB write buffer.
  ##
  ## Usage:
  ##   let mp = req.getMultipart()
  ##   if mp != nil and mp.isComplete():
  ##     for b in mp.boundaries(): ...
  ##     mp.cleanup()
  if req.streamer != nil:
    return req.streamer
  let headers = req.getHeaders()
  let ct = headers.getOrDefault("Content-Type", @[""].HttpHeaderValues)
  if not string(ct).startsWith("multipart/form-data"):
    return nil
  try:
    var ms = newMultipartStreamerRef(string(ct), tmpDir = tmpDir)
    let (data, totalLen) = req.bodyView()
    if totalLen > 0 and data != nil:
      const ChunkSize = 65536
      var pos = 0
      while pos < totalLen:
        let chunkLen = min(ChunkSize, totalLen - pos)
        let chunk = cast[ptr UncheckedArray[byte]](cast[int](data) + pos)
        ms[].feed(chunk, chunkLen)
        pos += chunkLen
    req.streamer = ms
    return ms
  except MultipartSizeLimitError:
    # Body exceeded a configured size limit — return nil so the handler can
    # decide (the server's auto-stream path replies 413 itself).
    return nil
  except MultipartInvalidHeader:
    # Malformed part headers — never let a CatchableError escape into the
    # handler's call stack as an unhandled exception.
    return nil

# ── Stream raw body to file (on-demand) ────────────────────────────────────

proc streamToFile*(req: HttpRequest; tmpDir = ""): string =
  ## Stream the request body (or re-stream from buffer) to a temp file.
  ## Returns the temp file path. The caller should delete the file when done.
  ##
  ## If the route uses `streamToFile = true`, the body was already streamed
  ## and this just returns `req.streamPath`. Otherwise, it feeds body bytes
  ## from the parser buffer to a temp file in 64KB chunks — zero extra copies
  ## beyond the one already in the parser buffer.
  ##
  ## Usage:
  ##   let path = req.streamToFile()
  ##   defer: removeFile(path)
  ##   # process path...
  if req.streamPath.len > 0:
    return req.streamPath
  let (data, totalLen) = req.parser.getBodyView()
  if totalLen == 0 or data == nil:
    return ""
  let dir = if tmpDir.len > 0: tmpDir else: getTempDir()
  discard existsOrCreateDir(dir)
  # Private (0600), O_EXCL temp file: world-readable uploads and the temp-file
  # symlink race are both prevented. Retry on the astronomically unlikely
  # chance the generated name already exists (e.g. attacker pre-created it).
  var filePath = ""
  var f: File
  for attempt in 0 ..< 8:
    filePath = dir / $genOid()
    try:
      f = openPrivateFile(filePath)
      break
    except IOError:
      filePath = ""
  if filePath.len == 0:
    return ""
  defer: f.close()
  const StreamChunk = 65536
  var pos = 0
  while pos < totalLen:
    let chunkLen = min(StreamChunk, totalLen - pos)
    let src = cast[ptr UncheckedArray[byte]](cast[int](data) + pos)
    discard f.writeBuffer(cast[pointer](src), chunkLen)
    pos += chunkLen
  req.streamPath = filePath
  return filePath

func headerBytes*(req: HttpRequest): int {.inline.} =
  req.parser.headerEnd

proc getRemainingData*(p: HttpParser): seq[byte] =
  ## Return any unconsumed bytes after the HTTP headers (and body, if present).
  ## Useful after an HTTP/1.1 upgrade (e.g. WebSocket) where extra bytes
  ## from the initial TCP read may contain the first protocol frames.
  let consumed = if p.transferChunked: p.bodyStart  # past the final CRLF
                 elif p.contentLength > 0: p.contentEnd
                 else: p.headerEnd
  let leftover = p.bufLen - consumed
  if leftover > 0:
    result = newSeq[byte](leftover)
    copyMem(addr result[0], unsafeAddr p.buf[consumed], leftover)
  else:
    result = @[]

# ── Server-Sent Events (SSE) ─────────────────────────────────────────────────

type
  SseEvent* = object
    ## One dispatched Server-Sent Events message (WHATWG HTML §9.2.6).
    event*: string   ## event type ("message" when the `event:` field absent)
    data*: string    ## payload lines joined with "\n" (no trailing newline)
    id*: string      ## last event ID in scope ("" when never set)
    retry*: int      ## reconnection time ms from `retry:` (0 when absent)

  SseParser* = ref object
    ## Incremental SSE stream parser for the client side. Feed decoded
    ## chunk/body bytes as they arrive; complete events are returned.
    ## The last event ID persists across `feed` calls per spec.
    buf: string
    lastId: string

proc newSseParser*(): SseParser =
  ## Create an empty incremental SSE parser.
  SseParser(buf: "", lastId: "")

proc formatSseEvent*(data: openArray[byte], event: openArray[char] = [],
                      id: openArray[char] = [], retry = 0): string =
  ## Format one SSE message for `SseStream.sendEvent` / `writeChunk`.
  ## Multi-line `data` emits one `data:` line per line; the block ends with
  ## a blank line. `retry` <= 0 omits the `retry:` field.
  ## openArray core: input is viewed, never sliced — no per-line temps.
  result = newStringOfCap(data.len + event.len + id.len + 32)
  if id.len > 0:
    result.add("id: ")
    for ch in id:
      if ch != '\r' and ch != '\n':
        result.add(ch)
    result.add("\n")
  if event.len > 0:
    result.add("event: ")
    for ch in event:
      if ch != '\r' and ch != '\n':
        result.add(ch)
    result.add("\n")
  if data.len == 0:
    result.add("data: \n")
  else:
    result.add("data: ")
    # Every line-break flavour (LF, CR, CRLF) becomes a fresh `data:`
    # line. Passing a lone CR through raw would let it act as a line
    # break on the receiving parser without the `data:` prefix — the
    # following bytes would be parsed as a new SSE field (injection).
    var i = 0
    var endedWithBreak = false
    while i < data.len:
      let b = data[i]
      if b == byte('\r') or b == byte('\n'):
        inc i
        if b == byte('\r') and i < data.len and data[i] == byte('\n'):
          inc i  # CRLF counts as one break
        result.add('\n')
        endedWithBreak = true
        if i < data.len:
          result.add("data: ")
      else:
        result.add(char(b))
        endedWithBreak = false
        inc i
    if not endedWithBreak:
      result.add("\n")
  if retry > 0:
    result.add("retry: " & $retry & "\n")
  result.add("\n")

proc formatSseEvent*(data: string, event = "", id = "",
                     retry = 0): string {.inline.} =
  ## String wrapper: views the input, no copy before formatting.
  if data.len == 0:
    formatSseEvent([], event.toOpenArray(0, event.high),
                   id.toOpenArray(0, id.high), retry)
  else:
    formatSseEvent(data.toOpenArrayByte(0, data.high),
                   event.toOpenArray(0, event.high),
                   id.toOpenArray(0, id.high), retry)

proc formatSseComment*(comment: openArray[char] = []): string =
  ## Format an SSE heartbeat (`: comment`) — keeps the stream alive without
  ## dispatching an event. Multi-line comments emit one `:` line each.
  ## openArray core: input is viewed, never sliced — no per-line temps.
  result = newStringOfCap(comment.len + 8)
  if comment.len == 0:
    return ":\n\n"
  result.add(": ")
  for i in 0 ..< comment.len:
    let ch = comment[i]
    if ch == '\n':
      if result.len > 0 and result[^1] == '\r':
        result.setLen(result.len - 1)
      result.add("\n")
      if i + 1 < comment.len:
        result.add(": ")
    elif ch != '\r':
      result.add(ch)
  if comment[^1] != '\n':
    if result[^1] == '\r':
      result.setLen(result.len - 1)
    result.add("\n")
  result.add("\n")

proc feed*(p: SseParser, data: openArray[byte]): seq[SseEvent] =
  ## Feed decoded stream bytes; return newly completed events. A trailing
  ## partial block stays buffered for the next `feed`.
  ## openArray core: callers pass views, no `cast[string]` copy.
  result = @[]
  if data.len == 0:
    return
  let oldLen = p.buf.len
  p.buf.setLen(oldLen + data.len)
  copyMem(addr p.buf[oldLen], unsafeAddr data[0], data.len)
  # Normalize line endings per spec (\r\n and lone \r become \n). A
  # trailing CR is held back unnormalized: the next feed may start with
  # LF, and converting it now would turn one CRLF break split across
  # feeds into two breaks (a spurious blank line that dispatches early).
  let holdCR = p.buf.len > 0 and p.buf[^1] == '\r'
  let normEnd = p.buf.len - (if holdCR: 1 else: 0)
  var norm = newStringOfCap(normEnd)
  var i = 0
  while i < normEnd:
    if p.buf[i] == '\r':
      if i + 1 < p.buf.len and p.buf[i + 1] == '\n':
        inc i
      norm.add('\n')
    else:
      norm.add(p.buf[i])
    inc i
  p.buf.setLen(0)
  var blockStart = 0
  while true:
    let sep = norm.find("\n\n", blockStart)
    if sep < 0:
      break
    let blk = norm[blockStart ..< sep]
    blockStart = sep + 2
    var evType = ""
    var dataLines: seq[string] = @[]
    var gotData = false
    var blkId = ""
    var gotId = false
    var retry = 0
    for rawLine in blk.split('\n'):
      let line = rawLine
      if line.len == 0:
        continue
      if line[0] == ':':
        continue  # comment, ignored
      let colon = line.find(':')
      var field, value: string
      if colon < 0:
        field = line
        value = ""
      else:
        field = line[0 ..< colon]
        value = if colon + 1 < line.len: line[colon + 1 .. ^1] else: ""
        if value.len > 0 and value[0] == ' ':
          value = value[1 .. ^1]
      case field
      of "event":
        evType = value
      of "data":
        dataLines.add(value)
        gotData = true
      of "id":
        if '\0' notin value:  # NUL id is ignored per spec, keeps last ID
          blkId = value
          gotId = true
      of "retry":
        try:
          let n = parseInt(value)
          if n >= 0:
            retry = n
        except ValueError:
          discard
      else:
        discard  # unknown fields are ignored
    if gotId:
      p.lastId = blkId
    if gotData:
      result.add(SseEvent(
        event: if evType.len > 0: evType else: "message",
        data: dataLines.join("\n"),
        id: if gotId: blkId else: p.lastId,
        retry: retry))
  if blockStart < norm.len:
    p.buf.add(norm[blockStart .. ^1])
  if holdCR:
    p.buf.add('\r')

func parseAcceptsGzip*(v: openArray[char]): bool =
  ## True when an `Accept-Encoding` header value allows gzip. Token scan
  ## with q-values: `gzip` (or `*`) with q > 0 accepts; an explicit
  ## `gzip;q=0` refuses even when `*` is present. Case-insensitive,
  ## whitespace-tolerant. Unparsable qvalues are treated as q=1 (lenient).
  var gzipQ = -1.0
  var starQ = -1.0
  var i = 0
  while i < v.len:
    while i < v.len and (v[i] == ' ' or v[i] == '\t'):
      inc i
    let nameStart = i
    while i < v.len and v[i] != ',' and v[i] != ';':
      inc i
    var nameEnd = i
    while nameEnd > nameStart and (v[nameEnd - 1] == ' ' or v[nameEnd - 1] == '\t'):
      dec nameEnd
    let nameLen = nameEnd - nameStart
    var q = 1.0
    if i < v.len and v[i] == ';':
      inc i
      while i < v.len and v[i] != ',':
        while i < v.len and (v[i] == ' ' or v[i] == '\t' or v[i] == ';'):
          inc i
        if i + 1 < v.len and (v[i] == 'q' or v[i] == 'Q') and v[i + 1] == '=':
          i += 2
          while i < v.len and (v[i] == ' ' or v[i] == '\t'):
            inc i
          # Manual qvalue parse (no allocation): digits[.digits], lenient.
          var intPart = 0
          var digits = 0
          while i < v.len and v[i] >= '0' and v[i] <= '9':
            intPart = intPart * 10 + (v[i].ord - ord('0'))
            inc i
            inc digits
          var frac = 0.0
          var divi = 1.0
          if i < v.len and v[i] == '.':
            inc i
            while i < v.len and v[i] >= '0' and v[i] <= '9' and divi < 10000.0:
              frac = frac * 10.0 + float(v[i].ord - ord('0'))
              divi *= 10.0
              inc i
            while i < v.len and v[i] >= '0' and v[i] <= '9':
              inc i # beyond supported precision: skip
          if digits > 0:
            q = float(intPart) + frac / divi
        else:
          while i < v.len and v[i] != ',' and v[i] != ';':
            inc i
    if i < v.len and v[i] == ',':
      inc i
    if nameLen == 4:
      if (v[nameStart] == 'g' or v[nameStart] == 'G') and
         (v[nameStart + 1] == 'z' or v[nameStart + 1] == 'Z') and
         (v[nameStart + 2] == 'i' or v[nameStart + 2] == 'I') and
         (v[nameStart + 3] == 'p' or v[nameStart + 3] == 'P'):
        gzipQ = q
    elif nameLen == 1 and v[nameStart] == '*':
      starQ = q
  if gzipQ >= 0.0:
    return gzipQ > 0.0
  starQ > 0.0

# ── PROXY protocol ingress (haproxy) ──────────────────────────────────────────

type ProxyParseResult* = enum
  proxyNeedMore  ## prefix of a valid header; feed more bytes
  proxyOk        ## complete header with usable addresses (consumed + srcIp)
  proxyIgnored   ## complete header, no usable addresses (v1 UNKNOWN, v2 LOCAL
    ## or non-TCP): consume it, keep the socket peer
  proxyBad       ## malformed: fail closed, never feed to the HTTP parser

const ProxyV1MaxLen = 107
  ## v1 header cap including CRLF (spec). Anything longer without a newline
  ## is garbage.
const ProxyHoldCap* = 544
  ## Max buffered preface (16-byte v2 header + 512 length): bounds slow-read
  ## memory. Every valid TCP/Unix mapping fits in 16 + 216.

const proxyV2Sig: array[12, byte] = [0x0D'u8, 0x0A, 0x0D, 0x0A, 0x00, 0x0D,
  0x0A, 0x51'u8, 0x55, 0x49, 0x54, 0x0A] # \r\n\r\n\0\r\nQUIT\n
const proxyV1Magic = "PROXY "

func eqToken(data: openArray[byte]; a, b: int; s: string): bool {.inline.} =
  ## Half-open [a, b) equals `s`.
  if b - a != s.len:
    return false
  for k in 0 ..< s.len:
    if data[a + k] != byte(s[k]):
      return false
  true

func validV4Token(data: openArray[byte]; a, b: int): bool =
  ## Dotted quad in [a, b), 4x 0..255.
  var parts = 0
  var val = 0
  var digits = 0
  for i in a ..< b:
    let c = data[i]
    if c == byte('.'):
      if digits == 0 or val > 255:
        return false
      inc parts
      val = 0
      digits = 0
    elif c >= byte('0') and c <= byte('9'):
      val = val * 10 + (c.int - ord('0'))
      inc digits
      if digits > 3:
        return false
    else:
      return false
  parts == 3 and digits > 0 and val <= 255

func validV6Token(data: openArray[byte]; a, b: int): bool =
  ## Charset + colon check in [a, b). The preface comes from a trusted load
  ## balancer; a full RFC 3986 parse is overkill — this rejects
  ## log-injection shapes.
  if b - a == 0 or b - a > 45:
    return false
  var colon = false
  for i in a ..< b:
    let c = data[i]
    if c == byte(':'):
      colon = true
    elif c >= byte('0') and c <= byte('9'):
      discard
    elif c >= byte('a') and c <= byte('f'):
      discard
    elif c >= byte('A') and c <= byte('F'):
      discard
    elif c == byte('.'):
      discard # v4-mapped / v4-embedded
    else:
      return false
  colon

func validPort(data: openArray[byte]; a, b: int): bool =
  if b - a == 0 or b - a > 5:
    return false
  var v = 0
  for i in a ..< b:
    let c = data[i]
    if c < byte('0') or c > byte('9'):
      return false
    v = v * 10 + (c.int - ord('0'))
  v <= 65535

func copyToken(data: openArray[byte]; a, b: int): string =
  result = newString(b - a)
  for k in 0 ..< b - a:
    result[k] = char(data[a + k])

func formatV4At(data: openArray[byte]; off: int): string =
  ## Dotted decimal from 4 raw bytes at `off`.
  $data[off].int & "." & $data[off + 1].int & "." &
    $data[off + 2].int & "." & $data[off + 3].int

func formatV6At(data: openArray[byte]; off: int): string =
  ## Canonical text form from 16 raw bytes at `off` (std `$` compresses the
  ## longest zero run; v4-mapped presents as a plain dotted quad, like
  ## `formatIp`).
  var raw: array[16, uint8]
  for i in 0 ..< 16:
    raw[i] = data[off + i].uint8
  var mapped = true
  for i in 0 ..< 10:
    if raw[i] != 0:
      mapped = false
  if mapped and raw[10] == 0xFF'u8 and raw[11] == 0xFF'u8:
    var a4: array[4, uint8]
    for i in 0 ..< 4:
      a4[i] = raw[i + 12]
    return $IpAddress(family: IpAddressFamily.IPv4, address_v4: a4)
  $IpAddress(family: IpAddressFamily.IPv6, address_v6: raw)

func parseProxyV1(data: openArray[byte]): tuple[status: ProxyParseResult;
    consumed: int; srcIp: string] =
  ## `data` starts with "PROXY " (caller-checked). Finds the CRLF line,
  ## validates the tokens, copies out the source address on success.
  var eol = -1
  let scanEnd = min(data.len, ProxyV1MaxLen + 1)
  for i in 6 ..< scanEnd:
    if data[i] == byte('\n'):
      eol = i
      break
  if eol < 0:
    if data.len > ProxyV1MaxLen:
      return (proxyBad, 0, "")
    return (proxyNeedMore, 0, "")
  if eol + 1 > ProxyV1MaxLen or eol == 6 or data[eol - 1] != byte('\r'):
    return (proxyBad, 0, "")
  # Tokenize [6, eol-1) on single spaces (strict: no empty tokens).
  # First token decides: UNKNOWN ignores the rest of the line per spec.
  var i = 6
  let bodyEnd = eol - 2 # tokenize [6, eol-1): eol-1 is the CR itself
  var j = i
  while j <= bodyEnd and data[j] != byte(' '):
    inc j
  if eqToken(data, i, j, "UNKNOWN"):
    # Ignore everything up to the CRLF, keep the socket peer.
    return (proxyIgnored, eol + 1, "")
  var bounds: array[5, tuple[a, b: int]]
  var ntok = 0
  while i <= bodyEnd:
    if ntok >= 5:
      return (proxyBad, 0, "") # more than 5 tokens
    j = i
    while j <= bodyEnd and data[j] != byte(' '):
      inc j
    if j == i:
      return (proxyBad, 0, "") # empty token (double space / leading space)
    bounds[ntok] = (i, j)
    inc ntok
    i = j + 1
  if ntok != 5:
    return (proxyBad, 0, "")
  let (pa, pb) = bounds[0]
  let isV4 = eqToken(data, pa, pb, "TCP4")
  let isV6 = eqToken(data, pa, pb, "TCP6")
  if not isV4 and not isV6:
    return (proxyBad, 0, "")
  let (sa, sb) = bounds[1]
  let (da, db) = bounds[2]
  let (spa, spb) = bounds[3]
  let (dpa, dpb) = bounds[4]
  if isV4:
    if not validV4Token(data, sa, sb) or not validV4Token(data, da, db):
      return (proxyBad, 0, "")
  else:
    if not validV6Token(data, sa, sb) or not validV6Token(data, da, db):
      return (proxyBad, 0, "")
  if not validPort(data, spa, spb) or not validPort(data, dpa, dpb):
    return (proxyBad, 0, "")
  (proxyOk, eol + 1, copyToken(data, sa, sb))

func parseProxyV2(data: openArray[byte]): tuple[status: ProxyParseResult;
    consumed: int; srcIp: string] =
  ## Binary header. `data[0]` is 0x0D (caller-checked); the signature match
  ## is prefix-tolerant so split reads report needMore instead of bad.
  let sigLen = min(data.len, 12)
  for i in 0 ..< sigLen:
    if data[i] != proxyV2Sig[i]:
      return (proxyBad, 0, "")
  if data.len < 12:
    return (proxyNeedMore, 0, "")
  if data.len < 16:
    return (proxyNeedMore, 0, "")
  let verCmd = data[12]
  let famProto = data[13]
  let alen = (data[14].int shl 8) or data[15].int
  if (verCmd shr 4) != 0x2:
    return (proxyBad, 0, "")
  if alen > ProxyHoldCap - 16:
    return (proxyBad, 0, "")
  if data.len < 16 + alen:
    return (proxyNeedMore, 0, "")
  let total = 16 + alen
  let cmd = verCmd and 0x0F
  if cmd == 0x00:
    return (proxyIgnored, total, "") # LOCAL: accept, ignore addresses
  if cmd != 0x01:
    return (proxyBad, 0, "")
  case famProto
  of 0x11: # TCP over IPv4: src(4) dst(4) sport(2) dport(2)
    if alen < 12:
      return (proxyBad, 0, "")
    (proxyOk, total, formatV4At(data, 16))
  of 0x21: # TCP over IPv6: src(16) dst(16) sport(2) dport(2)
    if alen < 36:
      return (proxyBad, 0, "")
    (proxyOk, total, formatV6At(data, 16))
  of 0x31, 0x32: # AF_UNIX: no IP to report
    (proxyIgnored, total, "")
  else:
    (proxyBad, 0, "")

func parseProxyHeader*(data: openArray[byte]): tuple[status: ProxyParseResult;
    consumed: int; srcIp: string] =
  ## Parse one haproxy PROXY header at the start of `data` (v1 text or v2
  ## binary). `consumed` is the header length; `srcIp` the source address on
  ## `proxyOk` ("" otherwise — no allocation on non-ok paths). `proxyBad`
  ## means fail closed: never feed the bytes to the HTTP parser.
  if data.len == 0:
    return (proxyNeedMore, 0, "")
  if data[0] == byte('P'):
    if data.len < 6:
      return (proxyNeedMore, 0, "")
    for i in 0 ..< 6:
      if data[i] != byte(proxyV1Magic[i]):
        return (proxyBad, 0, "")
    return parseProxyV1(data)
  if data[0] == 0x0D'u8:
    return parseProxyV2(data)
  (proxyBad, 0, "")

proc feed*(p: SseParser, data: string): seq[SseEvent] {.inline.} =
  ## String wrapper: views the input, no copy before buffering.
  if data.len == 0:
    return @[]
  p.feed(data.toOpenArrayByte(0, data.high))
