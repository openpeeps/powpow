## tests/fuzz/fuzz_hpack.nim — libFuzzer target: HPACK decoder (RFC 7541).
##
## Header-block decode against a fresh context (malformed blocks raise
## `HpackError`, which is expected and caught), dynamic-table accounting
## invariants afterwards, Huffman round-trip, and the integer/string
## literal decoders at fuzz-controlled offsets.
##
## Build/run: scripts/fuzz.sh hpack <seconds>

import ./fuzzlib
import powpow/proto/hpack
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

proc fuzzOne*(data: ptr UncheckedArray[byte], size: csize_t): cint =
  let input = inputBytes(data, size)

  # ── Header block decode ─────────────────────────────────────────────────
  var ctx = newHpackContext()
  try:
    let headers = ctx.decode(input)
    doAssert headers.len <= input.len + 1, "more headers than input bytes"
  except HpackError:
    discard
  # Dynamic table accounting must stay exact and within the ceiling.
  doAssert ctx.tableSize >= 0, "negative HPACK table size"
  doAssert ctx.tableSize <= ctx.maxAllowedSize,
    "HPACK table size exceeds protocol limit"
  var recomputed = 0
  for e in ctx.table:
    recomputed += e.name.len + e.value.len + 32
  doAssert recomputed == ctx.tableSize, "HPACK table accounting drift"

  # ── Huffman round-trip on arbitrary bytes ───────────────────────────────
  let n = min(input.len, 256)
  var text = newString(n)
  for i in 0 ..< n:
    text[i] = char(input[i])
  let encoded = huffmanEncode(text)
  try:
    let decoded = huffmanDecode(encoded)
    doAssert decoded == text, "Huffman round-trip mismatch"
  except HpackError:
    doAssert false, "decoder rejected its own Huffman encoding"

  # ── Integer / string literal decoders at a fuzz-controlled offset ───────
  if input.len > 0:
    let pos = int(input[0]) mod input.len
    let prefixBits = 1 + (int(input[^1]) mod 7)
    try:
      let (value, next) = decodeInt(input, pos, prefixBits)
      doAssert value >= 0, "negative HPACK integer"
      doAssert next > pos and next <= input.len, "integer cursor out of bounds"
      let (s, snext) = decodeString(input, pos)
      doAssert snext > pos and snext <= input.len, "string cursor out of bounds"
      doAssert s.len <= HpackMaxStringLen, "string over HPACK cap"
    except HpackError:
      discard
  0

when defined(fuzzTarget):
  proc LLVMFuzzerTestOneInput*(data: ptr UncheckedArray[byte];
                              size: csize_t): cint {.exportc, dynlib.} =
    fuzzOne(data, size)

when defined(fuzzStandalone) and isMainModule:
  quit(standaloneMain(fuzzOne))
