#!/usr/bin/env bash
# Coverage-guided fuzzing for powpow's protocol parsers (libFuzzer +
# ASan/UBSan, smuggler custom mutator/crossover).
#
# Usage:
#   scripts/fuzz.sh <target> [seconds]   build (if needed) and fuzz
#   scripts/fuzz.sh --build <target>     build only
#
# Targets: http1-request http1-response http1-diff http-misc hpack
#          http2-frames ws multipart
#
# Requirements:
#   - `clue` on PATH (all builds go through clue).
#   - `smuggler` resolvable: `cd ../smuggler && clue develop` once, or an
#     installed smuggler package.
#   - clang with the libFuzzer runtime. On macOS Apple clang lacks
#     libclang_rt.fuzzer_osx.a; the script prefers MacPorts LLVM 17
#     (/opt/local/libexec/llvm-17/bin/clang) when present and links with
#     the system ld + SDK sysroot. Override with FUZZ_CLANG=/path/to/clang.
#
# Artifacts: binaries and crash/artifact dirs under build/fuzz/, running
# corpus under tests/fuzz/corpus/<target>/ (seeded from tests/fuzz/seeds/).

set -u
cd "$(dirname "$0")/.."

usage() {
  sed -n '2,25p' "$0" | sed 's/^# \{0,1\}//'
  exit "${1:-0}"
}

BUILD_ONLY=0
if [ "${1:-}" = "--build" ]; then
  BUILD_ONLY=1
  shift
fi
TARGET="${1:-}"
SECONDS="${2:-60}"
if [ -z "$TARGET" ] || [ "$TARGET" = "-h" ] || [ "$TARGET" = "--help" ]; then
  usage 0
fi

case "$TARGET" in
  http1-request)  FILE=fuzz_http1_request;  MAXLEN=8192;  DICT=1 ;;
  http1-response) FILE=fuzz_http1_response; MAXLEN=8192;  DICT=1 ;;
  http1-diff)     FILE=fuzz_http1_diff;     MAXLEN=8192;  DICT=1 ;;
  http-misc)      FILE=fuzz_http_misc;      MAXLEN=8192;  DICT=1 ;;
  hpack)          FILE=fuzz_hpack;          MAXLEN=4096;  DICT=0 ;;
  http2-frames)   FILE=fuzz_http2_frames;   MAXLEN=16384; DICT=0 ;;
  ws)             FILE=fuzz_ws;             MAXLEN=8192;  DICT=0 ;;
  multipart)      FILE=fuzz_multipart;      MAXLEN=16384; DICT=1 ;;
  *) echo "unknown target: $TARGET" >&2; usage 1 ;;
esac

command -v clue >/dev/null 2>&1 || {
  echo "error: clue not on PATH (install clue; builds go through clue)" >&2
  exit 1
}

CLANG="${FUZZ_CLANG:-}"
if [ -z "$CLANG" ]; then
  if [ -x /opt/local/libexec/llvm-17/bin/clang ]; then
    CLANG=/opt/local/libexec/llvm-17/bin/clang
  elif command -v clang >/dev/null 2>&1; then
    CLANG="$(command -v clang)"
  else
    echo "error: no clang found (set FUZZ_CLANG=/path/to/clang)" >&2
    exit 1
  fi
fi
export PATH="$(dirname "$CLANG"):$PATH"

OUT="build/fuzz/$TARGET"
mkdir -p build/fuzz

# Single-token flags only: clue splits embedded spaces in forwarded args.
FLAGS="--cc:clang --mm:orc --noMain:on --panics:on -d:noSignalHandler -d:useMalloc -d:fuzzTarget -g"
FLAGS="$FLAGS --passC:-fsanitize=fuzzer,address,undefined"
FLAGS="$FLAGS --passL:-fsanitize=fuzzer,address,undefined"
if [ "$(uname -s)" = "Darwin" ]; then
  SDK="$(xcrun --show-sdk-path)"
  FLAGS="$FLAGS --passC:--sysroot=$SDK --passL:--sysroot=$SDK"
  # Keep MacPorts' GNU ld out of the link; Apple ld handles the SDK.
  FLAGS="$FLAGS --passL:-fuse-ld=/usr/bin/ld"
  case "$CLANG" in
    /opt/local/*) FLAGS="$FLAGS --passL:-L/opt/local/lib" ;;
  esac
fi

echo "building $TARGET ($FILE) with $CLANG ..."
# shellcheck disable=SC2086
clue build "tests/fuzz/$FILE.nim" --out:"$OUT" $FLAGS || exit 1
echo "built: $OUT"
[ "$BUILD_ONLY" = "1" ] && exit 0

CORPUS="tests/fuzz/corpus/$TARGET"
mkdir -p "$CORPUS"
if [ -d "tests/fuzz/seeds/$TARGET" ]; then
  cp -n tests/fuzz/seeds/$TARGET/* "$CORPUS/" 2>/dev/null || true
fi

mkdir -p "build/fuzz/crashes-$TARGET"
ARGS=("$CORPUS" "-max_total_time=$SECONDS" "-max_len=$MAXLEN"
      "-rss_limit_mb=2048" "-artifact_prefix=build/fuzz/crashes-$TARGET/")
if [ "$DICT" = "1" ]; then
  ARGS+=("-dict=tests/fuzz/http.dict")
fi

echo "fuzzing $TARGET for ${SECONDS}s (corpus: $CORPUS) ..."
"./$OUT" "${ARGS[@]}"
RC=$?
if [ "$RC" != "0" ]; then
  echo "fuzz run ended with exit code $RC; artifacts in build/fuzz/crashes-$TARGET/" >&2
fi
exit "$RC"
