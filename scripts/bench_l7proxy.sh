#!/bin/bash
# scripts/bench_l7proxy.sh — local macOS wrk benchmark for the L7 reverse proxy.
#
# Local-only: numbers are for this Mac (kqueue), not CI/Linux. Same-machine
# A/B only; loopback, Nim 2.4.0, `nim c -d:release`.
#
# Usage:
#   ./scripts/bench_l7proxy.sh [--duration 10] [--threads 4] [--conns 100]
#                              [--smoke] [--cell <name>]
#
# Output: bench-l7proxy/<stamp>/ with raw wrk logs + summary.md table.
set -u

DURATION=10
THREADS=4
CONNS=100
SMOKE=0
ONLY=""

while [ $# -gt 0 ]; do
  case "$1" in
    --duration) DURATION="$2"; shift 2;;
    --threads)  THREADS="$2";  shift 2;;
    --conns)    CONNS="$2";    shift 2;;
    --smoke)    SMOKE=1; shift;;
    --cell)     ONLY="$2"; shift 2;;
    *) echo "unknown arg: $1" >&2; exit 1;;
  esac
done

if [ "$SMOKE" = 1 ]; then
  DURATION=2
fi

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="$ROOT/examples/l7proxy_bench"
OUT="$ROOT/bench-l7proxy/$(date +%Y%m%d-%H%M%S)"
mkdir -p "$OUT"

echo "building bench topology (release)..."
(cd "$ROOT" && nim c -d:release --hints:off examples/l7proxy_bench.nim) >&2 || exit 1

PPORT=9180
BBASE=9181

# name|mode|backends|body|routes|rules|retry|retry500|poison|path|close
CELLS="
direct-1be-small|direct|1|13|0|0|1|||/hello|
proxy-1be-small|proxy|1|13|0|0|1|||/hello|
proxy-2be-small|proxy|2|13|0|0|1|||/hello|
proxy-2be-close|proxy|2|13|0|0|1|||/hello|close
proxy-2be-64k|proxy|2|65536|0|0|1|||/hello|
proxy-2be-1m|proxy|2|1048576|0|0|1|||/hello|
proxy-2be-routes10|proxy|2|13|10|0|1|||/r9/hello|
proxy-2be-rules8|proxy|2|13|0|8|1|||/hello|
proxy-2be-retry-armed|proxy|2|13|0|0|2|||/hello|
proxy-2be-failover|proxy|2|13|0|0|2|retry500|poison|/hello|
"

run_cell() {
  local spec="$1"
  IFS='|' read -r name mode be body routes rules retry retry500 poison path closef <<< "$spec"
  [ -z "$name" ] && return 0
  if [ -n "$ONLY" ] && [ "$name" != "$ONLY" ]; then return 0; fi

  local args="--mode=$mode --backends=$be --body=$body --routes=$routes --rules=$rules --retry=$retry --proxyPort=$PPORT --backendBase=$BBASE"
  if [ "$poison" = "poison" ]; then args="$args --poisonfirst"; fi
  if [ "$retry500" = "retry500" ]; then args="$args --retry500"; fi

  local pids=""
  if [ "$mode" = "proxy" ]; then
    # Fair two-process topology: backends on their own loop/CPU, so the
    # proxy loop is measured on proxy work only (macOS-local).
    "$BIN" --mode=backend --backends=$be --body=$body ${poison:+--poisonfirst} --backendBase=$BBASE \
      > "$OUT/$name.backend.log" 2>&1 &
    pids="$!"
    sleep 1
  fi
  "$BIN" $args > "$OUT/$name.server.log" 2>&1 &
  pids="$pids $!"
  sleep 1
  for pid in $pids; do
    if ! kill -0 $pid 2>/dev/null; then
      echo "CELL $name: server failed to start (see $name.server.log)" | tee -a "$OUT/summary.md"
      kill $pids 2>/dev/null; wait 2>/dev/null || true
      return 0
    fi
  done

  local wrk_args=( -t"$THREADS" -c"$CONNS" -d"$DURATION" --latency )
  if [ "$closef" = "close" ]; then
    wrk_args+=( -H "Connection: close" )
  fi
  # shellcheck disable=SC2086
  wrk "${wrk_args[@]}" "http://127.0.0.1:$([ "$mode" = direct ] && echo $BBASE || echo $PPORT)$path" \
    > "$OUT/$name.wrk.txt" 2>&1 || true

  kill $pids 2>/dev/null; wait 2>/dev/null || true
  sleep 0.5

  local rps lat_avg p50 p99
  rps=$(grep -oE 'Requests/sec:[ ]*[0-9.]+' "$OUT/$name.wrk.txt" | grep -oE '[0-9.]+' || echo n/a)
  lat_avg=$(grep -E '^ *Latency +' "$OUT/$name.wrk.txt" | head -n1 | awk '{print $2}' || echo n/a)
  p50=$(grep -E '^ *50% +' "$OUT/$name.wrk.txt" | awk '{print $2}' || echo n/a)
  p75=$(grep -E '^ *75% +' "$OUT/$name.wrk.txt" | awk '{print $2}' || echo n/a)
  p90=$(grep -E '^ *90% +' "$OUT/$name.wrk.txt" | awk '{print $2}' || echo n/a)
  p99=$(grep -E '^ *99% +' "$OUT/$name.wrk.txt" | awk '{print $2}' || echo n/a)
  echo "| $name | $rps | $lat_avg | $p50 | $p75 | $p90 | $p99 |" | tee -a "$OUT/summary.md"
}

{
  echo "# L7 reverse proxy bench (local macOS, kqueue)"
  echo ""
  echo "- date: $(date)"
  echo "- host: $(uname -m), ncpu: $(sysctl -n hw.ncpu)"
  echo "- nim: $(nim --version 2>/dev/null | head -n1)"
  echo "- wrk: $(wrk --version 2>&1 | head -n1)"
  echo "- params: duration=${DURATION}s threads=${THREADS} conns=${CONNS}"
  echo "- commit: $(cd "$ROOT" && git rev-parse --short HEAD 2>/dev/null || echo n/a)"
  echo ""
  echo "| cell | req/s | latency avg | p50 | p75 | p90 | p99 |"
  echo "| --- | --- | --- | --- | --- | --- | --- |"
} > "$OUT/summary.md"

echo "$CELLS" | while IFS= read -r line; do
  [ -z "$line" ] && continue
  run_cell "$line"
done

echo ""
echo "done -> $OUT"
cat "$OUT/summary.md"
