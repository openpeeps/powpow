#!/usr/bin/env bash
# Build libpowpow (the powpow C ABI library) as a shared and/or static library.
#
# Usage:
#   scripts/build-lib.sh [--dynamic] [--static] [--both] [--out DIR]
#                        [--feature NAME]... [--define NAME=VALUE]...
#
# Defaults: --both, output to dist/lib/. Extra --feature values are forwarded
# as nimble features (for example --feature ntls selects the pure-Nim TLS
# backend, --feature io_uring the Linux io_uring backend); extra --define
# values are forwarded as -d:NAME=VALUE compiler defines.
#
# The build prefers `clue` when it is on PATH (it resolves per-package
# compiler configuration), and falls back to plain `nim c`.
set -euo pipefail

cd "$(dirname "$0")/.."

want_dynamic=0
want_static=0
out_dir="dist/lib"
extra_flags=()

usage() {
  echo "usage: $0 [--dynamic|--static|--both] [--out DIR] [--feature NAME]... [--define NAME=VALUE]..." >&2
  exit 2
}

while [ $# -gt 0 ]; do
  case "$1" in
    --dynamic) want_dynamic=1 ;;
    --static) want_static=1 ;;
    --both) want_dynamic=1; want_static=1 ;;
    --out) shift; [ $# -gt 0 ] || usage; out_dir="$1" ;;
    --feature) shift; [ $# -gt 0 ] || usage; extra_flags+=(--features:"$1") ;;
    --define) shift; [ $# -gt 0 ] || usage; extra_flags+=("-d:$1") ;;
    -h|--help) usage ;;
    *) echo "unknown argument: $1" >&2; usage ;;
  esac
  shift
done

if [ "$want_dynamic" -eq 0 ] && [ "$want_static" -eq 0 ]; then
  want_dynamic=1
  want_static=1
fi

# Nim names the library artifacts per platform; normalize to libpowpow.<ext>.
case "$(uname -s)" in
  Darwin) dyn_ext="dylib" ;;
  MINGW*|MSYS*|CYGWIN*) dyn_ext="dll" ;;
  *) dyn_ext="so" ;;
esac

mkdir -p "$out_dir"

build_one() {
  local app="$1" target_ext="$2"
  # Build directly to the final artifact name: on macOS the linker embeds
  # the --out path as the library install name, so building to a temporary
  # name and renaming afterwards would leave a dangling install name.
  local target="$out_dir/libpowpow.$target_ext"
  rm -f "$target" "$target.$target_ext" \
        "$out_dir/libpowpow.a" "$out_dir/libpowpow.dll.a" 2>/dev/null || true

  if command -v clue >/dev/null 2>&1; then
    clue build bindings/libpowpow.nim --app:"$app" --threads:on \
      -d:release --opt:speed ${extra_flags[@]+"${extra_flags[@]}"} --out:"$target"
  else
    nim c --app:"$app" --threads:on -d:release --opt:speed \
      ${extra_flags[@]+"${extra_flags[@]}"} --out:"$target" bindings/libpowpow.nim
  fi

  # Some toolchains append the platform suffix to --out anyway; accept the
  # doubly-suffixed file (ELF/PE artifacts do not embed the output path the
  # way Mach-O does, so the rename is safe there).
  if [ ! -f "$target" ] && [ -f "$target.$target_ext" ]; then
    mv -f "$target.$target_ext" "$target"
  fi
  if [ ! -f "$target" ]; then
    echo "error: library artifact not found (expected $target)" >&2
    ls -la "$out_dir" >&2 || true
    exit 1
  fi
  # Import libraries emitted next to the artifact (MinGW): keep the
  # conventional names libpowpow.dll.a / libpowpow.a.
  if [ -f "$target.a" ]; then mv -f "$target.a" "$out_dir/libpowpow.a"; fi
  if [ -f "$target.dll.a" ]; then mv -f "$target.dll.a" "$out_dir/libpowpow.dll.a"; fi
  echo "built $target"
}

if [ "$want_dynamic" -eq 1 ]; then
  build_one lib "$dyn_ext"
fi
if [ "$want_static" -eq 1 ]; then
  build_one staticlib a
fi
