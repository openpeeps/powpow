# A high-performance, event notification library for Nim.
#
# (c) 2026 George Lemon | MIT License
#          Made by Humans from OpenPeeps
#          https://github.com/openpeeps/powpow

## bindings/libpowpow.nim - entry point for building libpowpow.
##
## Importing this module pulls in the C ABI layer (`src/powpow/capi/`),
## whose `{exportc, cdecl}` procedures become the `powpow_*` symbols of the
## shared or static library. Build with Nim's application modes:
##
##   nim c --app:lib        --threads:on -d:release --opt:speed \
##       --out:dist/lib/libpowpow bindings/libpowpow.nim   # dynamic build
##   nim c --app:staticlib  --threads:on -d:release --opt:speed \
##       --out:dist/lib/libpowpow bindings/libpowpow.nim   # static build
##
## (`scripts/build-lib.sh` / `build-lib.ps1` wrap exactly these commands and
## add the platform library suffixes.) The C headers consumers compile
## against live in `bindings/c/include/powpow.h`.
##
## This file is never imported by Nim applications: `import powpow` keeps
## exposing the native Nim API only.

import ../src/powpow/capi/core
import ../src/powpow/capi/loop
import ../src/powpow/capi/tls
import ../src/powpow/capi/tcp
import ../src/powpow/capi/udp
import ../src/powpow/capi/ws
import ../src/powpow/capi/threadpool
import ../src/powpow/capi/signal
import ../src/powpow/capi/fswatch
import ../src/powpow/capi/http_server
import ../src/powpow/capi/asyncio
