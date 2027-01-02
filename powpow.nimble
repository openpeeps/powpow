# Package

version       = "0.3.1"
author        = "OpenPeeps"
description   = "High-performance event notification library for Nim"
license       = "MIT"
srcDir        = "src"

# Dependencies

requires "nim >= 2.2.0"
requires "voodoo >= 0.2.3"
requires "nimsimd >= 1.3.2"
requires "mimedb >= 0.1.5"
requires "openparser >= 0.4.11"
requires "multipart >= 0.1.5"
requires "checksums >= 0.2.2"
requires "archive >= 0.1.1"
requires "buffalo >= 0.1.0"

# Features

feature "io_uring":
  ## Linux io_uring backend (submission-based I/O). Opt-in: build with
  ## `nimble --features:io_uring <cmd>` or depend via `requires "powpow[io_uring]"`.
  ## Guarded in code with `when defined(features.powpow.io_uring)`.

feature "asyncio":
  ## `powpow/asyncio` future framework (`{.async.}`, `await`, `Future[T]`) as
  ## the async API instead of `std/asyncdispatch`: build with
  ## `nimble --features:asyncio <cmd>` or depend via `requires "powpow[asyncio]"`.
  ## Guarded in code with `when defined(features.powpow.asyncio)`. The
  ## `import powpow/asyncio` module itself always works without the flag.

feature "ntls":
  ## Pure-Nim TLS 1.3 backend (nimcypher) instead of OpenSSL: no
  ## libssl/libcrypto link, works on Windows, TLS 1.3 only (with PSK
  ## resumption and client auth; no 0-RTT or kTLS offload). Opt-in: build with
  ## `clue --features:ntls <cmd>` or depend via `requires "powpow[ntls]"`.
  ## Guarded in code with `when ntlsEnabled` (powpow/types).
  requires "nimcypher >= 0.5.2"

# Tasks
task testSmuggler, "Fuzz powpow with the smuggler package (requires smuggler installed)":
  exec "nim c -r --threads:on tests/smuggler_integration.nim"

task fuzzBuild, "Build all libFuzzer fuzz targets (scripts/fuzz.sh; requires clue + smuggler)":
  for t in ["http1-request", "http1-response", "http1-diff", "http-misc",
            "hpack", "http2-frames", "ws", "multipart"]:
    exec "bash scripts/fuzz.sh --build " & t

task fuzzSmoke, "Smoke-fuzz every target for 15s (scripts/fuzz.sh)":
  for t in ["http1-request", "http1-response", "http1-diff", "http-misc",
            "hpack", "http2-frames", "ws", "multipart"]:
    exec "bash scripts/fuzz.sh " & t & " 15"

task testThreads, "Thread-safety smoke tests (--threads:on)":
  exec "nim c -r --threads:on tests/test_ratelimit_threads.nim"
  exec "nim c -r --threads:on tests/test_ws_threads.nim"
  exec "nim c -r --threads:on tests/test_threadpool.nim"

task benchAsyncio, "Build (release) and run the powpow/asyncio benchmarks":
  exec "nim c -d:release --opt:size --out:examples/bin/bench_await examples/benches/bench_await.nim && ./examples/bin/bench_await"
  exec "nim c -d:release --opt:size --out:examples/bin/bench_gather examples/benches/bench_gather.nim && ./examples/bin/bench_gather"
  exec "nim c -d:release --opt:size --out:examples/bin/bench_echo examples/benches/bench_echo.nim && ./examples/bin/bench_echo"
  exec "nim c -d:release --opt:size --out:examples/bin/bench_ready examples/benches/bench_ready.nim && ./examples/bin/bench_ready"
  exec "nim c -d:release --opt:size --out:examples/bin/bench_pingpong examples/benches/bench_pingpong.nim && ./examples/bin/bench_pingpong"
  exec "nim c -d:release --opt:size --out:examples/bin/bench_spawn examples/benches/bench_spawn.nim && ./examples/bin/bench_spawn"
  exec "nim c -d:release --opt:size --out:examples/bin/bench_race examples/benches/bench_race.nim && ./examples/bin/bench_race"
  exec "nim c -d:release --opt:size --out:examples/bin/bench_cancel examples/benches/bench_cancel.nim && ./examples/bin/bench_cancel"
  exec "nim c -d:release --opt:size --out:examples/bin/bench_timer examples/benches/bench_timer.nim && ./examples/bin/bench_timer"

task benchAsyncioAd, "Build (release) and run the std/asyncdispatch baseline benchmarks":
  exec "nim c -d:release --opt:size --out:examples/bin/bench_await_ad examples/benches/bench_await_ad.nim && ./examples/bin/bench_await_ad"
  exec "nim c -d:release --opt:size --out:examples/bin/bench_gather_ad examples/benches/bench_gather_ad.nim && ./examples/bin/bench_gather_ad"
  exec "nim c -d:release --opt:size --out:examples/bin/bench_echo_ad examples/benches/bench_echo_ad.nim && ./examples/bin/bench_echo_ad"
  exec "nim c -d:release --opt:size --out:examples/bin/bench_ready_ad examples/benches/bench_ready_ad.nim && ./examples/bin/bench_ready_ad"
  exec "nim c -d:release --opt:size --out:examples/bin/bench_pingpong_ad examples/benches/bench_pingpong_ad.nim && ./examples/bin/bench_pingpong_ad"
  exec "nim c -d:release --opt:size --out:examples/bin/bench_spawn_ad examples/benches/bench_spawn_ad.nim && ./examples/bin/bench_spawn_ad"
  exec "nim c -d:release --opt:size --out:examples/bin/bench_race_ad examples/benches/bench_race_ad.nim && ./examples/bin/bench_race_ad"
  exec "nim c -d:release --opt:size --out:examples/bin/bench_cancel_ad examples/benches/bench_cancel_ad.nim && ./examples/bin/bench_cancel_ad"
  exec "nim c -d:release --opt:size --out:examples/bin/bench_timer_ad examples/benches/bench_timer_ad.nim && ./examples/bin/bench_timer_ad"

task benchChronos, "Compile and run the pkg/chronos baseline benchmarks (nim c -r; flags in examples/benches/*.nims)":
  exec "nim c -r examples/benches/bench_await_chronos.nim"
  exec "nim c -r examples/benches/bench_gather_chronos.nim"
  exec "nim c -r examples/benches/bench_echo_chronos.nim"
  exec "nim c -r examples/benches/bench_ready_chronos.nim"
  exec "nim c -r examples/benches/bench_pingpong_chronos.nim"
  exec "nim c -r examples/benches/bench_spawn_chronos.nim"
  exec "nim c -r examples/benches/bench_race_chronos.nim"
  exec "nim c -r examples/benches/bench_cancel_chronos.nim"
  exec "nim c -r examples/benches/bench_timer_chronos.nim"

task benchHttp, "Build both HttpServer benchmark servers (release); run wrk yourself":
  exec "nim c -d:release --opt:size --out:examples/bin/asyncio_http examples/asyncio_httpserver.nim"
  exec "nim c -d:release --opt:size --out:examples/bin/asyn_http examples/asyn_httpserver.nim"
  echo "run: ./examples/bin/asyncio_http & wrk -t4 -c100 -d10s http://127.0.0.1:9031/hello"
  echo "run: ./examples/bin/asyn_http & wrk -t4 -c100 -d10s http://127.0.0.1:9032/hello"

task benchHttpMt, "Build both multithreaded HttpServer benchmark servers (release); run wrk yourself":
  exec "nim c --threads:on -d:release --opt:size --out:examples/bin/asyncio_http_mt examples/asyncio_httpserver_threads.nim"
  exec "nim c --threads:on -d:release --opt:size --out:examples/bin/asyn_http_mt examples/asyn_httpserver_threads.nim"
  echo "run: ./examples/bin/asyncio_http_mt & wrk -t8 -c400 -d10s http://127.0.0.1:9041/hello"
  echo "run: ./examples/bin/asyn_http_mt & wrk -t8 -c400 -d10s http://127.0.0.1:9042/hello"

task libPowpow, "Build the libpowpow dynamic library into dist/lib (see bindings/README.md)":
  when defined(windows):
    exec "powershell -File scripts/build-lib.ps1 -Dynamic"
  else:
    exec "bash scripts/build-lib.sh --dynamic"

task libPowpowStatic, "Build the libpowpow static library into dist/lib (see bindings/README.md)":
  when defined(windows):
    exec "powershell -File scripts/build-lib.ps1 -Static"
  else:
    exec "bash scripts/build-lib.sh --static"
