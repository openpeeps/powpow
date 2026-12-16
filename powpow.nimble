# Package

version       = "0.3.0"
author        = "OpenPeeps"
description   = "High-performance event notification library for Nim"
license       = "MIT"
srcDir        = "src"

# Dependencies

requires "nim >= 2.2.0"
requires "voodoo >= 0.2.0"
requires "nimsimd >= 1.3.2"
requires "mimedb >= 0.1.5"
requires "openparser >= 0.3.8"
requires "multipart >= 0.1.4"
requires "checksums >= 0.2.2"
requires "archive >= 0.1.0"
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

# Tasks
task testSmuggler, "Fuzz powpow with the smuggler package (requires smuggler installed)":
  exec "nim c -r --threads:on tests/smuggler_integration.nim"

task testThreads, "Thread-safety smoke tests (--threads:on)":
  exec "nim c -r --threads:on tests/test_ratelimit_threads.nim"
  exec "nim c -r --threads:on tests/test_ws_threads.nim"
  exec "nim c -r --threads:on tests/test_threadpool.nim"

task benchAsyncio, "Build (release) and run the powpow/asyncio benchmarks":
  exec "clue build examples/benches/bench_await.nim --release --out:examples/bin/bench_await && ./examples/bin/bench_await"
  exec "clue build examples/benches/bench_gather.nim --release --out:examples/bin/bench_gather && ./examples/bin/bench_gather"
  exec "clue build examples/benches/bench_echo.nim --release --out:examples/bin/bench_echo && ./examples/bin/bench_echo"
  exec "clue build examples/benches/bench_ready.nim --release --out:examples/bin/bench_ready && ./examples/bin/bench_ready"
  exec "clue build examples/benches/bench_pingpong.nim --release --out:examples/bin/bench_pingpong && ./examples/bin/bench_pingpong"
  exec "clue build examples/benches/bench_spawn.nim --release --out:examples/bin/bench_spawn && ./examples/bin/bench_spawn"
  exec "clue build examples/benches/bench_race.nim --release --out:examples/bin/bench_race && ./examples/bin/bench_race"
  exec "clue build examples/benches/bench_cancel.nim --release --out:examples/bin/bench_cancel && ./examples/bin/bench_cancel"
  exec "clue build examples/benches/bench_timer.nim --release --out:examples/bin/bench_timer && ./examples/bin/bench_timer"

task benchAsyncioAd, "Build (release) and run the std/asyncdispatch baseline benchmarks":
  exec "clue build examples/benches/bench_await_ad.nim --release --out:examples/bin/bench_await_ad && ./examples/bin/bench_await_ad"
  exec "clue build examples/benches/bench_gather_ad.nim --release --out:examples/bin/bench_gather_ad && ./examples/bin/bench_gather_ad"
  exec "clue build examples/benches/bench_echo_ad.nim --release --out:examples/bin/bench_echo_ad && ./examples/bin/bench_echo_ad"
  exec "clue build examples/benches/bench_ready_ad.nim --release --out:examples/bin/bench_ready_ad && ./examples/bin/bench_ready_ad"
  exec "clue build examples/benches/bench_pingpong_ad.nim --release --out:examples/bin/bench_pingpong_ad && ./examples/bin/bench_pingpong_ad"
  exec "clue build examples/benches/bench_spawn_ad.nim --release --out:examples/bin/bench_spawn_ad && ./examples/bin/bench_spawn_ad"
  exec "clue build examples/benches/bench_race_ad.nim --release --out:examples/bin/bench_race_ad && ./examples/bin/bench_race_ad"
  exec "clue build examples/benches/bench_cancel_ad.nim --release --out:examples/bin/bench_cancel_ad && ./examples/bin/bench_cancel_ad"
  exec "clue build examples/benches/bench_timer_ad.nim --release --out:examples/bin/bench_timer_ad && ./examples/bin/bench_timer_ad"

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
  exec "clue build examples/asyncio_httpserver.nim --release --out:examples/bin/asyncio_http"
  exec "clue build examples/asyn_httpserver.nim --release --out:examples/bin/asyn_http"
  echo "run: ./examples/bin/asyncio_http & wrk -t4 -c100 -d10s http://127.0.0.1:9031/hello"
  echo "run: ./examples/bin/asyn_http & wrk -t4 -c100 -d10s http://127.0.0.1:9032/hello"

task benchHttpMt, "Build both multithreaded HttpServer benchmark servers (release); run wrk yourself":
  exec "clue build examples/asyncio_httpserver_threads.nim --threads:on --release --out:examples/bin/asyncio_http_mt"
  exec "clue build examples/asyn_httpserver_threads.nim --threads:on --release --out:examples/bin/asyn_http_mt"
  echo "run: ./examples/bin/asyncio_http_mt & wrk -t8 -c400 -d10s http://127.0.0.1:9041/hello"
  echo "run: ./examples/bin/asyn_http_mt & wrk -t8 -c400 -d10s http://127.0.0.1:9042/hello"
