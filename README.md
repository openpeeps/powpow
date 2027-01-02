<p align="center">
  <img src="https://github.com/openpeeps/powpow/blob/main/.github/powpow_logo.png" width="80px"><br>
  PowPow 💥 A high-performance event notification library for Nim
</p>

<p align="center">
  <code>nimble install powpow</code>
</p>

<p align="center">
  <a href="https://openpeeps.github.io/powpow">API reference</a><br><br>
  <img src="https://github.com/openpeeps/powpow/workflows/test/badge.svg" alt="Github Actions">  <img src="https://github.com/openpeeps/powpow/workflows/docs/badge.svg" alt="Github Actions"><br>
                                                                                                   
  <img src="https://web-frameworks-benchmark.vercel.app/frameworks/nim/powpow/badge.svg" alt="PowPow benchmark badge">
  <img src="https://web-frameworks-benchmark.vercel.app/frameworks/nim/powpow/badge-language.svg" alt="PowPow benchmark badge in Nim language">
</p>

## 😍 Key Features
- High-performance, event-driven networking library for Nim
- Support for low-level **UDP, TCP sockets**
- Built-in HTTP/1.1 & HTTP/2 server implementation
- Built-in **WebSocket** client and server: standalone + HTTP-upgrade modes, plus RFC 8441 WebSocket over HTTP/2 (`acceptWsH2` / `connectWsH2`)
- **TLS/SSL** support (implicit + STARTTLS-style upgrades; OpenSSL by default, opt-in pure-Nim `ntls` backend via `--features:ntls` — TLS 1.3 only, no libssl link, works on Windows)
- **DTLS 1.2** over UDP, one socket, per-peer sessions, stateless cookie exchange
- **Threadpool**: a self-managed worker pool. Submit CPU-bound or blocking work off a live event loop without blocking any single thread
- **Signal/Relay** system for in-process event dispatch
- **`asyncio`** (`import powpow/asyncio`): `{.async.}`/`await`/`Future[T]` framework on the loop — `std/asyncdispatch`-style API (`waitFor`, `sleepAsync`, `gather`, `AsyncStream`, `AsyncUdpSocket`, `resolveHost`) with no `std` dependency. `--features:asyncio` switches powpow's own `resolve*Async` helpers to asyncio futures
- Built-in **rate limiting** per client IP with multi-window support
- **HTTP over Unix Domain Sockets** (UDS) support for super fast local IPC
- **Zero-copy file transmission** using `sendfile` (Unix) and `TransmitFile` (Windows)
- Chunked Request Body support for streaming uploads and large payloads
- Memory-efficient Multipart Form Data parsing and Raw Body handling for file uploads
- SIMD-accelerated parsing and formatting of HTTP messages
- Built on top of `epoll` (Linux), and `kqueue` (BSD, macOS), `IOCP` (Windows)
- Opt-in Linux **IOUring** backend (submission-based, `--features:io_uring`) with
  zero-copy `send_zc` sends, `SPLICE` file transfers, registered buffers and a
  full `IOUring` API binding, [documentation](https://powpow.openpeeps.dev/io_uring)
- Support for edge-triggered and level-triggered event notification
- Support for multiple event loops and multi-threaded applications
- Support for MIME type detection based on file extensions
- FileSystem Monitoring via `inotify` (Linux), `kqueue` (BSD, macOS) and `ReadDirectoryChangesW` (Windows, with debounce; `recursive` honored on Windows)

> [!NOTE]
> 💥 PowPow is now available in [Supranim](https://github.com/supranim/supranim) as a backend.
> Just switch `--features:powpow` when compiling your Supranim app!

> [!NOTE]
> **IOUring expectations.** On plain HTTP/1.x, request/response cycles over TCP
> are serialized per connection, so IOUring doesn't dramatically outpace epoll
> on a single-connection benchmark, it's a way to reach parity with headroom
> as concurrency scales and for zero-copy file serving. See the
> [performance docs](https://powpow.openpeeps.dev/performance) for details. Experimental
> HTTP/2 multiplexing (see the [HTTP/2 guide](https://powpow.openpeeps.dev/http/http2)) is where that
> parallelism counts; QUIC is still future work.

## 📚 Documentation

The full documentation lives at https://powpow.openpeeps.dev:

- [Overview](https://powpow.openpeeps.dev/overview), architecture and the complete feature matrix
- [Getting started](https://powpow.openpeeps.dev/getting-started), install and your first server
- [Event loop](https://powpow.openpeeps.dev/core/event-loop), [TCP](https://powpow.openpeeps.dev/net/tcp),
  [HTTP server](https://powpow.openpeeps.dev/http/server), [WebSocket](https://powpow.openpeeps.dev/websocket) and more, per-feature guides
- [Threadpool](https://powpow.openpeeps.dev/concurrency#threadpool): offloading CPU-bound work off a live event loop
- [io_uring](https://powpow.openpeeps.dev/io_uring), the opt-in Linux submission-based backend
- [Examples index](https://powpow.openpeeps.dev/examples), every runnable example, its port and commands
- [API reference](https://openpeeps.github.io/powpow) - Generated Nim documentation
- [Performance](https://powpow.openpeeps.dev/performance), [Security](https://powpow.openpeeps.dev/security), [Testing](https://powpow.openpeeps.dev/testing)


### Security

Need to take input validation and DoS-resistance seriously. A dedicated security
audit was performed; the high-priority findings it produced are fixed and
covered by regression tests in [`tests/test_security.nim`](tests/test_security.nim).

### Recommended production configuration

For publicly reachable endpoints, set explicit caps instead of relying on the
defaults (the `maxBodySize = 0` backstop is `MaxStreamBodySize`:

```nim
let server = newHttpServer(loop)
server.maxBodySize    = 50 * 1024 * 1024      # 50 MB total request body
server.maxStreamBodySize = 64 * 1024 * 1024   # hard cap even when maxBodySize=0
server.maxFileSize    = 10 * 1024 * 1024      # 10 MB per uploaded file
server.maxFieldSize   = 64 * 1024             # 64 KB per text field
server.maxConnections = 4096                  # cap concurrent connections
server.maxPipelineDepth = 4                   # cap pipelined requests
server.readTimeoutMs  = 5_000                 # slowloris / partial-request close
server.setKeepAliveTimeout(5_000)             # idle keep-alive close
```

The same caps apply to the standalone `WsServer` via `maxFrameSize`,
`handshakeTimeoutMs`, `maxHandshakeSessions`, and the post-upgrade
`idleTimeoutMs`. All of these knobs (compression and PROXY-protocol
ingress included) can also be carried in one shareable `HttpSettings`
object: `defaultHttpSettings()` + `applySettings(server, settings)`
(`nil` settings = the const defaults).

[Smuggler](https://github.com/openpeeps/smuggler) is a grammar-based
HTTP/1.x request-smuggling fuzzer built for this library: it generates and
mutates requests from a context-free grammar, detects CL/TE desyncs with an
in-process oracle, and drives live servers with the two-request
response-pairing technique.

### Threadpool

Use the threadpool when you have **CPU-bound or blocking work that must not
stall an event loop**. It creates N persistent worker threads plus one
dispatch thread running a private event loop. Job results are delivered as
callbacks serialized on that dispatch thread, so no user-side locking is
needed.

```nim
import powpow/threadpool

let tp = newThreadPool(size = 4)

discard tp.submitWork(
  job = proc(): string = readFile("big.bin"),
  cb  = proc(data: string) = echo "read ", data.len, " bytes")

closeThreadPool(tp)   # drain queued jobs, then tear down
```

`shutdownThreadPool(tp)` discards queued-but-unstarted jobs for fast teardown;
in-flight jobs still finish and deliver. Both are idempotent. Per-job
control is also available: `submitJob` returns a handle for
`tp.cancel(handle)` (queued jobs only) and both submitters accept a
`priority = JobHigh | JobNormal | JobLow` lane.

Unlike `std/threadpool` (deprecated), `taskpools` or `malebolgia`, powpow's
threadpool never blocks the calling thread, making it safe inside
event-driven services. Work-stealing forks like `weave` or `taskpools` still
win for numeric crunching; powpow's pool optimizes for service workloads
where results must flow back into an event loop. See the
[concurrency guide](https://powpow.openpeeps.dev/concurrency) for the full comparison.

## Examples (the fun part)
Most web servers out there are all rainbows and flowers, until you upload or stream a file, and it transforms into a nightmare at runtime. PowPow is slowly moving toward a production-ready server. Everything below is runnable and lives in the `examples/` directory.

<details>
  <summary>Check runnable examples 👇</summary>

- `httpserver.nim` the classic. A tiny, functional HTTP/1.1 server

- `httpserver_threads.nim` the same server, but it spawns **one event loop per CPU core** and binds them all to the same port via `SO_REUSEPORT`. The kernel load-balances connections across workers for you

- `http2server.nim` the same idea over HTTP/2: multiplexed streams on one TCP connection. Serves `h2` over TLS by default with an embedded self-signed cert, so you can open `https://localhost:9040/` straight in a browser (accept the warning); `--h2c` for cleartext (`curl --http2-prior-knowledge http://localhost:9040/hello`), `--tls cert.pem key.pem` for your own cert

- `upload_server.nim` file uploads done right, using `pkg/multipart` two ways:
  - `/upload/raw` raw body streamed straight to disk via `streamToFile()`
  - `/upload/stream` multipart parsed on the fly with `getMultipart()`
  - Both keep RAM low and your hard drive honest. Runnable example: [upload_server.nim](https://github.com/openpeeps/powpow/blob/main/examples/upload_server.nim)

- `stream_server.nim`, it streams and serves a **2.76 GB** `Big_Buck_Bunny_4K.webm` (get it from here > https://en.wikipedia.org/wiki/File:Big_Buck_Bunny_4K.webm) with three different APIs:
  - `/video` zero-copy media streaming with chunk limiting (1 MB per response), always keep-alive, always Range-aware
  - `/download` `Content-Disposition: attachment`, optional Range support
  - `/resume` full `serveFile` with `If-None-Match`, `If-Modified-Since`, `If-Range` and Range handling, `304`/`206` and all. Resume support built in, because your users *will* close the laptop lid mid-download

- `wsserver.nim` a standalone WebSocket server. The upgrade handshake is handled internally; there are no HTTP routes at all

- `wsclient.nim` the other side of the socket: `newWsClient` connects to `ws://127.0.0.1:9001`, sends text and binary via one `sendMessage` API, and auto-reconnects with exponential backoff if the server dies mid-session. Kill `wsserver.nim` while it runs and watch it claw its way back

- `wsupgrade.nim` HTTP **and** WebSocket on the same port. `curl localhost:9000/` for HTML, `websocat ws://localhost:9000/ws` for real-time. One process, one port, two protocols. The browser test page (`wsclient.html`) is included so you can watch it work live

- `ratelimit_server.nim` built-in sliding-window rate limiting per client IP

- `fswatch.nim` file system monitoring via the same event loop (`inotify` on Linux, `kqueue` on macOS/BSD)

- `tcp_chat.nim` a real multi-client chat room on the raw TCP layer, no HTTP in sight. The server broadcasts every client's bytes to everyone else; `nc 127.0.0.1 9010` and start arguing with yourself in two terminals

- `tcp_client.nim` the chat's better half an interactive stdin client for `tcp_chat.nim`. Stdin is polled non-blockingly on the loop, so replies print while you are still typing

- `tcp_proxy.nim` a TCP reverse proxy / load balancer: it accepts clients on `:9020`, opens an upstream connection to a backend on `:9021`, and pipes bytes both ways, buffering anything that arrives before the upstream is ready. `nc 127.0.0.1 9020`, type, watch the backend echo come back

- `http_proxy.nim` an HTTP (L7) reverse proxy: code-first routing, header transforms, nginx-like retries, hooks, WS passthrough, TLS termination / re-encryption. Self-contained backends on `:9081/:9082`, frontend on `:9080`; `curl http://127.0.0.1:9080/api/hello`

- `udp_echo.nim` UDP done politely: a bound socket that echoes every datagram back to its sender (`bindUdp` + `sendTo`), plus a `--client` mode that pings the server with `connectUdp`. `nc -u` works too

- `static_server.nim` a static site server: `serveStatic` from `examples/www/` (zero-copy `sendFile`, path-traversal and symlink-escape safe), CORS headers on everything, and a tiny `/api/time` JSON endpoint. A whole website, served from one process and a folder of files

- `uds_server.nim` HTTP over a Unix domain socket, no TCP stack involved. The whole request stays on the machine, which is great if you and your microservice have agreed to never speak over the network again. `curl --unix-socket /tmp/powpow.sock http://localhost/hello`
- `tls_server.nim` an HTTPS server with an embedded self-signed certificate. `curl -k https://localhost:9443/hello` and the TLS handshake happens before your coffee does

- `httpserver_ktls.nim` the same idea with **kernel TLS**: `sudo modprobe tls`, then file bodies leave through a real `sendfile(2)` onto the TLS socket and never enter userspace. `curl -k https://localhost:9444/ktls` reports whether *this* connection actually offloaded. Falls back to ordinary userspace TLS wherever kTLS doesn't exist, with no branching in your handler
- `stream_server_ktls.nim` the streaming/download routes of `stream_server.nim` over TLS, `streamFile`, `sendFile`, resume-aware `serveFile`, showing which of them actually reach the zero-copy path and which never would

- `signal_bus.nim` an in-process pub/sub event bus (`SignalRelay`): an HTTP endpoint emits named events and subscribers react to them, including `listenOnce` and manual `unlisten`. Server-side events without a server-side framework

- `timers_scheduler.nim` a guided tour of the timer wheel: one-shot timers, repeating intervals, deferred callbacks, and idle handlers, all ticking on the same loop for ~8 seconds before politely stopping

- `http_raw_asyncio.nim` a minimal HTTP/1.1 server on `powpow/asyncio` (`AsyncStream` + `serve`, hand-rolled framing, keep-alive). No flag needed, the asyncio API is always available. `clue build examples/http_raw_asyncio.nim --release --out:examples/bin/http_raw_asyncio`
- `http_raw_ad.nim` the identical raw server on stock `asyncdispatch` + `asyncnet` (unbuffered sockets, same response bytes). `clue build examples/http_raw_ad.nim --release --out:examples/bin/http_raw_ad`
- `asyn_httpserver.nim` the same minimal server on `HttpServer` +
  `std/asyncdispatch` (`asyncHandler` + `runAsync`, same handler shape):
  the asyncdispatch side of the wrk comparison.
  `clue build examples/asyn_httpserver.nim --release --out:examples/bin/asyn_http`
- `asyn_httpserver_threads.nim` the asyncdispatch server with one event-loop
  worker per core (`MultiThreadHttpServer.startAsync`): the multithreaded
  asyncdispatch side. `clue build examples/asyn_httpserver_threads.nim --threads:on --release --out:examples/bin/asyn_http_mt`
- `asyncio_httpserver.nim` the same minimal server on `HttpServer` +
  `powpow/asyncio`, built with `--features:asyncio` (see
  `examples/asyncio_httpserver.nims`) so the whole library — server,
  handlers, clients — switches to asyncio futures: the asyncio side.
  `clue build examples/asyncio_httpserver.nim --release --out:examples/bin/asyncio_http`

- `ws_chat.nim` a multi-client WebSocket chat with broadcast. Open `http://localhost:9006` in two browser tabs, type in one, and enjoy the other one agreeing with you. The browser page lives in `ws_chat.html`

- `bench_await.nim` + `bench_await_ad.nim` + `bench_await_chronos.nim` the `powpow/asyncio` vs `std/asyncdispatch` vs `pkg/chronos` await-cycle micro-benchmarks: 20k `sleepAsync(0)` round-trips, throughput + p50/p99 per await. The `_ad` twin runs the identical workload on the stock dispatcher, the `_chronos` twin on Chronos for comparison
- `bench_gather.nim` + `bench_gather_ad.nim` + `bench_gather_chronos.nim` capacity scaling with N concurrent one-shot timers, gathered at once: the same style of table as the event-loop concurrency bench above
- `bench_echo.nim` + `bench_echo_ad.nim` + `bench_echo_chronos.nim` TCP echo over `AsyncStream` (vs `AsyncSocket` vs Chronos `StreamTransport` on its own port `:18533`): sequential ping-pong then 8 concurrent connections, req/s + p50/p99 round-trip latency. Builds need `--release` for meaningful numbers; run via `clue task benchAsyncio` / `clue task benchAsyncioAd` / `clue task benchChronos`
- In-depth async/await set in `examples/benches/` (same triple convention): `bench_ready` (await a completed future), `bench_pingpong` (two-task token handoff), `bench_spawn` (async frame creation at scale), `bench_race` (first-settle + loser cancellation), `bench_cancel` (cancellation settle latency), `bench_timer` (sequential 1ms timer excess). Each header states its loop regime and any equivalence asymmetry between frameworks
</details>

## Benchmarks

- Linux epoll vs io_uring (GitHub Actions `ubuntu-latest`, `wrk -t4 -c100 -d10s http://127.0.0.1:9000/hello`, run [49182769825](https://github.com/openpeeps/powpow/actions/runs/49182769825), commit `20d54cdb` 2026-12-14)
  - Single-threaded: `examples/httpserver`
  - Multi-threaded: `examples/httpserver_threads` (4 workers, `SO_REUSEPORT`)

  | test | epoll (req/s) | io_uring (req/s) | delta |
  | --- | --- | --- | --- |
  | single-threaded keep-alive | 115144.37 | 150323.19 | +30.6% |
  | single-threaded close | 38686.64 | 49298.12 | +27.4% |
  | multi-threaded keep-alive | 224970.45 | 250153.77 | +11.2% |
  | multi-threaded close | 47775.08 | 52730.01 | +10.4% |

- `powpow/asyncio` vs `std/asyncdispatch` vs `pkg/chronos` (macOS kqueue, release builds,
  same workloads on all stacks — `clue task benchAsyncio` /
  `clue task benchAsyncioAd` / `clue task benchChronos`, `examples/benches/bench_*.nim`)

  | bench | asyncio | asyncdispatch | chronos |
  |---|---|---|---|
  | ready await | 7.89M/s | 8.06M/s | 7.87M/s |
  | pingpong hops | 8.52M/s | 263k/s | 72k/s |
  | spawn 8k | 1.35M/s | 1.32M/s | 1.52M/s |
  | race p50 | 14.8µs | 14.5µs | 69.1µs |
  | cancel settle p50 | 0.14µs | 0.88µs | 27.7µs |
  | sleep(1ms) excess | +46µs | +31µs | +45µs |

  Await scheduling in an otherwise empty loop reaches 3.2M cycles/s
  (`bench_await`: 20k sequential `sleepAsync(0)` via `sleepAsync`):
  with no fd watchers and no timers registered, a poll turn that already has
  deferred or microtask work pending skips the selector syscall entirely,
  gated on the alive-watcher count (a readiness `poll(0)` costs
  ~13.6µs on macOS, which otherwise dominates the cycle). The fast path is
  inert in servers, where watchers and timers are always present —
  `bench_echo` numbers are unchanged by it. Chronos trails badly
  on bare awaits (~36k/s, timer-heap + task machinery per cycle) yet is in
  the same band on gathered timers (asyncio's fail-fast gather barrier,
  which now cancels siblings on the first error, costs ~2ms at 8k futures)
  and matches on concurrent echo (6.6k req/s, a statistical tie with
  asyncio) — its transport path is heavily optimized for fan-out, while its
  per-await overhead dominates single-connection ping-pong (11.3k req/s vs
  asyncio's 31.6k).

  The in-depth set decomposes that per-await cost. Awaiting an already
  completed future is inline everywhere (all three at ~7.9M/s), so the
  `bench_await` gap is pure scheduling: deferred/microtask resumption on
  asyncio versus a dispatcher poll turn (asyncdispatch, 139k/s) or a
  chronos tick (36k/s). The two-task pingpong shows the same split at
  8.52M hops/s vs 263k/s vs 72k/s, with two documented asymmetries: the
  stock dispatcher resumes continuations inline, so its twin yields per
  hop to avoid unbounded recursion, and this toolchain's slim stdlib
  futures have no `cancel`/`readyFuture`, so the asyncdispatch twins
  hand-roll cancellation (race/cancel rows) and inline the ready
  primitive. Spawn scaling and 1ms timer granularity are a tie across
  frameworks. Chronos race/cancel pay a full tick per operation
  (69µs/28µs p50) where asyncio cancels synchronously (0.14µs p50 for a
  bare cancel settle).

  Minimal `HttpServer` serving, same 12-byte body
  (`examples/asyncio_httpserver.nim` on `HttpServer` + `powpow/asyncio`,
  built with `--features:asyncio` so the whole library switches to asyncio
  futures, vs `examples/asyn_httpserver.nim` on `HttpServer` + stock
  `std/asyncdispatch`; threaded twins `asyncio_httpserver_threads.nim` /
  `asyn_httpserver_threads.nim` with one worker per core).
  Single-threaded `wrk -t4 -c100 -d10s`, multi-threaded `wrk -t8 -c400 -d10s`
  (12-core macOS/kqueue, release):

  | server | req/s | avg latency |
  |---|---|---|
  | asyncio + powpow `HttpServer` (`:9031/hello`) | **106,154** | 0.93ms |
  | asyncdispatch + powpow `HttpServer` (`:9032/hello`) | 99,565 | 1.00ms |
  | asyncio + powpow `HttpServer` x12 (`:9041/hello`) | **147,175** | 2.67ms |
  | asyncdispatch + powpow `HttpServer` x12 (`:9042/hello`) | 110,828 | 3.50ms |

  Same server, same bytes, same tools: only the future machinery differs
  (`runAsync` + `asyncHandler` on each stack). asyncio leads by ~7%
  single-threaded and ~33% with fan-out: completions ride the loop-local
  deferred queue with batched wakeups instead of going through the stock
  dispatcher's selector churn on every worker. The gap was larger before a
  wake-coalescing fix in `postToLoop`: every asyncio completion used to
  wake the loop individually, fragmenting poll batching (~84k req/s); now
  only empty-to-non-empty transitions arm the wake fd and both stacks
  saturate the same kernel-bound path. (The earlier raw-transport comparison
  — hand-rolled framing over `AsyncStream` vs `asyncnet` — lives on in
  `examples/http_raw_asyncio.nim` and `examples/http_raw_ad.nim`.)

  Takeaway: the gap follows from architecture, not tuning. powpow multiplexes
  timers (hierarchical wheel), readiness (edge-triggered `epoll`/`kqueue`/
  `IOCP`, optional `io_uring`) and continuations (deferred queue plus bounded
  microtask queue) instead of routing everything through one selector,
  so await-heavy and fan-out workloads scale better. Single-connection
  throughput stays closest to kernel-bound — echo leads there on per-request
  overhead (31.6k vs 26.5k req/s) rather than the multi-fold gaps seen under
  concurrency. The loop's pooling, zero-copy sends and
  compile-out-when-disabled observability come along for free — asyncio
  inherits that depth, including the connection-pooling discipline its own
  `serve` relies on.

- Event loop concurrency (macOS kqueue, release build)

  Capacity scaling:

  | N | throughput | p50 | p99 |
  |---|-----------|-----|-----|
  | 100 | 613k/s | 43µs | 79µs |
  | 500 | 649k/s | 193µs | 382µs |
  | 1k | 534k/s | 451µs | 862µs |
  | 2k | 539k/s | 854µs | 1.7ms |
  | 4k | 486k/s | 2.0ms | 4.0ms |
  | 8k | 439k/s | 4.7ms | 9.0ms |
  | 12k | 473k/s | 6.5ms | 12.4ms |

  Head-of-line blocking (1024 fast + 64 slow at 200µs):

  | | p50 | p99 |
  |---|-----|-----|
  | baseline (0 slow) | 421µs | 830µs |
  | with 64 slow | 415µs | 820µs |
  | penalty | ~0µs | ~0µs |

- Event loop concurrency (Linux epoll, release build)

  Capacity scaling:

  | N | throughput | p50 | p99 |
  |---|-----------|-----|-----|
  | 100 | 307k/s | 100µs | 198µs |
  | 500 | 304k/s | 504µs | 1.0ms |
  | 1k | 277k/s | 1.0ms | 2.1ms |
  | 2k | 252k/s | 2.4ms | 4.8ms |
  | 4k | 231k/s | 5.2ms | 10.2ms |
  | 8k | 233k/s | 10.5ms | 20.5ms |
  | 12k | 231k/s | 15.8ms | 30.6ms |

  Head-of-line blocking (1024 fast + 64 slow at 200µs):

  | | p50 | p99 |
  |---|-----|-----|
  | baseline (0 slow) | 1.1ms | 2.2ms |
  | with 64 slow | 1.3ms | 2.3ms |
  | penalty | ~146µs | ~164µs |

- Event loop concurrency (Linux io_uring, release build)

  Capacity scaling:

  | N | throughput | p50 | p99 |
  |---|-----------|-----|-----|
  | 100 | 255k/s | 100µs | 209µs |
  | 500 | 254k/s | 554µs | 1.1ms |
  | 1k | 232k/s | 1.1ms | 2.1ms |
  | 2k | 220k/s | 2.5ms | 4.9ms |
  | 4k | 206k/s | 5.4ms | 10.5ms |
  | 8k | 208k/s | 10.5ms | 23.8ms |
  | 12k | 195k/s | 21.2ms | 40.7ms |

  Head-of-line blocking (1024 fast + 64 slow at 200µs):

  | | p50 | p99 |
  |---|-----|-----|
  | baseline (0 slow) | 1.3ms | 2.5ms |
  | with 64 slow | 1.2ms | 2.3ms |
  | penalty | ~0µs | ~0µs |

### Security roadmap

- [x] Coverage-guided fuzzing of the HTTP / WebSocket / multipart parsers
      (libFuzzer targets in `tests/fuzz/` via `scripts/fuzz.sh`; libFuzzer &
      nim-drchaos adapters in `smuggler`)
- [x] ASan/UBSan sanitizer build wired into CI (`.github/workflows/fuzz.yml`,
      weekly + manual; seed regressions in `tests/test_fuzz_seeds.nim`)
- [x] Stream body bytes before first-packet buffering (avoid peak RAM on large
      single-packet uploads)
- [x] Multipart per-file size limits wired to server configuration
- [x] Symlink-safe static serving (realpath checks)
- [x] WebSocket handshake timeout and handshake-session bound
- [x] Rate-limiter thread-safety in multi-threaded mode
- [x] Strict header parsing (reject obs-fold/leading-whitespace header lines,
      non-`chunked` `Transfer-Encoding` tokens)
- [x] Response-reflection guards for large attacker-controlled echoes under TLS

### Projects built on top of PowPow
- [Supranim](https://github.com/supranim/supranim) - A full-featured web framework in Nim
- [Whiz](https://github.com/openpeeps/whiz) - A message queue library implementing ZMTP 3.0 in Nim
- [NSSH](https://github.com/nimbase/nssh) - A pure Nim SSH server and client based on PowPow
- [RTMP](https://github.com/nimbase/rtmp) - A pure Nim RTMP server and client on top of PowPow
- [GrooveBox](https://github.com/openpeeps/groovebox) - Badass Live Streaming Straight from Your Disk. RTMP Client & Server + Icecast Client & Server
- [StupidGreen](https://github.com/openpeeps/stupidgreen) - A static site generator with themes support (made with Supranim & PowPow backend)
- [Booyaka](https://github.com/openpeeps/booyaka) - A documentation generator based on Markdown + Supranim + PowPow

### ❤ Contributions & Support
- 🐛 Found a bug? [Create a new Issue](https://github.com/openpeeps/powpow/issues)
- 👋 Wanna help? [Fork it!](https://github.com/openpeeps/powpow/fork)

### 🎩 License
MIT license. [Made by Humans from OpenPeeps](https://github.com/openpeeps).<br>
Copyright OpenPeeps & Contributors &mdash; All rights reserved.
