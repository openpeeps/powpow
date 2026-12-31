# libpowpow: the powpow C ABI

libpowpow exposes powpow (the Nim event notification library) as a static
or dynamic C library, so other languages can embed its event loop, raw
TCP/UDP transports, TLS contexts, and HTTP/1.1 server (cleartext or TLS)
without depending on Nim. The interface is the hand-written C header set
in `c/include/`; the implementation lives in `src/powpow/capi/` and is
compiled from `bindings/libpowpow.nim`.

```c
#include <powpow.h>
```

Include `powpow.h` for everything, or include the per-module headers
directly: `powpow/core.h` (status codes, strings, version, errors),
`powpow/loop.h` (event loop, timers, fd watching), `powpow/tls.h` (TLS
contexts), `powpow/tcp.h` (raw TCP servers and clients),
`powpow/udp.h` (UDP sockets), `powpow/ws.h` (WebSocket servers and
clients), `powpow/threadpool.h` (worker pool), `powpow/signal.h` (signal
relay and OS signals), `powpow/fswatch.h` (file watching), and
`powpow/http_server.h` (HTTP/1.1 server). Each header documents ownership,
lifetime, and thread-safety next to every function. This README covers
the build and the cross-cutting rules only.

## Building the library

```sh
scripts/build-lib.sh --both        # dist/lib/libpowpow.{a,so|dylib}
scripts/build-lib.sh --dynamic     # shared only
scripts/build-lib.sh --static      # static only
```

On Windows use `scripts/build-lib.ps1` (produces `libpowpow.dll`,
`libpowpow.dll.a`, and `libpowpow.a`). The scripts prefer `clue` when it is
on `PATH` and fall back to plain `nim c`; both ultimately run
`nim c --app:lib` / `--app:staticlib --threads:on -d:release --opt:speed`
on `bindings/libpowpow.nim`. Nimble tasks `libPowpow` and `libPowpowStatic`
run the same commands. Extra backend features pass through, for example:

```sh
scripts/build-lib.sh --static --feature ntls       # pure-Nim TLS, no OpenSSL link
scripts/build-lib.sh --dynamic --feature io_uring  # Linux io_uring loop backend
```

## Linking a consumer

Dynamic (default): compile with the headers and link `-lpowpow`. Define
nothing extra; on Windows the headers expand to `dllimport` automatically.

Static: define `POWPOW_STATIC` in your build (so the headers skip
`dllimport`) and link `libpowpow.a` plus the platform libraries below.
No explicit initialization call is needed: the first libpowpow call runs
the Nim runtime initialization (`NimMain`) under the hood. Make that first
call from your main thread before spawning workers.

| Platform | target | extra link flags (beyond `-lpowpow` / `libpowpow.a`) |
| --- | --- | --- |
| Linux | dynamic | (none beyond the usual C runtime) |
| Linux | static | `-lssl -lcrypto -lpthread -ldl -lm` |
| macOS | dynamic | (none beyond the usual C runtime) |
| macOS | static | `-lssl -lcrypto -lpthread -ldl -lm -framework Security` |
| Windows (MinGW) | dynamic | `-lws2_32 -lmswsock` when linking the import lib directly |
| Windows (MinGW) | static | `-lssl -lcrypto -lws2_32 -lmswsock -lpthread -ldl -lm` |

The OpenSSL requirement comes from powpow's default TLS backend. Building
with `--feature ntls` removes the `libssl`/`libcrypto` link entirely (pure
Nim TLS 1.3) at the cost of TLS 1.2 support; see the powpow README for the
feature trade-offs. The io_uring backend (`--feature io_uring`, Linux)
needs kernel 5.6 or newer and changes no consumer flags.

## Ownership and lifetime rules

Three kinds of strings/buffers exist; mixing them up is the main way to
crash with this ABI:

- **Borrowed views** (`powpow_string_t` results from accessors): point into
  library-owned storage. Valid only until the end of the callback that
  produced them (for request accessors) or the end of the call. Not NUL
  terminated; `data` may be NULL when `len` is 0. Copy the bytes out
  (`powpow_buffer_from_bytes` or your own `memcpy`) to keep them.
- **Owned buffers** (`powpow_buffer_t` from `powpow_buffer_from_bytes`):
  malloc copies made by the library. Release with `powpow_buffer_free`,
  never with the host allocator's `free`. The call zeroes the struct, so a
  second free is harmless.
- **Caller strings** (`const char *` arguments like listen addresses and
  file paths, and the byte ranges passed to `powpow_http_response_send`):
  borrowed for the duration of the call only; libpowpow copies what it
  needs synchronously.

Request and response **handles are pool-backed and borrowed**: powpow
recycles the underlying objects for the next request on a connection as
soon as your handler returns. Never store a handle (or a view into it) past
the handler invocation.

Loop timers/interval ids and fd watcher registrations are owned by the
loop. The `userdata` pointers you register with callbacks stay yours: keep
the pointee alive until the callback fires or the registration is cancelled
(timers), or until the callback has run (posted calls own their userdata
from the moment `powpow_loop_post` succeeds).

## Threading

One thread runs the loop by calling `powpow_loop_run` (or hand-driving
`powpow_loop_run_once`); every callback fires on that thread. The embedder
owns that thread: Rust, Go, and Zig hosts typically spawn it themselves.

Thread-safe from any thread: `powpow_loop_stop`, `powpow_loop_post`, and
the error/version helpers (`powpow_last_error` is per-thread by design).

Loop-thread only (or before the loop starts, or after it has returned):
everything else, including timer management, `powpow_loop_defer`, fd
watching, and `powpow_http_server_start`. Handles are created and destroyed
on the host's main thread in the normal embedder flow; destroy a server
before its loop, and destroy the loop only after its run thread has joined.
`powpow_loop_destroy` closes any fds the loop is still watching, mirroring
the Nim `Loop.close` semantics.

## Errors

Fallible calls return `powpow_status_t` (`POWPOW_OK` is 0). Nim exceptions
never cross the ABI: failures are converted into a status code plus a
message retrievable with `powpow_last_error()` on the same thread. The
message pointer is invalidated by the next failing call on that thread.

## Versioning

`POWPOW_ABI_VERSION` is 1. Within one ABI version the surface is additive
only: new functions, new enum values appended, and new fields appended to
options structs (which record their compiled size in `struct_size` so old
callers keep working). `powpow_version()` returns the packed library
version (`0.3.0` today) for runtime checks against the headers you
compiled with.

## Examples and tests

### HTTP server example

`c/examples/http_server.c` is a runnable HTTP/1.1 server (the C counterpart
of `examples/httpserver.nim`): loop and server creation, a request handler
reading path/query/headers/body through borrowed views, an interval timer,
and clean shutdown on SIGINT/SIGTERM. It listens on
`http://127.0.0.1:19090`.

Build the library first (see "Building the library" above), then compile
the example against the dynamic build:

```sh
cc -std=c11 -Wall -Wextra -Wpedantic -I bindings/c/include \
  bindings/c/examples/http_server.c -L dist/lib -lpowpow \
  -Wl,-rpath,$PWD/dist/lib -o /tmp/powpow_http_server
```

Against the static build, define `POWPOW_STATIC` and link the archive plus
the platform libraries from the table under "Linking a consumer":

```sh
cc -std=c11 -Wall -Wextra -Wpedantic -DPOWPOW_STATIC -I bindings/c/include \
  bindings/c/examples/http_server.c dist/lib/libpowpow.a \
  -lssl -lcrypto -lpthread -ldl -lm -o /tmp/powpow_http_server_static
```

On Windows (MinGW), build the library with
`powershell -File scripts/build-lib.ps1` first and link either
`libpowpow.dll.a` (dynamic, headers pick up `dllimport` automatically) or
`libpowpow.a` with `-DPOWPOW_STATIC`, adding `-lws2_32 -lmswsock` to the
link line in both cases.

Run either binary and try the routes:

```sh
/tmp/powpow_http_server        # or the _static build
curl http://127.0.0.1:19090/
curl 'http://127.0.0.1:19090/hello?name=powpow'
curl http://127.0.0.1:19090/api/echo -d 'Hello powpow!'
curl -X DELETE http://127.0.0.1:19090/api/items/42
curl --compressed http://127.0.0.1:19090/compressed   # gzip when accepted
# stop with Ctrl+C (SIGTERM works too, shutdown is clean)
```

### HTTPS, TCP, and UDP examples

`c/examples/https_server.c` serves the same handler over implicit TLS.
Generate a self-signed certificate, then build it with the same commands
as the HTTP example (swap the source path):

```sh
openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout key.pem -out cert.pem -days 365 -subj /CN=localhost
/tmp/powpow_https_server cert.pem key.pem   # https://127.0.0.1:19443
curl -k https://127.0.0.1:19443/hello
```

`c/examples/tcp_chat.c` is a multi-client broadcast chat on the raw TCP
layer (counterpart of `examples/tcp_chat.nim`): build it the same way,
run it, and connect from one or more terminals:

```sh
nc 127.0.0.1 19110
```

`c/examples/udp_echo.c` echoes UDP datagrams (counterpart of
`examples/udp_echo.nim`) and has a `--client` ping mode:

```sh
/tmp/powpow_udp_echo            # server on 0.0.0.0:19111
/tmp/powpow_udp_echo --client   # another terminal: sends one ping, prints the reply
echo "hello udp" | nc -u -w1 127.0.0.1 19111
```

TLS note: with the default OpenSSL backend, TLS is POSIX-only in Nim
powpow (Windows builds raise "TLS is not supported on Windows", surfaced
here as an error status). Building the library with `--feature ntls`
selects the pure-Nim TLS 1.3 backend instead, which needs no
`libssl`/`libcrypto` link and works on Windows.

### Streaming (SSE/chunked) example

`c/examples/sse_server.c` pushes Server-Sent Events from a loop timer long
after the handler returned, and shows raw chunked writes with a trailer on
`/chunked`. Build it with the same commands as above (swap the source
path), then:

```sh
/tmp/powpow_sse_server                       # http://127.0.0.1:19007
curl -N http://127.0.0.1:19007/events        # ticks 1..5, then a done event
curl -i http://127.0.0.1:19007/chunked       # chunk1-chunk2 + X-Checksum trailer
```

Stream handles (`powpow_http_stream_t`) are owned by the caller and stay
valid after the handler returns, until `powpow_http_stream_close` frees
them. For graceful shutdown, `powpow_http_server_drain` closes listeners,
lets in-flight requests and open streams finish, and fires its callback
once the last session closes (schedule a short grace timer before stopping
the loop; see the callback docs in `powpow/http_server.h`).

### WebSocket examples

Three examples, all built with the same commands as above (swap the source
path):

- `c/examples/ws_server.c`: standalone WebSocket server on
  `ws://127.0.0.1:19001` (counterpart of `examples/wsserver.nim`).
- `c/examples/ws_upgrade_server.c`: HTTP routes plus a `/ws` endpoint
  upgraded in place via `powpow_http_server_websocket_upgrade`
  (counterpart of `examples/wsupgrade.nim`), on `http://127.0.0.1:19000`.
- `c/examples/ws_client.c`: loop-owned client (`powpow_ws_connect`) that
  sends one text message, prints the echo, and closes cleanly. Optional
  arguments override host, port, and path:

```sh
/tmp/powpow_ws_server &
/tmp/powpow_ws_client                          # ws://127.0.0.1:19001/
/tmp/powpow_ws_upgrade_server &
/tmp/powpow_ws_client 127.0.0.1 19000 /ws
```

For `wss://` targets, pass a client TLS context from
`powpow_tls_client_context_create` to `powpow_ws_connect`.

Subprotocols, extra client handshake headers, permessage-deflate offers,
and ping/idle tuning are available through `powpow_ws_connect_options_t`
and `powpow_ws_upgrade_options_t` (the `_ex` entry points); the negotiated
subprotocol is readable via `powpow_ws_connection_subprotocol`.

`c/examples/ws_facade_client.c` uses the reconnecting facade client
(`powpow_ws_client_*`, the Nim `powpow/ws` facade behind a C API): it owns
a private loop driven by `powpow_ws_client_run`, retries failed attempts
per policy, and signals give-up when retries are exhausted.

### Utility examples

- `c/examples/threadpool.c`: CPU-bound jobs on worker threads with
  results delivered on the pool dispatch thread (job returns a pointer,
  the done callback owns and frees it).
- `c/examples/signal_bus.c`: relay listeners (permanent, once-only, and
  manually unlistened) driven by loop timers.
- `c/examples/os_signal.c`: SIGTERM/SIGINT delivered through the loop
  with no host signal handler; prints `OS_SIGNAL_OK` and exits 0.
- `c/examples/fswatch.c`: watches one file and exits on the first
  modification event (it appends to the file itself from a timer).

All four build with the same commands as above (swap the source path).

### Upload example

`c/examples/upload_server.c` covers the request-body surface: raw upload
to a temp file (`powpow_http_request_stream_to_file`, counterpart of the
Nim `streamToFile`), chunked pull reads over the buffered body
(`powpow_http_request_body_stream_read`, with a spilled-file fallback via
`powpow_http_request_stream_path`), and multipart parsing
(`powpow_http_request_multipart` plus boundary records and cleanup).
Listener caps for uploads are set through the usual server options.

```sh
curl -X POST --data-binary @bigfile.bin http://127.0.0.1:19020/upload/raw
curl -X POST --data-binary @bigfile.bin http://127.0.0.1:19020/upload/chunks
curl -X POST -F "file=@bigfile.bin" -F "note=hi" http://127.0.0.1:19020/upload/stream
```

Large or multipart bodies are streamed by powpow before dispatch, so
handler accessors for those requests read the temp file / streamer, not
the parser buffer (see the per-function docs in `powpow/http_server.h`).

### Asyncio examples

`powpow/asyncio.h` exposes powpow's awaitable operations as C futures:
one opaque `powpow_future_t` handle with a kind tag (`VOID`, `INT64`,
`BUFFER`, `HOSTS`), shared state/error/cancel/callback/wait functions,
and single `with_timeout`/`race`/`gather` combinators. Producers in v1
are sleep, the async lock/event/semaphore/byte-queue primitives,
threadpool-backed async file read/write (whole and ranged), and async
DNS resolution. The Nim `{.async.}`/`await` macro itself cannot cross a
C ABI; host languages compose with callbacks and the
`*_complete_threadsafe()` bridges instead.

Every loop argument accepts NULL for the calling thread's default loop
(`powpow_asyncio_default_loop()`; do not destroy that handle, use
`powpow_asyncio_close_default_loop()`). `powpow_future_wait()` drives
the loop itself, so never call it from inside a loop callback.
`*_threadsafe` completions settle on the future's loop thread from any
thread, but a host-created thread must call `powpow_thread_init()`
once before its first libpowpow call (see `powpow/core.h`).

```sh
cc -std=c11 -Wall -Wextra -I bindings/c/include \
  bindings/c/examples/asyncio_sleep.c -L dist/lib -lpowpow \
  -Wl,-rpath,$PWD/dist/lib -lpthread -o /tmp/powpow_asyncio_sleep
/tmp/powpow_asyncio_sleep    # prints: ASYNCIO_SLEEP_OK

cc -std=c11 -Wall -Wextra -I bindings/c/include \
  bindings/c/examples/asyncio_sync.c -L dist/lib -lpowpow \
  -Wl,-rpath,$PWD/dist/lib -o /tmp/powpow_asyncio_sync
/tmp/powpow_asyncio_sync     # prints: ASYNCIO_SYNC_OK

cc -std=c11 -Wall -Wextra -I bindings/c/include \
  bindings/c/examples/asyncio_files.c -L dist/lib -lpowpow \
  -Wl,-rpath,$PWD/dist/lib -o /tmp/powpow_asyncio_files
/tmp/powpow_asyncio_files    # prints: ASYNCIO_FILES_OK
```

### Loop smoke test

`c/tests/smoke.c` exercises the loop surface without networking: version
and owned buffers, error reporting, defer/post, one-shot and interval
timers, fd watching on a pipe, run/stop, and destroy. It uses POSIX pipes,
so run it on Linux or macOS. Build it against either linkage with the same
commands as above (swap the source path):

```sh
# dynamic
cc -std=c11 -Wall -Wextra -Wpedantic -I bindings/c/include \
  bindings/c/tests/smoke.c -L dist/lib -lpowpow \
  -Wl,-rpath,$PWD/dist/lib -o /tmp/powpow_smoke
/tmp/powpow_smoke   # prints: SMOKE-OK version=0.3.0

# static
cc -std=c11 -Wall -Wextra -Wpedantic -DPOWPOW_STATIC -I bindings/c/include \
  bindings/c/tests/smoke.c dist/lib/libpowpow.a \
  -lssl -lcrypto -lpthread -ldl -lm -o /tmp/powpow_smoke_static
/tmp/powpow_smoke_static
```

CI (`.github/workflows/libpowpow.yml`) builds both linkages on Linux,
macOS, and Windows, compiles the headers as C11 and C++, runs the smoke
test, serves real `curl` requests through the example, and audits exported
symbols.

## Out of scope so far

Additive future headers are planned for the rest of the Nim surface:
HTTP/2 (explicitly deferred for now). The threadpool's private loop is
not exposed either (submit/cancel/close only). TLS is exposed as
contexts (server certificates from PEM files, client verification policy)
for the HTTP server and raw TCP connections; ALPN, client certificates,
and kTLS policy are not exposed yet. The Nim `{.async.}`/`await` macro
stays Nim-only (the future machinery is exposed as C futures, see the
asyncio examples above); async TCP streams and async UDP sockets as
futures are deferred, the callback forms in `powpow/tcp.h` and
`powpow/udp.h` cover those transports today.
