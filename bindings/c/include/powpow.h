/*
 * powpow.h - libpowpow: the powpow event notification library, C ABI.
 *
 * powpow is a high-performance, event-driven networking library (written in
 * Nim) with a low-level event loop, timer wheel, and HTTP/1.1 server. This
 * header set is its stable C interface, for embedding in other languages
 * (C, C++, Rust, Go, Zig, Python ctypes, ...) without depending on Nim.
 *
 *   #include <powpow.h>
 *
 * links against either the shared library (libpowpow.so / .dylib / .dll,
 * default) or the static archive (libpowpow.a, with -DPOWPOW_STATIC defined
 * in your build). See bindings/README.md in the powpow repository for
 * per-platform linker flags and the full threading/ownership rules.
 *
 * Start with powpow/loop.h (the reactor every callback runs on), then
 * powpow/tcp.h / powpow/udp.h (raw transports) and powpow/http_server.h
 * (the HTTP/1.1 server built on them, with TLS via powpow/tls.h). Everything
 * shared (status codes, string views, version, last error) lives in
 * powpow/core.h.
 */

#ifndef POWPOW_H
#define POWPOW_H

#include "powpow/core.h"
#include "powpow/loop.h"
#include "powpow/tls.h"
#include "powpow/tcp.h"
#include "powpow/udp.h"
#include "powpow/ws.h"
#include "powpow/threadpool.h"
#include "powpow/signal.h"
#include "powpow/fswatch.h"
#include "powpow/http_server.h"
#include "powpow/asyncio.h"

#endif /* POWPOW_H */
