/*
 * powpow/core.h - core types and helpers shared by every libpowpow module.
 *
 * libpowpow is the C ABI of powpow, a high-performance event notification
 * library written in Nim. Other languages (C, C++, Rust, Go, Zig, Python via
 * ctypes, ...) consume powpow through the opaque handles and plain C
 * functions declared in this header set:
 *
 *   powpow.h          umbrella header (includes everything below)
 *   powpow/core.h     this file: status codes, strings, version, errors
 *   powpow/loop.h     the event loop, timers, posted/deferred calls, fd watch
 *   powpow/tls.h      TLS contexts (server certificates, client policy)
 *   powpow/tcp.h      raw TCP servers and client connections
 *   powpow/udp.h      UDP bound and connected sockets
 *   powpow/http_server.h  HTTP/1.1 server and request/response handling
 *   powpow/asyncio.h      awaitable futures, sync primitives, async files/DNS
 *
 * Conventions used across the whole API:
 *
 *   - Handles are opaque pointers. Create them with the matching *_create
 *     function and release them with *_destroy. Never dereference a handle.
 *   - Functions that can fail return a powpow_status_t (POWPOW_OK on
 *     success). Human-readable detail for the most recent failure on the
 *     calling thread is available from powpow_last_error().
 *   - "Borrowed" strings (powpow_string_t returned by accessors) point into
 *     library-owned storage. They stay valid only for the documented scope
 *     (usually the duration of one callback) and are NOT NUL terminated.
 *     Copy the bytes if you need to keep them.
 *   - "Owned" buffers (powpow_buffer_t) are malloc copies made by the
 *     library. Release them with powpow_buffer_free(), never with free().
 *   - Any `const char *` function argument that names something (an address,
 *     a header name, a file path) must be NUL terminated and stays owned by
 *     the caller for the duration of the call.
 *   - Callbacks run on the thread that calls powpow_loop_run(). Exceptions
 *     in the host language must never escape a callback.
 *   - No explicit global init call is needed: the first libpowpow call from
 *     any linkage initializes the Nim runtime under the hood (for static
 *     linking this is where NimMain runs). Make that first call from the
 *     host's main thread before spawning worker threads, as runtime
 *     initialization is documented to happen there.
 *
 * This header is C11 clean and consumes cleanly from C++ (extern "C").
 */

#ifndef POWPOW_CORE_H
#define POWPOW_CORE_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#if defined(__cplusplus)
extern "C" {
#endif

/*
 * POWPOW_API controls symbol visibility for the shared library build:
 *   - building libpowpow itself: POWPOW_API expands to dllexport on Windows
 *   - consuming the shared library: POWPOW_API expands to dllimport on Windows
 *   - static linking (define POWPOW_STATIC): POWPOW_API is empty everywhere
 * On POSIX shared builds the default visibility is used.
 */
#if defined(POWPOW_STATIC)
#  define POWPOW_API
#elif defined(_WIN32)
#  if defined(POWPOW_BUILDING)
#    define POWPOW_API __declspec(dllexport)
#  else
#    define POWPOW_API __declspec(dllimport)
#  endif
#else
#  define POWPOW_API __attribute__((visibility("default")))
#endif

/* Library version, kept in sync with version in powpow.nimble. */
#define POWPOW_VERSION_MAJOR 0
#define POWPOW_VERSION_MINOR 3
#define POWPOW_VERSION_PATCH 0

/*
 * ABI version of this header set. The ABI is stable within one ABI version:
 * additions are append-only (new functions, new enum values at the end, new
 * fields at the end of options structs), removals never happen.
 */
#define POWPOW_ABI_VERSION 1

/* Packed version, e.g. 0.3.0 packs to 0x00000300. */
#define POWPOW_VERSION_PACKED \
  ((uint32_t)POWPOW_VERSION_MAJOR << 16 | \
   (uint32_t)POWPOW_VERSION_MINOR << 8 | \
   (uint32_t)POWPOW_VERSION_PATCH)

/*
 * Result of every fallible libpowpow call. Zero is always success; negative
 * values are errors. After a failed call, read powpow_last_error() on the
 * same thread for a human readable explanation.
 */
typedef enum powpow_status {
  POWPOW_OK = 0,                /* success */
  POWPOW_ERR_INVALID_ARG = -1,  /* NULL or out-of-range argument */
  POWPOW_ERR_OUT_OF_MEMORY = -2,/* an allocation failed */
  POWPOW_ERR_NOT_RUNNING = -3,  /* the loop a call needs is not running */
  POWPOW_ERR_NOT_FOUND = -4,    /* the thing looked up does not exist */
  POWPOW_ERR_CLOSED = -5,       /* the handle was already closed/destroyed */
  POWPOW_ERR_INTERNAL = -100    /* unexpected internal failure (see last error) */
} powpow_status_t;

/*
 * A borrowed string view: (data, len) into storage owned by libpowpow.
 *
 * The bytes are NOT NUL terminated and data may be NULL when len is 0.
 * The view is valid only for the scope documented next to the function that
 * produced it (typically: during the callback in which it was handed to you).
 * Copy the bytes out if you need them for longer than that.
 */
typedef struct powpow_string {
  const char *data;
  size_t len;
} powpow_string_t;

/* Build a powpow_string_t from a NUL terminated C string (view, no copy). */
static inline powpow_string_t powpow_string_from_cstr(const char *s)
{
  powpow_string_t r;
  r.data = s;
  r.len = s ? strlen(s) : 0;
  return r;
}

/* Build a powpow_string_t from a string literal without a strlen call. */
#define POWPOW_STRING_LITERAL(lit) \
  ((powpow_string_t){ .data = (lit), .len = sizeof(lit) - 1 })

/* One HTTP header/trailer line as borrowed string views. */
typedef struct powpow_http_header_pair {
  powpow_string_t name;
  powpow_string_t value;
} powpow_http_header_pair_t;

/*
 * An owned byte buffer allocated by libpowpow (malloc copy).
 *
 * Release it with powpow_buffer_free(). data may be NULL when len is 0.
 * The buffer is not NUL terminated; treat (data, len) as the full extent.
 */
typedef struct powpow_buffer {
  uint8_t *data;
  size_t len;
} powpow_buffer_t;

/*
 * Packed library version (MAJOR << 16 | MINOR << 8 | PATCH).
 * Compare against the POWPOW_VERSION_* macros compiled into your code to
 * detect a mismatch between the headers you built against and the library
 * you linked.
 */
POWPOW_API uint32_t powpow_version(void);

/* Dotted version string, for example "0.3.0". Valid for the program lifetime. */
POWPOW_API const char *powpow_version_string(void);

/*
 * Human readable message for the most recent failed call on this thread.
 *
 * The returned pointer is owned by the library (thread local storage) and is
 * invalidated by the next failing libpowpow call on the same thread. Returns
 * "" when no error has been recorded yet. Never returns NULL.
 */
POWPOW_API const char *powpow_last_error(void);

/* Clear the thread local last error set by powpow_last_error(). */
POWPOW_API void powpow_clear_last_error(void);

/*
 * Initialize libpowpow's runtime thread-local state on the calling
 * thread. Call this once at the top of every thread the host creates
 * (pthread, std::thread, a Rust/Zig worker, ...) that will call any
 * libpowpow entry point - in particular the
 * powpow_future_*_threadsafe() completions from powpow/asyncio.h and
 * any off-main-thread use of powpow_loop_post(). Threads created by
 * libpowpow itself (the thread pool) are already initialized and must
 * not call this. The runtime's own main thread is initialized by the
 * first libpowpow call automatically; calling this there is harmless.
 * Idempotent per thread; there is no matching exit call, so call it
 * once per long-lived thread.
 */
POWPOW_API powpow_status_t powpow_thread_init(void);

/*
 * Copy `len` bytes starting at `data` into a newly allocated owned buffer.
 *
 * `out` (required) receives the copy. `data` may be NULL only when len is 0.
 * Release the result with powpow_buffer_free(). This is the safe way to keep
 * bytes that arrived as borrowed views (request paths, bodies, headers)
 * beyond the callback that handed them to you.
 *
 * Returns POWPOW_OK on success.
 */
POWPOW_API powpow_status_t powpow_buffer_from_bytes(const uint8_t *data,
                                                    size_t len,
                                                    powpow_buffer_t *out);

/*
 * Release an owned buffer produced by powpow_buffer_from_bytes().
 * NULL buffer pointers and already-freed (zeroed) buffers are accepted.
 * The struct is zeroed so a second call is harmless.
 */
POWPOW_API powpow_status_t powpow_buffer_free(powpow_buffer_t *buf);

#if defined(__cplusplus)
}
#endif

#endif /* POWPOW_CORE_H */
