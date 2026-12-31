/*
 * powpow/asyncio.h - awaitable operations as C futures.
 *
 * powpow's native Nim API offers `{.async.}`/`await` composition over
 * `Future[T]`. Macros and generics cannot cross a C ABI, so this header
 * exposes the same machinery in the shape other languages use: one
 * opaque future handle with a runtime kind tag, plus the operations
 * that produce futures (sleep, timeouts, racing, gathering, async
 * sync primitives, async file I/O, async DNS). Host languages compose
 * with their own async syntax on top of powpow_future_add_callback()
 * and the *_complete_threadsafe() bridges; the Nim `await` transform
 * itself stays Nim-only.
 *
 * Every future has exactly one kind, fixed at creation:
 *
 *   POWPOW_FUTURE_KIND_VOID    no payload (sleep, waits, barriers)
 *   POWPOW_FUTURE_KIND_INT64   an int64 result (file write counts)
 *   POWPOW_FUTURE_KIND_BUFFER  an owned byte buffer (file reads,
 *                              queue payloads), read out as a
 *                              powpow_buffer_t copy
 *   POWPOW_FUTURE_KIND_HOSTS   a list of IP literal strings (DNS;
 *                              producer-only: no complete function)
 *
 * Payload reads validate the kind at runtime and return
 * POWPOW_ERR_INVALID_ARG on a mismatch.
 *
 * Loops: every call that needs a loop accepts NULL meaning "the
 * calling thread's default loop" (created lazily by
 * powpow_asyncio_default_loop()). A future is bound to the loop that
 * created it (or that produced it); continuations always run on that
 * loop's thread. powpow_future_wait() refuses a mismatched loop
 * instead of hanging.
 *
 * Threading: create/destroy/cancel/add_callback and all reads are
 * loop-thread calls (or before the loop starts / after it stopped),
 * like the rest of the loop-bound API. The *_threadsafe completion
 * functions are the one cross-thread path: payloads are copied, the
 * future settles on its loop thread even when the host loop is
 * driven by powpow_loop_run(). Completing from a worker thread while
 * the loop runs elsewhere is the intended Rust/Zig/Python bridge.
 *
 * Error reporting: futures do not fail the creating call. A settled
 * future reports powpow_future_state() (pending / succeeded /
 * failed / cancelled), powpow_future_error_kind() (none / cancelled
 * / timeout / io / other) and powpow_future_error_message().
 * powpow_future_wait() returns POWPOW_OK once the future has settled
 * either way; it returns POWPOW_ERR_NOT_RUNNING when the loop
 * stopped or closed before settlement. Payload reads on a pending
 * future return POWPOW_ERR_NOT_RUNNING; on a failed future
 * POWPOW_ERR_INTERNAL (detail mirrored to powpow_last_error()); on a
 * cancelled future POWPOW_ERR_CLOSED.
 *
 * Destroying a pending future detaches its callbacks (they will not
 * fire) but does not cancel the underlying operation. Prefer
 * cancel-and-wait before destroying.
 *
 * Not in v1 (planned additively): async TCP streams and async UDP
 * sockets (the callback form in powpow/tcp.h and powpow/udp.h covers
 * those transports today), and a collecting gather that returns the
 * input results as a list (read them from the inputs after the
 * barrier future settles instead).
 *
 * Include this header after powpow/core.h and powpow/loop.h
 * (powpow.h includes all three). This header is C11 clean and
 * consumes cleanly from C++ (extern "C").
 */

#ifndef POWPOW_ASYNCIO_H
#define POWPOW_ASYNCIO_H

#include <stddef.h>
#include <stdint.h>

#include "core.h"
#include "loop.h"
#include "threadpool.h"

#if defined(__cplusplus)
extern "C" {
#endif

typedef struct powpow_future powpow_future_t;

/* The payload kind of a future, fixed at creation. */
typedef enum powpow_future_kind {
  POWPOW_FUTURE_KIND_VOID = 0,    /* no payload */
  POWPOW_FUTURE_KIND_INT64 = 1,   /* int64 result */
  POWPOW_FUTURE_KIND_BUFFER = 2,  /* byte buffer result */
  POWPOW_FUTURE_KIND_HOSTS = 3    /* DNS result list (producer-only) */
} powpow_future_kind_t;

/* Settlement state of a future. */
typedef enum powpow_future_state {
  POWPOW_FUTURE_PENDING = 0,     /* not settled yet */
  POWPOW_FUTURE_SUCCEEDED = 1,   /* settled with a result */
  POWPOW_FUTURE_FAILED = 2,      /* settled with an error */
  POWPOW_FUTURE_CANCELLED = 3    /* settled by cancellation */
} powpow_future_state_t;

/* Coarse classification of a settled future's error. */
typedef enum powpow_future_error_kind {
  POWPOW_FUTURE_ERROR_NONE = 0,      /* pending or succeeded */
  POWPOW_FUTURE_ERROR_CANCELLED = 1, /* cancelled */
  POWPOW_FUTURE_ERROR_TIMEOUT = 2,   /* a with_timeout deadline won */
  POWPOW_FUTURE_ERROR_IO = 3,        /* I/O or DNS failure */
  POWPOW_FUTURE_ERROR_OTHER = 4      /* anything else */
} powpow_future_error_kind_t;

/*
 * Settlement callback. Runs on the future's loop thread (scheduled
 * through the loop, never inline inside a_*_complete* call from
 * another thread) with the exact userdata pointer registered.
 * Exceptions in the host language must not escape this callback.
 * The future handle stays valid for the duration of the call.
 */
typedef void (*powpow_future_callback)(powpow_future_t *fut,
                                        void *userdata);

/* ------------------------------------------------------------------ */
/* Future lifecycle                                                    */
/* ------------------------------------------------------------------ */

/*
 * Create a pending future of `kind` bound to `loop` (NULL = the
 * calling thread's default loop). The host completes it with the
 * matching powpow_future_complete_* function (HOSTS futures cannot
 * be completed by the host; use fail/cancel only). On success
 * *out_future owns the handle; release it with
 * powpow_future_destroy().
 */
POWPOW_API powpow_status_t powpow_future_create(
  powpow_loop_t *loop,
  powpow_future_kind_t kind,
  powpow_future_t **out_future);

/* An already-succeeded void future on `loop` (NULL = default). */
POWPOW_API powpow_status_t powpow_future_ready_void(
  powpow_loop_t *loop,
  powpow_future_t **out_future);

/* An already-succeeded int64 future carrying `value`. */
POWPOW_API powpow_status_t powpow_future_ready_int64(
  powpow_loop_t *loop,
  int64_t value,
  powpow_future_t **out_future);

/*
 * An already-succeeded buffer future. `data`/`len` are copied, so
 * they may be released as soon as this call returns.
 */
POWPOW_API powpow_status_t powpow_future_ready_buffer(
  powpow_loop_t *loop,
  const uint8_t *data,
  size_t len,
  powpow_future_t **out_future);

/*
 * Destroy a future handle. NULL is accepted and does nothing.
 * Loop-thread call (or before the loop starts / after it stopped).
 * Destroying a pending future detaches its callbacks without
 * cancelling the operation; destroying a settled future simply
 * releases it. Any other use of the handle after destroy is a bug.
 */
POWPOW_API powpow_status_t powpow_future_destroy(powpow_future_t *fut);

/* ------------------------------------------------------------------ */
/* Future introspection and control (loop thread)                      */
/* ------------------------------------------------------------------ */

/* The kind fixed at creation. */
POWPOW_API powpow_status_t powpow_future_kind(
  powpow_future_t *fut,
  powpow_future_kind_t *out_kind);

/* The current settlement state. */
POWPOW_API powpow_status_t powpow_future_state(
  powpow_future_t *fut,
  powpow_future_state_t *out_state);

/* 1 once the future has settled (succeeded, failed, or cancelled). */
POWPOW_API int32_t powpow_future_is_finished(const powpow_future_t *fut);

/*
 * Coarse error classification: NONE while pending/succeeded,
 * CANCELLED for cancelled futures, TIMEOUT when a with_timeout
 * deadline won, IO for I/O and DNS failures, OTHER otherwise.
 */
POWPOW_API powpow_status_t powpow_future_error_kind(
  powpow_future_t *fut,
  powpow_future_error_kind_t *out_kind);

/*
 * Human-readable error detail as a borrowed view into future
 * storage. Empty while pending or succeeded. Valid until the
 * future is destroyed; copy the bytes to retain them longer.
 */
POWPOW_API powpow_status_t powpow_future_error_message(
  powpow_future_t *fut,
  powpow_string_t *out_message);

/*
 * Cancel a pending future. The future settles as cancelled and its
 * callbacks fire on the loop thread; producers observe the
 * cancellation (e.g. a losing sleep in combinators). Cancelling a
 * settled future is a no-op.
 */
POWPOW_API powpow_status_t powpow_future_cancel(powpow_future_t *fut);

/*
 * Register `cb` to run on the loop thread when the future settles.
 * If the future is already settled the callback is queued for the
 * next loop turn, not invoked inline. `cb` may be NULL (accepted,
 * registers nothing). `userdata` is borrowed: keep the pointee
 * alive until the callback has fired or the future is destroyed.
 * Multiple callbacks may be registered; they run in registration
 * order. Loop thread only (or before the loop starts).
 */
POWPOW_API powpow_status_t powpow_future_add_callback(
  powpow_future_t *fut,
  powpow_future_callback cb,
  void *userdata);

/* ------------------------------------------------------------------ */
/* Completing futures from the host                                    */
/* ------------------------------------------------------------------ */

/*
 * Settle a void future successfully. Loop thread only. Returns
 * POWPOW_ERR_INVALID_ARG when the kind mismatches or the future
 * has already settled.
 */
POWPOW_API powpow_status_t powpow_future_complete_void(
  powpow_future_t *fut);

/* Settle an int64 future with `value`. Loop thread only. */
POWPOW_API powpow_status_t powpow_future_complete_int64(
  powpow_future_t *fut,
  int64_t value);

/*
 * Settle a buffer future, copying `len` bytes from `data`.
 * Loop thread only.
 */
POWPOW_API powpow_status_t powpow_future_complete_buffer(
  powpow_future_t *fut,
  const uint8_t *data,
  size_t len);

/*
 * Settle any future as failed with a copy of `message` (NULL means
 * an empty message). Loop thread only. The failure is reported
 * through state/error_kind/error_message, never by raising.
 */
POWPOW_API powpow_status_t powpow_future_fail(
  powpow_future_t *fut,
  const char *message);

/*
 * Threadsafe settlement: may be called from any thread, including
 * worker threads while the loop runs elsewhere. A host-created
 * thread must call powpow_thread_init() (core.h) once before its
 * first libpowpow call. The future still
 * settles (and its callbacks fire) on its loop thread; payloads
 * are copied before this call returns, so `data`/`message` are
 * borrowed only for the call. No-op (POWPOW_OK) when the future
 * has already settled.
 */
POWPOW_API powpow_status_t powpow_future_complete_void_threadsafe(
  powpow_future_t *fut);

POWPOW_API powpow_status_t powpow_future_complete_int64_threadsafe(
  powpow_future_t *fut,
  int64_t value);

POWPOW_API powpow_status_t powpow_future_complete_buffer_threadsafe(
  powpow_future_t *fut,
  const uint8_t *data,
  size_t len);

POWPOW_API powpow_status_t powpow_future_fail_threadsafe(
  powpow_future_t *fut,
  const char *message);

/* ------------------------------------------------------------------ */
/* Blocking wait and payload reads                                     */
/* ------------------------------------------------------------------ */

/*
 * Block the calling thread driving `loop` (NULL = this thread's
 * default loop) until `fut` settles, then return POWPOW_OK whether
 * it succeeded, failed, or was cancelled (ask the state/error
 * accessors for the outcome). Returns POWPOW_ERR_NOT_RUNNING when
 * the loop stopped or closed before settlement, and
 * POWPOW_ERR_INVALID_ARG when `loop` is not the loop the future is
 * bound to.
 *
 * This call drives the loop itself: never call it from inside a
 * loop callback, and not while another thread is running the same
 * loop with powpow_loop_run().
 */
POWPOW_API powpow_status_t powpow_future_wait(powpow_loop_t *loop,
                                              powpow_future_t *fut);

/*
 * Read the int64 payload of a succeeded INT64 future. Error
 * mapping is described in the header introduction.
 */
POWPOW_API powpow_status_t powpow_future_read_int64(
  powpow_future_t *fut,
  int64_t *out_value);

/*
 * Read the payload of a succeeded BUFFER future as an owned
 * powpow_buffer_t copy (release with powpow_buffer_free()). The
 * output is zeroed first, so it is safe to free after a failure.
 */
POWPOW_API powpow_status_t powpow_future_read_buffer(
  powpow_future_t *fut,
  powpow_buffer_t *out_buffer);

/* Number of entries in a succeeded HOSTS future. */
POWPOW_API powpow_status_t powpow_future_hosts_count(
  powpow_future_t *fut,
  int64_t *out_count);

/*
 * The `index`-th IP literal of a succeeded HOSTS future as a
 * borrowed view into future storage, valid until the future is
 * destroyed and not NUL terminated.
 */
POWPOW_API powpow_status_t powpow_future_hosts_at(
  powpow_future_t *fut,
  int64_t index,
  powpow_string_t *out_host);

/* ------------------------------------------------------------------ */
/* Combinators                                                         */
/* ------------------------------------------------------------------ */

/*
 * A future that settles like `fut`, unless `timeout_ms` elapses
 * first: then the new future fails with TIMEOUT and `fut` is
 * cancelled. `timeout_ms` < 0 waits indefinitely. `loop` (NULL =
 * default) must be the loop `fut` is bound to. On success
 * *out_future owns the new future (same kind as `fut`); the input
 * future stays owned by the caller.
 */
POWPOW_API powpow_status_t powpow_future_with_timeout(
  powpow_future_t *fut,
  int64_t timeout_ms,
  powpow_loop_t *loop,
  powpow_future_t **out_future);

/*
 * A future that settles like whichever of `futs[0..count)` settles
 * first (value or error); all losers are cancelled. Every input
 * must share one kind and the loop given in `loop` (NULL =
 * default), otherwise POWPOW_ERR_INVALID_ARG. `count` must be at
 * least 1. On success *out_future owns the winning future (same
 * kind and payload as the winner); inputs stay caller-owned.
 */
POWPOW_API powpow_status_t powpow_future_race(
  powpow_future_t **futs,
  size_t count,
  powpow_loop_t *loop,
  powpow_future_t **out_future);

/*
 * A void barrier over `futs[0..count)` (mixed kinds allowed): it
 * succeeds when every input succeeds. On the first input failure
 * or cancellation the barrier fails with that error (error_kind
 * preserved) and every unfinished input is cancelled. `count` may
 * be 0, producing an immediately-succeeded future. On success
 * *out_future owns the barrier; inputs stay caller-owned. Read
 * input payloads from the inputs after the barrier settles.
 */
POWPOW_API powpow_status_t powpow_future_gather(
  powpow_future_t **futs,
  size_t count,
  powpow_loop_t *loop,
  powpow_future_t **out_future);

/* ------------------------------------------------------------------ */
/* Default loop management                                             */
/* ------------------------------------------------------------------ */

/*
 * The calling thread's default loop, created on first use. This is
 * the loop every NULL loop argument on this thread resolves to.
 *
 * The returned handle is owned by libpowpow: do NOT pass it to
 * powpow_loop_destroy() (that call rejects it). Use
 * powpow_asyncio_close_default_loop() to tear it down.
 */
POWPOW_API powpow_status_t powpow_asyncio_default_loop(
  powpow_loop_t **out_loop);

/*
 * Make `loop` (borrowed; may be NULL) this thread's default loop,
 * wiring future continuations into it. NULL clears the default;
 * the next powpow_asyncio_default_loop() (or NULL-loop call)
 * creates a fresh one. Closing a loop that is still set as the
 * default is the caller's responsibility, as in the Nim API.
 */
POWPOW_API powpow_status_t powpow_asyncio_set_default_loop(
  powpow_loop_t *loop);

/*
 * Close this thread's default loop (whatever loop is currently set
 * as default, including a borrowed user loop) and clear it. Safe
 * when no default exists. Futures bound to the closed loop will
 * never settle.
 */
POWPOW_API powpow_status_t powpow_asyncio_close_default_loop(void);

/* ------------------------------------------------------------------ */
/* Sleep                                                               */
/* ------------------------------------------------------------------ */

/*
 * A void future that succeeds after `ms` milliseconds on `loop`
 * (NULL = default) without blocking it. `ms` <= 0 yields once:
 * completion is queued behind already-deferred work, like a
 * macrotask yield. The timer is registered on the loop thread even
 * when called from another thread.
 */
POWPOW_API powpow_status_t powpow_asyncio_sleep(
  powpow_loop_t *loop,
  int64_t ms,
  powpow_future_t **out_future);

/* ------------------------------------------------------------------ */
/* Async synchronization primitives                                    */
/*                                                                     */
/* Single-loop affinity: create each primitive with its loop (NULL  */
/* = the calling thread's default loop at creation) and only use   */
/* it from that loop's thread, mirroring the Nim primitives.       */
/* ------------------------------------------------------------------ */

typedef struct powpow_async_lock powpow_async_lock_t;
typedef struct powpow_async_event powpow_async_event_t;
typedef struct powpow_async_semaphore powpow_async_semaphore_t;
typedef struct powpow_async_queue_bytes powpow_async_queue_bytes_t;

/* Create an unlocked async lock on `loop`. */
POWPOW_API powpow_status_t powpow_async_lock_create(
  powpow_loop_t *loop,
  powpow_async_lock_t **out_lock);

/* Destroy a lock handle. NULL-safe. Outstanding acquire futures are
 * detached (their callbacks will not fire), not cancelled. */
POWPOW_API powpow_status_t powpow_async_lock_destroy(
  powpow_async_lock_t *lock);

/* 1 when the lock is held. */
POWPOW_API powpow_status_t powpow_async_lock_is_locked(
  powpow_async_lock_t *lock,
  int32_t *out_locked);

/* Non-blocking acquire: *out_acquired is 1 when the lock was taken. */
POWPOW_API powpow_status_t powpow_async_lock_try_acquire(
  powpow_async_lock_t *lock,
  int32_t *out_acquired);

/*
 * A void future that succeeds once the lock is acquired (in FIFO
 * waiter order). The lock stays held until powpow_async_lock_release().
 */
POWPOW_API powpow_status_t powpow_async_lock_acquire(
  powpow_async_lock_t *lock,
  powpow_future_t **out_future);

/* Release the lock, handing it to the next waiter if any. Releasing
 * an unlocked lock returns POWPOW_ERR_INVALID_ARG. */
POWPOW_API powpow_status_t powpow_async_lock_release(
  powpow_async_lock_t *lock);

/* Create an async event on `loop`, initially set when
 * `initially_set` is non-zero. */
POWPOW_API powpow_status_t powpow_async_event_create(
  powpow_loop_t *loop,
  int32_t initially_set,
  powpow_async_event_t **out_event);

/* Destroy an event handle. NULL-safe. */
POWPOW_API powpow_status_t powpow_async_event_destroy(
  powpow_async_event_t *event);

/* 1 when the event is set. */
POWPOW_API powpow_status_t powpow_async_event_is_set(
  powpow_async_event_t *event,
  int32_t *out_is_set);

/* Set the event, completing all current waiters. */
POWPOW_API powpow_status_t powpow_async_event_set(
  powpow_async_event_t *event);

/* Clear the event; later waits block again until the next set. */
POWPOW_API powpow_status_t powpow_async_event_clear(
  powpow_async_event_t *event);

/* A void future that succeeds once the event is set (immediately
 * queued when already set). */
POWPOW_API powpow_status_t powpow_async_event_wait(
  powpow_async_event_t *event,
  powpow_future_t **out_future);

/* Create a counting semaphore with `value` permits (>= 0). */
POWPOW_API powpow_status_t powpow_async_semaphore_create(
  powpow_loop_t *loop,
  int64_t value,
  powpow_async_semaphore_t **out_semaphore);

/* Destroy a semaphore handle. NULL-safe. */
POWPOW_API powpow_status_t powpow_async_semaphore_destroy(
  powpow_async_semaphore_t *semaphore);

/* A void future that succeeds once a permit is acquired (FIFO). */
POWPOW_API powpow_status_t powpow_async_semaphore_acquire(
  powpow_async_semaphore_t *semaphore,
  powpow_future_t **out_future);

/* Return one permit, waking the next waiter if any. */
POWPOW_API powpow_status_t powpow_async_semaphore_release(
  powpow_async_semaphore_t *semaphore);

/*
 * Create a FIFO byte-queue on `loop`. `max_size` <= 0 means
 * unbounded; otherwise put() futures wait while the queue holds
 * `max_size` items. Items are byte strings copied at put time.
 */
POWPOW_API powpow_status_t powpow_async_queue_bytes_create(
  powpow_loop_t *loop,
  int64_t max_size,
  powpow_async_queue_bytes_t **out_queue);

/* Destroy a queue handle. NULL-safe. Queued items are dropped and
 * outstanding get/put callbacks are detached. */
POWPOW_API powpow_status_t powpow_async_queue_bytes_destroy(
  powpow_async_queue_bytes_t *queue);

/* Current item count / emptiness / fullness (full requires a bound). */
POWPOW_API powpow_status_t powpow_async_queue_bytes_len(
  powpow_async_queue_bytes_t *queue,
  int64_t *out_len);
POWPOW_API powpow_status_t powpow_async_queue_bytes_is_empty(
  powpow_async_queue_bytes_t *queue,
  int32_t *out_empty);
POWPOW_API powpow_status_t powpow_async_queue_bytes_is_full(
  powpow_async_queue_bytes_t *queue,
  int32_t *out_full);

/*
 * Non-blocking put of a copy of `data`/`len`. *out_put is 1 when
 * the item was queued, 0 when the bounded queue is full.
 */
POWPOW_API powpow_status_t powpow_async_queue_bytes_try_put(
  powpow_async_queue_bytes_t *queue,
  const uint8_t *data,
  size_t len,
  int32_t *out_put);

/* A void future that succeeds once the item has been queued,
 * waiting while a bounded queue is full. */
POWPOW_API powpow_status_t powpow_async_queue_bytes_put(
  powpow_async_queue_bytes_t *queue,
  const uint8_t *data,
  size_t len,
  powpow_future_t **out_future);

/*
 * Non-blocking get. On success *out_got is 1 and *out_buffer holds
 * an owned copy of the head item (release it with
 * powpow_buffer_free()); when the queue is empty *out_got is 0 and
 * *out_buffer is zeroed.
 */
POWPOW_API powpow_status_t powpow_async_queue_bytes_try_get(
  powpow_async_queue_bytes_t *queue,
  powpow_buffer_t *out_buffer,
  int32_t *out_got);

/* A buffer future that succeeds with the head item once one is
 * available (FIFO). */
POWPOW_API powpow_status_t powpow_async_queue_bytes_get(
  powpow_async_queue_bytes_t *queue,
  powpow_future_t **out_future);

/* ------------------------------------------------------------------ */
/* Async file I/O (threadpool-backed)                                  */
/* ------------------------------------------------------------------ */

/*
 * Read a whole file without blocking `loop` (NULL = default); the
 * work runs on `pool` (from powpow/threadpool.h, required) and the
 * buffer future settles on the loop thread. I/O failures settle
 * the future as IO; a shut-down pool fails it as well.
 */
POWPOW_API powpow_status_t powpow_asyncio_read_file(
  powpow_loop_t *loop,
  powpow_threadpool_t *pool,
  const char *path,
  powpow_future_t **out_future);

/*
 * Read up to `count` bytes starting at `offset` (pread semantics:
 * no shared file position), fewer at EOF.
 */
POWPOW_API powpow_status_t powpow_asyncio_read_range(
  powpow_loop_t *loop,
  powpow_threadpool_t *pool,
  const char *path,
  int64_t offset,
  int64_t count,
  powpow_future_t **out_future);

/*
 * Write all of `data`/`len` (copied at call time), truncating by
 * default or appending when `append_mode` is non-zero. The int64
 * future settles with the byte count written.
 */
POWPOW_API powpow_status_t powpow_asyncio_write_file(
  powpow_loop_t *loop,
  powpow_threadpool_t *pool,
  const char *path,
  const uint8_t *data,
  size_t len,
  int32_t append_mode,
  powpow_future_t **out_future);

/* Write `data` at `offset` (pwrite semantics, creating the file if
 * needed). The int64 future settles with the byte count written. */
POWPOW_API powpow_status_t powpow_asyncio_write_range(
  powpow_loop_t *loop,
  powpow_threadpool_t *pool,
  const char *path,
  const uint8_t *data,
  size_t len,
  int64_t offset,
  powpow_future_t **out_future);

/* ------------------------------------------------------------------ */
/* Async DNS                                                           */
/* ------------------------------------------------------------------ */

/*
 * Resolve `address` to numeric IP literals on `loop` (NULL =
 * default) without blocking it; the HOSTS future settles with the
 * address list (read via powpow_future_hosts_count/at) or fails
 * with IO. `port` is only used for resolution and must be in
 * 1..65535. Numeric literals and /etc/hosts hits settle without
 * DNS I/O.
 */
POWPOW_API powpow_status_t powpow_asyncio_resolve_host(
  powpow_loop_t *loop,
  const char *address,
  int32_t port,
  powpow_future_t **out_future);

#if defined(__cplusplus)
}
#endif

#endif /* POWPOW_ASYNCIO_H */
