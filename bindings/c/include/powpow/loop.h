/*
 * powpow/loop.h - the event loop: I/O watching, timers and posted calls.
 *
 * The loop is powpow's core reactor. It multiplexes readiness events from
 * the operating system (epoll on Linux, kqueue on macOS/BSD, IOCP on
 * Windows, an opt-in io_uring backend on Linux), a hierarchical timer
 * wheel, and queues of callbacks that other subsystems drive. Everything
 * else in libpowpow (HTTP serving today, more modules later) runs on a loop
 * created here.
 *
 * Threading model (the short version):
 *
 *   - One thread runs the loop by calling powpow_loop_run() (or
 *     powpow_loop_run_once() in a hand-rolled driver). All loop callbacks
 *     fire on that thread.
 *   - powpow_loop_stop() and powpow_loop_post() are safe to call from any
 *     thread. That pair is how a host program (signal handler, UI thread,
 *     Rust/Go worker, ...) talks to a running loop.
 *   - Everything else (timers, defer, fd watching, creating servers on the
 *     loop) must be called either before the loop starts, on the loop thread,
 *     or after powpow_loop_run() has returned.
 *   - A loop handle is destroyed with powpow_loop_destroy() after its run
 *     thread has been joined. Destroying also closes every fd the loop is
 *     still watching, mirroring the Nim powpow loop close semantics.
 *
 * Include this header after powpow/core.h (powpow.h includes both).
 */

#ifndef POWPOW_LOOP_H
#define POWPOW_LOOP_H

#include <stddef.h>
#include <stdint.h>

#include "core.h"

#if defined(__cplusplus)
extern "C" {
#endif

typedef struct powpow_loop powpow_loop_t;

/* A socket/file descriptor as used by powpow_loop_watch_fd(). */
typedef int32_t powpow_fd_t;

/*
 * Creation options for powpow_loop_create().
 *
 * Always initialise with powpow_loop_options_init() before touching fields:
 * the first field, struct_size, records how large the struct was when the
 * library code was compiled, so newer fields can be appended later without
 * breaking older callers. Pass NULL instead of a struct to get the defaults.
 */
typedef struct powpow_loop_options {
  uint32_t struct_size; /* set by powpow_loop_options_init(), do not edit */
  uint32_t entries;     /* initial backend capacity (default 4096); on the
                           io_uring backend this is the ring size */
} powpow_loop_options_t;

/* Fill `opts` with the defaults described above. */
POWPOW_API powpow_status_t powpow_loop_options_init(powpow_loop_options_t *opts);

/*
 * Create a new event loop. `options` may be NULL for the defaults.
 * On success *out_loop owns the new handle; release it with
 * powpow_loop_destroy().
 */
POWPOW_API powpow_status_t powpow_loop_create(const powpow_loop_options_t *options,
                                              powpow_loop_t **out_loop);

/*
 * Destroy a loop created by powpow_loop_create().
 *
 * NULL is accepted and does nothing. Call this only after the thread that
 * ran the loop has stopped and been joined, and after every server or other
 * object bound to the loop has been destroyed. Library-internal cleanup
 * callbacks run, watched fds are closed, and all loop memory is released.
 */
POWPOW_API powpow_status_t powpow_loop_destroy(powpow_loop_t *loop);

/*
 * Run the loop until powpow_loop_stop() is called. Blocks the calling
 * thread; this thread becomes "the loop thread" for every callback.
 */
POWPOW_API powpow_status_t powpow_loop_run(powpow_loop_t *loop);

/*
 * Run one poll iteration: service ready I/O, due timers and queued calls,
 * then return. `timeout_ms` bounds how long the iteration may block waiting
 * for events; pass -1 to wait until something happens, 0 to poll without
 * blocking (the mode a host with its own driver, e.g. an async runtime,
 * usually wants).
 */
POWPOW_API powpow_status_t powpow_loop_run_once(powpow_loop_t *loop,
                                                int32_t timeout_ms);

/*
 * Ask a running loop to stop. Thread-safe and NULL-safe: this is the one
 * lifecycle call a signal handler thread or a UI thread should use.
 * powpow_loop_run() returns promptly after the current iteration.
 */
POWPOW_API powpow_status_t powpow_loop_stop(powpow_loop_t *loop);

/* 1 while a thread is inside powpow_loop_run()/powpow_loop_run_once(), else 0. */
POWPOW_API int32_t powpow_loop_is_running(const powpow_loop_t *loop);

/*
 * Callback invoked on the loop thread with the exact userdata pointer that
 * was registered. The pointer is borrowed: keep the pointee alive until the
 * callback has fired or the registration has been cancelled.
 */
typedef void (*powpow_loop_callback)(void *userdata);

/*
 * Queue `cb` to run on the loop thread before the next poll iteration.
 * Loop thread only (or before the loop starts). Prefer powpow_loop_post()
 * when calling from another thread.
 */
POWPOW_API powpow_status_t powpow_loop_defer(powpow_loop_t *loop,
                                             powpow_loop_callback cb,
                                             void *userdata);

/*
 * Queue `cb` to run on the loop thread at the next poll iteration.
 * Safe to call from any thread, including before the loop starts.
 * `userdata` must stay valid until `cb` runs; the callback owns releasing it.
 */
POWPOW_API powpow_status_t powpow_loop_post(powpow_loop_t *loop,
                                            powpow_loop_callback cb,
                                            void *userdata);

/* Non-zero timer handle value used to mean "no timer". Ids start at 1. */
#define POWPOW_INVALID_TIMER_ID ((uint64_t)0)

/* Timer callback: `userdata` is the registered pointer, `timer_id` the id. */
typedef void (*powpow_timer_callback)(void *userdata, uint64_t timer_id);

/*
 * Fire `cb` once after `delay_ms` milliseconds.
 * Loop thread only (or before the loop starts, or after it stopped).
 * On success *out_timer_id receives the id for cancel/pause/resume.
 */
POWPOW_API powpow_status_t powpow_loop_add_timer(powpow_loop_t *loop,
                                                 uint64_t delay_ms,
                                                 powpow_timer_callback cb,
                                                 void *userdata,
                                                 uint64_t *out_timer_id);

/*
 * Fire `cb` every `interval_ms` milliseconds (must be greater than 0) until
 * cancelled. Same threading rules as powpow_loop_add_timer().
 */
POWPOW_API powpow_status_t powpow_loop_add_interval(powpow_loop_t *loop,
                                                    uint64_t interval_ms,
                                                    powpow_timer_callback cb,
                                                    void *userdata,
                                                    uint64_t *out_timer_id);

/* Cancel a timer. Idempotent for unknown ids. Loop thread only. */
POWPOW_API powpow_status_t powpow_loop_cancel_timer(powpow_loop_t *loop,
                                                    uint64_t timer_id);

/* Pause a timer; it resumes from the resume moment, not the old schedule. */
POWPOW_API powpow_status_t powpow_loop_pause_timer(powpow_loop_t *loop,
                                                   uint64_t timer_id);

/* Resume a paused timer (it fires after its delay/interval from now). */
POWPOW_API powpow_status_t powpow_loop_resume_timer(powpow_loop_t *loop,
                                                    uint64_t timer_id);

/* Readiness bits passed to and reported by the fd watcher. */
typedef enum powpow_event_flags {
  POWPOW_EV_READ = 1u << 0,
  POWPOW_EV_WRITE = 1u << 1,
  POWPOW_EV_ERROR = 1u << 2,
  POWPOW_EV_HUP = 1u << 3
} powpow_event_flags_t;

/* Fd callback: `events` is a powpow_event_flags_t bitmask. */
typedef void (*powpow_fd_callback)(void *userdata, powpow_fd_t fd,
                                   uint32_t events);

/*
 * Watch `fd` for the `events` readiness bits and invoke `cb` on the loop
 * thread. Registering the same fd again replaces the previous watcher.
 *
 * The descriptor must be non-blocking and owned by the caller: libpowpow
 * never reads or writes it directly, it only reports readiness, and it
 * closes the fd when the loop is destroyed. On Windows the descriptor is a
 * SOCKET; values that do not fit the documented range (negative, or
 * 1 MiB and up, which powpow's watcher table cannot index) are rejected.
 * Regular files are rejected by epoll on Linux and keep the watcher dormant
 * (no events, no error) on the other backends, matching the Nim library.
 *
 * Loop thread only (or before the loop starts).
 */
POWPOW_API powpow_status_t powpow_loop_watch_fd(powpow_loop_t *loop,
                                                powpow_fd_t fd,
                                                uint32_t events,
                                                int32_t edge_triggered,
                                                powpow_fd_callback cb,
                                                void *userdata);

/* Stop watching `fd`. Harmless when the fd is not watched. Loop thread only. */
POWPOW_API powpow_status_t powpow_loop_unwatch_fd(powpow_loop_t *loop,
                                                  powpow_fd_t fd);

#if defined(__cplusplus)
}
#endif

#endif /* POWPOW_LOOP_H */
