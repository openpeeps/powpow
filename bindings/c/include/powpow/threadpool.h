/*
 * powpow/threadpool.h - a worker pool that never blocks your event loop.
 *
 * The pool owns N persistent worker threads plus a private dispatch thread
 * running its own event loop. Jobs run on workers (any thread, blocking is
 * fine there); results are delivered by the done callback on the dispatch
 * thread, serialized in completion order. Submit, cancel, and destroy are
 * thread-safe and may be called from any thread, including callbacks.
 *
 * Ownership: the job userdata pointer is borrowed until the job function
 * returns; whatever the job returns becomes the result pointer and its
 * ownership transfers to the done callback, which must release it. If the
 * job is cancelled before it starts, neither callback fires and the
 * userdata stays yours (the job never ran).
 */

#ifndef POWPOW_THREADPOOL_H
#define POWPOW_THREADPOOL_H

#include <stddef.h>
#include <stdint.h>

#include "core.h"

#if defined(__cplusplus)
extern "C" {
#endif

typedef struct powpow_threadpool powpow_threadpool_t;

/* Job lanes: workers always drain high before normal before low, FIFO within. */
typedef enum powpow_job_priority {
  POWPOW_JOB_LOW = 0,
  POWPOW_JOB_NORMAL = 1,
  POWPOW_JOB_HIGH = 2
} powpow_job_priority_t;

/*
 * The job itself, run on a worker thread. `userdata` is the exact pointer
 * passed to powpow_threadpool_submit. Return a pointer to hand to the done
 * callback (ownership transfers), or NULL for no result payload.
 */
typedef void *(*powpow_threadpool_job_fn)(void *userdata);

/*
 * Result delivery, on the pool's dispatch thread. `result` is whatever the
 * job returned; the callback owns releasing it. `userdata` is the same
 * pointer that was passed to submit (and to the job).
 */
typedef void (*powpow_threadpool_done_callback)(void *result, void *userdata);

/*
 * Job raised / failed. Reserved for parity with the Nim API: C job
 * functions cannot raise Nim exceptions, so this fires only for internal
 * failures. `message` is a borrowed view valid during the call.
 */
typedef void (*powpow_threadpool_error_callback)(const powpow_string_t *message,
                                                  void *userdata);

/*
 * Create a pool with `size` worker threads (must be >= 1). Returns
 * immediately; workers idle until the first job. On success *out_pool owns
 * the handle; release it with powpow_threadpool_destroy().
 */
POWPOW_API powpow_status_t powpow_threadpool_create(
  int32_t size,
  powpow_threadpool_t **out_pool);

/*
 * Queue a job. `job` (required) runs on a worker thread; `on_done` /
 * `on_error` may be NULL. Returns POWPOW_OK and, when `out_handle` is
 * non-NULL, the job handle for powpow_threadpool_cancel. After destroy or
 * shutdown began, the job is rejected: returns POWPOW_ERR_CLOSED and
 * neither callback fires.
 */
POWPOW_API powpow_status_t powpow_threadpool_submit(
  powpow_threadpool_t *pool,
  powpow_threadpool_job_fn job,
  void *userdata,
  powpow_threadpool_done_callback on_done,
  powpow_threadpool_error_callback on_error,
  int32_t priority,
  uint64_t *out_handle);

/*
 * Cancel a still-queued job by handle. Returns POWPOW_OK with
 * *out_cancelled set to 1 when a queued job was removed (neither callback
 * will fire), or 0 when the job was already running/done, the handle is
 * invalid, or the pool is shutting down. `out_cancelled` may be NULL.
 */
POWPOW_API powpow_status_t powpow_threadpool_cancel(
  powpow_threadpool_t *pool,
  uint64_t handle,
  int32_t *out_cancelled);

/*
 * Graceful shutdown without freeing the handle: stops accepting work, lets
 * workers drain the queue (queued jobs still run and deliver), then joins
 * all threads. Blocks until teardown completes. Idempotent.
 */
POWPOW_API powpow_status_t powpow_threadpool_close(powpow_threadpool_t *pool);

/*
 * Immediate shutdown without freeing the handle: queued-but-unstarted jobs
 * are discarded (their callbacks never fire), in-flight jobs finish and
 * deliver. Blocks until all threads are joined. Idempotent.
 */
POWPOW_API powpow_status_t powpow_threadpool_shutdown(powpow_threadpool_t *pool);

/*
 * Destroy a pool handle: graceful close (see above) if still running, then
 * free the handle. NULL is accepted and does nothing. Blocks until the
 * pool has drained and its threads have been joined.
 */
POWPOW_API powpow_status_t powpow_threadpool_destroy(powpow_threadpool_t *pool);

#if defined(__cplusplus)
}
#endif

#endif /* POWPOW_THREADPOOL_H */
