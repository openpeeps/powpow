/*
 * asyncio_sleep.c - futures, timeouts, racing, and threadsafe completion.
 *
 * Demonstrates, through the libpowpow C ABI (powpow/asyncio.h):
 *   - powpow_asyncio_sleep() on the thread's default loop (NULL loop)
 *     driven by powpow_future_wait()
 *   - powpow_future_with_timeout(): a pending int64 future times out,
 *     the input is cancelled, and error_kind reports TIMEOUT
 *   - powpow_future_race(): the fast sleep wins, the loser is cancelled
 *   - powpow_future_gather(): a barrier over several sleeps
 *   - callbacks on an already-settled future (queued to the loop)
 *   - powpow_future_complete_int64_threadsafe() from a worker thread
 *     while the main thread drives the loop with powpow_future_wait()
 *
 * Build (dynamic, from the repository root after building the library;
 * POSIX only, because of the pthread demo):
 *
 *   cc -std=c11 -Wall -Wextra -I bindings/c/include \
 *      bindings/c/examples/asyncio_sleep.c -L dist/lib -lpowpow \
 *      -Wl,-rpath,$PWD/dist/lib -lpthread -o /tmp/powpow_asyncio_sleep
 *
 * (Static: add -DPOWPOW_STATIC and link dist/lib/libpowpow.a plus the
 * platform libraries listed in bindings/README.md.)
 *
 * Run:
 *
 *   /tmp/powpow_asyncio_sleep
 */

/* POSIX declarations (clock_gettime, usleep, pthreads) must survive
 * -std=c11 on glibc. */
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE 1

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "powpow.h"

static int64_t mono_ms(void)
{
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void die(const char *what, powpow_status_t status)
{
  fprintf(stderr, "%s failed (%d): %s\n", what, (int)status,
          powpow_last_error());
  exit(1);
}

static void expect_ok(powpow_status_t status, const char *what)
{
  if (status != POWPOW_OK) {
    die(what, status);
  }
}

static powpow_future_state_t state_of(powpow_future_t *fut)
{
  powpow_future_state_t state = POWPOW_FUTURE_PENDING;
  expect_ok(powpow_future_state(fut, &state), "powpow_future_state");
  return state;
}

/* Callback demo on an already-settled buffer future. */
typedef struct buffer_cb_ctx {
  int fired;
  char payload[64];
} buffer_cb_ctx_t;

static void on_buffer_ready(powpow_future_t *fut, void *userdata)
{
  buffer_cb_ctx_t *ctx = (buffer_cb_ctx_t *)userdata;
  powpow_buffer_t buf;
  memset(&buf, 0, sizeof buf);
  if (powpow_future_read_buffer(fut, &buf) == POWPOW_OK) {
    size_t n = buf.len < sizeof ctx->payload - 1 ? buf.len
                                                   : sizeof ctx->payload - 1;
    memcpy(ctx->payload, buf.data, n);
    ctx->payload[n] = '\0';
  }
  powpow_buffer_free(&buf);
  ctx->fired = 1;
}

/* Worker-thread demo: completes an int64 future from off the loop. */
static void *worker_main(void *arg)
{
  powpow_future_t *fut = (powpow_future_t *)arg;
  /* Foreign threads init the runtime TLS once before any libpowpow call. */
  powpow_thread_init();
  usleep(30 * 1000);
  powpow_future_complete_int64_threadsafe(fut, 42);
  return NULL;
}

int main(void)
{
  /* --- sleep on the default loop, driven by wait --- */
  powpow_future_t *sleep_fut = NULL;
  int64_t t0 = mono_ms();
  expect_ok(powpow_asyncio_sleep(NULL, 120, &sleep_fut),
            "powpow_asyncio_sleep");
  expect_ok(powpow_future_wait(NULL, sleep_fut), "powpow_future_wait(sleep)");
  int64_t elapsed = mono_ms() - t0;
  printf("sleep(120) settled after ~%lld ms, state=%d\n",
         (long long)elapsed, (int)state_of(sleep_fut));
  if (state_of(sleep_fut) != POWPOW_FUTURE_SUCCEEDED || elapsed < 100) {
    fprintf(stderr, "sleep demo failed\n");
    return 1;
  }
  powpow_future_destroy(sleep_fut);

  /* --- with_timeout: pending int64 future, deadline wins --- */
  powpow_future_t *pending = NULL;
  powpow_future_t *timed = NULL;
  expect_ok(powpow_future_create(NULL, POWPOW_FUTURE_KIND_INT64, &pending),
            "powpow_future_create");
  expect_ok(powpow_future_with_timeout(pending, 60, NULL, &timed),
            "powpow_future_with_timeout");
  expect_ok(powpow_future_wait(NULL, timed), "powpow_future_wait(timed)");
  powpow_future_error_kind_t err_kind = POWPOW_FUTURE_ERROR_NONE;
  powpow_future_error_kind(timed, &err_kind);
  powpow_string_t err_msg = {0};
  powpow_future_error_message(timed, &err_msg);
  printf("with_timeout(60ms) on pending future: state=%d error_kind=%d (%.*s), "
         "input state=%d\n",
         (int)state_of(timed), (int)err_kind, (int)err_msg.len,
         err_msg.data ? err_msg.data : "", (int)state_of(pending));
  if (state_of(timed) != POWPOW_FUTURE_FAILED ||
      err_kind != POWPOW_FUTURE_ERROR_TIMEOUT ||
      state_of(pending) != POWPOW_FUTURE_CANCELLED) {
    fprintf(stderr, "timeout demo failed\n");
    return 1;
  }
  powpow_future_destroy(timed);
  powpow_future_destroy(pending);

  /* --- race: fast sleep wins, slow sleep is cancelled --- */
  powpow_future_t *fast = NULL;
  powpow_future_t *slow = NULL;
  powpow_future_t *winner = NULL;
  expect_ok(powpow_asyncio_sleep(NULL, 30, &fast), "sleep fast");
  expect_ok(powpow_asyncio_sleep(NULL, 500, &slow), "sleep slow");
  powpow_future_t *racers[2] = {fast, slow};
  expect_ok(powpow_future_race(racers, 2, NULL, &winner), "powpow_future_race");
  t0 = mono_ms();
  expect_ok(powpow_future_wait(NULL, winner), "powpow_future_wait(winner)");
  elapsed = mono_ms() - t0;
  printf("race settled after ~%lld ms winner-state=%d slow-state=%d\n",
         (long long)elapsed, (int)state_of(winner), (int)state_of(slow));
  if (state_of(winner) != POWPOW_FUTURE_SUCCEEDED || elapsed >= 300) {
    fprintf(stderr, "race demo failed\n");
    return 1;
  }
  powpow_future_destroy(winner);
  powpow_future_destroy(fast);
  powpow_future_destroy(slow);

  /* --- gather: barrier over three sleeps --- */
  powpow_future_t *g1 = NULL;
  powpow_future_t *g2 = NULL;
  powpow_future_t *g3 = NULL;
  powpow_future_t *barrier = NULL;
  expect_ok(powpow_asyncio_sleep(NULL, 10, &g1), "gather sleep 1");
  expect_ok(powpow_asyncio_sleep(NULL, 20, &g2), "gather sleep 2");
  expect_ok(powpow_asyncio_sleep(NULL, 30, &g3), "gather sleep 3");
  powpow_future_t *group[3] = {g1, g2, g3};
  expect_ok(powpow_future_gather(group, 3, NULL, &barrier),
            "powpow_future_gather");
  expect_ok(powpow_future_wait(NULL, barrier), "powpow_future_wait(barrier)");
  printf("gather state=%d\n", (int)state_of(barrier));
  if (state_of(barrier) != POWPOW_FUTURE_SUCCEEDED) {
    fprintf(stderr, "gather demo failed\n");
    return 1;
  }
  powpow_future_destroy(barrier);
  powpow_future_destroy(g1);
  powpow_future_destroy(g2);
  powpow_future_destroy(g3);

  /* --- callback on an already-settled future (queued to the loop) --- */
  buffer_cb_ctx_t cb_ctx;
  memset(&cb_ctx, 0, sizeof cb_ctx);
  powpow_future_t *ready = NULL;
  expect_ok(powpow_future_ready_buffer(
              NULL, (const uint8_t *)"cb-data", 7, &ready),
            "powpow_future_ready_buffer");
  expect_ok(powpow_future_add_callback(ready, on_buffer_ready, &cb_ctx),
            "powpow_future_add_callback");
  powpow_future_t *tick = NULL;
  expect_ok(powpow_asyncio_sleep(NULL, 5, &tick), "callback tick sleep");
  expect_ok(powpow_future_wait(NULL, tick), "wait tick");
  printf("callback fired=%d payload=%s\n", cb_ctx.fired, cb_ctx.payload);
  if (!cb_ctx.fired || strcmp(cb_ctx.payload, "cb-data") != 0) {
    fprintf(stderr, "callback demo failed\n");
    return 1;
  }
  powpow_future_destroy(tick);
  powpow_future_destroy(ready);

  /* --- threadsafe completion from a worker thread --- */
  powpow_future_t *from_worker = NULL;
  expect_ok(powpow_future_create(NULL, POWPOW_FUTURE_KIND_INT64, &from_worker),
            "create worker future");
  pthread_t worker;
  if (pthread_create(&worker, NULL, worker_main, from_worker) != 0) {
    fprintf(stderr, "pthread_create failed\n");
    return 1;
  }
  expect_ok(powpow_future_wait(NULL, from_worker), "wait worker future");
  pthread_join(worker, NULL);
  int64_t value = 0;
  expect_ok(powpow_future_read_int64(from_worker, &value), "read worker value");
  printf("worker-thread completion value=%lld\n", (long long)value);
  if (value != 42) {
    fprintf(stderr, "threadsafe demo failed\n");
    return 1;
  }
  powpow_future_destroy(from_worker);

  expect_ok(powpow_asyncio_close_default_loop(), "close default loop");
  printf("ASYNCIO_SLEEP_OK\n");
  return 0;
}
