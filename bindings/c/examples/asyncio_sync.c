/*
 * asyncio_sync.c - locks, semaphores, events, and queues over futures.
 *
 * The C counterpart of the sync primitives in powpow/asyncio/sync.nim:
 *   - AsyncLock: try_acquire, awaitable acquire, release hand-off
 *   - AsyncSemaphore: permit acquire futures
 *   - AsyncEvent + AsyncQueue[bytes]: a producer deferred on the loop
 *     puts an item and sets the event; the consumer callback chain
 *     (event wait -> queue get) completes the anchor future that
 *     powpow_future_wait() is driving the default loop for.
 *
 * Build (dynamic, from the repository root after building the library):
 *
 *   cc -std=c11 -Wall -Wextra -I bindings/c/include \
 *      bindings/c/examples/asyncio_sync.c -L dist/lib -lpowpow \
 *      -Wl,-rpath,$PWD/dist/lib -o /tmp/powpow_asyncio_sync
 *
 * (Static: add -DPOWPOW_STATIC and link dist/lib/libpowpow.a plus the
 * platform libraries listed in bindings/README.md.)
 *
 * Run:
 *
 *   /tmp/powpow_asyncio_sync
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "powpow.h"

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

typedef struct app {
  powpow_async_queue_bytes_t *queue;
  powpow_async_event_t *event;
  powpow_future_t *done;
  powpow_future_t *get_fut;
  char message[128];
  int received;
} app_t;

static void on_queue_item(powpow_future_t *fut, void *userdata)
{
  app_t *app = (app_t *)userdata;
  powpow_buffer_t buf;
  memset(&buf, 0, sizeof buf);
  if (powpow_future_read_buffer(fut, &buf) == POWPOW_OK) {
    size_t n = buf.len < sizeof app->message - 1 ? buf.len
                                                  : sizeof app->message - 1;
    memcpy(app->message, buf.data, n);
    app->message[n] = '\0';
    app->received = 1;
  }
  powpow_buffer_free(&buf);
  powpow_future_complete_void(app->done);
}

static void on_event_set(powpow_future_t *fut, void *userdata)
{
  app_t *app = (app_t *)userdata;
  (void)fut;
  expect_ok(powpow_async_queue_bytes_get(app->queue, &app->get_fut),
            "powpow_async_queue_bytes_get");
  expect_ok(powpow_future_add_callback(app->get_fut, on_queue_item, app),
            "add_callback(get)");
}

/* Deferred producer: put one item, then set the event. */
static void producer(void *userdata)
{
  app_t *app = (app_t *)userdata;
  static const char msg[] = "hello sync";
  int32_t put = 0;
  expect_ok(powpow_async_queue_bytes_try_put(
              app->queue, (const uint8_t *)msg, sizeof msg - 1, &put),
            "queue try_put");
  if (!put) {
    fprintf(stderr, "queue unexpectedly full\n");
    exit(1);
  }
  expect_ok(powpow_async_event_set(app->event), "event set");
}

static void wait_succeeded(powpow_future_t *fut, const char *what)
{
  expect_ok(powpow_future_wait(NULL, fut), what);
  powpow_future_state_t state = POWPOW_FUTURE_PENDING;
  powpow_future_state(fut, &state);
  if (state != POWPOW_FUTURE_SUCCEEDED) {
    fprintf(stderr, "%s did not succeed (state=%d)\n", what, (int)state);
    exit(1);
  }
}

int main(void)
{
  app_t app;
  memset(&app, 0, sizeof app);

  /* --- AsyncLock hand-off --- */
  powpow_async_lock_t *lock = NULL;
  expect_ok(powpow_async_lock_create(NULL, &lock), "lock create");
  int32_t flag = 0;
  expect_ok(powpow_async_lock_try_acquire(lock, &flag), "lock try_acquire");
  if (!flag) {
    fprintf(stderr, "lock try_acquire should have taken the lock\n");
    return 1;
  }
  powpow_future_t *acquire_fut = NULL;
  expect_ok(powpow_async_lock_acquire(lock, &acquire_fut), "lock acquire");
  expect_ok(powpow_async_lock_release(lock), "lock release (hand-off)");
  wait_succeeded(acquire_fut, "lock acquire future");
  expect_ok(powpow_async_lock_is_locked(lock, &flag), "lock is_locked");
  if (!flag) {
    fprintf(stderr, "lock should be held by the woken waiter\n");
    return 1;
  }
  expect_ok(powpow_async_lock_release(lock), "lock release");
  printf("lock hand-off ok\n");
  powpow_future_destroy(acquire_fut);
  powpow_async_lock_destroy(lock);

  /* --- AsyncSemaphore permits --- */
  powpow_async_semaphore_t *sem = NULL;
  expect_ok(powpow_async_semaphore_create(NULL, 1, &sem), "semaphore create");
  powpow_future_t *sem1 = NULL;
  powpow_future_t *sem2 = NULL;
  expect_ok(powpow_async_semaphore_acquire(sem, &sem1), "sem acquire 1");
  wait_succeeded(sem1, "semaphore acquire 1");
  expect_ok(powpow_async_semaphore_acquire(sem, &sem2), "sem acquire 2");
  if (powpow_future_is_finished(sem2)) {
    fprintf(stderr, "second semaphore acquire should be pending\n");
    return 1;
  }
  expect_ok(powpow_async_semaphore_release(sem), "sem release");
  wait_succeeded(sem2, "semaphore acquire 2");
  expect_ok(powpow_async_semaphore_release(sem), "sem release 2");
  printf("semaphore permits ok\n");
  powpow_future_destroy(sem1);
  powpow_future_destroy(sem2);
  powpow_async_semaphore_destroy(sem);

  /* --- Event + queue producer/consumer on the default loop --- */
  powpow_loop_t *loop = NULL;
  expect_ok(powpow_asyncio_default_loop(&loop), "default loop");
  expect_ok(powpow_async_queue_bytes_create(NULL, 4, &app.queue),
            "queue create");
  expect_ok(powpow_async_event_create(NULL, 0, &app.event), "event create");
  expect_ok(powpow_future_create(NULL, POWPOW_FUTURE_KIND_VOID, &app.done),
            "create done future");

  powpow_future_t *wait_fut = NULL;
  expect_ok(powpow_async_event_wait(app.event, &wait_fut), "event wait");
  expect_ok(powpow_future_add_callback(wait_fut, on_event_set, &app),
            "add_callback(event)");
  expect_ok(powpow_loop_defer(loop, producer, &app), "defer producer");

  /* wait() drives the loop: producer runs, event fires, the get
   * callback completes `done`. */
  wait_succeeded(app.done, "consumer done future");
  printf("queue delivered: %s\n", app.message);
  if (!app.received || strcmp(app.message, "hello sync") != 0) {
    fprintf(stderr, "queue demo failed\n");
    return 1;
  }

  if (app.get_fut != NULL) {
    powpow_future_destroy(app.get_fut);
  }
  powpow_future_destroy(wait_fut);
  powpow_future_destroy(app.done);
  powpow_async_queue_bytes_destroy(app.queue);
  powpow_async_event_destroy(app.event);

  expect_ok(powpow_asyncio_close_default_loop(), "close default loop");
  printf("ASYNCIO_SYNC_OK\n");
  return 0;
}
