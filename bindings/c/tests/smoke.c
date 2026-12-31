/*
 * smoke.c - exercises the libpowpow loop surface without networking:
 * version/owned buffers, error reporting, defer/post, one-shot and
 * interval timers, fd watching, run/stop and destroy. POSIX pipes are used
 * for the fd test; CI runs this on Linux and macOS against both the static
 * and dynamic builds (see .github/workflows/libpowpow.yml).
 */
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include "powpow.h"

static int defer_fired, post_fired, timer_fired, interval_fired, fd_fired;
static char fd_buf[8];

static void on_defer(void *ud) { (void)ud; defer_fired = 1; }
static void on_post(void *ud) { (void)ud; post_fired = 1; }
static void on_timer(void *ud, uint64_t id) { (void)ud; (void)id; timer_fired = 1; }
static void on_interval(void *ud, uint64_t id) {
  powpow_loop_t *loop = (powpow_loop_t *)ud;
  interval_fired++;
  if (interval_fired == 1) {
    powpow_loop_cancel_timer(loop, id);
  } else if (interval_fired == 2) {
    /* second fire happens only if cancel failed; stop anyway */
    powpow_loop_stop(loop);
  }
}
static void on_fd(void *ud, powpow_fd_t fd, uint32_t events) {
  (void)ud;
  if (events & POWPOW_EV_READ) {
    ssize_t n = read((int)fd, fd_buf, sizeof fd_buf - 1);
    if (n > 0) { fd_buf[n] = 0; fd_fired = 1; }
  }
}
static void stopper(void *ud, uint64_t id) {
  (void)id;
  powpow_loop_stop((powpow_loop_t *)ud);
}

int main(void)
{
  /* version + owned buffer */
  assert(powpow_version() == POWPOW_VERSION_PACKED);
  assert(strcmp(powpow_version_string(), "0.3.0") == 0);
  powpow_buffer_t buf = {0};
  assert(powpow_buffer_from_bytes((const uint8_t *)"owned!", 6, &buf) == POWPOW_OK);
  assert(buf.len == 6 && memcmp(buf.data, "owned!", 6) == 0);
  assert(powpow_buffer_free(&buf) == POWPOW_OK);
  assert(buf.data == NULL && buf.len == 0);
  assert(powpow_buffer_free(&buf) == POWPOW_OK); /* idempotent */
  assert(powpow_last_error() != NULL);

  /* error path: NULL out-param */
  powpow_loop_t *loop = NULL;
  assert(powpow_loop_create(NULL, NULL) == POWPOW_ERR_INVALID_ARG);
  assert(strlen(powpow_last_error()) > 0);

  powpow_loop_options_t opts;
  assert(powpow_loop_options_init(&opts) == POWPOW_OK);
  assert(powpow_loop_create(&opts, &loop) == POWPOW_OK && loop != NULL);

  /* defer + post before run */
  assert(powpow_loop_defer(loop, on_defer, NULL) == POWPOW_OK);
  assert(powpow_loop_post(loop, on_post, NULL) == POWPOW_OK);

  /* one-shot timer */
  uint64_t tid = 0;
  assert(powpow_loop_add_timer(loop, 10, on_timer, NULL, &tid) == POWPOW_OK && tid != 0);

  /* interval we cancel from its own first fire */
  uint64_t iid = 0;
  assert(powpow_loop_add_interval(loop, 20, on_interval, loop, &iid) == POWPOW_OK && iid != tid);

  /* fd watcher on a pipe */
  int fds[2];
  assert(pipe(fds) == 0);
  assert(powpow_loop_watch_fd(loop, (powpow_fd_t)fds[0], POWPOW_EV_READ, 0, on_fd, NULL) == POWPOW_OK);
  assert(write(fds[1], "ping", 4) == 4);

  /* final stopper at 200ms so run() always terminates */
  uint64_t sid = 0;
  assert(powpow_loop_add_timer(loop, 200, stopper, loop, &sid) == POWPOW_OK);

  assert(powpow_loop_is_running(loop) == 0);
  assert(powpow_loop_run(loop) == POWPOW_OK);

  assert(defer_fired == 1);
  assert(post_fired == 1);
  assert(timer_fired == 1);
  assert(interval_fired == 1); /* cancelled after first fire */
  assert(fd_fired == 1 && strcmp(fd_buf, "ping") == 0);

  assert(powpow_loop_unwatch_fd(loop, (powpow_fd_t)fds[0]) == POWPOW_OK);
  close(fds[0]);
  close(fds[1]);
  assert(powpow_loop_destroy(loop) == POWPOW_OK);
  assert(powpow_loop_destroy(NULL) == POWPOW_OK);

  printf("SMOKE-OK version=%s\n", powpow_version_string());
  return 0;
}
