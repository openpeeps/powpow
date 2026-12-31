/*
 * asyncio_files.c - threadpool-backed async file I/O and async DNS.
 *
 * The C counterpart of powpow/asyncio/files.nim and resolve.nim:
 *   - powpow_asyncio_write_file() / read_file() roundtrip on an
 *     explicit loop + thread pool (results settle on the loop thread
 *     while the work runs on pool workers)
 *   - powpow_asyncio_read_range() / write_range() with pread/pwrite
 *     semantics (no shared file position)
 *   - powpow_asyncio_resolve_host() -> HOSTS future read through
 *     powpow_future_hosts_count() / powpow_future_hosts_at()
 *
 * Build (dynamic, from the repository root after building the library):
 *
 *   cc -std=c11 -Wall -Wextra -I bindings/c/include \
 *      bindings/c/examples/asyncio_files.c -L dist/lib -lpowpow \
 *      -Wl,-rpath,$PWD/dist/lib -o /tmp/powpow_asyncio_files
 *
 * (Static: add -DPOWPOW_STATIC and link dist/lib/libpowpow.a plus the
 * platform libraries listed in bindings/README.md.)
 *
 * Run:
 *
 *   /tmp/powpow_asyncio_files
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "powpow.h"

#define TEST_PATH "powpow_asyncio_example.bin"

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

static void wait_succeeded(powpow_loop_t *loop, powpow_future_t *fut,
                           const char *what)
{
  expect_ok(powpow_future_wait(loop, fut), what);
  powpow_future_state_t state = POWPOW_FUTURE_PENDING;
  powpow_future_state(fut, &state);
  if (state != POWPOW_FUTURE_SUCCEEDED) {
    powpow_string_t msg = {0};
    powpow_future_error_message(fut, &msg);
    fprintf(stderr, "%s did not succeed (state=%d): %.*s\n", what,
            (int)state, (int)msg.len, msg.data ? msg.data : "");
    exit(1);
  }
}

static int64_t read_int(powpow_loop_t *loop, powpow_future_t *fut,
                        const char *what)
{
  wait_succeeded(loop, fut, what);
  int64_t value = 0;
  expect_ok(powpow_future_read_int64(fut, &value), what);
  return value;
}

static void read_buffer(powpow_loop_t *loop, powpow_future_t *fut,
                        const char *what, powpow_buffer_t *out)
{
  wait_succeeded(loop, fut, what);
  memset(out, 0, sizeof *out);
  expect_ok(powpow_future_read_buffer(fut, out), what);
}

int main(void)
{
  powpow_loop_t *loop = NULL;
  powpow_threadpool_t *pool = NULL;
  const char *text = "hello there asyncio";
  size_t text_len = strlen(text);

  expect_ok(powpow_loop_create(NULL, &loop), "powpow_loop_create");
  expect_ok(powpow_threadpool_create(2, &pool), "powpow_threadpool_create");
  remove(TEST_PATH);

  /* write the whole file */
  powpow_future_t *fut = NULL;
  expect_ok(powpow_asyncio_write_file(
              loop, pool, TEST_PATH, (const uint8_t *)text, text_len, 0, &fut),
            "write_file");
  int64_t written = read_int(loop, fut, "write_file future");
  powpow_future_destroy(fut);
  fut = NULL;
  printf("write_file -> %lld bytes\n", (long long)written);
  if (written != (int64_t)text_len) {
    fprintf(stderr, "short write\n");
    return 1;
  }

  /* read it back whole */
  powpow_buffer_t buf;
  expect_ok(powpow_asyncio_read_file(loop, pool, TEST_PATH, &fut), "read_file");
  read_buffer(loop, fut, "read_file future", &buf);
  powpow_future_destroy(fut);
  fut = NULL;
  printf("read_file -> %zu bytes: %.*s\n", buf.len, (int)buf.len,
         buf.data ? (char *)buf.data : "");
  if (buf.len != text_len || memcmp(buf.data, text, text_len) != 0) {
    fprintf(stderr, "read back mismatch\n");
    return 1;
  }
  powpow_buffer_free(&buf);

  /* ranged read: "hello " is 6 bytes, so offset 6 reads "there" */
  expect_ok(powpow_asyncio_read_range(loop, pool, TEST_PATH, 6, 5, &fut),
            "read_range");
  read_buffer(loop, fut, "read_range future", &buf);
  powpow_future_destroy(fut);
  fut = NULL;
  printf("read_range(6,5) -> %.*s\n", (int)buf.len,
         buf.data ? (char *)buf.data : "");
  if (buf.len != 5 || memcmp(buf.data, "there", 5) != 0) {
    fprintf(stderr, "ranged read mismatch\n");
    return 1;
  }
  powpow_buffer_free(&buf);

  /* ranged write one byte at the end, then read it back */
  expect_ok(powpow_asyncio_write_range(loop, pool, TEST_PATH,
                                       (const uint8_t *)"!", 1,
                                       (int64_t)text_len, &fut),
            "write_range");
  written = read_int(loop, fut, "write_range future");
  powpow_future_destroy(fut);
  fut = NULL;
  if (written != 1) {
    fprintf(stderr, "ranged write count mismatch\n");
    return 1;
  }
  expect_ok(powpow_asyncio_read_range(loop, pool, TEST_PATH,
                                      (int64_t)text_len, 1, &fut),
            "read_range tail");
  read_buffer(loop, fut, "read_range tail future", &buf);
  powpow_future_destroy(fut);
  fut = NULL;
  printf("read_range(tail) -> %.*s\n", (int)buf.len,
         buf.data ? (char *)buf.data : "");
  if (buf.len != 1 || buf.data[0] != '!') {
    fprintf(stderr, "tail read mismatch\n");
    return 1;
  }
  powpow_buffer_free(&buf);

  /* async DNS: localhost should resolve without network I/O */
  expect_ok(powpow_asyncio_resolve_host(loop, "localhost", 80, &fut),
            "resolve_host");
  wait_succeeded(loop, fut, "resolve_host future");
  int64_t count = 0;
  expect_ok(powpow_future_hosts_count(fut, &count), "hosts_count");
  printf("resolve_host(localhost) -> %lld entr%s",
         (long long)count, count == 1 ? "y" : "ies");
  for (int64_t i = 0; i < count; i++) {
    powpow_string_t host = {0};
    expect_ok(powpow_future_hosts_at(fut, i, &host), "hosts_at");
    printf(" %.*s", (int)host.len, host.data ? host.data : "");
  }
  printf("\n");
  if (count < 1) {
    fprintf(stderr, "localhost resolved to no addresses\n");
    return 1;
  }
  powpow_future_destroy(fut);
  fut = NULL;

  remove(TEST_PATH);
  powpow_threadpool_destroy(pool);
  powpow_loop_destroy(loop);
  printf("ASYNCIO_FILES_OK\n");
  return 0;
}
