/*
 * upload_server.c - file uploads done right, through the libpowpow C ABI.
 *
 * The C counterpart of examples/upload_server.nim:
 *   POST /upload/raw     raw body streamed to a temp file (stream_to_file)
 *   POST /upload/chunks  raw body pulled through the chunked body stream
 *   POST /upload/stream  multipart/form-data parsed into fields + files
 *
 * Build (dynamic, from the repository root after building the library):
 *
 *   cc -std=c11 -Wall -Wextra -I bindings/c/include \
 *      bindings/c/examples/upload_server.c -L dist/lib -lpowpow \
 *      -Wl,-rpath,$PWD/dist/lib -o /tmp/powpow_upload_server
 *
 * (Static: add -DPOWPOW_STATIC and link dist/lib/libpowpow.a plus the
 * platform libraries listed in bindings/README.md.)
 *
 * Run:
 *
 *   /tmp/powpow_upload_server
 *   curl -X POST --data-binary @bigfile.bin http://127.0.0.1:19020/upload/raw
 *   curl -X POST --data-binary @bigfile.bin http://127.0.0.1:19020/upload/chunks
 *   curl -X POST -F "file=@bigfile.bin" -F "note=hi" http://127.0.0.1:19020/upload/stream
 */

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "powpow.h"

#define UPLOAD_PORT 19020

static volatile sig_atomic_t stop_requested = 0;

static void on_signal(int sig)
{
  (void)sig;
  stop_requested = 1;
}

static void check_stop_timer(void *userdata, uint64_t timer_id)
{
  (void)timer_id;
  if (stop_requested) {
    powpow_loop_stop((powpow_loop_t *)userdata);
  }
}

static int view_eq(powpow_string_t view, const char *literal)
{
  size_t len = strlen(literal);
  return view.len == len && (len == 0 || memcmp(view.data, literal, len) == 0);
}

static long file_size_of(const char *path)
{
  FILE *f = fopen(path, "rb");
  if (f == NULL) {
    return -1;
  }
  fseek(f, 0, SEEK_END);
  long size = ftell(f);
  fclose(f);
  return size;
}

static void on_request(powpow_http_request_t *req,
                       powpow_http_response_t *res,
                       void *userdata)
{
  (void)userdata;
  powpow_string_t path = {0};
  powpow_http_request_path(req, &path);
  powpow_http_method_t method = powpow_http_request_method(req);

  if (method != POWPOW_HTTP_METHOD_POST) {
    powpow_http_response_send_error(res, POWPOW_HTTP_METHOD_NOT_ALLOWED,
                                    POWPOW_STRING_LITERAL("POST only"));
    return;
  }

  if (view_eq(path, "/upload/raw")) {
    powpow_string_t file_path = {0};
    powpow_http_request_stream_to_file(req, NULL, &file_path);
    char path_copy[512];
    if (file_path.len >= sizeof path_copy) {
      file_path.len = sizeof path_copy - 1;
    }
    memcpy(path_copy, file_path.data, file_path.len);
    path_copy[file_path.len] = '\0';
    long size = file_size_of(path_copy);
    char reply[1024];
    int n = snprintf(reply, sizeof reply,
                     "{\"filePath\": \"%s\", \"fileSize\": %ld}",
                     path_copy, size);
    remove(path_copy);
    powpow_http_response_status(res, POWPOW_HTTP_OK);
    powpow_http_response_header(
      res, POWPOW_STRING_LITERAL("Content-Type"),
      POWPOW_STRING_LITERAL("application/json"));
    if (n > 0) {
      powpow_http_response_send_text(res, reply);
    }
  } else if (view_eq(path, "/upload/chunks")) {
    int64_t total = 0;
    /* Spilled bodies are not in the parser buffer: report the temp file
     * size for those, and pull-read the buffered body otherwise. */
    powpow_string_t spilled = {0};
    powpow_http_request_stream_path(req, &spilled);
    if (spilled.len > 0) {
      char path_copy[512];
      if (spilled.len >= sizeof path_copy) {
        spilled.len = sizeof path_copy - 1;
      }
      memcpy(path_copy, spilled.data, spilled.len);
      path_copy[spilled.len] = '\0';
      total = file_size_of(path_copy);
      if (total < 0) {
        total = 0;
      }
    } else {
      powpow_http_body_stream_t *stream = NULL;
      powpow_status_t st = powpow_http_request_body_stream(req, &stream);
      if (st != POWPOW_OK) {
        powpow_http_response_send_error(
          res, POWPOW_HTTP_INTERNAL_SERVER_ERROR,
          powpow_string_from_cstr(powpow_last_error()));
        return;
      }
      uint8_t buf[8192];
      for (;;) {
        int64_t got = 0;
        st = powpow_http_request_body_stream_read(stream, buf, sizeof buf,
                                                  &got);
        if (st != POWPOW_OK || got == 0) {
          break;
        }
        total += got;
      }
      powpow_http_request_body_stream_destroy(stream);
    }
    char reply[128];
    snprintf(reply, sizeof reply, "{\"bodySize\": %lld}", (long long)total);
    powpow_http_response_status(res, POWPOW_HTTP_OK);
    powpow_http_response_header(
      res, POWPOW_STRING_LITERAL("Content-Type"),
      POWPOW_STRING_LITERAL("application/json"));
    powpow_http_response_send_text(res, reply);
  } else if (view_eq(path, "/upload/stream")) {
    powpow_http_multipart_t *mp = NULL;
    powpow_http_request_multipart(req, NULL, &mp);
    if (mp == NULL || !powpow_http_multipart_is_complete(mp)) {
      if (mp != NULL) {
        powpow_http_multipart_cleanup(mp);
        powpow_http_multipart_destroy(mp);
      }
      powpow_http_response_send_error(
        res, POWPOW_HTTP_BAD_REQUEST,
        POWPOW_STRING_LITERAL("Expected multipart/form-data"));
      return;
    }
    int64_t count = 0;
    powpow_http_multipart_count(mp, &count);

    char *json = (char *)malloc(8192);
    if (json == NULL) {
      powpow_http_multipart_cleanup(mp);
      powpow_http_multipart_destroy(mp);
      powpow_http_response_send_error(
        res, POWPOW_HTTP_INTERNAL_SERVER_ERROR,
        POWPOW_STRING_LITERAL("out of memory"));
      return;
    }
    size_t cap = 8192;
    size_t pos = 0;
    pos += (size_t)snprintf(json + pos, cap - pos, "[");
    for (int64_t i = 0; i < count; i++) {
      powpow_http_multipart_boundary_t b;
      memset(&b, 0, sizeof b);
      if (powpow_http_multipart_boundary_at(mp, i, &b) != POWPOW_OK) {
        continue;
      }
      if (i > 0) {
        pos += (size_t)snprintf(json + pos, cap - pos, ", ");
      }
      if (b.is_file) {
        pos += (size_t)snprintf(
          json + pos, cap - pos,
          "{\"type\": \"file\", \"fieldName\": \"%.*s\", \"fileName\": \"%.*s\","
          " \"fileType\": \"%.*s\", \"fileSize\": %lld, \"filePath\": \"%.*s\"}",
          (int)b.field_name.len, b.field_name.data,
          (int)b.file_name.len, b.file_name.data,
          (int)b.file_type.len, b.file_type.data,
          (long long)b.file_size,
          (int)b.file_path.len, b.file_path.data);
      } else {
        pos += (size_t)snprintf(
          json + pos, cap - pos,
          "{\"type\": \"text\", \"fieldName\": \"%.*s\", \"value\": \"%.*s\"}",
          (int)b.field_name.len, b.field_name.data,
          (int)b.value.len, b.value.data);
      }
      if (pos >= cap) {
        break;
      }
    }
    snprintf(json + pos, cap - pos, "]");
    powpow_http_multipart_cleanup(mp);
    powpow_http_multipart_destroy(mp);

    powpow_http_response_status(res, POWPOW_HTTP_OK);
    powpow_http_response_header(
      res, POWPOW_STRING_LITERAL("Content-Type"),
      POWPOW_STRING_LITERAL("application/json"));
    powpow_http_response_send_text(res, json);
    free(json);
  } else {
    powpow_http_response_send_error(res, POWPOW_HTTP_NOT_FOUND, path);
  }
}

static void die(const char *what, powpow_status_t status)
{
  fprintf(stderr, "%s failed (%d): %s\n", what, (int)status,
          powpow_last_error());
  exit(1);
}

int main(void)
{
  powpow_loop_options_t loop_opts;
  powpow_http_server_options_t server_opts;
  powpow_loop_t *loop = NULL;
  powpow_http_server_t *server = NULL;
  powpow_status_t st;

  st = powpow_loop_options_init(&loop_opts);
  if (st != POWPOW_OK) die("powpow_loop_options_init", st);
  st = powpow_http_server_options_init(&server_opts);
  if (st != POWPOW_OK) die("powpow_http_server_options_init", st);
  /* Large uploads spill to a temp file instead of buffering whole bodies,
   * and per-file/field caps bound multipart disk and RAM use. */
  server_opts.max_body_size = 50 * 1024 * 1024;
  server_opts.max_file_size = 10 * 1024 * 1024;
  server_opts.max_field_size = 64 * 1024;
  server_opts.min_stream_body_size = 64 * 1024;

  st = powpow_loop_create(&loop_opts, &loop);
  if (st != POWPOW_OK) die("powpow_loop_create", st);
  st = powpow_http_server_create(loop, &server_opts, &server);
  if (st != POWPOW_OK) die("powpow_http_server_create", st);
  st = powpow_http_server_start(server, "127.0.0.1", UPLOAD_PORT, on_request,
                                NULL);
  if (st != POWPOW_OK) die("powpow_http_server_start", st);

  signal(SIGINT, on_signal);
  signal(SIGTERM, on_signal);

  uint64_t timer_id = 0;
  st = powpow_loop_add_interval(loop, 50, check_stop_timer, loop, &timer_id);
  if (st != POWPOW_OK) die("powpow_loop_add_interval", st);

  printf("powpow upload server listening on http://127.0.0.1:%d\n",
         UPLOAD_PORT);
  fflush(stdout);

  st = powpow_loop_run(loop);
  if (st != POWPOW_OK) die("powpow_loop_run", st);

  powpow_http_server_destroy(server);
  powpow_loop_destroy(loop);
  return 0;
}
