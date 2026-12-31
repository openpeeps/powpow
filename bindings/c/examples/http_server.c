/*
 * http_server.c - a small HTTP/1.1 server written against libpowpow.
 *
 * This is the C counterpart of examples/httpserver.nim: it shows loop and
 * server creation, a request handler that reads path/query/headers/body
 * through borrowed views, an interval timer, and clean shutdown on SIGINT
 * or SIGTERM.
 *
 * Build (dynamic, from the repository root after building the library):
 *
 *   cc -std=c11 -Wall -Wextra -I bindings/c/include \
 *      bindings/c/examples/http_server.c -L dist/lib -lpowpow \
 *      -Wl,-rpath,$PWD/dist/lib -o /tmp/powpow_http_server
 *
 * Build (static): add -DPOWPOW_STATIC and link dist/lib/libpowpow.a plus the
 * platform libraries listed in bindings/README.md.
 *
 * Run:
 *
 *   /tmp/powpow_http_server            # listens on 127.0.0.1:19090
 *   curl localhost:19090/
 *   curl localhost:19090/hello?name=powpow
 *   curl localhost:19090/api/echo -d 'Hello powpow!'
 *   curl -X DELETE localhost:19090/api/items/42
 *
 * Stop with Ctrl+C.
 */

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "powpow.h"

static volatile sig_atomic_t stop_requested = 0;

static void on_signal(int sig)
{
  (void)sig;
  stop_requested = 1;
}

/* Polls the signal flag from the loop thread and stops the loop. */
static void check_stop_timer(void *userdata, uint64_t timer_id)
{
  (void)timer_id;
  if (stop_requested) {
    powpow_loop_t *loop = (powpow_loop_t *)userdata;
    fprintf(stdout, "shutting down\n");
    powpow_loop_stop(loop);
  }
}

static int view_eq(powpow_string_t view, const char *literal)
{
  size_t len = strlen(literal);
  return view.len == len && (len == 0 || memcmp(view.data, literal, len) == 0);
}

static void on_request(powpow_http_request_t *req,
                       powpow_http_response_t *res,
                       void *userdata)
{
  (void)userdata;
  powpow_string_t path = {0};
  powpow_string_t query = {0};
  powpow_http_request_path(req, &path);
  powpow_http_request_query(req, &query);
  powpow_http_method_t method = powpow_http_request_method(req);

  if (method == POWPOW_HTTP_METHOD_GET && view_eq(path, "/")) {
    powpow_http_response_status(res, POWPOW_HTTP_OK);
    powpow_http_response_header(
      res, POWPOW_STRING_LITERAL("Content-Type"),
      POWPOW_STRING_LITERAL("text/html; charset=utf-8"));
    powpow_http_response_send_text(
      res,
      "<!DOCTYPE html>\n<html><head><title>powpow</title></head><body>"
      "<h1>powpow HTTP server (via the C ABI)</h1>"
      "<ul><li><a href=\"/hello\">/hello</a></li>"
      "<li><a href=\"/hello?name=powpow\">/hello?name=powpow</a></li>"
      "<li>POST /api/echo</li>"
      "<li>DELETE /api/items/42</li></ul></body></html>\n");
  } else if (method == POWPOW_HTTP_METHOD_GET && view_eq(path, "/hello")) {
    /* Find name= inside the raw query view (no allocation, no parsing lib). */
    const char *name = "World";
    size_t name_len = 5;
    const char *found = NULL;
    if (query.len >= 5) {
      for (size_t i = 0; i + 5 <= query.len; i++) {
        if (memcmp(query.data + i, "name=", 5) == 0) {
          found = query.data + i + 5;
          break;
        }
      }
    }
    if (found != NULL) {
      name = found;
      name_len = 0;
      while ((size_t)(found - query.data) + name_len < query.len &&
             found[name_len] != '&') {
        name_len++;
      }
    }
    char greeting[256];
    int n = snprintf(greeting, sizeof greeting, "Hello, %.*s!",
                     (int)name_len, name);
    powpow_http_response_status(res, POWPOW_HTTP_OK);
    powpow_http_response_header(res, POWPOW_STRING_LITERAL("Content-Type"),
                                POWPOW_STRING_LITERAL("text/plain; charset=utf-8"));
    if (n > 0) {
      powpow_http_response_send(res, (const uint8_t *)greeting,
                                (size_t)n < sizeof greeting ? (size_t)n
                                                          : sizeof greeting - 1);
    } else {
      powpow_http_response_send_text(res, "Hello, World!");
    }
  } else if (method == POWPOW_HTTP_METHOD_GET && view_eq(path, "/compressed")) {
    /* >1 KiB of compressible text so the gzip path actually engages;
     * curl --compressed shows the decoded body, curl -i the encoding. */
    char body[2048];
    const char *piece = "powpow compresses this payload. ";
    size_t piece_len = strlen(piece);
    size_t pos = 0;
    while (pos + piece_len <= sizeof body) {
      memcpy(body + pos, piece, piece_len);
      pos += piece_len;
    }
    powpow_http_response_status(res, POWPOW_HTTP_OK);
    powpow_http_response_header(res, POWPOW_STRING_LITERAL("Content-Type"),
                                POWPOW_STRING_LITERAL("text/plain; charset=utf-8"));
    powpow_http_response_compress(res, (const uint8_t *)body, pos);
  } else if (method == POWPOW_HTTP_METHOD_POST && view_eq(path, "/api/echo")) {
    powpow_string_t body = {0};
    powpow_string_t content_type = {0};
    powpow_http_request_body(req, &body);
    powpow_http_request_header(req, POWPOW_STRING_LITERAL("Content-Type"),
                               &content_type);
    if (content_type.len == 0) {
      content_type = POWPOW_STRING_LITERAL("application/octet-stream");
    }
    powpow_http_response_status(res, POWPOW_HTTP_OK);
    powpow_http_response_header(res, POWPOW_STRING_LITERAL("Content-Type"),
                                content_type);
    powpow_http_response_send(res, (const uint8_t *)body.data, body.len);
  } else if (method == POWPOW_HTTP_METHOD_DELETE &&
             path.len > 11 && memcmp(path.data, "/api/items/", 11) == 0) {
    powpow_string_t id;
    id.data = path.data + 11;
    id.len = path.len - 11;
    char json[128];
    int n = snprintf(json, sizeof json, "{\"deleted\": \"%.*s\"}",
                     (int)id.len, id.data);
    powpow_http_response_status(res, POWPOW_HTTP_OK);
    powpow_http_response_header(res, POWPOW_STRING_LITERAL("Content-Type"),
                                POWPOW_STRING_LITERAL("application/json"));
    if (n > 0) {
      powpow_http_response_send(res, (const uint8_t *)json,
                                (size_t)n < sizeof json ? (size_t)n
                                                      : sizeof json - 1);
    } else {
      powpow_http_response_send_error(res, POWPOW_HTTP_INTERNAL_SERVER_ERROR,
                                      POWPOW_STRING_LITERAL(""));
    }
  } else {
    char msg[256];
    powpow_string_t method_str = {0};
    powpow_http_request_method_string(req, &method_str);
    int n = snprintf(msg, sizeof msg, "404 Not Found: %.*s %.*s",
                     (int)method_str.len, method_str.data,
                     (int)path.len, path.data);
    (void)n;
    powpow_http_response_send_error(res, POWPOW_HTTP_NOT_FOUND,
      powpow_string_from_cstr(msg));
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
  printf("libpowpow %s (ABI %d)\n", powpow_version_string(), POWPOW_ABI_VERSION);

  powpow_loop_options_t loop_opts;
  powpow_http_server_options_t server_opts;
  powpow_loop_t *loop = NULL;
  powpow_http_server_t *server = NULL;
  powpow_status_t st;

  st = powpow_loop_options_init(&loop_opts);
  if (st != POWPOW_OK) die("powpow_loop_options_init", st);
  st = powpow_http_server_options_init(&server_opts);
  if (st != POWPOW_OK) die("powpow_http_server_options_init", st);

  st = powpow_loop_create(&loop_opts, &loop);
  if (st != POWPOW_OK) die("powpow_loop_create", st);
  st = powpow_http_server_create(loop, &server_opts, &server);
  if (st != POWPOW_OK) die("powpow_http_server_create", st);
  st = powpow_http_server_start(server, "127.0.0.1", 19090, on_request, NULL);
  if (st != POWPOW_OK) die("powpow_http_server_start", st);

  signal(SIGINT, on_signal);
  signal(SIGTERM, on_signal);

  uint64_t timer_id = 0;
  st = powpow_loop_add_interval(loop, 50, check_stop_timer, loop, &timer_id);
  if (st != POWPOW_OK) die("powpow_loop_add_interval", st);

  printf("powpow HTTP server listening on http://127.0.0.1:19090\n");
  fflush(stdout);

  st = powpow_loop_run(loop);
  if (st != POWPOW_OK) die("powpow_loop_run", st);

  powpow_http_server_destroy(server);
  powpow_loop_destroy(loop);
  return 0;
}
