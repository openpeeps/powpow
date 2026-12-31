/*
 * sse_server.c - Server-Sent Events ticker on the libpowpow streaming API.
 *
 * The C counterpart of examples/sse_server.nim. `/events` opens an SSE
 * response and pushes a tick every second from a loop timer, long after
 * the handler returned; `/chunked` shows raw chunked writes with a
 * trailer; `/` serves a tiny EventSource page.
 *
 * Build (dynamic, from the repository root after building the library):
 *
 *   cc -std=c11 -Wall -Wextra -I bindings/c/include \
 *      bindings/c/examples/sse_server.c -L dist/lib -lpowpow \
 *      -Wl,-rpath,$PWD/dist/lib -o /tmp/powpow_sse_server
 *
 * (Static: add -DPOWPOW_STATIC and link dist/lib/libpowpow.a plus the
 * platform libraries listed in bindings/README.md.)
 *
 * Run:
 *
 *   /tmp/powpow_sse_server
 *   curl -N http://127.0.0.1:19007/events
 *   curl -i http://127.0.0.1:19007/chunked
 */

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "powpow.h"

#define SSE_PORT 19007

static volatile sig_atomic_t stop_requested = 0;

typedef struct app {
  powpow_loop_t *loop;
  powpow_http_stream_t *stream; /* owned SSE stream while /events is open */
  int tick;
  uint64_t timer_id;
} app_t;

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

static void tick_timer(void *userdata, uint64_t timer_id)
{
  app_t *app = (app_t *)userdata;
  (void)timer_id;
  if (app->stream == NULL) {
    return;
  }
  if (powpow_http_stream_is_closed(app->stream)) {
    powpow_loop_cancel_timer(app->loop, app->timer_id);
    powpow_http_stream_close(app->stream, NULL, 0);
    app->stream = NULL;
    return;
  }
  app->tick++;
  char id[16];
  snprintf(id, sizeof id, "%d", app->tick);
  powpow_string_t id_view = powpow_string_from_cstr(id);
  if (app->tick > 5) {
    powpow_loop_cancel_timer(app->loop, app->timer_id);
    powpow_http_stream_send_event(app->stream, (const uint8_t *)"bye", 3,
                                  POWPOW_STRING_LITERAL("done"), id_view, 0);
    powpow_http_stream_close(app->stream, NULL, 0);
    app->stream = NULL;
  } else {
    char data[32];
    int n = snprintf(data, sizeof data, "tick %d", app->tick);
    powpow_http_stream_send_event(app->stream, (const uint8_t *)data,
                                  (size_t)n, POWPOW_STRING_LITERAL("tick"),
                                  id_view, 0);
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
  app_t *app = (app_t *)userdata;
  powpow_string_t path = {0};
  powpow_http_request_path(req, &path);
  powpow_http_method_t method = powpow_http_request_method(req);

  if (method == POWPOW_HTTP_METHOD_GET && view_eq(path, "/events")) {
    powpow_status_t st =
      powpow_http_response_start_sse(res, &app->stream);
    if (st != POWPOW_OK) {
      fprintf(stderr, "start_sse failed: %s\n", powpow_last_error());
      return;
    }
    powpow_http_stream_send_comment(app->stream,
                                    POWPOW_STRING_LITERAL("connected"));
    app->tick = 0;
    uint64_t timer_id = 0;
    st = powpow_loop_add_interval(app->loop, 1000, tick_timer, app, &timer_id);
    if (st != POWPOW_OK) {
      fprintf(stderr, "add_interval failed: %s\n", powpow_last_error());
      return;
    }
    app->timer_id = timer_id;
  } else if (method == POWPOW_HTTP_METHOD_GET && view_eq(path, "/chunked")) {
    powpow_http_stream_t *stream = NULL;
    powpow_status_t st = powpow_http_response_start_chunked(
      res, POWPOW_STRING_LITERAL("text/plain; charset=utf-8"), &stream);
    if (st != POWPOW_OK) {
      fprintf(stderr, "start_chunked failed: %s\n", powpow_last_error());
      return;
    }
    powpow_http_stream_write_text(stream, "chunk1-");
    powpow_http_stream_write_text(stream, "chunk2");
    powpow_http_header_pair_t trailers[1] = {{
      POWPOW_STRING_LITERAL("X-Checksum"), POWPOW_STRING_LITERAL("ok")}};
    powpow_http_stream_close(stream, trailers, 1);
  } else if (method == POWPOW_HTTP_METHOD_GET && view_eq(path, "/")) {
    powpow_http_response_status(res, POWPOW_HTTP_OK);
    powpow_http_response_header(
      res, POWPOW_STRING_LITERAL("Content-Type"),
      POWPOW_STRING_LITERAL("text/html; charset=utf-8"));
    powpow_http_response_send_text(
      res,
      "<html><body><ul id=\"log\"></ul><script>\n"
      "const es = new EventSource(\"/events\");\n"
      "es.addEventListener(\"tick\", e => {\n"
      "  const li = document.createElement(\"li\");\n"
      "  li.textContent = e.data + \" (id \" + e.lastEventId + \")\";\n"
      "  document.getElementById(\"log\").appendChild(li);\n"
      "});\n"
      "es.addEventListener(\"done\", e => { es.close(); });\n"
      "</script></body></html>");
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
  app_t app;
  memset(&app, 0, sizeof app);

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
  app.loop = loop;
  st = powpow_http_server_create(loop, &server_opts, &server);
  if (st != POWPOW_OK) die("powpow_http_server_create", st);
  st = powpow_http_server_start(server, "127.0.0.1", SSE_PORT, on_request,
                                &app);
  if (st != POWPOW_OK) die("powpow_http_server_start", st);

  signal(SIGINT, on_signal);
  signal(SIGTERM, on_signal);

  uint64_t timer_id = 0;
  st = powpow_loop_add_interval(loop, 50, check_stop_timer, loop, &timer_id);
  if (st != POWPOW_OK) die("powpow_loop_add_interval", st);

  printf("powpow SSE server listening on http://127.0.0.1:%d/events\n",
         SSE_PORT);
  fflush(stdout);

  st = powpow_loop_run(loop);
  if (st != POWPOW_OK) die("powpow_loop_run", st);

  if (app.stream != NULL) {
    powpow_http_stream_close(app.stream, NULL, 0);
  }
  powpow_http_server_destroy(server);
  powpow_loop_destroy(loop);
  return 0;
}
