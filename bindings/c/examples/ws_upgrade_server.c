/*
 * ws_upgrade_server.c - HTTP and WebSocket on the same port via upgrade.
 *
 * The C counterpart of examples/wsupgrade.nim. Plain HTTP routes serve
 * `/` and `/time`; `/ws` upgrades the connection in place with
 * powpow_http_server_websocket_upgrade().
 *
 * Build (dynamic, from the repository root after building the library):
 *
 *   cc -std=c11 -Wall -Wextra -I bindings/c/include \
 *      bindings/c/examples/ws_upgrade_server.c -L dist/lib -lpowpow \
 *      -Wl,-rpath,$PWD/dist/lib -o /tmp/powpow_ws_upgrade_server
 *
 * (Static: add -DPOWPOW_STATIC and link dist/lib/libpowpow.a plus the
 * platform libraries listed in bindings/README.md.)
 *
 * Run:
 *
 *   /tmp/powpow_ws_upgrade_server
 *   curl http://127.0.0.1:19000/time
 *   /tmp/powpow_ws_client 127.0.0.1 19000 /ws      # bundled client
 */

/* POSIX declarations (localtime_r) must survive -std=c11 on glibc. */
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE 1

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "powpow.h"

#define HTTP_PORT 19000

static volatile sig_atomic_t stop_requested = 0;
static int ws_client_count = 0;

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

static void ws_on_open(powpow_ws_connection_t *conn, void *userdata)
{
  (void)userdata;
  ws_client_count++;
  printf("WS client connected on /ws (total=%d)\n", ws_client_count);
  powpow_ws_connection_send_text(
    conn, "Welcome to powpow WebSocket via HTTP upgrade!");
}

static void ws_on_message(powpow_ws_connection_t *conn, int32_t kind,
                          const uint8_t *data, size_t len, void *userdata)
{
  (void)userdata;
  if (kind == POWPOW_WS_KIND_TEXT) {
    printf("ws text: %.*s\n", (int)len, (char *)data);
    char reply[4096];
    int n = snprintf(reply, sizeof reply, "echo: %.*s", (int)len,
                     (char *)data);
    if (n > 0) {
      powpow_ws_connection_send_text(conn, reply);
    }
  } else if (kind == POWPOW_WS_KIND_BINARY) {
    powpow_ws_connection_send_binary(conn, data, len);
  }
  fflush(stdout);
}

static void ws_on_close(powpow_ws_connection_t *conn, uint16_t code,
                        const powpow_string_t *reason, void *userdata)
{
  (void)conn;
  (void)userdata;
  ws_client_count--;
  printf("WS client disconnected (code=%u, reason=\"%.*s\", total=%d)\n",
         (unsigned)code, (int)reason->len, reason->data ? reason->data : "",
         ws_client_count);
  fflush(stdout);
}

static void ws_on_error(powpow_ws_connection_t *conn,
                        const powpow_string_t *message, void *userdata)
{
  (void)conn;
  (void)userdata;
  fprintf(stderr, "WS error: %.*s\n", (int)message->len, message->data);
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
  powpow_http_request_path(req, &path);
  powpow_http_method_t method = powpow_http_request_method(req);

  if (method == POWPOW_HTTP_METHOD_GET && view_eq(path, "/")) {
    powpow_http_response_status(res, POWPOW_HTTP_OK);
    powpow_http_response_header(
      res, POWPOW_STRING_LITERAL("Content-Type"),
      POWPOW_STRING_LITERAL("text/html; charset=utf-8"));
    powpow_http_response_send_text(
      res,
      "<!DOCTYPE html>\n<html><head><title>powpow WebSocket</title></head>"
      "<body><h1>powpow HTTP + WebSocket server</h1>"
      "<p>Both HTTP and WebSocket on the same port!</p>"
      "<ul><li><a href=\"/time\">GET /time</a> — plain HTTP</li>"
      "<li>ws://127.0.0.1:19000/ws — WebSocket endpoint</li></ul>"
      "<div id=\"log\"></div><script>\n"
      "const ws = new WebSocket('ws://' + location.host + '/ws');\n"
      "ws.onopen = () => { log.textContent += 'Connected!\\n';"
      " ws.send('Hello from browser!'); };\n"
      "ws.onmessage = (e) => { log.textContent += 'echo: ' + e.data + '\\n'; };\n"
      "</script></body></html>");
  } else if (method == POWPOW_HTTP_METHOD_GET && view_eq(path, "/time")) {
    char buf[64];
    time_t now = time(NULL);
    struct tm tmv;
    const char *s = "?";
#if defined(_WIN32)
    ctime_s(buf, sizeof buf, &now);
    s = buf;
#else
    if (strftime(buf, sizeof buf, "%Y-%m-%d %H:%M:%S", localtime_r(&now, &tmv)) > 0) {
      s = buf;
    }
#endif
    powpow_http_response_status(res, POWPOW_HTTP_OK);
    powpow_http_response_header(
      res, POWPOW_STRING_LITERAL("Content-Type"),
      POWPOW_STRING_LITERAL("text/plain; charset=utf-8"));
    powpow_http_response_send_text(res, s);
  } else if (method == POWPOW_HTTP_METHOD_GET && view_eq(path, "/ws")) {
    /* Offer subprotocols: the first one the client proposed that appears
     * here is selected and echoed back in the handshake. */
    static const char *protocols[] = {"powpow", "chat"};
    powpow_ws_upgrade_options_t up_opts;
    powpow_ws_upgrade_options_init(&up_opts);
    up_opts.protocols = protocols;
    up_opts.protocol_count = 2;

    powpow_ws_connection_t *ws = NULL;
    powpow_status_t st = powpow_http_server_websocket_upgrade_ex(
      req, res, ws_on_open, ws_on_message, ws_on_close, ws_on_error, NULL,
      &up_opts, &ws);
    if (st != POWPOW_OK) {
      fprintf(stderr, "websocket_upgrade failed: %s\n",
              powpow_last_error());
    }
    /* ws may be NULL when the 400 was already sent; either way the
     * response counts as sent and this handler must not send again. */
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
  st = powpow_loop_create(&loop_opts, &loop);
  if (st != POWPOW_OK) die("powpow_loop_create", st);
  st = powpow_http_server_create(loop, &server_opts, &server);
  if (st != POWPOW_OK) die("powpow_http_server_create", st);
  st = powpow_http_server_start(server, "127.0.0.1", HTTP_PORT, on_request,
                                NULL);
  if (st != POWPOW_OK) die("powpow_http_server_start", st);

  signal(SIGINT, on_signal);
  signal(SIGTERM, on_signal);

  uint64_t timer_id = 0;
  st = powpow_loop_add_interval(loop, 50, check_stop_timer, loop, &timer_id);
  if (st != POWPOW_OK) die("powpow_loop_add_interval", st);

  printf("powpow HTTP+WS server listening on http://127.0.0.1:%d\n",
         HTTP_PORT);
  fflush(stdout);

  st = powpow_loop_run(loop);
  if (st != POWPOW_OK) die("powpow_loop_run", st);

  powpow_http_server_destroy(server);
  powpow_loop_destroy(loop);
  return 0;
}
