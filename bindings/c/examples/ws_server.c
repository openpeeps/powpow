/*
 * ws_server.c - a standalone WebSocket server on the libpowpow WS layer.
 *
 * The C counterpart of examples/wsserver.nim: a dedicated WebSocket port
 * that handles the HTTP upgrade handshake internally. No HTTP routes.
 *
 * Build (dynamic, from the repository root after building the library):
 *
 *   cc -std=c11 -Wall -Wextra -I bindings/c/include \
 *      bindings/c/examples/ws_server.c -L dist/lib -lpowpow \
 *      -Wl,-rpath,$PWD/dist/lib -o /tmp/powpow_ws_server
 *
 * (Static: add -DPOWPOW_STATIC and link dist/lib/libpowpow.a plus the
 * platform libraries listed in bindings/README.md.)
 *
 * Run:
 *
 *   /tmp/powpow_ws_server
 *   /tmp/powpow_ws_client        # in another terminal (bundled client)
 *   # or: websocat ws://127.0.0.1:19001
 */

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "powpow.h"

#define WS_PORT 19001

static volatile sig_atomic_t stop_requested = 0;
static int client_count = 0;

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

static void on_open(powpow_ws_connection_t *conn, void *userdata)
{
  (void)userdata;
  client_count++;
  powpow_string_t ip = {0};
  powpow_ws_connection_client_ip(conn, &ip);
  printf("WS client connected (%.*s, total=%d)\n", (int)ip.len,
         ip.data ? ip.data : "?", client_count);
  powpow_ws_connection_send_text(conn, "Welcome to powpow WebSocket!");
}

static void on_message(powpow_ws_connection_t *conn, int32_t kind,
                       const uint8_t *data, size_t len, void *userdata)
{
  (void)userdata;
  if (kind == POWPOW_WS_KIND_TEXT) {
    printf("text: %.*s\n", (int)len, (char *)data);
    char reply[4096];
    int n = snprintf(reply, sizeof reply, "echo: %.*s", (int)len,
                     (char *)data);
    if (n > 0) {
      powpow_ws_connection_send_text(conn, reply);
    }
  } else if (kind == POWPOW_WS_KIND_BINARY) {
    printf("binary: %zu bytes\n", len);
    powpow_ws_connection_send_binary(conn, data, len);
  } else if (kind == POWPOW_WS_KIND_PING) {
    printf("ping\n");
  } else if (kind == POWPOW_WS_KIND_CLOSE) {
    printf("close frame\n");
  }
  fflush(stdout);
}

static void on_close(powpow_ws_connection_t *conn, uint16_t code,
                     const powpow_string_t *reason, void *userdata)
{
  (void)conn;
  (void)userdata;
  client_count--;
  printf("WS client disconnected (code=%u, reason=\"%.*s\", total=%d)\n",
         (unsigned)code, (int)reason->len, reason->data ? reason->data : "",
         client_count);
  fflush(stdout);
}

static void on_error(powpow_ws_connection_t *conn,
                     const powpow_string_t *message, void *userdata)
{
  (void)conn;
  (void)userdata;
  fprintf(stderr, "WS error: %.*s\n", (int)message->len, message->data);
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
  powpow_ws_server_options_t server_opts;
  powpow_loop_t *loop = NULL;
  powpow_ws_server_t *server = NULL;
  powpow_status_t st;

  st = powpow_loop_options_init(&loop_opts);
  if (st != POWPOW_OK) die("powpow_loop_options_init", st);
  st = powpow_ws_server_options_init(&server_opts);
  if (st != POWPOW_OK) die("powpow_ws_server_options_init", st);
  st = powpow_loop_create(&loop_opts, &loop);
  if (st != POWPOW_OK) die("powpow_loop_create", st);
  st = powpow_ws_server_create(loop, &server_opts, on_open, on_message,
                               on_close, on_error, NULL, &server);
  if (st != POWPOW_OK) die("powpow_ws_server_create", st);
  st = powpow_ws_server_listen(server, "127.0.0.1", WS_PORT);
  if (st != POWPOW_OK) die("powpow_ws_server_listen", st);

  signal(SIGINT, on_signal);
  signal(SIGTERM, on_signal);

  uint64_t timer_id = 0;
  st = powpow_loop_add_interval(loop, 50, check_stop_timer, loop, &timer_id);
  if (st != POWPOW_OK) die("powpow_loop_add_interval", st);

  printf("powpow WS server listening on ws://127.0.0.1:%d\n", WS_PORT);
  fflush(stdout);

  st = powpow_loop_run(loop);
  if (st != POWPOW_OK) die("powpow_loop_run", st);

  powpow_ws_server_destroy(server);
  powpow_loop_destroy(loop);
  return 0;
}
