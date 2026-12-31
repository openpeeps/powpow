/*
 * ws_client.c - a WebSocket client on the libpowpow client API.
 *
 * Connects (default ws://127.0.0.1:19001/ against the standalone
 * ws_server example), sends one text message on open, prints the echo
 * reply, closes cleanly, and exits. Optional arguments override the
 * target: ws_client [host] [port] [path].
 *
 * Build (dynamic, from the repository root after building the library):
 *
 *   cc -std=c11 -Wall -Wextra -I bindings/c/include \
 *      bindings/c/examples/ws_client.c -L dist/lib -lpowpow \
 *      -Wl,-rpath,$PWD/dist/lib -o /tmp/powpow_ws_client
 *
 * (Static: add -DPOWPOW_STATIC and link dist/lib/libpowpow.a plus the
 * platform libraries listed in bindings/README.md.)
 *
 * Run (with ws_server or ws_upgrade_server listening):
 *
 *   /tmp/powpow_ws_client
 *   /tmp/powpow_ws_client 127.0.0.1 19000 /ws
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "powpow.h"

typedef struct client_app {
  powpow_loop_t *loop;
  int echoed;
} client_app_t;

static void on_open(powpow_ws_connection_t *conn, void *userdata)
{
  (void)userdata;
  printf("WS open\n");
  powpow_ws_connection_send_text(conn, "hello from C client");
}

static void on_message(powpow_ws_connection_t *conn, int32_t kind,
                       const uint8_t *data, size_t len, void *userdata)
{
  client_app_t *app = (client_app_t *)userdata;
  printf("WS message (kind=%d): %.*s\n", (int)kind, (int)len, (char *)data);
  /* Stay open for the echo reply; close only once it arrives. */
  if (len >= 5 && memcmp(data, "echo:", 5) == 0) {
    app->echoed = 1;
    powpow_ws_connection_close(conn, 1000, POWPOW_STRING_LITERAL("done"));
  }
}

static void on_close(powpow_ws_connection_t *conn, uint16_t code,
                     const powpow_string_t *reason, void *userdata)
{
  (void)conn;
  client_app_t *app = (client_app_t *)userdata;
  printf("WS closed (code=%u, reason=\"%.*s\")\n", (unsigned)code,
         (int)reason->len, reason->data ? reason->data : "");
  powpow_loop_stop(app->loop);
}

static void on_error(powpow_ws_connection_t *conn,
                     const powpow_string_t *message, void *userdata)
{
  (void)conn;
  client_app_t *app = (client_app_t *)userdata;
  fprintf(stderr, "WS error: %.*s\n", (int)message->len, message->data);
  powpow_loop_stop(app->loop);
}

static void watchdog(void *userdata, uint64_t timer_id)
{
  (void)userdata;
  (void)timer_id;
  fprintf(stderr, "watchdog timeout\n");
  exit(2);
}

int main(int argc, char **argv)
{
  const char *host = argc > 1 ? argv[1] : "127.0.0.1";
  uint16_t port = argc > 2 ? (uint16_t)atoi(argv[2]) : 19001;
  const char *path = argc > 3 ? argv[3] : "/";

  client_app_t app;
  memset(&app, 0, sizeof app);

  powpow_loop_t *loop = NULL;
  powpow_ws_connection_t *conn = NULL;
  powpow_status_t st = powpow_loop_create(NULL, &loop);
  if (st != POWPOW_OK) {
    fprintf(stderr, "loop_create failed: %s\n", powpow_last_error());
    return 1;
  }
  app.loop = loop;

  uint64_t timer_id = 0;
  st = powpow_loop_add_timer(loop, 8000, watchdog, NULL, &timer_id);
  if (st != POWPOW_OK) {
    fprintf(stderr, "add_timer failed: %s\n", powpow_last_error());
    return 1;
  }

  st = powpow_ws_connect(loop, host, port, path, NULL, on_open, on_message,
                         on_close, on_error, &app, &conn);
  if (st != POWPOW_OK) {
    fprintf(stderr, "ws_connect failed: %s\n", powpow_last_error());
    return 1;
  }
  (void)conn; /* handle delivered to callbacks; invalid after on_close */

  st = powpow_loop_run(loop);
  if (st != POWPOW_OK) {
    fprintf(stderr, "loop_run failed: %s\n", powpow_last_error());
    return 1;
  }

  powpow_loop_destroy(loop);
  if (app.echoed) {
    printf("WS_CLIENT_OK\n");
    return 0;
  }
  fprintf(stderr, "no echo received\n");
  return 1;
}
