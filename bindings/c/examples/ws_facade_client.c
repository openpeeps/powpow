/*
 * ws_facade_client.c - the reconnecting WebSocket client facade.
 *
 * The C counterpart of examples/wsclient.nim: unlike powpow_ws_connect
 * (which runs on your loop), the facade client owns a private loop driven
 * by powpow_ws_client_run() and reconnects failed attempts per policy.
 * Here: connect to the standalone ws_server example, send one message on
 * open, print the echo, close deliberately, and exit.
 *
 * Build (dynamic, from the repository root after building the library):
 *
 *   cc -std=c11 -Wall -Wextra -I bindings/c/include \
 *      bindings/c/examples/ws_facade_client.c -L dist/lib -lpowpow \
 *      -Wl,-rpath,$PWD/dist/lib -o /tmp/powpow_ws_facade_client
 *
 * (Static: add -DPOWPOW_STATIC and link dist/lib/libpowpow.a plus the
 * platform libraries listed in bindings/README.md.)
 *
 * Run (with /tmp/powpow_ws_server listening):
 *
 *   /tmp/powpow_ws_facade_client [ws-url]
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "powpow.h"

typedef struct facade_app {
  powpow_ws_client_t *client;
  int echoed;
  int errors;
} facade_app_t;

static void on_open(powpow_ws_connection_t *conn, void *userdata)
{
  facade_app_t *app = (facade_app_t *)userdata;
  (void)conn;
  printf("facade WS open\n");
  powpow_ws_client_send_text(app->client, "hello from facade client");
}

static void on_message(powpow_ws_connection_t *conn, int32_t kind,
                       const uint8_t *data, size_t len, void *userdata)
{
  facade_app_t *app = (facade_app_t *)userdata;
  (void)conn;
  printf("facade WS message (kind=%d): %.*s\n", (int)kind, (int)len,
         (char *)data);
  if (len >= 5 && memcmp(data, "echo:", 5) == 0) {
    app->echoed = 1;
    powpow_ws_client_close(app->client, 1000,
                           POWPOW_STRING_LITERAL("done"));
  }
}

static void on_close(powpow_ws_connection_t *conn, uint16_t code,
                     const powpow_string_t *reason, void *userdata)
{
  (void)conn;
  (void)userdata;
  printf("facade WS closed (code=%u, reason=\"%.*s\")\n", (unsigned)code,
         (int)reason->len, reason->data ? reason->data : "");
}

static void on_error(powpow_ws_connection_t *conn,
                     const powpow_string_t *message, void *userdata)
{
  facade_app_t *app = (facade_app_t *)userdata;
  (void)conn;
  fprintf(stderr, "facade WS error: %.*s\n", (int)message->len, message->data);
  if (++app->errors >= 5) {
    /* Give up retrying so this demo always terminates. */
    powpow_ws_client_close(app->client, 1000,
                           POWPOW_STRING_LITERAL("giving up"));
  }
}

static void on_retry(int32_t attempt, int32_t delay_ms, void *userdata)
{
  (void)userdata;
  printf("facade WS retry %d in %d ms\n", (int)attempt, (int)delay_ms);
}

static void on_giveup(int32_t attempts, void *userdata)
{
  (void)userdata;
  printf("facade WS gave up after %d attempts\n", (int)attempts);
}

static void die(const char *what, powpow_status_t status)
{
  fprintf(stderr, "%s failed (%d): %s\n", what, (int)status,
          powpow_last_error());
  exit(1);
}

int main(int argc, char **argv)
{
  const char *url = argc > 1 ? argv[1] : "ws://127.0.0.1:19001/";

  facade_app_t app;
  memset(&app, 0, sizeof app);

  powpow_ws_client_options_t opts;
  powpow_status_t st = powpow_ws_client_options_init(&opts);
  if (st != POWPOW_OK) die("powpow_ws_client_options_init", st);
  opts.max_retries = 50;

  powpow_ws_client_t *client = NULL;
  st = powpow_ws_client_create(&opts, on_open, on_message, on_close,
                               on_error, on_retry, on_giveup, &app, &client);
  if (st != POWPOW_OK) die("powpow_ws_client_create", st);
  app.client = client;

  int32_t started = 0;
  st = powpow_ws_client_connect(client, url, &started);
  if (st != POWPOW_OK) die("powpow_ws_client_connect", st);
  if (!started) {
    fprintf(stderr, "client already armed\n");
    powpow_ws_client_destroy(client);
    return 1;
  }

  st = powpow_ws_client_run(client);
  if (st != POWPOW_OK) die("powpow_ws_client_run", st);

  int64_t attempts = 0;
  powpow_ws_client_attempt_count(client, &attempts);
  printf("facade WS attempts: %lld\n", (long long)attempts);

  powpow_ws_client_destroy(client);

  if (app.echoed) {
    printf("WS_FACADE_OK\n");
    return 0;
  }
  fprintf(stderr, "no echo received\n");
  return 1;
}
