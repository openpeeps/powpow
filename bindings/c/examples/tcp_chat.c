/*
 * tcp_chat.c - a multi-client TCP chat room on the raw libpowpow TCP layer.
 *
 * The C counterpart of examples/tcp_chat.nim. Connected clients are kept in
 * a plain array and every message is broadcast to everyone else; a
 * connection handle stays valid in the array until its close callback.
 *
 * Build (dynamic, from the repository root after building the library):
 *
 *   cc -std=c11 -Wall -Wextra -I bindings/c/include \
 *      bindings/c/examples/tcp_chat.c -L dist/lib -lpowpow \
 *      -Wl,-rpath,$PWD/dist/lib -o /tmp/powpow_tcp_chat
 *
 * (Static: add -DPOWPOW_STATIC and link dist/lib/libpowpow.a plus the
 * platform libraries listed in bindings/README.md.)
 *
 * Run:
 *
 *   /tmp/powpow_tcp_chat
 *   nc 127.0.0.1 19110        # in one or more other terminals
 *
 * Stop with Ctrl+C.
 */

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "powpow.h"

#define MAX_CLIENTS 128
#define CHAT_PORT 19110

static volatile sig_atomic_t stop_requested = 0;

typedef struct client_entry {
  powpow_tcp_connection_t *conn;
  int32_t fd; /* captured at accept: the fd reads -1 by close-callback time */
} client_entry_t;

static client_entry_t clients[MAX_CLIENTS];
static size_t client_count = 0;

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

static int32_t conn_fd(powpow_tcp_connection_t *conn)
{
  int32_t fd = -1;
  powpow_tcp_connection_fd(conn, &fd);
  return fd;
}

static void broadcast(powpow_tcp_connection_t *from, const char *text,
                      size_t len)
{
  for (size_t i = 0; i < client_count; i++) {
    if (clients[i].conn != from) {
      int64_t sent = 0;
      powpow_tcp_connection_send(clients[i].conn, (const uint8_t *)text, len,
                                 &sent);
    }
  }
}

static void on_accept(powpow_tcp_connection_t *conn, void *userdata)
{
  (void)userdata;
  if (client_count < MAX_CLIENTS) {
    clients[client_count].conn = conn;
    clients[client_count].fd = conn_fd(conn);
    client_count++;
  }
  printf("client joined (fd=%d, total=%zu)\n", conn_fd(conn), client_count);
  char msg[64];
  int n = snprintf(msg, sizeof msg, "* client %d joined\n", conn_fd(conn));
  if (n > 0) {
    broadcast(conn, msg, (size_t)n);
  }
}

static void on_data(powpow_tcp_connection_t *conn, const uint8_t *data,
                    size_t len, void *userdata)
{
  (void)userdata;
  printf("fd=%d says: %.*s\n", conn_fd(conn), (int)len, (char *)data);
  char msg[4096];
  int prefix = snprintf(msg, sizeof msg, "<%d> ", conn_fd(conn));
  if (prefix < 0) {
    return;
  }
  size_t room = sizeof msg - (size_t)prefix;
  size_t take = len < room ? len : room;
  memcpy(msg + prefix, data, take);
  broadcast(conn, msg, (size_t)prefix + take);
}

static void on_close(powpow_tcp_connection_t *conn, void *userdata)
{
  (void)userdata;
  int32_t fd = conn_fd(conn);
  for (size_t i = 0; i < client_count; i++) {
    if (clients[i].conn == conn) {
      fd = clients[i].fd;
      clients[i] = clients[client_count - 1];
      client_count--;
      break;
    }
  }
  printf("client left (fd=%d, total=%zu)\n", fd, client_count);
  char msg[64];
  int n = snprintf(msg, sizeof msg, "* client %d left\n", fd);
  if (n > 0) {
    broadcast(conn, msg, (size_t)n);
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
  powpow_tcp_server_options_t server_opts;
  powpow_loop_t *loop = NULL;
  powpow_tcp_server_t *server = NULL;
  powpow_status_t st;

  st = powpow_loop_options_init(&loop_opts);
  if (st != POWPOW_OK) die("powpow_loop_options_init", st);
  st = powpow_tcp_server_options_init(&server_opts);
  if (st != POWPOW_OK) die("powpow_tcp_server_options_init", st);
  st = powpow_loop_create(&loop_opts, &loop);
  if (st != POWPOW_OK) die("powpow_loop_create", st);
  st = powpow_tcp_server_create(loop, &server_opts, on_accept, on_data,
                                on_close, NULL, &server);
  if (st != POWPOW_OK) die("powpow_tcp_server_create", st);
  st = powpow_tcp_server_listen(server, "127.0.0.1", CHAT_PORT);
  if (st != POWPOW_OK) die("powpow_tcp_server_listen", st);

  signal(SIGINT, on_signal);
  signal(SIGTERM, on_signal);

  uint64_t timer_id = 0;
  st = powpow_loop_add_interval(loop, 50, check_stop_timer, loop, &timer_id);
  if (st != POWPOW_OK) die("powpow_loop_add_interval", st);

  printf("powpow TCP chat listening on 127.0.0.1:%d\n", CHAT_PORT);
  printf("Connect with: nc 127.0.0.1 %d\n", CHAT_PORT);
  fflush(stdout);

  st = powpow_loop_run(loop);
  if (st != POWPOW_OK) die("powpow_loop_run", st);

  powpow_tcp_server_destroy(server);
  powpow_loop_destroy(loop);
  return 0;
}
