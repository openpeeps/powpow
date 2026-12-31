/*
 * udp_echo.c - UDP echo server and ping client on the libpowpow UDP layer.
 *
 * The C counterpart of examples/udp_echo.nim. Server mode (default) binds
 * 127.0.0.1:19111 and echoes every datagram back to its sender; --client
 * mode connects to it, sends one ping, prints the reply, and exits.
 *
 * Build (dynamic, from the repository root after building the library):
 *
 *   cc -std=c11 -Wall -Wextra -I bindings/c/include \
 *      bindings/c/examples/udp_echo.c -L dist/lib -lpowpow \
 *      -Wl,-rpath,$PWD/dist/lib -o /tmp/powpow_udp_echo
 *
 * (Static: add -DPOWPOW_STATIC and link dist/lib/libpowpow.a plus the
 * platform libraries listed in bindings/README.md.)
 *
 * Run:
 *
 *   /tmp/powpow_udp_echo                 # server
 *   /tmp/powpow_udp_echo --client        # ping client (another terminal)
 *   echo "hello udp" | nc -u -w1 127.0.0.1 19111
 */

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "powpow.h"

#define HOST "127.0.0.1"
#define UDP_PORT 19111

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

static void die(const char *what, powpow_status_t status)
{
  fprintf(stderr, "%s failed (%d): %s\n", what, (int)status,
          powpow_last_error());
  exit(1);
}

/* ── Server ──────────────────────────────────────────────────────────────── */

static void server_on_data(powpow_udp_socket_t *sock,
                           const powpow_string_t *sender_ip,
                           uint16_t sender_port,
                           const uint8_t *data, size_t len,
                           void *userdata)
{
  (void)userdata;
  printf("from %.*s:%u: %.*s\n", (int)sender_ip->len, sender_ip->data,
         (unsigned)sender_port, (int)len, (char *)data);
  /* sender_ip is a borrowed view, not NUL terminated: copy it out before
   * using it as the C string address argument of send_to. */
  char ip[64];
  if (sender_ip->len >= sizeof ip) {
    return;
  }
  memcpy(ip, sender_ip->data, sender_ip->len);
  ip[sender_ip->len] = '\0';

  int64_t sent = 0;
  powpow_status_t st =
    powpow_udp_socket_send_to(sock, data, len, ip, sender_port, &sent);
  if (st != POWPOW_OK) {
    fprintf(stderr, "send_to failed: %s\n", powpow_last_error());
  } else {
    printf("echoed %lld bytes\n", (long long)sent);
  }
  fflush(stdout);
}

static int run_server(void)
{
  powpow_loop_options_t loop_opts;
  powpow_loop_t *loop = NULL;
  powpow_udp_socket_t *sock = NULL;
  powpow_status_t st;

  st = powpow_loop_options_init(&loop_opts);
  if (st != POWPOW_OK) die("powpow_loop_options_init", st);
  st = powpow_loop_create(&loop_opts, &loop);
  if (st != POWPOW_OK) die("powpow_loop_create", st);
  st = powpow_udp_bind(loop, "0.0.0.0", UDP_PORT, server_on_data, NULL, &sock);
  if (st != POWPOW_OK) die("powpow_udp_bind", st);

  signal(SIGINT, on_signal);
  signal(SIGTERM, on_signal);
  uint64_t timer_id = 0;
  st = powpow_loop_add_interval(loop, 50, check_stop_timer, loop, &timer_id);
  if (st != POWPOW_OK) die("powpow_loop_add_interval", st);

  printf("powpow UDP echo listening on 0.0.0.0:%d\n", UDP_PORT);
  fflush(stdout);

  st = powpow_loop_run(loop);
  if (st != POWPOW_OK) die("powpow_loop_run", st);

  powpow_udp_socket_destroy(sock);
  powpow_loop_destroy(loop);
  return 0;
}

/* ── Client ──────────────────────────────────────────────────────────────── */

typedef struct client_ctx {
  powpow_loop_t *loop;
  powpow_udp_socket_t *sock;
} client_ctx_t;

static void client_on_data(powpow_udp_socket_t *sock,
                           const powpow_string_t *sender_ip,
                           uint16_t sender_port,
                           const uint8_t *data, size_t len,
                           void *userdata)
{
  (void)sock;
  (void)sender_ip;
  (void)sender_port;
  (void)userdata;
  printf("echo reply: %.*s\n", (int)len, (char *)data);
  fflush(stdout);
}

static void client_timeout(void *userdata, uint64_t timer_id)
{
  (void)timer_id;
  client_ctx_t *ctx = (client_ctx_t *)userdata;
  powpow_udp_socket_destroy(ctx->sock);
  powpow_loop_stop(ctx->loop);
}

static int run_client(void)
{
  powpow_loop_options_t loop_opts;
  powpow_loop_t *loop = NULL;
  client_ctx_t ctx;
  powpow_status_t st;

  st = powpow_loop_options_init(&loop_opts);
  if (st != POWPOW_OK) die("powpow_loop_options_init", st);
  st = powpow_loop_create(&loop_opts, &loop);
  if (st != POWPOW_OK) die("powpow_loop_create", st);
  ctx.loop = loop;
  ctx.sock = NULL;

  st = powpow_udp_connect(loop, HOST, UDP_PORT, client_on_data, NULL, &ctx.sock);
  if (st != POWPOW_OK) die("powpow_udp_connect", st);

  const char *ping = "ping from powpow!";
  int64_t sent = 0;
  st = powpow_udp_socket_send(ctx.sock, (const uint8_t *)ping, strlen(ping),
                              &sent);
  if (st != POWPOW_OK) die("powpow_udp_socket_send", st);
  printf("sent %lld bytes, waiting for reply\n", (long long)sent);

  uint64_t timer_id = 0;
  st = powpow_loop_add_timer(loop, 2000, client_timeout, &ctx, &timer_id);
  if (st != POWPOW_OK) die("powpow_loop_add_timer", st);

  st = powpow_loop_run(loop);
  if (st != POWPOW_OK) die("powpow_loop_run", st);

  powpow_loop_destroy(loop);
  return 0;
}

int main(int argc, char **argv)
{
  if (argc > 1 && strcmp(argv[1], "--client") == 0) {
    return run_client();
  }
  return run_server();
}
