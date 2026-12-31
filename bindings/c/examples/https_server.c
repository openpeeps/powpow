/*
 * https_server.c - an HTTPS server written against libpowpow.
 *
 * The counterpart of examples/tls_server.nim: the same HTTP handler, served
 * over implicit TLS through a powpow_tls_context_t attached to the server.
 *
 * Generate a self-signed certificate first:
 *
 *   openssl req -x509 -newkey rsa:2048 -nodes \
 *     -keyout key.pem -out cert.pem -days 365 -subj /CN=localhost
 *
 * Build (dynamic, from the repository root after building the library):
 *
 *   cc -std=c11 -Wall -Wextra -I bindings/c/include \
 *      bindings/c/examples/https_server.c -L dist/lib -lpowpow \
 *      -Wl,-rpath,$PWD/dist/lib -o /tmp/powpow_https_server
 *
 * (Static: add -DPOWPOW_STATIC and link dist/lib/libpowpow.a plus the
 * platform libraries listed in bindings/README.md.)
 *
 * Run:
 *
 *   /tmp/powpow_https_server [cert.pem] [key.pem]   # https://127.0.0.1:19443
 *   curl -k https://127.0.0.1:19443/hello
 *   curl -k -X POST -d 'secure payload' https://127.0.0.1:19443/echo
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

static void on_request(powpow_http_request_t *req,
                       powpow_http_response_t *res,
                       void *userdata)
{
  (void)userdata;
  powpow_string_t path = {0};
  powpow_http_request_path(req, &path);
  powpow_http_method_t method = powpow_http_request_method(req);

  powpow_http_response_header(res, POWPOW_STRING_LITERAL("Content-Type"),
                              POWPOW_STRING_LITERAL("text/plain; charset=utf-8"));

  if (method == POWPOW_HTTP_METHOD_GET && view_eq(path, "/hello")) {
    powpow_http_response_status(res, POWPOW_HTTP_OK);
    powpow_http_response_send_text(res, "hello over TLS!");
  } else if (method == POWPOW_HTTP_METHOD_POST && view_eq(path, "/echo")) {
    powpow_string_t body = {0};
    powpow_http_request_body(req, &body);
    char reply[1024];
    size_t prefix = 6; /* strlen("echo: ") */
    size_t body_len = body.len;
    if (body_len > sizeof reply - prefix) {
      body_len = sizeof reply - prefix;
    }
    memcpy(reply, "echo: ", prefix);
    if (body_len > 0) {
      memcpy(reply + prefix, body.data, body_len);
    }
    powpow_http_response_status(res, POWPOW_HTTP_OK);
    powpow_http_response_send(res, (const uint8_t *)reply, prefix + body_len);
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

int main(int argc, char **argv)
{
  const char *cert_file = argc > 1 ? argv[1] : "cert.pem";
  const char *key_file = argc > 2 ? argv[2] : "key.pem";

  powpow_loop_options_t loop_opts;
  powpow_http_server_options_t server_opts;
  powpow_loop_t *loop = NULL;
  powpow_http_server_t *server = NULL;
  powpow_tls_context_t *tls = NULL;
  powpow_status_t st;

  st = powpow_loop_options_init(&loop_opts);
  if (st != POWPOW_OK) die("powpow_loop_options_init", st);
  st = powpow_http_server_options_init(&server_opts);
  if (st != POWPOW_OK) die("powpow_http_server_options_init", st);
  st = powpow_loop_create(&loop_opts, &loop);
  if (st != POWPOW_OK) die("powpow_loop_create", st);
  st = powpow_http_server_create(loop, &server_opts, &server);
  if (st != POWPOW_OK) die("powpow_http_server_create", st);

  st = powpow_tls_server_context_create(cert_file, key_file, &tls);
  if (st != POWPOW_OK) die("powpow_tls_server_context_create", st);
  st = powpow_http_server_set_tls_context(server, tls);
  if (st != POWPOW_OK) die("powpow_http_server_set_tls_context", st);
  st = powpow_http_server_start(server, "127.0.0.1", 19443, on_request, NULL);
  if (st != POWPOW_OK) die("powpow_http_server_start", st);

  signal(SIGINT, on_signal);
  signal(SIGTERM, on_signal);

  uint64_t timer_id = 0;
  st = powpow_loop_add_interval(loop, 50, check_stop_timer, loop, &timer_id);
  if (st != POWPOW_OK) die("powpow_loop_add_interval", st);

  printf("powpow HTTPS server listening on https://127.0.0.1:19443\n");
  fflush(stdout);

  st = powpow_loop_run(loop);
  if (st != POWPOW_OK) die("powpow_loop_run", st);

  powpow_http_server_destroy(server);
  powpow_tls_context_destroy(tls);
  powpow_loop_destroy(loop);
  return 0;
}
