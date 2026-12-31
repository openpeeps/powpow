/*
 * os_signal.c - real OS signals delivered through the loop by libpowpow.
 *
 * Counterpart of the watchOsSignal pattern in powpow/signal.nim: no
 * global signal handlers in host code, the relay bridges SIGTERM/SIGINT
 * onto the loop and stops it cleanly.
 *
 * Build (dynamic, from the repository root after building the library):
 *
 *   cc -std=c11 -Wall -Wextra -I bindings/c/include \
 *      bindings/c/examples/os_signal.c -L dist/lib -lpowpow \
 *      -Wl,-rpath,$PWD/dist/lib -o /tmp/powpow_os_signal
 *
 * (Static: add -DPOWPOW_STATIC and link dist/lib/libpowpow.a plus the
 * platform libraries listed in bindings/README.md.)
 *
 * Run: /tmp/powpow_os_signal       then: kill -TERM <pid>
 * Prints OS_SIGNAL_OK and exits 0 on SIGTERM or SIGINT.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if defined(_WIN32)
#include <process.h>
#else
#include <unistd.h>
#endif

#include "powpow.h"

typedef struct os_app {
  powpow_loop_t *loop;
  int got_signal;
} os_app_t;

static void on_os_signal(uint32_t signal_id, void *userdata)
{
  os_app_t *app = (os_app_t *)userdata;
  app->got_signal = (int)signal_id;
  printf("OS signal %u received on the loop, stopping\n",
         (unsigned)signal_id);
  fflush(stdout);
  powpow_loop_stop(app->loop);
}

static void die(const char *what, powpow_status_t status)
{
  fprintf(stderr, "%s failed (%d): %s\n", what, (int)status,
          powpow_last_error());
  exit(1);
}

int main(void)
{
  os_app_t app;
  memset(&app, 0, sizeof app);

  powpow_loop_t *loop = NULL;
  powpow_signal_relay_t *relay = NULL;
  powpow_status_t st = powpow_loop_create(NULL, &loop);
  if (st != POWPOW_OK) die("powpow_loop_create", st);
  app.loop = loop;

  st = powpow_signal_relay_create_os(loop, &relay);
  if (st != POWPOW_OK) die("powpow_signal_relay_create_os", st);

  powpow_signal_listener_t *listener = NULL;
  st = powpow_signal_relay_listen_os(relay, POWPOW_SIGNAL_TERM, 0,
                                    on_os_signal, &app, &listener);
  if (st != POWPOW_OK) die("powpow_signal_relay_listen_os(TERM)", st);
  st = powpow_signal_relay_listen_os(relay, POWPOW_SIGNAL_INT, 0,
                                    on_os_signal, &app, &listener);
  if (st != POWPOW_OK) die("powpow_signal_relay_listen_os(INT)", st);

  const int32_t watch[2] = {POWPOW_SIGNAL_TERM, POWPOW_SIGNAL_INT};
  st = powpow_signal_relay_watch_os_signals(relay, watch, 2);
  if (st != POWPOW_OK) die("powpow_signal_relay_watch_os_signals", st);

  printf("waiting for SIGTERM or SIGINT (pid %d)\n", (int)getpid());
  fflush(stdout);

  st = powpow_loop_run(loop);
  if (st != POWPOW_OK) die("powpow_loop_run", st);

  powpow_signal_listener_unlisten(listener);
  powpow_signal_relay_destroy(relay);
  powpow_loop_destroy(loop);

  if (app.got_signal != 0) {
    printf("OS_SIGNAL_OK\n");
    return 0;
  }
  return 1;
}
