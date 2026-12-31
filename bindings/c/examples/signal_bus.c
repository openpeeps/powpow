/*
 * signal_bus.c - the libpowpow signal relay on a timer-driven loop.
 *
 * The counterpart of examples/signal_bus.nim, minus the HTTP endpoint:
 * permanent and once-only subscribers on integer signal ids, explicit
 * unlisten, all driven by loop timers so the demo is self-contained.
 * Delivery is deferred onto the loop by emit, exactly as in Nim.
 *
 * Build (dynamic, from the repository root after building the library):
 *
 *   cc -std=c11 -Wall -Wextra -I bindings/c/include \
 *      bindings/c/examples/signal_bus.c -L dist/lib -lpowpow \
 *      -Wl,-rpath,$PWD/dist/lib -o /tmp/powpow_signal_bus
 *
 * (Static: add -DPOWPOW_STATIC and link dist/lib/libpowpow.a plus the
 * platform libraries listed in bindings/README.md.)
 *
 * Run: /tmp/powpow_signal_bus   (prints SIGNAL_BUS_OK and exits)
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "powpow.h"

typedef struct bus_app {
  powpow_loop_t *loop;
  powpow_signal_listener_t *listener4;
  int counter;
  int seen1, seen3;
} bus_app_t;

static void on_sig1(uint32_t signal_id, void *userdata)
{
  bus_app_t *app = (bus_app_t *)userdata;
  printf("event #%u received\n", (unsigned)signal_id);
  app->seen1++;
}

static void on_sig3_once(uint32_t signal_id, void *userdata)
{
  bus_app_t *app = (bus_app_t *)userdata;
  printf("event #%u received (once-only listener, now unsubscribed)\n",
         (unsigned)signal_id);
  app->seen3++;
}

static void on_sig4(uint32_t signal_id, void *userdata)
{
  bus_app_t *app = (bus_app_t *)userdata;
  app->counter++;
  printf("event #%u received (count=%d)\n", (unsigned)signal_id, app->counter);
  if (app->counter >= 2 && app->listener4 != NULL) {
    powpow_signal_listener_unlisten(app->listener4);
    app->listener4 = NULL;
    printf("  unlistened from event #4\n");
  }
}

typedef struct emit_step {
  bus_app_t *app;
  powpow_signal_relay_t *relay;
  int32_t signal_id;
} emit_step_t;

static void emit_step(void *userdata, uint64_t timer_id)
{
  (void)timer_id;
  emit_step_t *step = (emit_step_t *)userdata;
  powpow_signal_relay_emit(step->relay, step->signal_id);
}

static void finish(void *userdata, uint64_t timer_id)
{
  (void)timer_id;
  bus_app_t *app = (bus_app_t *)userdata;
  /* Give deferred deliveries a turn, then stop and let main verify. */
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
  bus_app_t app;
  memset(&app, 0, sizeof app);

  powpow_loop_t *loop = NULL;
  powpow_signal_relay_t *relay = NULL;
  powpow_status_t st = powpow_loop_create(NULL, &loop);
  if (st != POWPOW_OK) die("powpow_loop_create", st);
  app.loop = loop;

  st = powpow_signal_relay_create(loop, 8, &relay);
  if (st != POWPOW_OK) die("powpow_signal_relay_create", st);

  powpow_signal_listener_t *listener = NULL;
  st = powpow_signal_relay_listen(relay, 1, 0, on_sig1, &app, &listener);
  if (st != POWPOW_OK) die("powpow_signal_relay_listen(1)", st);
  st = powpow_signal_relay_listen(relay, 3, 1, on_sig3_once, &app, &listener);
  if (st != POWPOW_OK) die("powpow_signal_relay_listen(3)", st);
  st = powpow_signal_relay_listen(relay, 4, 0, on_sig4, &app, &app.listener4);
  if (st != POWPOW_OK) die("powpow_signal_relay_listen(4)", st);

  /* Deferred emits: 1 once, 3 twice (second must not fire), 4 twice
   * (second unsubscribes), then a final emit(4) that finds nobody. */
  static emit_step_t steps[6];
  const int32_t ids[6] = {1, 3, 3, 4, 4, 4};
  for (int i = 0; i < 6; i++) {
    steps[i].app = &app;
    steps[i].relay = relay;
    steps[i].signal_id = ids[i];
    uint64_t tid = 0;
    st = powpow_loop_add_timer(loop, (uint64_t)(100 * (i + 1)), emit_step,
                              &steps[i], &tid);
    if (st != POWPOW_OK) die("powpow_loop_add_timer", st);
  }
  uint64_t finish_tid = 0;
  st = powpow_loop_add_timer(loop, 900, finish, &app, &finish_tid);
  if (st != POWPOW_OK) die("powpow_loop_add_timer(finish)", st);

  st = powpow_loop_run(loop);
  if (st != POWPOW_OK) die("powpow_loop_run", st);

  if (app.listener4 != NULL) {
    powpow_signal_listener_unlisten(app.listener4);
  }
  powpow_signal_relay_destroy(relay);
  powpow_loop_destroy(loop);

  if (app.seen1 == 1 && app.seen3 == 1 && app.counter == 2) {
    printf("SIGNAL_BUS_OK\n");
    return 0;
  }
  fprintf(stderr, "unexpected counts: seen1=%d seen3=%d counter=%d\n",
          app.seen1, app.seen3, app.counter);
  return 1;
}
