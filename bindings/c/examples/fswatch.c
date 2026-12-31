/*
 * fswatch.c - watching one file for changes with libpowpow.
 *
 * The C counterpart of examples/fswatch.nim: creates the watched file,
 * appends to it from a loop timer one second in, prints the change
 * events, and exits cleanly once a modification is observed.
 *
 * Build (dynamic, from the repository root after building the library):
 *
 *   cc -std=c11 -Wall -Wextra -I bindings/c/include \
 *      bindings/c/examples/fswatch.c -L dist/lib -lpowpow \
 *      -Wl,-rpath,$PWD/dist/lib -o /tmp/powpow_fswatch
 *
 * (Static: add -DPOWPOW_STATIC and link dist/lib/libpowpow.a plus the
 * platform libraries listed in bindings/README.md.)
 *
 * Run: /tmp/powpow_fswatch [path]     (default /tmp/powpow-c-fswatch.txt)
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "powpow.h"

typedef struct watch_app {
  powpow_loop_t *loop;
  const char *path;
  int saw_modified;
} watch_app_t;

static void print_events(uint32_t events)
{
  if (events & POWPOW_FSWATCH_MODIFIED) printf("  modified\n");
  if (events & POWPOW_FSWATCH_CREATED) printf("  created\n");
  if (events & POWPOW_FSWATCH_DELETED) printf("  deleted\n");
  if (events & POWPOW_FSWATCH_RENAMED) printf("  renamed\n");
  if (events & POWPOW_FSWATCH_ATTRIB) printf("  attrib changed\n");
  if (events & POWPOW_FSWATCH_LINK_COUNT) printf("  link count changed\n");
  if (events & POWPOW_FSWATCH_REVOKE) printf("  revoked\n");
  fflush(stdout);
}

static void on_change(powpow_fswatch_watcher_t *watcher, uint32_t events,
                      void *userdata)
{
  watch_app_t *app = (watch_app_t *)userdata;
  powpow_string_t path = {0};
  powpow_fswatch_watcher_path(watcher, &path);
  printf("Event on %.*s:\n", (int)path.len, path.data ? path.data : "?");
  print_events(events);
  if ((events & POWPOW_FSWATCH_MODIFIED) != 0) {
    app->saw_modified = 1;
    powpow_loop_stop(app->loop);
  }
}

static void append_once(void *userdata, uint64_t timer_id)
{
  (void)timer_id;
  watch_app_t *app = (watch_app_t *)userdata;
  FILE *f = fopen(app->path, "a");
  if (f != NULL) {
    fputs("hello from fswatch.c\n", f);
    fclose(f);
  }
}

static void watchdog(void *userdata, uint64_t timer_id)
{
  (void)userdata;
  (void)timer_id;
  fprintf(stderr, "watchdog timeout: no modification event seen\n");
  exit(2);
}

static void die(const char *what, powpow_status_t status)
{
  fprintf(stderr, "%s failed (%d): %s\n", what, (int)status,
          powpow_last_error());
  exit(1);
}

int main(int argc, char **argv)
{
  watch_app_t app;
  memset(&app, 0, sizeof app);
  app.path = argc > 1 ? argv[1] : "/tmp/powpow-c-fswatch.txt";

  FILE *seed = fopen(app.path, "w");
  if (seed == NULL) {
    fprintf(stderr, "cannot create %s\n", app.path);
    return 1;
  }
  fputs("test\n", seed);
  fclose(seed);

  powpow_loop_t *loop = NULL;
  powpow_fswatch_watcher_t *watcher = NULL;
  powpow_status_t st = powpow_loop_create(NULL, &loop);
  if (st != POWPOW_OK) die("powpow_loop_create", st);
  app.loop = loop;

  st = powpow_fswatch_watcher_create(loop, app.path, 0, 0, on_change, &app,
                                     &watcher);
  if (st != POWPOW_OK) die("powpow_fswatch_watcher_create", st);

  uint64_t tid = 0;
  st = powpow_loop_add_timer(loop, 1000, append_once, &app, &tid);
  if (st != POWPOW_OK) die("powpow_loop_add_timer", st);
  st = powpow_loop_add_timer(loop, 8000, watchdog, NULL, &tid);
  if (st != POWPOW_OK) die("powpow_loop_add_timer(watchdog)", st);

  printf("Watching %s for changes...\n", app.path);
  fflush(stdout);

  st = powpow_loop_run(loop);
  if (st != POWPOW_OK) die("powpow_loop_run", st);

  powpow_fswatch_watcher_destroy(watcher);
  powpow_loop_destroy(loop);

  if (app.saw_modified) {
    printf("FSWATCH_OK\n");
    return 0;
  }
  return 1;
}
