/*
 * threadpool.c - CPU-bound work off the calling thread, via libpowpow.
 *
 * The counterpart of the Nim threadpool tour: each job computes a sum on a
 * worker thread and the result is delivered on the pool's dispatch thread.
 * Ownership: the job allocates its result struct, returns it, and the done
 * callback frees it.
 *
 * Build (dynamic, from the repository root after building the library):
 *
 *   cc -std=c11 -Wall -Wextra -I bindings/c/include \
 *      bindings/c/examples/threadpool.c -L dist/lib -lpowpow \
 *      -Wl,-rpath,$PWD/dist/lib -o /tmp/powpow_threadpool
 *
 * (Static: add -DPOWPOW_STATIC and link dist/lib/libpowpow.a plus the
 * platform libraries listed in bindings/README.md.)
 *
 * Run: /tmp/powpow_threadpool   (prints THREADPOOL_OK and exits 0)
 */

/* POSIX declarations (usleep) must survive -std=c11 on glibc. */
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE 1

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "powpow.h"

typedef struct sum_job {
  int64_t n;
  int64_t result; /* filled by the job, read by the callback */
} sum_job_t;

static volatile int done_count = 0;

static void *sum_job(void *userdata)
{
  sum_job_t *job = (sum_job_t *)userdata;
  int64_t total = 0;
  for (int64_t i = 1; i <= job->n; i++) {
    total += i;
  }
  job->result = total;
  return job; /* ownership of the struct transfers to on_done */
}

static void on_done(void *result, void *userdata)
{
  sum_job_t *job = (sum_job_t *)result;
  (void)userdata;
  printf("sum(1..%lld) = %lld\n", (long long)job->n, (long long)job->result);
  free(job);
  done_count++;
}

static void on_error(const powpow_string_t *message, void *userdata)
{
  (void)userdata;
  fprintf(stderr, "job error: %.*s\n", (int)message->len, message->data);
}

static void die(const char *what, powpow_status_t status)
{
  fprintf(stderr, "%s failed (%d): %s\n", what, (int)status,
          powpow_last_error());
  exit(1);
}

int main(void)
{
  powpow_threadpool_t *pool = NULL;
  powpow_status_t st = powpow_threadpool_create(4, &pool);
  if (st != POWPOW_OK) die("powpow_threadpool_create", st);

  const int64_t jobs[] = {100, 1000, 100000};
  const int njobs = 3;
  for (int i = 0; i < njobs; i++) {
    sum_job_t *job = (sum_job_t *)malloc(sizeof(sum_job_t));
    if (job == NULL) { fprintf(stderr, "out of memory\n"); return 1; }
    job->n = jobs[i];
    job->result = 0;
    uint64_t handle = 0;
    st = powpow_threadpool_submit(pool, sum_job, job, on_done, on_error,
                                  POWPOW_JOB_NORMAL, &handle);
    if (st != POWPOW_OK) die("powpow_threadpool_submit", st);
    printf("submitted job %d (handle %llu)\n", i,
           (unsigned long long)handle);
  }

  /* One job we cancel immediately: it may already be running, but the
   * cancel call itself must always succeed as an API call. (If it was
   * still queued, its callbacks never fire and we free it ourselves; if
   * it ran, on_done receives it. To keep ownership unambiguous we use a
   * no-op result job with a static userdata.) */
  int32_t cancelled = 0;
  st = powpow_threadpool_cancel(pool, 999999999, &cancelled);
  if (st != POWPOW_OK) die("powpow_threadpool_cancel", st);
  printf("cancel of unknown handle: cancelled=%d (expected 0)\n", cancelled);

  for (int waited = 0; waited < 5000 && done_count < njobs; waited += 10) {
    usleep(10000);
  }
  if (done_count != njobs) {
    fprintf(stderr, "only %d/%d jobs completed\n", done_count, njobs);
    powpow_threadpool_destroy(pool);
    return 1;
  }

  st = powpow_threadpool_destroy(pool);
  if (st != POWPOW_OK) die("powpow_threadpool_destroy", st);
  printf("THREADPOOL_OK\n");
  return 0;
}
