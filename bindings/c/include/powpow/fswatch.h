/*
 * powpow/fswatch.h - file system watching on a powpow loop.
 *
 * Watches one path (file or directory) for changes using the platform
 * backend (kqueue on macOS/BSD, inotify on Linux, ReadDirectoryChangesW
 * with a polling fallback on Windows) and delivers coalesced event
 * bitmasks on the loop thread. `recursive` is honored by the Windows
 * native backend and the polling fallback; kqueue/inotify watch only the
 * given path itself for now, matching the Nim library.
 */

#ifndef POWPOW_FSWATCH_H
#define POWPOW_FSWATCH_H

#include <stddef.h>
#include <stdint.h>

#include "core.h"
#include "loop.h"

#if defined(__cplusplus)
extern "C" {
#endif

typedef struct powpow_fswatch_watcher powpow_fswatch_watcher_t;

/* Change kind bits delivered to the watcher callback. */
typedef enum powpow_fswatch_event {
  POWPOW_FSWATCH_MODIFIED = 1u << 0,
  POWPOW_FSWATCH_CREATED = 1u << 1,
  POWPOW_FSWATCH_DELETED = 1u << 2,
  POWPOW_FSWATCH_RENAMED = 1u << 3,
  POWPOW_FSWATCH_ATTRIB = 1u << 4,
  POWPOW_FSWATCH_LINK_COUNT = 1u << 5,
  POWPOW_FSWATCH_REVOKE = 1u << 6
} powpow_fswatch_event_t;

/* Change callback, on the loop thread. `events` is a bitmask of the above. */
typedef void (*powpow_fswatch_callback)(powpow_fswatch_watcher_t *watcher,
                                        uint32_t events,
                                        void *userdata);

/*
 * Watch `path` (NUL terminated, must exist). `recursive` non-zero watches
 * subtrees where the backend supports it. `debounce_ms` coalesces bursts:
 * 0 delivers immediately, greater than 0 batches events per interval.
 * `cb` may be NULL (events are then dropped; rarely useful).
 * On success *out_watcher owns the handle; release it with
 * powpow_fswatch_watcher_destroy(). A path that cannot be watched returns
 * POWPOW_ERR_NOT_FOUND.
 */
POWPOW_API powpow_status_t powpow_fswatch_watcher_create(
  powpow_loop_t *loop,
  const char *path,
  int32_t recursive,
  int32_t debounce_ms,
  powpow_fswatch_callback cb,
  void *userdata,
  powpow_fswatch_watcher_t **out_watcher);

/*
 * Destroy a watcher handle: stop watching and free the handle. NULL is
 * accepted and does nothing. Call after the loop has stopped or from the
 * loop thread.
 */
POWPOW_API powpow_status_t powpow_fswatch_watcher_destroy(
  powpow_fswatch_watcher_t *watcher);

/*
 * The watched path (borrowed view into watcher storage, valid until the
 * watcher is destroyed).
 */
POWPOW_API powpow_status_t powpow_fswatch_watcher_path(
  powpow_fswatch_watcher_t *watcher,
  powpow_string_t *out);

#if defined(__cplusplus)
}
#endif

#endif /* POWPOW_FSWATCH_H */
