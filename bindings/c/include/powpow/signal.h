/*
 * powpow/signal.h - in-process signal relay and OS signal delivery.
 *
 * `SignalRelay` is a small pub/sub bus on an existing loop: listeners
 * subscribe to integer signal ids, `emit` defers delivery onto the loop
 * (callbacks always run on the loop thread, never inline in emit).
 * OS-signal relays are sized to cover real signal numbers and bridge
 * platform signals (signalfd on Linux, self-pipe on macOS/BSD, console
 * Ctrl+C on Windows) into the same bus. SIGKILL/SIGSTOP cannot be caught,
 * and crash signals (SIGSEGV and friends) are deliberately not exposed.
 */

#ifndef POWPOW_SIGNAL_H
#define POWPOW_SIGNAL_H

#include <stddef.h>
#include <stdint.h>

#include "core.h"
#include "loop.h"

#if defined(__cplusplus)
extern "C" {
#endif

typedef struct powpow_signal_relay powpow_signal_relay_t;
typedef struct powpow_signal_listener powpow_signal_listener_t;

/* OS signals understood by the relay (values are the Nim enum ordinals). */
typedef enum powpow_os_signal {
  POWPOW_SIGNAL_HUP = 1,
  POWPOW_SIGNAL_INT = 2,
  POWPOW_SIGNAL_QUIT = 3,
  POWPOW_SIGNAL_USR1 = 10,
  POWPOW_SIGNAL_USR2 = 12,
  POWPOW_SIGNAL_PIPE = 13,
  POWPOW_SIGNAL_ALARM = 14,
  POWPOW_SIGNAL_TERM = 15,
  POWPOW_SIGNAL_URGENT = 16,
  POWPOW_SIGNAL_CHILD = 17,
  POWPOW_SIGNAL_IO = 29
} powpow_os_signal_t;

/*
 * Listener callback, on the loop thread. `signal_id` is the integer id the
 * listener subscribed to (for OS listeners, the platform signal number).
 */
typedef void (*powpow_signal_callback)(uint32_t signal_id, void *userdata);

/*
 * Create a relay on `loop` (borrowed) sized for signal ids
 * `0 ..< max_signals` (must be greater than 0). On success *out_relay owns
 * the handle; release it with powpow_signal_relay_destroy().
 */
POWPOW_API powpow_status_t powpow_signal_relay_create(
  powpow_loop_t *loop,
  int32_t max_signals,
  powpow_signal_relay_t **out_relay);

/* Create a relay sized for real OS signal numbers (32 slots). */
POWPOW_API powpow_status_t powpow_signal_relay_create_os(
  powpow_loop_t *loop,
  powpow_signal_relay_t **out_relay);

/*
 * Destroy a relay handle. NULL is accepted and does nothing. The loop is
 * left alive. Listeners of this relay must be unlistened first (their
 * handles are invalid afterwards regardless).
 */
POWPOW_API powpow_status_t powpow_signal_relay_destroy(
  powpow_signal_relay_t *relay);

/*
 * Subscribe `cb` to integer `signal_id`. With `once` non-zero the listener
 * is removed after its first delivery. On success *out_listener owns the
 * listener handle; release it (unsubscribe) with
 * powpow_signal_listener_unlisten(). The handle stays valid until then
 * even after a once-listener has fired.
 */
POWPOW_API powpow_status_t powpow_signal_relay_listen(
  powpow_signal_relay_t *relay,
  int32_t signal_id,
  int32_t once,
  powpow_signal_callback cb,
  void *userdata,
  powpow_signal_listener_t **out_listener);

/* Subscribe to an OS signal by enum (same contract as the id form). */
POWPOW_API powpow_status_t powpow_signal_relay_listen_os(
  powpow_signal_relay_t *relay,
  int32_t os_signal,
  int32_t once,
  powpow_signal_callback cb,
  void *userdata,
  powpow_signal_listener_t **out_listener);

/*
 * Unsubscribe a listener and free its handle. NULL is accepted and does
 * nothing. The handle must not be used afterwards.
 */
POWPOW_API powpow_status_t powpow_signal_listener_unlisten(
  powpow_signal_listener_t *listener);

/*
 * Emit `signal_id`: every current listener is deferred onto the loop and
 * invoked there (never inline). `signal_id` must be in range.
 * Call on the loop thread (or before the loop starts).
 */
POWPOW_API powpow_status_t powpow_signal_relay_emit(
  powpow_signal_relay_t *relay,
  int32_t signal_id);

/*
 * Deliver the OS signal `os_signal` to this relay (emit on the loop when
 * the platform signal arrives). Idempotent; the relay must be OS-sized
 * (create_os) or otherwise large enough for the platform signal number.
 */
POWPOW_API powpow_status_t powpow_signal_relay_watch_os_signal(
  powpow_signal_relay_t *relay,
  int32_t os_signal);

/* Watch several OS signals at once (array form of the above). */
POWPOW_API powpow_status_t powpow_signal_relay_watch_os_signals(
  powpow_signal_relay_t *relay,
  const int32_t *signals,
  size_t count);

#if defined(__cplusplus)
}
#endif

#endif /* POWPOW_SIGNAL_H */
