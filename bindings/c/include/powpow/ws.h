/*
 * powpow/ws.h - WebSocket (RFC 6455) servers and client connections.
 *
 * Three ways in, all sharing the same connection handles and callbacks:
 *
 *   - Standalone server (powpow_ws_server_*): a dedicated WebSocket port
 *     that performs the HTTP upgrade handshake itself.
 *   - HTTP upgrade (powpow_http_server_websocket_upgrade, declared in
 *     powpow/http_server.h): turn one HTTP handler invocation into a
 *     WebSocket connection on the same port as plain HTTP routes.
 *   - Client (powpow_ws_connect): a non-blocking connect on your own loop;
 *     the handshake runs asynchronously and on_open fires when it completes.
 *
 * Connection handles stay valid until the close callback for that
 * connection has returned (store them for broadcast-style sending, remove
 * them in on_close). Message data borrows the frame parser buffer and is
 * valid only during the message callback. All callbacks, sends, and closes
 * happen on the loop thread (connect/listen before the loop starts).
 *
 * v1 scope: standalone server, HTTP upgrade, loop-owned client, and the
 * self-managed reconnecting facade client, over TCP or TLS (pass a client
 * TLS context from powpow/tls.h for wss://). Subprotocols, extra client
 * handshake headers, and permessage-deflate offers are available through
 * the _ex option structs. WebSocket over HTTP/2 (RFC 8441) is a later
 * additive header.
 */

#ifndef POWPOW_WS_H
#define POWPOW_WS_H

#include <stddef.h>
#include <stdint.h>

#include "core.h"
#include "loop.h"
#include "tls.h"

#if defined(__cplusplus)
extern "C" {
#endif

typedef struct powpow_ws_server powpow_ws_server_t;
typedef struct powpow_ws_connection powpow_ws_connection_t;

/* Frame/message kinds delivered to the message callback (RFC 6455 opcodes). */
typedef enum powpow_ws_kind {
  POWPOW_WS_KIND_CONTINUATION = 0x0,
  POWPOW_WS_KIND_TEXT = 0x1,
  POWPOW_WS_KIND_BINARY = 0x2,
  POWPOW_WS_KIND_CLOSE = 0x8,
  POWPOW_WS_KIND_PING = 0x9,
  POWPOW_WS_KIND_PONG = 0xA
} powpow_ws_kind_t;

/* Handshake completed; the connection is ready for sends. */
typedef void (*powpow_ws_open_callback)(powpow_ws_connection_t *conn,
                                        void *userdata);

/*
 * One complete message (fragmentation is reassembled by the library) or a
 * control frame arrived. `data`/`len` borrow the parser buffer for the
 * duration of this call only.
 */
typedef void (*powpow_ws_message_callback)(powpow_ws_connection_t *conn,
                                           int32_t kind,
                                           const uint8_t *data,
                                           size_t len,
                                           void *userdata);

/*
 * The session ended (either side, or transport loss). `code` is the
 * WebSocket close code (1006 = abnormal closure), `reason` a borrowed
 * view. The handle must not be used after this callback returns.
 */
typedef void (*powpow_ws_close_callback)(powpow_ws_connection_t *conn,
                                         uint16_t code,
                                         const powpow_string_t *reason,
                                         void *userdata);

/*
 * Transport/handshake error. Message is a borrowed view. For client
 * connections, an error before on_open is terminal: the handle must not
 * be used after this callback returns (no close callback follows). An
 * error after on_open is non-terminal and on_close follows it.
 */
typedef void (*powpow_ws_error_callback)(powpow_ws_connection_t *conn,
                                         const powpow_string_t *message,
                                         void *userdata);

/*
 * Creation options for powpow_ws_server_create(). Always initialise with
 * powpow_ws_server_options_init(); see powpow_loop_options_t for the
 * struct_size convention. Pass NULL for the defaults.
 */
typedef struct powpow_ws_server_options {
  uint32_t struct_size;     /* set by powpow_ws_server_options_init() */
  int64_t max_frame_size;   /* per-frame cap, bytes (default 10 MiB) */
  int32_t ping_interval_ms; /* server keepalive pings (0 = disabled) */
  int32_t handshake_timeout_ms; /* incomplete handshakes dropped after
                                   this long (0 = 10 s default) */
  int32_t idle_timeout_ms;  /* upgraded connections closed after this much
                               silence (0 = disabled) */
  int32_t permessage_deflate; /* 1 = accept RFC 7692 permessage-deflate
                                 when the client offers it */
} powpow_ws_server_options_t;

/* Fill `opts` with the defaults described above. */
POWPOW_API powpow_status_t powpow_ws_server_options_init(
  powpow_ws_server_options_t *opts);

/*
 * Create a standalone WebSocket server on `loop` (borrowed, must outlive
 * the server). Any callback may be NULL. On success *out_server owns the
 * handle; release it with powpow_ws_server_destroy().
 */
POWPOW_API powpow_status_t powpow_ws_server_create(
  powpow_loop_t *loop,
  const powpow_ws_server_options_t *options,
  powpow_ws_open_callback on_open,
  powpow_ws_message_callback on_message,
  powpow_ws_close_callback on_close,
  powpow_ws_error_callback on_error,
  void *userdata,
  powpow_ws_server_t **out_server);

/*
 * Bind the WebSocket listen socket on `address` (NULL = "0.0.0.0") and
 * `port` (must be non-zero). Call before powpow_loop_run() or on the loop
 * thread.
 */
POWPOW_API powpow_status_t powpow_ws_server_listen(
  powpow_ws_server_t *server,
  const char *address,
  uint16_t port);

/*
 * Shut the server down: stop listening and close every connection (close
 * callbacks fire with code 1001). The handle stays valid for destroy or a
 * later listen. Idempotent.
 */
POWPOW_API powpow_status_t powpow_ws_server_stop(powpow_ws_server_t *server);

/*
 * Destroy a WebSocket server handle. NULL is accepted and does nothing.
 * Call after the loop has stopped or from the loop thread (stop semantics
 * apply), then destroy the loop separately.
 */
POWPOW_API powpow_status_t powpow_ws_server_destroy(powpow_ws_server_t *server);

/*
 * Start a non-blocking WebSocket client connection to `host`:`port` at
 * `path` (NULL or empty means "/"). DNS resolves on the loop; the upgrade
 * handshake runs asynchronously and on_open fires when it completes.
 * Pass a client TLS context as `tls_ctx` (may be NULL for plain ws://) for
 * wss://: the TLS handshake wraps the connection first, with `host` as the
 * SNI/server name. On success *out_connection receives the handle
 * immediately (before the handshake); it stays valid until on_close.
 */
POWPOW_API powpow_status_t powpow_ws_connect(
  powpow_loop_t *loop,
  const char *host,
  uint16_t port,
  const char *path,
  powpow_tls_context_t *tls_ctx,
  powpow_ws_open_callback on_open,
  powpow_ws_message_callback on_message,
  powpow_ws_close_callback on_close,
  powpow_ws_error_callback on_error,
  void *userdata,
  powpow_ws_connection_t **out_connection);

/*
 * Extended client options for powpow_ws_connect_ex(). Always initialise
 * with powpow_ws_connect_options_init(). String arrays are borrowed for
 * the call and copied by the library (NUL terminated entries).
 */
typedef struct powpow_ws_connect_options {
  uint32_t struct_size;     /* set by powpow_ws_connect_options_init() */
  int64_t max_frame_size;   /* 0 = library default (10 MiB) */
  int32_t handshake_timeout_ms; /* 0 = library default (10 s) */
  int32_t ping_interval_ms; /* client keepalive pings (0 = disabled) */
  int32_t idle_timeout_ms;  /* close after this much silence (0 = off) */
  int32_t permessage_deflate; /* 1 = offer RFC 7692 permessage-deflate */
  const char *const *protocols; /* subprotocols offered, in preference order */
  size_t protocol_count;
  const powpow_http_header_pair_t *extra_headers; /* handshake headers */
  size_t extra_header_count;
} powpow_ws_connect_options_t;

/* Fill `opts` with the defaults described above. */
POWPOW_API powpow_status_t powpow_ws_connect_options_init(
  powpow_ws_connect_options_t *opts);

/* powpow_ws_connect with extended options (NULL = defaults). */
POWPOW_API powpow_status_t powpow_ws_connect_ex(
  powpow_loop_t *loop,
  const char *host,
  uint16_t port,
  const char *path,
  powpow_tls_context_t *tls_ctx,
  const powpow_ws_connect_options_t *options,
  powpow_ws_open_callback on_open,
  powpow_ws_message_callback on_message,
  powpow_ws_close_callback on_close,
  powpow_ws_error_callback on_error,
  void *userdata,
  powpow_ws_connection_t **out_connection);

/*
 * Send a text frame. `text` is NUL terminated and borrowed for the call.
 * No-op (POWPOW_OK) when the connection is not established.
 */
POWPOW_API powpow_status_t powpow_ws_connection_send_text(
  powpow_ws_connection_t *conn,
  const char *text);

/* Send a binary frame. `data` is borrowed for the call only. */
POWPOW_API powpow_status_t powpow_ws_connection_send_binary(
  powpow_ws_connection_t *conn,
  const uint8_t *data,
  size_t len);

/* Send a ping control frame (payload borrowed for the call). */
POWPOW_API powpow_status_t powpow_ws_connection_send_ping(
  powpow_ws_connection_t *conn,
  const uint8_t *data,
  size_t len);

/* Send a pong control frame (payload borrowed for the call). */
POWPOW_API powpow_status_t powpow_ws_connection_send_pong(
  powpow_ws_connection_t *conn,
  const uint8_t *data,
  size_t len);

/*
 * Start the closing handshake with `code` and a borrowed reason view
 * (may be empty). The close callback fires once the session ends.
 */
POWPOW_API powpow_status_t powpow_ws_connection_close(
  powpow_ws_connection_t *conn,
  uint16_t code,
  powpow_string_t reason);

/*
 * 1 when the connection is not established (never opened or already
 * closed), else 0. NULL counts as closed.
 */
POWPOW_API int32_t powpow_ws_connection_is_closed(powpow_ws_connection_t *conn);

/*
 * Peer IP as a numeric literal. Borrowed view into connection storage,
 * valid until the connection closes. Empty for client connections.
 */
POWPOW_API powpow_status_t powpow_ws_connection_client_ip(
  powpow_ws_connection_t *conn,
  powpow_string_t *out);

/*
 * Negotiated subprotocol (the one the server selected), or an empty view
 * when none was negotiated. Borrowed, valid until the connection closes.
 */
POWPOW_API powpow_status_t powpow_ws_connection_subprotocol(
  powpow_ws_connection_t *conn,
  powpow_string_t *out);

/*
 * Extended options for powpow_http_server_websocket_upgrade_ex()
 * (declared in powpow/http_server.h). Always initialise with
 * powpow_ws_upgrade_options_init().
 */
typedef struct powpow_ws_upgrade_options {
  uint32_t struct_size;     /* set by powpow_ws_upgrade_options_init() */
  int64_t max_frame_size;   /* 0 = library default (10 MiB) */
  int32_t ping_interval_ms; /* server keepalive pings (0 = disabled) */
  int32_t permessage_deflate; /* 1 = accept RFC 7692 when offered */
  const char *const *protocols; /* supported subprotocols; the first the
                                   client offered that appears here wins */
  size_t protocol_count;
} powpow_ws_upgrade_options_t;

/* Fill `opts` with the defaults described above. */
POWPOW_API powpow_status_t powpow_ws_upgrade_options_init(
  powpow_ws_upgrade_options_t *opts);

/* ── Reconnecting client facade ─────────────────────────────────────────────
 * A self-managed client (the Nim `powpow/ws` facade): it owns a private
 * loop, drives it with powpow_ws_client_run(), and reconnects failed or
 * abnormally dropped sessions with exponential backoff. One session at a
 * time; callbacks survive reconnects (each new session delivers a fresh
 * connection handle, invalid after its close callback as usual).
 */

/* Fired before retry `attempt` (1-based), scheduled after roughly delay_ms. */
typedef void (*powpow_ws_retry_callback)(int32_t attempt, int32_t delay_ms,
                                         void *userdata);

/* Fired once when max_retries is exhausted; run() returns shortly after. */
typedef void (*powpow_ws_giveup_callback)(int32_t attempts, void *userdata);

/*
 * Reconnect policy options. Always initialise with
 * powpow_ws_client_options_init(). Pass NULL for the Nim defaults
 * (unlimited retries, 500 ms backoff start, 10 s cap, 0.25 jitter).
 */
typedef struct powpow_ws_client_options {
  uint32_t struct_size;     /* set by powpow_ws_client_options_init() */
  int32_t max_retries;      /* consecutive failures allowed (-1 = unlimited) */
  int32_t backoff_start_ms; /* first retry delay (default 500) */
  int32_t backoff_max_ms;   /* retry delay ceiling (default 10000) */
  double jitter;            /* delay randomization fraction 0..0.95 (0.25) */
  int64_t max_frame_size;   /* 0 = library default (10 MiB) */
  int32_t handshake_timeout_ms; /* 0 = library default (10 s) */
} powpow_ws_client_options_t;

/* Fill `opts` with the defaults described above. */
POWPOW_API powpow_status_t powpow_ws_client_options_init(
  powpow_ws_client_options_t *opts);

typedef struct powpow_ws_client powpow_ws_client_t;

/*
 * Create a reconnecting client. Any callback may be NULL. The client owns
 * a private loop that only powpow_ws_client_run() drives. On success
 * *out_client owns the handle; release it with powpow_ws_client_destroy().
 */
POWPOW_API powpow_status_t powpow_ws_client_create(
  const powpow_ws_client_options_t *options,
  powpow_ws_open_callback on_open,
  powpow_ws_message_callback on_message,
  powpow_ws_close_callback on_close,
  powpow_ws_error_callback on_error,
  powpow_ws_retry_callback on_retry,
  powpow_ws_giveup_callback on_giveup,
  void *userdata,
  powpow_ws_client_t **out_client);

/*
 * Set the TLS context used for subsequent wss:// connects (the client
 * creates a verifying one by default for wss:// when none was set).
 * The client keeps the context alive; destroy it after the client.
 * Must be called before powpow_ws_client_connect().
 */
POWPOW_API powpow_status_t powpow_ws_client_set_tls_context(
  powpow_ws_client_t *client,
  powpow_tls_context_t *ctx);

/*
 * Arm a connect to `url` (ws:// or wss://, path included, e.g.
 * "ws://127.0.0.1:19001/chat"). The first attempt runs once run() is
 * entered; failures retry per policy. Returns POWPOW_OK with
 * *out_started (may be NULL) set to 0 when already connecting/connected.
 * A malformed URL returns an error status with detail in last-error.
 */
POWPOW_API powpow_status_t powpow_ws_client_connect(
  powpow_ws_client_t *client,
  const char *url,
  int32_t *out_started);

/*
 * Drive the client's private loop on the calling thread. Blocks until
 * close() is called or the reconnect policy gives up. The loop is closed
 * on exit and the client is terminal afterwards (create a new one to
 * reconnect manually); destroy is still required.
 */
POWPOW_API powpow_status_t powpow_ws_client_run(powpow_ws_client_t *client);

/*
 * Deliberate shutdown: tears down the session, cancels pending retries,
 * and stops the loop so a blocked run() returns. Deliberate closes never
 * trigger a reconnect. Call from callbacks (loop thread) as in Nim.
 */
POWPOW_API powpow_status_t powpow_ws_client_close(
  powpow_ws_client_t *client,
  uint16_t code,
  powpow_string_t reason);

/* Send a text frame on the current session (no-op while disconnected). */
POWPOW_API powpow_status_t powpow_ws_client_send_text(
  powpow_ws_client_t *client,
  const char *text);

/* Send a binary frame on the current session (borrowed for the call). */
POWPOW_API powpow_status_t powpow_ws_client_send_binary(
  powpow_ws_client_t *client,
  const uint8_t *data,
  size_t len);

/* 1 when the current session completed its handshake and is open. */
POWPOW_API int32_t powpow_ws_client_is_connected(powpow_ws_client_t *client);

/* Total dial attempts made by this client (including successful ones). */
POWPOW_API powpow_status_t powpow_ws_client_attempt_count(
  powpow_ws_client_t *client,
  int64_t *out_count);

/*
 * Destroy a client handle. NULL is accepted. Call only after run() has
 * returned (or if run was never called); when still armed, a deliberate
 * close is issued first. The private loop is freed by run() exit or by
 * this call when run never started.
 */
POWPOW_API powpow_status_t powpow_ws_client_destroy(powpow_ws_client_t *client);

#if defined(__cplusplus)
}
#endif

#endif /* POWPOW_WS_H */
