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
 * v1 scope: standalone server, HTTP upgrade, and client over TCP or TLS
 * (pass a client TLS context from powpow/tls.h for wss://). Subprotocol
 * negotiation, extra handshake headers, permessage-deflate tuning beyond
 * the server accept flag, and the self-managed reconnecting WsClient
 * facade are not exposed yet; they can be added without breaking this ABI.
 * WebSocket over HTTP/2 (RFC 8441) is likewise a later additive header.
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

#if defined(__cplusplus)
}
#endif

#endif /* POWPOW_WS_H */
