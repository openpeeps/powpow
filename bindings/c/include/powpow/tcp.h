/*
 * powpow/tcp.h - raw TCP servers and client connections on a powpow loop.
 *
 * This is the transport layer under the HTTP server, exposed directly:
 * accept connections, stream bytes both ways, and close. There is no
 * framing: the data callback receives whatever chunks the kernel handed
 * over, exactly like the Nim OnData callback.
 *
 * Threading: the server and every callback live on the loop thread. Listen,
 * connect, send, and close calls must happen before the loop starts, on
 * the loop thread, or (for sends/closes from your own callbacks) inside a
 * callback. Connection handles may be sent to from any callback.
 *
 * Connection handle lifetime: a connection handle is stable for the whole
 * life of the connection (unlike HTTP request handles), so storing it in
 * your own client list for broadcast-style sending is supported. It stops
 * being valid after the close callback for that connection has returned:
 * remove it from your structures there. The underlying connection object
 * is pooled and may be recycled for a later connection afterwards.
 */

#ifndef POWPOW_TCP_H
#define POWPOW_TCP_H

#include <stddef.h>
#include <stdint.h>

#include "core.h"
#include "loop.h"
#include "tls.h"

#if defined(__cplusplus)
extern "C" {
#endif

typedef struct powpow_tcp_server powpow_tcp_server_t;
typedef struct powpow_tcp_connection powpow_tcp_connection_t;

/* A new connection was accepted (server) or established (client). */
typedef void (*powpow_tcp_accept_callback)(powpow_tcp_connection_t *conn,
                                           void *userdata);

/*
 * Stream bytes arrived. `data`/`len` borrow the connection read buffer and
 * are valid only during this call; copy them out to retain bytes. For
 * client connections the same callback delivers received bytes.
 */
typedef void (*powpow_tcp_data_callback)(powpow_tcp_connection_t *conn,
                                         const uint8_t *data,
                                         size_t len,
                                         void *userdata);

/* The connection closed. The handle must not be used after this returns. */
typedef void (*powpow_tcp_close_callback)(powpow_tcp_connection_t *conn,
                                          void *userdata);

/* Client connect failure (DNS or connect). Message is a borrowed view. */
typedef void (*powpow_tcp_error_callback)(const powpow_string_t *message,
                                          void *userdata);

/*
 * Creation options for powpow_tcp_server_create(). Always initialise with
 * powpow_tcp_server_options_init(); see powpow_loop_options_t for the
 * struct_size convention. Pass NULL for the defaults.
 */
typedef struct powpow_tcp_server_options {
  uint32_t struct_size;   /* set by powpow_tcp_server_options_init() */
  int32_t max_connections;/* concurrent connections (0 = unlimited) */
} powpow_tcp_server_options_t;

/* Fill `opts` with the defaults described above. */
POWPOW_API powpow_status_t powpow_tcp_server_options_init(
  powpow_tcp_server_options_t *opts);

/*
 * Create a TCP server bound to `loop` (borrowed, must outlive the server).
 * Any callback may be NULL: accepted connections are still tracked so their
 * handles stay valid, data is simply not delivered. On success *out_server
 * owns the handle; release it with powpow_tcp_server_destroy().
 */
POWPOW_API powpow_status_t powpow_tcp_server_create(
  powpow_loop_t *loop,
  const powpow_tcp_server_options_t *options,
  powpow_tcp_accept_callback on_accept,
  powpow_tcp_data_callback on_data,
  powpow_tcp_close_callback on_close,
  void *userdata,
  powpow_tcp_server_t **out_server);

/*
 * Bind a listen socket on `address` (NULL means "0.0.0.0") and `port`
 * (must be non-zero). Call before powpow_loop_run() or on the loop thread.
 * Calling listen again adds another listener.
 */
POWPOW_API powpow_status_t powpow_tcp_server_listen(
  powpow_tcp_server_t *server,
  const char *address,
  uint16_t port);

/*
 * Stop listening and release pooled connection buffers (the Nim
 * TcpServer.close semantics). Live connections are not force-closed by
 * this call; close them individually or destroy the loop. Idempotent.
 */
POWPOW_API powpow_status_t powpow_tcp_server_stop(powpow_tcp_server_t *server);

/*
 * Destroy a TCP server handle. NULL is accepted and does nothing. Call
 * after the loop has stopped (or from the loop thread); destroying the
 * loop afterwards is the caller's job.
 */
POWPOW_API powpow_status_t powpow_tcp_server_destroy(powpow_tcp_server_t *server);

/*
 * Start a non-blocking client connection to `address`:`port` (DNS is
 * resolved on the loop). This call returns immediately: success arrives
 * via on_connect (typed as on_accept), bytes via on_data, failures via
 * on_error with a borrowed message view. Any callback may be NULL.
 * There is no connection handle out-param: the handle is delivered to
 * on_accept and stays valid until on_close.
 */
POWPOW_API powpow_status_t powpow_tcp_connect(
  powpow_loop_t *loop,
  const char *address,
  uint16_t port,
  powpow_tcp_accept_callback on_connect,
  powpow_tcp_data_callback on_data,
  powpow_tcp_close_callback on_close,
  powpow_tcp_error_callback on_error,
  void *userdata);

/*
 * Queue `len` bytes for sending. The bytes are copied synchronously into
 * the connection's buffers when they cannot go straight to the socket, so
 * `data` is borrowed only for the call. On success *out_sent (may be NULL)
 * receives the accepted byte count (usually len; 0 is possible when the
 * connection is not connected, matching the Nim send() return).
 */
POWPOW_API powpow_status_t powpow_tcp_connection_send(
  powpow_tcp_connection_t *conn,
  const uint8_t *data,
  size_t len,
  int64_t *out_sent);

/* Send a NUL terminated string. Same contract as powpow_tcp_connection_send. */
POWPOW_API powpow_status_t powpow_tcp_connection_send_text(
  powpow_tcp_connection_t *conn,
  const char *text,
  int64_t *out_sent);

/* Close the connection now. The close callback fires after this returns. */
POWPOW_API powpow_status_t powpow_tcp_connection_close(
  powpow_tcp_connection_t *conn);

/* Flush queued writes, then close (half-close semantics as in Nim). */
POWPOW_API powpow_status_t powpow_tcp_connection_close_after_drain(
  powpow_tcp_connection_t *conn);

/*
 * Peer IP as a numeric literal ("127.0.0.1", "::1"). Borrowed view into
 * connection storage, valid during the callback that handed you the handle
 * (and until the connection closes). Empty for client connections before
 * the peer address is known.
 */
POWPOW_API powpow_status_t powpow_tcp_connection_client_ip(
  powpow_tcp_connection_t *conn,
  powpow_string_t *out);

/* Raw descriptor (POSIX fd, or SOCKET value on Windows) for logging/debug. */
POWPOW_API powpow_status_t powpow_tcp_connection_fd(
  powpow_tcp_connection_t *conn,
  int32_t *out_fd);

/*
 * Begin a TLS handshake on this connection (implicit TLS both roles):
 * server-side when used from an accept callback, client-side from a
 * connect callback with `server_name` sent as SNI (NULL means no SNI and
 * no hostname check; required for verification to be meaningful).
 * Handshake completion is asynchronous: bytes sent before it completes
 * are buffered and flushed once TLS is active, exactly as in Nim.
 */
POWPOW_API powpow_status_t powpow_tcp_connection_wrap_tls(
  powpow_tcp_connection_t *conn,
  powpow_tls_context_t *ctx,
  const char *server_name);

#if defined(__cplusplus)
}
#endif

#endif /* POWPOW_TCP_H */
