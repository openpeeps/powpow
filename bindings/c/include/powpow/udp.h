/*
 * powpow/udp.h - UDP sockets (bound servers and connected clients).
 *
 * Datagram-oriented counterpart of powpow/tcp.h. A bound socket receives
 * datagrams from any peer (the sender address is reported per datagram);
 * a connected socket is scoped to one peer and uses plain send/receive.
 * Datagram boundaries are preserved end to end.
 *
 * Threading matches powpow/tcp.h: everything happens on the loop thread
 * (or before the loop starts). The socket handle is owned by the caller
 * and released with powpow_udp_socket_destroy().
 */

#ifndef POWPOW_UDP_H
#define POWPOW_UDP_H

#include <stddef.h>
#include <stdint.h>

#include "core.h"
#include "loop.h"

#if defined(__cplusplus)
extern "C" {
#endif

typedef struct powpow_udp_socket powpow_udp_socket_t;

/*
 * One datagram arrived. `sender_ip` is a borrowed numeric-literal view
 * (valid during this call), `sender_port` the peer UDP port, and
 * `data`/`len` borrow the socket read buffer (valid during this call).
 * For connected sockets the sender is the connected peer.
 */
typedef void (*powpow_udp_data_callback)(powpow_udp_socket_t *sock,
                                         const powpow_string_t *sender_ip,
                                         uint16_t sender_port,
                                         const uint8_t *data,
                                         size_t len,
                                         void *userdata);

/*
 * Bind a UDP socket on `address` (NULL means "0.0.0.0") and `port` (must
 * be non-zero), delivering datagrams to `on_data` (may be NULL). Use
 * powpow_udp_socket_send_to() to reply. On success *out_socket owns the
 * handle; release it with powpow_udp_socket_destroy().
 */
POWPOW_API powpow_status_t powpow_udp_bind(
  powpow_loop_t *loop,
  const char *address,
  uint16_t port,
  powpow_udp_data_callback on_data,
  void *userdata,
  powpow_udp_socket_t **out_socket);

/*
 * Create a UDP socket connected to `address`:`port`. Datagrams arrive via
 * `on_data` (may be NULL) and are sent with powpow_udp_socket_send().
 * Numeric addresses are recommended; hostnames are resolved once here.
 */
POWPOW_API powpow_status_t powpow_udp_connect(
  powpow_loop_t *loop,
  const char *address,
  uint16_t port,
  powpow_udp_data_callback on_data,
  void *userdata,
  powpow_udp_socket_t **out_socket);

/*
 * Send one datagram to `address`:`port` from a bound socket. The address
 * is resolved through the socket's cache (numeric literals, as reported
 * by the data callback, are the fast path). `data` is borrowed for the
 * call only. On success *out_sent (may be NULL) receives the byte count
 * handed to the socket (0 when the send would block, matching Nim).
 */
POWPOW_API powpow_status_t powpow_udp_socket_send_to(
  powpow_udp_socket_t *sock,
  const uint8_t *data,
  size_t len,
  const char *address,
  uint16_t port,
  int64_t *out_sent);

/* Send one datagram to the connected peer (connected sockets only). */
POWPOW_API powpow_status_t powpow_udp_socket_send(
  powpow_udp_socket_t *sock,
  const uint8_t *data,
  size_t len,
  int64_t *out_sent);

/*
 * Destroy a UDP socket: unregister it from the loop, close the descriptor,
 * and free the handle. NULL is accepted and does nothing. Call after the
 * loop has stopped or from the loop thread.
 */
POWPOW_API powpow_status_t powpow_udp_socket_destroy(powpow_udp_socket_t *sock);

#if defined(__cplusplus)
}
#endif

#endif /* POWPOW_UDP_H */
