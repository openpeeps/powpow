/*
 * powpow/tls.h - TLS contexts for libpowpow servers and connections.
 *
 * A TLS context bundles the certificate material and peer-verification
 * policy for one role (server or client), mirroring the Nim `SslContext`
 * from powpow/net/tls. Contexts are created, attached to a server with
 * powpow_http_server_set_tls_context(), or applied to a single connection
 * with powpow_tcp_connection_wrap_tls() (see powpow/tcp.h), and released
 * with powpow_tls_context_destroy().
 *
 * v1 scope: PEM files for server certificates (the Nim API surface), and a
 * client context with system-root peer verification. ALPN configuration,
 * client certificates, session resumption, and kTLS policy are not exposed
 * yet; they can be added without breaking this ABI.
 *
 * Backend note: the default build links OpenSSL (POSIX only; on Windows the
 * OpenSSL backend stubs raise, which surfaces here as POWPOW_ERR_INTERNAL
 * with "TLS is not supported on Windows" in powpow_last_error()). Building
 * the library with `--features:ntls` selects the pure-Nim TLS 1.3 backend
 * instead, which needs no libssl link and works on Windows.
 */

#ifndef POWPOW_TLS_H
#define POWPOW_TLS_H

#include <stddef.h>
#include <stdint.h>

#include "core.h"

#if defined(__cplusplus)
extern "C" {
#endif

typedef struct powpow_tls_context powpow_tls_context_t;

/*
 * Create a server TLS context from a PEM certificate chain file and a PEM
 * private key file. Both paths are NUL terminated and borrowed for the call.
 * On success *out_context owns the handle; release it with
 * powpow_tls_context_destroy() after every server/connection using it has
 * been destroyed. Load, parse, or key-mismatch failures return an error
 * status with detail in powpow_last_error().
 */
POWPOW_API powpow_status_t powpow_tls_server_context_create(
  const char *cert_file,
  const char *key_file,
  powpow_tls_context_t **out_context);

/*
 * Create a client TLS context. With `verify_peer` non-zero (the safe
 * default) the peer chain is verified against the system roots and the
 * hostname passed to powpow_tcp_connection_wrap_tls(); pass 0 only for
 * self-signed testing setups.
 */
POWPOW_API powpow_status_t powpow_tls_client_context_create(
  int32_t verify_peer,
  powpow_tls_context_t **out_context);

/*
 * Destroy a TLS context created by either function above. NULL is accepted
 * and does nothing. Every server or connection the context is attached to
 * must already be destroyed.
 */
POWPOW_API powpow_status_t powpow_tls_context_destroy(powpow_tls_context_t *ctx);

#if defined(__cplusplus)
}
#endif

#endif /* POWPOW_TLS_H */
