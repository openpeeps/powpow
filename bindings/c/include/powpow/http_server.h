/*
 * powpow/http_server.h - HTTP/1.1 server on top of a powpow loop.
 *
 * A server binds a loop (see powpow/loop.h) to one or more TCP listeners and
 * dispatches every parsed request to a single C handler callback. The
 * handler reads the request through borrowed views and answers through the
 * response object; routing ("which path goes where") stays in host code,
 * exactly as in Nim powpow where frameworks implement routing themselves.
 *
 * Typical embedder flow:
 *
 *   powpow_loop_t *loop = NULL;
 *   powpow_http_server_t *server = NULL;
 *   powpow_loop_options_t loop_opts;  powpow_loop_options_init(&loop_opts);
 *   powpow_http_server_options_t srv_opts; powpow_http_server_options_init(&srv_opts);
 *   powpow_loop_create(&loop_opts, &loop);
 *   powpow_http_server_create(loop, &srv_opts, &server);
 *   powpow_http_server_start(server, "127.0.0.1", 9000, on_request, &ctx);
 *   powpow_loop_run(loop);               // blocks; callbacks fire here
 *   powpow_http_server_destroy(server);
 *   powpow_loop_destroy(loop);
 *
 * Lifetime rules (read this before writing a handler):
 *
 *   - The request and response handles passed to the handler are borrowed.
 *     They are valid for the duration of that one handler invocation only.
 *     The underlying request/response objects are pooled and recycled for
 *     the next request on the connection as soon as the handler returns, so
 *     retaining a handle, or any string view into it, past the return is a
 *     use-after-recycle. Copy bytes out with powpow_buffer_from_bytes() (or
 *     your own memcpy) if you need them longer.
 *   - The handler must send exactly one response (one of the
 *     powpow_http_response_send* functions, or start a stream with
 *     powpow_http_response_start_chunked/start_sse) before returning. If it
 *     returns without sending, libpowpow answers 500 on its behalf so the
 *     client is not left hanging. Stream handles returned by start_* stay
 *     valid after the handler returns; see the streaming section below.
 *   - String arguments to response functions are copied synchronously, so
 *     the caller may reuse its buffers as soon as the call returns.
 *
 * The handler runs on the loop thread. It must not block, and host-language
 * exceptions must not escape it.
 */

#ifndef POWPOW_HTTP_SERVER_H
#define POWPOW_HTTP_SERVER_H

#include <stddef.h>
#include <stdint.h>

#include "core.h"
#include "loop.h"
#include "tls.h"
#include "ws.h"

#if defined(__cplusplus)
extern "C" {
#endif

typedef struct powpow_http_server powpow_http_server_t;
typedef struct powpow_http_request powpow_http_request_t;
typedef struct powpow_http_response powpow_http_response_t;
typedef struct powpow_http_stream powpow_http_stream_t;
typedef struct powpow_http_body_stream powpow_http_body_stream_t;
typedef struct powpow_http_multipart powpow_http_multipart_t;

/*
 * HTTP methods, mirroring the wire tokens of RFC 9110 (and the extra verbs
 * powpow supports). POWPOW_HTTP_METHOD_UNKNOWN covers extension methods
 * that the library has no dedicated value for; use
 * powpow_http_request_method_string() to get the exact wire bytes back.
 */
typedef enum powpow_http_method {
  POWPOW_HTTP_METHOD_UNKNOWN = 0,
  POWPOW_HTTP_METHOD_HEAD = 1,
  POWPOW_HTTP_METHOD_GET = 2,
  POWPOW_HTTP_METHOD_POST = 3,
  POWPOW_HTTP_METHOD_PUT = 4,
  POWPOW_HTTP_METHOD_DELETE = 5,
  POWPOW_HTTP_METHOD_TRACE = 6,
  POWPOW_HTTP_METHOD_OPTIONS = 7,
  POWPOW_HTTP_METHOD_CONNECT = 8,
  POWPOW_HTTP_METHOD_PATCH = 9
} powpow_http_method_t;

/* Common status codes, for convenience. Any code in [100, 599] is accepted. */
typedef enum powpow_http_status_code {
  POWPOW_HTTP_CONTINUE = 100,
  POWPOW_HTTP_SWITCHING_PROTOCOLS = 101,
  POWPOW_HTTP_OK = 200,
  POWPOW_HTTP_CREATED = 201,
  POWPOW_HTTP_ACCEPTED = 202,
  POWPOW_HTTP_NO_CONTENT = 204,
  POWPOW_HTTP_PARTIAL_CONTENT = 206,
  POWPOW_HTTP_MOVED_PERMANENTLY = 301,
  POWPOW_HTTP_FOUND = 302,
  POWPOW_HTTP_SEE_OTHER = 303,
  POWPOW_HTTP_NOT_MODIFIED = 304,
  POWPOW_HTTP_BAD_REQUEST = 400,
  POWPOW_HTTP_UNAUTHORIZED = 401,
  POWPOW_HTTP_FORBIDDEN = 403,
  POWPOW_HTTP_NOT_FOUND = 404,
  POWPOW_HTTP_METHOD_NOT_ALLOWED = 405,
  POWPOW_HTTP_REQUEST_TIMEOUT = 408,
  POWPOW_HTTP_PAYLOAD_TOO_LARGE = 413,
  POWPOW_HTTP_URI_TOO_LONG = 414,
  POWPOW_HTTP_TOO_MANY_REQUESTS = 429,
  POWPOW_HTTP_INTERNAL_SERVER_ERROR = 500,
  POWPOW_HTTP_NOT_IMPLEMENTED = 501,
  POWPOW_HTTP_BAD_GATEWAY = 502,
  POWPOW_HTTP_SERVICE_UNAVAILABLE = 503
} powpow_http_status_code_t;

/*
 * Tuning knobs for a server, mirroring the Nim HttpSettings. Zero fields
 * keep the meanings documented per field ("0 = powpow fallback"), except
 * the three timeouts pre-filled by powpow_http_server_options_init().
 * Always initialise with powpow_http_server_options_init(); the first field,
 * struct_size, records the compiled size so fields can be appended later.
 * Pass NULL to powpow_http_server_create() for the pure defaults.
 *
 * These are the same caps the Nim README recommends setting explicitly for
 * publicly reachable endpoints (body size, connections, timeouts).
 */
typedef struct powpow_http_server_options {
  uint32_t struct_size;      /* set by powpow_http_server_options_init() */

  int64_t max_body_size;       /* total buffered request body cap, bytes
                                  (0 = buffered bodies bounded only by the
                                  stream cap below) */
  int64_t max_stream_body_size;/* hard cap for streamed/chunked bodies when
                                  max_body_size is 0 (0 = 512 MiB default) */
  int64_t min_stream_body_size;/* bodies at/above this size may stream to a
                                  temp file (0 = 64 KiB default) */
  int64_t max_file_size;       /* per uploaded file cap (0 = body cap fallback) */
  int64_t max_field_size;      /* per multipart text field cap (0 = body cap) */

  int32_t max_connections;     /* concurrent connections (0 = unlimited) */
  int32_t max_pipeline_depth;  /* pipelined requests per connection (0 = no cap) */

  int32_t read_timeout_ms;     /* mid-request/partial-request timeout
                                  (default 30000) */
  int32_t keep_alive_ms;       /* idle keep-alive timeout (default 5000;
                                  0 disables idle close) */
  int32_t timeout_sweep_ms;    /* timeout sweep cadence (default 200) */

  int32_t compress_enabled;    /* 1 = gzip responses when the client accepts
                                  it (default 0) */
  int32_t compress_min_len;    /* never compress bodies below this (default 1024) */
  int32_t compress_level;      /* gzip level hint 0..9 (default 6) */

  int32_t proxy_protocol;      /* 1 = accept HAProxy PROXY v1/v2 ingress and
                                  trust its source address (default 0) */
} powpow_http_server_options_t;

/* Fill `opts` with the documented defaults. */
POWPOW_API powpow_status_t powpow_http_server_options_init(
  powpow_http_server_options_t *opts);

/*
 * Request handler. `req` and `res` are borrowed handles valid only during
 * this call (see the lifetime rules at the top of this header). `userdata`
 * is the exact pointer registered with powpow_http_server_start().
 */
typedef void (*powpow_http_request_handler)(powpow_http_request_t *req,
                                            powpow_http_response_t *res,
                                            void *userdata);

/*
 * Fired once on the loop thread when a drain (powpow_http_server_drain)
 * has emptied the server. Teardown writes may still be flushing at that
 * point: do not stop the loop inside this callback, or the flush can be
 * truncated. Schedule a short grace timer and stop from there instead.
 */
typedef void (*powpow_http_drained_callback)(void *userdata);

/*
 * Create a server bound to `loop`, which stays owned by the caller and must
 * outlive the server. `options` may be NULL for the defaults. Release the
 * handle with powpow_http_server_destroy() (which does not stop or destroy
 * the loop).
 */
POWPOW_API powpow_status_t powpow_http_server_create(
  powpow_loop_t *loop,
  const powpow_http_server_options_t *options,
  powpow_http_server_t **out_server);

/*
 * Destroy a server: closes its listeners and active connections and frees
 * the handle. NULL is accepted and does nothing. The loop is left running
 * (or stopped) exactly as the caller leaves it; stop it separately.
 * Call after the loop has stopped or from the loop thread, never while a
 * handler for this server is executing on another thread.
 */
POWPOW_API powpow_status_t powpow_http_server_destroy(powpow_http_server_t *server);

/*
 * Close the server's listeners and connections without destroying the
 * handle or touching the loop. Idempotent. After stop(), the same server
 * can be started again with powpow_http_server_start().
 */
POWPOW_API powpow_status_t powpow_http_server_stop(powpow_http_server_t *server);

/*
 * Graceful shutdown: close listeners (no new connections), shut idle
 * keep-alive sessions now, and let in-flight requests and open streams run
 * to completion. `on_drained` (may be NULL) fires once on the loop thread
 * when the last session closes; `timeout_ms` (0 = no deadline) force-closes
 * whatever remains. Safe to call from any loop callback; calling it again
 * while draining only attaches a missing callback. See the callback
 * typedef for the teardown-flush warning.
 */
POWPOW_API powpow_status_t powpow_http_server_drain(
  powpow_http_server_t *server,
  int32_t timeout_ms,
  powpow_http_drained_callback on_drained,
  void *userdata);

/*
 * Attach a server TLS context (creator: powpow_tls_server_context_create)
 * so listeners started afterwards perform implicit TLS (HTTPS).
 * Must be called before the first powpow_http_server_start(); listeners
 * that already exist keep their original mode. Passing `ctx` as NULL
 * detaches the current context (again, only before the first start the
 * detach is meaningful for later listeners).
 *
 * The server keeps the context alive. Destroy the context handle only
 * after destroying the server. The same context may be attached to
 * several servers, and several servers may use different contexts.
 */
POWPOW_API powpow_status_t powpow_http_server_set_tls_context(
  powpow_http_server_t *server,
  powpow_tls_context_t *ctx);

/*
 * Register `handler` and bind a listener on `address` (`address` NULL means
 * "0.0.0.0"; `port` must be non-zero). Call before powpow_loop_run(), or on
 * the loop thread. Calling start() again adds another listener (another
 * port, or another address) with the same semantics: the most recent
 * handler registration wins for all listeners of this server.
 */
POWPOW_API powpow_status_t powpow_http_server_start(
  powpow_http_server_t *server,
  const char *address,
  uint16_t port,
  powpow_http_request_handler handler,
  void *userdata);

/* ── Request accessors ───────────────────────────────────────────────────────
 * All are called from inside the handler. String results are borrowed views
 * into the pooled request: valid until the handler returns, not NUL
 * terminated, and invalidated by later accessor calls on the same request
 * only where noted.
 */

/* The parsed method (POWPOW_HTTP_METHOD_*). */
POWPOW_API powpow_http_method_t powpow_http_request_method(
  const powpow_http_request_t *req);

/*
 * Exact wire bytes of the method, e.g. "GET". For extension methods this
 * returns the bytes the client sent. The view is a static literal for the
 * nine known methods; for extension methods it borrows request storage and
 * is valid during the handler call.
 */
POWPOW_API powpow_status_t powpow_http_request_method_string(
  const powpow_http_request_t *req,
  powpow_string_t *out);

/* Method wire bytes for a method value (statically allocated storage). */
POWPOW_API powpow_status_t powpow_http_method_string(
  powpow_http_method_t method,
  powpow_string_t *out);

/* Request path (no query string), e.g. "/api/items/42". */
POWPOW_API powpow_status_t powpow_http_request_path(
  const powpow_http_request_t *req,
  powpow_string_t *out);

/* Raw query string without the '?', or empty when there is none. */
POWPOW_API powpow_status_t powpow_http_request_query(
  const powpow_http_request_t *req,
  powpow_string_t *out);

/* Path plus query, with the '?' reinserted when a query is present. */
POWPOW_API powpow_status_t powpow_http_request_url(
  const powpow_http_request_t *req,
  powpow_string_t *out);

/*
 * HTTP version of the request line. Only HTTP/1.x is accepted by the
 * parser, so *out_major is always 1; *out_minor is 0 or 1. Either pointer
 * may be NULL to skip that component.
 */
POWPOW_API powpow_status_t powpow_http_request_version(
  const powpow_http_request_t *req,
  int32_t *out_major,
  int32_t *out_minor);

/* Content-Length header value, or -1 when the header is absent. */
POWPOW_API powpow_status_t powpow_http_request_content_length(
  const powpow_http_request_t *req,
  int64_t *out_len);

/*
 * Value of the (last) header `name`, matched case-insensitively.
 * `name` is a borrowed view, not necessarily NUL terminated. An absent
 * header and an empty header both yield POWPOW_OK with an empty view.
 * The returned view aliases parser scratch: copy it before calling this
 * again on the same request.
 */
POWPOW_API powpow_status_t powpow_http_request_header(
  const powpow_http_request_t *req,
  powpow_string_t name,
  powpow_string_t *out_value);

/*
 * Visitor for powpow_http_request_visit_headers(). Receives borrowed
 * (name, value) views valid only during the call. Return non-zero to stop
 * the iteration early.
 */
typedef int (*powpow_http_header_visitor)(void *userdata,
                                          const powpow_string_t *name,
                                          const powpow_string_t *value);

/*
 * Visit every request header once. Repeated header lines are collapsed by
 * the underlying header table (the handler-facing, materialised view), and
 * iteration order is unspecified. Views are borrowed per call.
 */
POWPOW_API powpow_status_t powpow_http_request_visit_headers(
  const powpow_http_request_t *req,
  powpow_http_header_visitor visitor,
  void *userdata);

/*
 * Complete (buffered) request body bytes, as a zero-copy view into the
 * parser buffer. For very large uploads the body may have been streamed to
 * a temporary file by powpow before dispatch; in that case this returns an
 * empty view (use powpow_http_request_body_stream_read() for buffered chunk
 * reads, or powpow_http_request_stream_path() /
 * powpow_http_request_stream_to_file() for spilled bodies).
 */
POWPOW_API powpow_status_t powpow_http_request_body(
  const powpow_http_request_t *req,
  powpow_string_t *out);

/* ── Request body streaming and multipart uploads ───────────────────────────
 * All handles in this section are valid only during the request handler
 * call that created them (the underlying parser/request objects are pooled
 * and recycled at dispatch return): destroy them before returning.
 */

/*
 * Open a pull-based read stream over the buffered request body. Reads copy
 * into the caller's buffer (chunked reads, no whole-body materialization
 * beyond the parser buffer powpow already holds). For bodies powpow
 * spilled to a temp file before dispatch, reads return only the buffered
 * prefix (possibly empty); use the stream_path/stream_to_file accessors
 * for the full spilled body instead.
 */
POWPOW_API powpow_status_t powpow_http_request_body_stream(
  const powpow_http_request_t *req,
  powpow_http_body_stream_t **out_stream);

/*
 * Copy up to `buf_len` bytes from the body stream into `buf`.
 * *out_read (may be NULL) receives the byte count (0 = end of buffered body).
 */
POWPOW_API powpow_status_t powpow_http_request_body_stream_read(
  powpow_http_body_stream_t *stream,
  uint8_t *buf,
  size_t buf_len,
  int64_t *out_read);

/* Bytes remaining in the buffered body stream. */
POWPOW_API powpow_status_t powpow_http_request_body_stream_remaining(
  powpow_http_body_stream_t *stream,
  int64_t *out_remaining);

/* Free a body stream handle. NULL is accepted. */
POWPOW_API powpow_status_t powpow_http_request_body_stream_destroy(
  powpow_http_body_stream_t *stream);

/*
 * Temp file path when powpow spilled this (large) body to disk before
 * dispatch, else an empty view. Borrowed from request storage.
 */
POWPOW_API powpow_status_t powpow_http_request_stream_path(
  const powpow_http_request_t *req,
  powpow_string_t *out);

/*
 * Stream the full body to a private temp file (in `tmp_dir`, NULL = system
 * temp directory) and return its path as a borrowed view into request
 * storage. If the body already spilled, this returns the existing path.
 * An empty body yields an empty view. The caller owns the file and should
 * delete it when done processing.
 */
POWPOW_API powpow_status_t powpow_http_request_stream_to_file(
  const powpow_http_request_t *req,
  const char *tmp_dir,
  powpow_string_t *out);

/*
 * One parsed multipart part. For files, file_* view fields and file_size
 * are set (file_path is a temp file owned by the multipart parser; delete
 * it via powpow_http_multipart_cleanup after processing). For text fields,
 * value holds the field text. All views borrow parser storage and are
 * valid during the handler call.
 */
typedef struct powpow_http_multipart_boundary {
  int32_t is_file;
  powpow_string_t field_name;
  powpow_string_t file_name;
  powpow_string_t file_type;
  powpow_string_t file_path;
  int64_t file_size;
  powpow_string_t value;
} powpow_http_multipart_boundary_t;

/*
 * Lazily parse a multipart/form-data body. `tmp_dir` NULL means the system
 * temp directory. Returns POWPOW_OK with *out_multipart set to NULL when
 * the request is not multipart (or the body is malformed / over a size
 * limit), mirroring the Nim nil return.
 */
POWPOW_API powpow_status_t powpow_http_request_multipart(
  const powpow_http_request_t *req,
  const char *tmp_dir,
  powpow_http_multipart_t **out_multipart);

/* 1 when parsing completed (all boundaries delivered), else 0. */
POWPOW_API int32_t powpow_http_multipart_is_complete(
  powpow_http_multipart_t *multipart);

/* Number of parsed parts. */
POWPOW_API powpow_status_t powpow_http_multipart_count(
  powpow_http_multipart_t *multipart,
  int64_t *out_count);

/*
 * Fill `out` with part `index` (0-based). Out-of-range indexes return
 * POWPOW_ERR_NOT_FOUND.
 */
POWPOW_API powpow_status_t powpow_http_multipart_boundary_at(
  powpow_http_multipart_t *multipart,
  int64_t index,
  powpow_http_multipart_boundary_t *out);

/*
 * Delete the temp files of all file parts (the Nim cleanup()). Call after
 * processing, before responding or right after; the handle stays valid
 * for destroy afterwards.
 */
POWPOW_API powpow_status_t powpow_http_multipart_cleanup(
  powpow_http_multipart_t *multipart);

/* Free a multipart handle. NULL is accepted. Does not delete temp files;
 * call powpow_http_multipart_cleanup first if they are unwanted. */
POWPOW_API powpow_status_t powpow_http_multipart_destroy(
  powpow_http_multipart_t *multipart);

/* Peer IP address as a numeric literal, e.g. "127.0.0.1" or "::1". */
POWPOW_API powpow_status_t powpow_http_request_client_ip(
  const powpow_http_request_t *req,
  powpow_string_t *out);

/* ── Response mutators ──────────────────────────────────────────────────────
 * Call from inside the handler, on the loop thread. Status and headers are
 * accumulated and flushed by the first send* call. A second send* call on
 * the same response is a no-op (returns POWPOW_OK).
 */

/* Set the response status code (100 to 599). */
POWPOW_API powpow_status_t powpow_http_response_status(
  powpow_http_response_t *res,
  uint16_t status_code);

/* Append a response header line. Name and value bytes are copied. */
POWPOW_API powpow_status_t powpow_http_response_header(
  powpow_http_response_t *res,
  powpow_string_t name,
  powpow_string_t value);

/* Mark the response to close the connection after sending. */
POWPOW_API powpow_status_t powpow_http_response_close(powpow_http_response_t *res);

/* Send `len` bytes as the complete response body (copied synchronously). */
POWPOW_API powpow_status_t powpow_http_response_send(
  powpow_http_response_t *res,
  const uint8_t *data,
  size_t len);

/* Send a NUL terminated string as the complete response body. */
POWPOW_API powpow_status_t powpow_http_response_send_text(
  powpow_http_response_t *res,
  const char *text);

/*
 * Compressing send (gzip when the client accepts it and the body is worth
 * compressing; plain otherwise). Same borrowing rules as send.
 */
POWPOW_API powpow_status_t powpow_http_response_compress(
  powpow_http_response_t *res,
  const uint8_t *data,
  size_t len);

/* Compressing send of a NUL terminated string. */
POWPOW_API powpow_status_t powpow_http_response_compress_text(
  powpow_http_response_t *res,
  const char *text);

/*
 * Send a plain-text error response and close the connection. `message`
 * (a borrowed view, may be empty) becomes the body; empty means the
 * standard reason phrase for `status_code`.
 */
POWPOW_API powpow_status_t powpow_http_response_send_error(
  powpow_http_response_t *res,
  uint16_t status_code,
  powpow_string_t message);

/*
 * Send a file from disk as an attachment (zero-copy where the platform
 * allows). Range requests from this request are honoured. A missing or
 * unreadable file produces a 404 error response instead.
 */
POWPOW_API powpow_status_t powpow_http_response_send_file(
  powpow_http_response_t *res,
  const char *path);

/*
 * Upgrade this HTTP connection to WebSocket (RFC 6455) and detach it from
 * HTTP handling. Call from inside the request handler instead of sending a
 * response. `max_frame_size` 0 means the library default (10 MiB).
 *
 * On success returns POWPOW_OK and *out_connection owns the connection
 * handle (valid until its close callback). When the request is not a valid
 * WebSocket upgrade, a 400 response has already been sent by the library:
 * the return is still POWPOW_OK with *out_connection set to NULL, and the
 * response counts as sent. Callbacks may be NULL individually.
 */
POWPOW_API powpow_status_t powpow_http_server_websocket_upgrade(
  powpow_http_request_t *req,
  powpow_http_response_t *res,
  powpow_ws_open_callback on_open,
  powpow_ws_message_callback on_message,
  powpow_ws_close_callback on_close,
  powpow_ws_error_callback on_error,
  void *userdata,
  int64_t max_frame_size,
  powpow_ws_connection_t **out_connection);

/* websocket_upgrade with extended options (NULL = defaults). */
POWPOW_API powpow_status_t powpow_http_server_websocket_upgrade_ex(
  powpow_http_request_t *req,
  powpow_http_response_t *res,
  powpow_ws_open_callback on_open,
  powpow_ws_message_callback on_message,
  powpow_ws_close_callback on_close,
  powpow_ws_error_callback on_error,
  void *userdata,
  const powpow_ws_upgrade_options_t *options,
  powpow_ws_connection_t **out_connection);

/* ── Streaming responses (chunked transfer encoding / SSE) ──────────────────
 * Starting a stream sends the response headers immediately (status and any
 * headers set beforehand are honoured) and marks the response sent: no
 * further response send* call may be made. The returned stream handle is
 * owned by the caller and stays valid after the handler returns, so it can
 * be driven from loop timers and other callbacks, until it is closed with
 * powpow_http_stream_close() (which frees the handle) or the peer goes away
 * (powpow_http_stream_is_closed() then reports 1; still close it to free).
 * All writes happen on the loop thread. Byte ranges are borrowed for the
 * duration of each write call only.
 */

/*
 * Start a chunked response with the given Content-Type (borrowed view).
 * On success *out_stream owns the stream handle.
 */
POWPOW_API powpow_status_t powpow_http_response_start_chunked(
  powpow_http_response_t *res,
  powpow_string_t content_type,
  powpow_http_stream_t **out_stream);

/* Start a `text/event-stream` response (see above). */
POWPOW_API powpow_status_t powpow_http_response_start_sse(
  powpow_http_response_t *res,
  powpow_http_stream_t **out_stream);

/* Write one raw chunk. Empty writes are skipped. */
POWPOW_API powpow_status_t powpow_http_stream_write(
  powpow_http_stream_t *stream,
  const uint8_t *data,
  size_t len);

/* Write one raw chunk from a NUL terminated string. */
POWPOW_API powpow_status_t powpow_http_stream_write_text(
  powpow_http_stream_t *stream,
  const char *text);

/*
 * Send one Server-Sent Event. `event` and `id` may be empty (NULL data or
 * zero len); `retry_ms` adds an SSE retry field when greater than 0.
 * All byte ranges are borrowed views.
 */
POWPOW_API powpow_status_t powpow_http_stream_send_event(
  powpow_http_stream_t *stream,
  const uint8_t *data,
  size_t len,
  powpow_string_t event,
  powpow_string_t id,
  int32_t retry_ms);

/*
 * Send an SSE comment/heartbeat (`: comment`): no event is dispatched.
 * Call more often than the read timeout when events are sparse.
 */
POWPOW_API powpow_status_t powpow_http_stream_send_comment(
  powpow_http_stream_t *stream,
  powpow_string_t comment);

/* 1 once the stream was closed or the connection died, else 0. NULL is 1. */
POWPOW_API int32_t powpow_http_stream_is_closed(powpow_http_stream_t *stream);

/*
 * Terminate the stream (zero chunk plus optional trailers; trailers are
 * borrowed views copied for the call) and free the handle. Idempotent in
 * effect but the handle must not be used (or closed again) afterwards:
 * NULL is accepted and does nothing, like the other destroy functions.
 */
POWPOW_API powpow_status_t powpow_http_stream_close(
  powpow_http_stream_t *stream,
  const powpow_http_header_pair_t *trailers,
  size_t trailer_count);

#if defined(__cplusplus)
}
#endif

#endif /* POWPOW_HTTP_SERVER_H */
