/**
 * Bzot - Built with Zero Overhead & Tracking
 * lib/http.h: Public API for HTTP/1.1 parsing, path resolution, and static file serving.
 *
 * Copyright (C) 2018-2026, Claudio Cicali <claudio.cicali@gmail.com>
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */
#ifndef BZOT_HTTP_H
#define BZOT_HTTP_H

#include "net.h"
#include "search.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <time.h>

#define HTTP_MAX_PATH 2048
#define HTTP_MAX_DATE 128
#define HTTP_MAX_HOST 256
#define HTTP_MAX_HOST_NAME 253
#define HTTP_MAX_AUTH 1024
#define HTTP_MAX_ETAG 96
#define HTTP_MAX_IF_NONE_MATCH 512
#define HTTP_MAX_RANGE 128
#define HTTP_MAX_ACCEPT_ENCODING 256

#define HTTP_AE_GZIP (1u << 0)
#define HTTP_AE_BR (1u << 1)

/*
 * Worst-case size of a redirect Location built by http_build_location():
 * path + query together are shorter than HTTP_MAX_PATH raw bytes, every byte
 * may expand to a 3-byte %XX escape, plus the trailing '/' and NUL.
 */
#define HTTP_MAX_LOCATION (HTTP_MAX_PATH * 3 + 4)

typedef enum {
  HTTP_METHOD_GET,
  HTTP_METHOD_HEAD,
  HTTP_METHOD_OTHER
} http_method_t;

typedef enum {
  HTTP_ENC_IDENTITY = 0,
  HTTP_ENC_GZIP = 1,
  HTTP_ENC_BR = 2
} http_encoding_t;

typedef enum {
  HTTP_RANGE_NONE = 0,
  HTTP_RANGE_OK = 1,
  HTTP_RANGE_UNSATISFIABLE = -1
} http_range_result_t;

typedef struct {
  http_method_t method;
  char method_name[16];
  char path[HTTP_MAX_PATH];
  char query[HTTP_MAX_PATH]; /* raw (still percent-encoded) query, without '?' */
  char host[HTTP_MAX_HOST];
  char if_modified_since[HTTP_MAX_DATE];
  char if_none_match[HTTP_MAX_IF_NONE_MATCH];
  char range[HTTP_MAX_RANGE];
  char if_range[HTTP_MAX_DATE];
  char accept_encoding[HTTP_MAX_ACCEPT_ENCODING];
  char authorization[HTTP_MAX_AUTH];
} http_request_t;

/*
 * Decodes percent-encoded sequences in src into dst.
 * Rejects malformed % sequences, null bytes (%00), and overflows.
 * Returns 0 on success, -1 on invalid input.
 */
int http_url_decode(const char *src, char *dst, size_t dst_size);

/* Returns true if c may appear unencoded in a URL path (RFC 3986 pchar + '/'). */
bool http_is_path_safe(unsigned char c);

/*
 * Appends byte c into out[0..out_size) updating *pos, percent-encoding whenever
 * keep is false, and NUL-terminating out. Returns false on overflow.
 */
bool http_append_encoded(char *out, size_t out_size, size_t *pos, unsigned char c, bool keep);

/*
 * Appends '?' followed by raw query (preserving RFC 3986 pchar, '/', '?', and
 * '%', while percent-encoding any other bytes) onto out[0..out_size) at *pos.
 * No-op returning true when query is NULL or empty. Returns false on overflow.
 */
bool http_append_encoded_query(char *out, size_t out_size, size_t *pos, const char *query);

/*
 * Splits an origin-form request target ("/path[?query][#frag]") of target_len
 * bytes: URL-decodes and validates the path into out_path, and copies the raw
 * query (without '?' or '#') into out_query. Returns 0 on success, -1 on
 * malformed percent-encoding, unsafe control characters, or buffer overflow.
 */
int http_split_target(const char *target,
                      size_t target_len,
                      char *out_path,
                      size_t path_size,
                      char *out_query,
                      size_t query_size);

/*
 * Parses an absolute HTTP(S) URL ("http(s)://host[:port][/path][?query][#frag]")
 * of url_len bytes: normalizes the authority (lowercased host, optional ':port'
 * validated and stripped, no userinfo) into out_host, URL-decodes the path
 * (defaulting to "/" when omitted) into out_path, and copies the raw query
 * (without '?' or '#') into out_query. Returns 0 on success, -1 on error.
 */
int http_parse_url(const char *url,
                   size_t url_len,
                   char *out_host,
                   size_t host_size,
                   char *out_path,
                   size_t path_size,
                   char *out_query,
                   size_t query_size);

/*
 * Parses a redirect status token ("301", "302", "307", "308", plus "410" when
 * allow_gone is true) into *out_status. Returns false on unsupported tokens.
 */
bool http_parse_redirect_status(const char *tok, bool allow_gone, int *out_status);

/* Parses a port string strictly as ASCII digits in [1..65535]. */
bool http_parse_port(const char *val, int *out_port);

/*
 * Validates and normalizes a hostname (lowercase ASCII DNS/IPv4 labels or
 * bracketed IPv6 literals such as "[::1]", 1..253 bytes, no wildcards,
 * userinfo, or empty labels). When allow_port is true, accepts an optional
 * valid ':port' suffix and strips it from out.
 */
bool http_normalize_host(const char *raw, char *out, size_t out_size, bool allow_port);

/*
 * Parses an HTTP/1.x request buffer (up to CRLFCRLF) into req.
 * Strips query strings/fragments, URL-decodes the target path, validates header
 * syntax and absolute-form authority vs. Host, and extracts conditional/range/auth
 * headers if present. Non-GET/HEAD methods set req->method = HTTP_METHOD_OTHER
 * and still validate target/headers so 400/421/401/307/308 run before 405.
 * Returns 0 on success, or 400 on malformed syntax.
 */
int http_parse_request(const char *raw, http_request_t *req);

/* Returns the Content-Type header value for a given file path based on extension. */
const char *http_mime_type(const char *path);

/* Formats a UNIX timestamp as an HTTP IMF-fixdate (GMT) string. */
bool http_format_date(time_t t, char *buf, size_t buf_size);

/* Parses an HTTP IMF-fixdate (GMT) string into a UNIX timestamp. */
bool http_parse_date(const char *date_str, time_t *out);

/*
 * Formats a weak ETag (`W/"<ino>-<size>-<mtime>[-br|-gz]"`) from file metadata
 * without reading file contents. Distinct suffixes ensure identity and
 * compressed representations never share the same validator.
 */
bool http_format_etag(uint64_t ino,
                      uint64_t size,
                      int64_t mtime,
                      http_encoding_t enc,
                      char *out,
                      size_t out_size);

/*
 * Evaluates an If-None-Match header against etag using RFC 9110 weak entity-tag
 * comparison (`*` or comma-separated list of weak/strong tags).
 */
bool http_if_none_match(const char *header, const char *etag);

/*
 * Parses an Accept-Encoding header and returns a bitmask of HTTP_AE_BR /
 * HTTP_AE_GZIP, respecting exact token boundaries and `q=0` exclusions.
 */
unsigned int http_parse_accept_encoding(const char *header);

/*
 * Parses a single-range `Range: bytes=...` header against file_size.
 * Returns HTTP_RANGE_OK with inclusive [*out_start, *out_end],
 * HTTP_RANGE_UNSATISFIABLE (416) when a valid single range falls outside the
 * resource or has start > end / suffix == 0 / file_size <= 0, or HTTP_RANGE_NONE
 * to ignore multi-range or syntactically invalid headers (serve 200 OK).
 */
http_range_result_t http_parse_range(const char *header,
                                     int64_t file_size,
                                     int64_t *out_start,
                                     int64_t *out_end);

/*
 * Safely resolves req_path under canonical docroot_real.
 * Blocks path traversal and symlinks escaping docroot_real (403), hides
 * dotfiles/dot-directories such as .git or .env (404, except /.well-known/)
 * as well as root /_redirects and root /bzot.conf (404), detects directories
 * missing a trailing slash (301 with *needs_redirect = true), and resolves
 * directory indexes to index.html (read permissions are enforced at open() time).
 * Returns 200 on a servable regular file, 301 for redirect, or 400/403/404.
 */
int http_resolve_path(const char *docroot_real,
                      const char *req_path,
                      char *out_path,
                      size_t out_size,
                      bool *needs_redirect);

/*
 * Sends an HTTP error response (serving <docroot_real>/404.html on 404 if
 * present). Emits Cache-Control: private, no-store when is_private is true.
 * Includes a Server header when server_header is non-NULL.
 */
void http_send_error(net_conn_t *conn,
                     int status,
                     const char *docroot_real,
                     bool is_head,
                     const char *server_header,
                     bool is_private);

/*
 * Sends a 410 Gone response (serving <docroot_real>/410.html when present,
 * otherwise plain-text "410 Gone\n"). Emits Cache-Control: private, no-store
 * when is_private is true. Includes Server header when server_header is non-NULL.
 */
void http_send_gone(net_conn_t *conn,
                    const char *docroot_real,
                    bool is_head,
                    const char *server_header,
                    bool is_private);

/*
 * Sends a 401 Unauthorized response with a WWW-Authenticate: Basic header for
 * realm and Cache-Control: private, no-store.
 */
void http_send_unauthorized(net_conn_t *conn,
                            const char *realm,
                            bool is_head,
                            const char *server_header);

/*
 * Returns true if url starts with "http://" or "https://" followed by a
 * non-empty valid host character.
 */
bool http_is_valid_http_url(const char *url);

/*
 * Builds a safe "<path>/[?query]" redirect target for directory requests.
 * Collapses leading slashes (so "//host" can never become a protocol-relative
 * URL), percent-encodes the decoded path, and appends the raw query string.
 * Returns 0 on success, -1 if out is too small.
 */
int http_build_location(const char *path, const char *query, char *out, size_t out_size);

/*
 * Builds a domain-level redirect Location "<base_url>/<path>[?query]" where
 * base_url is stripped of any trailing '/', leading slashes on path are
 * collapsed, unsafe characters in path and query are percent-encoded, and
 * whether path ends with '/' is preserved. Returns 0 on success, -1 on error.
 */
int http_build_domain_redirect(const char *base_url,
                               const char *path,
                               const char *query,
                               char *out,
                               size_t out_size);

/*
 * Sends an HTTP 3xx redirect (301, 302, 307, or 308) to location.
 * Emits Cache-Control: private, no-store when is_private is true,
 * public, max-age=3600 for permanent redirects (301/308), and no-cache
 * for temporary redirects (302/307).
 */
void http_send_redirect(net_conn_t *conn,
                        int status,
                        const char *location,
                        const char *server_header,
                        bool is_private);

/*
 * Serves a resolved regular file over conn, handling pre-compressed .br/.gz
 * variants (when allow_precompressed is true, file is not already compressed,
 * compressed mtime >= original mtime, and no Range is requested), conditional
 * If-None-Match / If-Modified-Since (304), single-range GET + If-Range
 * (206 / 416), HEAD requests (headers only), and chunked streaming.
 * When is_private is true, emits Cache-Control: private, no-store so shared
 * caches/CDNs do not store authenticated content.
 * Includes a Server header when server_header is non-NULL.
 * Returns the HTTP status code sent (200, 206, 304, 403, 404, 416, or 500).
 */
int http_serve_file(net_conn_t *conn,
                    const char *docroot_real,
                    const char *file_path,
                    const http_request_t *req,
                    const char *server_header,
                    bool is_private,
                    bool allow_precompressed);

/*
 * Extracts and decodes the first occurrence of query parameter `key` from a
 * raw (percent-encoded, without leading '?') query string into `out`.
 * Decodes '+' as space and %XX sequences (rejecting %00 and malformed escapes).
 * Returns 1 if found and decoded, 0 if not present (out set to ""), or -1 on
 * malformed percent-encoding or buffer overflow.
 */
int http_query_param(const char *query, const char *key, char *out, size_t out_size);

/*
 * Serializes search results as a UTF-8 JSON HTTP/1.1 200 OK response over conn.
 * Emits Date, optional Server, security headers, Content-Type: application/json; charset=utf-8,
 * Content-Length, and Cache-Control (private, no-store if is_private, else public, max-age=60).
 * Omits body on HEAD requests. Returns HTTP status sent (200 or 500 on OOM).
 */
int http_send_search_json(net_conn_t *conn,
                          const char *query,
                          const search_results_t *res,
                          bool is_head,
                          const char *server_header,
                          bool is_private);

#endif /* BZOT_HTTP_H */
