/**
 * Bzot - Built with Zero Overhead & Tracking
 * lib/http.c: HTTP/1.1 request parser, URL decoder, MIME map, docroot path
 *             confinement, and chunked static file / error response writers.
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
#if !defined(__APPLE__)
#define _GNU_SOURCE
#endif

#include "http.h"
#include "net.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

/* 16 KiB streaming buffer (4x 4 KiB OS pages, also matches max TLS record size). */
#define FILE_CHUNK_SIZE 16384

/*
 * Security and privacy headers sent on every response:
 * - X-Frame-Options / CSP frame-ancestors: forbid embedding in any <iframe>
 *   (clickjacking). XFO covers legacy browsers; frame-ancestors is the modern
 *   standard and takes precedence where supported.
 * - X-Content-Type-Options: stop browsers from MIME-sniffing responses into
 *   executable types.
 * - Referrer-Policy: strict-origin-when-cross-origin keeps full paths on
 *   same-origin, sends only the origin across HTTPS sites (never article URLs),
 *   and sends nothing on HTTPS->HTTP downgrades without breaking embeds.
 * - Permissions-Policy: browsing-topics=() opts out of Chrome Topics ad
 *   tracking with zero side effects on static sites or web apps.
 */
#define SECURITY_HEADERS                                  \
  "X-Frame-Options: DENY\r\n"                             \
  "Content-Security-Policy: frame-ancestors 'none'\r\n"   \
  "X-Content-Type-Options: nosniff\r\n"                   \
  "Referrer-Policy: strict-origin-when-cross-origin\r\n"  \
  "Permissions-Policy: browsing-topics=()\r\n"

/* Converts a single ASCII hex digit to its numeric value, or -1 if invalid. */
static int hex_value(char c) {
  if (c >= '0' && c <= '9') {
    return c - '0';
  }
  if (c >= 'a' && c <= 'f') {
    return 10 + (c - 'a');
  }
  if (c >= 'A' && c <= 'F') {
    return 10 + (c - 'A');
  }
  return -1;
}

/* Returns the standard HTTP reason phrase for supported status codes. */
static const char *status_reason(int status) {
  switch (status) {
    case 200: return "OK";
    case 206: return "Partial Content";
    case 301: return "Moved Permanently";
    case 302: return "Found";
    case 304: return "Not Modified";
    case 307: return "Temporary Redirect";
    case 308: return "Permanent Redirect";
    case 400: return "Bad Request";
    case 401: return "Unauthorized";
    case 403: return "Forbidden";
    case 404: return "Not Found";
    case 405: return "Method Not Allowed";
    case 410: return "Gone";
    case 416: return "Range Not Satisfiable";
    case 421: return "Misdirected Request";
    case 431: return "Request Header Fields Too Large";
    case 503: return "Service Unavailable";
    default:  return "Internal Server Error";
  }
}

/* Checks whether a canonical path stays inside canonical docroot_real. */
static bool is_within_docroot(const char *docroot_real, const char *resolved) {
  size_t root_len = strlen(docroot_real);
  if (root_len == 1 && docroot_real[0] == '/') {
    return resolved[0] == '/';
  }
  if (strncmp(resolved, docroot_real, root_len) != 0) {
    return false;
  }
  return resolved[root_len] == '\0' || resolved[root_len] == '/';
}

/*
 * Scans a URL path for '..' segments that would climb above the root directory.
 * Rejecting these before realpath() prevents leaking whether external paths exist.
 */
static bool has_root_escape(const char *req_path) {
  int depth = 0;
  const char *p = req_path;

  while (*p != '\0') {
    while (*p == '/') {
      p++;
    }
    if (*p == '\0') {
      break;
    }
    const char *start = p;
    while (*p != '\0' && *p != '/') {
      p++;
    }
    size_t len = (size_t)(p - start);
    if (len == 1 && start[0] == '.') {
      continue;
    }
    if (len == 2 && start[0] == '.' && start[1] == '.') {
      depth--;
      if (depth < 0) {
        return true;
      }
    } else {
      depth++;
    }
  }

  return false;
}

/*
 * Returns true if any path segment is a dotfile/dot-directory (".git", ".env",
 * ".htpasswd", ...), or if the first segment is "_redirects" or "bzot.conf"
 * (so config and rule files placed in docroot are never served over HTTP).
 * The "." and ".." segments are not hidden names (they are handled by
 * has_root_escape() and realpath()). A leading "/.well-known/" segment is
 * allowed for ACME challenges, security.txt, etc.
 */
static bool has_hidden_segment(const char *path) {
  const char *p = path;
  bool first = true;

  while (*p != '\0') {
    while (*p == '/') {
      p++;
    }
    if (*p == '\0') {
      break;
    }
    const char *start = p;
    while (*p != '\0' && *p != '/') {
      p++;
    }
    size_t len = (size_t)(p - start);
    bool is_dot_or_dotdot = (len == 1 && start[0] == '.') ||
                            (len == 2 && start[0] == '.' && start[1] == '.');
    if (start[0] == '.' && !is_dot_or_dotdot) {
      bool is_well_known = first && len == 11 && memcmp(start, ".well-known", 11) == 0;
      if (!is_well_known) {
        return true;
      }
    }
    if (first && ((len == 10 && memcmp(start, "_redirects", 10) == 0) ||
                  (len == 9 && memcmp(start, "bzot.conf", 9) == 0))) {
      return true;
    }
    if (!is_dot_or_dotdot) {
      first = false;
    }
  }

  return false;
}

/* Returns the part of a canonical path below docroot_real (always starting with '/' or empty). */
static const char *docroot_relative(const char *docroot_real, const char *resolved) {
  size_t root_len = strlen(docroot_real);
  if (root_len == 1 && docroot_real[0] == '/') {
    return resolved;
  }
  return resolved + root_len;
}

/* Streams up to remaining bytes from fd to conn (or until EOF if remaining < 0). */
static void stream_fd(net_conn_t *conn, int fd, int64_t remaining) {
  unsigned char chunk[FILE_CHUNK_SIZE];
  while (remaining != 0) {
    size_t want = sizeof(chunk);
    if (remaining > 0 && remaining < (int64_t)want) {
      want = (size_t)remaining;
    }
    ssize_t n = read(fd, chunk, want);
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      break;
    }
    if (n == 0) {
      break;
    }
    if (net_conn_write_all(conn, chunk, (size_t)n) < 0) {
      break;
    }
    if (remaining > 0) {
      remaining -= (int64_t)n;
    }
  }
}

/* Trims optional HTTP whitespace (' ' and '\t') from both ends of [*start, *end). */
static void trim_ows(const char **start, const char **end) {
  const char *s = *start;
  const char *e = *end;
  while (s < e && (*s == ' ' || *s == '\t')) {
    s++;
  }
  while (e > s && (e[-1] == ' ' || e[-1] == '\t')) {
    e--;
  }
  *start = s;
  *end = e;
}

/*
 * Decodes one %XX escape starting at s[0] == '%' with rem bytes available.
 * Rejects truncated escapes, non-hex digits, and NUL (%00).
 */
static bool decode_percent_byte(const char *s, size_t rem, unsigned char *out) {
  if (rem < 3 || s[0] != '%') {
    return false;
  }
  int hi = hex_value(s[1]);
  int lo = hex_value(s[2]);
  if (hi < 0 || lo < 0) {
    return false;
  }
  unsigned char ch = (unsigned char)((hi << 4) | lo);
  if (ch == '\0') {
    return false;
  }
  *out = ch;
  return true;
}

/* Appends a comma-separated header value into dst if capacity permits. */
static void append_csv_header(char *dst, size_t dst_size, const char *val, size_t vlen) {
  if (vlen == 0 || dst_size == 0) {
    return;
  }
  size_t cur = strlen(dst);
  if (cur == 0) {
    if (vlen + 1 <= dst_size) {
      memcpy(dst, val, vlen);
      dst[vlen] = '\0';
    }
    return;
  }
  if (cur + 2 + vlen + 1 <= dst_size) {
    dst[cur] = ',';
    dst[cur + 1] = ' ';
    memcpy(dst + cur + 2, val, vlen);
    dst[cur + 2 + vlen] = '\0';
  }
}

/* Returns true if c is a valid RFC 9110 section 5.6.2 HTTP token character (tchar). */
static bool is_http_tchar(unsigned char c) {
  if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
    return true;
  }
  return strchr("!#$%&'*+-.^_`|~", c) != NULL && c != '\0';
}

bool http_parse_port(const char *val, int *out_port) {
  if (val == NULL || val[0] == '\0' || out_port == NULL) {
    return false;
  }
  long port = 0;
  for (const char *p = val; *p != '\0'; p++) {
    if (*p < '0' || *p > '9') {
      return false;
    }
    port = port * 10 + (*p - '0');
    if (port > 65535) {
      return false;
    }
  }
  if (port < 1 || port > 65535) {
    return false;
  }
  *out_port = (int)port;
  return true;
}

bool http_normalize_host(const char *raw, char *out, size_t out_size, bool allow_port) {
  if (raw == NULL || raw[0] == '\0' || out == NULL || out_size == 0) {
    return false;
  }

  /* Bracketed IPv6 literal: "[addr]" or "[addr]:port" */
  if (raw[0] == '[') {
    const char *rbr = strchr(raw + 1, ']');
    if (rbr == NULL) {
      return false;
    }
    if (rbr[1] == ':') {
      int port = 0;
      if (!allow_port || !http_parse_port(rbr + 2, &port)) {
        return false;
      }
    } else if (rbr[1] != '\0') {
      return false;
    }

    size_t inner_len = (size_t)(rbr - (raw + 1));
    if (inner_len == 0 || inner_len >= INET6_ADDRSTRLEN ||
        memchr(raw + 1, '%', inner_len) != NULL) {
      return false;
    }
    char addr_buf[INET6_ADDRSTRLEN];
    memcpy(addr_buf, raw + 1, inner_len);
    addr_buf[inner_len] = '\0';

    struct in6_addr addr6;
    if (inet_pton(AF_INET6, addr_buf, &addr6) != 1) {
      return false;
    }
    char canon[INET6_ADDRSTRLEN];
    if (inet_ntop(AF_INET6, &addr6, canon, (socklen_t)sizeof(canon)) == NULL) {
      return false;
    }
    size_t canon_len = strlen(canon);
    if (canon_len + 3 > out_size || canon_len + 2 > HTTP_MAX_HOST_NAME) {
      return false;
    }
    out[0] = '[';
    memcpy(out + 1, canon, canon_len);
    out[1 + canon_len] = ']';
    out[2 + canon_len] = '\0';
    return true;
  }

  size_t host_len = 0;
  const char *colon = strchr(raw, ':');
  if (colon != NULL) {
    if (!allow_port || strchr(colon + 1, ':') != NULL) {
      return false;
    }
    int port = 0;
    if (!http_parse_port(colon + 1, &port)) {
      return false;
    }
    host_len = (size_t)(colon - raw);
  } else {
    host_len = strlen(raw);
  }

  if (host_len == 0 || host_len > HTTP_MAX_HOST_NAME || host_len >= out_size) {
    return false;
  }

  bool label_start = true;
  for (size_t i = 0; i < host_len; i++) {
    unsigned char c = (unsigned char)raw[i];
    if (c == '.') {
      if (label_start || i + 1 == host_len || raw[i - 1] == '-') {
        return false;
      }
      out[i] = '.';
      label_start = true;
      continue;
    }
    if (c >= 'A' && c <= 'Z') {
      c = (unsigned char)(c + ('a' - 'A'));
    } else if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-')) {
      return false;
    }
    if (c == '-' && label_start) {
      return false;
    }
    out[i] = (char)c;
    label_start = false;
  }
  if (raw[host_len - 1] == '-') {
    return false;
  }
  out[host_len] = '\0';
  return true;
}

int http_url_decode(const char *src, char *dst, size_t dst_size) {
  if (src == NULL || dst == NULL || dst_size == 0) {
    return -1;
  }

  size_t out = 0;
  for (size_t i = 0; src[i] != '\0'; i++) {
    unsigned char ch;
    if (src[i] == '%') {
      if (src[i + 1] == '\0' || src[i + 2] == '\0' ||
          !decode_percent_byte(src + i, 3, &ch)) {
        return -1;
      }
      i += 2;
    } else {
      ch = (unsigned char)src[i];
    }

    if (out + 1 >= dst_size) {
      return -1;
    }
    dst[out++] = (char)ch;
  }

  dst[out] = '\0';
  return 0;
}

int http_split_target(const char *target,
                      size_t target_len,
                      char *out_path,
                      size_t path_size,
                      char *out_query,
                      size_t query_size) {
  if (out_path == NULL || path_size == 0 || out_query == NULL || query_size == 0) {
    return -1;
  }
  out_path[0] = '\0';
  out_query[0] = '\0';
  if (target == NULL || target_len == 0) {
    return -1;
  }

  size_t copy_len = 0;
  while (copy_len < target_len && target[copy_len] != '?' && target[copy_len] != '#') {
    copy_len++;
  }
  if (copy_len == 0 || copy_len >= HTTP_MAX_PATH) {
    return -1;
  }

  char raw_path[HTTP_MAX_PATH];
  memcpy(raw_path, target, copy_len);
  raw_path[copy_len] = '\0';

  /* Keep the raw query (up to any fragment) so redirects can preserve it */
  if (copy_len < target_len && target[copy_len] == '?') {
    size_t q = copy_len + 1;
    size_t qlen = 0;
    while (q < target_len && target[q] != '#') {
      unsigned char c = (unsigned char)target[q];
      if (c <= 0x20 || c == 0x7F || qlen + 1 >= query_size) {
        return -1;
      }
      out_query[qlen++] = (char)c;
      q++;
    }
    out_query[qlen] = '\0';
  }

  if (http_url_decode(raw_path, out_path, path_size) != 0) {
    return -1;
  }
  for (size_t i = 0; out_path[i] != '\0'; i++) {
    unsigned char c = (unsigned char)out_path[i];
    if (c < 0x20 || c == 0x7F) {
      return -1;
    }
  }
  return 0;
}

int http_parse_url(const char *url,
                   size_t url_len,
                   char *out_host,
                   size_t host_size,
                   char *out_path,
                   size_t path_size,
                   char *out_query,
                   size_t query_size) {
  if (url == NULL || out_host == NULL || host_size == 0 || out_path == NULL || path_size == 0 ||
      out_query == NULL || query_size == 0 || url_len == 0 || url_len >= HTTP_MAX_PATH) {
    return -1;
  }

  size_t scheme_len = 0;
  if (url_len > 7 && strncasecmp(url, "http://", 7) == 0) {
    scheme_len = 7;
  } else if (url_len > 8 && strncasecmp(url, "https://", 8) == 0) {
    scheme_len = 8;
  } else {
    return -1;
  }

  const char *url_end = url + url_len;
  const char *auth_start = url + scheme_len;
  const char *p_abs = auth_start;
  while (p_abs < url_end && *p_abs != '/' && *p_abs != '?' && *p_abs != '#') {
    unsigned char c = (unsigned char)*p_abs;
    if (c <= 0x20 || c >= 0x7F) {
      return -1;
    }
    p_abs++;
  }

  size_t auth_len = (size_t)(p_abs - auth_start);
  if (auth_len == 0 || auth_len >= HTTP_MAX_HOST) {
    return -1;
  }
  char raw_host[HTTP_MAX_HOST];
  memcpy(raw_host, auth_start, auth_len);
  raw_host[auth_len] = '\0';
  if (!http_normalize_host(raw_host, out_host, host_size, true)) {
    return -1;
  }

  size_t rem = (size_t)(url_end - p_abs);
  if (rem > 0 && *p_abs == '/') {
    return http_split_target(p_abs, rem, out_path, path_size, out_query, query_size);
  }

  char synthetic[HTTP_MAX_PATH + 1];
  if (rem >= HTTP_MAX_PATH) {
    return -1;
  }
  synthetic[0] = '/';
  if (rem > 0) {
    memcpy(synthetic + 1, p_abs, rem);
  }
  return http_split_target(synthetic, rem + 1, out_path, path_size, out_query, query_size);
}

int http_parse_request(const char *raw, http_request_t *req) {
  if (raw == NULL || req == NULL) {
    return 400;
  }

  memset(req, 0, sizeof(*req));

  const char *line_end = strstr(raw, "\r\n");
  if (line_end == NULL) {
    return 400;
  }

  const char *sp1 = memchr(raw, ' ', (size_t)(line_end - raw));
  if (sp1 == NULL || sp1 == raw) {
    return 400;
  }

  const char *target_start = sp1 + 1;
  const char *sp2 = memchr(target_start, ' ', (size_t)(line_end - target_start));
  if (sp2 == NULL || sp2 == target_start) {
    return 400;
  }

  const char *ver_start = sp2 + 1;
  size_t ver_len = (size_t)(line_end - ver_start);
  bool is_http11 = (ver_len == 8 && memcmp(ver_start, "HTTP/1.1", 8) == 0);
  bool is_http10 = (ver_len == 8 && memcmp(ver_start, "HTTP/1.0", 8) == 0);
  if (!is_http11 && !is_http10) {
    return 400;
  }

  /* Validate method token and preserve its name for logging and post-auth 405 checks */
  size_t method_len = (size_t)(sp1 - raw);
  for (size_t i = 0; i < method_len; i++) {
    if (!isupper((unsigned char)raw[i])) {
      return 400;
    }
  }
  size_t mcopy = (method_len < sizeof(req->method_name) - 1) ? method_len
                                                             : (sizeof(req->method_name) - 1);
  memcpy(req->method_name, raw, mcopy);
  req->method_name[mcopy] = '\0';

  if (method_len == 3 && memcmp(raw, "GET", 3) == 0) {
    req->method = HTTP_METHOD_GET;
  } else if (method_len == 4 && memcmp(raw, "HEAD", 4) == 0) {
    req->method = HTTP_METHOD_HEAD;
  } else {
    req->method = HTTP_METHOD_OTHER;
  }

  /* Extract target path (origin-form "/..." or absolute-form "http(s)://host/...") */
  size_t target_len = (size_t)(sp2 - target_start);
  if (target_len == 0 || target_len >= HTTP_MAX_PATH) {
    return 400;
  }

  bool has_abs_host = false;
  char abs_norm_host[HTTP_MAX_HOST_NAME + 1] = "";

  if (target_start[0] == '/') {
    if (http_split_target(target_start,
                          target_len,
                          req->path,
                          sizeof(req->path),
                          req->query,
                          sizeof(req->query)) != 0) {
      return 400;
    }
  } else {
    if (http_parse_url(target_start,
                       target_len,
                       abs_norm_host,
                       sizeof(abs_norm_host),
                       req->path,
                       sizeof(req->path),
                       req->query,
                       sizeof(req->query)) != 0) {
      return 400;
    }
    has_abs_host = true;
  }

  /* Scan headers for Host, Authorization, and caching/range headers */
  bool seen_host = false;
  bool seen_auth = false;
  bool seen_range = false;
  const char *p = line_end + 2;
  while (*p != '\0') {
    const char *next = strstr(p, "\r\n");
    if (next == NULL || next == p) {
      break;
    }
    size_t hlen = (size_t)(next - p);

    /*
     * RFC 9112 §5.1 / RFC 9110 §5.5: every header line must begin with a
     * non-empty tchar field-name immediately followed by ':' (no whitespace
     * before ':' and no obs-fold leading whitespace), and field-value bytes
     * must not contain control characters other than HTAB.
     */
    const char *colon = memchr(p, ':', hlen);
    if (colon == NULL || colon == p) {
      return 400;
    }
    for (const char *fn = p; fn < colon; fn++) {
      if (!is_http_tchar((unsigned char)*fn)) {
        return 400;
      }
    }
    for (const char *fv = colon + 1; fv < next; fv++) {
      unsigned char c = (unsigned char)*fv;
      if ((c < 0x20 && c != '\t') || c == 0x7F) {
        return 400;
      }
    }

    const char *host_prefix = "Host:";
    size_t host_plen = 5;
    if (hlen >= host_plen && strncasecmp(p, host_prefix, host_plen) == 0) {
      if (seen_host) {
        return 400; /* RFC 9112: duplicate Host header */
      }
      seen_host = true;
      const char *val = p + host_plen;
      const char *vend = next;
      trim_ows(&val, &vend);
      size_t vlen = (size_t)(vend - val);
      if (vlen == 0 || vlen >= sizeof(req->host)) {
        return 400;
      }
      for (size_t i = 0; i < vlen; i++) {
        unsigned char c = (unsigned char)val[i];
        if (c <= 0x20 || c >= 0x7F || c == '/' || c == '\\') {
          return 400;
        }
      }
      memcpy(req->host, val, vlen);
      req->host[vlen] = '\0';
      p = next + 2;
      continue;
    }

    const char *auth_prefix = "Authorization:";
    size_t auth_plen = 14;
    if (hlen >= auth_plen && strncasecmp(p, auth_prefix, auth_plen) == 0) {
      if (seen_auth) {
        return 400; /* Reject duplicate Authorization headers */
      }
      seen_auth = true;
      const char *val = p + auth_plen;
      const char *vend = next;
      trim_ows(&val, &vend);
      size_t vlen = (size_t)(vend - val);
      if (vlen >= sizeof(req->authorization)) {
        return 400;
      }
      for (size_t i = 0; i < vlen; i++) {
        unsigned char c = (unsigned char)val[i];
        if (c < 0x20 || c == 0x7F) {
          return 400;
        }
      }
      memcpy(req->authorization, val, vlen);
      req->authorization[vlen] = '\0';
      p = next + 2;
      continue;
    }

    static const struct {
      const char *name;
      size_t name_len;
      bool merge_csv;
      size_t offset;
      size_t cap;
    } extra_hdrs[] = {
        {"If-Modified-Since:", 18, false, offsetof(http_request_t, if_modified_since), HTTP_MAX_DATE},
        {"If-None-Match:", 14, true, offsetof(http_request_t, if_none_match), HTTP_MAX_IF_NONE_MATCH},
        {"Accept-Encoding:", 16, true, offsetof(http_request_t, accept_encoding), HTTP_MAX_ACCEPT_ENCODING},
        {"Range:", 6, false, offsetof(http_request_t, range), HTTP_MAX_RANGE},
        {"If-Range:", 9, false, offsetof(http_request_t, if_range), HTTP_MAX_DATE},
    };
    for (size_t i = 0; i < sizeof(extra_hdrs) / sizeof(extra_hdrs[0]); i++) {
      if (hlen >= extra_hdrs[i].name_len &&
          strncasecmp(p, extra_hdrs[i].name, extra_hdrs[i].name_len) == 0) {
        const char *val = p + extra_hdrs[i].name_len;
        const char *vend = next;
        trim_ows(&val, &vend);
        size_t vlen = (size_t)(vend - val);
        char *dst = (char *)req + extra_hdrs[i].offset;
        if (extra_hdrs[i].offset == offsetof(http_request_t, range)) {
          /* Treat multiple Range headers like multi-range (ignore and serve 200 OK). */
          if (!seen_range) {
            seen_range = true;
            if (vlen > 0 && vlen < extra_hdrs[i].cap) {
              memcpy(dst, val, vlen);
              dst[vlen] = '\0';
            }
          } else {
            dst[0] = '\0';
          }
        } else if (extra_hdrs[i].merge_csv) {
          append_csv_header(dst, extra_hdrs[i].cap, val, vlen);
        } else if (vlen > 0 && vlen < extra_hdrs[i].cap && dst[0] == '\0') {
          memcpy(dst, val, vlen);
          dst[vlen] = '\0';
        }
        break;
      }
    }
    p = next + 2;
  }

  /* RFC 9112 §3.2: HTTP/1.1 requests MUST contain a Host header */
  if (is_http11 && !seen_host) {
    return 400;
  }

  /*
   * Prevent Host vs. absolute-URI routing differentials: when an absolute-form
   * target is used alongside a Host header, their normalized hostnames must
   * match; in HTTP/1.0 without Host, populate req->host from the URI authority.
   */
  if (has_abs_host) {
    if (seen_host) {
      char hdr_norm_host[HTTP_MAX_HOST_NAME + 1];
      if (!http_normalize_host(req->host, hdr_norm_host, sizeof(hdr_norm_host), true) ||
          strcmp(abs_norm_host, hdr_norm_host) != 0) {
        return 400;
      }
    } else {
      memcpy(req->host, abs_norm_host, strlen(abs_norm_host) + 1);
    }
  }

  return 0;
}

const char *http_mime_type(const char *path) {
  if (path == NULL) {
    return "application/octet-stream";
  }

  const char *slash = strrchr(path, '/');
  const char *base = (slash != NULL) ? slash + 1 : path;
  const char *ext = strrchr(base, '.');
  if (ext == NULL || ext[1] == '\0') {
    return "application/octet-stream";
  }
  ext++;

  static const struct {
    const char *ext;
    const char *mime;
  } table[] = {
      {"html", "text/html; charset=utf-8"},
      {"htm", "text/html; charset=utf-8"},
      {"css", "text/css; charset=utf-8"},
      {"js", "application/javascript; charset=utf-8"},
      {"mjs", "application/javascript; charset=utf-8"},
      {"json", "application/json; charset=utf-8"},
      {"xml", "application/xml; charset=utf-8"},
      {"rss", "application/xml; charset=utf-8"},
      {"atom", "application/xml; charset=utf-8"},
      {"txt", "text/plain; charset=utf-8"},
      {"svg", "image/svg+xml"},
      {"png", "image/png"},
      {"jpg", "image/jpeg"},
      {"jpeg", "image/jpeg"},
      {"webp", "image/webp"},
      {"gif", "image/gif"},
      {"ico", "image/x-icon"},
      {"woff2", "font/woff2"},
      {"woff", "font/woff"},
      {"pdf", "application/pdf"},
      {"mp4", "video/mp4"},
      {"webm", "video/webm"},
      {"mp3", "audio/mpeg"},
      {"ogg", "audio/ogg"},
      {"m4a", "audio/mp4"},
      {"wav", "audio/wav"},
      {"avif", "image/avif"},
  };

  for (size_t i = 0; i < sizeof(table) / sizeof(table[0]); i++) {
    if (strcasecmp(ext, table[i].ext) == 0) {
      return table[i].mime;
    }
  }

  return "application/octet-stream";
}

bool http_format_date(time_t t, char *buf, size_t buf_size) {
  struct tm gm;
  if (gmtime_r(&t, &gm) == NULL) {
    return false;
  }
  return strftime(buf, buf_size, "%a, %d %b %Y %H:%M:%S GMT", &gm) > 0;
}

bool http_parse_date(const char *date_str, time_t *out) {
  if (date_str == NULL || out == NULL) {
    return false;
  }
  struct tm tm_val;
  memset(&tm_val, 0, sizeof(tm_val));
  const char *end = strptime(date_str, "%a, %d %b %Y %H:%M:%S GMT", &tm_val);
  if (end == NULL || *end != '\0') {
    return false;
  }
  *out = timegm(&tm_val);
  return true;
}

bool http_format_etag(uint64_t ino,
                      uint64_t size,
                      int64_t mtime,
                      http_encoding_t enc,
                      char *out,
                      size_t out_size) {
  if (out == NULL || out_size == 0) {
    return false;
  }
  const char *suffix = "";
  if (enc == HTTP_ENC_BR) {
    suffix = "-br";
  } else if (enc == HTTP_ENC_GZIP) {
    suffix = "-gz";
  }
  int n = snprintf(out,
                   out_size,
                   "W/\"%" PRIx64 "-%" PRIx64 "-%" PRIx64 "%s\"",
                   ino,
                   size,
                   (uint64_t)mtime,
                   suffix);
  return n > 0 && (size_t)n < out_size;
}

/* Extracts the quoted portion ("...") of an entity-tag, stripping any W/ prefix. */
static bool extract_quoted_etag(const char *etag, const char **out_start, size_t *out_len) {
  if (etag == NULL) {
    return false;
  }
  const char *p = etag;
  if ((p[0] == 'W' || p[0] == 'w') && p[1] == '/') {
    p += 2;
  }
  if (*p != '"') {
    return false;
  }
  const char *end = strchr(p + 1, '"');
  if (end == NULL || end[1] != '\0') {
    return false;
  }
  *out_start = p;
  *out_len = (size_t)(end - p + 1);
  return true;
}

bool http_if_none_match(const char *header, const char *etag) {
  if (header == NULL || etag == NULL || header[0] == '\0') {
    return false;
  }

  const char *target_q = NULL;
  size_t target_len = 0;
  if (!extract_quoted_etag(etag, &target_q, &target_len)) {
    return false;
  }

  const char *p = header;
  while (*p != '\0') {
    while (*p == ' ' || *p == '\t' || *p == ',') {
      p++;
    }
    if (*p == '\0') {
      break;
    }

    if (*p == '*') {
      const char *q = p + 1;
      while (*q == ' ' || *q == '\t') {
        q++;
      }
      if (*q == ',' || *q == '\0') {
        return true;
      }
    }

    if ((p[0] == 'W' || p[0] == 'w') && p[1] == '/') {
      p += 2;
    }
    if (*p == '"') {
      const char *qstart = p;
      const char *qend = strchr(p + 1, '"');
      if (qend == NULL) {
        return false;
      }
      size_t qlen = (size_t)(qend - qstart + 1);
      const char *after = qend + 1;
      while (*after == ' ' || *after == '\t') {
        after++;
      }
      if ((*after == ',' || *after == '\0') &&
          qlen == target_len &&
          memcmp(qstart, target_q, target_len) == 0) {
        return true;
      }
      p = after;
      continue;
    }

    while (*p != '\0' && *p != ',') {
      p++;
    }
  }

  return false;
}

/* Parses an Accept-Encoding item's optional `;q=...` weight, returning >0, 0, or -1 if invalid. */
static int parse_ae_qvalue(const char *params, const char *item_end) {
  const char *p = params;
  while (p < item_end) {
    while (p < item_end && (*p == ';' || *p == ' ' || *p == '\t')) {
      p++;
    }
    if (p >= item_end) {
      break;
    }
    const char *seg_end = p;
    while (seg_end < item_end && *seg_end != ';') {
      seg_end++;
    }

    if (seg_end - p >= 2 && (p[0] == 'q' || p[0] == 'Q')) {
      const char *eq = p + 1;
      while (eq < seg_end && (*eq == ' ' || *eq == '\t')) {
        eq++;
      }
      if (eq < seg_end && *eq == '=') {
        const char *val = eq + 1;
        const char *vend = seg_end;
        trim_ows(&val, &vend);
        size_t vlen = (size_t)(vend - val);
        if (vlen == 0) {
          return -1;
        }
        /* Reject invalid chars or >1 weights; treat 0 / 0.000 strictly as q=0 */
        if (val[0] == '1') {
          if (vlen == 1) {
            return 1;
          }
          if (val[1] != '.' || vlen > 5) {
            return -1;
          }
          for (size_t i = 2; i < vlen; i++) {
            if (val[i] != '0') {
              return -1;
            }
          }
          return 1;
        }
        if (val[0] == '0') {
          if (vlen == 1) {
            return 0;
          }
          if (val[1] != '.' || vlen > 5) {
            return -1;
          }
          bool nonzero = false;
          for (size_t i = 2; i < vlen; i++) {
            if (val[i] < '0' || val[i] > '9') {
              return -1;
            }
            if (val[i] != '0') {
              nonzero = true;
            }
          }
          return nonzero ? 1 : 0;
        }
        return -1;
      }
    }
    p = seg_end;
  }
  return 1;
}

unsigned int http_parse_accept_encoding(const char *header) {
  if (header == NULL || header[0] == '\0') {
    return 0;
  }

  bool br_pos = false;
  bool br_zero = false;
  bool gz_pos = false;
  bool gz_zero = false;

  const char *p = header;
  while (*p != '\0') {
    while (*p == ' ' || *p == '\t' || *p == ',') {
      p++;
    }
    if (*p == '\0') {
      break;
    }

    const char *item_end = p;
    while (*item_end != '\0' && *item_end != ',') {
      item_end++;
    }

    const char *semi = p;
    while (semi < item_end && *semi != ';') {
      semi++;
    }
    const char *tok_start = p;
    const char *tok_end = semi;
    trim_ows(&tok_start, &tok_end);
    size_t tok_len = (size_t)(tok_end - tok_start);

    int qstate = parse_ae_qvalue(semi, item_end);
    if (tok_len == 2 && strncasecmp(tok_start, "br", 2) == 0) {
      if (qstate > 0) {
        br_pos = true;
      } else {
        br_zero = true;
      }
    } else if (tok_len == 4 && strncasecmp(tok_start, "gzip", 4) == 0) {
      if (qstate > 0) {
        gz_pos = true;
      } else {
        gz_zero = true;
      }
    }

    p = item_end;
  }

  unsigned int mask = 0;
  if (br_pos && !br_zero) {
    mask |= HTTP_AE_BR;
  }
  if (gz_pos && !gz_zero) {
    mask |= HTTP_AE_GZIP;
  }
  return mask;
}

/* Parses an unsigned non-negative decimal integer in [s, end), guarding int64_t overflow. */
static bool parse_nonneg_i64(const char *s, const char *end, int64_t *out) {
  if (s >= end) {
    return false;
  }
  int64_t val = 0;
  for (const char *p = s; p < end; p++) {
    if (*p < '0' || *p > '9') {
      return false;
    }
    int digit = *p - '0';
    if (val > (INT64_MAX - digit) / 10) {
      return false;
    }
    val = val * 10 + digit;
  }
  *out = val;
  return true;
}

http_range_result_t http_parse_range(const char *header,
                                     int64_t file_size,
                                     int64_t *out_start,
                                     int64_t *out_end) {
  if (header == NULL || out_start == NULL || out_end == NULL) {
    return HTTP_RANGE_NONE;
  }
  if (strncasecmp(header, "bytes=", 6) != 0) {
    return HTTP_RANGE_NONE;
  }

  const char *spec = header + 6;
  const char *spec_end = spec + strlen(spec);
  trim_ows(&spec, &spec_end);
  if (spec >= spec_end) {
    return HTTP_RANGE_NONE;
  }

  /* Ignore multi-range requests (RFC 9110 lets servers serve 200 OK instead). */
  for (const char *p = spec; p < spec_end; p++) {
    if (*p == ',') {
      return HTTP_RANGE_NONE;
    }
  }

  const char *dash = memchr(spec, '-', (size_t)(spec_end - spec));
  if (dash == NULL) {
    return HTTP_RANGE_NONE;
  }
  if (dash == spec && dash + 1 == spec_end) {
    return HTTP_RANGE_NONE;
  }

  bool has_start = dash > spec;
  bool has_end = dash + 1 < spec_end;
  int64_t start = 0;
  int64_t end = 0;

  if (has_start && !parse_nonneg_i64(spec, dash, &start)) {
    return HTTP_RANGE_NONE;
  }
  if (has_end && !parse_nonneg_i64(dash + 1, spec_end, &end)) {
    return HTTP_RANGE_NONE;
  }

  if (file_size <= 0) {
    return HTTP_RANGE_UNSATISFIABLE;
  }

  if (!has_start) {
    /* Suffix range: bytes=-N (last N bytes). */
    if (end == 0) {
      return HTTP_RANGE_UNSATISFIABLE;
    }
    *out_start = (end >= file_size) ? 0 : (file_size - end);
    *out_end = file_size - 1;
    return HTTP_RANGE_OK;
  }

  if (start >= file_size) {
    return HTTP_RANGE_UNSATISFIABLE;
  }

  if (!has_end) {
    *out_start = start;
    *out_end = file_size - 1;
    return HTTP_RANGE_OK;
  }

  if (start > end) {
    return HTTP_RANGE_UNSATISFIABLE;
  }

  *out_start = start;
  *out_end = (end >= file_size) ? (file_size - 1) : end;
  return HTTP_RANGE_OK;
}

/*
 * Resolves candidate via realpath(), enforces docroot confinement and hidden-path
 * hiding, verifies it is a regular file, and copies the resolved path into
 * out_path (if non-NULL). Returns 200 on success or 400/403/404.
 */
static int resolve_confined_regfile(const char *docroot_real,
                                    const char *candidate,
                                    char *out_path,
                                    size_t out_size) {
  char resolved[PATH_MAX];
  if (realpath(candidate, resolved) == NULL) {
    return (errno == EACCES) ? 403 : 404;
  }
  if (!is_within_docroot(docroot_real, resolved)) {
    return 403;
  }
  if (has_hidden_segment(docroot_relative(docroot_real, resolved))) {
    return 404;
  }
  struct stat st;
  if (stat(resolved, &st) != 0 || !S_ISREG(st.st_mode)) {
    return 403;
  }
  if (out_path != NULL) {
    if (strlen(resolved) + 1 > out_size) {
      return 400;
    }
    strcpy(out_path, resolved);
  }
  return 200;
}

int http_resolve_path(const char *docroot_real,
                      const char *req_path,
                      char *out_path,
                      size_t out_size,
                      bool *needs_redirect) {
  if (needs_redirect != NULL) {
    *needs_redirect = false;
  }
  if (docroot_real == NULL || req_path == NULL || req_path[0] != '/') {
    return 400;
  }
  if (has_root_escape(req_path)) {
    return 403;
  }
  /* Hide dotfiles; 404 (not 403) so we don't reveal that e.g. /.git exists */
  if (has_hidden_segment(req_path)) {
    return 404;
  }

  char candidate[PATH_MAX];
  int n = snprintf(candidate, sizeof(candidate), "%s%s", docroot_real, req_path);
  if (n < 0 || (size_t)n >= sizeof(candidate)) {
    return 400;
  }

  char resolved[PATH_MAX];
  if (realpath(candidate, resolved) == NULL) {
    if (errno == EACCES) {
      return 403;
    }
    if (errno == ENOENT || errno == ENOTDIR) {
      return 404;
    }
    return 400;
  }

  if (!is_within_docroot(docroot_real, resolved)) {
    return 403;
  }
  /* A symlink inside docroot may still point at a hidden path */
  if (has_hidden_segment(docroot_relative(docroot_real, resolved))) {
    return 404;
  }

  struct stat st;
  if (stat(resolved, &st) != 0) {
    return (errno == EACCES) ? 403 : 404;
  }

  if (S_ISDIR(st.st_mode)) {
    size_t req_len = strlen(req_path);
    if (req_path[req_len - 1] != '/') {
      if (needs_redirect != NULL) {
        *needs_redirect = true;
      }
      return 301;
    }

    char index_candidate[PATH_MAX];
    int idx_n = snprintf(index_candidate, sizeof(index_candidate), "%s/index.html", resolved);
    if (idx_n < 0 || (size_t)idx_n >= sizeof(index_candidate)) {
      return 400;
    }
    /*
     * Fast-path non-symlink index.html: resolved is already canonical, confined
     * to docroot_real, and free of hidden segments. Only symlinks need a second
     * realpath() confinement check.
     */
    struct stat ist;
    if (lstat(index_candidate, &ist) != 0) {
      return (errno == EACCES) ? 403 : 404;
    }
    if (S_ISLNK(ist.st_mode)) {
      return resolve_confined_regfile(docroot_real, index_candidate, out_path, out_size);
    }
    if (!S_ISREG(ist.st_mode)) {
      return 403;
    }
    if (strlen(index_candidate) + 1 > out_size) {
      return 400;
    }
    strcpy(out_path, index_candidate);
    return 200;
  }

  if (!S_ISREG(st.st_mode)) {
    return 403;
  }
  if (strlen(resolved) + 1 > out_size) {
    return 400;
  }
  strcpy(out_path, resolved);
  return 200;
}

/* Formats an optional "Server: <value>\r\n" header line into buf (empty if NULL). */
static void format_server_header(const char *server_header, char *buf, size_t buf_size) {
  buf[0] = '\0';
  if (server_header != NULL && server_header[0] != '\0') {
    int n = snprintf(buf, buf_size, "Server: %s\r\n", server_header);
    if (n < 0 || (size_t)n >= buf_size) {
      buf[0] = '\0'; /* never emit a truncated header line without its CRLF */
    }
  }
}

/* Formats the current UTC time as a "Date: <IMF-fixdate>\r\n" header line. */
static void format_date_header(char *buf, size_t buf_size) {
  buf[0] = '\0';
  char now_str[HTTP_MAX_DATE];
  if (http_format_date(time(NULL), now_str, sizeof(now_str))) {
    int n = snprintf(buf, buf_size, "Date: %s\r\n", now_str);
    if (n < 0 || (size_t)n >= buf_size) {
      buf[0] = '\0';
    }
  }
}

/*
 * Formats the standard HTTP/1.1 status line, Date, optional Server header, and
 * SECURITY_HEADERS into buf. Returns bytes written, or -1 on truncation.
 */
static int format_response_preamble(char *buf,
                                    size_t buf_size,
                                    int status,
                                    const char *server_header) {
  char date_line[HTTP_MAX_DATE + 16];
  format_date_header(date_line, sizeof(date_line));
  char srv_line[160];
  format_server_header(server_header, srv_line, sizeof(srv_line));

  int n = snprintf(buf,
                   buf_size,
                   "HTTP/1.1 %d %s\r\n"
                   "%s%s" SECURITY_HEADERS,
                   status,
                   status_reason(status),
                   date_line,
                   srv_line);
  if (n < 0 || (size_t)n >= buf_size) {
    return -1;
  }
  return n;
}

void http_send_error(net_conn_t *conn,
                     int status,
                     const char *docroot_real,
                     bool is_head,
                     const char *server_header,
                     bool is_private) {
  const char *reason = status_reason(status);
  const char *cache_line = is_private ? "Cache-Control: private, no-store\r\n" : "";

  /* Serve custom <docroot>/404.html or <docroot>/410.html when available */
  const char *custom_page = (status == 404) ? "404.html" : (status == 410) ? "410.html" : NULL;
  if (custom_page != NULL && docroot_real != NULL) {
    char candidate[PATH_MAX];
    char resolved[PATH_MAX];
    int n = snprintf(candidate, sizeof(candidate), "%s/%s", docroot_real, custom_page);
    if (n > 0 && (size_t)n < sizeof(candidate)) {
      int fd = open(candidate, O_RDONLY | O_NOFOLLOW);
      if (fd < 0 && errno == ELOOP &&
          resolve_confined_regfile(docroot_real, candidate, resolved, sizeof(resolved)) == 200) {
        fd = open(resolved, O_RDONLY | O_NOFOLLOW);
      }
      if (fd >= 0) {
        struct stat st;
        if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode)) {
          char header[1024];
          int plen = format_response_preamble(header, sizeof(header), status, server_header);
          int rlen = (plen > 0) ? snprintf(header + plen,
                                           sizeof(header) - (size_t)plen,
                                           "%s"
                                           "Content-Type: text/html; charset=utf-8\r\n"
                                           "Content-Length: %lld\r\n"
                                           "Connection: close\r\n"
                                           "\r\n",
                                           cache_line,
                                           (long long)st.st_size)
                                : -1;
          if (plen > 0 && rlen > 0 && (size_t)(plen + rlen) < sizeof(header)) {
            net_conn_write_all(conn, header, (size_t)(plen + rlen));
            if (!is_head) {
              stream_fd(conn, fd, -1);
            }
          }
          close(fd);
          return;
        }
        close(fd);
      }
    }
  }

  char body[128];
  int blen = snprintf(body, sizeof(body), "%d %s\n", status, reason);
  if (blen < 0 || (size_t)blen >= sizeof(body)) {
    blen = 0;
  }

  const char *allow_line = (status == 405) ? "Allow: GET, HEAD\r\n" : "";
  char header[1024];
  int plen = format_response_preamble(header, sizeof(header), status, server_header);
  int rlen = (plen > 0) ? snprintf(header + plen,
                                   sizeof(header) - (size_t)plen,
                                   "%s%s"
                                   "Content-Type: text/plain; charset=utf-8\r\n"
                                   "Content-Length: %d\r\n"
                                   "Connection: close\r\n"
                                   "\r\n",
                                   allow_line,
                                   cache_line,
                                   blen)
                        : -1;

  if (plen > 0 && rlen > 0 && (size_t)(plen + rlen) < sizeof(header)) {
    net_conn_write_all(conn, header, (size_t)(plen + rlen));
    if (!is_head && blen > 0) {
      net_conn_write_all(conn, body, (size_t)blen);
    }
  }
}

void http_send_gone(net_conn_t *conn,
                    const char *docroot_real,
                    bool is_head,
                    const char *server_header,
                    bool is_private) {
  http_send_error(conn, 410, docroot_real, is_head, server_header, is_private);
}

void http_send_unauthorized(net_conn_t *conn,
                            const char *realm,
                            bool is_head,
                            const char *server_header) {
  const char *safe_realm = (realm != NULL && realm[0] != '\0') ? realm : "Restricted";
  const char *body = "401 Unauthorized\n";
  size_t blen = strlen(body);

  char header[1024];
  int plen = format_response_preamble(header, sizeof(header), 401, server_header);
  int rlen = (plen > 0) ? snprintf(header + plen,
                                   sizeof(header) - (size_t)plen,
                                   "WWW-Authenticate: Basic realm=\"%s\", charset=\"UTF-8\"\r\n"
                                   "Cache-Control: private, no-store\r\n"
                                   "Content-Type: text/plain; charset=utf-8\r\n"
                                   "Content-Length: %zu\r\n"
                                   "Connection: close\r\n"
                                   "\r\n",
                                   safe_realm,
                                   blen)
                        : -1;

  if (plen > 0 && rlen > 0 && (size_t)(plen + rlen) < sizeof(header)) {
    net_conn_write_all(conn, header, (size_t)(plen + rlen));
    if (!is_head) {
      net_conn_write_all(conn, body, blen);
    }
  }
}

bool http_is_path_safe(unsigned char c) {
  if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
    return true;
  }
  return strchr("-._~!$&'()*+,;=:@/", c) != NULL && c != '\0';
}

bool http_append_encoded(char *out, size_t out_size, size_t *pos, unsigned char c, bool keep) {
  static const char hex[] = "0123456789ABCDEF";
  if (out == NULL || pos == NULL || out_size == 0) {
    return false;
  }
  if (keep) {
    if (*pos + 1 >= out_size) {
      return false;
    }
    out[(*pos)++] = (char)c;
    out[*pos] = '\0';
    return true;
  }
  if (*pos + 3 >= out_size) {
    return false;
  }
  out[(*pos)++] = '%';
  out[(*pos)++] = hex[c >> 4];
  out[(*pos)++] = hex[c & 0x0F];
  out[*pos] = '\0';
  return true;
}

bool http_append_encoded_query(char *out, size_t out_size, size_t *pos, const char *query) {
  if (query == NULL || query[0] == '\0') {
    return true;
  }
  if (!http_append_encoded(out, out_size, pos, '?', true)) {
    return false;
  }
  for (const unsigned char *q = (const unsigned char *)query; *q != '\0'; q++) {
    bool keep = http_is_path_safe(*q) || *q == '%' || *q == '?';
    if (!http_append_encoded(out, out_size, pos, *q, keep)) {
      return false;
    }
  }
  return true;
}

bool http_parse_redirect_status(const char *tok, bool allow_gone, int *out_status) {
  if (tok == NULL || out_status == NULL) {
    return false;
  }
  static const struct {
    const char *str;
    int code;
  } table[] = {
      {"301", 301},
      {"302", 302},
      {"307", 307},
      {"308", 308},
      {"410", 410},
  };
  for (size_t i = 0; i < sizeof(table) / sizeof(table[0]); i++) {
    if (table[i].code == 410 && !allow_gone) {
      continue;
    }
    if (strcmp(tok, table[i].str) == 0) {
      *out_status = table[i].code;
      return true;
    }
  }
  return false;
}

bool http_is_valid_http_url(const char *url) {
  if (url == NULL) {
    return false;
  }
  size_t prefix_len = 0;
  if (strncmp(url, "http://", 7) == 0) {
    prefix_len = 7;
  } else if (strncmp(url, "https://", 8) == 0) {
    prefix_len = 8;
  } else {
    return false;
  }
  unsigned char h = (unsigned char)url[prefix_len];
  if (h <= 0x20 || h == 0x7F || h == '/' || h == '?' || h == '#') {
    return false;
  }
  return true;
}

/*
 * Appends "/<encoded path>[?encoded query]" onto out[0..out_size) at *pos.
 * When force_trailing_slash is true, guarantees a trailing '/' before '?'.
 */
static bool append_encoded_path_and_query(const char *path,
                                          const char *query,
                                          bool force_trailing_slash,
                                          char *out,
                                          size_t out_size,
                                          size_t *pos) {
  /* Collapse leading slashes: "//evil.com" must never become protocol-relative */
  while (*path == '/') {
    path++;
  }
  if (!http_append_encoded(out, out_size, pos, '/', true)) {
    return false;
  }

  /* Re-encode the decoded path ('%', '\\', spaces, non-ASCII, ... become %XX) */
  for (const unsigned char *p = (const unsigned char *)path; *p != '\0'; p++) {
    if (!http_append_encoded(out, out_size, pos, *p, http_is_path_safe(*p))) {
      return false;
    }
  }
  if (force_trailing_slash && (*pos == 0 || out[*pos - 1] != '/')) {
    if (!http_append_encoded(out, out_size, pos, '/', true)) {
      return false;
    }
  }

  /* Query is still raw/percent-encoded: keep '%' and '?', escape anything else unsafe */
  return http_append_encoded_query(out, out_size, pos, query);
}

int http_build_location(const char *path, const char *query, char *out, size_t out_size) {
  if (path == NULL || out == NULL || out_size == 0) {
    return -1;
  }
  size_t pos = 0;
  return append_encoded_path_and_query(path, query, true, out, out_size, &pos) ? 0 : -1;
}

int http_build_domain_redirect(const char *base_url,
                               const char *path,
                               const char *query,
                               char *out,
                               size_t out_size) {
  if (base_url == NULL || base_url[0] == '\0' || path == NULL || out == NULL || out_size == 0) {
    return -1;
  }
  size_t blen = strlen(base_url);
  while (blen > 0 && base_url[blen - 1] == '/') {
    blen--;
  }
  if (blen == 0 || blen >= out_size) {
    return -1;
  }
  memcpy(out, base_url, blen);
  out[blen] = '\0';
  size_t pos = blen;
  return append_encoded_path_and_query(path, query, false, out, out_size, &pos) ? 0 : -1;
}

void http_send_redirect(net_conn_t *conn,
                        int status,
                        const char *location,
                        const char *server_header,
                        bool is_private) {
  /* Defense-in-depth: never emit a Location header containing CR, LF, or CTLs. */
  if (location == NULL || location[0] == '\0') {
    http_send_error(conn, 500, NULL, false, server_header, is_private);
    return;
  }
  for (const unsigned char *p = (const unsigned char *)location; *p != '\0'; p++) {
    if (*p < 0x20 || *p == 0x7F) {
      http_send_error(conn, 500, NULL, false, server_header, is_private);
      return;
    }
  }

  const char *cache_ctl;
  if (is_private) {
    cache_ctl = "private, no-store";
  } else if (status == 301 || status == 308) {
    cache_ctl = "public, max-age=3600";
  } else {
    cache_ctl = "no-cache";
  }

  /* Buffer accommodates up to REDIRECTS_MAX_LOCATION (8192 bytes) plus response headers. */
  char header[8192 + 1024];
  int plen = format_response_preamble(header, sizeof(header), status, server_header);
  int rlen = (plen > 0) ? snprintf(header + plen,
                                   sizeof(header) - (size_t)plen,
                                   "Location: %s\r\n"
                                   "Cache-Control: %s\r\n"
                                   "Content-Length: 0\r\n"
                                   "Connection: close\r\n"
                                   "\r\n",
                                   location,
                                   cache_ctl)
                        : -1;
  if (plen > 0 && rlen > 0 && (size_t)(plen + rlen) < sizeof(header)) {
    net_conn_write_all(conn, header, (size_t)(plen + rlen));
  }
}

/* Case-insensitive suffix check for compressed extension guards. */
static bool ends_with_icase(const char *str, const char *suffix) {
  size_t slen = strlen(str);
  size_t xlen = strlen(suffix);
  return slen >= xlen && strcasecmp(str + slen - xlen, suffix) == 0;
}

/*
 * Attempts to open a pre-compressed companion (<orig_path><ext>) safely via
 * O_NOFOLLOW. Skips symlinks, non-regular files, and stale compressed files
 * whose mtime is older than orig_mtime so edits to source files are never masked.
 */
static bool try_open_precompressed(const char *orig_path,
                                   time_t orig_mtime,
                                   const char *ext,
                                   int *out_fd,
                                   struct stat *out_st) {
  char cand[PATH_MAX];
  int n = snprintf(cand, sizeof(cand), "%s%s", orig_path, ext);
  if (n <= 0 || (size_t)n >= sizeof(cand)) {
    return false;
  }
  int cfd = open(cand, O_RDONLY | O_NOFOLLOW);
  if (cfd < 0) {
    return false;
  }
  struct stat cst;
  if (fstat(cfd, &cst) != 0 || !S_ISREG(cst.st_mode) || cst.st_mtime < orig_mtime) {
    close(cfd);
    return false;
  }
  *out_fd = cfd;
  *out_st = cst;
  return true;
}

/* Emits a 416 Range Not Satisfiable response with Content-Range: bytes *\/total. */
static void send_range_not_satisfiable(net_conn_t *conn,
                                       int64_t total_size,
                                       bool is_head,
                                       const char *server_header,
                                       bool is_private) {
  const char *body = "416 Range Not Satisfiable\n";
  size_t blen = strlen(body);
  const char *cache_line = is_private ? "Cache-Control: private, no-store\r\n" : "";

  char header[1024];
  int plen = format_response_preamble(header, sizeof(header), 416, server_header);
  int rlen = (plen > 0) ? snprintf(header + plen,
                                   sizeof(header) - (size_t)plen,
                                   "%s"
                                   "Content-Range: bytes */%lld\r\n"
                                   "Content-Type: text/plain; charset=utf-8\r\n"
                                   "Content-Length: %zu\r\n"
                                   "Connection: close\r\n"
                                   "\r\n",
                                   cache_line,
                                   (long long)total_size,
                                   blen)
                        : -1;
  if (plen > 0 && rlen > 0 && (size_t)(plen + rlen) < sizeof(header)) {
    if (net_conn_write_all(conn, header, (size_t)(plen + rlen)) >= 0 && !is_head) {
      net_conn_write_all(conn, body, blen);
    }
  }
}

int http_serve_file(net_conn_t *conn,
                    const char *docroot_real,
                    const char *file_path,
                    const http_request_t *req,
                    const char *server_header,
                    bool is_private,
                    bool allow_precompressed) {
  bool is_head = (req->method == HTTP_METHOD_HEAD);
  int fd = open(file_path, O_RDONLY | O_NOFOLLOW);
  if (fd < 0) {
    int err_status = (errno == EACCES || errno == ELOOP) ? 403 : 404;
    http_send_error(conn, err_status, docroot_real, is_head, server_header, is_private);
    return err_status;
  }

  struct stat st;
  if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
    close(fd);
    http_send_error(conn, 403, NULL, is_head, server_header, is_private);
    return 403;
  }

  const char *mime = http_mime_type(file_path);
  bool already_compressed = ends_with_icase(file_path, ".br") || ends_with_icase(file_path, ".gz");
  bool emit_vary = allow_precompressed && !already_compressed;
  http_encoding_t enc = HTTP_ENC_IDENTITY;

  /*
   * Pre-compressed assets are skipped on Range requests so byte offsets always
   * address the canonical identity representation.
   */
  if (emit_vary && req->range[0] == '\0') {
    unsigned int ae = http_parse_accept_encoding(req->accept_encoding);
    int cfd = -1;
    struct stat cst;
    if ((ae & HTTP_AE_BR) != 0 && try_open_precompressed(file_path, st.st_mtime, ".br", &cfd, &cst)) {
      close(fd);
      fd = cfd;
      st = cst;
      enc = HTTP_ENC_BR;
    } else if ((ae & HTTP_AE_GZIP) != 0 &&
               try_open_precompressed(file_path, st.st_mtime, ".gz", &cfd, &cst)) {
      close(fd);
      fd = cfd;
      st = cst;
      enc = HTTP_ENC_GZIP;
    }
  }

  /* Authenticated responses must never be cached by shared proxies/CDNs */
  const char *cache_ctrl = is_private ? "private, no-store" : "public, max-age=3600";

  char etag[HTTP_MAX_ETAG];
  bool has_etag = http_format_etag(
      (uint64_t)st.st_ino, (uint64_t)st.st_size, (int64_t)st.st_mtime, enc, etag, sizeof(etag));
  char etag_line[HTTP_MAX_ETAG + 16];
  etag_line[0] = '\0';
  if (has_etag) {
    int en = snprintf(etag_line, sizeof(etag_line), "ETag: %s\r\n", etag);
    if (en < 0 || (size_t)en >= sizeof(etag_line)) {
      etag_line[0] = '\0';
    }
  }

  char last_mod[HTTP_MAX_DATE];
  bool has_date = http_format_date(st.st_mtime, last_mod, sizeof(last_mod));
  char lm_line[HTTP_MAX_DATE + 24];
  lm_line[0] = '\0';
  if (has_date) {
    int ln = snprintf(lm_line, sizeof(lm_line), "Last-Modified: %s\r\n", last_mod);
    if (ln < 0 || (size_t)ln >= sizeof(lm_line)) {
      lm_line[0] = '\0';
    }
  }

  const char *vary_line = emit_vary ? "Vary: Accept-Encoding\r\n" : "";

  /* RFC 9110: If-None-Match takes precedence over If-Modified-Since when present. */
  bool not_modified = false;
  if (req->if_none_match[0] != '\0') {
    not_modified = has_etag && http_if_none_match(req->if_none_match, etag);
  } else if (has_date && req->if_modified_since[0] != '\0') {
    time_t ims_time = 0;
    not_modified = http_parse_date(req->if_modified_since, &ims_time) && ims_time >= st.st_mtime;
  }

  if (not_modified) {
    char not_mod[1536];
    int plen = format_response_preamble(not_mod, sizeof(not_mod), 304, server_header);
    int rlen = (plen > 0) ? snprintf(not_mod + plen,
                                     sizeof(not_mod) - (size_t)plen,
                                     "%s%s"
                                     "Cache-Control: %s\r\n"
                                     "%s"
                                     "Connection: close\r\n"
                                     "\r\n",
                                     etag_line,
                                     lm_line,
                                     cache_ctrl,
                                     vary_line)
                          : -1;
    if (plen > 0 && rlen > 0 && (size_t)(plen + rlen) < sizeof(not_mod)) {
      net_conn_write_all(conn, not_mod, (size_t)(plen + rlen));
    }
    close(fd);
    return 304;
  }

  if (!is_head && enc == HTTP_ENC_IDENTITY && req->range[0] != '\0') {
    bool apply_range = true;
    if (req->if_range[0] != '\0') {
      /* Weak ETags cannot satisfy If-Range strong validation (RFC 9110 section 13.1.5). */
      if (req->if_range[0] == '"' ||
          ((req->if_range[0] == 'W' || req->if_range[0] == 'w') && req->if_range[1] == '/')) {
        apply_range = false;
      } else {
        time_t ir_time = 0;
        apply_range = has_date && http_parse_date(req->if_range, &ir_time) && ir_time == st.st_mtime;
      }
    }

    if (apply_range) {
      int64_t rstart = 0;
      int64_t rend = 0;
      http_range_result_t rres = http_parse_range(req->range, (int64_t)st.st_size, &rstart, &rend);
      if (rres == HTTP_RANGE_UNSATISFIABLE) {
        send_range_not_satisfiable(conn, (int64_t)st.st_size, is_head, server_header, is_private);
        close(fd);
        return 416;
      }
      if (rres == HTTP_RANGE_OK) {
        if (lseek(fd, (off_t)rstart, SEEK_SET) == (off_t)-1) {
          close(fd);
          http_send_error(conn, 500, NULL, is_head, server_header, is_private);
          return 500;
        }
        int64_t rlen_bytes = rend - rstart + 1;
        char header[2048];
        int plen = format_response_preamble(header, sizeof(header), 206, server_header);
        int rlen = (plen > 0) ? snprintf(header + plen,
                                         sizeof(header) - (size_t)plen,
                                         "Content-Type: %s\r\n"
                                         "Content-Length: %lld\r\n"
                                         "Content-Range: bytes %lld-%lld/%lld\r\n"
                                         "Accept-Ranges: bytes\r\n"
                                         "%s%s"
                                         "Cache-Control: %s\r\n"
                                         "%s"
                                         "Connection: close\r\n"
                                         "\r\n",
                                         mime,
                                         (long long)rlen_bytes,
                                         (long long)rstart,
                                         (long long)rend,
                                         (long long)st.st_size,
                                         etag_line,
                                         lm_line,
                                         cache_ctrl,
                                         vary_line)
                              : -1;
        if (plen > 0 && rlen > 0 && (size_t)(plen + rlen) < sizeof(header)) {
          if (net_conn_write_all(conn, header, (size_t)(plen + rlen)) >= 0) {
            stream_fd(conn, fd, rlen_bytes);
          }
        }
        close(fd);
        return 206;
      }
    }
  }

  const char *enc_line = (enc == HTTP_ENC_BR)     ? "Content-Encoding: br\r\n"
                         : (enc == HTTP_ENC_GZIP) ? "Content-Encoding: gzip\r\n"
                                                  : "";
  const char *ar_line = (enc == HTTP_ENC_IDENTITY) ? "Accept-Ranges: bytes\r\n" : "";

  char header[2048];
  int plen = format_response_preamble(header, sizeof(header), 200, server_header);
  int rlen = (plen > 0) ? snprintf(header + plen,
                                   sizeof(header) - (size_t)plen,
                                   "Content-Type: %s\r\n"
                                   "Content-Length: %lld\r\n"
                                   "%s%s%s%s%s"
                                   "Cache-Control: %s\r\n"
                                   "Connection: close\r\n"
                                   "\r\n",
                                   mime,
                                   (long long)st.st_size,
                                   ar_line,
                                   enc_line,
                                   vary_line,
                                   etag_line,
                                   lm_line,
                                   cache_ctrl)
                        : -1;

  if (plen > 0 && rlen > 0 && (size_t)(plen + rlen) < sizeof(header)) {
    if (net_conn_write_all(conn, header, (size_t)(plen + rlen)) >= 0 && !is_head) {
      stream_fd(conn, fd, -1);
    }
  }

  close(fd);
  return 200;
}

int http_query_param(const char *query, const char *key, char *out, size_t out_size) {
  if (out != NULL && out_size > 0) {
    out[0] = '\0';
  }
  if (key == NULL || key[0] == '\0' || out == NULL || out_size == 0) {
    return -1;
  }
  if (query == NULL || query[0] == '\0') {
    return 0;
  }

  size_t key_len = strlen(key);
  const char *p = query;

  while (*p != '\0') {
    const char *seg_end = strchr(p, '&');
    if (seg_end == NULL) {
      seg_end = p + strlen(p);
    }

    const char *eq = memchr(p, '=', (size_t)(seg_end - p));
    size_t seg_klen = (eq != NULL) ? (size_t)(eq - p) : (size_t)(seg_end - p);

    if (seg_klen == key_len && memcmp(p, key, key_len) == 0) {
      if (eq == NULL) {
        out[0] = '\0';
        return 1;
      }

      size_t pos = 0;
      const char *v = eq + 1;
      while (v < seg_end) {
        unsigned char decoded;
        if (*v == '+') {
          decoded = ' ';
          v++;
        } else if (*v == '%') {
          if (!decode_percent_byte(v, (size_t)(seg_end - v), &decoded)) {
            out[0] = '\0';
            return -1;
          }
          v += 3;
        } else {
          decoded = (unsigned char)*v++;
        }

        if (pos + 1 >= out_size) {
          out[0] = '\0';
          return -1;
        }
        out[pos++] = (char)decoded;
      }
      out[pos] = '\0';
      return 1;
    }

    if (*seg_end == '\0') {
      break;
    }
    p = seg_end + 1;
  }

  return 0;
}

typedef struct {
  char *data;
  size_t len;
  size_t cap;
} json_buf_t;

/* Appends n bytes from s into jb, growing the buffer exponentially on demand. */
static bool json_buf_append(json_buf_t *jb, const char *s, size_t n) {
  if (n > SIZE_MAX - jb->len - 1) {
    return false;
  }
  size_t needed = jb->len + n + 1;
  if (needed > jb->cap) {
    size_t new_cap = (jb->cap == 0) ? 512 : jb->cap;
    while (new_cap < needed) {
      if (new_cap > SIZE_MAX / 2) {
        return false;
      }
      new_cap *= 2;
    }
    char *grown = realloc(jb->data, new_cap);
    if (grown == NULL) {
      return false;
    }
    jb->data = grown;
    jb->cap = new_cap;
  }
  if (n > 0) {
    memcpy(jb->data + jb->len, s, n);
    jb->len += n;
  }
  jb->data[jb->len] = '\0';
  return true;
}

/* Appends a NUL-terminated string (or empty string if NULL) into jb. */
static bool json_buf_append_str(json_buf_t *jb, const char *s) {
  if (s == NULL) {
    return json_buf_append(jb, "", 0);
  }
  return json_buf_append(jb, s, strlen(s));
}

/*
 * Appends s as a quoted JSON string literal, escaping quotes, backslashes, and
 * control characters while replacing invalid UTF-8 byte sequences with U+FFFD.
 */
static bool json_buf_append_escaped(json_buf_t *jb, const char *s) {
  static const char hex_lower[] = "0123456789abcdef";
  if (!json_buf_append(jb, "\"", 1)) {
    return false;
  }

  const unsigned char *p = (const unsigned char *)(s != NULL ? s : "");
  while (*p != '\0') {
    const unsigned char *span = p;
    while (*p >= 0x20 && *p < 0x80 && *p != '"' && *p != '\\') {
      p++;
    }
    if (p > span) {
      if (!json_buf_append(jb, (const char *)span, (size_t)(p - span))) {
        return false;
      }
      continue;
    }

    unsigned char c = *p;
    if (c == '"') {
      if (!json_buf_append(jb, "\\\"", 2)) {
        return false;
      }
      p++;
    } else if (c == '\\') {
      if (!json_buf_append(jb, "\\\\", 2)) {
        return false;
      }
      p++;
    } else if (c == '\b') {
      if (!json_buf_append(jb, "\\b", 2)) {
        return false;
      }
      p++;
    } else if (c == '\f') {
      if (!json_buf_append(jb, "\\f", 2)) {
        return false;
      }
      p++;
    } else if (c == '\n') {
      if (!json_buf_append(jb, "\\n", 2)) {
        return false;
      }
      p++;
    } else if (c == '\r') {
      if (!json_buf_append(jb, "\\r", 2)) {
        return false;
      }
      p++;
    } else if (c == '\t') {
      if (!json_buf_append(jb, "\\t", 2)) {
        return false;
      }
      p++;
    } else if (c < 0x20) {
      char esc[6] = {'\\', 'u', '0', '0', hex_lower[c >> 4], hex_lower[c & 0x0F]};
      if (!json_buf_append(jb, esc, sizeof(esc))) {
        return false;
      }
      p++;
    } else if (c < 0x80) {
      if (!json_buf_append(jb, (const char *)p, 1)) {
        return false;
      }
      p++;
    } else {
      /* Validate UTF-8 multi-byte sequence so output is always valid UTF-8 JSON */
      size_t seq_len = 0;
      if (c >= 0xC2 && c <= 0xDF && (p[1] & 0xC0) == 0x80) {
        seq_len = 2;
      } else if (c >= 0xE0 && c <= 0xEF && (p[1] & 0xC0) == 0x80 && (p[2] & 0xC0) == 0x80) {
        if (!((c == 0xE0 && p[1] < 0xA0) || (c == 0xED && p[1] >= 0xA0))) {
          seq_len = 3;
        }
      } else if (c >= 0xF0 && c <= 0xF4 && (p[1] & 0xC0) == 0x80 && (p[2] & 0xC0) == 0x80 &&
                 (p[3] & 0xC0) == 0x80) {
        if (!((c == 0xF0 && p[1] < 0x90) || (c == 0xF4 && p[1] > 0x8F))) {
          seq_len = 4;
        }
      }

      if (seq_len > 0) {
        if (!json_buf_append(jb, (const char *)p, seq_len)) {
          return false;
        }
        p += seq_len;
      } else {
        if (!json_buf_append(jb, "\xEF\xBF\xBD", 3)) {
          return false;
        }
        p++;
      }
    }
  }

  return json_buf_append(jb, "\"", 1);
}

int http_send_search_json(net_conn_t *conn,
                          const char *query,
                          const search_results_t *res,
                          bool is_head,
                          const char *server_header,
                          bool is_private) {
  json_buf_t jb = {0};
  size_t total = (res != NULL) ? res->total : 0;
  size_t count = (res != NULL) ? res->count : 0;

  char total_buf[64];
  int tlen = snprintf(total_buf, sizeof(total_buf), ",\"total\":%zu,\"results\":[", total);
  if (tlen < 0 || (size_t)tlen >= sizeof(total_buf)) {
    http_send_error(conn, 500, NULL, is_head, server_header, is_private);
    return 500;
  }

  bool ok = json_buf_append_str(&jb, "{\"query\":") &&
            json_buf_append_escaped(&jb, query ? query : "") &&
            json_buf_append(&jb, total_buf, (size_t)tlen);

  for (size_t i = 0; ok && i < count; i++) {
    const search_hit_t *hit = &res->hits[i];
    double score = isfinite(hit->score) ? hit->score : 0.0;
    char score_buf[64];
    int slen = snprintf(score_buf, sizeof(score_buf), ",\"score\":%.4f}", score);
    if (slen < 0 || (size_t)slen >= sizeof(score_buf)) {
      ok = false;
      break;
    }

    ok = (i == 0 || json_buf_append(&jb, ",", 1)) &&
         json_buf_append_str(&jb, "{\"url\":") &&
         json_buf_append_escaped(&jb, hit->url) &&
         json_buf_append_str(&jb, ",\"title\":") &&
         json_buf_append_escaped(&jb, hit->title) &&
         json_buf_append_str(&jb, ",\"snippet\":") &&
         json_buf_append_escaped(&jb, hit->snippet) &&
         json_buf_append(&jb, score_buf, (size_t)slen);
  }

  if (ok) {
    ok = json_buf_append_str(&jb, "]}");
  }

  if (!ok) {
    free(jb.data);
    http_send_error(conn, 500, NULL, is_head, server_header, is_private);
    return 500;
  }

  const char *cache_ctrl = is_private ? "private, no-store" : "public, max-age=60";

  char header[1024];
  int plen = format_response_preamble(header, sizeof(header), 200, server_header);
  int rlen = (plen > 0) ? snprintf(header + plen,
                                   sizeof(header) - (size_t)plen,
                                   "Content-Type: application/json; charset=utf-8\r\n"
                                   "Content-Length: %zu\r\n"
                                   "Cache-Control: %s\r\n"
                                   "Connection: close\r\n"
                                   "\r\n",
                                   jb.len,
                                   cache_ctrl)
                        : -1;

  if (plen > 0 && rlen > 0 && (size_t)(plen + rlen) < sizeof(header)) {
    if (net_conn_write_all(conn, header, (size_t)(plen + rlen)) >= 0 && !is_head && jb.len > 0) {
      net_conn_write_all(conn, jb.data, jb.len);
    }
  }

  free(jb.data);
  return 200;
}
