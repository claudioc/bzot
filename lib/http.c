/**
 * Bzot - The useless HTTP server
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

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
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
 * Security headers sent on every response:
 * - X-Frame-Options / CSP frame-ancestors: forbid embedding in any <iframe>
 *   (clickjacking). XFO covers legacy browsers; frame-ancestors is the modern
 *   standard and takes precedence where supported.
 * - X-Content-Type-Options: stop browsers from MIME-sniffing responses into
 *   executable types.
 */
#define SECURITY_HEADERS                                  \
  "X-Frame-Options: DENY\r\n"                             \
  "Content-Security-Policy: frame-ancestors 'none'\r\n"   \
  "X-Content-Type-Options: nosniff\r\n"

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
 * ".htpasswd", ...), or if the first segment is "_redirects" (so redirect rule
 * files placed in docroot are never served over HTTP). The "." and ".." segments
 * are not hidden names (they are handled by has_root_escape() and realpath()).
 * A leading "/.well-known/" segment is allowed for ACME challenges, security.txt, etc.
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
    if (first && len == 10 && memcmp(start, "_redirects", 10) == 0) {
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

/* Streams an open file descriptor to conn in fixed-size chunks. */
static void stream_fd(net_conn_t *conn, int fd) {
  unsigned char chunk[FILE_CHUNK_SIZE];
  for (;;) {
    ssize_t n = read(fd, chunk, sizeof(chunk));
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
  }
}

int http_url_decode(const char *src, char *dst, size_t dst_size) {
  if (src == NULL || dst == NULL || dst_size == 0) {
    return -1;
  }

  size_t out = 0;
  for (size_t i = 0; src[i] != '\0'; i++) {
    unsigned char ch;
    if (src[i] == '%') {
      int hi = hex_value(src[i + 1]);
      int lo = (hi >= 0) ? hex_value(src[i + 2]) : -1;
      if (hi < 0 || lo < 0) {
        return -1;
      }
      ch = (unsigned char)((hi << 4) | lo);
      if (ch == '\0') {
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

  /* Validate method token */
  size_t method_len = (size_t)(sp1 - raw);
  for (size_t i = 0; i < method_len; i++) {
    if (!isupper((unsigned char)raw[i])) {
      return 400;
    }
  }

  if (method_len == 3 && memcmp(raw, "GET", 3) == 0) {
    req->method = HTTP_METHOD_GET;
  } else if (method_len == 4 && memcmp(raw, "HEAD", 4) == 0) {
    req->method = HTTP_METHOD_HEAD;
  } else {
    req->method = HTTP_METHOD_OTHER;
    return 405;
  }

  /* Extract target path (origin-form "/..." or absolute-form "http(s)://host/...") */
  size_t target_len = (size_t)(sp2 - target_start);
  if (target_len == 0 || target_len >= HTTP_MAX_PATH) {
    return 400;
  }

  const char *path_start = target_start;
  size_t path_rem = target_len;
  bool implicit_root = false;

  if (target_start[0] != '/') {
    size_t scheme_len = 0;
    if (target_len > 7 && strncasecmp(target_start, "http://", 7) == 0) {
      scheme_len = 7;
    } else if (target_len > 8 && strncasecmp(target_start, "https://", 8) == 0) {
      scheme_len = 8;
    } else {
      return 400;
    }

    const char *auth_start = target_start + scheme_len;
    const char *p_abs = auth_start;
    while (p_abs < sp2 && *p_abs != '/' && *p_abs != '?' && *p_abs != '#') {
      unsigned char c = (unsigned char)*p_abs;
      if (c <= 0x20 || c >= 0x7F) {
        return 400;
      }
      p_abs++;
    }
    if (p_abs == auth_start) {
      return 400; /* empty authority */
    }

    if (p_abs < sp2 && *p_abs == '/') {
      path_start = p_abs;
      path_rem = (size_t)(sp2 - p_abs);
    } else {
      /* e.g. "GET http://example.com HTTP/1.1" or "GET http://example.com?a=1 HTTP/1.1" */
      implicit_root = true;
      path_start = p_abs;
      path_rem = (size_t)(sp2 - p_abs);
    }
  }

  char raw_target[HTTP_MAX_PATH];
  size_t copy_len = 0;
  if (implicit_root) {
    raw_target[0] = '/';
    raw_target[1] = '\0';
  } else {
    while (copy_len < path_rem && path_start[copy_len] != '?' && path_start[copy_len] != '#') {
      raw_target[copy_len] = path_start[copy_len];
      copy_len++;
    }
    raw_target[copy_len] = '\0';
  }

  /* Keep the raw query (up to any fragment) so redirects can preserve it */
  if (copy_len < path_rem && path_start[copy_len] == '?') {
    size_t q = copy_len + 1;
    size_t qlen = 0;
    while (q < path_rem && path_start[q] != '#') {
      unsigned char c = (unsigned char)path_start[q];
      if (c <= 0x20 || c == 0x7F) {
        return 400;
      }
      req->query[qlen++] = (char)c;
      q++;
    }
    req->query[qlen] = '\0';
  }

  if (http_url_decode(raw_target, req->path, sizeof(req->path)) != 0) {
    return 400;
  }

  for (size_t i = 0; req->path[i] != '\0'; i++) {
    unsigned char c = (unsigned char)req->path[i];
    if (c < 0x20 || c == 0x7F) {
      return 400;
    }
  }

  /* Scan headers for Host, Authorization, and If-Modified-Since */
  bool seen_host = false;
  bool seen_auth = false;
  const char *p = line_end + 2;
  while (*p != '\0') {
    const char *next = strstr(p, "\r\n");
    if (next == NULL || next == p) {
      break;
    }
    size_t hlen = (size_t)(next - p);

    const char *host_prefix = "Host:";
    size_t host_plen = 5;
    if (hlen >= host_plen && strncasecmp(p, host_prefix, host_plen) == 0) {
      if (seen_host) {
        return 400; /* RFC 9112: duplicate Host header */
      }
      seen_host = true;
      const char *val = p + host_plen;
      while (val < next && (*val == ' ' || *val == '\t')) {
        val++;
      }
      const char *vend = next;
      while (vend > val && (vend[-1] == ' ' || vend[-1] == '\t')) {
        vend--;
      }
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
      while (val < next && (*val == ' ' || *val == '\t')) {
        val++;
      }
      const char *vend = next;
      while (vend > val && (vend[-1] == ' ' || vend[-1] == '\t')) {
        vend--;
      }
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

    const char *prefix = "If-Modified-Since:";
    size_t plen = strlen(prefix);
    if (hlen > plen && strncasecmp(p, prefix, plen) == 0) {
      const char *val = p + plen;
      while (val < next && (*val == ' ' || *val == '\t')) {
        val++;
      }
      const char *vend = next;
      while (vend > val && (vend[-1] == ' ' || vend[-1] == '\t')) {
        vend--;
      }
      size_t vlen = (size_t)(vend - val);
      if (vlen > 0 && vlen < sizeof(req->if_modified_since)) {
        memcpy(req->if_modified_since, val, vlen);
        req->if_modified_since[vlen] = '\0';
      }
    }
    p = next + 2;
  }

  /* RFC 9112 §3.2: HTTP/1.1 requests MUST contain a Host header */
  if (is_http11 && !seen_host) {
    return 400;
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

    char index_resolved[PATH_MAX];
    if (realpath(index_candidate, index_resolved) == NULL) {
      return (errno == EACCES) ? 403 : 404;
    }
    if (!is_within_docroot(docroot_real, index_resolved)) {
      return 403;
    }
    if (has_hidden_segment(docroot_relative(docroot_real, index_resolved))) {
      return 404;
    }
    if (stat(index_resolved, &st) != 0 || !S_ISREG(st.st_mode)) {
      return 403;
    }
    if (access(index_resolved, R_OK) != 0) {
      return 403;
    }
    if (strlen(index_resolved) + 1 > out_size) {
      return 400;
    }
    strcpy(out_path, index_resolved);
    return 200;
  }

  if (!S_ISREG(st.st_mode)) {
    return 403;
  }
  if (access(resolved, R_OK) != 0) {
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
 * Sends an HTTP error or 410 Gone response. Serves custom <docroot>/404.html
 * (for 404) or <docroot>/410.html (for 410) when available, otherwise falls
 * back to plain text. Emits Cache-Control: private, no-store when is_private
 * is true.
 */
static void send_error_response(net_conn_t *conn,
                                int status,
                                const char *docroot_real,
                                bool is_head,
                                const char *server_header,
                                bool is_private) {
  const char *reason = status_reason(status);
  char date_line[HTTP_MAX_DATE + 16];
  format_date_header(date_line, sizeof(date_line));
  char srv_line[160];
  format_server_header(server_header, srv_line, sizeof(srv_line));
  const char *cache_line = is_private ? "Cache-Control: private, no-store\r\n" : "";

  /* Serve custom <docroot>/404.html or <docroot>/410.html when available */
  const char *custom_page = (status == 404) ? "404.html" : (status == 410) ? "410.html" : NULL;
  if (custom_page != NULL && docroot_real != NULL) {
    char candidate[PATH_MAX];
    char resolved[PATH_MAX];
    int n = snprintf(candidate, sizeof(candidate), "%s/%s", docroot_real, custom_page);
    if (n > 0 && (size_t)n < sizeof(candidate) &&
        realpath(candidate, resolved) != NULL &&
        is_within_docroot(docroot_real, resolved) &&
        !has_hidden_segment(docroot_relative(docroot_real, resolved))) {
      int fd = open(resolved, O_RDONLY | O_NOFOLLOW);
      if (fd >= 0) {
        struct stat st;
        if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode)) {
          char header[1024];
          int hlen = snprintf(
              header,
              sizeof(header),
              "HTTP/1.1 %d %s\r\n"
              "%s%s" SECURITY_HEADERS
              "%s"
              "Content-Type: text/html; charset=utf-8\r\n"
              "Content-Length: %lld\r\n"
              "Connection: close\r\n"
              "\r\n",
              status,
              reason,
              date_line,
              srv_line,
              cache_line,
              (long long)st.st_size);
          if (hlen > 0 && (size_t)hlen < sizeof(header)) {
            net_conn_write_all(conn, header, (size_t)hlen);
            if (!is_head) {
              stream_fd(conn, fd);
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

  char header[1024];
  int hlen;
  if (status == 405) {
    hlen = snprintf(
        header,
        sizeof(header),
        "HTTP/1.1 %d %s\r\n"
        "%s%s" SECURITY_HEADERS
        "Allow: GET, HEAD\r\n"
        "Content-Type: text/plain; charset=utf-8\r\n"
        "Content-Length: %d\r\n"
        "Connection: close\r\n"
        "\r\n",
        status,
        reason,
        date_line,
        srv_line,
        blen);
  } else {
    hlen = snprintf(
        header,
        sizeof(header),
        "HTTP/1.1 %d %s\r\n"
        "%s%s" SECURITY_HEADERS
        "%s"
        "Content-Type: text/plain; charset=utf-8\r\n"
        "Content-Length: %d\r\n"
        "Connection: close\r\n"
        "\r\n",
        status,
        reason,
        date_line,
        srv_line,
        cache_line,
        blen);
  }

  if (hlen > 0 && (size_t)hlen < sizeof(header)) {
    net_conn_write_all(conn, header, (size_t)hlen);
    if (!is_head && blen > 0) {
      net_conn_write_all(conn, body, (size_t)blen);
    }
  }
}

void http_send_error(net_conn_t *conn,
                     int status,
                     const char *docroot_real,
                     bool is_head,
                     const char *server_header) {
  send_error_response(conn, status, docroot_real, is_head, server_header, false);
}

void http_send_gone(net_conn_t *conn,
                    const char *docroot_real,
                    bool is_head,
                    const char *server_header,
                    bool is_private) {
  send_error_response(conn, 410, docroot_real, is_head, server_header, is_private);
}

void http_send_unauthorized(net_conn_t *conn,
                            const char *realm,
                            bool is_head,
                            const char *server_header) {
  char date_line[HTTP_MAX_DATE + 16];
  format_date_header(date_line, sizeof(date_line));
  char srv_line[160];
  format_server_header(server_header, srv_line, sizeof(srv_line));

  const char *safe_realm = (realm != NULL && realm[0] != '\0') ? realm : "Restricted";
  const char *body = "401 Unauthorized\n";
  size_t blen = strlen(body);

  char header[1024];
  int hlen = snprintf(
      header,
      sizeof(header),
      "HTTP/1.1 401 Unauthorized\r\n"
      "%s%s" SECURITY_HEADERS
      "WWW-Authenticate: Basic realm=\"%s\", charset=\"UTF-8\"\r\n"
      "Cache-Control: private, no-store\r\n"
      "Content-Type: text/plain; charset=utf-8\r\n"
      "Content-Length: %zu\r\n"
      "Connection: close\r\n"
      "\r\n",
      date_line,
      srv_line,
      safe_realm,
      blen);

  if (hlen > 0 && (size_t)hlen < sizeof(header)) {
    net_conn_write_all(conn, header, (size_t)hlen);
    if (!is_head) {
      net_conn_write_all(conn, body, blen);
    }
  }
}

/* Path characters that may appear literally in a URL path (RFC 3986 pchar + '/'). */
static bool is_path_safe(unsigned char c) {
  if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
    return true;
  }
  return strchr("-._~!$&'()*+,;=:@/", c) != NULL && c != '\0';
}

/* Appends c to out (percent-encoding unless keep is true). Returns false on overflow. */
static bool append_encoded(char *out, size_t out_size, size_t *pos, unsigned char c, bool keep) {
  static const char hex[] = "0123456789ABCDEF";
  if (keep) {
    if (*pos + 1 >= out_size) {
      return false;
    }
    out[(*pos)++] = (char)c;
    return true;
  }
  if (*pos + 3 >= out_size) {
    return false;
  }
  out[(*pos)++] = '%';
  out[(*pos)++] = hex[c >> 4];
  out[(*pos)++] = hex[c & 0x0F];
  return true;
}

int http_build_location(const char *path, const char *query, char *out, size_t out_size) {
  if (path == NULL || out == NULL || out_size == 0) {
    return -1;
  }

  size_t pos = 0;

  /* Collapse leading slashes: "//evil.com" must never become protocol-relative */
  while (*path == '/') {
    path++;
  }
  if (!append_encoded(out, out_size, &pos, '/', true)) {
    return -1;
  }

  /* Re-encode the decoded path ('%', '\\', spaces, non-ASCII, ... become %XX) */
  for (const unsigned char *p = (const unsigned char *)path; *p != '\0'; p++) {
    if (!append_encoded(out, out_size, &pos, *p, is_path_safe(*p))) {
      return -1;
    }
  }
  if (pos == 0 || out[pos - 1] != '/') {
    if (!append_encoded(out, out_size, &pos, '/', true)) {
      return -1;
    }
  }

  /* Query is still raw/percent-encoded: keep '%' and '?', escape anything else unsafe */
  if (query != NULL && query[0] != '\0') {
    if (!append_encoded(out, out_size, &pos, '?', true)) {
      return -1;
    }
    for (const unsigned char *q = (const unsigned char *)query; *q != '\0'; q++) {
      bool keep = is_path_safe(*q) || *q == '%' || *q == '?';
      if (!append_encoded(out, out_size, &pos, *q, keep)) {
        return -1;
      }
    }
  }

  out[pos] = '\0';
  return 0;
}

void http_send_redirect(net_conn_t *conn,
                        int status,
                        const char *location,
                        const char *server_header,
                        bool is_private) {
  const char *reason = status_reason(status);
  char date_line[HTTP_MAX_DATE + 16];
  format_date_header(date_line, sizeof(date_line));
  char srv_line[160];
  format_server_header(server_header, srv_line, sizeof(srv_line));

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
  int hlen = snprintf(
      header,
      sizeof(header),
      "HTTP/1.1 %d %s\r\n"
      "%s%s" SECURITY_HEADERS
      "Location: %s\r\n"
      "Cache-Control: %s\r\n"
      "Content-Length: 0\r\n"
      "Connection: close\r\n"
      "\r\n",
      status,
      reason,
      date_line,
      srv_line,
      location,
      cache_ctl);
  if (hlen > 0 && (size_t)hlen < sizeof(header)) {
    net_conn_write_all(conn, header, (size_t)hlen);
  }
}

int http_serve_file(net_conn_t *conn,
                    const char *file_path,
                    const http_request_t *req,
                    const char *server_header,
                    bool is_private) {
  int fd = open(file_path, O_RDONLY | O_NOFOLLOW);
  if (fd < 0) {
    int err_status = (errno == EACCES || errno == ELOOP) ? 403 : 404;
    http_send_error(conn, err_status, NULL, req->method == HTTP_METHOD_HEAD, server_header);
    return err_status;
  }

  struct stat st;
  if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
    close(fd);
    http_send_error(conn, 403, NULL, req->method == HTTP_METHOD_HEAD, server_header);
    return 403;
  }

  /* Authenticated responses must never be cached by shared proxies/CDNs */
  const char *cache_ctrl = is_private ? "private, no-store" : "public, max-age=3600";

  char date_line[HTTP_MAX_DATE + 16];
  format_date_header(date_line, sizeof(date_line));
  char srv_line[160];
  format_server_header(server_header, srv_line, sizeof(srv_line));

  char last_mod[HTTP_MAX_DATE];
  bool has_date = http_format_date(st.st_mtime, last_mod, sizeof(last_mod));

  /* Handle conditional If-Modified-Since */
  if (has_date && req->if_modified_since[0] != '\0') {
    time_t ims_time = 0;
    if (http_parse_date(req->if_modified_since, &ims_time) && ims_time >= st.st_mtime) {
      char not_mod[1024];
      int nlen = snprintf(
          not_mod,
          sizeof(not_mod),
          "HTTP/1.1 304 Not Modified\r\n"
          "%s%s" SECURITY_HEADERS
          "Last-Modified: %s\r\n"
          "Cache-Control: %s\r\n"
          "Connection: close\r\n"
          "\r\n",
          date_line,
          srv_line,
          last_mod,
          cache_ctrl);
      if (nlen > 0 && (size_t)nlen < sizeof(not_mod)) {
        net_conn_write_all(conn, not_mod, (size_t)nlen);
      }
      close(fd);
      return 304;
    }
  }

  const char *mime = http_mime_type(file_path);
  char header[1024];
  int hlen;
  if (has_date) {
    hlen = snprintf(
        header,
        sizeof(header),
        "HTTP/1.1 200 OK\r\n"
        "%s%s" SECURITY_HEADERS
        "Content-Type: %s\r\n"
        "Content-Length: %lld\r\n"
        "Last-Modified: %s\r\n"
        "Cache-Control: %s\r\n"
        "Connection: close\r\n"
        "\r\n",
        date_line,
        srv_line,
        mime,
        (long long)st.st_size,
        last_mod,
        cache_ctrl);
  } else {
    hlen = snprintf(
        header,
        sizeof(header),
        "HTTP/1.1 200 OK\r\n"
        "%s%s" SECURITY_HEADERS
        "Content-Type: %s\r\n"
        "Content-Length: %lld\r\n"
        "Cache-Control: %s\r\n"
        "Connection: close\r\n"
        "\r\n",
        date_line,
        srv_line,
        mime,
        (long long)st.st_size,
        cache_ctrl);
  }

  if (hlen > 0 && (size_t)hlen < sizeof(header)) {
    if (net_conn_write_all(conn, header, (size_t)hlen) >= 0 && req->method == HTTP_METHOD_GET) {
      stream_fd(conn, fd);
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
          if (v + 2 >= seg_end) {
            out[0] = '\0';
            return -1;
          }
          int hi = hex_value(v[1]);
          int lo = hex_value(v[2]);
          if (hi < 0 || lo < 0) {
            out[0] = '\0';
            return -1;
          }
          decoded = (unsigned char)((hi << 4) | lo);
          if (decoded == 0) {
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
    http_send_error(conn, 500, NULL, is_head, server_header);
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
    http_send_error(conn, 500, NULL, is_head, server_header);
    return 500;
  }

  const char *cache_ctrl = is_private ? "private, no-store" : "public, max-age=60";
  char date_line[HTTP_MAX_DATE + 16];
  format_date_header(date_line, sizeof(date_line));
  char srv_line[160];
  format_server_header(server_header, srv_line, sizeof(srv_line));

  char header[1024];
  int hlen = snprintf(
      header,
      sizeof(header),
      "HTTP/1.1 200 OK\r\n"
      "%s%s" SECURITY_HEADERS
      "Content-Type: application/json; charset=utf-8\r\n"
      "Content-Length: %zu\r\n"
      "Cache-Control: %s\r\n"
      "Connection: close\r\n"
      "\r\n",
      date_line,
      srv_line,
      jb.len,
      cache_ctrl);

  if (hlen > 0 && (size_t)hlen < sizeof(header)) {
    if (net_conn_write_all(conn, header, (size_t)hlen) >= 0 && !is_head && jb.len > 0) {
      net_conn_write_all(conn, jb.data, jb.len);
    }
  }

  free(jb.data);
  return 200;
}
