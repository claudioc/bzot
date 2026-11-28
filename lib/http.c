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
    case 304: return "Not Modified";
    case 400: return "Bad Request";
    case 403: return "Forbidden";
    case 404: return "Not Found";
    case 405: return "Method Not Allowed";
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
  if (!((ver_len == 8 && memcmp(ver_start, "HTTP/1.1", 8) == 0) ||
        (ver_len == 8 && memcmp(ver_start, "HTTP/1.0", 8) == 0))) {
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

  /* Extract target path without query string or fragment */
  size_t target_len = (size_t)(sp2 - target_start);
  if (target_start[0] != '/' || target_len >= HTTP_MAX_PATH) {
    return 400;
  }

  char raw_target[HTTP_MAX_PATH];
  size_t copy_len = 0;
  while (copy_len < target_len && target_start[copy_len] != '?' && target_start[copy_len] != '#') {
    raw_target[copy_len] = target_start[copy_len];
    copy_len++;
  }
  raw_target[copy_len] = '\0';

  if (http_url_decode(raw_target, req->path, sizeof(req->path)) != 0) {
    return 400;
  }

  for (size_t i = 0; req->path[i] != '\0'; i++) {
    unsigned char c = (unsigned char)req->path[i];
    if (c < 0x20 || c == 0x7F) {
      return 400;
    }
  }

  /* Scan headers for If-Modified-Since */
  const char *p = line_end + 2;
  while (*p != '\0') {
    const char *next = strstr(p, "\r\n");
    if (next == NULL || next == p) {
      break;
    }
    size_t hlen = (size_t)(next - p);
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
  if (server_header != NULL && server_header[0] != '\0') {
    snprintf(buf, buf_size, "Server: %s\r\n", server_header);
  } else {
    buf[0] = '\0';
  }
}

void http_send_error(net_conn_t *conn,
                     int status,
                     const char *docroot_real,
                     bool is_head,
                     const char *server_header) {
  const char *reason = status_reason(status);
  char srv_line[160];
  format_server_header(server_header, srv_line, sizeof(srv_line));

  /* Serve custom <docroot>/404.html when available */
  if (status == 404 && docroot_real != NULL) {
    char candidate[PATH_MAX];
    char resolved[PATH_MAX];
    int n = snprintf(candidate, sizeof(candidate), "%s/404.html", docroot_real);
    if (n > 0 && (size_t)n < sizeof(candidate) &&
        realpath(candidate, resolved) != NULL &&
        is_within_docroot(docroot_real, resolved)) {
      int fd = open(resolved, O_RDONLY);
      if (fd >= 0) {
        struct stat st;
        if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode)) {
          char header[512];
          int hlen = snprintf(
              header,
              sizeof(header),
              "HTTP/1.1 404 Not Found\r\n"
              "%s"
              "Content-Type: text/html; charset=utf-8\r\n"
              "Content-Length: %lld\r\n"
              "Connection: close\r\n"
              "\r\n",
              srv_line,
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

  char header[512];
  int hlen;
  if (status == 405) {
    hlen = snprintf(
        header,
        sizeof(header),
        "HTTP/1.1 %d %s\r\n"
        "%s"
        "Allow: GET, HEAD\r\n"
        "Content-Type: text/plain; charset=utf-8\r\n"
        "Content-Length: %d\r\n"
        "Connection: close\r\n"
        "\r\n",
        status,
        reason,
        srv_line,
        blen);
  } else {
    hlen = snprintf(
        header,
        sizeof(header),
        "HTTP/1.1 %d %s\r\n"
        "%s"
        "Content-Type: text/plain; charset=utf-8\r\n"
        "Content-Length: %d\r\n"
        "Connection: close\r\n"
        "\r\n",
        status,
        reason,
        srv_line,
        blen);
  }

  if (hlen > 0 && (size_t)hlen < sizeof(header)) {
    net_conn_write_all(conn, header, (size_t)hlen);
    if (!is_head && blen > 0) {
      net_conn_write_all(conn, body, (size_t)blen);
    }
  }
}

void http_send_redirect(net_conn_t *conn, const char *location, const char *server_header) {
  char srv_line[160];
  format_server_header(server_header, srv_line, sizeof(srv_line));

  char header[HTTP_MAX_PATH + 384];
  int hlen = snprintf(
      header,
      sizeof(header),
      "HTTP/1.1 301 Moved Permanently\r\n"
      "%s"
      "Location: %s\r\n"
      "Content-Length: 0\r\n"
      "Connection: close\r\n"
      "\r\n",
      srv_line,
      location);
  if (hlen > 0 && (size_t)hlen < sizeof(header)) {
    net_conn_write_all(conn, header, (size_t)hlen);
  }
}

int http_serve_file(net_conn_t *conn,
                    const char *file_path,
                    const http_request_t *req,
                    const char *server_header) {
  int fd = open(file_path, O_RDONLY);
  if (fd < 0) {
    int err_status = (errno == EACCES) ? 403 : 404;
    http_send_error(conn, err_status, NULL, req->method == HTTP_METHOD_HEAD, server_header);
    return err_status;
  }

  struct stat st;
  if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
    close(fd);
    http_send_error(conn, 403, NULL, req->method == HTTP_METHOD_HEAD, server_header);
    return 403;
  }

  char srv_line[160];
  format_server_header(server_header, srv_line, sizeof(srv_line));

  char last_mod[HTTP_MAX_DATE];
  bool has_date = http_format_date(st.st_mtime, last_mod, sizeof(last_mod));

  /* Handle conditional If-Modified-Since */
  if (has_date && req->if_modified_since[0] != '\0') {
    time_t ims_time = 0;
    if (http_parse_date(req->if_modified_since, &ims_time) && ims_time >= st.st_mtime) {
      char not_mod[512];
      int nlen = snprintf(
          not_mod,
          sizeof(not_mod),
          "HTTP/1.1 304 Not Modified\r\n"
          "%s"
          "Last-Modified: %s\r\n"
          "Cache-Control: public, max-age=3600\r\n"
          "Connection: close\r\n"
          "\r\n",
          srv_line,
          last_mod);
      if (nlen > 0 && (size_t)nlen < sizeof(not_mod)) {
        net_conn_write_all(conn, not_mod, (size_t)nlen);
      }
      close(fd);
      return 304;
    }
  }

  const char *mime = http_mime_type(file_path);
  char header[640];
  int hlen;
  if (has_date) {
    hlen = snprintf(
        header,
        sizeof(header),
        "HTTP/1.1 200 OK\r\n"
        "%s"
        "Content-Type: %s\r\n"
        "Content-Length: %lld\r\n"
        "Last-Modified: %s\r\n"
        "Cache-Control: public, max-age=3600\r\n"
        "Connection: close\r\n"
        "\r\n",
        srv_line,
        mime,
        (long long)st.st_size,
        last_mod);
  } else {
    hlen = snprintf(
        header,
        sizeof(header),
        "HTTP/1.1 200 OK\r\n"
        "%s"
        "Content-Type: %s\r\n"
        "Content-Length: %lld\r\n"
        "Cache-Control: public, max-age=3600\r\n"
        "Connection: close\r\n"
        "\r\n",
        srv_line,
        mime,
        (long long)st.st_size);
  }

  if (hlen > 0 && (size_t)hlen < sizeof(header)) {
    if (net_conn_write_all(conn, header, (size_t)hlen) >= 0 && req->method == HTTP_METHOD_GET) {
      stream_fd(conn, fd);
    }
  }

  close(fd);
  return 200;
}
