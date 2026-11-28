/**
 * Bzot - The useless HTTP server
 * tests/test_unit.c: C unit tests for lib/net and lib/http helpers.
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
#include "lib/http.h"
#include "lib/net.h"

#include <assert.h>
#include <errno.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

/* Testing whether net_write_all sends a small payload intact over a socket. */
static void test_write_all_basic(void) {
  int fds[2];
  assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);

  const char *msg = "Hello from unit test!";
  size_t len = strlen(msg);
  assert(net_write_all(fds[0], msg, len) == (ssize_t)len);

  char buf[64];
  ssize_t n = read(fds[1], buf, sizeof(buf));
  assert(n == (ssize_t)len);
  assert(memcmp(buf, msg, len) == 0);

  close(fds[0]);
  close(fds[1]);
}

/* Testing whether net_write_all handles partial writes across a 128 KiB payload. */
static void test_write_all_large(void) {
  int fds[2];
  assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);

  const size_t total = 128 * 1024;
  unsigned char *payload = malloc(total);
  assert(payload != NULL);
  for (size_t i = 0; i < total; i++) {
    payload[i] = (unsigned char)(i & 0xFF);
  }

  pid_t pid = fork();
  assert(pid >= 0);

  if (pid == 0) {
    close(fds[0]);
    size_t received = 0;
    unsigned char chunk[4096];
    while (received < total) {
      ssize_t n = read(fds[1], chunk, sizeof(chunk));
      if (n <= 0) {
        _exit(1);
      }
      for (ssize_t i = 0; i < n; i++) {
        if (chunk[i] != (unsigned char)((received + (size_t)i) & 0xFF)) {
          _exit(2);
        }
      }
      received += (size_t)n;
    }
    close(fds[1]);
    _exit(0);
  }

  close(fds[1]);
  assert(net_write_all(fds[0], payload, total) == (ssize_t)total);
  close(fds[0]);

  int status = 0;
  assert(waitpid(pid, &status, 0) == pid);
  assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);

  free(payload);
}

/* Testing whether net_write_all returns -1 with EPIPE when the peer has closed. */
static void test_write_all_closed_peer(void) {
  int fds[2];
  assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);
  close(fds[1]);

  const char *msg = "broken pipe";
  assert(net_write_all(fds[0], msg, strlen(msg)) == -1);
  assert(errno == EPIPE);

  close(fds[0]);
}

/* Testing whether net_set_timeouts succeeds on a valid socket and fails on an invalid fd. */
static void test_set_timeouts(void) {
  int fds[2];
  assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);

  assert(net_set_timeouts(fds[0], 5) == true);
  assert(net_set_timeouts(-1, 5) == false);

  close(fds[0]);
  close(fds[1]);
}

/* Testing whether http_url_decode decodes valid sequences and rejects %00 and malformed % escapes. */
static void test_url_decode(void) {
  char out[64];

  assert(http_url_decode("/hello%20world.html", out, sizeof(out)) == 0);
  assert(strcmp(out, "/hello world.html") == 0);

  assert(http_url_decode("/a%2fb%2Fc", out, sizeof(out)) == 0);
  assert(strcmp(out, "/a/b/c") == 0);

  assert(http_url_decode("/bad%00null", out, sizeof(out)) == -1);
  assert(http_url_decode("/bad%ZZhex", out, sizeof(out)) == -1);
  assert(http_url_decode("/trailing%2", out, sizeof(out)) == -1);
  assert(http_url_decode("/overflow", out, 4) == -1);
}

/* Testing whether http_parse_request parses GET/HEAD, query strings, headers, and rejects invalid requests. */
static void test_parse_request(void) {
  http_request_t req;

  assert(http_parse_request("GET /posts/hello%20world.html?v=2#top HTTP/1.1\r\n"
                            "Host: example.com\r\n"
                            "if-modified-since: Sun, 06 Nov 1994 08:49:37 GMT\r\n\r\n",
                            &req) == 0);
  assert(req.method == HTTP_METHOD_GET);
  assert(strcmp(req.path, "/posts/hello world.html") == 0);
  assert(strcmp(req.if_modified_since, "Sun, 06 Nov 1994 08:49:37 GMT") == 0);

  assert(http_parse_request("HEAD /index.html HTTP/1.0\r\n\r\n", &req) == 0);
  assert(req.method == HTTP_METHOD_HEAD);
  assert(strcmp(req.path, "/index.html") == 0);

  assert(http_parse_request("POST /submit HTTP/1.1\r\n\r\n", &req) == 405);
  assert(http_parse_request("DELETE /index.html HTTP/1.1\r\n\r\n", &req) == 405);
  assert(http_parse_request("GET relative/path HTTP/1.1\r\n\r\n", &req) == 400);
  assert(http_parse_request("GET / HTTP/2.0\r\n\r\n", &req) == 400);
  assert(http_parse_request("GET /bad%00 HTTP/1.1\r\n\r\n", &req) == 400);
  assert(http_parse_request("GARBAGE\r\n\r\n", &req) == 400);
}

/* Testing whether http_mime_type maps extensions case-insensitively with a safe fallback. */
static void test_mime_type(void) {
  assert(strcmp(http_mime_type("/index.html"), "text/html; charset=utf-8") == 0);
  assert(strcmp(http_mime_type("/STYLE.CSS"), "text/css; charset=utf-8") == 0);
  assert(strcmp(http_mime_type("/feed.xml"), "application/xml; charset=utf-8") == 0);
  assert(strcmp(http_mime_type("/img/pic.webp"), "image/webp") == 0);
  assert(strcmp(http_mime_type("/font.woff2"), "font/woff2") == 0);
  assert(strcmp(http_mime_type("/noext"), "application/octet-stream") == 0);
  assert(strcmp(http_mime_type("/file.unknown"), "application/octet-stream") == 0);
}

/* Testing whether http_format_date and http_parse_date round-trip accurately in GMT. */
static void test_http_date(void) {
  char buf[HTTP_MAX_DATE];
  time_t original = 784111777; /* Sun, 06 Nov 1994 08:49:37 GMT */
  assert(http_format_date(original, buf, sizeof(buf)) == true);
  assert(strcmp(buf, "Sun, 06 Nov 1994 08:49:37 GMT") == 0);

  time_t parsed = 0;
  assert(http_parse_date(buf, &parsed) == true);
  assert(parsed == original);
  assert(http_parse_date("not-a-date", &parsed) == false);
}

/* Testing whether http_resolve_path handles index.html, redirects, 404, and blocks traversal/symlinks. */
static void test_resolve_path(void) {
  char tmp_template[] = "/tmp/bzot_unit_XXXXXX";
  char *tmpdir = mkdtemp(tmp_template);
  assert(tmpdir != NULL);

  char root_real[PATH_MAX];
  assert(realpath(tmpdir, root_real) != NULL);

  char path[PATH_MAX + 32];
  assert((size_t)snprintf(path, sizeof(path), "%s/index.html", root_real) < sizeof(path));
  FILE *f = fopen(path, "w");
  assert(f != NULL);
  fputs("<h1>hi</h1>", f);
  fclose(f);

  char subdir[PATH_MAX + 32];
  assert((size_t)snprintf(subdir, sizeof(subdir), "%s/blog", root_real) < sizeof(subdir));
  assert(mkdir(subdir, 0755) == 0);

  char subindex[PATH_MAX + 32];
  assert((size_t)snprintf(subindex, sizeof(subindex), "%s/blog/index.html", root_real) <
         sizeof(subindex));
  f = fopen(subindex, "w");
  assert(f != NULL);
  fputs("<h1>blog</h1>", f);
  fclose(f);

  char escape_link[PATH_MAX + 32];
  assert((size_t)snprintf(escape_link, sizeof(escape_link), "%s/escape", root_real) <
         sizeof(escape_link));
  assert(symlink("/etc/hosts", escape_link) == 0);

  char resolved[PATH_MAX];
  bool redirect = false;

  assert(http_resolve_path(root_real, "/", resolved, sizeof(resolved), &redirect) == 200);
  assert(redirect == false);
  assert(strcmp(resolved, path) == 0);

  assert(http_resolve_path(root_real, "/blog", resolved, sizeof(resolved), &redirect) == 301);
  assert(redirect == true);

  assert(http_resolve_path(root_real, "/blog/", resolved, sizeof(resolved), &redirect) == 200);
  assert(redirect == false);
  assert(strcmp(resolved, subindex) == 0);

  assert(http_resolve_path(root_real, "/missing.html", resolved, sizeof(resolved), &redirect) == 404);
  assert(http_resolve_path(root_real, "/../../etc/passwd", resolved, sizeof(resolved), &redirect) == 403);
  assert(http_resolve_path(root_real, "/../nonexistent", resolved, sizeof(resolved), &redirect) == 403);
  assert(http_resolve_path(root_real, "/escape", resolved, sizeof(resolved), &redirect) == 403);

  unlink(escape_link);
  unlink(subindex);
  rmdir(subdir);
  unlink(path);
  rmdir(root_real);
}

int main(void) {
  signal(SIGPIPE, SIG_IGN);

  test_write_all_basic();
  test_write_all_large();
  test_write_all_closed_peer();
  test_set_timeouts();
  test_url_decode();
  test_parse_request();
  test_mime_type();
  test_http_date();
  test_resolve_path();

  puts("All C unit tests passed.");
  return 0;
}
