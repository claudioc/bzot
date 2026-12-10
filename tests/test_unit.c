/**
 * Bzot - Built with Zero Overhead & Tracking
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
#include "lib/auth.h"
#include "lib/bcrypt.h"
#include "lib/config.h"
#include "lib/fs.h"
#include "lib/http.h"
#include "lib/mem.h"
#include "lib/net.h"
#include "lib/redirects.h"
#include "lib/search.h"

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <math.h>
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
                            "Authorization: Basic dXNlcjpwYXNz\r\n"
                            "if-modified-since: Sun, 06 Nov 1994 08:49:37 GMT\r\n\r\n",
                            &req) == 0);
  assert(req.method == HTTP_METHOD_GET);
  assert(strcmp(req.path, "/posts/hello world.html") == 0);
  assert(strcmp(req.host, "example.com") == 0);
  assert(strcmp(req.authorization, "Basic dXNlcjpwYXNz") == 0);
  assert(strcmp(req.if_modified_since, "Sun, 06 Nov 1994 08:49:37 GMT") == 0);

  /* Duplicate Authorization headers must be rejected with 400 */
  assert(http_parse_request("GET / HTTP/1.1\r\n"
                            "Host: example.com\r\n"
                            "Authorization: Basic YTp0\r\n"
                            "Authorization: Basic Yjp0\r\n\r\n",
                            &req) == 400);

  /* HTTP/1.0 does not require a Host header */
  assert(http_parse_request("HEAD /index.html HTTP/1.0\r\n\r\n", &req) == 0);
  assert(req.method == HTTP_METHOD_HEAD);
  assert(strcmp(req.path, "/index.html") == 0);

  /* HTTP/1.1 requires exactly one valid Host header */
  assert(http_parse_request("GET /index.html HTTP/1.1\r\n\r\n", &req) == 400);
  assert(http_parse_request("GET /index.html HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n", &req) == 400);
  assert(http_parse_request("GET /index.html HTTP/1.1\r\nHost: \r\n\r\n", &req) == 400);
  assert(http_parse_request("GET /index.html HTTP/1.1\r\nHost: bad/host\r\n\r\n", &req) == 400);

  /* Absolute-form request targets (RFC 9112 §3.2.2) */
  assert(http_parse_request("GET http://example.com/posts/hi.html?x=1 HTTP/1.1\r\n"
                            "Host: example.com\r\n\r\n",
                            &req) == 0);
  assert(strcmp(req.path, "/posts/hi.html") == 0);
  assert(strcmp(req.query, "x=1") == 0);

  assert(http_parse_request("GET https://example.com:443 HTTP/1.1\r\n"
                            "Host: example.com\r\n\r\n",
                            &req) == 0);
  assert(strcmp(req.path, "/") == 0);
  assert(req.query[0] == '\0');

  assert(http_parse_request("GET http://example.com?a=1 HTTP/1.1\r\n"
                            "Host: example.com\r\n\r\n",
                            &req) == 0);
  assert(strcmp(req.path, "/") == 0);
  assert(strcmp(req.query, "a=1") == 0);

  /* HTTP/1.0 absolute-form without Host populates req.host; mismatches and userinfo@ fail */
  assert(http_parse_request("GET http://Example.COM:8080/hi HTTP/1.0\r\n\r\n", &req) == 0);
  assert(strcmp(req.host, "example.com") == 0);
  assert(strcmp(req.path, "/hi") == 0);
  assert(http_parse_request("GET http://site-a.example/hi HTTP/1.1\r\n"
                            "Host: site-b.example\r\n\r\n",
                            &req) == 400);
  assert(http_parse_request("GET http://user@example.com/hi HTTP/1.1\r\n"
                            "Host: example.com\r\n\r\n",
                            &req) == 400);

  /* RFC 9112 §5.1: header field-name must be tchar without space before ':' or control chars */
  assert(http_parse_request("GET / HTTP/1.1\r\nHost : example.com\r\nHost: legit.com\r\n\r\n", &req) == 400);
  assert(http_parse_request("GET / HTTP/1.1\r\nHost: example.com\r\nNoColonLine\r\n\r\n", &req) == 400);
  assert(http_parse_request("GET / HTTP/1.1\r\nHost: example.com\r\n Obs-Fold: x\r\n\r\n", &req) == 400);
  assert(http_parse_request("GET / HTTP/1.1\r\nHost: example.com\r\nX-Ctl: a\x07" "b\r\n\r\n", &req) == 400);
  /* Bare LF inside header value, LF-only framing, extra request-line spaces, and CRLF/ESC in path */
  assert(http_parse_request("GET / HTTP/1.1\r\nHost: example.com\nX-Smuggled: 1\r\n\r\n", &req) == 400);
  assert(http_parse_request("GET / HTTP/1.1\nHost: example.com\n\n", &req) == 400);
  assert(http_parse_request("GET /  HTTP/1.1\r\nHost: example.com\r\n\r\n", &req) == 400);
  assert(http_parse_request("GET /a%0d%0aSet-Cookie:%20x=1 HTTP/1.1\r\nHost: example.com\r\n\r\n", &req) == 400);
  assert(http_parse_request("GET /ansi%1b[31m HTTP/1.1\r\nHost: example.com\r\n\r\n", &req) == 400);

  /* Duplicate Range headers reset req.range so serving falls back to 200 OK */
  assert(http_parse_request("GET /app.js HTTP/1.1\r\n"
                            "Host: example.com\r\n"
                            "Range: bytes=0-4\r\n"
                            "Range: bytes=5-9\r\n\r\n",
                            &req) == 0);
  assert(req.range[0] == '\0');

  assert(http_parse_request("GET ftp://example.com/file HTTP/1.1\r\nHost: x\r\n\r\n", &req) == 400);
  assert(http_parse_request("GET http:///path HTTP/1.1\r\nHost: x\r\n\r\n", &req) == 400);

  /* Non-GET/HEAD methods still validate Host/headers and record method_name */
  assert(http_parse_request("POST /submit HTTP/1.1\r\nHost: x\r\n\r\n", &req) == 0);
  assert(req.method == HTTP_METHOD_OTHER && strcmp(req.method_name, "POST") == 0);
  assert(strcmp(req.path, "/submit") == 0);
  assert(http_parse_request("DELETE /index.html HTTP/1.1\r\nHost: x\r\n\r\n", &req) == 0);
  assert(req.method == HTTP_METHOD_OTHER && strcmp(req.method_name, "DELETE") == 0);
  assert(http_parse_request("POST /submit HTTP/1.1\r\n\r\n", &req) == 400);
  assert(http_parse_request("GET relative/path HTTP/1.1\r\nHost: x\r\n\r\n", &req) == 400);
  assert(http_parse_request("GET / HTTP/2.0\r\nHost: x\r\n\r\n", &req) == 400);
  assert(http_parse_request("GET /bad%00 HTTP/1.1\r\nHost: x\r\n\r\n", &req) == 400);
  assert(http_parse_request("GARBAGE\r\n\r\n", &req) == 400);

  /* Raw query is preserved (without '?' and fragment) for redirects */
  assert(http_parse_request("GET /dir?a=1&b=%20x#frag HTTP/1.1\r\nHost: x\r\n\r\n", &req) == 0);
  assert(strcmp(req.path, "/dir") == 0);
  assert(strcmp(req.query, "a=1&b=%20x") == 0);
  assert(http_parse_request("GET /dir HTTP/1.1\r\nHost: x\r\n\r\n", &req) == 0);
  assert(req.query[0] == '\0');

  /* Phase 5 headers: If-None-Match, Range, If-Range, and repeated Accept-Encoding */
  assert(http_parse_request("GET /app.js HTTP/1.1\r\n"
                            "Host: example.com\r\n"
                            "If-None-Match: W/\"1-2-3\"\r\n"
                            "Range: bytes=0-9\r\n"
                            "If-Range: Sun, 06 Nov 1994 08:49:37 GMT\r\n"
                            "Accept-Encoding: gzip\r\n"
                            "Accept-Encoding: br\r\n\r\n",
                            &req) == 0);
  assert(strcmp(req.if_none_match, "W/\"1-2-3\"") == 0);
  assert(strcmp(req.range, "bytes=0-9") == 0);
  assert(strcmp(req.if_range, "Sun, 06 Nov 1994 08:49:37 GMT") == 0);
  assert(strcmp(req.accept_encoding, "gzip, br") == 0);
}

/* Testing whether http_build_location collapses leading slashes and re-encodes unsafe bytes. */
static void test_build_location(void) {
  char out[HTTP_MAX_LOCATION];

  assert(http_build_location("/posts", "", out, sizeof(out)) == 0);
  assert(strcmp(out, "/posts/") == 0);

  /* "//evil.com" must not become a protocol-relative redirect */
  assert(http_build_location("//evil.com", "", out, sizeof(out)) == 0);
  assert(strcmp(out, "/evil.com/") == 0);
  assert(http_build_location("///a//b", NULL, out, sizeof(out)) == 0);
  assert(strcmp(out, "/a//b/") == 0);

  /* Backslash (browsers treat "/\" like "//"), spaces, '%' and non-ASCII are escaped */
  assert(http_build_location("/\\evil.com", "", out, sizeof(out)) == 0);
  assert(strcmp(out, "/%5Cevil.com/") == 0);
  assert(http_build_location("/my dir", "", out, sizeof(out)) == 0);
  assert(strcmp(out, "/my%20dir/") == 0);
  assert(http_build_location("/100%", "", out, sizeof(out)) == 0);
  assert(strcmp(out, "/100%25/") == 0);
  assert(http_build_location("/caf\xc3\xa9", "", out, sizeof(out)) == 0);
  assert(strcmp(out, "/caf%C3%A9/") == 0);

  /* Query is kept as-is (already encoded) */
  assert(http_build_location("/dir", "a=1&b=%20x", out, sizeof(out)) == 0);
  assert(strcmp(out, "/dir/?a=1&b=%20x") == 0);

  /* Overflow is reported */
  assert(http_build_location("/abcdef", "", out, 6) == -1);
}

/* Testing whether http_mime_type maps extensions case-insensitively with a safe fallback. */
static void test_mime_type(void) {
  assert(strcmp(http_mime_type("/index.html"), "text/html; charset=utf-8") == 0);
  assert(strcmp(http_mime_type("/STYLE.CSS"), "text/css; charset=utf-8") == 0);
  assert(strcmp(http_mime_type("/feed.xml"), "application/xml; charset=utf-8") == 0);
  assert(strcmp(http_mime_type("/img/pic.webp"), "image/webp") == 0);
  assert(strcmp(http_mime_type("/img/pic.avif"), "image/avif") == 0);
  assert(strcmp(http_mime_type("/font.woff2"), "font/woff2") == 0);
  assert(strcmp(http_mime_type("/video.mp4"), "video/mp4") == 0);
  assert(strcmp(http_mime_type("/video.webm"), "video/webm") == 0);
  assert(strcmp(http_mime_type("/audio.mp3"), "audio/mpeg") == 0);
  assert(strcmp(http_mime_type("/audio.ogg"), "audio/ogg") == 0);
  assert(strcmp(http_mime_type("/audio.m4a"), "audio/mp4") == 0);
  assert(strcmp(http_mime_type("/audio.wav"), "audio/wav") == 0);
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

  /* Dotfiles and dot-directories are hidden (404), /.well-known/ is allowed */
  char dotdir[PATH_MAX + 32];
  char dotfile[PATH_MAX + 32];
  char envfile[PATH_MAX + 32];
  char wkdir[PATH_MAX + 32];
  char wkfile[PATH_MAX + 32];
  char dotlink[PATH_MAX + 32];
  snprintf(dotdir, sizeof(dotdir), "%s/.git", root_real);
  snprintf(dotfile, sizeof(dotfile), "%s/.git/config", root_real);
  snprintf(envfile, sizeof(envfile), "%s/.env", root_real);
  snprintf(wkdir, sizeof(wkdir), "%s/.well-known", root_real);
  snprintf(wkfile, sizeof(wkfile), "%s/.well-known/security.txt", root_real);
  snprintf(dotlink, sizeof(dotlink), "%s/innocent.txt", root_real);
  assert(mkdir(dotdir, 0755) == 0);
  assert(mkdir(wkdir, 0755) == 0);
  const char *files[] = {dotfile, envfile, wkfile};
  for (size_t i = 0; i < sizeof(files) / sizeof(files[0]); i++) {
    f = fopen(files[i], "w");
    assert(f != NULL);
    fputs("x", f);
    fclose(f);
  }
  assert(symlink(".env", dotlink) == 0);

  assert(http_resolve_path(root_real, "/.env", resolved, sizeof(resolved), &redirect) == 404);
  assert(http_resolve_path(root_real, "/.git/config", resolved, sizeof(resolved), &redirect) == 404);
  assert(http_resolve_path(root_real, "/.git", resolved, sizeof(resolved), &redirect) == 404);
  assert(http_resolve_path(root_real, "/blog/../.env", resolved, sizeof(resolved), &redirect) == 404);
  assert(http_resolve_path(root_real, "/innocent.txt", resolved, sizeof(resolved), &redirect) == 404);
  assert(http_resolve_path(root_real, "/./index.html", resolved, sizeof(resolved), &redirect) == 200);
  assert(http_resolve_path(root_real, "/.well-known/security.txt", resolved, sizeof(resolved), &redirect) == 200);
  assert(http_resolve_path(root_real, "/blog/.well-known/x", resolved, sizeof(resolved), &redirect) == 404);

  /* Root /_redirects must always be hidden from static HTTP serving (404) */
  char redir_file[PATH_MAX + 32];
  assert((size_t)snprintf(redir_file, sizeof(redir_file), "%s/_redirects", root_real) <
         sizeof(redir_file));
  f = fopen(redir_file, "w");
  assert(f != NULL);
  fputs("/old /new 301\n", f);
  fclose(f);
  assert(http_resolve_path(root_real, "/_redirects", resolved, sizeof(resolved), &redirect) == 404);
  assert(http_resolve_path(root_real, "/blog/../_redirects", resolved, sizeof(resolved), &redirect) == 404);
  unlink(redir_file);

  /* Root /bzot.conf must always be hidden from static HTTP serving (404) */
  char conf_file[PATH_MAX + 32];
  assert((size_t)snprintf(conf_file, sizeof(conf_file), "%s/bzot.conf", root_real) <
         sizeof(conf_file));
  f = fopen(conf_file, "w");
  assert(f != NULL);
  fputs("[server]\nport = 8081\n", f);
  fclose(f);
  assert(http_resolve_path(root_real, "/bzot.conf", resolved, sizeof(resolved), &redirect) == 404);
  assert(http_resolve_path(root_real, "/blog/../bzot.conf", resolved, sizeof(resolved), &redirect) == 404);
  unlink(conf_file);

  /* Symlinked index.html: valid in-docroot -> 200, escape -> 403, dotfile -> 404 */
  char symdir[PATH_MAX + 32];
  char symindex[PATH_MAX + 32];
  assert((size_t)snprintf(symdir, sizeof(symdir), "%s/symdir", root_real) < sizeof(symdir));
  assert((size_t)snprintf(symindex, sizeof(symindex), "%s/symdir/index.html", root_real) <
         sizeof(symindex));
  assert(mkdir(symdir, 0755) == 0);
  assert(symlink("../index.html", symindex) == 0);
  assert(http_resolve_path(root_real, "/symdir/", resolved, sizeof(resolved), &redirect) == 200);
  assert(strcmp(resolved, path) == 0);
  unlink(symindex);
  assert(symlink("/etc/hosts", symindex) == 0);
  assert(http_resolve_path(root_real, "/symdir/", resolved, sizeof(resolved), &redirect) == 403);
  unlink(symindex);
  assert(symlink("../.env", symindex) == 0);
  assert(http_resolve_path(root_real, "/symdir/", resolved, sizeof(resolved), &redirect) == 404);
  unlink(symindex);
  rmdir(symdir);

  unlink(dotlink);
  unlink(wkfile);
  unlink(envfile);
  unlink(dotfile);
  rmdir(wkdir);
  rmdir(dotdir);

  unlink(escape_link);
  unlink(subindex);
  rmdir(subdir);
  unlink(path);
  rmdir(root_real);
}

/*
 * Testing whether bcrypt matches canonical OpenBSD and Solar Designer test
 * vectors across $2a$, $2b$, and $2y$, handles 0x80..0xff bytes without
 * signed-char sign extension, rejects >72-byte passwords, and rejects invalid hashes.
 */
static void test_bcrypt_vectors(void) {
  static const struct {
    const char *pw;
    const char *expected;
  } vectors[] = {
      /* OpenBSD canonical vectors (cost 6) */
      {"", "$2a$06$DCq7YPn5Rq63x1Lad4cll.TV4S6ytwfsfvkgY8jIucDrjc8deX1s."},
      {"a", "$2a$06$m0CrhHm10qJ3lXRY.5zDGO3rS2KdeeWLuGmsfGlMfOxih58VYVfxe"},
      {"abc", "$2a$06$If6bvum7DFjUnE9p2uDeDu0YHzrHM6tf.iqN8.yx.jNN1ILEf7h0i"},
      {"abcdefghijklmnopqrstuvwxyz",
       "$2a$06$.rCVZVOThsIa97pEDOxvGuRRgzG64bvtJ0938xuqzv18d3ZpQhstC"},
      {"~!@#$%^&*()      ~!@#$%^&*()PNBFRD",
       "$2a$06$fPIsBO8qRqkjj273rfaOI.HtSV9jLDpTbZn782DC6/t7qT67P6FfO"},
      /* Solar Designer crypt_blowfish canonical vectors (cost 5) */
      {"U*U", "$2a$05$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW"},
      {"U*U*", "$2a$05$CCCCCCCCCCCCCCCCCCCCC.VGOzA784oUp/Z0DY336zx7pLYAy0lwK"},
      {"U*U*U", "$2a$05$XXXXXXXXXXXXXXXXXXXXXOAcXxm9kjPGEMsLznoKqmqw7tc8WCx4a"},
      /* Exact 72-byte Solar Designer boundary vector */
      {"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
       "$2a$05$abcdefghijklmnopqrstuu5s2v8.iXieOjg/.AySBTTZIIVFJeBui"},
      /* Non-ASCII 0x80..0xff vectors (verified against htpasswd -niB) */
      {"\xa3", "$2y$05$Ir8InSzvTy9AlIxFORyakezUbNYrm7RvsP3P5oKXJwIqa0DEPWgci"},
      {"\xff\xff\xa3", "$2y$05$P6CejNG0aGuR.rU9AFCz.ODFlHBNGtZPL2lfHYAXzIAIoSb114pXO"},
      {"\x80\x81\xfe\xff", "$2y$05$1oEIwxee1XuGXPvFYNpBLucUyUMNoFqp.CO0ft6wGNsRU0/P5lw7K"},
      {"caf\xc3\xa9", "$2y$05$ji031Li2NH/eb.CzrApyBemAhZ1h8aj.FiOG4u7ojb6cqLv1XgL5u"},
      /* Cost-4 vectors */
      {"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
       "$2y$04$p4/O4aX1Ew.L9T.SX7xrk.LnWU72KZ3UMmcNSslXsQrgpqytPhMyW"},
  };

  static const char *versions[] = {"2a", "2b", "2y"};

  for (size_t i = 0; i < sizeof(vectors) / sizeof(vectors[0]); i++) {
    for (size_t v = 0; v < sizeof(versions) / sizeof(versions[0]); v++) {
      char expected[BCRYPT_HASH_BUF_SIZE];
      char out[BCRYPT_HASH_BUF_SIZE];
      memcpy(expected, vectors[i].expected, BCRYPT_HASH_LEN + 1);
      expected[1] = versions[v][0];
      expected[2] = versions[v][1];

      assert(bcrypt_is_valid_hash(expected) == true);
      assert(bcrypt_hash_with_setting(vectors[i].pw, expected, out) == 0);
      assert(strcmp(out, expected) == 0);
      assert(bcrypt_verify(vectors[i].pw, expected) == true);
      assert(bcrypt_verify("wrong-password", expected) == false);
    }
  }

  /* Regression check for the 2011 signed-char sign-extension collision bug ($2x$ vs $2y$) */
  char h_a3[BCRYPT_HASH_BUF_SIZE];
  char h_ffa3[BCRYPT_HASH_BUF_SIZE];
  const char *bug_setting = "$2y$05$CCCCCCCCCCCCCCCCCCCCC.";
  assert(bcrypt_hash_with_setting("\xa3", bug_setting, h_a3) == 0);
  assert(bcrypt_hash_with_setting("\xff\xff\xa3", bug_setting, h_ffa3) == 0);
  assert(strcmp(h_a3, h_ffa3) != 0);
  assert(strcmp(h_a3, "$2y$05$CCCCCCCCCCCCCCCCCCCCC.7uG0VCzI2bS7j6ymqJi9CdcdxiRTWNy") != 0);
  assert(strcmp(h_ffa3, "$2y$05$CCCCCCCCCCCCCCCCCCCCC.7uG0VCzI2bS7j6ymqJi9CdcdxiRTWNy") != 0);

  /* Fresh salt generation */
  char fresh[BCRYPT_HASH_BUF_SIZE];
  assert(bcrypt_hash("my-secret", BCRYPT_MIN_COST, fresh) == 0);
  assert(strncmp(fresh, "$2y$04$", 7) == 0);
  assert(bcrypt_is_valid_hash(fresh) == true);
  assert(bcrypt_verify("my-secret", fresh) == true);
  assert(bcrypt_verify("other", fresh) == false);

  /* Passwords longer than 72 bytes must be rejected instead of silently truncated */
  const char *hash_72 = "$2y$05$abcdefghijklmnopqrstuu5s2v8.iXieOjg/.AySBTTZIIVFJeBui";
  const char *pw_73 =
      "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789X";
  const char *pw_98 =
      "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
      "chars after 72 are ignored";
  assert(bcrypt_hash(pw_73, BCRYPT_MIN_COST, fresh) == -1);
  assert(bcrypt_hash_with_setting(pw_73, hash_72, fresh) == -1);
  assert(bcrypt_verify(pw_73, hash_72) == false);
  assert(bcrypt_hash(pw_98, BCRYPT_MIN_COST, fresh) == -1);
  assert(bcrypt_hash_with_setting(pw_98, hash_72, fresh) == -1);
  assert(bcrypt_verify(pw_98, hash_72) == false);

  /* Cost outside [BCRYPT_MIN_COST, BCRYPT_MAX_COST] must be rejected immediately (DoS cap) */
  const char *hash_cost15 = "$2y$15$Kg4fGVgcm2aNyfAF80hya.ybg94sTn.juFQSmEM/PAA0W4o9.vpBe";
  const char *hash_cost31 = "$2y$31$Kg4fGVgcm2aNyfAF80hya.ybg94sTn.juFQSmEM/PAA0W4o9.vpBe";
  assert(bcrypt_is_valid_hash(hash_cost15) == false);
  assert(bcrypt_is_valid_hash(hash_cost31) == false);
  assert(bcrypt_hash("pw", BCRYPT_MAX_COST + 1, fresh) == -1);
  assert(bcrypt_hash("pw", 31, fresh) == -1);
  assert(bcrypt_hash_with_setting("pw", hash_cost15, fresh) == -1);
  assert(bcrypt_hash_with_setting("pw", hash_cost31, fresh) == -1);
  assert(bcrypt_verify("pw", hash_cost15) == false);
  assert(bcrypt_verify("pw", hash_cost31) == false);

  /* Malformed or non-bcrypt hashes are rejected */
  assert(bcrypt_is_valid_hash(NULL) == false);
  assert(bcrypt_is_valid_hash("plaintext") == false);
  assert(bcrypt_is_valid_hash("$apr1$7igFugJO$5ObHl5XcnNdBFWhQ67Bym0") == false);
  assert(bcrypt_is_valid_hash("$2y$03$Kg4fGVgcm2aNyfAF80hya.ybg94sTn.juFQSmEM/PAA0W4o9.vpBe") == false);
  assert(bcrypt_is_valid_hash("$2x$05$CCCCCCCCCCCCCCCCCCCCC.7uG0VCzI2bS7j6ymqJi9CdcdxiRTWNy") == false);
  assert(bcrypt_is_valid_hash("$2y$04$short") == false);
}

/* Testing whether auth_base64_decode handles RFC 4648 vectors and rejects malformed/non-canonical encodings. */
static void test_base64_decode(void) {
  unsigned char out[32];
  size_t out_len = 99;

  assert(auth_base64_decode("", out, sizeof(out), &out_len) == 0 && out_len == 0);
  assert(auth_base64_decode("Zg==", out, sizeof(out), &out_len) == 0 && out_len == 1 &&
         memcmp(out, "f", 1) == 0);
  assert(auth_base64_decode("Zm8=", out, sizeof(out), &out_len) == 0 && out_len == 2 &&
         memcmp(out, "fo", 2) == 0);
  assert(auth_base64_decode("Zm9v", out, sizeof(out), &out_len) == 0 && out_len == 3 &&
         memcmp(out, "foo", 3) == 0);
  assert(auth_base64_decode("dXNlcjpwYXNz", out, sizeof(out), &out_len) == 0 && out_len == 9 &&
         memcmp(out, "user:pass", 9) == 0);

  assert(auth_base64_decode("abc", out, sizeof(out), &out_len) == -1);
  assert(auth_base64_decode("ab$d", out, sizeof(out), &out_len) == -1);
  assert(auth_base64_decode("Zg=a", out, sizeof(out), &out_len) == -1);
  assert(auth_base64_decode("Zg==AAAA", out, sizeof(out), &out_len) == -1);
  assert(auth_base64_decode("Zh==", out, sizeof(out), &out_len) == -1); /* non-zero pad bits */
  assert(auth_base64_decode("Zm9=", out, sizeof(out), &out_len) == -1); /* non-zero pad bits */
  assert(auth_base64_decode("Zm9v", out, 2, &out_len) == -1);          /* overflow */
}

/* Testing whether auth_validate_realm and auth_validate_username reject unsafe characters and lengths. */
static void test_auth_validation(void) {
  assert(auth_validate_realm("Restricted") == true);
  assert(auth_validate_realm("My Blog 123") == true);
  assert(auth_validate_realm(NULL) == false);
  assert(auth_validate_realm("") == false);
  assert(auth_validate_realm("bad\"quote") == false);
  assert(auth_validate_realm("bad\\slash") == false);
  assert(auth_validate_realm("bad\r\nline") == false);

  char long_realm[AUTH_MAX_REALM_LEN + 2];
  memset(long_realm, 'R', AUTH_MAX_REALM_LEN + 1);
  long_realm[AUTH_MAX_REALM_LEN + 1] = '\0';
  assert(auth_validate_realm(long_realm) == false);

  assert(auth_validate_username("alice") == true);
  assert(auth_validate_username("alice.bob_1@site") == true);
  assert(auth_validate_username(NULL) == false);
  assert(auth_validate_username("") == false);
  assert(auth_validate_username("bad:user") == false);
  assert(auth_validate_username("bad user") == false);
  assert(auth_validate_username("bad\nuser") == false);
}

/* Testing whether htpasswd files can be created/updated atomically, loaded, and verified safely. */
static void test_auth_htpasswd_and_verify(void) {
  char tmp_template[] = "/tmp/bzot_auth_XXXXXX";
  char *tmpdir = mkdtemp(tmp_template);
  assert(tmpdir != NULL);

  char htpath[PATH_MAX + 32];
  assert((size_t)snprintf(htpath, sizeof(htpath), "%s/htpasswd", tmpdir) < sizeof(htpath));

  /* Seed with a comment and blank line before upserting users */
  FILE *f = fopen(htpath, "w");
  assert(f != NULL);
  fputs("# comment line\n\n", f);
  fclose(f);

  char hash_alice1[BCRYPT_HASH_BUF_SIZE];
  char hash_alice2[BCRYPT_HASH_BUF_SIZE];
  char hash_bob[BCRYPT_HASH_BUF_SIZE];
  assert(bcrypt_hash("oldpass", BCRYPT_MIN_COST, hash_alice1) == 0);
  assert(bcrypt_hash("p:a:s:s", BCRYPT_MIN_COST, hash_alice2) == 0);
  assert(bcrypt_hash("bobpass", BCRYPT_MIN_COST, hash_bob) == 0);

  bool updated = true;
  assert(auth_upsert_user(htpath, "alice", hash_alice1, &updated) == 0);
  assert(updated == false);
  assert(auth_upsert_user(htpath, "bob", hash_bob, &updated) == 0);
  assert(updated == false);
  assert(auth_upsert_user(htpath, "alice", hash_alice2, &updated) == 0);
  assert(updated == true);

  auth_store_t *store = auth_load(htpath);
  assert(store != NULL);

  /* alice:p:a:s:s -> YWxpY2U6cDphOnM6cw== ; alice:oldpass -> YWxpY2U6b2xkcGFzcw== */
  assert(auth_verify_header(store, "Basic YWxpY2U6cDphOnM6cw==") == true);
  assert(auth_verify_header(store, "basic   YWxpY2U6cDphOnM6cw==  ") == true);
  /* bob:bobpass -> Ym9iOmJvYnBhc3M= */
  assert(auth_verify_header(store, "Basic Ym9iOmJvYnBhc3M=") == true);

  assert(auth_verify_header(store, "Basic YWxpY2U6b2xkcGFzcw==") == false);
  assert(auth_verify_header(store, "Basic dW5rbm93bjpwYXNz") == false);
  assert(auth_verify_header(store, "") == false);
  assert(auth_verify_header(store, NULL) == false);
  assert(auth_verify_header(store, "Bearer abcdef") == false);
  assert(auth_verify_header(store, "Basic not-base64!") == false);
  assert(auth_verify_header(store, "Basic YWxpY2U6cDAAE=") == false); /* embedded NUL */
  assert(auth_verify_header(store, "Basic YWxpY2U=") == false);     /* missing ':' */
  assert(auth_verify_header(store, "Basic OnBhc3M=") == false);     /* empty username */

  auth_free(store);

  /* Symlinks and embedded NUL bytes must be rejected by auth_load() and auth_upsert_user() */
  char sym_htpath[PATH_MAX + 32];
  assert((size_t)snprintf(sym_htpath, sizeof(sym_htpath), "%s/htpasswd_link", tmpdir) <
         sizeof(sym_htpath));
  assert(symlink(htpath, sym_htpath) == 0);
  {
    int saved_err = dup(STDERR_FILENO);
    int dn = open("/dev/null", O_WRONLY);
    assert(saved_err >= 0 && dn >= 0);
    dup2(dn, STDERR_FILENO);
    assert(auth_load(sym_htpath) == NULL);
    assert(auth_upsert_user(sym_htpath, "eve", hash_bob, NULL) == -1);
    dup2(saved_err, STDERR_FILENO);
    close(dn);
    close(saved_err);
  }
  unlink(sym_htpath);

  {
    FILE *nf = fopen(htpath, "wb");
    assert(nf != NULL);
    const char nul_entry[] = "alice:$2y$04$Kg4fGVgcm2aNyfAF80hya.ybg94sTn.juFQSmEM/PAA0W4o9.vpBe\0x\n";
    assert(fwrite(nul_entry, 1, sizeof(nul_entry) - 1, nf) == sizeof(nul_entry) - 1);
    fclose(nf);
    int saved_err = dup(STDERR_FILENO);
    int dn = open("/dev/null", O_WRONLY);
    assert(saved_err >= 0 && dn >= 0);
    dup2(dn, STDERR_FILENO);
    assert(auth_load(htpath) == NULL);
    dup2(saved_err, STDERR_FILENO);
    close(dn);
    close(saved_err);
  }

  /* Malformed htpasswd files must fail auth_load() */
  const char *bad_contents[] = {
      "# only comments\n\n",
      "missing_colon\n",
      "alice:plaintext\n",
      ":$2y$04$Kg4fGVgcm2aNyfAF80hya.ybg94sTn.juFQSmEM/PAA0W4o9.vpBe\n",
      "alice:$2y$31$Kg4fGVgcm2aNyfAF80hya.ybg94sTn.juFQSmEM/PAA0W4o9.vpBe\n",
      ("alice:$2y$04$Kg4fGVgcm2aNyfAF80hya.ybg94sTn.juFQSmEM/PAA0W4o9.vpBe\n"
       "alice:$2y$04$h5/2ei.UCcZn4ns7C5auAOgxSNxIiOX3MnSqRLlh/WI5l9hu1nxDO\n"),
  };
  int devnull = open("/dev/null", O_WRONLY);
  assert(devnull >= 0);

  for (size_t i = 0; i < sizeof(bad_contents) / sizeof(bad_contents[0]); i++) {
    f = fopen(htpath, "w");
    assert(f != NULL);
    fputs(bad_contents[i], f);
    fclose(f);

    /* Silence expected stderr diagnostics for malformed test fixtures */
    fflush(stderr);
    int saved_stderr = dup(STDERR_FILENO);
    assert(saved_stderr >= 0);
    assert(dup2(devnull, STDERR_FILENO) >= 0);
    auth_store_t *bad = auth_load(htpath);
    fflush(stderr);
    assert(dup2(saved_stderr, STDERR_FILENO) >= 0);
    close(saved_stderr);

    assert(bad == NULL);
  }

  close(devnull);

  unlink(htpath);
  rmdir(tmpdir);
}

/* Testing whether mem_secure_zero zeroes a buffer and safely handles NULL or zero length. */
static void test_secure_zero(void) {
  unsigned char buf[16];
  memset(buf, 0xA5, sizeof(buf));
  mem_secure_zero(buf, sizeof(buf));
  for (size_t i = 0; i < sizeof(buf); i++) {
    assert(buf[i] == 0);
  }
  mem_secure_zero(NULL, 10);
  mem_secure_zero(buf, 0);
}

/* Testing whether search_normalize_token lowercases ASCII, folds Latin accents, and truncates safely. */
static void test_search_normalize(void) {
  char out[64];

  assert(search_normalize_token("Hello!", 6, out, sizeof(out)) == 5);
  assert(strcmp(out, "hello") == 0);

  assert(search_normalize_token("caff\xc3\xa8", 6, out, sizeof(out)) == 5);
  assert(strcmp(out, "caffe") == 0);

  assert(search_normalize_token("\xc3\x80\xc3\x88\xc3\x8c\xc3\x92\xc3\x99\xc3\xa7\xc3\xb1\xc3\xbc",
                                16,
                                out,
                                sizeof(out)) == 8);
  assert(strcmp(out, "aeioucnu") == 0);

  char tiny[4];
  assert(search_normalize_token("abcdef", 6, tiny, sizeof(tiny)) == 3);
  assert(strcmp(tiny, "abc") == 0);

  /* Punctuation acts as a token delimiter, matching next_search_token() */
  assert(search_normalize_token("don't", 5, out, sizeof(out)) == 3);
  assert(strcmp(out, "don") == 0);
}

/* Testing whether search_extract_html parses fields, skips non-content tags, decodes entities, and detects noindex. */
static void test_search_extract_html(void) {
  const char *html =
      "<!DOCTYPE html><html><head>"
      "<title>Blogging &amp; C&#x20;Code</title>"
      "<style>body { color: red; }</style>"
      "<script>var hidden = 'should_not_appear';</script>"
      "<meta name=\"robots\" content=\"noindex, nofollow\">"
      "</head><body>"
      "<!-- secret comment -->"
      "<svg><text>svgtext</text></svg>"
      "<noscript>enable js</noscript>"
      "<template>templateText</template>"
      "<textarea>textareaText</textarea>"
      "<script src=/app.js/>var hidden_unquoted = 1;</script>"
      "<nav data-url=/blog/><a href=\"/\">NavMenuItem</a></nav>"
      "<h1>Main&nbsp;Heading</h1>"
      "<h2>Sub&#232;</h2>"
      "<p>First</p><p>Second &#xE9;!</p>"
      "<footer>FooterCopyright</footer>"
      "</body></html>";

  search_html_doc_t doc;
  assert(search_extract_html(html, strlen(html), &doc) == 0);
  assert(doc.noindex == true);
  assert(strcmp(doc.title, "Blogging & C Code") == 0);
  assert(strcmp(doc.h1, "Main Heading") == 0);
  assert(strcmp(doc.h2, "Sub\xc3\xa8") == 0);
  assert(strcmp(doc.body, "Main Heading Sub\xc3\xa8 First Second \xc3\xa9!") == 0);
  assert(strstr(doc.body, "should_not_appear") == NULL);
  assert(strstr(doc.body, "svgtext") == NULL);
  assert(strstr(doc.body, "enable js") == NULL);
  assert(strstr(doc.body, "secret comment") == NULL);
  assert(strstr(doc.body, "templateText") == NULL);
  assert(strstr(doc.body, "textareaText") == NULL);
  assert(strstr(doc.body, "NavMenuItem") == NULL);
  assert(strstr(doc.body, "FooterCopyright") == NULL);
  search_html_doc_free(&doc);

  const char *plain = "<html><head><title>Home</title></head><body><p>a</p><p>b</p></body></html>";
  assert(search_extract_html(plain, strlen(plain), &doc) == 0);
  assert(doc.noindex == false);
  assert(strcmp(doc.title, "Home") == 0);
  assert(strcmp(doc.body, "a b") == 0);
  search_html_doc_free(&doc);
}

/* Testing whether search_extract_html recovers cleanly from unclosed tags, bare '<', and truncated markup. */
static void test_search_extract_broken_html(void) {
  search_html_doc_t doc;

  /* 1. Missing </title> before </head><body> */
  const char *no_title_close =
      "<html><head><title>Broken Title</head><body><p>Body text</p></body></html>";
  assert(search_extract_html(no_title_close, strlen(no_title_close), &doc) == 0);
  assert(strcmp(doc.title, "Broken Title") == 0);
  assert(strcmp(doc.body, "Body text") == 0);
  search_html_doc_free(&doc);

  /* 2. Missing </title> before <meta> and <style> inside <head> */
  const char *title_then_meta =
      "<html><head><title>Short Title<meta name=\"robots\" content=\"noindex\">"
      "<style>body{display:none}</style></head><body><p>Kept body</p></body></html>";
  assert(search_extract_html(title_then_meta, strlen(title_then_meta), &doc) == 0);
  assert(doc.noindex == true);
  assert(strcmp(doc.title, "Short Title") == 0);
  assert(strcmp(doc.body, "Kept body") == 0);
  search_html_doc_free(&doc);

  /* 2b. Stray '>' inside <meta> attributes must never infinite-loop meta_is_robots_noindex */
  const char *meta_with_gt =
      "<meta x=\"a>b\" >\" name=\"robots\" content=\"noindex\"><p>After meta</p>";
  assert(search_extract_html(meta_with_gt, strlen(meta_with_gt), &doc) == 0);
  assert(strstr(doc.body, "After meta") != NULL);
  search_html_doc_free(&doc);

  /* 3. Missing </title>, </head>, and <body> before <h1> */
  const char *missing_head_body = "<html><head><title>Only Title<h1>Main Head</h1><p>Para</p>";
  assert(search_extract_html(missing_head_body, strlen(missing_head_body), &doc) == 0);
  assert(strcmp(doc.title, "Only Title") == 0);
  assert(strcmp(doc.h1, "Main Head") == 0);
  assert(strcmp(doc.body, "Main Head Para") == 0);
  search_html_doc_free(&doc);

  /* 4. Missing </h1> and </h2>, while preserving <br> inside headings */
  const char *unclosed_headings =
      "<body><h1>Head1<h2>Head2<p>Paragraph</p><h1>Line1<br>Line2</h1></body>";
  assert(search_extract_html(unclosed_headings, strlen(unclosed_headings), &doc) == 0);
  assert(strcmp(doc.h1, "Head1 Line1 Line2") == 0);
  assert(strcmp(doc.h2, "Head2") == 0);
  assert(strcmp(doc.body, "Head1 Head2 Paragraph Line1 Line2") == 0);
  search_html_doc_free(&doc);

  /* 5. Bare '<' in text and trailing '<' at EOF */
  const char *bare_lt = "<p>Check 1 < 2 and x < 10 and 3 <</p><";
  assert(search_extract_html(bare_lt, strlen(bare_lt), &doc) == 0);
  assert(strcmp(doc.body, "Check 1 < 2 and x < 10 and 3 < <") == 0);
  search_html_doc_free(&doc);

  /* 6. Unclosed comment, unclosed <script>, unclosed <tag, and truncated entity */
  const char *unclosed_tail = "<p>Hello &amp</p><!-- never closed";
  assert(search_extract_html(unclosed_tail, strlen(unclosed_tail), &doc) == 0);
  assert(strcmp(doc.body, "Hello &amp") == 0);
  search_html_doc_free(&doc);

  const char *unclosed_script = "<p>Visible</p><script>var x = 1;";
  assert(search_extract_html(unclosed_script, strlen(unclosed_script), &doc) == 0);
  assert(strcmp(doc.body, "Visible") == 0);
  search_html_doc_free(&doc);

  const char *unclosed_tag = "<p>Before</p><div class=\"oops";
  assert(search_extract_html(unclosed_tag, strlen(unclosed_tag), &doc) == 0);
  assert(strcmp(doc.body, "Before") == 0);
  search_html_doc_free(&doc);

  /* 7. Unclosed <nav>, <aside>, and outer <header> recover when <main> or <article> opens */
  const char *unclosed_nav = "<nav><a href=\"/\">BrokenNav<main><p>MainContent</p></main>";
  assert(search_extract_html(unclosed_nav, strlen(unclosed_nav), &doc) == 0);
  assert(strcmp(doc.body, "MainContent") == 0);
  search_html_doc_free(&doc);

  const char *unclosed_chrome =
      "<header>BrokenBanner<aside>BrokenAside<main><p>RecoveredMain</p></main>";
  assert(search_extract_html(unclosed_chrome, strlen(unclosed_chrome), &doc) == 0);
  assert(strcmp(doc.body, "RecoveredMain") == 0);
  search_html_doc_free(&doc);

  const char *unclosed_header_article =
      "<header>BrokenBanner<article><p>ArticleBody</p></article>";
  assert(search_extract_html(unclosed_header_article, strlen(unclosed_header_article), &doc) == 0);
  assert(strcmp(doc.body, "ArticleBody") == 0);
  search_html_doc_free(&doc);

  /* 8. Trailing text after </body> on a <main>-scoped page must stay excluded */
  const char *trailing_after_body =
      "<html><body><main><p>Inside</p></main></body>TrailingNoise</html>";
  assert(search_extract_html(trailing_after_body, strlen(trailing_after_body), &doc) == 0);
  assert(strcmp(doc.body, "Inside") == 0);
  search_html_doc_free(&doc);
}

/* Testing <main> scoping, <aside>/outer-<header> fallback, and data-nosnippet subtree exclusion. */
static void test_search_extract_scoping_and_nosnippet(void) {
  search_html_doc_t doc;

  /* 1. <main> scoping drops skip-links, site banner, cookie banner, and footer */
  const char *blog_html =
      "<!DOCTYPE html><html><head><title>Post Title | Blog</title></head><body>"
      "<a class=\"skip-link\" href=\"#main\">Skip to main content</a>"
      "<header><h1>Claudio Site</h1><p>Tech trips arts rants</p></header>"
      "<main id=\"main\">"
      "<article><header><h1>Real Post Title</h1></header>"
      "<h2>Subhead</h2><p>Actual post body.</p></article>"
      "</main>"
      "<div class=\"cookie\">CookieBannerWord</div>"
      "<footer>FooterWord</footer>"
      "</body></html>";
  assert(search_extract_html(blog_html, strlen(blog_html), &doc) == 0);
  assert(strcmp(doc.title, "Post Title | Blog") == 0);
  assert(strcmp(doc.h1, "Real Post Title") == 0);
  assert(strcmp(doc.h2, "Subhead") == 0);
  assert(strcmp(doc.body, "Real Post Title Subhead Actual post body.") == 0);
  assert(strstr(doc.body, "Skip") == NULL);
  assert(strstr(doc.body, "Claudio") == NULL);
  assert(strstr(doc.body, "rants") == NULL);
  assert(strstr(doc.body, "CookieBannerWord") == NULL);
  assert(strstr(doc.body, "FooterWord") == NULL);
  search_html_doc_free(&doc);

  /* 2. Fallback without <main> skips <aside> and outer <header>, keeps <article>/<section> headers */
  const char *no_main_html =
      "<html><body>"
      "<header><h1>BannerBrand</h1><p>TaglineNoise</p></header>"
      "<aside><article><h2>SidebarCard</h2><p>AsideNoise</p></article></aside>"
      "<article><header><h1>ArticleTitle</h1></header><p>ArticleBody</p></article>"
      "<section><header><h2>SectionHeader</h2></header><p>SectionBody</p></section>"
      "</body></html>";
  assert(search_extract_html(no_main_html, strlen(no_main_html), &doc) == 0);
  assert(strcmp(doc.h1, "ArticleTitle") == 0);
  assert(strcmp(doc.h2, "SectionHeader") == 0);
  assert(strcmp(doc.body, "ArticleTitle ArticleBody SectionHeader SectionBody") == 0);
  assert(strstr(doc.body, "BannerBrand") == NULL);
  assert(strstr(doc.body, "TaglineNoise") == NULL);
  assert(strstr(doc.body, "SidebarCard") == NULL);
  assert(strstr(doc.body, "AsideNoise") == NULL);
  search_html_doc_free(&doc);

  /* 3. data-nosnippet variants: boolean, valued, uppercase, trailing slash, inline heading, nested */
  const char *nosnippet_html =
      "<main>"
      "<div data-nosnippet>HiddenBool</div>"
      "<div data-nosnippet=\"true\">HiddenVal</div>"
      "<SPAN DATA-NOSNIPPET>HiddenUpper</SPAN>"
      "<div data-nosnippet/>SkippedSlash</div><p>AfterSlash</p>"
      "<h1>Clean <span data-nosnippet>(DraftBadge)</span> Heading</h1>"
      "<div data-nosnippet><div class=\"inner\"><span>Nested1</span></div><p>Nested2</p></div>"
      "<section data-nosnippet><h2>Related</h2><article><p>OtherPost</p></article></section>"
      "<p>VisibleAfter</p>"
      "</main>";
  assert(search_extract_html(nosnippet_html, strlen(nosnippet_html), &doc) == 0);
  assert(strcmp(doc.h1, "Clean Heading") == 0);
  assert(strcmp(doc.h2, "") == 0);
  assert(strcmp(doc.body, "AfterSlash Clean Heading VisibleAfter") == 0);
  search_html_doc_free(&doc);

  /* 4. Implicit HTML5 <p> / <li> closures and void elements with data-nosnippet */
  const char *implicit_and_void =
      "<p data-nosnippet>HiddenPara<p>ShownPara"
      "<ul><li data-nosnippet>HiddenItem<li>ShownItem</ul>"
      "<p>Before<br data-nosnippet><img src=\"a.png\" data-nosnippet><hr data-nosnippet>After</p>";
  assert(search_extract_html(implicit_and_void, strlen(implicit_and_void), &doc) == 0);
  assert(strcmp(doc.body, "ShownPara ShownItem Before After") == 0);
  search_html_doc_free(&doc);

  /* 5. Deep nesting (>64 levels) inside data-nosnippet recovers cleanly on close */
  char deep_html[4096];
  size_t pos = 0;
  pos += (size_t)snprintf(deep_html + pos, sizeof(deep_html) - pos, "<div data-nosnippet>");
  for (int i = 0; i < 70; i++) {
    pos += (size_t)snprintf(deep_html + pos, sizeof(deep_html) - pos, "<div>");
  }
  pos += (size_t)snprintf(deep_html + pos, sizeof(deep_html) - pos, "DeepHidden");
  for (int i = 0; i < 70; i++) {
    pos += (size_t)snprintf(deep_html + pos, sizeof(deep_html) - pos, "</div>");
  }
  pos += (size_t)snprintf(
      deep_html + pos, sizeof(deep_html) - pos, "</div><p>RecoveredAfterDeep</p>");
  assert(search_extract_html(deep_html, pos, &doc) == 0);
  assert(strcmp(doc.body, "RecoveredAfterDeep") == 0);
  search_html_doc_free(&doc);
}

/* Writes content to base/relpath (creating parent directory if needed) for test fixtures. */
static void write_fixture(const char *base, const char *relpath, const char *content) {
  char full[PATH_MAX + 64];
  assert((size_t)snprintf(full, sizeof(full), "%s/%s", base, relpath) < sizeof(full));
  FILE *f = fopen(full, "w");
  assert(f != NULL);
  fputs(content, f);
  fclose(f);
}

/* Testing whether search_build_index and search_query rank fields, handle accents/prefix/AND, and exclude hidden/symlinked files. */
static void test_search_index_and_query(void) {
  char tmp_template[] = "/tmp/bzot_search_XXXXXX";
  char *tmpdir = mkdtemp(tmp_template);
  assert(tmpdir != NULL);

  char root_real[PATH_MAX];
  assert(realpath(tmpdir, root_real) != NULL);

  const char *dirs[] = {
      "posts",
      "posts/c-server",
      "posts/notes",
      "posts/heading",
      "posts/subhead",
      "posts/hidden",
      ".secret",
  };
  for (size_t i = 0; i < sizeof(dirs) / sizeof(dirs[0]); i++) {
    char dpath[PATH_MAX + 32];
    assert((size_t)snprintf(dpath, sizeof(dpath), "%s/%s", root_real, dirs[i]) < sizeof(dpath));
    assert(mkdir(dpath, 0755) == 0);
  }

  write_fixture(root_real,
                "index.html",
                "<html><head><title>Home</title></head><body><p>Welcome to the blog</p></body></html>");
  write_fixture(root_real,
                "posts/c-server/index.html",
                "<html><head><title>C HTTP Server</title></head><body>"
                "<h1>Intro</h1><h2>Details</h2>"
                "<p>Writing a tiny server in C while drinking caff\xc3\xa8 and studying cryptography.</p>"
                "</body></html>");
  write_fixture(root_real,
                "posts/heading/index.html",
                "<html><head><title>Heading Post</title></head><body>"
                "<h1>Server Architecture</h1><p>Overview of sockets.</p>"
                "</body></html>");
  write_fixture(root_real,
                "posts/subhead/index.html",
                "<html><head><title>Subhead Post</title></head><body>"
                "<h2>Server Notes</h2><p>Overview of threads.</p>"
                "</body></html>");
  write_fixture(root_real,
                "posts/notes/index.html",
                "<html><head><title>Random Notes</title></head><body>"
                "<p>This server note mentions a server once in the body text.</p>"
                "</body></html>");
  write_fixture(root_real,
                "posts/hidden/index.html",
                "<html><head><title>Hidden Server</title>"
                "<meta name=\"robots\" content=\"noindex\"></head>"
                "<body><p>Secret server page</p></body></html>");
  write_fixture(root_real,
                "404.html",
                "<html><head><title>404 Server Error</title></head><body><p>Missing</p></body></html>");
  write_fixture(root_real,
                ".secret/index.html",
                "<html><head><title>Dotdir Server</title></head><body><p>Hidden</p></body></html>");

  char link_path[PATH_MAX + 32];
  assert((size_t)snprintf(link_path, sizeof(link_path), "%s/symlink.html", root_real) <
         sizeof(link_path));
  assert(symlink("index.html", link_path) == 0);

  search_index_t *idx = search_build_index(root_real);
  assert(idx != NULL);
  assert(search_doc_count(idx) == 5);
  assert(search_term_count(idx) > 0);

  search_stats_t st;
  search_get_stats(idx, &st);
  assert(st.doc_count == 5);
  assert(st.term_count == search_term_count(idx));
  assert(st.posting_count > 0);
  assert(st.text_bytes > 0);
  assert(st.estimated_bytes >= st.text_bytes);
  assert(st.skipped_noindex == 1);
  assert(st.skipped_large == 0);
  assert(st.skipped_depth == 0);
  assert(st.skipped_ram == 0);
  assert(st.build_ms >= 0.0);

  search_stats_t zero_st;
  search_get_stats(NULL, &zero_st);
  assert(zero_st.doc_count == 0 && zero_st.posting_count == 0);

  /* Ranking: <title> match > <h1> match > <h2> match > <body>-only match */
  search_results_t res;
  assert(search_query(idx, "server", 10, &res) == 0);
  assert(res.total == 4);
  assert(res.count == 4);
  assert(strcmp(res.hits[0].url, "/posts/c-server/") == 0);
  assert(strcmp(res.hits[0].title, "C HTTP Server") == 0);
  assert(strcmp(res.hits[1].url, "/posts/heading/") == 0);
  assert(strcmp(res.hits[2].url, "/posts/subhead/") == 0);
  assert(strcmp(res.hits[3].url, "/posts/notes/") == 0);
  search_results_free(&res);

  /* Limit clamping: total reflects all matches while count respects limit */
  assert(search_query(idx, "server", 2, &res) == 0);
  assert(res.total == 4);
  assert(res.count == 2);
  search_results_free(&res);

  /* Accent folding + snippet extraction */
  assert(search_query(idx, "caffe", 10, &res) == 0);
  assert(res.total == 1);
  assert(strcmp(res.hits[0].url, "/posts/c-server/") == 0);
  assert(strstr(res.hits[0].snippet, "caff\xc3\xa8") != NULL);
  search_results_free(&res);

  /* Prefix matching */
  assert(search_query(idx, "crypt", 10, &res) == 0);
  assert(res.total == 1);
  assert(strcmp(res.hits[0].url, "/posts/c-server/") == 0);
  search_results_free(&res);

  /* Multi-word AND semantics (order-invariant scores + 0-hit early exit in any position) */
  assert(search_query(idx, "server cryptography", 10, &res) == 0);
  assert(res.total == 1);
  assert(strcmp(res.hits[0].url, "/posts/c-server/") == 0);
  double sc_fwd = res.hits[0].score;
  search_results_free(&res);

  assert(search_query(idx, "cryptography server", 10, &res) == 0);
  assert(res.total == 1);
  assert(strcmp(res.hits[0].url, "/posts/c-server/") == 0);
  assert(fabs(res.hits[0].score - sc_fwd) < 1e-9);
  search_results_free(&res);

  assert(search_query(idx, "server nonexistent", 10, &res) == 0);
  assert(res.total == 0);
  assert(res.count == 0);
  assert(res.hits == NULL);
  search_results_free(&res);

  assert(search_query(idx, "nonexistent server", 10, &res) == 0);
  assert(res.total == 0);
  assert(res.count == 0);
  assert(res.hits == NULL);
  search_results_free(&res);

  /* Empty and 1-character queries return 0 matches */
  assert(search_query(idx, "a", 10, &res) == 0);
  assert(res.total == 0);
  search_results_free(&res);
  assert(search_query(idx, "", 10, &res) == 0);
  assert(res.total == 0);
  search_results_free(&res);

  search_free(idx);

  /* Clean up temporary fixture tree */
  const char *files_to_rm[] = {
      "symlink.html",
      "index.html",
      "404.html",
      "posts/c-server/index.html",
      "posts/heading/index.html",
      "posts/subhead/index.html",
      "posts/notes/index.html",
      "posts/hidden/index.html",
      ".secret/index.html",
  };
  for (size_t i = 0; i < sizeof(files_to_rm) / sizeof(files_to_rm[0]); i++) {
    char fpath[PATH_MAX + 64];
    assert((size_t)snprintf(fpath, sizeof(fpath), "%s/%s", root_real, files_to_rm[i]) <
           sizeof(fpath));
    unlink(fpath);
  }
  for (size_t i = sizeof(dirs) / sizeof(dirs[0]); i > 0; i--) {
    char dpath[PATH_MAX + 32];
    assert((size_t)snprintf(dpath, sizeof(dpath), "%s/%s", root_real, dirs[i - 1]) < sizeof(dpath));
    rmdir(dpath);
  }
  rmdir(root_real);
}

/* Verifies that a string contains only well-formed UTF-8 sequences. */
static bool is_valid_utf8_str(const char *s) {
  const unsigned char *p = (const unsigned char *)s;
  while (*p != '\0') {
    unsigned char b0 = *p;
    if (b0 < 0x80) {
      p++;
    } else if ((b0 & 0xE0) == 0xC0 && b0 >= 0xC2 && (p[1] & 0xC0) == 0x80) {
      p += 2;
    } else if ((b0 & 0xF0) == 0xE0 && (p[1] & 0xC0) == 0x80 && (p[2] & 0xC0) == 0x80) {
      p += 3;
    } else if ((b0 & 0xF8) == 0xF0 && b0 <= 0xF4 && (p[1] & 0xC0) == 0x80 &&
               (p[2] & 0xC0) == 0x80 && (p[3] & 0xC0) == 0x80) {
      p += 4;
    } else {
      return false;
    }
  }
  return true;
}

/* Testing hardening fixes: max prefix score, 2-char exact, URL encoding, snippet UTF-8, query limits, >2 MiB skip. */
static void test_search_hardening(void) {
  char tmp_template[] = "/tmp/bzot_hard_XXXXXX";
  char *tmpdir = mkdtemp(tmp_template);
  assert(tmpdir != NULL);

  char root_real[PATH_MAX];
  assert(realpath(tmpdir, root_real) != NULL);

  const char *dirs[] = {"my dir", "posts"};
  for (size_t i = 0; i < sizeof(dirs) / sizeof(dirs[0]); i++) {
    char dpath[PATH_MAX + 32];
    assert((size_t)snprintf(dpath, sizeof(dpath), "%s/%s", root_real, dirs[i]) < sizeof(dpath));
    assert(mkdir(dpath, 0755) == 0);
  }

  write_fixture(root_real,
                "my dir/index.html",
                "<html><head><title>Server</title></head>"
                "<body><p>Minimal go reference and year 2026 notes.</p></body></html>");

  write_fixture(root_real,
                "posts/c#100%.html",
                "<html><head><title>BodySpam</title></head>"
                "<body><p>We serve served server servers service across gopher microservices "
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.</p>"
                "</body></html>");

  /* Case-sensitive Index.html must keep /posts/Index.html rather than collapsing to /posts/ */
  write_fixture(root_real,
                "posts/Index.html",
                "<html><head><title>OnlyTitleHit</title></head><body><p>"
                "\xf0\x9f\x9a\x80 alpha bravo charlie delta echo foxtrot golf hotel india juliet "
                "\xc3\xa8\xf0\x9f\x9a\x80 kilo lima mike november oscar papa quebec romeo sierra "
                "tango uniform victor whiskey xray yankee zulu targetword \xf0\x9f\x9a\x80 end."
                "</p></body></html>");

  /* Oversized (>2 MiB) HTML file must be skipped cleanly without aborting build */
  char big_path[PATH_MAX + 64];
  assert((size_t)snprintf(big_path, sizeof(big_path), "%s/posts/oversized.html", root_real) <
         sizeof(big_path));
  FILE *bf = fopen(big_path, "w");
  assert(bf != NULL);
  fputs("<html><head><title>TooBig</title></head><body>", bf);
  for (size_t i = 0; i < (size_t)(2 * 1024 * 1024) + 64; i++) {
    fputc('x', bf);
  }
  fputs("</body></html>", bf);
  fclose(bf);

  int saved_err = dup(STDERR_FILENO);
  int devnull = open("/dev/null", O_WRONLY);
  assert(saved_err >= 0 && devnull >= 0);
  dup2(devnull, STDERR_FILENO);
  search_index_t *idx = search_build_index(root_real);
  dup2(saved_err, STDERR_FILENO);
  close(devnull);
  close(saved_err);

  assert(idx != NULL);
  assert(search_doc_count(idx) == 3);

  search_stats_t hst;
  search_get_stats(idx, &hst);
  assert(hst.skipped_large == 1);

  /* 1. Prefix-expansion max-score regression: <title>Server</title> outranks body with 5 serv* variants */
  search_results_t res;
  assert(search_query(idx, "serv", 10, &res) == 0);
  assert(res.total == 2);
  assert(strcmp(res.hits[0].url, "/my%20dir/") == 0);
  assert(strcmp(res.hits[1].url, "/posts/c%23100%25.html") == 0);
  search_results_free(&res);

  /* 2. 2-char exact ("go" matches "go", NOT "gopher") vs 3-char prefix ("gop" matches "gopher") */
  assert(search_query(idx, "go", 10, &res) == 0);
  assert(res.total == 1);
  assert(strcmp(res.hits[0].url, "/my%20dir/") == 0);
  search_results_free(&res);

  assert(search_query(idx, "gop", 10, &res) == 0);
  assert(res.total == 1);
  assert(strcmp(res.hits[0].url, "/posts/c%23100%25.html") == 0);
  search_results_free(&res);

  /* 3. Case-sensitive Index.html + title-only snippet + valid UTF-8 snippet window with 4-byte emoji */
  assert(search_query(idx, "onlytitlehit", 10, &res) == 0);
  assert(res.total == 1);
  assert(strcmp(res.hits[0].url, "/posts/Index.html") == 0);
  assert(strncmp(res.hits[0].snippet, "\xf0\x9f\x9a\x80", 4) == 0);
  assert(is_valid_utf8_str(res.hits[0].snippet));
  search_results_free(&res);

  assert(search_query(idx, "targetword", 10, &res) == 0);
  assert(res.total == 1);
  assert(is_valid_utf8_str(res.hits[0].snippet));
  assert(strstr(res.hits[0].snippet, "targetword") != NULL);
  search_results_free(&res);

  /* 4. Short body produces snippet without "..." */
  assert(search_query(idx, "2026", 10, &res) == 0);
  assert(res.total == 1);
  assert(strstr(res.hits[0].snippet, "...") == NULL);
  search_results_free(&res);

  /* 5. Query limits: >8 terms ignores 9th term; duplicate terms deduplicated; >64-char term truncates */
  assert(search_query(
             idx,
             "alpha bravo charlie delta echo foxtrot golf hotel ninthmissingword",
             10,
             &res) == 0);
  assert(res.total == 1);
  assert(strcmp(res.hits[0].url, "/posts/Index.html") == 0);
  search_results_free(&res);

  assert(search_query(idx, "server server", 10, &res) == 0);
  assert(res.total == 2);
  search_results_free(&res);

  char long_tok[80];
  memset(long_tok, 'a', 70);
  long_tok[70] = '\0';
  assert(search_query(idx, long_tok, 10, &res) == 0);
  assert(res.total == 1);
  assert(strcmp(res.hits[0].url, "/posts/c%23100%25.html") == 0);
  search_results_free(&res);

  search_free(idx);

  const char *files_to_rm[] = {
      "my dir/index.html",
      "posts/c#100%.html",
      "posts/Index.html",
      "posts/oversized.html",
  };
  for (size_t i = 0; i < sizeof(files_to_rm) / sizeof(files_to_rm[0]); i++) {
    char fpath[PATH_MAX + 64];
    assert((size_t)snprintf(fpath, sizeof(fpath), "%s/%s", root_real, files_to_rm[i]) <
           sizeof(fpath));
    unlink(fpath);
  }
  for (size_t i = sizeof(dirs) / sizeof(dirs[0]); i > 0; i--) {
    char dpath[PATH_MAX + 32];
    assert((size_t)snprintf(dpath, sizeof(dpath), "%s/%s", root_real, dirs[i - 1]) < sizeof(dpath));
    rmdir(dpath);
  }
  rmdir(root_real);
}

/* Testing whether http_query_param extracts, decodes, rejects invalid escapes, and avoids key prefix collisions. */
static void test_http_query_param(void) {
  char val[128];

  assert(http_query_param("q=hello+world&limit=5", "q", val, sizeof(val)) == 1);
  assert(strcmp(val, "hello world") == 0);
  assert(http_query_param("q=hello+world&limit=5", "limit", val, sizeof(val)) == 1);
  assert(strcmp(val, "5") == 0);

  assert(http_query_param("q=caff%C3%A8&other=1", "q", val, sizeof(val)) == 1);
  assert(strcmp(val, "caff\xc3\xa8") == 0);

  assert(http_query_param("a=1&b=2", "q", val, sizeof(val)) == 0);
  assert(strcmp(val, "") == 0);
  assert(http_query_param(NULL, "q", val, sizeof(val)) == 0);
  assert(http_query_param("", "q", val, sizeof(val)) == 0);

  assert(http_query_param("q", "q", val, sizeof(val)) == 1);
  assert(strcmp(val, "") == 0);
  assert(http_query_param("q=", "q", val, sizeof(val)) == 1);
  assert(strcmp(val, "") == 0);

  assert(http_query_param("q=first&q=second", "q", val, sizeof(val)) == 1);
  assert(strcmp(val, "first") == 0);
  assert(http_query_param("qq=bad&q=good", "q", val, sizeof(val)) == 1);
  assert(strcmp(val, "good") == 0);

  assert(http_query_param("q=abc%00def", "q", val, sizeof(val)) == -1);
  assert(http_query_param("q=bad%ZZ", "q", val, sizeof(val)) == -1);
  assert(http_query_param("q=short%2", "q", val, sizeof(val)) == -1);

  char tiny[4];
  assert(http_query_param("q=abcd", "q", tiny, sizeof(tiny)) == -1);
}

/* Reads all available bytes from a closed-peer socket fd into buf (always NUL-terminated). */
static size_t read_sock_all(int fd, char *buf, size_t buf_size) {
  size_t total = 0;
  while (total + 1 < buf_size) {
    ssize_t n = read(fd, buf + total, buf_size - 1 - total);
    if (n <= 0) {
      break;
    }
    total += (size_t)n;
  }
  buf[total] = '\0';
  return total;
}

/* Testing whether http_send_search_json escapes JSON cleanly, sanitizes invalid UTF-8, sets Cache-Control, and handles HEAD. */
static void test_http_send_search_json(void) {
  search_hit_t hit;
  memset(&hit, 0, sizeof(hit));
  hit.url = "/p/";
  hit.title = "A \"Quote\" \\ Line\n\x07 \xff";
  snprintf(hit.snippet, sizeof(hit.snippet), "Snippet\twith \"quotes\"");
  hit.score = 3.5;

  search_results_t res = {.hits = &hit, .count = 1, .total = 2};

  int fds[2];
  assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);
  net_conn_t conn = {.fd = fds[0], .tls = NULL};
  assert(http_send_search_json(&conn, "q\"\\", &res, false, "bzot/test", false) == 200);
  close(fds[0]);

  char raw[4096];
  size_t n = read_sock_all(fds[1], raw, sizeof(raw));
  close(fds[1]);
  assert(n > 0);
  assert(strncmp(raw, "HTTP/1.1 200 OK\r\n", 17) == 0);
  assert(strstr(raw, "Content-Type: application/json; charset=utf-8\r\n") != NULL);
  assert(strstr(raw, "X-Content-Type-Options: nosniff\r\n") != NULL);
  assert(strstr(raw, "Cache-Control: public, max-age=60\r\n") != NULL);

  const char *body = strstr(raw, "\r\n\r\n");
  assert(body != NULL);
  body += 4;
  assert(strstr(body, "\"query\":\"q\\\"\\\\\"") != NULL);
  assert(strstr(body, "\"total\":2") != NULL);
  assert(strstr(body, "\"url\":\"/p/\"") != NULL);
  assert(strstr(body, "\"title\":\"A \\\"Quote\\\" \\\\ Line\\n\\u0007 \xef\xbf\xbd\"") != NULL);
  assert(strstr(body, "\"snippet\":\"Snippet\\twith \\\"quotes\\\"\"") != NULL);
  assert(strstr(body, "\"score\":3.5000") != NULL);

  /* HEAD + private cache mode */
  assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);
  conn.fd = fds[0];
  conn.tls = NULL;
  assert(http_send_search_json(&conn, "q", &res, true, "bzot/test", true) == 200);
  close(fds[0]);

  n = read_sock_all(fds[1], raw, sizeof(raw));
  close(fds[1]);
  assert(n > 0);
  assert(strstr(raw, "Cache-Control: private, no-store\r\n") != NULL);
  const char *hbody = strstr(raw, "\r\n\r\n");
  assert(hbody != NULL);
  assert(hbody[4] == '\0');
}

/* Testing whether redirects_parse, redirects_load, and redirects_match handle all valid rule variants safely. */
static void test_redirects_parse_and_match(void) {
  const char *rules =
      "# Header comment\r\n"
      "\r\n"
      "/first-only /win-first 302 # inline comment\n"
      "/first-only /lose-second 301\n"
      "/default-perm /target\n"
      "/temp-307 /moved-307 307\n"
      "/perm-308 /moved-308 308\n"
      "/gh https://github.com/claudioc 302 drop\n"
      "/promo https://example.com/?ref=blog 302 drop\n"
      "/with-hash /guide#section 301 preserve\n"
      "/gone - 410\n"
      "/blog/* /posts/:splat 301\n"
      "/legacy/* /archive/ 302 drop\n"
      "/go/* /:splat 302\n";

  redirect_table_t *tbl = redirects_parse(rules, strlen(rules), "test_rules");
  assert(tbl != NULL);
  assert(redirects_count(tbl) == 12);

  redirects_stats_t st;
  redirects_get_stats(tbl, &st);
  assert(st.total_rules == 12);
  assert(st.exact_rules == 9);
  assert(st.splat_rules == 3);
  assert(st.gone_rules == 1);
  assert(st.load_ms >= 0.0);

  redirect_match_t m;
  /* First-match-wins */
  assert(redirects_match(tbl, "/first-only", NULL, &m) == 1);
  assert(m.status == 302);
  assert(strcmp(m.location, "/win-first") == 0);
  assert(m.rule_line == 3);

  /* Strict exact matching: trailing slash does not match */
  assert(redirects_match(tbl, "/default-perm/", NULL, &m) == 0);
  assert(redirects_match(tbl, "/default-perm", "a=1&b=2", &m) == 1);
  assert(m.status == 301);
  assert(strcmp(m.location, "/target?a=1&b=2") == 0);

  /* 307 / 308 */
  assert(redirects_match(tbl, "/temp-307", NULL, &m) == 1);
  assert(m.status == 307 && strcmp(m.location, "/moved-307") == 0);
  assert(redirects_match(tbl, "/perm-308", NULL, &m) == 1);
  assert(m.status == 308 && strcmp(m.location, "/moved-308") == 0);

  /* drop query mode & destination with ? */
  assert(redirects_match(tbl, "/gh", "utm=123", &m) == 1);
  assert(m.status == 302 && strcmp(m.location, "https://github.com/claudioc") == 0);
  assert(redirects_match(tbl, "/promo", "utm=123", &m) == 1);
  assert(m.status == 302 && strcmp(m.location, "https://example.com/?ref=blog") == 0);

  /* Query inserted before #fragment */
  assert(redirects_match(tbl, "/with-hash", "k=v", &m) == 1);
  assert(m.status == 301 && strcmp(m.location, "/guide?k=v#section") == 0);

  /* 410 Gone */
  assert(redirects_match(tbl, "/gone", "x=1", &m) == 1);
  assert(m.status == 410 && m.location[0] == '\0');

  /* Splat boundary + percent encoding */
  assert(redirects_match(tbl, "/blog", NULL, &m) == 0);
  assert(redirects_match(tbl, "/blogger", NULL, &m) == 0);
  assert(redirects_match(tbl, "/blog/", NULL, &m) == 1);
  assert(m.status == 301 && strcmp(m.location, "/posts/") == 0);
  assert(redirects_match(tbl, "/blog/2026/my post?q#f", "tag=c", &m) == 1);
  assert(m.status == 301 && strcmp(m.location, "/posts/2026/my%20post%3Fq%23f?tag=c") == 0);

  /* Splat without :splat + drop */
  assert(redirects_match(tbl, "/legacy/old/a", "foo=bar", &m) == 1);
  assert(m.status == 302 && strcmp(m.location, "/archive/") == 0);

  /* Leading-slash open-redirect collapse on splat */
  assert(redirects_match(tbl, "/go///evil.com", NULL, &m) == 1);
  assert(m.status == 302 && strcmp(m.location, "/evil.com") == 0);

  /* NULL / zero stats guard */
  redirects_get_stats(NULL, &st);
  assert(st.total_rules == 0 && st.gone_rules == 0);

  redirects_free(tbl);

  /* Percent-encoded source paths (%20, UTF-8 %XX) match decoded req_path */
  const char *enc_rules =
      "/my%20old%20post  /new-post         301\n"
      "/caf%C3%A9/*      /coffee/:splat    302\n";
  redirect_table_t *etbl = redirects_parse(enc_rules, strlen(enc_rules), "enc");
  assert(etbl != NULL);
  assert(redirects_match(etbl, "/my old post", NULL, &m) == 1);
  assert(m.status == 301 && strcmp(m.location, "/new-post") == 0);
  assert(redirects_match(etbl, "/caf\xc3\xa9/latte", NULL, &m) == 1);
  assert(m.status == 302 && strcmp(m.location, "/coffee/latte") == 0);
  redirects_free(etbl);

  /* Large table: O(1) exact lookup, duplicate first-match-wins, and exact vs splat ordering */
  {
    char big_rules[16384];
    size_t bpos = 0;
    bpos += (size_t)snprintf(big_rules + bpos, sizeof(big_rules) - bpos,
                             "/dup /dup-first 301\n"
                             "/dup /dup-second 302\n"
                             "/early/* /early-splat/:splat 302\n"
                             "/early/exact /early-exact 301\n");
    for (int i = 0; i < 200; i++) {
      bpos += (size_t)snprintf(big_rules + bpos, sizeof(big_rules) - bpos,
                               "/r-%03d /dest-%03d 301\n", i, i);
    }
    bpos += (size_t)snprintf(big_rules + bpos, sizeof(big_rules) - bpos,
                             "/late/exact /late-exact 308\n"
                             "/late/* /late-splat/:splat 302\n");
    redirect_table_t *btbl = redirects_parse(big_rules, bpos, "big_rules");
    assert(btbl != NULL);
    assert(redirects_match(btbl, "/dup", NULL, &m) == 1 && m.status == 301 &&
           strcmp(m.location, "/dup-first") == 0);
    assert(redirects_match(btbl, "/early/exact", NULL, &m) == 1 && m.status == 302 &&
           strcmp(m.location, "/early-splat/exact") == 0);
    assert(redirects_match(btbl, "/r-199", NULL, &m) == 1 && m.status == 301 &&
           strcmp(m.location, "/dest-199") == 0);
    assert(redirects_match(btbl, "/late/exact", NULL, &m) == 1 && m.status == 308 &&
           strcmp(m.location, "/late-exact") == 0);
    assert(redirects_match(btbl, "/late/other", NULL, &m) == 1 && m.status == 302 &&
           strcmp(m.location, "/late-splat/other") == 0);
    assert(redirects_match(btbl, "/unmatched", NULL, &m) == 0);
    redirects_free(btbl);
  }

  /* File loading + O_NOFOLLOW symlink rejection */
  char tmp_template[] = "/tmp/bzot_redir_XXXXXX";
  char *tmpdir = mkdtemp(tmp_template);
  assert(tmpdir != NULL);
  char rfile[PATH_MAX + 32];
  char lfile[PATH_MAX + 32];
  assert((size_t)snprintf(rfile, sizeof(rfile), "%s/_redirects", tmpdir) < sizeof(rfile));
  assert((size_t)snprintf(lfile, sizeof(lfile), "%s/link_redirects", tmpdir) < sizeof(lfile));
  FILE *f = fopen(rfile, "w");
  assert(f != NULL);
  fputs("/a /b 301\n", f);
  fclose(f);
  assert(symlink(rfile, lfile) == 0);

  redirect_table_t *ftbl = redirects_load(rfile);
  assert(ftbl != NULL);
  assert(redirects_count(ftbl) == 1);
  assert(redirects_match(ftbl, "/a", NULL, &m) == 1 && strcmp(m.location, "/b") == 0);
  redirects_free(ftbl);

  int saved_err = dup(STDERR_FILENO);
  int devnull = open("/dev/null", O_WRONLY);
  assert(saved_err >= 0 && devnull >= 0);
  dup2(devnull, STDERR_FILENO);
  redirect_table_t *ltbl = redirects_load(lfile);
  dup2(saved_err, STDERR_FILENO);
  close(devnull);
  close(saved_err);
  assert(ltbl == NULL);

  unlink(lfile);
  unlink(rfile);
  rmdir(tmpdir);
}

/* Testing whether redirects_parse fails fast on malformed, ambiguous, or unsafe redirect rules. */
static void test_redirects_parse_rejects_invalid(void) {
  const char *bad_cases[] = {
      "/promo https://example.com/?ref=blog 302\n",
      "/promo https://example.com/?ref=blog 302 preserve\n",
      "/gone /somewhere 410\n",
      "/gone - 410 drop\n",
      "/gone - 410 preserve\n",
      "/rewrite /other 200\n",
      "/missing /nope 404\n",
      "/a /b 301 bogusmode\n",
      "no-leading-slash /b 301\n",
      "/src?q=1 /b 301\n",
      "/src#frag /b 301\n",
      "/my%20self /my%20self 301\n",
      "/bad%0Asource /b 301\n",
      "/bad%ZZ /b 301\n",
      "/a/*/b /dest/:splat 301\n",
      "/blog* /posts/:splat 301\n",
      "/a/*/* /b/:splat 301\n",
      "/a //evil.com 301\n",
      "/a javascript:alert(1) 302\n",
      "/a https:// 302\n",
      "/a - 301\n",
      "/exact /dest/:splat 301\n",
      "/a/* /b/:splat/:splat 301\n",
      "/self /self 301\n",
      "/blog/* /blog/:splat 301\n",
      "/blog/* /blog/ 301\n",
      "/onlyone\n",
      "/a /b 301 drop extra\n",
  };

  int saved_err = dup(STDERR_FILENO);
  int devnull = open("/dev/null", O_WRONLY);
  assert(saved_err >= 0 && devnull >= 0);

  for (size_t i = 0; i < sizeof(bad_cases) / sizeof(bad_cases[0]); i++) {
    dup2(devnull, STDERR_FILENO);
    redirect_table_t *tbl = redirects_parse(bad_cases[i], strlen(bad_cases[i]), "bad_case");
    dup2(saved_err, STDERR_FILENO);
    assert(tbl == NULL);
  }

  /* Embedded NUL byte must also be rejected */
  const char with_nul[] = "/a /b 301\0extra";
  dup2(devnull, STDERR_FILENO);
  redirect_table_t *ntbl = redirects_parse(with_nul, sizeof(with_nul) - 1, "nul_case");
  dup2(saved_err, STDERR_FILENO);
  assert(ntbl == NULL);

  close(devnull);
  close(saved_err);
}

/* Testing whether http_send_redirect and http_send_gone emit expected status, Cache-Control, and bodies. */
static void test_http_send_redirect_and_gone(void) {
  static const struct {
    int status;
    const char *expected_line;
    bool is_private;
    const char *expected_cc;
  } redir_cases[] = {
      {301, "HTTP/1.1 301 Moved Permanently\r\n", false, "Cache-Control: public, max-age=3600\r\n"},
      {302, "HTTP/1.1 302 Found\r\n", false, "Cache-Control: no-cache\r\n"},
      {307, "HTTP/1.1 307 Temporary Redirect\r\n", false, "Cache-Control: no-cache\r\n"},
      {308, "HTTP/1.1 308 Permanent Redirect\r\n", false, "Cache-Control: public, max-age=3600\r\n"},
      {301, "HTTP/1.1 301 Moved Permanently\r\n", true, "Cache-Control: private, no-store\r\n"},
      {302, "HTTP/1.1 302 Found\r\n", true, "Cache-Control: private, no-store\r\n"},
  };

  for (size_t i = 0; i < sizeof(redir_cases) / sizeof(redir_cases[0]); i++) {
    int sv[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    net_conn_t conn = {.fd = sv[0], .tls = NULL};
    http_send_redirect(&conn,
                       redir_cases[i].status,
                       "/target?ok=1",
                       "bzot/test",
                       redir_cases[i].is_private);
    close(sv[0]);

    char raw[4096];
    read_sock_all(sv[1], raw, sizeof(raw));
    close(sv[1]);

    assert(strncmp(raw, redir_cases[i].expected_line, strlen(redir_cases[i].expected_line)) == 0);
    assert(strstr(raw, "Location: /target?ok=1\r\n") != NULL);
    assert(strstr(raw, redir_cases[i].expected_cc) != NULL);
    assert(strstr(raw, "Content-Length: 0\r\n") != NULL);
  }

  /* Defense-in-depth: http_send_redirect refuses Location containing CR/LF */
  {
    int sv[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    net_conn_t conn = {.fd = sv[0], .tls = NULL};
    http_send_redirect(&conn, 301, "/ok\r\nSet-Cookie: evil=1", "bzot/test", false);
    close(sv[0]);

    char raw[4096];
    read_sock_all(sv[1], raw, sizeof(raw));
    close(sv[1]);

    assert(strncmp(raw, "HTTP/1.1 500 Internal Server Error\r\n", 36) == 0);
    assert(strstr(raw, "Location:") == NULL);
    assert(strstr(raw, "Set-Cookie:") == NULL);
  }

  /* 410 Gone plain-text GET, HEAD, and private Cache-Control */
  {
    int sv[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    net_conn_t conn = {.fd = sv[0], .tls = NULL};
    http_send_gone(&conn, NULL, false, "bzot/test", true);
    close(sv[0]);

    char raw[4096];
    read_sock_all(sv[1], raw, sizeof(raw));
    close(sv[1]);

    assert(strncmp(raw, "HTTP/1.1 410 Gone\r\n", 19) == 0);
    assert(strstr(raw, "Cache-Control: private, no-store\r\n") != NULL);
    assert(strstr(raw, "\r\n\r\n410 Gone\n") != NULL);
  }

  /* 410 Gone with custom <docroot>/410.html (GET + HEAD) */
  char tmp_template[] = "/tmp/bzot_gone_XXXXXX";
  char *tmpdir = mkdtemp(tmp_template);
  assert(tmpdir != NULL);
  char root_real[PATH_MAX];
  assert(realpath(tmpdir, root_real) != NULL);

  char html_path[PATH_MAX + 32];
  assert((size_t)snprintf(html_path, sizeof(html_path), "%s/410.html", root_real) <
         sizeof(html_path));
  FILE *f = fopen(html_path, "w");
  assert(f != NULL);
  fputs("<h1>Permanently Removed</h1>\n", f);
  fclose(f);

  for (int is_head = 0; is_head <= 1; is_head++) {
    int sv[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    net_conn_t conn = {.fd = sv[0], .tls = NULL};
    http_send_gone(&conn, root_real, is_head != 0, "bzot/test", is_head != 0);
    close(sv[0]);

    char raw[4096];
    read_sock_all(sv[1], raw, sizeof(raw));
    close(sv[1]);

    assert(strncmp(raw, "HTTP/1.1 410 Gone\r\n", 19) == 0);
    assert(strstr(raw, "Content-Type: text/html; charset=utf-8\r\n") != NULL);
    if (is_head) {
      assert(strstr(raw, "Cache-Control: private, no-store\r\n") != NULL);
      assert(strstr(raw, "Permanently Removed") == NULL);
    } else {
      assert(strstr(raw, "Cache-Control:") == NULL);
      assert(strstr(raw, "<h1>Permanently Removed</h1>\n") != NULL);
    }
  }

  unlink(html_path);
  rmdir(root_real);
}

/* Testing whether http_format_etag and http_if_none_match implement distinct weak ETags cleanly. */
static void test_etag_and_if_none_match(void) {
  char id_etag[HTTP_MAX_ETAG];
  char gz_etag[HTTP_MAX_ETAG];
  char br_etag[HTTP_MAX_ETAG];

  assert(http_format_etag(0x1234, 0x56, 0x7890, HTTP_ENC_IDENTITY, id_etag, sizeof(id_etag)));
  assert(http_format_etag(0x1234, 0x56, 0x7890, HTTP_ENC_GZIP, gz_etag, sizeof(gz_etag)));
  assert(http_format_etag(0x1234, 0x56, 0x7890, HTTP_ENC_BR, br_etag, sizeof(br_etag)));

  assert(strcmp(id_etag, "W/\"1234-56-7890\"") == 0);
  assert(strcmp(gz_etag, "W/\"1234-56-7890-gz\"") == 0);
  assert(strcmp(br_etag, "W/\"1234-56-7890-br\"") == 0);
  assert(strcmp(id_etag, gz_etag) != 0);
  assert(strcmp(gz_etag, br_etag) != 0);

  char tiny[6];
  assert(http_format_etag(1, 2, 3, HTTP_ENC_IDENTITY, tiny, sizeof(tiny)) == false);

  assert(http_if_none_match("W/\"1234-56-7890\"", id_etag) == true);
  assert(http_if_none_match("w/\"1234-56-7890\"", id_etag) == true);
  assert(http_if_none_match("\"1234-56-7890\"", id_etag) == true);
  assert(http_if_none_match("\"other\", W/\"1234-56-7890\", \"another\"", id_etag) == true);
  assert(http_if_none_match("*", id_etag) == true);

  assert(http_if_none_match("W/\"1234-56-7890-gz\"", id_etag) == false);
  assert(http_if_none_match("\"1234-56-7890\"garbage", id_etag) == false);
  assert(http_if_none_match("\"unclosed", id_etag) == false);
  assert(http_if_none_match("", id_etag) == false);
  assert(http_if_none_match(NULL, id_etag) == false);
}

/* Testing whether http_parse_accept_encoding honors exact tokens and q=0 exclusions. */
static void test_accept_encoding(void) {
  assert(http_parse_accept_encoding(NULL) == 0);
  assert(http_parse_accept_encoding("") == 0);
  assert(http_parse_accept_encoding("deflate, zstd") == 0);
  assert(http_parse_accept_encoding("x-gzip, notbr") == 0);
  assert(http_parse_accept_encoding("gzip") == HTTP_AE_GZIP);
  assert(http_parse_accept_encoding("BR, gzip") == (HTTP_AE_BR | HTTP_AE_GZIP));
  assert(http_parse_accept_encoding("br;q=0, gzip;q=0.8") == HTTP_AE_GZIP);
  assert(http_parse_accept_encoding("gzip; q = 0.000 , br;q=1.0") == HTTP_AE_BR);
  assert(http_parse_accept_encoding("br;q=invalid, gzip;q=0.5") == HTTP_AE_GZIP);
  assert(http_parse_accept_encoding("br, br;q=0") == 0);
}

/* Testing whether http_parse_range handles valid single ranges, 416 errors, and 200 fallbacks. */
static void test_http_parse_range(void) {
  int64_t s = -1;
  int64_t e = -1;

  assert(http_parse_range("bytes=0-9", 100, &s, &e) == HTTP_RANGE_OK);
  assert(s == 0 && e == 9);

  assert(http_parse_range("BYTES=90-", 100, &s, &e) == HTTP_RANGE_OK);
  assert(s == 90 && e == 99);

  assert(http_parse_range("bytes=-10", 100, &s, &e) == HTTP_RANGE_OK);
  assert(s == 90 && e == 99);

  assert(http_parse_range("bytes=-500", 100, &s, &e) == HTTP_RANGE_OK);
  assert(s == 0 && e == 99);

  assert(http_parse_range("bytes=50-9999", 100, &s, &e) == HTTP_RANGE_OK);
  assert(s == 50 && e == 99);

  assert(http_parse_range("bytes=0-0", 1, &s, &e) == HTTP_RANGE_OK);
  assert(s == 0 && e == 0);

  /* Unsatisfiable single ranges -> 416 */
  assert(http_parse_range("bytes=100-", 100, &s, &e) == HTTP_RANGE_UNSATISFIABLE);
  assert(http_parse_range("bytes=20-10", 100, &s, &e) == HTTP_RANGE_UNSATISFIABLE);
  assert(http_parse_range("bytes=-0", 100, &s, &e) == HTTP_RANGE_UNSATISFIABLE);
  assert(http_parse_range("bytes=0-0", 0, &s, &e) == HTTP_RANGE_UNSATISFIABLE);

  /* Multi-range or invalid syntax -> ignored (200 OK fallback) */
  assert(http_parse_range("bytes=0-5, 10-15", 100, &s, &e) == HTTP_RANGE_NONE);
  assert(http_parse_range("items=0-5", 100, &s, &e) == HTTP_RANGE_NONE);
  assert(http_parse_range("bytes=abc-def", 100, &s, &e) == HTTP_RANGE_NONE);
  assert(http_parse_range("bytes=-", 100, &s, &e) == HTTP_RANGE_NONE);
}

/* Testing whether config_parse and config_load parse all [server] keys, quoting, and relative paths cleanly. */
static void test_config_parse_and_load(void) {
  const char *raw =
      "# Top comment\r\n"
      "  [ server ] # section inline comment\r\n"
      "port = 9090\r\n"
      "bind = 0.0.0.0 # all interfaces\r\n"
      "docroot = ./site\r\n"
      "server = \"\"\r\n"
      "tls_cert = /etc/ssl/cert.pem\r\n"
      "tls_key = certs/priv.key\r\n"
      "tls_client_ca = \"certs/ca.pem\"\r\n"
      "auth_file = htpasswd\r\n"
      "auth_realm = \"My #1 Private Blog\" # keep # inside quotes\r\n"
      "user = www-data\r\n"
      "search = true\r\n"
      "search_path = /api/search\r\n"
      "redirects = rules/_redirects\r\n"
      "precompressed = false\r\n"
      "log = errors\r\n";

  config_doc_t *doc = config_parse(raw, strlen(raw), "/etc/bzot", "test.conf");
  assert(doc != NULL);

  bzot_config_t cfg = BZOT_DEFAULT_CONFIG;
  bool realm_set = false;
  config_apply(doc, &cfg, &realm_set);

  assert(cfg.port == 9090);
  assert(strcmp(cfg.bind_addr, "0.0.0.0") == 0);
  assert(strcmp(cfg.docroot, "/etc/bzot/./site") == 0);
  assert(cfg.send_server_header == false);
  assert(cfg.server_identity == NULL);
  assert(strcmp(cfg.tls_cert, "/etc/ssl/cert.pem") == 0);
  assert(strcmp(cfg.tls_key, "/etc/bzot/certs/priv.key") == 0);
  assert(strcmp(cfg.tls_client_ca, "/etc/bzot/certs/ca.pem") == 0);
  assert(strcmp(cfg.auth_file, "/etc/bzot/htpasswd") == 0);
  assert(realm_set == true);
  assert(strcmp(cfg.auth_realm, "My #1 Private Blog") == 0);
  assert(strcmp(cfg.user, "www-data") == 0);
  assert(cfg.enable_search == true);
  assert(cfg.search_path_set == true);
  assert(strcmp(cfg.search_path, "/api/search") == 0);
  assert(strcmp(cfg.redirects_file, "/etc/bzot/rules/_redirects") == 0);
  assert(cfg.enable_precompressed == false);
  assert(cfg.log_mode == LOG_MODE_ERRORS);
  config_free(doc);

  /* File loading + relative resolution against config dir + O_NOFOLLOW symlink rejection */
  char tmp_template[] = "/tmp/bzot_conf_XXXXXX";
  char *tmpdir = mkdtemp(tmp_template);
  assert(tmpdir != NULL);
  char tmp_real[PATH_MAX];
  assert(realpath(tmpdir, tmp_real) != NULL);

  char cpath[PATH_MAX + 32];
  char lpath[PATH_MAX + 32];
  assert((size_t)snprintf(cpath, sizeof(cpath), "%s/bzot.conf", tmp_real) < sizeof(cpath));
  assert((size_t)snprintf(lpath, sizeof(lpath), "%s/link.conf", tmp_real) < sizeof(lpath));

  FILE *f = fopen(cpath, "w");
  assert(f != NULL);
  fputs("[server]\ndocroot = public\nserver = \"bzot/custom\"\nlog = none\n", f);
  fclose(f);
  assert(symlink(cpath, lpath) == 0);

  config_doc_t *fdoc = config_load(cpath);
  assert(fdoc != NULL);
  cfg = BZOT_DEFAULT_CONFIG;
  realm_set = false;
  config_apply(fdoc, &cfg, &realm_set);
  assert(realm_set == false);

  char expected_docroot[PATH_MAX + 32];
  assert((size_t)snprintf(expected_docroot, sizeof(expected_docroot), "%s/public", tmp_real) <
         sizeof(expected_docroot));
  assert(strcmp(cfg.docroot, expected_docroot) == 0);
  assert(cfg.send_server_header == true);
  assert(strcmp(cfg.server_identity, "bzot/custom") == 0);
  assert(cfg.log_mode == LOG_MODE_NONE);
  assert(cfg.search_path_set == false);
  assert(strcmp(cfg.search_path, "/search") == 0);
  config_free(fdoc);

  int saved_err = dup(STDERR_FILENO);
  int devnull = open("/dev/null", O_WRONLY);
  assert(saved_err >= 0 && devnull >= 0);
  dup2(devnull, STDERR_FILENO);
  config_doc_t *ldoc = config_load(lpath);
  dup2(saved_err, STDERR_FILENO);
  close(devnull);
  close(saved_err);
  assert(ldoc == NULL);

  unlink(lpath);
  unlink(cpath);
  rmdir(tmp_real);
}

/* Testing whether config_parse fails fast on syntax, type, section, and duplicate errors. */
static void test_config_parse_rejects_invalid(void) {
  const char *bad_cases[] = {
      "# only comments\n\n",
      "port = 8081\n",
      "[site example.com]\nport = 8081\n",
      "[server]\n[server]\nport = 8081\n",
      "[server\nport = 8081\n",
      "[]\n",
      "[server] trailing\n",
      "[server]\nunknown_key = foo\n",
      "[server]\nport = 8081\nport = 8082\n",
      "[server]\nnot_a_kv_line\n",
      "[server]\n= 8081\n",
      "[server]\ndocroot =\n",
      "[server]\ndocroot = # comment\n",
      "[server]\ndocroot = \"\"\n",
      "[server]\nserver = \"unclosed\n",
      "[server]\nserver = \"ok\" trailing\n",
      "[server]\ndocroot = foo\"bar\n",
      "[server]\nport = 0\n",
      "[server]\nport = 70000\n",
      "[server]\nport = abc\n",
      "[server]\nbind = not-an-ip\n",
      "[server]\nbind = [::1]\n",
      "[server]\nbind = fe80::1%lo0\n",
      "[server]\nsearch = yes\n",
      "[server]\nsearch = true\nsearch_path = /\n",
      "[server]\nsearch = true\nsearch_path = api/search\n",
      "[server]\nsearch = true\nsearch_path = /api/search/\n",
      "[server]\nsearch = true\nsearch_path = /../search\n",
      "[server]\nprecompressed = 1\n",
      "[server]\nlog = verbose\n",
      "[server]\nuser = bad user\n",
      "[server]\nauth_realm = \"bad\\\"quote\"\n",
      "[server]\nserver = \"bad\001ctrl\"\n",
  };

  int saved_err = dup(STDERR_FILENO);
  int devnull = open("/dev/null", O_WRONLY);
  assert(saved_err >= 0 && devnull >= 0);

  for (size_t i = 0; i < sizeof(bad_cases) / sizeof(bad_cases[0]); i++) {
    dup2(devnull, STDERR_FILENO);
    config_doc_t *doc = config_parse(bad_cases[i], strlen(bad_cases[i]), "/tmp", "bad.conf");
    dup2(saved_err, STDERR_FILENO);
    assert(doc == NULL);
  }

  const char with_nul[] = "[server]\nport = 8081\0";
  dup2(devnull, STDERR_FILENO);
  config_doc_t *ndoc = config_parse(with_nul, sizeof(with_nul) - 1, "/tmp", "nul.conf");
  dup2(saved_err, STDERR_FILENO);
  assert(ndoc == NULL);

  close(devnull);
  close(saved_err);
}

/* Testing shared config/CLI validators, fs_read_file(), and http_split_target(). */
static void test_dry_helpers(void) {
  int port = 0;
  assert(config_parse_port("1", &port) && port == 1);
  assert(config_parse_port("65535", &port) && port == 65535);
  assert(!config_parse_port("0", &port));
  assert(!config_parse_port("65536", &port));
  assert(!config_parse_port(" 80", &port));
  assert(!config_parse_port("+80", &port));
  assert(!config_parse_port("", &port));

  assert(config_validate_bind_addr("127.0.0.1"));
  assert(config_validate_bind_addr("0.0.0.0"));
  assert(config_validate_bind_addr("::1"));
  assert(config_validate_bind_addr("::"));
  assert(config_validate_bind_addr("2001:db8::1"));
  assert(!config_validate_bind_addr("not-an-ip"));
  assert(!config_validate_bind_addr("[::1]"));
  assert(!config_validate_bind_addr("fe80::1%lo0"));
  assert(!config_validate_bind_addr(":::"));
  assert(!config_validate_bind_addr(""));

  assert(config_validate_server_id(""));
  assert(config_validate_server_id("bzot/1.0.0"));
  assert(!config_validate_server_id("bad\rid"));
  char long_id[CONFIG_MAX_SERVER_ID_LEN + 2];
  memset(long_id, 'a', sizeof(long_id) - 1);
  long_id[sizeof(long_id) - 1] = '\0';
  assert(!config_validate_server_id(long_id));

  log_mode_t lm = LOG_MODE_ANON;
  assert(config_parse_log_mode("anon", &lm) && lm == LOG_MODE_ANON);
  assert(config_parse_log_mode("errors", &lm) && lm == LOG_MODE_ERRORS);
  assert(config_parse_log_mode("none", &lm) && lm == LOG_MODE_NONE);
  assert(config_parse_log_mode("full", &lm) && lm == LOG_MODE_FULL);
  assert(!config_parse_log_mode("verbose", &lm));
  assert(strcmp(config_log_mode_name(LOG_MODE_ERRORS), "errors") == 0);

  char path[HTTP_MAX_PATH];
  char query[HTTP_MAX_PATH];
  const char *t1 = "/docs/my%20page?a=1&b=2#sec";
  assert(http_split_target(t1, strlen(t1), path, sizeof(path), query, sizeof(query)) == 0);
  assert(strcmp(path, "/docs/my page") == 0);
  assert(strcmp(query, "a=1&b=2") == 0);
  const char *t2 = "/bad%ZZpath?x=1";
  assert(http_split_target(t2, strlen(t2), path, sizeof(path), query, sizeof(query)) == -1);
  const char *t3 = "/ok?bad ctrl=1";
  assert(http_split_target(t3, strlen(t3), path, sizeof(path), query, sizeof(query)) == -1);

  char uhost[HTTP_MAX_HOST_NAME + 1];
  const char *u1 = "HTTPS://Example.COM:8443/my%20docs?q=1#frag";
  assert(http_parse_url(u1, strlen(u1), uhost, sizeof(uhost), path, sizeof(path), query, sizeof(query)) == 0);
  assert(strcmp(uhost, "example.com") == 0);
  assert(strcmp(path, "/my docs") == 0);
  assert(strcmp(query, "q=1") == 0);

  const char *u2 = "http://sub.test?a=1#h";
  assert(http_parse_url(u2, strlen(u2), uhost, sizeof(uhost), path, sizeof(path), query, sizeof(query)) == 0);
  assert(strcmp(uhost, "sub.test") == 0 && strcmp(path, "/") == 0 && strcmp(query, "a=1") == 0);

  const char *u3 = "http://sub.test";
  assert(http_parse_url(u3, strlen(u3), uhost, sizeof(uhost), path, sizeof(path), query, sizeof(query)) == 0);
  assert(strcmp(uhost, "sub.test") == 0 && strcmp(path, "/") == 0 && query[0] == '\0');

  assert(http_parse_url("ftp://a.test/", 13, uhost, sizeof(uhost), path, sizeof(path), query, sizeof(query)) == -1);
  assert(http_parse_url("http://u:p@a.test/", 18, uhost, sizeof(uhost), path, sizeof(path), query, sizeof(query)) == -1);
  assert(http_parse_url("http:///", 8, uhost, sizeof(uhost), path, sizeof(path), query, sizeof(query)) == -1);
  assert(http_parse_url("http://a.test:0/", 16, uhost, sizeof(uhost), path, sizeof(path), query, sizeof(query)) == -1);
  assert(http_parse_url("http://a.test/%ZZ", 17, uhost, sizeof(uhost), path, sizeof(path), query, sizeof(query)) == -1);

  char qout[64];
  size_t qpos = 0;
  strcpy(qout, "/base");
  qpos = 5;
  assert(http_append_encoded_query(qout, sizeof(qout), &qpos, NULL));
  assert(http_append_encoded_query(qout, sizeof(qout), &qpos, ""));
  assert(strcmp(qout, "/base") == 0);
  assert(http_append_encoded_query(qout, sizeof(qout), &qpos, "a=1&b=hello%20?c"));
  assert(strcmp(qout, "/base?a=1&b=hello%20?c") == 0);
  assert(!http_append_encoded_query(qout, qpos + 2, &qpos, "x"));

  int rstatus = 0;
  assert(http_parse_redirect_status("301", false, &rstatus) && rstatus == 301);
  assert(http_parse_redirect_status("302", false, &rstatus) && rstatus == 302);
  assert(http_parse_redirect_status("307", false, &rstatus) && rstatus == 307);
  assert(http_parse_redirect_status("308", false, &rstatus) && rstatus == 308);
  assert(!http_parse_redirect_status("410", false, &rstatus));
  assert(http_parse_redirect_status("410", true, &rstatus) && rstatus == 410);
  assert(!http_parse_redirect_status("200", true, &rstatus));
  assert(!http_parse_redirect_status("404", true, &rstatus));

  assert(config_validate_user("nobody"));
  assert(config_validate_user("_www"));
  assert(!config_validate_user(""));
  assert(!config_validate_user("bad user"));
  assert(!config_validate_user(NULL));

  assert(config_validate_search_path("/search"));
  assert(config_validate_search_path("/_search"));
  assert(config_validate_search_path("/api/v1/search.json"));
  assert(config_validate_search_path("/~blog/search-1"));
  assert(!config_validate_search_path(NULL));
  assert(!config_validate_search_path(""));
  assert(!config_validate_search_path("/"));
  assert(!config_validate_search_path("search"));
  assert(!config_validate_search_path("/search/"));
  assert(!config_validate_search_path("//search"));
  assert(!config_validate_search_path("/api//search"));
  assert(!config_validate_search_path("/."));
  assert(!config_validate_search_path("/.."));
  assert(!config_validate_search_path("/api/../search"));
  assert(!config_validate_search_path("/search?q=1"));
  assert(!config_validate_search_path("/search#f"));
  assert(!config_validate_search_path("/my search"));
  assert(!config_validate_search_path("/%20"));
  char long_sp[CONFIG_MAX_SEARCH_PATH_LEN + 3];
  long_sp[0] = '/';
  memset(long_sp + 1, 's', CONFIG_MAX_SEARCH_PATH_LEN);
  long_sp[CONFIG_MAX_SEARCH_PATH_LEN + 1] = '\0';
  assert(!config_validate_search_path(long_sp));

  char tmp_template[] = "/tmp/bzot_fs_XXXXXX";
  char *tmpdir = mkdtemp(tmp_template);
  assert(tmpdir != NULL);
  char fpath[PATH_MAX + 32];
  char epath[PATH_MAX + 32];
  char lpath[PATH_MAX + 32];
  assert((size_t)snprintf(fpath, sizeof(fpath), "%s/data.txt", tmpdir) < sizeof(fpath));
  assert((size_t)snprintf(epath, sizeof(epath), "%s/empty.txt", tmpdir) < sizeof(epath));
  assert((size_t)snprintf(lpath, sizeof(lpath), "%s/link.txt", tmpdir) < sizeof(lpath));

  FILE *f = fopen(fpath, "w");
  assert(f != NULL);
  fputs("hello world", f);
  fclose(f);
  FILE *ef = fopen(epath, "w");
  assert(ef != NULL);
  fclose(ef);
  assert(symlink(fpath, lpath) == 0);

  size_t rlen = 0;
  char *data = fs_read_file(fpath, 1024, false, NULL, &rlen);
  assert(data != NULL && rlen == 11 && strcmp(data, "hello world") == 0);
  free(data);

  assert(fs_read_file(fpath, 4, true, NULL, &rlen) == NULL);
  assert(fs_read_file(epath, 1024, false, NULL, &rlen) == NULL);
  char *empty = fs_read_file(epath, 1024, true, NULL, &rlen);
  assert(empty != NULL && rlen == 0 && empty[0] == '\0');
  free(empty);
  assert(fs_read_file(lpath, 1024, true, NULL, &rlen) == NULL);

  unlink(lpath);
  unlink(epath);
  unlink(fpath);
  rmdir(tmpdir);
}

/* Testing config_normalize_host, domain redirect builder, and [site] INI parsing/validation. */
static void test_vhosts_config_and_http(void) {
  char hbuf[CONFIG_MAX_HOST_LEN + 1];
  assert(config_normalize_host("Example.COM", hbuf, sizeof(hbuf), false) &&
         strcmp(hbuf, "example.com") == 0);
  assert(config_normalize_host("Claudio.Cica.LI:8443", hbuf, sizeof(hbuf), true) &&
         strcmp(hbuf, "claudio.cica.li") == 0);
  assert(config_normalize_host("127.0.0.1:8081", hbuf, sizeof(hbuf), true) &&
         strcmp(hbuf, "127.0.0.1") == 0);
  assert(!config_normalize_host("example.com:8080", hbuf, sizeof(hbuf), false));
  assert(!config_normalize_host("example.com:0", hbuf, sizeof(hbuf), true));
  assert(!config_normalize_host("example.com:", hbuf, sizeof(hbuf), true));
  assert(!config_normalize_host("*.example.com", hbuf, sizeof(hbuf), true));
  assert(!config_normalize_host("a..b.com", hbuf, sizeof(hbuf), true));
  assert(!config_normalize_host("-bad.com", hbuf, sizeof(hbuf), true));
  assert(!config_normalize_host("bad-.com", hbuf, sizeof(hbuf), true));
  assert(!config_normalize_host("bad.com.", hbuf, sizeof(hbuf), true));
  assert(!config_normalize_host("[::1]:8080", hbuf, sizeof(hbuf), true));
  assert(!config_normalize_host("", hbuf, sizeof(hbuf), true));
  assert(http_normalize_host("[::1]:8080", hbuf, sizeof(hbuf), true) &&
         strcmp(hbuf, "[::1]") == 0);
  assert(http_normalize_host("[2001:DB8:0:0::1]:443", hbuf, sizeof(hbuf), true) &&
         strcmp(hbuf, "[2001:db8::1]") == 0);
  assert(http_normalize_host("[0:0::1]", hbuf, sizeof(hbuf), false) &&
         strcmp(hbuf, "[::1]") == 0);
  assert(!http_normalize_host("[::1]:8080", hbuf, sizeof(hbuf), false));
  assert(!http_normalize_host("[::1]x", hbuf, sizeof(hbuf), true));
  assert(!http_normalize_host("::1", hbuf, sizeof(hbuf), true));

  assert(http_is_valid_http_url("https://claudio.cica.li"));
  assert(http_is_valid_http_url("http://localhost:8081/blog"));
  assert(!http_is_valid_http_url("ftp://example.com"));
  assert(!http_is_valid_http_url("https:///bad"));
  assert(!http_is_valid_http_url("/relative"));

  char loc[HTTP_MAX_LOCATION];
  assert(http_build_domain_redirect(
             "https://claudio.cica.li/", "/posts/my post", "a=1&b=2", loc, sizeof(loc)) == 0);
  assert(strcmp(loc, "https://claudio.cica.li/posts/my%20post?a=1&b=2") == 0);
  assert(http_build_domain_redirect("https://claudio.cica.li", "/", "", loc, sizeof(loc)) == 0);
  assert(strcmp(loc, "https://claudio.cica.li/") == 0);
  assert(http_build_domain_redirect(
             "https://claudio.cica.li", "////evil.com/x/", NULL, loc, sizeof(loc)) == 0);
  assert(strcmp(loc, "https://claudio.cica.li/evil.com/x/") == 0);

  const char *good_vhost_ini =
      "[server]\n"
      "port = 443\n"
      "bind = 0.0.0.0\n"
      "tls_cert = shared.pem\n"
      "tls_key = shared.key\n"
      "[site Cica.LI WWW.Cica.LI]\n"
      "redirect = https://claudio.cica.li/\n"
      "redirect_status = 308\n"
      "[site claudio.cica.li]\n"
      "docroot = sites/claudio\n"
      "search = true\n"
      "search_path = /api/search\n"
      "redirects = rules/_redirects\n"
      "auth_file = secrets/htpasswd\n"
      "auth_realm = \"Blog Admin\"\n"
      "precompressed = false\n"
      "tls_cert = certs/claudio.pem\n"
      "tls_key = certs/claudio.key\n"
      "tls_client_ca = certs/ca.pem\n";

  config_doc_t *doc = config_parse(good_vhost_ini, strlen(good_vhost_ini), "/etc/bzot", "v.conf");
  assert(doc != NULL);
  assert(config_site_count(doc) == 2);

  const config_site_t *s0 = config_site_at(doc, 0);
  assert(s0 != NULL);
  assert(s0->host_count == 2);
  assert(strcmp(s0->hosts[0], "cica.li") == 0);
  assert(strcmp(s0->hosts[1], "www.cica.li") == 0);
  assert(strcmp(s0->redirect_url, "https://claudio.cica.li") == 0);
  assert(s0->redirect_status == 308);
  assert(s0->docroot == NULL);

  const config_site_t *s1 = config_site_at(doc, 1);
  assert(s1 != NULL && s1->host_count == 1);
  assert(strcmp(s1->hosts[0], "claudio.cica.li") == 0);
  assert(strcmp(s1->docroot, "/etc/bzot/sites/claudio") == 0);
  assert(s1->enable_search == true);
  assert(s1->search_path_set == true);
  assert(strcmp(s1->search_path, "/api/search") == 0);
  assert(strcmp(s1->redirects_file, "/etc/bzot/rules/_redirects") == 0);
  assert(strcmp(s1->auth_file, "/etc/bzot/secrets/htpasswd") == 0);
  assert(strcmp(s1->auth_realm, "Blog Admin") == 0);
  assert(s1->auth_realm_set == true);
  assert(s1->enable_precompressed == false);
  assert(strcmp(s1->tls_cert, "/etc/bzot/certs/claudio.pem") == 0);
  assert(strcmp(s1->tls_key, "/etc/bzot/certs/claudio.key") == 0);
  assert(strcmp(s1->tls_client_ca, "/etc/bzot/certs/ca.pem") == 0);
  assert(config_site_at(doc, 2) == NULL);
  config_free(doc);

  const char *bad_vhosts[] = {
      /* wildcard host rejected */
      "[server]\n[site *.example.com]\ndocroot = .\n",
      /* missing host name in [site] */
      "[server]\n[site]\ndocroot = .\n",
      /* duplicate host across sites */
      "[server]\n[site a.test]\ndocroot = a\n[site b.test A.TEST]\ndocroot = b\n",
      /* duplicate alias within same site */
      "[server]\n[site a.test a.test]\ndocroot = a\n",
      /* site-scoped keys forbidden in [server] when [site] is defined */
      "[server]\ndocroot = .\n[site a.test]\ndocroot = a\n",
      "[server]\nsearch = true\n[site a.test]\ndocroot = a\n",
      "[server]\nsearch_path = /api/search\n[site a.test]\ndocroot = a\n",
      "[server]\nredirects = r\n[site a.test]\ndocroot = a\n",
      "[server]\nauth_file = h\n[site a.test]\ndocroot = a\n",
      "[server]\nauth_realm = \"R\"\n[site a.test]\ndocroot = a\n",
      "[server]\nprecompressed = false\n[site a.test]\ndocroot = a\n",
      /* neither docroot nor redirect */
      "[server]\n[site a.test]\nsearch = true\n",
      /* both docroot and redirect */
      "[server]\n[site a.test]\ndocroot = a\nredirect = https://b.test\n",
      /* redirect site with docroot/search/auth/precompressed */
      "[server]\n[site a.test]\nredirect = https://b.test\nsearch = true\n",
      "[server]\n[site a.test]\nredirect = https://b.test\nsearch_path = /api/search\n",
      "[server]\n[site a.test]\nredirect = https://b.test\nprecompressed = true\n",
      /* static site with redirect_status */
      "[server]\n[site a.test]\ndocroot = a\nredirect_status = 302\n",
      /* redirect containing query/fragment or invalid status */
      "[server]\n[site a.test]\nredirect = https://b.test/?x=1\n",
      "[server]\n[site a.test]\nredirect = https://b.test\nredirect_status = 200\n",
      /* server-only key in [site] and site-only key in [server] */
      "[server]\n[site a.test]\nport = 8081\ndocroot = a\n",
      "[server]\nredirect = https://b.test\n",
      /* auth_realm without auth_file inside [site] */
      "[server]\n[site a.test]\ndocroot = a\nauth_realm = \"X\"\n",
      /* search_path without search = true inside [site] */
      "[server]\n[site a.test]\ndocroot = a\nsearch_path = /api/search\n",
      /* incomplete per-site TLS pair */
      "[server]\n[site a.test]\ndocroot = a\ntls_cert = c.pem\n",
  };

  int saved_err = dup(STDERR_FILENO);
  int devnull = open("/dev/null", O_WRONLY);
  assert(saved_err >= 0 && devnull >= 0);

  for (size_t i = 0; i < sizeof(bad_vhosts) / sizeof(bad_vhosts[0]); i++) {
    dup2(devnull, STDERR_FILENO);
    config_doc_t *bdoc = config_parse(bad_vhosts[i], strlen(bad_vhosts[i]), "/tmp", "badv.conf");
    dup2(saved_err, STDERR_FILENO);
    assert(bdoc == NULL);
  }

  close(devnull);
  close(saved_err);
}

/* Testing IPv4/IPv6 socket parsing, IP anonymization, endpoint formatting, and IPv6 HTTP hosts. */
static void test_ipv6_net_and_http_helpers(void) {
  struct sockaddr_storage ss;
  socklen_t slen = 0;
  bool dual = false;

  assert(net_parse_sockaddr("127.0.0.1", 8081, &ss, &slen, &dual));
  assert(ss.ss_family == AF_INET && slen == (socklen_t)sizeof(struct sockaddr_in) && !dual);

  assert(net_parse_sockaddr("::1", 8081, &ss, &slen, &dual));
  assert(ss.ss_family == AF_INET6 && slen == (socklen_t)sizeof(struct sockaddr_in6) && !dual);

  assert(net_parse_sockaddr("::", 443, &ss, &slen, &dual));
  assert(ss.ss_family == AF_INET6 && slen == (socklen_t)sizeof(struct sockaddr_in6) && dual);

  assert(!net_parse_sockaddr("[::1]", 8081, &ss, &slen, &dual));
  assert(!net_parse_sockaddr("::1", 70000, &ss, &slen, &dual));

  char ipbuf[INET6_ADDRSTRLEN];
  assert(net_parse_sockaddr("203.0.113.42", 80, &ss, &slen, NULL));
  net_sockaddr_to_ip((const struct sockaddr *)&ss, ipbuf, sizeof(ipbuf));
  assert(strcmp(ipbuf, "203.0.113.42") == 0);

  assert(net_parse_sockaddr("2001:DB8::1", 80, &ss, &slen, NULL));
  net_sockaddr_to_ip((const struct sockaddr *)&ss, ipbuf, sizeof(ipbuf));
  assert(strcmp(ipbuf, "2001:db8::1") == 0);

  assert(net_parse_sockaddr("::ffff:203.0.113.42", 80, &ss, &slen, NULL));
  net_sockaddr_to_ip((const struct sockaddr *)&ss, ipbuf, sizeof(ipbuf));
  assert(strcmp(ipbuf, "203.0.113.42") == 0);

  char anon[INET6_ADDRSTRLEN];
  net_anonymize_ip("203.0.113.42", anon, sizeof(anon));
  assert(strcmp(anon, "203.0.113.0") == 0);
  net_anonymize_ip("::ffff:203.0.113.42", anon, sizeof(anon));
  assert(strcmp(anon, "203.0.113.0") == 0);
  net_anonymize_ip("2001:db8:abcd:1234:5678::1", anon, sizeof(anon));
  assert(strcmp(anon, "2001:db8:abcd::") == 0);
  net_anonymize_ip("::1", anon, sizeof(anon));
  assert(strcmp(anon, "::") == 0);
  net_anonymize_ip("invalid", anon, sizeof(anon));
  assert(strcmp(anon, "-") == 0);

  char ep[INET6_ADDRSTRLEN + 16];
  net_format_endpoint("127.0.0.1", 8081, ep, sizeof(ep));
  assert(strcmp(ep, "127.0.0.1:8081") == 0);
  net_format_endpoint("::", 8081, ep, sizeof(ep));
  assert(strcmp(ep, "[::]:8081") == 0);

  char uh[HTTP_MAX_HOST_NAME + 1];
  char up[HTTP_MAX_PATH];
  char uq[HTTP_MAX_PATH];
  assert(http_parse_url("http://[2001:DB8::1]:8080/a%20b?x=1",
                        strlen("http://[2001:DB8::1]:8080/a%20b?x=1"),
                        uh,
                        sizeof(uh),
                        up,
                        sizeof(up),
                        uq,
                        sizeof(uq)) == 0);
  assert(strcmp(uh, "[2001:db8::1]") == 0);
  assert(strcmp(up, "/a b") == 0);
  assert(strcmp(uq, "x=1") == 0);

  http_request_t req;
  assert(http_parse_request("GET http://[::1]:8080/hello HTTP/1.1\r\n"
                            "Host: [0:0::1]:8080\r\n\r\n",
                            &req) == 0);
  assert(strcmp(req.path, "/hello") == 0);

  const char *v6_conf = "[server]\nbind = ::\nport = 8081\n";
  config_doc_t *doc = config_parse(v6_conf, strlen(v6_conf), "/tmp", "v6.conf");
  assert(doc != NULL);
  bzot_config_t cfg = BZOT_DEFAULT_CONFIG;
  config_apply(doc, &cfg, NULL);
  assert(strcmp(cfg.bind_addr, "::") == 0);
  config_free(doc);
}

int main(void) {
  signal(SIGPIPE, SIG_IGN);

  test_write_all_basic();
  test_write_all_large();
  test_write_all_closed_peer();
  test_set_timeouts();
  test_url_decode();
  test_http_query_param();
  test_http_send_search_json();
  test_parse_request();
  test_build_location();
  test_mime_type();
  test_http_date();
  test_resolve_path();
  test_bcrypt_vectors();
  test_base64_decode();
  test_auth_validation();
  test_auth_htpasswd_and_verify();
  test_secure_zero();
  test_search_normalize();
  test_search_extract_html();
  test_search_extract_broken_html();
  test_search_extract_scoping_and_nosnippet();
  test_search_index_and_query();
  test_search_hardening();
  test_redirects_parse_and_match();
  test_redirects_parse_rejects_invalid();
  test_http_send_redirect_and_gone();
  test_etag_and_if_none_match();
  test_accept_encoding();
  test_http_parse_range();
  test_config_parse_and_load();
  test_config_parse_rejects_invalid();
  test_dry_helpers();
  test_vhosts_config_and_http();
  test_ipv6_net_and_http_helpers();

  puts("All C unit tests passed.");
  return 0;
}
