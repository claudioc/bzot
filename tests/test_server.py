# Bzot - Built with Zero Overhead & Tracking
# tests/test_server.py: End-to-end TCP/HTTP integration tests for the bzot binary.
#
# Copyright (C) 2018-2026, Claudio Cicali <claudio.cicali@gmail.com>
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>.

import base64
import concurrent.futures
import gzip
import json
import os
import shutil
import signal
import socket
import ssl
import stat
import subprocess
import tempfile
import time
import unittest


REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BZOT_BIN = os.path.join(REPO_ROOT, "bzot")
HOST = "127.0.0.1"


# Queries bzot -v to determine whether this binary was built with TLS=1.
def bzot_has_tls() -> bool:
    res = subprocess.run([BZOT_BIN, "-v"], capture_output=True, text=True, timeout=2)
    return "+tls" in res.stdout


# Finds an unused local TCP port for the test server instance.
def find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind((HOST, 0))
        return s.getsockname()[1]


# Reads from a socket until the peer closes the connection and returns all bytes.
def recv_all(sock: socket.socket) -> bytes:
    chunks = []
    while True:
        data = sock.recv(4096)
        if not data:
            break
        chunks.append(data)
    return b"".join(chunks)


# Splits a raw HTTP response into (status_line, headers_dict_lowercased, body).
def parse_response(raw: bytes) -> tuple[str, dict[str, str], bytes]:
    head, _, body = raw.partition(b"\r\n\r\n")
    lines = head.decode("iso-8859-1").split("\r\n")
    status_line = lines[0]
    headers = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    return status_line, headers, body


class BzotIntegrationTest(unittest.TestCase):
    # Creates a temporary document root, starts bzot, and waits until it accepts connections.
    @classmethod
    def setUpClass(cls) -> None:
        cls.tmpdir = tempfile.TemporaryDirectory()
        cls.docroot = cls.tmpdir.name
        cls.port = find_free_port()

        with open(os.path.join(cls.docroot, "index.html"), "wb") as f:
            f.write(b"<h1>Hello from bzot blog!</h1>\n")
        with open(os.path.join(cls.docroot, "style.css"), "wb") as f:
            f.write(b"body { color: #111; }\n")

        os.makedirs(os.path.join(cls.docroot, "posts"))
        with open(os.path.join(cls.docroot, "posts", "index.html"), "wb") as f:
            f.write(b"<h1>Posts</h1>\n")

        cls.large_payload = bytes(i % 256 for i in range(100 * 1024))
        with open(os.path.join(cls.docroot, "large.bin"), "wb") as f:
            f.write(cls.large_payload)

        cls.unreadable_path = os.path.join(cls.docroot, "secret.txt")
        with open(cls.unreadable_path, "wb") as f:
            f.write(b"top secret")
        os.chmod(cls.unreadable_path, 0)

        # Hidden files that must never be served
        with open(os.path.join(cls.docroot, ".env"), "wb") as f:
            f.write(b"SECRET=1\n")
        os.makedirs(os.path.join(cls.docroot, ".git"))
        with open(os.path.join(cls.docroot, ".git", "config"), "wb") as f:
            f.write(b"[core]\n")
        os.makedirs(os.path.join(cls.docroot, ".well-known"))
        with open(os.path.join(cls.docroot, ".well-known", "security.txt"), "wb") as f:
            f.write(b"Contact: mailto:security@example.com\n")

        os.makedirs(os.path.join(cls.docroot, "my dir"))
        with open(os.path.join(cls.docroot, "my dir", "index.html"), "wb") as f:
            f.write(b"<h1>Spaced</h1>\n")

        cls.proc = subprocess.Popen(
            [BZOT_BIN, "-p", str(cls.port), "-b", HOST, "-d", cls.docroot],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            if cls.proc.poll() is not None:
                out, err = cls.proc.communicate()
                raise RuntimeError(f"bzot exited early ({cls.proc.returncode}): {out} {err}")
            try:
                with socket.create_connection((HOST, cls.port), timeout=0.2):
                    return
            except ConnectionRefusedError:
                time.sleep(0.05)
        cls.proc.kill()
        raise RuntimeError("Timed out waiting for bzot to listen")

    # Testing whether bzot shuts down cleanly (exit code 0) upon receiving SIGTERM.
    @classmethod
    def tearDownClass(cls) -> None:
        cls.proc.send_signal(signal.SIGTERM)
        out, err = cls.proc.communicate(timeout=3)
        os.chmod(cls.unreadable_path, 0o644)
        cls.tmpdir.cleanup()
        if cls.proc.returncode != 0:
            raise AssertionError(
                f"Expected clean shutdown (exit 0), got {cls.proc.returncode}: {out} {err}"
            )

    def send_raw(self, payload: bytes) -> bytes:
        with socket.create_connection((HOST, self.port), timeout=2) as sock:
            sock.sendall(payload)
            return recv_all(sock)

    # Testing whether GET / serves index.html with proper HTML MIME type and caching headers.
    def test_get_root_index(self) -> None:
        status, headers, body = parse_response(
            self.send_raw(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
        )
        self.assertEqual(status, "HTTP/1.1 200 OK")
        self.assertEqual(headers["server"], "bzot/1.2.0")
        self.assertEqual(headers["content-type"], "text/html; charset=utf-8")
        self.assertEqual(headers["content-length"], str(len(body)))
        self.assertEqual(headers["connection"], "close")
        self.assertIn("last-modified", headers)
        self.assertIn("cache-control", headers)
        self.assertEqual(body, b"<h1>Hello from bzot blog!</h1>\n")

    # Testing whether static assets receive the expected MIME type and query strings are ignored.
    def test_get_css_with_query_string(self) -> None:
        status, headers, body = parse_response(
            self.send_raw(b"GET /style.css?v=123 HTTP/1.1\r\nHost: localhost\r\n\r\n")
        )
        self.assertEqual(status, "HTTP/1.1 200 OK")
        self.assertEqual(headers["content-type"], "text/css; charset=utf-8")
        self.assertEqual(body, b"body { color: #111; }\n")

    # Testing whether large files are streamed completely and accurately across multiple chunks.
    def test_large_file_streaming(self) -> None:
        status, headers, body = parse_response(
            self.send_raw(b"GET /large.bin HTTP/1.1\r\nHost: localhost\r\n\r\n")
        )
        self.assertEqual(status, "HTTP/1.1 200 OK")
        self.assertEqual(headers["content-type"], "application/octet-stream")
        self.assertEqual(headers["content-length"], str(len(self.large_payload)))
        self.assertEqual(body, self.large_payload)

    # Testing whether HEAD returns 200 OK with Content-Length and an empty response body.
    def test_head_request_has_no_body(self) -> None:
        status, headers, body = parse_response(
            self.send_raw(b"HEAD /index.html HTTP/1.1\r\nHost: localhost\r\n\r\n")
        )
        self.assertEqual(status, "HTTP/1.1 200 OK")
        self.assertEqual(headers["content-length"], str(len(b"<h1>Hello from bzot blog!</h1>\n")))
        self.assertEqual(body, b"")

    # Testing whether requesting a directory without a trailing slash returns 301 to /dir/.
    def test_directory_redirect_and_index(self) -> None:
        status, headers, body = parse_response(
            self.send_raw(b"GET /posts HTTP/1.1\r\nHost: localhost\r\n\r\n")
        )
        self.assertEqual(status, "HTTP/1.1 301 Moved Permanently")
        self.assertEqual(headers["location"], "/posts/")
        self.assertEqual(body, b"")

        status2, _, body2 = parse_response(
            self.send_raw(b"GET /posts/ HTTP/1.1\r\nHost: localhost\r\n\r\n")
        )
        self.assertEqual(status2, "HTTP/1.1 200 OK")
        self.assertEqual(body2, b"<h1>Posts</h1>\n")

    # Testing whether If-Modified-Since matching Last-Modified returns 304 Not Modified.
    def test_if_modified_since_returns_304(self) -> None:
        _, headers, _ = parse_response(
            self.send_raw(b"GET /index.html HTTP/1.1\r\nHost: localhost\r\n\r\n")
        )
        last_mod = headers["last-modified"].encode("ascii")
        status, _, body = parse_response(
            self.send_raw(
                b"GET /index.html HTTP/1.1\r\n"
                b"Host: localhost\r\n"
                b"If-Modified-Since: " + last_mod + b"\r\n\r\n"
            )
        )
        self.assertEqual(status, "HTTP/1.1 304 Not Modified")
        self.assertEqual(body, b"")

    # Testing whether malformed requests, null bytes, and bad percent-encoding return 400 Bad Request.
    def test_bad_requests_return_400(self) -> None:
        for req in [
            b"BADREQUEST\r\n\r\n",
            b"GET /bad%00path HTTP/1.1\r\nHost: localhost\r\n\r\n",
            b"GET /bad%ZZpath HTTP/1.1\r\nHost: localhost\r\n\r\n",
            b"GET no-leading-slash HTTP/1.1\r\nHost: localhost\r\n\r\n",
        ]:
            status, _, _ = parse_response(self.send_raw(req))
            self.assertEqual(status, "HTTP/1.1 400 Bad Request")

    # Testing whether path traversal attempts and unreadable files return 403 Forbidden.
    def test_forbidden_paths_return_403(self) -> None:
        for path in [b"/../../etc/passwd", b"/../does-not-exist"]:
            status, _, _ = parse_response(
                self.send_raw(b"GET " + path + b" HTTP/1.1\r\nHost: localhost\r\n\r\n")
            )
            self.assertEqual(status, "HTTP/1.1 403 Forbidden")

        if os.geteuid() != 0:
            status, _, _ = parse_response(
                self.send_raw(b"GET /secret.txt HTTP/1.1\r\nHost: localhost\r\n\r\n")
            )
            self.assertEqual(status, "HTTP/1.1 403 Forbidden")

    # Testing whether missing files return 404 Not Found and serve custom 404.html when present.
    def test_not_found_default_and_custom_404(self) -> None:
        status, headers, _ = parse_response(
            self.send_raw(b"GET /does-not-exist HTTP/1.1\r\nHost: localhost\r\n\r\n")
        )
        self.assertEqual(status, "HTTP/1.1 404 Not Found")
        self.assertEqual(headers["content-type"], "text/plain; charset=utf-8")

        custom_404 = os.path.join(self.docroot, "404.html")
        try:
            with open(custom_404, "wb") as f:
                f.write(b"<h1>Custom 404</h1>\n")
            status2, headers2, body2 = parse_response(
                self.send_raw(b"GET /does-not-exist HTTP/1.1\r\nHost: localhost\r\n\r\n")
            )
            self.assertEqual(status2, "HTTP/1.1 404 Not Found")
            self.assertEqual(headers2["content-type"], "text/html; charset=utf-8")
            self.assertEqual(body2, b"<h1>Custom 404</h1>\n")
        finally:
            if os.path.exists(custom_404):
                os.unlink(custom_404)

    # Testing whether unsupported HTTP methods return 405 Method Not Allowed with Allow header.
    def test_unsupported_methods_return_405(self) -> None:
        for method in [b"POST", b"DELETE", b"PUT"]:
            status, headers, _ = parse_response(
                self.send_raw(method + b" /index.html HTTP/1.1\r\nHost: localhost\r\n\r\n")
            )
            self.assertEqual(status, "HTTP/1.1 405 Method Not Allowed")
            self.assertEqual(headers["allow"], "GET, HEAD")

    # Testing whether a request split across multiple TCP segments is reassembled until CRLFCRLF.
    def test_split_request_headers(self) -> None:
        with socket.create_connection((HOST, self.port), timeout=2) as sock:
            sock.sendall(b"GET / HTTP/1.1\r\n")
            time.sleep(0.05)
            sock.sendall(b"Host: localhost\r\n")
            time.sleep(0.05)
            sock.sendall(b"\r\n")
            status, _, _ = parse_response(recv_all(sock))

        self.assertEqual(status, "HTTP/1.1 200 OK")

    # Testing whether request headers exceeding MAX_REQUEST_SIZE are rejected cleanly with 431.
    def test_oversized_headers_return_431(self) -> None:
        big_request = b"GET / HTTP/1.1\r\nX-Big: " + (b"A" * 9000) + b"\r\n\r\n"
        status, _, _ = parse_response(self.send_raw(big_request))
        self.assertEqual(status, "HTTP/1.1 431 Request Header Fields Too Large")

    # Testing whether a client disconnecting mid-request leaves the server healthy for subsequent requests.
    def test_early_disconnect_does_not_crash_server(self) -> None:
        with socket.create_connection((HOST, self.port), timeout=2) as sock:
            sock.sendall(b"GET / HTTP/1.1\r\n")
        self.test_get_root_index()

    # Testing whether multiple concurrent connections are all served with 200 OK.
    def test_concurrent_requests(self) -> None:
        def fetch(_: int) -> str:
            status, _, _ = parse_response(
                self.send_raw(b"GET /index.html HTTP/1.1\r\nHost: localhost\r\n\r\n")
            )
            return status

        with concurrent.futures.ThreadPoolExecutor(max_workers=10) as pool:
            results = list(pool.map(fetch, range(10)))

        for status in results:
            self.assertEqual(status, "HTTP/1.1 200 OK")

    # Testing whether -s rejects values that could inject headers (CR/LF) or are too long.
    def test_server_header_rejects_unsafe_values(self) -> None:
        for bad in ["evil\r\nSet-Cookie: x=1", "A" * 200]:
            res = subprocess.run(
                [BZOT_BIN, "-p", str(find_free_port()), "-d", self.docroot, "-s", bad],
                capture_output=True,
                text=True,
                timeout=2,
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("Invalid server_id", res.stderr)

    # Testing whether every kind of response carries anti-framing and nosniff headers.
    def test_security_headers_on_all_responses(self) -> None:
        _, headers, _ = parse_response(
            self.send_raw(b"GET /index.html HTTP/1.1\r\nHost: localhost\r\n\r\n")
        )
        last_mod = headers["last-modified"].encode("ascii")
        requests = {
            "200": b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n",
            "301": b"GET /posts HTTP/1.1\r\nHost: localhost\r\n\r\n",
            "304": b"GET /index.html HTTP/1.1\r\nHost: localhost\r\n"
                   b"If-Modified-Since: " + last_mod + b"\r\n\r\n",
            "400": b"GET /bad%ZZ HTTP/1.1\r\nHost: localhost\r\n\r\n",
            "404": b"GET /nope HTTP/1.1\r\nHost: localhost\r\n\r\n",
            "405": b"POST / HTTP/1.1\r\nHost: localhost\r\n\r\n",
        }
        for code, req in requests.items():
            with self.subTest(code=code):
                status, headers, _ = parse_response(self.send_raw(req))
                self.assertIn(f" {code} ", status)
                self.assertIn("date", headers)
                self.assertTrue(headers["date"].endswith(" GMT"))
                self.assertEqual(headers.get("x-frame-options"), "DENY")
                self.assertEqual(headers.get("content-security-policy"), "frame-ancestors 'none'")
                self.assertEqual(headers.get("x-content-type-options"), "nosniff")
                self.assertEqual(headers.get("referrer-policy"), "strict-origin-when-cross-origin")
                self.assertEqual(headers.get("permissions-policy"), "browsing-topics=()")

    # Testing HTTP/1.1 Host requirement, HTTP/1.0 fallback, and absolute-form targets.
    def test_host_header_and_absolute_form(self) -> None:
        status, _, _ = parse_response(self.send_raw(b"GET / HTTP/1.1\r\n\r\n"))
        self.assertEqual(status, "HTTP/1.1 400 Bad Request")

        status, _, _ = parse_response(
            self.send_raw(b"GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n")
        )
        self.assertEqual(status, "HTTP/1.1 400 Bad Request")

        status, _, body = parse_response(self.send_raw(b"GET / HTTP/1.0\r\n\r\n"))
        self.assertEqual(status, "HTTP/1.1 200 OK")
        self.assertIn(b"Hello from bzot", body)

        status, _, body = parse_response(
            self.send_raw(b"GET http://localhost/index.html HTTP/1.1\r\nHost: localhost\r\n\r\n")
        )
        self.assertEqual(status, "HTTP/1.1 200 OK")
        self.assertIn(b"Hello from bzot", body)

        # Mismatched absolute-form authority vs. Host, space-before-colon, and embedded NUL fail fast
        for bad_req in [
            b"GET http://evil.example/index.html HTTP/1.1\r\nHost: localhost\r\n\r\n",
            b"GET http://user@localhost/index.html HTTP/1.1\r\nHost: localhost\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost : evil.example\r\nHost: localhost\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: localhost\r\nX-Null: a\x00b\r\n\r\n",
        ]:
            with self.subTest(bad_req=bad_req):
                t0 = time.monotonic()
                st_bad, _, _ = parse_response(self.send_raw(bad_req))
                self.assertEqual(st_bad, "HTTP/1.1 400 Bad Request")
                self.assertLess(time.monotonic() - t0, 2.0)

    # Testing CRLF header injection, bare LF smuggling, extra spaces, ANSI log escapes, and -R realm injection.
    def test_header_injection_and_parser_hardening(self) -> None:
        for bad_req in [
            b"GET /posts%0d%0aSet-Cookie:%20x=1 HTTP/1.1\r\nHost: localhost\r\n\r\n",
            b"GET /index.html%0aX-Injected:%201 HTTP/1.1\r\nHost: localhost\r\n\r\n",
            b"GET /ansi%1b[31m HTTP/1.1\r\nHost: localhost\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: localhost\nX-Smuggled: 1\r\n\r\n",
            b"GET /  HTTP/1.1\r\nHost: localhost\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: evil.com\x7f\r\n\r\n",
        ]:
            with self.subTest(bad_req=bad_req):
                st, hdrs, _ = parse_response(self.send_raw(bad_req))
                self.assertEqual(st, "HTTP/1.1 400 Bad Request")
                self.assertNotIn("set-cookie", hdrs)
                self.assertNotIn("x-injected", hdrs)

        # Directory redirect with percent-encoded CRLF in query preserves %0d%0a safely without splitting headers
        st, hdrs, _ = parse_response(
            self.send_raw(b"GET /posts?a=1%0d%0aSet-Cookie:%20x=1 HTTP/1.1\r\nHost: localhost\r\n\r\n")
        )
        self.assertEqual(st, "HTTP/1.1 301 Moved Permanently")
        self.assertEqual(hdrs.get("location"), "/posts/?a=1%0d%0aSet-Cookie:%20x=1")
        self.assertNotIn("set-cookie", hdrs)

        # CLI -R rejects CRLF header injection attempts in WWW-Authenticate realm
        with tempfile.TemporaryDirectory() as tmp:
            htpath = os.path.join(tmp, "htpasswd")
            with open(htpath, "w", encoding="utf-8") as f:
                f.write("alice:$2y$04$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234\n")
            res = subprocess.run(
                [BZOT_BIN, "-p", str(find_free_port()), "-d", self.docroot,
                 "-A", htpath, "-R", "Bad\r\nSet-Cookie: x=1"],
                capture_output=True,
                text=True,
                timeout=2,
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("realm", res.stderr.lower())

    # Testing whether -a without TLS flags fails fast.
    def test_client_ca_without_tls_fails(self) -> None:
        res = subprocess.run(
            [BZOT_BIN, "-a", "/nonexistent.pem"], capture_output=True, text=True, timeout=2
        )
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("-a", res.stderr)

    # Testing whether dotfiles/dot-directories are hidden (404) while /.well-known/ is served.
    def test_dotfiles_are_hidden(self) -> None:
        for path in [b"/.env", b"/.git/config", b"/.git/", b"/.git", b"/posts/../.env", b"/%2Eenv"]:
            with self.subTest(path=path):
                status, _, body = parse_response(
                    self.send_raw(b"GET " + path + b" HTTP/1.1\r\nHost: localhost\r\n\r\n")
                )
                self.assertEqual(status, "HTTP/1.1 404 Not Found")
                self.assertNotIn(b"SECRET", body)
                self.assertNotIn(b"[core]", body)

        status, _, body = parse_response(
            self.send_raw(b"GET /.well-known/security.txt HTTP/1.1\r\nHost: localhost\r\n\r\n")
        )
        self.assertEqual(status, "HTTP/1.1 200 OK")
        self.assertIn(b"Contact:", body)

    # Testing whether directory redirects cannot become protocol-relative and are properly encoded.
    def test_redirect_location_is_safe(self) -> None:
        cases = [
            (b"//posts", "/posts/"),
            (b"///posts", "/posts/"),
            (b"/posts?page=2&q=a%20b", "/posts/?page=2&q=a%20b"),
            (b"/my%20dir", "/my%20dir/"),
        ]
        for target, expected in cases:
            with self.subTest(target=target):
                status, headers, _ = parse_response(
                    self.send_raw(b"GET " + target + b" HTTP/1.1\r\nHost: localhost\r\n\r\n")
                )
                self.assertEqual(status, "HTTP/1.1 301 Moved Permanently")
                self.assertEqual(headers["location"], expected)

    # Testing whether a slowloris client trickling header bytes is cut off by the request deadline.
    def test_slow_client_is_disconnected(self) -> None:
        start = time.monotonic()
        closed_at = None
        with socket.create_connection((HOST, self.port), timeout=1) as sock:
            sock.sendall(b"GET / HTTP/1.1\r\n")
            while time.monotonic() - start < 20:
                try:
                    sock.sendall(b"X")  # never completes the headers
                    data = sock.recv(4096)
                    if data == b"":
                        closed_at = time.monotonic()
                        break
                except socket.timeout:
                    continue
                except (BrokenPipeError, ConnectionResetError):
                    closed_at = time.monotonic()
                    break
        self.assertIsNotNone(closed_at, "slow client was never disconnected")
        elapsed = closed_at - start
        # REQUEST_DEADLINE_SEC is 10: well before the 8 KiB limit would be reached
        self.assertGreaterEqual(elapsed, 8)
        self.assertLess(elapsed, 14)
        # Server is still healthy afterwards
        self.test_get_root_index()

    # Testing whether -v prints the version string (with +tls when compiled in) and exits 0.
    def test_version_flag(self) -> None:
        res = subprocess.run([BZOT_BIN, "-v"], capture_output=True, text=True, timeout=2)
        self.assertEqual(res.returncode, 0)
        expected = "bzot 1.2.0 (+tls)" if bzot_has_tls() else "bzot 1.2.0"
        self.assertEqual(res.stdout.strip(), expected)

    # Testing whether invalid Basic Auth CLI combinations fail fast with clear errors.
    def test_auth_cli_validation(self) -> None:
        res = subprocess.run(
            [BZOT_BIN, "-R", "Private"], capture_output=True, text=True, timeout=2
        )
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("-A", res.stderr)

        with tempfile.NamedTemporaryFile("w") as f:
            for bad_realm in ['bad"realm', "bad\\realm", "bad\r\nrealm"]:
                res = subprocess.run(
                    [BZOT_BIN, "-d", self.docroot, "-A", f.name, "-R", bad_realm],
                    capture_output=True,
                    text=True,
                    timeout=2,
                )
                self.assertNotEqual(res.returncode, 0)
                self.assertIn("Invalid realm", res.stderr)

        res = subprocess.run(
            [BZOT_BIN, "-d", self.docroot, "-A", "/nonexistent/bzot_htpasswd"],
            capture_output=True,
            text=True,
            timeout=2,
        )
        self.assertNotEqual(res.returncode, 0)

        res = subprocess.run(
            [BZOT_BIN, "-P", "bad:user"], input="pw\n", capture_output=True, text=True, timeout=2
        )
        self.assertNotEqual(res.returncode, 0)

        res = subprocess.run(
            [BZOT_BIN, "-P", "alice"], input="\n", capture_output=True, text=True, timeout=2
        )
        self.assertNotEqual(res.returncode, 0)

    # Testing whether passing -c without -k fails fast with a non-zero exit code.
    def test_tls_missing_key_fails(self) -> None:
        res = subprocess.run(
            [BZOT_BIN, "-c", "/nonexistent.pem"], capture_output=True, text=True, timeout=2
        )
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("-k", res.stderr)

    # Testing whether passing -c and -k to a TLS=0 build reports that TLS is not compiled in.
    def test_tls_disabled_build_rejects_cert_flags(self) -> None:
        if bzot_has_tls():
            self.skipTest("Binary built with TLS=1")
        res = subprocess.run(
            [BZOT_BIN, "-c", "/a.pem", "-k", "/b.key"],
            capture_output=True,
            text=True,
            timeout=2,
        )
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("TLS support is not compiled in", res.stderr)

    # Testing whether -s spoofs the Server header or omits it when given an empty string.
    def test_server_header_override_and_disable(self) -> None:
        for flag_val, expected in [("Apache/1.3.37", "Apache/1.3.37"), ("", None)]:
            port = find_free_port()
            proc = subprocess.Popen(
                [BZOT_BIN, "-p", str(port), "-b", HOST, "-d", self.docroot, "-s", flag_val],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                deadline = time.monotonic() + 3.0
                while time.monotonic() < deadline:
                    try:
                        with socket.create_connection((HOST, port), timeout=0.2) as sock:
                            sock.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
                            status, headers, _ = parse_response(recv_all(sock))
                            break
                    except ConnectionRefusedError:
                        time.sleep(0.05)
                else:
                    self.fail("Timed out waiting for bzot instance")

                self.assertEqual(status, "HTTP/1.1 200 OK")
                if expected is None:
                    self.assertNotIn("server", headers)
                else:
                    self.assertEqual(headers.get("server"), expected)
            finally:
                proc.send_signal(signal.SIGTERM)
                proc.communicate(timeout=3)


@unittest.skipUnless(bzot_has_tls(), "bzot built without TLS support (TLS=0)")
class BzotTlsIntegrationTest(unittest.TestCase):
    # Generates a temporary self-signed cert/key and starts bzot in HTTPS mode.
    @classmethod
    def setUpClass(cls) -> None:
        cls.tmpdir = tempfile.TemporaryDirectory()
        cls.docroot = os.path.join(cls.tmpdir.name, "www")
        os.makedirs(cls.docroot)
        with open(os.path.join(cls.docroot, "index.html"), "wb") as f:
            f.write(b"<h1>Hello over HTTPS!</h1>\n")

        cls.cert_path = os.path.join(cls.docroot, "cert.pem")
        cls.key_path = os.path.join(cls.docroot, "key.pem")
        subprocess.run(
            [
                "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                "-keyout", cls.key_path,
                "-out", cls.cert_path,
                "-days", "1",
                "-subj", "/CN=localhost",
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

        cls.port = find_free_port()
        cls.ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        cls.ssl_ctx.check_hostname = False
        cls.ssl_ctx.verify_mode = ssl.CERT_NONE

        cls.proc = subprocess.Popen(
            [
                BZOT_BIN,
                "-p", str(cls.port),
                "-b", HOST,
                "-d", cls.docroot,
                "-c", cls.cert_path,
                "-k", cls.key_path,
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            if cls.proc.poll() is not None:
                out, err = cls.proc.communicate()
                raise RuntimeError(f"bzot TLS exited early ({cls.proc.returncode}): {out} {err}")
            try:
                with socket.create_connection((HOST, cls.port), timeout=0.3) as raw_sock:
                    with cls.ssl_ctx.wrap_socket(raw_sock, server_hostname="localhost"):
                        return
            except (ConnectionRefusedError, OSError):
                time.sleep(0.05)
        cls.proc.kill()
        raise RuntimeError("Timed out waiting for bzot TLS to listen")

    # Testing whether bzot in HTTPS mode shuts down cleanly (exit code 0) on SIGTERM.
    @classmethod
    def tearDownClass(cls) -> None:
        cls.proc.send_signal(signal.SIGTERM)
        try:
            out, err = cls.proc.communicate(timeout=3)
        except subprocess.TimeoutExpired:
            cls.proc.kill()
            cls.proc.communicate()
            cls.tmpdir.cleanup()
            raise
        cls.tmpdir.cleanup()
        if cls.proc.returncode != 0:
            raise AssertionError(
                f"Expected clean TLS shutdown (exit 0), got {cls.proc.returncode}: {out} {err}"
            )

    def send_tls(self, payload: bytes) -> bytes:
        with socket.create_connection((HOST, self.port), timeout=2) as raw_sock:
            with self.ssl_ctx.wrap_socket(raw_sock, server_hostname="localhost") as sock:
                sock.sendall(payload)
                return recv_all(sock)

    # Testing whether HTTPS GET / returns 200 OK with expected Server header and HTML body.
    def test_https_get_root(self) -> None:
        status, headers, body = parse_response(
            self.send_tls(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
        )
        self.assertEqual(status, "HTTP/1.1 200 OK")
        self.assertEqual(headers["server"], "bzot/1.2.0")
        self.assertEqual(headers["content-type"], "text/html; charset=utf-8")
        self.assertEqual(body, b"<h1>Hello over HTTPS!</h1>\n")

    # Testing whether HTTPS HEAD returns 200 OK with Content-Length and empty body.
    def test_https_head(self) -> None:
        status, headers, body = parse_response(
            self.send_tls(b"HEAD /index.html HTTP/1.1\r\nHost: localhost\r\n\r\n")
        )
        self.assertEqual(status, "HTTP/1.1 200 OK")
        self.assertEqual(headers["content-length"], str(len(b"<h1>Hello over HTTPS!</h1>\n")))
        self.assertEqual(body, b"")

    # Testing whether HTTPS returns 404 Not Found for missing files and configured cert/key files.
    def test_https_not_found(self) -> None:
        for path in [b"/nope", b"/key.pem", b"/cert.pem"]:
            with self.subTest(path=path):
                status, _, _ = parse_response(
                    self.send_tls(b"GET " + path + b" HTTP/1.1\r\nHost: localhost\r\n\r\n")
                )
                self.assertEqual(status, "HTTP/1.1 404 Not Found")

    # Testing whether HTTPS honors If-Modified-Since with 304 Not Modified.
    def test_https_if_modified_since_304(self) -> None:
        _, headers, _ = parse_response(
            self.send_tls(b"GET /index.html HTTP/1.1\r\nHost: localhost\r\n\r\n")
        )
        last_mod = headers["last-modified"].encode("ascii")
        status, _, body = parse_response(
            self.send_tls(
                b"GET /index.html HTTP/1.1\r\n"
                b"Host: localhost\r\n"
                b"If-Modified-Since: " + last_mod + b"\r\n\r\n"
            )
        )
        self.assertEqual(status, "HTTP/1.1 304 Not Modified")
        self.assertEqual(body, b"")

    # Testing whether HTTPS rejects oversized headers with 431 Request Header Fields Too Large.
    def test_https_oversized_headers_431(self) -> None:
        big_req = b"GET / HTTP/1.1\r\nX-Big: " + (b"A" * 9000) + b"\r\n\r\n"
        status, _, _ = parse_response(self.send_tls(big_req))
        self.assertEqual(status, "HTTP/1.1 431 Request Header Fields Too Large")

    # Testing whether a client that never completes the TLS handshake is cut off by the deadline.
    def test_https_stalled_handshake_is_disconnected(self) -> None:
        start = time.monotonic()
        with socket.create_connection((HOST, self.port), timeout=20) as sock:
            sock.sendall(b"\x16\x03\x01")  # start of a TLS record, then stall
            try:
                data = sock.recv(4096)
            except ConnectionResetError:
                data = b""
        elapsed = time.monotonic() - start
        self.assertEqual(data, b"")
        self.assertLess(elapsed, 14)

    # Testing whether HTTPS responses also carry the anti-framing headers.
    def test_https_security_headers(self) -> None:
        _, headers, _ = parse_response(
            self.send_tls(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
        )
        self.assertIn("date", headers)
        self.assertEqual(headers.get("x-frame-options"), "DENY")
        self.assertEqual(headers.get("content-security-policy"), "frame-ancestors 'none'")
        self.assertEqual(headers.get("referrer-policy"), "strict-origin-when-cross-origin")
        self.assertEqual(headers.get("permissions-policy"), "browsing-topics=()")

    # Testing whether -a enforces mutual TLS (rejects clients without a cert signed by the CA).
    def test_https_mutual_tls_client_ca(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ca_key = os.path.join(tmp, "ca.key")
            ca_cert = os.path.join(tmp, "ca.pem")
            cli_key = os.path.join(tmp, "client.key")
            cli_csr = os.path.join(tmp, "client.csr")
            cli_cert = os.path.join(tmp, "client.pem")
            for cmd in [
                ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                 "-keyout", ca_key, "-out", ca_cert, "-days", "1", "-subj", "/CN=TestCA"],
                ["openssl", "req", "-newkey", "rsa:2048", "-nodes",
                 "-keyout", cli_key, "-out", cli_csr, "-subj", "/CN=TestClient"],
                ["openssl", "x509", "-req", "-in", cli_csr, "-CA", ca_cert, "-CAkey", ca_key,
                 "-CAcreateserial", "-out", cli_cert, "-days", "1"],
            ]:
                subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

            port = find_free_port()
            proc = subprocess.Popen(
                [
                    BZOT_BIN, "-p", str(port), "-b", HOST, "-d", self.docroot,
                    "-c", self.cert_path, "-k", self.key_path, "-a", ca_cert,
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                client_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                client_ctx.check_hostname = False
                client_ctx.verify_mode = ssl.CERT_NONE
                client_ctx.load_cert_chain(certfile=cli_cert, keyfile=cli_key)

                # Wait until server is ready and accepts an authenticated client
                deadline = time.monotonic() + 3.0
                while time.monotonic() < deadline:
                    try:
                        with socket.create_connection((HOST, port), timeout=0.5) as raw:
                            with client_ctx.wrap_socket(raw, server_hostname="localhost") as s:
                                s.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
                                status, _, body = parse_response(recv_all(s))
                                break
                    except (ConnectionRefusedError, OSError):
                        time.sleep(0.05)
                else:
                    self.fail("Timed out waiting for mTLS bzot instance")

                self.assertEqual(status, "HTTP/1.1 200 OK")
                self.assertIn(b"Hello over HTTPS", body)

                # A client without a certificate must be rejected by the TLS handshake or close
                rejected = False
                try:
                    with socket.create_connection((HOST, port), timeout=1.0) as raw:
                        with self.ssl_ctx.wrap_socket(raw, server_hostname="localhost") as s:
                            s.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
                            data = recv_all(s)
                            if data == b"":
                                rejected = True
                except (ssl.SSLError, OSError):
                    rejected = True
                self.assertTrue(rejected, "Unauthenticated TLS client was not rejected")
            finally:
                proc.send_signal(signal.SIGTERM)
                out, _ = proc.communicate(timeout=3)
            # Verify access log includes UTC timestamp and /24-anonymized client IP by default
            self.assertRegex(out, r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z 127\.0\.0\.0 200 GET /")


class BzotAuthIntegrationTest(unittest.TestCase):
    # Creates an htpasswd file with bzot -P (and htpasswd when available) and starts bzot -A.
    @classmethod
    def setUpClass(cls) -> None:
        cls.tmpdir = tempfile.TemporaryDirectory()
        cls.docroot = os.path.join(cls.tmpdir.name, "www")
        os.makedirs(os.path.join(cls.docroot, "posts"))
        with open(os.path.join(cls.docroot, "index.html"), "wb") as f:
            f.write(b"<h1>Protected Index</h1>\n")
        with open(os.path.join(cls.docroot, "posts", "index.html"), "wb") as f:
            f.write(b"<h1>Protected Posts</h1>\n")
        with open(os.path.join(cls.docroot, "404.html"), "wb") as f:
            f.write(b"<h1>Private 404</h1>\n")

        cls.htpasswd = os.path.join(cls.docroot, "htpasswd")
        cls.alice_old_pw = "initial-password"
        cls.alice_new_pw = "secret:with:colons"
        cls.bob_pw = "bob-secret-pw"
        cls.dave_pw = "htpass_secret"

        # Test stdout generation with -P alone
        out_res = subprocess.run(
            [BZOT_BIN, "-P", "charlie"],
            input="charlie-pw\n",
            capture_output=True,
            text=True,
            check=True,
            timeout=5,
        )
        cls.stdout_hash_line = out_res.stdout.strip()

        # Create htpasswd file, add bob, then update alice's password in place
        subprocess.run(
            [BZOT_BIN, "-P", "alice", "-A", cls.htpasswd],
            input=cls.alice_old_pw + "\n",
            capture_output=True,
            text=True,
            check=True,
            timeout=5,
        )
        cls.created_mode = stat.S_IMODE(os.stat(cls.htpasswd).st_mode)

        subprocess.run(
            [BZOT_BIN, "-P", "bob", "-A", cls.htpasswd],
            input=cls.bob_pw + "\n",
            capture_output=True,
            text=True,
            check=True,
            timeout=5,
        )
        subprocess.run(
            [BZOT_BIN, "-P", "alice", "-A", cls.htpasswd],
            input=cls.alice_new_pw + "\n",
            capture_output=True,
            text=True,
            check=True,
            timeout=5,
        )

        # Cross-check with Apache htpasswd when available on the system
        cls.htpasswd_bin = shutil.which("htpasswd")
        if cls.htpasswd_bin:
            cls.htpasswd_verify_res = subprocess.run(
                [cls.htpasswd_bin, "-vb", cls.htpasswd, "alice", cls.alice_new_pw],
                capture_output=True,
                text=True,
                timeout=5,
            )
            dave_line = subprocess.check_output(
                [cls.htpasswd_bin, "-nbB", "dave", cls.dave_pw],
                text=True,
                timeout=5,
            ).strip()
            with open(cls.htpasswd, "a", encoding="ascii") as f:
                f.write(dave_line + "\n")

        cls.port = find_free_port()
        cls.proc = subprocess.Popen(
            [
                BZOT_BIN,
                "-p", str(cls.port),
                "-b", HOST,
                "-d", cls.docroot,
                "-A", cls.htpasswd,
                "-R", "Secret Area",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            if cls.proc.poll() is not None:
                out, err = cls.proc.communicate()
                raise RuntimeError(f"bzot auth exited early ({cls.proc.returncode}): {out} {err}")
            try:
                with socket.create_connection((HOST, cls.port), timeout=0.2):
                    return
            except ConnectionRefusedError:
                time.sleep(0.05)
        cls.proc.kill()
        raise RuntimeError("Timed out waiting for bzot auth to listen")

    # Testing whether bzot in Basic Auth mode shuts down cleanly and never logs secrets.
    @classmethod
    def tearDownClass(cls) -> None:
        cls.proc.send_signal(signal.SIGTERM)
        out, err = cls.proc.communicate(timeout=3)
        cls.tmpdir.cleanup()
        if cls.proc.returncode != 0:
            raise AssertionError(
                f"Expected clean shutdown (exit 0), got {cls.proc.returncode}: {out} {err}"
            )
        combined = out + err
        for secret in [cls.alice_new_pw, cls.bob_pw, cls.dave_pw, "YWxpY2U", "Ym9i"]:
            if secret in combined:
                raise AssertionError(f"Sensitive credential material leaked into logs: {secret}")

    def send_raw(self, payload: bytes) -> bytes:
        with socket.create_connection((HOST, self.port), timeout=2) as sock:
            sock.sendall(payload)
            return recv_all(sock)

    def auth_header(self, user: str, password: str, scheme: str = "Basic") -> bytes:
        token = base64.b64encode(f"{user}:{password}".encode("utf-8")).decode("ascii")
        return f"Authorization: {scheme} {token}\r\n".encode("ascii")

    # Testing whether bzot -P creates mode 0600 files, stdout hashes, and htpasswd-compatible hashes.
    def test_passwd_tool_and_htpasswd_interop(self) -> None:
        self.assertEqual(self.created_mode, 0o600)
        self.assertTrue(self.stdout_hash_line.startswith("charlie:$2y$10$"))
        self.assertEqual(len(self.stdout_hash_line.split(":", 1)[1]), 60)
        if self.htpasswd_bin:
            self.assertEqual(
                self.htpasswd_verify_res.returncode,
                0,
                msg=f"htpasswd failed to verify bzot hash: {self.htpasswd_verify_res.stderr}",
            )

    # Testing whether unauthenticated requests receive 401 without revealing 301 or 404 paths.
    def test_unauthenticated_returns_401_everywhere(self) -> None:
        for path in [b"/", b"/posts", b"/nonexistent"]:
            with self.subTest(path=path):
                status, headers, body = parse_response(
                    self.send_raw(b"GET " + path + b" HTTP/1.1\r\nHost: localhost\r\n\r\n")
                )
                self.assertEqual(status, "HTTP/1.1 401 Unauthorized")
                self.assertEqual(
                    headers.get("www-authenticate"),
                    'Basic realm="Secret Area", charset="UTF-8"',
                )
                self.assertEqual(headers.get("cache-control"), "private, no-store")
                self.assertEqual(headers.get("server"), "bzot/1.2.0")
                self.assertEqual(headers.get("x-frame-options"), "DENY")
                self.assertEqual(headers.get("x-content-type-options"), "nosniff")
                self.assertEqual(headers.get("referrer-policy"), "strict-origin-when-cross-origin")
                self.assertEqual(headers.get("permissions-policy"), "browsing-topics=()")
                self.assertIn("date", headers)
                self.assertEqual(body, b"401 Unauthorized\n")

        status_head, headers_head, body_head = parse_response(
            self.send_raw(b"HEAD / HTTP/1.1\r\nHost: localhost\r\n\r\n")
        )
        self.assertEqual(status_head, "HTTP/1.1 401 Unauthorized")
        self.assertEqual(headers_head.get("www-authenticate"), 'Basic realm="Secret Area", charset="UTF-8"')
        self.assertEqual(body_head, b"")

        # Non-GET/HEAD methods without credentials must still receive 401 (not 405)
        status_post_unauth, _, _ = parse_response(
            self.send_raw(b"POST / HTTP/1.1\r\nHost: localhost\r\n\r\n")
        )
        self.assertEqual(status_post_unauth, "HTTP/1.1 401 Unauthorized")

    # Testing whether wrong passwords, old passwords, unknown users, and bad headers return 401.
    def test_invalid_credentials_return_401(self) -> None:
        bad_headers = [
            self.auth_header("alice", self.alice_old_pw),
            self.auth_header("alice", "wrong"),
            self.auth_header("nobody", "anything"),
            b"Authorization: Bearer some-token\r\n",
            b"Authorization: Basic !!!not-base64!!!\r\n",
        ]
        for hdr in bad_headers:
            with self.subTest(hdr=hdr):
                status, _, _ = parse_response(
                    self.send_raw(b"GET / HTTP/1.1\r\nHost: localhost\r\n" + hdr + b"\r\n")
                )
                self.assertEqual(status, "HTTP/1.1 401 Unauthorized")

    # Testing whether valid credentials (from bzot -P and htpasswd -nbB) succeed with private caching.
    def test_valid_credentials_and_private_cache(self) -> None:
        creds = [
            ("alice", self.alice_new_pw, "Basic"),
            ("alice", self.alice_new_pw, "basic"),
            ("bob", self.bob_pw, "Basic"),
        ]
        if self.htpasswd_bin:
            creds.append(("dave", self.dave_pw, "Basic"))

        for user, pw, scheme in creds:
            with self.subTest(user=user, scheme=scheme):
                status, headers, body = parse_response(
                    self.send_raw(
                        b"GET / HTTP/1.1\r\nHost: localhost\r\n"
                        + self.auth_header(user, pw, scheme=scheme)
                        + b"\r\n"
                    )
                )
                self.assertEqual(status, "HTTP/1.1 200 OK")
                self.assertEqual(headers.get("cache-control"), "private, no-store")
                self.assertEqual(body, b"<h1>Protected Index</h1>\n")

    # Testing whether authenticated If-Modified-Since returns 304 with private, no-store caching.
    def test_authenticated_if_modified_since_304(self) -> None:
        hdr = self.auth_header("alice", self.alice_new_pw)
        _, headers, _ = parse_response(
            self.send_raw(b"GET /index.html HTTP/1.1\r\nHost: localhost\r\n" + hdr + b"\r\n")
        )
        last_mod = headers["last-modified"].encode("ascii")
        status, headers_304, body = parse_response(
            self.send_raw(
                b"GET /index.html HTTP/1.1\r\n"
                b"Host: localhost\r\n"
                + hdr
                + b"If-Modified-Since: "
                + last_mod
                + b"\r\n\r\n"
            )
        )
        self.assertEqual(status, "HTTP/1.1 304 Not Modified")
        self.assertEqual(headers_304.get("cache-control"), "private, no-store")
        self.assertEqual(body, b"")

    # Testing whether duplicate Authorization headers are rejected with 400 Bad Request.
    def test_duplicate_authorization_returns_400(self) -> None:
        h1 = self.auth_header("alice", self.alice_new_pw)
        h2 = self.auth_header("bob", self.bob_pw)
        status, _, _ = parse_response(
            self.send_raw(b"GET / HTTP/1.1\r\nHost: localhost\r\n" + h1 + h2 + b"\r\n")
        )
        self.assertEqual(status, "HTTP/1.1 400 Bad Request")

    # Testing whether htpasswd inside docroot is hidden (404) and authenticated 404 sends private, no-store.
    def test_auth_file_hidden_and_private_404_cache(self) -> None:
        hdr = self.auth_header("alice", self.alice_new_pw)
        for path in [b"/htpasswd", b"/missing-secret"]:
            with self.subTest(path=path):
                status, headers, body = parse_response(
                    self.send_raw(b"GET " + path + b" HTTP/1.1\r\nHost: localhost\r\n" + hdr + b"\r\n")
                )
                self.assertEqual(status, "HTTP/1.1 404 Not Found")
                self.assertEqual(headers.get("cache-control"), "private, no-store")
                self.assertEqual(body, b"<h1>Private 404</h1>\n")

        # Authenticated POST to static content returns 405 with both Allow and private Cache-Control
        st_405, hdrs_405, _ = parse_response(
            self.send_raw(b"POST / HTTP/1.1\r\nHost: localhost\r\n" + hdr + b"\r\n")
        )
        self.assertEqual(st_405, "HTTP/1.1 405 Method Not Allowed")
        self.assertEqual(hdrs_405.get("allow"), "GET, HEAD")
        self.assertEqual(hdrs_405.get("cache-control"), "private, no-store")


class BzotSearchIntegrationTest(unittest.TestCase):
    # Builds a temp blog docroot and launches bzot -S on a free local port.
    @classmethod
    def setUpClass(cls) -> None:
        cls.tmpdir = tempfile.TemporaryDirectory()
        cls.docroot = os.path.join(cls.tmpdir.name, "www")

        for rel in [
            "posts/c-server",
            "posts/heading",
            "posts/subhead",
            "posts/body-only",
            "posts/hidden",
            ".secret",
        ]:
            os.makedirs(os.path.join(cls.docroot, rel))

        files = {
            "index.html": (
                b"<html><head><title>Home</title></head>"
                b"<body><p>Welcome to the blog</p></body></html>"
            ),
            "posts/c-server/index.html": (
                "<html><head><title>C HTTP \"Server\" \\ Notes</title></head><body>"
                "<a class=\"skip-link\" href=\"#main\">SkipMainChromeWord</a>"
                "<header>SiteBannerChromeWord</header>"
                "<nav><a href=\"/\">MenuNavWord</a></nav>"
                "<main id=\"main\">"
                "<aside>SidebarChromeWord</aside>"
                "<h1>Intro</h1><h2>Details</h2>"
                "<p>Writing a tiny server in C while drinking caff\u00e8 and studying cryptography.</p>"
                "<div data-nosnippet>ShareWidgetChromeWord</div>"
                "</main>"
                "<footer>FooterChromeWord</footer>"
                "</body></html>"
            ).encode("utf-8"),
            "posts/heading/index.html": (
                b"<html><head><title>Notes</title></head><body>"
                b"<h1>Server Guide</h1><p>Short guide.</p></body></html>"
            ),
            "posts/subhead/index.html": (
                b"<html><head><title>Misc</title></head><body>"
                b"<h1>Misc</h1><h2>Server Setup</h2><p>Quick steps.</p></body></html>"
            ),
            "posts/body-only/index.html": (
                b"<html><head><title>Random</title></head><body>"
                b"<p>Only the body mentions server once.</p></body></html>"
            ),
            "posts/hidden/index.html": (
                b"<html><head><title>Hidden Server</title>"
                b'<meta name="robots" content="noindex">'
                b"</head><body><p>Hidden server post.</p></body></html>"
            ),
            "404.html": (
                b"<html><head><title>Missing</title></head>"
                b"<body><p>404 server error page</p></body></html>"
            ),
            ".secret/index.html": (
                b"<html><head><title>Secret Server</title></head>"
                b"<body><p>Secret server content</p></body></html>"
            ),
        }
        for rel, content in files.items():
            with open(os.path.join(cls.docroot, rel), "wb") as f:
                f.write(content)

        os.symlink(
            os.path.join(cls.docroot, "index.html"),
            os.path.join(cls.docroot, "posts", "link.html"),
        )

        cls.port = find_free_port()
        cls.proc = subprocess.Popen(
            [BZOT_BIN, "-p", str(cls.port), "-b", HOST, "-d", cls.docroot, "-S"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            if cls.proc.poll() is not None:
                out, err = cls.proc.communicate()
                raise RuntimeError(f"bzot -S exited early ({cls.proc.returncode}): {out} {err}")
            try:
                with socket.create_connection((HOST, cls.port), timeout=0.2):
                    return
            except ConnectionRefusedError:
                time.sleep(0.05)
        cls.proc.kill()
        raise RuntimeError("Timed out waiting for bzot -S to listen")

    # Stops the search server cleanly and checks exit status.
    @classmethod
    def tearDownClass(cls) -> None:
        cls.proc.send_signal(signal.SIGTERM)
        out, err = cls.proc.communicate(timeout=3)
        cls.tmpdir.cleanup()
        if cls.proc.returncode != 0:
            raise AssertionError(
                f"Expected clean shutdown (exit 0), got {cls.proc.returncode}: {out} {err}"
            )
        if "Search index ready: 5 docs," not in out:
            raise AssertionError(f"Missing startup search index count in stdout: {out!r}")

    def send_raw(self, payload: bytes, port: int | None = None) -> bytes:
        target_port = port if port is not None else self.port
        with socket.create_connection((HOST, target_port), timeout=2) as sock:
            sock.sendall(payload)
            return recv_all(sock)

    def get_json(self, path: bytes, extra_headers: bytes = b"", port: int | None = None):
        raw = self.send_raw(
            b"GET " + path + b" HTTP/1.1\r\nHost: localhost\r\n" + extra_headers + b"\r\n",
            port=port,
        )
        status, headers, body = parse_response(raw)
        return status, headers, json.loads(body.decode("utf-8"))

    # Testing whether /search returns 404 when bzot is started without -S.
    def test_search_disabled_returns_404(self) -> None:
        port = find_free_port()
        proc = subprocess.Popen(
            [BZOT_BIN, "-p", str(port), "-b", HOST, "-d", self.docroot],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline:
                try:
                    with socket.create_connection((HOST, port), timeout=0.2):
                        break
                except ConnectionRefusedError:
                    time.sleep(0.05)
            status, _, _ = parse_response(
                self.send_raw(b"GET /search?q=blog HTTP/1.1\r\nHost: localhost\r\n\r\n", port=port)
            )
            self.assertEqual(status, "HTTP/1.1 404 Not Found")

            # SIGHUP without -S must be safely ignored without terminating the server
            proc.send_signal(signal.SIGHUP)
            time.sleep(0.15)
            status_root, _, _ = parse_response(
                self.send_raw(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n", port=port)
            )
            self.assertEqual(status_root, "HTTP/1.1 200 OK")
        finally:
            proc.send_signal(signal.SIGTERM)
            proc.communicate(timeout=3)
            self.assertEqual(proc.returncode, 0)

    # Testing whether field ranking, multi-word AND, prefix matching, accent folding, and exclusions work over HTTP.
    def test_search_ranking_and_matching(self) -> None:
        status, headers, data = self.get_json(b"/search?q=server")
        self.assertEqual(status, "HTTP/1.1 200 OK")
        self.assertEqual(headers.get("content-type"), "application/json; charset=utf-8")
        self.assertEqual(headers.get("cache-control"), "public, max-age=60")
        self.assertEqual(data["query"], "server")
        self.assertEqual(data["total"], 4)
        self.assertEqual(
            [r["url"] for r in data["results"]],
            ["/posts/c-server/", "/posts/heading/", "/posts/subhead/", "/posts/body-only/"],
        )

        # Multi-word AND with '+' and '%20'
        for q in [b"/search?q=tiny+server", b"/search?q=tiny%20server"]:
            _, _, multi = self.get_json(q)
            self.assertEqual(multi["total"], 1)
            self.assertEqual(multi["results"][0]["url"], "/posts/c-server/")

        # Prefix matching
        _, _, pref = self.get_json(b"/search?q=crypt")
        self.assertEqual(pref["total"], 1)
        self.assertEqual(pref["results"][0]["url"], "/posts/c-server/")

        # Accent folding and <nav>/<footer> exclusion
        _, _, acc = self.get_json(b"/search?q=caffe")
        self.assertEqual(acc["total"], 1)
        self.assertEqual(acc["results"][0]["url"], "/posts/c-server/")
        self.assertIn("caff\u00e8", acc["results"][0]["snippet"])
        self.assertNotIn("MenuNavWord", acc["results"][0]["snippet"])
        self.assertNotIn("FooterChromeWord", acc["results"][0]["snippet"])

        for chrome in [
            b"/search?q=MenuNavWord",
            b"/search?q=FooterChromeWord",
            b"/search?q=SkipMainChromeWord",
            b"/search?q=SiteBannerChromeWord",
            b"/search?q=SidebarChromeWord",
            b"/search?q=ShareWidgetChromeWord",
        ]:
            _, _, res = self.get_json(chrome)
            self.assertEqual(res["total"], 0)

        # Title-only match snippet must start from <main> content, not skip-links/banner chrome
        _, _, title_only = self.get_json(b"/search?q=Notes")
        c_server_hit = next(r for r in title_only["results"] if r["url"] == "/posts/c-server/")
        self.assertTrue(c_server_hit["snippet"].startswith("Intro Details Writing"))
        self.assertNotIn("SkipMainChromeWord", c_server_hit["snippet"])
        self.assertNotIn("SiteBannerChromeWord", c_server_hit["snippet"])

    # Testing whether empty queries, limit clamping, and >200-byte queries behave safely.
    def test_search_empty_limit_and_clamping(self) -> None:
        for path in [b"/search", b"/search?q="]:
            status, _, data = self.get_json(path)
            self.assertEqual(status, "HTTP/1.1 200 OK")
            self.assertEqual(data["total"], 0)
            self.assertEqual(data["results"], [])

        _, _, limited = self.get_json(b"/search?q=server&limit=1")
        self.assertEqual(limited["total"], 4)
        self.assertEqual(len(limited["results"]), 1)

        _, _, high_limit = self.get_json(b"/search?q=server&limit=999")
        self.assertEqual(len(high_limit["results"]), 4)

        _, _, bad_limit = self.get_json(b"/search?q=server&limit=abc")
        self.assertEqual(len(bad_limit["results"]), 4)

        long_q = b"server+" + (b"x" * 250)
        status, _, clamped = self.get_json(b"/search?q=" + long_q)
        self.assertEqual(status, "HTTP/1.1 200 OK")
        self.assertEqual(len(clamped["query"].encode("utf-8")), 200)

    # Testing whether invalid escapes/methods are rejected and special characters/invalid UTF-8 serialize to valid JSON.
    def test_search_bad_requests_and_escaping(self) -> None:
        for bad_path in [b"/search?q=%00", b"/search?q=%ZZ", b"/search?q=ok&limit=%2"]:
            status, _, _ = parse_response(
                self.send_raw(b"GET " + bad_path + b" HTTP/1.1\r\nHost: localhost\r\n\r\n")
            )
            self.assertEqual(status, "HTTP/1.1 400 Bad Request")

        status_head_bad, _, body_head_bad = parse_response(
            self.send_raw(b"HEAD /search?q=%00 HTTP/1.1\r\nHost: localhost\r\n\r\n")
        )
        self.assertEqual(status_head_bad, "HTTP/1.1 400 Bad Request")
        self.assertEqual(body_head_bad, b"")

        status_post, _, _ = parse_response(
            self.send_raw(b"POST /search?q=server HTTP/1.1\r\nHost: localhost\r\n\r\n")
        )
        self.assertEqual(status_post, "HTTP/1.1 405 Method Not Allowed")

        status_esc, _, data_esc = self.get_json(b"/search?q=%22quoted%22%5C%FF")
        self.assertEqual(status_esc, "HTTP/1.1 200 OK")
        self.assertEqual(data_esc["query"], '"quoted"\\\ufffd')
        self.assertEqual(data_esc["total"], 0)

    # Testing whether HEAD /search returns matching headers/Content-Length with an empty body.
    def test_search_head_and_headers(self) -> None:
        _, get_headers, get_body = parse_response(
            self.send_raw(b"GET /search?q=server HTTP/1.1\r\nHost: localhost\r\n\r\n")
        )
        status, headers, body = parse_response(
            self.send_raw(b"HEAD /search?q=server HTTP/1.1\r\nHost: localhost\r\n\r\n")
        )
        self.assertEqual(status, "HTTP/1.1 200 OK")
        self.assertEqual(body, b"")
        self.assertEqual(headers.get("content-type"), "application/json; charset=utf-8")
        self.assertEqual(headers.get("cache-control"), "public, max-age=60")
        self.assertEqual(headers.get("content-length"), str(len(get_body)))
        self.assertEqual(headers.get("x-frame-options"), "DENY")
        self.assertEqual(headers.get("x-content-type-options"), "nosniff")
        self.assertEqual(headers.get("content-length"), get_headers.get("content-length"))

    # Testing whether -A Basic Auth protects /search and forces Cache-Control: private, no-store.
    def test_search_with_basic_auth(self) -> None:
        htpasswd = os.path.join(self.tmpdir.name, "search_htpasswd")
        subprocess.run(
            [BZOT_BIN, "-P", "reader", "-A", htpasswd],
            input="reader-pw\n",
            capture_output=True,
            text=True,
            check=True,
            timeout=5,
        )
        port = find_free_port()
        proc = subprocess.Popen(
            [BZOT_BIN, "-p", str(port), "-b", HOST, "-d", self.docroot, "-S", "-A", htpasswd],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline:
                try:
                    with socket.create_connection((HOST, port), timeout=0.2):
                        break
                except ConnectionRefusedError:
                    time.sleep(0.05)

            status_401, hdrs_401, _ = parse_response(
                self.send_raw(b"GET /search?q=server HTTP/1.1\r\nHost: localhost\r\n\r\n", port=port)
            )
            self.assertEqual(status_401, "HTTP/1.1 401 Unauthorized")
            self.assertEqual(hdrs_401.get("cache-control"), "private, no-store")

            token = base64.b64encode(b"reader:reader-pw").decode("ascii")
            auth_hdr = f"Authorization: Basic {token}\r\n".encode("ascii")
            status_200, hdrs_200, data_200 = self.get_json(
                b"/search?q=server", extra_headers=auth_hdr, port=port
            )
            self.assertEqual(status_200, "HTTP/1.1 200 OK")
            self.assertEqual(hdrs_200.get("cache-control"), "private, no-store")
            self.assertEqual(data_200["total"], 4)
        finally:
            proc.send_signal(signal.SIGTERM)
            proc.communicate(timeout=3)
            self.assertEqual(proc.returncode, 0)

    # Testing whether bzot -I inspects the docroot index without listening and -t runs a one-shot query.
    def test_search_inspect_cli(self) -> None:
        res_stats = subprocess.run(
            [BZOT_BIN, "-d", self.docroot, "-I"],
            capture_output=True,
            text=True,
            check=True,
            timeout=5,
        )
        self.assertIn("Documents indexed : 5", res_stats.stdout)
        self.assertIn("Distinct terms    :", res_stats.stdout)
        self.assertIn("Total postings    :", res_stats.stdout)
        self.assertIn("Extracted text    :", res_stats.stdout)
        self.assertIn("Estimated index   :", res_stats.stdout)
        self.assertIn("Build time        :", res_stats.stdout)
        self.assertIn("1 noindex", res_stats.stdout)

        res_query = subprocess.run(
            [BZOT_BIN, "-d", self.docroot, "-I", "-t", "server"],
            capture_output=True,
            text=True,
            check=True,
            timeout=5,
        )
        self.assertIn('Query: "server" (4 total matches, showing 4):', res_query.stdout)
        self.assertIn("1. [", res_query.stdout)
        self.assertIn("/posts/c-server/", res_query.stdout)

        res_miss = subprocess.run(
            [BZOT_BIN, "-d", self.docroot, "-I", "-t", "nonexistentword"],
            capture_output=True,
            text=True,
            check=True,
            timeout=5,
        )
        self.assertIn('Query: "nonexistentword" (0 matches)', res_miss.stdout)

        bad_t = subprocess.run(
            [BZOT_BIN, "-t", "server"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        self.assertNotEqual(bad_t.returncode, 0)
        self.assertIn("-t", bad_t.stderr)
        self.assertIn("-I", bad_t.stderr)

        conflict = subprocess.run(
            [BZOT_BIN, "-d", self.docroot, "-I", "-P", "alice"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        self.assertNotEqual(conflict.returncode, 0)
        self.assertIn("-I", conflict.stderr)

    # Testing whether SIGHUP rebuilds the search index live and keeps the old index if rebuild fails.
    def test_search_sighup_hot_reload(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = os.path.join(tmp, "site")
            aside = os.path.join(tmp, "site.aside")
            os.makedirs(root)

            with open(os.path.join(root, "index.html"), "wb") as f:
                f.write(b"<html><head><title>Home</title></head><body><p>InitialAlpha</p></body></html>")
            with open(os.path.join(root, "old.html"), "wb") as f:
                f.write(b"<html><head><title>Old</title></head><body><p>RemovedBeta</p></body></html>")

            port = find_free_port()
            proc = subprocess.Popen(
                [BZOT_BIN, "-p", str(port), "-b", HOST, "-d", root, "-S"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                deadline = time.monotonic() + 3.0
                while time.monotonic() < deadline:
                    try:
                        with socket.create_connection((HOST, port), timeout=0.2):
                            break
                    except ConnectionRefusedError:
                        time.sleep(0.05)

                _, _, d1 = self.get_json(b"/search?q=initialalpha", port=port)
                self.assertEqual(d1["total"], 1)
                _, _, d2 = self.get_json(b"/search?q=removedbeta", port=port)
                self.assertEqual(d2["total"], 1)
                _, _, d3 = self.get_json(b"/search?q=freshlydeployed", port=port)
                self.assertEqual(d3["total"], 0)

                os.makedirs(os.path.join(root, "posts", "new-post"))
                with open(os.path.join(root, "posts", "new-post", "index.html"), "wb") as f:
                    f.write(
                        b"<html><head><title>New Post</title></head>"
                        b"<body><p>FreshlyDeployed content</p></body></html>"
                    )
                with open(os.path.join(root, "index.html"), "wb") as f:
                    f.write(
                        b"<html><head><title>Home</title></head>"
                        b"<body><p>UpdatedGamma content</p></body></html>"
                    )
                os.unlink(os.path.join(root, "old.html"))

                proc.send_signal(signal.SIGHUP)
                reload_deadline = time.monotonic() + 2.0
                reloaded = False
                while time.monotonic() < reload_deadline:
                    _, _, check_new = self.get_json(b"/search?q=freshlydeployed", port=port)
                    if check_new["total"] == 1:
                        self.assertEqual(check_new["results"][0]["url"], "/posts/new-post/")
                        reloaded = True
                        break
                    time.sleep(0.05)
                self.assertTrue(reloaded, "Timed out waiting for SIGHUP index reload")

                _, _, check_upd = self.get_json(b"/search?q=updatedgamma", port=port)
                self.assertEqual(check_upd["total"], 1)
                self.assertEqual(check_upd["results"][0]["url"], "/")

                _, _, check_old = self.get_json(b"/search?q=removedbeta", port=port)
                self.assertEqual(check_old["total"], 0)

                # Simulate inaccessible docroot during SIGHUP: server must keep the previous index
                os.rename(root, aside)
                try:
                    proc.send_signal(signal.SIGHUP)
                    time.sleep(0.35)
                    _, _, preserved = self.get_json(b"/search?q=freshlydeployed", port=port)
                    self.assertEqual(preserved["total"], 1)
                finally:
                    if os.path.exists(aside) and not os.path.exists(root):
                        os.rename(aside, root)
            finally:
                proc.send_signal(signal.SIGTERM)
                out, err = proc.communicate(timeout=3)

            self.assertEqual(proc.returncode, 0)
            self.assertIn("Search index reloaded:", out)
            self.assertIn("keeping previous index", err)

    # Testing whether -e / search_path moves the JSON endpoint so /search/ can serve an HTML page.
    def test_custom_search_endpoint_and_no_shadowing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_real = os.path.realpath(tmp)
            root = os.path.join(tmp_real, "site")
            os.makedirs(os.path.join(root, "search"))
            os.makedirs(os.path.join(root, "posts"))

            with open(os.path.join(root, "search", "index.html"), "wb") as f:
                f.write(b"<h1>HTML Search Page</h1>\n")
            with open(os.path.join(root, "posts", "hello.html"), "wb") as f:
                f.write(
                    b"<html><head><title>Hello</title></head>"
                    b"<body><main><p>CustomEndpointToken</p></main></body></html>\n"
                )

            port = find_free_port()
            proc = subprocess.Popen(
                [BZOT_BIN, "-p", str(port), "-b", HOST, "-d", root, "-S", "-e", "/api/search"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                deadline = time.monotonic() + 3.0
                while time.monotonic() < deadline:
                    try:
                        with socket.create_connection((HOST, port), timeout=0.2):
                            break
                    except ConnectionRefusedError:
                        time.sleep(0.05)

                # /search redirects to /search/ and serves the static HTML search UI
                st_dir, hdrs_dir, _ = parse_response(
                    self.send_raw(b"GET /search HTTP/1.1\r\nHost: localhost\r\n\r\n", port=port)
                )
                self.assertEqual(st_dir, "HTTP/1.1 301 Moved Permanently")
                self.assertEqual(hdrs_dir.get("location"), "/search/")

                st_ui, _, body_ui = parse_response(
                    self.send_raw(b"GET /search/ HTTP/1.1\r\nHost: localhost\r\n\r\n", port=port)
                )
                self.assertEqual(st_ui, "HTTP/1.1 200 OK")
                self.assertEqual(body_ui, b"<h1>HTML Search Page</h1>\n")

                # /api/search serves the JSON search results
                st_api, _, data_api = self.get_json(
                    b"/api/search?q=customendpointtoken", port=port
                )
                self.assertEqual(st_api, "HTTP/1.1 200 OK")
                self.assertEqual(data_api["total"], 1)
                self.assertEqual(data_api["results"][0]["url"], "/posts/hello.html")
            finally:
                proc.send_signal(signal.SIGTERM)
                _, err = proc.communicate(timeout=3)

            self.assertEqual(proc.returncode, 0, err)
            self.assertNotIn("shadows existing", err)

            # Invalid CLI combinations fail fast
            missing_s = subprocess.run(
                [BZOT_BIN, "-d", root, "-e", "/api/search"],
                capture_output=True,
                text=True,
                timeout=3,
            )
            self.assertNotEqual(missing_s.returncode, 0)
            self.assertIn("-S", missing_s.stderr)

            bad_path = subprocess.run(
                [BZOT_BIN, "-d", root, "-S", "-e", "/search/"],
                capture_output=True,
                text=True,
                timeout=3,
            )
            self.assertNotEqual(bad_path.returncode, 0)

            # Vhost bzot.conf search_path works with -I -t
            conf_path = os.path.join(tmp_real, "bzot.conf")
            with open(conf_path, "w", encoding="utf-8") as f:
                f.write(
                    f"[server]\n"
                    f"bind = {HOST}\n"
                    f"port = 8081\n"
                    f"[site a.test]\n"
                    f"docroot = site\n"
                    f"search = true\n"
                    f"search_path = /api/search\n"
                )
            ins = subprocess.run(
                [BZOT_BIN, "-f", conf_path, "-I", "-t", "http://a.test/api/search?q=customendpointtoken"],
                capture_output=True,
                text=True,
                check=True,
                timeout=3,
            )
            self.assertIn("enabled (/api/search)", ins.stdout)
            self.assertIn("1 total matches", ins.stdout)


class BzotRedirectsIntegrationTest(unittest.TestCase):
    """End-to-end tests for _redirects matching, 410 Gone, precedence, hiding, CLI -I/-t, and SIGHUP."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.tmpdir = tempfile.TemporaryDirectory()
        cls.docroot = os.path.join(cls.tmpdir.name, "site")
        os.makedirs(os.path.join(cls.docroot, "existing"))

        files = {
            "index.html": b"<html><head><title>Home</title></head><body><p>Welcome</p></body></html>\n",
            "existing/page.html": (
                b"<html><head><title>Existing</title></head>"
                b"<body><p>RedirectShouldWin</p></body></html>\n"
            ),
            "_redirects": b"/secret /trap 301\n",
            "custom.rules": (
                b"# Redirect rules fixture\n"
                b"/old /new 301\n"
                b"/temp /there 302\n"
                b"/temp-method /here 307\n"
                b"/perm-method /forever 308\n"
                b"/anchor /guide#top 301\n"
                b"/dropped /clean 302 drop\n"
                b"/promo https://example.com/?ref=blog 302 drop\n"
                b"/blog/* /articles/:splat 301\n"
                b"/first-wins /one 301\n"
                b"/first-wins /two 302\n"
                b"/existing/page.html /moved-existing 301\n"
                b"/search /custom-search 302 drop\n"
                b"/gone - 410\n"
            ),
        }
        for rel, content in files.items():
            with open(os.path.join(cls.docroot, rel), "wb") as f:
                f.write(content)

        cls.rules_path = os.path.join(cls.docroot, "custom.rules")
        cls.port = find_free_port()
        cls.proc = subprocess.Popen(
            [BZOT_BIN, "-p", str(cls.port), "-b", HOST, "-d", cls.docroot, "-r", cls.rules_path, "-S"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            if cls.proc.poll() is not None:
                out, err = cls.proc.communicate()
                raise RuntimeError(f"bzot -r exited early ({cls.proc.returncode}): {out} {err}")
            try:
                with socket.create_connection((HOST, cls.port), timeout=0.2):
                    return
            except ConnectionRefusedError:
                time.sleep(0.05)
        cls.proc.kill()
        raise RuntimeError("Timed out waiting for bzot -r to listen")

    @classmethod
    def tearDownClass(cls) -> None:
        cls.proc.send_signal(signal.SIGTERM)
        out, err = cls.proc.communicate(timeout=3)
        cls.tmpdir.cleanup()
        if cls.proc.returncode != 0:
            raise AssertionError(
                f"Expected clean shutdown (exit 0), got {cls.proc.returncode}: {out} {err}"
            )
        if "Redirects loaded: 13 rules" not in out:
            raise AssertionError(f"Missing startup redirect stats in stdout: {out!r}")

    def send_raw(self, payload: bytes, port: int | None = None) -> bytes:
        target_port = port if port is not None else self.port
        with socket.create_connection((HOST, target_port), timeout=2) as sock:
            sock.sendall(payload)
            return recv_all(sock)

    def wait_listen(self, port: int, proc: subprocess.Popen) -> None:
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                out, err = proc.communicate()
                raise RuntimeError(f"bzot exited early ({proc.returncode}): {out} {err}")
            try:
                with socket.create_connection((HOST, port), timeout=0.2):
                    return
            except ConnectionRefusedError:
                time.sleep(0.05)
        proc.kill()
        raise RuntimeError("Timed out waiting for bzot to listen")

    # Testing whether 301/302/307/308 redirects return expected status lines, Location, headers, and Cache-Control.
    def test_status_codes_and_cache_control(self) -> None:
        cases = [
            (b"GET", b"/old", "HTTP/1.1 301 Moved Permanently", "/new", "public, max-age=3600"),
            (b"HEAD", b"/old", "HTTP/1.1 301 Moved Permanently", "/new", "public, max-age=3600"),
            (b"GET", b"/temp", "HTTP/1.1 302 Found", "/there", "no-cache"),
            (b"GET", b"/temp-method", "HTTP/1.1 307 Temporary Redirect", "/here", "no-cache"),
            (b"POST", b"/temp-method", "HTTP/1.1 307 Temporary Redirect", "/here", "no-cache"),
            (b"GET", b"/perm-method", "HTTP/1.1 308 Permanent Redirect", "/forever", "public, max-age=3600"),
            (b"POST", b"/perm-method", "HTTP/1.1 308 Permanent Redirect", "/forever", "public, max-age=3600"),
        ]
        for method, path, expected_status, expected_loc, expected_cc in cases:
            with self.subTest(method=method, path=path):
                status, headers, body = parse_response(
                    self.send_raw(method + b" " + path + b" HTTP/1.1\r\nHost: localhost\r\n\r\n")
                )
                self.assertEqual(status, expected_status)
                self.assertEqual(headers.get("location"), expected_loc)
                self.assertEqual(headers.get("cache-control"), expected_cc)
                self.assertEqual(headers.get("content-length"), "0")
                self.assertEqual(headers.get("x-frame-options"), "DENY")
                self.assertEqual(headers.get("x-content-type-options"), "nosniff")
                self.assertEqual(body, b"")

    # Testing exact boundary, trailing /* splat, percent-encoding, open-redirect collapse, and first-match-wins.
    def test_splat_boundary_encoding_and_first_match(self) -> None:
        status, headers, _ = parse_response(
            self.send_raw(b"GET /blog/hello%20world/post?p=1 HTTP/1.1\r\nHost: localhost\r\n\r\n")
        )
        self.assertEqual(status, "HTTP/1.1 301 Moved Permanently")
        self.assertEqual(headers.get("location"), "/articles/hello%20world/post?p=1")

        # Empty trailing splat (/blog/ -> /articles/)
        status_slash, headers_slash, _ = parse_response(
            self.send_raw(b"GET /blog/ HTTP/1.1\r\nHost: localhost\r\n\r\n")
        )
        self.assertEqual(status_slash, "HTTP/1.1 301 Moved Permanently")
        self.assertEqual(headers_slash.get("location"), "/articles/")

        # Strict boundary: /blog and /blogger do not match /blog/*
        for nonmatch in [b"/blog", b"/blogger"]:
            st, _, _ = parse_response(
                self.send_raw(b"GET " + nonmatch + b" HTTP/1.1\r\nHost: localhost\r\n\r\n")
            )
            self.assertEqual(st, "HTTP/1.1 404 Not Found")

        # Open-redirect leading-slash collapse via splat (/* rule is not here, so check /blog///evil.com -> /articles///evil.com; test root collapse separately)
        # First-match-wins
        st_first, hdr_first, _ = parse_response(
            self.send_raw(b"GET /first-wins HTTP/1.1\r\nHost: localhost\r\n\r\n")
        )
        self.assertEqual(st_first, "HTTP/1.1 301 Moved Permanently")
        self.assertEqual(hdr_first.get("location"), "/one")

    # Testing open-redirect collapse when :splat sits at the start of a root-relative target.
    def test_open_redirect_leading_slash_collapse(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            rules = os.path.join(tmp, "_redirects")
            with open(rules, "w") as f:
                f.write("/go/* /:splat 301\n")
            port = find_free_port()
            proc = subprocess.Popen(
                [BZOT_BIN, "-p", str(port), "-b", HOST, "-d", tmp, "-r", rules],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                self.wait_listen(port, proc)
                status, headers, _ = parse_response(
                    self.send_raw(
                        b"GET /go///evil.com/phish HTTP/1.1\r\nHost: localhost\r\n\r\n",
                        port=port,
                    )
                )
                self.assertEqual(status, "HTTP/1.1 301 Moved Permanently")
                self.assertEqual(headers.get("location"), "/evil.com/phish")
            finally:
                proc.send_signal(signal.SIGTERM)
                proc.communicate(timeout=3)

    # Testing preserve (before #fragment) vs drop and explicit drop on destinations containing '?'.
    def test_query_preserve_and_drop(self) -> None:
        cases = [
            (b"/old?utm=1&a=b", "/new?utm=1&a=b"),
            (b"/anchor?utm=1", "/guide?utm=1#top"),
            (b"/dropped?utm=1", "/clean"),
            (b"/promo?utm=1", "https://example.com/?ref=blog"),
        ]
        for path, expected_loc in cases:
            with self.subTest(path=path):
                _, headers, _ = parse_response(
                    self.send_raw(b"GET " + path + b" HTTP/1.1\r\nHost: localhost\r\n\r\n")
                )
                self.assertEqual(headers.get("location"), expected_loc)

    # Testing plain-text 410 Gone as well as custom <docroot>/410.html (GET, HEAD, and search exclusion).
    def test_gone_plain_and_custom_410_html(self) -> None:
        status, headers, body = parse_response(
            self.send_raw(b"GET /gone HTTP/1.1\r\nHost: localhost\r\n\r\n")
        )
        self.assertEqual(status, "HTTP/1.1 410 Gone")
        self.assertEqual(headers.get("content-type"), "text/plain; charset=utf-8")
        self.assertEqual(body, b"410 Gone\n")

        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "410.html"), "wb") as f:
                f.write(b"<html><head><title>Gone Page</title></head><body><p>GoneSecretToken</p></body></html>\n")
            rules = os.path.join(tmp, "_redirects")
            with open(rules, "w") as f:
                f.write("/retired - 410\n")
            port = find_free_port()
            proc = subprocess.Popen(
                [BZOT_BIN, "-p", str(port), "-b", HOST, "-d", tmp, "-r", rules, "-S"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                self.wait_listen(port, proc)
                st_get, hdr_get, body_get = parse_response(
                    self.send_raw(b"GET /retired HTTP/1.1\r\nHost: localhost\r\n\r\n", port=port)
                )
                self.assertEqual(st_get, "HTTP/1.1 410 Gone")
                self.assertEqual(hdr_get.get("content-type"), "text/html; charset=utf-8")
                self.assertIn(b"GoneSecretToken", body_get)

                st_head, hdr_head, body_head = parse_response(
                    self.send_raw(b"HEAD /retired HTTP/1.1\r\nHost: localhost\r\n\r\n", port=port)
                )
                self.assertEqual(st_head, "HTTP/1.1 410 Gone")
                self.assertEqual(hdr_head.get("content-length"), hdr_get.get("content-length"))
                self.assertEqual(body_head, b"")

                # 410.html must be excluded from the -S search index
                st_s, _, body_s = parse_response(
                    self.send_raw(b"GET /search?q=gonesecrettoken HTTP/1.1\r\nHost: localhost\r\n\r\n", port=port)
                )
                self.assertEqual(st_s, "HTTP/1.1 200 OK")
                self.assertEqual(json.loads(body_s.decode("utf-8"))["total"], 0)
            finally:
                proc.send_signal(signal.SIGTERM)
                proc.communicate(timeout=3)

    # Testing whether root /_redirects and canonical -r custom file both return 404 on GET/HEAD.
    def test_redirects_files_are_hidden_over_http(self) -> None:
        for method in [b"GET", b"HEAD"]:
            for path in [b"/_redirects", b"/custom.rules", b"/existing/../_redirects"]:
                with self.subTest(method=method, path=path):
                    status, _, _ = parse_response(
                        self.send_raw(method + b" " + path + b" HTTP/1.1\r\nHost: localhost\r\n\r\n")
                    )
                    self.assertEqual(status, "HTTP/1.1 404 Not Found")

    # Testing precedence: redirects beat static files and -S /search; Basic Auth -A runs before redirects.
    def test_precedence_static_search_and_basic_auth(self) -> None:
        st_static, hdr_static, _ = parse_response(
            self.send_raw(b"GET /existing/page.html HTTP/1.1\r\nHost: localhost\r\n\r\n")
        )
        self.assertEqual(st_static, "HTTP/1.1 301 Moved Permanently")
        self.assertEqual(hdr_static.get("location"), "/moved-existing")

        st_search, hdr_search, _ = parse_response(
            self.send_raw(b"GET /search?q=welcome HTTP/1.1\r\nHost: localhost\r\n\r\n")
        )
        self.assertEqual(st_search, "HTTP/1.1 302 Found")
        self.assertEqual(hdr_search.get("location"), "/custom-search")

        # Basic Auth precedence: 401 without creds, private no-store redirect/410 with creds
        with tempfile.TemporaryDirectory() as tmp:
            htpath = os.path.join(tmp, "htpasswd")
            p_res = subprocess.run(
                [BZOT_BIN, "-P", "alice", "-A", htpath],
                input="s3cret\n",
                capture_output=True,
                text=True,
                timeout=5,
            )
            self.assertEqual(p_res.returncode, 0, p_res.stderr)

            rules = os.path.join(tmp, "_redirects")
            with open(rules, "w") as f:
                f.write("/old /new 301\n/gone - 410\n")

            port = find_free_port()
            proc = subprocess.Popen(
                [BZOT_BIN, "-p", str(port), "-b", HOST, "-d", tmp, "-A", htpath, "-r", rules],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                self.wait_listen(port, proc)
                auth_hdr = (
                    b"Authorization: Basic "
                    + base64.b64encode(b"alice:s3cret")
                    + b"\r\n"
                )

                st_unauth, _, _ = parse_response(
                    self.send_raw(b"GET /old HTTP/1.1\r\nHost: localhost\r\n\r\n", port=port)
                )
                self.assertEqual(st_unauth, "HTTP/1.1 401 Unauthorized")

                st_auth, hdr_auth, _ = parse_response(
                    self.send_raw(
                        b"GET /old HTTP/1.1\r\nHost: localhost\r\n" + auth_hdr + b"\r\n",
                        port=port,
                    )
                )
                self.assertEqual(st_auth, "HTTP/1.1 301 Moved Permanently")
                self.assertEqual(hdr_auth.get("location"), "/new")
                self.assertEqual(hdr_auth.get("cache-control"), "private, no-store")

                st_gone, hdr_gone, _ = parse_response(
                    self.send_raw(
                        b"GET /gone HTTP/1.1\r\nHost: localhost\r\n" + auth_hdr + b"\r\n",
                        port=port,
                    )
                )
                self.assertEqual(st_gone, "HTTP/1.1 410 Gone")
                self.assertEqual(hdr_gone.get("cache-control"), "private, no-store")
            finally:
                proc.send_signal(signal.SIGTERM)
                proc.communicate(timeout=3)

    # Testing whether SIGHUP reloads -r rules live and keeps previous rules when the edited file is invalid.
    def test_redirects_sighup_hot_reload(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            rules = os.path.join(tmp, "_redirects")
            with open(rules, "w") as f:
                f.write("/v1 /target-v1 301\n")

            port = find_free_port()
            proc = subprocess.Popen(
                [BZOT_BIN, "-p", str(port), "-b", HOST, "-d", tmp, "-r", rules],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                self.wait_listen(port, proc)
                st1, hdr1, _ = parse_response(
                    self.send_raw(b"GET /v1 HTTP/1.1\r\nHost: localhost\r\n\r\n", port=port)
                )
                self.assertEqual(st1, "HTTP/1.1 301 Moved Permanently")
                self.assertEqual(hdr1.get("location"), "/target-v1")

                with open(rules, "w") as f:
                    f.write("/v1 /target-v2 302\n/v2 /target-v2 308\n")
                proc.send_signal(signal.SIGHUP)

                reload_deadline = time.monotonic() + 2.0
                reloaded = False
                while time.monotonic() < reload_deadline:
                    st2, hdr2, _ = parse_response(
                        self.send_raw(b"GET /v2 HTTP/1.1\r\nHost: localhost\r\n\r\n", port=port)
                    )
                    if st2 == "HTTP/1.1 308 Permanent Redirect":
                        self.assertEqual(hdr2.get("location"), "/target-v2")
                        reloaded = True
                        break
                    time.sleep(0.05)
                self.assertTrue(reloaded, "Timed out waiting for SIGHUP redirects reload")

                # Invalid rules on reload: server must stay up and keep previous rules
                with open(rules, "w") as f:
                    f.write("/bad https://example.com/?a=1 302\n")
                proc.send_signal(signal.SIGHUP)
                time.sleep(0.3)

                st_kept, hdr_kept, _ = parse_response(
                    self.send_raw(b"GET /v1 HTTP/1.1\r\nHost: localhost\r\n\r\n", port=port)
                )
                self.assertEqual(st_kept, "HTTP/1.1 302 Found")
                self.assertEqual(hdr_kept.get("location"), "/target-v2")
            finally:
                proc.send_signal(signal.SIGTERM)
                out, err = proc.communicate(timeout=3)

            self.assertEqual(proc.returncode, 0)
            self.assertIn("Redirects reloaded:", out)
            self.assertIn("keeping previous rules", err)

    # Testing CLI dry-run inspection (-r -I), URL testing (-t), and fail-fast validation errors.
    def test_redirects_cli_inspect_and_validation(self) -> None:
        res_stats = subprocess.run(
            [BZOT_BIN, "-r", self.rules_path, "-I"],
            capture_output=True,
            text=True,
            timeout=2,
        )
        self.assertEqual(res_stats.returncode, 0, res_stats.stderr)
        self.assertIn("Redirects inspection for", res_stats.stdout)
        self.assertIn("Total rules       : 13", res_stats.stdout)
        self.assertNotIn("Search index inspection", res_stats.stdout)

        res_match = subprocess.run(
            [BZOT_BIN, "-r", self.rules_path, "-I", "-t", "/old?a=1"],
            capture_output=True,
            text=True,
            timeout=2,
        )
        self.assertEqual(res_match.returncode, 0, res_match.stderr)
        self.assertIn('Test: "/old?a=1" -> 301 /new?a=1 (line 2)', res_match.stdout)

        res_gone = subprocess.run(
            [BZOT_BIN, "-r", self.rules_path, "-I", "-t", "/gone"],
            capture_output=True,
            text=True,
            timeout=2,
        )
        self.assertEqual(res_gone.returncode, 0, res_gone.stderr)
        self.assertIn('Test: "/gone" -> 410 Gone (line 14)', res_gone.stdout)

        res_nomatch = subprocess.run(
            [BZOT_BIN, "-r", self.rules_path, "-I", "-t", "/unmatched"],
            capture_output=True,
            text=True,
            timeout=2,
        )
        self.assertEqual(res_nomatch.returncode, 0, res_nomatch.stderr)
        self.assertIn('Test: "/unmatched" -> no match', res_nomatch.stdout)

        # Combined -S and -r stats inspection works without -t
        both_stats = subprocess.run(
            [BZOT_BIN, "-d", self.docroot, "-S", "-r", self.rules_path, "-I"],
            capture_output=True,
            text=True,
            timeout=2,
        )
        self.assertEqual(both_stats.returncode, 0, both_stats.stderr)
        self.assertIn("Search index inspection for", both_stats.stdout)
        self.assertIn("Redirects inspection for", both_stats.stdout)

        # Invalid CLI flag combinations
        no_inspect = subprocess.run(
            [BZOT_BIN, "-r", self.rules_path, "-t", "/old"],
            capture_output=True,
            text=True,
            timeout=2,
        )
        self.assertNotEqual(no_inspect.returncode, 0)
        self.assertIn("-I", no_inspect.stderr)

        ambiguous_test = subprocess.run(
            [BZOT_BIN, "-d", self.docroot, "-S", "-r", self.rules_path, "-I", "-t", "/old"],
            capture_output=True,
            text=True,
            timeout=2,
        )
        self.assertNotEqual(ambiguous_test.returncode, 0)
        self.assertIn("-S", ambiguous_test.stderr)
        self.assertIn("-r", ambiguous_test.stderr)

        # Invalid redirects file must fail fast in both -I and server startup
        with tempfile.NamedTemporaryFile("w", suffix=".rules") as bad_file:
            bad_file.write("/promo https://example.com/?a=1 302\n")
            bad_file.flush()

            bad_inspect = subprocess.run(
                [BZOT_BIN, "-r", bad_file.name, "-I"],
                capture_output=True,
                text=True,
                timeout=2,
            )
            self.assertNotEqual(bad_inspect.returncode, 0)
            self.assertIn("drop", bad_inspect.stderr)

            bad_srv = subprocess.run(
                [
                    BZOT_BIN,
                    "-p",
                    str(find_free_port()),
                    "-b",
                    HOST,
                    "-d",
                    self.docroot,
                    "-r",
                    bad_file.name,
                ],
                capture_output=True,
                text=True,
                timeout=2,
            )
            self.assertNotEqual(bad_srv.returncode, 0)
            self.assertIn("drop", bad_srv.stderr)


class BzotHttpEnhancementsIntegrationTest(unittest.TestCase):
    """End-to-end tests for weak ETag / If-None-Match, Range (206/416) + If-Range, and .br/.gz serving."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.tmpdir = tempfile.TemporaryDirectory()
        cls.docroot = os.path.join(cls.tmpdir.name, "site")
        os.makedirs(cls.docroot)

        cls.sample_bytes = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz\n"
        with open(os.path.join(cls.docroot, "index.html"), "wb") as f:
            f.write(b"<h1>Phase 5 Test</h1>\n")
        with open(os.path.join(cls.docroot, "data.bin"), "wb") as f:
            f.write(cls.sample_bytes)
        with open(os.path.join(cls.docroot, "empty.txt"), "wb") as f:
            f.write(b"")
        with open(os.path.join(cls.docroot, "clip.mp4"), "wb") as f:
            f.write(b"FAKE-MP4-BYTES")

        cls.js_plain = b"console.log('hello phase 5 uncompressed payload for testing');\n" * 4
        cls.js_gz = gzip.compress(cls.js_plain)
        cls.js_br = b"FAKE-BROTLI-STREAM-BYTES"
        js_path = os.path.join(cls.docroot, "app.js")
        with open(js_path, "wb") as f:
            f.write(cls.js_plain)
        with open(js_path + ".gz", "wb") as f:
            f.write(cls.js_gz)
        with open(js_path + ".br", "wb") as f:
            f.write(cls.js_br)
        # Ensure compressed variants are at least as new as app.js
        now = time.time()
        os.utime(js_path, (now - 10, now - 10))
        os.utime(js_path + ".gz", (now, now))
        os.utime(js_path + ".br", (now, now))

        # Stale pre-compressed fixture: stale.js is newer than stale.js.gz / stale.js.br
        cls.stale_plain = b"console.log('fresh plain content after edit');\n"
        stale_path = os.path.join(cls.docroot, "stale.js")
        with open(stale_path + ".gz", "wb") as f:
            f.write(gzip.compress(b"old compressed"))
        with open(stale_path + ".br", "wb") as f:
            f.write(b"old-brotli")
        with open(stale_path, "wb") as f:
            f.write(cls.stale_plain)
        os.utime(stale_path + ".gz", (now - 100, now - 100))
        os.utime(stale_path + ".br", (now - 100, now - 100))
        os.utime(stale_path, (now, now))

        # Symlinked .br companion must be ignored (O_NOFOLLOW)
        cls.sym_plain = b"console.log('symlink companion check');\n"
        sym_path = os.path.join(cls.docroot, "sym.js")
        with open(sym_path, "wb") as f:
            f.write(cls.sym_plain)
        os.symlink(js_path + ".br", sym_path + ".br")

        cls.port = find_free_port()
        cls.proc = subprocess.Popen(
            [BZOT_BIN, "-p", str(cls.port), "-b", HOST, "-d", cls.docroot],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        cls.wait_listen(cls.port, cls.proc)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.proc.send_signal(signal.SIGTERM)
        out, err = cls.proc.communicate(timeout=3)
        cls.tmpdir.cleanup()
        if cls.proc.returncode != 0:
            raise AssertionError(
                f"Expected clean shutdown (exit 0), got {cls.proc.returncode}: {out} {err}"
            )

    @staticmethod
    def wait_listen(port: int, proc: subprocess.Popen) -> None:
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                out, err = proc.communicate()
                raise RuntimeError(f"bzot exited early ({proc.returncode}): {out} {err}")
            try:
                with socket.create_connection((HOST, port), timeout=0.2):
                    return
            except ConnectionRefusedError:
                time.sleep(0.05)
        proc.kill()
        raise RuntimeError("Timed out waiting for bzot to listen")

    def send_raw(self, payload: bytes, port: int | None = None) -> bytes:
        target_port = port if port is not None else self.port
        with socket.create_connection((HOST, target_port), timeout=2) as sock:
            sock.sendall(payload)
            return recv_all(sock)

    # Testing weak ETag generation, If-None-Match matching, RFC precedence over If-Modified-Since, and Basic Auth caching.
    def test_etag_and_if_none_match_precedence(self) -> None:
        status, headers, _ = parse_response(
            self.send_raw(b"GET /index.html HTTP/1.1\r\nHost: localhost\r\n\r\n")
        )
        self.assertEqual(status, "HTTP/1.1 200 OK")
        etag = headers.get("etag", "")
        self.assertTrue(etag.startswith('W/"') and etag.endswith('"'), etag)
        self.assertEqual(headers.get("accept-ranges"), "bytes")
        self.assertEqual(headers.get("vary"), "Accept-Encoding")
        last_mod = headers["last-modified"]

        strong_tag = etag[2:]
        for inm in [etag, strong_tag, f'"nope", {etag}', "*"]:
            with self.subTest(inm=inm):
                st_304, h_304, b_304 = parse_response(
                    self.send_raw(
                        f"GET /index.html HTTP/1.1\r\nHost: localhost\r\nIf-None-Match: {inm}\r\n\r\n".encode(
                            "ascii"
                        )
                    )
                )
                self.assertEqual(st_304, "HTTP/1.1 304 Not Modified")
                self.assertEqual(h_304.get("etag"), etag)
                self.assertEqual(h_304.get("last-modified"), last_mod)
                self.assertEqual(h_304.get("vary"), "Accept-Encoding")
                self.assertEqual(h_304.get("cache-control"), "public, max-age=3600")
                self.assertEqual(b_304, b"")

        # RFC 9110 precedence: mismatched If-None-Match overrides matching If-Modified-Since -> 200 OK
        st_200, _, b_200 = parse_response(
            self.send_raw(
                f"GET /index.html HTTP/1.1\r\nHost: localhost\r\n"
                f'If-None-Match: W/"wrong-tag"\r\n'
                f"If-Modified-Since: {last_mod}\r\n\r\n".encode("ascii")
            )
        )
        self.assertEqual(st_200, "HTTP/1.1 200 OK")
        self.assertEqual(b_200, b"<h1>Phase 5 Test</h1>\n")

        # Basic Auth + If-None-Match must keep Cache-Control: private, no-store on 304
        with tempfile.TemporaryDirectory() as tmp:
            htpath = os.path.join(tmp, "htpasswd")
            p_res = subprocess.run(
                [BZOT_BIN, "-P", "alice", "-A", htpath],
                input="pw123\n",
                capture_output=True,
                text=True,
                timeout=5,
            )
            self.assertEqual(p_res.returncode, 0, p_res.stderr)
            with open(os.path.join(tmp, "secret.txt"), "wb") as f:
                f.write(b"secret")
            port = find_free_port()
            proc = subprocess.Popen(
                [BZOT_BIN, "-p", str(port), "-b", HOST, "-d", tmp, "-A", htpath],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                self.wait_listen(port, proc)
                auth_hdr = b"Authorization: Basic " + base64.b64encode(b"alice:pw123") + b"\r\n"
                _, h1, _ = parse_response(
                    self.send_raw(
                        b"GET /secret.txt HTTP/1.1\r\nHost: localhost\r\n" + auth_hdr + b"\r\n",
                        port=port,
                    )
                )
                auth_etag = h1["etag"]
                st_a304, h_a304, _ = parse_response(
                    self.send_raw(
                        b"GET /secret.txt HTTP/1.1\r\nHost: localhost\r\n"
                        + auth_hdr
                        + b"If-None-Match: "
                        + auth_etag.encode("ascii")
                        + b"\r\n\r\n",
                        port=port,
                    )
                )
                self.assertEqual(st_a304, "HTTP/1.1 304 Not Modified")
                self.assertEqual(h_a304.get("cache-control"), "private, no-store")
                self.assertEqual(h_a304.get("etag"), auth_etag)
            finally:
                proc.send_signal(signal.SIGTERM)
                proc.communicate(timeout=3)

    # Testing HTTP single-range 206 Partial Content, 416 Range Not Satisfiable, If-Range, and media MIME types.
    def test_range_206_416_if_range_and_media_mime(self) -> None:
        total = len(self.sample_bytes)
        range_cases = [
            ("bytes=0-9", f"bytes 0-9/{total}", self.sample_bytes[:10]),
            ("bytes=50-", f"bytes 50-{total - 1}/{total}", self.sample_bytes[50:]),
            ("bytes=-10", f"bytes {total - 10}-{total - 1}/{total}", self.sample_bytes[-10:]),
            ("bytes=20-9999", f"bytes 20-{total - 1}/{total}", self.sample_bytes[20:]),
        ]
        for hdr_val, expected_cr, expected_body in range_cases:
            with self.subTest(range=hdr_val):
                st, hdrs, body = parse_response(
                    self.send_raw(
                        f"GET /data.bin HTTP/1.1\r\nHost: localhost\r\nRange: {hdr_val}\r\n\r\n".encode(
                            "ascii"
                        )
                    )
                )
                self.assertEqual(st, "HTTP/1.1 206 Partial Content")
                self.assertEqual(hdrs.get("content-range"), expected_cr)
                self.assertEqual(hdrs.get("content-length"), str(len(expected_body)))
                self.assertEqual(hdrs.get("accept-ranges"), "bytes")
                self.assertTrue(hdrs.get("etag", "").startswith('W/"'))
                self.assertEqual(body, expected_body)

        # Unsatisfiable ranges -> 416
        for target, rng in [
            (b"/data.bin", "bytes=9999-"),
            (b"/data.bin", "bytes=10-5"),
            (b"/data.bin", "bytes=-0"),
            (b"/empty.txt", "bytes=0-0"),
        ]:
            expected_len = 0 if target == b"/empty.txt" else total
            st_416, hdrs_416, _ = parse_response(
                self.send_raw(
                    b"GET " + target + f" HTTP/1.1\r\nHost: localhost\r\nRange: {rng}\r\n\r\n".encode("ascii")
                )
            )
            self.assertEqual(st_416, "HTTP/1.1 416 Range Not Satisfiable")
            self.assertEqual(hdrs_416.get("content-range"), f"bytes */{expected_len}")

        # Multi-range and HEAD with Range fall back to 200 OK
        st_multi, _, body_multi = parse_response(
            self.send_raw(b"GET /data.bin HTTP/1.1\r\nHost: localhost\r\nRange: bytes=0-3, 5-8\r\n\r\n")
        )
        self.assertEqual(st_multi, "HTTP/1.1 200 OK")
        self.assertEqual(body_multi, self.sample_bytes)

        st_head, hdr_head, body_head = parse_response(
            self.send_raw(b"HEAD /data.bin HTTP/1.1\r\nHost: localhost\r\nRange: bytes=0-3\r\n\r\n")
        )
        self.assertEqual(st_head, "HTTP/1.1 200 OK")
        self.assertEqual(hdr_head.get("content-length"), str(total))
        self.assertEqual(body_head, b"")

        # If-Range: exact Last-Modified -> 206; stale date or weak ETag -> 200 OK
        _, full_hdrs, _ = parse_response(
            self.send_raw(b"HEAD /data.bin HTTP/1.1\r\nHost: localhost\r\n\r\n")
        )
        st_ir_ok, _, body_ir_ok = parse_response(
            self.send_raw(
                f"GET /data.bin HTTP/1.1\r\nHost: localhost\r\n"
                f"Range: bytes=0-4\r\nIf-Range: {full_hdrs['last-modified']}\r\n\r\n".encode("ascii")
            )
        )
        self.assertEqual(st_ir_ok, "HTTP/1.1 206 Partial Content")
        self.assertEqual(body_ir_ok, self.sample_bytes[:5])

        for bad_ir in ["Sun, 06 Nov 1994 08:49:37 GMT", full_hdrs["etag"]]:
            st_ir_full, _, body_ir_full = parse_response(
                self.send_raw(
                    f"GET /data.bin HTTP/1.1\r\nHost: localhost\r\n"
                    f"Range: bytes=0-4\r\nIf-Range: {bad_ir}\r\n\r\n".encode("ascii")
                )
            )
            self.assertEqual(st_ir_full, "HTTP/1.1 200 OK")
            self.assertEqual(body_ir_full, self.sample_bytes)

        # Audio/video MIME type
        st_mp4, hdr_mp4, _ = parse_response(
            self.send_raw(b"HEAD /clip.mp4 HTTP/1.1\r\nHost: localhost\r\n\r\n")
        )
        self.assertEqual(st_mp4, "HTTP/1.1 200 OK")
        self.assertEqual(hdr_mp4.get("content-type"), "video/mp4")
        self.assertEqual(hdr_mp4.get("accept-ranges"), "bytes")

    # Testing pre-compressed .br/.gz serving, freshness check, ETag distinction, Range bypass, and -Z opt-out.
    def test_precompressed_assets_and_opt_out(self) -> None:
        # 1. Accept-Encoding: gzip, br prefers .br and preserves JS MIME type + Vary
        st_br, hdr_br, body_br = parse_response(
            self.send_raw(b"GET /app.js HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: gzip, br\r\n\r\n")
        )
        self.assertEqual(st_br, "HTTP/1.1 200 OK")
        self.assertEqual(hdr_br.get("content-encoding"), "br")
        self.assertEqual(hdr_br.get("content-type"), "application/javascript; charset=utf-8")
        self.assertEqual(hdr_br.get("vary"), "Accept-Encoding")
        self.assertIsNone(hdr_br.get("accept-ranges"))
        self.assertTrue(hdr_br.get("etag", "").endswith('-br"'))
        self.assertEqual(body_br, self.js_br)

        # 2. br;q=0 falls back to .gz with distinct -gz ETag
        st_gz, hdr_gz, body_gz = parse_response(
            self.send_raw(b"GET /app.js HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: br;q=0, gzip\r\n\r\n")
        )
        self.assertEqual(st_gz, "HTTP/1.1 200 OK")
        self.assertEqual(hdr_gz.get("content-encoding"), "gzip")
        self.assertEqual(hdr_gz.get("content-type"), "application/javascript; charset=utf-8")
        self.assertEqual(hdr_gz.get("vary"), "Accept-Encoding")
        self.assertTrue(hdr_gz.get("etag", "").endswith('-gz"'))
        self.assertEqual(body_gz, self.js_gz)
        self.assertNotEqual(hdr_br["etag"], hdr_gz["etag"])

        # 3. Identity request still emits Vary: Accept-Encoding and uncompressed ETag
        st_id, hdr_id, body_id = parse_response(
            self.send_raw(b"GET /app.js HTTP/1.1\r\nHost: localhost\r\n\r\n")
        )
        self.assertEqual(st_id, "HTTP/1.1 200 OK")
        self.assertIsNone(hdr_id.get("content-encoding"))
        self.assertEqual(hdr_id.get("vary"), "Accept-Encoding")
        self.assertEqual(hdr_id.get("accept-ranges"), "bytes")
        self.assertEqual(body_id, self.js_plain)
        self.assertNotIn(hdr_id["etag"], (hdr_br["etag"], hdr_gz["etag"]))

        # 4. Stale .br/.gz (mtime < source) and symlinked .br companions are skipped
        for path, expected_body in [(b"/stale.js", self.stale_plain), (b"/sym.js", self.sym_plain)]:
            st_s, hdr_s, body_s = parse_response(
                self.send_raw(
                    b"GET " + path + b" HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: br, gzip\r\n\r\n"
                )
            )
            self.assertEqual(st_s, "HTTP/1.1 200 OK")
            self.assertIsNone(hdr_s.get("content-encoding"))
            self.assertEqual(body_s, expected_body)

        # 5. Range + Accept-Encoding serves uncompressed 206 Partial Content
        st_rng, hdr_rng, body_rng = parse_response(
            self.send_raw(
                b"GET /app.js HTTP/1.1\r\nHost: localhost\r\n"
                b"Accept-Encoding: br, gzip\r\nRange: bytes=0-9\r\n\r\n"
            )
        )
        self.assertEqual(st_rng, "HTTP/1.1 206 Partial Content")
        self.assertIsNone(hdr_rng.get("content-encoding"))
        self.assertEqual(body_rng, self.js_plain[:10])

        # 6. Direct request to /app.js.gz is not double-encoded or varied
        st_raw_gz, hdr_raw_gz, body_raw_gz = parse_response(
            self.send_raw(b"GET /app.js.gz HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: br, gzip\r\n\r\n")
        )
        self.assertEqual(st_raw_gz, "HTTP/1.1 200 OK")
        self.assertIsNone(hdr_raw_gz.get("content-encoding"))
        self.assertIsNone(hdr_raw_gz.get("vary"))
        self.assertEqual(body_raw_gz, self.js_gz)

        # 7. -Z flag disables pre-compressed serving and omits Vary: Accept-Encoding
        port_z = find_free_port()
        proc_z = subprocess.Popen(
            [BZOT_BIN, "-p", str(port_z), "-b", HOST, "-d", self.docroot, "-Z"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            self.wait_listen(port_z, proc_z)
            st_z, hdr_z, body_z = parse_response(
                self.send_raw(
                    b"GET /app.js HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: br, gzip\r\n\r\n",
                    port=port_z,
                )
            )
            self.assertEqual(st_z, "HTTP/1.1 200 OK")
            self.assertIsNone(hdr_z.get("content-encoding"))
            self.assertIsNone(hdr_z.get("vary"))
            self.assertEqual(body_z, self.js_plain)
        finally:
            proc_z.send_signal(signal.SIGTERM)
            proc_z.communicate(timeout=3)


class BzotPrivacyLoggingIntegrationTest(unittest.TestCase):
    """End-to-end tests for -L access log modes (anon default, full, errors, none)."""

    @staticmethod
    def run_requests_with_log_mode(extra_args: list[str]) -> tuple[str, str]:
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "index.html"), "wb") as f:
                f.write(b"<h1>Privacy Test</h1>\n")
            port = find_free_port()
            proc = subprocess.Popen(
                [BZOT_BIN, "-p", str(port), "-b", HOST, "-d", tmp, *extra_args],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                deadline = time.monotonic() + 3.0
                while time.monotonic() < deadline:
                    if proc.poll() is not None:
                        out, err = proc.communicate()
                        raise RuntimeError(f"bzot exited early ({proc.returncode}): {out} {err}")
                    try:
                        with socket.create_connection((HOST, port), timeout=0.2):
                            break
                    except ConnectionRefusedError:
                        time.sleep(0.05)

                for path in [b"/?secret=123", b"/missing?token=xyz"]:
                    with socket.create_connection((HOST, port), timeout=2) as sock:
                        sock.sendall(b"GET " + path + b" HTTP/1.1\r\nHost: localhost\r\n\r\n")
                        recv_all(sock)
            finally:
                proc.send_signal(signal.SIGTERM)
                out, err = proc.communicate(timeout=3)
            if proc.returncode != 0:
                raise AssertionError(f"Expected clean shutdown (exit 0), got {proc.returncode}: {out} {err}")
            return out, err

    # Testing default anon mode, -L full, -L errors, -L none, and invalid -L rejection.
    def test_access_log_modes(self) -> None:
        # 1. Default (-L anon): /24 masked IP (127.0.0.0), query strings never logged
        out_default, _ = self.run_requests_with_log_mode([])
        access_lines = [line for line in out_default.splitlines() if " GET " in line]
        self.assertEqual(len(access_lines), 2, out_default)
        self.assertIn(" 127.0.0.0 200 GET /", access_lines[0])
        self.assertIn(" 127.0.0.0 404 GET /missing", access_lines[1])
        self.assertNotIn("127.0.0.1 ", "\n".join(access_lines))
        self.assertNotIn("secret", out_default)
        self.assertNotIn("token", out_default)

        # 2. -L full: raw peer IP (127.0.0.1)
        out_full, _ = self.run_requests_with_log_mode(["-L", "full"])
        full_lines = [line for line in out_full.splitlines() if " GET " in line]
        self.assertEqual(len(full_lines), 2, out_full)
        self.assertIn(" 127.0.0.1 200 GET /", full_lines[0])
        self.assertIn(" 127.0.0.1 404 GET /missing", full_lines[1])

        # 3. -L errors: 200 omitted, 404 logged with /24 masked IP
        out_err, _ = self.run_requests_with_log_mode(["-L", "errors"])
        err_lines = [line for line in out_err.splitlines() if " GET " in line]
        self.assertEqual(len(err_lines), 1, out_err)
        self.assertIn(" 127.0.0.0 404 GET /missing", err_lines[0])

        # 4. -L none: zero access log lines
        out_none, _ = self.run_requests_with_log_mode(["-L", "none"])
        none_lines = [line for line in out_none.splitlines() if " GET " in line]
        self.assertEqual(none_lines, [], out_none)

        # 5. Invalid -L argument fails fast
        bad_l = subprocess.run(
            [BZOT_BIN, "-L", "bogus"],
            capture_output=True,
            text=True,
            timeout=2,
        )
        self.assertNotEqual(bad_l.returncode, 0)
        self.assertIn("Invalid log mode", bad_l.stderr)


class BzotConfigFileIntegrationTest(unittest.TestCase):
    """End-to-end tests for -f bzot.conf [server] loading, CLI overrides, -I inspect, hiding, and SIGHUP."""

    @staticmethod
    def wait_listen(port: int, proc: subprocess.Popen) -> None:
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                out, err = proc.communicate()
                raise RuntimeError(f"bzot exited early ({proc.returncode}): {out} {err}")
            try:
                with socket.create_connection((HOST, port), timeout=0.2):
                    return
            except ConnectionRefusedError:
                time.sleep(0.05)
        proc.kill()
        raise RuntimeError("Timed out waiting for bzot to listen")

    @staticmethod
    def send_raw(port: int, payload: bytes) -> bytes:
        with socket.create_connection((HOST, port), timeout=2) as sock:
            sock.sendall(payload)
            return recv_all(sock)

    # Testing full [server] config loading, relative path resolution, hiding /bzot.conf and -f file, and SIGHUP.
    def test_config_file_serving_hiding_and_sighup(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = os.path.join(tmp, "site")
            os.makedirs(root)
            with open(os.path.join(root, "index.html"), "wb") as f:
                f.write(b"<html><head><title>ConfHome</title></head><body><p>AlphaConfToken</p></body></html>\n")
            with open(os.path.join(root, "app.js"), "wb") as f:
                f.write(b"console.log('plain');\n")
            with open(os.path.join(root, "app.js.gz"), "wb") as f:
                f.write(gzip.compress(b"console.log('plain');\n"))
            with open(os.path.join(root, "bzot.conf"), "wb") as f:
                f.write(b"[server]\nport = 8081\n")

            rules_path = os.path.join(root, "rules.txt")
            with open(rules_path, "w", encoding="utf-8") as f:
                f.write("/legacy /new-target 301\n")

            conf_path = os.path.join(root, "custom.conf")
            port = find_free_port()
            with open(conf_path, "w", encoding="utf-8") as f:
                f.write(
                    f"[server]\n"
                    f"bind = {HOST}\n"
                    f"port = {port}\n"
                    f"docroot = .\n"
                    f'server = "CustomConf/1"\n'
                    f"search = true\n"
                    f"redirects = rules.txt\n"
                    f"precompressed = false\n"
                    f"log = full\n"
                )

            proc = subprocess.Popen(
                [BZOT_BIN, "-f", conf_path],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                self.wait_listen(port, proc)

                # Static file + custom Server header + precompressed disabled (no Vary / Content-Encoding)
                st, hdrs, body = parse_response(
                    self.send_raw(port, b"GET /app.js HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: gzip\r\n\r\n")
                )
                self.assertEqual(st, "HTTP/1.1 200 OK")
                self.assertEqual(hdrs.get("server"), "CustomConf/1")
                self.assertIsNone(hdrs.get("content-encoding"))
                self.assertIsNone(hdrs.get("vary"))
                self.assertEqual(body, b"console.log('plain');\n")

                # Config-enabled /search works
                st_s, _, body_s = parse_response(
                    self.send_raw(port, b"GET /search?q=alphaconftoken HTTP/1.1\r\nHost: localhost\r\n\r\n")
                )
                self.assertEqual(st_s, "HTTP/1.1 200 OK")
                self.assertEqual(json.loads(body_s.decode("utf-8"))["total"], 1)

                # Config-enabled relative redirects works
                st_r, hdrs_r, _ = parse_response(
                    self.send_raw(port, b"GET /legacy HTTP/1.1\r\nHost: localhost\r\n\r\n")
                )
                self.assertEqual(st_r, "HTTP/1.1 301 Moved Permanently")
                self.assertEqual(hdrs_r.get("location"), "/new-target")

                # Both /bzot.conf and canonical -f custom.conf are hidden (404)
                for hidden in [b"/bzot.conf", b"/custom.conf"]:
                    st_h, _, _ = parse_response(
                        self.send_raw(port, b"GET " + hidden + b" HTTP/1.1\r\nHost: localhost\r\n\r\n")
                    )
                    self.assertEqual(st_h, "HTTP/1.1 404 Not Found")

                # SIGHUP hot-reloads search + redirects configured in bzot.conf
                with open(os.path.join(root, "new.html"), "wb") as f:
                    f.write(b"<html><head><title>New</title></head><body><p>BetaConfReloaded</p></body></html>\n")
                with open(rules_path, "w", encoding="utf-8") as f:
                    f.write("/legacy /new-target-v2 302\n")
                proc.send_signal(signal.SIGHUP)

                deadline = time.monotonic() + 2.0
                ok = False
                while time.monotonic() < deadline:
                    st_r2, hdrs_r2, _ = parse_response(
                        self.send_raw(port, b"GET /legacy HTTP/1.1\r\nHost: localhost\r\n\r\n")
                    )
                    _, _, body_s2 = parse_response(
                        self.send_raw(port, b"GET /search?q=betaconfreloaded HTTP/1.1\r\nHost: localhost\r\n\r\n")
                    )
                    if st_r2 == "HTTP/1.1 302 Found" and json.loads(body_s2.decode("utf-8"))["total"] == 1:
                        self.assertEqual(hdrs_r2.get("location"), "/new-target-v2")
                        ok = True
                        break
                    time.sleep(0.05)
                self.assertTrue(ok, "Timed out waiting for SIGHUP reload of config-defined search/redirects")
            finally:
                proc.send_signal(signal.SIGTERM)
                out, err = proc.communicate(timeout=3)

            self.assertEqual(proc.returncode, 0, err)
            self.assertIn(" 127.0.0.1 200 GET /app.js", out)

    # Testing CLI flag precedence both before and after -f, plus -I resolved paths and error checks.
    def test_config_cli_overrides_inspect_and_validation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_real = os.path.realpath(tmp)
            root = os.path.join(tmp_real, "site")
            os.makedirs(root)
            with open(os.path.join(root, "index.html"), "wb") as f:
                f.write(b"<h1>Override</h1>\n")
            with open(os.path.join(tmp_real, "rules.txt"), "w", encoding="utf-8") as f:
                f.write("/go /dest 301\n")

            conf_port = find_free_port()
            cli_port = find_free_port()
            conf_path = os.path.join(tmp_real, "bzot.conf")
            with open(conf_path, "w", encoding="utf-8") as f:
                f.write(
                    f"[server]\n"
                    f"bind = {HOST}\n"
                    f"port = {conf_port}\n"
                    f"docroot = site\n"
                    f'server = "FromConfig"\n'
                    f"redirects = rules.txt\n"
                    f"log = full\n"
                )

            # 1. Inspect (-f -I -t) prints full resolved paths for every relative path
            ins = subprocess.run(
                [BZOT_BIN, "-f", "bzot.conf", "-I", "-t", "/go"],
                cwd=tmp_real,
                capture_output=True,
                text=True,
                timeout=3,
            )
            self.assertEqual(ins.returncode, 0, ins.stderr)
            self.assertIn(f"Configuration inspection for {conf_path}:", ins.stdout)
            self.assertIn(f"Docroot           : {root}", ins.stdout)
            self.assertIn(f"Redirects         : {os.path.join(tmp_real, 'rules.txt')}", ins.stdout)
            self.assertIn(f"Redirects inspection for {os.path.join(tmp_real, 'rules.txt')}:", ins.stdout)
            self.assertIn('Test: "/go" -> 301 /dest (line 1)', ins.stdout)

            # 2. CLI flags override bzot.conf regardless of whether passed before or after -f
            proc = subprocess.Popen(
                [BZOT_BIN, "-p", str(cli_port), "-f", conf_path, "-s", "", "-L", "none", "-S"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                self.wait_listen(cli_port, proc)
                st, hdrs, _ = parse_response(
                    self.send_raw(cli_port, b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
                )
                self.assertEqual(st, "HTTP/1.1 200 OK")
                self.assertIsNone(hdrs.get("server"))

                st_s, _, body_s = parse_response(
                    self.send_raw(cli_port, b"GET /search?q=override HTTP/1.1\r\nHost: localhost\r\n\r\n")
                )
                self.assertEqual(st_s, "HTTP/1.1 200 OK")
                self.assertEqual(json.loads(body_s.decode("utf-8"))["total"], 1)
            finally:
                proc.send_signal(signal.SIGTERM)
                out, err = proc.communicate(timeout=3)

            self.assertEqual(proc.returncode, 0, err)
            self.assertNotIn(" GET ", out)

            # 3. -I fails clearly when a configured relative file is inaccessible/missing
            bad_rel_conf = os.path.join(tmp_real, "missing_ref.conf")
            with open(bad_rel_conf, "w", encoding="utf-8") as f:
                f.write("[server]\ndocroot = site\nauth_file = nonexistent.htpasswd\n")
            bad_ins = subprocess.run(
                [BZOT_BIN, "-f", bad_rel_conf, "-I"],
                capture_output=True,
                text=True,
                timeout=3,
            )
            self.assertNotEqual(bad_ins.returncode, 0)
            self.assertIn("auth_file", bad_ins.stderr)

            # 4. -f and -P are incompatible
            bad_fp = subprocess.run(
                [BZOT_BIN, "-f", conf_path, "-P", "alice"],
                capture_output=True,
                text=True,
                timeout=3,
            )
            self.assertNotEqual(bad_fp.returncode, 0)
            self.assertIn("-f", bad_fp.stderr)
            self.assertIn("-P", bad_fp.stderr)

            # 4b. Eager CLI -b IPv4 validation catches bad addresses even under -I
            bad_bind = subprocess.run(
                [BZOT_BIN, "-f", conf_path, "-b", "not-an-ip", "-I"],
                capture_output=True,
                text=True,
                timeout=3,
            )
            self.assertNotEqual(bad_bind.returncode, 0)
            self.assertIn("Invalid bind address", bad_bind.stderr)

            # 5. Cross-field validation after merge: auth_realm without auth_file fails, passes if -A supplied
            realm_only_conf = os.path.join(tmp_real, "realm_only.conf")
            with open(realm_only_conf, "w", encoding="utf-8") as f:
                f.write('[server]\ndocroot = site\nauth_realm = "Members"\n')
            bad_realm = subprocess.run(
                [BZOT_BIN, "-f", realm_only_conf, "-I"],
                capture_output=True,
                text=True,
                timeout=3,
            )
            self.assertNotEqual(bad_realm.returncode, 0)
            self.assertIn("-A", bad_realm.stderr)

            htpath = os.path.join(tmp_real, "htpasswd")
            p_res = subprocess.run(
                [BZOT_BIN, "-P", "alice", "-A", htpath],
                input="pw123\n",
                capture_output=True,
                text=True,
                timeout=5,
            )
            self.assertEqual(p_res.returncode, 0, p_res.stderr)
            ok_realm = subprocess.run(
                [BZOT_BIN, "-f", realm_only_conf, "-A", htpath, "-I"],
                capture_output=True,
                text=True,
                timeout=3,
            )
            self.assertEqual(ok_realm.returncode, 0, ok_realm.stderr)
            self.assertIn('Auth file         :', ok_realm.stdout)
            self.assertIn('(realm: "Members")', ok_realm.stdout)


class BzotVhostsIntegrationTest(unittest.TestCase):
    def wait_listen(self, port: int, proc: subprocess.Popen[str]) -> None:
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                out, err = proc.communicate(timeout=1)
                self.fail(f"bzot exited early ({proc.returncode}): {out}\n{err}")
            try:
                with socket.create_connection((HOST, port), timeout=0.2):
                    return
            except OSError:
                time.sleep(0.02)
        self.fail(f"Server did not listen on {HOST}:{port}")

    def wait_tls_listen(
        self, port: int, proc: subprocess.Popen[str], server_hostname: str, ctx: ssl.SSLContext
    ) -> None:
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                out, err = proc.communicate(timeout=1)
                self.fail(f"bzot TLS exited early ({proc.returncode}): {out}\n{err}")
            try:
                with socket.create_connection((HOST, port), timeout=0.3) as raw:
                    with ctx.wrap_socket(raw, server_hostname=server_hostname):
                        return
            except (ConnectionRefusedError, TimeoutError):
                time.sleep(0.02)
            except ssl.SSLError:
                return
        self.fail(f"TLS server did not listen on {HOST}:{port}")

    def send_raw(self, port: int, payload: bytes) -> bytes:
        with socket.create_connection((HOST, port), timeout=3) as sock:
            sock.sendall(payload)
            return recv_all(sock)

    def send_tls(
        self,
        port: int,
        payload: bytes,
        server_hostname: str | None,
        ctx: ssl.SSLContext,
    ) -> tuple[bytes, str | None]:
        with socket.create_connection((HOST, port), timeout=3) as raw:
            with ctx.wrap_socket(raw, server_hostname=server_hostname) as ssock:
                der = ssock.getpeercert(binary_form=True)
                pem = ssl.DER_cert_to_PEM_cert(der).strip() if der else None
                ssock.sendall(payload)
                return recv_all(ssock), pem

    # Testing HTTP multi-site routing, per-site auth/search/redirects, domain redirect, 421, and access logs.
    def test_vhosts_http_routing_redirects_auth_search_and_logs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_real = os.path.realpath(tmp)
            site_a = os.path.join(tmp_real, "site_a")
            site_b = os.path.join(tmp_real, "site_b")
            os.makedirs(site_a)
            os.makedirs(site_b)

            with open(os.path.join(site_a, "index.html"), "wb") as f:
                f.write(b"<title>AlphaHome</title><p>alphaonly</p>\n")
            with open(os.path.join(site_b, "index.html"), "wb") as f:
                f.write(b"<title>BetaHome</title><p>betaonly</p>\n")

            htpath = os.path.join(tmp_real, "site_a.htpasswd")
            p_res = subprocess.run(
                [BZOT_BIN, "-P", "alice", "-A", htpath],
                input="secret12\n",
                capture_output=True,
                text=True,
                timeout=5,
            )
            self.assertEqual(p_res.returncode, 0, p_res.stderr)

            redir_a = os.path.join(tmp_real, "redir_a.txt")
            with open(redir_a, "w", encoding="utf-8") as f:
                f.write("/old /new 302\n")

            redir_b_in_a = os.path.join(site_a, "secret_b_redirects.txt")
            with open(redir_b_in_a, "w", encoding="utf-8") as f:
                f.write("/b-old /b-new 301\n")

            port = find_free_port()
            conf_path = os.path.join(tmp_real, "bzot.conf")
            with open(conf_path, "w", encoding="utf-8") as f:
                f.write(
                    f"[server]\n"
                    f"bind = {HOST}\n"
                    f"port = {port}\n"
                    f"log = full\n"
                    f"\n"
                    f"[site Cica.LI WWW.Cica.LI]\n"
                    f"redirect = https://site-a.test/\n"
                    f"redirect_status = 301\n"
                    f"\n"
                    f"[site site-a.test]\n"
                    f"docroot = site_a\n"
                    f"search = true\n"
                    f"redirects = redir_a.txt\n"
                    f"auth_file = site_a.htpasswd\n"
                    f'auth_realm = "Site A"\n'
                    f"\n"
                    f"[site site-b.test]\n"
                    f"docroot = site_b\n"
                    f"redirects = site_a/secret_b_redirects.txt\n"
                )

            proc = subprocess.Popen(
                [BZOT_BIN, "-f", conf_path],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                self.wait_listen(port, proc)

                # 1. Domain-level redirect (both primary host and alias), preserving path & query
                st, hdrs, _ = parse_response(
                    self.send_raw(
                        port,
                        f"GET /posts/a?x=1 HTTP/1.1\r\nHost: CICA.LI:{port}\r\n\r\n".encode(),
                    )
                )
                self.assertEqual(st, "HTTP/1.1 301 Moved Permanently")
                self.assertEqual(hdrs.get("location"), "https://site-a.test/posts/a?x=1")

                st_w, hdrs_w, _ = parse_response(
                    self.send_raw(port, b"GET / HTTP/1.1\r\nHost: www.cica.li\r\n\r\n")
                )
                self.assertEqual(st_w, "HTTP/1.1 301 Moved Permanently")
                self.assertEqual(hdrs_w.get("location"), "https://site-a.test/")

                # 2. Site A enforces Basic Auth, has search + redirects
                st_unauth, hdrs_unauth, _ = parse_response(
                    self.send_raw(port, b"GET / HTTP/1.1\r\nHost: site-a.test\r\n\r\n")
                )
                self.assertEqual(st_unauth, "HTTP/1.1 401 Unauthorized")
                self.assertIn('Basic realm="Site A"', hdrs_unauth.get("www-authenticate", ""))

                cred = base64.b64encode(b"alice:secret12").decode("ascii")
                st_a, _, body_a = parse_response(
                    self.send_raw(
                        port,
                        f"GET / HTTP/1.1\r\nHost: site-a.test\r\nAuthorization: Basic {cred}\r\n\r\n".encode(),
                    )
                )
                self.assertEqual(st_a, "HTTP/1.1 200 OK")
                self.assertIn(b"AlphaHome", body_a)

                st_as, _, body_as = parse_response(
                    self.send_raw(
                        port,
                        f"GET /search?q=alphaonly HTTP/1.1\r\nHost: site-a.test\r\nAuthorization: Basic {cred}\r\n\r\n".encode(),
                    )
                )
                self.assertEqual(st_as, "HTTP/1.1 200 OK")
                self.assertEqual(json.loads(body_as.decode("utf-8"))["total"], 1)

                st_ar, hdrs_ar, _ = parse_response(
                    self.send_raw(
                        port,
                        f"GET /old?k=2 HTTP/1.1\r\nHost: site-a.test\r\nAuthorization: Basic {cred}\r\n\r\n".encode(),
                    )
                )
                self.assertEqual(st_ar, "HTTP/1.1 302 Found")
                self.assertEqual(hdrs_ar.get("location"), "/new?k=2")

                # Protected cross-site _redirects and -f bzot.conf return 404
                st_hide, _, _ = parse_response(
                    self.send_raw(
                        port,
                        f"GET /secret_b_redirects.txt HTTP/1.1\r\nHost: site-a.test\r\nAuthorization: Basic {cred}\r\n\r\n".encode(),
                    )
                )
                self.assertEqual(st_hide, "HTTP/1.1 404 Not Found")

                # 3. Site B is open (no auth), search disabled (/search -> 404), has own redirects
                st_b, _, body_b = parse_response(
                    self.send_raw(port, b"GET / HTTP/1.1\r\nHost: SITE-B.TEST\r\n\r\n")
                )
                self.assertEqual(st_b, "HTTP/1.1 200 OK")
                self.assertIn(b"BetaHome", body_b)

                st_bs, _, _ = parse_response(
                    self.send_raw(port, b"GET /search?q=betaonly HTTP/1.1\r\nHost: site-b.test\r\n\r\n")
                )
                self.assertEqual(st_bs, "HTTP/1.1 404 Not Found")

                st_br, hdrs_br, _ = parse_response(
                    self.send_raw(port, b"GET /b-old HTTP/1.1\r\nHost: site-b.test\r\n\r\n")
                )
                self.assertEqual(st_br, "HTTP/1.1 301 Moved Permanently")
                self.assertEqual(hdrs_br.get("location"), "/b-new")

                # 4. Unknown Host and HTTP/1.0 missing Host both return 421 Misdirected Request
                st_421, _, _ = parse_response(
                    self.send_raw(port, b"GET / HTTP/1.1\r\nHost: alien.example\r\n\r\n")
                )
                self.assertEqual(st_421, "HTTP/1.1 421 Misdirected Request")

                st_10, _, _ = parse_response(self.send_raw(port, b"GET / HTTP/1.0\r\n\r\n"))
                self.assertEqual(st_10, "HTTP/1.1 421 Misdirected Request")

                st_post_alien, _, _ = parse_response(
                    self.send_raw(port, b"POST / HTTP/1.1\r\nHost: alien.example\r\n\r\n")
                )
                self.assertEqual(st_post_alien, "HTTP/1.1 421 Misdirected Request")

                st_post_redir, hdrs_post_redir, _ = parse_response(
                    self.send_raw(port, b"POST /submit HTTP/1.1\r\nHost: Cica.LI\r\n\r\n")
                )
                self.assertEqual(st_post_redir, "HTTP/1.1 301 Moved Permanently")
                self.assertEqual(hdrs_post_redir.get("location"), "https://site-a.test/submit")
            finally:
                proc.send_signal(signal.SIGTERM)
                out, err = proc.communicate(timeout=3)

            self.assertEqual(proc.returncode, 0, err)
            self.assertIn(" cica.li 301 GET /posts/a", out)
            self.assertIn(" site-b.test 200 GET /", out)
            self.assertIn(" alien.example 421 GET /", out)
            self.assertIn(" alien.example 421 POST /", out)
            self.assertIn(" cica.li 301 POST /submit", out)
            self.assertIn(" - 421 GET /", out)

    # Testing strict CLI/config rejection and offline -I / -I -t URL inspection for [site].
    def test_vhosts_cli_validation_and_inspect(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_real = os.path.realpath(tmp)
            a_dir = os.path.join(tmp_real, "a")
            os.makedirs(a_dir)
            with open(os.path.join(a_dir, "index.html"), "wb") as f:
                f.write(b"<title>A</title><p>vhostmatch</p>\n")
            with open(os.path.join(tmp_real, "r_a.txt"), "w", encoding="utf-8") as f:
                f.write("/from /to 302\n")

            conf_path = os.path.join(tmp_real, "vhosts.conf")
            with open(conf_path, "w", encoding="utf-8") as f:
                f.write(
                    "[server]\n"
                    "port = 8081\n"
                    "\n"
                    "[site go.test]\n"
                    "redirect = https://a.test\n"
                    "redirect_status = 307\n"
                    "\n"
                    "[site a.test]\n"
                    "docroot = a\n"
                    "search = true\n"
                    "redirects = r_a.txt\n"
                )

            # Site-scoped CLI flags fail fast when [site] blocks exist
            for flag_args in [
                ["-d", a_dir],
                ["-S"],
                ["-r", os.path.join(tmp_real, "r_a.txt")],
                ["-A", os.path.join(tmp_real, "htpasswd")],
                ["-R", "Realm"],
                ["-Z"],
            ]:
                bad = subprocess.run(
                    [BZOT_BIN, "-f", conf_path, *flag_args, "-I"],
                    capture_output=True,
                    text=True,
                    timeout=3,
                )
                self.assertNotEqual(bad.returncode, 0, flag_args)
                self.assertIn("[site]", bad.stderr)

            # Site-scoped key in [server] with [site] fails fast
            bad_server_conf = os.path.join(tmp_real, "bad_server.conf")
            with open(bad_server_conf, "w", encoding="utf-8") as f:
                f.write("[server]\ndocroot = a\n[site a.test]\ndocroot = a\n")
            res_srv = subprocess.run(
                [BZOT_BIN, "-f", bad_server_conf, "-I"],
                capture_output=True,
                text=True,
                timeout=3,
            )
            self.assertNotEqual(res_srv.returncode, 0)
            self.assertIn("[server]", res_srv.stderr)

            # Mixed HTTP/HTTPS sites fail fast
            cert_a = os.path.join(tmp_real, "a.pem")
            key_a = os.path.join(tmp_real, "a.key")
            subprocess.run(
                [
                    "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                    "-keyout", key_a, "-out", cert_a, "-days", "1", "-subj", "/CN=a.test",
                ],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            mixed_conf = os.path.join(tmp_real, "mixed.conf")
            with open(mixed_conf, "w", encoding="utf-8") as f:
                f.write(
                    "[server]\n"
                    "[site a.test]\ndocroot = a\ntls_cert = a.pem\ntls_key = a.key\n"
                    "[site go.test]\nredirect = https://a.test\n"
                )
            res_mix = subprocess.run(
                [BZOT_BIN, "-f", mixed_conf, "-I"],
                capture_output=True,
                text=True,
                timeout=3,
            )
            self.assertNotEqual(res_mix.returncode, 0)
            self.assertIn("mix HTTP and HTTPS", res_mix.stderr)

            # Valid -f -I and -I -t <url> inspect scenarios
            ins1 = subprocess.run(
                [BZOT_BIN, "-f", conf_path, "-I", "-t", "https://go.test/hello?a=1"],
                capture_output=True,
                text=True,
                timeout=3,
            )
            self.assertEqual(ins1.returncode, 0, ins1.stderr)
            self.assertIn("[site go.test]", ins1.stdout)
            self.assertIn("[site a.test]", ins1.stdout)
            self.assertIn("307 https://a.test/hello?a=1 (site redirect)", ins1.stdout)

            ins2 = subprocess.run(
                [BZOT_BIN, "-f", conf_path, "-I", "-t", "http://a.test/from?q=9"],
                capture_output=True,
                text=True,
                timeout=3,
            )
            self.assertEqual(ins2.returncode, 0, ins2.stderr)
            self.assertIn("302 /to?q=9 (line 1)", ins2.stdout)

            ins3 = subprocess.run(
                [BZOT_BIN, "-f", conf_path, "-I", "-t", "http://a.test/search?q=vhostmatch"],
                capture_output=True,
                text=True,
                timeout=3,
            )
            self.assertEqual(ins3.returncode, 0, ins3.stderr)
            self.assertIn('Query: "vhostmatch" (1 total matches', ins3.stdout)

            ins4 = subprocess.run(
                [BZOT_BIN, "-f", conf_path, "-I", "-t", "http://unknown.test/"],
                capture_output=True,
                text=True,
                timeout=3,
            )
            self.assertEqual(ins4.returncode, 0, ins4.stderr)
            self.assertIn("421 Misdirected Request", ins4.stdout)

    # Testing SIGHUP hot-reloading search indexes and redirects across multiple [site] blocks.
    def test_vhosts_sighup_hot_reload(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_real = os.path.realpath(tmp)
            a_dir = os.path.join(tmp_real, "a")
            b_dir = os.path.join(tmp_real, "b")
            os.makedirs(a_dir)
            os.makedirs(b_dir)

            with open(os.path.join(a_dir, "index.html"), "wb") as f:
                f.write(b"<title>A1</title><p>initialword</p>\n")
            with open(os.path.join(b_dir, "index.html"), "wb") as f:
                f.write(b"<title>B1</title>\n")
            redir_b = os.path.join(tmp_real, "r_b.txt")
            with open(redir_b, "w", encoding="utf-8") as f:
                f.write("/x /y1 301\n")

            port = find_free_port()
            conf_path = os.path.join(tmp_real, "bzot.conf")
            with open(conf_path, "w", encoding="utf-8") as f:
                f.write(
                    f"[server]\n"
                    f"bind = {HOST}\n"
                    f"port = {port}\n"
                    f"log = none\n"
                    f"\n"
                    f"[site a.test]\n"
                    f"docroot = a\n"
                    f"search = true\n"
                    f"\n"
                    f"[site b.test]\n"
                    f"docroot = b\n"
                    f"redirects = r_b.txt\n"
                )

            proc = subprocess.Popen(
                [BZOT_BIN, "-f", conf_path],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                self.wait_listen(port, proc)

                # Mutate both sites' files and send SIGHUP
                with open(os.path.join(a_dir, "index.html"), "wb") as f:
                    f.write(b"<title>A2</title><p>reloadedvhosttoken</p>\n")
                with open(redir_b, "w", encoding="utf-8") as f:
                    f.write("/x /y2 302\n")

                proc.send_signal(signal.SIGHUP)

                deadline = time.monotonic() + 3.0
                while time.monotonic() < deadline:
                    _, _, body = parse_response(
                        self.send_raw(
                            port, b"GET /search?q=reloadedvhosttoken HTTP/1.1\r\nHost: a.test\r\n\r\n"
                        )
                    )
                    if json.loads(body.decode("utf-8"))["total"] == 1:
                        break
                    time.sleep(0.05)

                st_b, hdrs_b, _ = parse_response(
                    self.send_raw(port, b"GET /x HTTP/1.1\r\nHost: b.test\r\n\r\n")
                )
                self.assertEqual(st_b, "HTTP/1.1 302 Found")
                self.assertEqual(hdrs_b.get("location"), "/y2")
            finally:
                proc.send_signal(signal.SIGTERM)
                out, err = proc.communicate(timeout=3)

            self.assertEqual(proc.returncode, 0, err)
            self.assertIn("[a.test] Search index reloaded:", out)
            self.assertIn("[b.test] Redirects reloaded:", out)

    # Testing TLS SNI certificate selection, per-site mTLS isolation, SNI/Host 421, and shared [server] cert.
    @unittest.skipUnless(bzot_has_tls(), "Binary built without TLS support (TLS=0)")
    def test_vhosts_sni_certs_mtls_and_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_real = os.path.realpath(tmp)
            a_dir = os.path.join(tmp_real, "a")
            b_dir = os.path.join(tmp_real, "b")
            os.makedirs(a_dir)
            os.makedirs(b_dir)
            with open(os.path.join(a_dir, "index.html"), "wb") as f:
                f.write(b"<h1>Site A TLS</h1>\n")
            with open(os.path.join(b_dir, "index.html"), "wb") as f:
                f.write(b"<h1>Site B mTLS</h1>\n")

            cert_a = os.path.join(tmp_real, "a.pem")
            key_a = os.path.join(tmp_real, "a.key")
            cert_b = os.path.join(tmp_real, "b.pem")
            key_b = os.path.join(tmp_real, "b.key")
            ca_cert = os.path.join(tmp_real, "ca.pem")
            ca_key = os.path.join(tmp_real, "ca.key")
            cli_csr = os.path.join(tmp_real, "cli.csr")
            cli_cert = os.path.join(tmp_real, "cli.pem")
            cli_key = os.path.join(tmp_real, "cli.key")

            for cmd in [
                ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                 "-keyout", key_a, "-out", cert_a, "-days", "1", "-subj", "/CN=site-a.test"],
                ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                 "-keyout", key_b, "-out", cert_b, "-days", "1", "-subj", "/CN=site-b.test"],
                ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                 "-keyout", ca_key, "-out", ca_cert, "-days", "1", "-subj", "/CN=SiteB-CA"],
                ["openssl", "req", "-newkey", "rsa:2048", "-nodes",
                 "-keyout", cli_key, "-out", cli_csr, "-subj", "/CN=SiteB-Client"],
                ["openssl", "x509", "-req", "-in", cli_csr, "-CA", ca_cert, "-CAkey", ca_key,
                 "-CAcreateserial", "-out", cli_cert, "-days", "1"],
            ]:
                subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

            with open(cert_a, "r", encoding="utf-8") as f:
                pem_a = f.read().strip()
            with open(cert_b, "r", encoding="utf-8") as f:
                pem_b = f.read().strip()

            port = find_free_port()
            conf_path = os.path.join(tmp_real, "sni.conf")
            with open(conf_path, "w", encoding="utf-8") as f:
                f.write(
                    f"[server]\n"
                    f"bind = {HOST}\n"
                    f"port = {port}\n"
                    f"log = none\n"
                    f"\n"
                    f"[site site-a.test]\n"
                    f"docroot = a\n"
                    f"tls_cert = a.pem\n"
                    f"tls_key = a.key\n"
                    f"\n"
                    f"[site site-b.test]\n"
                    f"docroot = b\n"
                    f"tls_cert = b.pem\n"
                    f"tls_key = b.key\n"
                    f"tls_client_ca = ca.pem\n"
                )

            anon_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            anon_ctx.check_hostname = False
            anon_ctx.verify_mode = ssl.CERT_NONE

            mtls_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            mtls_ctx.check_hostname = False
            mtls_ctx.verify_mode = ssl.CERT_NONE
            mtls_ctx.load_cert_chain(certfile=cli_cert, keyfile=cli_key)

            proc = subprocess.Popen(
                [BZOT_BIN, "-f", conf_path],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                self.wait_tls_listen(port, proc, "site-a.test", anon_ctx)

                # 1. SNI site-a.test serves cert A and needs no client cert
                raw_a, got_pem_a = self.send_tls(
                    port, b"GET / HTTP/1.1\r\nHost: site-a.test\r\n\r\n", "site-a.test", anon_ctx
                )
                self.assertEqual(got_pem_a, pem_a)
                st_a, _, body_a = parse_response(raw_a)
                self.assertEqual(st_a, "HTTP/1.1 200 OK")
                self.assertIn(b"Site A TLS", body_a)

                # 2. SNI site-b.test without client cert fails TLS handshake / verification
                rejected = False
                try:
                    raw_no_cert, _ = self.send_tls(
                        port, b"GET / HTTP/1.1\r\nHost: site-b.test\r\n\r\n", "site-b.test", anon_ctx
                    )
                    if not raw_no_cert:
                        rejected = True
                except (ssl.SSLError, OSError):
                    rejected = True
                self.assertTrue(rejected, "site-b.test must reject clients without valid mTLS cert")

                # 3. SNI site-b.test with valid client cert serves cert B and 200 OK
                raw_b, got_pem_b = self.send_tls(
                    port, b"GET / HTTP/1.1\r\nHost: site-b.test\r\n\r\n", "site-b.test", mtls_ctx
                )
                self.assertEqual(got_pem_b, pem_b)
                st_b, _, body_b = parse_response(raw_b)
                self.assertEqual(st_b, "HTTP/1.1 200 OK")
                self.assertIn(b"Site B mTLS", body_b)

                # 4. SNI vs Host mismatch (SNI site-a.test, Host: site-b.test) -> 421 Misdirected Request
                raw_mis, _ = self.send_tls(
                    port, b"GET / HTTP/1.1\r\nHost: site-b.test\r\n\r\n", "site-a.test", anon_ctx
                )
                st_mis, _, _ = parse_response(raw_mis)
                self.assertEqual(st_mis, "HTTP/1.1 421 Misdirected Request")

                # 5. Unknown SNI and missing SNI are rejected at handshake
                for bad_sni in ["alien.test", None]:
                    with self.assertRaises((ssl.SSLError, OSError)):
                        self.send_tls(
                            port, b"GET / HTTP/1.1\r\nHost: site-a.test\r\n\r\n", bad_sni, anon_ctx
                        )
            finally:
                proc.send_signal(signal.SIGTERM)
                _, err = proc.communicate(timeout=3)
            self.assertEqual(proc.returncode, 0, err)

            # 6. Shared [server] tls_cert / tls_key works cleanly across multiple [site] blocks
            shared_port = find_free_port()
            shared_conf = os.path.join(tmp_real, "shared_tls.conf")
            with open(shared_conf, "w", encoding="utf-8") as f:
                f.write(
                    f"[server]\n"
                    f"bind = {HOST}\n"
                    f"port = {shared_port}\n"
                    f"tls_cert = a.pem\n"
                    f"tls_key = a.key\n"
                    f"log = none\n"
                    f"\n"
                    f"[site site-a.test]\n"
                    f"docroot = a\n"
                    f"\n"
                    f"[site site-b.test]\n"
                    f"docroot = b\n"
                )

            proc2 = subprocess.Popen(
                [BZOT_BIN, "-f", shared_conf],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                self.wait_tls_listen(shared_port, proc2, "site-a.test", anon_ctx)
                raw_s, got_pem_s = self.send_tls(
                    shared_port,
                    b"GET / HTTP/1.1\r\nHost: site-b.test\r\n\r\n",
                    "site-b.test",
                    anon_ctx,
                )
                self.assertEqual(got_pem_s, pem_a)
                st_s, _, body_s = parse_response(raw_s)
                self.assertEqual(st_s, "HTTP/1.1 200 OK")
                self.assertIn(b"Site B mTLS", body_s)
            finally:
                proc2.send_signal(signal.SIGTERM)
                _, err2 = proc2.communicate(timeout=3)
            self.assertEqual(proc2.returncode, 0, err2)


class BzotIPv6Test(unittest.TestCase):
    # Checks whether the host kernel/sandbox allows binding IPv6 loopback (::1).
    @staticmethod
    def ipv6_loopback_available() -> bool:
        try:
            with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as s:
                s.bind(("::1", 0))
                return True
        except OSError:
            return False

    # Finds a free TCP port on the requested address family/host.
    @staticmethod
    def find_free_port_family(family: int, bind_host: str) -> int:
        with socket.socket(family, socket.SOCK_STREAM) as s:
            if family == socket.AF_INET6 and bind_host == "::":
                s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
            s.bind((bind_host, 0))
            return s.getsockname()[1]

    # Waits until a TCP port accepts connections on the given family and host.
    @staticmethod
    def wait_listen(family: int, host: str, port: int, proc: subprocess.Popen[str]) -> None:
        deadline = time.time() + 3.0
        while time.time() < deadline:
            if proc.poll() is not None:
                raise RuntimeError(f"bzot exited early: {proc.stderr.read()}")
            try:
                with socket.create_connection((host, port), timeout=0.2):
                    return
            except OSError:
                time.sleep(0.05)
        raise RuntimeError(f"bzot did not open {host}:{port}")

    # Sends a raw HTTP request over AF_INET or AF_INET6 and returns parsed response.
    @staticmethod
    def send_raw_family(family: int, host: str, port: int, payload: bytes) -> tuple[str, dict[str, str], bytes]:
        with socket.socket(family, socket.SOCK_STREAM) as s:
            s.settimeout(3.0)
            s.connect((host, port))
            s.sendall(payload)
            return parse_response(recv_all(s))

    # Testing -I formatting for [::]:port, IPv6-only ::1, dual-stack ::, and IPv6 TLS.
    def test_ipv6_and_dual_stack_serving(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "index.html"), "wb") as f:
                f.write(b"<h1>IPv6 OK</h1>\n")
            conf_path = os.path.join(tmp, "v6.conf")
            with open(conf_path, "w", encoding="utf-8") as f:
                f.write(f"[server]\nbind = ::\nport = 8081\ndocroot = {tmp}\n")

            ins = subprocess.run(
                [BZOT_BIN, "-f", conf_path, "-I"],
                capture_output=True,
                text=True,
                timeout=3,
            )
            self.assertEqual(ins.returncode, 0, ins.stderr)
            self.assertIn("Listen            : [::]:8081 (http)", ins.stdout)

            if not self.ipv6_loopback_available():
                self.skipTest("IPv6 loopback (::1) not available in this environment")

            # 1. Specific IPv6 bind (::1) is IPv6-only and logs /48 anon vs full ::1
            for log_mode, expected_ip in (("anon", " :: 200 GET /"), ("full", " ::1 200 GET /")):
                port = self.find_free_port_family(socket.AF_INET6, "::1")
                proc = subprocess.Popen(
                    [BZOT_BIN, "-p", str(port), "-b", "::1", "-d", tmp, "-L", log_mode],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                try:
                    self.wait_listen(socket.AF_INET6, "::1", port, proc)
                    st, _, body = self.send_raw_family(
                        socket.AF_INET6,
                        "::1",
                        port,
                        f"GET / HTTP/1.1\r\nHost: [::1]:{port}\r\n\r\n".encode(),
                    )
                    self.assertEqual(st, "HTTP/1.1 200 OK")
                    self.assertIn(b"IPv6 OK", body)

                    st_abs, _, _ = self.send_raw_family(
                        socket.AF_INET6,
                        "::1",
                        port,
                        f"GET http://[::1]:{port}/ HTTP/1.1\r\nHost: [0:0::1]:{port}\r\n\r\n".encode(),
                    )
                    self.assertEqual(st_abs, "HTTP/1.1 200 OK")

                    with self.assertRaises(OSError):
                        with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                            pass
                finally:
                    proc.send_signal(signal.SIGTERM)
                    out, err = proc.communicate(timeout=3)
                self.assertEqual(proc.returncode, 0, err)
                self.assertIn(f"http://[::1]:{port}", out)
                self.assertIn(expected_ip, out)

            # 2. Dual-stack wildcard (::) accepts both IPv6 (::1) and IPv4 (127.0.0.1)
            for log_mode, expected_v4 in (("anon", " 127.0.0.0 200 GET /"), ("full", " 127.0.0.1 200 GET /")):
                ds_port = self.find_free_port_family(socket.AF_INET6, "::")
                proc = subprocess.Popen(
                    [BZOT_BIN, "-p", str(ds_port), "-b", "::", "-d", tmp, "-L", log_mode],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                try:
                    self.wait_listen(socket.AF_INET6, "::1", ds_port, proc)
                    st6, _, _ = self.send_raw_family(
                        socket.AF_INET6,
                        "::1",
                        ds_port,
                        f"GET / HTTP/1.1\r\nHost: [::1]:{ds_port}\r\n\r\n".encode(),
                    )
                    self.assertEqual(st6, "HTTP/1.1 200 OK")

                    st4, _, body4 = self.send_raw_family(
                        socket.AF_INET,
                        "127.0.0.1",
                        ds_port,
                        f"GET / HTTP/1.1\r\nHost: 127.0.0.1:{ds_port}\r\n\r\n".encode(),
                    )
                    self.assertEqual(st4, "HTTP/1.1 200 OK")
                    self.assertIn(b"IPv6 OK", body4)
                finally:
                    proc.send_signal(signal.SIGTERM)
                    out, err = proc.communicate(timeout=3)
                self.assertEqual(proc.returncode, 0, err)
                self.assertIn(f"http://[::]:{ds_port}", out)
                self.assertIn(expected_v4, out)

            # 3. HTTPS over IPv6 when TLS=1
            if bzot_has_tls():
                cert_path = os.path.join(tmp, "cert.pem")
                key_path = os.path.join(tmp, "key.pem")
                subprocess.run(
                    ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                     "-keyout", key_path, "-out", cert_path, "-days", "1", "-subj", "/CN=localhost"],
                    check=True,
                    capture_output=True,
                )
                tls_port = self.find_free_port_family(socket.AF_INET6, "::1")
                proc = subprocess.Popen(
                    [BZOT_BIN, "-p", str(tls_port), "-b", "::1", "-d", tmp,
                     "-c", cert_path, "-k", key_path, "-L", "none"],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                try:
                    self.wait_listen(socket.AF_INET6, "::1", tls_port, proc)
                    ctx = ssl.create_default_context()
                    ctx.check_hostname = False
                    ctx.verify_mode = ssl.CERT_NONE
                    with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as raw_sock:
                        raw_sock.settimeout(3.0)
                        raw_sock.connect(("::1", tls_port))
                        with ctx.wrap_socket(raw_sock, server_hostname="localhost") as tls_sock:
                            tls_sock.sendall(f"GET / HTTP/1.1\r\nHost: [::1]:{tls_port}\r\n\r\n".encode())
                            st_tls, _, body_tls = parse_response(recv_all(tls_sock))
                    self.assertEqual(st_tls, "HTTP/1.1 200 OK")
                    self.assertIn(b"IPv6 OK", body_tls)
                finally:
                    proc.send_signal(signal.SIGTERM)
                    _, err = proc.communicate(timeout=3)
                self.assertEqual(proc.returncode, 0, err)


if __name__ == "__main__":
    unittest.main()
