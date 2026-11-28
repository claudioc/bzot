import concurrent.futures
import os
import signal
import socket
import subprocess
import time
import unittest


REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BZOT_BIN = os.path.join(REPO_ROOT, "bzot")
HOST = "127.0.0.1"
PORT = 8081


# Reads from a socket until the peer closes the connection and returns all bytes.
def recv_all(sock: socket.socket) -> bytes:
    chunks = []
    while True:
        data = sock.recv(4096)
        if not data:
            break
        chunks.append(data)
    return b"".join(chunks)


class BzotIntegrationTest(unittest.TestCase):
    # Starts the bzot server process and waits until it accepts TCP connections.
    @classmethod
    def setUpClass(cls) -> None:
        cls.proc = subprocess.Popen(
            [BZOT_BIN],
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
                with socket.create_connection((HOST, PORT), timeout=0.2):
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
        if cls.proc.returncode != 0:
            raise AssertionError(
                f"Expected clean shutdown (exit 0), got {cls.proc.returncode}: {out} {err}"
            )

    # Testing whether a standard GET request returns 200 OK with expected HTTP/1.1 headers and body.
    def test_basic_get(self) -> None:
        with socket.create_connection((HOST, PORT), timeout=2) as sock:
            sock.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            resp = recv_all(sock)

        self.assertIn(b"HTTP/1.1 200 OK\r\n", resp)
        self.assertIn(b"Content-Type: text/plain; charset=utf-8\r\n", resp)
        self.assertIn(b"Content-Length: 18\r\n", resp)
        self.assertIn(b"Connection: close\r\n", resp)
        self.assertTrue(resp.endswith(b"\r\n\r\nHello from bzot!\r\n"))

    # Testing whether a request split across multiple TCP segments is reassembled until CRLFCRLF.
    def test_split_request_headers(self) -> None:
        with socket.create_connection((HOST, PORT), timeout=2) as sock:
            sock.sendall(b"GET / HTTP/1.1\r\n")
            time.sleep(0.05)
            sock.sendall(b"Host: localhost\r\n")
            time.sleep(0.05)
            sock.sendall(b"\r\n")
            resp = recv_all(sock)

        self.assertTrue(resp.startswith(b"HTTP/1.1 200 OK\r\n"))

    # Testing whether request headers exceeding MAX_REQUEST_SIZE are rejected cleanly with 431.
    def test_oversized_headers_return_431(self) -> None:
        big_request = b"GET / HTTP/1.1\r\nX-Big: " + (b"A" * 9000) + b"\r\n\r\n"
        with socket.create_connection((HOST, PORT), timeout=2) as sock:
            sock.sendall(big_request)
            resp = recv_all(sock)

        self.assertTrue(resp.startswith(b"HTTP/1.1 431 Request Header Fields Too Large\r\n"))

    # Testing whether a client disconnecting mid-request leaves the server healthy for subsequent requests.
    def test_early_disconnect_does_not_crash_server(self) -> None:
        with socket.create_connection((HOST, PORT), timeout=2) as sock:
            sock.sendall(b"GET / HTTP/1.1\r\n")
        self.test_basic_get()

    # Testing whether multiple concurrent connections are all served with 200 OK.
    def test_concurrent_requests(self) -> None:
        def fetch(_: int) -> bytes:
            with socket.create_connection((HOST, PORT), timeout=2) as sock:
                sock.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
                return recv_all(sock)

        with concurrent.futures.ThreadPoolExecutor(max_workers=10) as pool:
            results = list(pool.map(fetch, range(10)))

        for resp in results:
            self.assertTrue(resp.startswith(b"HTTP/1.1 200 OK\r\n"))


if __name__ == "__main__":
    unittest.main()
