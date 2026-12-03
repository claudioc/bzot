#!/usr/bin/env python3
"""
bzot HTTP performance benchmark harness (Python 3 standard library only).

Starts a local bzot instance against a deterministic 200-page blog corpus
(or a user-supplied docroot via --corpus), drives HTTP scenarios with oha,
wrk, ab, or a built-in threaded Python client, and prints a comparison table.
Named bench.py (not test_*.py) so `unittest discover` skips it during `make test`.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import asdict, dataclass
import json
import os
import platform
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse


HOST = "127.0.0.1"
USER_AGENT = "bzot-bench/1.0"


@dataclass
class BenchResult:
    """Normalized performance metrics for one benchmark scenario."""

    scenario: str
    concurrency: int
    duration_s: float
    requests: int
    req_per_sec: float
    mb_per_sec: float
    p50_ms: float | None
    p95_ms: float | None
    p99_ms: float | None
    errors: int
    note: str = ""


def parse_args() -> argparse.Namespace:
    """Parses benchmark CLI arguments."""
    parser = argparse.ArgumentParser(
        description="Run HTTP performance benchmarks against a local bzot binary."
    )
    parser.add_argument("--bin", default="./bzot", help="Path to bzot binary (default: ./bzot)")
    parser.add_argument(
        "--tool",
        choices=["auto", "oha", "wrk", "ab", "python"],
        default="auto",
        help="Load generator backend (default: auto -> oha, wrk, ab, python)",
    )
    parser.add_argument(
        "--duration",
        type=int,
        default=5,
        help="Seconds per scenario (default: 5)",
    )
    parser.add_argument(
        "--concurrency",
        type=int,
        default=16,
        help="Concurrent connections for main scenarios (default: 16)",
    )
    parser.add_argument(
        "--sweep",
        default="1,8,16,32,64,80",
        help="Comma-separated concurrency levels for GET / scaling sweep",
    )
    parser.add_argument(
        "--skip-sweep",
        action="store_true",
        help="Skip the GET / concurrency sweep",
    )
    parser.add_argument(
        "--corpus",
        default=None,
        help="Optional existing docroot directory to benchmark instead of the synthetic corpus",
    )
    parser.add_argument(
        "--json",
        dest="json_out",
        default=None,
        help="Optional path to write full benchmark results as JSON",
    )
    return parser.parse_args()


def detect_tool(choice: str) -> str:
    """Selects the requested load generator or auto-detects the best available one."""
    if choice != "auto":
        if choice != "python" and shutil.which(choice) is None:
            raise RuntimeError(f"Requested tool '{choice}' was not found on PATH")
        return choice
    for candidate in ("oha", "wrk", "ab"):
        if shutil.which(candidate) is not None:
            return candidate
    return "python"


def find_free_port() -> int:
    """Finds a free ephemeral TCP port bound on loopback."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind((HOST, 0))
        return int(s.getsockname()[1])


def probe_version(bzot_bin: str) -> str:
    """Runs `<bin> -v` and returns the trimmed version string."""
    if not os.path.exists(bzot_bin):
        raise RuntimeError(f"bzot binary not found at '{bzot_bin}' (run `make` first)")
    res = subprocess.run([bzot_bin, "-v"], capture_output=True, text=True, check=True, timeout=5)
    return res.stdout.strip()


def read_rss_kib(pid: int) -> int | None:
    """Returns resident set size (KiB) for pid via `ps`, or None if unavailable."""
    try:
        res = subprocess.run(
            ["ps", "-o", "rss=", "-p", str(pid)],
            capture_output=True,
            text=True,
            timeout=2,
        )
        if res.returncode == 0 and res.stdout.strip().isdigit():
            return int(res.stdout.strip())
    except OSError:
        pass
    return None


def write_redirects_fixture(path: str) -> None:
    """Writes 100 deterministic redirect and 410 Gone rules (50 exact, 40 splat, 10 gone)."""
    lines = ["# Synthetic bzot benchmark redirects\n"]
    for i in range(50):
        lines.append(f"/old-{i:03d} /posts/post-{i:03d}.html 301\n")
    for i in range(40):
        lines.append(f"/legacy-{i:02d}/* /posts/:splat 301\n")
    for i in range(10):
        lines.append(f"/retired-{i:02d} - 410\n")
    with open(path, "w", encoding="utf-8") as f:
        f.writelines(lines)


def build_synthetic_corpus(root: str) -> None:
    """Creates a deterministic 200-page blog docroot (~1.2 MiB HTML + 1 MiB asset) for benchmarking."""
    os.makedirs(os.path.join(root, "posts"), exist_ok=True)
    os.makedirs(os.path.join(root, "assets"), exist_ok=True)

    keywords = [
        "kernel",
        "network",
        "server",
        "linux",
        "http",
        "socket",
        "cache",
        "compiler",
        "allocator",
        "epoll",
        "kqueue",
        "router",
    ]
    filler_sentence = (
        "Static site publishing stays fast and predictable when every response avoids runtime overhead "
        "and serves prebuilt pages directly from local storage. "
    )

    # ~12 KiB landing page
    index_blocks = "\n".join(
        f"<p>Section {i}: {filler_sentence * 2}</p>" for i in range(36)
    )
    index_html = (
        "<!doctype html><html><head><title>bzot Benchmark Site</title>"
        '<link rel="stylesheet" href="/assets/app.css"></head>'
        f"<body><main><h1>bzot Static Benchmark Corpus</h1>{index_blocks}</main></body></html>\n"
    )
    with open(os.path.join(root, "index.html"), "w", encoding="utf-8") as f:
        f.write(index_html)

    # 200 ~6 KiB blog posts for realistic BM25 indexing and search queries
    for i in range(200):
        kw1 = keywords[i % len(keywords)]
        kw2 = keywords[(i * 3 + 1) % len(keywords)]
        kw3 = "kernel network" if i % 5 == 0 else f"{kw1} {kw2}"
        body_blocks = "\n".join(
            f"<p>Paragraph {j} covering {kw3} tuning, throughput, and {kw2} reliability. {filler_sentence}</p>"
            for j in range(20)
        )
        post_html = (
            f"<!doctype html><html><head><title>Post {i:03d}: {kw1} and {kw2}</title></head>"
            f"<body><article><h1>Notes on {kw3}</h1><h2>Benchmark Article {i:03d}</h2>"
            f"{body_blocks}</article></body></html>\n"
        )
        with open(os.path.join(root, "posts", f"post-{i:03d}.html"), "w", encoding="utf-8") as f:
            f.write(post_html)

    # ~16 KiB stylesheet
    css_rule = "body { margin: 0; font-family: sans-serif; line-height: 1.5; color: #111; }\n"
    with open(os.path.join(root, "assets", "app.css"), "w", encoding="utf-8") as f:
        f.write(css_rule * 220)

    # Exact 1 MiB binary asset for streaming throughput measurement
    with open(os.path.join(root, "assets", "bundle.bin"), "wb") as f:
        f.write(b"BZOT-BENCH-DATA\n" * 65536)

    # ~1 KiB custom 410 Gone page
    gone_html = (
        "<!doctype html><html><head><title>410 Gone</title></head>"
        "<body><h1>Permanently Removed</h1>"
        + ("<p>This resource has been archived and is no longer available.</p>\n" * 12)
        + "</body></html>\n"
    )
    with open(os.path.join(root, "410.html"), "w", encoding="utf-8") as f:
        f.write(gone_html)


def wait_for_server(proc: subprocess.Popen[str], port: int) -> None:
    """Waits until bzot accepts TCP connections on port or fails fast if it exits."""
    deadline = time.monotonic() + 10.0
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            err = proc.stderr.read() if proc.stderr is not None else ""
            raise RuntimeError(f"bzot exited early ({proc.returncode}): {err.strip()}")
        try:
            with socket.create_connection((HOST, port), timeout=0.25):
                return
        except ConnectionRefusedError:
            time.sleep(0.05)
    proc.terminate()
    raise RuntimeError(f"Timed out waiting for bzot to listen on {HOST}:{port}")


def parse_size_to_mb_per_sec(text: str) -> float:
    """Converts wrk Transfer/sec string (e.g. '12.34MB' or '850.00KB') to MB/s."""
    m = re.match(r"^\s*([0-9]+(?:\.[0-9]+)?)\s*([KMG]?B)\s*$", text, re.IGNORECASE)
    if not m:
        return 0.0
    val = float(m.group(1))
    unit = m.group(2).upper()
    if unit == "B":
        return val / (1024.0 * 1024.0)
    if unit == "KB":
        return val / 1024.0
    if unit == "MB":
        return val
    if unit == "GB":
        return val * 1024.0
    return 0.0


def parse_duration_ms(text: str) -> float | None:
    """Converts wrk latency string (e.g. '450.12us', '3.40ms', '1.20s') to milliseconds."""
    m = re.match(r"^\s*([0-9]+(?:\.[0-9]+)?)\s*(us|ms|s|m)\s*$", text, re.IGNORECASE)
    if not m:
        return None
    val = float(m.group(1))
    unit = m.group(2).lower()
    if unit == "us":
        return val / 1000.0
    if unit == "ms":
        return val
    if unit == "s":
        return val * 1000.0
    if unit == "m":
        return val * 60000.0
    return None


def percentile(sorted_vals: list[float], pct: float) -> float | None:
    """Computes the linear-interpolated percentile from a sorted list of values."""
    n = len(sorted_vals)
    if n == 0:
        return None
    if n == 1:
        return sorted_vals[0]
    rank = (pct / 100.0) * (n - 1)
    lo = int(rank)
    hi = min(lo + 1, n - 1)
    frac = rank - lo
    return sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * frac


def run_oha(
    scenario: str, url: str, duration: int, concurrency: int, expected_status: int
) -> BenchResult:
    """Runs one HTTP benchmark scenario using `oha --output-format json`."""
    cmd = [
        "oha",
        "-z",
        f"{duration}s",
        "-c",
        str(concurrency),
        "--disable-keepalive",
        "--redirect",
        "0",
        "--no-tui",
        "--output-format",
        "json",
        url,
    ]
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=duration + 20)
    if res.returncode != 0:
        raise RuntimeError(f"oha failed ({res.returncode}): {res.stderr.strip()}")

    data = json.loads(res.stdout)
    summary = data.get("summary", {})
    lat = data.get("latencyPercentiles", {})
    statuses = data.get("statusCodeDistribution", {})
    sock_errors = sum(data.get("errorDistribution", {}).values())

    total_reqs = sum(statuses.values()) + sock_errors
    expected_ok = int(statuses.get(str(expected_status), 0))
    status_mismatch = sum(
        cnt for code, cnt in statuses.items() if code != str(expected_status)
    )
    errors = sock_errors + status_mismatch
    notes: list[str] = []
    if statuses.get("503", 0):
        notes.append(f"503={statuses['503']}")
    if sock_errors:
        notes.append(f"sock_err={sock_errors}")

    total_time = float(summary.get("total", duration) or duration)
    rps = float(summary.get("requestsPerSec", total_reqs / max(total_time, 1e-6)))
    size_per_sec = float(summary.get("sizePerSec", 0.0))

    def sec_to_ms(key: str) -> float | None:
        v = lat.get(key)
        return float(v) * 1000.0 if v is not None else None

    return BenchResult(
        scenario=scenario,
        concurrency=concurrency,
        duration_s=total_time,
        requests=expected_ok if expected_ok else total_reqs,
        req_per_sec=rps,
        mb_per_sec=size_per_sec / (1024.0 * 1024.0),
        p50_ms=sec_to_ms("p50"),
        p95_ms=sec_to_ms("p95"),
        p99_ms=sec_to_ms("p99"),
        errors=errors,
        note=", ".join(notes),
    )


def run_wrk(
    scenario: str, url: str, duration: int, concurrency: int, expected_status: int
) -> BenchResult:
    """Runs one HTTP benchmark scenario using `wrk -H 'Connection: close'`."""
    threads = max(1, min(concurrency, os.cpu_count() or 1))
    cmd = [
        "wrk",
        "-t",
        str(threads),
        "-c",
        str(concurrency),
        "-d",
        f"{duration}s",
        "--latency",
        "-H",
        "Connection: close",
        url,
    ]
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=duration + 20)
    if res.returncode != 0:
        raise RuntimeError(f"wrk failed ({res.returncode}): {res.stderr.strip()}")

    out = res.stdout
    req_m = re.search(r"(\d+)\s+requests\s+in\s+([0-9.]+)([a-z]+)", out)
    requests = int(req_m.group(1)) if req_m else 0
    rps_m = re.search(r"Requests/sec:\s*([0-9.]+)", out)
    rps = float(rps_m.group(1)) if rps_m else 0.0
    tps_m = re.search(r"Transfer/sec:\s*(\S+)", out)
    mb_per_sec = parse_size_to_mb_per_sec(tps_m.group(1)) if tps_m else 0.0

    def extract_pct(label: str) -> float | None:
        m = re.search(rf"^\s*{label}\s+(\S+)", out, re.MULTILINE)
        return parse_duration_ms(m.group(1)) if m else None

    p50 = extract_pct("50%")
    p90 = extract_pct("90%")
    p99 = extract_pct("99%")

    sock_err = 0
    sm = re.search(
        r"Socket errors:\s*connect\s+(\d+),\s*read\s+(\d+),\s*write\s+(\d+),\s*timeout\s+(\d+)",
        out,
    )
    if sm:
        sock_err = sum(int(sm.group(i)) for i in range(1, 5))

    non23 = 0
    nm = re.search(r"Non-2xx or 3xx responses:\s*(\d+)", out)
    if nm:
        non23 = int(nm.group(1))

    notes: list[str] = []
    if p90 is not None:
        notes.append(f"p90={p90:.2f}ms")
    if expected_status >= 400 and non23 > 0:
        errors = sock_err
        notes.append("4xx expected")
    else:
        errors = sock_err + non23

    return BenchResult(
        scenario=scenario,
        concurrency=concurrency,
        duration_s=float(duration),
        requests=requests,
        req_per_sec=rps,
        mb_per_sec=mb_per_sec,
        p50_ms=p50,
        p95_ms=None,
        p99_ms=p99,
        errors=errors,
        note=", ".join(notes),
    )


def run_ab(
    scenario: str, url: str, duration: int, concurrency: int, expected_status: int
) -> BenchResult:
    """Runs one HTTP benchmark scenario using ApacheBench (`ab`)."""
    cmd = [
        "ab",
        "-t",
        str(duration),
        "-n",
        "100000",
        "-c",
        str(concurrency),
        "-s",
        "10",
        "-q",
        url,
    ]
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=duration + 25)
    if res.returncode != 0:
        raise RuntimeError(f"ab failed ({res.returncode}): {res.stderr.strip()}")

    out = res.stdout

    def extract_int(pattern: str) -> int:
        m = re.search(pattern, out)
        return int(m.group(1)) if m else 0

    def extract_float(pattern: str) -> float:
        m = re.search(pattern, out)
        return float(m.group(1)) if m else 0.0

    def extract_pct(pct: int) -> float | None:
        m = re.search(rf"^\s*{pct}%\s+(\d+(?:\.\d+)?)", out, re.MULTILINE)
        return float(m.group(1)) if m else None

    completed = extract_int(r"Complete requests:\s*(\d+)")
    failed = extract_int(r"Failed requests:\s*(\d+)")
    non_2xx = extract_int(r"Non-2xx responses:\s*(\d+)")
    taken = extract_float(r"Time taken for tests:\s*([0-9.]+)\s+seconds")
    rps = extract_float(r"Requests per second:\s*([0-9.]+)")
    kb_per_sec = extract_float(r"Transfer rate:\s*([0-9.]+)\s*\[Kbytes/sec\]")

    notes: list[str] = []
    if expected_status != 200:
        # ab records 301 and 410 as "Non-2xx responses" even when they are expected.
        errors = failed
        notes.append("non-2xx expected")
    else:
        # 503 responses appear in both Non-2xx and Failed (length mismatch), so take max.
        errors = max(failed, non_2xx)
        if non_2xx > 0:
            notes.append(f"non-2xx={non_2xx}")

    return BenchResult(
        scenario=scenario,
        concurrency=concurrency,
        duration_s=taken if taken > 0 else float(duration),
        requests=completed,
        req_per_sec=rps,
        mb_per_sec=kb_per_sec / 1024.0,
        p50_ms=extract_pct(50),
        p95_ms=extract_pct(95),
        p99_ms=extract_pct(99),
        errors=errors,
        note=", ".join(notes),
    )


def run_python_client(
    scenario: str, url: str, duration: int, concurrency: int, expected_status: int
) -> BenchResult:
    """Built-in stdlib threaded Connection: close HTTP client for systems without oha/wrk/ab."""
    parsed = urllib.parse.urlsplit(url)
    host = parsed.hostname or HOST
    port = parsed.port or 80
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    raw_req = (
        f"GET {path} HTTP/1.1\r\n"
        f"Host: {host}:{port}\r\n"
        f"User-Agent: {USER_AGENT}\r\n"
        "Connection: close\r\n\r\n"
    ).encode("ascii")

    stop_at = time.monotonic() + duration

    def worker() -> tuple[list[float], int, int, int]:
        latencies: list[float] = []
        total_bytes = 0
        errs = 0
        s503 = 0
        while time.monotonic() < stop_at:
            t0 = time.perf_counter()
            try:
                with socket.create_connection((host, port), timeout=5.0) as sock:
                    sock.sendall(raw_req)
                    chunks: list[bytes] = []
                    while True:
                        chunk = sock.recv(65536)
                        if not chunk:
                            break
                        chunks.append(chunk)
                elapsed_ms = (time.perf_counter() - t0) * 1000.0
                resp = b"".join(chunks)
                total_bytes += len(resp)
                head_end = resp.find(b"\r\n")
                if head_end <= 0:
                    errs += 1
                    continue
                parts = resp[:head_end].split()
                if len(parts) < 2:
                    errs += 1
                    continue
                status = int(parts[1])
                if status == expected_status:
                    latencies.append(elapsed_ms)
                else:
                    errs += 1
                    if status == 503:
                        s503 += 1
            except (OSError, ValueError):
                errs += 1
        return latencies, total_bytes, errs, s503

    t_start = time.monotonic()
    with ThreadPoolExecutor(max_workers=concurrency) as pool:
        results = list(pool.map(lambda _: worker(), range(concurrency)))
    elapsed_s = max(time.monotonic() - t_start, 1e-6)

    all_lat: list[float] = []
    total_bytes = 0
    errors = 0
    count_503 = 0
    for lats, bcount, errs, s503 in results:
        all_lat.extend(lats)
        total_bytes += bcount
        errors += errs
        count_503 += s503

    all_lat.sort()
    ok_reqs = len(all_lat)
    notes: list[str] = []
    if count_503 > 0:
        notes.append(f"503={count_503}")

    return BenchResult(
        scenario=scenario,
        concurrency=concurrency,
        duration_s=elapsed_s,
        requests=ok_reqs,
        req_per_sec=(ok_reqs + errors) / elapsed_s,
        mb_per_sec=(total_bytes / (1024.0 * 1024.0)) / elapsed_s,
        p50_ms=percentile(all_lat, 50.0),
        p95_ms=percentile(all_lat, 95.0),
        p99_ms=percentile(all_lat, 99.0),
        errors=errors,
        note=", ".join(notes),
    )


def run_scenario(
    tool: str,
    scenario: str,
    url: str,
    duration: int,
    concurrency: int,
    expected_status: int,
) -> BenchResult:
    """Dispatches a single benchmark scenario to the selected backend."""
    if tool == "oha":
        return run_oha(scenario, url, duration, concurrency, expected_status)
    if tool == "wrk":
        return run_wrk(scenario, url, duration, concurrency, expected_status)
    if tool == "ab":
        return run_ab(scenario, url, duration, concurrency, expected_status)
    return run_python_client(scenario, url, duration, concurrency, expected_status)


def fmt_opt_ms(val: float | None) -> str:
    """Formats an optional millisecond latency value for table alignment."""
    return f"{val:7.2f}" if val is not None else "      -"


def print_table_header() -> None:
    """Prints the benchmark table header and separator line."""
    header = (
        f"{'Scenario':<18} {'Conc':>4} {'Reqs':>8} {'Req/s':>9} "
        f"{'MB/s':>7} {'p50 ms':>7} {'p95 ms':>7} {'p99 ms':>7} {'Errors':>7}  {'Notes'}"
    )
    print(header, flush=True)
    print("-" * len(header), flush=True)


def print_table_row(r: BenchResult) -> None:
    """Prints one completed scenario result row and flushes stdout immediately."""
    print(
        f"{r.scenario:<18} {r.concurrency:>4} {r.requests:>8} {r.req_per_sec:>9.1f} "
        f"{r.mb_per_sec:>7.2f} {fmt_opt_ms(r.p50_ms)} {fmt_opt_ms(r.p95_ms)} "
        f"{fmt_opt_ms(r.p99_ms)} {r.errors:>7}  {r.note}",
        flush=True,
    )


@contextmanager
def scenario_progress(index: int, total: int, name: str, concurrency: int, duration: int):
    """Displays a live TTY spinner with elapsed time, or a plain stderr status when piped."""
    if not sys.stdout.isatty():
        print(
            f"[{index}/{total}] Running {name} (c={concurrency}, {duration}s)...",
            file=sys.stderr,
            flush=True,
        )
        yield
        return

    stop = threading.Event()
    frames = ("|", "/", "-", "\\")
    width = len(str(total))
    start = time.monotonic()

    def spin() -> None:
        tick = 0
        while not stop.is_set():
            elapsed = min(time.monotonic() - start, float(duration))
            frame = frames[tick % len(frames)]
            sys.stdout.write(
                f"\r[{index:>{width}}/{total}] {frame} {name} "
                f"(c={concurrency}, {elapsed:.1f}s/{duration}s)\033[K"
            )
            sys.stdout.flush()
            tick += 1
            stop.wait(0.1)

    thread = threading.Thread(target=spin, daemon=True)
    thread.start()
    try:
        yield
    finally:
        stop.set()
        thread.join()
        sys.stdout.write("\r\033[2K")
        sys.stdout.flush()


def main() -> int:
    """Entry point: starts bzot, runs scenarios, prints summary table, and writes optional JSON."""
    args = parse_args()
    if args.duration < 1 or args.concurrency < 1:
        print("--duration and --concurrency must be >= 1", file=sys.stderr)
        return 1

    sweep_levels: list[int] = []
    if not args.skip_sweep:
        try:
            sweep_levels = [int(part.strip()) for part in args.sweep.split(",") if part.strip()]
            if any(c < 1 for c in sweep_levels):
                raise ValueError
        except ValueError:
            print(f"Invalid --sweep list: {args.sweep!r}", file=sys.stderr)
            return 1

    try:
        version_str = probe_version(args.bin)
        tool = detect_tool(args.tool)
    except Exception as exc:
        print(f"Benchmark setup failed: {exc}", file=sys.stderr)
        return 1

    with tempfile.TemporaryDirectory(prefix="bzot_bench_") as tmpdir:
        if args.corpus is not None:
            docroot = os.path.abspath(args.corpus)
            if not os.path.isdir(docroot):
                print(f"Corpus directory not found: {docroot}", file=sys.stderr)
                return 1
            redirects_path = os.path.join(tmpdir, "_redirects")
            corpus_label = f"custom ({docroot})"
        else:
            docroot = os.path.join(tmpdir, "site")
            os.makedirs(docroot)
            build_synthetic_corpus(docroot)
            redirects_path = os.path.join(docroot, "_redirects")
            corpus_label = "synthetic (200 HTML posts ~1.2 MiB + 1 MiB asset + 100 redirects)"

        write_redirects_fixture(redirects_path)

        port = find_free_port()
        cmd = [
            args.bin,
            "-p",
            str(port),
            "-b",
            HOST,
            "-d",
            docroot,
            "-S",
            "-r",
            redirects_path,
        ]
        # Discard access logs on stdout so terminal/pipe I/O does not bottleneck throughput.
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
        )

        results: list[BenchResult] = []
        rss_kib: int | None = None
        try:
            wait_for_server(proc, port)
            rss_kib = read_rss_kib(proc.pid)

            base = f"http://{HOST}:{port}"
            rss_str = f"{rss_kib} KiB ({rss_kib / 1024.0:.2f} MiB)" if rss_kib else "unknown"
            print(f"bzot benchmark  : {version_str}")
            print(
                f"System          : {platform.system()} {platform.machine()} "
                f"({os.cpu_count() or 1} CPUs)"
            )
            print(f"Load generator  : {tool}")
            print(f"Corpus          : {corpus_label}")
            print(f"Parent RSS      : {rss_str}")
            print(f"Run settings    : {args.duration}s per scenario, concurrency={args.concurrency}")
            print()

            scenarios: list[tuple[str, str, int, int]] = [
                ("static-html-12k", f"{base}/", args.concurrency, 200),
            ]
            if os.path.isfile(os.path.join(docroot, "assets", "bundle.bin")):
                scenarios.append(
                    ("static-asset-1m", f"{base}/assets/bundle.bin", args.concurrency, 200)
                )
            scenarios.extend(
                [
                    ("redirect-exact", f"{base}/old-049", args.concurrency, 301),
                    (
                        "redirect-splat",
                        f"{base}/legacy-39/2026/hello-world?utm=1",
                        args.concurrency,
                        301,
                    ),
                    ("gone-410", f"{base}/retired-09", args.concurrency, 410),
                    (
                        "search-bm25",
                        f"{base}/search?q=kernel+network&limit=10",
                        args.concurrency,
                        200,
                    ),
                ]
            )
            for c in sweep_levels:
                scenarios.append((f"sweep-c={c}", f"{base}/", c, 200))

            print_table_header()
            total_scenarios = len(scenarios)
            for idx, (name, url, conc, expected_status) in enumerate(scenarios):
                if idx > 0:
                    time.sleep(0.3)
                with scenario_progress(idx + 1, total_scenarios, name, conc, args.duration):
                    res = run_scenario(tool, name, url, args.duration, conc, expected_status)
                results.append(res)
                print_table_row(res)

            if platform.system() == "Darwin":
                print(
                    "\nNote: macOS fork() is substantially slower than Linux fork(); "
                    "run on Linux for VPS production req/s numbers."
                )
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)

    if args.json_out:
        payload = {
            "bzot_version": version_str,
            "system": {
                "os": platform.system(),
                "arch": platform.machine(),
                "cpus": os.cpu_count() or 1,
            },
            "tool": tool,
            "corpus": corpus_label,
            "parent_rss_kib": rss_kib,
            "duration_s": args.duration,
            "concurrency": args.concurrency,
            "results": [asdict(r) for r in results],
        }
        with open(args.json_out, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2)
            f.write("\n")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
