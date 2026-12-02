# BZOT – a http server that can search

A small, hardened HTTP/HTTPS static web server written in C, built for serving personal sites and static blogs without dragging a framework or a megabyte of dependencies onto a VPS.

It handles TLS 1.2+ (optional OpenSSL, or zero-dependency HTTP-only with `TLS=0`), HTTP Basic Auth with built-in bcrypt, and an opt-in in-memory full-text search engine with `SIGHUP` hot-reload.

## Why?

`bzot` started in 2018 as an excuse to write C again and see how far a scratch-built network server could go. HTTP is an ideal playground for that: easy to start, endlessly deep once you deal with real edge cases, and trivial to test against real browsers and proxies.

Over time it grew past the toy phase into something actually worth running in production: small enough to read in an afternoon, strict about security defaults, and focused on doing a few things well.

## Build and Run

TLS support (OpenSSL) is enabled by default (`TLS=1`), which requires OpenSSL development headers:

- **macOS (Homebrew):** `brew install openssl@3`
- **Ubuntu / Debian:** `sudo apt install libssl-dev`

Build and run:

```sh
make
./bzot -p 8081 -d /path/to/site
```

To build a zero-dependency HTTP-only binary without OpenSSL:

```sh
make clean && make TLS=0
```

Run with HTTPS (TLS 1.2+):

```sh
./bzot -b 0.0.0.0 -p 443 -d /var/www/site -c /etc/bzot/origin.pem -k /etc/bzot/origin.key -u www-data
```

To test HTTPS locally with a self-signed certificate:

```sh
openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout /tmp/bzot-key.pem -out /tmp/bzot-cert.pem \
  -days 30 -subj "/CN=localhost"

./bzot -p 8443 -d /path/to/site -c /tmp/bzot-cert.pem -k /tmp/bzot-key.pem
curl -k https://127.0.0.1:8443/
```

To avoid browser certificate warnings (`ERR_CERT_AUTHORITY_INVALID`) during local testing, use [`mkcert`](https://github.com/FiloSottile/mkcert) to install a local trusted CA and generate a browser-trusted cert for `localhost`:

```sh
brew install mkcert
mkcert -install
mkcert -cert-file /tmp/bzot-cert.pem -key-file /tmp/bzot-key.pem localhost 127.0.0.1
./bzot -p 8443 -d /path/to/site -c /tmp/bzot-cert.pem -k /tmp/bzot-key.pem
```

CLI options:

- `-p <port>`: Port to listen on (default: `8081`)
- `-d <docroot>`: Directory to serve static files from (default: `.`)
- `-b <bind_addr>`: IPv4 address to bind to (default: `127.0.0.1`)
- `-s <server_id>`: `Server` header value, or `""` to omit it (default: `bzot/0.6.0`)
- `-c <cert.pem>`: TLS certificate chain file in PEM format (enables HTTPS)
- `-k <key.pem>`: TLS private key file in PEM format (required with `-c`)
- `-a <ca.pem>`: Require TLS client certificates signed by this CA (mutual TLS, e.g. Cloudflare Authenticated Origin Pulls)
- `-A <auth_file>`: Enable HTTP Basic Auth using an `htpasswd`-format bcrypt file
- `-R <realm>`: HTTP Basic Auth realm (default: `Restricted`, requires `-A`)
- `-P <user>`: Generate a bcrypt hash (`$2y$10$...`) for `<user>` and write/update the `-A` file (or print `user:hash` to stdout if `-A` is omitted)
- `-u <user>`: Drop root privileges to this user after binding the socket and loading TLS keys (required when started as `root`)
- `-S`: Enable the built-in in-memory full-text search endpoint (`/search`)
- `-I`: Dry-run search index build for `-d <docroot>`, print index statistics, and exit without binding a socket
- `-q <query>`: Run a one-shot test search query during `-I` inspection (requires `-I`)
- `-v`: Print version and exit
- `-h`: Show usage help

Stop the server cleanly with `Ctrl+C` (`SIGINT`) or `SIGTERM`.

### Basic Authentication

`bzot` supports HTTP Basic Authentication (`RFC 7617`) using standard Apache `htpasswd` bcrypt files (`$2y$`, `$2b$`, `$2a$`), compatible with `htpasswd -B` and `nginx`.

Generate a new `htpasswd` file (mode `0600`) or add/update a user in place with `bzot` itself:

```sh
# Prompt interactively and write/update /etc/bzot/htpasswd
sudo ./bzot -P alice -A /etc/bzot/htpasswd

# Or print a user:hash line to stdout (or pipe a password on stdin)
./bzot -P alice
```

Start `bzot` with authentication enabled:

```sh
./bzot -b 0.0.0.0 -p 443 -d /var/www/site -c /etc/bzot/origin.pem -k /etc/bzot/origin.key -A /etc/bzot/htpasswd -R "My Site" -u www-data
```

Security notes:

- Always serve Basic Auth over HTTPS (`-c`/`-k` or a TLS-terminating reverse proxy), since Basic Auth sends base64-encoded credentials on every request.
- `bzot` loads the `-A` file before dropping privileges (`-u`), so `/etc/bzot/htpasswd` can remain `chmod 600` owned by `root`.
- Authenticated responses (`401`, `200`, `304`) emit `Cache-Control: private, no-store` so shared proxies and CDNs never cache protected content.
- Credentials are verified in constant time (with a dummy bcrypt check on unknown users to prevent user enumeration).

### Static Serving Behavior

- Supports `GET` and `HEAD` (`405 Method Not Allowed` for other methods).
- Serves `index.html` automatically for directories and redirects `/dir` to `/dir/` (`301 Moved Permanently`).
- Protects against path traversal and symlinks escaping the document root (`403 Forbidden`).
- Hides dotfiles and dot-directories such as `.git/` or `.env` (`404 Not Found`); `/.well-known/` is still served.
- Directory redirects always point to a same-origin, percent-encoded path (`//dir` never becomes a protocol-relative redirect) and keep the query string.
- Sends `X-Frame-Options: DENY`, `Content-Security-Policy: frame-ancestors 'none'` (pages cannot be embedded in an `<iframe>`), and `X-Content-Type-Options: nosniff` on every response.
- Each connection has a hard deadline: 10 s for the TLS handshake plus request headers, and 300 s for the response, so slow ("slowloris") clients cannot tie up all workers.
- Serves `<docroot>/404.html` on missing files when present, otherwise a plain-text `404 Not Found`.
- Sets `Date`, `Server`, `Content-Type`, `Content-Length`, `Last-Modified`, `Cache-Control`, and handles `If-Modified-Since` (`304 Not Modified`).
- Requires a single valid `Host` header on HTTP/1.1 requests and accepts both origin-form (`/path`) and absolute-form (`http(s)://host/path`) request targets.
- Streams files in 16 KiB chunks over plain TCP or TLS.

To install or uninstall system-wide (defaults to `/usr/local/bin/bzot`, override with `PREFIX=...`):

```sh
sudo make install
sudo make uninstall
```

To remove build artifacts:

```sh
make clean
```

## Full-Text Search Engine

`bzot` includes an optional, zero-dependency, in-memory full-text search engine tailored for static HTML sites and blogs.

### HTTP JSON Endpoint (`-S`)

Search is opt-in and disabled by default (`/search` returns `404 Not Found` unless `-S` is passed):

```sh
./bzot -p 8081 -d /path/to/site -S
```

Query the endpoint with `GET` or `HEAD /search?q=<query>&limit=<n>` (`limit` defaults to `10` and is clamped to `1..50`):

```sh
curl 'http://127.0.0.1:8081/search?q=http+server&limit=5'
```

Response (`Content-Type: application/json; charset=utf-8`):

```json
{
  "query": "http server",
  "total": 2,
  "results": [
    {
      "url": "/posts/c-server/",
      "title": "Writing a C HTTP Server",
      "snippet": "...a minimal zero-dependency HTTP server written in C...",
      "score": 8.4215
    }
  ]
}
```

Endpoint behavior:
- **Authentication & caching**: Automatically protected by `-A` Basic Auth when enabled (unauthenticated requests return `401 Unauthorized` before touching the index). Responses send `Cache-Control: private, no-store` when Basic Auth is enabled, or `Cache-Control: public, max-age=60` otherwise.
- **Strict JSON escaping**: Escapes quotes, backslashes, and control characters, and replaces invalid UTF-8 byte sequences (e.g. raw `%FF` in `q`) with `U+FFFD` so responses are always valid UTF-8 JSON.
- **Bad query syntax**: Invalid percent-escapes or null bytes (`%00`) in `q` or `limit` return `400 Bad Request`. Empty or sub-2-character queries return `200 OK` with `"total":0,"results":[]`.

### CLI Dry-Run Inspection (`-I` and `-q`)

Inspect how `bzot` crawls and indexes a document root, check RAM usage, and test queries directly from the terminal without opening a listening socket or requiring TLS/auth/root privileges:

```sh
# Print indexing stats only
./bzot -d /path/to/site -I

# Index and run a test query against the result
./bzot -d /path/to/site -I -q "server"
```

Example output:

```text
Search index inspection for /path/to/site:
  Documents indexed : 42
  Distinct terms    : 1850
  Total postings    : 6420
  Extracted text    : 128.4 KiB (131482 bytes)
  Estimated index   : 264.9 KiB (271258 bytes)
  Build time        : 4.35 ms
  Skipped           : 3 noindex, 0 >2MiB, 0 depth, 0 ram-cap
Query: "server" (2 total matches, showing 2):
  1. [7.1240] /posts/c-server/ - Writing a C HTTP Server
     ...a minimal zero-dependency HTTP server written in C...
```

### Hot-Reloading the Index (`SIGHUP`)

When running with `-S`, you can rebuild the in-memory search index after deploying new or updated HTML files without restarting `bzot` or dropping connections:

```sh
# Send SIGHUP directly or reload via systemd
kill -HUP $(pidof bzot)
sudo systemctl reload bzot
```

`SIGHUP` sets an async-signal-safe flag in the parent process, which rebuilds the index between `poll()`/`accept()` cycles and swaps it atomically for subsequent forked workers. If the rebuild fails (for example, if the document root is temporarily inaccessible), `bzot` logs an error to `stderr` and keeps serving the previous index. When `-S` is not enabled, `SIGHUP` is safely ignored.

### Algorithm and Design Approach

1. **Copy-on-Write In-Memory Inverted Index**:
   When `-S` is enabled, the parent process crawls the document root once at startup (after dropping privileges with `-u` and before entering the `accept()`/`fork()` loop). Because forked workers only read the index, the OS shares its physical memory pages across all worker processes via Copy-on-Write with zero per-request disk I/O or lock contention.
2. **Document Discovery, URL Mapping & Privacy**:
   - Recursively walks the document root for regular `.html` files (up to directory depth `32`, `65536` discovered files sorted lexicographically before capping at `4096` indexed documents for deterministic selection).
   - Skips symlinks (`lstat` + `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`), dotfiles/dot-directories, root `404.html`, and pages containing `<meta name="robots" content="...noindex...">`.
   - Maps exact lowercase `index.html` to `/` and `dir/index.html` to `/dir/` (leaving e.g. `dir/Index.html` as `/dir/Index.html`, matching static file serving), and percent-encodes special URL bytes (spaces, `#`, `%`, non-ASCII).
   - **Privacy caveat**: Any `.html` file inside `<docroot>` that is not in a dot-directory becomes discoverable through `/search` even if nothing links to it. Add `<meta name="robots" content="noindex">` (or keep drafts out of `<docroot>`) to exclude it.
   - **Route shadowing**: When `-S` is enabled, `/search` always routes to the search endpoint and shadows any static `search` or `search/index.html` inside `<docroot>` (logged as a warning on `stderr` at startup).
3. **Single-Pass HTML Extraction & Malformed-Markup Recovery**:
   - Extracts `<title>`, `<h1>`, `<h2>`, and `<body>` text in a single pass while decoding common named entities (`&amp;`, `&lt;`, `&gt;`, `&quot;`, `&apos;`, `&nbsp;`, dashes, typographic quotes, `&hellip;`) and numeric entities (`&#NNN;`, `&#xHHH;`).
   - Ignores HTML comments, `<!DOCTYPE>` / `<?...?>` declarations, raw/embedded blocks (`<script>`, `<style>`, `<noscript>`, `<svg>`, `<template>`, `<textarea>`), and site-chrome elements (`<nav>`, `<footer>`) so navigation menus and footers do not pollute results or snippets.
   - **Malformed-HTML recovery**: Real-world HTML frequently omits closing tags or contains unescaped `<`. To avoid letting broken markup swallow the rest of a page:
     - Unclosed `<title>` automatically closes upon encountering `</head>`, `<body>`, `<head>`, head-level tags (`<meta>`, `<link>`, `<base>`, `<style>`, `<script>`, `<noscript>`), or any block-level tag.
     - Unclosed `<h1>` or `<h2>` automatically closes on any block-level opening tag (except `<br>`) as well as `</body>` or `</html>`.
     - Unclosed `<nav>` or `<footer>` resets when `<main>`, `<article>`, `</body>`, or `</html>` is reached.
     - Bare `<` not followed by an ASCII letter, `!`, `?`, or `/<letter>` (for instance `1 < 2` or a trailing `<` at EOF) is preserved as literal text.
     - Caveat: unclosed or unbalanced quotes inside an HTML tag (`<p class="unclosed>`) cause the tag scanner to skip forward to the matching quote or EOF, just like standard HTML tokenizers.
4. **Tokenization & Normalization**:
   - ASCII letters/digits are lowercased and Latin-1 accented letters (`À-ÿ` variants such as `caffè`) are folded to base ASCII (`caffe`), bounded to `[2..64]` characters per token.
   - **Scope & limits**: Characters outside ASCII `[a-z0-9]` and Latin-1 accented letters (including `ß`, `æ`, `œ`, punctuation, and non-Latin scripts) act as token separators, and single-character tokens (such as `C` or `0` in `0.6.0`) are ignored.
5. **Additive Field-Boosted BM25 Ranking, AND & Prefix Matching**:
   - Terms are stored in a lexicographically sorted array and looked up via binary search (`O(log V)`).
   - Queries are capped at `200` UTF-8 bytes and up to `8` unique normalized terms, evaluated with **AND** semantics (a document must match every query term).
   - Terms of `>= 3` characters perform prefix matching over adjacent sorted terms (capped at `128` expansions per query term, giving exact matches a `1.25x` score multiplier). Terms of `2` characters match exact tokens only to avoid high-fanout prefix scans.
   - Each matching posting combines Okapi BM25 on `<body>` term frequency and document length (`k1 = 1.2`, `b = 0.4`) with length-independent additive structural boosts (`+4.0` for `<title>`, `+2.5` for `<h1>`, `+1.5` for `<h2>`). To prevent repetitive prefix variants in a long body from inflating a match past a title hit, each query term contributes only its **maximum** score across expanded terms per document.
6. **Snippets**:
   - Generates a ~160-byte plain-text snippet from extracted `<body>` text centered around the first matching body word (or starting from byte `0` for title-only matches), snapped cleanly to UTF-8 codepoint and word boundaries with `...` ellipses when trimmed.
7. **Protective Resource Caps**:
   - Maximum `65536` discovered files, `4096` indexed documents, `2 MiB` per `.html` file, `64 MiB` total extracted text RAM budget, directory recursion depth `32`, `200`-byte / `8`-term queries, `128` prefix expansions per term, and `limit` `1..50`. Warnings are printed to `stderr` whenever files or pages are skipped by any cap.

## Running Tests

The test suite includes C unit tests (`tests/test_unit.c`) and Python integration tests (`tests/test_server.py`, covering both HTTP and HTTPS using only the Python 3 standard library + `openssl` CLI):

```sh
make test
```

To run the C unit tests under AddressSanitizer and UndefinedBehaviorSanitizer (catches buffer overflows, use-after-free, and undefined behavior at runtime):

```sh
make asan
```

## Running as a Service (Ubuntu / systemd + Cloudflare)

`bzot` intentionally runs in the foreground and logs to `stdout`/`stderr`. On Ubuntu or other `systemd`-based Linux servers, let `systemd` run it in the background, restart it on failure, and capture logs in `journald`.

When sitting behind Cloudflare in **Full (Strict)** SSL/TLS mode, generate a free 15-year **Cloudflare Origin Certificate** and save the certificate and private key to `/etc/bzot/origin.pem` and `/etc/bzot/origin.key` (`chmod 600` owned by `root` or `www-data`).

Create `/etc/systemd/system/bzot.service`:

```ini
[Unit]
Description=bzot static HTTPS server
After=network.target

[Service]
Type=simple
User=www-data
Group=www-data
ExecStart=/usr/local/bin/bzot -b 0.0.0.0 -p 443 -d /var/www/site -c /etc/bzot/origin.pem -k /etc/bzot/origin.key
ExecReload=/bin/kill -HUP $MAINPID
Restart=on-failure
RestartSec=2
AmbientCapabilities=CAP_NET_BIND_SERVICE
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
```

Then enable and start the service:

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now bzot
sudo systemctl status bzot
journalctl -u bzot -f
```

Add `-S` to `ExecStart` to enable `/search`, and run `sudo systemctl reload bzot` after deploying new pages to trigger a zero-downtime `SIGHUP` search index rebuild.

`AmbientCapabilities=CAP_NET_BIND_SERVICE` lets `bzot` bind port `443` while running as `www-data` (make sure `/etc/bzot/origin.key` is readable by `www-data`, or start as `root` with `-u www-data` so `bzot` loads the root-owned key and drops privileges itself).

On Hetzner's firewall (or `ufw`), restrict inbound TCP port `443` to [Cloudflare's IP ranges](https://www.cloudflare.com/ips/) so `bzot` is not exposed directly to internet scanners.

## Goals

None. Just write some C and have fun parsing headers and read configuration files.

I will probably stop once I feel the need of `automake/autoconf`.

Also[segmentation fault]

## Status

- [x] Learn how to compile and debug C in macOS
- [x] "Hello world!"
- [x] Basic networking
- [x] I have a server, and I can connect to it
- [x] Fork or threads? Fork
- [x] Blocking or not blocking? Blocking with fork
- [x] Read the HTTP request
- [x] Reply "Hello from Bzot" to the browser
- [x] Core hardening (bounded headers, signal handling, I/O timeouts, worker cap)
- [x] Unit and integration test suite
- [x] Parse HTTP/1.1 requests and serve static files
- [x] TLS 1.2+ via OpenSSL (`lib/tls.c`), privilege dropping, and systemd deployment guide
- [x] HTTP Basic Authentication (`htpasswd` bcrypt compatibility and `bzot -P` hash generator)
- [x] Built-in full-text search engine (`-S` `/search` JSON endpoint, `-I`/`-q` CLI inspector, and `SIGHUP` hot-reload)
