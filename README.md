# BZOT - Built with Zero Overhead & Tracking

[![CI](https://github.com/claudioc/bzot/actions/workflows/ci.yml/badge.svg)](https://github.com/claudioc/bzot/actions/workflows/ci.yml)
[![License: GPL v3](https://img.shields.io/github/license/claudioc/bzot)](LICENSE)
![Language](https://img.shields.io/github/languages/top/claudioc/bzot)
![Platforms](https://img.shields.io/badge/platforms-Linux%20%7C%20macOS-blue)

A small, hardened HTTP/HTTPS static web server written in C, **B**uilt with **Z**ero **O**verhead & **T**racking for serving personal sites and static blogs without dragging a framework or a megabyte of dependencies onto a VPS.

It handles TLS 1.2+ (optional OpenSSL, or zero-dependency HTTP-only with `TLS=0`), HTTP Basic Auth with built-in bcrypt, `_redirects` / `410 Gone` rules (`-r`), and an opt-in in-memory full-text search engine (`-S`), both hot-reloadable with `SIGHUP`.

```text
    ____   _____   ____   ______
   / __ ) /__  /  / __ \ /_  __/
  / __  |  /  /  / / / /  / /
 / /_/ /  / _/_ / /_/ /  / /
/_____/  /____/ \____/  /_/

Built with Zero Overhead & Tracking
```

## Contents

- [BZOT - Built with Zero Overhead \& Tracking](#bzot---built-with-zero-overhead--tracking)
  - [Contents](#contents)
  - [Why?](#why)
  - [Build and Run](#build-and-run)
    - [Configuration File (`bzot.conf`)](#configuration-file-bzotconf)
      - [Virtual Hosts \& SNI (`[site <host>]`)](#virtual-hosts--sni-site-host)
    - [Basic Authentication](#basic-authentication)
    - [Static Serving Behavior](#static-serving-behavior)
  - [Full-Text Search Engine](#full-text-search-engine)
    - [HTTP JSON Endpoint (`-S`)](#http-json-endpoint--s)
    - [CLI Dry-Run Inspection (`-I` and `-t`)](#cli-dry-run-inspection--i-and--t)
    - [Hot-Reloading the Index (`SIGHUP`)](#hot-reloading-the-index-sighup)
    - [Algorithm and Design Approach](#algorithm-and-design-approach)
  - [Redirects (`_redirects`)](#redirects-_redirects)
    - [Rule Format \& Strict Validation](#rule-format--strict-validation)
    - [Request Precedence, Caching, Hiding \& Reload](#request-precedence-caching-hiding--reload)
  - [Logging and Privacy](#logging-and-privacy)
    - [Access Logs (`-L`)](#access-logs--l)
    - [Security \& Privacy Response Headers](#security--privacy-response-headers)
  - [Running Tests](#running-tests)
  - [Running as a Service (Ubuntu / systemd + Cloudflare)](#running-as-a-service-ubuntu--systemd--cloudflare)
  - [Limitations and Design Tradeoffs](#limitations-and-design-tradeoffs)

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

- `-f <file>`: Load `[server]` and optional `[site]` settings from an INI configuration file
- `-p <port>`: Port to listen on (default: `8081`)
- `-d <docroot>`: Directory to serve static files from (default: `.`)
- `-b <bind_addr>`: IPv4 address to bind to (default: `127.0.0.1`)
- `-s <server_id>`: `Server` header value, or `""` to omit it (default: `bzot/1.0.0`)
- `-c <cert.pem>`: TLS certificate chain file in PEM format (enables HTTPS)
- `-k <key.pem>`: TLS private key file in PEM format (required with `-c`)
- `-a <ca.pem>`: Require TLS client certificates signed by this CA (mutual TLS, e.g. Cloudflare Authenticated Origin Pulls)
- `-A <auth_file>`: Enable HTTP Basic Auth using an `htpasswd`-format bcrypt file
- `-R <realm>`: HTTP Basic Auth realm (default: `Restricted`, requires `-A`)
- `-P <user>`: Generate a bcrypt hash (`$2y$10$...`) for `<user>` and write/update the `-A` file (or print `user:hash` to stdout if `-A` is omitted)
- `-u <user>`: Drop root privileges to this user after binding the socket and loading TLS keys (required when started as `root`)
- `-S`: Enable the built-in in-memory full-text search endpoint (`/search`)
- `-r <file>`: Load URL redirect and `410 Gone` rules from `<file>`
- `-I`: Dry-run inspection for `-f <conf>`, `-d <docroot>`, and/or `-r <file>`, showing full resolved paths, checking accessibility, printing stats, and exiting without binding a socket
- `-t <input>`: Run a one-shot test during `-I` inspection (a search query for `-d`/`-S`, a URL path with optional `?query` for `-r`, or a full `http(s)://host/path?query` URL when `[site]` virtual hosts are defined; requires `-I`)
- `-Z`: Disable serving pre-compressed `.br` / `.gz` static files
- `-L <mode>`: Access log mode: `anon` (default, `/24` IPv4 mask), `errors` (`4xx`/`5xx` only, `/24` mask), `none` (disable access logs), or `full` (raw peer IP)
- `-v`: Print version and exit
- `-h`: Show usage help

Stop the server cleanly with `Ctrl+C` (`SIGINT`) or `SIGTERM`.

### Configuration File (`bzot.conf`)

`bzot` stays zero-config by default, or you can load settings from an explicit INI file with `-f <file>` (never auto-loaded implicitly):

```ini
# /etc/bzot/bzot.conf
[server]
bind          = 0.0.0.0
port          = 443
user          = www-data
docroot       = /var/www/site
server        = "bzot"
tls_cert      = origin.pem
tls_key       = origin.key
auth_file     = htpasswd
auth_realm    = "My #1 Private Blog"
search        = true
redirects     = /var/www/site/_redirects
precompressed = true
log           = anon
```

Syntax, paths, and precedence rules:

- **Strict `[server]` INI syntax**: `[server]` is required; keys outside `[server]`, unknown sections, unknown keys, and duplicate keys fail fast with line-numbered errors. Supports `#` full-line and whitespace-preceded inline comments.
- **Quoting & strict types**: Unquoted empty values (`key =`) are rejected; use `server = ""` to disable the `Server` header or `"..."` for literal values containing spaces or `#` (no backslash escapes). `search` and `precompressed` require strict `true` or `false`; `log` requires `anon`, `errors`, `none`, or `full`.
- **Relative path resolution**: Any relative path inside `bzot.conf` (`docroot`, `tls_cert`, `tls_key`, `tls_client_ca`, `auth_file`, `redirects`) is resolved relative to the directory containing `bzot.conf`. Paths passed via CLI flags remain relative to the current working directory.
- **CLI overrides**: Any CLI option overrides its matching `bzot.conf` key regardless of flag order (`-S` overrides `search = false` -> `true`; `-Z` overrides `precompressed = true` -> `false`). Cross-field checks (`tls_cert`+`tls_key`, `tls_client_ca`, `auth_realm`) run after merging `bzot.conf` with CLI flags.
- **`-P` and `-I` interaction**: `-f` cannot be combined with `-P` (`bzot -P` only accepts `-A`). Run `./bzot -f /etc/bzot/bzot.conf -I` (optionally with `-t <input>`) to validate `bzot.conf` offline, print every resolved absolute path, verify every configured file is readable, and inspect the search index or `_redirects` rules.
- **Security & reload**: Opened via `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` (symlinks rejected, `64 KiB` max size) before privilege drop (`-u`), hidden over HTTP (`404` for root `/bzot.conf` and the canonical `-f` path), and not reloaded on `SIGHUP` (though `SIGHUP` still reloads `search` and `redirects` configured by it).

#### Virtual Hosts & SNI (`[site <host>]`)

To serve multiple domains (or redirect one domain to another) from a single `bzot` process, add one or more `[site <host> ...]` sections after `[server]`:

```ini
[server]
bind      = 0.0.0.0
port      = 443
user      = www-data
tls_cert  = /etc/bzot/wildcard.pem
tls_key   = /etc/bzot/wildcard.key
log       = anon

[site cica.li www.cica.li]
redirect        = https://claudio.cica.li
redirect_status = 301

[site claudio.cica.li]
docroot   = /var/www/claudio
search    = true
redirects = /var/www/claudio/_redirects

[site notes.example.com]
docroot       = /var/www/notes
auth_file     = /etc/bzot/notes.htpasswd
auth_realm    = "Private Notes"
tls_cert      = certs/notes.pem
tls_key       = certs/notes.key
tls_client_ca = certs/cf-origin-pull-ca.pem
```

Virtual host rules:

- **Exact hosts & aliases (no wildcards)**: Each `[site ...]` lists 1 to 8 space-separated exact hostnames (lowercased; duplicate hosts across sites and wildcards like `*` are rejected). Requests match normalized `Host` (case-insensitive, `:port` stripped).
- **Strict `[server]` and CLI separation**: Whenever at least one `[site]` section is defined, site-scoped settings (`docroot`, `search`, `redirects`, `auth_file`, `auth_realm`, `precompressed`) are forbidden inside `[server]`, and site-scoped CLI flags (`-d`, `-S`, `-r`, `-A`, `-R`, `-Z`) are rejected. `[server]` retains global runtime settings (`bind`, `port`, `user`, `server`, `log`) plus optional shared `tls_cert` / `tls_key` / `tls_client_ca`.
- **Fail-closed alien hosts (`421`)**: Defining `[site]` sections enables an explicit allowlist: unmatched `Host:` headers and HTTP/1.0 requests without `Host:` return `421 Misdirected Request`.
- **Domain-level redirects**: A `[site]` can set `redirect = http(s)://...` (and optional `redirect_status` `301`, `302`, `307`, or `308`, default `301`) instead of `docroot`, forwarding the request path and query string directly (`https://target/path?query`).
- **TLS & SNI**: Every `[site]` inherits `[server]` `tls_cert`/`tls_key`/`tls_client_ca` unless it overrides them, and all sites must either use HTTPS or HTTP together (no mixed HTTP/HTTPS). When TLS is enabled in virtual-host mode, OpenSSL selects the certificate and optional client CA (`mTLS`) from TLS SNI, aborts unknown or missing SNI names, and rejects any mismatch between TLS SNI and the HTTP `Host:` header with `421 Misdirected Request`.
- **`SIGHUP` & dry-run `-I -t`**: `SIGHUP` reloads `search` indexes and `_redirects` rules independently for each static site. Run `./bzot -f bzot.conf -I -t https://claudio.cica.li/search?q=bzot` to validate all sites and test live routing offline.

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
- Hides dotfiles and dot-directories such as `.git/` or `.env`, as well as root `/_redirects`, root `/bzot.conf`, and the canonical `-r`/`-f` files (`404 Not Found`); `/.well-known/` is still served.
- Directory redirects always point to a same-origin, percent-encoded path (`//dir` never becomes a protocol-relative redirect) and keep the query string.
- Sends `X-Frame-Options: DENY`, `Content-Security-Policy: frame-ancestors 'none'` (pages cannot be embedded in an `<iframe>`), `X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin`, and `Permissions-Policy: browsing-topics=()` on every response.
- Each connection has a hard deadline: 10 s for the TLS handshake plus request headers, and 300 s for the response, so slow ("slowloris") clients cannot tie up all workers.
- Serves `<docroot>/404.html` on missing files (`404`) and `<docroot>/410.html` on `410 Gone` rules when present, otherwise plain-text responses.
- Sets `Date`, `Server`, `Content-Type`, `Content-Length`, `Last-Modified`, weak `ETag` (`W/"<ino>-<size>-<mtime>[-br|-gz]"`), and `Cache-Control`, returning `304 Not Modified` on `If-None-Match` (taking precedence over `If-Modified-Since` per RFC 9110) or `If-Modified-Since`.
- Advertises `Accept-Ranges: bytes` on uncompressed responses and supports single-range `GET` requests (`bytes=start-end`, `bytes=start-`, `bytes=-suffix`, returning `206 Partial Content` or `416 Range Not Satisfiable`), plus `If-Range` HTTP-date validation (`304`/weak `ETag` triggers a full `200 OK`). Multi-range and `HEAD` requests with `Range` fall back to `200 OK`. Common media extensions (`.mp4`, `.webm`, `.mp3`, `.ogg`, `.m4a`, `.wav`, `.avif`) are mapped cleanly.
- Automatically serves pre-compressed `<file>.br` or `<file>.gz` companions (preferring `br` over `gzip` when `Accept-Encoding` permits, respecting `q=0` exclusions) while keeping the original `Content-Type`, setting `Content-Encoding` + `Vary: Accept-Encoding`, and assigning distinct weak `ETag` suffixes (`-br`/`-gz`). Pre-compressed serving skips symlinks (`O_NOFOLLOW`), skips stale `.br`/`.gz` files whose `mtime` is older than the uncompressed source file, is bypassed when `Range:` is present (so byte offsets always address the uncompressed file), and can be disabled with `-Z`.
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

### CLI Dry-Run Inspection (`-I` and `-t`)

Inspect how `bzot` crawls and indexes a document root, check RAM usage, and test queries directly from the terminal without opening a listening socket or requiring TLS/auth/root privileges:

```sh
# Print indexing stats only
./bzot -d /path/to/site -I

# Index and run a test query against the result
./bzot -d /path/to/site -I -t "server"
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
   - Skips symlinks (`lstat` + `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`), dotfiles/dot-directories, root `404.html` / `410.html`, and pages containing `<meta name="robots" content="...noindex...">`.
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

## Redirects (`_redirects`)

`bzot` supports opt-in URL redirects and `410 Gone` rules loaded from a plain-text `_redirects` file with `-r <file>`:

```sh
./bzot -p 8081 -d /path/to/site -r /path/to/site/_redirects
```

### Rule Format & Strict Validation

Each non-empty line (outside `#` full-line or whitespace-preceded inline comments) has the syntax:

```text
source  destination  [status [preserve|drop]]
```

Example:

```text
# Legacy pages
/old-page        /new-page                301
/temp-notice     /maintenance             302
/anchor          /guide#install           301
/promo           https://example.com/?ref=blog  302  drop

# Trailing wildcard splat
/blog/*          /articles/:splat         301

# Permanently removed content (410 Gone)
/retired-post    -                        410
```

Rules are validated strictly at startup and on `SIGHUP` (fail-fast: malformed files fail startup, or preserve the previous ruleset on reload):

- **Supported status codes**: `301` (default when omitted), `302`, `307`, `308`, and `410` (internal `200` rewrites are not supported).
- **`410 Gone` must use `-` and omit the 4th field**: A `410` rule MUST write `-` as its destination placeholder (`source - 410`) and MUST NOT specify a query mode (`preserve`/`drop`). Requiring `-` avoids fake unused targets and keeps every line unambiguously 3-token or 4-token structured. Non-`410` rules cannot use `-` as destination.
- **Query handling (`preserve` / `drop`)**: When omitted, redirects default to `preserve` (forwarding the incoming request's raw query string, inserted before any `#fragment` on the destination). Use `drop` to discard the incoming query string.
- **Destinations containing `?` MUST specify `drop`**: If `destination` already includes a query string (for example `https://example.com/?ref=blog`), the 4th field MUST explicitly be `drop`. Preserving incoming parameters while appending or merging onto a destination query string produces ambiguous behavior, so `bzot` rejects `?` targets without `drop` at parse time.
- **Strict trailing `/*` and `:splat` syntax**: Wildcard matching is intentionally restricted to a trailing `/*` suffix (no mid-path `*`, no `/prefix*`, and at most one `*`). Matching obeys strict segment boundaries: `/blog/*` matches `/blog/` (empty splat) and `/blog/2026/post`, but NOT `/blog` or `/blogger`. At most one `:splat` placeholder may appear in `destination` (and only when `source` ends with `/*`). Captured `:splat` text is percent-encoded cleanly on substitution, and root-relative destinations collapse repeated leading slashes (`///evil.com` -> `/evil.com`) to prevent open redirects.
- **Safety & self-loop checks**: Sources must start with `/` and cannot contain `?` or `#`. Destinations must start with `/` (never `//`) or `http://`/`https://` (with a valid host start). Direct self-loops (such as `/a /a 301`, `/blog/* /blog/:splat 301`, or `/blog/* /blog/ 301`) are rejected.
- **Limits**: Regular file opened with `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` (symlinks rejected), max `1 MiB` file size, max `4096` rules, max `4096`-byte lines, and max `8192`-byte expanded `Location`.

### Request Precedence, Caching, Hiding & Reload

- **Evaluation order**: `Basic Auth (-A)` -> `Redirects (-r, first match wins)` -> `/search (-S)` -> `Static files`. Unauthenticated callers receive `401 Unauthorized` before redirect rules are tested. A matching redirect rule takes precedence over static files and `/search`.
- **Cache-Control**: Permanent redirects (`301`, `308`) emit `Cache-Control: public, max-age=3600`; temporary redirects (`302`, `307`) emit `Cache-Control: no-cache`; when Basic Auth (`-A`) is active, all redirects and `410` responses emit `Cache-Control: private, no-store`.
- **Custom `410.html`**: On a `410` rule, `bzot` serves `<docroot>/410.html` if present (otherwise plain-text `410 Gone\n`), and automatically excludes root `410.html` from the `-S` search index.
- **Source protection (`404`)**: Root `/_redirects` is always hidden from HTTP `GET`/`HEAD` (even if `-r` points elsewhere or is omitted), and the canonical `-r` file itself is also blocked (`404 Not Found`) if placed anywhere under `<docroot>`.
- **Dry-run & CLI testing (`-I`, `-t`)**: Validate a rules file and test individual paths (with optional query strings) before deploying:

```sh
# Validate rules and print rule counts
./bzot -r /path/to/_redirects -I

# Test how a URL path + query resolves
./bzot -r /path/to/_redirects -I -t "/blog/hello?utm=1"
```

- **Hot-reload (`SIGHUP`)**: Loaded after `-u` privilege drop (CoW-shared across workers) and reloaded live on `SIGHUP` alongside `-S`, keeping the previous ruleset intact if the file fails validation.

## Logging and Privacy

`bzot` is built with visitor privacy as a default rather than an afterthought:

### Access Logs (`-L`)

By design, `bzot` never logs `User-Agent`, `Referer`, cookies, `Authorization` headers, or URL query strings (so visitor `/search?q=...` terms are never written to disk). Each logged line contains only UTC timestamp, client IP field (zeroed by default), matched virtual host when `[site]` blocks are configured, HTTP status, method, and decoded path:

```text
2026-12-03T17:30:00Z 203.0.113.0 200 GET /posts/hello/
# In virtual-host mode:
2026-12-03T17:30:00Z 203.0.113.0 claudio.cica.li 200 GET /posts/hello/
```

Choose how client IPs and events are logged with `-L <mode>`:

- **`anon` (default)**: Logs all requests with the last IPv4 octet zeroed (`/24` subnet mask, e.g. `203.0.113.42` -> `203.0.113.0`) so you retain traffic health and `404` visibility without storing identifying IPs.
- **`errors`**: Logs only `4xx`/`5xx` responses (`400`, `401`, `403`, `404`, `410`, `416`, `431`, `5xx`), using the same `/24` IPv4 mask while staying silent for normal `200`/`304`/`3xx` traffic.
- **`none`**: Disables all per-request access logs (and per-connection timeout lines); only startup, reload, and error diagnostics remain.
- **`full`**: Logs the raw peer IP (`203.0.113.42`) when needed for debugging or tools like `fail2ban`.

```sh
# Strict zero-access-log mode
./bzot -p 8081 -d /path/to/site -L none

# Error-only anonymized logging
./bzot -p 8081 -d /path/to/site -L errors
```

*(Note: When running behind Cloudflare or another reverse proxy, the peer IP seen by `bzot` is already the proxy's edge IP rather than the visitor's home IP, since `bzot` does not parse `X-Forwarded-For`.)*

### Security & Privacy Response Headers

Every response (`200`, `206`, `3xx`, `4xx`, `503`) includes five fixed hardening and privacy headers chosen to avoid breaking static blogs or client-side apps:

- **`Referrer-Policy: strict-origin-when-cross-origin`**: Sends the full path on same-origin navigation, sends **only the origin** (`https://example.com/`, never specific article URLs or unlisted drafts) when visitors click external HTTPS links, and omits the header on HTTPS-to-HTTP downgrades. Unlike stricter `no-referrer`, this avoids breaking rare third-party embeds that check `Referer` and lets other indie blogs see referrals to your domain without leaking reader paths.
- **`Permissions-Policy: browsing-topics=()`**: Opts your site out of Chrome's Topics ad-targeting API with zero side effects. Hardware permissions (`camera`, `microphone`, `geolocation`) are intentionally not blocked globally so interactive web apps hosted on `bzot` continue to work.
- **`X-Frame-Options: DENY` & `Content-Security-Policy: frame-ancestors 'none'`**: Prevents your site from being embedded inside third-party `<iframe>`s (clickjacking protection). Side effect: legitimate cross-site `<iframe>` embeds of your pages are also blocked.
- **`X-Content-Type-Options: nosniff`**: Prevents browsers from MIME-sniffing static files into executable types.

## Running Tests

The test suite includes C unit tests (`tests/test_unit.c`) and Python integration tests (`tests/test_server.py`, covering both HTTP and HTTPS using only the Python 3 standard library + `openssl` CLI):

```sh
make test
```

To run the C unit tests under AddressSanitizer and UndefinedBehaviorSanitizer (catches buffer overflows, use-after-free, and undefined behavior at runtime):

```sh
make asan
```

To run the HTTP performance benchmarks ([`tests/bench.py`](tests/bench.py)), which auto-detect `oha`, `wrk`, or `ab` (or fall back to a built-in threaded Python client) against a deterministic 200-page blog corpus with static files, redirects, `410 Gone`, and `/search` queries:

```sh
# Default HTTP benchmark suite (5s per scenario, concurrency 16, plus scaling sweep)
make bench

# Customize duration, concurrency, corpus directory, or save JSON baseline
python3 tests/bench.py --duration 10 --concurrency 32 --corpus /path/to/site --json baseline.json
```

Note: because `bzot` forks per connection, benchmarks run on Linux reflect VPS production `req/s` much more closely than macOS (`fork()` on macOS is substantially slower).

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

Add `-S` to `ExecStart` to enable `/search` and/or `-r /path/to/_redirects` to enable redirects, or pass `-f /etc/bzot/bzot.conf` instead of a long CLI flag list, and run `sudo systemctl reload bzot` after deploying updates to trigger a zero-downtime `SIGHUP` reload of the search index and redirect rules.

`AmbientCapabilities=CAP_NET_BIND_SERVICE` lets `bzot` bind port `443` while running as `www-data` (make sure `/etc/bzot/origin.key` is readable by `www-data`, or start as `root` with `-u www-data` so `bzot` loads the root-owned key and drops privileges itself).

On Hetzner's firewall (or `ufw`), restrict inbound TCP port `443` to [Cloudflare's IP ranges](https://www.cloudflare.com/ips/) so `bzot` is not exposed directly to internet scanners.

## Limitations and Design Tradeoffs

`bzot` keeps its codebase small and auditable by making deliberate scope tradeoffs. If you outgrow any of these, put Cloudflare or a reverse proxy (`nginx`, `caddy`) in front of `bzot` or switch to one directly.

- **Process model (`fork()` per connection, `MAX_WORKERS = 64`)**:
  Each accepted connection forks a child process, giving strict per-connection isolation and zero-lock Copy-on-Write sharing for `-S` and `-r`, at the cost of `fork()` overhead (~1,600 to 2,200 req/s in local HTTP benchmarks) and a hard cap of `64` concurrent workers (`503 Service Unavailable` over HTTP when full; closed before handshake over TLS). It is not meant for thousands of concurrent idle/slow connections or WebSockets.
- **HTTP protocol & networking**:
  - Speaks HTTP/1.1 with `Connection: close` only (no HTTP Keep-Alive, HTTP/2, or HTTP/3).
  - Listens on IPv4 only (`AF_INET`); no IPv6 listener yet.
  - Supports `GET` and `HEAD` static serving only (`405` otherwise); no virtual hosting / SNI, CGI/FastCGI, or dynamic upstreams.
  - No multi-range responses (`multipart/byteranges`; multi-range `Range:` headers fall back to `200 OK`) and no on-the-fly compression (only pre-compressed `<file>.br` and `<file>.gz` companions on disk are served).
  - Security headers (`X-Frame-Options: DENY` and `Content-Security-Policy: frame-ancestors 'none'`) are always sent and cannot be toggled off, so served pages cannot be framed.
  - Fixed request limits: `8 KiB` max request headers (`431`), `2048`-byte max path/query, `10 s` handshake+header deadline, and `300 s` response deadline.
- **TLS & Basic Auth**:
  - TLS certificates (`-c`/`-k`/`-a`) and Basic Auth files (`-A`) are loaded once before dropping privileges (`-u`) so they can remain `chmod 600` owned by `root`; rotating certs or passwords requires a restart rather than `SIGHUP`.
  - Basic Auth (`-A`) is site-wide (no per-path rules), supports bcrypt only (`$2a$`/`$2b$`/`$2y$`, cost `4..14`, max `72`-byte passwords), and runs bcrypt on every request (intentionally CPU-bound).
- **Search engine (`-S`)**:
  - ASCII + Latin-1 accent folding only: no stemming, fuzzy/typo tolerance, quoted phrase matching, or non-Latin/CJK word segmentation; single-character tokens are skipped and prefix expansion starts at `3` characters.
  - Snapshot index built at startup and updated only on `SIGHUP` (regular `.html` files only; symlinks skipped; unlinked `.html` files under `<docroot>` remain searchable unless excluded with `<meta name="robots" content="noindex">`).
  - Resource caps: `4096` documents (`65536` discovered files), `2 MiB` per `.html` file, `64 MiB` extracted text, depth `32`, `200`-byte / `8`-term queries, `128` prefix expansions per term, and `limit` `1..50`.
- **Redirects (`-r`)**:
  - Static `301`/`302`/`307`/`308` redirects and `410 Gone` only: no `200` internal rewrites, regular expressions, named `:param` placeholders (strict trailing `/*` and single `:splat` only), or host/header conditions.
  - Evaluated linearly in file order (first match wins), capped at `4096` rules, `1 MiB` file size, `4096`-byte lines, and `8192`-byte expanded `Location`; `-r` must point to a regular file (`O_NOFOLLOW`, symlinks rejected).
- **Operations & portability**:
  - Foreground logging to `stdout`/`stderr` only (no built-in log rotation, JSON access logs, or `X-Forwarded-For` parsing; rely on `systemd`/`journald`).
  - Targets POSIX / Unix-like operating systems (Linux and macOS).
