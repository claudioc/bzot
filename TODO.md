# bzot TODO

Roadmap to use `bzot` as a minimal HTTPS server.

## Phase 1: Core Hardening & Bug Fixes (done)
- [x] Fix buffer overflow, broken `realloc`, and unsigned `ssize_t` handling in `handle_connection`
- [x] Enforce max request header size (`431 Request Header Fields Too Large`)
- [x] Handle `EINTR` and transient errors in `accept()`, `read()`, and `write_all()`
- [x] Register signal handlers once via `sigaction`: ignore `SIGPIPE`, reap children via `SIGCHLD` with `SA_RESTART`, graceful shutdown on `SIGINT`/`SIGTERM`
- [x] Client socket I/O timeouts (`SO_RCVTIMEO` / `SO_SNDTIMEO`)
- [x] Cap concurrent worker processes (`MAX_WORKERS`, reply `503 Service Unavailable` when full)

## Phase 2: Static File Serving (done)
- [x] CLI flags: port (`-p`), document root (`-d`), optional bind address (`-b`), server identity (`-s`), version (`-v`)
- [x] HTTP/1.1 request line parsing (`GET` and `HEAD`; `405 Method Not Allowed` for other methods, `400 Bad Request` for malformed requests)
- [x] Strip query string and perform safe URL decoding (reject `%00` / null bytes)
- [x] Path traversal protection: resolve with `realpath()` and verify the target stays inside the canonical document root
- [x] Directory handling:
  - `301 Moved Permanently` redirect from `/dir` to `/dir/`
  - Serve `index.html` automatically inside directories
- [x] Error responses: `404 Not Found` (serving `<docroot>/404.html` if present), `403`, `400`, `405`
- [x] MIME type map (`.html`, `.css`, `.js`, `.xml`, `.json`, `.svg`, `.png`, `.jpg`, `.jpeg`, `.webp`, `.gif`, `.ico`, `.woff2`, `.txt`)
- [x] Standard HTTP headers: `Server`, `Content-Type`, `Content-Length`, `Last-Modified`, `Cache-Control`, `Connection: close`
- [x] Support `If-Modified-Since` -> `304 Not Modified`
- [x] Stream files in chunks (avoid loading large files entirely into RAM)
- [x] Unit and integration tests for Phase 2 (`200`, `301`, `304`, `400`, `403`, `404`, `405`, `431`, `HEAD`, streaming)

## Phase 3: TLS (OpenSSL) & Hetzner Deployment (done)
- [x] Dedicated `lib/tls.h` / `lib/tls.c` module:
  - Fully encapsulates OpenSSL (no OpenSSL headers or internals exposed in `main.c` or `lib/http.c`)
  - Internal library setup helper plus minimal public API: `tls_init`, `tls_accept`, `tls_read`, `tls_write_all`, `tls_close`, `tls_shutdown`
  - CLI flags for certificate and key (`-c`, `-k`), falling back to plain HTTP for local testing when omitted
- [x] Document **Cloudflare Origin Certificate** (15-year validity, Cloudflare **Full (Strict)** mode)
- [x] Drop privileges (`-u user`, `initgroups`/`setgid`/`setuid`) after binding port 443 and loading TLS keys
- [x] Compact access logging to stdout (`access_log`, suitable for `journald`)
- [x] `systemd` unit file and firewall guide in `README.md`
- [x] HTTPS integration tests in `tests/test_server.py`

## Phase 3.5: Security Review Fixes (done)
- [x] Per-connection wall-clock deadlines (`alarm()`): 10 s for handshake + headers, 300 s for the response (slowloris / slow-read DoS)
- [x] Hide dotfiles and dot-directories (`.git`, `.env`, ...) with `404`, allow `/.well-known/`
- [x] Safe directory redirects: collapse leading slashes (no protocol-relative open redirect), percent-encode `Location`, keep query string
- [x] Anti-framing and nosniff headers on every response (`X-Frame-Options`, `CSP frame-ancestors`, `X-Content-Type-Options`)
- [x] Validate `-s` server id (printable ASCII, max 128 chars)
- [x] Harden TLS (`SSL_OP_NO_RENEGOTIATION`, `SSL_OP_CIPHER_SERVER_PREFERENCE`) and add `-a <ca.pem>` mutual TLS (Cloudflare Authenticated Origin Pulls)
- [x] Refuse to run as `root` without `-u <user>`, verify `setuid(0)` fails after dropping privileges
- [x] Remove `SO_REUSEPORT` and back off on `EMFILE`/`ENFILE`/`ENOMEM` in `accept()`
- [x] Mitigate file-open TOCTOU with `O_NOFOLLOW` on canonicalized paths
- [x] Add `Date` header on all responses, require `Host` on HTTP/1.1 (reject duplicates), accept absolute-form targets
- [x] Include UTC timestamp and client IP in access logs (and log `503` rejections)
- [x] Harden `Makefile` (`-O2`, `_FORTIFY_SOURCE=2`, `-fstack-protector-strong`, PIE/RELRO on Linux, `-MMD -MP` header deps, `make asan`)

## Phase 4: Replace nginx (Config, Virtual Hosts, Basic Auth & Reverse Proxy)

### Phase 4.1: Configuration File (`bzot.conf` `[server]` + CLI Overrides) (done)
- [x] Opt-in `-f <file>` strict INI parser (`lib/config.h`, `lib/config.c`) covering all 14 `[server]` keys, literal `"..."` quoting, `O_NOFOLLOW` / `64 KiB` limits, relative path resolution against config dir, order-independent CLI overrides, `-I` resolved path inspection, and `404` HTTP hiding of `/bzot.conf` and canonical `-f` file

### Phase 4.2: Virtual Hosts & SNI (done)
- [x] Extend `bzot.conf` with multiple virtual host `[site <host>]` blocks (`Host:` routing, per-site `docroot`/`search`/`redirects`/`auth`, domain-level redirects e.g. `cica.li` -> `claudio.cica.li`, and path-prefix rules)
- [x] Optional SNI support in `lib/tls.c` (`SSL_CTX_set_tlsext_servername_callback`) if serving multiple unrelated domains with separate certificates

### Other Phase 4 Items
- [x] HTTP Basic Auth (`Authorization: Basic` Base64 decoding, constant-time credential check, `401 Unauthorized` + `WWW-Authenticate` header, `htpasswd` bcrypt compatibility, `bzot -P`)
- [ ] Reverse proxy (`proxy_pass`): forward HTTP requests/bodies to local upstreams with `X-Forwarded-For` / `X-Forwarded-Proto` and stream responses back

## Phase 5: HTTP Enhancements (done)
- [x] Conditional requests with weak `ETag` (`If-None-Match`): compute a weak ETag from `st_ino`, `st_size`, and `st_mtime` (e.g. `W/"<inode>-<size>-<mtime>"`, nginx-style, without hashing file contents) and return `304 Not Modified` on match
- [x] HTTP Range requests (`206 Partial Content`): advertise `Accept-Ranges: bytes` and support single-range `Range: bytes=start-end` using `lseek`/`fseeko` + `Content-Range` (plus `416 Range Not Satisfiable`) for audio/video scrubbing (Safari/mobile) and resumable downloads
- [x] Pre-compressed static assets (`.br` / `.gz` on disk, zero dependencies): when `Accept-Encoding` includes `br` or `gzip` and `<file>.br` or `<file>.gz` exists on disk, serve the pre-compressed file directly with `Content-Encoding` and `Vary: Accept-Encoding` while keeping the original `Content-Type`

## Phase 6: Search Engine (done)

### Phase 6.1: Offline Search Engine (`lib/search`)
- [x] Lightweight single-pass HTML extractor (`<title>`, `<h1>`, `<h2>`, `<body>`, entity decoding, `<meta name="robots" content="noindex">` opt-out, skipping comments/`<script>`/`<style>`/`<noscript>`/`<svg>`, and malformed-HTML recovery for unclosed tags/bare `<`)
- [x] Recursive docroot `.html` scanner (regular files only; skip symlinks, dotfiles/dot-dirs, and root `404.html`; cap at 4096 docs / 2 MiB per file)
- [x] UTF-8 Latin accent-folding tokenizer (min 2 chars) and RAM inverted index with BM25 ranking, field boosts (`<title>` > `<h1>` > `<h2>` > `<body>`), multi-word AND, prefix matching, and plain-text snippets
- [x] C unit tests in `tests/test_unit.c` verified under `make asan`

### Phase 6.2: HTTP JSON Endpoint (`/search`)
- [x] Opt-in `-S` CLI flag (`404` when disabled) and startup indexing before `fork()` (CoW shared across workers)
- [x] `GET`/`HEAD /search?q=...&limit=...` JSON response with strict escaping, Basic Auth `-A` protection, `Cache-Control` (`private, no-store` with auth / `public, max-age=60` without), and query limits (200 bytes / 8 terms, `limit` default 10 / max 50)
- [x] CLI dry-run inspection (`-I`) with index stats (docs, terms, postings, RAM, skipped counts, build time) and one-shot test query (`-q <query>`)
- [x] Python integration tests (`TLS=1` and `TLS=0`)

### Phase 6.3: `SIGHUP` Hot-Reload, Docs & Release (`0.6.0`)
- [x] Async-signal-safe `SIGHUP` hot index reload in parent `poll()` loop (keeping previous index if rebuild fails) and `systemd` `ExecReload`
- [x] `SIGHUP` hot-reload integration test
- [x] Update `README.md` (including CLI `-S`, `-I`, `-q`, JSON endpoint, `SIGHUP` reload, and a dedicated section describing the search engine algorithm, approach, unlinked-page privacy/`noindex`, `/search` shadowing, `<nav>`/`<footer>` exclusion, Latin-1 accent scope, 2-char minimum / 3-char prefix rule, RAM/expansion caps, and malformed-HTML recovery including unbalanced quotes), `ChangeLog`, and bump version to `0.6.0`

## Phase 7: Redirects (`_redirects`) (done)

### Phase 7.1: Offline Redirects Engine (`lib/redirects`)
- [x] Strict `_redirects` parser (`source destination [status [preserve|drop]]`, `#` comments, `301`/`302`/`307`/`308` + `410` with required `-` destination, required explicit `drop` when destination contains `?`, trailing `/*` and single `:splat` validation, direct self-loop & unsafe-scheme rejection, `1 MiB` / `4096`-rule cap, FIFO/symlink-safe `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` file reader)
- [x] First-match-wins matcher with strict exact matching, percent-encoded `:splat` substitution, leading-slash open-redirect collapse, and `preserve`/`drop` query handling (`redirects_load`, `redirects_parse`, `redirects_match`, `redirects_get_stats`, `redirects_free`)
- [x] C unit tests in `tests/test_unit.c` verified under `make asan`

### Phase 7.2: HTTP/CLI Wiring, `SIGHUP` Reload, Docs & Release (`0.7.0`)
- [x] Opt-in `-r <redirects_file>` CLI flag loaded after `-u` privilege drop (CoW shared across workers), hiding the canonical `-r` file and root `/_redirects` from static HTTP serving (`404`)
- [x] Generalized `301`/`302`/`307`/`308` redirect responses with `Cache-Control` (`public, max-age=3600` permanent / `no-cache` temporary / `private, no-store` with `-A`), optional `<docroot>/410.html` on `410 Gone`, and precedence `Basic Auth -> Redirects -> /search -> Static`
- [x] Extend `-I` inspect mode for `-r <file>` stats and unify `-q` into `-t <input>` as the single CLI dry-run tester (search query or redirect URL path)
- [x] Reload `-r` ruleset on `SIGHUP` alongside `-S` (preserving previous rules on read/parse error)
- [x] Python integration tests (`TLS=1` and `TLS=0`), dedicated Redirects section in `README.md` (explicitly documenting `?`+`drop`, `410` `-` syntax, and `*`/`:splat` rules), `ChangeLog`, and version bump to `0.7.0`

## Future Ideas (maybe)
- [ ] Minimal dynamic endpoints (e.g. blog comments?)
