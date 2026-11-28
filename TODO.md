# bzot TODO

Roadmap to use `bzot` as a minimal HTTPS server for serving the static blog on a Hetzner VPS behind Cloudflare.

## Phase 1: Core Hardening & Bug Fixes (done)
- [x] Fix buffer overflow, broken `realloc`, and unsigned `ssize_t` handling in `handle_connection`
- [x] Enforce max request header size (`431 Request Header Fields Too Large`)
- [x] Handle `EINTR` and transient errors in `accept()`, `read()`, and `write_all()`
- [x] Register signal handlers once via `sigaction`: ignore `SIGPIPE`, reap children via `SIGCHLD` with `SA_RESTART`, graceful shutdown on `SIGINT`/`SIGTERM`
- [x] Client socket I/O timeouts (`SO_RCVTIMEO` / `SO_SNDTIMEO`)
- [x] Cap concurrent worker processes (`MAX_WORKERS`, reply `503 Service Unavailable` when full)

## Phase 2: Static File Serving (blog)
- [ ] CLI flags: port (`-p`), document root (`-d`), optional bind address (`-b`)
- [ ] HTTP/1.1 request line parsing (`GET` and `HEAD`; `405 Method Not Allowed` for other methods, `400 Bad Request` for malformed requests)
- [ ] Strip query string and perform safe URL decoding (reject `%00` / null bytes)
- [ ] Path traversal protection: resolve with `realpath()` and verify the target stays inside the canonical document root
- [ ] Directory handling:
  - `301 Moved Permanently` redirect from `/dir` to `/dir/`
  - Serve `index.html` automatically inside directories
- [ ] Error responses: `404 Not Found` (serving `<docroot>/404.html` if present), `403`, `400`, `405`
- [ ] MIME type map (`.html`, `.css`, `.js`, `.xml`, `.json`, `.svg`, `.png`, `.jpg`, `.jpeg`, `.webp`, `.gif`, `.ico`, `.woff2`, `.txt`)
- [ ] Standard HTTP headers: `Content-Type`, `Content-Length`, `Last-Modified`, `Cache-Control`, `Connection: close`
- [ ] Support `If-Modified-Since` -> `304 Not Modified`
- [ ] Stream files in chunks (avoid loading large files entirely into RAM)
- [ ] Unit and integration tests for Phase 2:
  - `200 OK` for files, `index.html`, `HEAD` (no body), MIME types, and chunked streaming
  - `301 Moved Permanently` (directory without trailing slash) and `304 Not Modified` (`If-Modified-Since`)
  - Error status codes: `400 Bad Request` (malformed request line, `%00`, invalid percent-encoding), `403 Forbidden` (path traversal, unreadable file), `404 Not Found` (default and custom `404.html`), `405 Method Not Allowed` (`POST`/`DELETE`)

## Phase 3: TLS (OpenSSL) & Hetzner Deployment
- [ ] Dedicated `lib/tls.h` / `lib/tls.c` module:
  - Fully encapsulate OpenSSL (no OpenSSL headers or internals exposed in `main.c`)
  - Internal library setup helper plus a minimal public API: `tls_init(cert_path, key_path)`, `tls_accept(fd)`, `tls_read(...)`, `tls_write(...)`, `tls_close(...)`, `tls_shutdown()`
  - CLI flags for certificate and key (`-c`, `-k`), falling back to plain HTTP for local testing when omitted
- [ ] Use a **Cloudflare Origin Certificate** (15-year validity, Cloudflare **Full (Strict)** mode, no certbot/renewal needed)
- [ ] Drop privileges (`-u user`, `setgid`/`setuid`) after binding port 443
- [ ] Compact logging to stdout/stderr (suitable for `journald`)
- [ ] `systemd` unit file for Hetzner + firewall rules (port 443 open only to Cloudflare IPs)

## Future Ideas (maybe)
- [ ] Minimal dynamic endpoints (e.g. blog comments?)
