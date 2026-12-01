# BZOT

This is apparently something similar to an HTTP server. A server which speaks HTTP. You send it HTTP requests, and it returns HTTP responses.

## Seriously?

I was once very good at C and I miss those years. What should I do, then? But write some random C, obviously.

But what can I do? A network server, of course. And why HTTP? Well, because…

- It's pretty straightforward (you know how it's supposed to work and how to _start_ testing its features)
- There are plenty of clients to test it, and it's easy to benchmark
- Can be quite complicated, addressing all those weird edge cases right?
- It's an incremental effort (start from HTTP, add HTTPS…)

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
- `-s <server_id>`: `Server` header value, or `""` to omit it (default: `bzot/0.5.0`)
- `-c <cert.pem>`: TLS certificate chain file in PEM format (enables HTTPS)
- `-k <key.pem>`: TLS private key file in PEM format (required with `-c`)
- `-a <ca.pem>`: Require TLS client certificates signed by this CA (mutual TLS, e.g. Cloudflare Authenticated Origin Pulls)
- `-A <auth_file>`: Enable HTTP Basic Auth using an `htpasswd`-format bcrypt file
- `-R <realm>`: HTTP Basic Auth realm (default: `Restricted`, requires `-A`)
- `-P <user>`: Generate a bcrypt hash (`$2y$10$...`) for `<user>` and write/update the `-A` file (or print `user:hash` to stdout if `-A` is omitted)
- `-u <user>`: Drop root privileges to this user after binding the socket and loading TLS keys (required when started as `root`)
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
