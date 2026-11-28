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

```sh
make
./bzot -p 8081 -d /path/to/site
```

CLI options:

- `-p <port>`: Port to listen on (default: `8081`)
- `-d <docroot>`: Directory to serve static files from (default: `.`)
- `-b <bind_addr>`: IPv4 address to bind to (default: `127.0.0.1`)
- `-s <server_id>`: `Server` header value, or `""` to omit it (default: `bzot/x.y.z`)
- `-v`: Print version and exit
- `-h`: Show usage help

Stop the server cleanly with `Ctrl+C` (`SIGINT`) or `SIGTERM`.

### Static Serving Behavior

- Supports `GET` and `HEAD` (`405 Method Not Allowed` for other methods).
- Serves `index.html` automatically for directories and redirects `/dir` to `/dir/` (`301 Moved Permanently`).
- Protects against path traversal and symlinks escaping the document root (`403 Forbidden`).
- Serves `<docroot>/404.html` on missing files when present, otherwise a plain-text `404 Not Found`.
- Sets `Content-Type`, `Content-Length`, `Last-Modified`, `Cache-Control`, and handles `If-Modified-Since` (`304 Not Modified`).
- Streams files in 16 KiB chunks.

To remove build artifacts:

```sh
make clean
```

## Running Tests

The test suite includes C unit tests (`tests/test_unit.c`) and Python integration tests (`tests/test_server.py`, using only the Python 3 standard library):

```sh
make test
```

## Running as a Service (Ubuntu / systemd)

`bzot` intentionally runs in the foreground and logs to `stdout`/`stderr`. On Ubuntu or other `systemd`-based Linux servers, let `systemd` run it in the background, restart it on failure, and capture logs in `journald`.

Create `/etc/systemd/system/bzot.service`:

```ini
[Unit]
Description=bzot static HTTP server
After=network.target

[Service]
Type=simple
User=www-data
Group=www-data
ExecStart=/usr/local/bin/bzot -b 0.0.0.0 -p 80 -d /var/www/site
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

`AmbientCapabilities=CAP_NET_BIND_SERVICE` lets `bzot` bind privileged ports (`80`/`443`) while running as an unprivileged user (`www-data`).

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
- [ ] Add TLS via OpenSSL and deploy (see [TODO.md](TODO.md))
