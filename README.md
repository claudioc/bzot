# BZOT

This is apparently something similar to an HTTP server. A server which speaks HTTP. You send it HTTP requests, and it returns HTTP responses.

## Seriously?

I was once very good at C and I miss those years. What should I do, then? But write some random C, obviously.

But what can I do? A network server, of course. And why HTTP? Well, because…

- It's pretty straightforward (you know how it's supposed to work and how to _start_ testing its features)
- There are plenty of clients to test it, and it's easy to benchmark
- Can be quite complicated, addressing all those weird edge cases right?
- It's an incremental effort (start from HTTP, add HTTPS, then HTTP/2…)

## Build and Run

```sh
make
./bzot
```

By default `bzot` listens on port `8081`. Stop it cleanly with `Ctrl+C` (`SIGINT`) or `SIGTERM`.

To remove build artifacts:

```sh
make clean
```

## Running Tests

The test suite includes C unit tests (`tests/test_unit.c`) and Python integration tests (`tests/test_server.py`, using only the Python 3 standard library):

```sh
make test
```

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
- [ ] Parse the HTTP request and serve static files (see [TODO.md](TODO.md))
