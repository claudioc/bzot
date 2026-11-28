/**
 * Bzot - The useless HTTP server
 * main.c: Entry point, CLI option parsing, signal setup, privilege dropping,
 *         and TCP/TLS accept/fork loop.
 *
 * Copyright (C) 2018-2026, Claudio Cicali <claudio.cicali@gmail.com>
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */
#include "lib/config.h"
#include "lib/http.h"
#include "lib/net.h"
#include "lib/tls.h"
#include "lib/version.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <poll.h>
#include <pwd.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

/* Kernel queue size for completed TCP handshakes waiting for accept() (classic SOMAXCONN). */
#define LISTEN_BACKLOG 128

/*
 * Cap on concurrent forked worker processes. Each connection spawns a child
 * process, so 64 prevents a flood from exhausting RAM/PIDs on a small VPS while
 * easily handling a static blog behind Cloudflare.
 */
#define MAX_WORKERS 64

/* 8 KiB cap on HTTP request headers (matches common Apache/nginx defaults). */
#define MAX_REQUEST_SIZE 8192

/*
 * Max buffered unread bytes to drain (non-blocking) after SHUT_WR on 431.
 * Closing a socket with unread data left in the kernel receive buffer triggers
 * a TCP RST, which can discard the 431 response before the client reads it.
 * 64 KiB covers typical oversized headers while bounding work against abuse.
 */
#define MAX_DRAIN_BYTES 65536

/* Read/write timeout per client socket so stalled connections cannot hog workers. */
#define IO_TIMEOUT_SEC 10

// Using lldb on OSX, we can't debug child processes with VSC
#define USE_MULTIPROCESS true

static volatile sig_atomic_t running = 1;
#if USE_MULTIPROCESS
static volatile sig_atomic_t active_workers = 0;
#endif

static void handle_shutdown(int sig) {
  (void)sig;
  running = 0;
}

#if USE_MULTIPROCESS
/*
 * SIGCHLD handler: reaps all terminated child workers without blocking and
 * updates active_workers while preserving errno.
 */
static void cleanup_worker(int sig) {
  (void)sig;
  int saved_errno = errno;
  while (waitpid((pid_t)(-1), NULL, WNOHANG) > 0) {
    if (active_workers > 0) {
      active_workers--;
    }
  }
  errno = saved_errno;
}
#endif

/*
 * Installs signal handlers once at startup: ignores SIGPIPE, catches
 * SIGINT/SIGTERM for graceful shutdown (without SA_RESTART so accept() wakes
 * up), and reaps child workers on SIGCHLD when multiprocessing is enabled.
 */
static bool setup_signals(void) {
  struct sigaction sa;

  // Ignore SIGPIPE so writing to a closed client socket returns EPIPE
  memset(&sa, 0, sizeof(sa));
  sa.sa_handler = SIG_IGN;
  sigemptyset(&sa.sa_mask);
  if (sigaction(SIGPIPE, &sa, NULL) == -1) {
    return false;
  }

  // Graceful shutdown on SIGINT / SIGTERM (no SA_RESTART so accept() wakes up)
  memset(&sa, 0, sizeof(sa));
  sa.sa_handler = handle_shutdown;
  sigemptyset(&sa.sa_mask);
  if (sigaction(SIGINT, &sa, NULL) == -1 || sigaction(SIGTERM, &sa, NULL) == -1) {
    return false;
  }

#if USE_MULTIPROCESS
  memset(&sa, 0, sizeof(sa));
  sa.sa_handler = cleanup_worker;
  sigemptyset(&sa.sa_mask);
  sa.sa_flags = SA_RESTART | SA_NOCLDSTOP;
  if (sigaction(SIGCHLD, &sa, NULL) == -1) {
    return false;
  }
#endif

  return true;
}

/*
 * Drops root privileges to the given unprivileged user after bind() and TLS
 * key loading. Supplementary groups and GID must be dropped before UID because
 * once root UID is surrendered, group-changing syscalls are no longer permitted.
 */
static bool drop_privileges(const char *username) {
  struct passwd *pw = getpwnam(username);
  if (pw == NULL) {
    fprintf(stderr, "Unknown user '%s'\n", username);
    return false;
  }
  if (initgroups(username, pw->pw_gid) != 0) {
    fprintf(stderr, "initgroups('%s') failed: %s\n", username, strerror(errno));
    return false;
  }
  if (setgid(pw->pw_gid) != 0) {
    fprintf(stderr, "setgid(%u) failed: %s\n", (unsigned)pw->pw_gid, strerror(errno));
    return false;
  }
  if (setuid(pw->pw_uid) != 0) {
    fprintf(stderr, "setuid(%u) failed: %s\n", (unsigned)pw->pw_uid, strerror(errno));
    return false;
  }
  return true;
}

/* Prints command-line usage information to stderr. */
static void print_usage(const char *prog) {
  fprintf(stderr,
          "Usage: %s [-p port] [-d docroot] [-b bind_addr] [-s server_id] "
          "[-c cert.pem -k key.pem] [-u user] [-v] [-h]\n"
          "  -p port       Port to listen on (default: %d)\n"
          "  -d docroot    Directory to serve static files from (default: %s)\n"
          "  -b bind_addr  IPv4 address to bind to (default: %s)\n"
          "  -s server_id  Server header value, or \"\" to disable (default: %s)\n"
          "  -c cert.pem   TLS certificate chain file in PEM format (enables HTTPS)\n"
          "  -k key.pem    TLS private key file in PEM format (required with -c)\n"
          "  -u user       Drop privileges to this user after binding socket\n"
          "  -v            Print version and exit\n"
          "  -h            Show this help message\n",
          prog,
          BZOT_DEFAULT_CONFIG.port,
          BZOT_DEFAULT_CONFIG.docroot,
          BZOT_DEFAULT_CONFIG.bind_addr,
          BZOT_DEFAULT_CONFIG.server_identity);
}

/* Writes a single-line access log entry to stdout (suitable for journald). */
static void access_log(int status, const char *method, const char *path) {
  printf("%d %s %s\n", status, method ? method : "-", path ? path : "-");
  fflush(stdout);
}

/*
 * Handles a single client connection: applies I/O timeouts, runs the TLS
 * handshake if enabled, reads HTTP request headers up to MAX_REQUEST_SIZE,
 * rejects oversized headers with 431, parses the request, resolves the target
 * path safely inside docroot_real, and serves the static file or error.
 */
static void handle_connection(int sockfd,
                              const char *docroot_real,
                              const char *server_header,
                              tls_ctx_t *tls_ctx) {
  net_set_timeouts(sockfd, IO_TIMEOUT_SEC);

  net_conn_t conn = {.fd = sockfd, .tls = NULL};
  if (tls_ctx != NULL) {
    conn.tls = tls_accept(tls_ctx, sockfd);
    if (conn.tls == NULL) {
      close(sockfd);
      return;
    }
  }

  char buffer[MAX_REQUEST_SIZE + 1];
  size_t total_read = 0;
  bool headers_complete = false;

  while (total_read < MAX_REQUEST_SIZE) {
    ssize_t n = net_conn_read(&conn, buffer + total_read, MAX_REQUEST_SIZE - total_read);
    if (n <= 0) {
      break;
    }

    total_read += (size_t)n;
    buffer[total_read] = '\0';

    if (strstr(buffer, "\r\n\r\n") != NULL) {
      headers_complete = true;
      break;
    }
  }

  if (!headers_complete) {
    if (total_read == MAX_REQUEST_SIZE) {
      http_send_error(&conn, 431, NULL, false, server_header);
      access_log(431, NULL, NULL);
      if (conn.tls == NULL) {
        shutdown(sockfd, SHUT_WR);
        char drain[1024];
        size_t drained = 0;
        while (drained < MAX_DRAIN_BYTES) {
          ssize_t r = recv(sockfd, drain, sizeof(drain), MSG_DONTWAIT);
          if (r <= 0) {
            break;
          }
          drained += (size_t)r;
        }
      }
    }
    net_conn_close(&conn);
    return;
  }

  http_request_t req;
  int parse_err = http_parse_request(buffer, &req);
  if (parse_err != 0) {
    http_send_error(&conn, parse_err, NULL, false, server_header);
    access_log(parse_err, NULL, NULL);
    net_conn_close(&conn);
    return;
  }

  const char *method_str = (req.method == HTTP_METHOD_HEAD) ? "HEAD" : "GET";
  char resolved_path[PATH_MAX];
  bool needs_redirect = false;
  int status = http_resolve_path(
      docroot_real, req.path, resolved_path, sizeof(resolved_path), &needs_redirect);

  if (status == 301 && needs_redirect) {
    char location[HTTP_MAX_PATH + 2];
    snprintf(location, sizeof(location), "%s/", req.path);
    http_send_redirect(&conn, location, server_header);
  } else if (status == 200) {
    status = http_serve_file(&conn, resolved_path, &req, server_header);
  } else {
    http_send_error(&conn, status, docroot_real, req.method == HTTP_METHOD_HEAD, server_header);
  }

  access_log(status, method_str, req.path);
  net_conn_close(&conn);
}

int main(int argc, char **argv) {
  bzot_config_t cfg = BZOT_DEFAULT_CONFIG;

  int opt;
  while ((opt = getopt(argc, argv, "p:d:b:s:c:k:u:vh")) != -1) {
    switch (opt) {
      case 'p': {
        char *end = NULL;
        long val = strtol(optarg, &end, 10);
        if (end == optarg || *end != '\0' || val < 1 || val > 65535) {
          fprintf(stderr, "Invalid port: %s\n", optarg);
          return EXIT_FAILURE;
        }
        cfg.port = (int)val;
        break;
      }
      case 'd':
        cfg.docroot = optarg;
        break;
      case 'b':
        cfg.bind_addr = optarg;
        break;
      case 's':
        if (optarg[0] == '\0') {
          cfg.send_server_header = false;
          cfg.server_identity = NULL;
        } else {
          cfg.send_server_header = true;
          cfg.server_identity = optarg;
        }
        break;
      case 'c':
        cfg.tls_cert = optarg;
        break;
      case 'k':
        cfg.tls_key = optarg;
        break;
      case 'u':
        cfg.user = optarg;
        break;
      case 'v':
        printf("bzot %s%s\n", BZOT_VERSION, tls_is_supported() ? " (+tls)" : "");
        return EXIT_SUCCESS;
      case 'h':
        print_usage(argv[0]);
        return EXIT_SUCCESS;
      default:
        print_usage(argv[0]);
        return EXIT_FAILURE;
    }
  }

  if ((cfg.tls_cert != NULL) != (cfg.tls_key != NULL)) {
    fprintf(stderr, "Both -c <cert.pem> and -k <key.pem> must be provided to enable TLS\n");
    return EXIT_FAILURE;
  }

  const char *server_header = cfg.send_server_header ? cfg.server_identity : NULL;

  char docroot_real[PATH_MAX];
  if (realpath(cfg.docroot, docroot_real) == NULL) {
    fprintf(stderr, "Invalid docroot '%s': %s\n", cfg.docroot, strerror(errno));
    return EXIT_FAILURE;
  }
  struct stat root_st;
  if (stat(docroot_real, &root_st) != 0 || !S_ISDIR(root_st.st_mode)) {
    fprintf(stderr, "Docroot '%s' is not a directory\n", docroot_real);
    return EXIT_FAILURE;
  }

  /*
   * Load TLS cert & private key before dropping privileges, since private keys
   * are often mode 0600 owned by root.
   */
  tls_ctx_t *tls_ctx = NULL;
  if (cfg.tls_cert != NULL) {
    tls_ctx = tls_init(cfg.tls_cert, cfg.tls_key);
    if (tls_ctx == NULL) {
      return EXIT_FAILURE;
    }
  }

  if (!setup_signals()) {
    fprintf(stderr, "Failed to setup signal handlers: %s\n", strerror(errno));
    tls_shutdown(tls_ctx);
    return EXIT_FAILURE;
  }

  int server_sockfd = socket(AF_INET, SOCK_STREAM, 0);
  if (server_sockfd == -1) {
    fprintf(stderr, "Can't open server socket: %s\n", strerror(errno));
    tls_shutdown(tls_ctx);
    return EXIT_FAILURE;
  }

  net_set_sock_opt(server_sockfd, SO_REUSEADDR, true);
#ifdef SO_REUSEPORT
  net_set_sock_opt(server_sockfd, SO_REUSEPORT, true);
#endif

  struct sockaddr_in server;
  memset(&server, 0, sizeof(server));
  server.sin_family = AF_INET;
  server.sin_port = htons((uint16_t)cfg.port);
  if (inet_pton(AF_INET, cfg.bind_addr, &server.sin_addr) != 1) {
    fprintf(stderr, "Invalid bind address: %s\n", cfg.bind_addr);
    close(server_sockfd);
    tls_shutdown(tls_ctx);
    return EXIT_FAILURE;
  }

  if (bind(server_sockfd, (struct sockaddr *)&server, sizeof(server)) == -1) {
    fprintf(stderr, "Bind failed on %s:%d: %s\n", cfg.bind_addr, cfg.port, strerror(errno));
    close(server_sockfd);
    tls_shutdown(tls_ctx);
    return EXIT_FAILURE;
  }

  if (listen(server_sockfd, LISTEN_BACKLOG) == -1) {
    fprintf(stderr, "Listen failed on endpoint socket: %s\n", strerror(errno));
    close(server_sockfd);
    tls_shutdown(tls_ctx);
    return EXIT_FAILURE;
  }

  /* Drop root privileges after privileged bind() and TLS key loading */
  if (cfg.user != NULL && !drop_privileges(cfg.user)) {
    close(server_sockfd);
    tls_shutdown(tls_ctx);
    return EXIT_FAILURE;
  }

  printf("bzot %s serving %s on %s://%s:%d...\n",
         BZOT_VERSION,
         docroot_real,
         tls_ctx ? "https" : "http",
         cfg.bind_addr,
         cfg.port);
  fflush(stdout);

  while (running) {
    /*
     * Poll with a short timeout before accept() so a SIGTERM arriving between
     * the while(running) check and accept() cannot leave the server blocked.
     */
    struct pollfd pfd = {.fd = server_sockfd, .events = POLLIN};
    int ready = poll(&pfd, 1, 200);
    if (ready <= 0) {
      continue;
    }

    struct sockaddr_in client;
    socklen_t client_len = sizeof(client);
    memset(&client, 0, sizeof(client));

    int client_sockfd = accept(server_sockfd, (struct sockaddr *)&client, &client_len);
    if (client_sockfd == -1) {
      if (errno == EINTR || errno == ECONNABORTED || errno == EAGAIN || errno == EWOULDBLOCK) {
        continue;
      }
      fprintf(stderr, "Accept failed on server socket: %s\n", strerror(errno));
      continue;
    }

#if USE_MULTIPROCESS
    sigset_t mask, oldmask;
    sigemptyset(&mask);
    sigaddset(&mask, SIGCHLD);
    sigprocmask(SIG_BLOCK, &mask, &oldmask);

    if (active_workers >= MAX_WORKERS) {
      sigprocmask(SIG_SETMASK, &oldmask, NULL);
      if (tls_ctx == NULL) {
        net_conn_t busy_conn = {.fd = client_sockfd, .tls = NULL};
        net_set_timeouts(client_sockfd, 2);
        http_send_error(&busy_conn, 503, NULL, false, server_header);
      }
      close(client_sockfd);
      continue;
    }

    pid_t child_pid = fork();
    if (child_pid == -1) {
      sigprocmask(SIG_SETMASK, &oldmask, NULL);
      fprintf(stderr, "Fork failed on accept: %s\n", strerror(errno));
      close(client_sockfd);
      continue;
    }

    if (child_pid == 0) {
      sigprocmask(SIG_SETMASK, &oldmask, NULL);
      close(server_sockfd);
      handle_connection(client_sockfd, docroot_real, server_header, tls_ctx);
      _exit(0);
    } else {
      active_workers++;
      sigprocmask(SIG_SETMASK, &oldmask, NULL);
      close(client_sockfd);
    }
#else
    handle_connection(client_sockfd, docroot_real, server_header, tls_ctx);
#endif
  }

  close(server_sockfd);
  tls_shutdown(tls_ctx);
  puts("bzot shutting down.");
  return EXIT_SUCCESS;
}
