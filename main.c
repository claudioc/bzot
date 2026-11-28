/**
 * Bzot – The useless http server
 * Copyright (C) 2018, Claudio Cicali <claudio.cicali@gmail.com>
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
#include "lib/net.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#define MY_PORT 8081
#define LISTEN_BACKLOG 128
#define MAX_WORKERS 64
#define MAX_REQUEST_SIZE 8192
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
 * Handles a single client connection: applies I/O timeouts, reads HTTP request
 * headers up to MAX_REQUEST_SIZE, rejects oversized headers with 431 (draining
 * buffered input after SHUT_WR to avoid TCP RST), and sends the HTTP response.
 */
static void handle_connection(int sockfd) {
  char buffer[MAX_REQUEST_SIZE + 1];
  size_t total_read = 0;
  bool headers_complete = false;

  net_set_timeouts(sockfd, IO_TIMEOUT_SEC);

  while (total_read < MAX_REQUEST_SIZE) {
    ssize_t n = read(sockfd, buffer + total_read, MAX_REQUEST_SIZE - total_read);
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      // Timeout (EAGAIN/EWOULDBLOCK) or connection error
      break;
    }
    if (n == 0) {
      // Client closed connection before completing headers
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
      const char *too_large =
          "HTTP/1.1 431 Request Header Fields Too Large\r\n"
          "Connection: close\r\n"
          "Content-Length: 0\r\n"
          "\r\n";
      net_write_all(sockfd, too_large, strlen(too_large));
      shutdown(sockfd, SHUT_WR);
      char drain[1024];
      size_t drained = 0;
      while (drained < 65536) {
        ssize_t r = recv(sockfd, drain, sizeof(drain), MSG_DONTWAIT);
        if (r <= 0) {
          break;
        }
        drained += (size_t)r;
      }
    }
    close(sockfd);
    return;
  }

  fwrite(buffer, 1, total_read, stdout);
  fflush(stdout);

  const char *body = "Hello from bzot!\r\n";
  char reply[256];
  int reply_len = snprintf(
      reply,
      sizeof(reply),
      "HTTP/1.1 200 OK\r\n"
      "Content-Type: text/plain; charset=utf-8\r\n"
      "Content-Length: %zu\r\n"
      "Connection: close\r\n"
      "\r\n"
      "%s",
      strlen(body),
      body);

  if (reply_len > 0 && (size_t)reply_len < sizeof(reply)) {
    net_write_all(sockfd, reply, (size_t)reply_len);
  }

  close(sockfd);
}

int main(int argc, char **argv) {
  int server_sockfd;
  int client_sockfd;
  struct sockaddr_in server;
  struct sockaddr_in client;

  (void)argc;
  (void)argv;

  if (!setup_signals()) {
    fprintf(stderr, "Failed to setup signal handlers: %s\n", strerror(errno));
    return EXIT_FAILURE;
  }

  server_sockfd = socket(AF_INET, SOCK_STREAM, 0);
  if (server_sockfd == -1) {
    fprintf(stderr, "Can't open server socket: %s\n", strerror(errno));
    return EXIT_FAILURE;
  }

  net_set_sock_opt(server_sockfd, SO_REUSEADDR, true);
#ifdef SO_REUSEPORT
  net_set_sock_opt(server_sockfd, SO_REUSEPORT, true);
#endif

  memset(&server, 0, sizeof(server));
  server.sin_family = AF_INET;
  server.sin_addr.s_addr = INADDR_ANY;
  server.sin_port = htons(MY_PORT);

  if (bind(server_sockfd, (struct sockaddr *)&server, sizeof(server)) == -1) {
    fprintf(stderr, "Bind failed on endpoint socket: %s\n", strerror(errno));
    close(server_sockfd);
    return EXIT_FAILURE;
  }

  if (listen(server_sockfd, LISTEN_BACKLOG) == -1) {
    fprintf(stderr, "Listen failed on endpoint socket: %s\n", strerror(errno));
    close(server_sockfd);
    return EXIT_FAILURE;
  }

  printf("bzot listening on port %d...\n", MY_PORT);
  fflush(stdout);

  while (running) {
    socklen_t client_len = sizeof(client);
    memset(&client, 0, sizeof(client));

    client_sockfd = accept(server_sockfd, (struct sockaddr *)&client, &client_len);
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
      const char *busy =
          "HTTP/1.1 503 Service Unavailable\r\n"
          "Connection: close\r\n"
          "Content-Length: 0\r\n"
          "\r\n";
      net_set_timeouts(client_sockfd, 2);
      net_write_all(client_sockfd, busy, strlen(busy));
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
      handle_connection(client_sockfd);
      _exit(0);
    } else {
      active_workers++;
      sigprocmask(SIG_SETMASK, &oldmask, NULL);
      close(client_sockfd);
    }
#else
    handle_connection(client_sockfd);
#endif
  }

  close(server_sockfd);
  puts("bzot shutting down.");
  return EXIT_SUCCESS;
}
