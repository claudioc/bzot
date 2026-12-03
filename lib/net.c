/**
 * Bzot - Built with Zero Overhead & Tracking
 * lib/net.c: Implementation of POSIX socket options, I/O timeouts, and transport I/O.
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
#include "net.h"

#include <errno.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

bool net_set_sock_opt(int sockfd, int option, bool enable) {
  int yes = (enable ? 1 : 0);
  int err = setsockopt(sockfd, SOL_SOCKET, option, &yes, sizeof(yes));
  return !err;
}

bool net_set_timeouts(int sockfd, int seconds) {
  struct timeval tv;
  tv.tv_sec = seconds;
  tv.tv_usec = 0;
  if (setsockopt(sockfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) == -1) {
    return false;
  }
  if (setsockopt(sockfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv)) == -1) {
    return false;
  }
  return true;
}

ssize_t net_write_all(int fd, const void *buf, size_t len) {
  const unsigned char *p = (const unsigned char *)buf;
  size_t written = 0;

  while (written < len) {
    ssize_t n = write(fd, p + written, len - written);
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      return -1;
    }
    if (n == 0) {
      break;
    }
    written += (size_t)n;
  }

  return (ssize_t)written;
}

ssize_t net_conn_read(net_conn_t *conn, void *buf, size_t len) {
  if (conn->tls != NULL) {
    return tls_read(conn->tls, buf, len);
  }
  for (;;) {
    ssize_t n = read(conn->fd, buf, len);
    if (n < 0 && errno == EINTR) {
      continue;
    }
    return n;
  }
}

ssize_t net_conn_write_all(net_conn_t *conn, const void *buf, size_t len) {
  if (conn->tls != NULL) {
    return tls_write_all(conn->tls, buf, len);
  }
  return net_write_all(conn->fd, buf, len);
}

void net_conn_close(net_conn_t *conn) {
  if (conn->tls != NULL) {
    tls_close(conn->tls);
    conn->tls = NULL;
  }
  if (conn->fd >= 0) {
    close(conn->fd);
    conn->fd = -1;
  }
}
