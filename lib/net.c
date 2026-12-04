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

#include <arpa/inet.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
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

/* Returns true if addr6 is an IPv4-mapped IPv6 address (::ffff:a.b.c.d). */
static bool is_ipv4_mapped(const struct in6_addr *addr6) {
  static const unsigned char prefix[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
  return memcmp(addr6->s6_addr, prefix, sizeof(prefix)) == 0;
}

bool net_parse_sockaddr(const char *ip,
                        int port,
                        struct sockaddr_storage *out_addr,
                        socklen_t *out_len,
                        bool *out_dual_stack) {
  if (ip == NULL || ip[0] == '\0' || strchr(ip, '%') != NULL || out_addr == NULL ||
      out_len == NULL || port < 0 || port > 65535) {
    return false;
  }

  memset(out_addr, 0, sizeof(*out_addr));
  if (out_dual_stack != NULL) {
    *out_dual_stack = false;
  }

  struct sockaddr_in sin;
  memset(&sin, 0, sizeof(sin));
  if (inet_pton(AF_INET, ip, &sin.sin_addr) == 1) {
    sin.sin_family = AF_INET;
    sin.sin_port = htons((uint16_t)port);
    memcpy(out_addr, &sin, sizeof(sin));
    *out_len = (socklen_t)sizeof(sin);
    return true;
  }

  struct sockaddr_in6 sin6;
  memset(&sin6, 0, sizeof(sin6));
  if (inet_pton(AF_INET6, ip, &sin6.sin6_addr) == 1) {
    sin6.sin6_family = AF_INET6;
    sin6.sin6_port = htons((uint16_t)port);
    memcpy(out_addr, &sin6, sizeof(sin6));
    *out_len = (socklen_t)sizeof(sin6);
    if (out_dual_stack != NULL) {
      *out_dual_stack = (IN6_IS_ADDR_UNSPECIFIED(&sin6.sin6_addr) != 0);
    }
    return true;
  }

  return false;
}

void net_sockaddr_to_ip(const struct sockaddr *sa, char *out, size_t out_size) {
  if (out == NULL || out_size < 2) {
    return;
  }
  if (sa == NULL) {
    strcpy(out, "-");
    return;
  }

  if (sa->sa_family == AF_INET) {
    const struct sockaddr_in *sin = (const struct sockaddr_in *)sa;
    if (inet_ntop(AF_INET, &sin->sin_addr, out, (socklen_t)out_size) == NULL) {
      strcpy(out, "-");
    }
    return;
  }

  if (sa->sa_family == AF_INET6) {
    const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)sa;
    if (is_ipv4_mapped(&sin6->sin6_addr)) {
      struct in_addr v4;
      memcpy(&v4, &sin6->sin6_addr.s6_addr[12], 4);
      if (inet_ntop(AF_INET, &v4, out, (socklen_t)out_size) == NULL) {
        strcpy(out, "-");
      }
      return;
    }
    if (inet_ntop(AF_INET6, &sin6->sin6_addr, out, (socklen_t)out_size) == NULL) {
      strcpy(out, "-");
    }
    return;
  }

  strcpy(out, "-");
}

void net_anonymize_ip(const char *ip, char *out, size_t out_size) {
  if (out == NULL || out_size < 2) {
    return;
  }
  if (ip == NULL || ip[0] == '\0') {
    strcpy(out, "-");
    return;
  }

  struct in_addr v4;
  if (inet_pton(AF_INET, ip, &v4) == 1) {
    unsigned char *b = (unsigned char *)&v4;
    b[3] = 0;
    if (inet_ntop(AF_INET, &v4, out, (socklen_t)out_size) == NULL) {
      strcpy(out, "-");
    }
    return;
  }

  struct in6_addr v6;
  if (inet_pton(AF_INET6, ip, &v6) == 1) {
    if (is_ipv4_mapped(&v6)) {
      struct in_addr mapped;
      memcpy(&mapped, &v6.s6_addr[12], 4);
      ((unsigned char *)&mapped)[3] = 0;
      if (inet_ntop(AF_INET, &mapped, out, (socklen_t)out_size) == NULL) {
        strcpy(out, "-");
      }
      return;
    }
    memset(&v6.s6_addr[6], 0, 10);
    if (inet_ntop(AF_INET6, &v6, out, (socklen_t)out_size) == NULL) {
      strcpy(out, "-");
    }
    return;
  }

  strcpy(out, "-");
}

void net_format_endpoint(const char *ip, int port, char *out, size_t out_size) {
  if (out == NULL || out_size == 0) {
    return;
  }
  const char *addr = (ip != NULL && ip[0] != '\0') ? ip : "-";
  if (strchr(addr, ':') != NULL) {
    snprintf(out, out_size, "[%s]:%d", addr, port);
  } else {
    snprintf(out, out_size, "%s:%d", addr, port);
  }
}
