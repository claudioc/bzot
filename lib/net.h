/**
 * Bzot - Built with Zero Overhead & Tracking
 * lib/net.h: Low-level POSIX socket option, timeout, and connection I/O helpers.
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
#ifndef BZOT_NET_H
#define BZOT_NET_H

#include "tls.h"

#include <stdbool.h>
#include <stddef.h>
#include <sys/types.h>

/*
 * Unified client connection handle. When tls is NULL, I/O uses plain POSIX
 * read()/write() on fd; otherwise I/O is encrypted via lib/tls.
 */
typedef struct {
  int fd;
  tls_conn_t *tls;
} net_conn_t;

/* Enables or disables a boolean SOL_SOCKET option on sockfd. */
bool net_set_sock_opt(int sockfd, int option, bool enable);

/* Sets both receive and send timeouts (in seconds) on sockfd. */
bool net_set_timeouts(int sockfd, int seconds);

/*
 * Writes all len bytes from buf to fd, retrying on EINTR and handling short
 * writes. Returns total bytes written, or -1 on error.
 */
ssize_t net_write_all(int fd, const void *buf, size_t len);

/* Reads up to len bytes from a plain or TLS connection, retrying on EINTR. */
ssize_t net_conn_read(net_conn_t *conn, void *buf, size_t len);

/* Writes all len bytes from buf to a plain or TLS connection. */
ssize_t net_conn_write_all(net_conn_t *conn, const void *buf, size_t len);

/* Closes a connection (sending TLS close_notify if encrypted) and its socket. */
void net_conn_close(net_conn_t *conn);

#endif /* BZOT_NET_H */
