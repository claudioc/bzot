/**
 * Bzot - The useless HTTP server
 * lib/net.h: Low-level POSIX socket option, timeout, and full-write helpers.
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

#include <stdbool.h>
#include <stddef.h>
#include <sys/types.h>

/* Enables or disables a boolean SOL_SOCKET option on sockfd. */
bool net_set_sock_opt(int sockfd, int option, bool enable);

/* Sets both receive and send timeouts (in seconds) on sockfd. */
bool net_set_timeouts(int sockfd, int seconds);

/*
 * Writes all len bytes from buf to fd, retrying on EINTR and handling short
 * writes. Returns total bytes written, or -1 on error.
 */
ssize_t net_write_all(int fd, const void *buf, size_t len);

#endif /* BZOT_NET_H */
