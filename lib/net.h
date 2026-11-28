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
