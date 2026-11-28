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
