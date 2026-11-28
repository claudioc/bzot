#include "lib/net.h"

#include <assert.h>
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

/* Testing whether net_write_all sends a small payload intact over a socket. */
static void test_write_all_basic(void) {
  int fds[2];
  assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);

  const char *msg = "Hello from unit test!";
  size_t len = strlen(msg);
  assert(net_write_all(fds[0], msg, len) == (ssize_t)len);

  char buf[64];
  ssize_t n = read(fds[1], buf, sizeof(buf));
  assert(n == (ssize_t)len);
  assert(memcmp(buf, msg, len) == 0);

  close(fds[0]);
  close(fds[1]);
}

/* Testing whether net_write_all handles partial writes across a 128 KiB payload. */
static void test_write_all_large(void) {
  int fds[2];
  assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);

  const size_t total = 128 * 1024;
  unsigned char *payload = malloc(total);
  assert(payload != NULL);
  for (size_t i = 0; i < total; i++) {
    payload[i] = (unsigned char)(i & 0xFF);
  }

  pid_t pid = fork();
  assert(pid >= 0);

  if (pid == 0) {
    close(fds[0]);
    size_t received = 0;
    unsigned char chunk[4096];
    while (received < total) {
      ssize_t n = read(fds[1], chunk, sizeof(chunk));
      if (n <= 0) {
        _exit(1);
      }
      for (ssize_t i = 0; i < n; i++) {
        if (chunk[i] != (unsigned char)((received + (size_t)i) & 0xFF)) {
          _exit(2);
        }
      }
      received += (size_t)n;
    }
    close(fds[1]);
    _exit(0);
  }

  close(fds[1]);
  assert(net_write_all(fds[0], payload, total) == (ssize_t)total);
  close(fds[0]);

  int status = 0;
  assert(waitpid(pid, &status, 0) == pid);
  assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);

  free(payload);
}

/* Testing whether net_write_all returns -1 with EPIPE when the peer has closed. */
static void test_write_all_closed_peer(void) {
  int fds[2];
  assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);
  close(fds[1]);

  const char *msg = "broken pipe";
  assert(net_write_all(fds[0], msg, strlen(msg)) == -1);
  assert(errno == EPIPE);

  close(fds[0]);
}

/* Testing whether net_set_timeouts succeeds on a valid socket and fails on an invalid fd. */
static void test_set_timeouts(void) {
  int fds[2];
  assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);

  assert(net_set_timeouts(fds[0], 5) == true);
  assert(net_set_timeouts(-1, 5) == false);

  close(fds[0]);
  close(fds[1]);
}

int main(void) {
  signal(SIGPIPE, SIG_IGN);

  test_write_all_basic();
  test_write_all_large();
  test_write_all_closed_peer();
  test_set_timeouts();

  puts("All C unit tests passed.");
  return 0;
}
