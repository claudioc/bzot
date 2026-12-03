/**
 * Bzot - Built with Zero Overhead & Tracking
 * lib/fs.c: Safe bounded regular-file reader (O_NOFOLLOW, FIFO-safe).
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
#include "fs.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

char *fs_read_file(const char *path,
                   size_t max_bytes,
                   bool allow_empty,
                   const char *err_label,
                   size_t *out_len) {
  if (out_len != NULL) {
    *out_len = 0;
  }
  if (path == NULL || path[0] == '\0') {
    return NULL;
  }

  int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
  if (fd < 0) {
    if (err_label != NULL) {
      fprintf(stderr, "Failed to open %s '%s': %s\n", err_label, path, strerror(errno));
    }
    return NULL;
  }

  struct stat st;
  if (fstat(fd, &st) != 0) {
    if (err_label != NULL) {
      fprintf(stderr, "Failed to stat %s '%s': %s\n", err_label, path, strerror(errno));
    }
    close(fd);
    return NULL;
  }
  if (!S_ISREG(st.st_mode)) {
    if (err_label != NULL) {
      fprintf(stderr, "Path '%s' is not a regular %s\n", path, err_label);
    }
    close(fd);
    return NULL;
  }
  if (st.st_size < 0 || (!allow_empty && st.st_size == 0) || (size_t)st.st_size > max_bytes) {
    if (err_label != NULL) {
      fprintf(stderr, "%s '%s' exceeds maximum size (%zu bytes)\n", err_label, path, max_bytes);
    }
    close(fd);
    return NULL;
  }

  size_t size = (size_t)st.st_size;
  char *buf = malloc(size + 1);
  if (buf == NULL) {
    close(fd);
    return NULL;
  }

  size_t total = 0;
  while (total < size) {
    ssize_t n = read(fd, buf + total, size - total);
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      if (err_label != NULL) {
        fprintf(stderr, "Failed to read %s '%s': %s\n", err_label, path, strerror(errno));
      }
      free(buf);
      close(fd);
      return NULL;
    }
    if (n == 0) {
      break;
    }
    total += (size_t)n;
  }

  close(fd);
  buf[total] = '\0';
  if (out_len != NULL) {
    *out_len = total;
  }
  return buf;
}
