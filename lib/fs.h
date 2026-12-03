/**
 * Bzot - Built with Zero Overhead & Tracking
 * lib/fs.h: Safe bounded regular-file reader (O_NOFOLLOW, FIFO-safe).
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
#ifndef BZOT_FS_H
#define BZOT_FS_H

#include <stdbool.h>
#include <stddef.h>

/*
 * Safely opens and reads a regular non-symlink file (O_NOFOLLOW | O_NONBLOCK |
 * O_CLOEXEC) up to max_bytes. Rejects 0-byte files when allow_empty is false.
 * Returns a heap-allocated NUL-terminated buffer (and sets *out_len if
 * non-NULL), or NULL on error. Logs diagnostics to stderr when err_label is
 * non-NULL.
 */
char *fs_read_file(const char *path,
                   size_t max_bytes,
                   bool allow_empty,
                   const char *err_label,
                   size_t *out_len);

#endif /* BZOT_FS_H */
