/**
 * Bzot - Built with Zero Overhead & Tracking
 * lib/auth.h: HTTP Basic Authentication (RFC 7617) htpasswd credential store,
 *             strict Base64 decoder, realm/username validation, and upsert API.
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
#ifndef BZOT_AUTH_H
#define BZOT_AUTH_H

#include <stdbool.h>
#include <stddef.h>

#define AUTH_MAX_REALM_LEN 64
#define AUTH_MAX_USER_LEN 128

typedef struct auth_store auth_store_t;

/*
 * Strict RFC 4648 Base64 decoder.
 * Rejects lengths not divisible by 4, invalid characters, misplaced '='
 * padding, non-zero trailing pad bits, or destination buffer overflow.
 * Returns 0 on success (with decoded byte count written to *out_len), -1 on error.
 */
int auth_base64_decode(const char *src, unsigned char *dst, size_t dst_size, size_t *out_len);

/*
 * Validates an HTTP Basic Auth realm string: must be non-NULL, non-empty,
 * at most AUTH_MAX_REALM_LEN chars, printable ASCII (0x20..0x7E), and free of
 * '"' and '\\' so it cannot escape the quoted-string in WWW-Authenticate.
 */
bool auth_validate_realm(const char *realm);

/*
 * Validates an htpasswd username: non-NULL, non-empty, at most AUTH_MAX_USER_LEN
 * chars, printable non-whitespace ASCII (0x21..0x7E), and free of ':'.
 */
bool auth_validate_username(const char *username);

/*
 * Loads Apache htpasswd-format credentials (username:<bcrypt_hash>) from path,
 * skipping blank lines and '#' comments. Only bcrypt ($2y$, $2b$, $2a$) hashes
 * are accepted. Prints diagnostics to stderr and returns NULL on error or empty
 * store.
 */
auth_store_t *auth_load(const char *path);

/* Securely zeroes all secret material in store and frees all allocations. */
void auth_free(auth_store_t *store);

/*
 * Verifies an HTTP Authorization header value against store.
 * Performs constant-time username matching across all entries and runs a dummy
 * bcrypt verification on unknown usernames to prevent timing enumeration.
 */
bool auth_verify_header(const auth_store_t *store, const char *auth_header);

/*
 * Creates a new mode-0600 htpasswd file or atomically updates an existing one
 * (via mkstemp + fsync + rename), preserving comments, blank lines, and other
 * users. Sets *updated_existing (if non-NULL) to true when replacing an
 * existing user or false when appending. Returns 0 on success, -1 on error.
 */
int auth_upsert_user(const char *path,
                     const char *username,
                     const char *hash,
                     bool *updated_existing);

#endif /* BZOT_AUTH_H */
