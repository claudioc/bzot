/**
 * Bzot - Built with Zero Overhead & Tracking
 * lib/bcrypt.h: Self-contained OpenBSD-compatible EksBlowfish bcrypt hashing
 *               and verification ($2y$, $2b$, $2a$) for htpasswd files.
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
#ifndef BZOT_BCRYPT_H
#define BZOT_BCRYPT_H

#include <stdbool.h>
#include <stddef.h>

#define BCRYPT_HASH_LEN 60
#define BCRYPT_HASH_BUF_SIZE 64
#define BCRYPT_MAX_PASSWORD_LEN 72
#define BCRYPT_MIN_COST 4
#define BCRYPT_MAX_COST 14
#define BCRYPT_DEFAULT_COST 10

/*
 * Validates a 60-character bcrypt hash string ($2y$, $2b$, or $2a$), checking
 * version prefix, two-digit cost in [BCRYPT_MIN_COST, BCRYPT_MAX_COST], '$'
 * delimiter, and 53 valid bcrypt-Base64 characters.
 */
bool bcrypt_is_valid_hash(const char *hash);

/*
 * Computes a bcrypt hash for password using an existing setting prefix
 * ("$2[aby]$XX$<22-char-salt>...", at least 29 chars). Preserves the version
 * tag and cost from setting in out. Returns 0 on success, -1 on invalid
 * setting or if password exceeds BCRYPT_MAX_PASSWORD_LEN bytes.
 */
int bcrypt_hash_with_setting(const char *password,
                             const char *setting,
                             char out[BCRYPT_HASH_BUF_SIZE]);

/*
 * Generates a fresh 16-byte salt from /dev/urandom and hashes password with
 * $2y$ and the given cost (in [BCRYPT_MIN_COST, BCRYPT_MAX_COST]).
 * Returns 0 on success, -1 on error.
 */
int bcrypt_hash(const char *password, unsigned int cost, char out[BCRYPT_HASH_BUF_SIZE]);

/*
 * Verifies password against a 60-character bcrypt hash in constant time.
 * Rejects passwords longer than BCRYPT_MAX_PASSWORD_LEN bytes.
 */
bool bcrypt_verify(const char *password, const char *hash);

#endif /* BZOT_BCRYPT_H */
