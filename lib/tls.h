/**
 * Bzot - The HTTP Server that searches
 * lib/tls.h: Minimal opaque TLS interface isolating OpenSSL from the rest of bzot.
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
#ifndef BZOT_TLS_H
#define BZOT_TLS_H

#include <stdbool.h>
#include <stddef.h>
#include <sys/types.h>

typedef struct tls_ctx tls_ctx_t;
typedef struct tls_conn tls_conn_t;

/* Returns true if bzot was compiled with OpenSSL TLS support (TLS=1). */
bool tls_is_supported(void);

/*
 * Initializes OpenSSL internally, enforces TLS 1.2+ (no renegotiation), loads
 * the certificate chain and private key from PEM files, and verifies they match.
 * If client_ca_path is non-NULL, clients must present a certificate signed by
 * that CA (mutual TLS, e.g. Cloudflare Authenticated Origin Pulls).
 * Returns an opaque context on success, or NULL on failure.
 */
tls_ctx_t *tls_init(const char *cert_path, const char *key_path, const char *client_ca_path);

/* Releases a TLS context created by tls_init(). Safe to call with NULL. */
void tls_shutdown(tls_ctx_t *ctx);

/*
 * Performs a server-side TLS handshake over an already-accepted TCP socket.
 * Returns an opaque connection handle on success, or NULL on handshake failure.
 */
tls_conn_t *tls_accept(tls_ctx_t *ctx, int sockfd);

/*
 * Reads up to len decrypted bytes from a TLS connection, retrying on EINTR.
 * Returns bytes read (> 0), 0 on clean TLS EOF, or -1 on error/timeout.
 */
ssize_t tls_read(tls_conn_t *conn, void *buf, size_t len);

/*
 * Encrypts and writes all len bytes from buf over a TLS connection, retrying
 * on EINTR and partial writes. Returns total bytes written, or -1 on error.
 */
ssize_t tls_write_all(tls_conn_t *conn, const void *buf, size_t len);

/*
 * Sends a TLS close_notify alert and frees the TLS connection handle.
 * Does not close the underlying socket file descriptor.
 */
void tls_close(tls_conn_t *conn);

#endif /* BZOT_TLS_H */
