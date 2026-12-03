/**
 * Bzot - Built with Zero Overhead & Tracking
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

/*
 * Initializes an SNI-capable TLS context for virtual hosting. default_cert /
 * default_key / default_client_ca may be NULL when every virtual host supplies
 * its own certificate and key via tls_add_sni_host().
 */
tls_ctx_t *tls_init_sni(const char *default_cert,
                        const char *default_key,
                        const char *default_client_ca);

/*
 * Registers hostname -> (cert_path, key_path, client_ca_path) on an SNI
 * context created with tls_init_sni(). Identical cert/key/CA tuples share a
 * single underlying SSL_CTX. Returns false on invalid input or OpenSSL error.
 */
bool tls_add_sni_host(tls_ctx_t *ctx,
                      const char *hostname,
                      const char *cert_path,
                      const char *key_path,
                      const char *client_ca_path);

/*
 * Returns the lowercased TLS SNI servername negotiated for conn, or NULL when
 * SNI was not negotiated (e.g. non-SNI single-site mode or TLS=0).
 */
const char *tls_conn_servername(const tls_conn_t *conn);

/* Releases a TLS context created by tls_init() or tls_init_sni(). Safe with NULL. */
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
