/**
 * Bzot - The HTTP Server that searches
 * lib/tls.c: OpenSSL-backed TLS implementation encapsulated behind lib/tls.h.
 *            When compiled without BZOT_USE_TLS (make TLS=0), compiles no-op
 *            stubs with zero OpenSSL headers or library dependencies.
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
#include "tls.h"

#include <stdio.h>

#ifdef BZOT_USE_TLS

#include <errno.h>
#include <limits.h>
#include <stdlib.h>

#include <openssl/err.h>
#include <openssl/ssl.h>

struct tls_ctx {
  SSL_CTX *ssl_ctx;
};

struct tls_conn {
  SSL *ssl;
};

bool tls_is_supported(void) {
  return true;
}

/*
 * One-time internal OpenSSL setup. OpenSSL 1.1+ auto-initializes most state,
 * but calling OPENSSL_init_ssl explicitly ensures error strings are loaded.
 */
static void tls_library_setup(void) {
  static bool initialized = false;
  if (!initialized) {
    OPENSSL_init_ssl(OPENSSL_INIT_LOAD_SSL_STRINGS | OPENSSL_INIT_LOAD_CRYPTO_STRINGS, NULL);
    initialized = true;
  }
}

tls_ctx_t *tls_init(const char *cert_path, const char *key_path, const char *client_ca_path) {
  if (cert_path == NULL || key_path == NULL) {
    return NULL;
  }

  tls_library_setup();

  SSL_CTX *ssl_ctx = SSL_CTX_new(TLS_server_method());
  if (ssl_ctx == NULL) {
    ERR_print_errors_fp(stderr);
    return NULL;
  }

  /* Reject legacy SSLv3 / TLS 1.0 / TLS 1.1 protocols */
  if (SSL_CTX_set_min_proto_version(ssl_ctx, TLS1_2_VERSION) != 1) {
    ERR_print_errors_fp(stderr);
    SSL_CTX_free(ssl_ctx);
    return NULL;
  }

  /*
   * - No TLS 1.2 renegotiation: clients could otherwise force repeated
   *   expensive handshakes on one connection (CPU DoS).
   * - Prefer the server's cipher order over the client's.
   */
  long opts = SSL_OP_CIPHER_SERVER_PREFERENCE;
#ifdef SSL_OP_NO_RENEGOTIATION
  opts |= SSL_OP_NO_RENEGOTIATION;
#endif
  SSL_CTX_set_options(ssl_ctx, opts);

  /* Load full certificate chain (leaf + intermediates, e.g. Cloudflare Origin Cert) */
  if (SSL_CTX_use_certificate_chain_file(ssl_ctx, cert_path) != 1) {
    fprintf(stderr, "Failed to load TLS certificate '%s':\n", cert_path);
    ERR_print_errors_fp(stderr);
    SSL_CTX_free(ssl_ctx);
    return NULL;
  }

  if (SSL_CTX_use_PrivateKey_file(ssl_ctx, key_path, SSL_FILETYPE_PEM) != 1) {
    fprintf(stderr, "Failed to load TLS private key '%s':\n", key_path);
    ERR_print_errors_fp(stderr);
    SSL_CTX_free(ssl_ctx);
    return NULL;
  }

  if (SSL_CTX_check_private_key(ssl_ctx) != 1) {
    fprintf(stderr, "TLS private key does not match certificate\n");
    ERR_print_errors_fp(stderr);
    SSL_CTX_free(ssl_ctx);
    return NULL;
  }

  /*
   * Optional mutual TLS: require every client to present a certificate signed
   * by client_ca_path. With Cloudflare "Authenticated Origin Pulls" this means
   * only Cloudflare can talk to the origin, even if the firewall is open.
   */
  if (client_ca_path != NULL) {
    if (SSL_CTX_load_verify_locations(ssl_ctx, client_ca_path, NULL) != 1) {
      fprintf(stderr, "Failed to load client CA '%s':\n", client_ca_path);
      ERR_print_errors_fp(stderr);
      SSL_CTX_free(ssl_ctx);
      return NULL;
    }
    STACK_OF(X509_NAME) *ca_names = SSL_load_client_CA_file(client_ca_path);
    if (ca_names != NULL) {
      SSL_CTX_set_client_CA_list(ssl_ctx, ca_names);
    }
    SSL_CTX_set_verify(ssl_ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
  }

  tls_ctx_t *ctx = malloc(sizeof(*ctx));
  if (ctx == NULL) {
    SSL_CTX_free(ssl_ctx);
    return NULL;
  }
  ctx->ssl_ctx = ssl_ctx;
  return ctx;
}

void tls_shutdown(tls_ctx_t *ctx) {
  if (ctx == NULL) {
    return;
  }
  SSL_CTX_free(ctx->ssl_ctx);
  free(ctx);
}

tls_conn_t *tls_accept(tls_ctx_t *ctx, int sockfd) {
  if (ctx == NULL) {
    return NULL;
  }

  SSL *ssl = SSL_new(ctx->ssl_ctx);
  if (ssl == NULL) {
    return NULL;
  }

  if (SSL_set_fd(ssl, sockfd) != 1) {
    SSL_free(ssl);
    return NULL;
  }

  if (SSL_accept(ssl) != 1) {
    SSL_free(ssl);
    return NULL;
  }

  tls_conn_t *conn = malloc(sizeof(*conn));
  if (conn == NULL) {
    SSL_shutdown(ssl);
    SSL_free(ssl);
    return NULL;
  }
  conn->ssl = ssl;
  return conn;
}

ssize_t tls_read(tls_conn_t *conn, void *buf, size_t len) {
  if (conn == NULL || buf == NULL) {
    return -1;
  }
  int chunk = (len > (size_t)INT_MAX) ? INT_MAX : (int)len;

  for (;;) {
    errno = 0;
    int n = SSL_read(conn->ssl, buf, chunk);
    if (n > 0) {
      return (ssize_t)n;
    }
    int err = SSL_get_error(conn->ssl, n);
    if (err == SSL_ERROR_ZERO_RETURN) {
      return 0;
    }
    if (err == SSL_ERROR_SYSCALL && errno == EINTR) {
      continue;
    }
    return -1;
  }
}

ssize_t tls_write_all(tls_conn_t *conn, const void *buf, size_t len) {
  if (conn == NULL || buf == NULL) {
    return -1;
  }

  const unsigned char *p = (const unsigned char *)buf;
  size_t written = 0;

  while (written < len) {
    size_t remaining = len - written;
    int chunk = (remaining > (size_t)INT_MAX) ? INT_MAX : (int)remaining;
    errno = 0;
    int n = SSL_write(conn->ssl, p + written, chunk);
    if (n > 0) {
      written += (size_t)n;
      continue;
    }
    int err = SSL_get_error(conn->ssl, n);
    if (err == SSL_ERROR_SYSCALL && errno == EINTR) {
      continue;
    }
    return -1;
  }

  return (ssize_t)written;
}

void tls_close(tls_conn_t *conn) {
  if (conn == NULL) {
    return;
  }
  SSL_shutdown(conn->ssl);
  SSL_free(conn->ssl);
  free(conn);
}

#else /* !BZOT_USE_TLS */

bool tls_is_supported(void) {
  return false;
}

tls_ctx_t *tls_init(const char *cert_path, const char *key_path, const char *client_ca_path) {
  (void)cert_path;
  (void)key_path;
  (void)client_ca_path;
  fprintf(stderr, "TLS support is not compiled in (rebuild with TLS=1)\n");
  return NULL;
}

void tls_shutdown(tls_ctx_t *ctx) {
  (void)ctx;
}

tls_conn_t *tls_accept(tls_ctx_t *ctx, int sockfd) {
  (void)ctx;
  (void)sockfd;
  return NULL;
}

ssize_t tls_read(tls_conn_t *conn, void *buf, size_t len) {
  (void)conn;
  (void)buf;
  (void)len;
  return -1;
}

ssize_t tls_write_all(tls_conn_t *conn, const void *buf, size_t len) {
  (void)conn;
  (void)buf;
  (void)len;
  return -1;
}

void tls_close(tls_conn_t *conn) {
  (void)conn;
}

#endif /* BZOT_USE_TLS */
