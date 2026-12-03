/**
 * Bzot - Built with Zero Overhead & Tracking
 * lib/tls.c: OpenSSL-backed TLS & SNI implementation encapsulated behind lib/tls.h.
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
#include <string.h>
#include <strings.h>

#include <openssl/err.h>
#include <openssl/ssl.h>

typedef struct {
  char *cert_path;
  char *key_path;
  char *ca_path;
  SSL_CTX *ssl_ctx;
} tls_ctx_entry_t;

typedef struct {
  char *hostname;
  SSL_CTX *ssl_ctx;
} tls_sni_host_t;

struct tls_ctx {
  SSL_CTX *default_ssl_ctx;
  bool sni_enabled;
  tls_ctx_entry_t *entries;
  size_t entry_count;
  size_t entry_cap;
  tls_sni_host_t *hosts;
  size_t host_count;
  size_t host_cap;
};

struct tls_conn {
  SSL *ssl;
  char servername[256];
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

/* Compares two optional path strings safely (both NULL is equal). */
static bool opt_str_eq(const char *a, const char *b) {
  if (a == NULL || b == NULL) {
    return a == b;
  }
  return strcmp(a, b) == 0;
}

/* Builds one hardened TLS 1.2+ OpenSSL SSL_CTX from PEM files. */
static SSL_CTX *create_ssl_ctx(const char *cert_path,
                               const char *key_path,
                               const char *client_ca_path) {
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

  return ssl_ctx;
}

/* Reuses an existing SSL_CTX for matching (cert, key, ca) paths or creates a new one. */
static SSL_CTX *get_or_create_ctx(tls_ctx_t *ctx,
                                  const char *cert_path,
                                  const char *key_path,
                                  const char *client_ca_path) {
  for (size_t i = 0; i < ctx->entry_count; i++) {
    const tls_ctx_entry_t *e = &ctx->entries[i];
    if (opt_str_eq(e->cert_path, cert_path) && opt_str_eq(e->key_path, key_path) &&
        opt_str_eq(e->ca_path, client_ca_path)) {
      return e->ssl_ctx;
    }
  }

  if (ctx->entry_count == ctx->entry_cap) {
    size_t new_cap = (ctx->entry_cap == 0) ? 4 : ctx->entry_cap * 2;
    tls_ctx_entry_t *grown = realloc(ctx->entries, new_cap * sizeof(*grown));
    if (grown == NULL) {
      return NULL;
    }
    ctx->entries = grown;
    ctx->entry_cap = new_cap;
  }

  SSL_CTX *ssl_ctx = create_ssl_ctx(cert_path, key_path, client_ca_path);
  if (ssl_ctx == NULL) {
    return NULL;
  }

  char *cert_copy = strdup(cert_path);
  char *key_copy = strdup(key_path);
  char *ca_copy = (client_ca_path != NULL) ? strdup(client_ca_path) : NULL;
  if (cert_copy == NULL || key_copy == NULL || (client_ca_path != NULL && ca_copy == NULL)) {
    free(cert_copy);
    free(key_copy);
    free(ca_copy);
    SSL_CTX_free(ssl_ctx);
    return NULL;
  }

  tls_ctx_entry_t *slot = &ctx->entries[ctx->entry_count++];
  slot->cert_path = cert_copy;
  slot->key_path = key_copy;
  slot->ca_path = ca_copy;
  slot->ssl_ctx = ssl_ctx;
  return ssl_ctx;
}

/* OpenSSL SNI callback: selects the per-host SSL_CTX or aborts unknown SNI names. */
static int sni_servername_cb(SSL *ssl, int *al, void *arg) {
  tls_ctx_t *ctx = (tls_ctx_t *)arg;
  const char *srv = SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name);
  if (ctx == NULL || srv == NULL || srv[0] == '\0') {
    if (al != NULL) {
      *al = SSL_AD_UNRECOGNIZED_NAME;
    }
    return SSL_TLSEXT_ERR_ALERT_FATAL;
  }

  for (size_t i = 0; i < ctx->host_count; i++) {
    if (strcasecmp(srv, ctx->hosts[i].hostname) == 0) {
      SSL_CTX *target = ctx->hosts[i].ssl_ctx;
      SSL_set_SSL_CTX(ssl, target);
      /* SSL_set_SSL_CTX does not copy verify_mode to the active SSL handle. */
      SSL_set_verify(ssl, SSL_CTX_get_verify_mode(target), SSL_CTX_get_verify_callback(target));
      return SSL_TLSEXT_ERR_OK;
    }
  }

  if (al != NULL) {
    *al = SSL_AD_UNRECOGNIZED_NAME;
  }
  return SSL_TLSEXT_ERR_ALERT_FATAL;
}

tls_ctx_t *tls_init(const char *cert_path, const char *key_path, const char *client_ca_path) {
  if (cert_path == NULL || key_path == NULL) {
    return NULL;
  }

  tls_ctx_t *ctx = calloc(1, sizeof(*ctx));
  if (ctx == NULL) {
    return NULL;
  }

  SSL_CTX *ssl_ctx = get_or_create_ctx(ctx, cert_path, key_path, client_ca_path);
  if (ssl_ctx == NULL) {
    tls_shutdown(ctx);
    return NULL;
  }
  ctx->default_ssl_ctx = ssl_ctx;
  return ctx;
}

tls_ctx_t *tls_init_sni(const char *default_cert,
                        const char *default_key,
                        const char *default_client_ca) {
  tls_library_setup();
  tls_ctx_t *ctx = calloc(1, sizeof(*ctx));
  if (ctx == NULL) {
    return NULL;
  }
  ctx->sni_enabled = true;

  if (default_cert != NULL || default_key != NULL) {
    SSL_CTX *ssl_ctx = get_or_create_ctx(ctx, default_cert, default_key, default_client_ca);
    if (ssl_ctx == NULL) {
      tls_shutdown(ctx);
      return NULL;
    }
    ctx->default_ssl_ctx = ssl_ctx;
    SSL_CTX_set_tlsext_servername_callback(ctx->default_ssl_ctx, sni_servername_cb);
    SSL_CTX_set_tlsext_servername_arg(ctx->default_ssl_ctx, ctx);
  }
  return ctx;
}

bool tls_add_sni_host(tls_ctx_t *ctx,
                      const char *hostname,
                      const char *cert_path,
                      const char *key_path,
                      const char *client_ca_path) {
  if (ctx == NULL || !ctx->sni_enabled || hostname == NULL || hostname[0] == '\0' ||
      cert_path == NULL || key_path == NULL) {
    return false;
  }

  SSL_CTX *ssl_ctx = get_or_create_ctx(ctx, cert_path, key_path, client_ca_path);
  if (ssl_ctx == NULL) {
    return false;
  }

  if (ctx->host_count == ctx->host_cap) {
    size_t new_cap = (ctx->host_cap == 0) ? 8 : ctx->host_cap * 2;
    tls_sni_host_t *grown = realloc(ctx->hosts, new_cap * sizeof(*grown));
    if (grown == NULL) {
      return false;
    }
    ctx->hosts = grown;
    ctx->host_cap = new_cap;
  }

  char *host_copy = strdup(hostname);
  if (host_copy == NULL) {
    return false;
  }
  ctx->hosts[ctx->host_count].hostname = host_copy;
  ctx->hosts[ctx->host_count].ssl_ctx = ssl_ctx;
  ctx->host_count++;

  if (ctx->default_ssl_ctx == NULL) {
    ctx->default_ssl_ctx = ssl_ctx;
    SSL_CTX_set_tlsext_servername_callback(ctx->default_ssl_ctx, sni_servername_cb);
    SSL_CTX_set_tlsext_servername_arg(ctx->default_ssl_ctx, ctx);
  }
  return true;
}

void tls_shutdown(tls_ctx_t *ctx) {
  if (ctx == NULL) {
    return;
  }
  for (size_t i = 0; i < ctx->host_count; i++) {
    free(ctx->hosts[i].hostname);
  }
  free(ctx->hosts);
  for (size_t i = 0; i < ctx->entry_count; i++) {
    SSL_CTX_free(ctx->entries[i].ssl_ctx);
    free(ctx->entries[i].cert_path);
    free(ctx->entries[i].key_path);
    free(ctx->entries[i].ca_path);
  }
  free(ctx->entries);
  free(ctx);
}

tls_conn_t *tls_accept(tls_ctx_t *ctx, int sockfd) {
  if (ctx == NULL || ctx->default_ssl_ctx == NULL) {
    return NULL;
  }

  SSL *ssl = SSL_new(ctx->default_ssl_ctx);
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

  tls_conn_t *conn = calloc(1, sizeof(*conn));
  if (conn == NULL) {
    SSL_shutdown(ssl);
    SSL_free(ssl);
    return NULL;
  }

  if (ctx->sni_enabled) {
    const char *srv = SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name);
    if (srv == NULL || srv[0] == '\0' || strlen(srv) >= sizeof(conn->servername)) {
      free(conn);
      SSL_shutdown(ssl);
      SSL_free(ssl);
      return NULL;
    }
    size_t i = 0;
    for (; srv[i] != '\0'; i++) {
      unsigned char c = (unsigned char)srv[i];
      if (c >= 'A' && c <= 'Z') {
        c = (unsigned char)(c + ('a' - 'A'));
      }
      conn->servername[i] = (char)c;
    }
    conn->servername[i] = '\0';
  }

  conn->ssl = ssl;
  return conn;
}

const char *tls_conn_servername(const tls_conn_t *conn) {
  if (conn == NULL || conn->servername[0] == '\0') {
    return NULL;
  }
  return conn->servername;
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

tls_ctx_t *tls_init_sni(const char *default_cert,
                        const char *default_key,
                        const char *default_client_ca) {
  (void)default_cert;
  (void)default_key;
  (void)default_client_ca;
  fprintf(stderr, "TLS support is not compiled in (rebuild with TLS=1)\n");
  return NULL;
}

bool tls_add_sni_host(tls_ctx_t *ctx,
                      const char *hostname,
                      const char *cert_path,
                      const char *key_path,
                      const char *client_ca_path) {
  (void)ctx;
  (void)hostname;
  (void)cert_path;
  (void)key_path;
  (void)client_ca_path;
  return false;
}

const char *tls_conn_servername(const tls_conn_t *conn) {
  (void)conn;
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
