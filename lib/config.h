/**
 * Bzot - Built with Zero Overhead & Tracking
 * lib/config.h: Runtime configuration struct, compile-time defaults, and
 *               strict INI configuration file parser ([server] & [site]).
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
#ifndef BZOT_CONFIG_H
#define BZOT_CONFIG_H

#include "version.h"

#include <stdbool.h>
#include <stddef.h>

typedef enum {
  LOG_MODE_ANON = 0,
  LOG_MODE_NONE = 1,
  LOG_MODE_ERRORS = 2,
  LOG_MODE_FULL = 3
} log_mode_t;

/*
 * Runtime configuration for bzot. Initialized from BZOT_DEFAULT_CONFIG and
 * overridden by an optional config file and CLI flags.
 */
typedef struct {
  int port;
  const char *docroot;
  const char *bind_addr;
  bool send_server_header;
  const char *server_identity;
  const char *tls_cert;
  const char *tls_key;
  const char *tls_client_ca;
  const char *auth_file;
  const char *auth_realm;
  const char *user;
  bool enable_search;
  const char *search_path;
  bool search_path_set;
  const char *redirects_file;
  bool enable_precompressed;
  log_mode_t log_mode;
} bzot_config_t;

#define CONFIG_DEFAULT_SEARCH_PATH "/search"
#define CONFIG_MAX_SEARCH_PATH_LEN 128

static const bzot_config_t BZOT_DEFAULT_CONFIG = {
    .port = 8081,
    .docroot = ".",
    .bind_addr = "127.0.0.1",
    .send_server_header = true,
    .server_identity = "bzot/" BZOT_VERSION,
    .tls_cert = NULL,
    .tls_key = NULL,
    .tls_client_ca = NULL,
    .auth_file = NULL,
    .auth_realm = "Restricted",
    .user = NULL,
    .enable_search = false,
    .search_path = CONFIG_DEFAULT_SEARCH_PATH,
    .search_path_set = false,
    .redirects_file = NULL,
    .enable_precompressed = true,
    .log_mode = LOG_MODE_ANON,
};

#define CONFIG_MAX_FILE_BYTES (64 * 1024)
#define CONFIG_MAX_LINE_LEN 4096
#define CONFIG_MAX_SERVER_ID_LEN 128
#define CONFIG_MAX_SITES 64
#define CONFIG_MAX_SITE_HOSTS 8
#define CONFIG_MAX_HOST_LEN 253

typedef struct {
  const char *hosts[CONFIG_MAX_SITE_HOSTS];
  size_t host_count;
  const char *docroot;
  const char *redirect_url;
  int redirect_status;
  bool enable_search;
  const char *search_path;
  bool search_path_set;
  const char *redirects_file;
  const char *auth_file;
  const char *auth_realm;
  bool auth_realm_set;
  bool enable_precompressed;
  const char *tls_cert;
  const char *tls_key;
  const char *tls_client_ca;
} config_site_t;

typedef struct config_doc config_doc_t;

/*
 * Safely opens and parses a bzot INI configuration file (O_NOFOLLOW |
 * O_NONBLOCK | O_CLOEXEC, regular file up to CONFIG_MAX_FILE_BYTES). Resolves
 * relative paths in the file against the directory containing file_path.
 * Logs line-numbered diagnostics to stderr and returns NULL on failure.
 */
config_doc_t *config_load(const char *file_path);

/*
 * Parses an in-memory INI configuration buffer (len bytes) using base_dir
 * (if non-NULL/non-empty) to resolve relative path keys and source_name in
 * error messages. Caller must free the returned document with config_free().
 */
config_doc_t *config_parse(const char *buf,
                           size_t len,
                           const char *base_dir,
                           const char *source_name);

/*
 * Applies parsed configuration keys from doc onto *cfg. Sets *auth_realm_set
 * to true if auth_realm was present in doc. Any string pointers stored in
 * *cfg remain valid until config_free(doc).
 */
void config_apply(const config_doc_t *doc, bzot_config_t *cfg, bool *auth_realm_set);

/* Returns the number of [site ...] blocks parsed in doc (0 if single-site). */
size_t config_site_count(const config_doc_t *doc);

/* Returns the read-only parsed view of site index, or NULL if out of range. */
const config_site_t *config_site_at(const config_doc_t *doc, size_t index);

/* Frees all memory associated with doc. Safe to call with NULL. */
void config_free(config_doc_t *doc);

/*
 * Validates and normalizes a hostname (lowercase ASCII DNS/IPv4 labels, no
 * wildcards or empty labels). When allow_port is true, accepts an optional
 * valid ':port' suffix and strips it from out.
 */
bool config_normalize_host(const char *raw, char *out, size_t out_size, bool allow_port);

/* Parses a port string strictly as ASCII digits in [1..65535]. */
bool config_parse_port(const char *val, int *out_port);

/* Validates an IPv4 or IPv6 bind address literal via net_parse_sockaddr(). */
bool config_validate_bind_addr(const char *val);

/*
 * Validates a Server header identity string (non-NULL, at most
 * CONFIG_MAX_SERVER_ID_LEN bytes, printable ASCII 0x20..0x7E only; empty
 * string is valid and disables emitting the Server header).
 */
bool config_validate_server_id(const char *val);

/* Validates a privilege-drop username (non-empty printable ASCII without whitespace). */
bool config_validate_user(const char *val);

/*
 * Validates a search endpoint URL path: must start with '/', be 2..CONFIG_MAX_SEARCH_PATH_LEN
 * bytes long, not end with '/', contain no empty '//', '.', or '..' segments, and use only
 * RFC 3986 unreserved path characters ([A-Za-z0-9._~-]).
 */
bool config_validate_search_path(const char *val);

/* Parses an access log mode token ("anon", "errors", "none", or "full"). */
bool config_parse_log_mode(const char *val, log_mode_t *out_mode);

/* Returns the canonical string name for mode. */
const char *config_log_mode_name(log_mode_t mode);

#endif /* BZOT_CONFIG_H */
