/**
 * Bzot - Built with Zero Overhead & Tracking
 * lib/config.c: Strict fail-fast INI configuration parser for bzot [server]
 *               and [site <host>] settings.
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
#if !defined(__APPLE__)
#define _GNU_SOURCE
#endif

#include "config.h"
#include "auth.h"
#include "fs.h"
#include "http.h"
#include "net.h"

#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

typedef enum {
  CONFIG_KEY_PORT = 0,
  CONFIG_KEY_BIND,
  CONFIG_KEY_DOCROOT,
  CONFIG_KEY_SERVER,
  CONFIG_KEY_TLS_CERT,
  CONFIG_KEY_TLS_KEY,
  CONFIG_KEY_TLS_CLIENT_CA,
  CONFIG_KEY_AUTH_FILE,
  CONFIG_KEY_AUTH_REALM,
  CONFIG_KEY_USER,
  CONFIG_KEY_SEARCH,
  CONFIG_KEY_SEARCH_PATH,
  CONFIG_KEY_REDIRECTS,
  CONFIG_KEY_PRECOMPRESSED,
  CONFIG_KEY_LOG,
  CONFIG_KEY_REDIRECT,
  CONFIG_KEY_REDIRECT_STATUS,
  CONFIG_KEY_COUNT
} config_key_id_t;

#define KEY_SCOPE_SERVER (1u << 0)
#define KEY_SCOPE_SITE (1u << 1)
#define KEY_SCOPE_SITE_ONLY_WHEN_VHOSTS (1u << 2)

typedef struct {
  const char *name;
  config_key_id_t id;
  unsigned int scopes;
} config_key_spec_t;

static const config_key_spec_t CONFIG_KEY_SPECS[] = {
    {"port", CONFIG_KEY_PORT, KEY_SCOPE_SERVER},
    {"bind", CONFIG_KEY_BIND, KEY_SCOPE_SERVER},
    {"docroot", CONFIG_KEY_DOCROOT, KEY_SCOPE_SERVER | KEY_SCOPE_SITE | KEY_SCOPE_SITE_ONLY_WHEN_VHOSTS},
    {"server", CONFIG_KEY_SERVER, KEY_SCOPE_SERVER},
    {"tls_cert", CONFIG_KEY_TLS_CERT, KEY_SCOPE_SERVER | KEY_SCOPE_SITE},
    {"tls_key", CONFIG_KEY_TLS_KEY, KEY_SCOPE_SERVER | KEY_SCOPE_SITE},
    {"tls_client_ca", CONFIG_KEY_TLS_CLIENT_CA, KEY_SCOPE_SERVER | KEY_SCOPE_SITE},
    {"auth_file", CONFIG_KEY_AUTH_FILE, KEY_SCOPE_SERVER | KEY_SCOPE_SITE | KEY_SCOPE_SITE_ONLY_WHEN_VHOSTS},
    {"auth_realm", CONFIG_KEY_AUTH_REALM, KEY_SCOPE_SERVER | KEY_SCOPE_SITE | KEY_SCOPE_SITE_ONLY_WHEN_VHOSTS},
    {"user", CONFIG_KEY_USER, KEY_SCOPE_SERVER},
    {"search", CONFIG_KEY_SEARCH, KEY_SCOPE_SERVER | KEY_SCOPE_SITE | KEY_SCOPE_SITE_ONLY_WHEN_VHOSTS},
    {"search_path", CONFIG_KEY_SEARCH_PATH, KEY_SCOPE_SERVER | KEY_SCOPE_SITE | KEY_SCOPE_SITE_ONLY_WHEN_VHOSTS},
    {"redirects", CONFIG_KEY_REDIRECTS, KEY_SCOPE_SERVER | KEY_SCOPE_SITE | KEY_SCOPE_SITE_ONLY_WHEN_VHOSTS},
    {"precompressed", CONFIG_KEY_PRECOMPRESSED, KEY_SCOPE_SERVER | KEY_SCOPE_SITE | KEY_SCOPE_SITE_ONLY_WHEN_VHOSTS},
    {"log", CONFIG_KEY_LOG, KEY_SCOPE_SERVER},
    {"redirect", CONFIG_KEY_REDIRECT, KEY_SCOPE_SITE},
    {"redirect_status", CONFIG_KEY_REDIRECT_STATUS, KEY_SCOPE_SITE},
};

typedef enum {
  SEC_NONE = 0,
  SEC_SERVER,
  SEC_SITE
} section_kind_t;

typedef struct {
  config_site_t view;
  uint32_t seen_keys;
  char *hosts[CONFIG_MAX_SITE_HOSTS];
  char *docroot;
  char *redirect_url;
  char *search_path;
  char *redirects_file;
  char *auth_file;
  char *auth_realm;
  char *tls_cert;
  char *tls_key;
  char *tls_client_ca;
} site_entry_t;

struct config_doc {
  section_kind_t current_sec;
  bool seen_server_section;
  int port;
  char *bind_addr;
  bool send_server_header;
  char *server_identity;
  char *user;
  log_mode_t log_mode;
  site_entry_t server_site;
  site_entry_t *sites;
  size_t site_count;
  size_t site_cap;
};

static bool is_ows(char c) {
  return c == ' ' || c == '\t';
}

/* Looks up a recognized config key spec, or returns NULL if unknown. */
static const config_key_spec_t *lookup_key_spec(const char *key) {
  for (size_t i = 0; i < sizeof(CONFIG_KEY_SPECS) / sizeof(CONFIG_KEY_SPECS[0]); i++) {
    if (strcmp(key, CONFIG_KEY_SPECS[i].name) == 0) {
      return &CONFIG_KEY_SPECS[i];
    }
  }
  return NULL;
}

/* Resolves val relative to base_dir when val is not absolute; returns heap-allocated string. */
static char *resolve_config_path(const char *base_dir, const char *val) {
  if (val[0] == '/' || base_dir == NULL || base_dir[0] == '\0') {
    return strdup(val);
  }
  size_t blen = strlen(base_dir);
  size_t vlen = strlen(val);
  bool need_slash = (base_dir[blen - 1] != '/');
  size_t total = blen + (need_slash ? 1 : 0) + vlen + 1;
  char *out = malloc(total);
  if (out == NULL) {
    return NULL;
  }
  if (need_slash) {
    snprintf(out, total, "%s/%s", base_dir, val);
  } else {
    snprintf(out, total, "%s%s", base_dir, val);
  }
  return out;
}

bool config_parse_port(const char *val, int *out_port) {
  return http_parse_port(val, out_port);
}

bool config_validate_bind_addr(const char *val) {
  struct sockaddr_storage ss;
  socklen_t ss_len = 0;
  return net_parse_sockaddr(val, 1, &ss, &ss_len, NULL);
}

bool config_validate_server_id(const char *val) {
  if (val == NULL) {
    return false;
  }
  size_t len = strlen(val);
  if (len > CONFIG_MAX_SERVER_ID_LEN) {
    return false;
  }
  for (size_t i = 0; i < len; i++) {
    unsigned char c = (unsigned char)val[i];
    if (c < 0x20 || c >= 0x7F) {
      return false;
    }
  }
  return true;
}

bool config_validate_user(const char *val) {
  if (val == NULL || val[0] == '\0') {
    return false;
  }
  for (const char *p = val; *p != '\0'; p++) {
    unsigned char c = (unsigned char)*p;
    if (c <= 0x20 || c >= 0x7F) {
      return false;
    }
  }
  return true;
}

bool config_validate_search_path(const char *val) {
  if (val == NULL || val[0] != '/') {
    return false;
  }
  size_t len = strlen(val);
  if (len < 2 || len > CONFIG_MAX_SEARCH_PATH_LEN || val[len - 1] == '/') {
    return false;
  }
  size_t seg_start = 1;
  for (size_t i = 1; i <= len; i++) {
    char c = val[i];
    if (c == '/' || c == '\0') {
      size_t seg_len = i - seg_start;
      if (seg_len == 0 ||
          (seg_len == 1 && val[seg_start] == '.') ||
          (seg_len == 2 && val[seg_start] == '.' && val[seg_start + 1] == '.')) {
        return false;
      }
      seg_start = i + 1;
    } else {
      bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '~';
      if (!ok) {
        return false;
      }
    }
  }
  return true;
}

bool config_parse_log_mode(const char *val, log_mode_t *out_mode) {
  if (val == NULL || out_mode == NULL) {
    return false;
  }
  if (strcmp(val, "anon") == 0) {
    *out_mode = LOG_MODE_ANON;
    return true;
  }
  if (strcmp(val, "errors") == 0) {
    *out_mode = LOG_MODE_ERRORS;
    return true;
  }
  if (strcmp(val, "none") == 0) {
    *out_mode = LOG_MODE_NONE;
    return true;
  }
  if (strcmp(val, "full") == 0) {
    *out_mode = LOG_MODE_FULL;
    return true;
  }
  return false;
}

const char *config_log_mode_name(log_mode_t mode) {
  switch (mode) {
    case LOG_MODE_ANON:   return "anon";
    case LOG_MODE_NONE:   return "none";
    case LOG_MODE_ERRORS: return "errors";
    case LOG_MODE_FULL:   return "full";
  }
  return "anon";
}

bool config_normalize_host(const char *raw, char *out, size_t out_size, bool allow_port) {
  /* [site ...] virtual host headers only allow DNS/IPv4 hostnames, not [IPv6]. */
  if (raw == NULL || raw[0] == '[') {
    return false;
  }
  return http_normalize_host(raw, out, out_size, allow_port);
}

/* Parses a strict boolean token ("true" or "false"); returns false on invalid tokens. */
static bool parse_bool_value(const char *val, bool *out) {
  if (strcmp(val, "true") == 0) {
    *out = true;
    return true;
  }
  if (strcmp(val, "false") == 0) {
    *out = false;
    return true;
  }
  return false;
}

/* Parses and validates one INI value token (either literal "..." quoted or unquoted). */
static bool parse_value_slice(const char *raw,
                              size_t raw_len,
                              char *out,
                              size_t out_size,
                              size_t line_no,
                              const char *src_name) {
  size_t i = 0;
  while (i < raw_len && is_ows(raw[i])) {
    i++;
  }
  if (i >= raw_len || raw[i] == '#') {
    fprintf(stderr,
            "%s:%zu: empty unquoted value (use \"\" for explicit empty string)\n",
            src_name,
            line_no);
    return false;
  }

  if (raw[i] == '"') {
    i++;
    size_t vstart = i;
    while (i < raw_len && raw[i] != '"') {
      unsigned char c = (unsigned char)raw[i];
      if (c < 0x20 || c == 0x7F) {
        fprintf(stderr, "%s:%zu: control character in quoted value\n", src_name, line_no);
        return false;
      }
      i++;
    }
    if (i >= raw_len || raw[i] != '"') {
      fprintf(stderr, "%s:%zu: unterminated quoted string\n", src_name, line_no);
      return false;
    }
    size_t vlen = i - vstart;
    i++;
    while (i < raw_len && is_ows(raw[i])) {
      i++;
    }
    if (i < raw_len && raw[i] != '#') {
      fprintf(stderr, "%s:%zu: unexpected trailing text after closing quote\n", src_name, line_no);
      return false;
    }
    if (vlen >= out_size) {
      fprintf(stderr, "%s:%zu: quoted value exceeds maximum length\n", src_name, line_no);
      return false;
    }
    if (vlen > 0) {
      memcpy(out, raw + vstart, vlen);
    }
    out[vlen] = '\0';
    return true;
  }

  /* Unquoted value: strip whitespace-preceded inline comment and trailing OWS */
  size_t end = raw_len;
  for (size_t k = i; k < raw_len; k++) {
    if (raw[k] == '#' && k > i && is_ows(raw[k - 1])) {
      end = k;
      break;
    }
  }
  while (end > i && is_ows(raw[end - 1])) {
    end--;
  }
  if (end <= i) {
    fprintf(stderr, "%s:%zu: empty unquoted value\n", src_name, line_no);
    return false;
  }
  for (size_t k = i; k < end; k++) {
    unsigned char c = (unsigned char)raw[k];
    if (c < 0x20 || c == 0x7F || c == '"') {
      fprintf(stderr, "%s:%zu: invalid character in unquoted value\n", src_name, line_no);
      return false;
    }
  }
  size_t vlen = end - i;
  if (vlen >= out_size) {
    fprintf(stderr, "%s:%zu: value exceeds maximum length\n", src_name, line_no);
    return false;
  }
  memcpy(out, raw + i, vlen);
  out[vlen] = '\0';
  return true;
}

/* Initializes default runtime values for a site_entry_t before parsing keys. */
static void init_site_entry(site_entry_t *site) {
  memset(site, 0, sizeof(*site));
  site->view.enable_precompressed = true;
  site->view.search_path = CONFIG_DEFAULT_SEARCH_PATH;
  site->view.auth_realm = "Restricted";
  site->view.redirect_status = 301;
}

/* Frees heap-allocated members of one site_entry_t (not the struct itself). */
static void free_site_entry(site_entry_t *site) {
  for (size_t i = 0; i < site->view.host_count; i++) {
    free(site->hosts[i]);
  }
  free(site->docroot);
  free(site->redirect_url);
  free(site->search_path);
  free(site->redirects_file);
  free(site->auth_file);
  free(site->auth_realm);
  free(site->tls_cert);
  free(site->tls_key);
  free(site->tls_client_ca);
}

/* Rejects empty path values and resolves val relative to base_dir. */
static bool assign_resolved_path(const char *key_name,
                                 const char *val,
                                 const char *base_dir,
                                 size_t line_no,
                                 const char *src_name,
                                 char **owned_out,
                                 const char **view_out) {
  if (val[0] == '\0') {
    fprintf(stderr, "%s:%zu: %s cannot be empty\n", src_name, line_no, key_name);
    return false;
  }
  *owned_out = resolve_config_path(base_dir, val);
  *view_out = *owned_out;
  return *owned_out != NULL;
}

/* Validates and stores a site/shared key/value pair into target_site. */
static bool assign_site_key(site_entry_t *site,
                            config_key_id_t kid,
                            const char *val,
                            const char *base_dir,
                            size_t line_no,
                            const char *src_name) {
  switch (kid) {
    case CONFIG_KEY_DOCROOT:
      return assign_resolved_path(
          "docroot", val, base_dir, line_no, src_name, &site->docroot, &site->view.docroot);
    case CONFIG_KEY_REDIRECT: {
      if (!http_is_valid_http_url(val)) {
        fprintf(stderr,
                "%s:%zu: redirect '%s' must start with 'http://' or 'https://' followed by a host\n",
                src_name,
                line_no,
                val);
        return false;
      }
      for (const char *p = val; *p != '\0'; p++) {
        unsigned char c = (unsigned char)*p;
        if (c <= 0x20 || c >= 0x7F || c == '?' || c == '#') {
          fprintf(stderr,
                  "%s:%zu: redirect '%s' must not contain whitespace, control chars, '?', or '#'\n",
                  src_name,
                  line_no,
                  val);
          return false;
        }
      }
      size_t rlen = strlen(val);
      while (rlen > 0 && val[rlen - 1] == '/') {
        rlen--;
      }
      char *copy = malloc(rlen + 1);
      if (copy == NULL) {
        return false;
      }
      memcpy(copy, val, rlen);
      copy[rlen] = '\0';
      if (!http_is_valid_http_url(copy)) {
        free(copy);
        fprintf(stderr, "%s:%zu: invalid redirect base URL '%s'\n", src_name, line_no, val);
        return false;
      }
      site->redirect_url = copy;
      site->view.redirect_url = copy;
      return true;
    }
    case CONFIG_KEY_REDIRECT_STATUS:
      if (!http_parse_redirect_status(val, false, &site->view.redirect_status)) {
        fprintf(stderr,
                "%s:%zu: invalid redirect_status '%s' (expected 301, 302, 307, or 308)\n",
                src_name,
                line_no,
                val);
        return false;
      }
      return true;
    case CONFIG_KEY_TLS_CERT:
      return assign_resolved_path(
          "tls_cert", val, base_dir, line_no, src_name, &site->tls_cert, &site->view.tls_cert);
    case CONFIG_KEY_TLS_KEY:
      return assign_resolved_path(
          "tls_key", val, base_dir, line_no, src_name, &site->tls_key, &site->view.tls_key);
    case CONFIG_KEY_TLS_CLIENT_CA:
      return assign_resolved_path("tls_client_ca",
                                  val,
                                  base_dir,
                                  line_no,
                                  src_name,
                                  &site->tls_client_ca,
                                  &site->view.tls_client_ca);
    case CONFIG_KEY_AUTH_FILE:
      return assign_resolved_path(
          "auth_file", val, base_dir, line_no, src_name, &site->auth_file, &site->view.auth_file);
    case CONFIG_KEY_AUTH_REALM:
      if (!auth_validate_realm(val)) {
        fprintf(stderr,
                "%s:%zu: invalid auth_realm (1..%d printable ASCII without '\"' or '\\\\')\n",
                src_name,
                line_no,
                AUTH_MAX_REALM_LEN);
        return false;
      }
      site->auth_realm = strdup(val);
      if (site->auth_realm == NULL) {
        return false;
      }
      site->view.auth_realm = site->auth_realm;
      site->view.auth_realm_set = true;
      return true;
    case CONFIG_KEY_SEARCH:
      if (!parse_bool_value(val, &site->view.enable_search)) {
        fprintf(stderr, "%s:%zu: search must be true or false (got '%s')\n", src_name, line_no, val);
        return false;
      }
      return true;
    case CONFIG_KEY_SEARCH_PATH:
      if (!config_validate_search_path(val)) {
        fprintf(stderr,
                "%s:%zu: invalid search_path '%s' (must start with '/', no trailing '/', '..', or "
                "special chars, max %d chars)\n",
                src_name,
                line_no,
                val,
                CONFIG_MAX_SEARCH_PATH_LEN);
        return false;
      }
      site->search_path = strdup(val);
      if (site->search_path == NULL) {
        return false;
      }
      site->view.search_path = site->search_path;
      site->view.search_path_set = true;
      return true;
    case CONFIG_KEY_REDIRECTS:
      return assign_resolved_path("redirects",
                                  val,
                                  base_dir,
                                  line_no,
                                  src_name,
                                  &site->redirects_file,
                                  &site->view.redirects_file);
    case CONFIG_KEY_PRECOMPRESSED:
      if (!parse_bool_value(val, &site->view.enable_precompressed)) {
        fprintf(stderr,
                "%s:%zu: precompressed must be true or false (got '%s')\n",
                src_name,
                line_no,
                val);
        return false;
      }
      return true;
    default:
      return false;
  }
}

/* Validates and stores a parsed key/value pair into the active [server] or [site] block. */
static bool assign_key_value(config_doc_t *doc,
                             const char *key,
                             const char *val,
                             const char *base_dir,
                             size_t line_no,
                             const char *src_name) {
  const config_key_spec_t *spec = lookup_key_spec(key);
  if (spec == NULL) {
    fprintf(stderr, "%s:%zu: unknown config key '%s'\n", src_name, line_no, key);
    return false;
  }

  if (doc->current_sec == SEC_SERVER && (spec->scopes & KEY_SCOPE_SERVER) == 0) {
    fprintf(stderr, "%s:%zu: key '%s' is only valid inside a [site] section\n", src_name, line_no, key);
    return false;
  }
  if (doc->current_sec == SEC_SITE && (spec->scopes & KEY_SCOPE_SITE) == 0) {
    fprintf(stderr, "%s:%zu: key '%s' is only valid in [server] section\n", src_name, line_no, key);
    return false;
  }

  site_entry_t *active_site = (doc->current_sec == SEC_SITE)
                                  ? &doc->sites[doc->site_count - 1]
                                  : &doc->server_site;
  uint32_t bit = 1u << (unsigned)spec->id;
  if ((active_site->seen_keys & bit) != 0) {
    fprintf(stderr, "%s:%zu: duplicate config key '%s'\n", src_name, line_no, key);
    return false;
  }
  active_site->seen_keys |= bit;

  if (doc->current_sec == SEC_SITE) {
    return assign_site_key(active_site, spec->id, val, base_dir, line_no, src_name);
  }

  switch (spec->id) {
    case CONFIG_KEY_PORT: {
      int port = 0;
      if (!config_parse_port(val, &port)) {
        fprintf(stderr, "%s:%zu: invalid port '%s' (expected 1..65535)\n", src_name, line_no, val);
        return false;
      }
      doc->port = port;
      return true;
    }
    case CONFIG_KEY_BIND:
      if (!config_validate_bind_addr(val)) {
        fprintf(stderr, "%s:%zu: invalid bind address '%s'\n", src_name, line_no, val);
        return false;
      }
      doc->bind_addr = strdup(val);
      return doc->bind_addr != NULL;
    case CONFIG_KEY_SERVER:
      if (val[0] == '\0') {
        doc->send_server_header = false;
        doc->server_identity = NULL;
        return true;
      }
      if (!config_validate_server_id(val)) {
        fprintf(stderr,
                "%s:%zu: invalid server header (printable ASCII, max %d chars)\n",
                src_name,
                line_no,
                CONFIG_MAX_SERVER_ID_LEN);
        return false;
      }
      doc->send_server_header = true;
      doc->server_identity = strdup(val);
      return doc->server_identity != NULL;
    case CONFIG_KEY_USER:
      if (!config_validate_user(val)) {
        fprintf(stderr, "%s:%zu: invalid user name '%s'\n", src_name, line_no, val);
        return false;
      }
      doc->user = strdup(val);
      return doc->user != NULL;
    case CONFIG_KEY_LOG:
      if (!config_parse_log_mode(val, &doc->log_mode)) {
        fprintf(stderr,
                "%s:%zu: invalid log mode '%s' (expected anon, errors, none, or full)\n",
                src_name,
                line_no,
                val);
        return false;
      }
      return true;
    default:
      return assign_site_key(&doc->server_site, spec->id, val, base_dir, line_no, src_name);
  }
}

/* Parses a "[site host1 [host2 ...]]" section header into a new site entry. */
static bool parse_site_section(config_doc_t *doc,
                               const char *args,
                               const char *args_end,
                               size_t line_no,
                               const char *src_name) {
  if (doc->site_count >= CONFIG_MAX_SITES) {
    fprintf(stderr,
            "%s:%zu: exceeds maximum number of [site] blocks (%d)\n",
            src_name,
            line_no,
            CONFIG_MAX_SITES);
    return false;
  }

  if (doc->site_count == doc->site_cap) {
    size_t new_cap = (doc->site_cap == 0) ? 8 : doc->site_cap * 2;
    if (new_cap > CONFIG_MAX_SITES) {
      new_cap = CONFIG_MAX_SITES;
    }
    site_entry_t *grown = realloc(doc->sites, new_cap * sizeof(*grown));
    if (grown == NULL) {
      return false;
    }
    doc->sites = grown;
    doc->site_cap = new_cap;
  }

  site_entry_t *entry = &doc->sites[doc->site_count];
  init_site_entry(entry);

  const char *p = args;
  while (p < args_end) {
    while (p < args_end && is_ows(*p)) {
      p++;
    }
    if (p >= args_end) {
      break;
    }
    const char *tstart = p;
    while (p < args_end && !is_ows(*p)) {
      p++;
    }
    size_t tlen = (size_t)(p - tstart);

    if (memchr(tstart, '*', tlen) != NULL) {
      fprintf(stderr,
              "%s:%zu: wildcard hostnames are not supported in [site]\n",
              src_name,
              line_no);
      free_site_entry(entry);
      return false;
    }
    if (tlen > CONFIG_MAX_HOST_LEN) {
      fprintf(stderr,
              "%s:%zu: hostname in [site] exceeds %d bytes\n",
              src_name,
              line_no,
              CONFIG_MAX_HOST_LEN);
      free_site_entry(entry);
      return false;
    }

    char raw_host[CONFIG_MAX_HOST_LEN + 1];
    memcpy(raw_host, tstart, tlen);
    raw_host[tlen] = '\0';

    char norm_host[CONFIG_MAX_HOST_LEN + 1];
    if (!config_normalize_host(raw_host, norm_host, sizeof(norm_host), false)) {
      fprintf(stderr,
              "%s:%zu: invalid hostname '%s' in [site]\n",
              src_name,
              line_no,
              raw_host);
      free_site_entry(entry);
      return false;
    }

    for (size_t h = 0; h < entry->view.host_count; h++) {
      if (strcmp(entry->hosts[h], norm_host) == 0) {
        fprintf(stderr, "%s:%zu: duplicate site host '%s'\n", src_name, line_no, norm_host);
        free_site_entry(entry);
        return false;
      }
    }
    for (size_t s = 0; s < doc->site_count; s++) {
      for (size_t h = 0; h < doc->sites[s].view.host_count; h++) {
        if (strcmp(doc->sites[s].hosts[h], norm_host) == 0) {
          fprintf(stderr, "%s:%zu: duplicate site host '%s'\n", src_name, line_no, norm_host);
          free_site_entry(entry);
          return false;
        }
      }
    }

    if (entry->view.host_count >= CONFIG_MAX_SITE_HOSTS) {
      fprintf(stderr,
              "%s:%zu: too many host aliases in [site] (max %d)\n",
              src_name,
              line_no,
              CONFIG_MAX_SITE_HOSTS);
      free_site_entry(entry);
      return false;
    }

    char *copy = strdup(norm_host);
    if (copy == NULL) {
      free_site_entry(entry);
      return false;
    }
    size_t idx = entry->view.host_count++;
    entry->hosts[idx] = copy;
    entry->view.hosts[idx] = copy;
  }

  if (entry->view.host_count == 0) {
    fprintf(stderr, "%s:%zu: missing host name in [site] section\n", src_name, line_no);
    free_site_entry(entry);
    return false;
  }

  doc->site_count++;
  doc->current_sec = SEC_SITE;
  return true;
}

/* Parses a single stripped INI line into doc; returns false on syntax or validation errors. */
static bool parse_config_line(config_doc_t *doc,
                              const char *line,
                              size_t line_len,
                              const char *base_dir,
                              size_t line_no,
                              const char *src_name) {
  if (line_len > CONFIG_MAX_LINE_LEN) {
    fprintf(stderr,
            "%s:%zu: line exceeds maximum length (%d bytes)\n",
            src_name,
            line_no,
            CONFIG_MAX_LINE_LEN);
    return false;
  }

  size_t pos = 0;
  while (pos < line_len && is_ows(line[pos])) {
    pos++;
  }
  if (pos >= line_len || line[pos] == '#') {
    return true;
  }

  if (line[pos] == '[') {
    pos++;
    const char *rbr = memchr(line + pos, ']', line_len - pos);
    if (rbr == NULL) {
      fprintf(stderr, "%s:%zu: unterminated section header\n", src_name, line_no);
      return false;
    }
    const char *s = line + pos;
    const char *send = rbr;
    while (s < send && is_ows(*s)) {
      s++;
    }
    while (send > s && is_ows(send[-1])) {
      send--;
    }
    size_t slen = (size_t)(send - s);
    if (slen == 0) {
      fprintf(stderr, "%s:%zu: empty section name\n", src_name, line_no);
      return false;
    }

    size_t after = (size_t)(rbr - line) + 1;
    while (after < line_len && is_ows(line[after])) {
      after++;
    }
    if (after < line_len && line[after] != '#') {
      fprintf(stderr, "%s:%zu: unexpected trailing text after section header\n", src_name, line_no);
      return false;
    }

    if (slen == 6 && memcmp(s, "server", 6) == 0) {
      if (doc->seen_server_section) {
        fprintf(stderr, "%s:%zu: duplicate [server] section\n", src_name, line_no);
        return false;
      }
      doc->seen_server_section = true;
      doc->current_sec = SEC_SERVER;
      return true;
    }

    if (slen == 4 && memcmp(s, "site", 4) == 0) {
      fprintf(stderr, "%s:%zu: missing host name in [site] section\n", src_name, line_no);
      return false;
    }
    if (slen > 5 && memcmp(s, "site", 4) == 0 && is_ows(s[4])) {
      return parse_site_section(doc, s + 5, send, line_no, src_name);
    }

    fprintf(stderr, "%s:%zu: unknown config section '[%.*s]'\n", src_name, line_no, (int)slen, s);
    return false;
  }

  if (doc->current_sec == SEC_NONE) {
    fprintf(stderr,
            "%s:%zu: config key appears outside [server] or [site] section\n",
            src_name,
            line_no);
    return false;
  }

  const char *eq = memchr(line + pos, '=', line_len - pos);
  if (eq == NULL) {
    fprintf(stderr, "%s:%zu: expected 'key = value'\n", src_name, line_no);
    return false;
  }

  const char *kstart = line + pos;
  const char *kend = eq;
  while (kend > kstart && is_ows(kend[-1])) {
    kend--;
  }
  size_t klen = (size_t)(kend - kstart);
  if (klen == 0 || klen >= 64) {
    fprintf(stderr, "%s:%zu: invalid key name\n", src_name, line_no);
    return false;
  }
  char key[64];
  memcpy(key, kstart, klen);
  key[klen] = '\0';

  const char *vraw = eq + 1;
  size_t vraw_len = line_len - (size_t)(vraw - line);
  char val[CONFIG_MAX_LINE_LEN + 1];
  if (!parse_value_slice(vraw, vraw_len, val, sizeof(val), line_no, src_name)) {
    return false;
  }

  return assign_key_value(doc, key, val, base_dir, line_no, src_name);
}

/* Validates cross-section and per-site invariants after all INI lines are parsed. */
static bool validate_parsed_doc(const config_doc_t *doc, const char *label) {
  if (!doc->seen_server_section) {
    fprintf(stderr, "%s: missing required [server] section\n", label);
    return false;
  }

  if (doc->site_count == 0) {
    return true;
  }

  for (size_t i = 0; i < sizeof(CONFIG_KEY_SPECS) / sizeof(CONFIG_KEY_SPECS[0]); i++) {
    const config_key_spec_t *spec = &CONFIG_KEY_SPECS[i];
    if ((spec->scopes & KEY_SCOPE_SITE_ONLY_WHEN_VHOSTS) != 0 &&
        (doc->server_site.seen_keys & (1u << (unsigned)spec->id)) != 0) {
      fprintf(stderr,
              "%s: key '%s' cannot be set in [server] when [site] sections are defined; "
              "configure it inside each [site] section instead\n",
              label,
              spec->name);
      return false;
    }
  }

  for (size_t i = 0; i < doc->site_count; i++) {
    const site_entry_t *site = &doc->sites[i];
    const char *host = site->view.hosts[0];
    bool has_docroot = (site->view.docroot != NULL);
    bool has_redirect = (site->view.redirect_url != NULL);

    if (!has_docroot && !has_redirect) {
      fprintf(stderr, "%s: [site %s] must specify either 'docroot' or 'redirect'\n", label, host);
      return false;
    }
    if (has_docroot && has_redirect) {
      fprintf(stderr,
              "%s: [site %s] cannot specify both 'docroot' and 'redirect'\n",
              label,
              host);
      return false;
    }
    if (has_redirect) {
      if ((site->seen_keys & (1u << CONFIG_KEY_SEARCH)) != 0 ||
          (site->seen_keys & (1u << CONFIG_KEY_SEARCH_PATH)) != 0 ||
          (site->seen_keys & (1u << CONFIG_KEY_REDIRECTS)) != 0 ||
          (site->seen_keys & (1u << CONFIG_KEY_AUTH_FILE)) != 0 ||
          (site->seen_keys & (1u << CONFIG_KEY_AUTH_REALM)) != 0 ||
          (site->seen_keys & (1u << CONFIG_KEY_PRECOMPRESSED)) != 0) {
        fprintf(stderr,
                "%s: [site %s] with 'redirect' cannot set docroot/auth/search/redirects/precompressed\n",
                label,
                host);
        return false;
      }
    } else {
      if ((site->seen_keys & (1u << CONFIG_KEY_REDIRECT_STATUS)) != 0) {
        fprintf(stderr,
                "%s: [site %s] sets 'redirect_status' without 'redirect'\n",
                label,
                host);
        return false;
      }
      if (site->view.search_path_set && !site->view.enable_search) {
        fprintf(stderr,
                "%s: [site %s] sets 'search_path' without 'search = true'\n",
                label,
                host);
        return false;
      }
      if (site->view.auth_realm_set && site->view.auth_file == NULL) {
        fprintf(stderr,
                "%s: [site %s] sets 'auth_realm' without 'auth_file'\n",
                label,
                host);
        return false;
      }
    }
    if ((site->view.tls_cert != NULL) != (site->view.tls_key != NULL)) {
      fprintf(stderr,
              "%s: [site %s] must specify both 'tls_cert' and 'tls_key'\n",
              label,
              host);
      return false;
    }
  }

  return true;
}

config_doc_t *config_parse(const char *buf,
                           size_t len,
                           const char *base_dir,
                           const char *source_name) {
  if (buf == NULL) {
    return NULL;
  }
  const char *label = (source_name != NULL && source_name[0] != '\0') ? source_name : "<config>";

  if (memchr(buf, '\0', len) != NULL) {
    fprintf(stderr, "%s: embedded NUL byte is not allowed\n", label);
    return NULL;
  }

  config_doc_t *doc = calloc(1, sizeof(*doc));
  if (doc == NULL) {
    return NULL;
  }
  init_site_entry(&doc->server_site);

  size_t pos = 0;
  size_t line_no = 1;
  while (pos < len) {
    const char *nl = memchr(buf + pos, '\n', len - pos);
    size_t line_len = (nl != NULL) ? (size_t)(nl - (buf + pos)) : (len - pos);
    size_t trimmed_len = line_len;
    if (trimmed_len > 0 && buf[pos + trimmed_len - 1] == '\r') {
      trimmed_len--;
    }

    if (!parse_config_line(doc, buf + pos, trimmed_len, base_dir, line_no, label)) {
      config_free(doc);
      return NULL;
    }

    pos += line_len + ((nl != NULL) ? 1 : 0);
    line_no++;
  }

  if (!validate_parsed_doc(doc, label)) {
    config_free(doc);
    return NULL;
  }

  return doc;
}

config_doc_t *config_load(const char *file_path) {
  size_t total = 0;
  char *buf = fs_read_file(file_path, CONFIG_MAX_FILE_BYTES, true, "config file", &total);
  if (buf == NULL) {
    return NULL;
  }

  char real_buf[PATH_MAX];
  if (realpath(file_path, real_buf) == NULL) {
    fprintf(stderr, "Failed to resolve config file '%s': %s\n", file_path, strerror(errno));
    free(buf);
    return NULL;
  }
  const char *base_dir = NULL;
  char *slash = strrchr(real_buf, '/');
  if (slash == real_buf) {
    real_buf[1] = '\0';
    base_dir = real_buf;
  } else if (slash != NULL) {
    *slash = '\0';
    base_dir = real_buf;
  }

  config_doc_t *doc = config_parse(buf, total, base_dir, file_path);
  free(buf);
  return doc;
}

void config_apply(const config_doc_t *doc, bzot_config_t *cfg, bool *auth_realm_set) {
  if (doc == NULL || cfg == NULL) {
    return;
  }
  const site_entry_t *s = &doc->server_site;
  if (s->seen_keys & (1u << CONFIG_KEY_PORT)) {
    cfg->port = doc->port;
  }
  if (s->seen_keys & (1u << CONFIG_KEY_BIND)) {
    cfg->bind_addr = doc->bind_addr;
  }
  if (s->seen_keys & (1u << CONFIG_KEY_DOCROOT)) {
    cfg->docroot = s->docroot;
  }
  if (s->seen_keys & (1u << CONFIG_KEY_SERVER)) {
    cfg->send_server_header = doc->send_server_header;
    cfg->server_identity = doc->server_identity;
  }
  if (s->seen_keys & (1u << CONFIG_KEY_TLS_CERT)) {
    cfg->tls_cert = s->tls_cert;
  }
  if (s->seen_keys & (1u << CONFIG_KEY_TLS_KEY)) {
    cfg->tls_key = s->tls_key;
  }
  if (s->seen_keys & (1u << CONFIG_KEY_TLS_CLIENT_CA)) {
    cfg->tls_client_ca = s->tls_client_ca;
  }
  if (s->seen_keys & (1u << CONFIG_KEY_AUTH_FILE)) {
    cfg->auth_file = s->auth_file;
  }
  if (s->seen_keys & (1u << CONFIG_KEY_AUTH_REALM)) {
    cfg->auth_realm = s->auth_realm;
    if (auth_realm_set != NULL) {
      *auth_realm_set = true;
    }
  }
  if (s->seen_keys & (1u << CONFIG_KEY_USER)) {
    cfg->user = doc->user;
  }
  if (s->seen_keys & (1u << CONFIG_KEY_SEARCH)) {
    cfg->enable_search = s->view.enable_search;
  }
  if (s->seen_keys & (1u << CONFIG_KEY_SEARCH_PATH)) {
    cfg->search_path = s->search_path;
    cfg->search_path_set = true;
  }
  if (s->seen_keys & (1u << CONFIG_KEY_REDIRECTS)) {
    cfg->redirects_file = s->redirects_file;
  }
  if (s->seen_keys & (1u << CONFIG_KEY_PRECOMPRESSED)) {
    cfg->enable_precompressed = s->view.enable_precompressed;
  }
  if (s->seen_keys & (1u << CONFIG_KEY_LOG)) {
    cfg->log_mode = doc->log_mode;
  }
}

size_t config_site_count(const config_doc_t *doc) {
  return (doc != NULL) ? doc->site_count : 0;
}

const config_site_t *config_site_at(const config_doc_t *doc, size_t index) {
  if (doc == NULL || index >= doc->site_count) {
    return NULL;
  }
  return &doc->sites[index].view;
}

void config_free(config_doc_t *doc) {
  if (doc == NULL) {
    return;
  }
  free(doc->bind_addr);
  free(doc->server_identity);
  free(doc->user);
  free_site_entry(&doc->server_site);
  for (size_t i = 0; i < doc->site_count; i++) {
    free_site_entry(&doc->sites[i]);
  }
  free(doc->sites);
  free(doc);
}
