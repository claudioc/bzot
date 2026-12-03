/**
 * Bzot - The HTTP Server that searches
 * lib/config.c: Strict fail-fast INI configuration parser for bzot [server] settings.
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

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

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
  CONFIG_KEY_REDIRECTS,
  CONFIG_KEY_PRECOMPRESSED,
  CONFIG_KEY_LOG,
  CONFIG_KEY_COUNT
} config_key_id_t;

struct config_doc {
  uint32_t seen_keys;
  bool seen_server_section;
  int port;
  char *bind_addr;
  char *docroot;
  bool send_server_header;
  char *server_identity;
  char *tls_cert;
  char *tls_key;
  char *tls_client_ca;
  char *auth_file;
  char *auth_realm;
  char *user;
  bool search;
  char *redirects;
  bool precompressed;
  log_mode_t log_mode;
};

static bool is_ows(char c) {
  return c == ' ' || c == '\t';
}

/* Looks up a recognized [server] key name, or returns CONFIG_KEY_COUNT if unknown. */
static config_key_id_t lookup_key(const char *key) {
  static const struct {
    const char *name;
    config_key_id_t id;
  } keys[] = {
      {"port", CONFIG_KEY_PORT},
      {"bind", CONFIG_KEY_BIND},
      {"docroot", CONFIG_KEY_DOCROOT},
      {"server", CONFIG_KEY_SERVER},
      {"tls_cert", CONFIG_KEY_TLS_CERT},
      {"tls_key", CONFIG_KEY_TLS_KEY},
      {"tls_client_ca", CONFIG_KEY_TLS_CLIENT_CA},
      {"auth_file", CONFIG_KEY_AUTH_FILE},
      {"auth_realm", CONFIG_KEY_AUTH_REALM},
      {"user", CONFIG_KEY_USER},
      {"search", CONFIG_KEY_SEARCH},
      {"redirects", CONFIG_KEY_REDIRECTS},
      {"precompressed", CONFIG_KEY_PRECOMPRESSED},
      {"log", CONFIG_KEY_LOG},
  };
  for (size_t i = 0; i < sizeof(keys) / sizeof(keys[0]); i++) {
    if (strcmp(key, keys[i].name) == 0) {
      return keys[i].id;
    }
  }
  return CONFIG_KEY_COUNT;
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

/* Parses a port string strictly in [1..65535]; returns -1 if invalid. */
static int parse_port_value(const char *val) {
  if (val == NULL || val[0] == '\0') {
    return -1;
  }
  long port = 0;
  for (const char *p = val; *p != '\0'; p++) {
    if (*p < '0' || *p > '9') {
      return -1;
    }
    port = port * 10 + (*p - '0');
    if (port > 65535) {
      return -1;
    }
  }
  return (port >= 1 && port <= 65535) ? (int)port : -1;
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

/* Validates and stores a parsed key/value pair into doc. */
static bool assign_key_value(config_doc_t *doc,
                             const char *key,
                             const char *val,
                             const char *base_dir,
                             size_t line_no,
                             const char *src_name) {
  config_key_id_t kid = lookup_key(key);
  if (kid == CONFIG_KEY_COUNT) {
    fprintf(stderr, "%s:%zu: unknown config key '%s'\n", src_name, line_no, key);
    return false;
  }
  uint32_t bit = 1u << (unsigned)kid;
  if ((doc->seen_keys & bit) != 0) {
    fprintf(stderr, "%s:%zu: duplicate config key '%s'\n", src_name, line_no, key);
    return false;
  }
  doc->seen_keys |= bit;

  switch (kid) {
    case CONFIG_KEY_PORT: {
      int port = parse_port_value(val);
      if (port < 0) {
        fprintf(stderr, "%s:%zu: invalid port '%s' (expected 1..65535)\n", src_name, line_no, val);
        return false;
      }
      doc->port = port;
      return true;
    }
    case CONFIG_KEY_BIND: {
      struct in_addr addr;
      if (inet_pton(AF_INET, val, &addr) != 1) {
        fprintf(stderr, "%s:%zu: invalid IPv4 bind address '%s'\n", src_name, line_no, val);
        return false;
      }
      doc->bind_addr = strdup(val);
      return doc->bind_addr != NULL;
    }
    case CONFIG_KEY_DOCROOT:
      if (val[0] == '\0') {
        fprintf(stderr, "%s:%zu: docroot cannot be empty\n", src_name, line_no);
        return false;
      }
      doc->docroot = resolve_config_path(base_dir, val);
      return doc->docroot != NULL;
    case CONFIG_KEY_SERVER:
      if (val[0] == '\0') {
        doc->send_server_header = false;
        doc->server_identity = NULL;
        return true;
      }
      if (strlen(val) > CONFIG_MAX_SERVER_ID_LEN) {
        fprintf(stderr,
                "%s:%zu: server header exceeds %d chars\n",
                src_name,
                line_no,
                CONFIG_MAX_SERVER_ID_LEN);
        return false;
      }
      for (const char *p = val; *p != '\0'; p++) {
        unsigned char c = (unsigned char)*p;
        if (c < 0x20 || c >= 0x7F) {
          fprintf(stderr, "%s:%zu: server header must be printable ASCII\n", src_name, line_no);
          return false;
        }
      }
      doc->send_server_header = true;
      doc->server_identity = strdup(val);
      return doc->server_identity != NULL;
    case CONFIG_KEY_TLS_CERT:
      if (val[0] == '\0') {
        fprintf(stderr, "%s:%zu: tls_cert cannot be empty\n", src_name, line_no);
        return false;
      }
      doc->tls_cert = resolve_config_path(base_dir, val);
      return doc->tls_cert != NULL;
    case CONFIG_KEY_TLS_KEY:
      if (val[0] == '\0') {
        fprintf(stderr, "%s:%zu: tls_key cannot be empty\n", src_name, line_no);
        return false;
      }
      doc->tls_key = resolve_config_path(base_dir, val);
      return doc->tls_key != NULL;
    case CONFIG_KEY_TLS_CLIENT_CA:
      if (val[0] == '\0') {
        fprintf(stderr, "%s:%zu: tls_client_ca cannot be empty\n", src_name, line_no);
        return false;
      }
      doc->tls_client_ca = resolve_config_path(base_dir, val);
      return doc->tls_client_ca != NULL;
    case CONFIG_KEY_AUTH_FILE:
      if (val[0] == '\0') {
        fprintf(stderr, "%s:%zu: auth_file cannot be empty\n", src_name, line_no);
        return false;
      }
      doc->auth_file = resolve_config_path(base_dir, val);
      return doc->auth_file != NULL;
    case CONFIG_KEY_AUTH_REALM:
      if (!auth_validate_realm(val)) {
        fprintf(stderr,
                "%s:%zu: invalid auth_realm (1..%d printable ASCII without '\"' or '\\\\')\n",
                src_name,
                line_no,
                AUTH_MAX_REALM_LEN);
        return false;
      }
      doc->auth_realm = strdup(val);
      return doc->auth_realm != NULL;
    case CONFIG_KEY_USER:
      if (val[0] == '\0') {
        fprintf(stderr, "%s:%zu: user cannot be empty\n", src_name, line_no);
        return false;
      }
      for (const char *p = val; *p != '\0'; p++) {
        unsigned char c = (unsigned char)*p;
        if (c <= 0x20 || c >= 0x7F) {
          fprintf(stderr, "%s:%zu: invalid user name '%s'\n", src_name, line_no, val);
          return false;
        }
      }
      doc->user = strdup(val);
      return doc->user != NULL;
    case CONFIG_KEY_SEARCH:
      if (!parse_bool_value(val, &doc->search)) {
        fprintf(stderr, "%s:%zu: search must be true or false (got '%s')\n", src_name, line_no, val);
        return false;
      }
      return true;
    case CONFIG_KEY_REDIRECTS:
      if (val[0] == '\0') {
        fprintf(stderr, "%s:%zu: redirects cannot be empty\n", src_name, line_no);
        return false;
      }
      doc->redirects = resolve_config_path(base_dir, val);
      return doc->redirects != NULL;
    case CONFIG_KEY_PRECOMPRESSED:
      if (!parse_bool_value(val, &doc->precompressed)) {
        fprintf(stderr,
                "%s:%zu: precompressed must be true or false (got '%s')\n",
                src_name,
                line_no,
                val);
        return false;
      }
      return true;
    case CONFIG_KEY_LOG:
      if (strcmp(val, "anon") == 0) {
        doc->log_mode = LOG_MODE_ANON;
      } else if (strcmp(val, "errors") == 0) {
        doc->log_mode = LOG_MODE_ERRORS;
      } else if (strcmp(val, "none") == 0) {
        doc->log_mode = LOG_MODE_NONE;
      } else if (strcmp(val, "full") == 0) {
        doc->log_mode = LOG_MODE_FULL;
      } else {
        fprintf(stderr,
                "%s:%zu: invalid log mode '%s' (expected anon, errors, none, or full)\n",
                src_name,
                line_no,
                val);
        return false;
      }
      return true;
    case CONFIG_KEY_COUNT:
      return false;
  }
  return false;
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

    if (slen != 6 || memcmp(s, "server", 6) != 0) {
      fprintf(stderr, "%s:%zu: unknown config section '[%.*s]'\n", src_name, line_no, (int)slen, s);
      return false;
    }
    if (doc->seen_server_section) {
      fprintf(stderr, "%s:%zu: duplicate [server] section\n", src_name, line_no);
      return false;
    }
    doc->seen_server_section = true;
    return true;
  }

  if (!doc->seen_server_section) {
    fprintf(stderr, "%s:%zu: config key appears outside [server] section\n", src_name, line_no);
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

  if (!doc->seen_server_section) {
    fprintf(stderr, "%s: missing required [server] section\n", label);
    config_free(doc);
    return NULL;
  }

  return doc;
}

config_doc_t *config_load(const char *file_path) {
  if (file_path == NULL || file_path[0] == '\0') {
    return NULL;
  }

  int fd = open(file_path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
  if (fd < 0) {
    fprintf(stderr, "Failed to open config file '%s': %s\n", file_path, strerror(errno));
    return NULL;
  }

  struct stat st;
  if (fstat(fd, &st) != 0) {
    fprintf(stderr, "Failed to stat config file '%s': %s\n", file_path, strerror(errno));
    close(fd);
    return NULL;
  }
  if (!S_ISREG(st.st_mode)) {
    fprintf(stderr, "Config path '%s' is not a regular file\n", file_path);
    close(fd);
    return NULL;
  }
  if (st.st_size < 0 || (size_t)st.st_size > CONFIG_MAX_FILE_BYTES) {
    fprintf(stderr,
            "Config file '%s' exceeds maximum size (%d bytes)\n",
            file_path,
            CONFIG_MAX_FILE_BYTES);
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
      fprintf(stderr, "Failed to read config file '%s': %s\n", file_path, strerror(errno));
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

  char real_buf[PATH_MAX];
  const char *base_dir = NULL;
  if (realpath(file_path, real_buf) != NULL) {
    char *slash = strrchr(real_buf, '/');
    if (slash == real_buf) {
      real_buf[1] = '\0';
      base_dir = real_buf;
    } else if (slash != NULL) {
      *slash = '\0';
      base_dir = real_buf;
    }
  }

  config_doc_t *doc = config_parse(buf, total, base_dir, file_path);
  free(buf);
  return doc;
}

void config_apply(const config_doc_t *doc, bzot_config_t *cfg, bool *auth_realm_set) {
  if (doc == NULL || cfg == NULL) {
    return;
  }
  if (doc->seen_keys & (1u << CONFIG_KEY_PORT)) {
    cfg->port = doc->port;
  }
  if (doc->seen_keys & (1u << CONFIG_KEY_BIND)) {
    cfg->bind_addr = doc->bind_addr;
  }
  if (doc->seen_keys & (1u << CONFIG_KEY_DOCROOT)) {
    cfg->docroot = doc->docroot;
  }
  if (doc->seen_keys & (1u << CONFIG_KEY_SERVER)) {
    cfg->send_server_header = doc->send_server_header;
    cfg->server_identity = doc->server_identity;
  }
  if (doc->seen_keys & (1u << CONFIG_KEY_TLS_CERT)) {
    cfg->tls_cert = doc->tls_cert;
  }
  if (doc->seen_keys & (1u << CONFIG_KEY_TLS_KEY)) {
    cfg->tls_key = doc->tls_key;
  }
  if (doc->seen_keys & (1u << CONFIG_KEY_TLS_CLIENT_CA)) {
    cfg->tls_client_ca = doc->tls_client_ca;
  }
  if (doc->seen_keys & (1u << CONFIG_KEY_AUTH_FILE)) {
    cfg->auth_file = doc->auth_file;
  }
  if (doc->seen_keys & (1u << CONFIG_KEY_AUTH_REALM)) {
    cfg->auth_realm = doc->auth_realm;
    if (auth_realm_set != NULL) {
      *auth_realm_set = true;
    }
  }
  if (doc->seen_keys & (1u << CONFIG_KEY_USER)) {
    cfg->user = doc->user;
  }
  if (doc->seen_keys & (1u << CONFIG_KEY_SEARCH)) {
    cfg->enable_search = doc->search;
  }
  if (doc->seen_keys & (1u << CONFIG_KEY_REDIRECTS)) {
    cfg->redirects_file = doc->redirects;
  }
  if (doc->seen_keys & (1u << CONFIG_KEY_PRECOMPRESSED)) {
    cfg->enable_precompressed = doc->precompressed;
  }
  if (doc->seen_keys & (1u << CONFIG_KEY_LOG)) {
    cfg->log_mode = doc->log_mode;
  }
}

void config_free(config_doc_t *doc) {
  if (doc == NULL) {
    return;
  }
  free(doc->bind_addr);
  free(doc->docroot);
  free(doc->server_identity);
  free(doc->tls_cert);
  free(doc->tls_key);
  free(doc->tls_client_ca);
  free(doc->auth_file);
  free(doc->auth_realm);
  free(doc->user);
  free(doc->redirects);
  free(doc);
}
