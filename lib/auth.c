/**
 * Bzot - Built with Zero Overhead & Tracking
 * lib/auth.c: HTTP Basic Authentication htpasswd parser/writer, strict Base64
 *             decoder, and constant-time credential verification.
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
#include "auth.h"
#include "bcrypt.h"
#include "fs.h"
#include "mem.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

#define AUTH_MAX_ENTRIES 1024
#define AUTH_MAX_LINE_LEN 2048
#define AUTH_MAX_FILE_BYTES (256 * 1024)
#define AUTH_WARN_COST 13

typedef struct {
  char *username;
  size_t username_len;
  char hash[BCRYPT_HASH_BUF_SIZE];
  unsigned int cost;
} auth_entry_t;

struct auth_store {
  auth_entry_t *entries;
  size_t count;
  size_t capacity;
  unsigned int max_cost;
  char dummy_hash[BCRYPT_HASH_BUF_SIZE];
};

/* Constant-time byte slice equality check without early exit on mismatch. */
static bool const_time_eq_bytes(const unsigned char *a,
                                size_t a_len,
                                const unsigned char *b,
                                size_t b_len) {
  size_t max_len = (a_len > b_len) ? a_len : b_len;
  unsigned char diff = (unsigned char)(a_len != b_len);
  for (size_t i = 0; i < max_len; i++) {
    unsigned char ca = (i < a_len) ? a[i] : 0;
    unsigned char cb = (i < b_len) ? b[i] : 0;
    diff |= (unsigned char)(ca ^ cb);
  }
  return diff == 0;
}

/* Maps a Base64 alphabet character to 0..63, or returns -1 if invalid. */
static int b64_val(unsigned char c) {
  if (c >= 'A' && c <= 'Z') {
    return c - 'A';
  }
  if (c >= 'a' && c <= 'z') {
    return 26 + (c - 'a');
  }
  if (c >= '0' && c <= '9') {
    return 52 + (c - '0');
  }
  if (c == '+') {
    return 62;
  }
  if (c == '/') {
    return 63;
  }
  return -1;
}

int auth_base64_decode(const char *src, unsigned char *dst, size_t dst_size, size_t *out_len) {
  if (src == NULL || out_len == NULL || (dst == NULL && dst_size > 0)) {
    return -1;
  }

  size_t len = strlen(src);
  if (len == 0) {
    *out_len = 0;
    return 0;
  }
  if ((len % 4) != 0) {
    return -1;
  }

  size_t out = 0;
  for (size_t i = 0; i < len; i += 4) {
    bool is_last = (i + 4 == len);
    unsigned char c0 = (unsigned char)src[i];
    unsigned char c1 = (unsigned char)src[i + 1];
    unsigned char c2 = (unsigned char)src[i + 2];
    unsigned char c3 = (unsigned char)src[i + 3];

    int v0 = b64_val(c0);
    int v1 = b64_val(c1);
    if (v0 < 0 || v1 < 0) {
      return -1;
    }

    if (c2 == '=') {
      if (!is_last || c3 != '=') {
        return -1;
      }
      /* Canonical Base64 requires the unused low 4 bits of v1 to be zero */
      if ((v1 & 0x0F) != 0) {
        return -1;
      }
      if (out + 1 > dst_size) {
        return -1;
      }
      dst[out++] = (unsigned char)((v0 << 2) | (v1 >> 4));
    } else if (c3 == '=') {
      if (!is_last) {
        return -1;
      }
      int v2 = b64_val(c2);
      if (v2 < 0) {
        return -1;
      }
      /* Canonical Base64 requires the unused low 2 bits of v2 to be zero */
      if ((v2 & 0x03) != 0) {
        return -1;
      }
      if (out + 2 > dst_size) {
        return -1;
      }
      dst[out++] = (unsigned char)((v0 << 2) | (v1 >> 4));
      dst[out++] = (unsigned char)(((v1 & 0x0F) << 4) | (v2 >> 2));
    } else {
      int v2 = b64_val(c2);
      int v3 = b64_val(c3);
      if (v2 < 0 || v3 < 0) {
        return -1;
      }
      if (out + 3 > dst_size) {
        return -1;
      }
      dst[out++] = (unsigned char)((v0 << 2) | (v1 >> 4));
      dst[out++] = (unsigned char)(((v1 & 0x0F) << 4) | (v2 >> 2));
      dst[out++] = (unsigned char)(((v2 & 0x03) << 6) | v3);
    }
  }

  *out_len = out;
  return 0;
}

bool auth_validate_realm(const char *realm) {
  if (realm == NULL || realm[0] == '\0') {
    return false;
  }
  size_t len = strlen(realm);
  if (len > AUTH_MAX_REALM_LEN) {
    return false;
  }
  for (size_t i = 0; i < len; i++) {
    unsigned char c = (unsigned char)realm[i];
    if (c < 0x20 || c >= 0x7F || c == '"' || c == '\\') {
      return false;
    }
  }
  return true;
}

bool auth_validate_username(const char *username) {
  if (username == NULL || username[0] == '\0') {
    return false;
  }
  size_t len = strlen(username);
  if (len > AUTH_MAX_USER_LEN) {
    return false;
  }
  for (size_t i = 0; i < len; i++) {
    unsigned char c = (unsigned char)username[i];
    if (c < 0x21 || c >= 0x7F || c == ':') {
      return false;
    }
  }
  return true;
}

/* Appends a parsed entry to store, growing capacity dynamically up to AUTH_MAX_ENTRIES. */
static bool store_append(auth_store_t *store, const auth_entry_t *entry) {
  if (store->count >= AUTH_MAX_ENTRIES) {
    return false;
  }
  if (store->count == store->capacity) {
    size_t new_cap = (store->capacity == 0) ? 16 : store->capacity * 2;
    if (new_cap > AUTH_MAX_ENTRIES) {
      new_cap = AUTH_MAX_ENTRIES;
    }
    auth_entry_t *grown = realloc(store->entries, new_cap * sizeof(*grown));
    if (grown == NULL) {
      return false;
    }
    store->entries = grown;
    store->capacity = new_cap;
  }
  store->entries[store->count++] = *entry;
  if (entry->cost > store->max_cost) {
    store->max_cost = entry->cost;
  }
  return true;
}

auth_store_t *auth_load(const char *path) {
  size_t total = 0;
  char *buf = fs_read_file(path, AUTH_MAX_FILE_BYTES, false, "auth file", &total);
  if (buf == NULL) {
    return NULL;
  }

  if (memchr(buf, '\0', total) != NULL) {
    fprintf(stderr, "%s: embedded NUL byte is not allowed\n", path);
    mem_secure_zero(buf, total);
    free(buf);
    return NULL;
  }

  auth_store_t *store = calloc(1, sizeof(*store));
  if (store == NULL) {
    mem_secure_zero(buf, total);
    free(buf);
    return NULL;
  }

  char line[AUTH_MAX_LINE_LEN];
  size_t pos = 0;
  size_t line_no = 0;
  bool ok = true;

  while (pos < total) {
    line_no++;
    size_t line_start = pos;
    const char *nl = memchr(buf + pos, '\n', total - pos);
    size_t raw_len = (nl != NULL) ? (size_t)(nl - (buf + pos)) : (total - pos);
    pos += raw_len + ((nl != NULL) ? 1 : 0);

    if (raw_len >= sizeof(line) - 1) {
      fprintf(stderr, "%s:%zu: line exceeds maximum length (%d)\n", path, line_no, AUTH_MAX_LINE_LEN);
      ok = false;
      break;
    }

    size_t len = raw_len;
    while (len > 0 && buf[line_start + len - 1] == '\r') {
      len--;
    }
    if (len > 0) {
      memcpy(line, buf + line_start, len);
    }
    line[len] = '\0';

    if (len == 0 || line[0] == '#') {
      continue;
    }

    for (size_t i = 0; i < len; i++) {
      unsigned char c = (unsigned char)line[i];
      if (c < 0x20 || c == 0x7F) {
        fprintf(stderr, "%s:%zu: invalid control character in auth entry\n", path, line_no);
        ok = false;
        break;
      }
    }
    if (!ok) {
      break;
    }

    char *colon = strchr(line, ':');
    if (colon == NULL) {
      fprintf(stderr, "%s:%zu: missing ':' separator\n", path, line_no);
      ok = false;
      break;
    }

    *colon = '\0';
    const char *username = line;
    const char *hash = colon + 1;
    if (!auth_validate_username(username)) {
      fprintf(stderr, "%s:%zu: invalid username\n", path, line_no);
      ok = false;
      break;
    }

    if (!bcrypt_is_valid_hash(hash)) {
      fprintf(stderr,
              "%s:%zu: unsupported or malformed password hash (bcrypt $2y$/$2b$/$2a$, cost %d..%d required)\n",
              path,
              line_no,
              BCRYPT_MIN_COST,
              BCRYPT_MAX_COST);
      ok = false;
      break;
    }

    size_t ulen = strlen(username);
    bool dup = false;
    for (size_t i = 0; i < store->count; i++) {
      if (store->entries[i].username_len == ulen &&
          memcmp(store->entries[i].username, username, ulen) == 0) {
        dup = true;
        break;
      }
    }
    if (dup) {
      fprintf(stderr, "%s:%zu: duplicate username '%s'\n", path, line_no, username);
      ok = false;
      break;
    }

    auth_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.username = malloc(ulen + 1);
    if (entry.username == NULL) {
      ok = false;
      break;
    }
    memcpy(entry.username, username, ulen + 1);
    entry.username_len = ulen;
    memcpy(entry.hash, hash, BCRYPT_HASH_LEN + 1);
    entry.cost = (unsigned int)((hash[4] - '0') * 10 + (hash[5] - '0'));

    if (!store_append(store, &entry)) {
      fprintf(stderr, "%s:%zu: failed to store entry (cap %d)\n", path, line_no, AUTH_MAX_ENTRIES);
      mem_secure_zero(&entry, sizeof(entry));
      free(entry.username);
      ok = false;
      break;
    }
  }

  mem_secure_zero(line, sizeof(line));
  mem_secure_zero(buf, total);
  free(buf);

  if (!ok) {
    auth_free(store);
    return NULL;
  }
  if (store->count == 0) {
    fprintf(stderr, "%s: auth file contains no credentials\n", path);
    auth_free(store);
    return NULL;
  }

  if (store->max_cost >= AUTH_WARN_COST) {
    fprintf(stderr,
            "Warning: auth file '%s' uses high bcrypt cost (%u); per-request verification may saturate CPU\n",
            path,
            store->max_cost);
  }

  /* Prebuild a valid dummy bcrypt hash at max_cost for timing-safe unknown-user checks */
  snprintf(store->dummy_hash,
           sizeof(store->dummy_hash),
           "$2y$%02u$......................u000000000000000000000000000000",
           store->max_cost % 100U);

  return store;
}

void auth_free(auth_store_t *store) {
  if (store == NULL) {
    return;
  }
  for (size_t i = 0; i < store->count; i++) {
    auth_entry_t *e = &store->entries[i];
    if (e->username != NULL) {
      mem_secure_zero(e->username, e->username_len);
      free(e->username);
    }
    mem_secure_zero(e, sizeof(*e));
  }
  free(store->entries);
  mem_secure_zero(store, sizeof(*store));
  free(store);
}

bool auth_verify_header(const auth_store_t *store, const char *auth_header) {
  if (store == NULL || auth_header == NULL || auth_header[0] == '\0') {
    return false;
  }

  /* RFC 7617 / 9110: scheme is case-insensitive "Basic" followed by OWS */
  if (strncasecmp(auth_header, "Basic", 5) != 0 ||
      (auth_header[5] != ' ' && auth_header[5] != '\t')) {
    return false;
  }

  const char *p = auth_header + 5;
  while (*p == ' ' || *p == '\t') {
    p++;
  }
  size_t token_len = strlen(p);
  while (token_len > 0 && (p[token_len - 1] == ' ' || p[token_len - 1] == '\t')) {
    token_len--;
  }
  if (token_len == 0 || token_len >= 1024) {
    return false;
  }

  char token[1024];
  memcpy(token, p, token_len);
  token[token_len] = '\0';

  unsigned char decoded[768];
  size_t decoded_len = 0;
  bool valid = false;

  if (auth_base64_decode(token, decoded, sizeof(decoded), &decoded_len) != 0 || decoded_len == 0) {
    goto cleanup;
  }
  /* Reject embedded NUL bytes inside credentials */
  if (memchr(decoded, '\0', decoded_len) != NULL) {
    goto cleanup;
  }

  const unsigned char *colon = memchr(decoded, ':', decoded_len);
  if (colon == NULL || colon == decoded) {
    goto cleanup;
  }

  size_t user_len = (size_t)(colon - decoded);
  const char *pass = (const char *)(colon + 1);
  size_t pass_len = decoded_len - user_len - 1;
  if (pass_len > BCRYPT_MAX_PASSWORD_LEN) {
    goto cleanup;
  }

  /* Copy password into a NUL-terminated buffer for bcrypt_verify() */
  char pass_buf[BCRYPT_MAX_PASSWORD_LEN + 1];
  memcpy(pass_buf, pass, pass_len);
  pass_buf[pass_len] = '\0';

  /* Scan all entries without early exit to avoid leaking user presence */
  const auth_entry_t *matched = NULL;
  for (size_t i = 0; i < store->count; i++) {
    const auth_entry_t *e = &store->entries[i];
    if (const_time_eq_bytes(decoded, user_len, (const unsigned char *)e->username, e->username_len)) {
      matched = e;
    }
  }

  if (matched != NULL) {
    valid = bcrypt_verify(pass_buf, matched->hash);
  } else {
    /* Dummy bcrypt run so invalid usernames take comparable time to wrong passwords */
    (void)bcrypt_verify(pass_buf, store->dummy_hash);
  }

  mem_secure_zero(pass_buf, sizeof(pass_buf));

cleanup:
  mem_secure_zero(token, sizeof(token));
  mem_secure_zero(decoded, sizeof(decoded));
  return valid;
}

int auth_upsert_user(const char *path,
                     const char *username,
                     const char *hash,
                     bool *updated_existing) {
  if (updated_existing != NULL) {
    *updated_existing = false;
  }
  if (path == NULL || path[0] == '\0' || !auth_validate_username(username) ||
      !bcrypt_is_valid_hash(hash)) {
    return -1;
  }

  char tmp_path[PATH_MAX];
  int tn = snprintf(tmp_path, sizeof(tmp_path), "%s.tmp.XXXXXX", path);
  if (tn < 0 || (size_t)tn >= sizeof(tmp_path)) {
    fprintf(stderr, "Auth file path too long: %s\n", path);
    return -1;
  }

  /* Reject symlinks, FIFOs, and directories before reading or atomically replacing path */
  struct stat lst;
  if (lstat(path, &lst) == 0 && !S_ISREG(lst.st_mode)) {
    fprintf(stderr, "Auth path '%s' is not a regular file\n", path);
    return -1;
  }

  struct stat existing_st;
  bool has_existing = false;
  FILE *in = NULL;
  int in_fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
  if (in_fd >= 0) {
    if (fstat(in_fd, &existing_st) != 0 || !S_ISREG(existing_st.st_mode) ||
        existing_st.st_size < 0 || (size_t)existing_st.st_size > AUTH_MAX_FILE_BYTES) {
      fprintf(stderr, "Auth file '%s' is not a valid regular file within size limits\n", path);
      close(in_fd);
      return -1;
    }
    has_existing = true;
    in = fdopen(in_fd, "r");
    if (in == NULL) {
      close(in_fd);
      return -1;
    }
  } else if (errno != ENOENT) {
    fprintf(stderr, "Failed to open auth file '%s': %s\n", path, strerror(errno));
    return -1;
  }

  int tmp_fd = mkstemp(tmp_path);
  if (tmp_fd < 0) {
    fprintf(stderr, "Failed to create temporary file for '%s': %s\n", path, strerror(errno));
    if (in != NULL) {
      fclose(in);
    }
    return -1;
  }

  /* mkstemp creates mode 0600; preserve existing permissions if updating an existing file */
  if (has_existing) {
    (void)fchmod(tmp_fd, existing_st.st_mode & 0777);
  }

  FILE *out = fdopen(tmp_fd, "w");
  if (out == NULL) {
    close(tmp_fd);
    unlink(tmp_path);
    if (in != NULL) {
      fclose(in);
    }
    return -1;
  }

  bool replaced = false;
  bool write_ok = true;
  size_t ulen = strlen(username);

  if (in != NULL) {
    char line[AUTH_MAX_LINE_LEN];
    while (fgets(line, sizeof(line), in) != NULL) {
      size_t len = strlen(line);
      if (len == sizeof(line) - 1 && line[len - 1] != '\n') {
        fprintf(stderr, "%s: existing line exceeds maximum length (%d)\n", path, AUTH_MAX_LINE_LEN);
        write_ok = false;
        break;
      }

      /* Match "username:" at the start of non-comment lines */
      if (len > ulen && line[0] != '#' && memcmp(line, username, ulen) == 0 && line[ulen] == ':') {
        if (!replaced) {
          if (fprintf(out, "%s:%s\n", username, hash) < 0) {
            write_ok = false;
            break;
          }
          replaced = true;
        }
        continue;
      }

      if (fputs(line, out) == EOF) {
        write_ok = false;
        break;
      }
      /* Ensure a trailing newline before appending if the existing file lacked one */
      if (len > 0 && line[len - 1] != '\n' && fputc('\n', out) == EOF) {
        write_ok = false;
        break;
      }
    }
    mem_secure_zero(line, sizeof(line));
    fclose(in);
  }

  if (write_ok && !replaced) {
    if (fprintf(out, "%s:%s\n", username, hash) < 0) {
      write_ok = false;
    }
  }

  if (write_ok && fflush(out) != 0) {
    write_ok = false;
  }
  if (write_ok && fsync(fileno(out)) != 0) {
    write_ok = false;
  }
  if (fclose(out) != 0) {
    write_ok = false;
  }

  if (!write_ok) {
    unlink(tmp_path);
    return -1;
  }

  if (rename(tmp_path, path) != 0) {
    fprintf(stderr, "Failed to update auth file '%s': %s\n", path, strerror(errno));
    unlink(tmp_path);
    return -1;
  }

  if (updated_existing != NULL) {
    *updated_existing = replaced;
  }
  return 0;
}
