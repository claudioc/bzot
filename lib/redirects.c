/**
 * Bzot - The HTTP Server that searches
 * lib/redirects.c: Parser, strict validator, and matcher for Netlify-style
 *                  _redirects rules with trailing splats, 410 Gone, and
 *                  per-rule preserve/drop query behavior.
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

#include "redirects.h"

#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

typedef struct {
  char *source; /* Exact path or prefix ending with '/' when is_splat is true */
  size_t source_len;
  char *dest; /* Empty string for 410 Gone rules */
  size_t dest_len;
  size_t splat_offset; /* Byte offset of ":splat" inside dest when has_splat is true */
  size_t line;
  int status;
  bool is_splat;
  bool has_splat;
  bool is_root_relative;
  bool drop_query;
} redirect_rule_t;

struct redirect_table {
  redirect_rule_t *rules;
  size_t count;
  size_t cap;
  redirects_stats_t stats;
};

static bool is_ctl_or_del(unsigned char c) {
  return c < 0x20 || c == 0x7F;
}

static bool has_ctl_char(const char *s) {
  for (const unsigned char *p = (const unsigned char *)s; *p != '\0'; p++) {
    if (is_ctl_or_del(*p)) {
      return true;
    }
  }
  return false;
}

/* Safe characters allowed unencoded in substituted :splat path segments. */
static bool is_splat_safe(unsigned char c) {
  if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
    return true;
  }
  return strchr("-._~/", c) != NULL && c != '\0';
}

/* Safe characters allowed unencoded when forwarding raw query strings (matches lib/http.c). */
static bool is_query_safe(unsigned char c) {
  if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
    return true;
  }
  return strchr("-._~!$&'()*+,;=:@/?%", c) != NULL && c != '\0';
}

/* Checks whether dest begins with http:// or https:// followed by a non-empty host char. */
static bool is_valid_http_url(const char *dest) {
  size_t prefix_len = 0;
  if (strncmp(dest, "http://", 7) == 0) {
    prefix_len = 7;
  } else if (strncmp(dest, "https://", 8) == 0) {
    prefix_len = 8;
  } else {
    return false;
  }
  unsigned char h = (unsigned char)dest[prefix_len];
  if (h == '\0' || h == '/' || h == '?' || h == '#' || is_ctl_or_del(h)) {
    return false;
  }
  return true;
}

/* Parses status token; accepts strictly 301, 302, 307, 308, or 410. */
static int parse_status_token(const char *tok) {
  if (strcmp(tok, "301") == 0) {
    return 301;
  }
  if (strcmp(tok, "302") == 0) {
    return 302;
  }
  if (strcmp(tok, "307") == 0) {
    return 307;
  }
  if (strcmp(tok, "308") == 0) {
    return 308;
  }
  if (strcmp(tok, "410") == 0) {
    return 410;
  }
  return -1;
}

/* Appends a single rule to tbl, growing rules array as needed. */
static bool redirect_table_push(redirect_table_t *tbl, const redirect_rule_t *rule) {
  if (tbl->count >= REDIRECTS_MAX_RULES) {
    return false;
  }
  if (tbl->count == tbl->cap) {
    size_t new_cap = (tbl->cap == 0) ? 32 : tbl->cap * 2;
    if (new_cap > REDIRECTS_MAX_RULES) {
      new_cap = REDIRECTS_MAX_RULES;
    }
    redirect_rule_t *grown = realloc(tbl->rules, new_cap * sizeof(*grown));
    if (grown == NULL) {
      return false;
    }
    tbl->rules = grown;
    tbl->cap = new_cap;
  }
  tbl->rules[tbl->count++] = *rule;
  return true;
}

/*
 * Parses and validates one line of a redirects file, appending the rule to tbl.
 * Fails fast and logs a clear line-numbered diagnostic to stderr on any error.
 */
static bool parse_rule_line(redirect_table_t *tbl,
                            const char *raw_line,
                            size_t line_len,
                            size_t line_no,
                            const char *source_name) {
  if (line_len > REDIRECTS_MAX_LINE_LEN) {
    fprintf(stderr,
            "Error: %s:%zu: line exceeds maximum length (%d bytes)\n",
            source_name,
            line_no,
            REDIRECTS_MAX_LINE_LEN);
    return false;
  }

  char line[REDIRECTS_MAX_LINE_LEN + 1];
  memcpy(line, raw_line, line_len);
  line[line_len] = '\0';

  /* Strip '#' full-line comments and inline comments preceded by whitespace (keeping #fragment) */
  for (size_t i = 0; i < line_len; i++) {
    if (line[i] == '#' && (i == 0 || line[i - 1] == ' ' || line[i - 1] == '\t')) {
      line[i] = '\0';
      break;
    }
  }

  char *tok[5] = {NULL};
  size_t ntok = 0;
  char *p = line;
  while (*p != '\0') {
    while (*p == ' ' || *p == '\t') {
      p++;
    }
    if (*p == '\0') {
      break;
    }
    if (ntok == 5) {
      fprintf(stderr, "Error: %s:%zu: too many fields in rule\n", source_name, line_no);
      return false;
    }
    tok[ntok++] = p;
    while (*p != '\0' && *p != ' ' && *p != '\t') {
      p++;
    }
    if (*p != '\0') {
      *p++ = '\0';
    }
  }

  if (ntok == 0) {
    return true;
  }
  if (ntok < 2 || ntok > 4) {
    fprintf(stderr,
            "Error: %s:%zu: expected 2 to 4 fields (source destination [status [preserve|drop]])\n",
            source_name,
            line_no);
    return false;
  }
  if (tbl->count >= REDIRECTS_MAX_RULES) {
    fprintf(stderr,
            "Error: %s:%zu: exceeds maximum number of redirect rules (%d)\n",
            source_name,
            line_no,
            REDIRECTS_MAX_RULES);
    return false;
  }

  const char *src = tok[0];
  const char *dest = tok[1];
  size_t src_len = strlen(src);

  if (src[0] != '/' || has_ctl_char(src) || strchr(src, '?') != NULL || strchr(src, '#') != NULL) {
    fprintf(stderr,
            "Error: %s:%zu: invalid source '%s' (must start with '/' without '?', '#', or control chars)\n",
            source_name,
            line_no,
            src);
    return false;
  }

  bool is_splat = false;
  size_t match_src_len = src_len;
  const char *star = strchr(src, '*');
  if (star != NULL) {
    if ((size_t)(star - src) != src_len - 1 || src_len < 2 || src[src_len - 2] != '/') {
      fprintf(stderr,
              "Error: %s:%zu: wildcard '*' in '%s' is only allowed as a trailing '/*'\n",
              source_name,
              line_no,
              src);
      return false;
    }
    is_splat = true;
    match_src_len = src_len - 1; /* Keep trailing '/' and strip '*' */
  }

  int status = 301;
  if (ntok >= 3) {
    status = parse_status_token(tok[2]);
    if (status < 0) {
      fprintf(stderr,
              "Error: %s:%zu: unsupported status '%s' (allowed: 301, 302, 307, 308, 410)\n",
              source_name,
              line_no,
              tok[2]);
      return false;
    }
  }

  redirect_rule_t rule;
  memset(&rule, 0, sizeof(rule));
  rule.line = line_no;
  rule.status = status;
  rule.is_splat = is_splat;

  if (status == 410) {
    /*
     * 410 Gone intentionally requires '-' as the destination placeholder for
     * field-position consistency (source - 410) and forbids a 4th query field.
     */
    if (strcmp(dest, "-") != 0) {
      fprintf(stderr,
              "Error: %s:%zu: status 410 Gone requires '-' as destination\n",
              source_name,
              line_no);
      return false;
    }
    if (ntok != 3) {
      fprintf(stderr,
              "Error: %s:%zu: status 410 Gone does not accept a query-mode field\n",
              source_name,
              line_no);
      return false;
    }
    rule.drop_query = true;
    rule.source = malloc(match_src_len + 1);
    rule.dest = strdup("");
    if (rule.source == NULL || rule.dest == NULL) {
      free(rule.source);
      free(rule.dest);
      return false;
    }
    memcpy(rule.source, src, match_src_len);
    rule.source[match_src_len] = '\0';
    rule.source_len = match_src_len;
    rule.dest_len = 0;

    if (!redirect_table_push(tbl, &rule)) {
      free(rule.source);
      free(rule.dest);
      return false;
    }
    tbl->stats.total_rules++;
    tbl->stats.gone_rules++;
    if (is_splat) {
      tbl->stats.splat_rules++;
    } else {
      tbl->stats.exact_rules++;
    }
    return true;
  }

  /* 301, 302, 307, 308 destination and query-mode validation */
  if (dest[0] == '\0' || strcmp(dest, "-") == 0 || has_ctl_char(dest)) {
    fprintf(stderr, "Error: %s:%zu: invalid redirect destination '%s'\n", source_name, line_no, dest);
    return false;
  }

  bool is_root_rel = false;
  if (dest[0] == '/') {
    if (dest[1] == '/') {
      fprintf(stderr,
              "Error: %s:%zu: protocol-relative destination '%s' is forbidden\n",
              source_name,
              line_no,
              dest);
      return false;
    }
    is_root_rel = true;
  } else if (!is_valid_http_url(dest)) {
    fprintf(stderr,
            "Error: %s:%zu: destination '%s' must start with '/', 'http://', or 'https://'\n",
            source_name,
            line_no,
            dest);
    return false;
  }

  bool has_splat = false;
  size_t splat_offset = 0;
  const char *sp = strstr(dest, ":splat");
  if (sp != NULL) {
    if (!is_splat) {
      fprintf(stderr,
              "Error: %s:%zu: ':splat' in destination requires source ending with '/*'\n",
              source_name,
              line_no);
      return false;
    }
    if (strstr(sp + 6, ":splat") != NULL) {
      fprintf(stderr,
              "Error: %s:%zu: destination may contain at most one ':splat'\n",
              source_name,
              line_no);
      return false;
    }
    has_splat = true;
    splat_offset = (size_t)(sp - dest);
  }

  bool drop_query = false;
  if (ntok == 4) {
    if (strcmp(tok[3], "preserve") == 0) {
      drop_query = false;
    } else if (strcmp(tok[3], "drop") == 0) {
      drop_query = true;
    } else {
      fprintf(stderr,
              "Error: %s:%zu: invalid query mode '%s' (expected 'preserve' or 'drop')\n",
              source_name,
              line_no,
              tok[3]);
      return false;
    }
  }

  /*
   * Reject destinations containing '?' unless the 4th field explicitly sets
   * 'drop': forwarding an incoming request's query string onto a target URL
   * that already carries its own query string is ambiguous and unexpected.
   */
  const char *qmark = strchr(dest, '?');
  const char *hash = strchr(dest, '#');
  if (qmark != NULL && (hash == NULL || qmark < hash) && !drop_query) {
    fprintf(stderr,
            "Error: %s:%zu: destination '%s' contains '?' and requires explicit 'drop' 4th field\n",
            source_name,
            line_no,
            dest);
    return false;
  }

  // Reject direct self-loops (/a -> /a, /p/* -> /p/, /p/* -> /p/:splat)
  if (!is_splat && strcmp(src, dest) == 0) {
    fprintf(stderr,
            "Error: %s:%zu: direct self-redirect loop on '%s'\n",
            source_name,
            line_no,
            src);
    return false;
  }
  if (is_splat && is_root_rel) {
    bool same_prefix =
        (strlen(dest) == match_src_len && memcmp(dest, src, match_src_len) == 0);
    bool same_splat = (has_splat && splat_offset == match_src_len &&
                       memcmp(dest, src, match_src_len) == 0 && dest[splat_offset + 6] == '\0');
    if (same_prefix || same_splat) {
      fprintf(stderr,
              "Error: %s:%zu: direct splat self-redirect loop '%s -> %s'\n",
              source_name,
              line_no,
              src,
              dest);
      return false;
    }
  }

  rule.source = malloc(match_src_len + 1);
  rule.dest = strdup(dest);
  if (rule.source == NULL || rule.dest == NULL) {
    free(rule.source);
    free(rule.dest);
    return false;
  }
  memcpy(rule.source, src, match_src_len);
  rule.source[match_src_len] = '\0';
  rule.source_len = match_src_len;
  rule.dest_len = strlen(dest);
  rule.splat_offset = splat_offset;
  rule.has_splat = has_splat;
  rule.is_root_relative = is_root_rel;
  rule.drop_query = drop_query;

  if (!redirect_table_push(tbl, &rule)) {
    free(rule.source);
    free(rule.dest);
    return false;
  }

  tbl->stats.total_rules++;
  if (is_splat) {
    tbl->stats.splat_rules++;
  } else {
    tbl->stats.exact_rules++;
  }
  return true;
}

redirect_table_t *redirects_parse(const char *buf, size_t len, const char *source_name) {
  if (buf == NULL && len > 0) {
    return NULL;
  }
  const char *label = (source_name != NULL && source_name[0] != '\0') ? source_name : "<redirects>";

  if (len > 0 && memchr(buf, '\0', len) != NULL) {
    fprintf(stderr, "Error: %s: embedded NUL byte is not allowed\n", label);
    return NULL;
  }

  struct timespec t_start, t_end;
  clock_gettime(CLOCK_MONOTONIC, &t_start);

  redirect_table_t *tbl = calloc(1, sizeof(*tbl));
  if (tbl == NULL) {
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

    if (!parse_rule_line(tbl, buf + pos, trimmed_len, line_no, label)) {
      redirects_free(tbl);
      return NULL;
    }

    pos += line_len + ((nl != NULL) ? 1 : 0);
    line_no++;
  }

  clock_gettime(CLOCK_MONOTONIC, &t_end);
  double ms = (double)(t_end.tv_sec - t_start.tv_sec) * 1000.0 +
              (double)(t_end.tv_nsec - t_start.tv_nsec) / 1000000.0;
  tbl->stats.load_ms = (ms > 0.0) ? ms : 0.0;
  return tbl;
}

redirect_table_t *redirects_load(const char *file_path) {
  if (file_path == NULL || file_path[0] == '\0') {
    return NULL;
  }

  int fd = open(file_path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
  if (fd < 0) {
    fprintf(stderr, "Failed to open redirects file '%s': %s\n", file_path, strerror(errno));
    return NULL;
  }

  struct stat st;
  if (fstat(fd, &st) != 0) {
    fprintf(stderr, "Failed to stat redirects file '%s': %s\n", file_path, strerror(errno));
    close(fd);
    return NULL;
  }
  if (!S_ISREG(st.st_mode)) {
    fprintf(stderr, "Redirects path '%s' is not a regular file\n", file_path);
    close(fd);
    return NULL;
  }
  if (st.st_size < 0 || (size_t)st.st_size > REDIRECTS_MAX_FILE_BYTES) {
    fprintf(stderr,
            "Redirects file '%s' exceeds maximum size (%d bytes)\n",
            file_path,
            REDIRECTS_MAX_FILE_BYTES);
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
      fprintf(stderr, "Failed to read redirects file '%s': %s\n", file_path, strerror(errno));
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

  redirect_table_t *tbl = redirects_parse(buf, total, file_path);
  free(buf);
  return tbl;
}

void redirects_free(redirect_table_t *tbl) {
  if (tbl == NULL) {
    return;
  }
  for (size_t i = 0; i < tbl->count; i++) {
    free(tbl->rules[i].source);
    free(tbl->rules[i].dest);
  }
  free(tbl->rules);
  free(tbl);
}

size_t redirects_count(const redirect_table_t *tbl) {
  return (tbl != NULL) ? tbl->count : 0;
}

void redirects_get_stats(const redirect_table_t *tbl, redirects_stats_t *out) {
  if (out == NULL) {
    return;
  }
  if (tbl == NULL) {
    memset(out, 0, sizeof(*out));
    return;
  }
  *out = tbl->stats;
}

/* Appends raw byte slice s[0..n) into dst[0..cap) updating *pos, or returns false on overflow. */
static bool loc_append_raw(char *dst, size_t cap, size_t *pos, const char *s, size_t n) {
  if (n > cap - 1 - *pos) {
    return false;
  }
  if (n > 0) {
    memcpy(dst + *pos, s, n);
    *pos += n;
  }
  dst[*pos] = '\0';
  return true;
}

/* Appends byte b into dst, percent-encoding whenever safe is false. */
static bool loc_append_encoded(char *dst, size_t cap, size_t *pos, unsigned char b, bool safe) {
  static const char hex[] = "0123456789ABCDEF";
  if (safe) {
    if (*pos + 1 >= cap) {
      return false;
    }
    dst[(*pos)++] = (char)b;
    dst[*pos] = '\0';
    return true;
  }
  if (*pos + 3 >= cap) {
    return false;
  }
  dst[(*pos)++] = '%';
  dst[(*pos)++] = hex[b >> 4];
  dst[(*pos)++] = hex[b & 0x0F];
  dst[*pos] = '\0';
  return true;
}

/* Builds the Location header value for a matched 3xx rule into out[0..cap). */
static bool build_rule_location(const redirect_rule_t *rule,
                                const char *req_path,
                                const char *req_query,
                                char *out,
                                size_t cap) {
  if (cap == 0) {
    return false;
  }
  out[0] = '\0';
  size_t pos = 0;

  if (rule->has_splat) {
    const char *splat = req_path + rule->source_len;
    if (!loc_append_raw(out, cap, &pos, rule->dest, rule->splat_offset)) {
      return false;
    }
    for (const unsigned char *p = (const unsigned char *)splat; *p != '\0'; p++) {
      if (!loc_append_encoded(out, cap, &pos, *p, is_splat_safe(*p))) {
        return false;
      }
    }
    size_t tail_off = rule->splat_offset + 6;
    if (!loc_append_raw(out, cap, &pos, rule->dest + tail_off, rule->dest_len - tail_off)) {
      return false;
    }
  } else {
    if (!loc_append_raw(out, cap, &pos, rule->dest, rule->dest_len)) {
      return false;
    }
  }

  /* Collapse repeated leading slashes on root-relative targets (prevent //host open redirect) */
  if (rule->is_root_relative && pos >= 2 && out[0] == '/' && out[1] == '/') {
    size_t extra = 0;
    while (1 + extra < pos && out[1 + extra] == '/') {
      extra++;
    }
    memmove(out + 1, out + 1 + extra, pos - extra);
    pos -= extra;
  }

  if (!rule->drop_query && req_query != NULL && req_query[0] != '\0') {
    char qbuf[REDIRECTS_MAX_LOCATION];
    size_t qpos = 0;
    qbuf[qpos++] = '?';
    for (const unsigned char *q = (const unsigned char *)req_query; *q != '\0'; q++) {
      if (!loc_append_encoded(qbuf, sizeof(qbuf), &qpos, *q, is_query_safe(*q))) {
        return false;
      }
    }

    char *frag = strchr(out, '#');
    if (frag != NULL) {
      size_t frag_off = (size_t)(frag - out);
      size_t frag_len = pos - frag_off;
      if (pos + qpos >= cap) {
        return false;
      }
      memmove(out + frag_off + qpos, out + frag_off, frag_len + 1);
      memcpy(out + frag_off, qbuf, qpos);
      pos += qpos;
    } else {
      if (!loc_append_raw(out, cap, &pos, qbuf, qpos)) {
        return false;
      }
    }
  }

  return true;
}

int redirects_match(const redirect_table_t *tbl,
                    const char *req_path,
                    const char *req_query,
                    redirect_match_t *out) {
  if (out == NULL) {
    return -1;
  }
  memset(out, 0, sizeof(*out));
  if (tbl == NULL || tbl->count == 0) {
    return 0;
  }
  if (req_path == NULL || req_path[0] != '/') {
    return -1;
  }

  for (size_t i = 0; i < tbl->count; i++) {
    const redirect_rule_t *rule = &tbl->rules[i];
    bool matched = rule->is_splat ? (strncmp(req_path, rule->source, rule->source_len) == 0)
                                  : (strcmp(req_path, rule->source) == 0);
    if (!matched) {
      continue;
    }

    out->status = rule->status;
    out->rule_line = rule->line;
    if (rule->status == 410) {
      out->location[0] = '\0';
      return 1;
    }
    if (!build_rule_location(rule, req_path, req_query, out->location, sizeof(out->location))) {
      return -1;
    }
    return 1;
  }

  return 0;
}
