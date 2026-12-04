/**
 * Bzot - Built with Zero Overhead & Tracking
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
#include "fs.h"
#include "http.h"
#include "mem.h"

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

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
  size_t *exact_buckets;
  size_t exact_mask;
  size_t *splat_indices;
  size_t splat_count;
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
  size_t raw_src_len = src_len;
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
    raw_src_len = src_len - 1; /* Keep trailing '/' and strip '*' */
  }

  /*
   * URL-decode the rule source so percent-encoded spaces (%20) and UTF-8 bytes
   * match http_split_target()'s decoded req.path at runtime.
   */
  if (raw_src_len >= HTTP_MAX_PATH) {
    fprintf(stderr, "Error: %s:%zu: source path exceeds maximum length\n", source_name, line_no);
    return false;
  }
  char raw_src_buf[HTTP_MAX_PATH];
  char decoded_src[HTTP_MAX_PATH];
  memcpy(raw_src_buf, src, raw_src_len);
  raw_src_buf[raw_src_len] = '\0';
  if (http_url_decode(raw_src_buf, decoded_src, sizeof(decoded_src)) != 0 ||
      has_ctl_char(decoded_src)) {
    fprintf(stderr,
            "Error: %s:%zu: invalid percent-encoding or control char in source '%s'\n",
            source_name,
            line_no,
            src);
    return false;
  }
  size_t match_src_len = strlen(decoded_src);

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

  const char *final_dest = "";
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
  } else {
    /* 301, 302, 307, 308 destination and query-mode validation */
    if (dest[0] == '\0' || strcmp(dest, "-") == 0 || has_ctl_char(dest)) {
      fprintf(stderr,
              "Error: %s:%zu: invalid redirect destination '%s'\n",
              source_name,
              line_no,
              dest);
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
    } else if (!http_is_valid_http_url(dest)) {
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

    // Reject direct self-loops (/a -> /a, /a%20b -> /a%20b, /p/* -> /p/, /p/* -> /p/:splat)
    char decoded_dest[HTTP_MAX_PATH];
    bool has_decoded_dest =
        (is_root_rel && strchr(dest, '?') == NULL && strchr(dest, '#') == NULL &&
         http_url_decode(dest, decoded_dest, sizeof(decoded_dest)) == 0);
    if (!is_splat &&
        (strcmp(src, dest) == 0 || (has_decoded_dest && strcmp(decoded_src, decoded_dest) == 0))) {
      fprintf(stderr,
              "Error: %s:%zu: direct self-redirect loop on '%s'\n",
              source_name,
              line_no,
              src);
      return false;
    }
    if (is_splat && is_root_rel) {
      const char *cmp_dest = has_decoded_dest ? decoded_dest : dest;
      size_t cmp_dlen = strlen(cmp_dest);
      size_t cmp_splat_off = splat_offset;
      if (has_splat && has_decoded_dest) {
        const char *dsp = strstr(decoded_dest, ":splat");
        if (dsp != NULL) {
          cmp_splat_off = (size_t)(dsp - decoded_dest);
        }
      }
      bool same_prefix =
          (cmp_dlen == match_src_len && memcmp(cmp_dest, decoded_src, match_src_len) == 0);
      bool same_splat = (has_splat && cmp_splat_off == match_src_len &&
                         memcmp(cmp_dest, decoded_src, match_src_len) == 0 &&
                         cmp_dest[cmp_splat_off + 6] == '\0');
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

    final_dest = dest;
    rule.splat_offset = splat_offset;
    rule.has_splat = has_splat;
    rule.is_root_relative = is_root_rel;
    rule.drop_query = drop_query;
  }

  rule.source = malloc(match_src_len + 1);
  rule.dest = strdup(final_dest);
  if (rule.source == NULL || rule.dest == NULL) {
    free(rule.source);
    free(rule.dest);
    return false;
  }
  memcpy(rule.source, decoded_src, match_src_len + 1);
  rule.source_len = match_src_len;
  rule.dest_len = strlen(final_dest);

  if (!redirect_table_push(tbl, &rule)) {
    free(rule.source);
    free(rule.dest);
    return false;
  }

  tbl->stats.total_rules++;
  if (status == 410) {
    tbl->stats.gone_rules++;
  }
  if (is_splat) {
    tbl->stats.splat_rules++;
  } else {
    tbl->stats.exact_rules++;
  }
  return true;
}

/* Builds an O(1) exact-rule hash index and ordered splat index preserving first-match-wins. */
static bool build_redirect_index(redirect_table_t *tbl) {
  if (tbl->stats.exact_rules > 0) {
    size_t bucket_count = 16;
    while (bucket_count < tbl->stats.exact_rules * 2) {
      bucket_count *= 2;
    }
    tbl->exact_buckets = malloc(bucket_count * sizeof(size_t));
    if (tbl->exact_buckets == NULL) {
      return false;
    }
    for (size_t i = 0; i < bucket_count; i++) {
      tbl->exact_buckets[i] = SIZE_MAX;
    }
    tbl->exact_mask = bucket_count - 1;

    for (size_t i = 0; i < tbl->count; i++) {
      const redirect_rule_t *r = &tbl->rules[i];
      if (r->is_splat) {
        continue;
      }
      size_t slot = (size_t)mem_fnv1a_hash(r->source, r->source_len) & tbl->exact_mask;
      while (tbl->exact_buckets[slot] != SIZE_MAX) {
        const redirect_rule_t *existing = &tbl->rules[tbl->exact_buckets[slot]];
        if (existing->source_len == r->source_len &&
            memcmp(existing->source, r->source, r->source_len) == 0) {
          break; /* Keep earlier rule index for duplicate exact sources */
        }
        slot = (slot + 1) & tbl->exact_mask;
      }
      if (tbl->exact_buckets[slot] == SIZE_MAX) {
        tbl->exact_buckets[slot] = i;
      }
    }
  }

  if (tbl->stats.splat_rules > 0) {
    tbl->splat_indices = malloc(tbl->stats.splat_rules * sizeof(size_t));
    if (tbl->splat_indices == NULL) {
      return false;
    }
    size_t sc = 0;
    for (size_t i = 0; i < tbl->count; i++) {
      if (tbl->rules[i].is_splat) {
        tbl->splat_indices[sc++] = i;
      }
    }
    tbl->splat_count = sc;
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

  if (!build_redirect_index(tbl)) {
    redirects_free(tbl);
    return NULL;
  }

  clock_gettime(CLOCK_MONOTONIC, &t_end);
  double ms = (double)(t_end.tv_sec - t_start.tv_sec) * 1000.0 +
              (double)(t_end.tv_nsec - t_start.tv_nsec) / 1000000.0;
  tbl->stats.load_ms = (ms > 0.0) ? ms : 0.0;
  return tbl;
}

redirect_table_t *redirects_load(const char *file_path) {
  size_t total = 0;
  char *buf = fs_read_file(file_path, REDIRECTS_MAX_FILE_BYTES, true, "redirects file", &total);
  if (buf == NULL) {
    return NULL;
  }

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
  free(tbl->exact_buckets);
  free(tbl->splat_indices);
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
      if (!http_append_encoded(out, cap, &pos, *p, is_splat_safe(*p))) {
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
      bool safe = http_is_path_safe(*q) || *q == '?' || *q == '%';
      if (!http_append_encoded(qbuf, sizeof(qbuf), &qpos, *q, safe)) {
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

  size_t req_len = strlen(req_path);
  size_t best_idx = SIZE_MAX;

  if (tbl->exact_buckets != NULL) {
    size_t slot = (size_t)mem_fnv1a_hash(req_path, req_len) & tbl->exact_mask;
    while (tbl->exact_buckets[slot] != SIZE_MAX) {
      size_t idx = tbl->exact_buckets[slot];
      const redirect_rule_t *rule = &tbl->rules[idx];
      if (rule->source_len == req_len && memcmp(rule->source, req_path, req_len) == 0) {
        best_idx = idx;
        break;
      }
      slot = (slot + 1) & tbl->exact_mask;
    }
  }

  for (size_t s = 0; s < tbl->splat_count; s++) {
    size_t idx = tbl->splat_indices[s];
    if (idx >= best_idx) {
      break;
    }
    const redirect_rule_t *rule = &tbl->rules[idx];
    if (req_len >= rule->source_len && memcmp(req_path, rule->source, rule->source_len) == 0) {
      best_idx = idx;
      break;
    }
  }

  if (best_idx == SIZE_MAX) {
    return 0;
  }

  const redirect_rule_t *rule = &tbl->rules[best_idx];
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
