/**
 * Bzot - Built with Zero Overhead & Tracking
 * lib/redirects.h: Offline _redirects file parser, rule validator, and
 *                  first-match-wins URL redirect / 410 Gone matcher.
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
#ifndef BZOT_REDIRECTS_H
#define BZOT_REDIRECTS_H

#include <stddef.h>

#define REDIRECTS_MAX_RULES 4096
#define REDIRECTS_MAX_FILE_BYTES (1024 * 1024)
#define REDIRECTS_MAX_LINE_LEN 4096
#define REDIRECTS_MAX_LOCATION 8192

typedef struct redirect_table redirect_table_t;

typedef struct {
  size_t total_rules;
  size_t exact_rules;
  size_t splat_rules;
  size_t gone_rules;
  double load_ms;
} redirects_stats_t;

typedef struct {
  int status;
  char location[REDIRECTS_MAX_LOCATION];
  size_t rule_line;
} redirect_match_t;

/*
 * Opens and parses a redirects file safely (O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC,
 * regular file up to REDIRECTS_MAX_FILE_BYTES). Logs errors to stderr and returns
 * NULL on I/O failure or any malformed rule (fail-fast).
 */
redirect_table_t *redirects_load(const char *file_path);

/*
 * Parses an in-memory redirects buffer (len bytes) using source_name in error
 * messages. Fails fast and returns NULL if any rule is invalid or limits are
 * exceeded. Caller must free the returned table with redirects_free().
 */
redirect_table_t *redirects_parse(const char *buf, size_t len, const char *source_name);

/* Frees all memory associated with tbl. Safe to call with NULL. */
void redirects_free(redirect_table_t *tbl);

/* Returns the number of loaded rules in tbl (0 if tbl is NULL). */
size_t redirects_count(const redirect_table_t *tbl);

/* Populates *out with rule counts and load time for tbl (zeroed if tbl is NULL). */
void redirects_get_stats(const redirect_table_t *tbl, redirects_stats_t *out);

/*
 * Evaluates tbl in file order against decoded req_path and optional raw (percent-encoded)
 * req_query (without '?'). Populates out->status, out->location (empty for 410), and
 * out->rule_line. Returns 1 on match, 0 if no rule matches, or -1 on invalid args or
 * Location overflow.
 */
int redirects_match(const redirect_table_t *tbl,
                    const char *req_path,
                    const char *req_query,
                    redirect_match_t *out);

#endif /* BZOT_REDIRECTS_H */
