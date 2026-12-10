/**
 * Bzot - Built with Zero Overhead & Tracking
 * lib/search.h: Offline HTML text extractor, recursive docroot indexer,
 *               UTF-8 Latin accent-folding tokenizer, and BM25 search engine.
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
#ifndef BZOT_SEARCH_H
#define BZOT_SEARCH_H

#include <stdbool.h>
#include <stddef.h>

#define SEARCH_MAX_DOCS 4096
#define SEARCH_MAX_FILE_BYTES (2 * 1024 * 1024)
#define SEARCH_MAX_TOTAL_TEXT_BYTES (64 * 1024 * 1024)
#define SEARCH_MAX_QUERY_BYTES 200
#define SEARCH_MAX_QUERY_TERMS 8
#define SEARCH_MIN_PREFIX_LEN 3
#define SEARCH_MAX_PREFIX_EXPANSIONS 128
#define SEARCH_DEFAULT_LIMIT 10
#define SEARCH_MAX_LIMIT 50
#define SEARCH_SNIPPET_MAX_CHARS 160

typedef struct search_index search_index_t;

typedef struct {
  const char *url;
  const char *title;
  char snippet[SEARCH_SNIPPET_MAX_CHARS + 16];
  double score;
} search_hit_t;

typedef struct {
  search_hit_t *hits;
  size_t count;
  size_t total;
} search_results_t;

typedef struct {
  char *title;
  char *h1;
  char *h2;
  char *body;
  bool noindex;
} search_html_doc_t;

typedef struct {
  size_t doc_count;
  size_t term_count;
  size_t posting_count;
  size_t text_bytes;
  size_t estimated_bytes;
  size_t skipped_noindex;
  size_t skipped_large;
  size_t skipped_depth;
  size_t skipped_ram;
  bool docs_capped;
  bool discovery_capped;
  double build_ms;
} search_stats_t;

/*
 * Extracts and normalizes the first token from src[0..src_len) into dst using
 * ASCII lowercasing and Latin accent folding, stopping at the first delimiter
 * (matching index/query tokenization). Returns normalized byte length written.
 */
size_t search_normalize_token(const char *src, size_t src_len, char *dst, size_t dst_size);

/*
 * Extracts plain text fields (title, h1, h2, body) and robots noindex metadata
 * from an HTML document buffer. When <main> is present, h1, h2, and body text
 * are scoped to <main>; otherwise they fall back to <body>. Excludes raw tags,
 * <nav>, <footer>, <aside>, top-level <header> elements outside <main>,
 * <article>, or <section>, and any subtree carrying data-nosnippet.
 * Caller must free out via search_html_doc_free(). Returns 0 on success, -1 on error.
 */
int search_extract_html(const char *html, size_t len, search_html_doc_t *out);

/* Frees all heap buffers owned by doc. Safe on zero-initialized or partial docs. */
void search_html_doc_free(search_html_doc_t *doc);

/*
 * Recursively scans docroot_real for regular .html files (skipping dotfiles,
 * symlinks, root 404.html, and pages marked with meta robots noindex) and builds
 * an in-memory inverted index. Returns NULL on failure.
 */
search_index_t *search_build_index(const char *docroot_real);

/* Frees all memory associated with idx. Safe to call with NULL. */
void search_free(search_index_t *idx);

/* Returns the number of indexed documents in idx (0 if idx is NULL). */
size_t search_doc_count(const search_index_t *idx);

/* Returns the number of distinct normalized terms in idx (0 if idx is NULL). */
size_t search_term_count(const search_index_t *idx);

/* Populates *out with indexing statistics for idx (zeroed if idx is NULL). */
void search_get_stats(const search_index_t *idx, search_stats_t *out);

/*
 * Executes a multi-word AND + prefix-matching BM25 query against idx, placing
 * up to limit (default SEARCH_DEFAULT_LIMIT, clamped to SEARCH_MAX_LIMIT)
 * ranked results and total match count into out.
 * Caller must release out via search_results_free(). Returns 0 on success, -1 on error.
 */
int search_query(const search_index_t *idx,
                 const char *query,
                 size_t limit,
                 search_results_t *out);

/* Frees hit results returned by search_query(). Safe on empty/zeroed structs. */
void search_results_free(search_results_t *res);

#endif /* BZOT_SEARCH_H */
