/**
 * Bzot - Built with Zero Overhead & Tracking
 * lib/search.c: Single-pass HTML text extractor, recursive docroot crawler,
 *               Latin accent-folding tokenizer, inverted index, and BM25 ranker.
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

#include "search.h"
#include "fs.h"
#include "http.h"
#include "mem.h"

#include <dirent.h>
#include <limits.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <time.h>

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

#define SEARCH_MAX_TERM_LEN 64
#define SEARCH_MIN_TERM_LEN 2
#define SEARCH_MAX_DEPTH 32
#define SEARCH_MAX_DISCOVERED_FILES 65536

/* Field bits and score weights for additive field-boosted BM25. */
#define FIELD_BODY 0x00U
#define FIELD_TITLE 0x01U
#define FIELD_H1 0x02U
#define FIELD_H2 0x04U

#define BOOST_TITLE 4.0
#define BOOST_H1 2.5
#define BOOST_H2 1.5

typedef struct {
  char *data;
  size_t len;
  size_t cap;
  bool pending_space;
} strbuf_t;

typedef struct {
  uint32_t doc_id;
  uint16_t tf_body;
  uint8_t fields;
} search_posting_t;

typedef struct {
  char *term;
  size_t term_len;
  search_posting_t *postings;
  size_t posting_count;
  size_t posting_cap;
} search_term_t;

typedef struct {
  char *url;
  char *title;
  char *body;
  size_t body_len;
  double token_count;
} search_doc_t;

struct search_index {
  search_doc_t *docs;
  size_t doc_count;
  size_t doc_cap;
  double avg_doc_len;
  search_term_t *terms;
  size_t term_count;
  size_t term_cap;
  search_stats_t stats;
};

/* Temporary open-addressing hash table mapping term strings to idx->terms indices. */
typedef struct {
  size_t *slots;
  size_t cap;
  size_t count;
} term_hash_t;

typedef struct {
  char *rel_path;
  char *full_path;
} discovered_file_t;

typedef struct {
  discovered_file_t *items;
  size_t count;
  size_t cap;
} file_list_t;

static bool is_ascii_space(unsigned char c) {
  return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v';
}

static unsigned char ascii_lower(unsigned char c) {
  if (c >= 'A' && c <= 'Z') {
    return (unsigned char)(c + ('a' - 'A'));
  }
  return c;
}

/* Case-insensitive ASCII substring search over a bounded slice haystack[0..hlen). */
static bool contains_icase(const char *haystack, size_t hlen, const char *needle) {
  size_t nlen = strlen(needle);
  if (nlen == 0) {
    return true;
  }
  if (haystack == NULL || hlen < nlen) {
    return false;
  }
  for (size_t i = 0; i <= hlen - nlen; i++) {
    size_t j = 0;
    while (j < nlen &&
           ascii_lower((unsigned char)haystack[i + j]) == ascii_lower((unsigned char)needle[j])) {
      j++;
    }
    if (j == nlen) {
      return true;
    }
  }
  return false;
}

/* Decodes one UTF-8 codepoint from s[*pos..len), advancing *pos safely on invalid bytes. */
static uint32_t next_utf8_cp(const char *s, size_t len, size_t *pos) {
  unsigned char b0 = (unsigned char)s[*pos];
  if (b0 < 0x80) {
    (*pos)++;
    return b0;
  }
  if ((b0 & 0xE0) == 0xC0 && *pos + 1 < len) {
    unsigned char b1 = (unsigned char)s[*pos + 1];
    if ((b1 & 0xC0) == 0x80) {
      uint32_t cp = ((uint32_t)(b0 & 0x1F) << 6) | (uint32_t)(b1 & 0x3F);
      if (cp >= 0x80) {
        *pos += 2;
        return cp;
      }
    }
  } else if ((b0 & 0xF0) == 0xE0 && *pos + 2 < len) {
    unsigned char b1 = (unsigned char)s[*pos + 1];
    unsigned char b2 = (unsigned char)s[*pos + 2];
    if ((b1 & 0xC0) == 0x80 && (b2 & 0xC0) == 0x80) {
      uint32_t cp = ((uint32_t)(b0 & 0x0F) << 12) | ((uint32_t)(b1 & 0x3F) << 6) |
                    (uint32_t)(b2 & 0x3F);
      if (cp >= 0x800 && !(cp >= 0xD800 && cp <= 0xDFFF)) {
        *pos += 3;
        return cp;
      }
    }
  } else if ((b0 & 0xF8) == 0xF0 && *pos + 3 < len) {
    unsigned char b1 = (unsigned char)s[*pos + 1];
    unsigned char b2 = (unsigned char)s[*pos + 2];
    unsigned char b3 = (unsigned char)s[*pos + 3];
    if ((b1 & 0xC0) == 0x80 && (b2 & 0xC0) == 0x80 && (b3 & 0xC0) == 0x80) {
      uint32_t cp = ((uint32_t)(b0 & 0x07) << 18) | ((uint32_t)(b1 & 0x3F) << 12) |
                    ((uint32_t)(b2 & 0x3F) << 6) | (uint32_t)(b3 & 0x3F);
      if (cp >= 0x10000 && cp <= 0x10FFFF) {
        *pos += 4;
        return cp;
      }
    }
  }
  (*pos)++;
  return 0xFFFD;
}

/* Encodes a Unicode codepoint as UTF-8 into out[0..3]; returns bytes written. */
static size_t encode_utf8(uint32_t cp, char out[4]) {
  if (cp == 0 || cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF)) {
    return 0;
  }
  if (cp < 0x80) {
    out[0] = (char)cp;
    return 1;
  }
  if (cp < 0x800) {
    out[0] = (char)(0xC0 | (cp >> 6));
    out[1] = (char)(0x80 | (cp & 0x3F));
    return 2;
  }
  if (cp < 0x10000) {
    out[0] = (char)(0xE0 | (cp >> 12));
    out[1] = (char)(0x80 | ((cp >> 6) & 0x3F));
    out[2] = (char)(0x80 | (cp & 0x3F));
    return 3;
  }
  out[0] = (char)(0xF0 | (cp >> 18));
  out[1] = (char)(0x80 | ((cp >> 12) & 0x3F));
  out[2] = (char)(0x80 | ((cp >> 6) & 0x3F));
  out[3] = (char)(0x80 | (cp & 0x3F));
  return 4;
}

/*
 * Normalizes a Unicode codepoint for indexing: ASCII letters/digits are
 * lowercased and common Latin-1 accented characters are folded to ASCII.
 * Returns 0 if the codepoint should act as a token delimiter.
 */
static char fold_latin_cp(uint32_t cp) {
  if (cp >= 'a' && cp <= 'z') {
    return (char)cp;
  }
  if (cp >= 'A' && cp <= 'Z') {
    return (char)(cp + ('a' - 'A'));
  }
  if (cp >= '0' && cp <= '9') {
    return (char)cp;
  }
  if ((cp >= 0xC0 && cp <= 0xC5) || (cp >= 0xE0 && cp <= 0xE5)) {
    return 'a';
  }
  if (cp == 0xC7 || cp == 0xE7) {
    return 'c';
  }
  if ((cp >= 0xC8 && cp <= 0xCB) || (cp >= 0xE8 && cp <= 0xEB)) {
    return 'e';
  }
  if ((cp >= 0xCC && cp <= 0xCF) || (cp >= 0xEC && cp <= 0xEF)) {
    return 'i';
  }
  if (cp == 0xD1 || cp == 0xF1) {
    return 'n';
  }
  if ((cp >= 0xD2 && cp <= 0xD6) || cp == 0xD8 || (cp >= 0xF2 && cp <= 0xF6) || cp == 0xF8) {
    return 'o';
  }
  if ((cp >= 0xD9 && cp <= 0xDC) || (cp >= 0xF9 && cp <= 0xFC)) {
    return 'u';
  }
  if (cp == 0xDD || cp == 0xFD || cp == 0xFF) {
    return 'y';
  }
  return 0;
}

/*
 * Scans text[*pos..len) for the next contiguous run of normalized alphanumeric
 * characters, writing at most max_chars folded bytes to dst (NUL-terminated),
 * consuming any excess characters of the same word, and setting *out_start (if
 * non-NULL) to the byte offset where the token began. Returns bytes written.
 */
static size_t scan_normalized_token(const char *text,
                                    size_t len,
                                    size_t *pos,
                                    char *dst,
                                    size_t max_chars,
                                    size_t *out_start) {
  size_t tlen = 0;
  bool in_token = false;

  while (*pos < len) {
    size_t prev_pos = *pos;
    uint32_t cp = next_utf8_cp(text, len, pos);
    char norm = fold_latin_cp(cp);
    if (norm != 0) {
      if (!in_token) {
        in_token = true;
        if (out_start != NULL) {
          *out_start = prev_pos;
        }
      }
      if (tlen < max_chars) {
        dst[tlen++] = norm;
      }
    } else if (in_token) {
      break;
    }
  }

  dst[tlen] = '\0';
  return tlen;
}

size_t search_normalize_token(const char *src, size_t src_len, char *dst, size_t dst_size) {
  if (dst == NULL || dst_size == 0) {
    return 0;
  }
  if (src == NULL || src_len == 0) {
    dst[0] = '\0';
    return 0;
  }
  size_t max_chars = dst_size - 1;
  if (max_chars > SEARCH_MAX_TERM_LEN) {
    max_chars = SEARCH_MAX_TERM_LEN;
  }
  size_t pos = 0;
  return scan_normalized_token(src, src_len, &pos, dst, max_chars, NULL);
}

static bool strbuf_grow(strbuf_t *sb, size_t add_len) {
  if (sb->len + add_len + 1 <= sb->cap) {
    return true;
  }
  size_t new_cap = (sb->cap == 0) ? 128 : sb->cap;
  while (new_cap < sb->len + add_len + 1) {
    if (new_cap > SIZE_MAX / 2) {
      return false;
    }
    new_cap *= 2;
  }
  char *grown = realloc(sb->data, new_cap);
  if (grown == NULL) {
    return false;
  }
  sb->data = grown;
  sb->cap = new_cap;
  return true;
}

static void strbuf_mark_space(strbuf_t *sb) {
  if (sb->len > 0) {
    sb->pending_space = true;
  }
}

/* Resets a string buffer to empty without releasing its backing allocation. */
static void strbuf_clear(strbuf_t *sb) {
  sb->len = 0;
  sb->pending_space = false;
  if (sb->data != NULL) {
    sb->data[0] = '\0';
  }
}

static bool strbuf_append_raw(strbuf_t *sb, const char *bytes, size_t n) {
  if (n == 0) {
    return true;
  }
  size_t extra = sb->pending_space ? 1 : 0;
  if (!strbuf_grow(sb, extra + n)) {
    return false;
  }
  if (sb->pending_space) {
    sb->data[sb->len++] = ' ';
    sb->pending_space = false;
  }
  memcpy(sb->data + sb->len, bytes, n);
  sb->len += n;
  sb->data[sb->len] = '\0';
  return true;
}

/* Appends text to sb while collapsing runs of whitespace to single spaces. */
static bool strbuf_append_text(strbuf_t *sb, const char *bytes, size_t n) {
  size_t i = 0;
  while (i < n) {
    if (is_ascii_space((unsigned char)bytes[i])) {
      strbuf_mark_space(sb);
      i++;
      while (i < n && is_ascii_space((unsigned char)bytes[i])) {
        i++;
      }
    } else {
      size_t start = i;
      i++;
      while (i < n && !is_ascii_space((unsigned char)bytes[i])) {
        i++;
      }
      if (!strbuf_append_raw(sb, bytes + start, i - start)) {
        return false;
      }
    }
  }
  return true;
}

static char *strbuf_finish(strbuf_t *sb) {
  if (sb->data == NULL) {
    char *empty = malloc(1);
    if (empty != NULL) {
      empty[0] = '\0';
    }
    return empty;
  }
  sb->data[sb->len] = '\0';
  return sb->data;
}

/* Checks whether a tag name should emit a word boundary space in extracted text. */
static bool is_block_tag(const char *tag) {
  static const char *const blocks[] = {
      "p",      "div",     "br",     "hr",     "li",     "ul",     "ol",
      "h1",     "h2",      "h3",     "h4",     "h5",     "h6",     "article",
      "section", "tr",     "td",     "th",     "blockquote", "pre", "header",
      "footer", "nav",     "main",   "aside",  "dt",     "dd",     "figcaption",
      "figure", "title",   "table",
  };
  for (size_t i = 0; i < sizeof(blocks) / sizeof(blocks[0]); i++) {
    if (strcasecmp(tag, blocks[i]) == 0) {
      return true;
    }
  }
  return false;
}

/* Checks whether a tag wraps non-content markup whose body must be skipped. */
static bool is_skip_tag(const char *tag) {
  return strcasecmp(tag, "script") == 0 || strcasecmp(tag, "style") == 0 ||
         strcasecmp(tag, "noscript") == 0 || strcasecmp(tag, "svg") == 0 ||
         strcasecmp(tag, "template") == 0 || strcasecmp(tag, "textarea") == 0;
}

/* Checks whether tag is an HTML5 void element that never has a closing tag. */
static bool is_void_html_tag(const char *tag) {
  static const char *const voids[] = {
      "area", "base", "br",    "col",   "embed",  "hr",    "img",
      "input", "link", "meta", "param", "source", "track", "wbr",
  };
  for (size_t i = 0; i < sizeof(voids) / sizeof(voids[0]); i++) {
    if (strcasecmp(tag, voids[i]) == 0) {
      return true;
    }
  }
  return false;
}

/*
 * Decodes an HTML entity starting at html[*pos] (which points at '&').
 * Writes decoded UTF-8 bytes to out (up to 4 bytes), sets *out_len, and
 * advances *pos past the entity (or emits literal '&' if invalid/unrecognized).
 */
static void decode_html_entity(const char *html,
                               size_t len,
                               size_t *pos,
                               char out[4],
                               size_t *out_len) {
  size_t start = *pos + 1;
  size_t end = start;
  while (end < len && end - start <= 12 && html[end] != ';' &&
         !is_ascii_space((unsigned char)html[end]) && html[end] != '<' && html[end] != '&') {
    end++;
  }

  if (end < len && html[end] == ';' && end > start) {
    size_t elen = end - start;
    char ent[16];
    memcpy(ent, html + start, elen);
    ent[elen] = '\0';

    if (ent[0] == '#') {
      uint32_t cp = 0;
      bool valid = false;
      if ((ent[1] == 'x' || ent[1] == 'X') && elen > 2) {
        valid = true;
        for (size_t i = 2; i < elen; i++) {
          unsigned char c = (unsigned char)ent[i];
          uint32_t d;
          if (c >= '0' && c <= '9') {
            d = (uint32_t)(c - '0');
          } else if (c >= 'a' && c <= 'f') {
            d = 10U + (uint32_t)(c - 'a');
          } else if (c >= 'A' && c <= 'F') {
            d = 10U + (uint32_t)(c - 'A');
          } else {
            valid = false;
            break;
          }
          cp = (cp << 4) | d;
          if (cp > 0x10FFFF) {
            valid = false;
            break;
          }
        }
      } else if (elen > 1) {
        valid = true;
        for (size_t i = 1; i < elen; i++) {
          unsigned char c = (unsigned char)ent[i];
          if (c < '0' || c > '9') {
            valid = false;
            break;
          }
          cp = cp * 10U + (uint32_t)(c - '0');
          if (cp > 0x10FFFF) {
            valid = false;
            break;
          }
        }
      }
      if (valid) {
        if (cp == 0xA0) {
          out[0] = ' ';
          *out_len = 1;
          *pos = end + 1;
          return;
        }
        size_t n = encode_utf8(cp, out);
        if (n > 0) {
          *out_len = n;
          *pos = end + 1;
          return;
        }
      }
    } else {
      static const struct {
        const char *name;
        const char *utf8;
      } named[] = {
          {"amp", "&"},
          {"lt", "<"},
          {"gt", ">"},
          {"quot", "\""},
          {"apos", "'"},
          {"nbsp", " "},
          {"ndash", "\xe2\x80\x93"},
          {"mdash", "\xe2\x80\x94"},
          {"lsquo", "'"},
          {"rsquo", "'"},
          {"ldquo", "\""},
          {"rdquo", "\""},
          {"hellip", "..."},
      };
      for (size_t i = 0; i < sizeof(named) / sizeof(named[0]); i++) {
        if (strcmp(ent, named[i].name) == 0) {
          size_t n = strlen(named[i].utf8);
          memcpy(out, named[i].utf8, n);
          *out_len = n;
          *pos = end + 1;
          return;
        }
      }
    }
  }

  out[0] = '&';
  *out_len = 1;
  (*pos)++;
}

/*
 * Scans the next attribute from an HTML opening-tag slice attrs[0..len),
 * advancing *pos and setting zero-copy slices for the attribute name and
 * optional value. Guarantees forward progress on malformed markup.
 */
static bool next_html_attr(const char *attrs,
                           size_t len,
                           size_t *pos,
                           const char **key_out,
                           size_t *key_len,
                           const char **val_out,
                           size_t *val_len) {
  while (*pos < len) {
    while (*pos < len && (is_ascii_space((unsigned char)attrs[*pos]) || attrs[*pos] == '/')) {
      (*pos)++;
    }
    if (*pos >= len) {
      return false;
    }

    size_t iter_start = *pos;
    size_t kstart = *pos;
    while (*pos < len && !is_ascii_space((unsigned char)attrs[*pos]) && attrs[*pos] != '=' &&
           attrs[*pos] != '>' && attrs[*pos] != '/') {
      (*pos)++;
    }
    size_t klen = *pos - kstart;

    while (*pos < len && is_ascii_space((unsigned char)attrs[*pos])) {
      (*pos)++;
    }

    const char *vptr = NULL;
    size_t vlen = 0;
    if (*pos < len && attrs[*pos] == '=') {
      (*pos)++;
      while (*pos < len && is_ascii_space((unsigned char)attrs[*pos])) {
        (*pos)++;
      }
      if (*pos < len && (attrs[*pos] == '"' || attrs[*pos] == '\'')) {
        char quote = attrs[(*pos)++];
        size_t vstart = *pos;
        while (*pos < len && attrs[*pos] != quote) {
          (*pos)++;
        }
        vptr = attrs + vstart;
        vlen = *pos - vstart;
        if (*pos < len && attrs[*pos] == quote) {
          (*pos)++;
        }
      } else {
        size_t vstart = *pos;
        while (*pos < len && !is_ascii_space((unsigned char)attrs[*pos]) && attrs[*pos] != '>') {
          (*pos)++;
        }
        vptr = attrs + vstart;
        vlen = *pos - vstart;
      }
    }

    /* Guarantee forward progress on stray '>' or other unparsed delimiter bytes. */
    if (*pos == iter_start) {
      (*pos)++;
    }

    if (klen > 0) {
      *key_out = attrs + kstart;
      *key_len = klen;
      *val_out = vptr;
      *val_len = vlen;
      return true;
    }
  }
  return false;
}

/* Inspects attributes inside a <meta ...> tag slice for robots noindex. */
static bool meta_is_robots_noindex(const char *attrs, size_t len) {
  const char *name_ptr = NULL;
  size_t name_len = 0;
  const char *content_ptr = NULL;
  size_t content_len = 0;
  size_t pos = 0;
  const char *kptr = NULL;
  const char *vptr = NULL;
  size_t klen = 0;
  size_t vlen = 0;

  while (next_html_attr(attrs, len, &pos, &kptr, &klen, &vptr, &vlen)) {
    if (klen == 4 && strncasecmp(kptr, "name", 4) == 0) {
      name_ptr = vptr;
      name_len = vlen;
    } else if (klen == 7 && strncasecmp(kptr, "content", 7) == 0) {
      content_ptr = vptr;
      content_len = vlen;
    }
  }

  return name_ptr != NULL && name_len == 6 && strncasecmp(name_ptr, "robots", 6) == 0 &&
         contains_icase(content_ptr, content_len, "noindex");
}

/* Checks whether an opening tag's attribute slice carries the boolean data-nosnippet attribute. */
static bool attrs_has_nosnippet(const char *attrs, size_t len) {
  size_t pos = 0;
  const char *kptr = NULL;
  const char *vptr = NULL;
  size_t klen = 0;
  size_t vlen = 0;

  while (next_html_attr(attrs, len, &pos, &kptr, &klen, &vptr, &vlen)) {
    if (klen == 14 && strncasecmp(kptr, "data-nosnippet", 14) == 0) {
      return true;
    }
  }
  return false;
}

/* Finds the closing '>' of an HTML tag, ignoring '>' inside quoted attribute values. */
static size_t find_tag_end(const char *html, size_t len, size_t pos) {
  char quote = 0;
  while (pos < len) {
    char c = html[pos];
    if (quote != 0) {
      if (c == quote) {
        quote = 0;
      }
    } else {
      if (c == '"' || c == '\'') {
        quote = c;
      } else if (c == '>') {
        return pos;
      }
    }
    pos++;
  }
  return len;
}

/* Checks whether c is an ASCII alphabetic character. */
static bool is_ascii_alpha(unsigned char c) {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

/* Checks whether '<' at pos actually starts an HTML tag, comment, or declaration. */
static bool is_tag_start(const char *html, size_t len, size_t pos) {
  if (pos + 1 >= len) {
    return false;
  }
  unsigned char next = (unsigned char)html[pos + 1];
  if (is_ascii_alpha(next) || next == '!' || next == '?') {
    return true;
  }
  if (next == '/' && pos + 2 < len && is_ascii_alpha((unsigned char)html[pos + 2])) {
    return true;
  }
  return false;
}

/* Checks whether tag is a metadata/head-only element that terminates an unclosed <title>. */
static bool is_head_tag(const char *tag) {
  return strcasecmp(tag, "meta") == 0 || strcasecmp(tag, "link") == 0 ||
         strcasecmp(tag, "base") == 0 || strcasecmp(tag, "style") == 0 ||
         strcasecmp(tag, "script") == 0 || strcasecmp(tag, "noscript") == 0;
}

#define SEARCH_NS_STACK_MAX 64
#define SEARCH_TAG_NAME_MAX 32

typedef struct {
  bool in_head;
  bool saw_main;
  int main_depth;
  int article_depth;
  int section_depth;
  int nav_depth;
  int footer_depth;
  int aside_depth;
  int banner_header_depth;
  size_t ns_depth;
  size_t ns_overflow;
} extract_scope_t;

/* Checks whether body and heading text at the current DOM position must be excluded. */
static bool scope_skips_body(const extract_scope_t *sc) {
  return sc->in_head || (sc->saw_main && sc->main_depth == 0) || sc->nav_depth > 0 ||
         sc->footer_depth > 0 || sc->aside_depth > 0 || sc->banner_header_depth > 0 ||
         sc->ns_depth > 0;
}

int search_extract_html(const char *html, size_t len, search_html_doc_t *out) {
  if (out == NULL) {
    return -1;
  }
  memset(out, 0, sizeof(*out));
  if (html == NULL && len > 0) {
    return -1;
  }

  strbuf_t title_sb = {0};
  strbuf_t h1_sb = {0};
  strbuf_t h2_sb = {0};
  strbuf_t body_sb = {0};

  extract_scope_t sc = {0};
  bool in_title = false;
  bool in_h1 = false;
  bool in_h2 = false;
  char skip_tag[16] = {0};
  char ns_stack[SEARCH_NS_STACK_MAX][SEARCH_TAG_NAME_MAX];

  size_t pos = 0;
  while (pos < len) {
    if (skip_tag[0] != '\0') {
      /* Scan raw-content elements (<script>, <style>, ...) until matching </tag> */
      if (html[pos] == '<' && pos + 2 < len && html[pos + 1] == '/') {
        size_t slen = strlen(skip_tag);
        if (pos + 2 + slen < len && strncasecmp(html + pos + 2, skip_tag, slen) == 0 &&
            (html[pos + 2 + slen] == '>' || html[pos + 2 + slen] == '/' ||
             is_ascii_space((unsigned char)html[pos + 2 + slen]))) {
          size_t end = find_tag_end(html, len, pos + 2 + slen);
          pos = (end < len) ? (end + 1) : len;
          skip_tag[0] = '\0';
          continue;
        }
      }
      pos++;
      continue;
    }

    if (html[pos] == '<' && is_tag_start(html, len, pos)) {
      /* Skip HTML comments <!-- ... --> */
      if (pos + 4 <= len && memcmp(html + pos, "<!--", 4) == 0) {
        size_t c = pos + 4;
        while (c + 3 <= len && memcmp(html + c, "-->", 3) != 0) {
          c++;
        }
        pos = (c + 3 <= len) ? (c + 3) : len;
        continue;
      }
      /* Skip <!DOCTYPE ...> or <?xml ...> declarations */
      if (pos + 1 < len && (html[pos + 1] == '!' || html[pos + 1] == '?')) {
        size_t end = find_tag_end(html, len, pos + 2);
        pos = (end < len) ? (end + 1) : len;
        continue;
      }

      size_t end = find_tag_end(html, len, pos + 1);
      size_t tag_start = pos + 1;
      bool closing = false;
      if (tag_start < end && html[tag_start] == '/') {
        closing = true;
        tag_start++;
      }

      size_t nstart = tag_start;
      while (nstart < end && is_ascii_space((unsigned char)html[nstart])) {
        nstart++;
      }
      size_t nend = nstart;
      while (nend < end && !is_ascii_space((unsigned char)html[nend]) && html[nend] != '/') {
        nend++;
      }

      char tag_name[SEARCH_TAG_NAME_MAX] = {0};
      size_t tlen = nend - nstart;
      if (tlen > 0 && tlen < sizeof(tag_name)) {
        memcpy(tag_name, html + nstart, tlen);
        tag_name[tlen] = '\0';
      }

      /*
       * In HTML5, non-void elements (<script>, <style>, <nav>, <footer>, ...)
       * never self-close on trailing '/' (e.g. <nav data-url=/blog/>); only
       * foreign <svg .../> self-closes among our stateful tags.
       */
      bool self_closing =
          (strcasecmp(tag_name, "svg") == 0 && end > pos + 1 && end < len && html[end - 1] == '/');

      if (tag_name[0] != '\0') {
        if (!closing) {
          bool is_block = is_block_tag(tag_name);

          /* Recover gracefully when </title>, </head>, </h1>, or </h2> was omitted. */
          if (in_title && (strcasecmp(tag_name, "body") == 0 || strcasecmp(tag_name, "head") == 0 ||
                           is_head_tag(tag_name) || is_block)) {
            in_title = false;
          }
          if (sc.in_head && (strcasecmp(tag_name, "body") == 0 ||
                             (is_block && strcasecmp(tag_name, "title") != 0))) {
            sc.in_head = false;
          }
          if ((in_h1 || in_h2) && is_block && strcasecmp(tag_name, "br") != 0) {
            in_h1 = false;
            in_h2 = false;
          }

          /* Implicit HTML5 closure for unclosed <p> and <li> inside data-nosnippet. */
          if (sc.ns_depth > 0 && sc.ns_overflow == 0) {
            const char *top = ns_stack[sc.ns_depth - 1];
            if ((is_block && strcasecmp(tag_name, "br") != 0 && strcasecmp(top, "p") == 0) ||
                (strcasecmp(tag_name, "li") == 0 && strcasecmp(top, "li") == 0)) {
              sc.ns_depth--;
            }
          }

          if (strcasecmp(tag_name, "meta") == 0 && nend < end) {
            if (meta_is_robots_noindex(html + nend, end - nend)) {
              out->noindex = true;
            }
          } else if (!self_closing && is_skip_tag(tag_name)) {
            size_t slen = strlen(tag_name);
            if (slen < sizeof(skip_tag)) {
              memcpy(skip_tag, tag_name, slen + 1);
            }
          } else if (!self_closing) {
            if (!is_void_html_tag(tag_name)) {
              if (sc.ns_depth > 0) {
                if (sc.ns_depth < SEARCH_NS_STACK_MAX) {
                  memcpy(ns_stack[sc.ns_depth++], tag_name, tlen + 1);
                } else {
                  sc.ns_overflow++;
                }
              } else if (nend < end && strcasecmp(tag_name, "html") != 0 &&
                         strcasecmp(tag_name, "head") != 0 && strcasecmp(tag_name, "body") != 0 &&
                         strcasecmp(tag_name, "title") != 0 &&
                         attrs_has_nosnippet(html + nend, end - nend)) {
                memcpy(ns_stack[0], tag_name, tlen + 1);
                sc.ns_depth = 1;
                sc.ns_overflow = 0;
              }
            }

            if (strcasecmp(tag_name, "head") == 0) {
              sc.in_head = true;
            } else if (strcasecmp(tag_name, "body") == 0) {
              sc.in_head = false;
              in_title = false;
            } else if (strcasecmp(tag_name, "title") == 0) {
              in_title = true;
            } else if (strcasecmp(tag_name, "main") == 0) {
              if (!sc.saw_main) {
                sc.saw_main = true;
                strbuf_clear(&body_sb);
                strbuf_clear(&h1_sb);
                strbuf_clear(&h2_sb);
                in_h1 = false;
                in_h2 = false;
              }
              sc.main_depth++;
              sc.nav_depth = 0;
              sc.footer_depth = 0;
              sc.aside_depth = 0;
              sc.banner_header_depth = 0;
            } else if (strcasecmp(tag_name, "article") == 0) {
              sc.article_depth++;
              if (sc.aside_depth == 0) {
                sc.nav_depth = 0;
                sc.footer_depth = 0;
                sc.banner_header_depth = 0;
              }
            } else if (strcasecmp(tag_name, "section") == 0) {
              sc.section_depth++;
            } else if (strcasecmp(tag_name, "nav") == 0) {
              sc.nav_depth++;
            } else if (strcasecmp(tag_name, "footer") == 0) {
              sc.footer_depth++;
            } else if (strcasecmp(tag_name, "aside") == 0) {
              sc.aside_depth++;
            } else if (strcasecmp(tag_name, "header") == 0) {
              if (sc.banner_header_depth > 0 ||
                  (sc.main_depth == 0 && sc.article_depth == 0 && sc.section_depth == 0)) {
                sc.banner_header_depth++;
              }
            } else if (strcasecmp(tag_name, "h1") == 0) {
              if (!scope_skips_body(&sc)) {
                in_h1 = true;
              }
            } else if (strcasecmp(tag_name, "h2") == 0) {
              if (!scope_skips_body(&sc)) {
                in_h2 = true;
              }
            }
          }
        } else {
          if (sc.ns_depth > 0 && strcasecmp(tag_name, "body") != 0 &&
              strcasecmp(tag_name, "html") != 0) {
            if (sc.ns_overflow > 0) {
              sc.ns_overflow--;
            } else {
              for (size_t k = sc.ns_depth; k > 0; k--) {
                if (strcasecmp(ns_stack[k - 1], tag_name) == 0) {
                  sc.ns_depth = k - 1;
                  break;
                }
              }
            }
          }

          if (strcasecmp(tag_name, "head") == 0) {
            sc.in_head = false;
            in_title = false;
          } else if (strcasecmp(tag_name, "body") == 0 || strcasecmp(tag_name, "html") == 0) {
            in_title = false;
            in_h1 = false;
            in_h2 = false;
            sc.in_head = false;
            sc.main_depth = 0;
            sc.article_depth = 0;
            sc.section_depth = 0;
            sc.nav_depth = 0;
            sc.footer_depth = 0;
            sc.aside_depth = 0;
            sc.banner_header_depth = 0;
            sc.ns_depth = 0;
            sc.ns_overflow = 0;
          } else if (strcasecmp(tag_name, "title") == 0) {
            in_title = false;
          } else if (strcasecmp(tag_name, "h1") == 0) {
            in_h1 = false;
          } else if (strcasecmp(tag_name, "h2") == 0) {
            in_h2 = false;
          } else if (strcasecmp(tag_name, "main") == 0 && sc.main_depth > 0) {
            sc.main_depth--;
            if (sc.main_depth == 0) {
              in_h1 = false;
              in_h2 = false;
            }
          } else if (strcasecmp(tag_name, "article") == 0 && sc.article_depth > 0) {
            sc.article_depth--;
          } else if (strcasecmp(tag_name, "section") == 0 && sc.section_depth > 0) {
            sc.section_depth--;
          } else if (strcasecmp(tag_name, "nav") == 0 && sc.nav_depth > 0) {
            sc.nav_depth--;
          } else if (strcasecmp(tag_name, "footer") == 0 && sc.footer_depth > 0) {
            sc.footer_depth--;
          } else if (strcasecmp(tag_name, "aside") == 0 && sc.aside_depth > 0) {
            sc.aside_depth--;
          } else if (strcasecmp(tag_name, "header") == 0 && sc.banner_header_depth > 0) {
            sc.banner_header_depth--;
          }
        }

        if (is_block_tag(tag_name)) {
          strbuf_mark_space(&body_sb);
          strbuf_mark_space(&title_sb);
          strbuf_mark_space(&h1_sb);
          strbuf_mark_space(&h2_sb);
        }
      }

      pos = (end < len) ? (end + 1) : len;
      continue;
    }

    char decoded[4];
    size_t dlen = 0;
    if (html[pos] == '&') {
      decode_html_entity(html, len, &pos, decoded, &dlen);
    } else {
      decoded[0] = html[pos++];
      dlen = 1;
    }

    bool ok = true;
    if (in_title) {
      ok = strbuf_append_text(&title_sb, decoded, dlen);
    } else if (!scope_skips_body(&sc)) {
      ok = strbuf_append_text(&body_sb, decoded, dlen);
      if (ok && in_h1) {
        ok = strbuf_append_text(&h1_sb, decoded, dlen);
      }
      if (ok && in_h2) {
        ok = strbuf_append_text(&h2_sb, decoded, dlen);
      }
    }
    if (!ok) {
      goto oom;
    }
  }

  out->title = strbuf_finish(&title_sb);
  out->h1 = strbuf_finish(&h1_sb);
  out->h2 = strbuf_finish(&h2_sb);
  out->body = strbuf_finish(&body_sb);
  if (out->title == NULL || out->h1 == NULL || out->h2 == NULL || out->body == NULL) {
    search_html_doc_free(out);
    return -1;
  }
  return 0;

oom:
  free(title_sb.data);
  free(h1_sb.data);
  free(h2_sb.data);
  free(body_sb.data);
  return -1;
}

void search_html_doc_free(search_html_doc_t *doc) {
  if (doc == NULL) {
    return;
  }
  free(doc->title);
  free(doc->h1);
  free(doc->h2);
  free(doc->body);
  memset(doc, 0, sizeof(*doc));
}

static bool ends_with_html_icase(const char *name) {
  size_t len = strlen(name);
  return len > 5 && strcasecmp(name + len - 5, ".html") == 0;
}

static void file_list_free(file_list_t *list) {
  for (size_t i = 0; i < list->count; i++) {
    free(list->items[i].rel_path);
    free(list->items[i].full_path);
  }
  free(list->items);
  memset(list, 0, sizeof(*list));
}

typedef struct {
  size_t skipped_large;
  size_t skipped_depth;
  bool discovery_capped;
} scan_stats_t;

static bool file_list_add(file_list_t *list,
                          const char *rel_path,
                          const char *full_path,
                          scan_stats_t *stats) {
  if (list->count >= SEARCH_MAX_DISCOVERED_FILES) {
    stats->discovery_capped = true;
    return true;
  }
  if (list->count == list->cap) {
    size_t new_cap = (list->cap == 0) ? 64 : list->cap * 2;
    if (new_cap > SEARCH_MAX_DISCOVERED_FILES) {
      new_cap = SEARCH_MAX_DISCOVERED_FILES;
    }
    discovered_file_t *grown = realloc(list->items, new_cap * sizeof(*grown));
    if (grown == NULL) {
      return false;
    }
    list->items = grown;
    list->cap = new_cap;
  }
  char *r = strdup(rel_path);
  char *f = strdup(full_path);
  if (r == NULL || f == NULL) {
    free(r);
    free(f);
    return false;
  }
  list->items[list->count].rel_path = r;
  list->items[list->count].full_path = f;
  list->count++;
  return true;
}

/* Recursively collects regular .html files under docroot, skipping dotfiles and symlinks. */
static bool scan_dir(const char *docroot_real,
                     const char *rel_prefix,
                     int depth,
                     file_list_t *list,
                     scan_stats_t *stats) {
  if (depth > SEARCH_MAX_DEPTH) {
    stats->skipped_depth++;
    return true;
  }
  if (list->count >= SEARCH_MAX_DISCOVERED_FILES) {
    stats->discovery_capped = true;
    return true;
  }

  char dir_path[PATH_MAX];
  int dn;
  if (rel_prefix[0] == '\0') {
    dn = snprintf(dir_path, sizeof(dir_path), "%s", docroot_real);
  } else {
    dn = snprintf(dir_path, sizeof(dir_path), "%s/%s", docroot_real, rel_prefix);
  }
  if (dn < 0 || (size_t)dn >= sizeof(dir_path)) {
    return true;
  }

  DIR *dp = opendir(dir_path);
  if (dp == NULL) {
    return (depth == 0) ? false : true;
  }

  struct dirent *ent;
  while ((ent = readdir(dp)) != NULL) {
    if (list->count >= SEARCH_MAX_DISCOVERED_FILES) {
      stats->discovery_capped = true;
      break;
    }
    const char *name = ent->d_name;
    /* Skip '.', '..', and any dotfile or dot-directory */
    if (name[0] == '.') {
      continue;
    }

    char child_rel[PATH_MAX];
    char child_full[PATH_MAX];
    int rn = (rel_prefix[0] == '\0')
                 ? snprintf(child_rel, sizeof(child_rel), "%s", name)
                 : snprintf(child_rel, sizeof(child_rel), "%s/%s", rel_prefix, name);
    int fn = snprintf(child_full, sizeof(child_full), "%s/%s", dir_path, name);
    if (rn < 0 || (size_t)rn >= sizeof(child_rel) || fn < 0 || (size_t)fn >= sizeof(child_full)) {
      continue;
    }

    struct stat st;
    if (lstat(child_full, &st) != 0) {
      continue;
    }
    if (S_ISLNK(st.st_mode)) {
      continue;
    }

    if (S_ISDIR(st.st_mode)) {
      if (!scan_dir(docroot_real, child_rel, depth + 1, list, stats)) {
        closedir(dp);
        return false;
      }
    } else if (S_ISREG(st.st_mode)) {
      if (depth == 0 && (strcasecmp(name, "404.html") == 0 || strcasecmp(name, "410.html") == 0)) {
        continue;
      }
      if (!ends_with_html_icase(name)) {
        continue;
      }
      if (st.st_size <= 0) {
        continue;
      }
      if ((size_t)st.st_size > SEARCH_MAX_FILE_BYTES) {
        stats->skipped_large++;
        continue;
      }
      if (!file_list_add(list, child_rel, child_full, stats)) {
        closedir(dp);
        return false;
      }
    }
  }

  closedir(dp);
  return true;
}

static int cmp_discovered_file(const void *a, const void *b) {
  const discovered_file_t *fa = (const discovered_file_t *)a;
  const discovered_file_t *fb = (const discovered_file_t *)b;
  return strcmp(fa->rel_path, fb->rel_path);
}

/*
 * Maps a relative file path (e.g. "posts/foo/index.html") to a percent-encoded
 * HTTP URL path ("/posts/foo/"), matching static index.html resolution case-sensitively.
 */
static char *rel_path_to_url(const char *rel_path) {
  size_t len = strlen(rel_path);
  size_t raw_len = len;

  if (strcmp(rel_path, "index.html") == 0) {
    return strdup("/");
  }

  const char *suffix = "/index.html";
  size_t slen = strlen(suffix);
  if (len > slen && strcmp(rel_path + len - slen, suffix) == 0) {
    raw_len = len - slen + 1; /* keep the '/' before index.html */
  }

  if (raw_len > (SIZE_MAX - 2) / 3) {
    return NULL;
  }
  size_t url_size = raw_len * 3 + 2;
  char *url = malloc(url_size);
  if (url == NULL) {
    return NULL;
  }

  size_t out = 0;
  url[out++] = '/';
  for (size_t i = 0; i < raw_len; i++) {
    unsigned char c = (unsigned char)rel_path[i];
    (void)http_append_encoded(url, url_size, &out, c, http_is_path_safe(c));
  }
  return url;
}

/*
 * Reads the next normalized token (length >= SEARCH_MIN_TERM_LEN) from
 * text[*pos..len), advancing *pos and writing NUL-terminated bytes to tok,
 * length to *out_len, and optional byte start offset to *out_start.
 */
static bool next_search_token(const char *text,
                              size_t len,
                              size_t *pos,
                              char tok[SEARCH_MAX_TERM_LEN + 1],
                              size_t *out_len,
                              size_t *out_start) {
  while (*pos < len) {
    size_t start = 0;
    size_t tlen = scan_normalized_token(text, len, pos, tok, SEARCH_MAX_TERM_LEN, &start);
    if (tlen >= SEARCH_MIN_TERM_LEN) {
      *out_len = tlen;
      if (out_start != NULL) {
        *out_start = start;
      }
      return true;
    }
  }
  return false;
}

static bool term_hash_init(term_hash_t *th, size_t cap) {
  th->slots = malloc(cap * sizeof(size_t));
  if (th->slots == NULL) {
    return false;
  }
  for (size_t i = 0; i < cap; i++) {
    th->slots[i] = SIZE_MAX;
  }
  th->cap = cap;
  th->count = 0;
  return true;
}

static bool term_hash_rehash(term_hash_t *th, const search_index_t *idx, size_t new_cap) {
  term_hash_t next;
  if (!term_hash_init(&next, new_cap)) {
    return false;
  }
  size_t mask = new_cap - 1;
  for (size_t i = 0; i < th->cap; i++) {
    size_t tid = th->slots[i];
    if (tid == SIZE_MAX) {
      continue;
    }
    const search_term_t *t = &idx->terms[tid];
    size_t slot = (size_t)mem_fnv1a_hash(t->term, t->term_len) & mask;
    while (next.slots[slot] != SIZE_MAX) {
      slot = (slot + 1) & mask;
    }
    next.slots[slot] = tid;
    next.count++;
  }
  free(th->slots);
  *th = next;
  return true;
}

/* Records a term occurrence for (doc_id, field_bit) in idx, merging into tail posting. */
static bool add_posting(search_index_t *idx,
                        term_hash_t *th,
                        const char *term,
                        size_t term_len,
                        uint32_t doc_id,
                        uint8_t field_bit) {
  if ((th->count + 1) * 10 >= th->cap * 7) {
    if (!term_hash_rehash(th, idx, th->cap * 2)) {
      return false;
    }
  }

  size_t mask = th->cap - 1;
  size_t slot = (size_t)mem_fnv1a_hash(term, term_len) & mask;
  size_t tid = SIZE_MAX;

  while (th->slots[slot] != SIZE_MAX) {
    size_t cand = th->slots[slot];
    if (idx->terms[cand].term_len == term_len &&
        memcmp(idx->terms[cand].term, term, term_len) == 0) {
      tid = cand;
      break;
    }
    slot = (slot + 1) & mask;
  }

  if (tid == SIZE_MAX) {
    if (idx->term_count == idx->term_cap) {
      size_t new_cap = (idx->term_cap == 0) ? 256 : idx->term_cap * 2;
      search_term_t *grown = realloc(idx->terms, new_cap * sizeof(*grown));
      if (grown == NULL) {
        return false;
      }
      idx->terms = grown;
      idx->term_cap = new_cap;
    }
    char *copy = malloc(term_len + 1);
    if (copy == NULL) {
      return false;
    }
    memcpy(copy, term, term_len + 1);
    tid = idx->term_count++;
    search_term_t *nt = &idx->terms[tid];
    memset(nt, 0, sizeof(*nt));
    nt->term = copy;
    nt->term_len = term_len;
    th->slots[slot] = tid;
    th->count++;
  }

  search_term_t *t = &idx->terms[tid];
  search_posting_t *tail = NULL;
  /* Because doc_id increases monotonically, merge with tail posting in O(1) */
  if (t->posting_count > 0 && t->postings[t->posting_count - 1].doc_id == doc_id) {
    tail = &t->postings[t->posting_count - 1];
  } else {
    if (t->posting_count == t->posting_cap) {
      size_t new_cap = (t->posting_cap == 0) ? 4 : t->posting_cap * 2;
      search_posting_t *grown = realloc(t->postings, new_cap * sizeof(*grown));
      if (grown == NULL) {
        return false;
      }
      t->postings = grown;
      t->posting_cap = new_cap;
    }
    tail = &t->postings[t->posting_count++];
    tail->doc_id = doc_id;
    tail->tf_body = 0;
    tail->fields = 0;
  }

  if (field_bit == FIELD_BODY) {
    if (tail->tf_body < UINT16_MAX) {
      tail->tf_body++;
    }
  } else {
    tail->fields |= field_bit;
  }
  return true;
}

/*
 * Tokenizes a UTF-8 field, adds postings with field_bit, and optionally
 * increments *token_counter by the number of tokens emitted.
 */
static bool index_field(search_index_t *idx,
                        term_hash_t *th,
                        uint32_t doc_id,
                        const char *text,
                        uint8_t field_bit,
                        double *token_counter) {
  if (text == NULL || text[0] == '\0') {
    return true;
  }

  size_t len = strlen(text);
  size_t pos = 0;
  char tok[SEARCH_MAX_TERM_LEN + 1];
  size_t tlen = 0;

  while (next_search_token(text, len, &pos, tok, &tlen, NULL)) {
    if (!add_posting(idx, th, tok, tlen, doc_id, field_bit)) {
      return false;
    }
    if (token_counter != NULL) {
      *token_counter += 1.0;
    }
  }

  return true;
}

static int cmp_term_alpha(const void *a, const void *b) {
  const search_term_t *ta = (const search_term_t *)a;
  const search_term_t *tb = (const search_term_t *)b;
  return strcmp(ta->term, tb->term);
}

search_index_t *search_build_index(const char *docroot_real) {
  if (docroot_real == NULL || docroot_real[0] == '\0') {
    return NULL;
  }

  struct timespec t_start, t_end;
  clock_gettime(CLOCK_MONOTONIC, &t_start);

  file_list_t files = {0};
  scan_stats_t stats = {0};
  if (!scan_dir(docroot_real, "", 0, &files, &stats)) {
    file_list_free(&files);
    return NULL;
  }
  if (files.count > 1) {
    qsort(files.items, files.count, sizeof(files.items[0]), cmp_discovered_file);
  }

  search_index_t *idx = calloc(1, sizeof(*idx));
  if (idx == NULL) {
    file_list_free(&files);
    return NULL;
  }

  term_hash_t th = {0};
  if (!term_hash_init(&th, 1024)) {
    free(idx);
    file_list_free(&files);
    return NULL;
  }

  double total_tokens = 0.0;
  size_t total_text_bytes = 0;
  size_t skipped_noindex = 0;
  size_t ram_skipped = 0;
  bool docs_capped = false;

  for (size_t i = 0; i < files.count; i++) {
    size_t raw_len = 0;
    char *raw = fs_read_file(files.items[i].full_path, SEARCH_MAX_FILE_BYTES, false, NULL, &raw_len);
    if (raw == NULL) {
      continue;
    }

    search_html_doc_t parsed;
    if (search_extract_html(raw, raw_len, &parsed) != 0) {
      free(raw);
      free(th.slots);
      search_free(idx);
      file_list_free(&files);
      return NULL;
    }
    free(raw);

    if (parsed.noindex) {
      skipped_noindex++;
      search_html_doc_free(&parsed);
      continue;
    }

    if (idx->doc_count >= SEARCH_MAX_DOCS) {
      docs_capped = true;
      search_html_doc_free(&parsed);
      break;
    }

    size_t doc_text_bytes = strlen(parsed.body) + strlen(parsed.title);
    if (total_text_bytes > SEARCH_MAX_TOTAL_TEXT_BYTES ||
        doc_text_bytes > SEARCH_MAX_TOTAL_TEXT_BYTES - total_text_bytes) {
      ram_skipped++;
      search_html_doc_free(&parsed);
      continue;
    }
    total_text_bytes += doc_text_bytes;

    if (idx->doc_count == idx->doc_cap) {
      size_t new_cap = (idx->doc_cap == 0) ? 32 : idx->doc_cap * 2;
      search_doc_t *grown = realloc(idx->docs, new_cap * sizeof(*grown));
      if (grown == NULL) {
        search_html_doc_free(&parsed);
        free(th.slots);
        search_free(idx);
        file_list_free(&files);
        return NULL;
      }
      idx->docs = grown;
      idx->doc_cap = new_cap;
    }

    char *url = rel_path_to_url(files.items[i].rel_path);
    const char *title_src = (parsed.title[0] != '\0')
                                ? parsed.title
                                : (parsed.h1[0] != '\0' ? parsed.h1 : url);
    char *doc_title = (title_src != NULL) ? strdup(title_src) : NULL;
    char *doc_body = parsed.body;
    parsed.body = NULL; /* transfer ownership */

    if (url == NULL || doc_title == NULL || doc_body == NULL) {
      free(url);
      free(doc_title);
      free(doc_body);
      search_html_doc_free(&parsed);
      free(th.slots);
      search_free(idx);
      file_list_free(&files);
      return NULL;
    }

    uint32_t doc_id = (uint32_t)idx->doc_count++;
    search_doc_t *doc = &idx->docs[doc_id];
    memset(doc, 0, sizeof(*doc));
    doc->url = url;
    doc->title = doc_title;
    doc->body = doc_body;
    doc->body_len = strlen(doc_body);

    double doc_tokens = 0.0;
    bool ok = index_field(idx, &th, doc_id, parsed.title, FIELD_TITLE, NULL) &&
              index_field(idx, &th, doc_id, parsed.h1, FIELD_H1, NULL) &&
              index_field(idx, &th, doc_id, parsed.h2, FIELD_H2, NULL) &&
              index_field(idx, &th, doc_id, doc->body, FIELD_BODY, &doc_tokens);

    search_html_doc_free(&parsed);

    if (!ok) {
      free(th.slots);
      search_free(idx);
      file_list_free(&files);
      return NULL;
    }

    if (doc_tokens < 1.0) {
      doc_tokens = 1.0;
    }
    doc->token_count = doc_tokens;
    total_tokens += doc_tokens;
  }

  free(th.slots);
  file_list_free(&files);

  if (stats.discovery_capped) {
    fprintf(stderr,
            "Warning: search discovery reached %d files limit; some HTML files were not scanned\n",
            SEARCH_MAX_DISCOVERED_FILES);
  }
  if (docs_capped) {
    fprintf(stderr,
            "Warning: search index reached %d document limit; remaining pages were skipped\n",
            SEARCH_MAX_DOCS);
  }
  if (stats.skipped_large > 0) {
    fprintf(stderr,
            "Warning: search skipped %zu HTML file(s) exceeding %d bytes\n",
            stats.skipped_large,
            SEARCH_MAX_FILE_BYTES);
  }
  if (stats.skipped_depth > 0) {
    fprintf(stderr,
            "Warning: search skipped %zu directory subtree(s) deeper than %d levels\n",
            stats.skipped_depth,
            SEARCH_MAX_DEPTH);
  }
  if (ram_skipped > 0) {
    fprintf(stderr,
            "Warning: search skipped %zu page(s) exceeding %d MiB extracted text budget\n",
            ram_skipped,
            SEARCH_MAX_TOTAL_TEXT_BYTES / (1024 * 1024));
  }

  if (idx->doc_count > 0) {
    idx->avg_doc_len = total_tokens / (double)idx->doc_count;
  } else {
    idx->avg_doc_len = 1.0;
  }

  if (idx->term_count > 1) {
    qsort(idx->terms, idx->term_count, sizeof(idx->terms[0]), cmp_term_alpha);
  }

  clock_gettime(CLOCK_MONOTONIC, &t_end);
  double build_ms = (double)(t_end.tv_sec - t_start.tv_sec) * 1000.0 +
                    (double)(t_end.tv_nsec - t_start.tv_nsec) / 1000000.0;
  if (build_ms < 0.0) {
    build_ms = 0.0;
  }

  size_t text_bytes = 0;
  for (size_t i = 0; i < idx->doc_count; i++) {
    text_bytes += strlen(idx->docs[i].url) + strlen(idx->docs[i].title) + idx->docs[i].body_len;
  }
  size_t posting_count = 0;
  size_t term_bytes = 0;
  size_t posting_alloc_bytes = 0;
  for (size_t i = 0; i < idx->term_count; i++) {
    posting_count += idx->terms[i].posting_count;
    term_bytes += idx->terms[i].term_len + 1;
    posting_alloc_bytes += idx->terms[i].posting_cap * sizeof(search_posting_t);
  }

  idx->stats.doc_count = idx->doc_count;
  idx->stats.term_count = idx->term_count;
  idx->stats.posting_count = posting_count;
  idx->stats.text_bytes = text_bytes;
  idx->stats.estimated_bytes = sizeof(*idx) + idx->doc_cap * sizeof(search_doc_t) + text_bytes +
                               idx->doc_count * 3 + idx->term_cap * sizeof(search_term_t) +
                               term_bytes + posting_alloc_bytes;
  idx->stats.skipped_noindex = skipped_noindex;
  idx->stats.skipped_large = stats.skipped_large;
  idx->stats.skipped_depth = stats.skipped_depth;
  idx->stats.skipped_ram = ram_skipped;
  idx->stats.docs_capped = docs_capped;
  idx->stats.discovery_capped = stats.discovery_capped;
  idx->stats.build_ms = build_ms;

  return idx;
}

void search_free(search_index_t *idx) {
  if (idx == NULL) {
    return;
  }
  for (size_t i = 0; i < idx->doc_count; i++) {
    free(idx->docs[i].url);
    free(idx->docs[i].title);
    free(idx->docs[i].body);
  }
  free(idx->docs);

  for (size_t i = 0; i < idx->term_count; i++) {
    free(idx->terms[i].term);
    free(idx->terms[i].postings);
  }
  free(idx->terms);
  free(idx);
}

size_t search_doc_count(const search_index_t *idx) {
  return (idx != NULL) ? idx->doc_count : 0;
}

size_t search_term_count(const search_index_t *idx) {
  return (idx != NULL) ? idx->term_count : 0;
}

void search_get_stats(const search_index_t *idx, search_stats_t *out) {
  if (out == NULL) {
    return;
  }
  if (idx == NULL) {
    memset(out, 0, sizeof(*out));
    return;
  }
  *out = idx->stats;
}

/* Extracts up to SEARCH_MAX_QUERY_TERMS unique normalized tokens from query. */
static size_t parse_query_terms(const char *query,
                                char terms[SEARCH_MAX_QUERY_TERMS][SEARCH_MAX_TERM_LEN + 1],
                                size_t term_lens[SEARCH_MAX_QUERY_TERMS]) {
  size_t qlen = strlen(query);
  if (qlen > SEARCH_MAX_QUERY_BYTES) {
    qlen = SEARCH_MAX_QUERY_BYTES;
  }

  size_t count = 0;
  size_t pos = 0;
  char tok[SEARCH_MAX_TERM_LEN + 1];
  size_t tlen = 0;

  while (count < SEARCH_MAX_QUERY_TERMS &&
         next_search_token(query, qlen, &pos, tok, &tlen, NULL)) {
    bool dup = false;
    for (size_t i = 0; i < count; i++) {
      if (term_lens[i] == tlen && memcmp(terms[i], tok, tlen) == 0) {
        dup = true;
        break;
      }
    }
    if (!dup) {
      memcpy(terms[count], tok, tlen + 1);
      term_lens[count] = tlen;
      count++;
    }
  }

  return count;
}

/* Binary searches sorted idx->terms for the first term >= key. */
static size_t lower_bound_term(const search_index_t *idx, const char *key) {
  size_t lo = 0;
  size_t hi = idx->term_count;
  while (lo < hi) {
    size_t mid = lo + (hi - lo) / 2;
    if (strcmp(idx->terms[mid].term, key) < 0) {
      lo = mid + 1;
    } else {
      hi = mid;
    }
  }
  return lo;
}

typedef struct {
  uint32_t doc_id;
  double score;
  double step_best;
  uint8_t step_seen;
} score_cand_t;

static int cmp_cand_desc(const void *a, const void *b) {
  const score_cand_t *ca = (const score_cand_t *)a;
  const score_cand_t *cb = (const score_cand_t *)b;
  if (cb->score > ca->score) {
    return 1;
  }
  if (cb->score < ca->score) {
    return -1;
  }
  if (ca->doc_id < cb->doc_id) {
    return -1;
  }
  return (ca->doc_id > cb->doc_id) ? 1 : 0;
}

/* Builds a clean UTF-8 snippet (~160 bytes) from doc->body centered on the first matching term. */
static void build_snippet(const search_doc_t *doc,
                          const char qterms[SEARCH_MAX_QUERY_TERMS][SEARCH_MAX_TERM_LEN + 1],
                          const size_t qlens[SEARCH_MAX_QUERY_TERMS],
                          size_t qcount,
                          char out[SEARCH_SNIPPET_MAX_CHARS + 16]) {
  if (doc->body_len == 0) {
    out[0] = '\0';
    return;
  }

  /* Locate the byte offset of the first word in body matching any query prefix */
  size_t match_offset = 0;
  bool found = false;
  size_t pos = 0;
  size_t word_start = 0;
  char tok[SEARCH_MAX_TERM_LEN + 1];
  size_t tlen = 0;

  while (!found && next_search_token(doc->body, doc->body_len, &pos, tok, &tlen, &word_start)) {
    for (size_t q = 0; q < qcount; q++) {
      bool prefix_ok =
          (qlens[q] >= SEARCH_MIN_PREFIX_LEN) ? (tlen >= qlens[q]) : (tlen == qlens[q]);
      if (prefix_ok && memcmp(tok, qterms[q], qlens[q]) == 0) {
        match_offset = word_start;
        found = true;
        break;
      }
    }
  }

  size_t start = (found && match_offset > 50) ? (match_offset - 50) : 0;
  /* Never split inside a multi-byte UTF-8 sequence */
  while (start < doc->body_len && ((unsigned char)doc->body[start] & 0xC0) == 0x80) {
    start++;
  }
  if (start > 0) {
    size_t snap = start;
    size_t limit = (start + 24 < doc->body_len) ? (start + 24) : doc->body_len;
    while (snap < limit && doc->body[snap] != ' ') {
      snap++;
    }
    if (snap < limit && doc->body[snap] == ' ') {
      start = snap + 1;
    }
  }

  size_t max_window = SEARCH_SNIPPET_MAX_CHARS - 8;
  size_t end = (start + max_window < doc->body_len) ? (start + max_window) : doc->body_len;
  while (end > start && ((unsigned char)doc->body[end] & 0xC0) == 0x80) {
    end--;
  }
  if (end < doc->body_len) {
    size_t snap = end;
    size_t min_snap = (end > start + 30) ? (end - 30) : start;
    while (snap > min_snap && doc->body[snap] != ' ') {
      snap--;
    }
    if (snap > min_snap && doc->body[snap] == ' ') {
      end = snap;
    }
  }

  size_t out_pos = 0;
  if (start > 0) {
    memcpy(out + out_pos, "...", 3);
    out_pos += 3;
  }
  if (end > start) {
    memcpy(out + out_pos, doc->body + start, end - start);
    out_pos += (end - start);
  }
  if (end < doc->body_len) {
    memcpy(out + out_pos, "...", 3);
    out_pos += 3;
  }
  out[out_pos] = '\0';
}

int search_query(const search_index_t *idx,
                 const char *query,
                 size_t limit,
                 search_results_t *out) {
  if (out == NULL) {
    return -1;
  }
  memset(out, 0, sizeof(*out));
  if (idx == NULL || idx->doc_count == 0 || query == NULL) {
    return 0;
  }
  if (idx->doc_count > SEARCH_MAX_DOCS) {
    return -1;
  }

  if (limit == 0) {
    limit = SEARCH_DEFAULT_LIMIT;
  } else if (limit > SEARCH_MAX_LIMIT) {
    limit = SEARCH_MAX_LIMIT;
  }

  char qterms[SEARCH_MAX_QUERY_TERMS][SEARCH_MAX_TERM_LEN + 1];
  size_t qlens[SEARCH_MAX_QUERY_TERMS];
  size_t qcount = parse_query_terms(query, qterms, qlens);
  if (qcount == 0) {
    return 0;
  }

  /*
   * Pre-scan matching term ranges and posting fanout before allocating so any
   * 0-hit term exits immediately and AND intersection starts with the rarest term.
   */
  size_t start_ti[SEARCH_MAX_QUERY_TERMS];
  size_t exp_count[SEARCH_MAX_QUERY_TERMS];
  size_t fanout[SEARCH_MAX_QUERY_TERMS];
  size_t order[SEARCH_MAX_QUERY_TERMS];

  for (size_t q = 0; q < qcount; q++) {
    size_t ti = lower_bound_term(idx, qterms[q]);
    bool allow_prefix = (qlens[q] >= SEARCH_MIN_PREFIX_LEN);
    size_t expansions = 0;
    size_t term_fanout = 0;

    start_ti[q] = ti;
    while (ti < idx->term_count &&
           idx->terms[ti].term_len >= qlens[q] &&
           memcmp(idx->terms[ti].term, qterms[q], qlens[q]) == 0) {
      const search_term_t *t = &idx->terms[ti];
      if (!allow_prefix && t->term_len != qlens[q]) {
        break;
      }
      if (allow_prefix && expansions >= SEARCH_MAX_PREFIX_EXPANSIONS) {
        break;
      }
      expansions++;
      term_fanout += t->posting_count;
      if (!allow_prefix) {
        break;
      }
      ti++;
    }

    if (expansions == 0 || term_fanout == 0) {
      return 0;
    }
    exp_count[q] = expansions;
    fanout[q] = term_fanout;
    order[q] = q;
  }

  for (size_t i = 1; i < qcount; i++) {
    size_t key = order[i];
    size_t j = i;
    while (j > 0 && fanout[order[j - 1]] > fanout[key]) {
      order[j] = order[j - 1];
      j--;
    }
    order[j] = key;
  }

  size_t max_cands = (fanout[order[0]] < idx->doc_count) ? fanout[order[0]] : idx->doc_count;
  score_cand_t *cands = malloc(max_cands * sizeof(*cands));
  if (cands == NULL) {
    return -1;
  }

  /* Maps doc_id -> 1-based index in cands[] (0 means not an active candidate). */
  uint16_t slot_plus_one[SEARCH_MAX_DOCS] = {0};
  size_t cand_count = 0;

  const double k1 = 1.2;
  const double b = 0.4;
  const double n_docs = (double)idx->doc_count;

  for (size_t step = 0; step < qcount; step++) {
    size_t q = order[step];
    uint8_t tag = (uint8_t)step;
    size_t ti_start = start_ti[q];
    size_t ti_end = ti_start + exp_count[q];

    for (size_t ti = ti_start; ti < ti_end; ti++) {
      const search_term_t *t = &idx->terms[ti];
      double df = (double)t->posting_count;
      double idf = log(1.0 + (n_docs - df + 0.5) / (df + 0.5));
      double prefix_mult = (t->term_len == qlens[q]) ? 1.25 : 1.0;

      for (size_t p = 0; p < t->posting_count; p++) {
        uint32_t doc_id = t->postings[p].doc_id;
        uint16_t slot = slot_plus_one[doc_id];
        if (step > 0 && slot == 0) {
          continue;
        }

        double dl = idx->docs[doc_id].token_count;
        double tf_body = (double)t->postings[p].tf_body;
        uint8_t fields = t->postings[p].fields;

        double contrib = 0.0;
        if (tf_body > 0.0) {
          contrib += (tf_body * (k1 + 1.0)) / (tf_body + k1 * (1.0 - b + b * (dl / idx->avg_doc_len)));
        }
        if ((fields & FIELD_TITLE) != 0) {
          contrib += BOOST_TITLE;
        }
        if ((fields & FIELD_H1) != 0) {
          contrib += BOOST_H1;
        }
        if ((fields & FIELD_H2) != 0) {
          contrib += BOOST_H2;
        }

        double term_score = idf * prefix_mult * contrib;
        if (step == 0) {
          if (slot == 0) {
            cands[cand_count].doc_id = doc_id;
            cands[cand_count].score = term_score;
            cands[cand_count].step_best = 0.0;
            cands[cand_count].step_seen = 0;
            slot_plus_one[doc_id] = (uint16_t)(cand_count + 1);
            cand_count++;
          } else if (term_score > cands[slot - 1].score) {
            cands[slot - 1].score = term_score;
          }
        } else {
          score_cand_t *c = &cands[slot - 1];
          if (c->step_seen != tag) {
            c->step_seen = tag;
            c->step_best = term_score;
          } else if (term_score > c->step_best) {
            c->step_best = term_score;
          }
        }
      }
    }

    if (step > 0) {
      size_t kept = 0;
      for (size_t i = 0; i < cand_count; i++) {
        uint32_t doc_id = cands[i].doc_id;
        if (cands[i].step_seen == tag) {
          cands[i].score += cands[i].step_best;
          if (kept != i) {
            cands[kept] = cands[i];
          }
          slot_plus_one[doc_id] = (uint16_t)(kept + 1);
          kept++;
        } else {
          slot_plus_one[doc_id] = 0;
        }
      }
      cand_count = kept;
      if (cand_count == 0) {
        free(cands);
        return 0;
      }
    }
  }

  out->total = cand_count;
  if (cand_count == 0) {
    free(cands);
    return 0;
  }

  qsort(cands, cand_count, sizeof(cands[0]), cmp_cand_desc);

  size_t ret_count = (cand_count < limit) ? cand_count : limit;
  out->hits = calloc(ret_count, sizeof(search_hit_t));
  if (out->hits == NULL) {
    free(cands);
    out->total = 0;
    return -1;
  }
  out->count = ret_count;

  for (size_t i = 0; i < ret_count; i++) {
    const search_doc_t *doc = &idx->docs[cands[i].doc_id];
    out->hits[i].url = doc->url;
    out->hits[i].title = doc->title;
    out->hits[i].score = cands[i].score;
    build_snippet(doc, qterms, qlens, qcount, out->hits[i].snippet);
  }

  free(cands);
  return 0;
}

void search_results_free(search_results_t *res) {
  if (res == NULL) {
    return;
  }
  free(res->hits);
  res->hits = NULL;
  res->count = 0;
  res->total = 0;
}
