/**
 * Bzot - Built with Zero Overhead & Tracking
 * tests/fuzz.c: libFuzzer harness exercising bzot's untrusted-input parsers
 *               (HTTP requests, _redirects rules, bzot.conf, and HTML extraction)
 *               under AddressSanitizer and UndefinedBehaviorSanitizer.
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
#include "lib/config.h"
#include "lib/http.h"
#include "lib/redirects.h"
#include "lib/search.h"

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* Aborts immediately if a generated Location header ever contains CR or LF. */
static void assert_no_crlf(const char *s) {
  if (s == NULL) {
    return;
  }
  for (const unsigned char *p = (const unsigned char *)s; *p != '\0'; p++) {
    if (*p == '\r' || *p == '\n') {
      abort();
    }
  }
}

/*
 * libFuzzer entry point: uses the first input byte to select one of bzot's
 * four parsers and feeds the remaining bytes to it, checking memory safety
 * (ASan/UBSan) and header-injection invariants on redirect locations.
 */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 2) {
    return 0;
  }

  uint8_t mode = data[0] & 3u;
  const char *payload = (const char *)(data + 1);
  size_t payload_len = size - 1;

  switch (mode) {
    case 0: {
      /* Fuzz HTTP/1.x request parsing, host normalization, and redirect builders */
      size_t copy_len = (payload_len > 8192) ? 8192 : payload_len;
      char buf[8193];
      memcpy(buf, payload, copy_len);
      buf[copy_len] = '\0';

      http_request_t req;
      if (http_parse_request(buf, &req) == 0) {
        char host[HTTP_MAX_HOST_NAME + 1];
        (void)http_normalize_host(req.host, host, sizeof(host), true);

        char loc[HTTP_MAX_LOCATION];
        if (http_build_location(req.path, req.query, loc, sizeof(loc)) == 0) {
          assert_no_crlf(loc);
        }
        if (http_build_domain_redirect(
                "https://example.com", req.path, req.query, loc, sizeof(loc)) == 0) {
          assert_no_crlf(loc);
        }
      }
      break;
    }
    case 1: {
      /* Fuzz _redirects parser and rule matcher */
      redirect_table_t *tbl = redirects_parse(payload, payload_len, "fuzz.redirects");
      if (tbl != NULL) {
        redirect_match_t match;
        if (redirects_match(tbl, "/fuzz/path", "a=1&b=2", &match) == 1) {
          assert_no_crlf(match.location);
        }
        redirects_free(tbl);
      }
      break;
    }
    case 2: {
      /* Fuzz bzot.conf INI parser and config application */
      config_doc_t *doc = config_parse(payload, payload_len, "/tmp", "fuzz.conf");
      if (doc != NULL) {
        bzot_config_t cfg = BZOT_DEFAULT_CONFIG;
        bool realm_set = false;
        config_apply(doc, &cfg, &realm_set);
        config_free(doc);
      }
      break;
    }
    default: {
      /* Fuzz HTML text extractor used by the search indexer */
      search_html_doc_t doc;
      memset(&doc, 0, sizeof(doc));
      if (search_extract_html(payload, payload_len, &doc) == 0) {
        search_html_doc_free(&doc);
      }
      break;
    }
  }

  return 0;
}
