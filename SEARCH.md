# Full-Text Search in `bzot`

`bzot` includes an optional, zero-dependency, in-memory full-text search engine tailored for static HTML sites and blogs. It builds an inverted index from your `.html` files at startup and answers `/search?q=...` queries directly from RAM without shipping a client-side index or running a separate search service.

- [Full-Text Search in `bzot`](#full-text-search-in-bzot)
  - [Why Server-Side In-Memory Search](#why-server-side-in-memory-search)
  - [Enabling Search and Operations](#enabling-search-and-operations)
    - [CLI and `bzot.conf`](#cli-and-bzotconf)
    - [Dry-Run Inspection (`-I` and `-t`)](#dry-run-inspection--i-and--t)
    - [Hot-Reloading (`SIGHUP`)](#hot-reloading-sighup)
  - [HTTP JSON Endpoint (`/search`) and Frontend Integration](#http-json-endpoint-search-and-frontend-integration)
    - [Vanilla JavaScript Search Box Example](#vanilla-javascript-search-box-example)
  - [Shaping What Gets Indexed (HTML Authoring Guide)](#shaping-what-gets-indexed-html-authoring-guide)
    - [1. Automatic `<main>` Content Scoping](#1-automatic-main-content-scoping)
    - [2. Automatic Site-Chrome Exclusion](#2-automatic-site-chrome-exclusion)
    - [3. Surgical Subtree Exclusion (`data-nosnippet`)](#3-surgical-subtree-exclusion-data-nosnippet)
    - [4. Whole-Page Exclusion (`noindex`) and Privacy Caveats](#4-whole-page-exclusion-noindex-and-privacy-caveats)
    - [5. Title Fallback, URL Mapping, and Malformed HTML Recovery](#5-title-fallback-url-mapping-and-malformed-html-recovery)
  - [Indexing, Tokenization, and Ranking Algorithm](#indexing-tokenization-and-ranking-algorithm)
    - [Tokenization and Normalization](#tokenization-and-normalization)
    - [Inverted Index and AND Query Execution](#inverted-index-and-and-query-execution)
    - [Additive Field-Boosted BM25 Formula](#additive-field-boosted-bm25-formula)
    - [Snippet Generation](#snippet-generation)
  - [Resource Caps, Tradeoffs, and Limitations](#resource-caps-tradeoffs-and-limitations)

## Why Server-Side In-Memory Search

- **Zero client-side payload**: Visitors do not download a multi-megabyte JSON index or JavaScript search library just to run a query.
- **Zero lock contention via Copy-on-Write**: When `-S` (`search = true`) is enabled, the parent `bzot` process builds the index once after dropping privileges (`-u`) and before entering its `accept()`/`fork()` loop. Forked workers only read the index, so the OS shares its physical memory pages across workers with zero per-request disk I/O.
- **Privacy by default**: `bzot` never logs URL query strings (`?q=...`) in access logs (`-L`), so visitor search terms are never written to disk.

## Enabling Search and Operations

### CLI and `bzot.conf`

Search is opt-in and disabled by default (`/search` returns `404 Not Found` unless enabled):

```sh
# Single-site CLI (default /search endpoint)
./bzot -p 8081 -d /path/to/site -S

# Single-site CLI with custom JSON endpoint path
./bzot -p 8081 -d /path/to/site -S -e /api/search
```

In `bzot.conf`, set `search = true` (and optional `search_path`) inside `[server]` (single-site mode) or inside each `[site <host>]` block that should expose search:

```ini
[server]
bind   = 0.0.0.0
port   = 443
user   = www-data

[site blog.example.com]
docroot     = /var/www/blog
search      = true
search_path = /api/search
```

Moving the JSON endpoint with `-e` / `search_path` is especially useful when your site already has a human-facing search page at `<docroot>/search/index.html`: `/search/` (and the `/search` -> `/search/` directory redirect) continues to serve your HTML search page while the JS box fetches JSON from `/api/search` with zero route shadowing.

`search_path` (and `-e <path>`) requires `-S` / `search = true` and must start with `/`, be `2..128` bytes long, not end with `/`, contain no empty `//`, `.`, or `..` segments, and use only unreserved URL path characters (`[A-Za-z0-9._~-]`).

### Dry-Run Inspection (`-I` and `-t`)

You can inspect how `bzot` crawls a document root, check RAM usage, and test queries offline without opening a listening socket or needing TLS/auth/root privileges:

```sh
# Print indexing stats only
./bzot -d /path/to/site -I

# Index and run a test query
./bzot -d /path/to/site -I -t "server"

# Test a virtual-host search URL from bzot.conf
./bzot -f /etc/bzot/bzot.conf -I -t "https://blog.example.com/search?q=server"
```

Example output:

```text
Search index inspection for /path/to/site:
  Documents indexed : 42
  Distinct terms    : 1850
  Total postings    : 6420
  Extracted text    : 128.4 KiB (131482 bytes)
  Estimated index   : 264.9 KiB (271258 bytes)
  Build time        : 4.35 ms
  Skipped           : 3 noindex, 0 >2MiB, 0 depth, 0 ram-cap
Query: "server" (2 total matches, showing 2):
  1. [7.1240] /posts/c-server/ - Writing a C HTTP Server
     ...a minimal zero-dependency HTTP server written in C...
```

Fields reported by `-I`:
- `Documents indexed`: Regular `.html` files actually indexed (after `noindex` and cap filtering).
- `Distinct terms`: Vocabulary size (unique normalized tokens across all indexed fields).
- `Total postings`: Total `(term, document)` pairs stored in the inverted index.
- `Extracted text`: Sum of URL, title, and extracted body bytes kept in memory for results and snippets.
- `Estimated index`: Approximate total heap footprint of documents, term strings, and posting arrays.
- `Skipped`: Breakdown of excluded or capped pages (`noindex`, `>2MiB`, directory `depth > 32`, `ram-cap`).

### Hot-Reloading (`SIGHUP`)

After deploying new or updated HTML files, send `SIGHUP` to rebuild the index in memory without restarting `bzot` or dropping connections:

```sh
# When running under systemd (recommended)
sudo systemctl reload bzot

# Or send SIGHUP directly when running bzot manually
kill -HUP $(pidof bzot)
```

`SIGHUP` sets an async-signal-safe flag in the parent process. Between `poll()`/`accept()` cycles, the parent rebuilds the index (independently per static `[site]` in virtual-host mode) and swaps it atomically for subsequent forked workers. If the rebuild fails (for example, if `<docroot>` is temporarily unreadable), `bzot` logs an error to `stderr` and keeps serving the previous index.

## HTTP JSON Endpoint (`/search`) and Frontend Integration

Query the configured search endpoint (default `/search`, customizable via `-e <path>` or `search_path`) with `GET` or `HEAD`:

```text
GET /search?q=<query>&limit=<n>
```

- `q`: Search query string (UTF-8, up to `200` bytes; longer values are truncated safely at a UTF-8 boundary). Empty or sub-2-character queries return `200 OK` with `"total":0,"results":[]`.
- `limit`: Optional maximum results to return (defaults to `10`, clamped to `1..50`; invalid numbers fall back to `10`).

Example response (`Content-Type: application/json; charset=utf-8`):

```json
{
  "query": "http server",
  "total": 2,
  "results": [
    {
      "url": "/posts/c-server/",
      "title": "Writing a C HTTP Server",
      "snippet": "...a minimal zero-dependency HTTP server written in C...",
      "score": 8.4215
    }
  ]
}
```

Endpoint behavior:
- **Status codes**: `200 OK` on valid queries, `400 Bad Request` on malformed percent-escapes or `%00` null bytes in `q` or `limit`, `401 Unauthorized` when Basic Auth (`-A`) is enabled without valid credentials, `404 Not Found` when `-S` is disabled, and `405 Method Not Allowed` for non-`GET`/`HEAD` requests.
- **Caching**: Emits `Cache-Control: private, no-store` when Basic Auth (`-A`) is active, or `Cache-Control: public, max-age=60` otherwise.
- **Strict JSON and UTF-8**: Escapes quotes, backslashes, and control characters, and replaces invalid UTF-8 byte sequences (such as raw `%FF` in `q`) with `U+FFFD` so responses are always valid UTF-8 JSON.
- **Route shadowing**: When search is enabled on a site, the configured endpoint path (default `/search`) always routes to the search endpoint and shadows any matching static file or directory inside `<docroot>` (logged as a warning on `stderr` at startup). Set `-e /api/search` or `search_path = /api/search` to avoid shadowing `<docroot>/search/index.html`.

### Vanilla JavaScript Search Box Example

Because `bzot` returns plain JSON, a small progressive-enhancement script using DOM methods (`createElement` and `textContent`, avoiding `innerHTML`) is all you need on a search page:

```html
<input id="q" type="search" placeholder="Search posts..." autocomplete="off">
<p id="status"></p>
<ul id="results"></ul>

<script>
const input = document.getElementById("q");
const status = document.getElementById("status");
const list = document.getElementById("results");
let timer;

input.addEventListener("input", () => {
  clearTimeout(timer);
  const query = input.value.trim();
  if (query.length < 2) {
    status.textContent = "";
    list.replaceChildren();
    return;
  }
  timer = setTimeout(async () => {
    const res = await fetch("/search?q=" + encodeURIComponent(query) + "&limit=10");
    if (!res.ok) return;
    const data = await res.json();
    status.textContent = `${data.total} result(s)`;
    const items = data.results.map((hit) => {
      const li = document.createElement("li");
      const a = document.createElement("a");
      a.href = hit.url;
      a.textContent = hit.title;
      const p = document.createElement("p");
      p.textContent = hit.snippet;
      li.append(a, p);
      return li;
    });
    list.replaceChildren(...items);
  }, 150);
});
</script>
```

## Shaping What Gets Indexed (HTML Authoring Guide)

Static sites repeat chrome across every page: `"Skip to main content"` links, site banners, taglines, navigation menus, sidebars, related-post lists, and footers. Left unfiltered, repeated chrome pollutes term frequencies (making tagline words match every page) and spoils snippets for title-only matches.

`bzot` solves this in layers so semantic HTML5 sites work cleanly with zero configuration while still offering an explicit opt-out attribute.

### 1. Automatic `<main>` Content Scoping

If a page contains a `<main>` element, `bzot` indexes headings (`<h1>`, `<h2>`) and `<body>` text **only inside `<main>`** (while still reading `<title>` and `<meta name="robots">` from `<head>`). Anything before `<main>` (such as `"Skip to main content"` links or a site-wide banner) and anything after `</main>` (such as cookie banners or footers) is automatically discarded.

Tips for `<main>`-based templates:
- Wrap your actual page/article content in `<main>...</main>`.
- Place the page's primary `<h1>` inside `<main>` (for example `<main><article><header><h1>Post Title</h1></header>...</article></main>`), because `<h1>` elements outside `<main>` are skipped when `<main>` is present.
- Pages without `<main>` fall back cleanly to `<body>` while still applying the chrome exclusions below.

### 2. Automatic Site-Chrome Exclusion

Both with and without `<main>`, `bzot` automatically skips:
- HTML comments (`<!-- ... -->`) and declarations (`<!DOCTYPE ...>`, `<?...?>`).
- Raw/non-content elements: `<script>`, `<style>`, `<noscript>`, `<svg>`, `<template>`, and `<textarea>`.
- Landmark chrome elements: `<nav>`, `<footer>`, and `<aside>`.
- Top-level site-banner `<header>` elements outside `<main>`, `<article>`, and `<section>`. Inner article/section headers such as `<article><header><h1>...</h1></header>` and `<section><header>...</header></section>` are preserved.

### 3. Surgical Subtree Exclusion (`data-nosnippet`)

When a repeated widget lives *inside* `<main>` or `<article>` (such as breadcrumbs, previous/next post links, share buttons, newsletter forms, or a `"Related posts"` list), add the standard boolean `data-nosnippet` attribute to its container element:

```html
<main>
  <nav aria-label="Breadcrumb">...</nav>

  <article>
    <header>
      <h1>Writing a C HTTP Server</h1>
      <p data-nosnippet>5 min read | Updated 2026-12-10</p>
    </header>
    <p>Main article body that should be indexed and shown in snippets.</p>
  </article>

  <section class="related-posts" data-nosnippet>
    <h2>Related Posts</h2>
    <p>Links to other articles that should not pollute this page's index.</p>
  </section>
</main>
```

Behavior of `data-nosnippet`:
- Recognized on any non-void HTML element (except `<html>`, `<head>`, `<body>`, and `<title>`); any value or bare boolean attribute (`data-nosnippet`, `data-nosnippet="true"`, `DATA-NOSNIPPET`) excludes the entire element subtree from `h1`, `h2`, `body`, and snippets.
- Nested elements with the same tag name are tracked via a stack, and implicit HTML5 closures (`<p>` followed by a block tag, `<li>` followed by `<li>`) plus void HTML5 tags (`<br>`, `<img>`, `<hr>`, etc.) are handled without swallowing following content.
- Because `data-nosnippet` is the standard attribute used by Google and Bing to omit regions from search snippets, adding it improves external search snippets at the same time.

### 4. Whole-Page Exclusion (`noindex`) and Privacy Caveats

- **Opt-out per page**: Add `<meta name="robots" content="noindex">` (or any `content` list containing `noindex`, case-insensitively) inside `<head>` to exclude a page completely.
- **Automatically ignored files**: Dotfiles and dot-directories (`.git/`, `.well-known/`, etc.), symlinks (`lstat`), zero-byte files, non-`.html` files, and root `404.html` / `410.html` are never indexed.
- **Privacy caveat**: Any regular `.html` file inside `<docroot>` that is not in a dot-directory becomes discoverable via `/search` even if nothing links to it. Add `<meta name="robots" content="noindex">` or keep unlisted drafts outside `<docroot>`.

### 5. Title Fallback, URL Mapping, and Malformed HTML Recovery

- **Result title fallback**: Uses `<title>` if non-empty, otherwise the first extracted `<h1>`, otherwise the document URL.
- **URL mapping**: Exact lowercase `index.html` maps to `/` and `dir/index.html` maps to `/dir/` (leaving e.g. `dir/Index.html` as `/dir/Index.html`, matching static file serving). Unsafe path bytes (spaces, `#`, `%`, non-ASCII) are percent-encoded.
- **Malformed-HTML recovery**:
  - Unclosed `<title>` closes on `</head>`, `<body>`, `<head>`, head-level tags (`<meta>`, `<link>`, `<base>`, `<style>`, `<script>`, `<noscript>`), or any block-level tag.
  - Unclosed `<h1>` / `<h2>` closes on any block-level opening tag (except `<br>`), `</body>`, or `</html>`.
  - Unclosed `<nav>`, `<footer>`, `<aside>`, or top-level `<header>` recovers when `<main>` opens (or when `<article>` opens outside `<aside>`), as well as on `</body>` or `</html>`.
  - Bare `<` not followed by an ASCII letter, `!`, `?`, or `/<letter>` (for example `1 < 2`) is kept as literal text.
  - Unclosed or unbalanced quotes inside an opening tag cause the tag scanner to advance to the matching quote or EOF, matching standard HTML tokenizers.

## Indexing, Tokenization, and Ranking Algorithm

### Tokenization and Normalization

- **Entity decoding**: Decodes common named HTML entities (`&amp;`, `&lt;`, `&gt;`, `&quot;`, `&apos;`, `&nbsp;`, `&ndash;`, `&mdash;`, `&lsquo;`, `&rsquo;`, `&ldquo;`, `&rdquo;`, `&hellip;`) and numeric entities (`&#NNN;`, `&#xHHH;`).
- **ASCII + Latin-1 folding**: Lowercases ASCII `[A-Z]` and folds Latin-1 accented letters (`U+00C0..U+00FF`, such as `caffè` -> `caffe`, `ÀÈÌÒÙçñü` -> `aeioucnu`).
- **Token bounds**: Tokens shorter than `2` characters are skipped; tokens longer than `64` characters are truncated to `64` bytes while consuming the rest of the word.

### Inverted Index and AND Query Execution

- Normalized terms are stored in a lexicographically sorted array and looked up via binary search (`O(log V)`).
- Queries are capped at `200` UTF-8 bytes and up to `8` unique normalized query terms, evaluated with strict **AND** semantics (a document must match every query term).
- Before allocating candidate buffers, `search_query()` pre-scans each query term's matching term range. Any `0`-hit term returns immediately with zero heap allocations, and multi-term intersection starts with the rarest term (smallest posting fanout).
- **Prefix matching**: Query terms of `>= 3` characters expand over adjacent sorted terms sharing that prefix (capped at `128` expansions per term); exact matches receive a `1.25x` score multiplier over prefix-only matches. Terms of `2` characters match exact tokens only to avoid high-fanout prefix scans.

### Additive Field-Boosted BM25 Formula

For each matching document `d` and each query term `q`, `bzot` computes a score across every expanded index term `t` matching `q` and keeps only the **maximum** contribution for `q` (preventing a long body with many prefix variants like `serve/served/server/servers` from outranking a `<title>` hit):

```text
IDF(t)        = ln(1 + (N - df(t) + 0.5) / (df(t) + 0.5))
prefix_mult   = 1.25 if exact match else 1.0

BM25_body(t)  = (tf_body * (k1 + 1)) / (tf_body + k1 * (1 - b + b * (dl / avg_dl)))
                with k1 = 1.2, b = 0.4

field_boost   = (4.0 if in <title>) + (2.5 if in <h1>) + (1.5 if in <h2>)

contrib(t, d) = (BM25_body(t) if tf_body > 0 else 0) + field_boost
score(q, d)   = max over expanded t of [ IDF(t) * prefix_mult * contrib(t, d) ]
total_score   = sum over query terms q of score(q, d)
```

Results are sorted by descending `total_score`, breaking ties deterministically by `doc_id` (lexicographical relative path order).

### Snippet Generation

For each returned hit, `bzot` generates a ~160-byte plain-text snippet from the document's extracted `<body>` text:
- Scans `body` for the first token matching any query term (prefix-aware for `>= 3`-char terms) and centers a window starting ~50 bytes before that match.
- For title-only matches (where the query terms do not appear in `body`), the window starts at byte `0` of the extracted `body` (which, thanks to `<main>` scoping and `data-nosnippet`, begins cleanly with real page content).
- Snaps window boundaries to valid UTF-8 codepoint starts and nearby spaces, adding `...` ellipses when trimmed.

## Resource Caps, Tradeoffs, and Limitations

| Limit | Value | Notes |
| :--- | :--- | :--- |
| Max discovered `.html` files | `65,536` | Sorted lexicographically before document cap |
| Max indexed documents | `4,096` | Warning logged to `stderr` if reached |
| Max single `.html` file size | `2 MiB` | Larger files are skipped with a warning |
| Max total extracted text RAM | `64 MiB` | Remaining pages skipped once reached |
| Max directory recursion depth | `32` | Deeper subtrees are skipped |
| Max query length / terms | `200` bytes / `8` terms | Extra terms ignored; duplicates merged |
| Max `search_path` length | `128` bytes | `[A-Za-z0-9._~-]` segments only |
| Token length bounds | `2..64` bytes | 1-char tokens ignored; >64-char words truncated |
| Prefix matching threshold & cap | `>= 3` chars / `128` terms | `2`-char terms require exact match |
| Result `limit` | `1..50` (default `10`) | Clamped automatically |
| `data-nosnippet` nesting stack | `64` levels | Deeper nesting tracked via overflow counter |

Deliberate design tradeoffs:
- **No stemming or fuzzy matching**: Prefix matching (`>= 3` chars) handles many inflections, but there is no Porter stemmer or edit-distance typo tolerance.
- **No phrase quotes, `OR`, or `NOT` operators**: Every query is a flat `AND` bag of normalized tokens.
- **Latin-script tokenizer**: Characters outside ASCII `[a-z0-9]` and folded Latin-1 accented letters (including `ß`, `æ`, `œ`, punctuation, and non-Latin/CJK scripts) act as token delimiters.
- **Snapshot index**: Changes to HTML files on disk are not picked up until `SIGHUP` or server restart.
