/**
 * Bzot - Built with Zero Overhead & Tracking
 * main.c: Entry point, CLI option parsing, signal setup, privilege dropping,
 *         and TCP/TLS accept/fork loop.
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
#include "lib/auth.h"
#include "lib/bcrypt.h"
#include "lib/config.h"
#include "lib/http.h"
#include "lib/mem.h"
#include "lib/net.h"
#include "lib/redirects.h"
#include "lib/search.h"
#include "lib/tls.h"
#include "lib/version.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <poll.h>
#include <pwd.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

/* Kernel queue size for completed TCP handshakes waiting for accept() (classic SOMAXCONN). */
#define LISTEN_BACKLOG 128

/*
 * Cap on concurrent forked worker processes. Each connection spawns a child
 * process, so 64 prevents a flood from exhausting RAM/PIDs on a small VPS while
 * easily handling a static blog behind Cloudflare.
 */
#define MAX_WORKERS 64

/* 8 KiB cap on HTTP request headers (matches common Apache/nginx defaults). */
#define MAX_REQUEST_SIZE 8192

/*
 * Max buffered unread bytes to drain (non-blocking) after SHUT_WR on 431.
 * Closing a socket with unread data left in the kernel receive buffer triggers
 * a TCP RST, which can discard the 431 response before the client reads it.
 * 64 KiB covers typical oversized headers while bounding work against abuse.
 */
#define MAX_DRAIN_BYTES 65536

/* Read/write timeout per client socket so stalled connections cannot hog workers. */
#define IO_TIMEOUT_SEC 10

/*
 * Hard wall-clock budgets per connection. IO_TIMEOUT_SEC alone only bounds each
 * individual read()/write(), so a client trickling one byte every few seconds
 * (slowloris) could otherwise hold a worker for hours and, with MAX_WORKERS
 * such clients, take the whole server down.
 *   - REQUEST_DEADLINE_SEC covers the TLS handshake plus reading all headers.
 *   - RESPONSE_DEADLINE_SEC bounds sending the response (slow-read clients).
 * Enforced with alarm() in the forked worker; on expiry the worker exits.
 */
#define REQUEST_DEADLINE_SEC 10
#define RESPONSE_DEADLINE_SEC 300

// Using lldb on OSX, we can't debug child processes with VSC
#define USE_MULTIPROCESS true

static volatile sig_atomic_t running = 1;
static volatile sig_atomic_t reload_index = 0;
#if USE_MULTIPROCESS
static volatile sig_atomic_t active_workers = 0;
#endif

static void handle_shutdown(int sig)
{
  (void)sig;
  running = 0;
}

static void handle_reload(int sig)
{
  (void)sig;
  reload_index = 1;
}

#if USE_MULTIPROCESS
/*
 * SIGCHLD handler: reaps all terminated child workers without blocking and
 * updates active_workers while preserving errno.
 */
static void cleanup_worker(int sig)
{
  (void)sig;
  int saved_errno = errno;
  while (waitpid((pid_t)(-1), NULL, WNOHANG) > 0)
  {
    if (active_workers > 0)
    {
      active_workers--;
    }
  }
  errno = saved_errno;
}

/* Pre-formatted access-log line emitted by SIGALRM on request/response deadline expiry. */
static char worker_deadline_buf[HTTP_MAX_PATH + 256];
static volatile sig_atomic_t worker_deadline_len = 0;

/*
 * SIGALRM handler for a worker whose deadline expired: writes the pre-formatted
 * access-log line with async-signal-safe write() and terminates immediately.
 */
static void handle_deadline(int sig)
{
  (void)sig;
  size_t len = (worker_deadline_len > 0) ? (size_t)worker_deadline_len : 0;
  if (len > 0 && len < sizeof(worker_deadline_buf))
  {
    ssize_t r = write(STDOUT_FILENO, worker_deadline_buf, len);
    (void)r;
  }
  _exit(0);
}

/* Installs the per-worker SIGALRM deadline handler and ignores SIGHUP after fork. */
static void setup_worker_deadline(void)
{
  struct sigaction sa;
  memset(&sa, 0, sizeof(sa));
  sa.sa_handler = handle_deadline;
  sigemptyset(&sa.sa_mask);
  sigaction(SIGALRM, &sa, NULL);

  memset(&sa, 0, sizeof(sa));
  sa.sa_handler = SIG_IGN;
  sigemptyset(&sa.sa_mask);
  sigaction(SIGHUP, &sa, NULL);
}
#endif

/* Arms (or re-arms) the worker's wall-clock deadline. No-op in single-process debug mode. */
static void set_deadline(unsigned int seconds)
{
#if USE_MULTIPROCESS
  alarm(seconds);
#else
  (void)seconds;
#endif
}

/*
 * Installs signal handlers once at startup: ignores SIGPIPE, catches
 * SIGINT/SIGTERM for graceful shutdown and SIGHUP for search index and
 * redirects ruleset reload (without SA_RESTART so poll()/accept() wake up
 * promptly), and reaps child workers on SIGCHLD when multiprocessing is enabled.
 */
static bool setup_signals(void)
{
  struct sigaction sa;

  // Ignore SIGPIPE so writing to a closed client socket returns EPIPE
  memset(&sa, 0, sizeof(sa));
  sa.sa_handler = SIG_IGN;
  sigemptyset(&sa.sa_mask);
  if (sigaction(SIGPIPE, &sa, NULL) == -1)
  {
    return false;
  }

  // Graceful shutdown on SIGINT / SIGTERM (no SA_RESTART so accept() wakes up)
  memset(&sa, 0, sizeof(sa));
  sa.sa_handler = handle_shutdown;
  sigemptyset(&sa.sa_mask);
  if (sigaction(SIGINT, &sa, NULL) == -1 || sigaction(SIGTERM, &sa, NULL) == -1)
  {
    return false;
  }

  // Search index hot-reload on SIGHUP (ignored cleanly when -S is off)
  memset(&sa, 0, sizeof(sa));
  sa.sa_handler = handle_reload;
  sigemptyset(&sa.sa_mask);
  if (sigaction(SIGHUP, &sa, NULL) == -1)
  {
    return false;
  }

#if USE_MULTIPROCESS
  memset(&sa, 0, sizeof(sa));
  sa.sa_handler = cleanup_worker;
  sigemptyset(&sa.sa_mask);
  sa.sa_flags = SA_RESTART | SA_NOCLDSTOP;
  if (sigaction(SIGCHLD, &sa, NULL) == -1)
  {
    return false;
  }
#endif

  return true;
}

/*
 * Drops root privileges to the given unprivileged user after bind() and TLS
 * key loading. Supplementary groups and GID must be dropped before UID because
 * once root UID is surrendered, group-changing syscalls are no longer permitted.
 */
static bool drop_privileges(const char *username)
{
  struct passwd *pw = getpwnam(username);
  if (pw == NULL)
  {
    fprintf(stderr, "Unknown user '%s'\n", username);
    return false;
  }
  if (initgroups(username, pw->pw_gid) != 0)
  {
    fprintf(stderr, "initgroups('%s') failed: %s\n", username, strerror(errno));
    return false;
  }
  if (setgid(pw->pw_gid) != 0)
  {
    fprintf(stderr, "setgid(%u) failed: %s\n", (unsigned)pw->pw_gid, strerror(errno));
    return false;
  }
  if (setuid(pw->pw_uid) != 0)
  {
    fprintf(stderr, "setuid(%u) failed: %s\n", (unsigned)pw->pw_uid, strerror(errno));
    return false;
  }
  /* Paranoia: make sure root cannot be regained (e.g. saved-set-uid quirks) */
  if (pw->pw_uid != 0 && (setuid(0) == 0 || seteuid(0) == 0))
  {
    fprintf(stderr, "Privilege drop failed: root privileges could be regained\n");
    return false;
  }
  return true;
}

/* Prints command-line usage information to stderr. */
static void print_usage(const char *prog)
{
  fprintf(stderr,
          "Usage: %s [-f config_file] [-p port] [-d docroot] [-b bind_addr] [-s server_id] "
          "[-c cert.pem -k key.pem [-a client_ca.pem]] [-A auth_file [-R realm]] "
          "[-P user] [-u user] [-S] [-r redirects_file] [-I [-t input]] [-Z] "
          "[-L anon|errors|none|full] [-v] [-h]\n"
          "  -f file       Load [server] and optional [site] settings from INI config file\n"
          "  -p port       Port to listen on (default: %d)\n"
          "  -d docroot    Directory to serve static files from (default: %s)\n"
          "  -b bind_addr  IPv4 address to bind to (default: %s)\n"
          "  -s server_id  Server header value, or \"\" to disable (default: %s)\n"
          "  -c cert.pem   TLS certificate chain file in PEM format (enables HTTPS)\n"
          "  -k key.pem    TLS private key file in PEM format (required with -c)\n"
          "  -a ca.pem     Require TLS client certs signed by this CA (mutual TLS,\n"
          "                e.g. Cloudflare Authenticated Origin Pulls)\n"
          "  -A auth_file  Enable HTTP Basic Auth using an htpasswd-format bcrypt file\n"
          "  -R realm      HTTP Basic Auth realm (default: %s, requires -A)\n"
          "  -P user       Generate a bcrypt hash for user (writes to -A file or stdout)\n"
          "  -u user       Drop privileges to this user after binding socket\n"
          "                (required when started as root)\n"
          "  -S            Enable in-memory full-text search endpoint (/search)\n"
          "  -r file       Load URL redirect / 410 Gone rules from file\n"
          "  -I            Dry-run inspection for -d docroot and/or -r file, print stats,\n"
          "                and exit without binding a socket\n"
          "  -t input      Run a one-shot test during -I (query, path with -r, or URL with [site])\n"
          "  -Z            Disable serving pre-compressed .br/.gz static files\n"
          "  -L mode       Access log mode: anon (default, /24 IPv4 mask), errors (4xx/5xx\n"
          "                only, /24 mask), none (disable access logs), or full (raw IP)\n"
          "  -v            Print version and exit\n"
          "  -h            Show this help message\n",
          prog,
          BZOT_DEFAULT_CONFIG.port,
          BZOT_DEFAULT_CONFIG.docroot,
          BZOT_DEFAULT_CONFIG.bind_addr,
          BZOT_DEFAULT_CONFIG.server_identity,
          BZOT_DEFAULT_CONFIG.auth_realm);
}

/*
 * Reads one password line from stdin into buf (max BCRYPT_MAX_PASSWORD_LEN),
 * disabling terminal echo when reading interactively.
 */
static bool read_password_input(const char *prompt,
                                char *buf,
                                size_t buf_size,
                                bool is_tty)
{
  struct termios old_term;
  bool echo_disabled = false;

  if (is_tty)
  {
    fprintf(stderr, "%s", prompt);
    fflush(stderr);
    if (tcgetattr(STDIN_FILENO, &old_term) == 0)
    {
      struct termios no_echo = old_term;
      no_echo.c_lflag &= ~(tcflag_t)ECHO;
      if (tcsetattr(STDIN_FILENO, TCSANOW, &no_echo) == 0)
      {
        echo_disabled = true;
      }
    }
  }

  bool read_ok = (fgets(buf, (int)buf_size, stdin) != NULL);

  if (echo_disabled)
  {
    tcsetattr(STDIN_FILENO, TCSANOW, &old_term);
    fputc('\n', stderr);
  }

  if (!read_ok)
  {
    return false;
  }

  size_t len = strlen(buf);
  /* If fgets filled the buffer without seeing '\n', reject excessively long input */
  if (len == buf_size - 1 && buf[len - 1] != '\n')
  {
    fprintf(stderr, "Password exceeds maximum length (%d bytes)\n", BCRYPT_MAX_PASSWORD_LEN);
    return false;
  }

  while (len > 0 && (buf[len - 1] == '\n' || buf[len - 1] == '\r'))
  {
    buf[--len] = '\0';
  }

  if (len == 0)
  {
    fprintf(stderr, "Password must not be empty\n");
    return false;
  }
  if (len > BCRYPT_MAX_PASSWORD_LEN)
  {
    fprintf(stderr, "Password exceeds maximum length (%d bytes)\n", BCRYPT_MAX_PASSWORD_LEN);
    return false;
  }
  return true;
}

/*
 * Runs `bzot -P <username>` password-generation mode: prompts for a password
 * (or reads from piped stdin), generates a $2y$ bcrypt hash, and either writes
 * it to auth_file via auth_upsert_user() or prints `username:hash` to stdout.
 */
static int run_passwd_mode(const char *username, const char *auth_file)
{
  if (!auth_validate_username(username))
  {
    fprintf(stderr,
            "Invalid username: must be 1..%d printable non-whitespace ASCII chars without ':'\n",
            AUTH_MAX_USER_LEN);
    return EXIT_FAILURE;
  }

  char pw1[BCRYPT_MAX_PASSWORD_LEN + 16];
  char pw2[BCRYPT_MAX_PASSWORD_LEN + 16];
  memset(pw1, 0, sizeof(pw1));
  memset(pw2, 0, sizeof(pw2));

  bool is_tty = (isatty(STDIN_FILENO) == 1);
  if (!read_password_input("New password: ", pw1, sizeof(pw1), is_tty))
  {
    mem_secure_zero(pw1, sizeof(pw1));
    return EXIT_FAILURE;
  }

  if (is_tty)
  {
    if (!read_password_input("Confirm password: ", pw2, sizeof(pw2), true))
    {
      mem_secure_zero(pw1, sizeof(pw1));
      mem_secure_zero(pw2, sizeof(pw2));
      return EXIT_FAILURE;
    }
    if (strcmp(pw1, pw2) != 0)
    {
      fprintf(stderr, "Passwords do not match\n");
      mem_secure_zero(pw1, sizeof(pw1));
      mem_secure_zero(pw2, sizeof(pw2));
      return EXIT_FAILURE;
    }
  }

  char hash_out[BCRYPT_HASH_BUF_SIZE];
  int rc = bcrypt_hash(pw1, BCRYPT_DEFAULT_COST, hash_out);
  mem_secure_zero(pw1, sizeof(pw1));
  mem_secure_zero(pw2, sizeof(pw2));

  if (rc != 0)
  {
    fprintf(stderr, "Failed to generate bcrypt hash\n");
    return EXIT_FAILURE;
  }

  if (auth_file != NULL)
  {
    bool updated = false;
    if (auth_upsert_user(auth_file, username, hash_out, &updated) != 0)
    {
      mem_secure_zero(hash_out, sizeof(hash_out));
      return EXIT_FAILURE;
    }
    printf("%s user '%s' in %s\n", updated ? "Updated" : "Added", username, auth_file);
  }
  else
  {
    printf("%s:%s\n", username, hash_out);
  }

  mem_secure_zero(hash_out, sizeof(hash_out));
  return EXIT_SUCCESS;
}

/*
 * Masks the last octet of an IPv4 address to /24 (e.g. "203.0.113.42" ->
 * "203.0.113.0") so access logs never store identifying client IPs.
 */
static void anonymize_ipv4(const char *ip, char *out, size_t out_size)
{
  if (out == NULL || out_size < 2)
  {
    return;
  }
  if (ip == NULL || ip[0] == '\0')
  {
    strcpy(out, "-");
    return;
  }
  const char *last_dot = strrchr(ip, '.');
  if (last_dot == NULL)
  {
    strcpy(out, "-");
    return;
  }
  size_t prefix_len = (size_t)(last_dot - ip + 1);
  if (prefix_len + 2 > out_size)
  {
    strcpy(out, "-");
    return;
  }
  memcpy(out, ip, prefix_len);
  out[prefix_len] = '0';
  out[prefix_len + 1] = '\0';
}

/*
 * Formats a single-line UTC access log entry into buf respecting the configured
 * privacy mode. Returns bytes written (0 when suppressed by mode or truncated).
 */
static size_t format_access_log_line(char *buf,
                                     size_t buf_size,
                                     log_mode_t mode,
                                     const char *client_ip,
                                     const char *host,
                                     int status,
                                     const char *method,
                                     const char *path)
{
  if (buf == NULL || buf_size == 0 || mode == LOG_MODE_NONE)
  {
    return 0;
  }
  if (mode == LOG_MODE_ERRORS && status < 400)
  {
    return 0;
  }

  char masked_ip[INET_ADDRSTRLEN];
  const char *logged_ip;
  if (mode == LOG_MODE_FULL)
  {
    logged_ip = (client_ip != NULL) ? client_ip : "-";
  }
  else
  {
    anonymize_ipv4(client_ip, masked_ip, sizeof(masked_ip));
    logged_ip = masked_ip;
  }

  char ts[32] = "-";
  time_t now = time(NULL);
  struct tm gm;
  if (gmtime_r(&now, &gm) != NULL)
  {
    strftime(ts, sizeof(ts), "%Y-%m-%dT%H:%M:%SZ", &gm);
  }

  int n;
  if (host != NULL)
  {
    n = snprintf(buf,
                 buf_size,
                 "%s %s %s %d %s %s\n",
                 ts,
                 logged_ip,
                 host,
                 status,
                 method ? method : "-",
                 path ? path : "-");
  }
  else
  {
    n = snprintf(buf,
                 buf_size,
                 "%s %s %d %s %s\n",
                 ts,
                 logged_ip,
                 status,
                 method ? method : "-",
                 path ? path : "-");
  }
  if (n <= 0 || (size_t)n >= buf_size)
  {
    return 0;
  }
  return (size_t)n;
}

/* Writes a single-line UTC access log entry respecting the configured privacy mode. */
static void access_log(log_mode_t mode,
                       const char *client_ip,
                       const char *host,
                       int status,
                       const char *method,
                       const char *path)
{
  char line[HTTP_MAX_PATH + 256];
  size_t len =
      format_access_log_line(line, sizeof(line), mode, client_ip, host, status, method, path);
  if (len > 0)
  {
    fwrite(line, 1, len, stdout);
    fflush(stdout);
  }
}

/*
 * Pre-formats the timeout access-log line in normal execution context (where
 * gmtime_r/snprintf are safe) before arming alarm(seconds) for the worker.
 */
static void arm_worker_deadline(unsigned int seconds,
                                log_mode_t mode,
                                const char *client_ip,
                                const char *host,
                                int status,
                                const char *method,
                                const char *detail)
{
#if USE_MULTIPROCESS
  set_deadline(0);
  worker_deadline_len = 0;
  size_t n = format_access_log_line(worker_deadline_buf,
                                    sizeof(worker_deadline_buf),
                                    mode,
                                    client_ip,
                                    host,
                                    status,
                                    method,
                                    detail);
  worker_deadline_len = (sig_atomic_t)n;
#else
  (void)mode;
  (void)client_ip;
  (void)host;
  (void)status;
  (void)method;
  (void)detail;
#endif
  set_deadline(seconds);
}

/* Clamps s to at most max_bytes without splitting a multi-byte UTF-8 sequence. */
static size_t clamp_utf8_len(const char *s, size_t max_bytes)
{
  size_t len = strlen(s);
  if (len <= max_bytes)
  {
    return len;
  }
  size_t pos = max_bytes;
  while (pos > 0 && ((unsigned char)s[pos] & 0xC0) == 0x80)
  {
    pos--;
  }
  if (pos < max_bytes)
  {
    unsigned char lead = (unsigned char)s[pos];
    size_t seq_len = 1;
    if ((lead & 0xE0) == 0xC0)
    {
      seq_len = 2;
    }
    else if ((lead & 0xF0) == 0xE0)
    {
      seq_len = 3;
    }
    else if ((lead & 0xF8) == 0xF0)
    {
      seq_len = 4;
    }
    if (pos + seq_len > max_bytes)
    {
      return pos;
    }
  }
  return max_bytes;
}

/* Logs a warning if -S /search shadows a real file or directory at <docroot_real>/search. */
static void warn_if_search_shadowed(const char *docroot_real)
{
  char shadow_path[PATH_MAX + 16];
  int sn = snprintf(shadow_path, sizeof(shadow_path), "%s/search", docroot_real);
  struct stat shadow_st;
  if (sn > 0 && (size_t)sn < sizeof(shadow_path) && lstat(shadow_path, &shadow_st) == 0)
  {
    fprintf(stderr, "Warning: -S /search endpoint shadows existing '%s'\n", shadow_path);
  }
}

/*
 * Canonicalizes docroot via realpath(), verifies it is a directory, and when
 * check_access is true verifies read/traversal (R_OK | X_OK) permissions.
 */
static bool resolve_docroot(const char *path, char out_real[PATH_MAX], bool check_access)
{
  if (realpath(path, out_real) == NULL)
  {
    fprintf(stderr, "Invalid docroot '%s': %s\n", path, strerror(errno));
    return false;
  }
  struct stat root_st;
  if (stat(out_real, &root_st) != 0 || !S_ISDIR(root_st.st_mode))
  {
    fprintf(stderr, "Docroot '%s' is not a directory\n", out_real);
    return false;
  }
  if (check_access && access(out_real, R_OK | X_OK) != 0)
  {
    fprintf(stderr, "Docroot '%s' is not accessible: %s\n", out_real, strerror(errno));
    return false;
  }
  return true;
}

/*
 * Resolves a configured file path via realpath() and checks regular-file
 * readability for -I dry-run inspection. Prints a clear error if inaccessible.
 */
static bool inspect_resolve_file(const char *label,
                                 const char *path,
                                 char *out_real,
                                 size_t out_size)
{
  if (realpath(path, out_real) == NULL || strlen(out_real) >= out_size)
  {
    fprintf(stderr, "Invalid %s '%s': %s\n", label, path, strerror(errno));
    return false;
  }
  struct stat st;
  if (stat(out_real, &st) != 0)
  {
    fprintf(stderr, "Cannot stat %s '%s': %s\n", label, out_real, strerror(errno));
    return false;
  }
  if (!S_ISREG(st.st_mode))
  {
    fprintf(stderr, "%s '%s' is not a regular file\n", label, out_real);
    return false;
  }
  if (access(out_real, R_OK) != 0)
  {
    fprintf(stderr, "%s '%s' is not readable: %s\n", label, out_real, strerror(errno));
    return false;
  }
  return true;
}

typedef struct
{
  const char *hosts[CONFIG_MAX_SITE_HOSTS];
  size_t host_count;
  bool is_redirect;
  const char *redirect_url;
  int redirect_status;
  const char *docroot_cfg;
  char docroot_real[PATH_MAX];
  bool enable_search;
  const char *redirects_file;
  char redirects_real[PATH_MAX];
  redirect_table_t *redirects;
  const char *auth_file;
  char auth_real[PATH_MAX];
  const char *auth_realm;
  auth_store_t *auth_store;
  bool allow_precompressed;
  const char *tls_cert;
  char tls_cert_real[PATH_MAX];
  const char *tls_key;
  char tls_key_real[PATH_MAX];
  const char *tls_client_ca;
  char tls_client_ca_real[PATH_MAX];
  search_index_t *search_idx;
} site_runtime_t;

/* Frees all per-site loaded runtime objects and the sites array itself. */
static void free_runtime_sites(site_runtime_t *sites, size_t site_count)
{
  if (sites == NULL)
  {
    return;
  }
  for (size_t i = 0; i < site_count; i++)
  {
    redirects_free(sites[i].redirects);
    search_free(sites[i].search_idx);
    auth_free(sites[i].auth_store);
  }
  free(sites);
}

/* Finds the site whose host list matches lowercased norm_host, or NULL. */
static const site_runtime_t *find_site_for_host(const site_runtime_t *sites,
                                                size_t site_count,
                                                const char *norm_host)
{
  if (sites == NULL || norm_host == NULL || norm_host[0] == '\0')
  {
    return NULL;
  }
  for (size_t i = 0; i < site_count; i++)
  {
    for (size_t h = 0; h < sites[i].host_count; h++)
    {
      if (strcmp(sites[i].hosts[h], norm_host) == 0)
      {
        return &sites[i];
      }
    }
  }
  return NULL;
}

/* Resolves an optional configured file path via realpath() so it can be hidden over HTTP. */
static bool resolve_protected_path(const char *label, const char *path, char out_real[PATH_MAX])
{
  out_real[0] = '\0';
  if (path == NULL)
  {
    return true;
  }
  if (realpath(path, out_real) == NULL)
  {
    fprintf(stderr, "Failed to resolve %s '%s': %s\n", label, path, strerror(errno));
    return false;
  }
  return true;
}

/*
 * Returns true if resolved_path matches the canonical path of the -f config
 * file or any site's redirects, Basic Auth, or TLS key/cert/CA files, so
 * sensitive runtime files placed inside <docroot> are never served over HTTP.
 */
static bool is_protected_runtime_path(const char *resolved_path,
                                      const char *config_real,
                                      const site_runtime_t *sites,
                                      size_t site_count)
{
  if (config_real != NULL && config_real[0] != '\0' && strcmp(resolved_path, config_real) == 0)
  {
    return true;
  }
  for (size_t i = 0; i < site_count; i++)
  {
    const site_runtime_t *s = &sites[i];
    if ((s->redirects_real[0] != '\0' && strcmp(resolved_path, s->redirects_real) == 0) ||
        (s->auth_real[0] != '\0' && strcmp(resolved_path, s->auth_real) == 0) ||
        (s->tls_cert_real[0] != '\0' && strcmp(resolved_path, s->tls_cert_real) == 0) ||
        (s->tls_key_real[0] != '\0' && strcmp(resolved_path, s->tls_key_real) == 0) ||
        (s->tls_client_ca_real[0] != '\0' && strcmp(resolved_path, s->tls_client_ca_real) == 0))
    {
      return true;
    }
  }
  return false;
}

/* Parses and clamps /search?q=...&limit=... query parameters for HTTP and -I -t. */
static bool parse_search_query_params(const char *query,
                                      char *qbuf,
                                      size_t qbuf_size,
                                      size_t *out_limit)
{
  if (http_query_param(query, "q", qbuf, qbuf_size) < 0)
  {
    return false;
  }
  qbuf[clamp_utf8_len(qbuf, SEARCH_MAX_QUERY_BYTES)] = '\0';

  char lbuf[32];
  int l_rc = http_query_param(query, "limit", lbuf, sizeof(lbuf));
  if (l_rc < 0)
  {
    return false;
  }

  size_t limit = SEARCH_DEFAULT_LIMIT;
  if (l_rc == 1 && lbuf[0] != '\0')
  {
    char *end = NULL;
    errno = 0;
    long val = strtol(lbuf, &end, 10);
    if (errno == 0 && end != lbuf && *end == '\0' && val > 0)
    {
      limit = (val > (long)SEARCH_MAX_LIMIT) ? SEARCH_MAX_LIMIT : (size_t)val;
    }
  }
  *out_limit = limit;
  return true;
}

/* Prints search index inspection metrics for -I. */
static void print_search_stats(const char *label, const search_stats_t *st)
{
  printf("Search index inspection for %s:\n"
         "  Documents indexed : %zu\n"
         "  Distinct terms    : %zu\n"
         "  Total postings    : %zu\n"
         "  Extracted text    : %.1f KiB (%zu bytes)\n"
         "  Estimated index   : %.1f KiB (%zu bytes)\n"
         "  Build time        : %.2f ms\n"
         "  Skipped           : %zu noindex, %zu >2MiB, %zu depth, %zu ram-cap\n",
         label,
         st->doc_count,
         st->term_count,
         st->posting_count,
         (double)st->text_bytes / 1024.0,
         st->text_bytes,
         (double)st->estimated_bytes / 1024.0,
         st->estimated_bytes,
         st->build_ms,
         st->skipped_noindex,
         st->skipped_large,
         st->skipped_depth,
         st->skipped_ram);

  if (st->docs_capped || st->discovery_capped)
  {
    printf("  Caps reached      :%s%s\n",
           st->docs_capped ? " max-docs" : "",
           st->discovery_capped ? " max-discovered-files" : "");
  }
}

/* Executes and prints one search query for -I -t inspection. */
static bool run_inspect_search_query(const search_index_t *idx,
                                     const char *qbuf,
                                     size_t limit)
{
  search_results_t results;
  if (search_query(idx, qbuf, limit, &results) != 0)
  {
    fprintf(stderr, "Search query failed\n");
    return false;
  }

  if (results.total == 0)
  {
    printf("Query: \"%s\" (0 matches)\n", qbuf);
  }
  else
  {
    printf("Query: \"%s\" (%zu total matches, showing %zu):\n",
           qbuf,
           results.total,
           results.count);
    for (size_t i = 0; i < results.count; i++)
    {
      const search_hit_t *hit = &results.hits[i];
      printf("  %zu. [%.4f] %s - %s\n", i + 1, hit->score, hit->url, hit->title);
      if (hit->snippet[0] != '\0')
      {
        printf("     %s\n", hit->snippet);
      }
    }
  }
  search_results_free(&results);
  return true;
}

/*
 * Splits an http(s)://host[:port][/path][?query][#frag] URL for -I -t in
 * virtual-host mode.
 */
static bool parse_inspect_vhost_url(const char *url,
                                    char *out_host,
                                    size_t host_size,
                                    char *out_path,
                                    size_t path_size,
                                    char *out_query,
                                    size_t query_size)
{
  size_t scheme_len = 0;
  if (strncmp(url, "http://", 7) == 0)
  {
    scheme_len = 7;
  }
  else if (strncmp(url, "https://", 8) == 0)
  {
    scheme_len = 8;
  }
  else
  {
    fprintf(stderr, "Test URL '%s' in [site] mode must start with 'http://' or 'https://'\n", url);
    return false;
  }

  const char *auth_start = url + scheme_len;
  const char *p = auth_start;
  while (*p != '\0' && *p != '/' && *p != '?' && *p != '#')
  {
    p++;
  }
  size_t hlen = (size_t)(p - auth_start);
  if (hlen == 0 || hlen > CONFIG_MAX_HOST_LEN + 6)
  {
    fprintf(stderr, "Invalid host in test URL '%s'\n", url);
    return false;
  }

  char raw_host[CONFIG_MAX_HOST_LEN + 8];
  memcpy(raw_host, auth_start, hlen);
  raw_host[hlen] = '\0';
  if (!config_normalize_host(raw_host, out_host, host_size, true))
  {
    fprintf(stderr, "Invalid host '%s' in test URL '%s'\n", raw_host, url);
    return false;
  }

  if (*p == '/')
  {
    if (http_split_target(p, strlen(p), out_path, path_size, out_query, query_size) != 0)
    {
      fprintf(stderr, "Invalid path/query in test URL '%s'\n", url);
      return false;
    }
  }
  else
  {
    char synthetic[HTTP_MAX_PATH + 1];
    size_t rem = strlen(p);
    if (rem >= HTTP_MAX_PATH)
    {
      fprintf(stderr, "Test URL '%s' exceeds maximum path length\n", url);
      return false;
    }
    synthetic[0] = '/';
    if (rem > 0)
    {
      memcpy(synthetic + 1, p, rem);
    }
    if (http_split_target(synthetic, rem + 1, out_path, path_size, out_query, query_size) != 0)
    {
      fprintf(stderr, "Invalid query in test URL '%s'\n", url);
      return false;
    }
  }
  return true;
}

/* Runs `bzot -I` dry-run inspection when [site] virtual hosts are configured. */
static int run_inspect_vhosts(const bzot_config_t *cfg,
                              const char *config_file,
                              const char *config_real,
                              site_runtime_t *sites,
                              size_t site_count,
                              bool any_tls,
                              const char *test_input)
{
  if (any_tls && !tls_is_supported())
  {
    fprintf(stderr,
            "TLS configured in '%s', but bzot was built without TLS support (TLS=0)\n",
            config_file);
    return EXIT_FAILURE;
  }

  char shared_cert_real[PATH_MAX] = "";
  char shared_key_real[PATH_MAX] = "";
  char shared_ca_real[PATH_MAX] = "";
  if (cfg->tls_cert != NULL &&
      !inspect_resolve_file("tls_cert", cfg->tls_cert, shared_cert_real, sizeof(shared_cert_real)))
  {
    return EXIT_FAILURE;
  }
  if (cfg->tls_key != NULL &&
      !inspect_resolve_file("tls_key", cfg->tls_key, shared_key_real, sizeof(shared_key_real)))
  {
    return EXIT_FAILURE;
  }
  if (cfg->tls_client_ca != NULL &&
      !inspect_resolve_file(
          "tls_client_ca", cfg->tls_client_ca, shared_ca_real, sizeof(shared_ca_real)))
  {
    return EXIT_FAILURE;
  }

  const char *conf_display =
      (config_real != NULL && config_real[0] != '\0') ? config_real : config_file;
  printf("Configuration inspection for %s:\n"
         "  Listen            : %s:%d (%s, %zu sites)\n"
         "  User              : %s\n"
         "  Log mode          : %s\n"
         "  Server header     : %s\n",
         conf_display,
         cfg->bind_addr,
         cfg->port,
         any_tls ? "https/sni" : "http",
         site_count,
         (cfg->user != NULL) ? cfg->user : "(current)",
         config_log_mode_name(cfg->log_mode),
         (cfg->send_server_header && cfg->server_identity != NULL) ? cfg->server_identity
                                                                   : "(disabled)");
  if (cfg->tls_cert != NULL)
  {
    printf("  Shared TLS cert   : %s\n"
           "  Shared TLS key    : %s\n",
           shared_cert_real,
           shared_key_real);
  }
  if (cfg->tls_client_ca != NULL)
  {
    printf("  Shared client CA  : %s\n", shared_ca_real);
  }

  for (size_t i = 0; i < site_count; i++)
  {
    site_runtime_t *s = &sites[i];
    char cert_real[PATH_MAX] = "";
    char key_real[PATH_MAX] = "";
    char ca_real[PATH_MAX] = "";

    if (s->tls_cert != NULL &&
        !inspect_resolve_file("tls_cert", s->tls_cert, cert_real, sizeof(cert_real)))
    {
      return EXIT_FAILURE;
    }
    if (s->tls_key != NULL &&
        !inspect_resolve_file("tls_key", s->tls_key, key_real, sizeof(key_real)))
    {
      return EXIT_FAILURE;
    }
    if (s->tls_client_ca != NULL &&
        !inspect_resolve_file("tls_client_ca", s->tls_client_ca, ca_real, sizeof(ca_real)))
    {
      return EXIT_FAILURE;
    }

    printf("\n[site");
    for (size_t h = 0; h < s->host_count; h++)
    {
      printf(" %s", s->hosts[h]);
    }
    printf("]\n");

    if (s->is_redirect)
    {
      printf("  Type              : redirect (%d -> %s)\n", s->redirect_status, s->redirect_url);
    }
    else
    {
      if (!resolve_docroot(s->docroot_cfg, s->docroot_real, true))
      {
        return EXIT_FAILURE;
      }

      char auth_real[PATH_MAX] = "";
      char redir_real[PATH_MAX] = "";
      if (s->auth_file != NULL &&
          !inspect_resolve_file("auth_file", s->auth_file, auth_real, sizeof(auth_real)))
      {
        return EXIT_FAILURE;
      }
      if (s->redirects_file != NULL &&
          !inspect_resolve_file("redirects file", s->redirects_file, redir_real, sizeof(redir_real)))
      {
        return EXIT_FAILURE;
      }

      printf("  Docroot           : %s\n"
             "  Precompressed     : %s\n"
             "  Search            : %s\n"
             "  Redirects         : %s\n",
             s->docroot_real,
             s->allow_precompressed ? "enabled" : "disabled",
             s->enable_search ? "enabled" : "disabled",
             (s->redirects_file != NULL) ? redir_real : "(none)");
      if (s->auth_file != NULL)
      {
        printf("  Auth file         : %s (realm: \"%s\")\n", auth_real, s->auth_realm);
      }

      if (s->redirects_file != NULL)
      {
        s->redirects = redirects_load(s->redirects_file);
        if (s->redirects == NULL)
        {
          return EXIT_FAILURE;
        }
        redirects_stats_t rst;
        redirects_get_stats(s->redirects, &rst);
        printf("  Redirect rules    : %zu (%zu exact, %zu splat, %zu gone)\n",
               rst.total_rules,
               rst.exact_rules,
               rst.splat_rules,
               rst.gone_rules);
      }

      if (s->enable_search)
      {
        s->search_idx = search_build_index(s->docroot_real);
        if (s->search_idx == NULL)
        {
          fprintf(stderr, "Failed to build search index for '%s'\n", s->docroot_real);
          return EXIT_FAILURE;
        }
        warn_if_search_shadowed(s->docroot_real);
        search_stats_t st;
        search_get_stats(s->search_idx, &st);
        print_search_stats(s->docroot_real, &st);
      }
    }

    if (s->tls_cert != NULL)
    {
      printf("  TLS cert          : %s\n"
             "  TLS key           : %s\n",
             cert_real,
             key_real);
    }
    if (s->tls_client_ca != NULL)
    {
      printf("  TLS client CA     : %s\n", ca_real);
    }
  }

  if (test_input != NULL)
  {
    char host[CONFIG_MAX_HOST_LEN + 1];
    char path[HTTP_MAX_PATH];
    char query[HTTP_MAX_PATH];
    if (!parse_inspect_vhost_url(
            test_input, host, sizeof(host), path, sizeof(path), query, sizeof(query)))
    {
      return EXIT_FAILURE;
    }

    putchar('\n');
    const site_runtime_t *matched = find_site_for_host(sites, site_count, host);
    if (matched == NULL)
    {
      printf("Test: \"%s\" -> 421 Misdirected Request (unknown host '%s')\n", test_input, host);
      return EXIT_SUCCESS;
    }

    if (matched->is_redirect)
    {
      char loc[HTTP_MAX_LOCATION];
      if (http_build_domain_redirect(matched->redirect_url, path, query, loc, sizeof(loc)) != 0)
      {
        fprintf(stderr, "Test: \"%s\" -> error (Location exceeds max length)\n", test_input);
        return EXIT_FAILURE;
      }
      printf("Test: \"%s\" -> %d %s (site redirect)\n", test_input, matched->redirect_status, loc);
      return EXIT_SUCCESS;
    }

    if (matched->redirects != NULL)
    {
      redirect_match_t rmatch;
      int rc = redirects_match(matched->redirects, path, query[0] != '\0' ? query : NULL, &rmatch);
      if (rc < 0)
      {
        fprintf(stderr, "Test: \"%s\" -> error (Location exceeds max length)\n", test_input);
        return EXIT_FAILURE;
      }
      if (rc == 1)
      {
        if (rmatch.status == 410)
        {
          printf("Test: \"%s\" -> 410 Gone (line %zu)\n", test_input, rmatch.rule_line);
        }
        else
        {
          printf("Test: \"%s\" -> %d %s (line %zu)\n",
                 test_input,
                 rmatch.status,
                 rmatch.location,
                 rmatch.rule_line);
        }
        return EXIT_SUCCESS;
      }
    }

    if (matched->search_idx != NULL && strcmp(path, "/search") == 0)
    {
      char qbuf[HTTP_MAX_PATH];
      size_t limit = SEARCH_DEFAULT_LIMIT;
      if (!parse_search_query_params(query, qbuf, sizeof(qbuf), &limit))
      {
        fprintf(stderr, "Test: \"%s\" -> 400 Bad Request (invalid search query)\n", test_input);
        return EXIT_FAILURE;
      }
      if (!run_inspect_search_query(matched->search_idx, qbuf, limit))
      {
        return EXIT_FAILURE;
      }
      return EXIT_SUCCESS;
    }

    printf("Test: \"%s\" -> no match\n", test_input);
  }

  return EXIT_SUCCESS;
}

/*
 * Runs `bzot -I` dry-run inspection mode without opening any network socket:
 * validates and displays resolved config paths when -f is used, inspects the
 * search index and/or -r redirects file, and runs an optional `-t <input>` test.
 */
static int run_inspect_mode(const bzot_config_t *cfg,
                            const char *config_file,
                            const char *config_real,
                            const char *test_input)
{
  bool inspect_config = (config_file != NULL);
  bool inspect_redirects = (cfg->redirects_file != NULL);
  bool inspect_search = inspect_config
                            ? (cfg->enable_search || (!inspect_redirects && test_input != NULL))
                            : (cfg->enable_search || !inspect_redirects);

  if (inspect_config && cfg->tls_cert != NULL && !tls_is_supported())
  {
    fprintf(stderr,
            "TLS configured in '%s', but bzot was built without TLS support (TLS=0)\n",
            config_file);
    return EXIT_FAILURE;
  }

  char docroot_real[PATH_MAX] = "";
  if ((inspect_config || inspect_search) &&
      !resolve_docroot(cfg->docroot, docroot_real, inspect_config))
  {
    return EXIT_FAILURE;
  }

  if (inspect_config)
  {
    char tls_cert_real[PATH_MAX] = "";
    char tls_key_real[PATH_MAX] = "";
    char tls_ca_real[PATH_MAX] = "";
    char auth_real[PATH_MAX] = "";
    char redir_real[PATH_MAX] = "";

    if (cfg->tls_cert != NULL &&
        !inspect_resolve_file("tls_cert", cfg->tls_cert, tls_cert_real, sizeof(tls_cert_real)))
    {
      return EXIT_FAILURE;
    }
    if (cfg->tls_key != NULL &&
        !inspect_resolve_file("tls_key", cfg->tls_key, tls_key_real, sizeof(tls_key_real)))
    {
      return EXIT_FAILURE;
    }
    if (cfg->tls_client_ca != NULL &&
        !inspect_resolve_file(
            "tls_client_ca", cfg->tls_client_ca, tls_ca_real, sizeof(tls_ca_real)))
    {
      return EXIT_FAILURE;
    }
    if (cfg->auth_file != NULL &&
        !inspect_resolve_file("auth_file", cfg->auth_file, auth_real, sizeof(auth_real)))
    {
      return EXIT_FAILURE;
    }
    if (cfg->redirects_file != NULL &&
        !inspect_resolve_file(
            "redirects file", cfg->redirects_file, redir_real, sizeof(redir_real)))
    {
      return EXIT_FAILURE;
    }

    const char *conf_display =
        (config_real != NULL && config_real[0] != '\0') ? config_real : config_file;
    printf("Configuration inspection for %s:\n"
           "  Listen            : %s:%d (%s)\n"
           "  Docroot           : %s\n"
           "  User              : %s\n"
           "  Log mode          : %s\n"
           "  Server header     : %s\n"
           "  Precompressed     : %s\n"
           "  Search (-S)       : %s\n"
           "  Redirects         : %s\n",
           conf_display,
           cfg->bind_addr,
           cfg->port,
           (cfg->tls_cert != NULL) ? "https" : "http",
           docroot_real,
           (cfg->user != NULL) ? cfg->user : "(current)",
           config_log_mode_name(cfg->log_mode),
           (cfg->send_server_header && cfg->server_identity != NULL) ? cfg->server_identity
                                                                     : "(disabled)",
           cfg->enable_precompressed ? "enabled" : "disabled",
           cfg->enable_search ? "enabled" : "disabled",
           (cfg->redirects_file != NULL) ? redir_real : "(none)");
    if (cfg->tls_cert != NULL)
    {
      printf("  TLS cert          : %s\n"
             "  TLS key           : %s\n",
             tls_cert_real,
             tls_key_real);
    }
    if (cfg->tls_client_ca != NULL)
    {
      printf("  TLS client CA     : %s\n", tls_ca_real);
    }
    if (cfg->auth_file != NULL)
    {
      printf("  Auth file         : %s (realm: \"%s\")\n", auth_real, cfg->auth_realm);
    }
  }

  if (inspect_search)
  {
    if (inspect_config)
    {
      putchar('\n');
    }

    search_index_t *idx = search_build_index(docroot_real);
    if (idx == NULL)
    {
      fprintf(stderr, "Failed to build search index for '%s'\n", docroot_real);
      return EXIT_FAILURE;
    }

    warn_if_search_shadowed(docroot_real);

    search_stats_t st;
    search_get_stats(idx, &st);
    print_search_stats(docroot_real, &st);

    if (test_input != NULL)
    {
      size_t qlen = clamp_utf8_len(test_input, SEARCH_MAX_QUERY_BYTES);
      char qbuf[SEARCH_MAX_QUERY_BYTES + 1];
      memcpy(qbuf, test_input, qlen);
      qbuf[qlen] = '\0';
      if (!run_inspect_search_query(idx, qbuf, SEARCH_DEFAULT_LIMIT))
      {
        search_free(idx);
        return EXIT_FAILURE;
      }
    }

    search_free(idx);
  }

  if (inspect_redirects)
  {
    if (inspect_search || inspect_config)
    {
      putchar('\n');
    }

    redirect_table_t *tbl = redirects_load(cfg->redirects_file);
    if (tbl == NULL)
    {
      return EXIT_FAILURE;
    }

    char redir_real[PATH_MAX];
    const char *redir_display = (realpath(cfg->redirects_file, redir_real) != NULL)
                                    ? redir_real
                                    : cfg->redirects_file;

    redirects_stats_t rst;
    redirects_get_stats(tbl, &rst);
    printf("Redirects inspection for %s:\n"
           "  Total rules       : %zu\n"
           "  Exact rules       : %zu\n"
           "  Splat rules       : %zu\n"
           "  Gone (410) rules  : %zu\n"
           "  Load time         : %.2f ms\n",
           redir_display,
           rst.total_rules,
           rst.exact_rules,
           rst.splat_rules,
           rst.gone_rules,
           rst.load_ms);

    if (test_input != NULL)
    {
      if (test_input[0] != '/')
      {
        fprintf(stderr, "Test path '%s' must start with '/'\n", test_input);
        redirects_free(tbl);
        return EXIT_FAILURE;
      }

      char decoded_path[HTTP_MAX_PATH];
      char raw_query[HTTP_MAX_PATH];
      if (http_split_target(test_input,
                            strlen(test_input),
                            decoded_path,
                            sizeof(decoded_path),
                            raw_query,
                            sizeof(raw_query)) != 0)
      {
        fprintf(stderr, "Invalid test path '%s'\n", test_input);
        redirects_free(tbl);
        return EXIT_FAILURE;
      }

      redirect_match_t match;
      int rc = redirects_match(tbl, decoded_path, raw_query[0] != '\0' ? raw_query : NULL, &match);
      if (rc < 0)
      {
        fprintf(stderr, "Test: \"%s\" -> error (Location exceeds max length)\n", test_input);
        redirects_free(tbl);
        return EXIT_FAILURE;
      }
      if (rc == 0)
      {
        printf("Test: \"%s\" -> no match\n", test_input);
      }
      else if (match.status == 410)
      {
        printf("Test: \"%s\" -> 410 Gone (line %zu)\n", test_input, match.rule_line);
      }
      else
      {
        printf("Test: \"%s\" -> %d %s (line %zu)\n",
               test_input,
               match.status,
               match.location,
               match.rule_line);
      }
    }

    redirects_free(tbl);
  }

  return EXIT_SUCCESS;
}

/*
 * Handles GET/HEAD /search?q=...&limit=... queries against the shared search index,
 * validating query parameters, clamping query bytes/limits, and writing JSON.
 */
static int handle_search_request(net_conn_t *conn,
                                 const http_request_t *req,
                                 const search_index_t *search_idx,
                                 const char *server_header,
                                 bool is_private)
{
  bool is_head = (req->method == HTTP_METHOD_HEAD);

  char qbuf[HTTP_MAX_PATH];
  size_t limit = SEARCH_DEFAULT_LIMIT;
  if (!parse_search_query_params(req->query, qbuf, sizeof(qbuf), &limit))
  {
    http_send_error(conn, 400, NULL, is_head, server_header, is_private);
    return 400;
  }

  search_results_t results;
  if (search_query(search_idx, qbuf, limit, &results) != 0)
  {
    http_send_error(conn, 500, NULL, is_head, server_header, is_private);
    return 500;
  }

  int status = http_send_search_json(conn, qbuf, &results, is_head, server_header, is_private);
  search_results_free(&results);
  return status;
}

/*
 * Handles a single client connection: applies I/O timeouts, runs the TLS
 * handshake if enabled, reads HTTP request headers up to MAX_REQUEST_SIZE,
 * rejects oversized headers with 431, parses the request, routes Host / SNI in
 * virtual-host mode (421 on mismatch or unknown host), and dispatches in
 * strict precedence order:
 * Domain Redirect -> Basic Auth -> Redirects -> /search -> Static files.
 */
static void handle_connection(int sockfd,
                              const char *client_ip,
                              const site_runtime_t *sites,
                              size_t site_count,
                              bool vhost_mode,
                              const char *server_header,
                              tls_ctx_t *tls_ctx,
                              const char *config_real,
                              log_mode_t log_mode)
{
  const char *log_host = vhost_mode ? "-" : NULL;
  net_set_timeouts(sockfd, IO_TIMEOUT_SEC);
  arm_worker_deadline(
      REQUEST_DEADLINE_SEC, log_mode, client_ip, log_host, 408, "-", "(request-deadline)");

  net_conn_t conn = {.fd = sockfd, .tls = NULL};
  if (tls_ctx != NULL)
  {
    conn.tls = tls_accept(tls_ctx, sockfd);
    if (conn.tls == NULL)
    {
      close(sockfd);
      return;
    }
  }

  char buffer[MAX_REQUEST_SIZE + 1];
  size_t total_read = 0;
  bool headers_complete = false;
  bool null_byte_seen = false;

  while (total_read < MAX_REQUEST_SIZE)
  {
    ssize_t n = net_conn_read(&conn, buffer + total_read, MAX_REQUEST_SIZE - total_read);
    if (n <= 0)
    {
      break;
    }

    size_t prev_read = total_read;
    total_read += (size_t)n;
    buffer[total_read] = '\0';

    /*
     * Scan only across the newly read boundary (O(N) total). Check for CRLFCRLF
     * first so trailing bytes after headers are ignored; if CRLFCRLF was not
     * reached, reject any embedded NUL byte immediately instead of stalling 10s.
     */
    size_t scan_off = (prev_read >= 3) ? (prev_read - 3) : 0;
    if (strstr(buffer + scan_off, "\r\n\r\n") != NULL)
    {
      headers_complete = true;
      break;
    }
    if (memchr(buffer + prev_read, '\0', (size_t)n) != NULL)
    {
      null_byte_seen = true;
      break;
    }
  }

  /* Request phase over (complete, oversized, or client gone): bound the reply phase */
  arm_worker_deadline(
      RESPONSE_DEADLINE_SEC, log_mode, client_ip, log_host, 408, "-", "(response-deadline)");

  if (!headers_complete)
  {
    if (null_byte_seen)
    {
      http_send_error(&conn, 400, NULL, false, server_header, false);
      access_log(log_mode, client_ip, log_host, 400, NULL, NULL);
    }
    else if (total_read == MAX_REQUEST_SIZE)
    {
      http_send_error(&conn, 431, NULL, false, server_header, false);
      access_log(log_mode, client_ip, log_host, 431, NULL, NULL);
      if (conn.tls == NULL)
      {
        shutdown(sockfd, SHUT_WR);
        char drain[1024];
        size_t drained = 0;
        while (drained < MAX_DRAIN_BYTES)
        {
          ssize_t r = recv(sockfd, drain, sizeof(drain), MSG_DONTWAIT);
          if (r <= 0)
          {
            break;
          }
          drained += (size_t)r;
        }
      }
    }
    mem_secure_zero(buffer, total_read);
    net_conn_close(&conn);
    return;
  }

  http_request_t req;
  int parse_err = http_parse_request(buffer, &req);
  mem_secure_zero(buffer, total_read);
  if (parse_err != 0)
  {
    mem_secure_zero(req.authorization, sizeof(req.authorization));
    http_send_error(&conn, parse_err, NULL, false, server_header, false);
    access_log(log_mode, client_ip, log_host, parse_err, NULL, NULL);
    net_conn_close(&conn);
    return;
  }

  bool is_head = (req.method == HTTP_METHOD_HEAD);
  const char *method_str = (req.method_name[0] != '\0') ? req.method_name : "-";
  const site_runtime_t *site = &sites[0];
  char norm_host[CONFIG_MAX_HOST_LEN + 1];

  if (vhost_mode)
  {
    if (!config_normalize_host(req.host, norm_host, sizeof(norm_host), true))
    {
      mem_secure_zero(req.authorization, sizeof(req.authorization));
      http_send_error(&conn, 421, NULL, is_head, server_header, false);
      access_log(log_mode, client_ip, "-", 421, method_str, req.path);
      net_conn_close(&conn);
      return;
    }
    log_host = norm_host;

    if (conn.tls != NULL)
    {
      const char *sni = tls_conn_servername(conn.tls);
      if (sni == NULL || strcmp(sni, norm_host) != 0)
      {
        mem_secure_zero(req.authorization, sizeof(req.authorization));
        http_send_error(&conn, 421, NULL, is_head, server_header, false);
        access_log(log_mode, client_ip, log_host, 421, method_str, req.path);
        net_conn_close(&conn);
        return;
      }
    }

    site = find_site_for_host(sites, site_count, norm_host);
    if (site == NULL)
    {
      mem_secure_zero(req.authorization, sizeof(req.authorization));
      http_send_error(&conn, 421, NULL, is_head, server_header, false);
      access_log(log_mode, client_ip, log_host, 421, method_str, req.path);
      net_conn_close(&conn);
      return;
    }
  }

  if (site->is_redirect)
  {
    mem_secure_zero(req.authorization, sizeof(req.authorization));
    char location[HTTP_MAX_LOCATION];
    int out_status = site->redirect_status;
    if (http_build_domain_redirect(site->redirect_url, req.path, req.query, location, sizeof(location)) ==
        0)
    {
      http_send_redirect(&conn, out_status, location, server_header, false);
    }
    else
    {
      out_status = 400;
      http_send_error(&conn, out_status, NULL, is_head, server_header, false);
    }
    access_log(log_mode, client_ip, log_host, out_status, method_str, req.path);
    net_conn_close(&conn);
    return;
  }

  /* Verify Basic Auth before path resolution so unauthenticated callers cannot probe paths */
  bool is_private = (site->auth_store != NULL);
  if (is_private && !auth_verify_header(site->auth_store, req.authorization))
  {
    mem_secure_zero(req.authorization, sizeof(req.authorization));
    http_send_unauthorized(&conn, site->auth_realm, is_head, server_header);
    access_log(log_mode, client_ip, log_host, 401, method_str, req.path);
    net_conn_close(&conn);
    return;
  }
  mem_secure_zero(req.authorization, sizeof(req.authorization));

  if (site->redirects != NULL)
  {
    redirect_match_t rmatch;
    int rrc = redirects_match(
        site->redirects, req.path, req.query[0] != '\0' ? req.query : NULL, &rmatch);
    if (rrc == 1)
    {
      if (rmatch.status == 410)
      {
        http_send_gone(&conn, site->docroot_real, is_head, server_header, is_private);
      }
      else
      {
        http_send_redirect(&conn, rmatch.status, rmatch.location, server_header, is_private);
      }
      access_log(log_mode, client_ip, log_host, rmatch.status, method_str, req.path);
      net_conn_close(&conn);
      return;
    }
    if (rrc < 0)
    {
      http_send_error(&conn, 400, NULL, is_head, server_header, is_private);
      access_log(log_mode, client_ip, log_host, 400, method_str, req.path);
      net_conn_close(&conn);
      return;
    }
  }

  /*
   * Enforce GET/HEAD after 400/421/domain-redirect/401/_redirects so 307/308
   * redirects, virtual-host rejection, and Basic Auth work on all methods.
   */
  if (req.method == HTTP_METHOD_OTHER)
  {
    http_send_error(&conn, 405, NULL, false, server_header, is_private);
    access_log(log_mode, client_ip, log_host, 405, method_str, req.path);
    net_conn_close(&conn);
    return;
  }

  if (site->search_idx != NULL && strcmp(req.path, "/search") == 0)
  {
    int status = handle_search_request(&conn, &req, site->search_idx, server_header, is_private);
    access_log(log_mode, client_ip, log_host, status, method_str, req.path);
    net_conn_close(&conn);
    return;
  }

  char resolved_path[PATH_MAX];
  bool needs_redirect = false;
  int status = http_resolve_path(
      site->docroot_real, req.path, resolved_path, sizeof(resolved_path), &needs_redirect);

  if (status == 301 && needs_redirect)
  {
    char location[HTTP_MAX_LOCATION];
    if (http_build_location(req.path, req.query, location, sizeof(location)) == 0)
    {
      http_send_redirect(&conn, 301, location, server_header, is_private);
    }
    else
    {
      status = 400;
      http_send_error(&conn, status, NULL, is_head, server_header, is_private);
    }
  }
  else if (status == 200)
  {
    if (is_protected_runtime_path(resolved_path, config_real, sites, site_count))
    {
      status = 404;
      http_send_error(&conn, status, site->docroot_real, is_head, server_header, is_private);
    }
    else
    {
      status = http_serve_file(&conn,
                               site->docroot_real,
                               resolved_path,
                               &req,
                               server_header,
                               is_private,
                               site->allow_precompressed);
    }
  }
  else
  {
    http_send_error(&conn, status, site->docroot_real, is_head, server_header, is_private);
  }

  access_log(log_mode, client_ip, log_host, status, method_str, req.path);
  net_conn_close(&conn);
}

int main(int argc, char **argv)
{
  bzot_config_t cfg = BZOT_DEFAULT_CONFIG;
  bzot_config_t cli_cfg = BZOT_DEFAULT_CONFIG;
  const char *config_file = NULL;
  const char *passwd_user = NULL;
  bool inspect_mode = false;
  const char *inspect_test = NULL;

  bool cli_set_port = false;
  bool cli_set_docroot = false;
  bool cli_set_bind = false;
  bool cli_set_server = false;
  bool cli_set_tls_cert = false;
  bool cli_set_tls_key = false;
  bool cli_set_tls_client_ca = false;
  bool cli_set_auth_file = false;
  bool cli_set_auth_realm = false;
  bool cli_set_user = false;
  bool cli_set_search = false;
  bool cli_set_redirects = false;
  bool cli_set_precompressed = false;
  bool cli_set_log = false;

  int opt;
  while ((opt = getopt(argc, argv, "f:p:d:b:s:c:k:a:A:R:P:u:Sr:It:ZL:vh")) != -1)
  {
    switch (opt)
    {
    case 'f':
      config_file = optarg;
      break;
    case 'p':
      if (!config_parse_port(optarg, &cli_cfg.port))
      {
        fprintf(stderr, "Invalid port: %s\n", optarg);
        return EXIT_FAILURE;
      }
      cli_set_port = true;
      break;
    case 'd':
      cli_cfg.docroot = optarg;
      cli_set_docroot = true;
      break;
    case 'b':
      if (!config_validate_bind_addr(optarg))
      {
        fprintf(stderr, "Invalid bind address: %s\n", optarg);
        return EXIT_FAILURE;
      }
      cli_cfg.bind_addr = optarg;
      cli_set_bind = true;
      break;
    case 's':
      if (optarg[0] == '\0')
      {
        cli_cfg.send_server_header = false;
        cli_cfg.server_identity = NULL;
      }
      else
      {
        if (!config_validate_server_id(optarg))
        {
          fprintf(stderr,
                  "Invalid server_id: must be printable ASCII, at most %d chars\n",
                  CONFIG_MAX_SERVER_ID_LEN);
          return EXIT_FAILURE;
        }
        cli_cfg.send_server_header = true;
        cli_cfg.server_identity = optarg;
      }
      cli_set_server = true;
      break;
    case 'c':
      cli_cfg.tls_cert = optarg;
      cli_set_tls_cert = true;
      break;
    case 'k':
      cli_cfg.tls_key = optarg;
      cli_set_tls_key = true;
      break;
    case 'a':
      cli_cfg.tls_client_ca = optarg;
      cli_set_tls_client_ca = true;
      break;
    case 'A':
      cli_cfg.auth_file = optarg;
      cli_set_auth_file = true;
      break;
    case 'R':
      cli_cfg.auth_realm = optarg;
      cli_set_auth_realm = true;
      break;
    case 'P':
      passwd_user = optarg;
      break;
    case 'u':
      cli_cfg.user = optarg;
      cli_set_user = true;
      break;
    case 'S':
      cli_cfg.enable_search = true;
      cli_set_search = true;
      break;
    case 'r':
      cli_cfg.redirects_file = optarg;
      cli_set_redirects = true;
      break;
    case 'I':
      inspect_mode = true;
      break;
    case 't':
      inspect_test = optarg;
      break;
    case 'Z':
      cli_cfg.enable_precompressed = false;
      cli_set_precompressed = true;
      break;
    case 'L':
      if (!config_parse_log_mode(optarg, &cli_cfg.log_mode))
      {
        fprintf(stderr,
                "Invalid log mode '%s': expected anon, errors, none, or full\n",
                optarg);
        return EXIT_FAILURE;
      }
      cli_set_log = true;
      break;
    case 'v':
      printf("bzot %s%s\n", BZOT_VERSION, tls_is_supported() ? " (+tls)" : "");
      return EXIT_SUCCESS;
    case 'h':
      print_usage(argv[0]);
      return EXIT_SUCCESS;
    default:
      print_usage(argv[0]);
      return EXIT_FAILURE;
    }
  }

  if (config_file != NULL && passwd_user != NULL)
  {
    fprintf(stderr, "-f and -P cannot be used together\n");
    return EXIT_FAILURE;
  }
  if (inspect_mode && passwd_user != NULL)
  {
    fprintf(stderr, "-I and -P cannot be used together\n");
    return EXIT_FAILURE;
  }
  if (inspect_test != NULL && !inspect_mode)
  {
    fprintf(stderr, "-t <input> requires -I\n");
    return EXIT_FAILURE;
  }

  if (passwd_user != NULL)
  {
    return run_passwd_mode(passwd_user, cli_cfg.auth_file);
  }

  int exit_code = EXIT_FAILURE;
  int server_sockfd = -1;
  tls_ctx_t *tls_ctx = NULL;
  site_runtime_t *sites = NULL;
  size_t site_count = 0;
  config_doc_t *conf_doc = NULL;
  char config_real[PATH_MAX] = "";
  bool conf_realm_set = false;
  if (config_file != NULL)
  {
    conf_doc = config_load(config_file);
    if (conf_doc == NULL)
    {
      goto cleanup;
    }
    if (!resolve_protected_path("config file", config_file, config_real))
    {
      goto cleanup;
    }
    config_apply(conf_doc, &cfg, &conf_realm_set);
  }

  size_t conf_sites = config_site_count(conf_doc);
  bool vhost_mode = (conf_sites > 0);

  if (vhost_mode)
  {
    const struct
    {
      bool set;
      const char *flag;
    } site_cli[] = {
        {cli_set_docroot, "-d"},
        {cli_set_search, "-S"},
        {cli_set_redirects, "-r"},
        {cli_set_auth_file, "-A"},
        {cli_set_auth_realm, "-R"},
        {cli_set_precompressed, "-Z"},
    };
    for (size_t i = 0; i < sizeof(site_cli) / sizeof(site_cli[0]); i++)
    {
      if (site_cli[i].set)
      {
        fprintf(stderr,
                "Option %s cannot be used when [site] sections are defined in '%s'; "
                "configure it inside each [site] section instead\n",
                site_cli[i].flag,
                config_file);
        goto cleanup;
      }
    }
  }

  /* CLI flags always take precedence over [server] values regardless of argument order. */
  if (cli_set_port)
  {
    cfg.port = cli_cfg.port;
  }
  if (cli_set_docroot)
  {
    cfg.docroot = cli_cfg.docroot;
  }
  if (cli_set_bind)
  {
    cfg.bind_addr = cli_cfg.bind_addr;
  }
  if (cli_set_server)
  {
    cfg.send_server_header = cli_cfg.send_server_header;
    cfg.server_identity = cli_cfg.server_identity;
  }
  if (cli_set_tls_cert)
  {
    cfg.tls_cert = cli_cfg.tls_cert;
  }
  if (cli_set_tls_key)
  {
    cfg.tls_key = cli_cfg.tls_key;
  }
  if (cli_set_tls_client_ca)
  {
    cfg.tls_client_ca = cli_cfg.tls_client_ca;
  }
  if (cli_set_auth_file)
  {
    cfg.auth_file = cli_cfg.auth_file;
  }
  if (cli_set_auth_realm)
  {
    cfg.auth_realm = cli_cfg.auth_realm;
  }
  if (cli_set_user)
  {
    cfg.user = cli_cfg.user;
  }
  if (cli_set_search)
  {
    cfg.enable_search = cli_cfg.enable_search;
  }
  if (cli_set_redirects)
  {
    cfg.redirects_file = cli_cfg.redirects_file;
  }
  if (cli_set_precompressed)
  {
    cfg.enable_precompressed = cli_cfg.enable_precompressed;
  }
  if (cli_set_log)
  {
    cfg.log_mode = cli_cfg.log_mode;
  }

  if ((cfg.tls_cert != NULL) != (cfg.tls_key != NULL))
  {
    fprintf(stderr, "Both -c <cert.pem> and -k <key.pem> must be provided to enable TLS\n");
    goto cleanup;
  }

  if (!vhost_mode)
  {
    bool realm_set = conf_realm_set || cli_set_auth_realm;
    if (cfg.tls_client_ca != NULL && cfg.tls_cert == NULL)
    {
      fprintf(stderr, "-a <client_ca.pem> requires TLS (-c and -k)\n");
      goto cleanup;
    }
    if (realm_set && cfg.auth_file == NULL)
    {
      fprintf(stderr, "-R <realm> requires -A <auth_file>\n");
      goto cleanup;
    }
    if (cfg.auth_file != NULL && !auth_validate_realm(cfg.auth_realm))
    {
      fprintf(stderr,
              "Invalid realm: must be 1..%d printable ASCII chars without '\"' or '\\\\'\n",
              AUTH_MAX_REALM_LEN);
      goto cleanup;
    }
    if (inspect_test != NULL && cfg.enable_search && cfg.redirects_file != NULL)
    {
      fprintf(stderr, "-t <input> cannot be combined with both -S and -r; test one at a time\n");
      goto cleanup;
    }
  }

  site_count = vhost_mode ? conf_sites : 1;
  sites = calloc(site_count, sizeof(*sites));
  if (sites == NULL)
  {
    goto cleanup;
  }

  size_t tls_enabled_sites = 0;
  bool any_client_ca = (cfg.tls_client_ca != NULL);
  if (!vhost_mode)
  {
    sites[0].docroot_cfg = cfg.docroot;
    sites[0].enable_search = cfg.enable_search;
    sites[0].redirects_file = cfg.redirects_file;
    sites[0].auth_file = cfg.auth_file;
    sites[0].auth_realm = cfg.auth_realm;
    sites[0].allow_precompressed = cfg.enable_precompressed;
    sites[0].tls_cert = cfg.tls_cert;
    sites[0].tls_key = cfg.tls_key;
    sites[0].tls_client_ca = cfg.tls_client_ca;
    if (sites[0].tls_cert != NULL)
    {
      tls_enabled_sites = 1;
    }
  }
  else
  {
    for (size_t i = 0; i < site_count; i++)
    {
      const config_site_t *cs = config_site_at(conf_doc, i);
      site_runtime_t *dst = &sites[i];
      dst->host_count = cs->host_count;
      for (size_t h = 0; h < cs->host_count; h++)
      {
        dst->hosts[h] = cs->hosts[h];
      }
      dst->is_redirect = (cs->redirect_url != NULL);
      dst->redirect_url = cs->redirect_url;
      dst->redirect_status = cs->redirect_status;
      dst->docroot_cfg = cs->docroot;
      dst->enable_search = cs->enable_search;
      dst->redirects_file = cs->redirects_file;
      dst->auth_file = cs->auth_file;
      dst->auth_realm = cs->auth_realm;
      dst->allow_precompressed = cs->enable_precompressed;
      dst->tls_cert = (cs->tls_cert != NULL) ? cs->tls_cert : cfg.tls_cert;
      dst->tls_key = (cs->tls_key != NULL) ? cs->tls_key : cfg.tls_key;
      dst->tls_client_ca = (cs->tls_client_ca != NULL) ? cs->tls_client_ca : cfg.tls_client_ca;
      if (dst->tls_cert != NULL)
      {
        tls_enabled_sites++;
      }
      if (dst->tls_client_ca != NULL)
      {
        any_client_ca = true;
      }
    }
    if (tls_enabled_sites > 0 && tls_enabled_sites < site_count)
    {
      fprintf(stderr,
              "Cannot mix HTTP and HTTPS across [site] sections; enable TLS on all sites or none\n");
      goto cleanup;
    }
    if (tls_enabled_sites == 0 && any_client_ca)
    {
      fprintf(stderr, "-a <client_ca.pem> requires TLS (-c and -k)\n");
      goto cleanup;
    }
  }

  bool use_tls = (tls_enabled_sites == site_count);

  if (inspect_mode)
  {
    exit_code = vhost_mode ? run_inspect_vhosts(
                                 &cfg, config_file, config_real, sites, site_count, use_tls, inspect_test)
                           : run_inspect_mode(&cfg, config_file, config_real, inspect_test);
    goto cleanup;
  }

  /* Never serve requests as root: a single bug would then mean full system compromise */
  if (geteuid() == 0 && cfg.user == NULL)
  {
    fprintf(stderr,
            "Refusing to run as root: pass -u <user> to drop privileges after binding\n");
    goto cleanup;
  }

  const char *server_header = cfg.send_server_header ? cfg.server_identity : NULL;

  for (size_t i = 0; i < site_count; i++)
  {
    if (!sites[i].is_redirect && !resolve_docroot(sites[i].docroot_cfg, sites[i].docroot_real, false))
    {
      goto cleanup;
    }
  }

  /*
   * Load TLS cert/private key and Basic Auth credentials before dropping
   * privileges, since both files are typically mode 0600 owned by root.
   */
  if (use_tls)
  {
    if (vhost_mode)
    {
      tls_ctx = tls_init_sni(cfg.tls_cert, cfg.tls_key, cfg.tls_client_ca);
      if (tls_ctx == NULL)
      {
        goto cleanup;
      }
      for (size_t i = 0; i < site_count; i++)
      {
        for (size_t h = 0; h < sites[i].host_count; h++)
        {
          if (!tls_add_sni_host(tls_ctx,
                                sites[i].hosts[h],
                                sites[i].tls_cert,
                                sites[i].tls_key,
                                sites[i].tls_client_ca))
          {
            goto cleanup;
          }
        }
      }
    }
    else
    {
      tls_ctx = tls_init(sites[0].tls_cert, sites[0].tls_key, sites[0].tls_client_ca);
      if (tls_ctx == NULL)
      {
        goto cleanup;
      }
    }
  }

  for (size_t i = 0; i < site_count; i++)
  {
    site_runtime_t *s = &sites[i];
    if (!s->is_redirect && s->auth_file != NULL)
    {
      s->auth_store = auth_load(s->auth_file);
      if (s->auth_store == NULL)
      {
        goto cleanup;
      }
    }
    /* Resolve canonical paths before dropping root so they can be hidden over HTTP. */
    if (!resolve_protected_path("tls_cert", s->tls_cert, s->tls_cert_real) ||
        !resolve_protected_path("tls_key", s->tls_key, s->tls_key_real) ||
        !resolve_protected_path("tls_client_ca", s->tls_client_ca, s->tls_client_ca_real) ||
        (!s->is_redirect && !resolve_protected_path("auth_file", s->auth_file, s->auth_real)))
    {
      goto cleanup;
    }
  }

  if (!setup_signals())
  {
    fprintf(stderr, "Failed to setup signal handlers: %s\n", strerror(errno));
    goto cleanup;
  }

  server_sockfd = socket(AF_INET, SOCK_STREAM, 0);
  if (server_sockfd == -1)
  {
    fprintf(stderr, "Can't open server socket: %s\n", strerror(errno));
    goto cleanup;
  }

  /*
   * SO_REUSEADDR only (allows quick restarts with sockets in TIME_WAIT).
   * SO_REUSEPORT is deliberately not set: it would let a second instance bind
   * the same port and silently receive part of the traffic.
   */
  net_set_sock_opt(server_sockfd, SO_REUSEADDR, true);

  struct sockaddr_in server;
  memset(&server, 0, sizeof(server));
  server.sin_family = AF_INET;
  server.sin_port = htons((uint16_t)cfg.port);
  if (inet_pton(AF_INET, cfg.bind_addr, &server.sin_addr) != 1)
  {
    fprintf(stderr, "Invalid bind address: %s\n", cfg.bind_addr);
    goto cleanup;
  }

  if (bind(server_sockfd, (struct sockaddr *)&server, sizeof(server)) == -1)
  {
    fprintf(stderr, "Bind failed on %s:%d: %s\n", cfg.bind_addr, cfg.port, strerror(errno));
    goto cleanup;
  }

  if (listen(server_sockfd, LISTEN_BACKLOG) == -1)
  {
    fprintf(stderr, "Listen failed on endpoint socket: %s\n", strerror(errno));
    goto cleanup;
  }

  /* Drop root privileges after privileged bind(), TLS key loading, and auth loading */
  if (cfg.user != NULL && !drop_privileges(cfg.user))
  {
    goto cleanup;
  }

  for (size_t i = 0; i < site_count; i++)
  {
    site_runtime_t *s = &sites[i];
    if (s->is_redirect)
    {
      continue;
    }
    if (s->enable_search)
    {
      s->search_idx = search_build_index(s->docroot_real);
      if (s->search_idx == NULL)
      {
        fprintf(stderr, "Failed to build search index for '%s'\n", s->docroot_real);
        goto cleanup;
      }
      warn_if_search_shadowed(s->docroot_real);
    }
    /*
     * Load redirects after privilege drop so startup and SIGHUP reloads run
     * with identical permissions. Load before realpath() so O_NOFOLLOW rejects
     * symlinks first.
     */
    if (s->redirects_file != NULL)
    {
      s->redirects = redirects_load(s->redirects_file);
      if (s->redirects == NULL)
      {
        goto cleanup;
      }
      if (!resolve_protected_path("redirects file", s->redirects_file, s->redirects_real))
      {
        goto cleanup;
      }
    }
  }

  if (!vhost_mode)
  {
    printf("bzot %s serving %s on %s://%s:%d%s%s\n",
           BZOT_VERSION,
           sites[0].docroot_real,
           tls_ctx ? "https" : "http",
           cfg.bind_addr,
           cfg.port,
           sites[0].tls_client_ca ? " (client certificates required)" : "",
           sites[0].auth_store ? " (basic auth enabled)" : "");
    if (sites[0].search_idx != NULL)
    {
      printf("Search index ready: %zu docs, %zu terms\n",
             search_doc_count(sites[0].search_idx),
             search_term_count(sites[0].search_idx));
    }
    if (sites[0].redirects != NULL)
    {
      redirects_stats_t rst;
      redirects_get_stats(sites[0].redirects, &rst);
      printf("Redirects loaded: %zu rules (%zu exact, %zu splat, %zu gone)\n",
             rst.total_rules,
             rst.exact_rules,
             rst.splat_rules,
             rst.gone_rules);
    }
  }
  else
  {
    printf("bzot %s serving %zu virtual host(s) on %s://%s:%d...\n",
           BZOT_VERSION,
           site_count,
           tls_ctx ? "https" : "http",
           cfg.bind_addr,
           cfg.port);
    for (size_t i = 0; i < site_count; i++)
    {
      const site_runtime_t *s = &sites[i];
      printf("  [%s", s->hosts[0]);
      for (size_t h = 1; h < s->host_count; h++)
      {
        printf(" %s", s->hosts[h]);
      }
      if (s->is_redirect)
      {
        printf("] -> %d %s\n", s->redirect_status, s->redirect_url);
      }
      else
      {
        printf("] -> %s%s%s%s\n",
               s->docroot_real,
               s->search_idx ? " (+search)" : "",
               s->redirects ? " (+redirects)" : "",
               s->auth_store ? " (+auth)" : "");
      }
    }
  }
  fflush(stdout);

  time_t last_accept_error_log = 0;

  while (running)
  {
    if (reload_index)
    {
      reload_index = 0;
      for (size_t i = 0; i < site_count; i++)
      {
        site_runtime_t *s = &sites[i];
        if (s->is_redirect)
        {
          continue;
        }
        if (s->enable_search)
        {
          search_index_t *next_idx = search_build_index(s->docroot_real);
          if (next_idx != NULL)
          {
            search_free(s->search_idx);
            s->search_idx = next_idx;
            search_stats_t st;
            search_get_stats(s->search_idx, &st);
            if (vhost_mode)
            {
              printf("[%s] Search index reloaded: %zu docs, %zu terms (%.2f ms)\n",
                     s->hosts[0],
                     st.doc_count,
                     st.term_count,
                     st.build_ms);
            }
            else
            {
              printf("Search index reloaded: %zu docs, %zu terms (%.2f ms)\n",
                     st.doc_count,
                     st.term_count,
                     st.build_ms);
            }
            fflush(stdout);
          }
          else
          {
            fprintf(stderr,
                    "Failed to reload search index for '%s'; keeping previous index\n",
                    s->docroot_real);
          }
        }
        if (s->redirects_file != NULL)
        {
          redirect_table_t *next_redirects = redirects_load(s->redirects_file);
          char next_redir_real[PATH_MAX];
          if (next_redirects != NULL &&
              resolve_protected_path("redirects file", s->redirects_file, next_redir_real))
          {
            redirects_free(s->redirects);
            s->redirects = next_redirects;
            memcpy(s->redirects_real, next_redir_real, strlen(next_redir_real) + 1);
            redirects_stats_t rst;
            redirects_get_stats(s->redirects, &rst);
            if (vhost_mode)
            {
              printf("[%s] Redirects reloaded: %zu rules (%.2f ms)\n",
                     s->hosts[0],
                     rst.total_rules,
                     rst.load_ms);
            }
            else
            {
              printf("Redirects reloaded: %zu rules (%.2f ms)\n", rst.total_rules, rst.load_ms);
            }
            fflush(stdout);
          }
          else
          {
            redirects_free(next_redirects);
            fprintf(stderr,
                    "Failed to reload redirects file '%s'; keeping previous rules\n",
                    s->redirects_file);
          }
        }
      }
    }

    /*
     * Poll with a short timeout before accept() so a SIGTERM arriving between
     * the while(running) check and accept() cannot leave the server blocked.
     */
    struct pollfd pfd = {.fd = server_sockfd, .events = POLLIN};
    int ready = poll(&pfd, 1, 200);
    if (ready <= 0)
    {
      continue;
    }

    struct sockaddr_in client;
    socklen_t client_len = sizeof(client);
    memset(&client, 0, sizeof(client));

    int client_sockfd = accept(server_sockfd, (struct sockaddr *)&client, &client_len);
    if (client_sockfd == -1)
    {
      if (errno == EINTR || errno == ECONNABORTED || errno == EAGAIN || errno == EWOULDBLOCK)
      {
        continue;
      }
      int accept_errno = errno;
      /* Rate-limit the log: these errors repeat on every loop iteration */
      time_t now = time(NULL);
      if (now != last_accept_error_log)
      {
        fprintf(stderr, "Accept failed on server socket: %s\n", strerror(accept_errno));
        last_accept_error_log = now;
      }
      /*
       * Out of descriptors/memory: the pending connection stays queued, so
       * poll() would return immediately and spin at 100% CPU. Back off.
       */
      if (accept_errno == EMFILE || accept_errno == ENFILE || accept_errno == ENOBUFS ||
          accept_errno == ENOMEM)
      {
        poll(NULL, 0, 100);
      }
      continue;
    }

    char client_ip[INET_ADDRSTRLEN];
    if (inet_ntop(AF_INET, &client.sin_addr, client_ip, sizeof(client_ip)) == NULL)
    {
      strcpy(client_ip, "-");
    }

#if USE_MULTIPROCESS
    sigset_t mask, oldmask;
    sigemptyset(&mask);
    sigaddset(&mask, SIGCHLD);
    sigprocmask(SIG_BLOCK, &mask, &oldmask);

    if (active_workers >= MAX_WORKERS)
    {
      sigprocmask(SIG_SETMASK, &oldmask, NULL);
      if (tls_ctx == NULL)
      {
        net_conn_t busy_conn = {.fd = client_sockfd, .tls = NULL};
        net_set_timeouts(client_sockfd, 2);
        http_send_error(&busy_conn, 503, NULL, false, server_header, false);
      }
      access_log(cfg.log_mode, client_ip, vhost_mode ? "-" : NULL, 503, NULL, NULL);
      close(client_sockfd);
      continue;
    }

    pid_t child_pid = fork();
    if (child_pid == -1)
    {
      sigprocmask(SIG_SETMASK, &oldmask, NULL);
      fprintf(stderr, "Fork failed on accept: %s\n", strerror(errno));
      close(client_sockfd);
      continue;
    }

    if (child_pid == 0)
    {
      sigprocmask(SIG_SETMASK, &oldmask, NULL);
      setup_worker_deadline();
      close(server_sockfd);
      handle_connection(client_sockfd,
                        client_ip,
                        sites,
                        site_count,
                        vhost_mode,
                        server_header,
                        tls_ctx,
                        config_real,
                        cfg.log_mode);
      _exit(0);
    }
    else
    {
      active_workers++;
      sigprocmask(SIG_SETMASK, &oldmask, NULL);
      close(client_sockfd);
    }
#else
    handle_connection(client_sockfd,
                      client_ip,
                      sites,
                      site_count,
                      vhost_mode,
                      server_header,
                      tls_ctx,
                      config_real,
                      cfg.log_mode);
#endif
  }

  exit_code = EXIT_SUCCESS;
  puts("bzot shutting down.");

cleanup:
  free_runtime_sites(sites, site_count);
  if (server_sockfd >= 0)
  {
    close(server_sockfd);
  }
  tls_shutdown(tls_ctx);
  config_free(conf_doc);
  return exit_code;
}
