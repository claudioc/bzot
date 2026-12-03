/**
 * Bzot - The useless HTTP server
 * lib/config.h: Runtime configuration struct and compile-time defaults.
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
#ifndef BZOT_CONFIG_H
#define BZOT_CONFIG_H

#include "version.h"

#include <stdbool.h>
#include <stddef.h>

typedef enum {
  LOG_MODE_ANON = 0,
  LOG_MODE_NONE = 1,
  LOG_MODE_ERRORS = 2,
  LOG_MODE_FULL = 3
} log_mode_t;

/*
 * Runtime configuration for bzot. Initialized from BZOT_DEFAULT_CONFIG and
 * overridden by CLI flags (and in the future, an optional config file).
 */
typedef struct {
  int port;
  const char *docroot;
  const char *bind_addr;
  bool send_server_header;
  const char *server_identity;
  const char *tls_cert;
  const char *tls_key;
  const char *tls_client_ca;
  const char *auth_file;
  const char *auth_realm;
  const char *user;
  bool enable_search;
  const char *redirects_file;
  bool enable_precompressed;
  log_mode_t log_mode;
} bzot_config_t;

static const bzot_config_t BZOT_DEFAULT_CONFIG = {
    .port = 8081,
    .docroot = ".",
    .bind_addr = "127.0.0.1",
    .send_server_header = true,
    .server_identity = "bzot/" BZOT_VERSION,
    .tls_cert = NULL,
    .tls_key = NULL,
    .tls_client_ca = NULL,
    .auth_file = NULL,
    .auth_realm = "Restricted",
    .user = NULL,
    .enable_search = false,
    .redirects_file = NULL,
    .enable_precompressed = true,
    .log_mode = LOG_MODE_ANON,
};

#endif /* BZOT_CONFIG_H */
