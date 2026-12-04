/**
 * Bzot - Built with Zero Overhead & Tracking
 * lib/mem.h: Hardened secret-wiping helper resilient to dead-store elimination
 *            and shared 64-bit FNV-1a byte hashing.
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
#ifndef BZOT_MEM_H
#define BZOT_MEM_H

#include <stddef.h>
#include <stdint.h>

/*
 * Securely zeroes len bytes starting at ptr so the compiler cannot optimize
 * the wipe away (dead-store elimination). Combines volatile byte writes with
 * a compiler memory barrier referencing ptr.
 */
static inline void mem_secure_zero(void *ptr, size_t len) {
  if (ptr == NULL || len == 0) {
    return;
  }
  volatile unsigned char *p = (volatile unsigned char *)ptr;
  while (len-- > 0) {
    *p++ = 0;
  }
  __asm__ __volatile__("" : : "r"(ptr) : "memory");
}

/* Computes a 64-bit FNV-1a hash over len bytes starting at data. */
static inline uint64_t mem_fnv1a_hash(const void *data, size_t len) {
  const unsigned char *p = (const unsigned char *)data;
  uint64_t h = 14695981039346656037ULL;
  for (size_t i = 0; i < len; i++) {
    h ^= p[i];
    h *= 1099511628211ULL;
  }
  return h;
}

#endif /* BZOT_MEM_H */
