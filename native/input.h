#pragma once
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

// A worker is specialized at compile time. For P-521 the ECDH secret
// and coordinates are 66 bytes, but the SHA-512 digest is 64 bytes.
#ifdef DYNO_P521
#define CURVE_NID NID_secp521r1
#define CURVE_MD EVP_sha512
#define CURVE_HASH SHA512
enum { FIELD_BYTES = 66, DIGEST_BYTES = 64, SIGNATURE_CAPACITY = 144 };
#else
#define CURVE_NID NID_secp384r1
#define CURVE_MD EVP_sha384
#define CURVE_HASH SHA384
enum { FIELD_BYTES = 48, DIGEST_BYTES = 48, SIGNATURE_CAPACITY = 128 };
#endif
enum { POINT_BYTES = 1 + 2 * FIELD_BYTES, COMPRESSED_BYTES = 1 + FIELD_BYTES };

typedef struct {
  uint8_t local_d[FIELD_BYTES], local_q[POINT_BYTES], peer_q[POINT_BYTES], expected[FIELD_BYTES];
  uint8_t sign_d[FIELD_BYTES], sign_q[POINT_BYTES], digest[DIGEST_BYTES], sig[SIGNATURE_CAPACITY];
  size_t sig_len;
} Input;

size_t lab_input_size(void) { return sizeof(Input); }

uint64_t lab_cpu_ns(void) {
  struct timespec t;
  if (clock_gettime(CLOCK_THREAD_CPUTIME_ID, &t) != 0) { perror("clock_gettime"); abort(); }
  return (uint64_t)t.tv_sec * UINT64_C(1000000000) + (uint64_t)t.tv_nsec;
}
