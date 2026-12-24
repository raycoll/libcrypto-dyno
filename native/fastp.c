// Single-threaded worker for crypto-notes 000002, small adapter ABI 2.
#include "input.h"
#include "adapter.h"
#include <string.h>

enum { SIGN, VERIFY, KEYGEN, ECDH, COUNT };
static const char *const names[] = {"sign", "verify", "keygen", "ecdh"};
static const struct bench_lib *lib;
static const struct bench_op *ops[COUNT];

typedef struct {
  struct bench_input input;
  void *state[COUNT];
  uint8_t expected[FIELD_BYTES];
} Case;

int lab_init(const char *mode, const char *expected) {
  const char *curve = FIELD_BYTES == 66 ? "P-521" : "P-384";
  lib = bench_open(mode);
  if (!lib || lib->abi != 2 || BENCH_ABI != 2) return 0;
  if (*expected && strcmp(lib->version, expected)) return 0;
  for (size_t i = 0; i < lib->n_ops; ++i) {
    const struct bench_op *op = lib->ops + i;
    if (strcmp(curve, op->curve) || *op->variant || op->batch != 1 || op->chain != 1) continue;
    for (int j = 0; j < COUNT; ++j)
      if (!strcmp(names[j], op->name)) ops[j] = op;
  }
  for (int j = 0; j < COUNT; ++j)
    if (!ops[j]) return 0;
  return 1;
}

void lab_dispatch(void) { puts(lib->version); }
void lab_errors(void) { fputs("fastp operation failed\n", stderr); }

void lab_free(Case *c) {
  for (int j = 0; j < COUNT; ++j)
    if (c->state[j]) ops[j]->release(c->state[j]);
  free(c);
}

// The shared fixture stores DER. Convert once before timing, including
// the long-form sequence length on P-521 and INTEGER sign padding.
static int unpack(uint8_t *out, const uint8_t *der, size_t len) {
  if (len < 8 || der[0] != 0x30) return 0;
  size_t i = len >= 131 ? 3 : 2;
  if ((i == 3 && der[1] != 0x81) || der[i-1] != len-i) return 0;
  for (int j = 0; j < 2; ++j) {
    if (i+2 > len || der[i++] != 2) return 0;
    size_t n = der[i++];
    if (!n || i+n > len || der[i] >= 128) return 0;
    if (der[i] == 0) {
      if (n == 1 || der[i+1] < 128) return 0;
      ++i;
      --n;
    }
    if (n > FIELD_BYTES) return 0;
    memcpy(out + (j+1)*FIELD_BYTES - n, der+i, n);
    i += n;
  }
  return i == len;
}

Case *lab_new(const Input *row) {
  if (!lib) return NULL;
  Case *c = calloc(1, sizeof(*c));
  if (!c) return NULL;
  struct bench_input *in = &c->input;
  in->len = FIELD_BYTES;
  in->digest_len = DIGEST_BYTES;
  memcpy(in->d, row->sign_d, FIELD_BYTES);
  memcpy(in->k, row->local_d, FIELD_BYTES);
  memcpy(in->P, row->peer_q, POINT_BYTES);
  memcpy(in->Q, row->sign_q, POINT_BYTES);
  memcpy(in->digest, row->digest, DIGEST_BYTES);
  memcpy(c->expected, row->expected, FIELD_BYTES);
  if (!unpack(in->sig, row->sig, row->sig_len)) goto fail;
  for (int j = 0; j < COUNT; ++j) {
    c->state[j] = ops[j]->prepare(ops[j], in, 1);
    if (!c->state[j]) goto fail;
  }
  return c;
fail:
  lab_free(c);
  return NULL;
}

static int execute(Case *c, int j) { return ops[j]->run(c->state[j], 0) == 0; }
static int sign(Case *c) { return execute(c, SIGN); }
static int keygen(Case *c) { return execute(c, KEYGEN); }
static int ecdh(Case *c) { return execute(c, ECDH); }

// Adapter run() reports execution success even for an invalid signature.
static int check_signature(Case *c, int expected) {
  uint8_t out[1 + 3*BENCH_MAX];
  return execute(c, VERIFY) && ops[VERIFY]->result(c->state[VERIFY], 0, out) == 1 &&
         out[0] == expected;
}
static int verify(Case *c) { return check_signature(c, 1); }

typedef int (*Operation)(Case *);
Operation lab_select(const char *name) {
  if (!strcmp(name, "ecdsa_raw_sign")) return sign;
  if (!strcmp(name, "ecdsa_raw_verify")) return verify;
  if (!strcmp(name, "keygen_encode")) return keygen;
  if (!strcmp(name, "ecdh_decode")) return ecdh;
  return NULL;
}

int lab_confirm(Case *c) {
  if (!verify(c)) return 0;
  c->input.digest[0] ^= 1;
  int rejected = check_signature(c, 0);
  c->input.digest[0] ^= 1;
  return rejected;
}

size_t lab_emit(Case *c, uint8_t *out) {
  uint8_t raw[1 + 3*BENCH_MAX];
  if (!sign(c) || ops[SIGN]->result(c->state[SIGN], 0, raw) != 2*FIELD_BYTES) return 0;
  memcpy(out, raw, 2*FIELD_BYTES);
  return 2*FIELD_BYTES;
}

int lab_check(Case *c) {
  uint8_t out[1 + 3*BENCH_MAX];
  return lab_confirm(c) && lab_emit(c, out) && ecdh(c) &&
         ops[ECDH]->result(c->state[ECDH], 0, out) == FIELD_BYTES &&
         !memcmp(out, c->expected, FIELD_BYTES) && keygen(c) &&
         ops[KEYGEN]->result(c->state[KEYGEN], 0, out) == 1 + 3*FIELD_BYTES &&
         out[FIELD_BYTES] == 4;
}
