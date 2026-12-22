// Native public API adapter, compiled against each provider's own headers.
#ifdef DYNO_PORTABLE
#define OPENSSL_SUPPRESS_DEPRECATED
#include <openssl/obj_mac.h>
#else
#include <openssl/ec_key.h>
#include <openssl/hpke.h>
#include <openssl/nid.h>
#endif
#include <openssl/bn.h>
#include <openssl/evp.h>
#include <openssl/sha.h>
#include <openssl/ec.h>
#include <openssl/ecdh.h>
#include <openssl/ecdsa.h>
#include <openssl/err.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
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

typedef struct {
  Input in;
  const EC_GROUP *group;
  BIGNUM *x, *y;
  uint8_t seed[FIELD_BYTES], encoded[POINT_BYTES], compressed[COMPRESSED_BYTES], der[512];
  size_t der_len;
#ifdef DYNO_DHKEM
  EVP_HPKE_KEY *hpke;
#endif
  EVP_PKEY *signer, *verifier, *private_key, *peer_key;
  EVP_PKEY_CTX *sign, *verify, *derive, *generate;
  ECDSA_SIG *parsed;
  uint8_t msg[128], msg_sig[SIGNATURE_CAPACITY];
  unsigned msg_sig_len;
  EC_KEY **empty;
  EVP_MD_CTX **md;
  size_t used, count;
  EC_KEY *local, *signing, *verifying;
  EC_POINT *peer, *out;
  BN_CTX *bn_ctx;
  uint8_t secret[FIELD_BYTES], new_sig[SIGNATURE_CAPACITY];
  unsigned new_sig_len;
} Case;

static EC_KEY *read_key(const uint8_t *d, const uint8_t q[POINT_BYTES]) {
  EC_KEY *key = EC_KEY_new_by_curve_name(CURVE_NID);
  if (key == NULL) return NULL;
  const uint8_t *p = q;
  int ok = o2i_ECPublicKey(&key, &p, POINT_BYTES) != NULL && p == q + POINT_BYTES;
  if (ok && d != NULL) {
    BIGNUM *priv = BN_bin2bn(d, FIELD_BYTES, NULL);
    ok = priv != NULL && EC_KEY_set_private_key(key, priv);
    BN_free(priv);
  }
  if (!ok) { EC_KEY_free(key); return NULL; }
  return key;
}

static void clear_batch(Case *c);

void lab_free(Case *c) {
  if (!c) return;
  clear_batch(c);
  EVP_PKEY_CTX_free(c->generate);
  EVP_PKEY_CTX_free(c->sign);
  EVP_PKEY_CTX_free(c->verify);
  EVP_PKEY_CTX_free(c->derive);
  EVP_PKEY_free(c->signer);
  EVP_PKEY_free(c->verifier);
  EVP_PKEY_free(c->private_key);
  EVP_PKEY_free(c->peer_key);
  ECDSA_SIG_free(c->parsed);
  BN_free(c->x);
  BN_free(c->y);
#ifdef DYNO_DHKEM
  EVP_HPKE_KEY_free(c->hpke);
#endif
  BN_CTX_free(c->bn_ctx);
  EC_POINT_free(c->peer);
  EC_POINT_free(c->out);
  EC_KEY_free(c->verifying);
  EC_KEY_free(c->signing);
  EC_KEY_free(c->local);
  free(c);
}

static EVP_PKEY *wrap(EC_KEY *key) {
  EVP_PKEY *p = EVP_PKEY_new();
  if (p && EVP_PKEY_set1_EC_KEY(p, key)) return p;
  EVP_PKEY_free(p);
  return NULL;
}

Case *lab_new(const Input *in) {
  Case *c = calloc(1, sizeof(*c));
  if (!c) return NULL;
  c->in = *in;
  c->local = read_key(in->local_d, in->local_q);
  c->signing = read_key(in->sign_d, in->sign_q);
  c->verifying = read_key(NULL, in->sign_q);
  c->bn_ctx = BN_CTX_new();
  if (!c->local || !c->signing || !c->verifying || !c->bn_ctx ||
      (size_t)ECDSA_size(c->signing) > sizeof(c->new_sig)) goto fail;
  const EC_GROUP *group = EC_KEY_get0_group(c->local);
  c->peer = EC_POINT_new(group);
  c->out = EC_POINT_new(group);
  if (EC_GROUP_get_curve_name(group) != CURVE_NID || !c->out || !c->peer ||
      !EC_POINT_oct2point(group, c->peer, in->peer_q, POINT_BYTES, c->bn_ctx)) goto fail;
  EC_KEY *peer = read_key(NULL, in->peer_q);
  if (!peer) goto fail;
  c->peer_key = wrap(peer);
  EC_KEY_free(peer);
  c->signer = wrap(c->signing);
  c->verifier = wrap(c->verifying);
  c->private_key = wrap(c->local);
  if (!c->peer_key || !c->signer || !c->verifier || !c->private_key) goto fail;
  c->sign = EVP_PKEY_CTX_new(c->signer, NULL);
  c->verify = EVP_PKEY_CTX_new(c->verifier, NULL);
  c->derive = EVP_PKEY_CTX_new(c->private_key, NULL);
  c->generate = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);
#ifdef DYNO_PORTABLE
  const unsigned char *der = in->sig;
  c->parsed = d2i_ECDSA_SIG(NULL, &der, in->sig_len);
  if (der != in->sig + in->sig_len) goto fail;
#else
  c->parsed = ECDSA_SIG_from_bytes(in->sig, in->sig_len);
#endif
  if (!c->sign || !c->verify || !c->derive || !c->generate || !c->parsed ||
      EVP_PKEY_sign_init(c->sign) != 1 ||
      EVP_PKEY_verify_init(c->verify) != 1 ||
      EVP_PKEY_CTX_set_signature_md(c->sign, CURVE_MD()) != 1 ||
      EVP_PKEY_CTX_set_signature_md(c->verify, CURVE_MD()) != 1 ||
      EVP_PKEY_keygen_init(c->generate) != 1 ||
      EVP_PKEY_CTX_set_ec_paramgen_curve_nid(c->generate, CURVE_NID) != 1 ||
      EVP_PKEY_derive_init(c->derive) != 1 ||
      EVP_PKEY_derive_set_peer(c->derive, c->peer_key) != 1) goto fail;
  for (size_t i = 0; i < sizeof(c->msg); i++) c->msg[i] = in->digest[i % DIGEST_BYTES] ^ i;
  uint8_t hash[DIGEST_BYTES];
  if (!CURVE_HASH(c->msg, sizeof(c->msg), hash) ||
      !ECDSA_sign(0, hash, sizeof(hash), c->msg_sig, &c->msg_sig_len, c->signing)) goto fail;
  return c;
fail:
  lab_free(c);
  return NULL;
}

int lab_keygen(Case *unused) {
  (void)unused;
  EC_KEY *key = EC_KEY_new_by_curve_name(CURVE_NID);
  const int ok = key != NULL && EC_KEY_generate_key(key);
  EC_KEY_free(key);
  return ok;
}

int lab_ecdh(Case *c) {
  return ECDH_compute_key(c->secret, sizeof(c->secret), c->peer, c->local, NULL) == FIELD_BYTES;
}

int lab_sign(Case *c) {
  return ECDSA_sign(0, c->in.digest, DIGEST_BYTES, c->new_sig, &c->new_sig_len, c->signing);
}

int lab_verify(Case *c) {
  return ECDSA_verify(0, c->in.digest, DIGEST_BYTES, c->in.sig, c->in.sig_len, c->verifying);
}

int lab_mul_base(Case *c) {
  return EC_POINT_mul(EC_KEY_get0_group(c->local), c->out,
                      EC_KEY_get0_private_key(c->local), NULL, NULL, c->bn_ctx);
}

int lab_mul_peer(Case *c) {
  return EC_POINT_mul(EC_KEY_get0_group(c->local), c->out, NULL,
                      c->peer, EC_KEY_get0_private_key(c->local), c->bn_ctx);
}

static int direct_check(Case *c) {
  const EC_GROUP *group = EC_KEY_get0_group(c->local);
  uint8_t point[POINT_BYTES];
  return lab_keygen(c) && lab_ecdh(c) && !memcmp(c->secret, c->in.expected, FIELD_BYTES) &&
         lab_verify(c) && lab_sign(c) &&
         ECDSA_verify(0, c->in.digest, DIGEST_BYTES, c->new_sig, c->new_sig_len, c->verifying) == 1 &&
         lab_mul_base(c) && EC_POINT_cmp(group, c->out, EC_KEY_get0_public_key(c->local), c->bn_ctx) == 0 &&
         lab_mul_peer(c) && EC_POINT_point2oct(group, c->out, POINT_CONVERSION_UNCOMPRESSED,
                                               point, sizeof(point), c->bn_ctx) == POINT_BYTES &&
         !memcmp(point + 1, c->in.expected, FIELD_BYTES);
}

void lab_errors(void) { ERR_print_errors_fp(stderr); }

uint64_t lab_cpu_ns(void) {
  struct timespec t;
  if (clock_gettime(CLOCK_THREAD_CPUTIME_ID, &t) != 0) { perror("clock_gettime"); abort(); }
  return (uint64_t)t.tv_sec * UINT64_C(1000000000) + (uint64_t)t.tv_nsec;
}

int lab_prepare(Case *c, size_t count, int kind) {
  c->count = count;
  if (kind == 1) {
    c->empty = calloc(count, sizeof(*c->empty));
    if (!c->empty) return 0;
    for (size_t i = 0; i < count; i++) {
      c->empty[i] = EC_KEY_new_by_curve_name(CURVE_NID);
      if (!c->empty[i]) return 0;
    }
  } else {
    c->md = calloc(count, sizeof(*c->md));
    if (!c->md) return 0;
    for (size_t i = 0; i < count; i++) {
      EVP_MD_CTX *ctx = c->md[i] = EVP_MD_CTX_new();
      if (!ctx) return 0;
      int ok = kind == 2 ? EVP_DigestSignInit(ctx, NULL, CURVE_MD(), NULL, c->signer)
                         : EVP_DigestVerifyInit(ctx, NULL, CURVE_MD(), NULL, c->verifier);
      if (ok != 1) return 0;
    }
  }
  return 1;
}

int lab_generate_only(Case *c) {
  return c->used < c->count && EC_KEY_generate_key(c->empty[c->used++]);
}

int lab_evp_keygen(Case *c) {
  EVP_PKEY *out = NULL;
  int ok = EVP_PKEY_keygen(c->generate, &out);
  EVP_PKEY_free(out);
  return ok;
}

int lab_evp_derive(Case *c) {
  size_t n = sizeof(c->secret);
  return EVP_PKEY_derive(c->derive, c->secret, &n) == 1 && n == FIELD_BYTES;
}

int lab_evp_sign(Case *c) {
  size_t n = sizeof(c->new_sig);
  int ok = EVP_PKEY_sign(c->sign, c->new_sig, &n, c->in.digest, DIGEST_BYTES);
  c->new_sig_len = (unsigned)n;
  return ok;
}

int lab_evp_verify(Case *c) {
  return EVP_PKEY_verify(c->verify, c->in.sig, c->in.sig_len, c->in.digest, DIGEST_BYTES);
}

int lab_do_sign(Case *c) {
  ECDSA_SIG *sig = ECDSA_do_sign(c->in.digest, DIGEST_BYTES, c->signing);
  if (!sig) return 0;
  ECDSA_SIG_free(sig);
  return 1;
}

int lab_do_verify(Case *c) {
  return ECDSA_do_verify(c->in.digest, DIGEST_BYTES, c->parsed, c->verifying);
}

int lab_digest_sign(Case *c) {
  size_t n = sizeof(c->new_sig);
  if (c->used >= c->count) return 0;
  int ok = EVP_DigestSign(c->md[c->used++], c->new_sig, &n, c->msg, sizeof(c->msg));
  c->new_sig_len = (unsigned)n;
  return ok;
}

int lab_digest_verify(Case *c) {
  return c->used < c->count &&
         EVP_DigestVerify(c->md[c->used++], c->msg_sig, c->msg_sig_len, c->msg, sizeof(c->msg));
}

int lab_mul_both(Case *c) {
  return EC_POINT_mul(EC_KEY_get0_group(c->local), c->out, EC_KEY_get0_private_key(c->signing),
                      c->peer, EC_KEY_get0_private_key(c->local), c->bn_ctx);
}

static void clear_batch(Case *c) {
  for (size_t i = 0; i < c->count; i++) {
    if (c->empty) EC_KEY_free(c->empty[i]);
    if (c->md) EVP_MD_CTX_free(c->md[i]);
  }
  free(c->empty);
  free(c->md);
  c->empty = NULL;
  c->md = NULL;
  c->count = c->used = 0;
}

int lab_check(Case *c) {
  uint8_t digest[DIGEST_BYTES];
  if (!direct_check(c) || !lab_evp_keygen(c) || !lab_evp_derive(c) ||
      memcmp(c->secret, c->in.expected, FIELD_BYTES) ||
      !lab_evp_sign(c) ||
      EVP_PKEY_verify(c->verify, c->new_sig, c->new_sig_len, c->in.digest, DIGEST_BYTES) != 1 ||
      lab_evp_verify(c) != 1 || !lab_do_sign(c) || lab_do_verify(c) != 1)
    return 0;
  if (!lab_prepare(c, 1, 1) || !lab_generate_only(c) || !EC_KEY_check_key(c->empty[0]))
    return 0;
  clear_batch(c);
  if (!lab_prepare(c, 1, 2) || !lab_digest_sign(c) ||
      !CURVE_HASH(c->msg, sizeof(c->msg), digest) ||
      ECDSA_verify(0, digest, DIGEST_BYTES, c->new_sig, c->new_sig_len, c->verifying) != 1)
    return 0;
  clear_batch(c);
  if (!lab_prepare(c, 1, 3) || lab_digest_verify(c) != 1) return 0;
  clear_batch(c);
  const EC_GROUP *group = EC_KEY_get0_group(c->local);
  EC_POINT *sum = EC_POINT_new(group);
  int ok = sum && lab_mul_peer(c) &&
           EC_POINT_add(group, sum, EC_KEY_get0_public_key(c->signing), c->out, c->bn_ctx) &&
           lab_mul_both(c) && EC_POINT_cmp(group, sum, c->out, c->bn_ctx) == 0;
  EC_POINT_free(sum);
  c->in.digest[0] ^= 1;
  int invalid = lab_evp_verify(c);
  c->in.digest[0] ^= 1;
  return ok && invalid != 1;
}

#include "extended.inc"
