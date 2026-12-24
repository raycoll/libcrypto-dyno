// Included after the core adapter. Prepare only the operation requested.
#ifndef DYNO_PORTABLE
#include <openssl/bytestring.h>
#include <openssl/hpke.h>

#endif
typedef int (*Operation)(Case *);

static int stream_sign(Case *c) {
  EVP_MD_CTX *ctx = EVP_MD_CTX_new();
  size_t n = sizeof(c->new_sig);
  int ok = ctx && EVP_DigestSignInit(ctx, NULL, CURVE_MD(), NULL, c->signer) == 1;
  for (size_t i=0; ok && i<128; i+=32)
    ok = EVP_DigestSignUpdate(ctx, c->msg+i, 32) == 1;
  ok = ok && EVP_DigestSignFinal(ctx, c->new_sig, &n) == 1;
  c->new_sig_len = (unsigned)n;
  EVP_MD_CTX_free(ctx);
  return ok;
}

static int stream_verify(Case *c) {
  EVP_MD_CTX *ctx = EVP_MD_CTX_new();
  int ok = ctx && EVP_DigestVerifyInit(ctx, NULL, CURVE_MD(), NULL, c->verifier) == 1;
  for (size_t i=0; ok && i<128; i+=32)
    ok = EVP_DigestVerifyUpdate(ctx, c->msg+i, 32) == 1;
  ok = ok && EVP_DigestVerifyFinal(ctx, c->msg_sig, c->msg_sig_len) == 1;
  EVP_MD_CTX_free(ctx);
  return ok;
}

static int key_check_public(Case *c) { return EC_KEY_check_key(c->verifying); }
static int key_check_pair(Case *c) { return EC_KEY_check_key(c->signing); }
#ifndef DYNO_PORTABLE
static int check_fips(Case *c) { return EC_KEY_check_fips(c->signing); }
static int keygen_fips(Case *c) {
  return c->used < c->count && EC_KEY_generate_key_fips(c->empty[c->used++]);
}
static int ecdh_fips(Case *c) {
  return ECDH_compute_key_fips(c->secret, DIGEST_BYTES, c->peer, c->local);
}

static int derive_from_secret(Case *c) {
  EC_KEY *key = EC_KEY_derive_from_secret(c->group, c->seed, sizeof(c->seed));
  if (!key) return 0;
  EC_KEY_free(key);
  return 1;
}

#endif
static int point_add(Case *c) {
  return EC_POINT_add(c->group, c->out, c->peer, EC_KEY_get0_public_key(c->local), c->bn_ctx);
}
static int point_dbl(Case *c) {
  return EC_POINT_dbl(c->group, c->out, c->peer, c->bn_ctx);
}
static int point_is_on_curve(Case *c) {
  return EC_POINT_is_on_curve(c->group, c->peer, c->bn_ctx);
}
static int point_get_affine_coordinates_GFp(Case *c) {
  return EC_POINT_get_affine_coordinates_GFp(c->group,c->out,c->x,c->y,c->bn_ctx);
}
static int decode_compressed(Case *c) {
  return EC_POINT_oct2point(c->group,c->out,c->compressed,COMPRESSED_BYTES,c->bn_ctx);
}
static int decode_uncompressed(Case *c) {
  return EC_POINT_oct2point(c->group,c->out,c->in.peer_q,POINT_BYTES,c->bn_ctx);
}
static int encode_compressed(Case *c) {
  return EC_POINT_point2oct(c->group,c->peer,POINT_CONVERSION_COMPRESSED,c->encoded,COMPRESSED_BYTES,c->bn_ctx)==COMPRESSED_BYTES;
}
static int encode_uncompressed(Case *c) {
  return EC_POINT_point2oct(c->group,c->peer,POINT_CONVERSION_UNCOMPRESSED,c->encoded,POINT_BYTES,c->bn_ctx)==POINT_BYTES;
}

#ifndef DYNO_PORTABLE
#ifndef DYNO_P521
static int hash_to_curve(Case *c) {
  static const uint8_t dst[]="QUUX-V01-CS02-with-P384_XMD:SHA-384_SSWU_RO_";
  return EC_hash_to_curve_p384_xmd_sha384_sswu(c->group,c->out,dst,sizeof(dst)-1,c->msg,0);
}
#endif

static int parse(Case *c, int priv) {
  CBS in;
  CBS_init(&in,c->der,c->der_len);
  EVP_PKEY *key = priv ? EVP_parse_private_key(&in) : EVP_parse_public_key(&in);
  int ok = key && CBS_len(&in)==0;
  EVP_PKEY_free(key);
  return ok;
}
static int parse_public(Case *c) { return parse(c,0); }
static int parse_private(Case *c) { return parse(c,1); }

static int marshal(Case *c, int priv) {
  CBB builder;
  if (!CBB_init_fixed(&builder,c->der,sizeof(c->der))) return 0;
  int ok = priv ? EVP_marshal_private_key(&builder,c->signer) :
                  EVP_marshal_public_key(&builder,c->verifier);
  if (ok) ok = CBB_flush(&builder);
  if (ok) c->der_len = CBB_len(&builder);
  CBB_cleanup(&builder);
  return ok;
}
static int marshal_public(Case *c) { return marshal(c,0); }
static int marshal_private(Case *c) { return marshal(c,1); }

#endif
static int ecdh_lifecycle(Case *c) {
  EC_KEY *key=EC_KEY_new_by_curve_name(CURVE_NID);
  int ok=key && EC_KEY_generate_key(key) && ECDH_compute_key(c->secret,FIELD_BYTES,c->peer,key,NULL)==FIELD_BYTES;
  EC_KEY_free(key);
  return ok;
}

#ifndef DYNO_PORTABLE
static int ecdh_ephemeral(Case *c) {
  CBB wire;
  if (!CBB_init(&wire, POINT_BYTES)) return 0;
  BIGNUM *scalar=BN_new(), *x=BN_new();
  EC_POINT *pub=EC_POINT_new(c->group), *peer=EC_POINT_new(c->group);
  EC_POINT *result=EC_POINT_new(c->group);
  int ok = scalar && x && pub && peer && result &&
    BN_rand_range_ex(scalar,1,EC_GROUP_get0_order(c->group)) &&
    EC_POINT_mul(c->group,pub,scalar,NULL,NULL,NULL) &&
    EC_POINT_point2cbb(&wire,c->group,pub,POINT_CONVERSION_UNCOMPRESSED,NULL) &&
    CBB_len(&wire)==POINT_BYTES &&
    EC_POINT_oct2point(c->group,peer,c->in.peer_q,POINT_BYTES,NULL) &&
    EC_POINT_mul(c->group,result,NULL,peer,scalar,NULL) &&
    EC_POINT_get_affine_coordinates_GFp(c->group,result,x,NULL,NULL) &&
    BN_bn2bin_padded(c->secret,FIELD_BYTES,x);
  BN_free(scalar);
  BN_free(x);
  EC_POINT_free(pub);
  EC_POINT_free(peer);
  EC_POINT_free(result);
  CBB_cleanup(&wire);
  return ok;
}

#endif
#ifdef DYNO_AWS_CHECKS
static int aws_keycheck(Case *c) { return EVP_PKEY_check(c->sign); }
static int aws_pubcheck(Case *c) { return EVP_PKEY_public_check(c->verify); }
static int aws_paramcheck(Case *c) { return EVP_PKEY_param_check(c->verify); }
#endif

#ifdef DYNO_B_GENERATE
#ifdef DYNO_P521
#define CURVE_ALG EVP_pkey_ec_p521
#else
#define CURVE_ALG EVP_pkey_ec_p384
#endif
static int b_gen(Case *unused) {
  (void)unused;
  EVP_PKEY *key=EVP_PKEY_generate_from_alg(CURVE_ALG());
  if (!key) return 0;
  EVP_PKEY_free(key);
  return 1;
}
static int b_from_der(Case *c, int priv) {
  const EVP_PKEY_ALG *alg=CURVE_ALG();
  EVP_PKEY *key = priv ? EVP_PKEY_from_private_key_info(c->der,c->der_len,&alg,1) :
                         EVP_PKEY_from_subject_public_key_info(c->der,c->der_len,&alg,1);
  if (!key) return 0;
  EVP_PKEY_free(key);
  return 1;
}
static int b_from_public(Case *c) { return b_from_der(c,0); }
static int b_from_private(Case *c) { return b_from_der(c,1); }
#endif

#ifdef DYNO_P1363
static int b_p1363_sign(Case *c) {
  size_t n;
  return ECDSA_sign_p1363(c->in.digest,DIGEST_BYTES,c->new_sig,&n,sizeof(c->new_sig),c->signing) && n==2*FIELD_BYTES;
}
static int b_p1363_verify(Case *c) {
  return ECDSA_verify_p1363(c->in.digest,DIGEST_BYTES,c->new_sig,2*FIELD_BYTES,c->verifying);
}
#endif

#ifdef DYNO_ENCODE
static int b_encode(Case *c) {
  static const uint8_t dst[]="QUUX-V01-CS02-with-P384_XMD:SHA-384_SSWU_NU_";
  return EC_encode_to_curve_p384_xmd_sha384_sswu(c->group,c->out,dst,sizeof(dst)-1,c->msg,0);
}
#endif

#ifdef DYNO_DHKEM
static int b_dhkem_encap(Case *c) {
  return EVP_KEM_encap(EVP_kem_dhkem_p384_hkdf_sha384(), c->encoded,97,
                       c->secret,48,c->verifier);
}
static int b_dhkem_decap(Case *c) {
  return EVP_KEM_decap(EVP_kem_dhkem_p384_hkdf_sha384(), c->secret,48,
                       c->encoded,97,c->signer);
}

static int sender(Case *c, EVP_HPKE_CTX *ctx) {
  size_t n;
  return EVP_HPKE_CTX_setup_sender(ctx,c->encoded,&n,97,EVP_hpke_p384_hkdf_sha384(),
      EVP_hpke_hkdf_sha384(),EVP_hpke_aes_128_gcm(),c->in.sign_q,97,NULL,0) && n==97;
}
static int recipient(Case *c, EVP_HPKE_CTX *ctx) {
  return EVP_HPKE_CTX_setup_recipient(ctx,c->hpke,EVP_hpke_hkdf_sha384(),
      EVP_hpke_aes_128_gcm(),c->encoded,97,NULL,0);
}
static int b_hpke_sender(Case *c) {
  EVP_HPKE_CTX *ctx=EVP_HPKE_CTX_new();
  int ok=ctx && sender(c,ctx);
  EVP_HPKE_CTX_free(ctx);
  return ok;
}
static int b_hpke_recipient(Case *c) {
  EVP_HPKE_CTX *ctx=EVP_HPKE_CTX_new();
  int ok=ctx && recipient(c,ctx);
  EVP_HPKE_CTX_free(ctx);
  return ok;
}
static int hpke_check(Case *c) {
  uint8_t a[48],b[48];
  c->hpke=EVP_HPKE_KEY_new();
  EVP_HPKE_CTX *s=EVP_HPKE_CTX_new(), *r=EVP_HPKE_CTX_new();
  int ok = s && r && c->hpke &&
    EVP_HPKE_KEY_init(c->hpke,EVP_hpke_p384_hkdf_sha384(),c->in.sign_d,48) &&
    sender(c,s) && recipient(c,r) && EVP_HPKE_CTX_export(s,a,48,NULL,0) &&
    EVP_HPKE_CTX_export(r,b,48,NULL,0) && !memcmp(a,b,48);
  EVP_HPKE_CTX_free(s);
  EVP_HPKE_CTX_free(r);
  return ok;
}
#endif

static int keygen_encode(Case *c) {
  EC_KEY *key = EC_KEY_new();
  int ok = key && EC_KEY_set_group(key, c->group) && EC_KEY_generate_key(key) &&
           EC_POINT_point2oct(c->group, EC_KEY_get0_public_key(key),
                              POINT_CONVERSION_UNCOMPRESSED, c->encoded,
                              POINT_BYTES, c->bn_ctx) == POINT_BYTES;
  EC_KEY_free(key);
  return ok;
}

static int ecdh_decode(Case *c) {
  return EC_POINT_oct2point(c->group, c->out, c->in.peer_q, POINT_BYTES, c->bn_ctx) &&
         ECDH_compute_key(c->secret, FIELD_BYTES, c->out, c->local, NULL) == FIELD_BYTES;
}

Operation lab_select(const char *name) {
#define OP(fn) if (!strcmp(name,#fn)) return fn
  OP(keygen_encode);
  OP(ecdh_decode);
  if (!strcmp(name, "ecdsa_raw_sign")) return lab_do_sign;
  if (!strcmp(name, "ecdsa_raw_verify")) return lab_do_verify;
  OP(stream_sign);
  OP(stream_verify);
  OP(key_check_public);
  OP(key_check_pair);
#ifndef DYNO_PORTABLE
  OP(derive_from_secret);
#endif
  OP(decode_uncompressed);
  OP(encode_uncompressed);
  OP(decode_compressed);
  OP(encode_compressed);
  OP(point_add);
  OP(point_dbl);
  OP(point_is_on_curve);
  OP(point_get_affine_coordinates_GFp);
#ifndef DYNO_PORTABLE
#ifndef DYNO_P521
  OP(hash_to_curve);
#endif
  OP(parse_public);
  OP(marshal_public);
  OP(parse_private);
  OP(marshal_private);
#endif
  OP(ecdh_lifecycle);
#ifndef DYNO_PORTABLE
  OP(ecdh_ephemeral);
  OP(keygen_fips);
  OP(check_fips);
  OP(ecdh_fips);
#endif
#ifdef DYNO_AWS_CHECKS
  OP(aws_keycheck);
  OP(aws_pubcheck);
  OP(aws_paramcheck);
#endif
#ifdef DYNO_B_GENERATE
  OP(b_gen);
  OP(b_from_public);
  OP(b_from_private);
#endif
#ifdef DYNO_P1363
  OP(b_p1363_sign);
  OP(b_p1363_verify);
#endif
#ifdef DYNO_ENCODE
  OP(b_encode);
#endif
#ifdef DYNO_DHKEM
  OP(b_dhkem_encap);
  OP(b_dhkem_decap);
  OP(b_hpke_sender);
  OP(b_hpke_recipient);
#endif
#undef OP
  return NULL;
}

#if !defined(DYNO_PORTABLE) && !defined(DYNO_P521)
// RFC 9380 Appendix J.2, empty message. Coordinates are big-endian.
static int kat(Case *c, const char *hex) {
  uint8_t point[97];
  if (EC_POINT_point2oct(c->group,c->out,POINT_CONVERSION_UNCOMPRESSED,point,
                        sizeof(point),NULL)!=97) return 0;
  for (size_t i=0; i<96; i++) {
    unsigned v;
    if (sscanf(hex+2*i,"%2x",&v)!=1 || point[i+1]!=v) return 0;
  }
  return 1;
}

#endif
int lab_extra_prepare(Case *c, Operation op, size_t count) {
  c->group=EC_KEY_get0_group(c->local);
#ifdef DYNO_PORTABLE
  (void)count;
#else
  if (op==keygen_fips) return lab_prepare(c,count,1);
#endif
  if (op==point_get_affine_coordinates_GFp) {
    c->x=BN_new();
    c->y=BN_new();
    if (!c->x || !c->y || !point_dbl(c)) return 0;
  }
#ifndef DYNO_PORTABLE
  if (op==derive_from_secret) {
    for (size_t i=0; i<sizeof(c->seed); i++) c->seed[i]=c->in.peer_q[i+1] ^ 0x5c;
  }
#endif
  if (op==decode_compressed || op==encode_compressed) {
    if (!encode_compressed(c)) return 0;
    memcpy(c->compressed,c->encoded,COMPRESSED_BYTES);
    if (!decode_compressed(c) || EC_POINT_cmp(c->group,c->out,c->peer,NULL)) return 0;
  }
#ifndef DYNO_PORTABLE
  if (op==parse_public || op==marshal_public
#ifdef DYNO_B_GENERATE
      || op==b_from_public
#endif
  ) return marshal_public(c) && parse_public(c);
  if (op==parse_private || op==marshal_private
#ifdef DYNO_B_GENERATE
      || op==b_from_private
#endif
  ) return marshal_private(c) && parse_private(c);
#ifndef DYNO_P521
  if (op==hash_to_curve)
    return op(c) && kat(c,
      "eb9fe1b4f4e14e7140803c1d99d0a93cd823d2b024040f9c067a8eca1f5a2eeac9ad604973527a356f3fa3aeff0e4d83"
      "0c21708cff382b7f4643c07b105c2eaec2cead93a917d825601e63c8f21f6abd9abc22c93c2bed6f235954b25048bb1a");
#endif
#endif
  if (op==stream_sign) {
    uint8_t hash[DIGEST_BYTES];
    return op(c) && CURVE_HASH(c->msg,128,hash) &&
      ECDSA_verify(0,hash,DIGEST_BYTES,c->new_sig,c->new_sig_len,c->verifying)==1;
  }
#ifndef DYNO_PORTABLE
  if (op==ecdh_fips) {
    uint8_t hash[DIGEST_BYTES];
    return op(c) && CURVE_HASH(c->in.expected,FIELD_BYTES,hash) && !memcmp(hash,c->secret,DIGEST_BYTES);
  }
#endif
#ifdef DYNO_ENCODE
  if (op==b_encode)
    return op(c) && kat(c,
      "de5a893c83061b2d7ce6a0d8b049f0326f2ada4b966dc7e72927256b033ef61058029a3bfb13c1c7ececd6641881ae20"
      "63f46da6139785674da315c1947e06e9a0867f5608cf24724eb3793a1f5b3809ee28eb21a0c64be3be169afc6cdb38ca");
#endif
#ifdef DYNO_P1363
  if (op==b_p1363_verify || op==b_p1363_sign) return b_p1363_sign(c) && b_p1363_verify(c)==1;
#endif
#ifdef DYNO_DHKEM
  if (op==b_hpke_sender || op==b_hpke_recipient) return hpke_check(c);
  if (op==b_dhkem_encap || op==b_dhkem_decap) {
    uint8_t shared[48];
    if (!b_dhkem_encap(c)) return 0;
    memcpy(shared,c->secret,48);
    return b_dhkem_decap(c) && !memcmp(c->secret,shared,48);
  }
#endif
  if (op == ecdh_decode)
    return op(c) && !memcmp(c->secret, c->in.expected, FIELD_BYTES);
  return op(c)==1;
}
