// Untimed public-vector checker. One process binds to exactly one archive.
#include "operations.c"

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "Failed at line %d: %s\n", __LINE__, #x); lab_errors(); exit(2); } } while (0)
#define READ(field) CHECK(fread(field,1,sizeof(field),stdin)==sizeof(field))

static void emit(const uint8_t *p, size_t n) {
  for (size_t i=0; i<n; i++) printf("%02x",p[i]);
  putchar('\n');
}

static void point(Case *c, Operation op) {
  uint8_t buf[POINT_BYTES];
  CHECK(op(c)==1);
  CHECK(EC_POINT_point2oct(c->group,c->out,POINT_CONVERSION_UNCOMPRESSED,
                           buf,sizeof(buf),c->bn_ctx)==sizeof(buf));
  emit(buf,sizeof(buf));
}

static void check_peer(Case *c, int message) {
  uint8_t der[SIGNATURE_CAPACITY], hash[DIGEST_BYTES];
  int n=getchar();
  CHECK(n>0 && n<=SIGNATURE_CAPACITY && fread(der,1,(size_t)n,stdin)==(size_t)n);
  if (message) CHECK(CURVE_HASH(c->msg,sizeof(c->msg),hash));
  else memcpy(hash,c->in.digest,sizeof(hash));
  CHECK(ECDSA_verify(0,hash,DIGEST_BYTES,der,n,c->verifying)==1);
  CHECK(EVP_PKEY_verify(c->verify,der,n,hash,DIGEST_BYTES)==1);
  hash[0]^=1;
  CHECK(ECDSA_verify(0,hash,DIGEST_BYTES,der,n,c->verifying)==0);
  CHECK(EVP_PKEY_verify(c->verify,der,n,hash,DIGEST_BYTES)==0);
  ERR_clear_error();
}

int main(int argc, char **argv) {
  CHECK(argc==2);
  for (int i=0;i<15;i++) {
    Input x={0};
    READ(x.local_d); READ(x.local_q); READ(x.peer_q); READ(x.expected);
    READ(x.sign_d); READ(x.sign_q); READ(x.digest);
    int n=getchar();
    CHECK(n>0 && n<=SIGNATURE_CAPACITY && fread(x.sig,1,(size_t)n,stdin)==(size_t)n);
    x.sig_len=(size_t)n;
    Case *c=lab_new(&x);
    CHECK(c && lab_check(c));
    c->group=EC_KEY_get0_group(c->local);
    if (!strcmp(argv[1],"emit")) {
      CHECK(lab_ecdh(c)); emit(c->secret,FIELD_BYTES);
      CHECK(lab_evp_derive(c)); emit(c->secret,FIELD_BYTES);
      point(c,lab_mul_base); point(c,lab_mul_peer); point(c,lab_mul_both);
      point(c,point_add); point(c,point_dbl);
      CHECK(encode_compressed(c)); emit(c->encoded,COMPRESSED_BYTES);
      memcpy(c->compressed,c->encoded,COMPRESSED_BYTES);
      point(c,decode_compressed);
      CHECK(lab_sign(c)); emit(c->new_sig,c->new_sig_len);
      CHECK(lab_evp_sign(c)); emit(c->new_sig,c->new_sig_len);
      CHECK(lab_prepare(c,1,2) && lab_digest_sign(c)); emit(c->new_sig,c->new_sig_len);
      clear_batch(c);
      CHECK(stream_sign(c)); emit(c->new_sig,c->new_sig_len);
    } else {
      CHECK(!strcmp(argv[1],"verify"));
      for (int k=0;k<4;k++) check_peer(c,k>=2);
    }
    lab_free(c);
  }
  CHECK(getchar()==EOF && !ferror(stdin));
  return 0;
}
