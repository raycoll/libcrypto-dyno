# Run your first comparison

From the Dyno checkout, check the [build tools](cli.md#build-tools).
Dyno builds each revision separately. You can use existing checkouts anywhere.

```sh
./dyno doctor --json
```

Clone the sources you need beside Dyno. Choose OpenSSL 3 for the OpenSSL adapter.

```sh
git clone https://github.com/aws/aws-lc.git ../aws-lc
git clone https://boringssl.googlesource.com/boringssl ../boringssl
git clone -b openssl-3.5 https://github.com/openssl/openssl.git ../openssl
git clone https://github.com/anthropics/crypto-notes.git ../crypto-notes
```

Preview P-384 signing across three libraries. Remove `--preview` to build and time them.

```sh
./dyno compare ../aws-lc ../boringssl ../openssl \
  --bench p384 --api EVP_PKEY_sign --wait-idle 180 --preview
```

To compare two commits in one checkout, use `path@revision`.

```sh
./dyno compare '../aws-lc@HEAD^' ../aws-lc@HEAD \
  --bench p384 --api EVP_PKEY_sign --wait-idle 180
```

For P-384 ECDH with peer decoding, compare a library with the fastp C implementation.

```sh
note=../crypto-notes@a9d52cd52f439085d5bcb306a8c318cd258878e9
./dyno compare ../aws-lc "$note" \
  --bench p384 --api fastp_ecdh --mode review --wait-idle 180 --format ascii
```

The first input is the baseline. Negative percentages mean less CPU time
per call. A failed control leaves that comparison undecided.

[Example output](demo.md) · [Runtime settings](cli.md#compare-runtime-settings) · [Use a prebuilt library](cli.md#bring-your-own-libcryptoa)
