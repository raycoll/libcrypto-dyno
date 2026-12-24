# Run a P-384 comparison

Run these commands from the Dyno directory. Use Python 3.11 or newer.
If `python3 --version` shows an older interpreter, put a newer one on
your PATH or use its name in each command, for example `python3.15 ./dyno doctor`.

Check the [build tools](cli.md#build-tools). If you already have the
sources, skip the clones and use your own paths.

```sh
./dyno doctor
git clone --depth 2 https://github.com/aws/aws-lc.git ../aws-lc
```

If your home directory is read-only, set `P384_DYNO_MEASUREMENT_LOCK`
to a writable absolute file path before building. All measurements on
the host must [use the same path](cli.md#avoid-overlapping-runs).

## Compare AWS-LC revisions

A depth of two includes the latest commit and its first parent.

```sh
./dyno compare '../aws-lc@HEAD^' ../aws-lc@HEAD \
  --api EVP_PKEY_sign --wait-idle 180
```

The first input is the baseline. A negative change means the second input
used less CPU time per call. A failed control leaves the comparison undecided.

## Compare AWS-LC and BoringSSL

Preview the revisions, then time signing. Choose a new output directory
for each run.

```sh
git clone --depth 1 https://boringssl.googlesource.com/boringssl ../boringssl
./dyno compare ../aws-lc ../boringssl --api EVP_PKEY_sign --preview
./dyno compare ../aws-lc ../boringssl --api EVP_PKEY_sign \
  --wait-idle 180 --output runs/sign --format ascii
```

To inspect the intervals without rebuilding, replay the same directory.

```sh
./dyno replay --from runs/sign --verbose
```

## Compare AWS-LC and fastp

[fastp](cli.md#compare-fastp-with-libcrypto) has its own C API. This
example times ECDH including peer key decoding. Use the crypto-notes
repository root and the revision below.

<details>
<summary>Download fastp with a sparse checkout</summary>

With Git supporting `clone --revision`, fetch the files Dyno needs
without downloading the other research notes.

```sh
rev=a9d52cd52f439085d5bcb306a8c318cd258878e9
note=notes/000002-fast-p521-p384
git clone --depth 1 --filter=blob:none --sparse --revision="$rev" \
  https://github.com/anthropics/crypto-notes.git ../crypto-notes
git -C ../crypto-notes sparse-checkout set "$note/bench/mac" \
  "$note/code/small/c" "$note/code/small/asm" "$note/code/parts" "$note/examples/schnorr"
```

With older Git, use a full clone instead. The download is much larger.

```sh
git clone https://github.com/anthropics/crypto-notes.git ../crypto-notes
```

</details>

```sh
rev=a9d52cd52f439085d5bcb306a8c318cd258878e9
./dyno compare ../aws-lc "../crypto-notes@$rev" \
  --bench p384 --api fastp_ecdh --mode review --wait-idle 180 --format ascii
```

[Example output](demo.md) · [Runtime settings](cli.md#compare-runtime-settings) · [Static libraries](cli.md#bring-your-own-libcryptoa) · [OpenSSL](cli.md#compare-three-libraries)
