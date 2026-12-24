# Dyno examples

These commands start new runs. The tables replay saved measurements.
Put [matching headers](cli.md#bring-your-own-libcryptoa) in `include/openssl/` beside each archive.

```sh
./dyno compare before/libcrypto.a after/libcrypto.a \
  --bench p384 --api EVP_PKEY_sign --format ascii --wait-idle 60
```

```text
P-384

CPU           Apple M5 Max (arm64)
OS            macOS 27.0
Archives      source and build flags unknown
Mode          quick
Rounds        24
Batch         360 calls

              Before        After
Headers       AWS-LC        AWS-LC
Archive       b7bdb1a37e93  87fb4be3b015

CPU time per call

Operation      Before (us)  After (us)     Change
EVP_PKEY_sign       15.348      15.358  within 5%
```

```sh
note=../crypto-notes@a9d52cd52f439085d5bcb306a8c318cd258878e9
./dyno compare --bench p384 --mode review --wait-idle 180 \
  --input after/libcrypto.a --input "${note}:auto" \
  --input "${note}:noroutines" --input "${note}:nopairs" \
  --input "${note}:portable"
```

```text
P-384

CPU           Apple M5 Max (arm64)
OS            macOS 27.0
Mode          review
Rounds        24
Execution     1 operation per call, sequential

Baseline      AWS-LC  archive 87fb4be3b015
Candidates    fastp  a9d52cd52f
Archives      Source and build flags unknown

CPU time per call vs baseline (lower is faster)

Operation                        auto  noroutines    nopairs   portable
ECDSA sign (no DER)            -49.2%      -28.7%     -22.8%      +5.6%
ECDSA verify (no DER)          -24.9%      -17.1%  within 5%     +45.9%
Key generation + public bytes  -54.6%      -37.7%     failed  within 5%
ECDH + peer decode             -27.6%      -20.0%  within 5%     +42.4%

FASTP_TUNED                        on         off        off        off
FASTP_PAIRS                        on          on        off        off
FASTP_A64                          on          on         on        off
FASTP_WIDE                         on          on         on        off
CPU mask                        65948         412        156         24

failed = control failure
```

Each column uses a fresh measurement of the same baseline. Negative values
mean less CPU time per call. A failed [control](method.md#can-i-report-a-difference)
leaves that comparison undecided.
