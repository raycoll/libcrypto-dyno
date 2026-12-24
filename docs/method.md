# Reading results

Start with `./dyno explain EVP_PKEY_sign --from runs/timing`, replacing
the API and directory with yours. Check what ran and which work the timer
included. For example, `ECDSA_sign` signs a prepared digest and includes
nonce generation and DER encoding. DigestSign also includes hashing.

## Which work changes with the curve?

| Input | P-384 | P-521 |
| --- | --- | --- |
| Digest for prehashed signing and verification | SHA-384, 48 bytes | SHA-512, 64 bytes |
| Raw ECDH secret or field element | 48 bytes | 66 bytes |
| Compressed / uncompressed SEC1 point | 49 / 97 bytes | 67 / 133 bytes |

Prehashed calls exclude hashing. DigestSign and DigestVerify process
a 128-byte message. ECDSA signatures use variable-length DER unless
the operation specifies another format. Raw ECDH has no KDF.

Compare the same operation and curve in both builds. P-521 skips
the P-384-specific hash-to-curve, encode-to-curve, DHKEM and HPKE
adapters. Use `compare --capabilities` to see which of the remaining
calls both inputs support. Timing a function with a FIPS suffix
does not establish module validation or compliance.

## When is the host ready?

For new timed comparisons, the one-minute load must be below the host's
logical CPU count. Dyno checks before timing and samples once per round.
A reading at or above that limit during timing excludes the session.
This reading covers the host, even when a worker has narrower CPU affinity.
Check the same-build controls for noise below the limit.

Dyno also checks for reported thermal or performance limits on macOS.
Missing thermal data leaves that condition unknown. Older captures keep
their original exclusion rules on replay.

## Can I report a difference?

Skip excluded sessions and smoke checks. For each operation, check both
builds against themselves on both CPU and elapsed time. All four 95%
control intervals must fit inside `[1/1.02, 1.02]`. If any fails, the
run cannot reliably distinguish the builds for that operation.

The paired ratio divides left time by right time. Apply the following
rules to the 95% intervals for that ratio.

| CPU and elapsed time | Conclusion |
| --- | --- |
| Both intervals entirely above 1.05 | Right took less time |
| Both entirely below 1/1.05 | Left took less time |
| Both contained in [1/1.05, 1.05] | Within 5% |
| Any other combination | Inconclusive |

A ratio of 1.25 means the right build took 20% less time than the left.
For ratio `r`, the change in time from left to right is
`100 × (1/r − 1)` percent.

## How Dyno estimates the ratio

Each round compares the builds and repeats each build against itself.
Each comparison uses four batches in ABBA or BAAB order. Dyno averages
the two log ratios in each round and takes the median across rounds.
Exponentiating that median gives the paired estimate. Dividing the
displayed median times per call can give a different answer.

Dyno resamples adjacent pairs of rounds together to estimate uncertainty.
The intervals describe variation within one session. To assess
repeatability, collect independent sessions and keep every attempt.

When reporting a result, include the operation, build identities, host,
CPU and elapsed microseconds per call, paired intervals and control
results. Keep the samples so others can [replay the session](cli.md#replay-a-session).
