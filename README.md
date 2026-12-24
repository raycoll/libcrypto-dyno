# libcrypto-dyno

Compare P-384 and P-521 operations across libcrypto builds or against
[fastp](docs/cli.md#compare-fastp-with-libcrypto). Dyno checks each build
against itself for noise and saves the samples for offline replay.

[Quickstart](docs/quickstart.md) · [Static libraries](docs/cli.md#bring-your-own-libcryptoa) · [Patches and s2n-bignum](docs/cli.md#compare-a-dependency-or-patch) · [Other calls](docs/cli.md#choose-a-call)

## Compare two commits

P-384 is the default. For [P-521](docs/cli.md#choose-a-benchmark), add `--bench p521` to both commands.

From Dyno’s directory, preview the first parent of `HEAD` (left) and
`HEAD` (right) in a trusted AWS-LC checkout. This needs Python 3.11+,
Git and both commits. Uncommitted edits are excluded.

```sh
./dyno compare '../aws-lc@HEAD^' ../aws-lc@HEAD --api EVP_PKEY_sign --preview
```

Preview skips the build. To pin the revisions, use `PATH@SHA` with
each full commit ID. Check the [build tools](docs/cli.md#build-tools),
then time signing. Dyno waits up to 180 seconds for an idle host
after building.

```sh
./dyno compare '../aws-lc@HEAD^' ../aws-lc@HEAD --api EVP_PKEY_sign --wait-idle 180
```

## Example P-384 result

One Apple M5 Max run compared AWS-LC `e8f63f61` (left) with
`c22d3ed6` (right). Times are in microseconds per call.

```text
EVP_PKEY_sign   within 5%

us/call    left   right  paired left/right    95% interval
CPU      43.750  43.678              1.002  [0.992, 1.014]
Wall     43.777  43.699              1.001  [0.990, 1.015]
```

The same-build checks passed. Both intervals fit inside the 5% band
and include equal time (1.0). The slightly lower times on the right
don’t establish a speedup.

Dyno saves samples under `runs/`. Add [`--format slack`](docs/cli.md#share-a-comparison)
to print a table you can paste into a message.

[CLI guide](docs/cli.md) · [Intervals and controls](docs/method.md) · [Offline replay](docs/cli.md#replay-a-session) · [Contributing](CONTRIBUTING.md)
