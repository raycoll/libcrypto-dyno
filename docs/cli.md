# Running Dyno

Run commands from the directory containing `./dyno`. Use
`./dyno compare --help` for input options. Give each attempt a new output
directory so you can inspect an interrupted run or compare retries.

## Build tools

Builds use up to eight parallel jobs per library, capped by the logical CPU
count and, where available, CPU affinity and Linux cgroup v2 quotas.
Set `--jobs N` to choose the number yourself.

Use Python 3.11+, Clang, `nm`, `size` and a Rust compiler with edition
2024 support. Source builds also need Git, Bash, Make and Perl.
`./dyno doctor --json` checks all providers and exits with status 2
if any tool is missing. Check which tools your build needs below.

| Library | Additional requirements |
| --- | --- |
| AWS-LC or BoringSSL | CMake, Go and clang++ |
| fastp | Git, `ar`, [crypto-notes 000002](https://github.com/anthropics/crypto-notes/tree/a9d52cd52f439085d5bcb306a8c318cd258878e9/notes/000002-fast-p521-p384) with the small C adapter |
| OpenSSL 3 | Configure and the EC API enabled |
| LibreSSL | CMake and portable release sources with generated headers |

Use trusted sources and archives. Building and measuring execute local code.
Dyno builds Git revisions in separate directories. A path alone means
`HEAD`. Append `@REF` to select a branch, tag or commit.

## Compare three libraries

With AWS-LC and BoringSSL from the [quickstart](quickstart.md), add
OpenSSL 3. Preview compares the first input with each later input.
Remove `--preview` to build and time both pairs.

```sh
git clone -b openssl-3.5 https://github.com/openssl/openssl.git ../openssl
./dyno compare ../aws-lc ../boringssl ../openssl \
  --bench p384 --api EVP_PKEY_sign --wait-idle 180 --preview
```

Use `--preview` without `--output` or `--format`. To save results,
replace `--preview` with `--output runs/grid`. Use `--format ascii`
to print a table.

## Compare fastp with libcrypto

Pass the local crypto-notes repository root on either side. Dyno builds
the committed C implementation and assembly with the note's `bench/mac`
adapter and automatic CPU dispatch. The example uses the tested revision
on Apple silicon. Use the default build profile and commit any edits first.

```sh
note=../crypto-notes@a9d52cd52f439085d5bcb306a8c318cd258878e9
./dyno compare ../aws-lc "$note" --bench p521 --capabilities --output runs/pair521
./dyno run --pair runs/pair521 --mode review --output runs/p521
./dyno explain fastp_sign --from runs/p521
```

Use `--bench p384` for P-384. To time one row, add `--api` with its ID or
either function name. Each row measures a complete task with different
API costs on each side.

| ID | libcrypto | fastp |
| --- | --- | --- |
| `ecdsa_raw_sign` | `ECDSA_do_sign` and free the signature | Randomness, SHAKE256 nonce derivation and `fastp_sign` |
| `ecdsa_raw_verify` | `ECDSA_do_verify` with parsed inputs | `fastp_verify` with raw coordinates and fixed-width signature |
| `keygen_encode` | Allocate, `EC_KEY_generate_key`, `EC_POINT_point2oct`, free | Draw a scalar and call `fastp_public_key` for raw coordinates |
| `ecdh_decode` | `EC_POINT_oct2point` and `ECDH_compute_key` | Draw a seed and call `fastp_ecdh` on raw coordinates |

Signing and verification start with a digest and exclude DER conversion.
ECDH includes peer validation and returns the shared x coordinate without
a KDF. These timings cannot predict EVP or TLS performance.

## Compare runtime settings

Choose one measurement preset for the comparison with `--mode`.
A dispatch suffix selects the fastp routines for one input.
Use `--input PATH[@REF][:DISPATCH]` for each input. You can also put a
plain baseline path first. Only `--input` reads a dispatch suffix.
Positional paths keep literal colons. If a filename ends in a colon
and a word, append `:default` to use it with `--input`.

For example, compare four fastp settings with one local AWS-LC build.

```sh
note=../crypto-notes@a9d52cd52f439085d5bcb306a8c318cd258878e9
./dyno compare --bench p384 --mode quick --output runs/grid \
  --input ../aws-lc --input "${note}:auto" --input "${note}:noroutines" \
  --input "${note}:nopairs" --input "${note}:portable"
```

Fastp selects routines at runtime. These settings reuse one binary.

| Suffix | What runs |
| --- | --- |
| `auto` (default) | All features detected by the adapter |
| `noroutines` | Disable CPU-specific tuned routines |
| `nopairs` | Also disable paired operations on supported CPUs |
| `portable` | Keep only the adapter's DIT and SB feature bits where available |

The grid shows each CPU mask and the selected feature bits that differ
between columns. An enabled bit allows the implementation to use a feature.
It does not show which instructions ran. Compare `noroutines` with `nopairs`
to isolate the PAIRS setting. Comparing `auto` with `nopairs` can change
both TUNED and PAIRS.

Each call handles one operation. The worker repeats calls sequentially
to collect a sample. SIMD within a call does not change the count.

With three or more inputs, each column shows the paired change in CPU
time against the first input. Dyno measures that baseline again for each
column. Negative values mean less time per call. A failed check or an
uncertain result replaces the percentage. Add `--mode smoke` to check
execution only, or `--verbose` to expand every pair.

With two inputs, Dyno shows the pair directly. For example, isolate the
effect of paired operations on ECDH, or inspect a pair from the grid.

```sh
./dyno compare --input "${note}:noroutines" --input "${note}:nopairs" \
  --bench p384 --api fastp_ecdh --verbose
./dyno report --from runs/grid
./dyno replay --from runs/grid/pair-002/capture --verbose
```

Use `./dyno run --input "${note}:auto" --bench p521` for a single setting.
A saved pair keeps its original settings. To change them, start a new run.

## Choose a measurement preset

Use the same `--mode` with `compare` and `run`. For example, preview the
measurement plan for one API. Remove `--preview` to run it.

```sh
./dyno compare ../before ../after --api EVP_PKEY_sign --mode review --preview
```

| Mode | Work per operation | Example calls per batch for EVP_PKEY_sign |
| --- | --- | ---: |
| `smoke` | Check execution only, without a performance verdict | 30 |
| `quick` | Time short batches over 24 paired rounds | 360 |
| `review` | Time larger batches over the same 24 paired rounds | 2,880 |

Batch sizes depend on the operation. Both timed presets use the same
controls and confidence interval method. Longer batches can still fail
a control. Use `--api` to select operations with any preset.

Choose either `--mode` or `--suite`. Without an API filter, `--mode smoke`
checks shared operations and `--suite smoke` checks the core set.

## Choose a benchmark

Use `--bench p384` or `--bench p521` to time the shared calls both builds
support. Dyno accepts `P-384` and `P-521` too. List the candidates, preview
the comparison, then run it.

```sh
./dyno explain p521
./dyno compare ../before ../after --bench p521 --preview
./dyno compare ../before ../after --bench p521
```

An explicit benchmark selects quick timing by default. Add `--api` to
narrow the run. With two paths alone, `compare` checks the P-384 core
operations. A single path with `run` selects quick timing.
Use `--capabilities` to see which calls each build supports.

For example, compare two local AWS-LC revisions. Replace the paths
and refs with your own. Use full commit IDs to repeat a run.

```sh
./dyno explain EVP_PKEY_sign --bench p521
./dyno compare '../aws-lc@HEAD^' ../aws-lc@HEAD --bench p521 --api EVP_PKEY_sign --preview
./dyno compare '../aws-lc@HEAD^' ../aws-lc@HEAD --bench p521 --api EVP_PKEY_sign --wait-idle 180
```

To test a local dependency change, keep the AWS-LC revision fixed.

```sh
./dyno compare ../aws-lc ../aws-lc --bench p521 --right-bignum ../s2n-bignum@HEAD --api ECDSA_verify --preview
```

Remove `--preview` to build and measure. Use a wrapper revision that
supports the dependency. If a branch already includes an import, compare
the two wrapper commits directly to use each one's vendored code.

`--bench` works with static archives and `run PATH` too. A saved pair or
lock keeps its benchmark. With `run --pair` or `run --lock`, omit timing
options for a smoke check or pass the matching `--bench` for quick timing.
To change benchmarks, start a new comparison. Replaying a capture reads its curve
automatically. Filter a folder containing both curves with
`./dyno results --from runs --bench p521` or
`./dyno report --from runs --bench p521 --format csv`.

## Choose a call

`./dyno explain` lists known workloads. To see which ones two builds
support, use `--capabilities`. This builds and checks both sides without
timing. Replace the paths below with your local checkouts.

```sh
./dyno compare ../before ../after --capabilities
./dyno explain EVP_PKEY_sign
```

Select a C name or workload ID with `--api`. Repeat the flag to time
several calls. On its own, `--api` selects quick timing on P-384.
For a single build, `./dyno run ../before --api EVP_PKEY_sign` measures
the build against itself.

## Read a timing table

For several operations, `compare`, `run` and `replay` show the host and
shared build settings once. Different settings appear under the two
inputs, alongside revisions and any patch IDs. For a supplied archive,
Dyno identifies the archive by its SHA-256 prefix. Headers can suggest
the library, but the compiler that built the worker tells you nothing
about how that archive was built.

- **Before** is the first input (left). **After** is the second (right).
  These labels follow input order, even if you reverse the revisions.
- **Before (us)** and **After (us)** show median thread CPU time in
  microseconds per call.
- **Change** is the paired percentage change from Before to After.
  A negative value means After took less time. The percentage can differ
  from a calculation using the two displayed medians.

The summary counts how often After was faster or slower. Dyno checks
both CPU and wall time and the same-build controls. If both intervals
fit inside the 5% band, the row says `within 5%`. Uncertain results,
failed controls, clock disagreements and exclusions stay visible with
the reason in place of the timings.

To review every operation measured in a capture, omit `--api`. The
ASCII and Slack reports include the full table, including variants such
as `EC_POINT_mul kG` and sequences such as key generation followed by ECDH.

Use `--verbose` for CPU and wall times, paired left/right ratios, 95%
intervals, same-build checks and full build IDs. A ratio of 2 means the
right build took half the time. Default replay shows these statistics
for a single operation. The compact ASCII and Slack tables omit them.
To inspect the intervals and controls for a saved run, use

```sh
./dyno replay --from runs/timing --verbose
```

For scripts, use `--json`. Use `replay --timer both --json` for joint decisions.

## Check once and reuse the builds

```sh
mkdir -p runs
./dyno compare ../before ../after --mode smoke --api EVP_PKEY_sign --output runs/pair
```

Check `runs/pair/check.json` for interoperability failures. Stop if a
check failed. To time the same call with the saved workers, select it again.

```sh
./dyno run --pair runs/pair --api EVP_PKEY_sign --wait-idle 180 --output runs/timing
./dyno explain EVP_PKEY_sign --from runs/timing
./dyno results EVP_PKEY_sign --from runs/timing
```

If the host stays busy, wait for other work to finish and retry the
`run` command with a fresh output path. Use `./dyno cache status` to
inspect cached builds. `./dyno cache clean --max-mib 256` previews
removals. Add `--apply` to remove the listed entries.

## Compare a dependency or patch

Use the same AWS-LC commit on both sides to isolate a change. Compare
its vendored code with a local s2n-bignum revision, or supply a patch
against AWS-LC. Git inputs exclude uncommitted changes.

```sh
./dyno compare ../aws-lc ../aws-lc --right-bignum ../s2n-bignum@HEAD --api EVP_PKEY_sign --preview
./dyno compare ../aws-lc ../aws-lc --right-patch ../change.patch --api EVP_PKEY_sign --preview
```

Use the root of a separate s2n-bignum repository for an import. Preview
shows the revision vendored at the selected AWS-LC commit and any
requested import. The staged build records the effective revision after
patches and imports. Remove `--preview` to build and time the call.

## Bring your own libcrypto.a

Supply each static archive with its matching headers.

```sh
./dyno compare --left-lib ../before/libcrypto.a --left-include ../before/include \
  --right-lib ../after/libcrypto.a --right-include ../after/include --preview
```

Check both archive and header digests. Replace `--preview` with
`--mode smoke --output runs/archives` to check the pair. Then time signing.

```sh
./dyno run --pair runs/archives --api EVP_PKEY_sign --output runs/signing
```

Identify archives by digest. Their filenames alone cannot establish build flags
or source revisions.

## Replay a session

Python 3.11+ and its standard library suffice. Use your own copy of Dyno
to read a saved comparison, capture or export without executing the workers.
For one pair, pass the directory given to `compare --output` or its
`capture` subdirectory. For `run --pair`, use its output directory directly.
For multiple pairs, choose one pair or use `report` for the whole table.

```sh
./dyno replay --from runs/grid/pair-001
./dyno report --from runs/grid --format ascii
```

To inspect the decision in a script, request both timers.

```sh
./dyno replay --from runs/timing --timer both --json
```

Read `exclusion` first, then `joint` for each operation. With JSON output,
omitting `--timer both` gives CPU diagnostics alone. See
[Reading results](method.md) for the decision rules.

## Share a comparison

Copy the [table](demo.md) directly from `compare` or `run`. Use
`--format ascii` for plain text or `--format slack` to add code fences.
Progress goes to stderr. Neither format posts anything.

```sh
./dyno compare ../before ../after --bench p384 --format ascii > comparison.txt
```

For a saved run, `report` prints the table again without timing any calls.

```sh
./dyno report --from runs/grid --format slack
```

Review host and build details before sharing. Both formats omit local
study labels and custom configure arguments. Use `replay --verbose` on
one capture for diagnostic timings and confidence intervals.

## Save a report or share samples

```sh
./dyno report --from runs/timing --format html --output runs/review.html
./dyno export --from runs/timing --public --output runs/share
./dyno replay --from runs/share
```

Export writes a local copy. The `--public` option omits local paths.
Before sharing, review host details, commit visibility and distribution
rights. To package samples in a ZIP, run

```sh
./dyno report --from runs/timing --format bundle --public --output runs/evidence.zip
```

Check `./dyno --version` against the reader named in the ZIP's
`README.txt`. Use 1.1.0-rc.2 or later for version 3 captures. Version 1.0.0
cannot replay fastp captures. After extraction, point `replay --from` at
`sessions/session-0001/` inside the bundle. See the [file formats](../schemas/README.md)
for structured inputs and outputs.

## Avoid overlapping runs

Dyno uses `~/.p384-dyno-measurement.lock` for both curves so older
and newer versions can detect overlapping runs. To share a lock with
other benchmark tools, set `P384_DYNO_MEASUREMENT_LOCK` to the same
absolute file path for each run.

Before compiling for a measurement, Dyno checks that it can open the
lock file. It takes the lock only for measurement. If the file is
unwritable, fix access or set `P384_DYNO_MEASUREMENT_LOCK` consistently
for all runs. A separate lock per run cannot prevent overlap.

If the OS hides the CPU model, Dyno warns on stderr and records the
model as unknown. The architecture alone cannot identify the CPU.
