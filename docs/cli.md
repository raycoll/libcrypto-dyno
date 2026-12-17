# Running Dyno

Run commands from the directory containing `./dyno`. Use
`./dyno compare --help` for input options. Give each attempt a new output
directory so you can inspect an interrupted run or compare retries.

## Build tools

Use Python 3.11+, Clang, `nm`, `size` and a Rust compiler with edition
2024 support. Source builds also need Git, Bash, Make and Perl.
`./dyno doctor --json` checks all providers and exits with status 2
if any tool is missing. Check which tools your build needs below.

| Library | Additional requirements |
| --- | --- |
| AWS-LC or BoringSSL | CMake, Go and clang++ |
| OpenSSL 3 | Configure and the EC API enabled |
| LibreSSL | CMake and portable release sources with generated headers |

Use trusted sources and archives. Building and measuring execute local code.
Dyno builds Git revisions in separate directories. A path alone means
`HEAD`. Append `@REF` to select a branch, tag or commit.

## Choose a call

`./dyno explain` lists known workloads. To see which ones two builds
support, use `--capabilities`. This builds and checks both sides without
timing. Replace the paths below with your local checkouts.

```sh
./dyno compare ../before ../after --capabilities
./dyno explain EVP_PKEY_sign
```

Select a C name or workload ID with `--api`. Repeat the flag to time
several calls. With two paths alone, `compare` checks execution. Adding
`--api` selects quick timing unless you specify another mode.
For a single build, `./dyno run ../before --api EVP_PKEY_sign` measures
the build against itself.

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

Check the resolved inputs. Remove `--preview` to build and time the call.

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
to read a capture or exported directory without executing the workers.

```sh
./dyno replay --from runs/timing --timer both --json
```

Read `exclusion` first, then `joint` for each operation. With JSON output,
omitting `--timer both` gives CPU diagnostics alone. See
[Reading results](method.md) for the decision rules.

## Save a report or share samples

```sh
./dyno report --from runs/timing --format html --output runs/review.html
./dyno export --from runs/timing --public --output runs/share
./dyno replay --from runs/share
```

Export writes a local copy. Review host and build identifiers before
sharing. To package samples in a ZIP, use the following command.

```sh
./dyno report --from runs/timing --format bundle --public --output runs/evidence.zip
```

After extraction, point `replay --from` at `sessions/session-0001/`
inside the bundle. See the [file formats](../schemas/README.md) for
structured inputs and outputs.

## Avoid overlapping runs

Dyno locks `~/.p384-dyno-measurement.lock` while measuring. To share
a lock with other benchmark tools, set `P384_DYNO_MEASUREMENT_LOCK`
to the same absolute file path for each run.
