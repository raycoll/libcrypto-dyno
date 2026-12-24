# Testing Dyno

Run the automated checks from the repository root with Python 3.11+ and Git.

```sh
bash ci/check.sh
```

## Check portability and replay

Run the suite on macOS and Linux. Record the native architecture for each
run. Exercise both curves on arm64 and x86-64 where available. Distinguish
emulation and mocked inventory from native timings.

- Replay a version 2 session with both estimators before and after a change.
  Compare the paired ratios, intervals, controls and exclusion.
- Time a checked pair, export it with `--public`, then replay both copies.
  Expect identical decisions and the same version 3 load policy. Confirm
  that an inconsistent limit is rejected.
- Check Linux with restricted affinity and a cgroup CPU quota. Build jobs
  follow the available capacity. The load threshold still covers the host.
  Missing CPU inventory should leave the model unknown.
- Preview a dependency import from a separate checkout, then try the
  wrapper's vendored directory. Only the first should resolve. Apply a
  patch to the vendored metadata and check that the original revision
  still matches the source commit.

## Check the first run

Follow the [quickstart](docs/quickstart.md) from a fresh directory.
Preview with `--output` and `--format` together. Expect one error naming
both options and no output directory. Repeat a timed command with
`P384_DYNO_MEASUREMENT_LOCK` pointing inside a missing directory.
The command should fail before compiling. Preview should still work.

With a writable lock, replay a completed comparison and its `capture`
directory. Compare ASCII, Slack, verbose and both JSON timer selections.
Replay a grid and check the suggested report and pair commands. Replay
an unfinished comparison and check that no result appears.

## Check ASCII alignment

Replay a capture with several operations at 80 columns. Check that the
table lines up `Operation`, `Before (us)`, `After (us)` and `Change`. Check
that ASCII and Slack reports include every measured row, including those
within 5%. Reverse the inputs to check faster and slower counts. Compare
two builds with different settings, then check that a supplied archive
shows its digest without a guessed compiler or revision. Verify the paired CPU
change against `replay --timer both --json` and check both ratios and
intervals with `--verbose`.

Try a capture with a failed control. The compact row should show the
reason without any timings or percentage. Check a single operation and
an execution-only capture too.

## Check the fastp adapter

Follow [the fastp example](docs/cli.md#compare-fastp-with-libcrypto).
Repeat for P-384 with the inputs reversed and a fresh output directory.
Expect four supported rows per curve. Check `check.json` for 15 ECDH
answers, 15 accepted peer signatures and 15 changed-digest rejections
in each direction. Confirm that `--api fastp_sign` selects one row and
`--api EVP_PKEY_sign` fails before building. Repeat with a warm cache.
Export and replay the samples, then compare the ASCII and HTML row lists.
Replay an earlier libcrypto-only capture and check that it keeps its
original operation IDs and digest.

Run [the dispatch comparison](docs/cli.md#compare-runtime-settings) on
a host that supports the four presets. Check the four columns in input
order and replay each pair with `--verbose`. The fastp worker SHA-256
should match across columns. Check that each observed mask matches the
requested setting. A misspelled preset must fail during preview. The
two-input example should show both settings side by side.

Preview a single API under each [measurement preset](docs/cli.md#choose-a-measurement-preset).
For EVP_PKEY_sign, check the batch counts against the table. Confirm
that the grid shows the same masks as the individual captures and
that the PAIRS bit changes between `noroutines` and `nopairs` on a
supported host. Repeating `run --input` must direct the caller to `compare`.

## Check the share view

Run [the sharing example](docs/cli.md#share-a-comparison). Compare stdout
from the live command with the saved report. Repeat with a multi-input
smoke check. Expect one fenced table per comparison, every operation
and the same dispatch flags. For a failed control, check that the status
replaces both timings. Repeat with `--format ascii` to check the plain
text without fences. Check stderr separately for progress.

## Check both benchmarks

```sh
./dyno explain p521
./dyno compare ../before ../after --bench p521 --preview
./dyno compare ../before ../after --bench p521 --api EVP_PKEY_sign --preview
```

The first preview should show quick timing for the shared P-521 suite.
The second should select only `evp_sign`. Neither should build or time anything.

Regenerate the public inputs in a fresh directory and compare the bytes.

```sh
mkdir -p runs
./dyno vectors --output runs/check-384.txt
./dyno vectors --bench p521 --output runs/check-521.txt
cmp native/public-v2.txt runs/check-384.txt
cmp native/public-p521.txt runs/check-521.txt
```

With trusted inputs and the [build tools](docs/cli.md#build-tools), try
the same pair twice. Use a fresh output directory for each run.

```sh
./dyno compare ../before ../after --mode smoke --output runs/check-384
./dyno compare ../before ../after --bench p521 --mode smoke --output runs/check-521
./dyno replay --from runs/check-521/capture --timer both
./dyno report --from runs --bench p521 --format ascii
```

Inspect each `check.json` for 15 fixtures, both worker identities and
changed-digest rejections. Check that the filtered report lists only
P-521. Reusing `runs/check-521` with `run --pair` and `--bench p384`
must fail before timing. Also replay a P-384 capture created before
curve selection. Its decisions and measurements should be unchanged.

## Check a native change

Install the [build tools](docs/cli.md#build-tools). Follow
[Check once and reuse the builds](docs/cli.md#check-once-and-reuse-the-builds)
with trusted inputs. Use an API affected by the change. Verify that the
smoke check passes and the timed run contains that operation.

## Check a reader change

[Export and replay](docs/cli.md#save-a-report-or-share-samples) the same
session. Compare the original and exported results with `--timer both --json`.
Check the operation IDs, exclusions, paired intervals and joint decisions.
A successful command can still report a failed control.
