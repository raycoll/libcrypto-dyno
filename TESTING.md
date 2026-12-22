# Testing Dyno

Run the automated checks from the repository root with Python 3.11+ and Git.

```sh
bash ci/check.sh
```

## Check ASCII alignment

Replay a multi-workload capture at 80 columns, then repeat with
`--verbose` and `--timer both --json`. The default should line up the
left and right times and both ratios. Compare the detailed intervals with
the JSON. Check a capture with a failed control. The default must show
the reason and leave out the affected ratio. Check a single workload and
an execution-only capture too.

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
