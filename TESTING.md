# Testing Dyno

Run the automated checks from the repository root with Python 3.11+ and Git.

```sh
bash ci/check.sh
```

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
