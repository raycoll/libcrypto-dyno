# Dyno JSON formats

For timing decisions, replay a capture with both clocks. For example,
from the Dyno directory, set `BUNDLE` to the bundle root and run

```sh
./dyno replay --from "$BUNDLE/sessions/session-0001/" --timer both --json
```

Check the exit status first. Skip smoke checks and excluded sessions, then
read the decision for each operation from `joint`.

JSON Schema 2020-12 checks the structure of individual documents. Replay
also verifies the capture files and the order of timed calls. Keep
`both.json` and `result.json` together so the relative references resolve.

| File | What it describes |
| --- | --- |
| [spec.json](spec.json) | Input to `plan --spec`. Local paths resolve relative to the spec. Public HTTPS objects require pins. |
| [lock.json](lock.json) | Source lock written by `plan --lock` or printed by a source preview. Keep the accompanying `.local.json` path mapping private. |
| [both.json](both.json) | Combined output of `replay --timer both --json`, `run --pair DIR --json` and individual comparisons with `--mode`, `--api` or the quick timing implied by `--bench`, plus `--json`. |
| [result.json](result.json) | Single clock from `replay --json` or `replay --timer wall --json`. Also the CPU output of a single pair from `compare` or `run --lock` with `--json` when no mode, API or implicit quick timing applies. |
| [error.json](error.json) | Last line of stderr for handled command failures that emit JSON diagnostics. |

## Finding and explaining results

Use `results --json --allow-empty` to accept a filter with zero matches in a
nonempty collection of verified captures. The response is `{"sessions":[]}`
with exit 0. An unknown workload, an empty directory or a broken capture
still exits 2. Without this opt-in, a filter with zero matches exits 2.

The `results --json` object contains sessions sorted by registration time
and raw SHA-256. Each session includes paths, raw_sha256, registered,
host, builds, suite, smoke, operations, exclusion, joint, cpu and wall.
Without an API or ID, joint is empty and both result arrays are empty.
A query returns rows only for matching operations. This is local data
including filesystem paths. Use export to prepare a share.

The `explain --json` object contains curve, registry_sha256 and workloads. Each
workload has id, api, calls, tier, scope, boundary and fixtures. With
`--from DIR` the top level adds registration, raw_sha256, exclusion and
peak_load. A recorded workload adds cycles, warmup_calls_per_batch,
timed_calls_per_batch, cpu, wall and the joint status. A selected workload
outside the capture has status `absent from capture` and per-side probes.
Without a query or suite, a capture lists only its recorded operations.

## Inputs and receipts

| Command | Output |
| --- | --- |
| `stage` | Prints the receipt saved in `stage.json`. Check `lock_sha256` and each source’s `effective_tree` after applying patches. |
| `build` | Prints `build.json`, including the worker and archive digests for each side. |
| `check` | Prints the receipt saved to `--output`. Match each `worker_sha256` to the build before using the verification counts. |
| `export` | Prints the exported `manifest.json`. Its `sha256` map covers registration, raw samples and host readings. Replay the exported directory to verify it. |
| `doctor` | Prints a tool inventory. A nonempty `missing` list gives exit 2. |
| `cache status --json` and `cache clean --json` | Lists entries, skipped paths and byte totals. Compare `selected_bytes` with `removed_bytes` to see what changed. |
| `host` | Prints Linux host observations. The optional `--output` file holds a random label and any operator declarations. |
| `vectors` | Writes benchmark inputs to `--output` and prints the SHA-256 digest as plain text. |

A source-only compare preview returns the ordinary lock. When one or both
sides are prebuilt, compare returns a separate `compare-archives-v1` lock
with an archive object on each supplied side. Its repo comes from the
headers, origin is supplied, profile is unknown, and archive and
headers_sha256 are lowercase SHA-256 digests. The header hash covers sorted
paths relative to include, each UTF-8 path followed by a zero byte and
the raw 32-byte file digest. The top-level profile applies only to Git
sources. Use this lock with `run --build-dir` and the matching workers.
To rebuild use compare again with the original inputs. Source plan and
stage commands accept only ordinary source specs and locks.

## Exit status and recovery

Exit 0 means the command completed. An argument error can exit 2 with
plain text on stderr. For a handled JSON error, parse the last stderr
line because subprocess diagnostics can precede it.

| Failure category | Recovery |
| --- | --- |
| invalid_input | Correct flags, filters, paths or build selection. A report option error needs no new capture. Plan again if an input changed |
| unavailable_input | Restore the exact local object or missing tool. Recreate the lock in a fresh location if needed |
| invalid_evidence | Preserve the failing capture. Obtain an intact export and compare its digest independently |
| unsupported_suite | Review the probes. Only run comparisons with matched APIs |
| execution_failed | Read local logs for the failing command. Use a new output after fixing the build or preflight |
| output_exists | Choose an unused output path. |

Timed compare and run return host_busy (exit 2) on readiness timeout or
interrupted (exit 130) on Ctrl-C during measurement. The last stderr line
contains recovery.argv. Inspect the argument array and run it from the
same trusted checkout without a shell. It reuses the build, waits up to
the original positive budget (60 seconds after an immediate failure)
and names an unused directory. It preserves the chosen output format.
For a series, the retry covers only the stopped pair. Check the diagnostic
for the first unstarted pair. Run each remaining pair with `run --pair`
and the original timing options before reporting the whole series.
Keep this diagnostic private. It includes
local paths. Retry with a bounded attempt budget. A control failure is a
measurement outcome, never an automatic request to retry.

## Capture versions

Version 3 registrations record `load_policy` with `metric` set to `load1`
and `limit` equal to the positive integer `host.logical`. Replay checks
this policy against the recorded host. A peak at or above the limit
excludes a timed session on any CPU. Public exports retain the policy.
A missing `throttled` field means no thermal observation was available.

Readers through 1.1.0-rc.1 reject version 3. The current reader also
accepts version 2, preserving its original high-load exclusion at 18 on
Apple M5 Max only. The source spec and estimator versions are independent.

## Reading a timing decision

Smoke checks give `null` for `peak_load`. For timed runs, session exclusion
takes precedence over control failure, followed by clock agreement.
Inspect both clocks for individual control failures even in excluded runs.

For a single clock, check registration.smoke first. Smoke-only rows cannot establish a timing difference. For a measured row the verdict is one of Control failed, Inconclusive, Within 5%, Left lead or Right lead. A control failure invalidates that row regardless of the estimated ratio. An inconclusive row has valid samples with insufficient separation. Neither state requests an automatic retry. Report both and preserve the evidence.

The machine-readable timing row uses **us** for left and right microseconds per call and **ops_per_sec** for their reciprocals scaled by one million. The paired interval is left divided by right. A positive **reduction_pct** is the estimated saving when moving to the right side. The summary does not account for between-day variance.

Text replay defaults to both clocks. To preserve existing integrations,
`replay --json` defaults to CPU. For automated decisions explicitly pass
`--timer both --json` and inspect exclusion and joint. Single-clock
estimates are diagnostics even when one clock suggests a difference.
A timed single-clock JSON response warns on stderr. A script must request
both clocks because a single-clock response omits session exclusions.

After checking the producer exit status, apply this rule to the combined
JSON document. A missing decision, an excluded session, failed controls
or disagreeing clocks cannot justify reporting a direction.

```python
def lower_time_side(result, operation):
    if result["cpu"]["registration"]["smoke"] or result["exclusion"]:
        return None
    decision = result["joint"].get(operation)
    return decision if decision in ("left", "right") else None
```

## Report version 1

`./dyno report --from DIR --format json` writes schema_version 1 and
sessions in collection order. Each has a raw_sha256, registered timestamp,
suite, host fields, smoke, peak_load, exclusion, left and right build
fields and observations. Each observation has operation, api, boundary,
decision, cpu_change_percent and cpu_saved_percent. Time fields are absent
for smoke rows. CPU and wall times are in microseconds per call. Interval
keys name the clock, arm and low, ratio or high. cpu_change_percent is
100 times (1 / cpu_cross_ratio - 1), the signed change from left to right.
For compatibility cpu_saved_percent retains the magnitude of the reduction
relative to the higher time. Both percentages are null without a supported
direction on both clocks.
For supplied archives, `left_compiler` or `right_compiler` is null
(empty in CSV). The worker toolchain cannot identify the archive compiler.
Check the session exclusion before interpreting a row. An empty link field
means Dyno has no verified public URL for that revision. It says nothing
about whether the source itself is public. Use the export for independent replay.

## Progress v1

Pass --events FILE to compare or run with a fresh filename in an
existing directory. Each UTF-8 JSON line contains schema_version 1,
operation (compare or run), event and elapsed_ms since argument parsing.
The first event is started. Intermediate events can include resolving,
building, checking, measuring and round. A round has one-based index
and total. Output paths are local. Keep this log private.

Compare and run flush stdout before emitting completed. If a downstream
reader closes the pipe, the producer exits 141 without a traceback or a
JSON diagnostic. Other detected result write failures exit 2 with an
execution_failed diagnostic. Both cases emit failed when the event
stream remains writable. A successful flush
cannot establish whether the consumer processed the result. Check both
processes in a pipeline. Use a fresh log on retry.

Completed commands end with completed. Handled failures end with failed
and category. Busy or interrupted measurements may include retry_argv
for the next attempt. Pass this array directly to a subprocess without
a shell. A killed process or failed write can leave a partial stream.
Argument parsing and log creation failures can precede started. Use
exit status, diagnostics and replay of the saved manifest to determine
success. Completion alone says nothing about performance.

## Comparison series v1

With three or more inputs (positional or repeated `--input`), `compare --json` returns format
`p384-series-v1`, a boolean preview and an ordered pairs array. Each
entry contains pair (pair-001 onwards) and result (the lock for preview,
the combined replay for execution). A pair progress event gives index
and total during preparation. Each measuring event names the capture.
Failure ends the invocation. Inspect saved pair directories and never
treat an incomplete series as a complete result.

The capture version and estimator are independent. Current timed replay
identifies `paired-v3` in the estimator field. The explicit
`--estimator legacy-v2` option preserves the previous JSON, which omitted
that field. Keep the estimator alongside the raw digest when comparing
analyses.

## Curve identity

The CLI maps `--bench p384` and `--bench p521` to the top-level `curve`
field in a v2 spec. Set it to `p384` or `p521`.
If omitted, the lock and workers default to P-384. New captures write
`registration.curve` and the same value in each build. P-384 captures
created before this field was introduced remain readable. A P-521
registration requires the P-521 corpus and operation catalog digests.
Exports preserve these fields.

Results and reports identify the curve per session. The capability
document and interoperability receipt carry a top-level `curve`.
Format IDs beginning with `p384-` name existing wire formats. Read
the curve field to identify the benchmark.

## Capability inventory

`compare --capabilities --json` returns `p384-capabilities-v1`. Inputs
are ordered as supplied. Each operations entry maps an ID to one status
per input, in that order. Common IDs require every status to be supported.
The result has no timing samples. Source and static archive inputs can
identify aws-lc, boringssl, openssl or libressl. Only the first two support
public review shorthand. A local fastp source uses repo `fastp`. A
fastp side can specify `dispatch_request` as `auto`, `noroutines`,
`nopairs` or `portable`. The resulting build records both that request
and the observed `dispatch` as `cpu MASK of AVAILABLE`. Older captures
may omit the request. The mask identifies enabled features. It cannot
establish which instructions ran. Single-input timing retains the two-arm result
format with matching worker digests.

## Linux host labels

The optional `host.study_host` field in a registration records a
host label supplied by the operator. Review it before sharing a capture.
