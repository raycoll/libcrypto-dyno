# How a comparison runs

`--bench` selects a benchmark by ID. Each current ID names a curve and
its public fixtures. The pair selects a workload catalog. `--api` filters that catalog.
Workers are specific to a curve and a library build. The source lock
pins the curve before worker lookup. A cache hit must match the
curve, library, headers, toolchain and native inputs.

```text
Git revisions or static archives + benchmark ID
                ↓
                baseline paired with each candidate and its dispatch
                ↓
        source lock → source adapters → cache or build → worker per input
                               ├─ libcrypto → operations.c
                               └─ fastp → bench/mac/small.c + fastp.c
                                        ↓
  public vectors → independent checks and signature exchange
                                        ↓
     workload plan + host load policy → timed batches and controls
                                        ↓
                registration + samples → replay → timing table and reports
```

- `curves.py` defines each curve's input sizes and corpus identity.
  `suites.py` applies `operations-p521.json` to `operations.json` for P-521.
  A null entry omits a curve-specific operation. Replay checks the digest
  of the resulting ordered catalog.
- `vectors.py` generates deterministic fixtures. `public_points.py`
  checks public test data independently of the measured libraries.
  Never use these inputs or variable-time checks with secrets.
- `interoperability.py` binds the receipt to the workers and curve.
  `evidence.py` rejects mismatched registrations, corpora and catalogs.

- `dyno` dispatches commands. `compare.py` resolves input choices and
  coordinates the two sides. `readiness.py` checks measurement lock
  access before compilation. `campaign.py` takes the lock at measurement.
  For replay, `results.py` selects the capture of a single comparison
  or passes a direct capture to the same evidence verifier.
- `hostinfo.py` observes the host and determines build parallelism.
  `load_policy.py` supplies the start threshold and the replay rule.
  Replay uses the recorded host and registration version.
- `suites.py` selects the schedule, catalog digest and execution details
  for a pair. The collector uses that plan for either adapter.
  `fastp_contract.py` maps shared operations to calls and validates
  observed CPU settings against the requested preset.
- `dispatch.py` reads runtime settings from explicit inputs. Workers
  share a build across settings. After a cache hit or build, Dyno records
  the observed CPU mask and checks it again at worker startup.
  `series.py` summarizes the individual pairs using their own controls
  and paired estimates.
- `sources.py` locks Git revisions and stages their contents.
  [The local pair example](../examples/local-pair.json) shows a source
  specification for `plan`. `awslc.py` checks the dependency checkout,
  reads the original pin from the selected Git commit and stages imports
  through the wrapper's importer. `build.py` compiles the workers.
- `fastp.py` stages the required blobs from the locked Git tree. A pair
  containing fastp uses a separate four-row catalog and registry digest.
  Each worker checks the public fixtures. The workers exchange fresh
  signatures in both directions and reject a flipped digest. Conversion
  between fixed-width signatures and DER happens outside timing.
- `native/operations.c` calls libcrypto. `native/bench.rs` times batches.
  Both sides compile for the same curve, with no selection in the timed loop.
- `measurement.py` defines the schedule and paired estimates.
  `report.py` reads saved measurements so [replay](cli.md#replay-a-session)
  can recompute the result without rebuilding either library.
  `timing_header.py` formats recorded host and build facts. `report.py` and
  `reporting.py` share the comparison table for terminal and saved reports.
  The ASCII and Slack formats in `reporting.py` use the same verified
  decisions for live and saved comparisons. `series.py` groups related
  pairs into one grid before Slack formatting.

[Local bignum import](../examples/local-import.json) compares the same
AWS-LC revision with its vendored code and a separate s2n-bignum checkout.
