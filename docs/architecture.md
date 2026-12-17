# How a comparison runs

Dyno builds a separate executable for each library. Each executable,
called a worker, runs the selected operations against its own libcrypto.

```text
Git revisions → source lock → staged sources → build ─┐
                                                      ├→ workers → checks
Static archives and matching headers ─────────────────┘               │
                                                                      ↓
Report ← replay ← saved samples and metadata ← timed batches ← checked pair
```

- `dyno` dispatches commands. `compare.py` resolves input choices and
  coordinates the two sides.
- `sources.py` locks Git revisions and stages their contents.
  [The local pair example](../examples/local-pair.json) shows a source
  specification for `plan`. `build.py` compiles the workers.
- `native/operations.c` calls the library. `native/bench.rs` times batches.
  `native/public-v2.txt` contains public benchmark inputs. Never use these
  values as secrets.
- `measurement.py` defines the schedule and paired estimates.
  `report.py` reads saved measurements so [replay](cli.md#replay-a-session)
  can recompute the result without rebuilding either library.

[Local bignum import](../examples/local-import.json) compares the same
AWS-LC revision with its vendored code and a separate s2n-bignum checkout.
