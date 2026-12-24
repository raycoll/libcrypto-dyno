"""Collect paired batches from prebuilt, isolated workers."""
import csv
from datetime import datetime, timezone
import fcntl
import json
import os
from functools import cache
import subprocess
import time
import sys
import progress

from hostinfo import observe, thermal_reading
from load_policy import policy
from local_io import ROOT, FIXTURE, digest
from measurement import FIXTURES_PER_CYCLE, schedule, CONTROL, MARGIN, ROUNDS, DRAWS, SEED, COLUMNS
from curves import pair_curve
from readiness import measurement_lock
from dispatch import worker_command
from suites import collection_plan


@cache
def warn_unknown_cpu():
    print("CPU model unavailable. The capture will show an unknown model.", file=sys.stderr)


def timestamp():
    return datetime.now(timezone.utc).isoformat()


def command(*args):
    return subprocess.check_output(args, text=True).strip()


def collect(output, paths, records, smoke=False, suite="core", *,
            study_host=None, requested=None, wait_idle=None):
    if output.exists():
        raise FileExistsError(output)
    host = observe(study_host)
    cpu = host.get("machdep.cpu.brand_string", host.get("cpu", "unknown"))
    if cpu == "unknown" or cpu.endswith("(model unknown)"):
        warn_unknown_cpu()
    curve = pair_curve(records)
    fixture = curve.fixture
    if digest(fixture) != curve.corpus:
        raise ValueError("Fixture changed before measurement")
    plan = collection_plan(records, suite, smoke, requested)
    rounds, seed = (2 if smoke else ROUNDS), SEED
    reg = dict(curve=curve.name, version=3, load_policy=policy(host), registered=timestamp(),
               host=host, builds=records, suite=suite, smoke=smoke, rounds=rounds,
               seed=seed, controls=CONTROL, margin=MARGIN, bootstrap=DRAWS, block=2,
               fixture_sha256=curve.corpus, collector_sha256=digest(__file__),
               source={name: sha for build in records.values()
                       for name, sha in build["native_inputs"].items()}, **plan)
    if requested is not None:
        reg["requested"] = requested
    for side, path in paths.items():
        records[side]["worker_sha256"] = digest(path)
        records[side]["preflight"] = command(*worker_command(path, records[side], fixture, "check"))
        if records[side]["preflight"] != "15 fixtures passed":
            raise ValueError("preflight failed")
    runs = list(schedule(reg["cycles"], rounds, seed))
    raw = output/"raw.csv"
    with measurement_lock() as lock:
        if not smoke and wait_idle is not None:
            from readiness import acquire
            reg["start_load"] = acquire(lock, host, wait_idle)
            reg["registered"] = timestamp()
            if any(digest(p) != records[k]["worker_sha256"] for k,p in paths.items()):
                raise ValueError("Worker changed while waiting")
        else:
            fcntl.flock(lock, fcntl.LOCK_EX)
        output.mkdir(exist_ok=False)
        registration = output/"registration.json"
        registration.write_text(json.dumps(reg, indent=2))
        saved = digest(registration)
        with raw.open("x") as fp, (output/"host.jsonl").open("x") as telemetry:
            writer = csv.writer(fp)
            writer.writerow(COLUMNS)
            last = 0
            for row in runs:
                index, op, _, _, _, side, n, offset = row
                if index != last:
                    last = index
                    progress.emit("round", index=index, total=rounds)
                    print("round", index, timestamp(), file=sys.stderr, flush=True)
                    sample = dict(round=index, utc=timestamp(), load=os.getloadavg())
                    if thermal := thermal_reading(host):
                        from readiness import thermal_limit
                        sample["thermal"] = thermal
                        sample["throttled"] = bool(thermal_limit(thermal))
                    print(json.dumps(sample), file=telemetry, flush=True)
                start = time.monotonic_ns()
                cmd = worker_command(paths[side], records[side], fixture, op, str(n), str(offset))
                values = list(map(int, command(*cmd).split(",")))
                if len(values) != 3 or values[0] != n * FIXTURES_PER_CYCLE or min(values) <= 0:
                    raise ValueError("invalid batch")
                writer.writerow([*row, *values, start])
                fp.flush()
        if digest(registration) != saved or any(
                digest(p) != records[k]["worker_sha256"] for k,p in paths.items()):
            raise ValueError("worker or registration changed during measurement")
        (output/"manifest.json").write_text(json.dumps(dict(
            finished=timestamp(), batches=len(runs), sha256={f:digest(output/f) for f in
            ("registration.json", "raw.csv", "host.jsonl")}), indent=2))
