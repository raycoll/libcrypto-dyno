"""Pure paired measurement protocol. No paths, registry reads, clocks or subprocesses."""
from collections import defaultdict
import math
import random
import re
import statistics
from load_policy import check_policy, high_load

ESTIMATOR = "paired-v3"
LEGACY = "legacy-v2"
SEED = 384107008
DRAWS = 10_000
CONTROL = 1.02
MARGIN = 1.05
ROUNDS = 24
FIXTURES_PER_CYCLE = 15
COLUMNS = "round operation arm leg label side cycles offset n cpu_ns wall_ns start_ns".split()
ARMS = {"cross": ("left", "right"), "left_self": ("left", "left"),
        "right_self": ("right", "right")}


def schedule(cycles, rounds, seed):
    rng = random.Random(seed)
    cells = [(op, arm) for op in cycles for arm in ARMS]
    plans = {}
    for cell in cells:
        choices = ["ABBA", "BAAB"] * (rounds // 2)
        rng.shuffle(choices)
        plans[cell] = choices
    for index in range(rounds):
        order = cells.copy()
        rng.shuffle(order)
        for op, arm in order:
            for leg, label in enumerate(plans[op, arm][index]):
                yield [index + 1, op, arm, leg, label, ARMS[arm][int(label == "B")],
                       cycles[op], index % 15]


def interval(logs, seed, estimator=ESTIMATOR):
    if estimator not in (ESTIMATOR, LEGACY):
        raise ValueError("Unknown paired estimator")
    blocks = list(zip(logs[::2], logs[1::2]))
    rng = random.Random(seed)
    draws = sorted(statistics.median([x for pair in rng.choices(blocks, k=len(blocks))
                                      for x in pair]) for _ in range(DRAWS))
    # Mirror the two ranks so negating the log ratios reverses the interval.
    upper = 9749 if estimator == LEGACY else -250
    return [math.exp(x) for x in (draws[249], statistics.median(logs), draws[upper])]


def outcome(compare, a, b):
    if any(x[0] < 1/CONTROL or x[2] > CONTROL for x in (a, b)):
        return "Control failed"
    low, _, high = compare
    if low > MARGIN:
        return "Right lead"
    if high < 1/MARGIN:
        return "Left lead"
    if low >= 1/MARGIN and high <= MARGIN:
        return "Within 5%"
    return "Inconclusive"


def estimate(samples, timer, estimator=ESTIMATOR):
    """Estimate one operation from one clock. Each label occurs twice per round."""
    intervals = {}
    seed = SEED + 100 * (timer == "wall" and estimator == LEGACY)
    for index, arm in enumerate(ARMS):
        x, y = (samples[arm, label] for label in ("A", "B"))
        # Subtraction reverses exactly when operands swap. Preserve old rounding
        # only when reproducing the previous reader.
        ratios = [math.log(a/b) if estimator == LEGACY else math.log(a)-math.log(b)
                  for a, b in zip(x, y, strict=True)]
        logs = [0.5 * (a+b) for a, b in zip(ratios[::2], ratios[1::2], strict=True)]
        # Resample the same round blocks for both controls, regardless of side.
        draw_seed = seed + index if estimator == LEGACY else seed
        intervals[arm] = interval(logs, draw_seed, estimator)
    times = [statistics.median(samples["cross", label]) for label in ("A", "B")]
    return dict(us=times, intervals=intervals,
                verdict=outcome(intervals["cross"], intervals["left_self"], intervals["right_self"]),
                reduction_pct=100*(1-1/intervals["cross"][1]), ops_per_sec=[1e6/v for v in times])


def dependency(build):
    if "import_meta" in build:
        return next(v.split()[1] for v in build["import_meta"].splitlines()
                    if v.startswith("commit:"))
    return build.get("s2n_commit",build.get("effective",{}).get("commit",""))


def validate_protocol(reg, cycles):
    smoke = reg["smoke"]
    rounds = 2 if smoke else ROUNDS
    check_policy(reg)
    if (reg["cycles"], reg["rounds"], reg["seed"], reg["controls"],
        reg["margin"], reg["bootstrap"], reg["block"]) != (
            cycles, rounds, SEED, CONTROL, MARGIN, DRAWS, 2):
        raise ValueError("Invalid measurement protocol")
    for side in ("left", "right"):
        build = reg["builds"][side]
        if build.get("origin") == "supplied":
            if ("commit" in build or build.get("profile") != "unknown" or dependency(build)
                    or any(k in build for k in ("settings", "effective_tree", "input_patch_sha256", "flags"))):
                raise ValueError("Unverified source or profile for supplied archive on " + side)
            if not re.fullmatch("[0-9a-f]{64}", build.get("headers_sha256", "")):
                raise ValueError("Missing supplied header digest on " + side)
        elif not re.fullmatch("[0-9a-f]{40}", build["commit"]):
            raise ValueError("Invalid commit for " + side)
        for field in ("worker_sha256","archive"):
            if not re.fullmatch("[0-9a-f]{64}", build[field]):
                raise ValueError(f"Invalid {field} for {side}")
        if build["preflight"] != "15 fixtures passed":
            raise ValueError("Missing successful preflight")


def validate_rows(data, cycles, rounds, seed, batches):
    """Check all rows, including operations omitted by a display filter."""
    expected = list(schedule(cycles, rounds, seed))
    if len(data) != len(expected) or len(data) != batches:
        raise ValueError("Invalid batch count")
    samples = defaultdict(lambda: defaultdict(list))
    for row, planned in zip(data, expected, strict=True):
        if len(row) != len(COLUMNS) or not all(v.isdecimal() for v in row[8:]):
            raise ValueError("Unexpected CSV values")
        if row[:8] != list(map(str, planned)):
            raise ValueError("Unexpected operation, worker or order")
        count, cpu, wall = map(int, row[8:11])
        if count != planned[6]*15 or min(cpu, wall) <= 0:
            raise ValueError("Invalid iteration count or clock")
        _, op, arm, _, label, *_ = planned
        for timer, value in (("cpu", cpu), ("wall", wall)):
            samples[timer, op][arm, label].append(value/count/1000)
    return samples


def concurrent(registration, marker):
    """Older v2 captures may store the exclusion flag inside confirmation."""
    return bool(marker or registration.get("concurrent")
                or registration.get("confirmation", {}).get("concurrent"))


def telemetry_status(samples, registration, marker):
    if [s["round"] for s in samples]!=list(range(1, ROUNDS+1)):
        raise ValueError("Missing round telemetry")
    loads=[s["load"][0] for s in samples]
    if not all(math.isfinite(v) and v>=0 for v in loads):
        raise ValueError("Invalid load value")
    peak=max(loads)
    if concurrent(registration, marker):
        return peak, "concurrent work"
    if any(s.get("throttled") for s in samples):
        return peak,"thermal constraint"
    if high_load(registration, peak):
        return peak,"high load"
    return peak,""


def joint_verdict(cpu, wall, exclusion):
    if exclusion:
        return "excluded"
    if "Control failed" in (cpu, wall):
        return "control failure"
    if cpu != wall:
        return "clock disagreement"
    return {"Left lead": "left", "Right lead": "right", "Within 5%": "within 5%",
            "Inconclusive": "uncertain", "Smoke only": "smoke only"}[cpu]


def change_percent(status, ratio):
    if status in ("left", "right"):
        return 100 * (1 / ratio - 1)
    return None


def saving(decision, ratio):
    """CPU latency saved relative to the slower side, using the paired estimate."""
    if decision == "left":
        return 100 * (1 - ratio)
    if decision == "right":
        return 100 * (1 - 1 / ratio)
    return None
