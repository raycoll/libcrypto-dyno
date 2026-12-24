"""Display v2 paired captures. Retain the original reader entry points."""
from textwrap import wrap

from evidence import load
from timing_header import header_lines
from local_io import FIXTURE
from measurement import (CONTROL, ESTIMATOR, FIXTURES_PER_CYCLE, LEGACY, change_percent,
                         dependency, interval, joint_verdict, outcome)
from suites import display_name


def replay(folder, timer="cpu", *, operations=None, estimator=ESTIMATOR):
    return load(folder, FIXTURE).clock(timer, operations, estimator)


def combined(folder, *, operations=None, estimator=ESTIMATOR):
    return load(folder, FIXTURE).both(operations, estimator)


def warn_single(report):
    """Leave the historical machine document unchanged."""
    import sys
    if not report["registration"]["smoke"]:
        print("Single-clock diagnostics only. Exclusion and joint decisions are absent. "
              "Use replay --timer both --json before drawing conclusions.", file=sys.stderr)


def identify(side):
    if side.get("origin") == "supplied":
        return (f"{side['repo']} (headers) supplied archive@{side['archive'][:10]} "
                f"worker@{side['worker_sha256'][:10]}")
    label = side["repo"] + "@" + side["commit"][:10]
    if "dispatch_request" in side:
        label += f":{side['dispatch_request']} ({side['dispatch']})"
    pin = dependency(side)
    if pin:
        label += " s2n@" + pin[:10]
    if side.get("input_patch_sha256"):
        label += " patch@" + side["input_patch_sha256"][:10]
    return label + " worker@" + side["worker_sha256"][:10]


def report_header(report, *, brief=False, width=80):
    reg = report["registration"]
    host = reg["host"]
    details = []
    if not brief:
        details.append(("Captured", reg["registered"]))
        if not reg["smoke"]:
            details.append(("Estimator", report.get("estimator", LEGACY)))
        if host.get("placement"):
            details.append(("Placement", host["placement"]))
        if "thread_clock_ns" in host:
            details.extend([("Memory", f"{host.get('hw.memsize', 'unknown')} bytes"),
                            ("SMT set", host["smt_siblings"]), ("Governor", host["governor"]),
                            ("Thread clock", f"{host['thread_clock_ns']} ns")])
    lines = list(header_lines(reg, width=width, labels=("Left", "Right"), details=details))
    if not brief:
        for side, build in reg["builds"].items():
            lines.extend(["", side.capitalize() + " build"])
            for name, field in (("Commit", "commit"), ("Archive SHA256", "archive"),
                                ("Headers SHA256", "headers_sha256"), ("Worker SHA256", "worker_sha256"),
                                ("Patch SHA256", "input_patch_sha256")):
                if build.get(field):
                    lines.append(f"{name:16}{build[field]}")
            if dependency(build):
                lines.append(f"s2n-bignum      {dependency(build)}")
    return lines


def ascii_report(report):
    lines = report_header(report)
    reg = report["registration"]
    if reg["smoke"]:
        return "\n".join(lines + ["Execution check only | no timing verdict"] +
                         [display_name(row["operation"]) for row in report["results"]])
    lines.insert(0, "Single-clock diagnostics only. Use --timer both to check exclusions and controls.")
    lines.append(f"{report['timer']} us/call | paired left / right [95%] | one session")
    controls=[]
    for row in report["results"]:
        name=display_name(row["operation"])
        l,r=row["us"]
        ci=row["intervals"]
        lo,mid,hi=ci["cross"]
        lines.append(f"{name} | {report['timer'].upper()} only | {diagnostic(row['verdict'])}")
        lines.append(f"  left {l:.2f}  right {r:.2f} us/call  left/right {mid:.3f} [{lo:.3f},{hi:.3f}]")
        controls.append(f"{name:35} "+"  ".join(f"[{ci[k][0]:.4f},{ci[k][2]:.4f}]" for k in ("left_self","right_self")))
    return "\n".join(lines+["","Same-build checks (95%)             Left control     Right control"]+controls)


def timing_summary(decisions, *, directional=False):
    from collections import Counter
    counts = Counter(decisions)
    total = sum(counts.values())
    faster, slower = counts.pop("right", 0), counts.pop("left", 0)
    differences = faster + slower
    parts = [f"{total} operation" + ("s" if total != 1 else "")]
    if directional:
        if faster:
            parts.append(f"{faster} faster")
        if slower:
            parts.append(f"{slower} slower")
    elif differences:
        noun = "difference" if differences == 1 else "differences"
        parts.append(f"{differences} {noun} beyond 5%")
    for status, n in sorted(counts.items(), key=lambda item: item[0] != "within 5%"):
        if n > 1 and status in ("control failure", "clock disagreement"):
            status += "s"
        parts.append(f"{n} {status}")
    return (", " if directional else " | ").join(parts)


def timing_change(status, ratio):
    change = change_percent(status, ratio)
    return status if change is None else f"right {change:+.1f}% CPU time"


def diagnostic(status):
    # Keep the historical v2 machine vocabulary at the serialization boundary.
    return {"Left lead":"lower time on left", "Right lead":"lower time on right"}.get(status, status)


def decision_line(row, status):
    label = timing_change(status, row["intervals"]["cross"][1])
    if status in ("control failure", "excluded", "clock disagreement", "uncertain"):
        label += " | diagnostics only"
    return f"{display_name(row['operation'])}   {label}"


def aligned_table(header, rows, width=80):
    """Share column edges across the header and every row, including wrapped names."""
    full = [header, *(row for row in rows if len(row) == len(header))]
    widths = [max(map(len, column)) for column in zip(*full, strict=True)]
    widths[0] = max(len(row[0]) for row in (header, *rows))
    gaps = len(header) - 1
    # Keep paired columns together when space is tight.
    padding = [2] * gaps
    if sum(widths) + sum(padding) > width:
        padding[1::2] = [1] * (gaps // 2)
    if sum(widths) + sum(padding) > width:
        padding = [1] * gaps
    numbers = sum(widths[1:]) + sum(padding)
    label = max(0, min(widths[0], width - numbers))
    for name, *values in (header, *rows):
        if len(values) == 1:
            # A diagnostic replaces all measurements for this workload.
            cells = values[0].rjust(numbers)
        else:
            cells = "".join(value.rjust(size + gap)
                            for value, size, gap in zip(values, widths[1:], padding, strict=True))
        if len(name) > label:
            yield name
            name = ""
        yield name.ljust(label) + cells


def timing_table(cpu, decisions, width=80):
    rows = []
    for row in cpu:
        key = row["operation"]
        name = "EC_KEY_generate_key + alloc/free" if key == "keygen" else display_name(key)
        status = decisions[key]
        if status not in ("left", "right", "within 5%"):
            rows.append((name, status))
            continue
        left, right = row["us"]
        change = change_percent(status, row["intervals"]["cross"][1])
        label = status if change is None else f"{change:+.1f}%"
        rows.append((name, f"{left:.3f}", f"{right:.3f}", label))
    yield "CPU time per call"
    yield ""
    yield from aligned_table(("Operation", "Before (us)", "After (us)", "Change"), rows, width)


def comparison_lines(reg, rows, decisions, exclusion, *, width=80, details=()):
    if exclusion:
        yield from wrap(f"EXCLUDED: {exclusion}. Do not cite these timings.", width)
    yield from header_lines(reg, width=width, details=details)
    yield ""
    yield from timing_table(rows, decisions, width)
    if len(rows) > 1:
        yield ""
        yield from wrap(timing_summary(decisions.values(), directional=True), width)


def timing_details(a, b, width, time_width):
    times, controls = [], []
    passed = True
    for clock, row in (("CPU", a), ("Wall", b)):
        left, right = row["us"]
        lo, mid, hi = row["intervals"]["cross"]
        times.append((clock, f"{left:{time_width}.3f}", f"{right:{time_width}.3f}",
                      f"{mid:.3f}", f"[{lo:.3f}, {hi:.3f}]"))
        checks = []
        for key in ("left_self", "right_self"):
            lo, _, hi = row["intervals"][key]
            passed &= 1 / CONTROL <= lo and hi <= CONTROL
            checks.append(f"[{lo:.4f}, {hi:.4f}]")
        controls.append((clock, *checks))
    yield from aligned_table(("us/call", "left", "right", "paired left/right", "95% interval"), times, width)
    check = "pass" if passed else "FAIL"
    yield from aligned_table((f"Same-build (95%) {check}", "left", "right"), controls, width)


def combined_text(data, *, verbose=False, width=80):
    cpu = data["cpu"]
    reg = cpu["registration"]
    if reg["smoke"]:
        return ascii_report(cpu)
    rows = cpu["results"]
    single = len(rows) == 1 and not data["exclusion"]
    if not single and not verbose:
        method = cpu.get("estimator", LEGACY)
        details = [("Estimator", method)] if method != ESTIMATOR else []
        return "\n".join(comparison_lines(reg, rows, data["joint"], data["exclusion"],
                                          width=width, details=details))
    if data["exclusion"]:
        heading = f"EXCLUDED | {data['exclusion']} | do not cite these timings"
    elif single:
        heading = decision_line(rows[0], data["joint"][rows[0]["operation"]])
    else:
        heading = timing_summary(data["joint"].values())
    lines = [heading, "", *report_header(cpu, brief=not verbose, width=width), ""]
    digest = cpu["manifest"]["sha256"]["raw.csv"]
    if not verbose:
        lines.append("raw.csv SHA-256 prefix " + digest[:12])
    else:
        lines.append("raw.csv SHA-256 " + digest)
    lines = [line for text in lines for line in (wrap(text, width, break_on_hyphens=False) or [""])]
    if any(status in ("left", "right") for status in data["joint"].values()):
        lines.extend(wrap("CPU change is relative to the left build.", width))

    wall = data["wall"]["results"]
    time_width = max((len(f"{us:.3f}") for row in rows + wall for us in row["us"]), default=0)
    for a, b in zip(rows, wall, strict=True):
        status = data["joint"][a["operation"]]
        lines.append("")
        if not single:
            lines.extend(wrap(decision_line(a, status), width, break_on_hyphens=False))
        if verbose and len(set(reg.get("cycles", {}).values())) > 1:
            calls = reg["cycles"][a["operation"]] * FIXTURES_PER_CYCLE
            lines.append(f"{calls:,} calls per batch")
        if status == "clock disagreement":
            lines.append(f"CPU {diagnostic(a['verdict'])} | Wall {diagnostic(b['verdict'])}")
        lines.extend(timing_details(a, b, width, time_width))
    return "\n".join(lines)
